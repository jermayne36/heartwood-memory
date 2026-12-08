"""Connect installed local MCP harnesses to one store without opening that store."""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .formats import ConfigError, merge_json, merge_toml, merge_yaml

TOOLS = ('claude-code', 'codex', 'cursor', 'vscode', 'gemini', 'opencode', 'hermes')
ROOT_VARIABLE = 'HEARTWOOD_KEY_CUSTODY_ROOT_B64'  # A name only; never looked up.
DOCS = {
    'claude-code': 'https://code.claude.com/docs/en/mcp',
    'codex': 'https://developers.openai.com/codex/mcp/',
    'cursor': 'https://cursor.com/docs/context/mcp',
    'vscode': 'https://code.visualstudio.com/docs/agents/reference/mcp-configuration',
    'gemini': 'https://geminicli.com/docs/tools/mcp-server/',
    'opencode': 'https://opencode.ai/docs/mcp-servers/',
    'hermes': 'https://hermesagent.com/docs/reference/mcp-config-reference',
}


@dataclass
class Plan:
    tool: str
    path: Path
    before: str
    after: str
    mode: str = 'write'
    note: str = ''


def _version_major(binary: str) -> int | None:
    try:
        done = subprocess.run([binary, '--version'], capture_output=True, text=True, timeout=10)
        match = re.search(r'\b(\d+)\.\d+\.\d+', done.stdout)
        return int(match[1]) if done.returncode == 0 and match else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def _location(tool: str, home: Path, project: Path | None) -> Path:
    paths = {
        'claude-code': project / '.mcp.json' if project else home / '.claude.json',
        'codex': (project / '.codex' if project else Path(os.environ.get('CODEX_HOME', home / '.codex'))) / 'config.toml',
        'cursor': (project if project else home) / '.cursor/mcp.json',
        'vscode': project / '.vscode/mcp.json' if project else Path(os.environ.get('COPILOT_HOME', home / '.copilot')) / 'mcp-config.json',
        'gemini': (project if project else home) / '.gemini/settings.json',
        'opencode': project / 'opencode.json' if project else Path(os.environ.get('XDG_CONFIG_HOME', home / '.config')) / 'opencode/opencode.json',
        'hermes': Path(os.environ.get('HERMES_HOME', home / '.hermes')) / 'config.yaml',
    }
    path = paths[tool]
    if tool == 'opencode':
        jsonc = path.with_suffix('.jsonc')
        if path.exists() and jsonc.exists():
            raise ConfigError('both opencode.json and opencode.jsonc exist; reconcile them first')
        if jsonc.exists():
            return jsonc
    return path


def _installed(tool: str, home: Path) -> bool:
    binaries = {'claude-code': ('claude',), 'cursor': ('cursor', 'cursor-agent', 'agent'), 'vscode': ('code',), 'gemini': ('gemini',), 'codex': ('codex',), 'opencode': ('opencode',), 'hermes': ('hermes',)}
    directories = {'claude-code': '.claude', 'cursor': '.cursor', 'vscode': '.vscode', 'gemini': '.gemini', 'codex': '.codex', 'opencode': '.config/opencode', 'hermes': '.hermes'}
    return any(shutil.which(b) for b in binaries[tool]) or (home / directories[tool]).is_dir()


def _entry(tool: str, db: Path, tenant: str, *, project: Path | None) -> tuple[dict, str, str]:
    env = {
        'HEARTWOOD_DB_PATH': str(db),
        'HEARTWOOD_TENANT': tenant,
        'HEARTWOOD_MCP_PRINCIPAL_ID': f'agent:{tool}',
        'HEARTWOOD_MCP_ALLOWED_TOOLS': 'recall,remember,health',
    }
    entry = {'command': sys.executable, 'args': ['-m', 'heartwood.adapters.mcp_server'], 'env': env}
    mode, note = 'write', ''
    if tool == 'codex':
        entry['env_vars'] = [ROOT_VARIABLE]
        entry['required'] = True
        entry['startup_timeout_sec'] = 60
    else:
        template = '${' + ROOT_VARIABLE + '}'
        if tool == 'cursor' or (tool == 'vscode' and project):
            template = '${env:' + ROOT_VARIABLE + '}'
        if tool == 'opencode':
            template = '{env:' + ROOT_VARIABLE + '}'
        env[ROOT_VARIABLE] = template
    if tool in ('claude-code', 'cursor', 'vscode'):
        entry['type'] = 'stdio'
    if tool == 'vscode' and not project:
        entry['tools'] = ['*']
    if tool == 'opencode':
        entry = {'type': 'local', 'command': [sys.executable, '-m', 'heartwood.adapters.mcp_server'], 'environment': env}
        binary = shutil.which('opencode')
        major = _version_major(binary) if binary else None
        if major not in (1, 2):
            raise ConfigError('cannot determine supported opencode version (1 or 2)')
        if major == 1:
            entry['enabled'] = True
        note = f'opencode v{major} schema'
    return entry, mode, note


def _regular(path: Path) -> None:
    # Do not follow config or parent symlinks into another user's/profile's files.
    for item in (path, *path.parents):
        if item.is_symlink():
            raise ConfigError('config path contains a symlink; use its explicit destination')
    if path.exists() and not stat.S_ISREG(path.stat().st_mode):
        raise ConfigError('config is not a regular file')


def _read(path: Path) -> str:
    return path.read_bytes().decode('utf-8') if path.exists() else ''


def plan(tool: str, db: Path, tenant: str, home: Path, project: Path | None) -> Plan:
    path = _location(tool, home, project)
    _regular(path)
    before = _read(path)
    entry, mode, note = _entry(tool, db, tenant, project=project)
    if tool == 'codex':
        after = merge_toml(before, entry)
    elif tool == 'hermes':
        after = merge_yaml(before, entry)
    else:
        keys = ('servers' if tool == 'vscode' and project else 'mcpServers', 'heartwood')
        if tool == 'opencode':
            keys = ('mcp', 'heartwood') if entry.get('enabled') else ('mcp', 'servers', 'heartwood')
        after = merge_json(before, keys, entry)
    return Plan(tool, path, before, after, mode, note)


def _write(plan: Plan) -> Path | None:
    path = plan.path
    _regular(path)
    current = _read(path)
    if current != plan.before:
        raise ConfigError('config changed after planning; rerun connect')
    if plan.before == plan.after:
        return None
    path.parent.mkdir(parents=True, exist_ok=True)
    # Every backup has a unique name, private permissions, and exact old bytes.
    fd, backup_name = tempfile.mkstemp(prefix=path.name + '.heartwood-backup-', dir=path.parent)
    backup = Path(backup_name)
    with os.fdopen(fd, 'w', encoding='utf-8', newline='') as stream:
        stream.write(plan.before)
    fd, temporary = tempfile.mkstemp(prefix='.' + path.name + '.', dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8', newline='') as stream:
            stream.write(plan.after)
            stream.flush()
            os.fsync(stream.fileno())
        _regular(path)
        if _read(path) != plan.before:
            raise ConfigError('config changed before replacement; rerun connect')
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    return backup


def _diff(before: str, after: str) -> str:
    """An exact byte edit, without echoing adjacent existing config values."""
    prefix = 0
    while prefix < min(len(before), len(after)) and before[prefix] == after[prefix]:
        prefix += 1
    suffix = 0
    while suffix < min(len(before), len(after)) - prefix and before[-1 - suffix] == after[-1 - suffix]:
        suffix += 1
    old_end = len(before) - suffix
    new_end = len(after) - suffix
    return (f'  bytes {len(before[:prefix].encode())}:{len(before[:old_end].encode())}\n'
            f'  - {json.dumps(before[prefix:old_end])}\n'
            f'  + {json.dumps(after[prefix:new_end])}')


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument('--tools', default='all')
    parser.add_argument('--db', type=Path, required=True)
    parser.add_argument('--tenant', required=True)
    parser.add_argument('--project', type=Path)
    parser.add_argument('--write', action='store_true')


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description='Connect installed MCP tools to one local Heartwood store (dry run by default).')
    add_arguments(parser)
    args = parser.parse_args(argv)
    if not args.db.is_absolute() or args.db == Path(':memory:'):
        parser.error('--db must be an absolute local file path')
    if args.db.is_dir() or not args.tenant.strip():
        parser.error('provide a database file path and a nonempty tenant')
    project = args.project.resolve() if args.project else None
    if project and not project.is_dir():
        parser.error('--project must be an existing directory')
    tools = list(TOOLS) if args.tools == 'all' else list(dict.fromkeys(args.tools.split(',')))
    if not tools or any(tool not in TOOLS for tool in tools):
        parser.error('--tools must be all or comma-separated names: ' + ','.join(TOOLS))
    plans = []
    failed = False
    for tool in tools:
        if not _installed(tool, Path.home()):
            print(f'{tool}: not detected; skipped')
            continue
        try:
            item = plan(tool, args.db.resolve(), args.tenant, Path.home(), project)
            plans.append(item)
        except (ConfigError, OSError, UnicodeError) as exc:
            # Parser exception details can contain private config contents.
            reason = str(exc) if isinstance(exc, ConfigError) else type(exc).__name__
            print(f'{tool}: cannot plan config ({reason}); existing config preserved', file=sys.stderr)
            failed = True
    if failed:
        print('No files written. Resolve conflicting or invalid configs before retrying.', file=sys.stderr)
    for item in plans:
        print(f'{item.tool}: {item.path} [{item.mode}] {item.note}')
        print(f'  docs: {DOCS[item.tool]}')
        if item.before == item.after:
            print('  already connected; unchanged')
            continue
        print(_diff(item.before, item.after))
        if args.write and not failed:
            try:
                backup = _write(item)
                print(f'  written; backup: {backup}')
            except (ConfigError, OSError) as exc:
                print(f'{item.tool}: write failed ({type(exc).__name__}); rerun to inspect remaining changes', file=sys.stderr)
                raise SystemExit(1) from exc
    if not args.write:
        print('Dry run. Use --write to apply. Supply the existing custody root to each tool at launch; connect never reads it.')
    if failed:
        raise SystemExit(1)
