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
from .remote import COPILOT_DOCS, VARIABLES, entry as remote_entry, validate_url

TOOLS = ('claude-code', 'codex', 'cursor', 'vscode', 'gemini', 'agy', 'opencode', 'hermes')
ROOT_VARIABLE = 'HEARTWOOD_KEY_CUSTODY_ROOT_B64'  # A name only; never looked up.
DOCS = {
    'claude-code': 'https://code.claude.com/docs/en/mcp',
    'codex': 'https://developers.openai.com/codex/mcp/',
    'cursor': 'https://cursor.com/docs/context/mcp',
    'vscode': 'https://code.visualstudio.com/docs/agents/reference/mcp-configuration',
    'gemini': 'https://geminicli.com/docs/tools/mcp-server/',
    'agy': 'https://antigravity.google/docs/mcp/',
    'opencode': 'https://opencode.ai/docs/mcp-servers/',
    'hermes': 'https://hermesagent.com/docs/reference/mcp-config-reference',
    'copilot': COPILOT_DOCS,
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
        'agy': project / '.agents/mcp_config.json' if project else home / '.gemini/config/mcp_config.json',
        'opencode': project / 'opencode.json' if project else Path(os.environ.get('XDG_CONFIG_HOME', home / '.config')) / 'opencode/opencode.json',
        'hermes': Path(os.environ.get('HERMES_HOME', home / '.hermes')) / 'config.yaml',
        'copilot': Path(os.environ.get('COPILOT_HOME', home / '.copilot')) / 'mcp-config.json',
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
    if tool == 'copilot':
        return bool(shutil.which('copilot') or shutil.which('code') or (home / '.copilot').is_dir() or (home / '.vscode').is_dir())
    binaries = {'claude-code': ('claude',), 'cursor': ('cursor', 'cursor-agent', 'agent'), 'vscode': ('code',), 'gemini': ('gemini',), 'agy': ('agy',), 'codex': ('codex',), 'opencode': ('opencode',), 'hermes': ('hermes',)}
    directories = {'claude-code': '.claude', 'cursor': '.cursor', 'vscode': '.vscode', 'gemini': '.gemini', 'agy': '.gemini/config', 'codex': '.codex', 'opencode': '.config/opencode', 'hermes': '.hermes'}
    return any(shutil.which(b) for b in binaries[tool]) or (home / directories[tool]).is_dir()


def _opencode_major() -> int:
    binary = shutil.which('opencode')
    major = _version_major(binary) if binary else None
    if major not in (1, 2):
        raise ConfigError('cannot determine supported opencode version (1 or 2)')
    return major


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
        major = _opencode_major()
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


def plan(tool: str, db: Path | None, tenant: str | None, home: Path, project: Path | None, *, remote: str | None = None) -> Plan:
    path = _location(tool, home, project)
    _regular(path)
    before = _read(path)
    if remote:
        entry, mode, note = remote_entry(tool, remote), 'write', ''
        if tool == 'opencode':
            major = _opencode_major()
            if major == 1:
                entry['enabled'] = True
            note = f'opencode v{major} schema'
    else:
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
    parser.add_argument('--tools', '--tool', default='all')
    destination = parser.add_mutually_exclusive_group(required=True)
    destination.add_argument('--db', type=Path)
    destination.add_argument('--remote', metavar='URL')
    parser.add_argument('--tenant')
    parser.add_argument('--project', type=Path)
    action = parser.add_mutually_exclusive_group()
    action.add_argument('--write', action='store_true')
    action.add_argument('--check', action='store_true', help='Report remote variable presence and config location; no network requests.')


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        # Unknown options may carry a pasted secret. Never echo their arguments.
        if message.startswith('unrecognized arguments:'):
            message = 'unrecognized arguments; token values are not accepted'
        elif 'ignored explicit argument' in message:
            message = 'flag does not accept a value'
        super().error(message)


def _check(tool: str, home: Path, remote: str, environment_keys: set[str]) -> bool:
    path = _location(tool, home, None)
    variable = VARIABLES[tool]
    print(f'{tool}: {variable}: {"set" if variable in environment_keys else "not set"}')
    print(f'  config: {path}')
    try:
        if tool == 'opencode':
            # Inspect either supported file layout without launching the CLI.
            # Even a version probe is unnecessary in a presence-only check.
            _regular(path)
            before = _read(path)
            configured = False
            conflict = False
            for major in (1, 2):
                entry = remote_entry(tool, remote)
                if major == 1:
                    entry['enabled'] = True
                keys = ('mcp', 'heartwood') if major == 1 else ('mcp', 'servers', 'heartwood')
                try:
                    configured = merge_json(before, keys, entry) == before
                except ConfigError:
                    conflict = True
                    continue
                if configured:
                    break
            if not configured and conflict:
                raise ConfigError('conflicting or invalid opencode config')
        else:
            item = plan(tool, None, None, home, None, remote=remote)
            configured = item.before == item.after
        print('  heartwood: configured' if configured else '  heartwood: not configured')
        return configured
    except (ConfigError, OSError, UnicodeError):
        print('  heartwood: conflicting or invalid config; inspect locally')
        return False


def main(argv: list[str] | None = None) -> None:
    parser = _Parser(description='Connect installed MCP tools to one Heartwood store or remote gateway (dry run by default).', allow_abbrev=False)
    add_arguments(parser)
    args = parser.parse_args(argv)
    if args.remote is not None:
        try:
            args.remote = validate_url(args.remote)
        except ConfigError as exc:
            parser.error(str(exc))
        if args.project or args.tenant is not None:
            parser.error('--remote uses user config only; --project and --tenant are not supported')
    else:
        if args.check:
            parser.error('--check requires --remote')
        if not args.db.is_absolute() or args.db == Path(':memory:'):
            parser.error('--db must be an absolute local file path')
        if args.db.is_dir() or not args.tenant or not args.tenant.strip():
            parser.error('provide a database file path and a nonempty tenant')
    project = args.project.resolve() if args.project else None
    if project and not project.is_dir():
        parser.error('--project must be an existing directory')
    supported = (*TOOLS, 'copilot') if args.remote else TOOLS
    tools = list(supported) if args.tools == 'all' else list(dict.fromkeys(args.tools.split(',')))
    if not tools or any(tool not in supported for tool in tools):
        parser.error('--tools must be all or comma-separated names: ' + ','.join(supported))
    if args.remote:
        tools = list(dict.fromkeys('copilot' if tool == 'vscode' else tool for tool in tools))
        print('Remote mode: no database path, tenant, principal, or custody variable is set; identity comes from the token.')
    home = Path.home()
    environment_keys = set(os.environ.keys()) if args.check else set()
    plans = []
    failed = False
    for tool in tools:
        if not _installed(tool, home):
            print(f'{tool}: not detected; skipped')
            continue
        if args.remote and tool not in VARIABLES:
            print(f'{tool}: remote environment-reference format not verified; skipped')
            continue
        if args.check:
            failed = not _check(tool, home, args.remote, environment_keys) or failed
            continue
        try:
            item = plan(tool, args.db.resolve() if args.db else None, args.tenant, home, project, remote=args.remote)
            plans.append(item)
        except (ConfigError, OSError, UnicodeError) as exc:
            # Parser exception details can contain private config contents.
            reason = str(exc) if isinstance(exc, ConfigError) else type(exc).__name__
            print(f'{tool}: cannot plan config ({reason}); existing config preserved', file=sys.stderr)
            failed = True
    if args.check:
        print('Presence only; no variable values read and no network request made. Empty variables count as set.')
        if failed:
            raise SystemExit(1)
        return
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
        if args.remote:
            print('Dry run. Use --write to apply. Supply each tool\'s named variable at launch through your secret manager; connect never reads its value.')
        else:
            print('Dry run. Use --write to apply. Supply the existing custody root to each tool at launch; connect never reads it.')
    if failed:
        raise SystemExit(1)
