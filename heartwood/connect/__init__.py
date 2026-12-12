"""Connect installed local MCP harnesses to one store with custody and audit-anchor settings."""
from __future__ import annotations

import argparse
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .formats import ConfigError, merge_json, merge_toml, merge_yaml
from .remote import COPILOT_DOCS, VARIABLES, entry as remote_entry, validate_url

TOOLS = ('claude-code', 'codex', 'cursor', 'copilot', 'gemini', 'antigravity', 'opencode', 'hermes')
ALIASES = {'vscode': 'copilot', 'agy': 'antigravity'}
ROOT_VARIABLE = 'HEARTWOOD_KEY_CUSTODY_ROOT_B64'  # Never written to configs or printed.
KEY_ID_VARIABLE = 'HEARTWOOD_KEY_CUSTODY_KEY_ID'  # Non-secret ID; read only in local mode.
ANCHOR_PATH_VARIABLE = 'HEARTWOOD_ANCHOR_PATH'  # Non-secret absolute path to local anchor sink.
ANCHOR_FINGERPRINT_VARIABLE = 'HEARTWOOD_ANCHOR_ROOT_FINGERPRINT'  # Non-secret sha256 fingerprint.
_PENDING_ANCHOR_FINGERPRINT = '<derived on --write after initializing store chain_id>'
VSCODE_MCP_DOCS = 'https://code.visualstudio.com/docs/agents/reference/mcp-configuration'
COPILOT_NOTE = 'Copilot CLI / VS Code Copilot harness (not legacy VS Code profile mcp.json)'
ANTIGRAVITY_NOTE = 'inherits HEARTWOOD_KEY_CUSTODY_ROOT_B64 from the launching shell'
DOCS = {
    'claude-code': 'https://code.claude.com/docs/en/mcp',
    'codex': 'https://developers.openai.com/codex/mcp/',
    'cursor': 'https://cursor.com/docs/context/mcp',
    'copilot': VSCODE_MCP_DOCS,
    'gemini': 'https://geminicli.com/docs/tools/mcp-server/',
    'antigravity': 'https://antigravity.google/docs/mcp',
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
    existed: bool = False


def _normalize_tenant(value: str | None) -> str:
    if not value or not value.strip():
        raise ConfigError('provide a nonempty tenant')
    text = value.strip()
    if any(ord(char) < 32 or ord(char) == 127 for char in text):
        raise ConfigError('tenant must not contain control characters')
    if ':' in text:
        prefix, rest = text.split(':', 1)
        if not prefix.strip() or not rest.strip():
            raise ConfigError('tenant must be a name or prefix:name')
        return text
    return f'tenant:{text}'


def _normalize_key_id(value: str | None) -> str:
    if not value or not value.strip():
        raise ConfigError(
            f'provide a custody key ID with --key-id or {KEY_ID_VARIABLE} '
            '(for example, local-root-v1)'
        )
    text = value.strip()
    if any(ord(char) < 32 or ord(char) == 127 for char in text):
        raise ConfigError('custody key ID must not contain control characters')
    if any(char in '${}' for char in text):
        raise ConfigError('custody key ID must not contain variable-expansion characters ($, {, })')
    return text


def _version_major(binary: str) -> int | None:
    try:
        # Omit secret variables by key name without ever reading their values.
        env = {
            key: os.environ[key]
            for key in os.environ.keys()
            if key != ROOT_VARIABLE and not key.startswith('HEARTWOOD_TOKEN_')
        }
        done = subprocess.run([binary, '--version'], capture_output=True, text=True, timeout=10, env=env)
        match = re.search(r'\b(\d+)\.\d+\.\d+', done.stdout)
        return int(match[1]) if done.returncode == 0 and match else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def _location(tool: str, home: Path, project: Path | None) -> Path:
    tool = ALIASES.get(tool, tool)
    paths = {
        'claude-code': project / '.mcp.json' if project else home / '.claude.json',
        'codex': (project / '.codex' if project else Path(os.environ.get('CODEX_HOME', home / '.codex'))) / 'config.toml',
        'cursor': (project if project else home) / '.cursor/mcp.json',
        'copilot': Path(os.environ.get('COPILOT_HOME', home / '.copilot')) / 'mcp-config.json',
        'gemini': (project if project else home) / '.gemini/settings.json',
        'antigravity': home / '.gemini/config/mcp_config.json',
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
    tool = ALIASES.get(tool, tool)
    if tool == 'antigravity':
        return bool(shutil.which('agy'))
    if tool == 'copilot':
        return bool(shutil.which('copilot') or shutil.which('code') or (home / '.copilot').is_dir() or (home / '.vscode').is_dir())
    if tool == 'cursor':
        cursor_dir = home / '.cursor'
        return bool(
            shutil.which('cursor')
            or shutil.which('cursor-agent')
            or (cursor_dir / 'extensions').is_dir()
            or (cursor_dir / 'argv.json').is_file()
            or (cursor_dir / 'cli-config.json').is_file()
            or (home / 'Library/Application Support/Cursor').is_dir()
            or (home / '.config/Cursor').is_dir()
            or (home / 'Applications/Cursor.app').is_dir()
        )
    binaries = {'claude-code': ('claude',), 'gemini': ('gemini',), 'codex': ('codex',), 'opencode': ('opencode',), 'hermes': ('hermes',)}
    directories = {'claude-code': '.claude', 'gemini': '.gemini', 'codex': '.codex', 'opencode': '.config/opencode', 'hermes': '.hermes'}
    return any(shutil.which(b) for b in binaries[tool]) or (home / directories[tool]).is_dir()


def _opencode_major() -> int:
    binary = shutil.which('opencode')
    major = _version_major(binary) if binary else None
    if major not in (1, 2):
        raise ConfigError('cannot determine supported opencode version (1 or 2)')
    return major


def _resolve_anchor_path(explicit: Path | str | None, resolved_db: Path) -> Path:
    from .anchor import default_anchor_path, validate_anchor_path

    raw: Path | str | None = explicit
    if raw is None:
        env_anchor = os.environ.get(ANCHOR_PATH_VARIABLE)
        raw = env_anchor if env_anchor and env_anchor.strip() else default_anchor_path(resolved_db)
    try:
        return validate_anchor_path(raw, resolved_db, require_absolute=True)
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc


def _entry(
    tool: str,
    db: Path,
    tenant: str,
    key_id: str,
    anchor_path: Path,
    anchor_fingerprint: str,
    *,
    project: Path | None,
) -> tuple[dict, str, str]:
    tool = ALIASES.get(tool, tool)
    env = {
        'HEARTWOOD_DB_PATH': str(db),
        'HEARTWOOD_TENANT': tenant,
        KEY_ID_VARIABLE: key_id,
        ANCHOR_PATH_VARIABLE: str(anchor_path),
        ANCHOR_FINGERPRINT_VARIABLE: anchor_fingerprint,
        'HEARTWOOD_MCP_PRINCIPAL_ID': f'agent:{tool}',
        'HEARTWOOD_MCP_ALLOWED_TOOLS': 'recall,remember,health',
    }
    entry = {'command': sys.executable, 'args': ['-m', 'heartwood.adapters.mcp_server'], 'env': env}
    mode, note = 'write', ''
    if tool == 'codex':
        entry['env_vars'] = [
            ROOT_VARIABLE,
            ANCHOR_PATH_VARIABLE,
            ANCHOR_FINGERPRINT_VARIABLE,
        ]
        entry['required'] = True
        entry['startup_timeout_sec'] = 60
    elif tool == 'antigravity':
        # Antigravity passes the parent shell environment through to stdio servers,
        # so the custody root stays out of mcp_config.json.
        entry['disabled'] = False
        note = ANTIGRAVITY_NOTE
    else:
        template = '${' + ROOT_VARIABLE + '}'
        if tool == 'cursor':
            template = '${env:' + ROOT_VARIABLE + '}'
        if tool == 'opencode':
            template = '{env:' + ROOT_VARIABLE + '}'
        env[ROOT_VARIABLE] = template
    if tool in ('claude-code', 'cursor', 'copilot'):
        entry['type'] = 'stdio'
    if tool == 'copilot':
        entry['tools'] = ['*']
        note = COPILOT_NOTE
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
            raise ConfigError(
                'config path contains a symlink; rerun with HOME '
                '(or CODEX_HOME, COPILOT_HOME, XDG_CONFIG_HOME, HERMES_HOME) set to the resolved directory'
            )
    if path.exists() and not stat.S_ISREG(path.stat().st_mode):
        raise ConfigError('config is not a regular file')


def _read_state(path: Path) -> tuple[bool, str]:
    try:
        return True, path.read_bytes().decode('utf-8')
    except FileNotFoundError:
        return False, ''


def _read(path: Path) -> str:
    return _read_state(path)[1]


def plan(
    tool: str,
    db: Path | None,
    tenant: str | None,
    home: Path,
    project: Path | None,
    *,
    key_id: str | None = None,
    anchor_path: Path | None = None,
    anchor_root_fingerprint: str | None = None,
    remote: str | None = None,
    _allow_pending_fingerprint: bool = False,
) -> Plan:
    tool = ALIASES.get(tool, tool)
    path = _location(tool, home, project)
    _regular(path)
    existed, before = _read_state(path)
    if remote:
        if tool not in VARIABLES:
            raise ConfigError(f'{tool}: remote environment-reference format not verified')
        entry, mode, note = remote_entry(tool, remote), 'write', ''
        if tool == 'copilot':
            note = COPILOT_NOTE
        if tool == 'opencode':
            major = _opencode_major()
            if major == 1:
                entry['enabled'] = True
            note = f'opencode v{major} schema'
    else:
        from .anchor import (
            anchor_fingerprint_for_store,
            normalize_anchor_fingerprint,
            validate_db_path,
        )

        if db is None:
            raise ConfigError('--db must be an absolute local file path')
        try:
            resolved_db = validate_db_path(db, require_absolute=True)
        except ValueError as exc:
            raise ConfigError(str(exc)) from exc
        normalized_tenant = _normalize_tenant(tenant)
        normalized_key_id = _normalize_key_id(key_id)
        resolved_anchor = _resolve_anchor_path(anchor_path, resolved_db)
        if anchor_root_fingerprint is not None:
            if _allow_pending_fingerprint and anchor_root_fingerprint == _PENDING_ANCHOR_FINGERPRINT:
                fingerprint = _PENDING_ANCHOR_FINGERPRINT
            else:
                try:
                    fingerprint = normalize_anchor_fingerprint(anchor_root_fingerprint)
                except ValueError as exc:
                    raise ConfigError(str(exc)) from exc
        else:
            try:
                derived = anchor_fingerprint_for_store(
                    resolved_db,
                    resolved_anchor,
                    key_id=normalized_key_id,
                    init_store=False,
                    require_absolute_db=True,
                    require_absolute_anchor=True,
                )
            except ValueError as exc:
                raise ConfigError(str(exc)) from exc
            fingerprint = derived['verification_root_fingerprint']
        entry, mode, note = _entry(
            tool,
            resolved_db,
            normalized_tenant,
            normalized_key_id,
            resolved_anchor,
            fingerprint,
            project=project,
        )
    if tool == 'codex':
        after = merge_toml(before, entry)
    elif tool == 'hermes':
        after = merge_yaml(before, entry)
    else:
        keys = ('mcpServers', 'heartwood')
        if tool == 'opencode':
            keys = ('mcp', 'heartwood') if entry.get('enabled') else ('mcp', 'servers', 'heartwood')
        after = merge_json(before, keys, entry)
    return Plan(tool, path, before, after, mode, note, existed)


def _write(plan: Plan) -> Path | None:
    path = plan.path
    _regular(path)
    existed, current = _read_state(path)
    if existed != plan.existed or current != plan.before:
        raise ConfigError('config changed after planning; rerun connect')
    if plan.before == plan.after:
        return None
    path.parent.mkdir(parents=True, exist_ok=True)
    backup: Path | None = None
    temporary: str | None = None
    try:
        if plan.existed:
            # Every backup has a unique name, private permissions, and exact old bytes.
            fd, backup_name = tempfile.mkstemp(prefix=path.name + '.heartwood-backup-', dir=path.parent)
            backup = Path(backup_name)
            with os.fdopen(fd, 'w', encoding='utf-8', newline='') as stream:
                stream.write(plan.before)
                stream.flush()
                os.fsync(stream.fileno())
        fd, temporary = tempfile.mkstemp(prefix='.' + path.name + '.', dir=path.parent)
        with os.fdopen(fd, 'w', encoding='utf-8', newline='') as stream:
            stream.write(plan.after)
            stream.flush()
            os.fsync(stream.fileno())
        _regular(path)
        current_existed, current_text = _read_state(path)
        if current_existed != plan.existed or current_text != plan.before:
            raise ConfigError('config changed before replacement; rerun connect')
        os.replace(temporary, path)
    except BaseException:
        if backup is not None and backup.exists():
            backup.unlink()
        raise
    finally:
        if temporary is not None and os.path.exists(temporary):
            os.unlink(temporary)
    return backup


def _diff(before: str, after: str) -> str:
    """Render only the changed slice line-by-line, without echoing adjacent existing config values."""
    prefix = 0
    while prefix < min(len(before), len(after)) and before[prefix] == after[prefix]:
        prefix += 1
    suffix = 0
    while suffix < min(len(before), len(after)) - prefix and before[-1 - suffix] == after[-1 - suffix]:
        suffix += 1
    old_end = len(before) - suffix
    new_end = len(after) - suffix
    start_line = before[:prefix].count('\n') + 1
    removed = before[prefix:old_end]
    added = after[prefix:new_end]
    lines = [f'  @@ line {start_line} (bytes {len(before[:prefix].encode())}:{len(before[:old_end].encode())}) @@']
    for line in removed.splitlines():
        lines.append(f'  - {line}')
    for line in added.splitlines():
        lines.append(f'  + {line}')
    return '\n'.join(lines)


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        '--tools',
        default='all',
        metavar='NAMES',
        help='all (default) or comma-separated tool names: ' + ','.join(TOOLS) + ' (aliases: vscode -> copilot, agy -> antigravity).',
    )
    destination = parser.add_mutually_exclusive_group(required=True)
    destination.add_argument('--db', type=Path, metavar='PATH', help='Absolute path to the shared local SQLite store.')
    destination.add_argument('--remote', metavar='URL', help='Remote Heartwood MCP gateway URL (user config only).')
    parser.add_argument('--tenant', help='Tenant name for local mode (bare names normalize to tenant:<name>).')
    parser.add_argument(
        '--key-id',
        help=f'Custody key ID written to every local config (falls back to {KEY_ID_VARIABLE}; required in local mode).',
    )
    parser.add_argument(
        '--anchors',
        type=Path,
        metavar='PATH',
        help=f'Absolute path to the local audit-anchor JSONL file (falls back to {ANCHOR_PATH_VARIABLE}, or audit-anchors.jsonl beside --db).',
    )
    parser.add_argument(
        '--anchor-root-fingerprint',
        metavar='FINGERPRINT',
        help='Pinned sha256:<64 hex> anchor verification-root fingerprint. When omitted, connect derives it using the anchor-fingerprint helper and HEARTWOOD_KEY_CUSTODY_ROOT_B64.',
    )
    parser.add_argument('--project', type=Path, metavar='DIR', help='Write project-scoped configs under this directory where supported.')
    action = parser.add_mutually_exclusive_group()
    action.add_argument('--write', action='store_true', help='Apply planned changes (default is dry run).')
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
    tool = ALIASES.get(tool, tool)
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
    tenant: str | None = None
    key_id: str | None = None
    resolved_db: Path | None = None
    resolved_anchor: Path | None = None
    anchor_fingerprint: str | None = None
    pending_init = False
    if args.remote is not None:
        try:
            args.remote = validate_url(args.remote)
        except ConfigError as exc:
            parser.error(str(exc))
        if (
            args.project
            or args.tenant is not None
            or args.key_id is not None
            or args.anchors is not None
            or args.anchor_root_fingerprint is not None
        ):
            parser.error(
                '--remote uses user config only; --project, --tenant, --key-id, '
                '--anchors, and --anchor-root-fingerprint are not supported'
            )
    else:
        from .anchor import (
            CustodyConfigError,
            StoreNotInitializedError,
            anchor_fingerprint_for_store,
            normalize_anchor_fingerprint,
            validate_db_path,
        )

        if args.check:
            parser.error('--check requires --remote')
        try:
            resolved_db = validate_db_path(args.db, require_absolute=True)
            tenant = _normalize_tenant(args.tenant)
            raw_key_id = args.key_id if args.key_id is not None else os.environ.get(KEY_ID_VARIABLE)
            key_id = _normalize_key_id(raw_key_id)
            resolved_anchor = _resolve_anchor_path(args.anchors, resolved_db)
        except (ConfigError, ValueError) as exc:
            parser.error(str(exc))
        if args.anchor_root_fingerprint is not None:
            try:
                anchor_fingerprint = normalize_anchor_fingerprint(args.anchor_root_fingerprint)
            except ValueError as exc:
                parser.error(str(exc))
        else:
            try:
                derived = anchor_fingerprint_for_store(
                    resolved_db,
                    resolved_anchor,
                    key_id=key_id,
                    init_store=False,
                    require_absolute_db=True,
                    require_absolute_anchor=True,
                )
                anchor_fingerprint = derived['verification_root_fingerprint']
            except StoreNotInitializedError:
                anchor_fingerprint = _PENDING_ANCHOR_FINGERPRINT
                pending_init = True
            except CustodyConfigError as exc:
                parser.error(
                    f'{exc} To configure without exporting {ROOT_VARIABLE} in this shell, run '
                    f"'heartwood anchor-fingerprint --db {shlex.quote(str(resolved_db))} "
                    f"--anchors {shlex.quote(str(resolved_anchor))} "
                    f"--key-id {shlex.quote(key_id)} --raw' and pass --anchor-root-fingerprint."
                )
            except ValueError as exc:
                parser.error(str(exc))
    project = args.project.resolve() if args.project else None
    if project and not project.is_dir():
        parser.error('--project must be an existing directory')
    supported = (*TOOLS, *ALIASES)
    tools = list(TOOLS) if args.tools == 'all' else list(dict.fromkeys(args.tools.split(',')))
    if not tools or any(tool not in supported for tool in tools):
        parser.error('--tools must be all or comma-separated names: ' + ','.join(TOOLS) + ' (aliases: vscode -> copilot, agy -> antigravity)')
    tools = list(dict.fromkeys(ALIASES.get(tool, tool) for tool in tools))
    if args.remote:
        print('Remote mode: no database path, tenant, principal, or custody variable is set; identity comes from the token.')
    elif args.tenant is not None and args.tenant.strip() != tenant:
        print(f'Normalized --tenant {args.tenant.strip()!r} to {tenant!r}.')
    home = Path.home()
    environment_keys = set(os.environ.keys()) if args.check else set()
    detected_tools: list[str] = []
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
        detected_tools.append(tool)
        try:
            item = plan(
                tool,
                resolved_db,
                tenant,
                home,
                project,
                key_id=key_id,
                anchor_path=resolved_anchor,
                anchor_root_fingerprint=anchor_fingerprint,
                remote=args.remote,
                _allow_pending_fingerprint=pending_init,
            )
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
    if args.write and not failed and pending_init and plans:
        from .anchor import CustodyConfigError, anchor_fingerprint_for_store

        try:
            derived = anchor_fingerprint_for_store(
                resolved_db,
                resolved_anchor,
                key_id=key_id,
                init_store=True,
                require_absolute_db=True,
                require_absolute_anchor=True,
            )
            anchor_fingerprint = derived['verification_root_fingerprint']
            pending_init = False
        except (CustodyConfigError, ValueError, OSError) as exc:
            reason = str(exc) if isinstance(exc, (CustodyConfigError, ValueError)) else type(exc).__name__
            print(f'Cannot initialize store anchor fingerprint ({reason}); no configs written.', file=sys.stderr)
            raise SystemExit(1) from exc
        rebuilt = []
        for tool in detected_tools:
            try:
                rebuilt.append(
                    plan(
                        tool,
                        resolved_db,
                        tenant,
                        home,
                        project,
                        key_id=key_id,
                        anchor_path=resolved_anchor,
                        anchor_root_fingerprint=anchor_fingerprint,
                        remote=None,
                    )
                )
            except (ConfigError, OSError, UnicodeError) as exc:
                reason = str(exc) if isinstance(exc, ConfigError) else type(exc).__name__
                print(f'{tool}: cannot plan config ({reason}); existing config preserved', file=sys.stderr)
                failed = True
        plans = rebuilt
    if failed:
        print('No files written. Resolve conflicting or invalid configs before retrying.', file=sys.stderr)
    for item in plans:
        print(f'{item.tool}: {item.path} [{item.mode}] {item.note}')
        docs_url = COPILOT_DOCS if args.remote and item.tool == 'copilot' else DOCS[item.tool]
        print(f'  docs: {docs_url}')
        if item.before == item.after:
            print('  already connected; unchanged')
            continue
        print(_diff(item.before, item.after))
        if args.write and not failed:
            try:
                backup = _write(item)
                if backup is None:
                    print('  written (new file)')
                else:
                    print(f'  written; backup: {backup}')
            except (ConfigError, OSError) as exc:
                print(f'{item.tool}: write failed ({type(exc).__name__}); rerun to inspect remaining changes', file=sys.stderr)
                raise SystemExit(1) from exc
    if not args.write:
        if args.remote:
            print('Dry run. Use --write to apply. Supply each tool\'s named variable at launch through your secret manager; connect never reads its value.')
        else:
            if pending_init:
                print('Store does not exist yet; --write will initialize its chain_id and derive HEARTWOOD_ANCHOR_ROOT_FINGERPRINT.')
            print('Dry run. Use --write to apply. Supply the existing custody root to each tool at launch; connect never writes the custody root to configs.')
    if failed:
        raise SystemExit(1)
