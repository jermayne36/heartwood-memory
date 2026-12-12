"""Config changes are exercised only against disposable homes."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from heartwood.connect import (  # noqa: E402
    ANCHOR_FINGERPRINT_VARIABLE,
    ANCHOR_PATH_VARIABLE,
    KEY_ID_VARIABLE,
    ROOT_VARIABLE,
    TOOLS,
    _diff,
    _installed,
    _version_major,
    _write,
    main,
    plan,
)
from heartwood.connect.anchor import anchor_fingerprint_for_store  # noqa: E402
from heartwood.connect.formats import ConfigError, merge_json, merge_toml, merge_yaml  # noqa: E402
from heartwood.key_custody import root_to_b64  # noqa: E402

TEST_KEY_ID = 'local-root-v1'
TEST_ROOT_B64 = root_to_b64(bytes([41]) * 32)
EXPLICIT_FINGERPRINT = 'sha256:' + 'a' * 64


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv('HOME', str(tmp_path))
    monkeypatch.setenv(ROOT_VARIABLE, TEST_ROOT_B64)
    for name in (
        'CODEX_HOME',
        'COPILOT_HOME',
        'XDG_CONFIG_HOME',
        'HERMES_HOME',
        KEY_ID_VARIABLE,
        ANCHOR_PATH_VARIABLE,
        ANCHOR_FINGERPRINT_VARIABLE,
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr('heartwood.connect._installed', lambda *args: True)
    monkeypatch.setattr('heartwood.connect._version_major', lambda *args: 1)
    monkeypatch.setattr('heartwood.connect.shutil.which', lambda *args: '/bin/true')
    return tmp_path


@pytest.mark.parametrize('tool', TOOLS)
@pytest.mark.parametrize('scoped', [False, True])
def test_dry_run_write_backup_idempotence(home, capsys, tool, scoped):
    project = home / 'project' if scoped else None
    if project:
        project.mkdir()
    db = home / 'shared.sqlite'
    expected_anchor = (home / 'audit-anchors.jsonl').resolve()
    args = ['--tools', tool, '--db', str(db), '--tenant', 'tenant:shared', '--key-id', TEST_KEY_ID]
    if project:
        args += ['--project', str(project)]
    main(args)
    first = capsys.readouterr().out
    assert 'Dry run' in first
    assert TEST_KEY_ID in first
    assert str(expected_anchor) in first
    assert ANCHOR_PATH_VARIABLE in first
    assert ANCHOR_FINGERPRINT_VARIABLE in first
    assert TEST_ROOT_B64 not in first
    assert '  + ' in first and '\\n' not in first
    assert not db.exists()
    main([*args, '--write'])
    written_out = capsys.readouterr().out
    assert 'written (new file)' in written_out
    assert 'written; backup:' not in written_out
    assert '.heartwood-backup-' not in written_out
    assert TEST_ROOT_B64 not in written_out
    assert db.exists()
    expected_fp = anchor_fingerprint_for_store(
        db, expected_anchor, key_id=TEST_KEY_ID, init_store=False
    )['verification_root_fingerprint']
    item = plan(tool, db, 'tenant:shared', home, project, key_id=TEST_KEY_ID)
    assert item.path.read_text() == item.after
    assert TEST_KEY_ID in item.after
    assert str(expected_anchor) in item.after
    assert expected_fp in item.after
    assert TEST_ROOT_B64 not in item.after
    backups = list(item.path.parent.glob(item.path.name + '.heartwood-backup-*'))
    assert backups == []
    assert item.path.stat().st_mode & 0o777 == 0o600
    main([*args, '--write'])
    assert list(item.path.parent.glob(item.path.name + '.heartwood-backup-*')) == []
    assert 'already connected' in capsys.readouterr().out


def test_bare_tenant_is_normalized_in_preview_and_written_configs(home, capsys):
    db = home / 'shared.sqlite'
    expected_anchor = (home / 'audit-anchors.jsonl').resolve()
    args = ['--tools', 'claude-code,codex', '--db', str(db), '--tenant', 'laptop', '--key-id', TEST_KEY_ID]
    main(args)
    preview = capsys.readouterr().out
    assert "Normalized --tenant 'laptop' to 'tenant:laptop'." in preview
    assert '"HEARTWOOD_TENANT": "tenant:laptop"' in preview
    assert 'HEARTWOOD_TENANT = "tenant:laptop"' in preview
    assert f'"HEARTWOOD_ANCHOR_PATH": "{expected_anchor}"' in preview
    assert f'HEARTWOOD_ANCHOR_PATH = "{expected_anchor}"' in preview
    main([*args, '--write'])
    expected_fp = anchor_fingerprint_for_store(
        db, expected_anchor, key_id=TEST_KEY_ID, init_store=False
    )['verification_root_fingerprint']
    claude_env = json.loads((home / '.claude.json').read_text())['mcpServers']['heartwood']['env']
    codex_cfg = tomllib.loads((home / '.codex/config.toml').read_text())['mcp_servers']['heartwood']
    assert claude_env['HEARTWOOD_TENANT'] == 'tenant:laptop'
    assert claude_env[KEY_ID_VARIABLE] == TEST_KEY_ID
    assert claude_env[ANCHOR_PATH_VARIABLE] == str(expected_anchor)
    assert claude_env[ANCHOR_FINGERPRINT_VARIABLE] == expected_fp
    assert codex_cfg['env']['HEARTWOOD_TENANT'] == 'tenant:laptop'
    assert codex_cfg['env'][KEY_ID_VARIABLE] == TEST_KEY_ID
    assert codex_cfg['env'][ANCHOR_PATH_VARIABLE] == str(expected_anchor)
    assert codex_cfg['env'][ANCHOR_FINGERPRINT_VARIABLE] == expected_fp
    assert codex_cfg['env_vars'] == [ROOT_VARIABLE, ANCHOR_PATH_VARIABLE, ANCHOR_FINGERPRINT_VARIABLE]


def test_key_id_required_and_env_fallback(home, monkeypatch, capsys):
    db = home / 'shared.sqlite'
    with pytest.raises(SystemExit) as missing:
        main(['--tools', 'codex', '--db', str(db), '--tenant', 'laptop', '--write'])
    assert missing.value.code == 2
    err = capsys.readouterr().err
    assert '--key-id' in err and KEY_ID_VARIABLE in err
    assert not (home / '.codex').exists()

    monkeypatch.setenv(KEY_ID_VARIABLE, 'env-shell-v1')
    main(['--tools', 'codex', '--db', str(db), '--tenant', 'laptop', '--write'])
    codex_env = tomllib.loads((home / '.codex/config.toml').read_text())['mcp_servers']['heartwood']['env']
    assert codex_env[KEY_ID_VARIABLE] == 'env-shell-v1'

    # Explicit empty --key-id refuses instead of falling back to the environment.
    with pytest.raises(SystemExit) as blank:
        main(['--tools', 'claude-code', '--db', str(db), '--tenant', 'laptop', '--key-id', '   '])
    assert blank.value.code == 2


@pytest.mark.parametrize(
    'bad_key_id',
    ['${HEARTWOOD_KEY_CUSTODY_ROOT_B64}', '{env:HEARTWOOD_KEY_CUSTODY_ROOT_B64}', '$SENTINEL_VAR'],
)
def test_key_id_rejects_variable_expansion_characters(home, capsys, bad_key_id):
    db = home / 'shared.sqlite'
    with pytest.raises(SystemExit) as exited:
        main(['--tools', 'claude-code', '--db', str(db), '--tenant', 'laptop', '--key-id', bad_key_id, '--write'])
    assert exited.value.code == 2
    output = capsys.readouterr()
    assert 'variable-expansion' in output.err
    assert bad_key_id not in output.err + output.out
    assert not (home / '.claude.json').exists()


@pytest.mark.parametrize('bad_tenant', ['', '   ', 'tenant:', ':laptop', 'bad\ntenant'])
def test_invalid_tenant_refused(home, bad_tenant):
    with pytest.raises(SystemExit) as error:
        main(['--tools', 'codex', '--db', str(home / 'shared.sqlite'), '--tenant', bad_tenant, '--key-id', TEST_KEY_ID])
    assert error.value.code == 2


def test_vscode_alias_targets_copilot_user_config_with_clear_note(home, capsys):
    project = home / 'project'
    project.mkdir()
    db = home / 'shared.sqlite'
    main(['--tools', 'vscode,copilot', '--db', str(db), '--tenant', 'laptop', '--key-id', TEST_KEY_ID, '--project', str(project), '--write'])
    output = capsys.readouterr().out
    assert output.count('written (new file)') == 1
    assert 'written; backup:' not in output
    assert '.heartwood-backup-' not in output
    assert 'Copilot CLI / VS Code Copilot harness (not legacy VS Code profile mcp.json)' in output
    assert not (project / '.vscode').exists()
    assert list((home / '.copilot').glob('*.heartwood-backup-*')) == []
    cfg = json.loads((home / '.copilot/mcp-config.json').read_text())['mcpServers']['heartwood']
    assert cfg['env']['HEARTWOOD_MCP_PRINCIPAL_ID'] == 'agent:copilot'
    assert cfg['env']['HEARTWOOD_TENANT'] == 'tenant:laptop'
    assert cfg['env'][KEY_ID_VARIABLE] == TEST_KEY_ID
    assert cfg['tools'] == ['*']


def test_cursor_detection_ignores_leftover_mcp_json_and_generic_agent(tmp_path, monkeypatch):
    monkeypatch.setattr('heartwood.connect.shutil.which', lambda name: '/usr/bin/agent' if name == 'agent' else None)
    cursor_dir = tmp_path / '.cursor'
    cursor_dir.mkdir()
    (cursor_dir / 'mcp.json').write_text('{"mcpServers":{}}\n')
    assert _installed('cursor', tmp_path) is False

    (cursor_dir / 'extensions').mkdir()
    assert _installed('cursor', tmp_path) is True

    other = tmp_path / 'other-home'
    other.mkdir()
    assert _installed('cursor', other) is False
    monkeypatch.setattr('heartwood.connect.shutil.which', lambda name: '/usr/local/bin/cursor' if name == 'cursor' else None)
    assert _installed('cursor', other) is True


def test_help_documents_comma_separated_tools_and_key_id(capsys):
    with pytest.raises(SystemExit) as exited:
        main(['--help'])
    assert exited.value.code == 0
    help_text = capsys.readouterr().out
    assert 'comma-separated' in help_text
    assert '--key-id' in help_text
    assert 'vscode -> copilot' in help_text
    assert 'antigravity' in help_text
    assert 'agy -> antigravity' in help_text


def test_jsonc_preserves_unrelated_bytes_and_diff_does_not_echo_them():
    before = '{"token":"private-unrelated", // comment\n "mcpServers": {"other": {"env":{"TOKEN":"keep"}},},}\n'
    after = merge_json(before, ('mcpServers', 'heartwood'), {'command': 'heartwood-memory'})
    assert '"token":"private-unrelated", // comment' in after
    assert '"other": {"env":{"TOKEN":"keep"}}' in after
    diff = _diff(before, after)
    assert 'private-unrelated' not in diff and 'TOKEN' not in diff
    assert '@@ line ' in diff and '  + ' in diff and '\\n' not in diff
    assert merge_json(after, ('mcpServers', 'heartwood'), {'command': 'heartwood-memory'}) == after


def test_compact_single_line_json_diff_is_readable_and_secret_free():
    before = '{"token":"secret-inline-99","mcpServers":{"other":{"env":{"API_KEY":"secret-two"}}}}\n'
    after = merge_json(before, ('mcpServers', 'heartwood'), {'command': 'heartwood-memory', 'env': {'HEARTWOOD_TENANT': 'tenant:laptop'}})
    diff = _diff(before, after)
    assert 'secret-inline-99' not in diff and 'secret-two' not in diff and 'API_KEY' not in diff
    assert '"heartwood": {' in diff
    assert '"HEARTWOOD_TENANT": "tenant:laptop"' in diff
    assert '  + ' in diff and '\\n' not in diff


@pytest.mark.parametrize('before', ['{"mcpServers":false}', '{"mcpServers":{},"mcpServers":{}}', '{broken', '[]'])
def test_invalid_json_positive_control(before):
    with pytest.raises(ConfigError):
        merge_json(before, ('mcpServers', 'heartwood'), {})


def test_toml_keeps_other_tables_and_comments():
    before = '# keep\n[mcp_servers.other]\ncommand = "other"\n[preferences]\nx = 3\n'
    entry = {'command': 'python', 'env_vars': ['ROOT'], 'env': {'DB': '/tmp/test.sqlite'}}
    after = merge_toml(before, entry)
    assert after.startswith(before)
    assert tomllib.loads(after)['mcp_servers']['other'] == {'command': 'other'}
    assert merge_toml(after, entry) == after


@pytest.mark.parametrize('before', ['# comment\nmodel: abc\n', 'model: abc\nmcp_servers:\n  other:\n    command: other\n# keep\nnext: yes\n', 'mcp_servers: {}\nmodel: abc\n'])
def test_yaml_preserves_other_settings(before):
    yaml = pytest.importorskip('yaml')
    entry = {'command': 'python', 'env': {'ROOT': '${ROOT}'}}
    after = merge_yaml(before, entry)
    assert yaml.safe_load(after)['mcp_servers']['heartwood'] == entry
    assert 'model: abc' in after
    assert merge_yaml(after, entry) == after
    if '# keep' in before:
        assert '# keep' in after


def test_conflict_aborts_all_writes(home, capsys):
    target = home / '.claude.json'
    target.write_text('{"mcpServers":{"heartwood":{"env":{"ROOT":"secret-sentinel-7c9"}}}}')
    db = home / 'shared.sqlite'
    with pytest.raises(SystemExit):
        main(['--db', str(db), '--tenant', 'test', '--key-id', TEST_KEY_ID, '--write'])
    assert not (home / '.codex').exists()
    assert not db.exists()
    assert 'secret-sentinel-7c9' not in capsys.readouterr().out
    assert not list(home.glob('**/*backup*'))


def test_config_change_between_plan_and_write_is_preserved(home):
    item = plan('codex', home / 'store', 'test', home, None, key_id=TEST_KEY_ID, anchor_root_fingerprint=EXPLICIT_FINGERPRINT)
    item.path.parent.mkdir()
    item.path.write_text('model = "new"\n')
    with pytest.raises(ConfigError):
        _write(item)
    assert item.path.read_text() == 'model = "new"\n'


def test_backup_of_existing_config_is_exact(home):
    target = home / '.claude.json'
    original = b'{"other": true}\r\n'
    target.write_bytes(original)
    item = plan('claude-code', home / 'store', 'test', home, None, key_id=TEST_KEY_ID, anchor_root_fingerprint=EXPLICIT_FINGERPRINT)
    backup = _write(item)
    assert backup.read_bytes() == original
    assert json.loads(target.read_text())['other'] is True


def test_symlink_is_refused(home):
    target = home / 'untouched'
    target.write_text('{}')
    (home / '.claude.json').symlink_to(target)
    with pytest.raises(ConfigError, match='resolved directory'):
        plan('claude-code', home / 'store', 'test', home, None, key_id=TEST_KEY_ID, anchor_root_fingerprint=EXPLICIT_FINGERPRINT)
    assert target.read_text() == '{}'


def test_explicit_fingerprint_never_reads_custody_environment_or_opens_store(home, monkeypatch):
    class NoSecretRead(dict):
        def get(self, key, default=None):
            assert key != ROOT_VARIABLE
            return super().get(key, default)

        def __getitem__(self, key):
            assert key != ROOT_VARIABLE
            return super().__getitem__(key)

    env = dict(os.environ)
    env[ROOT_VARIABLE] = 'throwaway-root-sentinel-never-read'
    env[KEY_ID_VARIABLE] = TEST_KEY_ID
    monkeypatch.setattr(os, 'environ', NoSecretRead(env))
    db = home / 'store'
    for tool in TOOLS:
        item = plan(tool, db, 'test', home, None, key_id=TEST_KEY_ID, anchor_root_fingerprint=EXPLICIT_FINGERPRINT)
        if tool == 'antigravity':
            assert ROOT_VARIABLE not in item.after
        else:
            assert ROOT_VARIABLE in item.after
        assert ANCHOR_PATH_VARIABLE in item.after
        assert EXPLICIT_FINGERPRINT in item.after
        assert 'throwaway-root-sentinel-never-read' not in item.after
    main([
        '--db', str(db), '--tenant', 'test', '--tools', 'claude-code,codex',
        '--anchor-root-fingerprint', EXPLICIT_FINGERPRINT, '--write',
    ])
    assert not db.exists()


def test_explicit_anchors_path_and_refusals(home, monkeypatch, capsys):
    db = home / 'shared.sqlite'
    custom_anchors = home / 'custom-dir' / 'my-anchors.jsonl'
    main([
        '--tools', 'claude-code,codex', '--db', str(db), '--anchors', str(custom_anchors),
        '--tenant', 'laptop', '--key-id', TEST_KEY_ID, '--write',
    ])
    expected_fp = anchor_fingerprint_for_store(
        db, custom_anchors, key_id=TEST_KEY_ID, init_store=False
    )['verification_root_fingerprint']
    claude_env = json.loads((home / '.claude.json').read_text())['mcpServers']['heartwood']['env']
    codex_cfg = tomllib.loads((home / '.codex/config.toml').read_text())['mcp_servers']['heartwood']
    assert claude_env[ANCHOR_PATH_VARIABLE] == str(custom_anchors.resolve())
    assert claude_env[ANCHOR_FINGERPRINT_VARIABLE] == expected_fp
    assert codex_cfg['env'][ANCHOR_PATH_VARIABLE] == str(custom_anchors.resolve())
    assert codex_cfg['env'][ANCHOR_FINGERPRINT_VARIABLE] == expected_fp

    # Relative --anchors and --anchors equal to --db are refused.
    for bad_anchor in (Path('relative-anchors.jsonl'), db):
        with pytest.raises(SystemExit) as exited:
            main([
                '--tools', 'claude-code', '--db', str(db), '--anchors', str(bad_anchor),
                '--tenant', 'laptop', '--key-id', TEST_KEY_ID,
            ])
        assert exited.value.code == 2

    # Pasted secret in --anchor-root-fingerprint is refused without echo.
    with pytest.raises(SystemExit) as bad_fp:
        main([
            '--tools', 'claude-code', '--db', str(db),
            '--anchor-root-fingerprint', TEST_ROOT_B64,
            '--tenant', 'laptop', '--key-id', TEST_KEY_ID,
        ])
    assert bad_fp.value.code == 2
    err_out = capsys.readouterr()
    assert 'sha256:' in err_out.err
    assert TEST_ROOT_B64 not in err_out.err + err_out.out

    # Missing custody root without --anchor-root-fingerprint fails closed and names anchor-fingerprint.
    monkeypatch.delenv(ROOT_VARIABLE, raising=False)
    fresh_db = home / 'fresh.sqlite'
    with pytest.raises(SystemExit) as missing_root:
        main(['--tools', 'claude-code', '--db', str(fresh_db), '--tenant', 'laptop', '--key-id', TEST_KEY_ID, '--write'])
    assert missing_root.value.code == 2
    err = capsys.readouterr().err
    assert 'heartwood anchor-fingerprint' in err
    assert not fresh_db.exists()


def test_version_probe_scrubs_secrets_without_reading_them(tmp_path, monkeypatch):
    probe = tmp_path / 'fake-opencode'
    probe.write_text(
        f'#!{sys.executable}\n'
        'import os\n'
        'assert "HEARTWOOD_KEY_CUSTODY_ROOT_B64" not in os.environ\n'
        'assert "HEARTWOOD_TOKEN_OPENCODE" not in os.environ\n'
        'print("2.4.1")\n'
    )
    probe.chmod(0o755)

    class NoSecretRead(dict):
        def get(self, key, default=None):
            assert key not in (ROOT_VARIABLE, 'HEARTWOOD_TOKEN_OPENCODE')
            return super().get(key, default)

        def __getitem__(self, key):
            assert key not in (ROOT_VARIABLE, 'HEARTWOOD_TOKEN_OPENCODE')
            return super().__getitem__(key)

    env = dict(os.environ)
    env[ROOT_VARIABLE] = 'never-read-root'
    env['HEARTWOOD_TOKEN_OPENCODE'] = 'never-read-token'
    monkeypatch.setattr(os, 'environ', NoSecretRead(env))
    assert _version_major(str(probe)) == 2


def test_opencode_v2_and_existing_jsonc(home, monkeypatch):
    monkeypatch.setattr('heartwood.connect._version_major', lambda *args: 2)
    path = home / '.config/opencode/opencode.jsonc'
    path.parent.mkdir(parents=True)
    path.write_text('{ // keep\n "mcp": {"servers": {}},\n}\n')
    item = plan('opencode', home / 'store', 'test', home, None, key_id=TEST_KEY_ID, anchor_root_fingerprint=EXPLICIT_FINGERPRINT)
    assert item.path == path
    assert '"disabled"' not in item.after and '"enabled"' not in item.after
    assert '"heartwood"' in item.after
    assert EXPLICIT_FINGERPRINT in item.after


def test_cli_is_dependency_light_and_detects_only_installed_tools(tmp_path):
    root = Path(__file__).resolve().parents[1]
    (tmp_path / '.codex').mkdir()
    (tmp_path / '.cursor').mkdir()
    (tmp_path / '.cursor/mcp.json').write_text('{"mcpServers":{}}\n')
    env = {'HOME': str(tmp_path), 'PATH': '', 'PYTHONPATH': str(root), ROOT_VARIABLE: TEST_ROOT_B64}
    done = subprocess.run(
        [sys.executable, '-m', 'heartwood.entrypoint', 'connect', '--db', str(tmp_path / 'store'), '--tenant', 'test', '--key-id', TEST_KEY_ID],
        env=env,
        text=True,
        capture_output=True,
    )
    assert done.returncode == 0, done.stderr
    assert 'codex:' in done.stdout and '[write]' in done.stdout
    assert 'HEARTWOOD_TENANT = "tenant:test"' in done.stdout
    assert f'HEARTWOOD_KEY_CUSTODY_KEY_ID = "{TEST_KEY_ID}"' in done.stdout
    assert f'HEARTWOOD_ANCHOR_PATH = "{(tmp_path / "audit-anchors.jsonl").resolve()}"' in done.stdout
    assert ANCHOR_FINGERPRINT_VARIABLE in done.stdout
    assert TEST_ROOT_B64 not in done.stdout + done.stderr
    assert 'claude-code: not detected' in done.stdout
    assert 'cursor: not detected' in done.stdout
    assert 'antigravity: not detected' in done.stdout
    assert not (tmp_path / '.codex/config.toml').exists()
    assert not (tmp_path / 'store').exists()


@pytest.mark.parametrize('scoped', [False, True])
def test_antigravity_target_write_schema_alias_symlink_and_no_root_in_file(home, capsys, scoped):
    project = home / 'project' if scoped else None
    if project:
        project.mkdir()
    target = home / '.gemini/config/mcp_config.json'
    # Antigravity symlinks ~/.gemini/antigravity/mcp_config.json -> ~/.gemini/config/mcp_config.json.
    (home / '.gemini/antigravity').mkdir(parents=True)
    alias_symlink = home / '.gemini/antigravity/mcp_config.json'
    alias_symlink.symlink_to(target)
    db = home / 'shared.sqlite'
    expected_anchor = (home / 'audit-anchors.jsonl').resolve()
    args = ['--tools', 'agy,antigravity', '--db', str(db), '--tenant', 'laptop', '--key-id', TEST_KEY_ID]
    if project:
        args += ['--project', str(project)]
    main(args)
    preview = capsys.readouterr().out
    assert str(target) in preview
    assert 'https://antigravity.google/docs/mcp' in preview
    assert '"disabled": false' in preview
    assert '"HEARTWOOD_MCP_PRINCIPAL_ID": "agent:antigravity"' in preview
    assert ROOT_VARIABLE not in preview.split('Dry run.')[0] or 'inherits HEARTWOOD_KEY_CUSTODY_ROOT_B64' in preview
    assert TEST_ROOT_B64 not in preview
    assert not target.exists() and not db.exists()

    main([*args, '--write'])
    written = capsys.readouterr().out
    assert written.count('written (new file)') == 1
    assert 'written; backup:' not in written
    assert '.heartwood-backup-' not in written
    assert TEST_ROOT_B64 not in written
    assert target.is_file()
    assert target.stat().st_mode & 0o777 == 0o600
    assert alias_symlink.is_symlink() and alias_symlink.resolve() == target.resolve()
    assert list(target.parent.glob(target.name + '.heartwood-backup-*')) == []
    assert not (home / '.gemini/settings.json').exists()
    if project:
        assert not (project / '.agents/mcp_config.json').exists()

    expected_fp = anchor_fingerprint_for_store(
        db, expected_anchor, key_id=TEST_KEY_ID, init_store=False
    )['verification_root_fingerprint']
    cfg = json.loads(target.read_text())['mcpServers']['heartwood']
    assert cfg['command'] == sys.executable
    assert cfg['args'] == ['-m', 'heartwood.adapters.mcp_server']
    assert cfg['disabled'] is False
    assert 'type' not in cfg
    assert cfg['env'] == {
        'HEARTWOOD_DB_PATH': str(db.resolve()),
        'HEARTWOOD_TENANT': 'tenant:laptop',
        KEY_ID_VARIABLE: TEST_KEY_ID,
        ANCHOR_PATH_VARIABLE: str(expected_anchor),
        ANCHOR_FINGERPRINT_VARIABLE: expected_fp,
        'HEARTWOOD_MCP_PRINCIPAL_ID': 'agent:antigravity',
        'HEARTWOOD_MCP_ALLOWED_TOOLS': 'recall,remember,health',
    }
    assert ROOT_VARIABLE not in cfg['env']
    assert TEST_ROOT_B64 not in target.read_text()

    main([*args, '--write'])
    assert 'already connected; unchanged' in capsys.readouterr().out
    assert list(target.parent.glob(target.name + '.heartwood-backup-*')) == []


def test_antigravity_existing_config_backup_and_conflict_preservation(home, capsys):
    target = home / '.gemini/config/mcp_config.json'
    target.parent.mkdir(parents=True)
    before = '{"mcpServers":{"other":{"command":"other-tool","disabled":false}}}\n'
    target.write_text(before)
    db = home / 'shared.sqlite'
    main(['--tools', 'antigravity', '--db', str(db), '--tenant', 'laptop', '--key-id', TEST_KEY_ID, '--write'])
    out = capsys.readouterr().out
    assert 'written; backup:' in out
    backups = list(target.parent.glob(target.name + '.heartwood-backup-*'))
    assert len(backups) == 1
    assert backups[0].read_text() == before
    assert backups[0].stat().st_mode & 0o777 == 0o600
    parsed = json.loads(target.read_text())['mcpServers']
    assert parsed['other'] == {'command': 'other-tool', 'disabled': False}
    assert parsed['heartwood']['disabled'] is False
    assert parsed['heartwood']['env']['HEARTWOOD_MCP_PRINCIPAL_ID'] == 'agent:antigravity'

    # Conflicting existing heartwood entry aborts cleanly without echoing existing values or adding a backup.
    conflict_before = '{"mcpServers":{"heartwood":{"command":"sentinel-existing-agy","disabled":false}}}\n'
    target.write_text(conflict_before)
    with pytest.raises(SystemExit) as exited:
        main(['--tools', 'agy', '--db', str(db), '--tenant', 'laptop', '--key-id', TEST_KEY_ID, '--write'])
    assert exited.value.code == 1
    captured = capsys.readouterr()
    assert 'sentinel-existing-agy' not in captured.out + captured.err
    assert target.read_text() == conflict_before
    assert len(list(target.parent.glob(target.name + '.heartwood-backup-*'))) == 1


def test_antigravity_detected_only_by_agy_binary_and_gemini_unchanged(tmp_path, monkeypatch):
    home = tmp_path.resolve() / 'home'
    home.mkdir()
    monkeypatch.setattr('heartwood.connect.shutil.which', lambda name: None)
    (home / '.gemini/config').mkdir(parents=True)
    # ~/.gemini and ~/.gemini/config alone must NOT trigger antigravity, while gemini remains detected.
    assert _installed('antigravity', home) is False
    assert _installed('agy', home) is False
    assert _installed('gemini', home) is True
    assert plan('gemini', home / 'store.sqlite', 'laptop', home, None, key_id=TEST_KEY_ID, anchor_root_fingerprint=EXPLICIT_FINGERPRINT).path == home / '.gemini/settings.json'

    # Subprocess with a stub agy binary on PATH writes ~/.gemini/config/mcp_config.json without touching gemini.
    fresh_home = tmp_path.resolve() / 'fresh-home'
    fresh_home.mkdir()
    bin_dir = tmp_path.resolve() / 'bin'
    bin_dir.mkdir()
    stub_agy = bin_dir / 'agy'
    stub_agy.write_text('#!/bin/sh\necho 1.5.30\n')
    stub_agy.chmod(0o755)
    root = Path(__file__).resolve().parents[1]
    db = fresh_home / 'shared.sqlite'
    env = {
        'HOME': str(fresh_home),
        'PATH': str(bin_dir),
        'PYTHONPATH': str(root),
        ROOT_VARIABLE: TEST_ROOT_B64,
    }
    done = subprocess.run(
        [sys.executable, '-m', 'heartwood.entrypoint', 'connect', '--db', str(db), '--tenant', 'laptop', '--key-id', TEST_KEY_ID, '--write'],
        env=env,
        text=True,
        capture_output=True,
    )
    assert done.returncode == 0, done.stderr
    assert 'antigravity:' in done.stdout and 'written (new file)' in done.stdout
    assert 'written; backup:' not in done.stdout
    assert '.heartwood-backup-' not in done.stdout
    assert 'gemini: not detected' in done.stdout
    assert TEST_ROOT_B64 not in done.stdout + done.stderr
    cfg_path = fresh_home / '.gemini/config/mcp_config.json'
    assert cfg_path.is_file()
    assert not (fresh_home / '.gemini/settings.json').exists()
    assert list(cfg_path.parent.glob('*.heartwood-backup-*')) == []
    cfg = json.loads(cfg_path.read_text())['mcpServers']['heartwood']
    assert cfg['disabled'] is False
    assert cfg['env']['HEARTWOOD_MCP_PRINCIPAL_ID'] == 'agent:antigravity'
    assert cfg['env']['HEARTWOOD_TENANT'] == 'tenant:laptop'
    assert cfg['env'][KEY_ID_VARIABLE] == TEST_KEY_ID
    assert ROOT_VARIABLE not in cfg['env']


def test_first_time_hermes_connect_leaves_no_backup_and_existing_file_backs_up(home, capsys):
    yaml = pytest.importorskip('yaml')
    db = home / 'shared.sqlite'
    hermes_cfg = home / '.hermes/config.yaml'
    assert not hermes_cfg.exists()
    main(['--tools', 'hermes', '--db', str(db), '--tenant', 'laptop', '--key-id', TEST_KEY_ID, '--write'])
    first_out = capsys.readouterr().out
    assert 'written (new file)' in first_out
    assert 'written; backup:' not in first_out
    assert '.heartwood-backup-' not in first_out
    assert hermes_cfg.is_file()
    assert hermes_cfg.stat().st_mode & 0o777 == 0o600
    assert list(hermes_cfg.parent.glob('*.heartwood-backup-*')) == []
    parsed = yaml.safe_load(hermes_cfg.read_text())['mcp_servers']['heartwood']
    assert parsed['env']['HEARTWOOD_MCP_PRINCIPAL_ID'] == 'agent:hermes'

    # Existing Hermes config DOES create an exact-bytes 0600 backup and reports it.
    existing_bytes = b'model: gpt-5\n'
    hermes_cfg.write_bytes(existing_bytes)
    main(['--tools', 'hermes', '--db', str(db), '--tenant', 'laptop', '--key-id', TEST_KEY_ID, '--write'])
    second_out = capsys.readouterr().out
    assert 'written; backup:' in second_out
    backups = list(hermes_cfg.parent.glob(hermes_cfg.name + '.heartwood-backup-*'))
    assert len(backups) == 1
    assert backups[0].read_bytes() == existing_bytes
    assert backups[0].stat().st_mode & 0o777 == 0o600
    assert 'model: gpt-5' in hermes_cfg.read_text()

    # Race check: if a 0-byte file appears after planning against a missing path, _write refuses.
    other_home = home / 'race-home'
    other_home.mkdir()
    item = plan('hermes', db, 'laptop', other_home, None, key_id=TEST_KEY_ID, anchor_root_fingerprint=EXPLICIT_FINGERPRINT)
    assert item.existed is False
    item.path.parent.mkdir(parents=True)
    item.path.write_bytes(b'')
    with pytest.raises(ConfigError, match='changed after planning'):
        _write(item)
    assert list(item.path.parent.glob('*.heartwood-backup-*')) == []


def test_install_docs_document_keychain_stdin_keyring_and_tool_versions():
    root = Path(__file__).resolve().parents[1]
    connect_doc = (root / 'docs/integrations/connect.md').read_text(encoding='utf-8')
    custody_doc = (root / 'docs/security/key-custody.md').read_text(encoding='utf-8')
    mcp_doc = (root / 'docs/integrations/mcp-quickstart.md').read_text(encoding='utf-8')
    two_writer_doc = (root / 'docs/integrations/one-memory-claude-code-and-codex.md').read_text(encoding='utf-8')
    codex_doc = (root / 'docs/integrations/codex-quickstart.md').read_text(encoding='utf-8')
    platform_doc = (root / 'docs/platform-support.md').read_text(encoding='utf-8')

    for text in (connect_doc, custody_doc):
        assert 'security -i' in text
        assert 'keyring' in text
        assert 'never' in text.lower() and 'security add-generic-password -w "$(...)"' in text
        assert 'security add-generic-password -w "$(' not in text.replace('security add-generic-password -w "$(...)"', '')

    assert '0.177' in connect_doc and '0.177' in two_writer_doc and '0.177' in codex_doc
    assert 'install.sh' in connect_doc and 'Python 3.14' in connect_doc
    assert 'install.sh' in platform_doc and 'Python 3.14' in platform_doc
    assert 'antigravity' in connect_doc and '~/.gemini/config/mcp_config.json' in connect_doc
    assert 'agy --dangerously-skip-permissions -p' in connect_doc
    assert 'agy --dangerously-skip-permissions -p' in mcp_doc
    assert 'without writing or reporting a backup' in connect_doc
