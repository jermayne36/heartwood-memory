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
from heartwood.connect import TOOLS, _diff, main, plan, _write  # noqa: E402
from heartwood.connect.formats import ConfigError, merge_json, merge_toml, merge_yaml  # noqa: E402


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv('HOME', str(tmp_path))
    for name in ('CODEX_HOME', 'COPILOT_HOME', 'XDG_CONFIG_HOME', 'HERMES_HOME'):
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
    args = ['--tools', tool, '--db', str(db), '--tenant', 'tenant:shared']
    if project:
        args += ['--project', str(project)]
    main(args)
    first = capsys.readouterr().out
    assert 'Dry run' in first
    assert not db.exists()
    item = plan(tool, db, 'tenant:shared', home, project)
    assert not item.path.exists()
    main([*args, '--write'])
    assert item.path.read_text() == item.after
    backups = list(item.path.parent.glob(item.path.name + '.heartwood-backup-*'))
    assert len(backups) == 1 and backups[0].read_bytes() == b''
    assert item.path.stat().st_mode & 0o777 == 0o600
    main([*args, '--write'])
    assert len(list(item.path.parent.glob(item.path.name + '.heartwood-backup-*'))) == 1
    assert 'already connected' in capsys.readouterr().out
    assert not db.exists()


def test_jsonc_preserves_unrelated_bytes_and_diff_does_not_echo_them():
    before = '{"token":"private-unrelated", // comment\n "mcpServers": {"other": {"env":{"TOKEN":"keep"}},},}\n'
    after = merge_json(before, ('mcpServers', 'heartwood'), {'command': 'heartwood-memory'})
    assert '"token":"private-unrelated", // comment' in after
    assert '"other": {"env":{"TOKEN":"keep"}}' in after
    diff = _diff(before, after)
    assert 'private-unrelated' not in diff and 'TOKEN' not in diff
    assert merge_json(after, ('mcpServers', 'heartwood'), {'command': 'heartwood-memory'}) == after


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
    with pytest.raises(SystemExit):
        main(['--db', str(home / 'shared.sqlite'), '--tenant', 'test', '--write'])
    assert not (home / '.codex').exists()
    assert 'secret-sentinel-7c9' not in capsys.readouterr().out
    assert not list(home.glob('**/*backup*'))


def test_config_change_between_plan_and_write_is_preserved(home):
    item = plan('codex', home / 'store', 'test', home, None)
    item.path.parent.mkdir()
    item.path.write_text('model = "new"\n')
    with pytest.raises(ConfigError):
        _write(item)
    assert item.path.read_text() == 'model = "new"\n'


def test_backup_of_existing_config_is_exact(home):
    target = home / '.claude.json'
    original = b'{"other": true}\r\n'
    target.write_bytes(original)
    item = plan('claude-code', home / 'store', 'test', home, None)
    backup = _write(item)
    assert backup.read_bytes() == original
    assert json.loads(target.read_text())['other'] is True


def test_symlink_is_refused(home):
    target = home / 'untouched'
    target.write_text('{}')
    (home / '.claude.json').symlink_to(target)
    with pytest.raises(ConfigError):
        plan('claude-code', home / 'store', 'test', home, None)
    assert target.read_text() == '{}'


def test_custody_environment_is_never_read(home, monkeypatch):
    class NoSecretRead(dict):
        def get(self, key, default=None):
            assert key != 'HEARTWOOD_KEY_CUSTODY_ROOT_B64'
            return super().get(key, default)
        def __getitem__(self, key):
            assert key != 'HEARTWOOD_KEY_CUSTODY_ROOT_B64'
            return super().__getitem__(key)
    monkeypatch.setattr(os, 'environ', NoSecretRead(os.environ))
    for tool in TOOLS:
        item = plan(tool, home / 'store', 'test', home, None)
        assert 'HEARTWOOD_KEY_CUSTODY_ROOT_B64' in item.after


def test_opencode_v2_and_existing_jsonc(home, monkeypatch):
    monkeypatch.setattr('heartwood.connect._version_major', lambda *args: 2)
    path = home / '.config/opencode/opencode.jsonc'
    path.parent.mkdir(parents=True)
    path.write_text('{ // keep\n "mcp": {"servers": {}},\n}\n')
    item = plan('opencode', home / 'store', 'test', home, None)
    assert item.path == path
    assert '"disabled"' not in item.after and '"enabled"' not in item.after
    assert '"heartwood"' in item.after


def test_cli_is_dependency_light_and_detects_only_installed_tools(tmp_path):
    root = Path(__file__).resolve().parents[1]
    (tmp_path / '.codex').mkdir()
    env = {'HOME': str(tmp_path), 'PATH': '', 'PYTHONPATH': str(root)}
    done = subprocess.run([sys.executable, '-m', 'heartwood.entrypoint', 'connect', '--db', str(tmp_path / 'store'), '--tenant', 'test'], env=env, text=True, capture_output=True)
    assert done.returncode == 0, done.stderr
    assert 'codex:' in done.stdout and '[write]' in done.stdout
    assert 'claude-code: not detected' in done.stdout
    assert not (tmp_path / '.codex/config.toml').exists()
