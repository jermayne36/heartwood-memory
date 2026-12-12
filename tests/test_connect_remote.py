"""Remote setup writes only references in disposable user homes."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from heartwood.connect import main, plan  # noqa: E402
from heartwood.connect.remote import VARIABLES  # noqa: E402

URL = 'https://memory.example.com/mcp'
GOLDEN = {
    'claude-code': {'type': 'http', 'url': URL, 'headers': {'Authorization': 'Bearer ${HEARTWOOD_TOKEN_CLAUDE_CODE}'}},
    'codex': {'url': URL, 'bearer_token_env_var': 'HEARTWOOD_TOKEN_CODEX'},
    'cursor': {'url': URL, 'headers': {'Authorization': 'Bearer ${env:HEARTWOOD_TOKEN_CURSOR}'}},
    'copilot': {'type': 'http', 'url': URL, 'headers': {'Authorization': 'Bearer ${HEARTWOOD_TOKEN_COPILOT}'}, 'tools': ['*']},
    'gemini': {'httpUrl': URL, 'headers': {'Authorization': 'Bearer ${HEARTWOOD_TOKEN_GEMINI}'}},
    'opencode': {'type': 'remote', 'url': URL, 'oauth': False, 'headers': {'Authorization': 'Bearer {env:HEARTWOOD_TOKEN_OPENCODE}'}, 'enabled': True},
    'hermes': {'url': URL, 'headers': {'Authorization': 'Bearer ${HEARTWOOD_TOKEN_HERMES}'}},
}
PATHS = {'claude-code': '.claude.json', 'codex': '.codex/config.toml', 'cursor': '.cursor/mcp.json', 'copilot': '.copilot/mcp-config.json', 'gemini': '.gemini/settings.json', 'opencode': '.config/opencode/opencode.json', 'hermes': '.hermes/config.yaml'}


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv('HOME', str(tmp_path))
    for name in ('CODEX_HOME', 'COPILOT_HOME', 'XDG_CONFIG_HOME', 'HERMES_HOME'):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr('heartwood.connect._installed', lambda *args: True)
    monkeypatch.setattr('heartwood.connect._version_major', lambda *args: 1)
    monkeypatch.setattr('heartwood.connect.shutil.which', lambda *args: '/bin/true')
    monkeypatch.setattr(socket, 'create_connection', lambda *a, **k: pytest.fail('network request'))
    return tmp_path


@pytest.mark.parametrize('tool', GOLDEN)
def test_golden_config_preview_backup_idempotence(home, capsys, tool):
    args = ['--remote', URL, '--tools', tool]
    main(args)
    preview = capsys.readouterr().out
    assert VARIABLES[tool] in preview and URL in preview
    assert 'Dry run' in preview
    path = home / PATHS[tool]
    assert not path.exists()
    main([*args, '--write'])
    written = capsys.readouterr().out
    assert 'written (new file)' in written
    assert 'written; backup:' not in written
    assert '.heartwood-backup-' not in written
    text = path.read_text()
    if tool == 'codex':
        assert text == '[mcp_servers.heartwood]\nurl = "https://memory.example.com/mcp"\nbearer_token_env_var = "HEARTWOOD_TOKEN_CODEX"\n'
        parsed = tomllib.loads(text)['mcp_servers']['heartwood']
    elif tool == 'hermes':
        parsed = pytest.importorskip('yaml').safe_load(text)['mcp_servers']['heartwood']
    elif tool == 'opencode':
        parsed = json.loads(text)['mcp']['heartwood']
    else:
        parsed = json.loads(text)['mcpServers']['heartwood']
    assert parsed == GOLDEN[tool]
    assert path.stat().st_mode & 0o777 == 0o600
    assert list(path.parent.glob(path.name + '.heartwood-backup-*')) == []
    main([*args, '--write'])
    assert 'already connected; unchanged' in capsys.readouterr().out
    assert list(path.parent.glob(path.name + '.heartwood-backup-*')) == []
    assert path.read_text() == text
    assert all(value not in text for value in ('HEARTWOOD_DB_PATH', 'HEARTWOOD_TENANT', 'HEARTWOOD_MCP_PRINCIPAL_ID', 'HEARTWOOD_KEY_CUSTODY_ROOT_B64'))


@pytest.mark.parametrize('url', [
    'http://memory.example.com/mcp', 'ftp://localhost/mcp', 'https:///mcp',
    'https://user@memory.example.com/mcp', 'https://user:password@memory.example.com/mcp',
    URL + '?token=not-a-real-secret', URL + '?', URL + '#fragment',
    'https://memory.example.com:invalid/mcp', 'https://memory.example.com:0/mcp',
    'http://localhost.example.com/mcp', 'http://127.0.0.1.example.com/mcp',
    'https://memory.example.com/\nprivate', 'https://memory.example.com\\@localhost/mcp',
    'https://memory.example.com/${HOME}/mcp', 'https://${HOST}/mcp',
    'https://memory.example.com/{env:API_KEY}/mcp',
])
def test_refusal_positive_controls(home, capsys, url):
    with pytest.raises(SystemExit) as error:
        main(['--remote', url, '--write'])
    assert error.value.code == 2
    output = capsys.readouterr()
    assert url not in output.err
    assert 'not-a-real-secret' not in output.err
    assert not list(home.iterdir())


@pytest.mark.parametrize('url', ['http://127.0.0.1:8756/mcp', 'http://localhost/mcp', 'http://[::1]:8756/mcp', 'http://127.8.9.10/mcp', URL])
def test_loopback_and_https_are_allowed(home, url):
    main(['--remote', url, '--tools', 'codex', '--write'])
    assert tomllib.loads((home / PATHS['codex']).read_text())['mcp_servers']['heartwood']['url'] == url


@pytest.mark.parametrize('extra', [['--db', '/tmp/store'], ['--tenant', 'shared'], ['--key-id', 'sensitive-sentinel-ae31'], ['--anchors', '/tmp/anchors.jsonl'], ['--anchor-root-fingerprint', 'sensitive-sentinel-ae31'], ['--project', '/tmp'], ['--check', '--write'], ['--token', 'sensitive-sentinel-ae31'], ['--write=sensitive-sentinel-ae31']])
def test_incompatible_options_never_write_or_echo_unknown_values(home, capsys, extra):
    with pytest.raises(SystemExit) as error:
        main(['--remote', URL, '--write', *extra])
    assert error.value.code == 2
    output = capsys.readouterr()
    assert 'sensitive-sentinel-ae31' not in output.err + output.out
    assert not list(home.iterdir())


def test_presence_check_never_reads_token_values(home, monkeypatch, capsys):
    forbidden = {
        *VARIABLES.values(),
        'HEARTWOOD_KEY_CUSTODY_ROOT_B64',
        'HEARTWOOD_KEY_CUSTODY_KEY_ID',
        'HEARTWOOD_ANCHOR_PATH',
        'HEARTWOOD_ANCHOR_ROOT_FINGERPRINT',
    }

    class KeysOnlySecrets(dict):
        def __getitem__(self, key):
            assert key not in forbidden, 'secret or custody env read in remote mode'
            return super().__getitem__(key)

        def get(self, key, default=None):
            assert key not in forbidden, 'secret or custody env read in remote mode'
            return super().get(key, default)

    environment = dict(os.environ)
    for variable in forbidden:
        environment.pop(variable, None)
    environment['HEARTWOOD_TOKEN_CLAUDE_CODE'] = 'throwaway-token-sentinel-7c6a60c1'
    environment['HEARTWOOD_TOKEN_CURSOR'] = ''
    environment['HEARTWOOD_KEY_CUSTODY_ROOT_B64'] = 'throwaway-root-sentinel'
    environment['HEARTWOOD_KEY_CUSTODY_KEY_ID'] = 'throwaway-key-id'
    monkeypatch.setattr(os, 'environ', KeysOnlySecrets(environment))
    args = ['--remote', URL, '--tools', ','.join(GOLDEN)]
    main(args)
    main([*args, '--write'])
    monkeypatch.setattr('heartwood.connect._version_major', lambda *args: pytest.fail('check launched a version subprocess'))
    main([*args, '--check'])
    output = capsys.readouterr().out
    assert 'HEARTWOOD_TOKEN_CLAUDE_CODE: set' in output
    assert 'HEARTWOOD_TOKEN_CODEX: not set' in output
    assert 'HEARTWOOD_TOKEN_CURSOR: set' in output
    assert 'HEARTWOOD_TOKEN_COPILOT: not set' in output
    assert output.count('heartwood: configured') == 7
    assert 'no network request' in output
    assert 'throwaway-token-sentinel-7c6a60c1' not in output
    for path in home.rglob('*'):
        if path.is_file():
            assert 'throwaway-token-sentinel-7c6a60c1' not in path.read_text()


def test_check_reports_missing_config_without_writing(home, capsys):
    with pytest.raises(SystemExit) as error:
        main(['--remote', URL, '--tools', 'codex', '--check'])
    assert error.value.code == 1
    assert 'heartwood: not configured' in capsys.readouterr().out
    assert not list(home.iterdir())


@pytest.mark.parametrize('tool', GOLDEN)
def test_existing_settings_preserved_and_conflict_check_redacted(home, capsys, tool):
    path = home / PATHS[tool]
    path.parent.mkdir(parents=True, exist_ok=True)
    if tool == 'codex':
        before = '# keep\n[mcp_servers.other]\nurl = "https://other.example/mcp"\n'
    elif tool == 'hermes':
        before = 'unrelated: keep\nmcp_servers:\n  other:\n    private: keep\n'
    else:
        before = '{"unrelated":"keep", "mcpServers":{"other":{"private":"keep"}}}\n'
    path.write_text(before)
    args = ['--remote', URL, '--tools', tool, '--write']
    main(args)
    assert 'written; backup:' in capsys.readouterr().out
    assert before.strip() in path.read_text() if tool in ('codex', 'hermes') else '"unrelated":"keep"' in path.read_text()
    backup = list(path.parent.glob(path.name + '.heartwood-backup-*'))
    assert backup[0].read_text() == before
    original = path.read_text()
    with pytest.raises(SystemExit):
        main(['--remote', URL + '/other', '--tools', tool, '--check'])
    assert path.read_text() == original
    assert 'conflicting or invalid config' in capsys.readouterr().out


def test_copilot_and_vscode_share_one_destination(home, capsys):
    main(['--remote', URL, '--tools', 'vscode,copilot', '--write'])
    out = capsys.readouterr().out
    assert out.count('written (new file)') == 1
    assert 'written; backup:' not in out
    assert '.heartwood-backup-' not in out
    assert not (home / '.vscode').exists()
    assert list((home / '.copilot').glob('*.heartwood-backup-*')) == []


def test_antigravity_remote_mode_is_skipped_without_writing(home, capsys):
    from heartwood.connect.formats import ConfigError

    for extra in (['--tools', 'antigravity'], ['--tools', 'agy', '--write'], ['--tools', 'antigravity', '--check']):
        main(['--remote', URL, *extra])
        out = capsys.readouterr().out
        assert 'antigravity: remote environment-reference format not verified; skipped' in out
    assert not list(home.iterdir())
    with pytest.raises(ConfigError, match='remote environment-reference format not verified'):
        plan('antigravity', None, None, home, None, remote=URL)


def test_opencode_v2_remote_container(home, monkeypatch):
    monkeypatch.setattr('heartwood.connect._version_major', lambda *args: 2)
    main(['--remote', URL, '--tools', 'opencode', '--write'])
    entry = json.loads((home / PATHS['opencode']).read_text())['mcp']['servers']['heartwood']
    assert entry == {key: value for key, value in GOLDEN['opencode'].items() if key != 'enabled'}


def test_remote_cli_output_does_not_contain_environment_tokens(tmp_path):
    root = Path(__file__).resolve().parents[1]
    for directory in ('.claude', '.codex', '.cursor/extensions', '.copilot'):
        (tmp_path / directory).mkdir(parents=True)
    tokens = {variable: 'test-token-' + os.urandom(32).hex() for variable in VARIABLES.values()}
    environment = {'HOME': str(tmp_path), 'PATH': '', 'PYTHONPATH': str(root), **tokens}
    for mode in ([], ['--write'], ['--check'], ['--write']):
        done = subprocess.run([sys.executable, '-m', 'heartwood.entrypoint', 'connect', '--remote', URL, *mode], env=environment, text=True, capture_output=True)
        assert done.returncode == 0, done.stderr
        assert all(value not in done.stdout + done.stderr for value in tokens.values())
    assert plan('codex', None, None, tmp_path, None, remote=URL).before == plan('codex', None, None, tmp_path, None, remote=URL).after
