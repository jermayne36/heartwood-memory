"""Antigravity has its own MCP destination, separate from Gemini CLI."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from heartwood.connect import ROOT_VARIABLE, _installed, main, plan  # noqa: E402


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv('HOME', str(tmp_path))
    monkeypatch.setattr('heartwood.connect.shutil.which', lambda name: '/bin/agy' if name == 'agy' else None)
    return tmp_path


@pytest.mark.parametrize('scoped', [False, True])
def test_agy_preview_write_and_variable_reference(home, monkeypatch, capsys, scoped):
    project = home / 'project' if scoped else None
    if project:
        project.mkdir()
    target = project / '.agents/mcp_config.json' if project else home / '.gemini/config/mcp_config.json'
    db = home / 'store.sqlite'
    args = ['--tool', 'agy', '--db', str(db), '--tenant', 'test']
    if project:
        args += ['--project', str(project)]
    monkeypatch.setenv(ROOT_VARIABLE, 'custody-value-must-never-be-copied')
    main(args)
    preview = capsys.readouterr().out
    assert str(target) in preview and 'Dry run' in preview
    assert 'https://antigravity.google/docs/mcp/' in preview
    assert not target.exists() and not db.exists()
    main([*args, '--write'])
    entry = json.loads(target.read_text())['mcpServers']['heartwood']
    assert entry['command'] == sys.executable
    assert entry['args'] == ['-m', 'heartwood.adapters.mcp_server']
    assert entry['env']['HEARTWOOD_DB_PATH'] == str(db)
    assert entry['env']['HEARTWOOD_MCP_PRINCIPAL_ID'] == 'agent:agy'
    assert entry['env']['HEARTWOOD_MCP_ALLOWED_TOOLS'] == 'recall,remember,health'
    assert entry['env'][ROOT_VARIABLE] == '${' + ROOT_VARIABLE + '}'
    assert target.stat().st_mode & 0o777 == 0o600
    backups = list(target.parent.glob(target.name + '.heartwood-backup-*'))
    assert len(backups) == 1 and backups[0].read_bytes() == b''
    assert backups[0].stat().st_mode & 0o777 == 0o600
    assert 'custody-value-must-never-be-copied' not in preview + capsys.readouterr().out + target.read_text()
    main([*args, '--write'])
    assert 'already connected' in capsys.readouterr().out
    assert len(list(target.parent.glob(target.name + '.heartwood-backup-*'))) == 1
    assert not db.exists()
    assert not (home / '.gemini/settings.json').exists()
    if project:
        assert not (home / '.gemini/config/mcp_config.json').exists()


def test_agy_conflicting_entry_is_preserved(home, capsys):
    target = home / '.gemini/config/mcp_config.json'
    target.parent.mkdir(parents=True)
    before = '{"mcpServers":{"heartwood":{"command":"existing-secret-sentinel"}}}\n'
    target.write_text(before)
    with pytest.raises(SystemExit) as error:
        main(['--tools', 'agy', '--db', str(home / 'store'), '--tenant', 'test', '--write'])
    assert error.value.code == 1
    assert target.read_text() == before
    assert not list(target.parent.glob('*backup*'))
    output = capsys.readouterr()
    assert 'existing-secret-sentinel' not in output.out + output.err


def test_agy_does_not_read_custody_value(home, monkeypatch):
    class NoCustodyRead(dict):
        def get(self, key, default=None):
            assert key != ROOT_VARIABLE
            return super().get(key, default)

        def __getitem__(self, key):
            assert key != ROOT_VARIABLE
            return super().__getitem__(key)

    monkeypatch.setattr(os, 'environ', NoCustodyRead(os.environ))
    item = plan('agy', home / 'store', 'test', home, None)
    assert json.loads(item.after)['mcpServers']['heartwood']['env'][ROOT_VARIABLE] == '${' + ROOT_VARIABLE + '}'


def test_agy_detection_is_distinct_from_gemini(home, monkeypatch):
    assert _installed('agy', home)
    monkeypatch.setattr('heartwood.connect.shutil.which', lambda name: None)
    (home / '.gemini').mkdir()
    assert not _installed('agy', home)
    (home / '.gemini/config').mkdir()
    assert _installed('agy', home)
    assert plan('gemini', home / 'store', 'test', home, None).path == home / '.gemini/settings.json'
