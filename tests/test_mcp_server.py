"""MCP server startup custody checks, response fields, and connect config round trips."""
from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import tomllib
from contextlib import closing
from datetime import timedelta
from pathlib import Path

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from heartwood import Heartwood, LocalKmsCustodian  # noqa: E402
from heartwood.adapters.mcp_server import (  # noqa: E402
    MCPMemoryAPI,
    _build_stdio_server,
    build_server,
)
from heartwood.connect import main as connect_main  # noqa: E402
from heartwood.importers.markdown import dev_models  # noqa: E402
from heartwood.key_custody import envelope_key_id, root_to_b64  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
TENANT = "tenant:laptop"
TEST_ROOT_B64 = root_to_b64(bytes([47]) * 32)
KEY_ID = "local-root-v1"

DEV_MCP_RUNNER = """
from heartwood import client
from heartwood.adapters.mcp_server import main
from heartwood.importers.markdown import dev_models

emb, rer = dev_models()
client.get_embedder = lambda: emb
client.get_reranker = lambda: rer
main()
"""


def _stored_key_ids(db_path: Path, tenant: str = TENANT) -> list[tuple[str, str | None]]:
    emb, rer = dev_models()
    with closing(Heartwood(path=db_path, tenant=tenant, embedder=emb, reranker=rer)) as db:
        return [
            (row["subject"], envelope_key_id(row["dek"]))
            for row in db.store.iter_keys(tenant)
            if row["state"] == "active"
        ]


def _call_inproc(server, name: str, arguments: dict):
    output = asyncio.run(server.call_tool(name, arguments))
    if isinstance(output, tuple):
        output = output[1]
    if isinstance(output, dict):
        return output
    return json.loads(output[0].text)


def test_split_key_id_second_writer_refuses_to_start_rather_than_split_store(tmp_path, monkeypatch):
    """@positive-control(mcp-custody-key-id): fails on code without startup key-ID validation."""
    db_path = tmp_path / "memory.sqlite"
    emb, rer = dev_models()

    # Writer 1 writes with an explicit key ID (Claude Code style).
    monkeypatch.setenv("HEARTWOOD_DB_PATH", str(db_path))
    monkeypatch.setenv("HEARTWOOD_TENANT", TENANT)
    monkeypatch.setenv("HEARTWOOD_KEY_CUSTODY_ROOT_B64", TEST_ROOT_B64)
    monkeypatch.setenv("HEARTWOOD_KEY_CUSTODY_KEY_ID", KEY_ID)
    monkeypatch.setenv("HEARTWOOD_MCP_PRINCIPAL_ID", "agent:claude-code")
    monkeypatch.setenv("HEARTWOOD_MCP_ALLOWED_TOOLS", "recall,remember,health")

    w1_db = Heartwood(
        path=db_path,
        tenant=TENANT,
        embedder=emb,
        reranker=rer,
        key_custodian=LocalKmsCustodian(bytes([47]) * 32, key_id=KEY_ID),
    )
    try:
        w1_server, _, _ = build_server(w1_db)
        saved = _call_inproc(
            w1_server,
            "remember",
            {"content": "Initial note from first writer.", "subject": "subject:alpha"},
        )
        assert saved["ok"] is True
    finally:
        w1_db.close()

    assert _stored_key_ids(db_path) == [("subject:alpha", KEY_ID)]

    # Writer 2 has the root secret but is missing HEARTWOOD_KEY_CUSTODY_KEY_ID (falls back to env-root).
    monkeypatch.delenv("HEARTWOOD_KEY_CUSTODY_KEY_ID", raising=False)
    monkeypatch.setenv("HEARTWOOD_MCP_PRINCIPAL_ID", "agent:codex")

    w2_db = Heartwood(path=db_path, tenant=TENANT, embedder=emb, reranker=rer)
    try:
        with pytest.raises(ValueError) as exc_info:
            w2_server, _, _ = build_server(w2_db)
            # Reached only on unpatched code, where Writer 2 would silently split the store.
            _call_inproc(
                w2_server,
                "remember",
                {"content": "Split envelope write.", "subject": "subject:beta"},
            )
        message = str(exc_info.value)
        assert KEY_ID in message and "env-root" in message
        assert TEST_ROOT_B64 not in message
    finally:
        w2_db.close()

    with pytest.raises(ValueError) as stdio_exc:
        _build_stdio_server()
    assert KEY_ID in str(stdio_exc.value) and "env-root" in str(stdio_exc.value)

    # Also prove the real stdio subprocess exits non-zero before serving.
    env = {key: os.environ[key] for key in ("HOME", "PATH", "TMPDIR", "SYSTEMROOT") if key in os.environ}
    env.update({
        "PYTHONPATH": str(ROOT),
        "HEARTWOOD_DB_PATH": str(db_path),
        "HEARTWOOD_TENANT": TENANT,
        "HEARTWOOD_KEY_CUSTODY_ROOT_B64": TEST_ROOT_B64,
        "HEARTWOOD_MCP_PRINCIPAL_ID": "agent:codex",
        "HEARTWOOD_MCP_ALLOWED_TOOLS": "recall,remember,health",
    })
    done = subprocess.run(
        [sys.executable, "-m", "heartwood.adapters.mcp_server"],
        env=env,
        input="",
        text=True,
        capture_output=True,
        timeout=15,
    )
    assert done.returncode != 0
    assert KEY_ID in done.stderr and "env-root" in done.stderr
    assert TEST_ROOT_B64 not in done.stderr

    # The store must still hold only Writer 1's key ID (no split envelope written).
    assert _stored_key_ids(db_path) == [("subject:alpha", KEY_ID)]


def test_missing_custody_root_refuses_to_start_on_wrapped_store(tmp_path, monkeypatch):
    """@positive-control(mcp-custody-key-id): raw-local server refuses to open a wrapped store."""
    db_path = tmp_path / "memory.sqlite"
    emb, rer = dev_models()
    with closing(
        Heartwood(
            path=db_path,
            tenant=TENANT,
            embedder=emb,
            reranker=rer,
            key_custodian=LocalKmsCustodian(bytes([47]) * 32, key_id=KEY_ID),
        )
    ) as db:
        db.remember("Wrapped note.", subject="subject:alpha", created_by="agent:claude-code")

    monkeypatch.setenv("HEARTWOOD_DB_PATH", str(db_path))
    monkeypatch.setenv("HEARTWOOD_TENANT", TENANT)
    monkeypatch.delenv("HEARTWOOD_KEY_CUSTODY_ROOT_B64", raising=False)
    monkeypatch.delenv("HEARTWOOD_KEY_CUSTODY_KEY_ID", raising=False)

    with pytest.raises(ValueError) as exc_info:
        _build_stdio_server()
    assert KEY_ID in str(exc_info.value)
    assert "HEARTWOOD_KEY_CUSTODY_ROOT_B64" in str(exc_info.value)


def test_concurrent_empty_start_refuses_split_envelope_on_write(tmp_path):
    """If two servers start on an empty DB, a mismatched writer still refuses before splitting keys."""
    db_path = tmp_path / "memory.sqlite"
    emb, rer = dev_models()
    db1 = Heartwood(
        path=db_path,
        tenant=TENANT,
        embedder=emb,
        reranker=rer,
        key_custodian=LocalKmsCustodian(bytes([47]) * 32, key_id=KEY_ID),
    )
    db2 = Heartwood(
        path=db_path,
        tenant=TENANT,
        embedder=emb,
        reranker=rer,
        key_custodian=LocalKmsCustodian(bytes([47]) * 32, key_id="env-root"),
    )
    try:
        api1 = MCPMemoryAPI(db1)
        api2 = MCPMemoryAPI(db2)
        saved = api1.remember("First writer sets key ID.", subject="subject:alpha", created_by="agent:claude-code")
        assert saved["ok"] is True

        with pytest.raises(ValueError, match=KEY_ID):
            api2.remember("Second writer must not split.", subject="subject:beta", created_by="agent:codex")
        assert _stored_key_ids(db_path) == [("subject:alpha", KEY_ID)]
    finally:
        db1.close()
        db2.close()


def test_remember_response_includes_created_by(tmp_path, monkeypatch):
    emb, rer = dev_models()
    monkeypatch.setenv("HEARTWOOD_MCP_PRINCIPAL_ID", "agent:claude-code")
    monkeypatch.setenv("HEARTWOOD_MCP_ALLOWED_TOOLS", "recall,remember,health")
    with closing(Heartwood(path=tmp_path / "memory.sqlite", tenant=TENANT, embedder=emb, reranker=rer)) as db:
        server, _, _ = build_server(db)
        saved = _call_inproc(
            server,
            "remember",
            {"content": "Remember response carries writer identity.", "subject": "subject:id"},
        )
        assert saved["ok"] is True
        assert saved["created_by"] == "agent:claude-code"


def test_stdio_lazy_init_refuses_if_another_writer_initializes_store_with_other_key_id(tmp_path):
    """Even if a mismatched stdio server starts before any write, its first tool call refuses."""
    db_path = tmp_path / "memory.sqlite"
    env = {key: os.environ[key] for key in ("HOME", "PATH", "TMPDIR", "SYSTEMROOT") if key in os.environ}
    env.update({
        "PYTHONPATH": str(ROOT),
        "HEARTWOOD_DB_PATH": str(db_path),
        "HEARTWOOD_TENANT": TENANT,
        "HEARTWOOD_KEY_CUSTODY_ROOT_B64": TEST_ROOT_B64,
        "HEARTWOOD_MCP_PRINCIPAL_ID": "agent:codex",
        "HEARTWOOD_MCP_ALLOWED_TOOLS": "recall,remember,health",
    })
    params = StdioServerParameters(command=sys.executable, args=["-c", DEV_MCP_RUNNER], env=env, cwd=tmp_path)

    async def exercise():
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write, read_timeout_seconds=timedelta(seconds=15)) as session:
                # Handshake completes while the store is still empty.
                await session.initialize()
                # Now Writer 1 initializes the store under local-root-v1.
                emb, rer = dev_models()
                with closing(
                    Heartwood(
                        path=db_path,
                        tenant=TENANT,
                        embedder=emb,
                        reranker=rer,
                        key_custodian=LocalKmsCustodian(bytes([47]) * 32, key_id=KEY_ID),
                    )
                ) as w1:
                    w1.remember("Seeded after writer 2 started.", subject="subject:alpha", created_by="agent:claude-code")
                # Writer 2's first tool call must refuse rather than write a split envelope.
                result = await session.call_tool(
                    "remember",
                    {"content": "Must be refused.", "subject": "subject:beta"},
                )
                assert result.isError is True
                text = " ".join(getattr(block, "text", "") for block in result.content)
                assert KEY_ID in text and "env-root" in text
                assert TEST_ROOT_B64 not in text

    asyncio.run(exercise())
    assert _stored_key_ids(db_path) == [("subject:alpha", KEY_ID)]


def test_other_tenant_key_id_does_not_block_unrelated_tenant(tmp_path, monkeypatch):
    db_path = tmp_path / "memory.sqlite"
    emb, rer = dev_models()
    with closing(
        Heartwood(
            path=db_path,
            tenant="tenant:other",
            embedder=emb,
            reranker=rer,
            key_custodian=LocalKmsCustodian(bytes([47]) * 32, key_id="other-root-v1"),
        )
    ) as db:
        db.remember("Other tenant memory.", subject="subject:other", created_by="agent:other")

    monkeypatch.setenv("HEARTWOOD_DB_PATH", str(db_path))
    monkeypatch.setenv("HEARTWOOD_TENANT", TENANT)
    monkeypatch.setenv("HEARTWOOD_KEY_CUSTODY_ROOT_B64", TEST_ROOT_B64)
    monkeypatch.setenv("HEARTWOOD_KEY_CUSTODY_KEY_ID", KEY_ID)
    server = _build_stdio_server()
    assert server is not None


def test_connect_generated_claude_and_codex_configs_round_trip(tmp_path, monkeypatch):
    """Claude-Code-style entry writes; Codex-style env_vars-only entry recalls the note."""
    real_home = os.environ.get("HOME")
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    (home / ".codex").mkdir(parents=True)
    db_path = tmp_path / "memory.sqlite"

    monkeypatch.setenv("HOME", str(home))
    for name in ("CODEX_HOME", "COPILOT_HOME", "XDG_CONFIG_HOME", "HERMES_HOME", "HEARTWOOD_KEY_CUSTODY_KEY_ID"):
        monkeypatch.delenv(name, raising=False)

    connect_main([
        "--db", str(db_path),
        "--tenant", "laptop",
        "--key-id", KEY_ID,
        "--tools", "claude-code,codex",
        "--write",
    ])

    claude_entry = json.loads((home / ".claude.json").read_text())["mcpServers"]["heartwood"]
    codex_entry = tomllib.loads((home / ".codex/config.toml").read_text())["mcp_servers"]["heartwood"]

    assert claude_entry["env"]["HEARTWOOD_TENANT"] == "tenant:laptop"
    assert claude_entry["env"]["HEARTWOOD_KEY_CUSTODY_KEY_ID"] == KEY_ID
    assert codex_entry["env"]["HEARTWOOD_TENANT"] == "tenant:laptop"
    assert codex_entry["env"]["HEARTWOOD_KEY_CUSTODY_KEY_ID"] == KEY_ID
    assert codex_entry["env_vars"] == ["HEARTWOOD_KEY_CUSTODY_ROOT_B64"]

    base_env = {key: os.environ[key] for key in ("PATH", "TMPDIR", "SYSTEMROOT") if key in os.environ}
    if real_home is not None:
        base_env["HOME"] = real_home
    base_env["PYTHONPATH"] = str(ROOT)

    # Simulate Claude Code launching MCP server: expands ${HEARTWOOD_KEY_CUSTODY_ROOT_B64} from secret manager.
    claude_env = dict(base_env)
    for k, v in claude_entry["env"].items():
        claude_env[k] = TEST_ROOT_B64 if v == "${HEARTWOOD_KEY_CUSTODY_ROOT_B64}" else v

    # Simulate Codex launching MCP server: ONLY forwards env_vars from parent + literal [mcp_servers.heartwood.env].
    # Explicitly do NOT place HEARTWOOD_KEY_CUSTODY_KEY_ID in the simulated parent environment.
    parent_secrets = {"HEARTWOOD_KEY_CUSTODY_ROOT_B64": TEST_ROOT_B64}
    codex_env = dict(base_env)
    codex_env.update(codex_entry["env"])
    for var_name in codex_entry["env_vars"]:
        codex_env[var_name] = parent_secrets[var_name]

    async def round_trip():
        claude_params = StdioServerParameters(
            command=claude_entry["command"], args=["-c", DEV_MCP_RUNNER], env=claude_env, cwd=tmp_path,
        )
        async with stdio_client(claude_params) as (read, write):
            async with ClientSession(read, write, read_timeout_seconds=timedelta(seconds=15)) as session:
                await session.initialize()
                remembered = await session.call_tool(
                    "remember",
                    {"content": "Cross-tool handoff note from Claude Code.", "subject": "repo:laptop"},
                )
                assert not remembered.isError
                rem_payload = json.loads(remembered.content[0].text)
                assert rem_payload["ok"] is True
                assert rem_payload["tenant"] == "tenant:laptop"
                assert rem_payload["created_by"] == "agent:claude-code"

        codex_params = StdioServerParameters(
            command=codex_entry["command"], args=["-c", DEV_MCP_RUNNER], env=codex_env, cwd=tmp_path,
        )
        async with stdio_client(codex_params) as (read, write):
            async with ClientSession(read, write, read_timeout_seconds=timedelta(seconds=15)) as session:
                await session.initialize()
                recalled = await session.call_tool(
                    "recall",
                    {"cue": "cross-tool handoff note", "subject": "repo:laptop", "k": 5},
                )
                assert not recalled.isError
                rec_payload = json.loads(recalled.content[0].text)
                assert rec_payload["result_count"] == 1
                hit = rec_payload["results"][0]
                assert "Cross-tool handoff note from Claude Code." in hit["content"]
                assert hit["created_by"] == "agent:claude-code"
                assert hit["signature_valid_at_serve"] is True

    asyncio.run(round_trip())
    assert _stored_key_ids(db_path) == [("repo:laptop", KEY_ID)]
