"""MCP server startup custody checks, response fields, and connect config round trips."""
from __future__ import annotations

import asyncio
import base64
import json
import os
import sqlite3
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
OTHER_ROOT_B64 = root_to_b64(bytes([99]) * 32)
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
    """Claude-Code-style entry writes; Codex-style env_vars+env entry recalls with v2 receipt & healthy audit."""
    real_home = os.environ.get("HOME")
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    (home / ".codex").mkdir(parents=True)
    db_path = home / ".heartwood" / "memory.sqlite"
    expected_anchor_path = (home / ".heartwood" / "audit-anchors.jsonl").resolve()

    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HEARTWOOD_KEY_CUSTODY_ROOT_B64", TEST_ROOT_B64)
    for name in (
        "CODEX_HOME",
        "COPILOT_HOME",
        "XDG_CONFIG_HOME",
        "HERMES_HOME",
        "HEARTWOOD_KEY_CUSTODY_KEY_ID",
        "HEARTWOOD_ANCHOR_PATH",
        "HEARTWOOD_ANCHOR_ROOT_FINGERPRINT",
    ):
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
    assert claude_entry["env"]["HEARTWOOD_ANCHOR_PATH"] == str(expected_anchor_path)
    fingerprint = claude_entry["env"]["HEARTWOOD_ANCHOR_ROOT_FINGERPRINT"]
    assert fingerprint.startswith("sha256:") and len(fingerprint) == 7 + 64
    assert codex_entry["env"]["HEARTWOOD_TENANT"] == "tenant:laptop"
    assert codex_entry["env"]["HEARTWOOD_KEY_CUSTODY_KEY_ID"] == KEY_ID
    assert codex_entry["env"]["HEARTWOOD_ANCHOR_PATH"] == str(expected_anchor_path)
    assert codex_entry["env"]["HEARTWOOD_ANCHOR_ROOT_FINGERPRINT"] == fingerprint
    assert codex_entry["env_vars"] == [
        "HEARTWOOD_KEY_CUSTODY_ROOT_B64",
        "HEARTWOOD_ANCHOR_PATH",
        "HEARTWOOD_ANCHOR_ROOT_FINGERPRINT",
    ]

    base_env = {key: os.environ[key] for key in ("PATH", "TMPDIR", "SYSTEMROOT") if key in os.environ}
    if real_home is not None:
        base_env["HOME"] = real_home
    base_env["PYTHONPATH"] = str(ROOT)

    # Simulate Claude Code launching MCP server: expands ${HEARTWOOD_KEY_CUSTODY_ROOT_B64} from secret manager.
    claude_env = dict(base_env)
    for k, v in claude_entry["env"].items():
        claude_env[k] = TEST_ROOT_B64 if v == "${HEARTWOOD_KEY_CUSTODY_ROOT_B64}" else v

    # Simulate Codex launching MCP server: forwards present env_vars from parent, then overlays literal env.
    # Explicitly do NOT place HEARTWOOD_KEY_CUSTODY_KEY_ID or anchor vars in the simulated parent environment.
    parent_secrets = {"HEARTWOOD_KEY_CUSTODY_ROOT_B64": TEST_ROOT_B64}
    codex_env = dict(base_env)
    for var_name in codex_entry["env_vars"]:
        if var_name in parent_secrets:
            codex_env[var_name] = parent_secrets[var_name]
    codex_env.update(codex_entry["env"])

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
                assert rec_payload["receipt_unavailable_reason"] is None
                assert rec_payload["receipt"] is not None
                assert rec_payload["receipt"]["schema"] == "heartwood.recall-receipt.v2"
                assert rec_payload["receipt"]["signing"]["verification_root_fingerprint"] == fingerprint
                hit = rec_payload["results"][0]
                assert "Cross-tool handoff note from Claude Code." in hit["content"]
                assert hit["created_by"] == "agent:claude-code"
                assert hit["signature_valid_at_serve"] is True

    asyncio.run(round_trip())
    assert _stored_key_ids(db_path) == [("repo:laptop", KEY_ID)]
    assert expected_anchor_path.is_file()

    verify = subprocess.run(
        [
            sys.executable, "-m", "heartwood.entrypoint", "verify-audit",
            "--db", str(db_path),
            "--anchors", str(expected_anchor_path),
            "--anchor-root-fingerprint", fingerprint,
        ],
        env=base_env,
        text=True,
        capture_output=True,
        timeout=20,
    )
    assert verify.returncode == 0, verify.stderr
    audit_status = json.loads(verify.stdout)
    assert audit_status["ok"] is True
    assert audit_status["anchor_status"] == "healthy"
    assert audit_status["chain_ok"] is True
    assert audit_status["anchors_ok"] is True
    assert audit_status["anchor_fresh"] is True
    assert audit_status["sink_healthy"] is True


def _clean_env(extra: dict[str, str]) -> dict[str, str]:
    env = {key: os.environ[key] for key in ("HOME", "PATH", "TMPDIR", "SYSTEMROOT") if key in os.environ}
    env["PYTHONPATH"] = str(ROOT)
    env.update(extra)
    return env


def test_wrong_custody_root_same_key_id_refuses_to_start_and_writes_nothing(tmp_path, monkeypatch):
    """@positive-control(mcp-custody-root): fails on ce9f21c where only key IDs are compared."""
    db_path = tmp_path / "memory.sqlite"
    emb, rer = dev_models()

    # Writer 1 seeds the store under Root 1 + KEY_ID.
    w1_db = Heartwood(
        path=db_path,
        tenant=TENANT,
        embedder=emb,
        reranker=rer,
        key_custodian=LocalKmsCustodian(bytes([47]) * 32, key_id=KEY_ID),
    )
    try:
        mem_id = w1_db.remember(
            "Seeded under root one.",
            subject="subject:alpha",
            created_by="agent:claude-code",
        )
        assert _stored_key_ids(db_path) == [("subject:alpha", KEY_ID)]

        # Writer 2 has the SAME key ID but a DIFFERENT custody root (Root 2).
        monkeypatch.setenv("HEARTWOOD_DB_PATH", str(db_path))
        monkeypatch.setenv("HEARTWOOD_TENANT", TENANT)
        monkeypatch.setenv("HEARTWOOD_KEY_CUSTODY_ROOT_B64", OTHER_ROOT_B64)
        monkeypatch.setenv("HEARTWOOD_KEY_CUSTODY_KEY_ID", KEY_ID)
        monkeypatch.setenv("HEARTWOOD_MCP_PRINCIPAL_ID", "agent:codex")
        monkeypatch.setenv("HEARTWOOD_MCP_ALLOWED_TOOLS", "recall,remember,health")

        # Startup path check refuses even while Writer 1 holds the WAL database open.
        with pytest.raises(ValueError) as stdio_exc:
            _build_stdio_server()
        stdio_msg = str(stdio_exc.value)
        assert "wrong custody root" in stdio_msg.lower()
        assert KEY_ID in stdio_msg
        assert TEST_ROOT_B64 not in stdio_msg
        assert OTHER_ROOT_B64 not in stdio_msg

        # build_server with an explicitly opened Heartwood client also refuses before serving.
        w2_db = Heartwood(
            path=db_path,
            tenant=TENANT,
            embedder=emb,
            reranker=rer,
            key_custodian=LocalKmsCustodian(bytes([99]) * 32, key_id=KEY_ID),
        )
        try:
            with pytest.raises(ValueError) as build_exc:
                w2_server, _, _ = build_server(w2_db)
                # Reached only on unpatched code, where Writer 2 would split the store.
                _call_inproc(
                    w2_server,
                    "remember",
                    {"content": "Split root write.", "subject": "subject:beta"},
                )
            build_msg = str(build_exc.value)
            assert "wrong custody root" in build_msg.lower()
            assert TEST_ROOT_B64 not in build_msg
            assert OTHER_ROOT_B64 not in build_msg
        finally:
            w2_db.close()

        # Real stdio subprocess refuses to start and leaks neither root.
        done = subprocess.run(
            [sys.executable, "-m", "heartwood.adapters.mcp_server"],
            env=_clean_env({
                "HEARTWOOD_DB_PATH": str(db_path),
                "HEARTWOOD_TENANT": TENANT,
                "HEARTWOOD_KEY_CUSTODY_ROOT_B64": OTHER_ROOT_B64,
                "HEARTWOOD_KEY_CUSTODY_KEY_ID": KEY_ID,
                "HEARTWOOD_MCP_PRINCIPAL_ID": "agent:codex",
                "HEARTWOOD_MCP_ALLOWED_TOOLS": "recall,remember,health",
            }),
            input="",
            text=True,
            capture_output=True,
            timeout=15,
        )
        assert done.returncode != 0
        assert "wrong custody root" in done.stderr.lower()
        assert TEST_ROOT_B64 not in done.stderr
        assert OTHER_ROOT_B64 not in done.stderr

        # Store remains intact with only Writer 1's key and readable content.
        assert _stored_key_ids(db_path) == [("subject:alpha", KEY_ID)]
        assert w1_db.read_content(mem_id) == "Seeded under root one."
    finally:
        w1_db.close()


def test_concurrent_empty_start_refuses_wrong_root_same_key_id_on_write(tmp_path):
    """Two servers opening an empty DB with the same key ID and different roots must not split."""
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
        key_custodian=LocalKmsCustodian(bytes([99]) * 32, key_id=KEY_ID),
    )
    try:
        api1 = MCPMemoryAPI(db1)
        api2 = MCPMemoryAPI(db2)
        saved = api1.remember("First writer sets root 1.", subject="subject:alpha", created_by="agent:claude-code")
        assert saved["ok"] is True

        with pytest.raises(ValueError) as exc_info:
            api2.remember("Second writer must not split root.", subject="subject:beta", created_by="agent:codex")
        assert "wrong custody root" in str(exc_info.value).lower()
        assert TEST_ROOT_B64 not in str(exc_info.value)
        assert OTHER_ROOT_B64 not in str(exc_info.value)
        assert _stored_key_ids(db_path) == [("subject:alpha", KEY_ID)]
    finally:
        db1.close()
        db2.close()


@pytest.mark.parametrize(
    ("second_root_byte", "second_key_id", "expected_phrase"),
    [
        (99, KEY_ID, "wrong custody root"),
        (47, "other-root-v2", KEY_ID),
    ],
    ids=["wrong-root-same-key-id", "wrong-key-id"],
)
def test_memory_tool_write_refuses_split_custody(
    tmp_path, second_root_byte, second_key_id, expected_phrase
):
    """Isolates the mutating MCPMemoryAPI.memory() write-time custody check."""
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
        key_custodian=LocalKmsCustodian(bytes([second_root_byte]) * 32, key_id=second_key_id),
    )
    try:
        api1 = MCPMemoryAPI(db1)
        api2 = MCPMemoryAPI(db2)
        api1.remember("Seeded before memory tool write.", subject="subject:alpha", created_by="agent:claude-code")

        with pytest.raises(ValueError) as exc_info:
            api2.memory("create", path="/memories/split.md", file_text="Must not write.")
        assert expected_phrase in str(exc_info.value).lower() or expected_phrase in str(exc_info.value)
        assert _stored_key_ids(db_path) == [("subject:alpha", KEY_ID)]
    finally:
        db1.close()
        db2.close()


@pytest.mark.parametrize(
    ("second_root_b64", "second_key_id", "expected_substring"),
    [
        (OTHER_ROOT_B64, KEY_ID, "wrong custody root"),
        (TEST_ROOT_B64, "other-root-v2", KEY_ID),
    ],
    ids=["wrong-root-same-key-id", "wrong-key-id"],
)
def test_stdio_lazy_init_refuses_health_on_custody_mismatch(
    tmp_path, second_root_b64, second_key_id, expected_substring
):
    """Isolates the get_api() lazy-init hook via a read-only `health` call."""
    db_path = tmp_path / "memory.sqlite"
    env = _clean_env({
        "HEARTWOOD_DB_PATH": str(db_path),
        "HEARTWOOD_TENANT": TENANT,
        "HEARTWOOD_KEY_CUSTODY_ROOT_B64": second_root_b64,
        "HEARTWOOD_KEY_CUSTODY_KEY_ID": second_key_id,
        "HEARTWOOD_MCP_PRINCIPAL_ID": "agent:codex",
        "HEARTWOOD_MCP_ALLOWED_TOOLS": "recall,remember,health",
    })
    params = StdioServerParameters(command=sys.executable, args=["-c", DEV_MCP_RUNNER], env=env, cwd=tmp_path)

    async def exercise():
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write, read_timeout_seconds=timedelta(seconds=15)) as session:
                await session.initialize()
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
                    w1.remember("Seeded after startup.", subject="subject:alpha", created_by="agent:claude-code")
                result = await session.call_tool("health", {})
                assert result.isError is True
                text = " ".join(getattr(block, "text", "") for block in result.content)
                assert expected_substring in text.lower() or expected_substring in text
                assert "Heartwood initialization failed" not in text
                assert TEST_ROOT_B64 not in text
                assert OTHER_ROOT_B64 not in text

    asyncio.run(exercise())
    assert _stored_key_ids(db_path) == [("subject:alpha", KEY_ID)]


@pytest.mark.parametrize(
    ("raw_root", "sentinel"),
    [
        ("${HEARTWOOD_KEY_CUSTODY_ROOT_B64}", None),
        ("${env:HEARTWOOD_KEY_CUSTODY_ROOT_B64}", "env:HEARTWOOD_KEY_CUSTODY_ROOT_B64"),
        ("{env:HEARTWOOD_KEY_CUSTODY_ROOT_B64}", "{env:HEARTWOOD_KEY_CUSTODY_ROOT_B64}"),
        ("$HEARTWOOD_KEY_CUSTODY_ROOT_B64", "$HEARTWOOD_KEY_CUSTODY_ROOT_B64"),
        (
            "${SECRET_SENTINEL_UNEXPANDED_VAR_THAT_EXCEEDS_44_CHARS_LONG}",
            "SECRET_SENTINEL_UNEXPANDED_VAR_THAT_EXCEEDS_44_CHARS_LONG",
        ),
        (
            "$env:HEARTWOOD_KEY_CUSTODY_ROOT_B64",
            "$env:HEARTWOOD_KEY_CUSTODY_ROOT_B64",
        ),
    ],
)
def test_unexpanded_custody_root_reference_gives_clear_error_without_echo(
    tmp_path, monkeypatch, raw_root, sentinel
):
    """@positive-control(mcp-custody-root-env): unexpanded ${...} gives actionable error without echo."""
    db_path = tmp_path / "memory.sqlite"
    monkeypatch.setenv("HEARTWOOD_DB_PATH", str(db_path))
    monkeypatch.setenv("HEARTWOOD_TENANT", TENANT)
    monkeypatch.setenv("HEARTWOOD_KEY_CUSTODY_ROOT_B64", raw_root)
    monkeypatch.setenv("HEARTWOOD_KEY_CUSTODY_KEY_ID", KEY_ID)

    for entry in (_build_stdio_server, build_server):
        with pytest.raises(ValueError) as exc_info:
            entry()
        msg = str(exc_info.value)
        assert "HEARTWOOD_KEY_CUSTODY_ROOT_B64" in msg
        assert "unexpanded" in msg.lower()
        assert "start the tool from a new terminal after the variable is exported" in msg
        assert "Heartwood initialization failed" not in msg
        assert raw_root not in msg
        if sentinel:
            assert sentinel not in msg

    done = subprocess.run(
        [sys.executable, "-m", "heartwood.adapters.mcp_server"],
        env=_clean_env({
            "HEARTWOOD_DB_PATH": str(db_path),
            "HEARTWOOD_TENANT": TENANT,
            "HEARTWOOD_KEY_CUSTODY_ROOT_B64": raw_root,
            "HEARTWOOD_KEY_CUSTODY_KEY_ID": KEY_ID,
        }),
        input="",
        text=True,
        capture_output=True,
        timeout=15,
    )
    assert done.returncode != 0
    assert "unexpanded" in done.stderr.lower()
    assert "start the tool from a new terminal after the variable is exported" in done.stderr
    assert raw_root not in done.stderr
    if sentinel:
        assert sentinel not in done.stderr
    assert not db_path.exists()


@pytest.mark.parametrize(
    ("root_value", "key_id_value"),
    [
        (None, KEY_ID),
        ("", KEY_ID),
        ("   ", KEY_ID),
        ("", None),
    ],
    ids=["unset-root-with-key-id", "empty-root-with-key-id", "blank-root-with-key-id", "explicit-empty-root"],
)
def test_missing_custody_root_refuses_to_start_with_clear_error(
    tmp_path, monkeypatch, root_value, key_id_value
):
    """@positive-control(mcp-custody-root-env): missing/empty root fails closed rather than writing raw DEKs."""
    db_path = tmp_path / "memory.sqlite"
    monkeypatch.setenv("HEARTWOOD_DB_PATH", str(db_path))
    monkeypatch.setenv("HEARTWOOD_TENANT", TENANT)
    if root_value is None:
        monkeypatch.delenv("HEARTWOOD_KEY_CUSTODY_ROOT_B64", raising=False)
    else:
        monkeypatch.setenv("HEARTWOOD_KEY_CUSTODY_ROOT_B64", root_value)
    if key_id_value is None:
        monkeypatch.delenv("HEARTWOOD_KEY_CUSTODY_KEY_ID", raising=False)
    else:
        monkeypatch.setenv("HEARTWOOD_KEY_CUSTODY_KEY_ID", key_id_value)

    for entry in (_build_stdio_server, build_server):
        with pytest.raises(ValueError) as exc_info:
            entry()
        msg = str(exc_info.value)
        assert "HEARTWOOD_KEY_CUSTODY_ROOT_B64" in msg
        assert "missing" in msg.lower()
        assert "Heartwood initialization failed" not in msg
        if key_id_value:
            assert key_id_value in msg

    sub_env: dict[str, str] = {"HEARTWOOD_DB_PATH": str(db_path), "HEARTWOOD_TENANT": TENANT}
    if root_value is not None:
        sub_env["HEARTWOOD_KEY_CUSTODY_ROOT_B64"] = root_value
    if key_id_value is not None:
        sub_env["HEARTWOOD_KEY_CUSTODY_KEY_ID"] = key_id_value
    done = subprocess.run(
        [sys.executable, "-m", "heartwood.adapters.mcp_server"],
        env=_clean_env(sub_env),
        input="",
        text=True,
        capture_output=True,
        timeout=15,
    )
    assert done.returncode != 0
    assert "HEARTWOOD_KEY_CUSTODY_ROOT_B64" in done.stderr
    assert "missing" in done.stderr.lower()
    assert not db_path.exists()


@pytest.mark.parametrize(
    ("bad_root", "expected_keyword", "sentinel"),
    [
        (
            "not valid base64! SENTINEL_BAD_B64_9F2A with spaces and enough words to exceed 32 bytes",
            "base64",
            "SENTINEL_BAD_B64_9F2A",
        ),
        (
            "SENTINELBADPAD" + "A" * 29 + "==",
            "base64",
            "SENTINELBADPAD",
        ),
        (
            "SENTINELMOD1" + "A" * 33,
            "base64",
            "SENTINELMOD1",
        ),
        (
            "SENTINEL+MIX-ALPHA/BETA_" + "A" * 20,
            "base64",
            "SENTINEL+MIX",
        ),
        (
            root_to_b64(bytes([19]) * 16),
            "length",
            root_to_b64(bytes([19]) * 16),
        ),
        (
            root_to_b64(bytes([23]) * 31),
            "length",
            root_to_b64(bytes([23]) * 31),
        ),
    ],
    ids=[
        "non-base64-long-text",
        "invalid-padding",
        "invalid-mod4-length",
        "mixed-std-and-urlsafe-alphabet",
        "too-short-16-bytes",
        "too-short-31-bytes",
    ],
)
def test_invalid_base64_and_wrong_length_custody_root_refuse_without_echo(
    tmp_path, monkeypatch, bad_root, expected_keyword, sentinel
):
    """@positive-control(mcp-custody-root-env): invalid base64 or short root fails clearly without echo."""
    db_path = tmp_path / "memory.sqlite"
    monkeypatch.setenv("HEARTWOOD_DB_PATH", str(db_path))
    monkeypatch.setenv("HEARTWOOD_TENANT", TENANT)
    monkeypatch.setenv("HEARTWOOD_KEY_CUSTODY_ROOT_B64", bad_root)
    monkeypatch.setenv("HEARTWOOD_KEY_CUSTODY_KEY_ID", KEY_ID)

    for entry in (_build_stdio_server, build_server):
        with pytest.raises(ValueError) as exc_info:
            entry()
        msg = str(exc_info.value)
        assert "HEARTWOOD_KEY_CUSTODY_ROOT_B64" in msg
        assert expected_keyword in msg.lower()
        assert "Heartwood initialization failed" not in msg
        assert bad_root not in msg
        assert sentinel not in msg

    done = subprocess.run(
        [sys.executable, "-m", "heartwood.adapters.mcp_server"],
        env=_clean_env({
            "HEARTWOOD_DB_PATH": str(db_path),
            "HEARTWOOD_TENANT": TENANT,
            "HEARTWOOD_KEY_CUSTODY_ROOT_B64": bad_root,
            "HEARTWOOD_KEY_CUSTODY_KEY_ID": KEY_ID,
        }),
        input="",
        text=True,
        capture_output=True,
        timeout=15,
    )
    assert done.returncode != 0
    assert "HEARTWOOD_KEY_CUSTODY_ROOT_B64" in done.stderr
    assert expected_keyword in done.stderr.lower()
    assert bad_root not in done.stderr
    assert sentinel not in done.stderr
    assert not db_path.exists()


def test_standard_padded_base64_32_byte_root_is_accepted(tmp_path, monkeypatch):
    std_b64 = base64.b64encode(bytes([251, 255, 254, 239]) * 8).decode("ascii")
    assert "+" in std_b64 and "/" in std_b64 and std_b64.endswith("=")
    monkeypatch.setenv("HEARTWOOD_DB_PATH", str(tmp_path / "memory.sqlite"))
    monkeypatch.setenv("HEARTWOOD_TENANT", TENANT)
    monkeypatch.setenv("HEARTWOOD_KEY_CUSTODY_ROOT_B64", std_b64)
    monkeypatch.setenv("HEARTWOOD_KEY_CUSTODY_KEY_ID", KEY_ID)
    assert _build_stdio_server() is not None


def test_malformed_envelope_and_newline_key_id_fail_closed_safely(tmp_path, monkeypatch):
    db_path = tmp_path / "memory.sqlite"
    emb, rer = dev_models()
    with closing(Heartwood(path=db_path, tenant=TENANT, embedder=emb, reranker=rer)) as db:
        db.remember("Seed schema.", subject="subject:init", created_by="agent:test")

    # Non-object JSON envelope (hwkw1:[1]) must fail closed with ValueError, not AttributeError.
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute(
            "INSERT OR REPLACE INTO keys (tenant, subject, dek, state) VALUES (?, ?, ?, 'active')",
            (TENANT, "subject:badjson", b"hwkw1:[1]"),
        )
    monkeypatch.setenv("HEARTWOOD_DB_PATH", str(db_path))
    monkeypatch.setenv("HEARTWOOD_TENANT", TENANT)
    monkeypatch.setenv("HEARTWOOD_KEY_CUSTODY_ROOT_B64", TEST_ROOT_B64)
    monkeypatch.setenv("HEARTWOOD_KEY_CUSTODY_KEY_ID", KEY_ID)
    with pytest.raises(ValueError, match="missing or unreadable key ID"):
        _build_stdio_server()

    # Store-supplied key ID containing a newline must be quoted rather than injected raw.
    injected_env = b"hwkw1:" + json.dumps({"v": 1, "key_id": "bad\nid"}).encode("utf-8")
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute("DELETE FROM keys WHERE tenant=?", (TENANT,))
        conn.execute(
            "INSERT INTO keys (tenant, subject, dek, state) VALUES (?, ?, ?, 'active')",
            (TENANT, "subject:nl", injected_env),
        )
    monkeypatch.delenv("HEARTWOOD_KEY_CUSTODY_ROOT_B64", raising=False)
    monkeypatch.delenv("HEARTWOOD_KEY_CUSTODY_KEY_ID", raising=False)
    with pytest.raises(ValueError) as nl_exc:
        _build_stdio_server()
    assert "\n" not in str(nl_exc.value)
    assert "'bad\\nid'" in str(nl_exc.value)


def test_other_tenant_different_root_same_key_id_does_not_block_unrelated_tenant(tmp_path, monkeypatch):
    db_path = tmp_path / "memory.sqlite"
    emb, rer = dev_models()
    with closing(
        Heartwood(
            path=db_path,
            tenant="tenant:other",
            embedder=emb,
            reranker=rer,
            key_custodian=LocalKmsCustodian(bytes([99]) * 32, key_id=KEY_ID),
        )
    ) as db:
        db.remember("Other tenant memory.", subject="subject:other", created_by="agent:other")

    monkeypatch.setenv("HEARTWOOD_DB_PATH", str(db_path))
    monkeypatch.setenv("HEARTWOOD_TENANT", TENANT)
    monkeypatch.setenv("HEARTWOOD_KEY_CUSTODY_ROOT_B64", TEST_ROOT_B64)
    monkeypatch.setenv("HEARTWOOD_KEY_CUSTODY_KEY_ID", KEY_ID)
    assert _build_stdio_server() is not None


@pytest.mark.parametrize(
    ("bad_root", "expected_phrases"),
    [
        (f'"{TEST_ROOT_B64}"', ("remove the quotes", "quotes")),
        (f"'{TEST_ROOT_B64}'", ("remove the quotes", "quotes")),
        (f"{TEST_ROOT_B64}\r\n", ("remove the trailing line break", "line break")),
        (f"{TEST_ROOT_B64}\n", ("remove the trailing line break", "line break")),
        (f"{TEST_ROOT_B64}\r", ("remove the trailing line break", "line break")),
        (f" {TEST_ROOT_B64} ", ("whitespace",)),
        (f'"{TEST_ROOT_B64}"\r\n', ("quotes", "trailing line break")),
    ],
    ids=[
        "double-quoted",
        "single-quoted",
        "trailing-crlf",
        "trailing-lf",
        "trailing-cr",
        "surrounding-spaces",
        "quoted-with-crlf",
    ],
)
def test_custody_root_quotes_and_trailing_linebreak_give_actionable_error_without_echo(
    tmp_path, monkeypatch, bad_root, expected_phrases
):
    """@positive-control(mcp-custody-root-quotes-crlf): fails on 0e6663a5, passes on head."""
    db_path = tmp_path / "memory.sqlite"
    monkeypatch.setenv("HEARTWOOD_DB_PATH", str(db_path))
    monkeypatch.setenv("HEARTWOOD_TENANT", TENANT)
    monkeypatch.setenv("HEARTWOOD_KEY_CUSTODY_ROOT_B64", bad_root)
    monkeypatch.setenv("HEARTWOOD_KEY_CUSTODY_KEY_ID", KEY_ID)

    for entry in (_build_stdio_server, build_server):
        with pytest.raises(ValueError) as exc_info:
            entry()
        msg = str(exc_info.value)
        assert "HEARTWOOD_KEY_CUSTODY_ROOT_B64" in msg
        assert "base64" in msg.lower()
        for phrase in expected_phrases:
            assert phrase in msg.lower()
        assert TEST_ROOT_B64 not in msg
        assert bad_root not in msg

    done = subprocess.run(
        [sys.executable, "-m", "heartwood.adapters.mcp_server"],
        env=_clean_env({
            "HEARTWOOD_DB_PATH": str(db_path),
            "HEARTWOOD_TENANT": TENANT,
            "HEARTWOOD_KEY_CUSTODY_ROOT_B64": bad_root,
            "HEARTWOOD_KEY_CUSTODY_KEY_ID": KEY_ID,
        }),
        input="",
        text=True,
        capture_output=True,
        timeout=15,
    )
    assert done.returncode == 1
    assert len(done.stderr.strip().splitlines()) == 1
    for phrase in expected_phrases:
        assert phrase in done.stderr.lower()
    assert TEST_ROOT_B64 not in done.stderr
    assert bad_root not in done.stderr
    assert not db_path.exists()

