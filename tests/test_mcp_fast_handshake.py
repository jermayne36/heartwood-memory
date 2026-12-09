"""The stdio catalog is available before the first tool initializes Heartwood."""
from __future__ import annotations

import asyncio
import json
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
from threading import Barrier

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from heartwood import __version__
from heartwood.adapters import mcp_server
from heartwood.importers.markdown import dev_models


ROOT = Path(__file__).resolve().parents[1]
MODEL_STUB = """
import time
from heartwood import client
from heartwood.adapters.mcp_server import main
from heartwood.importers.markdown import dev_models

def load_embedder():
    time.sleep(1.5)
    return dev_models()[0]

client.get_embedder = load_embedder
client.get_reranker = lambda: dev_models()[1]
main()
"""
FAILING_MODEL = """
from pathlib import Path
from heartwood import client
from heartwood.adapters.mcp_server import main

def load_embedder():
    with Path('model-load-attempts').open('a') as attempts:
        attempts.write('attempt\\n')
    raise RuntimeError('model loader test detail')

client.get_embedder = load_embedder
main()
"""


def _server_parameters(tmp_path, code):
    env = {key: os.environ[key] for key in ("HOME", "PATH", "TMPDIR", "SYSTEMROOT") if key in os.environ}
    env.update({
        "PYTHONPATH": str(ROOT),
        "HEARTWOOD_DB_PATH": str(tmp_path / "store.db"),
        "HEARTWOOD_TENANT": "tenant:handshake",
        "HEARTWOOD_MCP_PRINCIPAL_ID": "agent:handshake",
        "HEARTWOOD_MCP_ALLOWED_TOOLS": "recall,health",
    })
    return StdioServerParameters(command=sys.executable, args=["-c", code], env=env, cwd=tmp_path)


def test_initialize_and_list_tools_complete_before_model_load(tmp_path):
    async def handshake():
        start = time.perf_counter()
        async with stdio_client(_server_parameters(tmp_path, MODEL_STUB)) as (read, write):
            async with ClientSession(read, write, read_timeout_seconds=timedelta(seconds=10)) as session:
                info = await session.initialize()
                initialized = time.perf_counter() - start
                tools = (await session.list_tools()).tools
                listed = time.perf_counter() - start
                assert info.serverInfo.name == "heartwood"
                assert info.serverInfo.version == __version__
                assert {tool.name for tool in tools} == {"recall", "health"}
                print(f"initialize={initialized:.3f}s tools/list={listed:.3f}s")
                assert initialized < 1.0, f"initialize took {initialized:.3f}s"
                assert listed < 1.0, f"tools/list took {listed:.3f}s"
                assert (tmp_path / "store.db").stat().st_size == 0
                health = await session.call_tool("health", {})
                assert not health.isError
                assert (tmp_path / "store.db").stat().st_size > 0

    asyncio.run(handshake())


def test_concurrent_first_calls_build_once(tmp_path, monkeypatch):
    path = tmp_path / "store.db"
    monkeypatch.setenv("HEARTWOOD_DB_PATH", str(path))
    monkeypatch.setenv("HEARTWOOD_TENANT", "tenant:handshake")
    monkeypatch.setenv("HEARTWOOD_MCP_ALLOWED_TOOLS", "health")
    clients = []
    first_calls = Barrier(2, timeout=5)
    real_client = mcp_server.Heartwood

    def load_client(**kwargs):
        time.sleep(0.15)
        embedder, reranker = dev_models()
        client = real_client(**kwargs, embedder=embedder, reranker=reranker)
        clients.append(client)
        return client

    monkeypatch.setattr(mcp_server, "Heartwood", load_client)
    server = mcp_server._build_stdio_server()
    assert not clients
    monkeypatch.setenv("HEARTWOOD_DB_PATH", str(tmp_path / "other.db"))
    monkeypatch.setenv("HEARTWOOD_TENANT", "tenant:other")

    def call_health():
        first_calls.wait()
        return asyncio.run(server.call_tool("health", {}))

    try:
        with ThreadPoolExecutor(max_workers=2) as executor:
            calls = [executor.submit(call_health) for _ in range(2)]
            results = [call.result() for call in calls]
        assert len(clients) == 1
        assert clients[0].path == str(path)
        for result in results:
            content = result[0] if isinstance(result, tuple) else result
            assert json.loads(content[0].text)["tenants"] == ["tenant:handshake"]
    finally:
        for client in clients:
            client.close()


def test_first_tool_call_reports_initialization_failure(tmp_path):
    async def call():
        async with stdio_client(_server_parameters(tmp_path, FAILING_MODEL)) as (read, write):
            async with ClientSession(read, write, read_timeout_seconds=timedelta(seconds=10)) as session:
                await session.initialize()
                assert (await session.list_tools()).tools
                for _ in range(2):
                    result = await session.call_tool("health", {})
                    assert result.isError
                    assert "Heartwood initialization failed" in result.content[0].text
                    assert "model loader test detail" not in result.content[0].text

    asyncio.run(call())
    assert (tmp_path / "model-load-attempts").read_text() == "attempt\n"


def test_undeclared_arguments_are_rejected_before_initialization(tmp_path):
    async def call():
        async with stdio_client(_server_parameters(tmp_path, FAILING_MODEL)) as (read, write):
            async with ClientSession(read, write, read_timeout_seconds=timedelta(seconds=10)) as session:
                await session.initialize()
                schema = next(tool.inputSchema for tool in (await session.list_tools()).tools if tool.name == "recall")
                assert schema["additionalProperties"] is False
                for argument, message in (
                    ({"principal_id": "agent:other"}, "principal_id cannot be set by an MCP client"),
                    ({"unexpected": "value"}, "unknown arguments: unexpected"),
                ):
                    result = await session.call_tool("recall", {"cue": "test", **argument})
                    assert result.isError
                    assert message in result.content[0].text
                assert not (tmp_path / "model-load-attempts").exists()

    asyncio.run(call())
