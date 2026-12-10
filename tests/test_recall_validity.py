"""Default-recall validity-window regressions.

Recall enforces `valid_from` / `valid_until` on every query. `effective_at` only
moves the reference time; it is not the switch that turns the filter on.
"""
import asyncio
import json
import os
import sys
from datetime import datetime, timedelta, timezone

import numpy as np
import pytest
from mcp.server.fastmcp.exceptions import ToolError

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from heartwood import Heartwood, Principal  # noqa: E402
from heartwood.adapters.mcp_server import MCPMemoryAPI, build_server  # noqa: E402
from heartwood.adapters.memory_tool import MemoryToolBackend  # noqa: E402
from heartwood.retrieval import _hashing_embed, tokenize  # noqa: E402


TENANT = "tenant:recall-validity"

NOW = datetime.now(timezone.utc)
PAST = (NOW - timedelta(days=1)).isoformat()
FUTURE = (NOW + timedelta(days=1)).isoformat()


def _rerank(query, texts):
    q = set(tokenize(query))
    scores = np.zeros(len(texts), dtype=np.float32)
    for index, text in enumerate(texts):
        d = set(tokenize(text))
        scores[index] = len(q & d) / (len(q | d) or 1)
    return scores


def _db() -> Heartwood:
    return Heartwood(
        path=":memory:",
        tenant=TENANT,
        embedder=(_hashing_embed, "test-hashing-embedder"),
        reranker=(_rerank, "test-lexical-reranker"),
    )


def _principal() -> Principal:
    return Principal(id="agent:test", tenant=TENANT, clearance="internal")


def _ids(recalled) -> set[str]:
    return {result["id"] for result in recalled["results"]}


def _seed(db) -> tuple[str, str]:
    """Return (live_id, expired_id) for the same cue."""
    live = db.remember(
        "Gamma retention rule: the live record is current.",
        subject="policy:gamma",
        created_by="agent:test",
    )
    expired = db.remember(
        "Gamma retention rule: the expired record is retired.",
        subject="policy:gamma",
        created_by="agent:test",
        valid_until=PAST,
    )
    return live, expired


def test_default_recall_excludes_expired_memory():
    """The literal production query shape — no filters argument at all."""
    db = _db()
    live, expired = _seed(db)

    # Positional/kwarg shape used by the warm-recall service and every team caller.
    no_filters = db.recall("gamma retention rule", principal=_principal(), k=10, topc=10)
    assert expired not in _ids(no_filters), "expired record leaked into default recall"
    assert live in _ids(no_filters), "validity filter must not drop the live record"

    # `filters={}` and `filters=None` are the other two filter-less call shapes.
    empty_filters = db.recall(
        "gamma retention rule", principal=_principal(), filters={}, k=10, topc=10
    )
    null_filters = db.recall(
        "gamma retention rule", principal=_principal(), filters=None, k=10, topc=10
    )
    assert _ids(empty_filters) == _ids(no_filters) == _ids(null_filters) == {live}


def test_default_recall_excludes_not_yet_valid_memory():
    db = _db()
    live, _expired = _seed(db)
    scheduled = db.remember(
        "Gamma retention rule: the scheduled record is not live yet.",
        subject="policy:gamma",
        created_by="agent:test",
        valid_from=FUTURE,
    )

    default = db.recall("gamma retention rule", principal=_principal(), k=10, topc=10)
    assert scheduled not in _ids(default)
    assert _ids(default) == {live}


def test_effective_at_moves_the_reference_time_without_disabling_the_filter():
    db = _db()
    live, expired = _seed(db)

    # A reference time before expiry still sees the record: back-dated recall works.
    before_expiry = (NOW - timedelta(days=2)).isoformat()
    historical = db.recall(
        "gamma retention rule",
        principal=_principal(),
        filters={"effective_at": before_expiry},
        k=10,
        topc=10,
    )
    assert expired in _ids(historical)

    # A reference time after expiry excludes it — the pre-existing behaviour.
    current = db.recall(
        "gamma retention rule",
        principal=_principal(),
        filters={"effective_at": NOW.isoformat()},
        k=10,
        topc=10,
    )
    assert expired not in _ids(current)
    assert live in _ids(current)


def test_include_expired_is_the_explicit_opt_out():
    db = _db()
    live, expired = _seed(db)

    audit_view = db.recall(
        "gamma retention rule",
        principal=_principal(),
        filters={"include_expired": True},
        k=10,
        topc=10,
    )
    assert _ids(audit_view) == {live, expired}


def test_unparseable_effective_at_does_not_disable_validity_filtering():
    """A malformed reference time falls back to now instead of failing open."""
    db = _db()
    live, expired = _seed(db)

    for bad in ("", "not-a-timestamp", None):
        recalled = db.recall(
            "gamma retention rule",
            principal=_principal(),
            filters={"effective_at": bad},
            k=10,
            topc=10,
        )
        assert expired not in _ids(recalled), f"validity filter failed open for {bad!r}"
        assert live in _ids(recalled)


def test_explain_recall_reports_the_resolved_validity_reference():
    db = _db()
    _live, _expired = _seed(db)

    default = db.recall("gamma retention rule", principal=_principal(), k=10, topc=10)
    explained = db.explain_recall(default["recall_id"])
    assert explained["validity_enforced"] is True
    assert explained["effective_at"], "resolved reference time must be reported"

    opted_out = db.recall(
        "gamma retention rule",
        principal=_principal(),
        filters={"include_expired": True},
        k=10,
        topc=10,
    )
    assert db.explain_recall(opted_out["recall_id"])["validity_enforced"] is False


def _mcp_call(server, name: str, arguments: dict):
    output = asyncio.run(server.call_tool(name, arguments))
    if isinstance(output, dict):
        return output
    if isinstance(output, tuple):
        return output[1]
    return json.loads(output[0].text)


def test_shared_store_recall_hit_carries_created_by_created_at_and_valid_until():
    """(a) Bob recalls Alice's note and sees created_by, ISO-8601 UTC created_at, and valid_until."""
    db = _db()
    alice = Principal(id="agent:alice", tenant=TENANT, clearance="internal")
    bob = Principal(id="agent:bob", tenant=TENANT, clearance="internal")
    expiry = (NOW + timedelta(hours=2)).replace(microsecond=0)
    expiry_z = expiry.isoformat().replace("+00:00", "Z")

    timed_id = db.remember(
        "Gamma shared release freeze holds until 18:00 UTC.",
        subject="ops:release-freeze",
        created_by=alice.id,
        principal=alice,
        valid_until=expiry_z,
    )
    open_id = db.remember(
        "Gamma shared release checklist has no fixed expiry.",
        subject="ops:release-checklist",
        created_by=alice.id,
        principal=alice,
    )

    recalled = db.recall("gamma shared release", principal=bob, k=10, topc=10)
    by_id = {hit["id"]: hit for hit in recalled["results"]}
    assert timed_id in by_id
    assert open_id in by_id

    timed_hit = by_id[timed_id]
    assert timed_hit["created_by"] == alice.id
    assert isinstance(timed_hit["created_at"], str)
    parsed_created = datetime.fromisoformat(timed_hit["created_at"])
    assert parsed_created.tzinfo == timezone.utc
    expected_created = datetime.fromtimestamp(
        db.store.get_meta(timed_id)["created_at"], tz=timezone.utc
    ).isoformat()
    assert timed_hit["created_at"] == expected_created
    assert timed_hit["valid_until"] == expiry.isoformat()

    open_hit = by_id[open_id]
    assert open_hit["created_by"] == alice.id
    assert isinstance(open_hit["created_at"], str)
    assert datetime.fromisoformat(open_hit["created_at"]).tzinfo == timezone.utc
    assert open_hit["valid_until"] is None


def test_shared_store_recall_drops_note_one_second_past_valid_until():
    """(b) One second after valid_until, Bob's same recall no longer returns Alice's note."""
    db = _db()
    alice = Principal(id="agent:alice", tenant=TENANT, clearance="internal")
    bob = Principal(id="agent:bob", tenant=TENANT, clearance="internal")
    expiry = (NOW + timedelta(hours=2)).replace(microsecond=0)
    expiry_z = expiry.isoformat().replace("+00:00", "Z")

    mem_id = db.remember(
        "Gamma shared on-call handoff window for tonight.",
        subject="ops:handoff",
        created_by=alice.id,
        principal=alice,
        valid_until=expiry_z,
    )

    before = db.recall(
        "gamma shared on-call handoff window",
        principal=bob,
        filters={"effective_at": (expiry - timedelta(seconds=1)).isoformat()},
        k=10,
        topc=10,
    )
    assert mem_id in _ids(before)
    hit = next(item for item in before["results"] if item["id"] == mem_id)
    assert hit["created_by"] == alice.id
    assert isinstance(hit["created_at"], str)
    assert hit["valid_until"] == expiry.isoformat()

    after = db.recall(
        "gamma shared on-call handoff window",
        principal=bob,
        filters={"effective_at": (expiry + timedelta(seconds=1)).isoformat()},
        k=10,
        topc=10,
    )
    assert mem_id not in _ids(after)


def test_remember_rejects_unparseable_validity_bounds_and_normalizes_valid_instants():
    """(c) remember() refuses unparseable valid_until/valid_from before writing anything."""
    db = _db()
    for bad in ("not-a-date", "", "2026-13-45", True, False):
        with pytest.raises(ValueError, match="valid_until"):
            db.remember(
                "Gamma note with unreadable expiry.",
                subject="policy:gamma",
                created_by="agent:alice",
                valid_until=bad,
            )
        with pytest.raises(ValueError, match="valid_from"):
            db.remember(
                "Gamma note with unreadable start.",
                subject="policy:gamma",
                created_by="agent:alice",
                valid_from=bad,
            )

    assert db.store.memory_count() == 0
    assert list(db.store.iter_audit()) == []

    # Epoch seconds normalize to ISO-8601 UTC so recall honors them instead of failing open.
    past_epoch = (NOW - timedelta(hours=1)).timestamp()
    mem_id = db.remember(
        "Gamma note expired via epoch timestamp.",
        subject="policy:gamma",
        created_by="agent:alice",
        valid_until=past_epoch,
    )
    stored_until = db.store.get_meta(mem_id)["valid_until"]
    assert stored_until == datetime.fromtimestamp(past_epoch, tz=timezone.utc).isoformat()
    assert mem_id not in _ids(db.recall("gamma note expired", principal=_principal(), k=10, topc=10))


def test_memory_tool_working_create_without_valid_until_stores_and_recalls():
    """(d) A memory-tool create (kind='working', no valid_until) still stores and is recalled."""
    db = _db()
    alice = Principal(id="agent:alice", tenant=TENANT, clearance="internal")
    bob = Principal(id="agent:bob", tenant=TENANT, clearance="internal")
    backend = MemoryToolBackend(db, principal=alice)

    reply = backend.handle({
        "command": "create",
        "path": "/memories/lasting-guide.md",
        "file_text": "Gamma lasting memory-tool guide with no expiry.",
    })
    assert reply == "File created successfully at: /memories/lasting-guide.md"

    mem_id = backend.index["/memories/lasting-guide.md"]
    meta = db.store.get_meta(mem_id)
    assert meta["kind"] == "working"
    assert meta["valid_until"] is None

    recalled = db.recall("gamma lasting memory-tool guide", principal=bob, k=10, topc=10)
    assert mem_id in _ids(recalled)
    hit = next(item for item in recalled["results"] if item["id"] == mem_id)
    assert hit["kind"] == "working"
    assert hit["created_by"] == alice.id
    assert isinstance(hit["created_at"], str)
    assert datetime.fromisoformat(hit["created_at"]).tzinfo == timezone.utc
    assert hit["valid_until"] is None


def test_mcp_remember_passes_optional_valid_until(monkeypatch):
    """MCP remember (tool + MCPMemoryAPI) passes optional valid_until through and rejects garbage."""
    monkeypatch.setenv("HEARTWOOD_MCP_ALLOWED_TOOLS", "remember,recall")
    db = _db()
    alice = Principal(id="agent:alice", tenant=TENANT, clearance="internal")
    bob = Principal(id="agent:bob", tenant=TENANT, clearance="internal")
    expiry = (NOW + timedelta(hours=3)).replace(microsecond=0)
    expiry_z = expiry.isoformat().replace("+00:00", "Z")

    server, _db_out, _backend = build_server(db, principal=alice)
    tools = {tool.name: tool for tool in asyncio.run(server.list_tools())}
    remember_schema = tools["remember"].inputSchema
    assert "valid_until" in remember_schema["properties"]
    assert remember_schema["additionalProperties"] is False

    timed = _mcp_call(server, "remember", {
        "content": "Gamma MCP time-boxed status note.",
        "subject": "ops:mcp-status",
        "valid_until": expiry_z,
    })
    assert timed["ok"] is True
    assert db.store.get_meta(timed["id"])["valid_until"] == expiry.isoformat()

    open_note = _mcp_call(server, "remember", {
        "content": "Gamma MCP lasting note without valid_until.",
        "subject": "ops:mcp-lasting",
    })
    assert open_note["ok"] is True
    assert db.store.get_meta(open_note["id"])["valid_until"] is None

    api = MCPMemoryAPI(db)
    api_saved = api.remember(
        "Gamma MCP API time-boxed note.",
        subject="ops:mcp-api",
        created_by=alice.id,
        valid_until=expiry_z,
        principal=alice,
    )
    assert db.store.get_meta(api_saved["id"])["valid_until"] == expiry.isoformat()

    with pytest.raises(ToolError):
        _mcp_call(server, "remember", {
            "content": "Gamma MCP bad expiry.",
            "subject": "ops:mcp-bad",
            "valid_until": "not-a-date",
        })

    recalled_before = db.recall(
        "gamma mcp time-boxed status note",
        principal=bob,
        filters={"effective_at": (expiry - timedelta(seconds=1)).isoformat()},
        k=10,
        topc=10,
    )
    assert timed["id"] in _ids(recalled_before)
    recalled_after = db.recall(
        "gamma mcp time-boxed status note",
        principal=bob,
        filters={"effective_at": (expiry + timedelta(seconds=1)).isoformat()},
        k=10,
        topc=10,
    )
    assert timed["id"] not in _ids(recalled_after)
