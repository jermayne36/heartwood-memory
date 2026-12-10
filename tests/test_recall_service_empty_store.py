"""Readiness tests for empty stores and embedding-dimension mismatches."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from urllib import error, request

import numpy as np
import pytest

import heartwood.recall_service as recall_service
from heartwood.client import Heartwood
from heartwood.recall_service import RecallEngine, RecallReadinessError

ROOT = Path(__file__).resolve().parents[1]

_NON_DEV_EMBEDDER_NAME = "sentence-transformers/all-MiniLM-L6-v2@fixture"
_NON_DEV_RERANKER_NAME = "cross-encoder/ms-marco-MiniLM-L-6-v2@fixture"


def _stub_embedder(dim: int, name: str = _NON_DEV_EMBEDDER_NAME):
    def encode(texts: list[str]) -> list[np.ndarray]:
        vec = np.zeros(dim, dtype=np.float32)
        if dim > 0:
            vec[0] = 1.0
        return [vec.copy() for _ in texts]

    return encode, name


def _stub_reranker(name: str = _NON_DEV_RERANKER_NAME):
    def score(_query: str, docs: list[str]) -> list[float]:
        return [0.5 for _ in docs]

    return score, name


def _install_non_dev_models(monkeypatch: pytest.MonkeyPatch, *, dim: int = 384) -> None:
    monkeypatch.delenv("HEARTWOOD_RECALL_SOURCE_ROOTS", raising=False)
    monkeypatch.delenv("HEARTWOOD_RECALL_INGESTION_SLA_S", raising=False)
    monkeypatch.delenv("HEARTWOOD_RECALL_TENANT_MAP_JSON", raising=False)
    monkeypatch.delenv("HEARTWOOD_RECALL_PREFIX_EPISTEMIC_MAP_JSON", raising=False)
    monkeypatch.setattr(recall_service, "get_embedder", lambda: _stub_embedder(dim))
    monkeypatch.setattr(recall_service, "get_reranker", lambda: _stub_reranker())


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _request_json(url: str, *, token: str | None = None) -> dict:
    headers = {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = request.Request(url, headers=headers, method="GET")
    with request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _wait_health(base_url: str, proc: subprocess.Popen, timeout_s: float = 15.0) -> dict:
    deadline = time.monotonic() + timeout_s
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            stdout, stderr = proc.communicate(timeout=5)
            raise AssertionError(
                f"recall daemon exited before becoming healthy (rc={proc.returncode})\n"
                f"stdout={stdout}\nstderr={stderr}"
            )
        try:
            return _request_json(base_url + "/health")
        except (error.URLError, OSError) as exc:
            last_error = exc
            time.sleep(0.05)
    raise AssertionError(f"recall daemon did not answer /health in {timeout_s}s: {last_error}")


def test_empty_store_passes_readiness(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    _install_non_dev_models(monkeypatch, dim=384)
    db_path = tmp_path / "heartwood.db"

    engine = RecallEngine(
        db_path=db_path,
        default_tenant="tenant:fresh",
        dev_models=False,
    )
    try:
        readiness = engine.assert_ready_to_serve(allow_dev_models=False)
        assert readiness["ok"] is True
        assert readiness["embedder"]["dimension"] == 384
        assert readiness["embedder"]["dev_fallback"] is False
        assert readiness["reranker"]["dev_fallback"] is False
        assert readiness["db_embedding_dimensions"] == []
        assert readiness["checks"] == {
            "non_dev_embedder": True,
            "non_dev_reranker": True,
            "db_dimension_match": True,
            "ingestion_lag_within_sla": True,
        }
        warmed = engine.warm(["tenant:fresh"])
        assert warmed["ok"] is True
        assert warmed["warmed_text_cache_count"] == 0
        recalled = engine.recall({"query": "initial check", "tenant": "tenant:fresh"})
        assert recalled["ok"] is True
        assert recalled["results"] == []
    finally:
        engine.close()


def test_store_with_only_unindexed_memories_passes_readiness(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    _install_non_dev_models(monkeypatch, dim=384)
    db_path = tmp_path / "heartwood.db"

    client = Heartwood(
        path=str(db_path),
        tenant="tenant:fresh",
        embedder=_stub_embedder(256),
        reranker=_stub_reranker(),
    )
    try:
        client.remember(
            "Unindexed record does not constrain indexed embedding dimensions.",
            subject="ops:unindexed",
            created_by="agent:test",
            indexed=False,
        )
    finally:
        client.close()

    engine = RecallEngine(
        db_path=db_path,
        default_tenant="tenant:fresh",
        dev_models=False,
    )
    try:
        readiness = engine.assert_ready_to_serve(allow_dev_models=False)
        assert readiness["ok"] is True
        assert readiness["db_embedding_dimensions"] == []
        assert readiness["checks"]["db_dimension_match"] is True
    finally:
        engine.close()


def test_serve_recall_starts_on_empty_store_with_non_dev_models(tmp_path: Path):
    db_path = tmp_path / "heartwood.db"
    diag_log = tmp_path / "serve-recall.diag.log"
    port = _free_port()
    token = "empty-store-readiness-token"
    base_url = f"http://127.0.0.1:{port}"

    stub_runner = f"""
import numpy as np
import heartwood.recall_service as recall_service

def _embed(texts):
    vec = np.zeros(384, dtype=np.float32)
    vec[0] = 1.0
    return [vec.copy() for _ in texts]

def _rerank(_query, docs):
    return [0.5 for _ in docs]

recall_service.get_embedder = lambda: (_embed, {_NON_DEV_EMBEDDER_NAME!r})
recall_service.get_reranker = lambda: (_rerank, {_NON_DEV_RERANKER_NAME!r})
recall_service.serve_recall(
    db_path={str(db_path)!r},
    host="127.0.0.1",
    port={port},
    default_tenant="tenant:fresh",
    token={token!r},
    dev_models=False,
    warm_on_start=True,
)
"""
    env = {
        key: os.environ[key]
        for key in ("HOME", "PATH", "TMPDIR", "SYSTEMROOT")
        if key in os.environ
    }
    env.update(
        {
            "PYTHONPATH": str(ROOT),
            "HEARTWOOD_RECALL_LOCAL_DIAGNOSTICS": "1",
            "HEARTWOOD_RECALL_DIAG_LOG": str(diag_log),
        }
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", stub_runner],
        cwd=str(ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        health = _wait_health(base_url, proc)
        assert health == {"ok": True, "service": "heartwood-recall"}
        readiness = _request_json(base_url + "/local/readiness", token=token)
        assert readiness["ok"] is True
        assert readiness["db_embedding_dimensions"] == []
        assert readiness["checks"]["non_dev_embedder"] is True
        assert readiness["checks"]["non_dev_reranker"] is True
        assert readiness["checks"]["db_dimension_match"] is True
        assert readiness["checks"]["ingestion_lag_within_sla"] is True
    finally:
        proc.terminate()
        try:
            proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate(timeout=5)


def test_mismatched_dimension_still_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    _install_non_dev_models(monkeypatch, dim=384)
    db_path = tmp_path / "heartwood.db"

    client = Heartwood(
        path=str(db_path),
        tenant="tenant:mismatch",
        embedder=_stub_embedder(256),
        reranker=_stub_reranker(),
    )
    try:
        client.remember(
            "Stored with a 256-dim embedding.",
            subject="ops:dim256",
            created_by="agent:test",
        )
    finally:
        client.close()

    engine = RecallEngine(
        db_path=db_path,
        default_tenant="tenant:mismatch",
        dev_models=False,
    )
    try:
        with pytest.raises(RecallReadinessError) as raised:
            engine.assert_ready_to_serve(allow_dev_models=False)
        readiness = raised.value.readiness
        assert readiness["ok"] is False
        assert readiness["embedder"]["dimension"] == 384
        assert readiness["db_embedding_dimensions"] == [256]
        assert readiness["checks"]["non_dev_embedder"] is True
        assert readiness["checks"]["non_dev_reranker"] is True
        assert readiness["checks"]["db_dimension_match"] is False
        assert readiness["checks"]["ingestion_lag_within_sla"] is True
    finally:
        engine.close()


def test_multiple_dimensions_still_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    _install_non_dev_models(monkeypatch, dim=384)
    db_path = tmp_path / "heartwood.db"

    for dim, subject in ((256, "ops:dim256"), (384, "ops:dim384")):
        client = Heartwood(
            path=str(db_path),
            tenant="tenant:mixed",
            embedder=_stub_embedder(dim),
            reranker=_stub_reranker(),
        )
        try:
            client.remember(
                f"Stored with a {dim}-dim embedding.",
                subject=subject,
                created_by=f"agent:writer-{dim}",
            )
        finally:
            client.close()

    engine = RecallEngine(
        db_path=db_path,
        default_tenant="tenant:mixed",
        dev_models=False,
    )
    try:
        with pytest.raises(RecallReadinessError) as raised:
            engine.assert_ready_to_serve(allow_dev_models=False)
        readiness = raised.value.readiness
        assert readiness["ok"] is False
        assert readiness["embedder"]["dimension"] == 384
        assert readiness["db_embedding_dimensions"] == [256, 384]
        assert readiness["checks"]["non_dev_embedder"] is True
        assert readiness["checks"]["non_dev_reranker"] is True
        assert readiness["checks"]["db_dimension_match"] is False
        assert readiness["checks"]["ingestion_lag_within_sla"] is True
    finally:
        engine.close()


def test_empty_store_still_rejects_dev_models(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.delenv("HEARTWOOD_RECALL_SOURCE_ROOTS", raising=False)
    db_path = tmp_path / "heartwood.db"

    engine = RecallEngine(
        db_path=db_path,
        default_tenant="tenant:fresh",
        dev_models=True,
    )
    try:
        with pytest.raises(RecallReadinessError) as raised:
            engine.assert_ready_to_serve(allow_dev_models=False)
        readiness = raised.value.readiness
        assert readiness["ok"] is False
        assert readiness["db_embedding_dimensions"] == []
        assert readiness["checks"]["non_dev_embedder"] is False
        assert readiness["checks"]["non_dev_reranker"] is False
    finally:
        engine.close()


def test_empty_store_still_fails_when_ingestion_lag_exceeds_sla(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    _install_non_dev_models(monkeypatch, dim=384)
    db_path = tmp_path / "heartwood.db"
    source_root = tmp_path / "memory"
    source_root.mkdir()
    stale_file = source_root / "stale.md"
    stale_file.write_text("# Stale note\n\nWaiting for import.\n", encoding="utf-8")
    stale_mtime = time.time() - 7200
    os.utime(stale_file, (stale_mtime, stale_mtime))
    monkeypatch.setenv("HEARTWOOD_RECALL_SOURCE_ROOTS", str(source_root))
    monkeypatch.setenv("HEARTWOOD_RECALL_INGESTION_SLA_S", "3600")

    engine = RecallEngine(
        db_path=db_path,
        default_tenant="tenant:fresh",
        dev_models=False,
    )
    try:
        with pytest.raises(RecallReadinessError) as raised:
            engine.assert_ready_to_serve(allow_dev_models=False)
        readiness = raised.value.readiness
        assert readiness["ok"] is False
        assert readiness["checks"]["ingestion_lag_within_sla"] is False
        assert readiness["ingestion"]["pending_sources_count"] == 1
    finally:
        engine.close()


def test_indexed_memory_with_missing_embedding_dimension_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    _install_non_dev_models(monkeypatch, dim=384)
    db_path = tmp_path / "heartwood.db"

    client = Heartwood(
        path=str(db_path),
        tenant="tenant:corrupt",
        embedder=_stub_embedder(384),
        reranker=_stub_reranker(),
    )
    try:
        mem_id = client.remember(
            "Indexed record whose embedding is later cleared.",
            subject="ops:corrupt",
            created_by="agent:test",
        )
        client.store.conn.execute(
            "UPDATE memories SET emb=NULL, emb_dim=0 WHERE id=?",
            (mem_id,),
        )
        client.store.conn.commit()
    finally:
        client.close()

    engine = RecallEngine(
        db_path=db_path,
        default_tenant="tenant:corrupt",
        dev_models=False,
    )
    try:
        with pytest.raises(RecallReadinessError) as raised:
            engine.assert_ready_to_serve(allow_dev_models=False)
        readiness = raised.value.readiness
        assert readiness["ok"] is False
        assert readiness["db_embedding_dimensions"] == []
        assert readiness["checks"]["db_dimension_match"] is False
    finally:
        engine.close()
