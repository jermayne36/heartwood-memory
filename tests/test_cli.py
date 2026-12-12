"""CLI positive controls for anchor-fingerprint and doc wording contracts."""
from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from heartwood import Heartwood, LocalFileAnchorSink, LocalKmsCustodian, anchor_root_fingerprint  # noqa: E402
from heartwood.anchors import _anchor_private_key  # noqa: E402
from heartwood.importers.markdown import dev_models  # noqa: E402
from heartwood.key_custody import root_to_b64  # noqa: E402
from heartwood.store import Store  # noqa: E402

ROOT_BYTES = bytes([61]) * 32
ROOT_B64 = root_to_b64(ROOT_BYTES)
OTHER_ROOT_B64 = root_to_b64(bytes([62]) * 32)
KEY_ID = "cli-root-v1"


def _clean_env(extra: dict[str, str]) -> dict[str, str]:
    env = {key: os.environ[key] for key in ("HOME", "PATH", "TMPDIR", "SYSTEMROOT") if key in os.environ}
    env["PYTHONPATH"] = str(ROOT)
    env.update(extra)
    return env


def test_anchor_fingerprint_cli_prints_nonsecret_fingerprint_and_never_key(tmp_path):
    """@positive-control(anchor-fingerprint-cli): fails on 0e6663a5 (no command), passes on head."""
    db_path = tmp_path / "memory.sqlite"
    anchor_path = tmp_path / "audit-anchors.jsonl"
    out_file = tmp_path / "fp.json"

    # --no-init refuses before store exists and creates nothing.
    no_init = subprocess.run(
        [
            sys.executable, "-m", "heartwood.entrypoint", "anchor-fingerprint",
            "--db", str(db_path), "--anchors", str(anchor_path),
            "--key-id", KEY_ID, "--no-init",
        ],
        env=_clean_env({"HEARTWOOD_KEY_CUSTODY_ROOT_B64": ROOT_B64}),
        text=True,
        capture_output=True,
        timeout=20,
    )
    assert no_init.returncode == 1
    assert not db_path.exists()
    assert ROOT_B64 not in no_init.stdout + no_init.stderr

    # Default run initializes chain_id and prints non-secret JSON.
    done = subprocess.run(
        [
            sys.executable, "-m", "heartwood.entrypoint", "anchor-fingerprint",
            "--db", str(db_path), "--anchors", str(anchor_path),
            "--key-id", KEY_ID, "--output", str(out_file),
        ],
        env=_clean_env({"HEARTWOOD_KEY_CUSTODY_ROOT_B64": ROOT_B64}),
        text=True,
        capture_output=True,
        timeout=20,
    )
    assert done.returncode == 0, done.stderr
    payload = json.loads(done.stdout)
    assert json.loads(out_file.read_text(encoding="utf-8")) == payload
    assert payload["ok"] is True
    assert payload["db_path"] == str(db_path.resolve())
    assert payload["anchor_path"] == str(anchor_path.resolve())
    assert payload["signing_key_id"] == KEY_ID
    assert payload["verification_root_fingerprint"].startswith("sha256:")
    assert len(payload["verification_root_fingerprint"]) == 7 + 64
    assert db_path.stat().st_mode & 0o777 == 0o600
    assert not anchor_path.exists()

    # Exact parity with anchor_root_fingerprint() + Store.chain_id().
    store = Store(db_path)
    try:
        chain_id = store.chain_id()
    finally:
        store.close()
    assert payload["chain_id"] == chain_id
    custodian = LocalKmsCustodian(ROOT_BYTES, key_id=KEY_ID)
    sink = LocalFileAnchorSink(anchor_path)
    expected = anchor_root_fingerprint(custodian, chain_id=chain_id, sink_id=sink.sink_id)
    assert payload["verification_root_fingerprint"] == expected

    # Neither custody root nor derived Ed25519 private key may appear in any output.
    private_bytes = _anchor_private_key(
        custodian, chain_id=chain_id, sink_id=sink.sink_id
    ).private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    secrets_to_check = {
        ROOT_B64,
        base64.b64encode(ROOT_BYTES).decode("ascii"),
        ROOT_BYTES.hex(),
        root_to_b64(private_bytes),
        base64.b64encode(private_bytes).decode("ascii"),
        private_bytes.hex(),
    }
    combined = done.stdout + done.stderr + out_file.read_text(encoding="utf-8")
    for secret in secrets_to_check:
        assert secret not in combined

    # --raw and alias return the exact bare fingerprint line.
    raw = subprocess.run(
        [
            sys.executable, "-m", "heartwood.entrypoint", "anchor-root-fingerprint",
            "--db", str(db_path), "--anchors", str(anchor_path),
            "--key-id", KEY_ID, "--raw", "--no-init",
        ],
        env=_clean_env({"HEARTWOOD_KEY_CUSTODY_ROOT_B64": ROOT_B64}),
        text=True,
        capture_output=True,
        timeout=20,
    )
    assert raw.returncode == 0, raw.stderr
    assert raw.stdout.strip() == expected
    assert "\n" not in raw.stdout.strip()


def test_anchor_fingerprint_changes_when_root_key_id_anchor_path_or_store_changes(tmp_path):
    db1 = tmp_path / "store1.sqlite"
    db2 = tmp_path / "store2.sqlite"
    a1 = tmp_path / "anchors1.jsonl"
    a2 = tmp_path / "anchors2.jsonl"

    def run_raw(db: Path, anchor: Path, root_b64: str, key_id: str) -> str:
        done = subprocess.run(
            [
                sys.executable, "-m", "heartwood.entrypoint", "anchor-fingerprint",
                "--db", str(db), "--anchors", str(anchor),
                "--key-id", key_id, "--raw",
            ],
            env=_clean_env({"HEARTWOOD_KEY_CUSTODY_ROOT_B64": root_b64}),
            text=True,
            capture_output=True,
            timeout=20,
        )
        assert done.returncode == 0, done.stderr
        return done.stdout.strip()

    fp_base = run_raw(db1, a1, ROOT_B64, KEY_ID)
    assert run_raw(db1, a1, ROOT_B64, KEY_ID) == fp_base
    assert run_raw(db1, a2, ROOT_B64, KEY_ID) != fp_base
    assert run_raw(db1, a1, OTHER_ROOT_B64, KEY_ID) != fp_base
    assert run_raw(db1, a1, ROOT_B64, "other-key-id") != fp_base
    assert run_raw(db2, a1, ROOT_B64, KEY_ID) != fp_base


def test_anchor_fingerprint_refuses_missing_key_id_on_wrapped_store_and_bad_roots(tmp_path):
    db_path = tmp_path / "wrapped.sqlite"
    anchor_path = tmp_path / "audit-anchors.jsonl"
    emb, rer = dev_models()
    db = Heartwood(
        path=db_path,
        tenant="tenant:cli",
        embedder=emb,
        reranker=rer,
        key_custodian=LocalKmsCustodian(ROOT_BYTES, key_id=KEY_ID),
    )
    try:
        db.remember("Seeded wrapped memory.", subject="subject:alpha", created_by="agent:cli")
    finally:
        db.close()

    # Omitting --key-id and HEARTWOOD_KEY_CUSTODY_KEY_ID refuses to default to env-root.
    missing_kid = subprocess.run(
        [
            sys.executable, "-m", "heartwood.entrypoint", "anchor-fingerprint",
            "--db", str(db_path), "--anchors", str(anchor_path),
        ],
        env=_clean_env({"HEARTWOOD_KEY_CUSTODY_ROOT_B64": ROOT_B64}),
        text=True,
        capture_output=True,
        timeout=20,
    )
    assert missing_kid.returncode == 1
    assert KEY_ID in missing_kid.stderr
    assert ROOT_B64 not in missing_kid.stderr

    # Quoted / trailing CRLF root gives actionable guidance without echoing the root.
    for bad_root, expected_word in [
        (f'"{ROOT_B64}"', "quotes"),
        (f"{ROOT_B64}\r\n", "line break"),
    ]:
        bad = subprocess.run(
            [
                sys.executable, "-m", "heartwood.entrypoint", "anchor-fingerprint",
                "--db", str(db_path), "--anchors", str(anchor_path),
                "--key-id", KEY_ID,
            ],
            env=_clean_env({"HEARTWOOD_KEY_CUSTODY_ROOT_B64": bad_root}),
            text=True,
            capture_output=True,
            timeout=20,
        )
        assert bad.returncode == 1
        assert expected_word in bad.stderr.lower()
        assert ROOT_B64 not in bad.stderr + bad.stdout


@pytest.mark.parametrize(
    ("rel_path", "must_contain", "must_not_contain"),
    [
        ("README.md", "per-subject key-destruction\nreceipt on erasure", "key-destruction\nproof on erasure"),
        ("docs/api/provable-recall-and-erasure.md", "# Recall and erasure receipts", "# Provable recall and erasure receipts"),
    ],
)
def test_receipt_wording_updates(rel_path, must_contain, must_not_contain):
    text = (ROOT / rel_path).read_text(encoding="utf-8")
    assert must_contain in text
    assert must_not_contain not in text
