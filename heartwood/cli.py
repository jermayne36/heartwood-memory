"""Command-line entrypoint for Phase 1 Heartwood product workflows."""
from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
from pathlib import Path

from .anchors import LocalFileAnchorSink, verify_chain_against_anchors
from .audit_bundle import export_audit_bundle, verify_audit_bundle
from .client import Heartwood
from .connect.anchor import anchor_fingerprint_for_store
from .importers.edges import import_edges
from .importers.markdown import dev_models, import_markdown_corpus
from .key_custody import LocalKmsCustodian, root_to_b64
from .recall_service import RecallEngine, call_recall_service, call_forget_service, serve_recall
from .receipts import (
    EXPLAIN_BLOCKS,
    b64e,
    load_json_strict,
    verify_erasure_against_store,
    verify_erasure_receipt,
    verify_recall_receipt,
)
from .store import Store


def _env_bool(name: str, default: bool = True) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() not in {"0", "false", "no", "off"}


def cmd_import_markdown(args: argparse.Namespace) -> dict:
    embedder = reranker = None
    if args.dev_models:
        embedder, reranker = dev_models()
    return import_markdown_corpus(
        args.source,
        db_path=args.db,
        default_tenant=args.default_tenant,
        created_by=args.created_by,
        tenant_map=_json_mapping(args.tenant_map_json),
        prefix_epistemic_map=_json_mapping(args.prefix_epistemic_map_json),
        embedder=embedder,
        reranker=reranker,
        update=args.update,
        stop_on_error=args.stop_on_error,
    )


def cmd_import_edges(args: argparse.Namespace) -> dict:
    return import_edges(
        db_path=args.db,
        sources=args.source or (),
        proposal_jsonl=args.proposal_jsonl,
        tenant=args.tenant,
        wikilink_kind=args.wikilink_kind,
        stop_on_error=args.stop_on_error,
    )


def cmd_bulk_remember(args: argparse.Namespace) -> dict:
    embedder = reranker = None
    if args.dev_models:
        embedder, reranker = dev_models()
    db = Heartwood(
        path=args.db,
        tenant=args.tenant,
        embedder=embedder,
        reranker=reranker,
        index=args.index,
    )
    try:
        report = db.remember_many(
            _load_records(args.input),
            default_created_by=args.created_by,
            default_tenant=args.tenant,
            stop_on_error=args.stop_on_error,
        )
        return {"db_path": str(args.db), **report}
    finally:
        db.close()


def _recall_payload(args: argparse.Namespace) -> dict:
    filters = json.loads(args.filters_json) if args.filters_json else {}
    payload = {
        "query": args.query,
        "tenant": args.tenant,
        "principal_id": args.principal_id,
        "roles": args.roles,
        "attrs": args.attrs,
        "clearance": args.clearance,
        "k": args.k,
        "topc": args.topc,
        "filters": filters,
    }
    for key in ("subject", "method", "intent", "effective_at"):
        value = getattr(args, key, None)
        if value not in (None, ""):
            payload[key] = value
    if getattr(args, "typed", False):
        payload["typed"] = True
    if getattr(args, "entities", None):
        payload["entities"] = args.entities
    return payload


def cmd_recall(args: argparse.Namespace) -> dict:
    payload = _recall_payload(args)
    if args.url:
        return call_recall_service(args.url, payload, token=_token(args))
    if not args.db:
        raise ValueError("recall requires --db unless --url is used")
    engine = RecallEngine(
        db_path=args.db,
        default_tenant=args.tenant,
        dev_models=args.dev_models,
        index=args.index,
    )
    try:
        engine.warm([args.tenant])
        return engine.recall(payload)
    finally:
        engine.close()


def cmd_serve_recall(args: argparse.Namespace) -> None:
    token_file = (
        args.credential_file
        or args.token_file
        or os.environ.get("HEARTWOOD_RECALL_CREDENTIAL_FILE")
        or os.environ.get("HEARTWOOD_RECALL_TOKEN_FILE")
    )
    token = None
    if token_file is None:
        if args.token:
            print(
                "heartwood warning: --token is deprecated because argv can expose secrets; "
                "use HEARTWOOD_RECALL_TOKEN or --token-file.",
                file=sys.stderr,
            )
            token = args.token
        else:
            token = os.environ.get("HEARTWOOD_RECALL_TOKEN")
    serve_recall(
        db_path=args.db,
        host=args.host,
        port=args.port,
        default_tenant=args.tenant,
        warm_tenants=args.warm_tenant or [args.tenant],
        token=token,
        token_file=token_file,
        tls_cert_file=args.tls_cert_file,
        tls_key_file=args.tls_key_file,
        dev_models=args.dev_models,
        index=args.index,
        warm_on_start=_env_bool("HEARTWOOD_RECALL_WARM_ON_START", True),
    )
    return None


def _forget_payload(args: argparse.Namespace) -> dict:
    return {
        "tenant": args.tenant,
        "subject": args.subject,
        "mode": args.mode,
        "actor": args.actor,
        "reason": args.reason,
        "legal_basis": args.legal_basis,
    }


def cmd_forget(args: argparse.Namespace) -> dict:
    payload = _forget_payload(args)
    if args.url:
        return call_forget_service(args.url, payload, token=_token(args))
    if not args.db:
        raise ValueError("forget requires --db unless --url is used")
    embedder = reranker = None
    if args.dev_models:
        embedder, reranker = dev_models()
    anchor_path = os.environ.get("HEARTWOOD_ANCHOR_PATH")
    db = Heartwood(
        path=args.db, tenant=args.tenant, embedder=embedder, reranker=reranker,
        index=args.index,
        anchor_sink=LocalFileAnchorSink(anchor_path) if anchor_path else None,
        anchor_root_fingerprints=os.environ.get("HEARTWOOD_ANCHOR_ROOT_FINGERPRINT"),
    )
    try:
        return {"ok": True, "tenant": db.tenant, **db.forget(
            args.subject,
            mode=args.mode,
            actor=args.actor,
            reason=args.reason,
            legal_basis=args.legal_basis,
        )}
    finally:
        db.close()


def cmd_purge(args: argparse.Namespace) -> dict:
    embedder = reranker = None
    if args.dev_models:
        embedder, reranker = dev_models()
    db = Heartwood(
        path=args.db,
        tenant=args.tenant,
        embedder=embedder,
        reranker=reranker,
        index=args.index,
    )
    try:
        purged = db.purge(args.id, actor=args.actor)
        return {"ok": purged, "tenant": db.tenant, "id": args.id, "purged": purged}
    finally:
        db.close()


def cmd_init_identity(args: argparse.Namespace) -> dict:
    root_key = os.urandom(32)
    root_b64 = root_to_b64(root_key)
    key_id = args.key_id
    principals = list(args.principal or ())
    custodian = LocalKmsCustodian(root_key=root_key, key_id=key_id)
    registered: list[dict[str, str]] = []
    if args.db:
        embedder, reranker = dev_models()
        db = Heartwood(
            path=args.db,
            tenant=args.tenant,
            embedder=embedder,
            reranker=reranker,
            key_custodian=custodian,
        )
        try:
            for principal in principals:
                public_key = db.signer.register(principal)
                registered.append(
                    {
                        "tenant": db.tenant,
                        "principal": principal,
                        "algorithm": "ed25519",
                        "public_key_prefix": root_to_b64(public_key)[:16],
                    }
                )
        finally:
            db.close()
    return {
        "ok": True,
        "tenant": args.tenant,
        "db_path": str(args.db) if args.db else None,
        "root_export": f"export HEARTWOOD_KEY_CUSTODY_ROOT_B64={root_b64}",
        "key_id_export": f"export HEARTWOOD_KEY_CUSTODY_KEY_ID={key_id}",
        "vault_notice": (
            "Store this root in YOUR vault; Heartwood never sees it and does not persist it."
        ),
        "registered_principals": registered,
        "multi_agent_example": [
            f"export HEARTWOOD_KEY_CUSTODY_ROOT_B64={root_b64}",
            f"export HEARTWOOD_KEY_CUSTODY_KEY_ID={key_id}",
            "heartwood import-markdown ./memory "
            f"--db {args.db or 'heartwood.db'} "
            f"--created-by {principals[0] if principals else 'agent:researcher'}",
            "heartwood import-markdown ./team-memory "
            f"--db {args.db or 'heartwood.db'} "
            f"--created-by {principals[1] if len(principals) > 1 else 'agent:reviewer'}",
        ],
    }


def cmd_strict_preflight(args: argparse.Namespace) -> dict:
    embedder = reranker = None
    if args.dev_models:
        embedder, reranker = dev_models()
    anchor_sink = (
        LocalFileAnchorSink(args.anchors, sink_id=args.anchor_sink_id)
        if args.anchors
        else None
    )
    anchor_roots = (
        args.anchor_root_fingerprint
        or os.environ.get("HEARTWOOD_ANCHOR_ROOT_FINGERPRINT")
    )
    db = Heartwood(
        path=args.db,
        tenant=args.tenant,
        embedder=embedder,
        reranker=reranker,
        index=args.index,
        strict_signatures="off",
        strict_legacy_exemption="off",
        anchor_sink=anchor_sink,
        anchor_root_fingerprints=anchor_roots,
    )
    try:
        if args.activate:
            manifest_path = args.manifest or os.environ.get(
                "HEARTWOOD_STRICT_CUTOVER_PATH"
            )
            manifest_digest = args.manifest_digest or os.environ.get(
                "HEARTWOOD_STRICT_CUTOVER_DIGEST"
            )
            if not manifest_path or (anchor_sink is None and not manifest_digest):
                raise ValueError(
                    "strict-preflight --activate requires --manifest and either "
                    "--anchors or --manifest-digest"
                )
            return db.activate_strict_cutover(
                manifest_path=str(manifest_path),
                manifest_digest=manifest_digest,
                operator=args.operator,
            )
        if args.approve_report_digest:
            if not args.manifest_out:
                raise ValueError(
                    "strict-preflight --approve-report-digest requires --manifest-out"
                )
            return db.seal_strict_cutover(
                approved_report_digest=args.approve_report_digest,
                manifest_path=str(args.manifest_out),
                operator=args.operator,
                reason=args.reason,
            )
        if args.manifest_out or args.manifest or args.manifest_digest:
            raise ValueError(
                "manifest options require --approve-report-digest or --activate"
            )
        return db.strict_preflight()
    finally:
        db.close()


def cmd_anchor_fingerprint(args: argparse.Namespace) -> dict:
    return anchor_fingerprint_for_store(
        args.db,
        args.anchors,
        key_id=args.key_id,
        anchor_sink_id=args.anchor_sink_id,
        init_store=not args.no_init,
    )


def cmd_verify_audit(args: argparse.Namespace) -> dict:
    roots = (
        args.anchor_root_fingerprint
        or os.environ.get("HEARTWOOD_ANCHOR_ROOT_FINGERPRINT")
    )
    if not roots:
        raise ValueError(
            "verify-audit requires --anchor-root-fingerprint or "
            "HEARTWOOD_ANCHOR_ROOT_FINGERPRINT"
        )
    store = Store(args.db)
    try:
        return verify_chain_against_anchors(
            store,
            LocalFileAnchorSink(args.anchors, sink_id=args.anchor_sink_id),
            trusted_root_fingerprints=roots,
            interval_s=args.interval_s,
            every_n_rows=args.every_n_rows,
        )
    finally:
        store.close()


def cmd_export_audit(args: argparse.Namespace) -> dict:
    roots = (
        args.anchor_root_fingerprint
        or os.environ.get("HEARTWOOD_ANCHOR_ROOT_FINGERPRINT")
    )
    if not roots:
        raise ValueError(
            "export-audit requires --anchor-root-fingerprint or "
            "HEARTWOOD_ANCHOR_ROOT_FINGERPRINT"
        )
    return export_audit_bundle(
        db_path=args.db,
        anchors_path=args.anchors,
        out_path=args.out,
        trusted_root_fingerprints=roots,
        anchor_sink_id=args.anchor_sink_id,
    )


def cmd_verify_audit_bundle(args: argparse.Namespace) -> dict:
    roots = (
        args.anchor_root_fingerprint
        or os.environ.get("HEARTWOOD_ANCHOR_ROOT_FINGERPRINT")
    )
    expected_latest_anchor_id = (
        args.expected_latest_anchor_id
        or os.environ.get("HEARTWOOD_EXPECTED_LATEST_ANCHOR_ID")
    )
    return verify_audit_bundle(
        args.bundle,
        trusted_root_fingerprints=roots,
        expected_latest_anchor_id=expected_latest_anchor_id,
    )


def _verification_roots(args: argparse.Namespace) -> list[str]:
    values = args.anchor_root_fingerprint or []
    if not values and os.environ.get("HEARTWOOD_ANCHOR_ROOT_FINGERPRINT"):
        values = [os.environ["HEARTWOOD_ANCHOR_ROOT_FINGERPRINT"]]
    return [item.strip() for value in values for item in value.split(",") if item.strip()]


def _load_result_array(path: Path | None) -> list[dict] | None:
    if path is None:
        return None
    value = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(value, dict):
        value = value.get("results")
    if not isinstance(value, list):
        raise ValueError("--results must contain a JSON array or response.results")
    return value


def cmd_verify_recall_receipt(args: argparse.Namespace) -> dict:
    result = verify_recall_receipt(
        load_json_strict(args.receipt),
        trusted_root_fingerprints=_verification_roots(args),
        results=_load_result_array(args.results),
        audit_bundle=str(args.audit_bundle) if args.audit_bundle else None,
        expected_latest_anchor_id=args.expected_latest_anchor_id,
    )
    if args.explain:
        result.update(EXPLAIN_BLOCKS["recall"])
    return result


def cmd_verify_erasure_receipt(args: argparse.Namespace) -> dict:
    result = verify_erasure_receipt(
        load_json_strict(args.receipt),
        trusted_root_fingerprints=_verification_roots(args),
        audit_bundle=str(args.audit_bundle) if args.audit_bundle else None,
        expected_latest_anchor_id=args.expected_latest_anchor_id,
    )
    if args.explain:
        result.update(EXPLAIN_BLOCKS["erasure"])
    return result


def cmd_verify_erasure(args: argparse.Namespace) -> dict:
    receipt = load_json_strict(args.receipt)
    root_present = None if args.root_present is None else args.root_present == "true"
    result = verify_erasure_against_store(
        receipt, trusted_root_fingerprints=_verification_roots(args),
        audit_bundle=str(args.audit_bundle),
        expected_latest_anchor_id=args.expected_latest_anchor_id,
        db_path=args.db, root_present=root_present,
    )
    if args.explain:
        result.update(EXPLAIN_BLOCKS["erasure"])
    return result


def cmd_export_principal_keys(args: argparse.Namespace) -> dict:
    db_path = Path(args.db).resolve()
    connection = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    connection.row_factory = sqlite3.Row
    try:
        connection.execute("PRAGMA query_only=ON")
        keys = [
            {
                "principal_id": row["principal_id"],
                "algorithm": row["algorithm"],
                "public_key_b64": b64e(bytes(row["public_key"])),
            }
            for row in connection.execute(
                "SELECT principal_id,algorithm,public_key FROM principal_keys "
                "WHERE tenant=? UNION ALL "
                "SELECT principal_id,algorithm,public_key FROM principal_key_aliases "
                "WHERE tenant=? ORDER BY principal_id,public_key",
                (args.tenant, args.tenant),
            )
        ]
    finally:
        connection.close()
    return {"schema": "heartwood.principal-keys.v1", "tenant": args.tenant, "keys": keys}


def cmd_bench_recall(args: argparse.Namespace) -> dict:
    queries = list(args.query or ())
    if args.queries_file:
        queries.extend(_load_queries(args.queries_file))
    if not queries:
        raise ValueError("bench-recall requires --query or --queries-file")
    latencies = []
    calls = []
    engine = None
    try:
        if not args.url:
            if not args.db:
                raise ValueError("bench-recall requires --db unless --url is used")
            engine = RecallEngine(
                db_path=args.db,
                default_tenant=args.tenant,
                dev_models=args.dev_models,
                index=args.index,
            )
            engine.warm([args.tenant])
        for _ in range(args.repeat):
            for query in queries:
                payload = _recall_payload(argparse.Namespace(**{**vars(args), "query": query}))
                out = (
                    call_recall_service(args.url, payload, token=_token(args))
                    if args.url
                    else engine.recall(payload)
                )
                if not out.get("ok"):
                    raise RuntimeError(out.get("error") or "recall failed")
                latencies.append(float(out["latency_ms"]))
                calls.append({"query": query, "latency_ms": out["latency_ms"], "result_count": out["result_count"]})
    finally:
        if engine:
            engine.close()

    p95 = _percentile(latencies, 95)
    passed = p95 <= args.max_p95_ms
    report = {
        "ok": True,
        "query_count": len(queries),
        "call_count": len(latencies),
        "p50_latency_ms": round(_percentile(latencies, 50), 3),
        "p95_latency_ms": round(p95, 3),
        "max_latency_ms": round(max(latencies), 3),
        "max_p95_ms": args.max_p95_ms,
        "passed": passed,
        "calls": calls,
    }
    if args.require_pass and not passed:
        raise RuntimeError(f"p95 latency {p95:.3f}ms exceeds {args.max_p95_ms:.3f}ms")
    return report


def _add_recall_args(parser: argparse.ArgumentParser, *, query_required: bool = True) -> None:
    parser.add_argument("--db", type=Path, help="Heartwood SQLite database. Required unless --url is used.")
    if query_required:
        parser.add_argument("--query", required=True)
    parser.add_argument("--tenant", default="tenant:ops")
    parser.add_argument("--principal-id", default="agent:recall")
    parser.add_argument("--roles", default="")
    parser.add_argument("--attrs", default="")
    parser.add_argument("--clearance", default="internal")
    parser.add_argument("--k", type=int, default=5)
    parser.add_argument("--topc", type=int, default=50)
    parser.add_argument("--subject", default="")
    parser.add_argument("--method", default="")
    parser.add_argument("--typed", action="store_true")
    parser.add_argument("--intent", default="")
    parser.add_argument("--entity", dest="entities", action="append")
    parser.add_argument("--effective-at", default="")
    parser.add_argument("--filters-json", default="")
    parser.add_argument("--token", help="Deprecated: bearer token for --url service calls. Prefer HEARTWOOD_RECALL_TOKEN or --token-file.")
    parser.add_argument("--token-file", type=Path, help="File containing the bearer token for --url service calls.")
    parser.add_argument("--dev-models", action="store_true", help="Use deterministic local test models.")
    parser.add_argument("--index", default="numpy", choices=("numpy", "auto", "sqlite-vec"))


def _load_queries(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8").strip()
    if not text:
        return []
    if path.suffix.lower() == ".json":
        data = json.loads(text)
        if isinstance(data, list):
            return [str(item.get("query") if isinstance(item, dict) else item) for item in data]
        if isinstance(data, dict):
            return [str(item) for item in data.get("queries", [])]
    queries = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("{"):
            data = json.loads(line)
            queries.append(str(data.get("query") or data.get("cue") or ""))
        else:
            queries.append(line)
    return [query for query in queries if query]


def _load_records(path: Path) -> list[dict]:
    text = path.read_text(encoding="utf-8").strip()
    if not text:
        return []
    if path.suffix.lower() == ".json":
        data = json.loads(text)
        if isinstance(data, list):
            return data
        if isinstance(data, dict) and isinstance(data.get("records"), list):
            return data["records"]
        raise ValueError("JSON input must be a list or an object with records[]")

    records = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        data = json.loads(line)
        if not isinstance(data, dict):
            raise ValueError(f"JSONL line {line_number} must be an object")
        records.append(data)
    return records


def _json_mapping(value: str) -> dict[str, str]:
    if not value:
        return {}
    data = json.loads(value)
    if not isinstance(data, dict):
        raise ValueError("mapping JSON must be an object")
    return {str(key): str(val) for key, val in data.items()}


def _percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, int((p / 100.0) * len(ordered) + 0.999999) - 1))
    return ordered[index]


def _token(args: argparse.Namespace) -> str | None:
    token_file = getattr(args, "token_file", None) or os.environ.get("HEARTWOOD_RECALL_TOKEN_FILE")
    if token_file:
        token = Path(token_file).read_text(encoding="utf-8").strip()
        if not token:
            raise ValueError(f"token file {token_file} is empty")
        return token
    if getattr(args, "token", None):
        print(
            "heartwood warning: --token is deprecated because argv can expose secrets; "
            "use HEARTWOOD_RECALL_TOKEN or --token-file.",
            file=sys.stderr,
        )
        return args.token
    return os.environ.get("HEARTWOOD_RECALL_TOKEN")


def write_output(args: argparse.Namespace, payload: dict) -> None:
    if payload is None:
        return
    if getattr(args, "raw", False) and "verification_root_fingerprint" in payload:
        raw_line = str(payload["verification_root_fingerprint"])
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(raw_line + "\n", encoding="utf-8")
        print(raw_line)
        return
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        output_payload = (
            payload.get("receipt")
            if getattr(args, "command", None) == "forget" and payload.get("receipt") is not None
            else payload
        )
        if getattr(args, "command", None) == "forget" and payload.get("receipt") is not None:
            from .receipts import canonical_bytes

            args.output.write_bytes(canonical_bytes(output_payload) + b"\n")
        else:
            args.output.write_text(json.dumps(output_payload, indent=2), encoding="utf-8")
    stdout_payload = payload
    if getattr(args, "summary_only", False) and isinstance(payload, dict):
        stdout_payload = {key: value for key, value in payload.items() if key != "calls"}
    print(json.dumps(stdout_payload, indent=2))


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Heartwood Memory CLI.")
    subparsers = parser.add_subparsers(dest="command", required=True)
    from .connect import add_arguments

    add_arguments(subparsers.add_parser("connect", help="Connect installed MCP tools to one shared local store."))

    ingest = subparsers.add_parser(
        "import-markdown",
        aliases=("ingest-markdown",),
        help="Bulk-import Markdown/frontmatter memory files into a Heartwood SQLite store.",
    )
    ingest.add_argument("source", nargs="+", type=Path, help="Markdown file or directory to import.")
    ingest.add_argument("--db", type=Path, required=True, help="Target Heartwood SQLite database.")
    ingest.add_argument("--default-tenant", default="tenant:ops")
    ingest.add_argument("--created-by", default="agent:markdown-importer")
    ingest.add_argument(
        "--tenant-map-json",
        default="",
        help="Optional JSON object mapping path tokens to tenant ids, e.g. '{\"acme\":\"tenant:acme-payments\"}'.",
    )
    ingest.add_argument(
        "--prefix-epistemic-map-json",
        default="",
        help="Optional JSON object mapping filename prefixes to epistemic classes.",
    )
    ingest.add_argument(
        "--dev-models",
        action="store_true",
        help="Use deterministic hashing/lexical models for fast local tests.",
    )
    ingest.add_argument(
        "--update",
        action="store_true",
        help="Replace stale rows from the same source path before importing.",
    )
    ingest.add_argument(
        "--stop-on-error",
        action="store_true",
        help="Abort immediately on the first malformed source file.",
    )
    ingest.add_argument(
        "--allow-partial",
        action="store_true",
        help="Exit 0 even when the report contains failed_count > 0.",
    )
    ingest.add_argument("--output", type=Path)
    ingest.set_defaults(handler=cmd_import_markdown)

    edges = subparsers.add_parser(
        "import-edges",
        help="Import provenance/graph edges from proposal JSONL and markdown wikilinks.",
    )
    edges.add_argument(
        "source",
        nargs="*",
        type=Path,
        help="Markdown file or directory to scan for [[wikilinks]].",
    )
    edges.add_argument("--db", type=Path, required=True, help="Target Heartwood SQLite database.")
    edges.add_argument("--tenant", default="tenant:ops")
    edges.add_argument(
        "--proposal-jsonl",
        type=Path,
        help="JSONL proposal with src_id, dst_id, and type/kind fields.",
    )
    edges.add_argument(
        "--wikilink-kind",
        default="links_to",
        help="Edge kind to write for markdown [[wikilinks]].",
    )
    edges.add_argument(
        "--stop-on-error",
        action="store_true",
        help="Abort immediately on the first malformed proposal row.",
    )
    edges.add_argument("--output", type=Path)
    edges.set_defaults(handler=cmd_import_edges)

    bulk = subparsers.add_parser(
        "bulk-remember",
        aliases=("remember-many",),
        help="Bulk-write JSON/JSONL memory records through the public Heartwood API.",
    )
    bulk.add_argument("--input", type=Path, required=True, help="JSON list/object or JSONL memory records.")
    bulk.add_argument("--db", type=Path, required=True, help="Target Heartwood SQLite database.")
    bulk.add_argument("--tenant", default="tenant:ops", help="Default tenant for records without tenant.")
    bulk.add_argument("--created-by", default="agent:bulk", help="Default producer principal.")
    bulk.add_argument("--stop-on-error", action="store_true")
    bulk.add_argument("--dev-models", action="store_true", help="Use deterministic local test models.")
    bulk.add_argument("--index", default="numpy", choices=("numpy", "auto", "sqlite-vec"))
    bulk.add_argument("--output", type=Path)
    bulk.set_defaults(handler=cmd_bulk_remember)

    recall = subparsers.add_parser(
        "recall",
        help="Policy-enforced recall from a Heartwood store or warm recall service.",
    )
    _add_recall_args(recall)
    recall.add_argument("--url", help="Warm recall service base URL, e.g. http://127.0.0.1:8765")
    recall.add_argument("--json", action="store_true", help="Emit JSON. This is the default.")
    recall.add_argument("--output", type=Path)
    recall.set_defaults(handler=cmd_recall)

    serve = subparsers.add_parser(
        "serve-recall",
        aliases=("serve",),
        help="Run a localhost warm recall service for hook/agent calls.",
    )
    serve.add_argument("--db", type=Path, required=True, help="Heartwood SQLite database.")
    serve.add_argument("--tenant", default="tenant:ops", help="Default tenant.")
    serve.add_argument("--warm-tenant", action="append", help="Tenant to warm at service start; repeatable.")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8765)
    serve.add_argument("--token", help="Deprecated: optional bearer token required for recall/metrics requests. Prefer HEARTWOOD_RECALL_TOKEN or --token-file.")
    serve.add_argument("--token-file", type=Path, help="File containing the bearer token required for recall/metrics requests.")
    serve.add_argument("--credential-file", type=Path, help="JSON per-org credential file; falls back to --token-file for legacy plaintext tokens.")
    serve.add_argument("--tls-cert-file", type=Path, help="TLS certificate for daemon-side HTTPS termination.")
    serve.add_argument("--tls-key-file", type=Path, help="TLS private key for daemon-side HTTPS termination.")
    serve.add_argument("--dev-models", action="store_true", help="Use deterministic local test models.")
    serve.add_argument("--index", default="numpy", choices=("numpy", "auto", "sqlite-vec"))
    serve.set_defaults(handler=cmd_serve_recall)

    forget = subparsers.add_parser(
        "forget",
        help="Crypto-shred a subject through a local store or authenticated warm recall service.",
    )
    forget.add_argument("--db", type=Path, help="Heartwood SQLite database. Required unless --url is used.")
    forget.add_argument("--url", help="Warm recall service base URL, e.g. http://127.0.0.1:8765")
    forget.add_argument("--tenant", default="tenant:ops")
    forget.add_argument("--subject", required=True)
    forget.add_argument("--mode", default="hard", choices=("hard",))
    forget.add_argument("--actor", default="agent:cli")
    forget.add_argument("--reason", default="")
    forget.add_argument("--legal-basis", dest="legal_basis", default="")
    forget.add_argument("--token", help="Deprecated: bearer token for --url service calls. Prefer HEARTWOOD_RECALL_TOKEN or --token-file.")
    forget.add_argument("--token-file", type=Path, help="File containing the bearer token for --url service calls.")
    forget.add_argument("--dev-models", action="store_true", help="Use deterministic local test models.")
    forget.add_argument("--index", default="numpy", choices=("numpy", "auto", "sqlite-vec"))
    forget.add_argument("--output", type=Path)
    forget.set_defaults(handler=cmd_forget)

    purge = subparsers.add_parser(
        "purge",
        help="Physically delete one memory row without shredding the subject key.",
    )
    purge.add_argument("--db", type=Path, required=True, help="Target Heartwood SQLite database.")
    purge.add_argument("--tenant", default="tenant:ops")
    purge.add_argument("--id", required=True, help="Memory id to delete.")
    purge.add_argument("--actor", default="agent:cli")
    purge.add_argument("--dev-models", action="store_true", help="Use deterministic local test models.")
    purge.add_argument("--index", default="numpy", choices=("numpy", "auto", "sqlite-vec"))
    purge.add_argument("--output", type=Path)
    purge.set_defaults(handler=cmd_purge)

    identity = subparsers.add_parser(
        "init-identity",
        help="Generate a customer-held custody root and register durable principal identities.",
    )
    identity.add_argument(
        "--db",
        type=Path,
        help="Optional Heartwood SQLite database for principal registration.",
    )
    identity.add_argument("--tenant", default="tenant:ops")
    identity.add_argument("--principal", action="append", help="Principal id to register; repeat for each agent.")
    identity.add_argument("--key-id", default="env-root-v1")
    identity.add_argument("--output", type=Path)
    identity.set_defaults(handler=cmd_init_identity)

    strict = subparsers.add_parser(
        "strict-preflight",
        help=(
            "Audit every stored record for strict mode; optionally seal or activate "
            "an exact operator-approved cutover snapshot."
        ),
    )
    strict.add_argument("--db", type=Path, required=True, help="Target Heartwood SQLite database.")
    strict.add_argument("--tenant", default="tenant:ops")
    strict.add_argument("--operator", default="agent:strict-operator")
    strict.add_argument("--reason", default="")
    strict.add_argument(
        "--approve-report-digest",
        help="Exact report digest approved by the operator; rescanned under a write lock.",
    )
    strict.add_argument(
        "--manifest-out",
        type=Path,
        help="New strict-cutover artifact path used with --approve-report-digest.",
    )
    strict.add_argument(
        "--activate",
        action="store_true",
        help="Append the activation transition after validating the exact seal head.",
    )
    strict.add_argument("--manifest", type=Path, help="Sealed strict-cutover artifact.")
    strict.add_argument(
        "--manifest-digest",
        help="Exact sha256:<hex> operator-config pin for --manifest.",
    )
    strict.add_argument(
        "--anchors",
        type=Path,
        help="Local AnchorSink JSONL path; preferred manifest-digest pin source.",
    )
    strict.add_argument(
        "--anchor-sink-id",
        help="Stable sink identity; defaults to a digest of the resolved local path.",
    )
    strict.add_argument(
        "--anchor-root-fingerprint",
        action="append",
        help="Externally pinned sha256 fingerprint; repeat to retain historical roots.",
    )
    strict.add_argument("--dev-models", action="store_true")
    strict.add_argument("--index", default="numpy", choices=("numpy", "auto", "sqlite-vec"))
    strict.add_argument("--output", type=Path)
    strict.set_defaults(handler=cmd_strict_preflight)

    anchor_fp = subparsers.add_parser(
        "anchor-fingerprint",
        aliases=("anchor-root-fingerprint",),
        help=(
            "Print the non-secret verification-root fingerprint for a store and local "
            "audit-anchor path (never prints the custody root or signing private key)."
        ),
    )
    anchor_fp.add_argument(
        "--db", type=Path, required=True, help="Target Heartwood SQLite database."
    )
    anchor_fp.add_argument(
        "--anchors",
        type=Path,
        help="Local AnchorSink JSONL path (defaults to HEARTWOOD_ANCHOR_PATH or audit-anchors.jsonl beside --db).",
    )
    anchor_fp.add_argument(
        "--key-id",
        help="Custody key ID (defaults to HEARTWOOD_KEY_CUSTODY_KEY_ID, or env-root on stores without wrapped keys).",
    )
    anchor_fp.add_argument(
        "--anchor-sink-id",
        help="Stable sink identity; defaults to a digest of the resolved local path.",
    )
    anchor_fp.add_argument(
        "--no-init",
        action="store_true",
        help="Refuse instead of initializing chain_id when the database does not exist yet.",
    )
    anchor_fp.add_argument(
        "--raw",
        action="store_true",
        help="Print only the sha256:<64 hex> fingerprint line instead of JSON.",
    )
    anchor_fp.add_argument("--output", type=Path)
    anchor_fp.set_defaults(handler=cmd_anchor_fingerprint)

    verify_audit = subparsers.add_parser(
        "verify-audit",
        help="Verify the hash chain and fail-closed signed local AnchorSink receipts.",
    )
    verify_audit.add_argument(
        "--db", type=Path, required=True, help="Target Heartwood SQLite database."
    )
    verify_audit.add_argument(
        "--anchors", type=Path, required=True, help="Local AnchorSink JSONL path."
    )
    verify_audit.add_argument(
        "--anchor-sink-id",
        help="Stable sink identity; defaults to a digest of the resolved local path.",
    )
    verify_audit.add_argument(
        "--anchor-root-fingerprint",
        action="append",
        help="Externally pinned sha256 fingerprint; repeat to retain historical roots.",
    )
    verify_audit.add_argument(
        "--interval-s",
        type=float,
        default=float(os.environ.get("HEARTWOOD_ANCHOR_INTERVAL_S", "300")),
    )
    verify_audit.add_argument(
        "--every-n-rows",
        type=int,
        default=int(os.environ.get("HEARTWOOD_ANCHOR_EVERY_N_ROWS", "1000")),
    )
    verify_audit.add_argument("--output", type=Path)
    verify_audit.set_defaults(handler=cmd_verify_audit)

    export_audit = subparsers.add_parser(
        "export-audit",
        help="Export the fully anchored audit prefix as an offline-verifiable bundle.",
    )
    export_audit.add_argument(
        "--db",
        type=Path,
        default=Path(os.environ.get("HEARTWOOD_DB_PATH", "heartwood.db")),
        help="Source Heartwood SQLite database (default: HEARTWOOD_DB_PATH or heartwood.db).",
    )
    export_audit.add_argument(
        "--anchors",
        type=Path,
        default=Path(
            os.environ.get("HEARTWOOD_ANCHOR_PATH", "heartwood-audit-anchors.jsonl")
        ),
        help="Signed AnchorSink JSONL path (default: HEARTWOOD_ANCHOR_PATH).",
    )
    export_audit.add_argument(
        "--anchor-sink-id",
        help="Stable sink identity; defaults to a digest of the resolved local path.",
    )
    export_audit.add_argument(
        "--anchor-root-fingerprint",
        action="append",
        help="Externally pinned sha256 fingerprint; repeat for historical roots.",
    )
    export_audit.add_argument("--out", type=Path, required=True)
    export_audit.add_argument("--output", type=Path)
    export_audit.set_defaults(handler=cmd_export_audit)

    verify_bundle = subparsers.add_parser(
        "verify-audit-bundle",
        help="Verify a portable signed audit bundle with no database or network access.",
    )
    verify_bundle.add_argument("bundle", type=Path)
    verify_bundle.add_argument(
        "--anchor-root-fingerprint",
        action="append",
        help=(
            "Separately pinned sha256 fingerprint; repeat for historical roots. "
            "Required for PASS."
        ),
    )
    verify_bundle.add_argument(
        "--expected-latest-anchor-id",
        help=(
            "Latest anchor ID obtained through a separate trusted channel; "
            "required for PASS and rollback detection. Falls back to "
            "HEARTWOOD_EXPECTED_LATEST_ANCHOR_ID."
        ),
    )
    verify_bundle.add_argument("--output", type=Path)
    verify_bundle.set_defaults(handler=cmd_verify_audit_bundle)

    principal_keys = subparsers.add_parser(
        "export-principal-keys",
        help="Export a tenant's non-secret registered principal verification keys.",
    )
    principal_keys.add_argument("--db", type=Path, required=True)
    principal_keys.add_argument("--tenant", required=True)
    principal_keys.add_argument("--output", type=Path)
    principal_keys.set_defaults(handler=cmd_export_principal_keys)

    def add_receipt_verifier(command: str, handler, *, results: bool = False, db: bool = False):
        receipt_parser = subparsers.add_parser(command)
        receipt_parser.add_argument("--receipt", type=Path, required=True)
        receipt_parser.add_argument("--audit-bundle", type=Path, required=True)
        receipt_parser.add_argument("--anchor-root-fingerprint", action="append")
        receipt_parser.add_argument("--expected-latest-anchor-id", required=True)
        if results:
            receipt_parser.add_argument("--results", type=Path, required=True)
        if db:
            receipt_parser.add_argument("--db", type=Path, required=True)
            receipt_parser.add_argument("--root-present", choices=("true", "false"))
        receipt_parser.add_argument("--explain", action="store_true")
        receipt_parser.add_argument("--output", type=Path)
        receipt_parser.set_defaults(handler=handler)

    add_receipt_verifier(
        "verify-recall-receipt", cmd_verify_recall_receipt, results=True,
    )
    add_receipt_verifier(
        "verify-erasure-receipt", cmd_verify_erasure_receipt,
    )
    add_receipt_verifier(
        "verify-erasure", cmd_verify_erasure, db=True,
    )

    bench = subparsers.add_parser(
        "bench-recall",
        help="Measure warm recall latency and optionally require the p95 SLO.",
    )
    _add_recall_args(bench, query_required=False)
    bench.add_argument("--query", action="append", help="Query to benchmark; repeatable.")
    bench.add_argument("--queries-file", type=Path, help="JSON, JSONL, or plain text query file.")
    bench.add_argument("--repeat", type=int, default=5)
    bench.add_argument("--max-p95-ms", type=float, default=500.0)
    bench.add_argument("--require-pass", action="store_true")
    bench.add_argument(
        "--summary-only",
        action="store_true",
        help="Print only aggregate benchmark fields; --output still receives the full call array.",
    )
    bench.add_argument("--url", help="Warm recall service base URL.")
    bench.add_argument("--output", type=Path)
    bench.set_defaults(handler=cmd_bench_recall)

    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    command_args = sys.argv[1:] if argv is None else argv
    if command_args and command_args[0] == "connect":
        from .connect import main as connect_main

        connect_main(command_args[1:])
        return
    args = parse_args(argv)
    try:
        payload = args.handler(args)
    except Exception as exc:
        print(f"heartwood error: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
    write_output(args, payload)
    if args.handler in {
        cmd_verify_audit, cmd_verify_audit_bundle, cmd_verify_recall_receipt,
        cmd_verify_erasure_receipt, cmd_verify_erasure,
    } and payload.get("ok") is not True:
        raise SystemExit(2)
    if (
        isinstance(payload, dict)
        and int(payload.get("failed_count") or 0) > 0
        and not getattr(args, "allow_partial", False)
    ):
        raise SystemExit(2)


if __name__ == "__main__":
    main()
