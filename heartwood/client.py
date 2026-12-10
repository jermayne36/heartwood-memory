"""The Heartwood client — the cognitive verbs.

remember / recall / explain_recall / forget / approve, wired over the store,
hybrid retrieval, policy enforcer, provenance signer, crypto-shred keystore, and
audit log. Embedded, in-process, tenant-scoped.
"""
from __future__ import annotations

import base64
import json
import os
import re
import secrets
import time
from collections import Counter, OrderedDict
from datetime import datetime, timezone
from typing import Iterable

from .anchors import AnchorSink, AnchorWriter
from .audit import AuditLog
from .egress import evaluate_request as evaluate_egress_request, generation_allowed
from .envelope import CLASSIFICATION_RANK, Epistemic, Memory, Policy, default_truth_status, hash_content
from .ergonomics import normalize_tenant, policy_from, principal_from, remember_kwargs
from .erasure import Cipher, KeyStore
from .faithfulness import evaluate_candidate as evaluate_faithfulness_candidate
from .index import make_index
from .key_lifecycle import (
    prove_crypto_erase_store,
    rewrap_tenant_keys,
    rotate_tenant_root,
)
from .key_custody import is_wrapped_key
from .metadata import normalize_metadata_instant, normalize_substrate_metadata
from .policy import Principal, PolicyEnforcer
from .provenance import Signer, chain, verify_meta
from .receipts import (
    ERASURE_SCHEMA,
    RECALL_SCHEMA,
    canonical_bytes,
    finalize_receipt,
    principal_key_entries,
    producer_signature_parts,
    public_key_fingerprint,
    sha256_prefixed,
    signing_block,
)
from .retrieval import (
    bm25_scores_prepared,
    fuse_rerank,
    get_embedder,
    get_reranker,
    prepare_bm25_corpus,
    tokenize,
)
from .review import (
    DEFAULT_HIDDEN_REVIEW_STATES,
    REVIEW_ROLES,
    ReviewState,
    normalize_review_state,
    validate_supersede,
    validate_transition,
)
from .source_spans import normalize_self_spans, split_source_span_texts
from .store import Store
from .strict import (
    StrictConfigurationError,
    StrictCutoverManager,
    StrictCutoverResolver,
    StrictMode,
    StrictSignatureError,
    require_durable_strict_custody,
    resolve_legacy_exemption,
    resolve_strict_mode,
    strict_failure_reason,
)
from .typed_ranking import parse_dt, typed_adjusted_score, valid_at

def _positive_int_env(name: str, default: int) -> int:
    try:
        value = int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default
    return value if value > 0 else default


_TEXT_CACHE_LIMIT = _positive_int_env("HEARTWOOD_TEXT_CACHE_LIMIT", 8192)
_BM25_CORPUS_CACHE_LIMIT = _positive_int_env("HEARTWOOD_BM25_CORPUS_CACHE_LIMIT", 16)
_RECEIPT_CACHE_LIMIT = _positive_int_env("HEARTWOOD_RECEIPT_CACHE_LIMIT", 2000)
_RECEIPT_CACHE_TTL_SECONDS = _positive_int_env("HEARTWOOD_RECEIPT_CACHE_TTL_SECONDS", 900)
_MIRROR_FAMILY_SOURCE = re.compile(
    r"^markdown://(?P<root>memory|team-memory|team_memory)/(?P<name>.+)$",
    re.IGNORECASE,
)
_SUBSTRATE_METADATA_SIGNATURE_DOMAIN = b"heartwood:substrate-metadata-update:v1\0"


def _mirror_family(meta: dict) -> tuple[str, int] | None:
    """Return the structural mirror-family key and canonical-source rank."""
    for source_id in meta.get("source_ids") or ():
        match = _MIRROR_FAMILY_SOURCE.match(str(source_id))
        if match is None:
            continue
        root = match.group("root").lower()
        rank = 0 if root == "memory" else 1
        return f"mirror:{match.group('name').casefold()}", rank
    return None


def _gen_id(prefix="mem"):
    return f"{prefix}_" + base64.b32encode(os.urandom(10)).decode("ascii").lower().rstrip("=")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _producer_key_fingerprint(signature: str | None) -> str | None:
    try:
        return public_key_fingerprint(producer_signature_parts(signature)[0])
    except Exception:
        return None


def _review_badge(review_state: str | None) -> str | None:
    if review_state == ReviewState.PROPOSED.value:
        return "unreviewed"
    return None


class Heartwood:
    def __init__(self, path=":memory:", tenant="tenant:default", embedder=None, reranker=None,
                 index="numpy", key_custodian=None,
                 strict_signatures: StrictMode | str | None = None,
                 strict_legacy_exemption: str | None = None,
                 strict_cutover_path: str | None = None,
                 strict_cutover_digest: str | None = None,
                 anchor_sink: AnchorSink | None = None,
                 anchor_root_fingerprints: str | Iterable[str] | None = None,
                 anchor_interval_s: float | None = None,
                 anchor_every_n_rows: int | None = None):
        self.path = str(path)
        self.tenant = str(tenant)
        self._index_spec = index
        self._key_custodian = key_custodian
        self.store = Store(path)
        self.keys = KeyStore(self.store, custodian=key_custodian)
        self.signer = Signer(self.store, self.tenant, key_custodian=self.keys.custodian)
        self.cipher = Cipher()
        self._strict_mode = resolve_strict_mode(strict_signatures)
        self._strict_legacy_exemption = resolve_legacy_exemption(strict_legacy_exemption)
        self._strict_cutover_path = (
            strict_cutover_path
            if strict_cutover_path is not None
            else os.environ.get("HEARTWOOD_STRICT_CUTOVER_PATH")
        )
        self._strict_cutover_digest = (
            strict_cutover_digest
            if strict_cutover_digest is not None
            else os.environ.get("HEARTWOOD_STRICT_CUTOVER_DIGEST")
        )
        self._anchor_sink = anchor_sink
        self._anchor_root_fingerprints = (
            anchor_root_fingerprints
            if anchor_root_fingerprints is not None
            else os.environ.get("HEARTWOOD_ANCHOR_ROOT_FINGERPRINT")
        )
        self._anchor_interval_s = anchor_interval_s
        self._anchor_every_n_rows = anchor_every_n_rows
        self._anchor_writer = None
        self._strict_cutover = None
        try:
            if self._anchor_sink is not None:
                self._anchor_writer = AnchorWriter(
                    store=self.store,
                    sink=self._anchor_sink,
                    custodian=self.keys.custodian,
                    trusted_root_fingerprints=self._anchor_root_fingerprints or "",
                    interval_s=self._anchor_interval_s,
                    every_n_rows=self._anchor_every_n_rows,
                    background_time_cadence=True,
                )
            require_durable_strict_custody(self._strict_mode, self.keys.custodian)
            if (
                self._strict_mode is not StrictMode.OFF
                and self._strict_legacy_exemption == "manifest"
            ):
                if not self._strict_cutover_path:
                    raise StrictConfigurationError(
                        "strict manifest mode requires HEARTWOOD_STRICT_CUTOVER_PATH"
                    )
                if self._anchor_writer is None and not self._strict_cutover_digest:
                    raise StrictConfigurationError(
                        "strict manifest mode requires an AnchorSink pin or "
                        "HEARTWOOD_STRICT_CUTOVER_DIGEST"
                    )
                self._strict_cutover = StrictCutoverResolver(
                    self.store,
                    self._strict_cutover_path,
                    self._strict_cutover_digest,
                    anchor_writer=self._anchor_writer,
                )
        except Exception:
            self.store.close()
            raise
        self.embedder, self.embedder_name = embedder if embedder else get_embedder()
        self.reranker, self.reranker_name = reranker if reranker else get_reranker()
        self._embedder_pair = (self.embedder, self.embedder_name)
        self._reranker_pair = (self.reranker, self.reranker_name)
        self.enforcer = PolicyEnforcer()
        self.audit = AuditLog(
            self.store,
            after_append=(
                self._anchor_writer.maybe_anchor
                if self._anchor_writer is not None
                else None
            ),
        )
        self.index = make_index(index, self.store)
        self.index.rebuild(self.store)   # populate from any pre-existing rows
        self._explain: OrderedDict[str, tuple[str, dict]] = OrderedDict()
        self._text_cache: OrderedDict[str, tuple[str, str]] = OrderedDict()
        self._token_cache: OrderedDict[str, tuple[str, tuple[str, ...]]] = OrderedDict()
        self._bm25_corpus_cache: OrderedDict[tuple[str, ...], dict] = OrderedDict()
        self._receipt_cache: OrderedDict[tuple[str, str, str], tuple[float, dict]] = OrderedDict()

    # -- public ergonomics ---------------------------------------------- #
    def with_tenant(self, tenant: str):
        """Open a tenant-scoped client over the same store and warm models."""
        return Heartwood(
            path=self.path,
            tenant=normalize_tenant(tenant, default=self.tenant),
            embedder=self._embedder_pair,
            reranker=self._reranker_pair,
            index=self._index_spec,
            key_custodian=self._key_custodian,
            strict_signatures=self._strict_mode,
            strict_legacy_exemption=self._strict_legacy_exemption,
            strict_cutover_path=self._strict_cutover_path,
            strict_cutover_digest=self._strict_cutover_digest,
            anchor_sink=self._anchor_sink,
            anchor_root_fingerprints=self._anchor_root_fingerprints,
            anchor_interval_s=self._anchor_interval_s,
            anchor_every_n_rows=self._anchor_every_n_rows,
        )

    def close(self) -> None:
        try:
            if self._anchor_writer is not None:
                self._anchor_writer.close()
        finally:
            self.store.close()

    def principal(self, id: str = "agent:recall", *, tenant: str | None = None,
                  roles=(), attrs=(), clearance: str = "internal") -> Principal:
        return principal_from(
            id=id,
            tenant=tenant or self.tenant,
            roles=roles,
            attrs=attrs,
            clearance=clearance,
            default_tenant=self.tenant,
        )

    def policy(self, policy: Policy | dict | None = None, **overrides) -> Policy:
        return policy_from(policy, **overrides)

    def remember_many(self, records: Iterable[dict], *, default_created_by="agent:bulk",
                      default_policy: Policy | dict | None = None,
                      default_tenant: str | None = None,
                      stop_on_error: bool = False) -> dict:
        """Bulk-write memory records, routing each row to its declared tenant.

        Records still pass through remember(), so provenance signatures,
        encryption keys, lineage, audit, and indexes are produced by the same
        product path as single writes.
        """
        imported = []
        errors = []
        tenants: Counter[str] = Counter()
        clients: dict[str, Heartwood] = {}
        base_tenant = normalize_tenant(default_tenant or self.tenant)
        try:
            for index, record in enumerate(records):
                try:
                    tenant, kwargs, policy = remember_kwargs(
                        record,
                        default_tenant=base_tenant,
                        default_created_by=default_created_by,
                        default_policy=default_policy,
                    )
                    client = self if tenant == self.tenant else clients.get(tenant)
                    if client is None:
                        client = self.with_tenant(tenant)
                        clients[tenant] = client
                    mem_id = client.remember(**kwargs)
                    tenants[tenant] += 1
                    imported.append(
                        {
                            "index": index,
                            "id": mem_id,
                            "tenant": tenant,
                            "subject": kwargs["subject"],
                            "kind": kwargs["kind"],
                            "epistemic": kwargs["epistemic"],
                            "classification": policy.classification,
                            "roles": list(policy.roles),
                            "created_by": kwargs["created_by"],
                            "source_ids": list(kwargs.get("source_ids") or ()),
                            "source_span_count": len(kwargs.get("source_spans") or ()),
                        }
                    )
                except Exception as exc:  # noqa: BLE001
                    error = {"index": index, "error": str(exc)}
                    if isinstance(record, dict):
                        error["tenant"] = normalize_tenant(
                            record.get("tenant") or record.get("tenant_id"),
                            default=base_tenant,
                        )
                        if record.get("subject") or record.get("subject_id"):
                            error["subject"] = str(record.get("subject") or record.get("subject_id"))
                    errors.append(error)
                    if stop_on_error:
                        raise
        finally:
            for tenant, client in clients.items():
                if tenant != self.tenant:
                    client.close()

        return {
            "ok": not errors,
            "imported_count": len(imported),
            "failed_count": len(errors),
            "tenant_counts": dict(sorted(tenants.items())),
            "provenance_coverage": {
                "with_source_ids": sum(1 for row in imported if row["source_ids"]),
                "with_source_spans": sum(1 for row in imported if row["source_span_count"]),
            },
            "records": imported,
            "errors": errors,
        }

    def recall_for_tenant(self, tenant: str, cue: str, *,
                          principal: Principal | dict | str | None = None,
                          principal_id: str = "agent:recall", roles=(), attrs=(),
                          clearance: str = "internal", filters=None, k=8, topc=50) -> dict:
        tenant_id = normalize_tenant(tenant, default=self.tenant)
        actor = principal_from(
            principal,
            id=principal_id if principal is None else None,
            tenant=tenant_id,
            roles=roles if principal is None else None,
            attrs=attrs if principal is None else None,
            clearance=clearance if principal is None else None,
            default_tenant=tenant_id,
        )
        client = self if tenant_id == self.tenant else self.with_tenant(tenant_id)
        try:
            return client.recall(cue, principal=actor, filters=filters, k=k, topc=topc)
        finally:
            if client is not self:
                client.close()

    # -- write ----------------------------------------------------------- #
    def remember(self, content, *, subject, created_by, kind="semantic",
                 epistemic="user-stated", confidence=0.8, salience=0.5,
                 source=None, policy=None, model_version=None, derived_from=(),
                 memory_id=None, truth_status=None, policy_scope="default",
                 valid_from=None, valid_until=None, entities=(), source_ids=(),
                 source_spans=(), subject_ids=(), created_at=None, review_state=None,
                 index_text=None, indexed=True, supersedes=(), principal=None):
        """Store a governed memory and return its id.

        Heartwood does not detect that a new memory replaces an older one: two
        plain writes both stay current. Pass ``supersedes`` (an id or a list of
        ids) to say so. The new memory is written, each listed memory moves to
        review_state ``superseded``, and one ``remember`` audit row records both,
        in one transaction: if any part fails, nothing is written. Default recall
        stops returning the superseded memories; ``include_review_states=
        ["superseded"]`` still reaches them.

        ``principal``, when given, is who the write runs as: ``created_by`` must be
        its id. Each superseded memory must then be one it can read, or it is
        refused exactly like an unknown id, and one it may retire: its own memory,
        or any memory with the ``reviewer`` or ``approver`` role (an approved
        memory needs ``approver``). Without ``principal`` the caller is trusted,
        as with ``expire`` and ``set_indexed``.
        """
        if epistemic == Epistemic.APPROVED_CANONICAL.value:
            raise PermissionError("approved-canonical requires approve(), not remember()")
        if type(indexed) is not bool:
            raise TypeError("indexed must be a bool")
        if kind == "capability-contract" or policy_scope == "continuity-privileged":
            if (
                kind != "capability-contract"
                or policy_scope != "continuity-privileged"
                or indexed
            ):
                raise PermissionError(
                    "capability contracts require the continuity-privileged "
                    "scope and indexed=False"
                )
        if principal is not None and principal.id != created_by:
            raise ValueError("created_by must equal principal.id when principal is given")
        if isinstance(valid_from, str) and not valid_from.strip():
            valid_from = None
        if isinstance(valid_until, str) and not valid_until.strip():
            valid_until = None
        valid_from = normalize_metadata_instant(valid_from, field="valid_from")
        valid_until = normalize_metadata_instant(valid_until, field="valid_until")
        # Resolved before anything is signed, keyed or stored, so a refused
        # supersede leaves no trace.
        superseded = self._superseded_targets(
            supersedes,
            principal=principal,
            memory_id=memory_id,
            writing_contract=kind == "capability-contract",
        )
        policy = policy or Policy()
        source = source or {}
        # Parents read below must still exist when the row commits.
        live_parents: list[str] = []
        # High-water-mark: a derived memory inherits the policy of its most-
        # restrictive parent (classification + role gate + pii). A summary of a
        # restricted source is itself restricted — it must not be readable by a
        # principal who could not read the source.
        if derived_from:
            top_rank, pii = CLASSIFICATION_RANK[policy.classification], policy.pii
            groups = {tuple(sorted(set(g))) for g in policy.requirement_groups()}
            for p in derived_from:
                pm = self.store.get_meta(p)
                if not pm:
                    continue
                live_parents.append(p)
                pii = pii or pm["pii"]
                top_rank = max(top_rank, CLASSIFICATION_RANK[pm["classification"]])
                if pm["roles"]:
                    groups.add(tuple(sorted(set(pm["roles"]))))
                for g in pm.get("role_groups", ()):
                    if g:
                        groups.add(tuple(sorted(set(g))))
            top_class = next(k for k, v in CLASSIFICATION_RANK.items() if v == top_rank)
            # all accumulated gates become conjunctive role_groups (AND across parents)
            policy = Policy(visibility=policy.visibility, classification=top_class, pii=pii,
                            roles=(), role_groups=tuple(sorted(groups)),
                            attrs=policy.attrs, retention=policy.retention)
        ch = hash_content(content)
        mem_id = memory_id or _gen_id()
        truth_status = truth_status or default_truth_status(epistemic)
        review_state = normalize_review_state(review_state)
        created_at_value = created_at if created_at is not None else time.time()
        subject_ids = tuple(subject_ids) if subject_ids else (subject,)
        if not source_ids and source.get("uri"):
            source_ids = (source["uri"],)
        sig = self.signer.sign(created_by, mem_id, ch, source.get("uri"), created_by, epistemic)
        sig_valid = self.signer.verify(sig, created_by, mem_id, ch, source.get("uri"),
                                       created_by, epistemic)

        source_spans = normalize_self_spans(source_spans, content_hash=ch)
        source_spans, source_span_texts = split_source_span_texts(source_spans)
        mem = Memory(id=mem_id, tenant=self.tenant, kind=kind, epistemic=epistemic,
                     content=content, content_hash=ch, subject=subject, confidence=confidence,
                     salience=salience, created_by=created_by, created_at=created_at_value,
                     source=source, derived_from=tuple(derived_from), model_version=model_version,
                     policy=policy, producer_sig=sig, truth_status=truth_status,
                     policy_scope=policy_scope, valid_from=valid_from, valid_until=valid_until,
                     entities=tuple(entities), source_ids=tuple(source_ids),
                     source_spans=tuple(source_spans))
        mem.validate()

        text_to_index = index_text if index_text is not None else content
        emb = self.embedder([text_to_index])[0]
        key = self.keys.get_or_create(self.tenant, subject)
        content_enc = self.cipher.encrypt(content, key)
        index_text_enc = self.cipher.encrypt(index_text, key) if index_text is not None else None
        source_spans_enc = (
            self.cipher.encrypt(
                json.dumps(source_span_texts, separators=(",", ":")),
                key,
            )
            if source_span_texts
            else None
        )

        row = {
            "id": mem_id, "tenant": self.tenant, "kind": kind, "epistemic": epistemic,
            "subject": subject, "confidence": confidence, "salience": salience,
            "created_by": created_by, "created_at": mem.created_at, "content_hash": ch,
            "truth_status": truth_status, "policy_scope": policy_scope,
            "valid_from": valid_from, "valid_until": valid_until,
            "subject_ids": subject_ids, "entities": tuple(entities), "source_ids": tuple(source_ids),
            "source_spans": tuple(source_spans),
            "source": source,
            "model_version": model_version,
            "review_state": review_state,
            "index_text_enc": index_text_enc,
            "source_spans_enc": source_spans_enc,
            "policy": {"visibility": policy.visibility, "classification": policy.classification,
                       "pii": policy.pii, "roles": policy.roles, "role_groups": policy.role_groups,
                       "attrs": policy.attrs, "retention": policy.retention},
            "producer_sig": sig, "sig_valid": sig_valid,
            "indexed": indexed,
        }
        detail = {"kind": kind, "epistemic": epistemic,
                  "classification": policy.classification,
                  "indexed": indexed}
        if superseded:
            detail["supersedes"] = [
                {"id": target["id"], "from": target["expected"]["review_state"],
                 "to": ReviewState.SUPERSEDED.value}
                for target in superseded
            ]
        # @fail-closed(remember-supersede-atomic): the new row, its edges and
        # lineage, every retirement and the audit row commit together or not at
        # all. The same transaction refuses a subject erased since the key read.
        transition = self.store.insert_memory_superseding(
            row, content_enc, emb,
            superseded=superseded,
            derived_from=tuple(derived_from),
            live_parents=tuple(live_parents),
            principal=created_by,
            audit_body=AuditLog.body(self.tenant, created_by, "remember", mem_id, detail),
        )
        if transition is None:
            raise RuntimeError(
                "a superseded memory changed during remember: "
                + ", ".join(target["id"] for target in superseded)
            )
        if indexed:
            self._cache_text_pair(mem_id, content, text_to_index)
            self._tokens_for_index_text(mem_id, text_to_index)
            self._bm25_corpus_cache.clear()
            self.index.add_if_stored(mem_id, self.tenant, emb)
        if self.audit.after_append is not None:
            self.audit.after_append()
        return mem_id

    def _superseded_targets(self, supersedes, *, principal: Principal | None,
                            memory_id, writing_contract: bool) -> list[dict]:
        """Resolve and authorize the records a write supersedes, before any write.

        Returns, per record, the field values the retirement was checked against;
        the store compare-and-swaps on them so a concurrent change refuses the
        whole write.
        """
        if supersedes is None:
            return []
        ids = (supersedes,) if isinstance(supersedes, str) else tuple(supersedes)
        if not ids:
            return []
        if any(not isinstance(item, str) or not item for item in ids):
            raise TypeError("supersedes must be a memory id or a list of memory ids")
        ids = tuple(dict.fromkeys(ids))
        if memory_id is not None and memory_id in ids:
            raise ValueError("a memory cannot supersede itself")
        if writing_contract:
            raise PermissionError("capability contracts cannot supersede through remember()")
        targets = []
        for target_id in ids:
            meta = self.store.get_meta(target_id)
            if principal is not None:
                self._authorize_retirement(target_id, meta, principal, verb="superseding")
            else:
                if not meta or meta["tenant"] != self.tenant:
                    raise KeyError(f"unknown memory id: {target_id}")
                if (
                    meta.get("kind") == "capability-contract"
                    and meta.get("policy_scope") == "continuity-privileged"
                ):
                    raise PermissionError("capability contracts cannot be superseded through remember()")
            validate_supersede(meta.get("review_state"))
            targets.append({
                "id": target_id,
                "expected": {
                    "review_state": meta.get("review_state"),
                    "epistemic": meta["epistemic"],
                    "created_by": meta["created_by"],
                    "content_hash": meta["content_hash"],
                },
            })
        return targets

    def _authorize_retirement(self, target_id, meta, principal: Principal, *, verb: str) -> None:
        """Refuse unless `principal` may retire the record, by superseding or deleting it.

        It may retire its own record, or any record with the ``reviewer`` or
        ``approver`` role; an approved record needs ``approver``.
        """
        # @fail-closed(remember-supersede-principal): a record the principal
        # cannot read is refused exactly like an id that does not exist.
        if not meta or meta["tenant"] != self.tenant or not self.can_read(principal, meta):
            raise KeyError(f"unknown memory id: {target_id}")
        approved = (
            meta["epistemic"] == Epistemic.APPROVED_CANONICAL.value
            or meta["truth_status"] == "human_approved"
        )
        roles = set(principal.roles)
        if approved and "approver" not in roles:
            raise PermissionError(f"{verb} an approved memory requires the 'approver' role")
        if not approved and meta["created_by"] != principal.id and not roles & REVIEW_ROLES:
            raise PermissionError(
                f"{verb} another principal's memory requires the 'reviewer' or 'approver' role"
            )

    def evaluate_egress(self, request: dict, provider_registry: dict | None = None, *,
                        principal: Principal | None = None) -> dict:
        """Evaluate whether source spans may leave the deployment boundary.

        This is the product API behind the Phase 0 egress gates. Call it before
        source spans are sent to external model providers. With `principal`, a
        span's stored text is resolved only from memories that principal can
        read, an encrypted span must carry its content_hash, and the audit row
        names the principal. A span whose text resolves from a stored memory is
        classified at least as strictly as that memory, whatever its label.
        """
        decision = evaluate_egress_request(request, provider_registry, client=self, principal=principal)
        self.audit.append(
            self.tenant,
            principal.id if principal is not None else request.get("actor", "agent:egress"),
            "evaluate_egress",
            decision["request_id"],
            {
                "decision": decision["decision"],
                "provider_policy_id": decision.get("provider_policy_id"),
                "payload_span_count": decision.get("payload_span_count"),
            },
        )
        return decision

    def assess_faithfulness(self, candidate: dict, *,
                            support_threshold: float = 0.72,
                            review_threshold: float = 0.45,
                            principal: Principal | None = None) -> dict:
        """Evaluate generated-memory claims against cited source spans.

        `principal` limits stored span text as in evaluate_egress.
        """
        assessment = evaluate_faithfulness_candidate(
            candidate,
            support_threshold=support_threshold,
            review_threshold=review_threshold,
            client=self,
            principal=principal,
        )
        self.audit.append(
            self.tenant,
            principal.id if principal is not None else candidate.get("actor", "agent:faithfulness"),
            "assess_faithfulness",
            assessment["candidate_id"],
            {
                "decision": assessment["decision"],
                "claim_count": assessment["claim_count"],
                "mismatches": len(assessment["expectation_mismatches"]),
            },
        )
        return assessment

    def remember_generated(self, content, *, subject, created_by, claims, source_spans,
                           source_ids=(), egress_request=None, provider_registry=None,
                           policy=None, model_version=None, memory_id=None,
                           kind="generated", confidence=0.8, salience=0.5,
                           support_threshold=0.72, review_threshold=0.45,
                           allow_human_review=False, store_unaccepted=False,
                           **kwargs) -> dict:
        """Store generated memory only after egress and faithfulness checks.

        By default, unsupported, contradicted, not-checkable, or human-review
        required outputs are not persisted. Set ``store_unaccepted=True`` to
        store a review-only generated memory with downweighted truth status.
        """
        egress = None
        if egress_request is not None:
            egress = self.evaluate_egress(egress_request, provider_registry)
            if not generation_allowed(egress, allow_human_review=allow_human_review):
                raise PermissionError(f"model egress blocked: {egress['decision']}")

        candidate_id = memory_id or _gen_id("candidate")
        candidate = {
            "candidate_id": candidate_id,
            "actor": created_by,
            "source_spans": list(source_spans),
            "claims": list(claims),
        }
        faithfulness = self.assess_faithfulness(
            candidate,
            support_threshold=support_threshold,
            review_threshold=review_threshold,
        )
        accepted = faithfulness["decision"] == "accepted"
        if not accepted and not store_unaccepted:
            raise PermissionError(f"generated memory failed faithfulness: {faithfulness['decision']}")

        truth_status = "generated_supported" if accepted else "generated_needs_review"
        kwargs.pop("review_state", None)
        derived_source_ids = tuple(source_ids) or tuple(
            span.get("source_id") or span.get("span_id")
            for span in source_spans
            if span.get("source_id") or span.get("span_id")
        )
        mem_id = self.remember(
            content,
            subject=subject,
            created_by=created_by,
            kind=kind,
            epistemic=Epistemic.MODEL_GENERATED.value,
            confidence=confidence,
            salience=salience,
            source={"kind": "generated-memory", "uri": f"heartwood://generated/{candidate_id}"},
            policy=policy,
            model_version=model_version,
            memory_id=memory_id,
            truth_status=truth_status,
            source_ids=derived_source_ids,
            source_spans=tuple(source_spans),
            review_state=ReviewState.PROPOSED.value,
            **kwargs,
        )
        return {
            "id": mem_id,
            "truth_status": truth_status,
            "faithfulness": faithfulness,
            "egress": egress,
        }

    # -- read ------------------------------------------------------------ #
    def recall(self, cue, *, principal: Principal, filters=None, k=8, topc=50):
        filters = filters or {}
        method = filters.get("method", "hybrid_untyped")
        typed_mode = bool(filters.get("typed")) or method == "typed_router"
        include_review_filter = filters.get("include_review_states", ())
        if isinstance(include_review_filter, str):
            include_review_filter = (include_review_filter,)
        include_review_states = {
            normalize_review_state(state)
            for state in include_review_filter
        }
        hide_review_filter = filters.get("hide_review_states", ())
        if isinstance(hide_review_filter, str):
            hide_review_filter = (hide_review_filter,)
        hide_review_states = {
            normalize_review_state(state)
            for state in hide_review_filter
        }
        if filters.get("hide_proposed"):
            hide_review_states.add(ReviewState.PROPOSED.value)
        hidden_review_states = set(DEFAULT_HIDDEN_REVIEW_STATES) | hide_review_states

        # Validity windows are enforced on every recall. `effective_at` only moves the
        # reference time; an absent or unparseable value falls back to now rather than
        # disabling the filter, so an expired record can never leak through by omission.
        # Resolved once so every candidate is judged against the same instant.
        include_expired = bool(filters.get("include_expired"))
        effective_at = filters.get("effective_at")
        if parse_dt(effective_at) is None:
            effective_at = _utc_now_iso()

        # 1. Policy + filters over lightweight metadata (no content/embeddings).
        def match(m):
            review_state = m.get("review_state")
            if (
                review_state in hidden_review_states
                and review_state not in include_review_states
            ):
                return False
            if "kinds" in filters and m["kind"] not in filters["kinds"]:
                return False
            memory_types = (
                filters.get("memory_types")
                or filters.get("allowed_memory_types")
            )
            if memory_types and m["kind"] not in memory_types:
                return False
            epistemics = (
                filters.get("epistemics")
                or filters.get("allowed_epistemics")
            )
            if epistemics and m["epistemic"] not in epistemics:
                return False
            policy_scopes = (
                filters.get("policy_scopes")
                or filters.get("allowed_policy_scopes")
            )
            if policy_scopes and m.get("policy_scope", "default") not in policy_scopes:
                return False
            if (
                m.get("policy_scope") == "contextual-aux"
                and not filters.get("include_contextual_aux", False)
            ):
                return False
            allowed_classifications = filters.get("allowed_classifications")
            if allowed_classifications and m["classification"] not in allowed_classifications:
                return False
            denied_subjects = set(
                filters.get("denied_subjects")
                or filters.get("denied_subject_ids")
                or ()
            )
            if denied_subjects and (
                m["subject"] in denied_subjects
                or bool(denied_subjects & set(m.get("subject_ids") or ()))
            ):
                return False
            if not include_expired and not valid_at(m, effective_at):
                return False
            if "subject" in filters and m["subject"] != filters["subject"]:
                return False
            return m["indexed"]

        tenant_metas = self.store.candidate_meta(principal.tenant)
        metas = [m for m in tenant_metas if match(m)]
        # @fail-closed(rerank-v2-policy-first)
        # Only this policy-cleared view may supply rerank text and metadata.
        visible, denied = self.enforcer.allowed_view(principal, metas)
        metas_by_id = {m["id"]: m for m in visible}
        visible_ids = {m["id"] for m in visible}
        # Pending-record freshness follows policy, independently of recall filters.
        lag = sum(
            1 for m in tenant_metas
            if not m["indexed"]
            and not (
                m["kind"] == "capability-contract"
                and m.get("policy_scope", "default") == "continuity-privileged"
            )
            and self.enforcer.visible(principal, m)[0]
        )

        # 2. Dense candidates via the VectorIndex (ANN), restricted to the
        #    policy-allowed set so both indexes filter before scoring;
        #    denied records are never scored or returned by this search.
        qv = self.embedder([cue])[0]
        dense = self.index.search(principal.tenant, qv, topc, allowed_ids=visible_ids)
        dense_map = {i: s for i, s in dense}

        # 3. Decrypt visible content for returned text/integrity and index text
        #    for lexical scoring + rerank. BM25 keeps full visible-corpus recall
        #    quality, but token lists and corpus stats are cached across queries.
        #    Legacy rows with no index_text_enc fall back to content byte-for-byte.
        content_map = {}
        index_text_map = {}
        for m in visible:
            text_pair = self._text_pair_for_meta(m)
            if text_pair is None:
                continue
            content_map[m["id"]], index_text_map[m["id"]] = text_pair

        lex_ids = list(index_text_map.keys())
        bm = self._bm25_scores(cue, lex_ids, index_text_map)
        lexical_map = {lex_ids[j]: float(bm[j]) for j in range(len(lex_ids))}

        cand_ids = list(dict.fromkeys(
            [i for i, _ in dense if i in content_map]
            + sorted(lexical_map, key=lambda i: -lexical_map[i])[:topc]))
        candidates = [{
            "id": i,
            "text": index_text_map[i],
            "classification": metas_by_id[i]["classification"],
            "pii": metas_by_id[i]["pii"],
            "policy_scope": metas_by_id[i]["policy_scope"],
        } for i in cand_ids]
        collapse_keys = {}
        precedence = {}
        for mem_id in cand_ids:
            family = _mirror_family(metas_by_id[mem_id])
            if family is not None:
                collapse_keys[mem_id], precedence[mem_id] = family
        if not collapse_keys:
            collapse_keys = None
            precedence = None

        if method == "lexical":
            if collapse_keys is None:
                lexical_order = sorted(
                    cand_ids,
                    key=lambda mem_id: -lexical_map.get(mem_id, 0.0),
                )
            else:
                lexical_order = sorted(
                    cand_ids,
                    key=lambda mem_id: (
                        -lexical_map.get(mem_id, 0.0),
                        precedence.get(mem_id, 2),
                        str(mem_id),
                    ),
                )
            ranked = []
            seen_collapse_keys = {}
            for mem_id in lexical_order:
                collapse_key = collapse_keys.get(mem_id) if collapse_keys is not None else None
                if collapse_key is not None and collapse_key in seen_collapse_keys:
                    kept_id, kept_signals = seen_collapse_keys[collapse_key]
                    collapse_signal = kept_signals.setdefault("duplicate_collapse", {
                        "reason": "mirror-family-source-key",
                        "collapse_key": collapse_key,
                        "kept_id": kept_id,
                        "collapsed_ids": [],
                    })
                    collapse_signal["collapsed_ids"].append(mem_id)
                    continue
                signals = {
                    "dense_sim": round(float(dense_map.get(mem_id, 0.0)), 4),
                    "bm25": round(float(lexical_map.get(mem_id, 0.0)), 4),
                    "rrf": 0.0,
                    "rerank_score": round(float(lexical_map.get(mem_id, 0.0)), 4),
                    "final_rank": len(ranked),
                }
                if collapse_key is not None:
                    seen_collapse_keys[collapse_key] = (mem_id, signals)
                ranked.append((mem_id, float(lexical_map[mem_id]), signals))
                if len(ranked) == k:
                    break
        else:
            rerank_k = min(topc, max(k, len(candidates))) if typed_mode else k
            ranked = fuse_rerank(
                self.reranker,
                cue,
                candidates,
                dense_map,
                lexical_map,
                k=rerank_k,
                topc=topc,
                collapse_keys=collapse_keys,
                precedence=precedence,
                context={
                    "tenant": principal.tenant,
                    "principal_id": principal.id,
                    "mode": filters.get("mode", "standard"),
                },
            )
            if typed_mode:
                adjusted = []
                for mem_id, score, signals in ranked:
                    typed_score, typed_signals = typed_adjusted_score(
                        score,
                        metas_by_id[mem_id],
                        base_scale=signals.get("rerank_scale")
                        or getattr(self.reranker, "score_scale", "logit"),
                        intent=filters.get("intent", "default"),
                        query_entities=filters.get("entities", ()),
                        effective_at=filters.get("effective_at"),
                    )
                    adjusted.append((mem_id, typed_score, {**signals, **typed_signals}))
                ranked = [
                    (mem_id, score, {**signals, "final_rank": rank_pos})
                    for rank_pos, (mem_id, score, signals) in enumerate(
                        sorted(adjusted, key=lambda item: (-item[1], item[0]))[:k]
                    )
                ]
        recall_id = _gen_id("recall")
        results = []
        strict_failures = []
        strict_exempt_ids = []
        for mem_id, score, signals in ranked:
            meta = metas_by_id.get(mem_id)
            if meta is None:
                continue
            provenance = chain(self.store, mem_id, self.signer)
            # @fail-closed(recall-vanished-root)
            # The provenance read can occur after a deletion of the fetched row.
            if provenance.get("missing"):
                continue
            incomplete_root = bool(provenance.get("cycle_or_depth_cut"))
            content = content_map[mem_id]
            actual_content_hash = hash_content(content)
            content_hash_match = (
                bool(meta.get("content_hash"))
                and actual_content_hash == meta["content_hash"]
            )
            content_signature_valid = (
                not incomplete_root and verify_meta(self.signer, meta, content)
            )
            provenance["signature_valid"] = (
                provenance.get("signature_valid", False) and content_signature_valid
            )
            provenance["content_hash_match"] = content_hash_match
            strict_exempt_manifest_id = None
            if (
                self._strict_mode is not StrictMode.OFF
                and (
                    content_hash_match is not True
                    or content_signature_valid is not True
                )
            ):
                if (
                    self._strict_cutover is not None
                    and not incomplete_root
                    and self._strict_cutover.match(
                        meta=meta,
                        actual_content_hash=actual_content_hash,
                    )
                ):
                    strict_exempt_manifest_id = self._strict_cutover.manifest_id
                    strict_exempt_ids.append(mem_id)
                    provenance["strict_exempt"] = "pre_cutover"
                    provenance["strict_exempt_manifest_id"] = strict_exempt_manifest_id
                else:
                    strict_failures.append(
                        {
                            "id": mem_id,
                            "reason": strict_failure_reason(
                                content_hash_match=content_hash_match,
                                content_signature_valid=content_signature_valid,
                            ),
                        }
                    )
                    if self._strict_mode is StrictMode.FILTER:
                        continue
            # @fail-closed(recall-incomplete-root)
            if incomplete_root:
                continue
            raw_valid_until = meta.get("valid_until")
            parsed_valid_until = (
                None if isinstance(raw_valid_until, bool) else parse_dt(raw_valid_until)
            )
            result = {
                "id": mem_id, "content": content, "score": round(score, 4),
                "epistemic": meta["epistemic"], "confidence": meta["confidence"],
                "content_hash": meta["content_hash"],
                "created_by": meta["created_by"],
                "created_at": (
                    created_at_dt.astimezone(timezone.utc).isoformat()
                    if (created_at_dt := parse_dt(meta.get("created_at"))) is not None
                    else None
                ),
                "valid_until": (
                    parsed_valid_until.astimezone(timezone.utc).isoformat()
                    if parsed_valid_until is not None
                    else raw_valid_until
                ),
                "source_uri": meta.get("source", {}).get("uri"),
                "producer_sig": meta["producer_sig"],
                "producer_key_fingerprint": _producer_key_fingerprint(
                    meta.get("producer_sig")
                ),
                "signature_valid_at_serve": content_signature_valid,
                "content_hash_match_at_serve": content_hash_match,
                "kind": meta["kind"], "truth_status": meta["truth_status"],
                "classification": meta["classification"], "policy_scope": meta["policy_scope"],
                "review_state": meta["review_state"],
                "review_badge": _review_badge(meta["review_state"]),
                "subject_ids": meta["subject_ids"],
                "source_ids": meta["source_ids"],
                "signals": signals,
                "provenance": provenance,
            }
            if strict_exempt_manifest_id is not None:
                result["strict_exempt"] = "pre_cutover"
                result["strict_exempt_manifest_id"] = strict_exempt_manifest_id
            results.append(result)
        if strict_failures and self._strict_mode is StrictMode.ENFORCE:
            error = StrictSignatureError(strict_failures)
            self.audit.append(
                self.tenant,
                principal.id,
                "recall_strict_rejected",
                recall_id,
                {
                    "rejected": len(strict_failures),
                    "reason_buckets": error.reason_buckets,
                },
            )
            raise error
        strict_reason_buckets = dict(
            Counter(item["reason"] for item in strict_failures)
        )
        self._explain[recall_id] = (principal.id, {
            "cue": cue, "candidates_considered": len(candidates),
            "visible": len(visible),
            "index_lag": lag,
            "ranking_signals": {r["id"]: r["signals"] for r in results},
            "duplicate_collapses": [
                r["signals"]["duplicate_collapse"]
                for r in results
                if "duplicate_collapse" in r["signals"]
            ],
            "review_states": {r["id"]: r["review_state"] for r in results},
            "hidden_review_states": sorted(state for state in hidden_review_states if state),
            "effective_at": effective_at,
            "validity_enforced": not include_expired,
            "result_ids": [r["id"] for r in results],
            "graph_paths": self._graph_paths([r["id"] for r in results]),
            "strict_mode": self._strict_mode.value,
            "strict_dropped": {
                "count": len(strict_failures),
                "reason_buckets": strict_reason_buckets,
                "ids": [item["id"] for item in strict_failures],
                "backfill": False,
            },
            "strict_exempt_ids": strict_exempt_ids,
            "strict_exempt_manifest_id": (
                self._strict_cutover.manifest_id
                if strict_exempt_ids and self._strict_cutover is not None
                else None
            ),
        })
        if len(self._explain) > 2000:
            self._explain.popitem(last=False)
        receipt = None
        receipt_unavailable_reason = None
        if self._anchor_writer is None:
            self.audit.append(
                self.tenant, principal.id, "recall", recall_id,
                {
                    "visible": len(visible), "denied": len(denied),
                    "returned": len(results), "strict_mode": self._strict_mode.value,
                    "strict_dropped": len(strict_failures),
                    "strict_reason_buckets": strict_reason_buckets,
                    "strict_exempt": len(strict_exempt_ids),
                },
            )
            receipt_unavailable_reason = "no_durable_signing_root"
        else:
            receipt_results = [
                {
                    "id": item["id"], "content_hash": item["content_hash"],
                    "epistemic": item["epistemic"], "created_by": item["created_by"],
                    "source_uri": item["source_uri"],
                    "source_ids": list(item["source_ids"]),
                    "producer_sig": item["producer_sig"],
                    "producer_key_fingerprint": item["producer_key_fingerprint"],
                    "signature_valid_at_serve": item["signature_valid_at_serve"],
                    "content_hash_match_at_serve": item["content_hash_match_at_serve"],
                }
                for item in results
            ]
            policy_receipt = {
                "strict_mode": self._strict_mode.value,
                "visible": len(visible),
                "returned": len(results),
            }
            issued_at = _utc_now_iso()
            receipt_id = "rr_" + secrets.token_hex(12)
            holder = {}

            def detail_builder(seq):
                commitment = {
                    "schema": RECALL_SCHEMA, "receipt_id": receipt_id,
                    "recall_id": recall_id, "tenant": self.tenant,
                    "principal_id": principal.id, "issued_at_utc": issued_at,
                    "query_hash": sha256_prefixed(canonical_bytes({"cue": cue})),
                    "chain_id": self.store.chain_id(), "audit_seq": seq,
                    "policy": policy_receipt, "results": receipt_results,
                    "principal_keys": principal_key_entries(
                        self.store, self.tenant,
                        (item["created_by"] for item in receipt_results),
                    ),
                    "signing": signing_block(self._anchor_writer),
                }
                holder["commitment"] = commitment
                return {
                    "receipt_hash": sha256_prefixed(canonical_bytes(commitment)),
                    "result_count": len(receipt_results),
                    "strict_mode": policy_receipt["strict_mode"],
                    "visible": policy_receipt["visible"],
                    "denied": len(denied),
                    "returned": policy_receipt["returned"],
                    "blind": secrets.token_hex(32),
                }

            try:
                transition = self.audit.append_bound(
                    self.tenant, principal.id, "recall", recall_id, detail_builder,
                )
                receipt = finalize_receipt(
                    holder["commitment"], audit_row_hash=transition["row_hash"],
                    anchor_writer=self._anchor_writer, kind="recall",
                )
                self._cache_receipt(principal.id, recall_id, receipt)
            except Exception:
                # @fail-closed(recall-receipt-signing)
                receipt = None
                receipt_unavailable_reason = "receipt_signing_failed"
        return {
            "recall_id": recall_id, "results": results, "index_lag": lag,
            "receipt": receipt,
            "receipt_unavailable_reason": receipt_unavailable_reason,
        }

    def explain_recall(self, recall_id: str, *, principal_id: str | None = None) -> dict:
        """Explain a recall made by this client. With `principal_id`, a recall made
        by another principal reads as unknown."""
        owner, explanation = self._explain.get(recall_id, (None, None))
        # @fail-closed(explain-recall-principal): an explanation carries the cue and
        # result ids, so one principal never reads another's.
        if explanation is None or (principal_id is not None and owner != principal_id):
            return {"error": "unknown recall_id"}
        return explanation

    def _cache_receipt(self, principal_id: str, recall_id: str, receipt: dict) -> None:
        key = (self.tenant, principal_id, recall_id)
        self._receipt_cache[key] = (time.monotonic() + _RECEIPT_CACHE_TTL_SECONDS, receipt)
        self._receipt_cache.move_to_end(key)
        while len(self._receipt_cache) > _RECEIPT_CACHE_LIMIT:
            self._receipt_cache.popitem(last=False)

    def recall_receipt(self, principal_id: str, recall_id: str) -> dict | None:
        """Return an authenticated principal's cached receipt, or a uniform miss."""
        key = (self.tenant, principal_id, recall_id)
        cached = self._receipt_cache.get(key)
        if cached is None:
            return None
        expires_at, receipt = cached
        if expires_at <= time.monotonic():
            self._receipt_cache.pop(key, None)
            return None
        self._receipt_cache.move_to_end(key)
        return receipt

    def _graph_paths(self, result_ids: list[str]) -> list[dict]:
        if len(result_ids) < 2:
            return []
        placeholders = ",".join("?" for _ in result_ids)
        rows = self.store.conn.execute(
            "SELECT child, parent, kind FROM prov_edges "
            f"WHERE child IN ({placeholders}) AND parent IN ({placeholders}) "
            "ORDER BY kind, child, parent LIMIT 100",
            tuple(result_ids + result_ids),
        ).fetchall()
        return [
            {
                "from": row["child"],
                "to": row["parent"],
                "child": row["child"],
                "parent": row["parent"],
                "kind": row["kind"],
                "path": [row["child"], row["parent"]],
            }
            for row in rows
        ]

    def _cache_text_pair(self, mem_id: str, content: str, index_text: str) -> None:
        self._text_cache[mem_id] = (content, index_text)
        self._text_cache.move_to_end(mem_id)
        while len(self._text_cache) > _TEXT_CACHE_LIMIT:
            self._text_cache.popitem(last=False)

    def _tokens_for_index_text(self, mem_id: str, index_text: str) -> tuple[str, ...]:
        cached = self._token_cache.get(mem_id)
        if cached is not None and cached[0] == index_text:
            self._token_cache.move_to_end(mem_id)
            return cached[1]
        tokens = tuple(tokenize(index_text))
        self._token_cache[mem_id] = (index_text, tokens)
        self._token_cache.move_to_end(mem_id)
        while len(self._token_cache) > _TEXT_CACHE_LIMIT:
            self._token_cache.popitem(last=False)
        return tokens

    def _bm25_scores(self, cue: str, lex_ids: list[str], index_text_map: dict[str, str]):
        cache_key = tuple(lex_ids)
        corpus = self._bm25_corpus_cache.get(cache_key)
        if corpus is None:
            corpus_tokens = [
                self._tokens_for_index_text(mem_id, index_text_map[mem_id])
                for mem_id in lex_ids
            ]
            corpus = prepare_bm25_corpus(corpus_tokens)
            self._bm25_corpus_cache[cache_key] = corpus
            while len(self._bm25_corpus_cache) > _BM25_CORPUS_CACHE_LIMIT:
                self._bm25_corpus_cache.popitem(last=False)
        else:
            self._bm25_corpus_cache.move_to_end(cache_key)
        return bm25_scores_prepared(tokenize(cue), corpus)

    def _text_pair_for_meta(self, meta: dict) -> tuple[str, str] | None:
        mem_id = meta["id"]
        cached = self._text_cache.get(mem_id)
        if cached is not None:
            self._text_cache.move_to_end(mem_id)
            return cached
        key = self.keys.get(self.tenant, meta["subject"])
        if key is None:        # subject erased -> content unrecoverable
            return None
        content_enc, index_text_enc, _ = self.store.get_text_encs(mem_id)
        try:
            content = self.cipher.decrypt(content_enc, key)
        except Exception:
            return None
        index_text = content
        if index_text_enc is not None:
            try:
                index_text = self.cipher.decrypt(index_text_enc, key)
            except Exception:
                index_text = content
        self._cache_text_pair(mem_id, content, index_text)
        return content, index_text

    def warm_recall_cache(self, principal: Principal | None = None) -> int:
        actor = principal or self.principal(id="agent:recall-warm", tenant=self.tenant)
        metas = [
            m for m in self.store.candidate_meta(actor.tenant)
            if m["indexed"] and m.get("review_state") not in DEFAULT_HIDDEN_REVIEW_STATES
        ]
        visible, _ = self.enforcer.allowed_view(actor, metas)
        warmed = 0
        for meta in visible:
            if self._text_pair_for_meta(meta) is not None:
                warmed += 1
        return warmed

    # -- governance ------------------------------------------------------ #
    def approve(self, mem_id, principal: Principal):
        if "approver" not in principal.roles:
            raise PermissionError("approve requires the 'approver' role")
        meta = self.store.get_meta(mem_id)
        if not meta or meta["tenant"] != self.tenant:
            raise KeyError(f"unknown memory id: {mem_id}")
        if meta.get("review_state") in {
            ReviewState.PROPOSED.value,
            ReviewState.REJECTED.value,
            ReviewState.DISPUTED.value,
            ReviewState.SUPERSEDED.value,
        }:
            raise PermissionError("approve requires review_state to be accepted or NULL")
        epistemic = Epistemic.APPROVED_CANONICAL.value
        sig = self.signer.sign(
            principal.id,
            mem_id,
            meta["content_hash"],
            meta.get("source", {}).get("uri"),
            principal.id,
            epistemic,
        )
        sig_valid = self.signer.verify(
            sig,
            principal.id,
            mem_id,
            meta["content_hash"],
            meta.get("source", {}).get("uri"),
            principal.id,
            epistemic,
        )
        self.store.update_epistemic(
            mem_id,
            epistemic,
            created_by=principal.id,
            producer_sig=sig,
            sig_valid=sig_valid,
            truth_status=default_truth_status(epistemic),
        )
        self.audit.append(self.tenant, principal.id, "approve", mem_id,
                          {"epistemic": epistemic})

    def transition_review(self, mem_id, to_state, principal: Principal, reason=""):
        meta = self.store.get_meta(mem_id)
        if not meta or meta["tenant"] != self.tenant:
            raise KeyError(f"unknown memory id: {mem_id}")
        from_state = meta.get("review_state")
        to_state = validate_transition(from_state, to_state, principal)
        if not self.store.update_review_state(mem_id, to_state, expected_from=from_state):
            current = self.store.get_meta(mem_id)
            current_state = None if not current else current.get("review_state")
            raise RuntimeError(
                f"review_state changed during transition: expected {from_state}, got {current_state}"
            )
        self.audit.append(self.tenant, principal.id, "review_transition", mem_id,
                          {"from": from_state, "to": to_state, "reason": reason})
        return {"id": mem_id, "from": from_state, "to": to_state}

    def supersede(self, supersedes, *, actor, principal: Principal | None = None, reason=""):
        """Retire memories that newer ones replaced, without writing a new one.

        Use it when the replacement already exists or has itself been deleted;
        to write the replacement, ``remember(supersedes=...)`` does both in one
        step. Each listed memory moves to review_state ``superseded`` under the
        same rules as ``remember(supersedes=...)``: with ``principal`` (``actor``
        must be its id), a memory it cannot read is refused like an unknown id,
        and retiring another principal's memory needs the ``reviewer`` or
        ``approver`` role (``approver`` for an approved one). Every retirement
        and its ``supersede`` audit row commit together or not at all. Default
        recall stops returning them; ``include_review_states=["superseded"]``
        still reaches them.
        """
        if principal is not None and principal.id != actor:
            raise ValueError("actor must equal principal.id when principal is given")
        targets = self._superseded_targets(
            supersedes, principal=principal, memory_id=None, writing_contract=False,
        )
        if not targets:
            return []
        changes = [
            {"id": target["id"], "from": target["expected"]["review_state"],
             "to": ReviewState.SUPERSEDED.value}
            for target in targets
        ]
        # @fail-closed(supersede-atomic): every retirement and its audit row
        # commit together or not at all.
        transitions = self.store.supersede_audited(
            self.tenant, targets, principal=actor,
            audit_bodies=[
                AuditLog.body(self.tenant, actor, "supersede", change["id"],
                              {"from": change["from"], "to": change["to"], "reason": reason})
                for change in changes
            ],
        )
        if transitions is None:
            raise RuntimeError(
                "a superseded memory changed during supersede: "
                + ", ".join(target["id"] for target in targets)
            )
        if self.audit.after_append is not None:
            self.audit.after_append()
        return changes

    def set_indexed(self, mem_id, indexed, *, actor, reason=""):
        """Retire a record from — or reinstate it into — recall, with an audit event.

        `indexed = 0` is the hardest visibility gate: unlike an expired or a
        superseded record, an unindexed one has no recall opt-in that reaches it
        (see `match()`). Flipping it therefore goes through an audited verb, never
        a direct UPDATE. The row, its content, its provenance chain and its stored
        embedding are untouched, so the change is fully reversible.

        Re-asserting the current state is a deliberate no-op that still writes the
        audit event, so an out-of-band change can be recorded after the fact.
        """
        if isinstance(indexed, bool):
            target = indexed
        elif isinstance(indexed, int) and indexed in (0, 1):
            target = bool(indexed)
        else:
            raise TypeError(f"indexed must be a bool (or 0/1), got {indexed!r}")
        meta = self.store.get_meta(mem_id)
        if not meta or meta["tenant"] != self.tenant:
            raise KeyError(f"unknown memory id: {mem_id}")
        if (
            target
            and meta.get("kind") == "capability-contract"
            and meta.get("policy_scope") == "continuity-privileged"
        ):
            raise PermissionError("capability contracts cannot enter ordinary recall")
        from_state = bool(meta["indexed"])
        if not self.store.update_indexed(mem_id, target, expected_from=from_state):
            current = self.store.get_meta(mem_id)
            current_state = None if not current else bool(current["indexed"])
            raise RuntimeError(
                f"indexed changed during update: expected {from_state}, got {current_state}"
            )
        if not target:
            # No recall filter reaches an unindexed row — drop its warm plaintext.
            self._text_cache.pop(mem_id, None)
            self._token_cache.pop(mem_id, None)
        self.audit.append(self.tenant, actor, "index_state", mem_id,
                          {"from": from_state, "to": target, "reason": reason})
        return {"id": mem_id, "from": from_state, "to": target}

    def expire(self, mem_id, at, *, actor, reason=""):
        """Close — or lift — a record's validity window, with an audit event.

        `at` is the instant the record stops being current. `valid_until` is
        exclusive, so `expire(mem_id, now)` retires it immediately. The row stays
        readable via `filters={"include_expired": True}` or a back-dated
        `effective_at`, and its content, provenance and signatures are untouched.
        `at=None` lifts the window and reinstates the record.

        The instant is normalized to ISO-8601 UTC before storage: recall parses
        `valid_until` with `datetime.fromisoformat`, so an epoch number round-
        tripping through the TEXT column would be unparseable and read as "no
        expiry". An unparseable `at` raises rather than writing a value that would
        silently fail open.

        Re-asserting the current window is a deliberate no-op that still writes the
        audit event, so an out-of-band change can be recorded after the fact.
        """
        meta = self.store.get_meta(mem_id)
        if not meta or meta["tenant"] != self.tenant:
            raise KeyError(f"unknown memory id: {mem_id}")
        if at is None:
            normalized = None
        else:
            parsed = parse_dt(at)
            if parsed is None:
                raise ValueError(
                    "expire(at=...) must be a parseable instant (ISO-8601 or epoch seconds), "
                    f"got {at!r}"
                )
            normalized = parsed.astimezone(timezone.utc).isoformat()
        from_value = meta.get("valid_until")
        if not self.store.update_valid_until(mem_id, normalized, expected_from=from_value):
            current = self.store.get_meta(mem_id)
            current_value = None if not current else current.get("valid_until")
            raise RuntimeError(
                f"valid_until changed during expire: expected {from_value!r}, "
                f"got {current_value!r}"
            )
        self.audit.append(self.tenant, actor, "expire", mem_id,
                          {"from": from_value, "to": normalized, "reason": reason})
        return {"id": mem_id, "from": from_value, "to": normalized,
                "valid_now": valid_at({**meta, "valid_until": normalized}, _utc_now_iso())}

    def update_substrate_metadata(
        self,
        mem_id,
        *,
        valid_from,
        valid_until,
        entities,
        truth_status=None,
        actor,
        reason="",
    ):
        """Update typed metadata in place through a signed, audited CAS write.

        The memory id, content, producer envelope, embeddings, and provenance
        edges are immutable.  The actor signs the complete before/after change;
        the row mutation and audit append commit in one SQLite transaction.
        """
        if not isinstance(actor, str) or not actor.strip():
            raise ValueError("actor must be a non-empty principal id")
        if not isinstance(reason, str):
            raise TypeError("reason must be a string")
        meta = self.store.get_meta(mem_id)
        if not meta:
            raise KeyError(f"unknown memory id: {mem_id}")
        if meta["tenant"] != self.tenant:
            raise KeyError(f"unknown memory id: {mem_id}")
        target = normalize_substrate_metadata(
            valid_from=valid_from,
            valid_until=valid_until,
            entities=entities,
            truth_status=(truth_status if truth_status is not None else meta["truth_status"]),
        )
        # @fail-closed(human-approved-boundary)
        if (
            target["truth_status"] == "human_approved"
        ) != (
            meta["truth_status"] == "human_approved"
        ):
            raise PermissionError(
                "crossing the human_approved boundary requires the approval lifecycle, "
                "not a metadata update"
            )
        before = {
            "valid_from": meta["valid_from"],
            "valid_until": meta["valid_until"],
            "entities": tuple(meta["entities"]),
            "truth_status": meta["truth_status"],
        }
        signed_change = {
            "tenant": self.tenant,
            "memory_id": mem_id,
            "content_hash": meta["content_hash"],
            "actor": actor,
            "from": {**before, "entities": list(before["entities"])},
            "to": {**target, "entities": list(target["entities"])},
            "reason": reason,
        }
        signed_bytes = json.dumps(
            signed_change,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        update_signature = self.signer.sign_detached(
            actor,
            signed_bytes,
            domain=_SUBSTRATE_METADATA_SIGNATURE_DOMAIN,
        )
        if not self.signer.verify_detached(
            update_signature,
            actor,
            signed_bytes,
            domain=_SUBSTRATE_METADATA_SIGNATURE_DOMAIN,
        ):
            raise RuntimeError("substrate metadata update signature failed verification")
        detail = {**signed_change, "update_signature": update_signature}
        audit_body = json.dumps(
            {
                "tenant": self.tenant,
                "principal": actor,
                "action": "substrate_metadata",
                "target": mem_id,
                "detail": detail,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        transition = self.store.update_substrate_metadata_audited(
            mem_id,
            valid_from=target["valid_from"],
            valid_until=target["valid_until"],
            entities=target["entities"],
            truth_status=target["truth_status"],
            expected_from=before,
            expected_content_hash=meta["content_hash"],
            tenant=self.tenant,
            principal=actor,
            action="substrate_metadata",
            audit_body=audit_body,
        )
        if transition is None:
            current = self.store.get_meta(mem_id)
            raise RuntimeError(
                "substrate metadata changed during update: "
                f"expected {before!r}, got {current!r}"
            )
        if self.audit.after_append is not None:
            self.audit.after_append()
        return {
            "id": mem_id,
            "from": before,
            "to": target,
            "audit_seq": transition["seq"],
            "audit_row_hash": transition["row_hash"],
            "update_signature": update_signature,
        }

    def forget(self, subject, *, mode="hard", actor="system", reason="", legal_basis=""):
        """Hard forget reports whether SQLite confirmed truncation of its WAL."""
        hard = mode == "hard"
        if not hard:
            self.audit.append(
                self.tenant, actor, "forget", subject,
                {"mode": mode, "purged": 0, "cascade": 0},
            )
            return {
                "subject": subject, "mode": mode, "purged": 0, "cascade": 0,
                "key_shredded": False, "reason": reason, "legal_basis": legal_basis,
                "erasure_initiated_at": None, "key_shred_requested": False,
                "purge_requested": False, "custody_backend": self.keys.custodian.name,
                "custody_retention_floor_seconds": self.keys.custodian.retention_floor_seconds,
                "receipt": None, "proof_status": "UNAVAILABLE",
                "receipt_unavailable_reason": "hard_erasure_required",
            }
        erasure_mechanism = {
            "erasure_initiated_at": _utc_now_iso(),
            "key_shred_requested": True,
            "purge_requested": True,
            "custody_backend": self.keys.custodian.name,
            "custody_retention_floor_seconds": self.keys.custodian.retention_floor_seconds,
        }
        operation_id = "erase_" + secrets.token_hex(12)
        # Refuse now, with nothing changed, if the purge could not delete the
        # sqlite-vec vectors this file holds (sqlite-vec not installed here).
        self.store.require_vector_erasure()
        # Resolve the complete primary + secondary subject selector before the
        # irreversible key shred.  The Store guard rejects malformed alias JSON.
        seed = sorted(
            set(self.store.subject_ids(self.tenant, subject))
            | set(self.store.lineage_memory_ids(self.tenant, subject))
        )
        envelope_before, _state_before = self.store.get_key(self.tenant, subject)
        wrapped_before = bool(envelope_before is not None and is_wrapped_key(envelope_before))

        self.keys.shred(self.tenant, subject)
        envelope, key_state = self.store.get_key(self.tenant, subject)
        # @fail-closed(erasure-mechanism-t0)
        if envelope is not None or key_state != "shredded":
            raise RuntimeError(
                "hard erasure did not make the subject key unusable: "
                "a shredded key tombstone was not persisted"
            )
        # @fail-closed(erasure-purge-after-shred): rows are selected again in the
        # purge transaction, after the tombstone commits. A write that committed
        # before the shred is purged here; every later write is refused.
        to_purge, cascade = self.store.purge_subject(self.tenant, subject, seed=seed)
        for mem_id in to_purge:
            self._text_cache.pop(mem_id, None)
            self._token_cache.pop(mem_id, None)
            self.index.remove(mem_id)
        self._bm25_corpus_cache.clear()
        purged, cascade_n = len(to_purge), len(cascade)
        response_payload = {
            "subject": subject, "mode": "hard", "purged": purged,
            "cascade": cascade_n, "key_shredded": True,
            "reason": reason, "legal_basis": legal_basis,
            **erasure_mechanism,
        }
        if self._anchor_writer is None:
            # Sensitive reason/legal_basis remain outside logs and audit rows.
            self.audit.append(
                self.tenant, actor, "forget", subject,
                {
                    "purged_count": purged, "cascade_count": cascade_n,
                    "key_state_after": key_state,
                    "dek_present_after": envelope is not None,
                },
            )
            return {
                **response_payload, "receipt": None, "proof_status": "UNAVAILABLE",
                "receipt_unavailable_reason": "no_durable_signing_root",
                "wal_residue_cleared": self.store.truncate_wal(),
            }

        issued_at = _utc_now_iso()
        receipt_id = "er_" + secrets.token_hex(12)
        holder = {}

        def detail_builder(seq):
            commitment = {
                "schema": ERASURE_SCHEMA, "receipt_id": receipt_id,
                "tenant": self.tenant, "subject_id": subject, "actor": actor,
                "issued_at_utc": issued_at, **erasure_mechanism,
                "payload": response_payload,
                "key": {
                    "state_after": "shredded", "dek_present_after": False,
                    "wrapped_before": wrapped_before,
                },
                "purge": {
                    "purged_memory_ids": to_purge, "purged_count": purged,
                    "cascade_count": cascade_n, "index_removed": True,
                },
                "chain_id": self.store.chain_id(), "audit_seq": seq,
                "boundary": {
                    "content_bytes_erased": False,
                    "backups_and_snapshots": "outside receipt scope",
                    "root_present_at_issue": True,
                },
                "signing": signing_block(self._anchor_writer),
            }
            holder["commitment"] = commitment
            return {
                "receipt_hash": sha256_prefixed(canonical_bytes(commitment)),
                "purged_count": purged, "cascade_count": cascade_n,
                "key_state_after": "shredded", "dek_present_after": False,
            }

        try:
            transition = self.audit.append_bound(
                self.tenant, actor, "forget", subject, detail_builder,
            )
            receipt = finalize_receipt(
                holder["commitment"], audit_row_hash=transition["row_hash"],
                anchor_writer=self._anchor_writer, kind="erasure",
            )
        except Exception as exc:
            # @fail-closed(post-erasure-receipt-failure): no unsigned object is emitted.
            self.store.record_receipt_failure(
                operation_id=operation_id, tenant=self.tenant, subject=subject,
                initiated_at_utc=erasure_mechanism["erasure_initiated_at"],
                completed_at_utc=_utc_now_iso(), purge_completed=True,
                key_state_after=key_state, failure_stage="audit_or_signing",
                error_class=type(exc).__name__,
            )
            receipt = None
            unavailable_reason = "post_erasure_receipt_failure"
        else:
            unavailable_reason = None

        # Report live SQLite cleanup separately from the signed receipt.
        return {
            **response_payload, "receipt": receipt,
            "proof_status": "AVAILABLE" if receipt is not None else "UNAVAILABLE",
            "receipt_unavailable_reason": unavailable_reason,
            "wal_residue_cleared": self.store.truncate_wal(),
        }

    # -- trusted internals (same-process adapters: e.g. memory-tool backend) --- #
    def can_read(self, principal: Principal, meta: dict | None) -> bool:
        """Whether `principal` may read the memory described by `meta`.

        Applies the recall policy filter (tenant, clearance, roles, attributes,
        private visibility) and, like read_content, keeps continuity-privileged
        capability contracts out of reach. Adapters that decrypt on a
        principal's behalf check this first.
        """
        if not meta:
            return False
        if (
            meta.get("kind") == "capability-contract"
            and meta.get("policy_scope") == "continuity-privileged"
        ):
            return False
        return self.enforcer.visible(principal, meta)[0]

    def read_content(self, mem_id: str) -> str | None:
        """Decrypt a memory's content. Trusted, in-process callers only."""
        meta = self.store.get_meta(mem_id)
        if (
            meta
            and meta.get("kind") == "capability-contract"
            and meta.get("policy_scope") == "continuity-privileged"
        ):
            return None
        return self._read_content_unchecked(mem_id)

    def _read_content_unchecked(self, mem_id: str) -> str | None:
        """Decrypt content for narrowly scoped internal governance adapters."""
        enc, subject = self.store.get_content_enc(mem_id)
        if enc is None:
            return None
        key = self.keys.get(self.tenant, subject)
        if key is None:
            return None
        try:
            return self.cipher.decrypt(enc, key)
        except Exception:
            return None

    def _read_source_span_text_unchecked(
        self,
        mem_id: str,
        *,
        text_index,
        content_hash: str | None,
    ) -> str | None:
        """Decrypt one non-self source span for trusted governance adapters."""
        if type(text_index) is not int or text_index < 0:
            return None
        enc, subject = self.store.get_source_spans_enc(mem_id)
        if enc is None:
            return None
        key = self.keys.get(self.tenant, subject)
        if key is None:
            return None
        try:
            texts = json.loads(self.cipher.decrypt(enc, key))
            text = texts[text_index]
        except (IndexError, TypeError, ValueError):
            return None
        except Exception:
            return None
        if not isinstance(text, str):
            return None
        if content_hash and hash_content(text) != content_hash:
            return None
        return text

    def purge(self, mem_id: str, actor="system") -> bool:
        """Physically remove a single memory row + its derived artifacts (per-file
        delete). Crypto-shred of the shared subject key is reserved for forget().

        Another tenant's record is refused with ``KeyError`` and nothing is
        deleted; an id that does not exist returns False."""
        meta = self.store.get_meta(mem_id)
        # @fail-closed(purge-tenant): a tenant's client never deletes another tenant's row.
        if meta is not None and meta["tenant"] != self.tenant:
            raise KeyError(f"unknown memory id: {mem_id}")
        existed = meta is not None
        self._text_cache.pop(mem_id, None)
        self._token_cache.pop(mem_id, None)
        self._bm25_corpus_cache.clear()
        self.store.delete_memory(mem_id)
        self.index.remove(mem_id)
        self.audit.append(self.tenant, actor, "purge", mem_id, {})
        return existed

    def add_provenance_edge(self, child, parent, kind="derived_from"):
        self.store.add_edge(child, parent, kind)

    # -- ops ------------------------------------------------------------- #
    def flush_index(self):
        """No-op: the scaffold indexes synchronously at remember() time. The
        contract exists so production (async index build) can honor read-your-writes."""
        return {"index_lag": self.store.index_lag(self.tenant)}

    def strict_preflight(self) -> dict:
        """Scan every stored record into terminal strict-migration buckets."""
        return StrictCutoverManager(
            store=self.store,
            key_store=self.keys,
            cipher=self.cipher,
            anchor_writer=self._anchor_writer,
        ).preflight()

    def seal_strict_cutover(self, *, approved_report_digest: str,
                            manifest_path: str, operator: str, reason: str = "") -> dict:
        """Seal one exact, operator-approved preflight snapshot."""
        return StrictCutoverManager(
            store=self.store,
            key_store=self.keys,
            cipher=self.cipher,
            anchor_writer=self._anchor_writer,
        ).seal(
            approved_report_digest=approved_report_digest,
            manifest_path=manifest_path,
            operator=operator,
            reason=reason,
        )

    def activate_strict_cutover(self, *, manifest_path: str,
                                manifest_digest: str | None = None,
                                operator: str) -> dict:
        """Bind strict activation to the exact seal-event audit transition."""
        return StrictCutoverManager(
            store=self.store,
            key_store=self.keys,
            cipher=self.cipher,
            anchor_writer=self._anchor_writer,
        ).activate(
            manifest_path=manifest_path,
            manifest_digest=manifest_digest,
            operator=operator,
        )

    def verify_audit(self) -> bool:
        return self.audit.verify_chain()

    def anchor(self) -> dict:
        """Write and read-back verify the current store-global audit head."""
        if self._anchor_writer is None:
            raise StrictConfigurationError("audit anchoring is not configured")
        return self._anchor_writer.anchor()

    def anchor_status(self) -> dict:
        """Recompute anchor health from the live database and sink."""
        if self._anchor_writer is None:
            return {
                "ok": False,
                "anchor_status": "not_configured",
                "chain_ok": self.verify_audit(),
            }
        return self._anchor_writer.verify()

    def verify_chain_against_anchors(self) -> dict:
        """Return the fail-closed chain + external-anchor verification receipt."""
        return self.anchor_status()

    def anchor_provisioning(self) -> dict:
        """Return the chain/signer/sink identities that must be pinned externally."""
        if self._anchor_writer is None:
            raise StrictConfigurationError("audit anchoring is not configured")
        return self._anchor_writer.provisioning_receipt()

    def info(self) -> dict:
        return {
            "tenant": self.tenant,
            "embedder": self.embedder_name,
            "reranker": self.reranker_name,
            "cipher": self.cipher.name,
            "index": self.index.name,
            "key_custody": self.keys.custodian.name,
            "anchor_status": (
                self._anchor_writer.verify()["anchor_status"]
                if self._anchor_writer is not None
                else "not_configured"
            ),
        }

    def key_custody_info(self, subject: str) -> dict:
        return self.keys.custody_info(self.tenant, subject)

    def rewrap_keys(self, new_custodian, *, old_custodian=None, max_updates: int | None = None):
        return rewrap_tenant_keys(
            self.store,
            tenant=self.tenant,
            old_custodian=old_custodian or self.keys.custodian,
            new_custodian=new_custodian,
            max_updates=max_updates,
        )

    def rotate_root(self, new_custodian, *, old_custodian=None, max_updates: int | None = None):
        return rotate_tenant_root(
            self.store,
            tenant=self.tenant,
            old_custodian=old_custodian or self.keys.custodian,
            new_custodian=new_custodian,
            max_updates=max_updates,
        )

    def crypto_erase_proof(self, *, root_present: bool):
        return prove_crypto_erase_store(
            self.store,
            tenant=self.tenant,
            root_present=root_present,
            db_path=self.path,
        )
