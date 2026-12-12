# Changelog

All notable changes to `heartwood-memory` are documented here.

## [Unreleased]

## [0.2.15] - 2026-12-12

### Added
- `heartwood connect` now supports the `antigravity` target (alias `agy`) for the Antigravity CLI, detected by the `agy` binary on `PATH`. It writes `~/.gemini/config/mcp_config.json` (symlinked from `~/.gemini/antigravity/mcp_config.json`) in `mcpServers` format with `disabled: false`, `HEARTWOOD_MCP_PRINCIPAL_ID=agent:antigravity`, and the same tenant, custody key ID, and audit-anchor settings as the other local targets while keeping `HEARTWOOD_KEY_CUSTODY_ROOT_B64` out of the config file (inherited from the launching shell). The existing `gemini` target (`~/.gemini/settings.json`) is unchanged, and `--remote` skips `antigravity` until remote header variable expansion is verified.

### Fixed
- `heartwood connect --write` no longer creates or reports a zero-byte `.heartwood-backup-*` file when the target config file did not exist before (such as a first-time Hermes or Antigravity install). Replacing an existing config file still creates a private (`0o600`) exact-bytes backup before atomic replacement.

### Changed
- Updated the setup and key-custody guides in `docs/` (`docs/integrations/connect.md`, `docs/security/key-custody.md`, `docs/integrations/mcp-quickstart.md`, `docs/integrations/one-memory-claude-code-and-codex.md`, `docs/integrations/codex-quickstart.md`, `docs/integrations/team-gateway.md`, `docs/platform-support.md`) to store `HEARTWOOD_KEY_CUSTODY_ROOT_B64` in macOS Keychain via `security -i` stdin or a Python `keyring` helper instead of passing the secret in process arguments (`security add-generic-password -w "$(...)"`), and to document tool versions and install methods: Codex CLI `0.177`+, Hermes via its official `install.sh` (Python 3.14 requirement), and Antigravity (`agy`, including print mode `agy --dangerously-skip-permissions -p "…"`).

## [0.2.14] - 2026-12-12

### Added
- `heartwood anchor-fingerprint` (alias `anchor-root-fingerprint`) prints the non-secret `sha256:<64 hex>` anchor verification-root fingerprint for a store and local anchor path (with `--raw` for shell substitution and `--no-init` to inspect an existing store without writing to the database), never printing the custody root or signing private key. A dry run against an existing store or an inspection with `--no-init` may leave empty SQLite side files (`-wal`/`-shm`); they hold no data.

### Fixed
- `heartwood connect` now writes `HEARTWOOD_ANCHOR_PATH` (absolute, defaulting to `audit-anchors.jsonl` beside `--db`, or `--anchors` / `HEARTWOOD_ANCHOR_PATH`) and `HEARTWOOD_ANCHOR_ROOT_FINGERPRINT` (derived via the `anchor-fingerprint` helper from `HEARTWOOD_KEY_CUSTODY_ROOT_B64` and the store's `chain_id`, or supplied explicitly via `--anchor-root-fingerprint`) into every generated local config—and adds both to Codex `env_vars`—so `recall` returns signed `heartwood.recall-receipt.v2` receipts and `heartwood verify-audit` passes after a standard install.
- `heartwood connect` now normalizes bare `--tenant <name>` values to `tenant:<name>` before planning and previews the final `HEARTWOOD_TENANT` value, preventing generated local MCP configs from failing at server startup with a tenant mismatch error.
- `heartwood connect` now requires a custody key ID in local mode (via `--key-id` or `HEARTWOOD_KEY_CUSTODY_KEY_ID`, never guessed, rejecting `$`, `{`, and `}` so variable references cannot be placed in the key ID) and writes `HEARTWOOD_KEY_CUSTODY_KEY_ID` literally into every generated config—including Codex's `[mcp_servers.heartwood.env]`—so tools with filtered environments cannot fall back to `env-root` and split store encryption.
- The MCP server (`heartwood.adapters.mcp_server`) now refuses to start (and refuses lazy initialization or writes if another process writes first) when the target tenant already holds active wrapped DEK envelopes under a different custody key ID, when custody is omitted for a wrapped store, or when the configured `HEARTWOOD_KEY_CUSTODY_ROOT_B64` fails to test-unwrap an existing active wrapped key even if `HEARTWOOD_KEY_CUSTODY_KEY_ID` matches.
- The MCP server (and `anchor-fingerprint` / `connect`) now strictly validates `HEARTWOOD_KEY_CUSTODY_ROOT_B64` at startup without echoing its value, reporting specific errors when the root is missing/empty (including when `HEARTWOOD_KEY_CUSTODY_KEY_ID` is set), looks like an unexpanded `${...}` / `{env:...}` / `$env:...` variable reference (instructing to start the tool from a new terminal after the variable is exported), has surrounding quotes or a trailing CR/LF line break or whitespace (explicitly advising to remove the quotes / trailing line break), is not valid base64/base64url, or decodes to fewer than 32 bytes, rather than failing tool calls with a generic initialization error.
- `heartwood connect` now checks Cursor executables or application/extension directories rather than treating a lone leftover `~/.cursor/mcp.json` (or a generic `agent` binary) as an installed Cursor instance, and strips `HEARTWOOD_KEY_CUSTODY_ROOT_B64` and `HEARTWOOD_TOKEN_*` by key name before probing `opencode --version`.

### Changed
- Removed the unused `postgres` extra, psycopg from the `dev` dependencies, and `requirements-postgres.txt`. Heartwood stores data in SQLite; Postgres remains a source for JSONL projections.
- Updated `README.md` (`key-destruction receipt`), `docs/api/provable-recall-and-erasure.md` (heading `Recall and erasure receipts`), and the install/setup guides (`connect.md`, `mcp-quickstart.md`, `one-memory-claude-code-and-codex.md`, `key-custody.md`) to explain when recall receipts appear, how to print the anchor fingerprint with `heartwood anchor-fingerprint`, and how to verify with `heartwood verify-audit`.
- `heartwood connect` now names the Copilot target `copilot` across both local and remote modes (keeping `vscode` as a documented alias), always writes `$COPILOT_HOME/mcp-config.json` (`~/.copilot/mcp-config.json`) with an explicit note that it targets Copilot CLI and the VS Code Copilot harness rather than VS Code's deprecated profile `mcp.json` or `.vscode/mcp.json`, renders dry-run previews as readable line-by-line diffs without echoing adjacent settings, and documents comma-separated tool names in `--help`.
- MCP `remember` responses now include `created_by` alongside `recall` results.
- Recall hits (including through MCP `recall`) now include `created_at` (ISO-8601 UTC) and `valid_until` (normalized to ISO-8601 UTC when parseable, raw for unparseable legacy rows, `null` when unset), `remember()` validates and normalizes `valid_from` and `valid_until` to ISO-8601 UTC (treating empty or whitespace-only values as unset, raising `ValueError` on unparseable values, and allowing unset windows for every kind), and the MCP `remember` tool accepts an optional `valid_until`.

## [0.2.13] - 2026-12-10

### Fixed
- `BoundedThreadingHTTPServer` now derives its TCP listen backlog (`request_queue_size`) from `max_workers` (`min(65535, max(128, max_workers * 4))`) before calling `listen()`, preventing kernel accept-queue resets under concurrent connection bursts when the inherited default of `5` overflowed and clamping huge worker settings to avoid `listen()` overflow.
- Connections refused at the worker-pool capacity limit now increment `refused_total`, emit a rate-limited sanitized `hw-recall connection refused category=capacity` stderr line (no peer address), report `refused_total` on listener heartbeat lines, and expose `refused_total`, `refused_at_capacity_total`, and `max_concurrent_handlers` on `/metrics`.
- Worker thread startup failures in `BoundedThreadingHTTPServer.process_request()` now roll back worker accounting, close the socket, and log a sanitized `hw-recall connection closed category=thread_start` line without leaking the peer address via `socketserver`'s default `handle_error`.

### Security
- HTTP connections now enforce a short wall-clock deadline (`HEARTWOOD_RECALL_REQUEST_LINE_TIMEOUT_S`, default `5.0` s, capped by the connection timeout) across the request line and headers (`parse_request()`), closing idle or slow-header sockets and freeing worker slots while keeping the per-read connection timeout for request bodies and the existing TLS handshake timeout.

## [0.2.12] - 2026-12-09

### Added
- `heartwood connect` configures local MCP coding tools to use one shared store (#80).
- `heartwood connect --remote` configures tools to use a shared Team gateway (#81).
- A Herdr plugin supports signed handoffs, and a guide shows Claude Code and Codex using one memory store (#71).

### Fixed
- MCP discovery is answered before the models load, so clients that ask for tools straight away, including the Cursor CLI 2026.12.04 build, see them (#82).
- The recall daemon starts on an empty store (#84).

### Changed
- Agent Plugin and Hermes package pins and setup docs are updated for this release (#78).
- Internal working notes and their README links are removed from the public docs (#79).

## [0.2.11] - 2026-11-26

### Security
- A server without a custody root now raises a configuration error when it
  reads or writes a subject with a wrapped data-encryption key. The error names
  `HEARTWOOD_KEY_CUSTODY_ROOT_B64` and `HEARTWOOD_KEY_CUSTODY_KEY_ID`. In 0.2.10,
  reads without the root silently skipped memories they could not decrypt, and
  writes to wrapped subjects used a fixed, non-secret encryption key. If a
  subject received those writes, `forget(subject, mode="hard")` purges its
  memory rows from the active store, including valid memories for that subject
  and memories that name it as an alias. It also purges their provenance
  descendants, including those under other subjects, and permanently
  tombstones the subject so later writes that name it are refused.
  Bulk rewrap also refuses wrapped keys when it lacks the old custody needed
  to unwrap them.
- Hard erasure stays final when another process writes to the same store. Before, a write that was in progress when `forget(mode="hard")` ran could still land a row for the erased subject after the receipt was issued, and the first write for a new subject could overwrite the erasure's shredded-key tombstone with a working key. Now:
  - `remember()` checks inside its write transaction that no subject it names (the subject or any `subject_ids` alias) has been erased, and raises `KeyError` if one has. A later write that names an erased alias is refused the same way.
  - `remember(derived_from=...)` raises `RuntimeError` if a parent it read was deleted before the write committed.
  - `forget(mode="hard")` selects the rows to purge again, in one transaction, after the key is shredded.
  - A key is never written over a shredded tombstone. When two writers create a new subject's first key at once, both use the same key.
  - With the sqlite-vec index, no vector is stored for a row that is already gone, and a process that opened the store before another process created the vector table can now remove vectors from it.
- `remember()` writes the row, its provenance edges, its lineage and its audit row in one transaction, with or without `supersedes`.
- `forget(mode="hard")` no longer leaves sqlite-vec vectors behind. These vectors are embeddings of the erased plaintext, stored in the shared database file. Before, a process that crashed between the row purge and vector removal kept them, and so did any purge by a process using the default numpy index. Reopening the store kept them as well. Now:
  - The purge deletes the purged rows' vectors in the same transaction as the rows, whichever index the erasing process uses.
  - If the store holds a vector table and sqlite-vec cannot be loaded (the `recall` extra is missing, or this Python's `sqlite3` cannot load extensions), `forget(mode="hard")` raises `RuntimeError` before shredding the key, so nothing changes. If the table appears after that check, the purge raises and rolls back. The key stays shredded, the rows stay unreadable and no receipt is issued. Install the extra and call `forget` again to finish the purge.
  - Opening a store with `index="sqlite-vec"` drops every vector whose memory row is gone, including vectors an earlier version left behind.

### Fixed
- A store that already held sqlite-vec vectors can be opened with `index="sqlite-vec"` again. Opening it used to fail with `UNIQUE constraint failed on heartwood_vec primary key`, because vec0 ignores `INSERT OR REPLACE`. A vector is now replaced by deleting the old one first, in the same transaction.

### Changed
- `Store.insert_memory` is removed: every write goes through `Store.insert_memory_superseding`. `Store.put_key` returns `False` instead of reactivating a shredded subject. `Store.create_key` and `Store.purge_subject` are new.
- `Store.require_vector_erasure`, `Store.drop_orphan_vectors`, `Store.vector_table_exists`, `Store.sqlite_vec` and `heartwood.store.load_sqlite_vec` are new. `SqliteVecIndex` loads sqlite-vec through the store and re-adds vectors on rebuild only while their rows exist.

## [0.2.10] - 2026-10-09

### Security
- The MCP server binds the tenant and principal from its configuration (`HEARTWOOD_TENANT`, `HEARTWOOD_MCP_PRINCIPAL_ID`, `HEARTWOOD_MCP_ROLES`, `HEARTWOOD_MCP_ATTRS`, `HEARTWOOD_MCP_CLEARANCE`, or `build_server(principal=...)`). A tool call that sends `tenant`, `principal_id`, `roles`, `attrs`, `clearance`, `created_by`, `actor` or any undeclared argument is rejected. `memory`, `evaluate_egress` and `assess_faithfulness` read only what that principal can read, an encrypted source span must carry its `content_hash`, and `explain_recall` explains only the principal's own recalls.
- Memory tool: with a principal, deleting another principal's file needs the `reviewer` role (`approver` for an approved version), the same rule as editing it. A refused delete changes nothing, also when it names a directory and only one file in it is refused. The MCP `memory` tool always runs as the server's principal.
- `purge` and `approve` refuse another tenant's record with `KeyError("unknown memory id: ...")`, as `transition_review`, `expire` and `set_indexed` now do too. `heartwood purge` needs the record's own `--tenant`. `purge` of an id that does not exist still returns `False`.

### Added
- `remember(..., supersedes=<id or list>)` retires the memories a write replaces. One transaction inserts the new memory, moves each listed memory to `review_state="superseded"` and appends one `remember` audit row that names them; if any part fails, nothing is written. Default recall stops returning a superseded memory, and `include_review_states=["superseded"]` still reaches it. With `principal=`, a memory the principal cannot read is refused like an unknown id, and retiring another principal's memory needs the `reviewer` or `approver` role (`approver` for an approved memory). The MCP `remember` tool accepts `supersedes`. Heartwood still does not detect a replacement on its own: two plain writes both stay current.
- `Heartwood.supersede(ids, *, actor, principal=None, reason="")` retires memories without writing a replacement, under the `remember(supersedes=...)` rules, with one `supersede` audit row each, in one transaction.
- `Heartwood.can_read(principal, meta)` applies the recall policy to one record. `evaluate_egress` and `assess_faithfulness` take an optional `principal`.

### Fixed
- Memory tool: `str_replace`, `insert` and `rename` retire the file's earlier versions in the same write, so default recall returns only the current text. `delete` purges the current version and retires the earlier ones; they stay reachable with `include_review_states=["superseded"]` until `forget(subject)`. A deleted file no longer comes back after a restart, and its path can be reused.
- Memory tool: when a backend with a stale index wrote and then deleted its own versions of a file, the owner's older version is the file again after a restart instead of reading as missing. Deleting or renaming it retires that version rather than purging it.
- OpenClaw-style example adapter: writing a path again retires its earlier versions, and `delete_path` purges the current version and retires the earlier ones, so neither `memory_search` nor a restart returns old text.
- `evaluate_egress` classifies a span whose text resolves from a stored memory at least as strictly as that memory.

### Changed
- A principal-scoped `MemoryToolBackend` refuses a `created_by` other than the principal's id.

### Existing data
- Nothing is rewritten at startup. A memory-tool or OpenClaw file whose earlier versions were written by an older release keeps them in default recall until the file is next edited, renamed or deleted through the adapter. A file deleted with an older release can come back after a restart; deleting it again retires its history.
- Files the MCP `memory` tool wrote with 0.2.9 or earlier are authored by `agent:memory`. The server's principal (by default `agent:mcp`) needs the `reviewer` role to edit or delete them.

## [0.2.9] - 2026-10-03

### Fixed
- The opt-in sqlite-vec index now scores only records the caller is allowed to see, so denied records near the query no longer reduce the returned results. Small allow-lists use per-id lookups; large ones use one filtered pass. Ties sort by id. Requests with `n <= 0` or an empty allow-list return an empty result. Response time still varies with how many records exist.

### Changed
- The README and MCP quickstart clarify that denied records are not returned or counted in the results or the signed recall receipt, reflecting the receipt changes released in 0.2.8.

## [0.2.8] - 2026-10-02

### Added
- Portable, signed recall and erasure receipts with offline verification commands: `export-principal-keys`, `verify-recall-receipt`, `verify-erasure-receipt`, and `verify-erasure`. Receipt issuance requires durable signing custody and an audit anchor sink; without them, responses report that a receipt is unavailable. The verifier checks the supplied results or inspected store against the receipt and an audit bundle using an externally pinned root and anchor checkpoint.
- Recall results now include producer identity, source locator, content hash, producer signature and key fingerprint, and signature/content checks recomputed while serving. The embedded client, HTTP recall service and MCP adapter expose the receipt and its unavailable reason. Offline verification commands can run without loading retrieval models.
- Optional candidate-aware reranking through `rerank_candidates(query, candidates, context)`. It receives policy-cleared text and metadata (`id`, `classification`, `pii`, `policy_scope`) plus tenant, principal and recall mode, and returns aligned finite scores, a name, score scale and batch-level explanation signals. Existing `(query, texts)` rerankers keep working; candidate-aware rerankers must also support that form for service warm-up. Explanation signals are returned to the caller and should not contain confidential or per-candidate values.

### Fixed
- Typed recall no longer lets a trust downweight raise a candidate when the reranker returns a negative logit; the reranker score is normalized to 0..1 before type, truth and confidence weights are applied.
- Recall skips a record deleted between candidate selection and provenance verification instead of failing the request. Incomplete provenance roots are excluded, including when strict cutover exemptions are configured.
- The regulated-support example reads the stored signature-verification field correctly when checking provenance.

### Changed
- In typed recall, `score` is now on a 0 to ~1.6 scale (normalized reranker score × weights, plus bonuses) instead of a weighted raw reranker score. The raw reranker output is still reported as `signals.rerank_score` and the normalized value as `signals.base_normalized`. `typed_adjusted_score()` accepts `base_scale="logit"` (default) or `"probability"`.
- Rerankers declare their output scale with a `score_scale` attribute on the callable. Built-in cross-encoders read it from the model's activation and the lexical dev rerankers are `"probability"`. A custom `(callable, name)` reranker without `score_scale` is treated as logit-scale in typed recall; one that returns 0..1 scores should set `score_scale = "probability"`.
- New recall receipts use `heartwood.recall-receipt.v2`, whose `policy` block is exactly `{strict_mode, visible, returned}`. The earlier v1 writer on `main` included `denied_count`, the number of matching records policy denied to the caller. The v2 caller receipt no longer carries that count; the operator's bound audit row retains `denied` and adds a fresh random `blind` value that is not returned to the caller. The verifier still accepts v1 receipts; older verifiers reject v2, so upgrade the verifier with the writer.
- Portable recall and erasure receipts first ship on PyPI in 0.2.8: their v1 implementation arrived on `main` after the 0.2.7 tag. The 0.2.7 package already had rotation and audit-anchor receipts, which are separate interfaces.
- Fetching a cached recall receipt by address requires an authenticated credential for the original principal. Recall and explanation `index_lag` now report pending records the caller is cleared to read, independently of recall filters. Operator `Store.index_lag()` and `flush_index()` remain tenant-wide; the rotation-continuity example uses the operator read for its freshness check.
- Policy-filtering documentation and examples now scope their claims to the result list: denied records are not scored or returned, and nothing in the result list shows one was removed. Audit row numbers still expose audit activity, and response time can vary.
- Public package and server metadata use the governed-memory title. The MCP Registry publishing workflow now uses GitHub OIDC, verifies its pinned publisher download and runs only when manually dispatched on `main`; creating a package release tag does not publish MCP Registry metadata.

## [0.2.7] - 2026-08-11

### Fixed
- The recall gateway now dispatches requests through a bounded worker pool, so
  a stalled recall no longer blocks the listener or the lock-free health path.
  Progress-aware watchdog telemetry detects a genuinely wedged pool without
  restarting a saturated server that is still completing work.
- TLS handshakes now run on workers behind a bounded deadline instead of on the
  accept loop. Expected handshake, timeout, and disconnect failures emit fixed,
  sanitized categories without tracebacks or client addresses.
- Recall request bodies reject invalid, negative, and oversized
  `Content-Length` values before reading, closing the unbounded read-to-EOF
  path found during review.
- Reserved operator capacity keeps health probes available during general-pool
  saturation, and watchdog configuration is validated before database or
  listener startup. The listener, TLS, body-limit, and watchdog controls now
  have mutation-discriminating positive controls.

## [0.2.6] - 2026-08-10

### Fixed
- Self-referential source spans now persist `text_ref: self` instead of a second
  plaintext copy, while faithfulness and egress resolve the source text through
  the tenant-scoped owning memory when it is still available.
- SQLite stores enable `secure_delete`, and the release includes the guarded,
  transactional plaintext-span remediation command for existing databases.
- Audit verification now recognizes one exact legacy classification schema
  epoch without rewriting history, while retaining fail-closed body, display,
  sequence, chain-identity, and row-hash commitments in live and bundle checks.

## [0.2.5] - 2026-07-23

### Added
- Dependency-free `heartwood.continuity` capability-contract schemas, privileged
  `indexed=0` contract storage, and versioned signed rotation measured diffs with
  exact audit-sequence binding.
- Closed receipt validation for opaque identifiers, bounded deltas, fixed error
  categories, observed fallbacks, prior baseline/eval/contract hashes, and
  machine-readable production or prototype status.
- A visibly labeled rotation-receipt prototype under `examples/` that runs a
  closed toy eval suite against deterministic in-process `ModelRoute` stubs,
  then produces a real signed, audit-bound measured diff with zero live routes.

### Fixed
- Rotation receipts now require either a first-class signed genesis marker or
  a prior receipt binding that resolves by id, hash, and audit sequence against
  the existing verified audit chain. Duplicate genesis receipts for the same
  route lineage and non-prior audit ordering are rejected.
- Core receipt issuance now refuses `evidence_mode=production`; only visibly
  labeled prototype receipts are accepted until a reviewed execution-
  attestation path exists.
- Contract storage and receipt issuance now mint route, receipt, run, and case
  ids from random bytes. Provider/model labels must resolve through a small
  static approved list; caller aliases and unapproved labels do not enter
  canonical artifacts.

### Security boundaries

- Documented that verified receipts establish signed content/provenance
  authenticity, not recall exclusion, authorization integrity, tamper-proof
  RBAC/visibility, or resistance to a principal with raw database write access.
- Documented the pre-seed single-trust-domain assumptions: recall-decision
  metadata is outside the signed payload, and the verification-key registry
  remains in the mutable store. The stronger external-root pin/custody path is
  not shipped.
- Documented the post-fix state: prior-baseline/genesis verification fails
  closed against the audit chain, while production evidence-mode issuance
  remains unavailable in core pending a reviewed runner-attestation path.

## [0.2.4] - 2026-07-23

### Added
- Opt-in strict provenance enforcement with `StrictMode.OFF`, `FILTER`, and `ENFORCE`. FILTER returns fewer than `k` and records reason buckets; ENFORCE raises before any recall result or explanation is returned.
- `heartwood strict-preflight` scans every stored row into reconciled terminal buckets, identifies unverifiable operator trust-import candidates, and can seal and activate an exact operator-approved cutover snapshot.
- Snapshot-sealed strict cutover artifacts bind the complete current provenance payload (`id`, `content_hash`, `source.uri`, `created_by`, and `epistemic`) through a length-safe canonical tuple hash, bind tenant separately, fingerprint exact signature bytes, use an operator-config SHA-256 pin, and emit derived-only `strict_exempt` markers for admitted pre-cutover rows.
- Pluggable `AnchorSink` custody, a locked and `fsync`-acknowledged local JSONL sink, signed count/time/close/on-demand anchor writing, `Heartwood.verify_chain_against_anchors()`, and the fail-closed `heartwood verify-audit` receipt CLI.
- Store-global anchors bind the exact audit sequence/hash tuple, chain and sink identities, created time, anchor/signing-key ids, and an externally pinned Ed25519 verification-root fingerprint. Receipts expose chain, sink, signature, freshness, and post-anchor open-window state separately.

### Changed
- The Ed25519 release manifest now covers both the wheel and source distribution, with a SHA-256 receipt for each published artifact.
- Audit iteration now exposes `seq` and `prev_hash`, and chain verification checks the stored previous-hash link as well as each row hash.
- Strict-cutover manifest digests use a signed AnchorSink pin when anchoring is configured; the exact operator-config digest remains the fallback when no sink is supplied.
- The audit module now states the non-atomic compatibility append boundary explicitly instead of implying it has the SQLite writer's concurrency guarantee.

### Governance
- Strict mode authenticates only the five-field provenance payload named above, the stored content hash, exact signature bytes, and the manifest-bound tenant. It does not authenticate `created_at`, `classification`, role/authorization metadata such as `roles_json`, or `indexed` state. A tenant-row mutation is rejected by the separate manifest tenant binding; broader versioned signed-payload coverage remains a separately reviewed migration rather than being folded into this cutover.
- Ordinary Ed25519 verification assumes the `principal_keys` verification-key registry (including its alias rows) in the same SQLite database is trustworthy. Strict mode does not externally pin that registry; replacing both a registry key and the matching stored signature remains outside this release's authenticated boundary.
- The local-file sink is an out-of-database anchor, not an independent timestamp or a separate failure domain by default. It detects database truncation at or below a persisted anchor while the sink and externally pinned signing root remain outside the attacker boundary; post-anchor rows and shared database/sink compromise remain explicit limits.

## [0.2.3] - 2026-07-22

### Added
- `POST /explain-recall` runs an authenticated recall request and returns its safe in-process explanation receipt for production semantic verification. The response includes policy metadata such as validity enforcement and hidden review states, but excludes memory contents and denied-candidate details.
- `Heartwood.expire(mem_id, at, *, actor, reason="")` — audited close (or lift) of a record's validity window. Normalizes the instant to ISO-8601 UTC, rejects an unparseable one instead of writing a value recall would read as "no expiry", and writes an `expire` audit event. `at=None` reinstates the record.
- `Heartwood.set_indexed(mem_id, indexed, *, actor, reason="")` — audited removal from, or reinstatement into, the answerable corpus. Content, provenance and the stored embedding are untouched, so it is reversible without re-embedding; writes an `index_state` audit event.
- Both verbs compare-and-swap against the value they observed and raise on a lost race; re-asserting the current state is a no-op that still writes the audit event, so an out-of-band change can be recorded after the fact.
- `scripts/check.sh` runs the Python 3.11 local quality gate (Ruff plus the full pytest suite); `scripts/install-hooks.sh` installs it as a non-destructive pre-commit hook.

### Changed
- `indexed` and `valid_until` now have sanctioned writers, so a direct `UPDATE` to either is documented as a policy violation in `docs/api/recall-visibility-and-retirement.md`. Previously the only way to move either column was a raw SQL write, which left no audit record of a record leaving recall.
- The declared `dev` extra now includes pytest and Ruff for a reproducible local quality gate.

### Fixed
- Default pytest collection now visibly skips the optional Hermes Agent provider contract when its separate `agent` and `plugins` dependencies are absent, instead of aborting the full suite.
- Consolidation now refuses retired members. `is_member_consolidatable` enforces the record's validity window and locks out every review state that default recall hides (`rejected`, `disputed`, `superseded` — previously only `disputed`). An expired or retired record could otherwise be summarized into a brand-new `proposed` memory, reintroducing content that recall had correctly stopped returning. The locked set is now derived from `DEFAULT_HIDDEN_REVIEW_STATES` so the two gates cannot drift apart.
- A validity bound that cannot be parsed is now treated as "not consolidatable" rather than "no bound", so a corrupt timestamp fails closed on the write-proposing path.
- **Licensee-facing:** the `import-markdown --update` report now names the destructive step for what it is. `superseded_count` / `superseded` are renamed to `purged_count` / `purged` (these rows are deleted, not moved to `review_state="superseded"`). The old keys are still emitted as aliases and will be **removed in 0.3.0** — update report consumers now.

### Governance
- **Authorization is unchanged and deliberately so.** The two new retirement verbs `expire` and `set_indexed` take an `actor` string and are **not** role-gated, matching `forget` and `purge`; `approve` and `transition_review` continue to require a role-bearing principal. `reason` remains optional on `expire` / `set_indexed`, as on `transition_review` — the audit event always records the actor and the before/after change regardless. Gating only the reversible, preservation-safe verbs while the destructive ones stay open would invert the risk gradient, and these verbs have no remote surface (the MCP tool set is a static fail-closed allowlist), so the actor field is audit attribution, not an authentication boundary. A single coherent authorization model across all five governance verbs — and whether to require a non-empty `reason` on recall-removing verbs — is tracked as a separate cross-cutting decision. See `docs/api/recall-visibility-and-retirement.md` § Authorization.

## [0.2.2] - 2026-07-22

### Added
- Warm recall CrossEncoder staging knobs for controlled latency/quality co-runs: `HEARTWOOD_RERANKER_MODEL_PATH`, `HEARTWOOD_RERANKER_MODEL_KEY`, `HEARTWOOD_RERANKER_MAX_LENGTH`, `HEARTWOOD_TORCH_NUM_THREADS`, and `HEARTWOOD_TORCH_INTEROP_THREADS`.

### Changed
- Named production reranker helpers now inherit the same CrossEncoder input clipping, batch-size control, and inference-mode safeguards as the warm recall daemon path.

### Fixed
- Recall now enforces validity windows and hides superseded records by default; use `include_expired` / `include_review_states` for audit views.

## [0.2.1] - 2026-07-16

### Added
- Added a release guard that rejects builds when the runtime `heartwood.__version__` and `pyproject.toml` package version differ.
- Added Official MCP Registry metadata, the required PyPI ownership marker, and a `uvx heartwood-memory` MCP server entry point with its runtime dependencies.
- Included LICENSE, NOTICE, README, and package README data explicitly in source and wheel build configuration.

### Fixed
- Synchronized package metadata and runtime version reporting at `0.2.1`.
- MCP initialization now reports the Heartwood package version instead of the MCP SDK version, and module execution no longer emits a pre-import warning.

### Changed
- The PyPI long description now carries the README authority and evidence-boundary improvements introduced in commit `a923ea6`.

## [0.2.0] — Licensing update: source-available under BSL 1.1

Starting with 0.2.0, the Heartwood Memory core is source-available under the
Business Source License 1.1 (BSL 1.1) instead of MIT. What this means:

- You can still read the source, run it locally, develop against it, evaluate
  it, and self-host it for non-production use — at no charge, at any size.
- Small organizations can also run it in production at no charge (see the
  license for the definition). Larger organizations need a commercial license
  to run it in production.
- Each release converts automatically to Apache License 2.0 four years after
  it ships.
- Versions 0.1.0–0.1.2 remain MIT-licensed, permanently. We have yanked them
  on PyPI so new installs get 0.2.0; you can still install them by exact pin.
  We are not revoking anything.

Why: it keeps the core readable and free to try and self-host while asking
larger production users to fund the project. "Source-available" is not the
same as OSI "open source," and we've updated our wording to say so accurately.

## [0.1.2] - 2026-07-03

### Fixed
- **Critical: recall daemon allocator-pressure fix.** The warm recall daemon (`heartwood.cli serve-recall`) now measures true resident process footprint where available instead of relying only on transient RSS signals.
- Recall request cleanup now runs in `finally` paths after timeout and `BrokenPipe` failures, with explicit `gc.collect()` and Linux `malloc_trim(0)` backstops to return released allocator pages.
- Cross-encoder reranker input text is clipped before native model calls so large recall batches cannot retain unbounded tokenizer/model buffers.
- The memory watchdog remains active as a defense-in-depth kill switch while production parity soaks continue.
- Markdown import now treats hidden paths relative to each scanned source root, so a memory root under a dotted ancestor such as `.claude/` is imported while hidden files inside the root remain excluded.
- `import-markdown --update` no longer purges superseded rows before a replacement has successfully imported; pinned `memory_id` updates now preflight signing capability before deleting the old row.
- Directory sources that produce zero Markdown documents are reported as import errors with per-source counts, preventing silent no-op imports from passing freshness gates.
- `import-markdown` now refuses to write into stores whose indexed embedding dimensions do not match the active import embedder, preventing mixed-dimension stores that the recall daemon cannot serve.

### Caveat
- Large-corpus Linux memory soak was validated on local Docker (Debian/glibc, aarch64); production amd64 (Fly/Railway) parity is not yet soak-verified — the memory watchdog backstop remains active.

## [0.1.1] - 2026-06-20

### Fixed
- **Critical: recall service memory leak.** The warm recall daemon (`heartwood.cli serve-recall`) could grow unbounded in resident memory under sustained load — on Apple Silicon the embedder and cross-encoder reranker auto-bound to the MPS backend, whose allocator cache was never released. Long-running daemons could reach tens of GB of RSS. **All users running the recall service should upgrade.**
  - Both models are now pinned to CPU with a bounded torch thread pool.
  - The dense vector index now caches its stacked matrix and rebuilds only on add/remove (previously re-materialized per query), removing the residual per-recall growth and cutting p95 latency substantially.
  - Cross-encoder rerank input length is bounded; per-document token lists and BM25 corpus stats are cached and invalidated on write.
  - Added a bounded LRU cache of decrypted text and a bounded `_explain` buffer.
  - Added an in-process RSS watchdog (default ceiling 4 GB) as a defense-in-depth backstop.
  - Centralized model-loader configuration so production model backends inherit the same CPU/thread/length pinning.

### Security
- Hardened the recall daemon's local memory-residency surface (core-dump suppression guidance, lowered decrypted-text cache ceiling). The bundled recall service remains **single-tenant and loopback-only by design**; do not expose it to multiple tenants or remote callers without an authorization redesign (see SECURITY notes).

### Added
- Real-model test coverage and an opt-in real-model RSS soak guard so memory regressions are detectable in CI.

## [0.1.0] - 2026-06-11
- Initial public release.
