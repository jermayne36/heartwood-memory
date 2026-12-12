# MCP Quickstart

This is the Phase 1 B4 path for using Heartwood as a governed MCP memory server.
The checked-in `.mcp.json` runs the published package through `uvx` and stores
local runtime state in `heartwood.db`. It needs no repository path
or virtual-environment path.

## Install

```bash
uvx heartwood-memory
```

The first run creates a cached, isolated environment from the published PyPI
package. Stop the foreground process after it starts; the MCP client launches
the same command over stdio.

## Configure

The repo includes this directly runnable, read-only config:

```json
{
  "mcpServers": {
    "heartwood-memory": {
      "command": "uvx",
      "args": ["heartwood-memory"],
      "env": {
        "HEARTWOOD_DB_PATH": "heartwood.db",
        "HEARTWOOD_TENANT": "tenant:ops",
        "HEARTWOOD_MCP_ALLOWED_TOOLS": "recall,explain_recall,health"
      }
    }
  }
}
```

Override `HEARTWOOD_DB_PATH` when you want MCP to use the same store built by
`import-markdown` or `bulk-remember`. If that store uses wrapped keys, give every
server that opens it the same `HEARTWOOD_KEY_CUSTODY_ROOT_B64` and
`HEARTWOOD_KEY_CUSTODY_KEY_ID`, including read-only servers. Supply the root
through your secret manager when launching the server (on macOS Keychain, write
the root via `security -i` stdin or a Python `keyring` helper—never
`security add-generic-password -w "$(...)"`; see [Key custody](../security/key-custody.md#storing-the-custody-root-in-macos-keychain-without-argv)).
For multi-tool local setup—including Codex CLI 0.177+, Hermes (installed via
its official `install.sh`, since a `pip` install fails on its Python 3.14
requirement), and Antigravity (`agy`, print mode
`agy --dangerously-skip-permissions -p "…"`)—see [Connect coding tools](connect.md).

### Recall receipts and audit verification

With only `HEARTWOOD_DB_PATH` and `HEARTWOOD_TENANT` (or with custody alone
and no audit anchor), `recall` works normally but returns `receipt: null` with
`receipt_unavailable_reason: "no_durable_signing_root"`. Signed
`heartwood.recall-receipt.v2` receipts appear once the server has both durable
custody (`HEARTWOOD_KEY_CUSTODY_ROOT_B64` + `HEARTWOOD_KEY_CUSTODY_KEY_ID`) and
a pinned local audit anchor (`HEARTWOOD_ANCHOR_PATH` +
`HEARTWOOD_ANCHOR_ROOT_FINGERPRINT`). `heartwood connect` configures both
anchor variables automatically; for manual configs, print the non-secret
fingerprint with:

```bash
heartwood anchor-fingerprint \
  --db /absolute/path/to/heartwood.db \
  --anchors /absolute/path/to/audit-anchors.jsonl \
  --key-id local-root-v1
```

After running `remember` or `recall`, verify the audit chain and anchor file
with:

```bash
heartwood verify-audit \
  --db /absolute/path/to/heartwood.db \
  --anchors /absolute/path/to/audit-anchors.jsonl \
  --anchor-root-fingerprint sha256:<fingerprint>
```

A healthy store prints `"ok": true` and `"anchor_status": "healthy"`.

The starter config names only the read-only subset (`recall`, `explain_recall`,
`health`); see the next section to enable write or erasure tools. If the variable
is omitted, the server still fails closed to the same subset.

## Default Exposure Is Fail-Closed

The server is fail-closed: when `HEARTWOOD_MCP_ALLOWED_TOOLS` is unset, only the
read-only subset (`recall`, `explain_recall`, `health`) is exposed. The write verb
`remember`, the `/memories` file verb `memory`, the destructive `forget`
(crypto-shred erasure), and the source-text tools `evaluate_egress` and
`assess_faithfulness` are NOT exposed by default — name them explicitly to opt in.

To expose write or erasure tools, set a comma-separated allowlist that includes
them. The server logs a stderr warning whenever a mutating, destructive or
source-text verb is exposed, so an unintended `forget` is visible in logs:

```json
{
  "mcpServers": {
    "heartwood-memory-write": {
      "command": "uvx",
      "args": ["heartwood-memory"],
      "env": {
        "HEARTWOOD_DB_PATH": "heartwood.db",
        "HEARTWOOD_TENANT": "tenant:ops",
        "HEARTWOOD_MCP_ALLOWED_TOOLS": "recall,explain_recall,remember,health"
      }
    }
  }
}
```

Valid tool names are `remember`, `recall`, `explain_recall`, `forget`,
`evaluate_egress`, `assess_faithfulness`, `memory`, and `health`. Unknown names
fail closed at server startup.

## Identity

The server, not the client, decides who a tool call runs as. Every call runs as
one principal: the store's tenant (`HEARTWOOD_TENANT`) plus
`HEARTWOOD_MCP_PRINCIPAL_ID` (default `agent:mcp`), `HEARTWOOD_MCP_ROLES`
(comma-separated), `HEARTWOOD_MCP_ATTRS` (comma-separated `key=value`) and
`HEARTWOOD_MCP_CLEARANCE` (default `internal`). A call that sends `tenant`,
`principal_id`, `roles`, `attrs`, `clearance`, `created_by` or `actor` is rejected.
Every tool except `forget` reads only what that principal can read; `forget`
erases a whole subject. Run one server per principal that needs different
access. Details: `heartwood/adapters/README.md`, section "2. MCP server".

## Tools

| Tool | Purpose |
|---|---|
| `remember` | Governed write as the server's principal, with classification, PII flag, source URI, provenance signing, audit, encryption, and indexing. Heartwood does not detect replacements on its own: pass `supersedes` with the ids a new memory replaces, and they leave default recall in the same audited step (only memories the principal can read and may retire) |
| `recall` | Policy-enforced recall; denied memories are not returned, or counted in the results or the receipt |
| `explain_recall` | Ranking/freshness explanation; denied memories are never listed or counted |
| `forget` | Crypto-shred subject key and purge derived memories, including memories the principal cannot read |
| `evaluate_egress` | Check source spans before external model egress; cited memories resolve only if the principal can read them, and a span read from a stored memory is classified at least as strictly as that memory |
| `assess_faithfulness` | Check generated-memory claims against source spans the principal can read |
| `memory` | Anthropic memory-tool-compatible `/memories` file surface over the files the principal can read. An edit retires the file's earlier versions in the same write, and after a delete default recall returns nothing from that file that the principal could read. Editing or deleting another principal's file needs the `reviewer` role (`approver` for an approved one) |
| `health` | Readiness, warmed tenants, model names, and key-custody mode |

## Smoke Test

```powershell
python tests/test_mcp_hardening.py
```

The test verifies:

- confidential memories are invisible without required roles;
- successful recall includes provenance validity and source IDs;
- MCP responses do not expose a denied count;
- `forget()` purges the governed memory path;
- `/memories` path traversal remains confined.

## Use With A Derived Store

Point `HEARTWOOD_DB_PATH` at the same SQLite database used by the warm recall
service. If it uses wrapped keys, supply the same custody root and key ID to
the MCP process as described above.

```powershell
$env:HEARTWOOD_DB_PATH = ".\heartwood.db"
$env:HEARTWOOD_TENANT = "tenant:ops"
python -m heartwood.adapters.mcp_server
```

Keep Heartwood embedded and local for Phase 1. Do not expose the MCP server over
a remote transport until the deployment has explicit auth, network isolation,
and key custody configured.
