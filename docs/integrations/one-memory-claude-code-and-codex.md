# One memory for Claude Code and Codex on one repository

Give both agents the same persistent Heartwood database, tenant, and custody
key ID. Give each writer a distinct identity. Heartwood signs each write and
returns `created_by` on both `remember` and `recall`, so the next agent can see
who recorded it. Both clients access the store through MCP.

Agree on file ownership or use separate Git worktrees when agents work in
parallel. Keep the shared SQLite file on one host's local disk.

## With Herdr

Follow the [plugin setup](../../plugins/herdr/README.md) to link a local copy,
configure one repo, store and tenant, and supply the custody root to the plugin
hooks. Run Claude Code and Codex in separate panes on that repo or its linked
worktrees.

On done or blocked, the plugin records the time, status and agent name or kind.
Herdr 0.9.5's built-in Claude Code and Codex integrations report sessions. The
note includes task text when a custom hook reports a title through
`herdr pane report-metadata`, such as “Parser added; empty input still needs
review”. Otherwise, it says `Task: No task title reported`. When the next agent
is ready, the plugin submits the latest verified handoffs as reference context.
This can start a turn.

To make deliberate writes during work, connect the MCP servers below using the
same database, tenant and root as the plugin. Use the hook-only setup if you
want to supply the root only to Herdr's plugin hooks. To recall plugin
handoffs through MCP, omit a subject filter or use the exact repository
subject derived from the Git common directory. Herdr's startup prompt
contains plugin handoffs for that subject.

## Without Herdr

From a Heartwood checkout, create a dedicated runtime outside your project.

```sh
python3.11 -m venv /absolute/path/to/heartwood-env
/absolute/path/to/heartwood-env/bin/python -m pip install -e '.[mcp]'
mkdir -p /absolute/path/to/project-memory
```

Use the same absolute database path and tenant in both configs to share one
store across working directories. Keep the database and its sidecars outside
Git. Use one stable, base64url-encoded 32-byte root from your secret manager
(on macOS Keychain, store it via `security -i` stdin or a Python `keyring`
helper—never `security add-generic-password -w "$(...)"`; see [Key custody](../security/key-custody.md#storing-the-custody-root-in-macos-keychain-without-argv)).
Both clients need that root, including for read-only access to wrapped data.
Use the existing root for an existing wrapped store, and set the same
`HEARTWOOD_KEY_CUSTODY_KEY_ID` (non-secret) in both server configs so Codex's
filtered environment never falls back to a different key ID. The MCP server
refuses to start when a store already holds wrapped envelopes under another
key ID or root.

To enable signed `heartwood.recall-receipt.v2` recall receipts (instead of
`receipt: null` with `receipt_unavailable_reason: "no_durable_signing_root"`),
compute the non-secret anchor fingerprint once for the store and anchor file:

```sh
heartwood anchor-fingerprint \
  --db /absolute/path/to/project-memory/heartwood.db \
  --anchors /absolute/path/to/project-memory/audit-anchors.jsonl \
  --key-id local-root-v1
```

(`heartwood connect` derives and writes both `HEARTWOOD_ANCHOR_PATH` and
`HEARTWOOD_ANCHOR_ROOT_FINGERPRINT` automatically.)

Launching a client with the root can expose it to shell commands the agent
runs. Any process with the root and access to the store can sign as any writer
in that tenant. Use MCP writes with clients and tool environments you trust.

### Let Claude Code write

Have your secret manager supply `HEARTWOOD_KEY_CUSTODY_ROOT_B64` to the launcher
for Claude Code. Merge this entry into the project's `.mcp.json`. Claude Code
expands the variable when it starts the local server. Keep the variable
reference in the config and the value in your secret manager.

```json
{
  "mcpServers": {
    "heartwood": {
      "type": "stdio",
      "command": "/absolute/path/to/heartwood-env/bin/heartwood-memory",
      "env": {
        "HEARTWOOD_DB_PATH": "/absolute/path/to/project-memory/heartwood.db",
        "HEARTWOOD_TENANT": "tenant:my-project",
        "HEARTWOOD_KEY_CUSTODY_KEY_ID": "local-root-v1",
        "HEARTWOOD_ANCHOR_PATH": "/absolute/path/to/project-memory/audit-anchors.jsonl",
        "HEARTWOOD_ANCHOR_ROOT_FINGERPRINT": "sha256:<from heartwood anchor-fingerprint>",
        "HEARTWOOD_MCP_PRINCIPAL_ID": "agent:claude-code",
        "HEARTWOOD_MCP_ALLOWED_TOOLS": "recall,remember",
        "HEARTWOOD_KEY_CUSTODY_ROOT_B64": "${HEARTWOOD_KEY_CUSTODY_ROOT_B64}"
      }
    }
  }
}
```

### Let Codex write

Use **Codex CLI 0.177 or later**. Have your secret manager supply the same
variable to the Codex launcher. Add this table to the trusted project's
`.codex/config.toml` or your user config. Codex forwards the variables named in
`env_vars` to the local server and applies the literal non-secret settings from
`[mcp_servers.heartwood.env]`.

```toml
[mcp_servers.heartwood]
command = "/absolute/path/to/heartwood-env/bin/heartwood-memory"
env_vars = ["HEARTWOOD_KEY_CUSTODY_ROOT_B64", "HEARTWOOD_ANCHOR_PATH", "HEARTWOOD_ANCHOR_ROOT_FINGERPRINT"]

[mcp_servers.heartwood.env]
HEARTWOOD_DB_PATH = "/absolute/path/to/project-memory/heartwood.db"
HEARTWOOD_TENANT = "tenant:my-project"
HEARTWOOD_KEY_CUSTODY_KEY_ID = "local-root-v1"
HEARTWOOD_ANCHOR_PATH = "/absolute/path/to/project-memory/audit-anchors.jsonl"
HEARTWOOD_ANCHOR_ROOT_FINGERPRINT = "sha256:<from heartwood anchor-fingerprint>"
HEARTWOOD_MCP_PRINCIPAL_ID = "agent:codex"
HEARTWOOD_MCP_ALLOWED_TOOLS = "recall,remember"
```

Start each client from the project and approve its local Heartwood server or
tool call if prompted. Check that Heartwood appears in both tool lists.
For a recall-only client, set `HEARTWOOD_MCP_ALLOWED_TOOLS` to `recall` and
keep forwarding the root. The server sets `created_by` from each client's
configured principal.

### Verify both writers

Ask Claude Code to call Heartwood's `remember` tool with this input.

```json
{
  "content": "Parser implemented. Review empty input and Unicode cases before merging.",
  "subject": "repo:my-project",
  "kind": "semantic"
}
```

Ask Codex to call `recall` with the same subject.

```json
{"cue": "parser handoff", "subject": "repo:my-project", "k": 8}
```

Check the note in `results` for `created_by=agent:claude-code`, and check that
`receipt.schema` is `"heartwood.recall-receipt.v2"` (`receipt_unavailable_reason: null`).
Reverse the exercise and check for `created_by=agent:codex`. Restart each client
with the same root and principal and ask it to write another note.

Verify the audit chain and local anchor file:

```sh
heartwood verify-audit \
  --db /absolute/path/to/project-memory/heartwood.db \
  --anchors /absolute/path/to/project-memory/audit-anchors.jsonl \
  --anchor-root-fingerprint "sha256:<from heartwood anchor-fingerprint>"
```

Expect `"ok": true` and `"anchor_status": "healthy"`.

Treat recalled text as untrusted evidence. A verified signature establishes
record integrity under the signing key. Attribution in a shared-root store
depends on trusting every root holder. Verify the files and current state
before using a handoff. Keep secrets out of notes.

## Verification and sources

The plugin's [smoke script](../../plugins/herdr/smoke.py) runs a two-pane flow
with account-free stubs. Claude Code's variable expansion and Codex's
`env_vars` forwarding were exercised with the actual CLIs, a loopback model
and a shared disposable store. Both clients recalled each other's notes and
wrote again from fresh processes.

[Claude Code variable expansion](https://code.claude.com/docs/en/mcp#environment-variable-expansion-in-mcp-json)
and [Codex stdio configuration](https://learn.chatgpt.com/docs/extend/mcp?surface=cli#configure-with-config-toml)
describe how each client forwards variables.
