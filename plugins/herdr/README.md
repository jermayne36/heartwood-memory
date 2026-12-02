# Heartwood shared memory for Herdr

An evaluation plugin for **Herdr 0.9.5+**, Python 3.11+, macOS or Linux. It calls
Heartwood's existing Python client; no signing, policy or retrieval engine is
implemented here. It is a community integration, not a Herdr endorsement.

Heartwood shares memory between agents. It does not stop two agents editing the
same file. Coordinate file ownership or use separate Git worktrees.

## Install locally

From this Git checkout, install Heartwood into a dedicated environment outside
your project. Replace the absolute paths with your own.

```sh
python3.11 -m venv /absolute/path/to/heartwood-env
/absolute/path/to/heartwood-env/bin/python -m pip install -e '.[dev]'
cp -R plugins/herdr /absolute/path/to/local-herdr-plugin
```

### Supply the store's custody root

Keep one stable, base64url-encoded 32-byte custody root in your secret manager.
Your launcher must supply it to each hook process as
`HEARTWOOD_KEY_CUSTODY_ROOT_B64`. Use the store's existing root and key ID for
an existing wrapped store. If it uses a custom key ID, also supply
`HEARTWOOD_KEY_CUSTODY_KEY_ID` (default `env-root`).

Configure a local secret-manager launcher that sets the variable for its child
process and runs the command it receives. In the local copy of
`herdr-plugin.toml`, prefix each hook command with that launcher and the
Heartwood environment's Python, preserving the hook's working directory and
Herdr environment. Use these command lines for startup and both event entries,
respectively.

```toml
command = ["/absolute/path/to/secret-launcher", "/absolute/path/to/heartwood-env/bin/python", "hook.py", "startup"]
command = ["/absolute/path/to/secret-launcher", "/absolute/path/to/heartwood-env/bin/python", "hook.py", "event"]
```

Keep the value out of the manifest, `config.json` and Git. The Herdr server
passes its environment on to panes, so leave the custody root out of the
server's launch environment. The plugin refuses to run if its hook process
lacks a valid root.

### Link and configure the plugin

```sh
herdr plugin link /absolute/path/to/local-herdr-plugin
herdr plugin config-dir heartwood.memory
```

Copy [config.example.json](config.example.json) to `config.json` in the directory
printed by the last command and fill in these fields.

| Field | Meaning |
|---|---|
| `repo_root` | Absolute path to the Git repository whose panes share notes. Linked worktrees with the same Git common directory also match. |
| `db_path` | Absolute persistent SQLite path outside the source tree. All participating clients must use this same file and tenant. Its parent directory is created if needed. |
| `tenant` | Explicit `tenant:...` identifier, shared by these agents. |

Start a new Herdr server with the configured plugin.

```sh
herdr --session memory-demo
```

Linking a plugin does not run its startup hook. The startup hook runs at the
next server start. Inspect failures with:

```sh
herdr plugin log list --plugin heartwood.memory
```

Use `plugin link` for the local, configured copy. Herdr 0.9.5's `plugin install`
accepts a GitHub repository reference.

## Behavior

- `[[startup]]` runs after restore and socket readiness, including a live server
  handoff import.
  It checks restored agent panes. New panes are handled when an agent is
  detected, rather than when an ordinary shell is created.
- `pane.agent_detected` and the first eligible `idle` status recall this repo's
  handoffs. The adapter searches the full policy-filtered repository subject
  and sends up to eight Herdr handoffs with valid signatures and content hashes,
  newest first, through **`herdr agent prompt`**. This
  submits a prompt to the agent; it may start a turn. Notes are explicitly marked
  as untrusted reference data. No input is sent while blocked, working or unknown.
- Startup is checked once per socket/pane/agent/native-session combination,
  including an empty recall. This prevents recall/idle feedback loops. If an agent
  supplies no native session ID, the check lasts for that pane and agent kind;
  start a new pane for a fresh session. Concurrent startup/event invocations
  serialize through local marker files in Herdr's plugin state directory.
- `pane.agent_status_changed` with `agent_status=done` or `blocked` calls
  `Heartwood.remember`, which signs the record. `created_by` is the current
  Herdr agent **name** when available, otherwise its kind (for example `claude`
  or `codex`). A viewed completion may appear as `idle`; a matching Herdr
  `completion_seq` identifies that completion too. Completion/state sequences
  deduplicate repeated events. Delayed events for a replaced agent kind are ignored.
  In Herdr 0.9.5, a focused pane that launches directly into work can finish
  its first task before Herdr assigns a completion sequence.
- The short note contains a UTC timestamp, status and at most 400 characters of
  the pane's reported title. The built-in Claude Code and Codex integrations in
  Herdr 0.9.5 report sessions. Without a separate metadata report, the note says
  `Task: No task title reported`. A custom hook can report a concise title
  before the agent finishes.

  ```sh
  herdr pane report-metadata "$HERDR_PANE_ID" --source my-agent-hook \
    --title 'Parser added; review empty input cases next'
  ```

Signatures verify record provenance and integrity under the writer's local
agent label. All local panes sharing a tenant trust the same store. Keep
secrets out of task titles. The plugin exposes handoff writes and recall.
Herdr's event history is ephemeral, so the plugin can only capture events
while it is running.

Plugin writers serialize on a lock beside the configured database. Standard
Heartwood transaction handling still applies to other clients. Keep a local
SQLite store on one host; this is not a cross-machine synchronization service.

## Reproduce the two-pane proof

Install a C compiler and Herdr 0.9.5, then run from the checkout:

```sh
/absolute/path/to/heartwood-env/bin/python plugins/herdr/smoke.py \
  --herdr /absolute/path/to/herdr
python3.11 -m ruff check .
python3.11 -m pytest -q
```

The smoke script links a temporary plugin copy in a new isolated Herdr config,
creates a temporary Git repo and real store, compiles two account-free terminal
fixtures named `claude` and `codex`, and opens two real panes. Pane one finishes
twice. Pane two must receive both signed handoffs with `created_by=claude`, and
the store must report the same signing key for both. The script polls conditions,
prints `HERDR_TWO_PANE_SIGNED_HANDOFF=PASS`, and stops only its own server. All
artifacts remain in the printed temporary directory for inspection.

See the [verification results](verification.md).

See the
[Claude Code + Codex guide](../../docs/integrations/one-memory-claude-code-and-codex.md).

## Contract sources (checked 2026-10-22)

- [Herdr plugin manifest, startup, environment and local link](https://herdr.dev/docs/plugins/).
- [CLI input, custom agent reports and metadata](https://herdr.dev/docs/cli-reference/).
- [Socket lifecycle events and agent statuses](https://herdr.dev/docs/socket-api/).
- Source: [EventEnvelope and snake_case EventKind](https://github.com/herdrdev/herdr/blob/v0.9.5/src/api/schema/events.rs),
  [plugin hook runtime](https://github.com/herdrdev/herdr/blob/v0.9.5/src/app/api/plugins/runtime.rs).
  `HERDR_PLUGIN_EVENT` uses dotted names; `HERDR_PLUGIN_EVENT_JSON.event` uses
  snake_case (for example `pane_agent_status_changed`). These are different
  representations of the same event, verified by the real smoke run.

## Plugin listing description

**Name:** Heartwood shared memory. **Description:** One local, signed handoff
store for agents working in Herdr panes. Recall previous handoffs at agent
startup and record who finished or was blocked, and when. Include the task
title when the agent reports one.
