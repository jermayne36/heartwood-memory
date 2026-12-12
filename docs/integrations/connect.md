# Connect coding tools to one local memory

For tools on different machines, use [a remote gateway](team-gateway.md).

Install Heartwood in a persistent Python environment, export your existing
custody root (`HEARTWOOD_KEY_CUSTODY_ROOT_B64`), then preview and apply the
config changes for installed tools:

```sh
heartwood connect --db /absolute/path/to/shared.sqlite --tenant tenant:my-project --key-id local-root-v1
heartwood connect --db /absolute/path/to/shared.sqlite --tenant tenant:my-project --key-id local-root-v1 --write
```

A bare `--tenant my-project` is normalized to `tenant:my-project` before
planning, and the dry-run preview shows the final `HEARTWOOD_TENANT` value.
`--key-id` sets the non-secret custody key ID written to every config; if
omitted, `connect` reads `HEARTWOOD_KEY_CUSTODY_KEY_ID` from the current shell
and refuses to guess when neither is set. Key IDs reject `$`, `{`, and `}` so
variable-expansion placeholders cannot be placed in the non-secret key ID field.

Every generated local entry also sets two non-secret audit-anchor variables so
`recall` emits signed `heartwood.recall-receipt.v2` receipts after a standard
install instead of `receipt: null`:

- `HEARTWOOD_ANCHOR_PATH`: absolute path to the local anchor JSONL file. Pass
  `--anchors /absolute/path/to/audit-anchors.jsonl` (or set
  `HEARTWOOD_ANCHOR_PATH`) to choose a custom location; otherwise `connect`
  defaults to `audit-anchors.jsonl` beside `--db`.
- `HEARTWOOD_ANCHOR_ROOT_FINGERPRINT`: the `sha256:<64 hex>` fingerprint
  derived from the custody root, custody key ID, the store's `chain_id`, and
  the resolved anchor path. It is not secret, and it changes if any of those
  inputs change.

When `--anchor-root-fingerprint` is omitted, `connect` uses the same derivation
behind `heartwood anchor-fingerprint` with `HEARTWOOD_KEY_CUSTODY_ROOT_B64` in
memory. During a dry run on a brand-new database path, no file is created and
the preview notes that `--write` will initialize the store's `chain_id` and
compute the fingerprint; on an existing store, dry run reads `chain_id`
without writing to the database and previews the exact fingerprint. A dry run
against an existing store may leave empty SQLite side files (`-wal`/`-shm`);
they hold no data. To run `connect` in a shell that does not hold
`HEARTWOOD_KEY_CUSTODY_ROOT_B64`, compute the fingerprint first with
`heartwood anchor-fingerprint` and pass `--anchor-root-fingerprint`:

```sh
FINGERPRINT="$(heartwood anchor-fingerprint \
  --db /absolute/path/to/shared.sqlite \
  --anchors /absolute/path/to/audit-anchors.jsonl \
  --key-id local-root-v1 --raw)"

heartwood connect \
  --db /absolute/path/to/shared.sqlite \
  --anchors /absolute/path/to/audit-anchors.jsonl \
  --anchor-root-fingerprint "$FINGERPRINT" \
  --tenant tenant:my-project --key-id local-root-v1 --write
```

`--tools all` is the default. Select tools with comma-separated names, for
example `--tools claude-code,codex,gemini` (`vscode` is accepted as an alias
for `copilot`). Detection checks executables on `PATH` and standard
installation directories (a leftover `~/.cursor/mcp.json` alone does not count
as Cursor being installed). Missing tools are reported and skipped.
`--project /absolute/path/to/project` selects project configs where supported;
`copilot` and `hermes` use their user configs. Without `--project`, configs
apply across projects.

Every server opens the same absolute SQLite file, tenant, and custody key ID,
with its own `agent:<tool>` writer identity. Both `remember` and `recall`
return `created_by`. This is attribution among trusted local processes, not
authentication between people who share a custody root. Keep the store on one
host's local disk, outside Git.

## Credentials, receipts, and changes

Supply the **existing** `HEARTWOOD_KEY_CUSTODY_ROOT_B64` through your secret
manager when launching each tool. Connect never prints the custody root or any
derived signing private key and never writes the custody root to any config
file; when `--anchor-root-fingerprint` is passed explicitly, connect neither
reads `HEARTWOOD_KEY_CUSTODY_ROOT_B64` nor opens the store. Configs contain
only the tool's variable reference for the root; Codex lists
`HEARTWOOD_KEY_CUSTODY_ROOT_B64`, `HEARTWOOD_ANCHOR_PATH`, and
`HEARTWOOD_ANCHOR_ROOT_FINGERPRINT` in `env_vars` and sets the non-secret
`HEARTWOOD_KEY_CUSTODY_KEY_ID`, `HEARTWOOD_ANCHOR_PATH`, and
`HEARTWOOD_ANCHOR_ROOT_FINGERPRINT` values literally in
`[mcp_servers.heartwood.env]` so tools that filter their environment always
pass the same custody key ID and anchor pin. At startup (and before lazy
initialization or writes), the MCP server validates
`HEARTWOOD_KEY_CUSTODY_ROOT_B64` and checks active wrapped envelopes for its
tenant. It refuses to start—and writes nothing—when:

- `HEARTWOOD_KEY_CUSTODY_ROOT_B64` is missing or empty while
  `HEARTWOOD_KEY_CUSTODY_KEY_ID` is set, or when the store holds wrapped keys;
- `HEARTWOOD_KEY_CUSTODY_ROOT_B64` looks like an unexpanded `${...}` or
  `{env:...}` variable reference (start the tool from a new terminal after the
  variable is exported);
- `HEARTWOOD_KEY_CUSTODY_ROOT_B64` is not valid base64/base64url (including
  surrounding quotes or a trailing CR/LF/whitespace, which the error calls out
  without echoing the value) or decodes to fewer than 32 bytes;
- the store holds active wrapped envelopes under a different key ID, or the
  configured root cannot unwrap an existing active wrapped key (even when the
  key ID matches).

None of these errors echo the custody root value; see the [custody
guide](../security/key-custody.md).

### When recall receipts appear and how to verify

Signed `heartwood.recall-receipt.v2` receipts appear on every `recall` call
once the server has both durable signing custody
(`HEARTWOOD_KEY_CUSTODY_ROOT_B64` + `HEARTWOOD_KEY_CUSTODY_KEY_ID`) and an
audit anchor (`HEARTWOOD_ANCHOR_PATH` + `HEARTWOOD_ANCHOR_ROOT_FINGERPRINT`).
Without the anchor pair, recall still works on a raw or wrapped store, but
returns `receipt: null` with `receipt_unavailable_reason: "no_durable_signing_root"`.
If you move the store, move the anchor file, or change the custody root or key
ID, recompute the fingerprint with `heartwood anchor-fingerprint` and update
the configs.

After a tool runs `remember` or `recall`, verify the hash chain and signed
local anchor file:

```sh
heartwood verify-audit \
  --db /absolute/path/to/shared.sqlite \
  --anchors /absolute/path/to/audit-anchors.jsonl \
  --anchor-root-fingerprint "$(heartwood anchor-fingerprint \
    --db /absolute/path/to/shared.sqlite \
    --anchors /absolute/path/to/audit-anchors.jsonl \
    --key-id local-root-v1 --raw)"
```

A healthy store prints `"ok": true` and `"anchor_status": "healthy"` and exits
`0`. See [Recall and erasure receipts](../api/provable-recall-and-erasure.md)
for offline bundle and receipt verification.

Codex marks Heartwood `required`, so Codex does not start when the Heartwood
server cannot start; delete `required = true` from `[mcp_servers.heartwood]` to
make it optional. Writers expose only `recall`, `remember`, and `health`. No
delete/forget tool is enabled. Wrapped stores need the root for reading too.

The preview prints only the inserted or replaced lines (unified-diff style with
their line number and UTF-8 byte range). It omits adjacent settings, which may
contain secrets. A dry run against a new store creates no files. Against an
existing store, it may leave empty SQLite side files (`-wal`/`-shm`); they hold
no data.
`--write` saves a private, uniquely named backup before replacing each config.
A backup for a new file is empty. Repeating the command creates no extra backups
or changes. Restore an existing config by copying its reported backup over it;
for a newly created config, remove the new file to undo the installation.
With `--project`, configs and backups are written inside the project. The
config holds this machine's absolute Python and store paths, and a backup
holds the previous file's bytes. Keep both out of Git (for example, add
`*.heartwood-backup-*` to `.gitignore`) and delete backups after checking the
result. Written configs are owner-only (0600).

Unrelated settings and comments are preserved. A different existing `heartwood`
entry, invalid config, symlink, or unsupported format stops planning for the
whole selection without writes. Reconcile the reported config before retrying.
If a filesystem error interrupts writing, earlier files may already be updated;
rerun to inspect what remains. Restart tools after changing their configs and
approve their MCP server/tool prompts as appropriate.

## Config destinations and sources

Formats below follow the linked official docs. All currently listed formats
support environment references or named forwarding, so all permit writes.

| Tool | User config | With `--project` | Root reference | Official documentation |
| --- | --- | --- | --- | --- |
| Claude Code (`claude-code`) | `~/.claude.json` | `.mcp.json` | `${HEARTWOOD_KEY_CUSTODY_ROOT_B64}` | [MCP](https://code.claude.com/docs/en/mcp) |
| Codex (`codex`) | `~/.codex/config.toml` (`CODEX_HOME` respected) | `.codex/config.toml`, trusted projects | `env_vars` name | [MCP](https://developers.openai.com/codex/mcp/) |
| Cursor (`cursor`) | `~/.cursor/mcp.json` | `.cursor/mcp.json` | `${env:HEARTWOOD_KEY_CUSTODY_ROOT_B64}` | [MCP](https://cursor.com/docs/context/mcp) |
| Copilot CLI / VS Code Copilot harness (`copilot`, alias `vscode`) | `~/.copilot/mcp-config.json` (`COPILOT_HOME` respected) | same user config | `${HEARTWOOD_KEY_CUSTODY_ROOT_B64}` | [VS Code MCP configuration](https://code.visualstudio.com/docs/agents/reference/mcp-configuration), [Copilot CLI](https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/add-mcp-servers) |
| Gemini CLI (`gemini`) | `~/.gemini/settings.json` | `.gemini/settings.json` | `${HEARTWOOD_KEY_CUSTODY_ROOT_B64}` | [MCP](https://geminicli.com/docs/tools/mcp-server/), [locations](https://geminicli.com/docs/get-started/configuration/) |
| opencode (`opencode`) | `~/.config/opencode/opencode.json` (`XDG_CONFIG_HOME` respected) | `opencode.json` | `{env:HEARTWOOD_KEY_CUSTODY_ROOT_B64}` | [MCP](https://opencode.ai/docs/mcp-servers/), [locations](https://opencode.ai/docs/config/), [v1 schema](https://github.com/anomalyco/opencode/blob/v1.18.25/packages/web/src/content/docs/mcp-servers.mdx) |
| Hermes (`hermes`) | `~/.hermes/config.yaml` (`HERMES_HOME` respected) | same user config | `${HEARTWOOD_KEY_CUSTODY_ROOT_B64}` | [MCP reference](https://hermesagent.com/docs/reference/mcp-config-reference) |

opencode v1 and v2 use different containers (`mcp` and `mcp.servers`). Connect
checks the installed CLI version and selects its format. Existing `.jsonc`
files are supported; having both `.json` and `.jsonc` is reported as a conflict.
Hermes YAML edits require PyYAML in Heartwood's Python environment. Nonempty
flow-style YAML MCP mappings should be converted to block mappings first.

### VS Code and Copilot user configuration

Verified against [VS Code's MCP configuration reference](https://code.visualstudio.com/docs/agents/reference/mcp-configuration)
(page updated 2026-12-09, checked 2026-12-12): VS Code's native Copilot
harness reads `$COPILOT_HOME/mcp-config.json` (`~/.copilot/mcp-config.json`
when `COPILOT_HOME` is unset) directly as **Global > Copilot Global**, even
when Copilot CLI is not installed. The deprecated Local harness also discovers
`~/.copilot/mcp-config.json` by default (`chat.mcp.discovery.enabled`).

Connect names this target `copilot` (with `vscode` as an alias) and does
**not** write VS Code's editor-managed profile `mcp.json`
(`~/Library/Application Support/Code/User/mcp.json` on macOS,
`$XDG_CONFIG_HOME/Code/User/mcp.json` on Linux, `%APPDATA%\Code\User\mcp.json`
on Windows) or `.vscode/mcp.json`, because VS Code marks the Local harness
deprecated (removal planned for February 2027) and instructs new configurations
to use `~/.copilot/mcp-config.json` or workspace-root `.mcp.json`. Copilot's
own workspace file is the root `.mcp.json` that Claude Code also uses, so with
`--project`, `copilot` keeps its user config instead of colliding with Claude
Code's entry or writing `.vscode/mcp.json`. Validate the selected destination
in your installed VS Code version; a written config alone does not prove a
successful Copilot tool call, and organization policies may restrict MCP.

For a two-writer exercise, see [Claude Code and Codex sharing one
memory](one-memory-claude-code-and-codex.md). Several processes may keep one
SQLite store open; the test suite checks simultaneous writes to the same subject
with both identities and checks that every write survives.
