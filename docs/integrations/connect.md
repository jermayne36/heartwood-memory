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
example `--tools claude-code,codex,antigravity,gemini` (`vscode` is accepted as
an alias for `copilot`, and `agy` as an alias for `antigravity`). Detection
checks executables on `PATH` and standard installation directories (a leftover
`~/.cursor/mcp.json` alone does not count as Cursor being installed; Antigravity
is detected by the `agy` binary on `PATH`, separate from Gemini CLI). Missing
tools are reported and skipped. `--project /absolute/path/to/project` selects
project configs where supported; `copilot`, `antigravity`, and `hermes` use
their user configs. Without `--project`, configs apply across projects.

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
pass the same custody key ID and anchor pin, while Antigravity (`agy`) passes
the launching shell environment through so the custody root is omitted from
`~/.gemini/config/mcp_config.json` entirely. At startup (and before lazy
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

### Storing the custody root in macOS Keychain (without argv)

Never pass the custody root in process arguments (for example, **never** run
`security add-generic-password -w "$(...)"`): command-line arguments are
briefly visible to other local processes via `ps` and can land in shell
history. Instead, feed `security -i` over stdin or use a small Python `keyring`
helper (omit `-U` or check existence first so an existing custody root is never
overwritten by accident):

```sh
# Option 1: generate a 32-byte base64url root and store via security -i stdin (no extra packages)
python3 - <<'PY'
import base64, secrets, subprocess
root = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii").rstrip("=")
subprocess.run(
    ["security", "-i"],
    input=f'add-generic-password -a local-root-v1 -s heartwood-custody-root -w "{root}"\n',
    text=True,
    check=True,
)
PY
```

To store an **existing** custody root without putting it in `argv`, pass `-w` as
the final flag so `security` prompts interactively on the TTY:

```sh
security add-generic-password -a local-root-v1 -s heartwood-custody-root -w
```

Or use Python's `keyring` package (`pip install keyring`), reading from memory
or stdin (`getpass.getpass()` / `sys.stdin.read().strip()`) so the secret never
enters `argv`:

```sh
# Option 2: store via Python keyring helper (never puts the secret in argv)
python3 - <<'PY'
import base64, secrets, keyring
if keyring.get_password("heartwood-custody-root", "local-root-v1") is not None:
    raise SystemExit("Refusing to overwrite existing Keychain entry")
root = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii").rstrip("=")
keyring.set_password("heartwood-custody-root", "local-root-v1", root)
PY
```

Load the stored root into your shell before launching tools or running
`heartwood connect` (only the service and account names appear in `argv`, and
`export` is a shell builtin):

```sh
export HEARTWOOD_KEY_CUSTODY_ROOT_B64="$(security find-generic-password -a local-root-v1 -s heartwood-custody-root -w)"
export HEARTWOOD_KEY_CUSTODY_KEY_ID="local-root-v1"
```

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
`--write` saves a private, uniquely named backup before replacing an existing
config. When the target config file does not exist yet, `--write` creates it
directly without writing or reporting a backup. Repeating the command creates
no extra backups or changes. Restore an existing config by copying its reported
backup over it; for a newly created config, remove the new file to undo the
installation.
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

Formats below follow the linked official docs. Every listed target keeps the
custody root out of the config file (via environment references, named
forwarding, or parent-shell inheritance), so all permit writes.

| Tool | User config | With `--project` | Root reference | Official documentation |
| --- | --- | --- | --- | --- |
| Claude Code (`claude-code`) | `~/.claude.json` | `.mcp.json` | `${HEARTWOOD_KEY_CUSTODY_ROOT_B64}` | [MCP](https://code.claude.com/docs/en/mcp) |
| Codex (`codex`) | `~/.codex/config.toml` (`CODEX_HOME` respected) | `.codex/config.toml`, trusted projects | `env_vars` name | [MCP](https://developers.openai.com/codex/mcp/) |
| Cursor (`cursor`) | `~/.cursor/mcp.json` | `.cursor/mcp.json` | `${env:HEARTWOOD_KEY_CUSTODY_ROOT_B64}` | [MCP](https://cursor.com/docs/context/mcp) |
| Copilot CLI / VS Code Copilot harness (`copilot`, alias `vscode`) | `~/.copilot/mcp-config.json` (`COPILOT_HOME` respected) | same user config | `${HEARTWOOD_KEY_CUSTODY_ROOT_B64}` | [VS Code MCP configuration](https://code.visualstudio.com/docs/agents/reference/mcp-configuration), [Copilot CLI](https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/add-mcp-servers) |
| Gemini CLI (`gemini`) | `~/.gemini/settings.json` | `.gemini/settings.json` | `${HEARTWOOD_KEY_CUSTODY_ROOT_B64}` | [MCP](https://geminicli.com/docs/tools/mcp-server/), [locations](https://geminicli.com/docs/get-started/configuration/) |
| Antigravity (`antigravity`, alias `agy`) | `~/.gemini/config/mcp_config.json` (symlinked from `~/.gemini/antigravity/mcp_config.json`) | same user config | Inherited from launching shell (omitted from config) | [MCP](https://antigravity.google/docs/mcp) |
| opencode (`opencode`) | `~/.config/opencode/opencode.json` (`XDG_CONFIG_HOME` respected) | `opencode.json` | `{env:HEARTWOOD_KEY_CUSTODY_ROOT_B64}` | [MCP](https://opencode.ai/docs/mcp-servers/), [locations](https://opencode.ai/docs/config/), [v1 schema](https://github.com/anomalyco/opencode/blob/v1.18.25/packages/web/src/content/docs/mcp-servers.mdx) |
| Hermes (`hermes`) | `~/.hermes/config.yaml` (`HERMES_HOME` respected) | same user config | `${HEARTWOOD_KEY_CUSTODY_ROOT_B64}` | [MCP reference](https://hermesagent.com/docs/reference/mcp-config-reference) |

opencode v1 and v2 use different containers (`mcp` and `mcp.servers`). Connect
checks the installed CLI version and selects its format. Existing `.jsonc`
files are supported; having both `.json` and `.jsonc` is reported as a conflict.
Hermes YAML edits require PyYAML in Heartwood's Python environment. Nonempty
flow-style YAML MCP mappings should be converted to block mappings first.

### Tool versions and install notes

- **Codex CLI**: use version **0.177 or later** so `env_vars` forwarding and
  literal `[mcp_servers.heartwood.env]` entries work together for shared wrapped
  stores.
- **Hermes**: install Hermes via its official `install.sh` installer—a plain
  `pip install` fails because Hermes requires Python 3.14. Keep Heartwood in
  its own Python 3.11+ virtual environment; `heartwood connect` writes
  Heartwood's interpreter path into `~/.hermes/config.yaml`.
- **Antigravity (`agy`)**: configure with `heartwood connect --tools antigravity`
  (or `--tools agy`, or `--tools all` when `agy` is on `PATH`). Connect writes
  `~/.gemini/config/mcp_config.json` with `disabled: false`,
  `HEARTWOOD_MCP_PRINCIPAL_ID=agent:antigravity`, and no custody root entry so
  `agy` passes `HEARTWOOD_KEY_CUSTODY_ROOT_B64` through from your launching
  shell. The `gemini` target (`~/.gemini/settings.json`) remains separate for
  Gemini CLI. For non-interactive single-prompt checks, use `agy`'s print mode:
  `agy --dangerously-skip-permissions -p "…"` (ensure
  `HEARTWOOD_KEY_CUSTODY_ROOT_B64` is exported in the launching shell).
  That flag lets `agy` run tools without asking, and the custody root is in
  that shell's environment, so use it only in a sandboxed or throwaway session.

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
