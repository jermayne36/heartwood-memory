# Connect coding tools to one local memory

For tools on different machines, use [a remote gateway](team-gateway.md).

Install Heartwood in a persistent Python environment, then preview the config
changes for installed tools:

```sh
heartwood connect --db /absolute/path/to/shared.sqlite --tenant my-project
heartwood connect --db /absolute/path/to/shared.sqlite --tenant my-project --write
```

`--tools all` is the default. Select tools with, for example,
`--tools claude-code,codex,gemini`, or `--tool agy` for Antigravity alone.
Detection checks executables on `PATH` and
standard installation directories. Missing tools are reported and skipped.
`--project /absolute/path/to/project` selects project configs where supported;
Hermes uses its user config. Without `--project`, configs apply across projects.

Every server opens the same absolute SQLite file and tenant, with its own
`agent:<tool>` writer identity. Recall returns `created_by`. This is attribution
among trusted local processes, not authentication between people who share a
custody root. Keep the store on one host's local disk, outside Git.

## Credentials and changes

Supply the **existing** `HEARTWOOD_KEY_CUSTODY_ROOT_B64` through your secret
manager when launching each tool. Connect never opens the store or reads the
root. Configs contain only the tool's variable reference; Codex uses `env_vars`
to forward the named variable. Codex marks Heartwood `required`, so Codex
does not start when the Heartwood server cannot start; delete
`required = true` from `[mcp_servers.heartwood]` to make it optional. Writers expose only `recall`, `remember`, and
`health`. No delete/forget tool is enabled. Wrapped stores need the root for
reading too. For a store with a custom custody key ID, supply that same ID in
the server's launch environment; see the [custody guide](../security/key-custody.md).

The preview is an exact UTF-8 byte edit: replace the half-open byte range with
the JSON-escaped `+` string (`-` is the removed string). It omits adjacent
settings, which may contain secrets. No file is created during a dry run.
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
| Claude Code | `~/.claude.json` | `.mcp.json` | `${HEARTWOOD_KEY_CUSTODY_ROOT_B64}` | [MCP](https://code.claude.com/docs/en/mcp) |
| Codex | `~/.codex/config.toml` (`CODEX_HOME` respected) | `.codex/config.toml`, trusted projects | `env_vars` name | [MCP](https://developers.openai.com/codex/mcp/) |
| Cursor | `~/.cursor/mcp.json` | `.cursor/mcp.json` | `${env:HEARTWOOD_KEY_CUSTODY_ROOT_B64}` | [MCP](https://cursor.com/docs/context/mcp) |
| VS Code/Copilot | `~/.copilot/mcp-config.json` (`COPILOT_HOME` respected) | `.vscode/mcp.json` (editor compatibility format) | `${HEARTWOOD_KEY_CUSTODY_ROOT_B64}`; project uses `${env:HEARTWOOD_KEY_CUSTODY_ROOT_B64}` | [Configuration reference](https://code.visualstudio.com/docs/agents/reference/mcp-configuration) |
| Gemini CLI | `~/.gemini/settings.json` | `.gemini/settings.json` | `${HEARTWOOD_KEY_CUSTODY_ROOT_B64}` | [MCP](https://geminicli.com/docs/tools/mcp-server/), [locations](https://geminicli.com/docs/get-started/configuration/) |
| Antigravity (`agy`) | `~/.gemini/config/mcp_config.json` | `.agents/mcp_config.json` | `${HEARTWOOD_KEY_CUSTODY_ROOT_B64}` | [MCP](https://antigravity.google/docs/mcp/) |
| opencode | `~/.config/opencode/opencode.json` (`XDG_CONFIG_HOME` respected) | `opencode.json` | `{env:HEARTWOOD_KEY_CUSTODY_ROOT_B64}` | [MCP](https://opencode.ai/docs/mcp-servers/), [locations](https://opencode.ai/docs/config/), [v1 schema](https://github.com/anomalyco/opencode/blob/v1.18.25/packages/web/src/content/docs/mcp-servers.mdx) |
| Hermes | `~/.hermes/config.yaml` (`HERMES_HOME` respected) | same user config | `${HEARTWOOD_KEY_CUSTODY_ROOT_B64}` | [MCP reference](https://hermesagent.com/docs/reference/mcp-config-reference) |

opencode v1 and v2 use different containers (`mcp` and `mcp.servers`). Connect
checks the installed CLI version and selects its format. Existing `.jsonc`
files are supported; having both `.json` and `.jsonc` is reported as a conflict.
Hermes YAML edits require PyYAML in Heartwood's Python environment. Nonempty
flow-style YAML MCP mappings should be converted to block mappings first.

VS Code's current Copilot user format differs from the editor compatibility
format used for project settings. Validate the selected destination in your
installed VS Code version; a written config alone does not prove a successful
Copilot tool call. Organization policies may restrict MCP. VS Code deprecates
`.vscode/mcp.json` (Local harness, removal planned for February 2027).
Copilot's own workspace file is the root `.mcp.json` that Claude Code also
uses, so connect does not add a second Heartwood entry there.

For a two-writer exercise, see [Claude Code and Codex sharing one
memory](one-memory-claude-code-and-codex.md). Several processes may keep one
SQLite store open; the test suite checks simultaneous writes to the same subject
with both identities and checks that every write survives.
