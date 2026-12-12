# Connect tools on different machines

Use a gateway when people or tools on different machines need the same memory.
For tools on one machine, a [shared local file](connect.md) is enough.
Ask your administrator for the gateway's MCP URL and one token per person and
tool. For available service options, see the [plans page](https://heartwoodmemory.com/pricing).

Preview the user configuration changes, then apply them:

```sh
heartwood connect --remote https://memory.example.com/mcp
heartwood connect --remote https://memory.example.com/mcp --tools claude-code,codex,cursor,copilot --write
heartwood connect --remote https://memory.example.com/mcp --check
```

Launch each tool with its token supplied through a secret manager in the named
environment variable. Never paste a token into a command argument or config
file. Connect writes only references and never reads these variables' values.

| Tool | User configuration | Token variable | Reference in configuration |
| --- | --- | --- | --- |
| Claude Code | `~/.claude.json` | `HEARTWOOD_TOKEN_CLAUDE_CODE` | `${HEARTWOOD_TOKEN_CLAUDE_CODE}` in the Authorization header |
| Codex | `~/.codex/config.toml` | `HEARTWOOD_TOKEN_CODEX` | `bearer_token_env_var = "HEARTWOOD_TOKEN_CODEX"` |
| Cursor / legacy `cursor-agent` | `~/.cursor/mcp.json` | `HEARTWOOD_TOKEN_CURSOR` | `${env:HEARTWOOD_TOKEN_CURSOR}` in the Authorization header |
| Copilot CLI / VS Code Copilot runtime | `~/.copilot/mcp-config.json` | `HEARTWOOD_TOKEN_COPILOT` | `${HEARTWOOD_TOKEN_COPILOT}` in the Authorization header |
| Gemini CLI | `~/.gemini/settings.json` | `HEARTWOOD_TOKEN_GEMINI` | `${HEARTWOOD_TOKEN_GEMINI}` in the Authorization header |
| opencode | `~/.config/opencode/opencode.json` | `HEARTWOOD_TOKEN_OPENCODE` | `{env:HEARTWOOD_TOKEN_OPENCODE}` in the Authorization header |
| Hermes | `~/.hermes/config.yaml` | `HEARTWOOD_TOKEN_HERMES` | `${HEARTWOOD_TOKEN_HERMES}` in the Authorization header |

`CODEX_HOME` and `COPILOT_HOME` override their respective default directories.
`--tools vscode` is an alias for `copilot`: these use the same native Copilot
runtime configuration, so selecting both writes one entry. The deprecated
editor-managed `.vscode/mcp.json` format is not written. Missing installations
are skipped. As in local mode, opencode v1 and v2 use their respective containers;
`XDG_CONFIG_HOME` and `HERMES_HOME` override the default locations. Hermes config
editing requires PyYAML in Heartwood's Python environment. Antigravity (`agy`)
is currently local-only and skipped in `--remote` mode until remote header
variable expansion is verified.

Remote mode uses user config only; `--db`, `--project`, and `--tenant` cannot be
combined with it. It sets no database path, tenant, principal, or custody variable:
identity comes from the token. A recalled note's `created_by` names the tool and
person the writer's token was issued to. Keep each token assigned to its intended
tool; reusing another tool's token reuses that identity. An administrator can
revoke a lost token independently of others.

The gateway holds the signing key, so client machines do not need the custody
root. Whoever operates the gateway is trusted with that key and can sign as its
seats. This is gateway attribution, rather than end-to-end signatures from each
machine.

URLs must use HTTPS, except HTTP on a literal loopback address or `localhost`.
URLs containing usernames, passwords, query strings, fragments, or variable
templates such as `${NAME}` are refused.
Preview, backup, conflict handling, and repeat runs work as described in
[connect](connect.md#credentials-receipts-and-changes). An existing, different
`heartwood` entry is preserved; reconcile it manually before retrying.

## Verify in the coding tool

`--check` reports `set` or `not set` using environment names only, and shows the
config location and whether the expected entry is present. Empty variables count
as set. It makes no network request and does not test authentication or reachability.
It exits 1 if an expected entry is missing, conflicting, or invalid. An unset
variable is reported without changing the exit status.
After supplying the variable and restarting the tool, inspect the tool list:

- Claude Code: open `/mcp`, select `heartwood`, and inspect its tools.
- Codex: open `/mcp` in the terminal UI; `codex mcp list` lists configured servers.
- Legacy Cursor CLI: run `cursor-agent mcp list-tools heartwood`. In the editor,
  inspect the server under MCP settings. Current documentation calls the product
  Grok Build; verify which binary and config your installed version reads.
- Copilot CLI: use `/mcp get heartwood` for its tools, or `/mcp list` for status.
  In VS Code, use the Copilot session's MCP server actions to inspect the server.
- Gemini CLI: open `/mcp` to inspect connected tools.
- opencode: use `opencode mcp list` for connection status, then inspect the tools
  in a session.
- Hermes: run `/reload mcp` after changing config, then inspect the registered
  `mcp__heartwood__*` tools in the session.

Then ask one tool to remember a harmless note and another to recall it, including
the returned `created_by`. A written config alone does not verify a round trip.
Project or managed definitions can override user entries; inspect the active
server in each tool if the expected identity is missing.

## Troubleshooting

For `401`, check that the tool was launched with the matching variable and that
the administrator issued that token for this gateway. Ask the administrator
whether it expired or was revoked. Do not print the token while diagnosing it.

If a reference expands to empty, confirm it is supplied to the tool process,
not only another shell. Claude Code deliberately empties certain built-in
credential names in remote URLs and headers, including `ANTHROPIC_API_KEY`,
`ANTHROPIC_AUTH_TOKEN`, and `NPM_TOKEN`. Use the dedicated Heartwood names above;
`HEARTWOOD_TOKEN_CLAUDE_CODE` expanded in the Claude Code 2.1.339 round-trip test. If a later version
empties one, choose another custom name and update its reference. `--check` cannot distinguish an
empty value from a nonempty one. For Cursor, use `${env:NAME}`; for Claude Code
and Copilot, use `${NAME}`. GUI tools may need a restart or a secret-manager launch
integration to inherit the variable.

Formats verified against the official documentation on 2026-12-08:
[Claude Code](https://code.claude.com/docs/en/mcp),
[Codex](https://developers.openai.com/codex/mcp),
[Cursor](https://cursor.com/docs/context/mcp),
[Cursor CLI](https://cursor.com/docs/cli/mcp),
[VS Code Copilot](https://code.visualstudio.com/docs/copilot/reference/mcp-configuration),
[Copilot CLI](https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/add-mcp-servers),
[Gemini MCP](https://geminicli.com/docs/tools/mcp-server/) and
[settings expansion](https://geminicli.com/docs/get-started/configuration/),
[opencode](https://opencode.ai/docs/mcp-servers/) and its
[v1 schema](https://github.com/anomalyco/opencode/blob/v1.18.25/packages/web/src/content/docs/mcp-servers.mdx),
and [Hermes](https://hermesagent.com/docs/reference/mcp-config-reference).
