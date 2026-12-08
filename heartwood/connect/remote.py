"""Remote config templates contain variable names only, never their values."""
from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

from .formats import ConfigError

VARIABLES = {
    'claude-code': 'HEARTWOOD_TOKEN_CLAUDE_CODE',
    'codex': 'HEARTWOOD_TOKEN_CODEX',
    'cursor': 'HEARTWOOD_TOKEN_CURSOR',
    'copilot': 'HEARTWOOD_TOKEN_COPILOT',
    'gemini': 'HEARTWOOD_TOKEN_GEMINI',
    'opencode': 'HEARTWOOD_TOKEN_OPENCODE',
    'hermes': 'HEARTWOOD_TOKEN_HERMES',
}
COPILOT_DOCS = 'https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/add-mcp-servers'


def validate_url(url: str) -> str:
    """Validate without resolving hosts, contacting servers, or echoing input."""
    try:
        if any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in url):
            raise ValueError
        parsed = urlsplit(url)
        host = parsed.hostname
        if (not host or parsed.username is not None or parsed.password is not None
                or any(char in url for char in '?#\\${}') or parsed.port == 0):
            raise ValueError
        loopback = host.lower() == 'localhost'
        if not loopback:
            try:
                loopback = ipaddress.ip_address(host).is_loopback
            except ValueError:
                pass
        if parsed.scheme != 'https' and not (parsed.scheme == 'http' and loopback):
            raise ValueError
    except ValueError as exc:
        raise ConfigError('remote URL must use HTTPS (HTTP only on loopback), with no credentials, query, fragment, or variable template') from exc
    return url


def entry(tool: str, url: str) -> dict:
    variable = VARIABLES[tool]
    if tool == 'codex':
        return {'url': url, 'bearer_token_env_var': variable}
    reference = '${env:' + variable + '}' if tool == 'cursor' else '${' + variable + '}'
    if tool == 'opencode':
        reference = '{env:' + variable + '}'
    result = {'url': url, 'headers': {'Authorization': 'Bearer ' + reference}}
    if tool == 'gemini':
        result['httpUrl'] = result.pop('url')
    elif tool == 'opencode':
        result.update(type='remote', oauth=False)
    elif tool not in ('cursor', 'hermes'):
        result['type'] = 'http'
    if tool == 'copilot':
        result['tools'] = ['*']
    return result
