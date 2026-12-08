"""Small, conservative config insertions; existing server definitions are never replaced."""
from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass, field


class ConfigError(ValueError):
    pass


@dataclass
class _Node:
    start: int
    end: int
    value: object
    children: dict[str, _Node] = field(default_factory=dict)
    trailing_comma: bool = False


def _json_tree(text: str) -> _Node:
    """Parse JSON/JSONC while retaining insertion offsets and rejecting duplicate keys."""
    tokens = list(re.finditer(
        r'\s+|//[^\n]*|/\*[\s\S]*?\*/|"(?:[^"\\]|\\.)*"|[{}\[\],:]|[^\s{}\[\],:]+', text,
    ))
    tokens = [t for t in tokens if not t.group().isspace() and not t.group().startswith(('//', '/*'))]
    pos = 0

    def parse() -> _Node:
        nonlocal pos
        token = tokens[pos]
        pos += 1
        if token.group() not in ('{', '['):
            return _Node(token.start(), token.end(), json.loads(token.group()))
        mapping = token.group() == '{'
        closing = '}' if mapping else ']'
        value = {} if mapping else []
        children = {}
        trailing = False
        while tokens[pos].group() != closing:
            if mapping:
                key = json.loads(tokens[pos].group())
                if not isinstance(key, str) or key in children:
                    raise ConfigError('duplicate or invalid JSON key')
                pos += 1
                if tokens[pos].group() != ':':
                    raise ConfigError('expected JSON colon')
                pos += 1
                child = parse()
                children[key] = child
                value[key] = child.value
            else:
                value.append(parse().value)
            if tokens[pos].group() == closing:
                break
            if tokens[pos].group() != ',':
                raise ConfigError('expected JSON comma')
            pos += 1
            trailing = tokens[pos].group() == closing
        end = tokens[pos].end()
        pos += 1
        return _Node(token.start(), end, value, children, trailing)

    try:
        root = parse()
        if pos != len(tokens) or not isinstance(root.value, dict):
            raise ConfigError('config must contain one object')
        return root
    except (IndexError, json.JSONDecodeError, TypeError) as exc:
        raise ConfigError('invalid JSON/JSONC config') from exc


def merge_json(text: str, keys: tuple[str, ...], entry: dict) -> str:
    if not text.strip():
        text = '{}\n'
    root = _json_tree(text)
    node = root
    for index, key in enumerate(keys):
        if not isinstance(node.value, dict):
            raise ConfigError('server container must be an object')
        if key not in node.children:
            value = entry
            for parent in reversed(keys[index + 1:]):
                value = {parent: value}
            # Insert before the closing brace. Original bytes (including comments)
            # are retained; no existing values enter the diff.
            indent = ' ' * (2 * (index + 1))
            encoded = json.dumps({key: value}, indent=2, ensure_ascii=True)[2:-2]
            encoded = '\n'.join(indent + line for line in encoded.splitlines())
            comma = ',' if node.value and not node.trailing_comma else ''
            at = node.end - 1
            result = text[:at] + comma + '\n' + encoded + '\n' + ' ' * (2 * index) + text[at:]
            _json_tree(result)
            return result
        node = node.children[key]
    if node.value != entry:
        raise ConfigError('heartwood entry already exists with different settings; reconcile it manually')
    return text


def merge_toml(text: str, entry: dict) -> str:
    try:
        parsed = tomllib.loads(text)
        servers = parsed.get('mcp_servers', {})
        if not isinstance(servers, dict):
            raise ConfigError('mcp_servers must be a table')
        if 'heartwood' in servers:
            if servers['heartwood'] != entry:
                raise ConfigError('heartwood entry already exists with different settings; reconcile it manually')
            return text
        lines = ['[mcp_servers.heartwood]']
        for key, value in entry.items():
            if key != 'env':
                lines.append(f'{key} = {json.dumps(value)}')
        if 'env' in entry:
            lines.append('\n[mcp_servers.heartwood.env]')
            lines.extend(f'{key} = {json.dumps(value)}' for key, value in entry['env'].items())
        result = text + ('\n' if text else '') + '\n'.join(lines) + '\n'
        tomllib.loads(result)
        return result
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError('invalid or unsupported TOML config') from exc


def merge_yaml(text: str, entry: dict) -> str:
    try:
        import yaml
    except ImportError as exc:
        raise ConfigError('Hermes YAML editing requires PyYAML in this Python environment') from exc
    try:
        root = yaml.compose(text)
        parsed = yaml.safe_load(text) or {}
        if not isinstance(parsed, dict) or (root and not isinstance(root, yaml.MappingNode)):
            raise ConfigError('Hermes config must be a mapping')
        # Duplicate YAML keys are ambiguous even though safe_load accepts them.
        def check(node):
            if isinstance(node, yaml.MappingNode):
                seen = set()
                for key, value in node.value:
                    if key.tag != 'tag:yaml.org,2002:str' or key.value in seen:
                        raise ConfigError('duplicate or non-string YAML key')
                    seen.add(key.value)
                    check(value)
            elif isinstance(node, yaml.SequenceNode):
                for child in node.value:
                    check(child)
        if root:
            check(root)
        servers = parsed.get('mcp_servers', {})
        if not isinstance(servers, dict):
            raise ConfigError('mcp_servers must be a mapping')
        if 'heartwood' in servers:
            if servers['heartwood'] != entry:
                raise ConfigError('heartwood entry already exists with different settings; reconcile it manually')
            return text
        fragment = yaml.safe_dump({'heartwood': entry}, sort_keys=False)
        server_node = next((v for k, v in root.value if k.value == 'mcp_servers'), None) if root else None
        if server_node is None:
            result = text + ('\n' if text else '') + 'mcp_servers:\n' + ''.join('  ' + s for s in fragment.splitlines(True))
        elif server_node.flow_style:
            if servers:
                raise ConfigError('use a block mapping for existing Hermes MCP servers')
            # Replace only this container, preserving all other top-level bytes.
            replacement = '\n' + ''.join('  ' + s for s in yaml.safe_dump({**servers, 'heartwood': entry}, sort_keys=False).splitlines(True))
            result = text[:server_node.start_mark.index] + replacement + text[server_node.end_mark.index:]
        else:
            at = server_node.end_mark.index
            indent = ' ' * server_node.start_mark.column
            result = text[:at] + ''.join(indent + s for s in fragment.splitlines(True)) + text[at:]
        expected = {**parsed, 'mcp_servers': {**servers, 'heartwood': entry}}
        if yaml.safe_load(result) != expected:
            raise ConfigError('unsupported YAML layout; config was not changed')
        return result
    except yaml.YAMLError as exc:
        raise ConfigError('invalid YAML config') from exc
