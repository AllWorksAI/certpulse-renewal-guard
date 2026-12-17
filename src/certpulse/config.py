"""Config loading: JSON, or a small YAML subset (stdlib only; uses PyYAML if installed).

Supported YAML subset:

    critical_days: 7
    endpoints:
      - example.com
      - host: api.example.com
        port: 8443
        expected_min_issued_after: 2026-11-01

or a flow list, ``endpoints: [example.com, "api.example.com:8443"]``. Anything else (anchors,
flow mappings, block scalars, deeper nesting...) raises ConfigError instead of being guessed at.
"""
from __future__ import annotations

import json
import math
import re
from typing import Any

from .core import ConfigError, Policy, _parse_iso, parse_endpoint, parse_port

_KEY = re.compile(r"([A-Za-z_][\w-]*):(?:\s+(.*))?$")
_QUOTED = r"""\"[^\"\\]*\"|'(?:[^']|'')*'"""  # no backslash escapes
_FLOW_ITEM = re.compile(rf"\s*({_QUOTED}|[^\s,\[\]{{}}'\"][^,\[\]{{}}]*?)\s*(,|$)")


def _scalar(v: str) -> Any:
    v = v.strip()
    if not v or v in ("~", "null"):
        return None
    if v[0] in "'\"":
        if not re.fullmatch(_QUOTED, v):
            raise ConfigError("unsupported quoting (no backslash escapes or text after the closing quote)")
        return v[1:-1].replace("''", "'") if v[0] == "'" else v[1:-1]
    if v[0] in "[]{}&*!|>%@`,?" or v.startswith("- ") or v == "-" or re.search(r":(\s|$)", v):
        raise ConfigError("unsupported YAML value (put quotes around it if it is plain text)")
    if v.lower() in ("true", "yes", "on", "false", "no", "off"):
        return v.lower() in ("true", "yes", "on")
    if re.fullmatch(r"[-+]?[0-9]+", v):
        return int(v)
    if re.fullmatch(r"[-+]?([0-9]+\.[0-9]*|\.[0-9]+)([eE][-+][0-9]+)?", v):
        return float(v)
    return v


def _flow_list(v: str) -> list:
    body, items, pos = v[1:-1].strip(), [], 0
    while pos < len(body):
        m = _FLOW_ITEM.match(body, pos)
        if not m:
            raise ConfigError("unsupported flow list (only plain or quoted values, separated by commas)")
        items.append(_scalar(m.group(1)))
        pos = m.end()
    return items


def _strip_comment(line: str) -> str:
    quote = None
    for i, ch in enumerate(line):
        start = i == 0 or line[i - 1].isspace()
        if quote:
            quote = None if ch == quote else quote
        elif ch in "'\"" and (start or line[i - 1] in "[,"):
            quote = ch
        elif ch == "#" and start:
            return line[:i].rstrip()
    return line.rstrip()


def parse_mini_yaml(text: str) -> dict:
    lines = [(n, _strip_comment(raw)) for n, raw in enumerate(text.splitlines(), start=1)]
    lines = [(n, line) for n, line in lines if line.strip()]
    if lines and lines[0][1] == "---":
        del lines[0]
    data: dict = {}
    open_key = None  # top-level key without a value: a block list may follow
    dash_indent = item_indent = None
    item = None  # mapping the next indented "key: value" belongs to
    pos = 0

    def put(target: dict, m: re.Match, value: Any) -> None:
        if m.group(1) in target:
            raise ConfigError(f"duplicate key {m.group(1)!r}")
        target[m.group(1)] = value

    while pos < len(lines):
        number, line = lines[pos]
        pos += 1
        try:
            s = line.strip()
            if not line[:len(line) - len(s)].strip(" ") == "":
                raise ConfigError("tabs can not be used for indentation")
            indent = len(line) - len(s)
            if s.startswith("- "):
                if open_key is None or (dash_indent is not None and indent != dash_indent):
                    raise ConfigError("list item in an unexpected place")
                dash_indent = indent
                if data[open_key] is None:
                    data[open_key] = []
                body = s[2:].strip()
                m = _KEY.match(body)
                item, item_indent = ({}, indent + len(s) - len(body)) if m else (None, None)
                if m:
                    put(item, m, _scalar(m.group(2) or ""))
                data[open_key].append(item if m else _scalar(body))
                continue
            m = _KEY.match(s)
            if not m:
                raise ConfigError("expected 'key: value' or '- item'")
            value = m.group(2) or ""
            if indent:
                if item is None or indent != item_indent:
                    raise ConfigError("unexpected indentation or nesting")
                put(item, m, _scalar(value))
                continue
            if value.startswith("["):
                while not value.endswith("]") and pos < len(lines) and lines[pos][1].startswith((" ", "]")):
                    value += " " + lines[pos][1].strip()
                    pos += 1
                if not value.endswith("]"):
                    raise ConfigError("flow list is not closed with ']'")
                put(data, m, _flow_list(value))
            else:
                put(data, m, _scalar(value))
            open_key = None if value else m.group(1)
            item = dash_indent = item_indent = None
        except ConfigError as e:
            raise ConfigError(f"line {number}: {e}: {line.strip()!r}") from None
    return data


def _unique_pairs(pairs: list) -> dict:
    """json object_pairs_hook: a repeated key would silently replace the first one."""
    data: dict = {}
    for key, value in pairs:
        if key in data:
            raise ConfigError(f"duplicate key {key!r}")
        data[key] = value
    return data


def _pyyaml_load(yaml: Any, text: str) -> Any:
    """safe_load that refuses duplicate keys, which PyYAML resolves by dropping all but the last."""
    todo, seen = [yaml.compose(text, Loader=yaml.SafeLoader)], set()
    while todo:
        node = todo.pop()
        if id(node) in seen:  # aliases may repeat a node
            continue
        seen.add(id(node))
        if isinstance(node, yaml.MappingNode):
            keys = set()
            for key, value in node.value:
                if isinstance(key, yaml.ScalarNode) and key.value in keys:
                    raise ConfigError(f"line {key.start_mark.line + 1}: duplicate key {key.value!r}")
                keys.add(key.value if isinstance(key, yaml.ScalarNode) else None)
                todo.append(value)
        elif isinstance(node, yaml.SequenceNode):
            todo.extend(node.value)
    return yaml.safe_load(text)


def load_config(path: str) -> dict:
    try:
        with open(path, encoding="utf-8-sig") as f:
            text = f.read()
    except (OSError, ValueError) as e:
        raise ConfigError(f"can not read config {path!r}: {getattr(e, 'strerror', None) or e}") from None
    try:
        if path.endswith(".json") or text.lstrip().startswith("{"):
            cfg = json.loads(text, object_pairs_hook=_unique_pairs)
        else:
            try:
                import yaml  # type: ignore
            except ImportError:
                cfg = parse_mini_yaml(text)
            else:
                try:
                    cfg = _pyyaml_load(yaml, text)
                except yaml.YAMLError as e:
                    raise ConfigError(f"not valid YAML: {e}") from None
    except json.JSONDecodeError as e:
        raise ConfigError(f"{path}: not valid JSON: {e}") from None
    except ConfigError as e:
        raise ConfigError(f"{path}: {e}") from None
    if cfg is None:
        return {}
    if not isinstance(cfg, dict):
        raise ConfigError(f"{path}: expected settings such as 'endpoints:' at the top level")
    return cfg


def _number(value: Any, name: str, ok, expected: str) -> Any:
    if value is None:
        return None
    try:
        n = float("nan") if isinstance(value, bool) else float(value)
    except (TypeError, ValueError):
        n = float("nan")
    if not math.isfinite(n) or not ok(n):
        raise ConfigError(f"{name} must be {expected}, got {value!r}")
    return n


def validate(policy: Policy, endpoints: list) -> None:
    """Check every numeric setting, wherever it came from (config file or command line)."""
    policy.timeout = _number(policy.timeout, "timeout", lambda n: n > 0, "a number of seconds above 0")
    for obj, where in [(policy, "")] + [(e, f"{e.label}: ") for e in endpoints]:
        obj.renew_at_fraction = _number(obj.renew_at_fraction, where + "renew_at_fraction",
                                        lambda n: 0 < n <= 1, "above 0 and at most 1")
        obj.grace_fraction = _number(obj.grace_fraction, where + "grace_fraction",
                                     lambda n: 0 <= n < 1, "at least 0 and below 1")
        obj.critical_days = _number(obj.critical_days, where + "critical_days", lambda n: n >= 0, "0 or more")
    for e in endpoints:
        renew = next((v for v in (e.renew_at_fraction, policy.renew_at_fraction) if v is not None), 2 / 3)
        grace = next((v for v in (e.grace_fraction, policy.grace_fraction) if v is not None), 0)
        if grace and renew + grace >= 1:
            raise ConfigError(f"{e.label}: grace_fraction {grace:g} after renew_at_fraction {renew:.4g} "
                              "would never warn before expiry")


def _known(cfg: dict, allowed: tuple, where: str) -> None:
    unknown = [str(k) for k in cfg if k not in allowed]
    if unknown:
        raise ConfigError(f"{where}: unknown setting {', '.join(unknown)} (allowed: {', '.join(allowed)})")


def config_to_objects(cfg: dict) -> tuple[Policy, list]:
    _known(cfg, ("renew_at_fraction", "grace_fraction", "critical_days", "timeout", "endpoints"), "config")
    policy = Policy(**{k: v for k, v in cfg.items() if k != "endpoints" and v is not None})
    items = cfg.get("endpoints")
    if not isinstance(items, (list, type(None))):
        raise ConfigError("endpoints must be a list")
    eps = []
    for item in items or []:
        if isinstance(item, str):
            eps.append(parse_endpoint(item))
            continue
        if not isinstance(item, dict) or not isinstance(item.get("host"), str):
            raise ConfigError(f"endpoints: each entry must be a host[:port] or have a 'host' setting, got {item!r}")
        _known(item, ("host", "port", "server_name", "renew_at_fraction", "grace_fraction", "critical_days",
                      "expected_min_issued_after"), item["host"])
        ep = parse_endpoint(item["host"])
        if item.get("port") is not None:
            ep.port = parse_port(item["port"], item["host"])
        for key in ("renew_at_fraction", "grace_fraction", "critical_days"):
            setattr(ep, key, item.get(key))
        if item.get("server_name") is not None:
            ep.server_name = str(item["server_name"])
        if item.get("expected_min_issued_after") is not None:
            ep.expected_min_issued_after = str(item["expected_min_issued_after"])
            try:
                _parse_iso(ep.expected_min_issued_after)
            except ValueError:
                raise ConfigError(f"{ep.label}: expected_min_issued_after must be an ISO date such as 2026-12-01, "
                                  f"got {ep.expected_min_issued_after!r}") from None
        eps.append(ep)
    validate(policy, eps)
    return policy, eps
