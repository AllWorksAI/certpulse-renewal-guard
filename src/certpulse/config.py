"""Config loading: JSON, or a minimal YAML subset (stdlib only; uses PyYAML if installed).

Supported YAML subset:

    renew_at_fraction: 0.66
    critical_days: 7
    endpoints:
      - example.com
      - host: api.example.com
        port: 8443
        expected_min_issued_after: 2026-11-01
"""
from __future__ import annotations

import json
from typing import Any

from .core import Endpoint, Policy, parse_endpoint


def _scalar(v: str) -> Any:
    v = v.strip()
    if not v:
        return None
    if (v[0] == v[-1]) and v[0] in "'\"" and len(v) >= 2:
        return v[1:-1]
    low = v.lower()
    if low in ("true", "yes"):
        return True
    if low in ("false", "no"):
        return False
    if low in ("null", "~"):
        return None
    for cast in (int, float):
        try:
            return cast(v)
        except ValueError:
            pass
    return v


def _strip_comment(line: str) -> str:
    out, q = [], None
    for i, ch in enumerate(line):
        if ch in "'\"":
            q = None if q == ch else (ch if q is None else q)
        if ch == "#" and q is None and (i == 0 or line[i - 1].isspace()):
            break
        out.append(ch)
    return "".join(out).rstrip()


def parse_mini_yaml(text: str) -> dict:
    data: dict = {}
    current_list = None
    current_item = None
    for raw in text.splitlines():
        line = _strip_comment(raw)
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        s = line.strip()
        if indent == 0:
            key, _, val = s.partition(":")
            key = key.strip()
            if val.strip():
                data[key] = _scalar(val)
                current_list = None
            else:
                current_list = data.setdefault(key, [])
            current_item = None
            continue
        if current_list is None:
            raise ValueError(f"unsupported YAML line: {raw!r}")
        if s.startswith("- "):
            body = s[2:].strip()
            if ":" in body and not body.startswith(("http://", "https://")) and _looks_kv(body):
                k, _, v = body.partition(":")
                current_item = {k.strip(): _scalar(v)}
                current_list.append(current_item)
            else:
                current_item = None
                current_list.append(_scalar(body))
        elif current_item is not None and ":" in s:
            k, _, v = s.partition(":")
            current_item[k.strip()] = _scalar(v)
        else:
            raise ValueError(f"unsupported YAML line: {raw!r}")
    return data


def _looks_kv(body: str) -> bool:
    k, _, v = body.partition(":")
    # "host:443" (no space after colon) is an endpoint spec, "host: x" is a mapping
    return v == "" or v.startswith(" ")


def load_config(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        text = f.read()
    if path.endswith(".json") or text.lstrip().startswith("{"):
        return json.loads(text)
    try:
        import yaml  # type: ignore

        return yaml.safe_load(text) or {}
    except ImportError:
        return parse_mini_yaml(text)


def config_to_objects(cfg: dict) -> tuple[Policy, list]:
    policy = Policy()
    if cfg.get("renew_at_fraction") is not None:
        policy.renew_at_fraction = float(cfg["renew_at_fraction"])
    if cfg.get("critical_days") is not None:
        policy.critical_days = float(cfg["critical_days"])
    if cfg.get("timeout") is not None:
        policy.timeout = float(cfg["timeout"])
    eps = []
    for item in cfg.get("endpoints") or []:
        if isinstance(item, str):
            eps.append(parse_endpoint(item))
            continue
        ep = parse_endpoint(str(item["host"]))
        if item.get("port"):
            ep.port = int(item["port"])
        ep.server_name = item.get("server_name")
        if item.get("renew_at_fraction") is not None:
            ep.renew_at_fraction = float(item["renew_at_fraction"])
        if item.get("critical_days") is not None:
            ep.critical_days = float(item["critical_days"])
        if item.get("expected_min_issued_after") is not None:
            ep.expected_min_issued_after = str(item["expected_min_issued_after"])
        eps.append(ep)
    return policy, eps
