"""Checks on tool calls a model proposes before the gateway hands them to the client (PEP-7/8).

A tool with ``gateway: client`` is executed by the calling client, not by S3. The gateway can
then only decide which proposed calls reach the client: the tool must be permitted for this
request, its arguments must satisfy the policy's ``argumentsSchema``, and they must not contain
placeholders from masking. A placeholder in the arguments means the model would make the client
write ``<PERSON_1>`` or ``<SECRET_1>`` into a real file or command; secrets are never demasked,
so the only safe answer is to refuse the call.
"""
from __future__ import annotations

import json
import time

import jsonschema

from .pii import PLACEHOLDER_RE


def assemble_stream_calls(parts: list[dict]) -> list[dict]:
    """Joins streamed tool-call deltas (OpenAI format) into complete calls, ordered by index."""
    acc: dict[int, dict] = {}
    for p in parts:
        a = acc.setdefault(p.get("index", 0), {"index": p.get("index", 0), "id": None, "type": "function",
                                               "function": {"name": "", "arguments": ""}})
        a["id"] = p.get("id") or a["id"]
        f = p.get("function") or {}
        a["function"]["name"] += f.get("name") or ""
        a["function"]["arguments"] += f.get("arguments") or ""
    return [acc[i] for i in sorted(acc)]


class RateLimiter:
    """Sliding window per (tool, subject|global) for client-executed tools; the client runs them,
    so the gateway counts the calls it lets through."""

    _UNIT = {"s": 1, "m": 60, "h": 3600, "d": 86400}

    def __init__(self) -> None:
        self._hits: dict[tuple[str, str], list[float]] = {}

    def allow(self, tdef: dict, subject: str, now: float | None = None) -> bool:
        rl = tdef.get("rateLimit")
        if not rl:
            return True
        window = int(rl["per"][:-1]) * self._UNIT[rl["per"][-1]]
        key = (tdef["id"], subject if rl.get("scope", "subject") != "global" else "*")
        now = time.time() if now is None else now
        hist = [t for t in self._hits.get(key, []) if t > now - window]
        ok = len(hist) < rl["requests"]
        if ok:
            hist.append(now)
        self._hits[key] = hist
        return ok


def check_tool_call(tc: dict, permitted: list[str], definitions: dict[str, dict],
                    issued: set[str] | None = None) -> tuple[bool, str]:
    """Returns (allowed, reason). reason is an audit code, never the argument text.

    issued: the placeholders masking handed out in this request. Only those are refused, so
    template code such as ``<ITEM_1>`` still passes; with None every placeholder-shaped token is.
    """
    fn = tc.get("function") or {}
    name = fn.get("name")
    if name not in permitted:
        return False, "tool_not_permitted"
    raw = fn.get("arguments") or ""
    if not isinstance(raw, str):
        return False, "arguments_not_json"
    if any(issued is None or m.group(0) in issued for m in PLACEHOLDER_RE.finditer(raw)):
        return False, "placeholder_in_args"
    tdef = definitions.get(name)
    if tdef is not None and tdef.get("gateway") == "client":
        try:
            args = json.loads(raw) if raw.strip() else {}
        except json.JSONDecodeError:
            return False, "arguments_not_json"
        if next(jsonschema.Draft202012Validator(tdef["argumentsSchema"]).iter_errors(args), None) is not None:
            return False, "arguments_schema_violation"
    return True, "ok"
