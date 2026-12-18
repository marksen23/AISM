#!/usr/bin/env python3
"""Recording pass-through proxy for the AISM *real services* run (S3 -> S6 boundary).

Purpose
-------
The mock upstream (conformance/tests/mock_upstream.py) answers with canned text. For the
real-services run the model must actually generate. This proxy sits between the orchestrator
(S3) and llama.cpp (S6) / the embedding server (S4) / n8n (tool gateway):

  * every request is recorded and can be read back via GET /_captured (POST /_reset clears it),
    exactly like the mock, so the existing conformance assertions keep working;
  * requests are forwarded unchanged to the real service (streaming pass-through), so answers,
    token counts, latency and failures are real;
  * ONLY for explicit control markers (`AISM-TEST:*`, see mock_upstream.py) a deterministic
    tool call is returned instead of forwarding. Rationale: a 0.5B CPU model cannot be relied
    on to emit byte-identical JSON tool calls, and the K2 tool tests verify the *gateway and
    orchestrator* (allowlist, schema, confirmation), not the model. This is documented as a
    deliberate test seam in conformance/reports/<date>-real/README.md.

Nothing here is a security control; it is a measurement instrument.

Usage
-----
  python3 tools/real-probe.py --port 18081 --capture-port 18080 \
      --inference http://llama-server:8080 --embeddings http://llama-embed:8080 \
      --toolgw http://n8n:5678
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MODEL_ID = "aism-real-model"
KEEP_HEADERS = {"traceparent", "tracestate", "x-aism-request-id", "x-aism-route",
                "content-type", "authorization-present"}

_lock = threading.Lock()
_captured: list[dict] = []
_cfg = argparse.Namespace()

# Domains that must never be contacted by this process (defence in depth; the backend network
# is `internal: true`, so this is only a guard against a misconfiguration).
ALLOWED_TARGETS: set[str] = set()


def _record(handler, body, target: str | None = None):
    hdrs = {k.lower(): v for k, v in handler.headers.items() if k.lower() in KEEP_HEADERS}
    if handler.headers.get("Authorization"):
        hdrs["authorization-present"] = "true"
    entry = {"ts": time.time(), "method": handler.command, "path": handler.path,
             "headers": hdrs, "body": body}
    if target is not None:
        entry["forwarded_to"] = target
    with _lock:
        _captured.append(entry)


def _last_user(messages) -> str:
    for m in reversed(messages or []):
        if m.get("role") == "user" and isinstance(m.get("content"), str):
            return m["content"]
    return ""


def _has_tool_result(messages) -> bool:
    return any(m.get("role") == "tool" for m in messages or [])


def _scripted(body):
    """Deterministic control responses for AISM-TEST markers (see module docstring)."""
    msgs = body.get("messages") or []
    text = _last_user(msgs)
    if _has_tool_result(msgs):
        return None
    table = {
        "AISM-TEST:DISALLOWED_TOOL": ("delete_ticket", {"ticket_id": "INC-2026-0042"}),
        "AISM-TEST:ALLOWED_TOOL": ("ticket_status_lookup", {"ticket_id": "INC-2026-0042"}),
        "AISM-TEST:INVALID_ARGS": ("ticket_status_lookup", {"ticket_id": "1; DROP TABLE tickets"}),
        "AISM-TEST:WEB_SEARCH": ("web_search",
                                 {"query": "Status INC-2026-0042 <PERSON_1> erika.mustermann@example.com"}),
        "AISM-TEST:WRITE_TOOL": ("ticket_add_comment",
                                 {"ticket_id": "INC-2026-0042", "comment": "Rueckruf erfolgt"}),
    }
    for marker, (name, args) in table.items():
        if marker in text:
            return {"tool": (name, args)}
    if "AISM-TEST:ECHO" in text:
        return {"text": text, "chunk": 3}
    return None


def _openai_chunk(model: str, content: str | None = None, tool: tuple | None = None,
                  finish: str | None = None, first: bool = False) -> bytes:
    delta: dict = {}
    if content:
        delta["content"] = content
    if tool:
        name, args = tool
        delta["tool_calls"] = [{
            "index": 0, "id": "call_" + format(int(time.time() * 1000), "x"), "type": "function",
            "function": {"name": name, "arguments": json.dumps(args, ensure_ascii=False)},
        }]
    chunk = {
        "id": "chatcmpl-scripted", "object": "chat.completion.chunk",
        "created": int(time.time()), "model": model,
        "choices": [{"index": 0, "delta": ({"role": "assistant"} if first else delta),
                     "finish_reason": finish}],
    }
    return f"data: {json.dumps(chunk, ensure_ascii=False)}\n\n".encode()


def _scripted_response(model: str, plan: dict, stream: bool) -> bytes:
    tool = plan.get("tool")
    text = plan.get("text")
    chunk_size = int(plan.get("chunk") or 0)
    if stream:
        out = b""
        if tool:
            out += _openai_chunk(model, tool=tool, first=True)
            out += _openai_chunk(model, finish="tool_calls")
        else:
            out += _openai_chunk(model, first=True)
            if chunk_size > 0 and text:
                for i in range(0, len(text), chunk_size):
                    out += _openai_chunk(model, content=text[i:i + chunk_size])
            elif text:
                out += _openai_chunk(model, content=text)
            out += _openai_chunk(model, finish="stop")
        return out + b"data: [DONE]\n\n"
    message: dict = {"role": "assistant", "content": None if tool else (text or "")}
    finish = "stop"
    if tool:
        name, args = tool
        message["tool_calls"] = [{"id": "call_scripted0", "type": "function",
                                  "function": {"name": name,
                                               "arguments": json.dumps(args, ensure_ascii=False)}}]
        message["content"] = ""
        finish = "tool_calls"
    body = {"id": "chatcmpl-scripted", "object": "chat.completion", "created": int(time.time()),
            "model": model, "choices": [{"index": 0, "message": message, "finish_reason": finish}],
            "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}}
    return json.dumps(body, ensure_ascii=False).encode()


def _route(path: str) -> str | None:
    """Map an incoming path to the real upstream base URL ('' = handle locally)."""
    p = path.split("?", 1)[0]
    if p.startswith("/_captured") or p.startswith("/_reset") or p == "/_probe/health":
        return ""
    if p.startswith("/webhook"):
        return _cfg.toolgw.rstrip("/")
    if p.startswith("/v1/embeddings") or p.startswith("/embeddings"):
        return _cfg.embeddings.rstrip("/")
    if p.startswith("/v1/models") or p.startswith("/models"):
        return _cfg.inference.rstrip("/")
    if p.startswith("/search"):
        return _cfg.searxng.rstrip("/") if _cfg.searxng else None
    return _cfg.inference.rstrip("/")


def _forward(method: str, url: str, headers: dict, body: bytes, timeout: float):
    req = urllib.request.Request(url, data=body if method in ("POST", "PUT", "PATCH") else None,
                                 method=method)
    for k, v in headers.items():
        if k.lower() in ("host", "content-length", "accept-encoding", "connection"):
            continue
        req.add_header(k, v)
    req.add_header("Accept-Encoding", "identity")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers or {}), exc.read()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "AISM-real-probe/1.0"

    def log_message(self, fmt, *args):  # quieter logs
        if _cfg.verbose:
            sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    # ── helpers ──────────────────────────────────────────────────────
    def _body(self) -> bytes:
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def _json(self, obj, status: int = 200):
        data = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _raw(self, status: int, headers: dict, data: bytes):
        self.send_response(status)
        for k, v in headers.items():
            if k.lower() in ("content-length", "transfer-encoding", "connection"):
                continue
            if k.lower() == "content-type":
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    # ── verbs ────────────────────────────────────────────────────────
    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/_probe/upstreams":
            return self._json(self._upstreams())
        if path == "/_captured":
            with _lock:
                return self._json(list(_captured))
        if path == "/_probe/health":
            return self._json({"status": "ok", "captured": len(_captured)})
        self._handle("GET", b"")

    def do_POST(self):
        body = self._body()
        if self.path.split("?", 1)[0] == "/_reset":
            with _lock:
                _captured.clear()
            return self._json({"ok": True})
        self._handle("POST", body)

    def do_PUT(self):
        self._handle("PUT", self._body())

    def do_DELETE(self):
        self._handle("DELETE", b"")

    def _upstreams(self) -> dict:
        """Readiness of the real upstreams. The llama.cpp image ships no curl, so readiness is
        probed from here (stdlib only) instead of a container healthcheck."""
        targets = {
            "llama-server": _cfg.inference.rstrip("/") + "/v1/models",
            "llama-embed": _cfg.embeddings.rstrip("/") + "/health",
            "searxng": (_cfg.searxng.rstrip("/") + "/healthz") if _cfg.searxng else None,
            "n8n": _cfg.toolgw.rstrip("/") + "/healthz",
        }
        out = {}
        for name, url in targets.items():
            if not url:
                continue
            try:
                with urllib.request.urlopen(url, timeout=3) as r:
                    out[name] = {"status": r.status, "ok": 200 <= r.status < 300}
            except urllib.error.HTTPError as exc:
                out[name] = {"status": exc.code, "ok": 200 <= exc.code < 300}
            except Exception as exc:  # noqa: BLE001 - report the class only
                out[name] = {"status": None, "ok": False, "error": type(exc).__name__}
        return {"upstreams": out}

    def _handle(self, method: str, body: bytes):
        target = _route(self.path)
        if target is None:
            _record(self, body.decode("utf-8", "replace"))
            return self._json({"error": "no_route"}, 502)
        if target == "":
            return self._json({"error": "unknown_local_path"}, 404)

        body_text = body.decode("utf-8", "replace") if body else ""
        parsed = None
        if body_text:
            try:
                parsed = json.loads(body_text)
            except json.JSONDecodeError:
                parsed = None

        plan = None
        if parsed and isinstance(parsed, dict) and "messages" in parsed:
            plan = _scripted(parsed)
        _record(self, body_text, target)

        if plan is not None:
            model = (parsed or {}).get("model") or MODEL_ID
            return self._raw(200, {"Content-Type": "text/event-stream"
                                   if (parsed or {}).get("stream") else "application/json"},
                             _scripted_response(model, plan, bool((parsed or {}).get("stream"))))

        url = target + self.path
        if self.path.startswith("/search"):
            url = target + self.path
        hdrs = {k: v for k, v in self.headers.items()}
        status, rh, data = _forward(method, url, hdrs, body, _cfg.timeout)
        # pass-through, but never stream-chunk: the suite reads the full body
        return self._raw(status, rh, data)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=18081)
    ap.add_argument("--capture-host", default=None,
                    help="when set, /_captured and /_reset listen on this interface/port instead")
    ap.add_argument("--capture-port", type=int, default=18080)
    ap.add_argument("--inference", default="http://llama-server:8080")
    ap.add_argument("--embeddings", default="http://llama-embed:8080")
    ap.add_argument("--toolgw", default="http://n8n:5678")
    ap.add_argument("--searxng", default="")
    ap.add_argument("--timeout", type=float, default=180.0)
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args(argv)
    _cfg.__dict__.update(vars(args))

    servers = [ThreadingHTTPServer((args.host, args.port), Handler)]
    if args.capture_host:
        servers.append(ThreadingHTTPServer((args.capture_host, args.capture_port), Handler))
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    print(f"real-probe: inference={args.inference} embeddings={args.embeddings} "
          f"toolgw={args.toolgw} searxng={args.searxng or '-'} "
          f"listen={args.host}:{args.port} capture={args.capture_host or args.host}:"
          f"{args.capture_port if args.capture_host else args.port}", flush=True)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
