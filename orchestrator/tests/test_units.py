"""Unit tests for the orchestrator stub (run: python -m pytest orchestrator/tests)."""
import json
import pathlib
import sys

import httpx
from fastapi.testclient import TestClient

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "orchestrator"))

import aism_orchestrator.main as orch  # noqa: E402

POLICY = ROOT / "policy" / "policy.example.yaml"
SCHEMA = ROOT / "policy" / "policy.schema.json"


def _reset_policy():
    orch.POLICY_PATH = str(POLICY)
    orch.SCHEMA_PATH = str(SCHEMA)
    orch.S.policy = None
    orch.S.digest = None
    orch.S.mtime = 0
    orch.S.by_digest.clear()


def test_child_traceparent_keeps_trace_id():
    trace = "ab" * 16
    span = "cd" * 8
    header = orch.child_tp(f"00-{trace}-{span}-01")
    parts = header["traceparent"].split("-")
    assert parts[0] == "00" and parts[1] == trace and parts[3] == "01"
    assert parts[2] != span and len(parts[2]) == 16
    assert orch.child_tp("not-a-traceparent") == {}


def test_duration():
    assert orch._duration("2m") == 120
    assert orch._duration(None) == 10
    assert orch._duration("") == 10


def test_load_policy_digest_binding():
    _reset_policy()
    loaded = orch.load_policy()
    assert loaded is not None and loaded["metadata"]["name"]
    digest = orch.S.digest
    assert digest.startswith("sha256:")
    assert orch.policy_for(digest) is loaded
    assert orch.policy_for("sha256:" + "0" * 64) is None
    assert orch.policy_for(None) is None
    assert orch.policy_for("") is None
    orch.POLICY_PATH = "/no/such/aism-policy.yaml"
    orch.S.mtime = 0
    assert orch.load_policy() is loaded


def test_guard_rejects_missing_token_and_unknown_digest():
    _reset_policy()
    orch.INTERNAL_TOKEN = "test-internal-token"
    with TestClient(orch.app) as client:
        denied = client.get("/v1/models")
        assert denied.status_code == 401
        mismatch = client.get("/v1/models", headers={
            "x-aism-internal-token": "test-internal-token",
            "x-aism-policy-digest": "sha256:" + "ab" * 32,
        })
        assert mismatch.status_code == 503
        assert mismatch.json()["error"]["code"] == "policy_mismatch"


def test_rate_ok_per_subject():
    orch.S.rate.clear()
    tool = {"id": "ticket_status_lookup", "rateLimit": {"requests": 2, "per": "1m", "scope": "subject"}}
    assert orch.rate_ok(tool, "alice")
    assert orch.rate_ok(tool, "alice")
    assert orch.rate_ok(tool, "alice") is False
    assert orch.rate_ok(tool, "bob")
    orch.S.rate.clear()


def test_tool_specs_filters_allowlist():
    pol = {"spec": {"tools": {"definitions": [
        {"id": "ticket_status_lookup", "description": "read", "argumentsSchema": {"type": "object"}},
        {"id": "delete_ticket", "description": "no", "argumentsSchema": {"type": "object"}},
    ]}}}
    names = [spec["function"]["name"] for spec in orch.tool_specs(pol, ["ticket_status_lookup"])]
    assert names == ["ticket_status_lookup"]
    old = orch.SEARXNG
    orch.SEARXNG = "http://searxng:8080"
    try:
        with_web = [spec["function"]["name"] for spec in orch.tool_specs(pol, ["ticket_status_lookup"], web=True)]
    finally:
        orch.SEARXNG = old
    assert with_web == ["ticket_status_lookup", "web_search"]


def test_health_without_policy(monkeypatch):
    orch.POLICY_PATH = "/no/such/aism-policy.yaml"
    orch.S.policy = None
    orch.S.mtime = 0
    orch.S.by_digest.clear()
    monkeypatch.setattr(orch, "INTERNAL_TOKEN", "t")
    with TestClient(orch.app) as client:
        body = client.get("/health").json()
    assert body["status"] == "unavailable"


CODE_ASSIST = ROOT / "policy" / "policy.code-assist.example.yaml"


def _use_code_assist_policy():
    _reset_policy()
    orch.POLICY_PATH = str(CODE_ASSIST)


def test_client_executed_tools_are_never_offered_as_server_tools():
    _use_code_assist_policy()
    pol = orch.load_policy()
    assert orch.tool_specs(pol, ["read_file", "write_file", "edit_file"]) == []


def test_client_tool_calls_come_back_unexecuted_in_one_round(monkeypatch):
    """code-assist runs read_file itself; S3 must pass the model's call through, not run a loop."""
    _use_code_assist_policy()
    monkeypatch.setattr(orch, "INTERNAL_TOKEN", "t")
    seen = []
    answer = {"choices": [{"index": 0, "finish_reason": "tool_calls", "message": {
        "role": "assistant", "content": None, "tool_calls": [{"id": "c1", "type": "function", "function": {
            "name": "read_file", "arguments": "{\"path\": \"a.py\"}"}}]}}]}

    async def fake_infer(ctx, body, stream):
        seen.append(body)
        return httpx.Response(200, json=answer)

    async def no_tool(*a, **k):
        raise AssertionError("S3 must not execute a client tool")

    monkeypatch.setattr(orch, "infer", fake_infer)
    monkeypatch.setattr(orch, "run_tool", no_tool)
    tools = [{"type": "function", "function": {"name": n, "parameters": {"type": "object"}}}
             for n in ("read_file", "rm_rf")]
    with TestClient(orch.app) as client:
        r = client.post("/v1/chat/completions", headers={
            "x-aism-internal-token": "t", "x-aism-allowed-tools": "read_file",
            "x-aism-route": "cloud:openrouter"}, json={
            "model": "deepseek/deepseek-v4-flash", "messages": [{"role": "user", "content": "lies a.py"}],
            "tools": tools})
    assert r.status_code == 200 and r.json() == answer
    assert len(seen) == 1
    assert [t["function"]["name"] for t in seen[0]["tools"]] == ["read_file"]   # rm_rf is not in the policy


def test_run_tool_refuses_a_client_executed_tool():
    _use_code_assist_policy()
    pol = orch.load_policy()

    class Ctx:
        tools = ["read_file"]
        request_id, traceparent = "r", None

    audited = []

    async def fake_audit(ctx, event, **fields):
        audited.append((event, fields.get("reason")))

    import asyncio
    old = orch.gw_audit
    orch.gw_audit = fake_audit
    try:
        out = asyncio.run(orch.run_tool(Ctx(), pol, {"id": "c", "function": {
            "name": "read_file", "arguments": "{\"path\": \"a\"}"}}, 1))
    finally:
        orch.gw_audit = old
    assert json.loads(out) == {"error": "client_executed_tool"}
    assert audited == [("tool.call.denied", "client_executed_tool")]
