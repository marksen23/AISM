"""Client-executed tools (gateway: client) and the code-assist example policy.

The client runs these tools, so the gateway's only enforcement point is the set of proposed
calls it lets through. These tests pin that set: permission, argumentsSchema, no masking
placeholders in arguments, rate limit, and the routing of the cloud-only example policy.
"""
import json
import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "gateway"))

from aism_gateway.pii import build_detectors  # noqa: E402
from aism_gateway.policy import PolicyError, allowed_tools, data_class, load_policy, match_route  # noqa: E402
from aism_gateway.toolcalls import RateLimiter, assemble_stream_calls, check_tool_call  # noqa: E402

CODE_ASSIST = ROOT / "policy" / "policy.code-assist.example.yaml"
SCHEMA = ROOT / "policy" / "policy.schema.json"
MODEL = "deepseek/deepseek-v4-flash"


@pytest.fixture(scope="module")
def pol():
    return load_policy(CODE_ASSIST, SCHEMA)


@pytest.fixture(scope="module")
def defs(pol):
    return {t["id"]: t for t in pol.spec["tools"]["definitions"]}


def _call(name, args):
    return {"id": "c1", "type": "function",
            "function": {"name": name, "arguments": args if isinstance(args, str) else json.dumps(args)}}


PERMITTED = ["read_file", "write_file", "edit_file"]


def test_a_valid_client_call_passes(defs):
    assert check_tool_call(_call("write_file", {"path": "a.py", "content": "x = 1\n"}), PERMITTED, defs) == (True, "ok")


def test_a_tool_outside_the_request_permission_is_refused(defs):
    assert check_tool_call(_call("write_file", {"path": "a", "content": ""}), ["read_file"], defs) == \
        (False, "tool_not_permitted")


ISSUED = {"<PERSON_1>", "<SECRET_2>", "<EMAIL_13>"}


@pytest.mark.parametrize("placeholder", sorted(ISSUED))
def test_a_placeholder_issued_in_this_request_is_refused_in_the_arguments(defs, placeholder):
    """A model that copied a placeholder from its masked context would make the client write it
    into a real file; secrets are never demasked, so the call must not reach the client."""
    call = _call("write_file", {"path": "config.py", "content": f"KEY = '{placeholder}'\n"})
    assert check_tool_call(call, PERMITTED, defs, ISSUED) == (False, "placeholder_in_args")


def test_a_placeholder_shaped_token_that_was_not_issued_passes(defs):
    """Template code such as <ITEM_1> must not be refused just for looking like a placeholder."""
    call = _call("write_file", {"path": "t.html", "content": "<ITEM_1> <PERSON_2> <div>"})
    assert check_tool_call(call, PERMITTED, defs, ISSUED) == (True, "ok")
    assert check_tool_call(call, PERMITTED, defs, None) == (False, "placeholder_in_args")


def test_an_angle_bracket_that_is_no_placeholder_passes(defs):
    call = _call("write_file", {"path": "a.html", "content": "<div><Person_1></div> <SECRET>"})
    assert check_tool_call(call, PERMITTED, defs) == (True, "ok")


def test_arguments_outside_the_schema_are_refused(defs):
    extra = _call("read_file", {"path": "a", "mode": "rw"})
    wrong_type = _call("edit_file", {"path": "a", "start_line": "1", "end_line": 2, "new_content": ""})
    missing = _call("write_file", {"path": "a"})
    for c in (extra, wrong_type, missing):
        assert check_tool_call(c, PERMITTED, defs) == (False, "arguments_schema_violation")


def test_arguments_that_are_not_json_are_refused(defs):
    assert check_tool_call(_call("read_file", '{"path": '), PERMITTED, defs) == (False, "arguments_not_json")


def test_streamed_fragments_assemble_into_complete_calls():
    parts = [
        {"index": 1, "id": "b", "function": {"name": "read_file", "arguments": '{"pa'}},
        {"index": 0, "id": "a", "function": {"name": "write_file", "arguments": ""}},
        {"index": 1, "function": {"arguments": 'th": "x"}'}},
        {"index": 0, "function": {"arguments": '{"path": "y", "content": ""}'}},
    ]
    calls = assemble_stream_calls(parts)
    assert [c["id"] for c in calls] == ["a", "b"]
    assert json.loads(calls[1]["function"]["arguments"]) == {"path": "x"}


def test_the_rate_limit_counts_per_subject(defs):
    rl = RateLimiter()
    tdef = {**defs["write_file"], "rateLimit": {"requests": 2, "per": "1m", "scope": "subject"}}
    assert rl.allow(tdef, "alice", now=0) and rl.allow(tdef, "alice", now=1)
    assert rl.allow(tdef, "alice", now=2) is False
    assert rl.allow(tdef, "bob", now=2)
    assert rl.allow(tdef, "alice", now=61)


def test_the_cloud_only_policy_routes_confidential_masked_to_the_cloud_and_denies_secrets(pol):
    routes = {}
    for ents in (set(), {"PERSON"}, {"EMAIL"}, {"SECRET"}):
        dc = data_class(pol, ents, ["developer"])
        rule, _ = match_route(pol, dc, ["developer"], "code-assist-agent", MODEL)
        routes[frozenset(ents)] = (dc, rule["route"]["mode"])
    assert routes[frozenset()] == ("internal", "local-with-cloud-fallback")
    assert routes[frozenset({"PERSON"})] == ("confidential", "local-with-cloud-fallback")
    assert routes[frozenset({"EMAIL"})] == ("confidential", "local-with-cloud-fallback")
    assert routes[frozenset({"SECRET"})] == ("restricted", "deny")
    assert not [p for p in pol.providers() if p["type"] == "local"]


def test_the_file_tools_need_the_agent_and_stop_at_restricted(pol):
    assert allowed_tools(pol, ["developer"], "code-assist-agent", 2) == PERMITTED
    assert allowed_tools(pol, ["developer"], None, 2) == []
    assert allowed_tools(pol, ["developer"], "code-assist-agent", 3) == []


def test_name_detection_does_not_run_on_tool_results(pol):
    """Measured on code-assist: on file contents NER flagged None/Any/True as persons (precision
    0.43 %) and pushed 74 % of chunks into confidential. File contents are tool results."""
    dets, errs = build_detectors(pol.spec, str(CODE_ASSIST.parent))
    assert not errs
    by_id = {d.id: d for d in dets}
    for did in ("person-name", "person-gazetteer"):
        assert "tool_result" not in by_id[did].apply_to and "prompt" in by_id[did].apply_to
    assert "tool_result" in by_id["api-key"].apply_to and "tool_result" in by_id["email"].apply_to


def test_a_client_tool_must_name_a_known_client(tmp_path):
    bad = CODE_ASSIST.read_text().replace("target: code-assist\n        access: read",
                                          "target: someone-else\n        access: read")
    f = tmp_path / "p.yaml"
    f.write_text(bad)
    with pytest.raises(PolicyError, match="kein Client einer Identitätsquelle"):
        load_policy(f, SCHEMA)


class _Lines:
    """Stands in for the upstream httpx stream: only aiter_lines/aclose are used by _stream."""

    def __init__(self, chunks):
        self._lines = [f"data: {json.dumps(c)}" for c in chunks] + ["data: [DONE]"]

    async def aiter_lines(self):
        for line in self._lines:
            yield line

    async def aclose(self):
        pass


def _run_stream(monkeypatch, pol, chunks, tools):
    import asyncio

    from aism_gateway import main as gw
    from aism_gateway.auth import Subject
    from aism_gateway.pii import Vault

    events = []
    monkeypatch.setattr(gw.S, "policy", pol)
    monkeypatch.setattr(gw, "audit", lambda event, **f: events.append((event, f.get("reason"), f.get("tool"))))
    vault = Vault()
    vault.by_placeholder["<SECRET_1>"] = ("sk-not-real", None)
    subj = Subject(id="user:mark", client="code-assist", roles=["developer"])
    ctx = gw.ReqCtx("req_1", "t" * 32, subj, vault, "internal", {"id": "developer-cloud"}, tools)

    async def collect():
        return [x async for x in gw._stream(_Lines(chunks), ctx, {"request_id": "req_1"})]

    out = asyncio.run(collect())
    payloads = [json.loads(x[6:]) for x in out if x.startswith("data: {")]
    return payloads, events


def _delta(i, **kw):
    return {"id": "x", "choices": [{"index": 0, "delta": kw, "finish_reason": None}]}


def test_the_stream_releases_tool_calls_only_once_complete_and_checked(monkeypatch, pol):
    chunks = [
        _delta(0, tool_calls=[{"index": 0, "id": "a", "function": {"name": "write_file", "arguments": '{"path": "k.py", '}}]),
        _delta(0, tool_calls=[{"index": 0, "function": {"arguments": '"content": "K = \'<SECRET_1>\'"}'}}]),
        _delta(0, tool_calls=[{"index": 1, "id": "b", "function": {"name": "read_file", "arguments": '{"path": "a.py"}'}}]),
        {"id": "x", "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]},
    ]
    payloads, events = _run_stream(monkeypatch, pol, chunks, PERMITTED)
    released = [tc for p in payloads for ch in p["choices"] for tc in (ch["delta"].get("tool_calls") or [])]
    assert [tc["function"]["name"] for tc in released] == ["read_file"]          # write_file carried <SECRET_1>
    assert payloads[-1]["choices"][0]["finish_reason"] == "tool_calls"
    assert ("tool.call.denied", "placeholder_in_args", "write_file") in events
    assert ("tool.call.proposed", None, "read_file") in events


def test_when_every_call_is_refused_the_stream_ends_as_a_normal_answer(monkeypatch, pol):
    chunks = [
        _delta(0, tool_calls=[{"index": 0, "id": "a", "function": {"name": "rm_rf", "arguments": "{}"}}]),
        {"id": "x", "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]},
    ]
    payloads, events = _run_stream(monkeypatch, pol, chunks, PERMITTED)
    assert not any(ch["delta"].get("tool_calls") for p in payloads for ch in p["choices"])
    assert payloads[-1]["choices"][0]["finish_reason"] == "stop"
    assert [e for e in events if e[0].startswith("tool.")] == [("tool.call.denied", "tool_not_permitted", "rm_rf")]


@pytest.fixture(scope="module")
def masker(pol):
    from aism_gateway import main as gw
    from aism_gateway.pii import Masker

    dets, errs = build_detectors(pol.spec, str(CODE_ASSIST.parent))
    assert not errs
    return Masker(dets, gw._entity_rank(pol))


def test_the_egress_recheck_probes_tool_results_as_tool_results(masker):
    """Found in the code-assist end-to-end run (28.12.2026): masking was right, the re-check ran
    NER over the tool result, took "Ansprechpartner" for a person and refused the egress."""
    from aism_gateway.main import egress_probe

    tool = {"role": "tool", "tool_call_id": "a", "content": "Protokoll.\nAnsprechpartner: <EMAIL_1>\n"}
    assert dict(egress_probe(masker, [tool]).counts) == {}
    assert "PERSON" in egress_probe(masker, [{**tool, "role": "user"}]).counts   # as prompt it fires


def test_the_egress_recheck_still_finds_what_applies_to_tool_results(masker):
    from aism_gateway.main import egress_probe

    tool = {"role": "tool", "tool_call_id": "a", "content": "Kontakt: kontakt@beispiel.de"}
    assert dict(egress_probe(masker, [tool]).counts) == {"EMAIL": 1}
