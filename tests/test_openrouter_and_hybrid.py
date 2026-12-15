"""Batch 20: `hybrid` classifies a request part by part; the OpenRouter provider; step limits.

No test here reaches a network: OpenRouter is a fake OpenAI-compatible transport (httpx
MockTransport) behind the real gateway hooks, and agent turns run with a scripted model.
"""
from __future__ import annotations

import asyncio
import json
import logging

import httpx
import pytest
from pydantic import ValidationError

from reforge import agent, config, llm, llm_cost, llm_openrouter, team
from reforge import model_gateway as mg
from reforge.model_gateway import DataClass, EgressDenied
from reforge.session import Session
from reforge.settings import Settings

DECOMPILED = """undefined4 FUN_00401000(char *param_1)
{
  char local_48 [64];
  strcpy(local_48,param_1);
  return 0;
}"""

KEY = "sk-or-" "v1-test-0123456789abcdef0123456789abcdef"


@pytest.fixture()
def ledger(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    mg._SUMMARY_CACHE.clear()
    return tmp_path


@pytest.fixture()
def restored():
    saved = (config.SETTINGS, config.ANTHROPIC_API_KEY, config.OPENROUTER_API_KEY)
    llm_openrouter.reset()
    yield
    config.SETTINGS, config.ANTHROPIC_API_KEY, config.OPENROUTER_API_KEY = saved
    config._export()
    llm.reset()


def _settings(**kw):
    config.SETTINGS = Settings(**kw)
    config._export()


# =========================================================================== Part 1: hybrid
def _frame(source, text, eid=None):
    return agent.frame_untrusted(source, text, evidence_id=eid)


def _realistic_history(n_results=24, extra_result=None):
    """A neutral history as the agent keeps it: the analyst's question, the model's steps and
    many small framed tool results (function lists, imports, xrefs)."""
    history = [{"role": "user", "content": "Is the login check in this binary bypassable?"}]
    for i in range(n_results):
        name = "ghidra__list_functions" if i % 2 else "ghidra__get_xrefs_to"
        history.append({"role": "assistant",
                        "text": f"Step {i}: I'll decompile FUN_0040{i:04x} after listing its "
                                "callers, then check whether strcpy is reachable.",
                        "tool_calls": [{"id": f"c{i}", "name": name,
                                        "input": {"name": f"FUN_0040{i:04x}"}}]})
        body = "\n".join(f"FUN_0040{i:02x}{j:02x} at 0x40{i:02x}{j:02x}0" for j in range(14))
        history.append({"role": "tool", "results": [
            {"id": f"c{i}", "content": _frame(name, body, f"E-{i:04d}"), "is_error": False}]})
    if extra_result is not None:
        history.append({"role": "assistant", "text": "",
                        "tool_calls": [{"id": "cx", "name": extra_result[0], "input": {}}]})
        history.append({"role": "tool", "results": [
            {"id": "cx", "content": extra_result[1], "is_error": False}]})
    return history


def _cloud_system():
    return team.lead_system_prompt(config.system_prompt("static", provider="anthropic"))


def _anthropic_parts(history):
    messages = llm.AnthropicLLM._to_messages(history)
    return llm._payload_text(_cloud_system(), messages), llm._payload_parts(_cloud_system(),
                                                                            messages)


def _hybrid(monkeypatch):
    monkeypatch.setattr(config, "OPERATING_PROFILE", "hybrid")


def test_a_realistic_hybrid_agent_turn_to_a_cloud_model_is_allowed(monkeypatch, ledger):
    _hybrid(monkeypatch)
    text, parts = _anthropic_parts(_realistic_history())
    # What used to happen: the whole request as one block is a "bulk extract".
    assert len(text) > mg.BULK_EXTRACT_CHARS and mg.classify(text) is DataClass.ARTIFACT_BYTES
    decision = mg.evaluate(text, provider="anthropic", model="m", purpose="agent_turn",
                           cfg=config, parts=parts)
    assert decision.allowed, decision.reason
    assert decision.data_class is DataClass.FINDINGS
    assert decision.extra["classified_parts"] > 24 and decision.payload_chars == len(text)


@pytest.mark.parametrize("extra,expected", [
    (("ghidra__decompile_function", _frame("ghidra__decompile_function", DECOMPILED, "E-0100")),
     DataClass.DERIVED_ANALYSIS),
    (("strings__dump", _frame("strings__dump", "a string seen in the binary\n" * 400)),
     DataClass.ARTIFACT_BYTES),
    (("hexdump", "00 11 22 33 44 55 66 77 88 99 aa bb cc dd ee ff 10 20"),
     DataClass.ARTIFACT_BYTES),
])
def test_a_turn_carrying_decompilation_or_an_oversized_result_is_refused(monkeypatch, ledger,
                                                                          extra, expected):
    _hybrid(monkeypatch)
    text, parts = _anthropic_parts(_realistic_history(extra_result=extra))
    decision = mg.evaluate(text, provider="anthropic", model="m", purpose="agent_turn",
                           cfg=config, parts=parts)
    assert not decision.allowed and decision.data_class is expected
    assert decision.extra["decided_by"] == "tool_result"


def test_many_small_results_do_not_add_up_but_each_one_is_judged(monkeypatch):
    small = [mg.Part(mg.PART_TARGET, "x" * 7000, "tool_result") for _ in range(10)]
    assert mg.classify_parts(small)[0] is DataClass.FINDINGS
    big = small + [mg.Part(mg.PART_TARGET, "y" * (mg.BULK_EXTRACT_CHARS + 1), "tool_result")]
    assert mg.classify_parts(big)[0] is DataClass.ARTIFACT_BYTES


def test_authored_text_is_refused_by_the_shape_of_code_only():
    # Words and names about code are not code: the system prompt says "decompile", a reply
    # names FUN_00401000.
    assert mg.classify_authored("I'll decompile FUN_00401000 and call eax next.") \
        is DataClass.FINDINGS
    assert mg.classify_authored("word " * 5000) is DataClass.FINDINGS     # no size rule
    # A reply that quotes decompiled code (a local model's, before a switch to the cloud) is.
    assert mg.classify_authored("Here it is:\n" + DECOMPILED) is DataClass.DERIVED_ANALYSIS
    assert mg.classify_authored("mov eax, [ebp+8]\npush eax\ncall dword ptr [0x4020]") \
        is DataClass.DERIVED_ANALYSIS
    assert mg.classify_authored("Test the input.\nAnd then call the vendor.\nOr add a check.") \
        is DataClass.FINDINGS
    assert mg.classify_authored("00 11 22 33 44 55 66 77 88 99 aa bb cc dd ee ff 10") \
        is DataClass.ARTIFACT_BYTES


def test_a_decompilation_in_a_reply_or_an_analyst_message_is_still_refused(monkeypatch, ledger):
    _hybrid(monkeypatch)
    for history in ([{"role": "user", "content": "q"},
                     {"role": "assistant", "text": "The function:\n" + DECOMPILED}],
                    [{"role": "user", "content": "Look at this:\n" + DECOMPILED}]):
        text, parts = _anthropic_parts(history)
        decision = mg.evaluate(text, provider="anthropic", model="m", purpose="agent_turn",
                               cfg=config, parts=parts)
        assert not decision.allowed and decision.data_class is DataClass.DERIVED_ANALYSIS


def test_a_framed_block_in_an_authored_message_is_target_content():
    big = _frame("static_analysis", "imports and strings\n" * 600)
    outside, framed = mg.split_frames("intro " + big + " outro")
    assert "imports" not in outside and len(framed) == 1
    parts = llm._payload_parts("sys", [{"role": "user", "content": "[note]\n" + big}])
    assert mg.classify_parts(parts)[0] is DataClass.ARTIFACT_BYTES
    # A frame with no closing marker runs to the end: nothing after it is authored text.
    opened = big.split("[END UNTRUSTED DATA")[0]
    outside, framed = mg.split_frames("intro " + opened)
    assert outside == "intro \n" and framed


def test_every_shipped_prompt_passes_as_authored_text():
    """A prompt edit that adds a code sample would refuse every hybrid turn: caught here."""
    roles = team.load_roles()
    for provider in ("anthropic", "local"):
        for mode in (None, "auto", "static", "dynamic", "lead"):
            base = config.system_prompt(mode, provider=provider)
            prompts = [base, team.lead_system_prompt(base)]
            prompts += [team.role_system_prompt(r, base) for r in roles.values()]
            for p in prompts:
                assert mg.classify_authored(p) in (DataClass.METADATA, DataClass.FINDINGS), mode


def test_findings_listings_are_judged_by_content_not_length():
    history = [{"role": "user", "content": "q"},
               {"role": "assistant", "text": "",
                "tool_calls": [{"id": "r1", "name": "findings_review", "input": {}}]},
               {"role": "tool", "results": [{"id": "r1", "is_error": False,
                                             "content": _frame("findings_review",
                                                               "- finding title\n" * 700)}]}]
    parts = llm._payload_parts("s", llm.AnthropicLLM._to_messages(history))
    assert [p.kind for p in parts if p.label == "tool_result"] == [mg.PART_LISTING]
    assert mg.classify_parts(parts)[0] is DataClass.FINDINGS
    parts[-1].text += "\n" + DECOMPILED
    assert mg.classify_parts(parts)[0] is DataClass.DERIVED_ANALYSIS


def test_the_ledger_records_the_shape_of_the_decision_never_the_text(monkeypatch, ledger):
    _hybrid(monkeypatch)
    text, parts = _anthropic_parts(_realistic_history(
        extra_result=("ghidra__decompile_function",
                      _frame("ghidra__decompile_function", DECOMPILED))))
    with pytest.raises(EgressDenied):
        mg.guard(text, provider="anthropic", model="m", purpose="agent_turn", cfg=config,
                 parts=parts)
    entry = mg.ledger()[0]
    assert entry["action"] == "llm.egress_denied"
    detail = entry["detail"]
    assert detail["decided_by"] == "tool_result" and detail["classified_parts"] > 1
    assert "strcpy" not in json.dumps(entry)


def test_a_completion_payload_is_still_target_content():
    """`complete(extra_user)` carries a caller's payload (strings, a local-assist context): judged
    by the size rule, as before."""
    parts = llm._payload_parts("s", [{"role": "user", "content": "x" * 9000}], target_tail=True)
    assert mg.classify_parts(parts)[0] is DataClass.ARTIFACT_BYTES


# =========================================================================== Part 2: OpenRouter
class FakeOpenRouter:
    """An OpenAI-compatible OpenRouter: chat completions with `usage.cost`, and the model's
    endpoint list. Records every request it receives."""

    def __init__(self, *, cost=0.0123, prices=None, endpoints_status=200, tool_call=False):
        self.requests = []
        self.cost = cost
        self.prices = prices if prices is not None else [
            {"prompt": "0.000003", "completion": "0.000015"},
            {"prompt": "0.000004", "completion": "0.00002", "input_cache_write": "0.0000045",
             "overrides": [{"min_prompt_tokens": 200000, "prompt": "0.000006"}]}]
        self.endpoints_status = endpoints_status
        self.tool_call = tool_call

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.method == "GET" and request.url.path.endswith("/endpoints"):
            if self.endpoints_status != 200:
                return httpx.Response(self.endpoints_status, json={"error": "no"})
            return httpx.Response(200, json={"data": {"id": "x", "endpoints": [
                {"provider_name": f"P{i}", "pricing": p} for i, p in enumerate(self.prices)]}})
        message = {"role": "assistant", "content": "Looked at it."}
        if self.tool_call:
            message = {"role": "assistant", "content": None, "tool_calls": [
                {"id": "call_1", "type": "function",
                 "function": {"name": "search_tools", "arguments": "{\"query\": \"x\"}"}}]}
        usage = {"prompt_tokens": 1200, "completion_tokens": 80, "total_tokens": 1280}
        if self.cost is not None:
            usage["cost"] = self.cost
        return httpx.Response(200, json={
            "id": "gen-1", "object": "chat.completion", "created": 0, "model": "m",
            "choices": [{"index": 0, "finish_reason": "stop", "message": message}],
            "usage": usage})

    def chats(self):
        return [r for r in self.requests if r.url.path.endswith("/chat/completions")]


def _openrouter(fake, monkeypatch, *, profile="frontier", ceiling=0.0, policy="zdr",
                model="anthropic/claude-sonnet-4.5"):
    _settings(llm_provider="openrouter", openrouter_model=model, openrouter_data_policy=policy,
              project_budget_usd=ceiling, operating_profile=profile)
    config.OPENROUTER_API_KEY = KEY
    return llm.OpenRouterLLM(transport=httpx.MockTransport(fake.handler))


async def _nothing(_t):
    return None


_TOOLS = [{"name": "search_tools", "description": "find tools",
           "input_schema": {"type": "object", "properties": {"query": {"type": "string"}}}}]


def test_auto_picks_openrouter_only_with_its_key_and_after_anthropic():
    s = Settings(llm_provider="auto")
    assert s.resolve_provider(False, False) == "local"
    assert s.resolve_provider(False, True) == "openrouter"
    assert s.resolve_provider(True, True) == "anthropic"
    assert Settings(llm_provider="auto", local_base_url="").resolve_provider(False) == "none"
    assert Settings(llm_provider="openrouter").resolve_provider(True, False) == "openrouter"


def test_the_configured_provider_builds_the_openrouter_client(restored):
    config.ANTHROPIC_API_KEY = ""
    config.OPENROUTER_API_KEY = ""
    _settings(llm_provider="auto")
    assert config.LLM_PROVIDER == "local"
    assert isinstance(llm.get_llm("openrouter"), llm.NoLLM)      # no key, no route
    config.OPENROUTER_API_KEY = KEY
    config._export()
    llm.reset()
    assert config.LLM_PROVIDER == "openrouter"
    client = llm.get_llm()
    assert isinstance(client, llm.OpenRouterLLM) and client.is_remote
    assert config.active_model() == "anthropic/claude-sonnet-4.5"


def test_a_turn_is_cloud_egress_with_the_data_policy_and_no_attribution(monkeypatch, ledger,
                                                                         restored):
    fake = FakeOpenRouter(tool_call=True)
    client = _openrouter(fake, monkeypatch)
    res = asyncio.run(client.run("system", [{"role": "user", "content": "hello"}], _TOOLS,
                                 _nothing))
    assert [c.name for c in res.tool_calls] == ["search_tools"]
    [chat] = fake.chats()
    assert chat.url.host == "openrouter.ai" and chat.url.path == "/api/v1/chat/completions"
    body = json.loads(chat.content)
    assert body["model"] == "anthropic/claude-sonnet-4.5"
    assert body["provider"] == {"data_collection": "deny", "zdr": True}
    assert body["max_tokens"] == config.MAX_TOKENS
    assert body["tools"][0]["type"] == "function"
    assert body["tools"][0]["function"]["name"] == "search_tools"
    assert chat.headers["authorization"] == f"Bearer {KEY}"
    for header in ("http-referer", "x-openrouter-title", "x-title", "x-openrouter-categories"):
        assert header not in chat.headers
    detail = mg.ledger()[0]["detail"]
    assert detail["provider"] == "openrouter" and detail["remote"] is True
    assert detail["destination"] == "openrouter.ai" and detail["off_host"] is True
    assert res.usage["reported_cost_usd"] == pytest.approx(0.0123)


@pytest.mark.parametrize("policy,expected", [
    ("deny_data_collection", {"data_collection": "deny"}),
    ("account_default", None),
])
def test_the_owner_can_relax_the_data_policy(monkeypatch, ledger, restored, policy, expected):
    fake = FakeOpenRouter()
    client = _openrouter(fake, monkeypatch, policy=policy)
    asyncio.run(client.complete("system", [], "a question"))
    body = json.loads(fake.chats()[0].content)
    assert body.get("provider") == expected


def test_an_unreadable_data_policy_is_the_strictest():
    from reforge.settings import FAIL_CLOSED_VALUES
    assert FAIL_CLOSED_VALUES["openrouter_data_policy"] == "zdr"
    assert llm_openrouter.data_preferences("bogus") == {"data_collection": "deny", "zdr": True}


@pytest.mark.parametrize("profile", ["local_only", "offline_deterministic"])
def test_local_only_refuses_openrouter_and_nothing_is_sent(monkeypatch, ledger, restored,
                                                            profile):
    fake = FakeOpenRouter()
    client = _openrouter(fake, monkeypatch, profile=profile)
    for call in (lambda: client.run("s", [{"role": "user", "content": "q"}], [], _nothing),
                 lambda: client.complete("s", [], "q"),
                 lambda: client.complete_json("s", "q")):
        with pytest.raises(EgressDenied):
            asyncio.run(call())
    assert fake.requests == []
    assert mg.classify_endpoint(llm_openrouter.BASE_URL, provider="openrouter").remote


def test_hybrid_lets_a_realistic_turn_reach_openrouter_and_refuses_decompilation(
        monkeypatch, ledger, restored):
    fake = FakeOpenRouter()
    client = _openrouter(fake, monkeypatch, profile="hybrid")
    asyncio.run(client.run(_cloud_system(), _realistic_history(), _TOOLS, _nothing))
    assert len(fake.chats()) == 1
    history = _realistic_history(extra_result=(
        "ghidra__decompile_function", _frame("ghidra__decompile_function", DECOMPILED)))
    with pytest.raises(EgressDenied):
        asyncio.run(client.run(_cloud_system(), history, _TOOLS, _nothing))
    assert len(fake.chats()) == 1


def test_the_key_never_leaves_through_the_api_and_lands_in_the_secrets_store(
        monkeypatch, ledger, restored, tmp_path):
    from fastapi.testclient import TestClient

    from reforge import redact, server

    monkeypatch.setattr(config, "SECRETS_FILE", tmp_path / "secrets.json")
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    monkeypatch.setattr(config, "SETTINGS_FILE", tmp_path / "settings.json", raising=False)
    with TestClient(server.app) as c:
        c.headers.update({"X-Reforge-Token": config.AUTH_TOKEN})
        r = c.post("/api/settings", json={"provider": "openrouter", "openrouter_api_key": KEY,
                                          "openrouter_model": "qwen/qwen3-30b-a3b",
                                          "persist": True})
        assert r.status_code == 200, r.text
        got = c.get("/api/settings")
    for resp in (r, got):
        assert KEY not in resp.text and KEY[-12:] not in resp.text
        body = resp.json()
        assert body["has_openrouter_key"] is True and body["openrouter_key_masked"]
        assert body["provider_resolved"] == "openrouter"
        assert body["openrouter_model"] == "qwen/qwen3-30b-a3b"
    settings_file = (tmp_path / "settings.json").read_text(encoding="utf-8")
    assert KEY not in settings_file and "openrouter_api_key" not in settings_file
    assert json.loads((tmp_path / "secrets.json").read_text())["openrouter_api_key"] == KEY
    assert KEY not in redact.redact(f"the key is {KEY}")
    assert KEY not in json.dumps([e for e in mg.ledger(500)] + [
        e for e in __import__("reforge.audit", fromlist=["read"]).read(limit=500)])


def test_the_key_comes_from_the_environment_first(tmp_path):
    import os
    import subprocess
    import sys
    from pathlib import Path

    # `auto` named: a fresh state directory migrates the legacy block, which says `local`.
    env = dict(os.environ, REFORGE_STATE_DIR=str(tmp_path), OPENROUTER_API_KEY=KEY,
               ANTHROPIC_API_KEY="", REFORGE_LLM_PROVIDER="auto", PYTHONPATH=str(Path(__file__).resolve().parent.parent))
    out = subprocess.run([sys.executable, "-c",
                          "from reforge import config; print(config.LLM_PROVIDER, "
                          "bool(config.OPENROUTER_API_KEY))"],
                         env=env, capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip().splitlines()[-1] == "openrouter True"


# --------------------------------------------------------------------------- prompt profile
def test_prompt_profile_follows_the_model_not_the_provider(restored):
    local_prompt = config.system_prompt("static", provider="local")
    full_prompt = config.system_prompt("static", provider="anthropic")
    _settings(prompt_profile="auto")
    assert agent._compact("local") and not agent._compact("openrouter")
    assert config.system_prompt("static", provider="openrouter") == full_prompt
    _settings(prompt_profile="compact")
    assert agent._compact("openrouter") and agent._compact("anthropic")
    assert config.system_prompt("static", provider="openrouter") == local_prompt
    _settings(prompt_profile="full")
    assert not agent._compact("local")
    assert config.system_prompt("static", provider="local") == full_prompt
    # Egress still follows the provider: a compact OpenRouter model is cloud egress.
    _settings(prompt_profile="compact")
    assert mg.classify_endpoint(llm_openrouter.BASE_URL, provider="openrouter").remote


def test_a_compact_profile_caps_the_tool_menu_for_a_cloud_provider(restored, monkeypatch):
    class Reg:
        def spec(self, q):
            return {"name": q, "description": q, "input_schema": {"type": "object"}}

    s = Session(name="menu")
    names = [f"ghidra__tool_{i}" for i in range(12)]
    s.note_tools(names)
    monkeypatch.setattr(agent, "_mcp_candidates",
                        lambda session, registry: {q: Reg().spec(q) for q in names})
    _settings(prompt_profile="auto")
    assert len(agent.exposed_mcp_tools(s, Reg(), provider="openrouter")) == 12
    _settings(prompt_profile="compact")
    assert len(agent.exposed_mcp_tools(s, Reg(), provider="openrouter")) <= config.LOCAL_MAX_TOOLS


# --------------------------------------------------------------------------- cost
def test_the_reported_cost_is_what_the_row_records(monkeypatch, ledger, restored):
    fake = FakeOpenRouter(cost=0.0421)
    client = _openrouter(fake, monkeypatch)
    s = Session(name="cost")
    meter = llm_cost.MeteredCall(s, llm=client, provider="openrouter",
                                 model=client._model, payload=["s", "q"])
    with meter:
        res = asyncio.run(client.run("s", [{"role": "user", "content": "q"}], [], _nothing))
        row = meter.settle(res.usage)
    assert row["estimated_cost_usd"] == pytest.approx(0.0421)
    assert row["cost_note"] == llm_cost.COST_PROVIDER_REPORTED
    assert row["egress"] == "cloud" and row["endpoint_host"] == "openrouter.ai"
    assert row["provider"] == "openrouter" and row["model"] == "anthropic/claude-sonnet-4.5"
    row["call_id"] = "c" * 32
    assert llm_cost.journal_row(row) is not None          # survives the journal
    assert fake.requests and not [r for r in fake.requests if r.method == "GET"]   # no ceiling


def test_with_a_ceiling_the_call_is_bounded_by_the_highest_published_price(monkeypatch, ledger,
                                                                           restored):
    fake = FakeOpenRouter()
    client = _openrouter(fake, monkeypatch, ceiling=5.0)
    s = Session(name="bounded")
    meter = llm_cost.MeteredCall(s, llm=client, provider="openrouter", model=client._model,
                                 payload=["s", "q"])
    asyncio.run(meter.prepare())
    [lookup] = [r for r in fake.requests if r.method == "GET"]
    assert lookup.url.path == "/api/v1/models/anthropic/claude-sonnet-4.5/endpoints"
    assert lookup.headers["authorization"] == f"Bearer {KEY}" and not lookup.content
    price = llm_openrouter.cached_price(client._model)
    # The highest over both endpoints and the long-context override; cache writes count as input.
    assert price["input"] == pytest.approx(6.0) and price["output"] == pytest.approx(20.0)
    assert price["prompt_max"] == pytest.approx(6.0)
    with meter:
        expected = ((llm_cost.request_bytes(["s", "q"]) + llm_cost._FRAMING_TOKENS) * 6.0
                    + config.MAX_TOKENS * 20.0) / 1e6
        assert meter.bound == pytest.approx(expected)
        res = asyncio.run(client.run("s", [{"role": "user", "content": "q"}], [], _nothing))
        meter.settle(res.usage)
    body = json.loads(fake.chats()[0].content)
    assert body["provider"]["max_price"] == {"prompt": pytest.approx(6.0),
                                             "completion": pytest.approx(20.0)}
    assert body["provider"]["zdr"] is True
    assert any(e["detail"].get("purpose") == "price_lookup" for e in mg.ledger())
    # Fetched once: a second call reads the cache.
    asyncio.run(llm_cost.MeteredCall(s, llm=client, provider="openrouter", model=client._model,
                                     payload=["s"]).prepare())
    assert len([r for r in fake.requests if r.method == "GET"]) == 1


@pytest.mark.parametrize("fake", [FakeOpenRouter(endpoints_status=404),
                                  FakeOpenRouter(prices=[{"prompt": "-1", "completion": "-1"}])])
def test_an_unknown_price_under_a_ceiling_is_refused_before_sending(monkeypatch, ledger, restored,
                                                                    fake):
    client = _openrouter(fake, monkeypatch, ceiling=5.0)
    s = Session(name="unpriced")
    meter = llm_cost.MeteredCall(s, llm=client, provider="openrouter", model=client._model,
                                 payload=["s", "q"])
    asyncio.run(meter.prepare())
    with pytest.raises(mg.BudgetExceeded) as exc:
        meter.open()
    assert exc.value.next_call is None
    assert fake.chats() == []


def test_the_price_lookup_obeys_the_profile(monkeypatch, ledger, restored):
    fake = FakeOpenRouter()
    client = _openrouter(fake, monkeypatch, ceiling=5.0, profile="local_only")
    assert asyncio.run(client.ensure_price()) is None
    assert fake.requests == []
    assert any(e["action"] == "llm.egress_denied" and e["detail"]["purpose"] == "price_lookup"
               for e in mg.ledger())


def test_a_model_id_that_is_not_author_slug_is_never_put_in_a_url(monkeypatch, ledger, restored):
    fake = FakeOpenRouter()
    client = _openrouter(fake, monkeypatch, ceiling=5.0, model="../../admin?x=1")
    assert asyncio.run(client.ensure_price()) is None
    assert fake.requests == []


def test_without_a_reported_cost_the_tokens_are_priced_from_the_cache(monkeypatch, restored):
    llm_openrouter._PRICES["a/b"] = (__import__("time").monotonic(),
                                     {"input": 2.0, "output": 10.0, "prompt_max": 2.0,
                                      "completion_max": 10.0, "request": 0.0})
    row = llm_cost.usage_entry("openrouter", "a/b", {"input_tokens": 1000, "output_tokens": 100})
    assert row["estimated_cost_usd"] == pytest.approx(0.003)
    assert row["cost_note"] == llm_cost.COST_PROVIDER_PRICES
    row = llm_cost.usage_entry("openrouter", "c/d", {"input_tokens": 1000})
    assert row["estimated_cost_usd"] is None and row["cost_note"] == llm_cost.COST_UNPRICED


# =========================================================================== Part 3: step limits
def test_step_limit_settings_validate():
    assert Settings(max_agent_steps=0).max_agent_steps == 0
    assert Settings().team_role_max_steps is None
    assert Settings(team_role_max_steps=0).team_role_max_steps == 0
    for bad in ({"max_agent_steps": -1}, {"team_role_max_steps": -1}):
        with pytest.raises(ValidationError):
            Settings(**bad)
    assert config.step_limit_text(0) == "none" and config.step_limit_text(40) == "40"


def test_runtime_minus_one_puts_the_role_limit_back_to_unset(restored):
    config.apply_runtime(team_role_max_steps=7, max_agent_steps=0)
    assert config.TEAM_ROLE_MAX_STEPS == 7 and config.MAX_AGENT_STEPS == 0
    config.apply_runtime(team_role_max_steps=-1)
    assert config.TEAM_ROLE_MAX_STEPS is None


def test_the_team_override(restored):
    role = {"max_steps": 30}
    _settings()
    assert team.role_step_limit(role, {"max_steps": 40}) == 30
    assert team.role_step_limit(role, {"max_steps": 10}) == 10         # capped by the lead
    assert team.role_step_limit(role, {"max_steps": 0}) == 30          # lead unlimited
    assert team.role_step_limit({}, {"max_steps": 40}) == team._MAX_STEPS_DEFAULT
    _settings(team_role_max_steps=12)
    assert team.role_step_limit(role, {"max_steps": 40}) == 12         # overrides front matter
    _settings(team_role_max_steps=0)
    assert team.role_step_limit(role, {"max_steps": 40}) == 0          # no limit


def test_the_loop_counts_without_a_limit():
    assert list(agent._steps(3)) == [1, 2, 3]
    it = agent._steps(0)
    assert [next(it) for _ in range(1000)][-1] == 1000
    assert agent._step_label(12, 0) == "12" and agent._step_label(12, 40) == "12/40"


class _Registry:
    def always_on(self):
        return []

    def all_qualified(self):
        return []

    def search(self, *a, **k):
        return []

    def search_by_phase(self, *a, **k):
        return []

    def qualified_for(self, name):
        return name

    def spec(self, q):
        raise KeyError(q)

    def describe(self, qs):
        return ""


class _NeverStops:
    """A model that never finishes. `same`: it repeats one call (only the stall guard ends it);
    otherwise every call is new (only the budget ends it)."""
    available = True

    def __init__(self, same):
        self.same = same
        self.calls = 0

    async def run(self, system, messages, tools, delta):
        from reforge.llm import ToolCall, TurnResult
        self.calls += 1
        query = "the same sink" if self.same else f"sink {self.calls}"
        return TurnResult(tool_calls=[ToolCall(f"c{self.calls}", "search_tools",
                                               {"query": query})],
                          usage={"input_tokens": 20_000, "output_tokens": 1_000})


def _unlimited_turn(monkeypatch, tmp_path, fake, ceiling):
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    monkeypatch.setattr(config, "LLM_PROVIDER", "anthropic")
    monkeypatch.setattr(config, "ANTHROPIC_MODEL", "claude-sonnet-4-5")
    monkeypatch.setattr(config, "PROJECT_BUDGET_USD", ceiling)
    monkeypatch.setattr(config, "MAX_TOKENS", 4096)
    monkeypatch.setattr(config, "MAX_AGENT_STEPS", 0)
    monkeypatch.setattr(config, "OPERATING_PROFILE", "frontier")
    monkeypatch.setattr(agent, "get_llm", lambda route=None: fake)
    s = Session(name="unlimited")
    asyncio.run(asyncio.wait_for(agent.run_turn(s, host=None, registry=_Registry(),
                                                user_text="Assess the login",
                                                agent_mode="single"), timeout=60))
    events = []
    while not s.events.empty():
        events.append(s.events.get_nowait())
    return s, events


def test_an_unlimited_run_is_ended_by_the_stall_guard(monkeypatch, tmp_path, restored):
    fake = _NeverStops(same=True)
    s, events = _unlimited_turn(monkeypatch, tmp_path, fake, ceiling=0.0)
    assert fake.calls <= config.LOOP_STALL_LIMIT + config.REPEAT_CALL_LIMIT + 2
    text = " ".join(str(e.get("text", "")) for e in events)
    assert "repetitive loop" in text and "step limit" not in text
    assert s.agent_runs[-1]["step_limit"] == 0


def test_an_unlimited_run_is_ended_by_the_budget(monkeypatch, tmp_path, restored):
    fake = _NeverStops(same=False)
    s, events = _unlimited_turn(monkeypatch, tmp_path, fake, ceiling=0.25)
    assert fake.calls == 2
    assert [e for e in events if e["kind"] == "budget_exceeded"]


def test_the_step_limit_round_trips_through_the_api(monkeypatch, ledger, restored, tmp_path):
    from fastapi.testclient import TestClient

    from reforge import server

    with TestClient(server.app) as c:
        c.headers.update({"X-Reforge-Token": config.AUTH_TOKEN})
        r = c.post("/api/settings", json={"max_agent_steps": 0, "team_role_max_steps": 9})
        assert r.status_code == 200, r.text
        got = c.get("/api/settings").json()
        assert got["max_agent_steps"] == 0 and got["team_role_max_steps"] == 9
        assert config.MAX_AGENT_STEPS == 0
        got = c.post("/api/settings", json={"team_role_max_steps": -1}).json()
        assert got["team_role_max_steps"] is None
        assert c.post("/api/settings", json={"max_agent_steps": -5}).status_code == 400


def test_a_team_install_without_a_step_limit_is_warned(caplog):
    with caplog.at_level(logging.WARNING, logger="reforge.settings"):
        Settings(deployment_profile="team", max_agent_steps=0)
    assert any("no step limit" in r.getMessage() and "set one" in r.getMessage()
               for r in caplog.records)


def test_the_report_records_each_runs_step_limit():
    from reforge import report_pt
    s = Session(name="rep")
    s.agent_runs = [{"ts": 1.0, "mode": "single", "servers": [], "step_limit": 0},
                    {"ts": 2.0, "mode": "single", "servers": [], "step_limit": 40},
                    {"ts": 0.5, "mode": "single", "servers": []}]
    s.role_reports = [{"role": "static", "step_limit": 30}, {"role": "static", "step_limit": 30}]
    limits = report_pt.reproducibility(s)["step_limits"]
    assert limits == ["single: none (1 run), 40 (1 run)", "static: 30 (2 runs)"]
    assert any("Step limit per run" in line and "none" in line
               for line in report_pt._reproducibility_section(s))
