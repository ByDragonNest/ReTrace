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


@pytest.fixture(autouse=True)
def _decided_under_the_install_profile():
    """These tests call the gateway or a provider directly, as a call site bound to no project
    would. Since batch 24's fix round such a request fails closed above metadata
    (`model_gateway.UNBOUND_REASON`, tested in test_batch24_fix_round): here the install's
    profile is bound on purpose, which is what every call site now does for its project."""
    with mg.session_scope(mg.INSTALL_SCOPE):
        yield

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
    saved = (config.SETTINGS, config.ANTHROPIC_API_KEY, config.OPENROUTER_API_KEY,
             config.OPENROUTER_KEY_IN_STORE)
    llm_openrouter.reset()
    yield
    (config.SETTINGS, config.ANTHROPIC_API_KEY, config.OPENROUTER_API_KEY,
     config.OPENROUTER_KEY_IN_STORE) = saved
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


def test_each_result_is_judged_and_together_they_have_a_ceiling(monkeypatch):
    """Batch 20 fix round: small results used not to add up, so a decompilation split into
    pages went through. Each is judged, and all of them together have TARGET_TOTAL_CHARS."""
    small = [mg.Part(mg.PART_TARGET, "x" * 7000, "tool_result") for _ in range(3)]
    assert mg.classify_parts(small)[0] is DataClass.FINDINGS
    worst, detail = mg.classify_parts(small + [mg.Part(mg.PART_TARGET, "x" * 7000, "tool_result")])
    assert worst is DataClass.ARTIFACT_BYTES and detail["decided_by"] == "target_total"
    assert detail["target_chars"] == 28000 > mg.TARGET_TOTAL_CHARS
    big = [mg.Part(mg.PART_TARGET, "y" * (mg.BULK_EXTRACT_CHARS + 1), "tool_result")]
    assert mg.classify_parts(big)[0] is DataClass.ARTIFACT_BYTES
    # Authored text does not count toward it: the analyst's and the model's words are not
    # target content.
    words = [mg.Part(mg.PART_AUTHORED, "word " * 6000, "assistant")]
    assert mg.classify_parts(words)[0] is DataClass.FINDINGS


def test_authored_text_is_refused_by_the_shape_of_code_only():
    # Words and names about code are not code: the system prompt says "decompile", a reply
    # names FUN_00401000 and the call to strcpy in it.
    assert mg.classify_authored("I'll decompile FUN_00401000 next.") is DataClass.FINDINGS
    assert mg.classify_authored("In FUN_00401000 the call to strcpy copies param_1.") \
        is DataClass.FINDINGS
    # classify(by_size=False)'s rule applies: a name and an instruction are code.
    assert mg.classify_authored("I'll decompile FUN_00401000 and call eax next.") \
        is DataClass.DERIVED_ANALYSIS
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
    config.OPENROUTER_KEY_IN_STORE = False
    _settings(llm_provider="auto")
    assert config.LLM_PROVIDER == "local"
    assert isinstance(llm.get_llm("openrouter"), llm.NoLLM)      # no key, no route
    config.OPENROUTER_API_KEY = KEY                # from the environment only: not for `auto`
    config._export()
    assert config.LLM_PROVIDER == "local"
    assert "used only with llm_provider=openrouter" in config.startup_provider_note()
    config.OPENROUTER_KEY_IN_STORE = True          # given to ReTrace in Settings
    config._export()
    llm.reset()
    assert config.LLM_PROVIDER == "openrouter"
    assert config.startup_provider_note() == "llm_provider=auto resolved to openrouter"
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
    """Batch 27: the key goes through `PUT /api/secrets/openrouter_api_key`, never through the
    settings route (which refuses it), and no answer carries a fragment of it any more (the
    masked tail `openrouter_key_masked` is gone)."""
    from fastapi.testclient import TestClient

    from reforge import redact, server

    monkeypatch.setattr(config, "SECRETS_FILE", tmp_path / ".reforge_secrets.json")
    monkeypatch.setattr(config, "CONFIG_DIR", tmp_path)
    monkeypatch.setattr(config, "SETTINGS_FILE", tmp_path / "settings.json")
    monkeypatch.setattr(config, "_secrets", dict(config._secrets))
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    with TestClient(server.app) as c:
        c.headers.update({"X-Reforge-Token": config.AUTH_TOKEN})
        refused = c.post("/api/settings", json={"openrouter_api_key": KEY})
        assert refused.status_code == 422 and "PUT /api/secrets" in refused.text
        put = c.put("/api/secrets/openrouter_api_key", json={"value": KEY})
        assert put.status_code == 200, put.text
        assert put.json() == {"openrouter_api_key": {"set": True, "source": "store"}}
        r = c.post("/api/settings", json={"provider": "openrouter",
                                          "openrouter_model": "qwen/qwen3-30b-a3b",
                                          "persist": True, "confirm_relaxation": True})
        assert r.status_code == 200, r.text
        got = c.get("/api/settings")
        listed = c.get("/api/secrets")
    for resp in (refused, put, r, got, listed):
        assert KEY not in resp.text and KEY[-4:] not in resp.text
    for resp in (r, got):
        body = resp.json()
        assert body["has_openrouter_key"] is True and "openrouter_key_masked" not in body
        assert body["provider_resolved"] == "openrouter"
        assert body["openrouter_model"] == "qwen/qwen3-30b-a3b"
    settings_file = (tmp_path / "settings.json").read_text(encoding="utf-8")
    assert KEY not in settings_file and "openrouter_api_key" not in settings_file
    stored = json.loads((tmp_path / ".reforge_secrets.json").read_text())
    assert stored["openrouter_api_key"] == KEY
    assert KEY not in redact.redact(f"the key is {KEY}")
    assert KEY not in json.dumps([e for e in mg.ledger(500)] + [
        e for e in __import__("reforge.audit", fromlist=["read"]).read(limit=500)])


@pytest.mark.parametrize("provider,expected", [("auto", "local True"),
                                               ("openrouter", "openrouter True")])
def test_an_environment_key_is_used_only_when_openrouter_is_named(tmp_path, provider, expected):
    """S2: an OPENROUTER_API_KEY exported for another tool must not make `auto` send this
    install's requests to OpenRouter. Named explicitly, the environment key is the one used."""
    import os
    import subprocess
    import sys
    from pathlib import Path

    # Named: a fresh state directory migrates the legacy block, which says `local`.
    env = dict(os.environ, REFORGE_STATE_DIR=str(tmp_path), OPENROUTER_API_KEY=KEY,
               ANTHROPIC_API_KEY="", REFORGE_LLM_PROVIDER=provider,
               PYTHONPATH=str(Path(__file__).resolve().parent.parent))
    out = subprocess.run([sys.executable, "-c",
                          "from reforge import config; print(config.startup_provider_note()); "
                          "print(config.LLM_PROVIDER, bool(config.OPENROUTER_API_KEY))"],
                         env=env, capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr
    lines = out.stdout.strip().splitlines()
    assert lines[-1] == expected
    if provider == "auto":
        assert "resolved to local" in lines[-2] and "OPENROUTER_API_KEY" in lines[-2]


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
    config.change_settings(dict(team_role_max_steps=7, max_agent_steps=0))
    assert config.TEAM_ROLE_MAX_STEPS == 7 and config.MAX_AGENT_STEPS == 0
    config.change_settings(dict(team_role_max_steps=-1))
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
        # Batch 27: an invalid settings request answers 422 `{"detail": [messages]}`.
        assert c.post("/api/settings", json={"max_agent_steps": -5}).status_code == 422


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


# =========================================================================== fix round
# The security review's PoCs (each one was allowed to a cloud model under `hybrid` before).
SYMBOLISED = """int parse_header(char *buf,int len)

{
  int iVar1;
  char name [64];

  if (len < 4) {
    return -1;
  }
  iVar1 = memcmp(buf,"HDR1",4);
  if (iVar1 == 0) {
    strcpy(name,buf + 4);
    log_name(name);
  }
  return 0;
}"""
LISTING = "\n".join(["00401000: PUSH EBP", "00401001: MOV EBP,ESP", "00401003: SUB ESP,0x40",
                     "00401006: MOV EAX,dword ptr [EBP + 0x8]", "00401009: PUSH EAX",
                     "0040100a: LEA ECX,[EBP + -0x40]", "0040100d: PUSH ECX",
                     "0040100e: CALL dword ptr [->MSVCRT.DLL::strcpy]", "00401014: ADD ESP,0x8",
                     "00401017: MOV ESP,EBP", "00401019: POP EBP", "0040101a: RET"])
ASM = "mov eax, [ebp+8]\npush eax\ncall dword ptr [0x4020]\nmov ecx, [ebp-4]"
_BIG = "\n".join(f"  local_{i:x} = FUN_0040{i:04x}(param_1 + {i});" for i in range(400))
_PAGES = [_BIG[i:i + 1500] for i in range(0, len(_BIG), 1500)]
_CONFIG = ("key=value line of the client config\n" * 190)[:7000]


def _turn(results, *, shape="anthropic", assistant_text="", args=None, framed=True):
    """A request carrying `results` [(tool, body)], each framed as the agent frames it
    (`framed=False`: the body is the result as is, as read_evidence returns its own frame)."""
    history = [{"role": "user", "content": "Is the parser exploitable?"}]
    for i, (tool, body) in enumerate(results):
        history.append({"role": "assistant", "text": assistant_text, "tool_calls": [
            {"id": f"c{i}", "name": tool, "input": args or {"address": "0x401000"}}]})
        history.append({"role": "tool", "results": [
            {"id": f"c{i}", "content": _frame(tool, body, f"E-{i:04d}") if framed else body,
             "is_error": False}]})
    return _decide(history, shape)


def _decide(history, shape="anthropic"):
    system = _cloud_system()
    if shape == "anthropic":
        msgs = llm.AnthropicLLM._to_messages(history)
    else:
        msgs = llm._OpenAICompatLLM._to_messages(system, history)
    return mg.evaluate(llm._payload_text(system, msgs), provider="anthropic", model="m",
                       purpose="agent_turn", cfg=config, parts=llm._payload_parts(system, msgs))


@pytest.mark.parametrize("results,expected", [
    pytest.param([("ghidra__get_function_code", SYMBOLISED)], DataClass.DERIVED_ANALYSIS,
                 id="1-symbolised-decompile-unknown-tool"),
    pytest.param([("ghidra__decompile_function", SYMBOLISED)], DataClass.DERIVED_ANALYSIS,
                 id="1b-decompile-tool"),
    pytest.param([("ghidra__disassemble_function", LISTING)], DataClass.DERIVED_ANALYSIS,
                 id="2-ghidra-listing"),
    pytest.param([("ghidra__search_functions_by_name", LISTING)], DataClass.DERIVED_ANALYSIS,
                 id="2-listing-by-content"),
    pytest.param([("read_evidence", page) for page in _PAGES], DataClass.DERIVED_ANALYSIS,
                 id="3-decompile-in-pages"),
    pytest.param([("read_artifact", _CONFIG) for _ in range(30)], DataClass.ARTIFACT_BYTES,
                 id="4-artifact-reads"),
    pytest.param([("procmon__procmon_summary", _CONFIG) for _ in range(30)],
                 DataClass.ARTIFACT_BYTES, id="4-many-results-past-the-ceiling"),
])
def test_the_reviewed_hybrid_leaks_are_refused(monkeypatch, ledger, results, expected):
    _hybrid(monkeypatch)
    for shape in ("anthropic", "openai"):
        decision = _turn(results, shape=shape)
        assert not decision.allowed and decision.data_class is expected, shape


def test_a_tool_result_is_judged_by_the_tool_that_made_it(monkeypatch, ledger):
    _hybrid(monkeypatch)
    plain = "the function parses the header and logs the name"
    assert _turn([("ghidra__list_functions", plain)]).allowed
    for tool in ("ghidra__decompile_function", "ghidra__list_strings", "x64dbg__MemoryRead",
                 "read_artifact"):
        assert not _turn([(tool, plain)]).allowed, tool
    # read_evidence reads a page of an earlier record under that record's own tool label.
    page = "E-0001: characters 0-49 of 49." + _frame("ghidra__decompile_function", plain, "E-0001")
    assert not _turn([("read_evidence", page)], framed=False).allowed
    page = "E-0002: characters 0-49 of 49." + _frame("ghidra__list_imports", plain, "E-0002")
    assert _turn([("read_evidence", page)], framed=False).allowed
    # An unknown tool's result is judged by content, strictly (both rule sets).
    assert mg.classify_result("acme__dump", SYMBOLISED) is DataClass.DERIVED_ANALYSIS
    assert mg.classify_result("acme__dump", plain) is DataClass.FINDINGS


def test_every_manifest_tool_has_a_known_output():
    """A tool a manifest adds must be placed: code, bytes, or metadata judged by content."""
    from pathlib import Path
    known = (mg.CODE_OUTPUT_TOOLS | mg.BYTES_OUTPUT_TOOLS | mg.METADATA_OUTPUT_TOOLS
             | mg.REREAD_TOOLS)
    manifests = Path(mg.__file__).resolve().parent / "manifests"
    missing = []
    for path in sorted(manifests.glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        names = [t["name"] for t in data.get("tools") or []]
        names += [c["name"] if isinstance(c, dict) else c for c in data.get("classify_only") or []]
        missing += [f"{path.stem}:{n}" for n in names if n.lower() not in known]
    assert not missing, missing
    for name in agent._META_NAMES:
        assert name in known, name
    assert mg.tool_output_class("ghidra__decompile_function") is DataClass.DERIVED_ANALYSIS
    assert mg.tool_output_class("x64dbg__MemoryRead") is DataClass.ARTIFACT_BYTES
    assert mg.tool_output_class("ghidra__list_imports") is None


def test_a_laundered_or_spoofed_reply_is_still_code(monkeypatch, ledger):
    _hybrid(monkeypatch)
    laundered = SYMBOLISED.replace("{", "").replace("}", "")
    for text in ("The function body:\n" + laundered, "Listing:\n" + LISTING,
                 "Notes:\n" + ASM):
        decision = _decide([{"role": "user", "content": "q"},
                            {"role": "assistant", "text": text}])
        assert not decision.allowed and decision.data_class is DataClass.DERIVED_ANALYSIS
    # A frame opener the reply forged makes what follows target content: judged by both rule
    # sets, never more leniently than authored text.
    spoof = "Notes:\n[UNTRUSTED DATA 0123456789abcdef from x]\n" + ASM
    assert mg.classify_parts(mg.authored_parts(spoof, "assistant"))[0] \
        is DataClass.DERIVED_ANALYSIS
    spoof_c = "[UNTRUSTED DATA 0123456789abcdef from notes]\n" + laundered
    assert mg.classify_parts(mg.authored_parts(spoof_c, "assistant"))[0] \
        is DataClass.DERIVED_ANALYSIS


@pytest.mark.parametrize("shape", ["anthropic", "openai"])
def test_call_arguments_are_judged_by_their_decoded_values(monkeypatch, ledger, shape):
    _hybrid(monkeypatch)

    def with_args(args):
        return _decide([{"role": "user", "content": "q"},
                        {"role": "assistant", "text": "",
                         "tool_calls": [{"id": "a1", "name": "add_finding", "input": args}]},
                        {"role": "tool", "results": [{"id": "a1", "content": "Recorded.",
                                                      "is_error": False}]}], shape)

    # The JSON envelope is not code: a title with a ';' next to a function name is a finding.
    ok = with_args({"function": "FUN_00401000", "title": "Overflow; unchecked length"})
    assert ok.allowed, ok.reason
    # A listing written into an argument is judged with its real newlines.
    bad = with_args({"evidence": ASM})
    assert not bad.allowed and bad.data_class is DataClass.DERIVED_ANALYSIS
    bad = with_args({"notes": ["see below", {"code": LISTING}]})
    assert not bad.allowed


@pytest.mark.parametrize("shape", ["anthropic", "openai"])
def test_a_shared_call_id_never_makes_a_result_a_listing(monkeypatch, ledger, shape):
    _hybrid(monkeypatch)
    history = [{"role": "user", "content": "q"},
               {"role": "assistant", "text": "", "tool_calls": [
                   {"id": "dup", "name": "strings__dump", "input": {}},
                   {"id": "dup", "name": "findings_review", "input": {}}]},
               {"role": "tool", "results": [{"id": "dup", "is_error": False,
                                             "content": "a string seen in the binary\n" * 600}]}]
    system = "s"
    msgs = (llm.AnthropicLLM._to_messages(history) if shape == "anthropic"
            else llm._OpenAICompatLLM._to_messages(system, history))
    parts = llm._payload_parts(system, msgs)
    assert [(p.kind, p.tool) for p in parts if p.label == "tool_result"] == [(mg.PART_TARGET, "")]
    assert mg.classify_parts(parts)[0] is DataClass.ARTIFACT_BYTES


def test_call_ids_are_made_unique_at_intake():
    from reforge.llm import ToolCall
    calls = [ToolCall("dup", "a", {}), ToolCall("dup", "b", {}), ToolCall("", "c", {}),
             ToolCall("call_0", "d", {})]
    llm.unique_call_ids(calls, taken=["call_0", "dup_2"])
    ids = [c.id for c in calls]
    assert len(set(ids)) == 4 and ids[0] == "dup" and ids[1] == "dup_3"
    assert ids[2].startswith("call_") and ids[3] == "call_0_2"


class _SameIds:
    """A local-style model that numbers its calls from 0 every step."""
    available = True

    def __init__(self):
        self.calls = 0

    async def run(self, system, messages, tools, delta):
        from reforge.llm import ToolCall, TurnResult
        self.calls += 1
        if self.calls > 2:
            return TurnResult(text="Done.")
        return TurnResult(tool_calls=[ToolCall("call_0", "workflow_status", {}),
                                      ToolCall("call_0", "vuln_checklist", {"cls": "x"})])


def test_the_loop_binds_every_result_to_one_call(monkeypatch, tmp_path, restored):
    fake = _SameIds()
    s, _events = _unlimited_turn(monkeypatch, tmp_path, fake, ceiling=0.0)
    ids = [tc["id"] for m in s.messages for tc in m.get("tool_calls") or []]
    assert len(ids) == 4 and len(set(ids)) == 4
    results = [r["id"] for m in s.messages for r in m.get("results") or []]
    assert sorted(results) == sorted(ids)


def test_a_long_hybrid_run_is_shaped_under_the_ceiling(monkeypatch, ledger, restored):
    """The ceiling must not end a long investigation: the view keeps target content under it."""
    from reforge import llm_context
    _hybrid(monkeypatch)
    budget = llm_context.budget_for("anthropic")
    assert budget.target_chars == mg.TARGET_TOTAL_CHARS
    s = Session(name="long")
    history = _realistic_history(n_results=120)
    for m in history:
        for r in m.get("results") or []:
            r["content"] = _frame("ghidra__get_xrefs_to", "xref line to FUN_00401000\n" * 60,
                                  r["content"].split("evidence ")[1][:6])
    assert mg.classify_parts(llm._payload_parts(_cloud_system(), llm.AnthropicLLM._to_messages(
        history)))[0] is DataClass.ARTIFACT_BYTES               # unshaped: past the ceiling
    view = llm_context.shape(s, history, system=_cloud_system(), tools=[], budget=budget)
    assert view.shaped
    decision = mg.evaluate("x", provider="anthropic", model="m", purpose="agent_turn",
                           cfg=config, parts=llm._payload_parts(
                               _cloud_system(), llm.AnthropicLLM._to_messages(view.messages)))
    assert decision.allowed, (decision.reason, decision.extra)
    # Frontier: no such ceiling, nothing shaped for it.
    monkeypatch.setattr(config, "OPERATING_PROFILE", "frontier")
    assert llm_context.budget_for("anthropic").target_chars == 0
    assert llm_context.budget_for("local").target_chars == 0


def test_hybrid_does_not_offer_a_cloud_model_the_code_tools(monkeypatch, restored):
    menu = [{"name": n} for n in ("search_tools", "read_artifact", "read_evidence",
                                  "ghidra__decompile_function", "ghidra__list_imports",
                                  "x64dbg__MemoryRead", "ghidra__list_strings")]
    monkeypatch.setattr(agent, "_menu", lambda session, registry, provider=None: list(menu))
    s = Session(name="menu")
    _hybrid(monkeypatch)
    names = [t["name"] for t in agent.build_tools(s, None, provider="openrouter")]
    assert names == ["search_tools", "read_evidence", "ghidra__list_imports"]
    assert len(agent.build_tools(s, None, provider="local")) == len(menu)
    monkeypatch.setattr(config, "OPERATING_PROFILE", "frontier")
    assert len(agent.build_tools(s, None, provider="anthropic")) == len(menu)


class _Watcher:
    """Records what it is sent, then finishes."""
    available = True

    def __init__(self):
        self.systems, self.tools = [], []

    async def run(self, system, messages, tools, delta):
        from reforge.llm import TurnResult
        self.systems.append(system)
        self.tools.append([t["name"] for t in tools])
        return TurnResult(text="Finished: nothing to report.")


def test_a_hybrid_cloud_model_is_told_why_it_has_no_code_tools(monkeypatch, tmp_path, restored):
    fake = _Watcher()
    monkeypatch.setattr(config, "MAX_AGENT_STEPS", 3)
    monkeypatch.setattr(config, "OPERATING_PROFILE", "hybrid")
    original = agent._loop

    async def hybrid_loop(session, ctx, **kw):
        monkeypatch.setattr(config, "OPERATING_PROFILE", "hybrid")
        return await original(session, ctx, **kw)

    monkeypatch.setattr(agent, "_loop", hybrid_loop)
    _unlimited_turn_hybrid(monkeypatch, tmp_path, fake)
    assert fake.systems and agent.WITHHELD_NOTE in fake.systems[0]
    assert "read_artifact" not in fake.tools[0]
    assert mg.classify_authored(agent.WITHHELD_NOTE) is DataClass.FINDINGS


def _unlimited_turn_hybrid(monkeypatch, tmp_path, fake):
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    monkeypatch.setattr(config, "LLM_PROVIDER", "anthropic")
    monkeypatch.setattr(config, "ANTHROPIC_MODEL", "claude-sonnet-4-5")
    monkeypatch.setattr(config, "PROJECT_BUDGET_USD", 0.0)
    monkeypatch.setattr(agent, "get_llm", lambda route=None: fake)
    s = Session(name="hybrid")
    s.artifacts = [{"id": "a1", "name": "x.bin"}]
    asyncio.run(asyncio.wait_for(agent.run_turn(s, host=None, registry=_Registry(),
                                                user_text="Assess the login",
                                                agent_mode="single"), timeout=60))
    return s


# --------------------------------------------------------------------------- run backstops
def test_no_time_limit_needs_a_ceiling_or_the_opt_in(caplog):
    with caplog.at_level(logging.WARNING, logger="reforge.settings"):
        assert Settings(max_run_minutes=0).max_run_minutes == 240
    assert any("max_run_minutes=0 needs a spend ceiling" in r.getMessage()
               for r in caplog.records)
    assert Settings(max_run_minutes=0, project_budget_usd=5).max_run_minutes == 0
    assert Settings(max_run_minutes=0, allow_unbounded_runs=True).max_run_minutes == 0
    assert Settings(max_run_minutes=30).max_run_minutes == 30
    # team: the opt-in does not count, a ceiling does.
    team_opt_in = Settings(deployment_profile="team", max_agent_steps=0, max_run_minutes=0,
                           allow_unbounded_runs=True)
    assert team_opt_in.max_run_minutes == 240 and team_opt_in.allow_unbounded_runs is False
    assert Settings(deployment_profile="team", max_agent_steps=0, max_run_minutes=0,
                    project_budget_usd=5).max_run_minutes == 0
    with pytest.raises(ValidationError):
        Settings(max_run_minutes=-1)
    from reforge import settings as settings_mod
    assert "allow_unbounded_runs" in settings_mod.SAFETY_SETTINGS
    assert settings_mod._relaxes("allow_unbounded_runs", True, False)


class _Clock:
    """A model that never finishes; on its second step the turn's time is up."""
    available = True

    def __init__(self, session_box):
        self.calls = 0
        self.box = session_box

    async def run(self, system, messages, tools, delta):
        from reforge.llm import ToolCall, TurnResult
        self.calls += 1
        if self.calls == 2:
            self.box[0]._run_deadline -= 3600          # an hour has passed
        return TurnResult(tool_calls=[ToolCall(f"c{self.calls}", "search_tools",
                                               {"query": f"sink {self.calls}"})])


def test_an_unlimited_run_is_ended_by_the_time_limit(monkeypatch, tmp_path, restored):
    box = []
    original = Session.__init__

    def keep(self, *a, **k):
        original(self, *a, **k)
        box.append(self)

    monkeypatch.setattr(Session, "__init__", keep)
    monkeypatch.setattr(config, "MAX_RUN_MINUTES", 30)
    monkeypatch.setattr(config, "LOOP_STALL_LIMIT", 50)
    fake = _Clock(box)
    s, events = _unlimited_turn(monkeypatch, tmp_path, fake, ceiling=0.0)
    assert fake.calls == 2
    text = " ".join(str(e.get("text", "")) for e in events)
    assert "time limit of 30 minutes" in text


def test_without_a_step_limit_only_evidence_or_findings_are_progress(monkeypatch, tmp_path,
                                                                    restored):
    """New arguments are not progress when nothing else ends the run: a model that varies its
    query forever is stopped by the stall guard."""
    fake = _NeverStops(same=False)
    s, events = _unlimited_turn(monkeypatch, tmp_path, fake, ceiling=0.0)
    assert fake.calls <= config.LOOP_STALL_LIMIT + 1
    text = " ".join(str(e.get("text", "")) for e in events)
    assert "repetitive loop with no progress" in text and "small model" not in text
    s2 = Session(name="p")
    s2._call_counts = {"a": 1}
    assert agent._progressed(s2, 0, 0, 0, 40) and not agent._progressed(s2, 0, 0, 0, 0)
    s2.findings.append({"id": "F-1"})
    assert agent._progressed(s2, 0, 0, 1, 0)


def test_the_stall_message_fits_the_model():
    assert "small model" in agent._stall_message("local", 3)
    full = agent._stall_message("anthropic", 3)
    assert "small" not in full and "added no evidence and no finding" in full


def test_the_max_agent_steps_description_does_not_claim_the_context_ends_a_run():
    text = Settings.model_fields["max_agent_steps"].description
    assert "does not end a run" in text and "max_run_minutes" in text


def test_the_time_limit_round_trips_through_the_api(monkeypatch, ledger, restored):
    from fastapi.testclient import TestClient

    from reforge import server

    with TestClient(server.app) as c:
        c.headers.update({"X-Reforge-Token": config.AUTH_TOKEN})
        r = c.post("/api/settings", json={"max_run_minutes": 90})
        assert r.status_code == 200, r.text
        assert c.get("/api/settings").json()["max_run_minutes"] == 90
        assert config.MAX_RUN_MINUTES == 90
        # 0 without a ceiling: the default time limit stays.
        assert c.post("/api/settings", json={"max_run_minutes": 0}).json()["max_run_minutes"] \
            == 240


# --------------------------------------------------------------------------- notes
def test_the_data_policy_is_a_safety_setting():
    from reforge import settings as settings_mod
    assert "openrouter_data_policy" in settings_mod.SAFETY_SETTINGS
    assert settings_mod._relaxes("openrouter_data_policy", "account_default", "zdr")
    assert settings_mod._relaxes("openrouter_data_policy", "deny_data_collection", "zdr")
    assert not settings_mod._relaxes("openrouter_data_policy", "zdr", "zdr")
    notes = []
    got, dropped = settings_mod.validate_per_field(
        {"openrouter_data_policy": "account_default", "max_tokens": "many"}, notes, quiet=True)
    assert got.openrouter_data_policy == "zdr" and dropped == ["max_tokens"]
    alone, _ = settings_mod.validate_per_field({"openrouter_data_policy": "account_default"},
                                               [], quiet=True)
    assert alone.openrouter_data_policy == "account_default"      # whole: the owner's choice


def test_a_model_id_with_a_trailing_newline_is_not_put_in_a_url(monkeypatch, ledger, restored):
    fake = FakeOpenRouter()
    provider = _openrouter(fake, monkeypatch, ceiling=1.0, model="anthropic/claude\n")
    assert asyncio.run(provider.ensure_price()) is None
    assert fake.requests == []


def test_the_price_reply_is_read_as_a_stream_and_bounded(monkeypatch, ledger, restored):
    class Huge(FakeOpenRouter):
        def handler(self, request):
            self.requests.append(request)
            pad = "x" * (llm_openrouter.MAX_BODY_BYTES + 10)
            return httpx.Response(200, content=b'{"pad": "' + pad.encode() + b'"}')

    fake = Huge()
    provider = _openrouter(fake, monkeypatch, ceiling=1.0)
    assert asyncio.run(provider.ensure_price()) is None
    assert llm_openrouter.served_context(provider._model) == 0


def test_the_openrouter_context_comes_from_its_listing_or_a_small_default(monkeypatch, ledger,
                                                                          restored):
    from reforge import llm_context

    class WithContext(FakeOpenRouter):
        def handler(self, request):
            resp = super().handler(request)
            if request.method == "GET":
                data = json.loads(resp.content)
                for ep, size in zip(data["data"]["endpoints"], (131072, 65536), strict=True):
                    ep["context_length"] = size
                return httpx.Response(200, json=data)
            return resp

    fake = WithContext()
    provider = _openrouter(fake, monkeypatch, ceiling=1.0)
    budget = llm_context.budget_for("openrouter", provider)
    assert budget.context == Settings().openrouter_context_tokens == 32000
    assert budget.source == "configured_cloud"
    asyncio.run(provider.ensure_price())
    budget = llm_context.budget_for("openrouter", provider)
    assert budget.context == 65536 and budget.source == "served"      # the smallest endpoint
    assert llm_context.budget_for("anthropic", provider).context == config.CLOUD_CONTEXT_TOKENS


def test_a_reply_without_a_choice_is_an_error_not_silence(monkeypatch, ledger, restored):
    class Empty(FakeOpenRouter):
        def handler(self, request):
            self.requests.append(request)
            return httpx.Response(200, json={"id": "gen-1", "object": "chat.completion",
                                             "created": 0, "model": "m", "choices": [],
                                             "error": {"code": 502, "message": "upstream"}})

    provider = _openrouter(Empty(), monkeypatch)
    with pytest.raises(llm.EmptyReply):
        asyncio.run(provider.complete("s", [], "hello"))
    with pytest.raises(llm.EmptyReply):
        asyncio.run(provider.run("s", [{"role": "user", "content": "hi"}], _TOOLS, _nothing))


def test_the_fingerprint_names_run_settings_only_when_a_model_is_in_force(monkeypatch):
    from reforge import report_pt
    monkeypatch.setattr(config, "LLM_PROVIDER", "none")
    off = report_pt._analysis_config_fingerprint()
    assert "max_agent_steps" not in off and "prompt_profile" not in off
    monkeypatch.setattr(config, "LLM_PROVIDER", "anthropic")
    on = report_pt._analysis_config_fingerprint()
    assert {"max_agent_steps", "prompt_profile", "max_run_minutes"} <= set(on)


def test_the_cost_line_names_the_provider():
    from pathlib import Path
    js = (Path(agent.__file__).resolve().parent / "web" / "app.js").read_text(encoding="utf-8")
    assert "`Claude API: ${" not in js and "function costLabel(last)" in js
    assert 'openrouter:"OpenRouter"' in js and "as reported by OpenRouter" in js


def test_a_role_report_is_judged_as_written_text(monkeypatch, ledger):
    """A team role's summary to a cloud lead names functions and calls; code in it is refused."""
    _hybrid(monkeypatch)
    summary = ("I decompiled FUN_00401000 and FUN_00402000: the call to strcpy copies param_1 "
               "into a 64-byte stack buffer with no length check.")
    assert _turn([("delegate", summary)]).allowed
    assert mg.classify_target(_frame("role:static", summary)) is DataClass.DERIVED_ANALYSIS
    assert not _turn([("delegate", "Here it is:\n" + SYMBOLISED)]).allowed
    assert not _turn([("delegate", LISTING)]).allowed
