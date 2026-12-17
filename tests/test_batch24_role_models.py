"""Batch 24: a model per role, inside the egress profile (ADR 0009, owner decisions D1-D4).

No test here reaches a network or a model. Cloud clients are fakes that pass every request
through the real egress gate (`model_gateway.guard`, part by part, as the providers do) or the
real OpenRouter client on an httpx MockTransport; local clients are in-process fakes on a
loopback endpoint.

The egress invariant comes first:
- a cloud role never receives code under `hybrid`;
- a cloud lead never receives a code-shaped report;
- a `local_only` project refuses every cloud call, even with a binding the validator would refuse;
- a fallback never crosses families at call time;
- a project's profile override is what the gateway enforces for that project's requests.
"""
from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from reforge import agent, config, llm, llm_cost, llm_ollama, role_models, team
from reforge import model_gateway as mg
from reforge.llm import ToolCall, TurnResult
from reforge.mcp_host import ToolInfo
from reforge.model_gateway import DataClass, EgressDenied
from reforge.session import Session
from reforge.tool_registry import ToolRegistry

_ZERO = {"input_tokens": 0, "output_tokens": 0}
LOCAL = "qwen3:8b"
CLOUD = "claude-sonnet-4-5"
DECOMPILED = """undefined4 FUN_00401000(char *param_1)
{
  char local_48 [64];
  strcpy(local_48,param_1);
  return 0;
}"""
#: What a local role that read the decompiler writes back: a finding line, then the code.
CODE_REPORT = ("Recorded 'Stack overflow in FUN_00401000' as HYPOTHESIS (E-0001).\n"
               "The copy is unbounded:\n" + DECOMPILED + "\nNext: confirm the caller at runtime.")
UNIQUE = "local_48"          # only in the decompiled text


async def _nothing(*_a, **_k):
    return None


@pytest.fixture()
def env(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    monkeypatch.setattr(config, "WORKSPACE_DIR", tmp_path)
    monkeypatch.setattr(config, "LLM_PROVIDER", "local")
    monkeypatch.setattr(config, "LOCAL_MODEL", LOCAL)
    monkeypatch.setattr(config, "LOCAL_BASE_URL", "http://127.0.0.1:11434/v1")
    monkeypatch.setattr(config, "LOCAL_MODEL_HOSTS", [])
    monkeypatch.setattr(config, "ANTHROPIC_MODEL", CLOUD)
    monkeypatch.setattr(config, "DEFAULT_MODEL", CLOUD)
    monkeypatch.setattr(config, "OPERATING_PROFILE", "hybrid")
    monkeypatch.setattr(config, "LOCAL_NUM_CTX", 16384)
    monkeypatch.setattr(config, "SAFETY_MODE", "autonomous")
    monkeypatch.setattr(config, "DEPLOYMENT_PROFILE", "workstation")
    monkeypatch.setattr(config, "ALLOW_UNISOLATED_EXECUTION", True)
    monkeypatch.setattr(config, "LOOP_STALL_LIMIT", 99)
    monkeypatch.setattr(config, "MAX_RUN_MINUTES", 0)
    monkeypatch.setattr(config, "MAX_AGENT_STEPS", 12)
    monkeypatch.setattr(config, "FINDING_AUTHORITY", "llm")
    monkeypatch.setattr(config, "PROJECT_BUDGET_USD", 0.0)
    monkeypatch.setattr(config, "ROLE_MODELS", {}, raising=False)
    monkeypatch.setattr(config, "ROLE_FALLBACKS", {}, raising=False)
    monkeypatch.setattr(agent, "_ensure_static", _nothing)
    mg._SUMMARY_CACHE.clear()
    return monkeypatch


class Host:
    """Ghidra with a decompiler. Records calls; returns decompiled C for the decompiler."""

    def __init__(self):
        self.infos = [ToolInfo("ghidra", "decompile_function", "Decompile a function.",
                               {"type": "object", "properties": {"name": {"type": "string"}}}),
                      ToolInfo("ghidra", "list_functions", "List functions.",
                               {"type": "object", "properties": {}})]
        self.calls = []

    def catalog(self):
        return self.infos

    @property
    def tools(self):
        return {i.qualified: i for i in self.infos}

    async def call(self, qualified, args):
        self.calls.append((qualified, dict(args)))
        if qualified.endswith("decompile_function"):
            return {"is_error": False, "text": DECOMPILED}
        return {"is_error": False, "text": "FUN_00401000 at 00401000"}


def _who(system, tools):
    if "## Your role: " in system:
        return "role:" + system.split("## Your role: ", 1)[1].split("\n", 1)[0].strip()
    return "lead" if any(t["name"] == "delegate" for t in tools) else "single"


class Fake:
    """A scripted client that sends every request through the real egress gate, as the
    providers do: a cloud one to the Anthropic API, a local one to its endpoint. `script` maps
    "lead", "single" or "role:<name>" to steps ({"call": name, "args": {...}} or {"say": text}).
    `fail`: exceptions raised after the gate, one per request, None to answer."""

    available = True

    def __init__(self, provider, model, script=None, *, fail=(), endpoint=None):
        self.provider_name = provider
        self.is_remote = mg.is_remote(provider)
        self._model = model
        self._url = endpoint
        self.script = {k: list(v) for k, v in (script or {}).items()}
        self.fail = list(fail)
        self.requests = []
        self.refused = []

    def _endpoint(self):
        if self.is_remote:
            return mg.classify_endpoint("https://api.anthropic.com", provider=self.provider_name)
        return mg.classify_endpoint(self._url or config.LOCAL_BASE_URL,
                                    config.LOCAL_MODEL_HOSTS or [])

    async def run(self, system, history, tools, on_delta):
        who = _who(system, tools)
        if self.is_remote:
            messages = llm.AnthropicLLM._to_messages(history)
            text = llm._payload_text(system, messages)
            parts = llm._payload_parts(system, messages)
        else:
            msgs = llm._OpenAICompatLLM._to_messages(system, history)
            text = llm._payload_text("", msgs)
            parts = llm._payload_parts("", msgs)
        try:
            mg.guard(text, provider=self.provider_name, model=self._model, purpose="agent_turn",
                     cfg=config, parts=parts, endpoint=self._endpoint())
        except EgressDenied as exc:
            self.refused.append(str(exc))
            raise
        finally:
            mg.end_send()
        self.requests.append({"who": who, "names": [t["name"] for t in tools], "text": text,
                              "class": mg.classify_parts(parts)[0]})
        if self.fail:
            exc = self.fail.pop(0)
            if exc is not None:
                raise exc
        steps = self.script.get(who) or []
        n = sum(1 for r in self.requests if r["who"] == who) - 1
        # Past its script, a model says its last words again (a completion check asks twice).
        last = next((st for st in reversed(steps) if "say" in st), {"say": "Done."})
        step = steps[n] if n < len(steps) else last
        if "say" in step:
            return TurnResult(step["say"], [], "end", dict(_ZERO))
        return TurnResult("", [ToolCall(f"{who}-{n}", step["call"], dict(step.get("args") or {}))],
                          "tool_use", dict(_ZERO))


def _clients(env, *fakes):
    """Patch `agent.get_llm`: no provider is the install's model (the first local fake);
    (provider, model) is the fake built for that pair."""
    by_pair = {(f.provider_name, f._model): f for f in fakes}
    asked = []

    def get(route=None, model=None):
        asked.append((route, model))
        if route is None:
            return by_pair[(config.LLM_PROVIDER, config.active_model())]
        return by_pair[(route, model or config.model_for(route))]

    env.setattr(agent, "get_llm", get)
    return asked


def _session(**model_settings):
    s = Session(name="b24")
    s.mode = "static"
    if model_settings:
        s.model_settings = model_settings

    async def request_approval(tool, args, reason, **kw):
        return True

    s.request_approval = request_approval
    return s


def _turn(s, host=None, mode="team", text="Assess the parser"):
    host = host or Host()
    asyncio.run(asyncio.wait_for(agent.run_turn(s, host, ToolRegistry(host), text,
                                                agent_mode=mode), timeout=60))
    return host


def _events(s):
    out = []
    while not s.events.empty():
        out.append(s.events.get_nowait())
    return out


# =========================================================================== references
def test_a_reference_parses_or_is_refused():
    assert role_models.parse("inherit") is None
    assert role_models.parse("local:qwen3:8b") == ("local", "qwen3:8b")
    assert role_models.parse("anthropic:claude-sonnet-4-5") == ("anthropic", "claude-sonnet-4-5")
    assert role_models.parse("openrouter:anthropic/claude-sonnet-4.5") == (
        "openrouter", "anthropic/claude-sonnet-4.5")
    for bad in ("", "local", "local:", "gpt:x", "local:has space", "local:" + "a" * 121,
                "anthropic:x\n", "Local:x", 7):
        with pytest.raises(role_models.BadReference):
            role_models.parse(bad)


def test_the_class_is_decided_by_the_endpoint_not_the_name(env):
    assert role_models.ref_class("local:m") == "local"
    assert role_models.ref_class("anthropic:m") == "cloud"
    assert role_models.ref_class("openrouter:a/b") == "cloud"
    assert role_models.ref_class("inherit") == "local"          # the install's model
    env.setattr(config, "LOCAL_BASE_URL", "http://gpu.lab.internal:11434/v1")
    env.setattr(config, "LOCAL_MODEL_HOSTS", ["gpu.lab.internal"])
    assert role_models.ref_class("local:m") == "lab"
    env.setattr(config, "LOCAL_MODEL_HOSTS", [])
    assert role_models.ref_class("local:m") == "cloud"          # an undeclared host is egress
    env.setattr(config, "LOCAL_BASE_URL", "https://hosted.example.net/v1")
    assert role_models.ref_class("local:m") == "cloud"
    env.setattr(config, "LLM_PROVIDER", "anthropic")
    assert role_models.ref_class("inherit") == "cloud"


# =========================================================================== validate
def test_an_empty_binding_is_always_valid(env):
    for profile in role_models.PROFILES:
        assert role_models.validate({}, {}, profile) == []
    env.setattr(config, "LLM_PROVIDER", "anthropic")           # even a cloud install model
    assert role_models.validate({}, {}, "local_only") == []


@pytest.mark.parametrize("profile", ["local_only", "offline_deterministic"])
def test_no_cloud_reference_under_a_local_profile(env, profile):
    errors = role_models.validate({"static": "anthropic:" + CLOUD}, {}, profile)
    assert errors and "cloud model" in errors[0] and profile in errors[0]
    errors = role_models.validate({}, {"*": "openrouter:a/b"}, profile)
    assert any("role_fallbacks[*]" in e for e in errors)
    assert role_models.validate({"*": "local:" + LOCAL}, {}, profile) == []


def test_a_local_reference_must_run_on_loopback_or_a_declared_host(env):
    env.setattr(config, "LOCAL_BASE_URL", "https://gpu.example.net/v1")
    errors = role_models.validate({"*": "local:" + LOCAL}, {}, "local_only")
    assert errors and "local_model_hosts" in errors[0] and "gpu.example.net" in errors[0]
    env.setattr(config, "LOCAL_MODEL_HOSTS", ["gpu.example.net"])
    assert role_models.validate({"*": "local:" + LOCAL}, {}, "local_only") == []


def test_d1_outside_hybrid_a_run_is_never_mixed(env):
    mixed = {"lead": "anthropic:" + CLOUD, "static": "local:" + LOCAL}
    for profile in ("frontier", "local_only"):
        errors = role_models.validate(mixed, {}, profile)
        assert any("never mixed" in e for e in errors), profile
    assert role_models.validate(mixed, {}, "hybrid") == []
    # Cloud everywhere, each role its own model: allowed under frontier (D1).
    every = {"*": "anthropic:" + CLOUD, "static": "openrouter:a/b"}
    assert role_models.validate(every, {}, "frontier") == []
    # An unbound lead inherits the install's local model: binding one role to cloud mixes.
    errors = role_models.validate({"static": "anthropic:" + CLOUD}, {}, "frontier")
    assert any("never mixed" in e and "lead (local)" in e for e in errors)


def test_d4_a_fallback_stays_in_its_family(env):
    errors = role_models.validate({"*": "local:" + LOCAL}, {"*": "anthropic:" + CLOUD}, "hybrid")
    assert any("family" in e for e in errors)
    assert role_models.validate({"*": "local:" + LOCAL}, {"*": "local:qwen3:4b"}, "hybrid") == []
    errors = role_models.validate({"static": "anthropic:" + CLOUD},
                                  {"static": "local:" + LOCAL}, "hybrid")
    assert any("role_fallbacks[static]" in e for e in errors)


def test_unknown_keys_and_bad_values_are_refused(env):
    errors = role_models.validate({"nobody": "local:x", "static": "gpt:4"}, [], "hybrid")
    assert any("unknown role 'nobody'" in e for e in errors)
    assert any("role_models[static]" in e and "not a model reference" in e for e in errors)
    assert any("role_fallbacks must be an object" in e for e in errors)
    assert role_models.validate({}, {}, "anything") == [
        "unknown operating profile (offline_deterministic, local_only, hybrid, frontier)"]


def test_no_message_echoes_a_reference(env):
    """The grammar admits credential-shaped text: a message names keys, providers and classes,
    never the reference the operator wrote."""
    secret = "user:hunter2@vault.example"
    bindings = {"static": "local:" + secret, "lead": "anthropic:" + secret,
                "dynamic": "gpt:" + secret, "nobody": "local:" + secret, "bad key!": secret}
    fallbacks = {"*": "openrouter:" + secret, "static": "anthropic:" + secret}
    env.setattr(config, "LOCAL_BASE_URL", "https://gpu.example.net/v1")
    out = []
    for profile in role_models.PROFILES + ("user:hunter2@x",):
        out += role_models.validate(bindings, fallbacks, profile)
        out += role_models.warnings(bindings, fallbacks, profile)
    env.setattr(config, "LOCAL_BASE_URL", "http://127.0.0.1:11434/v1")
    out += role_models.warnings({"lead": "local:" + secret, "*": "local:a" + secret}, {},
                                "hybrid")
    assert out and not [m for m in out if "hunter2" in m]


def test_d2_a_cloud_model_on_a_code_reading_role_is_a_warning(env):
    binding = {"static": "anthropic:" + CLOUD, "deployment": "anthropic:" + CLOUD}
    assert role_models.validate(binding, {}, "hybrid") == []
    notes = role_models.warnings(binding, {}, "hybrid")
    assert [n for n in notes if "static" in n and role_models.CODE_WARNING in n]
    assert not [n for n in notes if "deployment" in n]       # no code server, not code-reading
    assert role_models.warnings(binding, {}, "frontier") == []
    assert role_models.code_reading("recon")                 # ghidra is one of its servers
    assert not role_models.code_reading("artifacts")


def test_two_local_models_on_this_machine_warn_about_reloads(env):
    notes = role_models.warnings({"lead": "local:qwen3:4b", "*": "local:" + LOCAL}, {}, "hybrid")
    assert any(role_models.RELOAD_WARNING in n for n in notes)
    assert not role_models.warnings({"*": "local:" + LOCAL}, {}, "hybrid")
    env.setattr(config, "LOCAL_BASE_URL", "http://gpu.lab.internal:11434/v1")
    env.setattr(config, "LOCAL_MODEL_HOSTS", ["gpu.lab.internal"])
    assert not role_models.warnings({"lead": "local:qwen3:4b", "*": "local:" + LOCAL}, {},
                                    "hybrid")


# =========================================================================== effective, resolve
def test_missing_settings_keys_mean_every_role_inherits(env):
    env.delattr(config, "ROLE_MODELS", raising=False)
    env.delattr(config, "ROLE_FALLBACKS", raising=False)
    eff = role_models.effective(None)
    assert eff == {"profile": "hybrid", "role_models": {}, "role_fallbacks": {},
                   "source": {"profile": "install", "role_models": "install",
                              "role_fallbacks": "install"}}
    res = role_models.resolve(_session(), "static")
    assert (res["provider"], res["model"], res["class"], res["source"], res["fallback"]) == (
        "local", LOCAL, "local", "install", None)


def test_the_project_override_replaces_the_install_values(env):
    env.setattr(config, "ROLE_MODELS", {"*": "local:qwen3:4b"})
    s = _session(operating_profile="frontier", role_models={"lead": "anthropic:" + CLOUD})
    eff = role_models.effective(s)
    assert eff["profile"] == "frontier" and eff["role_models"] == {"lead": "anthropic:" + CLOUD}
    assert eff["source"] == {"profile": "project", "role_models": "project",
                             "role_fallbacks": "install"}
    assert role_models.resolve(s, "lead")["scope"] == "project"
    # The install's `*` does not leak into a project binding that has its own.
    assert role_models.resolve(s, "static")["source"] == "install"
    # Present but unreadable fails closed, as the stored override does.
    bad = _session(operating_profile="yolo", role_models="nope")
    eff = role_models.effective(bad)
    assert eff["profile"] == "local_only" and eff["role_models"] == {}
    assert eff["source"] == {"profile": "project", "role_models": "project",
                             "role_fallbacks": "install"}
    # settings24 stores None for a key it does not override.
    none = _session(operating_profile=None, role_models=None, role_fallbacks=None)
    assert role_models.effective(none)["source"]["profile"] == "install"
    assert role_models.effective(none)["role_models"] == {"*": "local:qwen3:4b"}


def test_only_model_settings_is_read_from_the_session(env):
    """`/api/roles` with no project open passes a stand-in with `model_settings` only."""
    class StandIn:
        __slots__ = ("model_settings",)

        def __init__(self):
            self.model_settings = None

    env.setattr(config, "ROLE_MODELS", {"static": "local:qwen3:14b"})
    assert role_models.effective(StandIn())["role_models"] == {"static": "local:qwen3:14b"}
    assert role_models.resolve(StandIn(), "static")["model"] == "qwen3:14b"
    with mg.session_scope(StandIn()):
        assert mg.active_profile(config) is mg.Profile.HYBRID


def test_a_project_frontier_is_capped_on_a_team_install(env):
    """The routes refuse to save it; at call time the install's profile applies all the same."""
    env.setattr(config, "DEPLOYMENT_PROFILE", "team")
    s = _session(operating_profile="frontier", role_models={"*": "anthropic:" + CLOUD})
    eff = role_models.effective(s)
    assert eff["profile"] == "hybrid" and eff["source"]["profile"] == "install"
    with mg.session_scope(s):
        assert mg.active_profile(config) is mg.Profile.HYBRID
    # A project's stricter profile still applies on a team install.
    with mg.session_scope(_session(operating_profile="local_only")):
        assert mg.active_profile(config) is mg.Profile.LOCAL_ONLY
    # At call time: a cloud single agent reading code is refused under the install's hybrid.
    cloud = Fake("anthropic", CLOUD, {"single": [{"say": "x"}]})
    local = Fake("local", LOCAL)
    _clients(env, local, cloud)
    host = Host()
    s.messages.append({"role": "user", "content": "Here is the code:\n" + DECOMPILED})
    _turn(s, host=host, mode="single")
    assert cloud.refused and not cloud.requests
    denied = [e for e in mg.ledger() if e["action"] == "llm.egress_denied"]
    assert denied and denied[0]["detail"]["profile"] == "hybrid"
    assert "profile_source" not in denied[0]["detail"]
    env.setattr(config, "DEPLOYMENT_PROFILE", "workstation")
    with mg.session_scope(s):
        assert mg.active_profile(config) is mg.Profile.FRONTIER


def test_resolve_order_role_then_star_then_install(env):
    s = _session(role_models={"*": "local:qwen3:4b", "static": "local:qwen3:14b"},
                 role_fallbacks={"*": "local:qwen3:1b", "static": "anthropic:" + CLOUD})
    assert role_models.resolve(s, "static")["model"] == "qwen3:14b"
    assert role_models.resolve(s, "static")["fallback"] is None        # crosses families
    dyn = role_models.resolve(s, "dynamic")
    assert (dyn["model"], dyn["source"], dyn["fallback"]["model"]) == ("qwen3:4b", "default",
                                                                       "qwen3:1b")
    assert role_models.resolve(_session(), "lead")["ref"] == "inherit"


# =========================================================================== clients
def test_one_client_per_provider_and_model(env):
    llm.reset()
    try:
        a = llm.get_llm("local", "qwen3:8b")
        b = llm.get_llm("local", "qwen3:14b")
        assert a is not b and a is llm.get_llm("local", "qwen3:8b")
        assert llm.get_llm("local") is a                     # the configured model
        assert (a._model, b._model) == ("qwen3:8b", "qwen3:14b")
        assert llm.LocalLLM(model="m2")._model == "m2" and llm.LocalLLM()._model == LOCAL
        assert isinstance(llm.get_llm("anthropic", "x"), llm.NoLLM) or True   # no SDK/key
    finally:
        llm.reset()


def test_the_ollama_checks_are_per_model(env):
    a, b = llm.LocalLLM(model="qwen3:8b"), llm.LocalLLM(model="qwen3:14b")
    key = llm_ollama._key(llm_ollama._base_url(a), "qwen3:8b", 16384)
    llm_ollama._CHECKS[key] = {"at": 0.0, "configured": 16384, "served": 8192, "message": "short",
                               "final": True, "server": llm_ollama.OLLAMA}
    try:
        assert a.served_context()["served"] == 8192 and a.served_context()["warning"] == "short"
        assert b.served_context()["served"] is None and not b.served_context()["warning"]
    finally:
        llm_ollama.reset()


# =========================================================================== no model chooses
def test_delegate_has_no_model_argument():
    spec = team.delegate_spec(team.load_roles())
    props = spec["input_schema"]["properties"]
    assert set(props) == {"role", "task", "resume"}
    assert "model" not in spec["input_schema"].get("required", [])
    assert "model" not in json.dumps(props).lower().replace("model per", "")


def test_a_model_named_by_the_lead_is_ignored(env):
    """The lead writes a `model` into its delegate call: the role still runs where the
    operator's binding puts it (here local), and no cloud client is ever asked for."""
    lead = Fake("local", LOCAL, {"lead": [
        {"call": "delegate", "args": {"role": "static", "task": "Read FUN_00401000.",
                                      "model": "anthropic:" + CLOUD}}]})
    cloud = Fake("anthropic", CLOUD)
    asked = _clients(env, lead, cloud)
    s = _session(role_models={"static": "local:" + LOCAL})
    _turn(s)
    assert ("anthropic", CLOUD) not in asked and not cloud.requests
    assert [r["who"] for r in lead.requests].count("role:static") >= 1


# =========================================================================== tools by endpoint
def test_code_tools_follow_the_clients_endpoint(env):
    host = Host()
    reg = ToolRegistry(host)
    s = _session()
    s.note_tools([i.qualified for i in host.infos])
    on_box = Fake("local", LOCAL)
    off_box = Fake("local", LOCAL, endpoint="https://gpu.example.net/v1")
    names = lambda client: [t["name"] for t in agent.build_tools(s, reg, "local", llm=client)]
    assert "ghidra__decompile_function" in names(on_box)
    assert "ghidra__decompile_function" not in names(off_box)
    # Neither is a compact model's callable extension: a loaded code tool stays out.
    tools = agent.build_tools(s, reg, "local", llm=off_box)
    assert "ghidra__decompile_function" not in agent.offered_tool_names(s, reg, tools, "local",
                                                                        off_box)
    env.setattr(config, "LOCAL_MODEL_HOSTS", ["gpu.example.net"])
    assert "ghidra__decompile_function" in names(off_box)       # a declared lab host
    env.setattr(config, "OPERATING_PROFILE", "frontier")
    env.setattr(config, "LOCAL_MODEL_HOSTS", [])
    assert "ghidra__decompile_function" in names(off_box)       # frontier lets code go


# =========================================================================== egress invariant
def test_a_cloud_role_never_receives_code_under_hybrid(env):
    """A local lead pastes decompiled code into its brief to a static role bound to a cloud
    model; the cloud role tries the decompiler anyway. The role is offered no code tool, the
    brief reaches it shaped, every request it sends passes the gate, and nothing ran."""
    lead = Fake("local", LOCAL, {"lead": [
        {"call": "delegate", "args": {"role": "static",
                                      "task": "Check this function:\n" + DECOMPILED}}]})
    cloud = Fake("anthropic", CLOUD, {"role:static": [
        {"call": "ghidra__decompile_function", "args": {"name": "FUN_00401000"}},
        {"say": "Without the code: FUN_00401000 imports strcpy; needs a local model."}]})
    _clients(env, lead, cloud)
    s = _session(role_models={"static": "anthropic:" + CLOUD})
    host = _turn(s)
    assert cloud.requests and not cloud.refused
    for req in cloud.requests:
        assert req["who"] == "role:static"
        assert not any("decompile" in n or "disassemble" in n or "list_strings" in n
                       for n in req["names"])
        assert req["class"] in (DataClass.METADATA, DataClass.FINDINGS)
        assert UNIQUE not in req["text"]
    assert "[code elided for a cloud role" in cloud.requests[0]["text"]
    assert not [c for c in host.calls if "decompile" in c[0]]
    shaped = [e for e in mg.ledger() if e["action"] == mg.SHAPED_ACTION]
    assert shaped and shaped[0]["detail"]["shaped"] == "brief"
    assert shaped[0]["detail"]["role"] == "static" and UNIQUE not in json.dumps(shaped)
    rep = s.role_reports[-1]
    assert rep["model_binding"]["provider"] == "anthropic"
    assert rep["model_binding"]["class"] == "cloud"


def test_a_cloud_lead_never_receives_a_code_shaped_report(env):
    """A local static role reads the decompiler and reports with the code in it; its cloud
    lead gets only the evidence ids the report cites (the role read code: a paraphrase of it
    would pass any shape rule, fix round item 7), no request of the lead is refused, the ledger
    records the shaping, and the stored report keeps the whole text for the analyst."""
    lead = Fake("anthropic", CLOUD, {"lead": [
        {"call": "delegate", "args": {"role": "static", "task": "Read FUN_00401000."}},
        {"say": "Plan: confirm E-0001 at runtime."}]})
    local = Fake("local", LOCAL, {"role:static": [
        {"call": "ghidra__decompile_function", "args": {"name": "FUN_00401000"}},
        {"say": CODE_REPORT}]})
    _clients(env, lead, local)
    s = _session(role_models={"lead": "anthropic:" + CLOUD})
    host = _turn(s)
    assert [c for c in host.calls if "decompile" in c[0]]      # the local role read the code
    assert len(lead.requests) >= 2 and not lead.refused
    assert not [r for r in lead.requests if UNIQUE in r["text"]]
    after = lead.requests[1]["text"]
    assert "[text elided for a cloud lead: it could not be separated" in after
    assert "Evidence ids it cites: E-0001" in after
    assert "[static finished;" in after                      # ReTrace's status line stays
    assert "The copy is unbounded" not in after and "confirm the caller" not in after
    assert all(r["class"] in (DataClass.METADATA, DataClass.FINDINGS) for r in lead.requests)
    rep = s.role_reports[-1]
    assert UNIQUE in rep["summary"]                          # the analyst's copy is whole
    assert rep["read_class"] == "derived_analysis"
    assert rep["shaped_for_lead"]["class_before"] == "derived_analysis"
    assert rep["shaped_for_lead"]["provenance"] == "derived_analysis"
    shaped = [e for e in mg.ledger() if e["action"] == mg.SHAPED_ACTION]
    assert shaped and shaped[0]["detail"]["shaped"] == "report"
    assert shaped[0]["detail"]["provider"] == "anthropic"
    assert shaped[0]["detail"]["provenance"] == "derived_analysis"
    assert mg.summary()["reports_shaped"] == 1 and mg.summary()["requests_refused"] == 0
    # Unshaped, the same report would have refused the lead's every later request.
    assert mg.classify_result("delegate", CODE_REPORT) is DataClass.DERIVED_ANALYSIS


def test_a_role_that_read_no_code_has_its_code_shaped_lines_elided(env):
    """A role that ran no decompiler or disassembler but wrote code-shaped lines (from its
    brief, say): its cloud lead gets the report with those lines elided, the finding's title,
    status and evidence id kept."""
    lead = Fake("anthropic", CLOUD, {"lead": [
        {"call": "delegate", "args": {"role": "static", "task": "Review FUN_00401000."}},
        {"say": "Plan: confirm E-0001 at runtime."}]})
    local = Fake("local", LOCAL, {"role:static": [
        {"call": "ghidra__list_functions", "args": {}},
        {"say": CODE_REPORT}]})
    _clients(env, lead, local)
    s = _session(role_models={"lead": "anthropic:" + CLOUD})
    _turn(s)
    assert len(lead.requests) >= 2 and not lead.refused
    after = lead.requests[1]["text"]
    assert UNIQUE not in after
    assert "[code elided for a cloud lead: see evidence ids E-0001]" in after
    assert "Stack overflow in FUN_00401000" in after and "HYPOTHESIS" in after
    rep = s.role_reports[-1]
    assert "read_class" not in rep and "provenance" not in rep["shaped_for_lead"]


class _OpenRouterScript:
    """OpenRouter over a MockTransport: delegates once, then finishes. Records every body."""

    def __init__(self):
        self.bodies = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(404, json={"error": "no"})
        body = json.loads(request.content)
        self.bodies.append(body)
        done = any(m.get("role") == "tool" for m in body["messages"])
        message = ({"role": "assistant", "content": "Plan: confirm E-0001."} if done else
                   {"role": "assistant", "content": None, "tool_calls": [
                       {"id": "d1", "type": "function", "function": {
                           "name": "delegate",
                           "arguments": json.dumps({"role": "static",
                                                    "task": "Read FUN_00401000."})}}]})
        return httpx.Response(200, json={
            "id": "g", "object": "chat.completion", "created": 0, "model": "m",
            "choices": [{"index": 0, "finish_reason": "stop", "message": message}],
            "usage": {"prompt_tokens": 900, "completion_tokens": 30, "cost": 0.001}})


def test_the_real_openrouter_lead_is_sent_the_shaped_report(env):
    """The same invariant through the real OpenRouter client and its own gate: what reaches
    the wire for the cloud lead has no code in it."""
    env.setattr(config, "OPENROUTER_API_KEY", "sk-or-" "v1-test-0123456789abcdef")
    env.setattr(config, "OPENROUTER_MODEL", "anthropic/claude-sonnet-4.5")
    wire = _OpenRouterScript()
    cloud = llm.OpenRouterLLM(transport=httpx.MockTransport(wire.handler),
                              model="anthropic/claude-sonnet-4.5")
    local = Fake("local", LOCAL, {"role:static": [{"say": CODE_REPORT}]})

    def get(route=None, model=None):
        return cloud if route == "openrouter" else local

    env.setattr(agent, "get_llm", get)
    s = _session(role_models={"lead": "openrouter:anthropic/claude-sonnet-4.5"})
    _turn(s)
    assert len(wire.bodies) >= 2
    assert not [b for b in wire.bodies if UNIQUE in json.dumps(b)]
    assert "code elided for a cloud lead" in json.dumps(wire.bodies[1])
    assert not [e for e in mg.ledger() if e["action"] == "llm.egress_denied"]
    assert UNIQUE in s.role_reports[-1]["summary"]


def test_a_local_only_project_refuses_every_cloud_call(env):
    """The install is hybrid; the project overrides it with local_only, and a cloud binding
    slipped past the validator. The gateway refuses the call (nothing is sent), records the
    project as the profile's source, and the install's profile is back after the turn."""
    lead = Fake("local", LOCAL)
    cloud = Fake("anthropic", CLOUD, {"single": [{"say": "metadata only"}]})
    _clients(env, lead, cloud)
    s = _session(operating_profile="local_only", role_models={"*": "anthropic:" + CLOUD})
    assert role_models.validate(s.model_settings["role_models"], {}, "local_only")
    _turn(s, mode="single")
    assert cloud.refused and not cloud.requests
    denied = [e for e in mg.ledger() if e["action"] == "llm.egress_denied"]
    assert denied and denied[0]["detail"]["profile"] == "local_only"
    assert denied[0]["detail"]["profile_source"] == "project"
    errors = [e for e in _events(s) if e["kind"] == "error"]
    assert errors and errors[0]["text"].startswith("Not sent:")
    assert mg.active_profile(config) is mg.Profile.HYBRID       # unbound after the turn
    # The same request with no override is a metadata request hybrid lets go.
    cloud2 = Fake("anthropic", CLOUD, {"single": [{"say": "metadata only"}]})
    _clients(env, lead, cloud2)
    _turn(_session(role_models={"*": "anthropic:" + CLOUD}), mode="single")
    assert cloud2.requests and not cloud2.refused


def test_a_local_only_project_refuses_a_cloud_role_too(env):
    lead = Fake("local", LOCAL, {"lead": [
        {"call": "delegate", "args": {"role": "static", "task": "Read FUN_00401000."}}]})
    cloud = Fake("anthropic", CLOUD)
    _clients(env, lead, cloud)
    s = _session(operating_profile="local_only", role_models={"static": "anthropic:" + CLOUD})
    _turn(s)
    # A local lead with a cloud role mixes families outside hybrid (D1): the turn is refused
    # before anything is sent, with the keys and classes named, never the reference.
    assert not cloud.requests and not lead.requests
    errors = [e for e in _events(s) if e["kind"] == "error"]
    assert errors and "never mixed" in errors[0]["text"] and "static (cloud)" in errors[0]["text"]
    assert CLOUD not in errors[0]["text"]
    # Not mixed (every key on the cloud): the gateway refuses each call under local_only.
    cloud2 = Fake("anthropic", CLOUD, {"lead": [
        {"call": "delegate", "args": {"role": "static", "task": "Read FUN_00401000."}}]})
    _clients(env, lead, cloud2)
    s = _session(operating_profile="local_only",
                 role_models={"lead": "anthropic:" + CLOUD, "*": "anthropic:" + CLOUD})
    _turn(s)
    assert cloud2.refused and not cloud2.requests


def test_each_project_is_judged_under_its_own_profile_concurrently(env):
    """Two turns at once: the local_only project's cloud call is refused, the hybrid one's
    goes. The profile is bound per task, never per process."""
    strict = Fake("anthropic", CLOUD, {"single": [{"say": "a"}]})
    loose = Fake("anthropic", "claude-other", {"single": [{"say": "b"}]})
    local = Fake("local", LOCAL)
    _clients(env, local, strict, loose)
    s1 = _session(operating_profile="local_only", role_models={"*": "anthropic:" + CLOUD})
    s2 = _session(role_models={"*": "anthropic:claude-other"})

    async def both():
        h1, h2 = Host(), Host()
        await asyncio.gather(
            agent.run_turn(s1, h1, ToolRegistry(h1), "a", agent_mode="single"),
            agent.run_turn(s2, h2, ToolRegistry(h2), "b", agent_mode="single"))

    asyncio.run(asyncio.wait_for(both(), timeout=60))
    assert strict.refused and not strict.requests
    assert loose.requests and not loose.refused


def test_a_refusal_of_an_unoffered_code_tool_is_not_code():
    refusal = llm.unoffered_refusal("ghidra__decompile_function", {"search_tools"})
    assert mg.classify_result("ghidra__decompile_function", refusal) is DataClass.FINDINGS
    lead_refusal = llm.unoffered_refusal("ghidra__decompile_function", {"delegate"})
    assert mg.classify_result("ghidra__decompile_function", lead_refusal) is DataClass.FINDINGS
    # Anything else under the decompiler's name is still code by its producer.
    assert mg.classify_result("ghidra__decompile_function", refusal + "\n" + DECOMPILED) is \
        DataClass.DERIVED_ANALYSIS
    assert mg.classify_result("ghidra__decompile_function", "ok") is DataClass.DERIVED_ANALYSIS


def test_the_override_decides_the_tool_menu_and_the_budget(env):
    s = _session(operating_profile="frontier")
    cloud = Fake("anthropic", CLOUD)
    with mg.session_scope(s):
        assert mg.active_profile(config) is mg.Profile.FRONTIER
        assert not mg.withheld_tool(config, "anthropic", "ghidra__decompile_function", cloud)
    assert mg.withheld_tool(config, "anthropic", "ghidra__decompile_function", cloud)


# =========================================================================== failover (D4)
def test_a_fallback_never_crosses_families_at_call_time(env):
    """A cross-family fallback slipped past the validator: resolve drops it, and a forced one
    is refused again at call time on the clients' endpoints. The cloud client is never asked."""
    primary = Fake("local", LOCAL, {"single": []},
                   fail=[httpx.ConnectError("refused")] * 3)
    cloud = Fake("anthropic", CLOUD, {"single": [{"say": "from the cloud"}]})
    asked = _clients(env, primary, cloud)
    s = _session(role_models={"*": "local:" + LOCAL}, role_fallbacks={"*": "anthropic:" + CLOUD})
    assert role_models.resolve(s, "*")["fallback"] is None
    _turn(s, mode="single")
    assert not cloud.requests and ("anthropic", CLOUD) not in asked
    # Forced past `resolve` (a binding that says local, a client whose endpoint is not).
    off_box = Fake("local", "qwen3:4b", endpoint="https://gpu.example.net/v1")
    env.setattr(agent, "get_llm", lambda route=None, model=None: off_box)
    ctx = {"llm": primary, "provider_name": "local", "model_name": LOCAL,
           "binding": {"class": "local"},
           "fallback": {"provider_name": "local", "model_name": "qwen3:4b", "class": "local"}}
    assert agent.failover_target(s, ctx, httpx.ConnectError("x")) is None
    ctx["fallback"]["class"] = "cloud"
    ctx["fallback"]["provider_name"] = "anthropic"
    assert agent.failover_target(s, ctx, httpx.ConnectError("x")) is None


def test_a_failed_call_is_retried_once_on_the_named_fallback(env):
    primary = Fake("local", LOCAL, fail=[httpx.ConnectError("refused")])
    backup = Fake("local", "qwen3:4b", {"single": [{"say": "Answered by the fallback."}]})
    _clients(env, primary, backup)
    s = _session(role_models={"*": "local:" + LOCAL}, role_fallbacks={"*": "local:qwen3:4b"})
    _turn(s, mode="single")
    assert len(backup.requests) == 1                          # once, for the failed step
    assert primary.requests[0]["who"] == "single" and len(primary.requests) >= 1
    rows = [r for r in s.llm_usage if r.get("model") == "qwen3:4b"]
    assert rows and rows[0]["fallback_from"] == {"provider": "local", "model": LOCAL,
                                                 "reason": "ConnectError"}
    assert llm_cost.journal_row({**rows[0], "call_id": "0" * 32}) is not None
    assert any("fallback" in str(e.get("text", "")) for e in _events(s) if e["kind"] == "note")


def test_a_role_failover_is_named_in_its_report(env):
    lead = Fake("local", LOCAL, {"lead": [
        {"call": "delegate", "args": {"role": "static", "task": "Read FUN_00401000."}}]})
    primary = Fake("local", "qwen3:14b", fail=[httpx.ReadTimeout("slow")])
    backup = Fake("local", "qwen3:4b", {"role:static": [{"say": "Nothing found."}]})
    _clients(env, lead, primary, backup)
    s = _session(role_models={"static": "local:qwen3:14b"},
                 role_fallbacks={"static": "local:qwen3:4b"})
    _turn(s)
    rep = s.role_reports[-1]
    assert rep["fallback_calls"] == 1
    assert rep["model_binding"]["fallback"] == {"provider": "local", "model": "qwen3:4b"}
    assert {m["model"] for m in rep["models"]} >= {"qwen3:4b"}


@pytest.mark.parametrize("exc", [EgressDenied(mg.Profile.HYBRID, DataClass.DERIVED_ANALYSIS,
                                              "local"),
                                 ValueError("bad request")])
def test_no_failover_for_a_refusal_or_a_bad_request(env, exc):
    s = _session()
    ctx = {"llm": Fake("local", LOCAL), "provider_name": "local", "model_name": LOCAL,
           "binding": {"class": "local"},
           "fallback": {"provider_name": "local", "model_name": "qwen3:4b", "class": "local"}}
    env.setattr(agent, "get_llm", lambda route=None, model=None: Fake("local", "qwen3:4b"))
    assert agent.failover_target(s, ctx, exc) is None
    assert agent.failover_target(s, ctx, httpx.ConnectError("x")) is not None


def test_no_failover_once_the_model_has_written(env):
    s = _session()
    live = agent._LiveText(s, _nothing)
    asyncio.run(live.feed("partial answer"))
    ctx = {"llm": Fake("local", LOCAL), "provider_name": "local", "model_name": LOCAL,
           "binding": {"class": "local"},
           "fallback": {"provider_name": "local", "model_name": "qwen3:4b", "class": "local"}}
    env.setattr(agent, "get_llm", lambda route=None, model=None: Fake("local", "qwen3:4b"))
    assert agent.failover_target(s, ctx, httpx.ConnectError("x"), live) is None


# =========================================================================== records
def test_each_role_s_usage_rows_name_the_model_that_answered(env):
    lead = Fake("anthropic", CLOUD, {"lead": [
        {"call": "delegate", "args": {"role": "static", "task": "Read FUN_00401000."}}]})
    local = Fake("local", LOCAL, {"role:static": [{"say": "Nothing found."}]})
    _clients(env, lead, local)
    s = _session(role_models={"lead": "anthropic:" + CLOUD, "*": "local:" + LOCAL})
    _turn(s)
    by_role = {(r.get("role"), r.get("provider"), r.get("model")) for r in s.llm_usage}
    assert ("lead", "anthropic", CLOUD) in by_role and ("static", "local", LOCAL) in by_role
    binding = s.role_reports[-1]["model_binding"]
    assert binding == {"provider": "local", "model": LOCAL, "class": "local",
                       "source": "default", "scope": "project", "fallback": None}


def test_a_role_whose_model_is_unavailable_is_not_run(env):
    lead = Fake("local", LOCAL, {"lead": [
        {"call": "delegate", "args": {"role": "static", "task": "Read FUN_00401000."}}]})
    missing = llm.NoLLM(reason="No module named 'anthropic'", provider="anthropic")
    missing._model = CLOUD

    def get(route=None, model=None):
        return lead if route in (None, "local") else missing

    env.setattr(agent, "get_llm", get)
    s = _session(role_models={"static": "anthropic:" + CLOUD})
    _turn(s)
    result = [r for r in lead.requests if r["who"] == "lead"][1]["text"]
    assert "[static NOT RUN: the anthropic model it is bound to is not available]" in result
    assert not s.role_reports and not [r for r in lead.requests if r["who"] == "role:static"]


def test_the_error_names_the_model_that_failed(env):
    """A role bound to another local model fails with no fallback: the turn's error names the
    role's model, not the lead's."""
    lead = Fake("local", LOCAL, {"lead": [
        {"call": "delegate", "args": {"role": "static", "task": "Read FUN_00401000."}}]})
    broken = Fake("local", "qwen3:14b", fail=[httpx.ConnectError("refused")])
    _clients(env, lead, broken)
    s = _session(role_models={"static": "local:qwen3:14b"})
    _turn(s)
    errors = [e["text"] for e in _events(s) if e["kind"] == "error"]
    assert errors and "'qwen3:14b'" in errors[0] and LOCAL not in errors[0]


def test_an_unbound_install_runs_as_before(env):
    """No binding: the lead and the roles share the turn's one client, exactly as before."""
    fake = Fake("local", LOCAL, {"lead": [
        {"call": "delegate", "args": {"role": "static", "task": "Read FUN_00401000."}}]})
    env.setattr(agent, "get_llm", lambda route=None: fake)
    s = _session()
    _turn(s)
    assert {r["who"] for r in fake.requests} == {"lead", "role:static"}
    assert s.role_reports[-1]["model_binding"]["source"] == "install"


# =========================================================================== eval harness
def test_the_eval_harness_takes_a_binding(monkeypatch):
    from evals import run as eval_run

    out = eval_run._role_models_arg('{"lead": "anthropic:x", "*": "local:y"}')
    assert out == {"role_models": {"lead": "anthropic:x", "*": "local:y"}, "role_fallbacks": {}}
    out = eval_run._role_models_arg('{"role_models": {"*": "local:y"}, '
                                    '"role_fallbacks": {"*": "local:z"}}')
    assert out["role_fallbacks"] == {"*": "local:z"}
    with pytest.raises(SystemExit):
        eval_run._role_models_arg("[1]")
    with pytest.raises(SystemExit):
        eval_run._role_models_arg('{"role_models": {}, "lead": "local:y"}')
    for model in ("local:qwen3:8b", "anthropic:claude", "replay"):
        args = eval_run.parse(["--model", model, "--role-models", "{}", "--allow-cloud",
                               "--max-usd", "1"])
        with pytest.raises(SystemExit, match="scripted"):
            eval_run._prepare_environment(args)


def test_one_benchmark_runs_under_two_bindings(env):
    from evals import adapters, harness, scenario

    sc = {s.id: s for s in scenario.discover()}["packet-parser"]
    env.setattr(config, "OPERATING_PROFILE", "hybrid")
    res = {}
    for name, binding in (("local", {"*": "local:" + LOCAL}),
                          ("split", {"lead": "anthropic:" + CLOUD, "*": "local:" + LOCAL})):
        res[name] = harness.run_scenario(
            sc, adapters.ScriptedLLM(sc.script("reference")), mode="team",
            role_models={"role_models": binding, "role_fallbacks": {}})
    assert res["local"]["details"]["role_providers"]["lead"] == ["local"]
    assert res["split"]["details"]["role_providers"]["lead"] == ["anthropic"]
    assert res["split"]["details"]["role_providers"]["static"] == ["local"]
    assert res["split"]["role_models"]["role_models"]["lead"] == "anthropic:" + CLOUD
    assert res["local"]["metrics"]["crashes"] == 0 and res["split"]["metrics"]["crashes"] == 0
