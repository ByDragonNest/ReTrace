"""W2-6: local models are briefed by mode.

What a small local model was told contradicted the product's own rules and cost a sixth of its
context every step (docs/proposals/2026-11-26-ai-vuln-engine-local-briefing.md):

* every step carried all thirteen meta tools, whatever the mode (~2,900 tokens);
* the local prompt never said what a finding is, where evidence ids come from, or that the
  automatic results are leads to check;
* the local nudge's example was an add_finding written as JSON text with "CreateProcessA
  imported" as its evidence: a bare-import finding as a template, in a form never executed;
* the cloud prompt treated the seeded results as findings to update, and never named
  review_leads or evidence ids.

These tests pin the per-mode tool sets, the prompts, the nudge, the shorter add_finding result
for local models, and the request size. A scripted model drives `run_turn` over a registry built
from the shipped Ghidra/x64dbg manifests, so tool names and ranking are the real ones.
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from reforge import agent, config, evidence, llm, prompts, team
from reforge.llm import ToolCall, TurnResult
from reforge.mcp_host import ToolInfo
from reforge.session import Session
from reforge.tool_registry import ToolRegistry

_PKG = Path(agent.__file__).resolve().parent
_SERVERS = ("ghidra", "x64dbg", "reach", "attack_surface")
_DEBUGGER_EXTRAS = {"exploitability", "wait_for_reload"}
_ARTIFACT_TOOLS = {"list_artifacts", "parse_artifact", "read_artifact"}


def _catalog():
    tags = json.loads((_PKG / "mcp.servers.default.json").read_text(encoding="utf-8"))["mcpServers"]
    infos = []
    for srv in _SERVERS:
        manifest = json.loads((_PKG / "manifests" / f"{srv}.json").read_text(encoding="utf-8"))
        for t in manifest["tools"]:
            meta = dict(tags.get(srv, {}))
            meta["risk_class"] = t.get("risk_class") or meta.get("risk_class")
            meta["cost"] = t.get("cost") or meta.get("cost")
            infos.append(ToolInfo(srv, t["name"], t.get("capability", ""),
                                  {"type": "object", "properties": {}}, meta))
    return infos


class _Host:
    def __init__(self):
        self._infos = _catalog()
        self.calls = []

    def catalog(self):
        return self._infos

    async def call(self, qualified, args):
        self.calls.append(qualified)
        return {"is_error": False, "text": "ok"}


class _Model:
    """Plays a script, one step per entry, and records each request's system prompt and tools."""
    available = True

    def __init__(self, script=()):
        self.script = list(script)
        self.requests = []

    async def run(self, system, history, tools, on_delta):
        self.requests.append({"system": system, "tools": tools,
                              "names": [t["name"] for t in tools]})
        if self.script:
            step = self.script.pop(0)
            return TurnResult("", list(step) if isinstance(step, list) else [step], "tool_use", {})
        return TurnResult("Done.", [], "end", {})


async def _no_static(session):
    return None


@pytest.fixture()
def local(monkeypatch):
    monkeypatch.setattr(config, "LLM_PROVIDER", "local")
    monkeypatch.setattr(config, "LOCAL_MAX_TOOLS", 6)
    monkeypatch.setattr(config, "SAFETY_MODE", "autonomous")
    monkeypatch.setattr(agent, "_ensure_static", _no_static)
    host = _Host()
    return host, ToolRegistry(host)


def _session(mode, *, leads=True, artifacts=False):
    s = Session(name="w26")
    s.mode = mode
    if leads:
        s.leads = [{"title": "Missing DEP", "severity": "MEDIUM", "evidence_refs": []}]
    if artifacts:
        s.artifacts = [{"id": "A-1a2b3c4d", "type": "procmon_xml", "name": "trace.xml"}]
    return s


def _run(monkeypatch, host, registry, session, script=()):
    model = _Model(script)
    monkeypatch.setattr(agent, "get_llm", lambda route=None: model)
    monkeypatch.setattr(config, "MAX_AGENT_STEPS", len(script) + 1)
    asyncio.run(agent.run_turn(session, host=host, registry=registry, user_text=""))
    return model


def _meta(names):
    return {n for n in names if "__" not in n}


def _results(session):
    return [r for m in session.messages for r in m.get("results", []) or []]


# --------------------------------------------------------------------------- meta tools by mode
def test_a_local_static_run_gets_the_static_meta_tools_only(local, monkeypatch):
    host, reg = local
    model = _run(monkeypatch, host, reg, _session("static"))
    meta = _meta(model.requests[0]["names"])
    assert meta == {"search_tools", "add_finding", "review_leads", "attack_surface",
                    "record_dataflow", "vuln_checklist"}
    assert not meta & (_DEBUGGER_EXTRAS | _ARTIFACT_TOOLS | {"workflow_status",
                                                            "consult_methodology"})


def test_a_local_dynamic_run_gets_the_debugger_meta_tools(local, monkeypatch):
    host, reg = local
    model = _run(monkeypatch, host, reg, _session("dynamic"))
    meta = _meta(model.requests[0]["names"])
    assert meta == {"search_tools", "add_finding", "review_leads", "exploitability",
                    "record_dataflow", "wait_for_reload"}


def test_review_leads_comes_with_pending_leads_only(local, monkeypatch):
    host, reg = local
    model = _run(monkeypatch, host, reg, _session("static", leads=False))
    assert "review_leads" not in model.requests[0]["names"]


def test_uploaded_artifacts_bring_the_artifact_tools_in_every_mode(local, monkeypatch):
    host, reg = local
    for mode in ("static", "dynamic", "auto"):
        model = _run(monkeypatch, host, reg, _session(mode, artifacts=True))
        assert _ARTIFACT_TOOLS <= set(model.requests[0]["names"]), mode


def test_a_role_that_reads_no_artifact_still_gets_no_read_artifact(local):
    _host, reg = local
    s = _session("static", artifacts=True)
    s.active_role = team.load_roles()["static"]
    names = [t["name"] for t in agent.build_tools(s, reg, provider="local")]
    assert "list_artifacts" in names and "read_artifact" not in names


def test_auto_adds_the_debugger_extras_once_the_model_brings_in_the_debugger(local, monkeypatch):
    """The always-on debugger probes are loaded on every run and do not count; a debugger tool
    the model searched for does."""
    host, reg = local
    s = _session("auto")
    model = _run(monkeypatch, host, reg, s,
                 [ToolCall("c1", "search_tools", {"query": "x64dbg__BreakAtApiAndInspect"})])
    assert any(q.startswith("x64dbg__") for q in s.loaded_tools), "always-on probes are loaded"
    assert not _meta(model.requests[0]["names"]) & _DEBUGGER_EXTRAS
    assert "x64dbg__BreakAtApiAndInspect" in model.requests[1]["names"]
    assert _DEBUGGER_EXTRAS <= set(model.requests[1]["names"])


def test_a_cloud_model_keeps_every_meta_tool(local, monkeypatch):
    host, reg = local
    monkeypatch.setattr(config, "LLM_PROVIDER", "anthropic")
    model = _run(monkeypatch, host, reg, _session("static"))
    meta = _meta(model.requests[0]["names"])
    assert {"consult_methodology", "workflow_status", "wait_for_reload", "exploitability",
            "list_artifacts", "parse_artifact"} <= meta


def test_meta_tools_never_push_the_decompiler_pins_out(local, monkeypatch):
    """W2-1's cap counts MCP tools only: whatever meta tools a mode adds, a static run still
    sees the four pinned decompiler tools."""
    host, reg = local
    model = _run(monkeypatch, host, reg, _session("static", artifacts=True))
    names = model.requests[0]["names"]
    for pin in ("ghidra__decompile_function", "ghidra__get_xrefs_to", "ghidra__list_imports",
                "ghidra__list_strings"):
        assert pin in names, pin
    assert len([n for n in names if "__" in n]) == 6


# --------------------------------------------------------------------------- search by name
def test_search_tools_loads_a_meta_tool_by_its_exact_name(local, monkeypatch):
    host, reg = local
    s = _session("static")
    script = [ToolCall("c1", "search_tools", {"query": "exploitability"}),
              ToolCall("c2", "exploitability", {"vuln_class": "buffer_overflow"})]
    model = _run(monkeypatch, host, reg, s, script)
    first, second = model.requests[0]["names"], model.requests[1]["names"]
    assert "exploitability" not in first and "exploitability" in second
    reply, verdict = _results(s)[0], _results(s)[1]
    assert "exploitability" in reply["content"] and not reply["is_error"]
    assert not verdict["is_error"], verdict["content"]
    # The catalogue search was not run: the MCP list is unchanged.
    assert [n for n in first if "__" in n] == [n for n in second if "__" in n]


def test_search_by_name_reports_a_tool_already_in_the_list(local, monkeypatch):
    host, reg = local
    s = _session("static")
    _run(monkeypatch, host, reg, s, [ToolCall("c1", "search_tools", {"query": "attack_surface"})])
    assert "Already in your tool list: attack_surface" in _results(s)[0]["content"]


def test_search_by_name_cannot_reach_a_role_only_or_out_of_scope_tool(local):
    _host, reg = local
    s = _session("static", artifacts=True)
    s.active_role = team.load_roles()["static"]          # artifacts: none
    assert agent._load_meta(s, "findings_review") == ""
    assert agent._load_meta(s, "read_artifact") == ""
    names = [t["name"] for t in agent.build_tools(s, reg, provider="local")]
    assert "findings_review" not in names and "read_artifact" not in names


def test_a_meta_tool_loaded_by_one_role_stays_with_that_role(local):
    _host, reg = local
    s = _session("static")
    roles = team.load_roles()
    s.active_role = roles["recon"]
    agent._load_meta(s, "consult_methodology")
    assert "consult_methodology" in [t["name"] for t in agent.build_tools(s, reg, "local")]
    s.active_role = roles["static"]
    assert "consult_methodology" not in [t["name"] for t in agent.build_tools(s, reg, "local")]


def test_a_role_names_the_meta_tools_its_work_needs(local):
    """The reconstruct role consults the Delphi recipe and hands GUI steps to the operator."""
    _host, reg = local
    s = _session("static")
    s.active_role = team.load_roles()["reconstruct"]
    names = [t["name"] for t in agent.build_tools(s, reg, provider="local")]
    assert "consult_methodology" in names and "wait_for_reload" in names


# --------------------------------------------------------------------------- the local prompt
@pytest.mark.parametrize("mode", ["static", "dynamic", "auto"])
def test_the_local_prompt_defines_a_finding(mode):
    p = config.system_prompt(mode, provider="local")
    assert "never a bare import" in p
    assert "evidence_refs" in p and "evidence E-" in p and "never invented" in p
    assert "HYPOTHESIS until a tool result proves it" in p
    assert "Leads from the automatic analysis are not findings" in p
    assert "SAME nonce" in p and "[END UNTRUSTED DATA <nonce>]" in p
    assert "trace_id" in p, "W2-5: procmon tools need the trace_id from the load result"
    assert "fonte" not in p.lower()
    text = (_PKG / "prompts" / "local_system.md").read_text(encoding="utf-8") \
        + (_PKG / "prompts" / f"local_{mode}.md").read_text(encoding="utf-8")
    assert len(text) <= 2000, "the local prompt must stay short"


def test_each_mode_gets_its_own_workflow():
    static = config.system_prompt("static", provider="local")
    dynamic = config.system_prompt("dynamic", provider="local")
    auto = config.system_prompt("auto", provider="local")
    assert "never run the target" in static and "never run the target" not in dynamic
    assert "x64dbg__BreakAtApiAndInspect" in dynamic and "wait_for_reload only when" in dynamic
    assert "Confirm at runtime only what you traced" in auto
    for p in (static, auto):
        assert "reach__build_cfg once, early, before any other reach tool" in p


def test_the_local_prompt_has_no_bare_import_template():
    for mode in ("static", "dynamic", "auto", None):
        p = config.system_prompt(mode, provider="local")
        assert "imported\"" not in p and '"add_finding"' not in p


def test_the_new_prompts_are_versioned():
    v = prompts.versions()
    for name in ("local_system", "local_static", "local_dynamic", "local_auto"):
        assert len(v[name]) == 12


def test_a_role_works_in_its_own_mode():
    """A dynamic role on a static project used to be told never to run the target."""
    s = _session("static")
    s.active_role = team.load_roles()["dynamic"]
    assert agent._prompt_mode(s, "local") == "dynamic"
    assert agent._prompt_mode(s, "anthropic") == "dynamic"
    s.mode = "auto"
    assert agent._prompt_mode(s, "local") == "dynamic"
    assert agent._prompt_mode(s, "anthropic") == "auto", "cloud on auto: unchanged"
    s.active_role = None
    s._lead_mode = True
    assert agent._prompt_mode(s, "local") is None, "the lead runs no analysis tool"
    assert agent._prompt_mode(s, "anthropic") == "auto"
    lead = config.system_prompt(None, provider="local")
    assert "WORKFLOW" not in lead and "A FINDING" in lead


def test_a_local_dynamic_role_is_sent_the_dynamic_workflow(local, monkeypatch):
    host, reg = local
    s = _session("static")
    model = _Model([ToolCall("c1", "delegate", {"role": "dynamic", "task": "Confirm the sink"})])
    monkeypatch.setattr(agent, "get_llm", lambda route=None: model)
    monkeypatch.setattr(config, "MAX_AGENT_STEPS", 3)
    asyncio.run(agent.run_turn(s, host=host, registry=reg, user_text="Assess", agent_mode="team"))
    role = [r for r in model.requests if "## Your role: dynamic" in r["system"]]
    assert role and "DYNAMIC WORKFLOW" in role[0]["system"]
    assert "never run the target" not in role[0]["system"]
    assert "wait_for_reload" in role[0]["names"]
    lead = model.requests[0]
    assert "WORKFLOW" not in lead["system"]


# --------------------------------------------------------------------------- the nudge
def test_the_local_nudge_has_no_add_finding_example():
    nudge = agent._NUDGE_LOCAL
    assert '"add_finding"' not in nudge and "imported" not in nudge
    assert "Write ONLY the JSON" not in nudge
    assert "tool-calling mechanism" in nudge and "not executed for add_finding" in nudge
    kept, dropped = llm.salvage_split(nudge)
    assert [c["name"] for c in kept] == ["search_tools"] and dropped == []


# --------------------------------------------------------------------------- the cloud prompt
def test_the_cloud_prompt_speaks_of_leads_and_evidence_ids():
    p = config.system_prompt("auto", provider="anthropic")
    assert "## Leads and evidence ids" in p and "review_leads" in p and "evidence_refs" in p
    assert "Validating offline findings" not in p
    assert "fonte" not in p.lower() and "«" not in p
    assert "reach__build_cfg" in p and "trace_id" in p


def test_role_prompts_name_build_cfg_and_trace_id():
    roles = team.load_roles()
    for name in ("static", "validator"):
        assert "reach__build_cfg" in roles[name]["prompt"], name
    for name in ("artifacts", "deployment"):
        assert "trace_id" in roles[name]["prompt"], name


# --------------------------------------------------------------------------- request size
def _request_chars(model):
    req = model.requests[0]
    tools = llm.LocalLLM._to_tools([t for t in req["tools"] if "__" not in t["name"]])
    return len(req["system"]) + len(json.dumps(tools))


@pytest.mark.parametrize("mode,saved", [("static", 4400), ("auto", 4400), ("dynamic", 3800)])
def test_a_local_step_is_much_smaller_than_the_full_meta_set(local, monkeypatch, mode, saved):
    """System prompt plus meta tool JSON, against the same request with the full meta set and
    the old prompt (13,175 characters on main for every mode). ~4 characters per token."""
    host, reg = local
    model = _run(monkeypatch, host, reg, _session(mode))
    full = len(json.dumps(llm.LocalLLM._to_tools(agent._full_meta(_session(mode)))))
    assert _request_chars(model) <= 13175 - saved
    assert full - len(json.dumps(llm.LocalLLM._to_tools(
        [t for t in model.requests[0]["tools"] if "__" not in t["name"]]))) >= saved


# --------------------------------------------------------------------------- shorter feedback
_BASE = {"title": "Stack overflow in parse_cfg", "severity": "CRITICAL", "cwe": "CWE-121",
         "plain": "A long line in the config file overwrites the stack.",
         "description": "strcpy copies the line into a 256-byte stack buffer."}


def _ghidra_session():
    s = Session("w26", "w26")
    eid = s.add_evidence(evidence.make("ghidra", "FUN_00401200 calls strcpy(buf, line)",
                                       "strcpy(local_108, param_1);",
                                       tool_name="ghidra__decompile_function"))
    return s, eid


def _record(s, **kw):
    return asyncio.run(agent._handle_finding(s, {**_BASE, **kw}))["text"]


@pytest.fixture()
def llm_first(monkeypatch):
    monkeypatch.setattr(config, "FINDING_AUTHORITY", "llm")


def test_local_feedback_is_one_line_each(llm_first, monkeypatch):
    monkeypatch.setattr(config, "LLM_PROVIDER", "local")
    s, eid = _ghidra_session()
    text = _record(s, status="CONFIRMED_DYNAMIC", location="parse_cfg",
                   evidence_refs=[eid, "E-0042"])
    lines = text.splitlines()
    assert lines[0].startswith("Finding recorded: stored as [")
    ids, verdict, step = lines[1], lines[2], lines[3]
    assert len(lines) == 4, lines
    assert ids.startswith("Evidence ids not found") and "E-0042" in ids and "evidence E-" in ids
    assert verdict.startswith("Engine review (advice")
    assert step.startswith("Next: add ") and "exact call site" in step
    assert "a runtime record of a debugger call ReTrace ran" in step
    assert "Then call add_finding again with the same title and location" in step
    assert "Fetch it" not in text and "Missing:" not in text


def test_local_feedback_suggests_no_resubmission_when_nothing_is_missing(llm_first, monkeypatch):
    monkeypatch.setattr(config, "LLM_PROVIDER", "local")
    s, eid = _ghidra_session()
    text = _record(s, status="CONFIRMED", location="0x401200", evidence_refs=[eid])
    lines = text.splitlines()
    assert len(lines) == 3, lines
    assert lines[2].startswith("A static proof is your call. Next: keep CONFIRMED only if")
    assert "add_finding again" not in text and "Fetch it" not in text
    assert "runtime" not in text and "debugger" not in text


def test_cloud_feedback_keeps_the_full_wording(llm_first, monkeypatch):
    monkeypatch.setattr(config, "LLM_PROVIDER", "anthropic")
    s, eid = _ghidra_session()
    text = _record(s, status="CONFIRMED_DYNAMIC", location="parse_cfg",
                   evidence_refs=[eid, "E-0042"])
    assert "\n" not in text
    assert "Cite only ids ReTrace gave you" in text and "Missing: " in text
    assert "Fetch it and call add_finding again with the same title and location" in text
