"""Batch 28, branch "team28": the agent, the team, the ledger and the report after the owner's
first OpenRouter team run (docs/proposals/2026-12-17-batch28-contract.md, "Branch team28").

1. Phantom pauses: in one lead step every delegate call ran before the pause was read; each
   later role made one step, "paused" with the flag still set and overwrote the paused role's
   saved thread. A delegation while the turn is paused is not run.
2. Who may pause (owner Q5): only the single agent and runtime-capable roles are offered
   wait_for_reload; a claimed exit with no debugger to check is refused.
3. A break the target never reached (it exited first, or the wait ran out) lets the model settle
   the ledger item blocked, and the answer says what to do instead of the same run.
4. The dynamic guidance says to find the input the target gives up on.
5. A fallback row records why the failed call failed: an HTTP status or a class, never a body.
6. The report's model cell lists the models called; the install default is labelled.

No model and no debugger run here: models are scripted, the MCP host answers canned replies.
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from reforge import agent, config, debuggee_gate, llm_cost, report_pt, runtime_inputs, team
from reforge.engine import intake, ledger
from reforge.llm import ToolCall, TurnResult
from reforge.mcp_host import ToolInfo
from reforge.session import Session
from reforge.tool_registry import ToolRegistry

ROOT = Path(__file__).resolve().parent.parent
_ZERO = {"input_tokens": 0, "output_tokens": 0}
STATE = "x64dbg__x64dbg_state"
ALIVE = {"state": "paused", "is_alive": True, "pid": 4242}
#: The x64dbg server's answers when the breakpoint was not hit (servers/x64dbg.py
#: `_wait_for_break` through BreakAndInspect), with a fake path.
ENDED = {"debuggee": {"state": "terminated", "pid": None, "image": None},
         "breakpoint": "0x76f1a2b0", "hit": False, "set_result": "Breakpoint set successfully",
         "paused": False, "state": "terminated",
         "note": "the debuggee exited before the breakpoint was hit",
         "api": "kernel32.dll!CreateProcessA", "api_address": "0x76f1a2b0"}
TIMED_OUT = {"debuggee": {"state": "running", "pid": 4242, "image": None},
             "breakpoint": "0x76f1a2b0", "hit": False, "paused": False, "state": "running",
             "timeout": True, "note": "still not paused after 30s: the breakpoint was probably "
                                      "never reached, or the process is waiting on input"}
ELSEWHERE = {"debuggee": {"state": "paused", "pid": 4242, "image": None},
             "breakpoint": "0x76f1a2b0", "hit": False, "stopped_at": "0x401000",
             "error": "the debuggee paused somewhere other than the breakpoint"}


# --------------------------------------------------------------------------- fakes
class Host:
    """An MCP host with a decompiler and a debugger. Records calls; runs nothing."""

    def __init__(self, x64dbg=True, frida=False, brk=None):
        obj = {"type": "object", "properties": {}}
        self.infos = [ToolInfo("ghidra", "decompile_function", "Decompile a function.",
                               {"type": "object", "properties": {"name": {"type": "string"}}})]
        if x64dbg:
            self.infos += [
                ToolInfo("x64dbg", "x64dbg_state", "Debuggee state.",
                         {"type": "object", "properties": {
                             "include_threads": {"type": "boolean"}}}),
                ToolInfo("x64dbg", "BreakAtApiAndInspect", "Break on an API.",
                         {"type": "object", "properties": {
                             "module": {"type": "string"}, "api": {"type": "string"},
                             "timeout_seconds": {"type": "integer"}}}),
                ToolInfo("x64dbg", "BreakAndInspect", "Break at an address.",
                         {"type": "object", "properties": {
                             "addr": {"type": "string"},
                             "timeout_seconds": {"type": "integer"}}}),
                ToolInfo("x64dbg", "DebugRun", "Resume the debuggee.", obj),
            ]
        if frida:
            self.infos.append(ToolInfo("frida", "trace_sinks", "Trace sinks.", obj))
        self.brk = brk if brk is not None else ENDED
        self.calls = []

    def catalog(self):
        return self.infos

    @property
    def tools(self):
        return {i.qualified: i for i in self.infos}

    async def call(self, qualified, args):
        self.calls.append((qualified, dict(args)))
        if qualified == STATE:
            return {"is_error": False, "text": json.dumps(ALIVE)}
        if qualified in ("x64dbg__BreakAtApiAndInspect", "x64dbg__BreakAndInspect"):
            return {"is_error": False, "text": json.dumps(self.brk)}
        return {"is_error": False, "text": f"{qualified} ok"}


class TeamModel:
    """Plays a script per agent (`lead` or a role name), then finishes. Records each request."""
    available = True

    def __init__(self, scripts):
        self.scripts = {k: list(v) for k, v in scripts.items()}
        self.requests = []

    async def run(self, system, history, tools, on_delta):
        who = next((name for name in self.scripts if f"## Your role: {name}" in system), "lead")
        self.requests.append({"who": who, "names": [t["name"] for t in tools]})
        script = self.scripts.get(who) or []
        if script:
            return TurnResult("", list(script.pop(0)), "tool_use", dict(_ZERO))
        return TurnResult("Done.", [], "end", dict(_ZERO))


async def _nothing(*_a, **_k):
    return None


@pytest.fixture()
def env(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "WORKSPACE_DIR", tmp_path)
    monkeypatch.setattr(config, "LLM_PROVIDER", "anthropic")
    monkeypatch.setattr(config, "SAFETY_MODE", "autonomous")
    monkeypatch.setattr(config, "DEPLOYMENT_PROFILE", "workstation")
    monkeypatch.setattr(config, "ALLOW_UNISOLATED_EXECUTION", True)
    monkeypatch.setattr(config, "LOOP_STALL_LIMIT", 99)
    monkeypatch.setattr(agent, "_ensure_static", _nothing)
    return monkeypatch


def _session(mode="dynamic"):
    s = Session(name="b28")
    s.mode = mode
    s.target_path = "/cases/acme/Launcher.exe"

    async def request_approval(tool, args, reason, **kw):
        return True

    s.request_approval = request_approval
    return s


def _dispatch(s, host, call, offered=None):
    return asyncio.run(agent._dispatch(s, host, ToolRegistry(host), call, offered=offered))


def _as_role(s, name):
    s.active_role = team.load_roles()[name]
    return s


# =========================================================================== 1. phantom pauses
def test_a_delegation_in_the_step_a_role_paused_is_not_run_and_keeps_the_saved_thread(env):
    host = Host()
    pause = ToolCall("p1", "wait_for_reload", {"kind": "operator_action",
                                               "reason": "1. Load the target in x64dbg",
                                               "next_plan": "Break on CreateProcessA"})
    model = TeamModel({
        "lead": [[ToolCall("l1", "delegate", {"role": "dynamic", "task": "Check C-63fb4280."}),
                  ToolCall("l2", "delegate", {"role": "dynamic", "task": "Check C-8d16167c."}),
                  ToolCall("l3", "delegate", {"role": "static", "task": "Trace ReadFile."})]],
        "dynamic": [[pause]],
        "static": [[ToolCall("s1", "ghidra__decompile_function", {"name": "FUN_00413165"})]]})
    env.setattr(agent, "get_llm", lambda *a, **k: model)
    s = _session()
    asyncio.run(agent.run_turn(s, host=host, registry=ToolRegistry(host),
                               user_text="Validate the leads", agent_mode="team"))
    # One role ran, once; the other two delegations started nothing.
    assert [r["who"] for r in model.requests].count("dynamic") == 1
    assert "static" not in [r["who"] for r in model.requests]
    assert [(r["role"], r["paused"]) for r in s.role_reports] == [("dynamic", True)]
    assert not any(q == "ghidra__decompile_function" for q, _ in host.calls)
    # The paused role's thread is the one that paused, with its own brief and its pause.
    thread = s.role_threads["dynamic"]
    assert any("C-63fb4280" in str(m.get("content")) for m in thread)
    assert not any("C-8d16167c" in str(m.get("content")) for m in thread)
    assert any(c.get("id") == "p1" for m in thread for c in m.get("tool_calls") or [])
    # The lead is told exactly why, for each delegation after the pause.
    results = {r["id"]: r["content"] for m in s.messages if m.get("role") == "tool"
               for r in m["results"]}
    want = team.PAUSED_NOT_RUN.format(role="dynamic")
    assert results["l2"] == want and results["l3"] == want
    assert results["l1"].startswith("[dynamic PAUSED")
    # The turn ended on the pause, which waits for the operator.
    assert s.pending_reload["role"] == "dynamic" and not s.awaiting_reload


def test_the_not_run_text_is_said_before_anything_on_the_session_changes(env):
    s = _session()
    s.awaiting_reload = True
    s.pending_reload = {"role": "dynamic"}
    s.role_threads["dynamic"] = [{"role": "user", "content": "brief-77"}]
    host = Host()
    ctx = {"host": host, "registry": ToolRegistry(host), "llm": TeamModel({}),
           "provider_name": "anthropic", "model_name": "m", "delta": _nothing}
    text = asyncio.run(team.run_role(s, ctx, "static", "Trace it.", call_id="c9"))
    assert text == "Not run: the turn is paused for the operator (dynamic asked). Delegate " \
                   "again after the operator acts."
    assert s.role_threads["dynamic"] == [{"role": "user", "content": "brief-77"}]
    assert s.role_reports == [] and s.active_role is None


# =========================================================================== 2. who may pause
@pytest.mark.parametrize("role, allowed", [
    ("dynamic", True),        # mode: dynamic, x64dbg and frida
    ("reconstruct", True),    # names wait_for_reload in meta_tools (Ghidra GUI steps)
    ("artifacts", True),      # artifacts scope: a capture the operator records
    ("deployment", True),     # procmon among its servers: it may read procmon captures
    ("static", False), ("recon", False), ("validator", False)])
def test_only_runtime_capable_roles_may_pause(role, allowed):
    s = _as_role(Session(name="q5"), role)
    assert agent.may_pause(s) is allowed
    assert agent.may_pause(Session(name="single")) is True


def test_a_custom_role_with_frida_or_dynamic_mode_may_pause():
    s = Session(name="q5c")
    s.active_role = {"name": "hooker", "servers": ["frida"]}
    assert agent.may_pause(s)
    s.active_role = {"name": "runner", "servers": ["ghidra"], "mode": "dynamic"}
    assert agent.may_pause(s)
    s.active_role = {"name": "reader", "servers": ["ghidra"], "artifacts": "none"}
    assert not agent.may_pause(s)


@pytest.mark.parametrize("provider", ["anthropic", "local"])
def test_wait_for_reload_is_offered_only_where_a_pause_is_allowed(env, provider):
    """Cloud and compact alike. The static role runs in a dynamic project here, so a compact
    model's mode set (LOCAL_META_TOOLS["dynamic"]) would name the tool: it is still not sent."""
    env.setattr(config, "LOCAL_NUM_CTX", 16384)
    host = Host(frida=True)
    reg = ToolRegistry(host)
    names = {r: {t["name"] for t in agent.build_tools(_as_role(_session(), r), reg,
                                                      provider=provider)}
             for r in ("static", "dynamic", "reconstruct")}
    assert "wait_for_reload" not in names["static"]
    assert "wait_for_reload" in names["dynamic"] and "wait_for_reload" in names["reconstruct"]


def test_a_role_that_may_not_pause_is_refused_with_what_to_do(env):
    s = _as_role(_session(), "static")
    host = Host()
    out = _dispatch(s, host, ToolCall("w1", "wait_for_reload", {
        "kind": "process_ended", "reason": "x64dbg has no debuggee"}),
        offered=frozenset({"search_tools", "add_finding"}))
    assert out["content"] == ("Not available to the static role: say in your result what the "
                              "operator or the dynamic role must do.")
    assert out["is_error"] and not s.awaiting_reload and host.calls == []


def test_search_tools_does_not_load_wait_for_reload_for_a_role_that_may_not_pause():
    s = _as_role(Session(name="q5s"), "static")
    assert agent._load_meta(s, "wait_for_reload") == ("", False)
    s = _as_role(Session(name="q5d"), "dynamic")
    assert agent._load_meta(s, "wait_for_reload")[1] is True


def test_a_claimed_exit_with_no_debugger_to_check_is_refused_not_paused(env):
    """The probe is `unavailable` (no state tool, or none in the role's servers): the claim is
    refused with the way out; an operator action still pauses."""
    s = _session()
    out = _dispatch(s, Host(x64dbg=False), ToolCall("w1", "wait_for_reload", {
        "kind": "process_ended", "reason": "process exited"}))
    assert out["content"].startswith("Not paused: ReTrace cannot check the debuggee")
    assert "kind=operator_action" in out["content"] and not s.awaiting_reload
    s2 = _as_role(_session(), "reconstruct")
    host = Host()
    assert _dispatch(s2, host, ToolCall("w2", "wait_for_reload", {
        "reason": "process exited"}))["content"].startswith("Not paused: ReTrace cannot check")
    out = _dispatch(s2, host, ToolCall("w3", "wait_for_reload", {
        "kind": "operator_action", "reason": "1. Run the IDR export in the GUI"}))
    assert out["content"].startswith("PAUSED") and s2.awaiting_reload and host.calls == []


# =========================================================================== 3. missed breaks
def _ledger_project(env):
    """A launcher with a HIGH CreateProcessA lead at 0x401234 and x64dbg connected."""
    env.setattr(config, "FINDING_AUTHORITY", "llm")
    from reforge import evidence
    s = _session()
    eid = s.add_evidence(evidence.make(
        "ghidra", "ghidra__get_function_xrefs: CreateProcessA",
        "From 00401234 in FUN_00401000 [UNCONDITIONAL_CALL]",
        tool_name="ghidra__get_function_xrefs", location={"function": "CreateProcessA"}))
    s.add_finding({"title": "Command injection via CreateProcessA", "severity": "HIGH",
                   "location": "FUN_00401000 @ 0x00401234", "cwe": "CWE-78",
                   "status": "HYPOTHESIS", "description": "The command line is built from argv.",
                   "evidence_refs": [eid]}, origin=intake.ORIGIN_LLM)
    s.note_agent_run([{"server": "ghidra", "state": "connected", "tools": 30},
                      {"server": "x64dbg", "state": "connected", "tools": 20}])
    entry = next(e for e in ledger.entries(s) if e.get("address") == "0x401234")
    return s, entry["id"]


_BREAK = ToolCall("b1", "x64dbg__BreakAtApiAndInspect",
                  {"module": "kernel32.dll", "api": "CreateProcessA"})
#: A break at the item's own call site (the fix round: a break on the API settles nothing).
_BREAK_AT = ToolCall("b1", "x64dbg__BreakAndInspect", {"addr": "0x401234"})


@pytest.mark.parametrize("answer, kind", [(ENDED, "ended"), (TIMED_OUT, "not_reached")])
def test_a_break_the_target_never_reached_lets_the_model_settle_blocked(env, answer, kind):
    s, eid = _ledger_project(env)
    with pytest.raises(ledger.OutcomeRejected, match="ReTrace's own record of the block"):
        ledger.record(s, eid, "blocked", reason="It needs arguments.", evidence_refs=[],
                      origin="llm")
    s._sent_tools = ["settle_callsite"]
    out = _dispatch(s, Host(brk=answer), _BREAK_AT)
    assert s.investigation_log[-1][debuggee_gate.MISSED_FIELD] == kind
    # The answer says what to do instead of the same run, and how to settle the item; since
    # batch 30 it also names the input set the run used (none set by ReTrace here).
    assert debuggee_gate.missed_note(kind, True, *runtime_inputs.current(s, None)) \
        in out["content"]
    assert "none set by ReTrace" in out["content"]
    assert "command-line parser" in out["content"] and "settle_callsite" in out["content"]
    e = ledger.record(s, eid, "blocked", reason="The parser needs more than 8 arguments.",
                      evidence_refs=[], origin="llm")
    assert e["outcome"] == "blocked"


def test_a_stop_elsewhere_or_a_break_on_another_call_is_no_block(env):
    s, eid = _ledger_project(env)
    out = _dispatch(s, Host(brk=ELSEWHERE), _BREAK)
    assert debuggee_gate.MISSED_FIELD not in s.investigation_log[-1]
    assert "[ReTrace: the" not in out["content"]
    _dispatch(s, Host(brk=ENDED), ToolCall("b2", "x64dbg__BreakAtApiAndInspect",
                                          {"module": "kernel32.dll", "api": "ReadFile"}))
    with pytest.raises(ledger.OutcomeRejected, match="ReTrace's own record of the block"):
        ledger.record(s, eid, "blocked", reason="r", evidence_refs=[], origin="llm")


def test_the_settle_hint_is_said_only_when_settle_callsite_is_offered(env):
    s, _ = _ledger_project(env)
    s._sent_tools = ["search_tools"]
    out = _dispatch(s, Host(brk=ENDED), _BREAK)
    assert debuggee_gate.missed_note("ended", False, *runtime_inputs.current(s, None)) \
        in out["content"]
    assert "settle_callsite" not in out["content"]


@pytest.mark.parametrize("bare, answer, want", [
    ("BreakAndInspect", ENDED, "ended"), ("BreakAtApiAndInspect", TIMED_OUT, "not_reached"),
    ("BreakAndInspect", ELSEWHERE, ""), ("BreakAndInspect", {**ENDED, "hit": True}, ""),
    ("WaitForBreak", {"paused": False, "state": "terminated"}, ""),
    ("BreakAndInspect", {"error": "not ready", "detail": "no_debuggee"}, ""),
    ("BreakAndInspect", "not json", "")])
def test_reading_a_missed_break(bare, answer, want):
    text = answer if isinstance(answer, str) else json.dumps(answer)
    assert debuggee_gate.missed_break(bare, {"is_error": False, "text": text}, True) == want
    assert debuggee_gate.missed_break(bare, {"is_error": True, "text": text}, True) == ""


def test_the_settle_description_names_the_missed_break():
    spec = agent.SETTLE_CALLSITE["description"]
    assert "breakpoint was never reached" in spec and "missing input" in spec


# =========================================================================== 4. guidance
@pytest.mark.parametrize("path", ["reforge/roles/dynamic.md", "reforge/prompts/dynamic_analysis.md",
                                  "reforge/prompts/local_dynamic.md"])
def test_the_dynamic_guidance_says_to_find_the_input_the_target_gives_up_on(path):
    """The compact prompt says it in fewer words (its step budget is full): the inputs to look
    for, the smallest one, how to run with it, one input per run."""
    text = " ".join((ROOT / path).read_text(encoding="utf-8").split())
    assert "command" in text and "registry" in text and "environment" in text
    assert "smallest" in text and "Frida spawn" in text and "operator" in text
    assert "one input per run" in text.lower()

# =========================================================================== 5. fallback reason
class _Status(Exception):
    def __init__(self, status_code):
        super().__init__("upstream said: <html>secret body</html>")
        self.status_code = status_code


def test_the_failure_reason_is_a_status_or_a_class_never_a_body():
    import httpx
    assert agent.failure_reason(_Status(429)) == "HTTP 429"
    assert agent.failure_reason(httpx.ReadTimeout("slow")) == "ReadTimeout"
    assert agent.failure_reason(TimeoutError("x")) == "TimeoutError"
    assert "secret" not in agent.failure_reason(_Status(None))


def test_a_fallback_row_keeps_its_reason_through_the_journal_and_the_report():
    row = {"call_id": "0" * 32, "ts": 1.0, "provider": "openrouter", "model": "deepseek/v4",
           "cost_note": llm_cost.COST_UNPRICED, "usage": {}, "role": "static",
           "fallback_from": {"provider": "openrouter", "model": "qwen/qwen3-coder",
                             "reason": "HTTP 503"}}
    assert llm_cost.journal_row(row) is not None
    old = {**row, "fallback_from": {"provider": "openrouter", "model": "qwen/qwen3-coder"}}
    assert llm_cost.journal_row(old) is not None                 # rows written before batch 28
    body = {**row, "fallback_from": {**row["fallback_from"], "reason": "upstream said: <b>"}}
    assert llm_cost.journal_row(body) is None
    s = Session(name="fb28")
    s.llm_usage = [row, row, old]
    fired = report_pt.fallbacks_fired(s)
    assert {(f["reason"], f["calls"]) for f in fired} == {("HTTP 503", 2), ("not recorded", 1)}


# =========================================================================== 6. report model cell
def test_the_report_names_the_models_called_and_labels_the_install_default(monkeypatch):
    monkeypatch.setattr(config, "OPERATING_PROFILE", "frontier")
    monkeypatch.setattr(config, "LLM_PROVIDER", "openrouter")
    monkeypatch.setattr(config, "OPENROUTER_MODEL", "deepseek/deepseek-v4.1-flash-1214")
    s = Session("mc28", "mc28")
    fp = report_pt._analysis_config_fingerprint(s)["fingerprint"]
    rows = ([{"provider": "openrouter", "model": "deepseek/deepseek-chat", "role": "lead"}] * 3
            + [{"provider": "openrouter", "model": "moonshotai/kimi-k2.6", "role": "dynamic"}])
    s.llm_usage = [dict(r, ts=1.0, usage={}) for r in rows]
    md = report_pt._reproducibility_section(s)
    row = next(ln for ln in md if ln.startswith("| LLM provider / model"))
    default = report_pt._install_model_text(report_pt._analysis_config_fingerprint(s))
    assert row == ("| LLM provider / model | OpenRouter · deepseek/deepseek-chat (3 calls); "
                   f"OpenRouter · moonshotai/kimi-k2.6 (1 call); install default: {default} |")
    assert "deepseek-v4.1-flash-1214" in default
    assert report_pt._analysis_config_fingerprint(s)["fingerprint"] == fp   # same input


def test_a_bound_project_with_no_call_yet_says_so(monkeypatch):
    monkeypatch.setattr(config, "OPERATING_PROFILE", "frontier")
    monkeypatch.setattr(config, "LLM_PROVIDER", "anthropic")
    monkeypatch.setattr(config, "ANTHROPIC_MODEL", "claude-sonnet-4-5")
    cfg = report_pt._analysis_config_fingerprint()
    assert report_pt._provider_cell(cfg, [], bound=True) == \
        "no model call recorded; install default: anthropic / claude-sonnet-4-5"
    assert report_pt._provider_cell(cfg) == "anthropic / claude-sonnet-4-5"
