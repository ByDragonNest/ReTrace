"""Batch 28 team fix round (branch fix28t), after the security and code reviews of team28.

1. S2: a break counts as "not reached" only after a wait of the floor (the tool's 30 s default,
   or most of the ceiling when that is lower), not when the server's deadline fell during a
   resume, and lets the model settle blocked only the items the call names by their own address
   or function: a break on an API is about every call of it.
2. S3: once a call of a step paused the turn, every later call of that step is not run.
3. N8: a pause is recorded whole or not at all; the delegation refusal reads the role safely.
4. The "paused" not-run reason, on the server and in the SPA.
5. One pattern for the fallback reason; a class name that starts with a digit is still a row.
6. A report or an export taken while a turn runs says so.

No model and no debugger run here: models are scripted, the MCP host answers canned replies.
"""
from __future__ import annotations

import asyncio
import json

import pytest

from reforge import agent, debuggee_gate, llm_cost, raw_export, report_pt, runtime_plan, team
from reforge.engine import ledger
from reforge.llm import ToolCall
from reforge.session import Session
from reforge.tool_registry import ToolRegistry
from tests.test_batch28_team import (  # noqa: F401 - the fixture and the fakes
    ENDED,
    TIMED_OUT,
    Host,
    TeamModel,
    _as_role,
    _dispatch,
    _ledger_project,
    _nothing,
    _session,
    env,
)

_API_BREAK = ToolCall("b1", "x64dbg__BreakAtApiAndInspect",
                      {"module": "kernel32.dll", "api": "CreateProcessA"})


def _break_at(addr="0x401234", **kw):
    return ToolCall("b1", "x64dbg__BreakAndInspect", {"addr": addr, **kw})


class _TimedHost(Host):
    """The host's call timeout for the debugger's tools, as the operator's catalogue sets it."""

    def __init__(self, timeout, **kw):
        super().__init__(**kw)
        self.timeout = timeout

    def timeout_for(self, qualified, decision=None):
        return self.timeout


# =========================================================================== 1. the wait floor
@pytest.mark.parametrize("asked, host_timeout, enough", [
    (30, 120, True),       # the default under the default host timeout: ceiling 90
    (29, 120, False),      # under the 30 s default
    (1, 120, False),       # the shortest break the server accepts
    (0, 120, False),       # the server waits 1 s for it
    (600, 120, True),      # lowered to the ceiling, 90 s
    (20, 40, True),        # ceiling 20 s: 80% of it is the floor (16 s)
    (15, 40, False),
    (30, 40, True),        # lowered to the 20 s ceiling, still over the floor
    ("30", 120, True),     # the server reads a numeric string
    ("soon", 120, False)])
def test_a_wait_counts_only_from_the_floor(asked, host_timeout, enough):
    assert debuggee_gate.waited_long_enough(asked, host_timeout) is enough


def test_the_wait_constants_match_the_x64dbg_server():
    """The host mirrors the server's wait (servers/x64dbg.py); a change there must show here."""
    import inspect
    import os
    import re

    from servers import x64dbg
    assert x64dbg.BREAK_MARGIN == debuggee_gate.BREAK_MARGIN
    for bare in debuggee_gate.BREAK_TOOLS:
        default = inspect.signature(getattr(x64dbg, bare)).parameters["timeout_seconds"].default
        assert default == debuggee_gate.BREAK_DEFAULT_WAIT
    src = inspect.getsource(x64dbg.break_wait_ceiling)
    assert re.search(rf"min\({debuggee_gate.BREAK_WAIT_MAX}, host - BREAK_MARGIN\)", src)
    old = os.environ.get("RETRACE_TOOL_TIMEOUT")
    try:
        os.environ["RETRACE_TOOL_TIMEOUT"] = "40"
        assert x64dbg.break_wait_ceiling() == 20
    finally:
        if old is None:
            os.environ.pop("RETRACE_TOOL_TIMEOUT", None)
        else:
            os.environ["RETRACE_TOOL_TIMEOUT"] = old


def test_a_short_timed_out_break_is_not_a_block_but_a_short_wait_that_ended_is(env):
    s, eid = _ledger_project(env)
    s._sent_tools = ["settle_callsite"]
    out = _dispatch(s, Host(brk=TIMED_OUT), _break_at(timeout_seconds=1))
    assert debuggee_gate.MISSED_FIELD not in s.investigation_log[-1]
    assert "[ReTrace: the" not in out["content"]
    with pytest.raises(ledger.OutcomeRejected, match="ReTrace's own record of the block"):
        ledger.record(s, eid, "blocked", reason="It needs arguments.", evidence_refs=[],
                      origin="llm")
    # The process terminated: how long the wait was does not matter.
    out = _dispatch(s, Host(brk=ENDED), _break_at(timeout_seconds=1))
    assert s.investigation_log[-1][debuggee_gate.MISSED_FIELD] == "ended"
    assert ledger.record(s, eid, "blocked", reason="It exits without arguments.",
                         evidence_refs=[], origin="llm")["outcome"] == "blocked"


def test_the_floor_follows_the_hosts_timeout_for_the_debugger(env):
    s, _ = _ledger_project(env)
    _dispatch(s, _TimedHost(40, brk=TIMED_OUT), _break_at(timeout_seconds=20))
    assert s.investigation_log[-1][debuggee_gate.MISSED_FIELD] == "not_reached"
    _dispatch(s, _TimedHost(120, brk=TIMED_OUT), _break_at(timeout_seconds=20))
    assert debuggee_gate.MISSED_FIELD not in s.investigation_log[-1]


def test_a_deadline_that_fell_during_a_resume_is_not_a_missed_break(env):
    s, eid = _ledger_project(env)
    resumed = {**TIMED_OUT, "deadline_during_resume": True,
               "passed_stops": [{"at": "0x77001000", "why": "the loader breakpoint"}]}
    _dispatch(s, Host(brk=resumed), _break_at())
    assert debuggee_gate.MISSED_FIELD not in s.investigation_log[-1]
    with pytest.raises(ledger.OutcomeRejected, match="ReTrace's own record of the block"):
        ledger.record(s, eid, "blocked", reason="r", evidence_refs=[], origin="llm")
    reading = {"is_error": False, "text": json.dumps(resumed)}
    assert debuggee_gate.missed_break("BreakAndInspect", reading, True) == ""


@pytest.mark.parametrize("answer", [ENDED, TIMED_OUT])
def test_a_missed_break_on_the_api_settles_no_call_site_of_it(env, answer):
    s, eid = _ledger_project(env)
    s._sent_tools = ["settle_callsite"]
    out = _dispatch(s, Host(brk=answer), _API_BREAK)
    # Still read as missed, and the answer still says what to do instead ...
    assert s.investigation_log[-1][debuggee_gate.MISSED_FIELD]
    assert "item's own address" in out["content"]
    # ... but the API is called from more places than this item: no block for it.
    with pytest.raises(ledger.OutcomeRejected, match="ReTrace's own record of the block"):
        ledger.record(s, eid, "blocked", reason="It needs arguments.", evidence_refs=[],
                      origin="llm")


def test_a_missed_break_at_another_call_site_of_the_api_settles_not_this_one(env):
    s, eid = _ledger_project(env)
    _dispatch(s, Host(brk=ENDED), _break_at("0x402000"))
    with pytest.raises(ledger.OutcomeRejected, match="ReTrace's own record of the block"):
        ledger.record(s, eid, "blocked", reason="It exits first.", evidence_refs=[],
                      origin="llm")
    _dispatch(s, Host(brk=ENDED), _break_at("00401234"))          # any spelling of its address
    assert ledger.record(s, eid, "blocked", reason="It exits first.", evidence_refs=[],
                         origin="llm")["outcome"] == "blocked"


def test_a_refused_call_on_the_api_still_settles_its_call_sites(env):
    """The narrowing is for missed breaks: a refusal of a run about the API is unchanged."""
    s, eid = _ledger_project(env)
    s.investigation_log.append({"tool": "x64dbg__BreakAtApiAndInspect", "approved": False,
                                "args": {"module": "kernel32.dll", "api": "CreateProcessA"}})
    assert ledger.record(s, eid, "blocked", reason="The operator denied the run.",
                         evidence_refs=[], origin="llm")["outcome"] == "blocked"


# =========================================================================== 2. the step after a pause
def test_every_call_after_the_pause_in_its_step_is_not_run(env):
    host = Host(brk=ENDED)
    s, eid = _ledger_project(env)
    pause = ToolCall("p1", "wait_for_reload", {"kind": "operator_action",
                                               "reason": "1. Load the target in x64dbg"})
    settle = ToolCall("s1", "settle_callsite", {"entry_id": eid, "outcome": "blocked",
                                                "reason": "It exits first."})
    plan = ToolCall("r1", "propose_runtime_plan", {"steps": [{"tool": "x64dbg__DebugRun"}]})
    finding = ToolCall("f1", "add_finding", {"title": "Command injection", "severity": "HIGH"})
    model = TeamModel({"lead": [[pause, _break_at(), settle, plan, finding]]})
    env.setattr(agent, "get_llm", lambda *a, **k: model)
    findings = len(s.findings)
    before = [(e["id"], e["outcome"]) for e in ledger.entries(s)]
    asyncio.run(agent.run_turn(s, host=host, registry=ToolRegistry(host),
                               user_text="Validate the lead", agent_mode="single"))
    results = {r["id"]: r for m in s.messages if m.get("role") == "tool" for r in m["results"]}
    assert results["p1"]["content"].startswith("PAUSED")
    for cid in ("b1", "s1", "r1", "f1"):
        assert results[cid]["content"] == team.PAUSED_CALL_NOT_RUN
        assert results[cid]["is_error"]
    assert team.PAUSED_CALL_NOT_RUN.startswith("Not run: the turn is paused for the operator")
    # Nothing ran, nothing was settled, planned or added; the pause waits for the operator.
    assert not any(q.endswith("BreakAndInspect") for q, _ in host.calls)
    assert [(e["id"], e["outcome"]) for e in ledger.entries(s)] == before
    assert runtime_plan.plans(s) == {}
    assert len(s.findings) == findings
    assert s.pending_reload["reason"] and len(model.requests) == 1


def test_a_call_before_the_pause_runs(env):
    host = Host()
    s = _session()
    model = TeamModel({"lead": [[ToolCall("d1", "ghidra__decompile_function", {"name": "f"}),
                                 ToolCall("p1", "wait_for_reload", {
                                     "kind": "operator_action", "reason": "1. Start it"})]]})
    env.setattr(agent, "get_llm", lambda *a, **k: model)
    asyncio.run(agent.run_turn(s, host=host, registry=ToolRegistry(host),
                               user_text="Go", agent_mode="single"))
    assert host.calls[0][0] == "ghidra__decompile_function" and s.pending_reload


def test_a_new_turn_starts_unpaused(env):
    host = Host()
    s = _session()
    s.awaiting_reload = True                  # left set by a turn that ended without clearing it
    model = TeamModel({"lead": [[ToolCall("d1", "ghidra__decompile_function", {"name": "f"})]]})
    env.setattr(agent, "get_llm", lambda *a, **k: model)
    asyncio.run(agent.run_turn(s, host=host, registry=ToolRegistry(host),
                               user_text="Go", agent_mode="single"))
    assert host.calls and host.calls[0][0] == "ghidra__decompile_function"


# =========================================================================== 3. a pause is whole
def test_a_pause_that_fails_while_it_is_built_leaves_no_half_state(env):
    s = _session()

    def requester():
        raise RuntimeError("no requester")

    s.requester = requester
    with pytest.raises(RuntimeError):
        _dispatch(s, Host(), ToolCall("p1", "wait_for_reload", {
            "kind": "operator_action", "reason": "1. Load it"}))
    assert not s.awaiting_reload and s.pending_reload is None


def test_a_delegation_while_paused_without_a_record_names_the_agent(env):
    s = _session()
    s.awaiting_reload = True
    s.pending_reload = None
    host = Host()
    ctx = {"host": host, "registry": ToolRegistry(host), "llm": TeamModel({}),
           "provider_name": "anthropic", "model_name": "m", "delta": _nothing}
    text = asyncio.run(team.run_role(s, ctx, "static", "Trace it.", call_id="c9"))
    assert text == team.PAUSED_NOT_RUN.format(role="the agent")


# =========================================================================== 4. "paused" reason
def test_the_server_names_a_delegation_after_a_pause_paused():
    from reforge import server

    s = Session(name="t")
    s.messages = [
        {"role": "user", "content": "Validate"},
        {"role": "assistant", "text": "", "tool_calls": [
            {"id": "d1", "name": "delegate", "input": {"role": "dynamic", "task": "Break"}},
            {"id": "d2", "name": "delegate", "input": {"role": "static", "task": "Trace"}}]},
        {"role": "tool", "results": [
            {"id": "d1", "content": "[dynamic PAUSED - waiting for the operator; 0 new]",
             "is_error": False},
            {"id": "d2", "content": team.PAUSED_NOT_RUN.format(role="dynamic"),
             "is_error": False}]}]
    roles = [it for it in server._transcript(s) if it["t"] == "role"]
    assert [(r["role"], r["status"], r["reason"]) for r in roles] == [
        ("dynamic", "paused", None), ("static", "not_run", "paused")]
    assert ("Not run: the turn is paused for the operator", "paused") in server._NOT_RUN
    assert team.PAUSED_NOT_RUN.startswith(team.PAUSED_PREFIX)
    assert team.PAUSED_PREFIX == "Not run: the turn is paused for the operator"


# =========================================================================== 5. fallback reason
def test_a_class_name_that_starts_with_a_digit_keeps_its_row():
    odd = type("3xxError", (Exception,), {})
    assert agent.failure_reason(odd("body")) == "3xxError"
    assert agent.failure_reason(type("Ошибка", (Exception,), {})("x")) == "Exception"
    row = {"call_id": "0" * 32, "ts": 1.0, "provider": "openrouter", "model": "deepseek/v4",
           "cost_note": llm_cost.COST_UNPRICED, "usage": {}, "role": "static",
           "fallback_from": {"provider": "openrouter", "model": "qwen/qwen3-coder",
                             "reason": agent.failure_reason(odd("body"))}}
    assert llm_cost.journal_row(row) is not None
    s = Session(name="fb28d")
    s.llm_usage = [row]
    assert [f["reason"] for f in report_pt.fallbacks_fired(s)] == ["3xxError"]


@pytest.mark.parametrize("reason", ["HTTP 503", "ReadTimeout", "_Private", "3xx", "x" * 64])
def test_the_journal_and_the_report_accept_the_same_reasons(reason):
    assert llm_cost.FALLBACK_REASON.match(reason)
    assert report_pt._fallback_reason_text({"reason": reason}) == reason


@pytest.mark.parametrize("reason", ["HTTP 999", "x" * 65, "a b", "ok\n", ""])
def test_the_journal_and_the_report_refuse_the_same_reasons(reason):
    assert not llm_cost.FALLBACK_REASON.match(reason)
    assert report_pt._fallback_reason_text({"reason": reason}) == "not recorded"


# =========================================================================== 6. taken while running
def _project(busy):
    s = Session(name="running28")
    s.busy = busy
    return s


def test_a_report_taken_while_a_turn_runs_says_so():
    data = report_pt.reproducibility(_project(True))
    assert data["generated_while_running"] is True
    section = "\n".join(report_pt._reproducibility_section(_project(True)))
    assert f"; {report_pt.RUNNING_NOTE} |" in section
    cover = "\n".join(report_pt._cover(_project(True), "the target"))
    assert f"> **Draft:** {report_pt.RUNNING_NOTE}." in cover
    assert report_pt.RUNNING_NOTE == "generated while the analysis was running; counts may change"


def test_a_report_taken_between_turns_does_not():
    data = report_pt.reproducibility(_project(False))
    assert data["generated_while_running"] is False
    section = "\n".join(report_pt._reproducibility_section(_project(False)))
    assert report_pt.RUNNING_NOTE not in section
    assert report_pt.RUNNING_NOTE not in "\n".join(report_pt._cover(_project(False), "t"))


@pytest.mark.parametrize("busy", [True, False])
def test_the_export_and_the_bundle_say_when_a_turn_was_running(busy):
    md = raw_export.build_markdown(_project(busy))
    head = md.split("\n> ", 1)[0]
    assert (report_pt.RUNNING_NOTE in head) is busy
    assert raw_export.build_bundle(_project(busy))["generated_while_running"] is busy
