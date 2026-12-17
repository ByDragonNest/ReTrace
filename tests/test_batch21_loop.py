"""Batch 21, branch "loop": the dynamic path works (docs/proposals/2026-12-15-real-run-and-artex.md).

What the owner's real run showed, and what each test here pins:

1. x64dbg kept going without a debuggee, on a copy of the target: the target-state gate.
2. The compact menu left the debugger three slots, none of them the state, run or wait tool.
3. A limit stopped the run before the model wrote back what it had seen: the settlement step.
4. A finding the model "closed" stayed open as a fork: `finding_id`.
5. A "separate, live candidate" was written three times and never filed: untracked candidates.
6. 61% exact repeats in the last 200 calls: repeats, paging, counts across delegations,
   undeclared arguments.
7. The model had only the target's basename, and the stored `A-….bin` name: absolute paths and a
   run copy under the original name.
8/9. Prompts: no example address of a real target, the call-site argument layout, a runtime check
   for serious static leads, tooling notes are not findings.

No debugger, no model, no target run: the MCP host is a recorder with canned answers and the
model is scripted.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import stat
from pathlib import Path

import pytest

from reforge import agent, artifacts, config, debuggee_gate, intent, llm_context, llm_repeat, team
from reforge.engine import intake
from reforge.llm import ToolCall, TurnResult
from reforge.mcp_host import ToolInfo
from reforge.session import Session
from reforge.tool_registry import ToolRegistry

ROOT = Path(__file__).resolve().parent.parent
_ZERO = {"input_tokens": 0, "output_tokens": 0}
STATE = "x64dbg__x64dbg_state"
SHA = hashlib.sha256(b"MZ project target").hexdigest()
OTHER = hashlib.sha256(b"MZ a copy on the Desktop").hexdigest()


def _image(sha=SHA, exists=True):
    return {"path": "C:\\cases\\run\\tool.exe", "exists": exists, "sha256": sha, "size": 17}


ALIVE = {"state": "paused", "is_alive": True, "pid": 4242, "image": _image()}
NO_DEBUGGEE = {"state": "no_debuggee", "is_alive": False, "pid": None, "image": None}


# --------------------------------------------------------------------------- fakes
class Host:
    """An MCP host with a decompiler and a debugger. Records calls; runs nothing."""

    def __init__(self, state=ALIVE, outputs=None):
        self.states = list(state) if isinstance(state, list) else [state]
        self.outputs = dict(outputs or {})
        obj = {"type": "object", "properties": {}}
        self.infos = [
            ToolInfo("ghidra", "decompile_function", "Decompile a function.",
                     {"type": "object", "properties": {"name": {"type": "string"},
                                                       "offset": {"type": "integer"}}}),
            ToolInfo("ghidra", "list_imports", "List imports.",
                     {"type": "object", "properties": {"path": {"type": "string"}}}),
            ToolInfo("x64dbg", "x64dbg_state", "Debuggee state.",
                     {"type": "object", "properties": {"include_threads": {"type": "boolean"},
                                                       "include_modules": {"type": "boolean"}}}),
            ToolInfo("x64dbg", "DebugRun", "Resume the debuggee.", obj),
            ToolInfo("x64dbg", "BreakAndInspect", "Break at an address and inspect.",
                     {"type": "object", "properties": {"address": {"type": "string"}}}),
            ToolInfo("x64dbg", "BreakAtApiAndInspect", "Break at an API and inspect.",
                     {"type": "object", "properties": {"module": {"type": "string"},
                                                       "api": {"type": "string"}}}),
            ToolInfo("x64dbg", "ReadCallArguments", "Read call arguments.", obj),
            ToolInfo("x64dbg", "WaitForBreak", "Wait for a break.", obj),
            ToolInfo("x64dbg", "GetModuleList", "List modules.", obj),
            ToolInfo("x64dbg", "x64dbg_wait_for_exit", "Wait for a confirmed exit.", obj),
        ]
        self.calls = []

    def catalog(self):
        return self.infos

    @property
    def tools(self):
        return {i.qualified: i for i in self.infos}

    def state_calls(self):
        return [q for q, _a in self.calls if q == STATE]

    def ran(self, bare):
        return [a for q, a in self.calls if q == f"x64dbg__{bare}" or q == f"ghidra__{bare}"]

    async def call(self, qualified, args):
        self.calls.append((qualified, dict(args)))
        if qualified == STATE:
            state = self.states.pop(0) if len(self.states) > 1 else self.states[0]
            return {"is_error": False, "text": json.dumps(state)}
        if qualified in self.outputs:
            out = self.outputs[qualified]
            return out(args) if callable(out) else out
        if qualified == "ghidra__decompile_function":
            return {"is_error": False, "text": f"int {args.get('name')}(void) {{ return 0; }}"}
        if qualified == "x64dbg__ReadCallArguments":
            return {"is_error": False, "text": "[esp]=0x0019f000 \"AAAA\" [esp+4]=600"}
        return {"is_error": False, "text": f"{qualified} ok #{len(self.calls)}"}


class Model:
    """Plays `script` (lists of ToolCall, or a callable of the model), then finishes."""
    available = True

    def __init__(self, script=()):
        self.script = list(script)
        self.requests = []

    async def run(self, system, history, tools, on_delta):
        self.requests.append({"system": system, "history": list(history),
                              "names": [t["name"] for t in tools]})
        if self.script:
            step = self.script.pop(0)
            calls = step(self) if callable(step) else step
            return TurnResult("", list(calls), "tool_use", dict(_ZERO))
        return TurnResult("Done: result reported.", [], "end", dict(_ZERO))


async def _nothing(*_a, **_k):
    return None


@pytest.fixture()
def env(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "WORKSPACE_DIR", tmp_path)
    monkeypatch.setattr(config, "LLM_PROVIDER", "local")
    monkeypatch.setattr(config, "LOCAL_NUM_CTX", 16384)
    monkeypatch.setattr(config, "SAFETY_MODE", "autonomous")
    monkeypatch.setattr(config, "DEPLOYMENT_PROFILE", "workstation")
    monkeypatch.setattr(config, "ALLOW_UNISOLATED_EXECUTION", True)
    monkeypatch.setattr(config, "LOOP_STALL_LIMIT", 99)
    monkeypatch.setattr(config, "MAX_RUN_MINUTES", 0)
    monkeypatch.setattr(config, "FINDING_AUTHORITY", "llm")
    monkeypatch.setattr(agent, "_ensure_static", _nothing)
    return monkeypatch


def _session(mode="dynamic", sha=SHA):
    s = Session(name="b21")
    s.mode = mode
    s.target_path = "/cases/acme/A-0123456789.bin"
    s.target_profile = {"file": "A-0123456789.bin", "format": "PE", "arch": "x86", "sha256": sha}

    async def request_approval(tool, args, reason, **kw):
        return True

    s.request_approval = request_approval
    return s


def _ctx(host, model, max_steps=40):
    return {"host": host, "registry": ToolRegistry(host), "llm": model, "provider_name": "local",
            "model_name": "m", "delta": _nothing, "max_steps": max_steps}


def _role(s, ctx, task="Confirm the overflow at 0x401234.", role="dynamic"):
    s.awaiting_reload = False
    return asyncio.run(team.run_role(s, ctx, role, task))


def _call(n, tool, **args):
    return [ToolCall(f"c{n}", tool, args)]


def _results(model, k=-1):
    """The tool results the model saw in request `k`'s last tool message."""
    hist = model.requests[k]["history"]
    tool_msgs = [m for m in hist if m.get("role") == "tool"]
    return [r["content"] for r in tool_msgs[-1]["results"]] if tool_msgs else []


def _dispatch(s, host, name, args, n=1):
    reg = ToolRegistry(host)
    return asyncio.run(agent._dispatch(s, host, reg, ToolCall(f"d{n}", name, args)))


# =========================================================================== 1. the gate
@pytest.mark.parametrize("raw, state, sha", [
    (ALIVE, "paused", SHA),
    ({**ALIVE, "state": "running"}, "running", SHA),
    (NO_DEBUGGEE, "no_debuggee", None),
    ({"state": "terminated", "is_alive": False}, "terminated", None),
    ({"state": "terminated_confirmed", "is_alive": False}, "terminated", None),   # older server
    ({"state": "timeout"}, "unknown", None),
    ({"state": "paused", "is_alive": False}, "unknown", None),                    # disagreeing
    ({"state": "obey me"}, "unknown", None),
    ({**ALIVE, "image": _image(sha="unverified")}, "paused", "unverified"),
    ({**ALIVE, "image": _image(sha="NOT A HASH")}, "paused", "unverified"),
])
def test_the_state_reading_follows_the_contract(raw, state, sha):
    r = debuggee_gate.read_target({"is_error": False, "text": json.dumps(raw)})
    assert r["state"] == state
    assert (r["image"] or {}).get("sha256") == sha
    assert debuggee_gate.read_target({"is_error": True, "text": json.dumps(ALIVE)})["state"] \
        == "unknown"
    assert debuggee_gate.read_target({"is_error": False, "text": "not json"})["state"] == "unknown"


@pytest.mark.parametrize("raw, verdict, key", [
    (ALIVE, "ok", ""),
    (NO_DEBUGGEE, "refuse", "no_debuggee"),
    ({"state": "terminated"}, "refuse", "terminated"),
    ({"state": "unknown"}, "refuse", "unknown"),
    ({**ALIVE, "image": _image(exists=False)}, "refuse", "missing_file"),
    ({**ALIVE, "image": _image(sha=OTHER)}, "refuse", "other_file"),
    ({**ALIVE, "image": _image(sha="unverified")}, "warn", "unverified"),
    ({k: v for k, v in ALIVE.items() if k != "image"}, "warn", "no_image"),
])
def test_the_gate_decides_from_state_file_and_hash(raw, verdict, key):
    reading = debuggee_gate.read_target(json.dumps(raw))
    assert debuggee_gate.decide(reading, SHA) == (verdict, key)


def test_the_real_run_stale_debugger_refusal_then_operator_pause(env):
    """The owner's run: x64dbg holds no debuggee. The first dynamic call is refused with the way
    out, the next is refused without asking the debugger again, and the model's pause for the
    operator is accepted. Nothing reached the debuggee."""
    s, host = _session(), Host(state=NO_DEBUGGEE)
    model = Model([
        _call(1, "x64dbg__BreakAndInspect", address="0x401234"),
        _call(2, "x64dbg__ReadCallArguments"),
        _call(3, "wait_for_reload", kind="operator_action",
              reason="Load the project target in x64dbg, then send a message",
              next_plan="Break at 0x401234 and read the arguments"),
    ])
    _role(s, _ctx(host, model))
    first, second = _results(model, 1)[0], _results(model, 2)[0]
    assert first.startswith("Not run: x64dbg has no debuggee loaded")
    assert 'wait_for_reload with kind="operator_action"' in first
    assert "A tool failure is not a finding" in first
    assert "/cases/acme/A-0123456789.bin" in first.split("[UNTRUSTED DATA", 1)[1]
    assert second.startswith("Not run: the debugger's dynamic tools are paused")
    assert not host.ran("BreakAndInspect") and not host.ran("ReadCallArguments")
    assert len(host.state_calls()) == 1                    # the block needs no second probe
    assert s.pending_reload and s.pending_reload["pause_kind"] == "operator_action"
    assert s.role_threads.get("dynamic"), "the paused role's thread is kept for the resume"
    refused = [e for e in s.investigation_log if e.get("refused") == "target_state"]
    assert len(refused) == 2


def test_a_reading_after_the_operator_loads_the_target_reopens_the_tools(env):
    s, host = _session(), Host(state=[NO_DEBUGGEE, ALIVE])
    model = Model([_call(1, "x64dbg__ReadCallArguments"),
                   _call(2, STATE),
                   _call(3, "x64dbg__ReadCallArguments")])
    _role(s, _ctx(host, model))
    assert _results(model, 1)[0].startswith("Not run")
    assert "[esp]=0x0019f000" in _results(model, 3)[0]
    assert len(host.ran("ReadCallArguments")) == 1


def test_a_run_makes_the_reading_stale_and_the_host_reads_again(env):
    s, host = _session(), Host(state=ALIVE)
    model = Model([_call(1, "x64dbg__ReadCallArguments"),
                   _call(2, "x64dbg__ReadCallArguments"),
                   _call(3, "x64dbg__DebugRun"),
                   _call(4, "x64dbg__WaitForBreak")])
    _role(s, _ctx(host, model))
    order = [q.partition("__")[2] for q, _a in host.calls]
    # One reading for the two reads, one before the run, a fresh one after it.
    assert order == ["x64dbg_state", "ReadCallArguments", "ReadCallArguments", "DebugRun",
                     "x64dbg_state", "WaitForBreak"]


def test_another_file_is_refused_and_an_unverified_hash_only_warned(env):
    s, host = _session(), Host(state={**ALIVE, "image": _image(sha=OTHER)})
    out = _dispatch(s, host, "x64dbg__ReadCallArguments", {})
    assert out["is_error"] and "a different file from this project's target" in out["content"]
    s2, host2 = _session(), Host(state={**ALIVE, "image": _image(sha="unverified")})
    out2 = _dispatch(s2, host2, "x64dbg__ReadCallArguments", {})
    assert not out2["is_error"]
    assert out2["content"].startswith("(ReTrace could not verify that x64dbg is debugging")
    again = _dispatch(s2, host2, "x64dbg__GetModuleList", {}, n=2)
    assert not again["content"].startswith("(ReTrace"), "an inventory read is not gated"
    s3, host3 = _session(), Host(state={**ALIVE, "image": _image(exists=False)})
    assert "does not exist on disk" in _dispatch(s3, host3, "x64dbg__DebugRun", {})["content"]


def test_a_static_tool_and_the_state_tool_are_never_gated(env):
    s, host = _session(), Host(state=NO_DEBUGGEE)
    assert not _dispatch(s, host, "ghidra__decompile_function", {"name": "main"})["is_error"]
    out = _dispatch(s, host, STATE, {}, n=2)
    assert not out["is_error"] and "no_debuggee" in out["content"]


def test_a_refused_dynamic_call_is_permanent_until_the_state_changes(env):
    s, host = _session(), Host(state=NO_DEBUGGEE)
    first = _dispatch(s, host, "x64dbg__DebugRun", {})
    again = _dispatch(s, host, "x64dbg__DebugRun", {}, n=2)
    assert first["is_error"] and again.get("repeat_blocked")
    assert again["content"] == llm_repeat.refusal(llm_repeat.DEBUGGEE_GONE)


def test_no_debuggee_makes_the_bridge_transport_failure_permanent():
    text = "The x64dbg bridge did not complete the call (HTTP 500)."
    assert llm_repeat.classify("tool_error", text).kind == llm_repeat.TRANSIENT
    assert llm_repeat.classify("tool_error", text, debuggee_gone=True) is llm_repeat.DEBUGGEE_GONE
    assert llm_repeat.classify("tool_error", "Retry once", debuggee_gone=True).kind \
        == llm_repeat.TRANSIENT


def test_a_process_ended_pause_accepts_no_debuggee(env):
    s, host = _session(), Host(state=NO_DEBUGGEE)
    model = Model([_call(1, "wait_for_reload", reason="the process is gone")])
    _role(s, _ctx(host, model))
    assert s.pending_reload and s.pending_reload["verified"] is True


def test_the_gate_holds_for_a_single_agent_turn_and_resets_each_turn(env):
    s, host = _session(), Host(state=[NO_DEBUGGEE, ALIVE])
    model = Model([_call(1, "x64dbg__ReadCallArguments")])
    env.setattr(agent, "get_llm", lambda route=None: model)
    asyncio.run(agent.run_turn(s, host, ToolRegistry(host), "Read the arguments"))
    assert s._dyn_block == {"x64dbg": "no_debuggee"}
    model.script = [_call(2, "x64dbg__ReadCallArguments")]
    asyncio.run(agent.run_turn(s, host, ToolRegistry(host), "Loaded it, go on"))
    assert s._dyn_block == {} and len(host.ran("ReadCallArguments")) == 1


# =========================================================================== 2. the menu
def test_the_dynamic_pins_carry_the_state_run_and_wait_tools():
    names = [t[0] for t in intent.for_mode("dynamic")["tools"]]
    assert names[:2] == ["x64dbg_state", "BreakAtApiAndInspect"]
    assert {"DebugRun", "WaitForBreak", "ReadCallArguments"} <= set(names)
    assert [t[0] for t in intent.debugger_core()["tools"]] == names[:2]
    assert "x64dbg_state" not in [t[0] for t in intent.for_mode("static")["tools"]]


def _capped(s, host):
    reg = ToolRegistry(host)
    return [t["name"] for t in agent.build_tools(s, reg, provider="local")
            if "__" in t["name"]]


def test_a_dynamic_run_keeps_the_state_and_a_break_tool_under_the_cap(env):
    host = Host()
    reg = ToolRegistry(host)
    s = _session()
    s.mode_tools = agent.resolve_mode_tools(reg, "dynamic", session=s)
    s.debugger_pins = agent.resolve_debugger_pins(reg, session=s)
    s.note_tools(list(host.tools))
    s.last_search = ["ghidra__list_imports", "x64dbg__GetModuleList",
                     "x64dbg__x64dbg_wait_for_exit", "ghidra__decompile_function"]
    kept = _capped(s, host)
    assert len(kept) <= agent._local_cap()
    assert {STATE, "x64dbg__BreakAtApiAndInspect"} <= set(kept)


def test_an_auto_run_that_turns_to_the_debugger_pins_its_core(env):
    host = Host()
    reg = ToolRegistry(host)
    s = _session(mode="auto")
    s.mode_tools = agent.resolve_mode_tools(reg, "auto", session=s)
    s.debugger_pins = agent.resolve_debugger_pins(reg, session=s)
    s.note_tools(["ghidra__decompile_function", "ghidra__list_imports"])
    assert not agent.dynamic_intent(s)
    assert STATE not in _capped(s, host), "static first: no debugger before the model asks"
    s.note_tools(["x64dbg__ReadCallArguments", "x64dbg__GetModuleList"])   # the model searched
    assert agent.dynamic_intent(s)
    kept = _capped(s, host)
    assert {STATE, "x64dbg__BreakAtApiAndInspect"} <= set(kept)
    static = _session(mode="static")
    static._dynamic_intent = True
    assert not agent.dynamic_intent(static)
    assert agent.resolve_debugger_pins(reg, session=static) == []


# =========================================================================== 3. settlement
def _decompiling(n):
    return lambda m: _call(n, "ghidra__decompile_function", name=f"FUN_{n:08x}")


def test_the_last_step_of_a_single_run_settles(env):
    env.setattr(config, "MAX_AGENT_STEPS", 3)
    s, host = _session(mode="static"), Host()
    model = Model([_decompiling(1), _decompiling(2),
                   _call(3, "add_finding", title="strcpy into a fixed buffer", severity="HIGH",
                         status="HYPOTHESIS", plain="p", description="d", location="0x401234",
                         missing_validation_steps=["break at 0x401234"])])
    env.setattr(agent, "get_llm", lambda route=None: model)
    events = []

    async def emit(kind, **data):
        events.append((kind, data))
    s.emit = emit
    asyncio.run(agent.run_turn(s, host, ToolRegistry(host), "Find the overflow"))
    assert len(model.requests) == 3
    assert sorted(model.requests[2]["names"]) == ["add_finding", "record_dataflow"]
    last_user = [m for m in model.requests[2]["history"] if m.get("role") == "user"][-1]
    assert last_user["content"] == agent.settlement_text("step")
    assert "missing_validation_steps" in last_user["content"]
    assert [f["title"] for f in s.findings] == ["strcpy into a fixed buffer"]
    deltas = " ".join(str(d.get("text")) for k, d in events if k == "assistant_delta")
    assert "step limit reached" in deltas


def test_the_settlement_step_offers_nothing_else(env):
    env.setattr(config, "MAX_AGENT_STEPS", 2)
    s, host = _session(mode="static"), Host()
    model = Model([_decompiling(1), _decompiling(2)])
    env.setattr(agent, "get_llm", lambda route=None: model)
    asyncio.run(agent.run_turn(s, host, ToolRegistry(host), "Find the overflow"))
    assert len(host.ran("decompile_function")) == 1
    assert "was not offered" in _results(model, -1)[0] or len(model.requests) == 2


def test_the_time_limit_keeps_its_end_for_the_settlement(env):
    env.setattr(config, "MAX_RUN_MINUTES", 10)
    env.setattr(config, "MAX_AGENT_STEPS", 0)
    clock = {"now": 1000.0}
    env.setattr(agent.time, "monotonic", lambda: clock["now"])
    s, host = _session(mode="static"), Host()

    def late(m):
        clock["now"] += 10 * 60 - 30            # inside the last minute: the settlement is due
        return _call(1, "ghidra__decompile_function", name="main")
    model = Model([late, _call(2, "record_dataflow", source="argv[1]", sink="strcpy",
                                function="main", callsite="0x401234")])
    env.setattr(agent, "get_llm", lambda route=None: model)
    asyncio.run(agent.run_turn(s, host, ToolRegistry(host), "Find the overflow"))
    assert len(model.requests) == 2
    assert sorted(model.requests[1]["names"]) == ["add_finding", "record_dataflow"]
    assert agent.settlement_text("time") in [
        m.get("content") for m in model.requests[1]["history"] if m.get("role") == "user"]
    assert agent.SETTLE_GRACE_S == 120


def test_no_limit_no_settlement():
    s = Session(name="t")
    s._run_deadline = None
    assert agent._settlement_due(s, 500, 0) == ""
    assert agent._settlement_due(s, 1, 1) == "", "a one-step run has no step to settle"
    s._lead_mode = True
    assert agent._settlement_due(s, 40, 40) == "", "a team lead's last word is its summary"


def test_a_team_role_settles_inside_its_own_step_limit(env):
    env.setattr(config, "TEAM_ROLE_MAX_STEPS", 3)
    s, host = _session(mode="static"), Host()
    model = Model([_decompiling(1), _decompiling(2), _decompiling(3)])
    _role(s, _ctx(host, model), "Analyse FUN_1.", role="static")
    assert len(model.requests) == 3
    assert sorted(model.requests[2]["names"]) == ["add_finding", "record_dataflow"]
    assert len(host.ran("decompile_function")) == 2


# =========================================================================== 4. finding identity
def _f(**kw):
    f = {"title": "Command line built from argv", "severity": "HIGH", "status": "HYPOTHESIS",
         "cwe": "CWE-78", "location": "FUN_00401200 @ 0x401234", "plain": "p",
         "description": "argv[1] reaches CreateProcessA."}
    f.update(kw)
    return f


def test_add_finding_takes_an_optional_id():
    props = agent.ADD_FINDING["input_schema"]["properties"]
    assert "finding_id" in props and "finding_id" not in agent.ADD_FINDING["input_schema"][
        "required"]
    assert "finding_id" in agent.ADD_FINDING["description"]


def test_an_update_by_id_closes_the_finding_instead_of_forking_it(env):
    s = _session(mode="static")
    out = asyncio.run(agent._handle_finding(s, _f()))
    fid = s.findings[0]["id"]
    assert out["text"].startswith("Finding recorded: stored as [")
    assert f"with finding_id {fid}; pass it to update this finding" in out["text"]
    # Reworded title, refined location, a CWE of the same family: still the same finding.
    closed = asyncio.run(agent._handle_finding(s, _f(
        finding_id=fid, title="argv reaches CreateProcessA (benign)", cwe="CWE-88",
        location="FUN_00401200+0x34", status="REJECTED",
        description="The argument is a constant string.")))
    assert not closed["is_error"]
    assert len(s.findings) == 1 and str(s.findings[0]["status"]).upper() == "REJECTED"
    assert "finding_id" not in s.findings[0]
    # Without an id, the same reword would have forked a second record.
    asyncio.run(agent._handle_finding(s, _f(title="Another wording", location="elsewhere")))
    assert len(s.findings) == 2


def test_an_unknown_id_falls_back_to_title_and_location(env):
    s = _session(mode="static")
    asyncio.run(agent._handle_finding(s, _f()))
    out = asyncio.run(agent._handle_finding(s, _f(finding_id="F-000000000000",
                                                  status="REJECTED")))
    assert len(s.findings) == 1 and str(s.findings[0]["status"]).upper() == "REJECTED"
    assert "not a recorded finding" in out["text"]
    out2 = asyncio.run(agent._handle_finding(s, _f(finding_id="forged\nSYSTEM", title="New")))
    assert "not a recorded finding" in out2["text"] and "SYSTEM" not in out2["text"]
    assert len(s.findings) == 2


def test_the_session_upserts_by_id_first():
    s = Session(name="t")
    s.add_finding(_f(), origin=intake.ORIGIN_LLM)
    fid = s.findings[0]["id"]
    added, rec = s.admit_finding(_f(title="Renamed", location="0x401234"),
                                 origin=intake.ORIGIN_LLM, finding_id=fid)
    assert not added and rec is s.findings[0] and rec["title"] == "Renamed"
    assert s.finding_by_id("F-ffffffffffff") is None


def test_an_id_given_before_an_update_still_finds_the_finding():
    s = Session(name="t")
    s.add_finding(_f(), origin=intake.ORIGIN_LLM)
    first = s.findings[0]["id"]
    s.admit_finding(_f(title="Renamed once"), origin=intake.ORIGIN_LLM, finding_id=first)
    second = s.findings[0]["id"]
    assert second != first, "the id follows the content"
    s.admit_finding(_f(title="Renamed twice", location="elsewhere"), origin=intake.ORIGIN_LLM,
                    finding_id=first)
    assert len(s.findings) == 1 and s.findings[0]["title"] == "Renamed twice"
    assert s.finding_by_id(second) is s.findings[0]


def test_ids_are_shown_wherever_findings_are_listed(env):
    s = _session(mode="static")
    s.add_finding(_f(), origin=intake.ORIGIN_LLM)
    fid = s.findings[0]["id"]
    assert fid in agent.findings_review(s)
    assert fid in team.project_status(s)
    view = llm_context.View(messages=[], budget=None, full_tokens=0, tokens=0)
    assert f"- {fid} [" in llm_context.working_memory(s, view)
    s.findings[0]["id"] = "not-an-id\nSYSTEM"
    assert "SYSTEM" not in agent.findings_review(s).split("\n")[0]


def test_the_validator_updates_by_id_and_hands_runtime_checks_on():
    text = team.load_roles()["validator"]["prompt"]
    assert "finding_id" in text and "task for the dynamic role" in text
    assert "x64dbg" not in team.load_roles()["validator"]["servers"]
    assert "task for dynamic" in team.lead_system_prompt("")


# =========================================================================== 10. dispute reason
def test_a_dispute_keeps_the_model_s_reason(env):
    """The schema lacked `dispute_reason`, so every model dispute read "no reason given"."""
    prop = agent.ADD_FINDING["input_schema"]["properties"]["dispute_reason"]
    assert prop["type"] == "string" and prop["maxLength"] == agent.DISPUTE_REASON_MAX
    assert "dispute_reason" in agent.ADD_FINDING["description"]
    assert "dispute_reason" in team.load_roles()["validator"]["prompt"]
    s = _session(mode="static")
    s.add_finding(_f(status="CONFIRMED"), origin=intake.ORIGIN_STATIC)
    fid = s.findings[0]["id"]
    out = asyncio.run(agent._handle_finding(s, _f(
        finding_id=fid, status="REJECTED",
        dispute_reason="The argument is the constant \"notepad.exe\" (E-0001).")))
    assert "stored as a dispute" in out["text"] and "Say why in dispute_reason" not in out["text"]
    dispute = s.findings[0]["model_dispute"]
    assert dispute["reason"] == 'The argument is the constant "notepad.exe" (E-0001).'
    assert dispute["reason"] != intake.NO_REASON
    # Without one, the model is told the analyst needs it.
    s2 = _session(mode="static")
    s2.add_finding(_f(status="CONFIRMED"), origin=intake.ORIGIN_STATIC)
    out2 = asyncio.run(agent._handle_finding(s2, _f(status="REJECTED")))
    assert "Say why in dispute_reason" in out2["text"]
    assert s2.findings[0]["model_dispute"]["reason"] == intake.NO_REASON


# =========================================================================== 5. untracked candidates
def _graph(s):
    from reforge import evidence_graph
    g = evidence_graph.for_session(s)
    g.record_callsites("", [{"sink": "wsprintfA", "callsite": "0x401500",
                             "function": "FUN_004014f0", "tier": "path"}])
    g.record_chain("", {"source": "argv[1]", "sink": "lstrcpyA", "function": "FUN_00402000",
                        "callsite": "0x402010"})
    return g


def _memory(s):
    view = llm_context.View(messages=[], budget=None, full_tokens=0, tokens=0)
    return llm_context.working_memory(s, view, step=3, max_steps=10)


def test_a_dataflow_and_a_call_site_with_no_open_finding_are_listed(env):
    s = Session("ffff00002101", "cand")
    _graph(s)
    wm = _memory(s)
    assert llm_context.UNTRACKED_FLOW_HEAD in wm
    assert "argv[1] -> lstrcpya in FUN_00402000" in wm
    # The call-site hint's own line (batch 22: the ledger's runtime queue may name the address
    # of a HIGH finding located there, which is not a hint).
    hint = "called in FUN_004014f0 at 0x401500"
    assert hint in wm
    # A rejected finding located there does not track it; an open one does.
    s.add_finding(_f(location="FUN_00402000 @ 0x402010", status="REJECTED"),
                  origin=intake.ORIGIN_LLM)
    assert "argv[1] -> lstrcpya" in _memory(s)
    s.add_finding(_f(title="lstrcpy overflow", location="0x402010"), origin=intake.ORIGIN_LLM)
    s.add_finding(_f(title="wsprintf overflow", location="FUN_004014f0 @ 0x401500"),
                  origin=intake.ORIGIN_LLM)
    wm = _memory(s)
    assert "argv[1] -> lstrcpya" not in wm and hint not in wm
    assert llm_context.UNTRACKED_FLOW_HEAD not in wm


def test_the_completion_check_asks_for_candidates_named_in_a_rejection(env):
    s, host = _session(mode="static"), Host()
    s.add_finding(_f(status="REJECTED", location="0x401234",
                     description="Benign. A separate, live candidate: wsprintfA at 0x4015A0 "
                                 "copies argv into a 0x100-byte global."),
                  origin=intake.ORIGIN_LLM)
    assert agent.unfiled_note(s) == ["0x4015a0"]
    model = Model()
    env.setattr(agent, "get_llm", lambda route=None: model)
    asyncio.run(agent.run_turn(s, host, ToolRegistry(host), "Assess"))
    check = model.requests[1]["history"][-1]["content"]
    head, framed = check.split("[UNTRUSTED DATA", 1)
    assert head.startswith(agent._COMPLETION_CHECK) and "HYPOTHESIS" in head
    assert "0x4015a0" in framed and "0x100" not in check and "0x401234" not in check
    s.add_finding(_f(title="wsprintfA overflow", location="0x4015a0"), origin=intake.ORIGIN_LLM)
    assert agent.unfiled_note(s) == []
    model2 = Model()
    env.setattr(agent, "get_llm", lambda route=None: model2)
    asyncio.run(agent.run_turn(s, host, ToolRegistry(host), "Assess"))
    assert model2.requests[1]["history"][-1]["content"] == agent._COMPLETION_CHECK


# =========================================================================== 6. loops
def test_a_repeat_with_the_same_output_is_answered_with_its_evidence_id(env):
    long = "int main(void) {\n" + "  step();\n" * 400 + "}"
    s = _session(mode="static")
    host = Host(outputs={"ghidra__decompile_function": {"is_error": False, "text": long}})
    first = _dispatch(s, host, "ghidra__decompile_function", {"name": "main"})
    eid = first["content"].split("evidence ", 1)[1][:6]
    n_ev, fresh = len(s.evidence), agent.fresh_calls(s)
    again = _dispatch(s, host, "ghidra__decompile_function", {"name": "main"}, n=2)
    assert again["content"].startswith(f"Same output as {eid}")
    assert llm_context.STUB_NOTE in again["content"] and len(again["content"]) < 1000
    assert len(s.evidence) == n_ev and agent.fresh_calls(s) == fresh
    assert len(host.ran("decompile_function")) == 2


def test_paging_with_the_same_output_is_no_new_call(env):
    s, host = _session(mode="static"), Host()
    outs = [_dispatch(s, host, "ghidra__decompile_function", {"name": "main", "offset": k}, n=k)
            for k in range(6)]
    assert [o.get("repeat_blocked", False) for o in outs] == [False] * 4 + [True] * 2
    assert "only the paging or timeout arguments changing" in outs[4]["content"]
    assert agent.fresh_calls(s) == 1
    assert not agent._progressed(s, len(s.findings), len(s.evidence), 1, 40)


def test_a_read_after_a_run_is_a_new_call(env):
    s, host = _session(), Host()
    for n in range(5):
        assert not _dispatch(s, host, STATE, {}, n=2 * n).get("repeat_blocked")
        _dispatch(s, host, "x64dbg__DebugRun", {}, n=2 * n + 1)
    assert len(host.state_calls()) >= 5


def test_an_undeclared_paging_argument_is_dropped(env):
    s, host = _session(mode="static"), Host()
    out = _dispatch(s, host, "ghidra__list_imports", {"limit": 50, "timeout": 30})
    assert not out["is_error"]
    assert host.calls[-1] == ("ghidra__list_imports", {})


def test_another_undeclared_argument_is_refused_permanently_with_its_own_label(env):
    s, host = _session(mode="static"), Host()
    out = _dispatch(s, host, "ghidra__list_imports", {"filter": "Create"})
    assert out["is_error"] and "is not an argument of this tool" in out["content"]
    entry = s.investigation_log[-1]
    assert entry["refused"] == "undeclared_argument"
    assert entry["args"] == {"filter": agent.UNDECLARED_WITHHELD}
    again = _dispatch(s, host, "ghidra__list_imports", {"filter": "Create"}, n=2)
    assert again["content"] == llm_repeat.refusal(llm_repeat.UNDECLARED_ARGUMENT)
    assert not host.calls


class _LeadTwice:
    """The lead delegates the same task to static twice; the role decompiles main twice."""
    available = True

    def __init__(self):
        self.requests = []
        self.delegations = 0

    async def run(self, system, history, tools, on_delta):
        self.requests.append(history)
        role = "## Your role:" in system
        if role:
            done = sum(1 for m in history if m.get("role") == "tool")
            if done < 2:
                return TurnResult("", [ToolCall(f"r{done}", "ghidra__decompile_function",
                                                {"name": "main"})], "tool_use", dict(_ZERO))
            return TurnResult("Result: main returns 0.", [], "end", dict(_ZERO))
        if self.delegations < 2:
            self.delegations += 1
            return TurnResult("", [ToolCall(f"l{self.delegations}", "delegate", {
                "role": "static", "task": f"Decompile main (pass {self.delegations})."})],
                "tool_use", dict(_ZERO))
        return TurnResult("Summary.", [], "end", dict(_ZERO))


def test_repeat_counts_survive_a_delegation(env):
    s, host = _session(mode="static"), Host()
    model = _LeadTwice()
    env.setattr(agent, "get_llm", lambda route=None: model)
    asyncio.run(agent.run_turn(s, host, ToolRegistry(host), "Assess", agent_mode="team"))
    # Four identical calls in one run: the fourth is refused, whichever delegation makes it.
    assert len(host.ran("decompile_function")) == 3


# =========================================================================== 7. the target path
def _uploaded(env, tmp_path, name="Sample App.exe", data=b"MZ project target"):
    s = Session(name="t")
    rec = artifacts.store_upload(s.id, name, data)
    s.target_path = rec["path"]
    s.target_name = rec["original_name"]
    return s, rec


def test_the_run_copy_has_the_original_name_and_is_private(env, tmp_path):
    s, rec = _uploaded(env, tmp_path)
    path = artifacts.run_copy(s)
    p = Path(path)
    assert p.name == "Sample App.exe" and p.parent.name == artifacts.RUN_DIR
    assert p.parent.parent == Path(config.WORKSPACE_DIR) / s.id
    assert hashlib.sha256(p.read_bytes()).hexdigest() == rec["sha256"]
    if os.name == "posix":
        assert stat.S_IMODE(p.stat().st_mode) == 0o600
        assert not os.access(path, os.X_OK)
    assert artifacts.run_copy(s) == path                   # reused, not copied again


def test_the_run_copy_replaces_a_planted_link_and_a_stale_copy(env, tmp_path):
    s, rec = _uploaded(env, tmp_path)
    dest = Path(config.WORKSPACE_DIR) / s.id / artifacts.RUN_DIR / "Sample App.exe"
    dest.parent.mkdir(parents=True, exist_ok=True)
    outside = tmp_path / "outside.txt"
    outside.write_text("keep me")
    if os.name == "posix":
        dest.symlink_to(outside)
        assert artifacts.run_copy(s) == str(dest)
        assert outside.read_text() == "keep me" and not dest.is_symlink()
    dest.unlink()
    dest.write_bytes(b"stale")
    artifacts.run_copy(s)
    assert hashlib.sha256(dest.read_bytes()).hexdigest() == rec["sha256"]


@pytest.mark.parametrize("given, name", [
    ("tool.exe", "tool.exe"), ("..\\..\\evil.exe", "evil.exe"), ("a/b/c.exe", "c.exe"),
    ("CON.exe", "_CON.exe"), ("x:y?.exe", "x_y_.exe"), (".hidden", "hidden"), ("..", ""),
    ("dots. . .", "dots"), ("", ""),
])
def test_run_names_are_one_safe_file_name(given, name):
    assert artifacts.run_name(given) == name
    assert len(artifacts.run_name("a" * 300 + ".exe")) == artifacts.RUN_NAME_MAX
    assert artifacts.run_name("a" * 300 + ".exe").endswith(".exe")


def test_a_target_set_by_path_is_its_own_run_file(env, tmp_path):
    f = tmp_path / "Tool.exe"
    f.write_bytes(b"MZ")
    s = Session(name="t")
    s.target_path = str(f)
    assert artifacts.run_copy(s) == str(f)
    s.target_path = str(tmp_path / "missing.exe")
    assert artifacts.run_copy(s) == ""


def test_a_local_model_is_given_absolute_paths(env, tmp_path):
    s, _rec = _uploaded(env, tmp_path)
    s.target_profile = {"file": Path(s.target_path).name, "format": "PE", "arch": "x86"}
    s.run_target = artifacts.run_copy(s)
    s._model_local = True
    for text in (team.project_status(s), _memory(s)):
        assert s.target_path in text and s.run_target in text


def test_a_turn_makes_the_run_copy_only_when_the_target_may_run(env, tmp_path):
    s, _rec = _uploaded(env, tmp_path)
    s.mode = "static"
    model = Model()
    env.setattr(agent, "get_llm", lambda route=None: model)
    host = Host()
    asyncio.run(agent.run_turn(s, host, ToolRegistry(host), "Look"))
    assert s.run_target == ""
    assert not (Path(config.WORKSPACE_DIR) / s.id / artifacts.RUN_DIR / "Sample App.exe").exists()
    s.mode = "dynamic"
    asyncio.run(agent.run_turn(s, host, ToolRegistry(host), "Look"))
    assert Path(s.run_target).name == "Sample App.exe"


# =========================================================================== 8/9. prompts
def _prompt(name):
    return (ROOT / "reforge" / "prompts" / name).read_text(encoding="utf-8")


def test_the_dynamic_prompt_has_a_generic_address_and_the_call_site_layout():
    import re
    text = _prompt("dynamic_analysis.md")
    # The only example address is the generic one: none from an assessed target.
    for name in ("dynamic_analysis.md", "reforge_system.md", "local_dynamic.md", "local_auto.md"):
        assert set(re.findall(r"0x[0-9a-fA-F]{5,}", _prompt(name))) <= {"0x401234"}, name
    assert "0x401234" in text
    assert "the first argument at `[esp]`" in text
    assert "terminated_confirmed" not in text and "no_debuggee" in text


def test_serious_static_leads_get_a_runtime_check():
    assert "HIGH\nor CRITICAL gets a runtime check when the debugger is connected" in \
        _prompt("reforge_system.md")
    assert "static triage before dynamic" in _prompt("reforge_system.md")
    auto = _prompt("local_auto.md")
    assert "WORKFLOW (static first)" in auto and "HIGH or CRITICAL lead needs it" in auto


def test_tooling_notes_are_not_findings_in_every_prompt():
    assert "tells you about the tooling, not the target, so it is never a finding" in \
        _prompt("reforge_system.md")
    assert "A tool failure is not a finding" in _prompt("dynamic_analysis.md")
    assert "A tool failure is not a finding" in _prompt("local_dynamic.md")
    assert "is not a finding" in team.load_roles()["dynamic"]["prompt"]
    assert "A tool failure is not a finding" in debuggee_gate.REFUSAL


# =========================================================================== fix round
def test_a_second_run_that_prints_the_same_is_no_duplicate(env):
    """Only a read can be "the same as before": a second DebugRun that prints "ok" ran again."""
    s = _session()
    host = Host(outputs={"x64dbg__DebugRun": {"is_error": False, "text": "ok"},
                         "x64dbg__ReadCallArguments": {"is_error": False, "text": "[esp]=1"}})
    runs = [_dispatch(s, host, "x64dbg__DebugRun", {}, n=k) for k in range(2)]
    assert [r["content"].startswith("Same output") for r in runs] == [False, False]
    assert len(host.ran("DebugRun")) == 2 and agent.fresh_calls(s) >= 1
    # A read after a run observes again, even when it sees the same thing.
    first = _dispatch(s, host, "x64dbg__ReadCallArguments", {}, n=3)
    _dispatch(s, host, "x64dbg__DebugRun", {}, n=4)
    again = _dispatch(s, host, "x64dbg__ReadCallArguments", {}, n=5)
    assert not first["content"].startswith("Same output")
    assert not again["content"].startswith("Same output")
    assert _dispatch(s, host, "x64dbg__ReadCallArguments", {}, n=6)["content"].startswith(
        "Same output")


def test_an_unconfirmed_exit_is_sent_to_the_new_states(env):
    s, host = _session(), Host(state={"state": "unknown"})
    model = Model([_call(1, "wait_for_reload", reason="the process exited")])
    _role(s, _ctx(host, model))
    text = _results(model, 1)[0]
    assert "no_debuggee, or terminated from the wait tools, means call wait_for_reload" in text
    assert "terminated_confirmed" not in text
    for name in ("dynamic_analysis.md", "local_dynamic.md", "reforge_system.md"):
        assert "terminated_confirmed" not in _prompt(name)


# ---- 3. no paths or original name to a model off the analyst's compute
def _cloud_ctx(host, model):
    return {**_ctx(host, model), "provider_name": "anthropic"}


@pytest.mark.parametrize("profile", ["hybrid", "frontier"])
def test_a_cloud_model_gets_placeholders_and_the_host_the_paths(env, tmp_path, profile):
    env.setattr(config, "OPERATING_PROFILE", profile)
    s, rec = _uploaded(env, tmp_path, name="Client Secret Tool.exe")
    s.mode = "dynamic"
    s.target_profile = {"file": Path(s.target_path).name, "format": "PE", "arch": "x86",
                        "sha256": rec["sha256"]}

    async def yes(*a, **k):
        return True
    s.request_approval = yes
    host = Host(state=NO_DEBUGGEE)
    model = Model([_call(1, "x64dbg__ReadCallArguments"),
                   _call(2, "ghidra__list_imports", path="<project target>"),
                   _call(3, "ghidra__list_imports", path=["<run copy>"])])
    asyncio.run(team.run_role(s, _cloud_ctx(host, model), "dynamic", "Read the arguments."))
    assert s._model_local is False
    refusal = _results(model, 1)[0]
    assert "<project target>" in refusal and rec["sha256"] in refusal
    sent = json.dumps([r["history"] for r in model.requests]) + json.dumps(
        [r["system"] for r in model.requests])
    assert s.target_path not in sent and "Client Secret Tool" not in sent
    assert host.ran("list_imports")[0] == {"path": s.target_path}
    assert host.ran("list_imports")[1]["path"][0].endswith("Client Secret Tool.exe")
    assert _results(model, 2)[0].startswith(agent.PLACEHOLDER_NOTE)
    status = team.project_status(s)
    assert s.target_path not in status and "<project target>" in status


def test_a_local_model_sees_the_real_paths(env, tmp_path):
    s, _rec = _uploaded(env, tmp_path)
    s.mode = "dynamic"
    host = Host(state=NO_DEBUGGEE)
    model = Model([_call(1, "x64dbg__ReadCallArguments")])
    _role(s, _ctx(host, model))
    assert s._model_local is True and s.target_path in _results(model, 1)[0]


# ---- 4/5. finding identity
def test_an_update_by_id_onto_an_analyst_finding_never_makes_a_twin(env):
    """PoC: the analyst accepts a finding; the model then rewrites its OWN finding, by id, to
    the analyst finding's title, location and CWE. Before: two records with one key and id."""
    s = _session(mode="static")
    s.add_finding({"title": "Stack overflow in parse_packet", "location": "FUN_00401200 @ 0x401234",
                   "severity": "CRITICAL", "cwe": "CWE-121", "status": "HYPOTHESIS",
                   "plain": "p", "description": "d"}, origin=intake.ORIGIN_STATIC)
    analyst = s.findings[0]
    s.review_finding(analyst, decision="accept", reason="Reproduced by hand.", reviewer="alice")
    asyncio.run(agent._handle_finding(s, _f(title="Mine", location="0x402000")))
    mine = s.findings[1]
    mine_before = dict(mine)
    out = asyncio.run(agent._handle_finding(s, _f(
        finding_id=mine["id"], title=analyst["title"], location=analyst["location"],
        cwe="CWE-121", status="REJECTED", dispute_reason="Bounded copy (E-0001).")))
    assert not out["is_error"] and "stored as a dispute" in out["text"]
    assert len(s.findings) == 2 and mine == mine_before
    keys = [s._finding_key(f) for f in s.findings]
    ids = [f["id"] for f in s.findings]
    assert len(set(keys)) == 2 and len(set(ids)) == 2
    # What the review route looks up resolves exactly one record, the analyst's, disputed.
    assert [f for f in s.findings if f["id"] == analyst["id"]] == [analyst]
    assert analyst["model_dispute"]["reason"] == "Bounded copy (E-0001)."
    assert analyst["status"] != "REJECTED"


def test_previous_ids_survive_a_reload_and_are_never_taken_from_a_candidate(env):
    from reforge.session import Session as S
    s = _session(mode="static")
    s.add_finding(_f(), origin=intake.ORIGIN_LLM)
    first = s.findings[0]["id"]
    s.admit_finding(_f(title="Renamed"), origin=intake.ORIGIN_LLM, finding_id=first)
    assert s.findings[0]["previous_ids"] == [first]
    back = S.from_dict(json.loads(json.dumps(s.to_dict())))
    back.admit_finding(_f(title="Renamed again"), origin=intake.ORIGIN_LLM, finding_id=first)
    assert len(back.findings) == 1 and back.findings[0]["title"] == "Renamed again"
    # A candidate that claims an id of another finding gains nothing.
    back.add_finding(_f(title="Other", location="0x409000"), origin=intake.ORIGIN_LLM)
    other = back.findings[1]
    back.admit_finding({**_f(title="Other", location="0x409000"),
                        "previous_ids": ["F-aaaaaaaaaaaa"]}, origin=intake.ORIGIN_LLM)
    assert "F-aaaaaaaaaaaa" not in (other.get("previous_ids") or [])
    assert back.finding_by_id("F-aaaaaaaaaaaa") is None


# ---- 6/7/8. the gate
def test_an_unknown_state_refuses_the_call_but_pauses_nothing(env):
    s, host = _session(), Host(state=[{"state": "unknown"}, ALIVE])
    first = _dispatch(s, host, "x64dbg__ReadCallArguments", {})
    assert first["is_error"] and first["content"].startswith("Not run: the debugger did not")
    assert s._dyn_block == {}
    second = _dispatch(s, host, "x64dbg__ReadCallArguments", {}, n=2)
    assert not second["is_error"] and len(host.state_calls()) == 2


def test_a_library_target_on_another_main_image_is_only_warned(env, tmp_path):
    dll = bytearray(512)
    dll[0:2] = b"MZ"
    dll[0x3C:0x40] = (0x80).to_bytes(4, "little")
    dll[0x80:0x84] = b"PE\0\0"
    dll[0x80 + 22:0x80 + 24] = (0x2102).to_bytes(2, "little")      # DLL | EXECUTABLE | 32BIT
    path = tmp_path / "plugin.dll"
    path.write_bytes(bytes(dll))
    s = _session(sha=hashlib.sha256(bytes(dll)).hexdigest())
    s.target_path = str(path)
    assert artifacts.is_library(path) and agent.project_is_library(s)
    host = Host(state={**ALIVE, "image": _image(sha=OTHER)})
    out = _dispatch(s, host, "x64dbg__ReadCallArguments", {})
    assert not out["is_error"] and "debugging through a host process" in out["content"]
    assert "confirm the target module is loaded" in out["content"].lower()
    exe = _session()                       # the same reading on an executable target refuses
    assert _dispatch(exe, Host(state={**ALIVE, "image": _image(sha=OTHER)}),
                     "x64dbg__ReadCallArguments", {})["is_error"]


@pytest.mark.parametrize("tool, reply", [
    ("x64dbg__x64dbg_wait_for_exit", {"is_error": False,
                                      "text": json.dumps({"state": "terminated"})}),
    ("x64dbg__WaitForBreak", {"is_error": False, "text": json.dumps(
        {"debuggee": {"state": "no_debuggee", "pid": None, "image": None}, "hit": False})}),
    ("x64dbg__DebugRun", {"is_error": True,
                          "text": "Refused: nothing to run (debuggee state: no_debuggee)"}),
])
def test_a_wait_or_a_refusal_that_says_gone_is_a_reading(env, tool, reply):
    s = _session()
    host = Host(state=ALIVE, outputs={tool: reply})
    _dispatch(s, host, tool, {})
    assert s._dyn_block.get("x64dbg") in ("terminated", "no_debuggee")
    assert s._dbg_reading["state"] == "terminated"
    blocked = _dispatch(s, host, "x64dbg__ReadCallArguments", {}, n=2)
    assert blocked["content"].startswith("Not run: the debugger's dynamic tools are paused")


def test_the_contract_s_image_and_runtime_block_are_read():
    unverified = {**ALIVE, "image": {**_image(sha=None), "verified": "unverified", "base": 4194304}}
    r = debuggee_gate.read_target(json.dumps(unverified))
    assert r["image"]["sha256"] == "unverified"
    assert debuggee_gate.decide(r, SHA) == ("warn", "unverified")
    wrapped = debuggee_gate.read_target(json.dumps({"debuggee": ALIVE, "cip": "0x401234"}))
    assert wrapped["state"] == "paused" and wrapped["image"]["sha256"] == SHA
    assert debuggee_gate.read_target(json.dumps({"state": "timeout"}))["state"] == "unknown"
    assert debuggee_gate.state_from_refusal("x (debuggee state: running)")["alive"] is True
    assert debuggee_gate.state_from_refusal("no state here") is None


# ---- 9/10/11. the run copy
def test_an_auto_turn_makes_no_run_copy_until_the_debugger_is_used(env, tmp_path):
    s, _rec = _uploaded(env, tmp_path)
    s.mode = "auto"
    run_dir = Path(config.WORKSPACE_DIR) / s.id / artifacts.RUN_DIR
    host = Host()
    model = Model([_call(1, "ghidra__decompile_function", name="main")])
    env.setattr(agent, "get_llm", lambda route=None: model)
    asyncio.run(agent.run_turn(s, host, ToolRegistry(host), "Look at main"))
    assert not run_dir.exists() and s.run_target == ""
    model.script = [_call(2, "x64dbg__x64dbg_state")]
    asyncio.run(agent.run_turn(s, host, ToolRegistry(host), "Check the debugger"))
    assert (run_dir / "Sample App.exe").is_file()


@pytest.mark.parametrize("given, name", [
    ("tool\u202egpj.exe", "toolgpj.exe"), ("a\u200bb.exe", "ab.exe"),
    ("CON .exe", "_CON .exe"), ("conout$", "_conout$"), ("CONIN$.txt", "_CONIN$.txt"),
    ("com\u00b9.dll", "_com\u00b9.dll"), ("LPT\u00b2", "_LPT\u00b2"), ("nul.", "_nul"),
    ("console.exe", "console.exe"), ("com10.exe", "com10.exe"),
])
def test_run_names_drop_invisible_characters_and_every_device_name(given, name):
    assert artifacts.run_name(given) == name


def test_a_new_target_removes_the_old_run_copy(env, tmp_path):
    s, _rec = _uploaded(env, tmp_path)
    old = Path(artifacts.run_copy(s))
    rec2 = artifacts.store_upload(s.id, "Other Tool.exe", b"MZ another target")
    s.target_path, s.target_name = rec2["path"], rec2["original_name"]
    s.target_profile = {}
    new = Path(artifacts.run_copy(s))
    assert new.name == "Other Tool.exe" and new.is_file() and not old.exists()
    f = tmp_path / "Direct.exe"
    f.write_bytes(b"MZ")
    s.target_path, s.target_name = str(f), ""
    assert artifacts.run_copy(s) == str(f) and not new.exists()


def _frida_host():
    host = Host()
    schema = {"type": "object", "properties": {"target": {"type": "string"},
                                               "spawn": {"type": "boolean"}}}
    host.infos.append(ToolInfo("frida", "trace_sinks", "Trace sinks.", schema))
    return host


def test_a_frida_spawn_without_a_target_starts_the_run_copy(env, tmp_path):
    s, _rec = _uploaded(env, tmp_path)
    s.mode = "dynamic"
    s.run_target = ""
    s._run_target_checked = False
    for given in ({}, {"target": "<project target>"}, {"target": ""}):
        args, placed = asyncio.run(agent.fill_placeholders(s, "frida__trace_sinks", given))
        assert placed and Path(args["target"]).name == "Sample App.exe"
    attach = {"target": "4242", "spawn": False}
    assert asyncio.run(agent.fill_placeholders(s, "frida__trace_sinks", attach)) == (attach, False)
    meta = agent.host_call_meta(s, "frida__trace_sinks", {"target": s.run_target})
    record = next(iter(meta.values()))
    assert record["run_target"] == os.path.realpath(s.run_target)
    assert record["run_file"]["path"] == os.path.realpath(s.run_target)


# ---- 12/13
def test_unfiled_addresses_come_from_the_model_and_skip_data(env, monkeypatch):
    from reforge.engine import grounding
    s = Session(name="t")
    s.target_path = "/nowhere.exe"
    s.add_finding(_f(status="REJECTED", location="0x401234",
                     description="Also see 0x405000 and the table at 0x410010."),
                  origin=intake.ORIGIN_LLM)
    s.add_finding({**_f(title="Analyzer", location="0x401300"),
                   "description": "an analyzer names 0x406000"}, origin=intake.ORIGIN_STATIC)
    regions = (grounding.Region(".text", 0x401000, 0x408000, True),
               grounding.Region(".data", 0x410000, 0x412000, False))
    img = grounding.ImageMap(fmt="PE", base=0x400000, size=0x12000, regions=regions)
    monkeypatch.setattr(grounding, "image_map", lambda *a, **k: img)
    assert llm_context.unfiled_addresses(s) == ["0x405000"]


def test_a_resumed_role_does_not_read_an_old_settlement(env):
    s, host = _session(), Host(state=ALIVE)
    model = Model([_call(1, "ghidra__decompile_function", name="main"),
                   _call(2, "wait_for_reload", kind="operator_action", reason="Relaunch it",
                         next_plan="Break again")])
    _role(s, _ctx(host, model))
    thread = s.role_threads["dynamic"]
    thread.insert(len(thread) - 1, {"role": "user", "content": agent.SETTLE_STEP_TEXT})
    s.awaiting_reload = False               # the operator's next turn (the lead's loop clears it)
    model2 = Model()
    asyncio.run(team.run_role(s, _ctx(host, model2), "dynamic", "Continue.", resume=True))
    contents = [m.get("content") for m in model2.requests[0]["history"]]
    assert agent.SETTLE_STEP_TEXT not in contents
