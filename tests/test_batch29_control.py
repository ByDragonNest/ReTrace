"""Batch 29, branch "ctl29": chat and control after the owner's first OpenRouter team run
(docs/proposals/2026-12-17-batch29-contract.md, "API").

1. Stop and summarise (POST .../wrap_up, owner Q4): the running turn stops, paused delegations
   close for good, and one model call with no tool writes the final summary; ReTrace's own
   digest stands in when the model does not answer. It does not depend on the model obeying.
2. A typed message during a pause is an instruction unless it is exactly a confirmation word
   (owner Q2): the pause stays open and the paused role cannot be resumed in that turn.
3. In a turn a typed instruction started, the completion check names the runtime queue instead
   of sending it to work, and an offer to continue is no stall (owner Q3).
4. One role asking the operator 3 times with no runtime progress escalates (owner Q1): refused,
   runtime block, `pause_escalated`; runtime progress lifts it at once; "Try once more" lowers
   the count to 2.
5-6. An approved call that failed says what failed, in the export and on its event.
Fix round (fix29b): no turn outlives Stop and summarise, canned launches are kickoffs, closed
delegations survive a reload, the server says whether a message resumed, the confirmation covers
one role, and the wrap-up ends whatever fails.

No model and no debugger run here: models are scripted, the MCP host answers canned replies.
"""
from __future__ import annotations

import asyncio
import json
import time

import pytest

from reforge import agent, config, evidence, harness, raw_export, route_policy, team
from reforge.engine import intake, ledger
from reforge.identity import Permission, Principal, Role
from reforge.llm import ToolCall, TurnResult
from reforge.mcp_host import ToolInfo
from reforge.session import PAUSE_CAP, Session, load_pause_streak
from reforge.tool_registry import ToolRegistry

_ZERO = {"input_tokens": 0, "output_tokens": 0}
STATE = "x64dbg__x64dbg_state"
NO_DEBUGGEE = {"state": "no_debuggee", "is_alive": False, "pid": None}
LOAD = {"kind": "operator_action", "reason": "1. Load the target in x64dbg",
        "next_plan": "Break on CreateProcessA"}


# --------------------------------------------------------------------------- fakes
class Host:
    """A decompiler and a debugger whose state tool says nothing is loaded. Runs nothing."""

    def __init__(self, fail=()):
        obj = {"type": "object", "properties": {}}
        self.infos = [
            ToolInfo("ghidra", "decompile_function", "Decompile a function.",
                     {"type": "object", "properties": {"name": {"type": "string"}}}),
            ToolInfo("x64dbg", "x64dbg_state", "Debuggee state.",
                     {"type": "object", "properties": {"include_threads": {"type": "boolean"}}}),
            ToolInfo("x64dbg", "DebugRun", "Resume the debuggee.", obj)]
        self.fail = set(fail)
        self.calls = []

    def catalog(self):
        return self.infos

    @property
    def tools(self):
        return {i.qualified: i for i in self.infos}

    async def call(self, qualified, args):
        self.calls.append((qualified, dict(args)))
        if qualified in self.fail:
            return {"is_error": True, "text": "Error: the debugger refused the command\nmore"}
        if qualified == STATE:
            return {"is_error": False, "text": json.dumps(NO_DEBUGGEE)}
        return {"is_error": False, "text": f"{qualified} ok"}


class TeamModel:
    """Plays a script per agent (`lead`, a role name, or `wrap` for the wrap-up call), then
    answers `final`. Records each request: who, the tool names, the last user message."""
    available = True

    def __init__(self, scripts, final="Done."):
        self.scripts = {k: list(v) for k, v in scripts.items()}
        self.final = final
        self.requests = []
        self.seen_pending = []
        self.session = None

    async def run(self, system, history, tools, on_delta):
        who = ("wrap" if "The operator has ended the analysis" in system else
               next((n for n in self.scripts if f"## Your role: {n}" in system), "lead"))
        last = next((m.get("content") for m in reversed(history) if m.get("role") == "user"
                     and isinstance(m.get("content"), str)), "")
        self.requests.append({"who": who, "names": [t["name"] for t in tools], "last": last,
                              "system": system})
        if self.session is not None:
            self.seen_pending.append(self.session.pending_view())
        script = self.scripts.get(who) or []
        if script:
            step = script.pop(0)
            if isinstance(step, Exception):
                raise step
            if isinstance(step, str):
                return TurnResult(step, [], "end", dict(_ZERO))
            return TurnResult("", list(step), "tool_use", dict(_ZERO))
        return TurnResult(self.final, [], "end", dict(_ZERO))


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
    s = Session(name="b29")
    s.mode = mode
    s.target_path = "/cases/acme/Launcher.exe"

    async def request_approval(tool, args, reason, **kw):
        return True

    s.request_approval = request_approval
    return s


def _drain(s):
    out = []
    while not s.events.empty():
        out.append(s.events.get_nowait())
    return out


def _paused_dynamic(s, requested_at=1.0):
    """A team project whose dynamic role paused on "load the target" in the last turn."""
    thread = [{"role": "user", "content": team.LEAD_BRIEF_LABEL + "\nCheck C-63fb4280."},
              {"role": "assistant", "text": "", "tool_calls": [
                  {"id": "p1", "name": "wait_for_reload", "input": dict(LOAD)}]},
              {"role": "tool", "results": [{"id": "p1", "content": "PAUSED", "is_error": False}]}]
    s.role_threads["dynamic"] = thread
    s.role_reports.append({"role": "dynamic", "task": "Check C-63fb4280.", "summary": "Paused.",
                           "ts": 1.0, "findings_added": 0, "paused": True, "resume": False})
    s.pending_reload = {"reason": "1. Load the target in x64dbg", "next_plan": "",
                        "pause_kind": "operator_action", "verified": None,
                        "requested_at": requested_at, "role": "dynamic", "role_task": "Check"}
    s.agent_mode = "team"
    return s


def _run(s, model, text, env, host=None, resume=False, agent_mode="team", **kw):
    host = host or Host()
    env.setattr(agent, "get_llm", lambda *a, **k: model)
    model.session = s
    asyncio.run(agent.run_turn(s, host=host, registry=ToolRegistry(host), user_text=text,
                               agent_mode=agent_mode, resume=resume, **kw))
    return host


def _user_message(events):
    (ev,) = [e for e in events if e["kind"] == "user_message"]
    return ev


def _results(s):
    return {r["id"]: r["content"] for m in s.messages if m.get("role") == "tool"
            for r in m["results"]}


# =========================================================================== 2. typed text (Q2)
@pytest.mark.parametrize("text, confirms", [
    ("done", True), ("Done.", True), ("  «reloaded» ", True), ("OK!", True),
    ("Continue", True), ("resume.", True), ("(done)", True),
    ("done, now summarise", False), ("okay", False), ("stop", False), ("o.k.", False),
    ("", False), ("stop the analysis and make a summary", False), ("done done", False)])
def test_only_the_five_words_confirm_a_pause(text, confirms):
    assert agent.is_resume_text(text) is confirms


def test_a_typed_instruction_keeps_the_pause_and_cannot_resume_the_paused_role(env):
    s = _paused_dynamic(_session())
    pause = dict(s.pending_reload)
    thread = list(s.role_threads["dynamic"])
    model = TeamModel({"lead": [[ToolCall("l1", "delegate", {
        "role": "dynamic", "task": "Continue.", "resume": True})]]},
        final="Summary: nothing was confirmed; C-63fb4280 is still open.")
    _run(s, model, "stop the analysis and make a summary", env)
    first = model.requests[0]
    assert first["who"] == "lead"
    head = agent.INSTRUCTION_HEAD.format(role="dynamic", kind="an operator action")
    assert first["last"] == head + "\n\nstop the analysis and make a summary"
    assert "is an instruction, not a confirmation" in head
    # The resume was refused before anything ran: no dynamic request, no new report.
    assert _results(s)["l1"] == team.UNCONFIRMED_RESUME
    assert [r["who"] for r in model.requests].count("dynamic") == 0
    assert len(s.role_reports) == 1 and s.role_threads["dynamic"] == thread
    events = _drain(s)
    assert not any(e["kind"] == "role_start" for e in events)
    # The pause is still what the operator has to act on, and the server said the message did
    # not answer it.
    assert s.pending_reload == pause
    assert all(p["reload"] == pause for p in model.seen_pending)
    assert _user_message(events) == {**_user_message(events),
                                     "text": "stop the analysis and make a summary",
                                     "resumes": False}
    assert team._paused_task(s, "dynamic") == ("Check C-63fb4280.", True)


def test_no_delegation_to_the_paused_role_runs_in_an_instruction_turn(env):
    """Not a resume either (security S3): a new task for the paused role would pop its saved
    thread or clear its pause. Refused as `unconfirmed`, the pause and thread stay."""
    from reforge import server
    s = _paused_dynamic(_session())
    pause, thread = dict(s.pending_reload), list(s.role_threads["dynamic"])
    model = TeamModel({"lead": [[ToolCall("l1", "delegate", {
        "role": "dynamic", "task": "Read the import table instead."})]]})
    _run(s, model, "forget the debugger, read the imports", env)
    assert _results(s)["l1"] == team.UNCONFIRMED_RESUME
    assert [r["who"] for r in model.requests].count("dynamic") == 0
    assert s.pending_reload == pause and s.role_threads["dynamic"] == thread
    assert len(s.role_reports) == 1
    items = server._build_transcript(server._transcript_inputs(s), s)
    (item,) = [it for it in items if it["t"] == "role" and it["call_id"] == "l1"]
    assert item["status"] == "not_run" and item["reason"] == "unconfirmed"
    # The wrap-up's refusal has its own reason.
    assert dict(server._NOT_RUN)[agent.WRAP_UP_REFUSAL] == "wrapping_up"


def test_a_confirmation_resumes_only_the_role_it_confirms(env):
    """Security S4: "done" answers the dynamic role's pause; the lead cannot resume another
    paused role on it."""
    s = _paused_dynamic(_session())
    s.role_threads["static"] = list(s.role_threads["dynamic"])
    s.role_reports.append({"role": "static", "task": "Map it.", "summary": "Paused.", "ts": 1.5,
                           "findings_added": 0, "paused": True, "resume": False})
    model = TeamModel({"lead": [[ToolCall("l1", "delegate", {
        "role": "static", "task": "Continue.", "resume": True})]]})
    _run(s, model, "done", env)
    assert _results(s)["l1"] == team.UNCONFIRMED_RESUME
    assert "static" in s.role_threads
    assert s.confirmed_role is None                   # the turn's, cleared when it ends


@pytest.mark.parametrize("text, resume", [("Done.", False), ("I've done these steps, resume",
                                                             True)])
def test_a_confirmation_resumes_the_paused_role_and_says_so(env, text, resume):
    s = _paused_dynamic(_session())
    model = TeamModel({"lead": [[ToolCall("l1", "delegate", {
        "role": "dynamic", "task": "The operator loaded it; continue.", "resume": True})]]})
    _run(s, model, text, env, resume=resume)
    assert model.requests[0]["last"] == (agent.CONFIRMED_HEAD.format(role="dynamic")
                                         + "\n\n" + text)
    assert s.pending_reload is None
    events = _drain(s)
    assert _user_message(events)["resumes"] is True
    start = next(e for e in events if e["kind"] == "role_start")
    assert start["role"] == "dynamic" and start["resume"] is True
    assert s.role_reports[-1]["resume"] is True


def test_with_nothing_paused_a_typed_message_is_sent_as_typed(env):
    s = _session()
    model = TeamModel({})
    _run(s, model, "Map the attack surface", env)
    assert model.requests[0]["last"] == "Map the attack surface"
    assert _user_message(_drain(s))["resumes"] is False


#: The SPA's canned "Validate all" text (`CANNED.validate`, app.js), as it is sent.
VALIDATE_ALL = ("Validate the findings discovered by offline deterministic analysis. For each "
                "HYPOTHESIS finding, use tools to decide whether it is real: decompile call sites, "
                "trace source-to-sink arguments with xrefs, and confirm at runtime when needed. "
                "Then update the same finding with status, description, impact, evidence, and "
                "recommendation. Show your reasoning step by step.")


def test_a_canned_launch_is_a_kickoff_whatever_its_text(env):
    """Code M1: a launch button sends ReTrace's own words with `launch`. Typed, the same text
    would be an instruction that keeps the pause open and refuses the paused role."""
    import pathlib
    app_js = (pathlib.Path(agent.__file__).parent / "web" / "app.js").read_text()
    assert json.dumps(VALIDATE_ALL)[1:-1] in app_js
    s = _paused_dynamic(_session())
    model = TeamModel({})
    _run(s, model, VALIDATE_ALL, env, launch=True)
    assert model.requests[0]["last"] == VALIDATE_ALL           # no header
    assert s.pending_reload is None
    assert _user_message(_drain(s))["resumes"] is True
    # The same text typed is an instruction.
    s2 = _paused_dynamic(_session())
    _run(s2, TeamModel({}), VALIDATE_ALL, env)
    assert s2.pending_reload is not None
    assert _user_message(_drain(s2))["resumes"] is False


def test_a_single_agent_pause_gets_its_own_header_and_stays_open(env):
    s = _session()
    s.pending_reload = {"reason": "Relaunch it", "next_plan": "", "pause_kind": "process_ended",
                        "verified": True, "requested_at": 2.0, "role": None, "role_task": None}
    model = TeamModel({}, final="Summary.")
    _run(s, model, "what did you find so far?", env, agent_mode="single")
    assert model.requests[0]["last"] == (
        agent.INSTRUCTION_HEAD_SINGLE.format(kind="a reload of the target")
        + "\n\nwhat did you find so far?")
    assert s.pending_reload["requested_at"] == 2.0


def test_the_transcript_shows_what_the_operator_typed(env):
    from reforge import server
    s = _paused_dynamic(_session())
    _run(s, TeamModel({}), "stop the analysis and make a summary", env)
    items = server._build_transcript(server._transcript_inputs(s), s)
    users = [it["text"] for it in items if it["t"] == "user"]
    assert users[-1] == "stop the analysis and make a summary"
    assert agent.operator_words("[ReTrace: other]\n\nkept") == "[ReTrace: other]\n\nkept"


def test_the_lead_rule_says_a_non_confirmation_is_an_instruction():
    prompt = team.lead_system_prompt("")
    assert ("4. If a role result says PAUSED, stop: ReTrace shows the operator the role's "
            "request. When the operator confirms, ReTrace says so and you delegate to the same "
            "role with resume=true. A message from the operator that is not a confirmation is "
            "an instruction: follow it.") in prompt
    assert "on the next message delegate to the same role" not in prompt


# =========================================================================== 3. Q3
def test_an_offer_to_continue_ends_an_answer_to_the_operator_but_not_a_kickoff(env):
    reply = "Summary: two hypotheses, nothing confirmed. Would you like me to continue?"
    s = _session()
    model = TeamModel({"lead": [reply, reply]}, final=reply)
    _run(s, model, "summarise what you have", env, agent_mode="single")
    sent = [m.get("content") for m in s.messages if m.get("role") == "user"]
    assert agent._NUDGE not in sent and agent._NUDGE_LOCAL not in sent
    # One completion check, then the turn ends: two model calls.
    assert len(model.requests) == 2 and sum(
        1 for c in sent if str(c).startswith(agent._COMPLETION_CHECK)) == 1
    # The same text after a button-launched kickoff is still read as a stall.
    s2 = _session()
    model2 = TeamModel({"lead": [reply]}, final="Finished: see the findings.")
    _run(s2, model2, "", env, agent_mode="single")
    assert agent._NUDGE in [m.get("content") for m in s2.messages if m.get("role") == "user"]


def test_a_tool_call_written_as_text_is_still_a_stall_when_answering():
    assert agent._looks_like_stall('<tool_call>{"name": "x"}', answering=True)
    assert agent._looks_like_stall("   ", answering=True)
    assert not agent._looks_like_stall("Here is the summary. Let me know.", answering=True)
    assert agent._looks_like_stall("Here is the summary. Let me know.")


def test_the_completion_check_names_the_queue_in_an_instruction_turn(env):
    rows = ["- C-63fb4280 CreateProcessA call at 0x401234: needs_runtime"]
    env.setattr(agent, "queue_check", lambda session, ctx=None: ("dynamic", rows))
    s = _session()
    model = TeamModel({}, final="Summary.")
    _run(s, model, "stop the analysis and make a summary", env)
    check = model.requests[1]["last"]
    assert agent.QUEUE_INSTRUCTION in check and agent.QUEUE_LEAD_DYNAMIC not in check
    assert ("name them in your summary as still open; delegate them only if the operator's "
            "message asks for it") in agent.QUEUE_INSTRUCTION
    # A single agent's queue is named, not worked, as well.
    env.setattr(agent, "queue_check", lambda session, ctx=None: ("work", rows))
    s3 = _session()
    model3 = TeamModel({}, final="Summary.")
    _run(s3, model3, "stop the analysis and make a summary", env, agent_mode="single")
    assert agent.QUEUE_INSTRUCTION_WORK in model3.requests[1]["last"]
    assert agent._QUEUE_CHECK not in model3.requests[1]["last"]
    env.setattr(agent, "queue_check", lambda session, ctx=None: ("dynamic", rows))
    # A resume routes the queue to the dynamic role, as before.
    s2 = _session()
    model2 = TeamModel({}, final="Summary.")
    _run(s2, model2, "continue", env)
    assert agent.QUEUE_LEAD_DYNAMIC in model2.requests[1]["last"]


# =========================================================================== 4. pause streak
def _as_role(s, name="dynamic"):
    s.active_role = team.load_roles()[name]
    return s


def _ask(s, host, call_id="w", args=None):
    agent.begin_run(s)                            # each request comes in a turn of its own
    out = asyncio.run(agent._dispatch(s, host, ToolRegistry(host),
                                      ToolCall(call_id, "wait_for_reload", dict(args or LOAD))))
    paused = s.awaiting_reload
    s.awaiting_reload = False                     # the next request comes in a later turn
    return out, paused


def test_the_third_identical_pause_escalates_and_blocks_the_runtime_queue(env):
    s, host = _as_role(_session()), Host()
    for n in (1, 2):
        out, paused = _ask(s, host, f"w{n}")
        assert paused and out["content"].startswith("PAUSED")
        assert s.pause_streak["count"] == n
    assert ledger.runtime_block(s) != ledger.BLOCK_OPERATOR_UNREACHABLE
    _drain(s)
    out, paused = _ask(s, host, "w3")
    assert not paused
    assert out["content"] == agent.PAUSE_ESCALATED.format(n=3)
    assert out["content"].startswith("Not paused: you have asked the operator to act 3 times")
    # No way out through a finding (security N1): the refusal does not ask for one.
    assert "add_finding" not in out["content"]
    (event,) = [e for e in _drain(s) if e["kind"] == "pause_escalated"]
    assert {k: event[k] for k in ("role", "pause_kind", "count", "states")} == {
        "role": "dynamic", "pause_kind": "operator_action", "count": 3,
        "states": ["not_checked"] * 3}
    assert ledger.runtime_block(s) == ledger.BLOCK_OPERATOR_UNREACHABLE
    assert str(PAUSE_CAP) in ledger.BLOCK_OPERATOR_UNREACHABLE
    assert [r["text"] for r in s.pause_streak["requests"]] == ["1. Load the target in x64dbg"] * 3
    # A fourth is refused too, without a second escalation event.
    out, paused = _ask(s, host, "w4")
    assert not paused and s.pause_streak["count"] == 4
    assert not any(e["kind"] == "pause_escalated" for e in _drain(s))


def test_the_states_record_the_models_debugger_reading(env):
    s, host = _as_role(_session()), Host()
    asyncio.run(agent._dispatch(s, host, ToolRegistry(host), ToolCall("s1", STATE, {})))
    _ask(s, host, "w1")
    assert s.pause_streak["states"] == ["no_debuggee"]


def _runtime_hit(s, cip="0x401234"):
    return s.add_evidence(evidence.make(
        "x64dbg", "x64dbg__WaitForBreak: paused", json.dumps({"paused": True, "cip": cip}),
        tool_name="x64dbg__WaitForBreak"))


def test_only_runtime_progress_starts_the_count_again_and_lifts_the_block_at_once(env):
    """Lead decision (security N1, N2): the streak is the role's; only new runtime evidence of
    the debugger or Frida, or a ledger outcome change, is progress. A finding, a static read or
    another pause kind is not."""
    env.setattr(config, "FINDING_AUTHORITY", "llm")
    s, host = _as_role(_session()), Host()
    _ask(s, host, "w1")
    s.add_finding({"title": "Command injection via CreateProcessA", "severity": "HIGH",
                   "location": "FUN_00401000 @ 0x00401234", "cwe": "CWE-78",
                   "status": "HYPOTHESIS", "description": "argv reaches CreateProcessA.",
                   "evidence_refs": []}, origin=intake.ORIGIN_LLM)
    s.add_evidence(evidence.make("ghidra", "ghidra__decompile_function: FUN_00401000",
                                 "void FUN_00401000(void) {}",
                                 tool_name="ghidra__decompile_function"))
    _ask(s, host, "w2", {"kind": "process_ended", "reason": "It exited"})
    assert s.pause_streak["count"] == 2 and s.pause_streak["kind"] == "process_ended"
    _out, paused = _ask(s, host, "w3")
    assert not paused and ledger.runtime_block(s) == ledger.BLOCK_OPERATOR_UNREACHABLE
    # A break hit: the block lifts now, before any further request, and the count restarts.
    _runtime_hit(s)
    assert s.pause_streak is None
    assert ledger.runtime_block(s) != ledger.BLOCK_OPERATOR_UNREACHABLE
    _out, paused = _ask(s, host, "w4")
    assert paused and s.pause_streak["count"] == 1
    # The same observation again is not new.
    _runtime_hit(s)
    _ask(s, host, "w5")
    assert s.pause_streak["count"] == 2
    # Another role starts a streak of its own.
    s.active_role = team.load_roles()["reconstruct"]
    _out, paused = _ask(s, host, "c")
    assert paused and s.pause_streak == {**s.pause_streak, "role": "reconstruct", "count": 1}


def test_a_ledger_outcome_change_is_progress(env):
    env.setattr(config, "FINDING_AUTHORITY", "llm")
    s = _session()
    eid = s.add_evidence(evidence.make(
        "ghidra", "ghidra__get_function_xrefs: CreateProcessA",
        "From 00401234 in FUN_00401000 [UNCONDITIONAL_CALL]",
        tool_name="ghidra__get_function_xrefs", location={"function": "CreateProcessA"}))
    s.add_finding({"title": "Command injection via CreateProcessA", "severity": "HIGH",
                   "location": "FUN_00401000 @ 0x00401234", "cwe": "CWE-78",
                   "status": "HYPOTHESIS", "description": "argv reaches CreateProcessA.",
                   "evidence_refs": [eid]}, origin=intake.ORIGIN_LLM)
    entry = next(e for e in ledger.entries(s) if e.get("address") == "0x401234")
    streak = {"role": "dynamic", "kind": "operator_action", "count": PAUSE_CAP,
              "first_at": 1.0, "last_at": 2.0, "states": [], "requests": []}
    s.pause_streak = dict(streak)
    ledger.record(s, entry["id"], "blocked", reason="The operator cannot load it.",
                  evidence_refs=[], origin="human")
    assert s.pause_streak is None
    # The same outcome recorded again changes nothing.
    s.pause_streak = dict(streak)
    ledger.record(s, entry["id"], "blocked", reason="Still cannot.", evidence_refs=[],
                  origin="human")
    assert s.pause_streak == streak


def test_the_same_output_read_again_is_no_progress(env):
    """The owner's run: every resume read x64dbg_state, got `no_debuggee` again, and asked again."""
    s, host = _as_role(_session()), Host()
    for n in range(1, 4):
        asyncio.run(agent._dispatch(s, host, ToolRegistry(host), ToolCall(f"s{n}", STATE, {})))
        agent.begin_run(s)                          # each resume is a new turn
        out, _paused = _ask(s, host, f"w{n}")
    assert out["content"] == agent.PAUSE_ESCALATED.format(n=3)


def test_try_once_more_lowers_the_count_and_one_more_identical_pause_escalates(env):
    s, host = _as_role(_session()), Host()
    for n in range(3):
        _ask(s, host, f"w{n}")
    _drain(s)
    agent.retry_pause(s)
    assert s.pause_streak["count"] == PAUSE_CAP - 1 and ledger.runtime_block(s) == ""
    out, paused = _ask(s, host, "again")
    assert not paused and out["content"] == agent.PAUSE_ESCALATED.format(n=3)
    assert [e["count"] for e in _drain(s) if e["kind"] == "pause_escalated"] == [3]


def test_an_escalated_streak_routes_the_queue_as_blocked_with_the_debugger_connected(env):
    s = Session(name="route")
    s.mode = "dynamic"
    env.setattr(agent, "debugger_connected", lambda session, ctx=None: True)
    env.setattr(agent.llm_context, "queue_blocked", lambda session, fresh=False: "blocked")
    assert agent.lead_route(s) == "dynamic"
    s.pause_streak = {"role": "dynamic", "kind": "operator_action", "count": PAUSE_CAP}
    assert agent.lead_route(s) == "blocked"


def test_the_streak_is_persisted_shown_and_loaded_in_shape(env):
    s, host = _as_role(_session()), Host()
    _ask(s, host, "w1")
    back = Session.from_dict(json.loads(json.dumps(s.to_dict())))
    assert back.pause_streak == s.pause_streak
    shown = s.pending_view()["pause_streak"]
    assert set(shown) == {"role", "kind", "count", "first_at", "last_at", "states", "requests"}
    assert shown["count"] == 1 and shown["requests"][0]["text"] == "1. Load the target in x64dbg"
    for bad in ({"role": "Dynamic Role!", "kind": "operator_action", "count": 1, "first_at": 1,
                 "last_at": 1}, {"role": None, "kind": "other", "count": 1, "first_at": 1,
                                 "last_at": 1}, {"role": None, "kind": "operator_action",
                                                 "count": True, "first_at": 1, "last_at": 1},
                {"role": None, "kind": "operator_action", "count": 1,
                 "first_at": float("inf"), "last_at": 1}, "x", None):
        assert load_pause_streak(bad) is None
    loaded = load_pause_streak({
        "role": None, "kind": "operator_action", "count": 1, "first_at": 1, "last_at": 1,
        "states": ["no_debuggee", "Made Up", "terminated"],
        "requests": [{"at": float("nan"), "text": "x"}, {"at": 2, "text": "y"}]})
    assert loaded["states"] == ["no_debuggee", "terminated"]
    assert loaded["requests"] == [{"at": 2.0, "text": "y"}]


def test_the_pause_and_its_streak_name_one_time_and_the_event_carries_the_streak(env):
    """Code M3 and S4: one `requested_at`; `awaiting_reload` carries `pause_streak` as
    `pending` shows it, so the card needs no project fetch."""
    s, host = _as_role(_session()), Host()
    _ask(s, host, "w1")
    _ask(s, host, "w2")
    at = s.pending_reload["requested_at"]
    assert s.pause_streak["last_at"] == at == s.pause_streak["requests"][-1]["at"]
    events = [e for e in _drain(s) if e["kind"] == "awaiting_reload"]
    assert events[-1]["requested_at"] == at
    assert events[-1]["pause_streak"] == s.pending_view()["pause_streak"]
    assert events[-1]["pause_streak"]["count"] == 2


def test_the_pause_message_says_how_to_confirm(env):
    """Code S3: the chat message and the tool result follow Q2 and the card's hint."""
    s, host = _as_role(_session()), Host()
    out, _paused = _ask(s, host, "w1")
    assert out["content"] == ("PAUSED: waiting for the operator to act and confirm (the resume "
                              "button, or a typed done).")
    (msg,) = [e["text"] for e in _drain(s) if e["kind"] == "assistant_delta"]
    assert "press \"I've done these steps, resume\" (or type done)" in msg
    assert "Any other message reaches me as an instruction and leaves this step open." in msg
    _out, _paused = _ask(s, host, "w2", {"kind": "process_ended", "reason": "It exited"})
    (msg,) = [e["text"] for e in _drain(s) if e["kind"] == "assistant_delta"]
    assert "press \"I've reloaded the target, resume\" (or type reloaded)" in msg


def test_the_streak_states_are_the_documented_words(env):
    from reforge.session import PAUSE_STATES
    s = _session()
    for reading, want in ((None, "not_checked"), ({"debugger_state": "no_debuggee"}, "no_debuggee"),
                          ({"state": "running"}, "running"),
                          ({"debugger_state": "made_up"}, "unknown")):
        s._dbg_reading = reading
        assert agent._pause_state(s, {"status": "not_needed"}) == want
    s._dbg_reading = None
    for status in ("terminated", "unknown", "unchecked"):
        assert agent._pause_state(s, {"status": status}) == status
    assert set(PAUSE_STATES) >= {"not_checked", "no_debuggee", "running", "unknown",
                                 "terminated", "unchecked"}


# =========================================================================== 1. wrap-up (agent)
def _wrap(s, model, env, note="", closed=None, host=None, **kw):
    host = host or Host()
    env.setattr(agent, "get_llm", lambda *a, **k: model)
    s.wrapping_up = True
    asyncio.run(agent.wrap_up_turn(s, host, ToolRegistry(host), note, closed or [], **kw))
    return host


def _summary(s):
    return next(e for e in _drain(s) if e["kind"] == "assistant" and e.get("final_summary"))


def test_the_wrap_up_is_one_call_with_no_tools_and_its_text_is_the_summary(env):
    s = _session()
    s.agent_mode = "team"
    model = TeamModel({"wrap": ["Final summary: C-63fb4280 could not be checked. Let me know if "
                                "you'd like me to continue."]})
    _wrap(s, model, env, note="Cover the CreateProcessA lead.")
    assert len(model.requests) == 1 and model.requests[0]["names"] == []
    req = model.requests[0]["last"]
    assert req.startswith(agent.WRAP_UP_TEXT) and "Do not offer to continue" in req
    assert agent.WRAP_UP_NOTE_HEAD + "\nCover the CreateProcessA lead." in req
    assert "project_record" in req and "Findings: 0" in req
    assert [r.get("role") for r in s.llm_usage] == ["lead"]
    ev = _summary(s)
    assert ev["source"] == "model" and ev["text"].startswith("Final summary:")
    assert s.messages[-1]["final_summary"] is True and s.messages[-1]["source"] == "model"
    assert s.messages[-2]["content"] == agent.WRAP_UP_STORED
    assert not s.wrapping_up and not s.busy


def test_a_delegate_in_the_wrap_up_is_refused_and_retrace_writes_the_summary(env):
    s = _paused_dynamic(_session())
    closed = team.close_paused(s)
    model = TeamModel({"wrap": [[ToolCall("d1", "delegate", {"role": "dynamic",
                                                             "task": "One more check"})]]})
    _wrap(s, model, env, closed=closed)
    events = _drain(s)
    assert len(model.requests) == 1
    assert not any(e["kind"] == "role_start" for e in events)
    refusal = next(e for e in events if e["kind"] == "tool_result" and e["tool"] == "delegate")
    assert refusal["is_error"] and refusal["text"].startswith("Refused: 'delegate' was not in")
    summary = next(e for e in events if e["kind"] == "assistant" and e.get("final_summary"))
    assert summary["source"] == "retrace" and summary["text"].startswith("Findings: 0")
    assert ("Closed by the operator: the dynamic role, paused for the operator. Its last "
            "request: 1. Load the target in x64dbg") in summary["text"]
    assert [e["kind"] for e in events][-4:] == ["assistant", "wrap_up_done", "status", "done"]


def test_a_model_that_fails_leaves_retraces_summary(env):
    s = _session()
    _wrap(s, TeamModel({"wrap": [RuntimeError("provider down")]}), env)
    assert _summary(s)["source"] == "retrace"
    assert s.messages[-1]["source"] == "retrace" and not s.wrapping_up


def test_while_wrapping_up_no_tool_and_no_delegation_runs(env):
    s, host = _session(), Host()
    s.wrapping_up = True
    for call in (ToolCall("a", "x64dbg__DebugRun", {}), ToolCall("b", "delegate", {
            "role": "static", "task": "t"}), ToolCall("c", "add_finding", {"title": "x"})):
        out = asyncio.run(agent._dispatch(s, host, ToolRegistry(host), call))
        assert out["content"] == agent.WRAP_UP_REFUSAL and out["is_error"]
    assert host.calls == [] and s.findings == [] and s.role_reports == []


def test_the_digest_groups_findings_and_names_open_items(env):
    env.setattr(config, "FINDING_AUTHORITY", "llm")
    s = _session()
    eid = s.add_evidence(evidence.make(
        "ghidra", "ghidra__get_function_xrefs: CreateProcessA",
        "From 00401234 in FUN_00401000 [UNCONDITIONAL_CALL]",
        tool_name="ghidra__get_function_xrefs", location={"function": "CreateProcessA"}))
    s.add_finding({"title": "Command injection via CreateProcessA", "severity": "HIGH",
                   "location": "FUN_00401000 @ 0x00401234", "cwe": "CWE-78",
                   "status": "HYPOTHESIS", "description": "The command line is built from argv.",
                   "evidence_refs": [eid]}, origin=intake.ORIGIN_LLM)
    s.note_agent_run([{"server": "x64dbg", "state": "connected", "tools": 20}])
    text = agent.wrap_up_digest(s, [{"role": "dynamic", "reason": "Load it"}], "")
    fid = s.findings[0]["id"]
    assert "Findings: 1 (confirmed 0, open 1, refuted 0)." in text
    assert f"- {fid} [HYPOTHESIS/HIGH] Command injection via CreateProcessA" in text
    assert f"evidence: {eid}" in text
    assert "Open ledger items: 1." in text and "Runtime block: none." in text
    assert "the dynamic role, paused for the operator. Its last request: Load it" in text
    assert (f"Runtime block: {ledger.BLOCK_OPERATOR_UNREACHABLE}." in agent.wrap_up_digest(
        s, [], ledger.BLOCK_OPERATOR_UNREACHABLE))


def test_mixed_model_settings_or_a_stop_mean_no_model_call(env):
    """Security S6 (D1 holds in the wrap-up) and N7 (a Stop while the route waited)."""
    from reforge import role_models
    s = _session()
    model = TeamModel({"wrap": ["Final summary."]})
    env.setattr(role_models, "mixing_problem", lambda session: "lead: cloud, *: local")
    _wrap(s, model, env)
    assert model.requests == [] and _summary(s)["source"] == "retrace"
    env.setattr(role_models, "mixing_problem", lambda session: "")
    s2 = _session()
    _wrap(s2, model, env, call_model=False)
    assert model.requests == [] and _summary(s2)["source"] == "retrace"


def test_the_wrap_up_ends_even_when_its_summary_cannot_be_redacted(env):
    s = _session()

    def broken(*_a, **_k):
        raise RuntimeError("redactor down")

    env.setattr(agent, "_evidence_redact", broken)
    _wrap(s, TeamModel({"wrap": ["Final summary."]}), env)
    events = _drain(s)
    summary = next(e for e in events if e["kind"] == "assistant" and e.get("final_summary"))
    assert summary["text"] == agent.WRAP_UP_UNSHOWN
    assert [e["kind"] for e in events][-3:] == ["wrap_up_done", "status", "done"]
    assert not s.wrapping_up


def test_retraces_own_summary_is_not_the_model_speaking():
    """Security S2: the report must not say a model took part because ReTrace's digest was
    stored as the final summary."""
    from reforge import report_pt
    s = Session(name="report")
    s.messages = [{"role": "user", "content": agent.WRAP_UP_STORED},
                  {"role": "assistant", "text": "Findings: 0", "tool_calls": [],
                   "final_summary": True, "source": "retrace"}]
    assert report_pt._model_spoke(s) is False
    assert report_pt.model_use(s)["conversation"] is False
    s.messages[-1]["source"] = "model"
    assert report_pt._model_spoke(s) is True and report_pt.model_use(s)["conversation"] is True


# =========================================================================== 1. wrap-up (route)
@pytest.fixture()
def api(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from reforge.server import app
    monkeypatch.setattr(config, "WORKSPACE_DIR", tmp_path)
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    monkeypatch.setattr(config, "LLM_PROVIDER", "anthropic")
    monkeypatch.setattr(agent, "_ensure_static", _nothing)
    with TestClient(app) as c:
        c.headers.update({"X-Reforge-Token": config.AUTH_TOKEN})
        yield c


def _project(api):
    from reforge.server import store
    pid = api.post("/api/projects", json={"name": "wrap-up sample"}).json()["id"]
    return pid, store.get(pid)


def _until(pred, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return True
        time.sleep(0.02)
    return pred()


class BlockingModel(TeamModel):
    """The lead's first call never returns (a role mid-delegation); the wrap-up call answers."""

    async def run(self, system, history, tools, on_delta):
        if "The operator has ended the analysis" not in system:
            self.requests.append({"who": "lead", "names": [t["name"] for t in tools],
                                  "last": "", "system": system})
            await asyncio.Event().wait()
        return await super().run(system, history, tools, on_delta)


def test_wrap_up_stops_the_turn_closes_the_paused_role_and_summarises(api, monkeypatch):
    from reforge import audit, server
    pid, s = _project(api)
    _paused_dynamic(s)
    s.pause_streak = {"role": "dynamic", "kind": "operator_action", "count": PAUSE_CAP,
                      "first_at": 1.0, "last_at": 2.0, "states": [], "requests": []}
    model = BlockingModel({"wrap": ["Final summary: nothing confirmed."]})
    monkeypatch.setattr(agent, "get_llm", lambda *a, **k: model)
    host = Host()

    async def start():
        server._start_turn(s, lambda: agent.run_turn(s, host, ToolRegistry(host), "continue",
                                                     agent_mode="team"))

    api.portal.call(start)
    assert _until(lambda: model.requests)
    turn = s.task
    seen = []
    real = audit.record
    monkeypatch.setattr(audit, "record", lambda action, **kw: (seen.append((action, kw)),
                                                               real(action, **kw))[1])
    r = api.post(f"/api/projects/{pid}/wrap_up", json={"note": "Name the open lead."})
    assert r.status_code == 202, r.text
    # The lead was stopped before it delegated: the paused role is closed, never resumed.
    assert r.json() == {"closed": ["dynamic"], "withdrawn": 0}
    assert turn.done() and turn.cancelled()
    assert _until(lambda: not s.wrapping_up)
    assert s.role_reports[-1]["closed"] == team.CLOSED_WRAP_UP
    events = _drain(s)
    kinds = [e["kind"] for e in events]
    assert kinds.index("wrap_up_started") < kinds.index("wrap_up_done")
    summary = next(e for e in events if e["kind"] == "assistant" and e.get("final_summary"))
    assert summary["source"] == "model" and summary["text"] == "Final summary: nothing confirmed."
    wrap = [q for q in model.requests if q["who"] == "wrap"]
    assert len(wrap) == 1 and wrap[0]["names"] == []
    assert "Name the open lead." in wrap[0]["last"]
    # The block was read before the stop dropped the streak (code S2).
    assert ledger.BLOCK_OPERATOR_UNREACHABLE in wrap[0]["last"]
    (entry,) = [kw for action, kw in seen if action == "analysis.wrap_up"]
    assert entry["note_chars"] == len("Name the open lead.")
    assert "Name the open lead." not in json.dumps(entry, default=str)
    assert s.pause_streak is None and s.pending_reload is None


def test_wrap_up_closes_every_paused_delegation_for_good(api, monkeypatch):
    pid, s = _project(api)
    _paused_dynamic(s)
    model = TeamModel({"wrap": ["Final summary."]})
    monkeypatch.setattr(agent, "get_llm", lambda *a, **k: model)
    r = api.post(f"/api/projects/{pid}/wrap_up")
    assert r.status_code == 202 and r.json() == {"closed": ["dynamic"], "withdrawn": 0}
    assert _until(lambda: not s.wrapping_up)
    assert s.role_reports[-1]["closed"] == "operator_wrap_up"
    assert "dynamic" not in s.role_threads and s.pending_reload is None
    started = next(e for e in _drain(s) if e["kind"] == "wrap_up_started")
    assert started["closed"] == ["dynamic"] and started["withdrawn"] == 0
    # Nothing of it resumes on the next message, and the lead no longer reads it as paused.
    assert team._paused_task(s, "dynamic") == (None, False)
    assert team.paused_roles(s) == [] and agent.paused_state(s) is None
    status = team.project_status(s)
    assert "(paused)" not in status and "(paused, then closed by the operator)" in status
    # The export says so.
    rows = [ev for ev in raw_export.timeline(s) if ev["kind"] == "delegation"]
    assert rows[-1]["outcome"] == "paused, then closed by the operator"


def test_a_closed_delegation_is_closed_in_the_transcript_after_a_reload(api, monkeypatch):
    """Code M2: the role item carries `closed`, from the stored report."""
    from reforge import server
    pid, s = _project(api)
    _paused_dynamic(s)
    s.messages = [{"role": "user", "content": "go"},
                  {"role": "assistant", "text": "", "tool_calls": [
                      {"id": "l1", "name": "delegate", "input": {"role": "dynamic",
                                                                 "task": "Check C-63fb4280."}}]},
                  {"role": "tool", "results": [{"id": "l1", "content": "[dynamic PAUSED] x",
                                                "is_error": False}]}]
    s.role_reports[-1]["call_id"] = "l1"
    monkeypatch.setattr(agent, "get_llm", lambda *a, **k: TeamModel({"wrap": ["Final."]}))
    assert api.post(f"/api/projects/{pid}/wrap_up").status_code == 202
    assert _until(lambda: not s.wrapping_up)
    back = Session.from_dict(json.loads(json.dumps(s.to_dict())))
    items = server._build_transcript(server._transcript_inputs(back), back)
    (item,) = [it for it in items if it["t"] == "role"]
    assert item["closed"] == "operator_wrap_up" and item["status"] == "paused"
    # An item with no report (refused, running) is not closed.
    back.messages[2]["results"][0]["content"] = "Unknown role 'x'."
    back.role_reports.clear()
    items = server._build_transcript(server._transcript_inputs(back), back)
    assert [it["closed"] for it in items if it["t"] == "role"] == [None]


def test_no_turn_outlives_the_wrap_up(api, monkeypatch):
    """Security M1: a turn another route starts while the wrap-up waits is refused (409), and a
    turn that holds the session anyway is stopped before the wrap-up call is made."""
    from fastapi import HTTPException

    from reforge import server
    pid, s = _project(api)
    model = BlockingModel({"wrap": ["Final summary."]})
    monkeypatch.setattr(agent, "get_llm", lambda *a, **k: model)
    host = Host()

    async def start():
        server._start_turn(s, lambda: agent.run_turn(s, host, ToolRegistry(host), "go",
                                                     agent_mode="single"))

    api.portal.call(start)
    assert _until(lambda: model.requests)
    seen = {}
    real_wait = asyncio.wait

    async def wait_then_interleave(fs, timeout=None):
        done = await real_wait(fs, timeout=timeout)
        if "refused" not in seen:
            # What /api/playbooks/run does in that window: the session is no longer busy.
            assert not s.busy and s.wrapping_up
            try:
                server._start_turn(s, lambda: agent.run_turn(s, host, ToolRegistry(host),
                                                             "playbook text",
                                                             agent_mode="single"))
            except HTTPException as exc:
                seen["refused"] = exc.status_code
            # A turn that holds the session without passing that check.
            seen["stray"] = asyncio.get_running_loop().create_task(asyncio.Event().wait())
            s.task = seen["stray"]
        return done

    monkeypatch.setattr(server.asyncio, "wait", wait_then_interleave)
    r = api.post(f"/api/projects/{pid}/wrap_up", json={})
    assert r.status_code == 202, r.text
    assert seen["refused"] == 409
    assert seen["stray"].cancelled()
    assert _until(lambda: not s.wrapping_up)
    assert s.task.done() and not s.busy
    assert [q["who"] for q in model.requests].count("wrap") == 1


def test_a_stop_while_the_wrap_up_waits_means_retraces_summary(api, monkeypatch):
    """Security N7: the operator pressed Stop during the wait; no model call is made."""
    import threading

    from reforge import server
    pid, s = _project(api)
    model = BlockingModel({"wrap": ["Final summary."]})
    monkeypatch.setattr(agent, "get_llm", lambda *a, **k: model)
    host = Host()

    async def start():
        server._start_turn(s, lambda: agent.run_turn(s, host, ToolRegistry(host), "go",
                                                     agent_mode="single"))

    api.portal.call(start)
    assert _until(lambda: model.requests)
    waiting, stopped = threading.Event(), threading.Event()
    real_wait = asyncio.wait

    async def slow_wait(fs, timeout=None):
        waiting.set()
        while not stopped.is_set():
            await asyncio.sleep(0.01)
        return await real_wait(fs, timeout=timeout)

    monkeypatch.setattr(server.asyncio, "wait", slow_wait)
    out = {}
    worker = threading.Thread(target=lambda: out.setdefault(
        "r", api.post(f"/api/projects/{pid}/wrap_up", json={})))
    worker.start()
    assert waiting.wait(5)
    assert api.post("/api/stop", json={"session_id": pid}).status_code == 200
    stopped.set()
    worker.join(5)
    assert out["r"].status_code == 202
    assert _until(lambda: not s.wrapping_up)
    assert [q["who"] for q in model.requests].count("wrap") == 0
    summary = next(e for e in _drain(s) if e["kind"] == "assistant" and e.get("final_summary"))
    assert summary["source"] == "retrace"


def test_a_wrap_up_task_that_fails_at_once_does_not_leave_the_flag_set(api, monkeypatch):
    """Security S1: cleared by the task's done-callback, whatever the turn did."""
    pid, s = _project(api)

    async def boom(*_a, **_k):
        raise RuntimeError("before its first step")

    monkeypatch.setattr(agent, "wrap_up_turn", boom)
    assert api.post(f"/api/projects/{pid}/wrap_up", json={}).status_code == 202
    assert _until(lambda: not s.wrapping_up)


def test_a_second_wrap_up_while_one_runs_is_409(api):
    pid, s = _project(api)
    s.wrapping_up = True
    try:
        r = api.post(f"/api/projects/{pid}/wrap_up", json={})
    finally:
        s.wrapping_up = False
    assert r.status_code == 409 and r.json()["error"]["code"] == "wrap_up_running"
    # A message cannot start a turn meanwhile either.
    s.wrapping_up = True
    try:
        r = api.post("/api/message", json={"session_id": pid, "text": "hello"})
    finally:
        s.wrapping_up = False
    assert r.status_code == 409


def test_the_note_is_at_most_500_characters(api):
    pid, _s = _project(api)
    assert api.post(f"/api/projects/{pid}/wrap_up", json={"note": "x" * 501}).status_code == 422


def test_a_reader_may_not_wrap_up_or_retry(api):
    from reforge import server
    pid, _s = _project(api)
    original = server.principal_of
    server.principal_of = lambda request: Principal(subject="local-operator",
                                                    roles=frozenset({Role.READ_ONLY}))
    try:
        for path in (f"/api/projects/{pid}/wrap_up", f"/api/projects/{pid}/pause/retry"):
            r = api.post(path, json={})
            assert r.status_code == 403, (path, r.text)
            assert r.json()["error"]["context"]["permission"] == "analysis:run"
    finally:
        server.principal_of = original


def test_the_new_routes_are_declared_and_out_of_the_harnesss_reach():
    from reforge.identity import HARNESS_PERMISSIONS
    from reforge.server import app
    for key in (("POST", "/api/projects/{pid}/wrap_up"),
                ("POST", "/api/projects/{pid}/pause/retry")):
        assert route_policy.ROUTE_PERMISSIONS[key] == Permission.ANALYSIS_RUN.value
        assert key in harness.ROUTE_CLASSES
    assert Permission.ANALYSIS_RUN not in HARNESS_PERMISSIONS
    assert route_policy.undeclared(app.router.routes) == []


def test_retry_needs_an_escalated_pause_then_resumes_once(api, monkeypatch):
    pid, s = _project(api)
    r = api.post(f"/api/projects/{pid}/pause/retry")
    assert r.status_code == 409 and r.json()["error"]["code"] == "not_escalated"
    s.pause_streak = {"role": "dynamic", "kind": "operator_action", "count": PAUSE_CAP,
                      "first_at": 1.0, "last_at": 2.0, "states": ["no_debuggee"] * 3,
                      "requests": []}
    # A turn that cannot start leaves the streak as it was (security N3).
    from fastapi import HTTPException

    from reforge import server

    def no_host():
        raise HTTPException(503, "no MCP host")

    real_host = server._require_host
    monkeypatch.setattr(server, "_require_host", no_host)
    assert api.post(f"/api/projects/{pid}/pause/retry").status_code == 503
    assert s.pause_streak["count"] == PAUSE_CAP and not s.busy
    monkeypatch.setattr(server, "_require_host", real_host)
    started = []

    async def fake_turn(session, host, registry, text, **kw):
        started.append((text, kw))

    monkeypatch.setattr(agent, "run_turn", fake_turn)
    r = api.post(f"/api/projects/{pid}/pause/retry")
    assert r.status_code == 202 and r.json() == {"resumed": "dynamic", "count": PAUSE_CAP - 1}
    assert _until(lambda: started)
    text, kw = started[0]
    assert kw == {"resume": True, "retry_role": "dynamic"} and "dynamic" in text
    assert ledger.runtime_block(s) != ledger.BLOCK_OPERATOR_UNREACHABLE


def test_a_mode_change_ends_the_streak(api):
    pid, s = _project(api)
    s.pause_streak = {"role": "dynamic", "kind": "operator_action", "count": 2, "first_at": 1.0,
                      "last_at": 2.0, "states": [], "requests": []}
    assert api.post(f"/api/projects/{pid}/mode", json={"mode": "static"}).status_code == 200
    assert s.pause_streak is None


def test_the_message_route_passes_the_resume_button(api, monkeypatch):
    pid, s = _project(api)
    seen = []

    async def fake_turn(session, host, registry, text, **kw):
        seen.append((kw.get("resume"), kw.get("launch")))

    monkeypatch.setattr(agent, "run_turn", fake_turn)
    for n, body in enumerate(({"text": "I've done these steps, resume", "resume": True},
                              {"text": "done"}, {"text": VALIDATE_ALL, "launch": True}), 1):
        assert api.post("/api/message", json={"session_id": pid, **body}).status_code == 200
        assert _until(lambda n=n: len(seen) == n and not s.busy)
    # Only the button sends `resume`, only a launch button `launch`; a typed "done" is judged
    # by its words in the turn.
    assert seen == [(True, False), (False, False), (False, True)]


# =========================================================================== 5-6. approved, failed
def test_an_approved_call_that_failed_says_what_failed_and_how_often(env):
    """The card's outcome line reads the event: the first line of the error and how many times
    that tool failed in this turn (the frida tracer was approved about 8 times in the owner's
    run, each card saying only "failed")."""
    from reforge import policy
    decompile = "ghidra__decompile_function"
    env.setattr(policy, "requires_approval",
                lambda tool, mode, hint="", plan_id="": (True, "sensitive_read", "test gate"))
    s, host = _session(), Host(fail={decompile})
    s.investigation_log.append({"ts": 0.0, "tool": decompile, "is_error": True,
                                "approved": True})            # an earlier turn's failure
    s._turn_log_from = len(s.investigation_log)
    for n in range(1, 4):
        asyncio.run(agent._dispatch(s, host, ToolRegistry(host),
                                    ToolCall(f"r{n}", decompile, {"name": f"FUN_{n}"})))
        ev = [e for e in _drain(s) if e["kind"] == "tool_result"][-1]
        assert s.investigation_log[-1]["approved"] is True
        assert ev["is_error"] and ev["error_line"] == "Error: the debugger refused the command"
        assert ev["failed_in_turn"] == n
    host.fail.clear()
    asyncio.run(agent._dispatch(s, host, ToolRegistry(host),
                                ToolCall("ok", decompile, {"name": "FUN_ok"})))
    ev = [e for e in _drain(s) if e["kind"] == "tool_result"][-1]
    assert not ev["is_error"] and "error_line" not in ev and "failed_in_turn" not in ev


def test_the_export_row_of_an_approved_failed_call_names_the_failure():
    s = Session(name="export")
    s.investigation_log = [
        {"ts": 1.0, "tool": "frida__trace_sinks", "args": {}, "approved": True, "is_error": True,
         "role": "dynamic", "result_preview": "\nFailed to spawn: unable to find process\nmore"},
        {"ts": 2.0, "tool": "frida__trace_sinks", "args": {}, "approved": True,
         "is_error": True, "result_preview": "x" * 400},
        {"ts": 3.0, "tool": "frida__trace_sinks", "args": {}, "approved": True,
         "is_error": False, "result_preview": "ok"}]
    s.investigation_log += [
        {"ts": 4.0, "tool": "frida__trace_sinks", "args": {}, "approved": True,
         "is_error": True, "result_preview": "x" * 149 + " AKIA" "IOSFODNN7EXAMPLE token"},
        {"ts": 5.0, "tool": "frida__trace_sinks", "args": {}, "approved": True,
         "is_error": True, "result_preview": "  \n"}]
    rows = [raw_export._log_kind(ev) for ev in raw_export.timeline(s)]
    suffix = " (first line of the tool's output)"
    assert rows[0] == ('tool call (dynamic role), approved by the operator, failed: "Failed to '
                       'spawn: unable to find process"' + suffix)
    assert rows[1].startswith('tool call, approved by the operator, failed: "xxx')
    assert len(rows[1].split('failed: "', 1)[1].split('"')[0]) <= 160
    assert rows[2] == "tool call, approved by the operator"
    # Masked whole, then cut (security S5): no part of the key survives the cut.
    assert "IOSF" not in rows[3] and "AKIA[REDA" in rows[3]
    assert rows[4] == "tool call, approved by the operator, failed: (no output)"
