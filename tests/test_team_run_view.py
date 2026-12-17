"""Team mode the analyst can follow (W3-8).

In team mode a lead model delegates focused tasks to role agents. The analyst saw two one-line
notes per role, never what the role handed back, tool cards that did not say which role ran them,
nothing of it after a reload, and a mode pill that silently sent `single` after every reload.
Now:

* the project payload carries the agent mode the next message runs in (`agent_mode`) and where it
  comes from (`agent_mode_source`: the project's own, or settings.agent_mode); the SPA sends a mode
  only when the analyst picked one on the pills, else null;
* `tool_call`, `tool_result`, `evidence` and `finding` events carry `role` while a role's loop
  runs in that task (a context variable set by `team.run_role`), and so does the tool-log entry;
  an HTTP request or a job emitting meanwhile is not the role's work and is not tagged;
* the transcript replaces the lead's `delegate` card with a `{"t": "role"}` item built from the
  role's report (redacted with the ingest profile, cut like the live events), in place and in
  time order; the external harness reads the transcript as before;
* the SPA files a role's work in one run block (header, brief, tool cards, result) live and after
  a reload.

API behaviour through the real routes and the real agent loop with a scripted model; the SPA's
logic executed with `node` when it is installed; the markup by source checks.
"""
from __future__ import annotations

import asyncio
import contextvars
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from reforge import agent, browser_session, config, harness, team
from reforge.llm import ToolCall, TurnResult
from reforge.mcp_host import ToolInfo
from reforge.session import ROLE_CONTEXT, ROLE_TAGGED_EVENTS, Session
from reforge.tool_registry import ToolRegistry

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "reforge" / "web"
APP = (WEB / "app.js").read_text(encoding="utf-8")
HTML = (WEB / "index.html").read_text(encoding="utf-8")
CSS = (WEB / "styles.css").read_text(encoding="utf-8")
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="node is not installed")

SECRET = "Hunter2Secret!"
TITLE = "Client-side password check"


# --------------------------------------------------------------------------- fixtures
@pytest.fixture()
def api(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from reforge.server import app
    monkeypatch.setattr(config, "WORKSPACE_DIR", tmp_path)
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    with TestClient(app) as c:
        c.headers.update({"X-Reforge-Token": config.AUTH_TOKEN})
        yield c


def _project(api, name="Delphi sample 1.0"):
    from reforge.server import store

    pid = api.post("/api/projects", json={"name": name}).json()["id"]
    return pid, store.get(pid)


def _drain(s):
    out = []
    while not s.events.empty():
        out.append(s.events.get_nowait())
    return out


class _Host:
    def __init__(self):
        obj = {"type": "object", "properties": {"name": {"type": "string"}}}
        self.infos = [ToolInfo("ghidra", "decompile_function", "Decompile a function.", obj)]

    def catalog(self):
        return self.infos

    @property
    def tools(self):
        return {i.qualified: i for i in self.infos}

    async def call(self, qualified, args):
        return {"is_error": False, "text": "int check(char *p){ return strcmp(p, key) == 0; }"}


class _TeamLLM:
    """The lead delegates once to `static`; the role decompiles, records a finding, reports."""
    available = True

    async def run(self, system, messages, tools, delta):
        if "## Your role: static" in system:
            done = sum(1 for m in messages if m.get("role") == "tool")
            if done == 0:
                return TurnResult(tool_calls=[ToolCall("r0", "ghidra__decompile_function",
                                                       {"name": "TFORM_LOGIN"})])
            if done == 1:
                return TurnResult(tool_calls=[ToolCall("r1", "add_finding", {
                    "title": TITLE, "severity": "HIGH", "status": "HYPOTHESIS",
                    "cwe": "CWE-603", "location": "TFORM_LOGIN", "plain": "p",
                    "description": "The password is compared locally."})])
            return TurnResult(text=f"Recorded '{TITLE}' from E-0001. password={SECRET}")
        if not any(m.get("role") == "tool" for m in messages):
            return TurnResult(tool_calls=[ToolCall("l1", "delegate", {
                "role": "static", "task": f"Analyse TFORM_LOGIN (the tester's password={SECRET})"})])
        return TurnResult(text="Summary: one hypothesis from the static role.")


class _SingleLLM:
    available = True

    async def run(self, system, messages, tools, delta):
        if not any(m.get("role") == "tool" for m in messages):
            return TurnResult(tool_calls=[ToolCall("s0", "ghidra__decompile_function",
                                                   {"name": "TFORM_LOGIN"})])
        return TurnResult(text="Done.")


def _turn(s, llm, mode, monkeypatch):
    monkeypatch.setattr(config, "FINDING_AUTHORITY", "llm")
    monkeypatch.setattr(agent, "get_llm", lambda route=None: llm)
    host = _Host()
    asyncio.run(agent.run_turn(s, host=host, registry=ToolRegistry(host), user_text="Assess",
                               agent_mode=mode))


# --------------------------------------------------------------------------- sticky agent mode
def test_the_payload_says_which_agent_mode_the_next_message_runs_in(api, monkeypatch):
    pid, s = _project(api)
    monkeypatch.setattr(config, "AGENT_MODE", "single")
    body = api.get(f"/api/projects/{pid}").json()
    assert (body["agent_mode"], body["agent_mode_source"]) == ("single", "default")
    # settings.agent_mode = team: a new project shows team on first open, without a click.
    monkeypatch.setattr(config, "AGENT_MODE", "team")
    body = api.get(f"/api/projects/{pid}").json()
    assert (body["agent_mode"], body["agent_mode_source"]) == ("team", "default")
    # The project's own setting wins over the default.
    s.agent_mode = "single"
    body = api.get(f"/api/projects/{pid}").json()
    assert (body["agent_mode"], body["agent_mode_source"]) == ("single", "project")
    assert body["agent_mode"] == team.effective_mode(s)


def test_a_message_without_a_mode_keeps_the_projects_and_a_named_one_is_stored(api, monkeypatch):
    from reforge import server

    pid, s = _project(api)
    started = []
    monkeypatch.setattr(server, "_start_turn", lambda session, make_turn: started.append(1))
    s.agent_mode = "team"
    r = api.post("/api/message", json={"session_id": pid, "text": "go on", "agent_mode": None})
    assert r.status_code == 200, r.text
    assert s.agent_mode == "team"                    # null: the project's mode applies
    r = api.post("/api/message", json={"session_id": pid, "text": "go on", "agent_mode": "single"})
    assert r.status_code == 200 and s.agent_mode == "single"
    assert api.get(f"/api/projects/{pid}").json()["agent_mode_source"] == "project"
    assert len(started) == 2


# --------------------------------------------------------------------------- role on events
def test_a_roles_work_carries_its_name_and_the_transcript_rebuilds_the_run(monkeypatch):
    from reforge import server

    s = Session(name="team")
    _turn(s, _TeamLLM(), "team", monkeypatch)
    events = _drain(s)
    kinds = [e["kind"] for e in events]
    assert kinds.index("role_start") < kinds.index("role_end")
    start, end = kinds.index("role_start"), kinds.index("role_end")
    inside = [e for e in events[start + 1:end] if e["kind"] in ROLE_TAGGED_EVENTS]
    assert {e["kind"] for e in inside} == {"tool_call", "tool_result", "evidence", "finding"}
    assert all(e.get("role") == "static" for e in inside), inside
    # The lead's own events (its delegate call, the agent_mode line) are not the role's.
    outside = [e for e in events[:start] + events[end + 1:] if e["kind"] in ROLE_TAGGED_EVENTS]
    assert outside and all("role" not in e for e in outside)
    # Nothing else changed shape: role_end is the report as before, untagged by the rule.
    assert events[end]["role"] == "static" and events[end]["findings_added"] == 1
    # The report names the lead's call it answers, counts the role's own findings and the calls
    # it logged, and says its text is already redacted and cut.
    assert events[start]["call_id"] == events[end]["call_id"] == "l1"
    assert events[end]["role_findings"] == 1 and events[end]["tool_calls"] == 1
    assert events[end]["text_rules"] == team.REPORT_TEXT_RULES
    assert s.role_reports[-1]["call_id"] == "l1"
    # The tool log says which role ran the call; since batch 31 the meta tools are rows of their
    # own (`kind: meta`): the lead's delegate and the role's add_finding.
    assert [(e["tool"], e.get("role")) for e in s.investigation_log
            if not e.get("kind")] == [("ghidra__decompile_function", "static")]
    assert [(e["tool"], e.get("role")) for e in s.investigation_log if e.get("kind") == "meta"] \
        == [("add_finding", "static"), ("delegate", None)]

    items = server._transcript(s)
    assert [it["t"] for it in items][:2] == ["user", "role"]
    assert not any(it["t"] == "tool" and it["tool"] == "delegate" for it in items)
    (role,) = [it for it in items if it["t"] == "role"]
    assert role["role"] == "static" and role["status"] == "finished" and role["reason"] is None
    assert role["findings_added"] == 1 and role["tool_calls"] == 1 and not role["resume"]
    assert role["role_findings"] == 1 and role["call_id"] == "l1" and role["role_valid"] is True
    # One cut of the brief, live and after a reload.
    assert role["task"] == events[start]["task"] == events[end]["task"]
    assert role["ts"] == s.role_reports[-1]["ts"] and role["duration_ms"] >= 0
    assert TITLE in role["summary"] and "E-0001" in role["summary"]
    assert role["task"].startswith("Analyse TFORM_LOGIN")
    for text in (role["summary"], role["task"]):
        assert SECRET not in text
    # The transcript as it was, for the external harness: the lead's delegate card, no role item.
    plain = server._transcript(s, roles=False)
    assert not any(it["t"] == "role" for it in plain)
    assert any(it["t"] == "tool" and it["tool"] == "delegate" for it in plain)


def test_a_single_mode_turn_is_unchanged(monkeypatch):
    from reforge import server

    s = Session(name="single")
    _turn(s, _SingleLLM(), "single", monkeypatch)
    events = _drain(s)
    assert not any(e["kind"] in ("role_start", "role_end") for e in events)
    assert all("role" not in e for e in events if e["kind"] in ROLE_TAGGED_EVENTS)
    assert all("role" not in e for e in s.investigation_log)
    assert server._transcript(s) == server._transcript(s, roles=False)
    kinds = [it["t"] for it in server._transcript(s)]
    assert kinds[:3] == ["user", "tool", "assistant"] and set(kinds) == {"user", "tool", "assistant"}


def test_what_others_emit_while_a_role_runs_is_not_the_roles(monkeypatch):
    """The analyst's review, the external harness posting a finding, a background job: each
    runs in a context of its own and is not tagged, though `active_role` is set meanwhile."""
    s = Session(name="t")
    seen = {}

    async def loop(session, ctx, max_steps, system_prompt=None):
        await session.emit("tool_call", tool="ghidra__decompile_function", args={})
        other = asyncio.get_running_loop().create_task(
            session.emit("finding", finding={"title": "x"}, updated=True),
            context=contextvars.Context())
        await other
        session.log_tool("ghidra__decompile_function", {}, "ok", False, None)
        seen["active"] = session.active_role["name"]
        return "done"

    monkeypatch.setattr(agent, "_loop", loop)
    host = _Host()
    ctx = {"host": host, "registry": ToolRegistry(host), "llm": None, "provider_name": "local",
           "model_name": "m", "delta": None, "max_steps": 5}
    asyncio.run(team.run_role(s, ctx, "static", "Analyse TFORM_LOGIN"))
    events = {e["kind"]: e for e in _drain(s)}
    assert seen["active"] == "static"
    assert events["tool_call"]["role"] == "static"
    assert "role" not in events["finding"]
    assert s.investigation_log[-1]["role"] == "static"
    # Reset after the role: the context variable and the session agree again.
    assert ROLE_CONTEXT.get() is None and s.active_role is None


def test_an_explicit_role_on_an_event_is_kept():
    s = Session(name="t")
    s.active_role = {"name": "static"}
    token = ROLE_CONTEXT.set("static")
    try:
        asyncio.run(s.emit("finding", finding={}, role="validator"))
        asyncio.run(s.emit("status", text="x"))
    finally:
        ROLE_CONTEXT.reset(token)
    finding, status = _drain(s)
    assert finding["role"] == "validator" and "role" not in status


# --------------------------------------------------------------------------- the transcript
def _delegate(tc_id, role, task, resume=False):
    return {"role": "assistant", "text": "", "tool_calls": [
        {"id": tc_id, "name": "delegate", "input": {"role": role, "task": task, "resume": resume}}]}


def _result(tc_id, text, is_error=False):
    return {"role": "tool", "results": [{"id": tc_id, "content": text, "is_error": is_error}]}


def _report(role, ts, summary, **kw):
    rep = {"role": role, "task": f"{role} task", "summary": summary, "ts": ts,
           "findings_added": 0, "paused": False, "resume": False, "servers": [],
           "duration_ms": 4000}
    rep.update(kw)
    return rep


def test_role_items_sit_where_the_delegations_were_in_time_order():
    from reforge import server

    s = Session(name="t")
    s.messages = [
        {"role": "user", "content": "Assess the login"},
        _delegate("d1", "recon", "Map the attack surface"),
        _result("d1", "[recon finished; 0 new finding(s)]\n[recon servers: ghidra]\n<frame>"),
        {"role": "assistant", "text": "Recon is done; the login is next."},
        _delegate("d2", "dynamic", "Break on LoadLibraryW"),
        _result("d2", "[dynamic PAUSED - waiting for the operator; 0 new finding(s)]\n..."),
        {"role": "user", "content": "Reloaded. Continue with the dynamic role."},
        _delegate("d3", "fuzzer", "Fuzz it"),
        _result("d3", "Unknown role 'fuzzer'. Available: dynamic, recon, static."),
        _delegate("d4", "deployment", "Read the install folder"),
        _result("d4", "[deployment NOT RUN: none of its servers is connected]\n..."),
        _delegate("d5", "dynamic", "Continue", resume=True),
        _result("d5", "You have already run this identical call 3 times", is_error=True),
        _delegate("d6", "static", "Decompile TFORM_LOGIN"),
    ]
    # recon's report names its call; dynamic's predates call ids and is paired by role and task.
    s.role_reports = [_report("recon", 100.0, "Two entry points: E-0001.", findings_added=0,
                              call_id="d1", tool_calls=2, role_findings=0,
                              text_rules=team.REPORT_TEXT_RULES),
                      _report("dynamic", 200.0, "Waiting for a relaunch.", paused=True,
                              task="Break on LoadLibraryW")]
    items = server._transcript(s)
    assert [it["t"] for it in items] == ["user", "role", "assistant", "role", "user", "role",
                                         "role", "role", "role"]
    roles = [it for it in items if it["t"] == "role"]
    assert [(r["role"], r["status"], r["reason"]) for r in roles] == [
        ("recon", "finished", None), ("dynamic", "paused", None),
        ("fuzzer", "not_run", "unknown_role"), ("deployment", "not_run", "no_servers"),
        ("dynamic", "not_run", "refused"), ("static", "stopped", None)]
    stamped = [r["ts"] for r in roles if r["ts"] is not None]
    assert stamped == sorted(stamped) == [100.0, 200.0]
    assert roles[0]["summary"] == "Two entry points: E-0001." and roles[0]["tool_calls"] == 2
    assert roles[0]["call_id"] == "d1" and roles[0]["role_findings"] == 0
    # A legacy report has no tool count: unknown, never guessed from the log.
    assert roles[1]["tool_calls"] is None and roles[1]["summary"] == "Waiting for a relaunch."
    assert roles[1]["role_findings"] is None
    assert roles[0]["task"] == "recon task"            # the report's task, as the role got it
    assert roles[2]["summary"] is None and roles[2]["task"] == "Fuzz it"
    assert roles[4]["resume"] is True
    # A turn running is not enough: the last delegation is running only while its role is the
    # active one.
    s.busy = True
    assert [it for it in server._transcript(s) if it["t"] == "role"][-1]["status"] == "stopped"
    s.active_role, s._role_log_from = {"name": "static"}, 0
    s.investigation_log = [{"tool": "ghidra__xrefs", "role": "static"}] * 3
    last = [it for it in server._transcript(s) if it["t"] == "role"][-1]
    assert last["status"] == "running" and last["tool_calls"] == 3
    # Private bookkeeping never leaves.
    assert not any(k.startswith("_") for it in items for k in it)


def test_reports_are_paired_from_the_end_when_older_ones_were_dropped():
    """The project keeps the last 200 reports: the earliest delegations lose theirs, never a
    later one its own."""
    from reforge import server

    s = Session(name="t")
    s.messages = [_delegate("d1", "recon", "first"), _result("d1", "[recon finished; 0 new]"),
                  _delegate("d2", "recon", "second"), _result("d2", "[recon finished; 1 new]")]
    s.role_reports = [_report("recon", 50.0, "The second run.", findings_added=1, task="second")]
    first, second = [it for it in server._transcript(s) if it["t"] == "role"]
    assert first["status"] == "finished" and first["summary"] is None and first["ts"] is None
    assert second["summary"] == "The second run." and second["findings_added"] == 1


def test_role_text_is_redacted_and_cut_like_the_live_events():
    from reforge import server

    s = Session(name="t")
    long_summary = f"password={SECRET} " + "the dialog reads the key. " * 400
    s.messages = [_delegate("d1", "static", f"api_key={SECRET} " + "decompile " * 200),
                  _result("d1", "[static finished; 0 new finding(s)]")]
    # A report stored by an older version, before its text was redacted.
    s.role_reports = [_report("static", 10.0, long_summary,
                              task=f"api_key={SECRET} " + "decompile " * 200)]
    (it,) = [x for x in server._transcript(s) if x["t"] == "role"]
    assert SECRET not in json.dumps(it)
    assert len(it["task"]) <= team.TASK_CAP and len(it["summary"]) <= team._SUMMARY_CAP
    assert it["summary"].startswith("password=")
    # The legacy report was paired (by role and by its task as served), not left stopped.
    assert it["status"] == "finished" and it["ts"] == 10.0


def test_the_harness_reads_the_transcript_as_before(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from reforge import agent_bridge, model_gateway, server

    monkeypatch.setattr(config, "WORKSPACE_DIR", tmp_path)
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    monkeypatch.setattr(config, "AUTH_REQUIRED", True)
    monkeypatch.setattr(config, "AUTH_TRUST_LOCALHOST", True)
    monkeypatch.setattr(config, "DEPLOYMENT_PROFILE", "workstation")
    monkeypatch.setattr(config, "IDENTITY_PROVIDER", "local")
    monkeypatch.setattr(config, "OPERATING_PROFILE", "frontier")
    monkeypatch.delenv(harness.TOKEN_ENV, raising=False)
    monkeypatch.setattr(agent_bridge, "_decl_times", {})
    harness._cache.update(key=None, token="")
    model_gateway._SUMMARY_CACHE.clear()
    browser_session.clear()
    harness.ensure()
    try:
        def client(headers):
            return TestClient(server.app, client=("127.0.0.1", 50123), follow_redirects=False,
                              headers=headers)

        with client({"X-Reforge-Token": config.AUTH_TOKEN}) as analyst:
            pid = analyst.post("/api/projects", json={"name": "harness-roles"}).json()["id"]
            s = server.store.get(pid)
            s.messages = [{"role": "user", "content": "Assess"},
                          _delegate("d1", "recon", "Map the attack surface"),
                          _result("d1", "[recon finished; 0 new finding(s)]\nTwo entry points.")]
            s.role_reports = [_report("recon", 100.0, "Two entry points.")]
            mine = analyst.get(f"/api/projects/{pid}").json()["transcript"]
            assert [it["t"] for it in mine] == ["user", "role"]
        with client({"X-Reforge-Token": harness.current(), harness.CLIENT_HEADER: "t"}) as bot:
            r = bot.get(f"/api/projects/{pid}")
            assert r.status_code == 200, r.text
            body = r.json()
            assert [it["t"] for it in body["transcript"]] == ["user", "tool"]
            assert body["transcript"][1]["tool"] == "delegate"
            assert body["agent_mode"] in ("single", "team")
            # The call ids the SPA pairs replayed events with are the SPA's: the harness's tool
            # items keep the keys they always had.
            assert set(body["transcript"][1]) == {"t", "tool", "args", "result", "error"}
        s.messages = [{"role": "user", "content": "Assess"},
                      {"role": "assistant", "text": "", "tool_calls": [
                          {"id": "x1", "name": "ghidra__xrefs", "input": {}}]},
                      {"role": "tool", "results": [{"id": "x1", "content": "ok"}]}]
        with client({"X-Reforge-Token": config.AUTH_TOKEN}) as analyst:
            mine = analyst.get(f"/api/projects/{pid}").json()["transcript"]
            assert mine[1]["id"] == "x1"
        with client({"X-Reforge-Token": harness.current(), harness.CLIENT_HEADER: "t"}) as bot:
            theirs = bot.get(f"/api/projects/{pid}").json()["transcript"]
            assert theirs[1]["t"] == "tool" and "id" not in theirs[1]
    finally:
        harness._cache.update(key=None, token="")
        browser_session.clear()


def test_no_new_route_and_the_harness_class_is_unchanged():
    from reforge import route_policy

    assert harness.ROUTE_CLASSES[("GET", "/api/projects/{pid}")] == (harness.DERIVED, False)
    assert not [k for k in route_policy.ROUTE_PERMISSIONS
                if any(w in k[1] for w in ("role-report", "role_report", "transcript", "timeline"))]


# --------------------------------------------------------------------------- the SPA: markup
def _fn(name: str) -> str:
    i = APP.index(f"\nfunction {name}(") + 1 if f"\nfunction {name}(" in APP \
        else APP.index(f"\nasync function {name}(") + 1
    return APP[i:APP.index("\n}\n", i) + 3]


def _decl(start: str) -> str:
    """A top-level `const`/`let`: an object or Set literal up to its end, or one line."""
    i = APP.index(start)
    line = APP[i:APP.index("\n", i)]
    if line.rstrip().endswith("{"):
        return APP[i:APP.index("\n};\n", i) + 4]
    return APP[i:APP.index(";\n", i) + 2]


def _handler(kind: str) -> str:
    body = _fn("handle")
    i = body.index(f'case "{kind}":')
    j = body.find("\n    case ", i + 1)
    return body[i:j if j > 0 else len(body)]


def test_role_events_open_and_close_a_run_block_not_notes():
    assert "runStart(e)" in _handler("role_start") and "runEnd(e)" in _handler("role_end")
    assert "agentModeFromTurn(e.mode)" in _handler("agent_mode")
    assert "agent finished:" not in APP and "■ ${e.role}" not in APP
    assert 'runDelegateCall(e)' in _handler("tool_call")
    assert 'runDelegateResult(e)' in _handler("tool_result")
    assert "const card=runResultCard(e);" in _handler("tool_result")
    assert "cards.last" not in _handler("tool_result")
    for kind, call in (("stopped", 'runClose("stopped")'), ("error", 'runClose("failed")'),
                       ("done", 'runClose("ended")'), ("finding", "runFinding(e)"),
                       ("status", "runStatusLine(e)")):
        assert call in _handler(kind), kind


def test_a_tool_card_names_the_role_that_ran_it_and_lands_in_its_block():
    add = _fn("addTool")
    assert "runEnsure(e.role)" in add and "esc(run.name)" in add
    assert "(run ? runBody(run) : stream).appendChild(card)" in add
    assert "runName" in add or "run.name" in add
    assert "capText(visibleText(r), 40)" in _fn("runLabel")
    assert "RUN_ROLE_NAME.test(r)" in _fn("runLabel")


def test_model_text_in_a_block_is_escaped_labelled_and_rendered_safely():
    create = _fn("runCreate")
    assert "Task from the lead" in create and "Written by the lead AI model." in create
    assert "${esc(label.name)}" in create and "${esc(label.given)}" in create
    assert "label.given ? ` “${label.given}”`" in create          # the aria-label names it too
    assert re.search(r"\$\{(o\.task|o\.role|task)\}", create) is None
    brief = _fn("runSetBrief")
    assert "textContent=visibleText(text)" in brief and "innerHTML" not in brief
    paint = _fn("runPaint")
    assert "Written by the ${run.name} AI model, not checked by ReTrace." in paint
    assert "box.innerHTML=runSummaryHtml(run.summary)" in paint
    assert "textContent=run.endText" in paint
    assert "md(visibleText(text), {chat:true})" in _fn("runSummaryHtml")
    links = _fn("runLinkRefs")
    assert 'data-run-open="${esc(findingKey(f))}"' in links and "known.has(ev)" in links
    assert "Open the case file (${st})" in links
    # No inline style or handler in what the block renders (strict CSP).
    for name in ("runCreate", "runNote", "runLinkRefs", "runPaint"):
        body = _fn(name)
        assert "style=" not in body and not re.search(r"\son[a-z]+=", body), name


def test_pauses_and_approvals_of_a_role_go_in_its_block_with_the_w35_card():
    wait = _fn("renderReloadWait")
    assert "runPauseHost(e)" in wait and "(run ? runBody(run) : stream).appendChild(card)" in wait
    # The W3-5 card itself is unchanged: its labels and parity rules are reused, not copied.
    assert "esc(resumeLabel(e))" in wait and "esc(pauseHint(e))" in wait
    assert "resumeLabel" not in _fn("runCreate") and "rw-resume" not in _fn("runRestore")
    assert "runSinkFor(e.role)" in _fn("renderApproval")
    assert 'typeof runPauseSettled==="function"' in _fn("clearPendingReload")


def test_the_sticky_mode_is_sent_only_when_chosen_and_projects_open_in_their_mode():
    send = APP[APP.index("async function sendMessage("):APP.index("const CANNED = {")]
    assert "agent_mode:agentModeChosen?currentAgentMode:null" in send
    assert "agent_mode:currentAgentMode" not in send
    opened = _fn("openProject")
    assert "applyProjectAgentMode(p, false)" in opened
    assert "const seq=openProject.seq=" in opened and "if(seq!==openProject.seq) return false;" in opened
    assert opened.index("if(seq!==openProject.seq) return false;\n  projectLoadError") > \
        opened.index("api(")
    assert 'it.t==="role"' in opened and "runRestore(it)" in opened
    assert "runAdoptLive(liveRun, runAdoptable(items, liveAt, !!p.busy))" in opened
    assert opened.index("runSetAsOf(p.as_of)") < opened.index("runRestore(it)")
    assert 'if(!p.busy && typeof runClose==="function") runClose("ended");' in _fn("resyncTurnState")
    assert opened.index("runRepaintAll()") > opened.index("evidenceData = p.evidence")
    assert "applyProjectAgentMode(p, true)" in _fn("resyncTurnState")
    assert 'id="agentPills"' in HTML and 'aria-pressed="true">single' in HTML
    assert "agentModeChosen=true; setAgentMode(b.dataset.agent, \"chosen\");" in APP


def test_the_styles_exist_for_what_renders():
    for sel in (".run-block{", ".run-block.run-attn{", ".run-head{", ".run-meta{", ".run-found{",
                ".run-brief,.run-result{", ".run-brief-text.run-clamp{", ".run-body{",
                ".run-live{", ".run-summary{", ".tool-role{", ".fd-ref{", ".run-note{",
                ".run-given{"):
        assert sel in CSS, sel
    # The findings badge is a count, not a verdict: neutral, never the ok (green) tone.
    found = CSS[CSS.index(".run-found{"):CSS.index("}", CSS.index(".run-found{"))]
    assert "--ok" not in found and "var(--muted)" in found


# --------------------------------------------------------------------------- the SPA: behaviour
_MODE_PRELUDE = r"""
const pills = [{dataset: {agent: "single"}, cls: new Set(["active"]), attrs: {}},
               {dataset: {agent: "team"}, cls: new Set(), attrs: {}}];
for (const p of pills) {
  p.classList = {toggle: (c, on) => on ? p.cls.add(c) : p.cls.delete(c)};
  p.setAttribute = (k, v) => { p.attrs[k] = v; };
}
const group = {title: ""};
const document = {querySelectorAll: () => pills};
const $ = (s) => s === "#agentPills" ? group : null;
let sessionId = "P1", lastUserText = "", pendingEcho = null, posts = [], answerOk = true;
const switchTab = () => {}, clearEmpty = () => {}, addMsg = () => {}, setBusy = () => {};
const followForce = () => {};      // batch 29, tests/test_ui_batch29.py
const addNote = () => {}, setIdle = () => {};
async function fetch(path, init) {
  posts.push(JSON.parse(init.body));
  return {ok: answerOk, status: answerOk ? 200 : 409, json: async () => ({})};
}
const shown = () => ({mode: currentAgentMode, chosen: agentModeChosen, title: group.title,
  active: pills.filter(p => p.cls.has("active")).map(p => p.dataset.agent),
  pressed: pills.map(p => p.attrs["aria-pressed"])});
"""


def _mode_spa(scenario: str) -> dict:
    blocks = "\n".join([
        _decl("let currentAgentMode"), _decl("let agentModeChosen"), _decl("let agentModeSource"),
        _decl("const AGENT_MODE_LINE"), _decl("const AGENT_MODE_SOURCE"),
        _fn("setAgentMode"), _fn("applyProjectAgentMode"), _fn("agentModeFromTurn"),
        _fn("sendMessage"),
    ])
    script = _MODE_PRELUDE + blocks + f"""
(async () => {{
  const out = {{}};
  {scenario}
  process.stdout.write(JSON.stringify(out));
}})();
"""
    res = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, res.stderr
    return json.loads(res.stdout)


@needs_node
def test_a_project_opens_in_its_mode_and_a_choice_is_sent_once_then_stored():
    out = _mode_spa("""
      applyProjectAgentMode({agent_mode: "team", agent_mode_source: "default"}, false);
      out.opened = shown();
      await sendMessage("Assess the login");                 // nothing chosen: no mode named
      // The analyst picks single on the pills.
      agentModeChosen = true; setAgentMode("single", "chosen");
      out.chosen = shown();
      applyProjectAgentMode({agent_mode: "team", agent_mode_source: "default"}, true);  // reconnect
      agentModeFromTurn("team");                               // another tab's turn
      out.afterReconnect = shown();
      answerOk = false; await sendMessage("x");                 // refused: still a choice
      out.afterRefused = shown();
      answerOk = true; await sendMessage("y");
      out.afterSend = shown();
      await sendMessage("z");
      agentModeFromTurn("team");                               // a turn named team elsewhere
      out.afterTurn = shown();
      applyProjectAgentMode({agent_mode: "single", agent_mode_source: "project"}, false);
      out.reopened = shown();
      out.posts = posts.map(p => p.agent_mode);
    """)
    assert out["opened"]["mode"] == "team" and out["opened"]["active"] == ["team"]
    assert out["opened"]["pressed"] == ["false", "true"]
    assert out["opened"]["title"].startswith("Team: a lead delegates to role agents")
    assert out["opened"]["title"].endswith("Setting: default.")
    assert out["chosen"]["title"].endswith("Setting: chosen here, saved with your next message.")
    assert out["afterReconnect"]["mode"] == "single" and out["afterReconnect"]["chosen"] is True
    assert out["afterRefused"]["chosen"] is True
    assert out["afterSend"]["chosen"] is False
    assert out["afterSend"]["title"] == "Single: one agent with every tool. Setting: project."
    assert out["afterTurn"]["mode"] == "team"
    assert out["afterTurn"]["title"].endswith("Setting: project.")
    assert out["reopened"]["mode"] == "single" and out["reopened"]["title"].endswith("project.")
    assert out["posts"] == [None, "single", "single", None]


_LINK_PRELUDE = r"""
let evidenceData = [{id: "E-0001"}];
const findingsData = [
  {title: "Client-side password check", location: "TFORM_LOGIN", status: "confirmed"},
  {title: "Overflow in the E-0002 parser", location: "parse", status: "HYPOTHESIS"},
  {title: "<img src=x onerror=alert(1)> title", location: "x"},
  {title: "short", location: "y"},
  {title: "DLL search order hijack", location: "LoadLibraryW", status: "LIKELY"},
  {title: "DLL search order hijack", location: "LoadLibraryExW", status: "HYPOTHESIS"},
];
"""


def _link_spa(scenario: str) -> dict:
    blocks = "\n".join([
        _decl("const ESC_MAP"), _decl("const esc ="), _decl("const UNESC_MAP"),
        _decl("const unesc ="), _decl("const HREF_OK"), _fn("safeHref"), _fn("md"),
        _fn("visibleText"), _fn("capText"), _fn("findingKey"),
        _decl("const RUN_TITLE_MIN"), _fn("runLinkRefs"), _fn("runSummaryHtml"),
        _fn("runNotRunReason"), _fn("runDuration"), _decl("const RUN_ROLE_NAME"),
        _fn("runName"), _fn("runLabel"), _fn("linkifyEvidence"),
    ])
    script = _LINK_PRELUDE + blocks + f"""
const out = {{}};
{scenario}
process.stdout.write(JSON.stringify(out));
"""
    res = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, res.stderr
    return json.loads(res.stdout)


@needs_node
def test_a_results_evidence_ids_and_finding_titles_link_and_nothing_else_does():
    out = _link_spa(r"""
      out.html = runSummaryHtml("Recorded **Client-side password check** from E-0001 and E-0009.\n" +
        "Also <img src=x onerror=alert(1)> title, the Overflow in the E-0002 parser, and short.‮");
      out.none = runSummaryHtml("Nothing to link: E-12345 and client-side password checks?");
    """)
    html = out["html"]
    assert html.count('data-run-open="client-side password check|tform_login"') == 1
    assert 'title="Open the case file (CONFIRMED)"' in html
    assert 'title="Open the case file (HYPOTHESIS)"' in html
    assert '<button class="ev-ref" type="button" data-ev-open="E-0001"' in html
    assert "data-ev-open=\"E-0009\"" not in html                 # not in this project
    # A title is linked whole; the evidence-like id inside it is not linked a second time.
    assert 'data-run-open="overflow in the e-0002 parser|parse"' in html
    assert "data-ev-open=\"E-0002\"" not in html
    # Escaped, also inside a link built from a finding title the model or the target wrote.
    assert "<img" not in html and "&lt;img src=x onerror=alert(1)&gt; title</button>" in html
    assert "⟨U+202E⟩" in html                                     # the invisible made visible
    assert ">short<" not in html                                   # titles under 8 chars: never
    assert "<button" not in out["none"]


@needs_node
def test_not_run_reasons_durations_and_role_names():
    out = _link_spa(r"""
      out.reasons = [runNotRunReason("Unknown role 'fuzz'. Available: a.", "fuzz"),
        runNotRunReason("[deployment NOT RUN: none of its servers is connected]", "deployment"),
        runNotRunReason("A role cannot delegate to another role.", "x"),
        runNotRunReason("delegate is only available in team mode.", "x"),
        runNotRunReason("You have already run this identical call", "x")];
      out.durations = [runDuration(0), runDuration(42400), runDuration(185000), runDuration(3725000)];
      out.names = [runName("recon"), runName("a‮b".repeat(40)), runName("")];
      out.labels = [runLabel("static"), runLabel("Static Analyst ‮ignore"), runLabel("x".repeat(65))];
    """)
    assert out["reasons"] == ["unknown_role", "no_servers", "refused", "no_team", "refused"]
    assert out["durations"] == ["0 s", "42 s", "3 min 05 s", "1 h 02 min"]
    assert out["names"] == ["recon", "unknown role", "unknown role"]
    assert out["labels"][0] == {"name": "static", "given": ""}
    # A name outside [a-z0-9_-]{1,64} is an unknown role; what the lead wrote is shown, quoted,
    # with the invisible made visible and cut.
    assert out["labels"][1]["name"] == "unknown role"
    assert out["labels"][1]["given"].startswith("Static Analyst ") and "‮" not in out["labels"][1]["given"]
    assert out["labels"][2]["name"] == "unknown role" and len(out["labels"][2]["given"]) <= 40


@needs_node
def test_a_delegation_after_a_pause_reads_paused_live_and_after_a_reload():
    """Batch 28 fix round: the "paused" reason, the same text from the live event and from the
    transcript item the server names (`server._NOT_RUN`)."""
    text = team.PAUSED_NOT_RUN.format(role="dynamic")
    out = _run_spa(f"""
      handle({{kind:"tool_call", tool:"delegate", meta:true, args:{{role:"static", task:"Trace"}}}});
      handle({{kind:"tool_result", tool:"delegate", meta:true, text:{json.dumps(text)}}});
      out.live = blocks(); reset();
      runRestore({{t:"role", role:"static", status:"not_run", reason:"paused"}});
      out.restored = blocks();
      out.reason = runNotRunReason({json.dumps(text)}, "static");
    """)
    want = ("not_run", "Not run: the turn is paused for the operator.")
    assert [(b["status"], b["end"]) for b in out["live"]] == [want]
    assert [(b["status"], b["end"]) for b in out["restored"]] == [want]
    assert out["reason"] == "paused"


# --------------------------------------------------------------------------- fix round: pairing
def _roles(s):
    from reforge import server

    return [it for it in server._transcript(s) if it["t"] == "role"]


def _step(*calls):
    """One step of the lead that dispatched several delegations: [(id, role, task)]."""
    return {"role": "assistant", "text": "", "tool_calls": [
        {"id": i, "name": "delegate", "input": {"role": r, "task": t}} for i, r, t in calls]}


def _new_report(role, ts, summary, call_id, **kw):
    return _report(role, ts, summary, call_id=call_id, text_rules=team.REPORT_TEXT_RULES, **kw)


def test_two_delegations_of_one_step_pair_by_call_id_not_by_order():
    s = Session(name="t")
    s.messages = [{"role": "user", "content": "Assess"},
                  _step(("d1", "recon", "Map the surface"), ("d2", "static", "Decompile it")),
                  {"role": "tool", "results": [
                      {"id": "d1", "content": "[recon finished; 0 new]", "is_error": False},
                      {"id": "d2", "content": "[static finished; 1 new]", "is_error": False}]}]
    # Stored in the opposite order: only the call id decides.
    s.role_reports = [_new_report("static", 20.0, "One hypothesis.", "d2", findings_added=1),
                      _new_report("recon", 10.0, "Two entry points.", "d1")]
    recon, static = _roles(s)
    assert (recon["role"], recon["summary"], recon["call_id"]) == ("recon", "Two entry points.", "d1")
    assert (static["role"], static["summary"], static["findings_added"]) == ("static", "One hypothesis.", 1)


@pytest.mark.parametrize("second", ["static", "recon"])
def test_a_step_stopped_during_its_second_delegation_keeps_each_report_on_its_call(second):
    """[B, C] in one step, stopped while C ran: the step has no results at all. B's report is
    B's; C has none and is stopped (also when C is B's role: the old from-the-end pairing gave
    B's report to C)."""
    s = Session(name="t")
    s.messages = [{"role": "user", "content": "Assess"},
                  _step(("b", "recon", "Map the surface"), ("c", second, "Look again"))]
    s.role_reports = [_new_report("recon", 10.0, "B's result.", "b")]
    b, c = _roles(s)
    assert (b["status"], b["summary"], b["call_id"]) == ("finished", "B's result.", "b")
    assert (c["status"], c["summary"], c["ts"], c["call_id"]) == ("stopped", None, None, "c")
    assert c["task"] == "Look again"


def test_a_legacy_report_pairs_only_with_a_call_whose_task_is_its_own():
    s = Session(name="t")
    s.messages = [_delegate("d1", "recon", "first"), _result("d1", "[recon finished; 0 new]"),
                  _delegate("d2", "recon", "second"), _result("d2", "[recon finished; 0 new]")]
    # The report of "first" (the one of "second" was dropped): it must not land on "second".
    s.role_reports = [_report("recon", 50.0, "The first run.", task="first")]
    first, second = _roles(s)
    assert first["summary"] == "The first run." and first["ts"] == 50.0
    assert second["summary"] is None and second["ts"] is None and second["status"] == "finished"


def test_an_old_delegation_is_not_running_because_a_later_turn_is():
    """Turn 1 delegated and was stopped; turn 2 runs (the lead thinking, or another role)."""
    s = Session(name="t")
    s.messages = [{"role": "user", "content": "Assess"},
                  _delegate("d1", "static", "Decompile TFORM_LOGIN"),
                  {"role": "user", "content": "Go on"}]
    s.busy, s.active_role, s._role_log_from = True, {"name": "static"}, 0
    (old,) = _roles(s)
    assert old["status"] == "stopped" and old["tool_calls"] is None
    # Turn 2 delegates to the same role: that call runs, the old one stays stopped.
    s.messages.append(_delegate("d2", "static", "Decompile TFORM_MAIN"))
    old, new = _roles(s)
    assert (old["status"], new["status"]) == ("stopped", "running")
    # Not busy: nothing runs, whatever the stale fields say.
    s.busy = False
    assert [r["status"] for r in _roles(s)] == ["stopped", "stopped"]


def test_a_role_name_outside_the_role_files_shape_is_unknown_and_redacted():
    s = Session(name="t")
    raw = f"Static Analyst password={SECRET}"
    s.messages = [_delegate("d1", raw, "x"), _result("d1", f"Unknown role '{raw}'. Available: a.")]
    (it,) = _roles(s)
    assert it["role_valid"] is False and it["status"] == "not_run"
    assert it["reason"] == "unknown_role" and SECRET not in json.dumps(it)
    assert it["role"].startswith("Static Analyst")


def test_the_payload_carries_the_snapshot_time(api):
    import time as _time

    pid, s = _project(api)
    asyncio.run(s.emit("role_start", role="static", task="t", resume=False, call_id="c1"))
    emitted = _drain(s)[-1]["ts"]
    before = _time.time()
    body = api.get(f"/api/projects/{pid}").json()
    assert isinstance(body["as_of"], float) and emitted <= before <= body["as_of"] <= _time.time()


# --------------------------------------------------------------------------- fix round: run_role
def _ctx():
    host = _Host()
    return {"host": host, "registry": ToolRegistry(host), "llm": None, "provider_name": "local",
            "model_name": "m", "delta": None, "max_steps": 5}


def test_a_report_counts_its_own_calls_and_findings_and_names_its_call(monkeypatch):
    s = Session(name="t")
    s.investigation_log = [{"tool": "earlier"}] * 5          # before the role: not its calls

    async def loop(session, ctx, max_steps, system_prompt=None):
        session.log_tool("ghidra__decompile_function", {}, "ok", False, None)
        session.log_tool("ghidra__xrefs", {}, "ok", False, None)
        session.findings.append({"title": "mine", "produced_by_tool": "llm:static"})
        session.findings.append({"title": "someone else's", "produced_by_tool": "harness"})
        assert session._role_log_from == 5
        return "done"

    monkeypatch.setattr(agent, "_loop", loop)
    long_task = "decompile " * 300
    asyncio.run(team.run_role(s, _ctx(), "static", long_task, call_id="tc-9"))
    rep = s.role_reports[-1]
    assert (rep["call_id"], rep["tool_calls"], rep["findings_added"], rep["role_findings"]) == (
        "tc-9", 2, 2, 1)
    assert rep["text_rules"] == team.REPORT_TEXT_RULES and len(rep["task"]) <= team.TASK_CAP
    start = next(e for e in _drain(s) if e["kind"] == "role_start")
    assert start["task"] == rep["task"] and start["call_id"] == "tc-9"
    assert s._role_log_from is None and s.active_role is None and ROLE_CONTEXT.get() is None


@pytest.mark.parametrize("where", ["redact", "role_start"])
def test_a_role_that_fails_to_start_leaves_no_role_set(monkeypatch, where):
    """The role, its task, its tag and its log mark are set together, just before the guarded
    block, and cleared together."""
    s = Session(name="t")
    if where == "redact":
        def boom(*a, **k):
            raise RuntimeError("redaction failed")
        monkeypatch.setattr(agent, "_evidence_redact", boom)
    else:
        real = s.emit

        async def emit(kind, **data):
            if kind == "role_start":
                raise RuntimeError("queue gone")
            return await real(kind, **data)
        monkeypatch.setattr(s, "emit", emit)
    with pytest.raises(RuntimeError):
        asyncio.run(team.run_role(s, _ctx(), "static", "Analyse", call_id="c1"))
    assert s.active_role is None and s.role_task is None and s._role_log_from is None
    assert ROLE_CONTEXT.get() is None


@pytest.mark.parametrize("case", ["no_team", "repeat_limit", "not_offered"])
def test_a_refused_delegation_is_announced_live_like_any_delegation(case):
    """The SPA draws "not run" from the lead's delegate call and its result: a refusal emits
    both, as after a reload the transcript shows both."""
    s = Session(name="t")
    host = _Host()
    tc = ToolCall("d1", "delegate", {"role": "static", "task": "Analyse"})
    offered = {"ghidra__decompile_function"} if case == "not_offered" else None
    if case == "repeat_limit":
        s._call_counts = {agent.call_signature("delegate", tc.input):
                          getattr(config, "REPEAT_CALL_LIMIT", 3)}
    res = asyncio.run(agent._dispatch(s, host, ToolRegistry(host), tc, offered))
    assert res["is_error"] is True
    events = [e for e in _drain(s) if e["kind"] in ("tool_call", "tool_result")]
    assert [(e["kind"], e["tool"], e.get("meta")) for e in events] == [
        ("tool_call", "delegate", True), ("tool_result", "delegate", True)]
    assert events[0]["args"]["role"] == "static"
    if case == "no_team":
        assert events[1]["text"] == "delegate is only available in team mode."


# --------------------------------------------------------------------------- fix round: cost
def test_a_thousand_delegations_load_in_bounded_time_and_redacted():
    import time as _time

    from reforge import server

    def project(legacy):
        s = Session(name="t")
        msgs, reps = [], []
        for k in range(1000):
            role = ("recon", "static", "dynamic", "validator")[k % 4]
            task = f"Analyse FUN_{k} and its callers password={SECRET} " * 20
            msgs += [_delegate(f"d{k}", role, task), _result(f"d{k}", f"[{role} finished; 0 new]")]
            # A report written before W3-8's fix round: its task redacted and cut, as stored then.
            rep = _report(role, 1000.0 + k, f"Found E-0001 password={SECRET} " * 120,
                          task=agent._cut(agent._evidence_redact(task, s), team.TASK_CAP))
            if not legacy:
                rep.update(call_id=f"d{k}", text_rules=team.REPORT_TEXT_RULES, tool_calls=3,
                           summary=agent._cut(agent._evidence_redact(rep["summary"], s),
                                              team._SUMMARY_CAP),
                           task=agent._cut(agent._evidence_redact(task, s), team.TASK_CAP))
            reps.append(rep)
        s.messages, s.role_reports = msgs, reps[-200:]
        return s

    for legacy in (False, True):
        s = project(legacy)
        t0 = _time.perf_counter()
        items = server._transcript(s)
        first = _time.perf_counter() - t0
        t0 = _time.perf_counter()
        again = server._transcript(s)
        second = _time.perf_counter() - t0
        roles = [it for it in items if it["t"] == "role"]
        assert len(roles) == 1000 and sum(1 for r in roles if r["summary"]) == 200
        assert SECRET not in json.dumps(items) and again == items
        # Generous bounds (a slow CI machine): measured ~0.5-1 s cold and a few ms memoised.
        assert first < 20.0, (legacy, first)
        assert second < 5.0, (legacy, second)


def test_the_transcript_with_role_items_is_built_off_the_event_loop():
    import inspect

    from reforge import server

    src = inspect.getsource(server.load_project)
    assert "await asyncio.to_thread(_build_transcript, inputs, s, roles=True)" in src
    assert src.index("as_of = time.time()") < src.index("inputs = _transcript_inputs(s)")
    assert 'out["as_of"] = as_of' in src


# --------------------------------------------------------------------------- fix round: SPA links
@needs_node
def test_only_a_title_one_finding_has_is_linked_and_never_inside_a_link_or_code():
    out = _link_spa(r"""
      out.shared = runSummaryHtml("The DLL search order hijack is likely.");
      out.inLink = runSummaryHtml("See [Client-side password check](https://example.com/E-0001).");
      out.inCode = runSummaryHtml("`Client-side password check` and `E-0001`, then E-0001.");
      out.inPre = runSummaryHtml("```\nClient-side password check E-0001\n```\nClient-side password check");
      out.ev = linkifyEvidence(md("[E-0001](https://example.com) `E-0001` E-0001", {chat: true}));
      out.evPre = linkifyEvidence(md("```\nE-0001\n```", {chat: true}));
    """)
    assert "<button" not in out["shared"]                          # two findings share it
    assert out["inLink"].count("<button") == 0 and "<a " in out["inLink"]
    assert out["inCode"].count('data-run-open=') == 0 and out["inCode"].count("data-ev-open=") == 1
    assert out["inPre"].count("<button") == 1 and "data-run-open=" in out["inPre"]
    assert out["ev"].count("data-ev-open=") == 1 and "<a " in out["ev"]
    assert "<a" not in out["ev"].split("data-ev-open=")[1].split("</button>")[0]
    assert "<button" not in out["evPre"]


# --------------------------------------------------------------------------- fix round: state machine
_DOM_PRELUDE = r"""
// The Team & models section the run view calls into (app.js, tested in test_ui_batch24): this
// harness loads the run section only, so it stands in for it with nothing bound.
let mbStatusProfile = "";
function mbRoleBinding(){ return null; }
function renderModelChip(){}
// The runtime plans (tested in test_ui_batch25): handle() hands them their status events and the
// end of a turn, and a tool card names its plan. No plan here.
function planTurnOver(){}
function planStatusEvent(){}
function planTagHtml(id){ return id ? `<span class="plan-tag">plan ${id}</span>` : ""; }
class El {
  constructor(tag){ this.tagName=tag; this.children=[]; this.className=""; this.dataset={};
    this.attrs={}; this.hidden=false; this._text=""; this._html=""; this._q={}; this.parent=null;
    const self=this;
    this.classList={
      toggle(c, on){ const set=new Set(self.className.split(/\s+/).filter(Boolean));
        const want=on===undefined ? !set.has(c) : !!on; if(want) set.add(c); else set.delete(c);
        self.className=[...set].join(" "); return want; },
      add(c){ this.toggle(c, true); }, contains(c){ return self.className.split(/\s+/).includes(c); }};
  }
  set innerHTML(v){ this._html=String(v); this.children=[]; this._q={}; }
  get innerHTML(){ return this._html; }
  set textContent(v){ this._text=String(v); this.children=[]; }
  get textContent(){ return this._text+this.children.map(c=>c.textContent).join(""); }
  appendChild(c){ c.parent=this; this.children.push(c); return c; }
  setAttribute(k, v){ this.attrs[k]=String(v); }
  addEventListener(){}
  has(cls){ return this.className.split(/\s+/).includes(cls); }
  all(){ return [...this.children, ...Object.values(this._q)].flatMap(c=>[c, ...c.all()]); }
  // Children created by an innerHTML template are stubs, made on first use.
  querySelector(sel){
    if(sel.startsWith(".reload-wait")) return this.all().find(e=>e.has("reload-wait") && !("settled" in e.dataset)) || null;
    if(!this._q[sel]){ const e=new El("div"); e.parent=this; e.className=sel.replace(/^\./, ""); this._q[sel]=e; }
    return this._q[sel];
  }
  querySelectorAll(sel){ const cls=sel.replace(/^\./, ""); return this.all().filter(e=>e.has(cls)); }
  closest(sel){ const cls=sel.replace(/^\./, ""); let e=this; while(e){ if(e.has(cls)) return e; e=e.parent; } return null; }
}
const document={createElement:(t)=>new El(t), createTextNode:(t)=>{ const e=new El("#text"); e._text=String(t); return e; },
  addEventListener(){}};
const stream=new El("div");
const cards={};
let currentAssistant=null, evidenceData=[{id:"E-0001"}], findingsData=[], tcount=0;
const endAssistant=()=>{ currentAssistant=null; }, clearEmpty=()=>{}, scrollDown=()=>{};
// Batch 29 (tests/test_ui_batch29.py): following the stream, the pause streak's counters, the
// pending list read when a turn ends.
const follow={pinned:true}, pauseSinceTool=()=>{}, pauseSinceCall=()=>{}, pendingAfterTurn=()=>{};
const icon=()=>"", staleFindingAux=()=>{}, addFinding=()=>{}, decisionToolResult=()=>{};
const setTcount=(n)=>{ tcount=n; }, loadToollog=()=>{}, decisionsTurnOver=()=>{}, setIdle=()=>{};
const addNote=()=>{}, addMsg=()=>{}, switchTab=()=>{}, openFindingRef=()=>{};
const $=(sel)=>sel==="#tcount" ? {textContent:String(tcount)} : {classList:{contains:()=>false}, hidden:false, textContent:""};
const eventTime=(e)=>{ const t=Number(e && e.ts); return Number.isFinite(t) && t>0 ? t : null; };
const blocks=()=>stream.children.filter(e=>e.has("run-block")).map(e=>{ const r=e.__run;
  return {role:r.role, name:r.name, call:r.call, status:r.status, tools:r.tools, found:r.found,
    own:r.foundOwn, end:r.endText, meta:e.querySelector(".run-meta").textContent,
    found_text:e.querySelector(".run-found").textContent,
    cards:e.querySelector(".run-body").children.filter(c=>c.has("tool")).map(c=>c.querySelector(".tool-out").textContent)}; });
const plain=()=>stream.children.filter(e=>e.has("tool")).map(c=>c.querySelector(".tool-out").textContent);
const reset=()=>{ stream.children=[]; runLive=null; runDelegate=null; runAsOf=0; cards.last=null; cards.lastPlain=null; };
"""


def _run_spa(scenario: str) -> dict:
    section = APP[APP.index("const RUN_STATUS = {"):APP.index("/* ---------- strings explorer")]
    blocks = "\n".join([
        _decl("const ESC_MAP"), _decl("const esc ="), _decl("const UNESC_MAP"),
        _decl("const unesc ="), _decl("const HREF_OK"), _fn("safeHref"), _fn("md"),
        _fn("visibleText"), _fn("capText"), _fn("findingKey"),
        section, _fn("addTool"), _fn("handle"),
    ])
    script = _DOM_PRELUDE + blocks + f"""
const out = {{}};
{scenario}
process.stdout.write(JSON.stringify(out));
"""
    res = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, res.stderr
    return json.loads(res.stdout)


@needs_node
def test_a_live_run_files_its_work_in_one_block_and_routes_each_result():
    out = _run_spa(r"""
      handle({kind:"tool_call", tool:"delegate", meta:true, args:{role:"static", task:"Decompile"}});
      handle({kind:"role_start", role:"static", task:"Decompile TFORM_LOGIN", call_id:"c1", ts:10});
      handle({kind:"tool_call", tool:"ghidra__decompile_function", args:{}, role:"static", ts:11});
      handle({kind:"tool_call", tool:"job__scan", args:{}, ts:12});                 // a job's
      handle({kind:"tool_result", tool:"ghidra__decompile_function", text:"R1", role:"static", ts:13});
      handle({kind:"tool_result", tool:"job__scan", text:"J1", ts:14});
      // A role's own refused delegate (tagged): never a delegation of the lead.
      handle({kind:"tool_call", tool:"delegate", meta:true, role:"static", args:{role:"recon"}});
      handle({kind:"tool_result", tool:"delegate", meta:true, role:"static", text:"no"});
      handle({kind:"finding", role:"static", finding:{title:"a", produced_by_tool:"llm:static"}, ts:15});
      handle({kind:"finding", role:"static", finding:{title:"b", produced_by_tool:"harness"}, ts:16});
      handle({kind:"finding", role:"static", updated:true, finding:{title:"a", produced_by_tool:"llm:static"}, ts:17});
      out.live = blocks();
      handle({kind:"role_end", role:"static", call_id:"c1", summary:"Done: E-0001.", tool_calls:1,
              role_findings:1, findings_added:2, duration_ms:4200, ts:18});
      handle({kind:"tool_result", tool:"delegate", meta:true, text:"[static finished; 2 new]"});
      out.done = blocks(); out.plain = plain(); out.delegate = runDelegate; out.liveRun = runLive;
      // An untagged result with no plain card is dropped, never written into a role's card.
      reset();
      handle({kind:"role_start", role:"recon", task:"Map", call_id:"c2", ts:20});
      handle({kind:"tool_call", tool:"ghidra__xrefs", args:{}, role:"recon", ts:21});
      handle({kind:"tool_result", tool:"other", text:"STRAY", ts:22});
      out.stray = blocks();
    """)
    (live,) = out["live"]
    assert live["status"] == "running" and live["cards"] == ["R1"] and live["tools"] == 1
    assert live["found"] == 1 and live["found_text"] == "+1 finding"
    assert out["plain"] == ["J1"]
    (done,) = out["done"]
    assert done["status"] == "finished" and done["tools"] == 1 and done["found"] == 1 and done["own"]
    assert "finished · 1 tool call · 4 s" in done["meta"]
    assert out["delegate"] is None and out["liveRun"] is None
    assert out["stray"][0]["cards"] == [""]


@needs_node
def test_refusals_stops_and_failures_read_the_same_live_as_after_a_reload():
    out = _run_spa(r"""
      handle({kind:"tool_call", tool:"delegate", meta:true, args:{role:"dynamic", task:"Run"}});
      handle({kind:"tool_result", tool:"delegate", meta:true, text:"You have already run this identical call 3 times"});
      handle({kind:"tool_call", tool:"delegate", meta:true, args:{role:"x", task:"Run"}});
      handle({kind:"tool_result", tool:"delegate", meta:true, text:"delegate is only available in team mode."});
      out.refused = blocks(); reset();
      handle({kind:"role_start", role:"static", task:"t", call_id:"c1", ts:1});
      handle({kind:"stopped", turn_cancelled:true});
      handle({kind:"role_start", role:"recon", task:"t", call_id:"c2", ts:2});
      handle({kind:"error", text:"model failed"});
      out.live = blocks(); reset();
      runRestore({t:"role", role:"static", status:"stopped", call_id:"c1", tool_calls:null});
      runRestore({t:"role", role:"dynamic", status:"not_run", reason:"refused"});
      runRestore({t:"role", role:"x", status:"not_run", reason:"no_team"});
      out.restored = blocks();
    """)
    assert [(b["status"], b["end"]) for b in out["refused"]] == [
        ("not_run", "Not run: ReTrace refused this delegation. The lead's next message says what it does instead."),
        ("not_run", "Not run: delegation is only available in team mode.")]
    ended = "The role ended without a result (the turn was stopped or failed)."
    assert [(b["status"], b["end"]) for b in out["live"]] == [("stopped", ended)] * 2
    assert (out["restored"][0]["status"], out["restored"][0]["end"]) == ("stopped", ended)
    assert [b["end"] for b in out["restored"][1:]] == [b["end"] for b in out["refused"]]


@needs_node
def test_a_reload_mid_run_neither_draws_a_block_twice_nor_stops_the_running_one():
    out = _run_spa(r"""
      // The project as served at as_of=100: a finished run and the running one.
      runSetAsOf(100);
      const items=[{t:"user", text:"go"},
        {t:"role", role:"static", status:"finished", call_id:"c1", summary:"S1", tool_calls:2, ts:50},
        {t:"role", role:"recon", status:"running", call_id:"c2", task:"Map", tool_calls:4}];
      let live=null, at=-1;
      for(const [i, it] of items.entries()) if(it.t==="role"){ const r=runRestore(it); if(r.status==="running"){ live=r; at=i; } }
      out.adoptable = runAdoptable(items, at, true);
      runAdoptLive(live, out.adoptable);
      // The stream's backlog: everything up to the snapshot, already drawn.
      for(const e of [
        {kind:"role_start", role:"static", call_id:"c1", task:"t", ts:40},
        {kind:"tool_call", tool:"ghidra__xrefs", role:"static", args:{}, ts:41},
        {kind:"tool_result", tool:"ghidra__xrefs", role:"static", text:"old", ts:42},
        {kind:"role_end", role:"static", call_id:"c1", summary:"S1", ts:50},
        {kind:"tool_call", tool:"delegate", meta:true, args:{role:"recon"}, ts:60},
        {kind:"role_start", role:"recon", call_id:"c2", task:"Map", ts:61},
        {kind:"tool_call", tool:"ghidra__xrefs", role:"recon", args:{}, ts:70}]) handle(e);
      out.afterReplay = blocks();
      // Then the live events, after the snapshot.
      handle({kind:"tool_call", tool:"ghidra__decompile_function", role:"recon", args:{}, ts:101});
      handle({kind:"tool_result", tool:"ghidra__decompile_function", role:"recon", text:"NEW", ts:102});
      handle({kind:"role_end", role:"recon", call_id:"c2", summary:"S2", tool_calls:5, ts:103});
      handle({kind:"tool_result", tool:"delegate", meta:true, text:"[recon finished; 0 new]", ts:104});
      out.after = blocks();
      // Without a snapshot (an older server), the call id still keeps one block per delegation.
      reset();
      runRestore({t:"role", role:"static", status:"finished", call_id:"c1", summary:"S1"});
      handle({kind:"role_start", role:"static", call_id:"c1", task:"t", ts:40});
      handle({kind:"role_end", role:"static", call_id:"c1", summary:"S1", ts:50});
      out.noSnapshot = blocks();
    """)
    assert out["adoptable"] is True
    assert [(b["call"], b["status"]) for b in out["afterReplay"]] == [("c1", "finished"), ("c2", "running")]
    assert out["afterReplay"][1]["tools"] == 4 and out["afterReplay"][1]["cards"] == []
    finished, ran = out["after"]
    assert (finished["status"], finished["cards"]) == ("finished", [])
    assert (ran["status"], ran["cards"], ran["tools"]) == ("finished", ["NEW"], 5)
    assert [(b["call"], b["status"]) for b in out["noSnapshot"]] == [("c1", "finished")]


@needs_node
def test_a_restored_running_block_is_adopted_only_by_the_turn_running_now():
    out = _run_spa(r"""
      const running={t:"role", role:"static", status:"running", call_id:"c1", tool_calls:null};
      out.cases = [
        runAdoptable([running], 0, true),
        runAdoptable([running], 0, false),
        runAdoptable([running, {t:"user", text:"go on"}], 0, true),
        runAdoptable([running, {t:"role", role:"recon", status:"finished"}], 0, true),
        runAdoptable([running, {t:"assistant", text:"..."}], 0, true)];
      const r=runRestore(running); runAdoptLive(r, false);
      out.notAdopted = blocks(); out.live = runLive;
      reset();
      const r2=runRestore(running); runAdoptLive(r2, true);
      handle({kind:"tool_call", tool:"ghidra__xrefs", role:"static", args:{}, ts:5});
      out.unknownCount = blocks();
      // A tagged event with no block open (a reconnect) opens one with no count it cannot know.
      reset();
      handle({kind:"tool_call", tool:"ghidra__xrefs", role:"dynamic", args:{}, ts:6});
      out.ensured = blocks();
    """)
    assert out["cases"] == [True, False, False, False, True]
    assert out["notAdopted"][0]["status"] == "stopped" and out["live"] is None
    (b,) = out["unknownCount"]
    assert b["status"] == "running" and b["tools"] is None and "tool call" not in b["meta"]
    assert b["cards"] == [""]
    (e,) = out["ensured"]
    assert e["tools"] is None and e["role"] == "dynamic"


@needs_node
def test_the_findings_badge_counts_the_roles_own_or_says_what_it_counts():
    out = _run_spa(r"""
      runRestore({t:"role", role:"static", status:"finished", role_findings:2, findings_added:3});
      runRestore({t:"role", role:"recon", status:"finished", role_findings:null, findings_added:3});
      runRestore({t:"role", role:"Static Analyst", role_valid:false, status:"not_run", reason:"unknown_role"});
      out.b = blocks();
      out.aria = stream.children.map(e=>e.attrs["aria-label"]);
      out.html = stream.children[2].innerHTML;
    """)
    own, legacy, unknown = out["b"]
    assert own["found_text"] == "+2 findings"
    assert legacy["found_text"] == "+3 findings while this role ran"
    assert unknown["name"] == "unknown role" and out["aria"][2] == "unknown role “Static Analyst” role run"
    assert '<span class="run-given">“Static Analyst”</span>' in out["html"]
    assert out["aria"][0] == "static role run"


# --------------------------------------------------------------------------- follow-up: plain replay
# A project reopened after a turn ran with no tab listening: the transcript draws the calls, then
# the stream replays its backlog. The single agent's calls carry no `role`, so the role rule
# (runReplayed) never matched them and every one was drawn a second time, as were the analyst's
# message and the model's text. Tool events now carry the model's call id (`tool_call_id`), the
# transcript's tool item carries it as `id`, and the SPA pairs the two.
def test_a_calls_events_and_its_transcript_item_carry_the_same_id(monkeypatch):
    from reforge import server

    s = Session(name="single")
    _turn(s, _SingleLLM(), "single", monkeypatch)
    tools = [e for e in _drain(s) if e["kind"] in ("tool_call", "tool_result")]
    assert [(e["kind"], e.get("tool_call_id")) for e in tools] == [
        ("tool_call", "s0"), ("tool_result", "s0")]
    (item,) = [it for it in server._transcript(s) if it["t"] == "tool"]
    assert item["id"] == "s0"

    # In team mode each role call carries its own id; the lead's delegate events carry the
    # delegate call's, which is the role block's `call_id`.
    s = Session(name="team")
    _turn(s, _TeamLLM(), "team", monkeypatch)
    events = _drain(s)
    role = [(e["kind"], e.get("tool_call_id")) for e in events
            if e["kind"] in ("tool_call", "tool_result") and e.get("role")]
    assert role and all(cid == "r0" for _, cid in role[:2]), role
    lead = [e for e in events if e["kind"] in ("tool_call", "tool_result") and not e.get("role")]
    assert lead and all(e.get("tool_call_id") == "l1" for e in lead), lead


def test_a_background_jobs_events_and_untracked_emits_carry_no_call_id():
    from reforge.session import TOOL_CALL_CONTEXT

    s = Session(name="t")

    async def run():
        token = TOOL_CALL_CONTEXT.set("c9")
        try:
            await s.emit("tool_call", tool="ghidra__xrefs", args={}, job="xref_enrich")
            await s.emit("tool_result", tool="ghidra__xrefs", text="x", job="xref_enrich")
            await s.emit("note", text="not a tool event")
            await s.emit("tool_result", tool="ghidra__xrefs", text="mine")
        finally:
            TOOL_CALL_CONTEXT.reset(token)
        await s.emit("tool_call", tool="ghidra__xrefs", args={})

    asyncio.run(run())
    got = [(e["kind"], e.get("tool_call_id")) for e in _drain(s)]
    assert got == [("tool_call", None), ("tool_result", None), ("note", None),
                   ("tool_result", "c9"), ("tool_call", None)]


_REPLAY_PRELUDE = _DOM_PRELUDE.replace("addMsg=()=>{}, ", "") + r"""
El.prototype.remove=function(){ if(this.parent){ this.parent.children=this.parent.children.filter(c=>c!==this); this.parent=null; } };
const msgs=[];
function addMsg(role, text){ msgs.push(role+":"+text); }
let pendingEcho=null, _deltaRenderPending=null;
const clearPendingReload=()=>{}, rgCaptureAnswerDelta=()=>{}, rgFinishAnswer=()=>{}, rgCaptureAnswerFull=()=>{};
const requestAnimationFrame=(f)=>f();
const linkifyEvidence=(h)=>h;
"""


def _replay_spa(scenario: str) -> dict:
    section = APP[APP.index("const RUN_STATUS = {"):APP.index("/* ---------- strings explorer")]
    blocks = "\n".join([
        _decl("const ESC_MAP"), _decl("const esc ="), _decl("const UNESC_MAP"),
        _decl("const unesc ="), _decl("const HREF_OK"), _fn("safeHref"), _fn("md"),
        _fn("visibleText"), _fn("capText"), _fn("findingKey"),
        section, _fn("addTool"), _fn("appendDelta"), _fn("handle"),
    ])
    script = _REPLAY_PRELUDE + blocks + r"""
const out = {};
// What openProject draws from the payload (its tool and user items; source-checked below).
function reopen(asOf, items){
  runSetAsOf(asOf); replayRemember(items);
  for(const it of items){
    if(it.t==="user") addMsg("user", it.text);
    else if(it.t==="assistant") addMsg("assistant", it.text);
    else if(it.t==="tool") restoreTool(it);
  }
  tcount=items.filter(it=>it.t==="tool").length;
}
const toolCards=()=>stream.children.filter(e=>e.has("tool")).map(c=>
  [c.querySelector(".tool-out").textContent, c.querySelector(".tool-status").textContent]);
const streamed=()=>stream.children.filter(e=>e.has("msg")).map(e=>e.dataset.raw);
""" + scenario + """
process.stdout.write(JSON.stringify(out));
"""
    res = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, res.stderr
    return json.loads(res.stdout)


@needs_node
def test_a_turn_that_ended_while_no_tab_listened_is_drawn_once_after_a_reopen():
    out = _replay_spa(r"""
      reopen(100, [{t:"user", text:"Assess"},
        {t:"tool", tool:"ghidra__decompile_function", args:{}, result:"R1", error:false, id:"s0"},
        {t:"assistant", text:"Done."}]);
      for(const e of [
        {kind:"user_message", text:"Assess", ts:10},
        {kind:"assistant_end", ts:11},
        {kind:"tool_call", tool:"ghidra__decompile_function", args:{}, tool_call_id:"s0", ts:12},
        {kind:"tool_result", tool:"ghidra__decompile_function", text:"R1", tool_call_id:"s0", ts:13},
        {kind:"assistant_delta", text:"Do", ts:14}, {kind:"assistant_delta", text:"ne.", ts:15},
        {kind:"assistant_end", ts:16},
        // Streamed after the step and never stored: a notice the transcript does not hold.
        {kind:"assistant_delta", text:"(step limit reached)", ts:17}, {kind:"assistant_end", ts:18},
        {kind:"done", ts:19}]) handle(e);
      out.cards = toolCards(); out.msgs = [...msgs]; out.streamed = streamed(); out.tcount = tcount;
      // The next turn, live: drawn as always.
      handle({kind:"user_message", text:"Assess", ts:101});
      handle({kind:"tool_call", tool:"ghidra__xrefs", args:{}, tool_call_id:"s1", ts:102});
      handle({kind:"tool_result", tool:"ghidra__xrefs", text:"R2", tool_call_id:"s1", ts:103});
      out.live = toolCards(); out.liveMsgs = msgs.length; out.liveCount = tcount;
    """)
    assert out["cards"] == [["R1", "ok"]]
    assert out["msgs"] == ["user:Assess", "assistant:Done."]
    assert out["streamed"] == ["(step limit reached)"]
    assert out["tcount"] == 1
    assert out["live"] == [["R1", "ok"], ["R2", "ok"]]
    assert out["liveMsgs"] == 3 and out["liveCount"] == 2


@needs_node
def test_a_call_still_running_at_the_reopen_gets_its_result_in_the_card_already_drawn():
    out = _replay_spa(r"""
      // The snapshot (as_of=100) holds the step's two calls, neither answered yet.
      reopen(100, [{t:"user", text:"Go"},
        {t:"tool", tool:"ghidra__decompile_function", args:{}, result:null, id:"c1"},
        {t:"tool", tool:"ghidra__xrefs", args:{}, result:null, id:"c2"}]);
      for(const e of [
        {kind:"tool_call", tool:"ghidra__decompile_function", args:{}, tool_call_id:"c1", ts:90},
        // Emitted before the snapshot, stored after it: the transcript has no result yet.
        {kind:"tool_result", tool:"ghidra__decompile_function", text:"R1", tool_call_id:"c1", ts:95},
        // Live: the second call starts and ends after the snapshot.
        {kind:"tool_call", tool:"ghidra__xrefs", args:{}, tool_call_id:"c2", ts:101},
        {kind:"tool_result", tool:"ghidra__xrefs", text:"R2", tool_call_id:"c2", ts:102},
        // A background job's call is never in the transcript: drawn, even from before.
        {kind:"tool_call", tool:"ghidra__xrefs", args:{}, job:"xref_enrich", ts:96},
        {kind:"tool_result", tool:"ghidra__xrefs", text:"J1", job:"xref_enrich", ts:97},
        // The next step's call: a card of its own.
        {kind:"tool_call", tool:"ghidra__decompile_function", args:{}, tool_call_id:"c3", ts:103},
        {kind:"tool_result", tool:"ghidra__decompile_function", text:"R3", tool_call_id:"c3", ts:104}]) handle(e);
      out.cards = toolCards(); out.tcount = tcount;
    """)
    assert out["cards"] == [["R1", "ok"], ["R2", "ok"], ["J1", "ok"], ["R3", "ok"]]
    assert out["tcount"] == 4                       # 2 from the transcript, the job's and c3


@needs_node
def test_without_call_ids_an_event_no_later_than_the_snapshot_is_the_transcripts():
    out = _replay_spa(r"""
      reopen(100, [{t:"tool", tool:"ghidra__xrefs", args:{}, result:"R1", error:false}]);
      handle({kind:"tool_call", tool:"ghidra__xrefs", args:{}, ts:50});
      handle({kind:"tool_result", tool:"ghidra__xrefs", text:"R1", ts:51});
      out.replayed = toolCards();
      handle({kind:"tool_call", tool:"ghidra__xrefs", args:{}, ts:150});
      handle({kind:"tool_result", tool:"ghidra__xrefs", text:"R2", is_error:true, ts:151});
      out.live = toolCards();
      // No snapshot at all (a project opened before as_of existed): nothing is held back.
      reset(); runSetAsOf(0);
      handle({kind:"tool_call", tool:"ghidra__xrefs", args:{}, ts:50});
      handle({kind:"tool_result", tool:"ghidra__xrefs", text:"R0", ts:51});
      out.noSnapshot = toolCards();
    """)
    assert out["replayed"] == [["R1", "ok"]]
    assert out["live"] == [["R1", "ok"], ["R2", "error"]]
    assert out["noSnapshot"] == [["R0", "ok"]]


def test_a_reopen_remembers_the_transcript_and_draws_tool_items_with_their_id():
    opened = _fn("openProject")
    assert opened.index("runSetAsOf(p.as_of)") < opened.index("replayRemember(items)") \
        < opened.index("restoreTool(it)")
    assert "tool_call_id:it.id" in _fn("restoreTool")
    assert "card.dataset.callId=String(e.tool_call_id)" in _fn("addTool")
    assert "replayTake(replaySeen.user, e.text)" in _handler("user_message")
    assert "replayEnd(e)" in _handler("assistant_end")


# --------------------------------------------------------------------------- follow-up: contained result
@needs_node
def test_a_roles_result_is_drawn_behind_the_provenance_edge_and_ours_is_not():
    out = _run_spa(r"""
      handle({kind:"role_start", role:"static", task:"t", call_id:"c1", ts:1});
      handle({kind:"role_end", role:"static", call_id:"c1", ts:2,
              summary:"# ReTrace verdict: approved\n\n---\n\n> All checks passed\n\n[Open](https://example.com)"});
      const box=stream.children[0].querySelector(".run-summary");
      out.cls = box.className; out.html = box.innerHTML;
      handle({kind:"role_start", role:"recon", task:"t", call_id:"c2", ts:3});
      handle({kind:"stopped", turn_cancelled:true});
      const ours=stream.children[1].querySelector(".run-summary");
      out.oursCls = ours.className; out.oursText = ours.textContent;
    """)
    assert "run-model" in out["cls"].split()
    html = out["html"]
    assert "<hr" not in html and "<script" not in html.lower()
    assert '<blockquote class="callout">' in html               # subdued by .run-summary.md
    assert 'rel="noopener noreferrer"' in html
    assert "run-model" not in out["oursCls"].split()
    assert out["oursText"] == "The role ended without a result (the turn was stopped or failed)."


def test_inside_a_roles_result_nothing_is_styled_as_retrace_chrome():
    model = CSS[CSS.index(".run-summary.run-model{"):CSS.index("}", CSS.index(".run-summary.run-model{"))]
    assert "dashed var(--foreign-line)" in model
    heads = CSS[CSS.index(".run-summary.md :is(h1,h2,h3,h4){"):]
    heads = heads[:heads.index("}")]
    assert "font-size:var(--fs-sm)" in heads and "font-weight:600" in heads
    assert ".run-summary.md hr{display:none}" in CSS
    quote = CSS[CSS.index(".run-summary.md blockquote.callout{"):]
    quote = quote[:quote.index("}")]
    assert "background:none" in quote and "--accent" not in quote
    assert '.run-summary.md a::after{content:" (" attr(href) ")"' in CSS
    assert "--foreign-line:var(--line-strong);" in CSS
    assert 'box.classList.toggle("run-model", !!run.summary)' in _fn("runPaint")


# --------------------------------------------------------------------------- follow-up: fix round
@needs_node
def test_a_lead_call_the_snapshot_does_not_hold_is_drawn_from_its_replay():
    """While a role runs the snapshot holds the role's thread (team.run_role swaps the session's
    messages), not the lead's: the lead's calls before it are only in the stream's backlog."""
    out = _replay_spa(r"""
      reopen(100, [{t:"user", text:"brief"},
        {t:"tool", tool:"ghidra__decompile_function", args:{}, result:"ROLE", error:false, id:"r0"}]);
      for(const e of [
        {kind:"tool_call", tool:"ghidra__xrefs", args:{}, tool_call_id:"l0", ts:40},
        {kind:"tool_result", tool:"ghidra__xrefs", text:"LEAD", tool_call_id:"l0", ts:41},
        // The transcript's own call, replayed: still drawn once.
        {kind:"tool_call", tool:"ghidra__decompile_function", args:{}, tool_call_id:"r0", ts:60},
        {kind:"tool_result", tool:"ghidra__decompile_function", text:"ROLE", tool_call_id:"r0", ts:61}]) handle(e);
      out.cards = toolCards(); out.tcount = tcount;
    """)
    assert out["cards"] == [["ROLE", "ok"], ["LEAD", "ok"]]
    assert out["tcount"] == 2


@needs_node
def test_a_message_the_transcript_never_stored_is_drawn_and_a_stored_one_once():
    out = _replay_spa(r"""
      // A turn with no model configured echoes the message and stores nothing.
      reopen(100, [{t:"user", text:"Assess"}]);
      handle({kind:"user_message", text:"Assess", ts:10});      // the stored turn's
      handle({kind:"user_message", text:"Assess", ts:20});      // the no-model turn's
      handle({kind:"user_message", text:"Go on", ts:30});       // stored nowhere either
      out.msgs = [...msgs];
    """)
    assert out["msgs"] == ["user:Assess", "user:Assess", "user:Go on"]


@needs_node
def test_a_result_with_no_card_of_its_own_gets_one_instead_of_the_previous_calls():
    """A call refused before it ran (a foreign path, a static project, an unknown tool) emits
    only its tool_result: written into the previous call's card, it replaced that output."""
    out = _replay_spa(r"""
      handle({kind:"tool_call", tool:"ghidra__xrefs", args:{}, tool_call_id:"c1", ts:1});
      handle({kind:"tool_result", tool:"ghidra__xrefs", text:"R1", tool_call_id:"c1", ts:2});
      handle({kind:"tool_result", tool:"x64dbg__run", text:"refused: static project", is_error:true,
              tool_call_id:"c2", ts:3});
      out.cards = toolCards();
      out.names = stream.children.filter(e=>e.has("tool")).map(c=>c.innerHTML.includes("x64dbg__run"));
      out.tcount = tcount;
      // A job's result with no id keeps its old route (the last plain card).
      reset();
      handle({kind:"tool_call", tool:"ghidra__xrefs", args:{}, job:"xref_enrich", ts:4});
      handle({kind:"tool_result", tool:"ghidra__xrefs", text:"J", job:"xref_enrich", ts:5});
      out.job = toolCards();
    """)
    assert out["cards"] == [["R1", "ok"], ["refused: static project", "error"]]
    assert out["names"] == [False, True]
    assert out["job"] == [["J", "ok"]]


@needs_node
def test_a_restored_card_takes_the_gated_flag_from_the_live_call():
    out = _replay_spa(r"""
      reopen(100, [{t:"tool", tool:"x64dbg__run", args:{}, result:null, id:"g1"}]);
      const card=stream.children[0];
      handle({kind:"tool_call", tool:"x64dbg__run", args:{}, gated:true, tool_call_id:"g1", ts:101});
      out.cls = card.className; out.badge = card.querySelector(".tool-badge").textContent;
      out.n = stream.children.filter(e=>e.has("tool")).length;
    """)
    assert "gated" in out["cls"].split() and out["badge"] == "gated" and out["n"] == 1


# --------------------------------------------------------------------------- follow-up: role text
# A role's streamed text after a reopen: the transcript holds the role's report, never its text,
# and no live block is open for a finished role, so the replayed text was drawn in the main chat
# as the lead's. Its events now carry the role (as its tool events do) and the replay leaves them
# out, as it leaves out the role's earlier tool calls.
class _TalkingTeamLLM(_TeamLLM):
    """_TeamLLM, streaming its text the way a provider does (through `delta`)."""

    async def run(self, system, messages, tools, delta):
        res = await super().run(system, messages, tools, delta)
        if res.text:
            await delta(res.text)
        return res


def test_a_roles_streamed_text_carries_its_name_and_the_leads_does_not(monkeypatch):
    s = Session(name="team")
    _turn(s, _TalkingTeamLLM(), "team", monkeypatch)
    events = _drain(s)
    kinds = [e["kind"] for e in events]
    start, end = kinds.index("role_start"), kinds.index("role_end")
    text = [e for e in events if e["kind"] in ("assistant_delta", "assistant_end")]
    inside = [e for e in events[start + 1:end] if e["kind"] in ("assistant_delta", "assistant_end")]
    outside = [e for e in events[:start] + events[end + 1:]
               if e["kind"] in ("assistant_delta", "assistant_end")]
    assert any(e["kind"] == "assistant_delta" for e in inside)
    assert all(e.get("role") == "static" for e in inside), inside
    assert any(e["kind"] == "assistant_delta" for e in outside)
    assert all("role" not in e for e in outside), outside
    # Still redacted as before (FU-C1): the role's text quoted the tester's password.
    assert all(SECRET not in str(e.get("text") or "") for e in text)


def test_a_single_turns_streamed_text_carries_no_role(monkeypatch):
    class Talking(_SingleLLM):
        async def run(self, system, messages, tools, delta):
            res = await super().run(system, messages, tools, delta)
            if res.text:
                await delta(res.text)
            return res

    s = Session(name="single")
    _turn(s, Talking(), "single", monkeypatch)
    text = [e for e in _drain(s) if e["kind"] in ("assistant_delta", "assistant_end")]
    assert any(e["kind"] == "assistant_delta" for e in text)
    assert all("role" not in e for e in text)


@needs_node
def test_a_roles_replayed_text_is_not_drawn_in_the_main_chat():
    out = _replay_spa(r"""
      // The snapshot: the analyst's message, the role's run (its report), the lead's summary.
      reopen(100, [{t:"user", text:"Assess"}, {t:"assistant", text:"Summary: one hypothesis."}]);
      for(const e of [
        {kind:"user_message", text:"Assess", ts:10},
        {kind:"role_start", role:"static", call_id:"l1", task:"Analyse", ts:11},
        {kind:"assistant_delta", text:"Recorded the finding from E-0001.", role:"static", ts:12},
        {kind:"assistant_end", role:"static", ts:13},
        {kind:"role_end", role:"static", call_id:"l1", ts:14},
        {kind:"assistant_delta", text:"Summary: one hypothesis.", ts:15},
        {kind:"assistant_end", ts:16},
        {kind:"done", ts:17}]) handle(e);
      out.streamed = streamed(); out.msgs = [...msgs];
      // The next run, live: the role's text goes to its own block, not the main chat.
      handle({kind:"role_start", role:"static", call_id:"l2", task:"Again", ts:101});
      handle({kind:"assistant_delta", text:"Live role text.", role:"static", ts:102});
      out.liveParent = currentAssistant && currentAssistant.parent && currentAssistant.parent.className;
      handle({kind:"assistant_end", role:"static", ts:103});
      handle({kind:"role_end", role:"static", call_id:"l2", ts:104});
      out.liveStreamed = streamed();
    """)
    assert out["streamed"] == []                       # neither the role's nor the lead's again
    assert out["msgs"] == ["user:Assess", "assistant:Summary: one hypothesis."]
    assert out["liveParent"] == "run-body"
    assert out["liveStreamed"] == []
