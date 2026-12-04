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
    # The tool log says which role ran the call.
    assert [(e["tool"], e.get("role")) for e in s.investigation_log] == [
        ("ghidra__decompile_function", "static")]

    items = server._transcript(s)
    assert [it["t"] for it in items][:2] == ["user", "role"]
    assert not any(it["t"] == "tool" and it["tool"] == "delegate" for it in items)
    (role,) = [it for it in items if it["t"] == "role"]
    assert role["role"] == "static" and role["status"] == "finished" and role["reason"] is None
    assert role["findings_added"] == 1 and role["tool_calls"] == 1 and not role["resume"]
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
    s.role_reports = [_report("recon", 100.0, "Two entry points: E-0001.", findings_added=0),
                      _report("dynamic", 200.0, "Waiting for a relaunch.", paused=True)]
    s.investigation_log = [{"ts": 97.0, "tool": "ghidra__list_functions", "role": "recon"},
                           {"ts": 99.5, "tool": "ghidra__xrefs", "role": "recon"},
                           {"ts": 150.0, "tool": "ghidra__xrefs"},
                           {"ts": 198.0, "tool": "x64dbg__DebugRun", "role": "dynamic"}]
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
    assert roles[1]["tool_calls"] == 1 and roles[1]["summary"] == "Waiting for a relaunch."
    assert roles[0]["task"] == "recon task"            # the report's task, as the role got it
    assert roles[2]["summary"] is None and roles[2]["task"] == "Fuzz it"
    assert roles[4]["resume"] is True
    # The same delegation with a turn running is the role running now.
    s.busy = True
    assert [it for it in server._transcript(s) if it["t"] == "role"][-1]["status"] == "running"
    # Private bookkeeping never leaves.
    assert not any(k.startswith("_") for it in items for k in it)


def test_reports_are_paired_from_the_end_when_older_ones_were_dropped():
    """The project keeps the last 200 reports: the earliest delegations lose theirs, never a
    later one its own."""
    from reforge import server

    s = Session(name="t")
    s.messages = [_delegate("d1", "recon", "first"), _result("d1", "[recon finished; 0 new]"),
                  _delegate("d2", "recon", "second"), _result("d2", "[recon finished; 1 new]")]
    s.role_reports = [_report("recon", 50.0, "The second run.", findings_added=1)]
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
    assert len(it["task"]) <= 500 and len(it["summary"]) <= team._SUMMARY_CAP
    assert it["summary"].startswith("password=")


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
    assert "(run && run.lastCard) || cards.last" in _handler("tool_result")
    for kind, call in (("stopped", 'runClose("stopped")'), ("error", 'runClose("failed")'),
                       ("done", 'runClose("ended")'), ("finding", "runFinding(e)"),
                       ("status", "runStatusLine(e)")):
        assert call in _handler(kind), kind


def test_a_tool_card_names_the_role_that_ran_it_and_lands_in_its_block():
    add = _fn("addTool")
    assert "runEnsure(e.role)" in add and "esc(run.name)" in add
    assert "(run ? runBody(run) : stream).appendChild(card)" in add
    assert "runName" in add or "run.name" in add
    assert "capText(visibleText(" in _fn("runName")


def test_model_text_in_a_block_is_escaped_labelled_and_rendered_safely():
    create = _fn("runCreate")
    assert "Task from the lead" in create and "Written by the lead AI model." in create
    assert "${esc(name)}" in create
    assert re.search(r"\$\{(o\.task|o\.role|task)\}", create) is None
    brief = _fn("runSetBrief")
    assert "textContent=visibleText(text)" in brief and "innerHTML" not in brief
    paint = _fn("runPaint")
    assert "Written by the ${run.name} AI model, not checked by ReTrace." in paint
    assert "box.innerHTML=runSummaryHtml(run.summary)" in paint
    assert "textContent=run.endText" in paint
    assert "md(visibleText(text), {chat:true})" in _fn("runSummaryHtml")
    links = _fn("runLinkRefs")
    assert 'data-run-open="${esc(titles.get(title))}"' in links and "known.has(ev)" in links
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
    assert 'it.t==="role"' in opened and "runRestore(it)" in opened and "runAdoptLive" in opened
    assert opened.index("runRepaintAll()") > opened.index("evidenceData = p.evidence")
    assert "applyProjectAgentMode(p, true)" in _fn("resyncTurnState")
    assert 'id="agentPills"' in HTML and 'aria-pressed="true">single' in HTML
    assert "agentModeChosen=true; setAgentMode(b.dataset.agent, \"chosen\");" in APP


def test_the_styles_exist_for_what_renders():
    for sel in (".run-block{", ".run-block.run-attn{", ".run-head{", ".run-meta{", ".run-found{",
                ".run-brief,.run-result{", ".run-brief-text.run-clamp{", ".run-body{",
                ".run-live{", ".run-summary{", ".tool-role{", ".fd-ref{", ".run-note{"):
        assert sel in CSS, sel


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
  {title: "Client-side password check", location: "TFORM_LOGIN"},
  {title: "Overflow in the E-0002 parser", location: "parse"},
  {title: "<img src=x onerror=alert(1)> title", location: "x"},
  {title: "short", location: "y"},
];
"""


def _link_spa(scenario: str) -> dict:
    blocks = "\n".join([
        _decl("const ESC_MAP"), _decl("const esc ="), _decl("const UNESC_MAP"),
        _decl("const unesc ="), _decl("const HREF_OK"), _fn("safeHref"), _fn("md"),
        _fn("visibleText"), _fn("capText"), _fn("findingKey"),
        _decl("const RUN_TITLE_MIN"), _fn("runLinkRefs"), _fn("runSummaryHtml"),
        _fn("runNotRunReason"), _fn("runDuration"), _fn("runName"),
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
    """)
    assert out["reasons"] == ["unknown_role", "no_servers", "nested", "no_team", "refused"]
    assert out["durations"] == ["0 s", "42 s", "3 min 05 s", "1 h 02 min"]
    assert out["names"][0] == "recon" and len(out["names"][1]) <= 64
    assert "‮" not in out["names"][1] and out["names"][2] == "unnamed role"
