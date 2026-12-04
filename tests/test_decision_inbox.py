"""Decisions waiting for the analyst (W3-5).

An approval card or a pause for the operator lived only in the chat stream: from Findings or
Evidence nothing said the agent was waiting, and a reload lost the card while the turn went on
waiting. Now:

* the session keeps a serialisable record of each open approval and of the pause the last turn
  ended on, with who asked (`role`) and for what (`role_task`); the project payload carries it as
  `pending` (never to the external harness), and it is cleared on resolve, Stop, timeout and turn
  end (a pause: when the next turn starts, or on Stop);
* the SPA shows it from every view (top-bar pill, Assistant badge, title prefix, a decision
  drawer), restores it after a reload, and never says "executed" before the call's result.

API behaviour through the real routes; the SPA's logic executed with `node` when it is installed;
the markup by source checks like the other SPA tests.
"""
from __future__ import annotations

import asyncio
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from reforge import agent, browser_session, config, harness, team
from reforge.identity import Principal, Role
from reforge.llm import ToolCall
from reforge.mcp_host import ToolInfo
from reforge.session import Session
from reforge.tool_registry import ToolRegistry

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "reforge" / "web"
APP = (WEB / "app.js").read_text(encoding="utf-8")
HTML = (WEB / "index.html").read_text(encoding="utf-8")
CSS = (WEB / "styles.css").read_text(encoding="utf-8")
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="node is not installed")

REASON = "dynamic_execution requires approval in assisted mode"
BRIEF = "Confirm the version.dll search-order hijack at runtime: break on LoadLibraryW."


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


@pytest.fixture()
def loop():
    lp = asyncio.new_event_loop()
    yield lp
    for task in asyncio.all_tasks(lp):
        task.cancel()
    try:
        lp.run_until_complete(asyncio.sleep(0))
    finally:
        lp.close()


def _project(api, name="Delphi sample 1.0"):
    from reforge.server import store

    pid = api.post("/api/projects", json={"name": name}).json()["id"]
    return pid, store.get(pid)


def _ask(lp, s, tool="x64dbg__DebugRun", timeout=None):
    """A gated call waiting on its card, as `agent._dispatch` asks for it."""
    task = lp.create_task(s.request_approval(
        tool, {"path": "C:\\lab\\RecordTool.exe"}, REASON, risk_class="dynamic_execution",
        consequence="The target runs.", risk_level="HIGH", timeout=timeout))
    lp.run_until_complete(asyncio.sleep(0))
    return task


def _pending(api, pid):
    r = api.get(f"/api/projects/{pid}")
    assert r.status_code == 200, r.text
    return r.json()["pending"]


def _drain(s):
    out = []
    while not s.events.empty():
        out.append(s.events.get_nowait())
    return out


# --------------------------------------------------------------------------- the record
def test_an_approval_is_listed_with_who_asked_then_cleared_on_resolve(api, loop):
    pid, s = _project(api)
    s.active_role, s.role_task = {"name": "dynamic"}, BRIEF
    task = _ask(loop, s)
    pending = _pending(api, pid)
    assert pending["reload"] is None
    (card,) = pending["approvals"]
    assert card["approval_id"] == next(iter(s.pending))
    assert card["tool"] == "x64dbg__DebugRun" and card["reason"] == REASON
    assert card["args"] == {"path": "C:\\lab\\RecordTool.exe"}
    assert card["role"] == "dynamic" and card["role_task"] == BRIEF
    assert card["risk_level"] == "HIGH" and card["requested_at"] > 0
    # The live event carries the same who and what.
    asked = next(e for e in _drain(s) if e["kind"] == "awaiting_approval")
    assert asked["role"] == "dynamic" and asked["role_task"] == BRIEF

    r = api.post("/api/approve", json={"session_id": pid, "approval_id": card["approval_id"],
                                       "decision": "approve"})
    assert r.json() == {"ok": True}
    # Off the list at once, before the waiting turn has even run again.
    assert _pending(api, pid)["approvals"] == []
    assert loop.run_until_complete(task) is True
    resolved = [e for e in _drain(s) if e["kind"] == "approval_resolved"]
    assert resolved == [{**resolved[0], "approval_id": card["approval_id"], "decision": "approve"}]
    # A second answer finds nothing.
    again = api.post("/api/approve", json={"session_id": pid, "approval_id": card["approval_id"],
                                           "decision": "deny"})
    assert again.json() == {"ok": False}


def test_the_single_agent_asks_for_the_operators_own_request(api, loop):
    pid, s = _project(api)
    s.turn_request = "Confirm in x64dbg the untrusted search path on CreateProcessA"
    _ask(loop, s)
    (card,) = _pending(api, pid)["approvals"]
    assert card["role"] is None and card["role_task"] == s.turn_request


def test_stop_withdraws_open_approvals_and_the_pause(api, loop):
    pid, s = _project(api)
    task = _ask(loop, s)
    s.pending_reload = {"reason": "Relaunch it", "next_plan": "", "pause_kind": "operator_action",
                        "verified": None, "role": None, "role_task": None, "requested_at": 1.0}
    (card,) = _pending(api, pid)["approvals"]
    assert api.post("/api/stop", json={"session_id": pid}).status_code == 200
    after = _pending(api, pid)
    assert after == {"approvals": [], "reload": None}
    # The waiting call is withdrawn, not run: a late click finds nothing to answer.
    late = api.post("/api/approve", json={"session_id": pid, "approval_id": card["approval_id"],
                                          "decision": "approve"})
    assert late.json() == {"ok": False}
    with pytest.raises(asyncio.CancelledError):
        loop.run_until_complete(task)
    assert s.pending == {} and s.pending_info == {}
    kinds = [(e["kind"], e.get("decision")) for e in _drain(s)]
    assert ("approval_resolved", "withdrawn") in kinds
    assert kinds.index(("approval_resolved", "withdrawn")) < kinds.index(("stopped", None))


def test_an_unanswered_approval_leaves_the_list_when_it_expires(api, loop):
    """W25-4's timeout is unchanged: the card says how long is left, and is gone once it passes."""
    pid, s = _project(api)
    task = _ask(loop, s, timeout=0.2)
    (card,) = _pending(api, pid)["approvals"]
    assert 0 <= card["expires_in_s"] <= 1 and "expires_at" not in card
    assert loop.run_until_complete(task) is None
    assert _pending(api, pid)["approvals"] == []
    assert any(e["kind"] == "approval_expired" for e in _drain(s))


def test_a_switch_to_static_denies_and_announces_the_cards_it_closes(api, loop):
    pid, s = _project(api)
    task = _ask(loop, s)
    (card,) = _pending(api, pid)["approvals"]
    r = api.post(f"/api/projects/{pid}/mode", json={"mode": "static"})
    assert r.json()["denied_approvals"] == 1
    assert _pending(api, pid)["approvals"] == []
    assert loop.run_until_complete(task) is False
    resolved = [e for e in _drain(s) if e["kind"] == "approval_resolved"]
    assert [(e["approval_id"], e["decision"]) for e in resolved] == [(card["approval_id"], "deny")]


def test_the_record_never_reaches_the_saved_project():
    s = Session("dddd00001111", "t")
    s.pending_info["x"] = {"approval_id": "x"}
    s.pending_reload = {"reason": "r"}
    s.role_task, s.turn_request = BRIEF, "go"
    saved = json.dumps(s.to_dict())
    assert "pending" not in json.loads(saved) and BRIEF not in saved and "role_task" not in saved


def test_a_turn_end_drops_what_its_approvals_left_behind():
    src = Path(agent.__file__).read_text(encoding="utf-8")
    body = src[src.index("async def run_turn("):]
    tail = body[body.index("    finally:\n        # Only this turn's claim"):]
    owner = tail[:tail.index("session._lead_mode = False")]
    assert "session.pending_info.clear()" in owner, "cleared only for this turn's own claim"


# --------------------------------------------------------------------------- the pause
class _Host:
    def __init__(self):
        obj = {"type": "object", "properties": {}}
        self.infos = [ToolInfo("x64dbg", "DebugRun", "Resume the debuggee.", obj)]

    def catalog(self):
        return self.infos

    @property
    def tools(self):
        return {i.qualified: i for i in self.infos}

    async def call(self, qualified, args):
        return {"is_error": False, "text": "ok"}


async def _nothing(*_a, **_k):
    return None


def test_a_paused_role_is_on_record_after_its_turn_and_until_the_next_one(api, monkeypatch):
    """The pause outlives the turn that paused (that is the point), names the role and its
    brief, and the next turn, whatever its text, is its answer."""
    pid, s = _project(api)
    host = _Host()
    ctx = {"host": host, "registry": ToolRegistry(host), "llm": None, "provider_name": "local",
           "model_name": "m", "delta": _nothing, "max_steps": 5}
    seen = {}

    async def loop_that_pauses(session, ctx, max_steps, system_prompt=None):
        seen["requester"] = session.requester()
        await agent._handle_wait_for_reload(
            session, ctx["host"], ctx["registry"], ToolCall("p1", "wait_for_reload", {}),
            {"kind": "operator_action", "reason": "Put the crafted version.dll next to the exe "
             "and relaunch it", "next_plan": "Break on LoadLibraryW and read the path"})
        return "PAUSED"

    monkeypatch.setattr(agent, "_loop", loop_that_pauses)
    asyncio.run(team.run_role(s, ctx, "dynamic", BRIEF))
    assert seen["requester"] == {"role": "dynamic", "role_task": BRIEF}
    assert s.role_task is None and s.active_role is None          # transient, per role
    pause = _pending(api, pid)["reload"]
    assert pause["role"] == "dynamic" and pause["role_task"] == BRIEF
    assert pause["pause_kind"] == "operator_action" and pause["next_plan"].startswith("Break on")
    event = next(e for e in _drain(s) if e["kind"] == "awaiting_reload")
    assert event["role"] == "dynamic" and event["role_task"] == BRIEF

    class _NoModel:
        available = False

    monkeypatch.setattr(agent, "get_llm", lambda *_a, **_k: _NoModel())
    monkeypatch.setattr(agent, "_ensure_static", _nothing)
    asyncio.run(agent.run_turn(s, host, ToolRegistry(host), "Done. Continue with the dynamic role."))
    assert _pending(api, pid)["reload"] is None
    assert s.turn_request is None


def test_the_single_agent_pause_names_no_role(monkeypatch):
    s = Session("dddd00002222", "t")
    s.turn_request = "Check the DLL search order"
    asyncio.run(agent._handle_wait_for_reload(
        s, None, None, ToolCall("p1", "wait_for_reload", {}),
        {"kind": "operator_action", "reason": "Relaunch it"}))
    assert s.pending_reload["role"] is None
    assert s.pending_reload["role_task"] == "Check the DLL search order"


# --------------------------------------------------------------------------- who sees it
class _As:
    def __init__(self, role, subject="bob"):
        self.principal = Principal(subject=subject, roles=frozenset({role}))

    def __enter__(self):
        from reforge import server
        self._original = server.principal_of
        server.principal_of = lambda request: self.principal
        return self.principal

    def __exit__(self, *exc):
        from reforge import server
        server.principal_of = self._original


def test_another_analyst_cannot_see_someone_elses_pending_decisions(api, loop):
    pid, s = _project(api, "alice-work")
    _ask(loop, s)
    with _As(Role.ANALYST):
        r = api.get(f"/api/projects/{pid}")
    assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"


@pytest.fixture()
def workstation(tmp_path, monkeypatch):
    """The workstation profile: loopback trust, the harness token, browser sessions."""
    from reforge import agent_bridge, model_gateway, server

    monkeypatch.setattr(config, "WORKSPACE_DIR", tmp_path)
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    monkeypatch.setattr(config, "AUTH_REQUIRED", True)
    monkeypatch.setattr(config, "AUTH_TRUST_LOCALHOST", True)
    monkeypatch.setattr(config, "DEPLOYMENT_PROFILE", "workstation")
    monkeypatch.setattr(config, "IDENTITY_PROVIDER", "local")
    # The most permissive egress profile: the harness is refused `pending` by the server, not
    # because this profile happened to withhold the whole answer.
    monkeypatch.setattr(config, "OPERATING_PROFILE", "frontier")
    monkeypatch.delenv(harness.TOKEN_ENV, raising=False)
    monkeypatch.setattr(agent_bridge, "_decl_times", {})
    harness._cache.update(key=None, token="")
    model_gateway._SUMMARY_CACHE.clear()
    browser_session.clear()
    harness.ensure()
    yield server
    harness._cache.update(key=None, token="")
    browser_session.clear()


def _client(server, headers=None):
    from fastapi.testclient import TestClient

    return TestClient(server.app, client=("127.0.0.1", 50123), follow_redirects=False,
                      headers=headers or {})


def test_the_harness_never_sees_nor_answers_a_pending_decision(workstation, loop):
    server = workstation
    with _client(server, {"X-Reforge-Token": config.AUTH_TOKEN}) as analyst:
        pid = analyst.post("/api/projects", json={"name": "harness-pending"}).json()["id"]
        s = server.store.get(pid)
        s.active_role, s.role_task = {"name": "dynamic"}, BRIEF
        task = _ask(loop, s)
        s.pending_reload = {"reason": "Relaunch", "next_plan": "", "pause_kind": "operator_action",
                            "verified": None, "role": "dynamic", "role_task": BRIEF,
                            "requested_at": 1.0}
        approval_id = next(iter(s.pending))
        assert analyst.get(f"/api/projects/{pid}").json()["pending"]["approvals"]
    with _client(server, {"X-Reforge-Token": harness.current(),
                          harness.CLIENT_HEADER: "t"}) as bot:
        r = bot.get(f"/api/projects/{pid}")
        assert r.status_code == 200, r.text               # the project itself, as before
        body = r.json()
        assert "pending" not in body
        assert BRIEF not in r.text and approval_id not in r.text
        refused = bot.post("/api/approve", json={"session_id": pid, "approval_id": approval_id,
                                                 "decision": "approve"})
        assert refused.status_code == 403 and refused.json()["error"]["code"] == "forbidden"
    assert not task.done() and approval_id in s.pending_info


def test_a_tab_without_a_session_sees_the_card_but_cannot_answer_it(workstation, loop):
    """Reading what is waiting is project:read; answering it stays approval:grant, which loopback
    trust alone does not hold (the drawer and the card show the sign-in note)."""
    server = workstation
    with _client(server, {"X-Reforge-Token": config.AUTH_TOKEN}) as analyst:
        pid = analyst.post("/api/projects", json={"name": "loopback-pending"}).json()["id"]
    s = server.store.get(pid)
    task = _ask(loop, s)
    approval_id = next(iter(s.pending))
    with _client(server) as tab:
        assert tab.get(f"/api/projects/{pid}").json()["pending"]["approvals"][0]["approval_id"] \
            == approval_id
        r = tab.post("/api/approve", json={"session_id": pid, "approval_id": approval_id,
                                           "decision": "approve"})
        assert r.status_code == 403 and r.json()["error"]["code"] == "session_required"
    assert not task.done() and approval_id in s.pending_info


def test_pending_is_part_of_the_project_route_not_a_new_one():
    """No new route: the payload the SPA already re-reads on every (re)connect carries it, and
    the harness's egress class for that route is unchanged."""
    from reforge import route_policy

    assert not [k for k in route_policy.ROUTE_PERMISSIONS if "pending" in k[1]]
    assert harness.ROUTE_CLASSES[("GET", "/api/projects/{pid}")] == (harness.DERIVED, False)
    src = Path(__file__).resolve().parent.parent.joinpath("reforge", "server.py") \
        .read_text(encoding="utf-8")
    body = src[src.index("async def load_project("):src.index("def _project_payload(")]
    assert 'if not _is_harness(actor):' in body and 'out["pending"] = s.pending_view()' in body


# --------------------------------------------------------------------------- the SPA: markup
def _fn(name: str) -> str:
    """A top-level function, `async` included, up to its closing brace."""
    i = APP.index(f"\nfunction {name}(") + 1 if f"\nfunction {name}(" in APP \
        else APP.index(f"\nasync function {name}(") + 1
    return APP[i:APP.index("\n}\n", i) + 3]


def _const(name: str) -> str:
    i = APP.index(f"const {name} =")
    line_end = APP.index("\n", i)
    if APP[i:line_end].rstrip().endswith("{"):
        return APP[i:APP.index("\n};\n", i) + 4]
    end = APP.index(";\n", i)
    return APP[i:end + 2]


def test_the_pill_the_badge_the_drawer_and_the_live_region_are_in_the_page():
    pill = re.search(r'<button id="decisionPill"[^>]*>', HTML).group(0)
    assert 'type="button"' in pill and " hidden" in pill and 'aria-haspopup="dialog"' in pill
    assert 'title="The agent is paused until you decide."' in pill
    assert pill in HTML[HTML.index('<div class="topbar-actions">'):]      # in every view
    nav = re.search(r'<button class="nav-item" data-view="chat">.*?</button>', HTML).group(0)
    assert 'id="chatBadge"' in nav
    drawer = HTML[HTML.index('<div id="decisionDrawer"'):]
    drawer = drawer[:drawer.index("<!-- Announces")]
    assert 'role="dialog"' in drawer and 'aria-modal="true"' in drawer
    assert ">Decisions waiting for you<" in drawer and ">Nothing is waiting for you.<" in drawer
    assert 'id="closeDecisions"' in drawer and 'aria-label="Close"' in drawer
    live = re.search(r'<div id="decisionLive"[^>]*>', HTML).group(0)
    assert 'role="status"' in live and 'aria-live="polite"' in live and "sr-only" in live


def test_the_card_says_who_asked_for_what_and_why_approval_is_needed():
    render = _fn("renderApproval")
    assert "<dt>Requested by</dt>" in render and "<dt>For</dt>" in render
    assert "<dt>Why approval is needed</dt>" in render and "<dt>Reason</dt>" not in render
    assert "esc(visibleText(e.role_task))" in render and "esc(pauseWho(e))" in render
    assert "Restored after reload" in render
    # The order the spec gives: who and for what first, the policy's reason last.
    assert render.index("Requested by") < render.index("<dt>Operation</dt>") \
        < render.index("Why approval is needed")
    # One way to answer, for both copies.
    assert 'decideApproval(id, "approve")' in render and 'decideApproval(id, "deny")' in render
    assert "fetch(" not in render
    # Deny holds focus in the chat; the drawer copy is a group inside the drawer's dialog.
    assert 'bar.querySelector(".ap-deny").focus(' in render
    assert '"group" : "alertdialog"' in render


def test_nothing_says_executed_before_the_result():
    assert "the action was executed" not in APP and "Approved — " not in APP
    outcomes = _const("APPROVAL_OUTCOMES")
    assert '"Approved: running…"' in outcomes and '"Denied: not executed"' in outcomes
    assert '"Approved: executed"' in outcomes and '"Approved: failed (see output)"' in outcomes
    decide = _fn("decideApproval")
    assert '"approved"' in decide and '"executed"' not in decide
    assert '"executed"' in _fn("decisionToolResult")
    assert "decisionToolResult(e);" in APP[APP.index('case "tool_result": {'):]


def test_the_drawer_reuses_the_api_client_and_guards_against_a_project_switch():
    decide = _fn("decideApproval")
    assert 'api("/api/approve", {json:{session_id:pid' in decide
    assert decide.count("if(sessionId!==pid) return;") == 2
    assert "if(sessionId!==id) return;" in _fn("resyncTurnState")
    resume = _fn("resumeFromPause")
    assert "sessionId!==pid" in resume and "r.sending" in resume


def test_the_pause_item_escapes_the_models_words():
    item = _fn("pauseDecisionItem")
    assert "esc(`Written by the model: ${visibleText(reason)}`)" in item
    assert "esc(`On resume: ${visibleText(e.next_plan)}`)" in item
    assert re.search(r"\$\{e\.(reason|next_plan|role_task)\}", item) is None
    assert "RESUME_LABEL" in item and 'const RESUME_LABEL = "I\'ve done it, resume";' in APP


def test_the_drawer_opens_on_deny():
    opener = _fn("openDecisionDrawer")
    assert '.querySelector(".ap-deny:not([disabled])")' in opener and ".focus()" in opener
    assert '$("#decisionPill")?.addEventListener("click", openDecisionDrawer);' in APP


def test_the_styles_exist_for_what_renders():
    for sel in (".decision-pill{", ".nav-item .nav-badge-attn{", ".modal.modal-drawer{",
                ".ap-restored{", ".ap-status{", ".ap-resolved.fail{", ".pause-item{"):
        assert sel in CSS, sel


# --------------------------------------------------------------------------- the SPA: behaviour
_PRELUDE = r"""
let titleNow = "ReTrace";
const document = {get title(){ return titleNow; }, set title(v){ titleNow = v; },
                  activeElement: null, querySelector: () => null};
const mk = (id) => ({id, hidden: true, textContent: "", innerHTML: "", attrs: {}, children: [],
                     setAttribute(k, v){ this.attrs[k] = v; }, removeAttribute(k){ delete this.attrs[k]; }});
const els = {};
const $ = (s) => (els[s] = els[s] || mk(s));
const navChat = mk("nav");
document.querySelector = (s) => s === '.nav-item[data-view="chat"]' ? navChat : null;
const stream = null;
let sessionId = "P1";
const log = [];
const icon = () => "";
const ESC = (s) => String(s);
const esc = ESC;
function approvalCards(){ return {chat: null, drawer: null}; }
function markApprovalCard(id, outcome){ log.push(["card", id, outcome]); }
function renderApproval(e, opts){ log.push(["render", String(e.approval_id), !!(opts && opts.restored)]); }
const resumeButton = {disabled: false};
function renderReloadWait(e){
  log.push(["pause-card", e.reason]);
  return {dataset: {}, querySelector: () => null, querySelectorAll: () => [resumeButton]};
}
function syncDecisionDrawer(){}
function closeModal(){}
let sends = [];
let sendResult = true;
async function sendMessage(text){ sends.push(text); await null; return sendResult; }
let answers = [];
async function api(path, init){
  log.push(["api", path, init && init.json]);
  const a = answers.shift();
  if (a && a.switchTo) sessionId = a.switchTo;
  if (a && a.error) throw a.error;
  return a ? a.body : null;
}
"""


def _spa(scenario: str) -> dict:
    api_error = APP.index("class ApiError")
    blocks = "\n".join([
        APP[api_error:APP.index("\n}\n", api_error) + 3],
        _fn("apiStatusLine"), _fn("apiErrorText"),
        _const("APPROVAL_TARGET_KEYS"), _fn("approvalTarget"), _fn("approvalOperation"),
        _const("DECISION_TITLE"), _const("RESUME_LABEL"), _const("DECISION_GONE"),
        _const("DECISION_NET"), _const("DECISION_SIGN_IN"), _const("APPROVAL_OUTCOMES"),
        _fn("decisionsFresh"), "let decisions = decisionsFresh();",
        _fn("pauseWho"), _fn("resumeText"), _fn("announceDecision"),
        _fn("addPendingApproval"), _fn("paintApproval"), _fn("settleApproval"),
        _fn("decisionToolResult"), _fn("decideApproval"), _fn("setPendingReload"),
        _fn("clearPendingReload"), _fn("paintReload"), _fn("resumeFromPause"),
        _fn("decisionsTurnOver"), _fn("reconcilePending"), _fn("renderDecisionSignals"),
    ])
    script = _PRELUDE + blocks + f"""
const signals = () => ({{pill: !$("#decisionPill").hidden, pillText: $("#decisionPillText").textContent,
  badge: $("#chatBadge").hidden ? "" : $("#chatBadge").textContent, title: document.title,
  live: $("#decisionLive").textContent, navTitle: navChat.attrs.title || ""}});
const card = (id) => ({{approval_id: id, tool: "x64dbg__DebugRun", args: {{path: "C:\\\\lab\\\\a.exe"}},
  reason: "r", role: "dynamic", role_task: "brief", requested_at: 10}});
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
def test_an_approval_lights_the_pill_badge_and_title_and_is_announced_once():
    out = _spa("""
      addPendingApproval(card("a1"), false);
      out.one = signals();
      addPendingApproval(card("a1"), false);                // the same id again: one item
      addPendingApproval(card("a2"), true);                 // restored after a reload
      out.two = signals();
      settleApproval("a1", "denied"); settleApproval("a2", "gone");
      out.none = signals(); out.log = log;
    """)
    assert out["one"]["pill"] and out["one"]["pillText"] == "Waiting for you · 1"
    assert out["one"]["badge"] == "1" and out["one"]["title"] == "(1) ReTrace"
    assert out["one"]["live"] == "Decision needed: Resume execution of the target process"
    assert out["one"]["navTitle"] == "1 decision waiting for you"
    assert out["two"]["pillText"] == "Waiting for you · 2" and out["two"]["title"] == "(2) ReTrace"
    assert out["none"] == {"pill": False, "pillText": "Waiting for you · 0", "badge": "",
                           "title": "ReTrace", "live": out["two"]["live"], "navTitle": ""}
    renders = [e for e in out["log"] if e[0] == "render"]
    assert renders == [["render", "a1", False], ["render", "a2", True]]


@needs_node
def test_approve_says_running_then_executed_only_with_the_result():
    out = _spa("""
      addPendingApproval(card("a1"), false);
      answers = [{body: {ok: true}}];
      const p = decideApproval("a1", "approve");
      out.sending = decisions.approvals.get("a1").sending;
      await decideApproval("a1", "approve");            // a second click while in flight
      await p;
      out.afterPost = log.filter(e => e[0] === "card");
      decisionToolResult({tool: "ghidra__decompile_function", is_error: false});   // not its result
      out.afterOther = log.filter(e => e[0] === "card").length;
      settleApproval("a1", "approved");                  // the event arriving after the POST
      decisionToolResult({tool: "x64dbg__DebugRun", is_error: false});
      out.cards = log.filter(e => e[0] === "card");
      out.posts = log.filter(e => e[0] === "api").length;
      out.signals = signals();
    """)
    assert out["sending"] is True and out["posts"] == 1
    assert out["afterPost"] == [["card", "a1", "approved"]]
    assert out["afterOther"] == 1
    assert out["cards"] == [["card", "a1", "approved"], ["card", "a1", "executed"]]
    assert not out["signals"]["pill"]


@needs_node
def test_a_failed_call_and_a_turn_that_ends_first_are_not_executed():
    out = _spa("""
      addPendingApproval(card("a1"), false); addPendingApproval(card("a2"), false);
      settleApproval("a1", "approved");
      decisionToolResult({tool: "x64dbg__DebugRun", is_error: true});
      settleApproval("a2", "approved");
      decisionsTurnOver(true);
      settleApproval("a2", "executed");                   // too late: a stopped turn is final
      out.cards = log.filter(e => e[0] === "card");
    """)
    assert out["cards"] == [["card", "a1", "approved"], ["card", "a1", "failed"],
                            ["card", "a2", "approved"], ["card", "a2", "unfinished"]]


@needs_node
def test_the_decision_states_rejected_network_and_sign_in():
    out = _spa("""
      addPendingApproval(card("a1"), false);
      answers = [{error: new ApiError(0, "no_answer", "offline", "POST", "/api/approve")}];
      await decideApproval("a1", "deny");
      const it = decisions.approvals.get("a1");
      out.net = {sending: it.sending, note: it.note, pill: signals().pill};
      answers = [{error: new ApiError(403, "session_required", "sign in", "POST", "/api/approve")}];
      await decideApproval("a1", "deny");
      out.signIn = decisions.approvals.get("a1").note;
      answers = [{body: {ok: false}}];
      await decideApproval("a1", "deny");
      out.gone = log.filter(e => e[0] === "card");
      out.pill = signals().pill;
    """)
    assert out["net"] == {"sending": False, "pill": True,
                          "note": "Could not send the decision. Check the connection and try again."}
    assert out["signIn"].startswith("Not sent: approving or denying needs this browser signed in.")
    assert out["gone"] == [["card", "a1", "gone"]] and out["pill"] is False


@needs_node
def test_an_answer_for_a_project_left_behind_is_dropped():
    out = _spa("""
      addPendingApproval(card("a1"), false);
      answers = [{body: {ok: true}, switchTo: "P2"}];
      await decideApproval("a1", "approve");
      out.cards = log.filter(e => e[0] === "card");
      answers = [{error: new ApiError(0, "no_answer", "x", "POST", "/api/approve"), switchTo: "P3"}];
      sessionId = "P2"; decisions.approvals.get("a1").sending = false;
      await decideApproval("a1", "approve");
      out.note = decisions.approvals.get("a1").note;
    """)
    assert out["cards"] == [] and out["note"] == ""


@needs_node
def test_resume_sends_exactly_one_message_with_the_role():
    out = _spa("""
      setPendingReload({reason: "Relaunch with the crafted DLL", next_plan: "Break on LoadLibraryW",
                        pause_kind: "process_ended", role: "dynamic", requested_at: 5}, false);
      out.paused = signals();
      const a = resumeFromPause(), b = resumeFromPause();
      out.disabledWhileSending = resumeButton.disabled;
      await a; await b;
      out.sends = sends.slice(); out.after = signals();
      setPendingReload({reason: "Click OK in the dialog", pause_kind: "operator_action",
                        requested_at: 6}, false);
      sendResult = false;
      await resumeFromPause();
      out.failed = {sends: sends.length, note: decisions.reload.note, sending: decisions.reload.sending};
      sendResult = true;
      await resumeFromPause();
      out.single = sends[sends.length - 1];
    """)
    assert out["paused"]["pill"] and out["paused"]["live"] == "Decision needed: dynamic is paused"
    assert out["sends"] == ["Reloaded. Continue with the dynamic role."]
    assert out["disabledWhileSending"] is True
    assert not out["after"]["pill"] and out["after"]["title"] == "ReTrace"
    assert out["failed"] == {"sends": 2, "note": "The message was not sent. Try again.",
                             "sending": False}
    assert out["single"] == "Done. Continue."


@needs_node
def test_a_reconnect_restores_what_is_missing_and_closes_what_the_server_dropped():
    out = _spa("""
      reconcilePending({approvals: [card("a1")], reload: null}, true);
      reconcilePending({approvals: [card("a1")], reload: null}, true);      // no duplicate
      out.restored = log.filter(e => e[0] === "render");
      addPendingApproval(card("a2"), false);
      reconcilePending({approvals: [card("a1")], reload: null}, true);      // busy: a2 may be newer
      out.busyKeeps = decisions.approvals.has("a2");
      reconcilePending({approvals: [], reload: {reason: "Relaunch", requested_at: 9}}, false);
      out.idle = {approvals: decisions.approvals.size, reload: !!decisions.reload,
                  cards: log.filter(e => e[0] === "card")};
      reconcilePending(undefined, false);                                   // an older server
      out.kept = !!decisions.reload;
      reconcilePending({approvals: [], reload: null}, false);
      out.cleared = !decisions.reload;
    """)
    assert out["restored"] == [["render", "a1", True]]
    assert out["busyKeeps"] is True
    assert out["idle"]["approvals"] == 0 and out["idle"]["reload"] is True
    assert sorted(out["idle"]["cards"]) == [["card", "a1", "gone"], ["card", "a2", "gone"]]
    assert out["kept"] is True and out["cleared"] is True
