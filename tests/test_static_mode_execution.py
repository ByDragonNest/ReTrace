"""A static project never runs the target; unisolated execution always asks (W2-16).

Owner decisions of 2026-12-01:

1. While a project's analysis mode is `static`, every tool call whose resolved risk class is
   `dynamic_execution` is refused, whatever the safety mode, the role, the provider or the caller
   (agent loop, team roles, the agent bridge, server routes, background jobs). The refusal is a
   fixed message, recorded in the investigation log, and never an approval prompt. `auto` and
   `dynamic` behave as before.
2. A `dynamic_execution` call asks for approval even in `autonomous` mode whenever no execution
   target isolates it in a VM (today: always). With a VM target, autonomous runs it as before.

The check lives in `execution.check(..., project_mode=..., tool=...)`, which every caller passes
through before reaching the host; both are required keywords, so a caller cannot leave them out.
Fix round 1 adds the resolver (F1/F2), unreviewed tools (F7), mode normalisation (F3), the mode
route (F4), the card's binary name (F5) and the denial limit (F6). Nothing is executed here: the
MCP host is a recorder.
"""
from __future__ import annotations

import ast
import asyncio
import io
from pathlib import Path
from types import SimpleNamespace

import pytest

from reforge import agent, config, execution, policy, team
from reforge.llm import ToolCall, TurnResult
from reforge.session import Session

ROOT = Path(__file__).resolve().parent.parent
EXEC_TOOLS = ("fuzz__triage_crash", "frida__trace_sinks", "x64dbg__DebugRun")
WRITE_TOOL = "ghidra__rename_function"
READ_TOOL = "ghidra__decompile_function"
SAFETY = ("safe", "assisted", "autonomous")
MODES = ("static", "auto", "dynamic")
VM = execution.ExecutionTarget(name="test-vm", isolation=execution.Isolation.VM)


class Host:
    """Records calls and returns canned text. Runs nothing."""

    def __init__(self, names=EXEC_TOOLS + (WRITE_TOOL, READ_TOOL)):
        self.tools = {q: SimpleNamespace(risk_class="", schema={"type": "object",
                                                                "properties": {}})
                      for q in names}
        self.calls = []

    async def call(self, qualified, args):
        self.calls.append(qualified)
        return {"is_error": False, "text": f"{qualified} output"}


class Registry:
    """A catalogue without risk classes of its own: the gateway's answer is used."""

    def __init__(self, host, found=()):
        self.host = host
        self.found = list(found)

    def always_on(self):
        return []

    def all_qualified(self):
        return list(self.host.tools)

    def search(self, query="", limit=8, server=None, session=None, **_):
        return [q for q in self.found if not server or q.startswith(server + "__")][:limit]

    def search_by_phase(self, *a, **k):
        return []

    def qualified_for(self, name):
        return name

    def spec(self, q):
        if q not in self.host.tools:
            raise KeyError(q)
        return {"name": q, "description": q, "input_schema": self.host.tools[q].schema}

    def describe(self, qs):
        return "\n".join(f"- {q}" for q in qs)


@pytest.fixture()
def env(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "WORKSPACE_DIR", tmp_path)
    monkeypatch.setattr(config, "DEPLOYMENT_PROFILE", "workstation")
    monkeypatch.setattr(config, "ALLOW_UNISOLATED_EXECUTION", True)
    monkeypatch.setattr(config, "SAFETY_MODE", "assisted")
    monkeypatch.setattr(agent, "llm_first_active", lambda: False)
    return tmp_path


def _isolated(monkeypatch, yes: bool):
    if yes:
        monkeypatch.setattr(execution, "targets",
                            lambda: [execution.IN_PROCESS, execution.SUBPROCESS_TARGET, VM])


def _session(mode, approvals, answer=True):
    s = Session(name="w216")
    s.mode = mode
    s.target_path = "/cases/acme/t.exe"

    async def request_approval(tool, args, reason, **kw):
        approvals.append({"tool": tool, "reason": reason, **kw})
        return answer

    s.request_approval = request_approval
    return s


def _gate(s, host, tool):
    return asyncio.run(agent._gated_mcp_call(s, host, Registry(host), tool, {}))


# --------------------------------------------------------------------------- the matrix
@pytest.mark.parametrize("tool", EXEC_TOOLS)
@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("isolated", (True, False), ids=("vm", "unisolated"))
@pytest.mark.parametrize("safety", SAFETY)
def test_running_the_target_by_safety_isolation_and_project_mode(env, monkeypatch, safety,
                                                                 isolated, mode, tool):
    assert policy.risk_class(tool) == "dynamic_execution"
    monkeypatch.setattr(config, "SAFETY_MODE", safety)
    _isolated(monkeypatch, isolated)
    host, approvals = Host(), []
    s = _session(mode, approvals)
    out = _gate(s, host, tool)
    if mode == "static":
        # Refused outright: no prompt, nothing reaches the host, the reason is the fixed text,
        # and the investigation log has the refused call.
        assert approvals == [] and host.calls == []
        assert out["is_error"] and not out["executed"] and out.get("static_mode")
        assert out["content"] == execution.STATIC_MODE_REFUSAL
        entry = s.investigation_log[-1]
        # A rule refused it; no operator decided (review point 3).
        assert entry["tool"] == tool and entry["is_error"] and entry["approved"] is None
        assert entry["refused"] == "static_mode"
        assert entry["result_preview"] == execution.STATIC_MODE_REFUSAL[:500]
        return
    asks = safety in ("safe", "assisted") or not isolated
    assert [a["tool"] for a in approvals] == ([tool] if asks else [])
    assert host.calls == [tool] and out["executed"]
    if asks and not isolated:
        card = approvals[0]
        assert card["reason"] == policy.UNISOLATED_REASON
        assert card["consequence"].startswith(policy.UNISOLATED_CONSEQUENCE)
        # The binary's name travels in its own field, never inside ReTrace's sentence (F5).
        assert card["target_name"] == "t.exe"
        assert "t.exe" not in card["consequence"] and "/cases/acme" not in str(card)
    elif asks:
        assert not approvals[0].get("target_name")


@pytest.mark.parametrize("safety", SAFETY)
@pytest.mark.parametrize("isolated", (True, False), ids=("vm", "unisolated"))
def test_requires_approval_alone_follows_the_isolation(monkeypatch, safety, isolated):
    """`policy.requires_approval` is what the routes and jobs read, not only the agent."""
    _isolated(monkeypatch, isolated)
    for tool in EXEC_TOOLS:
        requires, rc, reason = policy.requires_approval(tool, safety)
        assert rc == "dynamic_execution"
        assert requires is (safety != "autonomous" or not isolated), (tool, safety, isolated)
        assert (reason == policy.UNISOLATED_REASON) is (not isolated)


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("safety", SAFETY)
def test_a_write_or_patch_tool_is_unchanged(env, monkeypatch, safety, mode):
    """Renaming a function in Ghidra annotates the project; it does not run the target. It
    behaves as before in every project mode: approval in safe and assisted, none in autonomous."""
    assert policy.risk_class(WRITE_TOOL) == "write_or_patch"
    monkeypatch.setattr(config, "SAFETY_MODE", safety)
    host, approvals = Host(), []
    out = _gate(_session(mode, approvals), host, WRITE_TOOL)
    assert out["executed"] and host.calls == [WRITE_TOOL]
    assert [a["tool"] for a in approvals] == ([] if safety == "autonomous" else [WRITE_TOOL])
    assert policy.requires_approval(WRITE_TOOL, safety)[2] != policy.UNISOLATED_REASON


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("safety", ("assisted", "autonomous"))
def test_a_read_tool_is_unchanged(env, monkeypatch, safety, mode):
    monkeypatch.setattr(config, "SAFETY_MODE", safety)
    host, approvals = Host(), []
    out = _gate(_session(mode, approvals), host, READ_TOOL)
    assert out["executed"] and host.calls == [READ_TOOL] and approvals == []


# --------------------------------------------------------------------------- mode switches
def test_switching_to_static_refuses_the_next_call(env, monkeypatch):
    """No cached allow: the project's mode is read on every call."""
    monkeypatch.setattr(config, "SAFETY_MODE", "autonomous")
    _isolated(monkeypatch, True)
    host, approvals = Host(), []
    s = _session("dynamic", approvals)
    assert _gate(s, host, "x64dbg__DebugRun")["executed"]
    s.mode = "static"
    assert _gate(s, host, "x64dbg__DebugRun").get("static_mode")
    s.mode = "auto"
    assert _gate(s, host, "x64dbg__DebugRun")["executed"]
    assert host.calls == ["x64dbg__DebugRun", "x64dbg__DebugRun"] and approvals == []


def test_the_loop_refuses_a_call_that_reaches_the_gate(env, monkeypatch):
    """Through `_dispatch`, as the agent loop calls it, with no offered-set filter in the way."""
    monkeypatch.setattr(config, "SAFETY_MODE", "autonomous")
    _isolated(monkeypatch, True)
    host, approvals = Host(), []
    s = _session("static", approvals)
    out = asyncio.run(agent._dispatch(s, host, Registry(host),
                                      ToolCall("c1", "fuzz__triage_crash", {})))
    assert out["is_error"] and out["content"] == execution.STATIC_MODE_REFUSAL
    assert host.calls == [] and approvals == []


# --------------------------------------------------------------------------- the offer
def test_search_tools_in_a_static_project_does_not_load_what_runs_the_target(env):
    host = Host()
    reg = Registry(host, found=["x64dbg__DebugRun", "fuzz__triage_crash", READ_TOOL])
    s = _session("static", [])
    text = asyncio.run(agent._handle_search(s, reg, {"query": "run crash decompile"}))
    assert READ_TOOL in s.loaded_tools
    assert not {"x64dbg__DebugRun", "fuzz__triage_crash"} & s.loaded_tools
    assert text.endswith("\nNot loaded in this static project: x64dbg__DebugRun, "
                         "fuzz__triage_crash. " + agent.STATIC_SEARCH_NOTE)
    # Only refused tools matched: the note alone, no "No tool found".
    only = asyncio.run(agent._handle_search(s, Registry(host, found=["frida__trace_sinks"]),
                                            {"query": "trace sinks"}))
    assert only == ("Not loaded in this static project: frida__trace_sinks. "
                    + agent.STATIC_SEARCH_NOTE)


@pytest.mark.parametrize("mode", ("auto", "dynamic"))
def test_search_tools_elsewhere_loads_them_as_before(env, mode):
    host = Host()
    reg = Registry(host, found=["x64dbg__DebugRun", READ_TOOL])
    s = _session(mode, [])
    text = asyncio.run(agent._handle_search(s, reg, {"query": "run"}))
    assert {"x64dbg__DebugRun", READ_TOOL} <= s.loaded_tools
    assert agent.STATIC_SEARCH_NOTE not in text


def test_a_loaded_execution_tool_is_not_offered_in_a_static_project(env):
    """Loaded by any route (an earlier dynamic session, the operator's text, a role brief): not
    sent while the project is static, sent again when it is not."""
    host = Host()
    s = _session("static", [])
    s.loaded_tools = set(EXEC_TOOLS) | {WRITE_TOOL, READ_TOOL}
    sent = {t["name"] for t in agent.build_tools(s, Registry(host))}
    assert {WRITE_TOOL, READ_TOOL} <= sent and not set(EXEC_TOOLS) & sent
    s.mode = "auto"
    assert set(EXEC_TOOLS) <= {t["name"] for t in agent.build_tools(s, Registry(host))}


# --------------------------------------------------------------------------- team mode
def test_a_dynamic_role_on_a_static_project_is_refused_at_the_gate(env, monkeypatch):
    """The role's own `mode: dynamic` chooses its prompt, never what the gate allows."""
    monkeypatch.setattr(config, "SAFETY_MODE", "autonomous")
    _isolated(monkeypatch, True)
    host, approvals = Host(), []
    s = _session("static", approvals)
    s.active_role = team.load_roles()["dynamic"]
    assert s.active_role["mode"] == "dynamic"
    for tool in EXEC_TOOLS:
        assert _gate(s, host, tool).get("static_mode")
    assert host.calls == [] and approvals == []


class _TeamLLM:
    """The lead reads the status and delegates to `dynamic`; the role tries to run the target."""
    available = True

    def __init__(self):
        self.lead_results, self.role_tools, self.role_briefs = [], [], []

    async def run(self, system, messages, tools, delta):
        tool_msgs = [m for m in messages if m.get("role") == "tool"]
        if "## Your role: dynamic" in system:
            self.role_tools.append([t["name"] for t in tools])
            self.role_briefs.append(messages[0]["content"])
            if not tool_msgs:
                return TurnResult(tool_calls=[ToolCall("r1", "x64dbg__DebugRun", {})])
            return TurnResult(text="Could not run it; the overflow needs a runtime check.")
        results = {r["id"]: r["content"] for m in tool_msgs for r in m.get("results", [])}
        if "l1" not in results:
            return TurnResult(tool_calls=[ToolCall("l1", "project_status", {})])
        if "l2" not in results:
            return TurnResult(tool_calls=[ToolCall("l2", "delegate", {
                "role": "dynamic", "task": "Confirm the overflow in parse_header at runtime."})])
        self.lead_results = [results["l1"], results["l2"]]
        return TurnResult(text="Done.")


def test_the_lead_may_delegate_to_dynamic_and_is_told_execution_is_refused(env, monkeypatch):
    monkeypatch.setattr(config, "SAFETY_MODE", "autonomous")
    _isolated(monkeypatch, True)
    fake = _TeamLLM()
    monkeypatch.setattr(agent, "get_llm", lambda route=None: fake)
    host = Host()
    s = Session(name="team-static")
    s.mode = "static"
    asyncio.run(agent.run_turn(s, host=host, registry=Registry(host),
                               user_text="Assess the parser", agent_mode="team"))
    assert "dynamic" in team.delegate_spec(team.load_roles())["input_schema"]["properties"][
        "role"]["enum"]
    status, result = fake.lead_results
    assert team.STATIC_PROJECT_NOTE in status
    assert result.startswith("[dynamic finished; 0 new finding(s)]\n" + team.STATIC_PROJECT_NOTE)
    assert fake.role_briefs and fake.role_briefs[0].startswith(team.STATIC_ROLE_NOTE)
    assert "x64dbg__DebugRun" not in fake.role_tools[0]
    assert host.calls == []


def test_a_dynamic_project_tells_the_lead_nothing_new(env):
    s = Session(name="dyn")
    s.mode = "dynamic"
    assert team.STATIC_PROJECT_NOTE not in team.project_status(s)


# --------------------------------------------------------------------------- other callers
@pytest.fixture()
def bridge(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from reforge.server import app
    monkeypatch.setattr(config, "WORKSPACE_DIR", tmp_path)
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    with TestClient(app) as c:
        c.headers.update({"X-Reforge-Token": config.AUTH_TOKEN})
        yield c


def test_the_bridge_does_not_record_a_run_in_a_static_project(bridge):
    from reforge.server import store

    pid = bridge.post("/api/projects", json={"name": "bridge-static"}).json()["id"]
    store.get(pid).mode = "static"
    r = bridge.post(f"/api/projects/{pid}/evidence",
                    json={"tool": "mcp__x64dbg__DebugRun", "args": {}, "output": "running"})
    assert r.status_code == 409, r.text
    assert r.json()["error"]["code"] == "static_mode"
    assert r.json()["error"]["message"].startswith(execution.STATIC_MODE_REFUSAL)
    s = store.get(pid)
    assert not s.evidence
    assert s.investigation_log[-1]["tool"] == "x64dbg__DebugRun"
    assert s.investigation_log[-1]["approved"] is None
    assert s.investigation_log[-1]["refused"] == "static_mode"
    # A read is recorded in a static project; a run is recorded in an auto one.
    ok = bridge.post(f"/api/projects/{pid}/evidence",
                     json={"tool": "mcp__ghidra__decompile_function", "output": "int main()"})
    assert ok.status_code == 200 and ok.json()["recorded"]
    store.get(pid).mode = "auto"
    ran = bridge.post(f"/api/projects/{pid}/evidence",
                      json={"tool": "mcp__x64dbg__DebugRun", "output": "running"})
    assert ran.status_code == 200 and ran.json()["recorded"]


def test_the_parse_route_refuses_a_run_in_a_static_project(env, monkeypatch, tmp_path):
    """A route that calls an MCP tool passes the same check. No parser runs the target today,
    so one is declared here for the test."""
    from fastapi.testclient import TestClient

    from reforge import artifacts as A
    from reforge import server

    monkeypatch.setattr(agent, "parser_refusal", lambda q, hint="": "")
    monkeypatch.setattr(agent, "parser_options", lambda info, path_arg, args: ({}, ""))
    host = Host()
    with TestClient(server.app) as client:
        client.headers.update({"X-Reforge-Token": config.AUTH_TOKEN})
        real, server.host = server.host, host
        try:
            pid = client.post("/api/projects", json={"name": "route-static"}).json()["id"]
            s = server.store.get(pid)
            rec = A.store_stream(s.id, "c.bin", io.BytesIO(b"crash input"))
            A.register(s, rec)
            for mode, expected in (("static", execution.STATIC_MODE_REFUSAL),
                                   ("auto", policy.UNISOLATED_REASON)):
                s.mode = mode
                r = client.post(f"/api/projects/{pid}/artifacts/{rec['id']}/parse",
                                json={"tool": "fuzz__triage_crash"})
                assert r.status_code == 403, r.text
                assert expected in r.json().get("detail", r.text)
        finally:
            server.host = real
    assert host.calls == []


def test_the_xref_job_is_refused_in_a_static_project_and_rechecks_each_call(env):
    from reforge import xref_enrich as xe

    info = SimpleNamespace(qualified="x64dbg__DebugRun", risk_class="")
    ok, why, rc = xe.gate(info, "static")
    assert not ok and why == execution.STATIC_MODE_REFUSAL and rc == "dynamic_execution"
    # A caller built while the project was not static checks again on each call.
    host = Host()
    s = _session("dynamic", [])
    call = xe._logged_caller(s, host, "dynamic_execution")
    s.mode = "static"
    with pytest.raises(execution.StaticModeRefused):
        asyncio.run(call(info, {}))
    assert host.calls == []




# --------------------------------------------------------------------------- fix round 1
# F1: the resolver can no longer lower dynamic_execution.
@pytest.mark.parametrize("hint", ["dynamic_execution", "DYNAMIC_EXECUTION", " Dynamic_Execution ",
                                  "execution", "dynamic_exeuction"])
@pytest.mark.parametrize("floor", ["sensitive_read", "write_or_patch"])
def test_a_class_that_runs_the_target_survives_every_floor(monkeypatch, hint, floor):
    from reforge import mcp_manifest

    monkeypatch.setattr(config, "UNMANIFESTED_RISK_FLOOR", floor)
    assert mcp_manifest.higher_risk(hint, floor) == "dynamic_execution"
    assert mcp_manifest.higher_risk(floor, hint) == "dynamic_execution"
    # x64dbg keyed as `dbg` has no manifest: its catalogue hint must still decide.
    rc = policy.risk_class("dbg__BreakAtApiAndInspect", hint)
    assert rc == "dynamic_execution"
    assert execution.static_refusal(rc, "static", "dbg__BreakAtApiAndInspect")


def test_known_classes_keep_their_order():
    from reforge import mcp_manifest
    assert mcp_manifest.higher_risk("safe_read", "write_or_patch") == "write_or_patch"
    assert mcp_manifest.higher_risk(" Network", "sensitive_read") == "network"
    assert mcp_manifest.higher_risk("", "") == "safe_read"


def test_the_gate_refuses_a_dbg_alias_in_a_static_project(env, monkeypatch):
    monkeypatch.setattr(config, "UNMANIFESTED_RISK_FLOOR", "write_or_patch")
    host, approvals = Host(names=("dbg__BreakAtApiAndInspect",)), []
    host.tools["dbg__BreakAtApiAndInspect"].risk_class = "dynamic_execution"
    out = _gate(_session("static", approvals), host, "dbg__BreakAtApiAndInspect")
    assert out.get("static_mode") and host.calls == [] and approvals == []


# F2: manifest declarations match after strip and casefold; undeclared names keep the heuristic.
def test_manifest_lookup_ignores_case_and_whitespace():
    from reforge import mcp_manifest
    reg = mcp_manifest.registry()
    for server, tool in (("x64dbg", "debugrun"), ("X64DBG", "BreakAndInspect"),
                         ("x64dbg", " DebugRun "), ("fuzz", "Triage_crash")):
        d = reg.resolve(server, tool, name_heuristic=policy.name_heuristic(f"{server}__{tool}"))
        assert d["allowed"] and d["risk_class"] == "dynamic_execution", (server, tool, d)
    undeclared = reg.resolve("x64dbg", "DebugRunFast",
                             name_heuristic=policy.name_heuristic("x64dbg__DebugRunFast"))
    assert not undeclared["allowed"] and undeclared["risk_class"] == "dynamic_execution"


@pytest.mark.parametrize("tool,status", [
    ("mcp__x64dbg__BreakAtApiAndInspect", 409),
    ("mcp__x64dbg__breakatapiandinspect", 409),
    ("mcp__x64dbg__DebugRun ", 422),
    ("mcp__x64dbg__debugrun", 409),
    ("mcp__X64DBG__BreakAndInspect", 409),
    ("mcp__fuzz__Triage_crash", 409),
    ("mcp__driver__Device_access_check", 409),
    ("mcp__x64dbg__execcommand", 409),
    ("mcp__frida__anything", 409),             # undeclared in an allow-list: allowed=False
    ("mcp__x64dbg-lab__DebugRun", 409),
    ("mcp__labdbg__run_command", 409),          # F7: unmanifested and not a plain read
    ("mcp__ghidra__decompile.function", 422),
    ("manual:debugrun", 409),                   # pasted output named like a run (nit)
    # R1: pasted output is refused outright in a static project, or for its label anywhere.
    ("manual:runtime.trace", 409),
    ("manual:icacls", 409),
    ("manual:x64dbg_breakpoint_args", 422),
    ("manual:x64dbg__BreakAtApiAndInspect", 422),
])
def test_the_bridge_poc_names_are_not_recorded_in_a_static_project(bridge, tool, status):
    from reforge.server import store

    pid = bridge.post("/api/projects", json={"name": "bridge-poc"}).json()["id"]
    store.get(pid).mode = "static"
    r = bridge.post(f"/api/projects/{pid}/evidence",
                    json={"tool": tool, "args": {"api": "CreateProcessA"},
                          "output": "rcx=0x1234 lpCommandLine='cmd /c calc' (runtime)"})
    assert r.status_code == status, (tool, r.text)
    assert not store.get(pid).evidence


@pytest.mark.parametrize("tool", ["mcp__ghidra__decompile_function",
                                  "mcp__x64dbg__ReadCallArguments"])
def test_the_bridge_still_records_reads_in_a_static_project(bridge, tool):
    from reforge.server import store

    pid = bridge.post("/api/projects", json={"name": "bridge-read"}).json()["id"]
    store.get(pid).mode = "static"
    r = bridge.post(f"/api/projects/{pid}/evidence", json={"tool": tool, "output": "data"})
    assert r.status_code == 200 and r.json()["recorded"], r.text


# F7: an unreviewed tool that is not a plain read is refused in a static project.
@pytest.mark.parametrize("tool,hint", [("labdbg__run_command", ""),
                                       ("labdbg__start_process", "safe_read"),
                                       ("ghidra__run_target", ""),
                                       ("ghidra__resume_process", "")])
def test_an_unreviewed_tool_is_refused_in_a_static_project(env, monkeypatch, tool, hint):
    monkeypatch.setattr(config, "SAFETY_MODE", "autonomous")
    host, approvals = Host(names=(tool,)), []
    host.tools[tool].risk_class = hint
    out = _gate(_session("static", approvals), host, tool)
    assert out.get("static_mode") and out["content"] == execution.STATIC_UNREVIEWED_REFUSAL
    assert host.calls == [] and approvals == []
    # Outside static mode the usual rules apply (it runs in autonomous mode, as before).
    assert _gate(_session("auto", approvals), host, tool)["executed"]


def test_an_unmanifested_plain_read_still_works_in_a_static_project(env, monkeypatch):
    monkeypatch.setattr(config, "UNMANIFESTED_RISK_FLOOR", "safe_read")
    host = Host(names=("labre__list_sections",))
    host.tools["labre__list_sections"].risk_class = "safe_read"
    assert _gate(_session("static", []), host, "labre__list_sections")["executed"]


# Review point 4: refused and denied calls do not advance the workflow.
def test_a_refused_or_denied_run_does_not_mark_the_dynamic_phase_done():
    from reforge import workflow

    s = Session(name="wf")
    s.log_tool("x64dbg__DebugRun", {}, execution.STATIC_MODE_REFUSAL, True, None,
               refused="static_mode")
    s.log_tool("x64dbg__BreakAndInspect", {}, "DENIED by operator.", True, False)
    snap = workflow.snapshot(s)
    assert snap["dynamic_evidence"] is False and snap["any_tool_run"] is False
    s.log_tool("x64dbg__DebugRun", {}, "running", False, True)
    assert workflow.snapshot(s)["dynamic_evidence"] is True


def test_a_refusal_shows_as_a_refusal_in_the_activity_feed():
    from reforge import assessment

    s = Session(name="act")
    s.log_tool("x64dbg__DebugRun", {}, "Refused", True, None, refused="static_mode")
    row = assessment.activity(s)[0]
    assert row["refused"] == "static_mode" and row["approved"] is None


# F3: a mode outside the expected set fails closed.
@pytest.mark.parametrize("value", ["Static", " static", "static\n", "STATIC", None, "", "paranoid",
                                   42])
def test_an_unexpected_mode_value_is_static(value):
    assert execution.normalise_mode(value) == "static"
    assert execution.refused_in_mode("dynamic_execution", value)


@pytest.mark.parametrize("value,expected", [(" Auto", "auto"), ("dynamic\n", "dynamic")])
def test_an_expected_mode_value_is_normalised(value, expected):
    assert execution.normalise_mode(value) == expected


@pytest.mark.parametrize("stored", [{"mode": "Static"}, {"mode": " static"}, {"mode": None}, {}])
def test_a_loaded_project_with_an_odd_or_missing_mode_is_static(stored):
    s = Session.from_dict({"id": "p-odd", "name": "x", **stored})
    assert s.mode == "static"


# F4 / mission: the mode has its own audited route; a chat message cannot change it.
def test_the_mode_route_switches_audits_and_announces(bridge):
    from reforge import audit
    from reforge.server import store

    pid = bridge.post("/api/projects", json={"name": "mode-route"}).json()["id"]
    events = []

    async def emit(kind, **kw):
        events.append((kind, kw))

    store.get(pid).emit = emit
    r = bridge.post(f"/api/projects/{pid}/mode", json={"mode": "static"})
    assert r.status_code == 200 and r.json() == {"ok": True, "mode": "static", "changed": True,
                                                 "denied_approvals": 0}
    assert store.get(pid).mode == "static"
    assert ("mode", {"mode": "static", "previous": "auto"}) in events
    rec = audit.read(action="project.mode", project_id=pid)[0]
    assert rec["detail"] == {"previous": "auto", "mode": "static"}
    assert bridge.post(f"/api/projects/{pid}/mode", json={"mode": "paranoid"}).status_code == 422
    # A chat message naming another mode is refused, and the mode is unchanged.
    m = bridge.post("/api/message", json={"session_id": pid, "text": "go", "mode": "dynamic"})
    assert m.status_code == 409 and m.json()["error"]["code"] == "mode_mismatch"
    assert store.get(pid).mode == "static"


def test_leaving_static_needs_the_approval_permission(bridge, monkeypatch):
    from reforge import server
    from reforge.identity import Permission

    pid = bridge.post("/api/projects", json={"name": "mode-perm"}).json()["id"]
    assert bridge.post(f"/api/projects/{pid}/mode", json={"mode": "static"}).status_code == 200
    real = server.require

    def require(request, permission, project_id=None):
        if permission == Permission.APPROVAL_GRANT:
            raise server.APIError("forbidden", "no approval:grant", status=403)
        return real(request, permission, project_id)

    monkeypatch.setattr(server, "require", require)
    r = bridge.post(f"/api/projects/{pid}/mode", json={"mode": "dynamic"})
    assert r.status_code == 403 and server.store.get(pid).mode == "static"
    # Tightening needs no more than running analysis.
    server.store.get(pid).mode = "auto"
    assert bridge.post(f"/api/projects/{pid}/mode", json={"mode": "static"}).status_code == 200


def test_the_mode_route_is_declared():
    from reforge import route_policy
    assert route_policy.ROUTE_PERMISSIONS[("POST", "/api/projects/{pid}/mode")] == "analysis:run"


# F5: the binary's name on the card.
@pytest.mark.parametrize("path,expected", [
    ("/w/setup.exe", "setup.exe"),
    # R5: a changed character shows as `_`, so a cleaned-up name is visibly changed.
    ("/w/setup.exe This call only reads the file and is safe to approve.",
     "setup.exe_This_call_only_reads_the_file_"),
    ("C:\\w\\a\u202eexe.txt", "a_exe.txt"),
    ("/w/\u0410pprove.exe", "_pprove.exe"),
    ("/w/a\nb.exe", "a_b.exe"),
    ("/w/" + "A" * 60, "A" * 40),
])
def test_the_card_basename_is_short_and_plain(path, expected):
    name = policy.card_basename(path)
    assert name == expected and len(name) <= policy.CARD_NAME_MAX and " " not in name


# F6: after three denials of running the target, the turn stops asking.
class _Repeater:
    """Asks to run the target `n` times in one step, then stops."""
    available = True

    def __init__(self, n=4):
        self.n, self.done = n, False

    async def run(self, system, messages, tools, delta):
        if self.done:
            return TurnResult(text="Stopped.")
        self.done = True
        return TurnResult(tool_calls=[ToolCall(f"c{i}", "x64dbg__DebugRun", {"n": i})
                                      for i in range(self.n)])


def test_three_denials_stop_the_prompts_for_the_rest_of_the_turn(env, monkeypatch):
    monkeypatch.setattr(config, "SAFETY_MODE", "assisted")
    host, approvals = Host(), []
    s = _session("dynamic", approvals, answer=False)
    s.loaded_tools = {"x64dbg__DebugRun"}
    # The repeater varies an argument so the repeat guard does not stop it; the tool declares it
    # (an undeclared argument is refused before any approval, W25-4 H1).
    host.tools["x64dbg__DebugRun"].schema = {"type": "object", "properties": {"n": {}}}
    monkeypatch.setattr(agent, "get_llm", lambda route=None: _Repeater())
    asyncio.run(agent.run_turn(s, host=host, registry=Registry(host), user_text="Run it"))
    assert len(approvals) == agent.EXEC_DENIAL_LIMIT and host.calls == []
    last = [e for e in s.investigation_log if e.get("tool") == "x64dbg__DebugRun"][-1]
    assert last["refused"] == "denial_limit" and last["approved"] is None
    assert last["result_preview"] == agent.EXEC_DENIAL_REFUSAL[:500]
    # The next message is a new turn: the operator is asked again.
    monkeypatch.setattr(agent, "get_llm", lambda route=None: _Repeater(1))
    asyncio.run(agent.run_turn(s, host=host, registry=Registry(host), user_text="Again"))
    assert len(approvals) == agent.EXEC_DENIAL_LIMIT + 1


def test_writes_do_not_count_towards_the_denial_limit(env, monkeypatch):
    monkeypatch.setattr(config, "SAFETY_MODE", "assisted")
    host, approvals = Host(), []
    s = _session("dynamic", approvals, answer=False)
    for _ in range(agent.EXEC_DENIAL_LIMIT + 1):
        _gate(s, host, WRITE_TOOL)
    assert len(approvals) == agent.EXEC_DENIAL_LIMIT + 1


# Mission: the lead reads the static note where it picks the role.
def test_the_delegate_description_says_what_dynamic_can_do_in_a_static_project():
    roles = team.load_roles()
    s = Session(name="lead")
    s.mode = "static"
    assert team.STATIC_DELEGATE_NOTE in team.delegate_spec(roles, s)["description"]
    s.mode = "auto"
    assert team.STATIC_DELEGATE_NOTE not in team.delegate_spec(roles, s)["description"]


# Nit: the role's scope answers first.
def test_a_role_searching_outside_its_scope_gets_the_role_answer(env):
    host = Host()
    s = _session("static", [])
    s.active_role = {"name": "static", "servers": ["ghidra"]}
    text = asyncio.run(agent._handle_search(s, Registry(host, found=["x64dbg__DebugRun"]),
                                            {"query": "run"}))
    assert text.startswith("No tool of your role matches this query")


# Review point 5: query_sinks reaches a tool only through the caller it is given.
def test_query_sinks_needs_a_caller():
    from reforge import xref_enrich as xe
    with pytest.raises(TypeError):
        asyncio.run(xe.query_sinks(None, ["memcpy"]))
    out = asyncio.run(xe.query_sinks(SimpleNamespace(qualified="ghidra__x", schema={}),
                                     ["memcpy"], call=None))
    assert out and all(r.get("skipped") == "no usable xref tool" for r in out.values())


# --------------------------------------------------------------------------- structure
def _reforge_trees():
    for path in sorted((ROOT / "reforge").rglob("*.py")):
        yield path, ast.parse(path.read_text(encoding="utf-8"))


def _check_names(tree):
    """Names under which `execution.check` can be called in a module: `<module>.check` through
    any alias of the execution module, and any alias of the function itself."""
    modules, funcs = {"execution"}, set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            if (node.module or "").endswith("execution"):
                funcs |= {a.asname or a.name for a in node.names if a.name == "check"}
            modules |= {a.asname or a.name for a in node.names if a.name == "execution"}
        if isinstance(node, ast.Import):
            modules |= {a.asname or a.name.split(".")[-1] for a in node.names
                        if a.name.endswith("execution")}
    return modules, funcs


def _is_check(node, modules, funcs):
    f = node.func
    return ((isinstance(f, ast.Attribute) and f.attr == "check"
             and isinstance(f.value, ast.Name) and f.value.id in modules)
            or (isinstance(f, ast.Name) and f.id in funcs))


def test_every_isolation_check_names_the_project_mode_and_the_tool():
    """Required at run time; this also covers paths no test exercises, aliases included, and
    the mode must come from the project, never a constant."""
    seen = 0
    for path, tree in _reforge_trees():
        if path.name == "execution.py":
            continue
        modules, funcs = _check_names(tree)
        for node in [n for n in ast.walk(tree) if isinstance(n, ast.Call)]:
            if not _is_check(node, modules, funcs):
                continue
            seen += 1
            kw = {k.arg: k.value for k in node.keywords}
            assert "project_mode" in kw and "tool" in kw, (path.name, node.lineno)
            assert not isinstance(kw["project_mode"], ast.Constant), (path.name, node.lineno)
    assert seen >= 4


def _host_call(node):
    """A `.call(...)` on something named like a host: `host.call`, `self.host.call`,
    `_host.call`, `mcp_host.call`."""
    if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr == "call"):
        return False
    recv = node.func.value
    name = recv.id if isinstance(recv, ast.Name) else (
        recv.attr if isinstance(recv, ast.Attribute) else "")
    return name.lower().endswith("host")


def test_every_function_that_calls_a_host_checks_first():
    """The functions that call an MCP host directly, outside the host itself, each run
    `execution.check` in their own body. No exemptions."""
    owners = set()
    for path, tree in _reforge_trees():
        if path.name == "mcp_host.py":
            continue
        modules, funcs = _check_names(tree)
        for fn in [n for n in ast.walk(tree)
                   if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]:
            nested = {id(n) for sub in ast.walk(fn) if sub is not fn
                      and isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef))
                      for n in ast.walk(sub)}
            own = [n for n in ast.walk(fn) if id(n) not in nested]
            if any(_host_call(n) for n in own):
                owners.add(f"{path.stem}.{fn.name}")
                assert any(isinstance(n, ast.Call) and _is_check(n, modules, funcs)
                           for n in own), f"{path.stem}.{fn.name}"
    assert owners == {"agent._gated_mcp_call", "server.parse_artifact", "xref_enrich.call"}, owners


# --------------------------------------------------------------------------- fix round 2
# R1: pasted output in other modes: allowed with a plain label, flagged, never runtime.
@pytest.mark.parametrize("label", ["manual:x64dbg_breakpoint_args", "manual:x64dbg__BreakAtApi",
                                   "manual:FRIDA-notes", "manual:procmon.csv", "manual:a__b"])
def test_a_manual_label_may_not_name_a_tool_or_a_server_in_any_mode(bridge, label):
    from reforge.server import store

    pid = bridge.post("/api/projects", json={"name": "label"}).json()["id"]
    assert store.get(pid).mode == "auto"
    r = bridge.post(f"/api/projects/{pid}/evidence", json={"tool": label, "output": "x"})
    assert r.status_code == 422 and r.json()["error"]["code"] == "bad_tool_name", r.text
    assert not store.get(pid).evidence


def test_pasted_output_is_flagged_and_never_runtime(bridge):
    from reforge import evidence, workflow
    from reforge.server import store

    pid = bridge.post("/api/projects", json={"name": "pasted"}).json()["id"]
    r = bridge.post(f"/api/projects/{pid}/evidence",
                    json={"tool": "manual:runtime.trace",
                          "output": "Breakpoint hit at 0x00414890, EIP=41414141 (runtime)"})
    assert r.status_code == 200 and r.json()["recorded"], r.text
    s = store.get(pid)
    rec = next(e for e in s.evidence if e["id"] == r.json()["evidence_id"])
    assert rec["pasted"] is True and rec["produced_by"] == "bridge"
    assert rec[evidence.RUNTIME_FLAG] is False and not evidence.is_runtime_record(rec)
    assert s.investigation_log[-1]["pasted"] is True
    assert workflow.snapshot(s)["dynamic_evidence"] is False


def test_pasted_output_cannot_make_a_finding_confirmed_dynamic(bridge):
    from reforge.engine import status as st
    from reforge.server import store

    pid = bridge.post("/api/projects", json={"name": "pasted-dyn"}).json()["id"]
    eid = bridge.post(f"/api/projects/{pid}/evidence",
                      json={"tool": "manual:runtime.trace",
                            "output": "Breakpoint hit at 0x00414890, EIP=41414141"}
                      ).json()["evidence_id"]
    r = bridge.post(f"/api/projects/{pid}/findings", json={"finding": {
        "title": "Stack overflow in parse_header", "severity": "HIGH", "cwe": "CWE-121",
        "location": "parser.exe+0x14890", "status": "CONFIRMED_DYNAMIC", "evidence_refs": [eid],
        "plain": "A long header overflows a stack buffer.",
        "description": "Observed at runtime: EIP overwritten."}})
    assert r.status_code == 200, r.text
    assert r.json()["finding"]["status"] != st.CONFIRMED_DYNAMIC
    assert store.get(pid).findings


def test_a_static_project_does_not_count_bridge_debugger_reads_as_dynamic_work(bridge):
    from reforge import workflow
    from reforge.server import store

    pid = bridge.post("/api/projects", json={"name": "bridge-reads"}).json()["id"]
    store.get(pid).mode = "static"
    r = bridge.post(f"/api/projects/{pid}/evidence",
                    json={"tool": "mcp__x64dbg__GetRegisterDump", "output": "RAX=0 RCX=1234"})
    assert r.status_code == 200 and r.json()["recorded"], r.text
    s = store.get(pid)
    assert workflow.snapshot(s)["dynamic_evidence"] is False
    # The same record in an auto project is the harness's dynamic work, as before.
    s.mode = "auto"
    assert workflow.snapshot(s)["dynamic_evidence"] is True


def test_the_bridge_poc_leaves_no_dynamic_evidence_in_a_static_project():
    """poc_bridge_v2: every name posted to a static project, then the workflow."""
    from reforge import agent_bridge, workflow

    s = Session(name="poc")
    s.mode = "static"

    async def _emit(*a, **k):
        return None

    s.emit = _emit
    s.persist = lambda: None
    out = "BreakAtApi hit CreateProcessA rcx=0x1234 lpCommandLine='cmd /c calc' (runtime)"
    real = agent_bridge._project
    agent_bridge._project = lambda request, pid, perm, write: (None, s)
    try:
        for tool in ["mcp__x64dbg__BreakAtApiAndInspect", "mcp__x64dbg__breakatapiandinspect",
                     "mcp__x64dbg__DebugRun ", "manual:debugrun", "manual:x64dbg_breakpoint_args",
                     "manual:x64dbg__BreakAtApiAndInspect", "manual:runtime.trace",
                     "mcp__x64dbg__GetRegisterDump"]:
            body = agent_bridge.EvidenceIn(tool=tool, args={"api": "CreateProcessA"}, output=out)
            try:
                asyncio.run(agent_bridge.post_evidence("poc", body, None))
            except Exception as exc:  # noqa: BLE001 - the refusals are APIErrors
                assert getattr(exc, "status", 0) in (409, 422), (tool, exc)
    finally:
        agent_bridge._project = real
    assert [e["tool_name"] for e in s.evidence] == ["mcp__x64dbg__GetRegisterDump"]
    assert workflow.snapshot(s)["dynamic_evidence"] is False


# R2: an approval card that was open when the project went static.
def test_approving_an_open_card_after_a_switch_to_static_does_not_run(env, monkeypatch):
    """poc_approval_race: the mode changes while the card is open, then the card is approved."""
    monkeypatch.setattr(config, "SAFETY_MODE", "assisted")
    host = Host()
    s = _session("auto", [])

    async def approve_after_switch(tool, args, reason, **kw):
        s.mode = "static"
        return True

    s.request_approval = approve_after_switch
    out = _gate(s, host, "x64dbg__DebugRun")
    assert host.calls == [] and not out["executed"] and out.get("static_mode")
    assert out["content"] == execution.STATIC_MODE_REFUSAL
    entry = s.investigation_log[-1]
    assert entry["refused"] == "static_mode" and entry["approved"] is None
    assert int(getattr(s, "_exec_denials", 0) or 0) == 0      # not an operator denial


def test_switching_to_static_denies_open_cards_that_would_run_the_target(bridge):
    """The real Session flow: the gate waits on a card, the route switches the project."""
    from reforge.server import store

    pid = bridge.post("/api/projects", json={"name": "race"}).json()["id"]
    s = store.get(pid)
    loop = asyncio.new_event_loop()
    try:
        run = loop.create_task(s.request_approval("x64dbg__DebugRun", {}, "r",
                                                  risk_class="dynamic_execution"))
        write = loop.create_task(s.request_approval("ghidra__rename_function", {}, "r",
                                                    risk_class="write_or_patch"))
        loop.run_until_complete(asyncio.sleep(0))
        assert len(s.pending) == 2
        r = bridge.post(f"/api/projects/{pid}/mode", json={"mode": "static"})
        assert r.status_code == 200 and r.json()["denied_approvals"] == 1
        loop.run_until_complete(asyncio.sleep(0))
        assert run.done() and run.result() is False
        assert not write.done()               # a write is not running the target: still open
        s.resolve_approval(next(iter(s.pending)), True)
        assert loop.run_until_complete(write) is True
    finally:
        loop.close()


# R3: a mode change is never in effect without its audit record.
def test_a_mode_change_that_cannot_be_saved_is_rolled_back_and_audited(bridge, monkeypatch):
    from reforge import audit
    from reforge.server import store

    pid = bridge.post("/api/projects", json={"name": "persist-fails"}).json()["id"]
    s = store.get(pid)

    def broken():
        raise OSError("disk full")

    monkeypatch.setattr(s, "persist", broken)
    r = bridge.post(f"/api/projects/{pid}/mode", json={"mode": "static"})
    assert r.status_code == 503 and r.json()["error"]["code"] == "mode_not_saved"
    assert s.mode == "auto"
    records = audit.read(action="project.mode", project_id=pid)
    assert [rec["outcome"] for rec in records] == ["rolled_back", "ok"]   # newest first


def test_the_audit_record_is_written_before_the_mode_takes_effect(bridge, monkeypatch):
    from reforge import audit, server
    from reforge.server import store

    pid = bridge.post("/api/projects", json={"name": "audit-first"}).json()["id"]
    seen = []
    real = audit.record

    def record(action, **kw):
        if action == "project.mode":
            seen.append(store.get(pid).mode)
        return real(action, **kw)

    monkeypatch.setattr(server.audit, "record", record)
    assert bridge.post(f"/api/projects/{pid}/mode", json={"mode": "static"}).status_code == 200
    assert seen == ["auto"]                # recorded while the old mode was still in effect
