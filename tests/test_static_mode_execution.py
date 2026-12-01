"""A static project never runs the target; unisolated execution always asks (W2-16).

Owner decisions of 2026-12-01:

1. While a project's analysis mode is `static`, every tool call whose resolved risk class is
   `dynamic_execution` is refused, whatever the safety mode, the role, the provider or the caller
   (agent loop, team roles, the agent bridge, server routes, background jobs). The refusal is a
   fixed message, recorded in the investigation log, and never an approval prompt. `auto` and
   `dynamic` behave as before.
2. A `dynamic_execution` call asks for approval even in `autonomous` mode whenever no execution
   target isolates it in a VM (today: always). With a VM target, autonomous runs it as before.

The check lives in `execution.check(..., project_mode=...)`, which every caller already passed
through before reaching the host; `project_mode` is a required keyword, so a caller cannot leave
it out. Nothing is executed here: the MCP host is a recorder.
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
        assert entry["tool"] == tool and entry["is_error"] and entry["approved"] is False
        assert entry["result_preview"] == execution.STATIC_MODE_REFUSAL[:500]
        return
    asks = safety in ("safe", "assisted") or not isolated
    assert [a["tool"] for a in approvals] == ([tool] if asks else [])
    assert host.calls == [tool] and out["executed"]
    if asks and not isolated:
        card = approvals[0]
        assert card["reason"] == policy.UNISOLATED_REASON
        assert card["consequence"].startswith(
            "The target (t.exe) runs unisolated on this machine: no VM")
        assert "/cases/acme" not in card["consequence"]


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
    assert text.endswith("Not loaded: x64dbg__DebugRun, fuzz__triage_crash (they run the "
                         "target). " + agent.STATIC_SEARCH_NOTE)
    # Only refused tools matched: the note alone, no "No tool found".
    only = asyncio.run(agent._handle_search(s, Registry(host, found=["frida__trace_sinks"]),
                                            {"query": "trace sinks"}))
    assert only == ("Not loaded: frida__trace_sinks (they run the target). "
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
    assert s.investigation_log[-1]["approved"] is False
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


# --------------------------------------------------------------------------- structure
def _calls(tree, attr, owner):
    return [n for n in ast.walk(tree) if isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute) and n.func.attr == attr
            and isinstance(n.func.value, ast.Name) and n.func.value.id == owner]


def test_every_isolation_check_names_the_project_mode():
    """`project_mode` is required at run time; this also covers paths no test exercises."""
    seen = 0
    for path in sorted((ROOT / "reforge").rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in _calls(tree, "check", "execution"):
            seen += 1
            assert any(k.arg == "project_mode" for k in node.keywords), (path.name, node.lineno)
    assert seen >= 4


def test_every_function_that_calls_the_host_checks_first():
    """The functions that call an MCP host directly, outside the host itself: each one runs
    `execution.check` (or is only reached through one that did: `query_sinks` gets its caller
    from `enrich_chains`, which gated it)."""
    owners = set()
    for path in sorted((ROOT / "reforge").rglob("*.py")):
        if path.name == "mcp_host.py":
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for fn in [n for n in ast.walk(tree)
                   if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]:
            direct = [n for n in fn.body for n in ast.walk(n)]
            if any(isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                   and n.func.attr == "call" and isinstance(n.func.value, ast.Name)
                   and n.func.value.id == "host" for n in direct):
                owners.add(f"{path.stem}.{fn.name}")
                if fn.name != "query_sinks":
                    assert _calls(fn, "check", "execution"), f"{path.stem}.{fn.name}"
    assert owners == {"agent._gated_mcp_call", "server.parse_artifact",
                      "xref_enrich.query_sinks", "xref_enrich._logged_caller",
                      "xref_enrich.call"}, owners
