"""Content-free support logs, read_artifact role scope, approval provenance (W1-11).

* The support bundle is "sendable without review", yet the agent logged finding titles, model
  text and tool arguments at INFO on every step, and the startup log printed the access token in a
  `?token=` URL. Pattern scrubbing cannot tell a finding title from an event; a logger can.
* `read_artifact` ignored the role scope: a static role whose brief (model-written) said "read
  the uploaded config dump" could read any artifact.
* An approval card did not say who proposed the call, nor that a role's task was written by the
  lead model, not the operator; and it double-escaped and cut the debugger command at 80
  characters, leaving the dangerous tail only in a collapsed section (H6).
"""
from __future__ import annotations

import ast
import asyncio
import io
import json
import logging
import re
import shutil
import subprocess
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from reforge import agent, config, support_bundle, team
from reforge import artifacts as A
from reforge.llm import ToolCall, TurnResult
from reforge.session import Session

ROOT = Path(__file__).resolve().parent.parent
SENTINEL = "ZQXSENTINEL"


class _Host:
    def __init__(self):
        schema = {"type": "object", "properties": {"name": {"type": "string"},
                                                   "cmd": {"type": "string"}}}
        self.tools = {q: SimpleNamespace(risk_class="", schema=schema) for q in (
            "ghidra__decompile_function", "x64dbg__ExecCommand", "x64dbg__IsDebugging")}
        self.calls = []

    async def call(self, qualified, args):
        self.calls.append((qualified, dict(args)))
        return {"is_error": False, "text": f"int {SENTINEL}_output(void) {{ return 1; }}"}


class _Registry:
    def __init__(self, host):
        self.host = host

    def always_on(self):
        return []

    def all_qualified(self):
        return list(self.host.tools)

    def search(self, query="", limit=8, server=None, session=None, **_):
        return [q for q in self.host.tools if server and q.startswith(server + "__")][:limit]

    def search_by_phase(self, *a, **k):
        return []

    def qualified_for(self, name):
        return name

    def spec(self, q):
        if q not in self.host.tools:
            raise KeyError(q)
        return {"name": q, "description": q, "input_schema": self.host.tools[q].schema}

    def describe(self, qs):
        return ", ".join(qs)


class _ScriptedLLM:
    """Writes the sentinel into everything the agent logs: its text, a tool call's arguments, a
    finding title; the host echoes it in tool output and the operator typed it."""

    available = True

    def __init__(self):
        self.step = 0

    async def run(self, system, messages, tools, delta):
        self.step += 1
        if self.step == 1:
            return TurnResult(text=f"Looking at {SENTINEL}_main first.", tool_calls=[
                ToolCall("c1", "ghidra__decompile_function", {"name": f"{SENTINEL}_main"})])
        if self.step == 2:
            return TurnResult(tool_calls=[ToolCall("c2", "add_finding", {
                "title": f"Hardcoded password in {SENTINEL}LoginForm", "severity": "HIGH",
                "status": "HYPOTHESIS", "cwe": "CWE-798", "location": f"{SENTINEL}_main",
                "plain": "p", "description": "d"})])
        return TurnResult(text=f"Done: {SENTINEL} reviewed.")


def _zip_text(data: bytes) -> str:
    archive = zipfile.ZipFile(io.BytesIO(data))
    return "\n".join(archive.read(n).decode("utf-8", "replace") for n in archive.namelist())


@pytest.fixture()
def ring(monkeypatch, tmp_path):
    """The server's ring handler, attached to the root logger for one test, at DEBUG."""
    from reforge import server

    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    monkeypatch.setattr(config, "WORKSPACE_DIR", tmp_path)
    handler = server._RingLogHandler()
    handler.setFormatter(logging.Formatter("%(levelname)s %(name)s | %(message)s"))
    content = []

    class _Content(logging.Handler):
        def emit(self, record):
            content.append(record.getMessage())

    content_handler = _Content()
    root, base = logging.getLogger(), logging.getLogger("reforge")
    saved = base.level
    base.setLevel(logging.DEBUG)
    root.addHandler(handler)
    agent.content_log.addHandler(content_handler)
    try:
        yield handler, content
    finally:
        root.removeHandler(handler)
        agent.content_log.removeHandler(content_handler)
        base.setLevel(saved)


# --------------------------------------------------------------------------- support bundle
def test_a_turn_leaves_no_content_in_the_support_bundle(ring, monkeypatch):
    """The proposal's sentinel test: finding title, model text, tool arguments and output."""
    handler, content = ring
    monkeypatch.setattr(config, "SAFETY_MODE", "autonomous")
    monkeypatch.setattr(config, "LLM_PROVIDER", "local")
    monkeypatch.setattr(config, "VERBOSE", True)
    monkeypatch.setattr(agent, "llm_first_active", lambda: True)
    monkeypatch.setattr(agent, "get_llm", lambda route=None: _ScriptedLLM())
    host = _Host()
    s = Session(name="bundle")
    s.loaded_tools = {"ghidra__decompile_function"}
    asyncio.run(agent.run_turn(s, host=host, registry=_Registry(host),
                               user_text=f"Assess {SENTINEL} please"))
    assert host.calls and s.findings, "the scripted turn did not run"
    # The terminal still gets the content, on its own logger...
    assert sum(SENTINEL in line for line in content) >= 5
    # ...the ring has the events, and none of the content.
    lines = handler.lines()
    assert any("🔧 ghidra__decompile_function" in line for line in lines)
    assert any("⚑ finding [HIGH/HYPOTHESIS]" in line for line in lines)
    assert not [line for line in lines if SENTINEL in line]
    text = _zip_text(support_bundle.build(recent_logs=lines))
    assert SENTINEL not in text


def test_the_ring_handler_redacts_what_it_keeps(ring, monkeypatch):
    handler, _content = ring
    token = "tok" "en-ab12cd34ef56gh78ij90"
    monkeypatch.setattr(config, "AUTH_TOKEN", token)
    logging.getLogger("reforge").warning("something printed %s and %s", token,
                                         "sk-a" "nt-api03-REDACTME0123456789")
    joined = "\n".join(handler.lines())
    assert token not in joined and "REDACTME" not in joined


def test_the_bundle_redacts_lines_from_any_caller(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    secret = "sk-a" "nt-api03-REDACTME0123456789"
    text = _zip_text(support_bundle.build(recent_logs=[f"INFO reforge | key {secret}"]))
    assert "REDACTME" not in text


def test_the_bundle_counts_external_roots_instead_of_naming_them(monkeypatch, tmp_path):
    """A sample folder is named after the client as often as not."""
    from reforge.settings import Settings

    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    monkeypatch.setattr(config, "SETTINGS", Settings(
        external_roots=["/cases/AcmeBank-2026"],
        local_base_url="https://user:pw" "@gpu.example.net/v1"))
    text = _zip_text(support_bundle.build())
    assert "AcmeBank" not in text and "user:pw" not in text
    assert "1 path(s)" in text


# --------------------------------------------------------------------------- the access token
def _logging_calls(tree):
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr in ("debug", "info", "warning", "error", "exception",
                                       "critical")):
            yield node


def test_no_log_call_formats_the_access_token():
    """Secrets are never logged. The startup line printed `?token=<the token>`."""
    tree = ast.parse((ROOT / "reforge" / "server.py").read_text(encoding="utf-8"))
    offenders = [node.lineno for node in _logging_calls(tree)
                 for arg in node.args
                 if isinstance(arg, ast.Attribute) and arg.attr == "AUTH_TOKEN"]
    assert offenders == [], offenders


def test_the_startup_log_names_where_the_token_is_not_what_it_is(ring, monkeypatch):
    from fastapi.testclient import TestClient

    from reforge import server

    handler, _content = ring
    monkeypatch.setattr(config, "AUTH_REQUIRED", True)
    with TestClient(server.app):
        pass
    joined = "\n".join(handler.lines())
    assert config.AUTH_TOKEN and config.AUTH_TOKEN not in joined
    # It names the file that really holds the token (the legacy one, on an older install).
    assert config.auth_token_location() in joined
    assert server._masked_token("x" * 20 + "WXYZ") == "…WXYZ"
    assert server._masked_token("short") == "(set)"


# --------------------------------------------------------------------------- read_artifact scope
def _upload(session, name, text):
    rec = A.store_stream(session.id, name, io.BytesIO(text.encode("utf-8")))
    A.register(session, rec)
    return rec


def _read(session, rec):
    session._call_counts = {}                  # the same read, asked by several roles in turn
    return asyncio.run(agent._dispatch(session, None, None, ToolCall(
        "c1", "read_artifact", {"artifact_id": rec["id"]})))


PROCMON = ('<?xml version="1.0"?><procmon><eventlist><event><Process_Name>a.exe'
           '</Process_Name></event></eventlist></procmon>')


@pytest.fixture()
def uploads(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "WORKSPACE_DIR", tmp_path)
    s = Session(name="scope")
    notes = _upload(s, "notes.txt", f"db password note {SENTINEL}")
    trace = _upload(s, "trace.pml.xml", PROCMON)
    return s, notes, trace


def test_a_role_reads_only_the_artifacts_its_scope_allows(uploads):
    s, notes, trace = uploads
    roles = team.load_roles()
    s.active_role = roles["static"]
    out = _read(s, notes)
    assert out["is_error"] and "may not read" in out["content"]
    assert SENTINEL not in out["content"]
    s.active_role = roles["artifacts"]
    assert SENTINEL in _read(s, notes)["content"]
    s.active_role = roles["deployment"]                      # procmon: Procmon captures only
    assert trace.get("routing", {}).get("server") == "procmon"
    assert not _read(s, trace)["is_error"]
    assert _read(s, notes)["is_error"]
    s.active_role = None                                     # single mode: the operator's agent
    assert SENTINEL in _read(s, notes)["content"]


def test_a_role_that_may_read_nothing_is_not_offered_read_artifact(uploads):
    s, _notes, _trace = uploads
    host = _Host()
    roles = team.load_roles()
    for name, offered in (("static", False), ("dynamic", False), ("deployment", True),
                          ("artifacts", True)):
        s.active_role = roles[name]
        names = [t["name"] for t in agent.build_tools(s, _Registry(host))]
        assert ("read_artifact" in names) is offered, name


def test_an_unknown_artifact_scope_fails_closed(tmp_path):
    path = tmp_path / "custom.md"
    path.write_text("---\nname: custom\nservers: [procmon]\nartifacts: everything\n---\nbody\n",
                    encoding="utf-8")
    role = team._parse(path)
    assert role["artifacts"] == "none" and not team.reads_artifacts(role)


# --------------------------------------------------------------------------- approval provenance
def test_an_approval_says_which_model_and_role_proposed_it(monkeypatch):
    monkeypatch.setattr(config, "SAFETY_MODE", "assisted")
    monkeypatch.setattr(config, "ALLOW_UNISOLATED_EXECUTION", True)
    monkeypatch.setattr(config, "DEPLOYMENT_PROFILE", "workstation")
    host = _Host()
    s = Session(name="prov")
    seen = []

    async def approve(tool, args, reason, **kw):
        seen.append(kw.get("provenance"))
        return False

    s.request_approval = approve
    s._turn_ctx = {"provider_name": "local", "model_name": "qwen3:8b"}
    call = ToolCall("c1", "x64dbg__ExecCommand", {"cmd": "bp 0x401000"})
    asyncio.run(agent._dispatch(s, host, _Registry(host), call))
    assert seen[-1] == {"proposed_by": "model", "provider": "local", "model": "qwen3:8b",
                        "role": "", "instructed_by": "operator"}
    s.active_role = team.load_roles()["dynamic"]
    asyncio.run(agent._dispatch(s, host, _Registry(host), ToolCall("c2", "x64dbg__ExecCommand",
                                                                   {"cmd": "g"})))
    assert seen[-1]["role"] == "dynamic" and seen[-1]["instructed_by"] == "lead_model"
    assert host.calls == []


def test_the_approval_event_carries_the_provenance():
    s = Session(name="ev")

    async def scenario():
        task = asyncio.ensure_future(s.request_approval(
            "x64dbg__ExecCommand", {"cmd": "g"}, "dynamic", provenance={
                "proposed_by": "model", "role": "dynamic", "instructed_by": "lead_model"}))
        await asyncio.sleep(0)
        event = s.events.get_nowait()
        s.resolve_approval(event["approval_id"], False)
        await task
        return event

    event = asyncio.run(scenario())
    assert event["kind"] == "awaiting_approval"
    assert event["provenance"]["instructed_by"] == "lead_model"


# --------------------------------------------------------------------------- the approval card
APP = (ROOT / "reforge" / "web" / "app.js").read_text(encoding="utf-8")


def _js_function(name: str) -> str:
    i = APP.index(f"function {name}(")
    return APP[i:APP.index("\n}\n", i) + 3]


def _js_const(start: str) -> str:
    i = APP.index(start)
    end = "];\n" if APP[i:APP.index("\n", i)].rstrip().endswith("[") or \
        not APP[i:APP.index("\n", i)].rstrip().endswith(";") else "\n"
    return APP[i:APP.index(end, i) + len(end)]


def test_the_command_row_is_outside_the_collapsed_arguments():
    render = _js_function("renderApproval")
    assert render.index("payloads.map(") < render.index('<details class="ap-args">')
    assert "esc(visibleText(p.text))" in render
    # The command keeps its whitespace. Through a class since W3-7: the CSP refuses inline styles.
    assert 'class="mono ap-command"' in render
    css = (ROOT / "reforge" / "web" / "styles.css").read_text(encoding="utf-8")
    assert ".ap-command{white-space:pre-wrap}" in css
    assert "<dt>Proposed by</dt>" in render
    # Escaped once: the operation line no longer carries an esc() of its own.
    assert "esc(" not in _js_function("approvalOperation")


NODE = shutil.which("node")


@pytest.mark.skipif(NODE is None, reason="node is not installed")
def test_the_card_shows_the_whole_command_escaped_once_and_the_provenance():
    prelude = "\n".join([_js_const("const ESC_MAP"), _js_const("const esc ="),
                         _js_const("const APPROVAL_TARGET_KEYS"),
                         _js_function("approvalTarget"), _js_function("approvalOperation"),
                         _js_const("const APPROVAL_COMMAND_LONG"),
                         _js_function("approvalCommand"), _js_function("approvalProvenance"),
                         _js_const("const APPROVAL_PAYLOAD_KEYS"),
                         _js_function("approvalPayloads"), _js_function("visibleText")])
    tail = "; ".join(["bp 0x401000"] * 30) + "; <b>&</b>; StartRun"
    script = prelude + f"""
const cmd = {json.dumps(tail)};
const out = {{
  op: approvalOperation("x64dbg__ExecCommand", {{cmd}}),
  command: approvalCommand("x64dbg__ExecCommand", {{cmd}}),
  shown: esc(approvalCommand("x64dbg__ExecCommand", {{cmd}}).text),
  none: approvalCommand("ghidra__decompile_function", {{name: "main"}}),
  role: approvalProvenance({{proposed_by: "model", provider: "local", model: "qwen3:8b",
                             role: "dynamic", instructed_by: "lead_model"}}),
  single: approvalProvenance({{proposed_by: "model", provider: "anthropic", model: "m",
                               role: "", instructed_by: "operator"}}),
  legacy: approvalProvenance(undefined),
}};
process.stdout.write(JSON.stringify(out));
"""
    res = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, res.stderr
    out = json.loads(res.stdout)
    assert out["op"] == "Execute a debugger command"
    assert out["command"]["text"] == tail and out["command"]["long"] is True
    assert out["shown"].endswith("&lt;b&gt;&amp;&lt;/b&gt;; StartRun")      # once, in full
    assert "&amp;amp;" not in out["shown"]
    assert out["none"] is None
    assert "dynamic role" in out["role"]["who"] and "qwen3:8b" in out["role"]["who"]
    assert "lead AI model, not by you" in out["role"]["note"]
    assert out["single"]["who"].startswith("The AI model")
    assert out["legacy"] is None
