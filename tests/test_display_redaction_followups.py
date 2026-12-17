"""FU-C1 follow-ups: what the analyst is shown of a tool call, and where.

* The investigation log stores a call's arguments redacted (`Session.log_tool`), as the call's
  tool card shows them: the log is only read to show and export the call (Tool log, palette, raw
  export). The tool runs with the model's own arguments and the model's history keeps them. A
  project saved before this is served redacted by /toollog.
* An approval card (`awaiting_approval`, the project's pending list) shows the arguments
  redacted, except what the operator approves running: the executing payloads (a command line,
  a script, code: `agent.APPROVAL_PAYLOAD_KEYS`, the SPA's payload rows) and the declared run
  file, beside the SHA-256 ReTrace read from it. The approved call runs with the raw arguments.
  A card that cannot be redacted is never shown: the call is refused without asking.
* Redaction reads the one look-alike table (`textfold.CONFUSABLE`): a key spelled with Cyrillic,
  Cherokee or Armenian look-alikes is still a key.
* A turn run directly with `agent_mode="team"` leaves the project in team mode (the agent pill).

Nothing is executed: the MCP host is a recorder and every binary is a synthetic fixture.
"""
from __future__ import annotations

import asyncio
import hashlib
import json

import pytest
import test_agent_paths_and_approvals as ap

from reforge import agent, config, policy, redact, team, textfold
from reforge.llm import ToolCall, TurnResult
from reforge.session import Session

SECRET = "Hunter2Secret!x"
TOKEN = ("eyJhbGciOiJIUzI1NiJ9" ".eyJzdWIiOiIxMjM0NTY3ODkwIn0" ".abcDEFghiJKLmnoPQRstuVWX")


@pytest.fixture()
def env(monkeypatch, tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    monkeypatch.setattr(config, "WORKSPACE_DIR", ws)
    monkeypatch.setattr(config, "ALLOW_OUTSIDE_WORKSPACE", False)
    monkeypatch.setattr(config, "EXTERNAL_ROOTS", [])
    monkeypatch.setattr(config, "DEPLOYMENT_PROFILE", "workstation")
    monkeypatch.setattr(config, "ALLOW_UNISOLATED_EXECUTION", True)
    monkeypatch.setattr(config, "SAFETY_MODE", "assisted")
    monkeypatch.setattr(config, "LLM_PROVIDER", "anthropic")
    monkeypatch.setattr(agent, "llm_first_active", lambda: False)
    return ws


def _session(ws, sid="aaaa11112222"):
    s = Session(sid, "followups")
    own = ws / sid
    own.mkdir(exist_ok=True)
    (own / "target.exe").write_bytes(b"MZ this project's binary")
    s.target_path = str(own / "target.exe")
    return s


def _drain(s):
    out = []
    while not s.events.empty():
        out.append(s.events.get_nowait())
    return out


def _flat(value) -> str:
    return json.dumps(value, ensure_ascii=False, default=str)


# --------------------------------------------------------------------------- 1. the log
def test_the_log_keeps_the_call_redacted_and_the_tool_and_the_model_get_it_raw(env, monkeypatch):
    s = _session(env)
    host = ap.Host()
    raw = {"name": "check_login", "query": f"password={SECRET}", "args": ["--token", TOKEN]}
    llm = ap.Scripted([ToolCall("c1", ap.READ, raw)])
    monkeypatch.setattr(agent, "get_llm", lambda route=None: llm)
    asyncio.run(agent.run_turn(s, host=host, registry=ap.Registry(host), user_text="Assess"))

    assert host.calls == [(ap.READ, raw)]                      # the tool ran with the raw call
    stored = [tc["input"] for m in s.messages if m.get("role") == "assistant"
              for tc in m.get("tool_calls") or [] if tc.get("id") == "c1"]
    assert stored == [raw]                                     # the model's history keeps it
    (entry,) = [e for e in s.investigation_log if e.get("tool") == ap.READ]
    shown = entry["args"]
    assert SECRET not in _flat(shown) and TOKEN not in _flat(shown)
    assert shown["name"] == "check_login"                      # what is no secret is kept
    assert shown["query"].startswith("password=") and shown["args"][0] == "--token"
    # The log and the live tool card show the same thing.
    call = next(e for e in _drain(s) if e["kind"] == "tool_call" and e["tool"] == ap.READ)
    assert call["args"] == shown


def test_log_tool_redacts_every_writer_and_withholds_what_it_cannot_redact(monkeypatch):
    s = Session("bbbb11112222", "writers")
    # The external harness's and the enrichment job's calls are logged through the same method.
    s.log_tool("ghidra__xrefs", {"script": f"api_key={SECRET}", "n": 3, "deep": [{"k": TOKEN}]},
               "out", False, None, produced_by="bridge")
    entry = s.investigation_log[-1]
    assert SECRET not in _flat(entry) and TOKEN not in _flat(entry)
    assert entry["args"]["n"] == 3 and entry["produced_by"] == "bridge"

    def boom(*a, **k):
        raise RuntimeError("redaction failed")

    monkeypatch.setattr(agent, "redacted_args", boom)
    s.log_tool("ghidra__xrefs", {"script": f"api_key={SECRET}"}, "out", False, None)
    from reforge.session import ARGS_WITHHELD
    assert s.investigation_log[-1]["args"] == {"script": ARGS_WITHHELD}


def test_the_tool_log_route_serves_a_saved_projects_raw_arguments_redacted(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from reforge import server

    monkeypatch.setattr(config, "WORKSPACE_DIR", tmp_path)
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    with TestClient(server.app) as api:
        api.headers.update({"X-Reforge-Token": config.AUTH_TOKEN})
        pid = api.post("/api/projects", json={"name": "legacy"}).json()["id"]
        s = server.store.get(pid)
        # Stored before the log redacted at store time: the model's own arguments.
        legacy = {"ts": 1.0, "tool": "x64dbg__ExecCommand", "args": {"command": f"set password={SECRET}",
                  "token": TOKEN}, "result_preview": "", "is_error": False, "approved": True}
        s.investigation_log.append(legacy)
        s.log_tool("ghidra__decompile_function", {"name": "main"}, "ok", False, None)
        body = api.get(f"/api/projects/{pid}/toollog").json()
    assert SECRET not in _flat(body) and TOKEN not in _flat(body)
    old, new = body["log"]
    assert old["tool"] == "x64dbg__ExecCommand" and old["args"]["command"].startswith("set password=")
    assert new["args"] == {"name": "main"}
    assert s.investigation_log[0]["args"]["token"] == TOKEN    # served as a copy, not rewritten


def test_the_tool_log_view_redacts_each_entry_once(monkeypatch):
    from reforge import server
    from reforge import session as session_mod

    s = Session("dddd11112222", "memo")
    for n in range(3):
        s.log_tool("ghidra__xrefs", {"name": f"f{n}"}, "ok", False, None)
    seen = []
    real = session_mod._logged_args

    def counting(args, sess):
        seen.append(args)
        return real(args, sess)

    monkeypatch.setattr(session_mod, "_logged_args", counting)
    first = server._tool_log_view(list(s.investigation_log), s)
    assert len(seen) == 3 and [e["args"]["name"] for e in first] == ["f0", "f1", "f2"]
    seen.clear()
    assert server._tool_log_view(list(s.investigation_log), s) == first and seen == []
    s.log_tool("ghidra__xrefs", {"name": "f3"}, "ok", False, None)
    seen.clear()                              # the store-time redaction of the new entry
    assert len(server._tool_log_view(list(s.investigation_log), s)) == 4 and len(seen) == 1
    # Other redaction inputs (a secret ReTrace learned since): made afresh.
    seen.clear()
    server._tool_log_view(list(s.investigation_log), s, inputs=("changed",))
    assert len(seen) == 4
    # A log that is not the one the view was made from (reloaded): made afresh.
    seen.clear()
    s.investigation_log = [dict(e) for e in s.investigation_log]
    server._tool_log_view(list(s.investigation_log), s, inputs=("changed",))
    assert len(seen) == 4


def test_the_raw_export_log_holds_no_argument_secret(env):
    from reforge import raw_export

    s = _session(env)
    s.log_tool(ap.READ, {"query": f"password={SECRET}"}, "ok", False, None)
    md = raw_export.build_markdown(s)
    assert ap.READ in md and "password=" in md and SECRET not in md


# --------------------------------------------------------------------------- 2. the approval card
def test_the_card_shows_redacted_arguments_the_exact_run_file_and_runs_the_raw_call(env):
    s = _session(env)
    host = ap.Host()
    # A run file whose own name looks like a credential: it stays exact on the card.
    run_file = env / s.id / f"password={SECRET}.exe"
    run_file.write_bytes(b"MZ helper")
    raw = {"binary": str(run_file), "args": ["--token", TOKEN], "env": f"API_KEY={SECRET}"}

    async def scenario():
        task = asyncio.ensure_future(agent._gated_mcp_call(s, host, ap.Registry(host), ap.EXEC, raw))
        for _ in range(2000):
            if s.pending_info:
                break
            await asyncio.sleep(0.001)
        (aid, info), = list(s.pending_info.items())
        view = s.pending_view()
        assert s.resolve_approval(aid, True)
        return await task, dict(info), view

    out, info, view = asyncio.run(scenario())
    events = _drain(s)
    card = next(e for e in events if e["kind"] == "awaiting_approval")
    (listed,) = view["approvals"]
    for shown in (card["args"], info["args"], listed["args"]):
        assert shown["binary"] == str(run_file)                # the file that runs, exact
        assert shown["args"] == ["--token", TOKEN]              # what runs, in full (B2)
        assert shown["env"].startswith("API_KEY=") and SECRET not in shown["env"]
    ident = card["target_identity"]
    assert ident["run_file_arg"] == "binary"
    assert ident["sha256"] == hashlib.sha256(b"MZ helper").hexdigest()
    assert card["target_name"] == policy.card_basename(str(run_file))   # its own cleaning
    # The approved call ran with the arguments the model wrote.
    assert out["executed"] and host.calls == [(ap.EXEC, raw)]
    # The log holds it redacted, run file included (the log is no consent screen).
    assert SECRET not in _flat(s.investigation_log[-1]) and TOKEN not in _flat(s.investigation_log)


def test_the_card_without_a_declared_run_file_redacts_every_other_leaf(env):
    s = Session("cccc11112222", "card")
    shown = agent.approval_card_args({"name": f"token={SECRET}", "n": 2}, s, None)
    assert shown == {"name": "token=[REDACTED]", "n": 2}
    # The declared run file is what the operator approves running: exact, whatever its type.
    raw = {"binary": [f"password={SECRET}"], "name": f"token={SECRET}"}
    shown = agent.approval_card_args(raw, s, {"run_file_arg": "binary"})
    assert shown == {"binary": raw["binary"], "name": "token=[REDACTED]"}


# --------------------------------------------------------------------------- 2b. executing payloads
# Security review B2: redaction masks from a secret to the end of its value (the rest of the
# line, a quoted string, a PEM block's following lines). On the card that hid what would run:
# "--secret: [REDACTED]" was shown, "/install /quiet --wipe-db" ran. The executing payloads are
# shown exactly as they run.
PEM_HEAD = "-----BEGIN RSA PRIVATE" " KEY-----"
PAYLOADS = {
    "a secret's tail": ("args", "--config=prod.ini --secret: x /install /quiet --wipe-db"),
    "a password then a command": ("command", "-p password;StartRun"),
    "a quoted password": ("command", 'login password="x; StartRun" && del /q *'),
    "a PEM block and the lines after it": ("script", PEM_HEAD + "\nMIIEowIBAAKCAQEAx7\n"
                                           "StartRun()\nwipe()"),
    "an argument list": ("args", ["tool.exe", "--secret: x", "/install", "--wipe-db"]),
}


def _ask(s, host, tool, raw):
    """Run a gated call to its card with the session's own request_approval; deny it."""
    async def scenario():
        task = asyncio.ensure_future(agent._gated_mcp_call(s, host, ap.Registry(host), tool, raw))
        for _ in range(2000):
            if s.pending_info or task.done():
                break
            await asyncio.sleep(0.001)
        if task.done():
            return await task, None, None
        (aid, info), = list(s.pending_info.items())
        view = s.pending_view()
        assert s.resolve_approval(aid, False)
        return await task, dict(info), view

    return asyncio.run(scenario())


@pytest.mark.parametrize("case", sorted(PAYLOADS))
def test_the_card_shows_the_executing_payload_in_full(env, case):
    key, payload = PAYLOADS[case]
    s = _session(env)
    host = ap.Host()
    raw = {"target": s.target_path, key: payload, "env": f"API_KEY={SECRET}"}
    out, info, view = _ask(s, host, "frida__trace_sinks", raw)
    assert out.get("denied") and host.calls == []
    card = next(e for e in _drain(s) if e["kind"] == "awaiting_approval")
    for shown in (card["args"], info["args"], view["approvals"][0]["args"]):
        assert shown[key] == payload                           # every character that would run
        assert shown["target"] == s.target_path                # the declared run file
        assert shown["env"].startswith("API_KEY=") and SECRET not in shown["env"]
    # The SPA's "long command" warning counts the card's text, which is now the raw text.
    text = payload if isinstance(payload, str) else json.dumps(payload)
    shown_text = card["args"][key] if isinstance(payload, str) else json.dumps(card["args"][key])
    assert len(shown_text) == len(text)


def test_the_payload_keys_are_the_spas():
    import re
    from pathlib import Path

    js = (Path(agent.__file__).parent / "web" / "app.js").read_text(encoding="utf-8")
    block = js[js.index("const APPROVAL_PAYLOAD_KEYS"):]
    block = block[:block.index("];") + 2]
    spa = set(re.findall(r'\["([a-z_]+)",', block))
    assert spa == set(agent.APPROVAL_PAYLOAD_KEYS)
    # approvalCommand's own keys are among them.
    assert {"command", "cmd"} <= spa


# Security review follow-up: arguments that execute or write, under names the list did not have.
# fuzz's `args_template` ("--password=x --wipe @@") was shown as "--password=[REDACTED]", hiding
# the trailing arguments; x64dbg's MemoryWrite `data` and RegisterSet `value` the same. The
# manifests declare them (`payload_args`); `args_template` is on the name list too.
DECLARED_PAYLOADS = {
    "fuzz__triage_crash": ("args_template", f"--password={SECRET} --wipe-db @@"),
    "fuzz__dedup_crashes": ("args_template", f"-k token={SECRET} --exec /bin/sh @@"),
    "x64dbg__MemoryWrite": ("data", f"password={SECRET} 90909090CC"),
    "x64dbg__RegisterSet": ("value", f"secret: {SECRET} 0x41414141"),
}


def test_the_manifests_declare_the_executing_arguments():
    assert policy.resolve_risk("fuzz__triage_crash")["payload_args"] == ["args_template"]
    assert policy.resolve_risk("fuzz__dedup_crashes")["payload_args"] == ["args_template"]
    assert policy.resolve_risk("x64dbg__MemoryWrite")["payload_args"] == ["data"]
    assert policy.resolve_risk("x64dbg__RegisterSet")["payload_args"] == ["value"]
    assert agent.declared_payload_args("x64dbg__MemoryWrite") == ["data"]
    # Already a payload by name: not repeated as a declaration.
    assert agent.declared_payload_args("fuzz__triage_crash") == []
    assert agent.declared_payload_args("ghidra__decompile_function") == []


@pytest.mark.parametrize("tool", sorted(DECLARED_PAYLOADS))
def test_the_card_shows_a_declared_executing_argument_in_full(env, tool):
    key, payload = DECLARED_PAYLOADS[tool]
    s = _session(env)
    host = ap.Host(names=(tool,))
    props = {k: {} for k in (key, "binary", "crash_file", "crashes_dir", "addr", "register",
                             "name")}
    host.tools[tool].schema = {"type": "object", "properties": props}
    raw = {key: payload, "name": f"token={SECRET}"}
    if tool.startswith("fuzz__"):
        raw["binary"] = s.target_path
    out, info, view = _ask(s, host, tool, raw)
    assert out.get("denied") and host.calls == [], out
    card = next(e for e in _drain(s) if e["kind"] == "awaiting_approval")
    for shown in (card["args"], info["args"], view["approvals"][0]["args"]):
        assert shown[key] == payload                           # every character that would run
        assert shown["name"].startswith("token=[REDACTED") and SECRET not in shown["name"]
    declared = agent.declared_payload_args(tool)
    assert card.get("payload_keys", []) == declared
    assert view["approvals"][0].get("payload_keys", []) == declared


def test_a_generic_name_is_a_payload_only_for_the_tool_that_declares_it(env):
    s = Session("dddd11112222", "card")
    raw = {"value": f"password={SECRET} tail", "args_template": f"--password={SECRET} --wipe @@"}
    shown = agent.approval_card_args(raw, s, None)
    assert shown["value"].startswith("password=[REDACTED")    # no declaration: redacted
    assert SECRET not in shown["value"]
    assert shown["args_template"] == raw["args_template"]     # on the name list
    shown = agent.approval_card_args(raw, s, None, payload_keys=["value"])
    assert shown == raw


def test_every_declared_payload_names_a_parameter_of_its_server_tool():
    import ast as _ast
    from pathlib import Path

    root = Path(agent.__file__).resolve().parent.parent
    checked = 0
    for mpath in sorted((root / "reforge" / "manifests").glob("*.json")):
        manifest = json.loads(mpath.read_text(encoding="utf-8"))
        tools = [t for t in manifest.get("tools", []) if t.get("payload_args")]
        if not tools:
            continue
        server = manifest["server"]
        source = next(c for c in (root / "servers" / f"{server}_mcp.py",
                                  root / "servers" / f"{server}.py") if c.is_file())
        funcs = {f.name: f for f in _ast.walk(_ast.parse(source.read_text(encoding="utf-8")))
                 if isinstance(f, (_ast.FunctionDef, _ast.AsyncFunctionDef))}
        for tool in tools:
            params = {a.arg for a in funcs[tool["name"]].args.args
                      + funcs[tool["name"]].args.kwonlyargs}
            for key in tool["payload_args"]:
                assert key in params, (server, tool["name"], key)
                checked += 1
    assert checked >= 4


def test_the_spa_gives_a_declared_payload_its_own_row():
    import shutil
    import subprocess

    import test_content_logs_scope_and_approvals as H

    if shutil.which("node") is None:
        pytest.skip("node is not installed")
    prelude = "\n".join([H._js_const("const APPROVAL_COMMAND_LONG"),
                         H._js_function("approvalCommand"),
                         H._js_const("const APPROVAL_PAYLOAD_KEYS"),
                         H._js_function("approvalPayloads")])
    script = prelude + """
const out = {
  mem: approvalPayloads("x64dbg__MemoryWrite", {addr: "0x1000", data: "9090CC"}, ["data"]),
  reg: approvalPayloads("x64dbg__RegisterSet", {register: "rip", value: "0x41"}, ["value"]),
  undeclared: approvalPayloads("x64dbg__RegisterSet", {register: "rip", value: "0x41"}),
  fuzz: approvalPayloads("fuzz__triage_crash", {binary: "a", args_template: "-x @@"}),
};
process.stdout.write(JSON.stringify(out));
"""
    res = subprocess.run([shutil.which("node"), "-e", script], capture_output=True, text=True,
                         timeout=30)
    assert res.returncode == 0, res.stderr
    out = json.loads(res.stdout)
    assert out["mem"] == [{"label": "Data", "text": "9090CC", "long": False}]
    assert out["reg"] == [{"label": "Value", "text": "0x41", "long": False}]
    assert out["undeclared"] == []
    assert out["fuzz"] == [{"label": "Arguments", "text": "-x @@", "long": False}]


# --------------------------------------------------------------------------- H3: fail closed
@pytest.mark.parametrize("broken", ["approval_card_args", "redacted_args"])
def test_a_card_that_cannot_be_redacted_is_never_shown_and_the_call_never_runs(env, monkeypatch,
                                                                                broken):
    s = _session(env)
    host = ap.Host()
    asked = []

    async def ask(*a, **k):
        asked.append(a)
        return True

    s.request_approval = ask

    def boom(*a, **k):
        raise RuntimeError("redaction failed")

    monkeypatch.setattr(agent, broken, boom)
    raw = {"target": s.target_path, "command": f"run --password {SECRET}"}
    out = asyncio.run(agent._gated_mcp_call(s, host, ap.Registry(host), "frida__trace_sinks", raw))
    assert out["is_error"] and not out["executed"] and out.get("card_redaction")
    assert out["content"] == agent.CARD_REDACTION_REFUSAL
    assert asked == [] and host.calls == []
    events = _drain(s)
    assert not any(e["kind"] == "awaiting_approval" for e in events)
    result = next(e for e in events if e["kind"] == "tool_result")
    assert result["is_error"] and result["text"] == agent.CARD_REDACTION_REFUSAL
    assert SECRET not in _flat(events)
    entry = s.investigation_log[-1]
    assert entry["refused"] == "card_redaction" and entry["approved"] is None
    assert SECRET not in _flat(entry)


# --------------------------------------------------------------------------- H2: redacted once
def test_a_gated_call_redacts_its_arguments_once(env, monkeypatch):
    calls = []
    real = agent.redacted_args

    def counting(value, session=None, _depth=0):
        if _depth == 0:
            calls.append(1)
        return real(value, session, _depth)

    monkeypatch.setattr(agent, "redacted_args", counting)
    s = _session(env)
    host = ap.Host()
    out, info, _view = _ask(s, host, "frida__trace_sinks",
                            {"target": s.target_path, "env": f"API_KEY={SECRET}"})
    assert out.get("denied") and info is not None
    assert len(calls) == 1                     # the tool card, the card and the log share it
    calls.clear()

    async def yes(*a, **k):
        return True

    s.request_approval = yes
    asyncio.run(agent._gated_mcp_call(s, host, ap.Registry(host), ap.READ, {"name": "main"}))
    assert len(calls) == 1                     # the tool card and the log entry share it
    assert s.investigation_log[-1]["args"] == {"name": "main"}


# --------------------------------------------------------------------------- 3. one look-alike table
def test_redaction_reads_the_shared_look_alike_table():
    assert redact._CONFUSABLE is textfold.CONFUSABLE


@pytest.mark.parametrize("key", [
    "pаss",                    # Cyrillic a
    "е_pass",                  # Cyrillic e, a key that ends in pass
    "pаsswоrd",           # Cyrillic a and o
    "тoken",                   # Cyrillic te
    "ᎢOKEN",                   # Cherokee I, read as T (new with the shared table)
    "ᎪPI_KEY",                 # Cherokee GO, read as A (new)
    "tokeո",                   # Armenian vo, read as n (new)
    "ՍSER_ᎢOKEN",         # Armenian and Cherokee in one key (new)
])
def test_a_key_spelled_with_look_alikes_is_still_a_key(key):
    for profile in ("ingest", "outbound"):
        out = redact.redact(f"{key}={SECRET}", profile=profile)
        assert SECRET not in out, (profile, key, out)


# --------------------------------------------------------------------------- 5. the agent pill
def test_a_direct_team_turn_leaves_the_project_in_team_mode(env, monkeypatch):
    monkeypatch.setattr(config, "AGENT_MODE", "single")
    s = _session(env)
    host = ap.Host()
    llm = ap.Scripted([TurnResult(text="Nothing to delegate yet.")])
    monkeypatch.setattr(agent, "get_llm", lambda route=None: llm)
    assert team.effective_mode(s) == "single"
    asyncio.run(agent.run_turn(s, host=host, registry=ap.Registry(host), user_text="Assess",
                               agent_mode="team"))
    assert s.agent_mode == "team" and team.effective_mode(s) == "team"
    assert Session.from_dict(s.to_dict()).agent_mode == "team"    # kept with the project
    # A turn that names no mode keeps the project's.
    llm.steps = [TurnResult(text="Again.")]
    asyncio.run(agent.run_turn(s, host=host, registry=ap.Registry(host), user_text="Go on"))
    assert s.agent_mode == "team"
    # An unknown value is not stored.
    asyncio.run(agent.run_turn(s, host=host, registry=ap.Registry(host), user_text="Go on",
                               agent_mode="swarm"))
    assert s.agent_mode == "team"


def test_the_project_payload_says_team_after_a_direct_team_turn(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from reforge import server

    monkeypatch.setattr(config, "WORKSPACE_DIR", tmp_path)
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    monkeypatch.setattr(config, "AGENT_MODE", "single")
    monkeypatch.setattr(agent, "llm_first_active", lambda: False)
    llm = ap.Scripted([TurnResult(text="Done.")])
    monkeypatch.setattr(agent, "get_llm", lambda route=None: llm)
    with TestClient(server.app) as api:
        api.headers.update({"X-Reforge-Token": config.AUTH_TOKEN})
        pid = api.post("/api/projects", json={"name": "direct"}).json()["id"]
        s = server.store.get(pid)
        assert api.get(f"/api/projects/{pid}").json()["agent_mode"] == "single"
        host = ap.Host()
        asyncio.run(agent.run_turn(s, host=host, registry=ap.Registry(host), user_text="Assess",
                                   agent_mode="team"))
        body = api.get(f"/api/projects/{pid}").json()
    assert (body["agent_mode"], body["agent_mode_source"]) == ("team", "project")
