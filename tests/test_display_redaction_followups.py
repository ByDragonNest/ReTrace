"""FU-C1 follow-ups: what the analyst is shown of a tool call, and where.

* The investigation log stores a call's arguments redacted (`Session.log_tool`), as the call's
  tool card shows them: the log is only read to show and export the call (Tool log, palette, raw
  export). The tool runs with the model's own arguments and the model's history keeps them. A
  project saved before this is served redacted by /toollog.
* An approval card (`awaiting_approval`, the project's pending list) shows the arguments
  redacted, except the declared run file, which stays exact beside the SHA-256 ReTrace read from
  it. The approved call runs with the raw arguments.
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
TOKEN = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEFghiJKLmnoPQRstuVWX"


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
    (entry,) = [e for e in s.investigation_log if e["tool"] == ap.READ]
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
        assert shown["args"][0] == "--token" and TOKEN not in _flat(shown["args"])
        assert shown["env"].startswith("API_KEY=") and SECRET not in shown["env"]
    ident = card["target_identity"]
    assert ident["run_file_arg"] == "binary"
    assert ident["sha256"] == hashlib.sha256(b"MZ helper").hexdigest()
    assert card["target_name"] == policy.card_basename(str(run_file))   # its own cleaning
    # The approved call ran with the arguments the model wrote.
    assert out["executed"] and host.calls == [(ap.EXEC, raw)]
    # The log holds it redacted, run file included (the log is no consent screen).
    assert SECRET not in _flat(s.investigation_log[-1]) and TOKEN not in _flat(s.investigation_log)


def test_the_card_without_a_declared_run_file_redacts_every_leaf(env):
    s = Session("cccc11112222", "card")
    shown = agent.approval_card_args({"name": f"token={SECRET}", "n": 2}, s, None)
    assert shown == {"name": "token=[REDACTED]", "n": 2}
    # A declared run file that is not text is redacted like any other value.
    shown = agent.approval_card_args({"binary": [f"password={SECRET}"]}, s,
                                     {"run_file_arg": "binary"})
    assert SECRET not in _flat(shown)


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
