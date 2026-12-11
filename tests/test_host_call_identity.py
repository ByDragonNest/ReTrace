"""W25-4 follow-ups 1 and 2: confinement inside the fuzz and frida servers, and the approved file's
identity passed with the call.

* Follow-up 1: a bundled server started by ReTrace's host gets RETRACE_ALLOWED_ROOTS (the
  workspace and external_roots, resolved). Its presence makes the server host-launched: those are
  then its only roots (not REFORGE_TARGET_ROOTS, not its own reading of reforge), an empty value
  means no root at all, and a path the call would use inside the workspace must be inside the
  calling project's directory (the host's per-call record).
* Follow-up 2: the host sends, as the request's `_meta` (never as an argument), the run file's
  path and the SHA-256 the approval card showed. The server hashes the file again right before
  running it and refuses on any difference; host-launched, a run without the record is refused.

Nothing is executed: process launch is a recorder, frida is a fake, every binary is synthetic.
The only process started is a stub MCP server (Python) that echoes the `_meta` it received.
"""
from __future__ import annotations

import asyncio
import hashlib
import importlib.util
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from mcp.shared.memory import create_connected_server_and_client_session

from reforge import agent, config, mcp_host, mcp_manifest, policy, workspace
from reforge.session import Session

ROOT = Path(__file__).resolve().parent.parent
SERVERS = ROOT / "servers"
KEY = mcp_host.CALL_META_KEY


def _load(filename: str, name: str):
    sys.path.insert(0, str(SERVERS))
    spec = importlib.util.spec_from_file_location(name, str(SERVERS / filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _sha(path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


async def _call(module, tool: str, args: dict, meta=None):
    """A real MCP round trip, in process, with `meta` as the request's `_meta`."""
    async with create_connected_server_and_client_session(module.mcp._mcp_server) as client:
        return await client.call_tool(tool, args, meta=meta)


def _text(result) -> str:
    return result.content[0].text if result.content else ""


def _record(binary=None, *, sha=None, workspace_dir=None, project_dir=None, target=None):
    rec = {"v": 1}
    if workspace_dir:
        rec["workspace"] = str(workspace_dir)
    if project_dir:
        rec["project_dir"] = str(project_dir)
    if target:
        rec["target"] = str(target)
    if binary is not None:
        rec["run_file"] = {"path": os.path.realpath(binary), "sha256": sha or _sha(binary)}
    return {KEY: rec}


# --------------------------------------------------------------------------- fixtures
@pytest.fixture()
def layout(tmp_path):
    """A workspace with this project's directory and another project's, each with a synthetic,
    never executed native binary and a crash input."""
    ws = tmp_path / "ws"
    own, other = ws / "aaaa11112222", ws / "bbbb33334444"
    for d in (own, other):
        d.mkdir(parents=True)
        (d / "parser").write_bytes(b"\x7fELF synthetic, never executed")
        (d / "crash.bin").write_bytes(b"A" * 8)
    return SimpleNamespace(ws=ws, own=own, other=other, binary=own / "parser",
                           crash=own / "crash.bin")


@pytest.fixture()
def fuzz(monkeypatch, layout):
    """fuzz_mcp in process, host-launched with the workspace as its only root; `_run` records."""
    module = _load("fuzz_mcp.py", "fuzz_srv_hostcall")
    ran = []

    def record(cmd, timeout=0, stdin_data=None):
        ran.append(list(cmd))
        return {"ok": True, "out": "", "err": "", "rc": 0}

    monkeypatch.setattr(module, "_run", record)
    monkeypatch.setattr(module, "_tool", lambda name: None)
    monkeypatch.setattr(module, "_retrace_roots", lambda: [])
    monkeypatch.delenv(module.TARGET_ROOTS_ENV, raising=False)
    monkeypatch.setenv(module.HOST_ROOTS_ENV, str(layout.ws))
    module.ran = ran
    return module


def _triage(fuzz, layout, meta, binary=None, crash=None):
    args = {"binary": str(binary or layout.binary), "crash_file": str(crash or layout.crash)}
    return asyncio.run(_call(fuzz, "triage_crash", args, meta))


# --------------------------------------------------------------------------- follow-up 1: roots
def test_host_launched_the_hosts_roots_are_the_only_roots(fuzz, layout, tmp_path, monkeypatch):
    elsewhere = tmp_path / "standalone-root"
    elsewhere.mkdir()
    monkeypatch.setenv(fuzz.TARGET_ROOTS_ENV, str(elsewhere))
    monkeypatch.setattr(fuzz, "_retrace_roots", lambda: [str(elsewhere)])
    assert fuzz.host_launched()
    assert fuzz.target_roots() == [os.path.realpath(layout.ws)]
    stray = elsewhere / "parser"
    stray.write_bytes(b"\x7fELF synthetic, never executed")
    res = _triage(fuzz, layout, _record(stray), binary=stray)
    assert res.isError and "outside the directories this server may use" in _text(res)
    assert "restart this server from the Servers panel" in _text(res)
    assert fuzz.TARGET_ROOTS_ENV not in _text(res), "standalone advice under the host"
    assert fuzz.ran == []


def test_an_empty_host_roots_value_is_no_root_at_all(fuzz, layout, monkeypatch):
    """The host could not compute its roots: fail closed, never the standalone sources."""
    monkeypatch.setenv(fuzz.HOST_ROOTS_ENV, "")
    monkeypatch.setattr(fuzz, "_retrace_roots", lambda: [str(layout.ws)])
    monkeypatch.setenv(fuzz.TARGET_ROOTS_ENV, str(layout.ws))
    assert fuzz.target_roots() == []
    res = _triage(fuzz, layout, _record(layout.binary))
    assert res.isError and "none configured" in _text(res)
    assert fuzz.ran == []


def test_standalone_the_documented_sources_still_apply(fuzz, layout, monkeypatch):
    monkeypatch.delenv(fuzz.HOST_ROOTS_ENV)
    monkeypatch.setenv(fuzz.TARGET_ROOTS_ENV, str(layout.own))
    assert not fuzz.host_launched()
    assert fuzz.target_roots() == [os.path.realpath(layout.own)]
    res = _triage(fuzz, layout, None)
    assert not res.isError, _text(res)
    assert fuzz.ran == [[os.path.realpath(layout.binary), os.path.realpath(layout.crash)]]


def test_a_crash_file_of_another_project_is_refused_by_the_server(fuzz, layout):
    meta = _record(layout.binary, workspace_dir=layout.ws, project_dir=layout.own)
    res = _triage(fuzz, layout, meta, crash=layout.other / "crash.bin")
    assert res.isError and "another project's workspace directory" in _text(res)
    assert fuzz.ran == []
    assert not _triage(fuzz, layout, meta).isError
    assert len(fuzz.ran) == 1


def test_a_crash_directory_of_another_project_is_refused_by_dedup(fuzz, layout):
    meta = _record(layout.binary, workspace_dir=layout.ws, project_dir=layout.own)
    args = {"binary": str(layout.binary), "crashes_dir": str(layout.other)}
    res = asyncio.run(_call(fuzz, "dedup_crashes", args, meta))
    assert res.isError and "another project's workspace directory" in _text(res)
    args["crashes_dir"] = str(layout.ws)
    res = asyncio.run(_call(fuzz, "dedup_crashes", args, meta))
    assert res.isError and "workspace itself" in _text(res)
    assert fuzz.ran == []


def test_a_record_without_a_project_lets_nothing_in_the_workspace_through(fuzz, layout):
    res = _triage(fuzz, layout, _record(layout.binary, workspace_dir=layout.ws))
    assert res.isError and "another project's" in _text(res)
    assert fuzz.ran == []


def test_the_target_the_operator_chose_in_another_project_may_run(fuzz, layout):
    """The host lets the project's own target through wherever it is (`_is_own_target`); the
    server does the same, for that one file only."""
    theirs = layout.other / "parser"
    meta = _record(theirs, workspace_dir=layout.ws, project_dir=layout.own, target=theirs)
    assert not _triage(fuzz, layout, meta, binary=theirs).isError
    res = _triage(fuzz, layout, meta, binary=theirs, crash=layout.other / "crash.bin")
    assert res.isError and "crash file" in _text(res)
    assert len(fuzz.ran) == 1


# --------------------------------------------------------------------------- follow-up 2: identity
def test_host_launched_a_run_without_the_hosts_record_is_refused(fuzz, layout):
    res = _triage(fuzz, layout, None)
    assert res.isError and "did not send the identity" in _text(res)
    res = asyncio.run(_call(fuzz, "dedup_crashes",
                            {"binary": str(layout.binary), "crashes_dir": str(layout.own)}, None))
    assert res.isError and "did not send the identity" in _text(res)
    assert fuzz.ran == []


def test_the_record_cannot_be_written_as_an_argument(fuzz, layout):
    """`_meta` is the request's, not the tool's: an argument named like it is ignored."""
    args = {"binary": str(layout.binary), "crash_file": str(layout.crash),
            KEY: _record(layout.binary)[KEY], "_meta": _record(layout.binary)}
    res = asyncio.run(_call(fuzz, "triage_crash", args, None))
    assert res.isError and "did not send the identity" in _text(res)
    assert fuzz.ran == []


def test_the_approved_file_runs(fuzz, layout):
    res = _triage(fuzz, layout, _record(layout.binary))
    assert not res.isError, _text(res)
    assert fuzz.ran == [[os.path.realpath(layout.binary), os.path.realpath(layout.crash)]]


def test_a_file_changed_after_the_approval_is_refused(fuzz, layout):
    meta = _record(layout.binary)                      # what the operator approved
    layout.binary.write_bytes(b"\x7fELF swapped in after the approval")
    res = _triage(fuzz, layout, meta)
    assert res.isError and "not the file the operator approved" in _text(res)
    assert "changed after the approval" in _text(res)
    res = asyncio.run(_call(fuzz, "dedup_crashes",
                            {"binary": str(layout.binary), "crashes_dir": str(layout.own)}, meta))
    assert res.isError and "not the file the operator approved" in _text(res)
    assert fuzz.ran == []


def test_an_identical_copy_elsewhere_is_not_the_approved_file(fuzz, layout):
    """Same bytes, another folder: what loads beside it (its DLLs) is not what was approved."""
    copy = layout.own / "sub"
    copy.mkdir()
    (copy / "parser").write_bytes(layout.binary.read_bytes())
    res = _triage(fuzz, layout, _record(layout.binary), binary=copy / "parser")
    assert res.isError and "not the file the operator approved" in _text(res)
    assert fuzz.ran == []


@pytest.mark.parametrize("bad", [{"path": "x"}, {"sha256": "0" * 64}, {"path": 1, "sha256": "z"},
                                 {"path": "x", "sha256": "A" * 63}])
def test_a_malformed_record_refuses(fuzz, layout, bad):
    res = _triage(fuzz, layout, {KEY: {"v": 1, "run_file": bad}})
    assert res.isError and "refused" in _text(res)
    assert fuzz.ran == []


def test_standalone_a_record_that_is_sent_is_still_checked(fuzz, layout, monkeypatch):
    monkeypatch.delenv(fuzz.HOST_ROOTS_ENV)
    monkeypatch.setenv(fuzz.TARGET_ROOTS_ENV, str(layout.ws))
    res = _triage(fuzz, layout, _record(layout.binary, sha="0" * 64))
    assert res.isError and "not the file the operator approved" in _text(res)
    assert fuzz.ran == []


def test_the_hash_is_of_the_file_that_was_checked(fuzz, layout, monkeypatch):
    """A file rewritten while it is hashed is refused, not compared."""
    real_sha = fuzz._sha

    def rewriting(path):
        digest = real_sha(path)
        Path(path).write_bytes(b"\x7fELF rewritten during the hash")
        return digest

    monkeypatch.setattr(fuzz, "_sha", rewriting)
    res = _triage(fuzz, layout, _record(layout.binary))
    assert res.isError and "changed while its SHA-256 was being checked" in _text(res)
    assert fuzz.ran == []


# --------------------------------------------------------------------------- frida
class FakeFrida:
    """Stands in for the frida module. Records spawn/attach/resume/kill; runs nothing."""

    def __init__(self, procs, on_spawn=None):
        self.procs = list(procs)
        self.on_spawn = on_spawn
        self.spawned, self.attached, self.killed, self.resumed = [], [], [], []

    def enumerate_processes(self, scope=None):
        return self.procs

    def spawn(self, argv):
        self.spawned.append(list(argv))
        if self.on_spawn:
            self.on_spawn(argv)
        self.procs = self.procs + [SimpleNamespace(pid=4242, name=os.path.basename(argv[0]),
                                                   parameters={"path": argv[0]})]
        return 4242

    def attach(self, pid):
        self.attached.append(pid)
        script = SimpleNamespace(on=lambda *a: None, load=lambda: None, unload=lambda: None)
        return SimpleNamespace(create_script=lambda src: script, detach=lambda: None)

    def resume(self, pid):
        self.resumed.append(pid)

    def kill(self, pid):
        self.killed.append(pid)


@pytest.fixture()
def frida(monkeypatch, layout, tmp_path):
    module = _load("frida_mcp.py", "frida_srv_hostcall")
    fuzz_mod = sys.modules["fuzz_mcp"]
    monkeypatch.setattr(fuzz_mod, "_retrace_roots", lambda: [])
    monkeypatch.delenv(fuzz_mod.TARGET_ROOTS_ENV, raising=False)
    monkeypatch.setenv(fuzz_mod.HOST_ROOTS_ENV, str(layout.ws))
    monkeypatch.setattr(module, "_PROC_EXE", str(tmp_path / "no-proc" / "{pid}"))
    fake = FakeFrida([SimpleNamespace(pid=100, name="parser",
                                      parameters={"path": str(layout.binary)}),
                      SimpleNamespace(pid=200, name="theirs",
                                      parameters={"path": str(layout.other / "parser")})])
    monkeypatch.setattr(module, "_frida", lambda: (fake, None))
    module.fake = fake
    return module


def _trace(frida, target, meta, spawn=True):
    return asyncio.run(_call(frida, "trace_sinks", {"target": str(target), "spawn": spawn,
                                                    "duration": 0}, meta))


def test_frida_host_launched_spawns_nothing_without_the_record(frida, layout):
    res = _trace(frida, layout.binary, None)
    assert res.isError and "did not send the identity" in _text(res)
    assert frida.fake.spawned == []


def test_frida_spawns_the_approved_file(frida, layout):
    res = _trace(frida, layout.binary, _record(layout.binary))
    assert not res.isError, _text(res)
    assert frida.fake.spawned == [[os.path.realpath(layout.binary)]]
    assert _sha(layout.binary) in _text(res)


def test_frida_refuses_a_file_changed_after_the_approval_before_spawning(frida, layout):
    meta = _record(layout.binary)
    layout.binary.write_bytes(b"\x7fELF swapped in after the approval")
    res = _trace(frida, layout.binary, meta)
    assert res.isError and "not the file the operator approved" in _text(res)
    assert frida.fake.spawned == []


def test_frida_kills_a_spawn_whose_file_hash_is_not_the_approved_one(frida, layout, monkeypatch):
    """The second check, on the suspended process's file, before it is resumed: the hash the
    server took after the spawn must still be the approved one."""
    real_identity = frida._identity

    def other_hash(*a, **k):
        ident, why = real_identity(*a, **k)
        return dict(ident, sha256="f" * 64), why

    monkeypatch.setattr(frida, "_identity", other_hash)
    res = _trace(frida, layout.binary, _record(layout.binary))
    assert res.isError and "not the file the operator approved" in _text(res)
    assert frida.fake.killed == [4242] and frida.fake.resumed == [] and frida.fake.attached == []


def test_frida_kills_a_spawn_whose_file_was_swapped_during_the_spawn(frida, layout):
    frida.fake.on_spawn = lambda argv: Path(argv[0]).write_bytes(b"\x7fELF swapped mid-spawn")
    res = _trace(frida, layout.binary, _record(layout.binary))
    assert res.isError and "killed before it was resumed" in _text(res)
    assert frida.fake.killed == [4242] and frida.fake.resumed == []


def test_frida_attach_is_scoped_to_the_calling_project(frida, layout):
    meta = _record(workspace_dir=layout.ws, project_dir=layout.own)
    res = _trace(frida, "200", meta, spawn=False)
    assert res.isError and "another project's" in _text(res)
    assert frida.fake.attached == []
    res = _trace(frida, "100", meta, spawn=False)
    assert not res.isError, _text(res)
    assert frida.fake.attached == [100]


def test_frida_lists_only_the_calling_projects_processes(frida, layout):
    meta = _record(workspace_dir=layout.ws, project_dir=layout.own)
    res = asyncio.run(_call(frida, "frida_list_processes", {}, meta))
    assert not res.isError and "parser" in _text(res) and "theirs" not in _text(res)


# --------------------------------------------------------------------------- the host
def test_server_env_gives_a_bundled_server_the_hosts_roots(monkeypatch, tmp_path):
    ws, ext = tmp_path / "ws", tmp_path / "ext"
    ws.mkdir()
    ext.mkdir()
    monkeypatch.setattr(config, "WORKSPACE_DIR", ws)
    monkeypatch.setattr(config, "EXTERNAL_ROOTS", [str(ext)])
    bundled = {"command": "python", "args": ["servers/fuzz_mcp.py"],
               "env": {mcp_host.HOST_ROOTS_ENV: "/", "A": "1"}}
    env = mcp_host.server_env(bundled)
    assert env[mcp_host.HOST_ROOTS_ENV] == os.pathsep.join([str(ws.resolve()), str(ext.resolve())])
    assert env["A"] == "1", "the catalogue's env is kept; only the roots are the host's"
    third = {"command": "node", "args": [str(tmp_path / "their_server.py")],
             "env": {mcp_host.HOST_ROOTS_ENV: "/"}}
    assert mcp_host.HOST_ROOTS_ENV not in mcp_host.server_env(third)
    assert mcp_host.HOST_ROOTS_ENV not in mcp_host.server_env({})


def test_host_roots_fail_closed_to_an_empty_value(monkeypatch):
    def broken():
        raise OSError("no workspace")

    monkeypatch.setattr(workspace, "workspace_dir", broken)
    assert mcp_host.host_roots() == ""
    env = mcp_host.server_env({"command": "python", "args": ["servers/frida_mcp.py"]})
    assert env[mcp_host.HOST_ROOTS_ENV] == "", "present and empty: host-launched, no root"


def test_the_manifests_say_which_servers_get_the_record():
    reg = mcp_manifest.registry()
    assert reg.get("fuzz").runs_files() and reg.get("frida").runs_files()
    assert not reg.get("ghidra").runs_files()


ECHO = '''
import json, sys
from mcp.server.fastmcp import FastMCP
from mcp.server.lowlevel.server import request_ctx

mcp = FastMCP("echo")


@mcp.tool()
def echo(x: str = "") -> str:
    meta = request_ctx.get().meta
    return json.dumps((getattr(meta, "model_extra", None) or {}) if meta else None)


mcp.run()
'''


def test_the_host_sends_the_record_as_the_requests_meta_over_stdio(tmp_path):
    """A real stdio round trip: `CALL_META` set by the caller reaches the server as `_meta`,
    and a call made without it carries none."""
    script = tmp_path / "echo_server.py"
    script.write_text(ECHO, encoding="utf-8")
    host = mcp_host.MCPHost({"echo": {"command": sys.executable, "args": [str(script)]}})
    record = {KEY: {"v": 1, "run_file": {"path": "/x", "sha256": "0" * 64}}}

    async def scenario():
        await host.connect_all()
        try:
            assert "echo__echo" in host.tools, host.errors
            token = mcp_host.CALL_META.set(record)
            try:
                with_meta = await host.call("echo__echo", {"x": "1"})
            finally:
                mcp_host.CALL_META.reset(token)
            without = await host.call("echo__echo", {"x": "2"})
            return with_meta, without
        finally:
            for conn in list(host._conns.values()):
                await conn.stop()

    with_meta, without = asyncio.run(scenario())
    assert json.loads(with_meta["text"]) == record, with_meta
    assert json.loads(without["text"]) in (None, {}), without


def test_an_sdk_without_the_meta_keyword_gets_the_same_request(monkeypatch):
    """mcp < 1.17 has no `meta=` on call_tool: the request is built by hand with `_meta`."""
    echo = _load_echo()

    async def scenario():
        async with create_connected_server_and_client_session(echo.mcp._mcp_server) as client:
            real = client.call_tool

            async def old_call_tool(name, arguments=None, read_timeout_seconds=None,
                                    progress_callback=None):
                return await real(name, arguments)

            client.call_tool = old_call_tool
            return await mcp_host._call_tool(client, "echo", {"x": "1"},
                                             {KEY: {"v": 1}})

    res = asyncio.run(scenario())
    assert json.loads(res.content[0].text) == {KEY: {"v": 1}}


def _load_echo():
    import types as _types

    module = _types.ModuleType("echo_inproc")
    exec(ECHO.replace("mcp.run()", ""), module.__dict__)
    return module


# --------------------------------------------------------------------------- the gate
PROPS = ("binary", "crash_file", "target", "spawn", "path", "name")


class RecordingHost:
    """Records each call with the `_meta` the gate set for it. Runs nothing."""

    def __init__(self, names):
        self.tools = {q: SimpleNamespace(risk_class="", schema={
            "type": "object", "properties": {k: {} for k in PROPS}}) for q in names}
        self.calls = []
        self._servers = {}

    async def call(self, qualified, args):
        self.calls.append((qualified, dict(args), mcp_host.CALL_META.get()))
        return {"is_error": False, "text": f"{qualified} output"}


class Registry:
    def __init__(self, host):
        self.host = host


@pytest.fixture()
def gate_env(monkeypatch, tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    monkeypatch.setattr(config, "WORKSPACE_DIR", ws)
    monkeypatch.setattr(config, "ALLOW_OUTSIDE_WORKSPACE", False)
    monkeypatch.setattr(config, "EXTERNAL_ROOTS", [])
    monkeypatch.setattr(config, "DEPLOYMENT_PROFILE", "workstation")
    monkeypatch.setattr(config, "ALLOW_UNISOLATED_EXECUTION", True)
    monkeypatch.setattr(config, "SAFETY_MODE", "assisted")
    return ws


def _session(ws, approvals, sid="aaaa11112222"):
    s = Session(sid, "hostcall")
    own = ws / sid
    own.mkdir(exist_ok=True)
    (own / "target.exe").write_bytes(b"MZ this project's binary")
    s.target_path = str(own / "target.exe")

    async def request_approval(tool, args, reason, **kw):
        approvals.append({"tool": tool, "args": dict(args), "reason": reason, **kw})
        return True

    s.request_approval = request_approval
    return s


def _gate(s, host, tool, args):
    return asyncio.run(agent._gated_mcp_call(s, host, Registry(host), tool, args))


def test_the_gate_sends_the_hash_the_operator_approved(gate_env):
    host, approvals = RecordingHost(["fuzz__triage_crash"]), []
    s = _session(gate_env, approvals)
    out = _gate(s, host, "fuzz__triage_crash", {"binary": s.target_path, "crash_file": "x"})
    assert out["executed"], out
    card = approvals[-1]["target_identity"]
    (_q, args, meta), = host.calls
    rec = meta[KEY]
    assert rec["run_file"] == {"path": str(Path(s.target_path).resolve()),
                               "sha256": card["sha256"]}
    assert rec["workspace"] == str(gate_env.resolve())
    assert rec["project_dir"] == str((gate_env / s.id).resolve())
    assert rec["target"] == os.path.realpath(s.target_path)
    assert KEY not in args and "_meta" not in args, "the record is never an argument"
    shown = json.dumps([approvals, s.investigation_log, out["content"]], default=str)
    assert KEY not in shown and card["sha256"] in json.dumps(approvals, default=str)


def test_the_gate_sends_no_record_to_a_server_that_runs_no_file(gate_env):
    host, approvals = RecordingHost(["ghidra__decompile_function"]), []
    s = _session(gate_env, approvals)
    assert _gate(s, host, "ghidra__decompile_function", {"name": "main"})["executed"]
    assert host.calls[0][2] is None


def test_an_attach_carries_the_scope_but_no_run_file(gate_env, monkeypatch):
    from reforge import binary_identity

    host, approvals = RecordingHost(["frida__trace_sinks"]), []
    s = _session(gate_env, approvals)
    monkeypatch.setattr(binary_identity, "process_image", lambda pid: s.target_path)
    assert _gate(s, host, "frida__trace_sinks", {"target": "4242", "spawn": False})["executed"]
    rec = host.calls[0][2][KEY]
    assert "run_file" not in rec and rec["project_dir"].endswith(s.id)


def test_a_call_with_no_card_or_a_file_too_large_for_it_is_hashed_now(gate_env):
    approvals = []
    s = _session(gate_env, approvals)
    want = _sha(s.target_path)
    args = {"binary": s.target_path}
    for approved in ({}, {"run_file": "known", "too_large": True, "size": 1 << 31},
                     {"run_file": "unreadable"}):
        rec = agent.host_call_meta(s, "fuzz__triage_crash", args, approved)[KEY]
        assert rec["run_file"]["sha256"] == want, approved


def test_a_run_file_outside_the_projects_roots_gets_no_identity(gate_env, tmp_path):
    approvals = []
    s = _session(gate_env, approvals)
    outside = tmp_path / "outside.exe"
    outside.write_bytes(b"MZ outside")
    rec = agent.host_call_meta(s, "fuzz__triage_crash", {"binary": str(outside)}, {})[KEY]
    assert "run_file" not in rec, "the server then refuses to run it"


def test_policy_still_declares_the_run_files_the_record_is_about():
    assert policy.resolve_risk("fuzz__triage_crash")["run_file_arg"] == "binary"
    assert policy.resolve_risk("frida__trace_sinks")["run_file_arg"] == "target"
