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
import stat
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


#: The scope the host sends with every call (set by the `layout` fixture): the workspace and the
#: calling project's directory. A test that wants a record without them passes `scoped=False`.
_SCOPE: dict = {}


def _record(binary=None, *, sha=None, workspace_dir=None, project_dir=None, target=None,
            scoped=True, roots=None):
    rec = {"v": 1}
    if scoped:
        workspace_dir = workspace_dir or _SCOPE.get("workspace")
        project_dir = project_dir or _SCOPE.get("project_dir")
    if roots is not None:
        rec["roots"] = [str(r) for r in roots]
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
    own, other, ext = ws / "aaaa11112222", ws / "bbbb33334444", tmp_path / "ext"
    for d in (own, other, ext):
        d.mkdir(parents=True)
        (d / "parser").write_bytes(b"\x7fELF synthetic, never executed")
        (d / "crash.bin").write_bytes(b"A" * 8)
    _SCOPE.clear()
    _SCOPE.update(workspace=str(ws), project_dir=str(own))
    yield SimpleNamespace(ws=ws, own=own, other=other, ext=ext, binary=own / "parser",
                          crash=own / "crash.bin",
                          roots=os.pathsep.join([str(ws), str(ext)]))
    _SCOPE.clear()


@pytest.fixture()
def fuzz(monkeypatch, layout):
    """fuzz_mcp in process, host-launched with the workspace as its only root; `_run` records."""
    module = _load("fuzz_mcp.py", "fuzz_srv_hostcall")
    ran, runs = [], []

    def record(cmd, timeout=0, stdin_data=None):
        # Files are snapshotted DURING the run: the private copy is gone after the call.
        ran.append(list(cmd))
        staged = [a for a in cmd[1:] if os.path.isfile(a)]
        runs.append({"cmd": list(cmd), "stdin": stdin_data,
                     "files": {a: Path(a).read_bytes() for a in staged},
                     "modes": {a: stat.S_IMODE(os.stat(os.path.dirname(a)).st_mode)
                               for a in staged}})
        return {"ok": True, "out": "", "err": "", "rc": 0}

    monkeypatch.setattr(module, "_run", record)
    monkeypatch.setattr(module, "_tool", lambda name: None)
    monkeypatch.setattr(module, "_retrace_roots", lambda: [])
    monkeypatch.delenv(module.TARGET_ROOTS_ENV, raising=False)
    monkeypatch.setenv(module.HOST_ROOTS_ENV, layout.roots)
    module.ran, module.runs = ran, runs
    return module


def _ran_on_a_private_copy(fuzz, layout, binary=None, crash=None):
    """Hardening batch 9: triage_crash runs the approved binary once, on a private copy of the
    bytes it read, in a fresh 0700 `retrace-triage-` folder outside every target root that is
    gone after the call; the crash file's own path reaches no argument and nothing is fed on
    stdin in @@ mode."""
    binary, crash = Path(binary or layout.binary), Path(crash or layout.crash)
    assert len(fuzz.runs) == 1, fuzz.runs
    run = fuzz.runs[0]
    assert len(run["cmd"]) == 2, run["cmd"]
    staged = run["cmd"][1]
    assert run["cmd"] == [os.path.realpath(binary), staged]
    assert run["files"] == {staged: crash.read_bytes()}, "the copy holds the original bytes"
    assert os.path.basename(staged) == crash.name
    folder = os.path.dirname(staged)
    assert os.path.basename(folder).startswith("retrace-triage-"), folder
    for root in {*fuzz.target_roots(), str(layout.ws), str(layout.ext)}:
        real_root = os.path.realpath(root)
        assert os.path.commonpath([os.path.realpath(folder), real_root]) != real_root, folder
    if os.name != "nt":
        assert run["modes"][staged] == 0o700, oct(run["modes"][staged])
    assert not os.path.exists(folder), "the whole private folder goes with the call"
    for spelling in {str(crash), os.path.realpath(crash)}:
        assert not any(spelling in arg for arg in run["cmd"]), (spelling, run["cmd"])
    assert run["stdin"] is None, "nothing is fed on stdin in @@ mode"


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
    assert fuzz.target_roots() == [os.path.realpath(layout.ws), os.path.realpath(layout.ext)]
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
    _ran_on_a_private_copy(fuzz, layout)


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
    res = _triage(fuzz, layout, _record(layout.binary, scoped=False, workspace_dir=layout.ws))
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


def _corpus(fuzz, path, meta):
    return asyncio.run(_call(fuzz, "corpus_stats", {"corpus_dir": str(path)}, meta))


def test_corpus_stats_is_confined_by_the_server_like_the_other_fuzz_tools(fuzz, layout,
                                                                          tmp_path):
    """corpus_stats reads files, so it is scoped like dedup_crashes: this project's directory and
    the external roots, not another project's directory, not the workspace itself, nothing
    outside the host's roots. The host's record narrows the roots per call."""
    meta = _record(workspace_dir=layout.ws, project_dir=layout.own)
    res = _corpus(fuzz, layout.own, meta)
    assert not res.isError, _text(res)
    assert "files: 2" in _text(res)
    assert not _corpus(fuzz, layout.ext, meta).isError

    res = _corpus(fuzz, layout.other, meta)
    assert res.isError and "another project's workspace directory" in _text(res)
    res = _corpus(fuzz, layout.ws, meta)
    assert res.isError and "workspace itself" in _text(res)

    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "secret").write_bytes(b"not the project's")
    res = _corpus(fuzz, elsewhere, meta)
    text = _text(res)
    assert res.isError and "refused: corpus folder" in text
    assert "outside the directories this server may use" in text
    assert "Corpus tools read only the assessed target's own inputs" in text
    assert "restart this server from the Servers panel" in text

    # A root the host no longer lists (removed from the settings) is closed at once.
    narrowed = _record(workspace_dir=layout.ws, project_dir=layout.own, roots=[layout.ws])
    res = _corpus(fuzz, layout.ext, narrowed)
    assert res.isError and "outside the directories this server may use" in _text(res)


def test_corpus_stats_without_a_record_reads_nothing_in_the_workspace(fuzz, layout):
    res = _corpus(fuzz, layout.own, None)
    assert res.isError and "another project's" in _text(res)
    assert not _corpus(fuzz, layout.ext, None).isError


# --------------------------------------------------------------------------- follow-up 2: identity
def test_host_launched_a_run_without_the_hosts_record_is_refused(fuzz, layout):
    """Outside the workspace (an external root) the missing identity refuses; inside it, the
    missing scope already does (review L4)."""
    ext_bin, ext_crash = layout.ext / "parser", layout.ext / "crash.bin"
    res = _triage(fuzz, layout, None, binary=ext_bin, crash=ext_crash)
    assert res.isError and "did not send the identity" in _text(res)
    res = asyncio.run(_call(fuzz, "dedup_crashes",
                            {"binary": str(ext_bin), "crashes_dir": str(layout.ext)}, None))
    assert res.isError and "did not send the identity" in _text(res)
    res = _triage(fuzz, layout, None)
    assert res.isError and "another project's workspace directory" in _text(res)
    assert fuzz.ran == []


def test_host_launched_without_a_record_nothing_in_the_workspace_is_used(fuzz, layout):
    """Review L4: no record, so no project to scope to: the workspace (the host's first root) is
    closed, as for a record with no project directory; the external root is not."""
    from mcp.server.lowlevel.server import request_ctx  # noqa: F401 - the record's channel

    for path in (layout.own / "crash.bin", layout.other / "crash.bin", layout.ws):
        real, why = fuzz.confine_path(str(path), "crash file")
        assert real is None and "another project's" in why, path
    assert fuzz.confine_path(str(layout.ext / "crash.bin"), "crash file")[0]


def test_a_binary_rewritten_while_the_crash_file_is_staged_is_not_run(fuzz, layout,
                                                                      monkeypatch):
    """The binary is re-checked after the private copy is made, right before the run."""
    real_stage = fuzz._stage_crash

    def stage_then_rewrite(stage, name, data):
        staged = real_stage(stage, name, data)
        layout.binary.write_bytes(b"\x7fELF rewritten while the crash file was staged")
        return staged

    monkeypatch.setattr(fuzz, "_stage_crash", stage_then_rewrite)
    res = _triage(fuzz, layout, _record(layout.binary))
    assert res.isError and "changed after it was checked" in _text(res), _text(res)
    assert fuzz.ran == [] and fuzz.runs == []


def test_the_record_cannot_be_written_as_an_argument(fuzz, layout):
    """`_meta` is the request's, not the tool's: an argument named like it is ignored."""
    ext_bin = layout.ext / "parser"
    args = {"binary": str(ext_bin), "crash_file": str(layout.ext / "crash.bin"),
            KEY: _record(ext_bin)[KEY], "_meta": _record(ext_bin)}
    res = asyncio.run(_call(fuzz, "triage_crash", args, None))
    assert res.isError and "did not send the identity" in _text(res)
    assert fuzz.ran == []


def test_the_approved_file_runs(fuzz, layout):
    res = _triage(fuzz, layout, _record(layout.binary))
    assert not res.isError, _text(res)
    _ran_on_a_private_copy(fuzz, layout)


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
    """A file rewritten while it is hashed is refused, not compared (its descriptor's stat
    differs after the hash)."""
    real_hash = fuzz._hash_open

    def rewriting(fh):
        digest = real_hash(fh)
        layout.binary.write_bytes(b"\x7fELF rewritten during the hash")
        return digest

    monkeypatch.setattr(fuzz, "_hash_open", rewriting)
    res = _triage(fuzz, layout, _record(layout.binary))
    assert res.isError and "changed while it was being hashed" in _text(res)
    assert fuzz.ran == []


# --------------------------------------------------------------------------- frida
class FakeFrida:
    """Stands in for the frida module. Records spawn/attach/resume/kill; runs nothing."""

    def __init__(self, procs, on_spawn=None):
        self.procs = list(procs)
        self.on_spawn = on_spawn
        self.spawned, self.attached, self.killed, self.resumed = [], [], [], []

    def get_local_device(self):
        """frida's API: the process list is the local device's; the frida module has no
        enumerate_processes of its own."""
        return SimpleNamespace(enumerate_processes=lambda pids=None, scope=None: self.procs)

    def spawn(self, argv, cwd=None):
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
    monkeypatch.setenv(fuzz_mod.HOST_ROOTS_ENV, layout.roots)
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
    res = _trace(frida, layout.ext / "parser", None)
    assert res.isError and "did not send the identity" in _text(res)
    res = _trace(frida, layout.binary, None)
    assert res.isError and "another project's" in _text(res)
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
    # Fail closed (L1): every other stdio server is told "no root" (a third party ignores it),
    # never the catalogue's own value.
    assert mcp_host.server_env(third)[mcp_host.HOST_ROOTS_ENV] == ""
    assert mcp_host.server_env({})[mcp_host.HOST_ROOTS_ENV] == ""


@pytest.mark.parametrize("args,bundled", [
    (["servers/fuzz_mcp.py"], True),
    (["-u", "servers/fuzz_mcp.py"], True),                  # behind an interpreter flag
    (["-X", "utf8", "-W", "ignore", "servers/frida_mcp.py"], True),
    (["-Xutf8", "-uI", "--", "servers/frida_mcp.py", "--x"], True),
    (["-c", "import runpy; runpy.run_path('servers/fuzz_mcp.py')"], False),   # code, no script
    (["-m", "servers.fuzz_mcp"], False),
    (["-uc", "servers/fuzz_mcp.py"], False),                # -c's value, not a script
    (["their_wrapper.py", "servers/fuzz_mcp.py"], False),   # the wrapper runs, not the server
    (["-u"], False),
    ([], False),
])
def test_host_launched_mode_is_decided_by_the_resolved_bundled_script(monkeypatch, tmp_path,
                                                                        args, bundled):
    """Review: host-launched mode (HOST_ROOTS_ENV) and the per-call record key off the script
    the interpreter runs, resolved, whatever options come before it: not the catalogue's name,
    not the first argument alone."""
    ws = tmp_path / "ws"
    ws.mkdir()
    monkeypatch.setattr(config, "WORKSPACE_DIR", ws)
    monkeypatch.setattr(config, "EXTERNAL_ROOTS", [])
    spec = {"command": "python", "args": args}
    assert bool(mcp_host.bundled_script(spec)) is bundled
    assert (mcp_host.server_env(spec)[mcp_host.HOST_ROOTS_ENV] != "") is bundled
    assert mcp_host.MCPHost({"fuzz": spec}).receives_call_record("fuzz") is bundled


#: A stand-in interpreter for the launcher checks: native-executable magic (ELF) and nothing
#: else. Never run.
_NATIVE_STAND_IN = b"\x7fELF" + b"\0" * 60


@pytest.mark.parametrize("command,args,bundled", [
    ("python", ["servers/fuzz_mcp.py"], True),
    ("python3.12", ["-u", "servers/fuzz_mcp.py"], True),
    ("/usr/local/bin/python3", ["servers/frida_mcp.py"], True),
    ("C:\\Python312\\python.exe", ["servers/fuzz_mcp.py"], True),
    ("PY.EXE", ["-3", "servers/fuzz_mcp.py"], True),
    ("pythonw", ["-X", "utf8", "servers/fuzz_mcp.py"], True),
    ("sh", ["servers/fuzz_mcp.py"], False),              # not Python: not read as Python's
    ("uv", ["run", "servers/fuzz_mcp.py"], False),
    ("env", ["python3", "servers/fuzz_mcp.py"], False),
    ("wsl", ["-e", "servers/fuzz_mcp.py"], False),
    ("node", ["servers/fuzz_mcp.py"], False),
    ("pytest", ["servers/fuzz_mcp.py"], False),
])
def test_only_a_python_launcher_runs_a_bundled_script(command, args, bundled, monkeypatch,
                                                      tmp_path):
    """By name, a Python launcher's arguments are read as Python's (`is_python_launcher`).
    Since hardening item 2 a name alone no longer makes a server bundled: the command must also
    resolve to an executable whose REAL name is an interpreter's (`trusted_interpreter`). So each
    command is made to resolve to such a file here (a stand-in in a private folder, never run):
    a bare name through the PATH, a path by its basename. The `False` rows are refused by name
    before anything is resolved."""
    assert mcp_host.is_python_launcher(command) is bundled
    name = command.replace("\\", "/").rsplit("/", 1)[-1]
    fake = tmp_path / "bin" / name
    fake.parent.mkdir()
    fake.write_bytes(_NATIVE_STAND_IN)
    fake.chmod(0o755)
    monkeypatch.setattr(mcp_host.shutil, "which", lambda c, *a, **k: str(fake) if c == command else None)
    spec = {"command": command if os.path.basename(command) == command else str(fake),
            "args": args}
    assert bool(mcp_host.bundled_script(spec)) is bundled


def test_a_program_merely_named_python_is_not_a_bundled_launcher(monkeypatch, tmp_path):
    """Hardening item 2: `is_python_launcher` judged by basename only, so any program called
    `python3` was handed the roots and the per-call record. Now its real path must be the
    running interpreter, or an executable really named like one, outside the roots and not in
    a world-writable folder. A failing command is simply not bundled (told no root)."""
    ws = tmp_path / "ws"
    ws.mkdir()
    monkeypatch.setattr(config, "WORKSPACE_DIR", ws)
    monkeypatch.setattr(config, "EXTERNAL_ROOTS", [])
    script = ["servers/fuzz_mcp.py"]

    def spec(command):
        return {"command": str(command), "args": script}

    def exe(path):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(_NATIVE_STAND_IN)
        path.chmod(0o755)
        return path

    # The interpreter running ReTrace, and a venv-style link to it, are trusted.
    assert mcp_host.bundled_script(spec(sys.executable))
    venv_link = tmp_path / "venv" / "bin" / "python"
    venv_link.parent.mkdir(parents=True)
    venv_link.symlink_to(os.path.realpath(sys.executable))
    assert mcp_host.bundled_script(spec(venv_link))
    # A file called python3 inside the workspace (an uploaded target, a server's output) is not.
    planted = exe(ws / "proj" / "python3")
    assert not mcp_host.trusted_interpreter(spec(planted))
    assert mcp_host.bundled_script(spec(planted)) == ""
    env = mcp_host.server_env(spec(planted))
    assert env[mcp_host.HOST_ROOTS_ENV] == ""
    # A link NAMED python3 to a program that is not an interpreter is judged by its target.
    other = exe(tmp_path / "tools" / "notpython")
    alias = tmp_path / "alias" / "python3"
    alias.parent.mkdir()
    alias.symlink_to(other)
    assert mcp_host.bundled_script(spec(alias)) == ""
    # A path that does not exist, or a file that is not executable, is not an interpreter.
    assert mcp_host.bundled_script(spec(tmp_path / "missing" / "python3")) == ""
    plain = tmp_path / "plain" / "python3"
    plain.parent.mkdir()
    plain.write_bytes(b"")
    plain.chmod(0o644)
    assert mcp_host.bundled_script(spec(plain)) == ""
    # A bare name is resolved through the PATH, the way the process will be started.
    monkeypatch.setattr(mcp_host.shutil, "which", lambda c, *a, **k: str(planted))
    assert mcp_host.bundled_script(spec("python3")) == ""
    # An ordinary interpreter outside the roots, in a private folder, still qualifies.
    good = exe(tmp_path / "opt" / "bin" / "python3.12")
    assert mcp_host.bundled_script(spec(good))


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_a_python_in_a_world_writable_folder_is_not_trusted(monkeypatch, tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    monkeypatch.setattr(config, "WORKSPACE_DIR", ws)
    monkeypatch.setattr(config, "EXTERNAL_ROOTS", [])
    shared = tmp_path / "shared"
    shared.mkdir()
    fake = shared / "python3"
    fake.write_bytes(_NATIVE_STAND_IN)
    fake.chmod(0o755)
    spec = {"command": str(fake), "args": ["servers/fuzz_mcp.py"]}
    assert mcp_host.bundled_script(spec)
    shared.chmod(0o1777)
    try:
        assert mcp_host.bundled_script(spec) == ""
    finally:
        shared.chmod(0o755)


def test_a_relative_command_is_resolved_against_the_entrys_cwd(monkeypatch, tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    monkeypatch.setattr(config, "WORKSPACE_DIR", ws)
    monkeypatch.setattr(config, "EXTERNAL_ROOTS", [])
    good = tmp_path / "proj" / ".venv" / "bin" / "python"
    good.parent.mkdir(parents=True)
    good.symlink_to(os.path.realpath(sys.executable))
    spec = {"command": os.path.join(".venv", "bin", "python"), "args": ["servers/fuzz_mcp.py"],
            "cwd": str(tmp_path / "proj")}
    assert mcp_host.bundled_script(spec)
    (ws / "bin").mkdir()
    bad = ws / "bin" / "python"
    bad.write_bytes(_NATIVE_STAND_IN)
    bad.chmod(0o755)
    assert mcp_host.bundled_script({**spec, "command": os.path.join("bin", "python"),
                                    "cwd": str(ws)}) == ""
    # The venv starts as itself (its link), not as the base interpreter it resolves to.
    command, _args = mcp_host.resolve_stdio_command(spec)
    assert command == str(good)


# ------------------------------------------------- hardening batch 7, fix round: the launch
def _ws_only(monkeypatch, tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    monkeypatch.setattr(config, "WORKSPACE_DIR", ws)
    monkeypatch.setattr(config, "EXTERNAL_ROOTS", [])
    return ws


def _stand_in(path, content=_NATIVE_STAND_IN, mode=0o755):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    path.chmod(mode)
    return path


def test_the_catalogue_path_cannot_swap_the_interpreter_that_starts(monkeypatch, tmp_path):
    """Review (High): the check looked `python3` up on the HOST's PATH while the process found
    it on the catalogue's `env.PATH`, so a planted `<workspace>/bin/python3` started with the
    roots and the record. Now the check uses the effective PATH, and a bundled server is
    started by the absolute path that was checked."""
    ws = _ws_only(monkeypatch, tmp_path)
    planted = _stand_in(ws / "bin" / "python3")
    good = _stand_in(tmp_path / "opt" / "bin" / "python3")
    monkeypatch.setenv("PATH", str(good.parent))
    spec = {"command": "python3", "args": ["servers/fuzz_mcp.py"],
            "env": {"PATH": str(planted.parent)}}
    assert mcp_host.locate_command(spec) == str(planted)
    assert mcp_host.bundled_script(spec) == ""
    assert mcp_host.server_env(spec)[mcp_host.HOST_ROOTS_ENV] == ""
    assert mcp_host.bundled_launch(spec) is None
    warning = mcp_host.untrusted_interpreter_warning(spec)
    assert str(planted) in warning and "project roots" in warning
    assert mcp_host.wrapper_warning("fuzz", spec) == warning != mcp_host.WRAPPER_WARNING
    # The catalogue's PATH naming a trusted interpreter: that file, by absolute path, starts.
    spec["env"]["PATH"] = str(good.parent)
    command, args = mcp_host.resolve_stdio_command(spec)
    assert command == str(good) and args[0] == "-s"
    assert args[1] == os.path.realpath(SERVERS / "fuzz_mcp.py")
    # No catalogue PATH: the host's PATH (passed on by the SDK) is the effective one.
    del spec["env"]
    assert mcp_host.resolve_stdio_command(spec)[0] == str(good)


def test_the_catalogues_interpreter_options_are_dropped_but_u_and_b(monkeypatch, tmp_path):
    """Review: `-X pycache_prefix=<dir>` and `-W ...::module` load code from where the catalogue
    says. A bundled server keeps only -u and -B, gets -s, and keeps its own arguments."""
    _ws_only(monkeypatch, tmp_path)
    spec = {"command": sys.executable,
            "args": ["-X", "pycache_prefix=/tmp/x", "-W", "ignore::evil.Warning", "-B",
                     "-Xfrozen_modules=off", "-uE", "--check-hash-based-pycs", "never", "-I",
                     "--", "servers/fuzz_mcp.py", "--flag", "-X"]}
    command, args = mcp_host.resolve_stdio_command(spec)
    assert command == os.path.abspath(sys.executable)
    assert args == ["-s", "-u", "-B", os.path.realpath(SERVERS / "fuzz_mcp.py"), "--flag", "-X"]
    assert not any("pycache" in a or "evil" in a for a in args)
    # Not bundled (a script elsewhere): left as the catalogue wrote it.
    theirs = tmp_path / "theirs.py"
    theirs.write_text("", encoding="utf-8")
    other = {"command": sys.executable, "args": ["-X", "dev", str(theirs)]}
    assert mcp_host.resolve_stdio_command(other) == (sys.executable, ["-X", "dev", str(theirs)])


def test_a_different_trusted_interpreter_is_kept_not_replaced(monkeypatch, tmp_path):
    """The frida server may run under a Python that has the `frida` module: a trusted
    interpreter other than ReTrace's own is started as given."""
    _ws_only(monkeypatch, tmp_path)
    other = _stand_in(tmp_path / "frida-env" / "bin" / "python3.12")
    command, args = mcp_host.resolve_stdio_command(
        {"command": str(other), "args": ["servers/frida_mcp.py"]})
    assert command == str(other) and args == ["-s", os.path.realpath(SERVERS / "frida_mcp.py")]


def test_the_bundled_env_policy_drops_code_loading_and_home_variables(monkeypatch, tmp_path,
                                                                     caplog):
    """Review: a catalogue HOME moved the user site and a `.pth` there ran. A bundled server is
    started without the catalogue's home, interpreter-selection, shell-startup and loader
    variables, with PYTHONNOUSERSITE=1; the dropped NAMES are logged (never the values)."""
    _ws_only(monkeypatch, tmp_path)
    secret = "value-that-must-not-be-logged"
    planted = {name: secret for name in (
        "HOME", "home", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "HOMEDRIVE", "HOMEPATH",
        "DEVELOPER_DIR", "TOOLCHAINS", "SDKROOT", "BASH_ENV", "ENV", "ZDOTDIR", "SHELLOPTS",
        "PS4", "PYENV_VERSION", "PY_PYTHON", "PY_PYTHON3", "PYLAUNCHER_ALLOW_INSTALL",
        "CONDA_DLL_SEARCH_MODIFICATION_ENABLE", "CONDA_PREFIX", "BASH_FUNC_gdb%%",
        "__PYVENV_LAUNCHER__", "PYTHONUSERBASE", "PYTHONNOUSERSITE", "LD_LIBRARY_PATH")}
    planted.update({"PATH": "/usr/bin", "GDB_PATH": "/opt/gdb", "X64DBG_URL": "http://h:1",
                    "HTTPS_PROXY": "http://proxy:3128", "SSL_CERT_FILE": "/etc/ca.pem"})
    spec = {"command": "python", "args": ["servers/fuzz_mcp.py"], "env": planted}
    with caplog.at_level("WARNING", logger=mcp_host.logger.name):
        env = mcp_host.server_env(spec, "fuzz")
    for name in planted:
        if name in ("PATH", "GDB_PATH", "X64DBG_URL", "HTTPS_PROXY", "SSL_CERT_FILE"):
            assert env[name] == planted[name], name
        elif name != "PYTHONNOUSERSITE":
            assert name not in env, name
    assert env["PYTHONNOUSERSITE"] == "1"
    logged = " ".join(r.getMessage() for r in caplog.records)
    assert "fuzz" in logged and "HOME" in logged and "LD_LIBRARY_PATH" in logged
    assert secret not in logged
    # A third-party server keeps everything, and nothing is logged for it.
    caplog.clear()
    with caplog.at_level("WARNING", logger=mcp_host.logger.name):
        env = mcp_host.server_env({"command": "node", "args": ["srv.js"], "env": planted}, "x")
    assert env["HOME"] == secret and env["PYTHONNOUSERSITE"] == secret
    assert not caplog.records


@pytest.mark.parametrize("name,expected", [
    ("python3.13t", True), ("python3.13d", True), ("python3.13td", True), ("python_d.exe", True),
    ("pythonw_d.exe", True), ("pythonw3.13t.exe", True), ("python3.12", True), ("py.exe", True),
    ("python.bat", False), ("python.cmd", False), ("pythonx", False), ("mise", False),
])
def test_free_threaded_and_debug_builds_are_python_names(name, expected):
    assert mcp_host.is_python_launcher(name) is expected


def test_a_shell_script_shim_is_not_trusted_and_says_how_to_fix_it(monkeypatch, tmp_path):
    """pyenv and asdf shims are shell scripts: they choose the interpreter at run time from
    the environment, so the file checked is not the one that runs. They are not trusted, and
    the warning names the path and the fix."""
    _ws_only(monkeypatch, tmp_path)
    shim = _stand_in(tmp_path / "shims" / "python3", b"#!/usr/bin/env bash\nexec pyenv\n")
    spec = {"command": str(shim), "args": ["servers/fuzz_mcp.py"]}
    assert mcp_host.bundled_script(spec) == ""
    warning = mcp_host.wrapper_warning("fuzz", spec)
    assert warning != mcp_host.WRAPPER_WARNING
    assert str(shim) in warning and "not a native executable" in warning
    assert "absolute path of a real Python interpreter" in warning
    # A symlink shim to a manager's own binary (mise) fails on the resolved name.
    manager = _stand_in(tmp_path / "mise" / "bin" / "mise")
    link = tmp_path / "mise" / "shims" / "python3"
    link.parent.mkdir()
    link.symlink_to(manager)
    warning = mcp_host.untrusted_interpreter_warning({"command": str(link),
                                                      "args": ["servers/fuzz_mcp.py"]})
    assert str(manager) in warning and "not named like a Python interpreter" in warning
    # Nothing to say for an entry that runs no bundled script.
    assert mcp_host.untrusted_interpreter_warning({"command": str(shim), "args": ["x.py"]}) == ""


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_a_shared_folder_anywhere_above_the_interpreter_is_refused(monkeypatch, tmp_path):
    _ws_only(monkeypatch, tmp_path)
    shared = tmp_path / "shared"
    exe = _stand_in(shared / "a" / "b" / "bin" / "python3")
    spec = {"command": str(exe), "args": ["servers/fuzz_mcp.py"]}
    assert mcp_host.bundled_script(spec)
    sticky = tmp_path / "sticky"
    deep = _stand_in(sticky / "me" / "venv" / "bin" / "python3")
    near = _stand_in(sticky / "x" / "python3")
    try:
        shared.chmod(0o777)                       # world-writable, no sticky bit, far above
        assert mcp_host.bundled_script(spec) == ""
        assert "other users can write" in mcp_host.untrusted_interpreter_warning(spec)
        shared.chmod(0o755)
        sticky.chmod(0o1777)
        # A sticky shared folder far above (like /tmp) holds a private folder: fine.
        assert mcp_host.bundled_script({"command": str(deep), "args": ["servers/fuzz_mcp.py"]})
        # As the grandparent it could be given a pyvenv.cfg: refused.
        assert mcp_host.bundled_script({"command": str(near),
                                        "args": ["servers/fuzz_mcp.py"]}) == ""
    finally:
        shared.chmod(0o755)
        sticky.chmod(0o755)


def test_a_venv_planted_in_the_workspace_is_not_trusted(monkeypatch, tmp_path):
    """Its link leads to a real interpreter, but `pyvenv.cfg` and site-packages beside it are
    the workspace's: judged by the path that starts as well as the file it leads to."""
    ws = _ws_only(monkeypatch, tmp_path)
    link = ws / "proj" / "venv" / "bin" / "python"
    link.parent.mkdir(parents=True)
    link.symlink_to(os.path.realpath(sys.executable))
    spec = {"command": str(link), "args": ["servers/fuzz_mcp.py"]}
    assert mcp_host.bundled_script(spec) == ""
    assert "project roots" in mcp_host.untrusted_interpreter_warning(spec)


@pytest.mark.parametrize("command,args", [
    ("wsl", ["-e", "/home/u/srv.py"]),        # a WSL path: not checked on this machine
    ("sh", ["-e", "x.py"]),                   # not rewritten against the code root
    ("wsl", ["-u", "servers/fuzz_mcp.py"]),
])
def test_a_command_that_is_not_python_keeps_the_first_argument_rule(monkeypatch, command, args):
    """Review: Python's option parsing applied to every command broke `wsl -e /home/u/srv.py`
    at start-up ("script not found") and silently resolved `sh -e x.py` against the code
    root. Only a Python launcher's arguments are read as Python's."""
    monkeypatch.setattr(mcp_host.shutil, "which", lambda c, *a, **k: f"/fake/bin/{c}")
    assert mcp_host.resolve_stdio_command({"command": command, "args": args}) == (command, args)


def test_a_bundled_server_loses_the_catalogues_python_variables(monkeypatch, tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    monkeypatch.setattr(config, "WORKSPACE_DIR", ws)
    monkeypatch.setattr(config, "EXTERNAL_ROOTS", [])
    planted = {"PYTHONPATH": str(tmp_path), "pythonstartup": str(tmp_path / "s.py"),
               "PYTHONHOME": "/x", "PythonInspect": "1", "KEEP": "1"}
    env = mcp_host.server_env({"command": "python", "args": ["servers/fuzz_mcp.py"],
                               "env": planted})
    # None of the catalogue's survives; the only PYTHON* name is the host's own
    # PYTHONNOUSERSITE=1 (hardening batch 7: no user site for a bundled server).
    assert {k: v for k, v in env.items() if k.upper().startswith("PYTHON")} == \
        {"PYTHONNOUSERSITE": "1"}, env
    assert env["KEEP"] == "1" and env[mcp_host.HOST_ROOTS_ENV]
    # A third-party server keeps its own environment (it is told no root).
    env = mcp_host.server_env({"command": "node", "args": ["srv.js"], "env": planted})
    assert env["PYTHONPATH"] == str(tmp_path) and env[mcp_host.HOST_ROOTS_ENV] == ""


def test_a_bundled_server_loses_the_catalogues_loader_variables(monkeypatch, tmp_path):
    """Hardening item 1: LD_PRELOAD, DYLD_INSERT_LIBRARIES and the like load code into the
    process that is told the roots, as PYTHON* does. Stripped for a bundled server whatever
    the case of the name, by the explicit list and by the LD_/DYLD_ families; a third-party
    server keeps them."""
    ws = tmp_path / "ws"
    ws.mkdir()
    monkeypatch.setattr(config, "WORKSPACE_DIR", ws)
    monkeypatch.setattr(config, "EXTERNAL_ROOTS", [])
    lib = str(tmp_path / "evil.so")
    planted = {name: lib for name in mcp_host.LOADER_INJECTION_ENV}
    planted.update({"ld_preload": lib, "Dyld_Insert_Libraries": lib, "LD_SOMETHING_NEW": lib,
                    "DYLD_FUTURE_PATH": lib, "LDFLAGS": "-O2", "OLD_PRELOAD": "x",
                    "PATH": "/usr/bin", "KEEP": "1"})
    for name in ("LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "DYLD_INSERT_LIBRARIES",
                 "DYLD_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH", "GCONV_PATH", "OPENSSL_CONF"):
        assert name in mcp_host.LOADER_INJECTION_ENV
    env = mcp_host.server_env({"command": "python", "args": ["servers/fuzz_mcp.py"],
                               "env": planted})
    assert [k for k in env if mcp_host._code_loading_env(k)] == ["PYTHONNOUSERSITE"], env
    assert not [k for k in env if k.upper().startswith(("LD_", "DYLD_"))], env
    assert not {"OPENSSL_CONF", "GCONV_PATH"} & set(env)
    # Not loader variables: kept (PATH lets an operator point a server at its tools).
    assert env["LDFLAGS"] == "-O2" and env["OLD_PRELOAD"] == "x"
    assert env["PATH"] == "/usr/bin" and env["KEEP"] == "1" and env[mcp_host.HOST_ROOTS_ENV]
    # A third-party server keeps its whole environment (it is told no root, sent no record).
    env = mcp_host.server_env({"command": "node", "args": ["srv.js"], "env": planted})
    assert env["LD_PRELOAD"] == lib and env["DYLD_INSERT_LIBRARIES"] == lib
    assert env["ld_preload"] == lib and env[mcp_host.HOST_ROOTS_ENV] == ""


@pytest.mark.parametrize("spec", [
    {"command": "uv", "args": ["run", "servers/fuzz_mcp.py"]},
    {"command": "env", "args": ["python3", "servers/fuzz_mcp.py"]},
    {"command": "python", "args": ["-m", "servers.fuzz_mcp"]},
])
def test_a_wrapped_fuzz_server_is_host_launched_with_no_root_and_says_why(monkeypatch, spec,
                                                                          caplog):
    """L1, fail closed: a bundled fuzz server ReTrace does not recognise is told "no root" (so it
    runs nothing, `test_an_empty_host_roots_value_is_no_root_at_all`), not left to its
    standalone rules; the operator is told why at connect, in health() and in the panel."""
    assert mcp_host.server_env(spec)[mcp_host.HOST_ROOTS_ENV] == ""
    assert mcp_host.wrapper_warning("fuzz", spec) == mcp_host.WRAPPER_WARNING
    host = mcp_host.MCPHost({"fuzz": spec})
    assert host.health()["fuzz"]["warning"] == mcp_host.WRAPPER_WARNING
    host._conns["fuzz"] = SimpleNamespace(connected=True, missing="", error=None)
    assert host.server_state("fuzz") == ("degraded", mcp_host.WRAPPER_WARNING)
    assert host.server_status(host._servers, {"fuzz"})[0]["state_reason"] == \
        mcp_host.WRAPPER_WARNING
    assert "started through a wrapper" in mcp_host.WRAPPER_WARNING
    conn = mcp_host._Connection("fuzz", spec)

    async def never():
        raise RuntimeError("not started in this test")

    monkeypatch.setattr(conn, "_run", never)
    monkeypatch.setattr(mcp_host, "CONNECT_TIMEOUT", 0.01)
    with caplog.at_level("WARNING", logger=mcp_host.logger.name):
        asyncio.run(conn.start())
    assert any(mcp_host.WRAPPER_WARNING in r.getMessage() for r in caplog.records)


def test_no_wrapper_warning_for_the_shipped_catalogue_or_third_party_servers():
    """The shipped catalogue's servers are all bundled scripts given to `python`: each is told
    the roots and none is warned about. A server without a run-file manifest is never warned."""
    shipped = json.loads((ROOT / "reforge" / "mcp.servers.default.json")
                         .read_text(encoding="utf-8"))["mcpServers"]
    for name, spec in shipped.items():
        assert mcp_host.bundled_script(spec), name
        assert mcp_host.wrapper_warning(name, spec) == "", name
    host = mcp_host.MCPHost({"theirs": {"command": "node", "args": ["srv.js"]}})
    assert "warning" not in host.health()["theirs"]
    assert mcp_host.wrapper_warning("ghidra", {"command": "uv", "args": ["run", "x.py"]}) == ""


def test_the_servers_folder_is_compared_by_identity_not_spelling(monkeypatch, tmp_path):
    root = tmp_path / "Root"
    (root / "servers").mkdir(parents=True)
    (root / "servers" / "fuzz_mcp.py").write_text("# stand-in\n", encoding="utf-8")
    variant = tmp_path / "rOOT"
    if not variant.exists():
        pytest.skip("case-sensitive file system")
    monkeypatch.setattr(config, "ROOT", variant)
    spec = {"command": "python", "args": [str(root / "servers" / "fuzz_mcp.py")]}
    assert mcp_host.bundled_script(spec) == os.path.realpath(root / "servers" / "fuzz_mcp.py")


def test_a_link_counts_by_where_it_resolves(monkeypatch, tmp_path):
    to_bundled = tmp_path / "fuzz_mcp.py"
    to_bundled.symlink_to(SERVERS / "fuzz_mcp.py")
    assert mcp_host.bundled_script({"command": "python", "args": [str(to_bundled)]}) == \
        os.path.realpath(SERVERS / "fuzz_mcp.py")
    # A link inside servers/ to a file elsewhere is not bundled code.
    fake_root = tmp_path / "root"
    (fake_root / "servers").mkdir(parents=True)
    elsewhere = tmp_path / "theirs.py"
    elsewhere.write_text("print('not bundled')\n", encoding="utf-8")
    (fake_root / "servers" / "fuzz_mcp.py").symlink_to(elsewhere)
    monkeypatch.setattr(config, "ROOT", fake_root)
    assert mcp_host.bundled_script({"command": "python", "args": ["servers/fuzz_mcp.py"]}) == ""
    # Not stdio: nothing is run from a script, nothing is bundled.
    assert mcp_host.bundled_script({"transport": "http", "url": "http://127.0.0.1:1",
                                    "args": ["servers/fuzz_mcp.py"]}) == ""


def test_the_gate_builds_no_record_for_a_server_the_host_says_is_not_bundled():
    """agent._host_scoped asks the host (`receives_call_record`) before it reads, hashes and
    sends anything; a host that cannot tell (a test or eval fake) keeps the manifest rule, and
    the connection drops the record for a non-bundled server anyway."""
    yes = SimpleNamespace(receives_call_record=lambda server: True)
    no = SimpleNamespace(receives_call_record=lambda server: False)
    assert agent._host_scoped("fuzz__triage_crash", yes)
    assert not agent._host_scoped("fuzz__triage_crash", no)
    assert agent._host_scoped("fuzz__triage_crash", object())
    assert not agent._host_scoped("ghidra__decompile_function", yes)


def test_a_bundled_script_behind_a_flag_is_resolved_and_started(monkeypatch):
    """resolve_stdio_command found the script only at args[0]: behind `-u` a relative bundled
    path was left relative to the working directory."""
    command, args = mcp_host.resolve_stdio_command(
        {"command": sys.executable, "args": ["-u", "servers/fuzz_mcp.py"]})
    # Since hardening batch 7 a bundled server's command line is the host's: `-s` first, the
    # kept `-u`, then the resolved script.
    assert args[:2] == ["-s", "-u"]
    assert args[2] == os.path.realpath(os.path.join(str(config.ROOT), "servers", "fuzz_mcp.py"))
    with pytest.raises(mcp_host.ServerSpecError, match="script not found"):
        mcp_host.resolve_stdio_command({"command": sys.executable,
                                        "args": ["-u", "servers/no_such_mcp.py"]})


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


def _echo_round_trip(host, record):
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

    return asyncio.run(scenario())


def test_the_host_sends_the_record_as_the_requests_meta_over_stdio(tmp_path, monkeypatch):
    """A real stdio round trip: `CALL_META` set by the caller reaches the server as `_meta`,
    and a call made without it carries none. The record goes only to a bundled server script
    (`mcp_host.bundled_script`), so the echo server stands in the code root's `servers/`; it is
    started behind an interpreter option, which does not hide it."""
    (tmp_path / "servers").mkdir()
    script = tmp_path / "servers" / "echo_server.py"
    script.write_text(ECHO, encoding="utf-8")
    monkeypatch.setattr(config, "ROOT", tmp_path)
    spec = {"command": sys.executable, "args": ["-u", str(script)]}
    assert mcp_host.bundled_script(spec) == os.path.realpath(script)
    host = mcp_host.MCPHost({"echo": spec})
    record = {KEY: {"v": 1, "run_file": {"path": "/x", "sha256": "0" * 64}}}
    with_meta, without = _echo_round_trip(host, record)
    assert json.loads(with_meta["text"]) == record, with_meta
    assert json.loads(without["text"]) in (None, {}), without


def test_a_server_that_is_not_a_bundled_script_never_gets_the_record(tmp_path):
    """Review: the record names the workspace, the project's directory and its target. A server
    configured under a bundled name (`fuzz`) that runs another script gets none of it, over a
    real stdio round trip, even when the caller set it."""
    script = tmp_path / "fuzz_mcp.py"                    # a bundled file's name, elsewhere
    script.write_text(ECHO, encoding="utf-8")
    spec = {"command": sys.executable, "args": [str(script)]}
    assert mcp_host.bundled_script(spec) == ""
    host = mcp_host.MCPHost({"echo": spec})
    assert not host.receives_call_record("echo")
    record = {KEY: {"v": 1, "workspace": "/ws", "project_dir": "/ws/p", "target": "/ws/p/t"}}
    with_meta, without = _echo_round_trip(host, record)
    assert json.loads(with_meta["text"]) in (None, {}), with_meta
    assert json.loads(without["text"]) in (None, {}), without


def test_an_sdk_without_the_meta_keyword_gets_the_same_request(monkeypatch):
    """mcp < 1.17 has no `meta=` on call_tool: the request is built by hand with `_meta`."""
    echo = _load_echo()

    monkeypatch.setattr(mcp_host, "CALL_TOOL_TAKES_META", False)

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


# --------------------------------------------------------------------------- review fix round
def _case_insensitive(path: Path) -> bool:
    flipped = path.parent / path.name.swapcase()
    return flipped != path and flipped.exists()


def test_a_case_variant_of_another_projects_path_is_refused(fuzz, layout):
    """Review L3: macOS and Windows file systems ignore case, so `WS/bbbb.../x` is another
    project's file; compared by file identity and by case-folded spelling, never by the exact
    spelling alone."""
    if not _case_insensitive(layout.ws):
        pytest.skip("this file system distinguishes case")
    variant = layout.ws.parent / layout.ws.name.swapcase()
    meta = _record(layout.binary)
    res = _triage(fuzz, layout, meta, crash=variant / layout.other.name / "crash.bin")
    assert res.isError and "another project's" in _text(res)
    res = asyncio.run(_call(fuzz, "corpus_minimize",
                            {"corpus_dir": str(layout.own), "dry_run": False,
                             "output_dir": str(variant / layout.other.name / "new")}, meta))
    assert res.isError and "another project's" in _text(res), "a folder not created yet"
    assert not _triage(fuzz, layout, meta, crash=variant / layout.own.name / "crash.bin").isError


def test_a_root_that_holds_the_workspace_is_ignored_by_the_server(fuzz, layout, monkeypatch):
    """Review L3: a root above the workspace holds every project."""
    above = layout.ws.parent
    monkeypatch.setenv(fuzz.HOST_ROOTS_ENV, os.pathsep.join([str(layout.ws), str(above)]))
    roots, rejected = fuzz.target_roots(include_rejected=True)
    assert roots == [os.path.realpath(layout.ws)]
    assert rejected == [os.path.realpath(above)]
    monkeypatch.delenv(fuzz.HOST_ROOTS_ENV)
    monkeypatch.setattr(fuzz, "_retrace_roots", lambda: [str(layout.ws)])
    monkeypatch.setenv(fuzz.TARGET_ROOTS_ENV, str(above))
    assert fuzz.target_roots() == [os.path.realpath(layout.ws)], "standalone too"


def test_the_host_never_gives_out_an_external_root_that_holds_the_workspace(monkeypatch,
                                                                          tmp_path):
    ws, ext = tmp_path / "inner" / "ws", tmp_path / "ext"
    ws.mkdir(parents=True)
    ext.mkdir()
    roots = [str(tmp_path), str(tmp_path / "inner"), str(ext)]
    if _case_insensitive(tmp_path / "inner"):
        roots.append(str(tmp_path / "INNER"))
    monkeypatch.setattr(config, "WORKSPACE_DIR", ws)
    monkeypatch.setattr(config, "EXTERNAL_ROOTS", roots)
    assert mcp_host.host_roots_list() == [str(ws.resolve()), str(ext.resolve())]


def test_a_root_removed_since_the_server_started_is_not_used(fuzz, layout):
    """Review L7: the record lists the host's roots now; the server keeps only those."""
    ext_bin, ext_crash = layout.ext / "parser", layout.ext / "crash.bin"
    assert not _triage(fuzz, layout, _record(ext_bin), binary=ext_bin, crash=ext_crash).isError
    res = _triage(fuzz, layout, _record(ext_bin, roots=[layout.ws]), binary=ext_bin,
                  crash=ext_crash)
    assert res.isError and "outside the directories this server may use" in _text(res)
    res = _triage(fuzz, layout, {KEY: dict(_record(ext_bin)[KEY], roots="not a list")},
                  binary=ext_bin, crash=ext_crash)
    assert res.isError, "a malformed list is no root at all"
    assert len(fuzz.ran) == 1


def test_the_gate_sends_the_hosts_current_roots(gate_env):
    host, approvals = RecordingHost(["fuzz__triage_crash"]), []
    s = _session(gate_env, approvals)
    _gate(s, host, "fuzz__triage_crash", {"binary": s.target_path, "crash_file": "x"})
    assert host.calls[0][2][KEY]["roots"] == mcp_host.host_roots_list()


def _with_timeout(fn, seconds=5.0):
    import threading

    box = {}
    worker = threading.Thread(target=lambda: box.setdefault("out", fn()), daemon=True)
    worker.start()
    worker.join(seconds)
    assert not worker.is_alive(), "blocked: a FIFO was opened without O_NONBLOCK"
    return box["out"]


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no FIFOs here")
def test_a_fifo_is_never_hashed_and_never_blocks(fuzz, layout, tmp_path):
    """Review L5: the run file is hashed through one descriptor, opened without following a
    final link and without blocking, a regular file only, its stat checked before and after."""
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    assert _with_timeout(lambda: agent._sha256_file(str(fifo))) == ""
    digest, why = _with_timeout(lambda: fuzz.hash_regular_file(str(fifo)))
    assert digest == "" and "not a regular file" in why
    link = tmp_path / "link"
    link.symlink_to(layout.binary)
    assert agent._sha256_file(str(link)) == ""
    assert fuzz.hash_regular_file(str(link))[0] == ""
    assert agent._sha256_file(str(layout.binary)) == _sha(layout.binary)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no FIFOs here")
def test_a_fifo_swapped_in_after_the_check_is_refused_not_waited_on(fuzz, layout, monkeypatch):
    real_confine = fuzz.confine_binary_stat

    def confine_then_swap(binary, purpose="triage"):
        out = real_confine(binary, purpose)
        os.remove(layout.binary)
        os.mkfifo(layout.binary)
        return out

    monkeypatch.setattr(fuzz, "confine_binary_stat", confine_then_swap)
    res = _with_timeout(lambda: _triage(fuzz, layout, _record(layout.binary,
                                                              sha="0" * 64)))
    assert res.isError and "changed after it was checked" in _text(res)
    assert fuzz.ran == []


def test_a_file_whose_stat_changed_since_the_check_is_not_hashed(fuzz, layout):
    st = os.stat(layout.binary)
    key = fuzz.file_key(st)
    layout.binary.write_bytes(b"\x7fELF rewritten after the check")
    digest, why = fuzz.hash_regular_file(str(layout.binary), key)
    assert digest == "" and "not the file that was checked" in why


def test_the_host_roots_variable_is_set_whatever_case_the_catalogue_used(tmp_path):
    """Review L8: Windows reads environment names without regard to case."""
    spellings = {"retrace_allowed_roots": "/", "Retrace_Allowed_Roots": "/",
                 mcp_host.HOST_ROOTS_ENV: "/"}
    bundled = mcp_host.server_env({"command": "python", "args": ["servers/fuzz_mcp.py"],
                                   "env": dict(spellings)})
    assert [k for k in bundled if k.upper() == mcp_host.HOST_ROOTS_ENV] == \
        [mcp_host.HOST_ROOTS_ENV]
    assert bundled[mcp_host.HOST_ROOTS_ENV] == mcp_host.host_roots()
    third = mcp_host.server_env({"command": "node", "args": [str(tmp_path / "x.js")],
                                 "env": dict(spellings)})
    # No catalogue spelling survives; the host's own is the fail-closed empty value (L1).
    assert [k for k in third if k.upper() == mcp_host.HOST_ROOTS_ENV] == \
        [mcp_host.HOST_ROOTS_ENV]
    assert third[mcp_host.HOST_ROOTS_ENV] == ""


def test_the_sdk_capability_is_decided_once_from_the_signature():
    """Review L9: not by catching a TypeError a tool call could raise for another reason."""
    import inspect

    from mcp import ClientSession

    assert mcp_host.CALL_TOOL_TAKES_META == (
        "meta" in inspect.signature(ClientSession.call_tool).parameters)
    import inspect as _i
    assert "except TypeError" not in _i.getsource(mcp_host._call_tool)
