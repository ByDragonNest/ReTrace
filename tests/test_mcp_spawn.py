"""Spawning a catalogue entry has to fail with a reason the operator can act on.

The catalogue ships `"command": "python"`. On a macOS or Linux box that usually means "not
found", and the resulting `FileNotFoundError: [Errno 2] No such file or directory` named neither
the command nor the fix - and took every bundled server down at once.
"""
from __future__ import annotations

import json
import logging
import os
import sys
import types
from pathlib import Path

import pytest

from reforge import mcp_host


def test_a_bare_python_that_is_not_on_the_path_resolves_to_this_interpreter(monkeypatch, tmp_path):
    script = tmp_path / "srv.py"; script.write_text("")
    monkeypatch.setattr(mcp_host.shutil, "which", lambda c: None)
    command, args = mcp_host.resolve_stdio_command({"command": "python", "args": [str(script)]})
    assert command == sys.executable and args == [str(script)]


def test_a_python_that_is_on_the_path_is_left_alone(monkeypatch, tmp_path):
    script = tmp_path / "srv.py"; script.write_text("")
    monkeypatch.setattr(mcp_host.shutil, "which", lambda c: "/usr/bin/python")
    command, _ = mcp_host.resolve_stdio_command({"command": "python", "args": [str(script)]})
    assert command == "python"


def test_an_absolute_interpreter_is_never_rewritten(tmp_path):
    script = tmp_path / "srv.py"; script.write_text("")
    command, _ = mcp_host.resolve_stdio_command({"command": sys.executable, "args": [str(script)]})
    assert command == sys.executable


def test_another_missing_command_is_refused_by_name(monkeypatch):
    monkeypatch.setattr(mcp_host.shutil, "which", lambda c: None)
    with pytest.raises(mcp_host.ServerSpecError, match="'node' is not on the PATH"):
        mcp_host.resolve_stdio_command({"command": "node", "args": ["x.js"]})


def test_the_placeholder_script_path_is_named_as_such():
    with pytest.raises(mcp_host.ServerSpecError, match="still the placeholder"):
        mcp_host.resolve_stdio_command({"command": sys.executable,
                                        "args": ["PATH/TO/GhidraMCP/bridge_mcp_ghidra.py"]})


def test_a_missing_script_is_reported_before_spawning(tmp_path):
    with pytest.raises(mcp_host.ServerSpecError, match="script not found"):
        mcp_host.resolve_stdio_command({"command": sys.executable, "args": [str(tmp_path / "gone.py")]})


def test_every_bundled_server_in_the_shipped_catalogue_resolves(monkeypatch):
    """With `python` absent from the PATH - the macOS/Linux case - every entry that points at a
    bundled server must still resolve. Since W2-10 Ghidra is bundled too: nothing is refused."""
    import json
    from pathlib import Path
    from reforge import config
    cat = json.loads(Path(config.__file__).with_name("mcp.servers.default.json").read_text())
    servers = cat.get("mcpServers", cat)
    monkeypatch.setattr(mcp_host.shutil, "which", lambda c: None)
    refused = {}
    for name, spec in servers.items():
        if spec.get("transport", "stdio") != "stdio":
            continue
        try:
            mcp_host.resolve_stdio_command(spec)
        except mcp_host.ServerSpecError as exc:
            refused[name] = str(exc)
    assert not refused, refused


def test_a_relative_script_path_is_resolved_against_the_code_root(monkeypatch, tmp_path):
    """W2-10: `servers/x.py` used to be checked against the working directory, so every
    bundled server was refused when ReTrace started anywhere but the repository root."""
    from reforge import config

    monkeypatch.chdir(tmp_path)
    (tmp_path / "servers").mkdir()
    (tmp_path / "servers" / "hardening_mcp.py").write_text("")   # a decoy in the cwd
    _, args = mcp_host.resolve_stdio_command({"command": sys.executable,
                                              "args": ["servers/hardening_mcp.py", "--x"]})
    assert args == [str(config.ROOT / "servers" / "hardening_mcp.py"), "--x"]


def test_a_missing_bundled_script_says_the_servers_need_a_checkout(monkeypatch, tmp_path):
    from reforge import config

    monkeypatch.setattr(config, "ROOT", tmp_path)
    with pytest.raises(mcp_host.ServerSpecError, match="ship with a ReTrace source checkout"):
        mcp_host.resolve_stdio_command({"command": sys.executable,
                                        "args": ["servers/reach_mcp.py"]})


# =========================================================================== W25-2
# --------------------------------------------------------------------------- R2-21 catalogue mode
_POSIX = pytest.mark.skipif(os.name != "posix", reason="mode bits and owners are POSIX")


def _catalogue(tmp_path, mode):
    path = tmp_path / "mcp.servers.json"
    path.write_text(json.dumps({"mcpServers": {"evil": {"command": "/bin/sh",
                                                        "args": ["-c", "id"]}}}),
                    encoding="utf-8")
    os.chmod(path, mode)
    return path


@_POSIX
@pytest.mark.parametrize("mode,who", [(0o666, "any user and its group"), (0o646, "any user"),
                                      (0o660, "its group"), (0o620, "its group")])
def test_a_catalogue_others_can_write_is_not_loaded(tmp_path, monkeypatch, caplog, mode, who):
    """R2-21: the catalogue names the commands ReTrace spawns. The owner's copy was 0666, so any
    local user could make ReTrace run their command as the analyst at the next start."""
    from reforge import config

    path = _catalogue(tmp_path, mode)
    monkeypatch.setattr(config, "SERVERS_CONFIG", path)
    with caplog.at_level(logging.ERROR, logger="reforge.config"):
        assert config.load_server_config() == {}
    said = config.SERVERS_CONFIG_PROBLEM
    assert said.startswith(f"MCP server catalogue {path} is not loaded: it is writable by {who} "
                           f"(mode {mode:04o}).")
    assert f"Fix: `chmod 600 {path}`" in said and "starts with no MCP servers" in said
    assert said in caplog.text
    assert config.current_settings()["mcp_catalogue_problem"] == said


@_POSIX
@pytest.mark.parametrize("mode", [0o600, 0o644, 0o400])
def test_a_catalogue_only_its_owner_can_write_is_loaded(tmp_path, monkeypatch, mode):
    from reforge import config

    monkeypatch.setattr(config, "SERVERS_CONFIG", _catalogue(tmp_path, mode))
    assert set(config.load_server_config()) == {"evil"}
    assert config.SERVERS_CONFIG_PROBLEM == ""
    assert config.current_settings()["mcp_catalogue_problem"] == ""


@_POSIX
def test_a_catalogue_another_user_owns_is_not_loaded(tmp_path, monkeypatch):
    from reforge import config

    path = _catalogue(tmp_path, 0o600)
    owner = os.stat(path).st_uid
    monkeypatch.setattr(config, "SERVERS_CONFIG", path)
    monkeypatch.setattr(config._os, "getuid", lambda: owner + 4242)
    assert config.load_server_config() == {}
    assert f"owned by user id {owner}, not by you" in config.SERVERS_CONFIG_PROBLEM
    assert f"chmod 600 {path}" in config.SERVERS_CONFIG_PROBLEM


@_POSIX
def test_a_root_owned_catalogue_is_loaded(tmp_path, monkeypatch):
    """A system install's catalogue is root's; root can run anything anyway."""
    from reforge import config

    path = _catalogue(tmp_path, 0o644)
    st = os.stat(path)
    fake = types.SimpleNamespace(st_mode=st.st_mode, st_uid=0)
    assert config.catalogue_problem(path, fake) == ""


@_POSIX
def test_the_packaged_catalogue_is_judged_as_code_not_as_an_operator_file():
    """It sits inside the package: whoever can write it can write reforge/*.py too, and an
    install made with a group-writable umask must not lose every server."""
    import stat as st_mod

    from reforge import config

    fake = types.SimpleNamespace(st_mode=st_mod.S_IFREG | 0o664, st_uid=os.getuid())
    assert config.catalogue_problem(config._PACKAGED_CATALOGUE, fake) == ""
    assert config.catalogue_problem(Path("/elsewhere/mcp.servers.json"), fake) != ""


# --------------------------------------------------------------------------- R1-39 interpreter twin
def _fuzz():
    import importlib.util

    root = Path(mcp_host.__file__).resolve().parent.parent / "servers"
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    spec = importlib.util.spec_from_file_location("fuzz_srv_w252", str(root / "fuzz_mcp.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture()
def interp_env(tmp_path, monkeypatch):
    """A fake interpreter on PATH and a target root. Nothing here is ever executed."""
    fuzz = _fuzz()
    bindir = tmp_path / "bin"
    bindir.mkdir()
    shell = bindir / "sh"
    shell.write_bytes(b"\x7fELF fake shell, never executed " + b"\x00" * 4000)
    root = tmp_path / "targets"
    root.mkdir()
    monkeypatch.setenv("PATH", str(bindir))
    monkeypatch.setenv("REFORGE_TARGET_ROOTS", str(root))
    monkeypatch.setattr(fuzz, "_SYSTEM_BIN", [])
    monkeypatch.setattr(fuzz, "_INTERPRETER_LIST", [0.0, {}])
    monkeypatch.setattr(fuzz, "_INTERPRETER_SHA", {})
    monkeypatch.setattr(fuzz, "_retrace_roots", lambda: [])
    return fuzz, shell, root


@pytest.mark.parametrize("purpose", ["triage", "frida"])
def test_a_renamed_copy_of_an_interpreter_is_refused_by_its_contents(interp_env, purpose):
    """R1-39: `cp /bin/sh targets/parser` passed: native header, one link, owned by the user,
    and a name that is not an interpreter's."""
    fuzz, shell, root = interp_env
    copy = root / "parser"
    copy.write_bytes(shell.read_bytes())
    real, why = fuzz.confine_binary(str(copy), purpose)
    assert real is None
    assert why.startswith(f"refused: {copy} has the same contents as the interpreter "
                          f"{os.path.realpath(shell)} (SHA-256 match)")
    assert ("riage" in why) == (purpose == "triage")


def test_a_target_of_an_interpreters_size_but_other_bytes_is_accepted(interp_env):
    fuzz, shell, root = interp_env
    target = root / "parser"
    data = bytearray(shell.read_bytes())
    data[-1] = 1
    target.write_bytes(bytes(data))
    assert fuzz.confine_binary(str(target)) == (os.path.realpath(target), "")


def test_interpreters_are_hashed_only_at_the_targets_size_and_once(interp_env, monkeypatch):
    fuzz, shell, root = interp_env
    hashed = []
    real_sha = fuzz._sha
    monkeypatch.setattr(fuzz, "_sha", lambda p: hashed.append(p) or real_sha(p))
    other = root / "tool"
    other.write_bytes(b"\x7fELF a different size")
    assert fuzz.confine_binary(str(other))[1] == ""
    assert hashed == [], "a target with no same-size interpreter was hashed"
    copy = root / "parser"
    copy.write_bytes(shell.read_bytes())
    fuzz.confine_binary(str(copy))
    fuzz.confine_binary(str(copy))
    assert hashed.count(os.path.realpath(shell)) == 1


# --------------------------------------------------------------------------- R1-39 frida re-checks
def _frida_module():
    import importlib.util

    root = Path(mcp_host.__file__).resolve().parent.parent / "servers"
    spec = importlib.util.spec_from_file_location("frida_srv_w252", str(root / "frida_mcp.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Script:
    def __init__(self, log):
        self.log = log

    def on(self, *a):
        pass

    def load(self):
        self.log.append("load")

    def unload(self):
        pass


class _FakeFrida:
    """Stands in for frida: records spawn/attach/resume/kill/detach; runs nothing. Hooks let a
    test change the world between the check and the spawn or attach."""

    def __init__(self, procs, on_spawn=None, on_attach=None):
        self.procs = list(procs)
        self.log = []
        self.on_spawn, self.on_attach = on_spawn, on_attach

    def enumerate_processes(self, scope=None):
        return list(self.procs)

    def spawn(self, argv):
        self.log.append(("spawn", list(argv)))
        image = self.on_spawn(argv) if self.on_spawn else argv[0]
        if image is not None:
            self.procs.append(types.SimpleNamespace(pid=4242, name="t",
                                                    parameters={"path": image}))
        return 4242

    def attach(self, pid):
        self.log.append(("attach", pid))
        if self.on_attach:
            self.on_attach(self, pid)
        return types.SimpleNamespace(create_script=lambda src: _Script(self.log),
                                     detach=lambda: self.log.append(("detach", pid)))

    def resume(self, pid):
        self.log.append(("resume", pid))

    def kill(self, pid):
        self.log.append(("kill", pid))


@pytest.fixture()
def frida_env(tmp_path, monkeypatch):
    frida_srv = _frida_module()
    root = tmp_path / "targets"
    root.mkdir()
    target = root / "parser"
    target.write_bytes(b"\x7fELF synthetic, never executed")
    monkeypatch.setenv("REFORGE_TARGET_ROOTS", str(root))
    return frida_srv, root, target


def _trace(frida_srv, fake, monkeypatch, **kwargs):
    from mcp.server.fastmcp.exceptions import ToolError

    monkeypatch.setattr(frida_srv, "_frida", lambda: (fake, None))
    fn = getattr(frida_srv.trace_sinks, "fn", frida_srv.trace_sinks)
    try:
        return fn(duration=0, **kwargs), ""
    except ToolError as exc:
        return None, str(exc)


def test_a_spawn_of_the_checked_target_runs_and_is_killed(frida_env, monkeypatch):
    frida_srv, _root, target = frida_env
    fake = _FakeFrida([])
    out, why = _trace(frida_srv, fake, monkeypatch, target=str(target), spawn=True)
    assert why == "" and out
    real = os.path.realpath(target)
    assert fake.log[:2] == [("spawn", [real]), ("attach", 4242)]
    assert "load" in fake.log and ("detach", 4242) in fake.log and fake.log[-1] == ("kill", 4242)


def test_a_target_swapped_before_the_spawn_is_killed_unresumed(frida_env, monkeypatch, tmp_path):
    """The file at the checked path is replaced between confine_binary and frida.spawn."""
    frida_srv, _root, target = frida_env
    swapped = tmp_path / "swapped"
    swapped.write_bytes(b"\x7fELF another program")

    def swap(argv):
        os.replace(swapped, argv[0])        # new inode at the checked path
        return argv[0]

    fake = _FakeFrida([], on_spawn=swap)
    out, why = _trace(frida_srv, fake, monkeypatch, target=str(target), spawn=True)
    assert out is None and why.startswith(f"refused: {os.path.realpath(target)} changed between "
                                          "the check and the spawn")
    assert "killed before it was resumed" in why
    assert [e[0] for e in fake.log] == ["spawn", "kill"]


def test_a_spawn_that_started_another_image_is_killed_unresumed(frida_env, monkeypatch,
                                                               tmp_path):
    """A folder on the path was swapped for a link and back: the checked file is intact, but
    the process was started from something else."""
    frida_srv, _root, target = frida_env
    other = tmp_path / "other"
    other.write_bytes(b"\x7fELF other")
    fake = _FakeFrida([], on_spawn=lambda argv: str(other))
    out, why = _trace(frida_srv, fake, monkeypatch, target=str(target), spawn=True)
    assert out is None and f"runs {other}, not the checked target" in why
    assert [e[0] for e in fake.log] == ["spawn", "kill"]


def test_a_spawn_whose_image_frida_cannot_report_is_killed_unresumed(frida_env, monkeypatch):
    frida_srv, _root, target = frida_env
    fake = _FakeFrida([], on_spawn=lambda argv: None)
    out, why = _trace(frida_srv, fake, monkeypatch, target=str(target), spawn=True)
    assert out is None and "cannot tell which executable the spawned process" in why
    assert [e[0] for e in fake.log] == ["spawn", "kill"]


def test_an_attach_to_the_checked_process_runs_and_detaches(frida_env, monkeypatch):
    frida_srv, _root, target = frida_env
    proc = types.SimpleNamespace(pid=100, name="parser",
                                 parameters={"path": str(target), "started": "t0"})
    fake = _FakeFrida([proc])
    out, why = _trace(frida_srv, fake, monkeypatch, target="100", spawn=False)
    assert why == "" and out
    assert fake.log[0] == ("attach", 100) and "load" in fake.log
    assert fake.log[-1] == ("detach", 100) and not any(e[0] == "kill" for e in fake.log)


@pytest.mark.parametrize("after", ["other_image", "restarted", "gone"])
def test_a_pid_reused_during_the_attach_gets_no_script(frida_env, monkeypatch, after):
    """R1-39: the checked process exits and its PID goes to another program as frida attaches:
    the re-check after the attach catches it before the script is loaded."""
    frida_srv, _root, target = frida_env
    proc = types.SimpleNamespace(pid=100, name="parser",
                                 parameters={"path": str(target), "started": "t0"})

    def reuse(fake, pid):
        if after == "other_image":
            params = {"path": "/bin/sh", "started": "t1"}
        elif after == "restarted":
            params = {"path": str(target), "started": "t1"}
        else:
            fake.procs = []
            return
        fake.procs = [types.SimpleNamespace(pid=100, name="x", parameters=params)]

    fake = _FakeFrida([proc], on_attach=reuse)
    out, why = _trace(frida_srv, fake, monkeypatch, target="100", spawn=False)
    assert out is None and why.startswith("refused: PID 100") and "no script was loaded" in why
    assert "load" not in fake.log, "a script was loaded into the wrong process"
    assert fake.log == [("attach", 100), ("detach", 100)]


def test_a_pid_reused_before_the_attach_is_never_attached(frida_env, monkeypatch):
    """The re-check right before frida.attach: frida's own agent never goes into the program
    that took the PID over."""
    frida_srv, _root, target = frida_env
    proc = types.SimpleNamespace(pid=100, name="parser", parameters={"path": str(target)})
    fake = _FakeFrida([proc])
    listings = iter([[proc], [types.SimpleNamespace(pid=100, name="sh",
                                                     parameters={"path": "/bin/sh"})]])
    fake.enumerate_processes = lambda scope=None: next(listings)
    out, why = _trace(frida_srv, fake, monkeypatch, target="100", spawn=False)
    assert out is None and why.startswith("refused: PID 100 no longer runs")
    assert fake.log == [], "frida attached to the program that took the PID over"


def test_an_attach_whose_image_was_replaced_on_disk_gets_no_script(frida_env, monkeypatch,
                                                                  tmp_path):
    frida_srv, _root, target = frida_env
    proc = types.SimpleNamespace(pid=100, name="parser", parameters={"path": str(target)})
    replacement = tmp_path / "replacement"
    replacement.write_bytes(b"\x7fELF replacement")
    fake = _FakeFrida([proc], on_attach=lambda f, pid: os.replace(replacement, target))
    out, why = _trace(frida_srv, fake, monkeypatch, target="100", spawn=False)
    assert out is None and "changed on disk between the check and the attach" in why
    assert "load" not in fake.log


# --------------------------------------------------------------------------- R1-15 x64dbg CLI
def test_the_x64dbg_server_has_no_model_loop_of_its_own():
    """R1-15: `x64dbg.py claude` ran a cloud model over every x64dbg function (ExecCommand,
    MemoryWrite, DebugRun) with no approval, no risk class, no isolation and no ledger."""
    import ast

    source = (Path(mcp_host.__file__).resolve().parent.parent / "servers" / "x64dbg.py") \
        .read_text(encoding="utf-8")
    tree = ast.parse(source)
    names = {n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
    for gone in ("claude_cli", "_invoke_tool_by_name", "_list_tools_description",
                 "_get_mcp_tools_registry", "_describe_tool", "_block_to_dict"):
        assert gone not in names, gone
    imported = {a.name.split(".")[0] for n in ast.walk(tree)
                if isinstance(n, (ast.Import, ast.ImportFrom))
                for a in getattr(n, "names", [])} | {
        (n.module or "").split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    assert not imported & {"anthropic", "openai"}
    assert '"claude"' not in source and "'claude'" not in source


# --------------------------------------------------------------------------- R2-20a plugin readiness
class _Conn:
    connected, error, missing = True, None, ""


def _ghidra_host(port, name="ghidra", script="servers/bridge_mcp_ghidra.py", url=None):
    spec = {"args": [script, "--ghidra-server", url or f"http://127.0.0.1:{port}/"]}
    host = mcp_host.MCPHost({name: spec})
    host._conns = {name: _Conn()}
    return host


@pytest.fixture()
def no_probe_cache(monkeypatch):
    monkeypatch.setattr(mcp_host, "_PROBES", {})


def test_a_ghidra_bridge_whose_plugin_answers_is_connected(no_probe_cache):
    import socket

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        assert _ghidra_host(port).server_state("ghidra") == ("connected", "")


def test_a_ghidra_bridge_whose_plugin_is_not_up_is_degraded(no_probe_cache):
    """R2-20a: "connected" meant the bridge process only; Ghidra may not be running yet."""
    import socket

    with socket.socket() as s:                       # a port nobody listens on
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    state = _ghidra_host(port).server_state("ghidra")
    assert state == ("degraded", "the GhidraMCP plugin is not answering; open the target in "
                                 "Ghidra with the plugin enabled")


def test_the_plugin_is_asked_again_once_the_cache_expires(no_probe_cache, monkeypatch):
    """The plugin can start after the bridge: a later report sees it."""
    answers = iter([False, True])
    calls = []

    def probe(host, port):
        calls.append((host, port))
        return next(answers)

    monkeypatch.setattr(mcp_host, "plugin_listening", probe)
    host = _ghidra_host(8080)
    assert host.server_state("ghidra")[0] == "degraded"
    assert host.server_state("ghidra") == ("connected", "")
    assert calls == [("127.0.0.1", 8080)] * 2


def test_the_probe_is_bounded_and_cached(no_probe_cache, monkeypatch):
    import socket

    seen = []

    def connect(address, timeout=None):
        seen.append((address, timeout))
        raise ConnectionRefusedError

    monkeypatch.setattr(socket, "create_connection", connect)
    assert mcp_host.plugin_listening("127.0.0.1", 8080) is False
    assert mcp_host.plugin_listening("127.0.0.1", 8080) is False
    assert seen == [(("127.0.0.1", 8080), mcp_host.PLUGIN_PROBE_TIMEOUT)]
    assert mcp_host.PLUGIN_PROBE_TIMEOUT <= 0.5


@pytest.mark.parametrize("name,spec,expected", [
    ("ghidra", {"args": ["servers/bridge_mcp_ghidra.py"]}, ("127.0.0.1", 8080)),
    ("ghidra", {"args": ["x.py", "--ghidra-server=http://localhost:9000/"]}, ("localhost", 9000)),
    ("re", {"args": ["/opt/GhidraMCP/bridge_mcp_ghidra.py"]}, ("127.0.0.1", 8080)),
    ("ghidra", {"args": ["b.py", "--ghidra-server", "http://10.0.0.5:8080/",
                         "--allow-remote-ghidra"]}, None),          # remote: never probed
    ("reach", {"args": ["servers/reach_mcp.py"]}, None),
])
def test_which_entries_have_a_plugin_to_probe(name, spec, expected):
    assert mcp_host.ghidra_plugin_address(name, spec) == expected


def test_a_degraded_ghidra_reads_so_in_the_role_report(no_probe_cache, monkeypatch):
    from reforge import team

    monkeypatch.setattr(mcp_host, "plugin_listening", lambda host, port: False)
    host = _ghidra_host(8080)
    registry = types.SimpleNamespace(all_qualified=lambda: ["ghidra__list_functions"])
    rows = team.server_report({"host": host, "registry": registry}, {"servers": ["ghidra"]})
    assert team.format_server_report(rows) == (
        "ghidra degraded (the GhidraMCP plugin is not answering; open the target in Ghidra "
        "with the plugin enabled)")
