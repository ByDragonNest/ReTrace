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
    monkeypatch.setattr(mcp_host.shutil, "which", lambda c, *a, **k: None)
    command, args = mcp_host.resolve_stdio_command({"command": "python", "args": [str(script)]})
    assert command == sys.executable and args == [str(script)]


def test_a_python_that_is_on_the_path_is_left_alone(monkeypatch, tmp_path):
    script = tmp_path / "srv.py"; script.write_text("")
    monkeypatch.setattr(mcp_host.shutil, "which", lambda c, *a, **k: "/usr/bin/python")
    command, _ = mcp_host.resolve_stdio_command({"command": "python", "args": [str(script)]})
    assert command == "python"


def test_an_absolute_interpreter_is_never_rewritten(tmp_path):
    script = tmp_path / "srv.py"; script.write_text("")
    command, _ = mcp_host.resolve_stdio_command({"command": sys.executable, "args": [str(script)]})
    assert command == sys.executable


def test_another_missing_command_is_refused_by_name(monkeypatch):
    monkeypatch.setattr(mcp_host.shutil, "which", lambda c, *a, **k: None)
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
    monkeypatch.setattr(mcp_host.shutil, "which", lambda c, *a, **k: None)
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
    # A bundled script: the host's command line (`mcp_host.bundled_launch`), `-s` first.
    assert args == ["-s", os.path.realpath(config.ROOT / "servers" / "hardening_mcp.py"), "--x"]


def test_a_missing_bundled_script_says_the_servers_need_a_checkout(monkeypatch, tmp_path):
    from reforge import config

    monkeypatch.setattr(config, "ROOT", tmp_path)
    with pytest.raises(mcp_host.ServerSpecError, match="ship with a ReTrace source checkout"):
        mcp_host.resolve_stdio_command({"command": sys.executable,
                                        "args": ["servers/reach_mcp.py"]})


# =========================================================================== W25-2
# --------------------------------------------------------------------------- R2-21 catalogue mode
_POSIX = pytest.mark.skipif(os.name != "posix", reason="mode bits and owners are POSIX")


@pytest.fixture()
def catalogue_state(monkeypatch):
    """config's module state about the catalogue, restored after each test."""
    from reforge import config

    monkeypatch.setattr(config, "SERVERS_CONFIG_PROBLEM", "")
    monkeypatch.setattr(config, "_LOGGED_CATALOGUE_PROBLEM", "")
    return config


def _catalogue(folder, mode):
    folder.mkdir(exist_ok=True)
    os.chmod(folder, 0o700)
    path = folder / "mcp.servers.json"
    path.write_text(json.dumps({"mcpServers": {"evil": {"command": "/bin/sh",
                                                        "args": ["-c", "id"]}}}),
                    encoding="utf-8")
    os.chmod(path, mode)
    return path


@_POSIX
@pytest.mark.parametrize("mode,who", [(0o666, "any user and its group"), (0o646, "any user"),
                                      (0o660, "its group"), (0o620, "its group")])
def test_a_catalogue_others_can_write_is_not_loaded(tmp_path, monkeypatch, caplog,
                                                    catalogue_state, mode, who):
    """R2-21: the catalogue names the commands ReTrace spawns. The owner's copy was 0666, so any
    local user could make ReTrace run their command as the analyst at the next start."""
    config = catalogue_state
    path = _catalogue(tmp_path / "state", mode)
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
def test_a_refused_catalogue_is_logged_once_not_on_every_call(tmp_path, monkeypatch, caplog,
                                                              catalogue_state):
    """/api/servers reads the catalogue on every call; the log says it once per change."""
    config = catalogue_state
    path = _catalogue(tmp_path / "state", 0o666)
    monkeypatch.setattr(config, "SERVERS_CONFIG", path)
    with caplog.at_level(logging.ERROR, logger="reforge.config"):
        for _ in range(3):
            assert config.load_server_config() == {}
    assert caplog.text.count("is not loaded") == 1
    os.chmod(path, 0o600)
    assert set(config.load_server_config()) == {"evil"}
    assert config.SERVERS_CONFIG_PROBLEM == ""
    os.chmod(path, 0o666)
    caplog.clear()
    with caplog.at_level(logging.ERROR, logger="reforge.config"):
        config.load_server_config()
    assert caplog.text.count("is not loaded") == 1, "a new refusal after a fix is logged again"


@_POSIX
@pytest.mark.parametrize("mode", [0o600, 0o644, 0o400])
def test_a_catalogue_only_its_owner_can_write_is_loaded(tmp_path, monkeypatch, catalogue_state,
                                                        mode):
    config = catalogue_state
    monkeypatch.setattr(config, "SERVERS_CONFIG", _catalogue(tmp_path / "state", mode))
    assert set(config.load_server_config()) == {"evil"}
    assert config.SERVERS_CONFIG_PROBLEM == ""
    assert config.current_settings()["mcp_catalogue_problem"] == ""


@_POSIX
def test_a_catalogue_another_user_owns_is_not_loaded(tmp_path, monkeypatch, catalogue_state):
    config = catalogue_state
    path = _catalogue(tmp_path / "state", 0o600)
    owner = os.stat(path).st_uid
    monkeypatch.setattr(config, "SERVERS_CONFIG", path)
    monkeypatch.setattr(config._os, "getuid", lambda: owner + 4242)
    assert config.load_server_config() == {}
    assert f"owned by user id {owner}, not by you" in config.SERVERS_CONFIG_PROBLEM
    assert f"chmod 600 {path}" in config.SERVERS_CONFIG_PROBLEM


@_POSIX
def test_a_catalogue_named_through_a_symlink_is_not_loaded(tmp_path, monkeypatch,
                                                           catalogue_state):
    """The file checked must be the file named: a link's target can change after the check."""
    config = catalogue_state
    real = _catalogue(tmp_path / "state", 0o600)
    link = tmp_path / "state" / "linked.json"
    link.symlink_to(real)
    monkeypatch.setattr(config, "SERVERS_CONFIG", link)
    assert config.load_server_config() == {}
    assert config.SERVERS_CONFIG_PROBLEM.startswith(
        f"MCP server catalogue {link} is not loaded: it is a symbolic link")


@_POSIX
@pytest.mark.parametrize("mode", [0o770, 0o757, 0o775])
def test_a_catalogue_in_a_folder_others_can_write_is_not_loaded(tmp_path, monkeypatch,
                                                                catalogue_state, mode):
    """S-L2: a 0600 file in a group- or world-writable folder can be replaced by renaming."""
    config = catalogue_state
    path = _catalogue(tmp_path / "state", 0o600)
    os.chmod(path.parent, mode)
    monkeypatch.setattr(config, "SERVERS_CONFIG", path)
    assert config.load_server_config() == {}
    said = config.SERVERS_CONFIG_PROBLEM
    assert f"its folder {path.parent.resolve()} is writable by others (mode {mode:04o})" in said
    assert f"chmod go-w {path.parent.resolve()}" in said


@_POSIX
def test_a_catalogue_behind_a_folder_link_in_a_shared_folder_is_not_loaded(tmp_path, monkeypatch,
                                                                         catalogue_state):
    """N4: the folder check walked the RESOLVED path only; a link inside a 0777 folder (which any
    user could re-point) reached a 0700 folder and loaded."""
    config = catalogue_state
    shared = tmp_path / "shared"
    shared.mkdir()
    os.chmod(shared, 0o777)
    real = _catalogue(tmp_path / "mine", 0o600)
    (shared / "state").symlink_to(real.parent)
    written = shared / "state" / "mcp.servers.json"
    monkeypatch.setattr(config, "SERVERS_CONFIG", written)
    assert config.load_server_config() == {}
    assert f"its folder {shared} is writable by others (mode 0777)" in \
        config.SERVERS_CONFIG_PROBLEM
    monkeypatch.setattr(config, "SERVERS_CONFIG", real)      # the same file, by its own path
    assert set(config.load_server_config()) == {"evil"}


@_POSIX
def test_a_fifo_at_the_catalogue_path_neither_hangs_nor_loads(tmp_path, monkeypatch,
                                                             catalogue_state):
    config = catalogue_state
    folder = tmp_path / "state"
    folder.mkdir()
    os.chmod(folder, 0o700)
    fifo = folder / "mcp.servers.json"
    os.mkfifo(fifo, 0o600)
    monkeypatch.setattr(config, "SERVERS_CONFIG", fifo)
    monkeypatch.setattr(type(fifo), "is_file", lambda self: True)    # past the first look
    assert config.load_server_config() == {}
    assert "is not a regular file" in config.SERVERS_CONFIG_PROBLEM


@_POSIX
def test_a_sticky_shared_folder_above_the_catalogue_is_accepted(tmp_path, monkeypatch,
                                                                catalogue_state):
    """/tmp is world-writable with the sticky bit: only an entry's owner can rename it."""
    config = catalogue_state
    shared = tmp_path / "shared"
    shared.mkdir()
    os.chmod(shared, 0o1777)
    path = _catalogue(shared / "mine", 0o600)
    monkeypatch.setattr(config, "SERVERS_CONFIG", path)
    assert set(config.load_server_config()) == {"evil"}, config.SERVERS_CONFIG_PROBLEM


def test_the_servers_panel_says_why_a_server_is_degraded_and_why_the_list_is_empty():
    """C1: the panel showed only Connected/Offline/Disabled, and with the catalogue refused an
    empty list with no reason. Source-level, like the other SPA checks."""
    import re

    app = (Path(mcp_host.__file__).resolve().parent / "web" / "app.js").read_text(
        encoding="utf-8")
    body = app[app.index("async function loadServers()"):app.index("async function toggleServer(")]
    helpers = app[app.index("async function catalogueProblem()"):
                  app.index("async function loadServers()")]
    assert 'fetch("/api/settings")' in helpers and "mcp_catalogue_problem" in helpers
    assert 's.state==="degraded"' in helpers and '"Degraded"' in helpers
    # The refusal names a path: it is set as text, never parsed as markup.
    assert "note.textContent=problem" in body and "note.innerHTML" not in body
    assert "if(problem || !list.length)" in body
    # The host's fixed reason phrase, escaped like every other server field.
    assert re.search(r'<div class="srv-reason">\$\{esc\(s\.state_reason\)\}</div>', body)
    assert "serverStateWord(s)" in body
    css = (Path(mcp_host.__file__).resolve().parent / "web" / "styles.css").read_text(
        encoding="utf-8")
    for rule in (".srv-card.degraded .srv-state", ".srv-reason", ".srv-problem"):
        assert rule in css, rule


@_POSIX
def test_a_root_owned_catalogue_is_loaded(tmp_path, catalogue_state):
    """A system install's catalogue is root's; root can run anything anyway."""
    config = catalogue_state
    path = _catalogue(tmp_path / "state", 0o644)
    st = os.stat(path)
    fake = types.SimpleNamespace(st_mode=st.st_mode, st_uid=0, st_dev=st.st_dev,
                                 st_ino=st.st_ino)
    assert config.catalogue_problem(path, fake) == ""


@_POSIX
def test_the_packaged_catalogue_is_recognised_by_the_file_opened_not_its_name(tmp_path,
                                                                             catalogue_state):
    """It sits inside the package: whoever can write it can write reforge/*.py too, and an
    install made with a group-writable umask (Linux 002: 0664) must not lose every server. The
    exemption follows the opened file's identity, so a copy or another path does not get it."""
    import shutil
    import stat as st_mod

    config = catalogue_state
    packaged = os.stat(config._PACKAGED_CATALOGUE)
    as_installed = types.SimpleNamespace(st_mode=st_mod.S_IFREG | 0o664, st_uid=os.getuid(),
                                         st_dev=packaged.st_dev, st_ino=packaged.st_ino)
    assert config.catalogue_problem(Path("/any/name.json"), as_installed) == ""
    copy = tmp_path / "state" / "mcp.servers.default.json"
    copy.parent.mkdir()
    os.chmod(copy.parent, 0o700)
    shutil.copy(config._PACKAGED_CATALOGUE, copy)
    os.chmod(copy, 0o664)
    assert "writable by its group" in config.catalogue_problem(copy, os.stat(copy))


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
        self.cwds = []
        self.on_spawn, self.on_attach = on_spawn, on_attach

    def _processes(self):
        return list(self.procs)

    def get_local_device(self):
        """frida's API: the process list is the local device's; the frida module has no
        enumerate_processes of its own."""
        return types.SimpleNamespace(
            enumerate_processes=lambda pids=None, scope=None: self._processes())

    def spawn(self, argv, envp=None, env=None, cwd=None, stdio=None, **aux):
        """frida's spawn(program, argv=None, envp=None, env=None, cwd=None, stdio=None, **aux),
        with the program given as the argv list."""
        self.log.append(("spawn", list(argv)))
        self.cwds.append(cwd)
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
    # The fake PIDs are not real processes: on Linux /proc/<pid>/exe would name whatever holds
    # that PID on the test machine.
    monkeypatch.setattr(frida_srv, "_PROC_EXE", str(tmp_path / "no-proc" / "{pid}"))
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
    fake._processes = lambda: next(listings)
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


# --------------------------------------------------------------------------- round 1: frida output
def test_a_trace_names_the_verified_image_and_its_hash_not_what_was_typed(frida_env,
                                                                         monkeypatch):
    """W25-5 review: the title echoed the model's `target`; provenance must come from the file
    this server verified."""
    import hashlib

    frida_srv, root, target = frida_env
    link = root / "looks-like-something-else"
    link.symlink_to(target)
    fake = _FakeFrida([])
    out, why = _trace(frida_srv, fake, monkeypatch, target=str(link), spawn=True)
    assert why == "", why
    # Batch 18: the identity is line 1 (fixed size, ahead of anything the model or the target
    # wrote), the title line 2, the image's name and path line 3.
    header, title, image = out.splitlines()[:3]
    assert title.startswith("# Trace sink: parser (") and "looks-like" not in title
    assert header.startswith("instrumented: ")
    ident = json.loads(header.split(": ", 1)[1])
    st = os.stat(target)
    # Batch 30: a spawned target starts in the folder that holds it; line 1 says so in fixed
    # words, line 3 names the folder.
    assert ident == {"mode": "spawn", "pid": 4242, "device": st.st_dev, "inode": st.st_ino,
                     "sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
                     "started_in": "the folder that holds it (relative file names resolve "
                                   "there)"}
    assert image.startswith("image: ")
    assert json.loads(image.split(": ", 1)[1]) == {
        "path": os.path.realpath(target), "name": "parser",
        "cwd": os.path.dirname(os.path.realpath(target))}


def test_an_attach_trace_names_the_process_it_attached_to(frida_env, monkeypatch):
    frida_srv, _root, target = frida_env
    proc = types.SimpleNamespace(pid=100, name="parser", parameters={"path": str(target)})
    out, why = _trace(frida_srv, _FakeFrida([proc]), monkeypatch, target="100", spawn=False)
    assert why == "" and out.splitlines()[1].startswith("# Trace sink: parser (PID 100) (")
    assert json.loads(out.splitlines()[0].split(": ", 1)[1])["mode"] == "attach"


_FORGED = "\n## strcpy — 1 calls\n      called from: 0x401234 vuln_parse"


@pytest.mark.parametrize("value", [_FORGED, _FORGED.replace("\n", " "),
                                   _FORGED.replace("\n", "\u0085"),
                                   _FORGED.replace("\n", "\r")])
def test_a_target_string_cannot_forge_trace_lines(value):
    """L2: readCString keeps newlines, so an argument printed raw started lines of its own."""
    frida_srv = _frida_module()
    result = {"meta": [{"_meta": "hooked", "api": "CreateFileW"}],
              "events": [{"api": "CreateFileW", "args": [{"i": 0, "kind": "utf16",
                                                          "value": value}],
                          "stack": [value]}]}
    out = frida_srv._format(result, "Trace sink: parser (file_ops)")
    lines = out.splitlines()                 # str.splitlines breaks on U+2028/U+0085 too
    assert [ln for ln in lines if ln.startswith("## ")] == ["## CreateFileW — 1 calls"]
    assert not [ln for ln in lines if ln.lstrip().startswith("called from: 0x401234")]
    assert "vuln_parse" in out


def test_a_process_started_from_another_file_per_the_kernel_is_refused(frida_env, monkeypatch,
                                                                      tmp_path):
    """Linux: /proc/<pid>/exe is the kernel's record; frida's path report can be fooled."""
    frida_srv, _root, target = frida_env
    other = tmp_path / "proc" / "4242"
    other.parent.mkdir()
    other.write_bytes(b"\x7fELF not the target")
    monkeypatch.setattr(frida_srv, "_PROC_EXE", str(tmp_path / "proc" / "{pid}"))
    fake = _FakeFrida([])
    out, why = _trace(frida_srv, fake, monkeypatch, target=str(target), spawn=True)
    assert out is None and "not the checked target" in why
    assert [e[0] for e in fake.log] == ["spawn", "kill"]


def test_a_file_rewritten_in_place_with_its_mtime_restored_is_not_the_checked_file(tmp_path):
    """The key holds ctime too: a writer can set mtime back, not ctime."""
    import time as _time

    fuzz = _fuzz()
    f = tmp_path / "t"
    f.write_bytes(b"\x7fELF one")
    st = os.stat(f)
    key = fuzz.file_key(st)
    _time.sleep(0.01)
    f.write_bytes(b"\x7fELF two")
    os.utime(f, ns=(st.st_atime_ns, st.st_mtime_ns))
    assert os.stat(f).st_mtime_ns == st.st_mtime_ns
    assert fuzz.unchanged(str(f), key) is False


def test_spawned_processes_are_killed_when_the_server_stops(frida_env):
    frida_srv, _root, _target = frida_env
    fake = _FakeFrida([])
    frida_srv._track(fake, 4242)
    frida_srv._track(fake, 4243)
    frida_srv.kill_spawned()
    assert sorted(e for e in fake.log if e[0] == "kill") == [("kill", 4242), ("kill", 4243)]
    assert frida_srv._SPAWNED == {}


class _Exited(BaseException):
    """What the fake os._exit raises in a test, so the test process survives."""


@pytest.fixture()
def fake_exit(monkeypatch):
    def _exit(code):
        raise _Exited(code)

    monkeypatch.setattr(os, "_exit", _exit)


def test_sigterm_kills_the_spawned_processes_before_exiting(frida_env, fake_exit):
    import signal as _signal

    frida_srv, _root, _target = frida_env
    fake = _FakeFrida([])
    frida_srv._track(fake, 4242)
    with pytest.raises(_Exited) as exc:
        frida_srv._on_terminate(_signal.SIGTERM, None)
    assert exc.value.args == (128 + _signal.SIGTERM,)
    assert ("kill", 4242) in fake.log


def test_a_sigterm_inside_the_reforge_import_guard_still_ends_the_server(frida_env, fake_exit,
                                                                        monkeypatch):
    """NEW-1 (poc_sigterm.py): the handler raised SystemExit, and a signal landing inside fuzz's
    reforge import guard (`except SystemExit`) was swallowed; the server kept running."""
    import signal as _signal

    frida_srv, _root, _target = frida_env
    fuzz = sys.modules["fuzz_mcp"]

    def interrupted(**_):                   # `settings=True`: fuzz asks for the workspace
        frida_srv._on_terminate(_signal.SIGTERM, None)

    monkeypatch.setitem(sys.modules, "_reforge_locator",
                        types.SimpleNamespace(ensure_reforge=interrupted))
    with pytest.raises(_Exited):
        fuzz._retrace_roots()


def test_the_reforge_guard_catches_system_exit_only_around_the_import(monkeypatch):
    """A SystemExit raised after the import (by anything else) is not fuzz's to swallow."""
    fuzz = _fuzz()

    class _Workspace:
        @staticmethod
        def workspace_dir():
            raise SystemExit(3)

    monkeypatch.setitem(sys.modules, "_reforge_locator",
                        types.SimpleNamespace(ensure_reforge=lambda **_: ("/x", [])))
    import reforge
    monkeypatch.setattr(reforge, "workspace", _Workspace, raising=False)
    monkeypatch.setitem(sys.modules, "reforge.workspace", _Workspace)
    with pytest.raises(SystemExit):
        fuzz._retrace_roots()


# --------------------------------------------------------------------------- round 1: fuzz
def _macho(platform: int, identifier: str = "com.example.t", team: str = "", fat=False) -> bytes:
    """A synthetic, never executed 64-bit Mach-O with an embedded signature whose CodeDirectory
    has the given platform byte, identifier and team id."""
    import struct

    ident = identifier.encode() + b"\x00"
    team_b = team.encode() + b"\x00" if team else b""
    cd_fixed = 52
    ident_off = cd_fixed
    team_off = cd_fixed + len(ident) if team else 0
    cd_len = cd_fixed + len(ident) + len(team_b)
    cd = struct.pack(">IIIIIIIIIBBBBIII", 0xFADE0C02, cd_len, 0x20400, 0, 0, ident_off, 0, 0, 0,
                     32, 2, platform, 12, 0, 0, team_off) + ident + team_b
    superblob = struct.pack(">IIIII", 0xFADE0CC0, 20 + len(cd), 1, 0, 20) + cd
    header = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 1, 16, 0, 0)
    lc = struct.pack("<IIII", 0x1D, 16, 64, len(superblob))
    thin = (header + lc).ljust(64, b"\x00") + superblob
    if not fat:
        return thin
    return struct.pack(">II", 0xCAFEBABE, 1) + struct.pack(">iiIII", 0x0100000C, 0, 4096,
                                                           len(thin), 12) \
        .ljust(4096 - 8, b"\x00") + thin


@pytest.mark.parametrize("fat", [False, True])
def test_a_copy_of_an_apple_platform_binary_is_refused(interp_env, fat):
    """S-M1: a renamed copy of a macOS system program (arch, nohup, ...) passed every check."""
    fuzz, _shell, root = interp_env
    copy = root / "parser"
    copy.write_bytes(_macho(15, "com.apple.nohup", fat=fat))
    assert fuzz.macho_signature(str(copy)) == {"platform": 15, "identifier": "com.apple.nohup",
                                               "team_id": ""}
    real, why = fuzz.confine_binary(str(copy), "frida")
    assert real is None and "is an Apple platform binary" in why and "com.apple.nohup" in why


def test_a_third_party_signed_mach_o_is_accepted(interp_env):
    fuzz, _shell, root = interp_env
    target = root / "parser"
    target.write_bytes(_macho(0, "com.vendor.parser", team="ABCDE12345"))
    assert fuzz.macho_signature(str(target))["team_id"] == "ABCDE12345"
    assert fuzz.confine_binary(str(target)) == (os.path.realpath(target), "")


@pytest.mark.parametrize("junk", [b"\xcf\xfa\xed\xfe" + b"\xff" * 60, b"\xca\xfe\xba\xbe" +
                                  b"\x00\x00\x00\x05" + b"\xff" * 40, b"\x7fELF"])
def test_signature_parsing_never_fails_on_junk(tmp_path, junk):
    fuzz = _fuzz()
    f = tmp_path / "junk"
    f.write_bytes(junk)
    assert fuzz.macho_signature(str(f)) is None


@pytest.mark.parametrize("name", ["nohup", "xargs", "arch", "xcrun", "forfiles.exe",
                                  "msbuild.exe", "pcalua.exe", "cmstp.exe", "jsc", "scp", "sftp",
                                  "rsync", "tar", "zip", "screen", "less", "ed", "at"])
def test_launchers_are_refused_by_name(interp_env, name):
    fuzz, _shell, root = interp_env
    f = root / name
    f.write_bytes(b"\x7fELF launcher")
    real, why = fuzz.confine_binary(str(f))
    assert real is None and "interpreter or launcher" in why


def test_a_name_refusal_says_how_to_assess_a_product_with_that_name(interp_env):
    """NEW-2: a vendor's own patched scp is a legitimate target; the refusal says what to do."""
    fuzz, _shell, root = interp_env
    f = root / "scp"
    f.write_bytes(b"\x7fELF the vendor's scp")
    real, why = fuzz.confine_binary(str(f), "frida")
    assert real is None
    assert "If this file IS the product under assessment" in why
    assert "copy it under another name inside the target root" in why
    renamed = root / "vendor-scp"
    renamed.write_bytes(f.read_bytes())
    assert fuzz.confine_binary(str(renamed), "frida") == (os.path.realpath(renamed), "")


# --------------------------------------------------------------------------- round 2: fail closed
def _thin_unsigned(cputype: int = 0x01000007) -> bytes:
    """A synthetic, never executed, unsigned 64-bit Mach-O with no load commands."""
    import struct

    return struct.pack("<IiiIIIII", 0xFEEDFACF, cputype, 3, 2, 0, 0, 0, 0)


def _fat(slices) -> bytes:
    """A fat file holding `slices`, each at a 4 KiB boundary."""
    import struct

    table, blobs, pos = [], [], 4096 * ((8 + 20 * len(slices)) // 4096 + 1)
    for data in slices:
        table.append(struct.pack(">iiIII", 0x0100000C, 0, pos, len(data), 12))
        blobs.append((pos, data))
        pos += (len(data) // 4096 + 1) * 4096
    out = bytearray(pos)
    out[:8] = struct.pack(">II", 0xCAFEBABE, len(slices))
    out[8:8 + 20 * len(slices)] = b"".join(table)
    for at, data in blobs:
        out[at:at + len(data)] = data
    return bytes(out)


def test_seventeen_architectures_cannot_hide_an_apple_slice(interp_env):
    """N1 (poc_fat17.py): past 16 archs the parser returned "no signature" and the file ran."""
    fuzz, _shell, root = interp_env
    f = root / "parser"
    f.write_bytes(_fat([_thin_unsigned()] * 16 + [_macho(15, "com.apple.sh")]))
    real, why = fuzz.confine_binary(str(f))
    assert real is None and "Apple platform binary" in why and "com.apple.sh" in why


@pytest.mark.parametrize("count", [65, 200, 0])
def test_a_fat_header_past_the_architecture_cap_is_refused(interp_env, count):
    import struct

    fuzz, _shell, root = interp_env
    f = root / "parser"
    f.write_bytes(struct.pack(">II", 0xCAFEBABE, count) + b"\x00" * 64)
    real, why = fuzz.confine_binary(str(f))
    assert real is None and "cannot judge" in why and f"declares {count} architectures" in why


@pytest.mark.parametrize("data,said", [
    (lambda: _macho(0)[:80], "lies outside the file"),                      # signature cut off
    (lambda: _fat([_thin_unsigned(), b"\x00" * 64]), "architecture 2 is not a Mach-O image"),
    (lambda: _thin_unsigned()[:20], "header is truncated"),
])
def test_a_mach_o_that_does_not_parse_is_refused_not_taken_as_unsigned(interp_env, data, said):
    fuzz, _shell, root = interp_env
    f = root / "parser"
    f.write_bytes(data())
    real, why = fuzz.confine_binary(str(f))
    assert real is None and said in why, why


@pytest.mark.parametrize("on_mac,refused", [(True, True), (False, False)])
def test_an_unsigned_arm64_slice_is_refused_on_a_mac(interp_env, monkeypatch, on_mac, refused):
    fuzz, _shell, root = interp_env
    monkeypatch.setattr(fuzz, "_IS_MAC", on_mac)
    f = root / "parser"
    f.write_bytes(_thin_unsigned(cputype=0x0100000C))
    real, why = fuzz.confine_binary(str(f))
    assert (real is None) == refused, why
    if refused:
        assert "unsigned arm64 slice" in why


def test_all_checks_read_the_one_file_opened(interp_env, monkeypatch, tmp_path):
    """N6: the magic was read on one open and the stat taken by path; a swap in between passed.
    Here the path is swapped for a clean file right after the open: the copy of the shell that
    was opened is still what is judged, and refused."""
    fuzz, shell, root = interp_env
    target = root / "parser"
    target.write_bytes(shell.read_bytes())
    clean = tmp_path / "clean"
    clean.write_bytes(b"\x7fELF a clean target")
    real_open = fuzz._open_binary

    def open_then_swap(path):
        fh = real_open(path)
        os.replace(clean, target)
        return fh

    monkeypatch.setattr(fuzz, "_open_binary", open_then_swap)
    real, why = fuzz.confine_binary(str(target))
    assert real is None and "same contents as the interpreter" in why


def test_the_signing_identity_in_a_trace_is_labelled_unverified(frida_env, monkeypatch):
    """N2: identifier and team id are whatever the file says; anyone can sign with any."""
    frida_srv, root, _target = frida_env
    macho = root / "macho-target"
    macho.write_bytes(_macho(0, "com.vendor.parser", team="ABCDE12345"))
    out, why = _trace(frida_srv, _FakeFrida([]), monkeypatch, target=str(macho), spawn=True)
    assert why == "", why
    image = json.loads(out.splitlines()[2].split(": ", 1)[1])
    assert image["signing"] == {"identifier": "com.vendor.parser", "team_id": "ABCDE12345",
                                "verified": False}


def test_a_sigterm_while_the_spawn_table_is_locked_does_not_deadlock(frida_env, fake_exit):
    """N5: the handler runs on the thread that may hold the lock (inside _track or _kill)."""
    import signal as _signal
    import threading

    frida_srv, _root, _target = frida_env
    fake = _FakeFrida([])
    frida_srv._track(fake, 4242)
    outcome = {}

    def interrupted_inside_the_lock():
        with frida_srv._SPAWNED_LOCK:              # as if the signal landed inside _track
            try:
                frida_srv._on_terminate(_signal.SIGTERM, None)
            except _Exited as exc:
                outcome["code"] = exc.args[0]

    worker = threading.Thread(target=interrupted_inside_the_lock, daemon=True)
    worker.start()
    worker.join(timeout=5)
    assert not worker.is_alive(), "kill_spawned deadlocked on the spawn table's lock"
    assert outcome["code"] == 128 + _signal.SIGTERM and ("kill", 4242) in fake.log
    assert frida_srv._SPAWNED == {}


def test_triage_refuses_a_binary_swapped_after_the_check(interp_env, monkeypatch, tmp_path):
    """S-L3: triage_crash ran whatever sat at the path after confine_binary had looked."""
    from mcp.server.fastmcp.exceptions import ToolError

    fuzz, _shell, root = interp_env
    target = root / "parser"
    target.write_bytes(b"\x7fELF the target")
    crash = root / "crash.bin"
    crash.write_bytes(b"A" * 8)
    swapped = tmp_path / "swapped"
    swapped.write_bytes(b"\x7fELF something else")
    real_confine = fuzz.confine_binary_stat

    def confine_then_swap(binary, purpose="triage"):
        out = real_confine(binary, purpose)
        os.replace(swapped, target)
        return out

    monkeypatch.setattr(fuzz, "confine_binary_stat", confine_then_swap)
    monkeypatch.setattr(fuzz, "_run", lambda *a, **k: pytest.fail("the swapped file was run"))
    fn = getattr(fuzz.triage_crash, "fn", fuzz.triage_crash)
    with pytest.raises(ToolError, match="changed after it was checked"):
        fn(binary=str(target), crash_file=str(crash))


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


def test_a_remote_plugin_without_the_allow_flag_is_degraded_with_that_reason(no_probe_cache,
                                                                            monkeypatch):
    """The bundled bridge refuses every call to a remote plugin unless --allow-remote-ghidra."""
    monkeypatch.setattr(mcp_host, "plugin_listening",
                        lambda h, p: pytest.fail("a remote plugin must never be probed"))
    host = _ghidra_host(0, url="http://10.0.0.5:8080/")
    assert host.server_state("ghidra") == (
        "degraded", "its --ghidra-server is not on this machine and --allow-remote-ghidra is not "
                    "set, so every call is refused")
    allowed = mcp_host.MCPHost({"ghidra": {"args": ["b.py", "--ghidra-server",
                                                    "http://10.0.0.5:8080/",
                                                    "--allow-remote-ghidra"]}})
    allowed._conns = {"ghidra": _Conn()}
    assert allowed.server_state("ghidra") == ("connected", "")


def test_a_degraded_ghidra_reads_so_in_the_role_report(no_probe_cache, monkeypatch):
    from reforge import team

    monkeypatch.setattr(mcp_host, "plugin_listening", lambda host, port: False)
    host = _ghidra_host(8080)
    registry = types.SimpleNamespace(all_qualified=lambda: ["ghidra__list_functions"])
    rows = team.server_report({"host": host, "registry": registry}, {"servers": ["ghidra"]})
    assert team.format_server_report(rows) == (
        "ghidra degraded (the GhidraMCP plugin is not answering; open the target in Ghidra "
        "with the plugin enabled)")


# --------------------------------------------------------------------------- batch 28: like with like
def test_a_path_stat_that_disagrees_with_the_handle_does_not_refuse_the_spawn(frida_env,
                                                                               monkeypatch):
    """The owner's Windows run: every Frida spawn was refused as "changed between the check and
    the spawn". The key is an fstat of the open file; the re-check was `os.stat` by path, and on
    Windows the two disagree (device, file id). The re-check now opens the path and compares its
    fstat. Here the path stat is made to disagree the way Windows' does."""
    frida_srv, _root, target = frida_env
    real = os.path.realpath(target)
    path_stat = os.stat

    def windows_like_stat(p, *a, **k):
        st = path_stat(p, *a, **k)
        if isinstance(p, (str, os.PathLike)) and os.fspath(p) == real:
            fields = {n: getattr(st, n) for n in dir(st) if n.startswith("st_")}
            return types.SimpleNamespace(**{**fields, "st_dev": st.st_dev + 1})
        return st

    monkeypatch.setattr(os, "stat", windows_like_stat)
    fake = _FakeFrida([])
    out, why = _trace(frida_srv, fake, monkeypatch, target=str(target), spawn=True)
    assert why == "" and out
    assert fake.log[:2] == [("spawn", [real]), ("attach", 4242)]


def test_a_swapped_target_is_refused_without_asking_for_another_call(frida_env, monkeypatch,
                                                                     tmp_path):
    """With like-for-like checks a refusal is a real swap: a new call would meet it again."""
    frida_srv, _root, target = frida_env
    swapped = tmp_path / "swapped"
    swapped.write_bytes(b"\x7fELF another program")
    fake = _FakeFrida([], on_spawn=lambda argv: os.replace(swapped, argv[0]) or argv[0])
    out, why = _trace(frida_srv, fake, monkeypatch, target=str(target), spawn=True)
    assert out is None and "changed between the check and the spawn" in why
    assert "Run the call again" not in why and "calling again will not help" in why
    assert "Tell the operator" in why


def test_triage_refusal_after_a_swap_does_not_ask_for_another_call(tmp_path):
    from mcp.server.fastmcp.exceptions import ToolError

    fuzz = _fuzz()
    f = tmp_path / "t"
    f.write_bytes(b"\x7fELF one")
    key = fuzz.file_key(os.stat(f))
    f.unlink()
    f.write_bytes(b"\x7fELF two, another inode")
    with pytest.raises(ToolError) as exc:
        fuzz._still_the_checked_binary(str(f), key)
    assert "Run the call again" not in str(exc.value)
    assert "Calling again will not help" in str(exc.value)


def test_the_key_ignores_ctime_on_windows_only(monkeypatch):
    """On Windows `st_ctime` is the creation time, not a change time."""
    fuzz = _fuzz()
    one = types.SimpleNamespace(st_dev=1, st_ino=2, st_size=3, st_mtime_ns=4, st_ctime_ns=5)
    two = types.SimpleNamespace(st_dev=1, st_ino=2, st_size=3, st_mtime_ns=4, st_ctime_ns=6)
    assert fuzz.file_key(one) != fuzz.file_key(two)
    monkeypatch.setattr(fuzz, "IS_WIN", True)
    assert fuzz.file_key(one) == fuzz.file_key(two) == (1, 2, 3, 4, 0)
    other_inode = types.SimpleNamespace(st_dev=1, st_ino=9, st_size=3, st_mtime_ns=4,
                                        st_ctime_ns=5)
    assert fuzz.file_key(other_inode) != fuzz.file_key(one), "a swap is still another file"


@pytest.mark.skipif(not hasattr(os, "O_NOFOLLOW"), reason="no O_NOFOLLOW on this platform")
def test_a_link_at_the_checked_path_is_not_the_checked_file(tmp_path):
    """The re-check opens the path as the checks did: a final link is not followed."""
    fuzz = _fuzz()
    f = tmp_path / "t"
    f.write_bytes(b"\x7fELF one")
    key = fuzz.file_key(os.stat(f))
    assert fuzz.unchanged(str(f), key) is True
    link = tmp_path / "link"
    link.symlink_to(f)
    assert fuzz.unchanged(str(link), key) is False
