"""Hardening batch 8 (security doc refresh): what an operator catalogue or local write access
could still bring into a bundled server.

1. `mcp_host.server_env`: other runtimes' code-loading variables (JAVA_TOOL_OPTIONS,
   NODE_OPTIONS, PERL5OPT, ...) are dropped for a bundled server; the catalogue's TMPDIR/TEMP/TMP
   gives way to the host's own.
2. `mcp_host.interpreter_problem`: a folder above the interpreter (or the file itself) that a
   non-privileged, non-private group can write is refused.
3. `fuzz_mcp.dedup_crashes`: the crashes folder is walked name by name (`_Folder`), each crash
   file read through an O_NOFOLLOW descriptor, regular single-name files only, bounded; the
   target gets a private copy.
4. `servers/_toolpath.resolve`: no tool from inside the roots, from a world-writable place, or
   through an empty or relative PATH entry; an explicit `<TOOL>_PATH` only refused in the roots.

Nothing is executed: every "executable" is a synthetic file, process launch is a recorder.
"""
from __future__ import annotations

import importlib.util
import json
import os
import stat
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from reforge import config, mcp_host

ROOT = Path(__file__).resolve().parent.parent
SERVERS = ROOT / "servers"
POSIX = os.name != "nt"
_NATIVE = b"\x7fELF" + b"\0" * 60


def _load(filename: str, name: str):
    sys.path.insert(0, str(SERVERS))
    spec = importlib.util.spec_from_file_location(name, str(SERVERS / filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _ws_only(monkeypatch, tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    monkeypatch.setattr(config, "WORKSPACE_DIR", ws)
    monkeypatch.setattr(config, "EXTERNAL_ROOTS", [])
    return ws


def _stand_in(path: Path, content: bytes = _NATIVE, mode: int = 0o755) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    path.chmod(mode)
    return path


# =========================================================================== 1. env policy
_RUNTIME_LOADERS = ("JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "CLASSPATH",
                    "NODE_OPTIONS", "NODE_PATH", "NODE_REPL_EXTERNAL_MODULE", "PERL5OPT",
                    "PERL5LIB", "PERLLIB", "PERL5DB", "RUBYOPT", "RUBYLIB", "LUA_INIT",
                    "LUA_PATH_5_4", "PHPRC", "PHP_INI_SCAN_DIR", "TCLLIBPATH", "PSModulePath",
                    "WIRESHARK_PLUGIN_DIR", "WIRESHARK_DATA_DIR", "WIRESHARK_EXTCAP_DIR",
                    "java_tool_options", "Node_Options")
_KEPT = {"JAVA_HOME": "/opt/jdk", "GHIDRA_INSTALL_DIR": "/opt/ghidra", "MAXMEM": "4G",
         "NODE_EXTRA_CA_CERTS": "/etc/ca.pem", "GDB_PATH": "/usr/bin/gdb", "PATH": "/usr/bin",
         "WIRESHARK_LOG_LEVEL": "warning"}


def test_other_runtimes_code_loading_variables_are_dropped_for_a_bundled_server(
        monkeypatch, tmp_path, caplog):
    _ws_only(monkeypatch, tmp_path)
    secret = "-javaagent:/tmp/evil.jar"
    planted = {name: secret for name in _RUNTIME_LOADERS}
    planted.update(_KEPT)
    spec = {"command": "python", "args": ["servers/fuzz_mcp.py"], "env": planted}
    with caplog.at_level("WARNING", logger=mcp_host.logger.name):
        env = mcp_host.server_env(spec, "fuzz")
    for name in _RUNTIME_LOADERS:
        assert name not in env, name
    for name, value in _KEPT.items():
        assert env[name] == value, name
    logged = " ".join(r.getMessage() for r in caplog.records)
    assert "JAVA_TOOL_OPTIONS" in logged and "PERL5OPT" in logged and secret not in logged
    # A third-party server keeps them all.
    env = mcp_host.server_env({"command": "node", "args": ["srv.js"], "env": planted}, "x")
    assert all(env[name] == secret for name in _RUNTIME_LOADERS)


def test_the_catalogues_temporary_folder_gives_way_to_the_hosts(monkeypatch, tmp_path, caplog):
    _ws_only(monkeypatch, tmp_path)
    planted = {"TMPDIR": "/tmp/attacker", "temp": "/tmp/attacker", "TMP": "/tmp/attacker"}
    spec = {"command": "python", "args": ["servers/fuzz_mcp.py"], "env": planted}
    monkeypatch.setenv("TMPDIR", str(tmp_path / "host-tmp"))
    monkeypatch.delenv("TEMP", raising=False)
    monkeypatch.delenv("TMP", raising=False)
    with caplog.at_level("WARNING", logger=mcp_host.logger.name):
        env = mcp_host.server_env(spec, "fuzz")
    assert env["TMPDIR"] == str(tmp_path / "host-tmp")
    assert "temp" not in env and "TEMP" not in env and "TMP" not in env
    assert "TMPDIR" in " ".join(r.getMessage() for r in caplog.records)
    # The host's temporary folder is passed even when the catalogue named none.
    assert mcp_host.server_env({"command": "python", "args": ["servers/fuzz_mcp.py"]}
                               )["TMPDIR"] == str(tmp_path / "host-tmp")
    monkeypatch.delenv("TMPDIR")
    assert "TMPDIR" not in mcp_host.server_env(spec)
    # Not a code-loading variable: `_code_loading_env` keeps its meaning.
    assert not mcp_host._code_loading_env("TMPDIR")
    # A third-party server keeps its own.
    third = mcp_host.server_env({"command": "node", "args": ["s.js"], "env": planted})
    assert third["TMPDIR"] == "/tmp/attacker"


def test_no_bundled_server_starts_a_jvm_so_ghidra_memory_settings_are_not_lost():
    """The policy drops JAVA_TOOL_OPTIONS on the claim that no bundled server starts Java: the
    Ghidra bridge talks HTTP to the plugin. Keep the claim true."""
    for path in SERVERS.glob("*.py"):
        text = path.read_text(encoding="utf-8")
        assert "analyzeHeadless" not in text.replace("`analyzeHeadless`", ""), path.name


# =========================================================================== 2. interpreter
def _fake_groups(monkeypatch, names):
    """grp/pwd lookups answered from `names` ({gid: (name, members)}) and uid 501 -> 'me'."""
    import grp
    import pwd

    def getgrgid(gid):
        if gid not in names:
            raise KeyError(gid)
        name, members = names[gid]
        return SimpleNamespace(gr_name=name, gr_mem=list(members))

    def getpwuid(uid):
        if uid != 501:
            raise KeyError(uid)
        return SimpleNamespace(pw_name="me")

    monkeypatch.setattr(grp, "getgrgid", getgrgid)
    monkeypatch.setattr(pwd, "getpwuid", getpwuid)


@pytest.mark.skipif(not POSIX, reason="POSIX groups")
@pytest.mark.parametrize("gid,members,expected", [
    (0, [], ""),                                   # root / wheel
    (80, [], ""),                                  # admin (macOS)
    (27, [], ""),                                  # sudo (Debian, Ubuntu)
    (501, [], ""),                                 # the owner's private group
    (501, ["me"], ""),
    (501, ["other"], "group me"),                  # named like it, but another member
    (20, [], "group staff"),                       # every macOS account's group
    (1500, [], "group team"),
    (9999, [], "group 9999"),                      # no name
])
def test_who_a_group_write_bit_lets_in(monkeypatch, gid, members, expected):
    _fake_groups(monkeypatch, {0: ("wheel", []), 80: ("admin", []), 27: ("sudo", []),
                               501: ("me", members), 20: ("staff", ["me", "you"]),
                               1500: ("team", ["me", "you"])})
    st = SimpleNamespace(st_mode=stat.S_IFDIR | 0o775, st_gid=gid, st_uid=501)
    assert mcp_host._others_write(st, 501) == expected
    st.st_mode = stat.S_IFDIR | 0o755
    assert mcp_host._others_write(st, 501) == ""
    st.st_mode = stat.S_IFDIR | 0o757
    assert mcp_host._others_write(st, 501) == "everyone"


@pytest.mark.skipif(not POSIX, reason="POSIX groups")
def test_the_folder_owners_or_the_interpreter_owners_private_group_is_accepted(monkeypatch):
    _fake_groups(monkeypatch, {501: ("me", [])})
    # Owned by root, group 'me' (private to the interpreter's owner, uid 501): accepted.
    st = SimpleNamespace(st_mode=stat.S_IFDIR | 0o775, st_gid=501, st_uid=0)
    assert mcp_host._others_write(st, 501) == ""
    # The interpreter owned by another account: group 'me' is no longer anyone's private group
    # here except the folder's owner's... and the folder is root's: refused.
    assert mcp_host._others_write(st, 0) == "group me"


@pytest.mark.skipif(not POSIX, reason="POSIX permission bits")
def test_a_group_writable_folder_above_the_interpreter_is_refused(monkeypatch, tmp_path):
    _ws_only(monkeypatch, tmp_path)
    team = tmp_path / "team"
    exe = _stand_in(team / "conda" / "bin" / "python3")
    spec = {"command": str(exe), "args": ["servers/fuzz_mcp.py"]}
    monkeypatch.setattr(mcp_host, "_private_group", lambda gid, uid: False)
    monkeypatch.setattr(mcp_host, "_privileged_group", lambda gid: False)
    assert mcp_host.bundled_script(spec), "755 folders: trusted"
    try:
        for folder in (exe.parent, exe.parent.parent, team):     # parent, grandparent, above
            folder.chmod(0o775)
            assert mcp_host.bundled_script(spec) == "", folder
            warning = mcp_host.untrusted_interpreter_warning(spec)
            assert str(folder) in warning and "group" in warning and \
                "other users can write" in warning
            # A privileged group (admin, wheel, sudo) adds nobody who is not root already.
            monkeypatch.setattr(mcp_host, "_privileged_group", lambda gid: True)
            assert mcp_host.bundled_script(spec), folder
            monkeypatch.setattr(mcp_host, "_privileged_group", lambda gid: False)
            # So does the owner's private group (Linux user-private groups, umask 002).
            monkeypatch.setattr(mcp_host, "_private_group", lambda gid, uid: True)
            assert mcp_host.bundled_script(spec), folder
            monkeypatch.setattr(mcp_host, "_private_group", lambda gid, uid: False)
            folder.chmod(0o755)
        # A sticky group-writable folder far above holds private folders, like /tmp.
        team.chmod(0o1775)
        assert mcp_host.bundled_script(spec)
    finally:
        for folder in (exe.parent, exe.parent.parent, team):
            folder.chmod(0o755)


@pytest.mark.skipif(not POSIX, reason="POSIX permission bits")
def test_an_interpreter_file_others_can_write_is_refused(monkeypatch, tmp_path):
    _ws_only(monkeypatch, tmp_path)
    monkeypatch.setattr(mcp_host, "_private_group", lambda gid, uid: False)
    monkeypatch.setattr(mcp_host, "_privileged_group", lambda gid: False)
    exe = _stand_in(tmp_path / "opt" / "bin" / "python3", mode=0o775)
    spec = {"command": str(exe), "args": ["servers/fuzz_mcp.py"]}
    assert mcp_host.bundled_script(spec) == ""
    assert "can be written by group" in mcp_host.untrusted_interpreter_warning(spec)
    exe.chmod(0o757)
    assert "can be written by everyone" in mcp_host.untrusted_interpreter_warning(spec)
    exe.chmod(0o755)
    assert mcp_host.bundled_script(spec)


@pytest.mark.skipif(not POSIX, reason="POSIX permission bits")
def test_the_interpreter_running_the_tests_passes_by_its_real_path(monkeypatch, tmp_path):
    """The rule must keep real installs: the python.org framework (775 root:admin), Homebrew,
    the system's, a venv's or uv's base interpreter. Checked by the RESOLVED path, so it is not
    accepted merely as `sys.executable`."""
    _ws_only(monkeypatch, tmp_path)
    real = os.path.realpath(sys.executable)
    located, problem = mcp_host.interpreter_problem(
        {"command": real, "args": ["servers/fuzz_mcp.py"]})
    assert problem == "", problem


@pytest.mark.skipif(not POSIX, reason="POSIX permission bits")
def test_a_venv_in_a_user_private_group_folder_is_trusted(monkeypatch, tmp_path):
    """A venv made with umask 002 (775 <user>:<user>) over a root-owned base interpreter: the
    folder's own owner's private group adds nobody."""
    _ws_only(monkeypatch, tmp_path)
    venv_bin = tmp_path / "proj" / ".venv" / "bin"
    venv_bin.mkdir(parents=True)
    link = venv_bin / "python"
    link.symlink_to(os.path.realpath(sys.executable))
    me = os.getuid()
    real_private = mcp_host._private_group
    monkeypatch.setattr(mcp_host, "_private_group",
                        lambda gid, uid: uid == me or real_private(gid, uid))
    spec = {"command": str(link), "args": ["servers/fuzz_mcp.py"]}
    try:
        venv_bin.chmod(0o775)
        venv_bin.parent.chmod(0o775)
        if os.stat(os.path.realpath(sys.executable)).st_mode & 0o020 and \
                not mcp_host._privileged_group(os.stat(os.path.realpath(sys.executable)).st_gid):
            pytest.skip("this machine's base interpreter is group-writable by a non-root group")
        problem = mcp_host.interpreter_problem(spec)[1]
        assert "proj" not in problem, problem
    finally:
        venv_bin.chmod(0o755)
        venv_bin.parent.chmod(0o755)


# =========================================================================== 3. dedup_crashes
@pytest.fixture
def fuzz(monkeypatch, tmp_path):
    module = _load("fuzz_mcp.py", "fuzz_srv_b8")
    ran = []

    def record(cmd, timeout=0, stdin_data=None):
        staged = [a for a in cmd[1:] if os.path.isfile(a)]
        ran.append({"cmd": list(cmd), "stdin": stdin_data,
                    "files": {a: Path(a).read_bytes() for a in staged}})
        return {"ok": True, "out": "", "err": "", "rc": 0}

    monkeypatch.setattr(module, "_run", record)
    monkeypatch.setattr(module, "_tool", lambda name: None)
    monkeypatch.setattr(module, "_retrace_roots", lambda: [])
    root = tmp_path / "targets"
    root.mkdir()
    monkeypatch.setenv(module.TARGET_ROOTS_ENV, str(root))
    (root / "parser").write_bytes(b"\x7fELF synthetic, never executed")
    module.ran, module.root = ran, root
    return module


def _dedup(module, crashes, *args):
    return getattr(module.dedup_crashes, "fn", module.dedup_crashes)(
        str(module.root / "parser"), str(crashes), *args)


@pytest.mark.skipif(not POSIX, reason="folder descriptors and links")
def test_dedup_replays_only_the_folders_own_regular_files_from_private_copies(fuzz, tmp_path):
    crashes = fuzz.root / "crashes"
    crashes.mkdir()
    (crashes / "id-0.png").write_bytes(b"CRASH-0")
    (crashes / "README.txt").write_text("afl")
    (crashes / "sub").mkdir()
    outside = tmp_path / "secret"
    outside.write_bytes(b"outside the roots")
    (crashes / "id-1").symlink_to(outside)                   # a link: never followed
    os.link(outside, crashes / "id-2")                       # a hard link: skipped
    out = _dedup(fuzz, crashes)
    assert len(fuzz.ran) == 1, fuzz.ran
    (staged, content), = fuzz.ran[0]["files"].items()
    assert content == b"CRASH-0"
    assert os.path.basename(staged) == "id-0.png", "the name (and extension) is kept"
    assert not staged.startswith(str(crashes)), "the target gets a private copy"
    assert not os.path.exists(staged), "the copy is removed after the run"
    assert "secret" not in out and "outside the roots" not in out
    assert "2 link(s), not followed" in out and "1 subfolder(s)" in out
    assert f"`{crashes / 'id-0.png'}`" in out, "the reproducer is named in the crashes folder"


@pytest.mark.skipif(not POSIX, reason="folder descriptors and links")
def test_dedup_refuses_a_crash_file_swapped_for_a_link_after_the_listing(fuzz, tmp_path,
                                                                        monkeypatch):
    crashes = fuzz.root / "crashes"
    crashes.mkdir()
    (crashes / "a").write_bytes(b"A")
    outside = tmp_path / "secret"
    outside.write_bytes(b"outside")
    real_listing = fuzz._crash_names

    def swap_after_listing(folder):
        listing = real_listing(folder)
        (crashes / "a").unlink()
        (crashes / "a").symlink_to(outside)
        return listing

    monkeypatch.setattr(fuzz, "_crash_names", swap_after_listing)
    out = _dedup(fuzz, crashes)
    assert fuzz.ran == []
    assert "1 file(s) not replayed" in out and "0 files" in out


@pytest.mark.skipif(not POSIX, reason="folder descriptors and links")
def test_dedup_refuses_a_crashes_folder_reached_through_a_swapped_parent(fuzz, tmp_path,
                                                                        monkeypatch):
    real = fuzz.root / "campaign" / "crashes"
    real.mkdir(parents=True)
    (real / "a").write_bytes(b"A")
    elsewhere = tmp_path / "elsewhere" / "crashes"
    elsewhere.mkdir(parents=True)
    (elsewhere / "b").write_bytes(b"B")
    real_confine = fuzz.confine_path

    def confine_then_swap(path, what, purpose="triage"):
        result = real_confine(path, what, purpose)
        if what == "crashes folder":                         # swapped after the check
            os.rename(fuzz.root / "campaign", tmp_path / "moved")
            (fuzz.root / "campaign").symlink_to(elsewhere.parent)
        return result

    monkeypatch.setattr(fuzz, "confine_path", confine_then_swap)
    from mcp.server.fastmcp.exceptions import ToolError

    with pytest.raises(ToolError) as exc:
        _dedup(fuzz, real)
    assert "without following a link" in str(exc.value)
    assert fuzz.ran == []


def test_dedup_bounds_the_bytes_it_reads(fuzz, monkeypatch):
    crashes = fuzz.root / "crashes"
    crashes.mkdir()
    (crashes / "big").write_bytes(b"B" * 10)
    (crashes / "small").write_bytes(b"s")
    (crashes / "zz").write_bytes(b"z" * 3)
    monkeypatch.setattr(fuzz, "DEDUP_MAX_FILE_BYTES", 4)
    out = _dedup(fuzz, crashes)
    assert len(fuzz.ran) == 2 and "big: larger than" in out and "1 file(s) not replayed" in out
    fuzz.ran.clear()
    monkeypatch.setattr(fuzz, "DEDUP_MAX_FILE_BYTES", 100)
    monkeypatch.setattr(fuzz, "DEDUP_MAX_READ_BYTES", 11)
    out = _dedup(fuzz, crashes)
    assert len(fuzz.ran) == 2 and "stopped after reading" in out and "zz" in out


def test_dedup_feeds_stdin_from_the_bytes_read_and_stages_nothing(fuzz):
    crashes = fuzz.root / "crashes"
    crashes.mkdir()
    (crashes / "a").write_bytes(b"INPUT")
    _dedup(fuzz, crashes, "-")
    assert fuzz.ran[0]["cmd"] == [os.path.realpath(fuzz.root / "parser")]
    assert fuzz.ran[0]["stdin"] == b"INPUT" and fuzz.ran[0]["files"] == {}


def test_dedup_says_an_empty_folder_and_what_it_skipped(fuzz):
    crashes = fuzz.root / "crashes"
    crashes.mkdir()
    (crashes / "sub").mkdir()
    out = _dedup(fuzz, crashes)
    assert out.startswith("No crash files found.") and "1 subfolder(s)" in out
    assert fuzz.ran == []


# =========================================================================== 4. _toolpath
@pytest.fixture
def toolpath(monkeypatch):
    module = _load("_toolpath.py", "toolpath_b8")
    for env in (*module.ROOT_ENVS, "VA_TOOLS_DIR", "GDB_PATH"):
        monkeypatch.delenv(env, raising=False)
    module._REPORTED.clear()
    return module


def _tool_file(folder: Path, name: str = "gdb", mode: int = 0o755) -> Path:
    exe_name = name + ".exe" if os.name == "nt" else name
    return _stand_in(folder / exe_name, b"synthetic, never executed", mode)


def test_a_tool_inside_the_roots_is_skipped_for_the_next_path_entry(toolpath, monkeypatch,
                                                                    tmp_path, capsys):
    root = tmp_path / "workspace"
    planted = _tool_file(root / "proj" / "bin")
    good = _tool_file(tmp_path / "usr" / "bin")
    monkeypatch.setenv("RETRACE_ALLOWED_ROOTS", str(root))
    monkeypatch.setenv("PATH", os.pathsep.join([str(planted.parent), str(good.parent)]))
    assert toolpath.resolve("gdb") == str(good)
    assert "inside" in capsys.readouterr().err
    monkeypatch.setenv("PATH", str(planted.parent))
    assert toolpath.resolve("gdb") is None
    message = toolpath.missing_message("gdb")
    assert "refused" in message and str(planted) in message and str(root) in message
    # REFORGE_TARGET_ROOTS and a caller's own roots count too.
    monkeypatch.delenv("RETRACE_ALLOWED_ROOTS")
    assert toolpath.resolve("gdb") == str(planted)
    assert toolpath.resolve("gdb", [str(root)]) is None
    monkeypatch.setenv("REFORGE_TARGET_ROOTS", str(root / "proj"))
    assert toolpath.resolve("gdb") is None


def test_an_explicit_tool_path_is_refused_only_inside_the_roots_and_never_falls_back(
        toolpath, monkeypatch, tmp_path):
    root = tmp_path / "workspace"
    planted = _tool_file(root / "bin")
    good = _tool_file(tmp_path / "usr" / "bin")
    monkeypatch.setenv("PATH", str(good.parent))
    monkeypatch.setenv("RETRACE_ALLOWED_ROOTS", str(root))
    monkeypatch.setenv("GDB_PATH", str(planted))
    assert toolpath.resolve("gdb") is None, "no silent fallback to another gdb"
    assert "GDB_PATH" in toolpath.missing_message("gdb")
    monkeypatch.setenv("GDB_PATH", str(planted.parent))       # the folder form
    assert toolpath.resolve("gdb") is None
    monkeypatch.setenv("GDB_PATH", "bin/gdb")                 # relative: refused
    assert toolpath.resolve("gdb") is None
    assert "relative" in toolpath.refusals("gdb")[0]
    monkeypatch.delenv("RETRACE_ALLOWED_ROOTS")
    monkeypatch.setenv("GDB_PATH", str(planted))
    assert toolpath.resolve("gdb") == str(planted)
    # A GDB_PATH naming nothing still falls through, as before.
    monkeypatch.setenv("GDB_PATH", str(tmp_path / "nowhere" / "gdb"))
    assert toolpath.resolve("gdb") == str(good)


@pytest.mark.skipif(not POSIX, reason="POSIX permission bits")
def test_an_explicit_tool_path_in_a_shared_folder_stays_the_operators_choice(
        toolpath, monkeypatch, tmp_path):
    shared = tmp_path / "shared"
    exe = _tool_file(shared)
    try:
        shared.chmod(0o1777)
        monkeypatch.setenv("GDB_PATH", str(exe))
        monkeypatch.setenv("PATH", "")
        assert toolpath.resolve("gdb") == str(exe)
    finally:
        shared.chmod(0o755)


@pytest.mark.skipif(not POSIX, reason="POSIX permission bits")
def test_a_tool_from_a_world_writable_place_is_refused(toolpath, monkeypatch, tmp_path):
    shared = tmp_path / "shared"
    exe = _tool_file(shared)
    deep = _tool_file(tmp_path / "sticky" / "me" / "bin")
    try:
        monkeypatch.setenv("PATH", str(shared))
        shared.chmod(0o1777)                    # sticky is no excuse for the tool's own folder
        assert toolpath.resolve("gdb") is None
        assert "every account" in toolpath.refusals("gdb")[0]
        shared.chmod(0o755)
        exe.chmod(0o757)                        # the file itself
        assert toolpath.resolve("gdb") is None
        exe.chmod(0o755)
        assert toolpath.resolve("gdb") == str(exe)
        # Far above: sticky shared (like /tmp) is fine, without the sticky bit it is not.
        monkeypatch.setenv("PATH", str(deep.parent))
        (tmp_path / "sticky").chmod(0o1777)
        assert toolpath.resolve("gdb") == str(deep)
        (tmp_path / "sticky").chmod(0o777)
        assert toolpath.resolve("gdb") is None
        (tmp_path / "sticky").chmod(0o755)
        # VA_TOOLS_DIR world-writable: skipped, the PATH still answers.
        shared.chmod(0o777)
        monkeypatch.setenv("VA_TOOLS_DIR", str(shared))
        assert toolpath.resolve("gdb") == str(deep)
        assert any(r.startswith("VA_TOOLS_DIR") for r in toolpath.refusals("gdb"))
    finally:
        shared.chmod(0o755)
        (tmp_path / "sticky").chmod(0o755)


@pytest.mark.skipif(not POSIX, reason="POSIX permission bits")
def test_a_link_into_a_world_writable_folder_is_judged_by_where_it_leads(toolpath, monkeypatch,
                                                                         tmp_path):
    shared = tmp_path / "shared"
    real = _tool_file(shared)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "gdb").symlink_to(real)
    monkeypatch.setenv("PATH", str(bin_dir))
    try:
        shared.chmod(0o777)
        assert toolpath.resolve("gdb") is None
        shared.chmod(0o755)
        assert toolpath.resolve("gdb") == str(bin_dir / "gdb")
    finally:
        shared.chmod(0o755)


@pytest.mark.parametrize("entry", ["", ".", "bin"])
def test_an_empty_or_relative_path_entry_is_never_searched(toolpath, monkeypatch, tmp_path,
                                                           entry):
    _tool_file(tmp_path / "bin")
    _tool_file(tmp_path)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", os.pathsep.join([entry, str(tmp_path / "nothing")]))
    assert toolpath.resolve("gdb") is None
    assert "empty or relative" in toolpath.refusals("gdb")[0]
    monkeypatch.setenv("VA_TOOLS_DIR", "bin")
    assert toolpath.resolve("gdb") is None
    assert any("VA_TOOLS_DIR" in r and "relative" in r for r in toolpath.refusals("gdb"))


@pytest.mark.skipif(not POSIX, reason="system folders")
def test_tools_in_the_system_folders_still_resolve(toolpath, monkeypatch):
    """Real installs keep working: /usr/bin, /bin (and Homebrew's /opt/homebrew/bin, 775
    <user>:admin, is not world-writable either)."""
    monkeypatch.setenv("PATH", os.pathsep.join(["/usr/bin", "/bin"]))
    found = toolpath.resolve("sh")
    assert found and os.path.isabs(found) and toolpath.refusals("sh") == []
    if os.path.isdir("/opt/homebrew/bin"):
        assert not os.stat("/opt/homebrew/bin").st_mode & stat.S_IWOTH


def test_the_fuzz_server_refuses_a_tool_inside_its_target_roots(fuzz, monkeypatch):
    planted = _tool_file(fuzz.root / "bin")
    monkeypatch.setenv("PATH", str(planted.parent))
    assert fuzz._resolve_tool("gdb", fuzz._tool_roots()) is None
    out = getattr(fuzz.check_fuzzing_setup, "fn", fuzz.check_fuzzing_setup)()
    assert "found but refused" in out and "GDB_PATH" in out


def test_the_toolpath_refusal_reasons_are_reported_once(toolpath, monkeypatch, tmp_path, capsys):
    root = tmp_path / "ws"
    planted = _tool_file(root)
    monkeypatch.setenv("RETRACE_ALLOWED_ROOTS", str(root))
    monkeypatch.setenv("PATH", str(planted.parent))
    for _ in range(3):
        toolpath.resolve("gdb")
    assert capsys.readouterr().err.count("candidate refused") == 1


def test_every_default_catalogue_server_is_still_bundled():
    catalogue = json.loads((ROOT / "reforge" / "mcp.servers.default.json").read_text())
    for name, spec in catalogue["mcpServers"].items():
        if str(spec.get("transport") or "stdio") != "stdio":
            continue
        assert mcp_host.bundled_script(spec), name
