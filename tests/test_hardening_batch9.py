"""Hardening batch 9: Windows system tools and the one crash file triage replays.

1. `servers/_toolpath.system32`: winsec starts `icacls` and `sc` from the host's absolute
   `%SystemRoot%\\System32`, never by bare name (CreateProcess searches the current folder
   first, where an analysed `icacls.exe` may sit). A relative SystemRoot is refused; a missing
   tool is said with its expected path; off Windows nothing is started.
2. `fuzz_mcp.triage_crash`: the crash file is confined before anything says whether it exists,
   read like `dedup_crashes` reads each file (one O_NOFOLLOW descriptor, regular single-name
   files, at most 32 MB) and the target gets a private copy (or the bytes read, on stdin).

Nothing is executed: every "executable" is a synthetic file, process launch is a recorder.
"""
from __future__ import annotations

import ast
import importlib.util
import json
import os
import stat
import sys
from pathlib import Path

import pytest
from mcp.server.fastmcp.exceptions import ToolError

from reforge import mcp_host

ROOT = Path(__file__).resolve().parent.parent
SERVERS = ROOT / "servers"
POSIX = os.name != "nt"


def _load(filename: str, name: str):
    sys.path.insert(0, str(SERVERS))
    spec = importlib.util.spec_from_file_location(name, str(SERVERS / filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _stand_in(path: Path, content: bytes = b"MZ never executed") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    return path


# =========================================================================== 1. system32
@pytest.fixture
def toolpath(monkeypatch):
    module = _load("_toolpath.py", "toolpath_b9")
    monkeypatch.setattr(module, "IS_WIN", True)
    return module


@pytest.fixture
def windows(tmp_path, monkeypatch):
    """A fake Windows folder holding icacls.exe and sc.exe, a planted icacls.exe in the current
    folder, and a PATH that would find it."""
    system_root = tmp_path / "Windows"
    tools = {name: _stand_in(system_root / "System32" / f"{name}.exe") for name in ("icacls", "sc")}
    planted = _stand_in(tmp_path / "cwd" / "icacls.exe", b"MZ the analysed program")
    _stand_in(tmp_path / "cwd" / "sc.exe", b"MZ the analysed program")
    monkeypatch.chdir(planted.parent)
    monkeypatch.setenv("PATH", os.pathsep.join([".", str(planted.parent)]))
    monkeypatch.setenv("SystemRoot", str(system_root))
    monkeypatch.setenv("ICACLS_PATH", str(planted))          # never read for a system tool
    return tools


def test_system_tools_come_from_the_hosts_system_root_only(toolpath, windows):
    assert toolpath.system32("icacls") == (str(windows["icacls"]), "")
    assert toolpath.system32("sc") == (str(windows["sc"]), "")
    assert toolpath.system32("sc.exe") == (str(windows["sc"]), ""), "an extension is kept"


@pytest.mark.parametrize("value", ["Windows", os.path.join("relative", "Windows"), "."])
def test_a_relative_system_root_is_refused(toolpath, windows, monkeypatch, value):
    monkeypatch.setenv("SystemRoot", value)
    exe, why = toolpath.system32("icacls")
    assert exe is None and "relative" in why and "SystemRoot" in why
    assert toolpath.powershell() is None or "cwd" not in toolpath.powershell()


def test_an_unset_system_root_is_refused(toolpath, windows, monkeypatch):
    monkeypatch.delenv("SystemRoot")
    exe, why = toolpath.system32("icacls")
    assert exe is None and "SystemRoot is not set" in why and "C:\\Windows" in why


def test_a_missing_system_tool_is_said_with_its_expected_path(toolpath, windows):
    windows["icacls"].unlink()
    exe, why = toolpath.system32("icacls")
    assert exe is None
    assert str(windows["icacls"]) in why and "SystemRoot" in why
    assert "cwd" not in why, "no fallback to the planted copy"


@pytest.mark.parametrize("name", ["", "..\\icacls", "../icacls", "System32/icacls",
                                  "C:\\Windows\\System32\\icacls"])
def test_only_a_bare_tool_name_is_looked_up(toolpath, windows, name):
    exe, why = toolpath.system32(name)
    assert exe is None and "bare tool name" in why


def test_off_windows_no_system_tool_is_resolved(toolpath, windows, monkeypatch):
    monkeypatch.setattr(toolpath, "IS_WIN", False)
    exe, why = toolpath.system32("icacls")
    assert exe is None and "Windows system tool" in why


# --------------------------------------------------------------------------- winsec
@pytest.fixture
def winsec(monkeypatch):
    module = _load("winsec_mcp.py", "winsec_b9")
    shared = sys.modules[module._system32.__module__]       # the `_toolpath` winsec imported
    monkeypatch.setattr(shared, "IS_WIN", True)
    monkeypatch.setattr(module, "IS_WIN", True)
    ran = []

    def record(cmd, timeout=60):
        ran.append(list(cmd))
        return {"ok": True, "out": "", "err": "", "rc": 0}

    monkeypatch.setattr(module, "_run", record)
    module.ran = ran
    return module


def test_winsec_starts_icacls_by_absolute_path(winsec, windows, tmp_path):
    res = winsec._audit_acl(str(tmp_path / "app.exe"))
    assert "error" not in res, res
    assert winsec.ran == [[str(windows["icacls"]), str(tmp_path / "app.exe")]]


def test_winsec_starts_sc_by_absolute_path(winsec, windows, tmp_path, monkeypatch):
    image = _stand_in(tmp_path / "svc" / "svc.exe")
    row = f"Svc|\"{image}\"|Auto|LocalSystem|Running\r\n"
    monkeypatch.setattr(winsec, "_powershell", lambda script, timeout=90: {"ok": True, "out": row})
    out = winsec._service_audit("Svc")
    tools = [cmd[0] for cmd in winsec.ran]
    assert tools and set(tools) == {str(windows["icacls"]), str(windows["sc"])}, tools
    assert [str(windows["sc"]), "sdshow", "Svc"] in winsec.ran
    assert "NOT checked" not in out


def test_winsec_says_a_relative_system_root_and_starts_nothing(winsec, windows, tmp_path,
                                                               monkeypatch):
    monkeypatch.setenv("SystemRoot", "Windows")
    target = _stand_in(tmp_path / "app.exe")
    with pytest.raises(ToolError, match="relative"):
        winsec.acl_audit(str(target))
    with pytest.raises(ToolError, match="Nothing was audited"):
        winsec._install_dir_audit(str(tmp_path))
    assert winsec.ran == []


def test_a_missing_icacls_fails_the_walk_instead_of_reporting_it_clean(winsec, windows,
                                                                       tmp_path):
    windows["icacls"].unlink()
    _stand_in(tmp_path / "install" / "app.exe")
    with pytest.raises(ToolError) as exc:
        winsec._install_dir_audit(str(tmp_path / "install"))
    assert str(windows["icacls"]) in str(exc.value) and "Nothing was audited" in str(exc.value)
    assert winsec.ran == []


def test_a_missing_sc_is_said_in_the_service_report(winsec, windows, tmp_path, monkeypatch):
    windows["sc"].unlink()
    row = f"Svc|{tmp_path / 'nowhere' / 'svc.exe'}|Auto|LocalSystem|Running\r\n"
    monkeypatch.setattr(winsec, "_powershell", lambda script, timeout=90: {"ok": True, "out": row})
    out = winsec._service_audit("Svc")
    assert "service DACLs NOT checked" in out and str(windows["sc"]) in out
    assert "in the checks that ran" in out
    assert not [cmd for cmd in winsec.ran if cmd[0].endswith("sc.exe")]


def test_off_windows_winsec_starts_no_system_tool(monkeypatch):
    module = _load("winsec_mcp.py", "winsec_b9_posix")
    monkeypatch.setattr(module, "IS_WIN", False)
    monkeypatch.setattr(module, "_run", lambda *a, **k: pytest.fail("a process was started"))
    assert module._run_system("icacls", ["x"]) == {"ok": False,
                                                   "err": "executable not found: icacls"}
    with pytest.raises(ToolError, match="requires Windows"):
        module.acl_audit(__file__)


@pytest.mark.parametrize("server", ["winsec_mcp.py", "driver_mcp.py"])
def test_no_process_is_started_by_a_bare_literal_name(server):
    """Every `_run([...])` starts a resolved path: a string literal first is a bare name that
    CreateProcess would look up in the current folder first."""
    tree = ast.parse((SERVERS / server).read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call) and getattr(node.func, "id", "") == "_run"
                and node.args and isinstance(node.args[0], ast.List) and node.args[0].elts):
            first = node.args[0].elts[0]
            assert not (isinstance(first, ast.Constant) and isinstance(first.value, str)), (
                f"{server}:{node.lineno} starts {first.value!r} by bare name")


# =========================================================================== 2. triage_crash
@pytest.fixture
def fuzz(monkeypatch, tmp_path):
    module = _load("fuzz_mcp.py", "fuzz_srv_b9")
    ran = []

    def record(cmd, timeout=0, stdin_data=None):
        staged = [a for a in cmd[1:] if os.path.isfile(a)]
        ran.append({"cmd": list(cmd), "stdin": stdin_data,
                    "files": {a: Path(a).read_bytes() for a in staged},
                    "modes": {a: stat.S_IMODE(os.stat(os.path.dirname(a)).st_mode)
                              for a in staged}})
        return {"ok": True, "out": "", "err": "", "rc": 0}

    monkeypatch.setattr(module, "_run", record)
    monkeypatch.setattr(module, "_tool", lambda name: None)
    monkeypatch.setattr(module, "_retrace_roots", lambda: [])
    monkeypatch.delenv(module.HOST_ROOTS_ENV, raising=False)
    root = tmp_path / "targets"
    root.mkdir()
    monkeypatch.setenv(module.TARGET_ROOTS_ENV, str(root))
    (root / "parser").write_bytes(b"\x7fELF synthetic, never executed")
    module.ran, module.root = ran, root
    return module


def _triage(module, crash, args_template="@@"):
    fn = getattr(module.triage_crash, "fn", module.triage_crash)
    return fn(binary=str(module.root / "parser"), crash_file=str(crash),
              args_template=args_template, timeout=5)


def _refusal(module, crash, args_template="@@") -> str:
    with pytest.raises(ToolError) as exc:
        _triage(module, crash, args_template)
    assert module.ran == [], "nothing may run after a refusal"
    return str(exc.value)


def test_triage_runs_the_target_on_a_private_copy(fuzz):
    crash = fuzz.root / "crashes" / "id-0.png"
    _stand_in(crash, b"CRASH-0")
    out = _triage(fuzz, crash)
    assert len(fuzz.ran) == 1
    (staged, content), = fuzz.ran[0]["files"].items()
    assert content == b"CRASH-0"
    assert os.path.basename(staged) == "id-0.png", "the name (and extension) is kept"
    assert not os.path.realpath(staged).startswith(os.path.realpath(fuzz.root) + os.sep)
    if POSIX:
        assert fuzz.ran[0]["modes"][staged] == 0o700, "a private folder"
    assert not os.path.exists(staged), "the copy goes with the call"
    assert out.splitlines()[0] == "# Triage: id-0.png"
    assert f"crash file: `{crash}`" in out, "the report names the file the analyst gave"


@pytest.mark.skipif(not POSIX, reason="symbolic links")
def test_a_crash_file_that_is_a_link_is_refused(fuzz):
    real = _stand_in(fuzz.root / "crashes" / "real", b"A")
    link = fuzz.root / "crashes" / "link"
    link.symlink_to(real)
    why = _refusal(fuzz, link)
    assert "symbolic link" in why and "Nothing was run" in why


@pytest.mark.skipif(not POSIX, reason="symbolic links")
def test_a_link_outside_the_roots_gets_only_the_plain_refusal(fuzz, tmp_path):
    real = _stand_in(fuzz.root / "crashes" / "real", b"A")
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    (outside / "link").symlink_to(real)
    why = _refusal(fuzz, outside / "link")
    assert "is outside the directories this server may use" in why
    assert "symbolic link" not in why


@pytest.mark.skipif(not POSIX, reason="symbolic links")
def test_a_crash_file_swapped_for_a_link_after_the_check_is_refused(fuzz, tmp_path,
                                                                   monkeypatch):
    crash = _stand_in(fuzz.root / "crash", b"A")
    secret = _stand_in(tmp_path / "secret", b"outside the roots")
    real_confine = fuzz.confine_path

    def confine_then_swap(path, what, purpose="triage"):
        result = real_confine(path, what, purpose)
        if what == "crash file":
            crash.unlink()
            crash.symlink_to(secret)
        return result

    monkeypatch.setattr(fuzz, "confine_path", confine_then_swap)
    why = _refusal(fuzz, crash)
    assert "symbolic link" in why and "outside the roots" not in why


def _swap_parent(fuzz, tmp_path):
    os.rename(fuzz.root / "campaign", tmp_path / "moved")
    (fuzz.root / "campaign").symlink_to(tmp_path / "elsewhere")


@pytest.mark.skipif(not POSIX, reason="folder descriptors and links")
@pytest.mark.parametrize("when", ["after the check", "while the folder is opened"])
def test_a_crash_file_reached_through_a_swapped_parent_is_refused(fuzz, tmp_path, monkeypatch,
                                                                 when):
    _stand_in(fuzz.root / "campaign" / "crash", b"A")
    _stand_in(tmp_path / "elsewhere" / "crash", b"outside the roots")
    if when == "after the check":
        real_confine = fuzz.confine_path

        def confine_then_swap(path, what, purpose="triage"):
            result = real_confine(path, what, purpose)
            if what == "crash file":
                _swap_parent(fuzz, tmp_path)
            return result

        monkeypatch.setattr(fuzz, "confine_path", confine_then_swap)
    else:
        real_open = fuzz._open_confined_dir

        def swap_then_open(real, create=False):
            _swap_parent(fuzz, tmp_path)
            return real_open(real, create)

        monkeypatch.setattr(fuzz, "_open_confined_dir", swap_then_open)
    why = _refusal(fuzz, fuzz.root / "campaign" / "crash")
    assert why.startswith("refused:") and "outside the roots" not in why
    if when != "after the check":
        assert "without following a link" in why


@pytest.mark.skipif(not hasattr(os, "link"), reason="hard links")
def test_a_hard_linked_crash_file_is_refused(fuzz, tmp_path):
    crash = _stand_in(fuzz.root / "crash", b"A")
    os.link(crash, fuzz.root / "other-name")
    why = _refusal(fuzz, crash)
    assert "more than one name" in why and "cp" in why


def test_an_oversize_crash_file_is_refused(fuzz, monkeypatch):
    assert fuzz.DEDUP_MAX_FILE_BYTES == 32 * 1024 * 1024
    monkeypatch.setattr(fuzz, "DEDUP_MAX_FILE_BYTES", 4)
    crash = _stand_in(fuzz.root / "big", b"B" * 10)
    why = _refusal(fuzz, crash)
    assert "larger than" in why and "afl-tmin" in why
    why = _refusal(fuzz, crash, "-")
    assert "larger than" in why, "stdin mode reads through the same cap"


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="FIFOs")
def test_a_fifo_is_refused_without_blocking(fuzz):
    fifo = fuzz.root / "fifo"
    os.mkfifo(fifo)
    why = _refusal(fuzz, fifo)
    assert "not a regular file" in why


def test_a_missing_path_outside_the_roots_answers_as_an_existing_one(fuzz, tmp_path):
    outside = tmp_path / "outside"
    existing = _stand_in(outside / "present", b"A")
    missing = outside / "absent"
    said_existing = _refusal(fuzz, existing)
    said_missing = _refusal(fuzz, missing)
    assert "not found" not in said_missing
    assert said_missing.replace(str(missing), "<path>") == \
        said_existing.replace(str(existing), "<path>")
    gone = outside / "no-such-folder" / "absent"
    assert _refusal(fuzz, gone).replace(str(gone), "<path>") == \
        said_existing.replace(str(existing), "<path>")


def test_a_missing_path_inside_the_roots_is_said_so(fuzz):
    why = _refusal(fuzz, fuzz.root / "absent")
    assert why.startswith("crash file not found:")
    why = _refusal(fuzz, fuzz.root / "no-such-folder" / "absent")
    assert why.startswith("crash file not found:")


def test_stdin_mode_feeds_the_bytes_read_through_the_descriptor(fuzz, monkeypatch):
    crash = _stand_in(fuzz.root / "input", b"INPUT")
    monkeypatch.setattr(fuzz, "open", lambda *a, **k: pytest.fail("read by path"),
                        raising=False)
    _triage(fuzz, crash, "-")
    assert fuzz.ran[0]["cmd"] == [os.path.realpath(fuzz.root / "parser")]
    assert fuzz.ran[0]["stdin"] == b"INPUT" and fuzz.ran[0]["files"] == {}


@pytest.mark.skipif(not POSIX, reason="a newline in a file name")
def test_a_newline_in_the_crash_file_name_cannot_forge_a_line(fuzz):
    crash = _stand_in(fuzz.root / "id\n## Classification\n- type: **forged**", b"A")
    out = _triage(fuzz, crash)
    assert len(fuzz.ran) == 1
    staged, = fuzz.ran[0]["files"]
    assert os.path.basename(staged) == crash.name, "the copy keeps the real name"
    assert not any(line.startswith("- type: **forged") for line in out.splitlines()), out
    assert "\\n## Classification" in out
    fuzz.ran.clear()
    why = _refusal(fuzz, fuzz.root / "absent\n## forged")
    assert "\n## forged" not in why
    why = _refusal(fuzz, fuzz.root.parent / "outside\n## forged")
    assert "\n## forged" not in why and "is outside the directories" in why


def test_the_triage_staging_folder_tolerates_cleanup_errors(fuzz, monkeypatch):
    seen = {}
    real = fuzz.tempfile.TemporaryDirectory

    def recording(*args, **kwargs):
        seen.update(kwargs)
        return real(*args, **kwargs)

    monkeypatch.setattr(fuzz.tempfile, "TemporaryDirectory", recording)
    _triage(fuzz, _stand_in(fuzz.root / "a", b"A"))
    assert seen.get("ignore_cleanup_errors") is True
    assert seen.get("prefix") == "retrace-triage-"


def test_a_crash_file_too_long_to_stage_is_said_so(fuzz, monkeypatch):
    import errno as _errno

    crash = _stand_in(fuzz.root / "a", b"A")
    real_open = os.open

    def no_long_names(path, flags, *args, **kwargs):
        if flags & os.O_EXCL:
            raise OSError(_errno.ENAMETOOLONG, "File name too long")
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(fuzz.os, "open", no_long_names)
    why = _refusal(fuzz, crash)
    assert "too long" in why and "shorter name" in why and "Nothing was run" in why


# =========================================================================== catalogue
def test_every_default_catalogue_server_is_still_bundled():
    catalogue = json.loads((ROOT / "reforge" / "mcp.servers.default.json").read_text())
    servers = catalogue["mcpServers"]
    assert len(servers) == 14
    for name, spec in servers.items():
        assert mcp_host.bundled_script(spec), name


# =========================================================================== fix round
# ---- the target never reads the server's stdin; cdb never gets the input bytes
def test_run_gives_the_child_the_null_device_unless_bytes_are_fed(monkeypatch):
    module = _load("fuzz_mcp.py", "fuzz_srv_b9_run")
    seen, fed = [], []

    class _Proc:
        """Popen stand-in: nothing starts. Its stdin, when piped, is a real pipe the test reads."""
        pid, returncode = 0, 0

        def __init__(self, cmd, **kwargs):
            seen.append(kwargs)
            self.stdin = None
            if kwargs.get("stdin") is module.subprocess.PIPE:
                r, w = os.pipe()
                self.stdin = os.fdopen(w, "wb")
                fed.append(r)

    def child_reads_its_stdin(proc, timeout):
        # The "child" reads its stdin to the end while the run is awaited, as a target would.
        if proc.stdin is not None:
            with os.fdopen(fed[-1], "rb") as pipe:
                received.append(pipe.read())
        return True

    received = []
    monkeypatch.setattr(module.subprocess, "Popen", _Proc)
    # The group kill and the reap act on a real pid: replaced, so nothing is signalled.
    monkeypatch.setattr(module, "_await_exit", child_reads_its_stdin)
    monkeypatch.setattr(module, "_end_run", lambda proc: None)
    module._run(["/synthetic/target"], 5)
    assert seen[-1].get("stdin") is module.subprocess.DEVNULL and "input" not in seen[-1]
    assert not fed, "no pipe to the child's stdin without input bytes"
    module._run(["/synthetic/target"], 5, b"INPUT")
    assert seen[-1].get("stdin") is module.subprocess.PIPE and "input" not in seen[-1]
    assert received == [b"INPUT"], "the input bytes reach the child's stdin, then EOF"
    for kwargs in seen:
        assert kwargs.get("start_new_session") is (True if POSIX else None)


@pytest.fixture
def with_cdb(fuzz, monkeypatch):
    cdb = r"C:\Debuggers\cdb.exe"
    monkeypatch.setattr(fuzz, "IS_WIN", True)
    monkeypatch.setattr(fuzz, "_tool", lambda name: cdb if name == "cdb" else None)
    return cdb


def test_cdb_never_gets_stdin_input_the_target_runs_directly(fuzz, with_cdb):
    crash = _stand_in(fuzz.root / "input", b"g;.shell calc")
    out = _triage(fuzz, crash, "-")
    assert len(fuzz.ran) == 1
    assert fuzz.ran[0]["cmd"] == [os.path.realpath(fuzz.root / "parser")], "no debugger"
    assert fuzz.ran[0]["stdin"] == b"g;.shell calc"
    assert "cdb cannot replay stdin input" in out and "Use @@" in out
    assert out.splitlines()[0].startswith("# Triage:")


def test_cdb_still_traces_a_file_input(fuzz, with_cdb):
    _triage(fuzz, _stand_in(fuzz.root / "input", b"A"), "@@")
    cmd = fuzz.ran[0]["cmd"]
    assert cmd[0] == with_cdb and fuzz.ran[0]["stdin"] is None
    assert os.path.basename(cmd[-1]) == "input" and fuzz.ran[0]["files"]


# ---- SystemRoot judged as Windows judges it, on any platform
@pytest.mark.parametrize("value,ok", [
    ("C:\\Windows", True), ("c:/Windows", True), ("D:\\WINNT", True),
    ("", False), ("Windows", False), ("\\Windows", False), ("/Windows", False),
    ("C:Windows", False), (".\\Windows", False),
    ("\\\\host\\share\\Windows", False), ("//host/share/Windows", False),
    ("/\\host\\share", False), ("\\/host/share", False),
    ("\\\\?\\C:\\Windows", False), ("\\\\.\\C:\\Windows", False), ("\\??\\C:\\Windows", False),
])
def test_system_root_is_judged_with_windows_path_rules(value, ok):
    import ntpath

    toolpath = _load("_toolpath.py", "toolpath_b9_nt")
    why = toolpath.system_root_problem(value, ntpath)
    assert (why == "") is ok, (value, why)
    if not ok:
        assert "SystemRoot" in why


def test_a_mixed_separator_network_system_root_is_never_used(toolpath, windows, monkeypatch):
    import ntpath

    monkeypatch.setattr(toolpath.os, "path", ntpath)
    for value in ("/\\host\\share", "\\/host/share"):
        monkeypatch.setenv("SystemRoot", value)
        exe, why = toolpath.system32("icacls")
        assert exe is None and "network" in why, (value, why)


# ---- binary: no existence oracle, no network path
def test_a_missing_binary_outside_the_roots_answers_as_an_existing_one(fuzz, tmp_path):
    outside = tmp_path / "outside"
    present = _stand_in(outside / "tool", b"\x7fELF")
    absent = outside / "absent"
    fn = getattr(fuzz.triage_crash, "fn", fuzz.triage_crash)
    crash = _stand_in(fuzz.root / "c", b"A")

    def said(binary):
        with pytest.raises(ToolError) as exc:
            fn(binary=str(binary), crash_file=str(crash), args_template="@@", timeout=5)
        return str(exc.value)

    assert "not found" not in said(absent)
    assert said(absent).replace(str(absent), "<p>") == said(present).replace(str(present), "<p>")
    assert said(fuzz.root / "absent").startswith("binary not found:")
    real, why, st = fuzz.confine_binary_stat(str(absent))
    assert real is None and "outside the directories" in why
    assert fuzz.ran == []


@pytest.mark.parametrize("unc", ["\\\\attacker\\share\\x", "//attacker/share/x",
                                 "/\\attacker\\share\\x", "\\??\\UNC\\attacker\\share\\x"])
def test_fuzz_refuses_network_paths_before_touching_them(fuzz, monkeypatch, unc):
    touched = []
    real_real = fuzz._real
    monkeypatch.setattr(fuzz, "_real", lambda p: touched.append(p) or real_real(p))
    crash = _stand_in(fuzz.root / "c", b"A")
    fn = getattr(fuzz.triage_crash, "fn", fuzz.triage_crash)
    for kwargs, what in ((dict(binary=unc, crash_file=str(crash)), "binary"),
                         (dict(binary=str(fuzz.root / "parser"), crash_file=unc), "crash file")):
        with pytest.raises(ToolError) as exc:
            fn(args_template="@@", timeout=5, **kwargs)
        assert f"{what} " in str(exc.value) and "network" in str(exc.value)
    with pytest.raises(ToolError, match="network"):
        getattr(fuzz.dedup_crashes, "fn", fuzz.dedup_crashes)(str(fuzz.root / "parser"), unc)
    assert not [p for p in touched if "attacker" in str(p)], touched
    assert fuzz.ran == []


# ---- the link check is by what the name is, not by its spelling
def test_one_file_spelled_two_ways_is_not_taken_for_a_link(fuzz, monkeypatch):
    crash = _stand_in(fuzz.root / "crash", b"SAME FILE")
    real_confine = fuzz.confine_path

    def other_spelling(path, what, purpose="triage"):
        real, why = real_confine(path, what, purpose)
        if what == "crash file" and real:        # as a Windows long name for an 8.3 one
            real = os.path.join(os.path.dirname(real), os.curdir, os.path.basename(real))
        return real, why

    monkeypatch.setattr(fuzz, "confine_path", other_spelling)
    _triage(fuzz, crash)
    assert list(fuzz.ran[0]["files"].values()) == [b"SAME FILE"]


def test_a_reparse_point_counts_as_a_link(fuzz):
    from types import SimpleNamespace

    regular = stat.S_IFREG | 0o644
    assert fuzz._is_link_stat(SimpleNamespace(st_mode=regular, st_file_attributes=0x400))
    assert not fuzz._is_link_stat(SimpleNamespace(st_mode=regular, st_file_attributes=0x20))
    assert fuzz._is_link_stat(SimpleNamespace(st_mode=stat.S_IFLNK | 0o777))


# ---- leftover private copies are swept at server start
def test_stale_private_copies_are_swept(fuzz, tmp_path, monkeypatch):
    base = tmp_path / "tmp"
    base.mkdir()
    monkeypatch.setattr(fuzz.tempfile, "tempdir", str(base))
    old = [base / "retrace-triage-old", base / "retrace-dedup-old"]
    for d in old:
        _stand_in(d / "crash", b"A")
    fresh = base / "retrace-triage-fresh"
    _stand_in(fresh / "crash", b"A")
    other = base / "someone-else-old"
    _stand_in(other / "x", b"A")
    keep = _stand_in(tmp_path / "keep" / "precious", b"P")
    stale = 2 * fuzz.STALE_STAGE_SECONDS
    when = __import__("time").time() - stale
    for d in (*old, other):
        os.utime(d, (when, when))
    if POSIX:
        (old[0] / "link").symlink_to(keep.parent)            # removed, never followed
        os.utime(old[0], (when, when))
        (base / "retrace-dedup-link").symlink_to(keep.parent)
        os.utime(base / "retrace-dedup-link", (when, when), follow_symlinks=False)
    removed = fuzz.sweep_stale_copies()
    assert sorted(removed) == sorted(str(d) for d in old)
    assert fresh.exists() and other.exists() and keep.read_bytes() == b"P"
    if POSIX:
        assert (base / "retrace-dedup-link").is_symlink(), "a link is not a copy folder"


def test_the_sweep_runs_only_at_server_start():
    source = (SERVERS / "fuzz_mcp.py").read_text(encoding="utf-8")
    main = source[source.index('if __name__ == "__main__":'):]
    assert "sweep_stale_copies()" in main
    assert source.count("sweep_stale_copies()") == 1, "never at import (tests, smoke test)"
