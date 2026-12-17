"""Batch 21 (the dynamic path works), part A: x64dbg tells the truth about its debuggee.

A real run showed x64dbg working without a debuggee: a stale state read as "unknown", never "no
debuggee"; pid always null; Error 500 explained as a missing endpoint (Error 404); a breakpoint
the plugin refused ignored; `hit: true` asserted when cip could not be read (the plugin answers
`Register/Get?register=cip` with Error 400); arguments read one slot off at a call site; and
nothing said which file was debugged (a copy on the Desktop, not the project's target).

Every test drives `servers/x64dbg.py` in-process against a fake HTTP plugin (`World`): no
debugger, no network, the classifier's sleeps skipped. The replies are the plugin's as its source
writes them (MCPx64dbg.cpp): `{"isDebugging": b}`, `{"isRunning": b}` (true when nothing is
loaded), `{"count": n, "currentThread": i, "threads": [...]}`, RegisterDump with `cip`,
`Misc/ParseExpression` -> `0x...` text, `Debug/SetBreakpoint` -> "Breakpoint set successfully"
or Error 500 "Failed to set breakpoint", `Register/Get?register=cip` -> Error 400.
"""
from __future__ import annotations

import asyncio
import hashlib
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("mcp.server.fastmcp")

from reforge import dbg_state, evidence  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
BP = 0x401400
MAIN = 0x400000
STACK = 0x19FF00


def _server():
    spec = importlib.util.spec_from_file_location("b21_x64dbg", str(ROOT / "servers" / "x64dbg.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class World:
    """The plugin's replies: `replies[endpoint or endpoint?k=v]` is a value or a list served in
    order (the last one repeats). Anything else is Error 404, as the plugin answers an endpoint
    it lacks. Every request is logged."""

    def __init__(self, **replies):
        self.replies = {k: (list(v) if isinstance(v, list) and k.endswith("!seq") else v)
                        for k, v in replies.items()}
        self.log: list[str] = []

    def __call__(self, endpoint, params=None):
        key = endpoint + ("?" + "&".join(f"{k}={params[k]}" for k in sorted(params))
                          if params else "")
        self.log.append(key)
        for k in (key + "!seq", endpoint + "!seq"):
            if k in self.replies:
                q = self.replies[k]
                return q.pop(0) if len(q) > 1 else q[0]
        for k in (key, endpoint):
            if k in self.replies:
                return self.replies[k]
        return f"Error 404: {key} not in this fake"


def _regs(cip=BP, sp=STACK, x64=False):
    regs = {"cax": "0x0", "ccx": "0x1", "cdx": "0x2", "csp": hex(sp), "cip": hex(cip)}
    if x64:
        regs.update({"r8": "0x3", "r9": "0x4"})
    return regs


def paused_world(image_path="C:\\work\\target.exe", **extra):
    base = dict(Is_Debugging={"isDebugging": True}, IsDebugActive={"isRunning": False},
                RegisterDump=_regs(),
                GetThreadList={"count": 1, "currentThread": 0, "threads": [{"threadId": 7}]})
    base["Misc/ParseExpression?expression=$pid"] = "0x1a2c"
    base["Misc/ParseExpression?expression=mod.main()"] = hex(MAIN)
    base["GetModuleList"] = [
        {"name": "target.exe", "base": hex(MAIN), "size": "0x20000", "entry": "0x401000",
         "sectionCount": 4, "path": image_path},
        {"name": "kernel32.dll", "base": "0x76000000", "size": "0x100000",
         "entry": "0x76010000", "sectionCount": 4, "path": "C:\\Windows\\kernel32.dll"}]
    base.update(extra)
    return World(**base)


NO_DEBUGGEE = dict(Is_Debugging={"isDebugging": False}, IsDebugActive={"isRunning": True},
                   RegisterDump="Error 500: {\"error\":\"Failed to get register dump\"}",
                   GetThreadList={"count": 0, "currentThread": -1, "threads": []})


@pytest.fixture()
def x64(monkeypatch, tmp_path_factory):
    server = _server()
    monkeypatch.setattr(server.time, "sleep", lambda s: None)
    # The bridge reads only drive-letter paths (`_image_path_problem`); these tests hash real
    # files in pytest's temporary folder, which this machine names its own way. Only that
    # folder is let through: the path rules have their own tests below.
    real = server._image_path_problem
    root = str(tmp_path_factory.getbasetemp())
    monkeypatch.setattr(server, "_image_path_problem",
                        lambda p: "" if p.startswith(root) and "\0" not in p else real(p))
    return server


def _use(monkeypatch, server, world):
    monkeypatch.setattr(server, "safe_get", world)
    monkeypatch.setattr(server, "safe_post",
                        lambda endpoint, body, params=None: world(endpoint, params))
    return world


def _mcp(server, tool, args=None):
    """(text, is_error) of a call through FastMCP, as ReTrace's host reads it."""
    from mcp.server.fastmcp.exceptions import ToolError

    from reforge.mcp_host import MCPHost

    try:
        result = asyncio.run(server.mcp.call_tool(tool, dict(args or {})))
    except ToolError as exc:
        return str(exc), True
    blocks = result[0] if isinstance(result, tuple) else result
    return MCPHost._flatten(SimpleNamespace(content=list(blocks))), False


# =========================================================================== the state
def test_the_real_runs_stale_state_is_no_debuggee_not_unknown(x64, monkeypatch):
    """is_debugging false, is_debug_active true (x64dbg's isRunning with nothing loaded), no
    thread: the run read this as "unknown, 0.30". It is no debuggee, and dbg_state reads it as
    an exit (there is nothing to debug until it is reloaded)."""
    _use(monkeypatch, x64, World(**NO_DEBUGGEE))
    out = x64.x64dbg_state()
    assert out["state"] == "no_debuggee" and out["is_alive"] is False
    assert out["pid"] is None and out["image"] is None
    assert "nothing is loaded" in out["next"]
    read = dbg_state.read_state_tool({"text": json.dumps(out)})
    assert read["state"] == dbg_state.TERMINATED


def test_a_thread_listed_keeps_two_negatives_unknown(x64, monkeypatch):
    world = dict(NO_DEBUGGEE, GetThreadList={"count": 2, "currentThread": 0, "threads": [{}, {}]})
    _use(monkeypatch, x64, World(**world))
    assert x64._classify_process_state(confirm_exit=True)["state"] == "unknown"


def test_is_debugging_alone_is_not_a_pause(x64, monkeypatch):
    """isDebugging true and isRunning false, but the register dump fails: not `paused, 0.95`."""
    _use(monkeypatch, x64, paused_world(RegisterDump="Error 500: Failed to get register dump"))
    verdict = x64._classify_process_state()
    assert verdict["state"] == "unknown" and verdict["confidence"] < 0.5
    _use(monkeypatch, x64, paused_world(IsDebugActive="Request failed: timed out"))
    assert x64._classify_process_state()["state"] == "unknown"


def test_paused_reads_pid_image_and_cip(x64, monkeypatch, tmp_path):
    exe = tmp_path / "target.exe"
    exe.write_bytes(b"MZ" + b"\0" * 1000)
    world = _use(monkeypatch, x64, paused_world(str(exe)))
    out = x64.x64dbg_state(include_threads=False)
    assert out["state"] == "paused" and out["is_alive"] is True
    assert out["pid"] == 0x1A2C                       # $pid, not the thread list
    # Where it stopped, and nothing more of the register file (GetRegisterDump, a sensitive
    # read, has the rest: the other registers can hold the target's data).
    assert out["cip"] == hex(BP) and out["csp"] == hex(STACK)
    assert out["cip_module"] == "target.exe"
    assert "registers" not in out and "GetRegisterDump" in out["next"]
    assert not {"cax", "ccx", "cdx"} & set(json.dumps(out).split('"'))
    image = out["image"]
    assert image == {"path": str(exe), "exists": True,
                     "sha256": hashlib.sha256(exe.read_bytes()).hexdigest(),
                     "size": exe.stat().st_size, "base": hex(MAIN), "verified": "local"}
    # No debuggee memory: no disassembly, no call stack (x64dbg_state is a safe_read).
    assert "disassembly" not in out and "call_stack" not in out
    assert not any(k.startswith(("Disasm", "GetCallStack", "Memory")) for k in world.log)
    # The keys the agent's gate and dbg_state read first.
    assert list(out)[:4] == ["state", "is_alive", "pid", "image"]


def test_a_missing_or_moved_image_says_so(x64, monkeypatch, tmp_path):
    _use(monkeypatch, x64, paused_world(str(tmp_path / "gone.exe")))
    image = x64.x64dbg_state()["image"]
    assert image["exists"] is False and image["sha256"] is None and image["verified"] == "local"


def test_another_machines_path_is_unverified_not_missing(x64, monkeypatch):
    """A Windows path seen by a bridge on another OS (a VM's plugin through a forwarded
    port): never `exists: false`, never hashed."""
    _use(monkeypatch, x64, paused_world("C:\\Users\\a\\Desktop\\copy.exe"))
    if Path("C:\\Users\\a\\Desktop\\copy.exe").is_absolute():
        pytest.skip("a Windows path is this machine's here")
    image = x64.x64dbg_state()["image"]
    assert image["verified"] == "unverified" and image["exists"] is None
    assert image["sha256"] is None and image["path"] == "C:\\Users\\a\\Desktop\\copy.exe"


def test_a_remote_plugin_is_never_read_locally(x64, monkeypatch, tmp_path):
    exe = tmp_path / "target.exe"
    exe.write_bytes(b"MZ")
    _use(monkeypatch, x64, paused_world(str(exe)))
    monkeypatch.setattr(x64, "x64dbg_server_url", "http://10.0.0.5:8888/")
    monkeypatch.setattr(x64, "allow_remote", True)
    image = x64.x64dbg_state()["image"]
    assert image["verified"] == "unverified" and image["sha256"] is None
    assert image["exists"] is None and "another machine" in image["note"]


def test_hashing_is_bounded_and_follows_no_link(x64, monkeypatch, tmp_path):
    real = tmp_path / "real.exe"
    real.write_bytes(b"MZ" * 50)
    link = tmp_path / "link.exe"
    link.symlink_to(real)
    _use(monkeypatch, x64, paused_world(str(link)))
    image = x64.x64dbg_state()["image"]
    assert image["exists"] is True and image["sha256"] is None and "link" in image["note"]
    monkeypatch.setattr(x64, "IMAGE_HASH_CAP", 10)
    _use(monkeypatch, x64, paused_world(str(real)))
    image = x64.x64dbg_state()["image"]
    assert image["size"] == 100 and image["sha256"] is None and "not hashed" in image["note"]
    for bad in ("\\\\server\\share\\t.exe", "//server/share/t.exe", "relative\\t.exe"):
        _use(monkeypatch, x64, paused_world(bad))
        image = x64.x64dbg_state()["image"]
        assert image["sha256"] is None and image["exists"] is None, bad


def test_the_main_module_falls_back_to_the_only_exe(x64, monkeypatch, tmp_path):
    exe = tmp_path / "target.exe"
    exe.write_bytes(b"MZ")
    world = paused_world(str(exe))
    world.replies["Misc/ParseExpression?expression=mod.main()"] = "Error 500: Failed to parse"
    _use(monkeypatch, x64, world)
    assert x64.x64dbg_state()["image"]["path"] == str(exe)


# =========================================================================== error hints
def test_the_404_hint_only_on_a_404_and_a_500_names_the_state(x64, monkeypatch):
    world = _use(monkeypatch, x64, World(**NO_DEBUGGEE))
    world.replies["Memory/GetProtect"] = "Error 500: Failed to get protection"
    text, err = _mcp(x64, "MemoryGetProtect", {"addr": "0x401000"})
    assert err and "Error 404" not in text and "lacks the endpoint" not in text
    assert "no debuggee" in text and "x64dbg_state" in text
    world.replies["Memory/GetProtect"] = "Error 404: Not Found"
    text, err = _mcp(x64, "MemoryGetProtect", {"addr": "0x401000"})
    assert err and "lacks the endpoint" in text
    world.replies["Memory/GetProtect"] = "Error 400: Invalid address format"
    text, err = _mcp(x64, "MemoryGetProtect", {"addr": "zz"})
    assert err and "refused these arguments" in text and "lacks the endpoint" not in text


def test_a_500_while_running_says_not_paused(x64, monkeypatch):
    world = _use(monkeypatch, x64, paused_world(IsDebugActive={"isRunning": True}))
    world.replies["Memory/GetProtect"] = "Error 500: Failed"
    text, err = _mcp(x64, "MemoryGetProtect", {"addr": "0x401000"})
    assert err and "running, not paused" in text


def test_an_empty_module_list_is_an_answer(x64, monkeypatch):
    _use(monkeypatch, x64, World(GetModuleList=[]))
    out = x64.GetModuleList()
    assert out["count"] == 0 and out["modules"] == [] and "no debuggee" in out["note"]
    assert "error" not in out


# =========================================================================== composites
def test_break_and_inspect_refuses_without_a_debuggee(x64, monkeypatch):
    world = _use(monkeypatch, x64, World(**NO_DEBUGGEE))
    text, err = _mcp(x64, "BreakAndInspect", {"addr": hex(BP)})
    assert err and "no debuggee" in text and "nothing was set or run" in text
    assert not any(k.startswith(("Debug/", "Breakpoint")) for k in world.log)


def test_break_and_inspect_stops_when_the_breakpoint_is_not_set(x64, monkeypatch):
    world = _use(monkeypatch, x64, paused_world(
        **{"Debug/SetBreakpoint": "Error 500: Failed to set breakpoint"}))
    text, err = _mcp(x64, "BreakAndInspect", {"addr": hex(BP)})
    assert err and "did not set the breakpoint" in text and "nothing was run" in text
    assert not any(k.startswith("Debug/Run") for k in world.log)


def _break_world(regs, **extra):
    return paused_world(**{"Debug/SetBreakpoint": "Breakpoint set successfully",
                           "Debug/Run": "Debug run executed",
                           "Debug/DeleteBreakpoint": "Breakpoint deleted",
                           "Register/Get?register=cip": "Error 400: Unknown register",
                           "RegisterDump": regs, **extra})


def test_an_unreadable_cip_is_unverified_with_no_arguments(x64, monkeypatch):
    """The run's garbage stop: paused, but cip unreadable. Never `hit: true`; no arguments."""
    world = _break_world(_regs())
    _use(monkeypatch, x64, world)
    # The classifier needs a readable cip to say paused (before the run, and in the wait); the
    # dump read for the stop then has none. Paused elsewhere before the run (batch 28: a pause
    # still at the pre-run cip right after Debug/Run is the old stop).
    world.replies["RegisterDump!seq"] = [_regs(BP - 0x10), _regs(),
                                         {"error": "Failed to get register dump"}]
    out = x64.BreakAndInspect(hex(BP))
    assert out["hit"] == "unverified" and "arguments" not in out and out["stopped_at"] is None
    assert not evidence.RUNTIME_SUCCESS[("x64dbg", "BreakAndInspect")](json.dumps(out))
    assert "Register/Get?register=cip" not in world.log


def test_a_hit_reads_cip_from_the_register_dump(x64, monkeypatch, tmp_path):
    exe = tmp_path / "target.exe"
    exe.write_bytes(b"MZ target")
    world = _break_world(_regs(BP), **{"Disasm/GetInstructionRange": [
        {"address": hex(BP), "instruction": "push ebp", "size": 1}]})
    world.replies["GetModuleList"][0]["path"] = str(exe)
    world.replies[f"Memory/Read?addr={hex(STACK + 4)}&size=4"] = "11223344"
    _use(monkeypatch, x64, world)
    out = x64.BreakAndInspect(hex(BP), arg_count=1, as_strings=False)
    assert out["hit"] is True and out["stopped_at"] == hex(BP) and out["breakpoint"] == hex(BP)
    assert out["debuggee"]["state"] == "paused" and out["layout"] == "function_entry"
    assert out["arguments"][0]["value"] == hex(0x44332211)        # [esp+4] at the entry
    assert "Register/Get?register=cip" not in world.log
    text = json.dumps(out, indent=2)
    assert evidence.RUNTIME_SUCCESS[("x64dbg", "BreakAndInspect")](text)
    rec = evidence.make("x64dbg", "stop", text, tool_name="x64dbg__BreakAndInspect")
    assert rec[evidence.IDENTITY_FIELD] == {
        "sha256": hashlib.sha256(b"MZ target").hexdigest(), "via": "x64dbg_debuggee"}


def test_a_stop_elsewhere_is_not_a_hit(x64, monkeypatch):
    _use(monkeypatch, x64, _break_world(_regs(BP + 0x10)))
    out = x64.BreakAndInspect(hex(BP))
    assert out["hit"] is False and out["stopped_at"] == hex(BP + 0x10) and out["error"]


def test_a_debuggee_that_ends_during_the_wait_is_terminated(x64, monkeypatch):
    world = _break_world(_regs())
    world.replies["Is_Debugging!seq"] = [{"isDebugging": True}, {"isDebugging": False}]
    world.replies["IsDebugActive"] = {"isRunning": True}
    world.replies["GetThreadList!seq"] = [
        {"count": 1, "currentThread": 0, "threads": [{}]},
        {"count": 0, "currentThread": -1, "threads": []}]
    _use(monkeypatch, x64, world)
    out = x64.BreakAndInspect(hex(BP), timeout_seconds=5)
    assert out["hit"] is False and out["state"] == "terminated"
    assert out["debuggee"] == {"state": "terminated", "pid": None, "image": None}
    assert dbg_state.read_state_tool({"text": json.dumps({"state": "terminated",
                                                          "is_alive": False})})["state"] \
        == dbg_state.TERMINATED


def test_wait_for_break_stops_at_once_without_a_debuggee(x64, monkeypatch):
    world = _use(monkeypatch, x64, World(**NO_DEBUGGEE))
    clock = {"t": 0.0}
    monkeypatch.setattr(x64.time, "time", lambda: clock["t"])

    def sleep(s):
        clock["t"] += s
    monkeypatch.setattr(x64.time, "sleep", sleep)
    out = x64.WaitForBreak(timeout_seconds=30)
    assert out == {"paused": False, "state": "no_debuggee", "note": out["note"]}
    assert clock["t"] < 1 and len(world.log) < 15


def test_wait_for_exit_reports_no_debuggee_or_terminated(x64, monkeypatch):
    _use(monkeypatch, x64, World(**NO_DEBUGGEE))
    assert x64.x64dbg_wait_for_exit(timeout_seconds=5)["state"] == "no_debuggee"
    world = paused_world()
    world.replies["Is_Debugging!seq"] = [{"isDebugging": True}, {"isDebugging": False}]
    world.replies["GetThreadList!seq"] = [
        {"count": 1, "currentThread": 0, "threads": [{}]},
        {"count": 0, "currentThread": -1, "threads": []}]
    _use(monkeypatch, x64, world)
    out = x64.x64dbg_wait_for_exit(timeout_seconds=5)
    assert out["state"] == "terminated" and out["is_alive"] is False


# =========================================================================== call-site layout
@pytest.mark.parametrize("instruction,at,layout,first", [
    ("push ebp", "auto", "function_entry", STACK + 4),
    ("call dword ptr ds:[<&CreateProcessA>]", "auto", "call_site", STACK),
    ("CALL esi", "auto", "call_site", STACK),
    ("push ebp", "call_site", "call_site", STACK),
    ("call eax", "function_entry", "function_entry", STACK + 4),
])
def test_read_call_arguments_layout_x86(x64, monkeypatch, instruction, at, layout, first):
    world = paused_world(**{"Disasm/GetInstructionRange": [
        {"address": hex(BP), "instruction": instruction, "size": 2}]})
    world.replies[f"Memory/Read?addr={hex(first)}&size=4"] = "78563412"
    world.replies[f"Memory/Read?addr={hex(first + 4)}&size=4"] = "00000000"
    _use(monkeypatch, x64, world)
    out = x64.ReadCallArguments(count=2, as_strings=False, at=at)
    assert out["layout"] == layout and out["arch"] == "x86"
    assert out["arguments"][0]["value"] == hex(0x12345678)
    assert out["debuggee"]["state"] == "paused"


def test_read_call_arguments_layout_x64(x64, monkeypatch):
    regs = _regs(x64=True)
    for layout, at, first in (("call_site", "call_site", STACK + 0x20),
                              ("function_entry", "function_entry", STACK + 0x28)):
        world = paused_world(RegisterDump=regs)
        world.replies[f"Memory/Read?addr={hex(first)}&size=8"] = "0100000000000000"
        _use(monkeypatch, x64, world)
        out = x64.ReadCallArguments(count=5, as_strings=False, at=at)
        assert out["arch"] == "x64" and out["layout"] == layout
        assert [a["value"] for a in out["arguments"]] == ["0x1", "0x2", "0x3", "0x4", "0x1"]


def test_read_call_arguments_refuses_unless_paused(x64, monkeypatch):
    _use(monkeypatch, x64, paused_world(IsDebugActive={"isRunning": True}))
    text, err = _mcp(x64, "ReadCallArguments", {})
    assert err and "not paused" in text and "lacks the endpoint" not in text


def test_an_unreadable_instruction_is_an_assumed_entry(x64, monkeypatch):
    _use(monkeypatch, x64, paused_world())
    out = x64.ReadCallArguments(count=1, as_strings=False)
    assert out["layout"] == "function_entry" and out["layout_basis"].startswith("assumed")


# =========================================================================== reads and regions
def test_a_rdata_string_is_static_content_not_runtime(x64, monkeypatch):
    world = paused_world(**{"String/GetAt": {"address": "0x405000", "found": True,
                                             "string": "helper.exe"},
                            "Memory/GetProtect": "0x2"})
    _use(monkeypatch, x64, world)
    out = x64.ReadStringSmart("0x405000")
    assert out["region"] == "image_readonly" and "static" in out["note"]
    assert not evidence.RUNTIME_SUCCESS[("x64dbg", "ReadStringSmart")](json.dumps(out))
    world.replies["Memory/GetProtect"] = "0x4"                         # .data: writable
    out = x64.ReadStringSmart("0x405000")
    assert out["region"] == "image_writable"
    assert evidence.RUNTIME_SUCCESS[("x64dbg", "ReadStringSmart")](json.dumps(out))
    out = x64.ReadStringSmart("0x2000000")                             # heap
    assert out["region"] == "not_image"


def test_a_read_while_running_is_not_runtime_proof(x64, monkeypatch):
    world = paused_world(IsDebugActive={"isRunning": True},
                         **{"String/GetAt": {"address": "0x2000000", "found": True,
                                             "string": "cmd"}})
    _use(monkeypatch, x64, world)
    out = x64.ReadStringSmart("0x2000000")
    assert out["debuggee"]["state"] == "running"
    assert not evidence.RUNTIME_SUCCESS[("x64dbg", "ReadStringSmart")](json.dumps(out))


def test_memory_read_carries_state_region_and_the_bytes(x64, monkeypatch):
    world = paused_world(**{"Memory/Read": "41424344"})
    _use(monkeypatch, x64, world)
    out = x64.MemoryRead("0x2000000", "4")
    assert out["hex"] == "41424344" and out["region"] == "not_image"
    assert out["debuggee"]["state"] == "paused"
    assert evidence.RUNTIME_SUCCESS[("x64dbg", "MemoryRead")](json.dumps(out))
    # safe_get hands Memory/Read on as its text, never as JSON (`_HEX_TEXT`; a reply of digits
    # only stays hex: test_x64dbg_batch30). Anything but hex bytes is a failure, never `hex`.
    for bad in (41424344, "4142434", "41 42", "0x4142", "hello", None):
        world.replies["Memory/Read"] = bad
        assert x64.MemoryRead("0x2000000", "4") == (
            "Request failed: the plugin's Memory/Read reply is not hex bytes"), bad
    world.replies["Memory/Read"] = "Error 500: Failed to read memory"
    text, err = _mcp(x64, "MemoryRead", {"addr": "0x2000000", "size": "4"})
    assert err


def test_break_at_api_normalises_the_resolved_address(x64, monkeypatch):
    world = _break_world(_regs(0x76012340), **{
        "Misc/RemoteGetProcAddress": "0x76012340",
        "Disasm/GetInstructionRange": [{"address": "0x76012340", "instruction": "mov edi, edi",
                                        "size": 2}]})
    _use(monkeypatch, x64, world)
    out = x64.BreakAtApiAndInspect("kernel32.dll", "CreateProcessA", arg_count=1,
                                   as_strings=False)
    assert out["hit"] is True and out["api_address"] == out["breakpoint"] == "0x76012340"
    world.replies["Misc/RemoteGetProcAddress"] = "Error 404: Function not found"
    assert "cannot resolve" in x64.BreakAtApiAndInspect("kernel32.dll", "Nope")["error"]


# =========================================================================== manifest classes
def test_state_and_inventory_reads_are_safe_reads_memory_reads_stay_sensitive():
    """Owner-approved in batch 21: the state and inventory reads return no debuggee memory, so
    they are safe_read (no approval card in assisted mode); memory, argument and register reads
    stay sensitive_read. The class the gateway enforces is the resolved one."""
    from reforge import policy
    for tool in ("x64dbg_state", "x64dbg_wait_for_exit", "GetModuleList", "GetThreadList",
                 "GetBreakpointList"):
        assert policy.risk_class(f"x64dbg__{tool}") == "safe_read", tool
    for tool in ("MemoryRead", "ReadCallArguments", "GetRegisterDump", "ReadStringSmart",
                 "StringGetAt", "GetCallStack", "DisasmGetInstructionRange", "RegisterGet",
                 "WaitForBreak", "MemoryGetProtect"):
        assert policy.risk_class(f"x64dbg__{tool}") == "sensitive_read", tool
    for tool in ("BreakAndInspect", "BreakAtApiAndInspect", "DebugRun"):
        assert policy.risk_class(f"x64dbg__{tool}") == "dynamic_execution", tool


# =========================================================================== bare hex replies
@pytest.mark.parametrize("reply,value", [
    (20, 0x20),            # a body "20" reaches the server as the JSON number 20: hex text
    (1234, 0x1234),
    (0, 0),
    ("0x1a2c", 0x1A2C),
    ("1a2c", 0x1A2C),
    (" 0X40 ", 0x40),
    (100000.0, None),      # "1e5": a float lost its text
    (-1, None),
    (True, None),
    ("Error 500: Failed to parse expression", None),
    ("forty", None),
])
def test_plugin_numbers_are_read_as_hex_text(x64, reply, value):
    assert x64._parse_value(reply) == value


def test_bare_hex_pid_main_module_and_protection(x64, monkeypatch):
    """The plugin answers $pid, mod.main() and Memory/GetProtect as hex text; a digits-only body
    is parsed as a JSON number by `safe_get` and must still be read as hex."""
    world = paused_world(**{"Misc/ParseExpression?expression=$pid": 1234,
                            "Misc/ParseExpression?expression=mod.main()": 400000,
                            "String/GetAt": {"address": "0x405000", "found": True,
                                             "string": "helper.exe"},
                            "Memory/GetProtect": 20})         # PAGE_EXECUTE_READ, not 0x14
    _use(monkeypatch, x64, world)
    out = x64.x64dbg_state(include_threads=False)
    assert out["pid"] == 0x1234
    assert out["image"]["base"] == hex(MAIN)                  # mod.main() 400000 is 0x400000
    s = x64.ReadStringSmart("0x405000")
    assert s["region"] == "image_readonly"                    # 0x20 has no write bit
    world.replies["Memory/GetProtect"] = 4                    # PAGE_READWRITE
    assert x64.ReadStringSmart("0x405000")["region"] == "image_writable"


# =========================================================================== image path rules
@pytest.mark.parametrize("path", [
    "\\??\\UNC\\host\\share\\x.exe",      # ntpath.isabs accepts it up to Python 3.12
    "\\??\\C:\\work\\x.exe",
    "\\\\?\\C:\\work\\x.exe",
    "\\\\?\\UNC\\host\\share\\x.exe",
    "\\\\.\\PhysicalDrive0",
    "\\\\host\\share\\x.exe",
    "\\work\\x.exe",
    "/x",
    "//host/share/x.exe",
    "work\\x.exe",
    "C:work\\x.exe",
    "C:/work/x.exe",
])
def test_only_a_drive_letter_path_is_read(x64, monkeypatch, path):
    """Checked with Windows' own path rules (ntpath), as the bridge runs next to x64dbg."""
    import ntpath
    real = _server()._image_path_problem
    monkeypatch.setattr(x64.os.path, "isabs", ntpath.isabs)
    assert real(path) != "", path
    assert real("C:\\work\\x.exe") == ""

