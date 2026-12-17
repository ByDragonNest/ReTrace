"""Batch 31, server side: what the third assessment run showed.

* B1. 32 of ~320 tool calls failed because the model guessed the target's path. Every tool that
  reads the target file now declares `path_is_target` (the host fills and replaces its `path`),
  and the servers' "file not found" tells the model to pass the placeholder ReTrace shows.
* B2. The target opens a fixed data file beside itself, then exits; the break tools could read
  CreateFileA's arguments but not whether it failed. `read_return` runs on to the caller and
  reads EAX/RAX and GetLastError (from the TEB), the return-address breakpoint removed on every
  path.
* B3. GetMemoryMap answered ~290 pages a call: it now filters by module and protection, merges
  adjacent pages of one module, and stops at `max_rows`.

The x64dbg tests talk HTTP to the fake plugin of test_x64dbg_batch28 (the owner's reply shapes,
fake names). No x64dbg runs.
"""
from __future__ import annotations

import asyncio
import importlib.util
import json
import sys
from pathlib import Path

import pytest

from tests.test_x64dbg_batch28 import (  # noqa: F401 - the fixture and the fake plugin
    ACCESS_VIOLATION,
    ENTRY,
    SINK,
    STACK,
    _call,
    bridge,
)

pytest.importorskip("mcp.server.fastmcp")

ROOT = Path(__file__).resolve().parent.parent
MANIFESTS = ROOT / "reforge" / "manifests"
PHRASE = "Pass the project target's path (the placeholder ReTrace shows as Target)"

#: Where the call returns to (x86: in the target; x64: a 64-bit image), and the TEBs.
RET, RET64 = 0x4015A2, 0x7FF6A1B21234
TEB, TEB64 = 0x2F9000, 0x3A1000


def _declared(server: str) -> dict:
    manifest = json.loads((MANIFESTS / f"{server}.json").read_text(encoding="utf-8"))
    return {t["name"]: t for t in manifest["tools"]}


def _valid(tool: str, reply: dict) -> None:
    from reforge import mcp_manifest

    mcp_manifest.validate_against(_declared("x64dbg")[tool]["output_schema"], reply,
                                  direction="result", tool=tool)


def _le(value: int, size: int) -> bytes:
    return value.to_bytes(size, "little").hex().encode()


def _returning(plugin, *, ret=RET, value="0xffffffff", error=2, x64=False, sp=STACK) -> None:
    """The plugin's answers for a run to `ret`: the return address on top of the stack at the
    hit, the breakpoint set and deleted there, EAX/RAX at the return and GetLastError in the
    TEB (x86 +0x34, x64 +0x68)."""
    ptr, teb = (8, TEB64) if x64 else (4, TEB)
    plugin.replies[f"/Memory/Read?addr={hex(sp)}&size={ptr}"] = _le(ret, ptr)
    plugin.replies[f"/Debug/SetBreakpoint?addr={hex(ret)}"] = b"Breakpoint set successfully"
    plugin.replies[f"/Debug/DeleteBreakpoint?addr={hex(ret)}"] = b"Breakpoint deleted successfully"
    plugin.replies["/Misc/ParseExpression?expression=teb()"] = hex(teb).encode()
    plugin.replies[f"/Memory/Read?addr={hex(teb + (0x68 if x64 else 0x34))}&size=4"] = \
        _le(error, 4)
    plugin.stop_registers[ret] = {"cax": value, "csp": hex(sp + ptr)}
    plugin.replies["/Misc/ParseExpression?expression=tid()"] = b"0x17cc"     # one thread


def _set_and_deleted(plugin, at: int) -> tuple[list[str], list[str]]:
    return plugin.lines(f"/Debug/SetBreakpoint?addr={hex(at)}"), \
        plugin.lines(f"/Debug/DeleteBreakpoint?addr={hex(at)}")


# =========================================================================== B2. read_return
def test_a_missing_data_file_shows_as_invalid_handle_and_file_not_found(bridge):
    """The owner's pattern: CreateFileA on a data file that is not there."""
    server, start = bridge
    plugin = start(stops=[SINK, RET])
    plugin.replies["/Misc/RemoteGetProcAddress?module=kernel32.dll&api=CreateFileA"] = \
        hex(SINK).encode()
    _returning(plugin)
    out = server.BreakAtApiAndInspect("kernel32.dll", "CreateFileA", arg_count=1,
                                      as_strings=False, timeout_seconds=10, read_return=True)
    assert out["hit"] is True and out["stopped_at"] == hex(SINK)
    assert out["returned"] is True and out["return_at"] == hex(RET)
    assert out["return_value"] == "0xffffffff"
    assert out["last_error"] == "0x2" and out["last_error_name"] == "FILE_NOT_FOUND"
    assert out["api"] == "kernel32.dll!CreateFileA" and "return_note" not in out
    # Read at the return, through the x86 TEB slot; the return breakpoint set once, then removed.
    assert "GET /Memory/Read?addr=0x2f9034&size=4 HTTP/1.1" in plugin.lines()
    assert _set_and_deleted(plugin, RET) == (
        [f"GET /Debug/SetBreakpoint?addr={hex(RET)} HTTP/1.1"],
        [f"GET /Debug/DeleteBreakpoint?addr={hex(RET)} HTTP/1.1"])
    _valid("BreakAndInspect", out)
    again = start(stops=[SINK, RET])                     # through FastMCP, as a client gets it
    again.replies.update(plugin.replies)
    _returning(again)
    text, err = _call(server, "BreakAtApiAndInspect", {
        "module": "kernel32.dll", "api": "CreateFileA", "arg_count": 1, "as_strings": False,
        "timeout_seconds": 10, "read_return": True})
    assert not err and '"last_error_name": "FILE_NOT_FOUND"' in text


def test_x64_reads_rax_whole_and_the_last_error_at_teb_plus_0x68(bridge):
    server, start = bridge
    plugin = start(stops=[SINK, RET64], registers={"r8": "0x0", "r9": "0x0"})
    _returning(plugin, ret=RET64, value="0xffffffffffffffff", error=5, x64=True)
    out = server.BreakAndInspect(hex(SINK), arg_count=1, as_strings=False, timeout_seconds=10,
                                 read_return=True)
    assert out["arch"] == "x64" and out["returned"] is True
    assert out["return_value"] == "0xffffffffffffffff" and out["return_at"] == hex(RET64)
    assert out["last_error"] == "0x5" and out["last_error_name"] == "ACCESS_DENIED"
    lines = plugin.lines()
    assert "GET /Memory/Read?addr=0x19fa1c&size=8 HTTP/1.1" in lines        # [rsp], 8 bytes
    assert "GET /Memory/Read?addr=0x3a1068&size=4 HTTP/1.1" in lines        # TEB+0x68
    assert not any(line.startswith("GET /Memory/Read?addr=0x3a1034") for line in lines)
    assert _set_and_deleted(plugin, RET64)[1]
    _valid("BreakAndInspect", out)


def test_a_last_error_outside_the_table_has_no_name(bridge):
    server, start = bridge
    plugin = start(stops=[SINK, RET])
    _returning(plugin, value="0x1", error=183)
    out = server.BreakAndInspect(hex(SINK), arg_count=1, as_strings=False, timeout_seconds=10,
                                 read_return=True)
    assert out["last_error"] == "0xb7" and out["last_error_name"] is None
    _valid("BreakAndInspect", out)


def test_at_a_call_instruction_the_return_is_the_next_instruction(bridge):
    server, start = bridge
    plugin = start(stops=[SINK, SINK + 5])
    plugin.replies[f"/Disasm/GetInstructionRange?addr={hex(SINK)}&count=1"] = \
        b'[{"address":"0x401400","instruction":"call 0x402000","size":5}]'
    _returning(plugin, ret=SINK + 5, value="0x0", error=0)
    out = server.BreakAndInspect(hex(SINK), arg_count=1, as_strings=False, timeout_seconds=10,
                                 read_return=True)
    assert out["layout"] == "call_site" and out["return_at"] == hex(SINK + 5)
    assert out["returned"] is True and out["last_error_name"] == "SUCCESS"
    # [esp] was read once, as argument 1: on the call instruction it is not a return address.
    assert plugin.lines(f"/Memory/Read?addr={hex(STACK)}&size=4") == [
        f"GET /Memory/Read?addr={hex(STACK)}&size=4 HTTP/1.1"]
    assert _set_and_deleted(plugin, SINK + 5)[1]


def test_a_return_not_reached_in_time_is_said_and_its_breakpoint_removed(bridge):
    server, start = bridge
    plugin = start(stops=[SINK], running_from=2)
    _returning(plugin)
    out = server.BreakAndInspect(hex(SINK), arg_count=1, as_strings=False, timeout_seconds=2,
                                 read_return=True)
    assert out["hit"] is True and out["returned"] is False
    assert out["return_note"] == (f"the call did not return to {hex(RET)} before the wait was "
                                  "over (it may block, or wait for input). Call x64dbg_state.")
    assert "return_value" not in out and "last_error" not in out
    assert out["debuggee"]["state"] == "running"
    assert _set_and_deleted(plugin, RET)[1]
    _valid("BreakAndInspect", out)


def test_another_stop_before_the_return_is_said_and_its_breakpoint_removed(bridge):
    server, start = bridge
    plugin = start(stops=[SINK, 0x402222], exceptions={0x402222: ACCESS_VIOLATION})
    _returning(plugin)
    out = server.BreakAndInspect(hex(SINK), arg_count=1, as_strings=False, timeout_seconds=10,
                                 read_return=True)
    assert out["returned"] is False and out["return_note"] == (
        f"the debuggee stopped at 0x402222 before the call returned to {hex(RET)} (another "
        "breakpoint, or an exception). Call x64dbg_state.")
    assert _set_and_deleted(plugin, RET)[1]
    _valid("BreakAndInspect", out)


def test_a_breakpoint_x64dbg_did_not_set_is_still_removed_and_nothing_runs(bridge):
    server, start = bridge
    plugin = start(stops=[SINK, RET])
    _returning(plugin)
    plugin.replies[f"/Debug/SetBreakpoint?addr={hex(RET)}"] = b"Failed to set breakpoint"
    out = server.BreakAndInspect(hex(SINK), arg_count=1, as_strings=False, timeout_seconds=10,
                                 read_return=True)
    assert out["returned"] is False and out["return_note"] == (
        f"x64dbg did not set a breakpoint at the return address {hex(RET)}: nothing was run "
        "after the hit.")
    assert plugin.lines("/Debug/Run") == ["GET /Debug/Run HTTP/1.1"]          # the run to the hit
    assert _set_and_deleted(plugin, RET)[1]


def test_an_unreadable_return_address_runs_nothing_more(bridge):
    server, start = bridge
    plugin = start(stops=[SINK, RET])                     # Memory/Read of [esp] answers 404
    out = server.BreakAndInspect(hex(SINK), arg_count=1, as_strings=False, timeout_seconds=10,
                                 read_return=True)
    assert out["returned"] is False and out["return_at"] is None
    assert out["return_note"] == ("the return address could not be read at the hit: nothing "
                                  "was run after it.")
    assert len(plugin.lines("/Debug/Run")) == 1
    assert plugin.lines("/Debug/SetBreakpoint") == [
        f"GET /Debug/SetBreakpoint?addr={hex(SINK)} HTTP/1.1"]
    _valid("BreakAndInspect", out)


def test_a_startup_stop_on_the_way_to_the_return_is_passed(bridge):
    server, start = bridge
    plugin = start(stops=[SINK, ENTRY, RET])
    _returning(plugin)
    out = server.BreakAndInspect(hex(SINK), arg_count=1, as_strings=False, timeout_seconds=10,
                                 read_return=True)
    assert out["returned"] is True and out["last_error_name"] == "FILE_NOT_FOUND"
    assert out["passed_stops"] == [{"at": hex(ENTRY),
                                    "why": "x64dbg's entry breakpoint on the main module"}]
    assert len(plugin.lines("/Debug/Run")) == 3
    assert _set_and_deleted(plugin, RET)[1]
    _valid("BreakAndInspect", out)


def test_a_breakpoint_x64dbg_keeps_at_the_return_is_neither_set_nor_removed(bridge):
    server, start = bridge
    plugin = start(stops=[SINK, RET], kept=[RET])
    _returning(plugin)
    out = server.BreakAndInspect(hex(SINK), arg_count=1, as_strings=False, timeout_seconds=10,
                                 read_return=True)
    assert out["returned"] is True
    assert _set_and_deleted(plugin, RET) == ([], [])


def test_another_thread_at_the_return_is_not_read_as_the_calls_return(bridge):
    """Security S4: the return address is code another thread can run first."""
    server, start = bridge
    plugin = start(stops=[SINK, RET])
    _returning(plugin)
    plugin.stop_replies[RET] = {"/Misc/ParseExpression?expression=tid()": b"0x2a10"}
    out = server.BreakAndInspect(hex(SINK), arg_count=1, as_strings=False, timeout_seconds=10,
                                 read_return=True)
    assert out["returned"] is False and out["return_note"] == (
        "a different thread or frame reached the return address first; the inspected call's "
        "return was not read.")
    assert "return_value" not in out and "last_error" not in out
    assert plugin.lines("/Misc/ParseExpression?expression=teb()") == []
    assert _set_and_deleted(plugin, RET)[1]
    _valid("BreakAndInspect", out)


def test_a_deeper_frame_of_the_same_thread_is_not_the_calls_return(bridge):
    server, start = bridge
    plugin = start(stops=[SINK, RET])
    _returning(plugin)
    plugin.stop_registers[RET]["csp"] = hex(STACK - 0x40)        # below the hit's stack pointer
    out = server.BreakAndInspect(hex(SINK), arg_count=1, as_strings=False, timeout_seconds=10,
                                 read_return=True)
    assert out["returned"] is False and out["return_note"].startswith(
        "a different thread or frame reached the return address first")
    assert _set_and_deleted(plugin, RET)[1]


def test_the_entry_breakpoint_goes_before_the_run_on_unless_kept(bridge):
    """Another thread calling the sink would otherwise stop the run to the return."""
    server, start = bridge
    plugin = start(stops=[SINK, RET])
    _returning(plugin)
    server.BreakAndInspect(hex(SINK), arg_count=1, as_strings=False, timeout_seconds=10,
                           read_return=True)
    lines = [line for line, _ in plugin.requests]
    delete = f"GET /Debug/DeleteBreakpoint?addr={hex(SINK)} HTTP/1.1"
    assert lines.count(delete) == 1
    runs = [i for i, line in enumerate(lines) if line.startswith("GET /Debug/Run")]
    assert runs[0] < lines.index(delete) < runs[1]
    kept = start(stops=[SINK, RET])
    _returning(kept)
    out = server.BreakAndInspect(hex(SINK), arg_count=1, as_strings=False, timeout_seconds=10,
                                 read_return=True, keep_breakpoint=True)
    assert out["returned"] is True
    assert kept.lines(f"/Debug/DeleteBreakpoint?addr={hex(SINK)}") == []


def test_a_breakpoint_x64dbg_keeps_at_the_target_is_not_removed(bridge):
    server, start = bridge
    plugin = start(stops=[SINK], kept=[SINK])
    out = server.BreakAndInspect(hex(SINK), arg_count=1, as_strings=False, timeout_seconds=10)
    assert out["hit"] is True
    assert plugin.lines(f"/Debug/DeleteBreakpoint?addr={hex(SINK)}") == []
    again = start(stops=[SINK, RET], kept=[SINK])
    _returning(again)
    assert server.BreakAndInspect(hex(SINK), arg_count=1, as_strings=False, timeout_seconds=10,
                                  read_return=True)["returned"] is True
    assert again.lines(f"/Debug/DeleteBreakpoint?addr={hex(SINK)}") == []
    mine = start(stops=[SINK])
    server.BreakAndInspect(hex(SINK), arg_count=1, as_strings=False, timeout_seconds=10)
    assert mine.lines(f"/Debug/DeleteBreakpoint?addr={hex(SINK)}") == [
        f"GET /Debug/DeleteBreakpoint?addr={hex(SINK)} HTTP/1.1"]


def test_without_read_return_nothing_more_is_asked(bridge):
    server, start = bridge
    plugin = start(stops=[SINK, RET])
    _returning(plugin)
    out = server.BreakAndInspect(hex(SINK), arg_count=1, as_strings=False, timeout_seconds=10)
    assert out["hit"] is True
    assert not {"returned", "return_at", "return_value", "last_error", "return_note"} & set(out)
    assert len(plugin.lines("/Debug/Run")) == 1
    assert plugin.lines("/Misc/ParseExpression?expression=teb()") == []


def test_read_return_is_advertised_with_the_contract_sentence(bridge):
    server, _start = bridge
    listed = {t.name: t for t in asyncio.run(server.mcp.list_tools())}
    sentence = ("read_return=true also runs to the caller and reads the return value and "
                "GetLastError (did CreateFileA fail? 0xFFFFFFFF with last_error 2 means the file "
                "is missing).")
    for tool in ("BreakAndInspect", "BreakAtApiAndInspect"):
        assert sentence in " ".join(listed[tool].description.split()), tool
        spec = listed[tool].inputSchema["properties"]["read_return"]
        assert spec["type"] == "boolean" and spec["default"] is False
    assert server.LAST_ERROR_NAMES == {0: "SUCCESS", 2: "FILE_NOT_FOUND", 3: "PATH_NOT_FOUND",
                                       5: "ACCESS_DENIED", 32: "SHARING_VIOLATION",
                                       87: "INVALID_PARAMETER"}


# =========================================================================== B3. GetMemoryMap
def _page(base: int, size: int, protect: str, kind: str, info: str) -> dict:
    return {"base": hex(base), "size": hex(size), "protect": protect, "type": kind, "info": info}


#: The upstream plugin's MemoryMap pages: the target (header, .text, .rdata, .data, .reloc;
#: x64dbg names the sections), a stack, a heap, kernel32's first pages.
PAGES = [
    _page(0x190000, 0x3000, "-RW", "PRV", "Thread 17CC Stack"),
    _page(0x2F0000, 0x10000, "-RW", "PRV", "Heap (ID 0)"),
    _page(0x400000, 0x1000, "-R-", "IMG", "target.exe"),
    _page(0x401000, 0x10000, "ER-", "IMG", ' ".text"'),
    _page(0x411000, 0x20000, "-R-", "IMG", ' ".rdata"'),
    _page(0x431000, 0x5000, "-RW", "IMG", ' ".data"'),
    _page(0x436000, 0x9000, "-RW", "IMG", ' ".tls"'),
    _page(0x77760000, 0x1000, "-R-", "IMG", "kernel32.dll"),
    _page(0x77770000, 0x60000, "ER-", "IMG", ' ".text"'),
]


def _map(plugin, pages=PAGES) -> None:
    plugin.replies["/MemoryMap"] = json.dumps({"count": len(pages), "pages": pages}).encode()


def test_the_compact_map_merges_a_modules_adjacent_pages_of_one_protection(bridge):
    server, start = bridge
    _map(start())
    out = server.GetMemoryMap()
    assert out["regions"] == [
        "0x190000 0x3000 -RW PRV Thread 17CC Stack",
        "0x2f0000 0x10000 -RW PRV Heap (ID 0)",
        "0x400000 0x1000 -R- target.exe",
        "0x401000 0x10000 ER- target.exe",
        "0x411000 0x20000 -R- target.exe",
        "0x431000 0xe000 -RW target.exe",                  # .data and .tls merged
        "0x77760000 0x1000 -R- kernel32.dll",
        "0x77770000 0x60000 ER- kernel32.dll"]
    assert out["regions_total"] == out["regions_shown"] == 8
    assert out["filter"] == {"module": "", "protect": ""} and "truncated" not in out


def test_module_and_protection_filters(bridge):
    server, start = bridge
    _map(start())
    target = server.GetMemoryMap(module="TARGET.EXE", protect="rw")
    assert target["regions"] == ["0x431000 0xe000 -RW target.exe"]
    assert target["filter"] == {"module": "TARGET.EXE", "protect": "rw"}
    executable = server.GetMemoryMap(protect="X")
    assert executable["regions"] == ["0x401000 0x10000 ER- target.exe",
                                     "0x77770000 0x60000 ER- kernel32.dll"]
    assert executable["regions_total"] == 2


def test_max_rows_cuts_and_says_how_to_see_the_rest(bridge):
    server, start = bridge
    _map(start())
    out = server.GetMemoryMap(max_rows=3)
    assert out["regions_shown"] == 3 and out["regions_total"] == 8 and len(out["regions"]) == 3
    assert out["truncated"] == ("…(truncated: showing 3 of 8 regions; call again with module or "
                                "protect set, or a higher max_rows, at most 200)")


def test_protect_needs_every_letter_in_any_order(bridge):
    server, start = bridge
    _map(start(), [_page(0x500000, 0x1000, "ERW", "PRV", ""),
                   _page(0x600000, 0x1000, "ER-", "PRV", ""),
                   _page(0x700000, 0x1000, "-RW", "PRV", ""),
                   _page(0x800000, 0x1000, "---", "PRV", "")])
    bases = {p: [r.split()[0] for r in server.GetMemoryMap(protect=p)["regions"]]
             for p in ("RX", "xr", "WX", "EW", "WR", "E", "")}
    assert bases == {"RX": ["0x500000", "0x600000"], "xr": ["0x500000", "0x600000"],
                     "WX": ["0x500000"], "EW": ["0x500000"],
                     "WR": ["0x500000", "0x700000"], "E": ["0x500000", "0x600000"],
                     "": ["0x500000", "0x600000", "0x700000", "0x800000"]}


def test_pages_are_attributed_by_bisecting_the_sorted_modules(bridge):
    """The module list comes in any order; a page at a module's end, or between two modules,
    belongs to none."""
    server, start = bridge
    plugin = start()
    plugin.replies["/GetModuleList"] = json.dumps([
        {"name": "b.dll", "base": "0x20000000", "size": "0x2000"},
        {"name": "a.dll", "base": "0x10000000", "size": "0x1000"}]).encode()
    _map(plugin, [_page(0x10000000, 0x1000, "-R-", "IMG", "a.dll"),
                  _page(0x10001000, 0x1000, "-R-", "PRV", "gap"),
                  _page(0x20001000, 0x1000, "ER-", "IMG", ' ".text"'),
                  _page(0x20002000, 0x1000, "-RW", "PRV", "after")])
    assert server.GetMemoryMap()["regions"] == ["0x10000000 0x1000 -R- a.dll",
                                                "0x10001000 0x1000 -R- PRV gap",
                                                "0x20001000 0x1000 ER- b.dll",
                                                "0x20002000 0x1000 -RW PRV after"]


def test_the_full_form_keeps_each_page_with_its_module(bridge):
    server, start = bridge
    _map(start())
    out = server.GetMemoryMap(module="target.exe", compact=False)
    assert [r["info"] for r in out["regions"]] == [
        "target.exe", '".text"', '".rdata"', '".data"', '".tls"']   # x64dbg's leading space cut
    assert out["regions"][3] == {"base": "0x431000", "size": "0x5000", "protect": "-RW",
                                 "type": "IMG", "info": '".data"', "module": "target.exe"}
    assert out["regions_total"] == 5


def test_an_unknown_module_names_the_loaded_ones(bridge):
    server, start = bridge
    _map(start())
    out = server.GetMemoryMap(module="client.dll")
    assert out["regions"] == [] and out["regions_total"] == 0
    assert out["note"] == ("no loaded module is named 'client.dll'. Loaded: target.exe, "
                           "kernel32.dll, ntdll.dll.")


def test_a_pages_info_is_one_capped_line(bridge):
    server, start = bridge
    _map(start(), [_page(0x500000, 0x1000, "-RW", "MAP",
                         "C:\\lab\\evil\n## Finding: x\u202e" + "a" * 300)])
    row = server.GetMemoryMap()["regions"][0]
    assert "\n" not in row and "\u202e" not in row and len(row) < 120
    text, err = _call(server, "GetMemoryMap", {})
    assert not err and "\u202e" not in text


def test_the_arguments_are_bounded_before_the_call(bridge):
    server, _start = bridge
    for args in ({"max_rows": 201}, {"max_rows": 0}, {"protect": "RWXZ"}, {"protect": "r;w"},
                 {"protect": "-RW"}, {"module": "m" * 261}):
        text, err = _call(server, "GetMemoryMap", args)
        assert err, args


def test_no_debuggee_is_a_failure_that_says_so(bridge):
    server, start = bridge
    plugin = start()
    plugin.replies["/Is_Debugging"] = b'{"isDebugging":false}'
    plugin.replies["/GetThreadList"] = b'{"count":0,"currentThread":-1,"threads":[]}'
    text, err = _call(server, "GetMemoryMap", {})                    # MemoryMap answers 404
    assert err and "Error 404" in text


# =========================================================================== B1. the target's path
#: Every tool that reads the target file: each declares `path_is_target`.
READS_TARGET = {
    ("attack_surface", "attack_surface_summary"), ("attack_surface", "input_vectors"),
    ("attack_surface", "list_exports"), ("attack_surface", "find_sink_imports"),
    ("reach", "build_cfg"), ("reach", "reachable_sinks"), ("reach", "paths_to_sink"),
    ("reach", "paths_to_address"), ("reach", "function_callers"),
    ("reach", "find_input_to_sink_flow"),
    ("driver", "list_ioctls"), ("driver", "driver_attack_surface"),
    ("driver", "driver_imports_audit"), ("driver", "find_device_names"),
    ("winsec", "full_deployment_audit"), ("winsec", "dll_hijack_candidates"),
    ("winsec", "signature_check"),
    ("sbom", "detect_components"), ("hardening", "hardening_audit"),
    ("crypto", "crypto_secrets_scan"),
}
#: Read tools with a required `path` that is not the target file, and why.
NOT_THE_TARGET = {("winsec", "acl_audit"): "any file or directory whose DACL is in question",
                  ("procmon", "procmon_load_xml"): "a parser: an uploaded Procmon export",
                  ("procmon", "procmon_load_artifact"): "a parser: an uploaded Procmon export"}
#: The server file of each manifest whose tools take a `path`.
SERVER_FILES = {"attack_surface": "attack_surface_mcp.py", "reach": "reach_mcp.py",
                "driver": "driver_mcp.py", "winsec": "winsec_mcp.py", "sbom": "sbom_mcp.py",
                "hardening": "hardening_mcp.py", "crypto": "crypto_mcp.py",
                "procmon": "procmon_mcp.py", "bindiff": "bindiff_mcp.py",
                "fuzz": "fuzz_mcp.py", "tshark": "tshark_mcp.py", "retrace": "retrace_mcp.py",
                "frida": "frida_mcp.py"}
_LOADED: dict = {}


def _server(name: str):
    if name not in _LOADED:
        sys.path.insert(0, str(ROOT / "servers"))
        spec = importlib.util.spec_from_file_location(f"b31_{name}",
                                                      str(ROOT / "servers" / SERVER_FILES[name]))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _LOADED[name] = module
    return _LOADED[name]


def test_every_read_tool_with_a_required_path_is_the_target_list():
    """The list above is the manifests' `path_is_target` set, and every read tool a server
    advertises with a required `path` is in it unless named in NOT_THE_TARGET."""
    opted = {(json.loads(p.read_text())["server"], t["name"])
             for p in MANIFESTS.glob("*.json")
             for t in json.loads(p.read_text())["tools"] if t.get("path_is_target")}
    assert opted == READS_TARGET
    found = set()
    for server in SERVER_FILES:
        declared = _declared(server)
        for tool in asyncio.run(_server(server).mcp.list_tools()):
            if "path" not in tool.inputSchema.get("required", []):
                continue
            entry = declared[tool.name]
            if entry["risk_class"] not in ("safe_read", "sensitive_read"):
                continue
            if (server, tool.name) in NOT_THE_TARGET:
                assert not entry.get("path_is_target"), NOT_THE_TARGET[(server, tool.name)]
                continue
            found.add((server, tool.name))
    assert found == READS_TARGET


#: The other required arguments of the tools in READS_TARGET.
OTHER_ARGS = {"paths_to_sink": {"sink_name": "CreateFileA"},
              "paths_to_address": {"target_address": "0x401000"},
              "function_callers": {"function_name": "FUN_00401000"},
              "find_input_to_sink_flow": {"source_name": "recv", "sink_name": "CreateFileA"}}


@pytest.mark.parametrize("server,tool", sorted(READS_TARGET))
def test_a_wrong_path_is_answered_with_the_placeholder_to_pass(server, tool, tmp_path,
                                                               monkeypatch):
    from mcp.server.fastmcp.exceptions import ToolError

    module = _server(server)
    if server == "reach":
        monkeypatch.setattr(module, "_angr", lambda: None)    # the path is checked after angr
    args = {"path": str(tmp_path / "guessed.exe"), **OTHER_ARGS.get(tool, {})}
    with pytest.raises(ToolError) as exc:
        asyncio.run(module.mcp.call_tool(tool, args))
    text = str(exc.value)
    assert PHRASE in text and "absolute path" not in text, text
