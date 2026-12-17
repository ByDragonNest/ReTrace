"""Batch 30, server side: inputs at runtime.

The owner's target exits at its argv parser when started with no arguments, and x64dbg had kept
three breakpoints from earlier sessions that could stop it before the sink. So:

* `SetDebuggeeCommandLine` gives the debuggee paused before its entry point the command line it
  will read, through x64dbg's `setcommandline`, and reads it back from the PEB;
* `breakpoints_kept` / `breakpoints_kept_more` list the enabled, not one-shot breakpoints x64dbg
  keeps, in `x64dbg_state` and in the break tools, and `DisableBreakpoints` disables them
  (`bpd`, `bphwd`) without deleting them;
* `x64dbg_state` lists threads only when asked.

Every test talks HTTP to the fake plugin of test_x64dbg_batch28 (the owner's reply shapes, fake
names, the `\\u2289` sequence of the owner's path kept). `OWNER_LIST` is the owner's exact
`Breakpoint/List` reply, the module names faked. No x64dbg runs.
"""
from __future__ import annotations

import json

import pytest

from tests.test_x64dbg_batch28 import (  # noqa: F401 - the fixture and the fake plugin
    ENTRY,
    IMAGE_PATH,
    SINK,
    STACK,
    SYSTEM_BREAK,
    _call,
    bridge,
)

pytest.importorskip("mcp.server.fastmcp")

#: The owner's `Breakpoint/List` reply (2026-12-17), byte for byte but the module names: a kept
#: breakpoint in the target, x64dbg's one-shot entry breakpoint, and two kept in kernel32.
OWNER_LIST = (
    b'{"breakpoints":[{"type":"normal","addr":"0x40151a","enabled":true,"singleshoot":false,'
    b'"active":true,"name":"","module":"target.exe","hitCount":0,"fastResume":false,'
    b'"silent":false,"breakCondition":"","logText":"","commandText":""},'
    b'{"type":"normal","addr":"0x41102f","enabled":true,"singleshoot":true,"active":true,'
    b'"name":"entry breakpoint","module":"target.exe","hitCount":0,"fastResume":false,'
    b'"silent":false,"breakCondition":"","logText":"","commandText":""},'
    b'{"type":"normal","addr":"0x77783730","enabled":true,"singleshoot":false,"active":true,'
    b'"name":"","module":"kernel32.dll","hitCount":0,"fastResume":false,"silent":false,'
    b'"breakCondition":"","logText":"","commandText":""},'
    b'{"type":"normal","addr":"0x77795150","enabled":true,"singleshoot":false,"active":true,'
    b'"name":"","module":"kernel32.dll","hitCount":0,"fastResume":false,"silent":false,'
    b'"breakCondition":"","logText":"","commandText":""}],"count":4}')
#: What `breakpoints_kept` makes of it: the three that are not one-shot, by address.
OWNER_KEPT = [
    {"addr": "0x40151a", "module": "target.exe", "type": "normal", "hit_count": 0},
    {"addr": "0x77783730", "module": "kernel32.dll", "type": "normal", "hit_count": 0},
    {"addr": "0x77795150", "module": "kernel32.dll", "type": "normal", "hit_count": 0}]
OK = b'{"success":true,"refView":{"rowCount":0,"rows":[]}}'
REFUSED = b'{"success":false,"refView":{"rowCount":0,"rows":[]}}'
PEB, PARAMS, BUFFER = 0x2F6000, 0x6B1E80, 0x6B2290


def _row(addr: int, *, kind="normal", module="target.exe", singleshoot=False, enabled=True,
         hits=0) -> dict:
    return {"type": kind, "addr": hex(addr), "enabled": enabled, "singleshoot": singleshoot,
            "active": True, "name": "", "module": module, "hitCount": hits, "fastResume": False,
            "silent": False, "breakCondition": "", "logText": "", "commandText": ""}


def _listed(rows: list[dict]) -> bytes:
    return json.dumps({"breakpoints": rows, "count": len(rows)}).encode()


def _quoted_rule_a(command_line: str) -> str:
    """The x64dbg command for `command_line`, by quoting rule A (Owner check 1), written here
    independently of the server: backslashes doubled, double quotes escaped, all in quotes."""
    return 'setcommandline "' + command_line.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _peb(plugin, text: str | None, *, x64: bool = False, length: int | None = None) -> None:
    """The process's PEB as the plugin's Memory/Read answers it: ProcessParameters at
    PEB+0x10 (x86) / +0x20 (x64), CommandLine at +0x40 / +0x70 (Length u16 at +0, Buffer at
    +4 / +8), the text as UTF-16LE at BUFFER. `text` None: peb() is not answered."""
    if text is None:
        return
    ptr = 8 if x64 else 4
    data = text.encode("utf-16le")
    size = len(data) if length is None else length
    string = PARAMS + (0x70 if x64 else 0x40)
    plugin.replies["/Misc/ParseExpression?expression=peb()"] = hex(PEB).encode()
    plugin.replies[f"/Memory/Read?addr={hex(PEB + (0x20 if x64 else 0x10))}&size={ptr}"] = \
        PARAMS.to_bytes(ptr, "little").hex().encode()
    plugin.replies[f"/Memory/Read?addr={hex(string)}&size=2"] = \
        size.to_bytes(2, "little").hex().encode()
    plugin.replies[f"/Memory/Read?addr={hex(string + ptr)}&size={ptr}"] = \
        BUFFER.to_bytes(ptr, "little").hex().encode()
    plugin.replies[f"/Memory/Read?addr={hex(BUFFER)}&size={min(size, 2200)}"] = \
        data[:min(size, 2200)].hex().encode()


def _exec_bodies(plugin) -> list[bytes]:
    return [body for line, body in plugin.requests if line.startswith("POST /ExecCommand")]


def _declared(tool: str) -> dict:
    from pathlib import Path

    manifest = Path(__file__).resolve().parent.parent / "reforge" / "manifests" / "x64dbg.json"
    return {t["name"]: t for t in json.loads(manifest.read_text())["tools"]}[tool]


def _valid(tool: str, reply: dict) -> None:
    from reforge import mcp_manifest

    mcp_manifest.validate_against(_declared(tool)["output_schema"], reply, direction="result",
                                  tool=tool)


# =========================================================================== 1. breakpoints_kept
def test_the_owners_list_gives_the_three_kept_breakpoints(bridge):
    server, start = bridge
    plugin = start(listed=OWNER_LIST)
    out = server.x64dbg_state()
    assert out["breakpoints_kept"] == OWNER_KEPT and out["breakpoints_kept_more"] == 0
    assert plugin.lines("/Breakpoint/List") == [
        "GET /Breakpoint/List?type=all HTTP/1.1", "GET /Breakpoint/List?type=hardware HTTP/1.1"]
    _valid("x64dbg_state", out)


def test_x64dbg_state_without_arguments_lists_no_threads(bridge):
    server, start = bridge
    start(listed=OWNER_LIST)
    out = server.x64dbg_state()
    assert "threads" not in out and out["state"] == "paused"
    text, err = _call(server, "x64dbg_state")
    assert not err and '"threads"' not in text and '"breakpoints_kept"' in text
    assert "threads" in server.x64dbg_state(include_threads=True)


def test_include_breakpoints_false_reads_no_breakpoint_list(bridge):
    server, start = bridge
    plugin = start(listed=OWNER_LIST)
    out = server.x64dbg_state(include_breakpoints=False)
    assert "breakpoints_kept" not in out and "breakpoints_kept_more" not in out
    assert plugin.lines("/Breakpoint/List") == []


def test_no_debuggee_reads_no_breakpoint_list(bridge):
    server, start = bridge
    plugin = start(listed=OWNER_LIST)
    plugin.replies["/Is_Debugging"] = b'{"isDebugging":false}'
    plugin.replies["/GetThreadList"] = b'{"count":0,"currentThread":-1,"threads":[]}'
    out = server.x64dbg_state()
    assert out["state"] == "no_debuggee" and "breakpoints_kept" not in out
    assert plugin.lines("/Breakpoint/List") == []


def test_an_unreadable_list_adds_no_fields(bridge):
    server, start = bridge
    start(breakpoints=False)                               # Breakpoint/List answers 404
    assert "breakpoints_kept" not in server.x64dbg_state()


def test_at_most_sixteen_rows_and_the_rest_counted(bridge):
    server, start = bridge
    rows = [_row(0x77700000 + 0x10 * i, module="kernel32.dll") for i in range(20)]
    start(listed=_listed(rows[::-1]))
    out = server.x64dbg_state()
    assert [r["addr"] for r in out["breakpoints_kept"]] == [hex(0x77700000 + 0x10 * i)
                                                             for i in range(16)]
    assert out["breakpoints_kept_more"] == 4


def test_disabled_one_shot_and_non_address_kinds_are_not_kept(bridge):
    """A dll or exception breakpoint's `addr` is not a code address; the hardware list repeats
    what `all` already lists (the upstream plugin's `all` holds every kind)."""
    server, start = bridge
    rows = [_row(0x401000, enabled=False), _row(0x401100, singleshoot=True),
            _row(0xC0000005, kind="exception", module=""), _row(0x77000000, kind="dll"),
            _row(0x402000, kind="hardware"), _row(0x403000, kind="memory")]
    start(listed=_listed(rows), hardware=[0x402000])
    assert server.x64dbg_state()["breakpoints_kept"] == [
        {"addr": "0x402000", "module": "target.exe", "type": "hardware", "hit_count": 0},
        {"addr": "0x403000", "module": "target.exe", "type": "memory", "hit_count": 0}]


def test_a_module_name_is_one_capped_line(bridge):
    server, start = bridge
    start(listed=_listed([_row(0x401000, module="evil\n## Finding: x\u202e" + "m" * 400)]))
    row = server.x64dbg_state()["breakpoints_kept"][0]
    assert "\n" not in row["module"] and "\u202e" not in row["module"]
    assert row["module"].endswith("m…") and row["module"].count("m") < 262
    text, err = _call(server, "x64dbg_state")
    assert not err and "\u202e" not in text


def test_the_break_tools_list_the_kept_ones_but_their_own(bridge):
    server, start = bridge
    start(kept=[SINK, 0x77783730])
    out = server.BreakAndInspect(hex(SINK), arg_count=1, as_strings=False, timeout_seconds=10)
    assert out["hit"] is True
    assert out["breakpoints_kept"] == [{"addr": "0x77783730", "module": "target.exe",
                                        "type": "normal", "hit_count": 1}]
    assert out["breakpoints_kept_more"] == 0
    _valid("BreakAndInspect", out)
    api = server.BreakAtApiAndInspect("kernel32.dll", "CreateProcessA", arg_count=1,
                                      as_strings=False, timeout_seconds=10)
    assert [r["addr"] for r in api["breakpoints_kept"]] == ["0x77783730"]


def test_the_kept_fields_come_before_passed_stops(bridge):
    server, start = bridge
    start(stops=[ENTRY, SINK], listed=OWNER_LIST)
    out = server.BreakAndInspect(hex(SINK), arg_count=1, as_strings=False, timeout_seconds=10)
    assert list(out)[-3:] == ["breakpoints_kept", "breakpoints_kept_more", "passed_stops"]
    assert out["breakpoints_kept"] == OWNER_KEPT


def test_a_stop_at_a_kept_breakpoint_says_how_to_disable_it(bridge):
    server, start = bridge
    start(stops=[0x77783730, SINK], listed=OWNER_LIST)
    out = server.BreakAndInspect(hex(SINK), arg_count=1, as_strings=False, timeout_seconds=10)
    assert out["hit"] is False and "kept from an earlier call" in out["error"]
    assert 'DisableBreakpoints addrs=["0x77783730"]' in out["hint"]


def test_kept_rows_go_before_argument_strings_are_cut(bridge):
    """16 arguments whose strings fit the cap alone, and 16 kept rows with long module names:
    rows go (counted), the arguments' strings stay whole."""
    server, start = bridge
    rows = [_row(0x77700000 + 0x10 * i, module="m" * 250) for i in range(16)]
    plugin = start(listed=_listed(rows))
    for i in range(16):
        slot, text_at = STACK + 4 + 4 * i, 0x500000 + 0x1000 * i
        plugin.replies[f"/Memory/Read?addr={hex(slot)}&size=4"] = \
            text_at.to_bytes(4, "little").hex().encode()
        plugin.replies[f"/String/GetAt?addr={hex(text_at)}"] = json.dumps(
            {"address": hex(text_at), "found": True, "string": "\x01" * 80}).encode()
    text, err = _call(server, "BreakAndInspect", {"addr": hex(SINK), "arg_count": 16,
                                                  "timeout_seconds": 10})
    assert not err and len(text) <= 12000
    out = json.loads(text)
    assert 0 < out["breakpoints_kept_more"] < 16
    assert len(out["breakpoints_kept"]) + out["breakpoints_kept_more"] == 16
    assert len(out["arguments"]) == 16
    assert not any(a.get("as_string_truncated") for a in out["arguments"])


# =========================================================================== 2. DisableBreakpoints
def test_disable_sends_bpd_and_bphwd_and_reports_the_rest(bridge):
    server, start = bridge
    rows = json.loads(OWNER_LIST)["breakpoints"] + [_row(0x403000, kind="memory")]
    plugin = start(listed=_listed(rows), hardware=[0x402000])
    out = server.DisableBreakpoints(["0x77783730", " 402000 ", "0x41102f", "0x403000",
                                     "0x500000", "0x77783730"])
    assert _exec_bodies(plugin) == [b"bpd 0x77783730", b"bphwd 0x402000"]
    assert out["disabled"] == ["0x77783730", "0x402000"]
    assert out["not_listed"] == ["0x41102f", "0x403000", "0x500000"]
    assert out["failed"] == []
    assert [r["addr"] for r in out["breakpoints_kept"]] == ["0x40151a", "0x403000",
                                                             "0x77795150"]
    assert out["breakpoints_kept_more"] == 0


def test_one_refused_disable_does_not_stop_the_rest(bridge):
    server, start = bridge
    plugin = start(listed=OWNER_LIST, commands={b"bpd 0x40151a": REFUSED})
    out = server.DisableBreakpoints(["0x40151a", "0x77795150"])
    assert _exec_bodies(plugin) == [b"bpd 0x40151a", b"bpd 0x77795150"]
    assert out["failed"] == [{"addr": "0x40151a",
                              "why": "x64dbg did not accept `bpd 0x40151a` (its log window "
                                     "says why)"}]
    assert out["disabled"] == ["0x77795150"]
    assert [r["addr"] for r in out["breakpoints_kept"]] == ["0x40151a", "0x77783730"]


def test_an_unreadable_list_disables_nothing(bridge):
    server, start = bridge
    plugin = start(breakpoints=False)
    text, err = _call(server, "DisableBreakpoints", {"addrs": ["0x77783730"]})
    assert err and "nothing was disabled" in text and _exec_bodies(plugin) == []


@pytest.mark.parametrize("addrs", [[], ["0x1; run"], ["x"], [hex(i) for i in range(17)]])
def test_disable_refuses_what_its_schema_refuses(bridge, addrs):
    server, start = bridge
    plugin = start(listed=OWNER_LIST)
    _text, err = _call(server, "DisableBreakpoints", {"addrs": addrs})
    assert err and plugin.requests == []


# =========================================================================== 3. the command line
def _owner_line(*args: str) -> str:
    return f'"{IMAGE_PATH}"' + "".join(" " + a for a in args)


def test_applied_at_the_system_breakpoint_with_the_entry_breakpoint_pending(bridge):
    server, start = bridge
    plugin = start(listed=OWNER_LIST)
    line = '"C:\\Users\\u2289a\\Desktop\\target.exe" a "b c"'
    _peb(plugin, line)
    text, err = _call(server, "SetDebuggeeCommandLine", {"args": ["a", "b c"]})
    assert not err, text
    assert _exec_bodies(plugin) == [
        b'setcommandline "\\"C:\\\\Users\\\\u2289a\\\\Desktop\\\\target.exe\\" a \\"b c\\""']
    assert _exec_bodies(plugin) == [_quoted_rule_a(line).encode()]
    out = json.loads(text)
    assert out["applied"] is True and out["verified"] is True and "note" not in out
    assert out["command_line"] == line and out["args"] == ["a", "b c"]
    assert out["stopped_at"] == hex(SYSTEM_BREAK)
    assert out["before_entry_basis"] == "entry_breakpoint_pending"
    assert out["debuggee"]["pid"] == 0x2A50 and out["debuggee"]["image"]["path"] == IMAGE_PATH
    assert out["breakpoints_kept"] == OWNER_KEPT and out["breakpoints_kept_more"] == 0
    assert "input_id" not in out, "the host adds it"
    assert len(text) <= _declared("SetDebuggeeCommandLine")["max_output_chars"]
    _valid("SetDebuggeeCommandLine", out)


def test_applied_when_stopped_at_the_entry(bridge):
    server, start = bridge
    plugin = start(stops=[ENTRY], pending=())
    plugin.runs = 1                                        # stopped at the entry, bp gone
    _peb(plugin, _owner_line("-x"))
    out = server.SetDebuggeeCommandLine(["-x"])
    assert out["before_entry_basis"] == "at_entry" and out["stopped_at"] == hex(ENTRY)
    assert out["verified"] is True and out["breakpoints_kept"] == []


def test_quoting_follows_commandlinetoargvw(bridge):
    """An argument with a space is quoted, and the backslashes right before its closing quote
    doubled; one without a space travels as it is, backslashes and all."""
    server, start = bridge
    plugin = start(listed=OWNER_LIST)
    line = _owner_line('"C:\\dir with space\\\\"', "C:\\plain\\", "x")
    _peb(plugin, line)
    out = server.SetDebuggeeCommandLine(["C:\\dir with space\\", "C:\\plain\\", "x"])
    assert out["command_line"] == line and out["verified"] is True
    assert _exec_bodies(plugin) == [_quoted_rule_a(line).encode()]


def test_an_empty_list_clears_the_arguments(bridge):
    server, start = bridge
    plugin = start(listed=OWNER_LIST)
    _peb(plugin, f'"{IMAGE_PATH}"')
    out = server.SetDebuggeeCommandLine([])
    assert out["command_line"] == f'"{IMAGE_PATH}"' and out["verified"] is True


def test_the_x64_readback_uses_the_x64_offsets(bridge):
    server, start = bridge
    plugin = start(listed=OWNER_LIST, registers={"r8": "0x0", "r15": "0x0"})
    _peb(plugin, _owner_line("a"), x64=True)
    out = server.SetDebuggeeCommandLine(["a"])
    assert out["verified"] is True
    assert f"GET /Memory/Read?addr={hex(PEB + 0x20)}&size=8 HTTP/1.1" in plugin.lines()
    assert f"GET /Memory/Read?addr={hex(PARAMS + 0x78)}&size=8 HTTP/1.1" in plugin.lines()


def test_a_different_readback_is_verified_false_with_the_note(bridge):
    server, start = bridge
    plugin = start(listed=OWNER_LIST)
    _peb(plugin, _owner_line("a", "\\b c\\"))
    out = server.SetDebuggeeCommandLine(["a", "b c"])
    assert out["verified"] is False and out["command_line"] == _owner_line("a", "\\b c\\")
    assert out["note"] == ("x64dbg holds a different command line from the one asked for (see "
                           "command_line); the program will read that one.")
    _valid("SetDebuggeeCommandLine", out)


def test_an_unreadable_peb_is_verified_null_with_the_note(bridge):
    server, start = bridge
    start(listed=OWNER_LIST)                               # peb() answers 404
    out = server.SetDebuggeeCommandLine(["a"])
    assert out["applied"] is True and out["verified"] is None
    assert out["command_line"] == _owner_line("a")
    assert out["note"] == ("the command line could not be read back from the process (PEB "
                           "unreadable); it was sent and x64dbg accepted it.")


def test_a_long_differing_readback_is_cut_to_the_cap_and_said(bridge):
    server, start = bridge
    rows = [_row(0x77700000 + i, module="m" * 250) for i in range(16)]
    plugin = start(listed=_listed(rows + [_row(ENTRY, singleshoot=True)]))
    _peb(plugin, "\x01" * 1100)
    text, err = _call(server, "SetDebuggeeCommandLine", {"args": ["a"]})
    assert not err and len(text) <= 4000
    out = json.loads(text)
    assert out["verified"] is False and out["command_line_cut"] is True
    assert out["breakpoints_kept"] == [] and out["breakpoints_kept_more"] == 16
    _valid("SetDebuggeeCommandLine", out)


def _not_set(server, args) -> str:
    text, err = _call(server, "SetDebuggeeCommandLine", {"args": args})
    assert err, text
    prefix = "Error executing tool SetDebuggeeCommandLine: "      # FastMCP's, not the server's
    assert text.startswith(prefix), text
    return text[len(prefix):]


def test_with_no_entry_breakpoint_ever_listed_it_is_entry_unknown(bridge):
    """Code S4: no entry breakpoint listed and cip not at the entry is either "the entry ran"
    or "x64dbg sets no entry breakpoint" (its option off, entry not run yet). Restarting alone
    would loop on the second, so the refusal names the option."""
    server, start = bridge
    plugin = start(pending=())                             # none listed, cip at the system bp
    text = _not_set(server, ["a"])
    assert text == ("Not set (entry_unknown): ReTrace cannot tell whether the entry point has "
                    "run: x64dbg lists no pending entry breakpoint and the debuggee is not "
                    "stopped at the entry. Ask the operator to turn on Options > Preferences > "
                    "Events > Entry Breakpoint in x64dbg and restart the target.")
    assert _exec_bodies(plugin) == []
    plugin.runs = 1                                        # past the entry: still unknown
    assert _not_set(server, ["a"]).startswith("Not set (entry_unknown): ")
    assert _exec_bodies(plugin) == []


def test_after_the_entry_it_is_refused_once_its_breakpoint_was_seen_and_is_gone(bridge):
    """after_entry only when the entry is known to have run: this bridge saw x64dbg's one-shot
    entry breakpoint pending in this process, and it is gone (x64dbg deletes it when hit)."""
    server, start = bridge
    plugin = start()                                       # the entry bp pending
    _peb(plugin, _owner_line("a"))
    assert server.SetDebuggeeCommandLine(["a"])["before_entry_basis"] == \
        "entry_breakpoint_pending"
    sent = _exec_bodies(plugin)
    plugin.pending.clear()                                 # the entry ran; cip elsewhere
    text = _not_set(server, ["b"])
    assert text.startswith("Not set (after_entry): the debuggee is past its entry point")
    assert "Ctrl+F2" in text and 'kind="operator_action"' in text
    assert _exec_bodies(plugin) == sent, "nothing more sent"


def test_after_a_run_past_the_entry_it_is_after_entry(bridge):
    """The usual way: BreakAndInspect began with the entry breakpoint pending and ran past it."""
    server, start = bridge
    plugin = start(stops=[ENTRY, SINK])                    # it stops at the entry, then the sink
    assert server.BreakAndInspect(hex(SINK))["passed_stops"]
    assert plugin.pending == set()
    assert _not_set(server, ["a"]).startswith("Not set (after_entry): ")
    assert _exec_bodies(plugin) == []


def test_an_entry_breakpoint_seen_in_another_process_proves_nothing(bridge):
    """Seen pending is a fact about one process: a restarted target (a new pid) whose list holds
    no entry breakpoint is entry_unknown again, never after_entry."""
    server, start = bridge
    plugin = start()
    _peb(plugin, _owner_line("a"))
    server.SetDebuggeeCommandLine(["a"])
    plugin.pending.clear()
    plugin.replies["/Misc/ParseExpression?expression=$pid"] = b"0x2a54"
    assert _not_set(server, ["a"]).startswith("Not set (entry_unknown): ")


def test_with_no_entry_known_it_is_refused(bridge):
    server, start = bridge
    modules = json.dumps([{"name": "target.exe", "base": "0x400000", "size": "0x3f000",
                           "entry": "0x0", "path": IMAGE_PATH}]).encode()
    plugin = start(modules=modules, listed=OWNER_LIST)
    plugin.replies["/GetThreadList"] = b'{"count":0,"currentThread":-1,"threads":[]}'
    text = _not_set(server, ["a"])
    assert text.startswith("Not set (entry_unknown): ReTrace cannot tell whether the entry "
                           "point has run")
    assert _exec_bodies(plugin) == []


@pytest.mark.parametrize("situation", ["running", "no_debuggee"])
def test_unless_paused_it_is_refused(bridge, situation):
    server, start = bridge
    plugin = start(listed=OWNER_LIST, running_from=0 if situation == "running" else None)
    if situation == "no_debuggee":
        plugin.replies["/Is_Debugging"] = b'{"isDebugging":false}'
        plugin.replies["/GetThreadList"] = b'{"count":0,"currentThread":-1,"threads":[]}'
    text = _not_set(server, ["a"])
    assert text.startswith("Not set (not_paused): the command line can be changed only while "
                           f"the debuggee is paused before its entry point; x64dbg reports it "
                           f"{situation}.")
    assert _exec_bodies(plugin) == []


def test_with_no_image_path_it_is_refused(bridge):
    server, start = bridge
    modules = json.dumps([{"name": "target.exe", "base": "0x400000", "size": "0x3f000",
                           "entry": hex(ENTRY), "path": ""}]).encode()
    plugin = start(modules=modules, listed=OWNER_LIST)
    assert _not_set(server, ["a"]).startswith("Not set (no_image_path): ")
    assert _exec_bodies(plugin) == []


def test_a_command_over_1000_bytes_is_refused_and_1000_is_sent(bridge):
    server, start = bridge
    plugin = start(listed=OWNER_LIST)
    base = len(_quoted_rule_a(_owner_line("x" * 500, "")))
    longest = ["x" * 500, "y" * (1000 - base)]
    assert len(_quoted_rule_a(_owner_line(*longest))) == 1000
    text = _not_set(server, ["x" * 500, "y" * (1001 - base)])
    assert text == ("Not set (too_long): the command would be 1001 characters and x64dbg takes "
                    "at most 1000. Shorten the arguments, or put long input in a file the "
                    "target reads (stage_input_file).")
    assert _exec_bodies(plugin) == []
    out = server.SetDebuggeeCommandLine(longest)
    assert out["applied"] is True and _exec_bodies(plugin) == [
        _quoted_rule_a(_owner_line(*longest)).encode()]


@pytest.mark.parametrize("args", [['say "hi"'], ["caf\u00e9"], ["a\tb"], [""], ["a\nb"],
                                  ["x"] * 33, ["x" * 901], ["a ;msg 1"], ["a;b"], [";"],
                                  ["ok", "x;bpd 0x401000"]])
def test_the_schema_refuses_quotes_semicolons_non_ascii_and_control_characters(bridge, args):
    """Security M2: x64dbg ends a command at `;`, so an argument holding one could run a second
    command; the schema refuses it before anything is sent (owner check 5 confirms on x64dbg)."""
    server, start = bridge
    plugin = start(listed=OWNER_LIST)
    _text, err = _call(server, "SetDebuggeeCommandLine", {"args": args})
    assert err and plugin.requests == []


def test_the_characters_beside_the_semicolon_still_pass(bridge):
    server, start = bridge
    plugin = start(listed=OWNER_LIST)
    args = ["a:b", "<in", "!x", "~#$%&'()*+,-./9:<=>?@Z[\\]^_`z{|}"]
    _peb(plugin, _owner_line(*args))
    text, err = _call(server, "SetDebuggeeCommandLine", {"args": args})
    assert not err and json.loads(text)["verified"] is True


def test_a_memory_reply_that_looks_like_a_number_is_still_hex(bridge):
    """The plugin answers Memory/Read with bare hex: `4e00` (78, a command line of 39
    characters) is JSON for the number 4.0, so it is never read as JSON."""
    server, start = bridge
    plugin = start(listed=OWNER_LIST)
    plugin.replies["/Memory/Read?addr=0x401000&size=2"] = b"4e00"
    assert server._vr_read_ptr(0x401000, 2) == 0x4E
    plugin.replies["/Memory/Read?addr=0x401000&size=4"] = b"41424344"   # digits only
    assert server.MemoryRead("0x401000", "4")["hex"] == "41424344"
    line = _owner_line("x" * (39 - len(_owner_line(""))))
    assert len(line.encode("utf-16le")) == 0x4E
    _peb(plugin, line)
    out = server.SetDebuggeeCommandLine([line.rsplit(" ", 1)[1]])
    assert out["verified"] is True


@pytest.mark.parametrize("reply", [b"4142434", b"41 42 43 44", b"0x41424344", b"zz", b"[1]",
                                   b"<html>busy</html>"])
def test_a_memory_reply_that_is_not_hex_bytes_is_a_failure(bridge, reply):
    """Security N2: a 200 reply that is not pure hex (two digits per byte) is a failure of the
    bridge, never `hex`, and no pointer is read from it."""
    server, start = bridge
    plugin = start(listed=OWNER_LIST)
    plugin.replies["/Memory/Read?addr=0x401000&size=4"] = reply
    assert server.MemoryRead("0x401000", "4") == (
        "Request failed: the plugin's Memory/Read reply is not hex bytes")
    assert server._vr_read_ptr(0x401000, 4) is None


def test_a_refused_command_says_so(bridge):
    server, start = bridge
    line = _owner_line("a")
    plugin = start(listed=OWNER_LIST, commands={_quoted_rule_a(line).encode(): REFUSED})
    text = _not_set(server, ["a"])
    assert text == ("Not set (x64dbg_refused): x64dbg did not accept the command (its log window "
                    "says why). Nothing changed.")
    assert plugin.lines("/Memory/Read") == [], "nothing read back after a refusal"


def test_the_contract_is_in_the_manifest():
    decl = _declared("SetDebuggeeCommandLine")
    assert decl["risk_class"] == "write_or_patch" and decl["payload_args"] == ["args"]
    assert decl["max_output_chars"] == 4000
    assert decl["output_schema"]["additionalProperties"] is False
    assert _declared("DisableBreakpoints")["risk_class"] == "write_or_patch"
    assert "input_schema" not in _declared("DisableBreakpoints")
