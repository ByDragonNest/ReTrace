"""Batch 28: runtime validation works against the owner's real x64dbg plugin.

The owner's first team run validated nothing at runtime. Three causes were in this bridge:

* the plugin writes Windows paths into its JSON without escaping the backslashes
  (`"path":"C:\\Users\\u22893\\Desktop\\target.exe"`), so the module list never parsed and every
  `image` was null;
* the plugin reads the query without decoding %-escapes, and `requests` sent `$pid` as `%24pid`
  (x64dbg: "Failed to parse expression"; `1%2B1` evaluates to 1), so `pid` was null in every
  reading, and `[esp+4]` would reach x64dbg as `%5Besp+4%5D`;
* x64dbg's own entry and TLS-callback breakpoints stopped every BreakAndInspect before its
  breakpoint, as "a stop elsewhere".

Every test here talks HTTP to a fake plugin on 127.0.0.1 that answers with the owner's exact reply
shapes (fake user and target names; the `\\u2289` sequence kept) and records the raw request
line and body. No x64dbg runs.
"""
from __future__ import annotations

import asyncio
import importlib.util
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

pytest.importorskip("mcp.server.fastmcp")

ROOT = Path(__file__).resolve().parent.parent

#: GetModuleList as the owner's plugin sent it, byte for byte but the names: single backslashes.
MODULES = (rb'[{"name":"target.exe","base":"0x400000","size":"0x3f000","entry":"0x41102f",'
           rb'"sectionCount":4,"path":"C:\Users\u22893\Desktop\target.exe"},'
           rb'{"name":"kernel32.dll","base":"0x77760000","size":"0xf0000","entry":"0x7777f8e0",'
           rb'"sectionCount":6,"path":"C:\Windows\SysWOW64\kernel32.dll"},'
           rb'{"name":"ntdll.dll","base":"0x77ab0000","size":"0x1a4000","entry":"0x0",'
           rb'"sectionCount":8,"path":"C:\Windows\SysWOW64\ntdll.dll"}]')
IMAGE_PATH = "C:\\Users\\u22893\\Desktop\\target.exe"
BASE, ENTRY = 0x400000, 0x41102F
SYSTEM_BREAK = 0x77B61B53                 # ntdll's LdrpDoDebuggerBreak, where x64dbg first stops
TLS_TABLE = 0x430000
SINK = 0x401400
STACK = 0x19FA1C


def _pe32_header(callbacks: list[int]) -> bytes:
    """The first page of a 32-bit PE image whose TLS directory (RVA 0x2e000) lists `callbacks`
    at TLS_TABLE."""
    page = bytearray(0x1000)
    page[0:2] = b"MZ"
    page[0x3C:0x40] = (0x80).to_bytes(4, "little")
    page[0x80:0x84] = b"PE\0\0"
    opt = 0x80 + 24
    page[opt:opt + 2] = (0x10B).to_bytes(2, "little")
    page[opt + 92:opt + 96] = (16).to_bytes(4, "little")          # NumberOfRvaAndSizes
    tls_dir = opt + 96 + 9 * 8
    page[tls_dir:tls_dir + 4] = (0x2E000).to_bytes(4, "little")
    page[tls_dir + 4:tls_dir + 8] = (24).to_bytes(4, "little")
    return bytes(page)


class Plugin:
    """A fake x64dbg plugin: the owner's replies; after each Debug/Run the debuggee is paused at
    the next address of `stops` (the last one repeats). `requests` keeps each raw request line
    and body."""

    def __init__(self, *, stops=(SINK,), modules=MODULES, callbacks=(), breakpoints=(),
                 threads=None):
        self.stops, self.runs = list(stops), 0
        self.requests: list[tuple[str, bytes]] = []
        tls = b"\0" * 12 + TLS_TABLE.to_bytes(4, "little")
        table = b"".join(c.to_bytes(4, "little") for c in callbacks) + b"\0" * 4
        self.replies = {
            "/Is_Debugging": b'{"isDebugging":true}',
            "/IsDebugActive": b'{"isRunning":false}',
            "/GetModuleList": modules,
            "/GetThreadList": threads or (
                b'{"count":1,"currentThread":0,"threads":[{"threadNumber":0,"threadId":6092,'
                b'"startAddress":"0x41102f"}]}'),
            "/Misc/ParseExpression?expression=$pid": b"0x2a50",
            "/Misc/ParseExpression?expression=mod.main()": b"0x400000",
            "/Misc/ParseExpression?expression=1+1": b"0x2",
            "/Misc/ParseExpression?expression=[esp+4]": b"0x19fa20",
            f"/Memory/Read?addr={hex(BASE)}&size=4096": _pe32_header(list(callbacks)).hex().encode(),
            f"/Memory/Read?addr={hex(BASE + 0x2E000)}&size=16": tls.hex().encode(),
            f"/Memory/Read?addr={hex(TLS_TABLE)}&size=64":
                (table + b"\0" * 64)[:64].hex().encode(),
            "/Breakpoint/List?type=all": json.dumps({"count": len(breakpoints), "breakpoints": [
                {"type": 1, "addr": hex(a), "enabled": True, "singleshoot": False}
                for a in breakpoints]}).encode(),
            "/Debug/SetBreakpoint?addr=" + hex(SINK): b"Breakpoint set successfully",
            "/Debug/DeleteBreakpoint?addr=" + hex(SINK): b"Breakpoint deleted successfully",
            "/Misc/RemoteGetProcAddress?module=kernel32.dll&api=CreateProcessA": hex(SINK).encode(),
        }
        plugin = self

        class Handler(BaseHTTPRequestHandler):
            def _answer(self):  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                plugin.requests.append((self.requestline, body))
                status, reply = plugin.reply(self.command, self.path, body)
                self.send_response(status)
                self.send_header("Content-Length", str(len(reply)))
                self.end_headers()
                self.wfile.write(reply)

            do_GET = do_POST = _answer  # noqa: N815

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def cip(self) -> int:
        return SYSTEM_BREAK if not self.runs else self.stops[min(self.runs, len(self.stops)) - 1]

    def reply(self, method: str, path: str, body: bytes) -> tuple[int, bytes]:
        if path == "/Debug/Run":
            self.runs += 1
            return 200, b"Debug/Run executed"
        if path == "/RegisterDump":
            return 200, json.dumps({"cax": "0x0", "ccx": "0x0", "cdx": "0x0",
                                    "csp": hex(STACK), "cip": hex(self.cip())}).encode()
        if path.startswith("/ExecCommand"):
            return 200, b'{"success":true,"refView":{"rowCount":0,"rows":[]}}'
        if path in self.replies:
            return 200, self.replies[path]
        return 404, b"Not found"

    def lines(self, start: str = "") -> list[str]:
        return [line for line, _ in self.requests if line.split(" ", 1)[1].startswith(start)]

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture()
def bridge(monkeypatch):
    """(server module, start(plugin) -> plugin): the bridge pointed at a fake plugin."""
    made: list[Plugin] = []

    def start(**kw) -> Plugin:
        plugin = Plugin(**kw)
        made.append(plugin)
        monkeypatch.setattr(server, "x64dbg_server_url", plugin.url)
        return plugin

    monkeypatch.delenv("X64DBG_URL", raising=False)
    monkeypatch.setattr(sys, "argv", ["x64dbg.py"])
    spec = importlib.util.spec_from_file_location("b28_x64dbg", str(ROOT / "servers" / "x64dbg.py"))
    server = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(server)
    yield server, start
    for plugin in made:
        plugin.close()


def _call(server, tool, args=None):
    """(text, is_error) of a call through FastMCP."""
    from mcp.server.fastmcp.exceptions import ToolError
    try:
        result = asyncio.run(server.mcp.call_tool(tool, dict(args or {})))
    except ToolError as exc:
        return str(exc), True
    blocks = result[0] if isinstance(result, tuple) else result
    return "\n".join(b.text for b in blocks), False


# =========================================================================== 1. the module list
def test_the_owners_module_list_parses_with_its_paths_intact(bridge):
    server, start = bridge
    start()
    modules = server.safe_get("GetModuleList")
    assert [m["path"] for m in modules] == [IMAGE_PATH, "C:\\Windows\\SysWOW64\\kernel32.dll",
                                            "C:\\Windows\\SysWOW64\\ntdll.dll"]
    assert "\u2289" not in json.dumps(modules, ensure_ascii=False), "\\u2289 decoded as an escape"


def test_the_owners_state_reading_has_pid_and_image(bridge):
    """The run's every reading: pid null, image null. Now both, from the same replies."""
    server, start = bridge
    plugin = start()
    out = server.x64dbg_state(include_threads=False)
    assert out["state"] == "paused" and out["pid"] == 0x2A50
    image = out["image"]
    assert image["path"] == IMAGE_PATH and image["base"] == hex(BASE)
    assert image["verified"] == "unverified" and image["sha256"] is None   # not this machine's
    assert out["cip_module"] == "ntdll.dll"
    assert "GET /Misc/ParseExpression?expression=$pid HTTP/1.1" in plugin.lines()
    assert "GET /Misc/ParseExpression?expression=mod.main() HTTP/1.1" in plugin.lines()


def test_strict_json_is_read_first_and_valid_escapes_stay_escapes(bridge):
    server, _start = bridge
    assert server._parse_reply('{"name":"\\u0041\\\\b","n":1}') == {"name": "A\\b", "n": 1}
    assert server._parse_reply('{"path":"C:\\Temp\\new"}') == {"path": "C:\\Temp\\new"}
    assert server._parse_reply('[{"q":"say \\"hi\\""}]') == [{"q": 'say "hi"'}]
    assert server._parse_reply("  0x2a50 \n") == "0x2a50"
    assert server._parse_reply("[not json at all") == "[not json at all"


def test_a_module_list_that_answers_unreadably_says_a_debuggee_is_loaded(bridge):
    server, start = bridge
    start(modules=b'[{"name":"target.exe","base":0x400000}]')
    out = server.x64dbg_state(include_threads=False)
    assert out["state"] == "paused"
    assert out["image"] == {"path": None, "exists": None, "sha256": None, "size": None,
                            "base": None, "verified": "unverified",
                            "note": "module list unreadable; a debuggee is loaded"}
    assert out["cip_module"] is None


def test_a_module_list_that_does_not_answer_is_still_no_image(bridge, monkeypatch):
    server, start = bridge
    plugin = start()
    plugin.replies.pop("/GetModuleList")                  # Error 404
    assert server._module_list() is None
    assert server._debuggee({"state": "paused", "pid": 1})["image"] is None


# =========================================================================== 2. the query
@pytest.mark.parametrize("expression,line", [
    ("$pid", "GET /Misc/ParseExpression?expression=$pid HTTP/1.1"),
    ("mod.main()", "GET /Misc/ParseExpression?expression=mod.main() HTTP/1.1"),
    ("1+1", "GET /Misc/ParseExpression?expression=1+1 HTTP/1.1"),
    ("[esp+4]", "GET /Misc/ParseExpression?expression=[esp+4] HTTP/1.1"),
])
def test_every_query_value_reaches_the_plugin_as_it_is(bridge, expression, line):
    server, start = bridge
    plugin = start()
    text, err = _call(server, "MiscParseExpression", {"expression": expression})
    assert not err and text != "Not found"
    assert plugin.lines("/Misc/ParseExpression") == [line]


@pytest.mark.parametrize("value,named", [
    ("1 + 1", "a space (U+0020)"),
    ("[esp]#1", "'#' (U+0023)"),
    ("50%", "'%' (U+0025)"),
    ("a&b=1", "'&' (U+0026)"),
    ('"x"', "'\"' (U+0022)"),
    ("caf\u00e9", "U+00E9"),
    ("a\tb", "U+0009"),
])
def test_a_value_the_plugin_cannot_receive_is_refused_before_sending(bridge, value, named):
    server, start = bridge
    plugin = start()
    text, err = _call(server, "MiscParseExpression", {"expression": value})
    assert err and named in text and "Nothing was sent" in text
    assert "did not complete the call" not in text, "a refusal, not a plugin failure"
    assert plugin.requests == []


def test_a_command_with_arguments_travels_as_the_body(bridge):
    """The plugin reads `cmd` from the body when the query lacks it, and never decodes a body."""
    server, start = bridge
    plugin = start()
    text, err = _call(server, "ExecCommand", {"cmd": "bp 0x401400, \"x\""})
    assert not err, text
    assert plugin.requests == [("POST /ExecCommand?offset=0&limit=100 HTTP/1.1",
                                b'bp 0x401400, "x"')]
    plugin.requests.clear()
    assert not _call(server, "ExecCommand", {"cmd": "run"})[1]
    assert plugin.requests == [("GET /ExecCommand?cmd=run&offset=0&limit=100 HTTP/1.1", b"")]


def test_a_command_with_a_control_character_is_refused(bridge):
    server, start = bridge
    plugin = start()
    text, err = _call(server, "ExecCommand", {"cmd": "bp 0x1\nrun"})
    assert err and "U+000A" in text and plugin.requests == []


def test_labels_comments_and_instructions_with_spaces_travel_as_the_body(bridge):
    server, start = bridge
    plugin = start()
    server.LabelSet("0x401000", "parse args")
    server.CommentSet("0x401000", "argv[9] reaches here")
    server.AssemblerAssemble("0x401000", "mov eax, 1")
    server.AssemblerAssembleMem("0x401000", "nop")
    assert plugin.requests == [
        ("POST /Label/Set?addr=0x401000 HTTP/1.1", b"parse args"),
        ("POST /Comment/Set?addr=0x401000 HTTP/1.1", b"argv[9] reaches here"),
        ("POST /Assembler/Assemble?addr=0x401000 HTTP/1.1", b"mov eax, 1"),
        ("GET /Assembler/AssembleMem?addr=0x401000&instruction=nop HTTP/1.1", b"")]


def test_a_memory_write_sends_its_hex_as_the_body(bridge):
    server, start = bridge
    plugin = start()
    plugin.replies["/Memory/Write?addr=0x401000"] = b"Memory written successfully"
    assert server.MemoryWrite("0x401000", "9090") == "Memory written successfully"
    assert plugin.requests == [("POST /Memory/Write?addr=0x401000 HTTP/1.1", b"9090")]


# =========================================================================== 3. startup stops
def test_the_tls_callbacks_are_read_from_the_mapped_headers(bridge):
    server, start = bridge
    start(callbacks=[0x401A00, 0x401B00])
    assert server._tls_callbacks(BASE) == {0x401A00, 0x401B00}
    assert server._startup_points(server._module_list()) == (ENTRY, {0x401A00, 0x401B00})


def test_xdbgs_tls_and_entry_breakpoints_are_passed_on_the_way_to_the_sink(bridge, monkeypatch):
    """The run: paused at the system breakpoint, the target stopped at its TLS callback and at
    its entry before the sink. Both are passed within one wait, and said so."""
    server, start = bridge
    plugin = start(callbacks=[0x401A00], stops=[0x401A00, ENTRY, SINK])
    deadlines = []
    real = server._wait_for_break
    monkeypatch.setattr(server, "_wait_for_break",
                        lambda *a, **k: deadlines.append(k["deadline"]) or real(*a, **k))
    out = server.BreakAndInspect(hex(SINK), arg_count=1, as_strings=False, timeout_seconds=10)
    assert out["hit"] is True and out["stopped_at"] == hex(SINK)
    assert out["passed_stops"] == [
        {"at": "0x401a00", "why": "x64dbg's breakpoint on a TLS callback of the main image"},
        {"at": hex(ENTRY), "why": "x64dbg's entry breakpoint on the main module"}]
    assert plugin.runs == 3 and len(set(deadlines)) == 1, "one wait, one deadline"
    assert out["debuggee"]["pid"] == 0x2A50 and out["debuggee"]["image"]["path"] == IMAGE_PATH
    assert plugin.lines("/Debug/DeleteBreakpoint") == [
        f"GET /Debug/DeleteBreakpoint?addr={hex(SINK)} HTTP/1.1"]


def test_at_most_three_startup_stops_are_passed(bridge):
    server, start = bridge
    callbacks = [0x401A00, 0x401B00, 0x401C00]
    plugin = start(callbacks=callbacks, stops=callbacks + [ENTRY, SINK])
    out = server.BreakAndInspect(hex(SINK), arg_count=1, as_strings=False, timeout_seconds=10)
    assert out["hit"] is False and out["stopped_at"] == hex(ENTRY)
    assert [p["at"] for p in out["passed_stops"]] == [hex(c) for c in callbacks]
    assert "was not continued again" in out["error"] and plugin.runs == 4


def test_a_tls_stop_after_the_entry_is_not_passed(bridge):
    """A TLS callback runs again for each new thread, after the entry: that stop is the
    program's, not x64dbg's start-up."""
    server, start = bridge
    plugin = start(callbacks=[0x401A00], stops=[ENTRY, 0x401A00, SINK])
    out = server.BreakAndInspect(hex(SINK), arg_count=1, as_strings=False, timeout_seconds=10)
    assert out["hit"] is False and out["stopped_at"] == "0x401a00"
    assert [p["at"] for p in out["passed_stops"]] == [hex(ENTRY)] and plugin.runs == 2


@pytest.mark.parametrize("where", [0x75A01234, 0x401005])
def test_an_exception_or_any_other_stop_is_never_passed(bridge, where):
    server, start = bridge
    plugin = start(stops=[where, SINK])
    out = server.BreakAndInspect(hex(SINK), arg_count=1, as_strings=False, timeout_seconds=10)
    assert out["hit"] is False and out["stopped_at"] == hex(where)
    assert "passed_stops" not in out and plugin.runs == 1
    assert "another breakpoint, or an exception" in out["error"]


def test_a_stop_at_a_breakpoint_kept_from_an_earlier_call_is_named(bridge):
    """Even at the entry: a breakpoint x64dbg lists there was set by someone, so it is kept."""
    server, start = bridge
    plugin = start(stops=[ENTRY, SINK], breakpoints=[ENTRY])
    out = server.BreakAndInspect(hex(SINK), arg_count=1, as_strings=False, timeout_seconds=10)
    assert out["hit"] is False and out["stopped_at"] == hex(ENTRY)
    assert "kept from an earlier call" in out["error"] and plugin.runs == 1
    assert f"DebugDeleteBreakpoint addr={hex(ENTRY)}" in out["hint"]


def test_the_entry_comes_from_the_main_thread_when_the_list_is_unreadable(bridge):
    server, start = bridge
    plugin = start(modules=b"[garbage", stops=[ENTRY, SINK])
    out = server.BreakAndInspect(hex(SINK), arg_count=1, as_strings=False, timeout_seconds=10)
    assert out["hit"] is True and [p["at"] for p in out["passed_stops"]] == [hex(ENTRY)]
    assert out["debuggee"]["image"]["note"] == "module list unreadable; a debuggee is loaded"
    assert plugin.runs == 2


def test_the_api_composite_passes_startup_stops_too(bridge):
    server, start = bridge
    start(stops=[ENTRY, SINK])
    out = server.BreakAtApiAndInspect("kernel32.dll", "CreateProcessA", arg_count=1,
                                      as_strings=False, timeout_seconds=10)
    assert out["hit"] is True and out["api_address"] == hex(SINK)
    assert out["passed_stops"] == [{"at": hex(ENTRY),
                                    "why": "x64dbg's entry breakpoint on the main module"}]


def test_an_address_with_spaces_around_it_sets_the_normalised_breakpoint(bridge):
    """BreakAndInspect's schema allows blanks around the address; the plugin gets `0x...`."""
    server, start = bridge
    plugin = start()
    out = server.BreakAndInspect(f" {hex(SINK)} ", arg_count=1, as_strings=False,
                                 timeout_seconds=10)
    assert out["hit"] is True
    assert plugin.lines("/Debug/SetBreakpoint") == [
        f"GET /Debug/SetBreakpoint?addr={hex(SINK)} HTTP/1.1"]


def test_the_manifest_says_it_continues_past_startup_breakpoints():
    manifest = json.loads((ROOT / "reforge" / "manifests" / "x64dbg.json").read_text())
    tools = {t["name"]: t for t in manifest["tools"]}
    for name in ("BreakAndInspect", "BreakAtApiAndInspect"):
        text = json.dumps(tools[name])
        assert "entry" in text and "TLS" in text and "passed_stops" in text, name
