"""Batch 28: runtime validation works against the owner's real x64dbg plugin.

The owner's first team run validated nothing at runtime. Three causes were in this bridge:

* the plugin writes Windows paths into its JSON without escaping the backslashes
  (`"path":"C:\\Users\\u2289a\\Desktop\\target.exe"`), so the module list never parsed and every
  `image` was null;
* the plugin reads the query without decoding %-escapes, and `requests` sent `$pid` as `%24pid`
  (x64dbg: "Failed to parse expression"; `1%2B1` evaluates to 1), so `pid` was null in every
  reading, and `[esp+4]` would reach x64dbg as `%5Besp+4%5D`;
* x64dbg's own entry and TLS-callback breakpoints stopped every BreakAndInspect before its
  breakpoint, as "a stop elsewhere".

The fix round (security S1, N1, N8, N9; code review S4) made passing a startup stop strict: a
one-shot breakpoint x64dbg had pending when the call began, a breakpoint event (not an
exception), each address once, TLS callbacks read from the file on disk and only while the entry
had not run.

Every test here talks HTTP to a fake plugin on 127.0.0.1 that answers with the owner's exact reply
shapes (fake user and target names; the `\\u2289` sequence kept) and records the raw request
line and body. No x64dbg runs.
"""
from __future__ import annotations

import asyncio
import hashlib
import importlib.util
import json
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

pytest.importorskip("mcp.server.fastmcp")

ROOT = Path(__file__).resolve().parent.parent

#: GetModuleList as the owner's plugin sent it, byte for byte but the names: single backslashes.
MODULES = (rb'[{"name":"target.exe","base":"0x400000","size":"0x3f000","entry":"0x41102f",'
           rb'"sectionCount":4,"path":"C:\Users\u2289a\Desktop\target.exe"},'
           rb'{"name":"kernel32.dll","base":"0x77760000","size":"0xf0000","entry":"0x7777f8e0",'
           rb'"sectionCount":6,"path":"C:\Windows\SysWOW64\kernel32.dll"},'
           rb'{"name":"ntdll.dll","base":"0x77ab0000","size":"0x1a4000","entry":"0x0",'
           rb'"sectionCount":8,"path":"C:\Windows\SysWOW64\ntdll.dll"}]')
IMAGE_PATH = "C:\\Users\\u2289a\\Desktop\\target.exe"
BASE, ENTRY = 0x400000, 0x41102F
SYSTEM_BREAK = 0x77B61B53                 # ntdll's LdrpDoDebuggerBreak, where x64dbg first stops
TLS1, TLS2, TLS3 = 0x401A00, 0x401B00, 0x401C00
SINK = 0x401400
STACK = 0x19FA1C
BREAKPOINT, ACCESS_VIOLATION = 0x80000003, 0xC0000005
#: The image's preferred base in its file: the loader moved it to BASE.
PREFERRED = 0x10000000


def _pe32_file(callbacks: list[int]) -> bytes:
    """A 32-bit PE file, preferred base PREFERRED, entry RVA 0x1102f, one section (RVA 0x1000,
    file offset 0x400) holding a TLS directory at RVA 0x1800 whose callback table (RVA 0x1900)
    lists `callbacks` (runtime addresses at BASE, written as preferred VAs)."""
    data = bytearray(0x1400)
    data[0:2] = b"MZ"
    data[0x3C:0x40] = (0x80).to_bytes(4, "little")
    data[0x80:0x84] = b"PE\0\0"
    data[0x86:0x88] = (1).to_bytes(2, "little")                   # NumberOfSections
    data[0x94:0x96] = (0xE0).to_bytes(2, "little")                # SizeOfOptionalHeader
    opt = 0x98
    data[opt:opt + 2] = (0x10B).to_bytes(2, "little")
    data[opt + 16:opt + 20] = (ENTRY - BASE).to_bytes(4, "little")
    data[opt + 28:opt + 32] = PREFERRED.to_bytes(4, "little")
    data[opt + 92:opt + 96] = (16).to_bytes(4, "little")          # NumberOfRvaAndSizes
    if callbacks:
        tls_dir = opt + 96 + 9 * 8
        data[tls_dir:tls_dir + 4] = (0x1800).to_bytes(4, "little")
        data[tls_dir + 4:tls_dir + 8] = (24).to_bytes(4, "little")
    sec = opt + 0xE0
    data[sec:sec + 8] = b".text\0\0\0"
    data[sec + 8:sec + 12] = (0x1000).to_bytes(4, "little")       # VirtualSize
    data[sec + 12:sec + 16] = (0x1000).to_bytes(4, "little")      # VirtualAddress
    data[sec + 16:sec + 20] = (0x1000).to_bytes(4, "little")      # SizeOfRawData
    data[sec + 20:sec + 24] = (0x400).to_bytes(4, "little")       # PointerToRawData
    tls = 0x400 + 0x800
    data[tls + 12:tls + 16] = (PREFERRED + 0x1900).to_bytes(4, "little")   # AddressOfCallBacks
    for i, cb in enumerate(callbacks):
        at = 0x400 + 0x900 + 4 * i
        data[at:at + 4] = (cb - BASE + PREFERRED).to_bytes(4, "little")
    return bytes(data)


def _local_modules(path: Path) -> bytes:
    return json.dumps([{"name": "target.exe", "base": hex(BASE), "size": "0x3f000",
                        "entry": hex(ENTRY), "sectionCount": 1, "path": str(path)}]).encode()


class Plugin:
    """A fake x64dbg plugin with the owner's replies. After each Debug/Run the debuggee is
    paused at the next address of `stops` (the last one repeats), or running from run number
    `running_from` on. `pending`: x64dbg's one-shot breakpoints (its entry and TLS ones), listed
    until hit; `kept`: breakpoints set earlier; `hardware`: listed only under type=hardware.
    `exceptions`: the `ex.code()` of the stop at an address (a breakpoint event by default).
    `stale`: how many state readings after each run still show the stop before it; `moving`: how
    many show it running. `requests`
    keeps each raw request line and body; `connections` each client connection. Batch 30:
    `listed`, a raw `Breakpoint/List?type=all` reply in place of the rows made from `pending`
    and `kept`; `registers`, more RegisterDump members (`r8`: an x64 dump); `commands`, the
    ExecCommand reply to a raw body (default: success). Batch 31: `stop_registers`, more
    RegisterDump members while paused at an address (the stack and EAX at a return);
    `stop_replies`, replies by path while paused at an address (`tid()`: which thread)."""

    def __init__(self, *, stops=(SINK,), modules=MODULES, pending=(ENTRY,), kept=(),
                 hardware=(), exceptions=None, stale=0, running_from=None, breakpoints=True,
                 ex_functions=True, keep_alive=True, moving=0, listed=None, registers=None,
                 commands=None, stop_registers=None, stop_replies=None):
        self.stops, self.runs = list(stops), 0
        self.pending, self.kept, self.hardware = set(pending), set(kept), set(hardware)
        self.exceptions = dict(exceptions or {})
        self.stale, self.stale_left, self.running_from = stale, 0, running_from
        self.moving, self.moving_left = moving, 0
        self.breakpoints, self.ex_functions = breakpoints, ex_functions
        self.listed, self.registers = listed, dict(registers or {})
        self.stop_registers: dict[int, dict] = dict(stop_registers or {})
        self.stop_replies: dict[int, dict[str, bytes]] = dict(stop_replies or {})
        self.commands: dict[bytes, bytes] = dict(commands or {})
        self.requests: list[tuple[str, bytes]] = []
        self.connections: set[int] = set()
        self.previous = SYSTEM_BREAK
        self.replies = {
            "/Is_Debugging": b'{"isDebugging":true}',
            "/GetModuleList": modules,
            "/GetThreadList": (b'{"count":1,"currentThread":0,"threads":[{"threadNumber":0,'
                               b'"threadId":6092,"startAddress":"0x41102f"}]}'),
            "/Misc/ParseExpression?expression=$pid": b"0x2a50",
            "/Misc/ParseExpression?expression=mod.main()": b"0x400000",
            "/Misc/ParseExpression?expression=1+1": b"0x2",
            "/Misc/ParseExpression?expression=[esp+4]": b"0x19fa20",
            "/Debug/SetBreakpoint?addr=" + hex(SINK): b"Breakpoint set successfully",
            "/Debug/DeleteBreakpoint?addr=" + hex(SINK): b"Breakpoint deleted successfully",
            "/Misc/RemoteGetProcAddress?module=kernel32.dll&api=CreateProcessA": hex(SINK).encode(),
        }
        plugin = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1" if keep_alive else "HTTP/1.0"

            def _answer(self):  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                plugin.requests.append((self.requestline, body))
                plugin.connections.add(self.client_address[1])
                status, reply = plugin.reply(self.path)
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
        if not self.runs:
            return SYSTEM_BREAK
        if self.stale_left:
            self.stale_left -= 1
            return self.previous
        return self.stops[min(self.runs, len(self.stops)) - 1]

    def running(self) -> bool:
        return self.running_from is not None and self.runs >= self.running_from

    def reply(self, path: str) -> tuple[int, bytes]:
        if path == "/Debug/Run":
            self.previous = self.stops[min(self.runs, len(self.stops)) - 1] if self.runs \
                else SYSTEM_BREAK
            self.runs += 1
            self.stale_left, self.moving_left = self.stale, self.moving
            self.pending.discard(self.stops[min(self.runs, len(self.stops)) - 1])  # one-shot: hit
            return 200, b"Debug/Run executed"
        if path == "/IsDebugActive":
            moving, self.moving_left = self.moving_left > 0, max(0, self.moving_left - 1)
            return 200, json.dumps({"isRunning": moving or self.running()}).encode()
        if path == "/RegisterDump":
            cip = self.cip()
            return 200, json.dumps({"cax": "0x0", "ccx": "0x0", "cdx": "0x0",
                                    "csp": hex(STACK), "cip": hex(cip),
                                    **self.registers,
                                    **self.stop_registers.get(cip, {})}).encode()
        if path.startswith("/Breakpoint/List?type=") and self.breakpoints:
            kind = path.rsplit("=", 1)[1]
            if kind == "all" and self.listed is not None:
                return 200, self.listed
            rows = ([{"type": "normal", "addr": hex(a), "enabled": True, "singleshoot": True,
                      "module": "target.exe", "hitCount": 0} for a in sorted(self.pending)]
                    + [{"type": "normal", "addr": hex(a), "enabled": True, "singleshoot": False,
                        "module": "target.exe", "hitCount": 1} for a in sorted(self.kept)]
                    ) if kind == "all" else []
            rows += [{"type": "hardware", "addr": hex(a), "enabled": True, "singleshoot": False,
                      "module": "target.exe", "hitCount": 0}
                     for a in sorted(self.hardware)] if kind == "hardware" else []
            return 200, json.dumps({"count": len(rows), "breakpoints": rows}).encode()
        here = self.stops[min(self.runs, len(self.stops)) - 1] if self.runs else SYSTEM_BREAK
        if path == "/Misc/ParseExpression?expression=ex.code()" and self.ex_functions:
            return 200, hex(self.exceptions.get(here, BREAKPOINT)).encode()
        if path == "/Misc/ParseExpression?expression=ex.addr()" and self.ex_functions:
            return 200, hex(here).encode()
        if path.startswith("/ExecCommand"):
            body = self.requests[-1][1]
            return 200, self.commands.get(body, b'{"success":true,"refView":{"rowCount":0,'
                                                b'"rows":[]}}')
        if path in self.stop_replies.get(here, {}):
            return 200, self.stop_replies[here][path]
        if path in self.replies:
            return 200, self.replies[path]
        return 404, b"Not found"

    def lines(self, start: str = "") -> list[str]:
        return [line for line, _ in self.requests if line.split(" ", 1)[1].startswith(start)]

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture()
def bridge(monkeypatch, tmp_path_factory):
    """(server module, start(**plugin) -> plugin): the bridge pointed at a fake plugin. Image
    paths in pytest's temporary folder are read as this machine's (the path rules have their own
    tests in test_x64dbg_truth_batch21)."""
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
    real, root = server._image_path_problem, str(tmp_path_factory.getbasetemp())
    monkeypatch.setattr(server, "_image_path_problem",
                        lambda p: "" if p.startswith(root) and "\0" not in p else real(p))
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


def _break(server, **kw):
    return server.BreakAndInspect(hex(SINK), arg_count=1, as_strings=False,
                                  timeout_seconds=kw.pop("timeout_seconds", 10), **kw)


def _image(tmp_path, callbacks) -> Path:
    exe = tmp_path / "target.exe"
    exe.write_bytes(_pe32_file(list(callbacks)))
    return exe


# =========================================================================== 1. the replies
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
    repair = server._parse_reply
    assert repair('{"name":"\\u0041\\\\b","n":1}', True) == {"name": "A\\b", "n": 1}
    assert repair('{"path":"C:\\Temp\\new"}', True) == {"path": "C:\\Temp\\new"}
    assert repair('[{"q":"say \\"hi\\""}]', True) == [{"q": 'say "hi"'}]
    assert repair("  0x2a50 \n", True) == "0x2a50"
    assert repair("[not json at all", True) == "[not json at all"


def test_only_the_endpoints_that_need_it_are_repaired(bridge):
    """Security N1: the repair is limited to the replies the plugin writes unescaped text into;
    any other reply is strict JSON or text."""
    server, start = bridge
    assert server._REPAIRED == {"GetModuleList", "GetThreadList", "RegisterDump",
                                "Is_Debugging", "IsDebugActive", "String/GetAt"}
    assert server._parse_reply('{"path":"C:\\Temp\\new"}') == '{"path":"C:\\Temp\\new"}'
    plugin = start()
    plugin.replies["/Label/Get?addr=0x401000"] = rb'{"label":"C:\Temp\new"}'
    assert server.safe_get("Label/Get", {"addr": "0x401000"}) == r'{"label":"C:\Temp\new"}'


def test_a_repaired_reply_with_a_key_twice_is_text(bridge):
    """Which of two `path`s would be believed? Neither: the repaired reply is refused."""
    server, start = bridge
    text = r'[{"name":"target.exe","base":"0x400000","path":"C:\a.exe","path":"C:\b.exe"}]'
    assert server._parse_reply(text, True) == text
    start(modules=text.encode())
    assert server.x64dbg_state(include_threads=False)["image"]["note"] == \
        "module list unreadable; a debuggee is loaded"


def test_a_string_that_ends_in_a_backslash_is_read(bridge):
    server, start = bridge
    plugin = start()
    plugin.replies["/String/GetAt?addr=0x402000"] = \
        rb'{"address":"0x402000","found":true,"string":"C:\ProgramData\Vendor\"}'
    assert server.safe_get("String/GetAt", {"addr": "0x402000"}) == {
        "address": "0x402000", "found": True, "string": "C:\\ProgramData\\Vendor\\"}


def test_a_module_list_that_answers_unreadably_says_a_debuggee_is_loaded(bridge):
    server, start = bridge
    start(modules=b'[{"name":"target.exe","base":0x400000}]')
    out = server.x64dbg_state(include_threads=False)
    assert out["state"] == "paused"
    assert out["image"] == {"path": None, "exists": None, "sha256": None, "size": None,
                            "base": None, "verified": "unverified",
                            "note": "module list unreadable; a debuggee is loaded"}
    assert out["cip_module"] is None


def test_a_module_list_that_does_not_answer_is_still_no_image(bridge):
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
    ("a<b", "'<' (U+003C)"),
    ("a\\b", "'\\' (U+005C)"),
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


def test_the_expression_docstring_names_every_refused_class(bridge):
    server, _start = bridge
    doc = server.MiscParseExpression.__doc__
    for named in ("space", "control", "non-ASCII", "#", "%", "&", '"', "<", ">", "\\",
                  "^", "`", "{", "|", "}"):
        assert named in doc, named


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


# =========================================================================== 3. connections
def test_one_kept_alive_connection_carries_the_calls(bridge):
    """Code review S4: a call such as x64dbg_state makes several requests; they share one
    connection per thread and base URL."""
    server, start = bridge
    plugin = start()
    server.x64dbg_state(include_threads=True)
    assert len(plugin.requests) >= 5 and len(plugin.connections) == 1
    seen: list[int] = []
    worker = threading.Thread(target=lambda: seen.append(bool(server.safe_get("Is_Debugging"))))
    worker.start()
    worker.join()
    assert seen == [True] and len(plugin.connections) == 2, "another thread, its own connection"


def test_a_connection_the_plugin_closed_is_reopened_once(bridge, monkeypatch):
    """A plugin that answers once per connection and closes it without saying so."""
    server, _start = bridge
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    accepted: list[bytes] = []

    def serve():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            with conn:
                accepted.append(conn.recv(65536).split(b"\r\n")[0])
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n"
                             b'{"isDebugging":true}')

    threading.Thread(target=serve, daemon=True).start()
    monkeypatch.setattr(server, "x64dbg_server_url",
                        f"http://127.0.0.1:{listener.getsockname()[1]}/")
    # As if the close were not seen before sending: the request fails, and is sent again once.
    monkeypatch.setattr(server, "_closed_by_peer", lambda sock: False)
    try:
        assert server.safe_get("Is_Debugging") == {"isDebugging": True}
        assert server.safe_get("Is_Debugging") == {"isDebugging": True}
    finally:
        listener.close()
    assert accepted == [b"GET /Is_Debugging HTTP/1.1"] * 2


def test_a_first_connection_that_fails_is_not_retried(bridge, monkeypatch):
    server, _start = bridge
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    monkeypatch.setattr(server, "x64dbg_server_url", f"http://127.0.0.1:{port}/")
    assert server.safe_get("Is_Debugging").startswith("Request failed: ")


def test_the_call_deadline_cuts_each_request_timeout(bridge, monkeypatch):
    server, _start = bridge
    monkeypatch.setattr(server.time, "time", lambda: 1000.0)
    token = server._CALL_END.set(1004.0)
    try:
        assert server._timeout(15) == 4.0
    finally:
        server._CALL_END.reset(token)
    assert server._timeout(15) == 15
    token = server._CALL_END.set(990.0)
    try:
        assert server._timeout(15) == 1.0, "at least one second, to remove the breakpoint"
    finally:
        server._CALL_END.reset(token)


# =========================================================================== 4. startup stops
def test_the_entry_and_tls_callbacks_are_read_from_the_file_relocated(bridge, tmp_path):
    server, start = bridge
    exe = _image(tmp_path, [TLS1, TLS2])
    plugin = start(modules=_local_modules(exe))
    image = server._image_info(server._module_list())
    assert image["verified"] == "local"
    assert image["sha256"] == hashlib.sha256(exe.read_bytes()).hexdigest()
    assert server._image_startup(image) == (ENTRY, {TLS1, TLS2})
    assert not plugin.lines("/Memory/Read"), "never from the debuggee's memory"


@pytest.mark.parametrize("data", [
    b"", b"MZ", b"MZ" + b"\0" * 0x3A + b"\xff\xff\xff\x7f",
    _pe32_file([TLS1])[:0x200], _pe32_file([TLS1])[:0x500],
    _pe32_file([TLS1])[:0x86] + b"\xff\xff" + _pe32_file([TLS1])[0x88:]])
def test_a_malformed_image_file_gives_what_it_holds_and_never_raises(bridge, tmp_path, data):
    server, _start = bridge
    exe = tmp_path / "target.exe"
    exe.write_bytes(data)
    fd = server.os.open(str(exe), server.os.O_RDONLY)
    try:
        entry, tls = server._pe_startup(fd, BASE)
    finally:
        server.os.close(fd)
    assert entry in (None, ENTRY) and tls <= {TLS1}


def test_a_file_that_is_not_the_hashed_version_gives_no_tls(bridge, tmp_path):
    server, start = bridge
    exe = _image(tmp_path, [TLS1])
    start(modules=_local_modules(exe))
    image = server._image_info(server._module_list())
    exe.write_bytes(_pe32_file([TLS2]) + b"\0")             # rewritten after it was hashed
    assert server._image_startup(image) == (None, set())


def test_xdbgs_tls_and_entry_breakpoints_are_passed_on_the_way_to_the_sink(bridge, monkeypatch,
                                                                          tmp_path):
    """The run: paused at the system breakpoint, the target stopped at its TLS callback and at
    its entry before the sink. Both are passed within one wait, and said so."""
    server, start = bridge
    exe = _image(tmp_path, [TLS1])
    plugin = start(modules=_local_modules(exe), pending=(TLS1, ENTRY),
                   stops=[TLS1, ENTRY, SINK])
    deadlines = []
    real = server._wait_for_break
    monkeypatch.setattr(server, "_wait_for_break",
                        lambda *a, **k: deadlines.append(k["deadline"]) or real(*a, **k))
    out = _break(server)
    assert out["hit"] is True and out["stopped_at"] == hex(SINK)
    assert out["passed_stops"] == [
        {"at": hex(TLS1), "why": "x64dbg's breakpoint on a TLS callback of the main image"},
        {"at": hex(ENTRY), "why": "x64dbg's entry breakpoint on the main module"}]
    assert plugin.runs == 3 and len(set(deadlines)) == 1, "one wait, one deadline"
    assert out["debuggee"]["pid"] == 0x2A50 and out["debuggee"]["image"]["path"] == str(exe)
    assert len(plugin.lines("/GetModuleList")) == 1, "the module list is read once per call"
    assert len(plugin.lines("/Breakpoint/List")) == 2, "the breakpoint lists once per call"
    assert not plugin.lines(f"/Memory/Read?addr={hex(BASE)}"), "never the debuggee's headers"
    assert plugin.lines("/Debug/DeleteBreakpoint") == [
        f"GET /Debug/DeleteBreakpoint?addr={hex(SINK)} HTTP/1.1"]


def test_the_owners_entry_stop_is_passed_without_a_local_file(bridge):
    """The image is the debugger machine's (unverified): the entry comes from the module list,
    no TLS callback is known, so only the entry can be passed."""
    server, start = bridge
    plugin = start(stops=[ENTRY, SINK])
    out = _break(server)
    assert out["hit"] is True and [p["at"] for p in out["passed_stops"]] == [hex(ENTRY)]
    assert plugin.runs == 2


def test_a_forged_tls_array_in_memory_cannot_pass_an_exception(bridge, tmp_path):
    """Security S1: the target rewrote its in-memory TLS table to point at an address where it
    then raises an exception. The file on disk lists no TLS callback, and the stop is an
    exception: it is not passed, and memory is never read for it."""
    server, start = bridge
    exe = _image(tmp_path, [])
    plugin = start(modules=_local_modules(exe), pending=(TLS1, ENTRY), stops=[TLS1, SINK],
                   exceptions={TLS1: ACCESS_VIOLATION})
    plugin.replies[f"/Memory/Read?addr={hex(BASE)}&size=4096"] = b"4d5a" + b"00" * 4094
    out = _break(server)
    assert out["hit"] is False and out["stopped_at"] == hex(TLS1)
    assert "passed_stops" not in out and plugin.runs == 1
    assert not plugin.lines(f"/Memory/Read?addr={hex(BASE)}")


def test_a_breakpoint_event_at_a_forged_tls_address_is_not_passed_either(bridge, tmp_path):
    server, start = bridge
    exe = _image(tmp_path, [TLS2])
    plugin = start(modules=_local_modules(exe), pending=(TLS1, ENTRY), stops=[TLS1, SINK])
    out = _break(server)
    assert out["stopped_at"] == hex(TLS1) and "passed_stops" not in out and plugin.runs == 1


@pytest.mark.parametrize("why,kw", [
    ("an exception at the entry", dict(exceptions={ENTRY: ACCESS_VIOLATION})),
    ("no ex.* functions: the reason cannot be read", dict(ex_functions=False)),
    ("the breakpoint list cannot be read", dict(breakpoints=False)),
    ("x64dbg had no entry breakpoint pending", dict(pending=())),
])
def test_an_entry_stop_is_passed_only_when_everything_says_it_is_xdbgs(bridge, why, kw):
    server, start = bridge
    plugin = start(stops=[ENTRY, SINK], **kw)
    out = _break(server)
    assert out["hit"] is False and out["stopped_at"] == hex(ENTRY), why
    assert "passed_stops" not in out and plugin.runs == 1, why
    assert "another breakpoint, or an exception" in out["error"], why


def test_a_tls_stop_in_a_call_that_began_after_the_entry_ran_is_not_passed(bridge, tmp_path):
    """x64dbg's entry breakpoint is no longer pending: the entry ran, so a TLS-callback stop is
    the program's (a new thread), even where x64dbg had a one-shot breakpoint."""
    server, start = bridge
    exe = _image(tmp_path, [TLS1])
    plugin = start(modules=_local_modules(exe), pending=(TLS1,), stops=[TLS1, SINK])
    out = _break(server)
    assert out["stopped_at"] == hex(TLS1) and "passed_stops" not in out and plugin.runs == 1


def test_a_tls_stop_after_the_entry_was_passed_is_not_passed(bridge, tmp_path):
    server, start = bridge
    exe = _image(tmp_path, [TLS1])
    plugin = start(modules=_local_modules(exe), pending=(TLS1, ENTRY),
                   stops=[ENTRY, TLS1, SINK])
    out = _break(server)
    assert out["hit"] is False and out["stopped_at"] == hex(TLS1)
    assert [p["at"] for p in out["passed_stops"]] == [hex(ENTRY)] and plugin.runs == 2


def test_the_same_address_is_never_passed_twice(bridge):
    """The program's own int3 at its entry, right after x64dbg's entry breakpoint there (seen
    running in between, so the second stop is a new one)."""
    server, start = bridge
    plugin = start(stops=[ENTRY, ENTRY, SINK], moving=1)
    out = _break(server)
    assert out["hit"] is False and out["stopped_at"] == hex(ENTRY)
    assert [p["at"] for p in out["passed_stops"]] == [hex(ENTRY)] and plugin.runs == 2


def test_at_most_three_startup_stops_are_passed(bridge, tmp_path):
    server, start = bridge
    callbacks = [TLS1, TLS2, TLS3]
    exe = _image(tmp_path, callbacks)
    plugin = start(modules=_local_modules(exe), pending=(*callbacks, ENTRY),
                   stops=callbacks + [ENTRY, SINK])
    out = _break(server)
    assert out["hit"] is False and out["stopped_at"] == hex(ENTRY)
    assert [p["at"] for p in out["passed_stops"]] == [hex(c) for c in callbacks]
    assert plugin.runs == 4


@pytest.mark.parametrize("where", [0x75A01234, 0x401005])
def test_an_exception_or_any_other_stop_is_never_passed(bridge, where):
    server, start = bridge
    plugin = start(stops=[where, SINK])
    out = _break(server)
    assert out["hit"] is False and out["stopped_at"] == hex(where)
    assert "passed_stops" not in out and plugin.runs == 1


def test_a_stop_at_a_breakpoint_kept_from_an_earlier_call_is_named(bridge):
    """Even at the entry: a breakpoint x64dbg lists there that is not one-shot was set by
    someone, so the stop is kept."""
    server, start = bridge
    plugin = start(stops=[ENTRY, SINK], kept=[ENTRY])
    out = _break(server)
    assert out["hit"] is False and out["stopped_at"] == hex(ENTRY)
    assert "kept from an earlier call" in out["error"] and plugin.runs == 1
    assert f"DebugDeleteBreakpoint addr={hex(ENTRY)}" in out["hint"]


def test_a_hardware_breakpoint_is_known_even_if_all_leaves_it_out(bridge):
    """Security N8: the hardware list is asked for too."""
    server, start = bridge
    plugin = start(stops=[ENTRY, SINK], hardware=[ENTRY])
    out = _break(server)
    assert out["stopped_at"] == hex(ENTRY) and "kept from an earlier call" in out["error"]
    assert plugin.lines("/Breakpoint/List") == [
        "GET /Breakpoint/List?type=all HTTP/1.1", "GET /Breakpoint/List?type=hardware HTTP/1.1"]


def test_a_reading_still_at_the_old_stop_right_after_the_run_is_not_a_new_stop(bridge):
    """Security N9: Debug/Run returns before the debuggee moves; one poll still shows the stop
    before it. Neither the first run (paused at the system breakpoint) nor the run after a
    passed entry stop reads that as where it stopped now."""
    server, start = bridge
    plugin = start(stops=[ENTRY, SINK], stale=1)
    out = _break(server)
    assert out["hit"] is True and [p["at"] for p in out["passed_stops"]] == [hex(ENTRY)]
    assert plugin.runs == 2


def test_a_new_stop_at_the_old_place_counts_once_the_grace_is_over(bridge):
    """A loop back to where it was paused, too fast to be seen running: after STALE_GRACE the
    pause is taken for a new stop, not waited out to the timeout."""
    server, start = bridge
    plugin = start(stops=[SINK])
    plugin.runs = 1                                         # paused at SINK, and again after
    wait, _verdict = server._wait_for_break(5, poll_interval_ms=50, seen_alive=True,
                                            stale_cip=SINK)
    assert wait["paused"] is True and wait["cip"] == hex(SINK)
    assert server.STALE_GRACE <= wait["waited_seconds"] < 3


def test_a_deadline_that_ends_during_a_resume_says_so(bridge):
    server, start = bridge
    plugin = start(stops=[ENTRY], running_from=2)
    out = _break(server, timeout_seconds=1)
    assert out["hit"] is False and out["timeout"] is True
    assert out["deadline_during_resume"] is True
    assert [p["at"] for p in out["passed_stops"]] == [hex(ENTRY)] and plugin.runs == 2


def test_a_plain_timeout_is_not_called_a_resume(bridge):
    server, start = bridge
    start(stops=[SINK], running_from=1)
    out = _break(server, timeout_seconds=1)
    assert out["timeout"] is True and "deadline_during_resume" not in out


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


# =========================================================================== 5. the reply size
def test_the_worst_reply_fits_the_cap_by_trimming_argument_strings_only(bridge):
    """16 arguments, each pointing at text that JSON writes six characters per character: the
    reply is cut to max_output_chars by shortening the strings; the identity and the hit stay."""
    server, start = bridge
    plugin = start()
    for i in range(16):
        slot, text_at = STACK + 4 + 4 * i, 0x500000 + 0x1000 * i
        plugin.replies[f"/Memory/Read?addr={hex(slot)}&size=4"] = \
            text_at.to_bytes(4, "little").hex().encode()
        plugin.replies[f"/String/GetAt?addr={hex(text_at)}"] = json.dumps(
            {"address": hex(text_at), "found": True, "string": "\x01" * 600}).encode()
    text, err = _call(server, "BreakAndInspect", {"addr": hex(SINK), "arg_count": 16,
                                                  "timeout_seconds": 10})
    assert not err and len(text) <= 12000
    out = json.loads(text)
    assert out["hit"] is True and out["breakpoint"] == hex(SINK)
    assert out["debuggee"]["pid"] == 0x2A50 and out["debuggee"]["image"]["path"] == IMAGE_PATH
    assert len(out["arguments"]) == 16
    assert all(a["as_string_truncated"] for a in out["arguments"])
    text, err = _call(server, "ReadCallArguments", {"count": 16})
    assert not err and len(text) <= 12000 and len(json.loads(text)["arguments"]) == 16
    text, err = _call(server, "BreakAtApiAndInspect", {"module": "kernel32.dll",
                                                       "api": "CreateProcessA", "arg_count": 16,
                                                       "timeout_seconds": 10})
    assert not err and len(text) <= 12000 and json.loads(text)["hit"] is True


def test_the_manifest_states_the_contract():
    manifest = json.loads((ROOT / "reforge" / "manifests" / "x64dbg.json").read_text())
    tools = {t["name"]: t for t in manifest["tools"]}
    for name in ("BreakAndInspect", "BreakAtApiAndInspect"):
        text = json.dumps(tools[name])
        assert "entry" in text and "TLS" in text and "passed_stops" in text, name
    for name in ("BreakAndInspect", "ReadCallArguments"):
        assert tools[name]["max_output_chars"] == 12000, name
    # Not a contracted tool, so no manifest cap (test_tool_contracts): the server fits its reply
    # to the same size itself (`_fit_reply`).
    props = tools["BreakAndInspect"]["output_schema"]["properties"]
    assert props["deadline_during_resume"] == {"type": "boolean"}
