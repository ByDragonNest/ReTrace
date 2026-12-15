# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "requests>=2,<3",
#     "mcp>=1.2.0,<2",
# ]
# ///
"""MCP server: Ghidra, through the GhidraMCP plugin's HTTP API. ReTrace's default `ghidra` server.

Vendored from LaurieWired/GhidraMCP's 1.x bridge (Apache-2.0) and extended for vulnerability
research: `find_dangerous_imports`, `decompile_callers` and `string_uses`, the ToolError contract,
and one output format whichever plugin version is installed.

**Two plugin APIs, one output.** The GhidraMCP 1.x plugin (up to release 1.4) answers plain-text
lines at `/methods`, `/decompile` (POST) and so on. The 2.x plugin (release 2.0, for Ghidra 12)
answers a JSON envelope, `{"success": true, "data": ...}`, at partly different paths. The bridge
asks the plugin once which API it speaks (`GET /health` exists only on 2.x) and talks to it in that
API. Every tool returns the 1.x text shape either way, so the model, the composite tools below and
ReTrace's call-site job (`reforge/xref_enrich.py`) read one format.

**Reference lines.** `get_xrefs_to` and `get_function_xrefs` return one reference per line,
exactly as the 1.x plugin formats it (`String.format("From %s%s [%s]", ...)` in
GhidraMCPPlugin.java):

    From 00401234 in FUN_00401200 [UNCONDITIONAL_CALL]
    From 00405010 [DATA]                       (no function contains the reference)

The reference type is always there: a reference whose type cannot be read is never treated as a
call by ReTrace. `get_xrefs_from` returns `To <address>[ to function <name>|to data <label>] [<TYPE>]`.

**Errors.** A call that could not do its job raises `ToolError` (servers/_contract.py): Ghidra not
reachable, an HTTP error, a 2.x error envelope, and the 1.x plugin's in-band failures, which it
sends with HTTP 200 as ordinary text ("No program loaded", "Function not found", "Error decompiling
function: ..."). "No references found to function: X" is an empty result, not a failure.
"""

import argparse
import json
import logging
import os
import re as _re
import sys
import threading
import time
import unicodedata
from collections.abc import Callable
from typing import Annotated, Any
from urllib.parse import urlparse

import requests
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from pydantic import Field

try:
    # Run the multi-call helpers in a worker thread, so a slow decompilation does not hold the
    # server's event loop (W2-5). Optional: a copy of this bridge outside servers/ still runs.
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from _contract import offload
except ImportError:  # pragma: no cover - the bridge copied without servers/_contract.py
    def offload(fn=None, **_kwargs):
        return fn if fn is not None else (lambda f: f)

try:
    # Decompiled code is framed as the program's text, not the bridge's words (batch 11).
    # Optional like `offload`: a copy of this bridge without servers/_contract.py returns the
    # code bare, as before.
    from _contract import NAME_CAP as _NAME_CAP
    from _contract import fence as _fence
    from _contract import host_frames as _host_frames
    from _contract import new_tag as _new_tag
    from _contract import one_line as _label_text
    from _contract import untrusted_block
except ImportError:  # pragma: no cover - the bridge copied without servers/_contract.py
    untrusted_block = _fence = _new_tag = None
    _NAME_CAP = 128

    def _host_frames():
        return False

    def _label_text(value, cap=None):
        text = " ".join(str(value).split())
        return text[:cap] + "…" if cap is not None and len(text) > cap else text

try:
    # ReTrace's sink catalogue (reforge.sinks), for find_dangerous_imports (W4-2).
    import _catalogue
except ImportError:  # pragma: no cover - the bridge copied without servers/_catalogue.py
    _catalogue = None

try:
    # The shared truncation marker and paging of the bundled servers (W4-4).
    import _out
except ImportError:  # pragma: no cover - the bridge copied without servers/_out.py
    _out = None

#: This bridge's version, recorded into evidence through manifests/ghidra.json (kept equal by a
#: test). Bump it with any change to a tool's output.
__version__ = "1.6.0"

DEFAULT_GHIDRA_SERVER = "http://127.0.0.1:8080/"

# Seconds to wait for the Ghidra plugin. Decompiling or disassembling a large function takes far
# longer than a listing, and 5 s for everything turned a slow decompilation into
# "Request failed: Read timed out". Both stay below ReTrace's default tool timeout (120 s).
TIMEOUT = 15
SLOW_TIMEOUT = 60
_SLOW_ENDPOINTS = {"decompile", "decompile_function", "disassemble_function"}
# The composite helpers below make several plugin calls; they stop at this budget and say so.
COMPOSITE_BUDGET = 180   # below their timeout_seconds (240) in manifests/ghidra.json
#: The most a 2.x plugin returns per page (it caps `limit` there); asked for by the listings that
#: have no limit of their own (list_functions, disassemble_function).
_V2_MAX_PAGE = 2000
#: The largest reply read from the plugin. Past it the reply is refused, not held in memory.
MAX_REPLY_BYTES = 16 * 1024 * 1024

logger = logging.getLogger(__name__)

mcp = FastMCP("ghidra-mcp", instructions=(
    (_catalogue.readiness() or None) if _catalogue is not None else
    "servers/_catalogue.py is missing next to this bridge: find_dangerous_imports refuses.\n"
    "retrace-readiness: missing sink-catalogue"))

# Initialize ghidra_server_url with default value
ghidra_server_url = DEFAULT_GHIDRA_SERVER
#: Set by --allow-remote-ghidra. Off: the bridge talks to a plugin on this machine only.
allow_remote = False
_LOOPBACK = {"127.0.0.1", "localhost", "::1"}

#: Plugin URL -> "v1" or "v2". Detected on first use; forgotten when the plugin stops answering
#: or answers in the other API, so a Ghidra restarted with the other plugin is detected again.
_API: dict[str, str] = {}
_API_LOCK = threading.Lock()


def _new_session() -> requests.Session:
    session = requests.Session()
    # No proxy from the environment or the OS settings (the macOS system proxy applied before):
    # the plugin is on this machine, and its replies must not pass through anything else.
    session.trust_env = False
    return session


#: One HTTP session for every call to the plugin, made on first use.
_SESSION: requests.Session | None = None
_SESSION_LOCK = threading.Lock()


def _session() -> requests.Session:
    global _SESSION
    with _SESSION_LOCK:
        if _SESSION is None:
            _SESSION = _new_session()
        return _SESSION


def _timeout(endpoint: str) -> int:
    return SLOW_TIMEOUT if endpoint in _SLOW_ENDPOINTS else TIMEOUT


def _forget_api() -> None:
    with _API_LOCK:
        _API.pop(ghidra_server_url, None)


def _unreachable(endpoint: str, exc: Exception) -> ToolError:
    # The error contract (W2-5): a call that did not happen raises, so the MCP client sees
    # `isError` and ReTrace never records "Request failed" as evidence.
    _forget_api()
    if isinstance(exc, requests.exceptions.Timeout):
        return ToolError(f"Ghidra did not answer '{endpoint}' within {_timeout(endpoint)}s. "
                         "Retry once; for a very large function, read it in parts with "
                         "disassemble_function or the xrefs instead.")
    return ToolError(f"Ghidra is not reachable at {ghidra_server_url} ({exc}). Start Ghidra with "
                     "the GhidraMCP plugin enabled and the target program open, then retry.")


def _http_error(endpoint: str, reply: "_Reply") -> ToolError:
    hint = ""
    if reply.status_code == 404:
        hint = (" The plugin does not have this endpoint: check that the GhidraMCP plugin "
                "(release 1.x or 2.x) is the one listening at " + ghidra_server_url + ".")
    elif 300 <= reply.status_code < 400:
        hint = " Redirects are not followed: point --ghidra-server at the plugin itself."
    return ToolError(f"Ghidra answered '{endpoint}' with HTTP {reply.status_code}: "
                     f"{_one_line(reply.text)[:400]}{hint}")


def _check_target() -> None:
    """Refuse a plugin URL that is not on this machine unless --allow-remote-ghidra was given."""
    try:
        host = (urlparse(ghidra_server_url).hostname or "").lower()
    except ValueError:
        host = ""
    if host not in _LOOPBACK and not allow_remote:
        raise ToolError(f"Refusing to talk to a Ghidra plugin at {ghidra_server_url}: the bridge "
                        "only talks to a plugin on this machine (127.0.0.1). To use a remote "
                        "Ghidra on purpose, add --allow-remote-ghidra to the ghidra entry.")


class _Reply:
    """A plugin reply read whole, within MAX_REPLY_BYTES."""

    __slots__ = ("status_code", "ok", "text")

    def __init__(self, status_code: int, text: str):
        self.status_code = int(status_code)
        self.ok = 200 <= self.status_code < 300          # a 3xx is not success here
        self.text = text


#: A plugin endpoint: a path relative to the plugin URL, of plain words. Nothing in it can name
#: another host (no scheme, no `//`, no `@`, no `..`), whatever a caller passes.
_ENDPOINT = _re.compile(r"[A-Za-z0-9_]+(?:/[A-Za-z0-9_]+)*")


def _plugin_path(endpoint: str) -> str:
    if not _ENDPOINT.fullmatch(endpoint or ""):
        raise ToolError(f"Refusing the plugin endpoint {str(endpoint)[:60]!r}: an endpoint is a "
                        "relative path of letters, digits and '_'.")
    return endpoint


def _request(method: str, endpoint: str, *, params: dict | None = None,
             data: Any = None) -> _Reply:
    """One HTTP request to the plugin: no proxy, no redirects, at most MAX_REPLY_BYTES read.
    The URL is the plugin URL (which ends in '/') plus a checked relative endpoint."""
    _check_target()
    url = ghidra_server_url + _plugin_path(endpoint)
    try:
        if method == "GET":
            response = _session().get(url, params=params, timeout=_timeout(endpoint),
                                    allow_redirects=False, stream=True)
        else:
            response = _session().post(url, data=data, timeout=_timeout(endpoint),
                                     allow_redirects=False, stream=True)
        try:
            chunks, size = [], 0
            for chunk in response.iter_content(64 * 1024):
                size += len(chunk)
                if size > MAX_REPLY_BYTES:
                    raise ToolError(f"Ghidra's reply to '{endpoint}' is larger than "
                                    f"{MAX_REPLY_BYTES // (1024 * 1024)} MB and was not read. "
                                    "Ask for less: a smaller limit, an offset, one function.")
                chunks.append(chunk)
        finally:
            response.close()
    except requests.exceptions.RequestException as e:
        raise _unreachable(endpoint, e) from None
    return _Reply(response.status_code, b"".join(chunks).decode("utf-8", errors="replace"))


# --------------------------------------------------------------------------- text hygiene
_HIDDEN = ("Cc", "Cf", "Zl", "Zp", "Co", "Cn")
try:
    # The shared test, which also knows the invisible characters of visible categories
    # (variation selectors, Hangul fillers, the braille blank, U+034F).
    from _contract import is_hidden as _hidden_char
except ImportError:  # pragma: no cover - the bridge copied without servers/_contract.py
    def _hidden_char(ch: str) -> bool:
        return unicodedata.category(ch) in _HIDDEN


def _one_line(value: Any) -> str:
    """A field from the program (a name, a label) on one line: control and format characters
    (newlines, NEL, line and paragraph separators, bidi overrides, zero-width marks) become
    spaces. A function name must not be able to start a line of its own, such as a forged
    `From ... [UNCONDITIONAL_CALL]`."""
    if value is None:
        return ""
    out = [" " if _hidden_char(ch) else ch for ch in str(value)]
    return " ".join("".join(out).split())


def _visible(line: str) -> str:
    """One line of a 1.x reply with every control and format character except the tab escaped
    as `\\uXXXX`: U+0085, U+2028 and U+2029 can no longer end a line further down the pipeline
    (Python's `splitlines` breaks on them), and a bidi override cannot reorder what is shown."""
    if line.isascii() and line.isprintable():
        return line
    return "".join(f"\\u{ord(ch):04x}" if ch != "\t" and _hidden_char(ch)
                   else ch for ch in line)


def _v1_lines(text: str) -> list[str]:
    """A 1.x reply's lines. Split on "\\n" only, a trailing "\\r" dropped, then `_visible`."""
    lines = (text or "").split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return [_visible(line[:-1] if line.endswith("\r") else line) for line in lines]


def _escape(value: Any) -> str:
    """A string's content as the 1.x plugin shows it: printable ASCII kept, \\n \\r \\t and
    `\\xNN` escapes for the rest, quotes escaped."""
    out = []
    for ch in str(value or ""):
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif 32 <= code < 127:
            out.append(ch)
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif code < 256:
            out.append(f"\\x{code:02x}")
        else:
            out.append(f"\\u{code:04x}")
    return "".join(out)


_RTYPE = _re.compile(r"[A-Za-z_]{1,40}")


def _ref_type(value: Any) -> str:
    """A reference type that ReTrace can read back (`[A-Za-z_]+`), else UNKNOWN (never a call)."""
    text = str(value or "").strip()
    return text.upper() if _RTYPE.fullmatch(text) else "UNKNOWN"


# --------------------------------------------------------------------------- 1.x in-band failures
#: The 1.x plugin's failure replies (GhidraMCPPlugin.java 1.4, sent with HTTP 200), per endpoint:
#: (exact replies, prefixes). Only a one-line reply is tested, and only against what THAT
#: endpoint can answer. Listings (names, segments, strings) get exact replies only, which contain
#: spaces that Ghidra names cannot; prefixes are kept for endpoints whose success never starts
#: like them (an xref line starts "From ", a function description "Function: ", C code with a
#: type). A function named "Error:" therefore lists normally (W2-10 review).
_NO_PROGRAM = "No program loaded"
_V1_FAILURES: dict[str, tuple[frozenset, tuple[str, ...]]] = {
    "searchFunctions": (frozenset({"Search term is required"}), ()),
    "decompile": (frozenset({"Function not found", "Decompilation failed"}), ()),
    "renameFunction": (frozenset({"Rename failed"}), ()),
    "renameVariable": (frozenset({"Function not found", "Decompilation failed",
                                  "Decompilation failed (no high function)",
                                  "Decompilation failed (no local symbol map)",
                                  "Variable not found", "Failed to rename variable"}),
                       ("Error: A variable with name ",
                        "Failed to execute rename on Swing thread: ")),
    "get_function_by_address": (frozenset({"Address is required"}),
                                ("No function found at address ", "Error getting function: ")),
    "get_current_address": (frozenset({"Code viewer service not available"}), ()),
    "get_current_function": (frozenset({"Code viewer service not available",
                                        "No current location"}),
                             ("No function at current location: ",)),
    "decompile_function": (frozenset({"Address is required"}),
                           ("No function found at or containing address ",
                            "Error decompiling function: ")),
    "disassemble_function": (frozenset({"Address is required"}),
                             ("No function found at or containing address ",
                              "Error disassembling function: ")),
    "xrefs_to": (frozenset({"Address is required"}), ("Error getting references to address: ",)),
    "xrefs_from": (frozenset({"Address is required"}),
                   ("Error getting references from address: ",)),
    "function_xrefs": (frozenset({"Function name is required"}),
                       ("Error getting function references: ",)),
    "set_decompiler_comment": (frozenset({"Failed to set comment"}), ()),
    "set_disassembly_comment": (frozenset({"Failed to set comment"}), ()),
    "rename_function_by_address": (frozenset({"Failed to rename function"}), ()),
    "set_function_prototype": (frozenset({"Failed to parse function prototype"}),
                               ("Failed to set function prototype: ",
                                "Failed to set function prototype on Swing thread: ")),
    "set_local_variable_type": (frozenset({"Failed to set variable type"}), ()),
}
_V1_HINTS = {
    _NO_PROGRAM: "Open the target program in Ghidra's CodeBrowser, then retry.",
    "Function not found": "Check the exact name with search_functions_by_name, or use "
                          "decompile_function_by_address.",
    "No current location": "Select an address in the Ghidra listing first.",
    "Code viewer service not available": "Open the program in Ghidra's CodeBrowser.",
}


def _v1_failure(endpoint: str, text: str) -> None:
    """Raise ToolError when a one-line 1.x reply is one of THIS endpoint's failure messages."""
    line = (text or "").strip()
    if not line or "\n" in line:
        return
    exact, prefixes = _V1_FAILURES.get(endpoint, (frozenset(), ()))
    if line == _NO_PROGRAM or line in exact or (prefixes and line.startswith(prefixes)):
        hint = _V1_HINTS.get(line, "Check the argument and retry; Ghidra's message is above.")
        raise ToolError(f"Ghidra could not do '{endpoint}': {_visible(line)[:400]}. {hint}")


# --------------------------------------------------------------------------- which plugin API
def _envelope(text: str) -> dict[str, Any] | None:
    """The 2.x JSON envelope in a reply's text, or None when it is not one."""
    try:
        body = json.loads(text)
    except (ValueError, TypeError):
        return None
    return body if isinstance(body, dict) and isinstance(body.get("success"), bool) else None


def plugin_api() -> str:
    """'v1' or 'v2': which GhidraMCP plugin API answers at `ghidra_server_url`.

    2.x answers `GET /health` with `{"success": true, "data": {"status": "ok", "ghidra_version":
    ...}}`; 1.x has no such endpoint and answers 404. Anything else is not a GhidraMCP plugin,
    and the bridge says so instead of guessing."""
    url = ghidra_server_url
    with _API_LOCK:
        known = _API.get(url)
    if known:
        return known
    reply = _request("GET", "health")
    env = _envelope(reply.text)
    if reply.ok and env is not None:
        data = env.get("data") if env.get("success") else None
        if not (isinstance(data, dict) and data.get("status") == "ok"
                and isinstance(data.get("ghidra_version"), str)):
            raise ToolError(f"The service at {url} answers /health but does not identify as the "
                            "GhidraMCP 2.x plugin. Check --ghidra-server in the ghidra entry.")
        api = "v2"
    elif reply.status_code == 404:
        api = "v1"
    else:
        raise ToolError(f"The service at {url} answered /health with HTTP {reply.status_code}; "
                        "it is not a GhidraMCP plugin (1.x answers 404, 2.x a health report). "
                        "Check --ghidra-server in the ghidra entry.")
    with _API_LOCK:
        _API[url] = api
    return api


#: What to do next, per 2.x error code (McpException.java).
_V2_HINTS = {
    "NO_PROGRAM": "Open the target program in Ghidra's CodeBrowser, then retry.",
    "FUNCTION_NOT_FOUND": "Check the exact name with search_functions_by_name, or use the "
                          "address variant of the tool.",
    "AMBIGUOUS_NAME": "Several functions have this name: use the address variant of the tool.",
    "BAD_ADDRESS": "Pass the address in hex, e.g. 0x401000.",
    "MISSING_PARAMETER": "Pass the missing argument.",
    "DECOMPILE_FAILED": "Try disassemble_function on the same address.",
}


def _v2_call(method: str, path: str, params: dict[str, Any]) -> Any:
    """One 2.x request; the envelope's `data`, or ToolError with the plugin's error. An empty
    string is sent as such: it is how a comment is cleared."""
    sent = {k: v for k, v in params.items() if v is not None}
    reply = (_request("GET", path, params=sent) if method == "GET"
             else _request("POST", path, data=sent))
    env = _envelope(reply.text)
    if env is None:
        if not reply.ok:
            raise _http_error(path, reply)
        _forget_api()
        raise ToolError(f"Ghidra answered '{path}' with a reply that is not GhidraMCP 2.x JSON. "
                        "Retry: the bridge detects the plugin version again.")
    if not env["success"]:
        err = env.get("error") if isinstance(env.get("error"), dict) else {}
        code = _one_line(err.get("code") or "ERROR")[:60]
        message = _one_line(err.get("message") or "no message")[:400]
        hint = _V2_HINTS.get(code, "Check the arguments and retry.")
        raise ToolError(f"Ghidra could not do '{path}': [{code}] {message}. {hint}")
    return env.get("data")


# --------------------------------------------------------------------------- 2.x -> 1.x text
def _items(data: Any) -> tuple[list[Any], str]:
    """(items, paging note) of a 2.x page; the note says when there is more and the offset
    that reads it (every paged tool takes `offset`)."""
    if not isinstance(data, dict) or not isinstance(data.get("items"), list):
        return ([] if data is None else [data]), ""
    items = data["items"]
    note = ""
    if data.get("has_more"):
        try:
            nxt = int(data.get("offset") or 0) + len(items)
        except (TypeError, ValueError):
            nxt = len(items)
        total = _one_line(data.get("total"))[:20] or "?"
        note = f"(more results: {total} in all; call again with offset={nxt})"
    return items, note


def _field(item: Any, key: str) -> str:
    return _one_line(item.get(key)) if isinstance(item, dict) else ""


def _func(item: Any, key: str) -> str:
    ref = item.get(key) if isinstance(item, dict) else None
    return _one_line(ref.get("name")) if isinstance(ref, dict) else ""


def _page(fmt: Callable[[Any], str]) -> Callable[[Any], list[str]]:
    def render(data: Any) -> list[str]:
        items, note = _items(data)
        lines = [fmt(i) for i in items]
        return lines + ([note] if note else [])
    return render


def _fmt_xref_to(item: Any) -> str:
    func = _func(item, "from_function")
    return (f"From {_field(item, 'from')}{' in ' + func if func else ''} "
            f"[{_ref_type(item.get('type') if isinstance(item, dict) else '')}]")


def _fmt_xref_from(item: Any) -> str:
    func, label = _func(item, "to_function"), _field(item, "to_label")
    target = f" to function {func}" if func else (f" to data {label}" if label else "")
    return (f"To {_field(item, 'to')}{target} "
            f"[{_ref_type(item.get('type') if isinstance(item, dict) else '')}]")


def _fmt_name(item: Any) -> str:
    return _one_line(item) if not isinstance(item, dict) else _field(item, "name")


def _fmt_function(data: Any) -> list[str]:
    if not isinstance(data, dict):
        return [_one_line(data)]
    return [f"Function: {_field(data, 'name')} at {_field(data, 'address')}",
            f"Signature: {_field(data, 'signature')}",
            f"Entry: {_field(data, 'address')}",
            f"Body: {_field(data, 'body_start')} - {_field(data, 'body_end')}"]


def _fmt_decompile(data: Any) -> list[str]:
    code = data.get("code") if isinstance(data, dict) else data
    lines = _v1_lines(str(code or ""))
    if isinstance(data, dict) and data.get("truncated"):
        lines.append("(decompilation truncated by Ghidra; read the rest with disassemble_function)")
    return lines


def _fmt_disasm(item: Any) -> str:
    comment = _field(item, "comment")
    return (f"{_field(item, 'address')}: {_field(item, 'instruction')}"
            + (f" ; {comment}" if comment else ""))


def _fmt_done(data: Any) -> list[str]:
    return ["Done: " + _one_line(json.dumps(data, sort_keys=True, default=str))[:1000]]


#: 1.x endpoint -> (method, 2.x path, {1.x parameter: 2.x parameter}, renderer).
_V2_ROUTES: dict[str, tuple[str, str, dict[str, str], Callable[[Any], list[str]]]] = {
    "methods": ("GET", "functions", {}, _page(_fmt_name)),
    "classes": ("GET", "classes", {}, _page(_fmt_name)),
    "namespaces": ("GET", "namespaces", {}, _page(_fmt_name)),
    "segments": ("GET", "segments", {}, _page(
        lambda i: f"{_field(i, 'name')}: {_field(i, 'start')} - {_field(i, 'end')}")),
    "imports": ("GET", "imports", {}, _page(
        lambda i: f"{_field(i, 'name')} -> {_field(i, 'address')}")),
    "exports": ("GET", "exports", {}, _page(
        lambda i: f"{_field(i, 'name')} -> {_field(i, 'address')}")),
    "data": ("GET", "data", {}, _page(
        lambda i: f"{_field(i, 'address')}: {_field(i, 'label') or '(unnamed)'} = "
                  f"{_field(i, 'value')}")),
    "strings": ("GET", "strings", {}, _page(
        lambda i: f"{_field(i, 'address')}: \"{_escape(i.get('value') if isinstance(i, dict) else i)}\"")),
    "searchFunctions": ("GET", "functions", {"query": "filter"}, _page(
        lambda i: f"{_field(i, 'name')} @ {_field(i, 'address')}")),
    "list_functions": ("GET", "functions", {}, _page(
        lambda i: f"{_field(i, 'name')} at {_field(i, 'address')}")),
    "get_function_by_address": ("GET", "function", {}, _fmt_function),
    "get_current_function": ("GET", "current_function", {}, _fmt_function),
    "get_current_address": ("GET", "current_address", {},
                            lambda d: [_field(d, "address") if isinstance(d, dict) else _one_line(d)]),
    "decompile": ("GET", "decompile", {}, _fmt_decompile),
    "decompile_function": ("GET", "decompile_function", {}, _fmt_decompile),
    "disassemble_function": ("GET", "disassemble_function", {}, _page(_fmt_disasm)),
    "xrefs_to": ("GET", "xrefs_to", {}, _page(_fmt_xref_to)),
    "xrefs_from": ("GET", "xrefs_from", {}, _page(_fmt_xref_from)),
    "function_xrefs": ("GET", "function_xrefs", {}, _page(_fmt_xref_to)),
    "renameFunction": ("POST", "rename_function", {"oldName": "old_name", "newName": "new_name"},
                       _fmt_done),
    "renameData": ("POST", "rename_data", {"newName": "new_name"}, _fmt_done),
    "renameVariable": ("POST", "rename_variable", {"functionName": "function_name",
                                                   "oldName": "old_name", "newName": "new_name"},
                       _fmt_done),
    "rename_function_by_address": ("POST", "rename_function_by_address", {}, _fmt_done),
    "set_decompiler_comment": ("POST", "set_decompiler_comment", {}, _fmt_done),
    "set_disassembly_comment": ("POST", "set_disassembly_comment", {}, _fmt_done),
    "set_function_prototype": ("POST", "set_function_prototype", {}, _fmt_done),
    "set_local_variable_type": ("POST", "set_local_variable_type", {}, _fmt_done),
}
#: Parameters only the 2.x plugin understands; never sent to a 1.x plugin.
_V2_ONLY = {"list_functions": ("offset", "limit"), "disassemble_function": ("offset", "limit")}


def _via_v2(endpoint: str, params: dict[str, Any]) -> list[str]:
    route = _V2_ROUTES.get(endpoint)
    if route is None:
        raise ToolError(f"'{endpoint}' has no GhidraMCP 2.x equivalent in this bridge.")
    method, path, rename, render = route
    if endpoint in _V2_ONLY:
        params.setdefault("limit", _V2_MAX_PAGE)
    data = _v2_call(method, path, {rename.get(k, k): v for k, v in params.items()})
    return render(data)


# --------------------------------------------------------------------------- the two primitives
def _v1_reply(endpoint: str, reply: _Reply) -> str | None:
    """A 1.x reply's text, or None when it is a 2.x envelope (the cached version was wrong: it is
    forgotten and the caller retries once with the version detected again)."""
    if _envelope(reply.text) is not None:
        _forget_api()
        return None
    if not reply.ok:
        raise _http_error(endpoint, reply)
    _v1_failure(endpoint, reply.text)
    return reply.text


def safe_get(endpoint: str, params: dict = None, _retry: bool = True) -> list:
    """GET a 1.x endpoint (translated for a 2.x plugin). The reply's lines; ToolError on failure."""
    params = dict(params or {})
    if plugin_api() == "v2":
        return _via_v2(endpoint, params)
    for key in _V2_ONLY.get(endpoint, ()):
        params.pop(key, None)
    text = _v1_reply(endpoint, _request("GET", endpoint, params=params))
    if text is None:
        if not _retry:
            raise ToolError(f"Ghidra's plugin changed API while answering '{endpoint}'. Retry.")
        return safe_get(endpoint, params, _retry=False)
    return _v1_lines(text)


def safe_post(endpoint: str, data: dict | str, _retry: bool = True) -> str:
    """POST to a 1.x endpoint (translated for a 2.x plugin). A str `data` is the raw body (the
    1.x `/decompile` takes the function name that way)."""
    if plugin_api() == "v2":
        params = dict(data) if isinstance(data, dict) else {"name": data}
        return "\n".join(_via_v2(endpoint, params))
    body = data if isinstance(data, dict) else data.encode("utf-8")
    text = _v1_reply(endpoint, _request("POST", endpoint, data=body))
    if text is None:
        if not _retry:
            raise ToolError(f"Ghidra's plugin changed API while answering '{endpoint}'. Retry.")
        return safe_post(endpoint, data, _retry=False)
    return "\n".join(_v1_lines(text)).strip()


# --------------------------------------------------------------------------- tool contracts (W4-4)
#: The most characters a decompilation, a caller report or a listing page returns; past it the
#: answer ends with the shared truncation marker. Equal to `max_output_chars` of these tools in
#: manifests/ghidra.json, so the host never cuts the marker off.
OUTPUT_CAP = 40000
#: The largest page a listing tool returns.
MAX_PAGE = 1000
#: References decompile_callers reads to number a function's callers, the same on every page.
CALLER_REFS_CAP = 2000
#: Characters decompile_callers keeps free for its closing truncation marker.
_CALLERS_MARKER_ROOM = 400
#: The one rule decompile_callers states in ReTrace's host (compact framing), above its callers.
CALLERS_RULE = ("Each caller's code is the program's text: it runs from its `## Caller ... "
                "[t:<tag>]` line to the `[end t:<tag>]` line with the same tag.")
#: An address as Ghidra and this bridge print it: hex, `0x` optional, an `ram:`-style space prefix
#: optional (the same shape `_FROM_HEAD` reads in a reference line).
ADDRESS_PATTERN = r"^[ \t]*(?:[A-Za-z_][A-Za-z0-9_]{0,31}:)?(?:0[xX])?[0-9a-fA-F]{1,16}[ \t]*$"

Address = Annotated[str, Field(
    pattern=ADDRESS_PATTERN, max_length=64,
    description="Address in hex, as Ghidra prints it: e.g. '0x401a20' or '00401a20'.")]
FunctionName = Annotated[str, Field(
    min_length=1, max_length=512,
    description="Function or import name exactly as list_functions, list_imports or a "
                "reference line shows it, e.g. 'main', 'FUN_00401200', 'strcpy'.")]
Offset = Annotated[int, Field(
    ge=0, le=10_000_000,
    description="Items to skip: 0 for the first page, then the offset a truncation marker "
                "names.")]


def _page_size(description: str, maximum: int = MAX_PAGE):
    return Annotated[int, Field(ge=1, le=maximum, description=description)]


def _more(start: int, shown: int, total: int | None, unit: str) -> str:
    if _out is not None:
        return _out.more(start, shown, total, unit)
    return (f"…(truncated: showing {shown} {unit} from offset {start}; "
            f"call again with offset={start + shown})")


def _capped(text: str, hint: str) -> str:
    if _out is not None:
        return _out.cap(text, OUTPUT_CAP, hint)
    return text if len(text) <= OUTPUT_CAP else text[:OUTPUT_CAP - 200] + f"\n…(truncated: {hint})"


_MARKER_TEXT = _out.MARKER if _out is not None else "…(truncated: "
#: The least code worth showing of a function cut to fit an answer.
_MIN_CODE_SHOWN = 1000


def _code_block(code: str, label: str, room: int | None = None) -> str:
    """Decompiled code as the program's text: an `untrusted_block` with a `c` fence. A comment,
    a string or a name in the code (Ghidra prints what the binary, its symbols and the project's
    comments hold) cannot close the fence or forge a heading, a `## Caller` section or a verdict
    of this bridge. `room`: at most that many characters of code, its head (the label says how
    many of how many)."""
    if untrusted_block is None:
        return code if room is None or len(code) <= room else code[:room]
    limit = room if room is not None and len(code) > room else None
    if _host_frames():
        # ReTrace's host frames the whole answer: the bare fence is enough, and the code's first
        # line is the answer's first line. The caller says what was cut, after the fence.
        return _fence(code, limit, lang="c", keep="head")
    return untrusted_block(code, label, limit, lang="c", keep="head")


def _fit_block(code: str, label: str, budget: int) -> tuple[str | None, int]:
    """(the code's block in at most `budget` characters, how many characters of code it shows),
    or (None, 0) when not even _MIN_CODE_SHOWN characters fit. A cut falls at a line end when
    one is near. The block's fences grow with the longest backtick run in the code, so the size
    is measured, not assumed, and the cut repeated (a few times at most) until it fits."""
    block = _code_block(code, label)
    if len(block) <= budget:
        return block, len(code)
    keep = len(code) - (len(block) - budget)
    for _ in range(6):
        if keep < _MIN_CODE_SHOWN:
            break
        head = code[:keep]
        cut = head.rfind("\n")
        if cut >= keep * 3 // 4:
            head = head[:cut]
        block = _code_block(code, label, len(head))
        if len(block) <= budget:
            return block, len(head)
        keep = len(head) - (len(block) - budget) - 1
    return None, 0


def _framed_code(code: str, label: str, hint: str) -> str:
    """One function's decompiled code in a block, within OUTPUT_CAP: a function too large for
    one answer is cut at a line end, the block closed, and the shared truncation marker follows
    it, outside the block, as the last line."""
    if untrusted_block is None:
        return _capped(code, hint)
    block, shown = _fit_block(code, label, OUTPUT_CAP)
    if block is not None and shown == len(code):
        return block
    hint = (hint or "ask for less").strip().rstrip(".")
    width = len(str(len(code)))
    marker_room = len(f"\n{_MARKER_TEXT}showing {'9' * width} of {len(code)} characters; {hint})")
    block, shown = _fit_block(code, label, OUTPUT_CAP - marker_room)
    if block is None:
        return f"{_MARKER_TEXT}{len(code)} characters; {hint})"[:OUTPUT_CAP]
    return f"{block}\n{_MARKER_TEXT}showing {shown} of {len(code)} characters; {hint})"


#: The paging note a 2.x page ends with (`_items`).
_MORE_NOTE = _re.compile(r"\(more results: ([0-9]{1,12}|[^;]{0,20}) in all; call again with "
                         r"offset=[0-9]{1,12}\)")


def _split_note(lines: list[str]) -> tuple[list[str], int | None, bool]:
    """(the lines of a 2.x page without its paging note, the total it names, whether there is
    more)."""
    if lines and _MORE_NOTE.fullmatch(lines[-1]):
        m = _MORE_NOTE.fullmatch(lines[-1])
        total = int(m.group(1)) if m.group(1).isdigit() else None
        return lines[:-1], total, True
    return lines, None, False


def _listing(endpoint: str, params: dict[str, Any], offset: int, limit: int, unit: str, *,
             whole: bool = False) -> list[str]:
    """One page of a listing, ending with the shared marker when there is more. `whole`: a 1.x
    plugin returns the whole list at this endpoint (list_functions), so the page is cut here and
    the total is known; elsewhere a 1.x page is the plugin's own and its total is not."""
    offset, limit = max(0, int(offset)), max(1, min(int(limit), MAX_PAGE))
    api = plugin_api()
    lines = safe_get(endpoint, {**params, "offset": offset, "limit": limit})
    total: int | None = None
    if api == "v2":
        lines, total, more = _split_note(lines)
    elif whole:
        total = len(lines)
        if total and offset >= total:
            return [_out.past_the_end(offset, total, unit) if _out is not None
                    else f"(offset {offset} is past the end: there are {total} {unit})"]
        lines = lines[offset:offset + limit]
        more = offset + len(lines) < total
    else:
        more = len(lines) >= limit
        lines = lines[:limit]
    kept: list[str] = []
    size = 0
    for line in lines:                 # whole lines, below the cap with room for the marker
        size += len(line) + 1
        if size > OUTPUT_CAP - 300:
            more = True
            if not kept:               # one line longer than the cap: shown cut, never skipped
                kept.append(line[:OUTPUT_CAP - 600] + "…")
            break
        kept.append(line)
    if more:
        kept.append(_more(offset, len(kept), total, unit))
    return kept


# --------------------------------------------------------------------------- tools
@mcp.tool()
def list_methods(offset: int = 0, limit: int = 100) -> list:
    """
    List all function names in the program with pagination.
    """
    return safe_get("methods", {"offset": offset, "limit": limit})

@mcp.tool()
def list_classes(offset: int = 0, limit: int = 100) -> list:
    """
    List all namespace/class names in the program with pagination.
    """
    return safe_get("classes", {"offset": offset, "limit": limit})

@mcp.tool()
def decompile_function(name: FunctionName) -> str:
    """Decompile one function by name: use it to read how a sink's arguments are built and
    whether a length or bounds check guards them.
    Returns: the function's C pseudocode; a very large function is cut at 40000 characters with
    a truncation marker.
    Next: decompile_callers or get_xrefs_to to walk up to where the data comes from;
    decompile_function_by_address when several functions share the name."""
    return _framed_code(safe_post("decompile", name),
                        f"Decompiled C of {_label_text(name, _NAME_CAP)}",
                        "the function is larger than one answer: read the rest with "
                        "disassemble_function on its address")

@mcp.tool()
def rename_function(old_name: str, new_name: str) -> str:
    """
    Rename a function by its current name to a new user-defined name.
    """
    return safe_post("renameFunction", {"oldName": old_name, "newName": new_name})

@mcp.tool()
def rename_data(address: str, new_name: str) -> str:
    """
    Rename a data label at the specified address.
    """
    return safe_post("renameData", {"address": address, "newName": new_name})

@mcp.tool()
def list_segments(offset: int = 0, limit: int = 100) -> list:
    """
    List all memory segments in the program with pagination.
    """
    return safe_get("segments", {"offset": offset, "limit": limit})

@mcp.tool()
def list_imports(offset: Offset = 0,
                 limit: _page_size("Imports per page (1-1000).") = 100) -> list:
    """List the program's imported symbols, a page at a time: use it to see which APIs the
    program can call when find_dangerous_imports' classified list is not enough.
    Returns: one `<name> -> <address>` per line; a last line `…(truncated: ...; call again with
    offset=N)` when there are more.
    Next: decompile_callers or get_function_xrefs on an import to reach its call sites."""
    return _listing("imports", {}, offset, limit, "imports")

@mcp.tool()
def list_exports(offset: int = 0, limit: int = 100) -> list:
    """
    List exported functions/symbols with pagination.
    """
    return safe_get("exports", {"offset": offset, "limit": limit})

@mcp.tool()
def list_namespaces(offset: int = 0, limit: int = 100) -> list:
    """
    List all non-global namespaces in the program with pagination.
    """
    return safe_get("namespaces", {"offset": offset, "limit": limit})

@mcp.tool()
def list_data_items(offset: int = 0, limit: int = 100) -> list:
    """
    List defined data labels and their values with pagination.
    """
    return safe_get("data", {"offset": offset, "limit": limit})

@mcp.tool()
def search_functions_by_name(query: str, offset: int = 0, limit: int = 100) -> list:
    """
    Search for functions whose name contains the given substring.
    """
    if not query:
        raise ToolError("query is required: pass a substring of the function name.")
    return safe_get("searchFunctions", {"query": query, "offset": offset, "limit": limit})

@mcp.tool()
def rename_variable(function_name: str, old_name: str, new_name: str) -> str:
    """
    Rename a local variable within a function.
    """
    return safe_post("renameVariable", {
        "functionName": function_name,
        "oldName": old_name,
        "newName": new_name
    })

@mcp.tool()
def get_function_by_address(address: str) -> str:
    """
    Get a function by its address.
    """
    return "\n".join(safe_get("get_function_by_address", {"address": address}))

@mcp.tool()
def get_current_address() -> str:
    """
    Get the address currently selected by the user.
    """
    return "\n".join(safe_get("get_current_address"))

@mcp.tool()
def get_current_function() -> str:
    """
    Get the function currently selected by the user.
    """
    return "\n".join(safe_get("get_current_function"))

@mcp.tool()
def list_functions(offset: Offset = 0,
                   limit: _page_size("Functions per page (1-1000).") = 100) -> list:
    """List the program's functions, a page at a time: use it to orient in a binary or to find
    a function's exact name and address.
    Returns: one `<name> at <address>` per line; a last line `…(truncated: showing 1-100 of N
    functions; call again with offset=100)` when there are more.
    Next: decompile_function on a name, search_functions_by_name to find one by substring."""
    return _listing("list_functions", {}, offset, limit, "functions", whole=True)

@mcp.tool()
def decompile_function_by_address(address: Address) -> str:
    """Decompile the function that contains an address: use it on a call site from a reference
    line, or when a name is ambiguous.
    Returns: the function's C pseudocode; a very large function is cut at 40000 characters with
    a truncation marker.
    Next: get_xrefs_to on the function's address to find its callers, or trace the sink's
    arguments back inside this code."""
    return _framed_code("\n".join(safe_get("decompile_function", {"address": address})),
                        f"Decompiled C at {_label_text(address.strip(), 64)}",
                        "the function is larger than one answer: read the rest with "
                        "disassemble_function on this address")

@mcp.tool()
def disassemble_function(address: str, offset: int = 0) -> list:
    """
    Get assembly code (address: instruction; comment) for a function. A 2.x plugin returns at
    most 2000 instructions per call: a last line `(more results: ... offset=N)` says how to read
    the rest (a 1.x plugin returns the whole function and ignores `offset`).
    """
    lines = safe_get("disassemble_function", {"address": address, "offset": offset})
    # A 2.x row is one line already (its comment is `_one_line`d) and ends with its paging note.
    return lines if plugin_api() == "v2" else _one_row_per_instruction(lines)


#: The head of a disassembly row, `<address>: `: (indent, space prefix such as `ram:`, `0x`,
#: hex digits).
_DISASM_ROW = _re.compile(r"([ \t]*)((?:[A-Za-z_][A-Za-z0-9_]{0,31}:)?)((?:0x)?)([0-9a-fA-F]{1,16}):[ \t]")


def _row_shape(line: str) -> tuple[str, str, str, int] | None:
    m = _DISASM_ROW.match(line)
    return (m.group(1), m.group(2), m.group(3), len(m.group(4))) if m else None


def _one_row_per_instruction(lines: list[str]) -> list[str]:
    """A 1.x plugin writes an instruction's comment as it is, so a comment of several lines
    (anyone with the project, or an earlier `set_disassembly_comment`, can write one) came back
    as rows of their own, and could pass for an instruction or a heading. A row starts only at a
    line whose address has the first row's shape (indent, space prefix, `0x`, digit count: the
    plugin prints every address of one function alike); any other line continues the row above
    it, joined with a visible `\\n`. A reply whose first line is not a row is left as it is."""
    shape = _row_shape(lines[0]) if lines else None
    if shape is None:
        return list(lines)
    rows: list[str] = []
    for line in lines:
        if rows and _row_shape(line) != shape:
            rows[-1] += "\\n" + line
        else:
            rows.append(line)
    return rows

@mcp.tool()
def set_decompiler_comment(address: str, comment: str) -> str:
    """
    Set a comment for a given address in the function pseudocode.
    """
    return safe_post("set_decompiler_comment", {"address": address, "comment": comment})

@mcp.tool()
def set_disassembly_comment(address: str, comment: str) -> str:
    """
    Set a comment for a given address in the function disassembly.
    """
    return safe_post("set_disassembly_comment", {"address": address, "comment": comment})

@mcp.tool()
def rename_function_by_address(function_address: str, new_name: str) -> str:
    """
    Rename a function by its address.
    """
    return safe_post("rename_function_by_address", {"function_address": function_address, "new_name": new_name})

@mcp.tool()
def set_function_prototype(function_address: str, prototype: str) -> str:
    """
    Set a function's prototype.
    """
    return safe_post("set_function_prototype", {"function_address": function_address, "prototype": prototype})

@mcp.tool()
def set_local_variable_type(function_address: str, variable_name: str, new_type: str) -> str:
    """
    Set a local variable's type.
    """
    return safe_post("set_local_variable_type", {"function_address": function_address, "variable_name": variable_name, "new_type": new_type})

@mcp.tool()
def get_xrefs_to(address: Address, offset: Offset = 0,
                 limit: _page_size("References per page (1-500).", 500) = 100) -> list:
    """Find who references an address (a function, a string, a global): use it to walk from a
    sink or a buffer back to the code that reaches it.
    Returns: one `From <address> in <function> [<REFTYPE>]` per line (`From <address>
    [<REFTYPE>]` when no function contains it). CALL types are call sites; DATA and READ are
    pointers taken or values read. A last `…(truncated: ...)` line says how to read more.
    Next: decompile_function_by_address on a call site."""
    return _listing("xrefs_to", {"address": address}, offset, limit, "references")

@mcp.tool()
def get_xrefs_from(address: Address, offset: Offset = 0,
                   limit: _page_size("References per page (1-500).", 500) = 100) -> list:
    """Find what an address references (the functions it calls, the data it reads): use it to
    see which sinks or input APIs a function reaches.
    Returns: one `To <address>[ to function <name>| to data <label>] [<REFTYPE>]` per line; a
    last `…(truncated: ...)` line says how to read more.
    Next: decompile_function on a called function, or get_xrefs_to on a sink it reaches."""
    return _listing("xrefs_from", {"address": address}, offset, limit, "references")

@mcp.tool()
def get_function_xrefs(name: str, offset: int = 0, limit: int = 100) -> list:
    """
    Get all references to the specified function by name: who calls it, and from where.
    One line per reference: `From <address> in <function> [<REFTYPE>]`. For an import, use
    the name list_imports shows (e.g. "CreateProcessA"): when Ghidra finds no reference by the
    name (a call through the import table, `call [IAT slot]`, references the import's address,
    not its name), the references to the import's address and to its import-table slot are
    listed instead, under a first line that says so.

    Args:
        name: Function name to search for
        offset: Pagination offset (default: 0)
        limit: Maximum number of references to return (default: 100)
    """
    refs = safe_get("function_xrefs", {"name": name, "offset": offset, "limit": limit})
    if not _no_refs_by_name(refs, name):
        return refs
    found = _refs_through_import(name)
    if found is None:
        return refs                      # not an import (or unknown): the plugin's answer
    addr, lines = found
    if not lines:
        return [_import_unresolved(name, addr)]
    offset, limit = max(0, int(offset)), max(1, int(limit))
    page = lines[offset:offset + limit]
    out = [f"(no references by name: {len(lines)} reference(s) to the import "
           f"'{_label_text(name, _NAME_CAP)}' through its address {addr} and its "
           "import-table slot)"] + page
    if offset + len(page) < len(lines):
        out.append(_more(offset, len(page), len(lines), "references"))
    return out


# --------------------------------------------------------------------------- imports (batch 21)
#: References read through an import's address when none is found by its name, and the
#: import-table slots followed one level further (a `call [slot]` or `mov reg, [slot]` refers to
#: the slot).
IMPORT_REF_CAP = 500
IMPORT_SLOTS_FOLLOWED = 4
_NO_REFS = "No references found to function: "


def _no_refs_by_name(refs: list[str], name: str) -> bool:
    """Whether function_xrefs found nothing for `name`: the 1.x plugin's "No references found
    to function: X", or an empty 2.x page."""
    lines = [str(r).strip() for r in refs if str(r).strip()]
    return not lines or (len(lines) == 1 and lines[0].startswith(_NO_REFS))


#: The head of the import listing that identifies the program whose listing is cached.
IMPORT_HEAD = 20
#: {plugin URL: (the listing's first IMPORT_HEAD lines, the whole listing)}: the import table is
#: read in full once per program, not on every name that finds no reference.
_IMPORTS: dict[str, tuple[tuple[str, ...], list[str]]] = {}
_IMPORTS_LOCK = threading.Lock()


def _import_lines() -> list[str] | None:
    """The plugin's import listing (`<name> -> <address>` lines, at most IMPORT_SCAN_LIMIT), read
    in full at most once per program: a cheap read of its first IMPORT_HEAD lines tells whether
    the cached listing is still the open program's (another program has another import table),
    and only a change reads it all again. None when it cannot be read."""
    url = ghidra_server_url
    try:
        head = tuple(str(x) for x in safe_get("imports", {"offset": 0, "limit": IMPORT_HEAD}))
        with _IMPORTS_LOCK:
            cached = _IMPORTS.get(url)
        if cached is not None and cached[0] == head:
            return cached[1]
        if len(head) < IMPORT_HEAD:
            lines = list(head)
        else:
            lines = [str(x) for x in safe_get("imports", {"offset": 0,
                                                          "limit": IMPORT_SCAN_LIMIT})]
    except Exception:  # noqa: BLE001 - best effort: the plugin's own answer stands
        return None
    if tuple(lines[:IMPORT_HEAD]) != head:
        return None                       # the program changed between the two reads
    with _IMPORTS_LOCK:
        _IMPORTS[url] = (head, lines)
    return lines


def _import_address(name: str) -> str | None:
    """The address list_imports shows for the import `name` (exact name first, else the one
    import whose name matches ignoring case), or None: not an import, several, a listing that
    could not be read or was not read to its end, or an address of an unexpected shape."""
    want = str(name or "").strip()
    lines = _import_lines()
    if lines is None:
        return None
    exact: list[str] = []
    folded: list[str] = []
    for line in lines:
        n, sep, addr = str(line).partition(" -> ")
        if not sep:
            continue
        n, addr = n.strip(), addr.strip()
        if n == want:
            exact.append(addr)
        elif n.lower() == want.lower():
            folded.append(addr)
    hits = list(dict.fromkeys(exact or folded))
    if len(hits) != 1 or not _re.fullmatch(ADDRESS_PATTERN, hits[0]) or len(hits[0]) > 64:
        return None
    return hits[0]


def _xref_lines(address: str) -> list[str]:
    try:
        return [r for r in safe_get("xrefs_to", {"address": address, "offset": 0,
                                                 "limit": IMPORT_REF_CAP})
                if parse_ref_line(r) is not None]
    except Exception:  # noqa: BLE001 - best effort: what was found so far stands
        return []


def _refs_through_import(name: str) -> tuple[str, list[str]] | None:
    """(the import's address, the reference lines to it) when `name` is an import, else None.

    A call through the import table does not reference the import by name: Ghidra records it
    against the import's EXTERNAL address (often as a COMPUTED_CALL from the call site) and the
    import-table slot that holds the address (a DATA reference from no function). So the
    references to the address are read, and for each slot (a DATA reference outside any
    function, at most IMPORT_SLOTS_FOLLOWED) the references to the slot: the `call [slot]` and
    `mov reg, [slot]` sites. At most IMPORT_REF_CAP lines, each once."""
    addr = _import_address(name)
    if addr is None:
        return None
    first = _xref_lines(addr)
    out = list(dict.fromkeys(first))
    slots = [a for a, func, rtype in (parse_ref_line(r) for r in first)
             if not func and (not rtype or "DATA" in rtype)]
    for slot in slots[:IMPORT_SLOTS_FOLLOWED]:
        for line in _xref_lines(slot):
            if line not in out:
                out.append(line)
    return addr, out[:IMPORT_REF_CAP]


def _import_unresolved(name: str, addr: str) -> str:
    """The answer when no reference to an import is found by name or through its address: it
    never says the import is unused."""
    return (f"No references resolved for the import '{_label_text(name, _NAME_CAP)}' by name "
            f"or through its address {addr}; it may still be called through a thunk or a "
            "pointer resolved at run time (GetProcAddress): try get_xrefs_to on its address "
            "and search_functions_by_name.")

@mcp.tool()
def list_strings(offset: int = 0, limit: int = 2000, filter: str = None) -> list:
    """
    List all defined strings in the program with their addresses, one per line:
    `<address>: "<content>"`.

    Args:
        offset: Pagination offset (default: 0)
        limit: Maximum number of strings to return (default: 2000)
        filter: Optional filter to match within string content
    """
    params = {"offset": offset, "limit": limit}
    if filter:
        params["filter"] = filter
    return safe_get("strings", params)


# ============================================================================
#  VULN-RESEARCH HELPERS (added) — composite tools built on existing endpoints.
#  No Ghidra-plugin (Java) changes required; purely client-side orchestration.
# ============================================================================
#: How many imports find_dangerous_imports reads from the plugin; it says so when there are more.
IMPORT_SCAN_LIMIT = 2000

#: A reference line, `From <address>[ in <function>] [<TYPE>]`. The head is a regex; the type is
#: read from the end of the line with string operations (linear on any input).
#: Only ASCII space and tab separate the fields: U+00A0 and other Unicode spaces are part of a
#: (target-chosen) name, never a separator (W2-10 review).
_FROM_HEAD = _re.compile(r"[ \t]*From[ \t]+((?:[A-Za-z_][A-Za-z0-9_]{0,31}:)?(?:0x)?[0-9a-fA-F]{1,16})"
                         r"(?=[ \t]|$)")
#: The address at the start of a 1.x string line, `<address>: "<content>"`.
_STRING_ADDR = _re.compile(r"[ \t]*((?:[A-Za-z_][A-Za-z0-9_]{0,31}:)?(?:0x)?[0-9a-fA-F]{1,16}):[ \t]")


def parse_ref_line(line: str) -> tuple[str, str, str] | None:
    """(address, function, type) of a `From ...` reference line, or None. Function "" when no
    function contains the reference; type "" when it cannot be read."""
    m = _FROM_HEAD.match(line or "")
    if not m:
        return None
    rest = line[m.end():].rstrip(" \t")
    rtype = ""
    if rest.endswith("]"):
        i = rest.rfind("[")
        if i >= 0 and _RTYPE.fullmatch(rest[i + 1:-1]):
            rtype, rest = rest[i + 1:-1].upper(), rest[:i]
    body = rest.strip(" \t")
    func = body[3:].strip(" \t") if body[:3] in ("in ", "in\t") else ""
    return m.group(1), func, rtype


@mcp.tool()
def find_dangerous_imports() -> list:
    """Vuln-audit helper: list the imported symbols ReTrace's sink catalogue (reforge.sinks, the
    list the engine raises leads from) knows, one per line, each tagged with its class: the
    engine's sinks with their CWE (`CreateProcessW -> EXTERNAL:00000002  [exec, CWE-78]`), the
    catalogue's other APIs as `[free: context, not a lead]`. The input sources follow
    (`recv -> ...  [input source: socket]`). Names match exactly (A/W variants included):
    GetSystemTime is not `system`. The last line says how many imports were checked. An import
    is not a finding: use the names with decompile_callers or get_function_xrefs to reach the
    call sites and trace an argument back to an input source."""
    if _catalogue is None:
        raise ToolError("find_dangerous_imports is unavailable: this bridge was installed "
                        "without ReTrace's sink catalogue (servers/_catalogue.py). Tell the "
                        "analyst; meanwhile list_imports lists every import, unclassified.")
    imports = safe_get("imports", {"offset": 0, "limit": IMPORT_SCAN_LIMIT})
    more = False
    if len(imports) >= IMPORT_SCAN_LIMIT:
        # A full page may be the whole listing: ask for one more line before saying "the rest".
        more = any(str(x).strip() for x in safe_get("imports", {"offset": IMPORT_SCAN_LIMIT,
                                                               "limit": 1}))
    return _catalogue.dangerous_import_lines(imports, IMPORT_SCAN_LIMIT, more)


#: Functions disassembled to check that a read of an import-table slot is a call (at most, per
#: decompile_callers answer), and the instructions after a `mov reg, [slot]` searched for the
#: `call reg`.
SLOT_CHECKS = 8
SLOT_CALL_WINDOW = 12
_ROW = _re.compile(r"\A\s*(?:[A-Za-z_][A-Za-z0-9_]{0,31}:)?(?:0x)?([0-9a-fA-F]{1,16}):[ \t]+(.*)\Z")
_MEM_OPERAND = _re.compile(r"\[[^\]]+\]")
_LOAD = _re.compile(r"\A(?:MOV|MOVQ)\s+([A-Za-z][A-Za-z0-9]{1,4})\s*,\s*.*\[", _re.IGNORECASE)


def _instructions(address: str) -> list[tuple[int, str]]:
    """(address, instruction) rows of the function containing `address`, as the plugin
    disassembles it (comments cut); [] when it cannot be read."""
    try:
        lines = safe_get("disassemble_function", {"address": address, "offset": 0})
        if plugin_api() != "v2":
            lines = _one_row_per_instruction(lines)
    except Exception:  # noqa: BLE001 - unchecked: the read is then not counted as a call
        return []
    rows = []
    for line in lines:
        m = _ROW.match(str(line))
        if m:
            # Ghidra's syntax has no `;`: what follows one is the comment.
            rows.append((int(m.group(1), 16), m.group(2).split(";", 1)[0].strip()))
    return rows


def _uses_slot_as_call(rows: list[tuple[int, str]], site: int) -> bool:
    """Whether the instruction at `site`, which reads an import-table slot, makes a call through
    it: `call [slot]` / `jmp [slot]`, or `mov reg, [slot]` followed (within SLOT_CALL_WINDOW
    instructions, before `reg` is written again) by `call reg` / `jmp reg`. A plain read of
    the slot (a pointer compared, stored or passed) is not a call."""
    at = next((i for i, (a, _t) in enumerate(rows) if a == site), None)
    if at is None:
        return False
    text = rows[at][1]
    mnemonic = text.split(None, 1)[0].upper() if text else ""
    if mnemonic in ("CALL", "JMP") and _MEM_OPERAND.search(text):
        return True
    load = _LOAD.match(text)
    if not load:
        return False
    reg = load.group(1).lower()
    for _a, nxt in rows[at + 1:at + 1 + SLOT_CALL_WINDOW]:
        parts = nxt.split(None, 1)
        op = parts[0].upper() if parts else ""
        operands = [o.strip().lower() for o in (parts[1].split(",") if len(parts) > 1 else [])]
        if op in ("CALL", "JMP") and operands == [reg]:
            return True
        if operands and operands[0] == reg and op not in ("CMP", "TEST", "PUSH", "CALL", "JMP"):
            return False                  # the register is written again: the load is spent
        if op in ("RET", "JMP"):
            return False
    return False


def _call_sites(refs: list[str], name: str, slot_reads: bool = False
                ) -> tuple[list[tuple[str, str]], int]:
    """(call sites `(address, function)`, one per calling function, in order; the references
    skipped) of reference lines to `name`. A CALL or JUMP reference is a call site; pointers
    taken (DATA) and the function's own thunk are skipped. `slot_reads`: the lines are
    references to an import's address and import-table slot (`_refs_through_import`), where a
    READ, DATA or INDIRECTION from inside a function counts only when its instruction calls
    through the slot (`_uses_slot_as_call`: `call [slot]`, or `mov reg, [slot]` then
    `call reg`), checked by disassembling at most SLOT_CHECKS functions; a reference from no
    function never counts."""
    sites: list[tuple[str, str]] = []
    seen_funcs = set()
    skipped = 0
    disassembled: dict[str, list[tuple[int, str]]] = {}
    for line in refs:
        parsed = parse_ref_line(line)
        if parsed is None:
            continue
        addr, func, rtype = parsed
        own_thunk = func and func.lstrip("_").lower() == name.strip().lstrip("_").lower()
        is_call = "CALL" in rtype or "JUMP" in rtype
        if not is_call and slot_reads and func and not own_thunk and func not in seen_funcs:
            if func not in disassembled and len(disassembled) < SLOT_CHECKS:
                disassembled[func] = _instructions(addr)
            try:
                is_call = _uses_slot_as_call(disassembled.get(func, []), int(addr, 16))
            except ValueError:
                is_call = False
        if not is_call or own_thunk:
            skipped += 1
            continue
        key = func or addr
        if key in seen_funcs:
            continue
        seen_funcs.add(key)
        sites.append((addr, func))
    return sites, skipped


@mcp.tool()
@offload
def decompile_callers(name: FunctionName,
                      limit: _page_size("Calling functions to decompile (1-20).", 20) = 3,
                      offset: Offset = 0) -> str:
    """The sink-to-caller step: find the call sites of a function or import and decompile each
    calling function, to see how the sink is invoked and whether its arguments are
    attacker-controllable. Pointers taken (DATA references) and the function's own thunk are
    skipped. An import called through the import table has no reference by name: its call
    sites are then read through its address and import-table slot, and the header says so.
    Returns: a header naming the callers, then each caller's C pseudocode; a `…(truncated: ...;
    call again with offset=N)` line under the header when more callers exist.
    Next: trace the sink's arguments back to an input source in that code; get_xrefs_to on a
    caller's address goes one level further up."""
    limit, offset = max(1, min(int(limit), 20)), max(0, int(offset))
    # Every page reads the same references (up to the cap), so the callers are numbered the same
    # way on every call and an offset past the first page is never a dead end.
    fetch = CALLER_REFS_CAP
    refs = safe_get("function_xrefs", {"name": name, "offset": 0, "limit": fetch})
    sites, skipped = _call_sites(refs, name)
    through = ""
    if not sites:
        found = _refs_through_import(name)
        if found is not None:
            # An import called through the import table: its calls reference its address and
            # its slot, not its name (a read of the slot counts when the code calls through
            # it: `call [slot]`, or `mov reg, [slot]` before `call reg`).
            through, lines = found
            refs = lines
            sites, skipped = _call_sites(lines, name, slot_reads=True)
            if not sites:
                return _import_unresolved(name, through)
    if not sites:
        return (f"No call sites found for '{name}'"
                + (f" ({skipped} non-call references skipped)." if skipped else ".")
                + " Check the name with search_functions_by_name or list_imports.")
    chosen = sites[offset:offset + limit]
    complete = (not any(_MORE_NOTE.fullmatch(r) for r in refs)
                and sum(1 for r in refs if parse_ref_line(r) is not None)
                < (IMPORT_REF_CAP if through else fetch))
    if not chosen:
        return (f"No calling function at offset {offset}: '{name}' has "
                f"{'' if complete else 'at least '}{len(sites)} calling functions. Call again "
                "with a lower offset.")
    out = [f"# Callers of '{_label_text(name, _NAME_CAP)}'"
           + (f" (through the import's address {through}: none by name)" if through else "")
           + ": " + ", ".join(f"{_label_text(f, _NAME_CAP) if f else '?'} @ {a}"
                              for a, f in chosen), ""]
    compact = untrusted_block is not None and _host_frames()
    if compact:
        out.insert(1, CALLERS_RULE)
    if offset + len(chosen) < len(sites) or not complete:
        out.append(_more(offset, len(chosen), len(sites) if complete else None,
                         "calling functions") + "\n")
    deadline = time.monotonic() + COMPOSITE_BUDGET
    for i, (addr, func) in enumerate(chosen):
        if time.monotonic() + SLOW_TIMEOUT > deadline:     # would overrun the budget
            rest = ", ".join(a for a, _f in chosen[i:])
            out.append(f"(stopped at the {COMPOSITE_BUDGET}s budget: call sites {rest} not "
                       "decompiled; use decompile_function_by_address on them)")
            break
        shown = _label_text(func, _NAME_CAP) if func else "?"
        heading = f"## Caller {shown} (call site {addr})"
        try:
            code = "\n".join(safe_get("decompile_function", {"address": addr}))
        except ToolError as e:
            out.append(f"{heading}\n(not decompiled: {_label_text(e, 600)})\n")
            continue
        label = f"Decompiled C of {shown} @ {addr}"
        # The answer stays within OUTPUT_CAP with every block closed: a caller that does not
        # fit is cut (its head) or left out, and the marker says so.
        room = OUTPUT_CAP - len("\n".join(out)) - len(heading) - 40 - _CALLERS_MARKER_ROOM
        block, kept = _fit_block(code, label, room)
        if block is not None:
            if compact:
                # Several callers' code in one answer: each section is closed by a tag drawn
                # after its code exists, so one caller's code cannot pass for the next caller.
                tag = _new_tag(block)
                out.append(f"{heading} [t:{tag}]\n{block}\n[end t:{tag}]\n")
            else:
                out.append(f"{heading}\n{block}\n")
        if block is not None and kept == len(code):
            continue
        left = len(chosen) - i - (1 if block is not None else 0)
        more = f"; {left} more caller(s) of this page not shown" if left else ""
        cut = "; the last caller's code is cut" if block is not None else ""
        out.append(f"{_MARKER_TEXT}the answer reached its {OUTPUT_CAP}-character cap{cut}{more}; "
                   "lower `limit`, or decompile one caller with decompile_function_by_address)")
        break
    return _capped("\n".join(out), "lower `limit`, or decompile one caller with "
                                   "decompile_function_by_address")


@mcp.tool()
@offload
def string_uses(substring: Annotated[str, Field(
                    min_length=1, max_length=200,
                    description="Text the string contains, e.g. 'cmd.exe', '%s', '.dll', "
                                "'password'. Case as in the binary.")],
                limit: _page_size("Matching strings to resolve (1-100).", 100) = 20,
                offset: Offset = 0) -> str:
    """Find where a hardcoded path, command, format string or credential is used: the defined
    strings containing `substring` and, for each, the code that references it.
    Returns: one `<address>: "<string>"` line per match, then `used at: From <address> in
    <function> [<TYPE>]` for each reference; a last `…(truncated: ...; call again with
    offset=N)` line when more strings match.
    Next: decompile_function_by_address on a `used at` address to see what the code does with
    the string."""
    limit, offset = max(1, min(int(limit), 100)), max(0, int(offset))
    strings, _total, listed_more = _split_note(
        safe_get("strings", {"offset": 0, "limit": 2000, "filter": substring}))
    out = []
    deadline = time.monotonic() + COMPOSITE_BUDGET
    page = strings[offset:offset + limit]
    done = 0                                  # strings of this page actually resolved
    for line in page:
        if time.monotonic() + TIMEOUT > deadline:          # would overrun the budget
            out.append(f"(stopped at the {COMPOSITE_BUDGET}s budget after {done} strings: "
                       "lower `limit` or refine `substring`)")
            break
        done += 1
        m = _STRING_ADDR.match(line)
        if not m:
            out.append(line)
            continue
        try:
            refs = [r for r in safe_get("xrefs_to", {"address": m.group(1), "offset": 0,
                                                     "limit": 20})
                    if parse_ref_line(r) is not None]
        except ToolError as e:
            refs = [f"(xrefs unavailable: {e})"]
        out.append(f"{line}\n    used at: {'; '.join(refs) if refs else '(no xref)'}")
    complete = not listed_more and len(strings) < 2000
    if offset + done < len(strings) or (not complete and page):
        out.append(_more(offset, done, len(strings) if complete else None, "matching strings"))
    if not out:
        return (f"No strings containing '{substring}'." if not strings else
                f"No matching string at offset {offset}: there are {len(strings)}. Call again "
                "with a lower offset.")
    return _capped("\n".join(out), "lower `limit`, or refine `substring`")


def main():
    parser = argparse.ArgumentParser(description="MCP server for Ghidra")
    parser.add_argument("--ghidra-server", type=str, default=DEFAULT_GHIDRA_SERVER,
                        help=f"Ghidra server URL, default: {DEFAULT_GHIDRA_SERVER}")
    parser.add_argument("--mcp-host", type=str, default="127.0.0.1",
                        help="Host to run MCP server on (only used for sse), default: 127.0.0.1")
    parser.add_argument("--mcp-port", type=int,
                        help="Port to run MCP server on (only used for sse), default: 8081")
    parser.add_argument("--transport", type=str, default="stdio", choices=["stdio", "sse"],
                        help="Transport protocol for MCP, default: stdio")
    parser.add_argument("--allow-remote-ghidra", action="store_true",
                        help="Allow a --ghidra-server that is not on this machine (off by default)")
    args = parser.parse_args()

    # Use the global variable to ensure it's properly updated
    global ghidra_server_url, allow_remote
    if args.ghidra_server:
        # Always ending in '/': endpoints are appended to it.
        ghidra_server_url = args.ghidra_server.rstrip("/") + "/"
    allow_remote = bool(args.allow_remote_ghidra)

    if args.transport == "sse":
        try:
            # Set up logging
            log_level = logging.INFO
            logging.basicConfig(level=log_level)
            logging.getLogger().setLevel(log_level)

            # Configure MCP settings
            mcp.settings.log_level = "INFO"
            if args.mcp_host:
                mcp.settings.host = args.mcp_host
            else:
                mcp.settings.host = "127.0.0.1"

            if args.mcp_port:
                mcp.settings.port = args.mcp_port
            else:
                mcp.settings.port = 8081

            logger.info(f"Connecting to Ghidra server at {ghidra_server_url}")
            logger.info(f"Starting MCP server on http://{mcp.settings.host}:{mcp.settings.port}/sse")
            logger.info(f"Using transport: {args.transport}")

            mcp.run(transport="sse")
        except KeyboardInterrupt:
            logger.info("Server stopped by user")
    else:
        mcp.run()

if __name__ == "__main__":
    main()
