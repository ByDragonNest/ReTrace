import bisect
import contextvars
import functools
import http.client
import json
import os
import re
import select
import sys
import threading
import time
from collections.abc import Callable
from typing import Annotated, Any
from urllib.parse import urlsplit

from mcp.server.fastmcp import FastMCP
from pydantic import Field

# The shared tool contract (servers/_contract.py) frames the debuggee's text. Private names: the
# CLI lists capitalised module globals as tools.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _contract import one_line as _one_line  # noqa: E402
from _contract import target_block as _target_block
from _contract import visible_data as _visible_data  # noqa: E402

#: The most characters of one plain-text reply shown (its head): a block cut by the host's own
#: cap would lose its closing fence.
_TEXT_REPLY_CAP = 20000
# Private name: the CLI lists capitalised module globals as tools.
from mcp.server.fastmcp.exceptions import ToolError as _ToolError

DEFAULT_X64DBG_SERVER = "http://127.0.0.1:8888/"

def _with_slash(url: str) -> str:
    """A base URL that ends with `/`: every call is `{base}{endpoint}`, so
    `http://127.0.0.1:8888` would ask `http://127.0.0.1:8888IsDebugActive`."""
    return url if url.endswith("/") else url + "/"


#: Remote use: the plugin on another machine. Off by default: the bridge then refuses a plugin URL
#: that is not on this machine, as the Ghidra bridge does without --allow-remote-ghidra. The
#: traffic is plain, unauthenticated HTTP (debugger commands and the debuggee's memory), so it is
#: an explicit choice: this argument, or X64DBG_ALLOW_REMOTE=1 in the x64dbg entry's env.
_ALLOW_REMOTE_FLAG = "--allow-remote-x64dbg"
_ALLOW_REMOTE_ENV = "X64DBG_ALLOW_REMOTE"
#: Arguments with which this script serves MCP; any other first argument runs the operator CLI.
_SERVE_WORDS = {"--serve", "serve", _ALLOW_REMOTE_FLAG}
_LOOPBACK = {"127.0.0.1", "localhost", "::1"}
#: The most bytes of one plugin reply read; a larger reply is refused, not read.
MAX_REPLY_BYTES = 16 * 1024 * 1024


def _serving(argv: list[str]) -> bool:
    """Whether these arguments start the MCP server: none, or only serve words and a URL."""
    return all(a in _SERVE_WORDS or a.startswith("http") for a in argv[1:])


def _resolve_server_url_from_args_env() -> str:
    """The plugin's base URL: X64DBG_URL (the catalogue entry's `env`), else the first argument
    that starts with `http` when the arguments serve MCP (`servers/x64dbg.py http://host:port/`),
    else the default. ReTrace's host reads it the same way for its readiness probe
    (`mcp_host._x64dbg_bridge`)."""
    env_url = os.getenv("X64DBG_URL")
    if env_url and env_url.startswith("http"):
        return _with_slash(env_url)
    if _serving(sys.argv):
        arg_url = next((a for a in sys.argv[1:] if a.startswith("http")), "")
        if arg_url:
            return _with_slash(arg_url)
    return DEFAULT_X64DBG_SERVER


def _remote_allowed() -> bool:
    """--allow-remote-x64dbg among the serving arguments, or X64DBG_ALLOW_REMOTE=1 (true, yes,
    on) in the environment."""
    if _serving(sys.argv) and _ALLOW_REMOTE_FLAG in sys.argv[1:]:
        return True
    return os.getenv(_ALLOW_REMOTE_ENV, "").strip().lower() in ("1", "true", "yes", "on")


x64dbg_server_url = _resolve_server_url_from_args_env()
allow_remote = _remote_allowed()
_X64DBG_LAST_STATE: dict[str, Any] = {}

def set_x64dbg_server_url(url: str) -> None:
    global x64dbg_server_url
    if url and url.startswith("http"):
        x64dbg_server_url = _with_slash(url)

mcp = FastMCP("x64dbg-mcp")

# ============================================================================
#  ERROR CONTRACT (W2-5)
#  `safe_get` / `safe_post` answer a failed bridge call as text ("Request failed: ...",
#  "Error 503: ...") and several tools turn that into {"error": ...}. The state probes below read
#  those strings, so the helpers keep them. Only what an MCP CLIENT receives changes: every tool
#  is registered through `_tool_with_contract`, which raises ToolError for a failed call, so the
#  client sees `isError` and ReTrace never records "Request failed" as evidence. The module-level
#  functions stay the plain ones, for the operator CLI (`main_cli`).
# ============================================================================
_BRIDGE_FAILURE = re.compile(r"\A\s*(Request failed: |Error \d{3}: )")
_ERROR_ONLY_KEYS = {"error", "detail", "raw"}


def _bridge_failure(result: Any) -> str:
    """The failure text when `result` is the bridge saying the call did not happen, else ""."""
    if isinstance(result, str):
        return result.strip() if _BRIDGE_FAILURE.match(result) else ""
    if isinstance(result, list) and len(result) == 1:
        result = result[0]
    if isinstance(result, dict) and result.get("error") and set(result) <= _ERROR_ONLY_KEYS:
        detail = result.get("detail") or result.get("raw") or ""
        return f"{result['error']}" + (f": {str(detail)[:600]}" if detail else "")
    return ""


_register_tool = mcp.tool

#: The start of a failure a tool reports after checking the debuggee and doing nothing (a
#: composite that found no debuggee, a breakpoint the plugin did not set): its reason is shown
#: as it is, without the generic advice about reaching the plugin.
_NOT_READY = "not ready: "
_HTTP_CODE = re.compile(r"\AError (\d{3}): ")


def _not_ready(reason: str, state: str | None = None) -> dict[str, Any]:
    """A failure in the shape `_bridge_failure` reads (`error`, `detail`): the tool checked and
    did nothing. `_tool_with_contract` shows `reason` as the ToolError, without other advice."""
    return {"error": f"{_NOT_READY.rstrip(': ')}",
            "detail": reason + (f" (debuggee state: {state})" if state else "")}


def _failure_hint(why: str) -> str:
    """What an MCP client is told about a plugin failure (`why`, the bridge's failure text): the
    hint fits the failure. Error 404 is the plugin build lacking the endpoint; Error 500 is
    usually the plugin refusing because nothing is loaded or the debuggee is not paused, so the
    debuggee's state is read (`_classify_process_state`) and said; Error 400 is the plugin
    refusing these arguments; a transport failure is the plugin not answering."""
    head = f"{_one_line(why, 800)}. The x64dbg bridge did not complete the call"
    m = _HTTP_CODE.match(why)
    code = m.group(1) if m else ""
    if code == "404":
        return (f"{head}: Error 404 means this plugin build lacks the endpoint. Update the x64dbg "
                "HTTP plugin, or use another tool for this.")
    if code == "500":
        state = _classify_process_state(confirm_exit=True).get("state")
        if state in ("no_debuggee", "terminated"):
            return (f"{head}: x64dbg has no debuggee (state: {state}). Load the target in x64dbg "
                    "(File > Open, or restart it), then call x64dbg_state.")
        if state == "running":
            return (f"{head}: the debuggee is running, not paused (state: running). Stop it at a "
                    "breakpoint (BreakAndInspect, or DebugPause), then retry.")
        if state == "paused":
            return (f"{head}: the debuggee is paused, so the plugin could not do it with these "
                    "arguments (an unmapped address, a bad size). Check the arguments.")
        return (f"{head}: there is no debuggee or it is not paused (state: {state or 'unknown'}"
                "). Call x64dbg_state before retrying.")
    if code == "400":
        return (f"{head}: the plugin refused these arguments (Error 400). Check the address, "
                "register or size.")
    return (f"{head}: check that x64dbg is running with the HTTP plugin on {x64dbg_server_url} "
            "and the target is loaded.")


def _shown(tool: str, result: Any) -> Any:
    """What an MCP client receives of a tool's result (batch 11). Everything the plugin returns
    can carry the debuggee's text: memory strings, comments and labels, module names and paths,
    reference-view rows, exception text.

    * A dict or list (most tools) is written out as JSON, which already escapes newlines and
      control characters; `visible_data` also writes bidi overrides, zero-width and tag
      characters, U+2028/U+2029 and C1 controls as visible `\\uXXXX`. Keys and numbers stay, so
      the state probes and ReTrace's evidence predicates read the same JSON.
    * A plain-text reply on one line (a register, a hex dump) is `one_line`d: the same text
      when it is printable ASCII.
    * A plain-text reply of several lines is the plugin's text verbatim: it goes in a fence
      (`target_block`: the bare fence under ReTrace's host, which frames the result itself; the
      full labelled block for any other client), its first _TEXT_REPLY_CAP characters.
    * A list is NOT written as one JSON text: FastMCP gives each element its own text content,
      which a client joins with newlines, so every element goes through these rules itself
      (a string element as a reply of its own, a dict or list element as JSON)."""
    if isinstance(result, str):
        if "\n" in result.strip():
            return _target_block(result, f"x64dbg {tool} reply", _TEXT_REPLY_CAP, keep="head")
        return _one_line(result)
    if isinstance(result, (list, tuple)):
        return [_shown(tool, item) for item in result]
    return _visible_data(result)


def _tool_with_contract(*dargs: Any, **dkwargs: Any) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    register = _register_tool(*dargs, **dkwargs)

    def decorate(fn: Callable[..., Any]) -> Callable[..., Any]:
        @functools.wraps(fn)
        def checked(*args: Any, **kwargs: Any) -> Any:
            result = fn(*args, **kwargs)
            why = _bridge_failure(result)
            if why and _REFUSED in why:
                # Not a plugin failure: the bridge refused the plugin's address. Say only that.
                raise _ToolError(_one_line(why.split(_REFUSED, 1)[1], 800))
            if why and why.startswith(_NOT_READY):
                # The tool checked the debuggee first and did nothing: its own reason says why.
                raise _ToolError(_one_line(why[len(_NOT_READY):], 800))
            if why:
                raise _ToolError(_failure_hint(why))
            return _shown(fn.__name__, result)

        register(checked)
        return fn

    return decorate


mcp.tool = _tool_with_contract  # type: ignore[method-assign]

# ============================================================================
#  MCP SURFACE NOTE
#  The functions below are intentionally NOT decorated with @mcp.tool(). Past roughly 40 tool
#  definitions an LLM's tool selection degrades noticeably, and this module had 70 — including
#  five that answered the same "is the process alive" question.
#
#  Removing the decorator does NOT remove the function: the operator CLI (`main_cli`) looks a
#  tool up in globals() by name, so every one of these stays callable from it. Only the MCP
#  tool list shrinks.
#
#  Unregistered: AssemblerAssemble, AssemblerAssembleMem, CommentGet, CommentSet, FlagGet, FlagSet, GetPatchAt, GetPatchList, GetTebAddress, IsDebugActive, IsDebugging, LabelGet, LabelList, LabelSet, MemoryIsValidPtr, MemoryRemoteAlloc, MemoryRemoteFree, SetPageRights, StackPeek, StackPop, StackPush, StepInWithDisasm, XrefCount, x64dbg_check_consistent_state, x64dbg_current_location, x64dbg_get_debug_status, x64dbg_get_process_info, x64dbg_is_debuggee_alive, x64dbg_last_event, x64dbg_list_threads, x64dbg_process_state
# ============================================================================


#: Marks a call the bridge refused before sending it (`_remote_refusal`).
_REFUSED = "refused by the bridge: "


def _remote_refusal() -> str:
    """"" when the plugin URL may be used; else the refusal, in the failure-text shape the state
    probes and `_tool_with_contract` read."""
    try:
        host = (urlsplit(x64dbg_server_url).hostname or "").lower()
    except ValueError:
        host = ""
    if host in _LOOPBACK or allow_remote:
        return ""
    return (f"Request failed: {_REFUSED}the x64dbg plugin at {x64dbg_server_url} is not on this "
            "machine, and the bridge talks to another machine only when remote use is turned on "
            "(plain, unauthenticated HTTP: debugger commands and the debuggee's memory cross the "
            "network). To use it on purpose, set X64DBG_ALLOW_REMOTE to 1 in the x64dbg entry's "
            "env (or add --allow-remote-x64dbg to its arguments).")


#: The characters a query value is sent with as they are. The x64dbg plugin reads the query
#: without decoding %-escapes (`expression=%24pid` reaches x64dbg as `%24pid`, `1%2B1` as
#: `1%2B1`), so nothing is encoded: RFC 3986 unreserved characters, sub-delimiters except `&`
#: (which ends a value), and `:@/?[]`. Anything else cannot reach x64dbg and is refused before a
#: request is made (`_unsendable`).
_QUERY_LITERAL = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
                           "-._~!$'()*+,;=:@/?[]")


def _char_name(ch: str) -> str:
    """A character as a refusal names it: `a space (U+0020)`, `'#' (U+0023)`."""
    if ch == " ":
        return "a space (U+0020)"
    if " " < ch < "\x7f":
        return f"'{ch}' (U+{ord(ch):04X})"
    return f"U+{ord(ch):04X}"


def _unsendable(value: str) -> str:
    """The first character of `value` that cannot be sent in a query to the plugin, named, or
    ""."""
    for ch in value:
        if ch not in _QUERY_LITERAL:
            return _char_name(ch)
    return ""


def _query_refusal(key: str, bad: str) -> str:
    return (f"Request failed: {_REFUSED}the {key} value holds {bad}, which the x64dbg plugin "
            "cannot receive in a URL: it does not decode %-escapes, so the character can be "
            "neither sent as it is nor encoded. Nothing was sent. Pass the value without it "
            "(x64dbg expressions and addresses need no spaces).")


def _query(params: dict | None) -> tuple[str, str]:
    """(query string, "") with every value as it is, or ("", the refusal) when a value holds a
    character `_unsendable` names."""
    parts = []
    for key, value in (params or {}).items():
        text = str(value)
        bad = _unsendable(text)
        if bad:
            return "", _query_refusal(key, bad)
        parts.append(f"{key}={text}")
    return "&".join(parts), ""


_CONTROL = re.compile(r"[\x00-\x1f\x7f]")

#: Keep-alive connections to the plugin, one per thread and base URL (`_connection`).
_LOCAL = threading.local()
#: When the plugin requests of the call being served must be done by (BreakAndInspect sets it):
#: each request's timeout is cut to what is left, at least one second. Per context, so two
#: callers never share it.
_CALL_END: contextvars.ContextVar[float | None] = contextvars.ContextVar("x64dbg_call_end",
                                                                       default=None)


def _timeout(default: float) -> float:
    end = _CALL_END.get()
    return default if end is None else max(1.0, min(default, end - time.time()))


def _closed_by_peer(sock) -> bool:
    """Whether an idle kept-alive socket has something to read: the plugin closed it (or sent
    what nobody asked for). Either way it is not reused."""
    try:
        readable, _w, _x = select.select([sock], [], [], 0)
    except (OSError, ValueError):
        return True
    return bool(readable)


def _connection(timeout: float) -> tuple[http.client.HTTPConnection, bool]:
    """(this thread's connection to the plugin at x64dbg_server_url, whether it is an open one
    being reused). http.client, not requests: requests and urllib3 percent-encode `[` and `]`
    in a query (`[esp+4]` would reach x64dbg as `%5Besp+4%5D`). No proxy, no redirect followed."""
    pool = getattr(_LOCAL, "pool", None)
    if pool is None:
        pool = _LOCAL.pool = {}
    conn = pool.get(x64dbg_server_url)
    if conn is not None and conn.sock is not None and _closed_by_peer(conn.sock):
        conn.close()
    if conn is None:
        parts = urlsplit(x64dbg_server_url)
        if parts.scheme == "https":
            conn = http.client.HTTPSConnection(parts.hostname, parts.port, timeout=timeout)
        else:
            conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=timeout)
        pool[x64dbg_server_url] = conn
    conn.timeout = timeout
    if conn.sock is not None:
        conn.sock.settimeout(timeout)
    return conn, conn.sock is not None


def _plugin_request(method: str, endpoint: str, timeout: int, params: dict | None = None,
                    body: str | None = None) -> Any:
    """One request to the plugin on this thread's kept-alive connection (reconnected once when
    the plugin had closed it): the query built by `_query` (no value encoded), a POST body sent
    raw, no proxy, no redirects (a 3xx is a failure: following one let a plugin, or whatever
    listens on its port, answer with another local service's data), at most MAX_REPLY_BYTES
    read, the timeout cut to the call's end (`_CALL_END`). Returns parsed JSON (`_parse_reply`),
    else the text; a failure as "Request failed: ..." or "Error NNN: ..." text (the ERROR
    CONTRACT above)."""
    refusal = _remote_refusal()
    if refusal:
        return refusal
    query, refusal = _query(params)
    if refusal:
        return refusal
    control = _CONTROL.search(body) if body is not None else None
    if control:
        return (f"Request failed: {_REFUSED}the value holds a control character "
                f"({_char_name(control.group())}), which x64dbg would cut or misread. Nothing "
                "was sent. Pass it on one line, without control characters.")
    target = f"{urlsplit(x64dbg_server_url).path or '/'}{endpoint}" + (f"?{query}" if query
                                                                       else "")
    payload = body.encode("utf-8") if body is not None else None
    for attempt in (1, 2):
        conn, reused = _connection(_timeout(timeout))
        try:
            conn.request(method, target, body=payload)
            response = conn.getresponse()
            chunks, size = [], 0
            while chunk := response.read(64 * 1024):
                size += len(chunk)
                if size > MAX_REPLY_BYTES:
                    conn.close()
                    return (f"Request failed: the plugin's reply to {endpoint} is larger than "
                            f"{MAX_REPLY_BYTES // (1024 * 1024)} MB and was not read; ask for "
                            "less (a smaller size or count)")
                chunks.append(chunk)
            status = response.status
            break
        except ConnectionError as e:     # http.client's RemoteDisconnected is one too
            conn.close()
            if reused and attempt == 1:
                continue                     # the plugin closed the idle connection: once more
            return f"Request failed: {str(e) or type(e).__name__}"
        except Exception as e:
            conn.close()
            return f"Request failed: {str(e) or type(e).__name__}"
    text = b"".join(chunks).decode("utf-8", errors="replace")
    if 300 <= status < 400:
        conn.close()
        return (f"Error {status}: the plugin answered with a redirect, which is not followed; "
                "point X64DBG_URL at the plugin itself")
    if status >= 400:
        return f"Error {status}: {text.strip()}"
    if endpoint in _HEX_TEXT:
        return text.strip()
    return _parse_reply(text, endpoint in _REPAIRED)


#: The endpoints whose reply is bare hex text, never JSON: parsed as JSON, bytes such as
#: `4e00` would read as the number 4.0 and be lost.
_HEX_TEXT = frozenset({"Memory/Read"})


#: The endpoints whose JSON the plugin writes with unescaped text in it (paths, thread and
#: string text): their replies may be repaired (`_parse_reply`). Every other reply is strict
#: JSON or text.
_REPAIRED = frozenset({"GetModuleList", "GetThreadList", "RegisterDump", "Is_Debugging",
                       "IsDebugActive", "String/GetAt"})
#: A backslash that does not escape a quote. The plugin writes Windows paths into its JSON
#: without escaping them (`"path":"C:\Users\...\Desktop\target.exe"`), which strict JSON refuses.
_LONE_BACKSLASH = re.compile(r'\\(?!")')
#: A backslash right before a quote that ends a string (a value ending in `\`: `"C:\dir\"`).
_END_BACKSLASH = re.compile(r'\\(?="\s*[,}\]])')


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """A repaired object: refused when a key repeats (which of two `path`s would be believed?)."""
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("a key repeats in the repaired reply")
    return out


def _parse_reply(text: str, repair: bool = False) -> Any:
    r"""A plugin reply: strict JSON; else, when `repair` (an endpoint in _REPAIRED) and the reply
    starts as a JSON array or object, the same text with every backslash that does not escape a
    quote doubled, then also one before a quote that ends a string (control characters allowed
    in strings, no key twice in an object); else the text. Every backslash, not only those that
    start an invalid escape: `C:\Users\u2289a\...` holds `\u2289`, a valid escape that would
    turn the path into other text."""
    try:
        return json.loads(text)
    except ValueError:
        pass
    stripped = text.strip()
    if repair and stripped[:1] in ("[", "{"):
        doubled = _LONE_BACKSLASH.sub(r"\\\\", stripped)
        for candidate in (doubled, _END_BACKSLASH.sub(r"\\\\", doubled)):
            try:
                return json.loads(candidate, strict=False, object_pairs_hook=_unique_keys)
            except ValueError:
                continue
    return stripped


def safe_get(endpoint: str, params: dict = None):
    """A GET with `params` in the query, each value as it is (`_query`). Returns parsed JSON if
    possible, otherwise the text; a value the plugin cannot receive is refused, nothing sent."""
    return _plugin_request("GET", endpoint, 15, params=params or {})


def safe_post(endpoint: str, body: str, params: dict | None = None):
    """A POST whose body is `body`, raw (the plugin reads a body as the text of one parameter,
    never as a form), and `params` in the query. Returns parsed JSON if possible, otherwise the
    text."""
    return _plugin_request("POST", endpoint, 5, params=params, body=body)


def _get_or_body(endpoint: str, params: dict, key: str):
    """`safe_get(endpoint, params)`, or, when `params[key]` holds a character a query cannot
    carry (a space in a command, an instruction or a label), a POST with that value as the raw
    body and the other values in the query: for `cmd`, `instruction` and `text` the plugin reads
    the body when the query lacks the value."""
    value = str(params[key])
    if not _unsendable(value):
        return safe_get(endpoint, params)
    return safe_post(endpoint, value, {k: v for k, v in params.items() if k != key})


def _jsonish(value: Any) -> Any:
    if isinstance(value, str):
        try:
            return json.loads(value)
        except Exception:
            return value
    return value


def _probe_bool(value: Any, *keys: str) -> bool | None:
    """Return True/False only from explicit booleans; timeout/errors/empty output stay None."""
    value = _jsonish(value)
    if isinstance(value, dict):
        raw = " ".join(str(value.get(k, "")) for k in ("error", "text", "raw", "detail")).lower()
        if value.get("timeout") or value.get("is_error") or "timeout" in raw or "request failed" in raw:
            return None
        for key in keys + ("isDebugging", "isdebugging", "isRunning", "isDebugActive", "result", "value"):
            if key in value and isinstance(value[key], bool):
                return value[key]
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        text = value.strip().lower()
        if not text or text == "(no output)" or "timeout" in text or "request failed" in text:
            return None
        if text in ("true", "1", "yes"):
            return True
        if text in ("false", "0", "no"):
            return False
        if "true" in text and "false" not in text:
            return True
        if "false" in text and "true" not in text:
            return False
    return None


def _compact_error(value: Any) -> str:
    if isinstance(value, dict):
        return str(value.get("error") or value.get("detail") or value.get("raw") or value)[:500]
    return str(value)[:500]


def _register_dump_safe() -> dict[str, Any]:
    result = safe_get("RegisterDump")
    if isinstance(result, dict):
        return result
    parsed = _jsonish(result)
    return parsed if isinstance(parsed, dict) else {"error": _compact_error(result)}


def _thread_list_safe() -> dict[str, Any]:
    result = safe_get("GetThreadList")
    if isinstance(result, dict):
        return result
    parsed = _jsonish(result)
    return parsed if isinstance(parsed, dict) else {"error": _compact_error(result)}


def _debug_status_raw() -> dict[str, Any]:
    return {
        "is_debugging_raw": safe_get("Is_Debugging"),
        "is_debug_active_raw": safe_get("IsDebugActive"),
    }


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _thread_count(threads: Any) -> int | None:
    """How many threads the plugin's GetThreadList lists, or None when it did not answer."""
    if not isinstance(threads, dict) or threads.get("error"):
        return None
    count = threads.get("count")
    if isinstance(count, int) and not isinstance(count, bool) and count >= 0:
        return count
    listed = threads.get("threads")
    return len(listed) if isinstance(listed, list) else None


def _cip_of(regs: Any) -> int | None:
    """The instruction pointer in a RegisterDump reply (`cip`, else `eip`/`rip`), or None when
    the dump failed or holds none. `Register/Get?register=cip` is not used: the plugin answers
    it with Error 400 (Unknown register)."""
    if not isinstance(regs, dict) or regs.get("error"):
        return None
    value = _vr_hexint(_vr_reg(regs, "cip", "eip", "rip"))
    return value if value else None


_PLAIN_VALUE = re.compile(r"\A[ \t]*(?:0[xX])?([0-9a-fA-F]{1,16})[ \t]*\Z")


def _parse_value(reply: Any) -> int | None:
    """The number in a plugin reply that is hex text (`0x1a2c`, or bare hex: Misc/ParseExpression,
    Memory/GetProtect, RemoteGetProcAddress), or None: a failure, an error text, anything else.
    A body of digits only (`20`) reaches here as a JSON number (`safe_get` parses JSON first):
    its digits are still hex text, so `20` is 0x20, never 20. A float (`1e5`) lost its text:
    unreadable."""
    if isinstance(reply, int) and not isinstance(reply, bool):
        return int(str(reply), 16) if reply >= 0 else None
    if not isinstance(reply, str) or _bridge_failure(reply):
        return None
    m = _PLAIN_VALUE.match(reply)
    return int(m.group(1), 16) if m else None


def _pid_of(threads: Any) -> int | None:
    """The debuggee's process id: x64dbg's `$pid` (Misc/ParseExpression), else a pid in the
    thread list (the documented plugin does not send one)."""
    pid = _parse_value(safe_get("Misc/ParseExpression", {"expression": "$pid"}))
    if pid:
        return pid
    if isinstance(threads, dict):
        for key in ("pid", "processId", "process_id"):
            value = threads.get(key)
            if isinstance(value, int) and not isinstance(value, bool) and value > 0:
                return value
    return None


def _verdict(state: str, is_alive: bool | None, pid: int | None, event: str,
             evidence: list[str], confidence: float, raw: dict[str, Any],
             cip: int | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {"state": state, "is_alive": is_alive, "pid": pid,
                           "last_event": event, "last_event_time": _now(),
                           "evidence": evidence, "confidence": confidence}
    if cip is not None:
        out["cip"] = hex(cip)
    out["raw"] = raw
    return out


#: The states `_classify_process_state` answers (x64dbg_state's `state`); the wait tools also
#: answer `terminated` (they saw the debuggee alive, then gone) and x64dbg_wait_for_exit `timeout`.
STATES = ("paused", "running", "no_debuggee", "terminated", "unknown")


def _classify_process_state(confirm_exit: bool = True) -> dict[str, Any]:
    """Deterministic debuggee-state classifier, from the plugin's own answers:

    * `paused`: Is_Debugging true, IsDebugActive (`isRunning`) false, AND the register dump
      gives an instruction pointer. Is_Debugging alone is not a pause.
    * `running`: Is_Debugging true and `isRunning` true.
    * `no_debuggee`: Is_Debugging false on two probes (`confirm_exit`) and no thread listed.
      x64dbg answers `isRunning` true when nothing is loaded, so that value does not contradict
      it. Nothing was loaded, or the process ended: either way there is nothing to debug.
    * `unknown`: anything else (a timeout, an error, an empty or ambiguous answer, probes that
      disagree, a pause without readable registers). Never an exit.
    """
    evidence: list[str] = []
    raw1 = _debug_status_raw()
    dbg1 = _probe_bool(raw1["is_debugging_raw"], "isDebugging")
    active1 = _probe_bool(raw1["is_debug_active_raw"], "isRunning", "isDebugActive")
    evidence.append(f"is_debugging={dbg1}")
    evidence.append(f"is_debug_active={active1}")

    regs = _register_dump_safe()
    threads = _thread_list_safe()
    nthreads = _thread_count(threads)
    evidence.append(f"threads={nthreads}")

    if dbg1 is True:
        pid = _pid_of(threads)
        raw = {"debug_status": raw1, "registers": regs, "threads": threads}
        if active1 is True:
            verdict = _verdict("running", True, pid, "debuggee_present", evidence, 0.9, raw)
        elif active1 is False:
            cip = _cip_of(regs)
            if cip is not None:
                verdict = _verdict("paused", True, pid, "debuggee_present", evidence, 0.95, raw,
                                   cip=cip)
            else:
                verdict = _verdict("unknown", None, pid, "paused_without_readable_registers",
                                   evidence + ["registers_unreadable"], 0.4, raw)
        else:
            verdict = _verdict("unknown", None, pid, "run_state_unreadable", evidence, 0.3, raw)
    elif dbg1 is False and confirm_exit:
        time.sleep(0.15)
        raw2 = _debug_status_raw()
        dbg2 = _probe_bool(raw2["is_debugging_raw"], "isDebugging")
        active2 = _probe_bool(raw2["is_debug_active_raw"], "isRunning", "isDebugActive")
        evidence.extend([f"second_is_debugging={dbg2}", f"second_is_debug_active={active2}"])
        raw = {"first": raw1, "second": raw2, "threads": threads}
        if dbg2 is False and not nthreads:
            verdict = _verdict("no_debuggee", False, None, "debugger_reports_no_debuggee",
                               evidence, 0.95, raw)
        else:
            verdict = _verdict("unknown", None, None, "inconsistent_debugger_state",
                               evidence, 0.3, raw)
    elif dbg1 is False:
        verdict = _verdict("unknown", None, None, "single_negative_probe", evidence, 0.45,
                           {"debug_status": raw1, "threads": threads})
    else:
        verdict = _verdict("unknown", None, None, "no_conclusive_debugger_event",
                           evidence + ["timeout/no_event/empty_output_is_not_termination"], 0.2,
                           {"debug_status": raw1, "registers": regs, "threads": threads})

    global _X64DBG_LAST_STATE
    _X64DBG_LAST_STATE = verdict
    return verdict


# ----------------------------------------------------------------------------- debuggee image
#: The largest main image hashed for `image.sha256`; a larger file is reported without a hash.
IMAGE_HASH_CAP = 512 * 1024 * 1024
#: The longest image path read from the plugin.
_IMAGE_PATH_CAP = 1024
#: SHA-256 by file version (path, device, inode, size, mtime): a file is hashed once per change,
#: and two callers never see each other's answers (the key is the file itself).
_IMAGE_HASHES: dict[tuple, str] = {}
_IMAGE_HASHES_MAX = 32


def _plugin_is_local() -> bool:
    """Whether the plugin's URL is on this machine (loopback). A remote plugin (allowed with
    --allow-remote-x64dbg) reports paths on ITS machine, which are never read here."""
    try:
        return (urlsplit(x64dbg_server_url).hostname or "").lower() in _LOOPBACK
    except ValueError:
        return False


#: `_module_list` when the plugin answered GetModuleList with something this bridge cannot read.
MODULES_UNREADABLE = "unreadable"


def _module_list() -> list[dict[str, Any]] | str | None:
    """The plugin's module list as dicts, [] when none is loaded, None when it did not answer,
    MODULES_UNREADABLE when it answered with something that is not a module list."""
    reply = safe_get("GetModuleList")
    modules = _parse_module_list_payload(reply)
    if modules is None and not _bridge_failure(reply):
        return MODULES_UNREADABLE
    return modules


def _main_module(modules: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The debuggee's main module: the one at x64dbg's `mod.main()` base, else the only `.exe`
    module; None when neither says which it is."""
    base = _parse_value(safe_get("Misc/ParseExpression", {"expression": "mod.main()"}))
    if base:
        hits = [m for m in modules if _vr_hexint(m.get("base")) == base]
        if len(hits) == 1:
            return hits[0]
    exes = [m for m in modules
            if str(m.get("name") or m.get("path") or "").lower().endswith(".exe")]
    return exes[0] if len(exes) == 1 else None


def _module_at(addr: int | None, modules: list[dict[str, Any]] | str | None) -> str | None:
    """The name of the loaded module whose [base, base+size) holds `addr`, or None."""
    if addr is None or not isinstance(modules, list):
        return None
    for m in modules:
        base, size = _vr_hexint(m.get("base")), _vr_hexint(m.get("size"))
        if base is not None and size and base <= addr < base + size:
            name = m.get("name") or os.path.basename(str(m.get("path") or "")) or None
            return _one_line(str(name), 260) if name else None
    return None


#: The only image path form read: a drive-letter path (`C:\\...`), what x64dbg reports for a
#: local module.
_DRIVE_PATH = re.compile(r"\A[A-Za-z]:\\")


def _image_path_problem(path: str) -> str:
    """Why the plugin's image path is not read on this machine, or "". Only a drive-letter path
    is read. Anything that starts with a backslash or a slash is refused before any check of the
    platform's own: a UNC path (`\\\\host\\share`), a device or NT-namespace path (`\\\\?\\`,
    `\\\\.\\`, `\\??\\UNC\\host\\share`, which `ntpath.isabs` accepts on Python up to 3.12) could
    open a file on another machine over SMB with this machine's Windows credentials; a POSIX
    path is not a module x64dbg loaded."""
    if "\x00" in path or len(path) > _IMAGE_PATH_CAP:
        return "the reported path is malformed; it was not read"
    if path.startswith(("\\", "/")):
        return "a network, device or non-drive path; it was not read"
    if not _DRIVE_PATH.match(path):
        return "not a drive-letter path (C:\\...); it was not read"
    if not os.path.isabs(path):
        return ("not an absolute path on the machine this bridge runs on (the debugger runs "
                "elsewhere, e.g. in a VM); it was not read")
    return ""


def _hash_image(path: str, st: os.stat_result) -> tuple[str | None, str]:
    """(SHA-256, "") of the regular file at `path`, whose lstat is `st`; (None, why) when it
    cannot be read as that same file. Links are not followed; at most IMAGE_HASH_CAP bytes."""
    key = (path, st.st_dev, st.st_ino, st.st_size, getattr(st, "st_mtime_ns", st.st_mtime))
    if key in _IMAGE_HASHES:
        return _IMAGE_HASHES[key], ""
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) \
        | getattr(os, "O_NONBLOCK", 0)
    import hashlib
    import stat as _stat
    try:
        fd = os.open(path, flags)
    except OSError:
        return None, "the file could not be opened here"
    try:
        before = os.fstat(fd)
        if not _stat.S_ISREG(before.st_mode) or (before.st_dev, before.st_ino) != \
                (st.st_dev, st.st_ino):
            return None, "the file changed while it was read; not hashed"
        h, left = hashlib.sha256(), IMAGE_HASH_CAP
        while left > 0:
            chunk = os.read(fd, min(1 << 20, left))
            if not chunk:
                break
            h.update(chunk)
            left -= len(chunk)
        after = os.fstat(fd)
    except OSError:
        return None, "the file could not be read here"
    finally:
        os.close(fd)
    if (after.st_size, getattr(after, "st_mtime_ns", 0)) != \
            (before.st_size, getattr(before, "st_mtime_ns", 0)):
        return None, "the file changed while it was read; not hashed"
    digest = h.hexdigest()
    if len(_IMAGE_HASHES) >= _IMAGE_HASHES_MAX:
        _IMAGE_HASHES.pop(next(iter(_IMAGE_HASHES)))
    _IMAGE_HASHES[key] = digest
    return digest, ""


def _image_info(modules: list[dict[str, Any]] | str | None) -> dict[str, Any] | None:
    """The debuggee's main image: `{path, exists, sha256, size, base, verified[, note]}`.

    `path` and `base` are the plugin's. `exists`, `size` and `sha256` are read by this bridge on
    the machine it runs on, only from that exact path (no other path is tried, links are not
    followed, at most IMAGE_HASH_CAP bytes are hashed), and only when the plugin is on this
    machine: `verified` is `local` then, else `unverified` (a remote plugin, a path that is not
    one of this machine's, or no path) with `exists`, `size` and `sha256` null. None when the
    plugin did not answer for the module list; all null with a note when it answered with
    something unreadable."""
    import stat as _stat
    if modules is None:
        return None
    if modules == MODULES_UNREADABLE:
        return {"path": None, "exists": None, "sha256": None, "size": None, "base": None,
                "verified": "unverified", "note": "module list unreadable; a debuggee is loaded"}
    main = _main_module(modules)
    if main is None:
        return {"path": None, "exists": None, "sha256": None, "size": None, "base": None,
                "verified": "unverified",
                "note": "the main module could not be identified in the module list"}
    path = main.get("path") if isinstance(main.get("path"), str) else ""
    base = _vr_hexint(main.get("base"))
    out: dict[str, Any] = {"path": path[:_IMAGE_PATH_CAP] or None, "exists": None,
                           "sha256": None, "size": None,
                           "base": hex(base) if base is not None else None,
                           "verified": "unverified"}
    if not path:
        out["note"] = "the plugin reported no path for the main module"
        return out
    if not _plugin_is_local():
        out["note"] = ("the plugin runs on another machine: its path was not read here, so the "
                       "file is unverified")
        return out
    why = _image_path_problem(path)
    if why:
        out["note"] = why
        return out
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        out.update(exists=False, verified="local",
                   note="no file at this path now (moved, renamed or deleted)")
        return out
    except OSError:
        out["note"] = "the path could not be read here"
        return out
    out.update(exists=True, verified="local")
    if _stat.S_ISLNK(st.st_mode):
        out["note"] = "the path is a symbolic link; it was not followed or hashed"
        return out
    if not _stat.S_ISREG(st.st_mode):
        out["note"] = "not a regular file; not hashed"
        return out
    out["size"] = st.st_size
    if st.st_size > IMAGE_HASH_CAP:
        out["note"] = f"larger than {IMAGE_HASH_CAP // (1024 * 1024)} MB; not hashed"
        return out
    digest, why = _hash_image(path, st)
    out["sha256"] = digest
    if why:
        out["note"] = why
    return out


def _debuggee(verdict: dict[str, Any],
              modules: list[dict[str, Any]] | str | None | bool = False) -> dict[str, Any]:
    """The `debuggee` header of a runtime reply: `{state, pid, image}` as this server verified
    them when it answered (`state` from `_classify_process_state`, `image` from `_image_info`,
    null when there is no live debuggee). `modules`: a module list already read, or False to
    read it here. ReTrace binds the reply to the image's SHA-256 (`evidence.runtime_identity`)
    and counts it as runtime proof only when `state` is paused."""
    state = verdict.get("state")
    image = None
    if state in ("paused", "running"):
        image = _image_info(_module_list() if modules is False else modules)
    return {"state": state, "pid": verdict.get("pid"), "image": image}

@mcp.tool()
def ExecCommand(cmd: str, offset: int = 0, limit: int = 100) -> dict:
    """
    Execute a command in x64dbg and return its output

    Ensure that if if the command has arguments, you comma separate the values, but not the command itself I.E. findallmem findallmem 0x140001000,CC,20480 
    
    Parameters for commands that use the Reference View:
        cmd: Command to execute
        offset: Pagination offset for reference view results (default: 0)
        limit: Maximum number of reference view rows to return (default: 100, max: 5000)
    
    Returns:
        Dictionary with:
        - success: Whether the command executed successfully
        - refView: References tab data populated by the command (if any), with:
          - rowCount: Total number of rows in the references view
          - rows: List of rows (paginated), where each row is a list of cell strings
                  (typically [address, disassembly] or [address, disassembly, string_address, string])
    """
    # A command with arguments holds a space: it travels as the request body (`_get_or_body`).
    return _get_or_body("ExecCommand", {"cmd": cmd, "offset": offset, "limit": limit}, "cmd")


def IsDebugActive() -> bool:
    """
    Check if debugger is active (running)

    Returns:
        True if running, False otherwise
    """
    result = safe_get("IsDebugActive")
    if isinstance(result, dict) and "isRunning" in result:
        return result["isRunning"] is True
    if isinstance(result, str):
        try:
            import json
            parsed = json.loads(result)
            return parsed.get("isRunning", False) is True
        except Exception:
            return False
    return False

def IsDebugging() -> bool:
    """
    Check if x64dbg is debugging a process

    Returns:
        True if debugging, False otherwise
    """
    result = safe_get("Is_Debugging")
    if isinstance(result, dict) and "isDebugging" in result:
        return result["isDebugging"] is True
    if isinstance(result, str):
        try:
            import json
            parsed = json.loads(result)
            return parsed.get("isDebugging", False) is True
        except Exception:
            return False
    return False


def x64dbg_process_state(confirm_exit: bool = True) -> dict:
    """
    Return structured debuggee state. This is the authoritative tool to call before saying a
    process terminated. timeout/no_event/empty output returns state=unknown, never terminated.

    Returns:
      {
        state: paused|running|no_debuggee|unknown,
        is_alive: true|false|null,
        pid: optional pid,
        last_event, last_event_time, evidence[], confidence, raw
      }
    """
    return _classify_process_state(confirm_exit=confirm_exit)


def x64dbg_is_debuggee_alive() -> dict:
    """Boolean-oriented liveness check backed by x64dbg_process_state."""
    state = _classify_process_state(confirm_exit=True)
    return {
        "is_alive": state.get("is_alive"),
        "state": state.get("state"),
        "confidence": state.get("confidence"),
        "evidence": state.get("evidence", []),
        "note": "unknown means ambiguous; do not report the process as terminated.",
    }


def x64dbg_get_debug_status() -> dict:
    """Raw but structured debugger status probes."""
    raw = _debug_status_raw()
    return {
        "is_debugging": _probe_bool(raw["is_debugging_raw"], "isDebugging"),
        "is_debug_active": _probe_bool(raw["is_debug_active_raw"], "isRunning", "isDebugActive"),
        "raw": raw,
    }


def x64dbg_get_process_info() -> dict:
    """Best-effort process/module/thread info without inferring termination from failures."""
    modules = GetModuleList()
    threads = _thread_list_safe()
    state = _classify_process_state(confirm_exit=False)
    return {"state": state, "modules": modules, "threads": threads}


def x64dbg_last_event() -> dict:
    """Return the last structured state/event observed by x64dbg_process_state."""
    if not _X64DBG_LAST_STATE:
        return {"state": "unknown", "last_event": "no_state_probe_yet",
                "note": "Call x64dbg_process_state first."}
    return _X64DBG_LAST_STATE


def x64dbg_list_threads() -> dict:
    """Return thread list plus current process-state verdict."""
    return {"state": _classify_process_state(confirm_exit=False), "threads": _thread_list_safe()}


def x64dbg_current_location() -> dict:
    """Return current instruction pointer and nearby disassembly when the debuggee is paused."""
    state = _classify_process_state(confirm_exit=False)
    regs = _register_dump_safe()
    cip = regs.get("cip") or regs.get("rip") or regs.get("eip")
    out = {"state": state, "cip": cip, "registers": regs}
    if cip:
        try:
            out["instruction"] = DisasmGetInstructionRange(str(cip), 6)
        except Exception as exc:
            out["instruction_error"] = str(exc)
    return out


def x64dbg_check_consistent_state() -> dict:
    """Run two state probes and report whether they agree."""
    first = _classify_process_state(confirm_exit=False)
    time.sleep(0.15)
    second = _classify_process_state(confirm_exit=True)
    consistent = first.get("state") == second.get("state") and first.get("is_alive") == second.get("is_alive")
    return {"consistent": consistent, "first": first, "second": second,
            "safe_to_claim_terminated": second.get("state") == "no_debuggee"}


@mcp.tool()
def x64dbg_wait_for_exit(timeout_seconds: int = 10, poll_interval_ms: int = 500) -> dict:
    """Wait until the debuggee is gone. Returns the state verdict once x64dbg has no debuggee:
    `state` terminated when it was seen alive during this wait, no_debuggee when nothing was
    loaded to begin with. A timeout returns state=timeout, never an exit."""
    deadline = time.time() + max(1, min(int(timeout_seconds or 10), 300))
    interval = max(100, min(int(poll_interval_ms or 500), 5000)) / 1000.0
    last: dict[str, Any] = {}
    seen_alive = False
    while time.time() < deadline:
        last = _classify_process_state(confirm_exit=True)
        if last.get("state") in ("paused", "running"):
            seen_alive = True
        if last.get("state") == "no_debuggee":
            if seen_alive:
                return {**last, "state": "terminated", "last_event": "debuggee_exited_during_wait"}
            return last
        time.sleep(interval)
    return {"state": "timeout", "is_alive": last.get("is_alive", None),
            "last_event": "wait_for_exit_timeout",
            "last_event_time": _now(),
            "evidence": ["timeout while waiting; timeout is not termination", *(last.get("evidence") or [])],
            "confidence": 0.10, "last_state": last}


#: What x64dbg_state tells the model to do next, per state.
_STATE_NEXT = {
    "paused": "the debuggee is paused at cip: ReadCallArguments if cip is at a call or a sink's "
              "entry; DisasmGetInstructionRange or GetCallStack to see where it is; "
              "GetRegisterDump for the other registers.",
    "running": "the debuggee is running: registers and memory cannot be read consistently. Stop "
               "it at a sink with BreakAndInspect, or DebugPause.",
    "no_debuggee": "x64dbg has no debuggee: nothing is loaded, or the process ended. Dynamic "
                   "tools cannot work until the target is loaded in x64dbg (File > Open, or "
                   "restart it); ask the operator (wait_for_reload), then call x64dbg_state "
                   "again.",
    "unknown": "the debugger's answers are inconclusive (see evidence): this is not an exit. "
               "Call x64dbg_state again before any other x64dbg tool.",
}


@mcp.tool()
def x64dbg_state(include_threads: Annotated[bool, Field(
                     description="Also list the debuggee's threads.")] = False,
                 include_modules: Annotated[bool, Field(
                     description="Also list the loaded modules (long; only when you need a "
                                 "module's base address).")] = False,
                 include_breakpoints: Annotated[bool, Field(
                     description="Also list the breakpoints x64dbg keeps (breakpoints_kept), "
                                 "when a debuggee is loaded.")] = True) -> dict:
    """THE single tool for "is there a debuggee, and what is it doing": call it before any other
    x64dbg tool, and before concluding the process has ended. Reads no debuggee memory.
    Returns: JSON with `state` (paused, running, no_debuggee or unknown), `is_alive`, `pid`,
    `image` (the main module: `path`, `exists`, `sha256`, `size`, `base`, `verified`: local
    when this machine read the file, unverified otherwise), `confidence`, `evidence` and `next`
    (what to do now); when paused also `cip`, `csp` and `cip_module` (the loaded module cip is
    in, when known); threads and modules when asked. No other register: GetRegisterDump reads
    them (a sensitive read). With a debuggee, `breakpoints_kept`: breakpoints x64dbg sets at
    every launch (at most 16, then `breakpoints_kept_more`).
    `paused` needs readable registers; `no_debuggee` needs two probes that agree, and means
    nothing is loaded (never started, or ended); a timeout or empty output is `unknown`, never
    an exit. ReTrace adds matches_project_target after this answer.
    Next: BreakAndInspect to stop at a sink; ReadCallArguments when paused at a call."""
    verdict = _classify_process_state(confirm_exit=True)
    state = verdict.get("state")
    modules = _module_list() if state in ("paused", "running") else None
    out: dict[str, Any] = {
        "state": state,
        "is_alive": verdict.get("is_alive"),
        "pid": verdict.get("pid"),
        "image": _debuggee(verdict, modules)["image"],
        "confidence": verdict.get("confidence"),
        "evidence": verdict.get("evidence"),
        "next": _STATE_NEXT.get(str(state), _STATE_NEXT["unknown"]),
    }
    if state == "paused":
        # Only where it stopped: the rest of the register file can hold the target's data
        # (pointers, buffer contents), which GetRegisterDump returns behind its own class.
        regs = (verdict.get("raw") or {}).get("registers")
        csp = _vr_hexint(_vr_reg(regs, "csp", "rsp", "esp")) if isinstance(regs, dict) else None
        out["cip"] = verdict.get("cip")
        out["csp"] = hex(csp) if csp is not None else None
        out["cip_module"] = _module_at(_vr_hexint(verdict.get("cip")), modules)
    if include_breakpoints and state in ("paused", "running"):
        out.update(_kept_fields(_kept_rows(_breakpoint_rows())))
    if include_threads:
        out["threads"] = _thread_list_safe()
    if include_modules:
        out["modules"] = (_module_summary(modules) if isinstance(modules, list)
                          else GetModuleList())
    return out


@mcp.tool()
def RegisterGet(register: str) -> str:
    """
    Get register value using Script API
    
    Parameters:
        register: Register name (e.g. "eax", "rax", "rip")
    
    Returns:
        Register value in hex format
    """
    return safe_get("Register/Get", {"register": register})

@mcp.tool()
def RegisterSet(register: str, value: str) -> str:
    """
    Set register value using Script API
    
    Parameters:
        register: Register name (e.g. "eax", "rax", "rip")
        value: Value to set (in hex format, e.g. "0x1000")
    
    Returns:
        Status message
    """
    return safe_get("Register/Set", {"register": register, "value": value})


#: The plugin's Memory/Read reply: two hex digits per byte read, nothing else.
_HEX_BYTES = re.compile(r"\A(?:[0-9a-fA-F]{2})*\Z")


def _memory_read_hex(addr: str, size: str) -> str:
    """The plugin's Memory/Read reply: hex text (two digits per byte, never read as JSON:
    `_HEX_TEXT`), or the failure text; a reply that is anything else is a failure too."""
    raw = safe_get("Memory/Read", {"addr": addr, "size": size})
    if isinstance(raw, str) and (_bridge_failure(raw) or _HEX_BYTES.match(raw)):
        return raw
    return "Request failed: the plugin's Memory/Read reply is not hex bytes"


#: Page-protection bits that allow writes (PAGE_READWRITE, PAGE_WRITECOPY,
#: PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY).
_WRITABLE = 0x04 | 0x08 | 0x40 | 0x80
#: The regions whose content is the program's own static data: a read there is not a runtime
#: observation (`evidence.RUNTIME_SUCCESS` reads `region`).
STATIC_REGIONS = ("image_readonly",)


def _region_of(addr: int | None, modules: list[dict[str, Any]] | str | None) -> str:
    """Where `addr` lies: `image_readonly` (a loaded module's read-only data, such as a .rdata
    string: the program's static content), `image_writable` (a module's writable data, such as
    a .data global), `image` (inside a module, protection unreadable), `not_image` (heap, stack
    or other memory) or `unknown` (no module list)."""
    if addr is None or not isinstance(modules, list):
        return "unknown"
    for m in modules:
        base, size = _vr_hexint(m.get("base")), _vr_hexint(m.get("size"))
        if base is None or not size or not base <= addr < base + size:
            continue
        prot = _parse_value(safe_get("Memory/GetProtect", {"addr": hex(addr)}))
        if prot is None:
            return "image"
        return "image_writable" if prot & _WRITABLE else "image_readonly"
    return "not_image"


_REGION_NOTE = ("read-only data of a loaded module (e.g. a .rdata constant): the program's "
                "static content, not something the run produced")


@mcp.tool()
def MemoryRead(addr: str, size: str) -> dict:
    """Read the debuggee's memory as hex bytes: the buffer an argument points to, before or
    after a call. addr in hex (e.g. "0x1000"); size in bytes, decimal (at most 1 MB).
    Returns: JSON with `debuggee` (`state`, `pid` and `image`, as x64dbg_state verifies them),
    `address`, `size`, `hex` (the bytes) and `region` (image_readonly: a module's constant
    data, such as a .rdata string, i.e. static content; image_writable; not_image: heap or
    stack; image or unknown when it cannot tell). Only a read while paused is a runtime
    observation.
    Next: ReadStringSmart to decode a string at the address."""
    text = _memory_read_hex(addr, size)
    if _bridge_failure(text):
        return text
    verdict = _classify_process_state(confirm_exit=False)
    modules = _module_list() if verdict.get("state") in ("paused", "running") else None
    start = _vr_hexint(addr)
    region = _region_of(start, modules)
    out = {"debuggee": _debuggee(verdict, modules),
           "address": hex(start) if start is not None else addr, "size": size,
           "hex": text, "region": region}
    if region in STATIC_REGIONS:
        out["note"] = _REGION_NOTE
    return out

@mcp.tool()
def MemoryWrite(addr: str, data: str) -> str:
    """
    Write memory using enhanced Script API
    
    Parameters:
        addr: Memory address (in hex format, e.g. "0x1000")
        data: Hexadecimal string representing the data to write
    
    Returns:
        Status message
    """
    # POST, the hex as the raw body (the plugin reads `data` from the body first): writes longer
    # than a few hundred bytes exceed the practical URL length limit.
    result = safe_post("Memory/Write", data, {"addr": addr})
    if isinstance(result, str) and result.startswith(("Error 40", "Error 50")):
        # Bridges that only implement the GET route.
        return safe_get("Memory/Write", {"addr": addr, "data": data})
    return result

def MemoryIsValidPtr(addr: str) -> bool:
    """
    Check if memory address is valid
    
    Parameters:
        addr: Memory address (in hex format, e.g. "0x1000")
    
    Returns:
        True if valid, False otherwise
    """
    result = safe_get("Memory/IsValidPtr", {"addr": addr})
    if isinstance(result, str):
        return result.lower() == "true"
    return False

@mcp.tool()
def MemoryGetProtect(addr: str) -> str:
    """
    Get memory protection flags
    
    Parameters:
        addr: Memory address (in hex format, e.g. "0x1000")
    
    Returns:
        Protection flags in hex format
    """
    return safe_get("Memory/GetProtect", {"addr": addr})


@mcp.tool()
def DebugRun() -> str:
    """
    Resume execution of the debugged process using Script API
    
    Returns:
        Status message
    """
    return safe_get("Debug/Run")

@mcp.tool()
def DebugPause() -> str:
    """
    Pause execution of the debugged process using Script API
    
    Returns:
        Status message
    """
    return safe_get("Debug/Pause")

@mcp.tool()
def DebugStop() -> str:
    """
    Stop debugging using Script API
    
    Returns:
        Status message
    """
    return safe_get("Debug/Stop")

@mcp.tool()
def DebugStepIn() -> str:
    """
    Step into the next instruction using Script API
    
    Returns:
        Status message
    """
    return safe_get("Debug/StepIn")

@mcp.tool()
def DebugStepOver() -> str:
    """
    Step over the next instruction using Script API
    
    Returns:
        Status message
    """
    return safe_get("Debug/StepOver")

@mcp.tool()
def DebugStepOut() -> str:
    """
    Step out of the current function using Script API
    
    Returns:
        Status message
    """
    return safe_get("Debug/StepOut")

@mcp.tool()
def DebugSetBreakpoint(addr: str) -> str:
    """
    Set breakpoint at address using Script API
    
    Parameters:
        addr: Memory address (in hex format, e.g. "0x1000")
    
    Returns:
        Status message
    """
    return safe_get("Debug/SetBreakpoint", {"addr": addr})

@mcp.tool()
def DebugDeleteBreakpoint(addr: str) -> str:
    """
    Delete breakpoint at address using Script API
    
    Parameters:
        addr: Memory address (in hex format, e.g. "0x1000")
    
    Returns:
        Status message
    """
    return safe_get("Debug/DeleteBreakpoint", {"addr": addr})


def AssemblerAssemble(addr: str, instruction: str) -> dict:
    """
    Assemble instruction at address using Script API
    
    Parameters:
        addr: Memory address (in hex format, e.g. "0x1000")
        instruction: Assembly instruction (e.g. "mov eax, 1")
    
    Returns:
        Dictionary with assembly result
    """
    result = _get_or_body("Assembler/Assemble", {"addr": addr, "instruction": instruction},
                          "instruction")
    if isinstance(result, dict):
        return result
    elif isinstance(result, str):
        try:
            return json.loads(result)
        except:
            return {"error": "Failed to parse assembly result", "raw": result}
    return {"error": "Unexpected response format"}

def AssemblerAssembleMem(addr: str, instruction: str) -> str:
    """
    Assemble instruction directly into memory using Script API
    
    Parameters:
        addr: Memory address (in hex format, e.g. "0x1000")
        instruction: Assembly instruction (e.g. "mov eax, 1")
    
    Returns:
        Status message
    """
    return _get_or_body("Assembler/AssembleMem", {"addr": addr, "instruction": instruction},
                        "instruction")


def StackPop() -> str:
    """
    Pop value from stack using Script API
    
    Returns:
        Popped value in hex format
    """
    return safe_get("Stack/Pop")

def StackPush(value: str) -> str:
    """
    Push value to stack using Script API
    
    Parameters:
        value: Value to push (in hex format, e.g. "0x1000")
    
    Returns:
        Previous top value in hex format
    """
    return safe_get("Stack/Push", {"value": value})

def StackPeek(offset: str = "0") -> str:
    """
    Peek at stack value using Script API
    
    Parameters:
        offset: Stack offset (default: "0")
    
    Returns:
        Stack value in hex format
    """
    return safe_get("Stack/Peek", {"offset": offset})


def FlagGet(flag: str) -> bool:
    """
    Get CPU flag value using TitanEngine
    
    Parameters:
        flag: Flag name (ZF, OF, CF, PF, SF, TF, AF, DF, IF)
    
    Returns:
        Flag value (True/False)
    """
    result = safe_get("Flag/Get", {"flag": flag})
    if isinstance(result, bool):
        return result
    if isinstance(result, str):
        return result.lower() == "true"
    return False

def FlagSet(flag: str, value: bool) -> str:
    """
    Set CPU flag value using Script API
    
    Parameters:
        flag: Flag name (ZF, OF, CF, PF, SF, TF, AF, DF, IF)
        value: Flag value (True/False)
    
    Returns:
        Status message
    """
    return safe_get("Flag/Set", {"flag": flag, "value": "true" if value else "false"})


@mcp.tool()
def PatternFindMem(start: str, size: str, pattern: str) -> str:
    """
    Find pattern in memory using Script API
    
    Parameters:
        start: Start address (in hex format, e.g. "0x1000")
        size: Size to search IN DECIMAL
        pattern: Pattern to find, hex bytes and ?? wildcards without spaces (e.g.
                 "488B05????????"; a space cannot be sent to the plugin)
    
    Returns:
        Found address in hex format or error message
    """
    return safe_get("Pattern/FindMem", {"start": start, "size": size, "pattern": pattern})


@mcp.tool()
def MiscParseExpression(expression: str) -> str:
    """
    Parse expression using Script API (numeric / duint result only NO STRINGS).

    Parameters:
        expression: Expression to parse (e.g. "[rsp+8]" or "cip"), without spaces. The plugin
                    cannot receive, and the bridge refuses before sending: a space, a control
                    character, a non-ASCII character, or any of # % & " < > \\ ^ ` { | }

    Returns:
        Parsed value in hex format
    """
    return safe_get("Misc/ParseExpression", {"expression": expression})


@mcp.tool()
def MiscRemoteGetProcAddress(module: str, api: str) -> str:
    """
    Get remote procedure address using Script API
    
    Parameters:
        module: Module name (e.g. "kernel32.dll")
        api: API name (e.g. "GetProcAddress")
    
    Returns:
        Function address in hex format
    """
    return safe_get("Misc/RemoteGetProcAddress", {"module": module, "api": api})


@mcp.tool()
def DisasmGetInstructionRange(addr: str, count: int = 1) -> list:
    """
    Get disassembly of multiple instructions starting at the specified address
    
    Parameters:
        addr: Memory address (in hex format, e.g. "0x1000")
        count: Number of instructions to disassemble (default: 1, max: 100)
    
    Returns:
        List of dictionaries containing instruction details
    """
    result = safe_get("Disasm/GetInstructionRange", {"addr": addr, "count": str(count)})
    if isinstance(result, list):
        return result
    elif isinstance(result, str):
        try:
            return json.loads(result)
        except:
            return [{"error": "Failed to parse disassembly result", "raw": result}]
    return [{"error": "Unexpected response format"}]


def StepInWithDisasm() -> dict:
    """
    Step into the next instruction and return both step result and current instruction disassembly
    
    Returns:
        Dictionary containing step result and current instruction info
    """
    result = safe_get("Disasm/StepInWithDisasm")
    if isinstance(result, dict):
        return result
    elif isinstance(result, str):
        try:
            return json.loads(result)
        except:
            return {"error": "Failed to parse step result", "raw": result}
    return {"error": "Unexpected response format"}


def _parse_module_list_payload(result: Any) -> list[dict[str, Any]] | None:
    """Normalize HTTP/MCP payloads into a list of module dicts."""
    if isinstance(result, list):
        return [m for m in result if isinstance(m, dict)]
    if isinstance(result, str):
        try:
            data = json.loads(result)
            return [m for m in data if isinstance(m, dict)] if isinstance(data, list) else None
        except json.JSONDecodeError:
            return None
    if isinstance(result, dict):
        if "raw" in result and isinstance(result["raw"], str):
            try:
                data = json.loads(result["raw"])
                if isinstance(data, list):
                    return [m for m in data if isinstance(m, dict)]
            except json.JSONDecodeError:
                pass
        if "modules" in result and isinstance(result["modules"], list):
            return [m for m in result["modules"] if isinstance(m, dict)]
    return None


@mcp.tool()
def GetModuleList() -> dict:
    """
    Get list of loaded modules.

    Returns:
        Dictionary with count, modules (list of objects), and summary (human-readable lines).
    """
    result = safe_get("GetModuleList")
    modules = _parse_module_list_payload(result)
    if modules is None:
        why = _bridge_failure(result)
        if why:
            return why                      # the plugin's failure, with its hint
        return {
            "error": "Failed to get or parse module list",
            "detail": str(result)[:2000] if result is not None else None,
        }
    return _module_summary(modules)


def _module_summary(modules: list[dict[str, Any]]) -> dict[str, Any]:
    """GetModuleList's answer for a module list already read: `count`, `modules`, `summary`;
    with no module, a `note` that nothing is loaded (an empty list is an answer, not a parse
    failure)."""
    if not modules:
        return {"count": 0, "modules": [], "summary": "",
                "note": "no module is loaded: x64dbg has no debuggee. Call x64dbg_state."}
    # A module's name and path are the debuggee's to choose (a DLL it wrote and loaded): one
    # line each in the summary, so a newline in a name cannot forge a row.
    lines: list[str] = []
    for m in modules:
        name = _one_line(m.get("name", "?"), 128)
        base = _one_line(m.get("base", ""), 32)
        size = _one_line(m.get("size", ""), 32)
        entry = _one_line(m.get("entry", ""), 32)
        path = _one_line(m.get("path", ""), 400)
        lines.append(f"{name:<40} base={base:<14} size={size:<14} entry={entry}")
        if path:
            lines.append(f"  path: {path}")

    return {
        "count": len(modules),
        "modules": modules,
        "summary": "\n".join(lines),
    }

@mcp.tool()
def QuerySymbols(module: str, offset: int = 0, limit: int = 5000) -> dict:
    """
    Enumerate symbols for a specific module. Use GetModuleList first to discover module names.
    Returns imports, exports, and user-defined function symbols for the given module.
    
    Args:
        module: Module name to query symbols for (e.g. "kernel32.dll", "ntdll.dll"). Required.
        offset: Pagination offset - number of symbols to skip (default: 0)
        limit: Maximum number of symbols to return per page (default: 5000, max: 50000)
    
    Returns:
        Dictionary with:
        - total: Total number of symbols in the module
        - module: The module name queried
        - offset: Current offset
        - limit: Current limit
        - symbols: List of symbol objects with rva, name, manual, type fields
    """
    params = {
        "module": module,
        "offset": str(offset),
        "limit": str(limit),
    }

    result = safe_get("SymbolEnum", params)

    # Parse JSON response if it's a string
    if isinstance(result, str):
        try:
            return json.loads(result)
        except:
            return {"error": "Failed to parse response", "raw": result}

    return result

@mcp.tool()
def GetThreadList() -> dict:
    """
    Get list of all threads in the debugged process with detailed information.
    
    Returns:
        Dictionary with:
        - count: Number of threads
        - currentThread: Index of the currently focused thread
        - threads: List of thread objects with threadNumber, threadId, threadName,
          startAddress, localBase, cip, suspendCount, priority, waitReason,
          lastError, cycles
    """
    result = safe_get("GetThreadList")
    if isinstance(result, dict):
        return result
    elif isinstance(result, str):
        try:
            return json.loads(result)
        except:
            return {"error": "Failed to parse thread list", "raw": result}
    return {"error": "Unexpected response format"}

def GetTebAddress(tid: str) -> dict:
    """
    Get the Thread Environment Block (TEB) address for a specific thread.
    Use GetThreadList first to discover thread IDs.
    
    Args:
        tid: Thread ID (decimal integer string, e.g. "1234")
    
    Returns:
        Dictionary with tid and tebAddress fields
    """
    result = safe_get("GetTebAddress", {"tid": tid})
    if isinstance(result, dict):
        return result
    elif isinstance(result, str):
        try:
            return json.loads(result)
        except:
            return {"error": "Failed to parse TEB response", "raw": result}
    return {"error": "Unexpected response format"}

@mcp.tool()
def MemoryBase(addr: str) -> dict:
    """
    Find the base address and size of a module containing the given address
    
    Parameters:
        addr: Memory address (in hex format, e.g. "0x7FF12345")
    
    Returns:
        Dictionary containing base_address and size of the module
    """
    try:
        # Make the request to the endpoint
        result = safe_get("MemoryBase", {"addr": addr})

        # Handle different response types
        if isinstance(result, dict):
            return result
        elif isinstance(result, str):
            try:
                # Try to parse the string as JSON
                return json.loads(result)
            except:
                # Fall back to string parsing if needed
                if "," in result:
                    parts = result.split(",")
                    return {
                        "base_address": parts[0],
                        "size": parts[1]
                    }
                return {"raw_response": result}

        return {"error": "Unexpected response format"}

    except Exception as e:
        return {"error": str(e)}

def SetPageRights(addr: str, rights: str) -> bool:
    """
    Set memory page protection rights at a given address

    Args:
        addr: Virtual address (hex string, e.g. "0x401000")
        rights: Rights string (e.g. "rwx", "rx", "rw")

    Returns:
        True if successful, False otherwise
    """
    result = safe_get("Memory/SetPageRights", {"addr": addr, "rights": rights})

    if isinstance(result, dict):
        return result.get("success", False) is True

    if isinstance(result, str):
        try:
            import json
            parsed = json.loads(result)
            return parsed.get("success", False) is True
        except Exception:
            return result.strip().lower() in ("ok", "true", "success")

    return False


@mcp.tool()
def StringGetAt(addr: str) -> dict:
    """
    Retrieve the string at a given address in the debugged process.
    Uses x64dbg's internal string detection (same as the disassembly view).
    
    Parameters:
        addr: Memory address (in hex format, e.g. "0x1400010a0")
    
    Returns:
        Dictionary with:
        - address: The queried address
        - found: Whether a string was detected at that address
        - string: The string content (empty if not found)
    """
    result = safe_get("String/GetAt", {"addr": addr})
    if isinstance(result, dict):
        return result
    elif isinstance(result, str):
        try:
            return json.loads(result)
        except:
            return {"error": "Failed to parse response", "raw": result}
    return {"error": "Unexpected response format"}


@mcp.tool()
def XrefGet(addr: str) -> dict:
    """
    Get all cross-references (xrefs) TO the specified address.
    Returns the list of addresses that reference the target address,
    along with the type of each reference (data, jmp, call).
    
    Note: Results depend on x64dbg's analysis database. Run analysis
    first for comprehensive results.
    
    Parameters:
        addr: Target address to find references to (hex format, e.g. "0x1400010a0")
    
    Returns:
        Dictionary with:
        - address: The queried target address
        - refcount: Number of cross-references found
        - references: List of reference objects, each with:
          - addr: Address of the referrer (the instruction that references the target)
          - type: Reference type ("data", "jmp", "call", or "none")
          - string: Optional string context at the referrer address
    """
    result = safe_get("Xref/Get", {"addr": addr})
    if isinstance(result, dict):
        return result
    elif isinstance(result, str):
        try:
            return json.loads(result)
        except:
            return {"error": "Failed to parse response", "raw": result}
    return {"error": "Unexpected response format"}

def XrefCount(addr: str) -> dict:
    """
    Get the count of cross-references to the specified address.
    This is a lightweight check that doesn't fetch the full reference list.
    
    Parameters:
        addr: Target address to count references for (hex format, e.g. "0x1400010a0")
    
    Returns:
        Dictionary with:
        - address: The queried address
        - count: Number of cross-references
    """
    result = safe_get("Xref/Count", {"addr": addr})
    if isinstance(result, dict):
        return result
    elif isinstance(result, str):
        try:
            return json.loads(result)
        except:
            return {"error": "Failed to parse response", "raw": result}
    return {"error": "Unexpected response format"}


#: GetMemoryMap's `max_rows` ceiling.
MEMORY_MAP_ROWS_MAX = 200
#: The most characters of a page's `info` (the debuggee's text: a mapped file's path, a
#: section name) shown in a row.
MEMORY_INFO_CAP = 80


def _module_spans(modules: list[dict[str, Any]]) -> tuple[list[int], list[tuple[int, str]]]:
    """(the modules' bases, sorted; each one's end and name, in the same order), for
    `_page_label`'s bisection."""
    spans = sorted((start, start + size, _one_line(str(m.get("name") or "?"), 128))
                   for m in modules
                   if (start := _vr_hexint(m.get("base"))) is not None
                   and (size := _vr_hexint(m.get("size"))))
    return [s[0] for s in spans], [(s[1], s[2]) for s in spans]


def _page_label(page: dict[str, Any],
                spans: tuple[list[int], list[tuple[int, str]]]) -> tuple[str | None, str]:
    """(the loaded module a page lies in, by the module list's base and size (`_module_spans`),
    or None; the row's label: that module's name, else the page's type and info as one capped
    line)."""
    base = _vr_hexint(page.get("base"))
    bases, ends = spans
    at = bisect.bisect_right(bases, base) - 1 if base is not None else -1
    if at >= 0 and base < ends[at][0]:
        return ends[at][1], ends[at][1]
    info = _one_line(str(page.get("info") or "").strip(), MEMORY_INFO_CAP)
    return None, f"{_one_line(str(page.get('type') or '?'), 8)} {info}".strip()


@mcp.tool()
def GetMemoryMap(module: Annotated[str, Field(
                     max_length=260,
                     description="Only the pages of this loaded module, by its name as "
                                 "GetModuleList gives it (e.g. 'kernel32.dll'); empty: all.")] = "",
                 protect: Annotated[str, Field(
                     pattern=r"^[ERWXerwx]{0,3}$",
                     description="Only pages that allow all these, in any order: R read, W "
                                 "write, E or X execute (e.g. 'RW' writable, 'WX' writable and "
                                 "executable); empty: all.")] = "",
                 max_rows: Annotated[int, Field(
                     ge=1, le=MEMORY_MAP_ROWS_MAX,
                     description=f"The most rows returned (1-{MEMORY_MAP_ROWS_MAX}).")] = 40,
                 compact: Annotated[bool, Field(
                     description="One text line per region (base, size, protection, module or "
                                 "type), adjacent pages of one module with the same protection "
                                 "merged; false: the plugin's page objects.")] = True) -> dict:
    """Use to see where the debuggee's memory is and what it may do: which module an address
    belongs to, which regions are writable and executable (W^X), where the stacks and heaps lie.
    Filter by module or protection; a process has hundreds of pages, so ask for what you need.
    Returns: `filter`, `regions_total` (regions that match), `regions_shown`, and `regions`:
    lines "base size protect module-or-type" when compact, else page objects (`base`, `size`,
    `protect`, `type` IMG/MAP/PRV, `info`, `module`); `truncated` says how to see the rest.
    Next: MemoryRead on a region of interest; GetModuleList for module names."""
    result = safe_get("MemoryMap")
    pages = result.get("pages") if isinstance(result, dict) else None
    if not isinstance(pages, list):
        return _bridge_failure(result) or {
            "error": "the plugin's MemoryMap reply has no page list",
            "detail": _one_line(str(result), 300)}
    modules = _module_list()
    modules = modules if isinstance(modules, list) else []
    want = set(protect.upper().replace("X", "E"))
    spans = _module_spans(modules)
    named = module.strip().lower()
    if named and not any(str(m.get("name") or "").lower() == named for m in modules):
        loaded = ", ".join(_one_line(str(m.get("name") or "?"), 64) for m in modules[:12])
        return {"filter": {"module": module, "protect": protect}, "regions_total": 0,
                "regions_shown": 0, "regions": [],
                "note": f"no loaded module is named {_one_line(module, 64)!r}. Loaded: "
                        f"{loaded or 'none (the module list could not be read)'}."}
    rows: list[dict[str, Any]] = []
    for page in pages:
        if not isinstance(page, dict) or not want <= set(str(page.get("protect") or "")):
            continue
        owner, label = _page_label(page, spans)
        if named and (owner or "").lower() != named:
            continue
        base, size = _vr_hexint(page.get("base")), _vr_hexint(page.get("size"))
        if base is None or size is None:
            continue
        row = {"base": base, "size": size, "protect": _one_line(str(page.get("protect")), 8),
               "label": label, "owner": owner, "page": page}
        last = rows[-1] if rows else None
        if compact and last and last["owner"] and last["owner"] == owner \
                and last["protect"] == row["protect"] and last["base"] + last["size"] == base:
            last["size"] += size
            continue
        rows.append(row)
    shown = rows[:max_rows]
    if compact:
        regions: list[Any] = [f"{hex(r['base'])} {hex(r['size'])} {r['protect']} {r['label']}"
                              for r in shown]
    else:
        regions = [{"base": hex(r["base"]), "size": hex(r["size"]), "protect": r["protect"],
                    "type": _one_line(str(r["page"].get("type") or ""), 8),
                    "info": _one_line(str(r["page"].get("info") or "").strip(), MEMORY_INFO_CAP),
                    "module": r["owner"]} for r in shown]
    out: dict[str, Any] = {"filter": {"module": module, "protect": protect},
                           "regions_total": len(rows), "regions_shown": len(shown),
                           "regions": regions}
    if len(rows) > len(shown):
        out["truncated"] = (f"…(truncated: showing {len(shown)} of {len(rows)} regions; call "
                            "again with module or protect set, or a higher max_rows, at most "
                            f"{MEMORY_MAP_ROWS_MAX})")
    return out


def MemoryRemoteAlloc(size: str, addr: str = "0") -> dict:
    """
    Allocate memory in the debuggee's address space.
    Useful for code injection, shellcode testing, or creating data buffers.
    
    Parameters:
        size: Size in bytes to allocate (hex format, e.g. "0x1000")
        addr: Preferred base address (hex format, default "0" for any address)
    
    Returns:
        Dictionary with:
        - address: The allocated memory address
        - size: The requested size
    """
    result = safe_get("Memory/RemoteAlloc", {"addr": addr, "size": size})
    if isinstance(result, dict):
        return result
    elif isinstance(result, str):
        try:
            return json.loads(result)
        except:
            return {"error": "Failed to parse response", "raw": result}
    return {"error": "Unexpected response format"}

def MemoryRemoteFree(addr: str) -> dict:
    """
    Free memory previously allocated in the debuggee's address space via MemoryRemoteAlloc.
    
    Parameters:
        addr: Address of the memory to free (hex format, e.g. "0x1000")
    
    Returns:
        Dictionary with success status
    """
    result = safe_get("Memory/RemoteFree", {"addr": addr})
    if isinstance(result, dict):
        return result
    elif isinstance(result, str):
        try:
            return json.loads(result)
        except:
            return {"error": "Failed to parse response", "raw": result}
    return {"error": "Unexpected response format"}


@mcp.tool()
def GetBranchDestination(addr: str) -> dict:
    """
    Get the destination address of a branch instruction (jmp, call, jcc, etc.).
    Resolves where the branch at the given address would jump/call to.
    
    Parameters:
        addr: Address of the branch instruction (hex format, e.g. "0x1400010a0")
    
    Returns:
        Dictionary with:
        - address: The queried instruction address
        - destination: The resolved target address
        - resolved: Whether the destination was successfully resolved
    """
    result = safe_get("GetBranchDestination", {"addr": addr})
    if isinstance(result, dict):
        return result
    elif isinstance(result, str):
        try:
            return json.loads(result)
        except:
            return {"error": "Failed to parse response", "raw": result}
    return {"error": "Unexpected response format"}


@mcp.tool()
def GetCallStack() -> dict:
    """
    Get the current call stack of the debugged thread.
    Returns the full stack trace with addresses, return addresses, and comments.
    
    Returns:
        Dictionary with:
        - total: Number of stack frames
        - entries: List of call stack entries, each with:
          - addr: Stack address of the frame's return slot
          - from: Address inside the callee being returned from
          - to: Return address, in the caller
          - comment: Auto-generated comment ("return to <to> from <from>", with symbols)
    """
    result = safe_get("GetCallStack")
    if isinstance(result, dict):
        return result
    elif isinstance(result, str):
        try:
            return json.loads(result)
        except:
            return {"error": "Failed to parse response", "raw": result}
    return {"error": "Unexpected response format"}


@mcp.tool()
def GetBreakpointList(type: str = "all") -> dict:
    """
    Get list of all breakpoints currently set in the debugger.
    
    Parameters:
        type: Breakpoint type filter - "all" (default), "normal", "hardware", "memory", "dll", "exception"
    
    Returns:
        Dictionary with:
        - count: Number of breakpoints
        - breakpoints: List of breakpoint objects with type, addr, enabled, singleshoot,
          active, name, module, hitCount, fastResume, silent, breakCondition, logText, commandText
    """
    result = safe_get("Breakpoint/List", {"type": type})
    if isinstance(result, dict):
        return result
    elif isinstance(result, str):
        try:
            return json.loads(result)
        except:
            return {"error": "Failed to parse response", "raw": result}
    return {"error": "Unexpected response format"}


def LabelSet(addr: str, text: str) -> dict:
    """
    Set a label at the specified address in x64dbg.
    Labels appear in the disassembly view and are useful for marking important addresses.
    
    Parameters:
        addr: Address to set the label at (hex format, e.g. "0x1400010a0")
        text: Label text (e.g. "main_decrypt_loop")
    
    Returns:
        Dictionary with success status, address, and label text
    """
    result = _get_or_body("Label/Set", {"addr": addr, "text": text}, "text")
    if isinstance(result, dict):
        return result
    elif isinstance(result, str):
        try:
            return json.loads(result)
        except:
            return {"error": "Failed to parse response", "raw": result}
    return {"error": "Unexpected response format"}

def LabelGet(addr: str) -> dict:
    """
    Get the label at the specified address.
    
    Parameters:
        addr: Address to query (hex format, e.g. "0x1400010a0")
    
    Returns:
        Dictionary with:
        - address: The queried address
        - found: Whether a label exists at that address
        - label: The label text (empty if not found)
    """
    result = safe_get("Label/Get", {"addr": addr})
    if isinstance(result, dict):
        return result
    elif isinstance(result, str):
        try:
            return json.loads(result)
        except:
            return {"error": "Failed to parse response", "raw": result}
    return {"error": "Unexpected response format"}

def LabelList() -> dict:
    """
    Get all labels defined in the current debugging session.
    
    Returns:
        Dictionary with:
        - count: Number of labels
        - labels: List of label objects with module, rva, text, and manual fields
    """
    result = safe_get("Label/List")
    if isinstance(result, dict):
        return result
    elif isinstance(result, str):
        try:
            return json.loads(result)
        except:
            return {"error": "Failed to parse response", "raw": result}
    return {"error": "Unexpected response format"}


def CommentSet(addr: str, text: str) -> dict:
    """
    Set a comment at the specified address in x64dbg.
    Comments appear in the disassembly view next to the instruction.
    
    Parameters:
        addr: Address to set the comment at (hex format, e.g. "0x1400010a0")
        text: Comment text
    
    Returns:
        Dictionary with success status and address
    """
    result = _get_or_body("Comment/Set", {"addr": addr, "text": text}, "text")
    if isinstance(result, dict):
        return result
    elif isinstance(result, str):
        try:
            return json.loads(result)
        except:
            return {"error": "Failed to parse response", "raw": result}
    return {"error": "Unexpected response format"}

def CommentGet(addr: str) -> dict:
    """
    Get the comment at the specified address.
    
    Parameters:
        addr: Address to query (hex format, e.g. "0x1400010a0")
    
    Returns:
        Dictionary with:
        - address: The queried address
        - found: Whether a comment exists
        - comment: The comment text
    """
    result = safe_get("Comment/Get", {"addr": addr})
    if isinstance(result, dict):
        return result
    elif isinstance(result, str):
        try:
            return json.loads(result)
        except:
            return {"error": "Failed to parse response", "raw": result}
    return {"error": "Unexpected response format"}


@mcp.tool()
def GetRegisterDump() -> dict:
    """
    Get a complete dump of all CPU registers in one call.
    Returns general purpose registers, segment registers, debug registers,
    flags, and last error/status information.
    
    Much more efficient than reading registers individually.
    
    Returns:
        Dictionary with all register values (cax/ccx/cdx/cbx/csp/cbp/csi/cdi,
        r8-r15 on x64, cip, eflags, segment regs, debug regs, flags object,
        lastError, lastStatus)
    """
    result = safe_get("RegisterDump")
    if isinstance(result, dict):
        return result
    elif isinstance(result, str):
        try:
            return json.loads(result)
        except:
            return {"error": "Failed to parse response", "raw": result}
    return {"error": "Unexpected response format"}


@mcp.tool()
def SetHardwareBreakpoint(addr: str, type: str = "execute") -> dict:
    """
    Set a hardware breakpoint at the specified address.
    Hardware breakpoints use CPU debug registers (limited to 4 simultaneous).
    
    Parameters:
        addr: Address to set the breakpoint at (hex format, e.g. "0x1400010a0")
        type: Breakpoint type - "execute" (default), "access" (read/write), or "write" (write only)
    
    Returns:
        Dictionary with success status and address
    """
    result = safe_get("Debug/SetHardwareBreakpoint", {"addr": addr, "type": type})
    if isinstance(result, dict):
        return result
    elif isinstance(result, str):
        try:
            return json.loads(result)
        except:
            return {"error": "Failed to parse response", "raw": result}
    return {"error": "Unexpected response format"}

@mcp.tool()
def DeleteHardwareBreakpoint(addr: str) -> dict:
    """
    Delete a hardware breakpoint at the specified address.
    
    Parameters:
        addr: Address of the hardware breakpoint to delete (hex format)
    
    Returns:
        Dictionary with success status and address
    """
    result = safe_get("Debug/DeleteHardwareBreakpoint", {"addr": addr})
    if isinstance(result, dict):
        return result
    elif isinstance(result, str):
        try:
            return json.loads(result)
        except:
            return {"error": "Failed to parse response", "raw": result}
    return {"error": "Unexpected response format"}


@mcp.tool()
def EnumTcpConnections() -> dict:
    """
    Enumerate all TCP connections of the debugged process.
    Useful for analyzing network activity and identifying which remote endpoints feed
    untrusted input into the process.
    
    Returns:
        Dictionary with:
        - count: Number of connections
        - connections: List of connection objects with remoteAddress, remotePort,
          localAddress, localPort, and state
    """
    result = safe_get("EnumTcpConnections")
    if isinstance(result, dict):
        return result
    elif isinstance(result, str):
        try:
            return json.loads(result)
        except:
            return {"error": "Failed to parse response", "raw": result}
    return {"error": "Unexpected response format"}


def GetPatchList() -> dict:
    """
    Enumerate all memory patches applied in the current debugging session.
    Shows original and patched byte values for each patched address.
    
    Returns:
        Dictionary with:
        - count: Number of patches
        - patches: List of patch objects with module, address, oldByte, newByte
    """
    result = safe_get("Patch/List")
    if isinstance(result, dict):
        return result
    elif isinstance(result, str):
        try:
            return json.loads(result)
        except:
            return {"error": "Failed to parse response", "raw": result}
    return {"error": "Unexpected response format"}

def GetPatchAt(addr: str) -> dict:
    """
    Check if a specific address has been patched and get patch details.
    
    Parameters:
        addr: Address to check (hex format, e.g. "0x1400010a0")
    
    Returns:
        Dictionary with:
        - address: The queried address
        - patched: Whether the address is patched
        - module: Module name (if patched)
        - oldByte: Original byte value (if patched)
        - newByte: Patched byte value (if patched)
    """
    result = safe_get("Patch/Get", {"addr": addr})
    if isinstance(result, dict):
        return result
    elif isinstance(result, str):
        try:
            return json.loads(result)
        except:
            return {"error": "Failed to parse response", "raw": result}
    return {"error": "Unexpected response format"}


@mcp.tool()
def EnumHandles() -> dict:
    """
    Enumerate all open handles in the debugged process.
    Returns handle values, types, access rights, names, and type names.
    Useful for analyzing file handles, registry keys, mutexes, events, etc.
    
    Returns:
        Dictionary with:
        - count: Number of handles
        - handles: List of handle objects with handle (hex), typeNumber,
          grantedAccess (hex), name, and typeName
    """
    result = safe_get("EnumHandles")
    if isinstance(result, dict):
        return result
    elif isinstance(result, str):
        try:
            return json.loads(result)
        except:
            return {"error": "Failed to parse response", "raw": result}
    return {"error": "Unexpected response format"}

import argparse


def main_cli():
    parser = argparse.ArgumentParser(description="x64dbg MCP CLI wrapper")

    parser.add_argument("tool", help="Tool/function name (e.g. ExecCommand, RegisterGet, MemoryRead)")
    parser.add_argument("args", nargs="*", help="Arguments for the tool")
    parser.add_argument("--x64dbg-url", dest="x64dbg_url", default=os.getenv("X64DBG_URL"), help="x64dbg HTTP server URL")
    parser.add_argument(_ALLOW_REMOTE_FLAG, dest="allow_remote", action="store_true",
                        help="Allow a plugin URL that is not on this machine (plain HTTP)")

    opts = parser.parse_args()

    if opts.x64dbg_url:
        set_x64dbg_server_url(opts.x64dbg_url)
    if opts.allow_remote:
        global allow_remote
        allow_remote = True

    # Map CLI call → actual MCP tool function
    if opts.tool in globals():
        func = globals()[opts.tool]
        if callable(func):
            try:
                # Try to unpack args dynamically
                result = func(*opts.args)
                print(json.dumps(result, indent=2))
            except TypeError as e:
                print(f"Error calling {opts.tool}: {e}")
        else:
            print(f"{opts.tool} is not callable")
    else:
        print(f"Unknown tool: {opts.tool}")


# ============================================================================
#  VULN-RESEARCH HELPERS (added) — encapsulate the painful x64dbg patterns:
#  software breakpoint + run (HW breakpoints can suspend at CRT init),
#  arch-aware argument reading, smart string deref. No StepInWithDisasm.
#  All built on the existing primitives above.
# ============================================================================
def _vr_hexint(v):
    try:
        if isinstance(v, int):
            return v
        s = str(v).strip().strip('"').strip()
        return int(s, 16)
    except Exception:
        try:
            return int(str(v))
        except Exception:
            return None


def _vr_is_x64(dump: dict) -> bool:
    return isinstance(dump, dict) and ("r8" in dump or "r15" in dump)


def _vr_read_bytes(addr: int, size: int) -> bytes | None:
    raw = _memory_read_hex(hex(addr), str(size))
    return None if _bridge_failure(raw) else bytes.fromhex(raw)


def _vr_read_ptr(addr: int, size: int):
    data = _vr_read_bytes(addr, size)
    if not data or len(data) < size:
        return None
    return int.from_bytes(data[:size], "little")


def _vr_reg(dump: dict, *names):
    """x64dbg bridges expose either arch-neutral names (ccx/cdx/csp) or native ones (rcx/ecx).
    Try every spelling instead of silently returning None."""
    for n in names:
        if n in dump and dump[n] not in (None, ""):
            return dump[n]
    lowered = {str(k).lower(): v for k, v in dump.items()}
    for n in names:
        v = lowered.get(n.lower())
        if v not in (None, ""):
            return v
    return None


_VR_TEXTY = set(range(0x20, 0x7F)) | {0x09, 0x0A, 0x0D}


def _vr_printable(s: str, min_len: int = 2) -> bool:
    if not s or len(s) < min_len:
        return False
    return all(ord(c) in _VR_TEXTY for c in s)


def _vr_decode_utf16(data: bytes) -> str:
    out = []
    for i in range(0, len(data) - 1, 2):
        if data[i] == 0 and data[i + 1] == 0:
            break
        try:
            ch = data[i:i + 2].decode("utf-16le")
        except Exception:
            break
        out.append(ch)
    return "".join(out)


def _vr_looks_utf16(data: bytes) -> bool:
    """Wide strings alternate ASCII byte / null byte. Check the first few pairs."""
    pairs = min(6, len(data) // 2)
    if pairs < 2:
        return False
    hits = sum(1 for i in range(pairs) if data[2 * i] != 0 and data[2 * i + 1] == 0)
    return hits >= max(2, pairs - 1)


def _read_string(addr: str, max_len: int = 256) -> dict[str, Any]:
    """ReadStringSmart's reading, without the debuggee header: x64dbg's own detection first,
    then the raw bytes as UTF-16LE (when they alternate char/null) or ASCII."""
    s = StringGetAt(addr)
    if isinstance(s, dict) and s.get("found") and s.get("string"):
        return {"address": addr, "string": s.get("string", ""), "method": "x64dbg"}

    start = _vr_hexint(addr)
    if start is None:
        return {"address": addr, "string": "", "method": "none", "error": "invalid address"}
    data = _vr_read_bytes(start, max_len)
    if not data:
        return {"address": addr, "string": "", "method": "none"}

    if _vr_looks_utf16(data):
        wide = _vr_decode_utf16(data)
        if _vr_printable(wide):
            return {"address": addr, "string": wide, "method": "utf16",
                    "truncated": len(wide) * 2 >= max_len - 2}

    narrow = data.split(b"\x00")[0].decode("latin-1", "ignore")
    if _vr_printable(narrow):
        return {"address": addr, "string": narrow, "method": "ascii",
                "truncated": len(narrow) >= max_len - 1}

    wide = _vr_decode_utf16(data)
    if _vr_printable(wide):
        return {"address": addr, "string": wide, "method": "utf16"}
    return {"address": addr, "string": "", "method": "none"}


@mcp.tool()
def ReadStringSmart(addr: str, max_len: int = 256) -> dict:
    """Read a string at an address: try x64dbg's own detection first, then decode raw memory as
    UTF-16LE or ASCII. Handy to read the path/command pointed to by a call argument. addr in hex.

    UTF-16 is attempted BEFORE ASCII when the bytes alternate char/null, because most Windows APIs
    are W variants and a naive ASCII read truncates a wide string to its first character.
    Returns: JSON with `debuggee` (`state`, `pid`, `image`), `address`, `string`, `method` and
    `region` (image_readonly means a module's constant data, such as a .rdata string: static
    content, not a runtime observation; image_writable, not_image: heap or stack)."""
    res = _read_string(addr, max_len)
    verdict = _classify_process_state(confirm_exit=False)
    modules = _module_list() if verdict.get("state") in ("paused", "running") else None
    region = _region_of(_vr_hexint(addr), modules)
    out = {"debuggee": _debuggee(verdict, modules), **res, "region": region}
    if region in STATIC_REGIONS:
        out["note"] = _REGION_NOTE
    return out


#: What a dynamic tool answers when the debuggee is not there to work on, per state.
_NOT_THERE = {
    "no_debuggee": "x64dbg has no debuggee (nothing loaded, or the process ended): nothing was "
                   "set or run. Load the target in x64dbg (ask the operator: wait_for_reload), "
                   "then call x64dbg_state.",
    "terminated": "the debuggee has ended: nothing was set or run. Load the target again, then "
                  "call x64dbg_state.",
    "unknown": "the debugger's state is inconclusive: nothing was set or run. Call x64dbg_state "
               "and retry once it answers paused or running.",
}


#: How long after Debug/Run a pause at the old place is taken for the old stop (`_wait_for_break`):
#: the plugin answers Debug/Run before x64dbg has resumed the debuggee.
STALE_GRACE = 1.0


def _wait_for_break(timeout_seconds: int, poll_interval_ms: int = 200,
                    seen_alive: bool = False, deadline: float | None = None,
                    stale_cip: int | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
    """(WaitForBreak's answer, the last state verdict). `seen_alive`: the caller saw the
    debuggee running or paused before the wait (BreakAndInspect), so a debuggee gone in the
    first poll ended, it was not missing. `deadline`: the end of a wait that began
    `timeout_seconds` before it (BreakAndInspect waiting again after a startup stop); by
    default `timeout_seconds` from now. `stale_cip`: where the debuggee was paused when it was
    told to run; a pause still there in the first STALE_GRACE seconds, before it was seen
    running, is that old stop read too early, not a new one (after that, a new stop at the
    same place: a loop back to it)."""
    deadline = deadline or time.time() + max(1, int(timeout_seconds))
    interval = max(0.05, poll_interval_ms / 1000.0)
    last: dict[str, Any] = {}
    ran, settled = False, time.time() + STALE_GRACE
    while time.time() < deadline:
        last = _classify_process_state(confirm_exit=False)
        if last.get("last_event") == "single_negative_probe":
            # One probe says no debuggee: ask again, confirmed by a second probe, so a debuggee
            # that died before the breakpoint (the crash a fuzzed input causes) is said so now,
            # not after the whole timeout as "never reached". One negative is still not an exit.
            last = _classify_process_state(confirm_exit=True)
        state = last.get("state")
        if state == "paused" and not ran and stale_cip is not None \
                and _vr_hexint(last.get("cip")) == stale_cip and time.time() < settled:
            time.sleep(interval)
            continue
        if state == "paused":
            return {"paused": True, "state": state, "cip": last.get("cip"),
                    "waited_seconds": round(timeout_seconds - (deadline - time.time()), 2)}, last
        if state == "running":
            seen_alive = ran = True
        if state == "no_debuggee":
            if seen_alive:
                return {"paused": False, "state": "terminated",
                        "note": "the debuggee exited before the breakpoint was hit"}, \
                    {**last, "state": "terminated"}
            return {"paused": False, "state": "no_debuggee",
                    "note": "x64dbg has no debuggee: nothing is loaded, so nothing can break. "
                            "Load the target in x64dbg, then call x64dbg_state."}, last
        time.sleep(interval)
    return {"paused": False, "state": last.get("state", "unknown"), "timeout": True,
            "note": f"still not paused after {timeout_seconds}s: the breakpoint was probably never "
                    "reached, or the process is waiting on input"}, last


@mcp.tool()
def WaitForBreak(timeout_seconds: int = 30, poll_interval_ms: int = 200) -> dict:
    """Block until the debuggee is actually PAUSED (breakpoint hit), or the timeout expires.

    This is the missing synchronization primitive: Debug/Run returns as soon as the bridge accepts
    the command, so reading registers straight afterwards samples a still-running process and yields
    plausible-looking garbage. Always call this between DebugRun() and any register/memory read.
    Stops at once when x64dbg has no debuggee (`state` no_debuggee) or the debuggee ends
    (`state` terminated): there is nothing to wait for."""
    return _wait_for_break(timeout_seconds, poll_interval_ms)[0]


#: The most characters of one argument read as a string: 16 arguments stay well below the
#: manifest's max_output_chars, so the JSON reply is never cut and stays parseable (W4-4).
AS_STRING_CAP = 512
#: Where the arguments are read (ReadCallArguments' `at`).
#: ReadCallArguments' `at`: an enum a small model reads, with a pattern the contract checks.
LAYOUTS = ("auto", "function_entry", "call_site")


def _layout_at(cip: int | None, at: str) -> tuple[str, str]:
    """(layout, why) for reading the arguments at `cip`. `function_entry`: the call has been
    made (the return address is on the stack); `call_site`: the debuggee is stopped ON the call
    instruction (the arguments are pushed, the return address is not). `auto` reads the
    instruction at cip: a `call` is a call site, anything else a function entry."""
    if at in ("function_entry", "call_site"):
        return at, "as asked"
    if cip is None:
        return "function_entry", "assumed: cip is unreadable"
    try:
        instr = _vr_instruction(cip)
    except Exception:  # noqa: BLE001 - an unreadable instruction is an assumption, said so
        instr = ""
    if not instr:
        return "function_entry", "assumed: the instruction at cip could not be read"
    if re.match(r"\A\s*call\b", instr, re.IGNORECASE):
        return "call_site", "the instruction at cip is a call"
    return "function_entry", "the instruction at cip is not a call"


def _vr_instruction(addr: int) -> str:
    """The disassembly text of the one instruction at `addr`, or ""."""
    rows = DisasmGetInstructionRange(hex(addr), 1)
    row = rows[0] if isinstance(rows, list) and rows else None
    if not isinstance(row, dict) or row.get("error"):
        return ""
    for key in ("instruction", "mnemonic", "text", "disasm"):
        if isinstance(row.get(key), str) and row[key].strip():
            return row[key]
    return ""


def _read_call_arguments(dump: dict[str, Any], count: int, as_strings: bool,
                         at: str = "auto") -> dict[str, Any]:
    """ReadCallArguments' reading from a register dump already taken at the stop."""
    x64 = _vr_is_x64(dump)
    sp = _vr_hexint(_vr_reg(dump, "csp", "rsp", "esp"))
    if sp is None:
        return {"error": "cannot read the stack pointer from the register dump",
                "detail": "is the debuggee paused? call x64dbg_state"}
    layout, why = _layout_at(_cip_of(dump), at)
    entry_layout = layout == "function_entry"
    args = []
    if x64:
        # Microsoft x64: rcx, rdx, r8, r9, then the stack above the 32-byte shadow space; at the
        # entry the return address sits below it too.
        regs = [_vr_reg(dump, "ccx", "rcx"), _vr_reg(dump, "cdx", "rdx"),
                _vr_reg(dump, "r8"), _vr_reg(dump, "r9")]
        first = sp + (0x28 if entry_layout else 0x20)
        for i in range(count):
            args.append(_vr_hexint(regs[i]) if i < 4 else _vr_read_ptr(first + (i - 4) * 8, 8))
    else:
        # x86 stdcall/cdecl: every argument on the stack; at the entry above the return address.
        first = sp + (4 if entry_layout else 0)
        for i in range(count):
            args.append(_vr_read_ptr(first + i * 4, 4))
    out = []
    for i, v in enumerate(args):
        entry = {"index": i + 1, "value": hex(v) if isinstance(v, int) else None}
        if as_strings and isinstance(v, int) and v:
            st = _read_string(hex(v))
            text = st.get("string") if isinstance(st, dict) else None
            if text:
                text = str(text)
                entry["as_string"] = text[:AS_STRING_CAP]
                if len(text) > AS_STRING_CAP:
                    entry["as_string_truncated"] = True
        out.append(entry)
    return {"arch": "x64" if x64 else "x86", "csp": hex(sp), "layout": layout,
            "layout_basis": why, "arguments": out}


@mcp.tool()
def ReadCallArguments(count: Annotated[int, Field(
                          ge=1, le=16, description="Arguments to read (1-16).")] = 4,
                      as_strings: Annotated[bool, Field(
                          description="Also read each non-null argument as a string (UTF-16 or "
                                      "ASCII) when it points to one.")] = True,
                      at: Annotated[str, Field(
                          pattern=r"^(auto|function_entry|call_site)$", max_length=14,
                          json_schema_extra={"enum": list(LAYOUTS)},
                          description="Where the debuggee is stopped: 'function_entry' (a "
                                      "breakpoint on the function), 'call_site' (stopped ON the "
                                      "call instruction), or 'auto' (read the instruction at "
                                      "cip: a call is a call site).")] = "auto") -> dict:
    """Use when the debuggee is paused at a function's entry (a breakpoint on a sink) or ON a
    call instruction: read the call arguments by the platform calling convention, without
    stepping. At a function entry the return address is on the stack (x86: [esp+4], [esp+8],
    ...; x64: rcx, rdx, r8, r9, then [rsp+0x28]...); on the call instruction it is not yet
    (x86: [esp], [esp+4], ...; x64: rcx, rdx, r8, r9, then [rsp+0x20]...).
    Returns: JSON with `debuggee` (`state`, `pid`, `image`), `arch`, `csp`, `layout` (the one
    used: function_entry or call_site), `layout_basis` and `arguments`: per argument its `index`,
    `value` and, when it points to text, `as_string` (the path, command or buffer the sink
    received; at most 512 characters, `as_string_truncated` when cut). Refused unless the
    debuggee is paused.
    Next: decide whether the attacker controls that value; x64dbg_state if the read fails."""
    verdict = _classify_process_state(confirm_exit=False)
    if verdict.get("state") != "paused":
        return _not_ready("the debuggee is not paused, so its registers and stack do not hold "
                          "the arguments of a call: nothing was read. Stop it at the call first "
                          "(BreakAndInspect), or call x64dbg_state.", verdict.get("state"))
    dump = GetRegisterDump()
    if not isinstance(dump, dict) or dump.get("error"):
        return {"error": "cannot read registers (process running, or not debugging?)",
                "raw": dump}
    res = _read_call_arguments(dump, count, as_strings, at)
    if res.get("error"):
        return res
    return _fit_reply({"debuggee": _debuggee(verdict), **res})


#: Seconds BreakAndInspect keeps for itself after its wait: setting and removing the breakpoint,
#: reading the registers and the strings.
BREAK_MARGIN = 20


def break_wait_ceiling() -> int:
    """The longest BreakAndInspect waits for its breakpoint: 90 s, and BREAK_MARGIN below the
    host's timeout for this server's calls (RETRACE_TOOL_TIMEOUT, set by ReTrace's host; 120 s,
    its default, when the server runs elsewhere), so its own answer beats the host's."""
    try:
        host = int(os.environ.get("RETRACE_TOOL_TIMEOUT", "") or 120)
    except ValueError:
        host = 120
    return max(1, min(90, host - BREAK_MARGIN))


def _set_failed(reply: Any) -> str:
    """Why the plugin did not set a breakpoint ("" when it did): a failure reply, or a text
    that says so ("Failed to set breakpoint")."""
    why = _bridge_failure(reply)
    if why:
        return why
    text = str(reply or "").strip()
    if not text or re.search(r"\b(fail|failed|error|invalid|cannot|unable)\b", text,
                             re.IGNORECASE):
        return _one_line(text or "(no answer)", 300)
    return ""


#: The most startup stops one BreakAndInspect continues past (`_startup_stop`).
MAX_PASSED_STOPS = 3
#: The most TLS callbacks read from the main image's TLS directory.
_TLS_CALLBACKS_MAX = 16
#: The exception codes of a breakpoint event (EXCEPTION_BREAKPOINT; STATUS_WX86_BREAKPOINT for a
#: 32-bit program under a 64-bit debugger). x64dbg records the event of every breakpoint it set
#: as the "last exception" (`cbUserBreakpoint`), which `ex.code()` / `ex.addr()` read.
_BREAKPOINT_CODES = (0x80000003, 0x4000001F)
#: The most characters of a reply with call arguments (`_fit_reply`): the manifest's
#: max_output_chars of BreakAndInspect and ReadCallArguments, and the same for
#: BreakAtApiAndInspect, which has no manifest cap (it is not a contracted tool).
BREAK_REPLY_CAP = 12000


def _u(data: bytes, at: int, size: int) -> int | None:
    """The little-endian unsigned integer of `size` bytes at `at` in `data`, or None."""
    return int.from_bytes(data[at:at + size], "little") if at + size <= len(data) else None


def _read_at(fd: int, offset: int, size: int) -> bytes:
    os.lseek(fd, offset, os.SEEK_SET)
    return os.read(fd, size)


def _image_startup(image: dict[str, Any] | None) -> tuple[int | None, set[int]]:
    """(entry, TLS callbacks) of the main image, read from its file on this machine: the file
    `image` was hashed from (the same path, the same file version as its `sha256`), relocated
    to the image's runtime `base`. (None, empty) when the image was not read here (`verified`
    not local, no hash) or the file is not that version any more. Never from the debuggee's
    memory, which the target can rewrite."""
    if not image or image.get("verified") != "local" or not image.get("sha256"):
        return None, set()
    path, base = image.get("path"), _vr_hexint(image.get("base"))
    if not isinstance(path, str) or base is None:
        return None, set()

    def version(st: os.stat_result) -> tuple:
        return (st.st_dev, st.st_ino, st.st_size, getattr(st, "st_mtime_ns", st.st_mtime))

    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) \
        | getattr(os, "O_NONBLOCK", 0)
    try:
        st = os.lstat(path)                  # the key `_hash_image` hashed the file under
        if _IMAGE_HASHES.get((path, *version(st))) != image["sha256"]:
            return None, set()
        fd = os.open(path, flags)
    except (OSError, ValueError):
        return None, set()
    try:
        if version(os.fstat(fd)) != version(st):
            return None, set()
        found = _pe_startup(fd, base)
        if version(os.fstat(fd)) != version(st):
            return None, set()
    except OSError:
        return None, set()
    finally:
        os.close(fd)
    return found


def _pe_startup(fd: int, base: int) -> tuple[int | None, set[int]]:
    """(entry, TLS callbacks) of the PE file open as `fd`, relocated from its preferred image
    base to `base`."""
    head = _read_at(fd, 0, 0x1000)
    pe = _u(head, 0x3C, 4) if head[:2] == b"MZ" else None
    if pe is None or head[pe:pe + 4] != b"PE\0\0":
        return None, set()
    nsec, optsize, opt = _u(head, pe + 6, 2), _u(head, pe + 20, 2), pe + 24
    magic = _u(head, opt, 2)
    if magic not in (0x10B, 0x20B) or nsec is None or optsize is None:
        return None, set()
    ptr = 4 if magic == 0x10B else 8
    preferred = _u(head, opt + 28, 4) if ptr == 4 else _u(head, opt + 24, 8)
    entry_rva = _u(head, opt + 16, 4)
    entry = base + entry_rva if entry_rva else None
    dirs = opt + (96 if ptr == 4 else 112)
    count = _u(head, dirs - 4, 4)                      # NumberOfRvaAndSizes
    tls_rva = _u(head, dirs + 9 * 8, 4) if count and count > 9 else None
    sections = [(_u(head, at + 12, 4), max(_u(head, at + 8, 4) or 0, _u(head, at + 16, 4) or 0),
                 _u(head, at + 20, 4), _u(head, at + 16, 4))
                for at in range(opt + optsize, opt + optsize + 40 * nsec, 40)
                if at + 40 <= len(head)]

    def offset(rva: int) -> int | None:
        for va, span, raw, rawsize in sections:
            if va is not None and va <= rva < va + span and rva - va < (rawsize or 0):
                return raw + rva - va
        return None

    if not tls_rva or preferred is None:
        return entry, set()
    at = offset(tls_rva)
    tls = _read_at(fd, at, 4 * ptr) if at is not None else b""
    table = _u(tls, 3 * ptr, ptr)                      # AddressOfCallBacks (a preferred VA)
    at = offset(table - preferred) if table and table > preferred else None
    raw = _read_at(fd, at, _TLS_CALLBACKS_MAX * ptr) if at is not None else b""
    callbacks: set[int] = set()
    for i in range(0, len(raw) - ptr + 1, ptr):
        callback = _u(raw, i, ptr)
        if not callback:
            break
        callbacks.add(callback - preferred + base)
    return entry, callbacks


def _breakpoint_rows() -> list[dict[str, Any]] | None:
    """Every breakpoint x64dbg lists (`type=all`, and `type=hardware` in case a plugin build's
    "all" leaves them out), or None when either list cannot be read."""
    rows: list[dict[str, Any]] = []
    for kind in ("all", "hardware"):
        listed = safe_get("Breakpoint/List", {"type": kind})
        found = listed.get("breakpoints") if isinstance(listed, dict) else None
        if not isinstance(found, list):
            return None
        rows += [r for r in found if isinstance(r, dict) and _vr_hexint(r.get("addr"))]
    return rows


def _startup_plan(modules: list[dict[str, Any]] | str | None,
                  image: dict[str, Any] | None, pid: int | None = None) -> dict[str, Any]:
    """What one BreakAndInspect may continue past, read once at its start, before it runs the
    debuggee: the main image's entry and TLS callbacks (`_image_startup`; the entry, else, from
    the module list or the main thread's start), x64dbg's one-shot breakpoints still pending
    (`pending`: its own entry and TLS breakpoints, set as one-shot when the process was created
    and gone once hit), whether the entry's is among them (the entry has not run), and the
    breakpoints set earlier (`kept`). A breakpoint list that cannot be read leaves both empty:
    nothing is passed and no stop is named as kept. With the debuggee's `pid`, an entry
    breakpoint seen pending is remembered (`_ENTRY_SEEN_PENDING`)."""
    entry, tls = _image_startup(image)
    if not entry:
        main = _main_module(modules) if isinstance(modules, list) else None
        entry = _vr_hexint(main.get("entry")) if main else None
    if not entry:
        threads = _thread_list_safe().get("threads")
        if isinstance(threads, list) and threads and all(isinstance(t, dict) for t in threads):
            first = next((t for t in threads if t.get("threadNumber") == 0), threads[0])
            entry = _vr_hexint(first.get("startAddress")) or None
    rows = _breakpoint_rows()
    enabled = [r for r in rows or () if r.get("enabled") is not False]
    pending = {_vr_hexint(r.get("addr")) for r in enabled
               if r.get("singleshoot") is True and not r.get("hitCount")}
    kept = {_vr_hexint(r.get("addr")) for r in enabled if r.get("singleshoot") is not True}
    if pid and entry and entry in pending:
        _ENTRY_SEEN_PENDING.pop((pid, entry), None)
        _ENTRY_SEEN_PENDING[(pid, entry)] = None
        while len(_ENTRY_SEEN_PENDING) > _ENTRY_SEEN_MAX:
            _ENTRY_SEEN_PENDING.pop(next(iter(_ENTRY_SEEN_PENDING)))
    return {"entry": entry, "tls": tls, "pending": pending, "kept": kept,
            "entry_pending": entry in pending, "kept_rows": _kept_rows(rows)}


#: The processes (pid, entry) whose entry breakpoint this bridge saw pending: once it is gone,
#: that entry has run (x64dbg deletes a one-shot breakpoint when it is hit). A fact about the
#: debugged process, not about a caller, so two callers share it safely; a restarted target is a
#: new pid. Without it nothing tells "the entry ran" from "x64dbg sets no entry breakpoint".
_ENTRY_SEEN_PENDING: dict[tuple[int, int], None] = {}
_ENTRY_SEEN_MAX = 64


#: The most rows of `breakpoints_kept` one reply lists; `breakpoints_kept_more` counts the rest.
KEPT_ROWS_MAX = 16
#: The breakpoint kinds x64dbg lists at an address that stops the target (a `dll` or
#: `exception` breakpoint's `addr` is not a code address).
_AT_ADDRESS = ("normal", "hardware", "memory")


def _kept_rows(rows: list[dict[str, Any]] | None) -> list[dict[str, Any]] | None:
    """x64dbg's enabled, not one-shot breakpoints at an address, sorted by address, each kind
    and address once (the `all` list also holds the hardware ones `_breakpoint_rows` asks for
    again): `{addr, module, type, hit_count}`, the module name as one line. x64dbg keeps them
    in its per-module database and sets them again at every launch, so any of them can stop
    the target before the sink. None when the list could not be read."""
    if rows is None:
        return None
    found: dict[tuple[str, int], dict[str, Any]] = {}
    for r in rows:
        addr = _vr_hexint(r.get("addr"))
        if r.get("enabled") is False or r.get("singleshoot") is True \
                or r.get("type") not in _AT_ADDRESS:
            continue
        found.setdefault((r["type"], addr), {
            "addr": hex(addr), "module": _one_line(str(r.get("module") or ""), 260),
            "type": r["type"], "hit_count": r.get("hitCount")})
    return [found[k] for k in sorted(found, key=lambda k: (k[1], k[0]))]


def _kept_fields(kept: list[dict[str, Any]] | None,
                 leave_out: int | None = None) -> dict[str, Any]:
    """`breakpoints_kept` (at most KEPT_ROWS_MAX rows of `kept`, without the one at
    `leave_out`) and `breakpoints_kept_more`; nothing when the list could not be read."""
    if kept is None:
        return {}
    rows = [dict(r) for r in kept if leave_out is None or r["addr"] != hex(leave_out)]
    return {"breakpoints_kept": rows[:KEPT_ROWS_MAX],
            "breakpoints_kept_more": max(0, len(rows) - KEPT_ROWS_MAX)}


def _stopped_by_breakpoint(cip: int) -> bool:
    """Whether the stop at `cip` is a breakpoint event there: x64dbg's last exception is a
    breakpoint at that address. False when it cannot be read (an older x64dbg without the
    `ex.*` expression functions): the stop is then not passed."""
    code = _parse_value(safe_get("Misc/ParseExpression", {"expression": "ex.code()"}))
    if code not in _BREAKPOINT_CODES:
        return False
    return _parse_value(safe_get("Misc/ParseExpression", {"expression": "ex.addr()"})) == cip


def _startup_stop(cip: int, plan: dict[str, Any], passed: list[dict[str, str]]) -> str:
    """Why the stop at `cip` is one of x64dbg's own startup stops and may be continued past
    ("" when it is not). All of: a one-shot breakpoint x64dbg had pending at `cip` when the call
    began, never passed before in this call; `cip` the main image's entry, or one of its TLS
    callbacks (read from the file) while the entry had not run when the call began and has not
    been passed since; and the stop a breakpoint event at `cip`, not an exception
    (`_stopped_by_breakpoint`)."""
    seen = {_vr_hexint(p["at"]) for p in passed}
    if cip in seen or cip not in plan["pending"] or len(passed) >= MAX_PASSED_STOPS:
        return ""
    if cip == plan["entry"]:
        why = "x64dbg's entry breakpoint on the main module"
    elif cip in plan["tls"] and plan["entry_pending"] and plan["entry"] not in seen:
        why = "x64dbg's breakpoint on a TLS callback of the main image"
    else:
        return ""
    return why if _stopped_by_breakpoint(cip) else ""


def _reply_size(out: dict[str, Any]) -> int:
    """How many characters the client receives of `out` (FastMCP's JSON of the shown value)."""
    import pydantic_core

    return len(pydantic_core.to_json(_visible_data(out), fallback=str, indent=2))


def _fit_reply(out: dict[str, Any], cap: int = BREAK_REPLY_CAP) -> dict[str, Any]:
    """`out` cut to fit `cap` characters as the client receives it: first the last rows of
    `breakpoints_kept` go (counted in `breakpoints_kept_more`), then the arguments' `as_string`
    texts are shortened, longest first, each marked `as_string_truncated`; nothing else (the
    identity, the breakpoint, why it was missed) is ever cut."""
    def size() -> int:
        return _reply_size(out)

    kept = out.get("breakpoints_kept") or []
    while kept and size() > cap:
        kept.pop()
        out["breakpoints_kept_more"] += 1
    args = [a for a in out.get("arguments") or [] if isinstance(a.get("as_string"), str)]
    while args and (excess := size() - cap) > 0:
        longest = max(args, key=lambda a: len(a["as_string"]))
        text = longest["as_string"]
        keep = max(0, len(text) - max(excess, len(text) // 4, 16))
        longest["as_string"] = text[:keep]
        longest["as_string_truncated"] = True
        if not keep:
            del longest["as_string"]
            args.remove(longest)
    return out


#: Where GetLastError's value is in the thread's TEB (LastErrorValue), by `x64`.
_TEB_LAST_ERROR = {False: 0x34, True: 0x68}
#: The names `read_return` gives a few GetLastError values (`last_error_name`; null otherwise).
LAST_ERROR_NAMES = {0: "SUCCESS", 2: "FILE_NOT_FOUND", 3: "PATH_NOT_FOUND", 5: "ACCESS_DENIED",
                    32: "SHARING_VIOLATION", 87: "INVALID_PARAMETER"}
#: Why `read_return` read no return (`returned: false`), by code: `return_note`.
_RETURN_NOTES = {
    "unreadable": "the return address could not be read at the hit: nothing was run after it.",
    "not_set": "x64dbg did not set a breakpoint at the return address {at}: nothing was run "
               "after the hit.",
    "timeout": "the call did not return to {at} before the wait was over (it may block, or "
               "wait for input). Call x64dbg_state.",
    "ended": "the debuggee ended before the call returned to {at}.",
    "stopped": "the debuggee stopped at {cip} before the call returned to {at} (another "
               "breakpoint, or an exception). Call x64dbg_state.",
    "other_thread": "a different thread or frame reached the return address first; the "
                    "inspected call's return was not read.",
}


def _thread_id() -> int | None:
    """The id of the thread the debuggee is stopped in (x64dbg's `tid()`), or None."""
    return _parse_value(safe_get("Misc/ParseExpression", {"expression": "tid()"}))


def _return_address(dump: dict[str, Any], layout: str | None, cip: int, x64: bool) -> int | None:
    """Where the call stopped at `cip` returns to: at a function's entry, the address on top of
    the stack; on the call instruction, the instruction after it."""
    if layout == "call_site":
        rows = DisasmGetInstructionRange(hex(cip), 1)
        row = rows[0] if isinstance(rows, list) and rows else None
        size = row.get("size") if isinstance(row, dict) else None
        return cip + size if isinstance(size, int) and size > 0 else None
    sp = _vr_hexint(_vr_reg(dump, "csp", "rsp", "esp"))
    return _vr_read_ptr(sp, 8 if x64 else 4) if sp is not None else None


def _returned(dump: dict[str, Any], at: str, x64: bool) -> dict[str, Any]:
    """read_return's fields at the return: EAX/RAX, and GetLastError read from the TEB."""
    value = _vr_hexint(_vr_reg(dump, "cax", "rax", "eax"))
    teb = _parse_value(safe_get("Misc/ParseExpression", {"expression": "teb()"}))
    error = _vr_read_ptr(teb + _TEB_LAST_ERROR[x64], 4) if teb else None
    return {"returned": True, "return_at": at,
            "return_value": hex(value) if value is not None else None,
            "last_error": hex(error) if error is not None else None,
            "last_error_name": LAST_ERROR_NAMES.get(error)}


def _run_to_return(dump: dict[str, Any], layout: str | None, plan: dict[str, Any],
                   passed: list[dict[str, str]], deadline: float,
                   timeout_seconds: int) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """(read_return's fields, the state verdict after the run, None when nothing ran), from a
    hit whose registers are `dump`: a breakpoint at the return address, the debuggee run to it
    within the call's `deadline` (startup stops passed as before, into `passed`), the return
    value and GetLastError read there. The stop at the return counts only in the thread of the
    hit, in its caller's frame: the stack pointer above the hit's (at a call site, where nothing
    was pushed yet, not below it); else `other_thread`. The breakpoint is removed on every path;
    one x64dbg kept there from earlier (`plan["kept"]`) is neither set nor removed."""
    x64 = _vr_is_x64(dump)
    cip = _cip_of(dump)
    thread = _thread_id()
    sp = _vr_hexint(_vr_reg(dump, "csp", "rsp", "esp"))
    ret = _return_address(dump, layout, cip, x64) if cip else None
    if not ret:
        return {"returned": False, "return_at": None,
                "return_note": _RETURN_NOTES["unreadable"]}, None
    at = hex(ret)
    ours = ret not in plan["kept"]
    before_run = cip
    try:
        # Removed in `finally` even when the plugin's answer says it was not set.
        if ours and _set_failed(DebugSetBreakpoint(at)):
            return {"returned": False, "return_at": at,
                    "return_note": _RETURN_NOTES["not_set"].format(at=at)}, None
        while True:
            DebugRun()
            wait, verdict = _wait_for_break(timeout_seconds, seen_alive=True, deadline=deadline,
                                            stale_cip=before_run)
            if not wait.get("paused"):
                note = _RETURN_NOTES["timeout" if wait.get("timeout") else "ended"]
                return {"returned": False, "return_at": at,
                        "return_note": note.format(at=at)}, verdict
            now = GetRegisterDump()
            here = _cip_of(now)
            if here == ret:
                now_sp = _vr_hexint(_vr_reg(now, "csp", "rsp", "esp"))
                caller = now_sp is not None and sp is not None and (
                    now_sp >= sp if layout == "call_site" else now_sp > sp)
                if thread is not None and _thread_id() == thread and caller:
                    return _returned(now, at, x64), verdict
                return {"returned": False, "return_at": at,
                        "return_note": _RETURN_NOTES["other_thread"]}, verdict
            why = _startup_stop(here, plan, passed) if here else ""
            if why and time.time() < deadline:
                passed.append({"at": hex(here), "why": why})
                before_run = here
                continue
            return {"returned": False, "return_at": at, "return_note": _RETURN_NOTES[
                "stopped"].format(at=at, cip=hex(here) if here else "an unreadable address")}, \
                verdict
    finally:
        if ours:
            try:
                DebugDeleteBreakpoint(at)
            except Exception:  # noqa: BLE001
                pass


@mcp.tool()
def BreakAndInspect(addr: Annotated[str, Field(
                        pattern=r"^[ \t]*(?:0[xX])?[0-9a-fA-F]{1,16}[ \t]*$",
                        description="Address to stop at, in hex: a sink's entry (e.g. "
                                    "'0x7ff6a1b21000') or a call instruction that calls it.")],
                    arg_count: Annotated[int, Field(
                        ge=1, le=16, description="Arguments to read once hit (1-16).")] = 4,
                    as_strings: Annotated[bool, Field(
                        description="Also read each argument as a string when it points to "
                                    "one.")] = True,
                    timeout_seconds: Annotated[int, Field(
                        ge=1, le=90,
                        description="Seconds to wait for the breakpoint to be hit (1-90; "
                                    "lowered to stay under the host's timeout).")] = 30,
                    keep_breakpoint: Annotated[bool, Field(
                        description="Leave the breakpoint set afterwards (default: removed).")
                    ] = False,
                    read_return: Annotated[bool, Field(
                        description="Once hit, also run to the caller's return address and "
                                    "read the return value and GetLastError.")] = False) -> dict:
    """Confirm a sink at runtime: set a software breakpoint at an address, RESUME the debuggee
    until it is hit, then read the call arguments. The target runs. x64dbg's own entry and
    TLS-callback breakpoints are passed within the same wait (at most 3); nothing runs when
    x64dbg has no debuggee.
    read_return=true also runs to the caller and reads the return value and GetLastError (did
    CreateFileA fail? 0xFFFFFFFF with last_error 2 means the file is missing).
    Returns: JSON with `debuggee` (`state`, `pid`, `image`: check its `sha256` is the
    target's), `breakpoint`, `hit` and, when hit, `stopped_at`, `arch`, `layout`, `arguments`;
    with read_return, `returned`, `return_at`, `return_value`, `last_error`, `last_error_name`
    (`return_note` says why not returned); `passed_stops`, the startup stops passed;
    `deadline_during_resume` if the wait ran out after one. `hit` is true only with cip at
    the breakpoint; "unverified" when cip could not be read; false with why otherwise.
    Next: if an argument is attacker-controlled, record the observation; BreakAtApiAndInspect
    to break on an imported API by name."""
    timeout_seconds = max(1, min(int(timeout_seconds), break_wait_ceiling()))
    target = _vr_hexint(addr)
    if target is None:
        return {"error": f"invalid address: {addr}"}
    bp = hex(target)
    started = time.time()
    # Every plugin request of this call ends before the host gives up on it: the wait, then at
    # most BREAK_MARGIN less a reserve for removing the breakpoint and answering.
    call_end = _CALL_END.set(started + timeout_seconds + BREAK_MARGIN - 5)
    try:
        return _fit_reply(_break_and_inspect(target, bp, arg_count, as_strings, timeout_seconds,
                                             keep_breakpoint, started, read_return))
    finally:
        _CALL_END.reset(call_end)


def _break_and_inspect(target: int, bp: str, arg_count: int, as_strings: bool,
                       timeout_seconds: int, keep_breakpoint: bool,
                       started: float, read_return: bool) -> dict[str, Any]:
    """BreakAndInspect's work, under its call deadline."""
    before = _classify_process_state(confirm_exit=True)
    state = str(before.get("state") or "unknown")
    if state not in ("paused", "running"):
        return _not_ready(_NOT_THERE.get(state, _NOT_THERE["unknown"]), state)
    # Read once, before anything runs: the main image (reused in every answer of this call) and
    # what may be continued past.
    modules = _module_list()
    image = _image_info(modules)
    plan = _startup_plan(modules, image, before.get("pid"))

    def debuggee(verdict: dict[str, Any]) -> dict[str, Any]:
        live = verdict.get("state") in ("paused", "running")
        return {"state": verdict.get("state"), "pid": verdict.get("pid"),
                "image": image if live else None}

    # The breakpoints x64dbg keeps, as listed when the call began; its own one left out.
    kept = _kept_fields(plan["kept_rows"], leave_out=target)

    set_res = DebugSetBreakpoint(bp)
    failed = _set_failed(set_res)
    if failed:
        return _not_ready(f"x64dbg did not set the breakpoint at {bp} ({_one_line(failed, 300)}): "
                          "nothing was run. Check that the address is code mapped in the "
                          "debuggee (GetModuleList gives the runtime bases).")
    deadline = started + timeout_seconds
    passed: list[dict[str, str]] = []
    # Where the debuggee was paused before each run: a reading still there right after the run
    # is the old stop, not a new one.
    before_run = _vr_hexint(before.get("cip")) if state == "paused" else None
    # Removed at the end unless asked to keep it, or x64dbg kept one there already: setting a
    # breakpoint where one is succeeds, so removing it would delete the operator's.
    ours = not keep_breakpoint and target not in plan["kept"]
    try:
        while True:
            DebugRun()
            wait, verdict = _wait_for_break(timeout_seconds, seen_alive=True, deadline=deadline,
                                            stale_cip=before_run)
            stops = {**kept, **({"passed_stops": passed} if passed else {})}
            if not wait.get("paused"):
                cut = {"deadline_during_resume": True} if passed and wait.get("timeout") else {}
                return {"debuggee": debuggee(verdict), "breakpoint": bp, "hit": False,
                        "set_result": set_res, **wait, **stops, **cut}

            dump = GetRegisterDump()
            cip = _cip_of(dump)
            if cip is None:
                return {"debuggee": debuggee(verdict), "breakpoint": bp, "hit": "unverified",
                        "stopped_at": None,
                        "note": "the debuggee paused, but its instruction pointer could not be "
                                "read from the register dump, so it is not known where: no "
                                "arguments were read. Call x64dbg_state.", **stops}
            if cip == target:
                res = _read_call_arguments(dump, arg_count, as_strings)
                if read_return:
                    if ours:
                        # Gone before the run on: another thread calling the sink would stop it.
                        ours = False
                        DebugDeleteBreakpoint(bp)
                    back, after = _run_to_return(dump, res.get("layout"), plan, passed,
                                                 deadline, timeout_seconds)
                    verdict = after or verdict
                    stops = {**kept, **({"passed_stops": passed} if passed else {})}
                    res = {**res, **back}
                return {"debuggee": debuggee(verdict), "breakpoint": bp, "hit": True,
                        "stopped_at": hex(cip), **res, **stops}
            if cip in plan["kept"]:
                return {"debuggee": debuggee(verdict), "breakpoint": bp, "hit": False,
                        "stopped_at": hex(cip),
                        "error": f"the debuggee stopped at {hex(cip)}, a breakpoint kept from an "
                                 "earlier call (or set with DebugSetBreakpoint), before reaching "
                                 f"{bp}. Arguments not read.",
                        "hint": "if it is not part of your check, disable it (DisableBreakpoints "
                                f"addrs=[\"{hex(cip)}\"]; it stays in x64dbg's list), or delete "
                                f"it if you set it (DebugDeleteBreakpoint addr={hex(cip)}); then "
                                "call again", **stops}
            why = _startup_stop(cip, plan, passed)
            if why and time.time() < deadline:
                passed.append({"at": hex(cip), "why": why})
                before_run = cip
                continue
            out = {"debuggee": debuggee(verdict), "breakpoint": bp, "hit": False,
                   "stopped_at": hex(cip),
                   "error": "the debuggee paused somewhere other than the breakpoint (another "
                            "breakpoint, or an exception). Arguments not read.",
                   "hint": "inspect with x64dbg_state / GetCallStack()", **stops}
            if why:
                out["error"] = (f"the debuggee stopped at {why} ({hex(cip)}) and the wait was "
                                "over before it could be continued. Arguments not read.")
                out["deadline_during_resume"] = True
            return out
    finally:
        if ours:
            try:
                DebugDeleteBreakpoint(bp)
            except Exception:  # noqa: BLE001
                pass


@mcp.tool()
def BreakAtApiAndInspect(module: str, api: str, arg_count: int = 4, as_strings: bool = True,
                         timeout_seconds: int = 30, keep_breakpoint: bool = False,
                         read_return: bool = False) -> dict:
    """Resolve an imported API (e.g. module="kernel32.dll", api="CreateProcessA"), set a SOFTWARE
    breakpoint on it, run until it is called, and dump the arguments — e.g. to see the actual
    command line / path passed to CreateProcess / WinExec / ShellExecute. The reliable way to
    confirm a command-injection or untrusted-search-path sink at runtime. read_return=true also
    runs to the caller and reads the return value and GetLastError (did CreateFileA fail?
    0xFFFFFFFF with last_error 2 means the file is missing). Answers as BreakAndInspect (the
    stop is at the API's entry), plus `api` and `api_address`."""
    addr = MiscRemoteGetProcAddress(module, api)
    a = addr.strip() if isinstance(addr, str) else str(addr)
    resolved = _parse_value(a)
    if not resolved:
        return {"error": f"cannot resolve {module}!{api}", "raw": addr}
    res = BreakAndInspect(hex(resolved), arg_count, as_strings,
                          timeout_seconds=timeout_seconds, keep_breakpoint=keep_breakpoint,
                          read_return=read_return)
    if set(res) <= _ERROR_ONLY_KEYS:
        return res                       # refused before anything ran: its reason as it is
    res["api"] = f"{module}!{api}"
    res["api_address"] = hex(resolved)
    return _fit_reply(res)


# ============================================================================
#  RUNTIME INPUTS (batch 30): the debuggee's command line, and the breakpoints x64dbg keeps
# ============================================================================
#: The longest x64dbg command SetDebuggeeCommandLine sends, in bytes (x64dbg's command buffer
#: and the plugin's single `recv`).
X64DBG_COMMAND_MAX = 1000
#: The most bytes of the command line read back from the process (1100 UTF-16 characters).
_READBACK_MAX = 2 * 1100
#: SetDebuggeeCommandLine's whole call, in seconds: each plugin request is cut to what is left.
COMMAND_LINE_DEADLINE = 20
#: The most characters of SetDebuggeeCommandLine's reply (its manifest's max_output_chars).
COMMAND_LINE_REPLY_CAP = 4000
#: Where the command line is in the process, by `x64`: ProcessParameters in the PEB, then the
#: CommandLine UNICODE_STRING in it (Length, a u16 at +0; Buffer, a pointer after the padding).
_PEB_PARAMETERS = {False: 0x10, True: 0x20}
_PARAMETERS_COMMAND_LINE = {False: 0x40, True: 0x70}
_UNICODE_STRING_BUFFER = {False: 4, True: 8}
#: Why SetDebuggeeCommandLine changed nothing, by code (each reply starts `Not set (<code>): `).
_NOT_SET = {
    "not_paused": "the command line can be changed only while the debuggee is paused before its "
                  "entry point; x64dbg reports it {state}. Load or restart the target in x64dbg "
                  "so it stops at the system or entry breakpoint, then call again.",
    "after_entry": "the debuggee is past its entry point, so the program has already read its "
                   "command line and a new one changes nothing. Ask the operator to restart the "
                   "target in x64dbg (Debug > Restart, Ctrl+F2) with wait_for_reload "
                   "kind=\"operator_action\", then call SetDebuggeeCommandLine before you run.",
    "entry_unknown": "ReTrace cannot tell whether the entry point has run: x64dbg lists no "
                     "pending entry breakpoint and the debuggee is not stopped at the entry. Ask "
                     "the operator to turn on Options > Preferences > Events > Entry Breakpoint "
                     "in x64dbg and restart the target.",
    "no_image_path": "x64dbg did not report the main module's path, which starts the command "
                     "line. Call x64dbg_state.",
    "too_long": "the command would be {n} characters and x64dbg takes at most {max}. Shorten "
                "the arguments, or put long input in a file the target reads "
                "(stage_input_file).",
    "x64dbg_refused": "x64dbg did not accept the command (its log window says why). Nothing "
                      "changed.",
}
#: The note of a reply whose read-back is not the command line asked for.
_READBACK_NOTE = {
    False: "x64dbg holds a different command line from the one asked for (see command_line); "
           "the program will read that one.",
    None: "the command line could not be read back from the process (PEB unreadable); it was "
          "sent and x64dbg accepted it.",
}


def _not_set(code: str, **values: Any) -> dict[str, Any]:
    return _not_ready(f"Not set ({code}): " + _NOT_SET[code].format(**values))


def _argv_quoted(arg: str) -> str:
    """One argument as CommandLineToArgvW reads it back: as it is without a space; else in
    double quotes, with the backslashes right before the closing quote doubled (an argument
    holds no double quote, no semicolon and no tab: the schema refuses them; a `;` would end
    x64dbg's command and start another)."""
    if " " not in arg:
        return arg
    return '"' + arg + "\\" * (len(arg) - len(arg.rstrip("\\"))) + '"'


def _read_command_line(x64: bool) -> str | None:
    """The command line the debuggee holds: its PEB's ProcessParameters.CommandLine, at most
    _READBACK_MAX bytes decoded as UTF-16LE; None when any of it cannot be read."""
    ptr = 8 if x64 else 4
    peb = _parse_value(safe_get("Misc/ParseExpression", {"expression": "peb()"}))
    params = _vr_read_ptr(peb + _PEB_PARAMETERS[x64], ptr) if peb else None
    if not params:
        return None
    string = params + _PARAMETERS_COMMAND_LINE[x64]
    length = _vr_read_ptr(string, 2)
    if length is None:
        return None
    if not length:
        return ""
    buffer = _vr_read_ptr(string + _UNICODE_STRING_BUFFER[x64], ptr)
    size = min(length, _READBACK_MAX)
    data = _vr_read_bytes(buffer, size) if buffer else None
    if data is None or len(data) < size:
        return None
    return data.decode("utf-16le", errors="replace")


@mcp.tool()
def SetDebuggeeCommandLine(args: Annotated[list[Annotated[str, Field(
                               min_length=1, max_length=900,
                               pattern=r"^[\x20\x21\x23-\x3a\x3c-\x7e]+$")]], Field(
                               max_length=32,
                               description="The program's arguments after its name "
                                           "(argv[1:]), one per item, in order. Printable ASCII "
                                           "without double quotes or semicolons; an item with "
                                           "spaces is quoted for you. [] clears them.")]) -> dict:
    """Give the program paused in x64dbg the command line it will read when it starts. Use this
    when static analysis shows the target checks its arguments (argc, a flag, a file name)
    before the sink, and a run ended early. It works only while the debuggee is paused before
    its entry point: at x64dbg's system or entry breakpoint, after the target is loaded or
    restarted. The program name (argv[0]) is kept as x64dbg reports it.
    Returns: `applied`, `verified` (the command line read back from the process),
    `command_line`, `input_id`, and `breakpoints_kept`.
    Next: run to the sink with BreakAndInspect or BreakAtApiAndInspect. After the process ends,
    the operator restarts it in x64dbg, and you set the command line again."""
    call_end = _CALL_END.set(time.time() + COMMAND_LINE_DEADLINE)
    try:
        return _set_command_line(list(args))
    finally:
        _CALL_END.reset(call_end)


def _set_command_line(args: list[str]) -> dict[str, Any]:
    """SetDebuggeeCommandLine's work, under its call deadline: refused unless the debuggee is
    paused before its entry point (x64dbg's one-shot entry breakpoint still pending, or cip at
    the entry): `after_entry` only when the entry breakpoint was seen pending in this process
    and is gone, else `entry_unknown`; argv[0] is the main module's path as x64dbg reports it, never the model's."""
    verdict = _classify_process_state(confirm_exit=True)
    state = verdict.get("state")
    if state != "paused":
        return _not_set("not_paused", state=state or "unknown")
    modules = _module_list()
    image = _image_info(modules)
    pid = verdict.get("pid")
    plan = _startup_plan(modules, image, pid)
    cip = _vr_hexint(verdict.get("cip"))
    if not plan["entry"]:
        return _not_set("entry_unknown")
    if plan["entry_pending"]:
        basis = "entry_breakpoint_pending"
    elif cip == plan["entry"]:
        basis = "at_entry"
    elif (pid, plan["entry"]) in _ENTRY_SEEN_PENDING:
        # Seen pending in this process before, gone now: the entry has run.
        return _not_set("after_entry")
    else:
        # No entry breakpoint listed and never seen: x64dbg may set none (its option is off),
        # so the entry may not have run yet. Restarting alone would not change that.
        return _not_set("entry_unknown")
    path = (image or {}).get("path")
    if not path:
        return _not_set("no_image_path")
    command_line = f'"{path}"' + "".join(" " + _argv_quoted(a) for a in args)
    command = ('setcommandline "' + command_line.replace("\\", "\\\\").replace('"', '\\"')
               + '"')
    size = len(command.encode("utf-8"))
    if size > X64DBG_COMMAND_MAX:
        return _not_set("too_long", n=size, max=X64DBG_COMMAND_MAX)
    reply = ExecCommand(command)
    if _bridge_failure(reply):
        return reply
    if not isinstance(reply, dict) or reply.get("success") is not True:
        return _not_set("x64dbg_refused")
    read = _read_command_line(_vr_is_x64((verdict.get("raw") or {}).get("registers")))
    verified = None if read is None else read == command_line
    out: dict[str, Any] = {
        "debuggee": {"state": state, "pid": verdict.get("pid"), "image": image},
        "applied": True, "verified": verified,
        "command_line": command_line if read is None else read, "args": args,
        "stopped_at": hex(cip), "before_entry_basis": basis,
        **_kept_fields(plan["kept_rows"])}
    if verified is not True:
        out["note"] = _READBACK_NOTE[verified]
    out = _fit_reply(out, COMMAND_LINE_REPLY_CAP)
    while verified is False and (excess := _reply_size(out) - COMMAND_LINE_REPLY_CAP) > 0:
        # A read-back that differs is the process's text, as long as it holds it: cut, said so.
        text = out["command_line"]
        keep = max(0, len(text) - max(excess, len(text) // 4, 16))
        out["command_line"] = text[:keep]
        out["command_line_cut"] = True
    return out


#: The x64dbg command that disables a breakpoint of each kind, keeping it in its list.
#: The kinds DisableBreakpoints disables: `bpd` for a software breakpoint, `bphwd` for a
#: hardware one (a memory breakpoint is listed by region and left alone).
_DISABLE = ("normal", "hardware")


@mcp.tool()
def DisableBreakpoints(addrs: Annotated[list[Annotated[str, Field(
                           pattern=r"^[ \t]*(?:0[xX])?[0-9a-fA-F]{1,16}[ \t]*$")]], Field(
                           min_length=1, max_length=16,
                           description="Addresses from breakpoints_kept to disable.")]) -> dict:
    """Disable breakpoints that x64dbg kept from earlier sessions so they do not stop the target
    before the sink (the addresses ReTrace lists as foreign_breakpoints). They stay in x64dbg's
    breakpoint list, disabled, and the operator can turn them on again. x64dbg's own entry and
    TLS breakpoints are not touched.
    Returns: `disabled`, `not_listed`, `failed`, and the remaining `breakpoints_kept`."""
    kept = _kept_rows(_breakpoint_rows())
    if kept is None:
        return _not_ready("x64dbg's breakpoint list could not be read, so nothing was disabled. "
                          "Call x64dbg_state, then call again.")
    disabled: list[str] = []
    not_listed: list[str] = []
    failed: list[dict[str, str]] = []
    for addr in dict.fromkeys(hex(_vr_hexint(a)) for a in addrs):
        rows = [r for r in kept if r["addr"] == addr and r["type"] in _DISABLE]
        if not rows:
            # Not listed, one-shot (x64dbg's own), disabled already, or a memory breakpoint,
            # which x64dbg lists by region: nothing is sent for it.
            not_listed.append(addr)
            continue
        why = ""
        for row in rows:
            command = ("bphwd " if row["type"] == "hardware" else "bpd ") + addr
            reply = ExecCommand(command)
            failure = _bridge_failure(reply)
            if failure:
                why = why or _one_line(failure, 300)
            elif not isinstance(reply, dict) or reply.get("success") is not True:
                why = why or f"x64dbg did not accept `{command}` (its log window says why)"
        if why:
            failed.append({"addr": addr, "why": why})
        else:
            disabled.append(addr)
    left = [r for r in kept if not (r["addr"] in disabled and r["type"] in _DISABLE)]
    return {"disabled": disabled, "not_listed": not_listed, "failed": failed,
            **_kept_fields(left)}


if __name__ == "__main__":
    # Modes:
    #  - no argument, or only "serve"/"--serve", the plugin's URL (read by
    #    `_resolve_server_url_from_args_env`) and --allow-remote-x64dbg: run the MCP server
    #  - otherwise: the operator's tool-invocation CLI (one call, typed by a person)
    # There is no model loop here: a model reaches these tools only through an MCP client,
    # which is where ReTrace's gate (approval, risk class, VM isolation) applies.
    if len(sys.argv) > 1:
        if _serving(sys.argv):
            mcp.run()
        else:
            main_cli()
    else:
        mcp.run()
