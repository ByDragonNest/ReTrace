import sys
import os
import functools
import json
import re
import time
from typing import Annotated, Any, Callable, Dict, List, Optional
import requests
from urllib.parse import urlsplit

from mcp.server.fastmcp import FastMCP
from pydantic import Field

# The shared tool contract (servers/_contract.py) frames the debuggee's text. Private names: the
# CLI lists capitalised module globals as tools.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _contract import one_line as _one_line, target_block as _target_block  # noqa: E402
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
_X64DBG_LAST_STATE: Dict[str, Any] = {}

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
            if why:
                raise _ToolError(
                    f"{_one_line(why, 800)}. The x64dbg bridge did not complete the call: check "
                    f"that x64dbg is running with the HTTP plugin on {x64dbg_server_url} and the "
                    "target is loaded. 'Error 404' means this plugin build lacks the endpoint.")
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


#: One HTTP session for every call to the plugin, made on first use.
_SESSION: requests.Session | None = None


def _session() -> requests.Session:
    global _SESSION
    if _SESSION is None:
        session = requests.Session()
        # No proxy, .netrc or CA settings from the environment: the replies come from the plugin
        # and nothing else.
        session.trust_env = False
        _SESSION = session
    return _SESSION


def _plugin_request(method: str, endpoint: str, timeout: int, params: dict | None = None,
                    data: Any = None) -> Any:
    """One request to the plugin: no proxy, no redirects (a 3xx is a failure: following one let
    a plugin, or whatever listens on its port, answer with another local service's data), at
    most MAX_REPLY_BYTES read. Returns parsed JSON, else the text; a failure as
    "Request failed: ..." or "Error NNN: ..." text (the ERROR CONTRACT above)."""
    refusal = _remote_refusal()
    if refusal:
        return refusal
    url = f"{x64dbg_server_url}{endpoint}"
    try:
        if method == "GET":
            response = _session().get(url, params=params, timeout=timeout,
                                      allow_redirects=False, stream=True)
        else:
            response = _session().post(url, data=data, timeout=timeout,
                                       allow_redirects=False, stream=True)
        try:
            chunks, size = [], 0
            for chunk in response.iter_content(64 * 1024):
                size += len(chunk)
                if size > MAX_REPLY_BYTES:
                    return (f"Request failed: the plugin's reply to {endpoint} is larger than "
                            f"{MAX_REPLY_BYTES // (1024 * 1024)} MB and was not read; ask for "
                            "less (a smaller size or count)")
                chunks.append(chunk)
            status = response.status_code
        finally:
            response.close()
    except Exception as e:
        return f"Request failed: {str(e)}"
    text = b"".join(chunks).decode("utf-8", errors="replace")
    if 300 <= status < 400:
        return (f"Error {status}: the plugin answered with a redirect, which is not followed; "
                "point X64DBG_URL at the plugin itself")
    if status >= 400:
        return f"Error {status}: {text.strip()}"
    # Parsed JSON first, as requests' Response.json() did
    try:
        return json.loads(text)
    except ValueError:
        return text.strip()


def safe_get(endpoint: str, params: dict = None):
    """
    Perform a GET request with optional query parameters.
    Returns parsed JSON if possible, otherwise text content
    """
    return _plugin_request("GET", endpoint, 15, params=params or {})


def safe_post(endpoint: str, data: dict | str):
    """
    Perform a POST request with data.
    Returns parsed JSON if possible, otherwise text content
    """
    body = data if isinstance(data, dict) else data.encode("utf-8")
    return _plugin_request("POST", endpoint, 5, data=body)


def _jsonish(value: Any) -> Any:
    if isinstance(value, str):
        try:
            return json.loads(value)
        except Exception:
            return value
    return value


def _probe_bool(value: Any, *keys: str) -> Optional[bool]:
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


def _register_dump_safe() -> Dict[str, Any]:
    result = safe_get("RegisterDump")
    if isinstance(result, dict):
        return result
    parsed = _jsonish(result)
    return parsed if isinstance(parsed, dict) else {"error": _compact_error(result)}


def _thread_list_safe() -> Dict[str, Any]:
    result = safe_get("GetThreadList")
    if isinstance(result, dict):
        return result
    parsed = _jsonish(result)
    return parsed if isinstance(parsed, dict) else {"error": _compact_error(result)}


def _debug_status_raw() -> Dict[str, Any]:
    return {
        "is_debugging_raw": safe_get("Is_Debugging"),
        "is_debug_active_raw": safe_get("IsDebugActive"),
    }


def _classify_process_state(confirm_exit: bool = True) -> Dict[str, Any]:
    """Deterministic process-state classifier.

    Never maps timeout/no-event/empty output to termination. Termination is confirmed only when
    two explicit debugger probes agree that no debuggee is present, or when a future bridge exposes
    a structured exit event.
    """
    evidence: List[str] = []
    raw1 = _debug_status_raw()
    dbg1 = _probe_bool(raw1["is_debugging_raw"], "isDebugging")
    active1 = _probe_bool(raw1["is_debug_active_raw"], "isRunning", "isDebugActive")
    evidence.append(f"is_debugging={dbg1}")
    evidence.append(f"is_debug_active={active1}")

    regs = _register_dump_safe()
    threads = _thread_list_safe()
    pid = None
    if isinstance(threads, dict):
        pid = threads.get("pid") or threads.get("processId") or threads.get("process_id")

    if dbg1 is True:
        state = "running" if active1 is True else "paused"
        verdict = {
            "state": state,
            "is_alive": True,
            "pid": pid,
            "last_event": "debuggee_present",
            "last_event_time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "evidence": evidence,
            "confidence": 0.90 if active1 is None else 0.95,
            "raw": {"debug_status": raw1, "registers": regs, "threads": threads},
        }
    elif dbg1 is False and confirm_exit:
        time.sleep(0.15)
        raw2 = _debug_status_raw()
        dbg2 = _probe_bool(raw2["is_debugging_raw"], "isDebugging")
        active2 = _probe_bool(raw2["is_debug_active_raw"], "isRunning", "isDebugActive")
        evidence.extend([f"second_is_debugging={dbg2}", f"second_is_debug_active={active2}"])
        if dbg2 is False and active2 in (False, None):
            verdict = {
                "state": "terminated_confirmed",
                "is_alive": False,
                "pid": pid,
                "last_event": "debugger_reports_no_debuggee",
                "last_event_time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "evidence": evidence,
                "confidence": 0.95,
                "raw": {"first": raw1, "second": raw2, "threads": threads},
            }
        else:
            verdict = {
                "state": "unknown",
                "is_alive": None,
                "pid": pid,
                "last_event": "inconsistent_debugger_state",
                "last_event_time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "evidence": evidence,
                "confidence": 0.30,
                "raw": {"first": raw1, "second": raw2, "threads": threads},
            }
    elif dbg1 is False:
        verdict = {
            "state": "unknown",
            "is_alive": None,
            "pid": pid,
            "last_event": "single_negative_probe",
            "last_event_time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "evidence": evidence,
            "confidence": 0.45,
            "raw": {"debug_status": raw1, "threads": threads},
        }
    else:
        verdict = {
            "state": "unknown",
            "is_alive": None,
            "pid": pid,
            "last_event": "no_conclusive_debugger_event",
            "last_event_time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "evidence": evidence + ["timeout/no_event/empty_output_is_not_termination"],
            "confidence": 0.20,
            "raw": {"debug_status": raw1, "registers": regs, "threads": threads},
        }

    global _X64DBG_LAST_STATE
    _X64DBG_LAST_STATE = verdict
    return verdict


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
    return safe_get("ExecCommand", {"cmd": cmd, "offset": offset, "limit": limit})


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
        state: running|paused|unknown|terminated_confirmed,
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
    second = _classify_process_state(confirm_exit=False)
    consistent = first.get("state") == second.get("state") and first.get("is_alive") == second.get("is_alive")
    return {"consistent": consistent, "first": first, "second": second,
            "safe_to_claim_terminated": consistent and second.get("state") == "terminated_confirmed"}


@mcp.tool()
def x64dbg_wait_for_exit(timeout_seconds: int = 10, poll_interval_ms: int = 500) -> dict:
    """Poll for confirmed process exit. Timeout returns state=timeout, not terminated."""
    deadline = time.time() + max(1, min(int(timeout_seconds or 10), 300))
    interval = max(100, min(int(poll_interval_ms or 500), 5000)) / 1000.0
    last = {}
    while time.time() < deadline:
        last = _classify_process_state(confirm_exit=True)
        if last.get("state") == "terminated_confirmed":
            return last
        time.sleep(interval)
    return {"state": "timeout", "is_alive": last.get("is_alive", None),
            "last_event": "wait_for_exit_timeout",
            "last_event_time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "evidence": ["timeout while waiting; timeout is not termination", *(last.get("evidence") or [])],
            "confidence": 0.10, "last_state": last}

@mcp.tool()
def x64dbg_state(include_threads: Annotated[bool, Field(
                     description="Also list the debuggee's threads.")] = True,
                 include_modules: Annotated[bool, Field(
                     description="Also list the loaded modules (long; only when you need a "
                                 "module's base address).")] = False) -> dict:
    """THE single tool for "what is the debuggee doing right now": call it before reading
    registers or memory, and before concluding the process has ended. (It replaces the separate
    status probes IsDebugging, IsDebugActive and the like, still callable from the CLI only.)
    Returns: JSON with `state` (running, paused, terminated_confirmed, ...), `is_alive`, `pid`,
    `confidence` and `evidence`; when paused also `cip`, registers, the next instructions and
    the call stack; threads and modules when asked. `state` is terminated_confirmed only when
    two independent probes agree: a timeout or empty output is never termination.
    Next: ReadCallArguments when paused at a call; BreakAndInspect to stop at a sink."""
    verdict = _classify_process_state(confirm_exit=True)
    out: Dict[str, Any] = {
        "state": verdict.get("state"),
        "is_alive": verdict.get("is_alive"),
        "pid": verdict.get("pid"),
        "confidence": verdict.get("confidence"),
        "evidence": verdict.get("evidence"),
    }
    if verdict.get("state") == "paused":
        regs = _register_dump_safe()
        out["cip"] = regs.get("cip") or regs.get("rip") or regs.get("eip")
        out["registers"] = regs
        try:
            out["disassembly"] = DisasmGetInstructionRange(str(out["cip"]), 5)
        except Exception:  # noqa: BLE001
            pass
        try:
            out["call_stack"] = GetCallStack()
        except Exception:  # noqa: BLE001
            pass
    elif verdict.get("state") == "running":
        out["note"] = ("the process is running: registers and memory cannot be read "
                       "consistently. Use DebugPause() or WaitForBreak() after a breakpoint.")
    if include_threads:
        out["threads"] = _thread_list_safe()
    if include_modules:
        try:
            out["modules"] = GetModuleList()
        except Exception:  # noqa: BLE001
            pass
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


@mcp.tool()
def MemoryRead(addr: str, size: str) -> str:
    """
    Read memory using enhanced Script API
    
    Parameters:
        addr: Memory address (in hex format, e.g. "0x1000")
        size: Number of bytes to read
    
    Returns:
        Hexadecimal string representing the memory contents
    """
    return safe_get("Memory/Read", {"addr": addr, "size": size})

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
    # POST: writes longer than a few hundred bytes exceed the practical URL length limit.
    result = safe_post("Memory/Write", {"addr": addr, "data": data})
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
    result = safe_get("Assembler/Assemble", {"addr": addr, "instruction": instruction})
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
    return safe_get("Assembler/AssembleMem", {"addr": addr, "instruction": instruction})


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
        pattern: Pattern to find (e.g. "48 8B 05 ?? ?? ?? ??")
    
    Returns:
        Found address in hex format or error message
    """
    return safe_get("Pattern/FindMem", {"start": start, "size": size, "pattern": pattern})


@mcp.tool()
def MiscParseExpression(expression: str) -> str:
    """
    Parse expression using Script API (numeric / duint result only NO STRINGS).

    Parameters:
        expression: Expression to parse (e.g. "[rsp+8]" or "cip")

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


def _parse_module_list_payload(result: Any) -> Optional[List[Dict[str, Any]]]:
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
    if not modules:
        return {
            "error": "Failed to get or parse module list",
            "detail": str(result)[:2000] if result is not None else None,
        }

    # A module's name and path are the debuggee's to choose (a DLL it wrote and loaded): one
    # line each in the summary, so a newline in a name cannot forge a row.
    lines: List[str] = []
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
    params = {
        "addr": addr,
        "rights": rights
    }

    result = safe_post("Memory/SetPageRights", params)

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


@mcp.tool()
def GetMemoryMap() -> dict:
    """
    Get the full virtual memory map of the debugged process.
    Returns all memory pages with their base address, size, protection, type, and info.
    
    Returns:
        Dictionary with:
        - count: Number of memory pages
        - pages: List of page objects with base, size, protect (ERW/ER-/-RW/-R-/E--/---),
          type (IMG/MAP/PRV), and info (module name or description)
    """
    result = safe_get("MemoryMap")
    if isinstance(result, dict):
        return result
    elif isinstance(result, str):
        try:
            return json.loads(result)
        except:
            return {"error": "Failed to parse response", "raw": result}
    return {"error": "Unexpected response format"}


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
    result = safe_get("Label/Set", {"addr": addr, "text": text})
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
    result = safe_get("Comment/Set", {"addr": addr, "text": text})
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


def _vr_read_bytes(addr: int, size: int) -> Optional[bytes]:
    raw = MemoryRead(hex(addr), str(size))
    if not isinstance(raw, str):
        return None
    h = raw.strip().replace(" ", "").replace("\n", "")
    if h.lower().startswith("0x"):
        h = h[2:]
    if len(h) % 2:
        h = h[:-1]
    try:
        return bytes.fromhex(h)
    except Exception:
        return None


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


@mcp.tool()
def ReadStringSmart(addr: str, max_len: int = 256) -> dict:
    """Read a string at an address: try x64dbg's own detection first, then decode raw memory as
    UTF-16LE or ASCII. Handy to read the path/command pointed to by a call argument. addr in hex.

    UTF-16 is attempted BEFORE ASCII when the bytes alternate char/null, because most Windows APIs
    are W variants and a naive ASCII read truncates a wide string to its first character."""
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
def WaitForBreak(timeout_seconds: int = 30, poll_interval_ms: int = 200) -> dict:
    """Block until the debuggee is actually PAUSED (breakpoint hit), or the timeout expires.

    This is the missing synchronization primitive: Debug/Run returns as soon as the bridge accepts
    the command, so reading registers straight afterwards samples a still-running process and yields
    plausible-looking garbage. Always call this between DebugRun() and any register/memory read."""
    deadline = time.time() + max(1, int(timeout_seconds))
    interval = max(0.05, poll_interval_ms / 1000.0)
    last = {}
    while time.time() < deadline:
        last = _classify_process_state(confirm_exit=False)
        if last.get("last_event") == "single_negative_probe":
            # One probe says no debuggee: ask again, confirmed by a second probe, so a debuggee
            # that died before the breakpoint (the crash a fuzzed input causes) is said so now,
            # not after the whole timeout as "never reached". One negative is still not an exit.
            last = _classify_process_state(confirm_exit=True)
        state = last.get("state")
        if state == "paused":
            return {"paused": True, "state": state, "cip": RegisterGet("cip"),
                    "waited_seconds": round(timeout_seconds - (deadline - time.time()), 2)}
        if state == "terminated_confirmed" or last.get("is_alive") is False:
            return {"paused": False, "state": "terminated",
                    "note": "the debuggee exited before the breakpoint was hit"}
        time.sleep(interval)
    return {"paused": False, "state": last.get("state", "unknown"), "timeout": True,
            "note": f"still not paused after {timeout_seconds}s: the breakpoint was probably never "
                    "reached, or the process is waiting on input"}


#: The most characters of one argument read as a string: 16 arguments stay well below the
#: manifest's max_output_chars, so the JSON reply is never cut and stays parseable (W4-4).
AS_STRING_CAP = 512


@mcp.tool()
def ReadCallArguments(count: Annotated[int, Field(
                          ge=1, le=16, description="Arguments to read (1-16).")] = 4,
                      as_strings: Annotated[bool, Field(
                          description="Also read each non-null argument as a string (UTF-16 or "
                                      "ASCII) when it points to one.")] = True) -> dict:
    """Use when the debuggee is paused at a function's entry (a breakpoint on a sink): read the
    call arguments by the platform calling convention, without stepping (x64: rcx, rdx, r8, r9,
    then [rsp+0x28]...; x86: [esp+4], [esp+8], ...).
    Returns: JSON with `arch`, `csp` and `arguments`: per argument its `index`, `value` and, when
    it points to text, `as_string` (the path, command or buffer the sink received; at most 512
    characters, `as_string_truncated` when cut).
    Next: decide whether the attacker controls that value; x64dbg_state if the read fails."""
    dump = GetRegisterDump()
    if not isinstance(dump, dict):
        return {"error": "cannot read registers (process running, or not debugging?)", "raw": dump}
    x64 = _vr_is_x64(dump)
    sp = _vr_hexint(_vr_reg(dump, "csp", "rsp", "esp"))
    if sp is None:
        return {"error": "cannot read stack pointer (is the process paused?)", "raw": dump}
    args = []
    if x64:
        regs = [_vr_reg(dump, "ccx", "rcx"), _vr_reg(dump, "cdx", "rdx"),
                _vr_reg(dump, "r8"), _vr_reg(dump, "r9")]
        for i in range(count):
            args.append(_vr_hexint(regs[i]) if i < 4 else _vr_read_ptr(sp + 0x28 + (i - 4) * 8, 8))
    else:
        for i in range(count):
            args.append(_vr_read_ptr(sp + 4 + i * 4, 4))
    out = []
    for i, v in enumerate(args):
        entry = {"index": i + 1, "value": hex(v) if isinstance(v, int) else None}
        if as_strings and isinstance(v, int) and v:
            st = ReadStringSmart(hex(v))
            text = st.get("string") if isinstance(st, dict) else None
            if text:
                text = str(text)
                entry["as_string"] = text[:AS_STRING_CAP]
                if len(text) > AS_STRING_CAP:
                    entry["as_string_truncated"] = True
        out.append(entry)
    return {"arch": "x64" if x64 else "x86", "csp": hex(sp), "arguments": out}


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


@mcp.tool()
def BreakAndInspect(addr: Annotated[str, Field(
                        pattern=r"^[ \t]*(?:0[xX])?[0-9a-fA-F]{1,16}[ \t]*$",
                        description="Address of the sink's entry or the call site, in hex: "
                                    "e.g. '0x7ff6a1b21000'.")],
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
                    ] = False) -> dict:
    """Confirm a sink at runtime: set a software breakpoint at an address, RESUME the debuggee
    until it is actually hit, then read the call arguments (see ReadCallArguments). The target
    runs. Arguments are read only once the debuggee is confirmed paused at that address.
    Returns: JSON with `breakpoint`, `hit` and, when hit, `stopped_at`, `arch` and `arguments`;
    when not hit, why (a timeout, the process ended, or a stop elsewhere) and no register values.
    Next: if an argument is attacker-controlled, record the observation; BreakAtApiAndInspect to
    break on an imported API by name instead of an address."""
    timeout_seconds = max(1, min(int(timeout_seconds), break_wait_ceiling()))
    target = _vr_hexint(addr)
    if target is None:
        return {"error": f"invalid address: {addr}"}

    set_res = DebugSetBreakpoint(addr)
    try:
        DebugRun()
        wait = WaitForBreak(timeout_seconds=timeout_seconds)
        if not wait.get("paused"):
            return {"breakpoint": addr, "hit": False, "set_result": set_res, **wait}

        cip_raw = RegisterGet("cip")
        cip = _vr_hexint(cip_raw)
        if cip is not None and cip != target:
            return {"breakpoint": addr, "hit": False, "stopped_at": cip_raw,
                    "error": "the debuggee paused somewhere other than the breakpoint "
                             "(another breakpoint, or an exception). Arguments not read.",
                    "hint": "inspect with x64dbg_last_event() / GetCallStack()"}

        res = ReadCallArguments(arg_count, as_strings)
        return {"breakpoint": addr, "hit": True, "stopped_at": cip_raw, **res}
    finally:
        if not keep_breakpoint:
            try:
                DebugDeleteBreakpoint(addr)
            except Exception:  # noqa: BLE001
                pass


@mcp.tool()
def BreakAtApiAndInspect(module: str, api: str, arg_count: int = 4, as_strings: bool = True,
                         timeout_seconds: int = 30, keep_breakpoint: bool = False) -> dict:
    """Resolve an imported API (e.g. module="kernel32.dll", api="CreateProcessA"), set a SOFTWARE
    breakpoint on it, run until it is called, and dump the arguments — e.g. to see the actual
    command line / path passed to CreateProcess / WinExec / ShellExecute. The reliable way to
    confirm a command-injection or untrusted-search-path sink at runtime."""
    addr = MiscRemoteGetProcAddress(module, api)
    a = addr.strip() if isinstance(addr, str) else str(addr)
    if not a or "rror" in a.lower() or "fail" in a.lower():
        return {"error": f"cannot resolve {module}!{api}", "raw": addr}
    res = BreakAndInspect(a, arg_count, as_strings,
                          timeout_seconds=timeout_seconds, keep_breakpoint=keep_breakpoint)
    res["api"] = f"{module}!{api}"
    res["api_address"] = a
    return res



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
