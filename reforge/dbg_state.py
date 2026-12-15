"""Deterministic x64dbg process-state oracle.

PROBLEM
-------
The agent used to infer "the debugged process has terminated" from the LLM's reading of debugger
output. Small models routinely misread a *timeout*, a *missed breakpoint*, or an *empty/stale
read* as termination, then call wait_for_reload and stall the investigation.

SOLUTION
--------
Termination is a fact the debugger can answer directly. The x64dbg MCP server registers one
state tool, `x64dbg_state` (`tool_registry.DEBUGGER_STATE_TOOL`), and an exit-wait tool that
answers in the same fields. `read_state_tool` reads either answer, and `wait_for_reload` asks the
state tool before pausing on a model's "the process has terminated" (W2-12). A reading is one of:

    RUNNING            - the debuggee exists (running or paused)
    TERMINATED         - the debugger confirmed there is no debuggee (`no_debuggee`, or
                         `terminated` from a wait that saw it end; `terminated_confirmed` from
                         servers before batch 21)
    UNKNOWN            - anything else: a timeout, an error, an empty or unrecognised answer

Key rules (mirrors prompt §x64dbg):
  * a TIMEOUT is never TERMINATED
  * an empty, failed or unrecognised read is never TERMINATED
  * TERMINATED requires the server's own `no_debuggee` / `terminated` (two probes of the
    debugger agreeing that no debuggee is present), not a model's words.

This module is pure and dependency-free so it is trivially unit-testable with mocked tool output.
"""
from __future__ import annotations

import json
import re
from typing import Any

RUNNING = "running"
TERMINATED = "terminated"
UNKNOWN = "unknown"


def _as_text(result: Any) -> str:
    if isinstance(result, dict):
        return str(result.get("text", "")) or ""
    return str(result or "")


def _is_error_or_timeout(result: Any) -> bool:
    if isinstance(result, dict):
        return bool(result.get("is_error") or result.get("timeout") or result.get("breaker"))
    return False


# --------------------------------------------------------------------------- x64dbg_state
#: What `servers/x64dbg.py` `x64dbg_state` and `x64dbg_wait_for_exit` answer in `state` (their
#: `_classify_process_state`). Only `no_debuggee` (two probes of the debugger agreeing no debuggee
#: is present: never loaded, or ended), `terminated` (a wait saw it end) and the pre-batch-21
#: `terminated_confirmed` are an exit, i.e. there is nothing to debug until it is reloaded; `unknown` and `timeout` are what a stalled bridge, a missed
#: breakpoint or an empty read look like, and are never one.
_ALIVE_STATES = ("running", "paused")
_EXIT_STATES = ("no_debuggee", "terminated", "terminated_confirmed")
_KNOWN_STATES = _ALIVE_STATES + _EXIT_STATES + ("unknown", "timeout")
#: Shown for any other `state`: the server's string is never repeated (it reaches the model,
#: the operator's chat and the log, and a newline in it would forge a log line).
UNRECOGNISED = "unrecognised"
_STATE_KEY = re.compile(r'^\{\s*"state"\s*:\s*"([A-Za-z_]{1,40})"')
_ALIVE_KEY = re.compile(r'"is_alive"\s*:\s*(true|false|null)')


#: The tools whose answer this reads; any other name is reported as the state tool.
_READERS = ("x64dbg_state", "x64dbg_wait_for_exit")


def read_state_tool(result: Any, tool: str = "x64dbg_state") -> dict[str, Any]:
    """Read an `x64dbg_state` (or `x64dbg_wait_for_exit`) result: {state (RUNNING / TERMINATED /
    UNKNOWN), debugger_state, alive, reason}. RUNNING covers both "running" and "paused".

    A failed call, a timeout or output that is not the tool's answer is UNKNOWN, never
    TERMINATED: silence from the debugger is not death of the debuggee. Only the tool's own two
    top-level fields are read (`state`, `is_alive`), never text elsewhere in the answer
    (registers, disassembly and thread names can hold what the target wrote). `debugger_state`
    and `reason` are fixed strings: a state outside the known set is `unrecognised`, and the
    reason names `tool` (the tool that answered) only when it is one of `_READERS`."""
    name = tool if tool in _READERS else _READERS[0]
    if _is_error_or_timeout(result):
        return {"state": UNKNOWN, "debugger_state": None, "alive": None,
                "reason": "the debugger state check failed or timed out"}
    text = _as_text(result).strip()
    state: str | None = None
    alive: bool | None = None
    try:
        obj = json.loads(text)
    except (ValueError, TypeError):
        obj = None
    if isinstance(obj, dict):
        state = obj.get("state") if isinstance(obj.get("state"), str) else None
        alive = obj.get("is_alive") if isinstance(obj.get("is_alive"), bool) else None
    elif obj is None and text.startswith("{"):
        # A JSON answer cut short: the tool writes `state` then `is_alive` first, so only a
        # `state` key that opens the object is read, and `is_alive` from just after it.
        m = _STATE_KEY.match(text)
        if m:
            state = m.group(1)
            a = _ALIVE_KEY.match(text[m.end():m.end() + 40].lstrip(", \n\t"))
            alive = {"true": True, "false": False}.get(a.group(1)) if a else None
    low = (state or "").strip().lower()
    if not low:
        shown = None
    else:
        shown = low if low in _KNOWN_STATES else UNRECOGNISED
    if shown in _ALIVE_STATES and alive is not False:
        return {"state": RUNNING, "debugger_state": shown, "alive": True,
                "reason": f"{name} reports the debuggee {shown}"}
    if shown in _EXIT_STATES and alive is not True:
        return {"state": TERMINATED, "debugger_state": shown, "alive": False,
                "reason": f"{name} confirms the debuggee has ended ({shown}: no debuggee)"}
    return {"state": UNKNOWN, "debugger_state": shown, "alive": None,
            "reason": f"{name} answered {shown or 'no state'}: inconclusive, not an exit"}
