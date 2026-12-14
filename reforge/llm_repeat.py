"""Which failed tool calls the model may repeat with the same arguments (batch 17).

Every identical call (`agent.call_signature`) is refused past `config.REPEAT_CALL_LIMIT` repeats,
whatever it answered. A call that failed PERMANENTLY fails the same way every time: Ghidra has no
function of that name or none at that address, the arguments do not fit the tool, the tool does not
exist. Its first identical repeat is refused, with what to do instead (`Failure.instead`): a local
model looping on "Function not found" used to spend three tool errors before the block or the
stagnation stop. A TRANSIENT failure (a timeout, a server that is busy, stopped or not reachable,
the bridge's "Retry once") and every error these tables do not know keep the ordinary limit.

**What decides.** First the host's own code (`mcp_host.MCPHost.call`'s error contract): its
refusals and failures say what happened in fixed words. Then, for a server's own tool error
(`tool_error`), the server's text, matched only in the shapes the bundled Ghidra bridge raises
(`servers/bridge_mcp_ghidra.py`: `_v1_failure`, `_v2_call`, its argument refusals) behind FastMCP's
"Error executing tool <name>: " (`Tool.run`). Each pattern is the WHOLE message: the bridge's
prefix, one of the plugin's failure replies that endpoint can give (`_V1_FAILURES`) or a 2.x error
code, and the hint the bridge appends for it (`_V1_HINTS`, `_V2_HINTS`).
`tests/test_llm_repeat.py` pins these tables to the bridge's source, and the replica's miss answers
(`evals/bridge_format.miss`) to PERMANENT.

**Why server text may decide, and why the target cannot.** A tool error is written by the server,
not the target: the bridge picks the prefix and the hint from its own tables, and the plugin's
reply is tested against that endpoint's fixed failure strings before it is raised. What a target
can put in an error is an echo: the model's own argument (a name it read in the target) or a 2.x
plugin message. An echo sits after the fixed prefix, never at the start, so it cannot make a
message look like one of these shapes; a message with a newline in the echo is not the bridge's
one-line shape either. The other direction is allowed on purpose: a transient marker ANYWHERE in
the text ("Retry once", "did not answer", "not reachable", ...) makes the error TRANSIENT, so an
echo can only lift a block, never cause one. And a block hides nothing: it refuses only the call
that already failed with the same arguments, whose answer was no evidence (an error result never
is, `agent._gated_mcp_call`), and the model keeps every other call, including the same tool on
other arguments. A write to the same server that succeeds (a rename) forgets the server's
permanent failures (`forget_server`): a name that did not exist may exist now.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, FrozenSet, Optional, Tuple

PERMANENT = "permanent"
TRANSIENT = "transient"


@dataclass(frozen=True)
class Failure:
    """A classified tool error. `instead`: what the model is told to do instead of repeating a
    PERMANENT failure; `follow_up`: bare tool names of the same server worth offering next."""
    kind: str
    why: str = ""
    instead: str = ""
    follow_up: Tuple[str, ...] = ()


# --------------------------------------------------------------------------- the host's codes
_TRANSIENT_HOST = Failure(TRANSIENT)
#: `mcp_host.MCPHost.call`'s codes. Not listed (unknown, the ordinary limit): `tool_error` (read
#: below), `gateway_refused` and `bad_tool_result` (the server or its manifest, which an operator
#: can change), and anything a harness adds (a tape miss).
HOST_CODES: Dict[str, Failure] = {
    "unknown_tool": Failure(PERMANENT, "this tool does not exist",
                            "Use search_tools to find the tool you need."),
    "bad_arguments": Failure(PERMANENT, "its arguments do not fit the tool's schema",
                             "Fix the arguments as the error said, or use another tool."),
    "tool_timeout": _TRANSIENT_HOST,
    "tool_call_failed": _TRANSIENT_HOST,
    "server_stopped": _TRANSIENT_HOST,
    "server_busy": _TRANSIENT_HOST,
    "server_breaker_open": _TRANSIENT_HOST,
    "server_not_connected": _TRANSIENT_HOST,
}

#: Words of the servers' "try again" answers: the Ghidra bridge's timeout ("did not answer ...
#: Retry once"), unreachable plugin ("is not reachable ... then retry"), version change ("Retry:",
#: "Retry."), x64dbg's transport failure ("The x64dbg bridge did not complete the call"), and an
#: HTTP bridge's plain-text "Request failed:". Anywhere in the text: an echo that holds one of
#: them only keeps the ordinary limit.
TRANSIENT_MARKERS: Tuple[str, ...] = ("Retry once", "Retry:", "Retry.", "then retry",
                                      "did not answer", "not reachable", "timed out",
                                      "did not complete the call", "Request failed")

# --------------------------------------------------------------------------- the Ghidra bridge
#: FastMCP's wrapping of a ToolError the tool raised (`Tool.run`).
_FASTMCP = re.compile(r"Error executing tool [A-Za-z0-9_.\-]{1,128}: ")
_BRIDGE = re.compile(r"Ghidra could not do '([A-Za-z_]{1,64})': ")
#: `_v1_failure`'s hint for a failure its hint table does not name.
V1_DEFAULT_HINT = "Check the argument and retry; Ghidra's message is above."
_NAME_HINT = ("Check the exact name with search_functions_by_name, or use "
              "decompile_function_by_address.")
_NO_FUNCTION = ("Ghidra has no function at or containing that address",
                "Take a function's name or address from search_functions_by_name or "
                "list_functions instead.", ("search_functions_by_name",))
_MISSING = ("a required argument is empty", "Pass the missing argument, or use another tool.", ())
#: The 1.x plugin's failure replies that mean the arguments name nothing, or are missing: (reply,
#: is a prefix, the endpoints whose `_V1_FAILURES` hold it, the hint the bridge appends, why,
#: instead, follow-up tools). "Decompilation failed", "No program loaded", "No current location"
#: and the "Error ...: " prefixes are not here: an operator or a later state can change them.
V1_PERMANENT: Tuple[Tuple[str, bool, FrozenSet[str], str, str, str, Tuple[str, ...]], ...] = (
    ("Function not found", False, frozenset({"decompile", "renameVariable"}), _NAME_HINT,
     "Ghidra has no function of that name",
     "Find the exact name with search_functions_by_name, or decompile by address with "
     "decompile_function_by_address.", ("search_functions_by_name",)),
    ("Variable not found", False, frozenset({"renameVariable"}), V1_DEFAULT_HINT,
     "the function has no variable of that name",
     "Read the variable names in decompile_function first.", ()),
    ("No function found at or containing address ", True,
     frozenset({"decompile_function", "disassemble_function"}), V1_DEFAULT_HINT, *_NO_FUNCTION),
    ("No function found at address ", True, frozenset({"get_function_by_address"}),
     V1_DEFAULT_HINT, *_NO_FUNCTION),
    ("Address is required", False,
     frozenset({"get_function_by_address", "decompile_function", "disassemble_function",
                "xrefs_to", "xrefs_from"}), V1_DEFAULT_HINT, *_MISSING),
    ("Function name is required", False, frozenset({"function_xrefs"}), V1_DEFAULT_HINT,
     *_MISSING),
    ("Search term is required", False, frozenset({"searchFunctions"}), V1_DEFAULT_HINT,
     *_MISSING),
)
#: The 2.x plugin's error codes that mean the arguments name nothing or are malformed, with the
#: hint the bridge appends (`_V2_HINTS`). NO_PROGRAM and DECOMPILE_FAILED are not here.
V2_PERMANENT: Dict[str, Tuple[str, str, Tuple[str, ...]]] = {
    "FUNCTION_NOT_FOUND": ("Check the exact name with search_functions_by_name, or use the "
                           "address variant of the tool.", "Ghidra has no function of that name",
                           ("search_functions_by_name",)),
    "AMBIGUOUS_NAME": ("Several functions have this name: use the address variant of the tool.",
                       "several functions have that name", ()),
    "BAD_ADDRESS": ("Pass the address in hex, e.g. 0x401000.", "the address is not one Ghidra "
                    "reads", ()),
    "MISSING_PARAMETER": ("Pass the missing argument.", "a required argument is missing", ()),
}
_V2_CODE = re.compile(r"\[([A-Z_]{1,60})\] ")
#: The bridge's own argument refusals, whole (after FastMCP's prefix).
BRIDGE_REFUSALS: Dict[str, Tuple[str, str, Tuple[str, ...]]] = {
    "query is required: pass a substring of the function name.": (
        "the search query is empty", "Pass a substring of the function name.", ()),
}
#: FastMCP's argument validation (pydantic): "<n> validation error(s) for <tool>Arguments".
_VALIDATION = re.compile(r"\d{1,3} validation errors? for [A-Za-z0-9_]{1,160}Arguments\n")
_VALIDATION_FAILURE = Failure(PERMANENT, "its arguments do not fit the tool's schema",
                              "Fix the arguments as the error said, or use another tool.")


def _bridge_failure(rest: str) -> Optional[Failure]:
    """`rest`: a tool error less FastMCP's prefix. A PERMANENT Failure when it is, whole, one of
    the bridge's not-found or missing-argument messages."""
    if rest in BRIDGE_REFUSALS:
        why, instead, follow = BRIDGE_REFUSALS[rest]
        return Failure(PERMANENT, why, instead, follow)
    if _VALIDATION.match(rest):
        return _VALIDATION_FAILURE
    m = _BRIDGE.match(rest)
    if not m or "\n" in rest:
        return None
    endpoint, reply = m.group(1), rest[m.end():]
    code = _V2_CODE.match(reply)
    if code:
        known = V2_PERMANENT.get(code.group(1))
        if known and reply.endswith(". " + known[0]):
            return Failure(PERMANENT, known[1], known[0], known[2])
        return None
    for text, prefix, endpoints, hint, why, instead, follow in V1_PERMANENT:
        if endpoint not in endpoints:
            continue
        tail = ". " + hint
        if prefix:
            if (reply.startswith(text) and reply.endswith(tail)
                    and len(reply) > len(text) + len(tail)):
                return Failure(PERMANENT, why, instead, follow)
        elif reply == text + tail:
            return Failure(PERMANENT, why, instead, follow)
    return None


def classify(code: Optional[str], text: str) -> Optional[Failure]:
    """How a failed call failed: a PERMANENT or TRANSIENT Failure, or None (unknown: the ordinary
    repeat limit). `code` is the host's error code, `text` the error as the server wrote it."""
    if code in HOST_CODES:
        return HOST_CODES[code]
    if code != "tool_error":
        return None
    s = str(text or "").strip()
    if any(marker in s for marker in TRANSIENT_MARKERS):
        return _TRANSIENT_HOST
    m = _FASTMCP.match(s)
    return _bridge_failure(s[m.end():]) if m else None


# --------------------------------------------------------------------------- per agent
def _store(session) -> Dict[str, Tuple[str, Failure]]:
    store = getattr(session, "_call_failures", None)
    if store is None:
        store = session._call_failures = {}
    return store


def note(session, sig: str, qualified: str, failure: Optional[Failure]) -> None:
    """Remember the call `sig` failed PERMANENTLY (anything else is forgotten: the ordinary limit
    applies to it from here)."""
    store = _store(session)
    if failure is not None and failure.kind == PERMANENT:
        store[sig] = (qualified.partition("__")[0], failure)
    else:
        store.pop(sig, None)


def forget_server(session, server: str) -> None:
    """A write on `server` succeeded: what failed there for good may not any more."""
    store = _store(session)
    for sig in [s for s, (srv, _f) in store.items() if srv == server]:
        del store[sig]


def permanent(session, sig: str) -> Optional[Failure]:
    entry = (getattr(session, "_call_failures", None) or {}).get(sig)
    return entry[1] if entry else None


def limit(session, sig: str, default: int) -> int:
    """How many identical calls `sig` may make: one after a PERMANENT failure, else `default`."""
    return 1 if permanent(session, sig) is not None else default


def refusal(failure: Failure) -> str:
    """What the model reads when it repeats a call that failed for good. Short and imperative,
    for a small local model as much as for a frontier one."""
    return (f"Not run: this exact call already failed ({failure.why}), and the same arguments "
            f"fail the same way every time. {failure.instead}")
