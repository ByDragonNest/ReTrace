"""Which failed tool calls the model may repeat with the same arguments (batch 17).

Every identical call (`agent.call_signature`) is refused past `config.REPEAT_CALL_LIMIT` repeats,
whatever it answered. A call that failed PERMANENTLY fails the same way every time: Ghidra has no
function of that name or none at that address, the arguments do not fit the tool, the tool does not
exist. Its first identical repeat is refused, with what to do instead (`Failure.instead`): a local
model looping on "Function not found" used to spend three tool errors before the block or the
stagnation stop. A TRANSIENT failure (a timeout, a server that is busy, stopped or not reachable,
the bridge's "Retry once") and every error these tables do not know keep the ordinary limit.

**Only until the server answers something else.** "Permanent" holds for the state the server was
in: Ghidra's auto-analysis may still be creating functions, the operator may switch the program,
create a function or retype an address. So the block covers the back-to-back repeat, the loop,
and no more: once any later call to the same server succeeds, the failed call may run once more
(`allow_retry`; a search that now lists the name must not be contradicted by the refusal), and a
write that succeeds there (a rename) forgets the record (`forget_server`). A tool the host does
not have but the catalogue does (its server is being restarted) is TRANSIENT, not PERMANENT.

**What decides.** First the host's own code (`mcp_host.MCPHost.call`'s error contract): its refusals
and failures say what happened in fixed words. Then, for a tool error of the bundled Ghidra server
only (`GHIDRA_SERVER`, with its shipped manifest), the server's text, matched only in the shapes the
bridge raises (`servers/bridge_mcp_ghidra.py`: `_v1_failure`, `_v2_call`, its argument refusals)
behind FastMCP's "Error executing tool <name>: " (`Tool.run`), <name> being the tool that was
called. Another server relaying the same words is not read. Each pattern is the WHOLE message: the
bridge's prefix, one of the plugin's failure replies that endpoint can give (`_V1_FAILURES`) or a
2.x error code, and the hint the bridge appends for it (`_V1_HINTS`, `_V2_HINTS`).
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
other arguments.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

PERMANENT = "permanent"
TRANSIENT = "transient"
#: The server whose tool errors are read as text: the bundled Ghidra bridge, under the id its
#: shipped manifest (`reforge/manifests/ghidra.json`) and the rest of ReTrace give it.
GHIDRA_SERVER = "ghidra"


@dataclass(frozen=True)
class Failure:
    """A classified tool error. `instead`: what the model is told to do instead of repeating a
    PERMANENT failure; `follow_up`: bare tool names of the same server worth offering next."""
    kind: str
    why: str = ""
    instead: str = ""
    follow_up: tuple[str, ...] = ()


# --------------------------------------------------------------------------- the host's codes
_TRANSIENT_HOST = Failure(TRANSIENT)
#: `mcp_host.MCPHost.call`'s codes. Not listed (unknown, the ordinary limit): `tool_error` (read
#: below), `gateway_refused` and `bad_tool_result` (the server or its manifest, which an operator
#: can change), and anything a harness adds (a tape miss).
HOST_CODES: dict[str, Failure] = {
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
TRANSIENT_MARKERS: tuple[str, ...] = ("Retry once", "Retry:", "Retry.", "then retry",
                                      "did not answer", "not reachable", "timed out",
                                      "did not complete the call", "Request failed")

# --------------------------------------------------------------------------- the Ghidra bridge
#: FastMCP's wrapping of a ToolError the tool raised (`Tool.run`).
_FASTMCP = re.compile(r"Error executing tool ([A-Za-z0-9_.\-]{1,128}): ")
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
V1_PERMANENT: tuple[tuple[str, bool, frozenset[str], str, str, str, tuple[str, ...]], ...] = (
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
V2_PERMANENT: dict[str, tuple[str, str, tuple[str, ...]]] = {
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
BRIDGE_REFUSALS: dict[str, tuple[str, str, tuple[str, ...]]] = {
    "query is required: pass a substring of the function name.": (
        "the search query is empty", "Pass a substring of the function name.", ()),
}
#: FastMCP's argument validation (pydantic): "<n> validation error(s) for <tool>Arguments".
_VALIDATION = re.compile(r"\d{1,3} validation errors? for [A-Za-z0-9_]{1,160}Arguments\n")
_VALIDATION_FAILURE = Failure(PERMANENT, "its arguments do not fit the tool's schema",
                              "Fix the arguments as the error said, or use another tool.")


def _bridge_failure(rest: str) -> Failure | None:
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


#: The x64dbg bridge's transport failure ("did not complete the call") while ReTrace's last state
#: reading of that debugger said it holds no debuggee (batch 21): not a hiccup to retry but the
#: state the server is in, until a state reading says otherwise (`agent._note_state_reading`
#: forgets it then). The same reason refuses a dynamic call at the target-state gate.
DEBUGGEE_GONE = Failure(PERMANENT, "the debugger holds no live debuggee",
                        "Call wait_for_reload with kind=\"operator_action\" so the operator loads "
                        "the project target in x64dbg; once they have, call x64dbg_state.")
#: An argument the tool does not declare (the gate's refusal before the call).
UNDECLARED_ARGUMENT = Failure(PERMANENT, "it names an argument the tool does not take",
                              "Call it with only the arguments its schema lists.")
_NO_DEBUGGEE_MARKER = "did not complete the call"


def classify(code: str | None, text: str, *, tool: str = "", bridge: bool = False,
             catalogued: bool = False, debuggee_gone: bool = False) -> Failure | None:
    """How a failed call failed: a PERMANENT or TRANSIENT Failure, or None (unknown: the ordinary
    repeat limit). `code` is the host's error code, `text` the error as the server wrote it,
    `tool` the bare name of the tool called, `bridge` whether its server is the bundled Ghidra
    bridge (`is_bridge`), `catalogued` whether the tool registry knows the tool, `debuggee_gone`
    whether ReTrace's last state reading of the tool's debugger said it holds no debuggee."""
    if code == "unknown_tool" and catalogued:
        return _TRANSIENT_HOST           # the host lost it for now: a server stopped or restarting
    if code in HOST_CODES:
        return HOST_CODES[code]
    if code != "tool_error":
        return None
    s = str(text or "").strip()
    if debuggee_gone and _NO_DEBUGGEE_MARKER in s:
        return DEBUGGEE_GONE
    if any(marker in s for marker in TRANSIENT_MARKERS):
        return _TRANSIENT_HOST
    if not bridge or not tool:
        return None
    m = _FASTMCP.match(s)
    if not m or m.group(1) != tool:
        return None
    return _bridge_failure(s[m.end():])


def is_bridge(server: str) -> bool:
    """Whether `server` is the bundled Ghidra bridge: its id, with the shipped manifest that the
    gateway enforces for it (so its tools are the bridge's)."""
    if server != GHIDRA_SERVER:
        return False
    from . import mcp_manifest
    return mcp_manifest.registry().get(server) is not None


# --------------------------------------------------------------------------- per agent
@dataclass
class _Record:
    """A call that failed PERMANENTLY: on which server, how, and how many identical calls of it
    may be made in all (`allowed`, counted as `session._call_counts` counts them, refused ones
    included). `armed` until the server has answered anything else since."""
    server: str
    failure: Failure
    allowed: int
    armed: bool = True


def _store(session) -> dict[str, _Record]:
    store = getattr(session, "_call_failures", None)
    if store is None:
        store = session._call_failures = {}
    return store


def _count(session, sig: str) -> int:
    return int((getattr(session, "_call_counts", None) or {}).get(sig, 0))


def note(session, sig: str, qualified: str, failure: Failure | None) -> None:
    """Remember the call `sig` failed PERMANENTLY: none more of it until its server answers
    something else (anything else is forgotten: the ordinary limit applies to it from here)."""
    store = _store(session)
    if failure is not None and failure.kind == PERMANENT:
        store[sig] = _Record(qualified.partition("__")[0], failure, max(1, _count(session, sig)))
    else:
        store.pop(sig, None)


def allow_retry(session, server: str) -> None:
    """A later call to `server` succeeded: its state may have changed (analysis finished, a search
    lists the name), so each call that failed there for good may run once more."""
    for sig, rec in _store(session).items():
        if rec.server == server and rec.armed:
            rec.armed = False
            rec.allowed = _count(session, sig) + 1


def forget_server(session, server: str) -> None:
    """A write on `server` succeeded: what failed there for good may not any more."""
    store = _store(session)
    for sig in [s for s, rec in store.items() if rec.server == server]:
        del store[sig]


def permanent(session, sig: str) -> Failure | None:
    rec = (getattr(session, "_call_failures", None) or {}).get(sig)
    return rec.failure if rec else None


def limit(session, sig: str, default: int) -> int:
    """How many identical calls `sig` may make in all: after a PERMANENT failure, none more until
    its server answers something else, then one more; never more than `default`."""
    rec = (getattr(session, "_call_failures", None) or {}).get(sig)
    return default if rec is None else min(default, rec.allowed)


def refusal(failure: Failure) -> str:
    """What the model reads when it repeats a call that failed for good. Short and imperative,
    for a small local model as much as for a frontier one."""
    return (f"Not run: this exact call just failed ({failure.why}) and nothing on that server "
            f"has changed since. {failure.instead}")
