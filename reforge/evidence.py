"""Evidence objects (Phase 1.2): every conclusion should trace back to a piece of evidence.

An evidence record captures where a fact came from (tool/source + location), a short summary, a
capped raw excerpt, a content hash (for dedup), and a reference to the full raw output stored
outside the prompt. IDs are assigned by the session (`E-0001`, …).

Provenance (ADR 0007). Every record says who produced it:

* `produced_by: host`   - ReTrace itself ran the tool (`agent._dispatch`, the static baseline);
* `produced_by: bridge` - an external agent posted the output (`agent_bridge.post_evidence`).

Admission reads provenance only from these records, never from what a finding says about itself.
A record without `produced_by` (stored before ADR 0007) is treated as not host-produced.
"""
import functools
import hashlib
import itertools
import re
from collections.abc import Callable, Iterable, Mapping
from typing import Any, Union

EXCERPT_CAP = 1500
#: A file ReTrace staged for the target (batch 30, `stage_input_file`): the input a run used,
#: written by the model. Never tool output about the target.
RUNTIME_INPUT_SOURCE = "runtime_input"
VALID_SOURCES = {"ghidra", "x64dbg", "tshark", "procmon",
                 "static_analysis", "dynamic_analysis", "llm", "user", "mcp",
                 RUNTIME_INPUT_SOURCE}

PRODUCED_BY_HOST = "host"
PRODUCED_BY_BRIDGE = "bridge"
PRODUCERS = {PRODUCED_BY_HOST, PRODUCED_BY_BRIDGE}

#: Sources that are not a tool observing the target: model text, analyst notes, and the input
#: files ReTrace staged for a run (their content is the model's).
NON_TOOL_SOURCES = {"llm", "user", RUNTIME_INPUT_SOURCE}
#: Servers whose output only echoes the caller's own arguments. A record from them proves nothing
#: about the target. `findings` is the findings_mcp server removed in W1-9 (it recorded whatever the
#: model sent it); it stays listed because projects stored before the removal can still hold
#: evidence records from it, and citing one must not count as tool evidence.
#: `retrace` (retrace_list_evidence and friends) returns ReTrace's own records, bridge-posted
#: text included, so citing its output would launder that text into tool evidence.
ECHO_SERVERS = {"findings", "retrace"}
# --------------------------------------------------------------------------- runtime success
# A record is runtime proof only if (1) its TOOL observes the running target and (2) this output
# shows the tool succeeded at observing it. Both are decided by a positive predicate per tool,
# written against the strings the servers actually return (servers/x64dbg.py, frida_mcp.py,
# procmon_mcp.py, fuzz_mcp.py, tshark_mcp.py). There is no blacklist of failure strings: a tool
# without a predicate, or an output the predicate does not recognise, is not runtime proof.
# FastMCP serialises a dict result as indented JSON, so JSON tools are read by key.
# TODO(after W1-2): move the tool list to manifest metadata (an `observes_runtime` flag per tool)
# once the manifest reclassification has merged; it lives here so the two branches do not collide.

def is_transport_failure(text: str) -> bool:
    """Whether `text` is, in full, one line of an HTTP bridge's transport failure.

    The shape x64dbg's and GhidraMCP's `safe_get`/`safe_post` print, exactly and case-sensitive:
    `Request failed: <reason>` or `Error <3 digits>: <body>`, alone on a single line once stripped.
    Anything else is a result. A broader test ("starts with error", any case) discarded real
    results: a function list that begins with glibc's `error`, an import `error -> EXTERNAL:...`,
    a class named `Error`, a decompilation returning a type `Error`. A target can also name its
    own symbols that way on purpose.

    The one test for "this plain-text reply is a failed call": the runtime-success predicates
    below, the MCP host (`is_failed_reply`) and harness-submitted evidence all use it. Linear: a
    strip, a substring check and two prefix checks; no regex.
    """
    s = (text or "").strip()
    if not s or "\n" in s:
        return False
    if s.startswith("Request failed: "):
        return True
    code = s[6:9]
    return (s.startswith("Error ") and len(code) == 3 and code.isascii() and code.isdigit()
            and s[9:11] == ": ")


def is_failed_reply(server: str, text: str) -> bool:
    """Whether a reply from `server` is a failure reported as text.

    Only for servers whose SHIPPED manifest sets `legacy_error_text` (the HTTP bridges that
    predate the ToolError contract). Any other server reports a failure with `isError`, so a
    one-line success from it that happens to start with "Error 500:" is not downgraded. The flag
    comes from the manifest, never from the operator's catalogue.
    """
    from . import mcp_manifest

    manifest = mcp_manifest.registry().get(server)
    return bool(manifest and manifest.legacy_error_text) and is_transport_failure(text)


#: What ReTrace's host reads of a call that returned no content at all (`MCPHost._flatten`).
NO_OUTPUT = "(no output)"
_CALLERS_HINT = ". Check the name with search_functions_by_name or list_imports."
#: The bridge's answer (since batch 21) for an import with no reference by name nor through its
#: address and import-table slot (servers/bridge_mcp_ghidra.py `_import_unresolved`).
_IMPORT_UNRESOLVED = ("No references resolved for the import '{function}' by name or through its "
                      "address {echo}; it may still be called through a thunk or a pointer "
                      "resolved at run time (GetProcAddress): try get_xrefs_to on its address "
                      "and search_functions_by_name.")
#: The Ghidra bridge's answers that say Ghidra has nothing for the arguments (batch 16), as the
#: bundled bridge returns them (servers/bridge_mcp_ghidra.py: decompile_callers, string_uses),
#: as it passes the GhidraMCP 1.x plugin's empty results through (function_xrefs,
#: searchFunctions), and the plugin's "not found" failures a bridge without the ToolError
#: contract answers as text. Per bare tool name: whole single-line answers, `{function}` and
#: `{address}` the record's own argument (its location, the model's `name` / `address`),
#: `{skipped}` a count, `{echo}` an argument the record does not keep (a search query or
#: substring: the agent stores only `name` and `address` as the location).
_EMPTY_ANSWERS: dict[str, tuple[str, ...]] = {
    "decompile_function": ("Function not found",),
    "decompile_function_by_address": ("No function found at or containing address {address}",
                                      "No function found at address {address}"),
    "disassemble_function": ("No function found at or containing address {address}",
                             "No function found at address {address}"),
    "get_function_xrefs": ("No references found to function: {function}", _IMPORT_UNRESOLVED),
    "decompile_callers": ("No call sites found for '{function}'" + _CALLERS_HINT,
                          "No call sites found for '{function}' ({skipped} non-call references "
                          "skipped)" + _CALLERS_HINT, _IMPORT_UNRESOLVED),
    "search_functions_by_name": ("No functions matching '{echo}'",),
    "string_uses": ("No strings containing '{echo}'.",),
}
_EMPTY_FIELD = re.compile(r"\{(function|address|skipped|echo)\}")


@functools.cache
def _empty_template(template: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """(literal pieces, field names) of an `_EMPTY_ANSWERS` template, split once."""
    parts = _EMPTY_FIELD.split(template)
    return tuple(parts[0::2]), tuple(parts[1::2])


def _matches_empty(s: str, template: str, location: Mapping[str, Any]) -> bool:
    pieces, fields = _empty_template(template)
    pattern = re.escape(pieces[0])
    for field, piece in zip(fields, pieces[1:], strict=True):
        if field in ("function", "address"):
            value = str(location.get(field) or "")
            if not value:
                return False                     # no argument to compare the echo against
            pattern += re.escape(value)
        elif field == "skipped":
            pattern += r"[0-9]{1,9}"
        else:
            pattern += r"[^\n]{1,512}"            # the bridge caps a query at 512, a substring at 200
        pattern += re.escape(piece)
    return re.fullmatch(pattern, s) is not None


def is_empty_answer(text: str, *, server: str = "", tool: str = "",
                    location: Mapping[str, Any] | None = None) -> bool:
    """Whether `text`, in full, is an answer that says the call found nothing: the host's
    NO_OUTPUT (any server), or, for a Ghidra record (`server` "ghidra", bare `tool` name), one
    of the bridge's "nothing for these arguments" answers in `_EMPTY_ANSWERS`, matched exactly:
    one line, the echoed name or address equal to the record's own argument (`location`).

    Such an answer is a result (the call worked, and "no references" can support a rejection),
    but the only name or address in it is the one the model asked about: the grounded review
    must not read it as the target naming that function (`engine.grounding.record_facts`), or
    "No references found to function: X" would ground a claim about X. Anything else, a
    second line, another server, another name, is content and grounds as before: a target's
    own text that starts like a miss must not strip a record of what it holds. Empty text is
    not an answer of either kind (a record without an excerpt keeps its summary and location).
    Linear: a strip and at most two anchored matches per tool."""
    s = (text or "").strip()
    if s == NO_OUTPUT:
        return True
    if server != "ghidra" or not s or "\n" in s:
        return False
    loc = location if isinstance(location, Mapping) else {}
    return any(_matches_empty(s, t, loc) for t in _EMPTY_ANSWERS.get(tool, ()))


def _as_json(text: str) -> dict[str, Any] | None:
    import json
    try:
        value = json.loads(text)
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


def _field(text: str, key: str) -> Any:
    """Top-level JSON value of `key`, or None. The predicates run on the FULL tool output when the
    record is created; text that does not parse as a JSON object (truncated, or not JSON) proves
    nothing, so there is no partial-text fallback (a nested `"hit": true` would satisfy one)."""
    doc = _as_json(text)
    return doc.get(key) if doc is not None else None


def _no_error(text: str) -> bool:
    return not is_transport_failure(text) and _field(text, "error") is None


def _positive(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _nonempty(value: Any) -> bool:
    return bool(value) and not isinstance(value, bool)


def _first_line(text: str) -> str:
    """The first line of a tool's output, ended by "\n" only: `splitlines` also ends it at
    U+0085/U+2028/U+2029, which target text in that line could use to cut it down to a shape
    (a hex dump, a "# Trace" header) it does not have."""
    stripped = text.strip()
    return stripped.split("\n", 1)[0].rstrip("\r") if stripped else ""


_HEX_DUMP = re.compile(r"^[0-9a-fA-F]{2}(?:[0-9a-fA-F\s]*)$")
_FRIDA_EVENTS = re.compile(r"events captured:\s*(\d+)")
#: The header `tshark_mcp.transport_security_audit` prints when it found something (W4-3); its
#: "No transport-security weakness observed" answer and tshark's own errors do not match.
_TSHARK_AUDIT = re.compile(r"^# Transport-security audit: ([1-9]\d*) item\(s\) in ")


def _tshark_ok(text: str) -> bool:
    return bool(_TSHARK_AUDIT.match(_first_line(text)))


_TRIAGE_TARGET = re.compile(r"^target:\s*`([^`]+)`\s*$", re.M)
_TRIAGE_TYPE = re.compile(r"^-\s*type:\s*\*\*([^*]+)\*\*", re.M)
_TRIAGE_EXIT = re.compile(r"^exit code:\s*(-?\d+)\s*$", re.M)


def _same_path(a: str, b: str) -> bool:
    import os
    norm = lambda p: os.path.normcase(os.path.normpath(os.path.abspath(p)))  # noqa: E731
    return bool(a) and bool(b) and norm(a) == norm(b)


def _triage_ok(text: str, target: str | None) -> bool:
    """`fuzz__triage_crash`: a classified fault of THE PROJECT'S TARGET.

    The report names the binary it ran (`target: \\`...\\``); any non-zero exit of any binary
    used to count (`/usr/bin/false` "crashed"). Required: the binary is the project's target, and
    the fault is classified (a `type:` other than `unknown`) or the process died by a signal
    (negative exit code on POSIX) or an exception (NTSTATUS 0xC0000000 and up on Windows). A hang
    is not a crash; "No crash" is not one either.
    """
    if not _first_line(text).startswith("# Triage:") or "No crash:" in text:
        return False
    named = _TRIAGE_TARGET.search(text)
    if not named or not _same_path(named.group(1), target or ""):
        return False
    kind = _TRIAGE_TYPE.search(text)
    if kind and kind.group(1).strip().lower() not in ("unknown", ""):
        return True
    code = _TRIAGE_EXIT.search(text)
    if not code:
        return False             # no exit code: a hang/timeout report, not a crash
    rc = int(code.group(1))
    return rc < 0 or (rc & 0xFFFFFFFF) >= 0xC0000000


#: The `region` values of an x64dbg read (servers/x64dbg.py `_region_of`) whose content the run
#: can have produced: a module's writable data (a .data global) and memory outside any module
#: (heap, stack). `image_readonly` (a .rdata constant), `image` and `unknown` are not.
X64DBG_RUNTIME_REGIONS = frozenset({"image_writable", "not_image"})


def _x64dbg_paused(doc: Mapping[str, Any]) -> bool:
    """Whether an x64dbg reply's own `debuggee` header says the server verified the debuggee
    paused when it answered (servers/x64dbg.py `_debuggee`: a pause needs readable registers)."""
    head = doc.get("debuggee")
    return isinstance(head, Mapping) and head.get("state") == "paused"


def _x64dbg_stop_ok(text: str) -> bool:
    """A BreakAndInspect / BreakAtApiAndInspect reply that is a real stop: `hit` literally true,
    `stopped_at` the breakpoint (both as the server writes them, `0x` hex), no error, and the
    debuggee verified paused in the same reply. A stop with an unreadable cip (`hit`
    "unverified"), a stop elsewhere, or a reply of a server before batch 21 (no `debuggee`
    header) is not runtime proof."""
    if is_transport_failure(text):
        return False
    doc = _as_json(text)
    if doc is None or doc.get("hit") is not True or doc.get("error") is not None:
        return False
    stop = _hexint(doc.get("stopped_at"))
    return stop is not None and stop == _hexint(doc.get("breakpoint")) and _x64dbg_paused(doc)


def _x64dbg_read_ok(text: str, content: Callable[[Mapping[str, Any]], bool]) -> bool:
    """An x64dbg read (ReadCallArguments, ReadStringSmart, MemoryRead) made while the server
    verified the debuggee paused, in the same reply, with `content` true of it."""
    if is_transport_failure(text):
        return False
    doc = _as_json(text)
    return (doc is not None and doc.get("error") is None and _x64dbg_paused(doc)
            and bool(content(doc)))


#: (server, tool) -> predicate over the output text. ONLY tools listed here can be runtime proof.
#: Deliberately absent: x64dbg DebugRun/state/EnumHandles/EnumTcpConnections (state of a process,
#: not behaviour of the target), procmon_summary/load/va_summary, fuzz setup and corpus tools, frida listings and presets.
RUNTIME_SUCCESS = {
    # x64dbg (batch 21): the breakpoint was really hit (the server saw the debuggee paused with
    # cip at the breakpoint) and the arguments read at it; a read counts only when the same
    # reply says the server verified the debuggee paused, and a string or bytes of a module's
    # read-only data (a .rdata constant) are the program's static content, not a runtime
    # observation. See `_x64dbg_stop_ok` / `_x64dbg_read_ok`.
    ("x64dbg", "BreakAndInspect"): lambda t: _x64dbg_stop_ok(t),
    ("x64dbg", "BreakAtApiAndInspect"): lambda t: _x64dbg_stop_ok(t),
    ("x64dbg", "ReadCallArguments"):
        lambda t: _x64dbg_read_ok(t, lambda doc: _nonempty(doc.get("arguments"))),
    ("x64dbg", "WaitForBreak"):
        lambda t: _field(t, "paused") is True,
    ("x64dbg", "GetCallStack"):
        lambda t: _no_error(t) and (_positive(_field(t, "total"))
                                    or _nonempty(_field(t, "entries"))),
    ("x64dbg", "ReadStringSmart"):
        lambda t: _x64dbg_read_ok(t, lambda doc: _nonempty(doc.get("string"))
                                  and doc.get("region") in X64DBG_RUNTIME_REGIONS),
    ("x64dbg", "MemoryRead"):
        lambda t: _x64dbg_read_ok(t, lambda doc: isinstance(doc.get("hex"), str)
                                  and bool(_HEX_DUMP.match(doc["hex"]))
                                  and doc.get("region") in X64DBG_RUNTIME_REGIONS),
    # Frida: at least one call intercepted inside the running process.
    ("frida", "trace_sinks"):
        lambda t: frida_title_line(t).startswith("# Trace")
        and any(int(n) > 0 for n in _FRIDA_EVENTS.findall(t)),
    ("frida", "trace_custom_apis"):
        lambda t: frida_title_line(t).startswith("# Trace")
        and any(int(n) > 0 for n in _FRIDA_EVENTS.findall(t)),
    # Procmon: events of the captured run, or one of the analyses that found something.
    ("procmon", "procmon_query_events"):
        lambda t: _positive(_field(t, "count")) and _nonempty(_field(t, "events")),
    ("procmon", "procmon_behavior_summary"):
        lambda t: _positive(_field(t, "events_considered")),
    ("procmon", "procmon_dll_hijack_candidates"):
        lambda t: _first_line(t).startswith("# DLL hijacking candidates (runtime)"),
    ("procmon", "procmon_insecure_file_usage"):
        lambda t: _first_line(t).startswith("# File use in user-writable paths"),
    ("procmon", "procmon_toctou_candidates"):
        lambda t: _first_line(t).startswith("# TOCTOU candidates"),
    # Fuzzing: the target crashed (or hung) on the input under the debugger.
    ("fuzz", "triage_crash"): _triage_ok,     # needs the project's target: see _triage_ok
    # tshark: the transport-security audit found at least one weakness in the captured traffic,
    # each item citing its frames (W4-3; it replaced the HTTP and DNS listing tools).
    ("tshark", "transport_security_audit"): _tshark_ok,
}

#: Checks that take the project's target as a second argument.
_TARGET_BOUND = frozenset({("fuzz", "triage_crash")})
#: The host-computed field on an evidence record that says it is runtime proof.
RUNTIME_FLAG = "runtime_observation"

#: server -> the tools that can be runtime proof (derived from RUNTIME_SUCCESS).
RUNTIME_TOOLS: dict[str, frozenset] = {
    server: frozenset(t for (s, t) in RUNTIME_SUCCESS if s == server)
    for server in {s for (s, _t) in RUNTIME_SUCCESS}
}
#: Kept for callers that only need the server families with runtime tools.
RUNTIME_SERVERS = frozenset(RUNTIME_TOOLS)


# --------------------------------------------------------------------------- runtime subject
# What a runtime record says it observed, read from the same server output strings as the
# predicates above: the process or binary it ran, code addresses (a breakpoint, a stop, a call
# stack frame, a fault), the API it broke on or hooked, and the words of frame comments. The
# grounded review (`engine.grounding.check_runtime_relevant`) ties these to a finding's claim
# (advice only); nothing here judges relevance. Bounded: at most _SUBJECT_MAX of each kind, names clipped.
_SUBJECT_MAX = 256
_SUBJECT_NAME = 260
_HEXVAL = re.compile(r"(?<![0-9A-Za-z_])(?:0x)?([0-9a-fA-F]{1,16})(?![0-9A-Za-z_])")
_FRIDA_TITLE = re.compile(r"^# Trace sink: (.{1,260}?) \([^()\n]{0,400}\)$")
_FRIDA_API = re.compile(r"^## (\S{1,128}) — \d+ calls?$", re.M)
_FRIDA_FROM = re.compile(r"^[ \t]*called from: (0x[0-9a-fA-F]{1,16})([^\n]{0,300})", re.M)
_TRIAGE_FAULT = re.compile(r"\bfault at (0x[0-9a-fA-F]{1,16})")


def _hexint(value: Any) -> int | None:
    """An address the bridge printed: an int, or a `0x`-prefixed hex string (a bare word such as
    `1234` or `add` is not read as one)."""
    if isinstance(value, int) and not isinstance(value, bool):
        return value if value >= 0 else None
    text = value.strip() if isinstance(value, str) else ""
    if not text[:2].lower() == "0x":
        return None
    m = _HEXVAL.fullmatch(text)
    return int(m.group(1), 16) if m else None


def _clip_name(value: Any) -> str:
    text = "".join(ch for ch in str(value or "") if ch.isprintable()).strip()
    return text[:_SUBJECT_NAME]


def _empty_subject() -> dict[str, Any]:
    return {"processes": [], "addresses": [], "apis": [], "words": []}


def runtime_subject(rec: Mapping[str, Any], raw: str | None = None) -> dict[str, Any]:
    """What a runtime record observed, from its FULL output (`raw`) or its excerpt.

    Returns `{"processes", "addresses", "apis", "words"}`, each a bounded list:

    * `processes`: the process image names the output attributes its events to (a Procmon event
      query or behaviour summary), or the program a Frida trace was given (a file name, a process
      name or a PID, as the caller passed it);
    * `addresses`: code addresses the output observed (a breakpoint hit, the stop, call-stack
      frames, a fault, a Frida caller);
    * `apis`: the API a breakpoint was set on or a hook intercepted (`module!api` -> `api`);
    * `words`: the text of call-stack frame comments and Frida caller symbols.

    Only positive ties are read from these (`grounding.check_runtime_relevant`): a name that is
    not the target's says nothing, since a query may be filtered to a child process and a
    program may run under another name.
    """
    out = _empty_subject()
    text = str(raw if raw is not None else rec.get("raw_excerpt") or "")
    if not text.strip():
        return out
    server, tool = server_of(rec), tool_of(rec)

    def addr(value: Any) -> None:
        v = _hexint(value)
        if v is not None and v not in out["addresses"] and len(out["addresses"]) < _SUBJECT_MAX:
            out["addresses"].append(v)

    def word(value: Any) -> None:
        if len(out["words"]) < _SUBJECT_MAX:
            out["words"].append(_clip_name(value))

    try:
        if server == "x64dbg":
            doc = _as_json(text) or {}
            for key in ("breakpoint", "stopped_at", "cip", "address", "api_address"):
                addr(doc.get(key))
            api = str(doc.get("api") or "")
            if api:
                out["apis"].append(_clip_name(api.split("!")[-1]))
            entries = doc.get("entries") if isinstance(doc.get("entries"), list) else []
            for entry in entries[:_SUBJECT_MAX]:
                if isinstance(entry, Mapping):
                    for key in ("addr", "from", "to"):
                        addr(entry.get(key))
                    if entry.get("comment"):
                        word(entry.get("comment"))
        elif server == "procmon":
            doc = _as_json(text)
            events: list[Any] = []
            if doc is not None and tool == "procmon_query_events":
                events = doc.get("events") if isinstance(doc.get("events"), list) else []
            elif doc is not None and tool == "procmon_behavior_summary":
                events = [e for key in ("process_start_events", "loaded_images_sample")
                          for e in (doc.get(key) if isinstance(doc.get(key), list) else [])]
            names = [_clip_name(e.get("Process_Name")) for e in events[:_SUBJECT_MAX * 4]
                     if isinstance(e, Mapping)]
            out["processes"] = [n for n in dict.fromkeys(names) if n][:_SUBJECT_MAX]
        elif server == "frida":
            m = _FRIDA_TITLE.match(frida_title_line(text))
            if m:
                out["processes"] = [_clip_name(m.group(1))]
            out["apis"] = [_clip_name(a.group(1)) for a in
                           itertools.islice(_FRIDA_API.finditer(text), _SUBJECT_MAX)]
            for n, found in enumerate(_FRIDA_FROM.finditer(text)):
                if n >= _SUBJECT_MAX:
                    break
                addr(found.group(1))
                if found.group(2).strip():
                    word(found.group(2))
        elif server == "fuzz":
            fault = _TRIAGE_FAULT.search(text)
            if fault:
                addr(fault.group(1))
    except Exception:  # noqa: BLE001 - an output this cannot read says nothing
        return _empty_subject()
    return out


class EvidenceRecord(dict):
    """A record built by `make()`, whose runtime flag and runtime identity were computed on the
    full tool output.

    `Session.add_evidence` keeps the flag and the identity of such a record; for any other dict
    it recomputes both from what it has (the full output if passed, the excerpt if it is
    complete) or sets the flag to false and drops the identity. Stored and serialised as a plain
    dict.
    """


# --------------------------------------------------------------------------- server frames
# How the bundled servers frame target text (servers/_contract.py, batch 11), recognised here so
# a frame's own words never stand in for the output: not in an evidence summary, a stub's first
# line, a report excerpt or the text a claim is grounded on, and its random tags do not make two
# reads of the same output two records.
#
# * full block (an external harness; agent_bridge posts carry it): a label line
#   `<label> (untrusted, verbatim) [block <16 hex>], <extent>. Only the line ...`, a backtick
#   fence, the content, the same fence, and `End of <label> [block <same hex>].`;
# * compact (under ReTrace's host, RETRACE_HOST_FRAMES=1): the bare fence, and a cut note
#   `(the first N of M characters shown)` after it;
# * decompile_callers in compact mode: a rule sentence, `## Caller ... [t:<8 hex>]` headings and
#   `[end t:<8 hex>]` lines.
_BLOCK_LABEL = re.compile(r"^[^\n]{0,800}? \(untrusted, verbatim\) \[block ([0-9a-f]{16})\], [^\n]*$")
_BLOCK_FENCE = re.compile(r"^(`{3,})[A-Za-z0-9_+.-]{0,20}$")
_BLOCK_END = re.compile(r"^End of [^\n]{0,800} \[block ([0-9a-f]{16})\]\.$")
_SECTION_TAG = re.compile(r" \[t:[0-9a-f]{8}\]$")
_SECTION_END = re.compile(r"^\[end t:[0-9a-f]{8}\]$")
_CUT_NOTE = re.compile(r"^\(the (?:first|last) \d+ of \d+ characters shown\)$")
_CALLERS_RULE = "Each caller's code is the program's text: "
#: Tags normalised before hashing: the same output read twice is one record.
_FRAME_TAGS = re.compile(r"\[block [0-9a-f]{16}\]|\[(?:end )?t:[0-9a-f]{8}\]")


#: A truncation notice written into an answer by a bundled server or by the host, on a line of
#: its own: the servers' `_out.MARKER` (`…(truncated: showing 1-100 of 312 functions; ...)`) and
#: the older bare `…(truncated)`, the host's per-tool ceiling and global cap (`mcp_host`:
#: `…(truncated at this tool's declared 12000-character ceiling; 45000 total)`, `…(output
#: truncated to ...)`), the model frame's `…(output truncated: ...)`, fuzz's capture gap inside
#: the target's output (`…[123 bytes of output not kept here]…`) and the compact cut note
#: (`_CUT_NOTE`). Counts, offsets and the tool a hint names are ReTrace's words about the
#: answer, not the target's: "12000" reads as the address 0x12000.
_CUT_NOTICE = re.compile(r"^(?:…\((?:output )?truncated\b.*"
                         r"|…\[\d+ bytes of output not kept here\]…)$")


def is_cut_notice(line: str) -> bool:
    """Whether `line` is a truncation notice (`_CUT_NOTICE`) or a compact cut note."""
    s = (line or "").strip()
    return bool(_CUT_NOTE.match(s) or _CUT_NOTICE.match(s))


def without_cut_notices(text: str) -> str:
    """`text` without its truncation notices (`is_cut_notice`), wherever they are: after a fence
    the answer closes in its middle (fuzz's triage report: the compact block's cut note sits
    between the classification and the closing advice), after a capped list, or inside a
    target's output (fuzz's capture gap). For the text a claim is grounded on: a notice's counts
    and the call it suggests are not target evidence. Dropping a look-alike the target printed
    only takes words away from grounding, never adds any. Not for display: a report excerpt
    keeps the notice, which tells its reader what is missing."""
    text = str(text or "")
    lines = text.split("\n")
    kept = [line for line in lines if not is_cut_notice(line)]
    return text if len(kept) == len(lines) else "\n".join(kept)


def is_frame_line(line: str) -> bool:
    """Whether `line` is a server frame's own words (a block label, a fence, an end line, a
    section tag line, a cut note or truncation notice, the callers rule), not output."""
    s = (line or "").strip()
    return bool(_BLOCK_LABEL.match(s) or _BLOCK_FENCE.match(s) or _BLOCK_END.match(s)
                or _SECTION_END.match(s) or is_cut_notice(s) or s.startswith(_CALLERS_RULE))


def unwrap_server_block(text: str) -> str:
    """`text` with the bundled servers' frames taken off and their content kept, in both modes,
    and nothing else touched (a fence or tag-like line in ordinary output stays as it is):

    * a full block: its label line, the fence after it, the same fence closing it and the end
      line with the label's tag right after that (a forged end line with another tag is content);
    * a compact block: a bare fence that is the output's first line, or that follows a caller
      heading `## ... [t:<tag>]`, with the same fence closing it and a cut note right after;
    * a caller heading's ` [t:<tag>]`, the `[end t:<tag>]` line of a tag seen in a heading, and
      the callers rule as the output's first or second line.

    A block cut before its end (a capped excerpt) loses its opening lines and keeps the rest.
    Linear: a block's lines are scanned once."""
    lines = str(text or "").split("\n")
    out: list[str] = []
    tags: set = set()
    i, n, seen = 0, len(lines), 0           # seen: non-blank lines before this one
    while i < n:
        line = lines[i]
        label = _BLOCK_LABEL.match(line)
        opener = _BLOCK_FENCE.match(lines[i + 1]) if label and i + 1 < n else None
        if label and opener:
            fence, tag = opener.group(1), label.group(1)
            j = i + 2
            while j < n and not (lines[j] == fence and j + 1 < n
                                 and (m := _BLOCK_END.match(lines[j + 1])) and m.group(1) == tag):
                j += 1
            out.extend(lines[i + 2:j])
            i, seen = j + 2, seen + 1
            continue
        bare = _BLOCK_FENCE.match(line)
        after_heading = bool(out) and bool(_SECTION_TAG.search(lines[i - 1] if i else ""))
        if bare and (seen == 0 or after_heading):
            # The fence is longer than any backtick run inside, so only the same fence closes it.
            j = i + 1
            while j < n and lines[j] != bare.group(1):
                j += 1
            out.extend(lines[i + 1:j])
            i, seen = j + 1, seen + 1
            if i < n and _CUT_NOTE.match(lines[i]):
                i += 1
            continue
        section = _SECTION_END.match(line)
        if section and line[7:15] in tags:
            i += 1
            continue
        if seen <= 1 and line.startswith(_CALLERS_RULE):
            i, seen = i + 1, seen + 1
            continue
        if line.startswith("## ") and (m := _SECTION_TAG.search(line)):
            tags.add(m.group(0)[4:12])
            line = line[:m.start()]
        out.append(line)
        seen += 1 if line.strip() else 0
        i += 1
    return "\n".join(out)


#: A CommonMark fence line: up to three spaces, then 3+ backticks (no backtick after them) or
#: 3+ tildes.
_ANY_FENCE = re.compile(r"^ {0,3}(?:(`{3,})[^`]*|(~{3,}).*)$")


def open_fence(text: str) -> str:
    """The run of backticks or tildes of the code fence `text` ends inside, or "" when it ends
    outside every fence (a fence closes at a line of the same character, at least as long, with
    only spaces after it). `agent.frame_untrusted` closes it before its truncation notice, so the
    notice and the frame's end marker are not read as part of a code block. Linear."""
    run = ""
    for line in str(text or "").split("\n"):
        if run:
            body = line.strip(" ")
            if (len(line) - len(line.lstrip(" ")) <= 3 and body and set(body) == {run[0]}
                    and len(body) >= len(run)):
                run = ""
            continue
        m = _ANY_FENCE.match(line)
        if m:
            run = m.group(1) or m.group(2)
    return run


def first_meaningful_line(text: str) -> str:
    """The first non-blank line of `text` once the server frames are off (the C signature of a
    decompile, not its label or its fence), stripped."""
    # Notices off first: a notice before a bare fence would otherwise leave the fence as the
    # first line (the unwrap takes a bare fence off only as the output's first line).
    for line in unwrap_server_block(without_cut_notices(text)).split("\n"):
        if line.strip():
            return line.strip()
    return ""


def summary_line(text: str, cap: int = 200) -> str:
    """The line an evidence summary quotes: the output's first line as the host has always taken
    it, unless that line is a server frame's own words, then the first line of the content."""
    stripped = (text or "").strip()
    first = stripped.splitlines()[0] if stripped else ""
    if first.startswith(_INSTRUMENTED) and "\n" in stripped:
        # A Frida trace's identity line (batch 18): the summary quotes its title instead.
        first = frida_title_line(stripped)
    if first and is_frame_line(first):
        first = first_meaningful_line(stripped)
    return first[:cap]


def _hash(text: str) -> str:
    text = _FRAME_TAGS.sub(lambda m: "[block]" if m.group(0).startswith("[block") else "[t]",
                           text or "")
    return hashlib.sha1(text.encode("utf-8", "replace")).hexdigest()[:12]


def make(source: str, summary: str, raw: str = "", *, tool_name: str = "",
         location: dict[str, Any] | None = None, truncated: bool = False,
         produced_by: str = PRODUCED_BY_HOST) -> dict[str, Any]:
    """Build an evidence record (without an ID — the session assigns it).

    `produced_by` is `host` for a tool ReTrace ran itself and `bridge` for output an external
    agent posted. Anything else is refused: a wrong label here would let posted text pass as an
    observation ReTrace made.
    """
    if produced_by not in PRODUCERS:
        raise ValueError(f"produced_by={produced_by!r} is not one of {sorted(PRODUCERS)}")
    raw = raw or ""
    excerpt = raw[:EXCERPT_CAP]
    summary = (summary or "").strip()
    # A caller that quoted the output's first line (agent_bridge.post_evidence) may have quoted a
    # server frame's label or fence: quote the content's first line instead.
    naive = raw.strip().splitlines()[0][:200] if raw.strip() else ""
    if naive and summary.endswith(naive) and is_frame_line(naive):
        summary = summary[:len(summary) - len(naive)] + summary_line(raw)
    rec = EvidenceRecord({
        "source": source if source in VALID_SOURCES else "mcp",
        "tool_name": tool_name or "",
        "location": location or {},
        "summary": summary[:300],
        "raw_excerpt": excerpt,
        "hash": _hash(raw or summary),
        "truncated": bool(truncated or len(raw) > EXCERPT_CAP),
        "produced_by": produced_by,
    })
    # Evaluated on the FULL output, here where it is still available (the stored excerpt is
    # capped). Only the host observes; target-bound checks are completed by Session.add_evidence.
    rec[RUNTIME_FLAG] = (produced_by == PRODUCED_BY_HOST and runtime_observation(rec, raw))
    # The image the tool verified and ran, from the server's header (IDENTITY_FIELD): host only.
    ident = runtime_identity(rec, raw) if produced_by == PRODUCED_BY_HOST else None
    if ident is not None:
        rec[IDENTITY_FIELD] = ident
    return rec


def location_from_finding(f: dict[str, Any]) -> dict[str, Any]:
    loc = f.get("location") or ""
    out: dict[str, Any] = {}
    if loc:
        out["function" if ("fun_" in loc.lower() or "sub_" in loc.lower() or "@" in loc) else "address"] = loc
    return out


# --------------------------------------------------------------------------- provenance
def server_of(rec: Mapping[str, Any]) -> str:
    """The tool family a record came from: its `source`, or the server in its tool name.

    `source` collapses every server outside VALID_SOURCES to `mcp`, so for those the qualified
    tool name (`frida__attach`, `mcp__frida__attach`) is what still says which server ran.
    """
    source = str(rec.get("source") or "").lower()
    if source and source != "mcp":
        return source
    parts = [p for p in str(rec.get("tool_name") or "").lower().split("__") if p]
    if parts and parts[0] == "mcp":
        parts = parts[1:]
    return parts[0] if parts else source


def is_tool_record(rec: Mapping[str, Any]) -> bool:
    """True when the record is a tool's output about the target, not model or analyst text."""
    source = str(rec.get("source") or "").lower()
    if not source or source in NON_TOOL_SOURCES:
        return False
    return server_of(rec) not in ECHO_SERVERS


def tool_of(rec: Mapping[str, Any]) -> str:
    """The bare tool name of a record: `mcp__x64dbg__BreakAndInspect` -> `BreakAndInspect`."""
    parts = [p for p in str(rec.get("tool_name") or "").split("__") if p]
    return parts[-1] if len(parts) >= 2 else ""


def needs_target(rec: Mapping[str, Any]) -> bool:
    """True when the record's success check must compare against the project's target."""
    return (server_of(rec), tool_of(rec)) in _TARGET_BOUND


def runtime_observation(rec: Mapping[str, Any], raw: str | None = None,
                        target: str | None = None) -> bool:
    """Whether this tool output is an observation of the running target (RUNTIME_SUCCESS).

    `raw` is the FULL tool output (the excerpt is used only when it is not given); `target` is the
    project's target path, which target-bound checks (triage_crash) require. Computed when the
    record is created, never from a record's own claim.
    """
    predicate = RUNTIME_SUCCESS.get((server_of(rec), tool_of(rec)))
    text = str(raw if raw is not None else rec.get("raw_excerpt") or "").strip()
    if predicate is None or not text:
        return False
    try:
        if (server_of(rec), tool_of(rec)) in _TARGET_BOUND:
            return bool(predicate(text, target))
        return bool(predicate(text))
    except Exception:  # noqa: BLE001 - an output the predicate cannot read proves nothing
        return False


def is_runtime_record(rec: Mapping[str, Any]) -> bool:
    """True when the record carries the host-computed runtime flag (RUNTIME_FLAG).

    The flag is set from the full output when the record is created (`make`, and
    `Session.add_evidence` with the project's target), per tool and per output: a setup check, a
    summary of nothing, a breakpoint that was never hit, a transport failure or a crash of some
    other binary is not runtime proof. A record without the flag (stored before it existed) is not.
    """
    return is_tool_record(rec) and rec.get(RUNTIME_FLAG) is True


def is_host_produced(rec: Mapping[str, Any]) -> bool:
    """True only for records ReTrace's own host produced. A missing label means not host."""
    return rec.get("produced_by") == PRODUCED_BY_HOST


# --------------------------------------------------------------------------- runtime identity
# Which image a runtime tool actually ran, as the SERVER verified it (batch 18, P1-1): its SHA-256
# and, from Frida, whether the project's target is among the process's loaded modules. Read once,
# from the full output, when the host creates the record (`make`, `Session.add_evidence`), and
# stored as the host-computed IDENTITY_FIELD; the engine reads only that field (`identity_of`,
# `identity_matches`), as it reads RUNTIME_FLAG.
#
# Only a server's own fixed header lines are read, at fixed positions before any text of the
# model or the target, so neither can forge one or push it out of reach:
#
# * Frida `trace_sinks` / `trace_custom_apis` (servers/frida_mcp.py `_format`): line 1 is
#   `instrumented: {json}` (`_identity_line`: the SHA-256, device, inode, pid and mode of the file
#   the server hashed after its checks, and the module check; numbers, digests and fixed words,
#   a few hundred characters at most), line 2 the title `# Trace sink: ...` / `# Trace custom:
#   ...`. Every value from the target comes later, on one line after a prefix.
# * fuzz `triage_crash`: `# Triage: <name>` (one line), an optional `⚠ <fixed note>` line,
#   `target: \`<path>\`` (one line), then `sha256: <hex>`: the digest the server read through the
#   descriptor it checked and compared with the SHA-256 the host's per-call record approved
#   (`run_identity_refusal`). The target's own output is printed at the end, framed.
# * x64dbg runtime reads and stops (batch 21: BreakAndInspect, BreakAtApiAndInspect,
#   ReadCallArguments, ReadStringSmart, MemoryRead): the reply is one JSON object the server
#   writes, and its top-level `debuggee` header (servers/x64dbg.py `_debuggee`) holds `image`:
#   the main module's path as the plugin reported it and, when the bridge read that very file on
#   its own machine (`verified` "local", `exists` true), its SHA-256. Values from the target are
#   JSON strings inside it, so they cannot add or move a top-level key; a reply cut short does
#   not parse and identifies nothing. An `unverified` image (a remote plugin, a path of another
#   machine) carries no identity.
#
# Lines are split on "\n" only (a U+2028 inside a value does not end a line here). A record the
# host did not produce never carries an identity (a bridge post is the external agent's text).
# The module check is the target process's own answer (its module list), so it is used to TIE a
# trace to the target only through a hash the server read from the file, and to rule the target
# out only when the server compared every listed module: it can take runtime proof away, never
# give a status the evidence does not otherwise support.
#: The host-computed field: `{"sha256", "via"}`, plus `modules` ({"target_sha256", "loaded",
#: "complete"}) when Frida checked the loaded modules against the project's target.
IDENTITY_FIELD = "runtime_identity"
_SHA256_HEX = re.compile(r"[0-9a-f]{64}")
_FRIDA_TITLE_LINE = re.compile(r"^# Trace (?:sink|custom): ")
_INSTRUMENTED = "instrumented: "
_TRIAGE_HEADER = re.compile(r"^# Triage: [^\n]{0,4000}$")
_TRIAGE_NOTE = re.compile(r"^\u26a0 [^\n]{0,1000}$")
_TRIAGE_TARGET_LINE = re.compile(r"^target: `[^`\n]{1,4096}`$")
_TRIAGE_SHA = re.compile(r"^sha256: ([0-9a-f]{64})$")
#: The longest `instrumented:` line read (the server's is under 600 characters).
_IDENTITY_LINE_MAX = 2048
#: Where each identity is read from, by (server, tool).
_IDENTITY_TOOLS = {("frida", "trace_sinks"): "frida_instrumented",
                   ("frida", "trace_custom_apis"): "frida_instrumented",
                   ("fuzz", "triage_crash"): "triage_header",
                   **{("x64dbg", t): "x64dbg_debuggee"
                      for t in ("BreakAndInspect", "BreakAtApiAndInspect", "ReadCallArguments",
                                "ReadStringSmart", "MemoryRead")}}


def _sha(value: Any) -> str:
    return value if isinstance(value, str) and _SHA256_HEX.fullmatch(value) else ""


def _count(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else -1


def frida_title_line(text: str) -> str:
    """The title line of a Frida trace: line 2 under an `instrumented:` line 1 (servers since
    batch 18), else line 1."""
    first, _sep, rest = str(text or "").strip().partition("\n")
    if first.rstrip("\r").startswith(_INSTRUMENTED):
        return rest.split("\n", 1)[0].rstrip("\r")
    return first.rstrip("\r")


def _frida_identity(lines: list[str]) -> dict[str, Any] | None:
    if len(lines) < 2 or not _FRIDA_TITLE_LINE.match(lines[1]):
        return None
    line = lines[0]
    if not line.startswith(_INSTRUMENTED) or len(line) > _IDENTITY_LINE_MAX:
        return None
    doc = _as_json(line[len(_INSTRUMENTED):])
    digest = _sha((doc or {}).get("sha256"))
    if not digest:
        return None
    out: dict[str, Any] = {"sha256": digest, "via": "frida_instrumented"}
    mods = doc.get("modules")
    if isinstance(mods, Mapping) and _sha(mods.get("target_sha256")) \
            and _count(mods.get("loaded")) >= 0:
        out["modules"] = {"target_sha256": mods["target_sha256"],
                          "loaded": _count(mods.get("loaded")),
                          "complete": mods.get("checked") == "all"}
    return out


def _triage_identity(lines: list[str]) -> dict[str, Any] | None:
    if not lines or not _TRIAGE_HEADER.match(lines[0]):
        return None
    at = 1
    if len(lines) > at and _TRIAGE_NOTE.match(lines[at]):
        at += 1
    if len(lines) <= at + 1 or not _TRIAGE_TARGET_LINE.match(lines[at]):
        return None
    m = _TRIAGE_SHA.match(lines[at + 1])
    return {"sha256": m.group(1), "via": "triage_header"} if m else None


def _x64dbg_identity(text: str) -> dict[str, Any] | None:
    """The identity of an x64dbg runtime reply: the SHA-256 in its `debuggee.image` header, when
    the bridge read the file itself (`verified` local, `exists` true), else None.

    What it proves is narrow: the file at the path the PLUGIN reported for the main module
    (`mod.main()` in its module list) had this content when the bridge hashed it. It does not
    prove which process x64dbg is debugging: the path is the plugin's word, the file can change
    between the load and the hash, and nothing ties the module list to the pid. So a mismatch
    with the target's digest is evidence that another program ran (`intake.identity_bound`
    only ever lowers on it); a match is never proof that this record observed the target."""
    doc = _as_json(text.strip())
    head = doc.get("debuggee") if doc is not None else None
    image = head.get("image") if isinstance(head, Mapping) else None
    if not isinstance(image, Mapping) or image.get("verified") != "local" \
            or image.get("exists") is not True:
        return None
    digest = _sha(image.get("sha256"))
    return {"sha256": digest, "via": "x64dbg_debuggee"} if digest else None


def runtime_identity(rec: Mapping[str, Any], raw: str | None = None
                     ) -> dict[str, Any] | None:
    """The identity of the image a runtime tool ran, read from the server's own header lines of
    the FULL output (`raw`; the excerpt when not given), or None: a tool that reports none, an
    output without the header where the server writes it, or a malformed digest. Computed when
    the host creates the record; see the section comment for why target output cannot forge it.
    """
    via = _IDENTITY_TOOLS.get((server_of(rec), tool_of(rec)))
    text = str(raw if raw is not None else rec.get("raw_excerpt") or "")
    if via is None or not text:
        return None
    lines = [ln.rstrip("\r") for ln in text.split("\n", 5)[:5]]
    try:
        if via == "x64dbg_debuggee":
            return _x64dbg_identity(text)
        return _frida_identity(lines) if via == "frida_instrumented" else _triage_identity(lines)
    except Exception:  # noqa: BLE001 - a header this cannot read identifies nothing
        return None


def identity_of(rec: Mapping[str, Any]) -> dict[str, Any] | None:
    """The host-computed identity stored on a record (IDENTITY_FIELD), or None: not a host
    record, no identity, or a stored value of the wrong shape."""
    if not is_host_produced(rec):
        return None
    ident = rec.get(IDENTITY_FIELD)
    if not isinstance(ident, Mapping) or not _sha(ident.get("sha256")):
        return None
    return ident


def identity_matches(rec: Mapping[str, Any], target_sha256: str,
                     library: bool | None, macho: bool = False) -> bool | None:
    """Whether the image this runtime record ran is the project's target, by SHA-256.

    True: the image the server verified has the target's SHA-256, or a module the server found
    loaded has it (`modules`, for any kind of target: a library inside a host process, or the
    main image listed among the modules). False: the record carries an identity and it is
    another program's: the target is a known executable (`library` False) and the image is not
    it, or the server compared every loaded module with this same target digest and none is it.
    None (unknown) otherwise: no identity, no target digest, a library or a target of unknown
    kind whose modules were not all checked, and any Mach-O target that does not match
    (`macho`): re-signing a Mach-O (`codesign -s -`, which macOS needs to run or instrument a
    copy) changes its SHA-256, so a mismatch there proves nothing and today's rule applies.
    """
    ident = identity_of(rec)
    want = _sha(str(target_sha256 or "").lower())
    if ident is None or not want:
        return None
    if ident["sha256"] == want:
        return True
    mods = ident.get("modules")
    mods = mods if isinstance(mods, Mapping) and mods.get("target_sha256") == want else None
    if mods is not None and _count(mods.get("loaded")) > 0:
        return True
    if macho:
        return None
    if library is False:
        return False
    if mods is not None and _count(mods.get("loaded")) == 0 and mods.get("complete") is True:
        return False
    return None


EvidenceStore = Union[Mapping[str, Mapping[str, Any]], Iterable[Mapping[str, Any]]]


def index(records: EvidenceStore | None) -> dict[str, Mapping[str, Any]] | None:
    """`{id: record}` from a session's evidence list (or an existing mapping). None stays None."""
    if records is None:
        return None
    if isinstance(records, Mapping):
        return {str(k): v for k, v in records.items()}
    return {str(r.get("id")): r for r in records if isinstance(r, Mapping) and r.get("id")}
