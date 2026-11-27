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
import hashlib
import re
from typing import Any, Dict, Iterable, Mapping, Optional, Union

EXCERPT_CAP = 1500
VALID_SOURCES = {"ghidra", "x64dbg", "floss", "tshark", "procmon",
                 "static_analysis", "dynamic_analysis", "llm", "user", "mcp"}

PRODUCED_BY_HOST = "host"
PRODUCED_BY_BRIDGE = "bridge"
PRODUCERS = {PRODUCED_BY_HOST, PRODUCED_BY_BRIDGE}

#: Sources that are not a tool observing the target: model text and analyst notes.
NON_TOOL_SOURCES = {"llm", "user"}
#: Servers whose output only echoes the caller's own arguments (findings_mcp records whatever the
#: model sends it). A record from them proves nothing about the target.
ECHO_SERVERS = {"findings"}
# --------------------------------------------------------------------------- runtime success
# A record is runtime proof only if (1) its TOOL observes the running target and (2) this output
# shows the tool succeeded at observing it. Both are decided by a positive predicate per tool,
# written against the strings the servers actually return (servers/x64dbg.py, frida_mcp.py,
# procmon_mcp.py, fuzz_mcp.py, tshark_mcp.py). There is no blacklist of failure strings: a tool
# without a predicate, or an output the predicate does not recognise, is not runtime proof.
# FastMCP serialises a dict result as indented JSON, so JSON tools are read by key.
# TODO(after W1-2): move the tool list to manifest metadata (an `observes_runtime` flag per tool)
# once the manifest reclassification has merged; it lives here so the two branches do not collide.

#: x64dbg's HTTP helpers return transport failures as ordinary strings (`safe_get`/`safe_post`).
_TRANSPORT_FAILURE = re.compile(r"^\s*(?:Request failed\b|Error \d+\b)", re.I)


def _as_json(text: str) -> Optional[Dict[str, Any]]:
    import json
    try:
        value = json.loads(text)
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


def _field(text: str, key: str) -> Any:
    """Top-level JSON value of `key`. The stored excerpt may be truncated JSON; then the first
    `"key": scalar` occurrence is read. Returns None when absent or not a scalar/container start."""
    doc = _as_json(text)
    if doc is not None:
        return doc.get(key)
    m = re.search(r'"%s"\s*:\s*(true|false|null|-?\d+|"(?:[^"\\]|\\.)*"|\[\s*[^\]\s]|\[\s*\]|\{)'
                  % re.escape(key), text)
    if not m:
        return None
    raw = m.group(1)
    if raw in ("true", "false"):
        return raw == "true"
    if raw == "null":
        return None
    if raw[0] == '"':
        return raw[1:-1]
    if raw[0] == "[":
        return [] if raw.replace(" ", "").replace("\n", "") == "[]" else ["..."]
    if raw == "{":
        return {"...": "..."}
    return int(raw)


def _no_error(text: str) -> bool:
    return not _TRANSPORT_FAILURE.search(text) and _field(text, "error") is None


def _positive(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _nonempty(value: Any) -> bool:
    return bool(value) and not isinstance(value, bool)


def _first_line(text: str) -> str:
    return text.strip().splitlines()[0] if text.strip() else ""


_HEX_DUMP = re.compile(r"^[0-9a-fA-F]{2}(?:[0-9a-fA-F\s]*)$")
_FRIDA_EVENTS = re.compile(r"events captured:\s*(\d+)")
_HOSTNAME = re.compile(r"^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+\.?$")


def _tshark_ok(text: str) -> bool:
    first = _first_line(text)
    return bool(first) and not first.lower().startswith(("tshark", "no "))


#: (server, tool) -> predicate over the output text. ONLY tools listed here can be runtime proof.
#: Deliberately absent: x64dbg DebugRun/state/EnumHandles/EnumTcpConnections (state of a process,
#: not behaviour of the target), tshark_conversations (prints a header for any capture),
#: procmon_summary/load/va_summary, fuzz setup and corpus tools, frida listings and presets.
RUNTIME_SUCCESS = {
    # x64dbg: the breakpoint was really hit and the arguments read at it.
    ("x64dbg", "BreakAndInspect"):
        lambda t: _field(t, "hit") is True and _no_error(t),
    ("x64dbg", "BreakAtApiAndInspect"):
        lambda t: _field(t, "hit") is True and _no_error(t),
    ("x64dbg", "ReadCallArguments"):
        lambda t: _no_error(t) and _nonempty(_field(t, "arguments")),
    ("x64dbg", "WaitForBreak"):
        lambda t: _field(t, "paused") is True,
    ("x64dbg", "GetCallStack"):
        lambda t: _no_error(t) and (_positive(_field(t, "total"))
                                    or _nonempty(_field(t, "entries"))),
    ("x64dbg", "ReadStringSmart"):
        lambda t: _no_error(t) and _nonempty(_field(t, "string")),
    ("x64dbg", "MemoryRead"):
        lambda t: not _TRANSPORT_FAILURE.search(t) and bool(_HEX_DUMP.match(_first_line(t))),
    # Frida: at least one call intercepted inside the running process.
    ("frida", "trace_sinks"):
        lambda t: _first_line(t).startswith("# Trace")
        and any(int(n) > 0 for n in _FRIDA_EVENTS.findall(t)),
    ("frida", "trace_custom_apis"):
        lambda t: _first_line(t).startswith("# Trace")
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
    ("fuzz", "triage_crash"):
        lambda t: _first_line(t).startswith("# Triage:") and "No crash:" not in t,
    # tshark: requests / queries actually present in the capture (fields output, one per line).
    ("tshark", "tshark_http"):
        lambda t: _tshark_ok(t) and _first_line(t).count("|") >= 2,
    ("tshark", "tshark_dns"):
        lambda t: _tshark_ok(t) and bool(_HOSTNAME.match(_first_line(t).split("|")[0])),
}

#: server -> the tools that can be runtime proof (derived from RUNTIME_SUCCESS).
RUNTIME_TOOLS: Dict[str, frozenset] = {
    server: frozenset(t for (s, t) in RUNTIME_SUCCESS if s == server)
    for server in {s for (s, _t) in RUNTIME_SUCCESS}
}
#: Kept for callers that only need the server families with runtime tools.
RUNTIME_SERVERS = frozenset(RUNTIME_TOOLS)


def _hash(text: str) -> str:
    return hashlib.sha1((text or "").encode("utf-8", "replace")).hexdigest()[:12]


def make(source: str, summary: str, raw: str = "", *, tool_name: str = "",
         location: Optional[Dict[str, Any]] = None, truncated: bool = False,
         produced_by: str = PRODUCED_BY_HOST) -> Dict[str, Any]:
    """Build an evidence record (without an ID — the session assigns it).

    `produced_by` is `host` for a tool ReTrace ran itself and `bridge` for output an external
    agent posted. Anything else is refused: a wrong label here would let posted text pass as an
    observation ReTrace made.
    """
    if produced_by not in PRODUCERS:
        raise ValueError(f"produced_by={produced_by!r} is not one of {sorted(PRODUCERS)}")
    raw = raw or ""
    excerpt = raw[:EXCERPT_CAP]
    return {
        "source": source if source in VALID_SOURCES else "mcp",
        "tool_name": tool_name or "",
        "location": location or {},
        "summary": (summary or "").strip()[:300],
        "raw_excerpt": excerpt,
        "hash": _hash(raw or summary),
        "truncated": bool(truncated or len(raw) > EXCERPT_CAP),
        "produced_by": produced_by,
    }


def location_from_finding(f: Dict[str, Any]) -> Dict[str, Any]:
    loc = f.get("location") or ""
    out: Dict[str, Any] = {}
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


def observed_something(rec: Mapping[str, Any]) -> bool:
    """True only when the record's tool has a success predicate and this output satisfies it."""
    predicate = RUNTIME_SUCCESS.get((server_of(rec), tool_of(rec)))
    text = str(rec.get("raw_excerpt") or "").strip()
    if predicate is None or not text:
        return False
    try:
        return bool(predicate(text))
    except Exception:  # noqa: BLE001 - an output the predicate cannot read proves nothing
        return False


def is_runtime_record(rec: Mapping[str, Any]) -> bool:
    """True when a tool that observes the running target produced it AND it observed something.

    Per tool (RUNTIME_SUCCESS), not per server, and per output: a setup check, a summary of
    nothing, a breakpoint that was never hit or a transport failure is not runtime proof.
    """
    return is_tool_record(rec) and observed_something(rec)


def is_host_produced(rec: Mapping[str, Any]) -> bool:
    """True only for records ReTrace's own host produced. A missing label means not host."""
    return rec.get("produced_by") == PRODUCED_BY_HOST


EvidenceStore = Union[Mapping[str, Mapping[str, Any]], Iterable[Mapping[str, Any]]]


def index(records: Optional[EvidenceStore]) -> Optional[Dict[str, Mapping[str, Any]]]:
    """`{id: record}` from a session's evidence list (or an existing mapping). None stays None."""
    if records is None:
        return None
    if isinstance(records, Mapping):
        return {str(k): v for k, v in records.items()}
    return {str(r.get("id")): r for r in records if isinstance(r, Mapping) and r.get("id")}
