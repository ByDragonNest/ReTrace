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
#: Servers that observe the target while it runs. A cited record from one of these, produced by
#: the host, is what CONFIRMED_DYNAMIC rests on.
RUNTIME_SERVERS = {"x64dbg", "procmon", "tshark", "frida", "fuzz", "dynamic_analysis"}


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


def is_runtime_record(rec: Mapping[str, Any]) -> bool:
    """True when a runtime tool (debugger, monitor, capture, instrumentation) produced it."""
    return is_tool_record(rec) and server_of(rec) in RUNTIME_SERVERS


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
