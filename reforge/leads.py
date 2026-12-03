"""Leads the analyst can see and promote (W3-2, R2-04b).

Two kinds of lead wait outside the findings list:

* **Pending leads** (`session.leads`): with LLM-first active, the offline analyzers' results are
  handed to the model as leads, not findings (`agent._ensure_static`). The SPA never showed
  them, so a project read "No findings yet" while they waited.
* **Located call sites**: rows the xref job (`xref_enrich`) located, "sink X is called at
  address A in function F". They are read here from the host-produced Ghidra xref evidence
  records with the job's own line reader (`grounding.xref_answers`), never from the graph's
  `FUNCTION_CALLS_IMPORT` edges, which `record_dataflow` also writes from the model's claims
  (ADR 0007, W2-9 notes). A located call site is not a vulnerability: no dataflow is traced.

Each lead has a stable id derived from what it is (`L-...` for a pending lead, `C-...` for a
call site), so the analyst's choice names a lead the server re-derives; the client never sends
the content of the finding it promotes. Promotion goes through `session.add_finding`, i.e.
`engine.intake.admit()`, with the analyzer's origin: the analyst chose the lead, the analyzer
produced it, and the resulting finding is an unjudged HYPOTHESIS or below.
"""
from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

#: The tool names a promoted lead is recorded with (`produced_by_tool`).
PROMOTED_LEAD_TOOL = "static_analysis:promoted"
PROMOTED_CALLSITE_TOOL = "xref_enrich:promoted"
#: At most this many located rows are returned (the xref job caps its own output the same way).
MAX_LOCATED = 200
_VIEW_TEXT = 600
_HEX = re.compile(r"0x[0-9a-fA-F]{1,16}")


def _one_line(text: Any) -> str:
    from .engine.intake import _one_line as one
    return one(text or "")


def _digest(*parts: Any) -> str:
    return hashlib.sha256("|".join(str(p) for p in parts).encode("utf-8")).hexdigest()[:12]


def lead_id(lead: Dict[str, Any]) -> str:
    """A pending lead's id: its (title, location), normalised as admission stores them."""
    return "L-" + _digest(_one_line(lead.get("title")).lower(),
                          _one_line(lead.get("location")).lower())


def lead_view(lead: Dict[str, Any]) -> Dict[str, Any]:
    """What the SPA shows of a pending lead (its text is the analyzer's, bounded)."""
    out = {"id": lead_id(lead)}
    for key in ("title", "location", "severity", "potential_severity", "status", "cwe",
                "vuln_type"):
        if lead.get(key) not in (None, "", []):
            out[key] = lead[key] if key == "cwe" else _one_line(lead[key])[:300]
    if lead.get("description"):
        out["description"] = _one_line(lead["description"])[:_VIEW_TEXT]
    out["evidence_refs"] = [str(r) for r in lead.get("evidence_refs") or []][:20]
    return out


def leads_view(session: Any) -> List[Dict[str, Any]]:
    return [lead_view(lead) for lead in getattr(session, "leads", None) or []
            if isinstance(lead, dict)]


# --------------------------------------------------------------------------- located call sites
def callsite_id(row: Dict[str, Any]) -> str:
    refs = row.get("evidence_refs") or [""]
    return "C-" + _digest(refs[0], str(row.get("callsite") or "").lower(),
                          str(row.get("sink") or "").lower())


def located_rows(session: Any) -> List[Dict[str, Any]]:
    """Located call sites from the project's host Ghidra xref records, most promising first.

    Each row is `xref_enrich.localize`'s (sink, function, callsite, evidence_refs, tier,
    confidence, notes, ...) plus `lead_id`. Rows already recorded as a finding at the same
    location are left out. Empty when the project has no such record or nothing can be read.
    """
    from . import evidence as _ev, source_to_sink as _s2s, xref_enrich as _xe
    from .engine import grounding as _grounding

    try:
        known = _ev.index(getattr(session, "evidence", None) or []) or {}
        if not known:
            return []
        ctx = _grounding.context_for_session(session)
        answers = _grounding.xref_answers(known, ctx)
        results: Dict[str, Dict[str, Any]] = {}
        tool = ""
        for ans in answers:
            if not ans.sites:
                continue
            res = results.setdefault(ans.symbol, {"sites": [], "evidence_id": ans.ref})
            for site in ans.sites:
                if site not in res["sites"]:
                    res["sites"].append(site)
            tool = tool or _ev.tool_of(known.get(ans.ref) or {})
        if not results:
            return []
        rows = _xe.localize(_s2s.from_session(session), results, xref_tool=tool)["located"]
    except Exception:  # noqa: BLE001 - a view, never a reason to fail the project payload
        return []
    # A call site a finding already names (by its address, written any way: `0x00401234` and
    # `0x401234` are one call site) is not a lead any more.
    recorded = set()
    for f in getattr(session, "findings", None) or []:
        if isinstance(f, dict):
            recorded.update(int(h, 16) for h in _HEX.findall(str(f.get("location") or "")))
    out = []
    for row in rows:
        try:
            if int(str(row.get("callsite") or ""), 16) in recorded:
                continue
        except ValueError:
            pass
        out.append({**row, "lead_id": callsite_id(row)})
        if len(out) >= MAX_LOCATED:
            break
    return out


def callsite_candidate(row: Dict[str, Any]) -> Dict[str, Any]:
    """The finding a located call site becomes: an unjudged HYPOTHESIS at that call site.

    Severity is the presence severity the import inventory uses for a sink with a source in
    view (`sinks.inventory`): LOW, with the class's worst case in `potential_severity`. No
    dataflow is claimed; the description says what is still to establish.
    """
    from . import sinks as _sinks

    klass = str(row.get("sink_class") or "")
    cwe, potential = "", ""
    spec = _sinks._CLASS.get(klass)
    if spec:
        cwe, potential = spec[0], spec[1]
    sink = _one_line(row.get("sink"))[:120]
    callsite = _one_line(row.get("callsite"))[:40]
    cand = {
        "title": f"Call to {sink} at {callsite} to review",
        "location": _one_line(row.get("location"))[:300] or callsite,
        "status": "HYPOTHESIS",
        "severity": "LOW",
        "vuln_type": klass or "unknown",
        "evidence_refs": [str(r) for r in row.get("evidence_refs") or []][:5],
        "evidence_source": "ghidra xrefs",
        "description": (
            f"The xref job located a call to {sink} at {callsite}. A located call site is where "
            "to look, not a vulnerability: whether its argument comes from untrusted input, and "
            "whether a check bounds it, is still to establish."),
        "missing_validation_steps": [
            "Decompile the calling function and follow the sink's argument back to its origin.",
            "Show that untrusted input reaches the argument and that no check bounds it."],
        "fallback_reason": "promoted by the analyst from a located call site",
    }
    if cwe:
        cand["cwe"] = cwe
    if potential:
        cand["potential_severity"] = potential
    return cand


# --------------------------------------------------------------------------- promotion
def promote(session: Any, *, lead_ids: Iterable[str] = (), callsite: Optional[str] = None,
            reason: str = "requested by the operator") -> Tuple[List[Dict[str, Any]], List[str]]:
    """Record the chosen leads as findings through admission. Returns (records, ids not
    promoted: not found, or refused by admission).

    A promoted pending lead leaves `session.leads`. A lead admission refuses stays a lead.
    """
    from . import __version__ as _pkg_version
    from .engine import intake as _intake

    recorded: List[Dict[str, Any]] = []
    missing: List[str] = []
    wanted = [str(i) for i in lead_ids or []]
    if wanted:
        by_id = {lead_id(lead): lead for lead in getattr(session, "leads", None) or []
                 if isinstance(lead, dict)}
        done = set()
        for lid in dict.fromkeys(wanted):
            lead = by_id.get(lid)
            if lead is None:
                missing.append(lid)
                continue
            try:
                _added, rec = session.admit_finding(dict(lead, fallback_reason=reason),
                                                    origin=_intake.ORIGIN_STATIC,
                                                    tool=PROMOTED_LEAD_TOOL,
                                                    tool_version=_pkg_version)
            except _intake.FindingRejected:
                missing.append(lid)
                continue
            recorded.append(rec)
            done.add(lid)
        session.leads = [lead for lead in session.leads or []
                         if not (isinstance(lead, dict) and lead_id(lead) in done)]
    if callsite:
        row = next((r for r in located_rows(session) if r.get("lead_id") == callsite), None)
        if row is None:
            missing.append(str(callsite))
        else:
            _added, rec = session.admit_finding(callsite_candidate(row),
                                                origin=_intake.ORIGIN_STATIC,
                                                tool=PROMOTED_CALLSITE_TOOL,
                                                tool_version=_pkg_version)
            recorded.append(rec)
    return recorded, missing
