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

Trace leads (W4-3): a scoped Procmon or pcap result on an uploaded artifact becomes pending leads
with origin `heuristics` (`add_heuristic_leads`), citing one evidence record that holds the
result's event and frame lines, redacted with the ingest profile. They are promoted with that
origin, never as static analysis, and always as a HYPOTHESIS at most: `engine.intake.admit`
caps any heuristics-origin confirmation, whatever the lead declares. A capture's leads (not
process-scoped) are promoted only at the analyst's request, never by the automatic fallback.
"""
from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable
from typing import Any

#: The tool names a promoted lead is recorded with (`produced_by_tool`).
PROMOTED_LEAD_TOOL = "static_analysis:promoted"
PROMOTED_CALLSITE_TOOL = "xref_enrich:promoted"
PROMOTED_HEURISTIC_TOOL = "heuristics:promoted"
#: A pending lead's bookkeeping, never part of the finding it becomes.
LEAD_ORIGIN = "origin"
LEAD_ARTIFACT = "artifact_id"
LEAD_TRACE_KIND = "trace_kind"
_BOOKKEEPING = (LEAD_ORIGIN, LEAD_ARTIFACT, LEAD_TRACE_KIND)
#: Trace kinds whose leads the automatic fallback (no model, model failure, spend ceiling) never
#: promotes: a capture is not process-scoped, so its flows are not shown to be the target's.
NOT_AUTO_PROMOTED = ("pcap",)
#: Evidence lines kept in a trace lead's evidence record.
_TRACE_RECORD_LINES = 200
#: At most this many located rows are returned (the xref job caps its own output the same way).
MAX_LOCATED = 200
_VIEW_TEXT = 600
#: The call-site address of a location written as `<function> @ 0x<address>` (or the bare
#: address): the part after the last `@`, a whole word, nothing after it.
_CALLSITE = re.compile(r"(?:^|@)\s*(0x[0-9a-fA-F]{1,16})\s*$")


def callsite_of(location: str) -> int | None:
    """The call-site address a finding's location names, or None. Only the address after `@`
    (or a location that is only an address) counts: `handler_0x401300` or a location naming
    several addresses does not hide a located call site (W3-2 round 2)."""
    m = _CALLSITE.search(_one_line(location))
    return int(m.group(1), 16) if m else None


def _one_line(text: Any) -> str:
    from .engine.intake import _one_line as one
    return one(text or "")


def _digest(*parts: Any) -> str:
    return hashlib.sha256("|".join(str(p) for p in parts).encode("utf-8")).hexdigest()[:12]


def lead_id(lead: dict[str, Any]) -> str:
    """A pending lead's id: its (title, location), normalised as admission stores them."""
    return "L-" + _digest(_one_line(lead.get("title")).lower(),
                          _one_line(lead.get("location")).lower())


def lead_view(lead: dict[str, Any]) -> dict[str, Any]:
    """What the SPA shows of a pending lead (its text is the analyzer's, bounded)."""
    out = {"id": lead_id(lead), "origin": lead_origin(lead)}
    if lead.get(LEAD_TRACE_KIND):
        out["trace_kind"] = _one_line(lead[LEAD_TRACE_KIND])[:20]
    for key in ("title", "location", "severity", "potential_severity", "status", "cwe",
                "vuln_type"):
        if lead.get(key) not in (None, "", []):
            out[key] = lead[key] if key == "cwe" else _one_line(lead[key])[:300]
    if lead.get("description"):
        out["description"] = _one_line(lead["description"])[:_VIEW_TEXT]
    out["evidence_refs"] = [str(r) for r in lead.get("evidence_refs") or []][:20]
    return out


def leads_view(session: Any) -> list[dict[str, Any]]:
    return [lead_view(lead) for lead in getattr(session, "leads", None) or []
            if isinstance(lead, dict)]


# --------------------------------------------------------------------------- located call sites
def callsite_id(row: dict[str, Any]) -> str:
    refs = row.get("evidence_refs") or [""]
    return "C-" + _digest(refs[0], str(row.get("callsite") or "").lower(),
                          str(row.get("sink") or "").lower())


def located_rows(session: Any) -> list[dict[str, Any]]:
    """Located call sites from the project's host Ghidra xref records, most promising first.

    Each row is `xref_enrich.localize`'s (sink, function, callsite, evidence_refs, tier,
    confidence, notes, ...) plus `lead_id`. Each call site cites the record that lists it: the
    answers are localized one record at a time, matched to the candidate chains' sinks by
    canonical name (`xref_enrich.canonical`), so `_strcpy` answers for `strcpy` and two records
    about one sink each keep their own sites (W3-2 review S3). A call site is left out once an
    analyzer's finding, or a finding an analyst decided, names its exact address; a model's
    undecided finding does not hide it. Empty when nothing can be read.
    """
    from . import evidence as _ev
    from . import source_to_sink as _s2s
    from . import xref_enrich as _xe
    from .engine import grounding as _grounding
    from .engine import intake as _intake

    try:
        known = _ev.index(getattr(session, "evidence", None) or []) or {}
        if not known:
            return []
        ctx = _grounding.context_for_session(session)
        answers = [a for a in _grounding.xref_answers(known, ctx) if a.sites]
        if not answers:
            return []
        chains = _s2s.from_session(session)
        by_canon: dict[str, list[str]] = {}
        for row in chains:
            if isinstance(row, dict) and not row.get("_meta"):
                for sym in _xe.split_sinks(row.get("sink", "")):
                    names = by_canon.setdefault(_xe.canonical(sym), [])
                    if sym not in names:
                        names.append(sym)
        rows: list[dict[str, Any]] = []
        seen = set()
        for ans in answers:
            syms = by_canon.get(_xe.canonical(ans.symbol)) or []
            if not syms:
                continue
            results = {sym: {"sites": list(ans.sites), "evidence_id": ans.ref} for sym in syms}
            tool = _ev.tool_of(known.get(ans.ref) or {})
            for row in _xe.localize(chains, results, xref_tool=tool)["located"]:
                key = (_xe.canonical(str(row.get("sink") or "")),
                       str(row.get("callsite") or "").lower())
                if key not in seen:
                    seen.add(key)
                    rows.append(row)
        rows.sort(key=lambda c: -float(c.get("confidence") or 0.0))
    except Exception:  # noqa: BLE001 - a view, never a reason to fail the project payload
        return []
    recorded = set()
    for f in getattr(session, "findings", None) or []:
        if isinstance(f, dict) and (f.get("origin") in _intake.ANALYZER_ORIGINS
                                    or _intake.decided(f)):
            site = callsite_of(str(f.get("location") or ""))
            if site is not None:
                recorded.add(site)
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


#: Why a promoted lead is a finding at all: recorded on it and printed in its provenance.
PROMOTED_REASON = "recorded at the analyst's request"


def callsite_candidate(row: dict[str, Any]) -> dict[str, Any]:
    """The finding a located call site becomes: an unvalidated lead at that call site.

    Like the import inventory (`sinks.inventory`): with an input source imported (`source`) it
    is a HYPOTHESIS of LOW severity; with none it is an INDICATOR of INFO severity, a sink
    alone. Its potential severity is its own severity, not the sink class's worst case: a
    located call site with no cited dataflow must not raise the report's headline "potential
    risk if hypotheses are confirmed" (W3-2 review, mission 3). The worst case is named in the
    description.
    """
    from . import sinks as _sinks

    klass = str(row.get("sink_class") or "")
    cwe, worst = "", ""
    spec = _sinks._CLASS.get(klass)
    if spec:
        cwe, worst = spec[0], spec[1]
    sink = _one_line(row.get("sink"))[:120]
    callsite = _one_line(row.get("callsite"))[:40]
    source = _one_line(row.get("source"))[:200]
    severity = "LOW" if source else "INFO"
    where = (f"An input source is imported ({source}), but nothing yet shows it reaches this "
             "argument." if source else "No input source is imported, so nothing says where its "
             "argument comes from.")
    cand = {
        "title": f"{sink} call at {callsite} (unvalidated lead)",
        "location": _one_line(row.get("location"))[:300] or callsite,
        "status": "HYPOTHESIS" if source else "INDICATOR",
        "severity": severity,
        "potential_severity": severity,
        "vuln_type": klass or "unknown",
        "evidence_refs": [str(r) for r in row.get("evidence_refs") or []][:5],
        "evidence_source": "ghidra xrefs",
        "description": (
            f"The xref job located a call to {sink} at {callsite}. {where} A located call site is "
            "where to look, not a vulnerability: whether its argument comes from untrusted "
            "input, and whether a check bounds it, is still to establish."
            + (f" Worst case if it is reachable with no check: {worst}." if worst else "")),
        "missing_validation_steps": [
            "Decompile the calling function and follow the sink's argument back to its origin.",
            "Show that untrusted input reaches the argument and that no check bounds it."],
        "fallback_reason": PROMOTED_REASON,
    }
    if cwe:
        cand["cwe"] = cwe
    return cand


# --------------------------------------------------------------------------- trace leads (W4-3)
def lead_origin(lead: dict[str, Any]) -> str:
    """The origin a pending lead is admitted with: `heuristics` for a trace lead, else
    `static_analysis`. Only those two: a lead is never admitted as the model or the analyst."""
    from .engine import intake as _intake
    if lead.get(LEAD_ORIGIN) == _intake.ORIGIN_HEURISTIC:
        return _intake.ORIGIN_HEURISTIC
    return _intake.ORIGIN_STATIC


def promoted_tool(lead: dict[str, Any], fallback: bool = False) -> str:
    """`produced_by_tool` of a promoted lead: at the analyst's request, or by the fallback."""
    from .engine import intake as _intake
    analyzer = "heuristics" if lead_origin(lead) == _intake.ORIGIN_HEURISTIC else "static_analysis"
    if fallback:
        return f"{analyzer}:fallback"
    return PROMOTED_HEURISTIC_TOOL if analyzer == "heuristics" else PROMOTED_LEAD_TOOL


def candidate(lead: dict[str, Any]) -> dict[str, Any]:
    """The finding candidate a pending lead is: the lead without its bookkeeping keys. A trace
    lead is a HYPOTHESIS at most and never names a runtime tool as its evidence source, whatever
    the stored lead says (`engine.intake.admit` enforces the status cap again on admission)."""
    from .engine import intake as _intake
    from .engine import status as _st
    cand = {k: v for k, v in lead.items() if k not in _BOOKKEEPING}
    if lead_origin(lead) == _intake.ORIGIN_HEURISTIC:
        if _st.rank(_st.normalize(cand.get("status"))) > _st.rank(_st.HYPOTHESIS) \
                and _st.normalize(cand.get("status")) != _st.REJECTED:
            cand["status"] = _st.HYPOTHESIS
        kind = str(lead.get(LEAD_TRACE_KIND) or "trace")[:20]
        cand["evidence_source"] = f"{kind} trace heuristic"
    return cand


def auto_promotable(lead: dict[str, Any]) -> bool:
    """Whether the automatic fallback may promote this pending lead (not a capture's)."""
    return not (isinstance(lead, dict)
                and str(lead.get(LEAD_TRACE_KIND) or "") in NOT_AUTO_PROMOTED)


def _trace_record_text(res: dict[str, Any], rec: dict[str, Any]) -> str:
    lines = [f"Trace heuristics ({res.get('kind')}) on artifact {rec.get('id')} "
             f"({rec.get('name')}): {res.get('headline') or ''}"]
    for f in res.get("findings") or []:
        lines.append(f"{f.get('id')} [{f.get('severity')}, {', '.join(f.get('cwe') or [])}] "
                     f"{f.get('title')} (x{f.get('count')})")
        lines.extend(f"  {e}" for e in f.get("evidence") or [])
    return "\n".join(lines[:_TRACE_RECORD_LINES])


def _ingest_redactor(session: Any):
    """The ingest-profile redaction with the project's fingerprint key: what every tool output
    stored as evidence goes through (`agent._evidence_redact`)."""
    from . import redact as _redact
    key = getattr(session, "_fp_key", None)
    if key is None:
        key = _redact.project_key(getattr(session, "id", None))

    def clean(text: Any) -> str:
        return _redact.redact(str(text or ""), profile="ingest", fp_key=key)
    return clean


def add_heuristic_leads(session: Any, rec: dict[str, Any]) -> int:
    """Hand a trace artifact's heuristic result to the model as pending leads (W4-3 part 6).

    Replaces the pending leads an earlier analysis of the same artifact left (a re-analysis
    with a new scope must not keep the old ones), stores one evidence record holding the
    result's event and frame lines, and cites it from every lead. Everything stored (the
    record, each lead's text and evidence lines) goes through the ingest redaction with the
    project key first: a Procmon detail carries command lines, and a command line can carry a
    password or a token. A lead whose (title, location) a stored finding already has is not
    added again. An unscoped Procmon result, a failed analysis or a result with nothing to
    report leaves no lead. Returns the number of leads added. Never raises: a lead is advice,
    and an upload must not fail on it.
    """
    from . import evidence as _ev
    from . import heuristics as _heuristics
    from .engine import intake as _intake

    try:
        res = rec.get("heuristics") or {}
        aid = str(rec.get("id") or "")
        current = [lead for lead in getattr(session, "leads", None) or []
                   if not (isinstance(lead, dict)
                           and lead.get(LEAD_ORIGIN) == _intake.ORIGIN_HEURISTIC
                           and str(lead.get(LEAD_ARTIFACT) or "") == aid)]
        cands = _heuristics.heuristic_leads(res, rec)
        added: list[dict[str, Any]] = []
        if cands:
            clean = _ingest_redactor(session)
            kind = str(res.get("kind") or "trace")
            record = _ev.make(source="heuristics", tool_name=f"heuristics__{kind}_trace",
                              summary=clean(f"Trace heuristics on {rec.get('name') or aid}: "
                                            f"{res.get('headline') or ''}"),
                              raw=clean(_trace_record_text(res, rec)))
            eid = session.add_evidence(record)
            known = {lead_id(lead) for lead in current if isinstance(lead, dict)}
            known |= {lead_id(f) for f in getattr(session, "findings", None) or []
                      if isinstance(f, dict)}
            for c in cands:
                for key in ("title", "location", "description"):
                    c[key] = clean(c.get(key))
                c["evidence"] = [clean(e) for e in c.get("evidence") or []]
                c["evidence_refs"] = [eid]
                c[LEAD_ORIGIN] = _intake.ORIGIN_HEURISTIC
                c[LEAD_ARTIFACT] = aid
                c[LEAD_TRACE_KIND] = kind
                if lead_id(c) not in known:
                    known.add(lead_id(c))
                    added.append(c)
        session.leads = current + added
        return len(added)
    except Exception:  # noqa: BLE001 - advice; never a reason to fail the upload
        return 0


# --------------------------------------------------------------------------- promotion
def promote(session: Any, *, lead_ids: Iterable[str] = (), callsite: str | None = None,
            reason: str = PROMOTED_REASON,
            located: list[dict[str, Any]] | None = None
            ) -> tuple[list[dict[str, Any]], list[str]]:
    """Record the chosen leads as findings through admission. Returns (records, ids not
    promoted: not found, or refused by admission).

    A promoted pending lead leaves `session.leads`. A lead admission refuses stays a lead.
    `located`: the call sites as `located_rows` answered them, read by the caller off the
    event loop; read here when not given.
    """
    from . import __version__ as _pkg_version
    from .engine import intake as _intake

    recorded: list[dict[str, Any]] = []
    missing: list[str] = []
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
                _added, rec = session.admit_finding(dict(candidate(lead), fallback_reason=reason),
                                                    origin=lead_origin(lead),
                                                    tool=promoted_tool(lead),
                                                    tool_version=_pkg_version)
            except _intake.FindingRejected:
                missing.append(lid)
                continue
            recorded.append(rec)
            done.add(lid)
        session.leads = [lead for lead in session.leads or []
                         if not (isinstance(lead, dict) and lead_id(lead) in done)]
    if callsite:
        rows = located if located is not None else located_rows(session)
        row = next((r for r in rows if r.get("lead_id") == callsite), None)
        if row is None:
            missing.append(str(callsite))
        else:
            try:
                _added, rec = session.admit_finding(callsite_candidate(row),
                                                    origin=_intake.ORIGIN_STATIC,
                                                    tool=PROMOTED_CALLSITE_TOOL,
                                                    tool_version=_pkg_version)
            except _intake.FindingRejected:
                missing.append(str(callsite))
            else:
                recorded.append(rec)
    return recorded, missing
