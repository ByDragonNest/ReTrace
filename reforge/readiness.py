"""Report readiness (W3-4): what still blocks delivery, and what is only advice.

One list, built on the report's own bucketing (`report_pt.report_view`), so the Overview tile,
the Reports view, the preview banner, the report-generation job and the workflow's last phase
count the same thing. Before this, three rules counted "unvalidated" findings for one project
state: the dashboard's stored statuses, `finding_validator`'s categories (which counted hardening
observations as hypotheses) and `findings.validate` on stored findings. They gave 1, 8 and 3.

Deterministic, no LLM. Every message is ReTrace's fixed wording plus canonical statuses and
bands: no finding text, engine reason or model reason is quoted in a message (the finding's
title travels in its own field, as the report prints it), so the list cannot carry text a model
or the target wrote into a sentence of ReTrace's.

Rules, per report entry (ADR 0007 decides who judges what):

Blocking (only confirmed vulnerabilities and unconfirmed leads; refuted hypotheses and
observations never block):
  - ``unjudged``: an unconfirmed lead (HYPOTHESIS, PROBABLE, or an INDICATOR above INFO) that no
    analyst has decided (`intake.decided`). The report would list it as unconfirmed; someone has
    to confirm it with evidence, or accept or reject it.
  - ``contested``: the engine's review disagrees with the status the report prints
    (`adapter.disagrees`; under LLM authority the model's status stands with the objection
    beside it) and no analyst has decided. Two authorities disagree and no person settled it.
  - ``dispute``: a pending `model_dispute`: a change the model proposed on a finding it may not
    change (ADR 0007 rule 4). It waits for `finding:review`; applying or dismissing it is a
    decision, so it blocks whether or not the finding was decided before.
  - ``no_evidence``: nothing links the finding to evidence. A decision does not lift it: a
    decision asserts no new proof (ADR 0007, W3-2 notes).
  - ``no_location``: HIGH or CRITICAL without a precise location (function or address). Not
    lifted by a decision either: a decision supplies no place in the binary.

  Not blocking, on purpose: a confirmed finding the engine agrees with and no analyst reviewed.
  The model owns judgement and ReTrace owns provenance (ADR 0007); requiring a person on every
  evidence-backed confirmation would make the analyst, not the model, the finder. It is advice
  (``unreviewed``) instead.

Advisory:
  - ``unreviewed``: confirmed, the engine agrees, no analyst decision.
  - ``single_source``: confirmed from one source (`findings.sources`).
  - ``capped``: ReTrace stored or printed a lower status than the author claimed
    (`status_capped_note`).
  - ``decided_over_engine``: an analyst decided a finding the engine still disagrees with; the
    report prints both.
  - project level: hardening observations (counted, never blocking), no confirmed vulnerability,
    report-level coverage limits, truncated tool outputs.

Each finding item names the stored finding behind it (`open`: id, title, location), so the SPA
opens its case file in one click; `focus` says which part of the case file answers the first
reason.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

#: Which part of the case file answers each blocking reason (the SPA scrolls there): "review" is
#: the top (status, engine review, decision and dispute), "verdict" the engine's reasons.
_FOCUS = {"unjudged": "review", "contested": "verdict", "dispute": "review",
          "no_evidence": "evidence", "no_location": "location"}
#: Blocking reasons, in the order a row lists them.
BLOCKING_KINDS = ("contested", "dispute", "unjudged", "no_evidence", "no_location")
ADVISORY_KINDS = ("decided_over_engine", "unreviewed", "single_source", "capped",
                  "no_confirmed", "coverage_limit", "truncated", "hardening")
_TRUNCATED_MARK = "truncat"
#: Each reason's name as every surface prints it (the SPA's rows, the warnings' `msg`).
LABEL = {"contested": "Contested", "dispute": "Model proposal", "unjudged": "Not judged",
         "no_evidence": "No evidence", "no_location": "No location",
         "decided_over_engine": "Decided over the engine", "unreviewed": "Not reviewed",
         "single_source": "Single source", "capped": "Status lowered",
         "no_confirmed": "Nothing confirmed", "coverage_limit": "Coverage limit",
         "truncated": "Truncated output", "hardening": "Hardening"}


def _plural(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


def _has_evidence(f: Dict[str, Any]) -> bool:
    return bool(f.get("evidence") or f.get("evidence_source") or f.get("evidence_refs"))


def _engine_status(f: Dict[str, Any]) -> str:
    from .engine import status as _st
    dr = f.get("deterministic_review")
    return _st.normalize(dr.get("status")) if isinstance(dr, dict) and dr.get("status") else ""


def _objection(status: str, engine: str) -> str:
    """What the engine objects to, in ReTrace's words: a lower ceiling, or (the status is within
    the ceiling) a fact of the claim the grounded review did not find in the binary."""
    from .engine import status as _st
    if engine and _st.rank(engine) < _st.rank(status):
        return f"The report prints {status}, and the engine would allow at most {engine}."
    return ("The engine found a fact in this claim that does not match the binary (the case "
            "file names it).")


def _dispute_text(d: Dict[str, Any]) -> str:
    """The proposed change in ReTrace's words: statuses and bands only, never the reason."""
    from .engine import status as _st
    parts = []
    if d.get("status"):
        parts.append(f"status {_st.normalize(d.get('from_status'))} to "
                     f"{_st.normalize(d.get('status'))}")
    sev = str(d.get("severity") or "").strip().upper()
    if sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        frm = str(d.get("from_severity") or "").strip().upper()
        frm = frm if frm in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO") else "?"
        parts.append(f"severity {frm} to {sev}")
    return " and ".join(parts) or "a change"


def _reasons(f: Dict[str, Any], bucket: str) -> Dict[str, List[Dict[str, str]]]:
    """The blocking and advisory reasons of one report entry."""
    from . import findings as fx
    from .engine import adapter as _adapter, intake as _intake, status as _st
    from .report_pt import _band, _origin_label

    status = _st.normalize(f.get("status"))
    severity = _band(f.get("severity"))
    decided = _intake.decided(f)
    disagrees = _adapter.disagrees(f)
    engine = _engine_status(f)
    blocking: List[Dict[str, str]] = []
    advisory: List[Dict[str, str]] = []

    def block(kind: str, message: str) -> None:
        blocking.append({"kind": kind, "label": LABEL[kind], "message": message})

    def advise(kind: str, message: str) -> None:
        advisory.append({"kind": kind, "label": LABEL[kind], "message": message})

    if disagrees and not decided:
        block("contested", f"{_objection(status, engine)} Accept it as stated or reject it.")
    dispute = f.get("model_dispute")
    if isinstance(dispute, dict) and dispute:
        block("dispute", f"The AI model proposes {_dispute_text(dispute)} on a finding it may "
                         "not change. Apply or dismiss the proposal.")
    if bucket == "unconfirmed" and not decided:
        block("unjudged", f"The report lists it as an unconfirmed lead ({status}). Confirm it "
                          "with evidence, or accept or reject it.")
    if not _has_evidence(f):
        block("no_evidence", "Nothing links it to evidence: the report cannot show what "
                             "supports it.")
    if severity in ("CRITICAL", "HIGH") and not fx._has_precise_location(f):
        block("no_location", f"{severity} without a precise location (function or address).")

    if bucket == "confirmed":
        if decided and disagrees:
            advise("decided_over_engine", "Decided by an analyst over the engine's objection: "
                                          "the report prints both.")
        elif not decided and not disagrees:
            author = _origin_label(f.get("origin"))
            advise("unreviewed", f"Confirmed by the {author}, and the engine agrees. No analyst "
                                 "has reviewed it: the report prints it without a reviewer.")
        if len(fx.sources(f)) < 2:
            advise("single_source", "Confirmed from one source: consider independent "
                                    "corroboration.")
    elif decided and disagrees:
        advise("decided_over_engine", "Decided by an analyst over the engine's objection: the "
                                      "report prints both.")
    if f.get("status_capped_note"):
        advise("capped", "ReTrace lowered the status the author claimed, because the cited "
                         "evidence does not support it. The case file says why.")
    return {"blocking": blocking, "advisory": advisory}


def _open_ref(session, rv: Dict[str, Any], f: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The stored finding behind a report entry, as the case file finds it (id, title,
    location), or None when it cannot be named."""
    index = (rv.get("stored") or {}).get(str(f.get("id") or ""))
    stored = list(getattr(session, "findings", None) or [])
    if not isinstance(index, int) or not 0 <= index < len(stored):
        return None
    rec = stored[index]
    if not isinstance(rec, dict):
        return None
    return {"id": str(rec.get("id") or ""), "title": str(rec.get("title") or ""),
            "location": str(rec.get("location") or "")}


def _item(session, rv: Dict[str, Any], f: Dict[str, Any], bucket: str,
          reasons: Dict[str, List[Dict[str, str]]]) -> Dict[str, Any]:
    from .engine import status as _st
    from .report_pt import _band
    first = (reasons["blocking"] or [{}])[0].get("kind", "")
    return {
        "finding_id": str(f.get("id") or ""),
        "title": str(f.get("title") or "(untitled)"),
        "severity": _band(f.get("severity")),
        "status": _st.normalize(f.get("status")),
        "bucket": bucket,
        "section": (rv.get("sections") or {}).get(str(f.get("id") or ""), ""),
        "reasons": reasons["blocking"],
        "advice": reasons["advisory"],
        "focus": _FOCUS.get(first, "verdict"),
        "open": _open_ref(session, rv, f),
    }


def _project_item(kind: str, message: str) -> Dict[str, Any]:
    return {"finding_id": None, "title": "", "severity": "", "status": "", "bucket": "",
            "section": "", "reasons": [],
            "advice": [{"kind": kind, "label": LABEL[kind], "message": message}],
            "focus": "", "open": None}


def compute(session, rv: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Readiness for delivery of one project, from its report view (`rv`, computed when not
    given). Returns:

      state       "empty" (no finding recorded), "blocked" or "ready"
      counts      {"blocking": findings with at least one blocking reason,
                   "advisory": advisory items, "by_kind": {kind: n}, "findings": report
                   entries considered, "hardening": n}
      blocking    one item per blocked finding, in report order (confirmed first)
      advisory    one item per finding with advice only, then the project-level items
      authority   the finding authority the view was computed under
    """
    if rv is None:
        from .report_pt import report_view
        rv = report_view(session)
    authority = rv.get("authority") or ""
    blocking: List[Dict[str, Any]] = []
    advisory: List[Dict[str, Any]] = []
    by_kind: Dict[str, int] = {}
    for bucket in ("confirmed", "unconfirmed"):
        for f in rv.get(bucket) or []:
            reasons = _reasons(f, bucket)
            for r in reasons["blocking"] + reasons["advisory"]:
                by_kind[r["kind"]] = by_kind.get(r["kind"], 0) + 1
            if reasons["blocking"]:
                blocking.append(_item(session, rv, f, bucket, reasons))
            elif reasons["advisory"]:
                advisory.append(_item(session, rv, f, bucket, reasons))
    # Refuted entries never block; a capped note on one is the reason it was refuted.
    counts = rv.get("counts") or {}
    project: List[Dict[str, Any]] = []
    if not rv.get("confirmed") and rv.get("unconfirmed"):
        project.append(_project_item("no_confirmed", "No confirmed vulnerability: the report "
                                     "will contain unconfirmed leads and observations only."))
    if rv.get("coverage_limits"):
        # The limits are listed in the report's summary; one line here says that they are.
        project.append(_project_item("coverage_limit", "The report states a coverage limit "
                                     "found by the analyzers (see the executive summary)."))
    log = getattr(session, "investigation_log", None) or []
    if any(_TRUNCATED_MARK in str(e).lower() for e in log):
        project.append(_project_item("truncated", "Some tool outputs were truncated: a manual "
                                     "review of those calls may be needed."))
    hardening = int(counts.get("hardening") or 0)
    if hardening:
        what = _plural(hardening, "hardening observation is", "hardening observations are")
        project.append(_project_item("hardening", f"{what} reported in the mitigation profile. "
                                     "They never block delivery."))
    for p in project:
        kind = p["advice"][0]["kind"]
        by_kind[kind] = by_kind.get(kind, 0) + 1
    advisory += project
    total = len(rv.get("findings") or [])
    state = "empty" if not total else ("blocked" if blocking else "ready")
    return {
        "state": state,
        "counts": {"blocking": len(blocking), "advisory": len(advisory), "by_kind": by_kind,
                   "findings": len((rv.get("confirmed") or []) + (rv.get("unconfirmed") or [])),
                   "hardening": hardening},
        "blocking": blocking,
        "advisory": advisory,
        "authority": authority,
    }


def summary(r: Dict[str, Any]) -> Dict[str, Any]:
    """The counts alone (the Overview tile and the job output), without the item lists."""
    return {"state": r["state"], "counts": dict(r["counts"]), "authority": r["authority"]}


def warnings(r: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The readiness list in the older `{level, msg}` shape of `findings.validate`, for the
    callers that print warnings (`POST /api/report/{id}`, `GET /api/report/{id}/validate`, the
    report-generation job). `level` is "block" for a blocking reason and "info" for advice;
    `finding_id` names the report entry (None for a project-level item)."""
    out: List[Dict[str, Any]] = []
    for item in r.get("blocking") or []:
        for reason in item["reasons"]:
            out.append({"level": "block", "kind": reason["kind"], "finding_id": item["finding_id"],
                        "title": item["title"],
                        "msg": f"{reason['label']}: {reason['message']}"})
    for item in r.get("advisory") or []:
        for reason in item["advice"]:
            out.append({"level": "info", "kind": reason["kind"], "finding_id": item["finding_id"],
                        "title": item["title"],
                        "msg": f"{reason['label']}: {reason['message']}"})
    return out
