"""LLM-independent (deterministic) finding validator: a view of the engine's one verdict.

It used to keep its own keyword heuristics ("runtime" in the prose, `evidence_source: x64dbg`, a
declared `confirmed_dynamic`), so one finding could get two engine verdicts that disagreed: the
admission gate said HYPOTHESIS while this said CONFIRMED, or the reverse. ADR 0007 §6 makes
`deterministic_review` the only engine verdict. This module now asks the engine for it
(`engine.intake.engine_review`, the computation admission stores) and only translates it into
the summary categories the API and the external bridge expose, plus advisory warnings:

  * HIGH/CRITICAL without a precise call site          -> warning
  * no source→sink in the evidence                     -> warning
  * no evidence ID                                     -> not exportable as CONFIRMED
  * derived from a string/import alone                 -> low confidence
  * runtime evidence the host produced                 -> confidence increases
  * no remediation                                     -> warning
  * no affected function/address                       -> warning

Output per finding:
    {"finding_id": "F-0001", "title": ..., "location": ..., "status": "NEEDS_DYNAMIC_VALIDATION",
     "engine_status": "PROBABLE", "confidence": 0.62, "warnings": [...]}

`validate_session` also says where each stored finding lands in the report (`report`: its bucket,
the CVSS line the report prints, what report-time deduplication merged into it or kept apart from
it), and keys the results by finding id (`by_id`, id -> index in `results`). The SPA matched verdicts to findings by array
index, so a finding that arrived by a live event read another finding's verdict (W3-3).
"""
from collections.abc import Iterable, Mapping
from typing import Any

from . import findings as fx
from .engine import intake as _intake
from .engine import status as st

# The "explicit" states exposed as the validator's summary category on top of the lattice.
HYPOTHESIS = "HYPOTHESIS"
SUSPICIOUS = "SUSPICIOUS"
CONFIRMED = "CONFIRMED"
FALSE_POSITIVE = "FALSE_POSITIVE"
NEEDS_DYNAMIC_VALIDATION = "NEEDS_DYNAMIC_VALIDATION"

# Italian stems of the hints below. INPUT tolerance, not output: findings in projects saved before
# the product became English-only carry Italian evidence text, and re-validating them must not
# silently change their confidence. Nothing here is ever emitted.
_LEGACY_IT_HINTS = {
    "weak_only": ("tabella import",),
}
_WEAK_ONLY_HINT = ("import table", "symbol inventory") + _LEGACY_IT_HINTS["weak_only"]


def _text(f: dict[str, Any]) -> str:
    return (str(f.get("evidence") or "") + " " + str(f.get("description") or "")).lower()


def _has_callsite(f: dict[str, Any]) -> bool:
    loc = (f.get("location") or "").lower()
    return bool(loc) and ("0x" in loc or "fun_" in loc or "sub_" in loc)


def _has_evidence_id(f: dict[str, Any]) -> bool:
    refs = f.get("evidence_refs") or []
    return any(str(r).startswith("E-") for r in refs) or bool(f.get("evidence_id"))


def _category(stored: str, engine: str, bundle: Mapping[str, Any], sev: str) -> str:
    """Translate the engine's verdict into the validator's summary category."""
    if stored == st.REJECTED or engine == st.REJECTED:
        return FALSE_POSITIVE
    if st.is_confirmed(engine):
        return CONFIRMED
    if engine == st.PROBABLE:
        return NEEDS_DYNAMIC_VALIDATION
    if bundle.get("source") and bundle.get("sink"):
        return NEEDS_DYNAMIC_VALIDATION if sev in ("HIGH", "CRITICAL") else SUSPICIOUS
    return HYPOTHESIS


def validate_finding(f: dict[str, Any],
                     known_evidence: Iterable[Mapping[str, Any]] | None = None,
                     grounding: Any | None = None) -> dict[str, Any]:
    """Evaluate a single finding and return the structured verdict.

    `known_evidence` is the project's evidence store. Without it no cited id resolves, so a
    finding from an untrusted origin (model, analyst, a record with no origin) cannot be
    CONFIRMED here, exactly as it could not be at admission.
    """
    return _validate(f, known_evidence, grounding)[0]


def _validate(f: dict[str, Any], known_evidence: Iterable[Mapping[str, Any]] | None,
              grounding: Any | None) -> tuple:
    """(verdict, the engine-reviewed copy the verdict was read from)."""
    fx.enrich(f)
    sev = (f.get("severity") or "INFO").upper()
    reviewed = _intake.engine_review(f, known_evidence=known_evidence, grounding=grounding)
    review = reviewed.get("deterministic_review") or {}
    engine = st.normalize(review.get("status") or reviewed.get("status"))
    bundle = reviewed.get("evidence_bundle") or {}
    stored = st.normalize(f.get("status"))
    conf = fx.confidence(f)
    warnings: list[str] = []

    has_cs = _has_callsite(f)
    known_ids = ({str(e.get("id")) for e in known_evidence if isinstance(e, Mapping)}
                 if known_evidence is not None else None)
    cited = [r for r in (f.get("evidence_refs") or [])
             if known_ids is None or str(r) in known_ids]
    has_eid = _has_evidence_id({**f, "evidence_refs": cited})
    has_s2s = bool(f.get("source_to_sink")) or bool(bundle.get("source") and bundle.get("sink"))
    has_dyn = bool(bundle.get("runtime_observed"))

    # --- warning rules ---
    if sev in ("HIGH", "CRITICAL") and not has_cs:
        warnings.append("Missing precise callsite for a HIGH/CRITICAL finding")
    if not has_s2s:
        warnings.append("Missing source-to-sink evidence")
    if not has_eid:
        warnings.append("No linked evidence ID")
    if not has_dyn:
        warnings.append("No dynamic confirmation")
    if not (f.get("recommendation") or f.get("remediation")):
        warnings.append("Missing remediation")
    if not (f.get("location") or "").strip():
        warnings.append("Missing affected function/address")

    # --- confidence adjustments ---
    t = _text(f)
    if any(k in t for k in _WEAK_ONLY_HINT) and not has_s2s:
        conf = min(conf, 0.30)
        warnings.append("Finding derived only from strings/imports (low confidence)")
    if has_dyn:
        conf = min(0.97, conf + 0.10)

    status = _category(stored, engine, bundle, sev)
    # final gate: no CONFIRMED without an evidence ID
    if status == CONFIRMED and not has_eid:
        status = NEEDS_DYNAMIC_VALIDATION
        if "No linked evidence ID" not in warnings:
            warnings.append("Cannot export as CONFIRMED without an evidence ID")

    return {
        "finding_id": f.get("id") or f.get("title", "F-?"),
        # The finding as the SPA keys it (two stored findings can share a content-derived id).
        "title": f.get("title") or "",
        "location": f.get("location") or "",
        "status": status,
        "engine_status": engine,
        "engine_reasons": list(review.get("reasons") or []),
        "engine_agrees": review.get("agrees"),
        # True when the engine's status is the finding's (deterministic authority, or an
        # analyzer's finding); False when it is advice beside the model's status (LLM-first).
        "engine_applied": review.get("applied"),
        "grounding": list(review.get("grounding") or []),
        "confidence": round(conf, 2),
        "exportable_as_confirmed": status == CONFIRMED,
        "warnings": warnings,
    }, reviewed


def _ref(f: Mapping[str, Any]) -> dict[str, Any]:
    """A stored finding as another finding's report placement names it."""
    return {"id": f.get("id"), "title": f.get("title") or "", "location": f.get("location") or "",
            "origin": f.get("origin") or "", "status": st.normalize(f.get("status")),
            "severity": str(f.get("severity") or "").upper() or None}


def _placements(findings: list[dict[str, Any]], reviewed: list[dict[str, Any]],
                binary_sha256: str) -> list[dict[str, Any] | None]:
    """Where each stored finding lands in the report view (ADR 0007 §4, §6).

    The reviewed copies are deduplicated exactly as `report_pt.report_view` does
    (`dedup.deduplicate` over `engine_review` copies), on deep copies, so nothing written by the
    merge reaches a stored finding. For stored finding i:

      bucket        the report bucket of the entry it lands in (`report_pt.bucket_of`)
      cvss          the report's CVSS line for that entry (`report_pt.cvss_assessment`)
      merged_into   the stored finding it was merged into, when it is not the entry's base
      merged        the stored findings merged into it (another owner's same verdict carries its
                    own status in `merged_verdicts`; the same owner's look-alikes are listed too)
      related       look-alikes kept apart from it because their verdict or decision differs
    Report text is masked at report time (`redact_view`); these names are the stored findings'
    own, which the caller already holds.
    """
    import copy

    from . import report_pt as rp
    from .engine import dedup

    work = []
    for i, r in enumerate(reviewed):
        w = copy.deepcopy(r)
        w["_stored_index"] = i
        work.append(w)
    view = dedup.deduplicate(work, binary_sha256)
    entry_of = {v.get("id"): v for v in view}
    base_of_view = {v.get("id"): v.get("_stored_index") for v in view}
    out: list[dict[str, Any] | None] = []
    for i, w in enumerate(work):
        vid = w.get("id")
        entry = entry_of.get(vid)
        if entry is None:
            out.append(None)
            continue
        base = base_of_view.get(vid)
        place: dict[str, Any] = {"view_id": vid, "bucket": rp.bucket_of(entry),
                                 "merged_into": None, "merged": [], "related": []}
        if base != i and base is not None:
            place["merged_into"] = _ref(findings[base])
        else:
            cvss = rp.cvss_assessment(entry)
            place["cvss"] = {k: cvss.get(k) for k in ("score", "vector", "source", "label", "note")}
            for j, x in enumerate(work):
                if j != i and x.get("id") == vid:
                    ref = _ref(findings[j])
                    # Another owner's look-alike keeps its own verdict beside the base's
                    # (`merged_verdicts`); the same owner's is folded into the base.
                    ref["kept_verdict"] = (str(reviewed[j].get("origin") or "")
                                           != str(entry.get("origin") or ""))
                    place["merged"].append(ref)
            for rid in entry.get("related") or []:
                k = base_of_view.get(rid)
                if k is not None and k != i:
                    place["related"].append(_ref(findings[k]))
        out.append(place)
    return out


def validate_session(session) -> dict[str, Any]:
    """Validate every finding of a session. Returns verdicts plus a summary.

    `results` keeps the order of the stored findings; `by_id` maps a finding id to the index of
    its verdict in `results` when only one stored finding carries that id. Each verdict carries
    `report`, where the finding lands in the report view (`_placements`), or None when that
    cannot be computed.
    """
    known = getattr(session, "evidence", None) or []
    ctx = session.grounding_context() if callable(getattr(session, "grounding_context", None)) \
        else None
    findings = [f for f in (getattr(session, "findings", []) or [])]
    pairs = [_validate(f, known, ctx) for f in findings]
    results = [p[0] for p in pairs]
    try:
        prof = getattr(session, "target_profile", None) or {}
        sha = (prof.get("sha256") or prof.get("sha-256") or "") if isinstance(prof, dict) else ""
        places = _placements(findings, [p[1] for p in pairs], sha)
    except Exception:  # noqa: BLE001 - a view; the verdicts stand without it
        places = [None] * len(results)
    for r, place in zip(results, places):
        r["report"] = place
    ids: dict[str, int] = {}
    for r in results:
        ids[str(r["finding_id"])] = ids.get(str(r["finding_id"]), 0) + 1
    by_id = {str(r["finding_id"]): n for n, r in enumerate(results)
             if ids[str(r["finding_id"])] == 1}
    summary = {
        "total": len(results),
        "confirmed": sum(1 for r in results if r["status"] == CONFIRMED),
        "needs_dynamic": sum(1 for r in results if r["status"] == NEEDS_DYNAMIC_VALIDATION),
        "hypothesis": sum(1 for r in results if r["status"] == HYPOTHESIS),
        "suspicious": sum(1 for r in results if r["status"] == SUSPICIOUS),
        "false_positive": sum(1 for r in results if r["status"] == FALSE_POSITIVE),
        "with_warnings": sum(1 for r in results if r["warnings"]),
    }
    return {"results": results, "by_id": by_id, "summary": summary}
