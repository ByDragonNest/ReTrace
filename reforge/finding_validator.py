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
    {"finding_id": "F-0001", "status": "NEEDS_DYNAMIC_VALIDATION", "engine_status": "PROBABLE",
     "confidence": 0.62, "warnings": [...]}
"""
from typing import Any, Dict, Iterable, List, Mapping, Optional

from . import findings as fx
from .engine import intake as _intake, status as st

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


def _text(f: Dict[str, Any]) -> str:
    return (str(f.get("evidence") or "") + " " + str(f.get("description") or "")).lower()


def _has_callsite(f: Dict[str, Any]) -> bool:
    loc = (f.get("location") or "").lower()
    return bool(loc) and ("0x" in loc or "fun_" in loc or "sub_" in loc)


def _has_evidence_id(f: Dict[str, Any]) -> bool:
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


def validate_finding(f: Dict[str, Any],
                     known_evidence: Optional[Iterable[Mapping[str, Any]]] = None,
                     grounding: Optional[Any] = None) -> Dict[str, Any]:
    """Evaluate a single finding and return the structured verdict.

    `known_evidence` is the project's evidence store. Without it no cited id resolves, so a
    finding from an untrusted origin (model, analyst, a record with no origin) cannot be
    CONFIRMED here, exactly as it could not be at admission.
    """
    fx.enrich(f)
    sev = (f.get("severity") or "INFO").upper()
    reviewed = _intake.engine_review(f, known_evidence=known_evidence, grounding=grounding)
    review = reviewed.get("deterministic_review") or {}
    engine = st.normalize(review.get("status") or reviewed.get("status"))
    bundle = reviewed.get("evidence_bundle") or {}
    stored = st.normalize(f.get("status"))
    conf = fx.confidence(f)
    warnings: List[str] = []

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
        "status": status,
        "engine_status": engine,
        "engine_reasons": list(review.get("reasons") or []),
        "engine_agrees": review.get("agrees"),
        "grounding": list(review.get("grounding") or []),
        "confidence": round(conf, 2),
        "exportable_as_confirmed": status == CONFIRMED,
        "warnings": warnings,
    }


def validate_session(session) -> Dict[str, Any]:
    """Validate every finding of a session. Returns verdicts plus a summary."""
    known = getattr(session, "evidence", None) or []
    ctx = session.grounding_context() if callable(getattr(session, "grounding_context", None)) \
        else None
    results = [validate_finding(f, known, ctx) for f in (getattr(session, "findings", []) or [])]
    summary = {
        "total": len(results),
        "confirmed": sum(1 for r in results if r["status"] == CONFIRMED),
        "needs_dynamic": sum(1 for r in results if r["status"] == NEEDS_DYNAMIC_VALIDATION),
        "hypothesis": sum(1 for r in results if r["status"] == HYPOTHESIS),
        "suspicious": sum(1 for r in results if r["status"] == SUSPICIOUS),
        "false_positive": sum(1 for r in results if r["status"] == FALSE_POSITIVE),
        "with_warnings": sum(1 for r in results if r["warnings"]),
    }
    return {"results": results, "summary": summary}
