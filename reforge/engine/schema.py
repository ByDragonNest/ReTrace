"""Risk field separation, justified CVSS, and dual overall-risk (prompt §2 and §13).

A finding carries SEPARATE risk fields so a hypothesis can never masquerade as a confirmed
vulnerability:

    status                    - lifecycle state (engine.status)
    confidence                - [0,1] belief the finding is real
    potential_severity        - worst-case IF the hypothesis were confirmed
    confirmed_severity        - severity backed by confirmed evidence (None until confirmed)
    remediation_priority      - P1..P4, driven by confirmed_severity + confidence
    cvss_score / cvss_vector  - ONLY for confirmed findings, every metric justified by a fact
    evidence_refs             - list of E-#### ids
    assumptions               - explicit assumptions the finding rests on
    missing_validation_steps  - what still has to be checked
    coverage_gaps             - what the tools could not observe

CVSS RULES
  * No CVSS for OBSERVATION / INDICATOR / HYPOTHESIS (returns None).
  * No hard-coded band scores (the old 8.0 / 5.5 / 3.0 defaults are gone).
  * Every CVSS metric must be justified by a cited evidence id that resolves to a tool record
    the ReTrace host produced (not a key the finding's author supplied, not model or analyst
    text, not a bridge post); an unjustified metric is dropped and the vector is marked
    incomplete rather than invented.
  * Scores come from `engine.cvss`, the one strict CVSS 3.1 implementation.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .. import evidence as _ev
from . import cvss
from . import status as st

# Severity bands -> a *range*, never a single invented number.
BANDS = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
_BAND_RANGE = {"CRITICAL": (9.0, 10.0), "HIGH": (7.0, 8.9), "MEDIUM": (4.0, 6.9),
               "LOW": (0.1, 3.9), "INFO": (0.0, 0.0)}

#: A `coverage_gaps` entry starting with this is a limit on the whole analysis, not on one finding
#: (a packed image: static analysis may not have seen the program). `report_pt.report_view`
#: collects such entries from every finding not refuted, and the report then never calls the
#: result clean.
REPORT_COVERAGE_LIMIT = "Static coverage limited: "

RISK_FIELDS = [
    "status", "confidence", "potential_severity", "confirmed_severity",
    "remediation_priority", "cvss_score", "cvss_vector", "evidence_refs",
    "assumptions", "missing_validation_steps", "coverage_gaps",
]

# The eight base metrics of CVSS 3.1. Each one is justified by a cited evidence id
# (`cvss_justification = {"AV": "E-0004", ...}`), see justified_cvss().
_CVSS_METRICS = cvss.BASE_METRICS


def norm_band(v: Any, default: str = "INFO") -> str:
    t = str(v or "").strip().upper()
    return t if t in _BAND_RANGE else default


def valid_metrics(raw: Any) -> dict[str, str]:
    """The base metrics of a `{metric: value}` dict whose value `engine.cvss.check` accepts.

    A metric named twice ("AV" and "av") with different values is ambiguous and left out, as
    is anything that is not a base metric or not a valid value for it.
    """
    out: dict[str, str] = {}
    ambiguous = set()
    for k, v in (raw.items() if isinstance(raw, dict) else ()):
        # ASCII only: "ſ".upper() is "S", so a look-alike key must not become a metric name.
        m = k.strip().upper() if isinstance(k, str) and k.isascii() else ""
        try:
            value = cvss.check(m, v)
        except cvss.CvssError:
            if m in cvss.BASE_VALUES:
                ambiguous.add(m)
            continue
        if out.get(m, value) != value:
            ambiguous.add(m)
        out[m] = value
    return {m: v for m, v in out.items() if m not in ambiguous}


def justified_cvss(f: dict[str, Any],
                   known: Mapping[str, Mapping[str, Any]] | None = None) -> dict[str, Any]:
    """Build a CVSS vector using ONLY metrics justified by tool evidence ReTrace holds (ADR 0007
    rule 7).

    Reads `f['cvss_metrics']` = {"AV":"N", ...} and `f['cvss_justification']` = {"AV": "E-0004",
    ...}: each metric maps to the evidence id that justifies it. A metric is kept only when
    - its value is a valid CVSS 3.1 value for it (`engine.cvss.check`);
    - its evidence id is one the finding cites (`evidence_refs`, already resolved by admission);
    - that id resolves, in `known` (the project's `{id: record}` evidence), to a TOOL record the
      ReTrace host produced (`evidence.is_tool_record` and `evidence.is_host_produced`).
    Model text (`llm`), analyst notes (`user`), echo servers (`findings`) and bridge-posted
    records never justify a metric: a bridge record is output an external agent chose to post,
    so citing it is the same self-certification as citing the model's own words (and the
    grounded review, W2-9, never lets a bridge record ground a claim alone: it reports it as
    unverifiable). A record stored before ADR 0007 has no producer
    label and is not counted either, because a bridge post and a host record looked the same
    then. Without `known` nothing can be checked, so nothing is justified.

    If any of the eight metrics is unjustified the score is None and the vector carries an
    `(incomplete)` tag; nothing is ever estimated. Returns {score, vector, note, metrics, refs}
    where `metrics`/`refs` are the justified metrics and the evidence id justifying each.

    The older shape, a bare list of justifier key names (`attack_vector_observed`, ...), is not
    accepted: no deterministic code produces it, so the only way it was ever populated was by the
    author of the finding certifying its own vector (ADR 0007).
    """
    if not st.is_confirmed(f.get("status")):
        return {"score": None, "vector": None, "metrics": {}, "refs": {},
                "note": "CVSS withheld: not a confirmed finding"}
    metrics = valid_metrics(f.get("cvss_metrics"))
    justification = f.get("cvss_justification")
    by_metric = ({k.strip().upper(): str(v) for k, v in justification.items()
                  if isinstance(k, str) and k.isascii()}
                 if isinstance(justification, dict) else {})
    cited = {str(r) for r in (f.get("evidence_refs") or [])}
    records = known or {}
    kept: dict[str, str] = {}
    refs: dict[str, str] = {}
    missing: list[str] = []
    for m in _CVSS_METRICS:
        ref = by_metric.get(m, "")
        rec = records.get(ref) if ref in cited else None
        if (m in metrics and rec is not None and _ev.is_tool_record(rec)
                and _ev.is_host_produced(rec)):
            kept[m] = metrics[m]
            refs[m] = str(ref)
        else:
            missing.append(m)
    if missing:
        # Nothing kept, no vector: an empty "CVSS:3.1/ (incomplete)" reached bridge agents, which
        # could echo it back as their own vector.
        return {"score": None, "vector": cvss.canonical(kept) if kept else None,
                "metrics": kept, "refs": refs,
                "note": "unjustified metrics dropped: " + ", ".join(missing)}
    v = cvss.from_metrics(kept)
    return {"score": cvss.score(v), "vector": cvss.vector(v), "metrics": kept, "refs": refs,
            "note": "fully justified"}


def remediation_priority(f: dict[str, Any]) -> str:
    """P1..P4 from confirmed_severity and confidence. Hypotheses get at best P3 (validation-first)."""
    from .. import severity as _sev
    conf_sev = f.get("confirmed_severity")
    confidence = _sev.norm_confidence(f.get("confidence"), 0.0)
    if st.is_confirmed(f.get("status")) and conf_sev:
        band = norm_band(conf_sev)
        if band == "CRITICAL":
            return "P1"
        if band == "HIGH":
            return "P1" if confidence >= 0.8 else "P2"
        if band == "MEDIUM":
            return "P2" if confidence >= 0.8 else "P3"
        return "P3"
    # Unconfirmed: priority is to validate, never above P3.
    pot = norm_band(f.get("potential_severity"))
    return "P3" if pot in ("CRITICAL", "HIGH") else "P4"


def enrich_risk(f: dict[str, Any],
                known: Mapping[str, Mapping[str, Any]] | None = None) -> dict[str, Any]:
    """Populate the separated risk fields deterministically. Mutates and returns f.

    `known` is the project's evidence as `{id: record}`; `justified_cvss` needs it to tell a
    tool record from model text. `cvss_justified` records, for the report, which metrics a cited
    host tool record justifies and by which id; it is always recomputed here, never kept from
    the finding.
    """
    status = st.normalize(f.get("status"))
    # potential vs confirmed severity are distinct.
    pot = norm_band(f.get("potential_severity") or f.get("severity"))
    f["potential_severity"] = pot
    if st.is_confirmed(status):
        f["confirmed_severity"] = norm_band(f.get("confirmed_severity") or f.get("severity"))
    else:
        f["confirmed_severity"] = None
    just = justified_cvss(f, known)
    f["cvss_score"] = just["score"]
    f["cvss_vector"] = just["vector"]
    if just["metrics"]:
        f["cvss_justified"] = {"metrics": just["metrics"], "refs": just["refs"],
                               "note": just["note"]}
    else:
        f.pop("cvss_justified", None)
    f.setdefault("assumptions", [])
    f.setdefault("missing_validation_steps", [])
    f.setdefault("coverage_gaps", [])
    f.setdefault("evidence_refs", [])
    f["remediation_priority"] = remediation_priority(f)
    return f


# --------------------------------------------------------------------------- dual overall risk (§13)
def _band_rank(b: str) -> int:
    return BANDS.index(norm_band(b))


def overall_risk(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Two independent risk values (prompt §13).

    overall_confirmed_risk           : depends ONLY on unique CONFIRMED_STATIC/DYNAMIC findings.
    potential_risk_if_hypotheses_confirmed : worst-case across hypotheses/probables too.
    Also returns the per-bucket breakdown the report must show separately.
    """
    confirmed = [f for f in findings if st.is_confirmed(f.get("status"))]
    hypotheses = [f for f in findings
                  if st.normalize(f.get("status")) in (st.HYPOTHESIS, st.PROBABLE)]
    observations = [f for f in findings
                    if st.normalize(f.get("status")) in (st.OBSERVATION, st.INDICATOR)]

    def worst(bucket, field):
        best = "INFO"
        for f in bucket:
            b = norm_band(f.get(field) or f.get("severity"))
            if _band_rank(b) < _band_rank(best):
                best = b
        return best if bucket else "NONE"

    return {
        "overall_confirmed_risk": worst(confirmed, "confirmed_severity"),
        "potential_risk_if_hypotheses_confirmed": worst(confirmed + hypotheses, "potential_severity"),
        "counts": {
            "vulnerabilities_confirmed": len(confirmed),
            "hypotheses": len(hypotheses),
            "observations": len(observations),
        },
        "confirmed": confirmed,
        "hypotheses": hypotheses,
        "observations": observations,
    }
