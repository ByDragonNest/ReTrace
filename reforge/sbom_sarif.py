"""Interoperable exports: SARIF 2.1.0 (findings) and CycloneDX 1.5 (component SBOM).

SARIF is the standard format for static-analysis results (GitHub code scanning, VS Code, defect
trackers). CycloneDX is an SBOM standard: the third-party components embedded in the binary, for
a supply-chain audit. Both are built deterministically and offline, and both validate against
the official schemas (`tests/fixtures/schemas/`, checked by
`tests/test_sarif_cyclonedx_validity.py`).

SARIF says what the client report says, and no more (W3-6):

- Findings come from the report view (`report_pt.report_view`): the same engine review,
  deduplication and buckets as the report, the dashboard and the hand-off export. Refuted
  hypotheses are not results; they are listed, with their ids, under the run's properties.
- A confirmed vulnerability is a `kind: "fail"` result whose `level` and `security-severity`
  come from its confirmed severity. An unconfirmed lead is a `kind: "review"` result and an
  observation a `kind: "informational"` one; SARIF requires `level: "none"` for both (§3.27.10),
  and neither carries a `security-severity`, so no consumer shows a lead as a High alert because
  of the severity its writer claimed (R1-23). The claimed severity of a lead is under
  `properties.potential_severity`, labelled as claimed and not demonstrated.
- A rule is one CWE (or finding type) in one class: `CWE-78/confirmed-critical`,
  `CWE-78/confirmed-contested-critical` (confirmed under LLM-first authority while the engine
  review disagrees), `CWE-78/unconfirmed-lead`, `CWE-78/observation`. GitHub reads
  `security-severity` from the rule, so a lead never shares a rule with a confirmed finding,
  nor two confirmed severities one rule. Rule descriptions are ReTrace's own fixed words, never
  one finding's prose. An engine disagreement is also stated in the result's message, in
  ReTrace's words, before the writer's text.
- `partialFingerprints["retraceFindingId/v1"]` is the finding's id (`engine/dedup.finding_id`,
  a hash of the binary, root cause, component, location and CWE), so a consumer tracks the same
  finding across runs; `correlationGuid` is derived from it.
- Each result carries its provenance under `properties`: status as reported and as declared,
  status authority, origin, the engine review and how a disagreement was resolved, a pending
  model dispute, evidence ids with each record's kind, producer and module+RVA location, CVSS as
  the report states it (a score only for a confirmed finding), and the report section.
- Text the report did not write goes through the report's own filters, in their plain-text
  form (SARIF `message.text` is plain text): the AI model's through the unsupported-claim
  filter, ReTrace's label phrases quoted and attributed (`report_pt.neutralise_labels`), control
  and invisible characters removed, and `](` split so no embedded link (§3.11.6) can form.
- No `region` is emitted: SARIF requires a line, a character offset or a byte offset, and an
  address in a binary is none of these until a section map turns the RVA into a file offset
  (the static profile records none). The address stays in `logicalLocations` and
  `properties.location`. The artifact is named by its file name only, never a client path.
"""
from __future__ import annotations

import json
import ntpath
import re
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

from . import findings as fx

#: The SARIF schema the document declares (the one the tests validate against).
SARIF_SCHEMA = ("https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/"
                "sarif-schema-2.1.0.json")
#: The partial fingerprint carrying the finding id. Bump the version if the id's derivation changes.
FINGERPRINT_KEY = "retraceFindingId/v1"
#: Namespace of `correlationGuid` (uuid5 of the finding id): fixed, so the guid is stable.
_GUID_NS = uuid.UUID("6f1c1a52-3f0b-5c55-9a52-7e3c1d0b9a11")

#: Confirmed severity -> SARIF level of a `fail` result.
_SARIF_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning",
                "LOW": "note", "INFO": "note"}
#: Confirmed severity -> `security-severity` on the rule (GitHub: >= 9.0 critical, 7.0-8.9 high,
#: 4.0-6.9 medium, 0.1-3.9 low). A value inside its band, so a consumer shows the report's
#: severity. An INFO finding has none: every number would read as at least Low.
_SARIF_SCORE = {"CRITICAL": "9.5", "HIGH": "8.0", "MEDIUM": "5.0", "LOW": "3.0"}

#: The result class of each report bucket that becomes a result (refuted ones do not), and
#: "contested": a confirmed finding whose engine review disagrees (LLM-first authority keeps the
#: writer's status; the report prints the disagreement beside it, and so does the rule here).
_CLASS = {"confirmed": "confirmed", "contested": "confirmed-contested",
          "unconfirmed": "unconfirmed-lead", "observations": "observation"}
_KIND = {"confirmed": "fail", "unconfirmed": "review", "observations": "informational"}
_TAG = {"confirmed": "retrace/confirmed", "contested": "retrace/engine-disagrees",
        "unconfirmed": "retrace/unconfirmed-lead", "observations": "retrace/observation"}
_RULE_TEXT = {
    "confirmed": ("{base}: confirmed vulnerability ({sev})",
                  "A vulnerability of type {base} that ReTrace reports as confirmed, with "
                  "confirmed severity {sev}. Its proof is listed in the evidence ids of each "
                  "result and in the ReTrace report, section 7A."),
    "contested": ("{base}: confirmed by its writer, the deterministic engine disagrees ({sev})",
                  "A vulnerability of type {base} reported as confirmed, with confirmed "
                  "severity {sev}, under LLM-first status authority: the writer's status "
                  "stands, but the deterministic engine would allow a lower status from the "
                  "cited evidence (each result's deterministic_review says which and why). It "
                  "needs an analyst's review. ReTrace report section 7A."),
    "unconfirmed": ("{base}: unconfirmed lead (to validate)",
                    "A possible vulnerability of type {base} that has not been demonstrated. "
                    "It is a lead for review, not a reported vulnerability: it has no confirmed "
                    "severity and no CVSS score. The severity its writer claimed is given as "
                    "potential_severity. ReTrace report section 7B."),
    "observations": ("{base}: observation (not a vulnerability)",
                     "A fact about the binary of type {base}, for example a missing exploit "
                     "mitigation. It is not a vulnerability by itself. ReTrace report section "
                     "7D."),
}
_HEAD = {"confirmed": "Confirmed vulnerability ({sev})",
         "unconfirmed": "Unconfirmed lead, not demonstrated (potential severity as claimed: "
                        "{pot})",
         "observations": "Observation, not a vulnerability"}

TITLE_CHARS = 200
TEXT_CHARS = 1000
LOCATION_CHARS = 300

_CWE_RX = re.compile(r"cwe[-_ ]?(\d{1,5})", re.I)
_SLUG_DROP = re.compile(r"[^A-Za-z0-9_.-]+")
_HEX = re.compile(r"^[0-9a-fA-F]+$")
#: A function name inside a location: Ghidra/IDA auto names, or an identifier followed by "(".
_FUNC_RX = re.compile(r"\b((?:FUN|sub|SUB)_[0-9A-Fa-f]+)\b|([A-Za-z_][A-Za-z0-9_:~]{0,120})\s*\(")


def _version() -> str:
    from . import __version__
    return str(__version__)


# ------------------------------------------------------------------ plain text (W25-6 filters)
def _finish(text: str) -> str:
    """Plain text made inert for a SARIF message: one line, and `](` split so no embedded link
    (`[text](uri)`, SARIF §3.11.6) forms from text ReTrace did not write."""
    from . import report_pt as rp
    return rp._one_line(text).replace("](", "] (")


def _model_plain(text: Any, known: Any = (), clip: int = 0, title: bool = False) -> str:
    """The AI model's text as `report_pt._model_text` makes it, in plain text: the
    unsupported-claim filter, control and invisible characters removed, clipped BEFORE label
    phrases are quoted (`MODEL_WORDS`) or, for a title, removed."""
    from . import report_pt as rp
    from .engine import claims
    flat = rp._one_line(text)
    if not flat:
        return ""
    clean = rp._strip_controls(claims.review(flat, {str(r) for r in known or []})["clean_text"])
    if clip:
        clean = rp._clip(clean, clip)
    return _finish(rp.neutralise_labels(clean, strip=title))


def _owner_plain(f: Dict[str, Any], value: Any, clip: int = 0) -> str:
    """One text of `f`'s owner, as `report_pt._owner_line` treats it, in plain text: the AI
    model's through the claim filter, the analyst's as written, anyone else's (an analyzer's,
    which can carry strings of the target) with ReTrace's label phrases quoted."""
    from . import report_pt as rp
    if isinstance(value, (list, tuple)):
        value = " ".join(str(v) for v in value)
    if rp._is_model(f):
        return _model_plain(value, f.get("evidence_refs"), clip=clip)
    flat = rp._one_line(rp._strip_controls(str(value if value is not None else "")))
    if clip:
        flat = rp._clip(flat, clip)
    if rp._is_analyst(f):
        return _finish(flat)
    return _finish(rp.neutralise_labels(flat, rp.QUOTED_WORDS))


def _title_plain(f: Dict[str, Any]) -> str:
    """A finding's title as the report prints it (`report_pt._title`), in plain text."""
    from . import report_pt as rp
    if rp._is_model(f):
        refs = f.get("evidence_refs")
        t = _model_plain(f.get("title"), refs, clip=TITLE_CHARS, title=True)
        if t:
            return t
        if _model_plain(f.get("title"), refs):
            return rp.TITLE_ONLY_LABELS
        return "(title removed by the unsupported-claim filter)"
    return _owner_plain(f, f.get("title"), clip=TITLE_CHARS) or "(no title)"


def _data_text(value: Any, n: int = LOCATION_CHARS) -> str:
    """A writer-supplied identifier-like value (a location, a CWE, a type) as data: one line,
    control and invisible characters removed, `](` split, bounded."""
    from . import report_pt as rp
    return _finish(rp._clip(rp._one_line(rp._strip_controls(str(value or ""))), n))


# ------------------------------------------------------------------ SARIF pieces
def _cwes(f: Dict[str, Any]) -> List[str]:
    """Every CWE the finding names, as `CWE-<n>`, in order, once each."""
    v = f.get("cwe")
    items = v if isinstance(v, (list, tuple, set)) else [v]
    out: List[str] = []
    for x in items:
        for m in _CWE_RX.finditer(str(x or "")):
            cwe = f"CWE-{int(m.group(1))}"
            if cwe not in out:
                out.append(cwe)
    return out


def _first_cwe(f: Dict[str, Any]) -> str:
    """First CWE id as `CWE-<n>`, or "". `cwe` may be a list, a string or absent."""
    cwes = _cwes(f)
    return cwes[0] if cwes else ""


def _base(f: Dict[str, Any]) -> str:
    """The rule's subject: the first CWE, else the finding type as an identifier."""
    cwe = _first_cwe(f)
    if cwe:
        return cwe
    vt = _SLUG_DROP.sub("-", str(f.get("vuln_type") or "").strip()).strip("-.")[:40]
    return vt or "finding"


def _variant(f: Dict[str, Any], bucket: str) -> str:
    """The rule class of a result: its bucket, or "contested" for a confirmed finding whose
    engine review disagrees (`adapter.disagrees`)."""
    from .engine import adapter as _adapter
    return "contested" if bucket == "confirmed" and _adapter.disagrees(f) else bucket


def _rule_id(f: Dict[str, Any], bucket: str) -> str:
    """`<base>/<class>`: one rule per subject and class, and per confirmed severity."""
    from . import report_pt as rp
    cls = _CLASS[_variant(f, bucket)]
    if bucket == "confirmed":
        cls += "-" + rp._band(f.get("confirmed_severity") or f.get("severity")).lower()
    return f"{_base(f)}/{cls}"


def _rule(f: Dict[str, Any], bucket: str, rid: str) -> Dict[str, Any]:
    from . import report_pt as rp
    base = _base(f)
    band = rp._band(f.get("confirmed_severity") or f.get("severity"))
    variant = _variant(f, bucket)
    short, full = _RULE_TEXT[variant]
    words = {"base": base, "sev": rp._SEV_LABEL[band]}
    tags = ["security", _TAG[bucket]] + ([_TAG[variant]] if variant != bucket else [])
    # The CWE tag in the form GitHub code scanning reads (CodeQL's: three digits at least).
    props: Dict[str, Any] = {"tags": tags + [f"external/cwe/cwe-{int(c[4:]):03d}"
                                             for c in _cwes(f)[:1]]}
    if bucket == "confirmed" and band in _SARIF_SCORE:
        props["security-severity"] = _SARIF_SCORE[band]
    rule: Dict[str, Any] = {
        "id": rid,
        "name": "".join(p[:1].upper() + p[1:] for p in re.split(r"[^A-Za-z0-9]+", rid) if p),
        "shortDescription": {"text": short.format(**words)},
        "fullDescription": {"text": full.format(**words)},
        "help": {"text": full.format(**words)},
        "defaultConfiguration": {"level": _SARIF_LEVEL[band] if bucket == "confirmed"
                                 else "none"},
        "properties": props,
    }
    if base.startswith("CWE-"):
        rule["helpUri"] = f"https://cwe.mitre.org/data/definitions/{base[4:]}.html"
    return rule


def _file_name(value: Any) -> str:
    """The last component of a Windows or POSIX path, one line, bounded; "binary" if none."""
    from . import report_pt as rp
    name = ntpath.basename(str(value or "").replace("/", "\\"))
    return rp._one_line(rp._strip_controls(name))[:255] or "binary"


def _artifact(session) -> Tuple[str, Dict[str, Any]]:
    """The artifact's display name and SARIF `artifact` object. The file name only, never the
    path a client's machine stored it under; percent-encoded, so it is a relative URI."""
    from . import report_pt as rp
    prof = getattr(session, "target_profile", None) or {}
    name = _file_name(prof.get("file") or getattr(session, "target_path", None))
    art: Dict[str, Any] = {"location": {"uri": quote(name, safe="")}}
    hashes: Dict[str, str] = {}
    for key, alg in (("sha256", "sha-256"), ("md5", "md5")):
        v = str(prof.get(key) or "")
        if v and _HEX.match(v):
            hashes[alg] = v.lower()
    if hashes:
        art["hashes"] = hashes
    size = prof.get("size")
    if isinstance(size, int) and not isinstance(size, bool) and size >= 0:
        art["length"] = size
    return name, art


def _logical(loc: str) -> List[Dict[str, Any]]:
    """The finding's location as a SARIF logical location: the location text as written
    (`fullyQualifiedName`), and the function name when one can be read from it."""
    if not loc:
        return []
    out: Dict[str, Any] = {"fullyQualifiedName": loc}
    m = _FUNC_RX.search(loc)
    if m:
        out["name"] = m.group(1) or m.group(2)
        out["kind"] = "function"
    return [out]


def _evidence(f: Dict[str, Any], index: Dict[str, Dict[str, Any]]
              ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """The evidence trail of a finding: (per-id facts for `properties.evidence`, SARIF
    `relatedLocations`). Kind and producer are ReTrace's own labels (`report_pt`); tool names
    and locations keep identifier and address characters only (`report_pt._ident`)."""
    from . import evidence as _ev
    from . import report_pt as rp
    facts: List[Dict[str, Any]] = []
    related: List[Dict[str, Any]] = []
    for n, ref in enumerate([str(r) for r in f.get("evidence_refs") or []][:50], 1):
        rid = rp._id_text(ref, 40) or "?"
        rec = index.get(ref)
        if rec is None:
            facts.append({"id": rid, "in_store": False})
            related.append({"id": n, "message": {
                "text": f"Evidence {rid}: not in the evidence store."}})
            continue
        if _ev.is_runtime_record(rec):
            kind = "runtime observation"
        elif _ev.is_tool_record(rec):
            kind = "tool output"
        else:
            kind = "not tool output"
        producer = rp.PRODUCER_LABEL.get(str(rec.get("produced_by") or ""),
                                         "producer not recorded")
        tool = rp._ident(rec.get("tool_name"), 60)
        where = rp._location_text(rec.get("location"))
        facts.append({"id": rid, "in_store": True, "kind": kind, "producer": producer,
                      "tool": tool or None, "location": where or None})
        entry: Dict[str, Any] = {"id": n, "message": {
            "text": f"Evidence {rid}" + (f" ({tool})" if tool else "")
                    + (f" at {where}" if where else "") + f": {kind}, {producer}."}}
        if where:
            entry["logicalLocations"] = [{"fullyQualifiedName": where}]
        related.append(entry)
    return facts, related


def _review(f: Dict[str, Any]) -> Dict[str, Any]:
    """The engine review as data, and in words how a disagreement was resolved."""
    from . import report_pt as rp
    from .engine import adapter as _adapter
    from .engine import status as _st
    dr = f.get("deterministic_review") if isinstance(f.get("deterministic_review"), dict) else {}
    if not dr:
        return {"recorded": False, "resolution": "Engine review not recorded for this finding."}
    engine = _st.normalize(dr.get("status"))
    reported = rp._status_label(f)
    disagrees = _adapter.disagrees(f)
    wrong = [c for c in dr.get("grounding") or [] if isinstance(c, dict) and c.get("ok") is False]
    if disagrees:
        resolution = (f"The deterministic engine disagrees: it would allow at most {engine}. "
                      f"The status {reported} is kept as declared by the AI model (LLM-first); "
                      "it needs an analyst's review.")
    elif dr.get("applied"):
        resolution = f"The reported status {reported} is the deterministic engine's verdict."
    else:
        resolution = (f"The deterministic engine agrees: the evidence supports {engine}, and "
                      f"the reported status {reported} does not exceed it.")
    return {
        "recorded": True,
        "engine_status": engine,
        "agrees": not disagrees,
        "applied": bool(dr.get("applied")),
        "reasons": [_data_text(r, 300) for r in dr.get("reasons") or []][:10],
        "facts_not_holding": [{"check": _data_text(c.get("check"), 80),
                               "detail": _data_text(c.get("detail"), 300)} for c in wrong][:10],
        "resolution": resolution,
    }


def _dispute(f: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    from . import report_pt as rp
    from .engine import status as _st
    d = f.get("model_dispute")
    if not isinstance(d, dict) or not d:
        return None
    known = list(f.get("evidence_refs") or []) + list(d.get("evidence_refs") or [])
    raw = str(d.get("reason") or "")
    reason = ("" if not raw or raw == "no reason given"
              else _model_plain(raw, known, clip=TEXT_CHARS))
    return {"pending": True, "applied": False,
            "proposed_status": _st.normalize(d["status"]) if d.get("status") else None,
            "proposed_severity": rp._band(d["severity"]) if d.get("severity") else None,
            "reason_written_by_the_ai_model": reason or None,
            "evidence_refs": [rp._id_text(r) for r in d.get("evidence_refs") or []][:50],
            "note": "Proposed by the AI model; not applied, it needs an analyst's review."}


def _severity(f: Dict[str, Any], bucket: str) -> Dict[str, Any]:
    """Severity fields of a result. Only a confirmed finding has a confirmed severity; the
    potential severity of a lead is its writer's claim, labelled so."""
    from . import report_pt as rp
    pot = rp._band(f.get("potential_severity") or f.get("severity"))
    if bucket == "confirmed":
        return {"confirmed_severity": rp._band(f.get("confirmed_severity") or f.get("severity")),
                "potential_severity": pot,
                "severity_basis": "confirmed: demonstrated by the cited evidence; "
                                  "potential_severity is the impact if fully exploited"}
    if bucket == "unconfirmed":
        return {"confirmed_severity": None, "potential_severity": pot,
                "severity_basis": "claimed by the finding's writer; not demonstrated"}
    return {"confirmed_severity": None, "potential_severity": None,
            "recorded_severity": rp._band(f.get("severity")),
            "severity_basis": "observation: not a vulnerability by itself"}


def _cvss(f: Dict[str, Any], bucket: str) -> Tuple[Dict[str, Any], Optional[str]]:
    """CVSS as the client report states it (`report_pt.cvss_assessment`, the only place a
    vector is scored), and the result-level `security-severity`: the CVSS base score when the
    finding is confirmed and the score falls in its confirmed band, else the band's value."""
    from . import report_pt as rp
    from .engine import cvss as _c
    a = rp.cvss_assessment(f)
    out = {"score": a.get("score"), "vector": a.get("vector"), "source": a.get("source"),
           "in_report": rp._one_line(a.get("label"))}
    if bucket != "confirmed":
        return out, None
    band = rp._band(f.get("confirmed_severity") or f.get("severity"))
    if band not in _SARIF_SCORE:
        return out, None
    score = a.get("score")
    try:
        if score is not None and _c.band(score) == band:
            return out, f"{float(score):.1f}"
    except _c.CvssError:
        pass
    return out, _SARIF_SCORE[band]


def _message(f: Dict[str, Any], bucket: str, review: Dict[str, Any],
             dispute: Optional[Dict[str, Any]]) -> str:
    """The result's message: ReTrace's class and severity words, the title, ReTrace's own
    sentences on an engine disagreement and on a pending model dispute, then the writer's
    description. ReTrace's words come first, so a consumer that cuts the text keeps them."""
    from . import report_pt as rp
    words = {"sev": rp._SEV_LABEL[rp._band(f.get("confirmed_severity") or f.get("severity"))],
             "pot": rp._SEV_LABEL[rp._band(f.get("potential_severity") or f.get("severity"))]}
    # Punctuation a removed label phrase left at either end ("Engine review: agrees. X") goes.
    title = _title_plain(f).strip(" .,;:")
    parts = [_HEAD[bucket].format(**words) + f": {title}"
             + (" (model)" if rp._is_model(f) else "") + "."]
    if review.get("recorded") and not review.get("agrees"):
        parts.append(review["resolution"])
    if dispute:
        parts.append("A change proposed by the AI model is pending an analyst's review.")
    desc = _owner_plain(f, f.get("description"), clip=TEXT_CHARS)
    if desc:
        parts.append(desc)
    return " ".join(parts)


def _result(f: Dict[str, Any], bucket: str, rid: str, rule_index: int, uri: str,
            rv: Dict[str, Any], index: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    from . import report_pt as rp
    from .engine import dedup as _dedup
    from .engine import status as _st
    fid = str(f.get("id") or "") or _dedup.finding_id(f)
    loc = _data_text(f.get("location"))
    evidence, related = _evidence(f, index)
    cvss, sec = _cvss(f, bucket)
    declared = f.get("declared_at_admission")
    review, dispute = _review(f), _dispute(f)
    props: Dict[str, Any] = {
        "finding_id": fid,
        "bucket": bucket,
        "bucket_label": rp.BUCKET_LABEL[bucket],
        "report_section": rv["sections"].get(fid, "7D" if bucket == "observations" else None),
        "status": fx.normalize_status(f.get("status")),
        "reported_status": rp._status_label(f),
        "declared_status": _st.normalize(declared) if declared else None,
        "status_authority": f.get("status_authority") or "deterministic",
        "status_capped_note": _data_text(f.get("status_capped_note"), TEXT_CHARS) or None,
        "origin": f.get("origin") or None,
        "origin_label": rp._origin_label(f.get("origin")),
        "deterministic_review": review,
        "model_dispute": dispute,
        **_severity(f, bucket),
        "confidence": fx.confidence(f),
        "cvss": cvss,
        "cwe": _cwes(f),
        "vuln_type": _data_text(f.get("vuln_type"), 60) or None,
        "location": loc or None,
        "evidence_refs": [e["id"] for e in evidence],
        "unresolved_evidence_refs": [rp._id_text(r) for r in
                                     f.get("unresolved_evidence_refs") or []][:50],
        "evidence": evidence,
        "impact": _owner_plain(f, f.get("impact"), clip=TEXT_CHARS) or None,
        "recommendation": _owner_plain(f, f.get("recommendation"), clip=TEXT_CHARS) or None,
        "remediation_priority": f.get("remediation_priority"),
        "merged_look_alikes": len(f.get("merged_from") or [])
        if isinstance(f.get("merged_from"), list) else 0,
        "related_finding_ids": [rp._id_text(r) for r in f.get("related") or []]
        if isinstance(f.get("related"), list) else [],
        "written_by_the_ai_model": rp._is_model(f),
    }
    if sec is not None:
        props["security-severity"] = sec
    result: Dict[str, Any] = {
        "ruleId": rid,
        "ruleIndex": rule_index,
        "kind": _KIND[bucket],
        "level": _SARIF_LEVEL[rp._band(f.get("confirmed_severity") or f.get("severity"))]
        if bucket == "confirmed" else "none",
        "message": {"text": _message(f, bucket, review, dispute)},
        "locations": [{
            "physicalLocation": {"artifactLocation": {"uri": uri, "index": 0}},
            **({"logicalLocations": _logical(loc)} if loc else {}),
        }],
        "partialFingerprints": {FINGERPRINT_KEY: fid},
        "correlationGuid": str(uuid.uuid5(_GUID_NS, fid)),
        "properties": props,
    }
    if related:
        result["relatedLocations"] = related
    return result


def to_sarif(session, tool_version: Optional[str] = None) -> Dict[str, Any]:
    """A SARIF 2.1.0 document of the project's findings, built from the report view (see the
    module docstring for what each field means and what is left out)."""
    from . import report_pt as rp
    rv = rp.report_view(session)
    name, artifact = _artifact(session)
    index = {str(e.get("id")): e for e in getattr(session, "evidence", None) or []
             if isinstance(e, dict)}
    rules: Dict[str, Dict[str, Any]] = {}
    order: List[str] = []
    results: List[Dict[str, Any]] = []
    for bucket in ("confirmed", "unconfirmed", "observations"):
        for f in rv[bucket]:
            rid = _rule_id(f, bucket)
            if rid not in rules:
                rules[rid] = _rule(f, bucket, rid)
                order.append(rid)
            results.append(_result(f, bucket, rid, order.index(rid),
                                   artifact["location"]["uri"], rv, index))

    refuted = [{"finding_id": str(f.get("id") or ""), "title": _title_plain(f),
                "cwe": _cwes(f), "report_section": rv["sections"].get(str(f.get("id")))}
               for f in rv["refuted"]]
    try:
        coverage: Optional[Dict[str, Any]] = rp.analysis_coverage(session)
    except Exception:  # noqa: BLE001 - the document is still valid without it
        coverage = None
    run_props = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "artifact": name,
        "finding_authority": rv["authority"],
        "counts": rv["counts"],
        "risk": rv["risk"],
        "about": ("Results come from the ReTrace report view. kind 'fail': a confirmed "
                  "vulnerability, its level and security-severity from its confirmed severity. "
                  "kind 'review': an unconfirmed lead, not demonstrated, with no severity "
                  "rating; potential_severity is the severity its writer claimed. kind "
                  "'informational': an observation, not a vulnerability. Refuted hypotheses "
                  "are not results; they are listed under refuted_hypotheses. Text the AI "
                  "model wrote passed the unsupported-claim filter; ReTrace's own label "
                  "phrases inside it are quoted and attributed. The finding id "
                  f"({FINGERPRINT_KEY}) is stable across runs over the same binary."),
        "refuted_hypotheses": refuted,
        "engine_disagreements": [str(f.get("id") or "") for f in rv["disagreements"]],
        "pending_model_disputes": [str(f.get("id") or "") for f in rv["disputes"]],
        "scope_limits": {"coverage_limits": [_data_text(x) for x in rv["coverage_limits"]],
                         "analysis_coverage": coverage},
    }
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "ReTrace",
                "version": tool_version or _version(),
                "rules": [rules[r] for r in order],
            }},
            "artifacts": [artifact],
            "results": results,
            "properties": run_props,
        }],
    }


# ------------------------------------------------------------------ CycloneDX
_CVE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")


def _component_name(c: Dict[str, Any]) -> str:
    from . import report_pt as rp
    raw = c.get("library") or c.get("keyword") or "component"
    return rp._one_line(rp._strip_controls(str(raw)))[:200] or "component"


def _component_version(c: Dict[str, Any]) -> str:
    """The version, or "" when it is unknown (CycloneDX 1.5 makes `version` optional)."""
    from . import report_pt as rp
    v = rp._one_line(rp._strip_controls(str(c.get("version") or "")))[:100]
    return "" if v.lower() in ("", "unknown", "n/a", "?") else v


def _purl(name: str, version: str) -> str:
    """A `pkg:generic` package URL, percent-encoded (purl spec)."""
    ref = "pkg:generic/" + quote(name.lower().replace(" ", "-"), safe=".-_~")
    return ref + ("@" + quote(version, safe=".-_~") if version else "")


def to_cyclonedx(components: List[Dict[str, Any]], *, binary_name: str = "binary",
                 target_hashes: Optional[Dict[str, Any]] = None,
                 notes: Optional[List[str]] = None) -> Dict[str, Any]:
    """A CycloneDX 1.5 SBOM of the identified components (`libs.fingerprint`).

    Offline: nothing is looked up. Components are deduplicated by package URL (name and
    version), so every `bom-ref` is unique. A component that carries `cves` (a caller-supplied,
    version-matched list) has them listed as properties and in `vulnerabilities`, one entry per
    CVE id with every affected component; each is a candidate (`analysis.state: in_triage`): a
    version match is not a demonstration that the binary is affected. There is no keyword CVE
    search: it returned CVEs for every version of a library.
    """
    from . import report_pt as rp
    comps: Dict[str, Dict[str, Any]] = {}
    vulns: Dict[str, Dict[str, Any]] = {}
    for c in components or []:
        if not isinstance(c, dict):
            continue
        name, version = _component_name(c), _component_version(c)
        ref = _purl(name, version)
        entry = comps.get(ref)
        if entry is None:
            entry = {"type": "library", "bom-ref": ref, "name": name, "purl": ref}
            if version:
                entry["version"] = version
            how = c.get("identified_by") or "version banner in the binary (string signature)"
            entry["properties"] = [{"name": "retrace:identified_by",
                                    "value": rp._one_line(rp._strip_controls(str(how)))[:300]}]
            comps[ref] = entry
        ids: List[str] = []
        for cv in c.get("cves") or []:
            if not isinstance(cv, dict):
                continue
            cid = str(cv.get("id") or "").strip()
            if not _CVE_ID.match(cid):
                continue
            ids.append(cid)
            v = vulns.get(cid)
            if v is None:
                v = vulns[cid] = {
                    "bom-ref": f"vuln-{cid}",
                    "id": cid,
                    "source": {"name": "NVD",
                               "url": f"https://nvd.nist.gov/vuln/detail/{quote(cid)}"},
                    "analysis": {"state": "in_triage",
                                 "detail": "Candidate: matched on the identified component "
                                           "version only. Not demonstrated in this binary."},
                    "affects": [],
                }
                if cv.get("severity"):
                    v["ratings"] = [{"source": {"name": "NVD"},
                                     "severity": _cdx_sev(str(cv["severity"]))}]
            if all(a["ref"] != ref for a in v["affects"]):
                v["affects"].append({"ref": ref})
        if ids:
            prop = next((p for p in entry["properties"]
                         if p["name"] == "retrace:candidate_cves"), None)
            if prop is None:
                entry["properties"].append({"name": "retrace:candidate_cves",
                                            "value": ", ".join(dict.fromkeys(ids))})
            else:
                prop["value"] = ", ".join(dict.fromkeys(prop["value"].split(", ") + ids))

    target_name = rp._one_line(rp._strip_controls(str(binary_name or "")))[:255] or "binary"
    target_ref = "retrace:target:" + quote(target_name, safe="")
    target: Dict[str, Any] = {"type": "application", "name": target_name, "bom-ref": target_ref}
    hashes = [{"alg": alg, "content": str(v).lower()}
              for key, alg in (("sha256", "SHA-256"), ("md5", "MD5"))
              for v in [(target_hashes or {}).get(key)] if v and _HEX.match(str(v))]
    if hashes:
        target["hashes"] = hashes
    metadata: Dict[str, Any] = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "tools": {"components": [{"type": "application", "name": "ReTrace",
                                  "version": _version()}]},
        "component": target,
    }
    if notes:
        metadata["properties"] = [{"name": "retrace:scan_note",
                                   "value": rp._one_line(rp._strip_controls(str(n)))[:300]}
                                  for n in notes[:10]]
    doc: Dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": metadata,
        "components": list(comps.values()),
    }
    if comps:
        doc["dependencies"] = [{"ref": target_ref, "dependsOn": list(comps)}]
    if vulns:
        doc["vulnerabilities"] = list(vulns.values())
    return doc


# CycloneDX severity accepts: critical, high, medium, low, info, none, unknown.
def _cdx_sev(sev: str) -> str:
    """Map any severity expression (label or numeric CVSS) to a CycloneDX band.

    Delegates band logic to the centralized normalizer so labels like "high" and numeric
    scores like 8.1 are handled in one place and never raise.
    """
    from . import severity as _sev
    s = (sev or "").strip().lower()
    if s in ("none",):
        return "none"
    band = _sev.norm_severity(sev, default="")
    return band.lower() if band else "unknown"


def cyclonedx_from_session(session) -> Dict[str, Any]:
    """CycloneDX SBOM of the session's binary.

    The components are fingerprinted from the file (`libs.scan_file`). When the file cannot be
    read, they come from the component findings of the report view (`third_party_component`,
    as `libs.audit` writes them): never from a refuted one, nor from one the AI model wrote (an
    SBOM entry states that the component is in the binary)."""
    from . import libs
    from . import report_pt as rp
    prof = getattr(session, "target_profile", None) or {}
    path = getattr(session, "target_path", None)
    binary_name = _file_name(prof.get("file") or path)
    components: List[Dict[str, Any]] = []
    notes: List[str] = []
    if path:
        try:
            scanned = libs.scan_file(path)
            components = scanned["components"]
            notes = list(scanned.get("notes") or [])
        except OSError:
            components = []
    if not components:
        rv = rp.report_view(session)
        for f in rv["findings"]:
            if (f.get("vuln_type") != "third_party_component" or rp.bucket_of(f) == "refuted"
                    or rp._is_model(f)):
                continue
            # "<label>: <lib> <ver>" - only the part after the colon is read
            tail = str(f.get("title") or "").split(":", 1)[-1].strip()
            parts = tail.rsplit(" ", 1)
            if len(parts) == 2:
                components.append({"library": parts[0], "version": parts[1],
                                   "identified_by": "ReTrace finding "
                                                    f"{rp._id_text(f.get('id'))} "
                                                    f"({rp._status_label(f)})"})
    return to_cyclonedx(components, binary_name=binary_name,
                        target_hashes={"sha256": prof.get("sha256"), "md5": prof.get("md5")},
                        notes=notes)


def dumps(obj: Dict[str, Any]) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False)
