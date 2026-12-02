"""Adapter between legacy findings and the v61 engine.

Existing findings (from the heuristic engine, the LLM, or manual entry) carry free-text
`evidence`/`location`/`status` fields, not the structured `evidence_bundle` the state model reads.
`infer_bundle()` reconstructs a bundle from those legacy signals so a legitimately-evidenced
finding keeps its status, while an under-evidenced one is capped exactly as the spec requires.

`normalize()` is the single choke point the report (and, optionally, the agent) call: it infers
bundles, gates source->sink evidence, applies the anti-FP rules, caps each status to its evidence
ceiling, scores risk, and deduplicates — returning COPIES so the session store stays untouched
(the raw status the analyst typed is preserved; the report shows the gated view).

Provenance (ADR 0007). For a finding whose author is not a deterministic analyzer (`llm`,
`human`; the bridge posts as `llm`), the caller passes a `provenance` summary built from the
evidence records the finding cites and ReTrace holds. The ceiling is then bounded by those
records, never by what the finding says about itself:

* CONFIRMED_DYNAMIC needs a cited runtime-tool record produced by the ReTrace host;
* a call site is taken from `location`, not from anywhere in the prose;
* source->sink, reachability and an absent control written by the author (a `source_to_sink`
  dict, or prose such as "no validation") are kept for display but never promote, so the engine
  does not reach CONFIRMED_STATIC on an untrusted author's own words (deriving source->sink from
  evidence records is not done yet: W2-9 added the grounded review of the facts, not that);
* nothing promotes on `evidence_source`, a declared status, or a bundle the candidate supplied.

`provenance=None` means a trusted deterministic origin, whose inference is unchanged.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Mapping, Optional, Tuple

from . import antifp, cvss, dedup, evidence_gate, grounding as _grounding, schema, status as st

# `@` used to count as a precise location on its own, so "parse_packet @ main" was a call site.
_PRECISE_LOC = re.compile(r"0x[0-9a-f]+|\bfun_[0-9a-f]+|\bsub_[0-9a-f]+", re.I)
_DYNAMIC = re.compile(r"runtime|x64dbg|breakpoint|procmon|observed at runtime|reproduc", re.I)
_S2S_HINT = re.compile(r"source.?to.?sink|source->sink|dataflow|traces? back|reaches the sink|"
                       r"argument derives", re.I)
_CONTROL_ABSENT = re.compile(r"no validation|without validation|missing (?:check|bound|control)|"
                             r"unbounded|no length (?:check|limit)|absent control|not validated", re.I)
_ISOLATED = re.compile(r"import table|symbol inventory|version banner|embedded data|"
                       r"strings?/symbols?|present in the import", re.I)
_FINGERPRINT_HINT = re.compile(r"fingerprint|banner|constant|signature|symbol", re.I)

#: Bundle keys a candidate from an untrusted origin may keep: each can only lower the ceiling.
#: Every other key (the promoting ones and the anti-FP corroboration flags) is a claim about what
#: was observed, and observations come from evidence records, not from the candidate.
NON_PROMOTING_KEYS = frozenset({"isolated_only", "string_context", "observation_only"})

NO_TOOL_EVIDENCE = "no cited tool evidence record (CONFIRMED needs one)"
NO_HOST_RUNTIME = "no cited runtime-tool evidence produced by the ReTrace host"
NO_S2S_EVIDENCE = ("source->sink written by the finding's author, not derived from evidence "
                   "(kept for display; does not promote)")


def _text(f: Dict[str, Any]) -> str:
    ev = f.get("evidence")
    ev = " ".join(str(x) for x in ev) if isinstance(ev, (list, tuple)) else str(ev or "")
    return " ".join([ev, str(f.get("description") or ""), str(f.get("evidence_source") or ""),
                     str(f.get("evidence_type") or "")]).lower()


def infer_bundle(f: Dict[str, Any], *, provenance: Optional[Dict[str, Any]] = None
                 ) -> Dict[str, Any]:
    """Reconstruct an evidence_bundle from a legacy finding's fields.

    An already-present, non-empty `evidence_bundle` is returned as-is (engine-authored findings
    pass through untouched); with `provenance` set it is bounded afterwards by `bound()`.
    """
    trusted = provenance is None
    existing = f.get("evidence_bundle")
    if existing:
        return dict(existing)

    # A full structured source_to_sink dict is authoritative - from a deterministic analyzer.
    # Written by a model or an analyst it is a claim, not an observation: it is kept on the
    # finding for display (and its gaps reported) but never feeds a promoting key.
    if trusted and f.get("source_to_sink"):
        b = evidence_gate.to_bundle(f["source_to_sink"])
        b.pop("_gaps", None)
        b.pop("_complete", None)
        return b

    text = _text(f)
    declared = st.normalize(f.get("status"))
    loc = str(f.get("location") or "")
    bundle: Dict[str, Any] = {}

    # Neutral observation / hardening posture.
    if f.get("vuln_type") == "hardening" or declared == st.OBSERVATION:
        return {"observation_only": True}

    # Dynamic confirmation.
    if trusted:
        if declared == st.CONFIRMED_DYNAMIC or _DYNAMIC.search(text):
            if declared == st.CONFIRMED_DYNAMIC or str(f.get("evidence_source") or "").lower() in (
                    "x64dbg", "procmon", "dynamic_analysis"):
                return {"runtime_observed": True}
    elif provenance.get("host_runtime") and (declared == st.CONFIRMED_DYNAMIC
                                             or _DYNAMIC.search(text)):
        # The claim of runtime behaviour, backed by a cited runtime record ReTrace produced.
        return {"runtime_observed": True}

    # The call site comes from `location`. Prose is only searched for trusted origins: an
    # untrusted author can write "0xdeadbeef" anywhere in a description.
    call_site = bool(_PRECISE_LOC.search(loc)) or (trusted and bool(_PRECISE_LOC.search(text)))
    fingerprints = f.get("fingerprints") if trusted else None
    if isinstance(fingerprints, (list, tuple)) and len(fingerprints) >= 2:
        bundle["independent_fingerprints"] = len(fingerprints)

    # Prose hints ("source-to-sink", "no validation") are the author's own words. Only a trusted
    # analyzer's prose may promote; for llm/human authors they can still lower (isolated_only).
    s2s_hint = trusted and bool(_S2S_HINT.search(text))
    control_absent = trusted and bool(_CONTROL_ABSENT.search(text))
    isolated = bool(_ISOLATED.search(text)) and not call_site and not s2s_hint

    # A declared static confirmation is honoured only if the evidence actually supports a full
    # source->sink with an absent control; otherwise it is capped downstream.
    if declared == st.CONFIRMED_STATIC and call_site and s2s_hint and control_absent:
        return {"source": True, "sink": True, "call_site": True, "reachable": True,
                "dataflow_complete": True, "control_absent": True}

    if call_site:
        bundle["call_site"] = True
    if s2s_hint:
        bundle["source"] = True
        bundle["sink"] = True
    if control_absent:
        bundle["control_absent"] = True
    if isolated:
        bundle["isolated_only"] = True
    if not bundle:
        # coherent context but no observed use -> hypothesis ceiling; else isolated indicator.
        if declared in (st.HYPOTHESIS, st.PROBABLE) or f.get("evidence"):
            bundle["string_context"] = True
        else:
            bundle["isolated_only"] = True
    return bundle


def bound(bundle: Dict[str, Any], provenance: Optional[Dict[str, Any]], location: str = ""
          ) -> Tuple[Dict[str, Any], List[str]]:
    """Keep only what the cited evidence records support. Returns (bundle, why).

    `provenance` is `{"tool_evidence": bool, "host_runtime": bool}` (see `intake.provenance`);
    None means a trusted origin and leaves the bundle alone. For an untrusted author the bundle is
    an allow-list: the keys that can only lower the ceiling, `call_site` when `location` itself
    names one, and `runtime_observed` when a cited host runtime record backs it. Everything else
    (source/sink, reachability, dataflow, absent control, fingerprints, anti-FP corroboration
    flags) is an assertion, whether it came from the candidate, a model-written `source_to_sink`
    or a bundle stored before ADR 0007.
    """
    if provenance is None:
        return bundle, []
    src = dict(bundle or {})
    out = {k: v for k, v in src.items() if k in NON_PROMOTING_KEYS}
    why: List[str] = []
    if src.get("call_site") and _PRECISE_LOC.search(location or ""):
        out["call_site"] = src["call_site"]
    if src.get("runtime_observed"):
        if provenance.get("host_runtime"):
            out["runtime_observed"] = True
        else:
            why.append(NO_HOST_RUNTIME)
    if any(src.get(k) for k in ("source", "sink", "reachable", "dataflow_complete",
                                "control_absent")):
        why.append(NO_S2S_EVIDENCE)
    if src.get("independent_fingerprints"):
        why.append(NO_TOOL_EVIDENCE if not provenance.get("tool_evidence")
                   else "fingerprints asserted by the finding's author do not count")
    return out, why


def rejection_signals(f: Dict[str, Any], provenance: Optional[Dict[str, Any]]) -> List[str]:
    """What the engine holds that says a finding is REAL: the test of a rejection.

    A rejection disagrees with the engine only on a positive signal, never because the finding
    could still be a lead. Read from the gated copy (`review`: the bounded bundle, after the
    anti-FP rules), each signal is fixed wording:

    * the bundle supports PROBABLE or above: a complete source->sink with the call reachable and
      the control observed absent, >=2 independent fingerprints, or a runtime observation;
    * an anti-FP rule is corroborated: its trigger matches and every observation it requires
      (`antifp.RULES`) is in the bundle.

    What does NOT count, and why:

    * HYPOTHESIS. A located call site (`call_site`, which for a model's or an analyst's finding
      comes only from the syntax of `location`, `FUN_x @ 0x..`) and a string in a coherent
      context are what a lead is made of. Rejecting a lead after looking at it is the model's
      judgement (ADR 0007), not a contradiction of the evidence.
    * `runtime_observed` on an untrusted author's finding. `infer_bundle` sets it from the
      author's own mention of a runtime check plus any cited host runtime record; on a rejection
      that record is usually the test that showed nothing, and the engine cannot tell.
    * The grounded review (W2-9). A passed `address_in_image`, `function_known` or
      `callsite_located` says the location or the sink call exists, not that the bug does; a
      failed check on a rejected finding supports the rejection.
    * A deterministic analyzer's finding at the same location. Analyzer findings top out at
      HYPOTHESIS (leads), and a model rejecting the analyzer's own finding is a `model_dispute`
      (intake), shown on its own.

    For an untrusted author the bounded bundle keeps no source->sink, fingerprint or anti-FP
    observation key (`bound`): until ReTrace derives them from evidence records, a model's or an
    analyst's rejection has no positive signal and agrees. A trusted origin's bundle can carry
    them.
    """
    bundle = dict(f.get("evidence_bundle") or {})
    if provenance is not None:
        bundle.pop("runtime_observed", None)
    out: List[str] = []
    ceiling, why = st.max_attainable({"evidence_bundle": bundle})
    if st.rank(ceiling) > st.rank(st.HYPOTHESIS):
        out.append(f"the evidence bundle supports {ceiling} ({'; '.join(why)})")
    required = {name: req for name, _t, req, _w in antifp.RULES}
    for name in antifp.corroborated(f):
        out.append(f"anti-FP rule {name} is corroborated ({', '.join(required[name])} "
                   "observed)")
    return out


def review(f: Dict[str, Any], *, provenance: Optional[Dict[str, Any]] = None,
           known: Optional[Mapping[str, Mapping[str, Any]]] = None,
           grounding: Optional["_grounding.Context"] = None,
           grounding_caps: bool = True) -> Dict[str, Any]:
    """Gate ONE finding: a copy carrying the engine's verdict. The only place a verdict is made.

    The copy's `status` is the engine-capped status; `deterministic_review` records it next to
    the status that is actually stored. Under LLM authority (`status_authority == "llm"`) the
    stored status is the model's, and the review is advice; otherwise the stored status IS the
    review. `finding_validator` and the report read this verdict; they do not make their own.

    Grounded review (W2-9). With a `grounding` context, a finding from an untrusted author
    (`provenance` set) is also checked against the binary (`engine.grounding`): the checks are
    stored as `deterministic_review.grounding`, and every failed one leads `reasons`. Under LLM
    authority a failed check is a disagreement (`agrees: False`) and the model's status stands;
    under deterministic authority a failed `address_in_image` or `function_known` caps the
    engine's status at HYPOTHESIS when `grounding_caps` is set (a model's finding; an analyst's
    is never capped, since analysts take runtime addresses outside ReTrace), and the cap note
    says why. The reasons carry fixed wording only (`grounding.reason`); names read from the
    target stay in the check details. Engine-authored findings (`provenance=None`) are not
    reviewed against the engine's own facts.

    Agreement under LLM authority (`agrees`). A declared status other than REJECTED agrees when
    it does not exceed the engine's status (the evidence ceiling) and no grounding check failed.
    The ceiling is an upper bound here, so a call site read from `location` syntax can only make
    a HYPOTHESIS agree, never manufacture a disagreement; an invented location is caught by the
    grounding checks. A REJECTED declaration agrees unless the engine holds a positive signal
    that the finding is real (`rejection_signals`, recorded as
    `deterministic_review.rejection_signals` in both modes); reaching HYPOTHESIS is not one.
    Under deterministic authority `agrees` is always True: the stored status is the review.
    """
    g = dict(f)
    declared = st.normalize(g.get("status"))
    g["declared_status"] = declared
    checks: Optional[List[Dict[str, Any]]] = None
    if grounding is not None and provenance is not None:
        checks = _grounding.review(g, known or {}, grounding, status=declared)
    failed = _grounding.failed(checks)
    location = str(g.get("location") or "")
    bundle, why = bound(infer_bundle(g, provenance=provenance), provenance, location)
    g["evidence_bundle"] = bundle
    if g.get("source_to_sink"):
        # Always run for the coverage gaps it reports; for an untrusted author the presence of
        # the s2s keys it merges in is the author's claim, so the bounded bundle is put back.
        evidence_gate.gate_finding(g)
        if provenance is not None:
            if any(g["evidence_bundle"].get(k) for k in ("source", "sink", "reachable",
                                                          "dataflow_complete", "control_absent")):
                why.append(NO_S2S_EVIDENCE)
            g["evidence_bundle"] = bundle
    if provenance is not None:
        # Say why a confirmation cannot stand even when no bundle key had to be removed.
        if st.is_confirmed(declared) and not provenance.get("tool_evidence"):
            why.append(NO_TOOL_EVIDENCE)
        if declared == st.CONFIRMED_DYNAMIC and not provenance.get("host_runtime"):
            why.append(NO_HOST_RUNTIME)
        why = list(dict.fromkeys(why))
    # No runtime record lifts the strcpy/memcpy rule yet: ReTrace cannot tie a runtime
    # observation to the claimed call site (ADR 0007, W2-9 notes), so the analyst confirms.
    antifp.apply_rules(g)
    st.apply(g, declared)
    if why:
        g["status_reasons"] = list(g.get("status_reasons") or []) + why
    llm_authority = g.get("status_authority") == "llm"
    if failed:
        # The facts the engine found wrong lead the reasons, before the lattice's own.
        g["status_reasons"] = ([_grounding.reason(c) for c in failed]
                               + list(g.get("status_reasons") or []))
        if (not llm_authority and grounding_caps and _grounding.caps(checks)
                and st.rank(g["status"]) > st.rank(st.HYPOTHESIS)
                and g["status"] != st.REJECTED):
            # Deterministic authority: a location that is not in the target cannot be the
            # location of a confirmed vulnerability.
            g["status"] = st.HYPOTHESIS
            g["status_capped"] = True
    engine_status = g["status"]
    signals = rejection_signals(g, provenance) if declared == st.REJECTED else None
    if llm_authority:
        # LLM-first (settings.finding_authority = "llm"): the deterministic verdict is kept
        # as advice for the analyst and the report, and the model's declared status stands.
        if declared == st.REJECTED:
            # A rejection disagrees only when the engine holds a positive signal that the
            # finding is real (`rejection_signals`); a located call site is not one. A failed
            # grounding check on a rejected finding supports the rejection.
            agrees = not signals
        else:
            # A fact the engine found wrong in the binary is a disagreement even when the
            # status itself is within what the evidence allows.
            agrees = st.rank(declared) <= st.rank(engine_status) and not failed
        g["status"] = declared
        g["status_capped"] = False
        g.pop("status_capped_note", None)
    else:
        agrees = True
        if st.rank(declared) > st.rank(engine_status):
            # transparency: note when the delivered status was capped below what was declared.
            g["status_capped_note"] = (f"declared {declared}, capped to {engine_status} "
                                       f"({'; '.join(g.get('status_reasons', []))})")
    g["deterministic_review"] = {
        "status": engine_status, "ceiling": g.get("status_ceiling"),
        "agrees": agrees, "applied": not llm_authority,
        "reasons": list(g.get("status_reasons") or []),
    }
    if signals is not None:
        # Recorded in both authority modes: the report states them beside a kept rejection.
        g["deterministic_review"]["rejection_signals"] = signals
    if checks is not None:
        g["deterministic_review"]["grounding"] = checks
    # `known` ({id: record}) lets the CVSS justification check that each metric's evidence id is
    # a host tool record, not model text or a bridge post (ADR 0007 rule 7).
    schema.enrich_risk(g, known)
    g.pop("cvss_error", None)
    if llm_authority and g.get("llm_cvss_vector"):
        # The model's vector is scored by the one strict module; a vector it cannot parse is not
        # scored, and the reason is kept for the analyst (the finding itself stands).
        try:
            parsed = cvss.parse(g["llm_cvss_vector"])
        except cvss.CvssError as exc:
            g["cvss_error"] = f"model CVSS vector not scored: {exc}"
            # The model's vector is the finding's under its authority; when it does not parse
            # there is no score, not one taken from its `cvss_metrics` instead.
            g["cvss_score"] = None
            g["cvss_vector"] = None
        else:
            g["cvss_vector"] = cvss.vector(parsed)
            g["cvss_score"] = cvss.score(parsed)
    return g


def normalize(findings: List[Dict[str, Any]], binary_sha256: str = "", *,
              provenance: Optional[Dict[str, Any]] = None,
              known: Optional[Mapping[str, Mapping[str, Any]]] = None,
              grounding: Optional["_grounding.Context"] = None,
              grounding_caps: bool = True) -> List[Dict[str, Any]]:
    """Return gated + risk-scored + deduplicated COPIES of `findings` for the report/agent view."""
    work = [review(f, provenance=provenance, known=known, grounding=grounding,
                   grounding_caps=grounding_caps)
            for f in findings or []]
    return dedup.deduplicate(work, binary_sha256)
