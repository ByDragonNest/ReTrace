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

* CONFIRMED_DYNAMIC needs a cited runtime-tool record produced by the ReTrace host, and not one
  that ran another program by the SHA-256 its server verified (`intake.identity_bound`);
* a call site is taken from `location`, not from anywhere in the prose;
* source->sink, reachability and an absent control written by the author (a `source_to_sink`
  dict, or prose such as "no validation") are kept for display but never promote, so the engine
  does not reach CONFIRMED_STATIC on an untrusted author's own words (deriving source->sink from
  evidence records is not done yet: W2-9 added the grounded review of the facts, not that);
* nothing promotes on `evidence_source`, a declared status, or a bundle the candidate supplied;
* the strcpy/memcpy anti-FP rule is lifted only when every copy word it fired on has a cited
  host x64dbg stop bound to the claimed call site (`grounding.bind_runtime_callsite`, batch 19);
  a lifted finding is PROBABLE at most (`LIFT_CEILING`): the stop proves the copy was reached
  from that call site, not that it overflowed.

`provenance=None` means a trusted deterministic origin, whose inference is unchanged.
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from . import antifp, cvss, dedup, evidence_gate, schema
from . import grounding as _grounding
from . import rejection as _rejection
from . import status as st

# `@` used to count as a precise location on its own, so "parse_packet @ main" was a call site.
_PRECISE_LOC = re.compile(r"0x[0-9a-f]+|\bfun_[0-9a-f]+|\bsub_[0-9a-f]+", re.I)
#: A precise location that is the pattern's own code, not a call: the IOCTL lead's dispatch
#: compare (`winsurface.ioctl_findings`: evidence_type "dispatch compare", location "IOCTL
#: dispatch compare at RVA ..."). It is labelled `code_site`, which has `call_site`'s ceiling.
_CODE_SITE = re.compile(r"\bdispatch compare\b", re.I)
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
#: Fixed wording (batch 18, P1-1): every cited host runtime record ran another program, by the
#: SHA-256 its server verified (`intake.identity_bound`). Followed by the records' ids.
OTHER_IMAGE_RUNTIME = ("every cited host runtime record ran another program: neither the image "
                       "the tool verified nor a module it lists as loaded has the target's "
                       "SHA-256")
_EVIDENCE_ID = re.compile(r"E-\d{1,8}")
NO_S2S_EVIDENCE = ("source->sink written by the finding's author, not derived from evidence "
                   "(kept for display; does not promote)")


def no_runtime_reason(provenance: Mapping[str, Any] | None) -> str:
    """Why a dynamic confirmation has no runtime proof: OTHER_IMAGE_RUNTIME with the ids of the
    records that ran another program (ids ReTrace assigned, at most five), or NO_HOST_RUNTIME."""
    other = [str(r) for r in (provenance or {}).get("other_image_refs") or []
             if _EVIDENCE_ID.fullmatch(str(r))]
    if not other or (provenance or {}).get("host_runtime"):
        return NO_HOST_RUNTIME
    more = f" and {len(other) - 5} more" if len(other) > 5 else ""
    return f"{OTHER_IMAGE_RUNTIME} ({', '.join(other[:5])}{more})"


def _text(f: dict[str, Any]) -> str:
    ev = f.get("evidence")
    ev = " ".join(str(x) for x in ev) if isinstance(ev, (list, tuple)) else str(ev or "")
    return " ".join([ev, str(f.get("description") or ""), str(f.get("evidence_source") or ""),
                     str(f.get("evidence_type") or "")]).lower()


def infer_bundle(f: dict[str, Any], *, provenance: dict[str, Any] | None = None
                 ) -> dict[str, Any]:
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
    bundle: dict[str, Any] = {}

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
    # Re-derived after a merge, the IOCTL lead's compare keeps its own name. Only the label
    # changes (same ceiling, same untrusted bounding in `bound`), so the fields it is read from
    # need no trust: an author naming a call a "dispatch compare" gains nothing.
    code_site = call_site and bool(_CODE_SITE.search(
        f"{f.get('evidence_type') or ''} {loc}"))
    fingerprints = f.get("fingerprints") if trusted else None
    if isinstance(fingerprints, (list, tuple)) and len(fingerprints) >= 2:
        bundle["independent_fingerprints"] = len(fingerprints)

    # Prose hints ("source-to-sink", "no validation") are the author's own words. Only a trusted
    # analyzer's prose may promote; for llm/human authors they can still lower (isolated_only).
    s2s_hint = trusted and bool(_S2S_HINT.search(text))
    control_absent = trusted and bool(_CONTROL_ABSENT.search(text))
    isolated = bool(_ISOLATED.search(text)) and not call_site and not s2s_hint

    # A declared static confirmation is honoured only if the evidence actually supports a full
    # source->sink with an absent control; otherwise it is capped downstream. (A trusted
    # analyzer's declared chain is taken as reaching a call even from a code site: unchanged.)
    if declared == st.CONFIRMED_STATIC and call_site and s2s_hint and control_absent:
        return {"source": True, "sink": True, "call_site": True, "reachable": True,
                "dataflow_complete": True, "control_absent": True}

    if code_site:
        bundle["code_site"] = True
    elif call_site:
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


def bound(bundle: dict[str, Any], provenance: dict[str, Any] | None, location: str = ""
          ) -> tuple[dict[str, Any], list[str]]:
    """Keep only what the cited evidence records support. Returns (bundle, why).

    `provenance` is `{"tool_evidence": bool, "host_runtime": bool}` (see `intake.provenance`);
    None means a trusted origin and leaves the bundle alone. For an untrusted author the bundle is
    an allow-list: the keys that can only lower the ceiling, `call_site` and `code_site` when
    `location` itself names an address, and `runtime_observed` when a cited host runtime record
    backs it. Everything else (source/sink, reachability, dataflow, absent control,
    fingerprints, anti-FP corroboration flags) is an assertion, whether it came from the
    candidate, a model-written `source_to_sink` or a bundle stored before ADR 0007.
    """
    if provenance is None:
        return bundle, []
    src = dict(bundle or {})
    out = {k: v for k, v in src.items() if k in NON_PROMOTING_KEYS}
    why: list[str] = []
    if _PRECISE_LOC.search(location or ""):
        for key in ("call_site", "code_site"):
            if src.get(key):
                out[key] = src[key]
    if src.get("runtime_observed"):
        if provenance.get("host_runtime"):
            out["runtime_observed"] = True
        else:
            why.append(no_runtime_reason(provenance))
    if any(src.get(k) for k in ("source", "sink", "reachable", "dataflow_complete",
                                "control_absent")):
        why.append(NO_S2S_EVIDENCE)
    if src.get("independent_fingerprints"):
        why.append(NO_TOOL_EVIDENCE if not provenance.get("tool_evidence")
                   else "fingerprints asserted by the finding's author do not count")
    return out, why


def is_rejection(f: Mapping[str, Any]) -> bool:
    """Whether `f` is a rejected finding: its status, its declared status or its review's.

    A rejection the engine holds open (`rejection.FIELD`, batch 21) is not: its status is the
    engine's HYPOTHESIS and the engine disagrees with the rejection, which every reader of
    `disagrees` shows (the lead's project_status, findings_review, the report, readiness)."""
    if isinstance(f.get(_rejection.FIELD), Mapping):
        return False
    dr = f.get("deterministic_review")
    dr = dr if isinstance(dr, Mapping) else {}
    return any(v not in (None, "") and st.normalize(v) == st.REJECTED
               for v in (f.get("status"), f.get("declared_status"), dr.get("status")))


def disagrees(f: Mapping[str, Any]) -> bool:
    """Whether the engine review carried by `f` (stored or viewed) disagrees with its status.

    Every reader of a stored review asks this, not `agrees` directly: a rejection never
    disagrees (`review`), and a REJECTED finding stored with `agrees: False` before that rule
    (admission does not recompute a stored record) is read as agreeing too.
    """
    dr = f.get("deterministic_review")
    if not isinstance(dr, Mapping) or dr.get("agrees") is not False:
        return False
    return not is_rejection(f)


def _antifp_lift(g: dict[str, Any], provenance: Mapping[str, Any] | None,
                 known: Mapping[str, Mapping[str, Any]] | None,
                 grounding: _grounding.Context | None) -> dict[str, Any]:
    """Whether the strcpy/memcpy anti-FP rule is lifted for this finding (batch 19, P1-2).

    Only for an untrusted author (`provenance` set) whose cited records include a host runtime
    record, with a grounding Context, when the rule would fire: then the cited host x64dbg stop
    on the sink the rule fired on must be bound to the claimed call site
    (`grounding.bind_runtime_callsite`). Returns {} when there is nothing to say, else
    {"rule", "lifted", "detail", "reason"}: `detail` says what bound it or why it was not bound
    (fixed wording, numbers ReTrace formatted, `E-` ids, target names quoted), `reason` the
    fixed-wording line added to the review's reasons.

    EVERY word the rule fired on (strcpy, strcat, memcpy, sprintf in the finding's text) needs
    its own bound stop: a stop on memcpy says nothing about the strcpy the same finding also
    names (batch 19 fix round). And a binding proves the call site and that it was reached, not
    that the copy overflowed: `review` caps a lifted finding at PROBABLE (LIFT_CEILING)."""
    if provenance is None or grounding is None or not provenance.get("host_runtime"):
        return {}
    words = antifp.would_fire(g, antifp.LIFTABLE)
    if not words:
        return {}
    refs = provenance.get("host_runtime_refs") or ()
    bound: list[Any] = []
    whys: list[str] = []
    missing: list[str] = []
    for word in sorted(words):
        binding, why_not = _grounding.bind_runtime_callsite(g, known or {}, grounding, {word},
                                                            refs)
        if binding is not None:
            bound.append(binding)
        elif why_not:
            whys.append(why_not)
        else:
            missing.append(word)
    if not bound and not whys:
        return {}                     # no cited host stop on any of the words: nothing to say
    if whys or missing:
        detail = whys[0] if whys else (
            f"not bound: the finding also names {', '.join(missing)}, and no cited host stop "
            f"on {'it' if len(missing) == 1 else 'them'} is bound to its call site (a stop on "
            f"{', '.join(b.sink for b in bound)} binds only that copy)")
        return {"rule": antifp.LIFTABLE, "lifted": False, "detail": detail, "reason": ""}
    return {"rule": antifp.LIFTABLE, "lifted": True,
            "detail": "; ".join(b.detail() for b in bound),
            "reason": "; ".join(b.reason() for b in bound)}


#: The highest status a lifted finding reaches on the lift alone (batch 19 fix round): a stop
#: bound to the call site proves the call site and that it was reached with these arguments,
#: not that the copy overflowed (a memcpy of 16 bytes into a 64-byte buffer binds just as well).
LIFT_CEILING = st.PROBABLE
LIFT_CAPPED = ("anti-FP lift: at most PROBABLE; the bound stop shows the copy was reached from "
               "this call site, not that it overflowed (no bound fault in the claimed function)")


def review(f: dict[str, Any], *, provenance: dict[str, Any] | None = None,
           known: Mapping[str, Mapping[str, Any]] | None = None,
           grounding: _grounding.Context | None = None,
           grounding_caps: bool = True, hold_rejections: bool = False) -> dict[str, Any]:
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
    grounding checks. Under deterministic authority `agrees` is always True: the stored status
    is the review.

    A REJECTED declaration always agrees, in both modes. To object to a rejection the engine
    would need a positive signal that the bug is real, and it has none to offer: a model's or an
    analyst's bundle is bounded (`bound`) to keys that can only place a lead (a call site read
    from `location`, a string in context) or that the author asserted (a runtime observation
    inferred from its own words), never a source->sink, fingerprints or an anti-FP observation;
    and no trusted origin emits REJECTED (no analyzer rejects; an analyst's write is untrusted).
    Comparing the rejection with the evidence ceiling, as before, made every precisely located
    rejection a "disagreement" because of the location's syntax alone. Revisit this when
    ReTrace derives source->sink from evidence records: a derived chain would be such a signal.

    Two such signals exist since batch 21 (`engine.rejection`), checked only with
    `hold_rejections` (a model's rejection no analyst has decided: admission and the report view
    pass it): the rejection says its import or sink is not called and a Ghidra record the host
    produced in this project shows a call to it, or its own `missing_validation_steps` still ask
    about its subject. Then the rejection is HELD, in both authority modes: the status is
    HYPOTHESIS, `agrees` is False, the reason leads `reasons` and the status note, and the record
    carries `rejection.FIELD`, so the rejection is not the final word until an analyst rejects or
    accepts the finding. A stored held record (its status HYPOTHESIS, its declared status
    REJECTED, the marker set) is reviewed again as the rejection it is.
    """
    g = dict(f)
    stored_hold = isinstance(g.pop(_rejection.FIELD, None), Mapping)
    if (hold_rejections and stored_hold
            and st.normalize(g.get("declared_status")) == st.REJECTED):
        g["status"] = st.REJECTED
    declared = st.normalize(g.get("status"))
    g["declared_status"] = declared
    checks: list[dict[str, Any]] | None = None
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
            why.append(no_runtime_reason(provenance))
        why = list(dict.fromkeys(why))
    # The strcpy/memcpy rule is lifted for THIS finding only when a cited host runtime stop on
    # the sink is bound to the call site it claims, resolved in the image (batch 19, P1-2;
    # `grounding.bind_runtime_callsite`). `runtime_relevant` (advice) is not enough: it ties a
    # record to the claim by values the model chooses (the location, the cited ids).
    lift = _antifp_lift(g, provenance, known, grounding)
    antifp.apply_rules(g, lifted=[antifp.LIFTABLE] if lift.get("lifted") else ())
    st.apply(g, declared)
    if lift.get("lifted"):
        why.append(lift["reason"])
        if st.rank(g.get("status_ceiling")) > st.rank(LIFT_CEILING):
            g["status_ceiling"] = LIFT_CEILING
        if g["status"] != st.REJECTED and st.rank(g["status"]) > st.rank(LIFT_CEILING):
            g["status"] = LIFT_CEILING
            g["status_capped"] = True
            why.append(LIFT_CAPPED)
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
    if llm_authority:
        # LLM-first (settings.finding_authority = "llm"): the deterministic verdict is kept
        # as advice for the analyst and the report, and the model's declared status stands.
        if declared == st.REJECTED:
            # No positive signal against a rejection exists (see the docstring); a failed
            # grounding check on a rejected finding supports the rejection.
            agrees = True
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
    applied = not llm_authority
    held = (_rejection.objection(g, known, context=grounding)
            if hold_rejections and declared == st.REJECTED and not dedup.decision_of(g)
            else None)
    if held:
        # The rejection is not the final word (batch 21): the engine holds it open, in both
        # authority modes, until an analyst decides.
        engine_status = _rejection.HELD
        g["status"] = engine_status
        g["status_capped"] = True
        if st.rank(g.get("status_ceiling")) < st.rank(engine_status) \
                or g.get("status_ceiling") == st.REJECTED:
            g["status_ceiling"] = engine_status
        # The reason with the evidence ids first, then the hold's fixed one-line name (batch
        # 22), which survives the agent's 160-character cut of each reason, so the lead's and
        # the agent's text can say the engine holds it and why in one line.
        g["status_reasons"] = [held["reason"], held["name"]] + [
            r for r in g.get("status_reasons") or [] if r != "explicitly rejected"]
        g["status_capped_note"] = _rejection.note(held, engine_status)
        g[_rejection.FIELD] = {k: held[k] for k in ("kind", "name", "reason", "detail", "refs")}
        agrees = False
        applied = True
    g["deterministic_review"] = {
        "status": engine_status, "ceiling": g.get("status_ceiling"),
        "agrees": agrees, "applied": applied,
        "reasons": list(g.get("status_reasons") or []),
    }
    if held:
        g["deterministic_review"]["rejection_held"] = dict(g[_rejection.FIELD])
    if checks is not None:
        g["deterministic_review"]["grounding"] = checks
    if lift:
        g["deterministic_review"]["antifp_lift"] = {
            k: lift[k] for k in ("rule", "lifted", "detail")}
    # `known` ({id: record}) lets the CVSS justification check that each metric's evidence id is
    # a host tool record, not model text or a bridge post (ADR 0007 rule 7).
    schema.enrich_risk(g, known)
    g.pop("cvss_error", None)
    if llm_authority and g.get("llm_cvss_vector"):
        # The model's vector is scored by the one strict module; a vector it cannot parse is not
        # scored, and the reason is kept for the analyst (the finding itself stands).
        from .. import knowledge as _kb
        try:
            parsed = cvss.parse(g["llm_cvss_vector"])
        except cvss.CvssError as exc:
            g["cvss_error"] = f"model CVSS vector not scored: {exc}"
            # The model's vector is the finding's under its authority; when it does not parse
            # there is no score, not one taken from its `cvss_metrics` instead.
            g["cvss_score"] = None
            g["cvss_vector"] = None
            return g
        starting_point = _kb.unscored_starting_point(g, g["llm_cvss_vector"])
        if starting_point:
            # The vector is the class guidance `exploitability` offered, copied without a
            # rationale for every metric: ReTrace's suggestion, not the model's assessment of
            # the evidence, so it is not the finding's score (ADR 0007 rule 7, W4-1).
            g["cvss_error"] = (f"{_kb.STARTING_POINT_UNSCORED} ({starting_point}): give a "
                               "cvss_rationale for each of the eight metrics")
            g["cvss_score"] = None
            g["cvss_vector"] = None
        else:
            g["cvss_vector"] = cvss.vector(parsed)
            g["cvss_score"] = cvss.score(parsed)
    return g


def normalize(findings: list[dict[str, Any]], binary_sha256: str = "", *,
              provenance: dict[str, Any] | None = None,
              known: Mapping[str, Mapping[str, Any]] | None = None,
              grounding: _grounding.Context | None = None,
              grounding_caps: bool = True,
              hold_rejections: bool = False) -> list[dict[str, Any]]:
    """Return gated + risk-scored + deduplicated COPIES of `findings` for the report/agent view."""
    work = [review(f, provenance=provenance, known=known, grounding=grounding,
                   grounding_caps=grounding_caps, hold_rejections=hold_rejections)
            for f in findings or []]
    return dedup.deduplicate(work, binary_sha256)
