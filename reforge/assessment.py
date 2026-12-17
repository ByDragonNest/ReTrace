"""Deterministic assessment snapshot — the data behind the Assessment dashboard.

This module answers, in one pass and without any LLM, network call or subprocess: *what do we
actually know about this target right now?* Everything here is derived from state the session
already holds (target profile, static strings/imports, attack surface, findings, evidence,
investigation log, workflow phase). Nothing is invented: a value that cannot be computed is
reported as ``None``/empty rather than guessed, and every number is traceable to the records it
was counted from.

Three ideas drive the structure:

1. **Vulnerabilities, hardening weaknesses and informational signals are not the same thing.**
   They are the report's buckets (`report_pt.report_view`: confirmed and unconfirmed
   vulnerabilities, refuted hypotheses, observations), read from the same engine view, so the
   dashboard and the report count the same findings the same way.
2. **Risk comes from demonstrated weaknesses, not from attack surface.** A binary that imports
   ``strcpy`` is not HIGH risk; a binary with a confirmed overflow is. Missing mitigations raise
   exploitability of a real bug, so they *amplify* risk but never create it on their own.
3. **Recommended next actions are observations, not suggestions.** Each one is emitted only when
   the underlying count is non-zero, and carries that count so the UI can show its basis.
"""
from typing import Any

from . import findings as fx
from . import severity as sev
from . import workflow

# Hardening/mitigation gaps: real weaknesses, but not vulnerabilities on their own.
_HARDENING_TYPES = {"hardening"}

# Review priority for a sink class, derived from its worst case if the sink turns out to be
# reachable from untrusted input. Nothing here describes behaviour ("persists", "injects") — only
# what an attacker could do with a defect at that sink.
_PRIORITY_BY_SEVERITY = {"CRITICAL": "high", "HIGH": "high", "MEDIUM": "medium", "LOW": "low",
                         "INFO": "low"}


# --------------------------------------------------------------------------------------
# finding classification
# --------------------------------------------------------------------------------------
def classify(f: dict[str, Any]) -> str:
    """``vulnerability`` | ``hardening`` | ``informational`` | ``observation`` | ``rejected``.

    ``observation`` is a lead admission kept as an observation (batch 31, A2: no evidence id and
    no CWE, `report_pt.kept_as_observation`), the SPA's class of the same name: not a finding,
    and not counted as informational either.

    The dashboard's names for the report's buckets (`report_pt.bucket_of`), so the dashboard and
    the report cannot classify a finding differently: confirmed and unconfirmed are
    ``vulnerability`` (the status counts say which), refuted is ``rejected``, and observations
    split into ``hardening`` and ``informational``. It used to be a classifier of its own over
    stored statuses, which treated an INDICATOR above INFO as informational while the report
    counted it, so the two showed different totals for the same project.

    Pass engine-reviewed findings (`report_pt.report_view`); `snapshot` does.
    """
    from .report_pt import bucket_of, kept_as_observation
    kind = bucket_of(f)
    if kind == "refuted":
        return "rejected"
    if kind == "observations":
        if kept_as_observation(f):
            return "observation"
        return ("hardening" if (f.get("vuln_type") or "").strip().lower() in _HARDENING_TYPES
                else "informational")
    return "vulnerability"


def bucket(found: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Split a finding list into the top-level buckets (`classify`), preserving order."""
    out: dict[str, list[dict[str, Any]]] = {
        "vulnerabilities": [], "hardening": [], "informational": [], "observation": [],
        "rejected": [],
    }
    for f in found or []:
        key = classify(f)
        out["vulnerabilities" if key == "vulnerability" else key].append(f)
    return out


# --------------------------------------------------------------------------------------
# risk
# --------------------------------------------------------------------------------------
#: The band when nothing examined the target's code: `report_pt.NOT_ASSESSED`, one token in
#: every surface ("Not assessed" in the SPA).
NOT_ASSESSED = "NOT_ASSESSED"
#: Why the band is not NONE when nothing examined the target's code (`report_pt.not_assessed`).
NOT_EXAMINED_BASIS = ("No code of this target was examined: no code-level tool (decompiler, "
                      "cross-references, debugger, reachability, data flow) ran and no AI model "
                      "investigated it. Only the automatic static pass read its headers, "
                      "imports and strings, so no clean result can be read from it.")


def risk(vulnerabilities: list[dict[str, Any]],
         hardening: list[dict[str, Any]],
         analyzed: bool = True, incomplete: str | None = None,
         examined: bool = True) -> dict[str, Any]:
    """Overall risk: the CONFIRMED band, and the potential band beside it as a second value.

    `band` is the highest severity among *confirmed* vulnerabilities, exactly the report's
    confirmed risk; with nothing confirmed it is ``NONE`` ("None confirmed"), whatever the
    unconfirmed candidates claim. `potential_band` is the worst potential severity if every
    unconfirmed candidate were confirmed, the report's second, labelled value. (Until W1-4 an
    unconfirmed CRITICAL showed as HIGH, "one band lower": a band nobody had demonstrated and the
    report did not print.) Missing mitigations never raise either band — they are reported as an
    amplifier so the analyst sees why an open bug would be worse here than elsewhere.

    ``analyzed=False`` (no static pass yet) yields ``UNKNOWN`` rather than ``NONE``: "we have not
    looked" and "we looked and found nothing" must not render the same. Nor must "the pass was
    stopped": `incomplete` (`session.static_stopped`, why the static pass did not complete)
    turns every ``NONE`` into ``UNKNOWN`` and says why in the basis. Nor must "only the
    static pass looked": ``examined=False`` (`report_pt.not_assessed`: no code-level tool ran
    and no model investigated) turns every ``NONE`` into ``NOT_ASSESSED`` (the report's token,
    `report_pt.NOT_ASSESSED`), with `not_assessed` set. A stopped pass reads ``UNKNOWN`` first.
    """
    if incomplete:
        out = risk(vulnerabilities, hardening, analyzed=True, examined=examined)
        note = (f"The static pass did not complete (static analysis {incomplete}), so the "
                "binary was not analysed in full and no clean result can be read from it.")
        if not vulnerabilities:
            out["basis"] = note
        else:
            out["basis"] = f"{out['basis']} {note}"
        for key in ("band", "potential_band"):
            if out[key] in ("NONE", NOT_ASSESSED):
                out[key] = "UNKNOWN"
        out["incomplete"] = True
        return out
    if analyzed and not examined:
        out = risk(vulnerabilities, hardening, analyzed=True)
        out["basis"] = (NOT_EXAMINED_BASIS if not vulnerabilities
                        else f"{out['basis']} {NOT_EXAMINED_BASIS}")
        for key in ("band", "potential_band"):
            if out[key] == "NONE":
                out[key] = NOT_ASSESSED
        out["not_assessed"] = True
        return out
    if not vulnerabilities:
        if not analyzed:
            return {"band": "UNKNOWN", "confirmed": False, "potential_band": "UNKNOWN",
                    "basis": "Static analysis has not run for this target yet.",
                    "amplifiers": _amplifiers(hardening)}
        return {"band": "NONE", "confirmed": False, "potential_band": "NONE",
                "basis": "Static analysis completed and recorded no vulnerability for this target.",
                "amplifiers": _amplifiers(hardening)}

    def band_of(f, field):
        return sev.norm_severity(f.get(field) or f.get("severity"), "INFO")

    confirmed = [f for f in vulnerabilities if fx.category(f) == "confirmed"]
    open_ = [f for f in vulnerabilities if fx.category(f) != "confirmed"]
    worst = min(vulnerabilities,
                key=lambda f: sev.severity_rank(band_of(f, "potential_severity")))
    potential = band_of(worst, "potential_severity")
    if confirmed:
        top = min(confirmed, key=lambda f: sev.severity_rank(f.get("severity")))
        band = sev.norm_severity(top.get("severity"), "INFO")
        # Not "vulnerability" + "s" (W1-10: the dashboard printed the misspelt plural).
        basis = (f"{len(confirmed)} confirmed "
                 f"{'vulnerability' if len(confirmed) == 1 else 'vulnerabilities'}; "
                 f"highest severity {band}.")
        if open_:
            basis += (f" {len(open_)} unconfirmed "
                      f"{'candidate remains' if len(open_) == 1 else 'candidates remain'}; "
                      f"if all were confirmed the risk would be {potential}.")
    else:
        top = worst
        band = "NONE"
        basis = (f"No confirmed vulnerability. {len(open_)} unconfirmed "
                 f"candidate{'' if len(open_) == 1 else 's'}; if all were confirmed the risk "
                 f"would be {potential}.")
    return {"band": band, "confirmed": bool(confirmed), "potential_band": potential,
            "basis": basis, "top_finding": top.get("title"), "amplifiers": _amplifiers(hardening)}


def _amplifiers(hardening: list[dict[str, Any]]) -> list[str]:
    """Missing mitigations, phrased as what they do to an *existing* bug."""
    out = []
    for f in hardening or []:
        title = (f.get("title") or "").strip()
        if title:
            out.append(title)
    return out[:12]


# --------------------------------------------------------------------------------------
# attack surface
# --------------------------------------------------------------------------------------
def attack_surface(session) -> dict[str, Any]:
    """Attack surface as dangerous sinks and untrusted input sources.

    This is the whole model: operations that break a program when they receive attacker-controlled
    data, and the places such data enters. There is no behavioural capability taxonomy — "does this
    binary inject / persist / keylog" is a malware-classification question ReTrace does not ask.

    Reads ``session.attack_surface`` (produced by the offline static pass) and regroups it. Returns
    empty structures — never placeholders — when static analysis has not run.
    """
    surf = getattr(session, "attack_surface", {}) or {}
    sinks = surf.get("sinks") or {}
    sources = surf.get("sources") or {}

    sink_rows = []
    for klass, apis in sinks.items():
        apis = sorted({a for a in (apis or []) if a})
        if not apis:
            continue
        meta = _sink_meta(klass)
        sink_rows.append({
            "klass": klass,
            "label": meta["label"],
            "cwe": meta["cwe"],
            "potential_severity": meta["potential_severity"],
            "priority": _PRIORITY_BY_SEVERITY.get(meta["potential_severity"], "low"),
            "why": meta["why"],
            "apis": apis,
            "count": len(apis),
        })
    sink_rows.sort(key=lambda r: (sev.severity_rank(r["potential_severity"]), -r["count"]))

    # Input sources grouped by where the untrusted data comes from, so the analyst can reason about
    # reachability ("is this sink fed by the network, or only by a config file?").
    by_origin: dict[str, list[str]] = {}
    for symbol, origin in (sources or {}).items():
        by_origin.setdefault(origin, []).append(symbol)
    source_groups = [{"origin": origin, "symbols": sorted(syms), "count": len(syms)}
                     for origin, syms in sorted(by_origin.items())]
    source_rows = [{"symbol": s, "origin": origin} for s, origin in sorted((sources or {}).items())]

    return {
        "available": bool(sink_rows or source_rows),
        "sinks": sink_rows,
        "sources": source_rows,
        "source_groups": source_groups,
        "signal_count": sum(r["count"] for r in sink_rows) + len(source_rows),
        "note": surf.get("note") or "",
    }


def _sink_meta(klass: str) -> dict[str, Any]:
    """Label, CWE, worst case and plain-language explanation for a sink class.

    Read from ``reforge.sinks`` so there is one source of truth: the UI never re-describes a sink
    class in its own words.
    """
    from .sinks import _CLASS, _PLAIN  # single source of truth, no duplication
    cwe, potential, note, _impact = _CLASS.get(klass, ("", "INFO", "", ""))
    return {"label": klass.replace("_", " "), "cwe": cwe, "potential_severity": potential,
            "note": note, "why": _PLAIN.get(klass, "")}


# --------------------------------------------------------------------------------------
# coverage
# --------------------------------------------------------------------------------------
def coverage(session, buckets: dict[str, list[dict[str, Any]]],
             phases: dict[str, Any] | None = None) -> dict[str, Any]:
    """How far the assessment has actually got — all ratios over real records.

    ``None`` where a ratio has no denominator (no findings yet), so the UI can show "—" instead of
    a misleading 0% or 100%.
    """
    reviewable = buckets["vulnerabilities"] + buckets["hardening"]
    total = len(reviewable)
    with_evidence = sum(1 for f in reviewable
                        if f.get("evidence_refs") or f.get("evidence") or f.get("evidence_source"))
    confirmed = sum(1 for f in reviewable if fx.category(f) == "confirmed")
    dynamic = sum(1 for f in reviewable
                  if fx.normalize_status(f.get("status")) == "confirmed_dynamic")

    if phases is None:
        phases = workflow.guidance(session)
    done_phases = sum(1 for p in phases["phases"] if p["done"])

    from . import runtime_plan
    # Tool calls only: a plan's record, a meta-tool row or a control event is not one.
    log = [e for e in getattr(session, "investigation_log", []) or []
           if not runtime_plan.is_record(e)]
    return {
        "findings_total": total,
        "evidence_backed": with_evidence,
        "evidence_backed_pct": _pct(with_evidence, total),
        "confirmed": confirmed,
        "confirmed_pct": _pct(confirmed, total),
        "dynamically_confirmed": dynamic,
        "dynamically_confirmed_pct": _pct(dynamic, total),
        "evidence_items": len(getattr(session, "evidence", []) or []),
        "tool_calls": len(log),
        "phases_done": done_phases,
        "phases_total": len(phases["phases"]),
        "static_done": bool(getattr(session, "static_done", False)),
        "strings": len(getattr(session, "static_strings", []) or []),
        "imports": len(getattr(session, "static_imports", []) or []),
        "artifacts": len(getattr(session, "artifacts", []) or []),
    }


def _pct(n: int, total: int) -> int | None:
    if not total:
        return None
    return int(round(100.0 * n / total))


def scope_limits(session, rv: dict[str, Any]) -> dict[str, Any]:
    """What the report states as the limits of this assessment, for the dashboard: the static
    coverage limits of the report view, and the analysis coverage (`report_pt.
    analysis_coverage`: a team's roles not run or paused, tools a team role or a single-agent
    run did not have, calls that needed the operator's approval and did not run), with the
    executive summary's sentence (`report_pt.scope_summary`, plain text). `limited` is True when
    either names a limit, None when the analysis coverage could not be read."""
    from . import report_pt as rp
    static = list(rv.get("coverage_limits") or [])
    try:
        cov = rp.analysis_coverage(session)
        summary = rp.scope_summary(cov)
    except Exception:  # noqa: BLE001 - the dashboard still loads, and says the limits are unknown
        return {"limited": None, "summary": "unavailable: the analysis coverage could not be "
                                            "read", "static_coverage": static,
                "servers_not_available": [], "servers_disabled": [],
                "availability_unrecorded": None, "runtime_checks_not_run": None,
                "approvals_not_run": [], "analysis_coverage": None}
    gated = cov.get("approvals_not_run") or []
    return {
        "limited": bool(summary or static),
        "summary": summary,
        "static_coverage": static,
        "servers_not_available": sorted(
            {s["server"] for s in cov.get("servers_not_connected") or []}
            | {s["server"] for s in cov.get("single_servers_not_connected") or []}),
        "availability_unrecorded": bool(cov.get("single_runs_unrecorded")
                                        or cov.get("delegations_without_server_record")),
        # Informational: disabled for single-agent runs (an operator's or platform's choice).
        "servers_disabled": [s["server"] for s in cov.get("single_servers_disabled") or []],
        "runtime_checks_not_run": sum(sum(r[k] for k, _w in rp.APPROVAL_OUTCOMES)
                                      for r in gated if r.get("runs_target")),
        "approvals_not_run": gated,
        "analysis_coverage": cov,
    }


# --------------------------------------------------------------------------------------
# recommended next actions
# --------------------------------------------------------------------------------------
def next_actions(session, buckets: dict[str, list[dict[str, Any]]],
                 surface: dict[str, Any], cov: dict[str, Any],
                 not_assessed: bool = False) -> list[dict[str, Any]]:
    """Context-aware next steps, each backed by a count taken from real project state.

    An action is emitted only when its trigger condition holds, so an empty list is a valid and
    honest result (it means there is nothing obvious left to do). ``view`` tells the UI where to
    send the analyst; ``prompt`` is an optional agent instruction, present only where asking the
    agent is genuinely the next step.
    """
    out: list[dict[str, Any]] = []

    def add(key, title, detail, priority, view, count=None, prompt=None):
        out.append({"key": key, "title": title, "detail": detail, "priority": priority,
                    "view": view, "count": count, "prompt": prompt})

    if not getattr(session, "target_path", None):
        add("load_target", "Load a target binary",
            "An assessment starts from an executable. Upload one or point ReTrace at a local path; "
            "offline static triage runs immediately.", "p0", "projects")
        return out

    if not getattr(session, "static_done", False):
        add("run_static", "Run static triage",
            "The target is set but the offline static pass has not completed. It produces hashes, "
            "sections, entropy, imports, mitigations and the attack surface with no LLM required.",
            "p0", "assessment")
        return out

    stopped = getattr(session, "static_stopped", None)
    if stopped:
        add("static_incomplete", "Static triage did not complete",
            f"Static analysis {stopped}. Its empty result is not a clean one: analyse the binary "
            "in Ghidra, or raise the limit (static_analysis_timeout_s, "
            "static_analysis_max_memory_mb) and set the target again.", "p0", "assessment")

    if not_assessed:
        n = sum(s["count"] for s in surface.get("sinks", []))
        add("examine_code", "No code has been examined yet",
            "Only the automatic static pass has read this target (headers, imports, strings), "
            "so its risk is not assessed. Decompile and trace the dangerous sinks with Ghidra, "
            "run the agent with a model, or attach a debugger before reading the result as "
            "clean.", "p0", "assessment", n or None)

    tentative_high = [f for f in buckets["vulnerabilities"]
                      if fx.category(f) == "tentative"
                      and sev.severity_rank(f.get("severity")) <= sev.severity_rank("HIGH")]
    if tentative_high:
        add("validate_high", f"Validate {len(tentative_high)} high-severity candidate"
                             f"{'' if len(tentative_high) == 1 else 's'}",
            "These are claimed HIGH or CRITICAL but have no confirming evidence. They set the "
            "potential risk and are not in the confirmed risk until proven, so they are the "
            "highest-value thing to settle next.",
            "p0", "findings", len(tentative_high))

    no_evidence = [f for f in buckets["vulnerabilities"]
                   if not (f.get("evidence_refs") or f.get("evidence") or f.get("evidence_source"))]
    if no_evidence:
        add("weak_evidence", f"Attach evidence to {len(no_evidence)} finding"
                             f"{'' if len(no_evidence) == 1 else 's'}",
            "A finding with no linked evidence cannot be defended in a report. Collect the call "
            "site, decompiled snippet or runtime observation that supports it.",
            "p1", "findings", len(no_evidence))

    high_sinks = [s for s in surface.get("sinks", [])
                  if sev.severity_rank(s["potential_severity"]) <= sev.severity_rank("HIGH")]
    if high_sinks and not buckets["vulnerabilities"]:
        total_apis = sum(s["count"] for s in high_sinks)
        add("trace_sinks", f"Trace {total_apis} dangerous sink"
                           f"{'' if total_apis == 1 else 's'} to an input source",
            "The attack surface contains sinks whose worst case is HIGH or CRITICAL, but no "
            "source→sink path has been demonstrated yet. Decompile the callers and follow each "
            "argument back to untrusted input.",
            "p1", "assessment", total_apis,
            prompt="Trace the dangerous sinks in the attack surface back to an untrusted input "
                   "source. For each one, locate the call site with Ghidra xrefs, decompile the "
                   "caller, and record a finding only once a source→sink path is demonstrated.")

    if surface.get("sources") and not cov["dynamically_confirmed"] and buckets["vulnerabilities"]:
        add("dynamic_confirm", "Confirm findings dynamically",
            "Untrusted input sources are present and there are open candidates, but nothing has "
            "been observed at runtime. Dynamic confirmation is what promotes a finding to "
            "CONFIRMED — and it requires your approval for every state-changing action.",
            "p1", "playbooks")

    if not cov["artifacts"]:
        add("add_artifacts", "Add runtime artifacts",
            "Procmon traces, PCAPs and crash dumps let the offline heuristic engine corroborate "
            "static leads without running the sample from ReTrace.",
            "p2", "artifacts")

    if (buckets["vulnerabilities"] or buckets["hardening"]) and not getattr(session, "report_generated", False):
        add("generate_report", "Generate the assessment report",
            "A complete deterministic report can be produced from the current findings at any "
            "time — it does not need an LLM and it marks the current state of the assessment.",
            "p2", "reports")

    out.sort(key=lambda a: a["priority"])
    return out


# --------------------------------------------------------------------------------------
# recent activity
# --------------------------------------------------------------------------------------
def activity(session, limit: int = 12) -> list[dict[str, Any]]:
    """Most recent investigation events, newest first. Tool calls only — the factual record."""
    from . import runtime_plan
    # A runtime plan's record is not a tool call (`runtime_plan.is_record`).
    log = [e for e in getattr(session, "investigation_log", []) or []
           if not runtime_plan.is_record(e)]
    rows = []
    for entry in reversed(log[-limit:]):
        rows.append({
            "ts": entry.get("ts"),
            "tool": entry.get("tool"),
            "ok": not entry.get("is_error"),
            "approved": entry.get("approved"),
            # A rule stopped it before anyone was asked (`static_mode`, `denial_limit`).
            "refused": entry.get("refused") or "",
            "preview": (entry.get("result_preview") or "")[:160],
        })
    return rows


def _examination(session) -> dict[str, Any] | None:
    """`report_pt.examination_data`; None when it cannot be read."""
    from . import report_pt as rp
    try:
        return rp.examination_data(session)
    except Exception:  # noqa: BLE001 - the dashboard still loads; the field says unknown
        return None


# --------------------------------------------------------------------------------------
# the snapshot
# --------------------------------------------------------------------------------------
def snapshot(session) -> dict[str, Any]:
    """The full deterministic assessment state for one project.

    Findings are read through the report's view (`report_pt.report_view`): the same engine
    review, deduplication and buckets the report uses, so the dashboard cannot show more
    confirmed findings, or a different total, than the report for the same project. Counting
    stored statuses did: under LLM authority a capped or contested status and the report-time
    merges were invisible here.
    """
    from .report_pt import report_view
    rv = report_view(session)
    buckets: dict[str, list[dict[str, Any]]] = {
        "vulnerabilities": rv["confirmed"] + rv["unconfirmed"],
        "hardening": [f for f in rv["observations"] if classify(f) == "hardening"],
        "informational": [f for f in rv["observations"] if classify(f) == "informational"],
        "observation": [f for f in rv["observations"] if classify(f) == "observation"],
        "rejected": list(rv["refuted"]),
    }
    surface = attack_surface(session)
    # The workflow and the readiness list are judged on the same report view (W3-4).
    from . import readiness as _readiness
    # The analysis coverage is read once, for the scope panel and the readiness advice.
    limits = scope_limits(session, rv)
    # The call-site ledger (batch 22), read once for the readiness list and the counts below.
    from .report_pt import dispute_roles, ledger_data
    ledger = ledger_data(session)
    ready = _readiness.compute(session, rv, coverage=limits["analysis_coverage"], ledger=ledger)
    phases = workflow.guidance(session, rv, ready["counts"]["blocking"])
    cov = coverage(session, buckets, phases)

    profile = dict(getattr(session, "target_profile", None) or {})
    profile["loaded"] = bool(getattr(session, "target_path", None))
    profile["path"] = getattr(session, "target_path", None)
    # The application's name, as the report cover prints it (W3-4): an upload's original name,
    # else the file name. `file` stays the stored name, for traceability.
    from .report_pt import _stored_target_name
    profile["name"] = _stored_target_name(session) or profile.get("file")

    posture = risk(buckets["vulnerabilities"], buckets["hardening"],
                   analyzed=bool(getattr(session, "static_done", False)),
                   incomplete=getattr(session, "static_stopped", None),
                   examined=not rv.get("not_assessed"))
    # The report's two values. `band` IS the report's confirmed band (owner decision, W1-4
    # review): NONE with nothing confirmed, UNKNOWN before any analysis and while the static
    # pass is incomplete (the report then states the stopped pass as a coverage limit), and
    # while nothing examined the code (NOT_ASSESSED, the report's token). One token per
    # snapshot: where the dashboard reads UNKNOWN (no pass yet, or a stopped one), the report's
    # NONE or NOT_ASSESSED is shown as UNKNOWN too.
    for key, rv_key in (("confirmed_band", "confirmed"), ("potential_band", "potential")):
        value = rv["risk"][rv_key]
        if posture["band"] == "UNKNOWN" and value in ("NONE", NOT_ASSESSED):
            value = "UNKNOWN"
        posture[key] = value
    return {
        "target": profile,
        "risk": posture,
        "counts": {
            "vulnerabilities": len(buckets["vulnerabilities"]),
            "hardening": len(buckets["hardening"]),
            "informational": len(buckets["informational"]),
            "rejected": len(buckets["rejected"]),
            "severity": dict(rv["severity"]["total"]),
            "status": {"confirmed": rv["counts"]["confirmed"],
                       "tentative": rv["counts"]["unconfirmed"],
                       "observation": 0, "rejected": 0},
            # The report's bucket names, beside the dashboard's older ones.
            "confirmed": rv["counts"]["confirmed"],
            "unconfirmed": rv["counts"]["unconfirmed"],
            "refuted": rv["counts"]["refuted"],
            "observations": rv["counts"]["observations"],
            "engine_disagreements": len(rv["disagreements"]),
            "model_disputes": len(rv["disputes"]),
            # Of those, the ones another AI role raised on a finding it does not own (A2).
            "model_disputes_by_role": sum(1 for f in rv["disputes"] if dispute_roles(f)),
            # Leads recorded with no evidence id and no CWE, kept as observations (A2): the
            # `observation` class (`classify`, the SPA's), among the report's `observations`,
            # never in `vulnerabilities`, `informational` or `severity`.
            "kept_as_observation": len(buckets["observation"]),
            # Analyzer results waiting for review (`session.leads`): under LLM-first the static
            # pass writes leads, not findings, so "no findings" is not "nothing found".
            "leads": len([x for x in getattr(session, "leads", None) or []
                          if isinstance(x, dict)]),
        },
        "attack_surface": surface,
        "coverage": cov,
        "scope_limits": limits,
        "workflow": phases,
        # What blocks delivery, counted as the Reports view counts it (`readiness.summary`).
        "readiness": _readiness.summary(ready),
        # The call-site outcomes (Appendix D of the report), as counts: None when this build
        # has no ledger, {"error": true} when it could not be read. `block` is the project's
        # runtime block in the ledger's fixed words, `model_settled` the HIGH or CRITICAL
        # entries the AI model alone settled.
        "call_sites": (None if ledger is None else {"error": True} if ledger.get("error")
                       else {**ledger["summary"], "block": ledger.get("block") or "",
                             "model_settled": len(ledger.get("model_settled") or [])}),
        "next_actions": next_actions(session, buckets, surface, cov,
                                     not_assessed=bool(rv.get("not_assessed"))),
        # What the assessment examined (`report_pt.examination`): the report's "What was
        # examined" section, as data.
        "examination": _examination(session),
        "activity": activity(session),
    }
