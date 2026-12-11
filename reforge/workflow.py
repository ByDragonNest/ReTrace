"""Structured reverse-engineering workflow (Phase 2.2).

Eight ordered phases, each with an objective, recommended tools, completion criteria and next-step
suggestions. Completion is judged **deterministically** from the session state (findings, evidence,
static baseline) — not by the LLM. The current phase is the first not-yet-complete phase, unless the
analyst pins one manually (session.phase). This guides the agent and is shown in the UI.
"""
from typing import Any, Dict, List, Optional


_SINK_TYPES = {"mem_copy", "format", "unbounded", "exec", "load", "alloc_int", "file"}


#: Tools whose run means the components were inventoried. `libs__fingerprint_libraries` and
#: `floss__floss_obfuscated_strings` belong to servers removed in W1-9: projects stored before that
#: can still name them in their logs. `sbom__check_sbom_setup` only checks the tooling: not here.
_INVENTORY_TOOLS = ("detect_components", "generate_sbom", "fingerprint_libraries",
                    "floss_obfuscated_strings")


def s_components(ev_sources, tool_names) -> bool:
    """A component inventory was run (see _INVENTORY_TOOLS)."""
    return bool(ev_sources & {"floss"}) or any(t in tool_names for t in _INVENTORY_TOOLS)


#: Finding types that are context, not vulnerability candidates, for `n_vuln`.
_NOT_VULN_TYPES = (None, "hardening", "third_party_component", "dll_search_order")


def snapshot(session, rv: Optional[Dict[str, Any]] = None,
             blocking: Optional[int] = None) -> Dict[str, Any]:
    """The facts the phases are judged on. The judgements about findings (candidates, confirmed,
    still to settle) are read from the report view (`report_pt.report_view`) and the readiness
    list built on it, not from stored statuses (W3-4, R1-22): under deterministic authority a
    model's CONFIRMED stored under LLM authority is a lead in the report, and used to complete
    the exploitability phase anyway.

    `rv` (and `blocking`, the readiness count on it) when the caller already holds them (the
    assessment); otherwise the memoised view (`readiness.view`), because this runs several times
    per agent step and on every tool search: the view is rebuilt only when a finding, a
    decision, the evidence, the authority or the target changed. The readiness count is read
    only when a report exists, the one phase that needs it."""
    F = getattr(session, "findings", []) or []
    from . import readiness as _readiness
    from .engine import intake as _intake
    memoised = rv is None
    if memoised:
        rv = _readiness.view(session)
    report_generated = bool(getattr(session, "report_generated", False))
    if blocking is None:
        # 0 before a report exists: only the validation phase reads it, and it waits for one.
        blocking = (_readiness.blocking_count(session, None if memoised else rv)
                    if report_generated else 0)
    E = getattr(session, "evidence", []) or []
    ev_sources = {(e.get("source") or "").lower() for e in E}
    ev_tools = " ".join((e.get("tool_name") or "") + " " + (e.get("summary") or "") for e in E).lower()
    # Dynamic work is what ReTrace observed (ADR 0007): never pasted output, and in a static
    # project not what an external harness posted either, since that project runs nothing
    # (W2-16 R1/R5).
    from . import execution as _execution
    static = _execution.normalise_mode(getattr(session, "mode", "auto")) == _execution.STATIC_MODE

    def _observed(rec) -> bool:
        if rec.get("pasted"):
            return False
        return not (static and rec.get("produced_by") == "bridge")

    dyn_sources = {(e.get("source") or "").lower() for e in E if _observed(e)}
    # Not vulnerability candidates: mitigation gaps, component inventory and the load-surface
    # lead (`dll_search_order`, attack surface until the directory's ACL is checked).
    vuln = [f for f in F if f.get("vuln_type") not in _NOT_VULN_TYPES]
    # Only calls that ran: a refused call (`refused`, e.g. a static project's) or one the
    # operator denied (`approved is False`) did no work, and a refused x64dbg__DebugRun must not
    # mark the dynamic phase done (W2-16).
    log = [e for e in (getattr(session, "investigation_log", []) or [])
           if not e.get("refused") and e.get("approved") is not False]
    tool_names = " ".join((e.get("tool") or "") for e in log).lower()
    dyn_tool_names = " ".join((e.get("tool") or "") for e in log if _observed(e)).lower()
    # "Real work" = the agent actually ran tools or the user investigated, not just the auto static baseline.
    any_tool_run = len(log) > 0
    # Findings authored by the LLM/investigation (not the automatic static baseline).
    investigated_findings = [f for f in F if (f.get("evidence_source") or "").lower() not in ("static_analysis", "")
                             or f.get("status") in ("CONFIRMED", "confirmed_dynamic", "confirmed_static", "REJECTED")]
    return {
        "target_loaded": bool(getattr(session, "target_path", None)),
        "static_done": bool(getattr(session, "static_done", False)),
        "any_tool_run": any_tool_run,
        "has_libs": any(f.get("vuln_type") == "third_party_component" for f in F),
        "classified": s_components(ev_sources, tool_names) or any(f.get("vuln_type") == "third_party_component" for f in F),
        "imports_reviewed": "import" in tool_names or "import" in ev_tools,
        "attack_surface": "attack_surface" in ev_tools or "attack_surface" in tool_names
                          or any(f.get("vuln_type") in _SINK_TYPES for f in investigated_findings),
        # The report's buckets: confirmed vulnerabilities and unconfirmed leads (hardening and
        # informational items are observations there).
        "vuln_candidates": list(rv.get("confirmed") or []) + list(rv.get("unconfirmed") or []),
        "confirmed": list(rv.get("confirmed") or []),
        "dynamic_evidence": bool(dyn_sources & {"x64dbg", "dynamic_analysis", "procmon"})
                            or any(s in dyn_tool_names for s in ("x64dbg", "procmon")),
        # Leads no analyst has decided (readiness `unjudged`).
        "tentative": [f for f in rv.get("unconfirmed") or [] if not _intake.decided(f)],
        # Report entries that block delivery (`readiness.compute`): the validation phase is done
        # when the report exists and nothing blocks it, the count the Reports view shows. 0
        # while no report exists.
        "blocking": blocking,
        "report_generated": report_generated,
        "n_vuln": len(vuln),
    }


# Each phase: key, title, objective, tools (search queries / tool hints), evidence, next_steps,
# and `done(s)` predicate over the snapshot.
PHASES: List[Dict[str, Any]] = [
    {"key": "triage", "title": "Triage",
     "objective": "Identify format, architecture, hashes, entropy and set the static baseline.",
     "tools": ["automatic static analysis", "file/headers"],
     "evidence": "Target profile (format/arch/hashes).",
     "next_steps": ["Set the target binary to start static analysis."],
     "done": lambda s: s["static_done"] and s["any_tool_run"]},
    {"key": "classification", "title": "Classification",
     "objective": "Estimate language/compiler, packing, and the included third-party libraries.",
     "tools": ["detect_components (component fingerprint)", "cve_lookup", "entropy"],
     "evidence": "Library version banners and their version-matched CVEs, entropy.",
     "next_steps": ["Run detect_components for embedded libraries",
                    "Match each version against known CVEs (cve_lookup)."],
     "done": lambda s: s["classified"]},
    {"key": "imports", "title": "Import review",
     "objective": "Inventory the imported API surface and flag the security-relevant families.",
     "tools": ["list_imports", "find_dangerous_imports", "get_metadata"],
     "evidence": "Import table with the security-relevant symbols identified.",
     "next_steps": ["List the imports", "Flag the dangerous ones for source\u2192sink tracing."],
     "done": lambda s: s["imports_reviewed"]},
    {"key": "attack_surface", "title": "Attack surface",
     "objective": "Identify untrusted input sources and dangerous sinks.",
     "tools": ["attack_surface", "find_dangerous_imports"],
     "evidence": "Sink/source inventory.",
     "next_steps": ["Call attack_surface", "Classify the sinks by CWE."],
     "done": lambda s: s["attack_surface"]},
    {"key": "vuln_hunting", "title": "Vulnerability hunting",
     "objective": "Trace source→sink paths by decompiling the callers and record hypotheses.",
     "tools": ["decompile_callers", "get_function_xrefs", "string_uses", "vuln_checklist"],
     "evidence": "Source→sink paths, decompiled code.",
     "next_steps": ["Decompile the sink callers", "Trace the arguments back to the source."],
     "done": lambda s: bool(s["vuln_candidates"])},
    {"key": "exploitability", "title": "Exploitability",
     "objective": "Assess reachability/controllability and confirm at runtime where possible.",
     "tools": ["exploitability", "BreakAtApiAndInspect", "ReadCallArguments"],
     "evidence": "Exploitability verdict, dynamic proof.",
     "next_steps": ["Assess the exploitability of the candidates", "Confirm the critical sinks in x64dbg."],
     "done": lambda s: bool(s["confirmed"]) or s["dynamic_evidence"]},
    {"key": "reporting", "title": "Reporting",
     "objective": "Generate the structured report (confirmed / hypotheses / observations).",
     "tools": ["generate report"],
     "evidence": "Report with evidence references.",
     "next_steps": ["Generate the report from the Report button."],
     "done": lambda s: s["report_generated"]},
    {"key": "validation", "title": "Validation",
     "objective": "Validate the remaining hypotheses (confirm or reject) and resolve the warnings.",
     "tools": ["Validate with AI", "add_finding (update)"],
     "evidence": "Updated statuses (CONFIRMED/REJECTED).",
     "next_steps": ["Validate the open hypotheses with AI."],
     "done": lambda s: s["report_generated"] and not s["blocking"]},
]
_KEYS = [p["key"] for p in PHASES]


def _auto_index(s: Dict[str, Any]) -> int:
    for i, p in enumerate(PHASES):
        if not p["done"](s):
            return i
    return len(PHASES) - 1


def current_key(session) -> str:
    manual = getattr(session, "phase", None)
    if manual in _KEYS:
        return str(manual)
    return _KEYS[_auto_index(snapshot(session))]


def set_phase(session, key: str) -> bool:
    if key in _KEYS or key in (None, "auto", ""):
        session.phase = None if key in (None, "auto", "") else key
        return True
    return False


def guidance(session, rv: Optional[Dict[str, Any]] = None,
             blocking: Optional[int] = None) -> Dict[str, Any]:
    """The current phase and every phase's state. `rv` and `blocking`: the project's report
    view and readiness count when the caller already holds them (the assessment), so they are
    not computed twice."""
    s = snapshot(session, rv, blocking)
    auto_i = _auto_index(s)
    manual = getattr(session, "phase", None)
    cur = str(manual) if manual in _KEYS else _KEYS[auto_i]
    cur_i = _KEYS.index(cur)
    p = PHASES[cur_i]
    return {
        "phase": cur, "title": p["title"], "objective": p["objective"],
        "recommended_tools": p["tools"], "required_evidence": p["evidence"],
        "next_steps": p["next_steps"],
        "index": cur_i, "total": len(PHASES), "auto_phase": _KEYS[auto_i],
        "pinned": getattr(session, "phase", None) in _KEYS,
        "phases": [{"key": ph["key"], "title": ph["title"], "done": ph["done"](s)} for ph in PHASES],
    }


def prompt_block(session) -> str:
    g = guidance(session)
    return (f"[WORKFLOW] Current phase {g['index'] + 1}/{g['total']}: {g['title']}. "
            f"Objective: {g['objective']} Recommended tools: {', '.join(g['recommended_tools'])}. "
            f"Next steps: {'; '.join(g['next_steps'])}. "
            "Follow the phases without skipping them; once the objective is met, move to the next one.")
