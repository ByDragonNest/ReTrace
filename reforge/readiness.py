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

Blocking:
  - ``dispute``: a pending `model_dispute` on ANY entry, refuted hypotheses and observations
    included: a change the model proposed on a finding it may not change (ADR 0007 rule 4). It
    waits for `finding:review`; applying or dismissing it is a decision, so it blocks whether or
    not the finding was decided before. The report's executive summary counts the same disputes
    (`report_view["disputes"]`): an analyst rejects a finding, the model re-adds it, and the
    report says a change waits for review; readiness must not say "ready" beside it.
  - ``unjudged``: an unconfirmed lead (HYPOTHESIS, PROBABLE, or an INDICATOR above INFO) that no
    analyst has decided (`intake.decided`). The report would list it as unconfirmed; someone has
    to confirm it with evidence, or accept or reject it.
  - ``contested``: a confirmed vulnerability or lead whose engine review disagrees with the
    status the report prints (`adapter.disagrees`; under LLM authority the model's status
    stands with the objection beside it), and no analyst has decided. Two authorities disagree
    and no person settled it. The engine never derives static proof from a model's claim, so
    under LLM authority every CONFIRMED_STATIC the model wrote is contested until an analyst
    accepts or rejects it.
  - ``no_evidence``: nothing ReTrace can stand behind links the finding to evidence. A model's
    finding needs at least one cited evidence id that resolves to this project's evidence
    store: its own prose ("evidence": ["trust me"]) and an `evidence_source` label it chose are
    not provenance (ADR 0007: ReTrace owns provenance). An analyzer's finding is ReTrace's own
    deterministic output, and an analyst's is that analyst's signed statement (the report names
    the reviewer): their written evidence counts. A decision does not lift this: a decision
    asserts no new proof (ADR 0007, W3-2 notes).
  - ``no_location``: HIGH or CRITICAL without a precise location (function or address). Not
    lifted by a decision either: a decision supplies no place in the binary.

  Refuted hypotheses and observations block only through a pending model proposal.

  Project level, one blocker: ``not_examined``: a target is set and nothing examined its code
  (`report_pt.not_assessed`: no code-level tool ran, no model investigated, no analyst's,
  external agent's or runtime analyzer's finding). Only the offline static pass read the file,
  so the report's risk reads NOT ASSESSED; delivering it as an assessment would present a
  header scan as one. It blocks with or without findings.

  Project level, batch 22: ``runtime_pending``: HIGH or CRITICAL entries remain in the call-site
  ledger's runtime queue (`engine.ledger.runtime_queue`) with no block (`blocked`: the project's
  reason why nothing can run). It blocks only when a runtime tool is available to the project
  (`runtime_tools`: x64dbg, Frida or fuzz connected in the latest run or enabled in this
  ReTrace, and the project is not static): the check could run and nobody ran it or recorded an
  outcome, and the report would deliver an unsettled call site as if it were settled. With no
  runtime tool, with every such item blocked, or with a ledger that cannot be read and no tool
  to run the check with, it is advice: the report states the entries as unsettled (Appendix D).
  An unreadable ledger blocks when a tool is available, since "nothing pending" cannot be known.

  ``model_settled`` (advice): HIGH or CRITICAL ledger entries whose outcome the AI model alone
  set to refuted, not applicable or blocked. Appendix D lists them with the model's reasons.

  Not blocking, on purpose: a confirmed finding the engine agrees with and no analyst reviewed
  (in practice, an analyzer's confirmation or one backed by a runtime record ReTrace observed).
  The model owns judgement and ReTrace owns provenance (ADR 0007); requiring a person on every
  evidence-backed confirmation would make the analyst, not the model, the finder. It is advice
  (``unreviewed``) instead.

Advisory:
  - ``unreviewed``: confirmed, the engine agrees, no analyst decision.
  - ``capped``: ReTrace stored or printed a lower status than the author claimed
    (`status_capped_note`); the message names both statuses, and says when the claim was
    CONFIRMED_DYNAMIC with no runtime observation ReTrace recorded (admission caps such a claim,
    under either authority, so the report never prints it).
  - ``decided_over_engine``: an analyst decided a finding the engine still disagrees with; the
    report prints both.
  - project level: hardening observations (counted, never blocking on their own), no confirmed
    vulnerability, report-level coverage limits, tool outputs ReTrace's host cut at their
    ceiling, and the scope limits of the analysis (``scope_limit``: `report_pt.
    analysis_coverage`, the limits the report states in its executive summary and Appendix C:
    a team role not run or paused, an enabled tool not available, availability not recorded,
    a check that needed the operator's approval and did not run). The scope advice is the
    analyst's: it may say what to do about a limit (start a server and rerun); the client
    report states the limit and never the advice.

  Not advice, on purpose: "single source". `findings.sources` counts evidence ids and labels,
  not independent tools, so it fired on nearly every confirmation and promised a corroboration
  ReTrace cannot check. What counts as proof is the evidence gate's rule (a runtime confirmation
  needs a runtime record), not a number of sources; advice that fires on every row teaches the
  analyst to skip the advice that matters.

Each finding item names the stored finding behind it (`open`: id, title, location), so the SPA
opens its case file in one click; `focus` says which part of the case file answers the first
reason.

The report view is the expensive part (every finding reviewed, deduplicated and redacted). The
readers that ask often (the workflow, on every agent step and every tool search) read it through
`view`, memoised per project on `view_key`: a key built from what the view depends on, so it
changes on a new or updated finding, a decision, a dispute, new evidence, an authority switch,
a new target, and a change of the settings the redaction reads (an API key or access token, the
analyst name). The project-level advice, the scope advice included, is computed on every
`compute` from the live project, outside the memo: the analysis coverage changes on every tool
call, and putting it in the key would rebuild the report view (about a second at a thousand
findings) on every call the workflow judges, for a view that does not depend on it.
"""
from __future__ import annotations

import json
import threading
from collections import OrderedDict
from typing import Any

#: Which part of the case file answers each blocking reason (the SPA scrolls there): "review" is
#: the top (status, engine review, decision and dispute), "verdict" the engine's reasons.
_FOCUS = {"unjudged": "review", "contested": "verdict", "dispute": "review",
          "no_evidence": "evidence", "no_location": "location"}
#: Blocking reasons, in the order a row lists them.
BLOCKING_KINDS = ("not_examined", "runtime_pending", "contested", "dispute", "unjudged",
                  "no_evidence", "no_location")
#: `runtime_pending` is advice instead when no runtime tool is available (`compute`).
ADVISORY_KINDS = ("runtime_pending", "model_settled", "decided_over_engine", "unreviewed",
                  "capped", "no_confirmed", "coverage_limit", "scope_limit", "truncated",
                  "hardening")
#: Each reason's name as every surface prints it (the SPA's rows, the warnings' `msg`).
LABEL = {"not_examined": "Not examined", "runtime_pending": "Runtime check pending",
         "contested": "Contested", "dispute": "Model proposal", "unjudged": "Not judged",
         "no_evidence": "No evidence", "no_location": "No location",
         "decided_over_engine": "Decided over the engine", "unreviewed": "Not reviewed",
         "capped": "Status lowered", "no_confirmed": "Nothing confirmed",
         "coverage_limit": "Coverage limit", "scope_limit": "Scope limit",
         "truncated": "Truncated output", "hardening": "Hardening",
         "model_settled": "Settled by the AI model only"}
_BANDS = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


def _plural(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


def _known_ids(session) -> set:
    return {str(e.get("id")) for e in (getattr(session, "evidence", None) or [])
            if isinstance(e, dict) and e.get("id")}


def _has_evidence(f: dict[str, Any], known: set) -> bool:
    """Whether ReTrace can stand behind the finding's evidence (see the module docstring)."""
    from .engine import intake as _intake
    if any(str(r) in known for r in (f.get("evidence_refs") or [])):
        return True
    origin = str(f.get("origin") or "")
    if origin in _intake.ANALYZER_ORIGINS or origin == _intake.ORIGIN_HUMAN:
        return bool(f.get("evidence") or f.get("evidence_source"))
    return False


def _engine_status(f: dict[str, Any]) -> str:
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


def _dispute_text(d: dict[str, Any]) -> str:
    """The proposed change in ReTrace's words: statuses and bands only, never the reason."""
    from .engine import status as _st
    parts = []
    if d.get("status"):
        parts.append(f"status {_st.normalize(d.get('from_status'))} to "
                     f"{_st.normalize(d.get('status'))}")
    sev = str(d.get("severity") or "").strip().upper()
    if sev in _BANDS:
        frm = str(d.get("from_severity") or "").strip().upper()
        frm = frm if frm in _BANDS else "?"
        parts.append(f"severity {frm} to {sev}")
    return " and ".join(parts) or "a change"


def _capped_text(f: dict[str, Any], status: str) -> str:
    """The "Status lowered" advice: the status claimed, the one printed, and why in one line."""
    from .engine import status as _st
    raw = f.get("declared_at_admission") or f.get("declared_status")
    claimed = _st.normalize(raw) if raw else ""
    if claimed and claimed != _st.REJECTED and _st.rank(claimed) > _st.rank(status):
        if claimed == _st.CONFIRMED_DYNAMIC:
            return (f"The author claimed {claimed}, and no runtime observation ReTrace recorded "
                    f"supports it: the report prints {status}. The case file says why.")
        return (f"The author claimed {claimed}, and the cited evidence does not support it: the "
                f"report prints {status}. The case file says why.")
    return ("ReTrace lowered the status the author claimed, because the cited evidence does not "
            "support it. The case file says why.")


_DISPUTE_MSG = "The AI model proposes {} on a finding it may not change. Apply or dismiss the " \
               "proposal."
_NO_LOCATION_MSG = ("{} without a precise location (function or address). The location cannot be "
                    "edited in the case file: use Ask the agent to validate there, so the agent "
                    "records where it is, or reject the finding.")


def _reasons(f: dict[str, Any], bucket: str, known: set) -> dict[str, list[dict[str, str]]]:
    """The blocking and advisory reasons of one report entry."""
    from . import findings as fx
    from .engine import adapter as _adapter
    from .engine import intake as _intake
    from .engine import status as _st
    from .report_pt import _band, author_label

    blocking: list[dict[str, str]] = []
    advisory: list[dict[str, str]] = []

    def block(kind: str, message: str) -> None:
        blocking.append({"kind": kind, "label": LABEL[kind], "message": message})

    def advise(kind: str, message: str) -> None:
        advisory.append({"kind": kind, "label": LABEL[kind], "message": message})

    dispute = f.get("model_dispute")
    if bucket not in ("confirmed", "unconfirmed"):
        # A refuted hypothesis or an observation blocks only through a pending proposal.
        if isinstance(dispute, dict) and dispute:
            block("dispute", _DISPUTE_MSG.format(_dispute_text(dispute)))
        return {"blocking": blocking, "advisory": advisory}

    status = _st.normalize(f.get("status"))
    severity = _band(f.get("severity"))
    decided = _intake.decided(f)
    disagrees = _adapter.disagrees(f)
    engine = _engine_status(f)
    if disagrees and not decided:
        block("contested", f"{_objection(status, engine)} Accept it as stated or reject it.")
    if isinstance(dispute, dict) and dispute:
        block("dispute", _DISPUTE_MSG.format(_dispute_text(dispute)))
    if bucket == "unconfirmed" and not decided:
        block("unjudged", f"The report lists it as an unconfirmed lead ({status}). Confirm it "
                          "with evidence, or accept or reject it.")
    if not _has_evidence(f, known):
        block("no_evidence", "No evidence ReTrace holds is cited: the report cannot show what "
                             "supports it. Cite a tool result, or reject the finding.")
    if severity in ("CRITICAL", "HIGH") and not fx._has_precise_location(f):
        block("no_location", _NO_LOCATION_MSG.format(severity))

    if decided and disagrees:
        advise("decided_over_engine", "Decided by an analyst over the engine's objection: the "
                                      "report prints both.")
    elif bucket == "confirmed" and not decided and not disagrees:
        author = author_label(f)
        advise("unreviewed", f"Confirmed by the {author}, and the engine agrees. No analyst "
                             "has reviewed it: the report prints it without a reviewer.")
    if f.get("status_capped_note"):
        advise("capped", _capped_text(f, status))
    return {"blocking": blocking, "advisory": advisory}


def _open_ref(session, rv: dict[str, Any], f: dict[str, Any]) -> dict[str, Any] | None:
    """The stored finding behind a report entry, as the case file finds it (id, title,
    location), or None when it cannot be named.

    The stored record's own title and location, not the view's masked ones: this is a lookup
    handle the SPA matches against its copy of the stored findings (`findingKey`), and a masked
    value would miss exactly the finding whose title held a secret. It discloses nothing new:
    every reader of this list may read the stored findings themselves (`GET .../findings`, the
    same permission and harness class), and the row prints the item's `title`, the masked one
    the report prints."""
    index = (rv.get("stored") or {}).get(str(f.get("id") or ""))
    stored = list(getattr(session, "findings", None) or [])
    if not isinstance(index, int) or not 0 <= index < len(stored):
        return None
    rec = stored[index]
    if not isinstance(rec, dict):
        return None
    return {"id": str(rec.get("id") or ""), "title": str(rec.get("title") or ""),
            "location": str(rec.get("location") or "")}


def _item(session, rv: dict[str, Any], f: dict[str, Any], bucket: str,
          reasons: dict[str, list[dict[str, str]]]) -> dict[str, Any]:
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


def _project_item(kind: str, message: str, blocking: bool = False) -> dict[str, Any]:
    reason = [{"kind": kind, "label": LABEL[kind], "message": message}]
    return {"finding_id": None, "title": "", "severity": "", "status": "", "bucket": "",
            "section": "", "reasons": reason if blocking else [],
            "advice": [] if blocking else reason, "focus": "", "open": None}


def not_examined_message(session) -> str:
    """The ``not_examined`` blocker, in ReTrace's fixed words and a count (no sink name: the
    names are the target's, and the report and the Overview list them)."""
    from . import report_pt as rp
    n = len(rp._sink_names(session))
    sinks = (f" {_plural(n, 'dangerous sink', 'dangerous sinks')} from the import table "
             f"{'was' if n == 1 else 'were'} not traced." if n else "")
    return ("No code of this target was examined: no code-level tool (decompiler, "
            "cross-references, debugger, reachability, data flow) ran and no AI model "
            "investigated it, so the report's risk reads NOT ASSESSED." + sinks
            + " Examine the code before delivery: decompile and trace the sinks in Ghidra, run "
            "the agent with a model, or attach a debugger.")


def _finding_part(session, rv: dict[str, Any]) -> dict[str, Any]:
    """The per-entry half of `compute`: the blocked and advised entries, in report order."""
    known = _known_ids(session)
    blocking: list[dict[str, Any]] = []
    advisory: list[dict[str, Any]] = []
    by_kind: dict[str, int] = {}
    for bucket in ("confirmed", "unconfirmed", "refuted", "observations"):
        for f in rv.get(bucket) or []:
            reasons = _reasons(f, bucket, known)
            for r in reasons["blocking"] + reasons["advisory"]:
                by_kind[r["kind"]] = by_kind.get(r["kind"], 0) + 1
            if reasons["blocking"]:
                blocking.append(_item(session, rv, f, bucket, reasons))
            elif reasons["advisory"]:
                advisory.append(_item(session, rv, f, bucket, reasons))
    return {"blocking": blocking, "advisory": advisory, "by_kind": by_kind}


def _truncated(session) -> bool:
    """ReTrace's host cut a tool's output at its ceiling (`mcp_host`: the per-tool or the global
    cap; the rest is not kept), recorded as `truncated` on the log entry the agent writes
    (`Session.log_tool`). Not any text that mentions truncation: a model's message or a tool's
    output saying "truncated" is not ReTrace's marker."""
    return any(isinstance(e, dict) and e.get("truncated") is True and not e.get("refused")
               for e in (getattr(session, "investigation_log", None) or []))


#: Read the analysis coverage: `scope_message` asks `report_pt.analysis_coverage` itself.
_READ = object()


def scope_message(session, cov: Any = _READ) -> str:
    """The ``scope_limit`` advice: the scope limits the report will state (executive summary and
    Appendix C), counted in ReTrace's fixed words, and what the analyst can do to widen the
    coverage before delivery; "" when the analysis coverage names no limit. `cov`, when given,
    is `report_pt.analysis_coverage(session)` already read (None: it could not be read).

    Counts only, no server or tool name: names come from the configuration and the agent's
    calls, and the Overview's scope panel shows them (escaped) beside the counts. The advice is
    for the analyst's UI only: the client report states each limit and never the advice."""
    from . import report_pt as rp
    if cov is _READ:
        try:
            cov = rp.analysis_coverage(session)
        except Exception:  # noqa: BLE001 - said, never taken as "no limit"
            cov = None
    if not isinstance(cov, dict):
        return ("ReTrace could not read the analysis coverage of this project (analysis runs, "
                "tools and approvals), so it cannot say whether the report's scope was limited. "
                "Read Appendix C of the report before delivery.")
    if not rp.scope_limited(cov):
        return ""
    parts: list[str] = []
    advice: list[str] = []
    if cov.get("team_mode"):
        n = len(cov.get("roles_not_run") or [])
        if n:
            parts.append(f"{_plural(n, 'planned team role', 'planned team roles')} did not run")
            advice.append("delegate the missing roles in team mode")
        n = sum(1 for r in cov.get("roles_run") or [] if r.get("paused"))
        if n:
            parts.append(f"{_plural(n, 'team role', 'team roles')} paused waiting for an "
                         "operator action")
            advice.append("answer the pending requests so the paused roles finish")
    servers = {s.get("server") for s in cov.get("servers_not_connected") or []} | {
        s.get("server") for s in cov.get("single_servers_not_connected") or []}
    if servers:
        parts.append(f"{_plural(len(servers), 'analysis tool was', 'analysis tools were')} "
                     "not fully available during some or all analysis runs")
        advice.append("start or repair their servers in the Servers panel, then rerun the "
                      "analysis")
    if (cov.get("team_mode") and cov.get("delegations_without_server_record")) \
            or cov.get("single_runs_unrecorded"):
        parts.append("tool availability was not recorded for some analysis runs")
    gated = cov.get("approvals_not_run") or []

    def count(runtime: bool, keys) -> int:
        return sum(int(r.get(k) or 0) for r in gated if bool(r.get("runs_target")) is runtime
                   for k in keys)

    asked = count(True, rp.APPROVAL_GATED)
    static = count(True, ("static_mode",))
    other = count(False, [k for k, _w in rp.APPROVAL_OUTCOMES])
    if asked:
        parts.append(f"{_plural(asked, 'runtime check', 'runtime checks')} that needed approval "
                     "did not run (denied, unanswered, or changed after approval)")
    if other:
        parts.append(f"{_plural(other, 'other action', 'other actions')} that needed approval "
                     "did not run")
    if asked or other:
        advice.append("rerun the checks and approve them, if the rules of engagement allow")
    if static:
        parts.append(f"{_plural(static, 'runtime check was', 'runtime checks were')} refused "
                     "because the project is in static mode")
        advice.append("leave static mode only if the rules of engagement allow running the "
                      "target")
    text = "; ".join(parts) or "the analysis coverage names a limit"
    out = (f"Coverage was limited: {text}. The report states these limits to the client in the "
           "executive summary and Appendix C.")
    return out + (f" To widen the coverage before delivery: {'; '.join(advice)}." if advice
                  else "")


#: Severity bands whose call sites must not be left in the runtime queue at delivery.
RUNTIME_BLOCKING_BANDS = ("CRITICAL", "HIGH")


#: The servers whose tools run the target (`engine.ledger.RUNTIME_SERVERS`).
RUNTIME_SERVERS = ("x64dbg", "frida", "fuzz")


def runtime_queued(ledger: Any) -> list[dict[str, Any]] | None:
    """The HIGH or CRITICAL items of the ledger's runtime queue, blocked or not. None when the
    ledger could not be read; [] when this build has no ledger."""
    if ledger is None:
        return []
    if not isinstance(ledger, dict) or ledger.get("error"):
        return None
    return [e for e in ledger.get("runtime_queue") or []
            if isinstance(e, dict) and e.get("outcome") != "blocked"
            and str(e.get("severity") or "").strip().upper() in RUNTIME_BLOCKING_BANDS]


def runtime_pending(ledger: Any) -> list[dict[str, Any]] | None:
    """The HIGH or CRITICAL runtime-queue items with no block: neither an outcome "blocked"
    (the ledger leaves those out of the queue) nor the project's block (`blocked`, carried by
    every queue item: a static project, no runtime tool in the latest run, the operator's
    denial, the target-state gate). None when the ledger could not be read; [] when this build
    has no ledger."""
    queued = runtime_queued(ledger)
    if queued is None:
        return None
    return [e for e in queued if not e.get("blocked")]


def runtime_tools(session) -> list[str]:
    """The runtime servers available to this project, sorted: none for a static project; else
    those connected in its latest single-agent run, and those this ReTrace has configured and
    enabled (the catalogue and the Servers panel, as the server starts them). Never raises: a
    catalogue or state file that cannot be read adds nothing."""
    from . import execution
    if execution.normalise_mode(getattr(session, "mode", "auto")) == execution.STATIC_MODE:
        return []
    names: set[str] = set()
    runs = [r for r in getattr(session, "agent_runs", None) or [] if isinstance(r, dict)]
    if runs:
        for row in runs[-1].get("servers") or []:
            if isinstance(row, dict) and row.get("state") == "connected":
                name = str(row.get("server") or "").lower()
                if name in RUNTIME_SERVERS:
                    names.add(name)
    try:
        from . import config
        from .mcp_host import platform_supported
        catalogue = config.load_server_config()
        state: dict[str, Any] = {}
        if config.SERVERS_STATE_FILE.is_file():
            loaded = json.loads(config.SERVERS_STATE_FILE.read_text(encoding="utf-8"))
            state = loaded if isinstance(loaded, dict) else {}
        for name, spec in catalogue.items():
            if name in RUNTIME_SERVERS and state.get(name, platform_supported(spec)):
                names.add(name)
    except Exception:  # noqa: BLE001 - an unreadable catalogue configures nothing
        pass
    return sorted(names)


def runtime_pending_message(pending: list[dict[str, Any]] | None) -> str:
    """The ``runtime_pending`` blocker in ReTrace's fixed words and a count (no API, function or
    reason is quoted: the report's Appendix D and the ledger view list them)."""
    if pending is None:
        return ("ReTrace could not read the call-site ledger, so it cannot tell whether HIGH or "
                "CRITICAL call sites still wait for a runtime check. Open the call-site outcomes "
                "and check them before delivery.")
    n = len(pending)
    what = _plural(n, "HIGH or CRITICAL call site or lead waits",
                   "HIGH or CRITICAL call sites or leads wait")
    return (f"{what} for a runtime check (the call-site ledger's runtime queue), with no reason "
            f"recorded why {'it' if n == 1 else 'they'} cannot be checked. Run the check under "
            "the debugger, or record an outcome for each: refuted with evidence, blocked with "
            "the reason (no debugger, the operator denied it, a static project), or not "
            "applicable.")


def runtime_advice_message(queued: list[dict[str, Any]] | None, block: str,
                           static: bool) -> str:
    """``runtime_pending`` as advice: the same entries, when no runtime check can run for this
    project. `block` is the ledger's block in its fixed words (`report_pt.ledger_block`)."""
    if queued is None:
        return ("ReTrace could not read the call-site ledger, so it cannot tell whether HIGH or "
                "CRITICAL call sites still wait for a runtime check. No runtime tool is "
                "available to this project, so delivery is not held; the report says the "
                "ledger could not be read.")
    n = len(queued)
    what = _plural(n, "HIGH or CRITICAL call site or lead waits",
                   "HIGH or CRITICAL call sites or leads wait")
    if block:
        why = f"no runtime check can run for this project ({block})"
    elif static:
        why = "this is a static project, so ReTrace never runs the target"
    else:
        why = ("no runtime tool (x64dbg, Frida or fuzz) is connected or enabled for this "
               "project")
    it = "it" if n == 1 else "they"
    return (f"{what} for a runtime check, and {why}. Delivery is not held for "
            f"{'it' if n == 1 else 'them'}, but {it} stay unsettled: the report lists "
            f"{'it' if n == 1 else 'them'} in Appendix D (call-site outcomes) as neither "
            "confirmed nor refuted. Enable a runtime tool and run the check, or record an "
            "outcome for each.")


def model_settled_message(settled: list[dict[str, Any]]) -> str:
    """The ``model_settled`` advice: a count in fixed words (the reasons are in Appendix D)."""
    n = len(settled)
    what = _plural(n, "HIGH or CRITICAL call site or lead was", "HIGH or CRITICAL call sites "
                   "or leads were")
    return (f"Runtime check settled by the AI model only: {what} marked refuted, not applicable "
            "or blocked by the AI model, with no runtime record and no analyst's outcome behind "
            f"{'it' if n == 1 else 'them'}. Appendix D lists "
            f"{'it' if n == 1 else 'them'} with the AI model's reasons; check each and record "
            "your own outcome.")


# --------------------------------------------------------------------------- the memo
#: Projects whose report view is kept (least recently used first out).
MEMO_MAX = 16
_MEMO: OrderedDict[str, tuple[tuple, dict[str, Any], dict[str, Any]]] = OrderedDict()
_MEMO_LOCK = threading.Lock()


def _redaction_inputs() -> tuple[str, str]:
    """The settings the view's text depends on beyond the project: a digest of the secrets
    `redact.redact` masks by value wherever they appear (`redact._known_secrets`: the API keys
    and the access token set in Settings), so a key set or changed after the view was built is
    masked at once, never served from a stale view; and the analyst name (`analyst_name`),
    printed next to a decision. The view reads the name a decision stored, not the setting, so
    today a change of name only rebuilds the view; it is in the key so a view that ever reads it
    cannot go stale. Neither value is kept in the key: the secrets as a SHA-256 digest, the name
    as one too."""
    import hashlib

    from . import config, redact
    try:
        secrets = sorted(str(v) for v in redact._known_secrets())
    except Exception:  # noqa: BLE001 - then every call rebuilds: a fresh key each time
        import uuid
        secrets = [uuid.uuid4().hex]
    h = hashlib.sha256("\x00".join(secrets).encode("utf-8", "replace")).hexdigest()
    name = hashlib.sha256(str(getattr(config, "ANALYST_NAME", "") or "")
                          .encode("utf-8", "replace")).hexdigest()
    return h, name


def view_key(session) -> tuple:
    """What the report view of `session` depends on, cheaply: equal keys mean an equal view.

    Each finding contributes the fields admission rewrites on every write (`updated_at`, the
    status, the dispute, the title and location, its number of fields), so a new or updated
    finding, an analyst's decision and a model's dispute all change it; the evidence store
    contributes its size and newest id, the target its path, hash and the inputs of the grounded
    review (imports, attack surface, the uploaded name), and the finding authority and the
    settings the redaction reads (`_redaction_inputs`: the secrets masked by value, the analyst
    name) are part of it. Built from values, not object identities, so a project and its
    `_Snapshot` (deep copies) share a key. About a millisecond for a thousand findings.

    Not in the key, on purpose: the analysis coverage (investigation log, run records, role
    reports). The view does not read it; `compute` reads it on every call (`scope_message`), so
    the scope advice is never served from the memo."""
    from .report_pt import _authority, not_assessed
    prof = getattr(session, "target_profile", None) or {}
    evidence = getattr(session, "evidence", None) or []
    last = evidence[-1] if evidence and isinstance(evidence[-1], dict) else {}
    surface = getattr(session, "attack_surface", None) or {}
    surface_n = sum(len(v) for v in surface.values() if isinstance(v, (list, dict))) \
        if isinstance(surface, dict) else 0
    findings = tuple(
        (f.get("updated_at"), f.get("status"), bool(f.get("model_dispute")), f.get("title"),
         f.get("location"), len(f))
        for f in (getattr(session, "findings", None) or []) if isinstance(f, dict))
    return (_authority(), _redaction_inputs(), str(getattr(session, "id", "") or ""),
            getattr(session, "target_path", None), prof.get("sha256") or prof.get("sha-256"),
            getattr(session, "target_name", None), bool(getattr(session, "static_done", False)),
            getattr(session, "static_stopped", None),
            len(getattr(session, "static_imports", None) or ()), surface_n,
            len(getattr(session, "artifacts", None) or ()),
            len(evidence), last.get("id"), findings,
            # Flips once, when the first code-level call runs (`report_pt.not_assessed`): the
            # view's risk reads NOT ASSESSED until then.
            not_assessed(session))


def _memo(session) -> tuple[dict[str, Any], dict[str, Any]]:
    """(report view, finding part) of `session`, from the memo when its key still matches."""
    pid = str(getattr(session, "id", "") or "")
    key = view_key(session)
    with _MEMO_LOCK:
        hit = _MEMO.get(pid)
        if hit is not None and hit[0] == key:
            _MEMO.move_to_end(pid)
            return hit[1], hit[2]
    from .report_pt import report_view
    rv = report_view(session)
    part = _finding_part(session, rv)
    if pid:
        with _MEMO_LOCK:
            _MEMO[pid] = (key, rv, part)
            _MEMO.move_to_end(pid)
            while len(_MEMO) > MEMO_MAX:
                _MEMO.popitem(last=False)
    return rv, part


def view(session) -> dict[str, Any]:
    """The report view of `session`, memoised (`view_key`). SHARED and READ-ONLY: a caller
    that changes a finding of it, or swaps it into a session to render, must call
    `report_pt.report_view` for a copy of its own."""
    return _memo(session)[0]


def fresh(session) -> bool:
    """Whether `view(session)` would be read from the memo (no report view to build)."""
    pid = str(getattr(session, "id", "") or "")
    key = view_key(session)
    with _MEMO_LOCK:
        hit = _MEMO.get(pid)
        return hit is not None and hit[0] == key


def forget(pid: str) -> None:
    """Drop a project's memoised view and analysis coverage (the project was deleted)."""
    with _MEMO_LOCK:
        _MEMO.pop(str(pid or ""), None)
    from . import report_pt
    report_pt.forget_coverage(pid)


def blocking_count(session, rv: dict[str, Any] | None = None) -> int:
    """Findings that block delivery: `compute(...)["counts"]["blocking"]`, without the
    project-level items."""
    part = _finding_part(session, rv) if rv is not None else _memo(session)[1]
    return len(part["blocking"])


# --------------------------------------------------------------------------- the list
def compute(session, rv: dict[str, Any] | None = None,
            coverage: Any = _READ, ledger: Any = _READ) -> dict[str, Any]:
    """Readiness for delivery of one project, from its report view (`rv`; read through the memo
    when not given). `coverage`, when given, is `report_pt.analysis_coverage(session)` already
    read by the caller (None: it could not be read); else it is read here. The scope advice is
    never memoised: the memo holds the report view and its finding part only (`view_key`), and
    the analysis coverage (the investigation log, the run records, the role reports) is read
    on every call, so a denied check, a server that went offline or a check that ran since
    changes the list at once, with the report view still read from the memo. The call-site
    ledger (`ledger`: `report_pt.ledger_data(session)` already read by the caller, else read
    here) is read on every call too, outside the memo, for the same reason. Returns:

      state       "blocked" (a blocking item), "empty" (no finding recorded) or "ready"
      counts      {"blocking": blocking items: findings with at least one blocking reason,
                   and the project-level blocker (`not_examined`), counted apart in
                   "project_blocking",
                   "advisory": advisory items, "by_kind": {kind: n}, "findings": confirmed
                   vulnerabilities and unconfirmed leads considered, "hardening": n}
      blocking    the project-level blocker first (no finding id), then one item per
                  blocked finding, in report order (confirmed first)
      advisory    one item per finding with advice only, then the project-level items
      authority   the finding authority the view was computed under
    """
    if rv is None:
        rv, part = _memo(session)
    else:
        part = _finding_part(session, rv)
    authority = rv.get("authority") or ""
    blocking = list(part["blocking"])
    advisory = list(part["advisory"])
    by_kind = dict(part["by_kind"])
    counts = rv.get("counts") or {}
    project: list[dict[str, Any]] = []
    project_blocking: list[dict[str, Any]] = []
    if rv.get("not_assessed"):
        project_blocking.append(_project_item("not_examined", not_examined_message(session),
                                              blocking=True))
    if ledger is _READ:
        from .report_pt import ledger_data
        ledger = ledger_data(session)
    queued = runtime_queued(ledger)
    if queued is None or queued:
        # Batch 22: a HIGH or CRITICAL call site that only a runtime check can settle is not
        # delivered as if it were settled when a runtime tool could settle it (one
        # project-level item, as `not_examined`); otherwise it is advice, and the report
        # states it unsettled.
        pending = runtime_pending(ledger)
        tools = runtime_tools(session) if (pending is None or pending) else []
        if tools:
            project_blocking.append(_project_item(
                "runtime_pending", runtime_pending_message(pending), blocking=True))
        else:
            from . import execution
            static = (execution.normalise_mode(getattr(session, "mode", "auto"))
                      == execution.STATIC_MODE)
            block = str((ledger or {}).get("block") or "") if isinstance(ledger, dict) else ""
            project.append(_project_item("runtime_pending",
                                         runtime_advice_message(queued, block, static)))
    settled = (ledger.get("model_settled") or []) if isinstance(ledger, dict) else []
    if settled:
        project.append(_project_item("model_settled", model_settled_message(settled)))
    for item in project_blocking:
        kind = item["reasons"][0]["kind"]
        by_kind[kind] = by_kind.get(kind, 0) + 1
    blocking[:0] = project_blocking
    if not rv.get("confirmed") and rv.get("unconfirmed"):
        project.append(_project_item("no_confirmed", "No confirmed vulnerability: the report "
                                     "will contain unconfirmed leads and observations only."))
    if rv.get("coverage_limits"):
        # The limits are listed in the report's summary; one line here says that they are.
        project.append(_project_item("coverage_limit", "The report states a coverage limit "
                                     "found by the analyzers (see the executive summary)."))
    scope = scope_message(session, coverage)
    if scope:
        project.append(_project_item("scope_limit", scope))
    if _truncated(session):
        project.append(_project_item("truncated", "ReTrace cut some tool outputs at their size "
                                     "ceiling, and the rest was not kept: a manual review of "
                                     "those calls may be needed."))
    hardening = int(counts.get("hardening") or 0)
    if hardening:
        what = _plural(hardening, "hardening observation is", "hardening observations are")
        project.append(_project_item("hardening", f"{what} reported in the mitigation profile. "
                                     "They do not block delivery on their own; a pending model "
                                     "proposal on one does."))
    for p in project:
        kind = p["advice"][0]["kind"]
        by_kind[kind] = by_kind.get(kind, 0) + 1
    advisory += project
    total = len(rv.get("findings") or [])
    # A project-level blocker blocks an empty project too: "no findings" is not "empty" when
    # nothing examined the code.
    state = "blocked" if blocking else ("empty" if not total else "ready")
    return {
        "state": state,
        "counts": {"blocking": len(blocking), "advisory": len(advisory), "by_kind": by_kind,
                   "project_blocking": sum(1 for i in blocking if not i["finding_id"]),
                   "findings": len((rv.get("confirmed") or []) + (rv.get("unconfirmed") or [])),
                   "hardening": hardening},
        "blocking": blocking,
        "advisory": advisory,
        "authority": authority,
    }


def summary(r: dict[str, Any]) -> dict[str, Any]:
    """The counts alone (the Overview tile and the job output), without the item lists."""
    return {"state": r["state"], "counts": dict(r["counts"]), "authority": r["authority"]}


def warnings(r: dict[str, Any]) -> list[dict[str, Any]]:
    """The readiness list in the older `{level, msg}` shape of `findings.validate`, for the
    callers that print warnings (`POST /api/report/{id}`, `GET /api/report/{id}/validate`, the
    report-generation job): every line a Reports row shows. `level` is "block" for a blocking
    reason and "info" for advice (a blocked finding's advice included); `finding_id` names the
    report entry (None for a project-level item)."""
    out: list[dict[str, Any]] = []

    def add(level: str, item: dict[str, Any], reason: dict[str, str]) -> None:
        out.append({"level": level, "kind": reason["kind"], "finding_id": item["finding_id"],
                    "title": item["title"], "msg": f"{reason['label']}: {reason['message']}"})

    for item in r.get("blocking") or []:
        for reason in item["reasons"]:
            add("block", item, reason)
        for reason in item.get("advice") or []:
            add("info", item, reason)
    for item in r.get("advisory") or []:
        for reason in item["advice"]:
            add("info", item, reason)
    return out
