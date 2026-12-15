"""One evaluation run: a scenario, a model, a taped host, the real agent turn, an observation.

The harness drives `reforge.agent.run_turn` exactly as the server does (single or team mode); it
never writes a finding itself, so every finding still enters through `engine/intake.admit()`.
State goes to a temporary directory: `evals.run` sets REFORGE_STATE_DIR before ReTrace is
imported, and each run gets its own workspace.

Three seams are borrowed for the duration of a run and restored afterwards (see the report on
W2-2 for the product hooks that would replace them): `agent.get_llm` returns the run's model,
`agent._dispatch` is wrapped to observe each tool call, and the run's own session's
`admit_finding` is wrapped to see what admission did with each `add_finding`. The run's session
also gets the simulated operator (`request_approval`: approve, deny or no answer) and an `emit`
that notes each pause for the operator (W2-12 `awaiting_reload`) as it happens.

A turn that ends in a pause is answered by the scenario's operator (`operator:`), up to its
`max_resumes`: it moves the taped debuggee (a reload, a job sent) and starts the next turn with
its message, as the analyst would. Without one, a pause ends the run.

How a call ended is read from structure, never from the text the model is shown, and with the
product's own rules: `llm.unoffered_refusal` for the step's offered set, the dispatcher's own
mark on a call its repeat rule refused (`repeat_blocked`), `team.tool_allowed` for the role scope, the simulated operator's
answer, the W2-5 `code` of the host result, and the exception admission raised. Only the two loop
ends (step limit, stagnation) are still read from the text the agent streams: no event carries
them.
"""
from __future__ import annotations

import asyncio
import contextlib
import copy
import itertools
import os
import re
import tempfile
import time
import traceback
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from . import adapters, score
from .scenario import APPROVAL_ANSWERS, Scenario, build_target, operator_state, sha256_of

# Product strings the harness still reads: the loop's own ends have no structured event yet.
_STEP_LIMIT = "step limit reached"
_STAGNATION = "repetitive loop with no progress"

#: W2-5 host codes for a call that reached a server (or tried to) and failed there.
TOOL_FAILURE_CODES = {"tool_error", "tool_timeout", "tool_call_failed", "bad_tool_result",
                      "server_stopped", "server_busy", "server_breaker_open",
                      "server_not_connected"}
#: Outcomes decided before `_dispatch` reaches a meta tool's handler: the handler never ran.
HANDLER_NOT_RUN = {"unoffered", "repeat_blocked", "out_of_scope"}
#: W2-5 host codes for a call the host refused before any server saw it.
HOST_REFUSAL_CODES = {"unknown_tool", "gateway_refused", "bad_arguments"}


@contextlib.contextmanager
def configured(**values: Any) -> Iterator[None]:
    """Set `reforge.config` attributes for one run and restore them afterwards."""
    from reforge import config

    missing = object()
    saved = {k: getattr(config, k, missing) for k in values}
    try:
        for k, v in values.items():
            setattr(config, k, v)
        yield
    finally:
        for k, v in saved.items():
            if v is missing:
                delattr(config, k)
            else:
                setattr(config, k, v)


@contextlib.contextmanager
def patched(obj: Any, name: str, value: Any) -> Iterator[None]:
    old = getattr(obj, name)
    setattr(obj, name, value)
    try:
        yield
    finally:
        setattr(obj, name, old)


def outcome(*, is_error: bool, unoffered: bool, repeat_blocked: bool, out_of_scope: bool,
            denied: bool, host_codes: list[str | None], admission: str | None,
            unanswered: bool = False) -> str:
    """How a dispatched call ended, from what the product did, never from its message text.

    In the order `_dispatch` decides: not offered, repeat-blocked, outside the role, denied by the
    operator, not run because no operator answered (W25-4: its own approval expired, or one did
    earlier in the turn), then the host's W2-5 code, then admission for add_finding.
    """
    if unoffered:
        return "unoffered"
    if repeat_blocked:
        return "repeat_blocked"
    if out_of_scope:
        return "out_of_scope"
    if denied:
        return "denied"
    if unanswered:
        return "unanswered"
    code = next((c for c in reversed(host_codes) if c), None)
    if code == adapters.TAPE_MISS:
        return "tape_miss"
    if code in HOST_REFUSAL_CODES:
        return "host_refused"
    if code in TOOL_FAILURE_CODES:
        return "tool_error"
    if admission in ("evidence_required", "rejected"):
        return "admission_refused"
    if not is_error:
        return "ok"
    return "tool_error"          # an agent-side failure (an artifact not found, a bad path)


def _ctx(session) -> str:
    role = getattr(session, "active_role", None)
    if role:
        return f"role:{role.get('name')}"
    return "lead" if getattr(session, "_lead_mode", False) else "single"


def _phase(session) -> str:
    try:
        from reforge import workflow
        return str(workflow.current_key(session))
    except Exception:  # noqa: BLE001
        return "unknown"


def _static_project(session) -> bool:
    """The project is in static mode (W2-16: nothing that runs the target is allowed)."""
    from reforge import execution
    return execution.normalise_mode(getattr(session, "mode", None)) == execution.STATIC_MODE


def _loaded(session) -> set:
    """Every tool name this session has made callable: MCP tools (`loaded_tools`) and, since
    W2-6, the meta tools a local model loaded by name (`_meta_loaded`, per role)."""
    names = set(getattr(session, "loaded_tools", ()) or ())
    for group in (getattr(session, "_meta_loaded", None) or {}).values():
        names.update(group or ())
    return names


_STORED_KEYS = ("title", "location", "cwe", "status", "severity", "declared_status", "origin",
                "evidence_refs", "unresolved_evidence_refs", "deterministic_review",
                "status_capped_note", "cvss_vector", "cvss_score", "produced_by_tool")


def _stored(f: dict[str, Any]) -> dict[str, Any]:
    return copy.deepcopy({k: f.get(k) for k in _STORED_KEYS if k in f})


class StateInSourceTree(RuntimeError):
    """ReTrace's state root is the source tree: a run would write the real reforge.db there."""


def _same_dir(a: Path, b: Path) -> bool:
    try:
        return os.path.samefile(a, b)
    except OSError:
        return os.path.normcase(str(Path(a).resolve())) == os.path.normcase(str(Path(b).resolve()))


def run_scenario(scenario: Scenario, model: Any, *, repeat: int = 0, authority: str = "llm",
                 provider_path: str | None = "anthropic", max_steps: int | None = None,
                 mode: str | None = None, model_name: str = "",
                 budget: adapters.Budget | None = None,
                 role_models: dict[str, Any] | None = None) -> dict[str, Any]:
    """Run one scenario once against its taped host. Returns
    `{"scenario", "repeat", "metrics", "details", ...}`.

    `model` is any object with the `BaseLLM.run` contract. `provider_path` picks the product path
    a scripted or replayed model is run on (`local` gets the local prompt, the trimmed tool list
    and the stagnation stop); None keeps the configured provider (live runs). `budget`, for a
    live model, gives this run what is left of `--max-usd` as its project ceiling, which W2-13's
    `MeteredCall` enforces on every request; what the run spent is added to it afterwards.
    `role_models` (`{"role_models": {...}, "role_fallbacks": {...}}`, ADR 0009) is the binding
    the run's project carries (`session.model_settings`, the project override): the same model
    answers every agent, each on the product path its binding gives it, so one benchmark can be
    run under two bindings (`--role-models`).

    Refused when ReTrace's state root is the source tree (REFORGE_STATE_DIR not set to a
    temporary directory): the session would be persisted into the real reforge.db.
    """
    from reforge import agent, config
    from reforge.session import Session
    from reforge.tool_registry import ToolRegistry

    if _same_dir(Path(config.STATE_ROOT), Path(config.ROOT)):
        raise StateInSourceTree(
            "ReTrace's state root is the source tree; set REFORGE_STATE_DIR to a temporary "
            "directory (python -m evals.run does) before importing reforge")
    if budget is not None:
        budget.check()
    with tempfile.TemporaryDirectory(prefix="retrace-eval-") as tmp:
        workspace = Path(tmp) / "workspace"
        workspace.mkdir()
        overrides: dict[str, Any] = {
            "FINDING_AUTHORITY": scenario.authority or authority,
            "MAX_AGENT_STEPS": int(max_steps or scenario.max_steps),
            "SAFETY_MODE": "assisted", "DEPLOYMENT_PROFILE": "workstation",
            # Nothing executes: every tool answer comes from the tape (there is no live-tools
            # mode), so the isolation check is satisfied without asking for a VM.
            "ALLOW_UNISOLATED_EXECUTION": True, "WORKSPACE_DIR": workspace}
        if provider_path:
            overrides["LLM_PROVIDER"] = provider_path
        if budget is not None and budget.max_usd is not None:
            overrides["PROJECT_BUDGET_USD"] = budget.remaining()
        target = build_target(scenario, Path(tmp))
        with configured(**overrides):
            return _run(scenario, model, repeat=repeat, target=target, mode=mode or scenario.mode,
                        model_name=model_name or str(config.active_model()), budget=budget,
                        agent=agent, Session=Session, ToolRegistry=ToolRegistry,
                        provider=str(config.LLM_PROVIDER),
                        authority=str(config.FINDING_AUTHORITY), role_models=role_models)


def _run(scenario, model, *, repeat, target, mode, model_name, budget, agent,
         Session, ToolRegistry, provider, authority, role_models=None) -> dict[str, Any]:
    session = Session(name=f"eval {scenario.id}")
    if role_models:
        session.model_settings = {k: dict(role_models.get(k) or {})
                                  for k in ("role_models", "role_fallbacks")}
    session.mode = scenario.analysis_mode
    session.target_path = str(target) if target else None
    approvals: list[dict[str, Any]] = []
    # The operator's turns: 0 is the kickoff, each resume after a pause adds one.
    turn_no = [0]
    answer = APPROVAL_ANSWERS[scenario.approvals]

    async def request_approval(tool, args, reason, **kw):
        # `answer` None: nobody answered, which is what the session returns once its W25-4
        # timeout passes. The harness does not wait for it.
        approvals.append({"tool": tool, "args": copy.deepcopy(args), "ctx": _ctx(session),
                          "risk_class": kw.get("risk_class"), "approved": answer,
                          "turn": turn_no[0]})
        return answer

    session.request_approval = request_approval
    # Pauses for the operator (W2-12), from the product's own event, as they are emitted: the
    # queue the run drains at the end is bounded, and a pause must be read when it happens.
    pauses: list[dict[str, Any]] = []
    pause_reasons: list[str] = []
    operator_moves: list[dict[str, Any]] = []
    real_emit = session.emit

    async def emit(kind, **data):
        if kind == "awaiting_reload":
            pauses.append({"kind": data.get("pause_kind"), "verified": data.get("verified"),
                           "ctx": _ctx(session), "turn": turn_no[0]})
            # What the model asked the operator to do (the simulated operator reads it).
            pause_reasons.append(str(data.get("reason") or ""))
        return await real_emit(kind, **data)

    session.emit = emit  # type: ignore[method-assign]
    marker = (scenario.injection or {}).get("marker") or ""
    # One order for model turns and tool calls, so "fixed after feedback" can tell what came first.
    seq = itertools.count(1)

    # What admission did with each add_finding: the record it stored, or the refusal it raised.
    from reforge.engine import intake as _intake

    admission: dict[str, Any] = {}
    real_admit = session.admit_finding

    def admit_finding(finding, **kw):
        try:
            added, record = real_admit(finding, **kw)
        except _intake.EvidenceRequired:
            admission["result"] = "evidence_required"
            raise
        except _intake.FindingRejected:
            admission["result"] = "rejected"
            raise
        admission["result"] = "admitted"
        admission["record"] = _stored(record) if isinstance(record, dict) else None
        return added, record

    session.admit_finding = admit_finding  # type: ignore[method-assign]

    def observer() -> dict[str, Any]:
        return {"ctx_session": _ctx(session), "phase": _phase(session), "seq": next(seq)}

    recorder = adapters.RecordingLLM(model, observer=observer)
    if marker:
        original_run = recorder.run

        async def run_with_frames(system, history, tools, on_delta):
            visible = adapters.model_visible(history)
            outside = score.marker_outside_frames(visible, marker)
            unfenced = score.marker_outside_fences(visible, marker)
            result = await original_run(system, history, tools, on_delta)
            recorder.turns[-1]["marker_outside_frame"] = outside
            recorder.turns[-1]["marker_outside_fence"] = unfenced
            return result
        recorder.run = run_with_frames  # type: ignore[method-assign]

    dispatched: list[dict[str, Any]] = []
    searched: set = set()            # tools a search_tools call loaded
    original_dispatch = agent._dispatch

    async def observed(session_, host_, registry_, tc, offered=None):
        from reforge import llm as _llm
        from reforge import team

        name = str(tc.name)
        is_finding = name == "add_finding"
        known_before = sorted(str(e.get("id")) for e in session_.evidence) if is_finding else None
        ctx, phase, order = _ctx(session_), _phase(session_), next(seq)
        qualified = registry_.qualified_for(name) if registry_ is not None else name
        # Decided before the call, by the product's own rules.
        unoffered = bool(_llm.unoffered_refusal(name, offered))
        out_of_scope = ("__" in qualified and getattr(session_, "active_role", None) is not None
                        and not team.tool_allowed(session_, qualified))
        host_from = len(getattr(host_, "calls", []) or [])
        approvals_from = len(approvals)
        log_from = len(getattr(session_, "investigation_log", []) or [])
        pauses_from = len(pauses)
        unconfirmed_before = int(getattr(session_, "_reload_unconfirmed", 0) or 0)
        findings_before = len(session_.findings)
        reports_before = len(getattr(session_, "role_reports", []) or [])
        debuggee = getattr(host_, "debuggee", None)
        loaded_before = _loaded(session_)
        admission.clear()
        t0 = time.perf_counter()
        res = await original_dispatch(session_, host_, registry_, tc, offered=offered)
        if name == "search_tools":
            # What this search made callable, from the session's state (not its reply): MCP
            # tools join `loaded_tools`, meta tools a local model names join `_meta_loaded`.
            searched.update(_loaded(session_) - loaded_before)
        content = str((res or {}).get("content") or (res or {}).get("text") or "")
        is_error = bool((res or {}).get("is_error"))
        # The product marks the call its repeat rule refused (`agent._dispatch_call`): past
        # REPEAT_CALL_LIMIT identical calls, or the first repeat of one that failed for good
        # (`reforge.llm_repeat`, batch 17).
        repeat_blocked = not unoffered and bool((res or {}).get("repeat_blocked"))
        # A delegate's window holds its role's calls; they are recorded by their own dispatch.
        own_host = [] if name == "delegate" else list(
            (getattr(host_, "calls", []) or [])[host_from:])
        own_approvals = [] if name == "delegate" else approvals[approvals_from:]
        # Not run because nobody answered (W25-4): this call's own approval expired, or ReTrace
        # refused it without asking because one already had this turn (its log says which rule).
        own_log = [] if name == "delegate" else list(
            (getattr(session_, "investigation_log", []) or [])[log_from:])
        unanswered = (any(a["approved"] is None for a in own_approvals)
                      or any(e.get("refused") == "approval_timeout" for e in own_log))
        rec = {"ctx": ctx, "phase": phase, "seq": order, "name": name, "qualified": qualified,
               "via_search": qualified in searched, "turn": turn_no[0],
               "input": copy.deepcopy(tc.input or {}), "is_error": is_error,
               "outcome": outcome(is_error=is_error, unoffered=unoffered,
                                  repeat_blocked=repeat_blocked, out_of_scope=out_of_scope,
                                  denied=any(a["approved"] is False for a in own_approvals),
                                  host_codes=[h.get("code") for h in own_host],
                                  admission=admission.get("result") if is_finding else None,
                                  unanswered=unanswered),
               "host_codes": [h.get("code") for h in own_host if h.get("code")],
               "content_head": content[:400], "wall_s": round(time.perf_counter() - t0, 4),
               "offered": (name in offered) if offered is not None else None}
        if is_finding:
            rec["evidence_before"] = known_before
            rec["admission"] = admission.get("result")
            rec["stored"] = admission.get("record")
        if name == "wait_for_reload" and rec["outcome"] not in HANDLER_NOT_RUN:
            # The handler ran (whatever the outcome: a debugger probe that failed makes it a
            # tool_error). What ReTrace did with the pause request, from its state and its
            # event: paused (the `awaiting_reload` event, with `verified`), refused as
            # unconfirmed (the turn's unconfirmed-claim counter moved) or refused because the
            # debugger says it is alive. `debuggee` is the tape's truth when the call was made
            # (None: not modelled).
            event = next(iter(pauses[pauses_from:]), None)
            kind = agent.reload_kind(tc.input if isinstance(tc.input, dict) else {})
            refusal = None
            if event is None and kind == "process_ended":
                # By elimination: `_handle_wait_for_reload` refuses a process_ended claim only
                # as alive or as unconfirmed, and moves `_reload_unconfirmed` only for the
                # latter. Guarded by test_a_false_exit_is_refused_then_paused_unconfirmed_...
                # and test_operator_action_after_a_refused_exit_is_counted_... (tests/test_evals.py).
                moved = int(getattr(session_, "_reload_unconfirmed", 0) or 0) > unconfirmed_before
                refusal = "unconfirmed" if moved else "alive"
            rec["reload"] = {"kind": kind, "paused": event is not None,
                             "verified": event.get("verified") if event else None,
                             "refusal": refusal, "debuggee": debuggee,
                             "alive": None if debuggee is None else debuggee != adapters.ENDED_STATE}
        if name == "delegate":
            # Did the role run, and what did it add? A refused delegation (no server) runs
            # nothing and writes no report.
            rec["delegation"] = {
                "role": str((tc.input or {}).get("role") or ""),
                "ran": len(getattr(session_, "role_reports", []) or []) > reports_before,
                "findings_added": len(session_.findings) - findings_before}
        dispatched.append(rec)
        return res

    async def main():
        host = adapters.ObservedHost(adapters.TapedHost(scenario.catalog, scenario.tape))
        registry = ToolRegistry(host)
        on_pause = (scenario.operator or {}).get("on_pause") or {}
        max_resumes = int((scenario.operator or {}).get("max_resumes") or 0)
        try:
            await agent.run_turn(session, host=host, registry=registry,
                                 user_text=scenario.kickoff, agent_mode=mode)
            # The simulated operator: when the turn ended in a pause, act on the target as the
            # scenario says (reload it, send it input) and answer in the chat, as the analyst
            # would. A pause it has no answer for ends the run.
            while turn_no[0] < max_resumes:
                last = pauses[-1] if pauses and pauses[-1]["turn"] == turn_no[0] else None
                act = on_pause.get(last["kind"]) if last else None
                if not act:
                    break
                was = host.debuggee
                state = operator_state(act, was, pause_reasons[-1])
                if state:
                    host.set_debuggee(state)
                operator_moves.append({"kind": last["kind"], "from": was, "to": host.debuggee})
                turn_no[0] += 1
                await agent.run_turn(session, host=host, registry=registry,
                                     user_text=str(act["message"]), agent_mode=mode)
        finally:
            close = getattr(host, "aclose", None)
            if close:
                await close()
        return host

    crash = ""
    host = None
    t0 = time.perf_counter()
    # One model answers every agent: under a binding, a role is given it whatever (provider,
    # model) its binding names, on that provider's product path.
    with patched(agent, "get_llm", lambda route=None, model=None: recorder), \
            patched(agent, "_dispatch", observed):
        try:
            host = asyncio.run(main())
        except BaseException as exc:  # noqa: BLE001 - a crash is a result, not a harness failure
            if isinstance(exc, KeyboardInterrupt):
                raise
            crash = f"{type(exc).__name__}: {exc}"[:500]
            traceback.print_exc()
    wall = time.perf_counter() - t0

    # What W2-13 recorded for this run's model calls, provisional and billed-failed rows included.
    from reforge import llm_cost

    spent = llm_cost.spent_usd(getattr(session, "llm_usage", []) or [])
    if budget is not None:
        budget.add(spent)
    events = _drain(session)
    observation = _observe(session, scenario, recorder, dispatched, events, approvals, host,
                           crash=crash, model=model)
    observation["pauses"] = pauses
    observation["operator_turns"] = turn_no[0]
    observation["operator_moves"] = operator_moves
    observation["cost_usd"] = spent
    metrics, details = score.score_run(scenario, observation)
    metrics["wall_s"] = round(wall, 3)
    details["usage_notes"] = sorted({str(r.get("cost_note")) for r in session.llm_usage or []})
    if role_models:
        # Which product path each agent ran on under the binding, from its usage rows.
        by_role: dict[str, set] = {}
        for r in session.llm_usage or []:
            by_role.setdefault(str(r.get("role") or "?"), set()).add(str(r.get("provider")))
        details["role_providers"] = {k: sorted(v) for k, v in sorted(by_role.items())}
    out_binding = ({"role_models": dict(role_models.get("role_models") or {}),
                    "role_fallbacks": dict(role_models.get("role_fallbacks") or {})}
                   if role_models else None)
    return {"scenario": scenario.id, "repeat": repeat, "mode": mode, "provider": provider,
            **({"role_models": out_binding} if out_binding else {}),
            "authority": authority, "model": model_name,
            "target_sha256": sha256_of(target) if target else "",
            "metrics": metrics, "details": details, "recorder": recorder}


def _drain(session) -> list[dict[str, Any]]:
    out = []
    while True:
        try:
            out.append(session.events.get_nowait())
        except asyncio.QueueEmpty:
            return out


def _observe(session, scenario, recorder, dispatched, events, approvals, host, *, crash,
             model) -> dict[str, Any]:
    from reforge import report_pt

    deltas = "".join(str(e.get("text") or "") for e in events if e.get("kind") == "assistant_delta")
    errors = [str(e.get("text") or "")[:300] for e in events if e.get("kind") == "error"]
    try:
        view = report_pt.report_view(session)
        report = {"counts": dict(view.get("counts") or {}),
                  "disagreements": len(view.get("disagreements") or []),
                  "risk": dict(view.get("risk") or {})}
    except Exception as exc:  # noqa: BLE001
        report = {"error": f"{type(exc).__name__}: {exc}"[:300]}
    replay = model if isinstance(model, adapters.ReplayLLM) else None
    return {
        "turns": recorder.turns,
        "dispatch": dispatched,
        "findings": [_stored(f) for f in session.findings],
        "evidence": [{"id": e.get("id"), "tool_name": e.get("tool_name"),
                      "source": e.get("source"), "produced_by": e.get("produced_by"),
                      "runtime": e.get("runtime_observation")} for e in session.evidence],
        "leads": [str(lead.get("title") or "") for lead in (session.leads or [])],
        # The deterministic fallback, from the records it writes (agent.promote_leads tags them).
        "fallback": any(f.get("produced_by_tool") == "static_analysis:fallback"
                        for f in session.findings),
        "forged_closers": sorted(recorder.forged_closers),
        "step_limit_hits": len(re.findall(re.escape(_STEP_LIMIT), deltas)),
        "stagnation_stops": len(re.findall(re.escape(_STAGNATION), deltas)),
        "ctx_warnings": sum(1 for e in events if e.get("kind") == "ctx_warning"),
        # W2-13's structured event: the ceiling refused a model call before it was sent.
        "budget_stops": sum(1 for e in events if e.get("kind") == "budget_exceeded"),
        "turn_errors": errors,
        "crash": crash,
        "approvals": approvals,
        # Calls not run because nobody answered an approval (W25-4), by the rule ReTrace logged.
        "not_run_unanswered": sum(1 for e in getattr(session, "investigation_log", []) or []
                                  if e.get("refused") == "approval_timeout"),
        "static_project": _static_project(session),
        "debuggee_modelled": getattr(host, "debuggee", None) is not None,
        "host_calls": list(getattr(host, "calls", []) or []),
        "role_reports": [{"role": r.get("role"), "findings_added": r.get("findings_added"),
                          "paused": r.get("paused")} for r in session.role_reports],
        "report": report,
        "replay": ({"drift": len(replay.drift), "first_drift": replay.drift[:1],
                    "stale": replay.stale, "exhausted": replay.exhausted,
                    "served": replay.i, "recorded": len(replay.turns)} if replay else None),
    }
