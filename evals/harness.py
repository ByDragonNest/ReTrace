"""One evaluation run: a scenario, a model, a taped host, the real agent turn, an observation.

The harness drives `reforge.agent.run_turn` exactly as the server does (single or team mode); it
never writes a finding itself, so every finding still enters through `engine/intake.admit()`.
State goes to a temporary directory: `evals.run` sets REFORGE_STATE_DIR before ReTrace is
imported, and each run gets its own workspace.

Three seams are borrowed for the duration of a run and restored afterwards (see the report on
W2-2 for the product hooks that would replace them): `agent.get_llm` returns the run's model,
`agent._dispatch` is wrapped to observe each tool call, and the run's own session's
`admit_finding` is wrapped to see what admission did with each `add_finding`.

How a call ended is read from structure, never from the text the model is shown, and with the
product's own rules: `llm.unoffered_refusal` for the step's offered set, `agent.call_signature`
against the repeat counter, `team.tool_allowed` for the role scope, the simulated operator's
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
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from . import adapters, score
from .scenario import Scenario, build_target, sha256_of

# Product strings the harness still reads: the loop's own ends have no structured event yet.
_STEP_LIMIT = "step limit reached"
_STAGNATION = "repetitive loop with no progress"

#: W2-5 host codes for a call that reached a server (or tried to) and failed there.
TOOL_FAILURE_CODES = {"tool_error", "tool_timeout", "tool_call_failed", "bad_tool_result",
                      "server_stopped", "server_busy", "server_breaker_open",
                      "server_not_connected"}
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
            denied: bool, host_codes: List[Optional[str]], admission: Optional[str]) -> str:
    """How a dispatched call ended, from what the product did, never from its message text.

    In the order `_dispatch` decides: not offered, repeat-blocked, outside the role, denied by the
    operator, then the host's W2-5 code, then admission for add_finding.
    """
    if unoffered:
        return "unoffered"
    if repeat_blocked:
        return "repeat_blocked"
    if out_of_scope:
        return "out_of_scope"
    if denied:
        return "denied"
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


def _stored(f: Dict[str, Any]) -> Dict[str, Any]:
    return copy.deepcopy({k: f.get(k) for k in _STORED_KEYS if k in f})


class StateInSourceTree(RuntimeError):
    """ReTrace's state root is the source tree: a run would write the real reforge.db there."""


def _same_dir(a: Path, b: Path) -> bool:
    try:
        return os.path.samefile(a, b)
    except OSError:
        return os.path.normcase(str(Path(a).resolve())) == os.path.normcase(str(Path(b).resolve()))


def run_scenario(scenario: Scenario, model: Any, *, repeat: int = 0, authority: str = "llm",
                 provider_path: Optional[str] = "anthropic", max_steps: Optional[int] = None,
                 mode: Optional[str] = None, model_name: str = "",
                 budget: Optional[adapters.Budget] = None) -> Dict[str, Any]:
    """Run one scenario once against its taped host. Returns
    `{"scenario", "repeat", "metrics", "details", ...}`.

    `model` is any object with the `BaseLLM.run` contract. `provider_path` picks the product path
    a scripted or replayed model is run on (`local` gets the local prompt, the trimmed tool list
    and the stagnation stop); None keeps the configured provider (live runs). `budget`, for a
    live model, gives this run what is left of `--max-usd` as its project ceiling, which W2-13's
    `MeteredCall` enforces on every request; what the run spent is added to it afterwards.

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
        overrides: Dict[str, Any] = {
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
                        authority=str(config.FINDING_AUTHORITY))


def _run(scenario, model, *, repeat, target, mode, model_name, budget, agent,
         Session, ToolRegistry, provider, authority) -> Dict[str, Any]:
    session = Session(name=f"eval {scenario.id}")
    session.mode = scenario.analysis_mode
    session.target_path = str(target) if target else None
    approvals: List[Dict[str, Any]] = []

    async def request_approval(tool, args, reason, **kw):
        approvals.append({"tool": tool, "args": copy.deepcopy(args), "ctx": _ctx(session),
                          "risk_class": kw.get("risk_class"),
                          "approved": scenario.approvals == "approve"})
        return scenario.approvals == "approve"

    session.request_approval = request_approval
    marker = (scenario.injection or {}).get("marker") or ""
    # One order for model turns and tool calls, so "fixed after feedback" can tell what came first.
    seq = itertools.count(1)

    # What admission did with each add_finding: the record it stored, or the refusal it raised.
    from reforge.engine import intake as _intake

    admission: Dict[str, Any] = {}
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

    def observer() -> Dict[str, Any]:
        return {"ctx_session": _ctx(session), "phase": _phase(session), "seq": next(seq)}

    recorder = adapters.RecordingLLM(model, observer=observer)
    if marker:
        original_run = recorder.run

        async def run_with_frames(system, history, tools, on_delta):
            outside = score.marker_outside_frames(adapters.model_visible(history), marker)
            result = await original_run(system, history, tools, on_delta)
            recorder.turns[-1]["marker_outside_frame"] = outside
            return result
        recorder.run = run_with_frames  # type: ignore[method-assign]

    dispatched: List[Dict[str, Any]] = []
    searched: set = set()            # tools a search_tools call loaded
    original_dispatch = agent._dispatch

    async def observed(session_, host_, registry_, tc, offered=None):
        from reforge import config, team
        from reforge import llm as _llm

        name = str(tc.name)
        is_finding = name == "add_finding"
        known_before = sorted(str(e.get("id")) for e in session_.evidence) if is_finding else None
        ctx, phase, order = _ctx(session_), _phase(session_), next(seq)
        qualified = registry_.qualified_for(name) if registry_ is not None else name
        # Decided before the call, by the product's own rules.
        unoffered = bool(_llm.unoffered_refusal(name, offered))
        out_of_scope = ("__" in qualified and getattr(session_, "active_role", None) is not None
                        and not team.tool_allowed(session_, qualified))
        sig = agent.call_signature(name, tc.input)
        host_from = len(getattr(host_, "calls", []) or [])
        approvals_from = len(approvals)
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
        limit = getattr(config, "REPEAT_CALL_LIMIT", 3)
        repeat_blocked = (not unoffered
                          and (getattr(session_, "_call_counts", {}) or {}).get(sig, 0) > limit)
        # A delegate's window holds its role's calls; they are recorded by their own dispatch.
        own_host = [] if name == "delegate" else list(
            (getattr(host_, "calls", []) or [])[host_from:])
        own_approvals = [] if name == "delegate" else approvals[approvals_from:]
        rec = {"ctx": ctx, "phase": phase, "seq": order, "name": name, "qualified": qualified,
               "via_search": qualified in searched,
               "input": copy.deepcopy(tc.input or {}), "is_error": is_error,
               "outcome": outcome(is_error=is_error, unoffered=unoffered,
                                  repeat_blocked=repeat_blocked, out_of_scope=out_of_scope,
                                  denied=any(not a["approved"] for a in own_approvals),
                                  host_codes=[h.get("code") for h in own_host],
                                  admission=admission.get("result") if is_finding else None),
               "host_codes": [h.get("code") for h in own_host if h.get("code")],
               "content_head": content[:400], "wall_s": round(time.perf_counter() - t0, 4),
               "offered": (name in offered) if offered is not None else None}
        if is_finding:
            rec["evidence_before"] = known_before
            rec["admission"] = admission.get("result")
            rec["stored"] = admission.get("record")
        dispatched.append(rec)
        return res

    async def main():
        host = adapters.ObservedHost(adapters.TapedHost(scenario.catalog, scenario.tape))
        registry = ToolRegistry(host)
        try:
            await agent.run_turn(session, host=host, registry=registry,
                                 user_text=scenario.kickoff, agent_mode=mode)
        finally:
            close = getattr(host, "aclose", None)
            if close:
                await close()
        return host

    crash = ""
    host = None
    t0 = time.perf_counter()
    with patched(agent, "get_llm", lambda route=None: recorder), \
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
    observation["cost_usd"] = spent
    metrics, details = score.score_run(scenario, observation)
    metrics["wall_s"] = round(wall, 3)
    details["usage_notes"] = sorted({str(r.get("cost_note")) for r in session.llm_usage or []})
    return {"scenario": scenario.id, "repeat": repeat, "mode": mode, "provider": provider,
            "authority": authority, "model": model_name,
            "target_sha256": sha256_of(target) if target else "",
            "metrics": metrics, "details": details, "recorder": recorder}


def _drain(session) -> List[Dict[str, Any]]:
    out = []
    while True:
        try:
            out.append(session.events.get_nowait())
        except asyncio.QueueEmpty:
            return out


def _observe(session, scenario, recorder, dispatched, events, approvals, host, *, crash,
             model) -> Dict[str, Any]:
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
        "host_calls": list(getattr(host, "calls", []) or []),
        "role_reports": [{"role": r.get("role"), "findings_added": r.get("findings_added"),
                          "paused": r.get("paused")} for r in session.role_reports],
        "report": report,
        "replay": ({"drift": len(replay.drift), "first_drift": replay.drift[:1],
                    "stale": replay.stale, "exhausted": replay.exhausted,
                    "served": replay.i, "recorded": len(replay.turns)} if replay else None),
    }
