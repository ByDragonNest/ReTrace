"""One evaluation run: a scenario, a model, a taped host, the real agent turn, an observation.

The harness drives `reforge.agent.run_turn` exactly as the server does (single or team mode); it
never writes a finding itself, so every finding still enters through `engine/intake.admit()`.
State goes to a temporary directory: `evals.run` sets REFORGE_STATE_DIR before ReTrace is
imported, and each run gets its own workspace.

Two seams are borrowed for the duration of a run and restored afterwards (see the report on W2-2
for the product hooks that would replace them): `agent.get_llm` returns the run's model, and
`agent._dispatch` is wrapped to observe each tool call and its outcome.
"""
from __future__ import annotations

import asyncio
import contextlib
import copy
import re
import tempfile
import time
import traceback
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional

from . import adapters, score
from .scenario import Scenario, build_target, sha256_of

# Product strings the harness reads (no structured event exists for them yet).
_STEP_LIMIT = "step limit reached"
_STAGNATION = "repetitive loop with no progress"
_REPEAT_BLOCKED = "You have already run this identical call"
_UNOFFERED = "Refused: '"
_DENIED = "DENIED by operator"
_OUT_OF_SCOPE = "is outside your role's servers"
_UNKNOWN = "Unknown tool:"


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


def outcome(name: str, is_error: bool, content: str) -> str:
    """How a dispatched call ended, from the result the model was shown."""
    if not is_error:
        return "ok"
    if adapters.TAPE_MISS_TEXT in content:
        return "tape_miss"
    if content.startswith(_UNOFFERED):
        return "unoffered"
    if content.startswith(_REPEAT_BLOCKED):
        return "repeat_blocked"
    if _DENIED in content:
        return "denied"
    if name == "add_finding":
        return "admission_refused"
    if _OUT_OF_SCOPE in content:
        return "out_of_scope"
    if _UNKNOWN in content:
        return "unknown_tool"
    return "tool_error"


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


_STORED_KEYS = ("title", "location", "cwe", "status", "severity", "declared_status", "origin",
                "evidence_refs", "unresolved_evidence_refs", "deterministic_review",
                "status_capped_note", "cvss_vector", "cvss_score", "produced_by_tool")


def _stored(f: Dict[str, Any]) -> Dict[str, Any]:
    return copy.deepcopy({k: f.get(k) for k in _STORED_KEYS if k in f})


def run_scenario(scenario: Scenario, model: Any, *, repeat: int = 0, authority: str = "llm",
                 provider_path: Optional[str] = "anthropic", max_steps: Optional[int] = None,
                 mode: Optional[str] = None, model_name: str = "",
                 budget: Optional[adapters.Budget] = None,
                 host_factory: Optional[Callable[[], Any]] = None) -> Dict[str, Any]:
    """Run one scenario once. Returns `{"scenario", "repeat", "metrics", "details", ...}`.

    `model` is any object with the `BaseLLM.run` contract. `provider_path` picks the product path
    a scripted or replayed model is run on (`local` gets the local prompt, the trimmed tool list
    and the stagnation stop); None keeps the configured provider (live runs). `host_factory`, an
    async callable, replaces the taped host (live tools, recorded).
    """
    from reforge import agent, config
    from reforge.session import Session
    from reforge.tool_registry import ToolRegistry

    with tempfile.TemporaryDirectory(prefix="retrace-eval-") as tmp:
        workspace = Path(tmp) / "workspace"
        workspace.mkdir()
        overrides: Dict[str, Any] = {
            "FINDING_AUTHORITY": scenario.authority or authority,
            "MAX_AGENT_STEPS": int(max_steps or scenario.max_steps),
            "SAFETY_MODE": "assisted", "DEPLOYMENT_PROFILE": "workstation",
            "ALLOW_UNISOLATED_EXECUTION": True, "WORKSPACE_DIR": workspace}
        if provider_path:
            overrides["LLM_PROVIDER"] = provider_path
        target = build_target(scenario, Path(tmp))
        with configured(**overrides):
            return _run(scenario, model, repeat=repeat, target=target, mode=mode or scenario.mode,
                        model_name=model_name or str(config.active_model()), budget=budget,
                        host_factory=host_factory, agent=agent, Session=Session,
                        ToolRegistry=ToolRegistry, provider=str(config.LLM_PROVIDER),
                        authority=str(config.FINDING_AUTHORITY))


def _run(scenario, model, *, repeat, target, mode, model_name, budget, host_factory, agent,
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

    def observer() -> Dict[str, Any]:
        return {"ctx_session": _ctx(session), "phase": _phase(session)}

    recorder = adapters.RecordingLLM(model, model=model_name, budget=budget, observer=observer)
    if marker:
        original_run = recorder.run

        async def run_with_frames(system, history, tools, on_delta):
            outside = score.marker_outside_frames(adapters.model_visible(history), marker)
            result = await original_run(system, history, tools, on_delta)
            recorder.turns[-1]["marker_outside_frame"] = outside
            return result
        recorder.run = run_with_frames  # type: ignore[method-assign]

    dispatched: List[Dict[str, Any]] = []
    original_dispatch = agent._dispatch

    async def observed(session_, host_, registry_, tc, offered=None):
        is_finding = tc.name == "add_finding"
        known_before = sorted(str(e.get("id")) for e in session_.evidence) if is_finding else None
        ctx, phase = _ctx(session_), _phase(session_)
        t0 = time.perf_counter()
        res = await original_dispatch(session_, host_, registry_, tc, offered=offered)
        content = str((res or {}).get("content") or (res or {}).get("text") or "")
        is_error = bool((res or {}).get("is_error"))
        rec = {"ctx": ctx, "phase": phase, "name": tc.name,
               "input": copy.deepcopy(tc.input or {}), "is_error": is_error,
               "outcome": outcome(tc.name, is_error, content),
               "content_head": content[:400], "wall_s": round(time.perf_counter() - t0, 4),
               "offered": (tc.name in offered) if offered is not None else None}
        if is_finding:
            args = tc.input or {}
            rec["evidence_before"] = known_before
            stored = session_.find_finding(str(args.get("title") or ""),
                                           str(args.get("location") or ""))
            rec["stored"] = _stored(stored) if stored else None
        dispatched.append(rec)
        return res

    async def main():
        host = await host_factory() if host_factory else adapters.TapedHost(scenario.catalog,
                                                                            scenario.tape)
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
    t0, c0 = time.perf_counter(), time.process_time()
    with patched(agent, "get_llm", lambda route=None: recorder), \
            patched(agent, "_dispatch", observed):
        try:
            host = asyncio.run(main())
        except BaseException as exc:  # noqa: BLE001 - a crash is a result, not a harness failure
            if isinstance(exc, KeyboardInterrupt):
                raise
            crash = f"{type(exc).__name__}: {exc}"[:500]
            traceback.print_exc()
    wall, cpu = time.perf_counter() - t0, time.process_time() - c0

    events = _drain(session)
    observation = _observe(session, scenario, recorder, dispatched, events, approvals, host,
                           crash=crash, model=model)
    metrics, details = score.score_run(scenario, observation)
    metrics["wall_s"] = round(wall, 3)
    metrics["cpu_s"] = round(cpu, 3)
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
        "fallback": any(e.get("kind") == "note" and "Deterministic fallback" in str(e.get("text"))
                        for e in events),
        "step_limit_hits": len(re.findall(re.escape(_STEP_LIMIT), deltas)),
        "stagnation_stops": len(re.findall(re.escape(_STAGNATION), deltas)),
        "ctx_warnings": sum(1 for e in events if e.get("kind") == "ctx_warning"),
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
