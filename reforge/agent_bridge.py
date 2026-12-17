"""External-agent bridge: lets an agent that runs *outside* ReTrace use ReTrace as its system of record.

ReTrace's own loop (`agent.py`) records evidence for every MCP call it dispatches and writes
findings through `session.add_finding()`. An external harness - Claude Code with its own subagents
and its own MCP connections - makes the same tool calls without passing through `MCPHost`, so
none of that happened: its findings and evidence lived in files ReTrace never saw.

These routes close that gap without a second code path:

* evidence posted here goes through `evidence.make()` + `session.add_evidence()` (redacted with the
  evidence-preserving `ingest` profile of `redact.redact` and the project's fingerprint key,
  deduped, raw output stored outside the record), as `agent._dispatch` does for its own calls, but
  stamped `produced_by: bridge`: ReTrace did not run that tool, so a posted record can support a
  static confirmation and never a runtime one (ADR 0007 §3);
* findings go through `session.add_finding(origin=llm)`, i.e. `engine.intake.admit()`, under the
  same rules as ReTrace's own model (ADR 0006 as amended by ADR 0007):
  - with `finding_authority = llm` (the default) the external model's status, severity and CVSS
    vector stand for its own findings, and the engine's verdict is stored next to them as
    `deterministic_review`; with `deterministic` the gate caps them and the model enriches prose;
  - in both modes, CONFIRMED needs at least one cited evidence id resolving to a tool record
    (otherwise HTTP 422 and nothing is stored), CONFIRMED_DYNAMIC needs a runtime record the
    host produced (otherwise it is stored as CONFIRMED_STATIC with `status_capped_note`), proof
    fields in the posted finding (`evidence_bundle`, `runtime_observed`, `fingerprints`) are
    ignored and listed in `blocked_enrichment`, and a change to a finding the model does not own
    (an analyst's or an analyzer's) is stored as `model_dispute`, not applied;
* the analysis meta-tools (`record_dataflow`, `exploitability`, `vuln_checklist`,
  `attack_surface`, `consult_methodology`, `workflow_status`) call the very handlers the internal
  agent uses.

Writes are refused while ReTrace's own agent is running a turn on the same project, so two brains
never interleave writes into one session.
"""
from __future__ import annotations

import re
from typing import Annotated, Any, Literal

from fastapi import Request
from pydantic import BaseModel, Field, model_validator

from .identity import Permission

#: Analysis meta-tools an external agent may call, mapped to the handler in `agent.py`.
META_TOOLS = ("record_dataflow", "exploitability", "vuln_checklist", "attack_surface",
              "consult_methodology", "workflow_status")

#: The writer tag of the bridge's findings (`intake.model_writer`): "llm:bridge".
BRIDGE_ROLE = "bridge"
_MAX_RAW = 400_000          # hard cap on one posted tool output (the excerpt cap still applies)
#: A posted tool name: what an MCP client reports (`mcp__server__tool`), or `manual:<label>` for
#: output the analyst pasted. Nothing else, so the name resolves as the gateway reads it.
_TOOL_NAME = re.compile(r"[A-Za-z0-9_-]{1,200}")
_MANUAL_NAME = re.compile(r"manual:[A-Za-z0-9_.-]{1,80}")


def _manual_label_problem(label: str) -> str:
    """"" when a `manual:` label is acceptable, else why not (W2-16 R1).

    A label is the analyst's description of pasted text, not a tool name. One that looks like a
    tool (`__`) or names a server (`x64dbg_breakpoint_args`) would read as that tool's output to
    every check that keys on names, the workflow's "dynamic evidence" among them."""
    from . import config, mcp_manifest

    low = label.casefold()
    if "__" in low:
        return "a manual: label may not contain '__' (it would read as a tool name)"
    names = set(mcp_manifest.registry().servers()) | set(config.load_server_config())
    names |= {"x64dbg", "procmon", "tshark", "ghidra", "dynamic_analysis", "mcp"}
    names -= {"builtin"}
    hit = next((n for n in sorted(names) if n and n.casefold() in low), "")
    if hit:
        return (f"a manual: label may not name a server ({hit}): describe what was pasted "
                "(e.g. manual:icacls), not which tool printed it")
    return ""


def _project(request: Request, pid: str, permission, *, write: bool):
    """Permission + project visibility (server.require_project), and the busy check for writes."""
    from .server import APIError, require_project

    actor, session = require_project(request, pid, permission)
    if write and getattr(session, "busy", False):
        raise APIError("project_busy",
                       "ReTrace's own agent is running a turn on this project; retry when it ends",
                       status=409)
    return actor, session


def _persist(session) -> None:
    """Persist, translating a stale write into a 409 the caller can retry."""
    from . import db
    from .server import APIError

    try:
        session.persist()
    except db.StaleWrite as exc:
        raise APIError("stale_write", f"the project changed underneath this write: {exc}",
                       status=409) from exc


# --------------------------------------------------------------------------- evidence
class EvidenceIn(BaseModel):
    tool: str = Field(..., description="Qualified tool name as the agent saw it, e.g. mcp__ghidra__decompile_function")
    args: dict[str, Any] = Field(default_factory=dict)
    output: str = ""
    agent: str = ""                       # which external agent/subagent produced it
    is_error: bool = False


def _server_of(tool: str) -> str:
    """`mcp__ghidra__decompile_function` / `ghidra__decompile_function` -> `ghidra`."""
    parts = [p for p in tool.split("__") if p]
    if len(parts) >= 3 and parts[0] == "mcp":
        return parts[1]
    return parts[0] if parts else "mcp"


async def post_evidence(pid: str, body: EvidenceIn, request: Request):
    """Record one external tool call as evidence. Returns its stable id (E-NNNN) to cite in findings."""
    from . import evidence, execution, policy
    from .redact import project_key, redact
    from .server import APIError

    _actor, session = _project(request, pid, Permission.EVIDENCE_RECORD, write=True)
    # Ingest profile (W1-5): this output becomes evidence, so digests, byte runs and hex dumps are
    # kept, and secrets are masked with the project's keyed fingerprint. Masked here, once: what
    # is stored is what the investigation log, the SPA, the client report, the hand-off export
    # and `retrace_list_evidence` (which returns the summary to the external agent) show. Only
    # text sent to a remote model is redacted again, with the outbound profile.
    out = redact((body.output or "")[:_MAX_RAW], profile="ingest", fp_key=project_key(pid))
    if not (_TOOL_NAME.fullmatch(body.tool or "") or _MANUAL_NAME.fullmatch(body.tool or "")):
        # A name the gateway would not resolve as written (`DebugRun `, a dot, a slash) could
        # resolve to a lower class than the tool it names (W2-16 F2).
        raise APIError("bad_tool_name",
                       "tool must be letters, digits, '_' and '-' (e.g. "
                       "mcp__ghidra__decompile_function), or manual:<label> for pasted output",
                       status=422)
    pasted = bool(_MANUAL_NAME.fullmatch(body.tool))
    if pasted:
        why = _manual_label_problem(body.tool.split(":", 1)[1])
        if why:
            raise APIError("bad_tool_name", why, status=422)
    server = _server_of(body.tool)
    qualified = f"{server}__{body.tool.split('__')[-1]}"
    # A static project never runs the target (W2-16). The harness calls its own MCP servers, so
    # ReTrace cannot stop the run; what it controls is the project: the call is logged as
    # refused, its output is not kept, and the harness is told why. The decision is the
    # gateway's: only a tool it allows, whose class does not run the target, and that is a plain
    # read if its server ships no manifest. Pasted output (`manual:*`) proves nothing about
    # what ran, so a static project takes none from the bridge (R1); the analyst can still
    # upload a file as an artifact.
    mode = getattr(session, "mode", None)
    if pasted:
        static = execution.normalise_mode(mode) == execution.STATIC_MODE
        refusal = execution.STATIC_MODE_REFUSAL if static else ""
    else:
        refusal = execution.static_refusal(policy.risk_class(qualified), mode, qualified)
    if refusal:
        text = refusal + " The output was not recorded as evidence."
        session.log_tool(qualified, body.args, text, True, None, refused="static_mode",
                         produced_by=evidence.PRODUCED_BY_BRIDGE, pasted=pasted)
        _persist(session)
        raise APIError("static_mode", text, status=409)
    session.log_tool(qualified, body.args, out, body.is_error, True,
                     produced_by=evidence.PRODUCED_BY_BRIDGE, pasted=pasted)
    # A legacy HTTP bridge (ghidra, x64dbg) reports a failed call as text, not `isError`: the
    # same test the MCP host uses keeps "Request failed: ..." from becoming citable (W2-5).
    if body.is_error or not out.strip() or evidence.is_failed_reply(server, out):
        _persist(session)
        return {"evidence_id": None, "recorded": False,
                "reason": "error or empty output is logged, not kept as evidence"}
    loc: dict[str, Any] = {}
    for key in ("name", "function_name"):
        if body.args.get(key):
            loc["function"] = str(body.args[key])
    for key in ("address", "addr", "function_address"):
        if body.args.get(key):
            loc["address"] = str(body.args[key])
    first = out.strip().splitlines()[0][:200]
    ev = evidence.make(source=server, tool_name=body.tool,
                       summary=f"{body.tool}: {first}", raw=out, location=loc,
                       truncated=len(body.output or "") > _MAX_RAW,
                       produced_by=evidence.PRODUCED_BY_BRIDGE)
    if body.agent:
        ev["external_agent"] = body.agent[:80]
    if pasted:
        # Pasted text: never runtime evidence and never "dynamic work" (ADR 0007, W2-16 R1). The
        # runtime flag is already false for every bridge record (`evidence.make`).
        ev["pasted"] = True
    eid = session.add_evidence(ev, raw_full=out)
    _persist(session)
    await session.emit("evidence", evidence={**ev, "id": eid})
    return {"evidence_id": eid, "recorded": True}


# --------------------------------------------------------------------------- findings
class FindingIn(BaseModel):
    finding: dict[str, Any]
    agent: str = ""


async def post_finding(pid: str, body: FindingIn, request: Request):
    """Propose or update a finding through write-time admission (origin=llm).

    The response says what admission did with it: the stored status (with `status_capped_note`
    when it differs from the proposal), the engine's verdict in `deterministic_review`, evidence
    ids that did not resolve, `blocked_enrichment` for every field admission refused to take, and
    `model_dispute` when the finding belongs to someone else. A CONFIRMED claim without a cited
    tool record is answered with 422 and the gap named; nothing is stored.
    """
    from .engine import intake
    from .server import APIError

    _actor, session = _project(request, pid, Permission.FINDING_WRITE, write=True)
    tool = "external:" + (body.agent or "agent")[:60]
    # Read the cited records for the grounded review off the event loop (W2-9).
    import asyncio

    from .engine import grounding as _grounding
    refs = body.finding.get("evidence_refs")
    await asyncio.to_thread(_grounding.prewarm, session,
                            refs if isinstance(refs, (list, tuple)) else [])
    try:
        # The bridge is one writer of its own (batch 31): `llm:bridge`, so a team role's write
        # on its finding, or its write on a role's, is a dispute like any other role's.
        added, stored = session.admit_finding(dict(body.finding), origin=intake.ORIGIN_LLM,
                                              tool=tool, model_role=BRIDGE_ROLE)
    except intake.FindingRejected as exc:
        raise APIError("finding_rejected", str(exc), status=422,
                       fields=[{"loc": [exc.field or "finding"], "msg": exc.reason}]) from exc
    _persist(session)
    # The admitted record, never the posted body: a harness's `id`, `updated_at`,
    # `evidence_refs` or `analyst_review` must not reach the SPA's case file (W3-2 review H1).
    await session.emit("finding", finding=dict(stored), updated=not added)
    return {"created": added, "finding": _finding_view(stored or {})}


def _finding_view(f: dict[str, Any]) -> dict[str, Any]:
    keep = ("id", "title", "location", "cwe", "status", "declared_status", "severity",
            "potential_severity", "confirmed_severity", "confidence", "cvss_vector", "cvss_error",
            "evidence_refs", "unresolved_evidence_refs", "blocked_enrichment", "validation_gaps",
            "origin", "produced_by_tool", "status_capped_note", "deterministic_review",
            "model_dispute", "model_enrichment", "analyst_review", "analyst_uncited")
    return {k: f[k] for k in keep if k in f}


async def list_findings(pid: str, request: Request, status: str = "", min_severity: str = ""):
    """Findings in their admitted (canonical) shape, optionally filtered."""
    _actor, session = _project(request, pid, Permission.PROJECT_READ, write=False)
    order = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
    floor = order.index(min_severity.upper()) if min_severity.upper() in order else 0
    out: list[dict[str, Any]] = []
    for f in session.findings:
        if status and str(f.get("status", "")).lower() != status.lower():
            continue
        sev = str(f.get("severity", "INFO")).upper()
        if sev in order and order.index(sev) < floor:
            continue
        out.append(_finding_view(f))
    return {"findings": out, "count": len(out)}


# --------------------------------------------------------------------------- meta-tools
class MetaIn(BaseModel):
    args: dict[str, Any] = Field(default_factory=dict)
    agent: str = ""


async def call_meta_tool(pid: str, name: str, body: MetaIn, request: Request):
    """Run one of ReTrace's analysis meta-tools with the same handler its own agent uses."""
    from . import agent as _agent
    from .server import APIError

    if name not in META_TOOLS:
        raise APIError("not_found", f"unknown agent tool {name!r}; available: {list(META_TOOLS)}",
                       status=404)
    writes = name == "record_dataflow" or (name == "workflow_status" and bool(body.args.get("set")))
    _actor, session = _project(request, pid, Permission.EVIDENCE_RECORD, write=writes)
    # For the harness egress gate: a read-only meta-tool whose answer is withheld must not be
    # called "applied, do not repeat" (review L7).
    request.state.egress_write = writes
    args = dict(body.args)
    if name == "workflow_status":
        from . import workflow as _wf
        if args.get("set") and not _wf.set_phase(session, str(args["set"])):
            raise APIError("bad_request", "unknown workflow phase", status=400)
        if writes:
            _persist(session)
        return {"result": _wf.guidance(session)}
    handler = {
        "record_dataflow": _agent._handle_record_dataflow,
        "exploitability": _agent._handle_exploitability,
        # The harness is no role and no run: never read or recorded as one running in this
        # project at the time (its own egress gate judges what it hands over).
        "vuln_checklist": lambda s, a: _agent._handle_vuln_checklist(s, a, role=None, run=None,
                                                                      ctx={}),
        "attack_surface": _agent._handle_attack_surface,
        "consult_methodology": _agent._handle_consult,
    }[name]
    try:
        text = await handler(session, args)
    except _agent.DataflowIncomplete as exc:
        # Nothing was stored: the caller named no source or no sink (R2-06).
        raise APIError("bad_request", str(exc), status=422)
    if writes:
        _persist(session)
    return {"result": text}


#: Route templates added by this module. Declared again, by hand, in route_policy.ROUTE_PERMISSIONS:
#: the authorization surface stays readable in one table (and the route-policy tests check both).
ROUTES = {
    ("POST", "/api/projects/{pid}/evidence"): Permission.EVIDENCE_RECORD.value,
    ("POST", "/api/projects/{pid}/findings"): Permission.FINDING_WRITE.value,
    ("GET", "/api/projects/{pid}/findings"): Permission.PROJECT_READ.value,
    ("POST", "/api/projects/{pid}/agent-tools/{name}"): Permission.EVIDENCE_RECORD.value,
    ("POST", "/api/egress/harness"): Permission.EGRESS_DECLARE.value,
}


# --------------------------------------------------------------------------- harness egress
#: Bounds on a declaration. A declaration is a statement of shape, and a shape past these is not
#: one `retrace_mcp` can produce (its results are cut to 14,000 characters; a raw export file is
#: declared at its size, capped here).
_DECL_MAX_CHARS = 50_000_000
_DECL_RATE = 240                      # declarations per principal per minute
_DECL_WINDOW_S = 60.0
_decl_times: dict[str, list[float]] = {}


class HarnessEgressIn(BaseModel):
    """What `servers/retrace_mcp.py` is about to hand the external harness: its shape, never the
    payload (the ledger records shape and provenance only)."""
    model_config = {"extra": "forbid"}

    tool: str = Field(..., min_length=1, max_length=80, pattern=r"^[A-Za-z0-9_.:-]+$")
    project_id: str = Field("", max_length=64, pattern=r"^[A-Za-z0-9_-]*$")
    data_class: Literal["metadata", "findings", "derived_analysis", "artifact_bytes"]
    payload_chars: int = Field(0, ge=0, le=_DECL_MAX_CHARS)
    sent_chars: int = Field(0, ge=0, le=_DECL_MAX_CHARS)
    redactions: int = Field(0, ge=0, le=_DECL_MAX_CHARS)

    @model_validator(mode="after")
    def _consistent(self) -> HarnessEgressIn:
        # Each mask is ten characters of what was sent.
        if self.redactions * len("[REDACTED]") > max(self.sent_chars, 0):
            raise ValueError("redactions exceed what sent_chars can hold")
        return self


def _rate_limited(subject: str) -> bool:
    """A sliding one-minute window per principal, separate from the API-wide limit."""
    import time

    now = time.monotonic()
    times = [t for t in _decl_times.get(subject, []) if now - t < _DECL_WINDOW_S]
    limited = len(times) >= _DECL_RATE
    if not limited:
        times.append(now)
    _decl_times[subject] = times
    return limited


async def harness_egress(body: HarnessEgressIn, request: Request):
    """Decide and record one read the external harness is about to receive.

    The harness (Claude Code or any MCP client) is a model client: what `retrace_mcp` returns
    becomes part of a prompt its model provider receives. ReTrace does not know where that model
    runs, so it is classified as remote, through the same profile decision as ReTrace's own
    providers, and recorded in the egress ledger. `retrace_mcp` withholds the content when this
    answers `allowed: false`.
    """
    from . import config, model_gateway
    from .server import APIError, require_body_project

    # The route's declared permission is its own (`egress:declare`): writing to the egress ledger
    # is not the same act as reading a project. A named project must also be one the caller may
    # see (W1-12's shared body check; an empty project_id is skipped, the permission still holds).
    actor, _sessions = require_body_project(request, body, required=False)
    if _rate_limited(getattr(actor, "subject", "") or "?"):
        raise APIError("rate_limited", "too many egress declarations; retry in a minute",
                       status=429)
    declared = model_gateway.DataClass(body.data_class)
    endpoint = model_gateway.Endpoint("external_harness", remote=True)
    # Decided under the named project's profile (its override, ADR 0009 D3); with no project,
    # under the narrowest of the install's and every project's (`server._harness_scope`).
    from .server import _harness_scope
    scope = _sessions.get("project_id") or _harness_scope("", ("POST", "/api/egress/harness"))
    with model_gateway.session_scope(scope):
        decision = model_gateway.evaluate("", provider="external_harness", model="",
                                          purpose=f"harness:{body.tool}", cfg=config,
                                          declared=declared, endpoint=endpoint)
    decision.payload_chars = body.payload_chars
    decision.extra.update(redactions=body.redactions,
                          sent_chars=body.sent_chars if decision.allowed else 0,
                          project=body.project_id,
                          principal=actor)
    if decision.allowed:
        decision.redacted_chars = max(0, body.payload_chars - body.sent_chars)
    is_harness = getattr(actor, "is_harness", None)
    if callable(is_harness) and is_harness():
        # The harness token's reads were already decided and recorded in the egress ledger by
        # the server as they were served (`harness.release`, owner decision Q1). This
        # declaration is retrace_mcp's narrower statement of what it handed its model: still
        # decided under the profile (retrace_mcp withholds on `allowed: false`), audited, and
        # not counted a second time as egress.
        from . import audit

        entry = {k: v for k, v in decision.as_ledger_entry().items()
                 if k not in ("principal", "project", "outcome")}
        audit.record("harness.declared", principal=actor, project_id=body.project_id,
                     outcome="ok" if decision.allowed else "denied", **entry)
    else:
        model_gateway.record(decision)
    return {"allowed": decision.allowed, "reason": decision.reason,
            "profile": decision.profile.value, "data_class": decision.data_class.value}


#: Longest id a lead or call-site id can be (`leads.lead_id`, `leads.callsite_id`: 14).
_LEAD_ID_MAX = 40


class PromoteIn(BaseModel):
    """Which leads to record as findings (W3-2). Without a body: every pending lead (the
    deterministic fallback on demand). `lead_ids`: chosen pending leads (`L-...`, from the
    project payload's `leads`). `callsite`: one located call site (`C-...`, the `lead_id` of a
    row in `GET .../source-to-sink`'s `located`). A body naming neither is refused: an empty
    selection must not mean "everything" (W3-2 review S4). The server re-derives each lead from
    its id; the content of a promoted finding is never taken from the request."""
    model_config = {"extra": "forbid"}

    lead_ids: list[Annotated[str, Field(max_length=_LEAD_ID_MAX)]] = Field(
        default_factory=list, max_length=500)
    callsite: str | None = Field(None, max_length=_LEAD_ID_MAX)


async def promote_leads_route(pid: str, request: Request, body: PromoteIn | None = None):
    """Record pending leads (all, or the chosen ones) or one located call site as findings,
    through admission with the analyzer's origin. Answers counts and ids only.

    The records are read off the event loop (located call sites, the grounded review's
    caches); the session is changed on the loop, and restored when it cannot be saved."""
    import asyncio
    import copy

    from . import agent as _agent
    from . import audit
    from . import leads as _leads
    from .engine import grounding as _grounding
    from .server import APIError

    actor, session = _project(request, pid, Permission.FINDING_WRITE, write=True)
    if body is not None and not (body.lead_ids or body.callsite):
        raise APIError("validation_error", "name lead_ids or a callsite; send no body to record "
                       "every pending lead", status=422,
                       fields=[{"loc": ["body"], "msg": "empty selection"}])
    rows = None
    refs: list[str] = []
    if body is not None and body.callsite:
        rows = await asyncio.to_thread(_leads.located_rows, session)
        refs += [str(r) for row in rows if row.get("lead_id") == body.callsite
                 for r in row.get("evidence_refs") or []]
    for lead in getattr(session, "leads", None) or []:
        if isinstance(lead, dict) and (body is None or _leads.lead_id(lead) in body.lead_ids):
            refs += [str(r) for r in lead.get("evidence_refs") or []]
    await asyncio.to_thread(_grounding.prewarm, session, refs)
    if getattr(session, "busy", False) or (
            getattr(session, "task", None) is not None and not session.task.done()):
        # A turn started while the records were read: no write interleaves with it.
        raise APIError("project_busy",
                       "ReTrace's own agent is running a turn on this project; retry when it ends",
                       status=409)
    saved_leads = copy.deepcopy(getattr(session, "leads", None) or [])
    saved_findings = copy.deepcopy(session.findings)

    def _save() -> None:
        try:
            _persist(session)
        except BaseException:
            session.leads = saved_leads
            session.findings[:] = saved_findings
            raise

    if body is None:
        n = _agent.promote_leads(session, "requested by the operator", automatic=False)
        _save()
        audit.record("lead.promote", principal=actor, project_id=pid, scope="all", promoted=n)
        return {"promoted": n}
    records, missing = _leads.promote(session, lead_ids=body.lead_ids, callsite=body.callsite,
                                      reason="requested by the operator", located=rows)
    if records:
        _save()
        for rec in records:
            await session.emit("finding", finding=dict(rec), updated=False)
    audit.record("lead.promote", principal=actor, project_id=pid,
                 scope="callsite" if body.callsite else "selected", promoted=len(records),
                 not_promoted=len(missing))
    return {"promoted": len(records),
            "finding_ids": [str(r.get("id") or "") for r in records],
            "not_promoted": missing}


async def list_roles(request: Request):
    """Team-mode roles available on this install (built-in, the analyst's role files and the
    install's library roles). `?project=<pid>` adds that project's library roles and resolves
    each binding for the project; a project the caller may not read is answered 404."""
    from . import team
    from .server import require, require_project, role_entry
    pid = request.query_params.get("project")
    if pid:
        _actor, session = require_project(request, pid, Permission.PROJECT_READ)
        return {"roles": [role_entry(r, session) for r in team.roles_for(session).values()]}
    require(request, Permission.PROJECT_READ)
    return {"roles": [role_entry(r) for r in team.load_roles().values()]}


def register(app) -> None:
    """Add the bridge routes to `app` directly.

    Not `include_router`: recent FastAPI releases wrap an included router in a single opaque
    entry of `app.router.routes`, and ReTrace's default-deny middleware resolves the route
    template by walking that list. Registering on the app keeps every bridge path visible to the
    policy check (and to tests/test_route_policy.py) on any FastAPI version.
    """
    app.post("/api/projects/{pid}/evidence")(post_evidence)
    app.post("/api/projects/{pid}/findings")(post_finding)
    app.get("/api/projects/{pid}/findings")(list_findings)
    app.post("/api/projects/{pid}/agent-tools/{name}")(call_meta_tool)
    app.post("/api/projects/{pid}/leads/promote")(promote_leads_route)
    app.get("/api/roles")(list_roles)
    app.post("/api/egress/harness")(harness_egress)
