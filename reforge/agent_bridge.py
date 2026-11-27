"""External-agent bridge: lets an agent that runs *outside* ReTrace use ReTrace as its system of record.

ReTrace's own loop (`agent.py`) records evidence for every MCP call it dispatches and writes
findings through `session.add_finding()`. An external harness - Claude Code with its own subagents
and its own MCP connections - makes the same tool calls without passing through `MCPHost`, so
none of that happened: its findings and evidence lived in files ReTrace never saw.

These routes close that gap without a second code path:

* evidence posted here goes through `evidence.make()` + `session.add_evidence()` (redacted, deduped,
  raw output stored outside the record), exactly as `agent._dispatch` does for its own calls;
* findings go through `session.add_finding(origin=llm)`, i.e. `engine.intake.admit()`: an external
  model may propose and enrich prose, but status, severity, CVSS and confidence stay with the
  deterministic gate - the same rule ReTrace applies to its own model;
* the analysis meta-tools (`record_dataflow`, `exploitability`, `vuln_checklist`,
  `attack_surface`, `consult_methodology`, `workflow_status`) call the very handlers the internal
  agent uses.

Writes are refused while ReTrace's own agent is running a turn on the same project, so two brains
never interleave writes into one session.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import Request
from pydantic import BaseModel, Field

from .identity import Permission

#: Analysis meta-tools an external agent may call, mapped to the handler in `agent.py`.
META_TOOLS = ("record_dataflow", "exploitability", "vuln_checklist", "attack_surface",
              "consult_methodology", "workflow_status")

_MAX_RAW = 400_000          # hard cap on one posted tool output (the excerpt cap still applies)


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
    args: Dict[str, Any] = Field(default_factory=dict)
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
    from . import evidence
    from .redact import redact

    _actor, session = _project(request, pid, Permission.ANALYSIS_RUN, write=True)
    out = redact((body.output or "")[:_MAX_RAW])
    server = _server_of(body.tool)
    session.log_tool(f"{server}__{body.tool.split('__')[-1]}", body.args, out, body.is_error,
                     True)
    if body.is_error or not out.strip():
        _persist(session)
        return {"evidence_id": None, "recorded": False,
                "reason": "error or empty output is logged, not kept as evidence"}
    loc: Dict[str, Any] = {}
    for key in ("name", "function_name"):
        if body.args.get(key):
            loc["function"] = str(body.args[key])
    for key in ("address", "addr", "function_address"):
        if body.args.get(key):
            loc["address"] = str(body.args[key])
    first = out.strip().splitlines()[0][:200]
    ev = evidence.make(source=server, tool_name=body.tool,
                       summary=f"{body.tool}: {first}", raw=out, location=loc,
                       truncated=len(body.output or "") > _MAX_RAW)
    if body.agent:
        ev["external_agent"] = body.agent[:80]
    eid = session.add_evidence(ev, raw_full=out)
    _persist(session)
    await session.emit("evidence", evidence={**ev, "id": eid})
    return {"evidence_id": eid, "recorded": True}


# --------------------------------------------------------------------------- findings
class FindingIn(BaseModel):
    finding: Dict[str, Any]
    agent: str = ""


async def post_finding(pid: str, body: FindingIn, request: Request):
    """Propose or update a finding through write-time admission (origin=llm).

    The response says what admission did with it - the stored status and severity may be lower
    than what was proposed, and `blocked_enrichment` lists any field the gate refused to take
    from the model. That is the point: the caller learns what the evidence actually supports.
    """
    from .engine import intake
    from .server import APIError

    _actor, session = _project(request, pid, Permission.FINDING_WRITE, write=True)
    tool = "external:" + (body.agent or "agent")[:60]
    try:
        added = session.add_finding(dict(body.finding), origin=intake.ORIGIN_LLM, tool=tool)
    except intake.FindingRejected as exc:
        raise APIError("finding_rejected", str(exc), status=422,
                       fields=[{"loc": [exc.field or "finding"], "msg": exc.reason}]) from exc
    _persist(session)
    key = ((body.finding.get("title") or "").strip().lower(),
           (body.finding.get("location") or "").strip().lower())
    stored = next((f for f in session.findings
                   if ((f.get("title") or "").strip().lower(),
                       (f.get("location") or "").strip().lower()) == key), None)
    await session.emit("finding", finding=body.finding, updated=not added)
    return {"created": added, "finding": _finding_view(stored or {})}


def _finding_view(f: Dict[str, Any]) -> Dict[str, Any]:
    keep = ("id", "title", "location", "cwe", "status", "declared_status", "severity",
            "potential_severity", "confirmed_severity", "confidence", "cvss", "cvss_vector",
            "evidence_refs", "blocked_enrichment", "validation_gaps", "origin",
            "produced_by_tool")
    return {k: f[k] for k in keep if k in f}


async def list_findings(pid: str, request: Request, status: str = "", min_severity: str = ""):
    """Findings in their admitted (canonical) shape, optionally filtered."""
    _actor, session = _project(request, pid, Permission.PROJECT_READ, write=False)
    order = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
    floor = order.index(min_severity.upper()) if min_severity.upper() in order else 0
    out: List[Dict[str, Any]] = []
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
    args: Dict[str, Any] = Field(default_factory=dict)
    agent: str = ""


async def call_meta_tool(pid: str, name: str, body: MetaIn, request: Request):
    """Run one of ReTrace's analysis meta-tools with the same handler its own agent uses."""
    from . import agent as _agent
    from .server import APIError

    if name not in META_TOOLS:
        raise APIError("not_found", f"unknown agent tool {name!r}; available: {list(META_TOOLS)}",
                       status=404)
    writes = name == "record_dataflow" or (name == "workflow_status" and bool(body.args.get("set")))
    _actor, session = _project(request, pid, Permission.ANALYSIS_RUN, write=writes)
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
        "vuln_checklist": _agent._handle_vuln_checklist,
        "attack_surface": _agent._handle_attack_surface,
        "consult_methodology": _agent._handle_consult,
    }[name]
    text = await handler(session, args)
    if writes:
        _persist(session)
    return {"result": text}


#: Route templates added by this module. Declared again, by hand, in route_policy.ROUTE_PERMISSIONS:
#: the authorization surface stays readable in one table (and the route-policy tests check both).
ROUTES = {
    ("POST", "/api/projects/{pid}/evidence"): Permission.ANALYSIS_RUN.value,
    ("POST", "/api/projects/{pid}/findings"): Permission.FINDING_WRITE.value,
    ("GET", "/api/projects/{pid}/findings"): Permission.PROJECT_READ.value,
    ("POST", "/api/projects/{pid}/agent-tools/{name}"): Permission.ANALYSIS_RUN.value,
}


async def promote_leads_route(pid: str, request: Request):
    """Deterministic fallback on demand: record every pending lead as a finding."""
    from . import agent as _agent
    _actor, session = _project(request, pid, Permission.FINDING_WRITE, write=True)
    n = _agent.promote_leads(session, "requested by the operator")
    _persist(session)
    return {"promoted": n}


async def list_roles(request: Request):
    """Team-mode roles available on this install (built-in plus the analyst's own)."""
    from . import team
    from .server import require
    require(request, Permission.PROJECT_READ)
    return {"roles": [{k: r[k] for k in ("name", "description", "servers", "max_steps")}
                      for r in team.load_roles().values()]}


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
