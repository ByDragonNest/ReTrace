"""MCP server: ReTrace as the system of record for an external agent harness (Claude Code).

ReTrace's deterministic core - write-time finding admission, the evidence store, the Evidence
Graph, the finding validator, the assessment snapshot, the methodology library - stays the one
place where an assessment's facts live. Claude Code (or any MCP client) does the investigating with
its own subagents and talks to ReTrace through this server, so a project can be worked from the
ReTrace UI with a local model one day and from Claude Code the next, against the same findings.

Talks to a running ReTrace over HTTP (`/api/v1/...`). Configure with environment variables:

    RETRACE_URL      default http://127.0.0.1:8000
    RETRACE_TOKEN    X-Reforge-Token; not needed on a workstation with loopback trust
    RETRACE_PROJECT  the project id this session works on (or pass project= on each call)

Findings are proposed with an `llm` origin and go through ReTrace's admission, which applies the
same rules as to ReTrace's own model (ADR 0006 as amended by ADR 0007). The model owns judgement:
under the default `finding_authority = llm` your status, severity and CVSS vector stand for your
own findings, with the engine's verdict stored beside them as `deterministic_review`; under
`deterministic` the evidence gate caps them. ReTrace owns provenance, in both modes: CONFIRMED
needs a cited evidence id that resolves to a tool record, CONFIRMED_DYNAMIC needs a runtime
record ReTrace's own host produced (evidence posted through this server is `produced_by: bridge`),
proof fields you send are ignored, and a finding someone else owns can only be disputed.
"""
import functools
import json
import os
from typing import Any, Dict, List, Optional

import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("retrace")
CAP = 14000
_TIMEOUT = 30


def _base() -> str:
    return os.environ.get("RETRACE_URL", "http://127.0.0.1:8000").rstrip("/") + "/api/v1"


def _headers() -> Dict[str, str]:
    h = {"Content-Type": "application/json"}
    tok = os.environ.get("RETRACE_TOKEN", "")
    if tok:
        h["X-Reforge-Token"] = tok
    return h


def _pid(project: str) -> str:
    pid = project or os.environ.get("RETRACE_PROJECT", "")
    if not pid:
        raise ValueError("no project: set RETRACE_PROJECT or pass project=<id> "
                         "(retrace_projects lists them)")
    return pid


def _call(method: str, path: str, body: Optional[Dict[str, Any]] = None,
          params: Optional[Dict[str, Any]] = None) -> Any:
    try:
        r = requests.request(method, _base() + path, headers=_headers(), json=body,
                             params=params, timeout=_TIMEOUT)
    except requests.ConnectionError:
        return {"error": f"ReTrace is not reachable at {_base()}. Start it with `retrace` "
                         "(or set RETRACE_URL)."}
    except requests.Timeout:
        return {"error": f"ReTrace did not answer within {_TIMEOUT}s"}
    try:
        data = r.json()
    except ValueError:
        data = {"raw": r.text[:2000]}
    if r.status_code >= 400:
        err = data.get("error", data) if isinstance(data, dict) else data
        return {"error": err, "http_status": r.status_code}
    return data


def _out(data: Any) -> str:
    s = data if isinstance(data, str) else json.dumps(data, indent=1, ensure_ascii=False,
                                                       default=str)
    return s[:CAP] + ("\n…(truncated)" if len(s) > CAP else "")


def _safe(fn):
    """Turn a missing project id into a readable tool result instead of an exception."""
    @functools.wraps(fn)
    def wrapper(*a, **k):
        try:
            return fn(*a, **k)
        except ValueError as exc:
            return str(exc)
    return wrapper


# --------------------------------------------------------------------------- orientation
@mcp.tool()
def retrace_projects() -> str:
    """List ReTrace projects (id, name, target). Use the id as RETRACE_PROJECT or project=."""
    return _out(_call("GET", "/projects"))


@mcp.tool()
@_safe
def retrace_assessment(project: str = "") -> str:
    """Deterministic assessment snapshot: target profile, risk band with its reasoning, findings
    split into vulnerabilities/hardening/informational, attack surface, coverage, workflow phase
    and recommended next actions. The lead agent's 'where are we' in one call."""
    return _out(_call("GET", f"/projects/{_pid(project)}/assessment"))


@mcp.tool()
@_safe
def retrace_workflow(set_phase: str = "", project: str = "") -> str:
    """Current workflow phase (triage → classification → imports → attack surface → vuln hunting
    → exploitability → reporting → validation) with objective and required evidence. Pass
    set_phase to pin one, or 'auto' to unpin."""
    args = {"set": set_phase} if set_phase else {}
    return _out(_call("POST", f"/projects/{_pid(project)}/agent-tools/workflow_status",
                      {"args": args}))


# --------------------------------------------------------------------------- evidence
@mcp.tool()
@_safe
def retrace_record_evidence(tool: str, output: str, args_json: str = "{}", agent: str = "",
                            project: str = "") -> str:
    """Record evidence that did not come from an MCP call the hook already captured - a pasted
    icacls output, a Procmon extract, a log excerpt the user provided. Returns an id (E-NNNN) to
    cite in findings. `tool` names where it came from (e.g. 'manual:icacls'). The record is
    stored as `produced_by: bridge`: it can back a CONFIRMED (static) finding, never a
    CONFIRMED_DYNAMIC one, because ReTrace did not observe it itself."""
    try:
        args = json.loads(args_json or "{}")
    except ValueError:
        args = {"raw_args": args_json}
    return _out(_call("POST", f"/projects/{_pid(project)}/evidence",
                      {"tool": tool, "args": args, "output": output, "agent": agent}))


@mcp.tool()
@_safe
def retrace_list_evidence(contains: str = "", limit: int = 40, project: str = "") -> str:
    """List evidence records (id, tool, summary, location), newest first; filter by substring."""
    data = _call("GET", f"/projects/{_pid(project)}/evidence")
    if isinstance(data, dict) and "evidence" in data:
        rows = list(reversed(data["evidence"]))
        if contains:
            rows = [e for e in rows if contains.lower() in json.dumps(e, default=str).lower()]
        data = [{k: e.get(k) for k in ("id", "tool_name", "summary", "location",
                                       "external_agent")} for e in rows[:limit]]
    return _out(data)


# --------------------------------------------------------------------------- findings
@mcp.tool()
@_safe
def retrace_add_finding(title: str, cwe: str, location: str, plain: str, description: str,
                        severity: str = "MEDIUM", status: str = "HYPOTHESIS",
                        evidence_refs: List[str] | None = None, impact: str = "",
                        recommendation: str = "", vuln_type: str = "", agent: str = "",
                        project: str = "") -> str:
    """Propose (or update - same title+location) a finding. ReTrace admits it with an `llm`
    origin. Under the default LLM authority your status and severity stand for findings you
    created, and `deterministic_review` in the reply says where the engine disagrees; under
    deterministic authority the evidence gate caps them. In both modes:
    - CONFIRMED is refused (error, nothing stored) unless evidence_refs cites at least one id
      that resolves to a tool record;
    - CONFIRMED_DYNAMIC is stored as CONFIRMED_STATIC (see `status_capped_note`) unless a cited
      runtime record was produced by ReTrace itself; evidence you post is `produced_by: bridge`;
    - on a finding you did not create (an analyst's, an analyzer's) a status or severity change
      is stored as `model_dispute` for an analyst to decide, not applied.
    Read `status`, `status_capped_note`, `unresolved_evidence_refs`, `deterministic_review` and
    `blocked_enrichment` in the reply to learn what the evidence does not yet support.

    status: HYPOTHESIS | CONFIRMED | CONFIRMED_DYNAMIC | REJECTED.
    evidence_refs: E-NNNN ids from tool results or retrace_record_evidence.
    location: module+RVA and/or function, e.g. 'target.exe+0x14878 (FUN_00414878)'."""
    finding = {"title": title, "cwe": cwe, "location": location, "plain": plain,
               "description": description, "severity": severity.upper(),
               "status": status.upper(), "evidence_refs": list(evidence_refs or []),
               "impact": impact, "recommendation": recommendation, "vuln_type": vuln_type}
    return _out(_call("POST", f"/projects/{_pid(project)}/findings",
                      {"finding": {k: v for k, v in finding.items() if v not in ("", None)},
                       "agent": agent}))


@mcp.tool()
@_safe
def retrace_findings(status: str = "", min_severity: str = "", project: str = "") -> str:
    """Findings in their admitted shape (status, potential vs confirmed severity, CVSS when
    justified, evidence refs, origin). Filter by status or minimum severity."""
    return _out(_call("GET", f"/projects/{_pid(project)}/findings",
                      params={"status": status, "min_severity": min_severity}))


@mcp.tool()
@_safe
def retrace_validate_findings(project: str = "") -> str:
    """ReTrace's deterministic validator over every finding: the engine's verdict
    (`engine_status`, the same one stored as `deterministic_review`), confidence, and for each
    one what is still missing to promote it (call site, evidence id, source→sink, dynamic
    confirmation from a runtime record ReTrace produced)."""
    return _out(_call("GET", f"/projects/{_pid(project)}/validate-findings"))


@mcp.tool()
@_safe
def retrace_graph_gaps(project: str = "") -> str:
    """Evidence Graph gaps: dangerous sinks never validated, and HIGH/CRITICAL findings with too
    little evidence. The natural to-do list for the next static/dynamic round."""
    pid = _pid(project)
    return _out({"unvalidated_sinks": _call("GET", f"/projects/{pid}/graph/unvalidated-sinks"),
                 "weak_findings": _call("GET", f"/projects/{pid}/graph/weak-findings")})


@mcp.tool()
@_safe
def retrace_source_to_sink(project: str = "") -> str:
    """Candidate source→sink chains ReTrace derived from the binary's sources and sinks
    (low confidence until refined with a call site and evidence)."""
    return _out(_call("GET", f"/projects/{_pid(project)}/source-to-sink"))


# --------------------------------------------------------------------------- analysis helpers
@mcp.tool()
@_safe
def retrace_record_dataflow(source: str, sink: str, function: str = "", callsite: str = "",
                            argument: str = "", validation_seen: bool = False,
                            confirmed_dynamic: bool = False,
                            evidence_refs: List[str] | None = None, project: str = "") -> str:
    """Persist a source→sink chain you established with real evidence (xref + decompiled
    caller, or a runtime observation) into the Evidence Graph. Not for the mere presence of a sink."""
    args = {"source": source, "sink": sink, "function": function, "callsite": callsite,
            "argument": argument, "validation_seen": validation_seen,
            "confirmed_dynamic": confirmed_dynamic, "evidence_refs": list(evidence_refs or [])}
    return _out(_call("POST", f"/projects/{_pid(project)}/agent-tools/record_dataflow",
                      {"args": args}))


@mcp.tool()
@_safe
def retrace_exploitability(vuln_class: str, reachable: str = "unknown",
                           controllable: str = "unknown", project: str = "") -> str:
    """Exploitability verdict combining the bug class, the binary's missing mitigations (read
    from the project), reachability and attacker control. reachable/controllable: yes|no|unknown."""
    return _out(_call("POST", f"/projects/{_pid(project)}/agent-tools/exploitability",
                      {"args": {"vuln_class": vuln_class, "reachable": reachable,
                                "controllable": controllable}}))


@mcp.tool()
@_safe
def retrace_methodology(query: str = "", vuln_class: str = "", k: int = 4,
                        project: str = "") -> str:
    """ReTrace's methodology library. With vuln_class: a hunting checklist for that class
    (command_injection, buffer_overflow, dll_hijack, weak_crypto, …). With query: passages from
    the built-in methodology and any books/notes in knowledge/, with source and page."""
    pid = _pid(project)
    if vuln_class:
        return _out(_call("POST", f"/projects/{pid}/agent-tools/vuln_checklist",
                          {"args": {"vuln_class": vuln_class}}))
    return _out(_call("POST", f"/projects/{pid}/agent-tools/consult_methodology",
                      {"args": {"query": query, "k": k}}))


@mcp.tool()
@_safe
def retrace_raw_export(save_to: str, project: str = "") -> str:
    """Write the whole investigation as one Markdown document (target, findings, strings, imports,
    evidence, graph) to `save_to` and return the path - too large to return inline. Input for the
    reporter. It is unredacted project data: keep it inside the engagement folder."""
    data = _call("GET", f"/projects/{_pid(project)}/raw-export")
    if not isinstance(data, dict) or "markdown" not in data:
        return _out(data)
    path = os.path.abspath(save_to)
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(data["markdown"])
    return _out({"saved_to": path, "bytes": data.get("bytes")})


if __name__ == "__main__":
    mcp.run()
