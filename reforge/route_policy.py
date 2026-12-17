"""Declarative permission for every API route, enforced default-deny (slice P2-S8).

Slice P2-S1 put permission checks on eleven routes by hand. That left ~50 unguarded — including
`POST /api/projects/{pid}/target`, which chooses the binary to analyse, and `GET
/api/projects/{pid}/evidence`. Worse than the specific holes: **a route added later was unguarded
by default, and nothing caught it.** Per-route checks written by hand are a policy you have to
remember; this is a policy you have to opt out of.

Two properties:

* **Default deny.** A route with no entry here is refused, not allowed. Adding an endpoint without
  deciding who may call it now breaks it loudly in development instead of shipping it open.
* **Declared in one place.** The whole authorization surface is this table, reviewable in one
  screen, rather than spread across 1,400 lines of handlers where "which routes can an analyst
  reach" is answerable only by reading all of them.

This is the coarse gate: *may this principal do this kind of thing at all*. Routes that name a
project still call `require_project()` for the per-project check — holding `project:read` says you
may read projects, not that you may read *that* one.
"""
from __future__ import annotations

from typing import Optional

from .identity import Permission

#: Any authenticated caller, including one whose identity provider granted them no roles. Reserved
#: for endpoints that must answer before the UI can decide what to show.
PUBLIC = "public"

Policy = Optional[str]

#: (METHOD, path template as registered) -> Permission.value, or PUBLIC.
ROUTE_PERMISSIONS: dict[tuple[str, str], Policy] = {
    # --- must answer before the UI can render anything -----------------------------------
    ("GET", "/api/status"): PUBLIC,
    ("GET", "/api/whoami"): PUBLIC,
    # The catch-all that produces the uniform 404. Refusing it would turn "no such route" into
    # "forbidden", which tells an unauthorised caller less but confuses an authorised one more.
    ("GET", "/api/{rest:path}"): PUBLIC,
    ("POST", "/api/{rest:path}"): PUBLIC,
    ("PUT", "/api/{rest:path}"): PUBLIC,
    ("PATCH", "/api/{rest:path}"): PUBLIC,
    ("DELETE", "/api/{rest:path}"): PUBLIC,

    # Ends the caller's own browser session (the cookie it presents; nobody else's). Not PUBLIC,
    # since it changes state: `project:read` is what every signed-in role holds.
    ("POST", "/api/session/logout"): Permission.PROJECT_READ.value,
    # A fresh one-time sign-in link (owner decision 2026-12-14). A code becomes a full browser
    # session, so minting one needs as much: `settings:write` is administrator-only and
    # session-only (loopback trust, a cookie without the check value and the harness are
    # refused here), and the handler further admits only the access token header (a signed-in tab
    # is refused, so script in the SPA origin cannot mint a portable session).
    ("POST", "/api/auth/sign-in-code"): Permission.SETTINGS_WRITE.value,
    # Replaces the access token in memory and in the secrets store, and revokes every browser
    # session. The same door as the sign-in-code route, for the same reason (whoever passes it
    # decides who holds full rights): `settings:write`, and the handler admits only the access
    # token header. The new token is never in the answer.
    ("POST", "/api/auth/rotate-token"): Permission.SETTINGS_WRITE.value,
    # The server's proof that it holds the access token (HMAC over the caller's nonce and the
    # server's socket address, `auth.hello_proof`), asked by `retrace rotate-token --live`
    # BEFORE it sends the token, so a process holding or relaying the port never receives it.
    # Public by necessity (the caller has not authenticated yet; the door admits this one GET
    # from a loopback client without a credential, and asks the usual credentials elsewhere,
    # `auth.admitted_by`). It reads nothing, changes nothing, and the rate limit counts it.
    ("GET", "/api/auth/hello"): PUBLIC,

    # --- reading ---------------------------------------------------------------------------
    ("GET", "/api/projects"): Permission.PROJECT_READ.value,
    ("GET", "/api/projects/{pid}"): Permission.PROJECT_READ.value,
    ("GET", "/api/projects/{pid}/artifacts"): Permission.PROJECT_READ.value,
    ("GET", "/api/projects/{pid}/assessment"): Permission.PROJECT_READ.value,
    ("GET", "/api/projects/{pid}/evidence"): Permission.PROJECT_READ.value,
    # The full stored output of one record (W3-3): the same data class as the excerpt above.
    ("GET", "/api/projects/{pid}/evidence/{eid}/raw"): Permission.PROJECT_READ.value,
    ("GET", "/api/projects/{pid}/graph"): Permission.PROJECT_READ.value,
    ("GET", "/api/projects/{pid}/graph/summary"): Permission.PROJECT_READ.value,
    ("GET", "/api/projects/{pid}/graph/runtime"): Permission.PROJECT_READ.value,
    ("GET", "/api/projects/{pid}/graph/node/{node_id:path}"): Permission.PROJECT_READ.value,
    ("GET", "/api/projects/{pid}/graph/neighborhood/{node_id:path}"): Permission.PROJECT_READ.value,
    ("GET", "/api/projects/{pid}/graph/unvalidated-sinks"): Permission.PROJECT_READ.value,
    ("GET", "/api/projects/{pid}/graph/weak-findings"): Permission.PROJECT_READ.value,
    ("GET", "/api/projects/{pid}/graph/neo4j/cypher"): Permission.PROJECT_READ.value,
    ("GET", "/api/projects/{pid}/source-to-sink"): Permission.PROJECT_READ.value,
    ("GET", "/api/projects/{pid}/strings"): Permission.PROJECT_READ.value,
    ("GET", "/api/projects/{pid}/toollog"): Permission.PROJECT_READ.value,
    ("GET", "/api/projects/{pid}/usage"): Permission.PROJECT_READ.value,
    ("GET", "/api/projects/{pid}/validate-findings"): Permission.PROJECT_READ.value,
    # What blocks delivery of the report (W3-4): a summary of the findings the two routes above
    # already serve, computed from the report view. Reading it decides nothing and exports
    # nothing, so it is `project:read`, not `report:export`: a reviewer who may read the project
    # must see why it is not ready, and the Overview shows it to every reader.
    ("GET", "/api/projects/{pid}/report/readiness"): Permission.PROJECT_READ.value,
    ("GET", "/api/projects/{pid}/workflow"): Permission.PROJECT_READ.value,
    ("GET", "/api/stream/{session_id}"): Permission.PROJECT_READ.value,
    ("GET", "/api/jobs"): Permission.PROJECT_READ.value,
    ("GET", "/api/jobs/{job_id}"): Permission.PROJECT_READ.value,
    ("GET", "/api/playbooks"): Permission.PROJECT_READ.value,
    ("GET", "/api/playbooks/for-module/{module}"): Permission.PROJECT_READ.value,
    ("GET", "/api/report/template"): Permission.PROJECT_READ.value,
    ("GET", "/api/servers"): Permission.PROJECT_READ.value,
    ("GET", "/api/tools"): Permission.PROJECT_READ.value,
    ("GET", "/api/graph/neo4j/status"): Permission.PROJECT_READ.value,

    # --- creating and owning ---------------------------------------------------------------
    ("POST", "/api/projects"): Permission.PROJECT_CREATE.value,
    ("DELETE", "/api/projects/{pid}"): Permission.PROJECT_DELETE.value,
    ("POST", "/api/sessions"): Permission.PROJECT_CREATE.value,
    # Assign an owner to a project created before ownership existed (owner decision Q3).
    ("POST", "/api/projects/{pid}/owner"): Permission.PROJECT_SHARE.value,

    # --- running analysis -------------------------------------------------------------------
    # `target` chooses which binary is analysed. It was unguarded.
    ("POST", "/api/projects/{pid}/target"): Permission.ANALYSIS_RUN.value,
    ("POST", "/api/message"): Permission.ANALYSIS_RUN.value,
    # Leaving static also needs approval:grant, checked in the handler (W2-16).
    ("POST", "/api/projects/{pid}/mode"): Permission.ANALYSIS_RUN.value,
    ("POST", "/api/analyze"): Permission.ANALYSIS_RUN.value,
    ("POST", "/api/local-assist"): Permission.ANALYSIS_RUN.value,
    ("POST", "/api/stop"): Permission.ANALYSIS_RUN.value,
    # Stop and summarise (batch 29): stops the turn, closes paused delegations and runs one
    # model call with no tool. "Try once more" after a repeated pause escalated resumes a turn.
    # Both start a model turn, as /api/message does.
    ("POST", "/api/projects/{pid}/wrap_up"): Permission.ANALYSIS_RUN.value,
    ("POST", "/api/projects/{pid}/pause/retry"): Permission.ANALYSIS_RUN.value,
    ("POST", "/api/diff"): Permission.ANALYSIS_RUN.value,
    ("POST", "/api/graph/diff"): Permission.ANALYSIS_RUN.value,
    ("POST", "/api/jobs"): Permission.ANALYSIS_RUN.value,
    ("POST", "/api/jobs/{job_id}/cancel"): Permission.ANALYSIS_RUN.value,
    ("POST", "/api/playbooks/run"): Permission.ANALYSIS_RUN.value,
    ("POST", "/api/projects/{pid}/artifacts/{aid}/overview"): Permission.ANALYSIS_RUN.value,
    ("POST", "/api/projects/{pid}/artifacts/{aid}/parse"): Permission.ANALYSIS_RUN.value,
    ("POST", "/api/projects/{pid}/strings/reclassify"): Permission.ANALYSIS_RUN.value,
    ("POST", "/api/projects/{pid}/graph/neo4j/sync"): Permission.ANALYSIS_RUN.value,
    # External-agent bridge (reforge/agent_bridge.py): evidence and meta-tools from an agent that
    # runs outside ReTrace (e.g. Claude Code). Findings are a separate, narrower permission.
    # `evidence:record`, not `analysis:run` (owner decision Q1): the harness token holds it, and
    # must not reach the target, chat, analysis or mode routes above. Every role that held
    # `analysis:run` holds `evidence:record`, so no analyst lost or gained anything.
    ("POST", "/api/projects/{pid}/evidence"): Permission.EVIDENCE_RECORD.value,
    ("POST", "/api/projects/{pid}/agent-tools/{name}"): Permission.EVIDENCE_RECORD.value,
    # One route, two writers (batch 22): the bridge's `{"finding": {...}}` (origin `llm`), and
    # any other body a finding the analyst writes (origin `human`). The analyst's needs more
    # than this gate, in the handler: never the harness, and never loopback trust alone (it
    # signs as the analyst, like a review decision).
    ("POST", "/api/projects/{pid}/findings"): Permission.FINDING_WRITE.value,
    ("GET", "/api/projects/{pid}/findings"): Permission.PROJECT_READ.value,
    # The analyst edits a finding (batch 22). Their own: through admission as their write. One
    # the model or an analyzer wrote: only a status decision with a reason, which also needs
    # `finding:review` in the handler, exactly as the review route. Harness and loopback trust
    # alone are refused in the handler.
    ("PATCH", "/api/projects/{pid}/findings/{fid}"): Permission.FINDING_WRITE.value,
    # The call-site ledger (batch 22): every located dangerous-sink call site and open HIGH or
    # CRITICAL lead with its outcome. Reading it is reading the project's findings; recording
    # an outcome is the analyst's (`ledger.record(origin="human")`), never the harness's or
    # loopback trust's alone (checked in the handler).
    ("GET", "/api/projects/{pid}/ledger"): Permission.PROJECT_READ.value,
    # Inputs at runtime (batch 30): the command line and staged files ReTrace gave the target,
    # and one staged file as a download (the operator copies it to a remote debugger). Removing
    # one changes what the next run reads, as starting a run does.
    ("GET", "/api/projects/{pid}/runtime_inputs"): Permission.PROJECT_READ.value,
    ("GET", "/api/projects/{pid}/staged_inputs/{name}"): Permission.PROJECT_READ.value,
    ("DELETE", "/api/projects/{pid}/staged_inputs/{name}"): Permission.ANALYSIS_RUN.value,
    ("POST", "/api/projects/{pid}/ledger/{entry_id}"): Permission.FINDING_WRITE.value,
    # Deterministic fallback on demand (all leads, chosen leads, or one located call site), and
    # the team-mode role catalogue. Promoting records an analyzer's unjudged lead; it judges
    # nothing, so it stays `finding:write`.
    ("POST", "/api/projects/{pid}/leads/promote"): Permission.FINDING_WRITE.value,
    ("GET", "/api/roles"): Permission.PROJECT_READ.value,
    ("POST", "/api/report/{session_id}"): Permission.ANALYSIS_RUN.value,

    # --- judging findings ---------------------------------------------------------------------
    # An analyst's decision (accept, reject, reopen, apply or dismiss a model dispute, remove a
    # wrongly cited evidence id; W3-2). `finding:review` is session-only (`identity.SESSION_ONLY`).
    ("POST", "/api/projects/{pid}/findings/{fid}/review"): Permission.FINDING_REVIEW.value,

    # --- changing stored analysis -----------------------------------------------------------
    ("POST", "/api/projects/{pid}/workflow"): Permission.PROJECT_WRITE.value,
    ("POST", "/api/projects/{pid}/strings/reassign"): Permission.PROJECT_WRITE.value,
    ("POST", "/api/playbooks/custom"): Permission.PROJECT_WRITE.value,
    ("DELETE", "/api/playbooks/custom/{playbook_id}"): Permission.PROJECT_WRITE.value,

    # --- bringing data in ---------------------------------------------------------------------
    ("POST", "/api/projects/{pid}/upload"): Permission.ARTIFACT_UPLOAD.value,
    ("POST", "/api/projects/{pid}/artifacts"): Permission.ARTIFACT_UPLOAD.value,

    # --- taking data out ----------------------------------------------------------------------
    ("POST", "/api/report/export"): Permission.REPORT_EXPORT.value,
    ("GET", "/api/report/{session_id}/validate"): Permission.REPORT_EXPORT.value,
    ("GET", "/api/projects/{pid}/export/sarif"): Permission.REPORT_EXPORT.value,
    ("GET", "/api/projects/{pid}/export/cyclonedx"): Permission.REPORT_EXPORT.value,
    ("GET", "/api/projects/{pid}/raw-export"): Permission.RAW_EXPORT.value,

    # --- authorising a gated tool call --------------------------------------------------------
    ("POST", "/api/approve"): Permission.APPROVAL_GRANT.value,
    # Runtime plans (ADR 0008): deciding one (approve, narrow, deny) and revoking an active one
    # authorise running the target, as a single approval does. Listing them is reading the
    # project. Plans are this process's and never persisted.
    ("GET", "/api/projects/{pid}/plans"): Permission.PROJECT_READ.value,
    ("POST", "/api/projects/{pid}/plans/{plan_id}"): Permission.APPROVAL_GRANT.value,
    ("POST", "/api/projects/{pid}/plans/{plan_id}/revoke"): Permission.APPROVAL_GRANT.value,

    # --- administration -------------------------------------------------------------------------
    ("GET", "/api/settings"): Permission.SETTINGS_READ.value,
    ("POST", "/api/settings"): Permission.SETTINGS_WRITE.value,
    # The Settings view (batch 27). The schema and the security summary say what is configured
    # and where it is kept (a path on the analyst's own machine, whether the commit guard is
    # on), never a secret. The preview computes what a change would do and writes nothing, and
    # puts nothing in force (`config.facade_view`), so reading is enough.
    ("GET", "/api/settings/schema"): Permission.SETTINGS_READ.value,
    ("POST", "/api/settings/preview"): Permission.SETTINGS_READ.value,
    ("GET", "/api/settings/security"): Permission.SETTINGS_READ.value,
    # Provider keys (batch 27): the closed list of names with `{set, source}` only, never a value
    # or a fragment of one. Writing, removing and testing a key are `settings:write`
    # (administrator-only and session-only: loopback trust, the harness and a cookie without
    # its check value are refused). The test makes one provider call through the egress gateway
    # (purpose `server_probe`) that carries no target data. The harness reaches none of these
    # (`harness.SECRET_ROUTES`).
    ("GET", "/api/secrets"): Permission.SETTINGS_READ.value,
    ("PUT", "/api/secrets/{name}"): Permission.SETTINGS_WRITE.value,
    ("DELETE", "/api/secrets/{name}"): Permission.SETTINGS_WRITE.value,
    ("POST", "/api/secrets/{name}/test"): Permission.SETTINGS_WRITE.value,
    # A project's override of the install's model settings (batch 24, ADR 0009 D3): its
    # operating profile and the model per role. Reading it is reading the project (the UI's model
    # chip shows it to every reader). Writing it decides what may leave the machine for that
    # project, as the install's settings do: `settings:write`, administrator-only and
    # session-only, whether it narrows or widens (a widening is audited as a relaxation).
    ("GET", "/api/projects/{pid}/model_settings"): Permission.PROJECT_READ.value,
    ("PUT", "/api/projects/{pid}/model_settings"): Permission.SETTINGS_WRITE.value,
    ("POST", "/api/servers/{name}"): Permission.SERVER_MANAGE.value,

    # --- the analyst library (batch 26): skills and custom roles ---------------------------------
    # Reading is reading projects; a project's items need `?project=<pid>`, checked in the
    # handler like a path's (404 to a non-member). An install item reaches every project's runs,
    # so writing one is `settings:write` (administrator-only, session-only); a project item
    # reaches only its project's runs: `project:write` on that project. Restore and delete take
    # the permission of the save they stand for.
    ("GET", "/api/library"): Permission.PROJECT_READ.value,
    ("GET", "/api/library/usage"): Permission.PROJECT_READ.value,
    ("GET", "/api/library/{scope}/{kind}/{name}"): Permission.PROJECT_READ.value,
    ("GET", "/api/library/{scope}/{kind}/{name}/versions/{n}"): Permission.PROJECT_READ.value,
    ("PUT", "/api/library/install/{kind}/{name}"): Permission.SETTINGS_WRITE.value,
    ("POST", "/api/library/install/{kind}/{name}/restore"): Permission.SETTINGS_WRITE.value,
    ("DELETE", "/api/library/install/{kind}/{name}"): Permission.SETTINGS_WRITE.value,
    ("PUT", "/api/projects/{pid}/library/{kind}/{name}"): Permission.PROJECT_WRITE.value,
    ("POST", "/api/projects/{pid}/library/{kind}/{name}/restore"): Permission.PROJECT_WRITE.value,
    ("DELETE", "/api/projects/{pid}/library/{kind}/{name}"): Permission.PROJECT_WRITE.value,
    ("GET", "/api/audit"): Permission.AUDIT_READ.value,
    # Readable by anyone who can read projects, not only an administrator: an analyst must be able
    # to check what their own work sent off the machine.
    ("GET", "/api/egress"): Permission.PROJECT_READ.value,
    # retrace_mcp declares each read it hands the external harness, before handing it over; the
    # answer applies the operating profile and the declaration lands in the egress ledger.
    ("POST", "/api/egress/harness"): Permission.EGRESS_DECLARE.value,
    ("GET", "/api/metrics"): Permission.PROJECT_READ.value,
    ("GET", "/api/retention"): Permission.AUDIT_READ.value,
    ("POST", "/api/retention/purge"): Permission.PROJECT_DELETE.value,
    ("GET", "/api/support-bundle"): Permission.AUDIT_READ.value,
}


def lookup(method: str, path_template: str) -> tuple[bool, Policy]:
    """(declared, policy). `declared=False` means default-deny applies."""
    key = (method.upper(), path_template)
    if key in ROUTE_PERMISSIONS:
        return True, ROUTE_PERMISSIONS[key]
    return False, None


def undeclared(routes) -> list:
    """API route/method pairs with no entry. Used by the test that keeps this table honest."""
    missing = []
    for route in routes:
        path = getattr(route, "path", "")
        if not path.startswith("/api"):
            continue
        for method in sorted(getattr(route, "methods", set()) or []):
            if method in ("HEAD", "OPTIONS"):
                continue
            if (method, path) not in ROUTE_PERMISSIONS:
                missing.append((method, path))
    return missing
