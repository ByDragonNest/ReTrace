"""Identity, roles and permissions (slice P2-S1).

Before this there was one process-wide shared token and nothing else. Anyone who could reach the
API could read, modify, export or delete every project of every customer, and no record said who
did. `DELETE /api/projects/{pid}` required only the ability to reach the endpoint. For a tool
shared by a team that is not a missing feature, it is a missing security model.

Two things are deliberately kept apart:

* **Authentication** - who is calling - is pluggable (`providers.py`). The workstation profile has
  a single implicit local operator and stays frictionless; a team deployment validates a bearer
  token from its own identity provider.
* **Authorization** - what they may do - is this module, and it is the same code in both cases.
  A permission check must not depend on how the caller proved who they were, or the two paths
  drift and the simpler one quietly becomes the weaker one.

Permissions are explicit per role rather than hierarchical. A hierarchy ("manager implies
analyst") reads well and then surprises you: the moment one role needs an ability a notionally
lower one must not have, the ladder is wrong and every check built on it is wrong with it.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, FrozenSet, Optional


class Role(str, Enum):
    ADMINISTRATOR = "administrator"
    SECURITY_MANAGER = "security_manager"
    ANALYST = "analyst"
    REVIEWER = "reviewer"
    READ_ONLY = "read_only"


class Permission(str, Enum):
    # --- projects
    PROJECT_READ = "project:read"
    PROJECT_CREATE = "project:create"
    PROJECT_WRITE = "project:write"
    PROJECT_DELETE = "project:delete"
    PROJECT_SHARE = "project:share"
    # --- analysis
    ANALYSIS_RUN = "analysis:run"
    ARTIFACT_UPLOAD = "artifact:upload"
    #: Declare a read served to an external agent harness (servers/retrace_mcp.py) into the
    #: egress ledger. Its own permission: it writes to the ledger, which reading does not.
    EGRESS_DECLARE = "egress:declare"
    #: Record evidence and Evidence-Graph facts (a data flow, the workflow phase) through the
    #: external-agent bridge, and run its analysis meta-tools (`reforge/agent_bridge.py`). Split
    #: from `analysis:run` (owner decision Q1) so the harness token can work a project without
    #: being able to choose the target, start an analysis, send a chat turn or change the mode.
    EVIDENCE_RECORD = "evidence:record"
    # --- findings
    FINDING_WRITE = "finding:write"
    FINDING_REVIEW = "finding:review"          # accept risk, suppress, sign off
    # --- gated actions
    APPROVAL_GRANT = "approval:grant"          # authorise a dynamic/write/network tool call
    # --- data out
    REPORT_EXPORT = "report:export"
    RAW_EXPORT = "raw:export"                  # the unredacted dump
    # --- administration
    SETTINGS_READ = "settings:read"
    SETTINGS_WRITE = "settings:write"
    SERVER_MANAGE = "server:manage"            # enable/disable MCP servers
    AUDIT_READ = "audit:read"
    USER_MANAGE = "user:manage"


_READ_ONLY: FrozenSet[Permission] = frozenset({
    Permission.PROJECT_READ,
    Permission.SETTINGS_READ,
})

#: Reviewer: can read everything in a project and make review decisions, but cannot run analysis
#: or change the target. Someone signing off on a finding should not also be able to re-run the
#: analysis that produced it.
_REVIEWER: FrozenSet[Permission] = _READ_ONLY | frozenset({
    Permission.FINDING_REVIEW,
    Permission.REPORT_EXPORT,
})

#: Analyst: the working role. Runs analysis, uploads samples, records findings, exports reports.
#: Notably NOT: raw export (the unredacted dump), settings, or user management.
_ANALYST: FrozenSet[Permission] = _READ_ONLY | frozenset({
    Permission.PROJECT_CREATE,
    Permission.PROJECT_WRITE,
    Permission.ANALYSIS_RUN,
    Permission.ARTIFACT_UPLOAD,
    Permission.EGRESS_DECLARE,
    Permission.EVIDENCE_RECORD,
    Permission.FINDING_WRITE,
    Permission.APPROVAL_GRANT,
    Permission.REPORT_EXPORT,
})

#: Security manager: an analyst who can also review, delete, share and read the audit trail.
#: Still not settings or user management - running an engagement and administering the platform
#: are different jobs, and the person doing the first should not be able to turn off the controls
#: on the second.
_SECURITY_MANAGER: FrozenSet[Permission] = _ANALYST | frozenset({
    Permission.FINDING_REVIEW,
    Permission.PROJECT_DELETE,
    Permission.PROJECT_SHARE,
    Permission.RAW_EXPORT,
    Permission.AUDIT_READ,
})

_ADMINISTRATOR: FrozenSet[Permission] = frozenset(Permission)

ROLE_PERMISSIONS: Dict[Role, FrozenSet[Permission]] = {
    Role.READ_ONLY: _READ_ONLY,
    Role.REVIEWER: _REVIEWER,
    Role.ANALYST: _ANALYST,
    Role.SECURITY_MANAGER: _SECURITY_MANAGER,
    Role.ADMINISTRATOR: _ADMINISTRATOR,
}


@dataclass(frozen=True)
class Principal:
    """Who is calling, and what they are allowed to do.

    `subject` is the stable identifier from the identity provider - never the email, which people
    change and which providers reuse.
    """
    subject: str
    display_name: str = ""
    email: str = ""
    roles: FrozenSet[Role] = field(default_factory=frozenset)
    #: Per-project role overrides: {project_id: Role}. A grant here is additive to the global role
    #: and cannot take away a permission the global role confers.
    project_roles: Dict[str, Role] = field(default_factory=dict)
    is_local_operator: bool = False
    auth_method: str = "none"
    #: Permissions held outright, not through a role: the harness token's fixed set. Kept out of
    #: `Role` on purpose, so no identity-provider group can ever be mapped onto it.
    grants: FrozenSet[Permission] = field(default_factory=frozenset)
    #: Permissions this credential does not carry even though a role grants them. The loopback
    #: caller is the local operator without `SESSION_ONLY` (settings, approvals, finding review,
    #: project deletion, the raw export): those need the analyst's signed-in session or token
    #: (owner decision Q1). Applied last, project roles included.
    withheld: FrozenSet[Permission] = field(default_factory=frozenset)
    #: Whose projects this principal works on. The harness is its own subject in the audit trail
    #: but sees the projects the local operator owns, since it works them on the operator's behalf.
    acts_for: str = ""

    # ---------------------------------------------------------------- permissions
    def global_permissions(self) -> FrozenSet[Permission]:
        out: FrozenSet[Permission] = frozenset(self.grants)
        for role in self.roles:
            out = out | ROLE_PERMISSIONS.get(role, frozenset())
        return out - self.withheld

    def permissions_for(self, project_id: Optional[str] = None) -> FrozenSet[Permission]:
        out = self.global_permissions()
        if project_id:
            role = self.project_roles.get(project_id)
            if role:
                out = out | ROLE_PERMISSIONS.get(role, frozenset())
        return out - self.withheld

    def needs_session(self, permission: Permission) -> bool:
        """True when `permission` is refused only because this request was admitted by loopback
        trust rather than the analyst's session: signing the browser in would grant it."""
        return permission in self.withheld and permission in SESSION_ONLY

    def is_harness(self) -> bool:
        """The harness token's principal (whose every response passes the egress gate)."""
        return self.auth_method == HARNESS_AUTH_METHOD and self.subject == HARNESS_SUBJECT

    def can(self, permission: Permission, project_id: Optional[str] = None) -> bool:
        return permission in self.permissions_for(project_id)

    def is_anonymous(self) -> bool:
        return not self.subject

    def describe(self) -> Dict[str, Any]:
        """For the audit log and /api/whoami. Never includes a credential."""
        out = {
            "subject": self.subject,
            "display_name": self.display_name,
            "email": self.email,
            "roles": sorted(r.value for r in self.roles),
            "auth_method": self.auth_method,
            "is_local_operator": self.is_local_operator,
        }
        if self.acts_for:
            out["acts_for"] = self.acts_for
        return out


class AccessDenied(PermissionError):
    """A principal lacks a permission. Carries enough to audit the refusal, never the credential."""

    def __init__(self, principal: Principal, permission: Permission,
                 project_id: Optional[str] = None):
        target = f" on project {project_id}" if project_id else ""
        super().__init__(f"{principal.subject or 'anonymous'} lacks {permission.value}{target}")
        self.principal = principal
        self.permission = permission
        self.project_id = project_id


def require(principal: Principal, permission: Permission,
            project_id: Optional[str] = None) -> None:
    """Raise AccessDenied unless `principal` holds `permission`."""
    if not principal.can(permission, project_id):
        raise AccessDenied(principal, permission, project_id)


# --------------------------------------------------------------------------- the local operator
#: The single implicit user of the workstation profile.
#:
#: It is an administrator because on a single-user workstation there is nobody to separate duties
#: *from*: pretending otherwise would add friction without adding a boundary. What it is NOT is a
#: fallback for the other profiles - `providers.resolve()` refuses to mint it outside
#: `workstation`, so a misconfigured shared deployment fails closed rather than silently
#: handing everyone administrator.
LOCAL_OPERATOR = Principal(
    subject="local-operator",
    display_name="Local operator",
    roles=frozenset({Role.ADMINISTRATOR}),
    is_local_operator=True,
    auth_method="local",
)

ANONYMOUS = Principal(subject="", display_name="anonymous", roles=frozenset(), auth_method="none")

#: What loopback trust alone no longer grants (owner decision Q1, R1-16, and its addendum). On
#: the workstation profile any local process reaches the API as the local operator. Changing the
#: settings (`finding_authority`, the egress profile, the safety mode), authorising a gated tool
#: call, deleting a project (and purging retained ones) and taking the unredacted raw export are
#: the acts a local process must not be able to perform by merely reaching the port. They need a
#: signed-in browser tab (session cookie plus the tab's check value) or the access token.
#: Deliberately NOT here (owner decision): `server:manage`, `audit:read`, `project:share` and
#: writing custom playbooks (`project:write`).
#:
#: `finding:review` (W3-2): an analyst's decision on a finding is recorded under the analyst's
#: name ("Reviewed by <subject>" in the report) and settles its verdict; after it, the model can
#: only propose. It is the "mark this as a false positive" act ADR 0007 defends against. Reached by
#: loopback trust alone, any local process (an agent harness running without its token, a tool
#: the target started) could sign one as the analyst, so it needs the session like an approval.
SESSION_ONLY: FrozenSet[Permission] = frozenset({
    Permission.SETTINGS_WRITE,
    Permission.APPROVAL_GRANT,
    Permission.PROJECT_DELETE,
    Permission.RAW_EXPORT,
    Permission.FINDING_REVIEW,
})

#: The local operator as loopback trust admits it: no credential was presented.
LOOPBACK_OPERATOR = Principal(
    subject=LOCAL_OPERATOR.subject,
    display_name=LOCAL_OPERATOR.display_name,
    roles=LOCAL_OPERATOR.roles,
    is_local_operator=True,
    auth_method="loopback",
    withheld=SESSION_ONLY,
)

#: The local operator through a signed-in browser session whose request carries the session's
#: check value (`browser_session`): full rights, like the access token.
SESSION_OPERATOR = Principal(
    subject=LOCAL_OPERATOR.subject,
    display_name=LOCAL_OPERATOR.display_name,
    roles=LOCAL_OPERATOR.roles,
    is_local_operator=True,
    auth_method="session",
)

#: The same session cookie WITHOUT the check value: a tab that never received it, or the cookie
#: replayed by another process or from another port. Everyday rights only, as loopback trust.
SESSION_COOKIE_OPERATOR = Principal(
    subject=LOCAL_OPERATOR.subject,
    display_name=LOCAL_OPERATOR.display_name,
    roles=LOCAL_OPERATOR.roles,
    is_local_operator=True,
    auth_method="session_cookie",
    withheld=SESSION_ONLY,
)

# --------------------------------------------------------------------------- the external harness
HARNESS_SUBJECT = "harness"
HARNESS_AUTH_METHOD = "harness_token"

#: Everything the harness token may do (owner decision Q1, R1-51), and nothing a role adds to it.
#: `project:read`, `finding:write` and `egress:declare` are the owner's set; `evidence:record` is
#: the bridge's own write (posted evidence, a data flow, the workflow phase, the meta-tools), split
#: from `analysis:run` so the harness cannot choose the target, run an analysis or a chat turn,
#: change the mode, upload, export, read the settings or the audit trail, or grant an approval.
HARNESS_PERMISSIONS: FrozenSet[Permission] = frozenset({
    Permission.PROJECT_READ,
    Permission.FINDING_WRITE,
    Permission.EGRESS_DECLARE,
    Permission.EVIDENCE_RECORD,
})

#: The principal a request bearing the harness token resolves to (workstation profile only). Its
#: own subject in the audit trail; it sees the projects the local operator owns.
HARNESS = Principal(
    subject=HARNESS_SUBJECT,
    display_name="External agent harness",
    roles=frozenset(),
    auth_method=HARNESS_AUTH_METHOD,
    grants=HARNESS_PERMISSIONS,
    acts_for=LOCAL_OPERATOR.subject,
)


def parse_roles(values: Any) -> FrozenSet[Role]:
    """Map arbitrary claim values onto known roles. Unknown values are ignored, never guessed."""
    if isinstance(values, str):
        values = [values]
    out = set()
    for value in (values or []):
        try:
            out.add(Role(str(value).strip().lower()))
        except ValueError:
            continue
    return frozenset(out)
