"""Identity, RBAC, project isolation and the audit trail (slice P2-S1).

Before this there was one process-wide shared token. Anyone who could reach the API could read,
modify, export or delete every project of every customer, and nothing recorded who did.
`DELETE /api/projects/{pid}` required only the ability to reach the endpoint.
"""
from __future__ import annotations

import os
import tempfile

import pytest

from reforge import audit, config
from reforge.identity import (ANONYMOUS, LOCAL_OPERATOR, AccessDenied, Permission, Principal,
                              Role, ROLE_PERMISSIONS, parse_roles, require)
from reforge import identity_providers as idp
from reforge.session import Session, can_access


def who(role: Role, subject: str = "u1") -> Principal:
    return Principal(subject=subject, roles=frozenset({role}))


# --------------------------------------------------------------------------- the role model
def test_read_only_cannot_change_anything():
    p = who(Role.READ_ONLY)
    assert p.can(Permission.PROJECT_READ)
    for forbidden in (Permission.PROJECT_WRITE, Permission.PROJECT_DELETE,
                      Permission.ANALYSIS_RUN, Permission.APPROVAL_GRANT,
                      Permission.FINDING_WRITE, Permission.SETTINGS_WRITE):
        assert not p.can(forbidden), forbidden


def test_a_reviewer_signs_off_but_does_not_run_the_analysis():
    """Someone approving a finding should not also be able to re-run what produced it."""
    p = who(Role.REVIEWER)
    assert p.can(Permission.FINDING_REVIEW)
    assert p.can(Permission.REPORT_EXPORT)
    assert not p.can(Permission.ANALYSIS_RUN)
    assert not p.can(Permission.FINDING_WRITE)


def test_an_analyst_works_but_does_not_administer():
    p = who(Role.ANALYST)
    for allowed in (Permission.ANALYSIS_RUN, Permission.ARTIFACT_UPLOAD,
                    Permission.FINDING_WRITE, Permission.APPROVAL_GRANT,
                    Permission.REPORT_EXPORT):
        assert p.can(allowed), allowed
    for forbidden in (Permission.RAW_EXPORT, Permission.SETTINGS_WRITE,
                      Permission.SERVER_MANAGE, Permission.USER_MANAGE,
                      Permission.PROJECT_DELETE, Permission.AUDIT_READ):
        assert not p.can(forbidden), forbidden


def test_running_an_engagement_is_not_administering_the_platform():
    """A security manager must not be able to turn off the controls they operate under."""
    p = who(Role.SECURITY_MANAGER)
    assert p.can(Permission.PROJECT_DELETE) and p.can(Permission.AUDIT_READ)
    assert not p.can(Permission.SETTINGS_WRITE)
    assert not p.can(Permission.SERVER_MANAGE)
    assert not p.can(Permission.USER_MANAGE)


def test_only_the_administrator_holds_every_permission():
    assert ROLE_PERMISSIONS[Role.ADMINISTRATOR] == frozenset(Permission)
    for role in Role:
        if role is not Role.ADMINISTRATOR:
            assert ROLE_PERMISSIONS[role] != frozenset(Permission)


def test_an_anonymous_principal_can_do_nothing():
    assert ANONYMOUS.is_anonymous()
    for permission in Permission:
        assert not ANONYMOUS.can(permission)


def test_require_raises_with_enough_to_audit_the_refusal():
    with pytest.raises(AccessDenied) as exc:
        require(who(Role.ANALYST), Permission.RAW_EXPORT, "proj-1")
    assert exc.value.permission is Permission.RAW_EXPORT
    assert exc.value.project_id == "proj-1"


# --------------------------------------------------------------------------- per-project roles
def test_a_project_role_grants_only_within_that_project():
    p = Principal("u1", roles=frozenset({Role.READ_ONLY}), project_roles={"p1": Role.ANALYST})
    assert p.can(Permission.ANALYSIS_RUN, "p1")
    assert not p.can(Permission.ANALYSIS_RUN, "p2")
    assert not p.can(Permission.ANALYSIS_RUN)


def test_a_project_role_cannot_take_away_a_global_permission():
    """Additive by design: a narrower project role must not silently demote someone."""
    p = Principal("u1", roles=frozenset({Role.SECURITY_MANAGER}),
                  project_roles={"p1": Role.READ_ONLY})
    assert p.can(Permission.PROJECT_DELETE, "p1")


# --------------------------------------------------------------------------- project isolation
def _project(owner: str = "", members=None) -> Session:
    s = Session("p1", "p")
    s.owner = owner
    s.members = members or {}
    return s


def test_an_owner_sees_their_project():
    assert can_access(who(Role.ANALYST, "alice"), _project(owner="alice"))


def test_another_analyst_does_not_see_someone_elses_project():
    assert not can_access(who(Role.ANALYST, "bob"), _project(owner="alice"))


def test_a_named_member_sees_it():
    assert can_access(who(Role.ANALYST, "bob"), _project(owner="alice", members={"bob": "analyst"}))


def test_a_cross_project_permission_implies_visibility():
    """Deleting or sharing any project implies being able to see it."""
    assert can_access(who(Role.SECURITY_MANAGER, "carol"), _project(owner="alice"))


def test_a_project_from_before_ownership_stays_visible():
    """Locking analysts out of their own history on upgrade would be the wrong failure."""
    assert can_access(who(Role.ANALYST, "bob"), _project(owner=""))


def test_no_project_is_visible_without_project_read():
    assert not can_access(ANONYMOUS, _project(owner=""))


# --------------------------------------------------------------------------- authentication
def test_the_local_operator_exists_only_on_the_workstation_profile(monkeypatch):
    """A misconfigured team deployment must fail closed, not hand everyone administrator."""
    class _Req:
        headers = {}

    monkeypatch.setattr(config, "IDENTITY_PROVIDER", "local")
    monkeypatch.setattr(config, "DEPLOYMENT_PROFILE", "workstation")
    assert idp.resolve(_Req(), config) is LOCAL_OPERATOR

    for shared in ("team",):
        monkeypatch.setattr(config, "DEPLOYMENT_PROFILE", shared)
        assert idp.resolve(_Req(), config).is_anonymous()


def test_claims_map_onto_roles_through_explicit_configuration():
    claims = {"sub": "abc", "name": "Alice", "email": "a@x.test",
              "realm_access": {"roles": ["sec-team", "offline_access"]}}
    p = idp.principal_from_claims(claims, roles_claim="realm_access.roles",
                                  role_map={"sec-team": "security_manager"})
    assert p.subject == "abc" and p.email == "a@x.test"
    assert p.roles == frozenset({Role.SECURITY_MANAGER})


def test_an_unmapped_group_grants_nothing():
    """Inferring a role from a group name is how someone gets permissions nobody granted."""
    p = idp.principal_from_claims({"sub": "x", "roles": ["wizards", "admins-ish"]})
    assert p.roles == frozenset()
    assert not p.can(Permission.PROJECT_READ)


def test_a_default_role_applies_only_when_nothing_mapped():
    assert idp.principal_from_claims({"sub": "x"}, default_role="read_only").roles == \
        frozenset({Role.READ_ONLY})
    # W25-3 N1: the role is granted by the map, not by the claim spelling a role name.
    mapped = idp.principal_from_claims({"sub": "x", "roles": ["analyst"]},
                                       role_map={"analyst": "analyst"}, default_role="read_only")
    assert mapped.roles == frozenset({Role.ANALYST})
    unmapped = idp.principal_from_claims({"sub": "x", "roles": ["analyst"]},
                                         default_role="read_only")
    assert unmapped.roles == frozenset({Role.READ_ONLY})


@pytest.mark.parametrize("claims,kwargs", [
    ({"sub": "x", "groups": ["Administrator"]}, {"roles_claim": "groups", "role_map": {}}),
    ({"sub": "x", "roles": ["administrator", "security_manager"]}, {}),
])
def test_a_group_that_spells_a_role_name_grants_nothing_unmapped(claims, kwargs):
    """Review N1 PoCs: an unmapped claim value naming a ReTrace role used to grant it."""
    p = idp.principal_from_claims(claims, **kwargs)
    assert p.roles == frozenset()
    assert not p.can(Permission.PROJECT_READ)


def test_a_mapped_group_still_grants_its_role_case_insensitively():
    p = idp.principal_from_claims({"sub": "x", "groups": ["SEC-Team", "Administrator"]},
                                  roles_claim="groups", role_map={"sec-team": "security_manager"})
    assert p.roles == frozenset({Role.SECURITY_MANAGER})


def test_an_empty_bearer_is_not_an_identity(monkeypatch):
    class _Req:
        headers = {"authorization": "Bearer "}

    monkeypatch.setattr(config, "IDENTITY_PROVIDER", "oidc_bearer")
    assert idp.resolve(_Req(), config).is_anonymous()


def test_a_malformed_token_is_rejected_without_calling_the_identity_provider(monkeypatch):
    """A typo must not become a round trip to the IdP, nor an outage-shaped error."""
    monkeypatch.setattr(config, "IDENTITY_PROVIDER", "oidc_bearer")
    monkeypatch.setattr(config, "OIDC_ISSUER", "https://issuer.test")

    def _must_not_be_called(issuer):
        raise AssertionError("the identity provider was contacted for a malformed token")

    monkeypatch.setattr(idp, "_discover_jwks_url", _must_not_be_called)

    class _Req:
        headers = {"authorization": "Bearer not-a-jwt"}

    with pytest.raises(idp.AuthenticationError):
        idp.resolve(_Req(), config)


def test_the_rejection_reason_is_not_handed_back_to_the_caller(monkeypatch):
    monkeypatch.setattr(config, "IDENTITY_PROVIDER", "oidc_bearer")
    monkeypatch.setattr(config, "OIDC_ISSUER", "https://issuer.test")
    # An audience is required on every profile since W25-3; without it this would stop earlier.
    monkeypatch.setattr(config, "OIDC_AUDIENCE", "retrace-api", raising=False)

    class _Req:
        headers = {"authorization": "Bearer aaa.bbb.ccc"}

    monkeypatch.setattr(idp, "_discover_jwks_url", lambda issuer: "https://issuer.test/jwks")
    with pytest.raises(idp.AuthenticationError) as exc:
        idp.resolve(_Req(), config)
    assert "not valid" in str(exc.value)
    assert "jwks" not in str(exc.value).lower()


def test_an_unreachable_identity_provider_is_not_reported_as_a_bad_credential(monkeypatch):
    """503, not 401. Otherwise an IdP outage looks like every user's login breaking at once."""
    monkeypatch.setattr(config, "IDENTITY_PROVIDER", "oidc_bearer")
    monkeypatch.setattr(config, "OIDC_ISSUER", "https://unreachable.invalid")
    # An audience is required on every profile since W25-3; without it the 503 would come from
    # the missing audience, not from the unreachable provider this test is about.
    monkeypatch.setattr(config, "OIDC_AUDIENCE", "retrace-api", raising=False)

    class _Req:
        headers = {"authorization": "Bearer aaa.bbb.ccc"}

    with pytest.raises(idp.IdentityProviderUnavailable, match="could not reach"):
        idp.resolve(_Req(), config)


def test_unknown_role_names_are_ignored_not_guessed():
    assert parse_roles(["analyst", "sorcerer", ""]) == frozenset({Role.ANALYST})


def test_describe_never_leaks_a_credential():
    """`auth_method` names how they authenticated; it must not carry what they authenticated with."""
    p = Principal("s", "Name", "e@x.test", frozenset({Role.ANALYST}), auth_method="oidc_bearer")
    described = p.describe()
    assert set(described) == {"subject", "display_name", "email", "roles",
                              "auth_method", "is_local_operator"}
    assert described["auth_method"] == "oidc_bearer"      # the method, not a token
    rendered = str(described)
    for forbidden in ("eyj", "secret", "password", "api_key"):   # eyJ = a JWT's first bytes
        assert forbidden not in rendered.lower()


# --------------------------------------------------------------------------- audit trail
@pytest.fixture()
def audit_dir(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    return tmp_path


def test_sensitive_actions_are_recorded_with_who_did_them(audit_dir):
    actor = who(Role.SECURITY_MANAGER, "alice")
    audit.record("project.delete", principal=actor, project_id="p1", name="engagement")
    entries = audit.read()
    assert entries[0]["action"] == "project.delete"
    assert entries[0]["actor"]["subject"] == "alice"
    assert entries[0]["detail"]["name"] == "engagement"


def test_refusals_are_recorded_too(audit_dir):
    """Recording only successes makes the trail a record of what went right."""
    audit.record("authz.denied", principal=who(Role.ANALYST, "bob"),
                 outcome="denied", permission="raw:export")
    assert audit.read()[0]["outcome"] == "denied"


def test_the_chain_detects_an_altered_entry(audit_dir):
    import json

    for i in range(3):
        audit.record("x", principal=who(Role.ANALYST), project_id=str(i))
    assert audit.verify()["ok"] is True

    path = audit._log_path()
    lines = path.read_text(encoding="utf-8").splitlines()
    tampered = json.loads(lines[1])
    tampered["detail"] = {"changed": True}
    lines[1] = json.dumps(tampered, sort_keys=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    result = audit.verify()
    assert result["ok"] is False and result["broken_at"] == 1


def test_the_chain_detects_a_removed_entry(audit_dir):
    for i in range(4):
        audit.record("x", principal=who(Role.ANALYST), project_id=str(i))
    path = audit._log_path()
    lines = path.read_text(encoding="utf-8").splitlines()
    del lines[2]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert audit.verify()["ok"] is False


def test_an_audit_write_failure_does_not_break_the_action(monkeypatch, tmp_path):
    """An audit failure must be loud, not fatal to the thing it was recording."""
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path / "nonexistent" / "deep")

    def _boom(*a, **k):
        raise OSError("read-only filesystem")

    monkeypatch.setattr(audit, "_log_path", _boom)
    entry = audit.record("project.delete", principal=who(Role.ANALYST))
    assert entry["action"] == "project.delete"       # returned, not raised


def test_the_audit_records_the_action_not_the_customer_content(audit_dir):
    audit.record("raw.export", principal=who(Role.SECURITY_MANAGER), project_id="p1")
    body = str(audit.read()[0])
    assert "p1" in body
    assert "findings" not in body and "evidence" not in body


# --------------------------------------------------------------------------- enforcement at the API
# The model above is worthless if a route forgets to consult it. These exercise the real app.
@pytest.fixture()
def api(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from reforge.server import app
    monkeypatch.setattr(config, "WORKSPACE_DIR", tmp_path)
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    with TestClient(app) as c:
        c.headers.update({"X-Reforge-Token": config.AUTH_TOKEN})
        yield c


def _as(client, role: Role, subject: str = "u1"):
    """Force the principal the server will see, leaving the rest of the stack real."""
    from reforge import server

    original = server.principal_of
    server.principal_of = lambda request: Principal(subject=subject, roles=frozenset({role}))
    client.addfinalizer = getattr(client, "addfinalizer", None)
    return original


def test_whoami_reports_the_caller_and_never_a_credential(api):
    body = api.get("/api/whoami").json()
    assert body["subject"] == "local-operator"
    assert "administrator" in body["roles"]
    assert "token" not in str(body).lower()


def test_a_created_project_belongs_to_its_creator(api):
    body = api.post("/api/projects", json={"name": "mine"}).json()
    assert body["owner"] == "local-operator"


def test_an_analyst_cannot_delete_a_project(api):
    from reforge import server

    created = api.post("/api/projects", json={"name": "x"}).json()
    original = server.principal_of
    server.principal_of = lambda request: Principal("bob", roles=frozenset({Role.ANALYST}))
    try:
        r = api.delete(f"/api/projects/{created['id']}")
        # Either forbidden (lacks the permission) or not-found (cannot see someone else's project);
        # both are correct refusals, and neither is a deletion.
        assert r.status_code in (403, 404), r.text
        assert r.json()["error"]["code"] in ("forbidden", "not_found")
    finally:
        server.principal_of = original
    assert api.get(f"/api/projects/{created['id']}").status_code == 200, "it was deleted anyway"


def test_an_analyst_cannot_change_the_security_posture(api):
    from reforge import server

    original = server.principal_of
    server.principal_of = lambda request: Principal("bob", roles=frozenset({Role.ANALYST}))
    try:
        r = api.post("/api/settings", json={"safety_mode": "autonomous"})
        assert r.status_code == 403
        assert r.json()["error"]["context"]["permission"] == "settings:write"
    finally:
        server.principal_of = original
    assert config.SAFETY_MODE != "autonomous", "the posture changed despite the refusal"


def test_an_analyst_cannot_take_the_unredacted_dump(api):
    from reforge import server

    created = api.post("/api/projects", json={"name": "x"}).json()
    original = server.principal_of
    server.principal_of = lambda request: Principal(
        "bob", roles=frozenset({Role.ANALYST}), project_roles={created["id"]: Role.ANALYST})
    try:
        r = api.get(f"/api/projects/{created['id']}/raw-export")
        assert r.status_code in (403, 404)
    finally:
        server.principal_of = original


def test_a_project_listing_is_filtered_to_what_the_caller_may_see(api):
    from reforge import server

    api.post("/api/projects", json={"name": "alice-project"})
    original = server.principal_of
    server.principal_of = lambda request: Principal("bob", roles=frozenset({Role.ANALYST}))
    try:
        listed = api.get("/api/projects").json()["projects"]
        assert all(p.get("name") != "alice-project" for p in listed), \
            "another analyst's project appeared in the listing"
    finally:
        server.principal_of = original


def test_a_refusal_is_audited(api):
    from reforge import server

    original = server.principal_of
    server.principal_of = lambda request: Principal("bob", roles=frozenset({Role.ANALYST}))
    try:
        api.post("/api/settings", json={"safety_mode": "autonomous"})
    finally:
        server.principal_of = original
    denials = [e for e in audit.read(limit=50) if e["action"] == "authz.denied"]
    assert denials and denials[0]["actor"]["subject"] == "bob"
    assert denials[0]["detail"]["permission"] == "settings:write"


def test_the_audit_endpoint_needs_the_audit_permission(api):
    from reforge import server

    original = server.principal_of
    server.principal_of = lambda request: Principal("bob", roles=frozenset({Role.ANALYST}))
    try:
        assert api.get("/api/audit").status_code == 403
    finally:
        server.principal_of = original
    assert api.get("/api/audit").status_code == 200


def test_no_route_returns_the_unfiltered_project_list():
    """A listing route that skips the ownership filter would undo project isolation entirely."""
    from pathlib import Path

    source = (Path(__file__).resolve().parent.parent / "reforge" / "server.py").read_text(
        encoding="utf-8")
    assert "store.list_projects()" not in source, \
        "a route calls the unfiltered listing; use store.list_projects_for(principal)"


# --------------------------------------------------------------------------- W25-3: ownerless, Q3
# Owner decision Q3 (2026-12-02): on the team profile a project created before ownership existed
# is visible only to `project:share` holders until an administrator assigns an owner. The
# workstation profile is unchanged.
def test_on_a_workstation_an_ownerless_project_stays_visible_to_every_reader(monkeypatch):
    monkeypatch.setattr(config, "DEPLOYMENT_PROFILE", "workstation")
    for role in (Role.READ_ONLY, Role.REVIEWER, Role.ANALYST, Role.SECURITY_MANAGER,
                 Role.ADMINISTRATOR):
        assert can_access(who(role, "bob"), _project(owner=""))


@pytest.mark.parametrize("profile", ["team", "", "enterprise"])
def test_on_a_shared_install_an_ownerless_project_needs_project_share(monkeypatch, profile):
    monkeypatch.setattr(config, "DEPLOYMENT_PROFILE", profile)
    for role in (Role.READ_ONLY, Role.REVIEWER, Role.ANALYST):
        assert not can_access(who(role, "bob"), _project(owner="")), role
    for role in (Role.SECURITY_MANAGER, Role.ADMINISTRATOR):
        assert can_access(who(role, "carol"), _project(owner="")), role
    # Owned projects are unaffected.
    assert can_access(who(Role.ANALYST, "alice"), _project(owner="alice"))
    assert not can_access(who(Role.ANALYST, "bob"), _project(owner="alice"))
    assert not can_access(ANONYMOUS, _project(owner=""))


class _Caller:
    """The principal the auth middleware resolves, swapped per block: on `team` the local
    operator does not exist, so the identity provider itself is replaced."""

    def __init__(self, monkeypatch):
        self.principal = LOCAL_OPERATOR
        monkeypatch.setattr(idp, "resolve", lambda request, cfg: self.principal)

    def __call__(self, role, subject):
        self.principal = Principal(subject=subject, roles=frozenset({role}),
                                   auth_method="oidc_bearer")
        return self


@pytest.fixture()
def legacy_project(api):
    from reforge.server import store

    s = store.create(name="from-before-ownership")       # no owner, persisted
    assert s.owner == ""
    return s.id


def _listed(client):
    return {p["id"] for p in client.get("/api/projects").json()["projects"]}


def test_on_team_an_analyst_neither_lists_nor_opens_an_ownerless_project(
        api, legacy_project, monkeypatch):
    caller = _Caller(monkeypatch)
    monkeypatch.setattr(config, "DEPLOYMENT_PROFILE", "team")
    caller(Role.ANALYST, "bob")
    assert legacy_project not in _listed(api)
    r = api.get(f"/api/projects/{legacy_project}")
    assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"
    caller(Role.SECURITY_MANAGER, "carol")
    assert legacy_project in _listed(api)
    assert api.get(f"/api/projects/{legacy_project}").status_code == 200


def test_on_a_workstation_the_listing_still_shows_it(api, legacy_project, monkeypatch):
    caller = _Caller(monkeypatch)
    monkeypatch.setattr(config, "DEPLOYMENT_PROFILE", "workstation")
    caller(Role.ANALYST, "bob")
    assert legacy_project in _listed(api)
    assert api.get(f"/api/projects/{legacy_project}").status_code == 200


def test_an_administrator_assigns_the_owner_and_the_owner_sees_it_again(
        api, legacy_project, monkeypatch):
    caller = _Caller(monkeypatch)
    monkeypatch.setattr(config, "DEPLOYMENT_PROFILE", "team")
    caller(Role.ADMINISTRATOR, "admin")
    row = [p for p in api.get("/api/projects").json()["projects"] if p["id"] == legacy_project]
    assert row and row[0]["owner"] == "", "the listing shows which projects still need an owner"
    # An analyst cannot assign one (not even to themselves).
    caller(Role.ANALYST, "bob")
    r = api.post(f"/api/projects/{legacy_project}/owner", json={"owner": "bob"})
    assert r.status_code == 403 and r.json()["error"]["context"]["permission"] == "project:share"
    caller(Role.ADMINISTRATOR, "admin")
    r = api.post(f"/api/projects/{legacy_project}/owner", json={"owner": "bob"})
    assert r.status_code == 200 and r.json()["owner"] == "bob"
    caller(Role.ANALYST, "bob")
    assert legacy_project in _listed(api)
    assert api.get(f"/api/projects/{legacy_project}").status_code == 200
    caller(Role.ANALYST, "eve")
    assert legacy_project not in _listed(api)
    # Only an ownerless project can be assigned: no transfer through this route.
    caller(Role.ADMINISTRATOR, "admin")
    r = api.post(f"/api/projects/{legacy_project}/owner", json={"owner": "eve"})
    assert r.status_code == 409
    assigned = [e for e in audit.read(limit=50) if e["action"] == "project.owner_assigned"]
    assert assigned and assigned[0]["project_id"] == legacy_project


@pytest.mark.parametrize("owner", ["", "   ", "a\nb", "x" * 257,
                                   "bob​",            # zero-width space (Cf)
                                   "‮bob",            # right-to-left override (Cf)
                                   "bob\u0085",            # C1 control (next line)
                                   "bob x",           # line separator (Zl)
                                   "bob",            # private use (Co)
                                   " bob",            # leading no-break space
                                   "bob ",            # trailing no-break space
                                   "bob　",            # ideographic space
                                   "b ob",            # no-break space inside
                                   "bоb",             # Latin with a Cyrillic "o"
                                   "аlice@example.org"])  # Cyrillic "a" + Latin
def test_an_unusable_owner_is_refused(api, legacy_project, owner):
    r = api.post(f"/api/projects/{legacy_project}/owner", json={"owner": owner})
    assert r.status_code == 400
    from reforge.server import store
    assert store.get(legacy_project).owner == ""


@pytest.mark.parametrize("owner", ["auth0|5f1c2e", "1b2c3d4e-0000-4000-8000-000000000001",
                                   "alice@example.org", "борис",
                                   "田中さん", "j. doe"])
def test_a_plain_subject_in_one_script_is_accepted(api, owner):
    from reforge.server import store

    pid = store.create(name="legacy").id
    r = api.post(f"/api/projects/{pid}/owner", json={"owner": owner})
    assert r.status_code == 200 and r.json()["owner"] == owner


def test_the_owner_is_stored_nfc_normalised(api, legacy_project):
    """Two spellings of the same subject name one owner: `e` + combining acute is `é`."""
    r = api.post(f"/api/projects/{legacy_project}/owner", json={"owner": "josé"})
    assert r.status_code == 200 and r.json()["owner"] == "josé"


# --------------------------------------------------------------------------- W25-3 M3: audience
class _Bearer:
    headers = {"authorization": "Bearer aaa.bbb.ccc"}


@pytest.mark.parametrize("audience", ["", "   ", ["retrace-api"], None])
def test_a_shared_install_refuses_bearer_tokens_with_no_audience(monkeypatch, audience):
    """An empty or unreadable audience switched `verify_aud` off: any token the issuer signed
    for any application was accepted. Refused before the identity provider is contacted."""
    monkeypatch.setattr(config, "DEPLOYMENT_PROFILE", "team")
    monkeypatch.setattr(config, "IDENTITY_PROVIDER", "oidc_bearer")
    monkeypatch.setattr(config, "OIDC_ISSUER", "https://issuer.test")
    monkeypatch.setattr(config, "OIDC_AUDIENCE", audience, raising=False)

    def _must_not_be_called(issuer):
        raise AssertionError("the identity provider was contacted")

    monkeypatch.setattr(idp, "_discover_jwks_url", _must_not_be_called)
    with pytest.raises(idp.IdentityProviderUnavailable, match="oidc_audience"):
        idp.resolve(_Bearer(), config)


def test_a_workstation_using_oidc_also_needs_an_audience(monkeypatch):
    """Fix round 2: OIDC without an audience accepts any token for any application of that
    issuer; the workstation profile is no exception once it chose oidc_bearer."""
    monkeypatch.setattr(config, "DEPLOYMENT_PROFILE", "workstation")
    monkeypatch.setattr(config, "IDENTITY_PROVIDER", "oidc_bearer")
    monkeypatch.setattr(config, "OIDC_ISSUER", "https://issuer.test")
    monkeypatch.setattr(config, "OIDC_AUDIENCE", "", raising=False)
    monkeypatch.setattr(idp, "_discover_jwks_url",
                        lambda issuer: (_ for _ in ()).throw(AssertionError("contacted")))
    with pytest.raises(idp.IdentityProviderUnavailable, match="oidc_audience"):
        idp.resolve(_Bearer(), config)


def test_a_configured_audience_goes_on_to_verification(monkeypatch):
    monkeypatch.setattr(config, "DEPLOYMENT_PROFILE", "team")
    monkeypatch.setattr(config, "IDENTITY_PROVIDER", "oidc_bearer")
    monkeypatch.setattr(config, "OIDC_ISSUER", "https://issuer.test")
    monkeypatch.setattr(config, "OIDC_AUDIENCE", "retrace-api", raising=False)
    monkeypatch.setattr(idp, "_discover_jwks_url", lambda issuer: "https://issuer.test/jwks")
    with pytest.raises(idp.AuthenticationError):        # a junk token, verified and refused
        idp.resolve(_Bearer(), config)


def test_an_empty_roles_claim_reads_no_roles():
    """The fail-closed value of an unreadable `oidc_roles_claim` is "", not `roles`."""
    claims = {"sub": "x", "roles": ["administrator"]}
    assert idp.principal_from_claims(claims, roles_claim="").roles == frozenset()
