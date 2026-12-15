"""Batch 24, "model per role": the settings, the project override, the roles payload, the report.

ADR 0009 with the owner decisions D1-D4, contract section 2 (branch settings24). What has to hold:
- `role_models` / `role_fallbacks` are install settings: {key: reference}, at most 32 keys, keys
  `lead`, `*` or a role name, references in the contract grammar. Checked with
  `role_models.validate` against the install profile; an unreadable binding becomes `{}`; a
  binding that adds a cloud reference is a relaxation (never migrated, never applied from a
  partly unreadable configuration, audited as one).
- A project may override `operating_profile`, `role_models` and `role_fallbacks` (D3): persisted,
  reloaded, sanitised, cleared; GET is `project:read`, PUT `settings:write` (default deny holds);
  422 `{"detail": [messages]}`; a project profile wider than the install's is a relaxation,
  audited by keys and digest; a team install never lets a project reach `frontier`.
- `GET /api/roles` carries origin, sha256, code_reading and the binding (`role_models.resolve`).
- The reproducibility section and the raw export name the profile in force and its source, each
  role's reference and fallback, and every fallback that fired (`fallback_from`).

`reforge.role_models` belongs to the llm24 branch: these tests install a fake shaped exactly like
contract section 1, and one test checks the real module when it is there.
"""
from __future__ import annotations

import json
import sys
import types

import pytest

import reforge
from reforge import audit, config, llm, raw_export, report_pt, route_policy, team
from reforge import settings as settings_mod
from reforge.identity import Permission, Principal, Role
from reforge.session import Session, load_model_settings

PAYLOAD = '"><img src=x onerror=alert(1)>|`'
CODE_ROLES = ("static", "dynamic", "reconstruct", "validator")
D2_WARNING = "the role will not see decompiler or disassembly output"
MEMORY_WARNING = "each switch reloads a model on this machine"


# =========================================================================== the fake resolver
def _family(cls: str) -> str:
    return "cloud" if cls == "cloud" else "local"


def _make_fake(lab: bool = False) -> types.ModuleType:
    """`reforge.role_models` as contract section 1 shapes it, with its rules: cloud refused under
    local_only / offline_deterministic, D1 no mixing outside hybrid, D2 warning under hybrid,
    D4 fallback in the same family, the memory warning for two loopback local models."""
    m = types.ModuleType("reforge.role_models")
    m.ROLE_KEYS = ("lead", "*")
    m.calls = []

    def parse(ref):
        if ref == "inherit":
            return None
        provider, _, model = str(ref).partition(":")
        return provider, model

    def ref_class(ref, cfg=None):
        p = parse(ref)
        if p is None:
            return "local"
        if p[0] in ("anthropic", "openrouter"):
            return "cloud"
        return "lab" if lab else "local"

    def validate(bindings, fallbacks, profile):
        m.calls.append(("validate", dict(bindings), dict(fallbacks), profile))
        errors = []
        refs = [(k, r) for k, r in {**bindings}.items() if r != "inherit"]
        refs += [(f"fallback {k}", r) for k, r in fallbacks.items() if r != "inherit"]
        if profile in ("local_only", "offline_deterministic"):
            errors += [f"{k}: a cloud reference is refused under {profile}"
                       for k, r in refs if ref_class(r) == "cloud"]
        elif profile != "hybrid" and len({_family(ref_class(r)) for _k, r in refs}) > 1:
            errors.append("D1: outside hybrid one binding is all local or all cloud")
        for k, fb in fallbacks.items():
            primary = bindings.get(k) or bindings.get("*") or "inherit"
            if primary != "inherit" and _family(ref_class(fb)) != _family(ref_class(primary)):
                errors.append(f"D4: the fallback of {k} is not in the family of its primary")
        return errors

    def warnings(bindings, fallbacks, profile):
        out = []
        if profile == "hybrid":
            out += [f"{k}: {D2_WARNING}" for k, r in bindings.items()
                    if k in CODE_ROLES and ref_class(r) == "cloud"]
        local = {r for r in list(bindings.values()) + list(fallbacks.values())
                 if str(r).startswith("local:")}
        if len(local) > 1 and not lab:
            out.append(f"two local models: {MEMORY_WARNING}")
        return out

    def effective(session):
        own = getattr(session, "model_settings", None) or {}
        install = {"operating_profile": config.OPERATING_PROFILE,
                   "role_models": dict(config.ROLE_MODELS),
                   "role_fallbacks": dict(config.ROLE_FALLBACKS)}
        view = {"source": {}}
        for key, out in (("operating_profile", "profile"), ("role_models", "role_models"),
                         ("role_fallbacks", "role_fallbacks")):
            value = own.get(key)
            view[out] = value if value is not None else install[key]
            view["source"][out] = "project" if value is not None else "install"
        return view

    def resolve(session, role):
        eff = effective(session)
        ref = eff["role_models"].get(role) or eff["role_models"].get("*") or "inherit"
        p = parse(ref) or ("local", config.LOCAL_MODEL)
        fb = eff["role_fallbacks"].get(role) or eff["role_fallbacks"].get("*")
        fpar = parse(fb) if fb else None
        return {"provider": p[0], "model": p[1], "class": ref_class(ref),
                "fallback": ({"provider": fpar[0], "model": fpar[1], "class": ref_class(fb)}
                             if fpar else None),
                "ref": ref, "source": eff["source"]["role_models"]}

    m.parse, m.ref_class, m.validate, m.warnings = parse, ref_class, validate, warnings
    m.effective, m.resolve = effective, resolve
    return m


@pytest.fixture()
def fake_rm(monkeypatch):
    fake = _make_fake()
    monkeypatch.setitem(sys.modules, "reforge.role_models", fake)
    monkeypatch.setattr(reforge, "role_models", fake, raising=False)
    return fake


@pytest.fixture()
def no_rm(monkeypatch):
    """A build without the resolver: `from . import role_models` raises ImportError."""
    monkeypatch.setitem(sys.modules, "reforge.role_models", None)
    monkeypatch.delattr(reforge, "role_models", raising=False)


@pytest.fixture()
def restored():
    """Routes and apply_runtime rebind config.SETTINGS and re-export the facade: put both back."""
    saved = config.SETTINGS
    yield
    config.SETTINGS = saved
    config._export()
    llm.reset()


def _install(**values):
    config.SETTINGS = settings_mod.Settings(**values)
    config._export()


@pytest.fixture()
def api(tmp_path, monkeypatch, restored):
    from fastapi.testclient import TestClient

    from reforge.server import app
    monkeypatch.setattr(config, "WORKSPACE_DIR", tmp_path)
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    with TestClient(app) as c:
        c.headers.update({"X-Reforge-Token": config.AUTH_TOKEN})
        yield c


class _As:
    def __init__(self, role, subject="bob"):
        self.principal = Principal(subject=subject,
                                   roles=frozenset({role}) if role else frozenset())

    def __enter__(self):
        from reforge import server
        self._original = server.principal_of
        server.principal_of = lambda request: self.principal
        return self.principal

    def __exit__(self, *exc):
        from reforge import server
        server.principal_of = self._original


def _audits(action, pid=""):
    """The entries' details, newest first, with their outcome."""
    return [{**e.get("detail", {}), "outcome": e.get("outcome")}
            for e in audit.read(limit=50, action=action, project_id=pid)]


# =========================================================================== 1. shape and bounds
def test_a_binding_in_shape_is_kept_and_stripped():
    s = settings_mod.Settings(role_models={" lead ": " anthropic:claude-sonnet-4-5 ",
                                           "*": "inherit", "static": "local:qwen3:8b",
                                           "my-role_2": "openrouter:qwen/qwen3-30b-a3b"},
                              role_fallbacks={"lead": "openrouter:anthropic/claude-sonnet-4.5"})
    assert s.role_models == {"lead": "anthropic:claude-sonnet-4-5", "*": "inherit",
                             "static": "local:qwen3:8b",
                             "my-role_2": "openrouter:qwen/qwen3-30b-a3b"}
    assert settings_mod.Settings().role_models == {} == settings_mod.Settings().role_fallbacks


@pytest.mark.parametrize("value,needle", [
    ({f"r{i}": "inherit" for i in range(33)}, "at most 32"),
    ({"Static": "inherit"}, "is not lead, * or a role name"),
    ({"9role": "inherit"}, "is not lead, * or a role name"),
    ({"a" * 33: "inherit"}, "is not lead, * or a role name"),
    ({"static": "gpt:4"}, "is not a model reference"),
    ({"static": "local:"}, "is not a model reference"),
    ({"static": "local:" + "m" * 121}, "is not a model reference"),
    ({"static": "anthropic:claude sonnet"}, "is not a model reference"),
    ({"static": 7}, "is not a model reference"),
    (["lead"], "must be an object"),
    ("lead=local:x", "must be an object"),
])
def test_a_binding_out_of_shape_is_refused(value, needle):
    problems = settings_mod.binding_problems(value, "role_models")
    assert problems and any(needle in p for p in problems), problems
    with pytest.raises(Exception):
        settings_mod.Settings(role_models=value)


def test_32_keys_is_the_bound_and_a_reference_is_never_quoted():
    ok = {f"r{i}": "inherit" for i in range(31)} | {"lead": "local:m"}
    assert settings_mod.binding_problems(ok) == []
    secret = "local:user:hunter2@gpu"     # in the grammar: fine, and never echoed
    bad = {"static": secret + " x"}
    msg = "; ".join(settings_mod.binding_problems(bad))
    assert "hunter2" not in msg and "static" in msg
    junk = {PAYLOAD: "inherit"}
    assert "img" not in "; ".join(settings_mod.binding_problems(junk))


def test_an_unreadable_binding_fails_closed_to_inherit(tmp_path):
    (tmp_path / "settings.json").write_text(json.dumps({
        "operating_profile": "hybrid", "role_models": {"Lead!": "anthropic:x"},
        "role_fallbacks": "openrouter:y"}), encoding="utf-8")
    s, notes, dropped = settings_mod.load_report(tmp_path, environ={})
    assert s.role_models == {} and s.role_fallbacks == {}
    assert {"role_models", "role_fallbacks"} <= set(dropped)
    assert s.operating_profile == "hybrid"
    assert settings_mod.FAIL_CLOSED_VALUES["role_models"] == {}


def test_a_cloud_binding_is_a_relaxation_never_applied_from_a_partly_unreadable_file(tmp_path):
    """NEVER_MIGRATED + `_relaxes`: one unreadable field drops a binding that adds the cloud;
    a binding that keeps every role local is kept."""
    assert {"role_models", "role_fallbacks"} <= settings_mod.NEVER_MIGRATED
    assert settings_mod._relaxes("role_models", {"lead": "anthropic:x"}, {})
    assert settings_mod._relaxes("role_fallbacks", {"*": "openrouter:a/b"}, {})
    assert not settings_mod._relaxes("role_models", {"lead": "local:qwen3:8b"}, {})
    (tmp_path / "settings.json").write_text(json.dumps({
        "max_tokens": "lots", "role_models": {"lead": "anthropic:claude-sonnet-4-5"},
        "role_fallbacks": {"static": "local:qwen3:14b"}}), encoding="utf-8")
    s, _notes, dropped = settings_mod.load_report(tmp_path, environ={})
    assert "max_tokens" in dropped
    assert s.role_models == {}                          # the cloud binding is not applied
    assert s.role_fallbacks == {"static": "local:qwen3:14b"}


def test_the_binding_reads_from_the_environment_as_json(tmp_path):
    env = {"REFORGE_ROLE_MODELS": '{"lead": "local:qwen3:8b", "*": "inherit"}'}
    s, _n, dropped = settings_mod.load_report(tmp_path, environ=env)
    assert s.role_models == {"lead": "local:qwen3:8b", "*": "inherit"} and not dropped
    s, notes, dropped = settings_mod.load_report(
        tmp_path, environ={"REFORGE_ROLE_MODELS": "lead=anthropic:x"})
    assert s.role_models == {} and "role_models" in dropped
    assert not any("anthropic:x" in n for n in notes)


def test_binding_relaxes_names_the_keys_newly_sent_to_the_cloud():
    old = {"lead": "anthropic:a", "static": "local:m"}
    new = {"lead": "anthropic:b", "static": "openrouter:x/y", "recon": "local:m",
           "*": "anthropic:c"}
    assert settings_mod.binding_relaxes(new, old) == ["*", "static"]
    assert settings_mod.binding_relaxes({"lead": "local:m"}, {}) == []
    assert settings_mod.profile_relaxes("frontier", "local_only")
    assert not settings_mod.profile_relaxes("local_only", "hybrid")
    assert settings_mod.profile_relaxes("bogus", "frontier")


# =========================================================================== 2. rules per profile
@pytest.mark.parametrize("profile,binding,fallbacks,error", [
    ("local_only", {"lead": "anthropic:claude-sonnet-4-5"}, {}, "refused under local_only"),
    ("offline_deterministic", {"*": "openrouter:a/b"}, {}, "refused under offline"),
    ("local_only", {"lead": "local:qwen3:8b"}, {}, None),
    ("frontier", {"lead": "anthropic:x", "static": "local:qwen3:8b"}, {}, "D1"),
    ("frontier", {"lead": "anthropic:x", "static": "openrouter:a/b"}, {}, None),
    ("hybrid", {"lead": "anthropic:x", "static": "local:qwen3:8b"}, {}, None),
    ("hybrid", {"lead": "anthropic:x"}, {"lead": "local:qwen3:8b"}, "D4"),
    ("frontier", {"lead": "anthropic:x"}, {"lead": "openrouter:a/b"}, None),
    ("local_only", {"static": "local:qwen3:8b"}, {"static": "local:qwen3:14b"}, None),
])
def test_validation_follows_the_install_profile(fake_rm, restored, profile, binding, fallbacks,
                                                error):
    _install(operating_profile=profile)
    before = dict(config.SETTINGS.role_models)
    if error is None:
        config.apply_runtime(role_models=binding, role_fallbacks=fallbacks)
        assert config.SETTINGS.role_models == binding
        assert config.ROLE_MODELS == binding and config.ROLE_FALLBACKS == fallbacks
    else:
        with pytest.raises(config.RoleBindingRejected) as exc:
            config.apply_runtime(role_models=binding, role_fallbacks=fallbacks)
        assert any(error in m for m in exc.value.messages)
        assert config.SETTINGS.role_models == before        # the running settings are kept
    assert fake_rm.calls[-1][3] == profile                  # checked against the install's


def test_hybrid_warns_for_a_code_reading_role_on_the_cloud(fake_rm, restored):
    _install(operating_profile="hybrid")
    config.apply_runtime(role_models={"static": "anthropic:claude-sonnet-4-5",
                                      "recon": "local:qwen3:8b"})
    cur = config.current_settings()
    assert cur["role_models_errors"] == []
    assert any(D2_WARNING in w and w.startswith("static") for w in cur["role_models_warnings"])


def test_two_local_models_on_loopback_warn_about_memory(fake_rm, restored):
    _install(operating_profile="local_only")
    config.apply_runtime(role_models={"lead": "local:qwen3:8b", "static": "local:qwen3:14b"})
    assert any(MEMORY_WARNING in w for w in config.current_settings()["role_models_warnings"])


def test_without_the_resolver_a_binding_is_refused(no_rm, restored):
    _install(operating_profile="frontier")
    with pytest.raises(config.RoleBindingRejected) as exc:
        config.apply_runtime(role_models={"lead": "anthropic:x"})
    assert exc.value.messages == [settings_mod.ROLE_MODELS_UNAVAILABLE]
    config.apply_runtime(role_models={})                    # binding nothing is always fine
    assert config.SETTINGS.role_binding_problems() == []


def test_a_resolver_that_fails_does_not_pass_the_binding(fake_rm, monkeypatch, restored):
    def boom(*a):
        raise RuntimeError("x")
    monkeypatch.setattr(fake_rm, "validate", boom)
    errors, _w = settings_mod.role_binding_check({"lead": "anthropic:x"}, {}, "frontier")
    assert errors and "could not be checked" in errors[0]


# =========================================================================== 3. POST /api/settings
def test_the_settings_route_sets_reports_and_persists_the_binding(fake_rm, api, tmp_path):
    _install(operating_profile="hybrid")
    r = api.post("/api/settings", json={
        "role_models": {"lead": "anthropic:claude-sonnet-4-5", "static": "local:qwen3:8b"},
        "role_fallbacks": {"lead": "openrouter:anthropic/claude-sonnet-4.5"}, "persist": True})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["role_models"] == {"lead": "anthropic:claude-sonnet-4-5",
                                   "static": "local:qwen3:8b"}
    assert body["role_models_errors"] == [] and isinstance(body["role_models_warnings"], list)
    stored = json.loads((tmp_path / "settings.json").read_text(encoding="utf-8"))
    assert stored["role_models"]["lead"] == "anthropic:claude-sonnet-4-5"
    reloaded, _notes = settings_mod.load(tmp_path, environ={})
    assert reloaded.role_fallbacks == {"lead": "openrouter:anthropic/claude-sonnet-4.5"}


def test_the_settings_route_answers_422_with_the_messages(fake_rm, api):
    _install(operating_profile="local_only")
    before = dict(config.SETTINGS.role_models)
    r = api.post("/api/settings", json={"role_models": {"lead": "anthropic:x"}})
    assert r.status_code == 422
    detail = r.json()["detail"]
    assert isinstance(detail, list) and any("refused under local_only" in m for m in detail)
    assert config.SETTINGS.role_models == before
    r = api.post("/api/settings", json={"role_models": {f"r{i}": "inherit" for i in range(40)}})
    assert r.status_code == 422 and any("at most 32" in m for m in r.json()["detail"])


def test_a_cloud_binding_on_the_install_is_audited_as_a_relaxation(fake_rm, api):
    _install(operating_profile="frontier")
    r = api.post("/api/settings", json={"role_models": {"lead": "anthropic:claude-x",
                                                        "static": "anthropic:claude-y"}})
    assert r.status_code == 200, r.text
    entry = _audits("settings.write")[0]
    blob = json.dumps(entry)
    assert entry["role_models_keys"] == ["lead", "static"]
    assert entry["role_models_sha256"] == settings_mod.binding_digest(
        {"lead": "anthropic:claude-x", "static": "anthropic:claude-y"})
    assert entry["role_models_adds_cloud"] == ["lead", "static"]
    assert entry["relaxation"] is True and entry["authorised_by"] == "settings:write"
    assert "claude-x" not in blob and "claude-y" not in blob   # keys and digest, no value
    # Same family, other model: no key newly on the cloud, no relaxation.
    api.post("/api/settings", json={"role_models": {"lead": "anthropic:claude-z"}})
    assert "relaxation" not in _audits("settings.write")[0]


# =========================================================================== 4. project override
def _project(api, name="ms24"):
    return api.post("/api/projects", json={"name": name}).json()["id"]


def test_the_override_is_set_served_persisted_reloaded_and_cleared(fake_rm, api):
    from reforge.server import store
    _install(operating_profile="hybrid", role_models={"lead": "anthropic:claude-sonnet-4-5"})
    pid = _project(api)
    view = api.get(f"/api/projects/{pid}/model_settings").json()
    assert view["project"] is None and view["errors"] == []
    assert view["install"]["role_models"] == {"lead": "anthropic:claude-sonnet-4-5"}
    assert view["effective"]["source"]["profile"] == "install"
    r = api.put(f"/api/projects/{pid}/model_settings",
                json={"operating_profile": "local_only",
                      "role_models": {"lead": "local:qwen3:8b", "*": "inherit"}})
    assert r.status_code == 200, r.text
    view = r.json()
    assert view["project"] == {"operating_profile": "local_only",
                               "role_models": {"lead": "local:qwen3:8b", "*": "inherit"},
                               "role_fallbacks": None}
    assert view["effective"]["profile"] == "local_only"
    assert view["effective"]["source"] == {"profile": "project", "role_models": "project",
                                           "role_fallbacks": "install"}
    assert view["lead"]["model"] == "qwen3:8b"
    # Persisted: a fresh load from the database carries it.
    store._sessions.pop(pid, None)
    fresh = store.load(pid)
    assert fresh.model_settings["role_models"] == {"lead": "local:qwen3:8b", "*": "inherit"}
    assert api.get(f"/api/projects/{pid}/model_settings").json()["project"]["operating_profile"] \
        == "local_only"
    r = api.put(f"/api/projects/{pid}/model_settings", json={"clear": True})
    assert r.status_code == 200 and r.json()["project"] is None
    store._sessions.pop(pid, None)
    assert store.load(pid).model_settings is None
    assert [e["clear"] for e in _audits("project.model_settings", pid)[:2]] == [True, False]


@pytest.mark.parametrize("body,needle", [
    ({"operating_profile": "everything"}, "operating_profile must be one of"),
    ({"role_models": {"lead": "gpt:4"}}, "is not a model reference"),
    ({"role_fallbacks": {f"r{i}": "inherit" for i in range(33)}}, "at most 32"),
    ({}, "nothing to override"),
    ({"model": "anthropic:x"}, "unknown field"),
    ({"clear": True, "operating_profile": "hybrid"}, "takes no other field"),
    ({"clear": "yes"}, "clear must be true or false"),
    ([1, 2], "must be a JSON object"),
])
def test_an_invalid_override_answers_422_with_messages(fake_rm, api, body, needle):
    pid = _project(api)
    r = api.put(f"/api/projects/{pid}/model_settings", json=body)
    assert r.status_code == 422, r.text
    detail = r.json()["detail"]
    assert isinstance(detail, list) and any(needle in m for m in detail), detail
    assert api.get(f"/api/projects/{pid}/model_settings").json()["project"] is None
    assert _audits("project.model_settings", pid)[0]["outcome"] == "refused"


def test_the_override_is_checked_under_the_profile_it_would_run_on(fake_rm, api):
    """A project that narrows to local_only while the install binds the lead to the cloud: the
    install's binding would be in force, so the rules refuse it until the project overrides
    the binding too."""
    _install(operating_profile="hybrid", role_models={"lead": "anthropic:claude-sonnet-4-5"})
    pid = _project(api)
    r = api.put(f"/api/projects/{pid}/model_settings", json={"operating_profile": "local_only"})
    assert r.status_code == 422
    assert any("refused under local_only" in m for m in r.json()["detail"])
    assert fake_rm.calls[-1][3] == "local_only"
    r = api.put(f"/api/projects/{pid}/model_settings",
                json={"operating_profile": "local_only", "role_models": {}})
    assert r.status_code == 200, r.text
    # D1 under a project's frontier, D4 too.
    _install(operating_profile="frontier")
    r = api.put(f"/api/projects/{pid}/model_settings",
                json={"role_models": {"lead": "anthropic:x", "static": "local:m"}})
    assert r.status_code == 422 and any("D1" in m for m in r.json()["detail"])
    r = api.put(f"/api/projects/{pid}/model_settings",
                json={"role_models": {"lead": "anthropic:x"},
                      "role_fallbacks": {"lead": "local:m"}})
    assert r.status_code == 422 and any("D4" in m for m in r.json()["detail"])


def test_a_project_hybrid_warns_for_a_code_role_on_the_cloud(fake_rm, api):
    _install(operating_profile="local_only")
    pid = _project(api)
    r = api.put(f"/api/projects/{pid}/model_settings",
                json={"operating_profile": "hybrid",
                      "role_models": {"validator": "anthropic:claude-sonnet-4-5"}})
    assert r.status_code == 200, r.text
    assert any(D2_WARNING in w for w in r.json()["warnings"]) and r.json()["errors"] == []


def test_a_project_profile_wider_than_the_install_is_an_audited_relaxation(fake_rm, api):
    _install(operating_profile="local_only")
    pid = _project(api)
    r = api.put(f"/api/projects/{pid}/model_settings",
                json={"operating_profile": "frontier",
                      "role_models": {"lead": "anthropic:claude-q"}})
    assert r.status_code == 200, r.text
    entry = _audits("project.model_settings", pid)[0]
    assert entry["outcome"] == "ok" and entry["relaxation"] is True
    assert entry["authorised_by"] == "settings:write"
    assert entry["profile_wider_than_install"] is True
    assert (entry["profile"], entry["install_profile"]) == ("frontier", "local_only")
    assert entry["role_models_keys"] == ["lead"] and entry["role_models_adds_cloud"] == ["lead"]
    assert "claude-q" not in json.dumps(entry)
    # Narrowing is not a relaxation; clearing a narrower override widens again, and says so.
    _install(operating_profile="hybrid")
    api.put(f"/api/projects/{pid}/model_settings", json={"operating_profile": "local_only",
                                                         "role_models": {}})
    assert "relaxation" not in _audits("project.model_settings", pid)[0]
    api.put(f"/api/projects/{pid}/model_settings", json={"clear": True})
    cleared = _audits("project.model_settings", pid)[0]
    assert cleared["clear"] is True and cleared["profile_wider_than_before"] is True


def test_a_team_install_never_lets_a_project_reach_frontier(fake_rm, api, monkeypatch):
    pid = _project(api)
    for name in ("DEPLOYMENT_PROFILE", "IDENTITY_PROVIDER"):        # restored after the test
        monkeypatch.setattr(config, name, getattr(config, name))
    _install(deployment_profile="team", operating_profile="hybrid")
    # The validated settings say team (what the route reads); the HTTP door stays the
    # workstation's, so this test needs no identity provider.
    monkeypatch.setattr(config, "DEPLOYMENT_PROFILE", "workstation")
    monkeypatch.setattr(config, "IDENTITY_PROVIDER", "local")
    with _As(Role.ADMINISTRATOR, "local-operator"):
        r = api.put(f"/api/projects/{pid}/model_settings",
                    json={"operating_profile": "frontier"})
        assert r.status_code == 422 and any("team install" in m for m in r.json()["detail"])
        assert api.put(f"/api/projects/{pid}/model_settings",
                       json={"operating_profile": "hybrid"}).status_code == 200
        # One stored before the install became team is reported, not honoured silently.
        from reforge.server import store
        store.get(pid).model_settings = {"operating_profile": "frontier", "role_models": None,
                                         "role_fallbacks": None}
        assert any("team install" in m
                   for m in api.get(f"/api/projects/{pid}/model_settings").json()["errors"])


# =========================================================================== 5. permissions
def test_the_routes_are_declared_with_their_permissions():
    assert route_policy.lookup("GET", "/api/projects/{pid}/model_settings") == (
        True, Permission.PROJECT_READ.value)
    assert route_policy.lookup("PUT", "/api/projects/{pid}/model_settings") == (
        True, Permission.SETTINGS_WRITE.value)
    assert route_policy.lookup("POST", "/api/projects/{pid}/model_settings") == (False, None)
    assert route_policy.lookup("DELETE", "/api/projects/{pid}/model_settings") == (False, None)


def test_an_analyst_reads_but_cannot_write_the_override(fake_rm, api):
    pid = _project(api)
    with _As(Role.ANALYST, "local-operator"):
        assert api.get(f"/api/projects/{pid}/model_settings").status_code == 200
        r = api.put(f"/api/projects/{pid}/model_settings",
                    json={"operating_profile": "frontier"})
        assert r.status_code == 403
        assert r.json()["error"]["context"]["permission"] == "settings:write"
    with _As(None):
        assert api.get(f"/api/projects/{pid}/model_settings").status_code == 403
    assert api.get(f"/api/projects/{pid}/model_settings").json()["project"] is None


def test_a_non_member_gets_404_and_a_bad_id_too(fake_rm, api, monkeypatch):
    monkeypatch.setattr(config, "DEPLOYMENT_PROFILE", "workstation")
    with _As(Role.ANALYST, "alice"):
        pid = _project(api, "alice24")
    with _As(Role.ANALYST, "mallory"):
        assert api.get(f"/api/projects/{pid}/model_settings").status_code == 404
    assert api.get("/api/projects/..%2fx/model_settings").status_code == 404


def test_an_unknown_method_on_the_route_is_refused(api):
    pid = _project(api)
    r = api.post(f"/api/projects/{pid}/model_settings", json={"clear": True})
    assert r.status_code in (403, 404, 405)


# =========================================================================== 6. the stored value
@pytest.mark.parametrize("raw,expected", [
    (None, None),
    ("frontier", None),
    ({}, None),
    ({"operating_profile": None, "role_models": None}, None),
    ({"operating_profile": "hybrid"},
     {"operating_profile": "hybrid", "role_models": None, "role_fallbacks": None}),
    ({"operating_profile": "everywhere"},
     {"operating_profile": "local_only", "role_models": None, "role_fallbacks": None}),
    ({"role_models": {"lead": "anthropic:x", "BAD": "y"}},
     {"operating_profile": None, "role_models": {}, "role_fallbacks": None}),
    ({"role_fallbacks": {" lead ": " local:m "}, "extra": 1},
     {"operating_profile": None, "role_models": None, "role_fallbacks": {"lead": "local:m"}}),
])
def test_a_stored_override_is_sanitised_and_fails_closed(raw, expected):
    assert load_model_settings(raw) == expected
    s = Session.from_dict({"id": "ms24sani", "model_settings": raw})
    assert s.model_settings == expected
    assert s.to_dict()["model_settings"] == expected


def test_a_new_project_has_no_override_and_round_trips():
    s = Session("ms24rt", "x")
    assert s.model_settings is None and s.to_dict()["model_settings"] is None
    s.model_settings = {"operating_profile": "local_only", "role_models": {"lead": "local:m"},
                        "role_fallbacks": None}
    assert Session.from_dict(s.to_dict()).model_settings == s.model_settings


# =========================================================================== 7. GET /api/roles
def test_the_roles_payload_names_origin_hash_code_reading_and_binding(fake_rm, api):
    _install(operating_profile="hybrid", role_models={"static": "anthropic:claude-sonnet-4-5",
                                                      "*": "local:qwen3:8b"},
             role_fallbacks={"static": "openrouter:anthropic/claude-sonnet-4.5"})
    roles = {r["name"]: r for r in api.get("/api/roles").json()["roles"]}
    loaded = team.load_roles()
    for name, r in roles.items():
        assert {"name", "description", "servers", "max_steps", "origin", "sha256",
                "code_reading", "binding"} <= set(r)
        assert r["origin"] == loaded[name]["origin"] and r["sha256"] == loaded[name]["sha256"]
    assert all(roles[n]["code_reading"] for n in CODE_ROLES)
    assert roles["recon"]["code_reading"] is True              # it has ghidra
    assert roles["artifacts"]["code_reading"] is False
    assert roles["deployment"]["code_reading"] is False
    assert roles["static"]["binding"]["provider"] == "anthropic"
    assert roles["static"]["binding"]["fallback"] == {
        "provider": "openrouter", "model": "anthropic/claude-sonnet-4.5", "class": "cloud"}
    assert roles["recon"]["binding"]["model"] == "qwen3:8b"     # the `*` binding


def test_the_roles_payload_without_a_resolver_has_no_binding(no_rm, api):
    roles = api.get("/api/roles").json()["roles"]
    assert roles and all(r["binding"] is None for r in roles)
    assert all(r["sha256"] and r["origin"] for r in roles)


def test_a_role_file_cannot_bind_itself(fake_rm, api, tmp_path):
    """Only settings bind: a `model:` line in a role's front matter changes nothing."""
    own = tmp_path / "roles"
    own.mkdir()
    (own / "triage.md").write_text("---\nname: triage\nservers: [hardening]\n"
                                   "model: anthropic:claude-opus\n---\nTriage.\n",
                                   encoding="utf-8")
    _install(operating_profile="local_only")
    roles = {r["name"]: r for r in api.get("/api/roles").json()["roles"]}
    assert roles["triage"]["binding"]["provider"] == "local"
    assert roles["triage"]["code_reading"] is False


# =========================================================================== 8. report
def _bound_session(sid="rp24"):
    s = Session(sid, "bound")
    s.model_settings = {"operating_profile": "hybrid",
                        "role_models": {"lead": "anthropic:claude-sonnet-4-5",
                                        "static": "local:qwen3:8b"},
                        "role_fallbacks": {"lead": "openrouter:anthropic/claude-sonnet-4.5"}}
    s.role_reports = [{"role": "validator", "summary": "x"}]
    s.llm_usage = [
        {"ts": 1.0, "provider": "anthropic", "model": "claude-sonnet-4-5", "role": "lead",
         "usage": {"input_tokens": 10, "output_tokens": 2}, "estimated_cost_usd": 0.001,
         "cost_note": "first-party"},
        {"ts": 2.0, "provider": "openrouter", "model": "anthropic/claude-sonnet-4.5",
         "role": "lead", "usage": {"input_tokens": 10, "output_tokens": 2},
         "estimated_cost_usd": 0.001, "cost_note": "first-party",
         "fallback_from": {"provider": "anthropic", "model": "claude-sonnet-4-5"}},
        {"ts": 3.0, "provider": "openrouter", "model": "anthropic/claude-sonnet-4.5",
         "role": "lead", "usage": {}, "fallback_from": "anthropic:claude-sonnet-4-5"},
    ]
    return s


def _repro(md: str) -> str:
    sec = md[md.index("## Reproducibility"):]
    return sec[:sec.index("\n## ", 5)] if "\n## " in sec[5:] else sec


def test_reproducibility_names_profile_source_roles_and_fallbacks_fired(fake_rm, restored):
    _install(operating_profile="local_only")
    s = _bound_session()
    mb = report_pt.reproducibility(s)["model_binding"]
    assert (mb["profile"], mb["profile_source"]) == ("hybrid", "project")
    assert mb["role_models_source"] == "project" and mb["bound"] is True
    by = {r["role"]: r for r in mb["roles"]}
    assert list(by)[:2] == ["lead", "*"] and "validator" in by and "static" in by
    assert by["lead"]["reference"] == "anthropic:claude-sonnet-4-5"
    assert by["lead"]["fallback"] == "openrouter:anthropic/claude-sonnet-4.5"
    assert by["*"]["reference"] == "inherit" and by["*"]["resolves_to"] is None
    assert by["static"]["resolves_to"]["class"] == "local"
    assert mb["fallbacks_fired"] == [{
        "role": "lead", "failed": "Anthropic · claude-sonnet-4-5",
        "answered_by": "OpenRouter · anthropic/claude-sonnet-4.5", "calls": 2}]
    md = "\n".join(report_pt._reproducibility_section(s))
    assert "| Operating profile in force | hybrid (source: project override) |" in md
    assert "**Model per role**" in md
    assert ("| `lead` | `anthropic:claude-sonnet-4-5` | `openrouter:anthropic/claude-sonnet-4.5` "
            "| Anthropic · claude-sonnet-4-5 (cloud); fallback OpenRouter · "
            "anthropic/claude-sonnet-4.5 (cloud) |") in md
    assert "| `static` | `local:qwen3:8b` | none | local · qwen3:8b (local) |" in md
    assert "| `validator` | `inherit` | none |" in md
    assert ("| lead | Anthropic · claude-sonnet-4-5 | OpenRouter · anthropic/claude-sonnet-4.5 "
            "| 2 |") in md


def test_the_full_report_carries_the_binding_and_the_scope_says_the_projects_profile(
        fake_rm, restored):
    _install(operating_profile="frontier")
    s = _bound_session("rp24full")
    md = report_pt._deterministic(s)
    repro = _repro(md)
    assert "**Model per role**" in repro and "**Fallbacks that fired**" in repro
    assert ("Operating profile (when this report was generated) | hybrid (this project's "
            "override of the install setting)") in md


def test_an_unbound_project_says_inherit_and_keeps_its_fingerprint(fake_rm, restored):
    _install(operating_profile="hybrid")
    s = Session("rp24none", "none")
    before = report_pt._analysis_config_fingerprint()["fingerprint"]
    assert report_pt._analysis_config_fingerprint(s)["fingerprint"] == before
    md = "\n".join(report_pt._reproducibility_section(s))
    assert "| Operating profile in force | hybrid (source: install setting) |" in md
    assert "| Model per role | none bound: every role, and the lead, inherits" in md
    assert "**Model per role**" not in md and "Fallbacks that fired" not in md


def test_a_binding_changes_the_fingerprint(fake_rm, restored, monkeypatch):
    _install(operating_profile="hybrid", llm_provider="local")
    s = Session("rp24fp", "fp")
    plain = report_pt._analysis_config_fingerprint(s)
    s.model_settings = {"operating_profile": None, "role_models": {"lead": "local:qwen3:14b"},
                        "role_fallbacks": None}
    bound = report_pt._analysis_config_fingerprint(s)
    assert bound["role_models"] == {"lead": "local:qwen3:14b"}
    assert bound["fingerprint"] != plain["fingerprint"]


def test_configured_fallbacks_that_never_fired_are_said(fake_rm, restored):
    _install(operating_profile="frontier",
             role_models={"lead": "anthropic:x"}, role_fallbacks={"lead": "anthropic:y"})
    s = Session("rp24nofire", "x")
    md = "\n".join(report_pt._reproducibility_section(s))
    assert "**Fallbacks that fired**: none." in md
    assert "(source: install setting)" in md


def test_hostile_stored_text_is_not_printed(fake_rm, restored):
    _install(operating_profile="hybrid")
    s = _bound_session("rp24xss")
    s.llm_usage.append({"ts": 4.0, "provider": "openrouter" + PAYLOAD, "model": PAYLOAD,
                        "role": "static" + PAYLOAD, "usage": {},
                        "fallback_from": {"provider": PAYLOAD, "model": PAYLOAD}})
    s.role_reports.append({"role": PAYLOAD})
    s.model_settings["role_fallbacks"] = {"static": PAYLOAD}       # not a reference
    md = "\n".join(report_pt._reproducibility_section(s))
    assert "<img" not in md and "onerror=alert" not in md
    bundle = raw_export.build_bundle(s)
    assert "<img" not in json.dumps(bundle["reproducibility"]["model_binding"])


# =========================================================================== 9. raw export
def test_the_raw_export_names_the_binding_and_the_fallbacks(fake_rm, restored):
    _install(operating_profile="local_only")
    s = _bound_session("rx24")
    md = raw_export.build_markdown(s)
    usage = md[md.index("## 10. LLM usage"):]
    assert "- **Operating profile in force:** hybrid (source: project override)" in usage
    assert "- **Model per role bound by:** project override (fallbacks: project override)" in usage
    assert ("| lead | anthropic:claude-sonnet-4-5 | openrouter:anthropic/claude-sonnet-4.5 "
            "| Anthropic · claude-sonnet-4-5 (cloud); fallback OpenRouter · "
            "anthropic/claude-sonnet-4.5 (cloud) |") in usage
    assert ("| lead | Anthropic · claude-sonnet-4-5 | OpenRouter · anthropic/claude-sonnet-4.5 "
            "| 2 |") in usage
    bundle = raw_export.build_bundle(s)
    mb = bundle["reproducibility"]["model_binding"]
    assert mb["profile_source"] == "project" and mb["fallbacks_fired"][0]["calls"] == 2
    assert "reproducibility.model_binding" in bundle["about"]
    json.dumps(bundle)


def test_an_unbound_project_with_no_usage_adds_no_usage_section(fake_rm, restored):
    _install(operating_profile="hybrid")
    md = raw_export.build_markdown(Session("rx24none", "none"))
    assert "## 10. LLM usage" not in md
    s = Session("rx24own", "own")
    s.model_settings = {"operating_profile": "local_only", "role_models": None,
                        "role_fallbacks": None}
    md = raw_export.build_markdown(s)
    assert "- **Operating profile in force:** local_only (source: project override)" in md
    assert "- **Model per role:** none bound" in md


# =========================================================================== 10. docs
def test_the_installation_guide_documents_the_rules():
    from pathlib import Path
    text = (Path(__file__).resolve().parent.parent / "docs" / "installation.md").read_text(
        encoding="utf-8")
    sec = text[text.index("## Model per role"):]
    for needle in ("D1", "D2", "D3", "D4", "role_models", "role_fallbacks", "inherit",
                   "local_only", "hybrid", "settings:write", "model_settings", "egress"):
        assert needle in sec, needle


# =========================================================================== 11. the real module
def test_the_real_resolver_has_the_contract_shape_and_rules(restored):
    rm = pytest.importorskip("reforge.role_models")
    for name in ("parse", "ref_class", "validate", "warnings", "effective", "resolve"):
        assert callable(getattr(rm, name)), name
    assert {"lead", "*"} <= set(rm.ROLE_KEYS)
    _install(operating_profile="local_only", local_base_url="http://127.0.0.1:11434/v1")
    assert rm.parse("inherit") is None
    assert rm.parse("anthropic:claude-sonnet-4-5") == ("anthropic", "claude-sonnet-4-5")
    assert rm.ref_class("openrouter:a/b") == "cloud"
    assert rm.ref_class("local:qwen3:8b") == "local"
    assert rm.validate({"lead": "anthropic:x"}, {}, "local_only")              # refused
    assert rm.validate({"lead": "local:qwen3:8b"}, {}, "local_only") == []
    assert rm.validate({"lead": "anthropic:x", "static": "local:m"}, {}, "frontier")   # D1
    assert rm.validate({"lead": "anthropic:x", "static": "local:m"}, {}, "hybrid") == []
    assert any(D2_WARNING in w for w in rm.warnings({"static": "anthropic:x"}, {}, "hybrid"))
    assert rm.validate({"lead": "anthropic:x"}, {"lead": "local:m"}, "hybrid")         # D4
    # The settings path uses it, under the install's profile.
    assert settings_mod.role_binding_check({"lead": "anthropic:x"}, {}, "local_only")[0]
    s = Session("real24", "x")
    s.model_settings = {"operating_profile": "hybrid", "role_models": None,
                        "role_fallbacks": None}
    eff = rm.effective(s)
    assert eff["profile"] == "hybrid" and eff["source"]["profile"] == "project"
    r = rm.resolve(s, "lead")
    assert {"provider", "model", "class", "fallback", "ref", "source"} <= set(r)


def test_the_support_bundle_names_the_providers_never_the_models(fake_rm, restored):
    from reforge import support_bundle
    _install(operating_profile="frontier", role_models={"lead": "anthropic:claude-private-x",
                                                        "*": "inherit"})
    cfg = support_bundle._safe_config()
    assert cfg["role_models"] == {"lead": "anthropic", "*": "inherit"}
    assert cfg["role_fallbacks"] == {}
    assert "claude-private-x" not in json.dumps(cfg)
