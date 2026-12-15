"""Typed configuration and fail-closed defaults (slice P0-S2, ADR 0001).

Closes two defects:

P0-3  configuration was the source file. `config.persist_to_file()` regex-rewrote
      `reforge/config.py` at runtime, so every install became a divergent fork, an upgrade
      overwrote customer settings, and a packaged or read-only install could not accept a change.

P0-4  shipped defaults were fail-open and contradicted both the comment above them and the README:
      `SAFETY_MODE = "autonomous"` (which makes `policy.requires_approval()` return False for every
      call, i.e. the product's central safety gate was off), `ALLOW_OUTSIDE_WORKSPACE = True`,
      `AUTH_TRUST_LOCALHOST = True`.

The point of these tests is that a future edit cannot quietly reopen either one.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from reforge import policy
from reforge.settings import NEVER_MIGRATED, Settings, env_overrides, load, read_legacy_block

ROOT = Path(__file__).resolve().parent.parent


# --------------------------------------------------------------------------- shipped defaults
def test_shipped_defaults_are_fail_closed():
    """The posture a customer gets before touching anything."""
    s = Settings()
    assert s.safety_mode == "assisted", "the approval gate must be on by default"
    assert s.require_approval is True
    assert s.allow_outside_workspace is False, "confinement must be on by default"
    assert s.auth_required is True
    # auth_trust_localhost is profile-dependent, not blanket-closed: see
    # test_loopback_trust_is_allowed_on_a_workstation_and_forced_off_elsewhere below.
    assert "nvd_online_lookup" not in Settings.model_fields, (
        "component identification is offline only (W1-9): no setting may add a CVE lookup")
    assert s.report_use_llm_enrichment is False, "the report is deterministic by default"


def test_the_default_posture_actually_gates_dangerous_tools():
    """A default-valued setting is worthless if nothing consumes it. Check the gate end to end."""
    mode = Settings().safety_mode
    for tool in ("x64dbg__MemoryWrite", "x64dbg__DebugRun", "x64dbg__ExecCommand",
                 "ghidra__patch_bytes", "libs__nvd_online_lookup"):
        requires, rclass, _reason = policy.requires_approval(tool, mode)
        assert requires is True, f"{tool} ({rclass}) runs unattended under the default posture"
    # ...and read-only analysis is still frictionless.
    requires, _rc, _r = policy.requires_approval("ghidra__decompile_function", mode)
    assert requires is False


def test_autonomous_mode_remains_available_but_must_be_asked_for():
    """Fail-closed is a default, not a prohibition: the analyst can still opt out explicitly."""
    s = Settings(safety_mode="autonomous")
    assert s.require_approval is False
    assert policy.requires_approval("x64dbg__MemoryWrite", s.safety_mode)[0] is False


# --------------------------------------------------------------------------- validation
@pytest.mark.parametrize("kwargs", [
    {"safety_mode": "yolo"},
    {"llm_provider": "openai"},
    {"port": 0},
    {"port": 70000},
    {"local_base_url": "ftp://host/v1"},
    {"local_temperature": 9.0},
    {"tool_call_timeout": 0},
    {"ui_lang": "fr"},
    {"unknown_setting": True},
])
def test_invalid_settings_are_rejected(kwargs):
    with pytest.raises(Exception):
        Settings(**kwargs)


def test_a_broken_settings_file_refuses_to_start_instead_of_running_on_defaults(tmp_path):
    """Owner decision Q4 (2026-12-02), superseding the earlier fall-back-to-defaults rule: a file
    that cannot be parsed at all stops ReTrace with the file and the parser position named. It
    used to start on the safe defaults; that ran the install on a configuration nobody chose."""
    from reforge.settings import SettingsFileUnreadable

    (tmp_path / "settings.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(SettingsFileUnreadable) as info:
        load(tmp_path)
    assert isinstance(info.value, SystemExit), "uncaught, it must exit without a traceback"
    message = str(info.value)
    assert message.startswith("ReTrace refuses to start")
    assert str(tmp_path / "settings.json") in message and "line 1, column 2" in message
    assert "not json" not in message, "the file's content is never echoed"


def test_an_out_of_range_value_in_the_file_falls_back_to_safe_defaults(tmp_path):
    (tmp_path / "settings.json").write_text(json.dumps({"safety_mode": "autonomous",
                                                        "port": 999999}), encoding="utf-8")
    s, notes = load(tmp_path)
    assert s.safety_mode == "assisted", "a rejected file must not leave a partial relaxation applied"
    assert any("invalid configuration" in n for n in notes)


def test_unknown_keys_from_an_older_version_are_ignored_not_fatal(tmp_path):
    (tmp_path / "settings.json").write_text(
        json.dumps({"local_model": "m", "setting_removed_in_v2": 1}), encoding="utf-8")
    s, notes = load(tmp_path)
    assert s.local_model == "m"
    assert any("unknown settings" in n for n in notes)


# --------------------------------------------------------------------------- layering
def test_precedence_is_defaults_then_file_then_environment(tmp_path):
    (tmp_path / "settings.json").write_text(
        json.dumps({"local_model": "from-file", "max_agent_steps": 11}), encoding="utf-8")
    s, _ = load(tmp_path, environ={"REFORGE_LOCAL_MODEL": "from-env"})
    assert s.local_model == "from-env", "environment must win over the file"
    assert s.max_agent_steps == 11, "the file must win over the default"
    assert s.anthropic_model == Settings().anthropic_model, "untouched keys keep their default"


def test_environment_values_are_typed_not_strings():
    values, problems = env_overrides({
        "REFORGE_PORT": "9000", "REFORGE_VERBOSE": "true",
        "REFORGE_LOCAL_TEMPERATURE": "0.7",
        "REFORGE_PRELOAD_QUERIES": "strings, imports",
    })
    assert not problems
    assert values == {"port": 9000, "verbose": True, "local_temperature": 0.7,
                      "preload_queries": ["strings", "imports"]}


def test_a_malformed_environment_value_is_reported_and_does_not_crash():
    values, problems = env_overrides({"REFORGE_VERBOSE": "maybe"})
    assert "verbose" not in values
    assert problems and "REFORGE_VERBOSE" in problems[0]


# --------------------------------------------------------------------------- profiles
@pytest.mark.parametrize("profile", ["team"])
def test_a_non_workstation_profile_cannot_be_relaxed(profile):
    """The hardening pass can only tighten. This is the control an administrator relies on."""
    s = Settings(deployment_profile=profile, safety_mode="autonomous",
                 allow_outside_workspace=True, auth_trust_localhost=True, auth_required=False)
    assert s.safety_mode == "assisted"
    assert s.allow_outside_workspace is False
    assert s.auth_trust_localhost is False
    assert s.auth_required is True


def test_hardening_also_applies_to_a_later_assignment():
    """validate_assignment re-runs the profile pass, so the gate cannot be opened after the fact."""
    s = Settings(deployment_profile="team")
    s.safety_mode = "autonomous"
    assert s.safety_mode == "assisted"


def test_the_workstation_profile_still_allows_an_explicit_opt_out():
    s = Settings(deployment_profile="workstation", safety_mode="autonomous",
                 allow_outside_workspace=True)
    assert s.safety_mode == "autonomous" and s.allow_outside_workspace is True


# --------------------------------------------------------------------------- legacy migration
_LEGACY_SOURCE = '''
# ==================== USER SETTINGS (LEGACY) ====================
LLM_PROVIDER = "local"
LOCAL_MODEL = "qwen3:30b"
SAFETY_MODE = "autonomous"
ALLOW_OUTSIDE_WORKSPACE = True
AUTH_TRUST_LOCALHOST = True
MAX_AGENT_STEPS = 60
# ========================== END USER SETTINGS =========================
'''


def test_legacy_block_is_parsed_without_importing_or_executing_it(tmp_path):
    legacy = tmp_path / "config.py"
    legacy.write_text(_LEGACY_SOURCE, encoding="utf-8")
    parsed = read_legacy_block(legacy)
    assert parsed["llm_provider"] == "local"
    assert parsed["local_model"] == "qwen3:30b"
    assert parsed["max_agent_steps"] == 60


def test_safety_settings_are_never_carried_forward_by_the_migration(tmp_path):
    """The whole point of the slice: an upgrade must not preserve a fail-open posture.

    An install running `autonomous` with no workspace confinement goes back to the fail-closed
    default and the operator re-grants deliberately. Everything else migrates.
    """
    legacy = tmp_path / "config.py"
    legacy.write_text(_LEGACY_SOURCE, encoding="utf-8")
    parsed = read_legacy_block(legacy)
    for field in NEVER_MIGRATED:
        assert field not in parsed, f"{field} must never migrate"

    s, notes = load(tmp_path / "state", legacy_config=legacy)
    assert s.llm_provider == "local" and s.local_model == "qwen3:30b", "usable settings migrate"
    assert s.safety_mode == "assisted"
    assert s.allow_outside_workspace is False
    # Not carried over means "back to the default", which for this field is profile-dependent -
    # the point is that the legacy file's value had no influence, whatever it was.
    assert s.auth_trust_localhost is Settings().auth_trust_localhost
    assert any("Safety settings were NOT carried over" in n for n in notes)


def test_the_legacy_block_is_ignored_once_a_settings_file_exists(tmp_path):
    legacy = tmp_path / "config.py"
    legacy.write_text(_LEGACY_SOURCE, encoding="utf-8")
    state = tmp_path / "state"
    state.mkdir()
    (state / "settings.json").write_text(json.dumps({"local_model": "chosen-later"}),
                                         encoding="utf-8")
    s, _ = load(state, legacy_config=legacy)
    assert s.local_model == "chosen-later"


def test_the_shipped_config_py_legacy_block_carries_no_fail_open_safety_value():
    """Defence in depth: even if the migration changed, the shipped literals must not be fail-open."""
    parsed = read_legacy_block(ROOT / "reforge" / "config.py")
    for field in NEVER_MIGRATED:
        assert field not in parsed


# --------------------------------------------------------------------------- persistence
def test_persisting_settings_writes_to_the_state_dir_and_never_to_source(tmp_path):
    """P0-3: the replacement for persist_to_file() must not touch reforge/config.py."""
    config_py = ROOT / "reforge" / "config.py"
    before = hashlib.sha256(config_py.read_bytes()).hexdigest()

    env = dict(os.environ)
    env["REFORGE_STATE_DIR"] = str(tmp_path / "state")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    code = (
        "from reforge import config;"
        "p = config.persist_settings({'local_model': 'persisted-model', 'safety_mode': 'safe'});"
        "print(p)"
    )
    proc = subprocess.run([sys.executable, "-c", code], cwd=str(ROOT), env=env,
                          capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, proc.stderr
    written = Path(proc.stdout.strip().splitlines()[-1])

    assert hashlib.sha256(config_py.read_bytes()).hexdigest() == before, \
        "persisting settings rewrote reforge/config.py"
    assert written.is_relative_to((tmp_path / "state").resolve())
    saved = json.loads(written.read_text(encoding="utf-8"))
    assert saved["local_model"] == "persisted-model" and saved["safety_mode"] == "safe"


def test_a_persisted_setting_is_read_back_on_the_next_start(tmp_path):
    state = tmp_path / "state"
    env = dict(os.environ)
    env["REFORGE_STATE_DIR"] = str(state)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    subprocess.run([sys.executable, "-c",
                    "from reforge import config; config.persist_settings({'local_model': 'round-trip'})"],
                   cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=120, check=True)
    proc = subprocess.run([sys.executable, "-c",
                           "from reforge import config; print(config.LOCAL_MODEL)"],
                          cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip().splitlines()[-1] == "round-trip"


def test_no_secret_is_ever_written_into_the_settings_file(tmp_path):
    """Settings files get copied, diffed and attached to support bundles. Keys must not be in them."""
    state = tmp_path / "state"
    env = dict(os.environ)
    env["REFORGE_STATE_DIR"] = str(state)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    sentinel = "sk-a" "nt-sentinel-not-a-real-key"
    subprocess.run(
        [sys.executable, "-c",
         "from reforge import config; config.persist_settings("
         f"{{'anthropic_api_key': '{sentinel}', 'local_model': 'm'}})"],
        cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=120, check=True)
    body = (state / "settings.json").read_text(encoding="utf-8")
    assert sentinel not in body
    assert "anthropic_api_key" not in body


def test_settings_model_declares_no_secret_fields():
    """Structural guard: a future field named like a credential would leak into settings.json."""
    # `local_api_key` is exempt: it is the placeholder string local servers ignore ("ollama"),
    # not a credential. `max_tokens` is a generation limit, hence the suffix match on `_token`.
    def looks_like_a_credential(field: str) -> bool:
        if field == "local_api_key":
            return False
        return ("password" in field or "secret" in field
                or field.endswith(("_token", "_api_key", "_key", "token")) and field != "max_tokens")

    suspicious = [f for f in Settings.model_fields if looks_like_a_credential(f)]
    assert not suspicious, f"these belong in the secrets store, not in settings.json: {suspicious}"


# --------------------------------------------------------------------------- facade integrity
def test_the_facade_exposes_every_setting_and_stays_in_sync():
    """config.X is what 40 modules read. It must never drift from the object it mirrors."""
    from reforge import config
    assert config.SAFETY_MODE == config.SETTINGS.safety_mode
    assert config.ALLOW_OUTSIDE_WORKSPACE == config.SETTINGS.allow_outside_workspace
    assert config.REQUIRE_APPROVAL == config.SETTINGS.require_approval

    original = config.SETTINGS.safety_mode
    try:
        config.apply_runtime(safety_mode="safe")
        assert config.SAFETY_MODE == "safe" and config.SETTINGS.safety_mode == "safe"
        assert config.REQUIRE_APPROVAL is True
    finally:
        config.apply_runtime(safety_mode=original)
    assert config.SAFETY_MODE == original


def test_the_legacy_require_approval_toggle_can_only_tighten():
    """An old client payload of {"require_approval": false} must not disable the gate."""
    from reforge import config
    original = config.SETTINGS.safety_mode
    try:
        config.apply_runtime(safety_mode="assisted")
        config.apply_runtime(require_approval=False)
        assert config.REQUIRE_APPROVAL is True, "the gate was switched off by the legacy toggle"
        config.apply_runtime(safety_mode="autonomous")
        config.apply_runtime(require_approval=True)
        assert config.REQUIRE_APPROVAL is True, "the legacy toggle must still be able to tighten"
    finally:
        config.apply_runtime(safety_mode=original)


def test_an_invalid_runtime_change_leaves_the_running_settings_untouched():
    from reforge import config
    before = config.SETTINGS.safety_mode
    with pytest.raises(Exception):
        config.apply_runtime(safety_mode="definitely-not-a-mode")
    assert config.SETTINGS.safety_mode == before
    assert config.SAFETY_MODE == before


# --------------------------------------------------------------------------- auth bootstrap
# The token used to be left in the URL and stored in a JS-readable cookie, and the API accepted it
# from the query string. A credential in a URL reaches access logs, shell history, browser history
# and Referer headers; a non-HttpOnly cookie reaches any script on the page. (It was also simply
# broken for remote use: nothing ever set the cookie the middleware read, so the SPA's own fetch()
# and EventSource calls had no credential after the first page load.)
@pytest.fixture()
def client():
    from fastapi.testclient import TestClient

    from reforge.server import app
    with TestClient(app, follow_redirects=False) as c:
        yield c


def test_api_rejects_a_token_in_the_query_string(client):
    from reforge import config
    r = client.get(f"/api/status?token={config.AUTH_TOKEN}")
    assert r.status_code == 401, "a credential in a URL must not authenticate an API call"


def test_api_accepts_the_token_in_the_header(client):
    from reforge import config
    r = client.get("/api/status", headers={"X-Reforge-Token": config.AUTH_TOKEN})
    assert r.status_code == 200


def test_sign_in_link_exchanges_a_one_time_code_for_a_hardened_cookie_and_clears_the_url(client):
    """Adapted (owner decision 2026-12-14): this exchanged `?token=<access token>`, which no
    longer signs in. The same cookie and redirect guarantees now hold for the one-time code, and
    the code itself must not survive into the Location header either."""
    from reforge import auth, config
    code = auth.mint_login_code(config.AUTH_TOKEN)
    r = client.get(f"/?login={code}")
    assert r.status_code == 303, "the sign-in link must redirect so the code leaves the URL"
    # The redirect is to "/" with the session's check value in the fragment (owner decision Q1,
    # review M1): never the token. It used to be exactly "/".
    location = r.headers["location"]
    assert location.split("#", 1)[0] == "/" and config.AUTH_TOKEN not in location
    assert code not in location

    cookie = r.headers.get("set-cookie", "")
    assert "reforge_token=" in cookie
    assert config.AUTH_TOKEN not in cookie, "the cookie is a session id, not the access token"
    assert "httponly" in cookie.lower(), "the session cookie must not be readable by page scripts"
    assert "samesite=strict" in cookie.lower(), "the cookie must not ride cross-site requests"
    assert "max-age=" in cookie.lower(), "the browser session must expire"

    # The exchanged cookie is what authenticates subsequent API calls.
    assert client.get("/api/status").status_code == 200


def test_a_bootstrap_token_link_is_refused_with_an_explanation_and_sets_nothing(client):
    """An unauthenticated caller gets no cookie, and neither does anyone using `?token=`.

    `GET /` issues the session cookie only on a sign-in. The auth middleware lets every non-/api
    path through, so "reached the index route" is not evidence of anything.

    Adapted (owner decision 2026-12-14): a wrong `?token=` used to get the SPA (200). `?token=`
    is retired, so a wrong token, and the right one (next test), get the page that explains the
    new sign-in link, with no cookie.
    """
    r = client.get("/?token=not-the-token")
    assert r.status_code == 410
    assert "Sign-in links have changed" in r.text and "retrace login" in r.text
    assert "reforge_token=" not in r.headers.get("set-cookie", ""), \
        "the session credential was handed to an unauthenticated caller"
    assert client.get("/api/status").status_code == 401


def test_the_real_access_token_in_the_url_no_longer_signs_in(client):
    """Owner decision 2026-12-14: the permanent token must not travel in a URL, so even the right
    one is refused; the page says why, and the header keeps working."""
    from reforge import config
    r = client.get(f"/?token={config.AUTH_TOKEN}")
    assert r.status_code == 410 and "Sign-in links have changed" in r.text
    assert "set-cookie" not in r.headers
    assert config.AUTH_TOKEN not in r.text
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["referrer-policy"] == "no-referrer"
    assert client.get("/api/status").status_code == 401
    assert client.get("/api/status",
                      headers={"X-Reforge-Token": config.AUTH_TOKEN}).status_code == 200


def test_loopback_trust_is_allowed_on_a_workstation_and_forced_off_elsewhere():
    """§10.1: the workstation profile may be simpler, but must be clearly distinct.

    Shipping this closed for every profile broke the bundled SPA, which carries no token: the page
    loaded and every API call 401'd, with nothing on screen to say why.
    """
    assert Settings(deployment_profile="workstation").auth_trust_localhost is True
    for shared in ("team",):
        assert Settings(deployment_profile=shared,
                        auth_trust_localhost=True).auth_trust_localhost is False


def test_a_signed_in_caller_receives_a_hardened_session_cookie(client):
    """The cookie - not the reason the caller was let in - is the durable credential.

    Owner decision Q1, round 2: the cookie comes from a sign-in (a one-time link; `?token=` was
    used here until owner decision 2026-12-14 retired it), whose redirect hands the page the
    session's check value. `GET /` with the token in
    the header used to set one too; that session's check value could never reach a page, so it
    only filled the session table (64 such requests evicted the analyst's session). The header
    caller keeps full rights through its header, and gets no cookie."""
    from reforge import config

    header_only = client.get("/", headers={"X-Reforge-Token": config.AUTH_TOKEN})
    assert "reforge_token=" not in header_only.headers.get("set-cookie", "")
    assert client.get("/api/status",
                      headers={"X-Reforge-Token": config.AUTH_TOKEN}).status_code == 200
    from reforge import auth
    code = auth.mint_login_code(config.AUTH_TOKEN)
    r = client.get(f"/?login={code}")
    cookie = r.headers.get("set-cookie", "")
    assert "reforge_token=" in cookie and config.AUTH_TOKEN not in cookie and code not in cookie
    assert "httponly" in cookie.lower() and "samesite=strict" in cookie.lower()


def test_static_assets_stay_open(client):
    assert client.get("/styles.css").status_code == 200


# --------------------------------------------------------------------------- W25-3: fail closed
# R2-18. A security setting that was configured and cannot be read falls back to its MOST
# RESTRICTIVE value, after the lower configuration layer has been tried; never to the shipped
# default, which is the workstation's (`workstation`, `frontier`). Owner decisions 2026-12-02.
from reforge import settings as settings_mod  # noqa: E402


def _file(tmp_path, values):
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "settings.json").write_text(json.dumps(values), encoding="utf-8")


@pytest.mark.parametrize("field,bad,restrictive", [
    ("deployment_profile", "shared", "team"),
    ("operating_profile", "cloud-please", "local_only"),
    ("safety_mode", "yolo", "safe"),
    ("unmanifested_risk_floor", "trusted", "write_or_patch"),
    ("auth_required", "maybe", True),
    ("allow_outside_workspace", "perhaps", False),
    ("allow_unisolated_execution", "sometimes", False),
    ("cors_allow_origins", 42, []),
    ("external_roots", {"a": 1}, []),
])
def test_an_unreadable_security_setting_falls_back_to_its_most_restrictive_value(
        tmp_path, field, bad, restrictive):
    _file(tmp_path, {field: bad, "local_model": "kept"})
    s, notes, dropped = settings_mod.load_report(tmp_path, environ={})
    assert getattr(s, field) == restrictive
    assert dropped == [field] and s.local_model == "kept", "the other settings are kept"
    assert any(f"{field} could not be read" in n and "most restrictive" in n for n in notes)


def test_a_mistyped_profile_no_longer_turns_a_shared_install_into_a_workstation(tmp_path):
    """The PoC: `deployment_profile` misspelt on a shared install used to come up `workstation`,
    with loopback trusted, unisolated execution allowed and `frontier` egress."""
    _file(tmp_path, {"deployment_profile": "Team ", "operating_profile": "frontier"})
    s, _notes, _dropped = settings_mod.load_report(tmp_path, environ={})
    assert s.deployment_profile == "team"
    assert s.auth_trust_localhost is False and s.allow_unisolated_execution is False
    assert s.operating_profile == "hybrid", "team hardening applies on the fallback too"


def test_an_unreadable_non_security_setting_keeps_its_default(tmp_path):
    _file(tmp_path, {"local_num_ctx": "lots", "safety_mode": "assisted"})
    s, notes, dropped = settings_mod.load_report(tmp_path, environ={})
    assert s.local_num_ctx == Settings().local_num_ctx and dropped == ["local_num_ctx"]
    assert any("back to the default" in n for n in notes)


def test_an_unreadable_environment_value_retries_the_settings_file_first(tmp_path):
    """A non-security setting: the file's value before the default."""
    _file(tmp_path, {"local_num_ctx": 8192, "deployment_profile": "workstation"})
    s, notes, dropped = settings_mod.load_report(
        tmp_path, environ={"REFORGE_LOCAL_NUM_CTX": "1"})
    assert s.local_num_ctx == 8192, "the file's value, not the default"
    assert dropped == ["local_num_ctx"], "the environment value was still lost"
    assert any("the value from the settings file is used instead" in n for n in notes)


def test_an_unreadable_environment_security_value_never_falls_back_to_the_file(tmp_path):
    """Review B1: a security value set in the environment wins over the file, so a typo there
    must not hand the decision back to the file - which may hold the permissive defaults an
    older `save` wrote for every field. Straight to the most restrictive value."""
    _file(tmp_path, {"operating_profile": "frontier", "allow_outside_workspace": True,
                     "safety_mode": "autonomous"})
    s, notes, dropped = settings_mod.load_report(tmp_path, environ={
        "REFORGE_OPERATING_PROFILE": "everything", "REFORGE_ALLOW_OUTSIDE_WORKSPACE": "perhaps"})
    assert s.operating_profile == "local_only" and s.allow_outside_workspace is False
    assert {"operating_profile", "allow_outside_workspace"} <= set(dropped)
    assert s.safety_mode == "assisted", "and the partly unreadable file relaxes nothing"
    assert any("back at their fail-closed defaults" in n for n in notes)


@pytest.mark.parametrize("env,field,restrictive", [
    ({"REFORGE_DEPLOYMENT_PROFILE": "tema"}, "deployment_profile", "team"),
    ({"REFORGE_OPERATING_PROFILE": "localonly"}, "operating_profile", "local_only"),
    ({"REFORGE_AUTH_TRUST_LOCALHOST": "sure"}, "auth_trust_localhost", False),
    ({"REFORGE_SAFETY_MODE": "saef"}, "safety_mode", "safe"),
])
@pytest.mark.parametrize("file_kind", ["full-dump", "save"])
def test_an_environment_typo_over_a_saved_file_fails_closed(tmp_path, env, field, restrictive,
                                                            file_kind):
    """The review's PoC: a settings.json holding every default (what `save` wrote before W25-3,
    and what `Settings().save()` must no longer reintroduce) plus a typo in the environment."""
    if file_kind == "full-dump":
        _file(tmp_path, Settings().model_dump(mode="json"))
    else:
        Settings().save(tmp_path, environ={})
        assert json.loads((tmp_path / "settings.json").read_text()) == {}, \
            "save writes what was set, not the defaults"
    s, _notes, dropped = settings_mod.load_report(tmp_path, environ=env)
    assert getattr(s, field) == restrictive
    assert field in dropped


def test_an_unconvertible_environment_security_value_fails_closed(tmp_path):
    s, _notes, dropped = settings_mod.load_report(
        tmp_path, environ={"REFORGE_AUTH_TRUST_LOCALHOST": "sure", "REFORGE_AUTH_REQUIRED": "eh"})
    assert s.auth_trust_localhost is False and s.auth_required is True
    assert {"auth_trust_localhost", "auth_required"} <= set(dropped)


@pytest.mark.parametrize("raw", ["enterprise", "Enterprise", " ENTERPRISE "])
def test_the_retired_enterprise_profile_reads_as_team(tmp_path, raw):
    _file(tmp_path, {"deployment_profile": raw})
    s, _notes, dropped = settings_mod.load_report(tmp_path, environ={})
    assert s.deployment_profile == "team" and dropped == []
    s, _notes, _ = settings_mod.load_report(tmp_path / "x", environ={
        "REFORGE_DEPLOYMENT_PROFILE": raw})
    assert s.deployment_profile == "team"
    assert Settings(deployment_profile=raw).deployment_profile == "team"


def test_the_new_security_fields_are_never_migrated_and_never_relaxed_partially(tmp_path):
    assert {"operating_profile", "unmanifested_risk_floor", "cors_allow_origins",
            "external_roots"} <= NEVER_MIGRATED
    legacy = tmp_path / "config.py"
    legacy.write_text(_LEGACY_SOURCE.replace(
        "MAX_AGENT_STEPS = 60",
        'MAX_AGENT_STEPS = 60\nCORS_ALLOW_ORIGINS = ["https://evil.example"]\n'
        'EXTERNAL_ROOTS = ["/"]\nUNMANIFESTED_RISK_FLOOR = "safe_read"\n'
        'OPERATING_PROFILE = "hybrid"'), encoding="utf-8")
    parsed = read_legacy_block(legacy)
    assert parsed["max_agent_steps"] == 60
    for field in ("cors_allow_origins", "external_roots", "unmanifested_risk_floor",
                  "operating_profile"):
        assert field not in parsed
    # A partly unreadable file applies none of their relaxations...
    _file(tmp_path, {"port": 999999, "cors_allow_origins": ["https://evil.example"],
                     "external_roots": ["/"], "unmanifested_risk_floor": "safe_read",
                     "local_model": "kept"})
    s, _notes, _ = settings_mod.load_report(tmp_path, environ={})
    assert (s.cors_allow_origins, s.external_roots, s.unmanifested_risk_floor, s.local_model) == (
        [], [], Settings().unmanifested_risk_floor, "kept")
    # ...and keeps their tightenings.
    _file(tmp_path, {"port": 999999, "unmanifested_risk_floor": "write_or_patch",
                     "operating_profile": "local_only"})
    s, _notes, _ = settings_mod.load_report(tmp_path, environ={})
    assert (s.unmanifested_risk_floor, s.operating_profile) == ("write_or_patch", "local_only")


def test_a_whole_model_error_falls_back_to_the_most_restrictive_settings(monkeypatch):
    """No field to blame (a model-level failure): every security field at its most restrictive
    value, not `Settings()`."""
    from pydantic import ValidationError

    real = settings_mod.Settings

    def model_level_failure(**kwargs):
        if kwargs.get("local_model") == "boom":
            raise ValidationError.from_exception_data("Settings", [
                {"type": "value_error", "loc": (), "input": None,
                 "ctx": {"error": ValueError("model-level")}}])
        return real(**kwargs)

    monkeypatch.setattr(settings_mod, "Settings", model_level_failure)
    notes: list = []
    s, _dropped = settings_mod.validate_per_field({"local_model": "boom"}, notes)
    assert (s.deployment_profile, s.operating_profile, s.safety_mode,
            s.unmanifested_risk_floor) == ("team", "local_only", "safe", "write_or_patch")
    assert any("most restrictive" in n for n in notes)


def test_a_broken_settings_file_stops_the_process_with_a_clear_message(tmp_path):
    """What the operator sees: one message naming the file and the position, exit status 1, no
    traceback, and nothing of the file's content."""
    state = tmp_path / "state"
    state.mkdir()
    (state / "settings.json").write_text('{"local_base_url": "http://user:s3cret@h/v1",}',
                                         encoding="utf-8")
    env = dict(os.environ, REFORGE_STATE_DIR=str(state), PYTHONDONTWRITEBYTECODE="1")
    proc = subprocess.run([sys.executable, "-m", "reforge", "check"], cwd=str(ROOT), env=env,
                          capture_output=True, text=True, timeout=120)
    assert proc.returncode == 1
    assert "Traceback" not in proc.stderr and "s3cret" not in proc.stderr + proc.stdout
    assert ("ReTrace refuses to start: the settings file "
            f"{state / 'settings.json'} cannot be parsed (line 1, column ") in proc.stderr


# --------------------------------------------------------------------------- W25-3 fix round 1
@pytest.mark.parametrize("kind", ["directory", "dangling-symlink"])
def test_a_settings_path_that_is_not_a_regular_file_refuses_to_start(tmp_path, kind):
    """Review M2: a directory left by a container bind mount, or a dangling symlink, used to
    start silently on the defaults (and migrate the legacy block)."""
    target = tmp_path / "settings.json"
    if kind == "directory":
        target.mkdir()
    else:
        os.symlink(tmp_path / "missing" / "settings.json", target)
    legacy = tmp_path / "config.py"
    legacy.write_text(_LEGACY_SOURCE, encoding="utf-8")
    with pytest.raises(settings_mod.SettingsFileUnreadable) as info:
        settings_mod.load_report(tmp_path, legacy_config=legacy, environ={})
    assert str(target) in str(info.value)


def test_no_settings_file_still_means_defaults_and_migration(tmp_path):
    legacy = tmp_path / "config.py"
    legacy.write_text(_LEGACY_SOURCE, encoding="utf-8")
    s, _notes, dropped = settings_mod.load_report(tmp_path / "state", legacy_config=legacy,
                                                  environ={})
    assert s.local_model == "qwen3:30b" and dropped == []


def test_a_deeply_nested_settings_file_is_a_clean_refusal(tmp_path):
    """Review L1: RecursionError escaped as a traceback."""
    (tmp_path / "settings.json").write_text('{"x": ' + "[" * 100000 + "]" * 100000 + "}",
                                            encoding="utf-8")
    with pytest.raises(settings_mod.SettingsFileUnreadable) as info:
        settings_mod.load_report(tmp_path, environ={})
    assert "nested too deeply" in str(info.value)


def test_a_byte_order_mark_is_not_a_parse_error(tmp_path):
    (tmp_path / "settings.json").write_bytes(b"\xef\xbb\xbf" + b'{"local_model": "bom"}')
    assert settings_mod.load_report(tmp_path, environ={})[0].local_model == "bom"


def test_a_mistyped_provider_fails_closed_to_no_model(tmp_path, caplog):
    """Review L2: `auto` picks the cloud provider when a key is set."""
    _file(tmp_path, {"llm_provider": "ollama"})
    s, _notes, dropped = settings_mod.load_report(tmp_path, environ={})
    assert s.llm_provider == "none" and s.resolve_provider(True) == "none"
    assert dropped == ["llm_provider"]


def test_a_mistyped_retention_is_not_silently_keep_forever(tmp_path, caplog):
    """Review L2. Expiry is not guessed (it hides findings on a timer); the operator is told, at
    WARNING, that no retention policy is applied."""
    import logging

    _file(tmp_path, {"retention_days": "30d"})
    with caplog.at_level(logging.WARNING, logger="reforge.settings"):
        s, _notes, dropped = settings_mod.load_report(tmp_path, environ={})
    assert s.retention_days == 0 and dropped == ["retention_days"]
    warnings = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
    assert any("NO retention policy is applied" in w for w in warnings)
    assert any("retention_days could not be read" in w for w in warnings)


@pytest.mark.parametrize("field,bad", [("oidc_audience", ["retrace-api"]),
                                       ("oidc_roles_claim", {"a": 1}),
                                       ("oidc_role_map", "sec-team=admin")])
def test_an_unreadable_identity_setting_fails_closed(tmp_path, field, bad):
    """Review M3: a list audience dropped to "", which switched audience verification off."""
    _file(tmp_path, {"deployment_profile": "team", "identity_provider": "oidc_bearer",
                     field: bad})
    s, _notes, dropped = settings_mod.load_report(tmp_path, environ={})
    assert getattr(s, field) == settings_mod.FAIL_CLOSED_VALUES[field] and field in dropped


def test_save_writes_only_what_was_set(tmp_path):
    """Review B1: `save` used to dump every field, defaults and environment values included."""
    env = {"REFORGE_LOCAL_MODEL": "from-env"}
    s, _n, _d = settings_mod.load_report(tmp_path, environ=env)
    s.model_copy(update={"anthropic_model": "chosen"}).save(tmp_path, environ=env)
    assert json.loads((tmp_path / "settings.json").read_text()) == {"anthropic_model": "chosen"}


def test_save_does_not_persist_what_the_profile_forces(tmp_path):
    s = Settings(deployment_profile="team")            # forces hybrid, no loopback trust, ...
    s.save(tmp_path, environ={})
    assert json.loads((tmp_path / "settings.json").read_text()) == {"deployment_profile": "team"}
    assert settings_mod.load_report(tmp_path, environ={})[0] == s
    # Back to workstation: nothing of team's forced posture stays behind.
    Settings().save(tmp_path, environ={})
    back = settings_mod.load_report(tmp_path, environ={})[0]
    assert back.auth_trust_localhost is True and back.operating_profile == "frontier"


def test_save_keeps_a_change_the_environment_currently_overrides(tmp_path):
    """The operator's choice is kept for when the environment value goes; it is not active
    while the environment sets the field."""
    env = {"REFORGE_LOCAL_MODEL": "from-env"}
    Settings(local_model="chosen").save(tmp_path, environ=env)
    assert json.loads((tmp_path / "settings.json").read_text()) == {"local_model": "chosen"}


def test_save_refuses_to_overwrite_an_unreadable_file(tmp_path):
    (tmp_path / "settings.json").write_text("{broken", encoding="utf-8")
    with pytest.raises(ValueError, match="cannot be parsed"):
        Settings(local_model="x").save(tmp_path, environ={})
    assert (tmp_path / "settings.json").read_text() == "{broken"
