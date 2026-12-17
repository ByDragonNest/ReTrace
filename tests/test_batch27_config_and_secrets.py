"""Batch 27: settings and secrets out of the source tree.

The config directory (REFORGE_CONFIG_DIR, else REFORGE_STATE_DIR, else the per-user folder), the
one-time move into it, the closed list of provider keys and their routes (never echoed, not even
a fragment), the settings schema and preview, the settings writer's refusal of secret-shaped
values, the commit guard (`.githooks/pre-commit`, tested in a temporary repository made here,
never in the real one) and its read-only status.

Every value below that looks like a key is fake and split into adjacent literals
(`tests/test_no_secret_literals.py`).
"""
from __future__ import annotations

import fcntl
import json
import logging
import os
import shutil
import stat
import subprocess
import sys
import threading
from pathlib import Path

import httpx
import pytest

from reforge import audit, auth, config, config_move, git_guard, harness, secret_store
from reforge import model_gateway as mg
from reforge import settings as settings_mod
from reforge.state_root import default_config_dir, user_data_dir

ROOT = Path(__file__).resolve().parents[1]
ANTHROPIC = "sk-" "ant-" "fake-batch27-0123456789abcdefghij"
OPENROUTER = "sk-" "or-" "v1-fake-batch27-0123456789abcdef01234567"
LOCAL = "lab-" "token-" "batch27-fake-0001"
SENTINEL = "batch27-sentinel-content-never-logged"
IS_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0


def _fragments(value: str) -> list[str]:
    """The value and the pieces of it a masked rendering would show."""
    return [value, value[-4:], value[-6:], value[:12]]


def _nothing_of(value: str, text: str) -> bool:
    return not any(piece in text for piece in _fragments(value))


# --------------------------------------------------------------------------- config directory
def test_the_config_directory_follows_the_environment_then_the_user_folder(tmp_path):
    a, b = tmp_path / "cfg", tmp_path / "state"
    assert default_config_dir(str(a), str(b)) == a.resolve()
    assert default_config_dir("", str(b)) == b.resolve()
    assert default_config_dir(None, None) == user_data_dir()
    assert default_config_dir("  ", "") == user_data_dir()


def test_the_running_config_directory_is_the_sandbox_and_holds_both_files():
    """conftest points REFORGE_STATE_DIR at a temporary folder and drops REFORGE_CONFIG_DIR, so
    the suite never reads the developer's real keys or settings."""
    assert "REFORGE_CONFIG_DIR" not in os.environ
    assert Path(config.CONFIG_DIR).resolve() == Path(os.environ["REFORGE_STATE_DIR"]).resolve()
    assert config.SECRETS_FILE == Path(config.CONFIG_DIR) / ".reforge_secrets.json"
    assert config.SETTINGS_FILE == Path(config.CONFIG_DIR) / "settings.json"
    assert not config.CONFIG_IN_SOURCE_TREE


def test_config_py_holds_no_user_value():
    """config.py is code: no legacy block of literals, no `*_API_KEY = "..."`, no default that
    is not the `Settings` field's."""
    import re

    text = (ROOT / "reforge" / "config.py").read_text(encoding="utf-8")
    assert not re.search(r"^[A-Z_]*API_KEY\s*(?::[^=]+)?=\s*['\"]", text, re.M)
    assert "BEGIN USER CONFIG" not in text and "read_legacy_block" not in text
    assert not hasattr(settings_mod, "read_legacy_block")
    assert not hasattr(config, "LEGACY_SECRETS_FILE") and not hasattr(config, "legacy_drift")


def test_defaults_reproduce_an_install_without_a_settings_file(tmp_path):
    """Review point 1: with no settings.json and no environment, the values in force are the
    field defaults; the deliberate changes are `llm_provider` (now `local`, what the old block
    gave) and `local_api_key` (a secret now, the placeholder `ollama` when unset)."""
    s, notes, dropped = settings_mod.load_report(tmp_path, environ={})
    assert s == settings_mod.Settings() and dropped == []
    assert s.llm_provider == "local"
    assert s.safety_mode == "assisted" and s.require_approval is True
    assert s.allow_outside_workspace is False
    assert "local_api_key" not in settings_mod.Settings.model_fields
    view = config.facade_view(s)
    assert view.LLM_PROVIDER == "local"


# --------------------------------------------------------------------------- the one-time move
@pytest.fixture()
def dirs(tmp_path):
    old, new = tmp_path / "old", tmp_path / "config"
    old.mkdir()
    new.mkdir(mode=0o700)
    yield old, new
    for d in (old, new):
        if d.exists():
            os.chmod(d, 0o700)


def _write(path: Path, data: str, mode: int = 0o644) -> None:
    path.write_text(data, encoding="utf-8")
    os.chmod(path, mode)


def _secrets_json() -> str:
    return json.dumps({"anthropic_api_key": ANTHROPIC, "note": SENTINEL})


def test_the_move_carries_both_files_at_0600_and_logs_paths_only(dirs, caplog):
    old, new = dirs
    _write(old / ".reforge_secrets.json", _secrets_json())
    _write(old / "settings.json", json.dumps({"analyst_name": SENTINEL}))
    _write(old / auth.LOCK_FILENAME, "")
    with caplog.at_level(logging.DEBUG):
        out = config_move.move_into_config_dir(old, new)
    assert out == {".reforge_secrets.json": "moved", "settings.json": "moved"}
    for name in ("settings.json", ".reforge_secrets.json"):
        assert not (old / name).exists()
        assert stat.S_IMODE(os.stat(new / name).st_mode) == 0o600
    assert json.loads((new / ".reforge_secrets.json").read_text())["anthropic_api_key"] == ANTHROPIC
    assert not (old / auth.LOCK_FILENAME).exists(), "the old lock stays behind"
    assert not list(new.glob("*.move")), "a temporary file was left"
    text = caplog.text
    assert str(old / "settings.json") in text and str(new) in text
    assert SENTINEL not in text and _nothing_of(ANTHROPIC, text)


def test_the_move_is_a_no_op_when_the_folders_are_the_same(dirs):
    old, _new = dirs
    _write(old / "settings.json", "{}")
    assert set(config_move.move_into_config_dir(old, old).values()) == {"absent"}
    assert (old / "settings.json").exists()


def test_both_copies_keep_the_config_directorys_and_warn(dirs, caplog):
    old, new = dirs
    _write(old / ".reforge_secrets.json", _secrets_json())
    _write(new / ".reforge_secrets.json", json.dumps({"auth_token": "x" * 40}), 0o600)
    before = (new / ".reforge_secrets.json").read_bytes()
    with caplog.at_level(logging.WARNING):
        out = config_move.move_into_config_dir(old, new)
    assert out[".reforge_secrets.json"] == "kept"
    assert (new / ".reforge_secrets.json").read_bytes() == before
    assert (old / ".reforge_secrets.json").exists(), "the old copy must be left alone"
    assert "Both" in caplog.text and SENTINEL not in caplog.text


def test_an_empty_file_in_the_config_directory_counts_as_none(dirs):
    old, new = dirs
    _write(old / "settings.json", json.dumps({"local_model": "m"}))
    _write(new / "settings.json", "", 0o600)
    assert config_move.move_into_config_dir(old, new)["settings.json"] == "moved"
    assert json.loads((new / "settings.json").read_text()) == {"local_model": "m"}


@pytest.mark.skipif(IS_ROOT, reason="root ignores directory permissions")
def test_a_read_only_source_folder_leaves_a_copy_and_says_so(dirs, caplog):
    old, new = dirs
    _write(old / "settings.json", json.dumps({"local_model": "m"}))
    os.chmod(old, 0o500)
    with caplog.at_level(logging.WARNING):
        out = config_move.move_into_config_dir(old, new)
    assert out["settings.json"] == "copied"
    assert (old / "settings.json").exists()
    assert stat.S_IMODE(os.stat(new / "settings.json").st_mode) == 0o600
    assert "could not be removed" in caplog.text


def test_a_symlinked_source_is_never_followed(dirs, tmp_path, caplog):
    old, new = dirs
    target = tmp_path / "elsewhere.json"
    _write(target, json.dumps({"auth_token": SENTINEL}))
    os.symlink(target, old / ".reforge_secrets.json")
    with caplog.at_level(logging.WARNING):
        out = config_move.move_into_config_dir(old, new)
    assert out[".reforge_secrets.json"] == "link"
    assert not (new / ".reforge_secrets.json").exists()
    assert target.read_text() == json.dumps({"auth_token": SENTINEL})
    assert "symbolic link" in caplog.text and SENTINEL not in caplog.text


@pytest.mark.skipif(IS_ROOT, reason="root reads any file")
def test_an_unreadable_source_stops_the_start_without_its_content(dirs):
    old, new = dirs
    _write(old / ".reforge_secrets.json", _secrets_json(), 0o000)
    with pytest.raises(config_move.MoveRefused) as info:
        config_move.move_into_config_dir(old, new)
    message = str(info.value.code)
    assert message.startswith("ReTrace refuses to start") and "cannot be read" in message
    assert SENTINEL not in message and not (new / ".reforge_secrets.json").exists()


def test_a_source_that_is_not_a_regular_file_stops_the_start(dirs):
    old, new = dirs
    (old / "settings.json").mkdir()
    with pytest.raises(config_move.MoveRefused, match="not a regular file"):
        config_move.move_into_config_dir(old, new)


def test_an_oversized_source_stops_the_start(dirs, monkeypatch):
    old, new = dirs
    monkeypatch.setattr(config_move, "MAX_BYTES", 16)
    _write(old / "settings.json", json.dumps({"analyst_name": SENTINEL}))
    with pytest.raises(config_move.MoveRefused, match="larger than"):
        config_move.move_into_config_dir(old, new)
    assert not (new / "settings.json").exists()


def test_concurrent_moves_in_threads_move_each_file_once(dirs):
    old, new = dirs
    _write(old / ".reforge_secrets.json", _secrets_json())
    _write(old / "settings.json", "{}")
    results: list[dict[str, str]] = []
    errors: list[BaseException] = []
    start = threading.Barrier(6)

    def run():
        try:
            start.wait()
            results.append(config_move.move_into_config_dir(old, new))
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=run) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert not errors
    for name in config_move.MOVED:
        outcomes = sorted(r[name] for r in results)
        assert outcomes.count("moved") == 1 and set(outcomes) <= {"moved", "absent"}, outcomes
    assert json.loads((new / ".reforge_secrets.json").read_text())["note"] == SENTINEL


def test_concurrent_starts_in_processes_move_each_file_once(dirs):
    old, new = dirs
    _write(old / ".reforge_secrets.json", _secrets_json())
    _write(old / "settings.json", "{}")
    code = ("import json, sys\n"
            "from reforge import config_move\n"
            "print(json.dumps(config_move.move_into_config_dir(sys.argv[1], sys.argv[2])))\n")
    env = {**os.environ, "PYTHONPATH": str(ROOT), "PYTHONDONTWRITEBYTECODE": "1"}
    procs = [subprocess.Popen([sys.executable, "-c", code, str(old), str(new)], env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
             for _ in range(4)]
    outs = []
    for p in procs:
        out, err = p.communicate(timeout=120)
        assert p.returncode == 0, err[-2000:]
        assert SENTINEL not in out + err
        outs.append(json.loads(out.strip().splitlines()[-1]))
    for name in config_move.MOVED:
        assert sorted(o[name] for o in outs).count("moved") == 1, outs
    assert json.loads((new / ".reforge_secrets.json").read_text())["note"] == SENTINEL
    assert stat.S_IMODE(os.stat(new / ".reforge_secrets.json").st_mode) == 0o600


def test_an_old_lock_held_by_a_running_older_retrace_refuses_the_start(dirs, monkeypatch):
    old, new = dirs
    _write(old / ".reforge_secrets.json", _secrets_json())
    lock = old / auth.LOCK_FILENAME
    _write(lock, "")
    monkeypatch.setattr(auth, "SECRETS_LOCK_TIMEOUT_S", 0.3)
    fd = os.open(str(lock), os.O_RDWR)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        with pytest.raises(config_move.MoveRefused, match="locked by another process"):
            config_move.move_into_config_dir(old, new)
    finally:
        os.close(fd)
    assert (old / ".reforge_secrets.json").exists() and not (new / ".reforge_secrets.json").exists()


def test_a_start_moves_the_files_and_reads_the_key_from_the_config_directory(tmp_path):
    """The real import: an older install's store in the state folder ends up in the config
    directory, in force, and nothing of it is printed."""
    state, cfg = tmp_path / "state", tmp_path / "cfg"
    state.mkdir()
    _write(state / ".reforge_secrets.json", _secrets_json())
    _write(state / "settings.json", json.dumps({"local_model": "moved-model"}))
    env = {k: v for k, v in os.environ.items() if k not in secret_store.ENV_VARS.values()}
    env.update(REFORGE_STATE_DIR=str(state), REFORGE_CONFIG_DIR=str(cfg),
               PYTHONPATH=str(ROOT), PYTHONDONTWRITEBYTECODE="1")
    code = ("from reforge import config\n"
            "print(config.CONFIG_MOVED, bool(config.ANTHROPIC_API_KEY), config.LOCAL_MODEL)\n")
    done = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True,
                          timeout=120)
    assert done.returncode == 0, done.stderr[-2000:]
    assert "'moved'" in done.stdout and "True moved-model" in done.stdout
    assert SENTINEL not in done.stdout + done.stderr
    assert _nothing_of(ANTHROPIC, done.stdout + done.stderr)
    assert not (state / ".reforge_secrets.json").exists()
    assert stat.S_IMODE(os.stat(cfg / ".reforge_secrets.json").st_mode) == 0o600
    assert stat.S_IMODE(os.stat(cfg).st_mode) == 0o700


# --------------------------------------------------------------------------- the secret store
def test_the_secret_name_list_is_closed():
    assert secret_store.NAMES == ("anthropic_api_key", "openrouter_api_key", "local_api_key")
    for name in ("auth_token", "neo4j_password", "ANTHROPIC_API_KEY", "../x", ""):
        with pytest.raises(secret_store.SecretRefused):
            secret_store.check_name(name)


@pytest.mark.parametrize("name,value,why", [
    ("anthropic_api_key", "", "empty"),
    ("anthropic_api_key", "a b", "whitespace"),
    ("anthropic_api_key", "x" * 600, "longer than"),
    ("anthropic_api_key", "café-key", "printable ASCII"),
    ("anthropic_api_key", OPENROUTER, "OpenRouter key"),
    ("openrouter_api_key", ANTHROPIC, "Anthropic key"),
    ("local_api_key", "ollama", "placeholder"),
])
def test_a_value_of_the_wrong_shape_is_refused_without_quoting_it(name, value, why):
    problem = secret_store.value_problem(name, value)
    assert why in problem
    if len(value) > 6:
        assert _nothing_of(value, problem)


def test_secret_shaped_values_are_found_anywhere_in_a_change():
    found = secret_store.secret_shaped_paths({
        "analyst_name": "Ada",
        "local_model_hosts": ["10.0.0.1", "ghp_" + "a" * 36],
        "role_models": {"lead": "local:qwen3", "x": "anthropic:" + ANTHROPIC},
        "local_base_url": "http://user:pa55word@10.0.0.2:11434/v1",
        "max_agent_steps": 40,
    })
    assert sorted(found) == ["local_base_url", "local_model_hosts", "role_models"]
    assert not secret_store.looks_like_a_secret("http://127.0.0.1:11434/v1")
    assert not secret_store.looks_like_a_secret("qwen3:30b-a3b")


def test_the_environment_wins_over_the_store():
    stored = {"anthropic_api_key": ANTHROPIC}
    env = {"ANTHROPIC_API_KEY": "from-env-0001"}
    assert secret_store.status(stored, env)["anthropic_api_key"] == {"set": True, "source": "env"}
    assert secret_store.status(stored, {})["anthropic_api_key"] == {"set": True, "source": "store"}
    assert secret_store.status({}, {})["local_api_key"] == {"set": False, "source": None}
    assert secret_store.effective("anthropic_api_key", stored, env) == "from-env-0001"


def test_a_store_write_goes_through_the_locked_atomic_writer(tmp_path, monkeypatch):
    calls = []
    real_lock, real_write = auth.secrets_lock, auth.atomic_write_json

    def lock(d):
        calls.append(("lock", Path(d)))
        return real_lock(d)

    def write(path, data):
        calls.append(("write", Path(path)))
        return real_write(path, data)

    monkeypatch.setattr(auth, "secrets_lock", lock)
    monkeypatch.setattr(auth, "atomic_write_json", write)
    secret_store.put(tmp_path, "local_api_key", LOCAL)
    assert calls == [("lock", tmp_path), ("write", tmp_path / ".reforge_secrets.json")]
    assert stat.S_IMODE(os.stat(tmp_path / ".reforge_secrets.json").st_mode) == 0o600


def test_an_unreadable_store_is_never_overwritten(tmp_path):
    (tmp_path / ".reforge_secrets.json").write_text("{truncated", encoding="utf-8")
    with pytest.raises(secret_store.StoreUnavailable) as info:
        secret_store.put(tmp_path, "local_api_key", LOCAL)
    assert LOCAL not in str(info.value)
    assert (tmp_path / ".reforge_secrets.json").read_text() == "{truncated"


# --------------------------------------------------------------------------- settings writer
def test_the_settings_file_refuses_a_secret_shaped_value_in_any_field(tmp_path):
    for change in ({"analyst_name": ANTHROPIC},
                   {"local_base_url": "http://user:pa55word@10.0.0.2:11434/v1"},
                   {"role_models": {"lead": "anthropic:" + ANTHROPIC}}):
        with pytest.raises(ValueError) as info:
            settings_mod.Settings().save(tmp_path, changes=change)
        message = str(info.value)
        assert next(iter(change)) in message and "secrets store" in message
        assert _nothing_of(ANTHROPIC, message) and "pa55word" not in message
    assert not (tmp_path / "settings.json").exists()


def test_a_settings_file_holding_a_secret_shaped_value_is_noted_by_name(tmp_path):
    (tmp_path / "settings.json").write_text(json.dumps({"analyst_name": ANTHROPIC}))
    _s, notes, _dropped = settings_mod.load_report(tmp_path, environ={})
    text = " ".join(notes)
    assert "analyst_name" in text and _nothing_of(ANTHROPIC, text)


def test_every_field_has_a_group_label_and_help():
    assert set(settings_mod.FIELD_META) == set(settings_mod.Settings.model_fields)
    groups = {g["key"] if isinstance(g, dict) else g for g in settings_mod.GROUPS}
    assert groups == {"models", "profile", "safety", "analysis", "tools", "reports", "access",
                      "advanced"}
    for key, (group, label, help_text, _flags) in settings_mod.FIELD_META.items():
        assert group in groups and label and help_text, key


# --------------------------------------------------------------------------- routes
@pytest.fixture()
def api(tmp_path, monkeypatch):
    """A token client whose config directory is a fresh temporary folder."""
    from fastapi.testclient import TestClient

    from reforge import server

    for var in secret_store.ENV_VARS.values():
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(config, "CONFIG_DIR", tmp_path)
    monkeypatch.setattr(config, "SECRETS_FILE", tmp_path / ".reforge_secrets.json")
    monkeypatch.setattr(config, "SETTINGS_FILE", tmp_path / "settings.json")
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    saved = (config.SETTINGS, dict(config._secrets))
    auth.atomic_write_json(tmp_path / ".reforge_secrets.json", {"auth_token": config.AUTH_TOKEN})
    config._apply_secrets({"auth_token": config.AUTH_TOKEN})
    config._export()
    with TestClient(server.app) as c:
        c.headers.update({"X-Reforge-Token": config.AUTH_TOKEN})
        yield c
    config.SETTINGS = saved[0]
    config._apply_secrets(saved[1])
    config._export()


def _audit_text() -> str:
    return json.dumps(audit.read(limit=500))


def test_the_secrets_list_says_set_and_source_only(api, monkeypatch):
    body = api.get("/api/secrets").json()
    assert body == {n: {"set": False, "source": None} for n in secret_store.NAMES}
    monkeypatch.setenv("ANTHROPIC_API_KEY", ANTHROPIC)
    got = api.get("/api/secrets")
    assert got.json()["anthropic_api_key"] == {"set": True, "source": "env"}
    assert _nothing_of(ANTHROPIC, got.text)


def test_a_key_is_stored_put_in_force_and_never_echoed(api, caplog):
    with caplog.at_level(logging.DEBUG):
        r = api.put("/api/secrets/anthropic_api_key", json={"value": ANTHROPIC})
        settings_answer = api.get("/api/settings")
        listed = api.get("/api/secrets")
    assert r.status_code == 200, r.text
    assert r.json() == {"anthropic_api_key": {"set": True, "source": "store"}}
    assert config.ANTHROPIC_API_KEY == ANTHROPIC
    assert settings_answer.json()["has_anthropic_key"] is True
    assert "anthropic_key_masked" not in settings_answer.json()
    for text in (r.text, settings_answer.text, listed.text, caplog.text, _audit_text()):
        assert _nothing_of(ANTHROPIC, text)
    entry = audit.read(limit=5, action="secret.write")[0]
    assert entry["detail"] == {"secret": "anthropic_api_key"} and entry["outcome"] == "ok"
    stored = json.loads(config.SECRETS_FILE.read_text())
    assert stored["anthropic_api_key"] == ANTHROPIC and stored["auth_token"] == config.AUTH_TOKEN
    assert stat.S_IMODE(os.stat(config.SECRETS_FILE).st_mode) == 0o600


def test_a_refused_key_is_not_echoed_and_not_stored(api):
    bad = OPENROUTER + " "
    r = api.put("/api/secrets/anthropic_api_key", json={"value": bad})
    assert r.status_code == 422 and _nothing_of(OPENROUTER, r.text)
    r = api.put("/api/secrets/anthropic_api_key", json={"value": OPENROUTER})
    assert r.status_code == 422 and "OpenRouter" in r.text and _nothing_of(OPENROUTER, r.text)
    r = api.put("/api/secrets/anthropic_api_key", json={"value": "x" * 5000 + OPENROUTER})
    assert r.status_code == 422 and _nothing_of(OPENROUTER, r.text)
    assert audit.read(limit=5, action="secret.write")[0]["outcome"] == "refused"
    assert _nothing_of(OPENROUTER, _audit_text())
    assert "anthropic_api_key" not in json.loads(config.SECRETS_FILE.read_text())


@pytest.mark.parametrize("name", ["auth_token", "neo4j_password", "ANTHROPIC_API_KEY", "x"])
def test_names_outside_the_closed_list_are_not_found(api, name):
    for r in (api.put(f"/api/secrets/{name}", json={"value": LOCAL}),
              api.delete(f"/api/secrets/{name}"),
              api.post(f"/api/secrets/{name}/test")):
        assert r.status_code == 404, r.text
        assert r.json()["error"]["code"] == "unknown_secret"


def test_a_key_is_removed_and_the_environment_still_wins(api, monkeypatch):
    api.put("/api/secrets/local_api_key", json={"value": LOCAL})
    assert config.LOCAL_API_KEY == LOCAL
    r = api.delete("/api/secrets/local_api_key")
    assert r.json() == {"local_api_key": {"set": False, "source": None}}
    assert config.LOCAL_API_KEY == secret_store.LOCAL_KEY_PLACEHOLDER
    assert audit.read(limit=5, action="secret.delete")[0]["outcome"] == "ok"
    assert api.delete("/api/secrets/local_api_key").status_code == 200
    assert audit.read(limit=5, action="secret.delete")[0]["outcome"] == "absent"
    monkeypatch.setenv("REFORGE_LOCAL_API_KEY", LOCAL)
    assert api.get("/api/secrets").json()["local_api_key"] == {"set": True, "source": "env"}


def test_writing_a_key_is_session_only(tmp_path, monkeypatch):
    """Loopback trust (no token, a loopback client, `auth_trust_localhost`) reads settings but
    never writes a key: `settings:write` is session-only."""
    from fastapi.testclient import TestClient

    from reforge import server

    monkeypatch.setattr(config, "CONFIG_DIR", tmp_path)
    monkeypatch.setattr(config, "AUTH_REQUIRED", True)
    monkeypatch.setattr(config, "AUTH_TRUST_LOCALHOST", True)
    monkeypatch.setattr(config, "DEPLOYMENT_PROFILE", "workstation")
    with TestClient(server.app, client=("127.0.0.1", 5)) as c:
        assert c.get("/api/secrets").status_code == 200
        for r in (c.put("/api/secrets/local_api_key", json={"value": LOCAL}),
                  c.delete("/api/secrets/local_api_key"),
                  c.post("/api/secrets/local_api_key/test")):
            assert r.status_code == 403, r.text
    assert not (tmp_path / ".reforge_secrets.json").exists()


def test_the_harness_reaches_no_secrets_or_settings_route():
    from reforge import route_policy
    from reforge.identity import HARNESS_PERMISSIONS, Permission

    for method, template in harness.SECRET_ROUTES:
        assert (method, template) in route_policy.ROUTE_PERMISSIONS
        assert Permission(route_policy.ROUTE_PERMISSIONS[(method, template)]) \
            not in HARNESS_PERMISSIONS
        assert harness.route_class(method, template) is None
    secrets_routes = {k for k in route_policy.ROUTE_PERMISSIONS if "/api/secrets" in k[1]}
    assert secrets_routes <= harness.SECRET_ROUTES


def test_the_new_routes_carry_the_contract_permissions():
    from reforge import route_policy

    rp = route_policy.ROUTE_PERMISSIONS
    assert rp[("GET", "/api/settings/schema")] == "settings:read"
    assert rp[("POST", "/api/settings/preview")] == "settings:read"
    assert rp[("GET", "/api/settings/security")] == "settings:read"
    assert rp[("GET", "/api/secrets")] == "settings:read"
    for key in (("PUT", "/api/secrets/{name}"), ("DELETE", "/api/secrets/{name}"),
                ("POST", "/api/secrets/{name}/test")):
        assert rp[key] == "settings:write"


# ---- settings routes
_ROW_KEYS = {"key", "group", "label", "help", "type", "default", "value", "source", "relaxes",
             "restart", "advanced"}


def test_the_schema_lists_every_setting_with_its_source(api, monkeypatch):
    monkeypatch.setenv("REFORGE_MAX_AGENT_STEPS", "33")
    body = api.get("/api/settings/schema").json()
    assert isinstance(body, list)                       # a bare list (the UI's shape)
    rows = {r["key"]: r for r in body}
    assert set(rows) == set(settings_mod.Settings.model_fields)
    assert not set(rows) & set(secret_store.NAMES)
    for row in rows.values():
        assert _ROW_KEYS <= set(row), row["key"]
        assert row["source"] in ("default", "file", "env", "profile")
        assert row["type"] in ("bool", "int", "float", "str", "list", "dict"), row
        assert row["env_var"] == f"REFORGE_{row['key'].upper()}", row
    assert rows["max_agent_steps"]["source"] == "env"
    assert rows["safety_mode"]["enum"] == ["safe", "assisted", "autonomous"]
    assert rows["llm_provider"]["default"] == "local"
    assert rows["max_agent_steps"].get("min") == 0


def test_the_schema_never_shows_a_credential_written_by_hand(api, monkeypatch):
    url = "http://analyst:pa55word-batch27@10.0.0.2:11434/v1"
    monkeypatch.setattr(config, "SETTINGS",
                        config.SETTINGS.model_copy(update={"local_base_url": url}))
    r = api.get("/api/settings/schema")
    assert "pa55word-batch27" not in r.text
    row = next(f for f in r.json() if f["key"] == "local_base_url")
    assert row["value"] is None and row["withheld"] is True
    r = api.post("/api/settings/preview", json={"local_base_url": "http://10.0.0.3:11434/v1"})
    assert "pa55word-batch27" not in r.text
    change = next(c for c in r.json()["changes"] if c["key"] == "local_base_url")
    assert change["from"] is None and change["to"] == "http://10.0.0.3:11434/v1"


def test_the_preview_reports_changes_and_writes_nothing(api):
    before = config.SETTINGS
    r = api.post("/api/settings/preview", json={"safety_mode": "autonomous",
                                                "max_agent_steps": 12})
    assert r.status_code == 200, r.text
    body = r.json()
    changes = {c["key"]: c for c in body["changes"]}
    assert changes["safety_mode"] == {"key": "safety_mode", "from": before.safety_mode,
                                      "to": "autonomous", "relaxes": True}
    assert changes["max_agent_steps"]["to"] == 12 and body["errors"] == []
    assert config.SETTINGS is before and not config.SETTINGS_FILE.exists()
    bad = api.post("/api/settings/preview", json={"no_such_setting": 1}).json()
    assert bad["changes"] == [] and any("no_such_setting" in e for e in bad["errors"])


def test_the_preview_is_readable_without_write_permission(api):
    from reforge import route_policy
    assert route_policy.ROUTE_PERMISSIONS[("POST", "/api/settings/preview")] == "settings:read"


def test_a_settings_write_refuses_secret_shaped_values_with_422(api):
    r = api.post("/api/settings", json={"analyst_name": ANTHROPIC, "persist": True})
    assert r.status_code == 422
    detail = r.json()["detail"]
    assert isinstance(detail, list) and detail and \
        all(m.startswith("analyst_name: ") for m in detail)
    assert _nothing_of(ANTHROPIC, r.text) and _nothing_of(ANTHROPIC, _audit_text())
    assert not config.SETTINGS_FILE.exists()
    r = api.post("/api/settings", json={"local_model_hosts": ["tok" + "en=abcdef0123456789"]})
    assert r.status_code == 422


def test_a_settings_write_refuses_provider_keys_read_only_and_environment_fields(api, monkeypatch):
    r = api.post("/api/settings", json={"anthropic_api_key": ANTHROPIC})
    assert r.status_code == 422 and "PUT /api/secrets" in r.text and _nothing_of(ANTHROPIC, r.text)
    r = api.post("/api/settings", json={"auth_required": False})
    assert r.status_code == 422 and "auth_required" in r.text
    monkeypatch.setenv("REFORGE_MAX_AGENT_STEPS", "33")
    r = api.post("/api/settings", json={"max_agent_steps": 10})
    assert r.status_code == 422 and "REFORGE_MAX_AGENT_STEPS" in r.text
    # The value in force sent back unchanged (a form that posts every field) is not a change.
    same = config.SETTINGS.max_agent_steps
    r = api.post("/api/settings", json={"max_agent_steps": same, "analyst_name": "Ada"})
    assert r.status_code == 200, r.text
    assert config.SETTINGS.max_agent_steps == same and config.SETTINGS.analyst_name == "Ada"
    r = api.post("/api/settings", json={"nonsense_key": 1})
    assert r.status_code == 422 and "nonsense_key" in r.text


def test_every_refusal_is_keyed_for_its_field(api):
    """`"<key>: <message>"` items in the 422 detail and in the preview's errors."""
    body = {"max_agent_steps": -5, "safety_mode": "yolo", "nonsense_key": 1,
            "auth_required": False, "openrouter_api_key": OPENROUTER}
    r = api.post("/api/settings", json=body)
    assert r.status_code == 422
    keys = {m.split(":", 1)[0] for m in r.json()["detail"]}
    assert {"nonsense_key", "auth_required", "openrouter_api_key"} <= keys
    r = api.post("/api/settings", json={"max_agent_steps": -5, "safety_mode": "yolo"})
    assert {m.split(":", 1)[0] for m in r.json()["detail"]} == {"max_agent_steps", "safety_mode"}
    errors = api.post("/api/settings/preview", json={"safety_mode": "yolo"}).json()["errors"]
    assert errors and all(m.startswith("safety_mode: ") for m in errors)
    assert _nothing_of(OPENROUTER, _audit_text())


def test_any_writable_schema_key_is_accepted_and_null_clears(api):
    """The body is flat and uses the schema keys; an absent key is not changed, null clears a
    field that can be empty and is refused for one that cannot."""
    r = api.post("/api/settings", json={"llm_provider": "none", "team_role_max_steps": 7,
                                        "report_use_llm_enrichment": True})
    assert r.status_code == 200, r.text
    assert config.SETTINGS.llm_provider == "none" and config.SETTINGS.team_role_max_steps == 7
    assert config.SETTINGS.report_use_llm_enrichment is True
    r = api.post("/api/settings", json={"team_role_max_steps": None})
    assert r.status_code == 200, r.text
    assert config.SETTINGS.team_role_max_steps is None
    assert config.SETTINGS.llm_provider == "none", "an absent key changed"
    r = api.post("/api/settings", json={"llm_provider": None})
    assert r.status_code == 422
    assert r.json()["detail"] == ["llm_provider: this setting cannot be cleared; send a value"]
    preview = api.post("/api/settings/preview", json={"team_role_max_steps": 3}).json()
    assert preview["changes"] == [{"key": "team_role_max_steps", "from": None, "to": 3,
                                   "relaxes": False}]


def test_a_settings_write_persists_into_the_config_directory(api):
    r = api.post("/api/settings", json={"analyst_name": "Ada", "persist": True})
    assert r.status_code == 200, r.text
    data = json.loads(config.SETTINGS_FILE.read_text())
    assert data["analyst_name"] == "Ada"
    assert stat.S_IMODE(os.stat(config.SETTINGS_FILE).st_mode) == 0o600
    entry = audit.read(limit=5, action="settings.write")[0]
    assert entry["outcome"] == "ok" and entry["detail"]["changed"] == ["analyst_name"]


def test_the_security_summary(api):
    body = api.get("/api/settings/security").json()
    assert set(body) == {"config_dir", "secrets_file_mode", "in_source_tree", "hook_active",
                         "hook_command"}
    assert body["config_dir"] == str(config.CONFIG_DIR)
    assert body["in_source_tree"] is False
    assert body["hook_active"] in (True, False, None)
    assert body["hook_command"] == "sh scripts/install_git_hooks.sh"


# ---- the connection test
class _Provider:
    def __init__(self, status: int = 200):
        self.status = status
        self.requests: list[httpx.Request] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return httpx.Response(self.status, json={"data": []})


@pytest.fixture()
def provider(monkeypatch):
    fake = _Provider()
    monkeypatch.setattr(secret_store, "PROBE_TRANSPORT", httpx.MockTransport(fake.handler))
    return fake


def test_the_anthropic_test_sends_no_target_data_through_the_gateway(api, provider):
    config.SETTINGS = config.SETTINGS.model_copy(update={"operating_profile": "frontier"})
    config._export()
    api.put("/api/secrets/anthropic_api_key", json={"value": ANTHROPIC})
    r = api.post("/api/secrets/anthropic_api_key/test")
    assert r.status_code == 200 and r.json()["ok"] is True, r.text
    assert _nothing_of(ANTHROPIC, r.text)
    (req,) = provider.requests
    assert req.method == "GET" and req.url.path == "/v1/models" and req.content == b""
    assert req.url.host == "api.anthropic.com" and req.headers["x-api-key"] == ANTHROPIC
    sent = [e for e in mg.ledger(50) if e["detail"].get("purpose") == "server_probe"]
    assert sent and sent[0]["action"] == "llm.egress"
    assert sent[0]["detail"]["provider"] == "anthropic"
    assert sent[0]["detail"]["data_class"] == "metadata"
    assert _nothing_of(ANTHROPIC, json.dumps(mg.ledger(50)))
    assert audit.read(limit=5, action="secret.test")[0]["outcome"] == "ok"


def test_the_openrouter_test_asks_for_the_keys_own_record(api, provider):
    config.SETTINGS = config.SETTINGS.model_copy(update={"operating_profile": "frontier"})
    config._export()
    api.put("/api/secrets/openrouter_api_key", json={"value": OPENROUTER})
    provider.status = 401
    body = api.post("/api/secrets/openrouter_api_key/test").json()
    assert body == {"ok": False, "detail": "the provider refused the key (HTTP 401)"}
    (req,) = provider.requests
    assert req.url.path.endswith("/key") and req.headers["authorization"] == f"Bearer {OPENROUTER}"


def test_the_test_is_refused_where_the_profile_keeps_data_local(api, provider):
    config.SETTINGS = config.SETTINGS.model_copy(update={"operating_profile": "local_only"})
    config._export()
    api.put("/api/secrets/anthropic_api_key", json={"value": ANTHROPIC})
    body = api.post("/api/secrets/anthropic_api_key/test").json()
    assert body["ok"] is False and body["detail"].startswith("not sent")
    assert provider.requests == []
    denied = [e for e in mg.ledger(50) if e["detail"].get("purpose") == "server_probe"]
    assert denied and denied[0]["action"] == "llm.egress_denied"


def test_the_test_without_a_key_makes_no_call(api, provider):
    body = api.post("/api/secrets/anthropic_api_key/test").json()
    assert body == {"ok": False, "detail": "no key is set"}
    assert provider.requests == []


def test_the_local_test_lists_the_local_models(api, provider):
    config.SETTINGS = config.SETTINGS.model_copy(update={
        "operating_profile": "local_only", "local_base_url": "http://127.0.0.1:11434/v1"})
    config._export()
    body = api.post("/api/secrets/local_api_key/test").json()
    assert body["ok"] is True, body
    (req,) = provider.requests
    assert req.url.host == "127.0.0.1" and req.url.path == "/v1/models"


def test_a_connection_error_is_named_by_type_only(api, monkeypatch):
    def boom(request):
        raise httpx.ConnectError(f"failed for {request.headers.get('x-api-key')}")

    monkeypatch.setattr(secret_store, "PROBE_TRANSPORT", httpx.MockTransport(boom))
    config.SETTINGS = config.SETTINGS.model_copy(update={"operating_profile": "frontier"})
    config._export()
    api.put("/api/secrets/anthropic_api_key", json={"value": ANTHROPIC})
    body = api.post("/api/secrets/anthropic_api_key/test").json()
    assert body == {"ok": False, "detail": "could not connect (ConnectError)"}


# --------------------------------------------------------------------------- commit guard
_GIT = shutil.which("git")
needs_git = pytest.mark.skipif(_GIT is None, reason="git is not installed")


@pytest.fixture()
def repo(tmp_path):
    """A new git repository with the guard installed by its own script; no network, no global
    or system git configuration, never the real checkout."""
    home = tmp_path / "home"
    home.mkdir()
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(home),
           "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": str(home / "gitconfig"),
           "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid",
           "LC_ALL": "C"}
    path = tmp_path / "repo"
    path.mkdir()

    def git(*args, check=True):
        return subprocess.run(["git", *args], cwd=path, env=env, capture_output=True,
                              text=True, timeout=60, check=check)

    git("init", "-q")
    (path / ".githooks").mkdir()
    (path / "scripts").mkdir()
    shutil.copy2(ROOT / ".githooks" / "pre-commit", path / ".githooks" / "pre-commit")
    shutil.copy2(ROOT / "scripts" / "install_git_hooks.sh", path / "scripts" / "install_git_hooks.sh")
    (path / "pyproject.toml").write_text("[project]\nname = 'x'\n")
    done = subprocess.run(["sh", "scripts/install_git_hooks.sh"], cwd=path, env=env,
                          capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    git("add", "-A")
    git("commit", "-q", "-m", "init")
    return path, git


@needs_git
@pytest.mark.parametrize("name", [".reforge_secrets.json", "sub/.reforge_secrets.json.lock",
                                  "settings.json", "reforge.db", "reforge.db-wal",
                                  "x.db.backup-1", ".env", ".env.local", "server.pem", "id.key",
                                  ".reforge_harness_token"])
def test_the_guard_refuses_a_forbidden_path(repo, name):
    path, git = repo
    target = path / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("{}\n")
    git("add", "-f", name)
    done = git("commit", "-q", "-m", "bad", check=False)
    assert done.returncode != 0
    assert "ReTrace commit guard: this commit was refused" in done.stderr
    assert f"{name}:" in done.stderr and "must never be committed" in done.stderr
    assert "--no-verify" in done.stderr


@needs_git
@pytest.mark.parametrize("kind,value", [
    ("Anthropic key", "sk-" "ant-" "api03-abcdefghijklmnop"),
    ("OpenRouter key", "sk-" "or-" "v1-0123456789abcdef0123"),
    ("OpenAI key", "sk-" "proj-" + "A1b2C3d4" * 5),
    ("GitHub token", "gh" "p_" + "a1B2" * 9),
    ("AWS access key id", "AKIA" "ABCDEFGHIJKLMNOP"),
    ("private key block", "-----BEGIN " "RSA PRIVATE KEY-----"),
])
def test_the_guard_refuses_staged_credential_content_without_printing_it(repo, kind, value):
    path, git = repo
    (path / "code.py").write_text(f"a = 1\nb = 2\nkey = '{value}'\n")
    git("add", "code.py")
    done = git("commit", "-q", "-m", "bad", check=False)
    assert done.returncode != 0
    assert f"code.py: looks like a credential ({kind}), line(s): 3" in done.stderr
    assert value not in done.stderr + done.stdout


@needs_git
def test_the_guard_reads_the_staged_content_not_the_working_tree(repo):
    path, git = repo
    secret = "sk-" "ant-" "api03-abcdefghijklmnop"
    (path / "code.py").write_text("clean = True\n")
    git("add", "code.py")
    (path / "code.py").write_text(f"key = '{secret}'\n")      # not staged
    assert git("commit", "-q", "-m", "ok", check=False).returncode == 0
    (path / "other.py").write_text(f"key = '{secret}'\n")
    git("add", "other.py")
    (path / "other.py").write_text("clean = True\n")          # staged copy still has it
    assert git("commit", "-q", "-m", "bad", check=False).returncode != 0


@needs_git
def test_only_no_verify_gets_past_the_guard(repo):
    path, git = repo
    (path / "settings.json").write_text("{}\n")
    git("add", "settings.json")
    assert git("commit", "-q", "-m", "bad", check=False).returncode != 0
    assert git("commit", "-q", "-m", "forced", "--no-verify", check=False).returncode == 0


@needs_git
def test_the_guard_lets_a_clean_commit_through(repo):
    path, git = repo
    (path / "notes.md").write_text("the key lives in the secrets store\n")
    git("add", "notes.md")
    assert git("commit", "-q", "-m", "ok", check=False).returncode == 0


def test_the_guard_is_posix_sh_and_mirrors_the_key_patterns():
    hook = (ROOT / ".githooks" / "pre-commit").read_text(encoding="utf-8")
    assert hook.startswith("#!/bin/sh\n")
    assert os.access(ROOT / ".githooks" / "pre-commit", os.X_OK)
    for bashism in ("[[", "function ", "local ", "$'", "<<<", "pipefail"):
        assert bashism not in hook, bashism
    block = hook.split("cat <<'EOF'\n", 1)[1].split("\nEOF\n", 1)[0]
    in_hook = dict(line.split("\t", 1) for line in block.splitlines())
    as_posix = {k: v.replace("(?:", "(") for k, v in secret_store.KEY_PATTERNS.items()}
    assert in_hook == as_posix
    for sh in ("sh", "dash"):
        exe = shutil.which(sh)
        if exe:
            done = subprocess.run([exe, "-n", str(ROOT / ".githooks" / "pre-commit")],
                                  capture_output=True, text=True, timeout=30)
            assert done.returncode == 0, (sh, done.stderr)


# --------------------------------------------------------------------------- hook status
@needs_git
def test_the_hook_status_reads_git_config_only(repo):
    path, git = repo
    assert git_guard.hook_active(path) is True
    git("config", "--unset", "core.hooksPath")
    assert git_guard.hook_active(path) is False
    git("config", "core.hooksPath", "elsewhere")
    assert git_guard.hook_active(path) is False
    git("config", "core.hooksPath", ".githooks")
    os.chmod(path / ".githooks" / "pre-commit", 0o644)
    assert git_guard.hook_active(path) is False


def test_the_hook_status_is_unknown_outside_a_checkout(tmp_path):
    assert git_guard.hook_active(tmp_path) is None


def test_retrace_never_writes_git_configuration():
    """Review point 6: ReTrace reads `core.hooksPath` and never sets it. Only git_guard runs git
    about it, once, with `config --get`."""
    for path in (ROOT / "reforge").rglob("*.py"):
        if path.name != "git_guard.py":
            assert "hooksPath" not in path.read_text(encoding="utf-8"), path.name
    guard = (ROOT / "reforge" / "git_guard.py").read_text(encoding="utf-8")
    assert guard.count("subprocess.run(") == 1
    assert '["git", "-C", str(root), "config", "--get", "core.hooksPath"]' in guard


def test_endpoint_and_binding_refusals_are_keyed_too(api):
    config.SETTINGS = config.SETTINGS.model_copy(update={"operating_profile": "local_only"})
    config._export()
    r = api.post("/api/settings", json={"local_base_url": "https://gpu.example/v1"})
    assert r.status_code == 422
    assert all(m.startswith("local_base_url: ") for m in r.json()["detail"]), r.json()
    r = api.post("/api/settings", json={"role_models": {"lead": "anthropic:claude-sonnet-4-5"}})
    assert r.status_code == 422
    assert all(m.startswith("role_models") for m in r.json()["detail"]), r.json()
