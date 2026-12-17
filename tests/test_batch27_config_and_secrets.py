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


def test_config_py_assigns_no_facade_name_a_literal():
    """config.py is code (code review 7): no module-level assignment of a facade name (or any
    UPPER_CASE name the settings publish) to a literal, the way the old USER CONFIG block did.
    The facade names are declared, then assigned by `_export()` from the `Settings` object."""
    import ast

    tree = ast.parse((ROOT / "reforge" / "config.py").read_text(encoding="utf-8"))
    facade = set(config._facade(config.SETTINGS)) | {"ANTHROPIC_API_KEY", "OPENROUTER_API_KEY",
                                                     "LOCAL_API_KEY", "NEO4J_PASSWORD"}

    def literal(node) -> bool:
        if isinstance(node, ast.Constant):
            return True
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return all(literal(e) for e in node.elts)
        if isinstance(node, ast.Dict):
            return all(literal(e) for e in (*node.keys, *node.values) if e is not None)
        if isinstance(node, ast.UnaryOp):
            return literal(node.operand)
        return False

    offenders = []
    for node in tree.body:                                # module level only
        targets, value = [], None
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets, value = [node.target], node.value
        for target in targets:
            if isinstance(target, ast.Name) and target.id in facade and literal(value):
                offenders.append(f"{target.id} (line {node.lineno})")
    assert not offenders, offenders
    assert not hasattr(settings_mod, "read_legacy_block")
    assert not hasattr(config, "LEGACY_SECRETS_FILE") and not hasattr(config, "legacy_drift")


def test_every_facade_name_is_declared():
    """`config.X` stays statically resolvable (ruff F821, code review 11): every name `_export`
    publishes is declared at the top of config.py."""
    assert set(config.__annotations__) >= set(config._facade(config.SETTINGS))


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
    _write(old / harness.TOKEN_FILENAME, "h" * 43)
    _write(old / auth.LOCK_FILENAME, "")
    with caplog.at_level(logging.DEBUG):
        out = config_move.move_into_config_dir(old, new)
    assert out == {".reforge_secrets.json": "moved", "settings.json": "moved",
                   ".reforge_harness_token": "moved"}
    for name in ("settings.json", ".reforge_secrets.json", ".reforge_harness_token"):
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


def test_both_stores_merge_what_the_config_directory_lacks_and_keep_a_unique_rest(dirs, caplog):
    """Security M1: the provider keys the config directory's store lacks are copied in (never
    overwriting one it has; its auth_token kept). A key the old store holds that differs from
    the new one is unique: the old store stays, named in a warning, and is a leftover."""
    old, new = dirs
    _write(old / ".reforge_secrets.json", json.dumps({
        "auth_token": "o" * 40, "anthropic_api_key": ANTHROPIC, "neo4j_password": "neo-old-1",
        "openrouter_api_key": OPENROUTER, "note": SENTINEL}))
    _write(new / ".reforge_secrets.json", json.dumps({
        "auth_token": "n" * 40, "openrouter_api_key": "sk-" "or-" "v1-new-0123456789abcdef0123"}),
        0o600)
    with caplog.at_level(logging.WARNING):
        out = config_move.move_into_config_dir(old, new)
    assert out[".reforge_secrets.json"] == "kept"
    merged = json.loads((new / ".reforge_secrets.json").read_text())
    assert merged["auth_token"] == "n" * 40, "the config directory's token was replaced"
    assert merged["anthropic_api_key"] == ANTHROPIC and merged["neo4j_password"] == "neo-old-1"
    assert merged["openrouter_api_key"] != OPENROUTER, "a key the store had was overwritten"
    assert "note" not in merged, "only provider keys and neo4j_password are merged"
    assert (old / ".reforge_secrets.json").exists(), "a store with unique content was removed"
    assert stat.S_IMODE(os.stat(new / ".reforge_secrets.json").st_mode) == 0o600
    text = caplog.text
    assert "anthropic_api_key" in text and "openrouter_api_key" in text and "note" in text
    assert SENTINEL not in text and _nothing_of(ANTHROPIC, text) and "neo-old-1" not in text
    assert config_move.leftovers([old], new) == [str(old / ".reforge_secrets.json")]


def test_both_stores_merge_and_the_old_one_goes_when_nothing_in_it_is_unique(dirs, caplog):
    old, new = dirs
    _write(old / ".reforge_secrets.json", json.dumps({"auth_token": "o" * 40,
                                                      "local_api_key": LOCAL}))
    _write(old / auth.LOCK_FILENAME, "")
    _write(new / ".reforge_secrets.json", json.dumps({"auth_token": "n" * 40}), 0o600)
    with caplog.at_level(logging.WARNING):
        out = config_move.move_into_config_dir(old, new)
    assert out[".reforge_secrets.json"] == "merged"
    assert json.loads((new / ".reforge_secrets.json").read_text()) == {
        "auth_token": "n" * 40, "local_api_key": LOCAL}
    assert not (old / ".reforge_secrets.json").exists() and not (old / auth.LOCK_FILENAME).exists()
    assert config_move.leftovers([old], new) == []
    assert LOCAL not in caplog.text


def test_both_settings_files_keep_the_config_directorys_and_warn(dirs, caplog):
    old, new = dirs
    _write(old / "settings.json", json.dumps({"analyst_name": SENTINEL}))
    _write(new / "settings.json", json.dumps({"local_model": "m"}), 0o600)
    with caplog.at_level(logging.WARNING):
        out = config_move.move_into_config_dir(old, new)
    assert out["settings.json"] == "kept"
    assert json.loads((new / "settings.json").read_text()) == {"local_model": "m"}
    assert (old / "settings.json").exists() and "Both" in caplog.text
    assert SENTINEL not in caplog.text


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
    for name in (".reforge_secrets.json", "settings.json"):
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
    for name in (".reforge_secrets.json", "settings.json"):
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


def test_an_explicit_config_directory_gets_nothing_moved_and_reports_leftovers(tmp_path):
    """Code review S4: with REFORGE_CONFIG_DIR (or REFORGE_STATE_DIR) set, nothing is moved into
    the directory the operator named; what an earlier version left in the state directory is
    listed (`CONFIG_LEFTOVERS`, `retrace check`, the startup log), never read, and nothing of
    it is printed."""
    state, cfg = tmp_path / "state", tmp_path / "cfg"
    state.mkdir()
    _write(state / ".reforge_secrets.json", _secrets_json())
    _write(state / "settings.json", json.dumps({"local_model": "left-model"}))
    _write(state / ".reforge_harness_token", "h" * 43)
    env = {k: v for k, v in os.environ.items() if k not in secret_store.ENV_VARS.values()}
    env.update(REFORGE_STATE_DIR=str(state), REFORGE_CONFIG_DIR=str(cfg),
               PYTHONPATH=str(ROOT), PYTHONDONTWRITEBYTECODE="1")
    code = ("from reforge import config\n"
            "print(sorted(set(config.CONFIG_MOVED.values())), bool(config.ANTHROPIC_API_KEY),\n"
            "      config.LOCAL_MODEL == 'left-model')\n"
            "print('LEFT', '|'.join(config.CONFIG_LEFTOVERS))\n")
    done = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True,
                          timeout=120)
    assert done.returncode == 0, done.stderr[-2000:]
    assert "['absent'] False False" in done.stdout
    left = done.stdout.split("LEFT ", 1)[1].strip().split("|")
    assert {Path(p).name for p in left} == {".reforge_secrets.json", "settings.json",
                                            ".reforge_harness_token"}
    assert "Left behind" in done.stderr
    assert SENTINEL not in done.stdout + done.stderr
    assert _nothing_of(ANTHROPIC, done.stdout + done.stderr)
    assert (state / ".reforge_secrets.json").exists(), "a file was moved into an explicit dir"
    assert stat.S_IMODE(os.stat(cfg).st_mode) == 0o700


def test_leftovers_list_paths_outside_the_config_directory_only(tmp_path):
    a, b, cfg = tmp_path / "a", tmp_path / "b", tmp_path / "cfg"
    for d in (a, b, cfg):
        d.mkdir()
    _write(a / ".reforge_secrets.json", "{}")
    _write(a / ".reforge_secrets.json.lock", "")
    _write(b / "settings.json", "{}")
    os.symlink(tmp_path / "nowhere", b / ".reforge_harness_token")       # listed, not followed
    _write(cfg / "settings.json", "{}")
    assert config_move.leftovers([a, b, a, cfg], cfg) == [
        str(a / ".reforge_secrets.json"), str(a / ".reforge_secrets.json.lock"),
        str(b / "settings.json"), str(b / ".reforge_harness_token")]


def test_the_mirrored_file_names_are_equal():
    assert config_move.HARNESS_TOKEN_FILENAME == harness.TOKEN_FILENAME
    assert config_move.LOCK_FILENAME == auth.LOCK_FILENAME
    assert config_move.STORE_FILENAME == secret_store.STORE_FILENAME
    assert config_move.SETTINGS_FILENAME == settings_mod.SETTINGS_FILENAME


# --------------------------------------------------------------------------- config dir checks
def test_a_config_directory_others_can_write_refuses_the_start(tmp_path):
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    os.chmod(cfg, 0o777)
    try:
        with pytest.raises(config_move.MoveRefused, match="written by other accounts"):
            config_move.check_config_dir(cfg)
        os.chmod(cfg, 0o750)
        config_move.check_config_dir(cfg)                           # readable by group: allowed
    finally:
        os.chmod(cfg, 0o700)


def test_a_store_or_settings_file_another_account_owns_refuses_the_start(tmp_path, monkeypatch):
    cfg = tmp_path / "cfg"
    cfg.mkdir(mode=0o700)
    _write(cfg / ".reforge_secrets.json", "{}", 0o600)
    me = os.geteuid()
    real_lstat, real_stat = os.lstat, os.stat

    class _Other:
        def __init__(self, st):
            self._st = st

        def __getattr__(self, name):
            return me + 1 if name == "st_uid" else getattr(self._st, name)

    monkeypatch.setattr(os, "lstat", lambda p, *a, **k: _Other(real_lstat(p, *a, **k))
                        if Path(p).name == ".reforge_secrets.json" else real_lstat(p, *a, **k))
    with pytest.raises(config_move.MoveRefused, match="belongs to another account"):
        config_move.check_config_dir(cfg)
    monkeypatch.setattr(os, "lstat", real_lstat)
    monkeypatch.setattr(os, "stat", lambda p, *a, **k: _Other(real_stat(p, *a, **k))
                        if Path(p) == cfg else real_stat(p, *a, **k))
    with pytest.raises(config_move.MoveRefused, match="config directory .* belongs to another"):
        config_move.check_config_dir(cfg)


def test_a_symlinked_store_or_settings_file_refuses_the_start(tmp_path):
    cfg = tmp_path / "cfg"
    cfg.mkdir(mode=0o700)
    real = tmp_path / "real.json"
    _write(real, "{}", 0o600)
    for name in (".reforge_secrets.json", "settings.json"):
        os.symlink(real, cfg / name)
        with pytest.raises(config_move.MoveRefused, match="symbolic link"):
            config_move.check_config_dir(cfg)
        os.unlink(cfg / name)


def test_the_config_directory_location_rules(tmp_path):
    root, state = tmp_path / "checkout", tmp_path / "state"
    for d in (root, state):
        d.mkdir()
    (root / ".git").mkdir()
    ws = tmp_path / "ws"
    ws.mkdir()
    common = {"root": root, "source_checkout": True, "state_root": state, "state_env": None,
              "environ": {}}
    for cfg, why in ((root / "cfg", "source checkout"), (state / "cfg", "state directory"),
                     (ws / "cfg", "workspace")):
        cfg.mkdir()
        with pytest.raises(config_move.MoveRefused, match=why):
            config_move.check_location(cfg, workspace=ws, **common)
        config_move.check_location(cfg, workspace=ws, **{
            **common, "environ": {"REFORGE_CONFIG_DIR_ALLOW_ANYWHERE": "1"}})
    other = tmp_path / "repo" / "deep" / "cfg"
    other.mkdir(parents=True)
    (tmp_path / "repo" / ".git").write_text("gitdir: elsewhere\n")    # a worktree's .git file
    with pytest.raises(config_move.MoveRefused, match="git work tree"):
        config_move.check_location(other, **common)
    config_move.check_location(state, **common)          # equal to the state dir: allowed
    inside = state / "cfg"
    config_move.check_location(inside, **{**common, "state_env": str(inside)})   # = STATE_DIR
    config_move.check_location(tmp_path / "fine", workspace=ws, **common)


def test_only_a_config_directory_retrace_created_is_narrowed(tmp_path, caplog):
    made = tmp_path / "made"
    config_move.prepare_config_dir(made, shared_with_state=False)
    assert stat.S_IMODE(os.stat(made).st_mode) == 0o700
    assert (made / config_move.CONFIG_MARKER).exists()
    os.chmod(made, 0o755)
    config_move.prepare_config_dir(made, shared_with_state=False)
    assert stat.S_IMODE(os.stat(made).st_mode) == 0o700, "a marked folder was not narrowed"
    theirs = tmp_path / "theirs"
    theirs.mkdir()
    os.chmod(theirs, 0o755)
    with caplog.at_level(logging.WARNING):
        config_move.prepare_config_dir(theirs, shared_with_state=False)
    assert stat.S_IMODE(os.stat(theirs).st_mode) == 0o755, "an unmarked folder was narrowed"
    assert "chmod 700" in caplog.text


def test_a_start_on_an_untrustworthy_config_directory_is_refused(tmp_path):
    """The real import refuses, with one line and no traceback content of the store."""
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    os.chmod(cfg, 0o777)
    env = {k: v for k, v in os.environ.items() if k not in secret_store.ENV_VARS.values()}
    env.update(REFORGE_STATE_DIR=str(tmp_path / "state"), REFORGE_CONFIG_DIR=str(cfg),
               PYTHONPATH=str(ROOT), PYTHONDONTWRITEBYTECODE="1")
    try:
        done = subprocess.run([sys.executable, "-c", "import reforge.config"], env=env,
                              capture_output=True, text=True, timeout=120)
    finally:
        os.chmod(cfg, 0o700)
    assert done.returncode != 0
    assert "ReTrace refuses to start" in done.stderr and "written by other accounts" in done.stderr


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
                                        "report_use_llm_enrichment": True,
                                        "confirm_relaxation": True})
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
                         "hook_command", "leftovers"}
    assert isinstance(body["leftovers"], list) and all(isinstance(p, str) for p in body["leftovers"])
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


_HOOK_FILES = ("pre-commit", "pre-merge-commit", "pre-push", "guard-lib.sh")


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
    for hook in _HOOK_FILES:
        shutil.copy2(ROOT / ".githooks" / hook, path / ".githooks" / hook)
    shutil.copy2(ROOT / "scripts" / "install_git_hooks.sh", path / "scripts" / "install_git_hooks.sh")
    (path / "pyproject.toml").write_text("[project]\nname = 'x'\n")
    done = subprocess.run(["sh", "scripts/install_git_hooks.sh"], cwd=path, env=env,
                          capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    git("add", "-A")
    git("commit", "-q", "-m", "init")
    git.env = env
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
    for name in _HOOK_FILES:
        text = (ROOT / ".githooks" / name).read_text(encoding="utf-8")
        if name != "guard-lib.sh":
            assert text.startswith("#!/bin/sh\n"), name
            assert os.access(ROOT / ".githooks" / name, os.X_OK), name
        for bashism in ("[[", "function ", "local ", "$'", "<<<", "pipefail"):
            assert bashism not in text, (name, bashism)
        for sh in ("sh", "dash"):
            exe = shutil.which(sh)
            if exe:
                done = subprocess.run([exe, "-n", str(ROOT / ".githooks" / name)],
                                      capture_output=True, text=True, timeout=30)
                assert done.returncode == 0, (name, sh, done.stderr)
    lib = (ROOT / ".githooks" / "guard-lib.sh").read_text(encoding="utf-8")
    block = lib.split("cat <<'EOF'\n", 1)[1].split("\nEOF\n", 1)[0]
    in_hook = dict(line.split("\t", 1) for line in block.splitlines())
    as_posix = {k: v.replace("(?:", "(") for k, v in secret_store.KEY_PATTERNS.items()}
    assert in_hook == as_posix
    assert "--no-textconv" in lib + (ROOT / ".githooks" / "pre-commit").read_text()
    assert "GIT_LITERAL_PATHSPECS=1" in lib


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


# --------------------------------------------------------------------------- fix round
def test_the_harness_token_lives_in_the_config_directory():
    """Security S6: the harness token is a credential; it lives beside the store."""
    assert harness.token_path() == Path(config.CONFIG_DIR) / harness.TOKEN_FILENAME


def test_an_unconfirmed_relaxation_answers_409_and_writes_nothing(api):
    """Security S3: the server, not only the UI, asks for the confirmation."""
    before = config.SETTINGS
    mtime = config.SETTINGS_FILE.exists() and config.SETTINGS_FILE.stat().st_mtime_ns
    r = api.post("/api/settings", json={"safety_mode": "autonomous", "analyst_name": "x",
                                        "persist": True})
    assert r.status_code == 409
    body = r.json()
    assert body["error"]["code"] == "relaxation_unconfirmed"
    assert "confirm_relaxation" in body["error"]["message"]
    assert body["relaxed"] == ["safety_mode"]
    assert config.SETTINGS is before, "an unconfirmed relaxation changed the running settings"
    assert (config.SETTINGS_FILE.exists() and config.SETTINGS_FILE.stat().st_mtime_ns) == mtime
    entry = audit.read(limit=5, action="settings.write")[0]
    assert entry["outcome"] == "unconfirmed" and entry["detail"]["relaxed"] == ["safety_mode"]
    r = api.post("/api/settings", json={"safety_mode": "autonomous", "analyst_name": "x",
                                        "confirm_relaxation": True})
    assert r.status_code == 200, r.text
    assert config.SETTINGS.safety_mode == "autonomous" and config.SETTINGS.analyst_name == "x"
    # A tightening needs no confirmation.
    assert api.post("/api/settings", json={"safety_mode": "safe"}).status_code == 200
    # `confirm_relaxation` is a request flag, never a setting.
    assert "confirm_relaxation" not in config.current_settings()


def test_the_unmanifested_risk_floor_only_tightens_through_the_api(api):
    config.SETTINGS = config.SETTINGS.model_copy(update={"unmanifested_risk_floor": "network"})
    config._export()
    r = api.post("/api/settings", json={"unmanifested_risk_floor": "safe_read",
                                        "confirm_relaxation": True})
    assert r.status_code == 422
    assert r.json()["detail"] == ["unmanifested_risk_floor: can only be tightened through the "
                                  "API; use retrace config set"]
    assert config.SETTINGS.unmanifested_risk_floor == "network"
    r = api.post("/api/settings", json={"unmanifested_risk_floor": "write_or_patch"})
    assert r.status_code == 200, r.text
    assert config.SETTINGS.unmanifested_risk_floor == "write_or_patch"


@pytest.mark.parametrize("field,value,than,relaxes", [
    ("finding_authority", "llm", "deterministic", True),
    ("finding_authority", "deterministic", "llm", False),
    ("retention_days", 90, 30, True),
    ("retention_days", 0, 30, True),
    ("retention_days", 30, 90, False),
    ("retention_days", 30, 0, False),
    ("log_level", "DEBUG", "INFO", True),
    ("log_level", "WARNING", "DEBUG", False),
    ("verbose", True, False, True),
    ("verbose", False, True, False),
    ("report_use_llm_enrichment", True, False, True),
    ("report_use_llm_enrichment", False, True, False),
    ("llm_provider", "local", "auto", False),          # auto -> local is a tightening
])
def test_the_new_relaxation_rules(field, value, than, relaxes):
    assert settings_mod.value_relaxes(field, value, than) is relaxes


def test_the_settings_answer_masks_the_local_endpoints_credentials(api):
    config.SETTINGS = config.SETTINGS.model_copy(update={
        "local_base_url": "http://user:" "pw-batch27-hidden@127.0.0.1:11434/v1"})
    config._export()
    body = api.get("/api/settings").json()
    assert "pw-batch27-hidden" not in json.dumps(body)
    assert body["local_base_url"].endswith("127.0.0.1:11434/v1")


def test_config_show_masks_urls_and_withholds_credentials(tmp_path, monkeypatch, capsys):
    from reforge import __main__ as cli

    monkeypatch.setattr(config, "SETTINGS", config.SETTINGS.model_copy(update={
        "neo4j_uri": "bolt://neo:" "pw-batch27-neo@db.lab:7687",
        "oidc_jwks_url": "https://idp:" "pw-batch27-jwks@idp.lab/jwks",
        "analyst_name": ANTHROPIC}))
    cli.cmd_config_show(type("A", (), {"json": True})())
    out = capsys.readouterr().out
    assert "pw-batch27-neo" not in out and "pw-batch27-jwks" not in out
    assert _nothing_of(ANTHROPIC, out)
    shown = json.loads(out)
    assert shown["analyst_name"] is None and "analyst_name" in shown["_withheld"]
    assert shown["neo4j_uri"].endswith("db.lab:7687")


def test_a_replaced_or_deleted_key_stays_redacted_for_the_process(api):
    from reforge import redact

    api.put("/api/secrets/local_api_key", json={"value": LOCAL})
    api.put("/api/secrets/local_api_key", json={"value": LOCAL + "-new"})
    assert LOCAL in config.REPLACED_SECRETS
    api.delete("/api/secrets/local_api_key")
    assert LOCAL + "-new" in config.REPLACED_SECRETS
    text = redact.redact(f"old {LOCAL} and newer {LOCAL}-new")
    assert LOCAL not in text


def test_the_neo4j_password_is_a_known_secret(monkeypatch):
    from reforge import redact

    monkeypatch.setattr(config, "NEO4J_PASSWORD", "neo-batch27-pass-0001")
    assert "neo-batch27-pass-0001" in redact._known_secrets()


@pytest.mark.parametrize("url,refused", [
    ("http://gpu.lab.internal:8000/v1", True),
    ("http://10.0.0.5:8000/v1", True),
    ("https://gpu.lab.internal/v1", False),
    ("http://127.0.0.1:11434/v1", False),
    ("http://localhost:11434/v1", False),
    ("http://[::1]:11434/v1", False),
])
def test_a_real_local_key_never_travels_over_plain_http_off_the_machine(api, provider, url,
                                                                       refused):
    """Security NOTE 4: the key test refuses before any request; the placeholder key is no
    secret and is tested as before."""
    config.SETTINGS = config.SETTINGS.model_copy(update={
        "operating_profile": "hybrid", "local_base_url": url,
        "local_model_hosts": ["gpu.lab.internal", "10.0.0.5"]})
    config._export()
    api.put("/api/secrets/local_api_key", json={"value": LOCAL})
    body = api.post("/api/secrets/local_api_key/test").json()
    if refused:
        assert body == {"ok": False, "detail": "refused: the key would travel unencrypted to a "
                                               "non-local host"}
        assert provider.requests == []
    else:
        assert body.get("detail") != secret_store.PLAIN_HTTP_REFUSAL
        assert not provider.requests or LOCAL not in str(provider.requests[0].url)


# --------------------------------------------------------------------------- workspace refusal
@pytest.fixture()
def confined(tmp_path, monkeypatch):
    """A config directory, a state directory and a workspace, all under a fake home folder."""
    from reforge import workspace

    home = tmp_path / "home"
    cfg, state, ws = home / "cfg", home / "state", home / "ws"
    for d in (cfg, state, ws):
        d.mkdir(parents=True)
    for d in (cfg, state, ws):
        _write(d / ".reforge_secrets.json", "{}", 0o600)
        _write(d / "settings.json", "{}", 0o600)
        _write(d / ".reforge_harness_token", "h" * 43, 0o600)
    _write(cfg / "notes.txt", "x")
    (ws / "app").mkdir()
    _write(ws / "app" / "settings.json", "{}")                 # a client application's own
    _write(home / "sample.bin", "MZ")
    monkeypatch.setattr(config, "CONFIG_DIR", cfg)
    monkeypatch.setattr(config, "STATE_ROOT", state)
    monkeypatch.setattr(config, "WORKSPACE_DIR", ws)
    monkeypatch.setenv("HOME", str(home))
    return workspace, home, cfg, state, ws


def _refused(workspace, path, ws) -> bool:
    assert Path(workspace.workspace_dir()).resolve() == Path(ws).resolve()
    try:
        workspace.safe_resolve(str(path))
    except workspace.UnsafePathError:
        return True
    return False


@pytest.mark.parametrize("mode", ["external_roots", "allow_outside_workspace", "plain"])
def test_the_store_and_settings_are_refused_whatever_opens_the_workspace(confined, monkeypatch,
                                                                         mode):
    """Code review M3, security S4: `external_roots: ["~"]` or `allow_outside_workspace` never
    reach ReTrace's store, settings file or harness token."""
    workspace, home, cfg, state, ws = confined
    update = {"external_roots": ["~"]} if mode == "external_roots" else (
        {"allow_outside_workspace": True} if mode == "allow_outside_workspace" else {})
    monkeypatch.setattr(config, "SETTINGS", config.SETTINGS.model_copy(update=update))
    monkeypatch.setattr(config, "EXTERNAL_ROOTS", update.get("external_roots", []))
    monkeypatch.setattr(config, "ALLOW_OUTSIDE_WORKSPACE",
                        update.get("allow_outside_workspace", False))
    for folder in (cfg, state):
        assert _refused(workspace, folder / ".reforge_secrets.json", ws), (mode, folder)
        assert _refused(workspace, folder / "settings.json", ws), (mode, folder)
        assert _refused(workspace, folder / ".reforge_harness_token", ws), (mode, folder)
    assert _refused(workspace, cfg / "notes.txt", ws), mode
    assert _refused(workspace, cfg / ".reforge_secrets.json.lock", ws), mode
    # By name in the workspace too; a client application's own settings.json is analysable.
    assert _refused(workspace, ws / ".reforge_secrets.json", ws)
    assert _refused(workspace, ws / ".reforge_harness_token", ws)
    assert not _refused(workspace, ws / "app" / "settings.json", ws)
    # The mode is really open: an ordinary file in the home folder is analysable.
    assert _refused(workspace, home / "sample.bin", ws) is (mode == "plain")


def test_a_config_directory_inside_the_workspace_still_guards_its_files(confined, monkeypatch):
    workspace, home, _cfg, state, ws = confined
    inner = ws / "retrace-config"
    inner.mkdir()
    _write(inner / "settings.json", "{}", 0o600)
    _write(inner / ".reforge_secrets.json", "{}", 0o600)
    monkeypatch.setattr(config, "CONFIG_DIR", inner)
    assert _refused(workspace, inner / "settings.json", ws)
    assert _refused(workspace, inner / ".reforge_secrets.json", ws)
    assert _refused(workspace, Path("retrace-config") / "settings.json", ws)     # relative


# --------------------------------------------------------------------------- release build
def test_the_release_build_refuses_configuration_and_temporary_files(tmp_path):
    import importlib.util
    import zipfile

    spec = importlib.util.spec_from_file_location("build_release_b27",
                                                  ROOT / "scripts" / "build_release.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    bad = ["settings.json", "x/mcp.servers.json", "x/.settings.ab12cd.tmp",
           "x/.settings.json.0a1b2c3d.move", ".reforge_secrets.json.0a1b2c3d.move"]
    archive = tmp_path / "retrace-0.0.0.tar.gz"
    archive = tmp_path / "pkg.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        for name in [*bad, "reforge/mcp.servers.default.json", "reforge/settings.py"]:
            zf.writestr(name, "{}")
    problems = "\n".join(module.inspect(archive))
    for name in bad:
        assert f"forbidden file {name}" in problems, name
    assert "mcp.servers.default.json" not in problems and "reforge/settings.py" not in problems


# --------------------------------------------------------------------------- commit guard
def _secret(kind: str) -> str:
    return {"anthropic": "sk-" "ant-" "api03-abcdefghijklmnop",
            "svcacct": "sk-" "svcacct-" + "Ab1_" * 11,
            "hf": "hf" "_" + "aB3d" * 9}[kind]


@needs_git
@pytest.mark.parametrize("name", ["projects/p1/state.json", "sessions/s.json", "jobs/j.json",
                                  "workspace/app.bin", "uploads/u.bin", "audit/a.jsonl",
                                  "library/skill.md", "mcp.servers.json",
                                  "sub/servers_state.json"])
def test_the_guard_refuses_retrace_state_folders_and_catalogues(repo, name):
    path, git = repo
    target = path / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("{}\n")
    git("add", "-f", name)
    done = git("commit", "-q", "-m", "bad", check=False)
    assert done.returncode != 0 and f"{name}:" in done.stderr, done.stderr


@needs_git
def test_the_guard_does_not_refuse_a_nested_folder_with_a_state_name(repo):
    path, git = repo
    (path / "docs" / "projects").mkdir(parents=True)
    (path / "docs" / "projects" / "readme.md").write_text("fine\n")
    git("add", "docs")
    assert git("commit", "-q", "-m", "ok", check=False).returncode == 0


@needs_git
@pytest.mark.parametrize("kind,label", [("svcacct", "OpenAI project or service key"),
                                        ("hf", "Hugging Face token")])
def test_the_guard_knows_the_new_key_shapes(repo, kind, label):
    path, git = repo
    (path / "code.py").write_text(f"k = '{_secret(kind)}'\n")
    git("add", "code.py")
    done = git("commit", "-q", "-m", "bad", check=False)
    assert done.returncode != 0
    assert f"looks like a credential ({label}), line(s): 1" in done.stderr
    assert _secret(kind) not in done.stderr


@needs_git
def test_a_content_line_starting_with_plus_plus_is_scanned(repo):
    """An added line `++ x` shows as `+++ x` in the diff: content, not a header, after `@@`."""
    path, git = repo
    (path / "notes.txt").write_text(f"a\n++ {_secret('anthropic')}\n")
    git("add", "notes.txt")
    done = git("commit", "-q", "-m", "bad", check=False)
    assert done.returncode != 0
    assert "notes.txt: looks like a credential (Anthropic key), line(s): 2" in done.stderr


@needs_git
def test_a_textconv_driver_cannot_hide_staged_content(repo):
    path, git = repo
    (path / ".gitattributes").write_text("*.py diff=hide\n")
    git("config", "diff.hide.textconv", "sh -c ':'")     # the temporary repository only
    git("add", ".gitattributes")
    git("commit", "-q", "-m", "attrs")
    (path / "code.py").write_text(f"k = '{_secret('anthropic')}'\n")
    git("add", "code.py")
    done = git("commit", "-q", "-m", "bad", check=False)
    assert done.returncode != 0 and "code.py: looks like a credential" in done.stderr


@needs_git
@pytest.mark.parametrize("name", ["[ab].py", ":(glob)nomatch.py", "*.py"])
def test_a_file_name_is_never_read_as_a_pathspec(repo, name):
    path, git = repo
    (path / "a.py").write_text("clean = 1\n")
    (path / name).write_text(f"x = 1\nk = '{_secret('anthropic')}'\n")
    git("add", "--", "a.py")
    git("--literal-pathspecs", "add", "--", name)
    done = git("commit", "-q", "-m", "bad", check=False)
    assert done.returncode != 0
    assert f"{name}: looks like a credential (Anthropic key), line(s): 2" in done.stderr


@needs_git
def test_a_merge_commit_is_checked_like_a_commit(repo):
    path, git = repo
    base = git("rev-parse", "--abbrev-ref", "HEAD").stdout.strip()
    git("checkout", "-q", "-b", "side")
    (path / "side.py").write_text(f"k = '{_secret('anthropic')}'\n")
    git("add", "side.py")
    git("commit", "-q", "--no-verify", "-m", "side")
    git("checkout", "-q", base)
    (path / "main.py").write_text("ok = 1\n")
    git("add", "main.py")
    git("commit", "-q", "-m", "main")
    done = git("merge", "--no-ff", "--no-edit", "side", check=False)
    assert done.returncode != 0
    assert "side.py: looks like a credential (Anthropic key)" in done.stderr


@needs_git
def test_a_push_checks_every_outgoing_commit(repo, tmp_path):
    """A key added in one commit and removed in the next is still refused: history leaves."""
    path, git = repo
    remote = tmp_path / "remote.git"
    subprocess.run(["git", "init", "-q", "--bare", str(remote)], env=git.env, check=True,
                   capture_output=True, timeout=60)
    git("remote", "add", "origin", str(remote))
    branch = git("rev-parse", "--abbrev-ref", "HEAD").stdout.strip()
    assert git("push", "-q", "origin", branch, check=False).returncode == 0   # clean: passes
    (path / "k.py").write_text(f"k = '{_secret('hf')}'\n")
    git("add", "k.py")
    git("commit", "-q", "--no-verify", "-m", "add")
    (path / "k.py").write_text("k = None\n")
    git("add", "k.py")
    git("commit", "-q", "-m", "remove")
    done = git("push", "-q", "origin", branch, check=False)
    assert done.returncode != 0
    assert "ReTrace commit guard: this push was refused" in done.stderr
    assert "k.py: looks like a credential (Hugging Face token)" in done.stderr
    assert _secret("hf") not in done.stderr
    git("reset", "-q", "--hard", "HEAD~2")
    (path / "projects").mkdir()
    (path / "projects" / "p.json").write_text("{}\n")
    git("add", "-f", "projects/p.json")
    git("commit", "-q", "--no-verify", "-m", "state")
    done = git("push", "-q", "origin", branch, check=False)
    assert done.returncode != 0 and "projects/p.json: ReTrace state" in done.stderr
    git("reset", "-q", "--hard", "HEAD~1")
    git("checkout", "-q", "-b", "fresh")
    (path / "fine.py").write_text("ok = 2\n")
    git("add", "fine.py")
    git("commit", "-q", "-m", "fine")
    assert git("push", "-q", "origin", "fresh", check=False).returncode == 0   # a new branch


@needs_git
def test_the_installer_warns_about_hooks_git_will_stop_running(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(home),
           "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": str(home / "gitconfig")}
    path = tmp_path / "r"
    path.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=path, env=env, check=True, timeout=60)
    (path / ".githooks").mkdir()
    (path / "scripts").mkdir()
    for hook in _HOOK_FILES:
        shutil.copy2(ROOT / ".githooks" / hook, path / ".githooks" / hook)
    shutil.copy2(ROOT / "scripts" / "install_git_hooks.sh", path / "scripts")
    run = lambda: subprocess.run(["sh", "scripts/install_git_hooks.sh"], cwd=path, env=env,  # noqa: E731
                                 capture_output=True, text=True, timeout=60)
    first = run()
    assert first.returncode == 0 and "warning" not in first.stderr     # only *.sample hooks
    own = path / ".git" / "hooks" / "post-checkout"
    own.write_text("#!/bin/sh\n")
    second = run()
    assert second.returncode == 0
    assert "warning" in second.stderr and "post-checkout" in second.stderr
