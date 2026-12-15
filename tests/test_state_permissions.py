"""Owner-only state, the state folder's default, and the code-folder check (batch 20, fixes 2-3).

The state folder holds a client's engagement: the project database and its WAL and backups, the
audit trail, the job, project and session records. Created under the process umask (022) all of
it was readable by every account on the machine. And STATE_ROOT defaulted to the code root,
which for an installed wheel is site-packages.
"""
from __future__ import annotations

import logging
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from reforge import config, state_perms

ROOT = Path(__file__).resolve().parent.parent
posix_only = pytest.mark.skipif(os.name != "posix" or not hasattr(os, "getuid"),
                                reason="POSIX modes")


def _mode(path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


@pytest.fixture()
def loose_umask():
    old = os.umask(0o022)
    yield
    os.umask(old)


@pytest.fixture()
def state(tmp_path, monkeypatch, loose_umask):
    root = tmp_path / "state"
    monkeypatch.setattr(config, "STATE_ROOT", root)
    monkeypatch.setattr(config, "PROJECTS_DIR", root / "projects")
    monkeypatch.setattr(config, "PROJECTS_DB", root / "reforge.db")
    monkeypatch.setattr(config, "JOBS_DIR", root / "jobs")
    monkeypatch.setattr(config, "WORKSPACE_DIR", root / "workspace")
    state_perms.private_dir(root / "projects")
    return root


# --------------------------------------------------------------------------- new state
@posix_only
def test_a_fresh_state_folder_is_owner_only_whatever_the_umask(tmp_path):
    """Imported in a clean interpreter under umask 022: every folder config creates is 0700."""
    target = tmp_path / "deep" / "state"
    env = {**os.environ, "REFORGE_STATE_DIR": str(target), "PYTHONPATH": str(ROOT)}
    code = ("import os; os.umask(0o022)\n"
            "from reforge import config\n"
            "print(config.STATE_ROOT)")
    out = subprocess.run([sys.executable, "-c", code], env=env, cwd=str(ROOT),
                         capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr[-2000:]
    assert Path(out.stdout.strip().splitlines()[-1]) == target.resolve()
    for sub in ("", "sessions", "projects", "jobs", "workspace"):
        assert _mode(target / sub) == 0o700, sub
    assert _mode(tmp_path / "deep") == 0o700          # a missing parent it created, too


@posix_only
def test_the_database_its_wal_and_shm_are_0600(state):
    from reforge import db

    db._PRIVATE_DONE.clear()
    db.init()
    db.save_project({"id": "a1b2c3d4e5f6", "name": "x", "created": 1, "updated": 1})
    with db._LOCK, db._connect() as con:
        con.execute("SELECT 1").fetchone()
        for name in ("reforge.db", "reforge.db-wal", "reforge.db-shm"):
            if (state / name).exists():
                assert _mode(state / name) == 0o600, name
    assert _mode(state / "reforge.db") == 0o600


@posix_only
def test_an_existing_loose_database_is_narrowed_when_opened(state):
    from reforge import db

    state.mkdir(parents=True, exist_ok=True)
    import sqlite3

    sqlite3.connect(str(state / "reforge.db")).close()
    os.chmod(state / "reforge.db", 0o644)
    db._PRIVATE_DONE.clear()
    db.init()
    assert _mode(state / "reforge.db") == 0o600


@posix_only
def test_a_migration_backup_is_0600(state):
    import sqlite3

    from reforge import migrations

    state.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(state / "reforge.db"))
    con.execute("CREATE TABLE t (x)")
    con.commit()
    con.close()
    copy = migrations.backup(state / "reforge.db")
    assert copy is not None and _mode(copy) == 0o600


@posix_only
def test_the_audit_trail_is_0700_and_0600(state):
    from reforge import audit

    audit.record("test.event")
    assert _mode(state / "audit") == 0o700
    assert _mode(state / "audit" / "audit.jsonl") == 0o600
    os.chmod(state / "audit" / "audit.jsonl", 0o644)        # an earlier version's file
    audit.record("test.event")
    assert _mode(state / "audit" / "audit.jsonl") == 0o600
    assert audit.verify()["ok"] is True


@posix_only
def test_project_and_job_records_are_0600(state):
    from reforge.job_manager import JobManager
    from reforge.session import Session

    s = Session(name="perm")
    s.persist()
    assert _mode(state / "projects" / f"{s.id}.json") == 0o600
    jm = JobManager()
    jm.set_persist_dir(str(state / "jobs"))
    assert _mode(state / "jobs") == 0o700
    job = jm.submit("no-such-kind", {"session_id": s.id})
    jm._save(job)
    assert _mode(state / "jobs" / f"{job.id}.json") == 0o600


@posix_only
def test_write_private_text_and_append_are_0600_whatever_the_umask(tmp_path, loose_umask):
    state_perms.write_private_text(tmp_path / "a.json", "{}")
    assert _mode(tmp_path / "a.json") == 0o600
    with state_perms.open_private_append(tmp_path / "b.jsonl") as fh:
        fh.write("x\n")
    assert _mode(tmp_path / "b.jsonl") == 0o600


# --------------------------------------------------------------------------- existing installs
def _loose_state(tmp_path):
    root = tmp_path / "state"
    for d in ("projects", "jobs/workspaces/j1", "sessions", "audit", "workspace/sample"):
        (root / d).mkdir(parents=True)
    files = ["reforge.db", "reforge.db-wal", "reforge.db-shm", "reforge.db.backup-20250101",
             "projects/abc.json", "jobs/j.json", "jobs/workspaces/j1/out.txt", "sessions/s.json",
             "audit/audit.jsonl", "settings.json", "servers_state.json"]
    for f in files:
        (root / f).write_text("x")
        os.chmod(root / f, 0o644)
    (root / "workspace" / "sample" / "target.exe").write_text("MZ")
    os.chmod(root / "workspace" / "sample" / "target.exe", 0o755)
    (root / "notes.txt").write_text("the analyst's own")
    os.chmod(root / "notes.txt", 0o644)
    dirs = ("", "projects", "jobs", "jobs/workspaces", "jobs/workspaces/j1", "sessions", "audit",
            "workspace", "workspace/sample")
    for d in dirs:
        os.chmod(root / d, 0o755)
    return root, files


@posix_only
def test_existing_state_is_narrowed_once_only_for_retrace_entries(tmp_path, caplog, loose_umask):
    root, files = _loose_state(tmp_path)
    outside = tmp_path / "outside.txt"
    outside.write_text("not ours")
    os.chmod(outside, 0o644)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    os.chmod(elsewhere, 0o755)
    (elsewhere / "f.txt").write_text("x")
    os.chmod(elsewhere / "f.txt", 0o644)
    (root / "projects" / "link.json").symlink_to(outside)
    (root / "projects" / "linkdir").symlink_to(elsewhere)          # a folder link: not walked
    (root / "cache").symlink_to(elsewhere)                          # an owned NAME that is a link

    with caplog.at_level(logging.WARNING, logger="reforge.state"):
        changed = state_perms.tighten_state(root, code_root=tmp_path / "code",
                                            workspace_default=True)
    assert changed["files"] == len(files)
    for f in files:
        assert _mode(root / f) == 0o600, f
    for d in ("", "projects", "jobs", "jobs/workspaces", "jobs/workspaces/j1", "sessions",
              "audit", "workspace"):
        assert _mode(root / d) == 0o700, d
    assert _mode(root / "notes.txt") == 0o644, "not a ReTrace entry"
    assert _mode(root / "workspace" / "sample") == 0o755, "inside the workspace: untouched"
    assert _mode(root / "workspace" / "sample" / "target.exe") == 0o755, "samples untouched"
    assert _mode(outside) == 0o644, "a link is never followed"
    assert _mode(elsewhere) == 0o755 and _mode(elsewhere / "f.txt") == 0o644
    assert sum("narrowed" in r.getMessage() for r in caplog.records) == 1

    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="reforge.state"):
        assert state_perms.tighten_state(root) == {"dirs": 0, "files": 0}
    assert not caplog.records, "nothing to narrow: nothing logged"


@posix_only
def test_an_operator_chosen_workspace_is_left_alone(tmp_path, loose_umask):
    root, _files = _loose_state(tmp_path)
    state_perms.tighten_state(root, workspace_default=False)
    assert _mode(root / "workspace") == 0o755


@posix_only
def test_a_folder_that_is_not_evidently_retraces_is_never_narrowed(tmp_path, monkeypatch,
                                                                   loose_umask):
    """REFORGE_STATE_DIR pointed at a folder of the analyst's own (no marker, no reforge.db):
    their `projects/` and `cache/` are not ReTrace's to change. Nor is the home folder, even
    with a database in it."""
    root, _files = _loose_state(tmp_path)
    (root / "reforge.db").unlink()
    assert not state_perms.is_retrace_state(root)
    assert state_perms.tighten_state(root) == {"dirs": 0, "files": 0}
    assert _mode(root / "projects" / "abc.json") == 0o644 and _mode(root / "projects") == 0o755

    state_perms.write_marker(root)                       # a folder ReTrace created
    assert state_perms.is_retrace_state(root)
    assert _mode(root / ".retrace-state") == 0o600
    assert state_perms.tighten_state(root)["files"] > 0

    home, _ = _loose_state(tmp_path / "home")
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    assert not state_perms.is_retrace_state(home), "reforge.db or not, never the home folder"
    assert not state_perms.is_retrace_state(home.parent)
    assert _mode(home / "projects") == 0o755


@posix_only
def test_a_fresh_state_folder_is_marked_and_an_existing_one_is_not(tmp_path):
    for target, marked in ((tmp_path / "new", True), (tmp_path, False)):
        env = {**os.environ, "REFORGE_STATE_DIR": str(target), "PYTHONPATH": str(ROOT)}
        out = subprocess.run([sys.executable, "-c", "from reforge import config"], env=env,
                             cwd=str(ROOT), capture_output=True, text=True, timeout=120)
        assert out.returncode == 0, out.stderr[-2000:]
        assert (target / ".retrace-state").exists() is marked


@posix_only
def test_a_source_checkout_used_as_the_state_folder_is_not_narrowed(tmp_path, loose_umask):
    root = tmp_path / "checkout"
    (root / "projects").mkdir(parents=True)
    (root / "reforge.db").write_text("")
    os.chmod(root, 0o755)
    state_perms.tighten_state(root, code_root=root)
    assert _mode(root) == 0o755
    assert _mode(root / "projects") == 0o700


# --------------------------------------------------------------------------- code folders
@pytest.fixture()
def unprotected(monkeypatch):
    """pytest's temporary folders sit under a 0700 folder, which would protect everything in
    them (`_protected_by_ancestor`); these tests judge the tree itself."""
    monkeypatch.setattr(state_perms, "_protected_by_ancestor", lambda directory, me: "")


@posix_only
def test_a_code_folder_others_can_write_is_named(tmp_path, unprotected):
    good = tmp_path / "good" / "reforge"
    bad = tmp_path / "bad" / "reforge"
    for d in (good, bad):
        d.mkdir(parents=True)
        os.chmod(d.parent, 0o755)
    os.chmod(tmp_path, 0o755)
    os.chmod(good, 0o755)
    os.chmod(bad, 0o777)
    assert state_perms.code_dir_problems([good]) == []
    problems = state_perms.code_dir_problems([good, bad, tmp_path / "missing"])
    assert len(problems) == 1 and str(bad) in problems[0]
    os.chmod(bad, 0o755)


@posix_only
@pytest.mark.parametrize("what", ["subfolder", "file"])
def test_a_writable_entry_deep_in_the_tree_is_found(tmp_path, unprotected, what):
    """Review: a 0755 top folder with `engine/` at 0777, or an `__init__.py` at 0666, passed."""
    top = tmp_path / "reforge"
    (top / "engine").mkdir(parents=True)
    (top / "engine" / "__init__.py").write_text("")
    os.chmod(tmp_path, 0o755)
    os.chmod(top, 0o755)
    os.chmod(top / "engine", 0o755)
    os.chmod(top / "engine" / "__init__.py", 0o644)
    assert state_perms.code_dir_problems([top]) == []
    target = top / "engine" if what == "subfolder" else top / "engine" / "__init__.py"
    os.chmod(target, 0o777 if what == "subfolder" else 0o666)
    problems = state_perms.code_dir_problems([top])
    assert len(problems) == 1 and str(target) in problems[0]
    os.chmod(target, 0o755)


@posix_only
def test_a_writable_tree_under_a_folder_closed_to_others_is_not_reported(tmp_path):
    """Under a 0700 folder (an analyst's ~/Downloads) nobody else can reach the tree."""
    guard = tmp_path / "private"
    top = guard / "reforge"
    top.mkdir(parents=True)
    os.chmod(top, 0o777)
    os.chmod(guard, 0o700)
    me = os.getuid()
    assert state_perms._protected_by_ancestor(top, me) != ""
    assert state_perms.code_dir_problems([top]) == []
    os.chmod(guard, 0o755)
    if state_perms._protected_by_ancestor(top, me) == "":
        assert len(state_perms.code_dir_problems([top])) == 1
    os.chmod(top, 0o755)


@posix_only
def test_a_writable_code_folder_refuses_the_team_profile_and_warns_a_workstation(
        tmp_path, monkeypatch, caplog, unprotected):
    from reforge import server

    bad = tmp_path / "reforge"
    bad.mkdir()
    os.chmod(tmp_path, 0o755)
    os.chmod(bad, 0o777)
    monkeypatch.setattr(server, "_code_dirs", lambda: [bad])
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path / "state")
    monkeypatch.setattr(config, "DEPLOYMENT_PROFILE", "team")
    with pytest.raises(SystemExit):
        server._state_and_code_permissions()
    monkeypatch.setattr(config, "DEPLOYMENT_PROFILE", "workstation")
    with caplog.at_level(logging.WARNING, logger="reforge"):
        server._state_and_code_permissions()
    assert any("SECURITY" in r.getMessage() and str(bad) in r.getMessage()
               for r in caplog.records)
    os.chmod(bad, 0o755)


def test_the_shipped_code_folders_pass():
    from reforge import server

    assert state_perms.code_dir_problems(server._code_dirs()) == []


# --------------------------------------------------------------------------- legacy state
def test_state_left_beside_an_installed_package_is_reported_not_moved(tmp_path, monkeypatch,
                                                                      caplog):
    from reforge import server, state_root

    site = tmp_path / "site-packages"
    (site / "reforge").mkdir(parents=True)
    (site / "projects").mkdir()
    (site / "reforge.db").write_text("x")
    (site / ".reforge_secrets.json").write_text("{}")
    new_state = tmp_path / "user-data"
    new_state.mkdir()
    assert [p.name for p in state_root.legacy_state_at(site, new_state)] == [
        "reforge.db", "projects", ".reforge_secrets.json"]
    assert state_root.legacy_state_at(site, site) == []

    monkeypatch.delenv("REFORGE_STATE_DIR", raising=False)
    monkeypatch.setattr(config, "ROOT", site)
    monkeypatch.setattr(config, "STATE_ROOT", new_state)
    monkeypatch.setattr(server, "_code_dirs", lambda: [])
    with caplog.at_level(logging.WARNING, logger="reforge"):
        server._state_and_code_permissions()
    lines = [r.getMessage() for r in caplog.records if "STATE NOT IN USE" in r.getMessage()]
    assert len(lines) == 1 and str(site) in lines[0] and str(new_state) in lines[0]
    assert "REFORGE_STATE_DIR" in lines[0]
    assert (site / "reforge.db").exists() and not (new_state / "reforge.db").exists()


def test_the_harness_server_shares_the_state_folder_rule(monkeypatch, tmp_path):
    """servers/retrace_mcp.py finds the harness token where ReTrace keeps it: for an installed
    package, the per-user data folder, not beside the package."""
    import importlib.util

    from reforge import state_root

    spec = importlib.util.spec_from_file_location("_rmcp_probe", ROOT / "servers" /
                                                  "retrace_mcp.py")
    bridge = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, bridge)
    spec.loader.exec_module(bridge)
    monkeypatch.delenv(bridge.TOKEN_FILE_ENV, raising=False)
    monkeypatch.delenv("REFORGE_STATE_DIR", raising=False)
    monkeypatch.setattr(state_root, "is_source_checkout", lambda root: False)
    monkeypatch.setattr(state_root, "user_data_dir", lambda: tmp_path / "ReTrace")
    assert bridge._token_file() == os.path.join(os.path.realpath(tmp_path / "ReTrace"),
                                                bridge.HARNESS_TOKEN_FILENAME)


# --------------------------------------------------------------------------- the default folder
def test_state_root_default_env_then_checkout_then_per_user_folder(tmp_path, monkeypatch):
    checkout = tmp_path / "checkout"
    (checkout / "reforge").mkdir(parents=True)
    (checkout / "reforge" / "__init__.py").write_text("")
    (checkout / "pyproject.toml").write_text("[project]\n")
    wheel = tmp_path / "site-packages"
    (wheel / "reforge").mkdir(parents=True)
    (wheel / "reforge" / "__init__.py").write_text("")

    env_dir = tmp_path / "chosen"
    assert config._default_state_root(str(env_dir), checkout) == env_dir.resolve()
    assert config._default_state_root(None, checkout) == checkout
    assert config._default_state_root("", checkout) == checkout
    assert config._default_state_root(None, wheel) == config._user_data_dir()
    assert config._user_data_dir() != wheel


@pytest.mark.parametrize("platform, env, expected", [
    ("darwin", {}, "HOME/Library/Application Support/ReTrace"),
    ("linux", {}, "HOME/.local/share/retrace"),
    ("linux", {"XDG_DATA_HOME": "/xdg"}, "/xdg/retrace"),
    ("linux", {"XDG_DATA_HOME": "relative"}, "HOME/.local/share/retrace"),
    ("win32", {"LOCALAPPDATA": "/lad"}, "/lad/ReTrace"),
    ("win32", {}, "HOME/AppData/Local/ReTrace"),
])
def test_the_per_user_data_folder(monkeypatch, tmp_path, platform, env, expected):
    monkeypatch.setattr(sys, "platform", platform)
    monkeypatch.delenv("XDG_DATA_HOME", raising=False)
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
    got = config._user_data_dir()
    assert got.as_posix() == expected.replace("HOME", tmp_path.as_posix())


def test_this_checkout_keeps_its_state_beside_the_code():
    """An existing source checkout keeps its data where it is (no REFORGE_STATE_DIR)."""
    assert config._is_source_checkout(ROOT)
    assert config._default_state_root(None, ROOT) == ROOT

