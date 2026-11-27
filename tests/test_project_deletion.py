"""Deleting a project deletes its files; download filenames are safe header values (W1-12).

At contract end an NDA usually requires the client's binary and raw evidence to be gone. Deleting a
project used to remove its database row and JSON mirror only, and leave `workspace/<pid>/`
(uploads, evidence over 2000 characters, exports, Evidence Graph files) on disk indefinitely.
"""
from __future__ import annotations

import logging
import os
import time

import pytest

from reforge import config, db, redact, workspace
from reforge.server import app, attachment_header


@pytest.fixture()
def state(tmp_path, monkeypatch):
    """A private state root: database, mirrors and workspace all under tmp_path."""
    root = tmp_path / "state"
    (root / "projects").mkdir(parents=True)
    monkeypatch.setattr(config, "STATE_ROOT", root)
    monkeypatch.setattr(config, "WORKSPACE_DIR", root / "workspace")
    monkeypatch.setattr(config, "PROJECTS_DIR", root / "projects")
    monkeypatch.setattr(config, "PROJECTS_DB", root / "reforge.db")
    return root


@pytest.fixture()
def api(state):
    from fastapi.testclient import TestClient
    with TestClient(app) as c:
        c.headers.update({"X-Reforge-Token": config.AUTH_TOKEN})
        yield c


def _populate(pid: str) -> dict:
    """The files a real engagement leaves: an upload, raw evidence, an export, graph data."""
    base = workspace.project_dir(pid)
    files = {
        "artifacts/A-0001.bin": b"MZ" + b"\x90" * 200,
        "evidence/E-0001.txt": b"x" * 3000,
        "exports/report.md": b"# report",
        "graph.json": b"{}",
    }
    for rel, data in files.items():
        p = base / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    return files


def _files_naming(root, pid):
    return [str(p.relative_to(root)) for p in root.rglob("*") if pid in str(p)]


def _key_rows(pid):
    with db._LOCK, db._connect() as con:
        return con.execute("SELECT COUNT(*) FROM project_fingerprint_keys WHERE project_id = ?",
                           (pid,)).fetchone()[0]


# --------------------------------------------------------------------------- hard delete
def test_deleting_a_project_removes_its_workspace_mirror_jobs_and_key(api, state):
    from reforge import audit
    from reforge.job_manager import manager as jm

    pid = api.post("/api/projects", json={"name": "engagement"}).json()["id"]
    files = _populate(pid)
    assert redact.project_key(pid)                        # the key row exists
    job = jm.submit("no-such-kind", {"session_id": pid})
    assert (config.PROJECTS_DIR / f"{pid}.json").is_file()

    r = api.delete(f"/api/projects/{pid}")
    assert r.status_code == 200
    body = r.json()
    assert body["deleted"] is True and body["workspace_removed"] is True
    assert body["files_removed"] == len(files)
    assert body["bytes_removed"] == sum(len(v) for v in files.values())
    assert body["jobs_removed"] == 1

    # The measurement from the proposal: nothing under the state dir names the project any more.
    assert _files_naming(state, pid) == []
    assert jm.get(job.id) is None
    assert _key_rows(pid) == 0                            # ON DELETE CASCADE
    assert api.get(f"/api/projects/{pid}").status_code == 404
    entry = audit.read(limit=20, action="project.delete", project_id=pid)[0]
    assert entry["detail"]["files_removed"] == len(files)
    assert entry["detail"]["bytes_removed"] == body["bytes_removed"]


def test_a_busy_project_is_not_deleted_under_a_running_turn(api):
    from reforge.server import store

    pid = api.post("/api/projects", json={"name": "busy"}).json()["id"]
    _populate(pid)
    store.get(pid).busy = True
    try:
        r = api.delete(f"/api/projects/{pid}")
        assert r.status_code == 409 and r.json()["error"]["code"] == "project_busy"
        assert workspace.project_dir(pid).is_dir()
    finally:
        store.get(pid).busy = False
    assert api.delete(f"/api/projects/{pid}").status_code == 200


def test_deleting_an_unknown_id_removes_no_directory(state):
    """Only a project that existed has its directory removed: `samples/` is not a project."""
    from reforge.session import SessionStore

    keep = workspace.workspace_dir() / "samples" / "a.bin"
    keep.parent.mkdir(parents=True)
    keep.write_bytes(b"keep")
    assert SessionStore().delete_with_report("samples") == {"deleted": False}
    assert keep.is_file()


# --------------------------------------------------------------------------- confinement
def test_a_symlink_inside_the_workspace_is_removed_not_followed(state, tmp_path):
    outside = tmp_path / "outside"
    (outside / "dir").mkdir(parents=True)
    (outside / "secret.txt").write_text("not the project's")
    (outside / "dir" / "inner.txt").write_text("not the project's either")
    base = workspace.project_dir("p1")
    (base / "artifacts").mkdir()
    os.symlink(outside / "secret.txt", base / "artifacts" / "link-to-file")
    os.symlink(outside / "dir", base / "artifacts" / "link-to-dir")

    out = workspace.remove_project_dir("p1")
    assert out["removed"] is True and not base.exists()
    assert (outside / "secret.txt").read_text() == "not the project's"
    assert (outside / "dir" / "inner.txt").is_file()
    assert out["bytes_removed"] == 0                      # links are not counted as their targets


def test_a_project_directory_that_is_itself_a_symlink_is_unlinked_only(state, tmp_path):
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    (outside / "keep.bin").write_bytes(b"keep")
    workspace.workspace_dir()
    os.symlink(outside, workspace.workspace_dir() / "p2")

    out = workspace.remove_project_dir("p2")
    assert out["removed"] is True
    assert not os.path.lexists(workspace.workspace_dir() / "p2")
    assert (outside / "keep.bin").read_bytes() == b"keep"


@pytest.mark.parametrize("bad", ["", ".", "..", "../state", "a/b", "a b", ".hidden"])
def test_an_id_that_is_not_its_own_safe_directory_name_removes_nothing(state, bad):
    victim = workspace.workspace_dir() / "a_b" / "x.bin"      # what "a b" would sanitise to
    victim.parent.mkdir(parents=True)
    victim.write_bytes(b"x")
    out = workspace.remove_project_dir(bad)
    assert out["removed"] is False and out["error"]
    assert victim.is_file()
    assert config.STATE_ROOT.is_dir()


# --------------------------------------------------------------------------- soft delete, restore, purge
def test_soft_delete_keeps_the_files_for_restore_and_purge_removes_them(api, state):
    from reforge.server import store

    pid = api.post("/api/projects", json={"name": "retained"}).json()["id"]
    files = _populate(pid)
    assert redact.project_key(pid)
    long_ago = time.time() - 400 * 86400
    with db._LOCK, db._connect() as con:
        con.execute("UPDATE projects SET updated = ? WHERE id = ?", (long_ago, pid))

    swept = db.sweep_expired(retention_days=30, now=long_ago + 31 * 86400)
    assert pid in swept["ids"]
    assert all((workspace.project_dir(pid) / rel).is_file() for rel in files)   # kept
    assert db.restore_project(pid) is True
    assert all((workspace.project_dir(pid) / rel).is_file() for rel in files)   # still there

    db.sweep_expired(retention_days=30, now=long_ago + 31 * 86400)             # hidden again
    assert db.purge_expired(grace_days=30, confirm=False)["would_purge"] >= 1
    assert workspace.project_dir(pid).is_dir()                                  # dry run: untouched
    result = api.post("/api/retention/purge?grace_days=0&confirm=true").json()
    purged = {p["id"]: p for p in result["projects"]}
    assert pid in purged and purged[pid]["files_removed"] == len(files)

    assert _files_naming(state, pid) == []
    assert _key_rows(pid) == 0
    assert pid not in store._sessions
    # The mirror is gone, so a restart does not import the purged project back.
    db.migrate_json_projects(config.PROJECTS_DIR)
    assert db.load_project(pid) is None


def test_purge_warns_that_migration_backups_still_hold_purged_projects(state, caplog):
    from reforge.session import SessionStore

    s = SessionStore().create(name="old")
    with db._LOCK, db._connect() as con:
        con.execute("UPDATE projects SET deleted_at = 1 WHERE id = ?", (s.id,))
    (state / "reforge.db.backup-20000101-000000").write_bytes(b"SQLite format 3\0")
    with caplog.at_level(logging.WARNING, logger="reforge.db"):
        result = db.purge_expired(grace_days=0, confirm=True)
    assert result["purged"] >= 1 and result["backups_not_purged"] >= 1
    assert any("backup" in r.getMessage() and "rotate" in r.getMessage()
               for r in caplog.records)


# --------------------------------------------------------------------------- filenames (H7)
@pytest.mark.parametrize("stem,expected", [
    ('x"; filename*=UTF-8\'\'evil.exe', 'x___filename__UTF-8__evil.exe'),
    ("a\r\nSet-Cookie: s=1", "a__Set-Cookie__s_1"),
    ("../../etc/passwd", ".._.._etc_passwd"),
    ("Cliente Spa — v2", "Cliente_Spa___v2"),
    ("", "report"),
])
def test_attachment_filenames_are_reduced_to_a_safe_set(stem, expected):
    header = attachment_header(stem, "pdf")["Content-Disposition"]
    assert header == f'attachment; filename="{expected}.pdf"'


def test_the_report_export_filename_comes_from_the_name_sanitised(api):
    r = api.post("/api/report/export",
                 json={"markdown": "# R", "fmt": "html", "name": 'Acme "x"\r\n; a=b'})
    assert r.status_code == 200
    assert r.headers["content-disposition"] == 'attachment; filename="Acme__x_____a_b.html"'


def test_the_raw_export_filename_comes_from_the_project_name_sanitised(api):
    pid = api.post("/api/projects", json={"name": 'Acme "Q4"; x=y'}).json()["id"]
    r = api.get(f"/api/projects/{pid}/raw-export?download=1")
    assert r.status_code == 200
    assert r.headers["content-disposition"] == 'attachment; filename="reforge_Acme__Q4___x_y.md"'
    r = api.get(f"/api/projects/{pid}/raw-export?download=1&format=json")
    assert r.headers["content-disposition"] == 'attachment; filename="reforge_Acme__Q4___x_y.json"'
