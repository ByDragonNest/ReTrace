"""Deleting a project deletes its files; download filenames are safe header values (W1-12).

At contract end an NDA usually requires the client's binary and raw evidence to be gone. Deleting a
project used to remove its database row and JSON mirror only, and leave `workspace/<pid>/`
(uploads, evidence over 2000 characters, exports, Evidence Graph files) on disk indefinitely.
"""
from __future__ import annotations

import json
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
    monkeypatch.setattr(config, "JOBS_DIR", root / "jobs")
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


# --------------------------------------------------------------------------- review fixes (F2-F4)
NAME = "ContosoBank-NDA-Engagement"
SECRET = "CONTOSO_PRIVATE_SIGNING_KEY_ZZ9"


def _engagement(api, saves: int = 1):
    """A project whose name, upload, evidence and stored payload all carry client data."""
    from reforge import evidence as _ev
    from reforge.server import store

    pid = api.post("/api/projects", json={"name": NAME}).json()["id"]
    up = api.post(f"/api/projects/{pid}/artifacts",
                  files={"file": ("core.exe", b"MZ" + b"\x90" * 300 + SECRET.encode())})
    assert up.status_code == 200
    s = store.get(pid)
    for i in range(saves):                   # each save frees the previous payload's pages
        raw = (SECRET + f" v{i} decompiled body\n") * 200
        s.add_evidence(_ev.make(source="ghidra", tool_name="ghidra__decompile",
                                summary=SECRET + str(i), raw=raw), raw_full=raw)
        s.persist()
    assert list((workspace.project_dir(pid) / "evidence").glob("E-*.txt"))
    return pid


def _holding(root, needles):
    """Every file under `root` whose CONTENT (or path) holds one of `needles`."""
    hits = []
    for p in root.rglob("*"):
        if not p.is_file():
            continue
        data = p.read_bytes()
        found = [n for n in needles if n.encode() in data or n in str(p)]
        if found:
            hits.append((str(p.relative_to(root)), found))
    return hits


@pytest.mark.parametrize("history", ["current", "written before secure_delete"])
@pytest.mark.parametrize("how", ["hard delete", "retention purge"])
def test_nothing_of_a_deleted_project_is_left_in_any_file_or_the_database(
        api, state, monkeypatch, how, history):
    """F3 / N1: `strings reforge.db` recovered a deleted engagement's name and secrets. With
    `secure_delete`, a WAL checkpoint and VACUUM after both a delete and a purge, file CONTENTS
    are clean too - including on an install upgraded from code without `secure_delete`, whose
    earlier saves left old payload versions in free pages that only a VACUUM removes."""
    if history == "written before secure_delete":
        real = db._connect

        def _pre_upgrade():
            con = real()
            con.execute("PRAGMA secure_delete=OFF")
            return con

        monkeypatch.setattr(db, "_connect", _pre_upgrade)
        pid = _engagement(api, saves=12)
        monkeypatch.setattr(db, "_connect", real)                  # the upgrade
    else:
        pid = _engagement(api)
    if how == "hard delete":
        assert api.delete(f"/api/projects/{pid}").json()["deleted"] is True
    else:
        with db._LOCK, db._connect() as con:
            con.execute("UPDATE projects SET deleted_at = 1 WHERE id = ?", (pid,))
        r = api.post("/api/retention/purge?grace_days=0&confirm=true").json()
        assert [p["id"] for p in r["projects"]] == [pid]
    assert _holding(state, [NAME, SECRET]) == []
    # The pid itself survives only in the audit trail, which records that the deletion happened.
    assert [h for h in _holding(state, [pid]) if not h[0].startswith("audit/")] == []
    for f in state.glob("reforge.db*"):
        data = f.read_bytes()
        assert NAME.encode() not in data and SECRET.encode() not in data
        assert pid.encode() not in data


def test_the_audit_trail_keeps_the_id_not_the_name(api, state):
    """F4: the trail outlives the project; an engagement's name is often the client's."""
    from reforge import audit

    pid = api.post("/api/projects", json={"name": NAME}).json()["id"]
    api.delete(f"/api/projects/{pid}")
    entries = audit.read(limit=50, project_id=pid)
    assert {e["action"] for e in entries} >= {"project.create", "project.delete"}
    assert NAME not in json.dumps(entries)


def test_writes_in_flight_when_a_project_is_deleted_leave_nothing(api, state):
    """F2: an upload, evidence write or persist still holding the project recreated its
    workspace after the deletion, readable by anyone."""
    from reforge import artifacts
    from reforge.server import store

    pid = api.post("/api/projects", json={"name": "late"}).json()["id"]
    held = store.get(pid)
    assert api.delete(f"/api/projects/{pid}").json()["deleted"] is True

    with pytest.raises(artifacts.UploadRejected) as exc:
        artifacts.store_upload(pid, "late.exe", b"MZ" + b"\x90" * 200 + SECRET.encode())
    assert exc.value.status == 410
    eid = held.add_evidence({"tool_name": "t", "summary": "s"}, raw_full="y" * 5000)
    assert not any(e.get("raw_ref") for e in held.evidence if e["id"] == eid)
    held.persist()
    assert db.load_project(pid, include_deleted=True) is None
    assert not (config.PROJECTS_DIR / f"{pid}.json").exists()
    assert not (workspace.workspace_dir() / pid).exists()
    assert store.get(pid) is None


def test_an_upload_finishing_after_the_deletion_is_discarded(api, state, monkeypatch):
    """The deletion lands between the upload's streaming and its rename into place."""
    from reforge import artifacts

    pid = api.post("/api/projects", json={"name": "race"}).json()["id"]
    real = artifacts.detect_type

    def deleted_meanwhile(path, declared_name=""):
        workspace.mark_deleted(pid)
        workspace.remove_project_dir(pid)
        return real(path, declared_name=declared_name)

    monkeypatch.setattr(artifacts, "detect_type", deleted_meanwhile)
    with pytest.raises(artifacts.UploadRejected):
        artifacts.store_upload(pid, "x.exe", b"MZ" + b"\0" * 100)
    assert not (workspace.workspace_dir() / pid).exists()


def test_a_soft_deleted_project_takes_no_uploads_turns_or_jobs(api, state):
    """A retention-swept engagement is hidden until restored, cached or not."""
    pid = api.post("/api/projects", json={"name": "swept"}).json()["id"]
    f = api.post(f"/api/projects/{pid}/artifacts",
                 files={"file": ("x.exe", b"MZ" + b"\0" * 100)}).json()["artifact"]["path"]
    with db._LOCK, db._connect() as con:                     # the cached copy stays cached
        con.execute("UPDATE projects SET deleted_at = ? WHERE id = ?", (time.time(), pid))
    assert api.get(f"/api/projects/{pid}").status_code == 404
    assert api.post(f"/api/projects/{pid}/artifacts",
                    files={"file": ("y.exe", b"MZ")}).status_code == 404
    assert api.post("/api/analyze", json={"file_path": f}).status_code == 404
    assert api.post("/api/stop", json={"session_id": pid}).status_code == 404
    assert api.post("/api/message", json={"session_id": pid, "text": "x"}).status_code == 404
    assert api.post("/api/jobs", json={"session_id": pid, "kind": "graph_sync"}).status_code == 404
    assert pid not in json.dumps(api.get("/api/projects").json())
    assert db.restore_project(pid) is True
    assert api.get(f"/api/projects/{pid}").status_code == 200
    assert api.post("/api/analyze", json={"file_path": f}).status_code == 200


def test_purge_skips_a_project_with_a_turn_running(api, state):
    from reforge.server import store

    pid = api.post("/api/projects", json={"name": "running"}).json()["id"]
    _populate(pid)
    session = store.get(pid)
    with db._LOCK, db._connect() as con:
        con.execute("UPDATE projects SET deleted_at = 1 WHERE id = ?", (pid,))
    session.busy = True
    r = api.post("/api/retention/purge?grace_days=0&confirm=true").json()
    assert r["skipped"] == [pid] and r["purged"] == 0
    assert (workspace.workspace_dir() / pid).is_dir()
    assert db.load_project(pid, include_deleted=True) is not None
    session.busy = False
    r = api.post("/api/retention/purge?grace_days=0&confirm=true").json()
    assert [p["id"] for p in r["projects"]] == [pid]
    assert not (workspace.workspace_dir() / pid).exists()


def test_a_running_task_blocks_the_delete_even_when_the_flag_lags(api):
    """Code review 4: `busy` can be false while the turn's task has not finished."""
    from reforge.server import store

    class _Running:
        def done(self):
            return False

    pid = api.post("/api/projects", json={"name": "task"}).json()["id"]
    session = store.get(pid)
    session.busy, session.task = False, _Running()
    try:
        r = api.delete(f"/api/projects/{pid}")
        assert r.status_code == 409 and r.json()["error"]["code"] == "project_busy"
    finally:
        session.task = None
    assert api.delete(f"/api/projects/{pid}").status_code == 200


def test_a_failed_file_removal_keeps_the_project_for_a_retry(api, state, monkeypatch):
    """Code review 3: the row is not deleted before the workspace is gone, so a partial failure
    leaves a whole project that can be deleted again, not files with no project."""
    pid = api.post("/api/projects", json={"name": "stuck"}).json()["id"]
    files = _populate(pid)
    real = workspace.remove_project_dir
    monkeypatch.setattr(workspace, "remove_project_dir", lambda p: {
        "removed": False, "files_removed": 0, "bytes_removed": 0, "path": "",
        "error": "1 entr(ies) left after removal"})
    r = api.delete(f"/api/projects/{pid}")
    assert r.status_code == 500
    err = r.json()["error"]
    assert err["code"] == "workspace_not_removed" and err["context"]["workspace_removed"] is False
    assert api.get(f"/api/projects/{pid}").status_code == 200        # kept, whole
    assert not workspace.is_deleted(pid)                            # and writable again
    assert all((workspace.project_dir(pid) / rel).is_file() for rel in files)
    monkeypatch.setattr(workspace, "remove_project_dir", real)
    assert api.delete(f"/api/projects/{pid}").json()["deleted"] is True


def test_backups_are_reported_by_a_delete_and_pruned_on_request(api, state):
    """F4 / item 4: backups hold deleted projects; say so, and offer to prune them."""
    pid = api.post("/api/projects", json={"name": "b"}).json()["id"]
    backup = state / "reforge.db.backup-20000101-000000"
    backup.write_bytes(b"SQLite format 3\0")
    assert api.delete(f"/api/projects/{pid}").json()["backups_not_purged"] >= 1

    pid2 = api.post("/api/projects", json={"name": "c"}).json()["id"]
    with db._LOCK, db._connect() as con:
        con.execute("UPDATE projects SET deleted_at = 1 WHERE id = ?", (pid2,))
    dry = api.post("/api/retention/purge?grace_days=0&prune_backups=true").json()
    assert backup.exists() and dry["would_purge"] == 1                 # not without confirm
    r = api.post("/api/retention/purge?grace_days=0&confirm=true&prune_backups=true").json()
    assert r["backups_pruned"] >= 1 and r["backups_not_purged"] == 0
    assert list(state.glob("reforge.db.backup-*")) == []


def test_a_deletion_removes_the_project_from_neo4j_when_sync_is_on(api, monkeypatch):
    from reforge import neo4j_sync

    calls = []
    monkeypatch.setattr(neo4j_sync, "is_enabled", lambda: True)
    monkeypatch.setattr(neo4j_sync, "delete_project",
                        lambda pid: calls.append(pid) or {"ok": True})
    pid = api.post("/api/projects", json={"name": "graph"}).json()["id"]
    body = api.delete(f"/api/projects/{pid}").json()
    assert calls == [pid] and body["graph_db"] == {"ok": True}


def test_the_neo4j_delete_hook_is_a_no_op_when_sync_is_off(monkeypatch):
    from reforge import neo4j_sync
    monkeypatch.setattr(config, "NEO4J_ENABLED", False, raising=False)
    assert neo4j_sync.delete_project("abc")["ok"] is True


def test_the_spa_reports_a_refused_or_partial_deletion():
    """Code review 3: the SPA ignored the answer to DELETE."""
    from pathlib import Path
    src = (Path(__file__).resolve().parent.parent / "reforge" / "web" / "app.js").read_text()
    body = src[src.index("async function deleteProject("):src.index("async function setTarget(")]
    assert "r.ok" in body and "error.message" in body
    assert "workspace_removed===false" in body
    assert "uploaded binaries" in body


def test_backups_can_be_pruned_by_a_purge_that_purges_nothing(api, state):
    """An operator who purged earlier must still be able to prune the backups."""
    backup = state / "reforge.db.backup-20000101-000000"
    backup.write_bytes(b"SQLite format 3\0")
    assert api.post("/api/retention/purge?grace_days=0&prune_backups=true").json()[
        "backups_not_purged"] >= 1
    assert backup.exists()                                        # never without confirm
    r = api.post("/api/retention/purge?grace_days=0&confirm=true&prune_backups=true").json()
    assert r["purged"] == 0 and r["backups_pruned"] >= 1 and not backup.exists()


def test_a_stored_row_with_an_invalid_id_is_reported_at_start(state, caplog):
    """Nothing can open, delete or purge such a row any more; the operator is told to."""
    from reforge.session import SessionStore

    db.init()
    with db._LOCK, db._connect() as con:
        con.execute("INSERT INTO projects(id, name, created, updated, payload) "
                    "VALUES ('../Bad Id', 'x', 0, 0, '{}')")
    with caplog.at_level(logging.WARNING, logger="reforge.session"):
        SessionStore()
    assert db.invalid_project_ids() == ["../Bad Id"]
    assert any("'../Bad Id'" in r.getMessage() and "by hand" in r.getMessage()
               for r in caplog.records)


@pytest.mark.parametrize("permissive", [False, True])
def test_the_state_directory_is_never_analysable(state, tmp_path, monkeypatch, permissive):
    """Even under an allowed root that contains it, or in permissive mode."""
    monkeypatch.setattr(config, "ALLOW_OUTSIDE_WORKSPACE", permissive)
    monkeypatch.setattr(config, "EXTERNAL_ROOTS", [str(tmp_path)])
    db.init()
    sample = workspace.workspace_dir() / "s.bin"
    sample.write_bytes(b"MZ")
    other = tmp_path / "samples" / "o.bin"
    other.parent.mkdir()
    other.write_bytes(b"MZ")
    (state / "projects" / "abc.json").write_text("{}")
    (state / "settings.json").write_text("{}")
    for denied in (state / "reforge.db", state / "projects" / "abc.json",
                   state / "settings.json"):
        with pytest.raises(workspace.UnsafePathError):
            workspace.safe_resolve(str(denied))
        upper = str(denied).replace("/state/", "/STATE/")
        if os.path.exists(upper):                                # a case-insensitive file system
            with pytest.raises(workspace.UnsafePathError):
                workspace.safe_resolve(upper)
    assert workspace.safe_resolve(str(sample)) == sample.resolve()
    assert workspace.safe_resolve(str(other)) == other.resolve()


def test_with_the_source_tree_as_state_only_its_state_entries_are_refused(state, monkeypatch):
    """The legacy default (no REFORGE_STATE_DIR): samples elsewhere in the tree stay usable."""
    monkeypatch.setattr(config, "ROOT", state)
    monkeypatch.setattr(config, "ALLOW_OUTSIDE_WORKSPACE", True)
    db.init()
    (state / "samples").mkdir()
    (state / "samples" / "x.bin").write_bytes(b"MZ")
    (state / "projects" / "abc.json").write_text("{}")
    assert workspace.safe_resolve(str(state / "samples" / "x.bin"))
    for denied in ("reforge.db", "projects/abc.json"):
        with pytest.raises(workspace.UnsafePathError):
            workspace.safe_resolve(str(state / denied))


def test_a_database_failure_is_reported_not_hidden_and_the_deletion_can_be_retried(
        api, state, monkeypatch, caplog):
    """Batch 20 fix 4: `db.delete_project` failing used to be swallowed (`except: pass`) and the
    answer was `deleted: true` while the row, with the project's findings, stayed in the
    database. Now the answer is `deleted: false` with the reason, the failure is logged, the API
    says so (500 `database_not_updated`), and a retry deletes the project."""
    from reforge.server import store

    pid = api.post("/api/projects", json={"name": "row-stays"}).json()["id"]
    _populate(pid)
    real = db.delete_project

    def _locked(_pid):
        raise db.sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(db, "delete_project", _locked)
    with caplog.at_level(logging.ERROR, logger="reforge.session"):
        r = api.delete(f"/api/projects/{pid}")
    assert r.status_code == 500, r.text
    error = r.json()["error"]
    assert error["code"] == "database_not_updated"
    assert error["context"] == {"deleted": False, "workspace_removed": True}
    assert any(pid in rec.getMessage() and "OperationalError" in rec.getMessage()
               for rec in caplog.records)
    assert db.project_exists(pid), "the row is still there, and the answer says so"
    assert pid in [p["id"] for p in api.get("/api/projects").json()["projects"]]

    report = store.delete_with_report(pid)
    assert report["deleted"] is False and "database record" in report["database_error"]

    monkeypatch.setattr(db, "delete_project", real)
    r = api.delete(f"/api/projects/{pid}")
    assert r.status_code == 200 and r.json()["deleted"] is True, r.text
    assert not db.project_exists(pid)
    assert not (config.PROJECTS_DIR / f"{pid}.json").exists()
