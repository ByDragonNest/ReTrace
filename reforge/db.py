"""SQLite persistence for ReTrace projects.

The JSON project files remain as a compatibility/export layer, but SQLite is the
authoritative indexed store for loading and listing projects.
"""
import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import config

_LOCK = threading.RLock()


def db_file():
    """The database path, read live rather than captured at import.

    It used to be a module-level constant resolved when `db.py` was first imported, so any later
    change to the configured path was ignored - including one made through the settings facade.
    That stayed invisible while nothing else read the path independently; the moment the migration
    runner did, the two disagreed and migrations ran against a different file than the tables.
    """
    return getattr(config, "PROJECTS_DB", config.ROOT / "reforge.db")


#: Database paths already made owner-only in this process (`_private`).
_PRIVATE_DONE: set = set()


def _private(path: Path) -> None:
    """The database 0600 before SQLite opens it, created empty with that mode when missing:
    SQLite gives the -wal and -shm files the mode of the database file, so they follow. An
    existing database (and its -wal/-shm) an earlier version left readable by other accounts is
    narrowed once per process."""
    from . import state_perms

    key = str(path)
    if key in _PRIVATE_DONE and path.exists():
        return
    state_perms.private_dir(path.parent, tighten=False)
    state_perms.ensure_private_file(path)
    for suffix in ("-wal", "-shm"):
        side = path.with_name(path.name + suffix)
        if side.exists():
            state_perms.chmod_quiet(side, state_perms.FILE_MODE)
    _PRIVATE_DONE.add(key)


def _connect() -> sqlite3.Connection:
    path = db_file()
    _private(Path(path))
    con = sqlite3.connect(str(path))
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA foreign_keys=ON")
    # Deleted content is overwritten, not left in free pages where `strings reforge.db` reads a
    # deleted engagement's name, findings and evidence back. Paired with a WAL checkpoint after
    # a deletion (`_compact`), since until then the old pages also sit in the -wal file.
    con.execute("PRAGMA secure_delete=ON")
    return con


def _compact(*, vacuum: bool = False) -> None:
    """After a deletion: fold the WAL into the database and truncate it, optionally VACUUM.

    `secure_delete` zeroes freed pages in the database, but a deleted row's old page images stay
    in the write-ahead log until it is checkpointed. VACUUM (after a purge, which may remove many
    projects) rebuilds the file so no freed page of theirs remains at all.
    """
    import logging

    try:
        with _LOCK:
            con = _connect()
            try:
                con.isolation_level = None          # VACUUM cannot run inside a transaction
                if vacuum:
                    con.execute("VACUUM")
                con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            finally:
                con.close()
    except sqlite3.Error as exc:
        logging.getLogger("reforge.db").warning(
            "could not compact the database after a deletion (%s): deleted content may remain "
            "in its free pages or write-ahead log until the next checkpoint", exc)


def init() -> None:
    with _LOCK, _connect() as con:
        con.execute("""
        CREATE TABLE IF NOT EXISTS projects (
            id TEXT PRIMARY KEY,
            name TEXT,
            created REAL,
            updated REAL,
            target_path TEXT,
            payload TEXT NOT NULL
        )
        """)
        con.execute("CREATE INDEX IF NOT EXISTS idx_projects_updated ON projects(updated DESC)")
    # Schema changes after the first release go through reforge/migrations.py, which backs the
    # database up before touching it. `CREATE TABLE IF NOT EXISTS` works exactly once: the first
    # time a column must be added to a database holding a customer's engagements, there is no
    # path from what they have to what the code expects.
    try:
        from . import migrations as _mig

        _mig.migrate(db_file())
    except Exception as exc:                 # noqa: BLE001 - never block startup on a migration
        import logging

        logging.getLogger("reforge.db").error(
            "schema migration failed: %s. The database is unchanged and a backup was taken "
            "beforehand; ReTrace continues on the old schema.", exc)


class StaleWrite(RuntimeError):
    """A write was based on a version of the project that is no longer current.

    Two analysts with the same project open both save; without this the second write silently
    discards the first one's findings. The column existed from migration 2 and nothing checked it,
    which made it a record of how many times a row had been overwritten rather than a guard
    against overwriting.
    """

    def __init__(self, pid: str, expected: int, actual: int):
        super().__init__(
            f"project '{pid}' has changed since it was loaded (expected version {expected}, "
            f"found {actual}). Reload it and re-apply your change; saving now would discard "
            "what the other write recorded.")
        self.project_id = pid
        self.expected = expected
        self.actual = actual


def project_version(pid: str) -> int:
    """Current row version, or 0 when the project is not stored yet."""
    init()
    with _LOCK, _connect() as con:
        row = con.execute("SELECT version FROM projects WHERE id = ?", (pid,)).fetchone()
    return int(row[0]) if row and row[0] is not None else 0


def save_project(payload: Dict[str, Any], expected_version: Optional[int] = None) -> int:
    init()
    now = time.time()
    pid = payload.get("id")
    if not pid:
        raise ValueError("project payload missing id")
    updated = float(payload.get("updated") or now)
    # `owner` and `version` are columns as well as payload fields. A column nothing writes is
    # worse than no column: the index exists, the query uses it, and every row answers "no owner"
    # while the payload says otherwise. (Caught by the project-listing test the moment the query
    # replaced the scan.)
    owner = payload.get("owner", "") or ""
    with _LOCK, _connect() as con:
        if expected_version is not None:
            # Inside the same lock and connection as the write, so nothing can slip between the
            # check and the update. A check in a separate transaction would be a race with a
            # longer window, which is worse than no check because it looks like one.
            row = con.execute("SELECT version FROM projects WHERE id = ?", (pid,)).fetchone()
            actual = int(row[0]) if row and row[0] is not None else 0
            if actual != expected_version:
                raise StaleWrite(pid, expected_version, actual)
        con.execute("""
        INSERT INTO projects(id, name, created, updated, target_path, payload, owner, version)
        VALUES(?, ?, ?, ?, ?, ?, ?, 1)
        ON CONFLICT(id) DO UPDATE SET
          name=excluded.name,
          created=excluded.created,
          updated=excluded.updated,
          target_path=excluded.target_path,
          payload=excluded.payload,
          owner=excluded.owner,
          version=projects.version + 1
        """, (
            pid,
            payload.get("name"),
            float(payload.get("created") or updated),
            updated,
            payload.get("target_path"),
            json.dumps(payload, ensure_ascii=False, default=str),
            owner,
        ))
        row = con.execute("SELECT version FROM projects WHERE id = ?", (pid,)).fetchone()
    return int(row[0]) if row and row[0] is not None else 1


def project_exists(pid: str) -> bool:
    """A row for `pid`, live or soft-deleted."""
    init()
    with _LOCK, _connect() as con:
        return con.execute("SELECT 1 FROM projects WHERE id = ?", (pid,)).fetchone() is not None


def is_soft_deleted(pid: str) -> bool:
    """The row exists and the retention sweep (or an operator) marked it deleted."""
    init()
    with _LOCK, _connect() as con:
        row = con.execute("SELECT deleted_at FROM projects WHERE id = ?", (pid,)).fetchone()
    return bool(row) and row[0] is not None


def load_project(pid: str, *, include_deleted: bool = False) -> Optional[Dict[str, Any]]:
    """The stored payload, or None. A soft-deleted project is None unless `include_deleted`:
    a retention-swept engagement must take no uploads and no model calls until it is restored."""
    init()
    where = "id=?" if include_deleted else "id=? AND deleted_at IS NULL"
    with _LOCK, _connect() as con:
        row = con.execute(f"SELECT payload FROM projects WHERE {where}", (pid,)).fetchone()
    if not row:
        return None
    try:
        return json.loads(row["payload"])
    except Exception:
        return None


def list_projects_owned_by(subjects: List[str], *, include_ownerless: bool = True,
                           limit: int = 500) -> List[Dict[str, Any]]:
    """Project summaries visible to these subjects, as a query rather than a scan.

    `SessionStore.list_projects_for()` resolved ownership by loading and parsing every project.
    Correct, and the wrong shape - it is a `WHERE` clause, which is what the `owner` column added
    by migration 1 makes possible.

    `include_ownerless` covers projects created before ownership existed: they stay visible, the
    alternative being to lock analysts out of their own history on upgrade.
    """
    init()
    if not subjects and not include_ownerless:
        return []
    clauses, params = [], []
    if subjects:
        clauses.append("owner IN (%s)" % ",".join("?" * len(subjects)))
        params.extend(subjects)
    if include_ownerless:
        clauses.append("(owner IS NULL OR owner = '')")
    where = " OR ".join(clauses) or "1=0"
    with _LOCK, _connect() as con:
        rows = con.execute(
            f"SELECT payload FROM projects WHERE ({where}) AND deleted_at IS NULL "
            f"ORDER BY updated DESC LIMIT ?", (*params, limit)).fetchall()
    return [_summary(row[0]) for row in rows]


def _summary(payload: str) -> Dict[str, Any]:
    d = json.loads(payload)
    return {"id": d.get("id"), "name": d.get("name"), "created": d.get("created"),
            "updated": d.get("updated"), "owner": d.get("owner", ""),
            "findings": len(d.get("findings", [])), "messages": len(d.get("messages", [])),
            "usage": d.get("llm_usage", [])}


def list_projects() -> List[Dict[str, Any]]:
    init()
    out: List[Dict[str, Any]] = []
    with _LOCK, _connect() as con:
        rows = con.execute("SELECT id, name, created, updated, payload FROM projects "
                           "WHERE deleted_at IS NULL ORDER BY updated DESC").fetchall()
    for row in rows:
        try:
            payload = json.loads(row["payload"])
        except Exception:
            payload = {}
        out.append({
            "id": row["id"],
            "name": row["name"],
            "created": row["created"],
            "updated": row["updated"],
            # As `_summary` has it: an empty owner is how a `project:share` holder finds the
            # projects that still need one (`POST /api/projects/{pid}/owner`).
            "owner": payload.get("owner", "") or "",
            "findings": len(payload.get("findings", []) or []),
            "messages": len(payload.get("messages", []) or []),
            "usage": payload.get("llm_usage", []) or [],
        })
    return out


def delete_project(pid: str) -> bool:
    """Delete the row (and, by cascade, the fingerprint key), then VACUUM and checkpoint the WAL
    (`_compact(vacuum=True)`).

    VACUUM, not only the checkpoint: `secure_delete` zeroes pages freed from the moment it is on,
    but a database written by older code (before `secure_delete`) still holds earlier saved
    versions of this project's payload in free pages, and only rebuilding the file removes them.
    The API calls this off the event loop."""
    init()
    with _LOCK, _connect() as con:
        cur = con.execute("DELETE FROM projects WHERE id=?", (pid,))
        deleted = cur.rowcount > 0
    if deleted:
        _compact(vacuum=True)
    return deleted


def migrate_json_projects(projects_dir: Path | None = None) -> int:
    """Import the JSON project mirrors the database does not hold yet. Returns how many.

    Only the missing ones. This used to re-save every mirror on every start, which rewrote every
    row, bumped its version each time the server came up, and let a stale mirror overwrite the
    database it was supposed to mirror. SQLite is the authoritative store (module docstring);
    the mirrors are the fallback for a database that is absent or unreadable.
    """
    init()
    root = projects_dir or config.PROJECTS_DIR
    with _LOCK, _connect() as con:
        known = {row[0] for row in con.execute("SELECT id FROM projects")}
    n = 0
    for path in root.glob("*.json"):
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
            pid = payload.get("id") or path.stem
            # A mirror is `<id>.json` for its own id; anything else is not ReTrace's.
            from .workspace import is_project_id

            if pid != path.stem or not is_project_id(pid):
                continue
            if pid in known:
                continue
            payload["id"] = pid
            save_project(payload)
            n += 1
        except Exception:
            continue
    return n


# --------------------------------------------------------------------------- retention
def sweep_expired(retention_days: Optional[int] = None, *, now: Optional[float] = None) -> Dict[str, Any]:
    """Mark projects past their retention window as deleted. Reversible by design.

    **Soft-delete.** The row stays, `deleted_at` is set, and the project disappears from listings.
    Automatically destroying an engagement's findings on a timer is not something a tool should
    do: a retention policy is usually set once, by someone who was estimating, and the first time
    it fires on real work it must be recoverable. `purge_expired()` is the separate, deliberate
    step that actually removes them.

    `retention_days = 0` keeps everything, and is the default.
    """
    days = config.RETENTION_DAYS if retention_days is None else retention_days
    if not days:
        return {"enabled": False, "marked": 0}
    cutoff = (now or time.time()) - days * 86400
    init()
    with _LOCK, _connect() as con:
        rows = con.execute(
            "SELECT id FROM projects WHERE deleted_at IS NULL AND updated < ?",
            (cutoff,)).fetchall()
        for row in rows:
            con.execute("UPDATE projects SET deleted_at = ? WHERE id = ?",
                        (now or time.time(), row[0]))
    marked = [row[0] for row in rows]
    if marked:
        import logging

        logging.getLogger("reforge.db").warning(
            "retention: %d project(s) past %d days marked for deletion and hidden. They are "
            "recoverable with restore_project(); purge_expired() removes them for good.",
            len(marked), days)
    return {"enabled": True, "marked": len(marked), "ids": marked, "retention_days": days}


def restore_project(pid: str) -> bool:
    """Un-delete a soft-deleted project. The reason soft-delete is worth having."""
    init()
    with _LOCK, _connect() as con:
        cur = con.execute("UPDATE projects SET deleted_at = NULL WHERE id = ?", (pid,))
    return cur.rowcount > 0


def purge_expired(*, grace_days: int = 30, now: Optional[float] = None,
                  confirm: bool = False, exclude: Optional[set] = None,
                  prune_backups: bool = False) -> Dict[str, Any]:
    """Permanently remove projects soft-deleted longer than `grace_days` ago.

    `confirm=False` reports what WOULD go without touching anything. Irreversible destruction of
    customer findings should take two steps, and the first one should show you the list.

    A confirmed purge, per project: first everything the project keeps outside the database
    (`session.remove_project_files`: its jobs, `workspace/<pid>/`, its Neo4j nodes), then the row
    (and, by `ON DELETE CASCADE`, its fingerprint key) and its JSON mirror. A project whose files
    could not be removed keeps its row, still soft-deleted, so the next purge retries it; it is
    listed in ``failed``. Ids in `exclude` (the server passes projects with a turn running) are
    skipped the same way, listed in ``skipped``. Afterwards the database is vacuumed and its WAL
    truncated, so purged content is not left in free pages (see also `secure_delete` in
    `_connect`). The soft delete that precedes it keeps all of that, which is what makes
    `restore_project` give back a whole project.

    **What a purge does not reach by default: migration backups.** Every schema migration first
    copies the whole database to `reforge.db.backup-<timestamp>` beside it (`migrations.backup`).
    A backup taken before the purge still holds the purged projects' payloads, evidence excerpts
    and fingerprint keys. Backups are never rewritten: a backup edited after the fact is no longer
    a backup. They are pruned to the newest `backup_retention_count` (setting, default 10) only
    when the next migration runs, so on a stable schema they stay indefinitely. An operator
    honouring a deletion obligation must rotate or delete those files separately, or pass
    `prune_backups=True` with `confirm=True`, which deletes every one of them (all of them predate
    the purge, so all of them hold what it removed). Otherwise the purge logs a warning naming how
    many exist, and returns the count as `backups_not_purged`.
    """
    cutoff = (now or time.time()) - grace_days * 86400
    init()
    with _LOCK, _connect() as con:
        rows = con.execute(
            "SELECT id, name FROM projects WHERE deleted_at IS NOT NULL AND deleted_at < ?",
            (cutoff,)).fetchall()
    candidates = [{"id": r[0], "name": r[1]} for r in rows]
    result: Dict[str, Any] = {
        "purged": 0,
        "would_purge": 0 if confirm else len(candidates),
        "projects": [] if confirm else candidates,
        "grace_days": grace_days, "confirmed": confirm}
    if confirm:
        from .session import remove_project_files, remove_project_mirror

        skipped, failed = [], []
        for project in candidates:
            pid = project["id"]
            if exclude and pid in exclude:
                skipped.append(pid)
                continue
            project.update(remove_project_files(pid))
            if not project.get("workspace_removed"):
                failed.append(pid)
                continue
            with _LOCK, _connect() as con:
                con.execute("DELETE FROM projects WHERE id = ?", (pid,))
            remove_project_mirror(pid)
            result["projects"].append(project)
        result["purged"] = len(result["projects"])
        result["skipped"], result["failed"] = skipped, failed
        if result["purged"]:
            _compact(vacuum=True)
    backups = migration_backups()
    # On any confirmed purge, even one that purged nothing now: an operator who purged earlier
    # must be able to prune the backups that still hold what was purged then.
    if confirm and prune_backups:
        removed = 0
        for path in backups:
            try:
                path.unlink()
                removed += 1
            except OSError:
                pass
        result["backups_pruned"] = removed
        backups = migration_backups()
    result["backups_not_purged"] = len(backups)
    if confirm and result["purged"] and backups:
        import logging

        logging.getLogger("reforge.db").warning(
            "retention: purged %d project(s), but %d migration backup(s) (%s.backup-*) taken "
            "earlier still contain them. Backups are not rewritten; rotate or delete them "
            "separately if the deletion must be complete, or purge with prune_backups=true "
            "(setting backup_retention_count only prunes them when the next migration runs).",
            result["purged"], len(backups), db_file().name)
    return result


def invalid_project_ids() -> List[str]:
    """Stored rows whose id is not a project id (`workspace.is_project_id`).

    Nothing can reach them any more - every lookup refuses such an id - so neither the API nor a
    purge can delete them. Logged at start (`SessionStore`) for an operator to remove by hand.
    """
    from .workspace import is_project_id

    init()
    with _LOCK, _connect() as con:
        ids = [row[0] for row in con.execute("SELECT id FROM projects")]
    return [i for i in ids if not is_project_id(i)]


def migration_backups() -> List[Path]:
    """The pre-migration database copies beside the live database (`migrations.backup`)."""
    path = Path(db_file())
    try:
        return sorted(path.parent.glob(f"{path.name}.backup-*"))
    except OSError:
        return []
