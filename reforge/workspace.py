"""Workspace + safe path handling.

Analyzed-file paths come from the UI/API and must be treated as untrusted. `safe_resolve`
rejects path traversal, resolves symlinks, and (when confinement is on) ensures the file lives
inside the configured workspace. Filenames for uploads are sanitized to a safe basename.

Confinement is governed by config.ALLOW_OUTSIDE_WORKSPACE:
  * False  -> strict: only files inside the workspace can be analyzed (recommended for shared/exposed setups)
  * True   -> permissive: absolute paths anywhere are allowed (preserves the analyst's existing
              workflow of pointing at binaries already on the RE machine). Traversal is STILL rejected
              and the path is still resolved; only the workspace-confinement check is relaxed.
"""
import logging
import re
import sys
from pathlib import Path

from . import config

log = logging.getLogger("reforge.workspace")


class UnsafePathError(ValueError):
    """Raised when a requested path is rejected by the sandbox policy."""


_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")

# Sensitive locations rejected even in permissive (ALLOW_OUTSIDE_WORKSPACE) mode.
_DENY_PARTS = [
    ["etc"], ["root"], ["proc"], ["sys"], ["boot"], ["dev"],
    ["windows", "system32"], ["windows"], ["program files"], ["program files (x86)"],
]
_DENY_NAMES = {"passwd", "shadow", "sudoers", "id_rsa", "id_ed25519"}


def sanitize_filename(name: str) -> str:
    """Reduce an arbitrary user-provided filename to a safe basename (no dirs, no traversal)."""
    base = Path(str(name or "")).name            # strip any directory components
    base = base.replace("\x00", "")
    base = _SAFE_NAME.sub("_", base).strip("._") or "sample.bin"
    return base[:128]


def workspace_dir() -> Path:
    d = Path(getattr(config, "WORKSPACE_DIR", config.ROOT / "workspace"))
    d.mkdir(parents=True, exist_ok=True)
    return d


#: The one project-id grammar. `Session` generates ``uuid4().hex[:12]`` (12 lowercase hex digits);
#: the wider form admits the short lowercase ids older installs and fixtures use. Lowercase only,
#: no dot, no separator: an id is a single directory and file name component on every file
#: system, including the case-insensitive ones, so no two accepted ids name the same file and no
#: accepted id names a file outside the directory it is joined to.
_PROJECT_ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")


def is_project_id(value) -> bool:
    """Whether `value` is a well-formed project id. Everything that builds a path from a project
    id, or looks one up, checks this first; anything else is answered as "no such project"."""
    return (isinstance(value, str) and _PROJECT_ID.fullmatch(value) is not None
            and sanitize_filename(value) == value)


class ProjectGone(UnsafePathError):
    """The project was deleted in this process: nothing may write under its directory again."""


#: Projects hard-deleted or purged by this process. An upload, an evidence write or a graph save
#: that was already in flight when the project was deleted would otherwise recreate
#: `workspace/<pid>/` after its removal, holding the client's data for a project nobody can see.
#: Ids are random and never reused, so the set only grows by deletions.
_TOMBSTONES: set = set()


def mark_deleted(project_id: str) -> None:
    _TOMBSTONES.add(project_id)


def unmark_deleted(project_id: str) -> None:
    """For a deletion that failed and kept the project (its files could not be removed)."""
    _TOMBSTONES.discard(project_id)


def is_deleted(project_id: str) -> bool:
    return project_id in _TOMBSTONES


def project_dir(project_id: str) -> Path:
    """``workspace/<project_id>/``, created on first use.

    Refuses an id outside the project-id grammar (it used to be sanitised into some other
    directory name, possibly another project's, or "default") and the id of a project deleted by
    this process (`ProjectGone`).
    """
    if not is_project_id(project_id):
        raise UnsafePathError(f"not a project id: {project_id!r}")
    if is_deleted(project_id):
        raise ProjectGone(f"project {project_id} has been deleted")
    d = workspace_dir() / project_id
    d.mkdir(parents=True, exist_ok=True)
    return d


def project_of_path(resolved: Path) -> str:
    """The real name of the workspace entry `resolved` sits under (``workspace/<name>/...``), or "".

    A file directly in the workspace root, or a path outside the workspace, belongs to no entry
    and answers "". The caller decides whether the name is a project it may see.

    Matched by file identity, not by spelling. On a case-insensitive file system (APFS, NTFS)
    ``.../WORKSPACE/<pid>/...`` or ``<ws>/<PID>/...`` is the same file as the canonical path but
    not a string prefix of it, which made a lexical check answer "no project". The workspace is
    found as the ancestor that is the same directory (`os.path.samefile`), and the next component
    is mapped to the real directory entry by ``(st_dev, st_ino)``.
    """
    import os

    p = Path(resolved)
    ws = workspace_dir()
    anchor = None
    for ancestor in p.parents:
        try:
            if os.path.samefile(ancestor, ws):
                anchor = ancestor
                break
        except OSError:
            continue
    if anchor is None:
        return ""
    rest = p.parts[len(anchor.parts):]
    if len(rest) < 2:                          # the workspace root itself, or a file directly in it
        return ""
    first = rest[0]
    try:
        st = os.stat(anchor / first)
        with os.scandir(ws) as entries:
            for entry in entries:
                try:
                    # The real directory, not a link to it: `resolved` has no links left in it.
                    est = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if (est.st_dev, est.st_ino) == (st.st_dev, st.st_ino):
                    return entry.name
    except OSError:
        pass
    # Not an existing entry: report the spelling given. The caller fails closed on a name that is
    # not a live project it may see.
    return first


def foreign_project(path, own_project: str = "") -> str:
    """The workspace entry `path` lies under when that entry is not `own_project`, else "".

    The one foreign-project check, shared by the API (`server.require_path_project`, which then
    lets through a project the caller can see) and the agent (`agent._gated_mcp_call`, which lets
    through nothing but the calling project's own directory). A file under ``workspace/<name>/``
    is project `name`'s data (its uploads, artifacts, evidence and exports), so a path there that
    is not the caller's own is another project's, whatever the spelling: ``..`` components and
    symbolic links are resolved first, and `project_of_path` maps a case variant to the real
    directory entry. A file directly in the workspace root, or outside the workspace, is no
    project's and answers "". A relative path is taken relative to the workspace, as
    `safe_resolve` takes it. Never raises: a path that cannot be resolved answers "".
    """
    try:
        p = Path(str(path)).expanduser()
        if not p.is_absolute():
            p = workspace_dir() / p
        resolved = p.resolve()
    except (OSError, RuntimeError, ValueError):
        return ""
    name = project_of_path(resolved)
    return name if name and name != own_project else ""


#: A path inside a longer text (a debugger command line, an argument template): a run of
#: characters up to whitespace or a quote, after the workspace root's own spelling.
_PATH_TAIL = re.compile(r"""[\\/]+([^\\/\s"'`<>|;,]+)""")


def foreign_project_in_text(text: str, own_project: str = "") -> str:
    """`foreign_project` for paths written INSIDE a longer string, such as an x64dbg command
    (``init /…/workspace/<pid>/x.exe``) or a Frida argument line: the first workspace entry other
    than `own_project` that the text names after the workspace root's spelling, else "".

    Lexical (the text is not one path), case-insensitive (APFS and NTFS are), and both the
    configured and the resolved spelling of the root are looked for, with either separator."""
    raw = str(text or "")
    if not raw:
        return ""
    low = raw.casefold()
    roots = set()
    for root in (workspace_dir(), workspace_dir().resolve()):
        for spelling in (str(root), str(root).replace("\\", "/"), str(root).replace("/", "\\")):
            spelling = spelling.rstrip("\\/")
            if spelling:
                roots.add(spelling.casefold())
    own = str(own_project or "").casefold()
    for root in roots:
        start = 0
        while True:
            at = low.find(root, start)
            if at < 0:
                break
            start = at + len(root)
            m = _PATH_TAIL.match(raw, start)
            if not m:
                continue
            name = m.group(1)
            rest = raw[m.end():m.end() + 1]
            if not rest or rest not in "\\/":
                continue                     # a file directly in the workspace root
            if name.casefold() != own:
                return name
    return ""


def remove_project_dir(project_id: str) -> dict:
    """Delete ``workspace/<project_id>/`` (artifacts, evidence, exports, graph files), confined.

    Called when a project is deleted for good (`SessionStore.delete`, `db.purge_expired`); a soft
    delete keeps the directory so `restore_project` gives the analyst back a whole project.

    Confinement, because this is the one place ReTrace deletes a tree it did not just create:

    * the project id must match the project-id grammar (`is_project_id`); an id that does not
      could name another project's directory, or a path, so it is refused;
    * the directory is addressed as ``<resolved workspace root>/<pid>`` and its resolved parent must
      be that root, so nothing outside the workspace is ever a candidate;
    * a symlink at ``workspace/<pid>`` is unlinked, never followed: the link goes, its target stays;
    * `shutil.rmtree` removes symlinks inside the tree as links and never descends into them, and
      refuses a top-level symlink swapped in after the check above (it uses the fd-based,
      symlink-attack-resistant implementation where the platform has one: Linux and macOS);
    * the removal is verified afterwards, and a leftover is logged as an error, as
      `execution.job_workspace` does for job workspaces.

    Returns ``{"removed", "files_removed", "bytes_removed", "path", "error"}`` for the audit record;
    ``removed`` means nothing of the project's directory is left (true when there was none).
    """
    import os
    import shutil

    out = {"removed": False, "files_removed": 0, "bytes_removed": 0, "path": "", "error": ""}
    pid = str(project_id or "")
    if not is_project_id(pid):
        out["error"] = "project id is not a safe directory name; nothing removed"
        log.error("refusing to remove the workspace of project %r: its id is not a safe "
                  "directory name, so the directory it maps to may belong to another project", pid)
        return out
    root = Path(getattr(config, "WORKSPACE_DIR", config.ROOT / "workspace"))
    if not root.exists():
        out["removed"] = True                        # nothing there, nothing left
        return out
    root = root.resolve()
    target = root / pid
    out["path"] = str(target)
    if os.path.islink(target):
        # A link where the project directory should be: remove the link, never what it points at.
        try:
            points_to = os.readlink(target)
            os.unlink(target)
            out["removed"] = True
            log.warning("workspace/%s was a symlink (to %s); the link was removed and its target "
                        "left untouched", pid, points_to)
        except OSError as exc:
            out["error"] = f"could not remove the symlink: {exc}"
        return out
    if not target.exists():
        out["removed"] = True                        # the project never wrote a file
        return out
    if not target.is_dir():
        out["error"] = "workspace entry for the project is not a directory; nothing removed"
        return out
    if target.resolve().parent != root:
        out["error"] = "project directory resolves outside the workspace; nothing removed"
        log.error("refusing to remove %s: it resolves outside the workspace root %s", target, root)
        return out
    files = size = 0
    for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
        for name in filenames + [d for d in dirnames if os.path.islink(os.path.join(dirpath, d))]:
            try:
                st = os.lstat(os.path.join(dirpath, name))
            except OSError:
                continue
            files += 1
            if not os.path.islink(os.path.join(dirpath, name)):
                size += st.st_size
    errors: list = []

    def _record(_fn, path, exc_or_info):
        exc = exc_or_info[1] if isinstance(exc_or_info, tuple) else exc_or_info
        errors.append(f"{path}: {exc}")

    if sys.version_info >= (3, 12):
        shutil.rmtree(target, onexc=_record)
    else:                                            # Python 3.10/3.11
        shutil.rmtree(target, onerror=_record)
    out["removed"] = not target.exists()
    out["files_removed"], out["bytes_removed"] = files, size
    if not out["removed"]:
        left = sum(1 for _ in target.rglob("*")) if target.is_dir() else 0
        out["error"] = f"{left} entr(ies) left after removal" + (f": {errors[0]}" if errors else "")
        log.error("PROJECT WORKSPACE NOT DELETED: %s still exists (%d entries). A client's files "
                  "may be left on disk.", target, left)
    return out


def allowed_roots() -> list:
    """Absolute, resolved directories outside the workspace that may be analyzed."""
    out = []
    for entry in (getattr(config, "EXTERNAL_ROOTS", None) or []):
        raw = str(entry or "").strip()
        if not raw:
            continue
        expanded = Path(raw).expanduser()
        # Absoluteness is checked BEFORE resolving. `Path("samples").resolve()` silently becomes
        # cwd-relative, so a relative entry would make the allow-list mean something different
        # depending on where the server happened to be started - the one thing an allow-list at a
        # security boundary must never do. `~` is expanded first because it names a fixed location.
        if not expanded.is_absolute():
            log.warning("ignoring relative external_roots entry %r: name an absolute directory", raw)
            continue
        try:
            out.append(expanded.resolve())
        except (OSError, RuntimeError):
            continue
    return out


def _within_allowed_root(resolved: Path) -> bool:
    return any(_is_within(resolved, root) for root in allowed_roots())


def _reject_if_deny_listed(resolved: Path) -> None:
    """Secondary net for permissive mode. Enumerating what to protect can never be complete."""
    parts = [part.lower() for part in resolved.parts]
    if resolved.name.lower() in _DENY_NAMES:
        raise UnsafePathError("access to a sensitive system file denied")
    for seq in _DENY_PARTS:
        n = len(seq)
        if any(parts[i:i + n] == seq for i in range(len(parts) - n + 1)):
            raise UnsafePathError("access to a sensitive system directory denied")
    if ".ssh" in parts:
        raise UnsafePathError("access to a sensitive directory (.ssh) denied")


#: Entries of STATE_ROOT that are ReTrace's state, refused even when STATE_ROOT is the source
#: tree (the default without REFORGE_STATE_DIR), where the rest of the tree may hold samples.
_STATE_NAMES = {"projects", "sessions", "jobs", "audit", "cache", "roles", "settings.json",
                "servers_state.json", "mcp.servers.json", ".reforge_secrets.json"}


def _same_or_inside(path: Path, directory: Path) -> bool:
    """`path` is `directory` or inside it, by spelling or by file identity (a case variant on a
    case-insensitive file system is the same directory without being a string prefix)."""
    import os

    if _is_within(path, directory):
        return True
    for candidate in (path, *path.parents):
        try:
            if os.path.samefile(candidate, directory):
                return True
        except OSError:
            continue
    return False


def _reject_if_state(resolved: Path, ws: Path) -> None:
    """Refuse a path into STATE_ROOT outside the workspace.

    The project database and its backups, mirrors, jobs, the audit trail, settings and the
    secrets store are not samples, and `external_roots` naming a parent of STATE_ROOT (or
    `allow_outside_workspace`) must not make them readable through analyze, diff or target.
    """
    state = Path(getattr(config, "STATE_ROOT", "") or "")
    if not str(state):
        return
    try:
        state = state.resolve()
    except (OSError, RuntimeError):
        return
    if not _same_or_inside(resolved, state) or _same_or_inside(resolved, ws):
        return
    try:
        source_tree = state == Path(config.ROOT).resolve()
    except (OSError, RuntimeError, AttributeError):
        source_tree = False
    if source_tree:
        # The legacy default: STATE_ROOT is the source tree. Refuse its state entries only.
        try:
            first = resolved.relative_to(state).parts[0] if resolved != state else ""
        except ValueError:
            first = ""                              # a case variant: refuse, do not guess
        if first and first not in _STATE_NAMES and not first.startswith("reforge.db"):
            return
    raise UnsafePathError("ReTrace's state directory (projects database, mirrors, audit trail, "
                          "settings) is not analysable; only the workspace inside it is")


def _is_within(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def safe_resolve(path: str, *, must_exist: bool = True) -> Path:
    """Resolve a user-supplied path safely.

    - Rejects empty paths and raw traversal sequences.
    - Resolves symlinks/relatives via Path.resolve().
    - Enforces workspace confinement unless config.ALLOW_OUTSIDE_WORKSPACE is True.
    Raises UnsafePathError on any violation.
    """
    raw = (path or "").strip()
    if not raw:
        raise UnsafePathError("empty path")
    # Obvious traversal markers (checked on the raw input before resolution).
    if ".." in raw.replace("\\", "/").split("/"):
        raise UnsafePathError("traversal (..) not allowed")

    ws = workspace_dir().resolve()
    p = Path(raw)
    if not p.is_absolute():
        p = ws / p                                # relative paths are relative to the workspace
    try:
        resolved = p.resolve()
    except (OSError, RuntimeError) as exc:        # e.g. symlink loop
        raise UnsafePathError(f"path cannot be resolved: {exc}") from exc

    # ReTrace's own state is never a sample, whatever allowed root or permissive mode overlaps it.
    _reject_if_state(resolved, ws)

    # Allow-list first: the workspace, plus any root the operator has explicitly named.
    #
    # A deny-list at a security boundary can only enumerate what someone thought of. The one below
    # misses ~/.aws, ~/.config, ~/Library/Keychains, ~/.docker and /var, among others. Naming the
    # directories where samples actually live inverts that: everything not named is refused, and
    # the list of what to protect no longer has to be complete.
    if _is_within(resolved, ws) or _within_allowed_root(resolved):
        if must_exist and not resolved.is_file():
            raise UnsafePathError("file does not exist or is not a regular file")
        return resolved

    confined = not getattr(config, "ALLOW_OUTSIDE_WORKSPACE", False)
    if confined:
        roots = allowed_roots()
        extra = (" or one of the allowed roots: " + ", ".join(str(r) for r in roots)) if roots else ""
        raise UnsafePathError(
            f"the file must be inside the workspace ({ws}){extra}. "
            "Add its directory to `external_roots`, or move the sample into the workspace.")

    # Permissive mode (allow_outside_workspace=true, no allow-list): fall back to the deny-list.
    # Kept for the existing workflow of pointing at binaries already on the RE machine, and
    # structurally incomplete by nature - which is why it is no longer the default.
    _reject_if_deny_listed(resolved)

    if must_exist and not resolved.is_file():
        raise UnsafePathError("file does not exist or is not a regular file")
    return resolved
