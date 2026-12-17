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


#: What `foreign_project` answers for the workspace root itself or a directory above it, when
#: the caller treats those as foreign (the agent): they hold every project at once.
WORKSPACE_ITSELF = "(workspace)"
#: What it answers when a path cannot be resolved or checked at all; callers refuse it.
UNCHECKABLE = "(unresolvable)"
#: What `foreign_project_in_text` answers when the token that reaches the workspace (or above it)
#: is made only of path punctuation (`.`, `..`, `/`, `~`, `~/..`, `../..`): the caller can say how
#: to write a pattern or an operator so it is not read as a directory.
BARE_DIRECTORY = "(bare directory)"
#: Path-like tokens checked in one text before the check gives up and answers UNCHECKABLE.
MAX_TEXT_PATHS = 2048
_SPLIT = re.compile(r"""[\s"'`=,;|<>()\[\]{}]+""")


class PathScope:
    """One check's view of the workspace: its spellings, its resolved path, and (built on first
    need) the map from a directory's file identity to its real entry name. Built once per tool
    call, so checking many arguments does not scan the workspace once per argument."""

    def __init__(self, bases=()):
        import os

        self.ws = workspace_dir()                        # raises: the caller fails closed
        self.ws_real = self.ws.resolve()
        self._entries = None
        self.bases = [self.ws_real]
        for base in bases or ():
            try:
                b = Path(str(base)).expanduser()
                b = (b if b.is_absolute() else Path(os.getcwd()) / b).resolve()
            except (OSError, RuntimeError, ValueError):
                continue
            if b not in self.bases:
                self.bases.append(b)
        spellings = set()
        for root in (self.ws, self.ws_real):
            text = str(root).replace("\\", "/")
            text = re.sub(r"/+", "/", text).rstrip("/")
            if text:
                spellings.add(text)
        self.root_spellings = sorted(spellings, key=len, reverse=True)

    def _entry(self, first: str) -> str:
        """The real directory entry `first` names (a case variant maps to it), or `first`."""
        import os

        try:
            st = os.stat(self.ws_real / first)
        except (OSError, ValueError):
            return first
        if self._entries is None:
            self._entries = {}
            try:
                with os.scandir(self.ws_real) as it:
                    for entry in it:
                        try:
                            est = entry.stat(follow_symlinks=False)
                        except OSError:
                            continue
                        self._entries[(est.st_dev, est.st_ino)] = entry.name
            except OSError:
                pass
        return self._entries.get((st.st_dev, st.st_ino), first)

    def _anchor(self, resolved: Path):
        """The ancestor of `resolved` that is the workspace (by spelling, else file identity)."""
        import os

        try:
            resolved.relative_to(self.ws_real)
            return self.ws_real
        except ValueError:
            pass
        for ancestor in resolved.parents:
            try:
                if os.path.samefile(ancestor, self.ws_real):
                    return ancestor
            except OSError:
                continue
        return None

    def _above_workspace(self, resolved: Path) -> bool:
        """`resolved` is the workspace or a directory that contains it."""
        import os

        try:
            self.ws_real.relative_to(resolved)
            return True
        except ValueError:
            pass
        for candidate in (self.ws_real, *self.ws_real.parents):
            try:
                if os.path.samefile(candidate, resolved):
                    return True
            except OSError:
                continue
        return False

    def classify(self, resolved: Path, own_project: str, *, root_is_foreign: bool,
                 relative: bool = False) -> str:
        """The workspace entry other than `own_project` that `resolved` names or lies under;
        WORKSPACE_ITSELF for the workspace or a directory above it (when `root_is_foreign`);
        "" for the caller's own entry, a file directly in the workspace root, or anything
        outside the workspace. `relative`: the path was a relative one joined to a base here,
        so an entry that does not exist is not taken as one (`text/html` is not a path)."""
        anchor = self._anchor(resolved)
        if anchor is None:
            if root_is_foreign and self._above_workspace(resolved):
                return WORKSPACE_ITSELF
            return ""
        rest = resolved.parts[len(anchor.parts):]
        if not rest:
            return WORKSPACE_ITSELF if root_is_foreign else ""
        first = rest[0]
        entry_path = anchor / first
        exists = entry_path.exists()
        if relative and not exists:
            return ""
        if len(rest) == 1:
            # `ws/<name>` itself: a project's whole directory is that project's. A file directly
            # in the workspace root is no project's.
            if exists and not entry_path.is_dir():
                return ""
            if not exists and not is_project_id(first):
                return ""
        name = self._entry(first) if exists else first
        return name if name != own_project else ""

    def check(self, path, own_project: str, *, root_is_foreign: bool = False,
              base=None) -> tuple:
        """(foreign entry or "", the resolved path or None). UNCHECKABLE when it cannot be
        resolved and its text holds the workspace root's spelling."""
        raw = str(path)
        try:
            p = Path(expand_home(raw))
            relative = not p.is_absolute()
            if relative:
                p = Path(base or self.ws_real) / p
            resolved = p.resolve()
            return self.classify(resolved, own_project, root_is_foreign=root_is_foreign,
                                 relative=relative), resolved
        except (OSError, RuntimeError, ValueError):
            return (UNCHECKABLE if self.mentions_root(raw) else ""), None

    def mentions_root(self, text: str) -> bool:
        norm = _normalise_separators(text)
        return any(re.search(re.escape(s), norm, re.IGNORECASE) for s in self.root_spellings)


def _normalise_separators(text: str) -> str:
    """`\\` as `/`, runs of `/` as one, `/./` as `/`: so a spelling of the root is found however
    the separators were written. Length-preserving case handling is left to `re.IGNORECASE`
    (`str.casefold` turns `ß` into `ss` and shifts every offset after it)."""
    text = str(text or "").replace("\\", "/")
    text = re.sub(r"/+", "/", text)
    while "/./" in text:
        text = text.replace("/./", "/")
    return text


def foreign_project(path, own_project: str = "", *, root_is_foreign: bool = False,
                    scope: "PathScope | None" = None) -> str:
    """The workspace entry `path` names or lies under when that entry is not `own_project`.

    The one foreign-project check, shared by the API (`server.require_path_project`, which then
    lets through a project the caller can see) and the agent (`agent.path_arg_refusal`, which lets
    through nothing but the calling project's own directory). ``workspace/<name>`` and anything
    under it is project `name`'s data, whatever the spelling: ``..`` components and symbolic
    links are resolved first, and a case variant maps to the real directory entry. A file
    directly in the workspace root, or anything outside the workspace, answers "".
    `root_is_foreign` (the agent): the workspace root and every directory above it answer
    WORKSPACE_ITSELF, since they hold every project. A relative path is taken relative to the
    workspace, as `safe_resolve` takes it. A path that cannot be resolved answers UNCHECKABLE when
    it spells the workspace root, else ""; a workspace that cannot be found raises.
    """
    scope = scope or PathScope()
    return scope.check(path, own_project, root_is_foreign=root_is_foreign)[0]


#: What a path-like token (one holding a separator) made only of path punctuation is a directory
#: as, wherever it stands in a text: the home directory as a shell word (`~/`, `~/..`) or a step
#: up joined to a separator (`../`, `/..`, `../..`). A lone `.`, `/` or `//` inside a longer text
#: stays punctuation (a division, a comment, a regex escape whose backslash is also read as `/`),
#: and so do a `~` without a separator (`$1 ~ /re/`, `x & ~mask`) and a `..` word without one;
#: as an argument's whole value each of `.`, `..`, `/`, `~` is a directory
#: (`foreign_project_in_text`, `value`).
_DIRECTORY_PUNCT = re.compile(r"~(?:[/\\].*)?|.*(?:^|[/\\])\.\.(?:[/\\]|$).*", re.S)
#: `~` or `~user` followed by a separator or the end: the only spellings a shell expands.
_HOME_WORD = re.compile(r"~(?:[A-Za-z_][A-Za-z0-9._-]*)?(?=[/\\]|$)")


def expand_home(text: str, *, user_word: bool = False) -> str:
    """`text` with a leading home spelling expanded as a shell would: `~` alone, `~/...`,
    `~user/...`. `~Name` alone (a C++ destructor, an identifier) stays as written unless
    `user_word` (an argument that takes a path, where `~user` is that user's home). Never raises:
    an unknown user, or no home directory, leaves the text as it is."""
    import os

    t = str(text or "")
    m = _HOME_WORD.match(t) if t.startswith("~") else None
    if not m or (m.end() == len(t) and len(t) > 1 and not user_word):
        return t
    try:
        return os.path.expanduser(t)
    except Exception:  # noqa: BLE001 - no home: left as written
        return t


def is_bare_path(text: str) -> bool:
    """`text` (stripped) is made only of path punctuation (`.`, `/`, a backslash, `~`): `.`, `..`,
    `~`, `/`, `//`, `./`, `~/..` and the like, which a server reads as a directory."""
    whole = str(text or "").strip()
    return bool(whole) and not whole.strip("/\\.~")


def _tokens(text: str) -> set:
    """Every piece of `text` that could be a path: the whole text, shell words (POSIX and
    Windows rules), and pieces split at whitespace, quotes, `=`, `,`, `;`, `|` and brackets.
    `file:` URLs and percent-encoding are decoded; `\\` is also read as `/`."""
    import shlex
    from urllib.parse import unquote, urlparse

    raw = str(text or "")
    pieces = {raw, raw.strip()}
    for posix in (True, False):
        try:
            pieces.update(shlex.split(raw, posix=posix))
        except ValueError:
            pass
    pieces.update(_SPLIT.split(raw))
    out = set()
    for piece in pieces:
        piece = piece.strip().strip("\"'")
        if not piece:
            continue
        variants = {piece}
        if piece.lower().startswith("file:"):
            try:
                variants.add(unquote(urlparse(piece).path))
            except ValueError:
                pass
        if "%" in piece:
            variants.add(unquote(piece))
        if "\\" in piece:
            variants.add(piece.replace("\\", "/"))
        for v in variants:
            # A separator makes a piece path-like. A `~` without one is an operator or an
            # identifier (`=~`, `~mask`, `~CString`), not a home directory.
            if "/" in v or "\\" in v:
                out.add(v)
    return out


def foreign_project_in_text(text: str, own_project: str = "", *, scope: "PathScope | None" = None,
                            exempt=None, path_arg: bool = False, value: bool = False) -> str:
    """`foreign_project` for every path a string holds: the string itself, each word of a command
    line (``init <ws>/<other>/x.exe``, ``--in=<ws>/<other>``), each line of a script. Every
    path-like token is resolved against the workspace, this process's working directory and the
    bases of `scope` (an MCP server's own working directory); the workspace root and directories
    above it count as foreign. Then a lexical pass over the text with its separators normalised
    looks for the root's spelling followed by another entry.

    `value`: the text is one argument's whole value, so a value made only of path punctuation
    (`.`, `..`, `/`, `~`, `~/..`: the server's cwd, its parent, the root, the home directory) is a
    directory and is checked like one, whatever the argument is called (a `query` of `.` reaches
    a server that may take it as its cwd). `path_arg`: the argument takes a path, so a whole value
    `~user` is that user's home too (elsewhere `~Name` is an identifier). Inside a longer text,
    only tokens with a separator are path-like: a home shell word (`~/`, `~user/x`) and a `..`
    step joined to a separator (`../`, `/..`) are directories (`_DIRECTORY_PUNCT`); a lone `.`,
    `/`, `//`, a `~` operator and a `..` word without a separator are not. `exempt(resolved)` lets
    one file through (the project's target the operator chose). Answers the first foreign entry,
    WORKSPACE_ITSELF, BARE_DIRECTORY (WORKSPACE_ITSELF reached by a token made only of path
    punctuation), UNCHECKABLE (a token that cannot be resolved but spells the root, or more than
    MAX_TEXT_PATHS path-like tokens), or "".
    """
    import os

    scope = scope or PathScope()
    raw = str(text or "")
    tokens = _tokens(raw)
    whole = raw.strip()
    value = value or path_arg
    if value and is_bare_path(whole):
        tokens.add(whole)                        # a directory as a whole value: a server's cwd
    if path_arg and _HOME_WORD.fullmatch(whole):
        tokens.add(whole)                        # `~user` in a path argument: that user's home
    if len(tokens) > MAX_TEXT_PATHS:
        return UNCHECKABLE
    bases = list(scope.bases)
    try:
        cwd = Path(os.getcwd()).resolve()
        if cwd not in bases:
            bases.append(cwd)
    except (OSError, RuntimeError):
        pass
    # Bare tokens first: when a `~/..` word and the whole text both reach the workspace, the
    # answer names the word (BARE_DIRECTORY), which the caller can tell how to rewrite.
    for token in sorted(tokens, key=lambda t: (bool(t.strip("/\\.~")), t)):
        # A lone separator or `.` inside a longer text is punctuation (a division in a script),
        # not a directory; the argument's whole value, `~` and a `..` step are directories.
        bare = not token.strip("/\\.~")
        root_is_foreign = (not bare or (value and token in (whole, whole.replace("\\", "/")))
                           or _DIRECTORY_PUNCT.fullmatch(token) is not None)
        expanded = expand_home(token, user_word=path_arg and token == whole)
        absolute = Path(expanded).is_absolute() if token else False
        for base in ([None] if absolute else bases):
            name, resolved = scope.check(expanded, own_project,
                                         root_is_foreign=root_is_foreign, base=base)
            if name and not (resolved is not None and exempt and exempt(resolved)):
                return BARE_DIRECTORY if bare and name == WORKSPACE_ITSELF else name
    # Lexical pass: the root's spelling followed by an entry, however the separators were
    # written. Catches what tokenising missed.
    norm = _normalise_separators(raw)
    for spelling in scope.root_spellings:
        pattern = re.escape(spelling) + r"""(?=$|/|[\s"'`])(?:/([^/\s"'`<>|;,=]*))?(/?)"""
        for m in re.finditer(pattern, norm, re.IGNORECASE):
            name, slash = m.group(1) or "", m.group(2)
            end = re.search(r"""[\s"'`]|$""", norm[m.end():])
            token = norm[m.start():m.end() + (end.start() if end else 0)]
            if exempt:
                try:
                    if exempt(Path(token).resolve()):
                        continue
                except (OSError, RuntimeError, ValueError):
                    pass
            if not name:
                return WORKSPACE_ITSELF
            if name.casefold() == str(own_project or "").casefold():
                continue
            entry = scope.ws_real / name
            if slash or entry.is_dir() or (not entry.exists() and is_project_id(name)):
                return scope._entry(name) if entry.exists() else name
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
_STATE_NAMES = {"projects", "sessions", "jobs", "audit", "cache", "roles", "library", "settings.json",
                "servers_state.json", "mcp.servers.json", ".reforge_secrets.json",
                ".reforge_harness_token"}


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
    _reject_if_config(resolved, ws)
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
        if (first and first not in _STATE_NAMES and not first.startswith("reforge.db")
                and not first.startswith(".reforge_harness_token.")):
            return
    raise UnsafePathError("ReTrace's state directory (projects database, mirrors, audit trail, "
                          "settings) is not analysable; only the workspace inside it is")


#: ReTrace's credential files: refused by name wherever they are (batch 27, security S4).
_CREDENTIAL_PREFIXES = (".reforge_secrets.json", ".reforge_harness_token")


def _reject_if_config(resolved: Path, ws: Path) -> None:
    """Refuse ReTrace's configuration as a sample (batch 27).

    * The secrets store, its lock and temporary copies, and the harness token, by NAME, wherever
      they are: in the workspace too, under `external_roots` or `allow_outside_workspace`.
    * `settings.json` by PATH: the config directory's, the state directory's and the source
      checkout's (a client application's own `settings.json` elsewhere stays analysable).
    * Anything else in the config directory, unless it is also in the workspace (the config
      directory may hold the default workspace when it doubles as the state directory).
    `external_roots` naming a parent of any of them (the home folder) does not open them."""
    name = resolved.name.lower()
    if name.startswith(_CREDENTIAL_PREFIXES):
        raise UnsafePathError("ReTrace's secrets store and harness token are not analysable")
    folders = []
    for attr in ("CONFIG_DIR", "STATE_ROOT", "ROOT"):
        value = getattr(config, attr, "")
        if value:
            try:
                folders.append(Path(value).resolve())
            except (OSError, RuntimeError):
                continue
    if name == "settings.json" and any(_same_dir(resolved.parent, f) for f in folders):
        raise UnsafePathError("ReTrace's settings file is not analysable")
    config_dir = folders[0] if folders and getattr(config, "CONFIG_DIR", "") else None
    if config_dir is None or (len(folders) > 1 and _same_dir(config_dir, folders[1])):
        return            # the config directory is the state directory: `_reject_if_state` rules
    if _same_or_inside(resolved, config_dir) and not _same_or_inside(resolved, ws):
        raise UnsafePathError("ReTrace's config directory (settings and the secrets store) is "
                              "not analysable")


def _same_dir(a: Path, b: Path) -> bool:
    import os

    if a == b:
        return True
    try:
        return os.path.samefile(a, b)
    except OSError:
        return False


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
