"""The analyst library (batch 26): skills and custom roles the analyst writes, with versions.

One store, two kinds of item, two scopes (owner decisions S1, S2, S3 and U3(a)):

* a **skill** is guidance text a role loads when it needs it, through `vuln_checklist(<name>)`.
  It is text only: no script, no server, nothing it can unlock (`SKILL_KEYS`);
* a **role** is a team role the lead can delegate to, loaded by `team.load_roles` exactly like a
  role file (`ROLE_KEYS`): no model, no approval, no policy key. Bindings come from the model
  settings only (ADR 0009 item 1);
* **install** items are written with `settings:write`; **project** items with `project:write`,
  and are never read outside their project: no listing, no run and no name precedence of another
  project ever reaches them (`active` reads one project's directory, by id).

On disk, under the state directory (never the workspace the analysis tools and the target's run
copy work in):

    library/install/<kind>/<name>/            install items
    library/project/<pid>/<kind>/<name>/      one project's items
        versions/0001.md ...                  every saved text, append-only, never rewritten
        meta.json                             current version, per-version sha256, author,
                                              time and note, deleted flag

Every path is built from grammar-checked names only (`SKILL_NAME`, `ROLE_NAME`, the project-id
grammar); no link is followed on the way down (`_item_dir`) or when a file is opened
(`O_NOFOLLOW`), and the resolved directory must stay inside `library/`. A save takes the item's
lock and creates its version file with `O_EXCL`, so two concurrent saves never write the same
version; `meta.json` is replaced atomically.

A text is checked whole at save time (`validate`): grammar and size bounds, known front-matter
keys only, English (`language.italian_in`), nothing `redact` would mask, no URL carrying
credentials, no hidden character (`hidden_at`). Refusals say which rule and which line, never
what the line says. At load time (`active`) the stored text must still hash to the digest
`meta.json` records, still parse under the same key and bound rules and still hold no hidden
character; an item that does not is left out and named in `errors`.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import re
import stat
import tempfile
import threading
import time
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

log = logging.getLogger("reforge.library")

KIND_SKILL, KIND_ROLE = "skill", "role"
KINDS = (KIND_SKILL, KIND_ROLE)
SCOPE_INSTALL, SCOPE_PROJECT = "install", "project"
SCOPES = (SCOPE_INSTALL, SCOPE_PROJECT)

#: A skill's name: a lowercase letter, then 1 to 47 lowercase letters, digits, `_` or `-`.
SKILL_NAME = re.compile(r"^[a-z][a-z0-9_-]{1,47}$")
#: A role's name: the grammar of a role binding key (`role_models.KEY_RE`, batch 24), so every
#: library role can be bound on its own.
ROLE_NAME = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
#: Never a role's name: the binding keys that are not roles (`role_models.ROLE_KEYS`) and
#: `single`, the name a single-agent run's loads are recorded under (`agent._library_who`).
RESERVED_ROLE_NAMES = ("lead", "*", "single")

DESCRIPTION_MAX = 200
#: The Markdown body, in UTF-8 bytes.
BODY_MAX_BYTES = 16 * 1024
#: The front matter, in UTF-8 bytes: five short keys and their lists fit many times over.
FRONT_MAX_BYTES = 4 * 1024
TEXT_MAX_BYTES = BODY_MAX_BYTES + FRONT_MAX_BYTES + 16
NOTE_MAX = 200
#: Entries in one front-matter list (roles, classes, servers, skills).
LIST_MAX = 24
#: Versions one item may have (`versions/NNNN.md`); a save beyond is refused (422).
VERSIONS_MAX = 200
#: Items one scope may hold (an install's, or one project's; skills and roles together).
ITEMS_MAX = 500
#: Seconds a write waits for another writer of the same item before it gives up (503).
LOCK_WAIT_S = 5.0
#: The highest `max_steps` a stored role is loaded with (the save checks the lead's limit).
_LOAD_STEPS_MAX = 100_000
#: `meta.json` larger than this is not read (9,999 versions with notes fit).
META_MAX_BYTES = 8 * 1024 * 1024
#: The step limit a library role may ask for when `max_agent_steps` sets none (0).
ROLE_MAX_STEPS_CEILING = 200

#: The only front-matter keys each kind may have. Anything else is refused at save, so a key that
#: would route a role to a model, approve a call or change a policy cannot be smuggled in.
SKILL_KEYS = ("name", "description", "roles", "classes")
ROLE_KEYS = ("name", "description", "servers", "max_steps", "skills")
KEYS = {KIND_SKILL: SKILL_KEYS, KIND_ROLE: ROLE_KEYS}

#: Where a library role's text came from, as its delegation report and the report say it
#: (`team.role_identity`), extending batch 23's `team.ORIGIN_*`.
ORIGIN = {SCOPE_INSTALL: "analyst library (install)", SCOPE_PROJECT: "analyst library (project)"}

#: A CWE id as a class (the Library editor's own check: `CWE-` and a number without a leading 0).
_CWE = re.compile(r"^CWE-[1-9][0-9]{0,5}$")
#: Credentials before a host: `https://user:pass@host/`, `ftp://user@host`, and the same without
#: a scheme, `user:pass@host` (role_models.CREDENTIAL_RE's second form, bounded to one token so a
#: sentence with a colon and an e-mail address is not one).
_CREDENTIAL_URL = re.compile(
    r"\b[a-z][a-z0-9+.-]{0,31}://[^\s/@?#]+@"
    r"|(?<![^\s(<\[\"'`])[^\s:/@?#()<>\[\]\"'`]+:[^\s/@?#()<>\[\]\"'`]+@[A-Za-z0-9][A-Za-z0-9.-]*",
    re.I)
#: The characters that read one way to the analyst and another to the model: C0 controls but tab,
#: newline and carriage return; DEL and C1; redaction's invisible class (zero-width, bidirectional
#: controls, variation selectors, tag characters); and every character of Unicode category Cf
#: (format), Co (private use) or Cn (unassigned), checked one by one (`hidden_at`). U+2028,
#: U+2029 and U+0085 are line breaks to YAML and to many readers: refused too.
_HIDDEN_CLASS = None
#: Line breaks a one-line field may not hold (YAML reads U+0085, U+2028 and U+2029 as breaks).
_LINE_BREAKS = ("\n", "\r", "\x85", "\u2028", "\u2029")
#: A plain token that may be named in a refusal (a front-matter key, a server name).
_SHOWABLE = re.compile(r"^[A-Za-z0-9_-]{1,40}$")
_FRONT = re.compile(r"\A---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|\Z)", re.S)
_VERSION_FILE = re.compile(r"^(\d{4})\.md$")

#: Held only for short, non-blocking work (the item count before a new item); never while a
#: writer waits for another (`_item_lock` waits on the file lock alone).
_LOCK = threading.RLock()
#: Bumped by every write in this process: cached views (`active`) are rebuilt after it.
_GENERATION = [0]


class Invalid(ValueError):
    """A text, name or note that may not be saved: `messages` say why (422)."""

    def __init__(self, messages: list[str]):
        self.messages = [str(m) for m in messages if str(m)] or ["invalid library item"]
        super().__init__("; ".join(self.messages))


class NotFound(LookupError):
    """No such item (or version) in this scope: 404."""


class Conflict(ValueError):
    """The item cannot take this write (version limit, unreadable record): 409."""


class UnsafePath(OSError):
    """A link, or a path leaving `library/`, where an item's directory should be."""


class Busy(RuntimeError):
    """Another writer held the item (or the project's removal held the project) for longer than
    `LOCK_WAIT_S`: 503, try again."""


def _hidden_re() -> re.Pattern:
    global _HIDDEN_CLASS
    if _HIDDEN_CLASS is None:
        from . import redact
        _HIDDEN_CLASS = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029"
                                   + redact._INVISIBLE_CLASS + "]")
    return _HIDDEN_CLASS


def hidden_at(text: str) -> int | None:
    """The index of the first hidden character in `text` (see `_HIDDEN_CLASS`), or None."""
    m = _hidden_re().search(text)
    first = m.start() if m else None
    for i, ch in enumerate(text if first is None else text[:first]):
        if ord(ch) >= 0x80 and unicodedata.category(ch) in ("Cf", "Co", "Cn"):
            return i
    return first


@dataclass(frozen=True)
class Item:
    """One item's current version, as a run reads it."""
    kind: str
    name: str
    scope: str
    version: int
    sha256: str
    meta: dict[str, Any] = field(hash=False, compare=False)
    body: str = field(hash=False, compare=False, default="")

    def record(self) -> dict[str, Any]:
        """What a run records of a load (contract: {kind, name, scope, version, sha256})."""
        return {"kind": self.kind, "name": self.name, "scope": self.scope,
                "version": self.version, "sha256": self.sha256}


# --------------------------------------------------------------------------- names and paths
def valid_name(kind: str, name: Any) -> bool:
    """Whether `name` is in `kind`'s grammar: what may become a path component. A reserved name
    (`RESERVED_ROLE_NAMES`) is in the grammar and refused by the save's rules (422)."""
    if not isinstance(name, str):
        return False
    if kind == KIND_SKILL:
        return SKILL_NAME.fullmatch(name) is not None
    if kind == KIND_ROLE:
        return ROLE_NAME.fullmatch(name) is not None
    return False


def _project_id(project: Any) -> str:
    """A project id from an id or a session, "" for none. Raises NotFound for anything that is
    not a well-formed id: it never becomes part of a path."""
    if project is None or project == "":
        return ""
    pid = project if isinstance(project, str) else str(getattr(project, "id", "") or "")
    from . import workspace
    if not workspace.is_project_id(pid):
        raise NotFound("no such project")
    return pid


def _check_address(scope: str, kind: str, name: str, project: Any) -> str:
    if scope not in SCOPES or kind not in KINDS or not valid_name(kind, name):
        raise NotFound("no such library item")
    pid = _project_id(project)
    if scope == SCOPE_PROJECT and not pid:
        raise NotFound("no such library item")
    return pid if scope == SCOPE_PROJECT else ""


def root() -> Path:
    from . import config
    return Path(config.STATE_ROOT) / "library"


def _scope_parts(scope: str, pid: str) -> list[str]:
    return [SCOPE_INSTALL] if scope == SCOPE_INSTALL else [SCOPE_PROJECT, pid]


def _within(path: Path, base: Path) -> bool:
    real, top = os.path.realpath(path), os.path.realpath(base)
    return real == top or real.startswith(top.rstrip(os.sep) + os.sep)


def _walk(parts: list[str], *, create: bool) -> Path | None:
    """`library/<parts...>`, every component checked on the way: never a link, always a directory,
    created owner-only when `create`. None when a component is missing and `create` is false."""
    base = root()
    if os.path.islink(base):
        raise UnsafePath("the library directory is a symbolic link")
    if not base.exists():
        if not create:
            return None
        base.parent.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(FileExistsError):
            os.mkdir(base, 0o700)
    cur = base
    for part in parts:
        if not part or part in (".", "..") or "/" in part or "\\" in part or "\x00" in part:
            raise UnsafePath("not a path component")
        nxt = cur / part
        try:
            st = os.lstat(nxt)
        except FileNotFoundError:
            if not create:
                return None
            with contextlib.suppress(FileExistsError):
                os.mkdir(nxt, 0o700)
            st = os.lstat(nxt)
        if stat.S_ISLNK(st.st_mode):
            raise UnsafePath("a symbolic link inside the library")
        if not stat.S_ISDIR(st.st_mode):
            raise UnsafePath("not a directory inside the library")
        cur = nxt
    if not _within(cur, base):
        raise UnsafePath("outside the library")
    return cur


def _item_dir(scope: str, kind: str, name: str, pid: str, *, create: bool) -> Path | None:
    return _walk(_scope_parts(scope, pid) + [kind, name], create=create)


def _read_file(path: Path, limit: int) -> bytes:
    """A regular file's bytes, opened without following a link; at most `limit` bytes, else
    OSError."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError("not a regular file")
        if st.st_size > limit:
            raise OSError("file too large")
        chunks, left = [], limit + 1
        while left > 0:
            chunk = os.read(fd, min(65536, left))
            if not chunk:
                break
            chunks.append(chunk)
            left -= len(chunk)
        data = b"".join(chunks)
        if len(data) > limit:
            raise OSError("file too large")
        return data
    finally:
        os.close(fd)


def _write_new(path: Path, data: bytes) -> None:
    """Create `path` (never existing, never through a link) holding `data`, owner-only."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    try:
        view = memoryview(data)
        while view:
            n = os.write(fd, view)
            view = view[n:]
        os.fsync(fd)
    finally:
        os.close(fd)


def _replace(path: Path, data: bytes) -> None:
    """Write `data` to `path` atomically: a private temporary file in the same directory, then a
    rename over it (a link at `path` is replaced, never followed)."""
    fd, tmp = tempfile.mkstemp(prefix=".meta-", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


_THREAD_LOCKS: dict[str, threading.Lock] = {}


@contextlib.contextmanager
def _file_lock(path: Path, *, shared: bool = False):
    """An advisory lock on `path` (created owner-only, never through a link), exclusive unless
    `shared`, taken without blocking and retried for `LOCK_WAIT_S` seconds, then Busy. Two
    writers of one item take turns; no process-wide lock is held while waiting. `flock` locks
    belong to the open file, so two threads of this process exclude each other as two processes
    do. Without `fcntl` (not POSIX), a per-path thread lock with the same bounded wait."""
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    try:
        try:
            import fcntl
        except ImportError:  # pragma: no cover - not POSIX
            with _LOCK:
                lock = _THREAD_LOCKS.setdefault(str(path), threading.Lock())
            if not lock.acquire(timeout=LOCK_WAIT_S):
                raise Busy("another write of this library item is in progress") from None
            try:
                yield
            finally:
                lock.release()
            return
        mode = (fcntl.LOCK_SH if shared else fcntl.LOCK_EX) | fcntl.LOCK_NB
        deadline = time.monotonic() + LOCK_WAIT_S
        while True:
            try:
                fcntl.flock(fd, mode)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise Busy("another write of this library item is in progress") from None
                time.sleep(0.01)
        yield
    finally:
        os.close(fd)


def _item_lock(directory: Path):
    return _file_lock(directory / ".lock")


@contextlib.contextmanager
def _project_guard(scope: str, pid: str):
    """For a project item's write: the project's lock, shared (writes of different items run
    side by side; `remove_project` takes it exclusive), and the project not deleted, checked
    under it. A save racing the project's hard delete either finishes before the removal starts
    or is refused: it never recreates a removed project's library."""
    if scope != SCOPE_PROJECT:
        yield
        return
    parent = _walk([SCOPE_PROJECT], create=True)
    assert parent is not None
    with _file_lock(parent / f".{pid}.lock", shared=True):
        from . import workspace
        if workspace.is_deleted(pid):
            raise NotFound("no such project")
        yield


# --------------------------------------------------------------------------- parsing
class _UniqueKeyLoader:
    """A YAML safe loader that refuses a key given twice (a second `name:` hidden below the
    first would otherwise win silently)."""

    _cls = None

    @classmethod
    def get(cls):
        if cls._cls is None:
            import yaml

            class Loader(yaml.SafeLoader):
                pass

            def mapping(loader, node, deep=False):
                seen = set()
                for key_node, _value in node.value:
                    key = loader.construct_object(key_node, deep=deep)
                    try:
                        hash(key)
                    except TypeError:
                        raise yaml.constructor.ConstructorError(
                            None, None, "a key is not a plain value", key_node.start_mark
                        ) from None
                    if key in seen:
                        raise yaml.constructor.ConstructorError(
                            None, None, "a key is given twice", key_node.start_mark)
                    seen.add(key)
                return yaml.SafeLoader.construct_mapping(loader, node, deep=deep)

            Loader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, mapping)
            cls._cls = Loader
        return cls._cls


def split(text: str) -> tuple[dict[str, Any], str]:
    """(front matter, body) of an item's text. Raises Invalid when there is no front matter, it
    is not a YAML mapping, or it gives a key twice."""
    import yaml
    m = _FRONT.match(text)
    if not m:
        raise Invalid(["the text must start with front matter between two '---' lines"])
    if len(m.group(1).encode("utf-8")) > FRONT_MAX_BYTES:
        raise Invalid([f"the front matter is longer than {FRONT_MAX_BYTES} bytes"])
    try:
        meta = yaml.load(m.group(1), Loader=_UniqueKeyLoader.get())  # noqa: S506 - SafeLoader subclass
    except (RecursionError, TypeError, ValueError):
        raise Invalid(["the front matter is not valid YAML"]) from None
    except yaml.YAMLError as exc:
        line = getattr(getattr(exc, "problem_mark", None), "line", None)
        where = f" (front matter line {line + 1})" if isinstance(line, int) else ""
        twice = "given twice" in str(exc)
        raise Invalid([("a front-matter key is given twice" if twice
                        else "the front matter is not valid YAML") + where]) from None
    if meta is None:
        meta = {}
    if not isinstance(meta, dict):
        raise Invalid(["the front matter must be a mapping of keys to values"])
    return meta, text[m.end():]


def _show(token: Any) -> str:
    """A key or server name as a refusal may name it: only a plain token, else a placeholder."""
    return token if isinstance(token, str) and _SHOWABLE.fullmatch(token) else "(not shown)"


def _str_field(meta: dict[str, Any], key: str, errors: list[str], *, required: bool,
               limit: int) -> str:
    value = meta.get(key)
    if value is None:
        if required:
            errors.append(f"{key}: required")
        return ""
    if not isinstance(value, str):
        errors.append(f"{key}: must be text")
        return ""
    value = value.strip()
    if required and not value:
        errors.append(f"{key}: required")
    if any(b in value for b in _LINE_BREAKS):
        errors.append(f"{key}: must be one line")
    elif hidden_at(value) is not None:
        # A YAML escape (`"\u200b"`, `"\U000E0041"`) puts in the value what the text does not show.
        errors.append(f"{key}: contains a control, zero-width, bidirectional or other invisible "
                      "character")
    if len(value) > limit:
        errors.append(f"{key}: at most {limit} characters")
    return value


def _list_field(meta: dict[str, Any], key: str, errors: list[str], check, what: str
                ) -> list[str]:
    value = meta.get(key)
    if value is None:
        return []
    if not isinstance(value, list):
        errors.append(f"{key}: must be a list")
        return []
    if len(value) > LIST_MAX:
        errors.append(f"{key}: at most {LIST_MAX} entries")
        value = value[:LIST_MAX]
    out: list[str] = []
    for i, v in enumerate(value, 1):
        if not isinstance(v, str) or not check(v.strip()):
            errors.append(f"{key}: entry {i} is not {what}")
            continue
        if v.strip() not in out:
            out.append(v.strip())
    return out


def _structure(kind: str, meta: dict[str, Any], body: str, errors: list[str], *,
               steps_max: int | None = None) -> dict[str, Any]:
    """Keys, types, grammar and bounds of one parsed text: what is checked at save AND at load.
    Returns the clean front matter. `steps_max`: the highest `max_steps` (at save, the lead's
    limit, `max_steps_ceiling`; at load any positive number: `team.role_step_limit` caps it, and
    a lowered setting must not make a saved role vanish)."""
    unknown = [k for k in meta if k not in KEYS[kind]]
    if unknown:
        shown = ", ".join(sorted({_show(k) for k in unknown}))
        errors.append(f"unknown front-matter key{'s' if len(unknown) > 1 else ''}: {shown} "
                      f"(a {kind} takes only: {', '.join(KEYS[kind])})")
    clean: dict[str, Any] = {}
    name = meta.get("name")
    if isinstance(name, str) and name in RESERVED_ROLE_NAMES:
        errors.append("name: reserved (the lead, the fallback binding and the single agent)")
    elif not valid_name(kind, name):
        errors.append("name: " + ("a lowercase letter, then 1 to 47 lowercase letters, digits, "
                                  "_ or -" if kind == KIND_SKILL else
                                  "a lowercase letter, then up to 31 lowercase letters, digits, "
                                  "_ or -"))
    else:
        clean["name"] = name
    clean["description"] = _str_field(meta, "description", errors, required=True,
                                      limit=DESCRIPTION_MAX)
    if kind == KIND_SKILL:
        clean["roles"] = _list_field(meta, "roles", errors,
                                     lambda v: valid_name(KIND_ROLE, v), "a role name")
        clean["classes"] = _list_field(meta, "classes", errors, _class_ok,
                                       "a checklist key or a CWE id (CWE-120)")
    else:
        before = len(errors)
        clean["servers"] = _list_field(meta, "servers", errors,
                                       lambda v: bool(re.fullmatch(r"[A-Za-z0-9_-]{1,64}", v)),
                                       "a server name")
        if not clean["servers"] and len(errors) == before:
            errors.append("servers: name at least one configured MCP server")
        steps = meta.get("max_steps")
        top = steps_max if steps_max is not None else _LOAD_STEPS_MAX
        if steps is not None and (isinstance(steps, bool) or not isinstance(steps, int)
                                  or not 1 <= steps <= top):
            errors.append(f"max_steps: a whole number from 1 to {top}")
        elif steps is not None:
            clean["max_steps"] = steps
        clean["skills"] = _list_field(meta, "skills", errors,
                                      lambda v: valid_name(KIND_SKILL, v), "a skill name")
    if not body.strip():
        errors.append("the body (the Markdown after the front matter) is empty")
    if len(body.encode("utf-8")) > BODY_MAX_BYTES:
        errors.append(f"the body is longer than {BODY_MAX_BYTES} bytes")
    return clean


def _class_ok(value: str) -> bool:
    if _CWE.fullmatch(value):
        return True
    from . import knowledge
    return knowledge.exact_class(value) is not None


def max_steps_ceiling() -> int:
    """The step limit a library role may declare: the lead's own limit (`max_agent_steps`), as
    `team.role_step_limit` caps it anyway, or `ROLE_MAX_STEPS_CEILING` when that sets none."""
    from . import config
    try:
        lead = int(getattr(config, "MAX_AGENT_STEPS", 40))
    except (TypeError, ValueError):
        lead = 40
    return lead if lead > 0 else ROLE_MAX_STEPS_CEILING


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, max(0, index)) + 1


def content_problems(text: str, label: str = "the text") -> list[str]:
    """Rules on what a text says, for an item's text and a save note: no hidden characters,
    English only, nothing that looks like a secret, no URL with credentials. Each message names
    the rule and the line, never what the line says."""
    from . import language, redact
    out: list[str] = []
    at = hidden_at(text)
    if at is not None:
        out.append(f"{label} contains a control, zero-width, bidirectional or other invisible "
                   f"character (line {_line_of(text, at)})")
    line = language.italian_line(text)
    if line is not None:
        out.append(f"{label} must be in English (owner decision S3): line {line} reads as "
                   "Italian")
    try:
        masked = redact.redact(text, profile="ingest")
    except Exception:  # noqa: BLE001 - what cannot be checked is not saved
        out.append(f"{label} could not be checked for secrets")
    else:
        if masked != text:
            at = next((i for i, (a, b) in enumerate(zip(text, masked, strict=False)) if a != b),
                      min(len(text), len(masked)))
            out.append(f"{label} contains what looks like a secret (line {_line_of(text, at)}); "
                       "remove it: library text reaches the model (a keyword such as password "
                       "followed by a value reads as a secret)")
    m = _CREDENTIAL_URL.search(text)
    if m:
        out.append(f"{label} contains a URL with credentials (line {_line_of(text, m.start())})")
    return out


def validate(kind: str, name: str, text: Any, *, scope: str, project: Any = None,
             servers: Any = None, note: Any = None) -> dict[str, Any]:
    """The clean front matter of `text` as `<scope>/<kind>/<name>`, or Invalid with every reason.

    `servers`: the configured MCP server names a role's `servers` must be among (`None`: the
    catalogue `configured_servers` reads)."""
    errors: list[str] = []
    if kind not in KINDS:
        raise Invalid(["kind: skill or role"])
    if not isinstance(text, str):
        raise Invalid(["text: required, a string"])
    if len(text.encode("utf-8")) > TEXT_MAX_BYTES:
        raise Invalid([f"the text is longer than {TEXT_MAX_BYTES} bytes (front matter at most "
                       f"{FRONT_MAX_BYTES}, body at most {BODY_MAX_BYTES})"])
    if note is not None:
        if not isinstance(note, str):
            errors.append("note: must be text")
        else:
            if len(note) > NOTE_MAX:
                errors.append(f"note: at most {NOTE_MAX} characters")
            if any(b in note for b in _LINE_BREAKS):
                errors.append("note: must be one line")
            errors += content_problems(note, "the note")
    errors += content_problems(text)
    try:
        meta, body = split(text)
    except Invalid as exc:
        raise Invalid(errors + exc.messages) from None
    clean = _structure(kind, meta, body, errors, steps_max=max_steps_ceiling())
    if clean.get("description"):
        # The value as parsed: a YAML escape can spell in it what the raw text does not show.
        errors += [p for p in content_problems(clean["description"], "the description")
                   if "invisible" not in p]
    if clean.get("name") and clean["name"] != name:
        errors.append("name: the front matter's name must be the name in the address")
    if valid_name(kind, name):
        errors += _name_taken(kind, name, scope, project)
    if kind == KIND_ROLE and valid_name(KIND_ROLE, name):
        known = set(configured_servers() if servers is None else servers)
        missing = [s for s in clean.get("servers") or [] if s not in known]
        if missing:
            errors.append("servers: not a configured MCP server: "
                          + ", ".join(_show(s) for s in missing[:8]))
    if errors:
        raise Invalid(list(dict.fromkeys(errors)))
    return clean


def _name_taken(kind: str, name: str, scope: str, project: Any) -> list[str]:
    """Why `name` may not be saved as a `kind` in `scope` (lead decision, batch 26): for a skill,
    a built-in checklist key or alias (vuln_checklist finds the checklists first; a role is never
    looked up there), a built-in role (and, for a role, a role file in the state directory: a
    built-in role is overridden only by a file), `lead`, `*` or `single`, or
    an item of the other kind in the same scope (a name is unique within one scope). The same
    name at install and project level is allowed: the project item wins in its project."""
    from . import knowledge, team
    out: list[str] = []
    if name in RESERVED_ROLE_NAMES:
        return out          # `_structure` refuses it already
    if kind == KIND_SKILL and knowledge.checklist_name_taken(name):
        out.append("name: a built-in checklist already answers to this name; choose another "
                   "(built-in checklists are found first)")
    taken = team.file_role_names()
    if name in taken and (kind == KIND_ROLE or taken[name].startswith("built-in")):
        out.append(f"name: a {taken[name]} already has this name; a library item never "
                   "replaces one")
    other = KIND_ROLE if kind == KIND_SKILL else KIND_SKILL
    pid = project if scope == SCOPE_PROJECT else ""
    try:
        directory = _item_dir(scope, other, name, pid, create=False) \
            if valid_name(other, name) else None
        meta = _read_meta(directory) if directory is not None else None
    except (OSError, ValueError):
        meta = {"deleted": False}            # unreadable: taken, never overwritten by a guess
    if meta is not None and not meta.get("deleted"):
        out.append(f"name: a {other} in the {scope} library already has this name; a name is "
                   "unique within one scope")
    return out


def configured_servers() -> list[str]:
    """The MCP servers this install knows: the running host's catalogue when the server has one,
    else the catalogue file, else the servers the shipped roles name."""
    import sys
    host = getattr(sys.modules.get(__package__ + ".server"), "host", None)
    if host is not None:
        try:
            return sorted(str(n) for n in host.server_names())
        except Exception:  # noqa: BLE001 - a host that cannot list itself: the files below
            log.debug("the MCP host did not list its servers", exc_info=True)
    names: set = set()
    try:
        from . import config
        path = Path(getattr(config, "SERVERS_CONFIG", ""))
        if path.is_file():
            data = json.loads(path.read_text(encoding="utf-8"))
            names.update(str(k) for k in (data.get("mcpServers", data) or {})
                         if not str(k).startswith("_"))
    except Exception:  # noqa: BLE001 - an unreadable catalogue: the shipped roles' servers
        log.debug("the MCP server catalogue was not read", exc_info=True)
    if not names:
        try:
            from . import team
            for role in team.builtin_roles().values():
                names.update(role.get("servers") or [])
        except Exception:  # noqa: BLE001 - no catalogue at all: no server is configured
            log.debug("the built-in roles' servers were not read", exc_info=True)
    return sorted(names)


# --------------------------------------------------------------------------- the record
def _read_meta(directory: Path) -> dict[str, Any] | None:
    try:
        raw = _read_file(directory / "meta.json", META_MAX_BYTES)
    except FileNotFoundError:
        return None
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("versions"), list):
        raise ValueError("meta.json is not an item record")
    return data


def _version_path(directory: Path, n: int) -> Path:
    return directory / "versions" / f"{n:04d}.md"


def _version_bytes(directory: Path, n: int) -> bytes:
    versions = _walk_existing(directory / "versions")
    return _read_file(versions / f"{n:04d}.md", TEXT_MAX_BYTES)


def _walk_existing(path: Path) -> Path:
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise UnsafePath("not a directory inside the library")
    return path


def _entry(meta: dict[str, Any], n: int) -> dict[str, Any] | None:
    for v in meta.get("versions") or []:
        if isinstance(v, dict) and v.get("n") == n:
            return v
    return None


def _append(scope: str, kind: str, name: str, pid: str, data: bytes, *, author: str,
            note: str | None, restored_from: int | None = None) -> dict[str, Any]:
    """Append one version under the project's guard and the item's lock; returns the new meta.
    Refused (Invalid) beyond `VERSIONS_MAX` versions, or for a new item beyond `ITEMS_MAX` in
    its scope."""
    with _project_guard(scope, pid):
        with _LOCK:
            directory = _item_dir(scope, kind, name, pid, create=False)
            if directory is None:
                if _scope_count(scope, pid) >= ITEMS_MAX:
                    raise Invalid([f"this library already holds {ITEMS_MAX} items (skills and "
                                   "roles together); delete one before adding another"])
                directory = _item_dir(scope, kind, name, pid, create=True)
        assert directory is not None
        _walk(_scope_parts(scope, pid) + [kind, name, "versions"], create=True)
        with _item_lock(directory):
            return _append_locked(directory, scope, kind, name, data, author=author, note=note,
                                  restored_from=restored_from)


def _scope_count(scope: str, pid: str) -> int:
    """Items in one scope, both kinds, deleted ones included (their versions stay on disk)."""
    n = 0
    for kind in KINDS:
        directory = _walk(_scope_parts(scope, pid) + [kind], create=False)
        if directory is None:
            continue
        with os.scandir(directory) as it:
            n += sum(1 for e in it if valid_name(kind, e.name))
    return n


def _append_locked(directory: Path, scope: str, kind: str, name: str, data: bytes, *,
                   author: str, note: str | None, restored_from: int | None) -> dict[str, Any]:
    try:
        meta = _read_meta(directory)
    except (OSError, ValueError) as exc:
        raise Conflict("the item's record cannot be read; nothing was saved") from exc
    meta = meta or {"kind": kind, "name": name, "scope": scope, "created": time.time(),
                    "versions": []}
    taken = {v.get("n") for v in meta["versions"] if isinstance(v, dict)}
    n = max([0] + [x for x in taken if isinstance(x, int)]) + 1
    while True:
        if n > VERSIONS_MAX:
            raise Invalid([f"this item has reached {VERSIONS_MAX} versions; save the text "
                           "under a new name"])
        try:
            _write_new(_version_path(directory, n), data)
            break
        except FileExistsError:
            n += 1          # a version file no record names: never overwritten, skipped
    now = time.time()
    entry: dict[str, Any] = {"n": n, "sha256": hashlib.sha256(data).hexdigest(),
                             "size": len(data), "author": author, "ts": now}
    if note:
        entry["note"] = note
    if restored_from is not None:
        entry["restored_from"] = restored_from
    meta["versions"].append(entry)
    meta.update(current=n, deleted=False, updated=now, updated_by=author)
    _replace(directory / "meta.json", json.dumps(meta, indent=1).encode("utf-8"))
    _GENERATION[0] += 1
    return meta


def _author(principal: Any) -> str:
    subject = str(getattr(principal, "subject", "") or principal or "")
    return subject[:120] or "unknown"


def save(scope: str, kind: str, name: str, text: Any, *, principal: Any = None,
         project: Any = None, note: Any = None, servers: Any = None) -> dict[str, Any]:
    """Validate and append `text` as the item's next version. Returns its view (`describe`)."""
    pid = _check_address(scope, kind, name, project)
    validate(kind, name, text, scope=scope, project=pid, servers=servers, note=note)
    meta = _append(scope, kind, name, pid, text.encode("utf-8"), author=_author(principal),
                   note=(note.strip() or None) if isinstance(note, str) else None)
    return summary(describe(meta, scope=scope, kind=kind, name=name))


def restore(scope: str, kind: str, name: str, version: Any, *, principal: Any = None,
            project: Any = None, note: Any = None, servers: Any = None) -> dict[str, Any]:
    """A new version copied from version `version`: old versions never change. The copy is
    checked again under today's rules (a server since removed, a checklist since added)."""
    pid = _check_address(scope, kind, name, project)
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise Invalid(["version: a version number"])
    old = read_version(scope, kind, name, version, project=pid)
    validate(kind, name, old["text"], scope=scope, project=pid, servers=servers, note=note)
    meta = _append(scope, kind, name, pid, old["text"].encode("utf-8"),
                   author=_author(principal),
                   note=(note.strip() or None) if isinstance(note, str) else None,
                   restored_from=version)
    return summary(describe(meta, scope=scope, kind=kind, name=name))


def delete(scope: str, kind: str, name: str, *, principal: Any = None,
           project: Any = None) -> dict[str, Any]:
    """Mark the item deleted: invisible to runs and listed as deleted; its versions stay."""
    pid = _check_address(scope, kind, name, project)
    with _project_guard(scope, pid):
        directory = _item_dir(scope, kind, name, pid, create=False)
        if directory is None:
            raise NotFound("no such library item")
        with _item_lock(directory):
            try:
                meta = _read_meta(directory)
            except (OSError, ValueError) as exc:
                raise Conflict("the item's record cannot be read") from exc
            if meta is None or meta.get("deleted"):
                raise NotFound("no such library item")
            now = time.time()
            meta.update(deleted=True, updated=now, updated_by=_author(principal))
            _replace(directory / "meta.json", json.dumps(meta, indent=1).encode("utf-8"))
            _GENERATION[0] += 1
    return summary(describe(meta, scope=scope, kind=kind, name=name))


def _iso(ts: Any) -> str | None:
    """A stored time as ISO 8601 UTC, or None."""
    if isinstance(ts, bool) or not isinstance(ts, (int, float)):
        return None
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def _version_view(v: dict[str, Any]) -> dict[str, Any]:
    return {"version": v.get("n"), "author": str(v.get("author") or ""),
            "created_at": _iso(v.get("ts")), "note": str(v.get("note") or ""),
            "sha256": str(v.get("sha256") or ""),
            **({"restored_from": v["restored_from"]}
               if isinstance(v.get("restored_from"), int) else {})}


def describe(meta: dict[str, Any], *, scope: str, kind: str, name: str) -> dict[str, Any]:
    """An item's record as the API shows it: no text. `author` and `updated_at` are the last
    write's (a delete included); each version carries its own."""
    current = meta.get("current") if isinstance(meta.get("current"), int) else None
    cur = _entry(meta, current) if current else None
    return {"kind": kind, "scope": scope, "name": name, "version": current,
            "sha256": str((cur or {}).get("sha256") or ""),
            "deleted": bool(meta.get("deleted")),
            "author": str(meta.get("updated_by") or ""),
            "created_at": _iso(meta.get("created")), "updated_at": _iso(meta.get("updated")),
            "versions": [_version_view(v) for v in meta.get("versions") or []
                         if isinstance(v, dict)]}


def summary(view: dict[str, Any]) -> dict[str, Any]:
    """What a write answers: {kind, scope, name, version, sha256} and whether it is deleted."""
    return {k: view[k] for k in ("kind", "scope", "name", "version", "sha256", "deleted")}


def read(scope: str, kind: str, name: str, *, project: Any = None) -> dict[str, Any]:
    """The current text, the record and the version list of one item (deleted ones included:
    the analyst restores from them)."""
    pid = _check_address(scope, kind, name, project)
    directory = _item_dir(scope, kind, name, pid, create=False)
    if directory is None:
        raise NotFound("no such library item")
    try:
        meta = _read_meta(directory)
    except (OSError, ValueError) as exc:
        raise Conflict("the item's record cannot be read") from exc
    if meta is None:
        raise NotFound("no such library item")
    out = describe(meta, scope=scope, kind=kind, name=name)
    out["text"] = _checked_text(directory, meta, out["version"]) if out["version"] else ""
    out["front"] = front_of(kind, out["text"])
    return out


def front_of(kind: str, text: str) -> dict[str, Any]:
    """The front matter of a stored text as the server reads it (`_structure`'s clean dict: the
    fields that passed, each in its type), {} when it does not parse. For the editor's form."""
    try:
        meta, body = split(text)
    except Invalid:
        return {}
    return _structure(kind, meta, body, [])


def read_version(scope: str, kind: str, name: str, n: Any, *, project: Any = None
                 ) -> dict[str, Any]:
    pid = _check_address(scope, kind, name, project)
    if isinstance(n, bool) or not isinstance(n, int) or not 1 <= n <= VERSIONS_MAX:
        raise NotFound("no such version")
    directory = _item_dir(scope, kind, name, pid, create=False)
    if directory is None:
        raise NotFound("no such library item")
    try:
        meta = _read_meta(directory)
    except (OSError, ValueError) as exc:
        raise Conflict("the item's record cannot be read") from exc
    entry = _entry(meta or {}, n)
    if entry is None:
        raise NotFound("no such version")
    return {"kind": kind, "scope": scope, "name": name, **_version_view(entry),
            "text": _checked_text(directory, meta or {}, n)}


def _checked_text(directory: Path, meta: dict[str, Any], n: int) -> str:
    """Version `n`'s text, only when it still hashes to the digest its record holds."""
    entry = _entry(meta, n) or {}
    try:
        data = _version_bytes(directory, n)
    except OSError as exc:
        raise Conflict("the stored version cannot be read") from exc
    if hashlib.sha256(data).hexdigest() != str(entry.get("sha256") or ""):
        raise Conflict("the stored version does not match its recorded SHA-256")
    return data.decode("utf-8")


# --------------------------------------------------------------------------- what runs see
_CACHE: dict[tuple, tuple] = {}


def _scope_signature(scope: str, kind: str, pid: str) -> tuple:
    """What changes when any item of one scope and kind changes: each item's record (name,
    mtime, size, inode). Cheap enough to compute on every model step."""
    try:
        directory = _walk(_scope_parts(scope, pid) + [kind], create=False)
    except UnsafePath:
        return ("unsafe",)
    if directory is None:
        return ()
    sig = []
    with os.scandir(directory) as it:
        for entry in it:
            try:
                st = os.lstat(os.path.join(entry.path, "meta.json"))
            except OSError:
                continue
            sig.append((entry.name, st.st_mtime_ns, st.st_size, st.st_ino))
    return tuple(sorted(sig))


def _load_scope(scope: str, kind: str, pid: str) -> tuple[dict[str, Item], list[str]]:
    items: dict[str, Item] = {}
    errors: list[str] = []
    label = "project" if scope == SCOPE_PROJECT else "install"
    try:
        directory = _walk(_scope_parts(scope, pid) + [kind], create=False)
    except UnsafePath as exc:
        return {}, [f"{label} {kind}s: not read ({exc})"]
    if directory is None:
        return {}, []
    with os.scandir(directory) as it:
        entries = sorted(it, key=lambda e: e.name)
    for entry in entries:
        name = entry.name
        if not valid_name(kind, name):
            if not name.startswith("."):
                errors.append(f"{label} {kind}: an entry whose name is not a {kind} name was "
                              "ignored")
            continue
        try:
            item_dir = _item_dir(scope, kind, name, pid, create=False)
            meta = _read_meta(item_dir) if item_dir is not None else None
            if meta is None or meta.get("deleted"):
                continue
            n = meta.get("current")
            if not isinstance(n, int):
                raise ValueError("no current version")
            text = _checked_text(item_dir, meta, n)
            front, body = split(text)
            problems: list[str] = []
            clean = _structure(kind, front, body, problems)
            if hidden_at(text) is not None:
                problems.append("hidden character")
            if problems or clean.get("name") != name:
                raise ValueError("its stored text no longer passes the library's rules")
        except (OSError, ValueError, Conflict, Invalid) as exc:
            if "SHA-256" in str(exc):
                reason = "its stored text does not match its recorded SHA-256"
            elif "rules" in str(exc):
                reason = "its stored text no longer passes the library's rules"
            else:
                reason = "its record or text cannot be read"
            errors.append(f"{label} {kind} {name}: not loaded ({reason})")
            log.warning("library %s %s %s not loaded: %s", label, kind, name,
                        type(exc).__name__)
            continue
        entry_meta = _entry(meta, n) or {}
        items[name] = Item(kind=kind, name=name, scope=scope, version=n,
                           sha256=str(entry_meta.get("sha256") or ""), meta=clean,
                           body=body.strip())
    return items, errors


def _scope_items(scope: str, kind: str, pid: str) -> tuple[dict[str, Item], list[str]]:
    sig = (_GENERATION[0], _scope_signature(scope, kind, pid))
    key = (str(root()), scope, kind, pid)
    hit = _CACHE.get(key)
    if hit is not None and hit[0] == sig:
        return hit[1], hit[2]
    items, errors = _load_scope(scope, kind, pid)
    if len(_CACHE) > 256:
        _CACHE.clear()
    _CACHE[key] = (sig, items, errors)
    return items, errors


def active(kind: str, project: Any = None) -> dict[str, Item]:
    """Every item of `kind` a run of `project` may use, by name: the install's, then the
    project's, which wins on a shared name inside that project. Deleted items and items that
    fail their digest or the rules are left out. Without a project, the install's only."""
    return active_with_errors(kind, project)[0]


def active_with_errors(kind: str, project: Any = None) -> tuple[dict[str, Item], list[str]]:
    try:
        pid = _project_id(project)
    except NotFound:
        return {}, []
    out, errors = dict(_scope_items(SCOPE_INSTALL, kind, "")[0]), \
        list(_scope_items(SCOPE_INSTALL, kind, "")[1])
    if pid:
        own, own_errors = _scope_items(SCOPE_PROJECT, kind, pid)
        out.update(own)
        errors += own_errors
    return out, errors


def visible_skills(project: Any, role: dict[str, Any] | None) -> dict[str, Item]:
    """The skills `role` may load in `project` (contract): the role's `skills:`, plus the skills
    whose `roles:` name it, plus the skills with no `roles:`. A single agent (no role) sees the
    skills with no `roles:`."""
    name = str((role or {}).get("name") or "")
    own = set((role or {}).get("skills") or [])
    out = {}
    for skill_name, item in active(KIND_SKILL, project).items():
        roles = item.meta.get("roles") or []
        if not roles or (name and (name in roles or skill_name in own)):
            out[skill_name] = item
    return out


def find_skill(project: Any, role: dict[str, Any] | None, asked: str) -> tuple[Item | None, bool]:
    """(the visible skill `asked` names, whether a skill of that name exists at all in the
    project's view). Matched by exact name, else with `-` and `_` taken as one."""
    asked = str(asked or "").strip().lower()
    if not asked:
        return None, False
    visible = visible_skills(project, role)
    if asked in visible:
        return visible[asked], True
    loose = asked.replace("-", "_")
    for name, item in visible.items():
        if name.replace("-", "_") == loose:
            return item, True
    exists = any(n == asked or n.replace("-", "_") == loose for n in active(KIND_SKILL, project))
    return None, exists


# --------------------------------------------------------------------------- listing and usage
#: Every front-matter field a listed item carries, with its value when the text leaves it out.
_LISTED_FIELDS = {KIND_SKILL: {"roles": list, "classes": list},
                  KIND_ROLE: {"servers": list, "max_steps": lambda: None, "skills": list}}


def listing(project: Any = None, *, deleted: bool = False) -> dict[str, Any]:
    """The install's items (and `project`'s), deleted ones left out (`deleted`: those only, each
    with `deleted: true`, for the restore list), each flat: kind, scope,
    name, description, version, sha256, author and `updated_at` of the last write, and its
    front-matter fields (a skill always `roles` and `classes`, a role always `servers`,
    `max_steps`, null for the default, and `skills`); `shadowed` for an install item a same-named
    project item replaces in this project, `loadable` false for one a run cannot use. Also the
    problems found loading (`errors`) and the rules a save is checked against (`limits`)."""
    pid = _project_id(project)
    rows: list[dict[str, Any]] = []
    errors: list[str] = []
    names: dict[tuple[str, str], set] = {}
    scopes = [(SCOPE_INSTALL, "")] + ([(SCOPE_PROJECT, pid)] if pid else [])
    for scope, spid in scopes:
        for kind in KINDS:
            try:
                directory = _walk(_scope_parts(scope, spid) + [kind], create=False)
            except UnsafePath as exc:
                errors.append(f"{scope} {kind}s: not read ({exc})")
                continue
            if directory is None:
                continue
            with os.scandir(directory) as it:
                entries = sorted(it, key=lambda e: e.name)
            for entry in entries:
                if not valid_name(kind, entry.name):
                    continue
                try:
                    d = _item_dir(scope, kind, entry.name, spid, create=False)
                    meta = _read_meta(d) if d is not None else None
                except (OSError, ValueError):
                    errors.append(f"{scope} {kind} {entry.name}: its record cannot be read")
                    continue
                if meta is None:
                    continue
                if bool(meta.get("deleted")) != deleted:
                    if not meta.get("deleted"):
                        names.setdefault((kind, scope), set()).add(entry.name)
                    continue
                view = describe(meta, scope=scope, kind=kind, name=entry.name)
                row = {k: view[k] for k in ("kind", "scope", "name", "version", "sha256",
                                            "author", "updated_at")}
                if deleted:
                    row["deleted"] = True
                    try:
                        row["_front"] = front_of(kind, _checked_text(d, meta, view["version"]))
                    except (Conflict, OSError, ValueError, TypeError):
                        row["_front"] = {}
                else:
                    names.setdefault((kind, scope), set()).add(entry.name)
                rows.append(row)
    loaded: dict[tuple[str, str, str], Item] = {}
    for kind in KINDS:
        items, errs = active_with_errors(kind, pid or None)
        errors += errs
        for it in items.values():
            loaded[(kind, it.scope, it.name)] = it
    for row in rows:
        it = loaded.get((row["kind"], row["scope"], row["name"]))
        front = row.pop("_front", None) or (it.meta if it else {})
        row["description"] = str(front.get("description") or "")
        for key, default in _LISTED_FIELDS[row["kind"]].items():
            value = front.get(key)
            row[key] = list(value) if isinstance(value, list) else (
                value if value is not None else default())
        row["shadowed"] = bool(row["scope"] == SCOPE_INSTALL and not deleted
                               and row["name"] in names.get((row["kind"], SCOPE_PROJECT), set()))
        row["loadable"] = it is not None
    from . import team
    errors += team.library_role_errors(pid or None)
    return {"items": rows, "errors": list(dict.fromkeys(errors)), "project": pid or None,
            "limits": limits()}


def limits() -> dict[str, Any]:
    """The rules a save is checked against, for the editor: `classes` lists the checklist keys
    and aliases a skill's `classes:` may name (a CWE id is also accepted); `max_steps_default` is
    the limit of a role whose text sets none."""
    from . import knowledge, team
    classes = sorted({name for vc in knowledge.vuln_classes().values()
                      for name in (vc.key, *vc.aliases)})
    steps = max_steps_ceiling()
    return {"skill_name": SKILL_NAME.pattern, "role_name": ROLE_NAME.pattern,
            "reserved_role_names": list(RESERVED_ROLE_NAMES),
            "desc_max": DESCRIPTION_MAX, "description_max": DESCRIPTION_MAX,
            "body_max_bytes": BODY_MAX_BYTES, "front_matter_max_bytes": FRONT_MAX_BYTES,
            "note_max": NOTE_MAX, "list_max": LIST_MAX, "max_steps_max": steps,
            "max_steps_default": min(team._MAX_STEPS_DEFAULT, steps),
            "versions_max": VERSIONS_MAX, "items_max": ITEMS_MAX,
            "skill_keys": list(SKILL_KEYS), "role_keys": list(ROLE_KEYS),
            "classes": classes, "servers": configured_servers()}


#: Distinct loaded items a project's usage record keeps; loads of further ones are counted.
USAGE_MAX = 200
USAGE_ROLES_MAX = 16
USAGE_COUNT_MAX = 1_000_000
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def load_usage(raw: Any) -> dict[str, Any]:
    """A project's record of library loads ({"loads": [...], "dropped": n}), as stored; a stored
    record is not trusted: entries out of shape are left out, counts bounded."""
    raw = raw if isinstance(raw, dict) else {}
    out: list[dict[str, Any]] = []

    def count(v: Any) -> int:
        return (min(int(v), USAGE_COUNT_MAX)
                if isinstance(v, int) and not isinstance(v, bool) and v > 0 else 0)

    for e in raw.get("loads") or []:
        if len(out) >= USAGE_MAX:
            break
        if not isinstance(e, dict):
            continue
        kind, name, scope = e.get("kind"), e.get("name"), e.get("scope")
        version, sha = e.get("version"), str(e.get("sha256") or "")
        if (kind not in KINDS or scope not in SCOPES or not valid_name(kind, name)
                or isinstance(version, bool) or not isinstance(version, int)
                or not 1 <= version <= VERSIONS_MAX or not _HEX64.fullmatch(sha)
                or not (count(e.get("count")) or count(e.get("withheld")))):
            continue
        roles = [r for r in (e.get("roles") or []) if isinstance(r, str)
                 and (valid_name(KIND_ROLE, r) or r == "single")][:USAGE_ROLES_MAX]
        out.append({"kind": kind, "name": name, "scope": scope, "version": version,
                    "sha256": sha, "count": count(e.get("count")),
                    "withheld": count(e.get("withheld")), "roles": roles,
                    "last": float(e["last"]) if isinstance(e.get("last"), (int, float))
                    and not isinstance(e.get("last"), bool) else 0.0})
    return {"loads": out, "dropped": count(raw.get("dropped"))}


def note_use(record: Any, item: Item, who: str, *, withheld: bool = False) -> dict[str, Any]:
    """`record` (as `load_usage` reads it) with one more load of `item` by `who` (a role name,
    or "single"); `withheld`: asked for and not sent (the data policy), counted apart, never as a
    load."""
    out = load_usage(record)
    field_ = "withheld" if withheld else "count"
    key = (item.kind, item.name, item.scope, item.version, item.sha256)
    for e in out["loads"]:
        if (e["kind"], e["name"], e["scope"], e["version"], e["sha256"]) == key:
            e[field_] = min(e[field_] + 1, USAGE_COUNT_MAX)
            if who and who not in e["roles"] and len(e["roles"]) < USAGE_ROLES_MAX:
                e["roles"].append(who)
            e["last"] = time.time()
            return out
    if len(out["loads"]) >= USAGE_MAX:
        out["dropped"] = min(out["dropped"] + 1, USAGE_COUNT_MAX)
        return out
    out["loads"].append({**item.record(), "count": 0 if withheld else 1,
                         "withheld": 1 if withheld else 0, "roles": [who] if who else [],
                         "last": time.time()})
    return out


def usage(session: Any) -> dict[str, Any]:
    """Loads per item (`count`, all versions together, and per version) in one project, the
    requests the data policy did not let reach the model (`withheld_count`, never a load), and
    the names the model asked for that exist neither as a checklist nor as a skill (batch 23's
    counter). Loads are a project's: with no project (None), both lists are empty."""
    from . import knowledge
    rec = load_usage(getattr(session, "library_usage", None) if session is not None else None)
    by_item: dict[tuple[str, str, str], dict[str, Any]] = {}
    for e in rec["loads"]:
        row = by_item.setdefault((e["kind"], e["scope"], e["name"]),
                                 {"kind": e["kind"], "scope": e["scope"], "name": e["name"],
                                  "count": 0, "withheld_count": 0, "versions": {},
                                  "roles": []})
        row["count"] += e["count"]
        row["withheld_count"] += e["withheld"]
        if e["count"]:
            row["versions"][str(e["version"])] = (row["versions"].get(str(e["version"]), 0)
                                                  + e["count"])
        row["roles"] = list(dict.fromkeys(row["roles"] + e["roles"]))[:USAGE_ROLES_MAX]
    misses = knowledge.load_misses(getattr(session, "checklist_misses", None)
                                   if session is not None else None)
    return {"items": sorted(by_item.values(), key=lambda r: (r["kind"], r["name"], r["scope"])),
            "loads_not_recorded": rec["dropped"],
            "missing": [{"name": k, "count": v}
                        for k, v in sorted(misses["keys"].items(), key=lambda kv: (-kv[1], kv[0]))],
            "missing_malformed": misses["malformed"], "missing_beyond_cap": misses["dropped"]}


# --------------------------------------------------------------------------- project removal
def remove_project(pid: str) -> dict[str, Any]:
    """Delete `library/project/<pid>/` for good (the project's hard delete and purge): confined
    like `workspace.remove_project_dir`, a link removed and never followed. Waits for the
    project's writes in progress (`_project_guard`), at most `LOCK_WAIT_S`."""
    out: dict[str, Any] = {"removed": False, "error": ""}
    from . import workspace
    if not workspace.is_project_id(pid):
        out["error"] = "not a project id"
        return out
    try:
        parent = _walk([SCOPE_PROJECT], create=False)
    except UnsafePath as exc:
        out["error"] = str(exc)
        return out
    if parent is None:
        out["removed"] = True
        return out
    try:
        # Exclusive: every write of this project holds the lock shared and checks the tombstone
        # under it (`_project_guard`), so none is half-way through while the directory goes, and
        # none starts after.
        with _file_lock(parent / f".{pid}.lock"):
            return _remove_project_locked(parent, pid, out)
    except Busy:
        out["error"] = "a write of the project's library is still in progress; try again"
        return out


def _remove_project_locked(parent: Path, pid: str, out: dict[str, Any]) -> dict[str, Any]:
    import shutil
    import sys
    target = parent / pid
    if os.path.islink(target):
        try:
            os.unlink(target)
            out["removed"] = True
        except OSError as exc:
            out["error"] = f"could not remove a symbolic link: {type(exc).__name__}"
        return out
    if not target.exists():
        out["removed"] = True
        return out
    if not target.is_dir() or not _within(target, parent):
        out["error"] = "the project's library entry is not a directory inside the library"
        return out
    errors: list[str] = []

    def _record(_fn, path, exc_or_info):
        errors.append(str(path))

    if sys.version_info >= (3, 12):
        shutil.rmtree(target, onexc=_record)
    else:  # pragma: no cover - Python 3.10/3.11
        shutil.rmtree(target, onerror=_record)
    out["removed"] = not target.exists()
    if not out["removed"]:
        out["error"] = f"{len(errors) or 1} entr(ies) left after removal"
    _GENERATION[0] += 1
    return out
