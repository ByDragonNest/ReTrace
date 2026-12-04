"""The sink and source catalogue the servers check: `reforge.sinks`, or a marked fallback (W4-2).

reach, attack_surface, frida and the Ghidra bridge used to carry four lists of their own, and they
disagreed with the engine's: reach never checked 34 of the engine's 64 sinks, and its silence read
as "not reachable". They now all read `reforge.sinks`, the table the deterministic engine reads.

Each server runs as its own process, sometimes in another interpreter (reach in an angr venv), so
`reforge` is found the way the other servers find it (`_reforge_locator`: REFORGE_PATH, then the
directories above this file). `reforge.sinks` has no third-party imports, so an interpreter without
ReTrace's dependencies can still load it.

When `reforge` cannot be imported, the servers still answer, from `_FALLBACK` below: the engine's
headline sinks only. Every answer then says so (`degraded_note`), because a sink missing from the
fallback was not checked, and "not checked" must never read as "not found" or "not reachable".
"""
from __future__ import annotations

import os
import re
from typing import Any, Dict, Iterable, List, NamedTuple, Optional, Tuple

# Standard library only, and no sys.path change of its own: the servers put servers/ on the path
# before importing this, and evals/corpus.py loads it by file to render the bridge's answers.


class _Entry(NamedTuple):
    key: str
    klass: str
    role: str
    cwe: str
    engine: bool
    exports: Tuple[str, ...]


class _ClassInfo(NamedTuple):
    role: str
    cwe: str
    label: str
    engine: bool


#: The fallback: a few of the engine's sinks per class, and the commonest input sources. Not a
#: second catalogue: it exists so a server copied away from `reforge` says what it could not check.
_FALLBACK_TABLE: Dict[str, Tuple[str, str, str, str]] = {
    # class: (role, cwe, label, spellings)
    "mem_copy": ("sink", "CWE-120", "Copy into a buffer with no size check.",
                 "strcpy strcat sprintf memcpy lstrcpy[AW]"),
    "format": ("sink", "CWE-134", "Non-literal format string.", "printf fprintf"),
    "unbounded": ("sink", "CWE-120", "Input read with no length limit.", "gets scanf"),
    "exec": ("sink", "CWE-78", "Command or process execution.",
             "system popen _popen WinExec CreateProcess[AW] ShellExecute[AW]"),
    "load": ("sink", "CWE-427", "Library loading.", "LoadLibrary[AW] LoadLibraryEx[AW] dlopen"),
    "alloc_int": ("sink", "CWE-190", "Allocation with a computed size.", "malloc HeapAlloc"),
    "file": ("sink", "CWE-22", "File opened with a controllable path.", "fopen CreateFile[AW]"),
    "socket": ("source", "", "network (socket)", "recv recvfrom accept"),
    "file_input": ("source", "", "file", "ReadFile fread"),
    "cmdline": ("source", "", "command-line arguments", "GetCommandLine[AW]"),
    "env": ("source", "", "environment variables", "getenv GetEnvironmentVariable[AW]"),
}
_SPELLING = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)(?:\[(AW|A|W)\])?")


class _Fallback:
    """The subset of `reforge.sinks`' interface the servers use, over `_FALLBACK_TABLE`."""

    ALIASES: Dict[str, Tuple[str, ...]] = {
        "memory_copy": ("mem_copy", "unbounded"), "format_string": ("format",),
        "command_exec": ("exec",), "library_load": ("load",), "file_ops": ("file",),
        "network": ("socket",),
        # The full catalogue's other aliases, empty here: accepted, so a preset named from the
        # full list is "no fallback API" (said by the caller), never an unknown-name error.
        "registry": (), "crypto": (), "privilege": (), "ipc": (), "memory_protection": ()}
    ROLES = ("sink", "privilege", "source")

    def __init__(self) -> None:
        self.CLASSES: Dict[str, _ClassInfo] = {}
        self.CATALOGUE: Dict[str, _Entry] = {}
        for klass, (role, cwe, label, spellings) in _FALLBACK_TABLE.items():
            self.CLASSES[klass] = _ClassInfo(role, cwe, label, True)
            for token in spellings.split():
                m = _SPELLING.fullmatch(token)
                stem, suffixes = m.group(1), m.group(2) or ""
                key = stem.lower().lstrip("_")
                exports = tuple(stem + s for s in suffixes) if suffixes else (stem,)
                old = self.CATALOGUE.get(key)
                self.CATALOGUE[key] = _Entry(key, klass, role, cwe, True,
                                             (old.exports if old else ()) + exports)
        self.CATALOGUE_VERSION = f"fallback-{len(self.CATALOGUE)}"

    def lookup(self, sym: str) -> Optional[_Entry]:
        if not isinstance(sym, str):
            return None
        s = sym.strip().rsplit("::", 1)[-1].lstrip("_")
        if s[:4].lower() == "imp_":
            s = s[4:].lstrip("_")
        s = s.split("@", 1)[0].lower()
        if not s:
            return None
        hit = self.CATALOGUE.get(s)
        if hit is None and s[-1] in "aw":
            hit = self.CATALOGUE.get(s[:-1])
        return hit

    def entries(self, *, roles: Iterable[str] = ROLES, klass: Optional[str] = None,
                engine: Optional[bool] = None) -> List[_Entry]:
        wanted = set(roles)
        return [e for _k, e in sorted(self.CATALOGUE.items())
                if e.role in wanted and (klass is None or e.klass == klass)
                and (engine is None or e.engine == engine)]

    def exports(self, klass: str) -> List[str]:
        out: List[str] = []
        for e in self.CATALOGUE.values():
            if e.klass == klass:
                out.extend(x for x in e.exports if x not in out)
        return out

    def resolve_classes(self, names: Iterable[str]) -> Tuple[List[str], List[str]]:
        classes: List[str] = []
        unknown: List[str] = []
        for raw in names:
            name = str(raw).strip()
            if not name:
                continue
            found = (name,) if name in self.CLASSES else self.ALIASES.get(name)
            if found is None:
                unknown.append(name)
                continue
            classes.extend(c for c in found if c not in classes)
        return classes, unknown

    @staticmethod
    def describe(entry: _Entry) -> str:
        if entry.role == "source":
            return f"input source: {entry.klass}"
        return f"{entry.klass}, {entry.cwe}"


def _load() -> Tuple[Any, str]:
    try:
        from _reforge_locator import ensure_reforge

        ensure_reforge()
    except Exception:  # noqa: BLE001 - the locator is a convenience; a pip install works without it
        pass
    # DEGRADED is read by models: the exception class and a file's basename only, never a path
    # or an exception message (which can carry one). The operator's remedy is REMEDY below.
    try:
        from reforge import sinks
    except Exception as e:  # noqa: BLE001 - a broken reforge must not take the server down
        return _Fallback(), f"{type(e).__name__} importing reforge.sinks"
    if not all(hasattr(sinks, a) for a in ("CATALOGUE_VERSION", "CLASSES", "entries", "lookup",
                                            "exports", "resolve_classes", "describe")):
        # An older ReTrace installed in this interpreter, found before (or instead of) the
        # project's own reforge/: its sinks.py predates the catalogue.
        name = os.path.basename(str(getattr(sinks, "__file__", "") or "")) or "reforge.sinks"
        return _Fallback(), f"the {name} found predates the sink catalogue (an older ReTrace)"
    return sinks, ""


#: The catalogue (the `reforge.sinks` module, or the fallback) and why it is the fallback ("" when
#: it is not).
CAT, DEGRADED = _load()

#: How many engine sinks the full catalogue has: what a degraded answer says it may have missed.
ENGINE_SINKS_IN_FULL_CATALOGUE = 64


def checked_sinks() -> List[Any]:
    """The sink and privilege entries a server checks."""
    return CAT.entries(roles=("sink", "privilege"))


def summary() -> str:
    """One line: which catalogue, and how much of it."""
    sinks = checked_sinks()
    engine = sum(1 for e in sinks if e.engine)
    sources = len(CAT.entries(roles=("source",)))
    return (f"catalogue {CAT.CATALOGUE_VERSION}: {len(sinks)} sink and privilege APIs "
            f"({engine} of them the engine's sinks), {sources} input-source APIs")


#: The `retrace-readiness:` token the host reads (mcp_host.readiness_gap) when DEGRADED.
READINESS_TOKEN = "sink-catalogue"

#: What the operator does about it. Operator-facing (the host's Servers panel, check_deps), never
#: in a tool answer: a model cannot move the server or set REFORGE_PATH.
REMEDY = ("run the server from the ReTrace project (servers/ next to reforge/), set REFORGE_PATH "
          "to the folder that contains reforge/, or pip install the project")


def readiness() -> str:
    """The MCP `instructions` lines a server adds when the catalogue is degraded ("" otherwise):
    the host shows the server as degraded with REMEDY (mcp_host)."""
    if not DEGRADED:
        return ""
    return ("The sink catalogue (reforge.sinks) is not importable: sink checks use a small "
            f"fallback and every answer says so. Fix: {REMEDY}.\n"
            f"retrace-readiness: missing {READINESS_TOKEN}")


def degraded_note() -> str:
    """"" with the full catalogue; otherwise what was not checked (for the model: no paths, no
    remedy it cannot apply)."""
    if not DEGRADED:
        return ""
    checked = len(checked_sinks())
    return (f"⚠ DEGRADED: the sink catalogue (reforge.sinks) could not be loaded ({DEGRADED}). "
            f"Only a {checked}-API fallback was checked; the full catalogue has "
            f"{ENGINE_SINKS_IN_FULL_CATALOGUE} engine sinks and more. An API outside the fallback "
            "was NOT CHECKED: its absence here means nothing. Tell the analyst; the server needs "
            "fixing on their side.")


#: Said wherever imports are listed with their class: an import is where to look, not a finding.
PRESENCE_NOTE = ("An import is not a finding: a sink is a lead once an argument is traced to an "
                 "input source; 'context, not a lead' marks APIs the engine raises no lead on.")


def dangerous_import_lines(imports: List[str], scan_limit: int,
                           more: Optional[bool] = None) -> List[str]:
    """The Ghidra bridge's find_dangerous_imports answer for the plugin's `name -> address`
    import lines: sinks and privilege operations in listing order, each tagged with its class
    (and CWE for the engine's sinks), then the input sources, then what was checked. `more`: the
    listing goes on past `scan_limit` (None: judged from `imports`, which may hold one extra).
    Here rather than in the bridge so the eval corpus renders its tapes with the same code (it
    does not import the MCP SDK)."""
    if more is None:
        more = len(imports) > scan_limit
    imports = list(imports)[:scan_limit]
    sinks: List[str] = []
    sources: List[str] = []
    for line in imports:
        name = str(line).split(" -> ", 1)[0].strip()
        hit = CAT.lookup(name)
        if hit is None:
            continue
        (sources if hit.role == "source" else sinks).append(f"{line}  [{CAT.describe(hit)}]")
    note = degraded_note()
    out = ([note] if note else []) + sinks + sources
    if not sinks and not sources:
        out.append("(no known dangerous imports found)")
    tail = (f" Only the first {scan_limit} were read: page list_imports from offset {scan_limit} "
            "for the rest." if more else "")
    out.append(f"(checked {len(imports)} imports against ReTrace's sink catalogue; sinks: "
               f"{len(sinks)}, input sources: {len(sources)}. An import the catalogue does not "
               f"list is not shown. {PRESENCE_NOTE}{tail})")
    return out
