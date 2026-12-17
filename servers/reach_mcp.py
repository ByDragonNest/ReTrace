"""MCP server: static reachability and symbolic reasoning with angr.

Closes the loop between the attack-surface server ("here is where input enters") and the
decompiler ("here is a dangerous call"): this one answers whether the two are actually connected.

A sink that no input can reach is not a vulnerability, it is noise in the report. Call-graph
reachability is cheap and reliable and rules out most of that noise automatically.

Symbolic execution is offered too, but with honest expectations: on a real-world Windows binary
it frequently fails to converge. Reachability first, symbolic only on a narrow, already-identified
target.

Requires angr (`pip install angr`). It is a heavy dependency — a venv is strongly recommended.

**One slow tool, the rest fast (W2-5).** Only `build_cfg` builds a CFG; it runs in a worker thread
so the server keeps answering while angr works, and the host gives it a long timeout
(manifests/reach.json). Every other tool answers from the cache, and without a CFG it says to call
`build_cfg` first, instead of starting a build of its own that no default timeout could cover.

**angr runs in a child process (P2-2).** The build itself runs in `_reach_worker.py`, started with
this server's interpreter, which sends back plain data only (functions, call-graph edges, entry,
exports); the cache holds that, never an angr object, so this server never imports angr. A thread
cannot be cancelled, a process can: at the deadline the child is killed and its memory is returned
at once, instead of a hung CFG holding gigabytes and the build slot until angr gives up.

Builds are bounded four ways. One build runs at a time on this server (a second is refused, not
queued). A build is killed at its deadline: `BUILD_BUDGET` seconds, below the host's timeout, or
fewer when the entry's env sets REACH_BUILD_BUDGET. Its memory is capped where the platform
enforces it (REACH_BUILD_MAX_MEMORY_MB; RLIMIT_AS on Linux only). And the cache keeps the last
`MAX_CFGS` graphs, keyed by the file's identity (device, inode, size, mtime), so a case variant, a
symlink or a second name for the same file is one entry, not another build, and a file rewritten
in place is a new one.
"""
from __future__ import annotations

import atexit
import bisect
import json
import os
import subprocess
import sys
import threading
import time
from collections import OrderedDict, defaultdict, deque
from collections.abc import Iterable, Iterator
from types import SimpleNamespace
from typing import Annotated, Any

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _catalogue
import _out
from _contract import NAME_CAP, ToolError, offload, one_line
from mcp.server.fastmcp import FastMCP
from pydantic import Field


def _readiness() -> str | None:
    """Said once, at start, in the MCP `instructions`: whether angr is importable here. ReTrace's
    host reads only the `retrace-readiness:` line (mcp_host.readiness_gap) and reports the server
    as degraded; finding the module does not import it, so start-up stays fast."""
    import importlib.util

    if importlib.util.find_spec("angr") is not None:
        return _catalogue.readiness() or None
    return ("angr is not installed in this interpreter: "
            "every reach tool answers with the install hint until it is.\n"
            "retrace-readiness: missing angr")


mcp = FastMCP("reach", instructions=_readiness())
CAP = 14000

#: Cached CFGs, least recently used first, keyed by (st_dev, st_ino, st_size, st_mtime_ns). An
#: entry is the plain data the build's child process sent back (`_snapshot_ctx`), far smaller than
#: angr's objects, but a large binary's is still tens of MB, so only the last few are kept.
MAX_CFGS = 2
_CACHE: OrderedDict[tuple[int, ...], dict[str, Any]] = OrderedDict()
#: Builds running now (file identity -> start time), for the "still being built" answer.
_BUILDING: dict[tuple[int, ...], float] = {}
_GUARD = threading.Lock()
#: One angr build at a time on this server.
_BUILD_SLOT = threading.BoundedSemaphore(1)
#: Wall-clock limit of one build, below build_cfg's timeout_seconds (900) in manifests/reach.json:
#: the child process is killed when it is reached. The ceiling: REACH_BUILD_BUDGET can only lower it.
BUILD_BUDGET = 840
#: The catalogue entry's env variable that sets a shorter build deadline, in seconds.
BUILD_BUDGET_ENV = "REACH_BUILD_BUDGET"
#: The env variable that sets the build's memory cap in MB (0: none). Unset: three quarters of the
#: machine's memory. Enforced on Linux only (RLIMIT_AS, `_reach_worker._limit`).
MEMORY_ENV = "REACH_BUILD_MAX_MEMORY_MB"
#: The most bytes of a build's answer read: far above any real binary's functions and edges.
MAX_RESULT_BYTES = 256 * 1024 * 1024
#: The build's child process (`_run_child`), started with this server's interpreter.
_WORKER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_reach_worker.py")
#: The child running now, killed if this server exits first (`_kill_running`).
_CHILD: subprocess.Popen[bytes] | None = None


#: How many names a list in the reachable_sinks answer shows before it says how many it left out.
MAX_LISTED = 40


def _cap(s: str, hint: str = "ask for less: one sink, a lower max_depth or max_paths") -> str:
    """At most CAP characters, ending with the shared truncation marker (servers/_out.py)."""
    return _out.cap(s, CAP, hint)


# The tool contracts (W4-4): every argument described and bounded, the analysed file `path`.
TargetPath = Annotated[str, Field(
    min_length=1, max_length=4096,
    description="Absolute path of the target binary: the same path for build_cfg and every "
                "other reach tool.")]
MaxDepth = Annotated[int, Field(
    ge=1, le=30, description="Most calls between a root and the function (1-30).")]
MaxPaths = Annotated[int, Field(
    ge=1, le=20, description="Most call chains shown per matching address (1-20).")]
SinkName = Annotated[str, Field(
    min_length=1, max_length=256,
    description="Sink function name as reachable_sinks or the import table shows it, e.g. "
                "'strcpy', 'CreateProcessW'. A/W suffix and leading underscores optional.")]
#: The most callers function_callers lists per call.
MAX_CALLERS_PAGE = 500


def _angr() -> None:
    """Raise the install hint when angr cannot be found in this interpreter. Only looks it up:
    this server never imports angr, the build's child process does (`_run_child`)."""
    import importlib.util

    if importlib.util.find_spec("angr") is None:
        raise ToolError("angr is not installed. Install it with: pip install angr\n"
                        "It is a heavy dependency (~1 GB): use a dedicated virtualenv.\n"
                        "On Windows it may need the Visual C++ Build Tools.")


def build_budget() -> int:
    """The build's deadline in seconds: REACH_BUILD_BUDGET from the entry's env when it is a
    whole number, never above BUILD_BUDGET (the host's timeout must stay the longer one) nor
    below 1; else BUILD_BUDGET."""
    raw = os.environ.get(BUILD_BUDGET_ENV, "").strip()
    try:
        value = int(raw) if raw else BUILD_BUDGET
    except ValueError:
        value = BUILD_BUDGET
    return max(1, min(value, BUILD_BUDGET))


def memory_cap_mb() -> int:
    """The build's memory cap in MB: REACH_BUILD_MAX_MEMORY_MB when it is a whole number (0: no
    cap), else three quarters of this machine's memory when it can be read, else 0."""
    raw = os.environ.get(MEMORY_ENV, "").strip()
    if raw:
        try:
            return max(0, int(raw))
        except ValueError:
            pass
    try:
        total = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
    except (AttributeError, ValueError, OSError):
        return 0
    return int(total * 3 // 4 // (1024 * 1024)) if total > 0 else 0


def _kill(proc: subprocess.Popen[bytes]) -> None:
    try:
        proc.kill()
    except OSError:
        pass
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        pass


@atexit.register
def _kill_running() -> None:
    """A build still running when this server exits is killed (its child also exits by itself
    when its standard input closes, `_reach_worker._watch_server`)."""
    proc = _CHILD
    if proc is not None and proc.poll() is None:
        _kill(proc)


def _run_child(real: str, budget: int, memory_mb: int) -> dict[str, Any]:
    """Build the CFG of `real` in a child process (`_reach_worker.py`) and return the plain data
    it sent back. The child is killed at `budget` seconds. Raises ToolError for a deadline, a
    failed build, a child that ran out of memory or ended without an answer."""
    global _CHILD
    # `-s`, not `-I`: no user site, while PYTHONPATH still counts. Under ReTrace's host a bundled
    # server is started without any PYTHON* variable of the catalogue's, so the child inherits
    # none either; run by hand, it is the operator's own (the tests put a fake angr there).
    proc = subprocess.Popen(
        [sys.executable, "-s", _WORKER, real, str(budget), str(memory_mb)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, close_fds=True)
    _CHILD = proc
    chunks: list[bytes] = []
    oversize = threading.Event()

    def read() -> None:
        size = 0
        try:
            while proc.stdout is not None:
                chunk = proc.stdout.read1(1024 * 1024)
                if not chunk:
                    return
                size += len(chunk)
                if size > MAX_RESULT_BYTES:
                    oversize.set()
                    _kill(proc)           # at once: nothing more of it would be read
                    return
                chunks.append(chunk)
        except (OSError, ValueError):
            pass

    reader = threading.Thread(target=read, daemon=True)
    reader.start()
    try:
        try:
            proc.wait(timeout=budget)
        except subprocess.TimeoutExpired:
            _kill(proc)
            raise ToolError(f"angr did not finish the CFG within {budget}s and the build was "
                            "stopped (its process was killed). The binary is too large or too "
                            "obfuscated for a whole-program CFG: work from Ghidra's xrefs on the "
                            "sinks instead.") from None
        reader.join(30)
        if oversize.is_set():
            raise ToolError("angr built the CFG, but its answer is larger than "
                            f"{MAX_RESULT_BYTES // (1024 * 1024)} MB and was not read (its "
                            "process was killed): work from Ghidra's xrefs on the sinks instead.")
    finally:
        for pipe in (proc.stdin, proc.stdout):
            try:
                if pipe:
                    pipe.close()
            except OSError:
                pass
        _CHILD = None
    raw = b"".join(chunks)
    try:
        result = json.loads(raw.decode("utf-8")) if raw else None
    except ValueError:
        result = None
    if not isinstance(result, dict):
        code = proc.returncode
        how = (f"killed by signal {-code}" if isinstance(code, int) and code < 0
               else f"exit status {code}")
        raise ToolError(f"angr's build process ended without a result ({how}). Typical causes: "
                        "the system ran out of memory (a smaller binary, or a dedicated "
                        "machine, helps), or a crash in angr on this binary. Call build_cfg "
                        "again once; if it fails the same way, work from Ghidra's xrefs on the "
                        "sinks instead.")
    if result.get("error") == "memory":
        raise ToolError("angr ran out of memory building the CFG (the build's memory cap: "
                        f"{one_line(result.get('memory_cap') or '?', 60)}; "
                        f"{MEMORY_ENV} in the entry's env sets it). The binary is too large "
                        "for a whole-program CFG here: work from Ghidra's xrefs on the sinks "
                        "instead.")
    if result.get("error") == "import":
        raise ToolError(f"angr could not be imported: {one_line(result.get('detail'), 600)}\n"
                        "Reinstall it in this server's interpreter: pip install -r "
                        "requirements-angr.txt (a dedicated virtualenv is usual).")
    if result.get("error"):
        raise ToolError(f"angr: could not build the CFG: {one_line(result.get('detail'), 600)}\n"
                        "Typical causes: packed binary, unsupported format, or an exotic "
                        "architecture. If the binary is packed, unpack it first.")
    data = result.get("ok")
    if not isinstance(data, dict):
        raise ToolError("angr's build process sent an answer without a CFG. Call build_cfg "
                        "again once; if it fails the same way, work from Ghidra's xrefs on the "
                        "sinks instead.")
    return data


# --------------------------------------------------------------------------- the CFG, as data
class _Function:
    """A function of the snapshot: what the tools read of angr's Function (address, name)."""
    __slots__ = ("addr", "name")

    def __init__(self, addr: int, name: str) -> None:
        self.addr, self.name = addr, name


class _Functions:
    """The parts of angr's FunctionManager the tools use, over the snapshot's plain data:
    `items()`, `values()`, iteration over addresses, `get(addr)`, `floor_func(addr)` (the
    function with the greatest address not above `addr`) and `callgraph.edges()`."""

    def __init__(self, names: dict[int, str], edges: Iterable[tuple[int, int]]) -> None:
        self._by_addr = {a: _Function(a, n) for a, n in sorted(names.items())}
        self._addrs = list(self._by_addr)
        edge_list = [(int(a), int(b)) for a, b in edges]
        self.callgraph = SimpleNamespace(edges=lambda: list(edge_list))

    def items(self):
        return self._by_addr.items()

    def values(self):
        return self._by_addr.values()

    def __iter__(self) -> Iterator[int]:
        return iter(self._addrs)

    def __len__(self) -> int:
        return len(self._addrs)

    def get(self, addr: int, default: Any = None) -> Any:
        return self._by_addr.get(addr, default)

    def floor_func(self, addr: int) -> _Function | None:
        at = bisect.bisect_right(self._addrs, addr) - 1
        return self._by_addr[self._addrs[at]] if at >= 0 else None


def _snapshot_ctx(data: dict[str, Any], real: str) -> dict[str, Any]:
    """The cache entry built from a child's answer: {"proj", "cfg", "path"} with the same
    attributes the tools read of angr's Project and CFG (`proj.entry`, `proj.arch.name`,
    `proj.loader.main_object.exports[].rebased_addr`, `proj.loader.extern_object` /
    `kernel_object` ranges, `proj.kb.functions`, `cfg.functions`, `cfg.graph.number_of_nodes()`)."""
    names = {int(a): str(n) for a, n in (data.get("functions") or {}).items()}
    functions = _Functions(names, ((e[0], e[1]) for e in data.get("edges") or []))
    ranges = [SimpleNamespace(min_addr=int(lo), max_addr=int(hi))
              for lo, hi in (data.get("synthetic") or [])]
    loader = SimpleNamespace(
        main_object=SimpleNamespace(exports=[SimpleNamespace(rebased_addr=int(a))
                                             for a in data.get("exports") or []]),
        extern_object=ranges[0] if ranges else None,
        kernel_object=ranges[1] if len(ranges) > 1 else None)
    nodes = int(data.get("nodes") or 0)
    proj = SimpleNamespace(entry=int(data.get("entry") or 0),
                           arch=SimpleNamespace(name=one_line(data.get("arch") or "?", 32)),
                           loader=loader, kb=SimpleNamespace(functions=functions))
    cfg = SimpleNamespace(functions=functions,
                          graph=SimpleNamespace(number_of_nodes=lambda: nodes))
    return {"proj": proj, "cfg": cfg, "path": real}


def _identity(path: str) -> tuple[tuple[int, ...], str]:
    """The identity of the file `path` names - device, inode, size and modification time - and
    its resolved path. Size and mtime matter: a file replaced in place, or an inode reused for
    another project's binary, must not get the CFG of what used to be there."""
    if not os.path.isfile(path):
        raise ToolError(f"file not found: {path}. Pass the project target's path (the "
                        "placeholder ReTrace shows as Target).")
    real = os.path.realpath(path)
    try:
        st = os.stat(real)
    except OSError as e:
        raise ToolError(f"cannot read {path}: {e}") from None
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns), real


def _from_cache(key: tuple[int, ...]):
    with _GUARD:
        entry = _CACHE.get(key)
        if entry is not None:
            _CACHE.move_to_end(key)
        return entry


def _load(path: str, force: bool = False) -> dict[str, Any]:
    """Build (and cache) the project and a fast CFG, in a child process (`_run_child`). Only
    build_cfg calls this."""
    _angr()
    key, real = _identity(path)
    if not force:
        entry = _from_cache(key)
        if entry is not None:
            return entry
    if not _BUILD_SLOT.acquire(blocking=False):
        raise ToolError("A CFG build is already running on the reach server (possibly for a call "
                        "that timed out and is still finishing); only one runs at a time. Wait "
                        "for it, then call the reach server's build_cfg tool again.")
    try:
        if not force:
            entry = _from_cache(key)          # the build that just released the slot was this one
            if entry is not None:
                return entry
        _BUILDING[key] = time.monotonic()
        data = _run_child(real, build_budget(), memory_cap_mb())
        try:
            entry = _snapshot_ctx(data, real)
        except (TypeError, ValueError, AttributeError, KeyError, IndexError):
            raise ToolError("angr's build process sent a malformed answer, so no CFG was cached. "
                            "Call build_cfg again once; if it fails the same way, work from "
                            "Ghidra's xrefs on the sinks instead.") from None
        with _GUARD:
            _CACHE[key] = entry
            _CACHE.move_to_end(key)
            while len(_CACHE) > MAX_CFGS:
                _CACHE.popitem(last=False)
        return entry
    finally:
        _BUILDING.pop(key, None)
        _BUILD_SLOT.release()


def _cached(path: str) -> dict[str, Any]:
    """The cached CFG of `path`, or a ToolError that says how to get one."""
    _angr()
    key, _real = _identity(path)
    entry = _from_cache(key)
    if entry is not None:
        return entry
    name = os.path.basename(path)
    if key in _BUILDING:
        raise ToolError(f"The CFG of {name} is still being built. Wait, then call the reach "
                        "server's build_cfg tool again with this path: it returns at once when "
                        "the CFG is ready.")
    raise ToolError(f"No CFG for {name} yet. First call the reach server's build_cfg tool with "
                    "this path; it takes minutes on a mid-sized binary, and every reach tool then "
                    f"answers from its cache (the last {MAX_CFGS} binaries are kept).")


def _func_name(proj, addr) -> str:
    """A function's name for printing: one line, at most NAME_CAP characters (`_name`)."""
    try:
        f = proj.kb.functions.get(addr)
        return one_line(f.name, NAME_CAP) if f else hex(addr)
    except Exception:  # noqa: BLE001
        return hex(addr)


def _build_callgraph(ctx) -> tuple[dict[int, set[int]], dict[int, set[int]]]:
    """Forward and reverse call graphs keyed by function address."""
    cfg = ctx["cfg"]
    fwd: dict[int, set[int]] = defaultdict(set)
    rev: dict[int, set[int]] = defaultdict(set)
    try:
        cg = cfg.functions.callgraph
        for caller, callee in cg.edges():
            fwd[caller].add(callee)
            rev[callee].add(caller)
    except Exception:  # noqa: BLE001
        pass
    return fwd, rev


def _is_synthetic(proj, addr: int) -> bool:
    """angr places SimProcedure hooks in a synthetic `extern_object`. Those addresses are not real
    code in the target and appear as phantom duplicates of every hooked import."""
    for attr in ("extern_object", "kernel_object"):
        try:
            obj = getattr(proj.loader, attr, None)
            if obj is not None and obj.min_addr <= addr <= obj.max_addr:
                return True
        except Exception:  # noqa: BLE001
            continue
    return False


def _resolve_targets(ctx, name: str) -> list[int]:
    """Find every function address matching a name (imports, PLT stubs, local functions),
    excluding angr's synthetic hook addresses."""
    proj, cfg = ctx["proj"], ctx["cfg"]
    hits = []
    low = name.lower()
    for addr, func in cfg.functions.items():
        if _is_synthetic(proj, addr):
            continue
        fn = (func.name or "")
        base = fn.lstrip("_").split("@")[0]
        if fn.lower() == low or base.lower() == low or base.rstrip("AW").lower() == low.rstrip("aw"):
            hits.append(addr)
    return hits


def _paths_to(rev: dict[int, set[int]], target: int, roots: set[int],
              max_depth: int = 12, max_paths: int = 6) -> list[list[int]]:
    """BFS backwards from a sink to any entry root, returning shortest call chains."""
    paths: list[list[int]] = []
    queue = deque([[target]])
    seen: set[int] = set()
    while queue and len(paths) < max_paths:
        path = queue.popleft()
        head = path[-1]
        if len(path) > max_depth:
            continue
        if head in roots and len(path) > 1:
            paths.append(list(reversed(path)))
            continue
        for caller in rev.get(head, ()):
            if caller in path:          # cycle
                continue
            key = (caller, len(path))
            if key in seen:
                continue
            seen.add(key)
            queue.append(path + [caller])
    return paths


# ---------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------
@mcp.tool()
@offload
def build_cfg(path: TargetPath,
              force_rebuild: Annotated[bool, Field(
                  description="Build again even if a CFG of this file is cached (after the "
                              "file changed in place).")] = False) -> str:
    """Call it first, once per binary: build and cache the call graph every other reach tool
    answers from (they refuse until it exists). Takes minutes on a mid-sized binary.
    Returns: architecture, entry point, functions recovered and named, CFG nodes; a warning when
    so few functions were recovered that the binary is probably packed.
    Next: reachable_sinks on the same path."""
    ctx = _load(path, force=force_rebuild)
    proj, cfg = ctx["proj"], ctx["cfg"]
    funcs = list(cfg.functions.values())
    named = [f for f in funcs if f.name and not f.name.startswith("sub_")]
    try:
        # networkx returns a view in some versions and a generator in others.
        nodes = cfg.graph.number_of_nodes()
    except Exception:  # noqa: BLE001
        nodes = sum(1 for _ in cfg.graph.nodes())
    lines = [f"# CFG: {one_line(os.path.basename(path), NAME_CAP)}",
             f"arch: {proj.arch.name}  |  entry point: {hex(proj.entry)}",
             f"functions recovered: {len(funcs)} ({len(named)} of them named)",
             f"CFG nodes: {nodes}"]
    if len(funcs) < 20:
        lines.append("\n⚠ Very few functions recovered: the binary is probably packed "
                     "or obfuscated. Static analysis will be blind until you unpack it.")
    lines.append("\nCFG cached. Now `reachable_sinks` to see which sinks are "
                 "actually reachable.")
    return _cap("\n".join(lines), "call reachable_sinks next")


@mcp.tool()
def reachable_sinks(path: TargetPath,
                    from_entry: Annotated[bool, Field(
                        description="true: roots are the entry point only (an EXE); false: "
                                    "every export is a root too (a DLL).")] = True,
                    max_depth: MaxDepth = 12) -> str:
    """The triage step after build_cfg: which catalogued sinks (reforge.sinks) the program can
    actually reach in its call graph, and which sit in code no root reaches. An import alone
    proves nothing; only reachable sinks are worth decompiler time.
    Returns: a verdict line first; then reachable engine sinks grouped by CWE with their callers
    ("analyse these"), reachable catalogue-only APIs (context, a lead only with an argument
    traced to an input source), the unreachable ones, the input sources present, and how many
    catalogue sinks are absent from the binary (absent is not "unreachable").
    Next: paths_to_sink on a reachable sink; find_input_to_sink_flow with a listed input source."""
    ctx = _cached(path)
    proj = ctx["proj"]
    fwd, rev = _build_callgraph(ctx)

    roots: set[int] = {proj.entry}
    if not from_entry:
        try:
            for exp in (proj.loader.main_object.exports or []):
                a = getattr(exp, "rebased_addr", None)
                if a:
                    roots.add(a)
        except Exception:  # noqa: BLE001
            pass

    # Forward-reachable set from the roots, bounded by `max_depth` as the signature promises.
    # The argument used to be accepted and ignored, so "reachable within 12 calls" silently
    # meant "reachable at any depth".
    reachable: set[int] = set()
    queue = deque((r, 0) for r in roots)
    while queue:
        cur, depth = queue.popleft()
        if cur in reachable:
            continue
        reachable.add(cur)
        if depth < max_depth:
            queue.extend((n, depth + 1) for n in fwd.get(cur, ()))

    found, unreachable, sources = [], [], set()
    present: set[str] = set()
    for addr, name, hit in _catalogued_functions(ctx):
        if hit.role == "source":
            sources.add(name)
            continue
        if hit.klass in NOT_REACH_LEADS:
            continue
        present.add(hit.key)
        callers = rev.get(addr, set())
        entry = {"name": name, "cwe": hit.cwe, "klass": hit.klass, "addr": addr,
                 "engine": hit.engine, "callers": len(callers),
                 "caller_names": sorted({_func_name(proj, c) for c in callers})[:8]}
        (found if addr in reachable else unreachable).append(entry)
    return _render_reachable(os.path.basename(path), from_entry, found, unreachable,
                             sorted(sources), present)


#: Catalogue classes reachable_sinks never lists: a reachable free or GetProcAddress is in nearly
#: every program and says nothing about input. GetProcAddress is the runtime-resolution caveat at
#: the end of the answer instead.
NOT_REACH_LEADS = ("free", "dyn_resolve")


def _name(value: Any) -> str:
    """A name from the binary (a symbol, a caller), on one line and at most NAME_CAP characters:
    a symbol is text the target's author chose."""
    return one_line(value, NAME_CAP)


def _catalogued_functions(ctx) -> list[tuple[int, str, Any]]:
    """(address, name, catalogue entry) of every real function whose name the sink catalogue
    knows - imports, PLT stubs and local functions alike - in address order. One pass over the
    functions: each name is looked up once, A/W variants, decorations and `__imp_` included."""
    proj, cfg = ctx["proj"], ctx["cfg"]
    out = []
    for addr, func in sorted(cfg.functions.items()):
        name = func.name or ""
        if not name or _is_synthetic(proj, addr):
            continue
        hit = _catalogue.CAT.lookup(name)
        if hit is not None:
            out.append((addr, name, hit))
    return out


def _listed(names: list[str]) -> str:
    more = len(names) - MAX_LISTED
    return (", ".join(_name(n) for n in names[:MAX_LISTED])
            + (f" …and {more} more" if more > 0 else ""))


def _render_reachable(binary: str, from_entry: bool, found: list[dict], unreachable: list[dict],
                      sources: list[str], present: set[str]) -> str:
    checked = [e for e in _catalogue.checked_sinks() if e.klass not in NOT_REACH_LEADS]
    absent = [e for e in checked if e.key not in present]
    absent_engine = sum(1 for e in absent if e.engine)
    found = [f for f in found if f["klass"] not in NOT_REACH_LEADS]
    unreachable = [u for u in unreachable if u["klass"] not in NOT_REACH_LEADS]
    leads = [f for f in found if f["engine"]]
    context = [f for f in found if not f["engine"]]
    lines = [f"# Reachable sinks: {_name(binary)}",
             f"Verdict: {len(leads)} engine sink(s) reachable"
             + (f" ({', '.join(sorted({f['cwe'] for f in leads}))})" if leads else "")
             + f"; {len(context)} catalogue-only API(s) reachable; {len(unreachable)} present "
               f"but not reachable; {len(sources)} input source(s).",
             f"root: {'entry point' if from_entry else 'entry point + export'}"]
    note = _catalogue.degraded_note()
    if note:
        lines.append(note)
    if not found and not unreachable:
        lines.append("\nNo catalogue sink is called in this CFG.\n"
                     "If the binary is statically linked the names may be missing: try "
                     "`find_sink_imports` on the attack-surface server first, then look the "
                     "addresses up in Ghidra and use `paths_to_address`.")
    if leads:
        by_cwe: dict[tuple[str, str], list[dict]] = defaultdict(list)
        for f in leads:
            by_cwe[(f["cwe"], f["klass"])].append(f)
        lines.append(f"\n## 🔴 Reachable ({len(leads)}) — analyse these")
        for (cwe, klass), items in sorted(by_cwe.items()):
            lines.append(f"\n### {cwe} ({klass})")
            for f in sorted(items, key=lambda x: (-x["callers"], x["name"])):
                lines.append(f"  - **{_name(f['name'])}** @ {hex(f['addr'])} — "
                             f"{f['callers']} callers")
                if f["caller_names"]:
                    lines.append("      from: " + ", ".join(_name(c) for c in f["caller_names"]))
    if context:
        by_klass: dict[str, list[str]] = defaultdict(list)
        for f in context:
            by_klass[f["klass"]].append(f["name"])
        lines.append(f"\n<details>Also reachable (catalogue only, {len(context)}): a lead only "
                     "with an argument traced to an input source.")
        for klass, names in sorted(by_klass.items()):
            lines.append(f"  - {klass}: {_listed(sorted(set(names)))}")
        lines.append("</details>")
    if unreachable:
        lines.append(f"\n## ⚪ Not reachable ({len(unreachable)}) — probably dead code")
        lines.append("  " + _listed(sorted({u['name'] for u in unreachable})))
        lines.append("  _Present in the binary but not reachable from the chosen roots. "
                     "Do not report them without proof that they can be invoked: they may be, "
                     "through indirect calls the static CFG does not resolve._")
    if sources:
        lines.append(f"\nInput sources in the CFG ({len(sources)}), for find_input_to_sink_flow: "
                     + _listed(sources))
    if found or unreachable:
        lines.append("\n⚠ The static CFG does not resolve indirect calls (function pointers, "
                     "vtables, GetProcAddress). 'Not reachable' means 'not reachable by a "
                     "direct route', not 'dead for certain'.")
    lines.append(f"\nChecked: {_catalogue.summary()}. Absent from this CFG: {len(absent)} of "
                 f"{len(checked)} ({absent_engine} of them engine sinks): not called in this "
                 "binary at all, which is not the same as 'not reachable'. A sink called only "
                 "through GetProcAddress or a static copy has no name here: check it with "
                 "paths_to_address.")
    return _cap("\n".join(lines), "lower max_depth, or ask about one sink with paths_to_sink")


@mcp.tool()
def paths_to_sink(path: TargetPath, sink_name: SinkName, max_paths: MaxPaths = 6,
                  max_depth: MaxDepth = 12) -> str:
    """Answer "can execution get from an entry point or export to this sink": the shortest call
    chains that reach one dangerous function, as a concrete list of functions to read.
    Returns: a verdict line, then per address of the sink its chains (names, then addresses),
    or why none was found.
    Next: decompile the functions of a chain in order, looking for where the data comes from
    and whether a length check exists; paths_to_address for a sink with no name."""
    ctx = _cached(path)
    proj = ctx["proj"]
    _fwd, rev = _build_callgraph(ctx)

    targets = _resolve_targets(ctx, sink_name)
    if not targets:
        raise ToolError(f"'{sink_name}' not found in the CFG. Check the exact name with "
                        "`reachable_sinks`, or use `paths_to_address` if you already have the "
                        "address from Ghidra.")

    roots: set[int] = {proj.entry}
    try:
        for exp in (proj.loader.main_object.exports or []):
            a = getattr(exp, "rebased_addr", None)
            if a:
                roots.add(a)
    except Exception:  # noqa: BLE001
        pass

    lines = [f"# Paths to {one_line(sink_name, NAME_CAP)}"]
    total = 0
    for t in targets:
        paths = _paths_to(rev, t, roots, max_depth, max_paths)
        if not paths:
            lines.append(f"\n## {hex(t)} — no path from an entry point or export")
            callers = rev.get(t, set())
            if callers:
                lines.append(f"  called from {len(callers)} functions, but none of them is "
                             "connected to the roots: probably an unresolved indirect call.")
            continue
        total += len(paths)
        lines.append(f"\n## {hex(t)} — {len(paths)} paths")
        for i, p in enumerate(paths, 1):
            chain = " → ".join(f"{_func_name(proj, a)}" for a in p)
            lines.append(f"  {i}. {chain}")
            lines.append(f"     ({' → '.join(hex(a) for a in p)})")
    lines.insert(1, f"Verdict: {total} call chain(s) from a root to {len(targets)} address(es) "
                    f"of {one_line(sink_name, NAME_CAP)}.")
    if total:
        lines.append("\nOpen the intermediate functions of each chain in Ghidra and look for: where "
                     "the buffer comes from, which length is used, whether there is a check.")
    return _cap("\n".join(lines), "lower max_paths or max_depth")


@mcp.tool()
def paths_to_address(path: TargetPath,
                     target_address: Annotated[str, Field(
                         pattern=r"^[ \t]*(?:0[xX])?[0-9a-fA-F]{1,16}[ \t]*$",
                         description="Start address of the function, in hex: e.g. '0x401a20'.")],
                     max_paths: MaxPaths = 6, max_depth: MaxDepth = 12) -> str:
    """Like paths_to_sink, for a function with no recognisable name: use it when Ghidra pointed
    you at an inlined copy loop, a custom parser or a sink reached through GetProcAddress.
    Returns: the call chains from an entry point or export to the function at that address, or
    the function that contains the address when it is not a function start.
    Next: decompile the functions of a chain in order."""
    ctx = _cached(path)
    proj = ctx["proj"]
    try:
        target = int(target_address, 16) if isinstance(target_address, str) else int(target_address)
    except ValueError:
        raise ToolError(f"invalid address: {target_address}. Give it in hex, e.g. '0x401a20'.") \
            from None
    _fwd, rev = _build_callgraph(ctx)

    if target not in rev and target not in {a for a in ctx["cfg"].functions}:
        # Maybe it is inside a function rather than at its head.
        try:
            fn = ctx["cfg"].functions.floor_func(target)
        except Exception:  # noqa: BLE001
            fn = None
        if fn:
            raise ToolError(f"{target_address} is not the start of a function. "
                            f"It belongs to `{one_line(fn.name, NAME_CAP)}` @ {hex(fn.addr)}. "
                            f"Re-run with target_address={hex(fn.addr)}.")
        raise ToolError(f"{target_address} is not in the CFG. Check the address in Ghidra "
                        "(it must be the start of a function in this binary).")

    roots: set[int] = {proj.entry}
    try:
        for exp in (proj.loader.main_object.exports or []):
            a = getattr(exp, "rebased_addr", None)
            if a:
                roots.add(a)
    except Exception:  # noqa: BLE001
        pass

    paths = _paths_to(rev, target, roots, max_depth, max_paths)
    if not paths:
        return (f"No path from an entry point/export to {target_address}.\n"
                "It may be dead code, or reached only through an indirect call.")
    lines = [f"# Paths to {target_address} ({_func_name(proj, target)}) — {len(paths)}"]
    for i, p in enumerate(paths, 1):
        lines.append(f"  {i}. " + " → ".join(_func_name(proj, a) for a in p))
    return _cap("\n".join(lines), "lower max_paths or max_depth")


@mcp.tool()
def function_callers(path: TargetPath,
                     function_name: Annotated[str, Field(
                         min_length=1, max_length=256,
                         description="Function or import name, e.g. 'parse_request', "
                                     "'memcpy'.")],
                     offset: Annotated[int, Field(
                         ge=0, le=10_000_000,
                         description="Callers to skip: 0 first, then the offset a truncation "
                                     "marker names.")] = 0,
                     limit: Annotated[int, Field(
                         ge=1, le=MAX_CALLERS_PAGE,
                         description=f"Callers per page (1-{MAX_CALLERS_PAGE}).")] = 100) -> str:
    """Who calls this function directly: the quick one-level lookup, without computing paths.
    Returns: per address of the function, its direct callers with their addresses; a last
    `…(truncated: ...; call again with offset=N)` line when there are more.
    Next: decompile a caller, or paths_to_sink for whole chains from an entry point."""
    offset, limit = max(0, int(offset)), max(1, min(int(limit), MAX_CALLERS_PAGE))
    ctx = _cached(path)
    proj = ctx["proj"]
    _fwd, rev = _build_callgraph(ctx)
    targets = _resolve_targets(ctx, function_name)
    if not targets:
        raise ToolError(f"'{function_name}' not found in the CFG. Check the exact name with "
                        "`reachable_sinks` or in Ghidra.")
    pairs = [(t, c) for t in targets for c in sorted(rev.get(t, set()))]
    page = pairs[offset:offset + limit]
    if pairs and not page:
        return _out.past_the_end(offset, len(pairs), "callers")
    lines = []
    for t in targets:
        shown = [c for tt, c in page if tt == t]
        if not shown and pairs:
            continue
        callers = rev.get(t, set())
        lines.append(f"## {_func_name(proj, t)} @ {hex(t)} — {len(callers)} direct callers")
        for c in shown:
            lines.append(f"  - {_func_name(proj, c)} @ {hex(c)}")
    if offset + len(page) < len(pairs):
        lines.append(_out.more(offset, len(page), len(pairs), "callers"))
    return _cap("\n".join(lines), "lower limit")


@mcp.tool()
def find_input_to_sink_flow(path: TargetPath,
                            source_name: Annotated[str, Field(
                                min_length=1, max_length=256,
                                description="Input API the binary calls, e.g. 'recv', "
                                            "'ReadFile', 'fgets', 'GetCommandLineW' "
                                            "(reachable_sinks lists them).")],
                            sink_name: SinkName, max_depth: MaxDepth = 15) -> str:
    """Narrow where input may reach a sink: the functions that call both an input source and a
    sink, and call chains from a source's caller to a sink's caller. A call-graph heuristic, not
    taint analysis: it says where to look, and a hit is confirmed only by reading the code.
    Returns: functions calling both (top priority), then indirect chains, or that no connection
    was found (not proof of absence).
    Next: decompile the functions listed and follow the buffer from the source to the sink."""
    ctx = _cached(path)
    proj = ctx["proj"]
    fwd, rev = _build_callgraph(ctx)

    sources = _resolve_targets(ctx, source_name)
    sinks = _resolve_targets(ctx, sink_name)
    if not sources:
        raise ToolError(f"source '{source_name}' not found in the CFG. Use an input API the "
                        "binary imports (recv, ReadFile, fgets, ...): `find_sink_imports` on the "
                        "attack_surface server lists them.")
    if not sinks:
        raise ToolError(f"sink '{sink_name}' not found in the CFG. Check the exact name with "
                        "`reachable_sinks`.")

    src_callers = {c for s in sources for c in rev.get(s, set())}
    sink_callers = {c for s in sinks for c in rev.get(s, set())}
    direct = src_callers & sink_callers

    lines = [f"# Flow {one_line(source_name, NAME_CAP)} → {one_line(sink_name, NAME_CAP)}"]
    if direct:
        lines.append(f"\n## 🔴 {len(direct)} functions call BOTH")
        lines.append("_Top priority: the same function reads input and passes it to a sink. "
                     "The classic pattern. Decompile these first._")
        for f in sorted(direct):
            lines.append(f"  - **{_func_name(proj, f)}** @ {hex(f)}")
    else:
        lines.append("\nNo function calls both the source and the sink directly.")

    # Indirect: a source caller that transitively reaches a sink caller.
    indirect = []
    for sc in src_callers:
        seen: set[int] = set()
        queue = deque([(sc, 0)])
        while queue:
            cur, d = queue.popleft()
            if cur in seen or d > max_depth:
                continue
            seen.add(cur)
            if cur in sink_callers and cur != sc:
                indirect.append((sc, cur, d))
                break
            queue.extend((n, d + 1) for n in fwd.get(cur, ()))
    if indirect:
        lines.append(f"\n## 🟠 {len(indirect)} indirect paths")
        for sc, tc, d in indirect[:15]:
            lines.append(f"  - {_func_name(proj, sc)} → …({d} hop)… → {_func_name(proj, tc)}")
        lines.append("_The data may travel along these chains. Check that it is the same "
                     "buffer and not two unrelated values._")

    if not direct and not indirect:
        lines.append("\n⚪ No connection found in the call graph. Not proof of "
                     "absence: indirect calls, globals and shared buffers "
                     "escape this analysis.")
    else:
        lines.append("\n⚠ Call-graph heuristic, not taint analysis. A result says "
                     "where to look, it is not a finding: confirm it by reading the "
                     "decompiled code before reporting it.")
    return _cap("\n".join(lines), "lower max_depth")


@mcp.tool()
def clear_cache() -> str:
    """Use after the target was rebuilt or patched under the same path: drop every cached CFG,
    so the next build_cfg reads the new file instead of answering from the stale graph.
    Returns: how many cached CFGs were dropped.
    Next: build_cfg on the target."""
    with _GUARD:
        n = len(_CACHE)
        _CACHE.clear()
    return f"Cache cleared ({n} CFGs removed)."


if __name__ == "__main__":
    mcp.run()
