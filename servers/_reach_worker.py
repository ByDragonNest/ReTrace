"""The child process of the reach server's `build_cfg` (`servers/reach_mcp.py` `_run_child`).

It loads one binary with angr, builds a fast CFG and writes back only plain data, as one JSON
object on its standard output: the architecture, the entry point, the export addresses, the
ranges of angr's synthetic objects, every function's address and name, the call-graph edges and
the CFG's node count. No angr object leaves this process. The server reads that object and kills
this process if it is still running at the build's deadline; a thread cannot be cancelled, a
process can, and its memory goes back to the system with it.

    python -s _reach_worker.py <binary> <budget seconds> <memory cap MB, 0 = none>

Bounds set here, on top of the server's kill at the deadline:
* Memory: RLIMIT_AS at the cap on Linux, so angr gets a MemoryError instead of taking the
  machine. macOS accepts the call but does not enforce an address-space limit, and Windows has no
  `resource` module: there the deadline is the only bound (`docs/installation.md`).
* CPU: RLIMIT_CPU at the budget plus CPU_GRACE seconds on POSIX (macOS enforces it), for a child
  whose server is gone before it could kill it.
* The server: it holds this process's standard input open; end of file there means the server
  exited, and this process exits too.

Never imported by the server, and not an MCP server (`servers/smoke_test.py` skips it).
"""
from __future__ import annotations

import json
import os
import sys
import threading
from typing import Any

#: The most characters of one function name sent back. Names come from the binary; the server
#: shows at most NAME_CAP of them, and no catalogue sink name is longer than this.
NAME_CAP = 1024
#: CPU seconds allowed beyond the wall-clock budget (RLIMIT_CPU): CPU time never runs ahead of
#: wall time, so this fires only when the server did not kill the build at its deadline.
CPU_GRACE = 60
#: Exit status when the server's end of standard input closed (the server is gone).
ORPHANED = 70


def _limit(budget: int, memory_mb: int) -> str:
    """Apply the CPU and memory limits this platform allows; say what the memory cap is."""
    try:
        import resource
    except ImportError:                                      # Windows
        return "not enforced on this platform"
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_CPU)
        want = budget + CPU_GRACE
        if hard != resource.RLIM_INFINITY:
            want = min(want, hard)
        if soft == resource.RLIM_INFINITY or want < soft:
            resource.setrlimit(resource.RLIMIT_CPU, (want, hard))
    except (ValueError, OSError):
        pass
    if memory_mb <= 0:
        return "none"
    if not sys.platform.startswith("linux"):
        return "not enforced on this platform"
    try:
        _soft, hard = resource.getrlimit(resource.RLIMIT_AS)
        cap = memory_mb * 1024 * 1024
        if hard != resource.RLIM_INFINITY:
            cap = min(cap, hard)
        resource.setrlimit(resource.RLIMIT_AS, (cap, hard))
        return f"{cap // (1024 * 1024)} MB"
    except (ValueError, OSError):
        return "not enforced on this platform"


def _watch_server() -> None:
    """Exit when the server's end of standard input closes (it exited or was killed)."""
    try:
        while sys.stdin.buffer.read(4096):
            pass
    except (OSError, ValueError):
        pass
    os._exit(ORPHANED)


def _ranges(proj: Any) -> list[list[int]]:
    """[min, max] of angr's synthetic `extern_object` and `kernel_object` (SimProcedure hooks)."""
    out = []
    for attr in ("extern_object", "kernel_object"):
        try:
            obj = getattr(proj.loader, attr, None)
            if obj is not None:
                out.append([int(obj.min_addr), int(obj.max_addr)])
        except Exception:  # noqa: BLE001, S112 - an object angr does not have is not a range
            continue
    return out


def snapshot(proj: Any, cfg: Any) -> dict[str, Any]:
    """What the server's tools read of a project and its CFG, as plain data."""
    functions: dict[str, str] = {}
    for addr, func in cfg.functions.items():
        functions[str(int(addr))] = str(getattr(func, "name", "") or "")[:NAME_CAP]
    edges: list[list[int]] = []
    try:
        edges = sorted({(int(a), int(b)) for a, b in cfg.functions.callgraph.edges()})
    except Exception:  # noqa: BLE001 - no call graph: every reach answer says nothing connects
        edges = []
    try:
        nodes = int(cfg.graph.number_of_nodes())
    except Exception:  # noqa: BLE001
        nodes = sum(1 for _ in cfg.graph.nodes())
    exports: list[int] = []
    try:
        for exp in (proj.loader.main_object.exports or []):
            addr = getattr(exp, "rebased_addr", None)
            if addr:
                exports.append(int(addr))
    except Exception:  # noqa: BLE001 - no export table: the entry point is the only root
        exports = []
    return {"arch": str(proj.arch.name), "entry": int(proj.entry), "exports": exports,
            "synthetic": _ranges(proj), "functions": functions,
            "edges": [list(e) for e in edges], "nodes": nodes}


def _detail(exc: BaseException) -> str:
    return (str(exc) or type(exc).__name__)[:600]


def build(path: str) -> dict[str, Any]:
    """{"ok": snapshot} or {"error": "import" | "memory" | "build", "detail": text}."""
    try:
        import logging

        import angr
        # angr is extremely chatty; its log lines would only fill the server's stderr.
        for noisy in ("angr", "cle", "pyvex", "claripy", "archinfo"):
            logging.getLogger(noisy).setLevel(logging.ERROR)
    except MemoryError:
        return {"error": "memory", "detail": ""}
    except Exception as exc:  # noqa: BLE001 - a broken angr install, said in words
        return {"error": "import", "detail": _detail(exc)}
    try:
        proj = angr.Project(path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, show_progressbar=False)
        return {"ok": snapshot(proj, cfg)}
    except MemoryError:
        return {"error": "memory", "detail": ""}
    except Exception as exc:  # noqa: BLE001 - every failure goes back as text
        return {"error": "build", "detail": _detail(exc)}


def main(argv: list[str]) -> int:
    path, budget, memory_mb = argv[1], int(argv[2]), int(argv[3])
    # The result goes to the original standard output; anything angr or a loader prints there
    # goes to stderr instead, so it cannot corrupt the JSON.
    result_fd = os.dup(1)
    os.dup2(2, 1)
    threading.Thread(target=_watch_server, daemon=True).start()
    cap = _limit(budget, memory_mb)
    result = build(path)
    result["memory_cap"] = cap
    data = json.dumps(result, separators=(",", ":")).encode("utf-8")
    with os.fdopen(result_fd, "wb") as out:
        out.write(data)
        out.flush()
    # Skip tearing down angr's heap: the server has what it needs.
    os._exit(0)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
