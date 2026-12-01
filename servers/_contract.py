"""The tool contract shared by the bundled MCP servers (W2-5).

**Errors.** A tool that could not do the job (file missing, dependency missing, plugin
unreachable, refused, timed out) raises `ToolError` with a message that says what to do next.
The SDK turns it into an `isError` result, ReTrace's host reports it as `code: tool_error`, and
the agent never records it as evidence. A tool that did the job and found nothing returns text:
"no sink is reachable" is a result, "angr is not installed" is not.

**Long tools.** FastMCP runs a plain `def` tool on the server's event loop, so while it works the
server cannot read the next request, or the host's cancellation of this one. `offload` runs a
long tool in a worker thread instead: the server keeps answering, and when the host cancels, the
server stops waiting for the thread and replies at once.

Python cannot stop that thread: an abandoned call keeps running until its own work ends. Most
offloaded tools bound that work themselves (a subprocess timeout, a wall-clock budget); one that
cannot - an angr CFG build - is bounded only by the budget it enforces itself, if any. What
`offload` guarantees is that abandoned threads cannot pile up: each tool has a fixed number of
slots, a thread holds its slot until it really finishes, and a call that finds every slot taken
is refused at once with a ToolError instead of starting one more thread.

Only `mcp` is imported here, so a server that uses this module stays as standalone as before.
"""
from __future__ import annotations

import functools
import threading
from typing import Any, Callable, Optional

from mcp.server.fastmcp.exceptions import ToolError

__all__ = ["ToolError", "offload", "is_network_path", "refuse_network_path"]


def is_network_path(path: str) -> bool:
    """Whether `path` names a file on another machine (UNC). On Windows, opening one - even
    checking that it exists - sends the analyst's NTLM credentials to that machine, so a path the
    model chose (or the target planted) must never be one. Covers `\\\\host\\share`, `//host`,
    `\\\\?\\UNC\\`, `\\\\.\\UNC\\` and the redirector devices behind GLOBALROOT."""
    p = str(path or "").strip().replace("/", "\\").upper()
    if not p.startswith("\\\\"):
        return False
    if p.startswith(("\\\\?\\UNC\\", "\\\\.\\UNC\\")):
        return True
    if p.startswith(("\\\\?\\", "\\\\.\\")):
        return any(dev in p for dev in ("\\DEVICE\\MUP", "\\??\\UNC\\",
                                        "\\DEVICE\\LANMANREDIRECTOR", "\\DEVICE\\WEBDAVREDIRECTOR"))
    return True                                              # \\host\share


def refuse_network_path(path: str, what: str = "path") -> None:
    """Raise ToolError when `path` is a network (UNC) path."""
    if is_network_path(path):
        raise ToolError(f"{what} {path!r} is a network (UNC) path and was refused: opening it "
                        "would send this machine's Windows credentials to another host. Copy the "
                        "file to a local folder and pass that path.")

#: Worker threads one offloaded tool may hold at a time, running or abandoned.
DEFAULT_SLOTS = 2


def offload(fn: Optional[Callable[..., Any]] = None, *, slots: int = DEFAULT_SLOTS,
            busy: str = "") -> Any:
    """Register a tool with FastMCP as an async tool that runs it in a worker thread.

    Put it under `@mcp.tool()`, bare (`@offload`) or with options
    (`@offload(slots=1, busy="...")`). FastMCP reads the signature through `__wrapped__`, so the
    tool's schema is the one the function declares. The plain function stays reachable as `.fn`
    for in-process callers and tests (it does not take a slot).

    The slot is taken INSIDE the worker thread, without blocking, and released when the function
    returns - including after the host gave up on the call - so `slots` bounds the threads this
    tool can ever have alive. A call with no free slot raises ToolError(`busy`).
    """
    def decorate(func: Callable[..., Any]) -> Callable[..., Any]:
        gate = threading.BoundedSemaphore(max(1, int(slots)))
        refusal = busy or (f"{func.__name__} is already running {max(1, int(slots))} time(s) on "
                           "this server, possibly for a call that timed out and is still "
                           "finishing. Wait for it and call again.")

        def guarded(**kwargs: Any) -> Any:
            if not gate.acquire(blocking=False):
                raise ToolError(refusal)
            try:
                return func(**kwargs)
            finally:
                gate.release()

        @functools.wraps(func)
        async def runner(**kwargs: Any) -> Any:
            import anyio.to_thread

            call = functools.partial(guarded, **kwargs)
            try:
                return await anyio.to_thread.run_sync(call, abandon_on_cancel=True)
            except TypeError as exc:                 # anyio < 4.1 names it `cancellable`
                if "abandon_on_cancel" not in str(exc):
                    raise
                return await anyio.to_thread.run_sync(call, cancellable=True)

        runner.fn = func  # type: ignore[attr-defined]
        runner.slots = gate  # type: ignore[attr-defined]
        return runner

    return decorate(fn) if fn is not None else decorate
