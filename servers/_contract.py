"""The tool contract shared by the bundled MCP servers (W2-5).

**Errors.** A tool that could not do the job (file missing, dependency missing, plugin
unreachable, refused, timed out) raises `ToolError` with a message that says what to do next.
The SDK turns it into an `isError` result, ReTrace's host reports it as `code: tool_error`, and
the agent never records it as evidence. A tool that did the job and found nothing returns text:
"no sink is reachable" is a result, "angr is not installed" is not.

**Long tools.** FastMCP runs a plain `def` tool on the server's event loop, so while it works the
server cannot read the next request, or the host's cancellation of this one. `offload` runs a
long tool in a worker thread instead: the server keeps answering, and when the host cancels, the
server stops waiting for the thread and replies at once. Python cannot kill the thread; its work
is bounded by the tool's own limits (a subprocess timeout, a per-path build lock).

Only `mcp` is imported here, so a server that uses this module stays as standalone as before.
"""
from __future__ import annotations

import functools
from typing import Any, Callable

from mcp.server.fastmcp.exceptions import ToolError

__all__ = ["ToolError", "offload"]


def offload(fn: Callable[..., Any]) -> Callable[..., Any]:
    """Register `fn` with FastMCP as an async tool that runs `fn` in a worker thread.

    Put it under `@mcp.tool()`. FastMCP reads the signature through `__wrapped__`, so the tool's
    schema is the one `fn` declares. The plain function stays reachable as `.fn` for in-process
    callers and tests.
    """
    @functools.wraps(fn)
    async def runner(**kwargs: Any) -> Any:
        import anyio.to_thread

        call = functools.partial(fn, **kwargs)
        try:
            return await anyio.to_thread.run_sync(call, abandon_on_cancel=True)
        except TypeError as exc:                     # anyio < 4.1 names it `cancellable`
            if "abandon_on_cancel" not in str(exc):
                raise
            return await anyio.to_thread.run_sync(call, cancellable=True)

    runner.fn = fn  # type: ignore[attr-defined]
    return runner
