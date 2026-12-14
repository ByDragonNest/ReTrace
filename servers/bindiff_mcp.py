"""MCP server exposing security-oriented binary diff (patch-analysis triage). Pure-Python;
reuses reforge.bindiff. Compares two binary versions across security-relevant dimensions.
"""
import os
import sys


# Make sibling modules importable regardless of the CWD used to spawn this process.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from _reforge_locator import ensure_reforge, missing_reforge_message

_REFORGE_ROOT, _TRIED = ensure_reforge()

from typing import Any

from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError

from _contract import one_line

try:
    from reforge.bindiff import diff, render
    _IMPORT_ERROR = ""
except Exception as _e:  # noqa: BLE001
    diff = render = None
    _IMPORT_ERROR = str(_e)

#: The most characters of one value from the binaries (an import, a string, a library name or
#: version, a path) the report prints.
VALUE_CAP = 200


def _one_line_all(value: Any) -> Any:
    """`value` with every string in it on one line and capped (`one_line`): the diff's values are
    the binaries' own (an import name can hold a newline; a string can be any length), and the
    report prints each in a row of its own."""
    if isinstance(value, str):
        return one_line(value, VALUE_CAP)
    if isinstance(value, dict):
        return {k: _one_line_all(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_one_line_all(v) for v in value]
    return value


def _report(res: dict) -> str:
    """The diff's report, rendered again from values made safe to print (batch 11)."""
    if render is None or not isinstance(res.get("delta"), dict):
        return res.get("text") or ""
    shown = {**res, "a": _one_line_all(res.get("a") or {}), "b": _one_line_all(res.get("b") or {}),
             "delta": _one_line_all(res["delta"])}
    return render(shown)

mcp = FastMCP("bindiff")


@mcp.tool()
def binary_diff(path_a: str, path_b: str) -> str:
    """Security diff between two versions of a binary (A=old, B=new): changes in mitigations,
    imports, dangerous sinks, third-party library versions, weak crypto, hardcoded secrets and
    strings. Surfaces the security-relevant delta to triage a patch. Not a basic-block BinDiff."""
    if diff is None:
        raise ToolError(missing_reforge_message("binary_diff", _TRIED, _IMPORT_ERROR))
    res = diff(path_a, path_b)
    if "error" in res:
        raise ToolError(f"Binary diff: {res['error']}. Pass the absolute paths of both versions.")
    return _report(res) or "The diff produced no report."


if __name__ == "__main__":
    mcp.run()
