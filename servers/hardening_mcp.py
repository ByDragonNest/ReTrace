"""MCP server exposing the binary hardening / exploit-mitigation audit (PE & ELF).
Pure-Python + pefile; no external CLI needed. Reuses reforge.hardening.
"""
import os
import sys
from typing import Annotated

# Make sibling modules importable regardless of the CWD used to spawn this process.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from _reforge_locator import ensure_reforge, missing_reforge_message

_REFORGE_ROOT, _TRIED = ensure_reforge()

from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from pydantic import Field

try:
    from reforge.hardening import audit
    _IMPORT_ERROR = ""
except Exception as _e:  # noqa: BLE001
    audit = None
    _IMPORT_ERROR = str(_e)

mcp = FastMCP("hardening")


#: The tool contract (W4-4): the analysed file is `path`, described and bounded.
TargetPath = Annotated[str, Field(
    min_length=1, max_length=4096,
    description="The PE or ELF file to check: the project target's path (the placeholder "
                "ReTrace shows as Target), or another binary of the project.")]


@mcp.tool()
def hardening_audit(path: TargetPath) -> str:
    """Use on the target binary early: which exploit mitigations it has (DEP/NX, ASLR/PIE,
    stack canary/GS, CFG, SafeSEH, RELRO, FORTIFY, Authenticode). A missing one raises the
    exploitability of a memory-corruption bug and belongs in its finding. Nothing runs.
    Returns: a mitigations table (present, missing or not applicable, with a note each) and the
    number of missing mitigations.
    Next: weigh a memory-corruption finding's severity with the missing mitigations
    (retrace_exploitability); reach or Ghidra to find the sink they matter for."""
    if audit is None:
        raise ToolError(missing_reforge_message("hardening_audit", _TRIED, _IMPORT_ERROR))
    res = audit(path)
    if "error" in res:
        raise ToolError(f"Hardening audit of {path}: {res['error']}. Pass the project target's "
                        "path (the placeholder ReTrace shows as Target), or another PE or ELF "
                        "file of the project (list_artifacts lists them).")
    return res.get("text") or "Hardening audit produced no report."


if __name__ == "__main__":
    mcp.run()
