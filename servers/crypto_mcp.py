"""MCP server exposing weak-crypto and hardcoded-secret scanning. Pure-Python; reuses
reforge.cryptosec. Secrets are redacted in the output.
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
    from reforge.cryptosec import scan
    _IMPORT_ERROR = ""
except Exception as _e:  # noqa: BLE001
    scan = None
    _IMPORT_ERROR = str(_e)

mcp = FastMCP("crypto")


#: The tool contract (W4-4): the analysed file is `path`, described and bounded.
TargetPath = Annotated[str, Field(
    min_length=1, max_length=4096,
    description="The file to scan: the project target's path (the placeholder ReTrace shows "
                "as Target), or another binary of the project.")]


@mcp.tool()
def crypto_secrets_scan(path: TargetPath) -> str:
    """Use to find weak or broken crypto (MD5/SHA1/DES/RC4/RC2/Blowfish/ECB), an insecure RNG
    and hardcoded secrets (private keys, cloud/API tokens, passwords) in the target binary.
    Secrets are returned REDACTED. Nothing runs.
    Returns: a table of weak algorithms (CWE, severity, note), the insecure RNG APIs, and a
    table of hardcoded secrets with redacted evidence; at most 5 distinct matches per type,
    the rest counted.
    Next: Ghidra string_uses or get_xrefs_to on a hit to see the code that uses it; a secret
    or weak algorithm in use is the finding, a string alone is not."""
    if scan is None:
        raise ToolError(missing_reforge_message("crypto_secrets_scan", _TRIED, _IMPORT_ERROR))
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError as e:
        raise ToolError(f"cannot read the file: {e}. Pass the project target's path (the "
                        "placeholder ReTrace shows as Target), or another file of the project "
                        "(list_artifacts lists them).") from None
    return scan(data).get("text") or "The crypto scan produced no report."


if __name__ == "__main__":
    mcp.run()
