"""Locates the `reforge` package for the MCP servers that depend on it.

Why this exists
---------------
Several servers (bindiff, crypto, driver, fuzz, hardening, retrace, sbom, tshark, winsec) import
`reforge.*`, and attack_surface, reach, frida and the Ghidra bridge read the sink catalogue
through it (`_catalogue`, `reforge.sinks`, with a marked fallback). If the package is not found,
the `import` at the top of the file raises ModuleNotFoundError, the process dies before it can
even answer the MCP handshake, and the client shows nothing but:

    Server disconnected / Connection closed

which says nothing about what went wrong. The real cause ends up only in the log.

This module solves three problems:

1. **Finds `reforge` even when the servers have been moved.** It looks, in order, at the
   REFORGE_PATH environment variable, then at the parent of this file's directory (the project
   root of the <project>/servers/ layout) and nowhere else: an ancestor further up is not
   searched, so a `reforge/` planted in a parent of the project (a shared Downloads or temp
   folder) is never imported. Only a regular package (`reforge/__init__.py`) counts; a bare
   directory of .py files (a namespace package) is refused. Copying the
   servers into a folder outside the project is the most common way to break the import, because
   `reforge` stays behind: set REFORGE_PATH, or install the package (`pip install -e .`), which
   the normal import then finds without this module.

   The current directory is deliberately NOT searched. A server copied elsewhere and started
   from a directory that holds a planted `reforge/` would have imported that package and run it
   in a process the analyst trusts. The two documented layouts (servers inside the project, or
   REFORGE_PATH) never needed it.

2. **Never lets the server die.** If the package is not found the server still starts, and the
   tool returns a readable diagnosis inside the client, with the list of paths it tried. A tool
   that explains the problem beats a server that does not show up at all.

3. **Keeps ReTrace's settings out of a server that does not need them.** `reforge.config`
   reads the state directory and the secrets store, and creates an access token where there is
   none. A bundled server is started with the MCP SDK's default environment (no
   REFORGE_STATE_DIR), so importing it there took the package's own folder as the state
   directory: a crypto scan of a target with a weak-crypto string (cryptosec, then the
   redaction's known-secret lookup) wrote a secrets store, `jobs/` and `projects/` into it.
   The first `ensure_reforge()` of a fresh process therefore makes the module unimportable;
   the redaction does without it (ReTrace's own ingest redaction masks the known secrets in
   every tool result). A server that does need the settings (retrace's outbound gateway, fuzz's
   workspace roots) asks with `ensure_reforge(settings=True)`. A process that has already
   imported `reforge` (the test suite, ReTrace itself) is left as it is.
"""
from __future__ import annotations

import os
import sys
from typing import List, Optional, Tuple

def _candidate_roots() -> List[str]:
    """Directories that may hold the `reforge` package, in priority order."""
    roots: List[str] = []

    def add(p: Optional[str]) -> None:
        if not p:
            return
        p = os.path.abspath(p)
        if p not in roots:
            roots.append(p)

    # 1. Explicit override: always wins.
    env = os.environ.get("REFORGE_PATH")
    if env:
        add(env)
        # If the user points at the package itself rather than its parent, accept that too.
        add(os.path.dirname(env))

    # 2. The parent of THIS file's directory: <project>/servers/*.py with <project>/reforge/.
    #    No further walk up: every ancestor of a project folder (Downloads, a temp or shared
    #    directory) is a place where somebody else could have left a `reforge/`.
    add(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

    return roots


def _is_reforge_root(root: str) -> bool:
    pkg = os.path.join(root, "reforge")
    # A regular package only. A `reforge/` holding .py files but no __init__.py is a namespace
    # package, which Python would merge with any other `reforge/` on the path: refuse it.
    return os.path.isdir(pkg) and os.path.isfile(os.path.join(pkg, "__init__.py"))


#: ReTrace's settings module: unimportable in a bundled server unless it asks (point 3 above).
SETTINGS_MODULE = "reforge.config"


def _settings_policy(settings: bool) -> None:
    if settings:
        # Only this module's own block is lifted (a None entry); a loaded module stays.
        if SETTINGS_MODULE in sys.modules and sys.modules[SETTINGS_MODULE] is None:
            del sys.modules[SETTINGS_MODULE]
    elif "reforge" not in sys.modules and SETTINGS_MODULE not in sys.modules:
        sys.modules[SETTINGS_MODULE] = None  # type: ignore[assignment]


def ensure_reforge(*, settings: bool = False) -> Tuple[Optional[str], List[str]]:
    """Add the directory containing `reforge` to sys.path.

    Returns (root_found_or_None, list_of_paths_tried).
    Never raises: the caller decides how to degrade.

    Unless `settings` is true, a fresh process cannot import `reforge.config` afterwards (see
    the module docstring, point 3); `settings=True` lifts that.
    """
    _settings_policy(settings)
    tried = _candidate_roots()
    for root in tried:
        try:
            if _is_reforge_root(root):
                if root not in sys.path:
                    sys.path.insert(0, root)
                return root, tried
        except OSError:
            continue
    return None, tried


def missing_reforge_message(module: str, tried: List[str], original_error: str = "") -> str:
    """Diagnostic message a tool returns when `reforge` is unavailable."""
    lines = [
        f"⚠ The `reforge` package was not found, so `{module}` cannot be used.",
        "",
        "This server is an MCP wrapper around your `reforge` package: without that package it has",
        "no logic of its own to run.",
        "",
        "**Most likely cause:** the server files were copied into a folder outside the project and",
        "`reforge/` stayed behind. Every server that imports `reforge` (this one included) must",
        "stay next to the package, or be told where it is.",
        "",
        "**How to fix it — pick one of the three:**",
        "",
        "1. Set REFORGE_PATH in the MCP config to the folder that CONTAINS `reforge`:",
        '     "env": { "REFORGE_PATH": "C:/Users/<user>/Desktop/retrace" }',
        "",
        "2. Move the servers back into the project, next to `reforge/`, and use an absolute path",
        "   in the config (never a relative one: the spawn CWD is often C:\\Windows\\system32).",
        "",
        "3. Install `reforge` as a package in the environment:  pip install -e C:/path/to/project",
        "",
        f"**Paths searched ({len(tried)}):**",
    ]
    lines += [f"  - {p}" for p in tried[:12]]
    if len(tried) > 12:
        lines.append(f"  …and {len(tried) - 12} more")
    if original_error:
        lines += ["", f"Original error: {original_error}"]
    return "\n".join(lines)
