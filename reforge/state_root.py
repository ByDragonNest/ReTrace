"""Where ReTrace's mutable state lives: the one rule, shared by `config` and the harness server.

`servers/retrace_mcp.py` must find the harness token in the state directory WITHOUT importing
`reforge.config` (which reads the settings and secrets store and may mint the access token), so
the rule lives here, in a module that imports only the standard library.

The order:
  1. REFORGE_STATE_DIR, when set;
  2. ROOT (the folder holding the `reforge` package), when it is a source checkout
     (`pyproject.toml` and `reforge/` there): the historical default, so an existing checkout
     keeps its data where it is;
  3. otherwise (an installed wheel, where ROOT is site-packages) the per-user data folder:
     ~/Library/Application Support/ReTrace on macOS, %LOCALAPPDATA%\\ReTrace on Windows,
     $XDG_DATA_HOME/retrace (or ~/.local/share/retrace) elsewhere.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import List, Optional

#: The marker ReTrace writes in a state folder it created itself (`state_perms.tighten_state`
#: narrows a folder only when it carries this marker or a `reforge.db`).
MARKER = ".retrace-state"

#: What an earlier version may have left beside the code (STATE_ROOT used to default to ROOT).
LEGACY_NAMES = ("reforge.db", "projects", "sessions", "jobs", "audit", "workspace",
                "settings.json", ".reforge_secrets.json", ".reforge_harness_token")


def is_source_checkout(root) -> bool:
    """`root` is a source checkout (it holds `pyproject.toml` and the `reforge/` package), not
    the site-packages folder of an installed wheel."""
    root = Path(root)
    return (root / "pyproject.toml").is_file() and (root / "reforge" / "__init__.py").is_file()


def user_data_dir() -> Path:
    """The per-user data folder (see the module docstring)."""
    home = Path.home()
    if sys.platform == "darwin":
        return home / "Library" / "Application Support" / "ReTrace"
    if sys.platform == "win32":
        local = os.environ.get("LOCALAPPDATA")
        return (Path(local) if local else home / "AppData" / "Local") / "ReTrace"
    xdg = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg) if xdg and Path(xdg).is_absolute() else home / ".local" / "share"
    return base / "retrace"


def default_state_root(env: Optional[str], root) -> Path:
    """Where the mutable state lives, from REFORGE_STATE_DIR (`env`) and ROOT."""
    if env:
        return Path(os.path.expanduser(env)).resolve()
    root = Path(root)
    if is_source_checkout(root):
        return root
    return user_data_dir()


def legacy_state_at(root, state_root) -> List[Path]:
    """State an earlier version left at ROOT (beside an installed package) that the state
    folder in force no longer reads: [] when ROOT is the state folder, or holds none."""
    root, state_root = Path(root), Path(state_root)
    try:
        if root.resolve() == state_root.resolve():
            return []
    except OSError:
        return []
    return [root / n for n in LEGACY_NAMES if os.path.lexists(root / n)]
