"""Whether the commit guard (`.githooks/pre-commit`) is active in a source checkout. Read-only.

Batch 27. The hook refuses a commit that stages a secrets store, a settings file, a database, an
`.env` or key file, the harness token, or content shaped like a known credential. It is opt-in
(`scripts/install_git_hooks.sh` sets `core.hooksPath .githooks`), because git never runs a hook
from the repository by itself. ReTrace only READS git's configuration to say, in the Settings
"Security" section and at start, whether it is on. It never writes git configuration: changing a
developer's git setup is theirs to do, and a tool that edits it could be made to disable it.
"""
from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

#: The one command that turns the guard on, run from the checkout's folder.
HOOK_COMMAND = "sh scripts/install_git_hooks.sh"
HOOKS_DIR = ".githooks"
_TIMEOUT_S = 3.0


def _hook_file(root: Path) -> Path:
    return root / HOOKS_DIR / "pre-commit"


def hook_active(root) -> bool | None:
    """True when git, run in `root`, would use `root/.githooks` as its hooks folder and the
    pre-commit hook there is executable; False when it would not; None when `root` is not a git
    checkout of ReTrace's source, or git cannot be asked (absent, slow, failing). Runs
    `git config --get core.hooksPath` and nothing else."""
    root = Path(root)
    if not (root / ".git").exists() or not (root / "pyproject.toml").is_file():
        return None
    hook = _hook_file(root)
    env = {k: v for k, v in os.environ.items()
           if k not in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE")}
    try:
        done = subprocess.run(["git", "-C", str(root), "config", "--get", "core.hooksPath"],
                              capture_output=True, text=True, timeout=_TIMEOUT_S, env=env,
                              stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode == 1:                  # the key is not set
        return False
    if done.returncode != 0:
        return None
    value = done.stdout.strip()
    if not value:
        return False
    configured = Path(os.path.expanduser(value))
    if not configured.is_absolute():
        configured = root / configured
    try:
        same = configured.resolve() == (root / HOOKS_DIR).resolve()
        mode = os.stat(hook).st_mode
    except OSError:
        return False
    return bool(same and stat.S_ISREG(mode) and mode & stat.S_IXUSR)
