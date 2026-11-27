#!/usr/bin/env python3
"""Generate Claude Code permission rules from ReTrace's MCP manifests.

ReTrace declares the risk class of every MCP tool in `reforge/manifests/*.json` and gates calls by
safety mode. When the same servers are driven from Claude Code (desktop app or CLI) instead, this
script turns those declarations into `permissions.allow` / `permissions.ask` entries, so one
policy governs both front-ends:

    python scripts/claude_permissions.py --mode assisted > permissions.json
    python scripts/claude_permissions.py --mode research --merge path/to/.claude/settings.json

It imports `reforge`, so run it with the project's dependencies installed (the ReTrace venv).

Modes mirror reforge.policy:
  assisted  ask for sensitive_read, dynamic_execution, write_or_patch, network (ReTrace default)
  research  ask for dynamic_execution, network and target-modifying writes only; allow the rest.
            Meant for an isolated RE VM, where approving every breakpoint is noise.
In every mode these are asked for: a tool that runs code (dynamic_execution), a tool that writes
to an analyst-chosen path on the host (HOST_WRITES), a tool that changes the target
(TARGET_WRITES), and a tool whose manifest sets requires_approval_always.

The class used is the one ReTrace enforces: the manifest's, raised by the name heuristic where the
heuristic is higher (`reforge.policy`). Rules are emitted per declared tool only, never for a
whole server: a tool a server grows later, or a third-party tool the manifest does not list, gets
no rule, so Claude Code asks for it.

`--merge` replaces only the rules a previous `--merge` added. It records them in a sidecar file
next to the settings (`<settings>.retrace-rules.json`). Rules the user wrote are never removed, and
a user `ask` or `deny` is never weakened: a tool the user asks for or denies is not added to
`allow`.
Server names must match the keys in .mcp.json (they are the manifest `server` names).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
MANIFESTS = ROOT / "reforge" / "manifests"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from reforge.mcp_manifest import RISK_ORDER, higher_risk  # noqa: E402
from reforge.policy import name_heuristic  # noqa: E402

GATED = {
    "assisted": {"sensitive_read", "dynamic_execution", "write_or_patch", "network"},
    "research": {"dynamic_execution", "network"},
}
# Asked for in every mode, whatever GATED says: running code is never a frictionless default.
ALWAYS_ASK = {"dynamic_execution"}
# Writes that change the target itself are asked for in every mode.
TARGET_WRITES = re.compile(r"(MemoryWrite|RegisterSet|MiscParseExpression|write_memory|patch|"
                           r"(?<!dis)assemble|finding_delete)", re.I)
# Tools that write or delete files at a path the caller chooses, on the machine Claude Code runs
# on. Even on a research VM that machine holds the engagement data, and a planted string written to
# a shell rc file is code execution at the next login.
HOST_WRITES = {
    "retrace__retrace_raw_export",
    "sbom__generate_sbom",
    "fuzz__corpus_minimize",
}
SKIP = {"builtin"}            # ReTrace's own meta-tools, not an MCP server


def _resolved(server: str, tool: str, declared: str) -> str:
    """The class ReTrace enforces: never below what the tool's name suggests."""
    declared = declared if declared in RISK_ORDER else RISK_ORDER[-1]
    return higher_risk(declared, name_heuristic(f"{server}__{tool}"))


def build(mode: str) -> dict:
    allow, ask = set(), set()
    gated = GATED[mode] | ALWAYS_ASK
    for path in sorted(MANIFESTS.glob("*.json")):
        m = json.loads(path.read_text(encoding="utf-8"))
        server = m["server"]
        if server in SKIP:
            continue
        # The same default as reforge.mcp_manifest.ServerManifest: an undeclared class is the most
        # dangerous one.
        default = m.get("default_risk_class", "write_or_patch")
        for t in m.get("tools", []):
            name = t["name"]
            rc = _resolved(server, name, t.get("risk_class", default))
            rule = f"mcp__{server}__{name}"
            if (rc in gated or TARGET_WRITES.search(name) or t.get("requires_approval_always")
                    or f"{server}__{name}" in HOST_WRITES):
                ask.add(rule)
            else:
                allow.add(rule)
    return {"permissions": {"allow": sorted(allow), "ask": sorted(ask)}}


def merge(current: dict, generated: dict,
          owned: Optional[Dict[str, Iterable[str]]] = None) -> Tuple[dict, Dict[str, List[str]]]:
    """Put `generated` into a settings dict. Returns (settings, {"allow": [...], "ask": [...]} that
    this merge added).

    `owned` is what a previous merge added (from the sidecar), per list; an owned rule is removed
    only from the list it was put in, so a rule the user moved from allow to ask stays in ask.
    A generated `allow` is skipped when the user asks for or denies the same rule.
    """
    owned = owned or {}
    perms = current.setdefault("permissions", {})
    user = {key: [r for r in perms.get(key, []) if r not in set(owned.get(key, []))]
            for key in ("allow", "ask")}
    deny = set(perms.get("deny", []))
    added: Dict[str, List[str]] = {"allow": [], "ask": []}

    ask = list(user["ask"])
    for rule in generated["permissions"]["ask"]:
        if rule not in ask and rule not in deny:
            ask.append(rule)
            added["ask"].append(rule)
    allow = list(user["allow"])
    for rule in generated["permissions"]["allow"]:
        if rule in allow or rule in deny or rule in ask:
            continue
        allow.append(rule)
        added["allow"].append(rule)
    perms["allow"], perms["ask"] = sorted(allow), sorted(ask)
    return current, {k: sorted(v) for k, v in added.items()}


def sidecar(settings: Path) -> Path:
    return settings.with_name(settings.name + ".retrace-rules.json")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--mode", choices=sorted(GATED), default="assisted")
    ap.add_argument("--merge", help="settings.json to update in place (other keys are kept)")
    a = ap.parse_args()
    out = build(a.mode)
    if a.merge:
        p = Path(a.merge)
        cur = json.loads(p.read_text(encoding="utf-8")) if p.is_file() else {}
        side = sidecar(p)
        owned = json.loads(side.read_text(encoding="utf-8")).get("rules", {}) \
            if side.is_file() else {}
        cur, added = merge(cur, out, owned)
        perms = cur["permissions"]
        p.write_text(json.dumps(cur, indent=2) + "\n", encoding="utf-8")
        side.write_text(json.dumps({"generated_by": "scripts/claude_permissions.py",
                                    "mode": a.mode, "rules": added}, indent=2) + "\n",
                        encoding="utf-8")
        n = len(added["allow"]) + len(added["ask"])
        print(f"updated {p}: {len(perms['allow'])} allow, {len(perms['ask'])} ask "
              f"({n} owned by this script, listed in {side.name})", file=sys.stderr)
    else:
        print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
