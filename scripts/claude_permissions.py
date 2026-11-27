#!/usr/bin/env python3
"""Generate Claude Code permission rules from ReTrace's MCP manifests.

ReTrace declares the risk class of every MCP tool in `reforge/manifests/*.json` and gates calls by
safety mode. When the same servers are driven from Claude Code (desktop app or CLI) instead, this
script turns those declarations into `permissions.allow` / `permissions.ask` entries, so one
policy governs both front-ends:

    python scripts/claude_permissions.py --mode assisted > permissions.json
    python scripts/claude_permissions.py --mode research --merge path/to/.claude/settings.json

Modes mirror reforge.policy:
  assisted  ask for sensitive_read, dynamic_execution, write_or_patch, network (ReTrace default)
  research  ask for dynamic_execution, network and target-modifying writes only; allow the rest.
            Meant for an isolated RE VM, where approving every breakpoint is noise.
In every mode a tool that runs code (dynamic_execution), and a tool whose manifest sets
requires_approval_always, is asked for.

The class used is the one ReTrace enforces: the manifest's, raised by the name heuristic where the
heuristic is higher (`reforge.policy`). A server whose manifest allow-lists its tools (the default)
gets one rule per declared tool and nothing for tools it grows later; only a manifest with
`allow_undeclared_tools: true` gets a whole-server rule.

`--merge` REPLACES the rules this script owns, which are every rule naming a manifested server
(`mcp__<server>` and `mcp__<server>__*`), in `allow` and `ask`. Switching from research to assisted
therefore drops the research allows instead of keeping them beside the new asks. `deny` and rules
for other servers are left alone.
Server names must match the keys in .mcp.json (they are the manifest `server` names).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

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
TARGET_WRITES = re.compile(r"(MemoryWrite|RegisterSet|write_memory|patch|assemble|finding_delete)", re.I)
SKIP = {"builtin"}            # ReTrace's own meta-tools, not an MCP server


def _resolved(server: str, tool: str, declared: str) -> str:
    """The class ReTrace enforces: never below what the tool's name suggests."""
    declared = declared if declared in RISK_ORDER else RISK_ORDER[-1]
    return higher_risk(declared, name_heuristic(f"{server}__{tool}"))


def owned_servers() -> set:
    """Servers whose rules this script owns (and replaces on --merge)."""
    out = set()
    for path in sorted(MANIFESTS.glob("*.json")):
        server = json.loads(path.read_text(encoding="utf-8"))["server"]
        if server not in SKIP:
            out.add(server)
    return out


def build(mode: str) -> dict:
    allow, ask = set(), set()
    gated = GATED[mode] | ALWAYS_ASK
    for path in sorted(MANIFESTS.glob("*.json")):
        m = json.loads(path.read_text(encoding="utf-8"))
        server = m["server"]
        if server in SKIP:
            continue
        # The same default as reforge.mcp_manifest.ServerManifest: a manifest that does not say
        # otherwise is an allow-list, and an undeclared class is the most dangerous one.
        default = m.get("default_risk_class", "write_or_patch")
        undeclared_ok = bool(m.get("allow_undeclared_tools", False))
        whole_server = undeclared_ok and default not in gated
        if whole_server:
            allow.add(f"mcp__{server}")                 # whole server, minus the asks below
        for t in m.get("tools", []):
            name = t["name"]
            rc = _resolved(server, name, t.get("risk_class", default))
            rule = f"mcp__{server}__{name}"
            if rc in gated or TARGET_WRITES.search(name) or t.get("requires_approval_always"):
                ask.add(rule)
            elif not whole_server:
                allow.add(rule)
    return {"permissions": {"allow": sorted(allow), "ask": sorted(ask)}}


def _owned(rule: str, servers: set) -> bool:
    if not isinstance(rule, str) or not rule.startswith("mcp__"):
        return False
    server = rule[len("mcp__"):].split("__", 1)[0]
    return server in servers


def merge(current: dict, generated: dict) -> dict:
    """Replace this script's rules in a settings dict; keep everything else."""
    servers = owned_servers()
    perms = current.setdefault("permissions", {})
    for key in ("allow", "ask"):
        kept = [r for r in perms.get(key, []) if not _owned(r, servers)]
        perms[key] = sorted(set(kept) | set(generated["permissions"][key]))
    return current


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--mode", choices=sorted(GATED), default="assisted")
    ap.add_argument("--merge", help="settings.json to update in place (other keys are kept)")
    a = ap.parse_args()
    out = build(a.mode)
    if a.merge:
        p = Path(a.merge)
        cur = json.loads(p.read_text(encoding="utf-8")) if p.is_file() else {}
        cur = merge(cur, out)
        perms = cur["permissions"]
        p.write_text(json.dumps(cur, indent=2) + "\n", encoding="utf-8")
        print(f"updated {p}: {len(perms['allow'])} allow, {len(perms['ask'])} ask", file=sys.stderr)
    else:
        print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
