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
GATED = {
    "assisted": {"sensitive_read", "dynamic_execution", "write_or_patch", "network"},
    "research": {"dynamic_execution", "network"},
}
# Writes that change the target itself are asked for in every mode.
TARGET_WRITES = re.compile(r"(MemoryWrite|RegisterSet|write_memory|patch|assemble|finding_delete)", re.I)
SKIP = {"builtin"}            # ReTrace's own meta-tools, not an MCP server


def build(mode: str) -> dict:
    allow, ask = set(), set()
    for path in sorted(MANIFESTS.glob("*.json")):
        m = json.loads(path.read_text(encoding="utf-8"))
        server = m["server"]
        if server in SKIP:
            continue
        default = m.get("default_risk_class", "safe_read")
        declared = {t["name"]: t.get("risk_class", default) for t in m.get("tools", [])}
        undeclared_ok = m.get("allow_undeclared_tools", True)
        gated = GATED[mode]
        if undeclared_ok and default not in gated:
            allow.add(f"mcp__{server}")                 # whole server, minus the asks below
        for name, rc in declared.items():
            rule = f"mcp__{server}__{name}"
            if rc in gated or TARGET_WRITES.search(name) or m.get("requires_approval_always"):
                ask.add(rule)
            elif not (undeclared_ok and default not in gated):
                allow.add(rule)
    return {"permissions": {"allow": sorted(allow), "ask": sorted(ask)}}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--mode", choices=sorted(GATED), default="assisted")
    ap.add_argument("--merge", help="settings.json to update in place (other keys are kept)")
    a = ap.parse_args()
    out = build(a.mode)
    if a.merge:
        p = Path(a.merge)
        cur = json.loads(p.read_text(encoding="utf-8")) if p.is_file() else {}
        perms = cur.setdefault("permissions", {})
        for key in ("allow", "ask"):
            perms[key] = sorted(set(perms.get(key, [])) | set(out["permissions"][key]))
        p.write_text(json.dumps(cur, indent=2) + "\n", encoding="utf-8")
        print(f"updated {p}: {len(perms['allow'])} allow, {len(perms['ask'])} ask", file=sys.stderr)
    else:
        print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
