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
`allow`. Three exceptions, all towards stricter:
  * a bare whole-server allow for a manifested server (`mcp__ghidra`, `mcp__fuzz__*`), which this
    script wrote before it emitted per-tool rules, is dropped from `allow` and reported on stderr.
    It would auto-allow any tool the server grows. The same rule in `ask` or `deny` is kept.
    Servers ReTrace no longer ships (RETIRED_SERVERS) count as manifested here.
  * an `allow` for a tool ReTrace no longer ships (RETIRED_TOOLS: the exact names a retired
    server's last manifest declared, and tools removed from a server still shipped) is dropped
    and reported, with or without a sidecar. `ask` and `deny` are kept, unless a sidecar shows
    this script wrote them.
  * the sidecar is trusted only for rules this script could have generated
    (`mcp__<manifested server>__<declared tool>`, or a RETIRED_TOOLS rule); any other entry is
    ignored, so an edited sidecar cannot remove an unrelated user rule. A sidecar that is not valid JSON of the
    expected shape stops the merge with nothing written.
The two files are written one after the other: first the sidecar listing both the previous and
the new rules, then the settings, then the sidecar with the new rules only, so an interrupted run
leaves no generated rule unaccounted for. Deleting the sidecar makes every current rule count as
the user's: nothing is removed on the next merge (except bare whole-server allows and
retired-tool allows), so rules from an earlier mode stay until you remove them by hand.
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

from reforge.mcp_manifest import RISK_ORDER, with_name_floor  # noqa: E402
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
    "sbom__generate_sbom",
    "fuzz__corpus_minimize",
}
SKIP = {"builtin"}            # ReTrace's own meta-tools, not an MCP server
#: Servers ReTrace shipped and removed, with why. Their manifests are gone, so without this list an
#: allow rule an earlier run wrote for them (`mcp__findings`, `mcp__findings__finding_add`) would
#: look like the user's own and stay. Someone still running that server from an old copy would
#: then call it unattended.
RETIRED_SERVERS = {
    "findings": "W1-9: a second findings store that bypassed admission; use add_finding",
    "libs": "W1-9: superseded by sbom (detect_components, then cve_lookup by version range)",
    "floss": "W1-9: obfuscated-string recovery is malware-analysis tooling",
}
#: Tools no longer shipped: the exact tools the retired servers' last manifests declared
#: (reforge/manifests at f34277e), and tools removed from a server that still ships. Frozen here
#: because their manifest entries are gone: these are the only rules an earlier run could have
#: written for them, so they are the only ones a sidecar may claim.
RETIRED_TOOLS = {
    "findings": ("cvss_calculate", "export_report", "finding_add", "finding_delete", "finding_get",
                 "finding_list", "finding_update"),
    "libs": ("fingerprint_libraries",),
    "floss": ("floss_obfuscated_strings",),
    # Owner decision Q1: the harness token holds no raw:export, so the tool could never succeed.
    "retrace": ("retrace_raw_export",),
}
RETIRED_RULES = frozenset(f"mcp__{s}__{t}" for s, tools in RETIRED_TOOLS.items() for t in tools)


def _resolved(server: str, tool: str, declared: str) -> str:
    """The class ReTrace enforces: never below what the tool's name suggests."""
    declared = declared if declared in RISK_ORDER else RISK_ORDER[-1]
    return with_name_floor(declared, name_heuristic(f"{server}__{tool}"))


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


def manifested_servers() -> set:
    servers = set()
    for path in sorted(MANIFESTS.glob("*.json")):
        server = json.loads(path.read_text(encoding="utf-8"))["server"]
        if server not in SKIP:
            servers.add(server)
    return servers


def declared_rules() -> set:
    """Every rule `build` can generate, in any mode."""
    rules = set()
    for path in sorted(MANIFESTS.glob("*.json")):
        m = json.loads(path.read_text(encoding="utf-8"))
        if m["server"] not in SKIP:
            rules.update(f"mcp__{m['server']}__{t['name']}" for t in m.get("tools", []))
    return rules


def _whole_server(rule: str, servers: set) -> bool:
    """`mcp__<server>` or `mcp__<server>__*` for a manifested server."""
    if not isinstance(rule, str) or not rule.startswith("mcp__"):
        return False
    rest = rule[len("mcp__"):]
    return rest in servers or (rest.endswith("__*") and rest[:-3] in servers)


def merge(current: dict, generated: dict,
          owned: Optional[Dict[str, Iterable[str]]] = None) -> Tuple[dict, Dict[str, List[str]]]:
    """Put `generated` into a settings dict. Returns (settings, {"allow": [...], "ask": [...]} that
    this merge added).

    `owned` is what a previous merge added (from the sidecar), per list; an owned rule is removed
    only from the list it was put in, so a rule the user moved from allow to ask stays in ask.
    Only rules this script can generate are honoured as owned. A generated `allow` is skipped when
    the user asks for or denies the same rule. A whole-server allow for a manifested server is
    dropped (see the module docstring).
    """
    generable = declared_rules()
    owned = {key: {r for r in (owned or {}).get(key, []) if r in generable or r in RETIRED_RULES}
             for key in ("allow", "ask")}
    servers = manifested_servers() | set(RETIRED_SERVERS)
    perms = current.setdefault("permissions", {})
    user = {key: [r for r in perms.get(key, []) if r not in owned[key]] for key in ("allow", "ask")}
    dropped = [r for r in user["allow"] if _whole_server(r, servers)]
    if dropped:
        user["allow"] = [r for r in user["allow"] if r not in dropped]
        print(f"dropped whole-server allow rule(s) {', '.join(sorted(dropped))}: they would "
              f"auto-allow any tool those servers add; per-tool rules replace them",
              file=sys.stderr)
    retired = [r for r in user["allow"] if r in RETIRED_RULES]
    if retired:
        user["allow"] = [r for r in user["allow"] if r not in retired]
        print(f"dropped allow rule(s) {', '.join(sorted(retired))}: ReTrace no longer ships "
              f"these servers or tools ({', '.join(sorted({r.split('__')[1] for r in retired}))}); "
              f"an old copy must not run unattended", file=sys.stderr)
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


class SidecarError(ValueError):
    """The sidecar is not what this script writes; merging on top of it is refused."""


def sidecar(settings: Path) -> Path:
    return settings.with_name(settings.name + ".retrace-rules.json")


def read_sidecar(side: Path) -> Dict[str, List[str]]:
    """Owned rules from the sidecar; {} when there is none. Raises SidecarError when malformed."""
    if not side.is_file():
        return {}
    try:
        data = json.loads(side.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise SidecarError(f"{side}: {exc}") from exc
    rules = data.get("rules") if isinstance(data, dict) else None
    if not isinstance(rules, dict) or set(rules) - {"allow", "ask"} or not all(
            isinstance(v, list) and all(isinstance(r, str) for r in v) for v in rules.values()):
        raise SidecarError(f'{side}: expected {{"rules": {{"allow": [...], "ask": [...]}}}}')
    return rules


def _write_sidecar(side: Path, mode: str, rules: Dict[str, List[str]]) -> None:
    side.write_text(json.dumps({"generated_by": "scripts/claude_permissions.py", "mode": mode,
                                "rules": rules}, indent=2) + "\n", encoding="utf-8")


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
        try:
            owned = read_sidecar(side)
        except SidecarError as exc:
            print(f"refused: {exc}. Fix or delete the sidecar; nothing was written.",
                  file=sys.stderr)
            return 2
        cur, added = merge(cur, out, owned)
        perms = cur["permissions"]
        # Sidecar first, listing old and new, so an interruption cannot orphan a generated rule.
        _write_sidecar(side, a.mode, {k: sorted(set(owned.get(k, [])) | set(added[k]))
                                      for k in ("allow", "ask")})
        p.write_text(json.dumps(cur, indent=2) + "\n", encoding="utf-8")
        _write_sidecar(side, a.mode, added)
        n = len(added["allow"]) + len(added["ask"])
        print(f"updated {p}: {len(perms['allow'])} allow, {len(perms['ask'])} ask "
              f"({n} owned by this script, listed in {side.name})", file=sys.stderr)
    else:
        print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
