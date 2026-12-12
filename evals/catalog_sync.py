"""Keep the eval tool catalogues (`catalog/<server>.yaml`) equal to what the servers advertise.

A taped scenario offers the model the tools of `catalog/<server>.yaml`, and the model reads their
descriptions and input schemas as it would a live server's. Those must be the bundled server's
own: after W4-4 rewrote the contracted tools' descriptions and schemas, catalogues written by hand
kept the old ones, and the evals measured contracts the product no longer ships. So each catalogue
entry's `description` and `schema` are rendered from the server's own advertisement (FastMCP's
`list_tools()`: the docstring and the generated input schema, exactly what `MCPHost` hands the
agent), and only `name` and `risk_class` (checked against the manifest by `tests/test_evals.py`)
stay hand-written. For a contracted tool the manifest's `input_schema` is the same schema
(`tests/test_tool_contracts.py` checks that), so the catalogue agrees with both.

`tags` and `cost` are the host's: `MCPHost` gives each tool the `tags` and `cost` its server's
manifest declares for it, else its server's entry in the shipped catalogue
(`reforge/mcp.servers.default.json`), and `search_tools` ranks by them and lists them to the
model (`ToolRegistry.search`, `describe`). Both are rendered here through the host's own merge
(`mcp_host.tool_meta` into a `ToolInfo`), so a taped run cannot rank or describe a tool
differently from the product: hand-written per-tool tags once did exactly that.

`catalogue_hint` and `server_tags` (one each per file) are what the host gives every tool of the
server whatever the tool's own tags: `server_tags` says what kind of server it is, and the mode
preload (`agent.resolve_mode_tools`) lands a fallback only on a server carrying the entry's tag
(a missing `server_tags` once dropped `GetCallStack` from taped debugger runs). The hint is
the `risk_class` of the server's catalogue entry, what `ToolInfo.risk_class` carries and
`policy.resolve_risk` takes as its `catalogue_hint`. The taped host passes that, as the live host
does; each tool's `risk_class` below it is the manifest's class, for a reader, and
`tests/test_evals.py` checks it against the manifest.

    python3 -m evals.catalog_sync            # rewrite the catalogues from the servers
    python3 -m evals.catalog_sync --check    # exit 1, naming the stale files, when they drift
                                             # (descriptions, schemas, tags, cost
                                             # or the risk-class hint)

`tests/test_evals.py` fails on drift. Needs the MCP SDK (`mcp.server.fastmcp`), as loading a
server does; nothing here starts a server or runs a tool.
"""
from __future__ import annotations

import argparse
import asyncio
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

import yaml

EVALS_DIR = Path(__file__).resolve().parent
REPO_ROOT = EVALS_DIR.parent
CATALOG_DIR = EVALS_DIR / "catalog"
SERVERS_DIR = REPO_ROOT / "servers"

#: The bundled server behind each catalogue.
SERVER_FILES = {"ghidra": "bridge_mcp_ghidra.py", "x64dbg": "x64dbg.py", "fuzz": "fuzz_mcp.py"}
#: The host's per-server metadata: the catalogue ReTrace ships (`config._resolve_servers_config`
#: falls back to it; an operator's own `mcp.servers.json` is theirs, not the product's).
HOST_CATALOGUE = REPO_ROOT / "reforge" / "mcp.servers.default.json"
#: The keys of a catalogue entry, in the order they are written.
KEYS = ("name", "description", "schema", "risk_class", "tags", "cost")
GENERATED = ("# GENERATED: `description` and `schema` are what the server advertises (its "
             "docstring and\n# input schema); `tags`, `cost`, `catalogue_hint` and `server_tags` "
             "are what the host\n# gives each tool (`mcp_host.tool_meta`: the tool's manifest "
             "entry, else the server's\n# entry in reforge/mcp.servers.default.json). Run "
             "`python3 -m evals.catalog_sync` after a change;\n# never edit them here.\n")


_MODULES: Dict[str, Any] = {}


def _server_module(server: str):
    if server not in _MODULES:
        path = SERVERS_DIR / SERVER_FILES[server]
        if str(SERVERS_DIR) not in sys.path:
            sys.path.insert(0, str(SERVERS_DIR))          # the servers import their siblings
        spec = importlib.util.spec_from_file_location(f"_retrace_eval_catalog_{server}", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _MODULES[server] = module
    return _MODULES[server]


def host_entry(server: str, catalogue: Path = HOST_CATALOGUE) -> Dict[str, Any]:
    """The shipped catalogue's entry for `server`: what `MCPHost` passes as `server_meta`."""
    raw = json.loads(catalogue.read_text(encoding="utf-8"))
    entry = (raw.get("mcpServers", raw) or {}).get(server)
    if not isinstance(entry, dict):
        raise ValueError(f"{catalogue.name} has no entry for server {server!r}")
    return entry


def host_meta(server: str, tool: str | None = None,
              catalogue: Path = HOST_CATALOGUE) -> Dict[str, Any]:
    """{"tags", "cost", "risk_class", "server_tags"} as `MCPHost` gives them to `tool` of `server`
    (`ToolInfo` built from `mcp_host.tool_meta`): the tool's manifest tags and cost where declared,
    the server's otherwise; `risk_class` (the catalogue hint) and `server_tags` are always the
    server's. Without `tool`, the server's own values."""
    from reforge.mcp_host import ToolInfo, tool_meta

    entry = host_entry(server, catalogue)
    meta = tool_meta(server, tool, entry) if tool else entry
    info = ToolInfo(server, tool or "_", "", {}, server_meta=meta)
    return {"tags": list(info.tags), "cost": info.cost, "risk_class": info.risk_class,
            "server_tags": list(info.server_tags)}


def advertised(server: str) -> Dict[str, Tuple[str, Dict[str, Any]]]:
    """{tool: (description, input schema)} as the bundled server lists them to an MCP client."""
    tools = asyncio.run(_server_module(server).mcp.list_tools())
    return {t.name: (t.description or "", dict(t.inputSchema or {})) for t in tools}


class _Dumper(yaml.SafeDumper):
    pass


def _str(dumper: yaml.SafeDumper, value: str):
    # Multi-line descriptions as literal blocks, so a diff reads like the docstring it came from.
    style = "|" if "\n" in value and value == value.rstrip(" ") else None
    return dumper.represent_scalar("tag:yaml.org,2002:str", value, style=style)


def _list(dumper: yaml.SafeDumper, value: list):
    # Short lists of names (`required`, `tags`) on one line, as they were written by hand.
    flow = all(isinstance(v, str) and "\n" not in v for v in value)
    return dumper.represent_sequence("tag:yaml.org,2002:seq", value, flow_style=flow)


_Dumper.add_representer(str, _str)
_Dumper.add_representer(list, _list)


def _header(text: str) -> str:
    """The file's leading comment, without the GENERATED note (any version of it: the note is
    always the header's last lines, so everything from its first line on is dropped)."""
    lines = []
    for line in text.splitlines(keepends=True):
        if not line.startswith("#") or line.startswith("# GENERATED:"):
            break
        lines.append(line)
    return "".join(lines)


def render(path: Path) -> str:
    """The catalogue at `path` with every entry's description and schema taken from its server,
    its tags and cost as the host gives them to that tool, and the server's risk-class hint."""
    text = path.read_text(encoding="utf-8")
    raw = yaml.safe_load(text) or {}
    server = raw["server"]
    if server not in SERVER_FILES:
        raise ValueError(f"{path.name}: no bundled server for {server!r}")
    live = advertised(server)
    server_meta = host_meta(server)
    hint, server_tags = server_meta["risk_class"], server_meta["server_tags"]
    tools: List[Dict[str, Any]] = []
    for entry in raw.get("tools") or []:
        name = entry["name"]
        if name not in live:
            raise ValueError(f"{path.name}: {server} does not advertise {name!r}")
        meta = host_meta(server, name)
        out = dict(entry)
        out["description"], out["schema"] = live[name]
        out["tags"], out["cost"] = list(meta["tags"]), meta["cost"]
        tools.append({k: out[k] for k in KEYS if k in out}
                     | {k: v for k, v in out.items() if k not in KEYS})
    body = yaml.dump({"server": server, "catalogue_hint": hint, "server_tags": server_tags,
                      "tools": tools}, Dumper=_Dumper, sort_keys=False, allow_unicode=True,
                     width=88)
    rendered = _header(text) + GENERATED + body
    # What a run loads must be exactly what the server advertises.
    loaded = yaml.safe_load(rendered)
    assert (loaded["tools"], loaded["catalogue_hint"], loaded["server_tags"]) == \
        (tools, hint, server_tags), path.name
    return rendered


def stale(directory: Path | None = None, write: bool = False) -> List[str]:
    """Catalogue files whose text differs from what `render` makes; rewritten when `write`.
    `directory` defaults to CATALOG_DIR, read at call time."""
    out = []
    for path in sorted((directory or CATALOG_DIR).glob("*.yaml")):
        want = render(path)
        if path.read_text(encoding="utf-8") != want:
            out.append(path.name)
            if write:
                path.write_text(want, encoding="utf-8")
    return out


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python3 -m evals.catalog_sync", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="report drift, write nothing")
    args = ap.parse_args(argv)
    try:
        changed = stale(write=not args.check)
    except ValueError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    if args.check:
        for name in changed:
            print(f"stale: catalog/{name} (run python3 -m evals.catalog_sync)")
        if not changed:
            print("catalogues match the servers")
        return 1 if changed else 0
    for name in changed:
        print(f"rewrote catalog/{name}")
    if not changed:
        print("catalogues already match the servers")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
