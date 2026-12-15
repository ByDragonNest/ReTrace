"""The Ghidra bridge's answer shapes for decompiled code, as taped (batch 12).

Under ReTrace's host (`RETRACE_HOST_FRAMES=1`, set by `reforge/mcp_host.py` for the bundled
servers) `servers/bridge_mcp_ghidra.py` answers:

* `decompile_function` / `decompile_function_by_address`: the code in a bare backtick fence with a
  `c` info string, the fence longer than any backtick run in the code (`_contract.fence`). A
  function larger than one answer (OUTPUT_CAP) is cut at a line end, the fence closed, and the
  shared truncation marker follows it.
* `decompile_callers`: a header naming the callers, the callers rule, a blank line, a paging
  marker when more callers exist, then per caller `## Caller <name> (call site <addr>)
  [t:<8 hex>]`, the caller's fenced code and `[end t:<8 hex>]`, the tag drawn after the code
  exists so the code cannot carry it.

The bridge cannot be imported here: it needs the MCP SDK and `requests` at import time, and the
corpus, the scenario loader and the long-function renderer stay standard-library only (they run
at discovery). So this module REPLICATES the bridge's compact formatting as pure functions, and
`tests/test_eval_bridge_format.py` pins it: it runs the real bridge tools (a fake 1.x plugin
answering, `RETRACE_HOST_FRAMES=1`, the same tag source) on the same inputs, and on every taped
decompile and callers answer, and requires the same text. The bridge's constants (OUTPUT_CAP, the
callers rule, the marker room, the least code shown) are read from its source, not copied.

Tags are never fixed: `TagSource` draws them from a seeded generator, so a tape renders the same
on every author run, and the taped host (`adapters.TapedHost`) draws fresh ones for every answer
it serves, as the bridge does.

Misses (batch 16): `miss(tool, args)` is what ReTrace's host reads when Ghidra has nothing for the
call: the GhidraMCP 1.x plugin's reply (`PLUGIN_MISS`) mapped as the bridge maps it (`v1_failure`,
its failure and hint tables read from its source), a failure raised as a ToolError and worded by
FastMCP (`tool_error`), anything else the tool's ordinary answer (`listing`). A tape entry
`miss: true` is served through it; `tests/test_eval_ghidra_misses.py` pins it to the real bridge
through a real MCP round trip.

Listings (batch 17): `listing_answer(tool, args, world)` is what ReTrace's host reads of the
bridge's list_functions, search_functions_by_name, list_imports, find_dangerous_imports,
list_strings, string_uses, get_function_xrefs and get_xrefs_to when the plugin holds `world`'s
program: the plugin's lines in the shapes of the bridge's own 2.x -> 1.x renderers (`<name> at
<addr>`, `<name> @ <addr>`, `<name> -> EXTERNAL:<8 hex>`, `<addr>: "<escaped>"`, `From <addr> in
<function> [<TYPE>]`), the bridge's paging, marker, cap, catalogue and composite on top. What the
replica assumes of the plugin that nothing here states is `ASSUMED_LISTINGS`.
`tests/test_eval_ghidra_listings.py` pins it to the real bridge on a fake plugin holding the same
program.
"""
from __future__ import annotations

import ast
import hashlib
import random
import re
import unicodedata
from collections.abc import Iterable, Mapping, Sequence
from functools import lru_cache
from pathlib import Path
from typing import Any

#: The text ReTrace's host reads for an MCP result with no content (`MCPHost._flatten`).
from reforge.evidence import NO_OUTPUT

REPO_ROOT = Path(__file__).resolve().parent.parent
SERVERS = REPO_ROOT / "servers"
BRIDGE = SERVERS / "bridge_mcp_ghidra.py"
CONTRACT = SERVERS / "_contract.py"
OUT = SERVERS / "_out.py"

#: The tools whose answers this module shapes.
DECOMPILE_TOOLS = ("ghidra__decompile_function", "ghidra__decompile_function_by_address")
CALLERS_TOOL = "ghidra__decompile_callers"


class FormatError(ValueError):
    """Input the bridge would not answer this way (or that this replica does not cover)."""


# --------------------------------------------------------------------------- the bridge's constants
def _constants(path: Path, names: Sequence[str]) -> dict[str, Any]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found: dict[str, Any] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name) and t.id in names:
                    found[t.id] = ast.literal_eval(node.value)
    missing = [n for n in names if n not in found]
    if missing:
        raise FormatError(f"{path.name} defines no {', '.join(missing)}")
    return found


@lru_cache(maxsize=1)
def constants() -> dict[str, Any]:
    """OUTPUT_CAP, _CALLERS_MARKER_ROOM, _MIN_CODE_SHOWN, CALLERS_RULE and decompile_callers'
    default `limit` (CALLERS_LIMIT) of the bridge, NAME_CAP of the contract and the truncation
    MARKER of servers/_out.py, read from their source."""
    out = _constants(BRIDGE, ("OUTPUT_CAP", "_CALLERS_MARKER_ROOM", "_MIN_CODE_SHOWN",
                              "CALLERS_RULE"))
    out.update(_constants(CONTRACT, ("NAME_CAP",)))
    out.update(_constants(OUT, ("MARKER",)))
    out["CALLERS_LIMIT"] = _default(BRIDGE, "decompile_callers", "limit")
    return out


def _default(path: Path, function: str, arg: str) -> Any:
    """The default value of `arg` in `function`'s signature in `path`."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == function:
            args = node.args.args
            defaults = dict(zip([a.arg for a in args[len(args) - len(node.args.defaults):]],
                                node.args.defaults, strict=True))
            if arg in defaults:
                return ast.literal_eval(defaults[arg])
    raise FormatError(f"{path.name}: {function} has no default for {arg}")


# --------------------------------------------------------------------------- servers/_contract.py
_HIDDEN = ("Cc", "Cf", "Zl", "Zp", "Co", "Cn")
_HIDDEN_CHARS = frozenset("\u034f\u115f\u1160\u3164\uffa0\u2800")
_HIDDEN_RANGES = ((0xFE00, 0xFE0F), (0xE0100, 0xE01EF))
_ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x9b[0-?]*[ -/]*[@-~]"
                   r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?|\x1b[ -~]?")
_BACKTICKS = re.compile(r"`+")
_LANG = re.compile(r"[A-Za-z0-9_+.-]{1,20}")


def is_hidden(ch: str) -> bool:
    if ch in _HIDDEN_CHARS:
        return True
    code = ord(ch)
    if any(lo <= code <= hi for lo, hi in _HIDDEN_RANGES):
        return True
    return unicodedata.category(ch) in _HIDDEN


def one_line(value: Any, cap: int | None = None) -> str:
    text = str(value)
    if cap is not None and len(text) > cap:
        text = text[:cap] + "\u2026"
    if text.isascii() and text.isprintable():
        return text
    out = []
    for ch in text:
        if ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif is_hidden(ch):
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    return "".join(out)


def untrusted_text(value: Any) -> str:
    text = _ANSI.sub("", str(value).replace("\r\n", "\n"))
    if text.isascii() and text.replace("\n", "").replace("\t", "").isprintable():
        return text
    out = []
    for ch in text:
        if ch in "\n\t":
            out.append(ch)
        elif ch == "\r":
            out.append("\\r")
        elif is_hidden(ch):
            out.append(f"\\x{ord(ch):02x}" if ord(ch) < 0x100 else f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    return "".join(out)


def _body(value: Any, limit: int | None, keep: str):
    raw = str(value)
    total = len(raw)
    head_kept = keep == "head"
    if limit and total > limit:
        shown = raw[:limit] if head_kept else raw[-limit:]
    else:
        shown = raw
    body = untrusted_text(shown).rstrip("\n")
    if limit and len(body) > limit:
        body = body[:limit] if head_kept else body[len(body) - limit:]
    return body, len(shown), total


def fence_for(body: str) -> str:
    """A backtick fence longer than any backtick run in `body`: the content cannot close it."""
    return "`" * max(3, max((len(run) for run in _BACKTICKS.findall(body)), default=0) + 1)


def fence(value: Any, limit: int | None = None, *, lang: str = "text",
          keep: str = "tail") -> str:
    """`_contract.fence`: the compact frame."""
    body, _shown, _total = _body(value, limit, keep)
    f = fence_for(body)
    info = lang if isinstance(lang, str) and _LANG.fullmatch(lang) else "text"
    return f"{f}{info}\n{body}\n{f}"


# --------------------------------------------------------------------------- the 1.x plugin's reply
def _visible(line: str) -> str:
    if line.isascii() and line.isprintable():
        return line
    return "".join(f"\\u{ord(ch):04x}" if ch != "\t" and is_hidden(ch) else ch for ch in line)


def _v1_lines(text: str) -> list[str]:
    lines = (text or "").split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return [_visible(line[:-1] if line.endswith("\r") else line) for line in lines]


def plugin_code(reply: str, *, by: str) -> str:
    """The code the bridge holds once a 1.x plugin replied `reply`: `safe_post("decompile")`
    (by name: lines joined, stripped) or `safe_get("decompile_function")` (by address, and
    each caller in decompile_callers: lines joined)."""
    lines = _v1_lines(reply)
    return "\n".join(lines).strip() if by == "name" else "\n".join(lines)


# --------------------------------------------------------------------------- the bridge
def _code_block(code: str, room: int | None = None) -> str:
    limit = room if room is not None and len(code) > room else None
    return fence(code, limit, lang="c", keep="head")


def _fit_block(code: str, budget: int) -> tuple[str | None, int]:
    least = constants()["_MIN_CODE_SHOWN"]
    block = _code_block(code)
    if len(block) <= budget:
        return block, len(code)
    keep = len(code) - (len(block) - budget)
    for _ in range(6):
        if keep < least:
            break
        head = code[:keep]
        cut = head.rfind("\n")
        if cut >= keep * 3 // 4:
            head = head[:cut]
        block = _code_block(code, len(head))
        if len(block) <= budget:
            return block, len(head)
        keep = len(head) - (len(block) - budget) - 1
    return None, 0


def _framed_code(code: str, hint: str) -> str:
    cap, marker = constants()["OUTPUT_CAP"], constants()["MARKER"]
    block, shown = _fit_block(code, cap)
    if block is not None and shown == len(code):
        return block
    hint = (hint or "ask for less").strip().rstrip(".")
    width = len(str(len(code)))
    marker_room = len(f"\n{marker}showing {'9' * width} of {len(code)} characters; {hint})")
    block, shown = _fit_block(code, cap - marker_room)
    if block is None:
        return f"{marker}{len(code)} characters; {hint})"[:cap]
    return f"{block}\n{marker}showing {shown} of {len(code)} characters; {hint})"


_HINT_BY_NAME = ("the function is larger than one answer: read the rest with "
                 "disassemble_function on its address")
_HINT_BY_ADDRESS = ("the function is larger than one answer: read the rest with "
                    "disassemble_function on this address")


def decompiled(reply: str, *, by: str = "name") -> str:
    """What `decompile_function` (by="name") or `decompile_function_by_address` (by="address")
    answers in compact mode when the 1.x plugin's reply is `reply`."""
    if by not in ("name", "address"):
        raise FormatError("by must be 'name' or 'address'")
    return _framed_code(plugin_code(reply, by=by),
                        _HINT_BY_NAME if by == "name" else _HINT_BY_ADDRESS)


def _more(start: int, shown: int, total: int | None, unit: str) -> str:
    marker = constants()["MARKER"]
    nxt = start + shown
    span = f"{start + 1}-{nxt}"
    if total is None:
        return f"{marker}showing {span} {unit}; there may be more; call again with offset={nxt})"
    return f"{marker}showing {span} of {int(total)} {unit}; call again with offset={nxt})"


def callers(name: str, sites: Sequence[tuple[str, str]], code_at: Mapping[str, str], *,
            tags: TagSource, limit: int | None = None, offset: int = 0,
            complete: bool = True, skipped: int = 0) -> str:
    """What `decompile_callers(name, limit, offset)` answers in compact mode. `sites`: the call
    sites as the bridge keeps them from the plugin's references, in order, one per calling
    function, `(address, function)`; `code_at[address]`: the plugin's reply decompiling the
    function at that call site; `complete`: the references were read to their end (no paging
    note, fewer than the bridge's cap). `tags` draws each section's tag. `skipped`: the references
    the bridge skipped (not a CALL/JUMP, or the function's own thunk), which its answer names only
    when no call site is left; `parse_xrefs` counts them."""
    c = constants()
    cap, marker = c["OUTPUT_CAP"], c["MARKER"]
    limit = c["CALLERS_LIMIT"] if limit is None else limit
    limit, offset = max(1, min(int(limit), 20)), max(0, int(offset))
    if not sites:
        return (f"No call sites found for '{name}'"
                + (f" ({skipped} non-call references skipped)." if skipped else ".")
                + " Check the name with search_functions_by_name or list_imports.")
    chosen = list(sites)[offset:offset + limit]
    if not chosen:
        raise FormatError("an offset past the callers is not replicated")
    cap_name = c["NAME_CAP"]
    out = [f"# Callers of '{one_line(name, cap_name)}': "
           + ", ".join(f"{one_line(f, cap_name) if f else '?'} @ {a}" for a, f in chosen), ""]
    out.insert(1, c["CALLERS_RULE"])
    if offset + len(chosen) < len(sites) or not complete:
        out.append(_more(offset, len(chosen), len(sites) if complete else None,
                         "calling functions") + "\n")
    for i, (addr, func) in enumerate(chosen):
        shown = one_line(func, cap_name) if func else "?"
        heading = f"## Caller {shown} (call site {addr})"
        code = plugin_code(code_at[addr], by="address")
        room = cap - len("\n".join(out)) - len(heading) - 40 - c["_CALLERS_MARKER_ROOM"]
        block, kept = _fit_block(code, room)
        if block is not None:
            tag = tags.tag(block)
            out.append(f"{heading} [t:{tag}]\n{block}\n[end t:{tag}]\n")
        if block is not None and kept == len(code):
            continue
        left = len(chosen) - i - (1 if block is not None else 0)
        more = f"; {left} more caller(s) of this page not shown" if left else ""
        cut = "; the last caller's code is cut" if block is not None else ""
        out.append(f"{marker}the answer reached its {cap}-character cap{cut}{more}; "
                   "lower `limit`, or decompile one caller with decompile_function_by_address)")
        break
    text = "\n".join(out)
    if len(text) > cap:
        raise FormatError("a callers answer above OUTPUT_CAP is not replicated")
    return text


# --------------------------------------------------------------------------- misses (batch 16)
#: What the GhidraMCP 1.x plugin replies when it has nothing for the arguments, per bridge tool:
#: (the plugin endpoint the tool asks, the reply, `{arg}` standing for the argument as sent).
#: Sources, as `servers/bridge_mcp_ghidra.py` reads the plugin (GhidraMCPPlugin.java 1.4):
#: "Function not found" and the "No function found at or containing address " prefix are in the
#: bridge's own table of the plugin's in-band failures (`_V1_FAILURES`); "No references found to
#: function: X" is named in its module docstring as an empty result; "No functions matching 'X'"
#: is the plugin reply `tests/test_ghidra_bridge.py` pins (written from the plugin source). The
#: two empty replies are `ASSUMED_MISSES`. decompile_callers asks function_xrefs; string_uses
#: asks strings with the substring as the plugin's filter.
PLUGIN_MISS: dict[str, tuple[str, str]] = {
    "ghidra__decompile_function": ("decompile", "Function not found"),
    "ghidra__decompile_function_by_address": (
        "decompile_function", "No function found at or containing address {address}"),
    "ghidra__disassemble_function": (
        "disassemble_function", "No function found at or containing address {address}"),
    "ghidra__get_function_xrefs": ("function_xrefs", "No references found to function: {name}"),
    "ghidra__decompile_callers": ("function_xrefs", "No references found to function: {name}"),
    "ghidra__search_functions_by_name": ("searchFunctions", "No functions matching '{query}'"),
    "ghidra__get_xrefs_to": ("xrefs_to", ""),
    "ghidra__string_uses": ("strings", ""),
}
#: The plugin replies above that nothing in this repository states: the 1.x plugin's
#: `paginateList` returns "" for a page with no items, and neither getXrefsTo nor
#: listDefinedStrings has an empty-result message of its own. Pinned so that widening it is a
#: visible change.
ASSUMED_MISSES = {"xrefs_to": "", "strings": ""}
#: The tools `miss` answers, the bridge's argument a miss echoes, and what the argument must look
#: like for the replica to answer (anything else is an argument error, which it does not
#: replicate: FastMCP's validation, the bridge's own refusal of an empty query).
MISS_TOOLS = tuple(PLUGIN_MISS)
_MISS_ARG = {"ghidra__decompile_function": "name",
             "ghidra__decompile_function_by_address": "address",
             "ghidra__disassemble_function": "address",
             "ghidra__get_function_xrefs": "name", "ghidra__decompile_callers": "name",
             "ghidra__search_functions_by_name": "query", "ghidra__get_xrefs_to": "address",
             "ghidra__string_uses": "substring"}
#: Arguments of the miss tools whose value FastMCP checks against the bridge's annotations
#: (`Address`, `FunctionName`, the page sizes, `Offset`): (minimum, maximum) for an integer.
_PAGES = {"ghidra__get_xrefs_to": {"limit": (1, 500), "offset": (0, 10_000_000)},
          "ghidra__decompile_callers": {"limit": (1, 20), "offset": (0, 10_000_000)},
          "ghidra__string_uses": {"limit": (1, 100), "offset": (0, 10_000_000)}}


def _source_values(path: Path) -> dict[str, Any]:
    """The module-level assignments of `path` that are literals, or literals built from string
    names, frozensets, tuples and dicts of them (the bridge's failure and hint tables)."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names: dict[str, Any] = {}

    def value(node: ast.AST) -> Any:
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Name) and node.id in names:
            return names[node.id]
        if isinstance(node, ast.Tuple):
            return tuple(value(e) for e in node.elts)
        if isinstance(node, ast.Set):
            return {value(e) for e in node.elts}
        if isinstance(node, ast.Dict):
            return {value(k): value(v) for k, v in zip(node.keys, node.values, strict=True)}
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id == "frozenset" and len(node.args) == 1 and not node.keywords):
            return frozenset(value(node.args[0]))
        raise ValueError(ast.dump(node)[:80])

    for node in tree.body:
        target, val = None, None
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target, val = node.targets[0], node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            target, val = node.target, node.value
        if isinstance(target, ast.Name):
            try:
                names[target.id] = value(val)
            except ValueError:
                continue
    return names


def _default_hint(path: Path) -> str:
    """The hint `_v1_failure` gives a failure its hint table does not name: the second argument
    of its `_V1_HINTS.get(...)`."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "_v1_failure":
            for sub in ast.walk(node):
                if (isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute)
                        and sub.func.attr == "get" and isinstance(sub.func.value, ast.Name)
                        and sub.func.value.id == "_V1_HINTS" and len(sub.args) == 2
                        and isinstance(sub.args[1], ast.Constant)):
                    return str(sub.args[1].value)
    raise FormatError(f"{path.name}: _v1_failure has no default hint")


@lru_cache(maxsize=1)
def failure_tables() -> dict[str, Any]:
    """The bridge's `_V1_FAILURES`, `_V1_HINTS`, `_NO_PROGRAM`, `_v1_failure`'s default hint and
    its ADDRESS_PATTERN, read from its source."""
    found = _source_values(BRIDGE)
    missing = [n for n in ("_V1_FAILURES", "_V1_HINTS", "_NO_PROGRAM", "ADDRESS_PATTERN")
               if n not in found]
    if missing:
        raise FormatError(f"{BRIDGE.name}: cannot read {', '.join(missing)}")
    return {"failures": found["_V1_FAILURES"], "hints": found["_V1_HINTS"],
            "no_program": found["_NO_PROGRAM"], "default_hint": _default_hint(BRIDGE),
            "address": re.compile(found["ADDRESS_PATTERN"])}


def v1_failure(endpoint: str, reply: str) -> str | None:
    """`_v1_failure`: the ToolError message the bridge raises when a one-line 1.x reply is one of
    that endpoint's failures, else None."""
    t = failure_tables()
    line = (reply or "").strip()
    if not line or "\n" in line:
        return None
    exact, prefixes = t["failures"].get(endpoint, (frozenset(), ()))
    if line == t["no_program"] or line in exact or (prefixes and line.startswith(prefixes)):
        hint = t["hints"].get(line, t["default_hint"])
        return f"Ghidra could not do '{endpoint}': {_visible(line)[:400]}. {hint}"
    return None


def tool_error(tool: str, message: str) -> str:
    """What ReTrace's host reads of a ToolError the tool raised: FastMCP wraps the message
    (`Tool.run`: "Error executing tool <name>: ...") and sends it as the error's one text."""
    return f"Error executing tool {tool.split('__', 1)[-1]}: {message}"


def listing(lines: Sequence[str]) -> str:
    """What ReTrace's host reads of a tool that returned a list: one text content per element,
    joined with newlines (`MCPHost._flatten`); no content at all reads as NO_OUTPUT."""
    return "\n".join(lines) if lines else NO_OUTPUT


def miss_argument(tool: str, args: Mapping[str, Any]) -> str:
    """The argument a miss of `tool` echoes, checked as the bridge's annotations check it.
    FormatError for arguments the replica does not answer (an argument error, not a miss)."""
    if tool not in PLUGIN_MISS:
        raise FormatError(f"{tool}: no miss replica")
    key = _MISS_ARG[tool]
    value = args.get(key)
    if not isinstance(value, str) or not value:
        raise FormatError(f"{tool}: `{key}` must be a non-empty string")
    if key == "address" and not failure_tables()["address"].match(value):
        raise FormatError(f"{tool}: {value[:40]!r} is not an address as the bridge takes one")
    if key == "name" and tool != "ghidra__get_function_xrefs" and len(value) > 512:
        raise FormatError(f"{tool}: a name longer than 512 characters")
    if key == "substring" and len(value) > 200:
        raise FormatError(f"{tool}: a substring longer than 200 characters")
    for arg, (lo, hi) in _PAGES.get(tool, {}).items():
        if arg in args and (isinstance(args[arg], bool) or not isinstance(args[arg], int)
                            or not lo <= args[arg] <= hi):
            raise FormatError(f"{tool}: `{arg}` must be an integer in {lo}-{hi}")
    return value


def plugin_miss(tool: str, args: Mapping[str, Any]) -> tuple[str, str]:
    """(endpoint, reply) of the 1.x plugin when it has nothing for `args`."""
    value = miss_argument(tool, args)
    endpoint, reply = PLUGIN_MISS[tool]
    return endpoint, reply.replace("{" + _MISS_ARG[tool] + "}", value)


def miss(tool: str, args: Mapping[str, Any], *, skipped: int = 0) -> tuple[str, bool]:
    """(text, is_error) ReTrace's host reads when `tool` is called with `args` and Ghidra has
    nothing for them: no such function, no function at or containing the address, no
    references, no match. The 1.x plugin's reply (`PLUGIN_MISS`) goes through the bridge as the
    bridge maps it: a reply that is one of the endpoint's failures raises ToolError (an MCP tool
    error, as FastMCP words it); anything else is the tool's ordinary answer. `skipped`: for
    decompile_callers, the references the bridge left out as not a call (`parse_xrefs`), when
    the function has only those. FormatError for arguments the replica does not answer."""
    endpoint, reply = plugin_miss(tool, args)
    failed = v1_failure(endpoint, reply)
    if tool == CALLERS_TOOL:
        if failed:
            return tool_error(tool, failed), True
        # No reference line parses: no call site, and the bridge says so in its own words.
        return callers(args["name"], [], {}, tags=TagSource(0), skipped=skipped), False
    if failed:
        return tool_error(tool, failed), True
    if tool == "ghidra__string_uses":
        # string_uses lists the plugin's matching strings; with none it answers in its words.
        if _v1_lines(reply):
            raise FormatError("string_uses: a miss with matching strings is not a miss")
        return f"No strings containing '{args['substring']}'.", False
    return listing(_v1_lines(reply)), False


# --------------------------------------------------------------------------- listings (batch 17)
#: The tools whose answers are listings of the program's facts (functions, imports, strings,
#: references), rendered by `listing_answer` from a world of structured facts.
LISTING_TOOLS = ("ghidra__list_functions", "ghidra__list_imports", "ghidra__list_strings",
                 "ghidra__search_functions_by_name", "ghidra__get_function_xrefs",
                 "ghidra__get_xrefs_to", "ghidra__find_dangerous_imports",
                 "ghidra__string_uses")
#: The bridge function behind each listing tool (its defaults are read from its signature).
_LISTING_FUNCTION = {t: t.split("__", 1)[1] for t in LISTING_TOOLS}
#: The arguments of each listing tool with defaults, as the bridge declares them.
_LISTING_ARGS = {
    "ghidra__list_functions": ("offset", "limit"),
    "ghidra__list_imports": ("offset", "limit"),
    "ghidra__list_strings": ("offset", "limit", "filter"),
    "ghidra__search_functions_by_name": ("offset", "limit"),
    "ghidra__get_function_xrefs": ("offset", "limit"),
    "ghidra__get_xrefs_to": ("offset", "limit"),
    "ghidra__find_dangerous_imports": (),
    "ghidra__string_uses": ("limit", "offset"),
}
#: What the replica assumes of the GhidraMCP 1.x plugin's listings. No plugin source is in this
#: repository: "recalled" marks behaviour taken from the upstream plugin's source as remembered
#: (GhidraMCPPlugin.java 1.x), "assumed" behaviour nothing states. Each is pinned by a test, so
#: changing one is a visible change. The bridge's own part is `BRIDGE_DECIDES`.
ASSUMED_LISTINGS = {
    "paging": "assumed: a page is lines[offset:offset + limit], joined with newlines; past the "
              "end, ''",
    "list_functions": "recalled: every function (getFunctions(true)), in address order, as "
                      "`<name> at <entry>` lines; the whole list, never paged by the plugin",
    "searchFunctions": "recalled: a case-insensitive substring of the name; the matching "
                       "`<name> @ <entry>` lines sorted as strings (Collections.sort: by name, "
                       "then address), not in address order; none: \"No functions matching 'q'\"",
    "strings": "recalled: defined strings in address order, `<address>: \"<value>\"`, the value "
               "through the plugin's escapeString (printable ASCII kept as is, quotes and "
               "backslashes included; \\n \\r \\t; any other character \\xNN of its low "
               "byte), not the bridge's 2.x `_escape`; `filter` a case-insensitive substring of "
               "the value",
    "imports": "assumed: the external symbols in the program's order; a PE's at EXTERNAL:<8 hex "
               "digits>, `<name> -> <address>`",
    "references": "assumed: in the order of the referring address; `From <address> in "
                  "<function> [<TYPE>]`",
    "references_to_imports": "assumed against the recalled plugin: a call of an import is a "
                             "reference from its call site, so function_xrefs of an import "
                             "lists the calls. The recalled 1.x function_xrefs looks the name up "
                             "among the program's own functions only (getFunctions(true)): for "
                             "an import without a thunk of that name the real answer may be "
                             "\"No references found to function: X\", and a real PE's calls go "
                             "through the import table (a READ/DATA reference to the pointer)",
}
#: What the bridge decides, not the plugin (servers/bridge_mcp_ghidra.py, read by the tests that
#: run it): the plugin's lines are passed through `_v1_lines` (hidden characters made visible);
#: list_functions is paged by the bridge (a past-the-end message, a marker with the total);
#: list_imports and get_xrefs_to get a marker without a total when a page is full; every
#: `_listing` keeps whole lines below OUTPUT_CAP - 300 and cuts one longer line; the shapes of
#: the 2.x renderers; find_dangerous_imports (servers/_catalogue.py on the import list);
#: string_uses' composite, its "(no xref)", its marker and its cap; search's empty query refused.
BRIDGE_DECIDES = ("_v1_lines", "list_functions paging", "listing marker", "listing cap",
                  "find_dangerous_imports", "string_uses composite", "empty search query")


@lru_cache(maxsize=1)
def listing_constants() -> dict[str, Any]:
    """MAX_PAGE, IMPORT_SCAN_LIMIT and every listing tool's argument defaults, read from the
    bridge's source."""
    out = _constants(BRIDGE, ("MAX_PAGE", "IMPORT_SCAN_LIMIT", "IMPORT_REF_CAP",
                              "IMPORT_SLOTS_FOLLOWED"))
    out["defaults"] = {tool: {arg: _default(BRIDGE, _LISTING_FUNCTION[tool], arg)
                              for arg in args}
                       for tool, args in _LISTING_ARGS.items()}
    return out


# ---- what the 1.x plugin writes. The shapes are the bridge's: its 2.x -> 1.x renderers
# (`_V2_ROUTES`: "every tool returns the 1.x text shape either way"), its docstrings and its
# module docstring's `String.format("From %s%s [%s]", ...)`; tests pin each to the renderer.
def function_line(name: str, address: str) -> str:
    """A `list_functions` line: `<name> at <address>`."""
    return f"{name} at {address}"


def search_line(name: str, address: str) -> str:
    """A `searchFunctions` line: `<name> @ <address>`."""
    return f"{name} @ {address}"


def import_line(name: str, address: str) -> str:
    """An `imports` line: `<name> -> <address>`."""
    return f"{name} -> {address}"


def escape(value: Any) -> str:
    """A string's content as the bridge's 2.x renderer writes it (`_escape`): printable ASCII
    kept, quotes and backslashes escaped, \\n \\r \\t, then `\\xNN` / `\\uNNNN` for the rest.
    A 1.x plugin's lines carry its own escaping (`plugin_escape`)."""
    out = []
    for ch in str(value or ""):
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif 32 <= code < 127:
            out.append(ch)
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif code < 256:
            out.append(f"\\x{code:02x}")
        else:
            out.append(f"\\u{code:04x}")
    return "".join(out)


def plugin_escape(value: Any) -> str:
    """A string's content as the 1.x plugin's escapeString writes it
    (`ASSUMED_LISTINGS["strings"]`, recalled): printable ASCII as is (quotes and backslashes
    too), \\n \\r \\t, any other character `\\xNN` of its low byte."""
    out = []
    for ch in str(value or ""):
        code = ord(ch)
        if 32 <= code < 127:
            out.append(ch)
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        else:
            out.append(f"\\x{code & 0xFF:02x}")
    return "".join(out)


def string_line(address: str, value: str) -> str:
    """A 1.x `strings` line: `<address>: "<content>"`, the content through the plugin's
    escapeString (the bridge's 2.x renderer has the same shape with `escape`)."""
    return f'{address}: "{plugin_escape(value)}"'


def ref_line(address: str, function: str, rtype: str) -> str:
    """A reference line: `From <address> in <function> [<TYPE>]`, `From <address> [<TYPE>]`
    when no function holds the referring address."""
    return f"From {address}{' in ' + function if function else ''} [{rtype}]"


def plugin_page(lines: Sequence[str], offset: int, limit: int) -> list[str]:
    """The plugin's page of a list (`ASSUMED_LISTINGS["paging"]`)."""
    return list(lines[offset:offset + limit]) if offset < len(lines) else []


def _reply(lines: Sequence[str]) -> list[str]:
    """The bridge's lines of a plugin reply made of `lines` (`safe_get`: split on newlines only,
    every hidden character made visible)."""
    return _v1_lines("\n".join(lines))


# ---- the bridge
def past_the_end(offset: int, total: int, unit: str) -> str:
    """`_out.past_the_end`."""
    return (f"(offset {int(offset)} is past the end: there are {int(total)} {unit}; "
            "call again with a lower offset)")


def out_more(start: int, shown: int, total: int | None, unit: str) -> str:
    """`_out.more` with the bridge's call wording."""
    start, shown = max(0, int(start)), max(0, int(shown))
    if not shown:
        if total is not None and start >= int(total):
            return past_the_end(start, int(total), unit)
        return (f"{constants()['MARKER']}no {unit} shown from offset {start}; call again with "
                f"offset={start} and a lower limit)")
    return _more(start, shown, total, unit)


def cap(text: str, limit: int, hint: str) -> str:
    """`_out.cap`: `text`, or its head and the truncation marker within `limit` characters."""
    marker = constants()["MARKER"]
    text = str(text)
    if len(text) <= limit:
        return text
    hint = (hint or "ask for less").strip().rstrip(".")
    width = len(str(len(text)))
    room = limit - len(f"\n{marker}showing {'9' * width} of {len(text)} characters; {hint})")
    if room <= 0:
        return f"{marker}{len(text)} characters; {hint})"[:limit]
    head = text[:room]
    cut = head.rfind("\n")
    if cut >= room * 3 // 4:
        head = head[:cut]
    return f"{head}\n{marker}showing {len(head)} of {len(text)} characters; {hint})"


def bridge_page(lines: Sequence[str], offset: int, limit: int, unit: str, *,
                whole: bool) -> list[str]:
    """`_listing` on a 1.x plugin, after `safe_get`: `whole` (list_functions) the plugin sent
    the whole list and the bridge pages it, knowing the total; else the plugin paged it and a
    full page may have more. Whole lines below OUTPUT_CAP with room for the marker."""
    cap_chars = constants()["OUTPUT_CAP"]
    total: int | None = None
    if whole:
        total = len(lines)
        if total and offset >= total:
            return [past_the_end(offset, total, unit)]
        lines = list(lines[offset:offset + limit])
        more = offset + len(lines) < total
    else:
        more = len(lines) >= limit
        lines = list(lines[:limit])
    kept: list[str] = []
    size = 0
    for line in lines:
        size += len(line) + 1
        if size > cap_chars - 300:
            more = True
            if not kept:
                kept.append(line[:cap_chars - 600] + "…")
            break
        kept.append(line)
    if more:
        kept.append(out_more(offset, len(kept), total, unit))
    return kept


#: The bridge's `_FROM_HEAD`, `_RTYPE`, `_STRING_ADDR` and `_MORE_NOTE` (a test pins each
#: pattern to the bridge's).
FROM_HEAD = re.compile(r"[ \t]*From[ \t]+((?:[A-Za-z_][A-Za-z0-9_]{0,31}:)?(?:0x)?"
                       r"[0-9a-fA-F]{1,16})(?=[ \t]|$)")
RTYPE = re.compile(r"[A-Za-z_]{1,40}")
STRING_ADDR = re.compile(r"[ \t]*((?:[A-Za-z_][A-Za-z0-9_]{0,31}:)?(?:0x)?[0-9a-fA-F]{1,16}):[ \t]")
MORE_NOTE = re.compile(r"\(more results: ([0-9]{1,12}|[^;]{0,20}) in all; call again with "
                       r"offset=[0-9]{1,12}\)")


def parse_ref_line(line: str) -> tuple[str, str, str] | None:
    """The bridge's `parse_ref_line`: (address, function, type) of a `From ...` line, or None;
    function "" when no function holds the reference, type "" when it cannot be read."""
    m = FROM_HEAD.match(line or "")
    if not m:
        return None
    rest = line[m.end():].rstrip(" \t")
    rtype = ""
    if rest.endswith("]"):
        i = rest.rfind("[")
        if i >= 0 and RTYPE.fullmatch(rest[i + 1:-1]):
            rtype, rest = rest[i + 1:-1].upper(), rest[:i]
    body = rest.strip(" \t")
    func = body[3:].strip(" \t") if body[:3] in ("in ", "in\t") else ""
    return m.group(1), func, rtype


@lru_cache(maxsize=1)
def catalogue():
    """servers/_catalogue.py, which writes the bridge's find_dangerous_imports answer from the
    sink catalogue: loaded by file (standard library only), the bridge's own code."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("_retrace_eval_catalogue",
                                                  SERVERS / "_catalogue.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    if module.DEGRADED:
        raise FormatError(f"the sink catalogue did not load: {module.DEGRADED}")
    return module


def _int_arg(tool: str, args: Mapping[str, Any], key: str, default: int, lo: int,
             hi: int | None) -> int:
    value = args.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int) or value < lo or (
            hi is not None and value > hi):
        raise FormatError(f"{tool}: `{key}` must be an integer in {lo}-{hi or 'any'}")
    return value


def listing_args(tool: str, args: Mapping[str, Any]) -> dict[str, Any]:
    """The arguments of a listing call with the bridge's defaults, checked as FastMCP checks
    them against the bridge's annotations (`Offset`, the page sizes, `Address`, the substring's
    length). Plain `int` arguments are held to what a plugin page means (offset 0 or more, limit
    1 or more): anything else is not replicated. FormatError for arguments the replica does not
    answer (an argument error, not a listing)."""
    if tool not in LISTING_TOOLS:
        raise FormatError(f"{tool}: not a listing tool")
    c = listing_constants()
    d = c["defaults"][tool]
    out: dict[str, Any] = {}
    pages = {"ghidra__list_functions": c["MAX_PAGE"], "ghidra__list_imports": c["MAX_PAGE"],
             "ghidra__get_xrefs_to": 500, "ghidra__string_uses": 100}
    if "offset" in d:
        out["offset"] = _int_arg(tool, args, "offset", d["offset"], 0,
                                 10_000_000 if tool in pages else None)
    if "limit" in d:
        out["limit"] = _int_arg(tool, args, "limit", d["limit"], 1, pages.get(tool))
    if tool == "ghidra__list_strings":
        value = args.get("filter", d["filter"])
        if value is not None and not isinstance(value, str):
            raise FormatError(f"{tool}: `filter` must be a string")
        out["filter"] = value
    elif tool in ("ghidra__search_functions_by_name", "ghidra__get_function_xrefs"):
        key = "query" if tool == "ghidra__search_functions_by_name" else "name"
        value = args.get(key)
        if not isinstance(value, str) or not value:
            raise FormatError(f"{tool}: `{key}` must be a non-empty string")
        out[key] = value
    elif tool == "ghidra__get_xrefs_to":
        value = args.get("address")
        if (not isinstance(value, str) or len(value) > 64
                or not failure_tables()["address"].match(value)):
            raise FormatError(f"{tool}: not an address as the bridge takes one")
        out["address"] = value
    elif tool == "ghidra__string_uses":
        value = args.get("substring")
        if not isinstance(value, str) or not 1 <= len(value) <= 200:
            raise FormatError(f"{tool}: `substring` must be 1-200 characters")
        out["substring"] = value
    return out


def listing_answer(tool: str, args: Mapping[str, Any], world: Any) -> str:
    """What ReTrace's host reads of the bundled bridge's listing `tool(args)` when a GhidraMCP 1.x
    plugin holds `world`'s program. `world` answers, in the plugin's order:

    * `functions()`: [(name, address)], every function;
    * `imports()`: [(name, address)], the external symbols;
    * `strings()`: [(address, value)], the defined strings, `value` unescaped;
    * `references_to_name(name)`: [(address, function, type)], the references to the function
      or import named `name` (empty when none, or when no function has that name);
    * `references_to_address(address)`: the same for an address as the model sent it, or None
      when the world does not model that address (FormatError: the answer is not known).

    Addresses are text as Ghidra prints them. FormatError for arguments the replica does not
    answer."""
    a = listing_args(tool, args)
    if tool == "ghidra__list_functions":
        lines = _reply([function_line(n, ad) for n, ad in world.functions()])
        return listing(bridge_page(lines, a["offset"], a["limit"], "functions", whole=True))
    if tool == "ghidra__list_imports":
        lines = _reply(plugin_page([import_line(n, ad) for n, ad in world.imports()],
                                   a["offset"], a["limit"]))
        return listing(bridge_page(lines, a["offset"], a["limit"], "imports", whole=False))
    if tool == "ghidra__list_strings":
        return listing(_reply(plugin_strings(world.strings(), a["offset"], a["limit"],
                                             a["filter"] or None)))
    if tool == "ghidra__search_functions_by_name":
        q = a["query"]
        hits = sorted(search_line(n, ad) for n, ad in world.functions()
                      if q.lower() in n.lower())      # ASSUMED_LISTINGS["searchFunctions"]
        if not hits:
            return miss(tool, args)[0]             # the plugin's "No functions matching"
        return listing(_reply(plugin_page(hits, a["offset"], a["limit"])))
    if tool == "ghidra__get_function_xrefs":
        refs = [ref_line(*r) for r in world.references_to_name(a["name"])]
        if not refs:
            through = import_references(world, a["name"])
            if through is None:
                return miss(tool, args)[0]         # "No references found to function: X"
            return listing(function_xrefs_through(a["name"], *through, a["offset"], a["limit"]))
        return listing(_reply(plugin_page(refs, a["offset"], a["limit"])))
    if tool == "ghidra__get_xrefs_to":
        lines = _reply(plugin_page(_refs_at(world, a["address"]), a["offset"], a["limit"]))
        return listing(bridge_page(lines, a["offset"], a["limit"], "references", whole=False))
    if tool == "ghidra__find_dangerous_imports":
        scan = listing_constants()["IMPORT_SCAN_LIMIT"]
        every = [import_line(n, ad) for n, ad in world.imports()]
        imports = _reply(plugin_page(every, 0, scan))
        more = len(imports) >= scan and any(
            x.strip() for x in _reply(plugin_page(every, scan, 1)))
        return listing(catalogue().dangerous_import_lines(imports, scan, more))
    return _string_uses(world, a["substring"], a["limit"], a["offset"])


def import_address(world: Any, name: str) -> str | None:
    """`_import_address` (batch 21): the address the plugin's import listing gives `name`
    (exact, else the one import matching ignoring case), or None."""
    c = listing_constants()
    want = str(name or "").strip()
    lines = _reply(plugin_page([import_line(n, ad) for n, ad in world.imports()], 0,
                               c["IMPORT_SCAN_LIMIT"]))
    exact: list[str] = []
    folded: list[str] = []
    for line in lines:
        n, sep, addr = line.partition(" -> ")
        if not sep:
            continue
        n, addr = n.strip(), addr.strip()
        if n == want:
            exact.append(addr)
        elif n.lower() == want.lower():
            folded.append(addr)
    hits = list(dict.fromkeys(exact or folded))
    if len(hits) != 1 or len(hits[0]) > 64 or not failure_tables()["address"].fullmatch(hits[0]):
        return None
    return hits[0]


def import_references(world: Any, name: str) -> tuple[str, list[str]] | None:
    """`_refs_through_import` (batch 21): (the import's address, the reference lines to it and
    to its import-table slots), or None when `name` is not an import. The world's
    `references_to_address` of an address it does not model (an EXTERNAL location) is no
    reference: the eval programs model every call of an import as a reference by its name
    (`ASSUMED_LISTINGS["references_to_imports"]`), so nothing more is reached through it."""
    c = listing_constants()
    addr = import_address(world, name)
    if addr is None:
        return None

    def at(address: str) -> list[str]:
        return [r for r in _reply([ref_line(*x) for x in
                                   (world.references_to_address(address) or [])
                                   ][:c["IMPORT_REF_CAP"]])
                if parse_ref_line(r) is not None]

    first = at(addr)
    out = list(dict.fromkeys(first))
    slots = [ad for ad, func, rtype in (parse_ref_line(r) for r in first)
             if not func and (not rtype or "DATA" in rtype)]
    for slot in slots[:c["IMPORT_SLOTS_FOLLOWED"]]:
        for line in at(slot):
            if line not in out:
                out.append(line)
    return addr, out[:c["IMPORT_REF_CAP"]]


def import_unresolved(name: str, address: str) -> str:
    """`_import_unresolved`: no reference to an import by name or through its address."""
    return (f"No references resolved for the import '{one_line(name, constants()['NAME_CAP'])}' "
            f"by name or through its address {address}; it may still be called through a thunk "
            "or a pointer resolved at run time (GetProcAddress): try get_xrefs_to on its "
            "address and search_functions_by_name.")


def function_xrefs_through(name: str, address: str, lines: Sequence[str], offset: int,
                           limit: int) -> list[str]:
    """get_function_xrefs' lines for an import found through its address (batch 21)."""
    if not lines:
        return [import_unresolved(name, address)]
    offset, limit = max(0, int(offset)), max(1, int(limit))
    page = list(lines[offset:offset + limit])
    out = [f"(no references by name: {len(lines)} reference(s) to the import "
           f"'{one_line(name, constants()['NAME_CAP'])}' through its address {address} and its "
           "import-table slot)"] + page
    if offset + len(page) < len(lines):
        out.append(_more(offset, len(page), len(lines), "references"))
    return out


def plugin_strings(strings: Sequence[tuple[str, str]], offset: int, limit: int,
                   filter_: str | None) -> list[str]:
    """The plugin's `strings` page: the defined strings whose value holds `filter_`."""
    lines = [string_line(ad, v) for ad, v in strings
             if filter_ is None or filter_.lower() in str(v).lower()]
    return plugin_page(lines, offset, limit)


def _refs_at(world: Any, address: str) -> list[str]:
    refs = world.references_to_address(address)
    if refs is None:
        raise FormatError(f"references to {address[:40]!r} are not modelled")
    return [ref_line(*r) for r in refs]


def _string_uses(world: Any, substring: str, limit: int, offset: int) -> str:
    """`string_uses` on a 1.x plugin (its time budget never runs out here)."""
    strings = _reply(plugin_strings(world.strings(), 0, 2000, substring))
    listed_more = bool(strings) and MORE_NOTE.fullmatch(strings[-1]) is not None
    if listed_more:
        strings = strings[:-1]
    out: list[str] = []
    page = strings[offset:offset + limit]
    done = 0
    for line in page:
        done += 1
        m = STRING_ADDR.match(line)
        if not m:
            out.append(line)
            continue
        refs = [r for r in _reply(plugin_page(_refs_at(world, m.group(1)), 0, 20))
                if parse_ref_line(r) is not None]
        out.append(f"{line}\n    used at: {'; '.join(refs) if refs else '(no xref)'}")
    complete = not listed_more and len(strings) < 2000
    if offset + done < len(strings) or (not complete and page):
        out.append(out_more(offset, done, len(strings) if complete else None,
                            "matching strings"))
    if not out and not strings:
        return miss("ghidra__string_uses", {"substring": substring, "limit": limit,
                                             "offset": offset})[0]
    if not out:
        return (f"No strings containing '{substring}'." if not strings else
                f"No matching string at offset {offset}: there are {len(strings)}. Call again "
                "with a lower offset.")
    return cap("\n".join(out), constants()["OUTPUT_CAP"],
               "lower `limit`, or refine `substring`")


# --------------------------------------------------------------------------- tags
class TagSource:
    """Separation tags from a seeded generator: the same seed draws the same tags in the same
    order (a tape renders the same on every run), and every draw is a new tag. `tag(*texts)` is
    `_contract.new_tag`: eight hex digits that occur in none of `texts`."""

    def __init__(self, seed: Any):
        digest = hashlib.sha256(repr(seed).encode("utf-8")).digest()
        self._rng = random.Random(int.from_bytes(digest[:8], "big"))  # noqa: S311 - reproducible tags, not secrecy

    def _draw(self, width: int, texts: Iterable[str]) -> str:
        texts = [str(t) for t in texts]
        while True:
            tag = f"{self._rng.getrandbits(width * 4):0{width}x}"
            if not any(tag in t for t in texts):
                return tag

    def tag(self, *texts: str) -> str:
        return self._draw(8, texts)


# --------------------------------------------------------------------------- reading answers back
_FENCE_LINE = re.compile(r"^(`{3,})c$")
_HEADER = re.compile(r"^# Callers of '(.*)': (.*)$")
_HEADING = re.compile(r"^## Caller (.+) \(call site ([^()\s]+)\) \[t:([0-9a-f]{8})\]$")
_MORE_TOTAL = re.compile("^\u2026" r"\(truncated: showing (\d+)-(\d+)(?: of (\d+))? calling functions; ")


def read_decompiled(text: str) -> str | None:
    """The code of a compact decompile answer (the fence's content), or None when `text` is not
    one whole fenced block. A cut answer (a marker after the block) is not read back."""
    lines = str(text).rstrip("\n").split("\n")
    if len(lines) < 2:
        return None
    m = _FENCE_LINE.match(lines[0])
    if not m or lines[-1] != m.group(1):
        return None
    body = lines[1:-1]
    if any(line == m.group(1) for line in body):
        return None
    return "\n".join(body)


def read_callers(text: str) -> dict[str, Any] | None:
    """{name, callers: [(address, function, code, tag)], total, more} of a compact callers
    answer, or None when `text` is not one. Strict: every line is accounted for."""
    rule = constants()["CALLERS_RULE"]
    lines = str(text).rstrip("\n").split("\n")
    head = _HEADER.match(lines[0]) if lines else None
    if not head or len(lines) < 3 or lines[1] != rule or lines[2] != "":
        return None
    i, total, more = 3, None, False
    if i < len(lines) and lines[i].startswith(constants()["MARKER"]):
        m = _MORE_TOTAL.match(lines[i])
        if not m or i + 1 >= len(lines) or lines[i + 1] != "":
            return None
        more, total = True, int(m.group(3)) if m.group(3) else None
        i += 2
    found: list[tuple[str, str, str, str]] = []
    while i < len(lines):
        h = _HEADING.match(lines[i])
        if not h or i + 1 >= len(lines):
            return None
        f = _FENCE_LINE.match(lines[i + 1])
        if not f:
            return None
        j = i + 2
        while j < len(lines) and lines[j] != f.group(1):
            j += 1
        if j + 1 >= len(lines) or lines[j + 1] != f"[end t:{h.group(3)}]":
            return None
        found.append((h.group(2), h.group(1), "\n".join(lines[i + 2:j]), h.group(3)))
        i = j + 2
        if i < len(lines):
            if lines[i] != "":
                return None
            i += 1
    if not found:
        return None
    return {"name": head.group(1), "callers": found, "total": total, "more": more}


class _Replay:
    """A tag source that hands back given tags in order (to re-render an answer as it was)."""

    def __init__(self, tags: Sequence[str]):
        self._tags = list(tags)

    def tag(self, *texts: str) -> str:
        return self._tags.pop(0)


def reshape(tool: str, args: Mapping[str, Any], text: str,
            tags: TagSource | None = None) -> str | None:
    """The bridge's answer rebuilt from what `text` holds (its code, its callers and their tags),
    or None when `text` is not in the bridge's compact shape at all. Equal to `text` exactly
    when the taped answer is shaped the way the bridge shapes it. `tags`: draw the callers'
    section tags from it instead of keeping the ones `text` holds."""
    if tool in DECOMPILE_TOOLS:
        code = read_decompiled(text)
        if code is None:
            return None
        by = "name" if tool == "ghidra__decompile_function" else "address"
        return decompiled(code, by=by)
    if tool == CALLERS_TOOL:
        parsed = read_callers(text)
        if parsed is None:
            return None
        sites = [(a, f) for a, f, _c, _t in parsed["callers"]]
        if parsed["more"] and parsed["total"]:
            sites += [(f"{0xdead0000 + k:x}", f"FUN_extra_{k}")
                      for k in range(parsed["total"] - len(sites))]
        code_at = {a: c for a, _f, c, _t in parsed["callers"]}
        return callers(parsed["name"], sites, code_at,
                       tags=tags or _Replay([t for *_r, t in parsed["callers"]]),
                       limit=args.get("limit"),
                       complete=not (parsed["more"] and parsed["total"] is None))
    return None


def retagged(args: Mapping[str, Any], text: str, tags: TagSource) -> str:
    """A taped decompile_callers answer as the bridge would serve it again: the same callers and
    code under section tags freshly drawn from `tags`. Text that is not a compact callers answer
    (no call sites, a cut answer) comes back as it is."""
    again = reshape(CALLERS_TOOL, args, text, tags)
    if again is None:
        return text
    return again + "\n" if text.endswith("\n") and not again.endswith("\n") else again


def parse_xrefs(name: str, text: str) -> tuple[list[tuple[str, str]], int]:
    """(call sites, skipped) decompile_callers keeps of `name` from the reference lines in
    `text` (the bridge's loop over `parse_ref_line`): the sites in order, CALL/JUMP references
    only, not the function's own thunk, the first site of each calling function (or address,
    when no function holds it); `skipped` counts the references it left out as not a call or
    the own thunk (a repeated caller is not counted)."""
    sites: list[tuple[str, str]] = []
    skipped = 0
    seen = set()
    for line in _v1_lines(str(text)):
        parsed = parse_ref_line(line)
        if parsed is None:
            continue
        addr, func, rtype = parsed
        own_thunk = func and func.lstrip("_").lower() == name.strip().lstrip("_").lower()
        if ("CALL" not in rtype and "JUMP" not in rtype) or own_thunk:
            skipped += 1
            continue
        key = func or addr
        if key in seen:
            continue
        seen.add(key)
        sites.append((addr, func))
    return sites, skipped
