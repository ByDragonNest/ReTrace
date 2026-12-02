"""Call-site localisation per sink through Ghidra's xrefs (a dedicated job).

The candidate chains (`source_to_sink.from_session`) are only hypotheses: a sink is imported,
and maybe an input source too. This module turns "sink X is imported" into "sink X is called at
address A in function F" by asking the Ghidra MCP server for the references to each sink. That
located call site is the first thing on the deterministic path an analyst (or the model) can act
on: it is a code location, not an import-table entry.

What a located row claims, and what it does not
-----------------------------------------------
* One row per (sink symbol, call site), at `path` tier. `callsite` is the address (always
  `0x` + hex, the only field to read an address from); `location` (`FUN_00401200 @ 0x401234`)
  and `notes` are display text. `evidence_refs` names the host-produced evidence record holding
  the xref output. It is evidence of a CALL SITE, not of a vulnerability: no dataflow is traced,
  nothing is confirmed, and it is not a finding (findings enter through `engine/intake.admit()`).
* Its `source` is only what the binary imports (`source_to_sink` never assumes one). With no
  imported source the row is sink-only and says so.
* The grouped capability row stays as the summary, annotated with `localized: n/m` (sink symbols
  with at least one call site, over the symbols in the row) and with any truncation.

Queries, and what bounds them
-----------------------------
Capability rows are grouped by (source kind, sink class), so a row's `sink` reads
`"memcpy, sprintf, strcpy"`; that string used to be sent to Ghidra as one symbol and resolved
nothing. Each symbol is now queried on its own, once. Symbols are raw import names, so a crafted
import table can spell one sink 800 ways (`_strcpy`, `__imp_STRCPY`...): they are grouped by
canonical sink, at most `MAX_VARIANTS_PER_SINK` spellings of each are queried, at most
`MAX_SYMBOLS_QUERIED` symbols in all, and the located rows and evidence records have totals of
their own. Everything cut is reported (`sinks_not_queried`, `truncated`, `located_rows_cut`).

Which tool, and which lines count
---------------------------------
Only the `ghidra` server is used: its output format is known, and nothing else's is. Among its
tools the one answering "who references this symbol by name" is chosen (`get_function_xrefs` on
the bundled bridge), never `decompile_callers` (decompiled C full of constants), `get_xrefs_from`
(the wrong direction) or a tool that needs an argument this job does not have. The job is a
background read: a tool that needs approval under the current safety mode is not run (it never
asks), the isolation check runs first, and every call is logged as an investigation step.

A line counts only in GhidraMCP's shape, `From 00401234 in FUN_00401200 [UNCONDITIONAL_CALL]`,
with its reference type read from the END of the line (a function named `operator[]` cannot
supply one). A call, or a jump from a function other than the sink (a tail call), is a call site;
a DATA/READ reference, the sink's own thunk, or a line whose type cannot be read is counted in
`other_references` and never located. Function names come from the target: control and invisible
characters are removed, the length is capped and the text is redacted before it is stored.

It never runs the binary and writes nothing into the target: only static reads from Ghidra. With
no Ghidra server, or no usable xref tool, it degrades cleanly: the candidate rows come back
without call sites, with the reason.
"""
import asyncio
import re
import unicodedata
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple

from . import evidence_graph as _eg
from .evidence import is_transport_failure as _is_transport_failure

#: An xref reply whose text OPENS with failure prose ("Error: function not found near 0x401000",
#: any case) fails the query here, beyond the shared bridge-failure test. Safe only in this job,
#: where nothing but a `From <addr> in <function> [<type>]` line can become a call site, so the
#: broader check costs no real result. Matched on a short stripped head: linear.
_XREF_FAILURE_HEAD = re.compile(r"(?:Request failed\b|Error\b)", re.IGNORECASE)


def _xref_failed(text: str) -> bool:
    return _is_transport_failure(text) or bool(_XREF_FAILURE_HEAD.match(text.lstrip()[:64]))

#: Call sites kept per sink symbol. A sink with 40 callers shows 10 and says 30 were omitted.
DEFAULT_SITES_PER_SINK = 10
#: Spellings of one canonical sink that are queried (`strcpy`, `_strcpy`): the rest are reported.
MAX_VARIANTS_PER_SINK = 2
#: Symbols queried per job, in all.
MAX_SYMBOLS_QUERIED = 64
#: Located rows per job, in all (the per-sink cap alone allows 64 x 10).
MAX_LOCATED_ROWS = 200
#: Evidence records written per job, in all.
MAX_EVIDENCE_RECORDS = 64
#: References asked for per query when the tool declares `limit` (the bridge's default is 100).
QUERY_LIMIT = 500
#: Page size assumed when the tool does not take `limit`: a full page means "at least this many".
_ASSUMED_PAGE = 100
#: Rows returned by the job (located rows first). Omitted rows are counted, never dropped silently.
MAX_RETURNED_ROWS = 200
#: Longest function name kept from the target.
MAX_NAME = 200
#: Names of sinks not queried that are listed in the result (the count is always complete).
_MAX_LISTED = 50

#: The only server whose xref output format this module knows.
XREF_SERVER = "ghidra"

# Ghidra tool names that return the references to a symbol/function.
_XREF_TOOL_RE = re.compile(r"(xref|get_xrefs|references_to|callers|find_references|"
                           r"get_references|who_calls)", re.IGNORECASE)
# Tools that match the pattern above but do not answer "who references this symbol":
# references FROM an address, decompiled or disassembled code, string uses.
_NOT_REFS_TO_NAME_RE = re.compile(r"(xrefs?_from|references_from|refs_from|decompil|disassembl|"
                                  r"string)", re.IGNORECASE)
# Preferred tool names, best first (the bundled bridge's own name leads).
_PREFERRED = ("get_function_xrefs", "function_xrefs", "find_references", "references_to",
              "get_references", "who_calls", "callers", "get_xrefs", "xrefs")
# Argument names that take a symbol/function name, in the order they are tried.
_NAME_ARGS = ("name", "symbol", "function", "function_name", "symbol_name", "func", "target")

# GhidraMCP's reference line: `From <addr>` (no `0x`; an address-space prefix may precede it),
# then ` in <function>` and a trailing `[<REFTYPE>]`. Only the head is a regex; the tail is
# split with string operations (linear on any input).
# Separators are ASCII space and tab only, and lines end at "\n" only (`_lines`): U+0085,
# U+2028/U+2029 and U+00A0 inside a target-chosen function name must not start or shape a
# forged reference line (W2-10 review).
_GHIDRA_HEAD_RE = re.compile(r"[ \t]*from[ \t]+(?:[A-Za-z_][A-Za-z0-9_]{0,31}:)?(?:0x)?"
                             r"(?P<addr>[0-9a-fA-F]{6,16})(?=[ \t]|$)", re.IGNORECASE)
_SEP = " \t"
_RTYPE_RE = re.compile(r"[A-Za-z_]{1,40}")

# Legacy generic parser (`_parse_callsites` only; the job never uses it).
_ADDR_RE = re.compile(r"\b0x[0-9a-fA-F]{6,16}\b")   # not inside an identifier (fake_0x4141)
_FUNC_RE = re.compile(r"\b(FUN_[0-9a-fA-F]+|sub_[0-9a-fA-F]+|[A-Za-z_][A-Za-z0-9_]{2,})\b")
_STOP = {"reference", "references", "xref", "xrefs", "at", "in", "to", "from",
         "call", "calls", "caller", "callers", "found", "address"}
_ERROR_LINE = re.compile(r"^\s*(?:error|no|not|failed|warning|unable|cannot)\b", re.IGNORECASE)

# Priority of sink classes when the symbol budget runs out: the worst case first.
_CLASS_ORDER = ("exec", "mem_copy", "format", "unbounded", "load", "file", "alloc_int")


def _norm_addr(addr: str) -> str:
    """`0x` plus lower-case hex without leading zeros, so `00401234` and `0x401234` agree."""
    digits = addr[2:] if addr.lower().startswith("0x") else addr
    return "0x" + (digits.lower().lstrip("0") or "0")


def _bare(sym: str) -> str:
    return (sym or "").strip().lstrip("_").lower()


def _invisible() -> str:
    from . import redact as _redact
    return _redact._INVISIBLE + "  "


def clean_name(name: str) -> str:
    """A function name from the target, safe to store: control, format (bidi, zero-width) and
    the shared INVISIBLE characters removed, whitespace collapsed, at most `MAX_NAME` characters."""
    hidden = _invisible()
    kept = []
    for ch in str(name or "")[: MAX_NAME * 4]:
        if ch in hidden or unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp"):
            if ch in "\t\n\r":
                kept.append(" ")
            continue
        kept.append(ch)
    return " ".join("".join(kept).split())[:MAX_NAME]


def _is_call_ref(rtype: str) -> bool:
    """A reference type that is a call, or a jump (a tail call)."""
    t = rtype.upper()
    return "CALL" in t or "JUMP" in t


def _lines(text: str) -> List[str]:
    """Lines split at "\n" only (a trailing "\r" dropped): `str.splitlines` also breaks at
    U+0085, U+2028 and U+2029, which a function name from the target can contain."""
    return [ln[:-1] if ln.endswith("\r") else ln for ln in (text or "").split("\n")]


def _split_ghidra(line: str) -> Optional[Tuple[str, str, str]]:
    """(address, function, reftype) of a GhidraMCP reference line; reftype "" when it cannot be
    read from the end of the line. None when the line is not in that shape at all."""
    m = _GHIDRA_HEAD_RE.match(line)
    if not m:
        return None
    addr = _norm_addr(m.group("addr"))
    rest = line[m.end():].rstrip(_SEP)
    rtype = ""
    if rest.endswith("]"):
        i = rest.rfind("[")
        if i >= 0 and _RTYPE_RE.fullmatch(rest[i + 1:-1]) and (i == 0 or rest[i - 1] in _SEP):
            rtype = rest[i + 1:-1].upper()
            rest = rest[:i].rstrip(_SEP)
    func = ""
    body = rest.lstrip(_SEP)
    if body[:2].lower() == "in" and (len(body) == 2 or body[2] in _SEP):
        func = body[2:].strip(_SEP)
    elif body:
        rtype = ""                         # unknown text after the address: not our shape
    return addr, func, rtype


def _parse_xrefs(text: str, symbol: str = "") -> Tuple[List[Dict[str, str]], int]:
    """Every distinct call site in GhidraMCP xref output, and the count of references that are
    not call sites (DATA/READ references, the sink's own thunk, a line whose type cannot be read).
    Lines in no known shape (headers, error prose) are ignored."""
    out: List[Dict[str, str]] = []
    seen = set()
    other = 0
    for line in _lines(text):
        parts = _split_ghidra(line)
        if parts is None:
            continue
        addr, func, rtype = parts
        func = clean_name(func)
        if not rtype or not _is_call_ref(rtype) or (symbol and func and _bare(func) == _bare(symbol)):
            other += 1                 # a pointer taken, the sink's own thunk, or no type
            continue
        key = (func, addr)
        if key in seen:
            continue
        seen.add(key)
        out.append({"function": func, "callsite": addr, "ref_type": rtype})
    return out, other


def _parse_callsites(text: str, max_sites: int = 5) -> List[Dict[str, str]]:
    """Legacy helper: (function, address) pairs from GhidraMCP lines or from generic xref text
    (`Reference at 0x4012af in FUN_401200`). The job does not use the generic form: only the
    `ghidra` server is queried, and its format is read by `_parse_xrefs`."""
    sites = [{"function": s["function"], "callsite": s["callsite"]}
             for s in _parse_xrefs(text)[0]]
    seen = {(s["function"], s["callsite"]) for s in sites}
    for line in _lines(text):
        if len(sites) >= max_sites:
            break
        if _split_ghidra(line) is not None or _ERROR_LINE.match(line):
            continue
        addrs = _ADDR_RE.findall(line)
        if not addrs:
            continue
        fun_named = re.findall(r"\b(?:FUN_[0-9a-fA-F]+|sub_[0-9a-fA-F]+)\b", line)
        func = fun_named[0] if fun_named else next(
            (f for f in _FUNC_RE.findall(line) if not f.startswith("0x") and f.lower() not in _STOP),
            "")
        key = (clean_name(func), _norm_addr(addrs[0]))
        if key in seen:
            continue
        seen.add(key)
        sites.append({"function": key[0], "callsite": key[1]})
    return sites[:max_sites]


# --------------------------------------------------------------------------- tool choice
def _schema(info) -> Optional[Dict[str, Any]]:
    schema = getattr(info, "schema", None)
    return schema if isinstance(schema, dict) else None


def _schema_props(info) -> Optional[Dict[str, Any]]:
    """The tool's declared argument properties, or None when it declares none (unknown)."""
    props = (_schema(info) or {}).get("properties")
    return props if isinstance(props, dict) and props else None


def _name_arg(info) -> Optional[str]:
    props = _schema_props(info)
    if props is None:
        return ""                                   # unknown schema: all spellings are sent
    return next((k for k in _NAME_ARGS if k in props), None)


def _pick_xref_tool(host):
    """The `ghidra` tool that lists the references TO a symbol given by name, or None."""
    if not host:
        return None
    try:
        catalog = host.catalog()
    except Exception:  # noqa: BLE001
        return None
    candidates = []
    for info in catalog:
        name = getattr(info, "name", "") or ""
        if (getattr(info, "server", "") or "").lower() != XREF_SERVER:
            continue                     # a format this module does not know, or a live debugger
        if not _XREF_TOOL_RE.search(name) or _NOT_REFS_TO_NAME_RE.search(name):
            continue
        key = _name_arg(info)
        if key is None:
            continue                     # it wants an address (get_xrefs_to): no name
        required = set((_schema(info) or {}).get("required") or [])
        if required - ({key} if key else set()):
            continue                     # it needs an argument this job does not have
        lname = name.lower()
        pref = next((i for i, p in enumerate(_PREFERRED) if p in lname), len(_PREFERRED))
        candidates.append((pref, info.qualified, info))
    candidates.sort(key=lambda c: c[:2])
    return candidates[0][2] if candidates else None


def _find_xref_tool(host) -> Optional[str]:
    """Find a Ghidra tool that provides xrefs/callers. Returns its qualified name, or None."""
    info = _pick_xref_tool(host)
    return info.qualified if info else None


def _xref_args(info, symbol: str) -> Dict[str, Any]:
    """The name argument the tool declares (and `limit` when it takes one); all three name
    spellings when it declares nothing."""
    key = _name_arg(info)
    if not key:
        return {"name": symbol, "symbol": symbol, "function": symbol}
    args: Dict[str, Any] = {key: symbol}
    if "limit" in (_schema_props(info) or {}):
        args["limit"] = QUERY_LIMIT
    return args


def gate(info, project_mode: Optional[str]) -> Tuple[bool, str, str]:
    """(may run, reason, risk class) for a tool this job would call without asking anyone.

    The isolation and project-mode check runs first, as for every other tool call (a static
    project refuses what runs the target, W2-16). The job never prompts: a tool that needs
    approval under the current safety mode is skipped, with the reason."""
    from . import config, execution, policy

    requires, rclass, reason = policy.requires_approval(
        info.qualified, getattr(config, "SAFETY_MODE", "assisted"),
        getattr(info, "risk_class", "") or "")
    try:
        execution.check(rclass, config, project_mode=project_mode, tool=info.qualified)
    except execution.ExecutionRefused as exc:
        return False, str(exc), rclass
    if requires:
        return False, (f"{info.qualified} needs approval ({reason}); this background job does "
                       "not ask, so it was not run"), rclass
    return True, "", rclass


# --------------------------------------------------------------------------- symbols
def _canonical(sym: str) -> str:
    from . import sinks as _sinks
    hits = [c for c in _sinks._candidates(sym) if c in _sinks._SINKS]
    return sorted(hits, key=lambda c: (-len(c), c))[0] if hits else _bare(sym)


def select_symbols(symbols: List[str], *, max_symbols: int = MAX_SYMBOLS_QUERIED,
                   max_variants: int = MAX_VARIANTS_PER_SINK) -> Tuple[List[str], List[str]]:
    """(queried, not queried). Symbols are grouped by canonical sink; at most `max_variants`
    spellings of each are kept (the plainest first), the worst sink classes first, and at most
    `max_symbols` in all."""
    from . import source_to_sink as s2s

    groups: Dict[str, List[str]] = {}
    for sym in dict.fromkeys(s for s in symbols or [] if s):
        groups.setdefault(_canonical(sym), []).append(sym)

    def rank(canon: str) -> Tuple[int, str]:
        klass = s2s.sink_class(canon)
        return (_CLASS_ORDER.index(klass) if klass in _CLASS_ORDER else len(_CLASS_ORDER), canon)

    queried: List[str] = []
    skipped: List[str] = []
    for canon in sorted(groups, key=rank):
        variants = sorted(groups[canon], key=lambda s: (len(s), s))
        for i, sym in enumerate(variants):
            if i < max_variants and len(queried) < max_symbols:
                queried.append(sym)
            else:
                skipped.append(sym)
    return queried, sorted(skipped)


def split_sinks(sink: str) -> List[str]:
    """The sink symbols of a (possibly grouped) chain row: `"memcpy, strcpy"` -> two symbols."""
    return [s.strip() for s in str(sink or "").split(",") if s.strip()]


def sink_symbols(chains: List[Dict[str, Any]]) -> Tuple[List[str], List[str]]:
    """(queried, not queried) for a set of candidate chains: every sink symbol of every row
    except `_meta`, one at a time, bounded by `select_symbols`. The job and the benchmark both
    use this, so a regression to grouped queries cannot pass the benchmark."""
    syms = sorted({s for c in chains if isinstance(c, dict) and not c.get("_meta")
                   for s in split_sinks(c.get("sink", ""))})
    return select_symbols(syms)


# --------------------------------------------------------------------------- queries
#: Called once per answer with call sites, as (symbol, tool, text, sites); returns an evidence id.
Recorder = Callable[[str, str, str, List[Dict[str, str]]], str]
#: Performs one tool call: (info, args) -> the host's reply.
Caller = Callable[[Any, Dict[str, Any]], Awaitable[Any]]


async def query_sinks(info, symbols: List[str], *, call: Optional[Caller],
                      max_sites: int = DEFAULT_SITES_PER_SINK,
                      record: Optional[Recorder] = None,
                      max_located: int = MAX_LOCATED_ROWS,
                      max_evidence: int = MAX_EVIDENCE_RECORDS) -> Dict[str, Dict[str, Any]]:
    """Ask the xref tool about each symbol once, within every budget. Returns `{symbol: result}`
    with `sites` (kept), `found`, `truncated` (an int, or "≥N" when the tool's page was full),
    `budget_cut`, `other_refs`, `error`, `evidence_id`, and `skipped` with a reason for a symbol
    that was not queried. `symbols` is bounded again here (`select_symbols`).

    `call` is how each query reaches the tool, and it is required: this function never calls a
    host itself, so the only way to it is a caller that passed the gate (`enrich_chains` builds
    one with `_logged_caller` after `gate`). None means no usable tool."""
    queried, not_queried = select_symbols(list(symbols or []))
    results: Dict[str, Dict[str, Any]] = {}
    for sym in not_queried:
        results[sym] = _empty(skipped="query budget (variants per sink or symbols per job)")
    remaining, evidence_left = max_located, max_evidence
    page = QUERY_LIMIT if info is not None and "limit" in (_schema_props(info) or {}) \
        else _ASSUMED_PAGE
    for sym in queried:
        res = _empty()
        results[sym] = res
        if not info or call is None:
            res["skipped"] = "no usable xref tool"
            continue
        if remaining <= 0:
            res["skipped"] = f"located-row budget of {max_located} reached"
            continue
        try:
            args = _xref_args(info, sym)
            out = await call(info, args)
        except Exception:  # noqa: BLE001
            res["error"] = True
            continue
        text = out.get("text", "") if isinstance(out, dict) else str(out)
        text = text if isinstance(text, str) else str(text)
        # A failed query never becomes a site or evidence: the host's error contract
        # (`is_error`, any `code`: tool_error, server_stopped, ...) or a failure returned as
        # ordinary text: the shared bridge test plus this job's own failure-prose head.
        if (isinstance(out, dict) and out.get("is_error")) or _xref_failed(text):
            res["error"] = True
            continue
        sites, other = _parse_xrefs(text, sym)
        keep = min(max_sites, remaining)
        res["found"] = len(sites)
        res["sites"] = _redact_sites(sites[:keep])
        res["other_refs"] = other
        res["budget_cut"] = max(0, min(len(sites), max_sites) - keep)
        cut = len(sites) - len(res["sites"])
        page_full = len(_lines(text)) >= page
        res["truncated"] = f"≥{cut}" if page_full and cut else cut
        remaining -= len(res["sites"])
        if res["sites"] and record and evidence_left > 0:
            try:
                res["evidence_id"] = record(sym, info.qualified, text, res["sites"]) or ""
            except Exception:  # noqa: BLE001
                res["evidence_id"] = ""
            evidence_left -= 1 if res["evidence_id"] else 0
        elif res["sites"] and record:
            res["evidence_cut"] = True
    return results


def _empty(**kw) -> Dict[str, Any]:
    return {"sites": [], "found": 0, "truncated": 0, "budget_cut": 0, "other_refs": 0,
            "error": False, "evidence_id": "", **kw}


def _redact_sites(sites: List[Dict[str, str]]) -> List[Dict[str, str]]:
    """Ingest redaction of the target-supplied text of the sites that are kept."""
    from . import redact as _redact
    return [{**s, "function": _redact.redact(s["function"], profile="ingest")
             if s.get("function") else ""} for s in sites]


# --------------------------------------------------------------------------- rows
def _primary_group(groups: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The capability row a located call site is attributed to: a direct linkage before a
    conversion, then the higher confidence, then the name (deterministic)."""
    return sorted(groups, key=lambda g: (g.get("linkage") != "direct",
                                         -float(g.get("confidence") or 0.0),
                                         str(g.get("source") or "")))[0]


def _truncated_total(values: List[Any]) -> Any:
    """Sum of per-sink truncations; "≥N" when any of them is a lower bound."""
    lower = any(isinstance(v, str) for v in values)
    n = sum(int(str(v).lstrip("≥") or 0) for v in values)
    return f"≥{n}" if lower and n else n


def localize(chains: List[Dict[str, Any]], results: Dict[str, Dict[str, Any]],
             xref_tool: str = "") -> Dict[str, Any]:
    """Build the located rows and the annotated summary rows from per-symbol xref results.

    Pure: no I/O. `xref_enrich.enrich_chains` and the benchmark's stub-xref layer both use it.
    """
    from . import source_to_sink as s2s

    rows = [c for c in chains if isinstance(c, dict) and not c.get("_meta")]
    meta = next((c for c in chains if isinstance(c, dict) and c.get("_meta")), None)
    groups_by_sym: Dict[str, List[Dict[str, Any]]] = {}
    for row in rows:
        for sym in split_sinks(row.get("sink", "")):
            groups_by_sym.setdefault(sym, []).append(row)

    located: List[Dict[str, Any]] = []
    for sym in sorted(groups_by_sym):
        res = results.get(sym) or {}
        sites = res.get("sites") or []
        if not sites:
            continue
        groups = groups_by_sym[sym]
        primary = _primary_group(groups)
        others = sorted({s for g in groups if g is not primary
                         for s in split_sinks(g.get("source", ""))}
                        - set(split_sinks(primary.get("source", ""))))
        base = {**primary, "sink": sym, "argument": s2s._sink_arg(sym),
                "function": "", "callsite": "", "evidence_refs": []}
        eid = res.get("evidence_id") or ""
        for site in sites:
            ch = s2s.refine_chain(base, function=site.get("function", ""),
                                  callsite=site.get("callsite", ""))
            fn, cs = ch.get("function", ""), ch.get("callsite", "")
            ch["location"] = f"{fn} @ {cs}" if fn else cs
            # The entry Ghidra gives: only a FUN_/sub_ name encodes one (its xref lines name a
            # function, not its entry). The graph keys the function node by it (R2-08).
            entry = _eg.function_entry(fn)
            if entry:
                ch["function_entry"] = entry
            ch["evidence_refs"] = [eid] if eid else []
            ch["xref_tool"] = xref_tool
            if site.get("ref_type"):
                ch["ref_type"] = site["ref_type"]
            if others:
                ch["other_candidate_sources"] = others
            verb = "jumped to (tail call)" if "JUMP" in site.get("ref_type", "") else "called"
            # The address only: the function name is the target's text and stays in its own
            # field, so it cannot write an address or an evidence id into the sentence.
            how = (f"{sym} {verb} at {cs} (xref via {xref_tool or 'the xref tool'}"
                   f"{', evidence ' + eid if eid else ''}).")
            ch["notes"] = how + " " + ch.get("notes", "")
            located.append(ch)
    located.sort(key=lambda c: (-float(c.get("confidence") or 0.0), c.get("sink", ""),
                                int(c.get("callsite", "0x0"), 16)))

    summaries: List[Dict[str, Any]] = []
    truncated: Dict[str, Any] = {}
    for row in rows:
        syms = split_sinks(row.get("sink", ""))
        hit = [s for s in syms if (results.get(s) or {}).get("sites")]
        out = dict(row)
        out["localized"] = f"{len(hit)}/{len(syms)}"
        out["callsites"] = sum(len((results.get(s) or {}).get("sites") or []) for s in syms)
        cut = {s: (results.get(s) or {}).get("truncated") for s in syms
               if (results.get(s) or {}).get("truncated")}
        if cut:
            out["callsites_truncated"] = cut
            truncated.update(cut)
        summaries.append(out)

    queried = [s for s, r in results.items() if not r.get("skipped")]
    return {
        "located": located,
        "summaries": summaries,
        "meta": meta,
        "sinks_queried": len(queried),
        "sinks_localized": sum(1 for s in queried if (results.get(s) or {}).get("sites")),
        "sinks_not_queried": sorted(s for s, r in results.items() if r.get("skipped")),
        "truncated": truncated,
        "located_rows_cut": sum(int(r.get("budget_cut") or 0) for r in results.values()),
        "evidence_cut": sum(1 for r in results.values() if r.get("evidence_cut")),
        "errors": sorted(s for s in queried if (results.get(s) or {}).get("error")),
        "other_refs": sum(int(r.get("other_refs") or 0) for r in results.values()),
    }


# --------------------------------------------------------------------------- the job
def _evidence_recorder(session) -> Optional[Recorder]:
    """A recorder writing host-produced tool records (ADR 0007), or None for a session that
    cannot store evidence. Redaction and the project key are the agent's own evidence seam."""
    add = getattr(session, "add_evidence", None)
    if not callable(add):
        return None
    from . import evidence
    from .agent import _evidence_redact

    def record(sym: str, tool: str, text: str, sites: List[Dict[str, str]]) -> str:
        clean = _evidence_redact(text, session)
        server = tool.split("__", 1)[0]
        ev = evidence.make(source=server, tool_name=tool,
                           summary=f"{tool}: {len(sites)} call site(s) of {sym}",
                           raw=clean, location={"function": sym})
        return add(ev, raw_full=clean)

    return record


def _logged_caller(session, host, rclass: str) -> Caller:
    """A tool call that leaves the same trail as the agent's: a `tool_call` event, an
    investigation-log entry (`session.log_tool`) and a `tool_result` event. So every evidence
    record this job writes has a matching log entry."""
    async def call(info, args: Dict[str, Any]):
        from . import config, execution
        # Again on every call, not only at the job's start: the project's mode is read now, so
        # a switch to static while the job runs refuses its next call (W2-16, no cached allow).
        execution.check(rclass, config, project_mode=getattr(session, "mode", None),
                        tool=info.qualified)
        emit = getattr(session, "emit", None)
        if callable(emit):
            await emit("tool_call", tool=info.qualified, args=args, gated=False, risk=rclass,
                       job="xref_enrich")
        res = await host.call(info.qualified, args)
        if not isinstance(res, dict):
            res = {"is_error": False, "text": str(res)}
        is_err = bool(res.get("is_error"))
        from .agent import _evidence_redact
        shown = _evidence_redact(str(res.get("text") or ""), session)
        log_tool = getattr(session, "log_tool", None)
        if callable(log_tool):
            log_tool(info.qualified, args, shown, is_err, None)
        if callable(emit):
            await emit("tool_result", tool=info.qualified, text=shown[:4000], is_error=is_err,
                       job="xref_enrich")
        return res

    return call


def _record_graph(session, rows: List[Dict[str, Any]]) -> int:
    """Graph writes, in one transaction (run in a worker thread)."""
    from . import evidence_graph as eg

    g = eg.for_session(session)
    binary_id = ""
    prof = getattr(session, "target_profile", None)
    if prof:
        binary_id = g.add_binary(prof)
    return g.record_callsites(binary_id, rows)


async def enrich_chains(session, host, *,
                        max_sites_per_sink: int = DEFAULT_SITES_PER_SINK) -> Dict[str, Any]:
    """Locate the call sites of the sinks in the session's candidate chains.

    Returns a summary whose first keys read as a job card (`sinks_localized`, `sinks_queried`,
    `callsites`), then truncation and budget cuts, the tool used or why none ran, and `chains`
    (located rows first, then the capability summaries).
    """
    from . import source_to_sink as s2s

    chains = s2s.from_session(session)
    info = _pick_xref_tool(host)
    refused = ""
    caller: Optional[Caller] = None
    if info is not None:
        ok, refused, rclass = gate(info, getattr(session, "mode", None))
        if ok:
            caller = _logged_caller(session, host, rclass)
    usable = info if (info is not None and not refused) else None
    symbols, over_budget = sink_symbols(chains)
    record = _evidence_recorder(session) if usable else None
    results = await query_sinks(usable, symbols,
                                call=caller, max_sites=max_sites_per_sink, record=record)
    out = localize(chains, results, xref_tool=usable.qualified if usable else "")

    evidence_saved = None
    if any(r.get("evidence_id") for r in results.values()) and hasattr(session, "persist"):
        try:
            session.persist()
            evidence_saved = True
        except Exception:  # noqa: BLE001
            evidence_saved = False          # e.g. a concurrent write; the ids are then unsaved

    if out["located"]:
        try:
            await asyncio.to_thread(_record_graph, session, out["located"])
        except Exception:  # noqa: BLE001
            pass

    rows = out["located"] + out["summaries"]
    not_queried = sorted(set(over_budget) | set(out["sinks_not_queried"])) if usable else []
    if info is None:
        tool = "(none: no Ghidra server with a references-to-symbol tool)"
    elif refused:
        tool = f"(not run: {refused})"
    else:
        tool = info.qualified
    summary = {
        "sinks_localized": out["sinks_localized"],
        "sinks_queried": out["sinks_queried"],
        "callsites": len(out["located"]),
        "xref_tool": tool,
        "total": len(rows),
        "truncated": out["truncated"],
        "truncated_total": _truncated_total(list(out["truncated"].values())),
        "max_sites_per_sink": max_sites_per_sink,
        "located_rows_cut": out["located_rows_cut"],
        "evidence_records_cut": out["evidence_cut"],
        "sinks_not_queried": not_queried[:_MAX_LISTED],
        "sinks_not_queried_total": len(not_queried),
        "other_references": out["other_refs"],
        "query_errors": out["errors"],
        "chains": rows[:MAX_RETURNED_ROWS],
        "rows_omitted": max(0, len(rows) - MAX_RETURNED_ROWS),
    }
    if refused:
        summary["tool_refused"] = refused
    if evidence_saved is not None:
        summary["evidence_saved"] = evidence_saved
    return summary


# --------------------------------------------------------------------------- public names
# The grounded review (engine/grounding.py) reads host xref records with this module's own line
# reader, so a call site means the same thing in the job and in the review.
XREF_TOOL_RE = _XREF_TOOL_RE
NOT_REFS_TO_NAME_RE = _NOT_REFS_TO_NAME_RE
split_ghidra = _split_ghidra
is_call_ref = _is_call_ref
canonical = _canonical
bare = _bare
