"""Call-site localisation per sink through Ghidra's xrefs (a dedicated job).

The candidate chains (`source_to_sink.from_session`) are only hypotheses: a sink is imported,
and maybe an input source too. This module turns "sink X is imported" into "sink X is called at
address A in function F" by asking the Ghidra MCP server for the references to each sink. That
located call site is the first thing on the deterministic path an analyst (or the model) can act
on: it is a code location, not an import-table entry.

What a located row claims, and what it does not
-----------------------------------------------
* One row per (sink symbol, call site), at `path` tier, with a precise `location`
  (`FUN_00401200 @ 0x401234`) and the id of the host-produced evidence record holding the xref
  output it was read from. It is evidence of a CALL SITE, not of a vulnerability: no dataflow
  is traced, nothing is confirmed, and it is not a finding (findings enter through
  `engine/intake.admit()` only).
* Its `source` is only what the binary imports (`source_to_sink` never assumes one). With no
  imported source the row is sink-only and says so.
* The grouped capability row stays as the summary, annotated with `localized: n/m` (sink symbols
  with at least one call site, over symbols queried) and with any per-sink truncation.

Why the queries are per symbol
------------------------------
Capability rows are grouped by (source kind, sink class), so a row's `sink` reads
`"memcpy, sprintf, strcpy"`. That string used to be sent to Ghidra as one symbol name, which
resolves to nothing: every grouped chain with more than one sink was lost. Each symbol is now
queried once, the answers are cached, and the `_meta` row is never treated as a chain.

Which tool, and which lines count
---------------------------------
The bundled Ghidra bridge exposes `decompile_callers` (decompiled C full of hex constants),
`get_xrefs_from` (the wrong direction) and `get_xrefs_to` (wants an address) next to
`get_function_xrefs` (references to a function by name). Picking by name alone chose
`decompile_callers` and would have read constants from decompiled code as call sites. The tool is
now chosen for direction and argument, and a reference line counts as a call site only when its
reference type is a call or a jump (a tail call) from a function other than the sink itself (a
thunk's own jump is not a caller). DATA/READ references (a function pointer taken) are counted,
not located.

It never runs the binary and writes nothing into the target: only static reads from Ghidra. With
no Ghidra server, or no suitable xref tool, it degrades cleanly: the candidate rows come back
without call sites, without errors.
"""
import re
from typing import Any, Callable, Dict, List, Optional, Tuple

#: Call sites kept per sink symbol. A sink with 40 callers shows 10 and says 30 were omitted.
DEFAULT_SITES_PER_SINK = 10
#: Rows returned by the job (located rows first). Omitted rows are counted, never dropped silently.
MAX_RETURNED_ROWS = 200

# Ghidra tool names (they vary by server) that return the references to a symbol/function.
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

# Extracts addresses and function names from Ghidra's heterogeneous text output.
_ADDR_RE = re.compile(r"\b0x[0-9a-fA-F]{4,}")   # not inside an identifier (fake_0x4141)
_FUNC_RE = re.compile(r"\b(FUN_[0-9a-fA-F]+|sub_[0-9a-fA-F]+|[A-Za-z_][A-Za-z0-9_]{2,})\b")
# GhidraMCP's own reference line: "From 00401234 in FUN_00401200 [UNCONDITIONAL_CALL]".
# Ghidra prints addresses without "0x"; an address-space prefix ("ram:") may precede them.
_GHIDRA_REF_RE = re.compile(
    r"^\s*from\s+(?:[A-Za-z_]\w*:)?(?:0x)?(?P<addr>[0-9a-fA-F]{4,16})\b"
    r"(?:\s+in\s+(?P<func>[^\s\[\]]+))?\s*(?:\[(?P<rtype>[A-Za-z_]+)\])?", re.IGNORECASE)
# A transport failure returned as ordinary text by the bridge's HTTP helpers.
_TRANSPORT_FAILURE = re.compile(r"^\s*(?:Request failed\b|Error \d+\b)", re.IGNORECASE)
_STOP = {"reference", "references", "xref", "xrefs", "at", "in", "to", "from",
         "call", "calls", "caller", "callers", "found", "address"}


def _norm_addr(addr: str) -> str:
    """`0x` plus lower-case hex without leading zeros, so `00401234` and `0x401234` agree and the
    engine's precise-location rule (`0x…`) recognises it."""
    digits = addr[2:] if addr.lower().startswith("0x") else addr
    return "0x" + (digits.lower().lstrip("0") or "0")


def _bare(sym: str) -> str:
    return (sym or "").strip().lstrip("_").lower()


def _is_call_ref(rtype: str) -> bool:
    """A reference type that is a call, or a jump (a tail call). Unknown (absent) types pass."""
    if not rtype:
        return True
    t = rtype.upper()
    return "CALL" in t or "JUMP" in t


def _parse_xrefs(text: str, symbol: str = "") -> Tuple[List[Dict[str, str]], int]:
    """Every distinct call site in an xref tool's text output, and the count of references that
    are not call sites (DATA/READ references, a thunk's own jump to `symbol`)."""
    out: List[Dict[str, str]] = []
    seen = set()
    other = 0
    for line in (text or "").splitlines():
        m = _GHIDRA_REF_RE.match(line)
        rtype = ""
        if m:
            addr = _norm_addr(m.group("addr"))
            func = m.group("func") or ""
            rtype = (m.group("rtype") or "").upper()
        else:
            addrs = _ADDR_RE.findall(line)
            if not addrs:
                continue
            # Prefer Ghidra's typical function names (FUN_/sub_); otherwise a plausible
            # identifier that is not one of the output's filler words (reference, xref, at…).
            fun_named = re.findall(r"\b(?:FUN_[0-9a-fA-F]+|sub_[0-9a-fA-F]+)\b", line)
            func = ""
            if fun_named:
                func = fun_named[0]
            else:
                for f in _FUNC_RE.findall(line):
                    if f.startswith("0x") or f.lower() in _STOP:
                        continue
                    func = f
                    break
            addr = _norm_addr(addrs[0])
        if not _is_call_ref(rtype) or (symbol and func and _bare(func) == _bare(symbol)):
            other += 1                  # a pointer taken, or the sink's own thunk: not a caller
            continue
        key = (func, addr)
        if key in seen:
            continue
        seen.add(key)
        site = {"function": func, "callsite": addr}
        if rtype:
            site["ref_type"] = rtype
        out.append(site)
    return out, other


def _parse_callsites(text: str, max_sites: int = 5) -> List[Dict[str, str]]:
    """Extract plausible (function, address) pairs from textual xref output (at most `max_sites`)."""
    return [{"function": s["function"], "callsite": s["callsite"]}
            for s in _parse_xrefs(text)[0][:max_sites]]


def _schema_props(info) -> Optional[Dict[str, Any]]:
    """The tool's declared argument properties, or None when it declares none (unknown)."""
    schema = getattr(info, "schema", None)
    if not isinstance(schema, dict):
        return None
    props = schema.get("properties")
    return props if isinstance(props, dict) and props else None


def _pick_xref_tool(host):
    """The tool that lists the references TO a symbol given by name, or None."""
    if not host:
        return None
    try:
        catalog = host.catalog()
    except Exception:  # noqa: BLE001
        return None
    candidates = []
    for info in catalog:
        name = getattr(info, "name", "") or ""
        if not _XREF_TOOL_RE.search(name) or _NOT_REFS_TO_NAME_RE.search(name):
            continue
        props = _schema_props(info)
        if props is not None and not any(k in props for k in _NAME_ARGS):
            continue                     # it wants an address (get_xrefs_to, XrefGet): no name
        server = (getattr(info, "server", "") or "").lower()
        lname = name.lower()
        pref = next((i for i, p in enumerate(_PREFERRED) if p in lname), len(_PREFERRED))
        candidates.append((0 if "ghidra" in server else 1, pref, info.qualified, info))
    candidates.sort(key=lambda c: c[:3])
    return candidates[0][3] if candidates else None


def _find_xref_tool(host) -> Optional[str]:
    """Find a Ghidra tool that provides xrefs/callers. Returns its qualified name, or None."""
    info = _pick_xref_tool(host)
    return info.qualified if info else None


def _xref_args(info, symbol: str) -> Dict[str, Any]:
    """Only the name argument the tool declares; all three spellings when it declares nothing."""
    props = _schema_props(info)
    if props is None:
        return {"name": symbol, "symbol": symbol, "function": symbol}
    key = next(k for k in _NAME_ARGS if k in props)
    return {key: symbol}


def split_sinks(sink: str) -> List[str]:
    """The sink symbols of a (possibly grouped) chain row: `"memcpy, strcpy"` -> two symbols."""
    return [s.strip() for s in str(sink or "").split(",") if s.strip()]


#: Called once per successful xref answer with (symbol, tool, text, sites); returns an evidence id.
Recorder = Callable[[str, str, str, List[Dict[str, str]]], str]


async def query_sinks(host, info, symbols: List[str], *, max_sites: int = DEFAULT_SITES_PER_SINK,
                      record: Optional[Recorder] = None) -> Dict[str, Dict[str, Any]]:
    """Ask the xref tool about each symbol once. Returns `{symbol: result}` where a result holds
    `sites` (capped), `found` (before the cap), `truncated`, `other_refs`, `error` and
    `evidence_id`."""
    results: Dict[str, Dict[str, Any]] = {}
    for sym in symbols:
        if sym in results:
            continue
        res: Dict[str, Any] = {"sites": [], "found": 0, "truncated": 0, "other_refs": 0,
                               "error": False, "evidence_id": ""}
        results[sym] = res
        if not info:
            continue
        try:
            out = await host.call(info.qualified, _xref_args(info, sym))
        except Exception:  # noqa: BLE001
            res["error"] = True
            continue
        text = out.get("text", "") if isinstance(out, dict) else str(out)
        text = text if isinstance(text, str) else str(text)
        if (isinstance(out, dict) and out.get("is_error")) or _TRANSPORT_FAILURE.search(text):
            res["error"] = True
            continue
        sites, other = _parse_xrefs(text, sym)
        res["found"] = len(sites)
        res["truncated"] = max(0, len(sites) - max_sites)
        res["sites"] = sites[:max_sites]
        res["other_refs"] = other
        if sites and record:
            try:
                res["evidence_id"] = record(sym, info.qualified, text, res["sites"]) or ""
            except Exception:  # noqa: BLE001
                res["evidence_id"] = ""
    return results


def _primary_group(groups: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The capability row a located call site is attributed to: a direct linkage before a
    conversion, then the higher confidence, then the name (deterministic)."""
    return sorted(groups, key=lambda g: (g.get("linkage") != "direct",
                                         -float(g.get("confidence") or 0.0),
                                         str(g.get("source") or "")))[0]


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
        for site in sites:
            ch = s2s.refine_chain(base, function=site.get("function", ""),
                                  callsite=site.get("callsite", ""))
            fn, cs = ch.get("function", ""), ch.get("callsite", "")
            ch["location"] = f"{fn} @ {cs}" if fn else cs
            eid = res.get("evidence_id") or ""
            ch["evidence_refs"] = [eid] if eid else []
            ch["xref_tool"] = xref_tool
            if site.get("ref_type"):
                ch["ref_type"] = site["ref_type"]
            if others:
                ch["other_candidate_sources"] = others
            verb = "jumped to (tail call)" if "JUMP" in site.get("ref_type", "") else "called"
            how = (f"{sym} {verb} at "
                   f"{ch['location']} (xref via {xref_tool or 'the xref tool'}"
                   f"{', evidence ' + eid if eid else ''}).")
            ch["notes"] = how + " " + ch.get("notes", "")
            located.append(ch)
    located.sort(key=lambda c: (-float(c.get("confidence") or 0.0), c.get("sink", ""),
                                int(c.get("callsite", "0x0"), 16)))

    summaries: List[Dict[str, Any]] = []
    truncated: Dict[str, int] = {}
    for row in rows:
        syms = split_sinks(row.get("sink", ""))
        hit = [s for s in syms if (results.get(s) or {}).get("sites")]
        out = dict(row)
        out["localized"] = f"{len(hit)}/{len(syms)}"
        out["callsites"] = sum(len((results.get(s) or {}).get("sites") or []) for s in syms)
        cut = {s: (results.get(s) or {}).get("truncated", 0) for s in syms
               if (results.get(s) or {}).get("truncated")}
        if cut:
            out["callsites_truncated"] = cut
            truncated.update(cut)
        summaries.append(out)

    return {
        "located": located,
        "summaries": summaries,
        "meta": meta,
        "sinks_queried": len(groups_by_sym),
        "sinks_localized": sum(1 for s in groups_by_sym if (results.get(s) or {}).get("sites")),
        "truncated": truncated,
        "errors": sorted(s for s in groups_by_sym if (results.get(s) or {}).get("error")),
        "other_refs": sum(int((results.get(s) or {}).get("other_refs") or 0)
                          for s in groups_by_sym),
    }


def _evidence_recorder(session) -> Optional[Recorder]:
    """A recorder writing host-produced tool records (ADR 0007), or None for a session that
    cannot store evidence."""
    add = getattr(session, "add_evidence", None)
    if not callable(add):
        return None
    from . import evidence, redact as _redact

    key_box: Dict[str, Any] = {}

    def record(sym: str, tool: str, text: str, sites: List[Dict[str, str]]) -> str:
        if "key" not in key_box:
            key = getattr(session, "_fp_key", None)
            key_box["key"] = key if key is not None else _redact.project_key(
                getattr(session, "id", None))
        # Stored text uses the same evidence-preserving profile as every other tool output.
        clean = _redact.redact(text, profile="ingest", fp_key=key_box["key"])
        server = tool.split("__", 1)[0]
        ev = evidence.make(source=server, tool_name=tool,
                           summary=f"{tool}: {len(sites)} call site(s) of {sym}",
                           raw=clean, location={"function": sym})
        return add(ev, raw_full=clean)

    return record


def _record_located(g, binary_id: str, ch: Dict[str, Any]) -> None:
    """Persist what a located row evidences: function -> sink at a call site. No
    SOURCE_FLOWS_TO_SINK edge is written: no flow from any source has been established."""
    from . import evidence_graph as eg

    sym, cs, fn = ch.get("sink", ""), ch.get("callsite", ""), ch.get("function", "")
    g.upsert_node("sink", sym.lower(), sym, {"located": True})   # keeps `validated` as it was
    fnode = g.add_function(binary_id, cs, fn or cs)
    g.add_edge(fnode, eg.nid("sink", sym.lower()), "FUNCTION_CALLS_IMPORT",
               {"callsite": cs, "function": fn, "tier": ch.get("tier"),
                "ref_type": ch.get("ref_type", ""), "evidence_refs": ch.get("evidence_refs", [])})


async def enrich_chains(session, host, *,
                        max_sites_per_sink: int = DEFAULT_SITES_PER_SINK) -> Dict[str, Any]:
    """Locate the call sites of every sink in the session's candidate chains.

    Returns a summary: `localized` (sink symbols with at least one call site), `sinks_queried`,
    `callsites` (located rows), `truncated` per symbol, the tool used, and `chains` (located rows
    first, then the capability summaries).
    """
    from . import source_to_sink as s2s, evidence_graph as eg

    chains = s2s.from_session(session)
    info = _pick_xref_tool(host)
    tool = info.qualified if info else ""
    symbols = sorted({s for c in chains if not c.get("_meta")
                      for s in split_sinks(c.get("sink", ""))})
    record = _evidence_recorder(session) if info else None
    results = await query_sinks(host, info, symbols, max_sites=max_sites_per_sink, record=record)
    out = localize(chains, results, xref_tool=tool)

    evidence_saved = None
    if any(r.get("evidence_id") for r in results.values()) and hasattr(session, "persist"):
        try:
            session.persist()
            evidence_saved = True
        except Exception:  # noqa: BLE001
            evidence_saved = False          # e.g. a concurrent write; the ids are then unsaved

    try:
        g = eg.for_session(session)
        binary_id = ""
        prof = getattr(session, "target_profile", None)
        if prof:
            binary_id = g.add_binary(prof)
        for ch in out["located"]:
            try:
                _record_located(g, binary_id, ch)
            except Exception:  # noqa: BLE001
                pass
    except Exception:  # noqa: BLE001
        pass

    rows = out["located"] + out["summaries"]
    summary = {
        "total": len(rows),
        "localized": out["sinks_localized"],
        "sinks_queried": out["sinks_queried"],
        "callsites": len(out["located"]),
        "truncated": out["truncated"],
        "max_sites_per_sink": max_sites_per_sink,
        "other_references": out["other_refs"],
        "query_errors": out["errors"],
        "xref_tool": tool or "(none: no Ghidra server with a references-to-symbol tool)",
        "chains": rows[:MAX_RETURNED_ROWS],
        "rows_omitted": max(0, len(rows) - MAX_RETURNED_ROWS),
    }
    if evidence_saved is not None:
        summary["evidence_saved"] = evidence_saved
    return summary
