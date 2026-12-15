"""Intent detection for cost-aware, progressive MCP tool loading.

PROBLEM (prompt §12)
--------------------
The old preload seeded a FIXED set of tools (decompile, list functions, xref, imports, strings)
on the first turn regardless of what the user actually wanted. If the user uploaded a Procmon XML
or asked about x64dbg, the wrong tools were loaded — wasting tokens/credits and missing the tools
that mattered. The model could still call search_tools, but started from the wrong place.

APPROACH
--------
Detect the user's intent from their message (and from uploaded artifact types), then load a small,
relevant tool set for THAT intent. Everything stays recoverable: search_tools remains available so
the model can always pull in a tool that wasn't preloaded (prompt §7.8 fallback). Nothing is ever
"stuck because the right tool wasn't loaded".

This module is pure (no I/O): it returns intent + query terms + a human-readable reason. The agent
turns the queries into tools via the existing ToolRegistry.search().
"""
from __future__ import annotations

import re
from typing import Any

# Intent keys. Each maps to a focused set of retrieval queries for the registry.
PROCMON_IMPORT = "procmon_import"
DYNAMIC_ANALYSIS = "dynamic_analysis"
REPORT_GENERATION = "report_generation"
STATIC_RE = "static_re"
NETWORK_ANALYSIS = "network_analysis"
STRINGS_TRIAGE = "strings_triage"
GENERAL = "general"

# Retrieval queries per intent (fed to ToolRegistry.search). Deliberately small.
_INTENT_QUERIES: dict[str, list[str]] = {
    PROCMON_IMPORT:    ["procmon load xml", "procmon events", "procmon behavior"],
    DYNAMIC_ANALYSIS:  ["breakpoint", "registers memory", "step run", "call arguments", "debuggee state"],
    REPORT_GENERATION: [],   # report is deterministic; no MCP tools needed
    STATIC_RE:         ["decompile function", "cross references xref", "list imports", "disassemble"],
    NETWORK_ANALYSIS:  ["pcap traffic", "transport security audit", "cleartext tls"],
    STRINGS_TRIAGE:    ["strings", "string references xref"],
    GENERAL:           ["list functions", "list imports"],
}

# Keyword triggers per intent. Order matters: earlier = higher priority.
# The Italian alternatives are INPUT tolerance, not a second language: the interface and
# everything ReTrace emits are English, but an analyst who asks for the strings in Italian
# should still land on STRINGS_TRIAGE rather than GENERAL. Matching more prompts costs nothing;
# it never puts a non-English word on the screen.
_PATTERNS = [
    (PROCMON_IMPORT, re.compile(
        r"\bprocmon\b|process\s*monitor|\beventi?\b.*\bxml\b|\bxml\b.*\bprocmon\b", re.I)),
    (DYNAMIC_ANALYSIS, re.compile(
        r"\bx64dbg\b|\bdebugger?\b|\bbreakpoint\b|\bregistri?\b|\bregisters?\b|"
        r"\bstep\b|\bdynamic\b|\bdinamic\w*|\bprocess(?:o)?\b.*\b(run|esegu|avvi)|"
        r"\bmemoria\b|"
        # "break", "stack" and "trace" are also static words ("stack buffer overflow", "input
        # that can break the length check", "trace a source to a sink"): on their own they are
        # not a debugger request. Only their debugger phrasings, or with "runtime", count.
        r"\bbreak\s+(?:on|at)\b|\bcall[\s-]*stack\b|"
        r"\b(?:break|stack|trace)\b.*\bruntime\b|\bruntime\b.*\b(?:break|stack|trace)\b", re.I)),
    (NETWORK_ANALYSIS, re.compile(
        r"\bpcap\b|\bwireshark\b|\btshark\b|\btraffic\w*|\bpacchett|\bnetwork\b|\bdns\b|\bhttp\b", re.I)),
    (REPORT_GENERATION, re.compile(
        r"\breport\b|\brelazione\b|\bgenera\w*\s+(?:il\s+)?report|\bexport\w*\s+report|"
        r"\bpt\s*report\b|\bdocx\b|\bpdf\b.*report", re.I)),
    (STRINGS_TRIAGE, re.compile(
        r"\bstringhe?\b|\bstrings?\b|\bhigh[- ]signal\b", re.I)),
    (STATIC_RE, re.compile(
        r"\bdecompil\w*|\bdisassembl\w*|\bghidra\b|\bxref\b|\bcross[- ]reference|"
        r"\bimport\w*|\bfunzion\w*|\bfunction\w*|\bstatic\w*|\bstatica\b", re.I)),
]

# ---- Mode-scoped preload ------------------------------------------------------------------
# The analysis mode (the Static / Dynamic / Auto buttons) says what the run needs before any
# text does: a static run reads decompiled code at the call sites of sinks, a dynamic run breaks
# at those sinks and reads the real arguments. The tools below are loaded for the mode first and
# a local model's capped tool list keeps them (agent.build_tools); text intent only adds tools on
# top. Each entry is (exact tool name, fallback keyword query, server tag): another decompiler or
# debugger server with other names still resolves, but only to a tool of a server carrying the
# tag (agent.resolve_mode_tools), never to whatever else happens to match the words. Priority
# order: under a tight cap the first ones are the ones that stay.
_DECOMPILE = ("decompile_function", "decompile function", "decompile")
#: The debugger's core under dynamic intent (batch 21): its state (the target-state gate reads it,
#: and the model must see what the gate saw) and one break tool. A local model's capped list
#: always keeps these two once the run is dynamic (`agent.local_tool_plan`): in the owner's real
#: run the static pins left the debugger three slots, none of them the state, run or wait tool.
DEBUGGER_CORE: list[tuple] = [("x64dbg_state", "debuggee state", "debug"),
                              ("BreakAtApiAndInspect", "breakpoint api inspect", "breakpoint")]
_MODE_TOOLS: dict[str, list[tuple]] = {
    "static": [_DECOMPILE,
               ("get_xrefs_to", "references to address xref", "xref"),
               ("list_imports", "list imports", "imports"),
               ("list_strings", "list strings", "strings")],
    "dynamic": [*DEBUGGER_CORE,
                ("ReadCallArguments", "read call arguments", "debug"),
                _DECOMPILE,
                ("BreakAndInspect", "breakpoint address inspect", "breakpoint"),
                ("DebugRun", "run continue debuggee", "debug"),
                ("WaitForBreak", "wait for breakpoint hit", "breakpoint")],
}
_MODE_TOOLS["auto"] = _MODE_TOOLS["static"]      # auto starts with static triage
_MODE_INTENT = {"static": STATIC_RE, "auto": STATIC_RE, "dynamic": DYNAMIC_ANALYSIS}
# The risk classes (as the MCP gate resolves them) a pinned tool may have. A static run pins
# reads only; a dynamic run may pin the debugger, never a tool that patches or writes.
_MODE_RISKS = {"static": ("safe_read",), "auto": ("safe_read",),
               "dynamic": ("safe_read", "sensitive_read", "dynamic_execution")}


# The risk classes (as the MCP gate resolves them) an intent's retrieval queries may preload. A
# static intent (reading code, strings, cross-references of the FILE) preloads what the static
# mode would pin: reads of the file only. The class comes from the manifests through the gate
# (`ToolRegistry.search(risk_classes=...)`), not from a server's self-chosen tags, so a debugger
# read whose name happens to match ("strings" inside `ReadStringSmart`, a live-process
# disassembly) never takes one of a static preload's two slots, whatever the server is called.
# Intents not listed preload any class the search offers.
_INTENT_RISKS: dict[str, tuple] = {
    STATIC_RE: _MODE_RISKS["static"],
    STRINGS_TRIAGE: _MODE_RISKS["static"],
}


def debugger_core() -> dict[str, Any]:
    """The debugger's core pins, as `for_mode` returns a mode's (resolved with the dynamic
    mode's risk classes)."""
    return {"intent": DYNAMIC_ANALYSIS, "tools": list(DEBUGGER_CORE),
            "risk_classes": tuple(_MODE_RISKS["dynamic"]), "queries": [],
            "reason": "dynamic intent \u2192 the debugger's state and break tools"}


def risk_classes_for(intent: str) -> tuple | None:
    """The risk classes `intent`'s preload queries are limited to, or None for no limit."""
    return _INTENT_RISKS.get(intent)


def for_mode(mode: str | None) -> dict[str, Any]:
    """The preload an analysis mode needs.

    {intent, tools: [(exact, query, tag)], risk_classes, queries, reason}. Unknown modes are
    treated as "auto". `queries` are the mode intent's retrieval queries, used for a
    button-launched run (no typed text) on top of the pinned `tools`.
    """
    key = mode if mode in _MODE_TOOLS else "auto"
    intent = _MODE_INTENT[key]
    return {"intent": intent, "tools": list(_MODE_TOOLS[key]),
            "risk_classes": tuple(_MODE_RISKS[key]),
            "queries": list(_INTENT_QUERIES[intent]),
            "reason": f"analysis mode '{key}' \u2192 intent {intent}"}


# Artifact-type → intent (an uploaded Procmon XML strongly implies procmon_import).
_ARTIFACT_INTENT = {
    "procmon_xml": PROCMON_IMPORT,
    "pcap": NETWORK_ANALYSIS,
}


def detect(message: str, *, artifact_types: list[str] | None = None) -> dict[str, Any]:
    """Return {intent, queries, reason} for a user message + optional uploaded artifact types.

    Artifact types take precedence (a freshly uploaded Procmon XML is a strong signal), then
    message keywords, then a GENERAL fallback. The result is intentionally small and explicit so
    the agent can log WHY a tool set was loaded (prompt §7: log the reason for loading).
    """
    artifact_types = artifact_types or []
    for at in artifact_types:
        if at in _ARTIFACT_INTENT:
            intent = _ARTIFACT_INTENT[at]
            return {"intent": intent, "queries": list(_INTENT_QUERIES[intent]),
                    "reason": f"artifact of type '{at}' uploaded \u2192 intent {intent}"}

    text = message or ""
    for intent, pat in _PATTERNS:
        m = pat.search(text)
        if m:
            return {"intent": intent, "queries": list(_INTENT_QUERIES[intent]),
                    "reason": f"keyword '{m.group(0)}' in the message \u2192 intent {intent}"}

    return {"intent": GENERAL, "queries": list(_INTENT_QUERIES[GENERAL]),
            "reason": "no specific keyword \u2192 general intent (minimal tool loading)"}
