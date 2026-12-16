"""Risk policy for the semi-autonomous gate.

Per the chosen autonomy level, the agent runs freely EXCEPT for actions that
run code, write target memory/registers, patch/assemble, or write/delete files.
Those require explicit human approval.

Classification is on the *unqualified* tool name (after the "server__" prefix),
case-insensitive, with explicit allow/deny overrides taking precedence over keywords.
"""
import re

# Always benign even if a keyword matches (analysis-only annotations & reads).
EXPLICIT_SAFE = {
    "debugsetbreakpoint", "debugdeletebreakpoint", "debugpause",
    "sethardwarebreakpoint", "deletehardwarebreakpoint", "getbreakpointlist",
    "commentset", "commentget", "labelset", "labelget", "labellist",
    "set_decompiler_comment", "set_disassembly_comment",
    "rename_function", "rename_function_by_address", "rename_data", "rename_variable",
    "set_function_prototype", "set_local_variable_type",
    "getpatchlist", "getpatchat",  # reads, not writes
    "list_exports",                # a module's export table: its attack surface, not a file export
    "miscremotegetprocaddress",    # symbol lookup in the debuggee; "remote" is not a host here
    "procmon_export_graph_events", # returns a JSON projection of the loaded trace; writes no file
}

# Always dangerous (explicit), regardless of keyword heuristics.
EXPLICIT_DANGEROUS = {
    "execcommand",                       # arbitrary x64dbg command
    "memorywrite", "memoryremotealloc", "memoryremotefree",
    "memorysetprotect", "setpagerights",
    "registerset", "flagset", "stackpush", "stackpop",
    "assemblerassemble", "assemblerassemblemem",
    "export_query_results",              # writes a file to disk
}

# Keyword fallback: matches run/step/write/patch/delete-style verbs.
DANGEROUS_RE = re.compile(
    r"(debugrun|debugstep|stepin|stepout|stepover|^run$|continue|"
    r"write|patch|assemble|alloc|free|setprotect|setpagerights|"
    r"regset|flagset|delete|remove)",
    re.IGNORECASE,
)


def classify(qualified_tool: str) -> tuple[bool, str]:
    """Returns (requires_approval, reason). Kept for back-compat; prefer requires_approval()."""
    base = qualified_tool.split("__", 1)[-1].lower()
    if base in EXPLICIT_SAFE:
        return False, "analysis/read-only"
    if base in EXPLICIT_DANGEROUS:
        return True, "state-changing (run/write/patch/delete)"
    if DANGEROUS_RE.search(base):
        return True, "matches run/write/patch/delete policy"
    return False, "read-only"


# ---- Risk classes (Phase 0.3) --------------------------------------------------------------
# safe_read | sensitive_read | dynamic_execution | write_or_patch | network
#
# These keywords are a FLOOR for servers that ship no manifest, and they can raise a declared
# class, never lower it. So a keyword that also matches plain reads is not harmless caution: it
# gates a read in every manifest that cannot argue back, and an operator who approves reads all
# day stops reading approval cards. Narrowing one is just as dangerous the other way: an
# unmanifested tool that no keyword matches falls to the floor, and a server that allow-lists
# nothing (`allow_undeclared_tools`) gets its default class. Every exclusion below is a lookahead
# or lookbehind on one known read, and tests/test_mcp_gateway.py pins both directions.
#
# Execution verbs. `script`, `exec`, `eval`, `shell`, `spawn`, `launch`, `attach` and `inject`
# raise an unmanifested tool such as `execute_script`. The exclusions keep the reads a
# vulnerability-research server is likely to have: `description`, `executable`, `executive_summary`,
# `winexec_sinks`, `evaluate_risk`, `retrieval`, `shellcode`, `shell32_imports`, `attachment`,
# `command_injection_candidates`. This is a floor, not the control: a keyword list always misses a
# name (`run_command`, `popen`), which is why a classifying manifest's undeclared default is
# write_or_patch.
_DYNAMIC_RE = re.compile(r"(debugrun|debugstep|stepin|stepout|stepover|^run$|continue|"
                         r"detonate|emulate|execute|execcommand|"
                         r"script(?!ion)|(?<!win)exec(?!utable|utive)|"
                         r"(?:^|_)eval(?:_|$|expr)|evaluate_?(?:expr|script|code)|"
                         r"shell(?!code|32)|spawn|launch|attach(?!ment)|inject(?!ion))",
                         re.IGNORECASE)
# `export` as a verb that produces a file (`export_report`, `RawExport`, `SaveExport`,
# `exports_to_file`), not the noun of a module's export table (`list_exports`, `ListExports`,
# `exported_functions`). Names are lowercased first, so no `_` boundary can be relied on.
# `assemble` but not `disassemble`, which is a read.
_WRITE_RE = re.compile(r"(write|patch|(?<!dis)assemble|alloc|free|setprotect|setpagerights|"
                       r"regset|flagset|stackpush|stackpop|delete|remove|"
                       r"export(?!s$|ed))", re.IGNORECASE)
# `http` except `tshark_http`: the name of a pcap filter (the bundled tshark server's own tool
# until W4-3, now `transport_security_audit`), still read as a local read when an unmanifested
# server uses it (pinned by test_mcp_gateway). `remote` stays: an unmanifested
# `remote_*` is more likely a host than a debuggee; x64dbg's MiscRemoteGetProcAddress is in
# EXPLICIT_SAFE instead.
_NETWORK_RE = re.compile(r"((?<!tshark_)http|fetch|download|upload|nvd|online|remote|url|"
                         r"detonat)", re.IGNORECASE)
_SENSITIVE_READ_RE = re.compile(r"(memoryread|readmemory|dumpmemory|readmem|readfile|"
                                r"read_file|getsecret|dump|cred|password|registryread)", re.IGNORECASE)


def name_heuristic(qualified_tool: str) -> str:
    """Risk guessed from the tool's NAME. A hint, never the authority.

    The name is chosen by the MCP server, so this can only ever raise the floor. A server that
    names a destructive operation `analyze_report` matches nothing here - which is exactly why
    `risk_class()` no longer returns this value on its own (threat T-4).
    """
    base = qualified_tool.split("__", 1)[-1].lower()
    if base in EXPLICIT_SAFE:
        return "safe_read"
    # Execution is checked BEFORE writes. `RISK_ORDER` ranks write_or_patch above
    # dynamic_execution, but only dynamic_execution asks for VM isolation
    # (`execution.REQUIRED_ISOLATION`). Classing `execcommand` as a write would let a manifest's
    # `dynamic_execution` be "raised" to write_or_patch and lose the T-3 refusal on `team`.
    if _DYNAMIC_RE.search(base):
        return "dynamic_execution"
    if base in EXPLICIT_DANGEROUS or _WRITE_RE.search(base):
        return "write_or_patch"
    if _NETWORK_RE.search(base):
        return "network"
    if _SENSITIVE_READ_RE.search(base):
        return "sensitive_read"
    return "safe_read"


def resolve_risk(qualified_tool: str, catalogue_hint: str = "") -> dict:
    """The full decision for a tool: manifest first, name heuristic as a floor-raiser.

    Returns the dict from `mcp_manifest.ManifestRegistry.resolve` - risk class, whether the tool
    is allowed at all, where the decision came from, and the server version to record in evidence.
    """
    from . import mcp_manifest

    server, _, tool = qualified_tool.partition("__")
    if not tool:
        # An unqualified name is one of ReTrace's own in-process meta-tools (reforge/agent.py),
        # not a tool from some MCP server. The unmanifested floor exists to distrust third-party
        # servers; applying it here would gate `search_tools`. They have their own manifest.
        server, tool = "builtin", qualified_tool
    return mcp_manifest.registry().resolve(
        server, tool, catalogue_hint=catalogue_hint,
        name_heuristic=name_heuristic(qualified_tool))


def risk_class(qualified_tool: str, catalogue_hint: str = "") -> str:
    """Risk class for a tool. Manifest-driven, falling back to the name heuristic as a FLOOR.

    Before slice P2-S3 this was the name heuristic alone, and a name matching no dangerous pattern
    meant `safe_read`. Absence of a match is not evidence of safety: an unmanifested tool now takes
    the higher of its catalogue hint and its name heuristic, and a manifested one cannot be
    declared below what its name suggests.
    """
    return resolve_risk(qualified_tool, catalogue_hint)["risk_class"]


# Which classes need approval in each safety mode.
_GATED_BY_MODE = {
    "autonomous": set(),
    "assisted": {"dynamic_execution", "write_or_patch", "network", "sensitive_read"},
    "safe": {"dynamic_execution", "write_or_patch", "network", "sensitive_read"},
}
_GATED_BY_MODE["safe"] = {"sensitive_read", "dynamic_execution", "write_or_patch", "network"}


def is_allowed(qualified_tool: str, catalogue_hint: str = "") -> tuple[bool, str]:
    """(allowed, reason). A manifested server's manifest is an allow-list for its own tools."""
    decision = resolve_risk(qualified_tool, catalogue_hint)
    return bool(decision.get("allowed", True)), str(decision.get("reason", ""))


#: The approval reason for work that would run the target without the isolation it requires
#: (owner decision 2026-12-01). Fixed text: the card adds the tool name and the arguments as for
#: every other approval, and nothing else derived from the target.
UNISOLATED_REASON = ("the target will run unisolated on this machine (no VM), with your "
                     "privileges; running the target always asks, in every safety mode")


#: The only safety mode in which a runtime plan can stand for the per-call card (ADR 0008, owner
#: decision 3 of 2026-12-16). In `safe` every gated call keeps its own card; `autonomous` is
#: unchanged.
PLAN_MODE = "assisted"
#: What a plan can cover: running the target and reading the debuggee. Writes (`write_or_patch`:
#: patching, setting registers, writing memory) and `network` always keep a card per call, in
#: every mode, and so does a tool that spawns a file (a manifest's `run_file_arg`).
PLAN_CLASSES = frozenset({"dynamic_execution", "sensitive_read", "safe_read"})


def plan_may_cover(decision: dict, safety_mode: str, qualified_tool: str = "") -> bool:
    """Whether a runtime plan the host found covering a call (`agent._plan_covers`) may replace
    its card: the plan's mode, one of the plan tools of the plan's debugger
    (`runtime_plan.PLAN_TOOLS`: never `ExecCommand`, a step or a write), a class a plan can
    hold, a tool the manifest allows and does not force to always ask, and no file spawned."""
    from . import runtime_plan

    server, _sep, bare = str(qualified_tool or "").partition("__")
    return (safety_mode == PLAN_MODE and server == runtime_plan.PLAN_SERVER
            and bare in runtime_plan.PLAN_TOOLS and bool(decision.get("allowed", True))
            and not decision.get("requires_approval_always")
            and str(decision.get("risk_class") or "") in PLAN_CLASSES
            and not decision.get("run_file_arg"))


def requires_approval(qualified_tool: str, safety_mode: str,
                      catalogue_hint: str = "", plan_id: str = "") -> tuple[bool, str, str]:
    """Return (requires_approval, risk_class, reason) for the given tool under safety_mode.

    Work that runs the target asks in every safety mode, `autonomous` included, while no
    execution target gives it the isolation it requires (`execution.unisolated`; today every
    `dynamic_execution` call, as nothing offers a VM). A string planted in the target can steer
    the model to such a call, and in autonomous mode nobody else would see it before it ran on
    the analyst's machine. With a VM target, autonomous runs it without asking, as before.

    `plan_id`: the active runtime plan the host found covering this call (ADR 0008, which amends
    the 2026-12-01 rule): the operator approved the whole check on one card, which stated the
    unisolated run once, so the call does not ask again. Only where `plan_may_cover` holds; the
    host decides the coverage, never the model.
    """
    from . import execution

    decision = resolve_risk(qualified_tool, catalogue_hint)
    rc = decision["risk_class"]
    if not decision.get("allowed", True):
        return True, rc, decision.get("reason", "not declared in the server manifest")
    if decision.get("requires_approval_always"):
        # A tool whose risk the class system understates - an irreversible action that happens to
        # read. The manifest can force the gate; it can never remove it.
        return True, rc, "the manifest marks this tool as always requiring approval"
    if plan_id and plan_may_cover(decision, safety_mode, qualified_tool):
        return False, rc, f"covered by runtime plan {plan_id}"
    if execution.runs_target(rc) and execution.unisolated(rc):
        return True, rc, UNISOLATED_REASON
    if safety_mode == "autonomous":
        return False, rc, "autonomous mode"
    gated = _GATED_BY_MODE.get(safety_mode, _GATED_BY_MODE["assisted"])
    if safety_mode == "safe" and rc != "safe_read":
        return True, rc, f"safe mode gates all non-read actions ({rc})"
    if rc in gated:
        return True, rc, f"{rc} requires approval in {safety_mode} mode"
    return False, rc, "read-only"


# ---- Human-readable consequence per risk class --------------------------------------------
# The approval card must say what the operator is actually authorizing. A bare "Approve / Deny"
# on a raw JSON blob is not informed consent, so every gated class carries a plain-language
# statement of what it can do to the target or the host.
_CONSEQUENCE = {
    "dynamic_execution": "Runs code in the target process. Execution can change the process state "
                         "and can have side effects on this machine.",
    "write_or_patch": "Modifies state: target memory, registers, instructions, or files on disk. "
                      "The change persists after the call and may not be reversible.",
    "network": "Contacts a remote service. Data about the target may leave this machine.",
    "sensitive_read": "Reads potentially sensitive data (process memory, files, credentials). "
                      "The result is recorded as evidence and may appear in the report.",
    "safe_read": "Read-only analysis; no state is modified.",
}

_RISK_LEVEL = {
    "dynamic_execution": "HIGH",
    "write_or_patch": "HIGH",
    "network": "MEDIUM",
    "sensitive_read": "MEDIUM",
    "safe_read": "LOW",
}


def consequence(risk_class: str) -> str:
    """Plain-language statement of what approving a call of this class permits.

    Work that runs the target with no isolation available says so first, in fixed words. The
    binary's name is not part of this text: the card shows it in its own element
    (`card_basename`), so nothing from the target is read as part of ReTrace's sentence."""
    from . import execution

    text = _CONSEQUENCE.get(risk_class, _CONSEQUENCE["safe_read"])
    if execution.runs_target(risk_class) and execution.unisolated(risk_class):
        return UNISOLATED_CONSEQUENCE + " " + _CONSEQUENCE["dynamic_execution"]
    return text


#: Fixed wording, first on the approval card when the target would run without a VM.
UNISOLATED_CONSEQUENCE = ("The target runs unisolated on this machine: no VM, with your "
                          "privileges, beside your other files.")

_CARD_NAME_UNSAFE = re.compile(r"[^A-Za-z0-9._-]")
CARD_NAME_MAX = 40


def card_basename(path: str) -> str:
    """The binary's file name for the approval card's own element: the last path component,
    ASCII letters, digits, `.`, `-` and `_` only, at most CARD_NAME_MAX characters (W2-16 F5).
    Every other character (a space, a look-alike letter, a format or control character) becomes
    `_`, so the operator sees that the name was changed rather than a plausible clean name
    (R5). A file name is chosen by whoever supplied the binary; it is shown, never woven into a
    sentence."""
    base = re.split(r"[\\/]", str(path or ""))[-1]
    return _CARD_NAME_UNSAFE.sub("_", base)[:CARD_NAME_MAX]


def risk_level(risk_class: str) -> str:
    """Coarse HIGH/MEDIUM/LOW band for the approval card, derived from the risk class."""
    return _RISK_LEVEL.get(risk_class, "LOW")
