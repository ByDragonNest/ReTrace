"""Egress control for model requests: profiles, classification, redaction, ledger (slice P2-S4).

**The defect (threat T-10).** Whether a customer's decompiled code went to a cloud provider was
decided by one setting — `llm_provider` — and nothing else. There was no classification of what
was about to be sent, no redaction on the outbound path (`redact.py` existed and was used for
*displaying* settings), no egress allow-list, and no record of what had been sent, to whom, or
why. An operator could not answer "did any of this customer's binary reach Anthropic", which for
a product handling material under NDA is the question.

Four operating profiles (prompt §9.1), each a statement about what may leave the machine:

* `offline_deterministic` — no model is called at all. The deterministic analyzers, the Evidence
  Graph and the report still work.
* `local_only` — a model is called, but only one running on this host (loopback) or on a lab
  host the operator declared in `local_model_hosts`. Nothing reaches an undeclared endpoint.
* `hybrid` — raw artifact bytes, decompilation, disassembly and strings dumps stay local; only
  metadata (imports, function names, addresses, cross-references) and findings, redacted, may
  reach a frontier provider. A cloud model under `hybrid` does not read code: the tools that
  return it are not offered to it (`withheld_tool`), a tool result is judged by its producer as
  well as its content (`classify_result`), and one request carries at most `TARGET_TOTAL_CHARS`
  of target-derived text.
* `frontier` — cloud use allowed, still classified, still redacted, still recorded.

**Enforcement is at the point of no return**, inside each provider, not at the call sites.
A check at the caller is a check a new caller forgets. Both providers pass every request through
`guard`; whether a request leaves is decided by its ENDPOINT (`classify_endpoint`), not by the
provider's name, so a "local" model on another machine is egress like a cloud one (W1-11).

The ledger is the part that makes the rest checkable: every model request is recorded with what
class of data it carried, to which provider, model and destination (`destination`, `remote`,
`off_host`, `declared_local`), for what purpose, how many characters were sent (`sent_chars`) and
how many redactions were made on exactly what was sent (`redactions`). Reads served to an
external agent harness by `servers/retrace_mcp.py` are recorded too (provider `external_harness`). It records *that* data was sent and its shape — never the payload, because a ledger
you have to redact before showing it is not evidence of anything.
"""
from __future__ import annotations

import contextvars as _contextvars
import logging
import math
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

log = logging.getLogger("reforge.model_gateway")


class Profile(str, Enum):
    OFFLINE_DETERMINISTIC = "offline_deterministic"
    LOCAL_ONLY = "local_only"
    HYBRID = "hybrid"
    FRONTIER = "frontier"


class DataClass(str, Enum):
    """What kind of customer-derived material a payload carries. Ordered by sensitivity."""
    METADATA = "metadata"                  # hashes, counts, tool names, findings titles
    FINDINGS = "findings"                  # finding text, evidence summaries
    DERIVED_ANALYSIS = "derived_analysis"  # strings, imports, disassembly, decompiled code
    ARTIFACT_BYTES = "artifact_bytes"      # the sample itself, or a large verbatim extract


_SENSITIVITY = [DataClass.METADATA, DataClass.FINDINGS,
                DataClass.DERIVED_ANALYSIS, DataClass.ARTIFACT_BYTES]

#: What each profile permits to leave the host. A profile absent from this map sends nothing.
_ALLOWED_REMOTE: dict[Profile, list[DataClass]] = {
    Profile.OFFLINE_DETERMINISTIC: [],
    Profile.LOCAL_ONLY: [],
    # Hybrid is the shared-install default: context and conclusions may go, the customer's code
    # and the sample itself may not. This is the line prompt §9.1 draws.
    Profile.HYBRID: [DataClass.METADATA, DataClass.FINDINGS],
    Profile.FRONTIER: [DataClass.METADATA, DataClass.FINDINGS,
                       DataClass.DERIVED_ANALYSIS, DataClass.ARTIFACT_BYTES],
}


class EgressDenied(PermissionError):
    """The active profile forbids sending this class of data to this provider."""

    def __init__(self, profile: Profile, data_class: DataClass, provider: str, reason: str = ""):
        super().__init__(
            f"profile '{profile.value}' does not permit {data_class.value} to reach "
            f"provider '{provider}'" + (f": {reason}" if reason else ""))
        self.profile = profile
        self.data_class = data_class
        self.provider = provider


# --------------------------------------------------------------------------- classification
# Markers of decompiled/disassembled output and raw extraction. Deliberately coarse: this decides
# whether to REFUSE, so it is tuned to catch code rather than to avoid false alarms. A payload
# wrongly classified as code is refused under `hybrid`, which is a visible, correctable error; the
# opposite is a silent leak.
_CODE_MARKERS = (
    re.compile(r"\b(undefined[0-9]|FUN_[0-9a-f]{4,}|LAB_[0-9a-f]{4,}|DAT_[0-9a-f]{4,})\b"),
    re.compile(r"^\s*(?:0x)?[0-9a-f]{6,}\s*[:|]\s+[0-9a-f]{2}\s", re.MULTILINE),  # disassembly
    re.compile(r"\b(?:push|mov|lea|call|jmp|retn?)\s+(?:e|r)?[a-z]{2}\b", re.IGNORECASE),
    re.compile(r"__(?:cdecl|stdcall|fastcall|thiscall)\b"),
    re.compile(r"\bdecompil", re.IGNORECASE),
)
_HEXDUMP = re.compile(r"(?:[0-9a-fA-F]{2}[ \-]){16,}")
#: An encoded blob: a long run of base64 or of hex digits, or a run of `\x..` escapes. Longer
#: than any hash or key ReTrace writes itself (a SHA-512 is 128 hex digits), so a finding that
#: cites a file's SHA-256 is not bytes; a dump the model re-encoded to slip a hex-dump rule is.
_ENCODED_BLOB = re.compile(r"[A-Za-z0-9+/]{160,}={0,2}|(?:\\x[0-9a-fA-F]{2}){32,}")


def _encoded_blob(text: str) -> bool:
    """A run `_ENCODED_BLOB` finds that is an encoding, not one character repeated: base64 mixes
    upper case, lower case and digits; hex mixes digits and letters; `\\x..` escapes are one."""
    for m in _ENCODED_BLOB.finditer(text or ""):
        run = m.group()
        if run.startswith("\\x"):
            return True
        if all(c in "0123456789abcdefABCDEF" for c in run):
            if any(c.isdigit() for c in run) and any(c.isalpha() for c in run):
                return True
            continue
        if (any(c.isupper() for c in run) and any(c.islower() for c in run)
                and any(c.isdigit() for c in run)):
            return True
    return False
#: A braced block with a declaration or a statement inside it - the shape of decompiled C, which
#: prose about a finding does not have.
_C_BLOCK = re.compile(r"\{[^{}]*;[^{}]*\}", re.DOTALL)

#: Above this, a verbatim block is treated as an extract of the artifact rather than context.
BULK_EXTRACT_CHARS = 8000


def classify(text: str, *, declared: DataClass | None = None,
             by_size: bool = True) -> DataClass:
    """Classify an outbound payload. `declared` wins - a caller that knows is more reliable.

    A *single* code marker is not enough. A finding legitimately cites the function it was found
    in ("RC4 used in FUN_00401000"), and treating that as decompiled code would refuse almost
    every finding under `hybrid` - which is the profile being useless rather than strict. Two
    independent markers, or a code marker alongside C-like block structure, is the line.

    `by_size=False` drops only the length rule: for output whose shape is known to be a list of
    findings or metadata, a long list is not an extract of the artifact. The content rules (hex
    dump, code markers) still apply, so a declared shape cannot carry code past `hybrid`.
    """
    if declared is not None:
        return declared
    if not text:
        return DataClass.METADATA
    if _HEXDUMP.search(text) or (by_size and len(text) > BULK_EXTRACT_CHARS):
        return DataClass.ARTIFACT_BYTES

    hits = sum(1 for marker in _CODE_MARKERS if marker.search(text))
    looks_like_a_block = bool(_C_BLOCK.search(text))
    if hits >= 2 or (hits >= 1 and looks_like_a_block):
        return DataClass.DERIVED_ANALYSIS
    return DataClass.FINDINGS


# --------------------------------------------------------------------------- one part at a time
# A model request is a conversation, not one text. It used to be classified as one string: the
# system prompt, every message and every tool result joined. The cloud system prompt alone is about
# 12,000 characters, past BULK_EXTRACT_CHARS, so under `hybrid` (which `team` forces) every agent
# turn to a cloud model was refused as ARTIFACT_BYTES. The rules now apply to each part of the
# request, the request is as sensitive as its most sensitive part, and the target-derived parts
# together have a ceiling of their own (`TARGET_TOTAL_CHARS`):
#
#   PART_TARGET    carries target-derived content: a tool result, or a block ReTrace framed as
#                  untrusted data (`agent.frame_untrusted`) wherever it sits. Judged first by
#                  PROVENANCE (`tool_output_class`: a decompiler, a disassembler, a strings dump,
#                  a memory or artifact read is code or bytes whatever its text looks like), then
#                  by the stricter of both content rule sets (`classify_target`).
#   PART_LISTING   ReTrace's own findings_review / project_status result: findings and metadata by
#                  construction, judged by content without the size rule.
#   PART_AUTHORED  written by the analyst or the model (messages, replies, the string values of
#                  call arguments), frames taken out (each frame is a PART_TARGET). No size rule;
#                  the shape rules and the code-name rules (`classify_authored`). The system
#                  prompt is authored text too: `test_every_shipped_prompt_passes_as_authored_text`
#                  keeps it passing.
#
# `hybrid` lets a cloud model see metadata (imports, function names, addresses, findings), not
# code: under it, a cloud model cannot read a decompilation, a disassembly or a strings dump.
PART_TARGET = "target"
PART_LISTING = "listing"
PART_AUTHORED = "authored"

#: Characters of target-derived content (every PART_TARGET together) one request may carry
#: before it counts as an extract of the artifact. Three bulk extracts' worth: enough for the
#: newest few tool results at their usual 6,000-character cap plus the static summary and the
#: working memory, not enough to rebuild a function from a run of small pages. The agent keeps
#: its view below it when the profile withholds code from its provider (`llm_context.shape`,
#: `Budget.target_chars`).
TARGET_TOTAL_CHARS = 3 * BULK_EXTRACT_CHARS

#: Lines of an instruction listing without addresses ("mov eax, [ebp+8]"): three or more in one
#: part are a listing, not a sentence about one instruction. The first operand must be a
#: register, a memory operand or a size prefix, so prose lines that start with "and", "test" or
#: "call" are not instructions.
_ADDR_PREFIX = r"(?:(?:0x)?[0-9a-f]{6,16}\s*[:|]?\s+)?"
_ASM_LINE = re.compile(
    r"^\s*" + _ADDR_PREFIX + r"(?:push|pop|mov[a-z]*|lea|call|jmp|j[a-z]{1,3}|xor|add|sub|cmp|"
    r"test|and|or|shl|shr|sar|imul|idiv|inc|dec)\s+(?:(?:byte|word|dword|qword)\s+ptr\b|\[|"
    r"(?:[re]?(?:ax|bx|cx|dx|si|di|sp|bp|ip)|r(?:[89]|1[0-5])[dwb]?|[abcd][lh])\b)",
    re.IGNORECASE | re.MULTILINE)
#: A listing line with its address and a mnemonic, in any case: "00401000: PUSH EBP" (Ghidra),
#: "0x401000: ret". Three or more are a listing.
_ADDR_INSN_LINE = re.compile(
    r"^\s*(?:0x)?[0-9a-f]{6,16}\s*:\s*(?:push|pop|mov[a-z]*|lea|call|jmp|j[a-z]{1,3}|ret[nf]?|"
    r"xor|add|sub|cmp|test|and|or|not|neg|sh[lr]|sa[lr]|ro[lr]|i?mul|i?div|inc|dec|nop|int3?|"
    r"leave|enter|cdqe?|cwde|set[a-z]{1,3}|cmov[a-z]{1,3}|stos[bwdq]?|movs[bwdq]?|rep[a-z]*|"
    r"ldr[a-z]*|str[a-z]*|bl|bx|blx|b|cbn?z|stp|ldp|adrp?|beq|bne)\b",
    re.IGNORECASE | re.MULTILINE)
#: A C statement on a line of its own: an assignment, a call, a return or a declaration, ending
#: with ';'. Four or more are code, braces or not (a decompilation with its braces stripped).
_C_STMT_LINE = re.compile(
    r"^[ \t]*(?:[A-Za-z_][\w \t*\[\].>-]{0,80}[^=!<>]=[^=;\n][^;\n]{0,200}"
    r"|[A-Za-z_][\w.>-]*[ \t]*\([^;\n]{0,200}\)"
    r"|return\b[^;\n]{0,200}"
    r"|(?:(?:unsigned|signed|const|struct)[ \t]+)*[A-Za-z_]\w*[ \t]+\**[ \t]*[A-Za-z_]\w*"
    r"(?:[ \t]*\[[^\]\n]{0,20}\])?)[ \t]*;[ \t]*$", re.MULTILINE)
#: A braced block spanning lines with a statement in it: decompiled C, with or without names.
_C_CODE_BLOCK = re.compile(r"\{[^{}]*;[ \t]*\n[^{}]*\}", re.DOTALL)
#: The code markers that are names or instructions, for authored text: `_CODE_MARKERS` without
#: the word "decompile", and with an instruction only when its operand is a register ("call eax",
#: not "the call to strcpy", which every finding about a copy says).
_IDENTIFIER_MARKERS = (
    _CODE_MARKERS[0], _CODE_MARKERS[1],
    re.compile(r"\b(?:push|pop|mov|lea|call|jmp)\s+(?:[re]?(?:ax|bx|cx|dx|si|di|sp|bp)|"
               r"r(?:[89]|1[0-5]))\b", re.IGNORECASE),
    _CODE_MARKERS[3],
)
_DISASM_LISTING = _CODE_MARKERS[1]
#: A frame's source label or a tool name that says what produced the text: the label counts as a
#: code marker ("from ghidra__decompile_function": `\b` does not match after `__`).
_CODE_SOURCE = re.compile(r"(?i)(?<![a-z])(?:decompil|disassembl|disasm)")


def _shape_class(text: str) -> DataClass:
    """The shape rules: a hex dump or an encoded blob; a disassembly listing (with or without
    addresses); C code."""
    if _HEXDUMP.search(text) or _encoded_blob(text):
        return DataClass.ARTIFACT_BYTES
    if (_DISASM_LISTING.search(text) or len(_ASM_LINE.findall(text)) >= 3
            or len(_ADDR_INSN_LINE.findall(text)) >= 3 or len(_C_STMT_LINE.findall(text)) >= 4):
        return DataClass.DERIVED_ANALYSIS
    if _C_BLOCK.search(text) and any(m.search(text) for m in _IDENTIFIER_MARKERS):
        return DataClass.DERIVED_ANALYSIS
    return DataClass.FINDINGS


def _stricter(*classes: DataClass) -> DataClass:
    return max(classes, key=_SENSITIVITY.index)


def classify_authored(text: str) -> DataClass:
    """Text the analyst or the model wrote (PART_AUTHORED): the shape rules (`_shape_class`),
    and `classify(by_size=False)`'s code-marker rules on `_IDENTIFIER_MARKERS`: without the word
    "decompile" (a cloud model writes "I'll decompile FUN_00401000 next" every few steps) and
    with an instruction only when it has a register operand ("the call to strcpy in
    FUN_00401000" is a finding, not code). Counting words about code as code would end every
    such turn. Two names or instructions, or one inside a C-like block, is code."""
    if not text:
        return DataClass.METADATA
    hits = sum(1 for m in _IDENTIFIER_MARKERS if m.search(text))
    by_names = (DataClass.DERIVED_ANALYSIS if hits >= 2 or (hits and _C_BLOCK.search(text))
                else DataClass.FINDINGS)
    return _stricter(_shape_class(text), by_names)


def classify_target(text: str, *, by_size: bool = True) -> DataClass:
    """Target-derived text: the stricter of `classify` and `classify_authored`, a multi-line
    braced block with a statement is code whatever its names, and a frame label or tool name
    that names a decompiler or disassembler counts as a code marker."""
    if not text:
        return DataClass.METADATA
    cls = _stricter(classify(text, by_size=by_size), classify_authored(text))
    if _C_CODE_BLOCK.search(text):
        cls = _stricter(cls, DataClass.DERIVED_ANALYSIS)
    if _CODE_SOURCE.search(text):
        hits = sum(1 for m in _IDENTIFIER_MARKERS if m.search(text))
        if hits or _C_BLOCK.search(text):
            cls = _stricter(cls, DataClass.DERIVED_ANALYSIS)
    return cls


# What a tool's output IS, by its base name (any server: a name below is code or bytes wherever
# it comes from, which only ever makes a result stricter). The manifests declare risk classes, not
# output kinds, so this list is maintained here; `test_every_manifest_tool_has_a_known_output`
# fails when a manifest adds a tool nobody has placed. A tool in no list is judged by its content
# (`classify_target`), strictly.
CODE_OUTPUT_TOOLS = frozenset({
    # decompiled code and disassembly
    "decompile_callers", "decompile_function", "decompile_function_by_address",
    "disassemble_function", "disasmgetinstructionrange", "breakandinspect",
    "breakatapiandinspect", "execcommand",
    # strings dumps
    "list_strings", "string_uses",
})
BYTES_OUTPUT_TOOLS = frozenset({
    "memoryread", "read_memory", "read_artifact", "patternfindmem",
})
#: Tools whose output is metadata or findings, not code: judged by content like any other, listed
#: so the manifest check knows they were looked at.
METADATA_OUTPUT_TOOLS = frozenset({
    "attack_surface_summary", "find_sink_imports", "input_vectors", "list_exports",
    "binary_diff", "add_finding", "attack_surface", "consult_methodology", "exploitability",
    "findings_review", "list_artifacts", "parse_artifact", "project_status", "record_dataflow",
    "review_leads", "search_tools", "settle_callsite", "vuln_checklist", "wait_for_reload",
    "propose_runtime_plan", "stage_input_file",
    "workflow_status",
    "crypto_secrets_scan", "decode_ioctl_code", "device_access_check", "driver_attack_surface",
    "driver_imports_audit", "find_device_names", "find_installed_drivers", "list_ioctls",
    "frida_list_processes", "list_sink_presets", "trace_custom_apis", "trace_sinks",
    "check_fuzzing_setup", "corpus_minimize", "corpus_stats", "dedup_crashes", "triage_crash",
    "find_dangerous_imports", "get_current_address", "get_current_function",
    "get_function_by_address", "get_function_xrefs", "get_xrefs_from", "get_xrefs_to",
    "list_classes", "list_data_items", "list_functions", "list_imports", "list_methods",
    "list_namespaces", "list_segments", "rename_data", "rename_function",
    "rename_function_by_address", "rename_variable", "search_functions_by_name",
    "set_decompiler_comment", "set_disassembly_comment", "set_function_prototype",
    "set_local_variable_type", "get_function_calls", "get_program_info", "hardening_audit",
    "procmon_behavior_summary", "procmon_dll_hijack_candidates", "procmon_export_graph_events",
    "procmon_insecure_file_usage", "procmon_load_artifact", "procmon_load_xml",
    "procmon_query_events", "procmon_summary", "procmon_toctou_candidates", "procmon_va_summary",
    "build_cfg", "clear_cache", "find_input_to_sink_flow", "function_callers",
    "paths_to_address", "paths_to_sink", "reachable_sinks", "check_sbom_setup", "cve_lookup",
    "detect_components", "generate_sbom", "scan_vulnerabilities", "transport_security_audit",
    "acl_audit", "dll_hijack_candidates", "full_deployment_audit", "install_dir_audit",
    "service_audit", "signature_check", "debugdeletebreakpoint", "debugpause", "debugrun",
    "debugsetbreakpoint", "debugstepin", "debugstepout", "debugstepover", "debugstop",
    "deletehardwarebreakpoint", "enumhandles", "enumtcpconnections", "getbranchdestination",
    "getbreakpointlist", "getcallstack", "getmemorymap", "getmodulelist", "getregisterdump",
    "getthreadlist", "memorybase", "memorygetprotect", "memorywrite", "miscparseexpression",
    "miscremotegetprocaddress", "querysymbols", "readcallarguments", "readstringsmart",
    "registerget", "registerset", "sethardwarebreakpoint", "stringgetat", "waitforbreak",
    "xrefget", "x64dbg_state", "x64dbg_wait_for_exit", "delegate",
    "setdebuggeecommandline", "disablebreakpoints",
    # the ReTrace MCP server's own tools (served to other clients, never to this agent)
    "retrace_add_finding", "retrace_assessment", "retrace_exploitability", "retrace_findings",
    "retrace_graph_gaps", "retrace_list_evidence", "retrace_methodology", "retrace_projects",
    "retrace_record_dataflow", "retrace_record_evidence", "retrace_source_to_sink",
    "retrace_validate_findings", "retrace_set_phase", "retrace_workflow",
})
#: Tools whose output is authored text, never the target's: ReTrace's own checklists and the
#: analyst's library skills (`agent._handle_vuln_checklist`, batch 26). The text is built from
#: the shipped checklist files and the skill the analyst saved, never from a tool's output or the
#: model's argument, so a request carrying it is judged by the rules for written text
#: (`classify_authored`, as the system prompt is): a skill with decompiled code pasted in is
#: still code by its shape, and a cloud model under `hybrid` is refused it.
AUTHORED_OUTPUT_TOOLS = frozenset({"vuln_checklist"})
#: Tools whose output a model wrote: a team role's report to its lead (`team.run_role`). Framed as
#: untrusted (the role read the target's output) and counted as target content, but judged by
#: the rules for written text, like a reply: "I decompiled FUN_00401000; the call to strcpy is
#: unbounded" is the report a lead plans from, not code. Code in it is refused by its shape.
MODEL_WRITTEN_TOOLS = frozenset({"delegate"})
#: Tools whose output is a page of another tool's stored output: their provenance is the frame
#: label inside the result (the tool that produced it), not their own name.
REREAD_TOOLS = frozenset({"read_evidence"})
_FRAME_LABEL = re.compile(r"\[UNTRUSTED DATA [0-9a-f]{16} from ([^\]\s]+)")


def tool_output_class(name: str) -> DataClass | None:
    """The class a tool's result has by provenance, or None when only its content can say."""
    base = str(name or "").rsplit("__", 1)[-1].strip().lower()
    if base in BYTES_OUTPUT_TOOLS:
        return DataClass.ARTIFACT_BYTES
    if base in CODE_OUTPUT_TOOLS:
        return DataClass.DERIVED_ANALYSIS
    return None


def provenance_class(text: str, tool: str = "") -> DataClass | None:
    """The strictest class the producers of `text` give it: `tool` (the call's name) and every
    frame label in it (`read_evidence` frames a page under the tool that made the record). None
    when no producer is a known code or bytes source."""
    found = [c for c in [tool_output_class(tool)]
             + [tool_output_class(n) for n in _FRAME_LABEL.findall(str(text or ""))]
             if c is not None]
    return _stricter(*found) if found else None


#: ReTrace's own answer to a call of a tool that was not offered (`llm.unoffered_refusal`): the
#: tool never ran, so its name says nothing about the text. Fixed sentences around the name the
#: model wrote; matched whole, so no tool output can pass for it.
_NOT_RUN = re.compile(r"\ARefused: (?:'[A-Za-z0-9_.:-]{1,128}'|the tool named in this call) was "
                      r"not in the tool list offered for this step, so it was not executed\. "
                      r"[A-Za-z ,:_-]{1,200}\.\Z")


def classify_result(name: str, text: str) -> DataClass:
    """Target content: the stricter of its provenance (`provenance_class`) and its content
    (`classify_target`; a model-written report, `MODEL_WRITTEN_TOOLS`, by `classify_authored`
    and the C block rule). ReTrace's refusal of a tool that was not offered (`_NOT_RUN`) is
    authored text: a cloud model that names the decompiler is refused, and the refusal does not
    end its turn."""
    if _NOT_RUN.match(str(text or "")):
        return classify_authored(str(text))
    if str(name or "").rsplit("__", 1)[-1].strip().lower() in MODEL_WRITTEN_TOOLS:
        cls = classify_authored(text)
        if _C_CODE_BLOCK.search(text):
            cls = _stricter(cls, DataClass.DERIVED_ANALYSIS)
    else:
        cls = classify_target(text)
    by_source = provenance_class(text, name)
    return _stricter(cls, by_source) if by_source is not None else cls


def client_is_remote(llm, provider: str, cfg) -> bool:
    """Whether a call through `llm` (for `provider`) is egress for the profile: a cloud provider
    by name (the client's or the caller's), or an endpoint that is neither loopback nor declared
    (`call_endpoint`: a `local` model on an undeclared host). Never less strict than the name
    alone. An endpoint every request is refused at (`Endpoint.refusal`: no host, clear text to
    an undeclared host) sends nothing, so it withholds nothing more."""
    if not provider and llm is None:
        return False
    if is_remote(provider) or is_remote(_client_provider(llm, provider)):
        return True
    try:
        ep = call_endpoint(llm, provider, cfg)
    except Exception:                        # noqa: BLE001 - unknown is remote
        return True
    return bool(ep.remote and not ep.refusal)


def withholds(cfg, provider: str, data_class: DataClass, llm=None) -> bool:
    """Whether the active profile keeps `data_class` from a call through `llm` for `provider`:
    remote by name or by endpoint (`client_is_remote`), and the class not permitted."""
    return (client_is_remote(llm, provider, cfg)
            and data_class not in _ALLOWED_REMOTE.get(active_profile(cfg), []))


def withheld_tool(cfg, provider: str, name: str, llm=None) -> bool:
    """Whether a tool's output could never be sent through `llm` (for `provider`) under the
    active profile: such a tool is not offered (`agent.build_tools`), because one result of it
    in the history would refuse every later request of the turn. Decided by the client's
    endpoint (ADR 0009 item 4), so a `local:` model on an undeclared host loses the code tools
    up front instead of failing at the guard on every step."""
    cls = tool_output_class(name)
    return cls is not None and withholds(cfg, provider, cls, llm)


# --------------------------------------------------------------------------- a role's report
# A team role may read code (a local model under `hybrid`) and its lead may not (a cloud model).
# The role's report enters the lead's history as the `delegate` result; with code in it, it would
# refuse that request and every later one of the lead's turn. So the report is shaped for its
# lead (ADR 0009 item 5): code-shaped lines are elided, evidence ids, titles and statuses stay,
# and the elision is recorded in the ledger. The stored report (`session.role_reports`) keeps the
# whole text for the analyst.
ELIDED_NOTE = "[code elided for a cloud {audience}: see evidence ids {ids}]"
ELIDED_NO_IDS = ("[code elided for a cloud {audience}: the text cites no evidence id; the "
                 "analyst has the whole text]")
ELIDED_WHOLE = ("[text elided for a cloud {audience}: it could not be separated from the code "
                "it quotes. Evidence ids it cites: {ids}. Read findings and statuses with "
                "project_status; the analyst has the whole text]")
_EVIDENCE_REF = re.compile(r"\bE-[0-9]{1,8}\b")
_FENCE_LINE = re.compile(r"^\s*(?:```|~~~)")


def _code_line(line: str) -> bool:
    """A line that is code by its shape: an instruction, an address listing line, a C
    statement, a hex dump, or an instruction or calling convention by name. A line that only
    names a function (a finding's title: "strcpy in FUN_00401000") is not."""
    return bool(_ASM_LINE.match(line) or _ADDR_INSN_LINE.match(line)
                or _C_STMT_LINE.match(line) or _HEXDUMP.search(line)
                or _encoded_blob(line)
                or any(m.search(line) for m in _IDENTIFIER_MARKERS[1:]))


def _span_lines(text: str, lines: list[str], pattern: re.Pattern) -> set[int]:
    """Indexes of the lines a match of `pattern` in `text` touches."""
    starts, pos = [], 0
    for line in lines:
        starts.append(pos)
        pos += len(line) + 1
    out: set[int] = set()
    for m in pattern.finditer(text):
        for i, st in enumerate(starts):
            end = st + len(lines[i])
            if st <= m.end() and end >= m.start():
                out.add(i)
    return out


def _elide(lines: list[str], marked: set[int], all_ids: list[str], audience: str) -> str:
    out: list[str] = []
    run: list[str] = []

    def flush():
        if not run:
            return
        ids = list(dict.fromkeys(_EVIDENCE_REF.findall("\n".join(run)))) or all_ids
        out.append(ELIDED_NOTE.format(audience=audience, ids=", ".join(ids[:12])) if ids
                   else ELIDED_NO_IDS.format(audience=audience))
        run.clear()

    for i, line in enumerate(lines):
        if i in marked:
            run.append(line)
            continue
        flush()
        out.append(line)
    flush()
    return "\n".join(out)


def _shaped_candidates(text: str, audience: str):
    """Ever stricter versions of `text` for a cloud lead, with the lines each elides."""
    lines = text.split("\n")
    all_ids = list(dict.fromkeys(_EVIDENCE_REF.findall(text)))
    marked: set[int] = set()
    fenced = False
    for i, line in enumerate(lines):
        if _FENCE_LINE.match(line):
            marked.add(i)
            fenced = not fenced
            continue
        if fenced or _code_line(line):
            marked.add(i)
    marked |= _span_lines(text, lines, _C_CODE_BLOCK)
    yield _elide(lines, marked, all_ids, audience), len(marked)
    marked |= _span_lines(text, lines, _C_BLOCK)
    yield _elide(lines, marked, all_ids, audience), len(marked)
    # Lines naming code identifiers too (titles may go; the evidence ids stay).
    marked |= {i for i, line in enumerate(lines) if _IDENTIFIER_MARKERS[0].search(line)
               and not _EVIDENCE_REF.search(line)}
    yield _elide(lines, marked, all_ids, audience), len(marked)
    yield ELIDED_WHOLE.format(audience=audience, ids=", ".join(all_ids[:24]) or "none"), len(lines)


def _classify_as(kind: str, text: str) -> DataClass:
    """How the reader's request will judge `text`: a role's report is the `delegate` result
    (`classify_result`); a brief is an authored message with its frames as target content; a
    listing (`project_status`, `findings_review`) is judged by content without the size rule
    (`classify_part` for `PART_LISTING`)."""
    if kind == "brief":
        return classify_parts(authored_parts(text, "brief"))[0]
    if kind == "listing":
        return classify_target(text, by_size=False)
    return classify_result("delegate", text)


def shape_for_lead(text: str, *, llm, provider: str, model: str, cfg, role: str = "",
                   project_id: str = "", wrap=None, kind: str = "report",
                   read: DataClass | None = None) -> tuple[str, dict[str, Any] | None]:
    """A role's report as its lead may receive it (`kind="report"`), a lead's brief as a role
    may receive it (`kind="brief"`), or one of ReTrace's listings as its reader may receive it
    (`kind="listing"`): (`wrap(text)` or its shaped version, what was done or None). `llm`,
    `provider` and `model` are the READER's client.

    Nothing changes when the reader's client is on own compute (`client_is_remote`) or the
    profile lets it read code. `read` is the strictest class of what the text's author read
    (`provenance_class` of the role's tool results): when the reader may not receive that
    class, the reader gets only the digest (`ELIDED_WHOLE`: the evidence ids it cites), since a
    model that read a decompilation can paraphrase it past any shape rule. Otherwise, when the
    text wrapped as the reader receives it (`wrap`: head line and frame) classifies at a class
    the profile permits, it goes as it is; if not, code-shaped lines are elided, stricter each
    time until the wrapped text passes. Each shaping is recorded in the ledger
    (`SHAPED_ACTION`): the role, the class before, the lines elided, sizes; never the text."""
    wrap = wrap or (lambda t: t)
    whole = wrap(text)
    if not withholds(cfg, provider, DataClass.DERIVED_ANALYSIS, llm):
        return whole, None
    permitted = _ALLOWED_REMOTE.get(active_profile(cfg), [])
    before = _classify_as(kind, whole)
    by_provenance = read is not None and read not in permitted
    if before in permitted and not by_provenance:
        return whole, None
    audience = "role" if kind == "brief" else "reader" if kind == "listing" else "lead"
    whole_head = ELIDED_WHOLE.format(audience=audience, ids="").split(":")[0]
    final, elided, after, whole_cut = whole, 0, before, False
    candidates = list(_shaped_candidates(str(text or ""), audience))
    if by_provenance:
        candidates = candidates[-1:]
    for candidate, n in candidates:
        final, elided = wrap(candidate), n
        after = _classify_as(kind, final)
        whole_cut = candidate.startswith(whole_head)
        if after in permitted:
            break
    if after not in permitted:
        # Not even the digest passes (a head the caller wrote): nothing of the text goes.
        final = wrap(ELIDED_NO_IDS.format(audience=audience))
        after, whole_cut = _classify_as(kind, final), True
    info = {"kind": kind, "role": role, "class_before": before.value,
            "class_after": after.value,
            "elided_lines": elided, "whole": whole_cut, "chars_before": len(whole),
            "chars_after": len(final),
            **({"provenance": read.value} if by_provenance else {})}
    try:
        ep = call_endpoint(llm, provider, cfg)
    except Exception:  # noqa: BLE001
        ep = Endpoint(str(provider or "?"), remote=True)
    reason = (f"code-shaped lines of the brief to the {role or 'role'} role elided for a "
              "model that may not read code" if kind == "brief" else
              f"code-shaped lines of {role or 'a listing'} elided for a model that may not read "
              "code" if kind == "listing" else
              f"code-shaped lines of the {role or 'role'} role's report elided for a lead that "
              "may not read code")
    if by_provenance:
        reason = (f"the {role or 'role'} role read {read.value}, which this model may not "
                  "receive: only the evidence ids it cites were passed on")
    decision = EgressDecision(
        after in permitted, active_profile(cfg), after, provider, model,
        {"brief": "role_brief", "listing": "listing"}.get(kind, "role_report"),
        payload_chars=len(whole),
        reason=reason,
        extra={**ep.as_ledger(), "shaped": kind, "role": role, "class_before": before.value,
               "elided_lines": elided, "whole": whole_cut, "sent_chars": len(final),
               "redactions": 0,
               **({"provenance": read.value} if by_provenance else {}),
               **({"profile_source": "project"} if profile_source() == "project" else {})})
    record_shaped(decision, project_id=project_id)
    return final, info


# The opening and closing markers `agent.frame_untrusted` writes. The nonce is per frame and the
# framed text cannot contain a marker (`agent.defuse_markers`), so a frame ends where its own
# closing marker is. A frame with no closing marker runs to the end of the text: what follows an
# opening marker is never taken for authored text. A frame keeps its opening marker: its source
# label is part of what it is judged on.
_FRAME_OPEN = re.compile(r"\[UNTRUSTED DATA ([0-9a-f]{16}) from [^\]\n]*\]")


def split_frames(text: str) -> tuple[str, list[str]]:
    """(the text outside every untrusted-data frame, [each frame with its opening marker])."""
    text = str(text or "")
    outside: list[str] = []
    framed: list[str] = []
    pos = 0
    while True:
        m = _FRAME_OPEN.search(text, pos)
        if m is None:
            outside.append(text[pos:])
            break
        outside.append(text[pos:m.start()])
        end_marker = f"[END UNTRUSTED DATA {m.group(1)}]"
        end = text.find(end_marker, m.end())
        if end < 0:
            framed.append(text[m.start():])
            break
        framed.append(text[m.start():end])
        pos = end + len(end_marker)
    return "".join(outside), framed


def framed_chars(text: str) -> int:
    """Characters of `text` inside untrusted-data frames (what counts as target content)."""
    return sum(len(f) for f in split_frames(text)[1])


@dataclass
class Part:
    """One part of a model request, for classification: what kind it is and its text."""
    kind: str
    text: str
    label: str = ""      # where it came from ("system", "tool_result", ...): for the ledger
    tool: str = ""       # for a tool result: the tool that produced it ("" when unknown)


def authored_parts(text: str, label: str, *, kind: str = PART_AUTHORED) -> list[Part]:
    """Authored or product text as parts: itself without its frames, and each frame as target
    content (judged by the target rules, which are the stricter: a frame opener a reply forged
    cannot weaken what follows it)."""
    outside, framed = split_frames(text)
    parts = [Part(kind, outside, label)]
    parts.extend(Part(PART_TARGET, f, label + ":framed") for f in framed)
    return parts


def classify_part(part: Part) -> DataClass:
    if part.kind == PART_AUTHORED:
        return classify_authored(part.text)
    if part.kind == PART_LISTING:
        return classify_target(part.text, by_size=False)
    return classify_result(part.tool, part.text)


def classify_parts(parts: list[Part]) -> tuple[DataClass, dict[str, Any]]:
    """The most sensitive class among `parts`, and what decided it (shape only: counts, kinds
    and sizes, never text). Target-derived parts together above `TARGET_TOTAL_CHARS` are an
    extract of the artifact. No parts at all is METADATA, like an empty payload."""
    worst, decided_by = DataClass.METADATA, None
    for part in parts or []:
        cls = classify_part(part)
        if _SENSITIVITY.index(cls) > _SENSITIVITY.index(worst):
            worst, decided_by = cls, (part.label or part.kind)
    target_total = sum(len(p.text or "") for p in parts or [] if p.kind == PART_TARGET)
    if target_total > TARGET_TOTAL_CHARS and worst is not DataClass.ARTIFACT_BYTES:
        worst, decided_by = DataClass.ARTIFACT_BYTES, "target_total"
    detail: dict[str, Any] = {"classified_parts": len(parts or []),
                              "largest_part_chars": max((len(p.text or "") for p in parts or []),
                                                        default=0),
                              "target_chars": target_total}
    if decided_by is not None:
        detail["decided_by"] = decided_by
    return worst, detail


#: The session whose requests are being decided (`session_scope`): its project's profile, when
#: the project overrides the install's (ADR 0009, D3), is the one the gateway enforces.
_SESSION: _contextvars.ContextVar = _contextvars.ContextVar("retrace_egress_session",
                                                            default=None)


def bind_session(session):
    """Decide this task's requests (and every task it starts) for `session`. Returns the token
    for `unbind_session`."""
    return _SESSION.set(session)


def unbind_session(token) -> None:
    try:
        _SESSION.reset(token)
    except (ValueError, LookupError):        # another context's token: leave it
        _SESSION.set(None)


class session_scope:
    """`with session_scope(session):` the requests made inside are decided under the profile in
    force for `session` (`active_profile`)."""

    def __init__(self, session):
        self._session = session
        self._token = None

    def __enter__(self):
        self._token = bind_session(self._session)
        return self

    def __exit__(self, *exc) -> bool:
        unbind_session(self._token)
        return False


def bound_session():
    """The session bound for this task (`session_scope`), or None."""
    return _SESSION.get()


class ScopeStandIn:
    """Stands for a session where there is none: only `model_settings` (what `role_models`
    reads), with the operating profile it sets, or None for the install's."""

    def __init__(self, profile: str | None = None):
        self.model_settings = ({"operating_profile": profile, "role_models": None,
                                "role_fallbacks": None} if profile else None)
        self.id = ""


#: Bound where a request is deliberately decided under the install's profile and carries no
#: project's data (ReTrace's own catalogue to the external harness).
INSTALL_SCOPE = ScopeStandIn(None)

#: Purposes decided with no session bound, as a matter of course: they carry nothing of a
#: project (a provider's price list, a server probe). Anything else that reaches `evaluate`
#: unbound, above metadata and off this machine, is refused (`UNBOUND_REASON`).
UNBOUND_PURPOSES = frozenset({"price_lookup", "server_probe"})
UNBOUND_REASON = ("no project is bound to this request, so the project's operating profile "
                  "cannot be checked; ReTrace refuses it rather than decide under the install's")


def strictest_profile(cfg, profiles) -> Profile:
    """The narrowest of the install's profile and `profiles` (values that cannot be read are
    `local_only`, as a stored override that cannot be read is)."""
    order = [Profile.OFFLINE_DETERMINISTIC, Profile.LOCAL_ONLY, Profile.HYBRID, Profile.FRONTIER]
    best = install_profile(cfg)
    for raw in profiles:
        if raw is None:
            continue
        try:
            p = Profile(str(raw))
        except ValueError:
            p = Profile.LOCAL_ONLY
        if order.index(p) < order.index(best):
            best = p
    return best


def profile_source() -> str:
    """"project" when the bound session's project sets the profile, else "install"."""
    session = _SESSION.get()
    if session is None:
        return "install"
    try:
        from . import role_models
        return "project" if role_models.project_profile(session) else "install"
    except Exception:  # noqa: BLE001
        return "install"


def active_profile(cfg) -> Profile:
    """The operating profile in force: the project's, when a session is bound (`session_scope`)
    and its project overrides the profile (ADR 0009, D3); else the install's configuration."""
    session = _SESSION.get()
    if session is not None:
        try:
            from . import role_models
            project = role_models.project_profile(session)
        except Exception:  # noqa: BLE001 - an unreadable override: the install's profile
            project = None
        if project:
            return Profile(project)
    return install_profile(cfg)


def profile_for(session, cfg) -> Profile:
    """The operating profile in force for `session` (its project's override, else the
    install's), whatever is bound now."""
    with session_scope(session):
        return active_profile(cfg)


def install_profile(cfg) -> Profile:
    """The install's operating profile, from configuration (`OPERATING_PROFILE`), whatever
    session is bound: what a project without an override runs under."""
    raw = str(getattr(cfg, "OPERATING_PROFILE", "") or "").strip().lower()
    try:
        return Profile(raw)
    except ValueError:
        return Profile.HYBRID            # unknown value: the stricter of the two usable defaults


def is_remote(provider: str) -> bool:
    """Whether a provider, by NAME, is a third-party service. A cloud provider always is.

    The `local` provider is not decided here: whether it is local depends on where its endpoint
    is (`classify_endpoint`), not on what it is called.
    """
    return str(provider or "").lower() in ("anthropic", "openai", "openrouter", "frontier",
                                           "external_harness")


# --------------------------------------------------------------------------- endpoints
# "Local" used to be whatever URL `local_base_url` held: an Ollama on a GPU box across the LAN, or
# a hosted OpenAI-compatible service, was a "local" provider, unclassified, unredacted and absent
# from the ledger, while `/api/egress` said nothing had left the host. Where a request goes is now
# decided by its endpoint:
#
#   loopback   127.0.0.0/8, ::1, `localhost`: nothing leaves the machine.
#   declared   a host the operator listed in `local_model_hosts` (an RE-lab GPU box): data leaves
#              this machine for a host the operator vouched for. It counts as local for the
#              profile, is redacted with the outbound profile (it crosses a network) and is
#              recorded as `declared_local`.
#   remote     anything else: egress, exactly like a cloud provider - classified, redacted,
#              recorded, refused under `local_only`.
#
# Host names are matched literally and never resolved for the classification. Loopback is a
# literal loopback address or `localhost`, nothing else: `*.localhost`, `localhost.localdomain`
# and `ip6-localhost` are names a resolver may map anywhere. `localhost` itself is checked again
# at send time (`attempt_hook`), where every address it resolves to must be loopback.
_LOOPBACK_NAMES = frozenset({"localhost"})


@dataclass
class Endpoint:
    """Where a model request goes, and what that makes it."""
    destination: str            # host[:port] as configured, never a path or credential
    scheme: str = ""
    loopback: bool = False      # stays on this machine
    declared: bool = False      # listed in local_model_hosts
    remote: bool = True         # egress for the profile (neither loopback nor declared)
    refusal: str = ""           # set when no profile may send here (cleartext to an undeclared host)

    @property
    def off_host(self) -> bool:
        """Whether the bytes leave this machine at all (declared hosts included)."""
        return not self.loopback

    def as_ledger(self) -> dict[str, Any]:
        return {"destination": self.destination, "scheme": self.scheme,
                "remote": self.remote, "off_host": self.off_host,
                "declared_local": self.declared}


def _host_matches(host: str, entry: str) -> bool:
    import ipaddress

    entry = str(entry or "").strip().lower().rstrip(".")
    if not entry:
        return False
    if host == entry:
        return True
    try:
        net = ipaddress.ip_network(entry, strict=False)
        return ipaddress.ip_address(host) in net
    except ValueError:
        return False


def is_loopback_host(host: str) -> bool:
    import ipaddress

    host = str(host or "").strip().lower().strip("[]").rstrip(".")
    if host in _LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def classify_endpoint(url: str, declared_hosts=None, *, provider: str = "local") -> Endpoint:
    """Classify a model endpoint URL. Pure: no DNS, no network.

    A named cloud provider is remote wherever its URL points (a loopback proxy in front of a
    cloud API still forwards the payload to the cloud).
    """
    from urllib.parse import urlsplit

    try:
        parts = urlsplit(str(url or ""))
        host = (parts.hostname or "").lower().rstrip(".")
        port = parts.port
        scheme = (parts.scheme or "").lower()
    except ValueError:
        host, port, scheme = "", None, ""
    destination = (f"[{host}]" if ":" in host else host) + (f":{port}" if port else "")
    if is_remote(provider):
        return Endpoint(destination or provider, scheme, loopback=False, declared=False,
                        remote=True)
    if not host:
        return Endpoint("(none)", scheme, remote=True,
                        refusal="the model endpoint has no host; set local_base_url")
    if is_loopback_host(host):
        return Endpoint(destination, scheme, loopback=True, declared=False, remote=False)
    declared = any(_host_matches(host, e) for e in (declared_hosts or []))
    if declared:
        return Endpoint(destination, scheme, loopback=False, declared=True, remote=False)
    refusal = ""
    if scheme != "https":
        refusal = (f"{scheme or 'a non-https'}:// to {destination} would send the payload in "
                   "clear text to a host that is not declared; use https, or add the host to "
                   "local_model_hosts if it is a lab machine you control")
    return Endpoint(destination, scheme, loopback=False, declared=False, remote=True,
                    refusal=refusal)


def configured_local_endpoint(cfg) -> Endpoint | None:
    """The local provider's endpoint from configuration, or None when `cfg` does not say."""
    url = getattr(cfg, "LOCAL_BASE_URL", None)
    if url is None:
        return None
    return classify_endpoint(url, getattr(cfg, "LOCAL_MODEL_HOSTS", None) or [])


def _client_provider(llm, provider: str) -> str:
    name = str(getattr(llm, "provider_name", "") or "")
    return name if name and name != "none" else str(provider or "")


def call_endpoint(llm, provider: str, cfg) -> Endpoint:
    """Where a call through the client `llm` actually goes, classified by the same rule as the
    egress gate (`classify_endpoint`). The client's own endpoint first (`LocalLLM._endpoint`, the
    URL it was built with), then its base URL, then the configured local endpoint."""
    name = _client_provider(llm, provider)
    if is_remote(name):
        base = str(getattr(getattr(llm, "_c", None), "base_url", "") or "")
        return classify_endpoint(base, provider=name)
    probe = getattr(llm, "_endpoint", None)
    if callable(probe):
        try:
            ep = probe()
            if isinstance(ep, Endpoint):
                return ep
        except Exception:                    # noqa: BLE001 - fall back to the configuration
            pass
    base = getattr(llm, "_base_url", None)
    if base is None:
        base = getattr(cfg, "LOCAL_BASE_URL", "")
    return classify_endpoint(str(base or ""), getattr(cfg, "LOCAL_MODEL_HOSTS", None) or [])


def is_own_compute(llm, provider: str, cfg) -> bool:
    """Whether a call through `llm` runs on the analyst's own compute, and so costs nothing per
    token: a `local` provider whose endpoint is loopback, or a host the operator declared in
    `local_model_hosts` (a lab machine they vouched for). Decided from the endpoint, never from
    the provider's name: a `local` provider pointed at a hosted service is a paid, unpriced call."""
    if _client_provider(llm, provider) != "local":
        return False
    try:
        ep = call_endpoint(llm, provider, cfg)
    except Exception:                        # noqa: BLE001 - unknown is not free
        return False
    return bool(ep.loopback or ep.declared)


# --------------------------------------------------------------------------- the decision
@dataclass
class EgressDecision:
    allowed: bool
    profile: Profile
    data_class: DataClass
    provider: str
    model: str
    purpose: str
    redacted_chars: int = 0
    payload_chars: int = 0
    reason: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    def as_ledger_entry(self) -> dict[str, Any]:
        """What goes in the ledger. Shape and provenance only - never the payload."""
        return {
            "allowed": self.allowed,
            "profile": self.profile.value,
            "data_class": self.data_class.value,
            "provider": self.provider,
            "model": self.model,
            "purpose": self.purpose,
            "payload_chars": self.payload_chars,
            "redacted_chars": self.redacted_chars,
            "reason": self.reason,
            **self.extra,
        }


def _endpoint_for(provider: str, cfg, endpoint: Endpoint | None) -> Endpoint:
    """The endpoint a decision is about. The `local` provider is classified by its configured
    URL whenever configuration names one, whoever the caller is; a caller-supplied endpoint wins."""
    if endpoint is not None:
        return endpoint
    if is_remote(provider):
        return Endpoint(str(provider or "?"), remote=True)
    configured = configured_local_endpoint(cfg) if str(provider).lower() == "local" else None
    if configured is not None:
        return configured
    # No URL to judge (a test double, an in-process provider): only the name is known.
    return Endpoint(str(provider or "?"), loopback=True, remote=False)


def evaluate(text: str, *, provider: str, model: str, purpose: str, cfg,
             declared: DataClass | None = None,
             endpoint: Endpoint | None = None,
             parts: list[Part] | None = None) -> EgressDecision:
    """Decide whether this payload may go to this endpoint under the active profile.

    `parts`, when given, is the payload split into its parts (`Part`): the class is then the most
    sensitive part's (`classify_parts`), each part judged by the rules for its kind. Without it,
    `text` is classified as one payload. `declared` wins over both. `text` is still the whole
    payload: its length is what the ledger records as `payload_chars`."""
    profile = active_profile(cfg)
    part_detail: dict[str, Any] = {}
    if declared is not None:
        data_class = declared
    elif parts is not None:
        data_class, part_detail = classify_parts(parts)
    else:
        data_class = classify(text)
    ep = _endpoint_for(provider, cfg, endpoint)

    # Recorded only when a project's override set the profile (D3), so the ledger says why
    # this request was judged under another profile than the install's.
    source = {"profile_source": "project"} if profile_source() == "project" else {}

    def decide(allowed: bool, reason: str) -> EgressDecision:
        return EgressDecision(allowed, profile, data_class, provider, model, purpose,
                              payload_chars=len(text or ""), reason=reason,
                              extra={**ep.as_ledger(), **part_detail, **source})

    # No model at all, wherever it runs: checked before anything about the endpoint.
    if profile is Profile.OFFLINE_DETERMINISTIC:
        return decide(False, "no model may be called in this profile")

    if ep.refusal:
        return decide(False, ep.refusal)

    # The backstop for a call site that forgot `session_scope`: a project's override may be
    # narrower than the install's profile, and nothing says which project this is. It fails
    # closed for anything above metadata that leaves the machine. A loopback request stays on
    # the host whatever the profile; a price lookup or a probe carries no project's data.
    if (_SESSION.get() is None and data_class is not DataClass.METADATA and not ep.loopback
            and purpose not in UNBOUND_PURPOSES):
        log.warning("egress refused: a %s request for %r reached the gateway with no project "
                    "bound", data_class.value, purpose)
        return decide(False, UNBOUND_REASON)

    if not ep.remote:
        if ep.loopback:
            return decide(True, "loopback endpoint; nothing leaves the host")
        return decide(True, f"declared local model host {ep.destination} (local_model_hosts)")

    permitted = _ALLOWED_REMOTE.get(profile, [])
    if data_class not in permitted:
        reason = (f"{data_class.value} may not leave the host under '{profile.value}'; "
                  f"permitted: {', '.join(c.value for c in permitted) or 'nothing'}")
        if not is_remote(provider):
            reason += (f". The local model endpoint {ep.destination} is not on this machine; "
                       "if it is a lab host you control, add it to local_model_hosts")
        return decide(False, reason)

    return decide(True, "permitted by profile")


def guard(text: str, *, provider: str, model: str, purpose: str, cfg,
          declared: DataClass | None = None,
          sent: str | None = None,
          endpoint: Endpoint | None = None,
          parts: list[Part] | None = None) -> tuple[str, EgressDecision]:
    """Evaluate, redact and record. Returns the text to actually send.

    Raises EgressDenied when the profile forbids it. Both outcomes are recorded: a refusal is as
    much a fact about this deployment as a send, and a ledger of only successes cannot answer
    "did we ever try".

    `sent` is the payload as the caller actually sends it, when the caller redacts it itself part
    by part (both providers do: `llm._apply_redaction`). The decision is still made on `text`,
    the payload before redaction, and the redactions are counted on `sent`, which is returned.
    Outbound redaction neutralises a plain mask already in its input, so the count is the masks
    this pass added.

    Redaction applies to every request that leaves this machine (`Endpoint.off_host`), a
    declared lab host included; a loopback request is sent as it is.

    `parts`: the payload before redaction, part by part (`evaluate`). Both providers pass it for
    every model request, so a request is judged one part at a time and never as one block.
    """
    decision = evaluate(text, provider=provider, model=model, purpose=purpose, cfg=cfg,
                        declared=declared, endpoint=endpoint, parts=parts)

    outbound = text or ""
    if decision.allowed and decision.extra.get("off_host"):
        from . import redact as _redact

        outbound = sent if sent is not None else _redact.redact(outbound)
        # Count the redactions, not a character delta: the mask has its own length, so a delta is
        # neither the number of secrets removed nor their size, and would read as both.
        decision.extra["redactions"] = outbound.count(_redact._MASK)
        decision.redacted_chars = len(text or "") - len(outbound)
    else:
        decision.extra["redactions"] = 0
    decision.extra["sent_chars"] = len(outbound) if decision.allowed else 0

    record(decision)
    if not decision.allowed:
        _SEND.set(None)
        raise EgressDenied(decision.profile, decision.data_class, provider, decision.reason)
    _SEND.set({"decision": decision, "attempts": 0})
    return outbound, decision


# --------------------------------------------------------------------------- at send time
# `guard` decides on the endpoint as configured. Two things can still move the bytes elsewhere:
# the HTTP client (an environment or system proxy, a redirect) and the resolver (`localhost`).
# Both providers build their HTTP client without redirects (and the local one without proxies),
# and install `attempt_hook`, which runs for every request the SDK sends - retries included -
# before a byte goes out.
#
# It refuses a request that no `guard` decided in this task, a request whose host is not the
# decided destination, and a loopback decision whose name resolves to anything but loopback. It
# records every attempt after the first: an SDK retry, or the second request of a fallback, sends
# the payload again, and the ledger counts sends.
_SEND: _contextvars.ContextVar = _contextvars.ContextVar("retrace_egress_send", default=None)


class EgressMismatch(EgressDenied):
    """A request about to go somewhere the gateway did not decide on."""

    def __init__(self, decision: EgressDecision, reason: str):
        PermissionError.__init__(self, f"refused at send time: {reason}")
        self.profile, self.data_class = decision.profile, decision.data_class
        self.provider = decision.provider


def _host_of(destination: str) -> str:
    d = str(destination or "").strip().lower()
    if d.startswith("["):
        return d[1:d.index("]")] if "]" in d else d.strip("[]")
    return d.rsplit(":", 1)[0] if d.count(":") == 1 else d


def _is_literal_ip(host: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(host.strip("[]").split("%", 1)[0])
        return True
    except ValueError:
        return False


async def _resolves_to_loopback_only(host: str, port: int) -> bool:
    import asyncio
    import ipaddress

    try:
        infos = await asyncio.get_running_loop().getaddrinfo(host, port or None)
    except OSError:
        return False
    addrs = {info[4][0] for info in infos}
    try:
        return bool(addrs) and all(ipaddress.ip_address(a.split("%", 1)[0]).is_loopback
                                   for a in addrs)
    except ValueError:
        return False


async def attempt_hook(request) -> None:
    """httpx `request` event hook. Raises EgressDenied (EgressMismatch) to stop a request."""
    state = _SEND.get()
    if not state:
        raise EgressDenied(Profile.HYBRID, DataClass.METADATA, "?",
                           "no egress decision for this request (it did not pass the gateway)")
    decision: EgressDecision = state["decision"]
    host = str(request.url.host or "").lower().strip("[]").rstrip(".")
    expected = _host_of(decision.extra.get("destination", "")).rstrip(".")
    if expected and host != expected:
        raise EgressMismatch(decision, f"the request goes to {host or '?'}, the decision was "
                                       f"for {expected}")
    if decision.extra.get("off_host") is False and not _is_literal_ip(host):
        if not await _resolves_to_loopback_only(host, request.url.port or 0):
            raise EgressMismatch(decision, f"{host} does not resolve to loopback only")
    # Bound to one request: a retry (or the complete_json fallback) re-sends to the same method
    # and URL; anything else is a new request, which needs its own decision (`end_send` also
    # forgets the decision after each SDK call).
    target = (str(request.method), str(request.url))
    if state.get("target") is None:
        state["target"] = target
    elif state["target"] != target:
        raise EgressMismatch(decision, "a second, different request rode on one egress decision")
    state["attempts"] += 1
    metered = _TRANSPORT.get()
    if metered is not None:
        metered["attempts"] += 1             # passed every check: the request goes out now
    if state["attempts"] > 1:
        record(EgressDecision(decision.allowed, decision.profile, decision.data_class,
                              decision.provider, decision.model, decision.purpose,
                              redacted_chars=decision.redacted_chars,
                              payload_chars=decision.payload_chars,
                              reason="the same payload sent again (retry or fallback)",
                              extra={**decision.extra, "attempt": state["attempts"]}))


def end_send() -> None:
    """Forget the decision once the SDK call it was made for has returned or failed.

    A decision covers one SDK call: its request and the SDK's own retries of it (and, for
    `complete_json`, the fallback request of the same payload). A later request in the same task
    must pass `guard` again; without this it would ride on the old decision as a "retry".
    """
    _SEND.set(None)


# What the transport did for the model call being metered (`llm_cost.MeteredCall`): requests that
# passed `attempt_hook` and went out, responses received, and responses that a provider bills (a
# 2xx; a 4xx, a 429 or a 5xx is refused work). `MeteredCall.open` installs a fresh record, its
# exit reads it: a call that never went out, or was only ever refused, costs nothing.
_TRANSPORT: _contextvars.ContextVar = _contextvars.ContextVar("retrace_metered_transport",
                                                              default=None)


def begin_transport_record():
    """Start recording the transport of one metered call. Returns (token, record).

    `attempts`: requests that passed `attempt_hook`; `responses` and `billable` (2xx): from
    `response_hook`; `connect_failed`: attempts that never reached the provider (refused, DNS,
    connect or pool timeout, proxy refusal), from `_AttemptTransport`. An attempt that connected
    and got no response (a read timeout, a cancellation in flight) may have been processed."""
    record_ = {"attempts": 0, "responses": 0, "billable": 0, "connect_failed": 0}
    return _TRANSPORT.set(record_), record_


def billed_attempts(record_: dict[str, int] | None) -> int | None:
    """Attempts a provider may bill: every 2xx, plus every attempt that connected and got no
    response. None when nothing was recorded (a client that does not use `http_client`)."""
    if not record_ or int(record_.get("attempts", 0)) <= 0:
        return None
    unanswered = (int(record_.get("attempts", 0)) - int(record_.get("responses", 0))
                  - int(record_.get("connect_failed", 0)))
    return int(record_.get("billable", 0)) + max(0, unanswered)


def _attempt_transport_class():
    import httpx

    never_connected = (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout,
                       httpx.ProxyError, httpx.UnsupportedProtocol, httpx.LocalProtocolError)

    class _AttemptTransport(httpx.AsyncBaseTransport):
        """Marks, for the metered call, an attempt that never reached the provider."""

        def __init__(self, inner):
            self._inner = inner

        async def handle_async_request(self, request):
            try:
                return await self._inner.handle_async_request(request)
            except never_connected:
                metered = _TRANSPORT.get()
                if metered is not None:
                    metered["connect_failed"] = int(metered.get("connect_failed", 0)) + 1
                raise

        async def aclose(self) -> None:
            await self._inner.aclose()

    return _AttemptTransport


def end_transport_record(token) -> None:
    try:
        _TRANSPORT.reset(token)
    except (ValueError, RuntimeError):       # reset from another context: forget it instead
        _TRANSPORT.set(None)


class unmetered:
    """`with unmetered():` - requests made inside are not part of the metered model call around
    them (W2-15: the local provider's server probes, `/api/version`, `/api/ps`, `/api/show`).

    They still pass `attempt_hook` and the egress ledger; only the call's transport record is
    hidden from them, so they are neither attempts nor billed responses of the call. The time
    spent inside is added to the record's `unmetered_s`, which `MeteredCall` takes off the
    call's duration: a probe is not time spent waiting for the model.
    """

    def __enter__(self):
        import time as _time
        self._record = _TRANSPORT.get()
        self._token = _TRANSPORT.set(None)
        self._t0 = _time.perf_counter()
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        import time as _time
        try:
            _TRANSPORT.reset(self._token)
        except (ValueError, RuntimeError):   # exited in another context: put the record back
            _TRANSPORT.set(self._record)
        if self._record is not None:
            self._record["unmetered_s"] = (float(self._record.get("unmetered_s", 0.0) or 0.0)
                                           + (_time.perf_counter() - self._t0))
        return False


async def response_hook(response) -> None:
    """httpx `response` event hook: counts the responses of the metered call, and the billable
    (2xx) ones."""
    metered = _TRANSPORT.get()
    if metered is None:
        return
    metered["responses"] += 1
    try:
        if 200 <= int(response.status_code) < 300:
            metered["billable"] += 1
    except (TypeError, ValueError):
        pass


def http_client(*, timeout: float, trust_env: bool = False, transport=None):
    """The httpx client a provider sends with: no redirects, proxies only when `trust_env`,
    `attempt_hook` on every request and `response_hook` on every response.

    `transport` replaces the network (a test's fake transport): the hooks and the wrapper below
    still run on every request, so a test exercises the same send-time checks."""
    import httpx

    kwargs: dict[str, Any] = {"transport": transport} if transport is not None else {}
    client = httpx.AsyncClient(timeout=timeout, trust_env=trust_env, follow_redirects=False,
                               event_hooks={"request": [attempt_hook],
                                            "response": [response_hook]}, **kwargs)
    # The transports are wrapped after construction, not passed in: a `transport=` argument would
    # make httpx ignore the environment's proxies, which the cloud client must keep (`trust_env`).
    wrap = _attempt_transport_class()
    try:
        client._transport = wrap(client._transport)
        client._mounts = {pattern: (wrap(t) if t is not None else None)
                          for pattern, t in client._mounts.items()}
    except AttributeError:                   # an httpx without these internals: hooks only
        logging.getLogger("reforge.model_gateway").warning(
            "httpx internals changed: connect failures are not told apart from in-flight ones")
    return client


def display_url(url: str) -> str:
    """A URL as it may be shown or logged: credentials (`user:pass@`) removed."""
    import re
    return re.sub(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/@\s]*@", r"\1", str(url or ""))


# --------------------------------------------------------------------------- the ledger
def record(decision: EgressDecision) -> None:
    """Append to the audit trail. Never raises; a ledger failure must not take the call down."""
    try:
        from . import audit

        audit.record("llm.egress" if decision.allowed else "llm.egress_denied",
                     outcome="ok" if decision.allowed else "denied",
                     **decision.as_ledger_entry())
    except Exception as exc:                 # noqa: BLE001 - never break a call over bookkeeping
        log.error("egress ledger write failed: %s", exc)


#: The ledger action of a shaped send (`shape_for_lead`): what ReTrace cut from a text before a
#: model it was meant for could receive it. Listed by `ledger`; not a request, so `summary`
#: counts it apart.
SHAPED_ACTION = "llm.egress_shaped"
_LEDGER_ACTIONS = ("llm.egress", "llm.egress_denied", SHAPED_ACTION)


def record_shaped(decision: EgressDecision, project_id: str = "") -> None:
    """Append a shaped send (`shape_for_lead`) to the ledger. Never raises."""
    try:
        from . import audit

        audit.record(SHAPED_ACTION, project_id=str(project_id or ""), outcome="shaped",
                     **decision.as_ledger_entry())
    except Exception as exc:                 # noqa: BLE001 - never break a call over bookkeeping
        log.error("egress ledger write failed: %s", exc)


def ledger(limit: int = 200) -> list[dict[str, Any]]:
    """What has been sent off this host, newest first."""
    from . import audit

    entries = audit.read(limit=limit * 2)
    return [e for e in entries if e.get("action") in _LEDGER_ACTIONS][:limit]


_SUMMARY_CACHE: dict[str, Any] = {}


def _all_egress_entries() -> list[dict[str, Any]]:
    """Every egress entry in the ledger, oldest first. Cached on the audit file's size and mtime:
    the file is append-only, so an unchanged size means unchanged contents."""
    from . import audit

    try:
        path = audit._log_path()
        st = path.stat()
        key = (str(path), st.st_size, st.st_mtime_ns)
    except OSError:
        key = None
    if key is not None and _SUMMARY_CACHE.get("key") == key:
        return _SUMMARY_CACHE["entries"]
    entries = [e for e in audit._iter_entries() if e.get("action") in _LEDGER_ACTIONS]
    _SUMMARY_CACHE.update(key=key, entries=entries)
    return entries


def summary() -> dict[str, Any]:
    """Aggregate for the UI: has anything left this machine, and of what kind.

    Computed over the WHOLE ledger, not a window: a window can be flushed (a thousand loopback
    calls, or as many refused declarations), and "nothing has left" must not become true again
    because the send that did leave scrolled out of it.
    """
    entries = _all_egress_entries()
    shaped = [e for e in entries if e.get("action") == SHAPED_ACTION]
    sent = [e for e in entries if e.get("action") != SHAPED_ACTION]
    # Only sends that LEFT count. A loopback call is recorded for completeness - the ledger
    # should show every model request - but counting it here would mean a `local_only`
    # deployment could never demonstrate that nothing left, which is the one claim this exists
    # to support. Whether a send left is the endpoint's verdict recorded with it (`remote`,
    # `off_host`); entries written before endpoints were recorded fall back to the provider name.
    def _remote(detail: dict[str, Any]) -> bool:
        if "remote" in detail:
            return bool(detail["remote"])
        return is_remote(detail.get("provider", ""))

    def _off_host(detail: dict[str, Any]) -> bool:
        if "off_host" in detail:
            return bool(detail["off_host"])
        return _remote(detail)

    ok = [e for e in sent if e.get("action") == "llm.egress"]
    allowed = [e for e in ok if _remote(e.get("detail", {}))]
    declared = [e for e in ok if not _remote(e.get("detail", {}))
                and _off_host(e.get("detail", {}))]
    refused = [e for e in sent if e.get("action") == "llm.egress_denied"]
    by_class: dict[str, int] = {}
    by_provider: dict[str, int] = {}
    by_destination: dict[str, int] = {}
    for entry in allowed + declared:
        detail = entry.get("detail", {})
        by_class[detail.get("data_class", "?")] = by_class.get(detail.get("data_class", "?"), 0) + 1
        by_provider[detail.get("provider", "?")] = by_provider.get(detail.get("provider", "?"), 0) + 1
        dest = detail.get("destination") or detail.get("provider", "?")
        by_destination[dest] = by_destination.get(dest, 0) + 1
    return {
        "window": "entire ledger",
        "entries_considered": len(sent),
        # Sends to an endpoint that is neither loopback nor declared: third-party egress.
        "requests_sent": len(allowed),
        # Sends to a lab host listed in local_model_hosts: off this machine, but vouched for.
        "requests_to_declared_hosts": len(declared),
        "requests_refused": len(refused),
        # Role reports whose code-shaped lines were elided before a cloud lead read them.
        "reports_shaped": len(shaped),
        "by_data_class": by_class,
        "by_provider": by_provider,
        "by_destination": by_destination,
        # Literal: no byte of a model request left this machine.
        "nothing_has_left_this_host": not allowed and not declared,
        # The client's question: did anything reach an endpoint nobody declared.
        "nothing_reached_an_undeclared_endpoint": not allowed,
    }


# --------------------------------------------------------------------------- budgets
"""Spend ceilings per project.

A budget that is only checked after the fact is an invoice. These are checked *before* a request
goes out, so exceeding the ceiling refuses the call rather than reporting it later — which is the
difference between a limit and a log.

Accounting is in US dollars, estimated locally from the configured model's price list
(`llm_cost.py`), because the provider's actual figure arrives too late to enforce anything.
"""


def _usd(value: float) -> str:
    """Dollars for a message: cents when they say something, four places for a single call."""
    return f"${value:.2f}" if value >= 0.01 or value == 0 else f"${value:.4f}"


class BudgetExceeded(PermissionError):
    """The project has spent its allowance, or the next request could take it past the ceiling,
    or the next request cannot be priced while a ceiling is set (`next_call` None)."""

    def __init__(self, project_id: str, spent: float, ceiling: float, *,
                 next_call: float | None = 0.0, model: str = "", invalid: str = ""):
        if invalid:
            text = (f"project '{project_id}' has a spend ceiling, but {invalid}, so the spend "
                    "cannot be checked against it; the request was not sent")
        elif next_call is None:
            text = (f"project '{project_id}' has a spend ceiling of {_usd(ceiling)}, but the model "
                    f"{model or '(unnamed)'} has no price in ReTrace's table, so its cost cannot be "
                    "checked against the ceiling; the request was not sent. Add the model's price "
                    "or set the ceiling to 0 (unlimited) to continue")
        elif spent >= ceiling:
            text = (f"project '{project_id}' has spent an estimated {_usd(spent)} of its "
                    f"{_usd(ceiling)} allowance; further model requests are refused until the "
                    "ceiling is raised")
        else:
            text = (f"project '{project_id}' has spent an estimated {_usd(spent)} of its "
                    f"{_usd(ceiling)} allowance, and the next model request could cost up to "
                    f"{_usd(next_call)}, which would pass the ceiling; it was not sent. Raise the "
                    "ceiling to continue")
        super().__init__(text)
        self.project_id = project_id
        self.spent = spent
        self.ceiling = ceiling
        self.next_call = next_call
        self.model = model


def project_spend(project_id: str) -> float:
    """Estimated spend for a project, summed from its recorded usage."""
    from .session import SessionStore

    try:
        session = SessionStore().get(project_id)
    except Exception:                        # noqa: BLE001
        return 0.0
    if session is None:
        return 0.0
    from .llm_cost import spent_usd

    # Values that are not finite, non-negative numbers are skipped (`llm_cost.spent_usd`); an
    # overflowing total stays infinite, which `check_budget` refuses.
    total = spent_usd(getattr(session, "llm_usage", []) or [])
    return round(total, 4) if math.isfinite(total) else total


def check_budget(project_id: str, cfg, *, spent: float | None = None,
                 next_call_usd: float | None = 0.0, model: str = "") -> dict[str, Any]:
    """Raise BudgetExceeded when the project is over its ceiling, or when the next request could
    take it past the ceiling. Returns the accounting.

    `spent` is the spend recorded so far; when omitted it is read from the stored project
    (`project_spend`), which lags a running turn, so the agent loop passes the live figure.
    `next_call_usd` is an upper bound on the request about to be sent
    (`llm_cost.projected_call_usd`); None means it cannot be priced, which a set ceiling refuses
    rather than letting an unpriced model run past it unmeasured.

    A ceiling of 0 means unlimited, which is the workstation default: an analyst paying for their
    own key does not need the tool second-guessing them. A team deployment sets a number.
    """
    unreadable = str(getattr(cfg, "PROJECT_BUDGET_UNREADABLE", "") or "")
    if unreadable:
        # A configured ceiling that could not be read is not "unlimited" (config.py).
        record(EgressDecision(False, active_profile(cfg), DataClass.METADATA, "budget", model,
                              "budget_check", reason="the configured ceiling could not be read"))
        raise BudgetExceeded(project_id, 0.0, float("nan"), model=model,
                             invalid="the configured ceiling (project_budget_usd) could not be "
                                     "read at startup")
    ceiling = _as_float(getattr(cfg, "PROJECT_BUDGET_USD", 0.0) or 0.0)
    if spent is None:
        spent = project_spend(project_id) if project_id else 0.0
    spent = _as_float(spent)
    if math.isfinite(spent):
        spent = round(spent, 4)
    if next_call_usd is not None:
        next_call_usd = _as_float(next_call_usd)
        if not math.isfinite(next_call_usd) or next_call_usd < 0:
            next_call_usd = None                 # a bound that is not a number bounds nothing
    status = {"project_id": project_id, "spent_usd": spent, "ceiling_usd": ceiling,
              "next_call_usd": next_call_usd, "unlimited": ceiling <= 0}
    if ceiling <= 0:                         # 0 (or a negative): unlimited; NaN is not <= 0
        return status
    if math.isnan(ceiling):
        reason = "the ceiling is not a number"
    elif not math.isfinite(spent) or spent < 0:
        reason = f"the recorded spend is not a valid figure ({spent})"
    elif next_call_usd is None:
        reason = f"model {model or '?'} has no price; ceiling {ceiling}"
    elif spent >= ceiling or spent + next_call_usd > ceiling:
        reason = f"spent {spent} of {ceiling}, next call up to {next_call_usd}"
    else:
        return status
    record(EgressDecision(False, active_profile(cfg), DataClass.METADATA, "budget", model,
                          "budget_check", reason=reason))
    invalid = math.isnan(ceiling) or not math.isfinite(spent) or spent < 0
    raise BudgetExceeded(project_id, spent, ceiling, next_call=next_call_usd, model=model,
                         invalid=reason if invalid else "")


def _as_float(value: Any) -> float:
    """A configured or recorded figure as a float; anything unreadable is NaN, which every check
    above treats as a refusal rather than as zero."""
    try:
        return float(value)
    except (TypeError, ValueError, OverflowError):
        return float("nan")
