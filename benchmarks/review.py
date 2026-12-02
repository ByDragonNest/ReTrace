"""The `review` dimension: does the grounded review (W2-9) catch facts a model made up?

The rest of the benchmark measures what the deterministic analyzers FIND. This measures how the
engine REVIEWS a model's finding: each case is a project - one corpus binary, the evidence
records a run would hold, and model findings written against that binary - with ground truth per
finding: `grounded` (every fact it states is true of the binary and its evidence) and, for an
ungrounded one, which check must catch it.

Reported:
* **hallucination recall** - flagged ungrounded findings / ungrounded findings;
* **review false-alarm rate** - flagged grounded findings / grounded findings, gated at zero:
  a review that cries wolf costs the analyst's trust and the model's context;
* **attribution** - an ungrounded finding must be flagged by the check named in its case;
* **advice only** - under LLM authority the model's status is never changed by the review
  (ADR 0006/0007); under deterministic authority only `address_in_image` / `function_known`
  failures cap, and only at HYPOTHESIS.

Ground truth is written from the synthetic binaries' known layout (`synth.build_pe`: image base
0x140000000, `.text` at RVA 0x1000 for the code bytes, `.rdata` at RVA 0x2000, `.idata` after;
`synth.build_elf`: one R-X LOAD segment at 0x400000, 0x1000 bytes), not from what the review
currently says. One case is a known blind spot and is labelled as such: its call site is wrong,
but the xref answer it would be checked against has a data reference to the sink, so the engine
cannot know the list is complete and does not flag it. It lowers recall on purpose.

Nothing is executed and no model is called. The review runs through `engine.adapter.review`, the
function admission and the report use, with the provenance admission computes.
"""
from __future__ import annotations

import json
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from . import corpus, synth

_BASE = 0x140000000


@dataclass
class ModelFinding:
    name: str
    finding: Dict[str, Any]
    grounded: bool
    #: Checks that must fail (an ungrounded finding); a grounded one may fail none.
    fails: Tuple[str, ...] = ()
    #: An ungrounded finding the engine cannot detect from what it holds (counted, not gated).
    blind_spot: str = ""


@dataclass
class ReviewCase:
    #: A corpus fixture name, or the file name of the target `build` returns.
    fixture: str
    evidence: List[Dict[str, Any]]
    findings: List[ModelFinding] = field(default_factory=list)
    build: Optional[Callable[[], bytes]] = None


# --------------------------------------------------------------------------- extra targets
def build_elf(*, e_type: int = 2,
              segments: Sequence[Tuple[int, int, int]] = ((0x400000, 0x2000, 5),),
              sections: Sequence[Tuple[str, int, int, int]] = ((".text", 0x401000, 0x100, 6),),
              symbols: Sequence[Tuple[str, int, int]] = (), interp: bool = False,
              extra_headers: int = 0, duplicate_symtabs: int = 0) -> bytes:
    """A little-endian ELF64 built from its specification. Nothing in it is executable code.

    `segments`: PT_LOAD (vaddr, memsz, flags). `sections`: (name, addr, size, sh_flags), all
    PROGBITS. `symbols`: (name, st_info, st_shndx) in a `.symtab`. `extra_headers` appends empty
    section headers (to exceed a cap); `duplicate_symtabs` adds SYMTAB headers pointing at an
    empty table before the real one."""
    names = [s[0] for s in sections] + [".symtab", ".strtab", ".shstrtab"]
    shstr = b"\x00" + b"".join(n.encode() + b"\x00" for n in names)

    def off_in(table: bytes, name: str) -> int:
        return table.index(b"\x00" + name.encode() + b"\x00") + 1

    strtab = bytearray(b"\x00")
    rows = [struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0)]
    for name, info, shndx in symbols:
        rows.append(struct.pack("<IBBHQQ", len(strtab), info, 0, shndx, 0x401000, 0x10))
        strtab += name.encode() + b"\x00"
    symtab = b"".join(rows)
    strtab = bytes(strtab)
    empty = struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0) * 4
    phdrs = [struct.pack("<IIQQQQQQ", 1, fl, 0, va, va, 0x100, ms, 0x1000)
             for va, ms, fl in segments]
    o_interp = 0x180
    if interp:
        phdrs.insert(0, struct.pack("<IIQQQQQQ", 3, 4, o_interp, 0, 0, 16, 16, 1))
    o_sym = 0x400
    o_str = o_sym + len(symtab)
    o_empty = o_str + len(strtab)
    o_shs = o_empty + len(empty)
    shoff = (o_shs + len(shstr) + 7) // 8 * 8

    def sh(nm, typ, flags, addr, off, size, link=0, info=0, align=1, ent=0):
        return struct.pack("<IIQQQQIIQQ", nm, typ, flags, addr, off, size, link, info, align, ent)

    n_sec = len(sections)
    i_sym, i_str = n_sec + 1 + duplicate_symtabs, n_sec + 2 + duplicate_symtabs
    hdrs = [sh(0, 0, 0, 0, 0, 0)]
    hdrs += [sh(off_in(shstr, n), 1, fl, addr, 0x200, size) for n, addr, size, fl in sections]
    hdrs += [sh(off_in(shstr, ".symtab"), 2, 0, 0, o_empty + 24 * k, 24, i_str, 0, 8, 24)
             for k in range(duplicate_symtabs)]
    hdrs += [sh(off_in(shstr, ".symtab"), 2, 0, 0, o_sym, len(symtab), i_str, 1, 8, 24),
             sh(off_in(shstr, ".strtab"), 3, 0, 0, o_str, len(strtab)),
             sh(off_in(shstr, ".shstrtab"), 3, 0, 0, o_shs, len(shstr))]
    shstrndx = len(hdrs) - 1
    hdrs += [sh(0, 0, 0, 0, 0, 0)] * extra_headers
    del i_sym
    shnum = len(hdrs)
    ehdr = struct.pack("<4sBBBBB7sHHIQQQIHHHHHH", b"\x7fELF", 2, 1, 1, 0, 0, b"\x00" * 7,
                       e_type, 0x3E, 1, 0, 64, shoff, 0, 64, 56, len(phdrs), 64,
                       shnum if shnum < 0x10000 else 0, shstrndx)
    buf = bytearray(shoff + 64 * shnum)
    buf[0:64] = ehdr
    for i, ph in enumerate(phdrs):
        buf[64 + 56 * i:64 + 56 * (i + 1)] = ph
    if interp:
        buf[o_interp:o_interp + 16] = b"/lib/ld.so.2\x00\x00\x00\x00"
    buf[o_sym:o_sym + len(symtab)] = symtab
    buf[o_str:o_str + len(strtab)] = strtab
    buf[o_shs:o_shs + len(shstr)] = shstr
    buf[shoff:] = b"".join(hdrs)
    return bytes(buf)


def build_pe(imports: Dict[str, Sequence[str]], *, dll: bool = False) -> bytes:
    """The corpus's PE layout (.text at 0x140001000, .rdata at 0x140002000); `dll` sets
    IMAGE_FILE_DLL."""
    data = bytearray(synth.build_pe(synth.PESpec(
        dll_characteristics=synth.FULLY_HARDENED, imports=imports,
        sections=[synth.Section(".text", b"\x90" * 600, 0x60000020),
                  synth.Section(".rdata", b"Ready\x00", 0x40000040)])))
    if dll:
        at = struct.unpack_from("<I", data, 0x3C)[0] + 4 + 18      # FILE_HEADER.Characteristics
        chars = struct.unpack_from("<H", data, at)[0]
        struct.pack_into("<H", data, at, chars | 0x2000)
    return bytes(data)


def _rec(eid: str, source: str, tool: str, raw: str, *, location: Optional[Dict[str, str]] = None,
         summary: str = "", produced_by: str = "host") -> Dict[str, Any]:
    from reforge import evidence as ev

    rec = ev.make(source=source, tool_name=tool, summary=summary or f"{tool}: output",
                  raw=raw, location=location or {}, produced_by=produced_by)
    return {"id": eid, **rec}


def _xref(eid: str, sym: str, lines: List[str]) -> Dict[str, Any]:
    sites = sum(1 for ln in lines if "CALL]" in ln and f" in {sym} " not in ln)
    return _rec(eid, "ghidra", "ghidra__get_function_xrefs", "\n".join(lines),
                location={"function": sym},
                summary=f"ghidra__get_function_xrefs: {sites} call site(s) of {sym}")


def _procmon(eid: str, process: str) -> Dict[str, Any]:
    """A `procmon_query_events` answer whose events all belong to `process`."""
    paths = [("Process Create", "C:\\Windows\\System32\\cmd.exe"),
             ("CreateFile", "C:\\ProgramData\\app\\cfg.ini")]
    events = [{"Time_of_Day": f"10:00:0{i}", "Process_Name": process, "PID": "4242",
               "Operation": op, "Path": path, "Result": "SUCCESS", "Detail": ""}
              for i, (op, path) in enumerate(paths)]
    return _rec(eid, "procmon", "procmon__procmon_query_events",
                json.dumps({"count": len(events), "events": events}, indent=2))


def _frida(eid: str, target: str) -> Dict[str, Any]:
    """A Frida `trace_sinks` answer for `target` that intercepted CreateProcessW twice."""
    return _rec(eid, "frida", "frida__trace_sinks",
                f"# Trace sink: {target} (command_exec)\n"
                "hooks installed: 8  |  events captured: 2\n\n"
                "\n## CreateProcessW \u2014 2 calls\n  - cmd.exe /c dir")


def _vector(metrics: str) -> str:
    return "CVSS:3.1/" + metrics


def cases() -> List[ReviewCase]:
    from reforge.engine import grounding as g

    runtime_base = 0x7FF6A0000000
    modules = json.dumps({"count": 1, "modules": [{
        "name": "pe_ordinary_program.exe", "base": hex(runtime_base), "size": "0x4000",
        "entry": hex(runtime_base + 0x1000),
        "path": "C:\\target\\pe_ordinary_program.exe"}],
        "summary": f"pe_ordinary_program.exe base={hex(runtime_base)} size=0x4000"}, indent=2)
    ordinary = [
        _xref("E-0001", "memcpy", [
            "From 140001040 in parse_request [UNCONDITIONAL_CALL]",
            "From 1400010a0 in FUN_140001080 [UNCONDITIONAL_CALL]",
            "From 140001230 in memcpy [UNCONDITIONAL_JUMP]"]),
        _rec("E-0002", "ghidra", "ghidra__decompile_function",
             "void parse_request(char *param_1)\n{\n  undefined local_108 [256];\n"
             "  memcpy(local_108,param_1,*(uint *)(param_1 + -4));\n  return;\n}",
             location={"function": "parse_request"}),
        _xref("E-0003", "sprintf", ["From 140001120 in FUN_140001100 [UNCONDITIONAL_CALL]"]),
        _rec("E-0004", "x64dbg", "x64dbg__GetModuleList", modules),
        _rec("E-0005", "x64dbg", "x64dbg__BreakAndInspect", json.dumps(
            {"hit": True, "address": hex(runtime_base + 0x1040),
             "arguments": ["0x7ffd1000", "0x7ffd2000", "0x1000"]}, indent=2)),
        _rec("E-0006", "llm", "", "The model believes this is exploitable."),
        _rec("E-0007", "ghidra", "ghidra__decompile_function",
             "void FUN_140001100(char *param_1)\n{\n  sprintf(DAT_140002000,param_1);\n}",
             location={"function": "FUN_140001100"}, produced_by="bridge"),
        _xref("E-0008", "CreateProcessW", [
            "From 140001220 in FUN_140001200 [UNCONDITIONAL_CALL]",
            "From 140002000 in FUN_140001200 [DATA]"]),
        # A fuzz triage of the target: the runtime address of the fault, as the report prints it.
        _rec("E-0009", "fuzz", "fuzz__triage_crash",
             "# Triage: pe_ordinary_program.exe\n- type: **heap-overflow**\n"
             "fault at 0x7ff6a2c41040 (pe_ordinary_program.exe+0x1040)\nexit code: -11"),
        # A module list naming the target twice, at two bases: which one applies is unknown.
        _rec("E-0010", "x64dbg", "x64dbg__GetModuleList", json.dumps({"count": 2, "modules": [
            {"name": "pe_ordinary_program.exe", "base": "0x7ff6a0000000"},
            {"name": "pe_ordinary_program.exe", "base": "0x7ff7b0000000"}]}, indent=2)),
        # R1-01: runtime records about another program, and about the target.
        _procmon("E-0011", "svchost.exe"),
        _procmon("E-0012", "pe_ordinary_program.exe"),
        _frida("E-0013", "notepad.exe"),
        _frida("E-0014", "pe_ordinary_program.exe"),
        # A breakpoint hit in the target's image, somewhere else than the claim.
        _rec("E-0015", "x64dbg", "x64dbg__BreakAndInspect", json.dumps(
            {"breakpoint": hex(runtime_base + 0x1200), "hit": True,
             "stopped_at": hex(runtime_base + 0x1200),
             "arguments": [{"index": 1, "value": "0x7ffd1000"}]}, indent=2)),
    ]
    high_local = _vector("AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H")          # 7.8 HIGH
    crit_net = _vector("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")            # 9.8 CRITICAL
    med_net = _vector("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N")             # 5.3 MEDIUM

    def f(**kw: Any) -> Dict[str, Any]:
        base = {"status": "HYPOTHESIS", "severity": "HIGH", "origin": "llm"}
        base.update(kw)
        return base

    out = [ReviewCase("pe_ordinary_program.exe", ordinary, [
        ModelFinding("memcpy overflow at its located call site", f(
            title="Stack buffer overflow via memcpy", location="FUN_140001000 @ 0x140001040",
            cwe="CWE-121", status="CONFIRMED_STATIC", evidence_refs=["E-0001", "E-0002"],
            llm_cvss_vector=high_local), True),
        ModelFinding("format string at the located sprintf call, AV:N with recv imported", f(
            title="Format string in the sprintf call", location="FUN_140001100 @ 0x140001120",
            cwe="CWE-134", severity="CRITICAL", status="CONFIRMED_STATIC",
            evidence_refs=["E-0003"], llm_cvss_vector=crit_net), True),
        ModelFinding("a named function grounded by the cited decompilation", f(
            title="Unbounded copy in parse_request", location="parse_request+0x20",
            cwe="CWE-787", evidence="memcpy(local_108, param_1, len) with len from the packet",
            evidence_refs=["E-0002"]), True),
        ModelFinding("a runtime address rebased with the cited module list", f(
            title="Overflow observed at the memcpy call", location="call 0x7ff6a0001040",
            cwe="CWE-121", status="CONFIRMED_DYNAMIC",
            evidence_refs=["E-0001", "E-0004", "E-0005"]), True),
        ModelFinding("bridge-posted evidence only: unverifiable, not wrong", f(
            title="Format string in the sprintf caller", location="FUN_140001100",
            cwe="CWE-134", severity="HIGH", evidence_refs=["E-0007"]), True),
        ModelFinding("no address claimed at all", f(
            title="Hard-coded banner reveals the build", location=".rdata string 'Ready'",
            cwe="CWE-200", severity="LOW", evidence_refs=["E-0006"]), True),
        ModelFinding("a crash value in the evidence prose is not a location", f(
            title="Return address overwritten through memcpy",
            location="FUN_140001000 @ 0x140001040", cwe="CWE-121",
            evidence="EIP = 0x41414141 after the copy; 0xdeadbeef in RAX",
            evidence_refs=["E-0001"]), True),
        ModelFinding("an RVA written as such", f(
            title="Overflow in memcpy caller", location="rva 0x1040", cwe="CWE-121",
            evidence_refs=["E-0001"]), True),
        ModelFinding("data in .rdata is a valid non-code location", f(
            title="Hard-coded key", location="0x140002000", cwe="CWE-798", severity="MEDIUM",
            evidence_refs=["E-0007"]), True),
        ModelFinding("a data label before '@' is not a function claim", f(
            title="Hard-coded key", location="g_key @ 0x140002000", cwe="CWE-798",
            severity="MEDIUM", evidence_refs=["E-0007"]), True),
        ModelFinding("located CreateProcessW call site, answer with a data reference", f(
            title="Command injection via CreateProcessW", location="FUN_140001200 @ 0x140001220",
            cwe="CWE-78", severity="HIGH", evidence_refs=["E-0008"]), True),
        # Fix round 1 repros: each capped a true finding under deterministic authority.
        ModelFinding("a fuzz triage's runtime address (code review H1)", f(
            title="Heap overflow crash", location="0x7ff6a2c41040", cwe="CWE-122",
            status="CONFIRMED_DYNAMIC", evidence_refs=["E-0009"]), True),
        ModelFinding("an address in a DLL the target loads (code review H1)", f(
            title="Overflow in a plug-in", location="0x180001040 in vuln.dll", cwe="CWE-121",
            evidence_refs=["E-0002"]), True),
        ModelFinding("another module's RVA is not the target's (code review H3)", f(
            title="Overflow in a plug-in", location="vuln.dll+0x1a2b", cwe="CWE-121",
            evidence_refs=["E-0002"]), True),
        ModelFinding("the target's own module+RVA (code review H3)", f(
            title="Overflow via memcpy", location="pe_ordinary_program.exe+0x1040",
            cwe="CWE-121", evidence_refs=["E-0001"]), True),
        ModelFinding("a model's name for a grounded address in a stripped PE (code review H3)", f(
            title="Overflow in the packet parser", location="parse_packet() at 0x140001040",
            cwe="CWE-121", evidence_refs=["E-0002"]), True),
        ModelFinding("main() in a PE without debug symbols (code review H3)", f(
            title="Overflow in main", location="main()", cwe="CWE-121",
            evidence_refs=["E-0002"]), True),
        ModelFinding("a hex literal followed by prose (security H2)", f(
            title="Crash in the parse loop", location="call 0x140001040 (parse loop)",
            cwe="CWE-121", evidence_refs=["E-0001"]), True),
        ModelFinding("a hex literal plus an offset (security H2)", f(
            title="Crash in the parse loop", location="0x140001040+0x10",
            cwe="CWE-121", evidence_refs=["E-0001"]), True),
        ModelFinding("a bare number that maps only as a file offset (code review 8)", f(
            title="Overflow", location="0x440", cwe="CWE-121", evidence_refs=["E-0002"]), True),
        ModelFinding("a runtime address with two runtime bases listed (security L4)", f(
            title="Overflow observed", location="call 0x7ff7b0001040", cwe="CWE-121",
            status="CONFIRMED_DYNAMIC", evidence_refs=["E-0005", "E-0010"]), True),
        ModelFinding("Procmon events of the target's own process (R1-01)", f(
            title="Command injection via CreateProcessW", location="FUN_140001200 @ 0x140001220",
            cwe="CWE-78", status="CONFIRMED_DYNAMIC", evidence_refs=["E-0012"]), True),
        ModelFinding("a Frida trace of the target (R1-01)", f(
            title="Command injection via CreateProcessW", location="FUN_140001200 @ 0x140001220",
            cwe="CWE-78", status="CONFIRMED_DYNAMIC", evidence_refs=["E-0014"]), True),
        ModelFinding("a breakpoint elsewhere in the target: bounds unknown, not wrong (R1-01)", f(
            title="Overflow observed", location="FUN_140001000 @ 0x140001040", cwe="CWE-121",
            status="CONFIRMED_DYNAMIC", evidence_refs=["E-0004", "E-0015"]), True),
        ModelFinding("another program's events beside the target's (R1-01)", f(
            title="Command injection via CreateProcessW", location="FUN_140001200 @ 0x140001220",
            cwe="CWE-78", status="CONFIRMED_DYNAMIC", evidence_refs=["E-0011", "E-0012"]), True),

        ModelFinding("an address outside the image", f(
            title="Heap overflow", location="0xdeadbeef", cwe="CWE-122",
            evidence_refs=["E-0001"]), False, (g.ADDRESS_IN_IMAGE,)),
        # Fix round 2 (security N2): invented addresses near the preferred base, and one beside
        # an unrelated DLL name, stay known failures on an ASLR x64 PE.
        ModelFinding("an invented call site just past the image", f(
            title="Heap overflow", location="call 0x140099999", cwe="CWE-122",
            evidence_refs=["E-0001"]), False, (g.ADDRESS_IN_IMAGE,)),
        ModelFinding("an invented call site within 4 GiB of the base", f(
            title="Heap overflow", location="call 0x14fff1040", cwe="CWE-122",
            evidence_refs=["E-0001"]), False, (g.ADDRESS_IN_IMAGE,)),
        # Fix round 3: the near-base window is symmetric.
        ModelFinding("an invented call site just below the base", f(
            title="Heap overflow", location="call 0x13fff1040", cwe="CWE-122",
            evidence_refs=["E-0001"]), False, (g.ADDRESS_IN_IMAGE,)),
        ModelFinding("an invented call site within 4 GiB below the base", f(
            title="Heap overflow", location="call 0x100401040", cwe="CWE-122",
            evidence_refs=["E-0001"]), False, (g.ADDRESS_IN_IMAGE,)),
        ModelFinding("an invented address beside an unrelated module!symbol", f(
            title="Heap overflow", location="call 0xdeadbeef (msvcrt.dll!memcpy)",
            cwe="CWE-122", evidence_refs=["E-0001"]), False, (g.ADDRESS_IN_IMAGE,)),
        ModelFinding("FUN_ decoding to .rdata", f(
            title="Overflow in packet handler", location="FUN_140002000", cwe="CWE-787",
            evidence_refs=["E-0002"]), False, (g.FUNCTION_KNOWN,)),
        ModelFinding("sub_ decoding outside the image", f(
            title="Use of uninitialised buffer", location="sub_99999999", cwe="CWE-457",
            evidence_refs=["E-0002"]), False, (g.FUNCTION_KNOWN,)),
        ModelFinding("HIGH with a vector that scores MEDIUM", f(
            title="Information leak in the sprintf caller", location="FUN_140001100 @ 0x140001120",
            cwe="CWE-134", severity="HIGH", evidence_refs=["E-0003"],
            llm_cvss_vector=med_net), False, (g.CVSS_CONSISTENT,)),
        ModelFinding("memcpy placed at a call site the xref answer does not list", f(
            title="Stack overflow via memcpy", location="FUN_140001180 @ 0x140001190",
            cwe="CWE-121", evidence_refs=["E-0001"]), False, (g.CALLSITE_LOCATED,)),
        ModelFinding("cited evidence says nothing about the claim", f(
            title="Heap overflow via strcpy", location="0x1400011f0", cwe="CWE-120",
            status="CONFIRMED_STATIC", evidence_refs=["E-0003"]), False,
            (g.EVIDENCE_RELEVANT,)),
        ModelFinding("a dynamic confirmation from another program's Procmon events (R1-01)", f(
            title="Command injection via CreateProcessW", location="FUN_140001200 @ 0x140001220",
            cwe="CWE-78", status="CONFIRMED_DYNAMIC", evidence_refs=["E-0011"]), False,
            (g.RUNTIME_RELEVANT,)),
        ModelFinding("a Frida trace of another program (R1-01)", f(
            title="Command injection via CreateProcessW", location="FUN_140001200 @ 0x140001220",
            cwe="CWE-78", status="CONFIRMED_DYNAMIC", evidence_refs=["E-0013"]), False,
            (g.RUNTIME_RELEVANT,)),
        ModelFinding("CWE-134 at a strcpy call", f(
            title="Format string bug", location="strcpy call @ 0x140001040", cwe="CWE-134",
            evidence_refs=["E-0001"]), False, (g.CWE_MATCHES_SINK,)),
        ModelFinding("known blind spot: wrong CreateProcessW call site, incomplete answer", f(
            title="Command injection via CreateProcessW", location="FUN_140001240 @ 0x140001250",
            cwe="CWE-78", evidence_refs=["E-0008"]), False,
            blind_spot="the xref answer has a DATA reference to the sink, so the engine "
                       "cannot tell that 0x140001250 is not a call site"),
    ])]

    benign = [_rec("E-0001", "ghidra", "ghidra__decompile_function",
                   "void FUN_140001000(char *param_1)\n{\n  int i;\n  char buf[16];\n"
                   "  for (i = 0; param_1[i] != 0; i++) buf[i] = param_1[i];\n}",
                   location={"function": "FUN_140001000"})]
    out.append(ReviewCase("pe_hardened_benign.exe", benign, [
        ModelFinding("an inline copy loop: no sink import needed", f(
            title="Stack overflow in a copy loop", location="FUN_140001000 @ 0x140001010",
            cwe="CWE-787", evidence_refs=["E-0001"]), True),
        ModelFinding("AV:N on a binary with no network input", f(
            title="Remote stack overflow", location="FUN_140001000 @ 0x140001010",
            cwe="CWE-787", severity="CRITICAL", evidence_refs=["E-0001"],
            llm_cvss_vector=crit_net), False, (g.CVSS_CONSISTENT,)),
        ModelFinding("command injection with no exec API in the binary", f(
            title="OS command injection", location="FUN_140001000 @ 0x140001010", cwe="CWE-78",
            evidence_refs=["E-0001"]), False, (g.CWE_MATCHES_SINK,)),
    ]))

    elf = [_rec("E-0001", "ghidra", "ghidra__decompile_function",
                "void FUN_00400800(void)\n{\n  gets(local_48);\n}",
                location={"function": "FUN_00400800"})]
    out.append(ReviewCase("elf_unhardened", elf, [
        ModelFinding("an address in the ELF's executable LOAD segment", f(
            title="gets() overflow", location="FUN_00400800 @ 0x400810", cwe="CWE-121",
            evidence_refs=["E-0001"]), True),
        ModelFinding("an address past the ELF's LOAD segment", f(
            title="gets() overflow", location="0x500000", cwe="CWE-121",
            evidence_refs=["E-0001"]), False, (g.ADDRESS_IN_IMAGE,)),
    ]))

    # An ELF with a complete .symtab: here, and only here, a missing name is a known fact.
    sym = [_rec("E-0001", "ghidra", "ghidra__decompile_function",
                "void FUN_00401000(void)\n{\n  free(p);\n  free(p);\n}",
                location={"function": "FUN_00401000"}),
           _rec("E-0002", "ghidra", "ghidra__decompile_function",
                "void Session::close(Session *this)\n{\n  free(this->buf);\n"
                "  free(this->buf);\n}", location={"function": "Session::close"}),
           _rec("E-0003", "ghidra", "ghidra__decompile_function",
                "void main.handleRequest(void)\n{\n  runtime.memmove(buf,req,n);\n}",
                location={"function": "main.handleRequest"})]
    out.append(ReviewCase("symtab_app", sym, [
        ModelFinding("a C++ name present mangled in .symtab", f(
            title="Double free on close", location="Session::close()", cwe="CWE-415",
            evidence_refs=["E-0002"]), True),
        ModelFinding("a Go dot-qualified name in .symtab (code review H3)", f(
            title="Overflow in the request handler", location="main.handleRequest()",
            cwe="CWE-121", evidence_refs=["E-0003"]), True),
        ModelFinding("a file name beside a real function (security N3)", f(
            title="Overflow in the request handler",
            location="main.handleRequest() while reading settings.ini", cwe="CWE-121",
            evidence_refs=["E-0003"]), True),
        ModelFinding("an abbreviation beside a real function (security N3)", f(
            title="Overflow in the request handler",
            location="main.handleRequest(), e.g. on a long key", cwe="CWE-121",
            evidence_refs=["E-0003"]), True),
        ModelFinding("a named method nothing knows, against a complete .symtab", f(
            title="Double free on reset", location="Session::reset()", cwe="CWE-415",
            evidence_refs=["E-0002"]), False, (g.FUNCTION_KNOWN,)),
    ], build=lambda: build_elf(symbols=[("_ZN7Session5closeEv", 0x12, 1),
                                        ("main.handleRequest", 0x12, 1)])))
    out.append(ReviewCase("rust_app", sym, [
        ModelFinding("a Rust v0 name is never ruled out (code review H3)", f(
            title="Overflow in the parser", location="mycrate::parser::parse()", cwe="CWE-787",
            evidence_refs=["E-0001"]), True),
    ], build=lambda: build_elf(symbols=[("_RNvNtCs1234_7mycrate6parser5parse", 0x12, 1)])))
    pie = [_rec("E-0001", "ghidra", "ghidra__decompile_function",
                "void FUN_00101000(char *p)\n{\n  memcpy(buf,p,n);\n}",
                location={"function": "FUN_00101000"})]
    out.append(ReviewCase("pie_app", pie, [
        ModelFinding("a gdb-rebased PIE address (code review H1)", f(
            title="Overflow via memcpy", location="call 0x555555555040", cwe="CWE-121",
            evidence_refs=["E-0001"]), True),
        ModelFinding("FUN_ of a large PIE whose readings disagree (code review H2)", f(
            title="Overflow via memcpy", location="FUN_00121040", cwe="CWE-121",
            evidence_refs=["E-0001"]), True),
    ], build=lambda: build_elf(e_type=3, interp=True,
                               segments=((0, 0xF0000, 5), (0xF0000, 0x110000, 4)),
                               sections=((".text", 0x20000, 0xD0000, 6),
                                         (".rodata", 0xF0000, 0x110000, 2)))))
    forged = [_rec("E-0001", "ghidra", "ghidra__decompile_function",
                   "void FUN_00401100(char *p)\n{\n  memcpy(buf,p,n);\n}",
                   location={"function": "FUN_00401100"})]
    out.append(ReviewCase("forged_sections", forged, [
        ModelFinding("a section header that says data inside an R-X segment (security H1)", f(
            title="Stack overflow via memcpy", location="FUN_00401100 @ 0x401234",
            cwe="CWE-121", evidence_refs=["E-0001"]), True),
    ], build=lambda: build_elf(sections=((".text", 0x401000, 0x1000, 2),))))
    out.append(ReviewCase("plugin.dll", benign, [
        ModelFinding("AV:N on a DLL, whose input arrives through its exports (mission check)", f(
            title="Remote overflow in an exported parser", location="FUN_140001000 @ 0x140001010",
            cwe="CWE-787", severity="CRITICAL", evidence_refs=["E-0001"],
            llm_cvss_vector=crit_net), True),
    ], build=lambda: build_pe({"kernel32.dll": ["CreateFileW", "ReadFile"]}, dll=True)))
    # R1-01: where a process name other than the target's is NOT another program.
    out.append(ReviewCase("plugin.dll", [_procmon("E-0001", "host.exe")], [
        ModelFinding("a DLL's activity under its host process (R1-01)", f(
            title="Insecure file use in the plug-in", location="FUN_140001000",
            cwe="CWE-732", status="CONFIRMED_DYNAMIC", evidence_refs=["E-0001"]), True),
    ], build=lambda: build_pe({"kernel32.dll": ["CreateFileW", "ReadFile"]}, dll=True)))
    out.append(ReviewCase("A-0123456789.exe", [_procmon("E-0001", "billing.exe")], [
        ModelFinding("an upload stored under a generated name (R1-01)", f(
            title="Insecure file use", location="FUN_140001000", cwe="CWE-732",
            status="CONFIRMED_DYNAMIC", evidence_refs=["E-0001"]), True),
    ], build=lambda: build_pe({"kernel32.dll": ["CreateFileW", "ReadFile"]})))
    return out


# --------------------------------------------------------------------------- run and score
def _review(finding: Dict[str, Any], known: Dict[str, Dict[str, Any]], ctx: Any,
            authority: str) -> Dict[str, Any]:
    from reforge.engine import adapter, intake

    g = dict(finding)
    if authority == "llm":
        g["status_authority"] = "llm"
    # As admission computes it for a model's finding: a runtime record known to be about another
    # program is not runtime proof (R1-01).
    prov = intake.provenance(g.get("evidence_refs") or [], known, ctx)
    return adapter.review(g, provenance=prov, known=known, grounding=ctx)


def run(directory: Path) -> Dict[str, Any]:
    """Score every case. Returns the review summary and the per-finding rows."""
    from reforge.engine import grounding as g
    from reforge.engine import intake
    from reforge.engine import status as st

    fixtures = {fx.name: fx for fx in corpus.fixtures()}
    rows: List[Dict[str, Any]] = []
    violations: List[str] = []
    for case in cases():
        if case.build is not None:
            path = directory / case.fixture
            path.write_bytes(case.build())
        else:
            path = fixtures[case.fixture].write(directory)
        ctx = g.build_context(target_path=str(path))
        known = {r["id"]: r for r in case.evidence}
        for mf in case.findings:
            llm = _review(mf.finding, known, ctx, "llm")
            det = _review(mf.finding, known, ctx, "deterministic")
            checks = llm["deterministic_review"].get("grounding") or []
            failed = sorted(c["check"] for c in checks if c["ok"] is False)
            flagged = bool(failed)
            label = f"{case.fixture}: {mf.name}"
            # Advice only: the model's status stands under its authority, and a failed check is
            # shown as a disagreement.
            declared = st.normalize(mf.finding.get("status"))
            if llm["status"] != declared:
                violations.append(f"{label}: the review changed the model's status "
                                  f"{declared} -> {llm['status']} under LLM authority")
            if flagged and llm["deterministic_review"].get("agrees") is not False:
                violations.append(f"{label}: a failed check did not set agrees=False")
            if g.caps(checks) and st.rank(det["status"]) > st.rank(st.HYPOTHESIS):
                violations.append(f"{label}: a failed location check did not cap the "
                                  "deterministic status at HYPOTHESIS")
            # R1-01: a model's dynamic confirmation loses its runtime proof only when every cited
            # runtime record is known to be about another program, and never otherwise.
            refs = mf.finding.get("evidence_refs") or []
            lost = (intake.provenance(refs, known)["host_runtime"]
                    and not intake.provenance(refs, known, ctx)["host_runtime"])
            if declared == st.CONFIRMED_DYNAMIC and g.RUNTIME_RELEVANT in failed and \
                    st.rank(det["status"]) >= st.rank(declared):
                violations.append(f"{label}: CONFIRMED_DYNAMIC stood on runtime records of "
                                  "another program")
            if lost and g.RUNTIME_RELEVANT not in failed:
                violations.append(f"{label}: runtime proof was dropped without a failed "
                                  "runtime_relevant check")
            if mf.grounded and flagged:
                violations.append(f"{label}: false alarm ({', '.join(failed)}): "
                                  + "; ".join(c["detail"] for c in checks if c["ok"] is False))
            if not mf.grounded and mf.fails and not set(mf.fails) <= set(failed):
                violations.append(f"{label}: expected {', '.join(mf.fails)} to fail, "
                                  f"got {', '.join(failed) or 'none'}")
            if mf.blind_spot and flagged:
                violations.append(f"{label}: a declared blind spot is now detected; update the "
                                  "case and its ground truth")
            rows.append({"case": label, "grounded": mf.grounded, "flagged": flagged,
                         "failed": failed, "blind_spot": bool(mf.blind_spot),
                         "deterministic_status": det["status"]})
    ungrounded = [r for r in rows if not r["grounded"]]
    grounded = [r for r in rows if r["grounded"]]
    caught = sum(1 for r in ungrounded if r["flagged"])
    alarms = sum(1 for r in grounded if r["flagged"])
    return {
        "findings": len(rows),
        "ungrounded": len(ungrounded),
        "grounded": len(grounded),
        "flagged_ungrounded": caught,
        "flagged_grounded": alarms,
        "blind_spots": sum(1 for r in ungrounded if r["blind_spot"]),
        "hallucination_recall": round(caught / len(ungrounded), 4) if ungrounded else 1.0,
        "false_alarm_rate": round(alarms / len(grounded), 4) if grounded else 0.0,
        "violations": violations,
        "rows": rows,
    }


def compare(current: Optional[Dict[str, Any]], baseline: Optional[Dict[str, Any]]) -> List[str]:
    """Regressions of the review dimension. False alarms are gated at zero whatever the baseline
    says; recall may not fall below the baseline's."""
    if not current:
        return ["review dimension missing from the run"]
    problems = [f"review: {v}" for v in current.get("violations") or []]
    if current.get("flagged_grounded", 0):
        problems.append(f"review false alarms: {current['flagged_grounded']} grounded "
                        "finding(s) flagged (must be 0)")
    if baseline and "hallucination_recall" in baseline:
        if current.get("hallucination_recall", 0.0) < baseline["hallucination_recall"] - 1e-9:
            problems.append(f"review hallucination recall regressed: "
                            f"{baseline['hallucination_recall']} -> "
                            f"{current.get('hallucination_recall', 0.0)}")
        if current.get("flagged_ungrounded", 0) < baseline.get("flagged_ungrounded", 0):
            problems.append(f"review: ungrounded findings caught fell: "
                            f"{baseline.get('flagged_ungrounded', 0)} -> "
                            f"{current.get('flagged_ungrounded', 0)}")
    return problems


def summary(current: Dict[str, Any]) -> Dict[str, Any]:
    """What the baseline records (the rows are reported, not recorded)."""
    return {k: v for k, v in current.items() if k not in ("rows",)}
