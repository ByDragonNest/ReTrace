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
  failures cap, and only at HYPOTHESIS;
* **the anti-FP lift** (batch 19, P1-2) - a cited x64dbg stop bound to the claimed call site
  lifts the strcpy/memcpy rule, and near misses (another caller claimed, a wrong module base, a
  tail call, no call stack, a stop on another sink than one the finding names) do not: gated,
  every lift case lifted and no near miss. A lift is PROBABLE at most (fix round: a bound stop
  shows the copy was reached, not that it overflowed; a bounded memcpy binds too): gated, no
  lifted finding reviewed CONFIRMED;
* **the call-site ledger** (batch 22, `run_ledger`) - the engine's own outcome of each entry
  (needs a runtime check, open, no entry for a data reference) and a model's refutation or
  not_applicable refused exactly when it lacks ReTrace's proof (stored call sites contradict
  it, no cited record shows the call site, the entry's HIGH finding is not rejected): gated at
  zero mismatches and zero refusal errors.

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
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import corpus, synth

_BASE = 0x140000000


@dataclass
class ModelFinding:
    name: str
    finding: dict[str, Any]
    grounded: bool
    #: Checks that must fail (an ungrounded finding); a grounded one may fail none.
    fails: tuple[str, ...] = ()
    #: An ungrounded finding the engine cannot detect from what it holds (counted, not gated).
    blind_spot: str = ""
    #: Batch 19 (P1-2): whether a cited host runtime stop is bound to the finding's call site,
    #: lifting the strcpy/memcpy anti-FP rule (True), or is a near miss that must not lift it
    #: (False). None: not a lift case.
    lift: bool | None = None
    #: Batch 21: a model's REJECTED finding the engine must hold open at HYPOTHESIS (True: the
    #: project's evidence shows a call its rejection says does not exist, or its own
    #: missing_validation_steps still ask about its subject), or must let stand (False: the near
    #: miss). None: not a rejection case.
    held: bool | None = None
    #: Batch 21: the exact set of anti-FP rules that must fire on the finding (deterministic
    #: authority). None: not an anti-FP coverage case.
    antifp: frozenset[str] | None = None


@dataclass
class ReviewCase:
    #: A corpus fixture name, or the file name of the target `build` returns.
    fixture: str
    evidence: list[dict[str, Any]]
    findings: list[ModelFinding] = field(default_factory=list)
    build: Callable[[], bytes] | None = None


# --------------------------------------------------------------------------- extra targets
def build_elf(*, e_type: int = 2,
              segments: Sequence[tuple[int, int, int]] = ((0x400000, 0x2000, 5),),
              sections: Sequence[tuple[str, int, int, int]] = ((".text", 0x401000, 0x100, 6),),
              symbols: Sequence[tuple[str, int, int]] = (), interp: bool = False,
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


def build_pe(imports: dict[str, Sequence[str]], *, dll: bool = False) -> bytes:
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


def _rec(eid: str, source: str, tool: str, raw: str, *, location: dict[str, str] | None = None,
         summary: str = "", produced_by: str = "host") -> dict[str, Any]:
    from reforge import evidence as ev

    rec = ev.make(source=source, tool_name=tool, summary=summary or f"{tool}: output",
                  raw=raw, location=location or {}, produced_by=produced_by)
    return {"id": eid, **rec}


def _xref(eid: str, sym: str, lines: list[str]) -> dict[str, Any]:
    sites = sum(1 for ln in lines if "CALL]" in ln and f" in {sym} " not in ln)
    return _rec(eid, "ghidra", "ghidra__get_function_xrefs", "\n".join(lines),
                location={"function": sym},
                summary=f"ghidra__get_function_xrefs: {sites} call site(s) of {sym}")


def _procmon(eid: str, process: str) -> dict[str, Any]:
    """A `procmon_query_events` answer whose events all belong to `process`."""
    paths = [("Process Create", "C:\\Windows\\System32\\cmd.exe"),
             ("CreateFile", "C:\\ProgramData\\app\\cfg.ini")]
    events = [{"Time_of_Day": f"10:00:0{i}", "Process_Name": process, "PID": "4242",
               "Operation": op, "Path": path, "Result": "SUCCESS", "Detail": ""}
              for i, (op, path) in enumerate(paths)]
    return _rec(eid, "procmon", "procmon__procmon_query_events",
                json.dumps({"count": len(events), "events": events}, indent=2))


def _frida(eid: str, target: str) -> dict[str, Any]:
    """A Frida `trace_sinks` answer for `target` that intercepted CreateProcessW twice."""
    return _rec(eid, "frida", "frida__trace_sinks",
                f"# Trace sink: {target} (command_exec)\n"
                "hooks installed: 8  |  events captured: 2\n\n"
                "\n## CreateProcessW \u2014 2 calls\n  - cmd.exe /c dir")


def _vector(metrics: str) -> str:
    return "CVSS:3.1/" + metrics


def cases() -> list[ReviewCase]:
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
        # R1-01: runtime records naming other processes, and the target's.
        _procmon("E-0011", "svchost.exe"),
        _procmon("E-0012", "pe_ordinary_program.exe"),
        _frida("E-0013", "notepad.exe"),
        _frida("E-0014", "pe_ordinary_program.exe"),
        # The command an injection ran: procmon_query_events(process_name="cmd.exe").
        _procmon("E-0016", "cmd.exe"),
        # A breakpoint hit in the target's image, somewhere else than the claim.
        _rec("E-0015", "x64dbg", "x64dbg__BreakAndInspect", json.dumps(
            {"debuggee": {"state": "paused", "pid": 4242, "image": None},
             "breakpoint": hex(runtime_base + 0x1200), "hit": True,
             "stopped_at": hex(runtime_base + 0x1200),
             "arguments": [{"index": 1, "value": "0x7ffd1000"}]}, indent=2)),
    ]
    high_local = _vector("AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H")          # 7.8 HIGH
    crit_net = _vector("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")            # 9.8 CRITICAL
    med_net = _vector("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N")             # 5.3 MEDIUM

    def f(**kw: Any) -> dict[str, Any]:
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
        # Fix round 1 (lead's decision): another process name is not proof of another program
        # (a query filtered to the child an injection started, a relaunch, an 8.3 or renamed
        # file), so these are unverifiable, never flagged and never lowered.
        ModelFinding("another process's Procmon events: unverifiable, not wrong (R1-01)", f(
            title="Command injection via CreateProcessW", location="FUN_140001200 @ 0x140001220",
            cwe="CWE-78", status="CONFIRMED_DYNAMIC", evidence_refs=["E-0011"]), True),
        ModelFinding("a Frida trace given another name: unverifiable, not wrong (R1-01)", f(
            title="Command injection via CreateProcessW", location="FUN_140001200 @ 0x140001220",
            cwe="CWE-78", status="CONFIRMED_DYNAMIC", evidence_refs=["E-0013"]), True),
        ModelFinding("the injected command's own events, a query filtered to cmd.exe (R1-01)", f(
            title="OS command injection via CreateProcessW",
            location="FUN_140001200 @ 0x140001220", cwe="CWE-78", status="CONFIRMED_DYNAMIC",
            evidence_refs=["E-0016"]), True),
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
    # R1-01: more shapes where a process name other than the target's proves nothing.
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
    out.append(ReviewCase("labelsvc.exe", _lift_records(), _lift_findings(f),
                          build=lambda: build_pe(_LIFT_IMPORTS)))
    out.append(ReviewCase("helperlaunch.exe", _rejection_records(), _rejection_findings(f),
                          build=lambda: build_pe(_REJECTION_IMPORTS)))
    return out


# --------------------------------------------------------------------------- rejections (batch 21)
#: A 32-bit-style launcher: it starts a helper with CreateProcessA, formats argv into global
#: buffers with wsprintfA and lstrcpyA, and opens files with CreateFileA.
_REJECTION_IMPORTS = {"kernel32.dll": ["CreateProcessA", "CreateFileA", "lstrcpyA"],
                      "user32.dll": ["wsprintfA"]}


def _rejection_records() -> list[dict[str, Any]]:
    """What a run holds: an xref answer with a call through the IAT (COMPUTED_CALL) to
    CreateProcessA, an answer that lists only a data reference to CreateFileA, a disassembly
    with a CALL to wsprintfA, and a decompiled function calling lstrcpyA."""
    return [
        _xref("E-0201", "CreateProcessA", ["From 140001040 in FUN_140001000 [COMPUTED_CALL]"]),
        _xref("E-0202", "CreateFileA", ["From 1400010a0 in FUN_140001080 [DATA]"]),
        _rec("E-0203", "ghidra", "ghidra__disassemble_function",
             "1400010c0: PUSH dword ptr [EBP + 0x8]\n"
             "1400010c6: CALL dword ptr [->USER32.DLL::wsprintfA]\n"
             "1400010cc: ADD ESP,0xc", location={"function": "FUN_1400010c0"}),
        _rec("E-0204", "ghidra", "ghidra__decompile_function",
             "void FUN_140001100(char *param_1)\n{\n  lstrcpyA(&DAT_140003000,param_1);\n"
             "  return;\n}", location={"function": "FUN_140001100"}),
    ]


def _rejection_findings(f: Callable[..., dict[str, Any]]) -> list[ModelFinding]:
    def rejected(**kw: Any) -> dict[str, Any]:
        return f(status="REJECTED", **kw)

    return [
        # -- held: the rejection says the import is not called; the project shows a call.
        ModelFinding("held: a dead-import rejection of CreateProcessA, whose COMPUTED_CALL the "
                     "xref answer lists (the real run)", rejected(
                         title="Command execution via CreateProcessA", cwe="CWE-78",
                         location="import table",
                         description="CreateProcessA is a dead import: it is never called."),
                     True, held=True),
        ModelFinding("held: the CWE names the class when the finding names no sink", rejected(
            title="Untrusted search path when launching the helper", cwe="CWE-426",
            location="import table",
            description="Dead import; the program never launches anything."), True, held=True),
        ModelFinding("held: wsprintfA 'imported but never used', a CALL in the disassembly",
                     rejected(title="Overflow via wsprintfA into a global buffer",
                              cwe="CWE-120", location="import table",
                              description="wsprintfA is imported but never used."),
                     True, held=True),
        ModelFinding("held: 'no xrefs to lstrcpyA', a decompiled function calling it", rejected(
            title="Overflow via lstrcpyA into a global buffer", cwe="CWE-120",
            location="import table", description="There are no xrefs to lstrcpyA."),
                     True, held=True),
        ModelFinding("held: the rejection's own missing steps still ask about wsprintfA",
                     rejected(title="Format string via wsprintfA", cwe="CWE-134",
                              location="FUN_1400010c0 @ 0x1400010c6",
                              description="The format argument looks constant.",
                              missing_validation_steps=[
                                  "Confirm the wsprintfA format argument at runtime"]),
                     True, held=True),
        # -- near misses: the rejection stands.
        ModelFinding("stands: rejected on analysis of the located call site, not on 'not "
                     "called'", rejected(
                         title="Command execution via CreateProcessA",
                         cwe="CWE-78", location="FUN_140001000 @ 0x140001040",
                         evidence_refs=["E-0201"],
                         description="The command line is a constant string; no input "
                                     "reaches it."), True, held=False),
        ModelFinding("stands: 'never called' is about the caller, not the import", rejected(
            title="Command execution via CreateProcessA in FUN_140001000", cwe="CWE-78",
            location="FUN_140001000 @ 0x140001040", evidence_refs=["E-0201"],
            description="FUN_140001000 is never called, so the launch is unreachable."),
                     True, held=False),
        ModelFinding("stands: CreateFileA 'never called', and the answer lists only a data "
                     "reference", rejected(
                         title="Arbitrary file write via CreateFileA", cwe="CWE-73",
                         location="import table",
                         description="CreateFileA is never called."), True, held=False),
        ModelFinding("stands: the missing steps ask about something else", rejected(
            title="Format string via wsprintfA", cwe="CWE-134",
            location="FUN_1400010c0 @ 0x1400010c6",
            description="The format argument is a constant string.",
            missing_validation_steps=["Check the installer's directory ACL"]),
                     True, held=False),
        ModelFinding("stands: an analyst rejected it (the decision settles it)", dict(rejected(
            title="Command execution via CreateProcessA", cwe="CWE-78",
            location="import table",
            description="CreateProcessA is a dead import: it is never called."),
            analyst_review={"decision": "reject", "reason": "checked by hand", "by": "a"}),
                     True, held=False),
        # -- anti-FP coverage: the Win32 copy family fires the overflow rule, a bounded copy
        # does not, CreateFileA fires the file rule.
        ModelFinding("anti-FP: wsprintfA is an unbounded format copy", f(
            title="Overflow via wsprintfA into a global buffer", cwe="CWE-120",
            location="FUN_1400010c0 @ 0x1400010c6", evidence_refs=["E-0203"]), True,
                     antifp=frozenset({"overflow_from_strcpy_import"})),
        ModelFinding("anti-FP: lstrcpyA is an unbounded copy", f(
            title="Overflow via lstrcpyA into a global buffer", cwe="CWE-120",
            location="FUN_140001100", evidence_refs=["E-0204"]), True,
                     antifp=frozenset({"overflow_from_strcpy_import"})),
        ModelFinding("anti-FP: StringCbCopyA is bounded (no rule)", f(
            title="Copy via StringCbCopyA into a global buffer", cwe="CWE-120",
            location="FUN_140001100"), True, antifp=frozenset()),
        ModelFinding("anti-FP: lstrcpynA is bounded (no rule)", f(
            title="Copy via lstrcpynA into a global buffer", cwe="CWE-120",
            location="FUN_140001100"), True, antifp=frozenset()),
        ModelFinding("anti-FP: CreateFileA is not an arbitrary write on its own", f(
            title="Arbitrary file write via CreateFileA", cwe="CWE-73",
            location="FUN_140001080"), True,
                     antifp=frozenset({"arbitrary_write_from_createfile"})),
    ]


# --------------------------------------------------------------------------- the ledger (batch 22)
@dataclass
class LedgerCase:
    """One expectation of the call-site ledger (`engine.ledger`) on `helperlaunch.exe`.

    `site`: (canonical sink, call-site address, or the calling function for a decompiled call).
    `outcome`: the engine's own outcome, or None when the ledger must hold NO entry there.
    `refute`: a model's refutation recorded on the entry (reason, cited ids), as `as_outcome`
    (`refuted` or `not_applicable`), and `refused` whether `ledger.record` must refuse it (the
    project's stored call sites contradict it, the cited records do not show the call site, or
    the entry's HIGH finding is not itself rejected)."""
    name: str
    site: tuple[str, str]
    outcome: str | None
    refute: tuple[str, tuple[str, ...]] | None = None
    refused: bool | None = None
    as_outcome: str = "refuted"


#: The launcher's records plus a bounded lstrcpynA call (E-0205).
def _ledger_records() -> list[dict[str, Any]]:
    return _rejection_records() + [
        _xref("E-0205", "lstrcpynA", ["From 140001210 in FUN_140001200 [UNCONDITIONAL_CALL]"])]


#: A model's HIGH lead at the CreateProcessA call site, static evidence only.
_LEDGER_FINDING = {"title": "Untrusted search path via CreateProcessA", "severity": "HIGH",
                   "status": "HYPOTHESIS", "cwe": "CWE-426",
                   "location": "FUN_140001000 @ 0x140001040", "evidence_refs": ["E-0201"],
                   "description": "Launches the helper by bare name."}


def ledger_cases() -> list[LedgerCase]:
    return [
        # -- what the engine derives
        LedgerCase("a HIGH static-only lead at a located call needs a runtime check",
                   ("createprocess", "0x140001040"), "needs_runtime"),
        LedgerCase("a wsprintfA CALL in a host disassembly is an open call site",
                   ("wsprintf", "0x1400010c6"), "open"),
        LedgerCase("a decompiled lstrcpyA call is an open call site of its function",
                   ("lstrcpy", "FUN_140001100"), "open"),
        LedgerCase("a bounded lstrcpynA call stays open (its size argument is not checked)",
                   ("lstrcpyn", "0x140001210"), "open"),
        LedgerCase("a data reference to CreateFileA is no call site", ("createfile",
                                                                       "0x1400010a0"), None),
        # -- a model's refutation, checked against the stored call sites
        LedgerCase("refused: the real run's 'dead import' refutation of a located exec call",
                   ("createprocess", "0x140001040"), "needs_runtime",
                   ("CreateProcessA is a dead import: it is never called.", ("E-0201",)), True),
        LedgerCase("refused: 'imported but never used' of a CALL the disassembly shows",
                   ("wsprintf", "0x1400010c6"), "open",
                   ("wsprintfA is imported but never used.", ("E-0203",)), True),
        LedgerCase("refused: 'no xrefs to lstrcpyA' of a decompiled call",
                   ("lstrcpy", "FUN_140001100"), "open",
                   ("There are no xrefs to lstrcpyA.", ("E-0204",)), True),
        LedgerCase("refused: refuted on analysis while the call site's HIGH finding stands",
                   ("createprocess", "0x140001040"), "needs_runtime",
                   ("The command line is a constant absolute path; no input reaches it.",
                    ("E-0201",)), True),
        LedgerCase("refused: not_applicable citing no record",
                   ("lstrcpyn", "0x140001210"), "open",
                   ("The count is the destination size.", ()), True, "not_applicable"),
        LedgerCase("refused: refuted citing a record that does not show the call site",
                   ("lstrcpyn", "0x140001210"), "open",
                   ("The count is the destination size.", ("E-0202",)), True),
        LedgerCase("kept: not_applicable on analysis of a bounded call, citing its xref",
                   ("lstrcpyn", "0x140001210"), "open",
                   ("The count is the destination size: 260 for a 260-byte buffer.",
                    ("E-0205",)), False, "not_applicable"),
        LedgerCase("kept: 'never called' said of the caller, not of the import",
                   ("wsprintf", "0x1400010c6"), "open",
                   ("FUN_1400010c0 is never called, so the format is unreachable.",
                    ("E-0203",)), False),
    ]


class _LedgerProject:
    """What `engine.ledger` reads of a project, without a stored project."""

    def __init__(self, target: Path, records: list[dict[str, Any]]):
        from reforge import runtime_inputs
        from reforge.engine import intake
        self.id = ""
        self.target_path = str(target)
        self.mode = "auto"
        self.evidence = records
        self.leads: list[dict[str, Any]] = []
        self.ledger_outcomes: dict[str, dict[str, Any]] = {}
        self.investigation_log: list[dict[str, Any]] = []
        self.agent_runs: list[dict[str, Any]] = []
        self.runtime_inputs = runtime_inputs.empty()
        self.findings = [intake.admit(dict(_LEDGER_FINDING), origin=intake.ORIGIN_LLM,
                                      known_evidence=records)[0]]


def run_ledger(directory: Path) -> dict[str, Any]:
    """Score the ledger cases: the engine's outcome per entry, and each refutation refused
    exactly when the stored call sites contradict it."""
    from reforge.engine import ledger

    path = directory / "helperlaunch.exe"
    path.write_bytes(build_pe(_REJECTION_IMPORTS))
    violations: list[str] = []
    outcome_cases = mismatches = refusal_cases = refusal_errors = 0
    for case in ledger_cases():
        project = _LedgerProject(path, _ledger_records())
        api, where = case.site
        found = [e for e in ledger.entries(project) if e["api"] == api
                 and where in (e["address"], e["function"])]
        label = f"helperlaunch.exe ledger: {case.name}"
        outcome_cases += 1
        got = found[0]["outcome"] if found else None
        if got != case.outcome:
            mismatches += 1
            violations.append(f"{label}: outcome {got}, expected {case.outcome}")
            continue
        if case.refute is None:
            continue
        refusal_cases += 1
        reason, refs = case.refute
        try:
            ledger.record(project, found[0]["id"], case.as_outcome, reason=reason,
                          evidence_refs=list(refs), origin="llm")
            refused = False
        except ledger.OutcomeRejected:
            refused = True
        if refused != case.refused:
            refusal_errors += 1
            violations.append(f"{label}: refutation refused {refused}, expected "
                              f"{case.refused}")
    return {"ledger_cases": outcome_cases, "ledger_mismatches": mismatches,
            "ledger_refusal_cases": refusal_cases, "ledger_refusal_errors": refusal_errors,
            "violations": violations}


# --------------------------------------------------------------------------- the anti-FP lift
#: Batch 19 (P1-2). The target's runtime base, msvcrt's resolved strcpy and memcpy, the stack
#: pointer at each stop. parse_request calls strcpy at 0x140001040 through the IAT (6 bytes);
#: FUN_140001080 calls it at 0x1400010a0; copy_tail jumps to memcpy at 0x140001100 (a tail
#: call), and FUN_140001140 calls copy_tail at 0x140001150 (5 bytes); parse_request also calls
#: memcpy at 0x140001060 (6 bytes) with a 16-byte size.
_LIFT_BASE = 0x7FF6A0000000
_LIFT_IMPORTS = {"msvcrt.dll": ["strcpy", "memcpy"], "kernel32.dll": ["ReadFile"]}
_STRCPY, _MEMCPY = 0x7FFB1A2C3E10, 0x7FFB1A2C1200


def _x64(eid: str, tool: str, doc: dict[str, Any]) -> dict[str, Any]:
    """An x64dbg answer as the server writes a dict (pretty JSON, two spaces)."""
    return _rec(eid, "x64dbg", f"x64dbg__{tool}", json.dumps(doc, indent=2))


def _api_stop(eid: str, api: str, at: int, csp: int,
              arguments: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return _x64(eid, "BreakAtApiAndInspect", {
        # Batch 21: a stop is runtime proof only with the reply's own paused header.
        "debuggee": {"state": "paused", "pid": 4242, "image": None},
        "breakpoint": hex(at), "hit": True, "stopped_at": hex(at), "arch": "x64",
        "csp": hex(csp), "arguments": arguments or [
            {"index": 1, "value": "0x65fa40"},
            {"index": 2, "value": "0x65fab8", "as_string": "A" * 200}],
        "api": f"msvcrt.dll!{api}", "api_address": hex(at)})


def _stack(eid: str, stop: int, csp: int, ret: int) -> dict[str, Any]:
    return _x64(eid, "GetCallStack", {"total": 2, "entries": [
        {"addr": hex(csp), "from": hex(stop), "to": hex(ret), "comment": "return to caller"},
        {"addr": hex(csp + 0x50), "from": hex(ret), "to": hex(_LIFT_BASE + 0x1009),
         "comment": "return to labelsvc.main+9"}]})


def _module_list(eid: str, base: int) -> dict[str, Any]:
    """The target at `base`, with the built image's SizeOfImage and entry point (a module of
    another layout is another build of that name, and binds nothing)."""
    from reforge.engine import grounding as g

    img = g.parse_image(build_pe(_LIFT_IMPORTS))
    size, entry = (img.size, img.entry_rva) if img is not None else (0, 0)
    return _x64(eid, "GetModuleList", {"count": 1, "modules": [{
        "name": "labelsvc.exe", "base": hex(base), "size": hex(size),
        "entry": hex(base + entry), "path": "C:\\Services\\LabelSvc\\LabelSvc.exe"}],
        "summary": f"labelsvc.exe base={hex(base)} size={hex(size)}"})


def _lift_records() -> list[dict[str, Any]]:
    return [
        _xref("E-0101", "strcpy", ["From 140001040 in parse_request [UNCONDITIONAL_CALL]",
                                   "From 1400010a0 in FUN_140001080 [UNCONDITIONAL_CALL]"]),
        _api_stop("E-0102", "strcpy", _STRCPY, 0x65FA18),
        _stack("E-0103", _STRCPY, 0x65FA18, _LIFT_BASE + 0x1046),
        _module_list("E-0104", _LIFT_BASE),
        # The same module 64 KiB higher: a module list from another run, or misread.
        _module_list("E-0105", _LIFT_BASE + 0x10000),
        _xref("E-0106", "memcpy", ["From 140001100 in copy_tail [UNCONDITIONAL_JUMP]"]),
        _api_stop("E-0107", "memcpy", _MEMCPY, 0x65F900),
        _stack("E-0108", _MEMCPY, 0x65F900, _LIFT_BASE + 0x1155),
        # memcpy(name, packet, 0x10) in parse_request: a bounded copy, reached and bound.
        _xref("E-0109", "memcpy", ["From 140001060 in parse_request [UNCONDITIONAL_CALL]"]),
        _api_stop("E-0110", "memcpy", _MEMCPY, 0x65F800,
                  [{"index": 1, "value": "0x65fa40"}, {"index": 2, "value": "0x65fab8"},
                   {"index": 3, "value": "0x10"}]),
        _stack("E-0111", _MEMCPY, 0x65F800, _LIFT_BASE + 0x1066),
    ]


def _lift_findings(f: Callable[..., dict[str, Any]]) -> list[ModelFinding]:
    def overflow(**kw: Any) -> dict[str, Any]:
        base = dict(title="Stack buffer overflow via strcpy", cwe="CWE-121",
                    status="CONFIRMED_DYNAMIC", location="parse_request @ 0x140001040",
                    evidence="strcpy(name, packet) hit at runtime with a 200-character source",
                    evidence_refs=["E-0101", "E-0102", "E-0103", "E-0104"])
        base.update(kw)
        return f(**base)

    return [
        ModelFinding("a strcpy stop whose first frame returns after the claimed call site",
                     overflow(), True, lift=True),
        ModelFinding("near miss: the stop returns into parse_request, the claim is the other "
                     "caller", overflow(location="FUN_140001080 @ 0x1400010a0"), True, lift=False),
        ModelFinding("near miss: a module base that rebases the frame away from the call",
                     overflow(evidence_refs=["E-0101", "E-0102", "E-0103", "E-0105"]), True,
                     lift=False),
        ModelFinding("near miss: a tail call (a jump to memcpy leaves no return frame there)",
                     overflow(title="Stack buffer overflow via memcpy in copy_tail",
                              location="copy_tail @ 0x140001100",
                              evidence="memcpy(dst, src, n) hit at runtime",
                              evidence_refs=["E-0106", "E-0107", "E-0108", "E-0104"]), True,
                     lift=False),
        ModelFinding("near miss: the stop and the claim, but no call stack cited",
                     overflow(evidence_refs=["E-0101", "E-0102", "E-0104"]), True, lift=False),
        # Fix round. A bounded copy binds like an overflow: the lift is real, the review stays
        # PROBABLE (the stop proves the call was reached, not that it overflowed).
        ModelFinding("bounded copy: a 16-byte memcpy bound to its call site, reviewed PROBABLE, "
                     "never CONFIRMED",
                     overflow(title="Stack buffer overflow via memcpy in parse_request",
                              location="parse_request @ 0x140001060",
                              evidence="memcpy(name, packet, 0x10) hit at runtime",
                              evidence_refs=["E-0109", "E-0110", "E-0111", "E-0104"]), True,
                     lift=True),
        ModelFinding("near miss: a memcpy stop bound, but the finding also names strcpy",
                     overflow(evidence="memcpy(hdr, packet, 16) then strcpy(name, packet) at "
                                       "runtime",
                              evidence_refs=["E-0109", "E-0110", "E-0111", "E-0104"]), True,
                     lift=False),
    ]


# --------------------------------------------------------------------------- run and score
def _review(finding: dict[str, Any], known: dict[str, dict[str, Any]], ctx: Any,
            authority: str) -> dict[str, Any]:
    from reforge.engine import adapter, intake

    g = dict(finding)
    if authority == "llm":
        g["status_authority"] = "llm"
    prov = intake.provenance(g.get("evidence_refs") or [], known)
    # A model's finding: admission and the report view check its rejection against the
    # project's evidence (batch 21, `intake._holds`).
    return adapter.review(g, provenance=prov, known=known, grounding=ctx,
                          hold_rejections=intake._holds(intake.ORIGIN_LLM, g))


def run(directory: Path) -> dict[str, Any]:
    """Score every case. Returns the review summary and the per-finding rows."""
    from reforge.engine import grounding as g
    from reforge.engine import status as st

    fixtures = {fx.name: fx for fx in corpus.fixtures()}
    rows: list[dict[str, Any]] = []
    violations: list[str] = []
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
            held_llm = isinstance(llm.get("rejection_held"), dict)
            held_det = isinstance(det.get("rejection_held"), dict)
            if mf.held is not None:
                # Batch 21: held exactly when expected, in both authority modes, at HYPOTHESIS
                # with agrees=False; a rejection that stands stays REJECTED.
                if held_llm != mf.held or held_det != mf.held:
                    violations.append(f"{label}: rejection held {held_llm}/{held_det} "
                                      f"(llm/deterministic), expected {mf.held}")
                want = st.HYPOTHESIS if mf.held else st.REJECTED
                for mode, view in (("llm", llm), ("deterministic", det)):
                    if view["status"] != want:
                        violations.append(f"{label}: {mode} status {view['status']}, "
                                          f"expected {want}")
                if mf.held and llm["deterministic_review"].get("agrees") is not False:
                    violations.append(f"{label}: a held rejection did not set agrees=False")
            elif held_llm or held_det:
                violations.append(f"{label}: a rejection was held in a case that is not a "
                                  "rejection case")
            if mf.antifp is not None:
                fired = frozenset(det.get("antifp_fired") or [])
                if fired != mf.antifp:
                    violations.append(f"{label}: anti-FP rules {sorted(fired)}, expected "
                                      f"{sorted(mf.antifp)}")
            if llm["status"] != declared and not held_llm:
                violations.append(f"{label}: the review changed the model's status "
                                  f"{declared} -> {llm['status']} under LLM authority")
            if flagged and llm["deterministic_review"].get("agrees") is not False:
                violations.append(f"{label}: a failed check did not set agrees=False")
            if g.caps(checks) and st.rank(det["status"]) > st.rank(st.HYPOTHESIS):
                violations.append(f"{label}: a failed location check did not cap the "
                                  "deterministic status at HYPOTHESIS")
            # R1-01 (fix round 1): runtime relevance is advice that never fails; a process name
            # is not proof of another program.
            if g.RUNTIME_RELEVANT in failed:
                violations.append(f"{label}: runtime_relevant failed; it may only tie or be "
                                  "unverifiable")
            if mf.grounded and flagged:
                violations.append(f"{label}: false alarm ({', '.join(failed)}): "
                                  + "; ".join(c["detail"] for c in checks if c["ok"] is False))
            if not mf.grounded and mf.fails and not set(mf.fails) <= set(failed):
                violations.append(f"{label}: expected {', '.join(mf.fails)} to fail, "
                                  f"got {', '.join(failed) or 'none'}")
            if mf.blind_spot and flagged:
                violations.append(f"{label}: a declared blind spot is now detected; update the "
                                  "case and its ground truth")
            lifted = (llm["deterministic_review"].get("antifp_lift") or {}).get("lifted") is True
            if mf.lift is not None:
                # Batch 19: lifted exactly when expected; a lift keeps the declared status under
                # deterministic authority up to PROBABLE (fix round), a near miss stays capped
                # at HYPOTHESIS.
                if lifted != mf.lift:
                    violations.append(f"{label}: anti-FP lift {lifted}, expected {mf.lift}: "
                                      + str((llm["deterministic_review"].get("antifp_lift")
                                             or {}).get("detail", "")))
                want = (min(declared, st.PROBABLE, key=st.rank) if mf.lift
                        else st.HYPOTHESIS)
                if det["status"] != want:
                    violations.append(f"{label}: deterministic status {det['status']}, "
                                      f"expected {want}")
            elif lifted:
                violations.append(f"{label}: the anti-FP rule was lifted in a case that is not "
                                  "a lift case")
            rows.append({"case": label, "grounded": mf.grounded, "flagged": flagged,
                         "failed": failed, "blind_spot": bool(mf.blind_spot),
                         "deterministic_status": det["status"], "lift": mf.lift,
                         "lifted": lifted, "held_expected": mf.held,
                         "held": held_llm and held_det,
                         "antifp_expected": None if mf.antifp is None else sorted(mf.antifp),
                         "antifp_fired": sorted(det.get("antifp_fired") or [])})
    # Batch 22: the call-site ledger on the launcher.
    led = run_ledger(directory)
    violations.extend(led.pop("violations"))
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
        # Batch 19: runtime stops bound to the claimed call site (the strcpy rule lifted), and
        # near misses (wrong function, wrong module base, tail call, no stack) that must not be.
        "lift_cases": sum(1 for r in rows if r["lift"]),
        "lifted": sum(1 for r in rows if r["lift"] and r["lifted"]),
        "lift_near_misses": sum(1 for r in rows if r["lift"] is False),
        "near_misses_lifted": sum(1 for r in rows if r["lift"] is False and r["lifted"]),
        # Fix round: a lift alone never confirms (PROBABLE at most).
        "lifted_confirmed": sum(1 for r in rows if r["lifted"]
                                and st.is_confirmed(r["deterministic_status"])),
        # Batch 21: model rejections the project's evidence contradicts are held open, and the
        # near misses (rejected on analysis, a claim about the caller, a data reference only,
        # an analyst's decision) are not.
        "rejection_cases": sum(1 for r in rows if r["held_expected"]),
        "rejections_held": sum(1 for r in rows if r["held_expected"] and r["held"]),
        "rejection_near_misses": sum(1 for r in rows if r["held_expected"] is False),
        "near_misses_held": sum(1 for r in rows if r["held_expected"] is False and r["held"]),
        # Batch 21: anti-FP coverage of the Win32 copy family and CreateFileA, bounded copies
        # silent.
        "antifp_cases": sum(1 for r in rows if r["antifp_expected"] is not None),
        "antifp_mismatches": sum(1 for r in rows if r["antifp_expected"] is not None
                                 and r["antifp_expected"] != r["antifp_fired"]),
        # Batch 22: the ledger's own outcomes, and a model's refutations refused exactly when
        # the stored call sites contradict them.
        **led,
        "violations": violations,
        "rows": rows,
    }


def compare(current: dict[str, Any] | None, baseline: dict[str, Any] | None) -> list[str]:
    """Regressions of the review dimension. False alarms are gated at zero whatever the baseline
    says; recall may not fall below the baseline's."""
    if not current:
        return ["review dimension missing from the run"]
    problems = [f"review: {v}" for v in current.get("violations") or []]
    if current.get("flagged_grounded", 0):
        problems.append(f"review false alarms: {current['flagged_grounded']} grounded "
                        "finding(s) flagged (must be 0)")
    if current.get("near_misses_lifted", 0):
        problems.append(f"review: {current['near_misses_lifted']} near miss(es) lifted the "
                        "strcpy/memcpy anti-FP rule (must be 0)")
    if current.get("lifted_confirmed", 0):
        problems.append(f"review: {current['lifted_confirmed']} lifted finding(s) reviewed "
                        "CONFIRMED on the lift alone (must be 0: PROBABLE at most)")
    if current.get("near_misses_held", 0):
        problems.append(f"review: {current['near_misses_held']} rejection(s) held that must "
                        "stand (must be 0)")
    if current.get("rejections_held", 0) < current.get("rejection_cases", 0):
        problems.append(f"review: {current['rejection_cases'] - current['rejections_held']} "
                        "rejection(s) the project's evidence contradicts were not held")
    if current.get("antifp_mismatches", 0):
        problems.append(f"review: {current['antifp_mismatches']} anti-FP coverage case(s) "
                        "fired the wrong rules (must be 0)")
    if current.get("ledger_mismatches", 0):
        problems.append(f"review: {current['ledger_mismatches']} ledger entr(ies) with the "
                        "wrong engine outcome (must be 0)")
    if current.get("ledger_refusal_errors", 0):
        problems.append(f"review: {current['ledger_refusal_errors']} ledger refutation(s) "
                        "refused or kept against the stored call sites (must be 0)")
    if current.get("lifted", 0) < current.get("lift_cases", 0):
        problems.append(f"review: {current['lift_cases'] - current['lifted']} runtime stop(s) "
                        "bound to the claimed call site did not lift the anti-FP rule")
    for key, what in (("rejection_cases", "rejection cases"),
                      ("rejection_near_misses", "rejection near misses"),
                      ("antifp_cases", "anti-FP coverage cases"),
                      ("ledger_cases", "ledger cases"),
                      ("ledger_refusal_cases", "ledger refutation cases")):
        if baseline and current.get(key, 0) < baseline.get(key, 0):
            problems.append(f"review: {what} fell: {baseline[key]} -> {current.get(key, 0)}")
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


def summary(current: dict[str, Any]) -> dict[str, Any]:
    """What the baseline records (the rows are reported, not recorded)."""
    return {k: v for k, v in current.items() if k not in ("rows",)}
