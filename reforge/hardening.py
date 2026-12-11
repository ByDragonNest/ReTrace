"""Binary hardening / exploit-mitigation audit (checksec for PE and ELF).

Deterministic, offline. For a benign-binary vuln audit this frames the exploitability
of any memory-corruption finding: a stack overflow is far more dangerous with no /GS
cookie and no DEP/ASLR. Produces a mitigations table + CWE findings for the gaps.
"""
import struct
from typing import Any, Dict, List, Optional

# PE DllCharacteristics bits
_DYNAMICBASE = 0x0040      # ASLR
_FORCE_INTEGRITY = 0x0080
_NX_COMPAT = 0x0100        # DEP
_NO_ISOLATION = 0x0200
_NO_SEH = 0x0400
_HIGH_ENTROPY_VA = 0x0020  # 64-bit ASLR
_GUARD_CF = 0x4000         # Control Flow Guard
_RELOCS_STRIPPED = 0x0001  # FILE_HEADER.Characteristics
_FILE_DLL = 0x2000


def _f(name, sev, status, cwe, desc, reco=None, evidence="", location=""):
    """A missing-mitigation finding. `evidence` says what was read and where (the field, its
    value and its file offset, or the program header); `location` names the structure."""
    return {"title": name, "severity": sev, "status": status, "vuln_type": "hardening",
            "cwe": cwe, "evidence_source": "binary headers", "evidence_type": "mitigation flags",
            "location": location or "PE/ELF headers",
            "evidence": evidence or "Security flag absent from the binary's headers (checksec).",
            "description": f"{name}: the mitigation does not appear to be active in the analyzed binary.",
            "plain": ("This is a standard security protection that this program has not enabled. By "
                      "itself it is not a hole, but it is like leaving a door without a deadbolt: if "
                      "another defect exists, it becomes much easier for an attacker to exploit it."),
            "impact": desc,
            "recommendation": reco or ("Enable the mitigation in the toolchain (for MSVC: /GS, /DYNAMICBASE, "
                "/NXCOMPAT, /guard:cf, /SAFESEH) and re-verify with checksec. By itself it does not "
                "introduce a vulnerability, but it amplifies the exploitability of any memory corruption.")}


#: Architecture labels, shared by the PE and ELF audits; they reach the report's mitigations
#: heading, so a label is read from the machine field, never inferred from the word size (a 32-bit
#: ARM ELF used to be reported as x86, an ARM64 PE as x86_64).
UNKNOWN_ARCH = "unknown"
#: IMAGE_FILE_HEADER.Machine -> label.
_PE_ARCH = {0x014C: "x86", 0x8664: "x86_64", 0x01C0: "ARM", 0x01C2: "ARM", 0x01C4: "ARM",
            0xAA64: "ARM64"}
_PE_64BIT = {0x8664, 0xAA64}
#: ELF e_machine -> label (System V gABI, "Machine" table).
_ELF_ARCH = {3: "x86", 62: "x86_64", 40: "ARM", 183: "ARM64", 8: "MIPS", 10: "MIPS",
             20: "PPC", 21: "PPC64", 243: "RISC-V"}


def pe_arch(machine: int) -> str:
    """The architecture label of a PE `FILE_HEADER.Machine` value; `unknown` outside `_PE_ARCH`."""
    return _PE_ARCH.get(machine, UNKNOWN_ARCH)


def elf_arch(data: bytes) -> str:
    """The architecture label of an ELF image from its `e_machine` (offset 18, 2 bytes, in the
    byte order EI_DATA declares). `unknown` for a machine outside `_ELF_ARCH`, an EI_DATA that is
    neither little- (1) nor big-endian (2), or a header too short to hold the field: the label is
    read from hostile input and must not guess."""
    if len(data) < 20 or data[:4] != b"\x7fELF" or data[5] not in (1, 2):
        return UNKNOWN_ARCH
    machine = struct.unpack_from("<H" if data[5] == 1 else ">H", data, 18)[0]
    return _ELF_ARCH.get(machine, UNKNOWN_ARCH)


#: IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR (the CLR header of a .NET image) and the flag that says
#: the image holds IL only. sizeof(IMAGE_COR20_HEADER) is 72; its `Flags` field is at offset 16.
_COM_DESCRIPTOR = 14
_COR20_SIZE = 72
_COMIMAGE_FLAGS_ILONLY = 0x00000001
#: Mitigations a compiler emits into NATIVE code. An IL-only assembly has none (the JIT, not the
#: C/C++ compiler, produces its machine code), so their absence from its headers says nothing.
_NATIVE_CODE_MITIGATIONS = ("Stack canary (/GS)", "Control Flow Guard", "SafeSEH")


def _at(offset: Optional[int]) -> str:
    """` at file offset 0x..`, or nothing when the offset is not known. Never `@ 0x..`: a
    location ending in `@ <address>` reads as a call site (`leads.callsite_of`)."""
    return f" at file offset 0x{offset:X}" if offset is not None else ""


def _field_offset(structure, field: str) -> Optional[int]:
    try:
        return structure.get_field_absolute_offset(field)
    except Exception:  # noqa: BLE001 - a structure pefile could not place
        return None


def _struct_offset(structure) -> Optional[int]:
    try:
        return structure.get_file_offset()
    except Exception:  # noqa: BLE001
        return None


def clr_header(pe) -> Optional[Dict[str, Any]]:
    """The CLR header of a .NET image, or None: {rva, offset, flags, il_only}.

    Read by hand from the COM descriptor directory (not through pefile's .NET parser) and only
    believed when it is whole and says it is a COR20 header (`cb` == 72): a stray directory entry
    must not silence native-code findings."""
    try:
        entry = pe.OPTIONAL_HEADER.DATA_DIRECTORY[_COM_DESCRIPTOR]
    except (AttributeError, IndexError):
        return None
    if not entry.VirtualAddress or entry.Size < _COR20_SIZE:
        return None
    try:
        raw = pe.get_data(entry.VirtualAddress, _COR20_SIZE)
        offset = pe.get_offset_from_rva(entry.VirtualAddress)
    except Exception:  # noqa: BLE001 - an unmapped RVA is "no readable header"
        return None
    if len(raw) < _COR20_SIZE or struct.unpack_from("<I", raw, 0)[0] != _COR20_SIZE:
        return None
    flags = struct.unpack_from("<I", raw, 16)[0]
    return {"rva": entry.VirtualAddress, "offset": offset, "flags": flags,
            "il_only": bool(flags & _COMIMAGE_FLAGS_ILONLY)}


# --------------------------------------------------------------------------
def _audit_pe(data: bytes) -> Dict[str, Any]:
    import pefile
    pe = pefile.PE(data=data, fast_load=True)
    pe.parse_data_directories(directories=[
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG"],
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]])

    machine = pe.FILE_HEADER.Machine
    is64 = machine in _PE_64BIT
    dc = pe.OPTIONAL_HEADER.DllCharacteristics
    file_chars = pe.FILE_HEADER.Characteristics
    relocs_stripped = bool(file_chars & _RELOCS_STRIPPED)
    is_dll = bool(file_chars & _FILE_DLL)

    lc = getattr(pe, "DIRECTORY_ENTRY_LOAD_CONFIG", None)
    lcs = lc.struct if lc else None
    security_cookie = getattr(lcs, "SecurityCookie", 0) if lcs else 0
    seh_count = getattr(lcs, "SEHandlerCount", 0) if lcs else 0
    seh_table = getattr(lcs, "SEHandlerTable", 0) if lcs else 0
    guard_flags = getattr(lcs, "GuardFlags", 0) if lcs else 0

    try:
        sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
        signed = sec_dir.Size > 0
    except Exception:
        sec_dir, signed = None, False

    aslr = bool(dc & _DYNAMICBASE)
    aslr_effective = aslr and not relocs_stripped
    dep = bool(dc & _NX_COMPAT)
    gs = bool(security_cookie)
    cfg = bool(dc & _GUARD_CF) or bool(guard_flags & 0x100)
    high_entropy = bool(dc & _HIGH_ENTROPY_VA)
    safeseh = (not is64) and (seh_count > 0 and seh_table != 0) and not (dc & _NO_SEH)
    no_seh = bool(dc & _NO_SEH)

    # An IL-only .NET assembly has no native code: /GS, CFG and SafeSEH are properties of code a
    # C/C++ compiler emitted, and their absence from its headers is not a gap. DEP, ASLR,
    # high-entropy ASLR and the signature are properties of the image and are still audited.
    # A mixed-mode (C++/CLI) assembly does not set the flag and is audited like any native image.
    clr = clr_header(pe)
    il_only = bool(clr and clr["il_only"])
    not_applicable: List[Dict[str, str]] = []

    # Where each verdict was read, for the evidence of a gap: the field, its value, its offset.
    dc_off = _field_offset(pe.OPTIONAL_HEADER, "DllCharacteristics")
    dc_loc = "PE optional header, DllCharacteristics" + _at(dc_off)
    dc_ev = f"DllCharacteristics=0x{dc:04X}{_at(dc_off)}"

    def bit_clear(name: str, bit: int) -> str:
        return f"{dc_ev}: {name} (0x{bit:04X}) is clear."

    lc_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY[
        "IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG"]]
    if lcs:
        lc_loc = "PE LoadConfig directory" + _at(_struct_offset(lcs))
        no_lc = ""
    else:
        lc_loc = "PE data directory LOAD_CONFIG (index 10)" + _at(_struct_offset(lc_dir))
        no_lc = (f"Data directory LOAD_CONFIG (index 10){_at(_struct_offset(lc_dir))} holds "
                 f"RVA 0x{lc_dir.VirtualAddress:X}, size {lc_dir.Size}: the image has no "
                 "LoadConfig directory.")
    if no_seh:
        seh_ev = f"{dc_ev}: NO_SEH (0x0400) is set, the image declares no SEH handler."
    elif lcs:
        seh_ev = (f"LoadConfig SEHandlerTable=0x{seh_table:X}"
                  f"{_at(_field_offset(lcs, 'SEHandlerTable'))}, SEHandlerCount={seh_count}: "
                  "no SafeSEH handler table.")
    else:
        seh_ev = no_lc
    cfg_ev = bit_clear("GUARD_CF", _GUARD_CF)[:-1] + (
        f"; LoadConfig GuardFlags=0x{guard_flags:X}{_at(_field_offset(lcs, 'GuardFlags'))} "
        "(CF_INSTRUMENTED 0x100 clear)." if lcs and hasattr(lcs, "GuardFlags")
        else "; no LoadConfig GuardFlags field." if lcs else "; the image has no LoadConfig.")
    if aslr and relocs_stripped:
        fc_off = _field_offset(pe.FILE_HEADER, "Characteristics")
        aslr_ev = (f"{dc_ev}: DYNAMIC_BASE (0x0040) is set, but FILE_HEADER "
                   f"Characteristics=0x{file_chars:04X}{_at(fc_off)} has RELOCS_STRIPPED (0x0001): "
                   "the loader cannot relocate the image.")
    else:
        aslr_ev = bit_clear("DYNAMIC_BASE", _DYNAMICBASE)
    sec_off = _struct_offset(sec_dir) if sec_dir is not None else None
    sig_ev = (f"Data directory SECURITY (index 4){_at(sec_off)} holds RVA "
              f"0x{sec_dir.VirtualAddress:X}, size {sec_dir.Size}: no Authenticode signature is "
              "embedded." if sec_dir is not None else "The SECURITY data directory is not present.")

    mit = []
    findings = []

    def add(present, label, detail_on, detail_off, sev, cwe, evidence="", location=""):
        if il_only and label in _NATIVE_CODE_MITIGATIONS:
            not_applicable.append({
                "name": label,
                "reason": (f"IL-only .NET assembly (CLR header Flags=0x{clr['flags']:08X} at file "
                           f"offset 0x{clr['offset']:X}): no native code was compiled into it, "
                           "so this compiler mitigation does not apply.")})
            return
        mit.append({"name": label, "present": present,
                    "detail": detail_on if present else detail_off})
        if not present:
            findings.append(_f(f"Missing mitigation: {label}", sev, "CONFIRMED", cwe,
                               detail_off, evidence=evidence, location=location))

    add(dep, "DEP / NX", "Stack/heap are non-executable.",
        "DEP/NX absent: executable shellcode in stack/heap; increases the exploitability of overflows.",
        "MEDIUM", "CWE-693", bit_clear("NX_COMPAT", _NX_COMPAT), dc_loc)
    add(aslr_effective, "ASLR (DYNAMICBASE)", "Randomized loading.",
        ("ASLR absent: predictable addresses, ROP/ret2libc made easier."
         + (" (DYNAMICBASE is set but relocations are stripped → ASLR ineffective.)" if aslr and relocs_stripped else "")),
        "MEDIUM", "CWE-693", aslr_ev, dc_loc)
    add(gs, "Stack canary (/GS)", "Stack cookie present.",
        "No /GS: stack buffer overflows (CWE-121) are not detected at runtime — high exploitability.",
        "MEDIUM", "CWE-693",
        (f"LoadConfig SecurityCookie=0x{security_cookie:X}"
         f"{_at(_field_offset(lcs, 'SecurityCookie'))}: no /GS security cookie." if lcs
         else no_lc), lc_loc)
    add(cfg, "Control Flow Guard", "CFG active.",
        "CFG absent: no protection on control-flow integrity (indirect calls).",
        "LOW", "CWE-693", cfg_ev, dc_loc)
    if not is64:
        add(safeseh, "SafeSEH", "SEH handlers validated.",
            ("SafeSEH absent"
             + (" (module declares NO_SEH: no SEH handler)." if no_seh else ": SEH overwrite possible on handled crashes.")),
            "MEDIUM" if not no_seh else "LOW", "CWE-693", seh_ev, dc_loc if no_seh else lc_loc)
    if is64:
        add(high_entropy, "High-Entropy ASLR (64-bit)", "High-entropy ASLR.",
            "High-Entropy VA absent: reduced randomization space on 64-bit.", "LOW", "CWE-693",
            bit_clear("HIGH_ENTROPY_VA", _HIGH_ENTROPY_VA), dc_loc)
    add(signed, "Authenticode signature", "A signature is present (validity not verified).",
        "Unsigned binary: no guarantee of integrity/origin.", "LOW", "CWE-347", sig_ev,
        "PE data directory SECURITY (index 4)" + _at(sec_off))

    profile = {"format": "PE", "arch": pe_arch(machine),
               "kind": "DLL" if is_dll else "EXE", "relocs_stripped": relocs_stripped}
    if clr:
        profile["managed"] = "IL-only .NET assembly" if il_only else "mixed-mode .NET assembly"
    out = {"profile": profile, "mitigations": mit, "findings": findings}
    if not_applicable:
        out["not_applicable"] = not_applicable
    return out


# --------------------------------------------------------------------------
_PT_GNU_STACK = 0x6474E551
_PT_GNU_RELRO = 0x6474E552


def _audit_elf(data: bytes) -> Dict[str, Any]:
    # EI_CLASS and EI_DATA decide every later read. Anything but 1 or 2 is not an ELF this audit
    # can read: it used to be taken as 32-bit big-endian and audited anyway (while `elf_arch`
    # already said "unknown"), producing mitigation findings from bytes read in the wrong layout.
    if len(data) < 6 or data[4] not in (1, 2) or data[5] not in (1, 2):
        return {"error": "unsupported or invalid ELF: EI_CLASS and EI_DATA must each be 1 or 2"}
    ei_class = data[4]                      # 1=32, 2=64
    ei_data = data[5]                       # 1=LE, 2=BE
    en = "<" if ei_data == 1 else ">"
    is64 = ei_class == 2
    if len(data) < (64 if is64 else 52):
        return {"error": "truncated ELF: the file is shorter than its ELF header"}
    e_type = struct.unpack_from(en + "H", data, 16)[0]   # 2=EXEC, 3=DYN
    if is64:
        e_phoff, e_shoff = struct.unpack_from(en + "QQ", data, 32)
        e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from(en + "HHHH", data, 54)
    else:
        e_phoff, e_shoff = struct.unpack_from(en + "II", data, 28)
        e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from(en + "HHHH", data, 42)

    gnu_stack_x = None      # None = header absent
    gnu_stack_at = (0, 0, 0)  # (index, file offset, p_flags) of the GNU_STACK header read
    relro = False
    # The program-header table is read only as far as the file holds it (R2-25d). A header past
    # the end of the data, an entry size too small for a header, or extended numbering (e_phnum
    # 0xFFFF) leaves the table unread past that point: a GNU_STACK or GNU_RELRO header could be
    # in the part not read, so its absence is not known and is a coverage gap, never a finding.
    # One unreadable header used to raise and fail the whole audit.
    #
    # The file is CUT when what the loader reads is not in it: a program header, or a PT_LOAD
    # segment's bytes (p_offset + p_filesz). Then a symbol not found in it (the canary, FORTIFY)
    # may be in the part that is missing, and its absence is a coverage gap too. The
    # section-header table is not read by the loader, so a bogus e_shoff does not make a
    # loadable file "cut" (fix round 2, N4). A table that is merely unusable (a bad entry size, extended numbering) in
    # a whole file says nothing about the symbols, which are still scanned (fix round 1, S4/L6).
    min_entry = 56 if is64 else 32
    used = 8 if is64 else 28          # p_type and p_flags: the bytes of a header this audit reads
    table_whole = e_phnum < 0xFFFF and (e_phnum == 0 or (e_phoff > 0 and e_phentsize >= min_entry))
    cut = False
    for i in range(e_phnum if table_whole else 0):
        off = e_phoff + i * e_phentsize
        if off + used > len(data):
            table_whole, cut = False, True
            break
        p_type = struct.unpack_from(en + "I", data, off)[0]
        if is64:
            p_flags = struct.unpack_from(en + "I", data, off + 4)[0]
        else:
            p_flags = struct.unpack_from(en + "I", data, off + 24)[0]
        if p_type == _PT_GNU_STACK:
            gnu_stack_x = bool(p_flags & 0x1)        # X bit
            gnu_stack_at = (i, off, p_flags)
        elif p_type == _PT_GNU_RELRO:
            relro = True
        elif p_type == 1:                            # PT_LOAD: are its bytes in the file?
            if off + min_entry > len(data):
                cut = True
            else:
                p_off, p_filesz = (struct.unpack_from(en + "Q", data, off + 8)[0],
                                   struct.unpack_from(en + "Q", data, off + 32)[0]) if is64 else (
                    struct.unpack_from(en + "I", data, off + 4)[0],
                    struct.unpack_from(en + "I", data, off + 16)[0])
                cut = cut or p_off + p_filesz > len(data)
    coverage_gaps: List[str] = []
    if not table_whole:
        coverage_gaps.append(
            f"The program-header table (e_phoff 0x{e_phoff:x}, {e_phnum} entries of "
            f"{e_phentsize} bytes) could not be read whole from the file's {len(data)} bytes: "
            "GNU_STACK (NX) and GNU_RELRO (RELRO) were not found in the part read, so the absence "
            "of those headers is not known and is not reported.")
    if cut:
        coverage_gaps.append(
            f"The file ({len(data)} bytes) is shorter than its program headers say (a program "
            "header or a loaded segment lies past its end): the canary and "
            "FORTIFY symbols were not found in the part present, so their absence is not known "
            "and is not reported.")

    nx = gnu_stack_x is False                         # NX on only if GNU_STACK exists and not X
    pie = e_type == 3
    blob = data.lower()
    canary = b"__stack_chk_fail" in blob
    fortify = b"_chk" in blob and (b"__memcpy_chk" in blob or b"__printf_chk" in blob
                                   or b"__sprintf_chk" in blob or b"__strcpy_chk" in blob)

    mit, findings = [], []

    def add(present, label, detail_on, detail_off, sev, cwe, known=True, evidence="",
            location=""):
        if not known:
            return                    # not determined: a coverage gap, neither present nor absent
        mit.append({"name": label, "present": present,
                    "detail": detail_on if present else detail_off})
        if not present:
            findings.append(_f(f"Missing mitigation: {label}", sev, "CONFIRMED", cwe, detail_off,
                               evidence=evidence, location=location))

    # Where each verdict was read, for the evidence of a gap.
    table = (f"the program-header table at e_phoff 0x{e_phoff:X} ({e_phnum} entries of "
             f"{e_phentsize} bytes)")
    phdr_loc = f"ELF program headers (e_phoff 0x{e_phoff:X})"
    if gnu_stack_x:
        idx, off, flags = gnu_stack_at
        rwx = "".join(c if flags & bit else "-" for c, bit in (("R", 4), ("W", 2), ("X", 1)))
        nx_ev = (f"PT_GNU_STACK p_flags=0x{flags:X} ({rwx}) at phdr[{idx}], file offset "
                 f"0x{off:X}: the stack is executable.")
        nx_loc = f"ELF program header phdr[{idx}] (PT_GNU_STACK), file offset 0x{off:X}"
    else:
        nx_ev = (f"No PT_GNU_STACK among {table}: the loader maps the stack executable by "
                 "default.")
        nx_loc = phdr_loc
    types = {1: "ET_REL", 2: "ET_EXEC", 3: "ET_DYN", 4: "ET_CORE"}
    pie_ev = (f"e_type={e_type} ({types.get(e_type, 'unknown')}) at file offset 0x10"
              + (": the executable is linked at a fixed address." if e_type == 2 else
                 ": not a position-independent (ET_DYN) image."))

    # A GNU_STACK header that was read decides NX either way; its absence decides it only when
    # the whole table was read. The same for GNU_RELRO.
    add(nx, "NX (GNU_STACK)", "Stack is non-executable.",
        "Executable stack or GNU_STACK absent: shellcode in stack is possible.", "MEDIUM", "CWE-693",
        known=table_whole or gnu_stack_x is not None, evidence=nx_ev, location=nx_loc)
    add(pie, "PIE", "Position-independent executable (full ASLR).",
        "No-PIE: code base at a fixed address, ROP made easier.", "MEDIUM", "CWE-693",
        evidence=pie_ev, location="ELF header e_type, file offset 0x10")
    add(relro, "RELRO", "GNU_RELRO segment present (at least partial).",
        "No RELRO: writable GOT, GOT overwrite possible.", "MEDIUM", "CWE-693",
        known=table_whole or relro,
        evidence=f"No PT_GNU_RELRO among {table}: the GOT stays writable after relocation.",
        location=phdr_loc)
    # In a cut file a symbol not found may be in the part that is missing.
    add(canary, "Stack canary", "__stack_chk_fail detected.",
        "No canary detected: stack overflows are not detected at runtime (CWE-121).", "MEDIUM", "CWE-693",
        known=not cut or canary,
        evidence=f"__stack_chk_fail does not occur in the file's {len(data)} bytes.",
        location="ELF symbol names (whole file)")
    add(fortify, "FORTIFY_SOURCE", "*_chk functions detected.",
        "FORTIFY_SOURCE not detected: no bounds checks on libc str/mem functions.", "LOW", "CWE-693",
        known=not cut or fortify,
        evidence=("None of __memcpy_chk, __printf_chk, __sprintf_chk, __strcpy_chk occurs in the "
                  f"file's {len(data)} bytes."),
        location="ELF symbol names (whole file)")

    profile = {"format": "ELF", "arch": elf_arch(data), "bits": 64 if is64 else 32,
               "kind": "PIE" if pie else "EXEC",
               "note": "canary/FORTIFY detected heuristically from symbols"}
    out = {"profile": profile, "mitigations": mit, "findings": findings}
    if coverage_gaps:
        out["coverage_gaps"] = coverage_gaps
    return out


# --------------------------------------------------------------------------
def audit(path: str) -> Dict[str, Any]:
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError as e:
        return {"error": f"cannot read file: {e}"}
    try:
        if data[:2] == b"MZ":
            res = _audit_pe(data)
        elif data[:4] == b"\x7fELF":
            res = _audit_elf(data)
        else:
            return {"error": "unsupported format (expected PE 'MZ' or ELF)"}
    except Exception as e:  # noqa: BLE001
        return {"error": f"audit failed: {e}"}
    res["text"] = render(res)
    return res


def render(res: Dict[str, Any]) -> str:
    if "error" in res:
        return f"Hardening audit: {res['error']}"
    p = res["profile"]
    L = [f"## Mitigations ({p['format']} {p['arch']} {p['kind']})", "",
         "| Mitigation | Status | Notes |", "|---|---|---|"]
    for m in res["mitigations"]:
        L.append(f"| {m['name']} | {'✅' if m['present'] else '❌'} | {m['detail']} |")
    for m in res.get("not_applicable") or []:
        L.append(f"| {m['name']} | n/a | {m['reason']} |")
    missing = [f for f in res["findings"]]
    gaps = res.get("coverage_gaps") or []
    L.append("")
    if missing:
        L.append(f"**{len(missing)} missing mitigations** (see findings).")
    elif not gaps:
        L.append("All main mitigations are active.")
    for gap in gaps:
        L.append(f"Coverage gap: {gap}")
    return "\n".join(L)
