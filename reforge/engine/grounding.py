"""Grounded review: the facts a finding states, checked against the binary (W2-9).

ADR 0006 makes the deterministic engine the reviewer of the model's findings, and ADR 0007 §6
makes `deterministic_review` the only engine verdict. Until W2-9 that verdict was the status
lattice alone: nothing checked that the address, the function, the evidence, the CVSS band or the
CWE a finding states exist in, or fit, the target. A local model inventing `sub_99999999` or a
HIGH finding carrying a 5.3 vector went to the client unremarked.

This module is a set of offline checks over (finding, project evidence, `Context`). Each returns
`{"check", "ok", "detail"}` (plus a `reason` when it fails) with the concrete value it saw:

* `ok: True`  - the fact holds, and `detail` says where (section and RVA, evidence id, symbol);
* `ok: False` - the engine KNOWS the fact does not hold: every reading of the address is outside
  the image, the complete xref answer lists other call sites, the vector scores another band;
* `ok: None`  - not applicable, or unverifiable: anything the engine cannot see, or on which its
  sources disagree (no target, a section header and a segment that disagree, several readings
  of an address, a stripped symbol table, a truncated record, runtime API resolution, managed
  code, a runtime address). Unknown is never reported as wrong.

The checks:

1. `address_in_image`: every hex address in `location` maps into the image. Executability comes
   from what the loader uses: PE section characteristics, the ELF PT_LOAD segment (an ELF section
   header only names the address, and one that disagrees with its segment makes the answer
   unknown). A call site (`FUN_x @ 0x..`, `call 0x..`) must be code; `name @ 0x..` may label
   data. `rva 0x..`, `offset 0x..` and `module.ext+0x..` (the target's own module) are read as
   such; another module's address, `name+0x40`, `token 0x..` and `IL 0x..` are not addresses of
   the target. Every plausible reading is tried (preferred-base VA, RVA, Ghidra's default PIE
   base, a runtime base from a cited host x64dbg `GetModuleList`); readings that disagree, or a
   bare value that only maps as a file offset, are unknown. On a relocatable image an address
   outside it is unknown when a cited host runtime record or any cited host record contains it,
   when the location names another module, or when it has the shape of a 64-bit runtime address.
2. `function_known`: `FUN_`/`sub_` decode to code (Ghidra's PIE base first). A named function
   (`name(`, `name+0x`, `Class::method`, `pkg.Func`, `module!name`) is looked up in the exports,
   the ELF symbols (Itanium and MSVC names matched by their parts), the imports, the located
   callers, and the cited host tool records. A name that is in none of them fails only when the
   target has a complete ELF `.symtab`; a PE without debug symbols, a stripped ELF or a Rust v0
   binary never fails. A name next to any grounded address is a label, never a claim.
3. `callsite_located`: where a host Ghidra xref answer for a sink the finding names exists, the
   claimed address or function must be one of its call sites. It fails only when that answer was
   read whole and is complete (no pointer or data reference to the sink, no full page).
4. `evidence_is_tool_output`: a confirmed finding cites a tool record. Only records ReTrace's own
   host produced ground a claim; bridge-posted or unlabelled ones are unverifiable, not proof.
5. `evidence_relevant` (the ADR 0007 gap deferred here): the cited host tool records say
   something about the claim - its address in any form, its function or its sink. It fails only
   when every cited record is static code-tool output (Ghidra, the static baseline) read whole;
   a runtime record is not judged by address, and a decompilation covers addresses up to 0x10000
   past its function's entry. Rule 2 admits any host tool record, including one a background job
   wrote that the model never read; this check does not ask whether a record was read (ReTrace
   cannot know), it asks whether the record supports what is claimed.
6. `runtime_relevant` (R1-01): advice that is `ok: True` or `None`, never `False`. A cited host
   runtime record is tied to the claim when it observed the target's process (a Procmon event
   query or a Frida trace naming one of the target's names, a triage of the target), or an
   address it holds (breakpoint, stop, call-stack frame, fault, Frida caller) is the claimed
   address or function entry in some form, or it broke on or hooked a sink the finding names, or
   a frame's symbol names the claimed function. Anything else is unverifiable: another process
   name is not proof of another program (a filtered child process, a relaunch, an 8.3 or renamed
   file), function bounds are not known, an x64dbg record from before batch 21 (or one whose
   image the bridge could not read: a remote plugin) does not name its debuggee, and a capture
   does not say where it was taken. No status is lowered by it. Identity, not names (batch 18;
   x64dbg stops and reads since batch 21): a record whose server-verified image SHA-256
   (`evidence.runtime_identity`) is the target's is tied first; one whose identity is another program's ties by nothing and is listed so. The
   status is lowered by provenance (`intake.identity_bound`), when every cited host runtime
   record ran another program.
7. `cvss_consistent`: the stated vector parses strictly (`engine.cvss`), its score band is the
   declared severity (CVSS "NONE" is ReTrace's "INFO"), and `AV:N` on an executable has a network
   input in the imports (delay-loaded ones too) or the attack surface, or a cited capture. A
   library takes its input through its exports, so AV:N is not judged there. AV:L, PR and UI are
   not second-guessed.
8. `cwe_matches_sink`: memory corruption (CWE-119/120/121/122/787) fits a copy, unbounded-input,
   format, allocation or input sink; CWE-134 a printf-family sink; CWE-77/78/88 an exec sink;
   CWE-426/427 a load or exec sink. A sink counts when the finding names it or the binary
   imports it; a location naming only sinks of another class contradicts the CWE.

Besides the checks, `bind_runtime_callsite` (batch 19, P1-2) binds a cited host x64dbg stop on a
copy sink to the call site a finding claims: the stop's first call-stack frame, its return
address rebased with the cited module list, lands 2-7 bytes after the one host Ghidra call site
of that sink in the claimed function. `adapter.review` lifts the strcpy/memcpy anti-FP rule for
that finding only (every copy word with its own bound stop; PROBABLE at most); it is not a check
and never fails.

Advice, not a second judge (ADR 0006, 0007). `adapter.review` attaches the list as
`deterministic_review.grounding`; under LLM authority a failed check sets `agrees: False` and
leads the reasons, and the model's status stands. Under deterministic authority a failed
`address_in_image` or `function_known` caps a model-owned finding at HYPOTHESIS; an analyst's
finding is never capped. The `reason` of a failed check, which goes into `status_reasons` and
`status_capped_note`, is fixed wording with numbers ReTrace formats itself: names read from the
target stay in `detail`, which only the framed and escaped views render.

Every parser here reads target-derived bytes or text and is linear: bounded reads (no mmap: a
file truncated mid-parse cannot fault the process), bounded regexes with a left boundary, hard
caps on sections, symbols, names and text read, and per-record memoisation.
"""
from __future__ import annotations

import functools
import os
import re
import struct
import threading
from collections import OrderedDict
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from .. import evidence as _ev
from .. import runtime_plan as _rplan
from .. import sinks as _catalogue
from . import cvss

ADDRESS_IN_IMAGE = "address_in_image"
FUNCTION_KNOWN = "function_known"
CALLSITE_LOCATED = "callsite_located"
EVIDENCE_IS_TOOL_OUTPUT = "evidence_is_tool_output"
EVIDENCE_RELEVANT = "evidence_relevant"
RUNTIME_RELEVANT = "runtime_relevant"
CVSS_CONSISTENT = "cvss_consistent"
CWE_MATCHES_SINK = "cwe_matches_sink"
CHECKS = (ADDRESS_IN_IMAGE, FUNCTION_KNOWN, CALLSITE_LOCATED, EVIDENCE_IS_TOOL_OUTPUT,
          EVIDENCE_RELEVANT, RUNTIME_RELEVANT, CVSS_CONSISTENT, CWE_MATCHES_SINK)
#: Failures that cap a model's finding at HYPOTHESIS under deterministic authority: a location
#: that does not exist in the target cannot be the location of a confirmed vulnerability.
CAPPING = frozenset({ADDRESS_IN_IMAGE, FUNCTION_KNOWN})

#: Bounds. Every one of them is a cap on target-derived or model-written input.
MAX_CLAIMS = 16             # addresses / functions read from one location
MAX_DETAIL = 300            # characters of one check's detail
MAX_TOKEN = 80              # characters of a name quoted in a detail
MAX_TEXT = 256 * 1024       # characters of one evidence record read (beyond: "not read whole")
MAX_FINDING_TEXT = 20_000   # characters of title + location + evidence scanned for sinks
MAX_SECTIONS = 4096
MAX_SYMBOLS = 200_000       # named symbols kept
MAX_SYMBOL_ENTRIES = 1_000_000   # symbol-table entries read, named or not
MAX_NAME = 512              # bytes scanned for one name
MAX_STORED_NAME = 128       # characters of a name kept
MAX_IMAGE_READ = 256 * 1024 * 1024   # bytes of the target read for the image map
#: The demangled index (`_demangle_index`): every suffix of up to 16 parts of up to MAX_SYMBOLS
#: names would be millions of strings (a 30 MB ELF of 200k 16-part names: 5.8 million, about
#: 1.5 GB). Past either bound the index is cut and `ImageMap.demangled_complete` is False: a name
#: missing from it is then unknown, never absent.
MAX_DEMANGLED = 200_000          # entries kept
MAX_DEMANGLED_CHARS = 8 * 1024 * 1024   # characters kept, all entries together
#: The image cache is bounded by an estimate of what its maps hold (`_map_cost`), not only by
#: their count: one map of a large symbol table can hold tens of MB.
_IMAGE_CACHE_BYTES = 128 * 1024 * 1024
MAX_LISTED = 5              # call sites listed in a detail
MAX_CITED = 32              # host records read per finding (the rest are not read: unknown)
#: Lines in one xref answer at which the tool's page is assumed full (the bridge's default
#: limit is 100): a full page may hide more call sites.
_XREF_PAGE = 100
#: Ghidra's default image base for a position-independent ELF (x86-64; 0x10000 elsewhere).
_GHIDRA_PIE_BASES = (0x100000, 0x10000)
#: A 64-bit address at or above 4 GiB, in user space, outside a relocatable image: the shape of
#: an ASLR runtime address (Linux PIE 0x55.., Windows 0x7ff6.., a DLL at 0x18..), not a fact the
#: engine can refute without the runtime base.
_RUNTIME_LOW, _RUNTIME_HIGH = 0x100000000, 0x800000000000
#: An address this close to the preferred base (either side) is a claim about the image, not a
#: runtime address: an invented `0x140099999` or `0x13fff1040` on a PE at 0x140000000 stays a
#: known failure.
_NEAR_BASE = 0x100000000

#: Servers whose static output names code addresses and functions. `evidence_relevant` fails
#: only on records from these. A runtime record (x64dbg, Frida, Procmon, a capture) is not
#: judged by address: a breakpoint at a function's entry legitimately supports a bug deeper in
#: it, and function bounds are not known to the engine.
CODE_SERVERS = frozenset({"ghidra", "static_analysis"})
#: How far past a decompiled function's entry a claimed address is taken to be inside it, when
#: no function bounds are known (most functions are far smaller).
_FUNCTION_SPAN = 0x10000
#: Module file names in a location (`vuln.dll`, `libc.so.6`, `target.exe`).
_MODULE_RE = re.compile(r"(?<![A-Za-z0-9_.-])([A-Za-z0-9_-][A-Za-z0-9_.-]{0,127}?\."
                        r"(?:exe|dll|sys|ocx|drv|cpl|efi|dylib|so(?:\.[0-9]{1,4}){0,3}))"
                        r"(?![A-Za-z0-9_])", re.I)
#: Libraries whose import means network input (named imports are still read one by one).
_NETWORK_DLLS = frozenset({"ws2_32.dll", "wsock32.dll", "mswsock.dll", "wininet.dll",
                           "winhttp.dll", "httpapi.dll", "websocket.dll", "urlmon.dll"})


# --------------------------------------------------------------------------- image map
@dataclass(frozen=True)
class Region:
    name: str
    start: int                 # virtual address, preferred base
    end: int                   # exclusive
    executable: bool
    raw_start: int = 0
    raw_end: int = 0
    kind: str = "section"      # "section" | "segment" (ELF PT_LOAD) | "header"


@dataclass(frozen=True)
class ImageMap:
    """What the engine knows about the target's layout and names, parsed once per file."""
    fmt: str                               # "PE" | "ELF"
    base: int                              # preferred image base (PE) / lowest LOAD vaddr (ELF)
    size: int                              # SizeOfImage (PE) / LOAD span (ELF)
    regions: tuple[Region, ...]
    file_size: int = 0
    bits: int = 64
    relocatable: bool = False              # PE DYNAMICBASE or relocations; ELF ET_DYN
    elf_dyn: bool = False
    library: bool = False                  # PE DLL; ELF shared object without PT_INTERP
    managed: bool = False                  # .NET: the import table does not show what it calls
    exports: frozenset[str] = frozenset()
    symbols: frozenset[str] = frozenset()  # ELF defined function/object symbols
    imports: frozenset[str] = frozenset()
    #: "A::B" (and every suffix) of each Itanium/MSVC/Rust-legacy mangled name.
    demangled: frozenset[str] = frozenset()
    #: False when the demangled index was cut at MAX_DEMANGLED / MAX_DEMANGLED_CHARS: a name not
    #: in it may still be a symbol of the target (unknown, not absent).
    demangled_complete: bool = True
    #: True only when an ELF `.symtab` was read completely: then a name absent from it is absent.
    symbols_complete: bool = False
    rust_v0: bool = False                  # `_R` names: not demangled, never ruled out
    import_dlls: frozenset[str] = frozenset()
    ordinal_dlls: frozenset[str] = frozenset()   # DLLs imported by ordinal only (names unknown)
    #: PE AddressOfEntryPoint (an RVA); 0 when unknown or not a PE.
    entry_rva: int = 0

    @property
    def has_segments(self) -> bool:
        return any(r.kind == "segment" for r in self.regions)

    def span(self) -> str:
        lo = min((r.start for r in self.regions), default=self.base)
        hi = max((r.end for r in self.regions), default=self.base + self.size)
        return f"0x{lo:x}-0x{hi:x}"


#: Bytes outside printable ASCII (and space) become "?" in a name read from the target.
_PRINTABLE = bytes(b if 0x20 < b < 0x7f else 0x3F for b in range(256))


def _name(raw: bytes) -> str:
    """A section or symbol name from the target, printable ASCII only, bounded."""
    return bytes(raw).split(b"\x00", 1)[0][:MAX_STORED_NAME].translate(_PRINTABLE) \
        .decode("ascii") or "(unnamed)"


def _demangled_parts(sym: str) -> list[str]:
    """The name parts of an Itanium (`_ZN7Session5closeEv`, Rust legacy too) or MSVC
    (`?close@Session@@QAEXXZ`) mangled name; [] for anything else. Linear and bounded."""
    if sym.startswith("_Z"):
        s, i, parts = sym, 2, []
        if i < len(s) and s[i] == "N":
            i += 1
        while i < len(s) and len(parts) < 16:
            if s[i] in "KVr":
                i += 1
                continue
            j = i
            while j < len(s) and j - i < 4 and s[j].isdigit():
                j += 1
            if j == i:
                break
            n = int(s[i:j])
            if n <= 0 or j + n > len(s):
                break
            parts.append(s[j:j + n])
            i = j + n
        return parts
    if sym.startswith("?") and "@@" in sym:
        body = sym[1:sym.index("@@")]
        parts = [p for p in body.split("@") if p][:16]
        return list(reversed(parts)) if all(p.isidentifier() for p in parts) else []
    return []


def _demangle_index(names: Iterable[str]) -> tuple[frozenset[str], bool]:
    """(index, complete): "A::B" and every suffix of each mangled name, at most MAX_DEMANGLED
    entries and MAX_DEMANGLED_CHARS characters; `complete` is False when a bound cut it."""
    out: set[str] = set()
    chars = 0
    for sym in names:
        parts = _demangled_parts(sym)
        if not parts:
            continue
        for seq in (parts, parts[:-1]):          # parts[:-1]: a Rust legacy hash, `17h..E`
            for k in range(len(seq)):
                name = "::".join(seq[k:])
                if name in out:
                    continue
                if len(out) >= MAX_DEMANGLED or chars + len(name) > MAX_DEMANGLED_CHARS:
                    return frozenset(out), False
                out.add(name)
                chars += len(name)
    return frozenset(out), True


def _pe_map(buf: bytes, file_size: int, complete: bool) -> ImageMap | None:
    import pefile

    pe = pefile.PE(data=buf, fast_load=True)
    try:
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"]])
        opt = pe.OPTIONAL_HEADER
        base, size = int(opt.ImageBase), int(opt.SizeOfImage)
        hdr = int(opt.SizeOfHeaders) or 0x400
        regions = [Region("headers", base, base + hdr, False, 0, hdr, "header")]
        for s in pe.sections[:MAX_SECTIONS]:
            vsize = int(s.Misc_VirtualSize or s.SizeOfRawData or 0)
            start = base + int(s.VirtualAddress)
            exe = bool(int(s.Characteristics) & (0x20000000 | 0x20))   # MEM_EXECUTE | CNT_CODE
            raw = int(s.PointerToRawData)
            regions.append(Region(_name(s.Name)[:16], start, start + vsize, exe,
                                  raw, raw + int(s.SizeOfRawData)))
        imports: set[str] = set()
        dlls: set[str] = set()
        ordinal: set[str] = set()
        for attr in ("DIRECTORY_ENTRY_IMPORT", "DIRECTORY_ENTRY_DELAY_IMPORT"):
            for entry in getattr(pe, attr, []) or []:
                dll = _name(getattr(entry, "dll", b"") or b"").lower()
                dlls.add(dll)
                for imp in entry.imports or []:
                    # pefile names an ordinal import from its own tables (ws2_32 16 -> recv)
                    # or, when it cannot, `ord<N>`: that one's function is unknown.
                    if imp.name and not (getattr(imp, "import_by_ordinal", False)
                                         and re.fullmatch(rb"ord\d+", bytes(imp.name))):
                        if len(imports) < MAX_SYMBOLS:
                            imports.add(_name(imp.name))
                    else:
                        ordinal.add(dll)
        exports: set[str] = set()
        exp = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
        for sym in (getattr(exp, "symbols", None) or [])[:MAX_SYMBOLS]:
            if sym.name:
                exports.add(_name(sym.name))
        dc = int(opt.DllCharacteristics)
        chars = int(pe.FILE_HEADER.Characteristics)
        stripped = bool(chars & 0x0001)
        dirs = opt.DATA_DIRECTORY
        relocs = len(dirs) > 5 and int(dirs[5].Size) > 0
        clr = len(dirs) > 14 and int(dirs[14].Size) > 0
        managed = clr or bool(imports & {"_CorExeMain", "_CorDllMain"})
        demangled, demangled_complete = _demangle_index(exports | imports)
        return ImageMap("PE", base, size, tuple(regions), file_size,
                        bits=64 if int(opt.Magic) == 0x20B else 32,
                        relocatable=(bool(dc & 0x0040) or relocs) and not stripped,
                        library=bool(chars & 0x2000), managed=managed,
                        exports=frozenset(exports), imports=frozenset(imports),
                        demangled=demangled, demangled_complete=demangled_complete,
                        symbols_complete=False,
                        import_dlls=frozenset(dlls), ordinal_dlls=frozenset(ordinal),
                        entry_rva=int(opt.AddressOfEntryPoint))
    finally:
        pe.close()


def _elf_map(buf: bytes, file_size: int, complete: bool) -> ImageMap | None:
    """Program headers, section headers and symbol tables of an ELF, with every count bounded.
    `complete` is False when only the first MAX_IMAGE_READ bytes were read."""
    if len(buf) < 52 or buf[4] not in (1, 2) or buf[5] not in (1, 2):
        return None
    is64 = buf[4] == 2
    en = "<" if buf[5] == 1 else ">"

    def u(fmt: str, off: int) -> tuple[int, ...]:
        return struct.unpack_from(en + fmt, buf, off)

    e_type = u("H", 16)[0]
    if is64:
        phoff, shoff = u("QQ", 32)
        phentsize, phnum, shentsize, shnum, shstrndx = u("HHHHH", 54)
    else:
        phoff, shoff = u("II", 28)
        phentsize, phnum, shentsize, shnum, shstrndx = u("HHHHH", 42)

    segments: list[Region] = []
    interp = False
    if phoff and phentsize >= (56 if is64 else 32):
        for i in range(min(phnum, MAX_SECTIONS)):
            off = phoff + i * phentsize
            if off + phentsize > len(buf):
                break
            if is64:
                p_type, p_flags, p_off, p_vaddr, _pa, p_filesz, p_memsz = u("IIQQQQQ", off)
            else:
                p_type, p_off, p_vaddr, _pa, p_filesz, p_memsz, p_flags = u("IIIIIII", off)
            if p_type == 3:                                                # PT_INTERP
                interp = True
            if p_type == 1 and p_memsz:                                    # PT_LOAD
                segments.append(Region(f"LOAD segment {len(segments)}", p_vaddr,
                                       p_vaddr + p_memsz, bool(p_flags & 1),
                                       p_off, p_off + p_filesz, "segment"))

    sections: list[Region] = []
    symbols: set[str] = set()
    imports: set[str] = set()
    sh: list[tuple[int, ...]] = []
    # The section table is read completely or not trusted for absence: a table beyond the caps,
    # extended numbering (e_shnum 0) or a header past the end of the file leaves it incomplete.
    table_whole = complete
    if shoff and shentsize >= (64 if is64 else 40):
        if shnum == 0 or shnum > MAX_SECTIONS:
            table_whole = False
        for i in range(min(shnum, MAX_SECTIONS)):
            off = shoff + i * shentsize
            if off + shentsize > len(buf):
                table_whole = False
                break
            sh.append(u("IIQQQQIIQQ" if is64 else "IIIIIIIIII", off))
    symtab_whole = False
    rust_v0 = False
    if sh:
        strtab = sh[shstrndx] if shstrndx < len(sh) else None

        def sname(table: tuple[int, ...] | None, idx: int) -> str:
            if table is None:
                return ""
            start = table[4] + idx
            if idx < 0 or start >= len(buf) or idx >= table[5]:
                return ""
            end = buf.find(b"\x00", start, min(start + MAX_NAME, len(buf)))
            return _name(buf[start:end if end >= 0 else min(start + MAX_NAME, len(buf))])

        for hdr in sh:
            s_name, s_type, s_flags, s_addr, s_off, s_size = hdr[:6]
            if s_flags & 0x2 and s_addr and s_size:                        # SHF_ALLOC
                nobits = s_type == 8
                sections.append(Region(sname(strtab, s_name)[:32] or "(section)", s_addr,
                                       s_addr + s_size, bool(s_flags & 0x4),
                                       0 if nobits else s_off, 0 if nobits else s_off + s_size))
        named = 0
        entries = 0
        seen_tables: set[tuple[int, int]] = set()
        symtab_seen = False
        symtab_ok = True
        for hdr in sh:
            s_type, s_off, s_size, s_link, s_entsize = hdr[1], hdr[4], hdr[5], hdr[6], hdr[9]
            if s_type not in (2, 11):                                      # SYMTAB, DYNSYM
                continue
            if (s_off, s_size) in seen_tables:                             # a duplicate header
                continue
            seen_tables.add((s_off, s_size))
            is_symtab = s_type == 2
            symtab_seen = symtab_seen or is_symtab
            ent = s_entsize or (24 if is64 else 16)
            whole = s_link < len(sh) and ent >= (24 if is64 else 16)
            count = s_size // ent if whole else 0
            names = sh[s_link] if s_link < len(sh) else None
            fmt = struct.Struct(en + ("IBBH" if is64 else "IIIBBH"))
            for i in range(count):
                off = s_off + i * ent
                if off + ent > len(buf) or entries >= MAX_SYMBOL_ENTRIES or named >= MAX_SYMBOLS:
                    whole = False
                    break
                entries += 1
                row = fmt.unpack_from(buf, off)
                st_name, st_info, st_shndx = ((row[0], row[1], row[3]) if is64
                                              else (row[0], row[3], row[5]))
                if not st_name:
                    continue                       # an empty name costs no symbol budget
                name = sname(names, st_name)
                if not name:
                    continue
                named += 1
                name = name.split("@", 1)[0]
                if name.startswith("_R"):
                    rust_v0 = True
                if st_shndx == 0:
                    imports.add(name)
                elif (st_info & 0xF) in (1, 2):                            # OBJECT, FUNC
                    symbols.add(name)
            if is_symtab and not whole:
                symtab_ok = False
        symtab_whole = symtab_seen and symtab_ok and table_whole
    # Both kinds are kept: a segment says whether an address is code (it is what the loader
    # maps); a section only names it (`locate`).
    regions = sections + segments
    if not regions:
        return None
    lo = min((r.start for r in segments or regions), default=0)
    hi = max((r.end for r in segments or regions), default=0)
    demangled, demangled_complete = _demangle_index(symbols | imports)
    return ImageMap("ELF", lo, hi - lo, tuple(regions), file_size, bits=64 if is64 else 32,
                    relocatable=e_type == 3, elf_dyn=e_type == 3,
                    library=e_type == 3 and not interp, symbols=frozenset(symbols),
                    imports=frozenset(imports), demangled=demangled,
                    demangled_complete=demangled_complete,
                    symbols_complete=symtab_whole, rust_v0=rust_v0)


def parse_image(buf: bytes, file_size: int | None = None) -> ImageMap | None:
    """The image map of PE or ELF bytes, or None when it is neither or unreadable."""
    size = len(buf) if file_size is None else file_size
    complete = len(buf) >= size
    try:
        if len(buf) >= 2 and bytes(buf[:2]) == b"MZ":
            return _pe_map(bytes(buf), size, complete)
        if len(buf) >= 4 and bytes(buf[:4]) == b"\x7fELF":
            return _elf_map(bytes(buf), size, complete)
    except Exception:  # noqa: BLE001 - a malformed image is "unknown", never a failed check
        return None
    return None


#: One lock for the four caches below: prewarm, the validator and the report write them from
#: worker threads while admission and project deletion read and clear them.
_CACHE_LOCK = threading.RLock()

#: (path, size, mtime) -> (image map, projects that read it). Bounded by count and by the
#: estimated bytes of the maps (`_IMAGE_COST`, `_IMAGE_CACHE_BYTES`).
_IMAGE_CACHE: OrderedDict[Any, tuple[ImageMap | None, set[str]]] = OrderedDict()
_IMAGE_CACHE_MAX = 8
_IMAGE_COST: dict[Any, int] = {}


def _map_cost(img: ImageMap | None) -> int:
    """An estimate of the bytes an image map holds: its names (a str object is about 50 bytes
    plus its characters, a set slot about 40 more) and its regions."""
    if img is None:
        return 256
    names = (img.exports, img.symbols, img.imports, img.demangled, img.import_dlls)
    return (4096 + 200 * len(img.regions)
            + sum(90 * len(group) + sum(len(n) for n in group) for group in names))


def _image_put(key: Any, value: tuple[ImageMap | None, set[str]]
               ) -> tuple[ImageMap | None, set[str]]:
    """`_cache_put` for the image cache: evict the oldest maps while there are more than
    _IMAGE_CACHE_MAX or their estimated bytes exceed _IMAGE_CACHE_BYTES (the newest one is
    kept even when it alone exceeds the budget: it is the one being used)."""
    with _CACHE_LOCK:
        if key in _IMAGE_CACHE:
            _IMAGE_CACHE.move_to_end(key)
            return _IMAGE_CACHE[key]
        _IMAGE_CACHE[key] = value
        _IMAGE_COST[key] = _map_cost(value[0])
        while len(_IMAGE_CACHE) > 1 and (
                len(_IMAGE_CACHE) > _IMAGE_CACHE_MAX
                or sum(_IMAGE_COST.get(k, 0) for k in _IMAGE_CACHE) > _IMAGE_CACHE_BYTES):
            old, _v = _IMAGE_CACHE.popitem(last=False)
            _IMAGE_COST.pop(old, None)
        return value


def _cache_get(cache: OrderedDict[Any, Any], key: Any) -> Any:
    with _CACHE_LOCK:
        hit = cache.get(key)
        if hit is not None:
            cache.move_to_end(key)
        return hit


def _cache_put(cache: OrderedDict[Any, Any], key: Any, value: Any, limit: int) -> Any:
    """Store `value` (or keep the one another thread stored first) and evict the oldest."""
    with _CACHE_LOCK:
        if key in cache:
            cache.move_to_end(key)
            return cache[key]
        cache[key] = value
        while len(cache) > limit:
            cache.popitem(last=False)
        return value


def _read_map(path: str, size: int) -> ImageMap | None:
    try:
        with open(path, "rb") as fh:
            # A bounded read, not an mmap: a target truncated while it is parsed would raise
            # SIGBUS through an mmap and kill the process.
            data = fh.read(MAX_IMAGE_READ)
    except OSError:
        return None
    return parse_image(data, size)


def image_map(path: str | None, project: str = "") -> ImageMap | None:
    """The target's image map, cached per (path, size, mtime). Never executes anything."""
    if not path:
        return None
    try:
        st = os.stat(path)
    except OSError:
        return None
    if not os.path.isfile(path) or st.st_size == 0:
        return None
    key = (os.path.abspath(path), st.st_size, st.st_mtime_ns)
    hit = _cache_get(_IMAGE_CACHE, key)
    if hit is None:
        # Parsed outside the lock (it can take a while); the first thread to store it wins.
        hit = _image_put(key, (_read_map(key[0], st.st_size), set()))
    with _CACHE_LOCK:
        hit[1].add(project)
    return hit[0]


def clear_cache(project: str | None = None) -> None:
    """Forget what was parsed for `project` (a deleted project): its target's image map, its
    records' facts, its xref answers and import facts. Everything when `project` is None."""
    global _record_cache_bytes
    with _CACHE_LOCK:
        if project is None:
            _IMAGE_CACHE.clear()
            _IMAGE_COST.clear()
            _IMPORT_CACHE.clear()
            _RECORD_CACHE.clear()
            _XREF_CACHE.clear()
            _CALLERS_CACHE.clear()
        else:
            for key, (_img, owners) in list(_IMAGE_CACHE.items()):
                owners.discard(project)
                if not owners:
                    del _IMAGE_CACHE[key]
                    _IMAGE_COST.pop(key, None)
            for cache in (_IMPORT_CACHE, _RECORD_CACHE, _XREF_CACHE, _CALLERS_CACHE):
                for key in [k for k in cache if k[0] == project]:
                    del cache[key]
        _record_cache_bytes = sum(size for _f, size in _RECORD_CACHE.values())


# --------------------------------------------------------------------------- import facts
@dataclass(frozen=True)
class ImportInfo:
    """What the import names say, computed once per import set (not once per finding)."""
    classes: Mapping[str, frozenset[str]]          # import -> sink classes (and "source")
    network: str | None                         # one network input import, or None
    dynamic_resolution: bool
    dynamic_crt: bool
    sources: Mapping[str, str]


#: (project, import set) -> ImportInfo. Bounded.
_IMPORT_CACHE: OrderedDict[Any, ImportInfo] = OrderedDict()
_IMPORT_CACHE_MAX = 8


def _import_info(imports: frozenset[str], project: str = "") -> ImportInfo:
    key = (project, imports)
    hit = _cache_get(_IMPORT_CACHE, key)
    if hit is None:
        hit = _cache_put(_IMPORT_CACHE, key, _compute_import_info(imports), _IMPORT_CACHE_MAX)
    return hit


def _compute_import_info(imports: frozenset[str]) -> ImportInfo:
    from .. import sinks as _sinks

    classes: dict[str, frozenset[str]] = {}
    network = None
    dyn = crt = False
    for imp in sorted(imports):
        cls = frozenset(sink_classes(imp))
        if cls:
            classes[imp] = cls
        variants = _bare_variants(imp)
        if network is None and variants & _NETWORK:
            network = imp
        dyn = dyn or bool(variants & _DYNAMIC_RESOLUTION)
        crt = crt or bool(variants & _DYNAMIC_CRT)
    sources = _sinks.inventory(sorted(imports)).get("sources") or {} if imports else {}
    return ImportInfo(classes, network, dyn, crt, dict(sources))


# --------------------------------------------------------------------------- target identity
_SHA256_HEX = re.compile(r"[0-9a-f]{64}")
#: Mach-O header magics (32/64-bit, both byte orders) and the file types of a loadable library.
_MACHO_MAGIC = {b"\xfe\xed\xfa\xce": ">", b"\xfe\xed\xfa\xcf": ">",
                b"\xce\xfa\xed\xfe": "<", b"\xcf\xfa\xed\xfe": "<"}
_MH_EXECUTE, _MH_DYLIB, _MH_BUNDLE = 2, 6, 8
_FAT_MAGIC = b"\xca\xfe\xba\xbe"
_FAT_MAX_ARCHS = 8


def _macho_type(head: bytes) -> int | None:
    order = _MACHO_MAGIC.get(head[:4])
    if order is None or len(head) < 16:
        return None
    return struct.unpack_from(order + "I", head, 12)[0]


def macho_kind(path: str | None) -> str | None:
    """"library" (dylib, bundle), "executable" or "other" for a Mach-O file at `path` (a fat
    file: its first slice); None when it is not a Mach-O file this can read. Opened without
    following a final link, a regular file only, its header read and nothing else."""
    if not path:
        return None
    try:
        flags = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                 | getattr(os, "O_BINARY", 0))
        with os.fdopen(os.open(path, flags), "rb") as fh:
            import stat as _stat
            if not _stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                return None
            head = fh.read(4096)
            kind = _macho_type(head)
            if kind is None and head[:4] == _FAT_MAGIC and len(head) >= 28:
                count = struct.unpack_from(">I", head, 4)[0]
                if not 0 < count <= _FAT_MAX_ARCHS:
                    return None            # also Java's class-file magic
                fh.seek(struct.unpack_from(">I", head, 16)[0])
                kind = _macho_type(fh.read(16))
    except (OSError, struct.error, ValueError, OverflowError):
        return None
    if kind is None:
        return None
    return ("library" if kind in (_MH_DYLIB, _MH_BUNDLE)
            else "executable" if kind == _MH_EXECUTE else "other")


def macho_library(path: str | None) -> bool | None:
    """Whether the Mach-O file at `path` is a dylib or a bundle; False for an executable; None
    when it is neither or not a Mach-O file."""
    kind = macho_kind(path)
    return True if kind == "library" else False if kind == "executable" else None


# --------------------------------------------------------------------------- context
@dataclass
class Context:
    """What a grounded review reads besides the finding and the project's evidence.

    `read_raw(record)` returns a record's FULL output when the excerpt is truncated (at most
    MAX_TEXT + 1 characters, so a longer one is known to be cut), or None. `imports` and
    `sources` are the binary's import names and the attack surface's input sources
    ({symbol: description}). A Context lives for one admission or one report; what it derives
    from the target and the records is memoised across contexts by content.

    `target_aliases` are the file names the target may have run under: its own and, for an
    upload (stored as `A-<hex>.<ext>`), the name it was uploaded with. Only a match counts
    (`runtime_relevant`); another name proves nothing.
    """
    image: ImageMap | None = None
    imports: frozenset[str] = frozenset()
    sources: Mapping[str, str] = field(default_factory=dict)
    target_name: str = ""
    read_raw: Callable[[Mapping[str, Any]], str | None] | None = None
    #: The project id the caches tag entries with (dropped when the project is deleted).
    project: str = ""
    target_aliases: frozenset[str] = frozenset()
    #: The target file, its SHA-256 as the static baseline recorded it (`target_profile`) and
    #: the file version (device, inode, size, mtime, ctime) that hash was taken of.
    target_path: str = ""
    target_sha256: str = ""
    target_version: tuple[int, ...] | None = None
    #: The project's investigation log (batch 22 fix round): the arguments the model gave its
    #: tool calls, which a runtime quote must not merely echo (`call_arg_texts`).
    tool_log: Any = None
    _raw: dict[Any, str | None] = field(default_factory=dict, repr=False)
    _arg_texts: tuple[str, ...] | None = field(default=None, repr=False)
    _subjects: dict[Any, dict[str, Any]] = field(default_factory=dict, repr=False)
    _digest: str | None = field(default=None, repr=False)

    def target_digest(self) -> str:
        """The SHA-256 (lower-case hex) of the target file as it is NOW, or "" when unknown.

        The recorded hash is used only when it was taken of this very file version; otherwise
        (a target replaced in place, a static pass that failed, a project from before the
        version was recorded) the file is hashed (`binary_identity.file_digest`: one descriptor,
        no final link, a regular file, bounded, cached per version; `prewarm` does it off the
        event loop). A hash of another file or version is never used."""
        if self._digest is None:
            from .. import binary_identity as _bi
            recorded = str(self.target_sha256 or "").strip().lower()
            now = _bi.file_version(self.target_path) if self.target_path else None
            if now is None:
                self._digest = ""
            elif (_SHA256_HEX.fullmatch(recorded) and self.target_version is not None
                    and tuple(self.target_version) == now):
                self._digest = recorded
            else:
                digest, _version = _bi.file_digest(self.target_path)
                self._digest = digest
        return self._digest

    def target_library(self) -> bool | None:
        """Whether the target is a library: True for a PE DLL, an ELF shared object without an
        interpreter, a Mach-O dylib or bundle; False for a PE or Mach-O executable and an ELF
        ET_EXEC; None when not known, an ELF ET_DYN with an interpreter included (a PIE
        executable, or a library such as libc.so.6 or Qt's that also runs)."""
        img = self.image
        if img is not None:
            if img.fmt == "ELF" and img.elf_dyn and not img.library:
                return None
            return bool(img.library)
        return macho_library(self.target_path)

    def target_is_macho(self) -> bool:
        """Whether the target is a Mach-O file (its SHA-256 changes when it is re-signed)."""
        return self.image is None and macho_kind(self.target_path) is not None

    @property
    def info(self) -> ImportInfo:
        return _import_info(self.imports, self.project)

    def full_text(self, rec: Mapping[str, Any]) -> str | None:
        """The record's full output through `read_raw`, memoised; None when unavailable."""
        if self.read_raw is None:
            return None
        key = (rec.get("id"), rec.get("hash"), rec.get("raw_ref"))
        if key not in self._raw:
            try:
                full = self.read_raw(rec)
            except Exception:  # noqa: BLE001
                full = None
            self._raw[key] = full if isinstance(full, str) else None
        return self._raw[key]

    def call_arg_texts(self) -> tuple[str, ...]:
        """The string arguments of the project's logged tool calls (at most MAX_LOGGED_CALLS,
        the most recent, MAX_ARG_TEXTS strings), whitespace-normalised and lower case. Numbers,
        hexadecimal addresses, booleans and strings under MIN_ARG_TEXT characters are left out:
        a server parses them, and they carry no prose of the model's. Memoised per Context."""
        if self._arg_texts is None:
            self._arg_texts = call_arg_texts(self.tool_log)
        return self._arg_texts


#: Bounds of `call_arg_texts`.
MAX_LOGGED_CALLS = 2000
MAX_ARG_TEXTS = 4000
MAX_ARG_TEXT = 2000
MIN_ARG_TEXT = 4
_NUMERIC_ARG = re.compile(r"(?:0x)?[0-9a-f]+|[-+]?\d+(?:\.\d+)?|true|false|none|null")


def call_arg_texts(log: Any) -> tuple[str, ...]:
    """The string leaves of the `args` of an investigation log's entries (see
    `Context.call_arg_texts`)."""
    out: dict[str, None] = {}

    def walk(value: Any, depth: int) -> None:
        if len(out) >= MAX_ARG_TEXTS or depth > 6:
            return
        if isinstance(value, str):
            text = " ".join(value[:MAX_ARG_TEXT].split()).lower()
            if len(text) >= MIN_ARG_TEXT and not _NUMERIC_ARG.fullmatch(text):
                out[text] = None
        elif isinstance(value, Mapping):
            for v in list(value.values())[:200]:
                walk(v, depth + 1)
        elif isinstance(value, (list, tuple)):
            for v in list(value)[:200]:
                walk(v, depth + 1)

    # Tool calls only (`runtime_plan.is_record`): a meta-tool row or a control event holds no
    # arguments, and must not push calls out of the window.
    entries = [e for e in (log if isinstance(log, list) else [])
               if isinstance(e, Mapping) and not _rplan.is_record(e)][-MAX_LOGGED_CALLS:]
    for entry in entries:
        args = entry.get("args")
        walk(args, 0)
        # A comma-separated list argument (Frida's `apis`) is echoed item by item.
        if isinstance(args, Mapping):
            for v in list(args.values())[:200]:
                if isinstance(v, str) and "," in v:
                    walk([part for part in v[:MAX_ARG_TEXT].split(",")], 0)
    return tuple(out)


def _basename(path: Any) -> str:
    """The last component of a Windows or POSIX path, lower case, printable, bounded."""
    text = "".join(ch for ch in str(path or "") if ch.isprintable()).strip()
    return text.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1][:MAX_STORED_NAME].lower()


def build_context(*, target_path: str | None = None, image: ImageMap | None = None,
                  imports: Iterable[str] = (), attack_surface: Mapping[str, Any] | None = None,
                  read_raw: Callable[[Mapping[str, Any]], str | None] | None = None,
                  project: str = "", target_aliases: Iterable[str] = (),
                  target_sha256: str = "",
                  target_version: tuple[int, ...] | None = None,
                  tool_log: Any = None) -> Context:
    """A Context from a target path (parsed and cached) and what the session already knows.
    `target_aliases`: other names the target ran under (an upload's original name);
    `target_sha256`: the target's SHA-256 the static baseline recorded, with `target_version`,
    the file version it was taken of (used only while the file is still that version)."""
    img = image if image is not None else image_map(target_path, project)
    names = {str(i) for i in imports or () if isinstance(i, str) and i}
    if img is not None:
        names |= set(img.imports)
    frozen = frozenset(names)
    surface = attack_surface if isinstance(attack_surface, Mapping) else {}
    sources = surface.get("sources") if isinstance(surface.get("sources"), Mapping) else {}
    if not sources and frozen:
        sources = _import_info(frozen, project).sources
    own = _basename(target_path)
    aliases = {own} | {_basename(a) for a in target_aliases or () if isinstance(a, str)}
    return Context(image=img, imports=frozen, sources=dict(sources),
                   target_name=os.path.basename(target_path or ""), read_raw=read_raw,
                   project=project, target_aliases=frozenset(a for a in aliases if a),
                   target_path=str(target_path or ""), target_sha256=str(target_sha256 or ""),
                   target_version=target_version, tool_log=tool_log)


def context_for_session(session: Any) -> Context:
    """The Context of a project: its target, imports, attack surface and evidence store."""
    reader = None
    sid = getattr(session, "id", None)
    if sid:
        def reader(rec: Mapping[str, Any], _sid: str = str(sid)) -> str | None:
            return _read_raw_ref(_sid, rec)
    target = getattr(session, "target_path", None)
    aliases: list[str] = []
    for art in getattr(session, "artifacts", None) or []:
        # An uploaded target is stored under a generated name; the name it was uploaded with is
        # the one it most likely ran under.
        if isinstance(art, Mapping) and target and art.get("path") and \
                _ev._same_path(str(art.get("path")), str(target)):
            if isinstance(art.get("original_name"), str):
                aliases.append(art["original_name"])
    # A target uploaded through /upload is not an artifact record: its original name is the
    # project's `target_name` (W3-4, set only from this project's own uploads).
    name = getattr(session, "target_name", None)
    if target and isinstance(name, str) and name and name not in aliases:
        aliases.append(name)
    profile = getattr(session, "target_profile", None)
    sha = profile.get("sha256") if isinstance(profile, Mapping) else ""
    version = profile.get("file_version") if isinstance(profile, Mapping) else None
    version = (tuple(version) if isinstance(version, (list, tuple)) and len(version) == 5
               and all(isinstance(v, int) for v in version) else None)
    return build_context(target_path=target,
                         imports=getattr(session, "static_imports", None) or (),
                         attack_surface=getattr(session, "attack_surface", None) or {},
                         read_raw=reader, project=str(sid or ""), target_aliases=aliases,
                         target_sha256=sha if isinstance(sha, str) else "",
                         target_version=version,
                         tool_log=getattr(session, "investigation_log", None))


def prewarm(session: Any, refs: Iterable[Any]) -> None:
    """Read the cited host records (and the target's image map) into the caches, so that the
    synchronous admission that follows finds them there. Meant for a worker thread."""
    try:
        ctx = context_for_session(session)
        known = _ev.index(getattr(session, "evidence", None)) or {}
        cited = _host_cited({"evidence_refs": list(refs or [])}, known)
        for _r, rec in cited:
            record_facts(rec, ctx)
        if any(_ev.identity_of(rec) is not None for _r, rec in cited):
            ctx.target_digest()          # hashed here, not on the event loop at admission
    except Exception:  # noqa: BLE001 - a cache warm-up never fails anything
        pass


def _read_raw_ref(sid: str, rec: Mapping[str, Any]) -> str | None:
    """A record's full output from the project's evidence directory, at most MAX_TEXT + 1
    characters. Only a file inside `<project>/evidence/` is read."""
    ref = rec.get("raw_ref")
    if not isinstance(ref, str) or not ref:
        return None
    try:
        from .. import workspace
        root = os.path.realpath(str(workspace.project_dir(sid) / "evidence"))
        path = os.path.realpath(ref)
        if os.path.dirname(path) != root or not os.path.isfile(path):
            return None
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read(MAX_TEXT + 1)
    except Exception:  # noqa: BLE001 - an unreadable record is "unknown"
        return None


# --------------------------------------------------------------------------- small helpers
def _result(check: str, ok: bool | None, detail: str, reason_: str = "") -> dict[str, Any]:
    detail = " ".join(str(detail).split())
    if len(detail) > MAX_DETAIL:
        detail = detail[:MAX_DETAIL - 1].rstrip() + "…"
    out: dict[str, Any] = {"check": check, "ok": ok, "detail": detail}
    if ok is False:
        # Fixed wording and numbers ReTrace formatted: what reasons and cap notes carry.
        out["reason"] = f"grounding {check} failed: {reason_ or 'see the grounding detail'}"
    return out


def _q(token: str) -> str:
    """A model- or target-written token, quoted in a detail: one line, bounded."""
    text = "".join(ch for ch in str(token) if ch.isprintable())
    return text if len(text) <= MAX_TOKEN else text[:MAX_TOKEN - 1] + "…"


def _hexs(value: int) -> str:
    return f"0x{value:x}"


_EVIDENCE_ID = re.compile(r"E-\d{1,8}")


def _ids(refs: Iterable[str]) -> str:
    """Evidence ids ReTrace assigned, for a reason (anything else is dropped)."""
    return ", ".join(r for r in refs if _EVIDENCE_ID.fullmatch(str(r)))


def _host_cited_count(finding: Mapping[str, Any], known: Mapping[str, Mapping[str, Any]]
                      ) -> int:
    return sum(1 for _r, rec in _cited(finding, known)
               if _ev.is_tool_record(rec) and _ev.is_host_produced(rec))


def _host_cited(finding: Mapping[str, Any], known: Mapping[str, Mapping[str, Any]]
                ) -> list[tuple[str, Mapping[str, Any]]]:
    """Cited tool records ReTrace's own host produced: the only ones that ground a claim. At
    most MAX_CITED are read per finding."""
    return [(r, rec) for r, rec in _cited(finding, known)
            if _ev.is_tool_record(rec) and _ev.is_host_produced(rec)][:MAX_CITED]


def _cited(finding: Mapping[str, Any], known: Mapping[str, Mapping[str, Any]]
           ) -> list[tuple[str, Mapping[str, Any]]]:
    out = []
    for ref in finding.get("evidence_refs") or []:
        rec = known.get(str(ref))
        if isinstance(rec, Mapping):
            out.append((str(ref), rec))
    return out


# --------------------------------------------------------------------------- record facts
_IDENT_RE = re.compile(r"(?<![0-9A-Za-z_$~.])[A-Za-z_~][A-Za-z0-9_~$]{0,127}"
                       r"(?:(?:::|\.)[A-Za-z_~][A-Za-z0-9_~$]{0,127}){0,8}")
#: A hex word of a record. Not a Ghidra EXTERNAL pseudo-address (`printf -> EXTERNAL:0000000e`
#: in the bridge's import listing numbers the import, it is no address in the image: read as
#: one, a large import table "mentions" every small RVA and file offset).
_HEXWORD_RE = re.compile(r"(?<![0-9A-Za-z_])(?<!EXTERNAL:)(?:0x)?([0-9a-fA-F]{4,16})"
                         r"(?![0-9A-Za-z_])")
#: Ghidra's address-bearing labels (`DAT_140002000`, `PTR_...`, `LAB_...`, `FUN_...`).
_LABEL_RE = re.compile(r"(?<![0-9A-Za-z_])(?:FUN|sub|DAT|PTR|LAB|UNK)_([0-9a-fA-F]{4,16})"
                       r"(?![0-9A-Za-z_])")


def _words_of(text: str) -> frozenset[str]:
    """Identifiers of a text, lower-cased, with their `::` and `.` components."""
    out: set[str] = set()
    for m in _IDENT_RE.finditer(text):
        w = m.group(0).lower()
        out.add(w)
        if "::" in w or "." in w:
            out.update(p for p in re.split(r"::|\.", w) if p)
    return frozenset(out)


@dataclass(frozen=True)
class RecordFacts:
    words: frozenset[str]
    hexes: frozenset[int]
    complete: bool


#: (content key) -> RecordFacts, across contexts. Bounded; evidence records are immutable.
_RECORD_CACHE: OrderedDict[Any, tuple[RecordFacts, int]] = OrderedDict()
_RECORD_CACHE_MAX = 32
#: Characters of record text behind the cached facts, in all (the facts take a few times that).
_RECORD_CACHE_BYTES = 16 * 1024 * 1024
_record_cache_bytes = 0


def _record_text(rec: Mapping[str, Any], ctx: Context) -> tuple[str, bool]:
    """(text, complete) of a record: summary, location and excerpt, or the full output when the
    excerpt is truncated and `ctx.read_raw` can supply it."""
    loc = rec.get("location") if isinstance(rec.get("location"), Mapping) else {}
    head = " ".join([str(rec.get("summary") or "")] + [str(v) for v in loc.values()])
    body = str(rec.get("raw_excerpt") or "")
    complete = not rec.get("truncated")
    if not complete:
        full = ctx.full_text(rec)
        if full is not None:
            body, complete = full[:MAX_TEXT], len(full) <= MAX_TEXT
    # A server's frame is not evidence: its label (the function name it was asked for, which
    # the claim also names), random tags and character counts must not ground a claim. Nor is
    # a truncation notice, wherever it sits (a compact cut note in the middle of an answer, a
    # capped list's marker, the host's ceiling): "12000-character ceiling" is not 0x12000.
    body = _ev.without_cut_notices(_ev.unwrap_server_block(body))
    if complete and _ev.is_empty_answer(body, server=_ev.server_of(rec), tool=_ev.tool_of(rec),
                                        location=loc):
        # "No references found to function: X" (exactly, X the record's own argument), "(no
        # output)": the call found nothing, and the only name or address the record holds (in
        # its text, its summary, its location) is the one the model asked about. It grounds
        # nothing (batch 16). A record without an excerpt is not one: its summary and location
        # are what it holds.
        return "", True
    return (head + "\n" + body)[:MAX_TEXT + 1000], complete


def record_facts(rec: Mapping[str, Any], ctx: Context) -> RecordFacts:
    """Words and hex values of a record, computed once per record content."""
    loc = rec.get("location") if isinstance(rec.get("location"), Mapping) else {}
    global _record_cache_bytes
    key = (ctx.project, rec.get("hash"), rec.get("raw_ref"), bool(rec.get("truncated")),
           str(rec.get("summary") or "")[:300], tuple(sorted((str(k), str(v)[:200])
                                                             for k, v in loc.items())),
           ctx.read_raw is not None)
    hit = _cache_get(_RECORD_CACHE, key) if rec.get("hash") else None
    if hit is not None:
        return hit[0]
    text, complete = _record_text(rec, ctx)
    hexes = {int(m.group(1), 16) for rx in (_HEXWORD_RE, _LABEL_RE) for m in rx.finditer(text)}
    facts = RecordFacts(_words_of(text), frozenset(hexes), complete)
    if rec.get("hash"):
        with _CACHE_LOCK:
            if key not in _RECORD_CACHE:
                _RECORD_CACHE[key] = (facts, len(text))
                _record_cache_bytes += len(text)
            while _RECORD_CACHE and (len(_RECORD_CACHE) > _RECORD_CACHE_MAX
                                     or _record_cache_bytes > _RECORD_CACHE_BYTES):
                _k, (_f, size) = _RECORD_CACHE.popitem(last=False)
                _record_cache_bytes -= size
    return facts


# --------------------------------------------------------------------------- claims in a location
_HEX_RE = re.compile(r"0x([0-9a-fA-F]{1,16})(?![0-9A-Za-z_])")
_FUNC_ADDR_RE = re.compile(r"(?<![0-9A-Za-z_])((?:thunk_)?(?:FUN|sub)_([0-9a-fA-F]{4,16}))"
                           r"(?![0-9A-Za-z_])", re.I)
#: Ghidra's labels for data and code that are not functions (`DAT_140002000+0x10`).
_DATA_LABEL_RE = re.compile(r"(?:DAT|PTR|LAB|UNK|BYTE|WORD|DWORD|QWORD|switchD|caseD|s|u)_",
                            re.I)
#: Words that end in "(" or "@" in a location without being a function name.
_NOT_FUNCTIONS = frozenset({"at", "in", "call", "calls", "function", "func", "address", "site",
                            "callsite", "offset", "rva", "va", "near", "and", "or", "via", "the",
                            "from", "to", "see", "of", "if", "while", "for", "sizeof", "return"})


@dataclass
class Claims:
    #: (value, kind, needs_code, text): kind is "va", "rva" or "offset".
    addresses: list[tuple[int, str, bool, str]] = field(default_factory=list)
    #: (name, address) of FUN_/sub_ tokens.
    coded: list[tuple[str, int]] = field(default_factory=list)
    named: list[str] = field(default_factory=list)
    #: Names written before "@ 0x..": a label for that address, code or data alike
    #: (`parse_header @ 0x401234`, `g_key @ 0x140002000`). Used to match, never failed on.
    labels: list[str] = field(default_factory=list)
    #: Module file names the location names (`vuln.dll`, `target.exe`).
    modules: list[str] = field(default_factory=list)
    #: `module.ext+0xNN` of a module that is not the target: not an address of the target.
    foreign: list[str] = field(default_factory=list)
    #: address text -> the module it is attached to (`0x.. in vuln.dll`, `vuln.dll!0x..`).
    attached: dict[str, str] = field(default_factory=dict)

    def names(self) -> list[str]:
        return self.named + [n for n in self.labels if n not in self.named]


def location_claims(location: Any, target_name: str = "",
                    known_names: frozenset[str] = frozenset()) -> Claims:
    """The addresses and functions a location names, read with bounded regexes and string
    operations (linear in the location's length; the location is capped at admission).
    `known_names` are the target's symbols: a dotted word that is one of them (a Go
    `pkg.Func`) is a function claim even without a call."""
    loc = str(location or "")[:2000]
    target = (target_name or "").lower()
    out = Claims()
    spans: list[tuple[int, int]] = []
    module_spans: list[tuple[int, int]] = []
    for m in _MODULE_RE.finditer(loc):
        if len(out.modules) < MAX_CLAIMS and m.group(1) not in out.modules:
            out.modules.append(m.group(1))
        module_spans.append(m.span(1))
    for m in _FUNC_ADDR_RE.finditer(loc):
        if len(out.coded) >= MAX_CLAIMS:
            break
        out.coded.append((m.group(1), int(m.group(2), 16)))
        spans.append(m.span())
    for m in _HEX_RE.finditer(loc):
        if len(out.addresses) >= MAX_CLAIMS:
            break
        before = loc[max(0, m.start() - 16):m.start()].lower().rstrip().rstrip(":=").rstrip()
        value = int(m.group(1), 16)
        if before.endswith("+"):
            # `module.ext+0x40` is an RVA of that module; `name+0x40` an offset into `name`.
            plus = loc.rfind("+", 0, m.start())
            module = next((loc[a:b] for a, b in module_spans if loc[b:plus].strip() == ""), "")
            if module and module.lower() == target:
                out.addresses.append((value, "rva", False, f"{module}+{m.group(0)}"))
            elif module:
                out.foreign.append(f"{module}+{m.group(0)}")
            continue
        if before.endswith("token") or before.endswith("il"):
            continue                       # a .NET metadata token or IL offset
        if before.endswith("offset"):
            kind = "offset"
        elif before.endswith("rva"):
            kind = "rva"
        else:
            kind = "va"
        # A call site must be code: "call 0x..", "call site 0x..", and "FUN_x @ 0x..". A
        # name before "@" may label data ("g_key @ 0x140002000"), so it does not require code.
        at_function = before.endswith("@") and any(
            b <= m.start() and loc[b:m.start()].strip() == "@" for _a, b in spans)
        needs_code = kind == "va" and (at_function or before.endswith("call")
                                       or before.endswith("call site")
                                       or before.endswith("callsite")
                                       or before.endswith("call at"))
        out.addresses.append((value, kind, needs_code, m.group(0)))
        # The module this address is attached to, if any: `0x.. in mod`, `mod!0x..`, `mod:0x..`.
        after = loc[m.end():m.end() + 4]
        for a, b in module_spans:
            between_after = loc[m.end():a]
            if (a >= m.end() and a - m.end() <= 8 and between_after.strip().lower() == "in"
                    and after.lstrip().lower().startswith("in")):
                out.attached[m.group(0)] = loc[a:b]
            elif b <= m.start() and loc[b:m.start()] in ("!", ":"):
                out.attached[m.group(0)] = loc[a:b]
    for m in _IDENT_RE.finditer(loc):
        if len(out.named) + len(out.labels) >= MAX_CLAIMS:
            break
        name = m.group(0)
        if any(a <= m.start() < b for a, b in spans + module_spans):
            continue
        if name.lower() in _NOT_FUNCTIONS or len(name) < 3:
            continue
        if _DATA_LABEL_RE.match(name) and re.search(r"_[0-9a-fA-F]{4,16}$", name):
            continue                       # DAT_140002000, LAB_.., s_text_140002000
        rest = loc[m.end():m.end() + 4].lstrip()
        prev = loc[m.start() - 1] if m.start() > 0 else ""
        if rest.startswith("@"):
            if name not in out.labels:
                out.labels.append(name)
        elif (rest.startswith("(") or rest.startswith("+0x") or rest.startswith("+ 0x")
                or "::" in name or prev == "!" or ("." in name and name in known_names)):
            # A bare dotted word (`settings.ini`, `e.g`, `v1.2`) is not a function claim unless
            # it is called, offset, or one of the target's own symbols (a Go `pkg.Func`).
            if name not in out.named:
                out.named.append(name)
    return out


# --------------------------------------------------------------------------- address resolution
@dataclass(frozen=True)
class Hit:
    name: str                  # the section (or segment) that names the address
    va: int                    # preferred-base virtual address
    executable: bool | None  # None: the section and its segment disagree
    how: str = ""
    weak: bool = False         # only a file-offset reading of a bare number


def _narrowest(regions: Iterable[Region], va: int) -> Region | None:
    best = None
    for r in regions:
        if r.start <= va < r.end and (best is None or r.end - r.start < best.end - best.start):
            best = r
    return best


def locate(img: ImageMap, va: int) -> tuple[str, bool | None] | None:
    """(name, executable) of a preferred-base address, or None outside the image.

    PE: the section, whose characteristics the loader applies. ELF: the PT_LOAD segment decides
    whether the address is code (it is what the loader maps); a section only names it. A section
    and its segment that disagree, or an allocated section outside every segment, make the answer
    unknown (None): section headers are not loaded and can say anything."""
    if img.fmt != "ELF":
        r = _narrowest(img.regions, va)
        return (r.name, r.executable) if r else None
    seg = _narrowest((r for r in img.regions if r.kind == "segment"), va)
    sec = _narrowest((r for r in img.regions if r.kind != "segment"), va)
    if seg is None and sec is None:
        return None
    if seg is None:
        return sec.name, (None if img.has_segments else sec.executable)
    if sec is None:
        return seg.name, seg.executable
    return sec.name, (seg.executable if sec.executable == seg.executable else None)


def _raw_to_va(img: ImageMap, off: int) -> int | None:
    for r in img.regions:
        if r.raw_end > r.raw_start and r.raw_start <= off < r.raw_end:
            return r.start + (off - r.raw_start)
    return None


def readings(img: ImageMap, value: int, kind: str = "va",
             bases: Iterable[tuple[int, str]] = (), *, coded: bool = False) -> list[Hit]:
    """Every plausible reading of an address in the image, strongest first.

    A preferred-base VA that maps is authoritative on a PE (at or above the image base) and on a
    fixed-address ELF. Otherwise each of these is a reading: Ghidra's default PIE base (first for
    a `FUN_` name), the vaddr itself, a runtime base from a cited module list, an RVA (PE), and,
    for a bare small number, a file offset (weak: never enough to call the address grounded)."""
    def hit(va: int, how: str = "", weak: bool = False) -> Hit | None:
        where = locate(img, va)
        return Hit(where[0], va, where[1], how, weak) if where else None

    if kind == "offset":
        va = _raw_to_va(img, value)
        h = hit(va, "file offset") if va is not None else None
        return [h] if h else []
    if kind == "rva":
        h = hit(img.base + value, "RVA")
        return [h] if h else []
    direct = hit(value)
    if direct and (img.fmt == "PE" and value >= img.base or img.fmt == "ELF" and not img.elf_dyn):
        return [direct]
    out: list[Hit] = []
    pie = img.fmt == "ELF" and img.elf_dyn and img.base == 0
    ghidra = [hit(value - gb, f"Ghidra's default PIE base {_hexs(gb)}")
              for gb in _GHIDRA_PIE_BASES if pie and value >= gb]
    ordered = (ghidra + [direct]) if coded else ([direct] + ghidra)
    out.extend(h for h in ordered if h)
    for rbase, ref in bases:
        if value >= rbase:
            h = hit(img.base + (value - rbase), f"rebased from the runtime base {_hexs(rbase)} "
                                                f"({ref})")
            if h:
                out.append(h)
    if img.fmt == "PE" and value < img.size:
        h = hit(img.base + value, "read as an RVA")
        if h:
            out.append(h)
    if not coded and not out and value < img.file_size:
        va = _raw_to_va(img, value)
        h = hit(va, "file offset", weak=True) if va is not None else None
        if h:
            out.append(h)
    uniq: dict[tuple[str, int], Hit] = {}
    for h in out:
        uniq.setdefault((h.name, h.va), h)
    return list(uniq.values())


@dataclass(frozen=True)
class Verdict:
    """How a set of readings answers "is this address in the image (and code)"."""
    state: str                 # "in" | "out" | "weak" | "ambiguous" | "not_code"
    hit: Hit | None = None


def judge(hits: list[Hit], needs_code: bool) -> Verdict:
    strong = [h for h in hits if not h.weak]
    if not strong:
        return Verdict("weak", hits[0]) if hits else Verdict("out")
    states = {h.executable for h in strong}
    if needs_code:
        if states == {True}:
            return Verdict("in", strong[0])
        if states == {False}:
            return Verdict("not_code", strong[0])
        return Verdict("ambiguous", strong[0])
    if len({h.name for h in strong}) > 1 and len(states) > 1:
        return Verdict("ambiguous", strong[0])
    return Verdict("in", strong[0])


def _where(img: ImageMap, h: Hit) -> str:
    kind = {True: "executable", False: "not executable",
            None: "section and segment disagree on executable"}[h.executable]
    return f"{h.name} (RVA {_hexs(h.va - img.base)}, {kind}{'; ' + h.how if h.how else ''})"


_KV_RE = re.compile(r'\s*"(name|base|path)"\s*:\s*"([^"\n]{0,600})"')
_SUMMARY_RE = re.compile(r"\s*(\S{1,260})\s+base=(0x[0-9a-fA-F]{1,16})(?![0-9A-Za-z])")


def _module_bases(text: str, want: str) -> list[int]:
    bases: list[int] = []
    cur: dict[str, str] = {}

    def flush() -> None:
        name = cur.get("name", "").lower()
        path = cur.get("path", "").replace("\\\\", "\\").replace("\\", "/").rsplit("/", 1)[-1]
        base = cur.get("base", "")
        if (name == want or path.lower() == want) and re.fullmatch(r"0x[0-9a-fA-F]{1,16}", base):
            bases.append(int(base, 16))
        cur.clear()

    for line in text.splitlines():
        m = _KV_RE.match(line)
        if m:
            if m.group(1) in cur:
                flush()
            cur[m.group(1)] = m.group(2)
            continue
        if line.strip().startswith("}"):
            flush()
            continue
        s = _SUMMARY_RE.match(line)
        if s and s.group(1).lower() == want:
            bases.append(int(s.group(2), 16))
    flush()
    return list(dict.fromkeys(bases))


def runtime_bases(known: Mapping[str, Mapping[str, Any]], refs: Iterable[str],
                  target_name: str, ctx: Context | None = None
                  ) -> tuple[list[tuple[int, str]], bool]:
    """((runtime base, evidence id) list, ambiguous) from cited host x64dbg `GetModuleList`
    records. A module counts when its name, or its path's last component, is the target's file
    name (case-insensitive). Two different bases for the target are ambiguous: none is used."""
    want = (target_name or "").lower()
    if not want:
        return [], False
    out: list[tuple[int, str]] = []
    for ref in refs:
        rec = known.get(str(ref))
        if (not isinstance(rec, Mapping) or not _ev.is_host_produced(rec)
                or _ev.server_of(rec) != "x64dbg" or _ev.tool_of(rec) != "GetModuleList"):
            continue
        text = _record_text(rec, ctx or Context())[0]
        for base in _module_bases(text, want):
            if base not in [b for b, _r in out]:
                out.append((base, str(ref)))
    if len(out) > 1:
        return [], True
    return out, False


def _runtime_cited(finding: Mapping[str, Any], known: Mapping[str, Mapping[str, Any]]) -> bool:
    """A cited host record from a tool that observes the running target."""
    return any(_ev.server_of(rec) in _ev.RUNTIME_SERVERS or _ev.is_runtime_record(rec)
               for _r, rec in _host_cited(finding, known))


# --------------------------------------------------------------------------- 1. address_in_image
def check_address_in_image(finding: Mapping[str, Any], known: Mapping[str, Mapping[str, Any]],
                           ctx: Context, claims: Claims | None = None) -> dict[str, Any]:
    claims = claims or location_claims(finding.get("location"), ctx.target_name)
    if not claims.addresses:
        if claims.foreign:
            return _result(ADDRESS_IN_IMAGE, None,
                           f"not applicable: {_q(claims.foreign[0])} is in another module")
        return _result(ADDRESS_IN_IMAGE, None, "not applicable: the location names no address")
    img = ctx.image
    if img is None:
        return _result(ADDRESS_IN_IMAGE, None,
                       "unverifiable: the target image is not available to the engine")
    if img.managed:
        return _result(ADDRESS_IN_IMAGE, None,
                       "unverifiable: managed (.NET) code is located by metadata tokens and IL "
                       "offsets, not by native addresses")
    refs = [str(r) for r in finding.get("evidence_refs") or []]
    bases, ambiguous_base = runtime_bases(known, refs, ctx.target_name, ctx)
    target = (ctx.target_name or "").lower()
    seen: list[str] = []
    unknown: list[str] = []
    for value, kind, needs_code, text in claims.addresses:
        verdict = judge(readings(img, value, kind, bases), needs_code)
        if verdict.state == "out":
            module = claims.attached.get(text, "")
            other_module = module if module and module.lower() != target else ""
            why = _outside_unknown(finding, known, ctx, value, kind, other_module,
                                   ambiguous_base, bool(bases))
            if why:
                unknown.append(f"{_q(text)} is outside the image; {why}")
                continue
            what = {"offset": "file offset", "rva": "RVA"}.get(kind, "address")
            return _result(ADDRESS_IN_IMAGE, False,
                           f"{_q(text)} ({what}) is outside every section "
                           f"(image {img.span()}, file size {_hexs(img.file_size)})",
                           f"{_hexs(value)} is outside the target image")
        h = verdict.hit
        if verdict.state == "weak":
            unknown.append(f"{_q(text)} maps only as a file offset, into {_where(img, h)}")
        elif verdict.state == "ambiguous":
            unknown.append(f"{_q(text)} has readings that disagree ({_where(img, h)} and others)"
                           if h.executable is not None else
                           f"{_q(text)} is in {_where(img, h)}")
        elif verdict.state == "not_code":
            return _result(ADDRESS_IN_IMAGE, False,
                           f"call site {_q(text)} is in {_where(img, h)}, not in code",
                           f"call site {_hexs(value)} is not in executable code")
        else:
            seen.append(f"{_q(text)} in {_where(img, h)}")
    if unknown:
        return _result(ADDRESS_IN_IMAGE, None, "unverifiable: " + "; ".join(unknown + seen))
    return _result(ADDRESS_IN_IMAGE, True, "; ".join(seen))


def _outside_unknown(finding: Mapping[str, Any], known: Mapping[str, Mapping[str, Any]],
                     ctx: Context, value: int, kind: str, other_module: str,
                     ambiguous_base: bool, have_base: bool) -> str:
    """Why an address outside the image is not known to be wrong, or "" when it is."""
    img = ctx.image
    if kind != "va" or img is None:
        return ""
    if other_module:
        return f"the location names another module ({_q(other_module)})"
    if not img.relocatable:
        return ""
    if ambiguous_base:
        return "the cited module list gives the target more than one runtime base"
    for ref, rec in _host_cited(finding, known):
        if value in record_facts(rec, ctx).hexes:
            return f"the cited host record {ref} contains it (a runtime address)"
    if have_base:
        return ""
    if _runtime_cited(finding, known):
        return ("it may be a runtime (ASLR) address, and no cited x64dbg GetModuleList record "
                "gives the target's base")
    near = abs(value - img.base) < _NEAR_BASE
    if img.bits == 64 and _RUNTIME_LOW <= value < _RUNTIME_HIGH and not near:
        return "it has the shape of a 64-bit runtime (ASLR) address"
    return ""


# --------------------------------------------------------------------------- located call sites
@dataclass
class XrefAnswer:
    ref: str
    symbol: str
    sites: list[dict[str, str]]
    complete: bool
    why_incomplete: str = ""


def _xref_tool(rec: Mapping[str, Any]) -> bool:
    from .. import xref_enrich as _xe
    tool = _ev.tool_of(rec)
    return bool(tool) and bool(_xe.XREF_TOOL_RE.search(tool)) and not \
        _xe.NOT_REFS_TO_NAME_RE.search(tool)


#: (record content) -> parsed answer, across admissions and projects (content-addressed).
_XREF_CACHE: OrderedDict[Any, tuple[list[dict[str, str]], bool, str]] = OrderedDict()
_XREF_CACHE_MAX = 1024


def _parse_answer(rec: Mapping[str, Any], sym: str, ctx: Context
                  ) -> tuple[list[dict[str, str]], bool, str]:
    from .. import xref_enrich as _xe

    key = (ctx.project, rec.get("hash"), rec.get("raw_ref"), bool(rec.get("truncated")), sym,
           ctx.read_raw is not None)
    hit = _cache_get(_XREF_CACHE, key) if rec.get("hash") else None
    if hit is not None:
        return hit
    body = str(rec.get("raw_excerpt") or "")
    read_whole = not rec.get("truncated")
    if not read_whole:
        full = ctx.full_text(rec)
        if full is not None and len(full) <= MAX_TEXT:
            body, read_whole = full, True
    sites: list[dict[str, str]] = []
    other = 0
    lines = body.splitlines()
    for line in lines:
        parts = _xe.split_ghidra(line)
        if parts is None:
            continue
        addr, func, rtype = parts
        func = _xe.clean_name(func)
        if rtype and _xe.is_call_ref(rtype):
            if func and _xe.bare(func) == _xe.bare(sym):
                continue                              # the sink's own thunk
            # The type tells a call (a return frame comes back after it) from a jump (a tail
            # call: none does); `bind_runtime_callsite` binds calls only.
            sites.append({"callsite": addr, "function": func, "ref_type": rtype})
        else:
            other += 1
    why = ""
    if not read_whole:
        why = "the record is truncated"
    elif not sites:
        why = "the answer lists no call site (an import reached through the IAT may not show)"
    elif other:
        why = f"{other} non-call reference(s) to the sink may hide indirect calls"
    elif len(lines) >= _XREF_PAGE:
        why = "the answer filled a page"
    out = (sites, not why, why)
    if rec.get("hash"):
        out = _cache_put(_XREF_CACHE, key, out, _XREF_CACHE_MAX)
    return out


def xref_answers(known: Mapping[str, Mapping[str, Any]], ctx: Context,
                 symbols: Iterable[str] | None = None) -> list[XrefAnswer]:
    """The host-produced Ghidra xref answers in the project (the xref job's and the model's own
    calls) for the canonical sinks in `symbols` (all when None), parsed with the job's own line
    reader and cached by record content: an admission reads only the answers about the sinks the
    finding names. An answer is complete when it was read whole, holds at least one call site,
    did not fill a page, and has no reference to the sink other than calls and the sink's own
    thunk (a pointer taken or a data read may hide calls)."""
    wanted = None if symbols is None else set(symbols)
    out: list[XrefAnswer] = []
    for ref, rec in known.items():
        if (not isinstance(rec, Mapping) or not _ev.is_host_produced(rec)
                or _ev.server_of(rec) != "ghidra" or not _xref_tool(rec)):
            continue
        loc = rec.get("location") if isinstance(rec.get("location"), Mapping) else {}
        sym = str(loc.get("function") or "")
        if not sym or (wanted is not None and _canon(sym) not in wanted):
            continue
        sites, complete, why = _parse_answer(rec, sym, ctx)
        out.append(XrefAnswer(str(ref), sym, sites, complete, why))
    return out


def _canon(sym: str) -> str:
    from .. import xref_enrich as _xe
    return _xe.canonical(sym)


def _claimed_addresses(img: ImageMap | None, claims: Claims,
                       bases: list[tuple[int, str]]) -> set[int]:
    """Claimed addresses as written and as preferred-base VAs (every strong reading)."""
    out: set[int] = set()
    for value, kind, _c, _t in claims.addresses:
        out.add(value)
        if img is not None:
            out.update(h.va for h in readings(img, value, kind, bases) if not h.weak)
    for _n, value in claims.coded:
        out.add(value)
        if img is not None:
            out.update(h.va for h in readings(img, value, "va", bases, coded=True))
    return out


def check_callsite_located(finding: Mapping[str, Any], known: Mapping[str, Mapping[str, Any]],
                           ctx: Context, claims: Claims | None = None,
                           answers: list[XrefAnswer] | None = None) -> dict[str, Any]:
    claims = claims or location_claims(finding.get("location"), ctx.target_name)
    if not (claims.addresses or claims.coded or claims.names()):
        return _result(CALLSITE_LOCATED, None,
                       "not applicable: the location names no address or function")
    named = named_sinks(finding)
    if not named:
        return _result(CALLSITE_LOCATED, None, "not applicable: the finding names no sink")
    wanted = {_canon(s) for s in named}
    answers = xref_answers(known, ctx, wanted) if answers is None else answers
    relevant = [a for a in answers if _canon(a.symbol) in wanted]
    if not relevant:
        return _result(CALLSITE_LOCATED, None,
                       "not applicable: no Ghidra xref answer locates "
                       + ", ".join(_q(s) for s in sorted(named)[:4]))
    img = ctx.image
    refs = [str(r) for r in finding.get("evidence_refs") or []]
    bases = runtime_bases(known, refs, ctx.target_name, ctx)[0] if img else []
    claimed_addrs = _claimed_addresses(img, claims, bases)
    claimed_funcs = {n.lower() for n, _v in claims.coded} | {n.lower() for n in claims.names()}
    for ans in relevant:
        for site in ans.sites:
            fn = site.get("function", "")
            fn_addr = _FUNC_ADDR_RE.fullmatch(fn)
            hit_addr = int(site["callsite"], 16) in claimed_addrs
            hit_fn = bool(fn) and (fn.lower() in claimed_funcs or (
                fn_addr is not None and int(fn_addr.group(2), 16) in claimed_addrs))
            if hit_addr or hit_fn:
                what = f"{site['callsite']}" + (f" in {_q(fn)}" if fn else "")
                return _result(CALLSITE_LOCATED, True,
                               f"{what} is a located call site of {_q(ans.symbol)} ({ans.ref})")
    listed = []
    for ans in relevant:
        for site in ans.sites[:MAX_LISTED]:
            fn = site.get("function", "")
            listed.append(f"{site['callsite']}" + (f" in {_q(fn)}" if fn else ""))
    claimed = ", ".join([_q(t) for _v, _k, _c, t in claims.addresses] +
                        [_q(n) for n, _v in claims.coded] + [_q(n) for n in claims.names()])
    sources = ", ".join(a.ref for a in relevant)
    msg = (f"the finding places {', '.join(_q(a.symbol) for a in relevant[:3])} at {claimed}, "
           f"but the xref answer ({sources}) lists "
           + (", ".join(listed[:MAX_LISTED]) if listed else "no call site"))
    incomplete = [a for a in relevant if not a.complete]
    if incomplete:
        return _result(CALLSITE_LOCATED, None,
                       f"unverifiable: {msg}; {incomplete[0].why_incomplete}")
    n = sum(len(a.sites) for a in relevant)
    return _result(CALLSITE_LOCATED, False, msg,
                   f"the claimed call site is not one of the {n} call site(s) the complete xref "
                   f"answer ({_ids(a.ref for a in relevant) or 'cited record'}) lists")


# --------------------------------------------------------------------------- 2. function_known
def _symbol_hit(name: str, img: ImageMap) -> str:
    """How a named function is a symbol of the target, or ""."""
    if name in img.exports or name in img.symbols:
        return "a symbol of the target"
    key = name.replace(".", "::") if "::" not in name and "." in name else name
    if key in img.demangled or name in img.demangled:
        return "a symbol of the target (mangled)"
    return ""


def check_function_known(finding: Mapping[str, Any], known: Mapping[str, Mapping[str, Any]],
                         ctx: Context, claims: Claims | None = None,
                         answers: list[XrefAnswer] | None = None) -> dict[str, Any]:
    claims = claims or location_claims(finding.get("location"), ctx.target_name)
    if not (claims.coded or claims.named):
        return _result(FUNCTION_KNOWN, None, "not applicable: the location names no function")
    img = ctx.image
    if img is not None and img.managed:
        return _result(FUNCTION_KNOWN, None,
                       "unverifiable: managed (.NET) code names methods by metadata, not by "
                       "native symbols")
    if answers is None:
        answers = xref_answers(known, ctx, {_canon(s) for s in named_sinks(finding)})
    located = {s.get("function", "").lower(): a.ref for a in answers for s in a.sites
               if s.get("function")}
    cited_words: dict[str, str] = {}
    # Host records beyond MAX_CITED are not read, so a name may be in them: unknown, not absent.
    unread = _host_cited_count(finding, known) > MAX_CITED
    for ref, rec in _host_cited(finding, known):          # host records only (ADR 0007)
        facts = record_facts(rec, ctx)
        unread = unread or not facts.complete
        for w in facts.words:
            cited_words.setdefault(w, ref)
    refs = [str(r) for r in finding.get("evidence_refs") or []]
    bases = runtime_bases(known, refs, ctx.target_name, ctx)[0] if img else []
    good: list[str] = []
    unknown_coded: list[str] = []
    for name, value in claims.coded:
        if img is not None:
            verdict = judge(readings(img, value, "va", bases, coded=True), True)
            if verdict.state == "out":
                return _result(FUNCTION_KNOWN, False,
                               f"{_q(name)} decodes to {_hexs(value)}, outside every section "
                               f"(image {img.span()})",
                               f"a FUN_/sub_ name decodes to {_hexs(value)}, outside the image")
            if verdict.state == "not_code":
                return _result(FUNCTION_KNOWN, False,
                               f"{_q(name)} decodes to {_hexs(value)} in "
                               f"{_where(img, verdict.hit)}, not code",
                               f"a FUN_/sub_ name decodes to {_hexs(value)}, which is not "
                               "executable code")
            if verdict.state == "ambiguous":
                unknown_coded.append(f"{_q(name)} has readings that disagree")
                continue
            good.append(f"{_q(name)} is in {_where(img, verdict.hit)}")
        elif name.lower() in located:
            good.append(f"{_q(name)} is a located caller ({located[name.lower()]})")
        elif name.lower() in cited_words:
            good.append(f"{_q(name)} appears in {cited_words[name.lower()]}")
    grounded_address = bool(good) or any(
        judge(readings(img, v, k, bases), c).state == "in"
        for v, k, c, _t in claims.addresses) if img is not None else bool(good)
    unknown: list[str] = []
    for name in claims.named:
        low = name.lower()
        last = re.split(r"::|\.", low)[-1]
        how = _symbol_hit(name, img) if img is not None else ""
        if how:
            good.append(f"{_q(name)} is {how}")
        elif name in ctx.imports:
            good.append(f"{_q(name)} is imported")
        elif low in located:
            good.append(f"{_q(name)} is a located caller ({located[low]})")
        elif low in cited_words or last in cited_words:
            good.append(f"{_q(name)} appears in {cited_words.get(low) or cited_words[last]}")
        else:
            unknown.append(name)
    if unknown and grounded_address:
        # A name next to a grounded address is the model's label for it, not a symbol claim.
        good.append("label " + ", ".join(_q(n) for n in unknown) + " is not a symbol")
        unknown = []
    if unknown:
        where = "the exports, the symbols, the imports, the located call sites or any cited " \
                "host tool record"
        shown = ", ".join(_q(n) for n in unknown)
        why = ""
        if img is None:
            why = "the target image is not available"
        elif not img.symbols_complete:
            why = ("the target has no complete symbol table (a PE without debug symbols or a "
                   "stripped ELF), so a missing name proves nothing")
        elif img.rust_v0 and any("::" in n for n in unknown):
            why = "Rust v0 symbol names are not demangled"
        elif not img.demangled_complete:
            why = ("the target has more mangled names than the demangled index keeps, so a "
                   "missing name proves nothing")
        elif any(len(n) > MAX_STORED_NAME for n in unknown):
            why = f"names longer than {MAX_STORED_NAME} characters are not stored"
        elif unread:
            why = "a cited record is truncated and was not read whole"
        if why:
            return _result(FUNCTION_KNOWN, None, f"unverifiable: {shown} is not in {where}; {why}")
        return _result(FUNCTION_KNOWN, False, f"{shown} is not in {where}",
                       "a function the location names is not in the target's complete symbol "
                       "table, its imports, the located call sites or the cited host records")
    if unknown_coded:
        return _result(FUNCTION_KNOWN, None, "unverifiable: " + "; ".join(unknown_coded + good))
    if not good:
        return _result(FUNCTION_KNOWN, None, "unverifiable: the target image is not available "
                                             "and no record names the function")
    return _result(FUNCTION_KNOWN, True, "; ".join(good))


# --------------------------------------------------------------------------- 3. tool output
def check_evidence_is_tool_output(finding: Mapping[str, Any],
                                  known: Mapping[str, Mapping[str, Any]], ctx: Context,
                                  status: str = "") -> dict[str, Any]:
    from . import status as st

    cited = _cited(finding, known)
    host = [r for r, _rec in _host_cited(finding, known)]
    other_tool = [r for r, rec in cited if _ev.is_tool_record(rec)
                  and not _ev.is_host_produced(rec)]
    if host:
        return _result(EVIDENCE_IS_TOOL_OUTPUT, True,
                       "host tool record(s): " + ", ".join(
                           f"{r} ({_ev.server_of(known[r]) or '?'})" for r in host[:MAX_LISTED]))
    confirmed = st.is_confirmed(status or finding.get("status"))
    if other_tool:
        return _result(EVIDENCE_IS_TOOL_OUTPUT, None,
                       "unverifiable: only bridge-posted or unlabelled records ("
                       + ", ".join(other_tool[:MAX_LISTED])
                       + "); ReTrace did not observe them, so they do not ground a claim alone")
    if not confirmed:
        return _result(EVIDENCE_IS_TOOL_OUTPUT, None,
                       "not applicable: a tool record is required for a confirmed status only")
    if not cited:
        return _result(EVIDENCE_IS_TOOL_OUTPUT, False,
                       "a confirmed finding that cites no evidence record ReTrace holds",
                       "a confirmed finding cites no evidence record ReTrace holds")
    kinds = ", ".join(f"{r} ({rec.get('source') or 'unknown'})" for r, rec in cited[:MAX_LISTED])
    return _result(EVIDENCE_IS_TOOL_OUTPUT, False,
                   f"a confirmed finding whose cited records are not tool output: {kinds}",
                   "a confirmed finding cites no tool record")


# --------------------------------------------------------------------------- 4. relevance
def _claim_forms(img: ImageMap | None, claims: Claims, bases: list[tuple[int, str]]
                 ) -> tuple[set[int], set[int]]:
    """(forms, preferred): every form a claimed address (or a FUN_/sub_ entry) can take in a
    record - as written, its preferred-base VA, its RVA, its runtime (rebased) address and its
    address at Ghidra's default PIE base - and the preferred-base VAs alone. A record's values
    are then looked up in this set (no per-value resolution)."""
    forms: set[int] = set()
    preferred: set[int] = set()

    def add_forms(value: int, kind: str = "va", coded: bool = False) -> None:
        forms.add(value)
        if img is None:
            return
        for h in readings(img, value, kind, bases, coded=coded):
            if h.weak:
                continue
            preferred.add(h.va)
            forms.update({h.va, h.va - img.base})
            forms.update(rb + (h.va - img.base) for rb, _r in bases)
            if img.elf_dyn and img.base == 0:
                forms.update(h.va + gb for gb in _GHIDRA_PIE_BASES)

    for value, kind, _c, _t in claims.addresses:
        add_forms(value, kind)
    for _n, value in claims.coded:
        add_forms(value, coded=True)
    return forms, preferred


def check_evidence_relevant(finding: Mapping[str, Any], known: Mapping[str, Mapping[str, Any]],
                            ctx: Context, claims: Claims | None = None) -> dict[str, Any]:
    claims = claims or location_claims(finding.get("location"), ctx.target_name)
    if not (claims.addresses or claims.coded or claims.names()):
        return _result(EVIDENCE_RELEVANT, None,
                       "not applicable: the location names no address or function")
    tools = _host_cited(finding, known)                   # host records only (ADR 0007)
    if not tools:
        return _result(EVIDENCE_RELEVANT, None, "not applicable: no cited host tool record")
    img = ctx.image
    refs = [str(r) for r in finding.get("evidence_refs") or []]
    bases = runtime_bases(known, refs, ctx.target_name, ctx)[0] if img else []
    forms, preferred = _claim_forms(img, claims, bases)
    # lower-case form -> the name as the finding wrote it (for the detail)
    want_names = {n.lower(): n for n, _v in claims.coded}
    want_names.update({n.lower(): n for n in claims.names()})
    want_names.update({re.split(r"::|\.", n.lower())[-1]: n for n in claims.names()})
    # canonical sink -> the name as the finding wrote it (for the detail)
    sinks = {_canon(s): s for s in named_sinks(finding)}
    unread: list[str] = []
    if _host_cited_count(finding, known) > MAX_CITED:
        unread.append(f"the host records past the first {MAX_CITED}")
    decompiled: list[str] = []
    for ref, rec in tools:
        facts = record_facts(rec, ctx)
        hits = sorted(set(want_names) & facts.words)
        if hits:
            return _result(EVIDENCE_RELEVANT, True, f"{ref} names {_q(want_names[hits[0]])}")
        hit = next((sinks[_canon(w)] for w in sorted(facts.words) if len(w) <= 64
                    and _canon(w) in sinks), None) if sinks else None
        if hit:
            return _result(EVIDENCE_RELEVANT, True, f"{ref} names the sink {_q(hit)}")
        shared = sorted(forms & facts.hexes)
        if shared:
            return _result(EVIDENCE_RELEVANT, True, f"{ref} mentions {_hexs(shared[0])}")
        if (_ev.server_of(rec) == "ghidra" and "decompil" in _ev.tool_of(rec).lower()
                and facts.words):
            # Decompiled C prints no addresses. A decompilation of the function whose entry is
            # at most _FUNCTION_SPAN below the claimed address is taken to be about it. A
            # decompile call that found nothing (no words: `record_facts` of an empty answer)
            # holds no code and is not one.
            decompiled.append(ref)
            loc = rec.get("location") if isinstance(rec.get("location"), Mapping) else {}
            entry = _FUNC_ADDR_RE.fullmatch(str(loc.get("function") or ""))
            if entry is not None:
                first = int(entry.group(2), 16)
                at = (readings(img, first, "va", bases, coded=True) if img is not None else [])
                first = at[0].va if at else first
                inside = sorted(p for p in (preferred or forms)
                                if first <= p < first + _FUNCTION_SPAN)
                if inside:
                    return _result(EVIDENCE_RELEVANT, True,
                                   f"{ref} decompiles {_q(entry.group(1))}, and "
                                   f"{_hexs(inside[0])} is within {_hexs(_FUNCTION_SPAN)} of its "
                                   "entry (function bounds are not known)")
        if not facts.complete:
            unread.append(ref)
    claimed = ", ".join([_q(t) for _v, _k, _c, t in claims.addresses] +
                        [_q(n) for n, _v in claims.coded] + [_q(n) for n in claims.names()]
                        + [_q(s) for s in sorted(sinks.values())[:3]])
    listed = ", ".join(f"{r} ({_q(str(rec.get('summary') or rec.get('tool_name') or '?'))[:60]})"
                       for r, rec in tools[:3])
    if unread:
        return _result(EVIDENCE_RELEVANT, None,
                       f"unverifiable: {', '.join(unread)} is truncated and was not read whole; "
                       f"the rest does not mention {claimed}")
    other = [r for r, rec in tools if _ev.server_of(rec) not in CODE_SERVERS]
    if other:
        return _result(EVIDENCE_RELEVANT, None,
                       f"unverifiable: {', '.join(other)} is runtime or other tool output, whose "
                       "relevance to a code location is not judged by address")
    if decompiled and claims.addresses:
        return _result(EVIDENCE_RELEVANT, None,
                       f"unverifiable: {', '.join(decompiled)} is decompiled code, which prints "
                       f"no addresses, and the location gives one ({claimed})")
    if decompiled and claims.names() and (img is None or not img.symbols_complete
                                          or img.rust_v0):
        # Without a complete symbol table Ghidra prints FUN_ names, so the model's name may be
        # its own label for the decompiled function.
        return _result(EVIDENCE_RELEVANT, None,
                       f"unverifiable: {', '.join(decompiled)} is decompiled code and the target "
                       f"has no complete symbol table, so {claimed} may be the model's label")
    return _result(EVIDENCE_RELEVANT, False,
                   f"no cited tool record mentions {claimed}: {listed}",
                   f"no cited host tool record ({_ids(r for r, _ in tools) or 'cited'}) mentions "
                   "the claimed address, function or sink")


# --------------------------------------------------------------------------- 5. runtime relevance
#: Function names that say nothing about where a bug is: an entry point every program has. A
#: frame naming one of them, an import or a sink is not a tie to the claimed function.
_GENERIC_FUNCTIONS = frozenset({"main", "wmain", "winmain", "wwinmain", "dllmain", "start",
                                "_start", "entry", "mainCRTStartup".lower(),
                                "wmainCRTStartup".lower(), "WinMainCRTStartup".lower(),
                                "DllMainCRTStartup".lower(), "__libc_start_main"})


def _subject(rec: Mapping[str, Any], ctx: Context) -> dict[str, Any]:
    """`evidence.runtime_subject` of a record, memoised per Context (the computed subject, not
    the raw text). A truncated record is read through `read_raw`, at most MAX_TEXT characters;
    one that cannot be read whole is parsed from its excerpt."""
    key = (rec.get("id"), rec.get("hash"), rec.get("raw_ref"))
    hit = ctx._subjects.get(key)
    if hit is not None:
        return hit
    raw: str | None = None
    if rec.get("truncated") and ctx.read_raw is not None:
        try:
            full = ctx.read_raw(rec)
        except Exception:  # noqa: BLE001 - an unreadable record is parsed from its excerpt
            full = None
        if isinstance(full, str) and len(full) <= MAX_TEXT:
            raw = full
    subj = _ev.runtime_subject(rec, raw)
    ctx._subjects[key] = subj
    return subj


#: Extensions a process may be named without (Frida is given `app` for `app.exe`).
_EXE_EXTENSIONS = (".exe", ".com", ".scr")


def _norm_name(name: Any) -> str:
    """A program name as compared here: the file name only, NFC, lower case (not case-folded:
    `STRASSE.exe` is not `straße.exe` to Windows)."""
    import unicodedata
    return unicodedata.normalize("NFC", _basename(name)).lower()


def _without_exe(name: str) -> str:
    return name[:-4] if name.endswith(_EXE_EXTENSIONS) else name


def _same_program(name: str, aliases: frozenset[str]) -> bool:
    """Whether a process or binary name is named like one of the target's names: equal, or equal
    once an executable extension (.exe/.com/.scr) is dropped from ONE side (`app` and `app.exe`,
    `Vendor.Agent` and `Vendor.Agent.exe`). Never two different extensions (`setup.exe` and
    `setup.tmp`, `app.exe` and `app.dll`) or a longer dotted name (`Vendor.Agent.Updater`)."""
    n = _norm_name(name)
    if not n:
        return False
    for alias in aliases:
        a = _norm_name(alias)
        if a and (n == a or n == _without_exe(a) or _without_exe(n) == a):
            return True
    return False


def identity_match(rec: Mapping[str, Any], ctx: Context | None) -> bool | None:
    """`evidence.identity_matches` of a record against the Context's target: True when the
    image the tool verified (or, for a library, a loaded module it lists) has the target's
    SHA-256, False when it is another program's, None when unknown. The target is hashed only
    when a record carries an identity to compare."""
    if ctx is None or _ev.identity_of(rec) is None:
        return None
    return _ev.identity_matches(rec, ctx.target_digest(), ctx.target_library(),
                                macho=ctx.target_is_macho())


def _process_tie(rec: Mapping[str, Any], ctx: Context) -> str | None:
    """How a host runtime record observed the target's own process, or None. A triage report is
    runtime proof only when its binary is the project's target (`evidence._triage_ok`). An
    identity the tool verified (P1-1) ties by hash, before any name is read."""
    if identity_match(rec, ctx) is True:
        return "ran an image whose verified SHA-256 is the target's"
    if _ev.server_of(rec) == "fuzz" and _ev.tool_of(rec) == "triage_crash":
        return "the triaged binary is the project's target"
    hit = next((n for n in _subject(rec, ctx).get("processes") or []
                if n and _same_program(n, ctx.target_aliases)), None)
    return (f"observed a process named like the target ({_q(hit)})" if hit is not None
            else None)


def check_runtime_relevant(finding: Mapping[str, Any], known: Mapping[str, Mapping[str, Any]],
                           ctx: Context, claims: Claims | None = None) -> dict[str, Any]:
    """Whether a cited runtime record is about the claim (R1-01). Advice only: never `False`.

    `ok: True` (tied) when a cited host runtime record observed a process named like the target
    (a Procmon event query or a Frida trace naming one of the target's names, `_same_program`;
    a name is not proof of identity), or a triage of the target, or
    the claim itself: an address it records (a breakpoint hit, the stop, a call-stack frame, a
    fault, a Frida caller) is the claimed address or function entry in one of its forms; the
    API a breakpoint was set on, or a hook intercepted, is the sink the finding names; a frame's
    symbol names the claimed function (not an import, a sink or an entry point every program
    has). `ok: None` (unverifiable) otherwise.

    It never fails. A process name other than the target's is not proof of another program
    (fix round 1, lead's decision): the query may have been filtered to a child process (the
    command an injection ran), the target may relaunch under another name, Frida names what the
    model passed it, an 8.3 name or a renamed delivery differs from the stored one.

    Identity, not names (batch 18, P1-1): a record whose host-computed `runtime_identity` (the
    SHA-256 the Frida, triage or x64dbg server verified for the image it ran, read from the
    server's own header, `evidence.runtime_identity`) is the target's is tied first; for a library target, a
    loaded module with the target's SHA-256 counts. A record whose identity is another
    program's ties by nothing else in it and is listed as such here (still `ok: None`); the
    status is lowered by provenance, not by this check: when EVERY cited host runtime record
    carries an identity and none is the target's, `intake.identity_bound` takes their runtime
    proof away and CONFIRMED_DYNAMIC is stored as CONFIRMED_STATIC (LLM authority) or capped by
    the gate (deterministic authority). A record without an identity keeps the name rule above.
    Function bounds are not known, an x64dbg record without a verified image (before batch 21, a
    remote plugin, a path the bridge could not read) does not name its debuggee, and a capture
    does not say where it was taken. A bridge-posted record never grounds a claim alone.
    """
    cited = _cited(finding, known)
    host = [(r, rec) for r, rec in cited if _ev.is_host_produced(rec)
            and _ev.is_runtime_record(rec)]
    if not host:
        bridge = [r for r, rec in cited if _ev.server_of(rec) in _ev.RUNTIME_SERVERS
                  and not _ev.is_host_produced(rec)]
        if bridge:
            return _result(RUNTIME_RELEVANT, None,
                           "unverifiable: only bridge-posted or unlabelled runtime-tool records ("
                           + _ids(bridge[:MAX_LISTED]) + "); ReTrace did not observe them, so "
                           "they never ground a claim alone")
        return _result(RUNTIME_RELEVANT, None, "not applicable: no cited host runtime record")
    unread = len(host) > MAX_CITED
    host = host[:MAX_CITED]
    claims = claims or location_claims(finding.get("location"), ctx.target_name)
    img = ctx.image
    refs = [str(r) for r in finding.get("evidence_refs") or []]
    bases = runtime_bases(known, refs, ctx.target_name, ctx)[0] if img else []
    forms = _claim_forms(img, claims, bases)[0]
    imports = {i.lower() for i in ctx.imports}
    want_names = {n.lower() for n, _v in claims.coded}
    want_names.update(n.lower() for n in claims.names())
    want_names.update(re.split(r"::|\.", n.lower())[-1] for n in claims.names())
    want_names = {w for w in want_names if w not in _GENERIC_FUNCTIONS and w not in imports
                  and not sink_classes(w)}
    sinks = {_canon(s): s for s in named_sinks(finding)}
    tied: list[str] = []
    unknown: list[str] = []
    for ref, rec in host:
        if identity_match(rec, ctx) is False:
            # Another program, by the hash of the image the tool verified: no name, API or
            # address in it ties it to this claim. Its runtime proof is taken away by provenance
            # (`intake.identity_bound`), not here.
            unknown.append(f"{ref} (ran another program: the SHA-256 the tool verified is not "
                           "the target's)")
            continue
        how = _process_tie(rec, ctx)
        if how is not None:
            tied.append(f"{ref} {how}")
            continue
        subj = _subject(rec, ctx)
        shared = sorted(forms & set(subj.get("addresses") or []))
        api = next((a for a in subj.get("apis") or [] if _canon(a) in sinks), None)
        words = _words_of(" ".join(subj.get("words") or [])) & want_names
        if shared:
            tied.append(f"{ref} observed {_hexs(shared[0])}, a form of the claimed address or "
                        "function entry")
        elif api is not None:
            tied.append(f"{ref} broke on or hooked {_q(api)}, a sink the finding names")
        elif words:
            tied.append(f"{ref} has a frame that names {_q(sorted(words)[0])}, as the "
                        "location does")
        else:
            names = [n for n in subj.get("processes") or [] if n][:3]
            seen = f"observed {', '.join(_q(n) for n in names)}; " if names else ""
            unknown.append(f"{ref} ({seen}no address, API, frame or process of the claim)")
    if tied:
        return _result(RUNTIME_RELEVANT, True, "; ".join(tied[:MAX_LISTED]))
    head = (f"the host runtime records past the first {MAX_CITED} were not read; "
            if unread else "")
    more = (f"; {len(unknown) - MAX_LISTED} more like it" if len(unknown) > MAX_LISTED else "")
    return _result(RUNTIME_RELEVANT, None,
                   "unverifiable: " + head + "; ".join(unknown[:MAX_LISTED]) + more)


# --------------------------------------------------------------------------- runtime call site
# Batch 19, P1-2: a runtime record bound to a call site resolved in the image. The anti-FP rule
# `overflow_from_strcpy_import` ("an imported strcpy/memcpy is not an overflow without a
# reachable, unbounded call site") is lifted for one finding only when ReTrace's own records show
# the debuggee stopped in that sink, called from a call site Ghidra located in the claimed
# function. Every value compared here is one a tool wrote: the model chooses which records to
# cite and what the location says, never the addresses in them.

#: Bytes from a call instruction to its return address on x86/x64: `call reg` is 2 (FF D0),
#: 3 with a REX prefix; `call rel32` 5; `call [rip+disp32]` (an IAT call) and `call [abs32]` 6;
#: a REX-prefixed `call [reg+disp32]` 7. Longer forms (SIB with disp32 and REX, 8 bytes) are not
#: bound: no lift, never a wrong one.
CALL_LENGTH_MIN, CALL_LENGTH_MAX = 2, 7
#: Host x64dbg tools whose answer is a stop on a named API (`api`, `api_address`).
_API_STOP_TOOLS = frozenset({"BreakAtApiAndInspect"})
#: `## Caller <name> (call site <addr>)` of a decompile_callers answer, optionally tagged.
_CALLER_HEADING = re.compile(r"## Caller (.{1,400}) \(call site ((?:[A-Za-z_][A-Za-z0-9_]{0,31}:)?"
                             r"(?:0x)?[0-9a-fA-F]{1,16})\)(?: \[t:[0-9a-f]{8}\])?")
_FENCE_RUN = re.compile(r"(`{3,})")


@dataclass(frozen=True)
class CallsiteBinding:
    """A host stop on `sink`, its call stack's first frame and the target's runtime base, bound
    to the call site Ghidra located: `callsite` (Ghidra's address, the image's preferred base)
    in `function`, `return_address - runtime_base + image_base - callsite` bytes before the
    rebased return address."""
    sink: str
    callsite: int
    function: str
    return_address: int
    runtime_base: int
    image_base: int
    stop_ref: str
    stack_ref: str
    modules_ref: str
    xref_ref: str

    def detail(self) -> str:
        rebased = self.return_address - self.runtime_base + self.image_base
        return (f"{self.stop_ref} stopped in {self.sink}; the first frame of {self.stack_ref} "
                f"returns to {_hexs(self.return_address)}, {_hexs(rebased)} rebased from the "
                f"runtime base {_hexs(self.runtime_base)} ({self.modules_ref}), "
                f"{rebased - self.callsite} bytes after the call at {_hexs(self.callsite)} in "
                f"{_q(self.function) or 'an unnamed function'} ({self.xref_ref})")

    def reason(self) -> str:
        """Fixed wording, the sink's canonical name (one of the rule's four words) and ids."""
        return (f"anti-FP[overflow_from_strcpy_import] lifted for this call site: a host x64dbg "
                f"stop on {self.sink} ({self.stop_ref}) returns right after the call at "
                f"{_hexs(self.callsite)} located by Ghidra ({self.xref_ref}), rebased with "
                f"{self.modules_ref} and read from {self.stack_ref}")


def _x64dbg_doc(rec: Mapping[str, Any], ctx: Context) -> dict[str, Any] | None:
    """The JSON object a host x64dbg record's FULL output holds, or None (not JSON, cut short
    and not readable whole)."""
    body = str(rec.get("raw_excerpt") or "")
    if rec.get("truncated"):
        full = ctx.full_text(rec)
        if full is None or len(full) > MAX_TEXT:
            return None
        body = full
    return _ev._as_json(body.strip())


def _api_stops(cited: list[tuple[str, Mapping[str, Any]]], ctx: Context,
               sinks: frozenset[str], runtime_refs: frozenset[str]
               ) -> list[tuple[str, str, int, int, str]]:
    """(ref, sink, stop address, stack pointer, module) of every cited host stop on one of
    `sinks`: a BreakAtApiAndInspect that hit (the runtime flag) at the very address the debugger
    resolved for the API, with the stack pointer it read there. `module` is the DLL the API was
    resolved in (the `module!api` of the answer), lower case, with `.dll` when it has no
    extension."""
    out: list[tuple[str, str, int, int, str]] = []
    for ref, rec in cited:
        if (ref not in runtime_refs or _ev.server_of(rec) != "x64dbg"
                or _ev.tool_of(rec) not in _API_STOP_TOOLS or not _ev.is_runtime_record(rec)):
            continue
        doc = _x64dbg_doc(rec, ctx)
        if not doc or doc.get("hit") is not True or doc.get("error") is not None:
            continue
        head = doc.get("debuggee")
        if not isinstance(head, Mapping) or head.get("state") != "paused":
            continue                    # the runtime flag's own rule (`evidence._x64dbg_stop_ok`)
        module, _bang, name = str(doc.get("api") or "").rpartition("!")
        api = name.strip().lstrip("_").lower()
        if api not in sinks:
            continue
        module = _basename(module.strip()).lower()
        if module and "." not in module:
            module += ".dll"
        stop = _ev._hexint(doc.get("stopped_at"))
        if stop is None or stop != _ev._hexint(doc.get("breakpoint")) \
                or stop != _ev._hexint(doc.get("api_address")):
            continue
        csp = _ev._hexint(doc.get("csp"))
        if csp is None:
            continue
        out.append((ref, api, stop, csp, module))
    return out


#: The API-set DLLs a UCRT program imports its C runtime from resolve to this module at run time.
_UCRT = "ucrtbase.dll"


def _imported_from(module: str, img: ImageMap) -> bool:
    """Whether the target imports from `module` (the DLL a stop's API was resolved in): one of
    its import DLLs, or ucrtbase.dll for a program importing the api-ms-win-crt-* API sets. A
    stop resolved in another DLL is that DLL's function, not the one the target calls."""
    if not module:
        return False
    dlls = {d.lower() for d in img.import_dlls}
    return module in dlls or (module == _UCRT and any(d.startswith("api-ms-win-crt-")
                                                      for d in dlls))


def _first_frame(rec: Mapping[str, Any], ctx: Context) -> tuple[int, int, int] | None:
    """(addr, from, to) of a GetCallStack answer's FIRST entry, the innermost frame (x64dbg's
    meaning, `servers/x64dbg.py`: `addr` the stack slot of the return address, `from` inside the
    callee, `to` the return address in the caller), or None."""
    doc = _x64dbg_doc(rec, ctx)
    entries = doc.get("entries") if doc else None
    if not isinstance(entries, list) or not entries or not isinstance(entries[0], Mapping):
        return None
    first = entries[0]
    values = tuple(_ev._hexint(first.get(k)) for k in ("addr", "from", "to"))
    return None if any(v is None for v in values) else values   # type: ignore[return-value]


def _target_runtime_bases(cited: list[tuple[str, Mapping[str, Any]]], ctx: Context,
                          img: ImageMap | None = None) -> tuple[list[tuple[int, str]], int]:
    """((base, ref) of the target's module in the cited host x64dbg GetModuleList answers, the
    number of modules named like the target but laid out otherwise). A module list does not say
    which image is debugged (the stops' `debuggee` header does, since batch 21, and an identity
    of another program already keeps a stop out of `runtime_refs`), so the name rule applies (ADR 0007, batch 18): a module whose name or
    path's file name is one of the target's names (`_same_program`). With the image map, a
    module whose `size` is not the image's SizeOfImage, or whose `entry - base` is not its
    AddressOfEntryPoint, is another build of that name (when the answer gives them; an
    unreadable value counts as a mismatch)."""
    out: list[tuple[int, str]] = []
    other_layout = 0
    for ref, rec in cited:
        if _ev.server_of(rec) != "x64dbg" or _ev.tool_of(rec) != "GetModuleList":
            continue
        doc = _x64dbg_doc(rec, ctx)
        modules = doc.get("modules") if doc else None
        for m in modules if isinstance(modules, list) else []:
            if not isinstance(m, Mapping):
                continue
            names = [str(m.get("name") or ""), _basename(m.get("path"))]
            if not any(n and _same_program(n, ctx.target_aliases) for n in names):
                continue
            base = _ev._hexint(m.get("base"))
            if base is None:
                continue
            if img is not None and not _same_layout(m, base, img):
                other_layout += 1
                continue
            if base not in [b for b, _r in out]:
                out.append((base, ref))
    return out, other_layout


def _same_layout(module: Mapping[str, Any], base: int, img: ImageMap) -> bool:
    """A GetModuleList module's `size` and `entry` (when given) are the image's."""
    if module.get("size") not in (None, ""):
        if _ev._hexint(module.get("size")) != img.size:
            return False
    if module.get("entry") not in (None, "") and img.entry_rva:
        entry = _ev._hexint(module.get("entry"))
        if entry is None or entry - base != img.entry_rva:
            return False
    return True


#: (project, record hash, raw ref, truncated, reader) -> the call sites of a decompile_callers
#: answer, so one answer is parsed once however many stops and frames are bound.
_CALLERS_CACHE: OrderedDict[Any, list[dict[str, str]]] = OrderedDict()
_CALLERS_CACHE_MAX = 1024


def _callers_sites(rec: Mapping[str, Any], ctx: Context) -> list[dict[str, str]]:
    key = (ctx.project, rec.get("hash"), rec.get("raw_ref"), bool(rec.get("truncated")),
           ctx.read_raw is not None)
    hit = _cache_get(_CALLERS_CACHE, key) if rec.get("hash") else None
    if hit is not None:
        return hit
    out = _parse_callers(rec, ctx)
    return _cache_put(_CALLERS_CACHE, key, out, _CALLERS_CACHE_MAX) if rec.get("hash") else out


def _parse_callers(rec: Mapping[str, Any], ctx: Context) -> list[dict[str, str]]:
    """The call sites of a host `decompile_callers` answer: its `## Caller <name> (call site
    <addr>)` headings OUTSIDE every code fence. Only the bridge writes there: each caller's code
    sits in a fence longer than any backtick run inside it, so a heading the target's code holds
    stays inside one. The bridge lists the first call site per function and does not say
    whether it is a call or a jump (`ref_type` "")."""
    from .. import xref_enrich as _xe

    body = str(rec.get("raw_excerpt") or "")
    if rec.get("truncated"):
        full = ctx.full_text(rec)
        if full is not None:
            body = full[:MAX_TEXT]
    sites: list[dict[str, str]] = []
    fence = ""
    for line in body.split("\n"):
        line = line.rstrip("\r")
        if fence:
            if line == fence:
                fence = ""
            continue
        run = _FENCE_RUN.match(line)
        if run:
            fence = run.group(1)
            continue
        m = _CALLER_HEADING.fullmatch(line)
        if m:
            addr = m.group(2).rsplit(":", 1)[-1]
            sites.append({"callsite": _xe._norm_addr(addr), "function": _xe.clean_name(m.group(1)),
                          "ref_type": ""})
    return sites


def _sink_sites(known: Mapping[str, Mapping[str, Any]], ctx: Context, sink: str
                ) -> list[tuple[str, dict[str, str]]]:
    """(ref, site) of every call site of `sink` in the project's host Ghidra answers: the xref
    tools (`get_function_xrefs`, a CALL type only: a jump is a tail call, which leaves no return
    frame) and `decompile_callers`. The answer must be about the sink itself (its argument, the
    record's `function`, is the sink's name), not a variant (`strcpy_s`) of it."""
    from .. import xref_enrich as _xe

    out: list[tuple[str, dict[str, str]]] = []
    for ans in xref_answers(known, ctx, {_canon(sink)}):
        if _xe.bare(ans.symbol) != sink:
            continue
        out.extend((ans.ref, s) for s in ans.sites if "CALL" in s.get("ref_type", ""))
    for ref, rec in known.items():
        if (not isinstance(rec, Mapping) or not _ev.is_host_produced(rec)
                or _ev.server_of(rec) != "ghidra" or _ev.tool_of(rec) != "decompile_callers"):
            continue
        loc = rec.get("location") if isinstance(rec.get("location"), Mapping) else {}
        if _xe.bare(str(loc.get("function") or "")) != sink:
            continue
        out.extend((str(ref), s) for s in _callers_sites(rec, ctx))
    return out


def bind_runtime_callsite(finding: Mapping[str, Any], known: Mapping[str, Mapping[str, Any]],
                          ctx: Context | None, sinks: Iterable[str],
                          runtime_refs: Iterable[str]
                          ) -> tuple[CallsiteBinding | None, str]:
    """Bind a cited host stop on one of `sinks` to the call site the finding claims, or say why
    it cannot be bound. Returns (binding, "") or (None, why); `why` is "" when the finding cites
    no host stop on those sinks at all (nothing to explain).

    ALL of these must hold, each read from a record ReTrace's host produced:

    1. a cited x64dbg `BreakAtApiAndInspect` that hit (the runtime flag: since batch 21 `hit`
       true with the debuggee verified paused at cip in the same reply) on one of `sinks`, at
       the address the debugger resolved for it (`stopped_at` = `breakpoint` = `api_address`),
       with the stack pointer it read (`csp`), resolved in a DLL the target imports from
       (`_imported_from`); `runtime_refs` are the provenance's host runtime records (another
       program's, by a verified identity, are not among them);
    2. a cited x64dbg `GetCallStack` whose FIRST frame is that stop: `from` the stop address,
       `addr` its stack pointer (the slot holding the return address); its `to` is the return
       address in the caller;
    3. a cited x64dbg `GetModuleList` that gives the target (by name: a module list names no
       image identity) exactly one runtime base, with the image's size and entry point when the answer
       gives them (`_same_layout`), and the return address inside the target's image;
    4. that return address rebased onto the image's preferred base (the base Ghidra uses for a
       PE) is executable code, and exactly one host Ghidra call site of the same sink lies
       CALL_LENGTH_MIN..CALL_LENGTH_MAX bytes before it;
    5. that call site is the finding's: its function is the only function the location names
       (or a `FUN_` name of an address it names), or the location names the call site itself;
       and the location names no other call site of the sink.

    Not bound, by construction: a tail call (no return frame comes back after a jump, and a
    jump is not a CALL reference); a call through the target's own thunk that Ghidra lists under
    another name; a stop the CRT made (its return address is outside the target); a stack read
    at another stop; a module list naming the target twice; a non-PE target (x64dbg debugs
    Windows images). Ambiguity is never resolved in the finding's favour."""
    wanted = frozenset(str(s).lower() for s in sinks if s)
    runtime = frozenset(str(r) for r in runtime_refs or ())
    img = ctx.image if ctx is not None else None
    if not wanted or ctx is None:
        return None, ""
    cited = _host_cited(finding, known)
    stops = _api_stops(cited, ctx, wanted, runtime)
    if not stops:
        return None, ""
    if img is None or img.fmt != "PE":
        return None, ("not bound: the call site of a runtime stop is resolved only in a PE image "
                      "the engine has parsed")
    foreign = [s for s in stops if not _imported_from(s[4], img)]
    stops = [s for s in stops if _imported_from(s[4], img)]
    if not stops:
        return None, (f"not bound: {_ids(s[0] for s in foreign)} stopped in a module the target "
                      f"does not import {foreign[0][1]} from")
    frames = [(ref, fr) for ref, rec in cited
              if _ev.server_of(rec) == "x64dbg" and _ev.tool_of(rec) == "GetCallStack"
              and _ev.is_runtime_record(rec) and ref in runtime
              and (fr := _first_frame(rec, ctx)) is not None]
    bound = [(stop, sref, fr) for stop in stops for sref, fr in frames
             if fr[1] == stop[2] and fr[0] == stop[3]]
    if not bound:
        return None, (f"not bound: no cited host GetCallStack has, as its first frame, the stop of "
                      f"{_ids(s[0] for s in stops)} (its address and stack pointer)")
    bases, other_layout = _target_runtime_bases(cited, ctx, img)
    if not bases and other_layout:
        return None, ("not bound: the cited module list names a module like the target, but its "
                      "size or entry point is not the target's (another build)")
    if not bases:
        return None, ("not bound: no cited host GetModuleList names the target's module, so its "
                      "runtime base is unknown")
    if len(bases) > 1:
        return None, ("not bound: the cited module lists give the target more than one runtime "
                      "base")
    base, mref = bases[0]
    claims = location_claims(finding.get("location"), ctx.target_name, img.symbols)
    imports = {i.lower() for i in ctx.imports}
    claimed_funcs = {n.lower() for n, _v in claims.coded} | {
        n.lower() for n in claims.names()
        if n.lower() not in imports and not sink_classes(n) and n.lower() not in wanted}
    claimed_addrs = _claimed_addresses(img, claims, [(base, mref)])
    why = ""
    sites_of: dict[str, list[tuple[str, dict[str, str]]]] = {}
    for (stop_ref, sink, _stop, _csp, _mod), stack_ref, (_slot, _frm, ret) in bound:
        if not base <= ret < base + img.size:
            why = (f"not bound: the first frame of {stack_ref} returns to {_hexs(ret)}, outside "
                   f"the target's image at the runtime base {_hexs(base)} ({mref}) (a call from "
                   "another module)")
            continue
        va = ret - base + img.base
        where = locate(img, va)
        if where is None or where[1] is not True:
            why = (f"not bound: the return address {_hexs(ret)} rebased to {_hexs(va)} is not in "
                   "executable code")
            continue
        near: dict[int, list[tuple[str, str]]] = {}
        every: set[int] = set()
        if sink not in sites_of:
            sites_of[sink] = _sink_sites(known, ctx, sink)        # once per sink, not per pair
        for xref, site in sites_of[sink]:
            try:
                at = int(site["callsite"], 16)
            except (KeyError, ValueError):
                continue
            every.add(at)
            if CALL_LENGTH_MIN <= va - at <= CALL_LENGTH_MAX:
                near.setdefault(at, []).append((xref, str(site.get("function") or "")))
        if not near:
            why = (f"not bound: no host Ghidra call site of {sink} lies "
                   f"{CALL_LENGTH_MIN}-{CALL_LENGTH_MAX} bytes before {_hexs(va)} (the return "
                   f"address of {stack_ref}, rebased)")
            continue
        if len(near) > 1:
            why = f"not bound: more than one call site of {sink} ends near {_hexs(va)}"
            continue
        at, named = next(iter(near.items()))
        funcs = {fn for _x, fn in named}
        if len(funcs) > 1:
            why = f"not bound: the Ghidra answers name different functions for {_hexs(at)}"
            continue
        fn = funcs.pop()
        if claimed_addrs & (every - {at}):
            # The location names another call site of the sink: which call is claimed?
            why = (f"not bound: the location names another call site of {sink} than the one the "
                   f"stop returns to ({_hexs(at)})")
            continue
        locate_site = locate(img, at)
        if locate_site is None or locate_site[1] is not True:
            why = f"not bound: the call site {_hexs(at)} is not in executable code of the image"
            continue
        fn_addr = _FUNC_ADDR_RE.fullmatch(fn) if fn else None
        by_name = bool(fn) and fn.lower() in claimed_funcs and claimed_funcs <= {fn.lower()}
        by_label = (fn_addr is not None and int(fn_addr.group(2), 16) in claimed_addrs
                    and claimed_funcs <= {fn.lower()})
        by_site = at in claimed_addrs and claimed_funcs <= {fn.lower()}
        if not (by_name or by_label or by_site):
            why = (f"not bound: the call site the stop returns to ({_hexs(at)}"
                   + (f" in {_q(fn)}" if fn else "")
                   + ") is not the one the location names")
            continue
        return CallsiteBinding(sink, at, fn, ret, base, img.base, stop_ref, stack_ref, mref,
                               named[0][0]), ""
    return None, why


# --------------------------------------------------------------------------- sink families
#: printf-family functions: a non-literal format is CWE-134 in any of them.
_FORMAT = frozenset({
    "printf", "fprintf", "sprintf", "snprintf", "vprintf", "vfprintf", "vsprintf", "vsnprintf",
    "swprintf", "vswprintf", "wprintf", "fwprintf", "vwprintf", "vfwprintf", "wsprintf",
    "wvsprintf", "dprintf", "vdprintf", "asprintf", "vasprintf", "syslog", "vsyslog",
    "snwprintf", "vsnwprintf", "stringcchprintf", "stringcbprintf", "stringcchvprintf",
    "stringcbvprintf", "printk", "g_printf", "g_strdup_printf"})
#: Process-execution and library-load APIs the engine raises no lead on but the review still
#: recognises: the catalogue column of `reforge.sinks` (W4-2: one list, not a copy here).
_EXEC_EXTRA = _catalogue.keys("exec", engine=False)
_LOAD_EXTRA = _catalogue.keys("load", engine=False)
_NETWORK = frozenset({
    "recv", "recvfrom", "recvmsg", "wsarecv", "wsarecvfrom", "wsarecvmsg", "accept", "wsaaccept",
    "acceptex", "listen", "bind", "connect", "wsaconnect", "socket", "wsasocket", "wsastartup",
    "getaddrinfo", "gethostbyname", "internetreadfile", "internetreadfileex", "internetopenurl",
    "internetconnect", "httpopenrequest", "httpsendrequest", "httpqueryinfo", "winhttpopen",
    "winhttpconnect", "winhttpreaddata", "winhttpreceiveresponse", "urldownloadtofile",
    "urlopenblockingstream", "rpcserverlisten", "rpcserveruseprotseq", "rpcserveruseprotseqep",
    "httpreceivehttprequest", "httpreceiverequestentitybody", "websocketreceive", "ssl_read",
    "ssl_accept", "bio_read", "curl_easy_perform", "createnamedpipe"})
_DYNAMIC_RESOLUTION = _catalogue.keys("dyn_resolve")
#: Imports that show the C runtime is linked dynamically: a printf-family call would show too.
_DYNAMIC_CRT = frozenset({"malloc", "free", "memset", "memcpy", "strlen", "exit", "calloc",
                          "realloc", "fopen", "fclose", "fwrite", "initterm", "p___argv",
                          "getmainargs", "cexit", "libc_start_main", "crt_atexit"})

_MEMORY_CWES = frozenset({119, 120, 121, 122, 787})
_RULES: dict[int, tuple[str, frozenset[str], str]] = {
    # cwe: (family label, sink classes that fit, rule for absence)
    **{c: ("memory-corruption", frozenset({"mem_copy", "unbounded", "format", "alloc_int",
                                           "source"}), "unknown") for c in _MEMORY_CWES},
    134: ("format-string", frozenset({"format"}), "crt"),
    77: ("command-execution", frozenset({"exec"}), "imports"),
    78: ("command-execution", frozenset({"exec"}), "imports"),
    88: ("command-execution", frozenset({"exec"}), "imports"),
    426: ("library-load or exec", frozenset({"load", "exec"}), "imports"),
    427: ("library-load or exec", frozenset({"load", "exec"}), "imports"),
}


def _bare_variants(sym: str) -> set[str]:
    s = str(sym or "").strip().lower().lstrip("_")
    if s.startswith("imp_"):
        s = s[4:].lstrip("_")
    out = {s}
    for suffix in ("_chk", "_s", "_l"):
        for v in list(out):
            if v.endswith(suffix):
                out.add(v[:-len(suffix)].lstrip("_"))
    for v in list(out):
        if v and v[-1] in "aw":
            out.add(v[:-1])
    return {v for v in out if v}


@functools.lru_cache(maxsize=65536)
def sink_classes(sym: str) -> frozenset[str]:
    """The sink classes a symbol belongs to (sinks.py classes, plus `format` for the whole
    printf family and `source` for input sources)."""
    from .. import sinks as _sinks

    out: set[str] = set()
    klass = _sinks.match(sym, _sinks.SINKS)
    if klass:
        out.add(klass)
    variants = _bare_variants(sym)
    if variants & _FORMAT:
        out.add("format")
    if variants & _EXEC_EXTRA:
        out.add("exec")
    if variants & _LOAD_EXTRA:
        out.add("load")
    if _sinks.match(sym, _sinks.SOURCES):
        out.add("source")
    return frozenset(out)


def _is_sinkish(sym: str) -> bool:
    return bool(sink_classes(sym) - {"source"})


def _finding_words(finding: Mapping[str, Any], fields: tuple[str, ...]) -> list[str]:
    parts = []
    for key in fields:
        value = finding.get(key)
        if isinstance(value, (list, tuple)):
            value = " ".join(str(v) for v in value)
        parts.append(str(value or ""))
    text = " ".join(parts)[:MAX_FINDING_TEXT]
    out: list[str] = []
    for m in _IDENT_RE.finditer(text):
        w = m.group(0)
        for p in ([w] + re.split(r"::|\.", w) if ("::" in w or "." in w) else [w]):
            if p and len(p) <= 64:
                out.append(p)
    return out


def named_sinks(finding: Mapping[str, Any],
                fields: tuple[str, ...] = ("title", "location", "evidence"),
                sources: bool = False) -> list[str]:
    """Sink symbols (and, with `sources`, input sources) the finding names in its title,
    location or evidence text."""
    out: list[str] = []
    for w in dict.fromkeys(_finding_words(finding, fields)):
        if _is_sinkish(w) or (sources and "source" in sink_classes(w)):
            out.append(w)
            if len(out) >= MAX_CLAIMS:
                break
    return out


def _cwe_ids(value: Any) -> list[int]:
    items = value if isinstance(value, (list, tuple)) else [value]
    out: list[int] = []
    for item in items:
        for m in re.finditer(r"CWE-(\d{1,5})(?!\d)", str(item or "")[:500], re.I):
            n = int(m.group(1))
            if n not in out:
                out.append(n)
    return out[:8]


# --------------------------------------------------------------------------- 6. CVSS
def _network_evidence(finding: Mapping[str, Any], known: Mapping[str, Mapping[str, Any]],
                      ctx: Context) -> str | None:
    for sym, desc in (ctx.sources or {}).items():
        if "network" in str(desc).lower():
            return f"network source {_q(sym)} ({_q(desc)})"
    if ctx.info.network:
        return f"network API {_q(ctx.info.network)} imported"
    for ref, rec in _host_cited(finding, known):
        if _ev.server_of(rec) == "tshark":
            return f"cited capture {ref}"
    return None


def check_cvss_consistent(finding: Mapping[str, Any], known: Mapping[str, Mapping[str, Any]],
                          ctx: Context) -> dict[str, Any]:
    from .. import severity as _sev

    text = (finding.get("llm_cvss_vector") or finding.get("stated_cvss_vector")
            or finding.get("cvss_vector"))
    if not text:
        return _result(CVSS_CONSISTENT, None, "not applicable: no CVSS vector stated")
    try:
        vec = cvss.parse(text)
    except cvss.CvssError as exc:
        return _result(CVSS_CONSISTENT, False, f"the stated vector is not CVSS 3.1: {exc}",
                       "the stated vector is not a valid CVSS 3.1 base vector")
    score = cvss.score(vec)
    band = _sev.cvss_band_name(score)
    canonical = cvss.vector(vec)
    declared = _sev.norm_severity(str(finding.get("severity") or "").strip().upper(), default="")
    if declared and declared != band:
        return _result(CVSS_CONSISTENT, False,
                       f"declared {declared}, but {canonical} scores {score} ({band})",
                       f"declared {declared}, but the stated vector scores {score} ({band})")
    if vec["AV"] == "N":
        why = _network_evidence(finding, known, ctx)
        img = ctx.image
        if why is None:
            head = f"unverifiable: {canonical} scores {score} ({band}); AV:N "
            if not ctx.imports:
                return _result(CVSS_CONSISTENT, None, head + "cannot be checked without the "
                                                             "import table")
            if img is not None and img.library:
                return _result(CVSS_CONSISTENT, None, head + "on a library, which takes its "
                                                             "input through its exports")
            if img is not None and img.managed:
                return _result(CVSS_CONSISTENT, None, head + "on managed code, whose imports do "
                                                             "not show its network use")
            if img is not None and img.ordinal_dlls & _NETWORK_DLLS:
                return _result(CVSS_CONSISTENT, None, head + "with network functions imported "
                                                             "by ordinal only")
            if ctx.info.dynamic_resolution:
                return _result(CVSS_CONSISTENT, None, head + "with no network API imported, but "
                                                             "the binary resolves APIs at runtime")
            return _result(CVSS_CONSISTENT, False,
                           f"{canonical} claims AV:N, but the binary imports no network input "
                           "(recv, WSARecv, InternetReadFile, WinHttpReadData, accept, ...) and "
                           "no cited record is a network capture",
                           "AV:N is stated, but the executable imports no network input and no "
                           "cited record is a network capture")
        return _result(CVSS_CONSISTENT, True,
                       f"{canonical} scores {score} ({band})"
                       + (", as declared" if declared else "") + f"; AV:N: {why}")
    return _result(CVSS_CONSISTENT, True,
                   f"{canonical} scores {score} ({band})" + (", as declared" if declared else ""))


# --------------------------------------------------------------------------- 7. CWE to sink
def check_cwe_matches_sink(finding: Mapping[str, Any], known: Mapping[str, Mapping[str, Any]],
                           ctx: Context) -> dict[str, Any]:
    ids = [c for c in _cwe_ids(finding.get("cwe")) if c in _RULES]
    if not ids:
        return _result(CWE_MATCHES_SINK, None, "not applicable: no CWE with a sink rule")
    named_all = named_sinks(finding, sources=True)
    named_loc = named_sinks(finding, ("location",))
    info = ctx.info
    img = ctx.image
    verdicts: list[dict[str, Any]] = []
    for cwe in ids:
        label, fits, absence = _RULES[cwe]
        fitting = [s for s in named_all if sink_classes(s) & fits]
        if fitting:
            verdicts.append(_result(CWE_MATCHES_SINK, True,
                                    f"CWE-{cwe} fits {', '.join(_q(s) for s in fitting[:3])} "
                                    "named by the finding"))
            continue
        loc_classes = {c for s in named_loc for c in sink_classes(s)} - {"source"}
        contradicts = bool(named_loc) and (
            loc_classes <= {"exec", "load"} if cwe in _MEMORY_CWES else bool(loc_classes))
        if contradicts:
            shown = ", ".join(f"{_q(s)} ({'/'.join(sorted(sink_classes(s) - {'source'}))})"
                              for s in named_loc[:3])
            verdicts.append(_result(CWE_MATCHES_SINK, False,
                                    f"CWE-{cwe} needs a {label} sink; the location names {shown}",
                                    f"CWE-{cwe} needs a {label} sink, and the location names a "
                                    "sink of another class"))
            continue
        # Imported sinks of the family; an input source alone does not show the operation.
        family = sorted(i for i, cls in info.classes.items() if (cls - {"source"}) & fits)
        if family:
            verdicts.append(_result(CWE_MATCHES_SINK, True,
                                    f"CWE-{cwe} fits {', '.join(_q(s) for s in family[:3])}"
                                    " imported by the binary (not named by the finding)"))
            continue
        if absence == "unknown" or not ctx.imports or (img is not None and img.managed):
            verdicts.append(_result(CWE_MATCHES_SINK, None,
                                    f"unverifiable: CWE-{cwe} names no {label} sink and none is "
                                    "imported; the code may do it inline or the imports are "
                                    "unknown"))
            continue
        if info.dynamic_resolution or (img is not None and img.ordinal_dlls):
            verdicts.append(_result(CWE_MATCHES_SINK, None,
                                    f"unverifiable: no {label} sink is named or imported by name, "
                                    "but the binary resolves APIs at runtime or imports by "
                                    "ordinal"))
            continue
        if absence == "crt" and not info.dynamic_crt:
            verdicts.append(_result(CWE_MATCHES_SINK, None,
                                    f"unverifiable: no {label} sink is named or imported, and the "
                                    "C runtime may be linked statically"))
            continue
        verdicts.append(_result(CWE_MATCHES_SINK, False,
                                f"CWE-{cwe} needs a {label} sink; the finding names none and the "
                                f"binary imports none ({len(ctx.imports)} imports)",
                                f"CWE-{cwe} needs a {label} sink; none is named and the binary "
                                f"imports none ({len(ctx.imports)} imports)"))
    failed_ = [v for v in verdicts if v["ok"] is False]
    if failed_:
        return failed_[0]
    passed = [v for v in verdicts if v["ok"] is True]
    return passed[0] if passed else verdicts[0]


# --------------------------------------------------------------------------- the review
def review(finding: Mapping[str, Any], known: Mapping[str, Mapping[str, Any]] | None,
           ctx: Context | None, *, status: str = "") -> list[dict[str, Any]]:
    """Every check, in CHECKS order, for one finding. `status` is the status the finding
    declares (the review runs before the gate rewrites it). Never raises: a check that fails
    unexpectedly reports itself as unverifiable."""
    known = known or {}
    ctx = ctx or Context()
    claims = location_claims(finding.get("location"), ctx.target_name,
                             ctx.image.symbols if ctx.image is not None else frozenset())
    answers: list[XrefAnswer] | None = None
    out: list[dict[str, Any]] = []
    for name in CHECKS:
        try:
            if name in (CALLSITE_LOCATED, FUNCTION_KNOWN) and answers is None:
                # Only the answers about the sinks the finding names are read.
                answers = xref_answers(known, ctx, {_canon(s) for s in named_sinks(finding)})
            if name == ADDRESS_IN_IMAGE:
                out.append(check_address_in_image(finding, known, ctx, claims))
            elif name == FUNCTION_KNOWN:
                out.append(check_function_known(finding, known, ctx, claims, answers))
            elif name == CALLSITE_LOCATED:
                out.append(check_callsite_located(finding, known, ctx, claims, answers))
            elif name == EVIDENCE_IS_TOOL_OUTPUT:
                out.append(check_evidence_is_tool_output(finding, known, ctx, status))
            elif name == EVIDENCE_RELEVANT:
                out.append(check_evidence_relevant(finding, known, ctx, claims))
            elif name == RUNTIME_RELEVANT:
                out.append(check_runtime_relevant(finding, known, ctx, claims))
            elif name == CVSS_CONSISTENT:
                out.append(check_cvss_consistent(finding, known, ctx))
            elif name == CWE_MATCHES_SINK:
                out.append(check_cwe_matches_sink(finding, known, ctx))
        except Exception as exc:  # noqa: BLE001 - advice must never break admission
            out.append(_result(name, None, f"unverifiable: the check could not run "
                                           f"({type(exc).__name__})"))
    return out


def failed(checks: Iterable[Mapping[str, Any]] | None) -> list[Mapping[str, Any]]:
    return [c for c in checks or [] if isinstance(c, Mapping) and c.get("ok") is False]


def reason(check: Mapping[str, Any]) -> str:
    """One failed check as a review reason: fixed wording and numbers ReTrace formatted, never
    a name read from the target (those stay in `detail`)."""
    text = check.get("reason")
    if isinstance(text, str) and text:
        return text
    return f"grounding {check.get('check')} failed"


def caps(checks: Iterable[Mapping[str, Any]] | None) -> bool:
    """True when a failed check caps the status under deterministic authority."""
    return any(c.get("check") in CAPPING for c in failed(checks))

