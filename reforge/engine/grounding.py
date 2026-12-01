"""Grounded review: the facts a finding states, checked against the binary (W2-9).

ADR 0006 makes the deterministic engine the reviewer of the model's findings, and ADR 0007 §6
makes `deterministic_review` the only engine verdict. Until now that verdict was the status
lattice alone: nothing checked that the address, the function, the evidence, the CVSS band or the
CWE a finding states exist in, or fit, the target. A local model inventing `sub_99999999` or a
HIGH finding carrying a 5.3 vector went to the client unremarked.

This module is a set of pure, offline checks over (finding, project evidence, `Context`). Each
returns `{"check", "ok", "detail"}` with the concrete value it saw:

* `ok: True`  - the fact holds, and `detail` says where (section and RVA, evidence id, symbol);
* `ok: False` - the engine KNOWS the fact does not hold (the address is outside every section,
  the xref answer lists other call sites, the vector scores another band);
* `ok: None`  - not applicable, or unverifiable: no target, no import table, a truncated record,
  managed code, runtime API resolution. Unknown is never reported as wrong.

The checks:

1. `address_in_image`: every hex address in `location` maps into the image (PE sections and
   headers; ELF sections and LOAD segments). A call site (`FUN_x @ 0x..`, `call 0x..`) and a
   decoded `FUN_`/`sub_` must be in executable code; `name @ 0x..` may label data. `rva 0x..`
   and `offset 0x..` are read as such; `name+0x40` is an offset into `name` and `token 0x..` a
   .NET metadata token, not addresses. Managed images are unverifiable. Rebased runtime addresses
   are accepted
   when a cited host x64dbg `GetModuleList` record gives the target's runtime base, and an ELF
   PIE at Ghidra's default base (0x100000 / 0x10000) is read back to its vaddr; each says so.
2. `function_known`: `FUN_`/`sub_` decode to executable code; a named function (`name(`,
   `name+0x`, `Class::method`, `module!name`) is in the exports, the ELF symbols (mangled names
   matched by their encoded parts), the imports, the located call sites, or the text of a cited
   tool record. A name next to a grounded `FUN_` address, a name before `@ 0x..` and a Ghidra
   data label (`DAT_..+0x10`) are labels and do not fail the check.
3. `callsite_located`: where a host Ghidra xref answer for a sink the finding names exists, the
   claimed address or function must be one of its call sites. It fails only when that answer was
   read whole and is complete (no pointer or data reference to the sink, no full page).
4. `evidence_is_tool_output`: a confirmed finding cites a tool record. Only records ReTrace's own
   host produced ground a claim; bridge-posted or unlabelled ones are unverifiable, not proof.
5. `evidence_relevant` (the ADR 0007 gap deferred here): the cited tool records say something
   about the claim - its address in any form, its function or its sink. It fails only when every
   cited record is static code-tool output (Ghidra, the static baseline) read whole; a runtime
   record is not judged by address, and a decompilation covers addresses up to 0x10000 past its
   function's entry. Rule 2 admits any host tool record, including one a background job wrote
   that the model never read; this check does not ask whether a record was read (ReTrace cannot
   know), it asks whether the record supports what is claimed.
6. `cvss_consistent`: the stated vector parses strictly (`engine.cvss`), its score band is the
   declared severity (CVSS "NONE" is ReTrace's "INFO"), and `AV:N` has a network input in the
   imports or the attack surface, or a cited capture. AV:L, PR and UI are not second-guessed.
7. `cwe_matches_sink`: memory corruption (CWE-119/120/121/122/787) fits a copy, unbounded-input,
   format, allocation or input sink; CWE-134 a printf-family sink; CWE-77/78/88 an exec sink;
   CWE-426/427 a load or exec sink. A sink counts when the finding names it or the binary
   imports it; a location naming only sinks of another class contradicts the CWE.

Advice, not a second judge (ADR 0006, 0007). `adapter.review` attaches the list as
`deterministic_review.grounding`; under LLM authority a failed check sets `agrees: False` and
leads the reasons, and the model's status stands. Under deterministic authority a failed
`address_in_image` or `function_known` caps the engine's status at HYPOTHESIS, with the reason in
`status_capped_note`. Nothing here refuses a finding; admission rules are unchanged.

Every parser here reads target-derived bytes or text and is linear: bounded regexes, no
backtracking alternatives, and hard caps on sections, symbols, names and text read.
"""
from __future__ import annotations

import functools
import mmap
import os
import re
import struct
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, FrozenSet, Iterable, List, Mapping, Optional, Set, Tuple

from . import cvss
from .. import evidence as _ev

ADDRESS_IN_IMAGE = "address_in_image"
FUNCTION_KNOWN = "function_known"
CALLSITE_LOCATED = "callsite_located"
EVIDENCE_IS_TOOL_OUTPUT = "evidence_is_tool_output"
EVIDENCE_RELEVANT = "evidence_relevant"
CVSS_CONSISTENT = "cvss_consistent"
CWE_MATCHES_SINK = "cwe_matches_sink"
CHECKS = (ADDRESS_IN_IMAGE, FUNCTION_KNOWN, CALLSITE_LOCATED, EVIDENCE_IS_TOOL_OUTPUT,
          EVIDENCE_RELEVANT, CVSS_CONSISTENT, CWE_MATCHES_SINK)
#: Failures that cap the engine's status at HYPOTHESIS under deterministic authority: a location
#: that does not exist in the target cannot be the location of a confirmed vulnerability.
CAPPING = frozenset({ADDRESS_IN_IMAGE, FUNCTION_KNOWN})

#: Bounds. Every one of them is a cap on target-derived or model-written input.
MAX_CLAIMS = 16            # addresses / functions read from one location
MAX_DETAIL = 300           # characters of one check's detail
MAX_TOKEN = 80             # characters of a name quoted in a detail
MAX_TEXT = 1_000_000       # characters of one evidence record read
MAX_FINDING_TEXT = 20_000  # characters of title + location + evidence scanned for sinks
MAX_SECTIONS = 4096
MAX_SYMBOLS = 200_000
MAX_NAME = 512
MAX_LISTED = 5             # call sites listed in a detail
#: Lines in one xref answer at which the tool's page is assumed full (the bridge's default
#: limit is 100): a full page may hide more call sites.
_XREF_PAGE = 100
#: Ghidra's default image base for a position-independent ELF (x86-64; 0x10000 elsewhere).
_GHIDRA_PIE_BASES = (0x100000, 0x10000)

#: Servers whose static output names code addresses and functions. `evidence_relevant` fails
#: only on records from these. A runtime record (x64dbg, Frida, Procmon, a capture) is not
#: judged by address: a breakpoint at a function's entry legitimately supports a bug deeper in
#: it, and function bounds are not known to the engine.
CODE_SERVERS = frozenset({"ghidra", "static_analysis"})
#: How far past a decompiled function's entry a claimed address is taken to be inside it, when
#: no function bounds are known (most functions are far smaller).
_FUNCTION_SPAN = 0x10000


# --------------------------------------------------------------------------- image map
@dataclass(frozen=True)
class Region:
    name: str
    start: int                 # virtual address, preferred base
    end: int                   # exclusive
    executable: bool
    raw_start: int = 0
    raw_end: int = 0


@dataclass(frozen=True)
class ImageMap:
    """What the engine knows about the target's layout and names, parsed once per file."""
    fmt: str                               # "PE" | "ELF"
    base: int                              # preferred image base (PE) / lowest LOAD vaddr (ELF)
    size: int                              # SizeOfImage (PE) / LOAD span (ELF)
    regions: Tuple[Region, ...]
    file_size: int = 0
    relocatable: bool = False              # ASLR-capable: PE DYNAMICBASE, ELF ET_DYN
    elf_dyn: bool = False
    managed: bool = False                  # .NET: the import table does not show what it calls
    exports: FrozenSet[str] = frozenset()
    symbols: FrozenSet[str] = frozenset()  # ELF defined function/object symbols
    imports: FrozenSet[str] = frozenset()

    def span(self) -> str:
        lo = min((r.start for r in self.regions), default=self.base)
        hi = max((r.end for r in self.regions), default=self.base + self.size)
        return f"0x{lo:x}-0x{hi:x}"


#: Bytes outside printable ASCII (and space) become "?" in a name read from the target.
_PRINTABLE = bytes(b if 0x20 < b < 0x7f else 0x3F for b in range(256))


def _name(raw: bytes) -> str:
    """A section or symbol name from the target, printable ASCII only, bounded."""
    return bytes(raw).split(b"\x00", 1)[0][:MAX_NAME].translate(_PRINTABLE).decode("ascii") \
        or "(unnamed)"


def _pe_map(buf: Any, file_size: int) -> Optional[ImageMap]:
    import pefile

    pe = pefile.PE(data=buf, fast_load=True)
    try:
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
        opt = pe.OPTIONAL_HEADER
        base, size = int(opt.ImageBase), int(opt.SizeOfImage)
        hdr = int(opt.SizeOfHeaders) or 0x400
        regions = [Region("headers", base, base + hdr, False, 0, hdr)]
        for s in pe.sections[:MAX_SECTIONS]:
            vsize = int(s.Misc_VirtualSize or s.SizeOfRawData or 0)
            start = base + int(s.VirtualAddress)
            exe = bool(int(s.Characteristics) & (0x20000000 | 0x20))   # MEM_EXECUTE | CNT_CODE
            raw = int(s.PointerToRawData)
            regions.append(Region(_name(s.Name)[:16], start, start + vsize, exe,
                                  raw, raw + int(s.SizeOfRawData)))
        imports: Set[str] = set()
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
            for imp in entry.imports or []:
                if imp.name and len(imports) < MAX_SYMBOLS:
                    imports.add(_name(imp.name))
        exports: Set[str] = set()
        exp = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
        for sym in (getattr(exp, "symbols", None) or [])[:MAX_SYMBOLS]:
            if sym.name:
                exports.add(_name(sym.name))
        dc = int(opt.DllCharacteristics)
        stripped = bool(int(pe.FILE_HEADER.Characteristics) & 0x0001)
        dirs = opt.DATA_DIRECTORY
        clr = len(dirs) > 14 and int(dirs[14].Size) > 0
        managed = clr or bool(imports & {"_CorExeMain", "_CorDllMain"})
        return ImageMap("PE", base, size, tuple(regions), file_size,
                        relocatable=bool(dc & 0x0040) and not stripped, managed=managed,
                        exports=frozenset(exports), imports=frozenset(imports))
    finally:
        pe.close()


def _elf_map(buf: Any, file_size: int) -> Optional[ImageMap]:
    """Program headers, section headers and symbol tables of an ELF, with every count bounded."""
    if len(buf) < 52 or buf[4] not in (1, 2) or buf[5] not in (1, 2):
        return None
    is64 = buf[4] == 2
    en = "<" if buf[5] == 1 else ">"

    def u(fmt: str, off: int) -> Tuple[int, ...]:
        return struct.unpack_from(en + fmt, buf, off)

    e_type = u("H", 16)[0]
    if is64:
        phoff, shoff = u("QQ", 32)
        phentsize, phnum, shentsize, shnum, shstrndx = u("HHHHH", 54)
    else:
        phoff, shoff = u("II", 28)
        phentsize, phnum, shentsize, shnum, shstrndx = u("HHHHH", 42)

    segments: List[Region] = []
    if phoff and phentsize >= (56 if is64 else 32):
        for i in range(min(phnum, MAX_SECTIONS)):
            off = phoff + i * phentsize
            if off + phentsize > len(buf):
                break
            if is64:
                p_type, p_flags, p_off, p_vaddr, _pa, p_filesz, p_memsz = u("IIQQQQQ", off)
            else:
                p_type, p_off, p_vaddr, _pa, p_filesz, p_memsz, p_flags = u("IIIIIII", off)
            if p_type == 1 and p_memsz:                                    # PT_LOAD
                segments.append(Region(f"LOAD segment {len(segments)}", p_vaddr,
                                       p_vaddr + p_memsz, bool(p_flags & 1),
                                       p_off, p_off + p_filesz))

    sections: List[Region] = []
    symbols: Set[str] = set()
    imports: Set[str] = set()
    sh: List[Tuple[int, ...]] = []
    if shoff and shentsize >= (64 if is64 else 40) and 0 < shnum <= MAX_SECTIONS:
        for i in range(shnum):
            off = shoff + i * shentsize
            if off + shentsize > len(buf):
                break
            if is64:
                sh.append(u("IIQQQQIIQQ", off))
            else:
                sh.append(u("IIIIIIIIII", off))
    if sh:
        strtab = sh[shstrndx] if shstrndx < len(sh) else None

        def sname(table: Optional[Tuple[int, ...]], idx: int) -> str:
            if table is None:
                return ""
            start = table[4] + idx
            if idx < 0 or start >= len(buf) or idx >= table[5]:
                return ""
            end = buf.find(b"\x00", start, min(start + MAX_NAME, len(buf)))
            return _name(bytes(buf[start:end if end >= 0 else min(start + MAX_NAME, len(buf))]))

        for hdr in sh:
            s_name, s_type, s_flags, s_addr, s_off, s_size = hdr[:6]
            if s_flags & 0x2 and s_addr and s_size and s_type != 8:       # SHF_ALLOC, not NOBITS
                sections.append(Region(sname(strtab, s_name)[:32] or "(section)", s_addr,
                                       s_addr + s_size, bool(s_flags & 0x4), s_off,
                                       s_off + s_size))
            elif s_flags & 0x2 and s_addr and s_size:                      # .bss
                sections.append(Region(sname(strtab, s_name)[:32] or "(section)", s_addr,
                                       s_addr + s_size, False))
        budget = MAX_SYMBOLS
        for hdr in sh:
            s_type, s_off, s_size, s_link, s_entsize = hdr[1], hdr[4], hdr[5], hdr[6], hdr[9]
            if s_type not in (2, 11) or s_link >= len(sh):                 # SYMTAB, DYNSYM
                continue
            ent = s_entsize or (24 if is64 else 16)
            if ent < (24 if is64 else 16):
                continue
            names = sh[s_link]
            for i in range(min(s_size // ent, budget)):
                off = s_off + i * ent
                if off + ent > len(buf):
                    break
                if is64:
                    st_name, st_info, _o, st_shndx = u("IBBH", off)
                else:
                    st_name, _v, _s, st_info, _o, st_shndx = u("IIIBBH", off)
                budget -= 1
                if not st_name:
                    continue
                name = sname(names, st_name)
                if not name:
                    continue
                if st_shndx == 0:
                    imports.add(name.split("@", 1)[0])
                elif (st_info & 0xF) in (1, 2):                            # OBJECT, FUNC
                    symbols.add(name.split("@", 1)[0])
            if budget <= 0:
                break
    # Both: the narrowest region wins (`_region_va`), so a section names an address inside its
    # segment, and an address in a segment but in no section still maps.
    regions = sections + segments
    if not regions:
        return None
    lo = min((r.start for r in segments or regions), default=0)
    hi = max((r.end for r in segments or regions), default=0)
    return ImageMap("ELF", lo, hi - lo, tuple(regions), file_size, relocatable=e_type == 3,
                    elf_dyn=e_type == 3, symbols=frozenset(symbols),
                    imports=frozenset(imports))


def parse_image(buf: Any) -> Optional[ImageMap]:
    """The image map of PE or ELF bytes (or an mmap), or None when it is neither or unreadable."""
    try:
        if len(buf) >= 2 and bytes(buf[:2]) == b"MZ":
            return _pe_map(buf, len(buf))
        if len(buf) >= 4 and bytes(buf[:4]) == b"\x7fELF":
            return _elf_map(buf, len(buf))
    except Exception:  # noqa: BLE001 - a malformed image is "unknown", never a failed check
        return None
    return None


@functools.lru_cache(maxsize=8)
def _cached_map(path: str, size: int, mtime_ns: int) -> Optional[ImageMap]:
    del size, mtime_ns                      # part of the cache key only
    try:
        with open(path, "rb") as fh:
            with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                return parse_image(mm)
    except (OSError, ValueError):
        return None


def image_map(path: Optional[str]) -> Optional[ImageMap]:
    """The target's image map, cached per (path, size, mtime). Never executes anything."""
    if not path:
        return None
    try:
        st = os.stat(path)
    except OSError:
        return None
    if not os.path.isfile(path) or st.st_size == 0:
        return None
    return _cached_map(os.path.abspath(path), st.st_size, st.st_mtime_ns)


# --------------------------------------------------------------------------- context
@dataclass
class Context:
    """What a grounded review reads besides the finding and the project's evidence.

    `read_raw(record)` returns a record's FULL output when the excerpt is truncated (at most
    MAX_TEXT + 1 characters, so a longer one is known to be cut), or None. `imports` and
    `sources` are the binary's import names and the attack surface's input sources
    ({symbol: description}). A Context lives for one admission or one report: it memoises the
    full outputs it read and the xref answers it parsed.
    """
    image: Optional[ImageMap] = None
    imports: FrozenSet[str] = frozenset()
    sources: Mapping[str, str] = field(default_factory=dict)
    target_name: str = ""
    read_raw: Optional[Callable[[Mapping[str, Any]], Optional[str]]] = None
    _raw: Dict[Any, Optional[str]] = field(default_factory=dict, repr=False)
    _answers: Dict[Any, Any] = field(default_factory=dict, repr=False)

    def full_text(self, rec: Mapping[str, Any]) -> Optional[str]:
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


def build_context(*, target_path: Optional[str] = None, image: Optional[ImageMap] = None,
                  imports: Iterable[str] = (), attack_surface: Optional[Mapping[str, Any]] = None,
                  read_raw: Optional[Callable[[Mapping[str, Any]], Optional[str]]] = None
                  ) -> Context:
    """A Context from a target path (parsed and cached) and what the session already knows."""
    img = image if image is not None else image_map(target_path)
    names = {str(i) for i in imports or () if isinstance(i, str) and i}
    if img is not None:
        names |= set(img.imports)
    surface = attack_surface if isinstance(attack_surface, Mapping) else {}
    sources = surface.get("sources") if isinstance(surface.get("sources"), Mapping) else {}
    if not sources and names:
        from .. import sinks as _sinks
        sources = _sinks.inventory(sorted(names)).get("sources") or {}
    return Context(image=img, imports=frozenset(names), sources=dict(sources),
                   target_name=os.path.basename(target_path or ""), read_raw=read_raw)


def context_for_session(session: Any) -> Context:
    """The Context of a project: its target, imports, attack surface and evidence store."""
    reader = None
    sid = getattr(session, "id", None)
    if sid:
        def reader(rec: Mapping[str, Any], _sid: str = str(sid)) -> Optional[str]:
            return _read_raw_ref(_sid, rec)
    return build_context(target_path=getattr(session, "target_path", None),
                         imports=getattr(session, "static_imports", None) or (),
                         attack_surface=getattr(session, "attack_surface", None) or {},
                         read_raw=reader)


def _read_raw_ref(sid: str, rec: Mapping[str, Any]) -> Optional[str]:
    """A record's full output from the project's evidence directory, at most MAX_TEXT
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
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read(MAX_TEXT + 1)
    except Exception:  # noqa: BLE001 - an unreadable record is "unknown"
        return None


# --------------------------------------------------------------------------- small helpers
def _result(check: str, ok: Optional[bool], detail: str) -> Dict[str, Any]:
    detail = " ".join(str(detail).split())
    if len(detail) > MAX_DETAIL:
        detail = detail[:MAX_DETAIL - 1].rstrip() + "…"
    return {"check": check, "ok": ok, "detail": detail}


def _q(token: str) -> str:
    """A model- or target-written token, quoted in a detail: one line, bounded."""
    text = "".join(ch for ch in str(token) if ch.isprintable())
    return text if len(text) <= MAX_TOKEN else text[:MAX_TOKEN - 1] + "…"


def _hexs(value: int) -> str:
    return f"0x{value:x}"


def _record_text(rec: Mapping[str, Any], ctx: Context) -> Tuple[str, bool]:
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
    return (head + "\n" + body)[:MAX_TEXT + 1000], complete


def _cited(finding: Mapping[str, Any], known: Mapping[str, Mapping[str, Any]]
           ) -> List[Tuple[str, Mapping[str, Any]]]:
    out = []
    for ref in finding.get("evidence_refs") or []:
        rec = known.get(str(ref))
        if isinstance(rec, Mapping):
            out.append((str(ref), rec))
    return out


# --------------------------------------------------------------------------- claims in a location
_HEX_RE = re.compile(r"0x([0-9a-fA-F]{1,16})(?![0-9A-Za-z_])")
_FUNC_ADDR_RE = re.compile(r"(?<![0-9A-Za-z_])((?:thunk_)?(?:FUN|sub)_([0-9a-fA-F]{4,16}))"
                           r"(?![0-9A-Za-z_])", re.I)
_IDENT_RE = re.compile(r"[A-Za-z_~][A-Za-z0-9_~$]{0,127}(?:::[A-Za-z_~][A-Za-z0-9_~$]{0,127}){0,8}")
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
    addresses: List[Tuple[int, str, bool, str]] = field(default_factory=list)
    #: (name, address) of FUN_/sub_ tokens.
    coded: List[Tuple[str, int]] = field(default_factory=list)
    named: List[str] = field(default_factory=list)
    #: Names written before "@ 0x..": a label for that address, code or data alike
    #: (`parse_header @ 0x401234`, `g_key @ 0x140002000`). Used to match, never failed on.
    labels: List[str] = field(default_factory=list)

    def names(self) -> List[str]:
        return self.named + [n for n in self.labels if n not in self.named]


def location_claims(location: Any) -> Claims:
    """The addresses and functions a location names, read with bounded regexes and string
    operations (linear in the location's length; the location is capped at admission)."""
    loc = str(location or "")[:2000]
    out = Claims()
    spans: List[Tuple[int, int]] = []
    for m in _FUNC_ADDR_RE.finditer(loc):
        if len(out.coded) >= MAX_CLAIMS:
            break
        out.coded.append((m.group(1), int(m.group(2), 16)))
        spans.append(m.span())
    for m in _HEX_RE.finditer(loc):
        if len(out.addresses) >= MAX_CLAIMS:
            break
        before = loc[max(0, m.start() - 16):m.start()].lower().rstrip().rstrip(":=").rstrip()
        if before.endswith("+"):
            continue                       # name+0x40: an offset into `name`, not an address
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
        out.addresses.append((int(m.group(1), 16), kind, needs_code, m.group(0)))
    for m in _IDENT_RE.finditer(loc):
        if len(out.named) >= MAX_CLAIMS:
            break
        name = m.group(0)
        if any(a <= m.start() < b for a, b in spans) or name.lower() in _NOT_FUNCTIONS:
            continue
        if re.fullmatch(r"(?:0x)?[0-9a-fA-F]+", name) or len(name) < 3:
            continue
        if _DATA_LABEL_RE.match(name) and re.search(r"_[0-9a-fA-F]{4,16}$", name):
            continue                       # DAT_140002000, LAB_.., s_text_140002000
        rest = loc[m.end():m.end() + 4].lstrip()
        prev = loc[m.start() - 1] if m.start() > 0 else ""
        if rest.startswith("@"):
            if name not in out.labels:
                out.labels.append(name)
        elif (rest.startswith("(") or rest.startswith("+0x") or rest.startswith("+ 0x")
                or "::" in name or prev == "!"):
            if name not in out.named:
                out.named.append(name)
    return out


# --------------------------------------------------------------------------- address resolution
def _region_va(img: ImageMap, va: int) -> Optional[Region]:
    best = None
    for r in img.regions:
        if r.start <= va < r.end and (best is None or r.end - r.start < best.end - best.start):
            best = r                       # the narrowest: a section inside a segment
    return best


def _region_raw(img: ImageMap, off: int) -> Optional[Region]:
    for r in img.regions:
        if r.raw_end > r.raw_start and r.raw_start <= off < r.raw_end:
            return r
    return None


def runtime_bases(known: Mapping[str, Mapping[str, Any]], refs: Iterable[str],
                  target_name: str, ctx: Optional[Context] = None) -> List[Tuple[int, str]]:
    """(runtime base, evidence id) of the target from cited host x64dbg `GetModuleList` records.

    The record is read line by line (indented JSON, or the tool's `name base=0x..` summary
    lines); a module counts when its name, or its path's last component, is the target's file
    name (case-insensitive)."""
    want = (target_name or "").lower()
    if not want:
        return []
    out: List[Tuple[int, str]] = []
    for ref in refs:
        rec = known.get(str(ref))
        if (not isinstance(rec, Mapping) or not _ev.is_host_produced(rec)
                or _ev.server_of(rec) != "x64dbg" or _ev.tool_of(rec) != "GetModuleList"):
            continue
        text = _record_text(rec, ctx or Context())[0]
        for base in _module_bases(text, want):
            if (base, str(ref)) not in out:
                out.append((base, str(ref)))
    return out[:4]


_KV_RE = re.compile(r'\s*"(name|base|path)"\s*:\s*"([^"\n]{0,600})"')
_SUMMARY_RE = re.compile(r"\s*(\S{1,260})\s+base=(0x[0-9a-fA-F]{1,16})(?![0-9A-Za-z])")


def _module_bases(text: str, want: str) -> List[int]:
    bases: List[int] = []
    cur: Dict[str, str] = {}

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


def resolve(img: ImageMap, value: int, kind: str = "va",
            bases: Iterable[Tuple[int, str]] = ()) -> Optional[Tuple[Region, int, str]]:
    """(region, preferred-base VA, how) for an address, or None when it maps nowhere."""
    if kind == "offset":
        r = _region_raw(img, value)
        return (r, r.start + (value - r.raw_start), "file offset") if r else None
    if kind == "rva":
        va = img.base + value
        r = _region_va(img, va)
        return (r, va, "RVA") if r else None
    r = _region_va(img, value)
    if r:
        return r, value, ""
    if img.elf_dyn and img.base == 0:
        for gbase in _GHIDRA_PIE_BASES:
            if value >= gbase:
                r = _region_va(img, value - gbase)
                if r:
                    return r, value - gbase, f"Ghidra's default PIE base {_hexs(gbase)}"
    for rbase, ref in bases:
        if value >= rbase:
            va = img.base + (value - rbase)
            r = _region_va(img, va)
            if r:
                return r, va, f"rebased from the runtime base {_hexs(rbase)} ({ref})"
    if img.fmt == "PE" and value < img.size:
        r = _region_va(img, img.base + value)
        if r:
            return r, img.base + value, "read as an RVA"
    return None


def _where(img: ImageMap, r: Region, va: int, how: str) -> str:
    kind = "executable" if r.executable else "not executable"
    rva = f"RVA {_hexs(va - img.base)}"
    return f"{r.name} ({rva}, {kind}{'; ' + how if how else ''})"


# --------------------------------------------------------------------------- 1. address_in_image
def check_address_in_image(finding: Mapping[str, Any], known: Mapping[str, Mapping[str, Any]],
                           ctx: Context, claims: Optional[Claims] = None) -> Dict[str, Any]:
    claims = claims or location_claims(finding.get("location"))
    if not claims.addresses:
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
    bases = runtime_bases(known, refs, ctx.target_name, ctx)
    runtime_cited = any(_ev.server_of(rec) in ("x64dbg", "frida")
                        for _r, rec in _cited(finding, known))
    seen: List[str] = []
    unknown: List[str] = []
    for value, kind, needs_code, text in claims.addresses:
        hit = resolve(img, value, kind, bases)
        if hit is None:
            if kind == "va" and img.relocatable and runtime_cited and not bases:
                unknown.append(f"{_q(text)} is outside the image; it may be a runtime (ASLR) "
                               "address, and no cited x64dbg GetModuleList record gives the "
                               "target's base")
                continue
            what = {"offset": "file offset", "rva": "RVA"}.get(kind, "address")
            return _result(ADDRESS_IN_IMAGE, False,
                           f"{_q(text)} ({what}) is outside every section "
                           f"(image {img.span()}, file size {_hexs(img.file_size)})")
        region, va, how = hit
        if needs_code and not region.executable:
            return _result(ADDRESS_IN_IMAGE, False,
                           f"call site {_q(text)} is in {_where(img, region, va, how)}, "
                           "not in code")
        seen.append(f"{_q(text)} in {_where(img, region, va, how)}")
    if unknown:
        return _result(ADDRESS_IN_IMAGE, None, "unverifiable: " + "; ".join(unknown + seen))
    return _result(ADDRESS_IN_IMAGE, True, "; ".join(seen))


# --------------------------------------------------------------------------- located call sites
@dataclass
class XrefAnswer:
    ref: str
    symbol: str
    sites: List[Dict[str, str]]
    complete: bool
    why_incomplete: str = ""


def _xref_tool(rec: Mapping[str, Any]) -> bool:
    from .. import xref_enrich as _xe
    tool = _ev.tool_of(rec)
    return bool(tool) and bool(_xe._XREF_TOOL_RE.search(tool)) and not \
        _xe._NOT_REFS_TO_NAME_RE.search(tool)


def xref_answers(known: Mapping[str, Mapping[str, Any]], ctx: Context) -> List[XrefAnswer]:
    """Every host-produced Ghidra xref answer in the project (the xref job's and the model's own
    calls), parsed with the job's own line reader. An answer is complete when it was read whole,
    holds at least one call site, did not fill a page, and has no reference to the sink other
    than calls and the sink's own thunk (a pointer taken or a data read may hide calls)."""
    from .. import xref_enrich as _xe

    picked = [(str(ref), rec) for ref, rec in known.items()
              if isinstance(rec, Mapping) and _ev.is_host_produced(rec)
              and _ev.server_of(rec) == "ghidra" and _xref_tool(rec)]
    key = tuple((ref, rec.get("hash"), bool(rec.get("truncated"))) for ref, rec in picked)
    if key in ctx._answers:
        return ctx._answers[key]
    out: List[XrefAnswer] = []
    for ref, rec in picked:
        loc = rec.get("location") if isinstance(rec.get("location"), Mapping) else {}
        sym = str(loc.get("function") or "")
        if not sym:
            continue
        body = str(rec.get("raw_excerpt") or "")
        read_whole = not rec.get("truncated")
        if not read_whole:
            full = ctx.full_text(rec)
            if full is not None and len(full) <= MAX_TEXT:
                body, read_whole = full, True
        sites: List[Dict[str, str]] = []
        other = 0
        lines = body.splitlines()
        for line in lines:
            parts = _xe._split_ghidra(line)
            if parts is None:
                continue
            addr, func, rtype = parts
            func = _xe.clean_name(func)
            if rtype and _xe._is_call_ref(rtype):
                if func and _xe._bare(func) == _xe._bare(sym):
                    continue                              # the sink's own thunk
                sites.append({"callsite": addr, "function": func})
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
        out.append(XrefAnswer(str(ref), sym, sites, not why, why))
    ctx._answers[key] = out
    return out


def _canon(sym: str) -> str:
    from .. import xref_enrich as _xe
    return _xe._canonical(sym)


def check_callsite_located(finding: Mapping[str, Any], known: Mapping[str, Mapping[str, Any]],
                           ctx: Context, claims: Optional[Claims] = None,
                           answers: Optional[List[XrefAnswer]] = None) -> Dict[str, Any]:
    claims = claims or location_claims(finding.get("location"))
    if not (claims.addresses or claims.coded or claims.names()):
        return _result(CALLSITE_LOCATED, None,
                       "not applicable: the location names no address or function")
    named = named_sinks(finding)
    if not named:
        return _result(CALLSITE_LOCATED, None, "not applicable: the finding names no sink")
    answers = xref_answers(known, ctx) if answers is None else answers
    wanted = {_canon(s) for s in named}
    relevant = [a for a in answers if _canon(a.symbol) in wanted]
    if not relevant:
        return _result(CALLSITE_LOCATED, None,
                       "not applicable: no Ghidra xref answer locates "
                       + ", ".join(_q(s) for s in sorted(named)[:4]))
    img = ctx.image
    refs = [str(r) for r in finding.get("evidence_refs") or []]
    bases = runtime_bases(known, refs, ctx.target_name, ctx) if img else []

    def norm(value: int, kind: str = "va") -> Set[int]:
        out = {value}
        if img is not None:
            hit = resolve(img, value, kind, bases)
            if hit:
                out.add(hit[1])
        return out

    claimed_addrs: Set[int] = set()
    for value, kind, _code, _t in claims.addresses:
        claimed_addrs |= norm(value, kind)
    for _name_, value in claims.coded:
        claimed_addrs |= norm(value)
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
    return _result(CALLSITE_LOCATED, False, msg)


# --------------------------------------------------------------------------- 2. function_known
def _record_words(text: str) -> Set[str]:
    return {m.group(0).lower() for m in _IDENT_RE.finditer(text)}


def _mangled(name: str, img: ImageMap) -> str:
    """The mangled symbol of the target that `name` (`Session::close`, `parse_header`) demangles
    to, by its encoded name parts: Itanium `7Session5close`, MSVC `?close@Session@`. "" if none."""
    parts = [p for p in name.split("::") if p]
    if not parts or any(not re.fullmatch(r"[A-Za-z_~][A-Za-z0-9_~$]*", p) for p in parts):
        return ""
    itanium = "".join(f"{len(p)}{p}" for p in parts)
    msvc = "?" + "@".join(reversed(parts)) + "@"
    for table in (img.exports, img.symbols, img.imports):
        for sym in table:
            if (sym.startswith("_Z") and itanium in sym) or sym.startswith(msvc):
                return sym
    return ""


def check_function_known(finding: Mapping[str, Any], known: Mapping[str, Mapping[str, Any]],
                         ctx: Context, claims: Optional[Claims] = None,
                         answers: Optional[List[XrefAnswer]] = None) -> Dict[str, Any]:
    claims = claims or location_claims(finding.get("location"))
    if not (claims.coded or claims.named):
        return _result(FUNCTION_KNOWN, None, "not applicable: the location names no function")
    img = ctx.image
    if img is not None and img.managed:
        return _result(FUNCTION_KNOWN, None,
                       "unverifiable: managed (.NET) code names methods by metadata, not by "
                       "native symbols")
    answers = xref_answers(known, ctx) if answers is None else answers
    located = {s.get("function", "").lower(): a.ref for a in answers for s in a.sites
               if s.get("function")}
    cited_words: Dict[str, str] = {}
    unread = False
    for ref, rec in _cited(finding, known):
        if not _ev.is_tool_record(rec):
            continue
        text, complete = _record_text(rec, ctx)
        unread = unread or not complete
        for w in _record_words(text):
            cited_words.setdefault(w, ref)
    refs = [str(r) for r in finding.get("evidence_refs") or []]
    bases = runtime_bases(known, refs, ctx.target_name, ctx) if img else []
    good: List[str] = []
    coded_ok = False
    for name, value in claims.coded:
        if img is not None:
            hit = resolve(img, value, "va", bases)
            if hit is None:
                return _result(FUNCTION_KNOWN, False,
                               f"{_q(name)} decodes to {_hexs(value)}, outside every section "
                               f"(image {img.span()})")
            region, va, how = hit
            if not region.executable:
                return _result(FUNCTION_KNOWN, False,
                               f"{_q(name)} decodes to {_hexs(value)} in "
                               f"{_where(img, region, va, how)}, not code")
            good.append(f"{_q(name)} is in {_where(img, region, va, how)}")
            coded_ok = True
        elif name.lower() in located:
            good.append(f"{_q(name)} is a located caller ({located[name.lower()]})")
            coded_ok = True
        elif name.lower() in cited_words:
            good.append(f"{_q(name)} appears in {cited_words[name.lower()]}")
            coded_ok = True
    unknown: List[str] = []
    for name in claims.named:
        low = name.lower()
        last = low.rsplit("::", 1)[-1]
        if img is not None and (name in img.exports or name in img.symbols):
            good.append(f"{_q(name)} is a symbol of the target")
        elif img is not None and (mangled := _mangled(name, img)):
            good.append(f"{_q(name)} is a symbol of the target ({_q(mangled)})")
        elif name in ctx.imports or (img is not None and name in img.imports):
            good.append(f"{_q(name)} is imported")
        elif low in located:
            good.append(f"{_q(name)} is a located caller ({located[low]})")
        elif low in cited_words or last in cited_words:
            good.append(f"{_q(name)} appears in {cited_words.get(low) or cited_words[last]}")
        else:
            unknown.append(name)
    if unknown and coded_ok:
        # A name next to a grounded FUN_ address is the model's label for it, not a symbol.
        good.append("label " + ", ".join(_q(n) for n in unknown) + " is not a symbol")
        unknown = []
    if unknown:
        where = "the located call sites or any cited tool record"
        if img is not None:
            where = "the exports, the symbols, the imports, " + where
        if img is None and not ctx.imports:
            return _result(FUNCTION_KNOWN, None,
                           f"unverifiable: {', '.join(_q(n) for n in unknown)} is not in "
                           f"{where}, and the target image is not available")
        if unread:
            return _result(FUNCTION_KNOWN, None,
                           f"unverifiable: {', '.join(_q(n) for n in unknown)} is not in "
                           f"{where}; a cited record is truncated and was not read whole")
        return _result(FUNCTION_KNOWN, False,
                       f"{', '.join(_q(n) for n in unknown)} is not in {where}")
    if not good:
        return _result(FUNCTION_KNOWN, None, "unverifiable: the target image is not available "
                                             "and no record names the function")
    return _result(FUNCTION_KNOWN, True, "; ".join(good))


# --------------------------------------------------------------------------- 3. tool output
def check_evidence_is_tool_output(finding: Mapping[str, Any],
                                  known: Mapping[str, Mapping[str, Any]], ctx: Context,
                                  status: str = "") -> Dict[str, Any]:
    from . import status as st

    cited = _cited(finding, known)
    host = [r for r, rec in cited if _ev.is_tool_record(rec) and _ev.is_host_produced(rec)]
    other_tool = [r for r, rec in cited if _ev.is_tool_record(rec) and not _ev.is_host_produced(rec)]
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
                       "a confirmed finding that cites no evidence record ReTrace holds")
    kinds = ", ".join(f"{r} ({rec.get('source') or 'unknown'})" for r, rec in cited[:MAX_LISTED])
    return _result(EVIDENCE_IS_TOOL_OUTPUT, False,
                   f"a confirmed finding whose cited records are not tool output: {kinds}")


# --------------------------------------------------------------------------- 4. relevance
_HEXWORD_RE = re.compile(r"(?<![0-9A-Za-z_])(?:0x)?([0-9a-fA-F]{4,16})(?![0-9A-Za-z_])")
#: Ghidra's address-bearing labels (`DAT_140002000`, `PTR_...`, `LAB_...`, `FUN_...`).
_LABEL_RE = re.compile(r"(?<![0-9A-Za-z_])(?:FUN|sub|DAT|PTR|LAB|UNK)_([0-9a-fA-F]{4,16})"
                       r"(?![0-9A-Za-z_])")


def check_evidence_relevant(finding: Mapping[str, Any], known: Mapping[str, Mapping[str, Any]],
                            ctx: Context, claims: Optional[Claims] = None) -> Dict[str, Any]:
    claims = claims or location_claims(finding.get("location"))
    if not (claims.addresses or claims.coded or claims.names()):
        return _result(EVIDENCE_RELEVANT, None,
                       "not applicable: the location names no address or function")
    tools = [(r, rec) for r, rec in _cited(finding, known) if _ev.is_tool_record(rec)]
    if not tools:
        return _result(EVIDENCE_RELEVANT, None, "not applicable: no cited tool record")
    img = ctx.image
    refs = [str(r) for r in finding.get("evidence_refs") or []]
    bases = runtime_bases(known, refs, ctx.target_name, ctx) if img else []

    # Every form a claimed address can take in a record: as written, its preferred-base VA, its
    # RVA, its runtime (rebased) address and its address at Ghidra's default PIE base. A
    # record's hex words are then looked up in this set (no per-word resolution).
    forms: Set[int] = set()
    preferred: Set[int] = set()

    def add_forms(value: int, kind: str = "va") -> None:
        forms.add(value)
        hit = resolve(img, value, kind, bases) if img is not None else None
        if hit is None:
            return
        va = hit[1]
        preferred.add(va)
        forms.update({va, va - img.base})
        forms.update(rb + (va - img.base) for rb, _r in bases)
        if img.elf_dyn and img.base == 0:
            forms.update(va + gb for gb in _GHIDRA_PIE_BASES)

    for value, kind, _c, _t in claims.addresses:
        add_forms(value, kind)
    for _n, value in claims.coded:
        add_forms(value)
    # lower-case form -> the name as the finding wrote it (for the detail)
    want_names = {n.lower(): n for n, _v in claims.coded}
    want_names.update({n.lower(): n for n in claims.names()})
    want_names.update({n.lower().rsplit("::", 1)[-1]: n for n in claims.names()})
    # canonical sink -> the name as the finding wrote it (for the detail)
    sinks = {_canon(s): s for s in named_sinks(finding)}
    unread: List[str] = []
    decompiled: List[str] = []
    for ref, rec in tools:
        text, complete = _record_text(rec, ctx)
        words = _record_words(text)
        hits = sorted(set(want_names) & words)
        if hits:
            return _result(EVIDENCE_RELEVANT, True, f"{ref} names {_q(want_names[hits[0]])}")
        hit = next((sinks[_canon(w)] for w in sorted(words) if len(w) <= 64
                    and _canon(w) in sinks), None) if sinks else None
        if hit:
            return _result(EVIDENCE_RELEVANT, True, f"{ref} names the sink {_q(hit)}")
        for rx in (_HEXWORD_RE, _LABEL_RE):
            for m in rx.finditer(text):
                if int(m.group(1), 16) in forms:
                    return _result(EVIDENCE_RELEVANT, True, f"{ref} mentions {_q(m.group(0))}")
        if _ev.server_of(rec) == "ghidra" and "decompil" in _ev.tool_of(rec).lower():
            # Decompiled C prints no addresses. A decompilation of the function whose entry is
            # at most _FUNCTION_SPAN below the claimed address is taken to be about it.
            decompiled.append(ref)
            loc = rec.get("location") if isinstance(rec.get("location"), Mapping) else {}
            entry = _FUNC_ADDR_RE.fullmatch(str(loc.get("function") or ""))
            if entry is not None:
                first = int(entry.group(2), 16)
                at = resolve(img, first, "va", bases) if img is not None else None
                first = at[1] if at else first
                inside = sorted(p for p in (preferred or forms)
                                if first <= p < first + _FUNCTION_SPAN)
                if inside:
                    return _result(EVIDENCE_RELEVANT, True,
                                   f"{ref} decompiles {_q(entry.group(1))}, and "
                                   f"{_hexs(inside[0])} is within {_hexs(_FUNCTION_SPAN)} of its "
                                   "entry (function bounds are not known)")
        if not complete:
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
    if decompiled and claims.addresses and not (claims.coded or claims.names()):
        return _result(EVIDENCE_RELEVANT, None,
                       f"unverifiable: {', '.join(decompiled)} is decompiled code, which prints "
                       f"no addresses, and the location names only {claimed}")
    return _result(EVIDENCE_RELEVANT, False,
                   f"no cited tool record mentions {claimed}: {listed}")


# --------------------------------------------------------------------------- sink families
#: printf-family functions: a non-literal format is CWE-134 in any of them.
_FORMAT = frozenset({
    "printf", "fprintf", "sprintf", "snprintf", "vprintf", "vfprintf", "vsprintf", "vsnprintf",
    "swprintf", "vswprintf", "wprintf", "fwprintf", "vwprintf", "vfwprintf", "wsprintf",
    "wvsprintf", "dprintf", "vdprintf", "asprintf", "vasprintf", "syslog", "vsyslog",
    "snwprintf", "vsnwprintf", "stringcchprintf", "stringcbprintf", "stringcchvprintf",
    "stringcbvprintf", "printk", "g_printf", "g_strdup_printf"})
_EXEC_EXTRA = frozenset({"createprocesswithlogon", "createprocesswithtoken", "posix_spawn",
                         "posix_spawnp", "execlp", "execle", "execvpe", "wpopen", "wexecv",
                         "wspawnv", "shellexecuteexw"})
_LOAD_EXTRA = frozenset({"ldrloaddll", "loadpackagedlibrary"})
_NETWORK = frozenset({
    "recv", "recvfrom", "recvmsg", "wsarecv", "wsarecvfrom", "wsarecvmsg", "accept", "wsaaccept",
    "acceptex", "listen", "bind", "connect", "wsaconnect", "socket", "wsasocket", "wsastartup",
    "getaddrinfo", "gethostbyname", "internetreadfile", "internetreadfileex", "internetopenurl",
    "internetconnect", "httpopenrequest", "httpsendrequest", "httpqueryinfo", "winhttpopen",
    "winhttpconnect", "winhttpreaddata", "winhttpreceiveresponse", "urldownloadtofile",
    "urlopenblockingstream", "rpcserverlisten", "rpcserveruseprotseq", "rpcserveruseprotseqep",
    "httpreceivehttprequest", "httpreceiverequestentitybody", "websocketreceive", "ssl_read",
    "ssl_accept", "bio_read", "curl_easy_perform", "createnamedpipe"})
_DYNAMIC_RESOLUTION = frozenset({"getprocaddress", "ldrgetprocedureaddress", "dlsym", "dlvsym"})
#: Imports that show the C runtime is linked dynamically: a printf-family call would show too.
_DYNAMIC_CRT = frozenset({"malloc", "free", "memset", "memcpy", "strlen", "exit", "calloc",
                          "realloc", "fopen", "fclose", "fwrite", "initterm", "p___argv",
                          "getmainargs", "cexit", "libc_start_main", "crt_atexit"})

_MEMORY_CWES = frozenset({119, 120, 121, 122, 787})
_RULES: Dict[int, Tuple[str, FrozenSet[str], str]] = {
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


def _bare_variants(sym: str) -> Set[str]:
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


def sink_classes(sym: str) -> Set[str]:
    """The sink classes a symbol belongs to (sinks.py classes, plus `format` for the whole
    printf family and `source` for input sources)."""
    from .. import sinks as _sinks

    out: Set[str] = set()
    klass = _sinks._match(sym, _sinks._SINKS)
    if klass:
        out.add(klass)
    variants = _bare_variants(sym)
    if variants & _FORMAT:
        out.add("format")
    if variants & _EXEC_EXTRA:
        out.add("exec")
    if variants & _LOAD_EXTRA:
        out.add("load")
    if _sinks._match(sym, _sinks._SOURCES):
        out.add("source")
    return out


def _is_sinkish(sym: str) -> bool:
    return bool(sink_classes(sym) - {"source"})


def _finding_words(finding: Mapping[str, Any], fields: Tuple[str, ...]) -> List[str]:
    parts = []
    for key in fields:
        value = finding.get(key)
        if isinstance(value, (list, tuple)):
            value = " ".join(str(v) for v in value)
        parts.append(str(value or ""))
    text = " ".join(parts)[:MAX_FINDING_TEXT]
    return [m.group(0) for m in _IDENT_RE.finditer(text) if len(m.group(0)) <= 64]


def named_sinks(finding: Mapping[str, Any],
                fields: Tuple[str, ...] = ("title", "location", "evidence"),
                sources: bool = False) -> List[str]:
    """Sink symbols (and, with `sources`, input sources) the finding names in its title,
    location or evidence text."""
    out: List[str] = []
    for w in _finding_words(finding, fields):
        if w in out:
            continue
        if _is_sinkish(w) or (sources and "source" in sink_classes(w)):
            out.append(w)
    return out[:MAX_CLAIMS]


def _cwe_ids(value: Any) -> List[int]:
    items = value if isinstance(value, (list, tuple)) else [value]
    out: List[int] = []
    for item in items:
        for m in re.finditer(r"CWE-(\d{1,5})(?!\d)", str(item or ""), re.I):
            n = int(m.group(1))
            if n not in out:
                out.append(n)
    return out[:8]


def _imported(ctx: Context, names: FrozenSet[str]) -> bool:
    return any(_bare_variants(i) & names for i in ctx.imports)


# --------------------------------------------------------------------------- 5. CVSS
def _network_evidence(finding: Mapping[str, Any], known: Mapping[str, Mapping[str, Any]],
                      ctx: Context) -> Optional[str]:
    for sym, desc in (ctx.sources or {}).items():
        if "network" in str(desc).lower():
            return f"network source {_q(sym)} ({_q(desc)})"
    for imp in sorted(ctx.imports):
        if _bare_variants(imp) & _NETWORK:
            return f"network API {_q(imp)} imported"
    for ref, rec in _cited(finding, known):
        if _ev.server_of(rec) == "tshark" and _ev.is_tool_record(rec):
            return f"cited capture {ref}"
    return None


def check_cvss_consistent(finding: Mapping[str, Any], known: Mapping[str, Mapping[str, Any]],
                          ctx: Context) -> Dict[str, Any]:
    from .. import severity as _sev

    text = (finding.get("llm_cvss_vector") or finding.get("stated_cvss_vector")
            or finding.get("cvss_vector"))
    if not text:
        return _result(CVSS_CONSISTENT, None, "not applicable: no CVSS vector stated")
    try:
        vec = cvss.parse(text)
    except cvss.CvssError as exc:
        return _result(CVSS_CONSISTENT, False, f"the stated vector is not CVSS 3.1: {exc}")
    score = cvss.score(vec)
    band = _sev.cvss_band_name(score)
    canonical = cvss.vector(vec)
    declared = str(finding.get("severity") or "").strip().upper()
    if declared and _sev.norm_severity(declared, default="") != band:
        return _result(CVSS_CONSISTENT, False,
                       f"declared {declared}, but {canonical} scores {score} ({band})")
    if vec["AV"] == "N":
        why = _network_evidence(finding, known, ctx)
        img = ctx.image
        if why is None:
            if not ctx.imports:
                return _result(CVSS_CONSISTENT, None,
                               f"unverifiable: {canonical} scores {score} ({band}); AV:N cannot "
                               "be checked without the import table")
            if img is not None and img.managed:
                return _result(CVSS_CONSISTENT, None,
                               f"unverifiable: {canonical} scores {score} ({band}); AV:N on "
                               "managed code, whose imports do not show its network use")
            if any(_bare_variants(i) & _DYNAMIC_RESOLUTION for i in ctx.imports):
                return _result(CVSS_CONSISTENT, None,
                               f"unverifiable: {canonical} scores {score} ({band}); no network "
                               "API is imported, but the binary resolves APIs at runtime")
            return _result(CVSS_CONSISTENT, False,
                           f"{canonical} claims AV:N, but the binary imports no network input "
                           "(recv, WSARecv, InternetReadFile, WinHttpReadData, accept, ...) and "
                           "no cited record is a network capture")
        return _result(CVSS_CONSISTENT, True,
                       f"{canonical} scores {score} ({band})"
                       + (", as declared" if declared else "") + f"; AV:N: {why}")
    return _result(CVSS_CONSISTENT, True,
                   f"{canonical} scores {score} ({band})" + (", as declared" if declared else ""))


# --------------------------------------------------------------------------- 6. CWE to sink
def check_cwe_matches_sink(finding: Mapping[str, Any], known: Mapping[str, Mapping[str, Any]],
                           ctx: Context) -> Dict[str, Any]:
    ids = [c for c in _cwe_ids(finding.get("cwe")) if c in _RULES]
    if not ids:
        return _result(CWE_MATCHES_SINK, None, "not applicable: no CWE with a sink rule")
    named_all = named_sinks(finding, sources=True)
    named_loc = named_sinks(finding, ("location",))
    verdicts: List[Dict[str, Any]] = []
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
                                    f"CWE-{cwe} needs a {label} sink; the location names {shown}"))
            continue
        # Imported sinks of the family; an input source alone does not show the operation.
        family = frozenset(i for i in ctx.imports if (sink_classes(i) - {"source"}) & fits)
        if family:
            verdicts.append(_result(CWE_MATCHES_SINK, True,
                                    f"CWE-{cwe} fits {', '.join(_q(s) for s in sorted(family)[:3])}"
                                    " imported by the binary (not named by the finding)"))
            continue
        img = ctx.image
        if absence == "unknown" or not ctx.imports or (img is not None and img.managed):
            verdicts.append(_result(CWE_MATCHES_SINK, None,
                                    f"unverifiable: CWE-{cwe} names no {label} sink and none is "
                                    "imported; the code may do it inline or the imports are "
                                    "unknown"))
            continue
        if any(_bare_variants(i) & _DYNAMIC_RESOLUTION for i in ctx.imports):
            verdicts.append(_result(CWE_MATCHES_SINK, None,
                                    f"unverifiable: no {label} sink is named or imported, but the "
                                    "binary resolves APIs at runtime"))
            continue
        if absence == "crt" and not _imported(ctx, _DYNAMIC_CRT):
            verdicts.append(_result(CWE_MATCHES_SINK, None,
                                    f"unverifiable: no {label} sink is named or imported, and the "
                                    "C runtime may be linked statically"))
            continue
        verdicts.append(_result(CWE_MATCHES_SINK, False,
                                f"CWE-{cwe} needs a {label} sink; the finding names none and the "
                                f"binary imports none ({len(ctx.imports)} imports)"))
    failed = [v for v in verdicts if v["ok"] is False]
    if failed:
        return failed[0]
    passed = [v for v in verdicts if v["ok"] is True]
    return passed[0] if passed else verdicts[0]


# --------------------------------------------------------------------------- the review
def review(finding: Mapping[str, Any], known: Optional[Mapping[str, Mapping[str, Any]]],
           ctx: Optional[Context], *, status: str = "") -> List[Dict[str, Any]]:
    """Every check, in CHECKS order, for one finding. `status` is the status the finding
    declares (the review runs before the gate rewrites it). Never raises: a check that fails
    unexpectedly reports itself as unverifiable."""
    known = known or {}
    ctx = ctx or Context()
    claims = location_claims(finding.get("location"))
    answers: Optional[List[XrefAnswer]] = None
    out: List[Dict[str, Any]] = []
    for name in CHECKS:
        try:
            if name in (CALLSITE_LOCATED, FUNCTION_KNOWN) and answers is None:
                answers = xref_answers(known, ctx)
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
            elif name == CVSS_CONSISTENT:
                out.append(check_cvss_consistent(finding, known, ctx))
            elif name == CWE_MATCHES_SINK:
                out.append(check_cwe_matches_sink(finding, known, ctx))
        except Exception as exc:  # noqa: BLE001 - advice must never break admission
            out.append(_result(name, None, f"unverifiable: the check could not run "
                                           f"({type(exc).__name__})"))
    return out


def failed(checks: Optional[Iterable[Mapping[str, Any]]]) -> List[Mapping[str, Any]]:
    return [c for c in checks or [] if isinstance(c, Mapping) and c.get("ok") is False]


def reason(check: Mapping[str, Any]) -> str:
    """One failed check as a review reason."""
    return f"grounding {check.get('check')} failed: {check.get('detail')}"


def caps(checks: Optional[Iterable[Mapping[str, Any]]]) -> bool:
    """True when a failed check caps the status under deterministic authority."""
    return any(c.get("check") in CAPPING for c in failed(checks))


