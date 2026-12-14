"""Windows load surface and kernel-driver IOCTL surface, read statically from a PE (W4-5).

Two questions about a Windows image, answered from its bytes alone: nothing here runs the target
or asks Windows, so it works offline, on any platform. Each is shared by the deterministic engine
(`static_analysis`) and an MCP server, so each has one implementation:

* which DLLs a user-mode image asks the loader for, and which of them the loader looks up in the
  application's own directory before System32 (`winsec` `dll_hijack_candidates`);
* which IOCTL codes a kernel driver dispatches on, and how each transfers its buffers (`driver`
  `list_ioctls` and `driver_attack_surface`).

What the import table can and cannot say (CWE-427, uncontrolled search path element):

* An imported or delay-loaded DLL that is neither a KnownDLL nor an API set is looked up in the
  application directory first (the loader's standard search order). If a non-administrator can
  write a file there, code they plant runs in the target.
* Whether anyone can write there is a property of the installation, not of the bytes. So the
  result is a LEAD, an INFO indicator: never a finding on its own. The proof is `winsec`'s
  `acl_audit` on the directory and Procmon's view of the load (`procmon_dll_hijack_candidates`).
* DLLs loaded by name at run time are not in the import table; their surface is the sink
  catalogue's library-load class (`reforge.sinks`) plus Procmon.
"""
from __future__ import annotations

import bisect
import re
from collections import Counter, defaultdict
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

#: DLLs never looked up on the search path: the loader takes a DLL whose name has a section in
#: the \KnownDlls object directory (\KnownDlls32 for a WOW64 process) from there, before the
#: application directory. Sources, read 2026-12-11:
#:
#: * Registry part. The KnownDLLs value under
#:   HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs on Windows 10 and 11 (x64):
#:   advapi32 ... ws2_32 below. The WOW64 and emulation entries (wow64*.dll, xtajit*.dll) are
#:   left out: an application does not import them.
#: * Dependencies. Microsoft Learn, "Dynamic-link library search order" (updated 2025-04-15):
#:   "the system uses its copy of the known DLL (and the known DLL's dependent DLLs, if any)".
#:   Smss maps those dependencies into \KnownDlls too. Two published dumps of the object
#:   directory on Windows 10-era builds both list, beyond the registry names, the seven
#:   dependencies in the second block below (the 64-bit and 32-bit directories alike): the
#:   lucasg/Dependencies issue #113 (2020-01, KnownDlls and KnownDlls32) and the
#:   microsoft/ebpf-for-windows issue #2861 (2023-09, 64-bit). The SSTIC 2019 paper "DLL shell
#:   game and other misdirections" makes the same observation (more names in \KnownDlls than
#:   in the registry; wintrust.dll and msvcp_win.dll among them).
#: * ntdll.dll and kernelbase.dll are mapped into every process before any application DLL.
#:
#: Left out on purpose, so they stay INFO search-order *candidates* (the lead says so):
#: bcrypt, cfgmgr32, cryptsp, msasn1, powrprof, profapi, umpdc, kernel.appcore and
#: windows.storage appear in the 2020 dump but not in the 2023 one (cryptbase and sspicli only
#: in its 32-bit directory), so \KnownDlls membership varies by build; ncrypt is in neither.
#: comctl32.dll is in both dumps but is left out too: side-by-side manifest redirection runs
#: before the KnownDLLs step (same Microsoft page), so an image whose manifest asks for Common
#: Controls 6 resolves comctl32.dll through assembly probing, not \KnownDlls, and the import
#: table alone does not settle where from.
#: Naming a DLL here silences the lead for it, so a name is added only on two independent dumps.
KNOWN_DLLS = frozenset({
    "ntdll.dll", "kernelbase.dll",
    # the registry KnownDLLs value
    "advapi32.dll", "clbcatq.dll", "combase.dll", "comdlg32.dll", "coml2.dll", "difxapi.dll",
    "gdi32.dll", "gdiplus.dll", "imagehlp.dll", "imm32.dll", "kernel32.dll", "msctf.dll",
    "msvcrt.dll", "normaliz.dll", "nsi.dll", "ole32.dll", "oleaut32.dll", "psapi.dll",
    "rpcrt4.dll", "sechost.dll", "setupapi.dll", "shcore.dll", "shell32.dll", "shlwapi.dll",
    "user32.dll", "wldap32.dll", "ws2_32.dll",
    # dependencies smss maps into \KnownDlls, present in both object-directory dumps
    "bcryptprimitives.dll", "crypt32.dll", "gdi32full.dll", "msvcp_win.dll", "ucrtbase.dll",
    "win32u.dll", "wintrust.dll",
})
#: Candidates whose search is not settled by the import table (see the comment above): in
#: \KnownDlls on some Windows builds only, or (comctl32) resolved through the manifest. They stay
#: candidates; the lead names them in a validation step instead of asserting the search.
UNSETTLED_DLLS = frozenset({
    "bcrypt.dll", "cfgmgr32.dll", "cryptsp.dll", "msasn1.dll", "powrprof.dll", "profapi.dll",
    "umpdc.dll", "kernel.appcore.dll", "windows.storage.dll", "cryptbase.dll", "sspicli.dll",
    "comctl32.dll",
})

#: IMAGE_SUBSYSTEM_NATIVE: a kernel-mode image (a driver), whose imports the kernel resolves.
SUBSYSTEM_NATIVE = 1
#: At most this many DLLs are named in a finding's evidence; the rest are counted.
MAX_LISTED = 30

#: Classes of an imported DLL name. PATH_NAME: the name holds a path separator or a drive colon,
#: so the loader opens that path instead of searching; it is never a search-order candidate.
KNOWN_DLL, API_SET, SEARCH_ORDER, CLR_SHIM = "known_dll", "api_set", "search_order", "clr_shim"
PATH_NAME = "path_name"
#: The CLR shim a managed image imports (_CorExeMain/_CorDllMain). For an image with a CLR header
#: the OS loader starts the runtime itself from the system directory, so the import table's
#: entry is not a search-order lookup.
_CLR_SHIM = "mscoree.dll"


def is_api_set(name: str) -> bool:
    """An API set contract (`api-ms-win-*`, `ext-ms-*`): the loader maps it through the API set
    schema to its host DLL and never searches for a file of that name."""
    low = str(name or "").strip().lower()
    return low.startswith(("api-ms-win-", "ext-ms-"))


def classify(name: str) -> str:
    """`path_name`, `api_set`, `known_dll`, or `search_order` (looked up on the search path)."""
    low = str(name or "").strip().lower()
    if any(c in low for c in "\\/:"):
        return PATH_NAME
    if is_api_set(low):
        return API_SET
    if low in KNOWN_DLLS:
        return KNOWN_DLL
    return SEARCH_ORDER


def one_line(text: Any) -> str:
    """Target-derived text on one line, controls and invisible format characters removed."""
    from .engine.intake import _one_line
    return _one_line(text)


def md_cell(text: Any) -> str:
    """Target-derived text for a markdown table cell or link-free prose: one line, and the
    characters that open a cell, a link or code (`|`, `[`, `]`, backtick) escaped."""
    out = one_line(text)
    for ch in "\\|[]`":
        out = out.replace(ch, "\\" + ch)
    return out


def dll_imports(pe) -> List[Dict[str, Any]]:
    """The DLLs a parsed `pefile.PE` imports: [{dll, kind, offset, class}], `kind` "import" or
    "delay-import", `offset` the file offset of its descriptor (None when pefile cannot place
    it). The caller parses the IMPORT and DELAY_IMPORT directories (or the whole image)."""
    out: List[Dict[str, Any]] = []
    for attr, kind in (("DIRECTORY_ENTRY_IMPORT", "import"),
                       ("DIRECTORY_ENTRY_DELAY_IMPORT", "delay-import")):
        for entry in getattr(pe, attr, []) or []:
            dll = one_line((entry.dll or b"").decode("utf-8", "replace"))[:260]
            if not dll:
                continue
            try:
                offset: Optional[int] = entry.struct.get_file_offset()
            except Exception:  # noqa: BLE001
                offset = None
            out.append({"dll": dll, "kind": kind, "offset": offset, "class": classify(dll)})
    return out


def _parsed(data: bytes, pe, directories: Sequence[str]):
    """`pe` with `directories` parsed, or a fresh fast-loaded parse of `data`."""
    import pefile
    if pe is None:
        pe = pefile.PE(data=data, fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY[d] for d in directories])
    return pe


def load_surface(data: bytes, pe=None) -> Dict[str, Any]:
    """The load surface of a PE image: {applicable, skipped, imports, candidates}.

    `candidates` are the imports looked up in the application directory first. `skipped` says
    why an image was not assessed: not a parseable PE, a kernel-mode image, or an IL-only .NET
    assembly (its native import table is only the CLR shim; what it loads at run time through
    P/Invoke is not in the table, so Procmon is the source for it)."""
    try:
        import pefile
    except ImportError:
        return {"applicable": False, "skipped": "pefile is not installed", "imports": [],
                "candidates": []}
    from . import hardening
    try:
        pe = _parsed(data, pe, ("IMAGE_DIRECTORY_ENTRY_IMPORT",
                                "IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"))
    except Exception as exc:  # noqa: BLE001 - not a PE this reader can use
        return {"applicable": False, "skipped": f"not a parseable PE image ({type(exc).__name__})",
                "imports": [], "candidates": []}
    if getattr(pe.OPTIONAL_HEADER, "Subsystem", 0) == SUBSYSTEM_NATIVE:
        return {"applicable": False, "imports": [], "candidates": [],
                "skipped": "a kernel-mode image (subsystem NATIVE): the kernel resolves its "
                           "imports, not the user-mode search order"}
    clr = hardening.clr_header(pe)
    if clr and clr["il_only"]:
        return {"applicable": False, "imports": [], "candidates": [],
                "skipped": "an IL-only .NET assembly: its native import table is only the CLR "
                           "shim, and what it loads through P/Invoke is not in the table "
                           "(Procmon shows it)"}
    imports = dll_imports(pe)
    if clr:
        for imp in imports:
            if imp["dll"].lower() == _CLR_SHIM:
                imp["class"] = CLR_SHIM
    return {"applicable": True, "skipped": "", "imports": imports,
            "candidates": [i for i in imports if i["class"] == SEARCH_ORDER]}


def _cite(imp: Dict[str, Any]) -> str:
    where = (f" descriptor at file offset 0x{imp['offset']:X}" if imp.get("offset") is not None
             else " descriptor")
    return f"{imp['dll']} ({imp['kind']}{where})"


def findings(surface: Dict[str, Any]) -> List[Dict[str, Any]]:
    """At most one INFO indicator (CWE-427) naming every candidate and its descriptor."""
    cands = surface.get("candidates") or []
    if not cands:
        return []
    listed = cands[:MAX_LISTED]
    more = len(cands) - len(listed)
    first = next((c["offset"] for c in cands if c.get("offset") is not None), None)
    delay = any(c["kind"] == "delay-import" for c in cands)
    names = ", ".join(c["dll"] for c in listed) + (f" and {more} more" if more else "")
    steps = [
        "check whether the installation directory (or the directory the program is run "
        "from) is writable by a non-administrator: winsec acl_audit on that directory",
        "observe the load at run time: Procmon (procmon_dll_hijack_candidates) shows "
        "where each DLL was looked for and found",
    ]
    unsettled = sorted({c["dll"].lower() for c in cands if c["dll"].lower() in UNSETTLED_DLLS})
    if unsettled:
        steps.append(
            f"{', '.join(unsettled)}: mapped in \\KnownDlls on some Windows builds (comctl32.dll: "
            "resolved through the manifest when it asks for Common Controls 6), and then not "
            "looked up in the application directory; Procmon on the target's Windows build "
            "settles it")
    return [{
        "title": "DLL search order: imported DLLs looked up in the application directory first",
        "severity": "INFO", "status": "INDICATOR", "vuln_type": "dll_search_order",
        "cwe": "CWE-427", "potential_severity": "INFO",
        "location": ("PE import descriptors" + (" and delay-import descriptors" if delay else "")
                     + (f", first at file offset 0x{first:X}" if first is not None else "")),
        "evidence_source": "PE import table", "evidence_type": "import descriptor",
        "evidence": (f"{len(cands)} imported DLL(s) are neither KnownDLLs nor API sets, so the "
                     "loader looks them up in the application directory before System32: "
                     + "; ".join(_cite(c) for c in listed)
                     + (f"; and {more} more." if more else ".")),
        # The import table alone: an isolated signal (INDICATOR), whatever the location says.
        "evidence_bundle": {"isolated_only": True},
        "description": (f"The image imports {names}, which the Windows loader looks up in the "
                        "application's own directory first. This is load surface, not a "
                        "vulnerability by itself: it becomes one (CWE-427) only if a "
                        "non-administrator can write to the directory the program runs from "
                        "(a per-user install, a folder under ProgramData, a download folder), "
                        "because a DLL planted there runs inside the program."),
        "missing_validation_steps": steps,
        "recommendation": ("Install the program where only administrators can write (Program "
                           "Files) and keep its directory that way. For DLLs that belong to "
                           "System32, consider linking with /DEPENDENTLOADFLAG:0x800 "
                           "(LOAD_LIBRARY_SEARCH_SYSTEM32, honoured from Windows 10 1607) and "
                           "confirm with Procmon that they are no longer looked up in the "
                           "application directory."),
    }]


def render(surface: Dict[str, Any]) -> str:
    """The load-surface section of the static report."""
    if not surface.get("applicable"):
        reason = surface.get("skipped") or "not assessed"
        return f"## Windows load surface\n\nNot assessed: {reason}."
    cands = surface.get("candidates") or []
    imports = surface.get("imports") or []
    L = ["## Windows load surface", "",
         f"{len(imports)} imported DLLs; {len(cands)} looked up in the application directory "
         "first (neither KnownDLLs nor API sets)."]
    if cands:
        L += ["", "| DLL | Kind | Descriptor offset |", "|---|---|---|"]
        for c in cands[:MAX_LISTED]:
            off = f"0x{c['offset']:X}" if c.get("offset") is not None else "?"
            L.append(f"| {md_cell(c['dll'])} | {c['kind']} | {off} |")
        L += ["", "Load surface, not a finding: it matters only if a non-administrator can "
                  "write to the program's directory (check with winsec acl_audit)."]
    return "\n".join(L)


# --------------------------------------------------------------------------- kernel IOCTL surface
# CTL_CODE(DeviceType, Function, Method, Access)
#   = (DeviceType << 16) | (Access << 14) | (Function << 2) | Method
METHOD_NAMES = ("METHOD_BUFFERED", "METHOD_IN_DIRECT", "METHOD_OUT_DIRECT", "METHOD_NEITHER")
ACCESS_NAMES = ("FILE_ANY_ACCESS", "FILE_READ_ACCESS", "FILE_WRITE_ACCESS",
                "FILE_READ_ACCESS|FILE_WRITE_ACCESS")
METHOD_NEITHER = 3
#: Function codes from 0x800 are the vendor range: what a third-party driver defines.
CUSTOM_FUNCTION = 0x800
#: Sections that hold a driver's code besides those flagged executable.
_CODE_SECTIONS = (".text", "PAGE", "INIT", ".textbss")
_SCN_MEM_EXECUTE = 0x20000000

# x86/x64 compare-with-immediate opcodes, which is how an IOCTL dispatch switch is compiled.
CMP_PREFIXES = (
    b"\x3d",              # cmp eax, imm32
    b"\x81\xf8", b"\x81\xf9", b"\x81\xfa", b"\x81\xfb",
    b"\x81\xfd", b"\x81\xfe", b"\x81\xff",   # cmp r32, imm32
    b"\x81\x7d", b"\x81\x7c",                # cmp [ebp+x], imm32
    b"\x2d",                                 # sub eax, imm32 (jump-table lowering)
)
# A dispatch comparison is always followed by a branch. Requiring this kills most of the noise
# that a stray 0x3D byte in dense x86 would otherwise produce.
JMP_OPCODES = frozenset({0x74, 0x75, 0x72, 0x73, 0x76, 0x77, 0x7C, 0x7D, 0x7E, 0x7F, 0xEB, 0xE9})
_ONE_BYTE_CMP = frozenset(p[0] for p in CMP_PREFIXES if len(p) == 1)
_MODRM_CMP = frozenset(p[1] for p in CMP_PREFIXES if len(p) == 2 and p[0] == 0x81)
assert all(len(p) == 1 or p[0] == 0x81 for p in CMP_PREFIXES)


def decode_ioctl(code: int) -> Dict[str, Any]:
    """The four fields of an IOCTL code, with their names."""
    device_type = (code >> 16) & 0xFFFF
    access = (code >> 14) & 0x3
    function = (code >> 2) & 0xFFF
    method = code & 0x3
    return {
        "code": code,
        "hex": f"0x{code:08X}",
        "device_type": device_type,
        "device_type_hex": f"0x{device_type:04X}",
        "custom_device_type": device_type >= 0x8000,
        "function": function,
        "custom_function": function >= CUSTOM_FUNCTION,
        "method": method,
        "method_name": METHOD_NAMES[method],
        "access": access,
        "access_name": ACCESS_NAMES[access],
    }


#: Dwords that are constants, not IOCTL codes: file and structure magics compared in code.
_MAGIC_DWORDS = frozenset({
    0xFEEDFACE, 0xFEEDFACF, 0xCEFAEDFE, 0xCFFAEDFE, 0xCAFEBABE, 0xBEBAFECA, 0xDEADBEEF,
    0xBAADF00D, 0x8BADF00D, 0xDEADC0DE, 0xFEEEFEEE, 0xABABABAB, 0xCDCDCDCD, 0xCCCCCCCC,
    0xFDFDFDFD, 0xDDDDDDDD, 0xC0DEC0DE, 0x0BADF00D, 0xE06D7363,  # MSVC C++ exception code
    0x00905A4D, 0x464C457F, 0x424A5342, 0x00004550,
})


def lookalike(code: int) -> bool:
    """A dword that is something else compared in code: a printable four-character tag (a pool
    tag, a FourCC) or a well-known magic."""
    raw = code.to_bytes(4, "little")
    return code in _MAGIC_DWORDS or all(0x20 <= b <= 0x7E for b in raw)


def plausible_ioctl(code: int) -> bool:
    """A CTL_CODE has structural constraints. Filter on them before doing anything else."""
    if code <= 0 or code > 0xFFFFFFFF:
        return False
    device_type = (code >> 16) & 0xFFFF
    function = (code >> 2) & 0xFFF
    if device_type == 0:
        return False
    # Function 0 with a custom device type is legal but very rare as the only code.
    if function == 0 and device_type >= 0x8000:
        return False
    return not lookalike(code)


def followed_by_branch(data: bytes, after: int) -> bool:
    if after >= len(data):
        return False
    if data[after] in JMP_OPCODES:
        return True
    # Near conditional jump: 0F 8x
    return data[after] == 0x0F and after + 1 < len(data) and 0x80 <= data[after + 1] <= 0x8F


#: Bytes of code scanned, across all sections; past it the rest is a coverage gap.
MAX_SCAN_BYTES = 16 * 1024 * 1024
#: Compare sites read; a run of 0x3D bytes is one at every position, so past it, a gap.
MAX_COMPARE_SITES = 1 << 18
#: Distinct compared codes kept.
MAX_CODES = 1 << 16
#: Opcodes that take a ModRM byte. Before 0x3D or 0x2D they make it a ModRM (RIP-relative or
#: absolute disp32: `8B 3D` mov edi,[rip+x], `48 8D 2D` lea rbp,[rip+x], `83 3D` cmp [rip+x],
#: imm8), and the dword after it a displacement, not the immediate of `cmp/sub eax, imm32`.
#: The same before `81 /7`. Second bytes of the common two-byte forms (movzx, movsx, imul) too.
_MODRM_OPCODES = frozenset({
    0x01, 0x03, 0x09, 0x0B, 0x11, 0x13, 0x19, 0x1B, 0x21, 0x23, 0x29, 0x2B, 0x31, 0x33,
    0x39, 0x3B, 0x63, 0x69, 0x6B, 0x81, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x8B,
    0x8C, 0x8D, 0x8E, 0x8F, 0xC6, 0xC7, 0xD1, 0xD3, 0xF6, 0xF7, 0xFE, 0xFF,
    0xAF, 0xB6, 0xB7, 0xBE, 0xBF,
})
# One compare site: the opcode (and ModRM for 0x81) then the imm32, found by the regex engine;
# the lookahead makes overlapping sites visible.
_CMP_SITE = re.compile(rb"(?=([\x3d\x2d]|\x81[\xf8-\xfb\xfd-\xff\x7c\x7d])(.{4}))", re.DOTALL)


class _Ranges:
    """A set of byte offsets kept as sorted, disjoint, non-adjacent [start, end) ranges."""

    def __init__(self) -> None:
        self.starts: list[int] = []
        self.ends: list[int] = []

    def uncovered(self, start: int, end: int) -> list[tuple[int, int]]:
        """The parts of [start, end) not in the set, in ascending order."""
        out: list[tuple[int, int]] = []
        i = max(bisect.bisect_right(self.starts, start) - 1, 0)
        pos = start
        while i < len(self.starts) and self.starts[i] < end:
            a, b = self.starts[i], self.ends[i]
            if b > pos:
                if a > pos:
                    out.append((pos, a))
                pos = b
                if pos >= end:
                    return out
            i += 1
        if pos < end:
            out.append((pos, end))
        return out

    def add(self, start: int, end: int) -> None:
        """Add [start, end), merging the ranges it overlaps or touches."""
        lo = bisect.bisect_left(self.ends, start)          # first range ending at or after start
        hi = bisect.bisect_right(self.starts, end)         # past the last starting at or before end
        if lo < hi:
            start = min(start, self.starts[lo])
            end = max(end, self.ends[hi - 1])
        self.starts[lo:hi] = [start]
        self.ends[lo:hi] = [end]


def code_sections(pe, budget: int = MAX_SCAN_BYTES
                  ) -> Tuple[List[Tuple[str, bytes, int]], List[str]]:
    """([(name, bytes, RVA)], coverage gaps) of a parsed PE's code sections, each file byte at
    most once (sections whose raw data overlaps are cut to the part not yet taken) and at most
    `budget` bytes in all."""
    data = pe.__data__
    size = len(data)
    # The ranges already read, merged, sorted and disjoint: a new section's unread pieces are
    # found by bisection. Splitting each section against every earlier range in turn was cubic
    # in the section count: 2,047 overlapping code sections of a 1 MB driver took 28 s (P2-4).
    taken = _Ranges()
    out: List[Tuple[str, bytes, int]] = []
    total, cut, overlapped = 0, 0, 0
    for sec in pe.sections:
        name = one_line(sec.Name.rstrip(b"\x00").decode("utf-8", "replace"))[:16]
        if not (sec.Characteristics & _SCN_MEM_EXECUTE or name in _CODE_SECTIONS):
            continue
        try:
            start = sec.get_PointerToRawData_adj()
        except Exception:  # noqa: BLE001
            continue
        end = min(size, start + sec.SizeOfRawData)
        if start >= end:
            continue
        pieces = taken.uncovered(start, end)
        overlapped += (end - start) - sum(y - x for x, y in pieces)
        for x, y in pieces:
            room = budget - total
            if room <= 0:
                cut += y - x
                continue
            if y - x > room:
                cut += (y - x) - room
                y = x + room
            out.append((name, bytes(data[x:y]), sec.VirtualAddress + (x - start)))
            taken.add(x, y)
            total += y - x
    gaps = []
    if cut:
        gaps.append(f"IOCTL scan: {cut} bytes of code past the first {budget} were not read, "
                    "so codes compared there are not listed.")
    if overlapped:
        gaps.append(f"IOCTL scan: {overlapped} bytes of code sections overlap others in the file "
                    "and were read once.")
    return out, gaps


def executable_sections(pe) -> List[Tuple[str, bytes, int]]:
    """[(name, bytes, RVA)] of a parsed PE's code sections (`code_sections`, bounded)."""
    return code_sections(pe)[0]


def extract_ioctls(sections: Iterable[Tuple[str, bytes, int]], strict: bool = True
                   ) -> Dict[str, Any]:
    """Recover candidate IOCTL codes from a driver's code sections ([(name, bytes, RVA)]).

    Signals combined, because a lone dword is noise:
      * the dword is the immediate of a compare (or `sub eax`) with an imm32, which is how a
        dispatch switch compiles, and not a displacement read through a ModRM byte;
      * a conditional branch follows it (the dispatch pattern);
      * several compared codes share the same DeviceType (real drivers group their IOCTLs).

    Only compared dwords are counted: a raw dword never compared says nothing. Each result is
    `decode_ioctl` plus `confidence`, `reasons`, `dispatch` (a compare followed by a branch was
    seen) and `rva`/`section` of the first such compare (of the first compare when none is
    followed by a branch). `coverage_gaps` says what a bound left unread.
    """
    cmp_hits: Counter = Counter()
    branch_hits: Counter = Counter()
    first_cmp: Dict[int, Tuple[int, str]] = {}
    first_branch: Dict[int, Tuple[int, str]] = {}
    gaps: List[str] = []
    sites = 0
    for name, data, va in sections:
        for m in _CMP_SITE.finditer(data):
            sites += 1
            if sites > MAX_COMPARE_SITES:
                gaps.append(f"IOCTL scan: more than {MAX_COMPARE_SITES} compare-shaped byte "
                            "sequences; the rest of the code was not read.")
                break
            start = m.start()
            if start and data[start - 1] in _MODRM_OPCODES:
                continue
            code = int.from_bytes(m.group(2), "little")
            if not plausible_ioctl(code):
                continue
            if code not in cmp_hits and len(cmp_hits) >= MAX_CODES:
                if not gaps or "distinct" not in gaps[-1]:
                    gaps.append(f"IOCTL scan: more than {MAX_CODES} distinct compared codes; "
                                "the rest were not kept.")
                continue
            cmp_hits[code] += 1
            first_cmp.setdefault(code, (va + start, name))
            if followed_by_branch(data, start + len(m.group(1)) + 4):
                branch_hits[code] += 1
                first_branch.setdefault(code, (va + start, name))
        if sites > MAX_COMPARE_SITES:
            break

    # Cluster by DeviceType: a group of codes sharing a type is strong evidence they are real.
    type_counts: Counter = Counter((code >> 16) & 0xFFFF for code in cmp_hits)

    results = []
    for code in sorted(cmp_hits):
        dt = (code >> 16) & 0xFFFF
        cluster = type_counts[dt]
        has_branch = bool(branch_hits.get(code))
        recurs = cmp_hits[code]

        confidence = 3
        reasons = ["preceded by a compare-immediate"]
        if has_branch:
            confidence += 3
            reasons.append("followed by a conditional jump (dispatch pattern)")
        if cluster >= 2:
            # Real drivers group their IOCTLs under one DeviceType. Scale with the group size:
            # this is the single strongest signal and it separates dispatch tables from noise.
            confidence += min(cluster, 4)
            reasons.append(f"DeviceType 0x{dt:04X} shared with {cluster - 1} other codes")
        if dt >= 0x8000:
            confidence += 1
            reasons.append("DeviceType custom (>=0x8000)")
        if recurs > 1:
            confidence += 1
            reasons.append(f"compared {recurs} times")

        if strict:
            # A stray 0x3D byte in front of a plausible dword happens constantly in dense x86.
            # Require independent corroboration before reporting anything.
            if not has_branch and cluster < 3:
                continue
            if confidence < 7:
                continue
        d = decode_ioctl(code)
        d["confidence"] = confidence
        d["reasons"] = reasons
        d["dispatch"] = has_branch
        site = first_branch.get(code) or first_cmp.get(code)
        d["rva"], d["section"] = site if site else (None, None)
        results.append(d)

    results.sort(key=lambda d: (-d["confidence"], d["code"]))
    return {"ioctls": results, "device_types": type_counts.most_common(10),
            "coverage_gaps": gaps}


# What the engine reports is stricter than the strict listing the `driver` server offers the
# model: a finding needs the dispatch shape itself. On 1 MB of random bytes the strict listing
# holds thousands of codes; these rules keep none of them (tests/test_offline_detectors.py), and
# they drop the compares a driver makes against NTSTATUS values (function < 0x800) and small
# negative numbers (type 0xFFFF).
#: A dispatch-shaped code needs a sibling: another one of its DeviceType whose function number is
#: at most this far from its own (a vendor numbers its codes from 0x800 upwards, in a run).
SIBLING_FUNCTION_SPAN = 0x40
#: Function numbers from here to 0xFFF are what a negative or high-bit constant decodes to
#: (0x8041FFFB is function 0xFFE), not a vendor's run that starts at 0x800.
MAX_DISPATCH_FUNCTION = 0xFC0
#: More dispatch-shaped codes than this is not one driver's dispatch: noise, reported as such.
MAX_DISPATCH_CODES = 512
#: The kernel imports that create a device object a caller can open.
_DEVICE_CREATORS = ("IoCreateDevice", "IoCreateDeviceSecure")
_KMDF_LOADER = "wdfldr.sys"
_PROBES = ("ProbeForRead", "ProbeForWrite")


def dispatch_codes(ioctls: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The codes the engine believes a dispatch routine handles: compared and branched on, a
    vendor function code (0x800 to 0xFBF), a DeviceType other than 0xFFFF, not a lookalike
    (printable tag, magic), and a sibling of the same shape under that DeviceType within
    SIBLING_FUNCTION_SPAN function numbers. A driver that handles a single IOCTL is missed: a
    lone compare is what noise looks like. More than MAX_DISPATCH_CODES such codes is not a
    dispatch: nothing is returned (`ioctl_surface` says why)."""
    shaped = [d for d in ioctls if d.get("dispatch") and d["custom_function"]
              and d["function"] < MAX_DISPATCH_FUNCTION and d["device_type"] != 0xFFFF
              and d.get("rva") is not None and not lookalike(d["code"])]
    if len(shaped) > MAX_DISPATCH_CODES:
        return []
    by_type: Dict[int, List[Dict[str, Any]]] = defaultdict(list)
    for d in shaped:
        by_type[d["device_type"]].append(d)
    keep = set()
    for group in by_type.values():
        group.sort(key=lambda d: d["function"])
        for a, b in zip(group, group[1:]):      # the nearest sibling is a sorted neighbour
            if b["function"] - a["function"] <= SIBLING_FUNCTION_SPAN:
                keep.add(id(a))
                keep.add(id(b))
    return [d for d in shaped if id(d) in keep]


def ioctl_surface(data: bytes, pe=None) -> Dict[str, Any]:
    """The IOCTL surface of a kernel driver: {applicable, skipped, ioctls, dispatch, imports,
    coverage_gaps}.

    Assessed only for a native-subsystem image that imports ntoskrnl.exe and creates a device
    object (IoCreateDevice[Secure], or KMDF through WDFLDR.SYS). `ioctls` is the strict listing,
    `dispatch` the codes `dispatch_codes` keeps, `imports` the kernel imports read. `pe`, when
    given, is the caller's parsed image (not parsed again)."""
    empty = {"applicable": False, "ioctls": [], "dispatch": [], "imports": [],
             "coverage_gaps": []}
    try:
        import pefile
    except ImportError:
        return {**empty, "skipped": "pefile is not installed"}
    if pe is not None and getattr(pe.OPTIONAL_HEADER, "Subsystem", 0) != SUBSYSTEM_NATIVE:
        return {**empty, "skipped": "not a kernel-mode image"}
    try:
        pe = _parsed(data, pe, ("IMAGE_DIRECTORY_ENTRY_IMPORT",))
    except Exception as exc:  # noqa: BLE001
        return {**empty, "skipped": f"not a parseable PE image ({type(exc).__name__})"}
    if getattr(pe.OPTIONAL_HEADER, "Subsystem", 0) != SUBSYSTEM_NATIVE:
        return {**empty, "skipped": "not a kernel-mode image"}
    dlls: Dict[str, List[str]] = {}
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
        dll = (entry.dll or b"").decode("utf-8", "ignore").lower()
        dlls.setdefault(dll, []).extend(
            i.name.decode("ascii", "ignore") for i in entry.imports if i.name)
    kernel = dlls.get("ntoskrnl.exe")
    if kernel is None:
        return {**empty, "skipped": "the image does not import ntoskrnl.exe"}
    if not (set(kernel) & set(_DEVICE_CREATORS) or _KMDF_LOADER in dlls):
        return {**empty, "imports": kernel,
                "skipped": "no device object is created (no IoCreateDevice, IoCreateDeviceSecure "
                           "or KMDF): no IOCTL reaches the driver from user mode"}
    sections, gaps = code_sections(pe)
    scan = extract_ioctls(sections, strict=True)
    gaps += scan["coverage_gaps"]
    listing = scan["ioctls"]
    dispatch = dispatch_codes(listing)
    if not dispatch and sum(1 for d in listing if d.get("dispatch")) > MAX_DISPATCH_CODES:
        gaps.append(f"IOCTL scan: more than {MAX_DISPATCH_CODES} dispatch-shaped codes, which "
                    "is not one driver's dispatch; none is reported.")
    return {"applicable": True, "skipped": "", "ioctls": listing, "dispatch": dispatch,
            "imports": kernel, "coverage_gaps": gaps}


def ioctl_findings(surface: Dict[str, Any]) -> List[Dict[str, Any]]:
    """One HYPOTHESIS (CWE-781) per METHOD_NEITHER code of the dispatch, with its RVA."""
    out: List[Dict[str, Any]] = []
    dispatch = surface.get("dispatch") or []
    imports = set(surface.get("imports") or [])
    probes = [p for p in _PROBES if p in imports]
    secure = "IoCreateDeviceSecure" in imports
    siblings = len(dispatch)
    for d in dispatch:
        if d["method"] != METHOD_NEITHER:
            continue
        any_access = d["access"] == 0
        probe_note = (f"The driver imports {' and '.join(probes)}: whether this code's handler "
                      "calls it on the user buffer is not known." if probes else
                      "The driver imports neither ProbeForRead nor ProbeForWrite.")
        out.append({
            "title": f"METHOD_NEITHER IOCTL {d['hex']}",
            "severity": "MEDIUM", "status": "HYPOTHESIS", "vuln_type": "kernel_ioctl",
            "cwe": "CWE-781", "potential_severity": "HIGH",
            "location": f"IOCTL dispatch compare at RVA 0x{d['rva']:X} ({d['section']})",
            "evidence_source": "driver code bytes", "evidence_type": "dispatch compare",
            "evidence": (f"IOCTL {d['hex']} (DeviceType {d['device_type_hex']}, Function "
                         f"0x{d['function']:03X}, METHOD_NEITHER, {d['access_name']}) is compared "
                         f"and branched on at RVA 0x{d['rva']:X} in {d['section']}, one of "
                         f"{siblings} codes of the dispatch. {probe_note}"),
            # The address of the compare that selects the code, not a call site and not a traced
            # path from the caller's buffer: `code_site` places the lead (HYPOTHESIS, exactly as
            # `call_site` would) under a name that says what was seen; the probes are not seen.
            "evidence_bundle": {"code_site": True},
            "description": (
                f"The driver handles IOCTL {d['hex']} with METHOD_NEITHER: the I/O manager hands "
                "the dispatch routine the caller's raw user-mode pointers "
                "(Type3InputBuffer, UserBuffer) without copying or mapping them. Unless the "
                "handler probes them (ProbeForRead/ProbeForWrite inside __try/__except) and "
                "checks their lengths, a caller who can open the device reads or writes kernel "
                "memory: local privilege escalation (CWE-781)."
                + (" FILE_ANY_ACCESS: any handle to the device may send it." if any_access
                   else "")
                + ("" if secure else " The device is created without IoCreateDeviceSecure, so "
                   "its ACL comes from the INF or the class defaults.")),
            "missing_validation_steps": [
                "device ACL lets a non-admin open it: driver device_access_check on the device "
                "name, run as a standard user",
                "dispatch routine probes the user buffer: read the IRP_MJ_DEVICE_CONTROL "
                f"handler for {d['hex']} (ProbeForRead/ProbeForWrite inside __try/__except, "
                "input and output lengths checked)",
            ],
            "recommendation": ("Use METHOD_BUFFERED (or the DIRECT methods) for this code, or "
                               "probe every user pointer inside __try/__except and validate the "
                               "lengths; create the device with IoCreateDeviceSecure and an SDDL "
                               "that admits only the callers that need it."),
        })
    return out


def render_ioctls(surface: Dict[str, Any]) -> str:
    """The IOCTL-surface section of the static report (drivers only)."""
    if not surface.get("applicable"):
        return f"## Kernel IOCTL surface\n\nNot assessed: {surface.get('skipped')}."
    dispatch = surface.get("dispatch") or []
    L = ["## Kernel IOCTL surface", "",
         f"{len(surface.get('ioctls') or [])} candidate IOCTL codes (strict); {len(dispatch)} in "
         "a dispatch shape (compared and branched on, vendor function, grouped by DeviceType)."]
    if dispatch:
        L += ["", "| Code | Method | Access | RVA |", "|---|---|---|---|"]
        for d in dispatch[:MAX_LISTED]:
            L.append(f"| {d['hex']} | {d['method_name']} | {d['access_name']} | "
                     f"0x{d['rva']:X} |")
        L += ["", "Reachable from user mode only if a non-administrator can open the device "
                  "(driver device_access_check)."]
    for gap in surface.get("coverage_gaps") or []:
        L.append(f"Coverage gap: {gap}")
    return "\n".join(L)
