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

import struct
from collections import Counter
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

#: DLLs resolved from the \KnownDLLs section objects: never looked up on the search path.
KNOWN_DLLS = frozenset({
    "ntdll.dll", "kernel32.dll", "kernelbase.dll", "advapi32.dll", "user32.dll", "gdi32.dll",
    "ole32.dll", "oleaut32.dll", "rpcrt4.dll", "shell32.dll", "shlwapi.dll", "msvcrt.dll",
    "combase.dll", "sechost.dll", "ws2_32.dll", "imm32.dll", "setupapi.dll", "difxapi.dll",
    "clbcatq.dll", "comdlg32.dll", "coml2.dll", "gdiplus.dll", "imagehlp.dll",
    "normaliz.dll", "nsi.dll", "psapi.dll", "wldap32.dll", "wintrust.dll", "crypt32.dll",
    "msasn1.dll", "bcrypt.dll", "ncrypt.dll", "profapi.dll", "powrprof.dll", "cfgmgr32.dll",
})

#: IMAGE_SUBSYSTEM_NATIVE: a kernel-mode image (a driver), whose imports the kernel resolves.
SUBSYSTEM_NATIVE = 1
#: At most this many DLLs are named in a finding's evidence; the rest are counted.
MAX_LISTED = 30

#: Classes of an imported DLL name.
KNOWN_DLL, API_SET, SEARCH_ORDER, CLR_SHIM = "known_dll", "api_set", "search_order", "clr_shim"
#: The CLR shim a managed image imports (_CorExeMain/_CorDllMain). For an image with a CLR header
#: the OS loader starts the runtime itself from the system directory, so the import table's
#: entry is not a search-order lookup.
_CLR_SHIM = "mscoree.dll"


def is_api_set(name: str) -> bool:
    """An API set contract (`api-ms-win-*`, `ext-ms-*`): the loader maps it through the API set
    schema to its host DLL and never searches for a file of that name."""
    low = str(name or "").strip().lower()
    return low.startswith(("api-", "ext-"))


def classify(name: str) -> str:
    """`api_set`, `known_dll`, or `search_order` (looked up on the search path)."""
    low = str(name or "").strip().lower()
    if is_api_set(low):
        return API_SET
    if low in KNOWN_DLLS:
        return KNOWN_DLL
    return SEARCH_ORDER


def dll_imports(pe) -> List[Dict[str, Any]]:
    """The DLLs a parsed `pefile.PE` imports: [{dll, kind, offset, class}], `kind` "import" or
    "delay-import", `offset` the file offset of its descriptor (None when pefile cannot place
    it). The caller parses the IMPORT and DELAY_IMPORT directories (or the whole image)."""
    out: List[Dict[str, Any]] = []
    for attr, kind in (("DIRECTORY_ENTRY_IMPORT", "import"),
                       ("DIRECTORY_ENTRY_DELAY_IMPORT", "delay-import")):
        for entry in getattr(pe, attr, []) or []:
            dll = (entry.dll or b"").decode("utf-8", "ignore")
            if not dll:
                continue
            try:
                offset: Optional[int] = entry.struct.get_file_offset()
            except Exception:  # noqa: BLE001
                offset = None
            out.append({"dll": dll, "kind": kind, "offset": offset, "class": classify(dll)})
    return out


def load_surface(data: bytes) -> Dict[str, Any]:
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
        pe = pefile.PE(data=data, fast_load=True)
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"]])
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
        "missing_validation_steps": [
            "check whether the installation directory (or the directory the program is run "
            "from) is writable by a non-administrator: winsec acl_audit on that directory",
            "observe the load at run time: Procmon (procmon_dll_hijack_candidates) shows "
            "where each DLL was looked for and found",
        ],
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
            L.append(f"| {c['dll']} | {c['kind']} | {off} |")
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
    return True


def followed_by_branch(data: bytes, after: int) -> bool:
    if after >= len(data):
        return False
    if data[after] in JMP_OPCODES:
        return True
    # Near conditional jump: 0F 8x
    return data[after] == 0x0F and after + 1 < len(data) and 0x80 <= data[after + 1] <= 0x8F


def executable_sections(pe) -> List[Tuple[str, bytes, int]]:
    """[(name, bytes, RVA)] of a parsed PE's code sections."""
    out = []
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("utf-8", "ignore")
        if s.Characteristics & _SCN_MEM_EXECUTE or name in _CODE_SECTIONS:
            out.append((name, s.get_data(), s.VirtualAddress))
    return out


def extract_ioctls(sections: Iterable[Tuple[str, bytes, int]], strict: bool = True
                   ) -> Dict[str, Any]:
    """Recover candidate IOCTL codes from a driver's code sections ([(name, bytes, RVA)]).

    Two signals are combined, because raw dword scanning alone is far too noisy:
      * the dword is preceded by a compare-with-immediate opcode (how a dispatch switch compiles);
      * several codes share the same DeviceType (real drivers group their IOCTLs under one type).

    Each result is `decode_ioctl` plus `confidence`, `reasons`, `dispatch` (a compare followed by
    a conditional branch was seen) and `rva`/`section` of the first such compare (of the first
    compare when none is followed by a branch; None for a code seen only as a raw dword).
    """
    cmp_hits: Counter = Counter()
    branch_hits: Counter = Counter()
    raw_hits: Counter = Counter()
    first_cmp: Dict[int, Tuple[int, str]] = {}
    first_branch: Dict[int, Tuple[int, str]] = {}
    for name, data, va in sections:
        unpack = struct.Struct("<I").unpack_from
        for i in range(len(data) - 4):
            code = unpack(data, i)[0]
            # plausible_ioctl, inlined: this loop runs once per byte of code.
            dt = code >> 16
            if not dt or (dt >= 0x8000 and not code & 0x3FFC):
                continue
            raw_hits[code] += 1
            # The CMP_PREFIXES, in one lookup: the one-byte forms and the 0x81 forms cannot
            # both match at one position.
            prev = data[i - 1] if i else -1
            if prev in _ONE_BYTE_CMP:
                start = i - 1
            elif i >= 2 and data[i - 2] == 0x81 and prev in _MODRM_CMP:
                start = i - 2
            else:
                continue
            cmp_hits[code] += 1
            first_cmp.setdefault(code, (va + start, name))
            if followed_by_branch(data, i + 4):
                branch_hits[code] += 1
                first_branch.setdefault(code, (va + start, name))

    # Cluster by DeviceType: a group of codes sharing a type is strong evidence they are real.
    type_counts: Counter = Counter()
    for code in set(list(cmp_hits) + list(raw_hits)):
        type_counts[(code >> 16) & 0xFFFF] += 1

    results = []
    for code in sorted(set(list(cmp_hits) + list(raw_hits))):
        dt = (code >> 16) & 0xFFFF
        cluster = type_counts[dt]
        has_cmp = bool(cmp_hits.get(code))
        has_branch = bool(branch_hits.get(code))
        recurs = raw_hits.get(code, 0)

        confidence = 0
        reasons = []
        if has_cmp:
            confidence += 3
            reasons.append("preceded by a compare-immediate")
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
            reasons.append(f"recurs {recurs} times")

        if strict:
            # A stray 0x3D byte in front of a plausible dword happens constantly in dense x86.
            # Require the compare AND independent corroboration before reporting anything.
            if not has_cmp:
                continue
            if not has_branch and cluster < 3:
                continue
            if cluster < 2 and recurs < 2 and not has_branch:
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
    return {"ioctls": results, "device_types": type_counts.most_common(10)}


# What the engine reports is stricter than the strict listing the `driver` server offers the
# model: a finding needs the dispatch shape itself. On 1 MB of random bytes the strict listing
# holds thousands of codes; these rules keep none of them (tests/test_offline_detectors.py), and
# they drop the compares a driver makes against NTSTATUS values (function < 0x800) and small
# negative numbers (type 0xFFFF).
#: A dispatch-shaped code needs a sibling: another one of its DeviceType whose function number is
#: at most this far from its own (a vendor numbers its codes from 0x800 upwards, in a run).
SIBLING_FUNCTION_SPAN = 0x40
#: The kernel imports that create a device object a caller can open.
_DEVICE_CREATORS = ("IoCreateDevice", "IoCreateDeviceSecure")
_KMDF_LOADER = "wdfldr.sys"
_PROBES = ("ProbeForRead", "ProbeForWrite")


def dispatch_codes(ioctls: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The codes the engine believes a dispatch routine handles: compared and branched on, a
    vendor function code (>= 0x800), a DeviceType other than 0xFFFF, and a sibling of the same
    shape under that DeviceType within SIBLING_FUNCTION_SPAN function numbers. A driver that
    handles a single IOCTL is missed: a lone compare is what noise looks like."""
    shaped = [d for d in ioctls if d.get("dispatch") and d["custom_function"]
              and d["device_type"] != 0xFFFF and d.get("rva") is not None]
    return [d for d in shaped
            if any(o is not d and o["device_type"] == d["device_type"]
                   and abs(o["function"] - d["function"]) <= SIBLING_FUNCTION_SPAN
                   for o in shaped)]


def ioctl_surface(data: bytes) -> Dict[str, Any]:
    """The IOCTL surface of a kernel driver: {applicable, skipped, ioctls, dispatch, imports}.

    Assessed only for a native-subsystem image that imports ntoskrnl.exe and creates a device
    object (IoCreateDevice[Secure], or KMDF through WDFLDR.SYS). `ioctls` is the strict listing,
    `dispatch` the codes `dispatch_codes` keeps, `imports` the kernel imports read."""
    empty = {"applicable": False, "ioctls": [], "dispatch": [], "imports": []}
    try:
        import pefile
    except ImportError:
        return {**empty, "skipped": "pefile is not installed"}
    try:
        pe = pefile.PE(data=data, fast_load=True)
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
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
    listing = extract_ioctls(executable_sections(pe), strict=True)["ioctls"]
    return {"applicable": True, "skipped": "", "ioctls": listing,
            "dispatch": dispatch_codes(listing), "imports": kernel}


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
            "cwe": "CWE-781", "potential_severity": "MEDIUM",
            "location": f"IOCTL dispatch compare at RVA 0x{d['rva']:X} ({d['section']})",
            "evidence_source": "driver code bytes", "evidence_type": "dispatch compare",
            "evidence": (f"IOCTL {d['hex']} (DeviceType {d['device_type_hex']}, Function "
                         f"0x{d['function']:03X}, METHOD_NEITHER, {d['access_name']}) is compared "
                         f"and branched on at RVA 0x{d['rva']:X} in {d['section']}, one of "
                         f"{siblings} codes of the dispatch. {probe_note}"),
            # Where the code is compared, not a traced path from the caller's buffer: the code
            # location places the lead (HYPOTHESIS); the probes are not seen.
            "evidence_bundle": {"call_site": True},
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
    return "\n".join(L)
