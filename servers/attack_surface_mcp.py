"""MCP server for attack-surface enumeration of a PE/ELF binary.

Answers the question that must come BEFORE any bug hunting: where does untrusted input enter,
and who can reach it. Without this you find bugs without knowing whether anyone can trigger them.

Pure-Python (pefile for PE, minimal ELF parser). No external CLI needed.
"""
from __future__ import annotations

import os
import re
import struct
import sys
from collections import defaultdict
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _catalogue  # noqa: E402 - the sink catalogue, reforge.sinks or a marked fallback
from _contract import NAME_CAP, one_line  # noqa: E402

from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError

mcp = FastMCP("attack-surface", instructions=_catalogue.readiness() or None)
_FORMATS = "This server reads PE and ELF binaries; use Ghidra for other formats."
CAP = 12000

# ---------------------------------------------------------------------------
# Which imports matter, and why: ReTrace's sink catalogue (reforge.sinks), the table the engine
# raises leads from, through `_catalogue` (W4-2). This server used to keep a list of its own that
# disagreed with the engine's on 17 of its sinks and on CWEs. The point is not "this API is bad"
# but "if untrusted data reaches this, here is the CWE".
# ---------------------------------------------------------------------------
_CAT = _catalogue.CAT

#: How untrusted input reaches the process: (title, catalogue classes, what it means). Every
#: source class of the catalogue belongs to one vector (a test checks it), so none is skipped.
VECTORS: List[Tuple[str, Tuple[str, ...], str]] = [
    ("Network (remote)", ("socket",), "unauthenticated remote input: top priority"),
    ("HTTP client (remote, semi-trusted)", ("http_client",),
     "server responses are untrusted input; check the TLS validation"),
    ("Named pipe / mailslot (local, cross-privilege)", ("pipe",),
     "if the process is elevated, an unprivileged user can talk to it: privilege escalation"),
    ("Shared memory (local)", ("shared_memory",),
     "check the section's DACL: world-writable means an attack channel"),
    ("RPC / COM (local or remote)", ("rpc_com",), "the classic Windows privesc surface"),
    ("Window messages (local)", ("window_msg",),
     "shatter attack if the elevated process has windows on a shared desktop"),
    ("IOCTL (driver/device)", ("ioctl",),
     "data exchanged with a device: check who may open the device and what the driver trusts"),
    ("File / parsing", ("file_input", "file"),
     "the most natural fuzzing target if the binary parses a format"),
    ("Registry", ("registry_read",),
     "HKCU is user-writable: config injection if read by an elevated process"),
    ("Environment variables", ("env",), "user-controlled; dangerous when used to build paths"),
    ("Command line", ("cmdline",), "controlled by whoever launches the process"),
    ("Console / stdin", ("console",), "typed or piped by whoever runs the process"),
    ("GUI input", ("gui",), "text typed or pasted into the program's windows"),
]


def _class_heading(klass: str) -> str:
    """`exec — CWE-78` for a class the engine raises leads on, `free — context, not a lead` for
    a catalogue-only class (a CWE beside an import reads as a finding), `socket — input source`."""
    info = _CAT.CLASSES[klass]
    if info.role == "source":
        return f"{klass} — input source"
    return f"{klass} — {info.cwe}" if info.engine else f"{klass} — context, not a lead"


_CWE_REF = re.compile(r"\s*\(CWE-[^)]*\)")


def _class_label(klass: str) -> str:
    """The class's one-line reason; for a catalogue-only class without its CWE references."""
    info = _CAT.CLASSES[klass]
    return info.label if info.engine or info.role == "source" else _CWE_REF.sub("", info.label)


def _name(value: Any) -> str:
    """A name from the binary (an import, an export), on one line and at most NAME_CAP
    characters: a symbol is text the target's author chose."""
    return one_line(value, NAME_CAP)


def _names(names: List[str], cap: int) -> str:
    """At most `cap` names, each made safe before joining, and how many were left out."""
    more = f" …and {len(names) - cap} more" if len(names) > cap else ""
    return ", ".join(_name(n) for n in names[:cap]) + more


def _coverage(names: List[str], presence: bool = False) -> str:
    """The closing line of an answer: what was checked against what. A degraded catalogue is
    said first, in full. `presence`: also say that an import is not a finding."""
    note = _catalogue.degraded_note()
    line = (f"Checked {len(names)} imported names against the {_catalogue.summary()}. A name the "
            "catalogue does not list is not classified here.")
    if presence:
        line += " " + _catalogue.PRESENCE_NOTE
    return (note + "\n" if note else "") + line


def _cap(s: str) -> str:
    return s[:CAP] + "\n…(truncated)" if len(s) > CAP else s


def _fmt(path: str) -> str:
    try:
        with open(path, "rb") as fh:
            magic = fh.read(4)
    except OSError:
        return "unreadable"
    if magic[:2] == b"MZ":
        return "pe"
    if magic == b"\x7fELF":
        return "elf"
    if magic[:4] in (b"\xca\xfe\xba\xbe", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):
        return "macho"
    return "unknown"


# ---------------------------------------------------------------------------
# PE helpers
# ---------------------------------------------------------------------------
def _load_pe(path: str):
    import pefile
    return pefile.PE(path, fast_load=False)


def _pe_imports(pe) -> List[Dict[str, str]]:
    out = []
    for attr, kind in (("DIRECTORY_ENTRY_IMPORT", "import"),
                       ("DIRECTORY_ENTRY_DELAY_IMPORT", "delay-import")):
        for entry in getattr(pe, attr, []) or []:
            dll = (entry.dll or b"").decode("utf-8", "ignore")
            for imp in entry.imports or []:
                name = (imp.name or b"").decode("utf-8", "ignore")
                if name:
                    out.append({"dll": dll, "api": name, "kind": kind})
    return out


def _pe_exports(pe) -> List[Dict[str, Any]]:
    out = []
    d = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    if not d:
        return out
    for exp in d.symbols or []:
        out.append({
            "name": (exp.name or b"").decode("utf-8", "ignore") or f"#{exp.ordinal}",
            "ordinal": exp.ordinal,
            "rva": hex(exp.address or 0),
        })
    return out


def _pe_manifest(pe) -> Optional[str]:
    import pefile
    if not hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
        return None
    for rt in pe.DIRECTORY_ENTRY_RESOURCE.entries:
        if getattr(rt, "id", None) != pefile.RESOURCE_TYPE["RT_MANIFEST"]:
            continue
        for rid in getattr(rt.directory, "entries", []):
            for lang in getattr(rid.directory, "entries", []):
                data = pe.get_data(lang.data.struct.OffsetToData, lang.data.struct.Size)
                return data.decode("utf-8", "ignore")
    return None


def _pe_tls_callbacks(pe) -> List[str]:
    tls = getattr(pe, "DIRECTORY_ENTRY_TLS", None)
    if not tls or not tls.struct.AddressOfCallBacks:
        return []
    out = []
    try:
        base = pe.OPTIONAL_HEADER.ImageBase
        ptr_size = 8 if pe.OPTIONAL_HEADER.Magic == 0x20B else 4
        rva = tls.struct.AddressOfCallBacks - base
        for i in range(16):
            raw = pe.get_data(rva + i * ptr_size, ptr_size)
            val = int.from_bytes(raw, "little")
            if not val:
                break
            out.append(hex(val))
    except Exception:  # noqa: BLE001
        pass
    return out


# ---------------------------------------------------------------------------
# Minimal ELF symbol reader (avoids a hard dependency on pyelftools)
# ---------------------------------------------------------------------------
def _elf_symbols(path: str) -> Dict[str, List[str]]:
    imported: List[str] = []
    exported: List[str] = []
    try:
        with open(path, "rb") as fh:
            data = fh.read()
        is64 = data[4] == 2
        little = data[5] == 1
        end = "<" if little else ">"
        if is64:
            e_shoff, e_shentsize, e_shnum, e_shstrndx = (
                struct.unpack_from(end + "Q", data, 0x28)[0],
                struct.unpack_from(end + "H", data, 0x3A)[0],
                struct.unpack_from(end + "H", data, 0x3C)[0],
                struct.unpack_from(end + "H", data, 0x3E)[0])
            sh_fmt, sym_fmt, sym_sz = end + "IIQQQQIIQQ", end + "IBBHQQ", 24
        else:
            e_shoff, e_shentsize, e_shnum, e_shstrndx = (
                struct.unpack_from(end + "I", data, 0x20)[0],
                struct.unpack_from(end + "H", data, 0x2E)[0],
                struct.unpack_from(end + "H", data, 0x30)[0],
                struct.unpack_from(end + "H", data, 0x32)[0])
            sh_fmt, sym_fmt, sym_sz = end + "IIIIIIIIII", end + "IIIBBH", 16

        sections = []
        for i in range(e_shnum):
            sections.append(struct.unpack_from(sh_fmt, data, e_shoff + i * e_shentsize))
        shstr_off = sections[e_shstrndx][4]

        def sname(idx):
            off = shstr_off + sections[idx][0]
            return data[off:data.index(b"\x00", off)].decode("utf-8", "ignore")

        for i, sec in enumerate(sections):
            nm = sname(i)
            if nm not in (".dynsym", ".symtab"):
                continue
            strtab = sections[sec[6]][4]
            count = sec[5] // sym_sz
            for j in range(count):
                off = sec[4] + j * sym_sz
                if is64:
                    st_name, st_info, _o, st_shndx, _v, _s = struct.unpack_from(sym_fmt, data, off)
                else:
                    st_name, _v, _s, st_info, _o, st_shndx = struct.unpack_from(sym_fmt, data, off)
                if not st_name:
                    continue
                s = strtab + st_name
                try:
                    name = data[s:data.index(b"\x00", s)].decode("utf-8", "ignore")
                except ValueError:
                    continue
                if not name:
                    continue
                if st_shndx == 0:
                    imported.append(name)
                elif (st_info & 0xF) in (1, 2):  # OBJECT / FUNC
                    exported.append(name)
    except Exception:  # noqa: BLE001
        pass
    return {"imported": sorted(set(imported)), "exported": sorted(set(exported))}


def _classify(names: List[str]) -> Dict[str, List[str]]:
    """Catalogue class -> the imported names in it, sorted (sinks, privilege operations and input
    sources). Matching ignores case, A/W suffixes, leading underscores and `@` decorations."""
    found: Dict[str, set] = defaultdict(set)
    for n in names:
        hit = _CAT.lookup(n)
        if hit is not None:
            found[hit.klass].add(n)
    return {k: sorted(v) for k, v in found.items()}


def _split_tiers(names: List[str]) -> Tuple[List[str], List[str]]:
    """(names the engine raises leads on, catalogue-only names) of one class's imports."""
    lead, context = [], []
    for n in names:
        hit = _CAT.lookup(n)
        (lead if hit is not None and hit.engine else context).append(n)
    return lead, context


# ---------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------
@mcp.tool()
def attack_surface_summary(path: str) -> str:
    """START HERE for any binary. One-shot triage of the attack surface: format, architecture,
    required privilege level (UAC manifest), entry points, and which vulnerability-relevant API
    categories the binary imports. Tells you WHO can reach this code and WHAT classes of bug to
    look for, before you open a decompiler."""
    if not os.path.isfile(path):
        raise ToolError(f"file not found: {path}. Pass the absolute path of the target binary.")
    kind = _fmt(path)
    lines = [f"# Attack surface: {_name(os.path.basename(path))}",
             f"format: {kind}  |  size: {os.path.getsize(path) / 1024:.1f} KB"]

    if kind == "pe":
        try:
            pe = _load_pe(path)
        except Exception as e:  # noqa: BLE001
            raise ToolError(f"PE parsing error: {e}. Check that this is a valid PE file.") from None
        is64 = pe.OPTIONAL_HEADER.Magic == 0x20B
        subsystem = pe.OPTIONAL_HEADER.Subsystem
        is_dll = bool(pe.FILE_HEADER.Characteristics & 0x2000)
        lines.append(f"arch: {'x64' if is64 else 'x86'}  |  "
                     f"type: {'DLL' if is_dll else 'EXE'}  |  "
                     f"subsystem: {'GUI' if subsystem == 2 else 'CONSOLE' if subsystem == 3 else subsystem}")

        manifest = _pe_manifest(pe)
        if manifest:
            m = re.search(r'level\s*=\s*"([^"]+)"', manifest)
            ui = re.search(r'uiAccess\s*=\s*"([^"]+)"', manifest)
            level = m.group(1) if m else "asInvoker (implicit)"
            lines.append(f"\n## Required privilege\nrequestedExecutionLevel = **{level}**")
            if m and "requireAdministrator" in m.group(1):
                lines.append("  ⚠ runs elevated: every piece of untrusted input that reaches this process "
                             "is a potential privilege escalation, not just an application bug.")
            if ui and ui.group(1).lower() == "true":
                lines.append("  ⚠ uiAccess=true: bypasses UIPI isolation.")
        else:
            lines.append("\n## Required privilege\nno embedded RT_MANIFEST "
                         "(default asInvoker; check for an external .manifest)")

        exports = _pe_exports(pe)
        tls = _pe_tls_callbacks(pe)
        lines.append(f"\n## Entry point\n- OEP: {hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint)} (RVA)")
        if tls:
            lines.append(f"- TLS callbacks: {', '.join(tls)}  ← run BEFORE main")
        if exports:
            lines.append(f"- exports: {len(exports)} functions "
                         f"({', '.join(_name(e['name']) for e in exports[:12])}"
                         f"{'…' if len(exports) > 12 else ''})")
            if is_dll:
                lines.append("  → every export is a surface reachable by whoever loads the DLL")

        imports = _pe_imports(pe)
        names = [i["api"] for i in imports]
        delay = [i["api"] for i in imports if i["kind"] == "delay-import"]
        cats = _classify(names)
        lines.append(f"\n## Relevant imports ({len(imports)} in total from "
                     f"{len({i['dll'] for i in imports})} DLL)")
        if not cats:
            lines.append("no API in a known category. Statically linked or packed? "
                         "Check the import count: below 10 it is probably packed.")
        lines += _category_lines(cats)
        if delay:
            lines.append(f"\n### delay-import ({len(delay)})")
            lines.append("  resolved at runtime → prime candidates for DLL hijacking: "
                         + _names(sorted(set(delay)), 15))

    elif kind == "elf":
        syms = _elf_symbols(path)
        names = syms["imported"]
        cats = _classify(names)
        lines.append(f"\n## Symbols\n- imported: {len(syms['imported'])}  |  "
                     f"exported: {len(syms['exported'])}")
        lines += _category_lines(cats)
    else:
        raise ToolError(f"format not supported for static analysis: {kind}. {_FORMATS}")

    lines.append("\n---\nNext steps: `input_vectors` to see where input enters, "
                 "then the xrefs to these sinks in the decompiler.")
    lines.append(_coverage(names, presence=True))
    return _cap("\n".join(lines))


def _category_lines(cats: Dict[str, List[str]]) -> List[str]:
    """Sinks and privilege operations first, most imports first; then the input sources."""
    out: List[str] = []

    def order(kv):
        return (_CAT.CLASSES[kv[0]].role == "source", -len(kv[1]), kv[0])

    for cat, apis in sorted(cats.items(), key=order):
        out.append(f"\n### {_class_heading(cat)}")
        out.append(f"_{_class_label(cat)}_")
        out += _api_lines(cat, apis, 20)
    return out


def _api_lines(klass: str, apis: List[str], cap: int) -> List[str]:
    """One class's imports: the engine's sinks, then (in a class the engine raises leads on) its
    catalogue-only names on a line of their own, marked as context."""
    names = sorted(set(apis))
    if _CAT.CLASSES[klass].role == "source" or not _CAT.CLASSES[klass].engine:
        return ["  " + _names(names, cap)]
    lead, context = _split_tiers(names)
    out = ["  " + _names(lead, cap)] if lead else []
    if context:
        out.append("  context, not a lead: " + _names(context, cap))
    return out


@mcp.tool()
def input_vectors(path: str) -> str:
    """Enumerate how untrusted data can reach the binary: network sockets, named pipes, RPC/COM,
    shared memory, registry, files, command line, environment. Each vector is reported with the
    evidence (which imported API implies it) and the privilege boundary it crosses."""
    if not os.path.isfile(path):
        raise ToolError(f"file not found: {path}. Pass the absolute path of the target binary.")
    kind = _fmt(path)
    if kind == "pe":
        try:
            pe = _load_pe(path)
        except Exception as e:  # noqa: BLE001
            raise ToolError(f"PE parsing error: {e}. Check that this is a valid PE file.") from None
        names = [i["api"] for i in _pe_imports(pe)]
    elif kind == "elf":
        names = _elf_symbols(path)["imported"]
    else:
        raise ToolError(f"unsupported format: {kind}. {_FORMATS}")

    # Exact-name matching through the catalogue. Substring matching produces nonsense such as
    # `bindtextdomain` being reported as a listening socket.
    cats = _classify(names)
    lines = [f"# Input vectors: {_name(os.path.basename(path))}"]
    active = []
    for title, classes, note in VECTORS:
        evidence = sorted({n for c in classes for n in cats.get(c, [])})
        if evidence:
            active.append((title, evidence, note))
    if not active:
        lines.append("\nNo vector detected from the imports. If the binary is packed or static, "
                     "this analysis is blind: check the import count with `attack_surface_summary` "
                     "of imports, and fall back to dynamic analysis.")
        lines.append(_coverage(names))
        return "\n".join(lines)
    for name, ev, note in active:
        lines.append(f"\n## {name}\n_{note}_\n  evidence: {_names(ev, 12)}")
    lines.append("\n---\nFor each active vector, trace in the decompiler the path "
                 "from the entry function to the sinks listed by `attack_surface_summary`.")
    lines.append(_coverage(names))
    return _cap("\n".join(lines))


@mcp.tool()
def list_exports(path: str, limit: int = 300) -> str:
    """List the exported functions of a DLL/shared object with their RVA. On a DLL every export is
    directly reachable attack surface. Use the names to drive decompilation."""
    if not os.path.isfile(path):
        raise ToolError(f"file not found: {path}. Pass the absolute path of the target binary.")
    kind = _fmt(path)
    if kind == "pe":
        try:
            pe = _load_pe(path)
        except Exception as e:  # noqa: BLE001
            raise ToolError(f"PE parsing error: {e}. Check that this is a valid PE file.") from None
        exports = _pe_exports(pe)
        if not exports:
            return "No exports (not a DLL, or it exports by ordinal only, without names)."
        lines = [f"{len(exports)} export in {_name(os.path.basename(path))}:"]
        lines += [f"  {e['rva']:>12}  #{e['ordinal']:<5} {_name(e['name'])}"
                  for e in exports[:limit]]
        if len(exports) > limit:
            lines.append(f"  …{len(exports) - limit} more (raise `limit`)")
        return _cap("\n".join(lines))
    if kind == "elf":
        syms = _elf_symbols(path)["exported"]
        if not syms:
            return "No exported symbols."
        return _cap(f"{len(syms)} exported symbols:\n  "
                    + "\n  ".join(_name(x) for x in syms[:limit]))
    raise ToolError(f"unsupported format: {kind}. {_FORMATS}")


@mcp.tool()
def find_sink_imports(path: str, category: str = "") -> str:
    """List the imported APIs that map to a specific vulnerability class, with the associated CWE.

    category: empty for all; or one class of ReTrace's sink catalogue, the same names the engine's
    leads carry as their sink class (mem_copy, format, unbounded, exec, load, alloc_int, file),
    a catalogue-only class (file_manage, temp_file, search_path, registry_write, deserialization,
    dyn_resolve, free, mem_protect, weak_crypto, crypto_api, weak_random, net_send, privilege,
    drop_privilege, msg_filter), or an input-source class such as socket, pipe, rpc_com; or one
    of the older group names memory_copy, format_string, command_exec, library_load, file_ops,
    registry, network, ipc, crypto, memory_protection. Several, comma-separated, also work.
    A class named but absent from the imports is listed as (none), never left out. The engine's
    classes carry their CWE; a catalogue-only class is marked "context, not a lead": an import
    is where to look, and becomes a lead once an argument is traced to an input source.

    Feed the resulting API names to the Ghidra MCP to get the cross-references to each call site."""
    if not os.path.isfile(path):
        raise ToolError(f"file not found: {path}. Pass the absolute path of the target binary.")
    kind = _fmt(path)
    if kind == "pe":
        try:
            names = [i["api"] for i in _pe_imports(_load_pe(path))]
        except Exception as e:  # noqa: BLE001
            raise ToolError(f"PE parsing error: {e}. Check that this is a valid PE file.") from None
    elif kind == "elf":
        names = _elf_symbols(path)["imported"]
    else:
        raise ToolError(f"unsupported format: {kind}. {_FORMATS}")

    cats = _classify(names)
    if category.strip():
        wanted, unknown = _CAT.resolve_classes(category.split(","))
        if unknown:
            raise ToolError(f"unknown category: {', '.join(unknown)}. Valid classes: "
                            f"{', '.join(sorted(_CAT.CLASSES))}; older group names: "
                            f"{', '.join(sorted(_CAT.ALIASES))}. Or leave it empty for all.")
        cats = {c: cats.get(c, []) for c in wanted}
    lines = []
    for cat, apis in sorted(cats.items()):
        lines.append(f"## {_class_heading(cat)}\n_{_class_label(cat)}_")
        lines += _api_lines(cat, apis, 60) if apis else ["  (none)"]
    lines.append(_coverage(names, presence=True))
    return _cap("\n".join(lines) if cats else "No sink found.\n" + _coverage(names))


if __name__ == "__main__":
    mcp.run()
