"""Deterministic synthetic binary builders for the benchmark corpus.

Why synthesise instead of committing sample binaries or compiling fixtures:

* **No toolchain.** A corpus that needs gcc/MSVC runs on the author's machine and nowhere else.
  These builders run anywhere Python does, including a locked-down CI runner.
* **No committed binaries.** Opaque blobs in a repository are unreviewable, and the release
  artifact must provably contain no samples.
* **Exact ground truth.** The mitigations, imports, library version strings and crypto markers are
  *chosen*, so "the analyzer should find X here and nothing else" is a statement about a known
  input rather than a guess about a real one.
* **Byte-identical across runs.** No timestamps, no randomness: the same corpus hashes the same
  everywhere, which is what makes cross-release comparison meaningful.

These are not real programs. They have no executable code, and nothing in ReTrace executes them.
They are header-and-string fixtures shaped so the deterministic analyzers see what a real binary
would show them.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence

# --- PE DllCharacteristics bits (the mitigations hardening.audit reads) ----------------------
HIGH_ENTROPY_VA = 0x0020
DYNAMIC_BASE = 0x0040        # ASLR
NX_COMPAT = 0x0100           # DEP
NO_SEH = 0x0400
GUARD_CF = 0x4000            # Control Flow Guard

FULLY_HARDENED = HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT | GUARD_CF
UNHARDENED = 0x0000

#: DEP, ASLR and CFG: everything a 32-bit image can declare in DllCharacteristics. High-entropy
#: ASLR is a 64-bit concept, so a hardened PE32 does not carry it.
HARDENED_32 = DYNAMIC_BASE | NX_COMPAT | GUARD_CF

# --- machines and subsystems --------------------------------------------------------------
MACHINE_I386 = 0x014C        # PE32 (x86)
MACHINE_AMD64 = 0x8664       # PE32+ (x86-64)
SUBSYSTEM_NATIVE = 1         # kernel-mode drivers
SUBSYSTEM_WINDOWS_GUI = 2
SUBSYSTEM_WINDOWS_CUI = 3

EM_X86_64 = 0x3E
EM_ARM = 0x28
#: EF_ARM_EABI_VER5 | EF_ARM_ABI_FLOAT_HARD, what a current arm-linux-gnueabihf toolchain writes.
EF_ARM_EABI5_HARD = 0x05000400

_FILE_ALIGN = 0x200
_SECT_ALIGN = 0x1000
_IMAGE_FILE_RELOCS_STRIPPED = 0x0001
_IMAGE_FILE_EXECUTABLE_IMAGE = 0x0002
_IMAGE_FILE_LARGE_ADDRESS_AWARE = 0x0020
_IMAGE_FILE_32BIT_MACHINE = 0x0100
_IMAGE_DIRECTORY_ENTRY_IMPORT = 1
_IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG = 10
_IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT = 13
_IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR = 14

#: IMAGE_COR20_HEADER.Flags: the image holds IL only (no native code). A C++/CLI mixed-mode
#: assembly leaves it clear.
COMIMAGE_FLAGS_ILONLY = 0x00000001

_SCN_CODE = 0x60000020       # CODE | EXECUTE | READ
_SCN_DATA = 0xC0000040       # INITIALIZED_DATA | READ | WRITE
_SCN_RDATA = 0x40000040      # INITIALIZED_DATA | READ


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


@dataclass
class Section:
    name: str
    data: bytes
    characteristics: int = _SCN_DATA


@dataclass
class LoadConfig:
    """The two LoadConfig facts the hardening audit reads: a /GS security cookie and a SafeSEH
    handler table (32-bit only: x64 exception handling is table-based and has no SafeSEH)."""
    security_cookie: bool = True
    seh_handlers: int = 0


@dataclass
class CLRHeader:
    """The CLR (COM descriptor) header of a .NET image: what the hardening audit reads is the
    directory's presence and its `Flags` (`COMIMAGE_FLAGS_ILONLY` for an IL-only assembly)."""
    flags: int = COMIMAGE_FLAGS_ILONLY


@dataclass
class PESpec:
    """What the fixture should look like to an analyzer."""
    dll_characteristics: int = FULLY_HARDENED
    relocs_stripped: bool = False
    imports: Dict[str, Sequence[str]] = field(default_factory=dict)
    sections: List[Section] = field(default_factory=list)
    machine: int = MACHINE_AMD64     # MACHINE_I386 builds a PE32 (32-bit) image
    subsystem: int = SUBSYSTEM_WINDOWS_CUI
    load_config: Optional[LoadConfig] = None
    clr: Optional[CLRHeader] = None
    #: Delay-loaded DLLs (IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT), as /DELAYLOAD writes them.
    delay_imports: Dict[str, Sequence[str]] = field(default_factory=dict)


def is_pe32(spec: PESpec) -> bool:
    """PE32 (32-bit optional header) for x86; PE32+ otherwise."""
    return spec.machine == MACHINE_I386


def build_pe(spec: PESpec) -> bytes:
    """A minimal but genuinely parseable PE32 or PE32+ image.

    Deliberately complete enough for `pefile` to read the optional header, the section table, the
    import directory and (when asked) the LoadConfig directory - those are what the analyzers
    actually consume - and no more. `machine=MACHINE_I386` selects the 32-bit layout: a 224-byte
    optional header with `BaseOfData` and 32-bit sizes, and 4-byte import thunks.
    """
    pe32 = is_pe32(spec)
    sections = list(spec.sections)
    idata = _build_import_section(spec.imports, thunk=4 if pe32 else 8) if spec.imports else None
    image_base = 0x400000 if pe32 else 0x140000000

    pe_off = 0x80
    didat = (_DelayImportSection(spec.delay_imports, thunk=4 if pe32 else 8)
             if spec.delay_imports else None)
    n_sections = (len(sections) + (1 if idata else 0) + (1 if spec.load_config else 0)
                  + (1 if spec.clr else 0) + (1 if didat else 0))
    opt_size = 224 if pe32 else 240                          # 16 data directories either way
    headers_size = pe_off + 4 + 20 + opt_size + 40 * n_sections
    headers_size = _align(headers_size, _FILE_ALIGN)

    # Lay sections out: each gets the next aligned RVA and file offset.
    rva = _align(headers_size, _SECT_ALIGN)
    raw = headers_size
    placed: List[tuple] = []                                 # (Section, rva, raw)
    for sect in sections:
        placed.append((sect, rva, raw))
        rva = _align(rva + max(len(sect.data), 1), _SECT_ALIGN)
        raw += _align(max(len(sect.data), 1), _FILE_ALIGN)

    import_dir_rva = import_dir_size = 0
    if idata:
        body = idata.render(rva)                             # RVAs are only knowable now
        placed.append((Section(".idata", body, _SCN_RDATA), rva, raw))
        import_dir_rva, import_dir_size = rva, idata.descriptor_bytes
        rva = _align(rva + len(body), _SECT_ALIGN)
        raw += _align(len(body), _FILE_ALIGN)

    delay_dir_rva = delay_dir_size = 0
    if didat:
        body = didat.render(rva)
        placed.append((Section(".didat", body, _SCN_DATA), rva, raw))
        delay_dir_rva, delay_dir_size = rva, didat.descriptor_bytes
        rva = _align(rva + len(body), _SECT_ALIGN)
        raw += _align(len(body), _FILE_ALIGN)

    load_config_rva = load_config_size = 0
    if spec.load_config:
        body, load_config_size = _render_load_config(spec.load_config, rva, image_base, pe32)
        placed.append((Section(".lcfg", body, _SCN_RDATA), rva, raw))
        load_config_rva = rva
        rva = _align(rva + len(body), _SECT_ALIGN)
        raw += _align(len(body), _FILE_ALIGN)

    clr_rva = clr_size = 0
    if spec.clr:
        body = _render_clr_header(spec.clr, rva)
        placed.append((Section(".clr", body, _SCN_RDATA), rva, raw))
        clr_rva, clr_size = rva, 72
        rva = _align(rva + len(body), _SECT_ALIGN)
        raw += _align(len(body), _FILE_ALIGN)

    size_of_image = rva
    size_of_code = sum(len(s.data) for s, _, _ in placed if s.characteristics & 0x20)

    # ---- DOS header + stub
    dos = bytearray(b"\x00" * pe_off)
    dos[0:2] = b"MZ"
    struct.pack_into("<H", dos, 0x3C - 0x3C + 0x3C, 0)       # placeholder, set below
    struct.pack_into("<I", dos, 0x3C, pe_off)
    dos[0x40:0x4E] = b"This is not a real program."[:14]

    # ---- COFF file header
    characteristics = _IMAGE_FILE_EXECUTABLE_IMAGE | _IMAGE_FILE_LARGE_ADDRESS_AWARE
    if pe32:
        characteristics |= _IMAGE_FILE_32BIT_MACHINE
    if spec.relocs_stripped:
        characteristics |= _IMAGE_FILE_RELOCS_STRIPPED
    coff = struct.pack("<HHIIIHH", spec.machine, n_sections, 0, 0, 0, opt_size, characteristics)

    # ---- Optional header (PE32 or PE32+)
    if pe32:
        opt = struct.pack(
            "<HBBIIIIIII",
            0x10B,                   # magic PE32
            14, 0,                   # linker version
            size_of_code, 0, 0,      # SizeOfCode, InitializedData, UninitializedData
            0x1000,                  # AddressOfEntryPoint
            0x1000,                  # BaseOfCode
            0,                       # BaseOfData (PE32 only)
            image_base,
        )
    else:
        opt = struct.pack(
            "<HBBIIIIIQ",
            0x20B,                   # magic PE32+
            14, 0,                   # linker version
            size_of_code, 0, 0,      # SizeOfCode, InitializedData, UninitializedData
            0x1000,                  # AddressOfEntryPoint
            0x1000,                  # BaseOfCode
            image_base,
        )
    opt += struct.pack(
        "<IIHHHHHHIIIIHH",
        _SECT_ALIGN, _FILE_ALIGN,
        6, 0, 0, 0, 6, 0,            # OS / image / subsystem versions
        0,                           # Win32VersionValue
        size_of_image, headers_size,
        0,                           # CheckSum
        spec.subsystem, spec.dll_characteristics,
    )
    opt += struct.pack("<IIIIII" if pe32 else "<QQQQII",
                       0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    directories = [(0, 0)] * 16
    directories[_IMAGE_DIRECTORY_ENTRY_IMPORT] = (import_dir_rva, import_dir_size)
    directories[_IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG] = (load_config_rva, load_config_size)
    directories[_IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT] = (delay_dir_rva, delay_dir_size)
    directories[_IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR] = (clr_rva, clr_size)
    for entry in directories:
        opt += struct.pack("<II", *entry)
    assert len(opt) == opt_size, f"optional header is {len(opt)} bytes, expected {opt_size}"

    # ---- Section table
    table = b""
    for sect, srva, sraw in placed:
        table += struct.pack(
            "<8sIIIIIIHHI",
            sect.name.encode("ascii")[:8].ljust(8, b"\x00"),
            max(len(sect.data), 1), srva,
            _align(max(len(sect.data), 1), _FILE_ALIGN), sraw,
            0, 0, 0, 0, sect.characteristics,
        )

    image = bytearray()
    image += dos
    image += b"PE\x00\x00" + coff + opt + table
    image += b"\x00" * (headers_size - len(image))
    for sect, _srva, sraw in placed:
        image += b"\x00" * (sraw - len(image))
        image += sect.data
        image += b"\x00" * (_align(max(len(sect.data), 1), _FILE_ALIGN) - max(len(sect.data), 1))
    return bytes(image)


def _render_load_config(cfg: LoadConfig, base_rva: int, image_base: int,
                        pe32: bool) -> tuple:
    """IMAGE_LOAD_CONFIG_DIRECTORY32 (72 bytes, the layout that ends at SEHandlerCount) or
    IMAGE_LOAD_CONFIG_DIRECTORY64 (112 bytes, the same fields), followed by the cookie slot and
    the SafeSEH handler table its VAs point at. Returns (blob, directory size)."""
    size = 72 if pe32 else 112
    cookie_rva = base_rva + size
    table_rva = cookie_rva + 8
    count = cfg.seh_handlers if pe32 else 0
    cookie_va = image_base + cookie_rva if cfg.security_cookie else 0
    table_va = image_base + table_rva if count else 0
    if pe32:
        head = struct.pack("<IIHHIIIIIIIIIIHHIIII",
                           size, 0, 0, 0, 0, 0, 0,     # Size .. CriticalSectionDefaultTimeout
                           0, 0, 0, 0, 0, 0, 0,        # DeCommit* .. ProcessAffinityMask
                           0, 0, 0,                    # CSDVersion, DependentLoadFlags, EditList
                           cookie_va, table_va, count)
    else:
        head = struct.pack("<IIHHIIIQQQQQQIHHQQQQ",
                           size, 0, 0, 0, 0, 0, 0,
                           0, 0, 0, 0, 0, 0, 0,
                           0, 0, 0,
                           cookie_va, table_va, count)
    assert len(head) == size, f"load config is {len(head)} bytes, expected {size}"
    body = head + struct.pack("<Q", 0x2B992DDFA232)    # the cookie slot (MSVC's default seed)
    # The handler table: RVAs inside .text, as /SAFESEH emits them.
    body += b"".join(struct.pack("<I", 0x1000 + 0x10 * i) for i in range(count))
    return body, size


def _render_clr_header(clr: CLRHeader, base_rva: int) -> bytes:
    """IMAGE_COR20_HEADER (72 bytes: cb, runtime 2.5, MetaData, Flags, EntryPointToken and six
    empty directories), followed by a metadata root that is only its "BSJB" signature: enough for
    a reader of the header, not a loadable assembly."""
    metadata = b"BSJB" + b"\x00" * 28
    head = struct.pack("<IHHIIII", 72, 2, 5, base_rva + 72, len(metadata), clr.flags,
                       0x06000001) + b"\x00" * 48
    assert len(head) == 72
    return head + metadata


class _ImportSection:
    """Builds the .idata blob. RVAs are patched in once the section's own RVA is known."""

    def __init__(self, imports: Dict[str, Sequence[str]], thunk: int = 8):
        self.imports = {dll: list(funcs) for dll, funcs in imports.items()}
        self.descriptor_bytes = 20 * (len(self.imports) + 1)
        self.thunk = "<I" if thunk == 4 else "<Q"

    def render(self, base_rva: int) -> bytes:
        descriptors = b""
        tail = bytearray()
        tail_off = self.descriptor_bytes

        for dll, funcs in self.imports.items():
            # IMAGE_IMPORT_BY_NAME entries
            name_rvas = []
            for func in funcs:
                name_rvas.append(base_rva + tail_off + len(tail))
                tail += struct.pack("<H", 0) + func.encode("ascii") + b"\x00"
                if len(tail) % 2:
                    tail += b"\x00"
            # Import lookup table (also used as the IAT), null-terminated
            ilt_rva = base_rva + tail_off + len(tail)
            for rva in name_rvas:
                tail += struct.pack(self.thunk, rva)
            tail += struct.pack(self.thunk, 0)
            # DLL name
            dll_rva = base_rva + tail_off + len(tail)
            tail += dll.encode("ascii") + b"\x00"
            if len(tail) % 2:
                tail += b"\x00"
            descriptors += struct.pack("<IIIII", ilt_rva, 0, 0, dll_rva, ilt_rva)

        descriptors += struct.pack("<IIIII", 0, 0, 0, 0, 0)   # terminator
        return descriptors + bytes(tail)


class _DelayImportSection:
    """The .didat blob: RVA-based IMAGE_DELAYLOAD_DESCRIPTORs (32 bytes, Attributes = 1), each with
    its module-handle slot, name table, address table and DLL name, then a null descriptor."""

    def __init__(self, imports: Dict[str, Sequence[str]], thunk: int = 8):
        self.imports = {dll: list(funcs) for dll, funcs in imports.items()}
        self.descriptor_bytes = 32 * (len(self.imports) + 1)
        self.thunk = "<I" if thunk == 4 else "<Q"
        self.thunk_size = thunk

    def render(self, base_rva: int) -> bytes:
        descriptors = b""
        tail = bytearray()
        tail_off = self.descriptor_bytes

        def here() -> int:
            return base_rva + tail_off + len(tail)

        for dll, funcs in self.imports.items():
            name_rvas = []
            for func in funcs:
                name_rvas.append(here())
                tail += struct.pack("<H", 0) + func.encode("ascii") + b"\x00"
                if len(tail) % 2:
                    tail += b"\x00"
            while len(tail) % 8:
                tail += b"\x00"
            handle_rva = here()
            tail += b"\x00" * 8
            int_rva = here()
            for rva in name_rvas:
                tail += struct.pack(self.thunk, rva)
            tail += struct.pack(self.thunk, 0)
            iat_rva = here()
            tail += b"\x00" * (self.thunk_size * (len(name_rvas) + 1))
            dll_rva = here()
            tail += dll.encode("ascii") + b"\x00"
            if len(tail) % 2:
                tail += b"\x00"
            descriptors += struct.pack("<IIIIIIII", 1, dll_rva, handle_rva, iat_rva, int_rva,
                                       0, 0, 0)
        descriptors += b"\x00" * 32                       # terminator
        return descriptors + bytes(tail)


def _build_import_section(imports: Dict[str, Sequence[str]], thunk: int = 8) -> _ImportSection:
    return _ImportSection(imports, thunk)


def ioctl_dispatch(codes: Sequence[int]) -> bytes:
    """x64 code shaped like an IRP_MJ_DEVICE_CONTROL routine compiled as a compare chain: read
    IoControlCode from the current stack location, then `cmp eax, imm32; je rel32` per code to
    a handler stub, then return STATUS_INVALID_DEVICE_REQUEST. Never executed: these are the
    bytes the IOCTL scan reads, laid out as a compiler lays them out."""
    head = (b"\x48\x8b\x82\xb8\x00\x00\x00"     # mov rax, [rdx+0B8h]  CurrentStackLocation
            b"\x8b\x40\x18")                     # mov eax, [rax+18h]   IoControlCode
    chain_len = 11 * len(codes)                    # cmp eax, imm32 (5) + je rel32 (6)
    default = b"\xb8\x10\x00\x00\xc0\xc3"         # mov eax, 0C0000010h; ret
    stub = b"\x33\xc0\xc3"                          # xor eax, eax; ret
    body = bytearray(head)
    for n, code in enumerate(codes):
        body += b"\x3d" + struct.pack("<I", code)
        after_je = len(head) + 11 * (n + 1)
        target = len(head) + chain_len + len(default) + len(stub) * n
        body += b"\x0f\x84" + struct.pack("<i", target - after_je)
    body += default + stub * len(codes)
    return bytes(body) + b"\xcc" * (-len(body) % 16)


# --------------------------------------------------------------------------- ELF
_PT_GNU_STACK = 0x6474E551
_PT_GNU_RELRO = 0x6474E552
_PT_LOAD = 1


@dataclass
class ELFSpec:
    pie: bool = True
    nx: bool = True                  # GNU_STACK present and not executable
    relro: bool = True               # GNU_RELRO present
    bind_now: bool = True            # full RELRO
    strings: bytes = b""
    machine: int = EM_X86_64         # EM_ARM builds a 32-bit little-endian ARM (EABI5) image
    bits: int = 64
    # A PT_DYNAMIC segment with DT_NEEDED, DT_STRTAB, DT_STRSZ and these entries, appended after
    # `strings` (and its program header after the others): None leaves the image as it was.
    rpath: Optional[str] = None
    runpath: Optional[str] = None


_BIND_NOW = b"\x00" * 16 + b"BIND_NOW\x00"


_PT_DYNAMIC = 2
_DT_NEEDED, _DT_STRTAB, _DT_STRSZ, _DT_RPATH, _DT_RUNPATH = 1, 5, 10, 15, 29


def _has_dynamic(spec: ELFSpec) -> bool:
    return spec.rpath is not None or spec.runpath is not None


def _dynamic(spec: ELFSpec, at: int, base: int, bits: int) -> "tuple[bytes, int]":
    """(.dynstr then .dynamic (aligned), the offset of .dynamic in it), to be written at file
    offset `at` of an image whose PT_LOAD maps offset 0 at `base`."""
    strtab = bytearray(b"\x00")
    entries = []

    def add(text: str) -> int:
        index = len(strtab)
        strtab.extend(text.encode() + b"\x00")
        return index

    entries.append((_DT_NEEDED, add("libplugin.so.1")))
    if spec.rpath is not None:
        entries.append((_DT_RPATH, add(spec.rpath)))
    if spec.runpath is not None:
        entries.append((_DT_RUNPATH, add(spec.runpath)))
    align = 8 if bits == 64 else 4
    strtab.extend(b"\x00" * (-(at + len(strtab)) % align))
    entries = [(_DT_STRTAB, base + at), (_DT_STRSZ, len(strtab))] + entries + [(0, 0)]
    fmt = "<qQ" if bits == 64 else "<iI"
    return bytes(strtab) + b"".join(struct.pack(fmt, t, v) for t, v in entries), len(strtab)


def _dynamic_size(spec: ELFSpec, at: int, bits: int) -> int:
    return len(_dynamic(spec, at, 0, bits)[0]) if _has_dynamic(spec) else 0


def _file_size(ehsize: int, phentsize: int, n_phdrs: int, spec: ELFSpec) -> int:
    """The size of the file `build_elf` writes for `spec`."""
    head = (ehsize + phentsize * n_phdrs + (len(_BIND_NOW) if spec.bind_now else 0)
            + len(spec.strings))
    return head + _dynamic_size(spec, head, 64 if phentsize == 56 else 32)


def _dynamic_tail(spec: ELFSpec, ehsize: int, phentsize: int, n_phdrs: int, base: int,
                  phdr) -> "tuple[bytes, bytes]":
    """(the PT_DYNAMIC program header, the bytes to append) for `spec`; empty without one."""
    if not _has_dynamic(spec):
        return b"", b""
    bits = 64 if phentsize == 56 else 32
    at = (ehsize + phentsize * n_phdrs + (len(_BIND_NOW) if spec.bind_now else 0)
          + len(spec.strings))
    blob, dyn_at = _dynamic(spec, at, base, bits)
    return phdr(_PT_DYNAMIC, 6, at + dyn_at, base + at + dyn_at, len(blob) - dyn_at), blob


def build_elf(spec: ELFSpec) -> bytes:
    """A minimal ELF carrying the program headers the hardening audit reads.

    ELF64 x86-64 by default; `bits=32` writes the 32-bit layout (52-byte header, 32-byte program
    headers with `p_flags` after the sizes), which is what 32-bit ARM embedded targets ship.
    """
    if spec.bits == 32:
        return _build_elf32(spec)
    phdrs: List[bytes] = []

    def phdr(p_type: int, flags: int, offset: int = 0, vaddr: int = 0, filesz: int = 0,
             memsz: int = -1) -> bytes:
        memsz = filesz if memsz < 0 else memsz
        return struct.pack("<IIQQQQQQ", p_type, flags, offset, vaddr, vaddr, filesz, memsz, 8)

    # The one PT_LOAD maps the whole file: its p_filesz is the file's size, as a linker writes it
    # (the hardening audit reads a segment that runs past the data as a cut file); p_memsz stays
    # one page, the image the grounded review maps.
    n_phdrs = 2 + (1 if spec.relro else 0) + (1 if _has_dynamic(spec) else 0)
    phdrs.append(phdr(_PT_LOAD, 5, 0, 0x400000, _file_size(64, 56, n_phdrs, spec), 0x1000))
    if spec.nx:
        phdrs.append(phdr(_PT_GNU_STACK, 6))              # RW, not X
    else:
        phdrs.append(phdr(_PT_GNU_STACK, 7))              # RWX
    if spec.relro:
        phdrs.append(phdr(_PT_GNU_RELRO, 4, 0, 0x400000, 0x100))
    dyn_phdr, dyn_blob = _dynamic_tail(spec, 64, 56, n_phdrs, 0x400000, phdr)
    if dyn_phdr:
        phdrs.append(dyn_phdr)

    e_type = 3 if spec.pie else 2                         # ET_DYN (PIE) vs ET_EXEC
    ehsize, phentsize = 64, 56
    header = struct.pack(
        "<4sBBBBB7sHHIQQQIHHHHHH",
        b"\x7fELF", 2, 1, 1, 0, 0, b"\x00" * 7,
        e_type, spec.machine, 1,
        0x401000, ehsize, 0,                              # entry, phoff, shoff
        0, ehsize, phentsize, len(phdrs), 64, 0, 0,
    )
    body = header + b"".join(phdrs)
    if spec.bind_now:
        body += _BIND_NOW
    return body + spec.strings + dyn_blob


def _build_elf32(spec: ELFSpec) -> bytes:
    """ELFCLASS32, little-endian: the layout of 32-bit ARM Linux user space."""
    phdrs: List[bytes] = []

    def phdr(p_type: int, flags: int, offset: int = 0, vaddr: int = 0, filesz: int = 0,
             memsz: int = -1) -> bytes:
        memsz = filesz if memsz < 0 else memsz
        # p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align
        return struct.pack("<IIIIIIII", p_type, offset, vaddr, vaddr, filesz, memsz, flags, 4)

    n_phdrs = 2 + (1 if spec.relro else 0) + (1 if _has_dynamic(spec) else 0)
    phdrs.append(phdr(_PT_LOAD, 5, 0, 0x10000, _file_size(52, 32, n_phdrs, spec), 0x1000))
    phdrs.append(phdr(_PT_GNU_STACK, 6 if spec.nx else 7))
    if spec.relro:
        phdrs.append(phdr(_PT_GNU_RELRO, 4, 0, 0x10000, 0x100))
    dyn_phdr, dyn_blob = _dynamic_tail(spec, 52, 32, n_phdrs, 0x10000, phdr)
    if dyn_phdr:
        phdrs.append(dyn_phdr)

    e_type = 3 if spec.pie else 2
    ehsize, phentsize = 52, 32
    flags = EF_ARM_EABI5_HARD if spec.machine == EM_ARM else 0
    header = struct.pack(
        "<4sBBBBB7sHHIIIIIHHHHHH",
        b"\x7fELF", 1, 1, 1, 0, 0, b"\x00" * 7,
        e_type, spec.machine, 1,
        0x10400, ehsize, 0,                               # entry, phoff, shoff
        flags, ehsize, phentsize, len(phdrs), 40, 0, 0,
    )
    body = header + b"".join(phdrs)
    if spec.bind_now:
        body += _BIND_NOW
    return body + spec.strings + dyn_blob
