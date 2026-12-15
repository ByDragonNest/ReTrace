"""P2-4 (batch 19): seeded mutation fuzzing of the readers the static pass runs on every target.

Stdlib only (no hypothesis): `random.Random(seed)` with fixed seeds mutates small, valid,
synthetic images (the benchmark corpus's PE and ELF binaries, plus a signed PE, a thin and a fat
Mach-O built here) by byte flips, truncation, huge counts and offsets written into the header
fields each format reads, splices, and offsets pointed back at themselves (loops). Every reader
must answer each mutant without raising, within a per-call time budget and a memory budget
(tracemalloc peak).

The readers: `static_analysis.analyze` end to end and its PE profile, `hardening` (PE and ELF
audits, the ELF search path, the ELF architecture), `winsurface` (load surface, IOCTL scan),
`libs`, `binary_identity` (hash, Mach-O and Authenticode signing identity), `artifacts.
detect_type`, and, read-only here, the image map and the Mach-O kind of `engine.grounding`.

The default run is a few seconds. RETRACE_FUZZ_CASES=<n> runs n cases instead and
RETRACE_FUZZ_SEED=<n> moves the seeds, for a longer campaign:

    RETRACE_FUZZ_CASES=20000 RETRACE_FUZZ_SEED=7 python3 -m pytest -q tests/test_static_fuzz.py

The regressions at the end pin what the campaign found (each was fixed in the reader).
"""
from __future__ import annotations

import os
import random
import struct
import time
import tracemalloc
from collections.abc import Callable
from pathlib import Path

import pytest

from benchmarks import corpus
from reforge import artifacts, binary_identity, hardening, libs, static_analysis, winsurface
from reforge.engine import grounding

#: Mutants checked by the default run (spread over every seed) and the first case's seed.
CASES = int(os.environ.get("RETRACE_FUZZ_CASES", "200"))
BASE_SEED = int(os.environ.get("RETRACE_FUZZ_SEED", "1919"))
#: Seconds one reader may take on one mutant (each is a few KB; they take milliseconds).
TIME_BUDGET_S = 2.0
#: Bytes one reader may allocate on one mutant, on top of a fixed allowance (tracemalloc peak).
MEMORY_FIXED = 8 * 1024 * 1024
MEMORY_PER_INPUT_BYTE = 64


# --------------------------------------------------------------------------- seeds
def _der(tag: int, value: bytes) -> bytes:
    n = len(value)
    if n < 0x80:
        return bytes([tag, n]) + value
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(body)]) + body + value


def _name(cn: str, org: str) -> bytes:
    def rdn(oid: bytes, tag: int, text: str) -> bytes:
        return _der(0x31, _der(0x30, _der(0x06, oid) + _der(tag, text.encode())))
    return _der(0x30, rdn(b"\x55\x04\x03", 0x0C, cn) + rdn(b"\x55\x04\x0a", 0x13, org))


def signed_pe() -> bytes:
    """A corpus PE with an Authenticode-shaped PKCS#7 blob whose signer certificate binary_identity
    reads (subject CN and O): the DER parser's input."""
    base = bytearray(next(f for f in corpus.fixtures() if f.name == "pe_hardened_benign.exe").build())
    issuer, serial = _name("Example Root", "Example CA"), _der(0x02, b"\x01\x23")
    tbs = _der(0x30, _der(0xA0, _der(0x02, b"\x02")) + serial + _der(0x30, b"") + issuer
               + _der(0x30, b"") + _name("Example Signer", "Example Org"))
    cert = _der(0x30, tbs + _der(0x30, b"") + _der(0x03, b"\x00"))
    signer = _der(0x30, _der(0x02, b"\x01") + _der(0x30, issuer + serial))
    signed_data = _der(0x30, _der(0x02, b"\x01") + _der(0x31, b"") + _der(0x30, b"")
                       + _der(0xA0, cert) + _der(0x31, signer))
    content = _der(0x30, _der(0x06, b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02")
                   + _der(0xA0, signed_data))
    blob = struct.pack("<IHH", 8 + len(content), 0x0200, 0x0002) + content
    blob += b"\x00" * (-len(blob) % 8)
    at = len(base) + (-len(base) % 8)
    base += b"\x00" * (at - len(base)) + blob
    lfanew = struct.unpack_from("<I", base, 0x3C)[0]
    magic = struct.unpack_from("<H", base, lfanew + 24)[0]
    dirs = lfanew + 24 + (96 if magic == 0x10B else 112)
    struct.pack_into("<II", base, dirs + 4 * 8, at, len(blob))
    return bytes(base)


def macho_thin() -> bytes:
    """A 64-bit Mach-O with LC_CODE_SIGNATURE, a SuperBlob and a CodeDirectory (identifier and
    team id): the input of `binary_identity` and `grounding.macho_kind`."""
    ident, team = b"com.example.app\x00", b"TEAMID1234\x00"
    cd = bytearray(88)
    struct.pack_into(">I", cd, 0, 0xFADE0C02)
    struct.pack_into(">I", cd, 8, 0x20400)
    struct.pack_into(">I", cd, 20, 88)
    struct.pack_into(">I", cd, 48, 88 + len(ident))
    cd = bytes(cd) + ident + team
    blob = struct.pack(">IIIII", 0xFADE0CC0, 20 + len(cd), 1, 0, 20) + cd
    header = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 1, 16, 0, 0)
    return header + struct.pack("<IIII", 0x1D, 16, 48, len(blob)) + blob


def macho_fat() -> bytes:
    thin = macho_thin()
    first = 64
    second = first + len(thin) + (-len(thin) % 16)
    head = struct.pack(">II", 0xCAFEBABE, 2)
    head += struct.pack(">IIIII", 0x01000007, 3, first, len(thin), 4)
    head += struct.pack(">IIIII", 0x0100000C, 0, second, len(thin), 4)
    out = head + b"\x00" * (first - len(head)) + thin
    return out + b"\x00" * (second - len(out)) + thin


def _seeds() -> list[tuple[str, bytes]]:
    out = [(f.name, f.build()) for f in corpus.fixtures() if f.kind == "binary" and f.build()]
    return out + [("signed_pe.exe", signed_pe()), ("macho_thin", macho_thin()),
                  ("macho_fat", macho_fat())]


SEEDS = _seeds()


# --------------------------------------------------------------------------- fields
Field = tuple[int, int, str]          # (offset, width, byte order)


def _u(data: bytes, fmt: str, off: int, default: int = 0) -> int:
    try:
        return struct.unpack_from(fmt, data, off)[0]
    except (struct.error, OverflowError):
        return default


def _pe_fields(data: bytes) -> list[Field]:
    out: list[Field] = [(0x3C, 4, "little")]
    lfanew = _u(data, "<I", 0x3C)
    if not 0 < lfanew < len(data) - 24:
        return out
    fh = lfanew + 4
    out += [(fh + 2, 2, "little"), (fh + 16, 2, "little"), (fh + 18, 2, "little")]
    opt = fh + 20
    magic = _u(data, "<H", opt)
    count_at, dirs_at = (92, 96) if magic == 0x10B else (108, 112)
    out += [(opt + 16, 4, "little"), (opt + 56, 4, "little"), (opt + 60, 4, "little"),
            (opt + 68, 2, "little"), (opt + 70, 2, "little"), (opt + count_at, 4, "little")]
    for i in range(16):
        out += [(opt + dirs_at + 8 * i, 4, "little"), (opt + dirs_at + 8 * i + 4, 4, "little")]
    sections = opt + _u(data, "<H", fh + 16)
    rva_to_off = []
    for i in range(min(_u(data, "<H", fh + 2), 32)):
        s = sections + 40 * i
        out += [(s + k, 4, "little") for k in (8, 12, 16, 20, 36)]
        rva_to_off.append((_u(data, "<I", s + 12), _u(data, "<I", s + 16), _u(data, "<I", s + 20)))
    # The structures the data directories point at: import descriptors, load config, CLR header.
    for index, entries, size in ((1, 8, 20), (10, 1, 64), (14, 1, 72), (13, 4, 32)):
        rva = _u(data, "<I", opt + dirs_at + 8 * index)
        for va, raw_size, raw in rva_to_off:
            if va <= rva < va + max(raw_size, 1):
                base = raw + rva - va
                out += [(base + k, 4, "little") for k in range(0, entries * size, 4)]
                break
    return [f for f in out if f[0] + f[1] <= len(data)]


def _elf_fields(data: bytes) -> list[Field]:
    if len(data) < 52 or data[4] not in (1, 2) or data[5] not in (1, 2):
        return []
    is64, order = data[4] == 2, "little" if data[5] == 1 else "big"
    en = "<" if order == "little" else ">"
    word = 8 if is64 else 4
    if is64:
        out = [(32, 8, order), (40, 8, order)] + [(o, 2, order) for o in (54, 56, 58, 60, 62)]
        phoff, phent, phnum = _u(data, en + "Q", 32), _u(data, en + "H", 54), _u(data, en + "H", 56)
        shoff, shent, shnum = _u(data, en + "Q", 40), _u(data, en + "H", 58), _u(data, en + "H", 60)
        p_fields = (0, 4, 8, 16, 32, 40)
        s_fields = (0, 4, 8, 16, 24, 32, 40, 56)
    else:
        out = [(28, 4, order), (32, 4, order)] + [(o, 2, order) for o in (42, 44, 46, 48, 50)]
        phoff, phent, phnum = _u(data, en + "I", 28), _u(data, en + "H", 42), _u(data, en + "H", 44)
        shoff, shent, shnum = _u(data, en + "I", 32), _u(data, en + "H", 46), _u(data, en + "H", 48)
        p_fields = (0, 4, 8, 16, 20, 24)
        s_fields = (0, 4, 8, 12, 16, 20, 24, 36)
    for i in range(min(phnum, 16)):
        base = phoff + i * phent
        out += [(base + k, 4 if k in (0, 4) and is64 else word if is64 else 4, order)
                for k in p_fields]
        if _u(data, en + "I", base) == 2:                       # PT_DYNAMIC: its entries
            dyn = _u(data, en + ("Q" if is64 else "I"), base + (8 if is64 else 4))
            out += [(dyn + k, word, order) for k in range(0, 16 * 2 * word, word)]
    for i in range(min(shnum, 16)):
        base = shoff + i * shent
        out += [(base + k, 4 if k in (0, 4) else word, order) for k in s_fields]
    return [f for f in out if f[0] + f[1] <= len(data)]


def _macho_fields(data: bytes) -> list[Field]:
    out: list[Field] = []
    if data[:4] == b"\xca\xfe\xba\xbe":
        out += [(4, 4, "big")] + [(8 + 20 * i + k, 4, "big") for i in range(2) for k in (0, 8, 12)]
        thin = [_u(data, ">I", 8 + 20 * i + 8) for i in range(2)]
    else:
        thin = [0]
    for base in thin:
        if data[base:base + 4] != b"\xcf\xfa\xed\xfe":
            continue
        out += [(base + 16, 4, "little"), (base + 20, 4, "little")]
        pos = base + 32
        for _ in range(4):
            out += [(pos + k, 4, "little") for k in (0, 4, 8, 12)]
            if _u(data, "<I", pos) == 0x1D:
                blob = base + _u(data, "<I", pos + 8)
                out += [(blob + k, 4, "big") for k in (0, 4, 8, 12, 16)]
                cd = blob + _u(data, ">I", blob + 16)
                out += [(cd + k, 4, "big") for k in (0, 8, 20, 48)]
            size = _u(data, "<I", pos + 4)
            if size < 8:
                break
            pos += size
    return [f for f in out if 0 <= f[0] and f[0] + f[1] <= len(data)]


def fields(data: bytes) -> list[Field]:
    """The integer fields the readers act on (counts, sizes, offsets, pointers), from the seed."""
    if data[:2] == b"MZ":
        return _pe_fields(data)
    if data[:4] == b"\x7fELF":
        return _elf_fields(data)
    if data[:4] in (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return _macho_fields(data)
    return []


# --------------------------------------------------------------------------- mutations
def _values(rng: random.Random, data: bytes, at: int, width: int) -> int:
    top = (1 << (8 * width)) - 1
    picks = [0, 1, 2, 7, 0x7F, 0x80, 0xFF, 0x100, 0x7FFF, 0x8000, 0xFFFF, 0x10000,
             0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, top, top - 1, len(data), len(data) - 1,
             len(data) + 1, at, max(0, at - 8), rng.getrandbits(8 * width)]
    return rng.choice(picks) & top


def mutate(rng: random.Random, seed: bytes) -> tuple[bytes, str]:
    """One mutant of `seed`: 1 to 4 stacked mutations. Returns (bytes, what was done)."""
    data = bytearray(seed)
    done = []
    for _ in range(rng.randint(1, 4)):
        if not data:
            data = bytearray(rng.randbytes(rng.randint(1, 64)))
            done.append("random")
            continue
        op = rng.choice(("field", "field", "field", "flip", "truncate", "int", "splice", "loop"))
        known = fields(bytes(data))
        if op in ("field", "loop") and known:
            at, width, order = rng.choice(known)
            value = at if op == "loop" else _values(rng, bytes(data), at, width)
            data[at:at + width] = (value & ((1 << (8 * width)) - 1)).to_bytes(width, order)
            done.append(f"{op}@{at:#x}")
        elif op == "flip" or op in ("field", "loop"):
            for _ in range(rng.randint(1, 8)):
                data[rng.randrange(len(data))] ^= 1 << rng.randrange(8)
            done.append("flip")
        elif op == "truncate":
            data = data[:rng.randrange(len(data))]
            done.append(f"truncate@{len(data)}")
        elif op == "int":
            width = rng.choice((2, 4, 8))
            if len(data) > width:
                at = rng.randrange(len(data) - width) & ~(width - 1)
                data[at:at + width] = _values(rng, bytes(data), at, width).to_bytes(
                    width, rng.choice(("little", "big")))
            done.append("int")
        else:
            k = rng.randint(1, min(len(data), 512))
            at = rng.randrange(len(data))
            data[at:at] = data[:k] * rng.randint(1, 3)
            done.append("splice")
    return bytes(data), "+".join(done)


# --------------------------------------------------------------------------- readers
def _identify(path: str, data: bytes):
    binary_identity._CACHE.clear()
    return binary_identity.identify(path)


def _digest(path: str, data: bytes):
    binary_identity._DIGESTS.clear()
    return binary_identity.file_digest(path)


READERS: dict[str, Callable[[str, bytes], object]] = {
    "static_analysis.analyze": lambda path, data: static_analysis.analyze(path),
    "static_analysis._pe_profile": lambda path, data: static_analysis._pe_profile(data),
    "hardening.audit": lambda path, data: hardening.audit(path),
    "hardening.elf_search_paths": lambda path, data: hardening.elf_search_paths(data),
    "hardening.elf_arch": lambda path, data: hardening.elf_arch(data),
    "winsurface.load_surface": lambda path, data: winsurface.load_surface(data),
    "winsurface.ioctl_surface": lambda path, data: winsurface.ioctl_surface(data),
    "libs.audit": lambda path, data: libs.audit(path),
    "binary_identity.identify": _identify,
    "binary_identity.signing_identity":
        lambda path, data: binary_identity.signing_identity(path),
    "binary_identity.file_digest": _digest,
    "artifacts.detect_type": lambda path, data: artifacts.detect_type(Path(path)),
    # Read-only here: engine/grounding.py belongs to another change.
    "grounding.parse_image": lambda path, data: grounding.parse_image(data),
    "grounding.macho_kind": lambda path, data: grounding.macho_kind(path),
}


def _check(path: Path, data: bytes, label: str) -> list[str]:
    """Run every reader on `data` (written at `path`); the problems found, by reader."""
    path.write_bytes(data)
    problems = []
    for name, read in READERS.items():
        tracemalloc.start()
        started = time.perf_counter()
        try:
            result = read(str(path), data)
        except Exception as exc:  # noqa: BLE001 - the finding this test exists to report
            problems.append(f"{label}: {name} raised {type(exc).__name__}: {exc}"[:300])
            result = None
        finally:
            elapsed = time.perf_counter() - started
            _now, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
        if elapsed > TIME_BUDGET_S:
            problems.append(f"{label}: {name} took {elapsed:.2f} s")
        if peak > MEMORY_FIXED + MEMORY_PER_INPUT_BYTE * len(data):
            problems.append(f"{label}: {name} allocated {peak // 1024} KB for {len(data)} bytes")
        if name == "static_analysis.analyze" and isinstance(result, dict):
            # A reader that raised inside the pass is a coverage gap: still a defect to report.
            problems += [f"{label}: analyze gap: {g}" for g in result.get("analysis_gaps") or []]
    return problems


# --------------------------------------------------------------------------- the campaign
def test_the_seeds_reach_the_deep_parsers(tmp_path):
    """Each format's seed is read whole, so its mutants exercise the parsers past the magic."""
    assert len(SEEDS) >= 44
    path = tmp_path / "seed"
    path.write_bytes(signed_pe())
    assert binary_identity.signing_identity(str(path)) == {
        "format": "PE", "subject": "Example Signer", "organization": "Example Org",
        "verified": False}
    path.write_bytes(macho_thin())
    assert binary_identity.signing_identity(str(path)) == {
        "format": "Mach-O", "identifier": "com.example.app", "team_id": "TEAMID1234",
        "verified": False}
    assert grounding.macho_kind(str(path)) == "executable"
    path.write_bytes(macho_fat())
    fat = binary_identity.signing_identity(str(path))
    assert fat and fat["identifier"] == "com.example.app" and fat["slice"] in ("arm64", "x86_64")
    assert grounding.macho_kind(str(path)) == "executable"
    for name, data in SEEDS:
        if data[:2] == b"MZ" and not name.startswith("malformed"):
            assert len(fields(data)) > 40, name
        if data[:4] == b"\x7fELF" and not name.startswith("malformed"):
            assert len(fields(data)) > 12, name


def test_the_mutations_are_reproducible():
    one = [mutate(random.Random(BASE_SEED + i), SEEDS[i % len(SEEDS)][1]) for i in range(20)]
    two = [mutate(random.Random(BASE_SEED + i), SEEDS[i % len(SEEDS)][1]) for i in range(20)]
    assert one == two
    assert len({m for m, _how in one}) == 20


def test_every_reader_survives_every_seed(tmp_path, no_full_collections):
    problems = []
    for name, data in SEEDS:
        problems += _check(tmp_path / "case", data, f"seed {name}")
    assert problems == []


@pytest.fixture()
def no_full_collections(monkeypatch):
    """pefile's `close()` runs a full `gc.collect()`; on the heap of a whole test session that
    is most of a case's time. Skipped here: the readers' own work is what is timed."""
    import gc
    monkeypatch.setattr(gc, "collect", lambda *a, **k: 0)


def test_every_reader_survives_the_mutants(tmp_path, no_full_collections):
    """CASES mutants, seed i % len(SEEDS) with random.Random(BASE_SEED + i): any failure names
    the case, so `mutate(random.Random(BASE_SEED + i), seed)` reproduces it."""
    problems = []
    started = time.monotonic()
    for i in range(CASES):
        name, seed = SEEDS[i % len(SEEDS)]
        data, how = mutate(random.Random(BASE_SEED + i), seed)
        problems += _check(tmp_path / "case", data, f"case {BASE_SEED + i} ({name}: {how})")
    assert problems == [], "\n".join(problems[:40])
    if "RETRACE_FUZZ_CASES" not in os.environ:
        assert time.monotonic() - started < 60          # the default run stays a few seconds


# --------------------------------------------------------------------------- regressions
def _old_code_sections(pe, budget: int = winsurface.MAX_SCAN_BYTES):
    """`winsurface.code_sections` before P2-4 (each section split against every earlier range
    in turn), kept here as the reference the faster one must equal."""
    data = pe.__data__
    size = len(data)
    taken: list[tuple[int, int]] = []
    out = []
    total = cut = overlapped = 0
    for sec in pe.sections:
        name = winsurface.one_line(sec.Name.rstrip(b"\x00").decode("utf-8", "replace"))[:16]
        if not (sec.Characteristics & winsurface._SCN_MEM_EXECUTE
                or name in winsurface._CODE_SECTIONS):
            continue
        start = sec.get_PointerToRawData_adj()
        end = min(size, start + sec.SizeOfRawData)
        if start >= end:
            continue
        pieces = [(start, end)]
        for a, b in taken:
            nxt = []
            for x, y in pieces:
                if b <= x or a >= y:
                    nxt.append((x, y))
                    continue
                if x < a:
                    nxt.append((x, a))
                if b < y:
                    nxt.append((b, y))
            pieces = nxt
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
            taken.append((x, y))
            total += y - x
    return out, cut, overlapped


def _driver_with_sections(layout: list[tuple[int, int]], payload: int) -> bytes:
    """The corpus's IOCTL driver with `layout` [(raw offset in blocks, size in blocks)] added as
    executable sections over a `payload`-block region (blocks of 0x200 bytes)."""
    seed = next(f for f in corpus.fixtures() if f.name == "sys_ioctl_method_neither.sys").build()
    lfanew = struct.unpack_from("<I", seed, 0x3C)[0]
    nsec = struct.unpack_from("<H", seed, lfanew + 6)[0]
    table = lfanew + 24 + struct.unpack_from("<H", seed, lfanew + 20)[0]
    total = nsec + len(layout)
    region = (table + 40 * total + 0x1FF) & ~0x1FF
    old_start = min(struct.unpack_from("<I", seed, table + 40 * i + 20)[0] for i in range(nsec))
    tail = region + payload * 0x200
    out = bytearray(seed[:table]) + bytearray(region - table)
    out += bytes((i * 7) & 0xFF for i in range(payload * 0x200))
    out += seed[old_start:]
    for i in range(nsec):
        row = bytearray(seed[table + 40 * i: table + 40 * (i + 1)])
        struct.pack_into("<I", row, 20, struct.unpack_from("<I", row, 20)[0] + tail - old_start)
        out[table + 40 * i: table + 40 * (i + 1)] = row
    for j, (block, blocks) in enumerate(layout):
        struct.pack_into("<8sIIIIIIHHI", out, table + 40 * (nsec + j), b"PAGE", blocks * 0x200,
                         0x100000 + 0x1000 * j, blocks * 0x200, region + 0x200 * block,
                         0, 0, 0, 0, 0x60000020)
    struct.pack_into("<H", out, lfanew + 6, total)
    return bytes(out)


def test_overlapping_code_sections_are_read_in_bounded_time():
    """Found by the campaign: 2,047 executable sections, half of them one block each and half
    spanning them all, took 28 s in the IOCTL scan of a 1 MB driver (cubic in the section
    count). Now well under a second, with the same gap text."""
    import pefile

    half = 1022
    layout = [(2 * j, 1) for j in range(half)] + [(0, 2 * half)] * half
    data = _driver_with_sections(layout, 2 * half)
    started = time.perf_counter()
    surface = winsurface.ioctl_surface(data)
    assert time.perf_counter() - started < 2.0
    assert surface["applicable"]
    overlap = [g for g in surface["coverage_gaps"] if "overlap others" in g]
    # The figure the old code reported for this file, after its 28 s.
    assert overlap == ["IOCTL scan: 1069028352 bytes of code sections overlap others in the "
                       "file and were read once."]
    sections, gaps = winsurface.code_sections(pefile.PE(data=data, fast_load=True))
    # Every byte once: the region, plus the driver's own 0x200-byte code section.
    assert sum(len(b) for _n, b, _rva in sections) == 2 * half * 0x200 + 0x200


@pytest.mark.parametrize("seed", range(40))
def test_the_faster_overlap_removal_equals_the_old_one(seed):
    import pefile

    rng = random.Random(seed)
    payload = 64
    layout = []
    for _ in range(rng.randint(1, 40)):
        start = rng.randrange(payload + 8)
        layout.append((start, rng.randint(1, 24)))
    data = _driver_with_sections(layout, payload)
    pe = pefile.PE(data=data, fast_load=True)
    for budget in (winsurface.MAX_SCAN_BYTES, rng.randint(1, payload * 0x200)):
        new, gaps = winsurface.code_sections(pe, budget)
        old, cut, overlapped = _old_code_sections(pe, budget)
        assert new == old
        expect = []
        if cut:
            expect.append(f"IOCTL scan: {cut} bytes of code past the first {budget} were not "
                          "read, so codes compared there are not listed.")
        if overlapped:
            expect.append(f"IOCTL scan: {overlapped} bytes of code sections overlap others in "
                          "the file and were read once.")
        assert gaps == expect


def _old_entropies(pe, budget: int, sample: int) -> list[float]:
    """The section entropies `_pe_profile` measured before P2-4, as the reference."""
    measured: dict[tuple[int, int], float] = {}
    spent = 0
    out = []
    for s in pe.sections:
        key = (s.get_PointerToRawData_adj(), s.SizeOfRawData)
        if key not in measured:
            raw = s.get_data()
            if spent + len(raw) > budget:
                raw = raw[:sample]
            spent += len(raw)
            measured[key] = round(static_analysis._entropy(raw), 2)
        out.append(measured[key])
    return out


def _pe_with_sections(rng: random.Random, n: int, payload: int) -> bytes:
    seed = next(f for f in corpus.fixtures() if f.name == "pe_hardened_benign.exe").build()
    lfanew = struct.unpack_from("<I", seed, 0x3C)[0]
    table = lfanew + 24 + struct.unpack_from("<H", seed, lfanew + 20)[0]
    first = (table + 40 * n + 0x1FF) & ~0x1FF
    out = bytearray(seed[:table]) + bytearray(first - table)
    out += rng.randbytes(payload)
    struct.pack_into("<H", out, lfanew + 6, n)
    for i in range(n):
        raw = first + rng.choice((0, 1, 0x1FF, 0x200, 0x400, rng.randrange(payload + 0x400)))
        size = rng.choice((0, 1, 0x200, payload, payload * 2, rng.randrange(payload + 1)))
        struct.pack_into("<8sIIIIIIHHI", out, table + 40 * i, b".s%d" % i, size,
                         0x1000 * (i + 1), size, raw, 0, 0, 0, 0, 0x40000040)
    return bytes(out)


@pytest.mark.parametrize("seed", range(30))
def test_section_entropy_is_unchanged_by_the_copy_bound(seed, monkeypatch):
    """Found by the campaign: past the entropy budget each section was still copied whole
    before its sample was cut, so the work was (sections x file size). The entropies must be
    those of the old loop, at the real budget and at a small one."""
    import pefile

    rng = random.Random(seed)
    data = _pe_with_sections(rng, rng.randint(1, 24), rng.choice((0x400, 0x2000, 0x8000)))
    pe = pefile.PE(data=data, fast_load=True)
    for budget, sample in ((static_analysis._ENTROPY_BUDGET, static_analysis._ENTROPY_SAMPLE),
                           (rng.randint(0, 0x8000), rng.randint(1, 0x1000))):
        monkeypatch.setattr(static_analysis, "_ENTROPY_BUDGET", budget)
        monkeypatch.setattr(static_analysis, "_ENTROPY_SAMPLE", sample)
        profile = static_analysis._pe_profile(data)
        assert [s["entropy"] for s in profile["sections"]] == _old_entropies(pe, budget, sample)


def test_sections_past_the_entropy_budget_copy_only_their_sample(monkeypatch):
    import pefile

    copied = []
    real = pefile.SectionStructure.get_data

    def counting(self, *a, **k):
        out = real(self, *a, **k)
        copied.append(len(out))
        return out

    monkeypatch.setattr(pefile.SectionStructure, "get_data", counting)
    monkeypatch.setattr(static_analysis, "_ENTROPY_BUDGET", 0x10000)
    monkeypatch.setattr(static_analysis, "_ENTROPY_SAMPLE", 0x400)
    rng = random.Random(5)
    seed = _pe_with_sections(rng, 1, 0x100000)
    lfanew = struct.unpack_from("<I", seed, 0x3C)[0]
    table = lfanew + 24 + struct.unpack_from("<H", seed, lfanew + 20)[0]
    n = 400
    first = (table + 40 * n + 0x1FF) & ~0x1FF
    data = bytearray(seed[:table]) + bytearray(first - table) + rng.randbytes(0x100000)
    struct.pack_into("<H", data, lfanew + 6, n)
    for i in range(n):                      # every section a distinct 1 MB window of the file
        struct.pack_into("<8sIIIIIIHHI", data, table + 40 * i, b".s%d" % i, 0x100000,
                         0x1000 * (i + 1), 0x100000, first + 0x200 * i, 0, 0, 0, 0, 0x40000040)
    profile = static_analysis._pe_profile(bytes(data))
    assert len(profile["sections"]) == n
    # Before: 400 copies of up to 1 MB each (about 300 MB); now the samples only.
    assert sum(copied) <= n * 0x400 + 0x10000


def test_the_component_scan_does_not_reserve_its_whole_read_limit(tmp_path):
    """Found by the campaign: `read(200 MB)` reserved all of it for a 2 KB file, which an
    address-space cap (the bounded pass's RLIMIT_AS) counts."""
    path = tmp_path / "small.bin"
    path.write_bytes(b"x" * 1000 + b"OpenSSL 1.0.2k " + b"y" * 1000)
    tracemalloc.start()
    try:
        result = libs.audit(str(path))
        _now, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert [c["version"] for c in result["components"]] == ["1.0.2k"]
    assert peak < 4 * 1024 * 1024


@pytest.mark.parametrize("delta", [-1, 0, 1, 5000])
def test_the_component_scan_still_reads_exactly_its_limit(tmp_path, delta):
    limit = 4096
    path = tmp_path / "f.bin"
    body = (b"a" * 4000 + b"zlib version 1.2.11 ")
    data = (body * 3)[:limit + delta]
    path.write_bytes(data)
    result = libs.scan_file(str(path), limit=limit)
    assert result == {**libs.scan(data[:limit]),
                      **({"truncated": True,
                          "notes": [f"only the first {limit // (1024 * 1024)} MB of the file "
                                    "were scanned"] + libs.scan(data[:limit])["notes"]}
                         if delta > 0 else {})}


@pytest.mark.parametrize("pattern", [b"AAAAAA\x00", b"A\x00" * 7 + b"\x01", b"x" * 7000 + b"\x00",
                                     None],
                         ids=["short-ascii-runs", "short-utf16-runs", "one-7000-char-run",
                              "random-bytes"])
def test_the_strings_kept_are_those_of_the_whole_list(pattern):
    """Found by the campaign: every printable run was collected and then cut to 2,000: 292 MB
    for 20 MB of short runs. Now the scan stops at the limit, with the same strings."""
    rng = random.Random(3)
    data = rng.randbytes(200_000) if pattern is None else pattern * (200_000 // len(pattern))
    full = static_analysis._strings(data, min_len=6)
    assert static_analysis._strings(data, min_len=6, limit=2000) == full[:2000]
    big = (pattern or b"AAAAAA\x00") * (4_000_000 // len(pattern or b"AAAAAA\x00"))
    tracemalloc.start()
    try:
        kept = static_analysis._strings(big, min_len=6, limit=static_analysis.MAX_STRINGS)
        _now, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert len(kept) <= static_analysis.MAX_STRINGS
    assert peak < 16 * 1024 * 1024


def test_analyze_asks_for_no_more_strings_than_it_keeps(tmp_path, monkeypatch):
    """The call site, pinned: `analyze` passes the limit, so a file of short runs costs the
    limit and not 15 times its size (reverting the call to `_strings(data, min_len=6)` keeps
    the same 2,000 strings, so only the call and the memory tell)."""
    real, calls = static_analysis._strings, []

    def spy(data, min_len=5, limit=None):
        calls.append((min_len, limit))
        return real(data, min_len=min_len, limit=limit)

    monkeypatch.setattr(static_analysis, "_strings", spy)
    path = tmp_path / "runs.bin"
    path.write_bytes(b"MZ" + b"AAAAAA\x00" * (3_000_000 // 7))
    res = static_analysis.analyze(str(path))
    assert calls == [(6, static_analysis.MAX_STRINGS)]
    assert len(res["strings"]) == static_analysis.MAX_STRINGS
