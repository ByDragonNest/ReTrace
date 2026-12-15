"""Batch 19 fix round: the grounding image map's memory is bounded.

Review finding: an ELF of 200k 16-part `_ZN` names (30 MB) made `_demangle_index` hold 5.8
million strings (about 1.5 GB) per image map, and the image cache kept eight maps. The demangled
index is now cut at MAX_DEMANGLED entries / MAX_DEMANGLED_CHARS characters with
`ImageMap.demangled_complete` False (a name missing from it is unknown, not absent), and the
image cache is bounded by the estimated bytes of its maps, not only by their count.
"""
from __future__ import annotations

import struct

import pytest

from reforge.engine import grounding as g


def _mangled(i: int, parts: int = 16) -> str:
    """`_ZN` + `parts` distinct name parts (the review's generator, 128 characters at most)."""
    out = []
    for p in range(parts):
        s = "".join(chr(97 + int(c, 16)) for c in f"{i:05x}{p:x}") + "x"
        out.append(f"{len(s)}{s}")
    return ("_ZN" + "".join(out) + "Ev")[:128]


def _elf(names) -> bytes:
    """An x86-64 ELF executable with one code section and a complete .symtab of `names`."""
    strtab = bytearray(b"\x00")
    offs = []
    for n in names:
        offs.append(len(strtab))
        strtab += n.encode() + b"\x00"
    shstr = b"\x00.symtab\x00.strtab\x00.shstrtab\x00.text\x00"
    symoff = 0x1000
    syms = bytearray(24)
    for i, off in enumerate(offs):
        syms += struct.pack("<IBBHQQ", off, 0x12, 0, 1, 0x401000 + i, 0)
    stroff = symoff + len(syms)
    shstroff = stroff + len(strtab)
    shoff = (shstroff + len(shstr) + 7) & ~7

    def sh(name, typ, flags, addr, off, size, link, info, align, entsize):
        return struct.pack("<IIQQQQIIQQ", name, typ, flags, addr, off, size, link, info, align,
                           entsize)
    shdrs = sh(0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    shdrs += sh(27, 1, 0x6, 0x401000, 0, 0x1000, 0, 0, 16, 0)
    shdrs += sh(1, 2, 0, 0, symoff, len(syms), 3, 1, 8, 24)
    shdrs += sh(9, 3, 0, 0, stroff, len(strtab), 0, 0, 1, 0)
    shdrs += sh(17, 3, 0, 0, shstroff, len(shstr), 0, 0, 1, 0)
    eh = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
    eh += struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, 0x401000, 0, shoff, 0, 64, 56, 0, 64, 5, 4)
    img = bytearray(eh) + bytearray(symoff - len(eh)) + syms + strtab + shstr
    img += bytearray(shoff - len(img)) + shdrs
    return bytes(img)


def test_a_small_index_is_complete_and_unchanged():
    index, complete = g._demangle_index(["_ZN7Session5closeEv", "?open@File@@QAEXXZ", "plain"])
    assert complete is True
    assert index == {"Session::close", "close", "Session", "File::open", "open", "File"}


def test_the_demangled_index_is_cut_at_its_entry_cap(monkeypatch):
    names = [_mangled(i) for i in range(8000)]          # about 31 suffixes each: 248,000
    index, complete = g._demangle_index(names)
    # At the defaults the character cap (8 MiB) is reached first on names this long.
    assert complete is False and len(index) <= g.MAX_DEMANGLED
    assert sum(len(n) for n in index) <= g.MAX_DEMANGLED_CHARS
    monkeypatch.setattr(g, "MAX_DEMANGLED_CHARS", 1 << 30)
    index, complete = g._demangle_index(names)
    assert complete is False and len(index) == g.MAX_DEMANGLED


def test_the_demangled_index_is_cut_at_its_character_cap(monkeypatch):
    monkeypatch.setattr(g, "MAX_DEMANGLED_CHARS", 10_000)
    index, complete = g._demangle_index([_mangled(i) for i in range(500)])
    assert complete is False and sum(len(n) for n in index) <= 10_000


def test_the_review_poc_image_is_bounded(tmp_path):
    """The review's shape at a twentieth of its size: the map's demangled index stops at the
    cap and the map says so."""
    path = tmp_path / "big.elf"
    path.write_bytes(_elf([_mangled(i) for i in range(10_000)]))
    g.clear_cache()
    try:
        img = g.image_map(str(path))
        assert img is not None and img.symbols_complete is True
        assert img.demangled_complete is False and len(img.demangled) <= g.MAX_DEMANGLED
        assert g._map_cost(img) < 80 * 1024 * 1024
    finally:
        g.clear_cache()


def _function_known(path, location):
    ctx = g.build_context(target_path=str(path))
    return g.check_function_known({"location": location, "evidence_refs": []}, {}, ctx)


def test_a_name_missing_from_a_cut_index_is_unknown_not_absent(tmp_path, monkeypatch):
    names = [_mangled(i) for i in range(20)] + ["_ZN7Session5closeEv"]
    path = tmp_path / "app.elf"
    path.write_bytes(_elf(names))
    g.clear_cache()
    try:
        # Complete: an absent name is absent, a demangled one is found.
        assert _function_known(path, "Session::close")["ok"] is True
        assert _function_known(path, "Ledger::post")["ok"] is False
        # Cut: the absent name may be among the names not indexed.
        monkeypatch.setattr(g, "MAX_DEMANGLED", 40)
        g.clear_cache()
        assert g.image_map(str(path)).demangled_complete is False
        res = _function_known(path, "Ledger::post")
        assert res["ok"] is None
        assert "more mangled names than the demangled index keeps" in res["detail"]
    finally:
        g.clear_cache()


def test_the_image_cache_is_bounded_by_bytes(tmp_path, monkeypatch):
    a, b = tmp_path / "a.elf", tmp_path / "b.elf"
    a.write_bytes(_elf([_mangled(i) for i in range(300)]))
    b.write_bytes(_elf([_mangled(i + 300) for i in range(300)]))
    g.clear_cache()
    try:
        img_a = g.image_map(str(a))
        cost = g._map_cost(img_a)
        monkeypatch.setattr(g, "_IMAGE_CACHE_BYTES", cost + cost // 2)   # room for one
        assert g.image_map(str(b)) is not None
        assert len(g._IMAGE_CACHE) == 1 and set(g._IMAGE_COST) == set(g._IMAGE_CACHE)
        # Evicted, still returned: parsed again.
        assert g.image_map(str(a)) is not None and len(g._IMAGE_CACHE) == 1
        # A map larger than the whole budget is still kept while it is the one in use.
        monkeypatch.setattr(g, "_IMAGE_CACHE_BYTES", 1)
        assert g.image_map(str(b)) is not None and len(g._IMAGE_CACHE) == 1
        g.clear_cache()
        assert g._IMAGE_COST == {}
    finally:
        g.clear_cache()


@pytest.mark.parametrize("field", ["exports", "symbols", "imports", "demangled"])
def test_the_cost_counts_every_name_set(field):
    small = g.ImageMap("PE", 0, 0, ())
    big = g.ImageMap("PE", 0, 0, (), **{field: frozenset(f"n{i}" for i in range(1000))})
    assert g._map_cost(big) - g._map_cost(small) >= 90 * 1000
