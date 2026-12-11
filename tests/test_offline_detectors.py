"""W4-5: offline detectors of the deterministic engine, each proved on a vulnerable/clean pair.

The benchmark (`benchmarks/corpus.py`) scores the fixtures end to end; these tests pin what each
detector reads, where it says it read it, and the status admission gives its result.
"""
from __future__ import annotations

import struct

import pytest

from benchmarks import metrics, synth

pytest.importorskip("pefile")

_CODE = 0x60000020
_TEXT = [synth.Section(".text", b"\x90" * 600, _CODE)]
_CSC = synth.HIGH_ENTROPY_VA | synth.DYNAMIC_BASE | synth.NX_COMPAT | synth.NO_SEH


def _write(tmp_path, data: bytes, name: str = "x.exe"):
    path = tmp_path / name
    path.write_bytes(data)
    return path


def _keys(res) -> set:
    return {metrics.finding_key(f) for f in res.get("findings", [])}


# --------------------------------------------------------------------------- slice 1: .NET
_NATIVE = {"hardening/stack-canary-gs", "hardening/control-flow-guard", "hardening/safeseh"}


def _dotnet(tmp_path, flags, **kw):
    from reforge import hardening
    spec = dict(dll_characteristics=_CSC, imports={"mscoree.dll": ["_CorExeMain"]},
                sections=list(_TEXT), clr=synth.CLRHeader(flags=flags))
    spec.update(kw)
    return hardening.audit(str(_write(tmp_path, synth.build_pe(synth.PESpec(**spec)))))


def test_an_il_only_assembly_is_not_audited_for_native_code_mitigations(tmp_path):
    res = _dotnet(tmp_path, synth.COMIMAGE_FLAGS_ILONLY)
    assert not _keys(res) & _NATIVE
    assert _keys(res) == {"hardening/authenticode-signature"}
    assert res["profile"]["managed"] == "IL-only .NET assembly"
    names = {m["name"] for m in res["not_applicable"]}
    assert names == {"Stack canary (/GS)", "Control Flow Guard"}
    # The reason names the header it was read from, and the table says n/a, not absent.
    assert all("Flags=0x00000001 at file offset 0x" in m["reason"] for m in res["not_applicable"])
    assert "| Stack canary (/GS) | n/a |" in res["text"]
    # A not-applicable mitigation is never a row that reads as absent (`present` falsy).
    assert {m["name"] for m in res["mitigations"]}.isdisjoint(names)


def test_an_il_only_pe32_keeps_dep_aslr_and_the_signature(tmp_path):
    res = _dotnet(tmp_path, synth.COMIMAGE_FLAGS_ILONLY, machine=synth.MACHINE_I386,
                  dll_characteristics=synth.NO_SEH)
    assert _keys(res) == {"hardening/dep-nx", "hardening/aslr-dynamicbase",
                          "hardening/authenticode-signature"}
    assert {m["name"] for m in res["not_applicable"]} == {
        "Stack canary (/GS)", "Control Flow Guard", "SafeSEH"}


def test_a_mixed_mode_assembly_is_audited_like_native_code(tmp_path):
    res = _dotnet(tmp_path, 0)
    assert {"hardening/stack-canary-gs", "hardening/control-flow-guard"} <= _keys(res)
    assert res["profile"]["managed"] == "mixed-mode .NET assembly"
    assert "not_applicable" not in res


def test_a_com_descriptor_that_is_not_a_cor20_header_silences_nothing(tmp_path):
    """Only a whole header whose `cb` is 72 is believed: a stray directory entry pointing at
    bytes with bit 0 set must not hide the native-code findings."""
    from reforge import hardening
    data = bytearray(synth.build_pe(synth.PESpec(
        dll_characteristics=_CSC, imports={"mscoree.dll": ["_CorExeMain"]},
        sections=list(_TEXT), clr=synth.CLRHeader())))
    import pefile
    pe = pefile.PE(data=bytes(data), fast_load=True)
    off = pe.get_offset_from_rva(pe.OPTIONAL_HEADER.DATA_DIRECTORY[14].VirtualAddress)
    struct.pack_into("<I", data, off, 0x48 + 4)         # cb != sizeof(IMAGE_COR20_HEADER)
    res = hardening.audit(str(_write(tmp_path, bytes(data))))
    assert {"hardening/stack-canary-gs", "hardening/control-flow-guard"} <= _keys(res)
    assert "managed" not in res["profile"]
