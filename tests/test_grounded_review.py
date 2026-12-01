"""W2-9: the grounded review checks a finding's facts against the binary (engine/grounding.py).

One passing and one failing case per check, with the exact detail string; the cases where the
engine does not know (no target, truncated record, runtime resolution, managed code) are
unverifiable, never failed; the review is advice under LLM authority and a cap only for a
location that is not in the target under deterministic authority; the located call sites of
W2-4 are used; the +0.10 "no validation seen" needs an explicit review; and every parser of
target-derived bytes or text is linear (CPU-time pattern of tests/test_redaction_profiles.py).
"""
from __future__ import annotations

import json
import struct
import time
from pathlib import Path

import pytest

from benchmarks import synth
from reforge import evidence, severity
from reforge import source_to_sink as s2s
from reforge.engine import adapter, grounding as g, intake, status as st

BASE = 0x140000000
_CODE, _RDATA = 0x60000020, 0x40000040
IMPORTS = {"kernel32.dll": ["CreateFileW", "ReadFile", "CreateProcessW"],
           "msvcrt.dll": ["memcpy", "malloc", "sprintf"], "ws2_32.dll": ["recv"]}


def _pe_bytes(imports=None, dll=synth.FULLY_HARDENED) -> bytes:
    """.text at 0x140001000 (0x600 bytes, code), .rdata at 0x140002000 (64 bytes), .idata."""
    return synth.build_pe(synth.PESpec(
        dll_characteristics=dll, imports=IMPORTS if imports is None else imports,
        sections=[synth.Section(".text", b"\x90" * 0x600, _CODE),
                  synth.Section(".rdata", b"key\x00" * 16, _RDATA)]))


@pytest.fixture()
def pe(tmp_path):
    path = tmp_path / "target.exe"
    path.write_bytes(_pe_bytes())
    return path


def _ctx(path, **kw):
    return g.build_context(target_path=str(path), **kw)


def _rec(eid, source, tool, raw, *, location=None, summary="", produced_by="host"):
    rec = evidence.make(source, summary or f"{tool}: output", raw, tool_name=tool,
                        location=location or {}, produced_by=produced_by)
    return eid, {"id": eid, **rec}


def _known(*recs):
    return dict(recs)


XREF_MEMCPY = _rec("E-0001", "ghidra", "ghidra__get_function_xrefs",
                   "From 140001040 in FUN_140001000 [UNCONDITIONAL_CALL]\n"
                   "From 1400010a0 in FUN_140001080 [UNCONDITIONAL_CALL]\n"
                   "From 140001500 in memcpy [UNCONDITIONAL_JUMP]",
                   location={"function": "memcpy"},
                   summary="ghidra__get_function_xrefs: 2 call site(s) of memcpy")
DECOMP = _rec("E-0002", "ghidra", "ghidra__decompile_function",
              "void parse_header(char *param_1)\n{\n  memcpy(local_108,param_1,n);\n}",
              location={"function": "FUN_140001000"})


def _f(**kw):
    base = {"title": "Stack overflow", "severity": "HIGH", "status": "HYPOTHESIS",
            "cwe": "CWE-121", "evidence_refs": ["E-0001"]}
    base.update(kw)
    return base


def _check(name, finding, known, ctx):
    return next(c for c in g.review(finding, known, ctx) if c["check"] == name)


# --------------------------------------------------------------------------- image map
def test_the_pe_image_map_is_read_from_the_headers(pe):
    img = g.image_map(str(pe))
    assert img.fmt == "PE" and img.base == BASE and img.relocatable
    names = {r.name: r for r in img.regions}
    assert (names[".text"].start, names[".text"].end, names[".text"].executable) == \
        (BASE + 0x1000, BASE + 0x1600, True)
    assert names[".rdata"].executable is False
    assert {"memcpy", "recv", "CreateProcessW"} <= img.imports


def _elf(*, e_type=2, load_vaddr=0x400000, text_addr=0x401000,
         func_name=b"parse_header") -> bytes:
    """An ELF64 with a LOAD segment, a .text section, and a symtab: parse_header (FUNC, defined)
    and memcpy (undefined: an import)."""
    shstr = b"\x00.text\x00.symtab\x00.strtab\x00.shstrtab\x00"
    strtab = b"\x00" + func_name + b"\x00memcpy\x00"

    def sym(name, info, shndx, value, size):
        return struct.pack("<IBBHQQ", name, info, 0, shndx, value, size)

    symtab = (sym(0, 0, 0, 0, 0) + sym(1, 0x12, 1, text_addr, 0x40)
              + sym(strtab.index(b"\x00memcpy") + 1, 0x12, 0, 0, 0))
    text = b"\x90" * 0x100
    off_text, off_sym = 0x200, 0x300
    off_str = off_sym + len(symtab)
    off_shs = off_str + len(strtab)
    shoff = (off_shs + len(shstr) + 7) // 8 * 8

    def sh(name, typ, flags, addr, off, size, link=0, info=0, align=1, ent=0):
        return struct.pack("<IIQQQQIIQQ", name, typ, flags, addr, off, size, link, info, align, ent)

    shdrs = (sh(0, 0, 0, 0, 0, 0)
             + sh(shstr.index(b".text"), 1, 0x6, text_addr, off_text, len(text))
             + sh(shstr.index(b".symtab"), 2, 0, 0, off_sym, len(symtab), 3, 1, 8, 24)
             + sh(shstr.index(b".strtab"), 3, 0, 0, off_str, len(strtab))
             + sh(shstr.index(b".shstrtab"), 3, 0, 0, off_shs, len(shstr)))
    ehdr = struct.pack("<4sBBBBB7sHHIQQQIHHHHHH", b"\x7fELF", 2, 1, 1, 0, 0, b"\x00" * 7,
                       e_type, 0x3E, 1, text_addr, 64, shoff, 0, 64, 56, 1, 64, 5, 4)
    phdr = struct.pack("<IIQQQQQQ", 1, 5, 0, load_vaddr, load_vaddr, 0x2000, 0x2000, 0x1000)
    buf = bytearray(shoff + len(shdrs))
    buf[0:64] = ehdr
    buf[64:64 + 56] = phdr
    buf[off_text:off_text + len(text)] = text
    buf[off_sym:off_sym + len(symtab)] = symtab
    buf[off_str:off_str + len(strtab)] = strtab
    buf[off_shs:off_shs + len(shstr)] = shstr
    buf[shoff:] = shdrs
    return bytes(buf)


def test_the_elf_image_map_reads_sections_symbols_and_imports():
    img = g.parse_image(_elf())
    assert img.fmt == "ELF" and not img.relocatable
    assert "parse_header" in img.symbols and "memcpy" in img.imports
    text = next(r for r in img.regions if r.name == ".text")
    assert (text.start, text.end, text.executable) == (0x401000, 0x401100, True)


def test_an_unparseable_target_is_unknown_not_an_error(tmp_path):
    for data in (b"", b"MZ" + bytes(range(256)), b"\x7fELF\x02\x01" + b"\xff" * 40, b"text"):
        p = tmp_path / "x.bin"
        p.write_bytes(data)
        assert g.image_map(str(p)) is None
    assert g.image_map(str(tmp_path / "missing.exe")) is None


# --------------------------------------------------------------------------- 1. address_in_image
def test_address_in_image_passes_with_section_and_rva(pe):
    c = _check(g.ADDRESS_IN_IMAGE, _f(location="FUN_140001000 @ 0x140001040"),
               _known(XREF_MEMCPY), _ctx(pe))
    assert c == {"check": "address_in_image", "ok": True,
                 "detail": "0x140001040 in .text (RVA 0x1040, executable)"}


def test_address_in_image_fails_outside_every_section(pe):
    c = _check(g.ADDRESS_IN_IMAGE, _f(location="0xdeadbeef"), _known(XREF_MEMCPY), _ctx(pe))
    assert c["ok"] is False
    assert c["detail"] == ("0xdeadbeef (address) is outside every section "
                           "(image 0x140000000-0x140003118, file size 0xc00)")


def test_a_call_site_must_be_code_data_need_not(pe):
    ctx = _ctx(pe)
    c = _check(g.ADDRESS_IN_IMAGE, _f(location="FUN_140001000 @ 0x140002010"), {}, ctx)
    assert c["ok"] is False
    assert c["detail"] == ("call site 0x140002010 is in .rdata (RVA 0x2010, not executable), "
                           "not in code")
    data = _check(g.ADDRESS_IN_IMAGE, _f(location="key at 0x140002010", cwe="CWE-798"), {}, ctx)
    assert data["ok"] is True and ".rdata" in data["detail"]


def test_rva_offset_and_name_plus_offset_are_read_as_written(pe):
    ctx = _ctx(pe)
    assert _check(g.ADDRESS_IN_IMAGE, _f(location="rva 0x1040"), {}, ctx)["detail"] == \
        "0x1040 in .text (RVA 0x1040, executable; RVA)"
    off = _check(g.ADDRESS_IN_IMAGE, _f(location="file offset 0x240"), {}, ctx)
    assert off["ok"] is True and "file offset" in off["detail"]
    # `name+0x40` is an offset into the function, not an address.
    assert _check(g.ADDRESS_IN_IMAGE, _f(location="parse_header+0x40"), {}, ctx)["ok"] is None


def test_address_in_image_is_unverifiable_without_the_target():
    c = _check(g.ADDRESS_IN_IMAGE, _f(location="0xdeadbeef"), {}, g.Context())
    assert c == {"check": "address_in_image", "ok": None,
                 "detail": "unverifiable: the target image is not available to the engine"}


MODULES = _rec("E-0004", "x64dbg", "x64dbg__GetModuleList", json.dumps({
    "count": 2, "modules": [
        {"name": "ntdll.dll", "base": "0x7ffd00000000", "size": "0x1f0000"},
        {"name": "target.exe", "base": "0x7ff6a0000000", "size": "0x4000",
         "path": "C:\\lab\\target.exe"}]}, indent=2))
BREAK = _rec("E-0005", "x64dbg", "x64dbg__BreakAndInspect", json.dumps(
    {"hit": True, "stopped_at": "0x7ff6a0001040", "arguments": [{"index": 1}]}, indent=2))


def test_a_runtime_address_is_rebased_with_the_cited_module_list(pe):
    c = _check(g.ADDRESS_IN_IMAGE, _f(location="call 0x7ff6a0001040",
                                      evidence_refs=["E-0004", "E-0005"]),
               _known(MODULES, BREAK), _ctx(pe))
    assert c["ok"] is True
    assert c["detail"] == ("0x7ff6a0001040 in .text (RVA 0x1040, executable; rebased from the "
                           "runtime base 0x7ff6a0000000 (E-0004))")


def test_a_runtime_address_without_a_module_list_is_unverifiable_on_an_aslr_image(pe):
    c = _check(g.ADDRESS_IN_IMAGE, _f(location="0x7ff6a0001040", evidence_refs=["E-0005"]),
               _known(BREAK), _ctx(pe))
    assert c["ok"] is None and "may be a runtime (ASLR) address" in c["detail"]


def test_an_elf_pie_address_at_ghidras_default_base_maps_back(tmp_path):
    p = tmp_path / "pie"
    p.write_bytes(_elf(e_type=3, load_vaddr=0, text_addr=0x1000))
    c = _check(g.ADDRESS_IN_IMAGE, _f(location="0x101010"), {}, _ctx(p))
    assert c == {"check": "address_in_image", "ok": True,
                 "detail": "0x101010 in .text (RVA 0x1010, executable; Ghidra's default PIE "
                           "base 0x100000)"}


# --------------------------------------------------------------------------- 2. function_known
def test_function_known_decodes_fun_addresses(pe):
    ctx = _ctx(pe)
    ok = _check(g.FUNCTION_KNOWN, _f(location="FUN_140001000"), {}, ctx)
    assert ok == {"check": "function_known", "ok": True,
                  "detail": "FUN_140001000 is in .text (RVA 0x1000, executable)"}
    data = _check(g.FUNCTION_KNOWN, _f(location="FUN_140002000"), {}, ctx)
    assert data == {"check": "function_known", "ok": False,
                    "detail": "FUN_140002000 decodes to 0x140002000 in .rdata (RVA 0x2000, not "
                              "executable), not code"}
    out = _check(g.FUNCTION_KNOWN, _f(location="sub_99999999"), {}, ctx)
    assert out["ok"] is False and out["detail"].startswith(
        "sub_99999999 decodes to 0x99999999, outside every section")


def test_a_named_function_must_be_somewhere_the_engine_can_see(pe):
    ctx = _ctx(pe)
    known = _known(XREF_MEMCPY, DECOMP)
    seen = _check(g.FUNCTION_KNOWN, _f(location="parse_header+0x20",
                                       evidence_refs=["E-0002"]), known, ctx)
    assert seen == {"check": "function_known", "ok": True,
                    "detail": "parse_header appears in E-0002"}
    made_up = _check(g.FUNCTION_KNOWN, _f(location="Session::close",
                                          evidence_refs=["E-0002"]), known, ctx)
    assert made_up == {"check": "function_known", "ok": False,
                       "detail": "Session::close is not in the exports, the symbols, the "
                                 "imports, the located call sites or any cited tool record"}


def test_a_model_label_next_to_a_grounded_address_is_not_a_failure(pe):
    c = _check(g.FUNCTION_KNOWN, _f(location="handle_packet() at FUN_140001000"), {}, _ctx(pe))
    assert c["ok"] is True and "label handle_packet is not a symbol" in c["detail"]


def test_data_labels_and_managed_code_are_not_function_claims(pe, tmp_path):
    ctx = _ctx(pe)
    # A name before "@" may label data; a Ghidra data label plus an offset is data.
    for loc in ("g_key @ 0x140002010", "DAT_140002000+0x10"):
        checks = {c["check"]: c for c in g.review(_f(location=loc, cwe="CWE-798"), {}, ctx)}
        assert checks[g.FUNCTION_KNOWN]["ok"] is None, loc
        assert checks[g.ADDRESS_IN_IMAGE]["ok"] in (True, None), loc
    net = tmp_path / "managed.exe"
    net.write_bytes(_pe_bytes({"mscoree.dll": ["_CorExeMain"]}))
    for loc in ("Auth.Login::Check (token 0x06000012)", "0x06000012"):
        checks = {c["check"]: c for c in g.review(_f(location=loc), {}, _ctx(net))}
        assert checks[g.FUNCTION_KNOWN]["ok"] is None and checks[g.ADDRESS_IN_IMAGE]["ok"] is None


def test_elf_symbols_and_imports_name_functions(tmp_path):
    p = tmp_path / "elf"
    p.write_bytes(_elf())
    ctx = _ctx(p)
    assert _check(g.FUNCTION_KNOWN, _f(location="parse_header()"), {}, ctx)["detail"] == \
        "parse_header is a symbol of the target"
    assert _check(g.FUNCTION_KNOWN, _f(location="memcpy()"), {}, ctx)["detail"] == \
        "memcpy is imported"


def test_a_cpp_name_matches_its_mangled_symbol(tmp_path):
    p = tmp_path / "cpp"
    p.write_bytes(_elf(func_name=b"_ZN7Session5closeEv"))
    c = _check(g.FUNCTION_KNOWN, _f(location="Session::close"), {}, _ctx(p))
    assert c == {"check": "function_known", "ok": True,
                 "detail": "Session::close is a symbol of the target (_ZN7Session5closeEv)"}
    assert _check(g.FUNCTION_KNOWN, _f(location="Session::open"), {}, _ctx(p))["ok"] is False


def test_a_named_function_is_unverifiable_without_target_or_imports():
    c = _check(g.FUNCTION_KNOWN, _f(location="Session::close"), {}, g.Context())
    assert c["ok"] is None


# --------------------------------------------------------------------------- 3. callsite_located
def test_callsite_located_matches_the_xref_answer(pe):
    c = _check(g.CALLSITE_LOCATED, _f(title="Overflow via memcpy",
                                      location="FUN_140001000 @ 0x140001040"),
               _known(XREF_MEMCPY), _ctx(pe))
    assert c == {"check": "callsite_located", "ok": True,
                 "detail": "0x140001040 in FUN_140001000 is a located call site of memcpy "
                           "(E-0001)"}


def test_callsite_located_fails_on_a_site_the_complete_answer_does_not_list(pe):
    c = _check(g.CALLSITE_LOCATED, _f(title="Overflow via memcpy",
                                      location="FUN_140001180 @ 0x140001190"),
               _known(XREF_MEMCPY), _ctx(pe))
    assert c == {"check": "callsite_located", "ok": False,
                 "detail": "the finding places memcpy at 0x140001190, FUN_140001180, but the "
                           "xref answer (E-0001) lists 0x140001040 in FUN_140001000, "
                           "0x1400010a0 in FUN_140001080"}


def test_an_incomplete_or_foreign_xref_answer_does_not_fail(pe):
    with_data = _rec("E-0001", "ghidra", "ghidra__get_function_xrefs",
                     "From 140001040 in FUN_140001000 [UNCONDITIONAL_CALL]\n"
                     "From 140002000 in FUN_140001000 [DATA]", location={"function": "memcpy"})
    f = _f(title="Overflow via memcpy", location="FUN_140001180 @ 0x140001190")
    c = _check(g.CALLSITE_LOCATED, f, _known(with_data), _ctx(pe))
    assert c["ok"] is None and "1 non-call reference(s)" in c["detail"]
    # A bridge-posted xref is not a located call site: ReTrace did not observe it.
    bridge = _rec("E-0001", "ghidra", "ghidra__get_function_xrefs", XREF_MEMCPY[1]["raw_excerpt"],
                  location={"function": "memcpy"}, produced_by="bridge")
    assert _check(g.CALLSITE_LOCATED, f, _known(bridge), _ctx(pe))["ok"] is None
    # No answer for the sink at all: nothing to compare with.
    assert _check(g.CALLSITE_LOCATED, _f(title="strcpy overflow", location="0x140001190"),
                  _known(XREF_MEMCPY), _ctx(pe))["ok"] is None


# --------------------------------------------------------------------------- 4. tool output
def test_evidence_is_tool_output():
    host = _rec("E-0001", "ghidra", "ghidra__decompile_function", "void f(void) {}")
    bridge = _rec("E-0002", "ghidra", "ghidra__decompile_function", "void f(void) {}",
                  produced_by="bridge")
    note = ("E-0003", {"id": "E-0003", "source": "llm", "summary": "model note",
                       "raw_excerpt": "I think so", "produced_by": "host"})
    known = _known(host, bridge, note)
    ok = _check(g.EVIDENCE_IS_TOOL_OUTPUT, _f(status="CONFIRMED_STATIC"), known, g.Context())
    assert ok == {"check": "evidence_is_tool_output", "ok": True,
                  "detail": "host tool record(s): E-0001 (ghidra)"}
    only_bridge = _check(g.EVIDENCE_IS_TOOL_OUTPUT, _f(status="CONFIRMED_STATIC",
                                                       evidence_refs=["E-0002"]), known, g.Context())
    assert only_bridge["ok"] is None and "bridge-posted" in only_bridge["detail"]
    only_note = _check(g.EVIDENCE_IS_TOOL_OUTPUT, _f(status="CONFIRMED_STATIC",
                                                     evidence_refs=["E-0003"]), known, g.Context())
    assert only_note == {"check": "evidence_is_tool_output", "ok": False,
                         "detail": "a confirmed finding whose cited records are not tool output: "
                                   "E-0003 (llm)"}
    hypothesis = _check(g.EVIDENCE_IS_TOOL_OUTPUT, _f(evidence_refs=["E-0003"]), known,
                        g.Context())
    assert hypothesis["ok"] is None


# --------------------------------------------------------------------------- 5. relevance
def test_evidence_relevant_by_address_in_ghidra_format(pe):
    c = _check(g.EVIDENCE_RELEVANT, _f(location="0x1400010a0"), _known(XREF_MEMCPY), _ctx(pe))
    assert c == {"check": "evidence_relevant", "ok": True, "detail": "E-0001 mentions 1400010a0"}


def test_evidence_relevant_fails_when_the_cited_record_is_about_something_else(pe):
    """The ADR 0007 gap: any host record satisfies rule 2, including one the model never read."""
    sprintf = _rec("E-0003", "ghidra", "ghidra__get_function_xrefs",
                   "From 140001120 in FUN_140001100 [UNCONDITIONAL_CALL]",
                   location={"function": "sprintf"},
                   summary="ghidra__get_function_xrefs: 1 call site(s) of sprintf")
    c = _check(g.EVIDENCE_RELEVANT, _f(title="Heap overflow via strcpy", location="0x1400011f0",
                                       status="CONFIRMED_STATIC", evidence_refs=["E-0003"]),
               _known(sprintf), _ctx(pe))
    assert c == {"check": "evidence_relevant", "ok": False,
                 "detail": "no cited tool record mentions 0x1400011f0, strcpy: E-0003 "
                           "(ghidra__get_function_xrefs: 1 call site(s) of sprintf)"}


def test_runtime_and_decompiled_records_are_not_failed_by_address(pe):
    ctx = _ctx(pe)
    # A breakpoint at a function's entry supports a bug deeper in it.
    rt = _check(g.EVIDENCE_RELEVANT, _f(location="0x140001400", evidence_refs=["E-0005"]),
                _known(BREAK), ctx)
    assert rt["ok"] is None
    # Decompiled C prints no addresses; the decompiled function's entry covers the address.
    cover = _check(g.EVIDENCE_RELEVANT, _f(location="0x140001030", evidence_refs=["E-0002"]),
                   _known(DECOMP), ctx)
    assert cover["ok"] is True and "decompiles FUN_140001000" in cover["detail"]


def test_a_truncated_record_is_read_whole_through_the_context(pe):
    long_raw = "x\n" * 2000 + "From 140001234 in FUN_140001200 [UNCONDITIONAL_CALL]"
    eid, rec = _rec("E-0009", "ghidra", "ghidra__get_function_xrefs", long_raw,
                    location={"function": "memcpy"})
    assert rec["truncated"] is True
    f = _f(location="0x140001234", evidence_refs=["E-0009"])
    blind = _check(g.EVIDENCE_RELEVANT, f, {eid: rec}, _ctx(pe))
    assert blind["ok"] is None and "truncated" in blind["detail"]
    reads = []
    ctx = _ctx(pe, read_raw=lambda r: reads.append(r["id"]) or long_raw)
    assert _check(g.EVIDENCE_RELEVANT, f, {eid: rec}, ctx)["ok"] is True
    g.review(f, {eid: rec}, ctx)
    assert reads == ["E-0009"]           # memoised per context


# --------------------------------------------------------------------------- 6. CVSS
HIGH_LOCAL = "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"     # 7.8
MED_NET = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"        # 5.3
CRIT_NET = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"       # 9.8


def test_cvss_consistent_passes_and_names_the_band(pe):
    c = _check(g.CVSS_CONSISTENT, _f(llm_cvss_vector=HIGH_LOCAL), {}, _ctx(pe))
    assert c == {"check": "cvss_consistent", "ok": True,
                 "detail": f"{HIGH_LOCAL} scores 7.8 (HIGH), as declared"}


def test_cvss_consistent_fails_on_another_band(pe):
    c = _check(g.CVSS_CONSISTENT, _f(llm_cvss_vector=MED_NET), {}, _ctx(pe))
    assert c == {"check": "cvss_consistent", "ok": False,
                 "detail": f"declared HIGH, but {MED_NET} scores 5.3 (MEDIUM)"}


def test_cvss_zero_is_info_and_an_invalid_vector_fails(pe):
    zero = "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"
    assert _check(g.CVSS_CONSISTENT, _f(severity="INFO", stated_cvss_vector=zero), {},
                  _ctx(pe))["ok"] is True
    bad = _check(g.CVSS_CONSISTENT, _f(llm_cvss_vector="CVSS:3.1/AV:N (estimated)"), {}, _ctx(pe))
    assert bad["ok"] is False and bad["detail"].startswith("the stated vector is not CVSS 3.1")
    assert _check(g.CVSS_CONSISTENT, _f(), {}, _ctx(pe))["ok"] is None


def test_av_network_needs_a_network_input(tmp_path, pe):
    with_recv = _check(g.CVSS_CONSISTENT, _f(severity="CRITICAL", llm_cvss_vector=CRIT_NET), {},
                       _ctx(pe))
    assert with_recv["ok"] is True and "AV:N: network source recv" in with_recv["detail"]
    local = tmp_path / "local.exe"
    local.write_bytes(_pe_bytes({"kernel32.dll": ["CreateFileW", "ReadFile"]}))
    c = _check(g.CVSS_CONSISTENT, _f(severity="CRITICAL", llm_cvss_vector=CRIT_NET), {},
               _ctx(local))
    assert c == {"check": "cvss_consistent", "ok": False,
                 "detail": f"{CRIT_NET} claims AV:N, but the binary imports no network input "
                           "(recv, WSARecv, InternetReadFile, WinHttpReadData, accept, ...) and "
                           "no cited record is a network capture"}


def test_av_network_is_unverifiable_with_runtime_resolution_or_managed_code(tmp_path):
    for name, imports in (("dyn.exe", {"kernel32.dll": ["GetProcAddress", "LoadLibraryW"]}),
                          ("net.exe", {"mscoree.dll": ["_CorExeMain"]})):
        p = tmp_path / name
        p.write_bytes(_pe_bytes(imports))
        c = _check(g.CVSS_CONSISTENT, _f(severity="CRITICAL", llm_cvss_vector=CRIT_NET), {},
                   _ctx(p))
        assert c["ok"] is None, (name, c)


# --------------------------------------------------------------------------- 7. CWE to sink
def test_cwe_matches_a_named_sink(pe):
    c = _check(g.CWE_MATCHES_SINK, _f(title="Format string in sprintf", cwe="CWE-134"), {},
               _ctx(pe))
    assert c == {"check": "cwe_matches_sink", "ok": True,
                 "detail": "CWE-134 fits sprintf named by the finding"}


def test_cwe_contradicted_by_the_sink_at_the_location(pe):
    c = _check(g.CWE_MATCHES_SINK, _f(title="Format string bug", cwe="CWE-134",
                                      location="strcpy call @ 0x140001040"), {}, _ctx(pe))
    assert c == {"check": "cwe_matches_sink", "ok": False,
                 "detail": "CWE-134 needs a format-string sink; the location names strcpy "
                           "(mem_copy)"}


def test_cwe_78_without_any_exec_api(tmp_path):
    p = tmp_path / "noexec.exe"
    p.write_bytes(_pe_bytes({"kernel32.dll": ["CreateFileW", "ReadFile"]}))
    c = _check(g.CWE_MATCHES_SINK, _f(title="OS command injection", cwe="CWE-78"), {}, _ctx(p))
    assert c == {"check": "cwe_matches_sink", "ok": False,
                 "detail": "CWE-78 needs a command-execution sink; the finding names none and "
                           "the binary imports none (2 imports)"}


def test_memory_corruption_absent_sink_is_unverifiable_inline_code_exists(tmp_path):
    p = tmp_path / "loop.exe"
    p.write_bytes(_pe_bytes({"kernel32.dll": ["CreateFileW", "ReadFile"]}))
    c = _check(g.CWE_MATCHES_SINK, _f(title="Overflow in a copy loop", cwe="CWE-787"), {}, _ctx(p))
    assert c["ok"] is None


def test_cwe_134_absence_depends_on_how_the_crt_is_linked(tmp_path):
    dyn = tmp_path / "dyncrt.exe"
    dyn.write_bytes(_pe_bytes({"msvcrt.dll": ["malloc", "free", "memcpy"]}))
    assert _check(g.CWE_MATCHES_SINK, _f(title="Format string", cwe="CWE-134"), {},
                  _ctx(dyn))["ok"] is False
    static = tmp_path / "staticcrt.exe"
    static.write_bytes(_pe_bytes({"kernel32.dll": ["CreateFileW"]}))
    assert _check(g.CWE_MATCHES_SINK, _f(title="Format string", cwe="CWE-134"), {},
                  _ctx(static))["ok"] is None


# --------------------------------------------------------------------------- the adapter hook
def _review(finding, known, ctx, *, llm):
    f = dict(finding)
    if llm:
        f["status_authority"] = "llm"
    return adapter.review(f, provenance=intake.provenance(f.get("evidence_refs") or [], known),
                          known=known, grounding=ctx)


def test_under_llm_authority_the_review_is_advice_only(pe):
    known = _known(XREF_MEMCPY, MODULES, BREAK)
    # The module list is cited, so the engine knows the runtime base: 0xdeadbeef is neither a
    # preferred-base nor a rebased address. (Without it, a runtime address is unverifiable.)
    bad = _f(location="0xdeadbeef", status="CONFIRMED_DYNAMIC", evidence="observed at runtime",
             evidence_refs=["E-0004", "E-0005"])
    out = _review(bad, known, _ctx(pe), llm=True)
    dr = out["deterministic_review"]
    assert out["status"] == "CONFIRMED_DYNAMIC"                 # the model's verdict stands
    assert dr["agrees"] is False
    assert dr["reasons"][0].startswith("grounding address_in_image failed: 0xdeadbeef")
    assert [c["check"] for c in dr["grounding"]] == list(g.CHECKS)


def test_under_deterministic_authority_a_bad_location_caps_at_hypothesis(pe):
    known = _known(XREF_MEMCPY, MODULES, BREAK)
    bad = _f(location="0xdeadbeef", status="CONFIRMED_DYNAMIC", title="Crash",
             evidence="observed at runtime", evidence_refs=["E-0004", "E-0005"])
    good = dict(bad, location="0x7ff6a0001040")
    capped = _review(bad, known, _ctx(pe), llm=False)
    assert capped["status"] == st.HYPOTHESIS
    assert "grounding address_in_image failed" in capped["status_capped_note"]
    assert _review(good, known, _ctx(pe), llm=False)["status"] == st.CONFIRMED_DYNAMIC
    # A CVSS or CWE disagreement is advice in both modes: no cap.
    cvss_only = dict(good, llm_cvss_vector=MED_NET, stated_cvss_vector=MED_NET)
    out = _review(cvss_only, known, _ctx(pe), llm=False)
    assert out["status"] == st.CONFIRMED_DYNAMIC
    assert out["deterministic_review"]["reasons"][0].startswith("grounding cvss_consistent failed")


def test_engine_authored_findings_are_not_grounded(pe):
    out = adapter.review(_f(location="0xdeadbeef"), provenance=None, known={}, grounding=_ctx(pe))
    assert "grounding" not in out["deterministic_review"]


def test_a_candidate_cannot_plant_its_own_grounding(pe):
    planted = _f(location="0xdeadbeef", deterministic_review={
        "agrees": True, "grounding": [{"check": "address_in_image", "ok": True}]})
    admitted, rejected = intake.admit(planted, origin="llm", known_evidence=[XREF_MEMCPY[1]],
                                      grounding=_ctx(pe))
    checks = admitted["deterministic_review"]["grounding"]
    assert next(c for c in checks if c["check"] == "address_in_image")["ok"] is False
    assert any("deterministic_review" in r for r in rejected)


def test_a_session_stores_the_review_and_the_report_and_validator_show_it(pe, monkeypatch):
    from reforge import config, finding_validator, report_pt
    from reforge.session import Session

    monkeypatch.setattr(config, "FINDING_AUTHORITY", "llm")
    s = Session("grounded1", "grounded")
    s.target_path = str(pe)
    eid = s.add_evidence(evidence.make("ghidra", "memcpy xrefs", XREF_MEMCPY[1]["raw_excerpt"],
                                       tool_name="ghidra__get_function_xrefs",
                                       location={"function": "memcpy"}))
    s.add_finding({"title": "Overflow via memcpy", "severity": "HIGH", "status": "HYPOTHESIS",
                   "cwe": "CWE-121", "location": "sub_99999999", "evidence_refs": [eid]},
                  origin="llm")
    dr = s.findings[0]["deterministic_review"]
    assert dr["agrees"] is False and s.findings[0]["status"] == st.HYPOTHESIS
    assert any(c["check"] == "function_known" and c["ok"] is False for c in dr["grounding"])
    view = report_pt._engine_view(s)[0]
    line = report_pt._engine_review_line(view)
    assert "Checked against the binary, 2 stated fact(s) do not hold" in line
    assert "function_known: sub_99999999 decodes to 0x99999999" in line
    assert report_pt._engine_cell(view) == "**disagrees**: 2 fact check(s) failed"
    res = finding_validator.validate_session(s)["results"][0]
    assert res["engine_agrees"] is False
    assert any(c["ok"] is False for c in res["grounding"])


def test_the_lead_sees_which_fact_failed(pe, monkeypatch):
    from reforge import config, team
    from reforge.session import Session

    monkeypatch.setattr(config, "FINDING_AUTHORITY", "llm")
    s = Session("grounded2", "grounded")
    s.target_path = str(pe)
    s.add_finding({"title": "Overflow", "severity": "HIGH", "status": "HYPOTHESIS",
                   "location": "0xdeadbeef"}, origin="llm")
    assert "[engine: address_in_image: 0xdeadbeef (address) is outside every section" in \
        team.project_status(s)


# --------------------------------------------------------------------------- source_to_sink (W2-4 item)
def test_a_located_call_site_is_not_a_review():
    """W2-4 review: "no validation seen" (+0.10) applied as soon as a call site existed."""
    # fread (0.28) + call site (0.15): below the path-tier ceiling either way.
    located = s2s.Chain(source="fread", sink="memcpy", callsite="0x401000")
    reviewed = s2s.Chain(source="fread", sink="memcpy", callsite="0x401000",
                         callsite_reviewed=True)
    seen = s2s.Chain(source="fread", sink="memcpy", callsite="0x401000",
                     callsite_reviewed=True, validation_seen=True)
    assert round(s2s.compute_confidence(reviewed) - s2s.compute_confidence(located), 2) == 0.10
    assert s2s.compute_confidence(seen) == s2s.compute_confidence(located)
    row = s2s.refine_chain(s2s.build_sink_only_chains(["strcpy"])[0], function="FUN_00401080",
                           callsite="0x401100")
    assert row["callsite_reviewed"] is False and row["confidence"] == 0.32
    assert s2s.refine_chain(row, callsite_reviewed=True)["confidence"] == 0.42


def test_record_dataflow_counts_as_a_review_only_when_validation_seen_is_stated(monkeypatch):
    import asyncio

    from reforge import agent, evidence_graph
    from reforge.session import Session

    class _G:
        def add_binary(self, *_a):
            return ""

        def record_chain(self, *_a):
            return {}

    monkeypatch.setattr(evidence_graph, "for_session", lambda _s: _G())
    s = Session("dataflow1", "dataflow")
    base = {"source": "fread", "sink": "memcpy", "callsite": "0x401000"}
    asyncio.run(agent._handle_record_dataflow(s, dict(base)))
    asyncio.run(agent._handle_record_dataflow(s, dict(base, validation_seen=False)))
    chains = []
    while not s.events.empty():
        ev = s.events.get_nowait()
        if ev["kind"] == "dataflow":
            chains.append(ev["chain"])
    assert [c["callsite_reviewed"] for c in chains] == [False, True]
    assert round(chains[1]["confidence"] - chains[0]["confidence"], 2) == 0.10


# --------------------------------------------------------------------------- severity naming
def test_norm_severity_numeric_branch_is_the_cvss_band_with_info_for_none():
    for score, band in ((10.0, "CRITICAL"), (9.0, "CRITICAL"), (8.9, "HIGH"), (7.0, "HIGH"),
                        (6.9, "MEDIUM"), (4.0, "MEDIUM"), (3.9, "LOW"), (0.1, "LOW"),
                        (0.0, "INFO"), (-1, "INFO"), (42, "CRITICAL"), (float("nan"), "INFO")):
        assert severity.norm_severity(score) == band, score
    assert severity.cvss_band_name(0.0) == "INFO"


# --------------------------------------------------------------------------- the benchmark dimension
def test_the_review_dimension_has_no_false_alarm_and_catches_what_it_declares(tmp_path):
    from benchmarks import review

    res = review.run(tmp_path)
    assert res["violations"] == []
    assert res["flagged_grounded"] == 0
    assert res["flagged_ungrounded"] == res["ungrounded"] - res["blind_spots"]
    assert review.compare(res, review.summary(res)) == []
    worse = dict(res, flagged_grounded=1)
    assert any("false alarms" in p for p in review.compare(worse, res))
    lower = dict(res, hallucination_recall=0.5, flagged_ungrounded=1)
    assert any("recall regressed" in p for p in review.compare(lower, res))


def test_the_review_dimension_has_not_regressed_against_the_committed_baseline(tmp_path):
    from benchmarks import review
    from benchmarks import run as runner

    baseline = json.loads((Path(__file__).resolve().parent.parent / "benchmarks"
                           / "baseline.json").read_text(encoding="utf-8"))
    assert "review" in baseline
    current = review.summary(review.run(tmp_path))
    assert review.compare(current, baseline["review"]) == []
    # And through the runner's own gate.
    full = {"summary": baseline["summary"], "stability": {"deterministic": True},
            "review": current}
    assert [p for p in runner.compare(full, baseline) if p.startswith("review")] == []


# --------------------------------------------------------------------------- linearity
def _cpu_seconds(fn) -> float:
    t0 = time.process_time()
    fn()
    return time.process_time() - t0


_LINEAR_RATIO, _RATIO_FLOOR_S, _CEILING_S = 8.0, 0.05, 3.0


def _assert_linear(make, run, label: str) -> None:
    """`make(n)` builds an input of size n; `run(x)` parses it. 4x the input must cost about
    4x the CPU time (8x is the line between linear and quadratic)."""
    small, big = make(1), make(4)
    quarter = _cpu_seconds(lambda: run(small))
    full = _cpu_seconds(lambda: run(big))
    assert full < _CEILING_S, f"{label}: {full:.2f}s CPU"
    assert full < _LINEAR_RATIO * max(quarter, _RATIO_FLOOR_S), (
        f"{label}: {quarter:.3f}s on 1/4 of the input but {full:.3f}s on all of it")


_N = 250_000                                   # characters in the 1/4 input (1 MB in the full)
ADVERSARIAL = {
    "hex run": lambda k: "0x" + "a" * (_N * k),
    "0x repeats": lambda k: "0x0x" * (_N * k // 4),
    "FUN_ run": lambda k: "FUN_" * (_N * k // 4),
    "label run": lambda k: "DAT_1" * (_N * k // 5),
    "scope run": lambda k: "a::" * (_N * k // 3),
    "identifier run": lambda k: "a" * (_N * k),
    "From lines": lambda k: "From 140001040 in " * (_N * k // 18),
    "json keys": lambda k: '"name": "' * (_N * k // 9),
    "base=": lambda k: "target.exe base=0x" * (_N * k // 18),
}


@pytest.mark.parametrize("name", list(ADVERSARIAL))
def test_record_parsing_is_linear(name, pe):
    ctx = _ctx(pe)

    def run(text):
        # Nothing in the record matches the claim, so every scan runs to the end of the text:
        # identifiers, hex words, Ghidra labels, the xref line reader and the module list.
        eid, rec = _rec("E-0001", "ghidra", "ghidra__get_function_xrefs", "x",
                        location={"function": "zzz"})
        rec = dict(rec, raw_excerpt=text, truncated=False)
        f = _f(title="overflow", location="0x140001234", evidence=text[:20_000],
               evidence_refs=[eid])
        checks = g.review(f, {eid: rec}, ctx)
        assert next(c for c in checks if c["check"] == g.EVIDENCE_RELEVANT)["ok"] is False
        g._module_bases(text, "target.exe")

    _assert_linear(ADVERSARIAL[name], run, name)


def test_location_parsing_is_bounded():
    for text in ("0x" + "f" * 100_000, "FUN_" * 50_000, "a(" * 50_000, "x::" * 50_000):
        assert _cpu_seconds(lambda: g.location_claims(text)) < 0.5


def _elf_with_symbols(n: int) -> bytes:
    """An ELF64 whose .symtab holds `n` defined FUNC symbols with long names."""
    name = b"f" * 300 + b"\x00"
    strtab = b"\x00" + name
    symtab = struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0) + struct.pack(
        "<IBBHQQ", 1, 0x12, 0, 1, 0x401000, 0x10) * n
    shstr = b"\x00.text\x00.symtab\x00.strtab\x00.shstrtab\x00"
    off_sym = 0x200
    off_str = off_sym + len(symtab)
    off_shs = off_str + len(strtab)
    shoff = (off_shs + len(shstr) + 7) // 8 * 8

    def sh(nm, typ, flags, addr, off, size, link=0, info=0, align=1, ent=0):
        return struct.pack("<IIQQQQIIQQ", nm, typ, flags, addr, off, size, link, info, align, ent)

    shdrs = (sh(0, 0, 0, 0, 0, 0) + sh(1, 1, 0x6, 0x401000, 0x100, 0x100)
             + sh(7, 2, 0, 0, off_sym, len(symtab), 3, 1, 8, 24)
             + sh(15, 3, 0, 0, off_str, len(strtab)) + sh(23, 3, 0, 0, off_shs, len(shstr)))
    ehdr = struct.pack("<4sBBBBB7sHHIQQQIHHHHHH", b"\x7fELF", 2, 1, 1, 0, 0, b"\x00" * 7,
                       2, 0x3E, 1, 0x401000, 0, shoff, 0, 64, 56, 0, 64, 5, 4)
    buf = bytearray(shoff + len(shdrs))
    buf[0:64] = ehdr
    buf[off_sym:off_sym + len(symtab)] = symtab
    buf[off_str:off_str + len(strtab)] = strtab
    buf[off_shs:off_shs + len(shstr)] = shstr
    buf[shoff:] = shdrs
    return bytes(buf)


def test_the_elf_parser_is_linear_and_bounded():
    _assert_linear(lambda k: _elf_with_symbols(20_000 * k), g.parse_image, "elf symbols")
    img = g.parse_image(_elf_with_symbols(g.MAX_SYMBOLS + 10))
    assert img is not None and len(img.symbols) == 1
