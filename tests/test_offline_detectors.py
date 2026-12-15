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


# --------------------------------------------------------------------------- slice 2: offsets
def _hex_after(text: str, marker: str) -> int:
    import re
    m = re.search(re.escape(marker) + r"0x([0-9A-F]+)", text)
    assert m, (marker, text)
    return int(m.group(1), 16)


def test_pe_mitigation_gaps_name_the_field_its_value_and_its_offset(tmp_path):
    from reforge import hardening, leads
    data = synth.build_pe(synth.PESpec(dll_characteristics=synth.UNHARDENED,
                                       relocs_stripped=True, sections=list(_TEXT)))
    res = hardening.audit(str(_write(tmp_path, data)))
    by_key = {metrics.finding_key(f): f for f in res["findings"]}
    dep = by_key["hardening/dep-nx"]
    off = _hex_after(dep["evidence"], "DllCharacteristics=0x0000 at file offset ")
    assert struct.unpack_from("<H", data, off)[0] == 0          # the field it names, at that offset
    assert "NX_COMPAT (0x0100) is clear" in dep["evidence"]
    gs = by_key["hardening/stack-canary-gs"]
    assert "LOAD_CONFIG (index 10)" in gs["evidence"] and "no LoadConfig" in gs["evidence"]
    sig = by_key["hardening/authenticode-signature"]
    sec = _hex_after(sig["evidence"], "SECURITY (index 4) at file offset ")
    assert struct.unpack_from("<II", data, sec) == (0, 0)       # RVA and size of the directory
    for f in res["findings"]:
        assert metrics.is_located(f), f["title"]
        assert "@" not in f["location"] and leads.callsite_of(f["location"]) is None


def test_pe_relocs_stripped_aslr_and_load_config_fields_are_cited(tmp_path):
    from reforge import hardening
    data = synth.build_pe(synth.PESpec(
        machine=synth.MACHINE_I386, dll_characteristics=synth.DYNAMIC_BASE, relocs_stripped=True,
        load_config=synth.LoadConfig(security_cookie=False, seh_handlers=0),
        sections=list(_TEXT)))
    res = hardening.audit(str(_write(tmp_path, data)))
    by_key = {metrics.finding_key(f): f for f in res["findings"]}
    aslr = by_key["hardening/aslr-dynamicbase"]["evidence"]
    assert "DYNAMIC_BASE (0x0040) is set" in aslr and "RELOCS_STRIPPED (0x0001)" in aslr
    gs = by_key["hardening/stack-canary-gs"]["evidence"]
    cookie = _hex_after(gs, "SecurityCookie=0x0 at file offset ")
    assert struct.unpack_from("<I", data, cookie)[0] == 0
    assert "SEHandlerCount=0" in by_key["hardening/safeseh"]["evidence"]


def test_elf_mitigation_gaps_name_the_program_header_and_the_e_type(tmp_path):
    from reforge import hardening
    data = synth.build_elf(synth.ELFSpec(pie=False, nx=False, relro=False, bind_now=False))
    res = hardening.audit(str(_write(tmp_path, data, "elf")))
    by_key = {metrics.finding_key(f): f for f in res["findings"]}
    nx = by_key["hardening/nx-gnu-stack"]["evidence"]
    assert "p_flags=0x7 (RWX) at phdr[1]" in nx
    off = _hex_after(nx, "phdr[1], file offset ")
    assert struct.unpack_from("<I", data, off)[0] == 0x6474E551  # p_type PT_GNU_STACK
    assert "e_type=2 (ET_EXEC) at file offset 0x10" in by_key["hardening/pie"]["evidence"]
    assert "No PT_GNU_RELRO among the program-header table at e_phoff 0x40 (2 entries" \
        in by_key["hardening/relro"]["evidence"]
    assert f"in the file's {len(data)} bytes" in by_key["hardening/stack-canary"]["evidence"]


@pytest.mark.parametrize("wide", [False, True])
def test_a_component_banner_carries_its_file_offset_and_context(wide):
    from reforge import libs
    text = "Settings\x00Built with zlib version 1.3.1 for compression\x00"
    blob = b"\x01" * 33 + (text.encode("utf-16-le") if wide else text.encode())
    comp, = libs.scan(blob)["components"]
    off, match = comp["offset"], comp["match"]
    assert match == "zlib version 1.3.1"
    read = blob[off:off + 2 * len(match):2] if wide else blob[off:off + len(match)]
    assert read == match.encode()
    assert comp["encoding"] == ("utf-16le" if wide else "ascii")
    assert "Built with zlib version 1.3.1 for compr" in comp["context"]
    if wide:
        assert "Settings" not in comp["context"]       # another run is not context


def test_a_component_finding_cites_the_banner_and_stays_an_inventory_indicator(tmp_path):
    from reforge import libs, leads
    from reforge.engine import intake
    path = _write(tmp_path, b"\x00" * 64 + b"OpenSSL 3.5.10\x00EVP_sha256\x00", "c.bin")
    finding, = libs.audit(str(path))["findings"]
    assert finding["location"] == "embedded version banner, file offset 0x40"
    assert "'OpenSSL 3.5.10' at file offset 0x40 (64)" in finding["evidence"]
    assert leads.callsite_of(finding["location"]) is None
    admitted, _ = intake.admit(dict(finding), origin=intake.ORIGIN_STATIC, tool="static_analysis")
    # The offset in `location` is not a call site: one banner stays an inventory indicator.
    assert admitted["status"] == "INDICATOR"


def test_located_evidence_is_measured():
    assert metrics.is_located({"evidence": "SecurityCookie=0x0 at file offset 0xC3C: no cookie"})
    assert metrics.is_located({"evidence": ["#12 Load Image C:\\x.dll"]})
    assert metrics.is_located({"location": "ELF program header phdr[1] (PT_GNU_STACK)"})
    assert not metrics.is_located({"evidence": "Security flag absent from the binary's headers.",
                                   "location": "PE/ELF headers"})


def test_a_fall_in_located_evidence_fails_the_benchmark_gate():
    import copy
    import json
    from pathlib import Path

    from benchmarks import run as runner
    base = json.loads((Path(__file__).resolve().parent.parent / "benchmarks"
                       / "baseline.json").read_text(encoding="utf-8"))
    assert base["summary"]["evidence_located"] >= 0.85
    current = copy.deepcopy(base)
    assert not any("evidence located" in p for p in runner.compare(current, base))
    current["summary"]["evidence_located"] = round(base["summary"]["evidence_located"] - 0.1, 4)
    assert any(p.startswith("evidence located regressed") for p in runner.compare(current, base))


# --------------------------------------------------------------------------- slice 3: winsurface
def _winsec():
    import importlib.util
    from pathlib import Path
    path = Path(__file__).resolve().parent.parent / "servers" / "winsec_mcp.py"
    spec = importlib.util.spec_from_file_location("w45_winsec", str(path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _surface_pe(**kw) -> bytes:
    spec = dict(dll_characteristics=synth.FULLY_HARDENED, sections=list(_TEXT),
                imports={"kernel32.dll": ["CreateFileW"],
                         "VERSION.dll": ["GetFileVersionInfoW"]},
                delay_imports={"WINHTTP.dll": ["WinHttpOpen"]})
    spec.update(kw)
    return synth.build_pe(synth.PESpec(**spec))


def test_dll_names_are_classified_as_the_loader_resolves_them():
    from reforge import winsurface as ws
    assert ws.classify("KERNEL32.dll") == ws.KNOWN_DLL
    assert ws.classify("api-ms-win-crt-runtime-l1-1-0.dll") == ws.API_SET
    assert ws.classify("ext-ms-win-ntuser-window-l1-1-0.dll") == ws.API_SET
    assert ws.classify("VERSION.dll") == ws.SEARCH_ORDER
    assert ws.classify("VendorCore.dll") == ws.SEARCH_ORDER


def test_the_load_surface_names_each_candidate_and_its_descriptor():
    import pefile

    from reforge import winsurface as ws
    data = _surface_pe()
    surface = ws.load_surface(data)
    assert surface["applicable"]
    cands = {c["dll"]: c for c in surface["candidates"]}
    assert set(cands) == {"VERSION.dll", "WINHTTP.dll"}
    assert cands["WINHTTP.dll"]["kind"] == "delay-import"
    pe = pefile.PE(data=data, fast_load=True)
    # The import descriptor's Name RVA is at +12, the delay descriptor's DllNameRVA at +4.
    for name, field in (("VERSION.dll", 12), ("WINHTTP.dll", 4)):
        rva = struct.unpack_from("<I", data, cands[name]["offset"] + field)[0]
        assert pe.get_string_at_rva(rva) == name.encode()
    finding, = ws.findings(surface)
    assert finding["severity"] == "INFO" and finding["cwe"] == "CWE-427"
    assert f"VERSION.dll (import descriptor at file offset 0x{cands['VERSION.dll']['offset']:X})" \
        in finding["evidence"]
    assert metrics.is_located(finding)


def test_known_dlls_api_sets_drivers_and_il_only_images_are_silent():
    from reforge import winsurface as ws
    known = _surface_pe(imports={"KERNEL32.dll": ["CreateFileW"],
                                 "api-ms-win-crt-runtime-l1-1-0.dll": ["_initterm"]},
                        delay_imports={"shell32.dll": ["ShellExecuteW"]})
    assert ws.findings(ws.load_surface(known)) == []
    driver = ws.load_surface(_surface_pe(subsystem=synth.SUBSYSTEM_NATIVE))
    assert not driver["applicable"] and "kernel-mode" in driver["skipped"]
    il_only = ws.load_surface(_surface_pe(clr=synth.CLRHeader()))
    assert not il_only["applicable"] and "IL-only" in il_only["skipped"]
    mixed = ws.load_surface(_surface_pe(clr=synth.CLRHeader(flags=0),
                                        imports={"mscoree.dll": ["_CorExeMain"]},
                                        delay_imports={}))
    assert mixed["applicable"] and mixed["candidates"] == []      # the CLR shim is not searched
    assert ws.load_surface(b"MZ" + b"\x00" * 64)["applicable"] is False


def test_the_load_surface_lead_is_an_info_observation_after_admission(tmp_path):
    from reforge import report_pt, static_analysis
    from reforge.engine import intake
    res = static_analysis.analyze(str(_write(tmp_path, _surface_pe())))
    lead, = [f for f in res["findings"] if f["vuln_type"] == "dll_search_order"]
    admitted, _ = intake.admit(dict(lead), origin=intake.ORIGIN_STATIC, tool="static_analysis")
    assert admitted["status"] == "INDICATOR"
    assert not admitted.get("antifp_fired")
    assert report_pt.bucket_of(admitted) == "observations"      # attack surface, not a vuln
    assert "## Windows load surface" in res["report_markdown"]
    assert res["load_surface"]["candidates"]


def test_winsec_dll_hijack_candidates_reads_the_engine_s_load_surface(tmp_path, monkeypatch):
    import os

    winsec = _winsec()
    from reforge import winsurface
    assert winsec.KNOWN_DLLS is winsurface.KNOWN_DLLS
    data = _surface_pe(imports={"kernel32.dll": ["CreateFileW"],
                                "api-ms-win-core-synch-l1-2-0.dll": ["Sleep"],
                                "VERSION.dll": ["GetFileVersionInfoW"]})
    path = _write(tmp_path, data)
    out = winsec.dll_hijack_candidates(str(path))
    assert "api-ms-win-core-synch-l1-2-0.dll — API set" in out
    assert "VERSION.dll" in out and "WINHTTP.dll" in out
    # A name with a path in it is never joined to a directory and checked on disk.
    planted = _surface_pe(imports={"kernel32.dll": ["CreateFileW"],
                                   "\\\\host\\share\\x.dll": ["Run"]}, delay_imports={})
    path2 = _write(tmp_path, planted, "planted.exe")
    checked = []
    real = os.path.isfile
    monkeypatch.setattr(os.path, "isfile",
                        lambda p: checked.append(str(p)) or real(p))
    out = winsec.dll_hijack_candidates(str(path2))
    assert "name contains a path" in out
    assert not any("share" in p for p in checked), checked


def test_winsec_says_what_is_missing_when_reforge_is_not_found(tmp_path, monkeypatch):
    from mcp.server.fastmcp.exceptions import ToolError
    winsec = _winsec()
    monkeypatch.setattr(winsec, "_winsurface", None)
    with pytest.raises(ToolError, match="reforge"):
        winsec.dll_hijack_candidates(str(_write(tmp_path, _surface_pe())))


# --------------------------------------------------------------------------- slice 4: driver IOCTLs
_DRIVER_IMPORTS = ["IoCreateDevice", "IoCreateSymbolicLink", "IofCompleteRequest"]


def _driver(text: bytes, imports=None) -> bytes:
    return synth.build_pe(synth.PESpec(
        dll_characteristics=synth.FULLY_HARDENED, subsystem=synth.SUBSYSTEM_NATIVE,
        sections=[synth.Section(".text", text, _CODE)],
        imports={"ntoskrnl.exe": imports or _DRIVER_IMPORTS}))


def _server(name):
    import importlib.util
    from pathlib import Path
    path = Path(__file__).resolve().parent.parent / "servers" / f"{name}_mcp.py"
    spec = importlib.util.spec_from_file_location(f"w45_{name}", str(path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_ioctl_decoding_follows_ctl_code():
    from reforge import winsurface as ws
    d = ws.decode_ioctl(0x0022200B)
    assert (d["device_type"], d["function"], d["method_name"], d["access_name"]) == \
        (0x22, 0x802, "METHOD_NEITHER", "FILE_ANY_ACCESS")
    d = ws.decode_ioctl(0x9C40E004)       # CTL_CODE(0x9C40, 0x801, BUFFERED, READ|WRITE)
    assert (d["device_type"], d["function"], d["method"], d["access"]) == (0x9C40, 0x801, 0, 3)
    assert d["custom_device_type"] and d["custom_function"]


def test_the_method_neither_code_is_a_hypothesis_at_its_compare():
    from reforge import winsurface as ws
    text = synth.ioctl_dispatch([0x222000, 0x222004, 0x22200B])
    surface = ws.ioctl_surface(_driver(text))
    assert surface["applicable"]
    assert [d["hex"] for d in surface["dispatch"]] == ["0x00222000", "0x00222004", "0x0022200B"]
    finding, = ws.ioctl_findings(surface)
    assert finding["title"] == "METHOD_NEITHER IOCTL 0x0022200B"
    assert finding["cwe"] == "CWE-781" and finding["severity"] == "MEDIUM"
    # The RVA is the compare's: `cmp eax, 0x0022200B` starts there.
    rva = next(d["rva"] for d in surface["dispatch"] if d["code"] == 0x22200B)
    off = rva - 0x1000                    # .text is the first section, at RVA 0x1000
    assert text[off] == 0x3D and struct.unpack_from("<I", text, off + 1)[0] == 0x22200B
    assert f"RVA 0x{rva:X}" in finding["location"]
    assert "FILE_ANY_ACCESS: any handle" in finding["description"]
    assert any("device ACL lets a non-admin open it" in s
               for s in finding["missing_validation_steps"])
    assert metrics.is_located(finding)


def test_compare_chains_that_are_not_an_ioctl_dispatch_are_silent():
    from reforge import winsurface as ws
    text = (synth.ioctl_dispatch([0xC0000003, 0xC000000F, 0xC0000023])   # NTSTATUS values
            + synth.ioctl_dispatch([0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD])  # -1, -2, -3
            + synth.ioctl_dispatch([0x22200B]))                            # a lone compare
    surface = ws.ioctl_surface(_driver(text))
    assert surface["applicable"] and surface["dispatch"] == []
    assert ws.ioctl_findings(surface) == []
    # Codes of one DeviceType far apart in function number are not one dispatch.
    apart = ws.ioctl_surface(_driver(synth.ioctl_dispatch([0x222003, 0x22F003])))
    assert apart["dispatch"] == []


def test_random_code_bytes_raise_no_ioctl_finding():
    """The strict listing holds thousands of codes on random bytes; the engine keeps none."""
    import random

    from reforge import winsurface as ws
    rng = random.Random(45)
    for _ in range(3):
        data = bytes(rng.getrandbits(8) for _ in range(1 << 17))
        listing = ws.extract_ioctls([(".text", data, 0x1000)])["ioctls"]
        assert listing and ws.dispatch_codes(listing) == []


def test_only_a_driver_that_creates_a_device_is_assessed():
    from reforge import winsurface as ws
    text = synth.ioctl_dispatch([0x222003, 0x222007])
    no_device = ws.ioctl_surface(_driver(text, imports=["IofCompleteRequest"]))
    assert not no_device["applicable"] and "no device object" in no_device["skipped"]
    kmdf = synth.build_pe(synth.PESpec(
        dll_characteristics=synth.FULLY_HARDENED, subsystem=synth.SUBSYSTEM_NATIVE,
        sections=[synth.Section(".text", text, _CODE)],
        imports={"ntoskrnl.exe": ["IofCompleteRequest"], "WDFLDR.SYS": ["WdfVersionBind"]}))
    assert len(ws.ioctl_findings(ws.ioctl_surface(kmdf))) == 2
    user = synth.build_pe(synth.PESpec(
        dll_characteristics=synth.FULLY_HARDENED,
        sections=[synth.Section(".text", text, _CODE)],
        imports={"kernel32.dll": ["DeviceIoControl"]}))
    assert not ws.ioctl_surface(user)["applicable"]


def test_the_ioctl_lead_stays_a_hypothesis_after_admission(tmp_path):
    from reforge import report_pt, static_analysis
    from reforge.engine import intake
    data = _driver(synth.ioctl_dispatch([0x222000, 0x22200B]))
    res = static_analysis.analyze(str(_write(tmp_path, data, "d.sys")))
    lead, = [f for f in res["findings"] if f["vuln_type"] == "kernel_ioctl"]
    admitted, _ = intake.admit(dict(lead), origin=intake.ORIGIN_STATIC, tool="static_analysis")
    assert admitted["status"] == "HYPOTHESIS" and admitted["severity"] == "MEDIUM"
    assert not admitted.get("antifp_fired")
    assert report_pt.bucket_of(admitted) == "unconfirmed"
    assert "## Kernel IOCTL surface" in res["report_markdown"]
    # A dispatch compare is not a call site: the bundle and the reason say what was seen.
    assert admitted["evidence_bundle"] == {"code_site": True}
    assert any("code site located" in r for r in admitted["status_reasons"])
    assert not any("call site" in r for r in admitted["status_reasons"])


def test_a_merged_ioctl_lead_re_derives_code_site_not_call_site():
    from reforge.engine import adapter, intake
    from reforge.engine import status as st
    lead, = ws_ioctl_leads(synth.ioctl_dispatch([0x222000, 0x22200B]))
    admitted, _ = intake.admit(dict(lead), origin=intake.ORIGIN_STATIC, tool="static_analysis")
    # An update without a bundle: the merge drops the stored bundle and infers it again.
    update = {k: admitted[k] for k in ("title", "location", "vuln_type", "cwe", "severity",
                                       "status")}
    update["description"] = admitted["description"] + " Reviewed."
    merged, _ = intake.admit(update, origin=intake.ORIGIN_STATIC, prior=dict(admitted))
    assert merged["evidence_bundle"] == {"code_site": True}
    assert merged["status"] == "HYPOTHESIS" and merged["severity"] == "MEDIUM"
    # The inference itself, trusted and untrusted: the same ceiling as a call site, and for an
    # untrusted author only from an address in `location`.
    bare = {k: v for k, v in lead.items() if k != "evidence_bundle"}
    prov = {"tool_evidence": False, "host_runtime": False}
    assert adapter.infer_bundle(bare) == {"code_site": True}
    untrusted = adapter.bound(adapter.infer_bundle(bare, provenance=prov), prov,
                              bare["location"])[0]
    assert untrusted == {"code_site": True}
    assert st.max_attainable({"evidence_bundle": untrusted})[0] == st.HYPOTHESIS
    unlocated = dict(bare, location="the IOCTL dispatch compare")
    assert "code_site" not in adapter.infer_bundle(unlocated, provenance=prov)
    # A located call elsewhere keeps its call_site label.
    call = dict(bare, evidence_type="call", location="call to memcpy at 0x140001234")
    assert adapter.infer_bundle(call)["call_site"] is True
    assert "code_site" not in adapter.infer_bundle(call)


def ws_ioctl_leads(text: bytes):
    from reforge import winsurface as ws
    return ws.ioctl_findings(ws.ioctl_surface(_driver(text)))


def test_code_site_places_a_lead_like_call_site_and_no_untrusted_author_can_assert_it():
    from reforge.engine import adapter, intake
    from reforge.engine import status as st
    assert st.max_attainable({"evidence_bundle": {"code_site": True}})[0] == st.HYPOTHESIS
    assert st.max_attainable({"evidence_bundle": {}})[0] == st.INDICATOR
    # A candidate's own bundle is a claim: admission strips code_site as it strips call_site.
    clean, notes = intake.strip_proof_fields({"evidence_bundle": {"code_site": True}})
    assert "evidence_bundle" not in clean and any("code_site" in n for n in notes)
    # Bounded for an untrusted author: kept only when the location itself names an address.
    prov = {"tool_evidence": False, "host_runtime": False}
    assert adapter.bound({"code_site": True}, prov, "cmp at RVA 0x1A2B")[0] == \
        {"code_site": True}
    assert adapter.bound({"code_site": True}, prov, "the dispatch routine")[0] == {}


def test_the_driver_server_lists_the_engine_s_scan_with_the_compare_rva(tmp_path):
    driver = _server("driver")
    from reforge import winsurface
    assert driver._winsurface is winsurface
    data = _driver(synth.ioctl_dispatch([0x222000, 0x22200B]))
    path = _write(tmp_path, data, "d.sys")
    res = driver.extract_ioctls(str(path))
    assert [d["hex"] for d in res["ioctls"]] == \
        [d["hex"] for d in winsurface.extract_ioctls(
            winsurface.executable_sections(__import__("pefile").PE(data=data)))["ioctls"]]
    out = driver.list_ioctls(str(path))
    assert "**0x0022200B**" in out and "dispatch compare (cmp + branch) at RVA 0x" in out
    assert driver.decode_ioctl(0x22200B)["method_name"] == "METHOD_NEITHER"


def test_the_driver_server_says_what_is_missing_when_reforge_is_not_found(tmp_path, monkeypatch):
    from mcp.server.fastmcp.exceptions import ToolError
    driver = _server("driver")
    monkeypatch.setattr(driver, "_winsurface", None)
    path = _write(tmp_path, _driver(synth.ioctl_dispatch([0x222000])), "d.sys")
    with pytest.raises(ToolError, match="reforge"):
        driver.list_ioctls(str(path))


# --------------------------------------------------------------------------- slice 5: ELF RUNPATH
_FULL_ELF = dict(pie=True, nx=True, relro=True, bind_now=True,
                 strings=b"__stack_chk_fail\x00__memcpy_chk\x00")


def _search(**kw):
    from reforge import hardening
    return hardening.elf_search_paths(synth.build_elf(synth.ELFSpec(**{**_FULL_ELF, **kw})))


@pytest.mark.parametrize("bits,machine", [(64, synth.EM_X86_64), (32, synth.EM_ARM)])
def test_runpath_is_read_through_pt_dynamic_and_dt_strtab(bits, machine):
    data = synth.build_elf(synth.ELFSpec(**_FULL_ELF, bits=bits, machine=machine,
                                         runpath="$ORIGIN/../lib:lib:/tmp/plugins"))
    from reforge import hardening
    res = hardening.elf_search_paths(data)
    entry, = res["entries"]
    assert (entry["tag"], entry["value"]) == ("DT_RUNPATH", "$ORIGIN/../lib:lib:/tmp/plugins")
    # The offsets point at the dynamic entry (d_tag 29) and at the string itself.
    fmt = "<qQ" if bits == 64 else "<iI"
    d_tag, _ = struct.unpack_from(fmt, data, entry["offset"])
    assert d_tag == 29
    assert data[entry["string_offset"]:].startswith(b"$ORIGIN/../lib:lib:/tmp/plugins\x00")
    assert [u["element"] for u in res["unsafe"]] == ["lib", "/tmp/plugins"]


@pytest.mark.parametrize("path,unsafe", [
    ("$ORIGIN/../lib:/opt/vendor/lib:/usr/lib/x86_64-linux-gnu", []),
    ("${ORIGIN}:/usr/local/lib", []),
    ("/opt/app/lib:", [""]),                       # a trailing ':' is the working directory
    ("::/usr/lib", ["", ""]),
    (".:/usr/lib", ["."]),
    ("../lib", ["../lib"]),
    ("$LIB/plugins", ["$LIB/plugins"]),            # expands to a relative path
    ("/var/tmp/x:/dev/shm:/tmp", ["/var/tmp/x", "/dev/shm", "/tmp"]),
    ("/tmpfoo/lib:/opt/tmp/lib", []),              # a name that only starts like /tmp
    ("/opt/../tmp/lib", ["/opt/../tmp/lib"]),      # normalised before the check
])
def test_search_path_elements_are_judged_as_the_loader_reads_them(path, unsafe):
    assert [u["element"] for u in _search(runpath=path)["unsafe"]] == unsafe


def test_rpath_is_ignored_when_runpath_is_set_and_judged_when_alone():
    from reforge import hardening
    both = _search(rpath="lib:/tmp", runpath="$ORIGIN/../lib")
    assert both["effective"] == "DT_RUNPATH" and both["unsafe"] == []
    assert hardening.search_path_findings(both) == []
    alone = _search(rpath="lib:/tmp")
    assert alone["effective"] == "DT_RPATH"
    finding, = hardening.search_path_findings(alone)
    assert "DT_RPATH" in finding["location"] and "transitively" in finding["description"]
    mixed = _search(rpath="/opt/x", runpath="lib")
    finding, = hardening.search_path_findings(mixed)
    assert "DT_RPATH '/opt/x' is present too and ignored" in finding["evidence"]


def test_no_dynamic_section_and_damaged_tables_are_silent():
    from reforge import hardening
    plain = synth.build_elf(synth.ELFSpec(**_FULL_ELF))
    assert hardening.elf_search_paths(plain) == {"entries": [], "effective": "", "unsafe": [],
                                                 "coverage_gap": ""}
    data = bytearray(synth.build_elf(synth.ELFSpec(**_FULL_ELF, runpath="lib")))
    res = hardening.elf_search_paths(bytes(data))
    cut = bytes(data[:res["entries"][0]["offset"] + 4])        # the dynamic entry cut in half
    gap = hardening.elf_search_paths(cut)
    assert gap["unsafe"] == [] and "past the end" in gap["coverage_gap"]
    # A string index past DT_STRSZ is not read.
    struct.pack_into("<Q", data, res["entries"][0]["offset"] + 8, 0x7FFFFFFF)
    bad = hardening.elf_search_paths(bytes(data))
    assert bad["unsafe"] == [] and "outside the string table" in bad["coverage_gap"]
    for junk in (b"\x7fELF", b"\x7fELF\x02\x01" + b"\xff" * 80, b""):
        assert hardening.elf_search_paths(junk)["unsafe"] == []


def test_the_search_path_finding_is_a_hypothesis_after_admission(tmp_path):
    from reforge import report_pt, static_analysis
    from reforge.engine import intake
    data = synth.build_elf(synth.ELFSpec(**_FULL_ELF, runpath="lib:/tmp/plugins"))
    res = static_analysis.analyze(str(_write(tmp_path, data, "host")))
    lead, = [f for f in res["findings"] if f["vuln_type"] == "untrusted_search_path"]
    admitted, _ = intake.admit(dict(lead), origin=intake.ORIGIN_STATIC, tool="static_analysis")
    assert admitted["status"] == "HYPOTHESIS" and admitted["cwe"] == "CWE-426"
    assert not admitted.get("antifp_fired")
    assert report_pt.bucket_of(admitted) == "unconfirmed"
    assert metrics.is_located(lead)
    assert "## Library search path (ELF)" in res["report_markdown"]
    # Not a mitigation: the hardening audit's findings and table are unchanged by it.
    assert all(f["vuln_type"] == "hardening" for f in res["hardening"]["findings"])


# --------------------------------------------------------------------------- slice 6: lifecycle table
def _table():
    from reforge import libs
    return libs.lifecycle_table()


def test_a_stale_table_is_flagged_at_run_time_not_by_the_clock(tmp_path, monkeypatch):
    """Past STALE_AFTER_DAYS the verdicts still stand but say the table must be re-checked; the
    test suite never fails on the date (the age is measured to `today=` or `libs._today`)."""
    import datetime

    from reforge import libs
    dated = datetime.date.fromisoformat(_table()["table_date"])
    fresh = libs.lifecycle("openssl", "1.0.2k", today=dated + datetime.timedelta(days=30))
    old = libs.lifecycle("openssl", "1.0.2k", today=dated + datetime.timedelta(days=400))
    assert fresh["stale"] is False and fresh["age_days"] == 30
    assert old["stale"] is True and old["age_days"] == 400
    assert old["end_of_life"] and old["advisories"]          # the verdict is kept
    data = synth.build_pe(synth.PESpec(
        dll_characteristics=synth.FULLY_HARDENED,
        sections=list(_TEXT) + [synth.Section(".rdata", b"OpenSSL 1.0.2k\x00", 0x40000040)]))
    path = str(_write(tmp_path, data))
    monkeypatch.setattr(libs, "_today", lambda: dated + datetime.timedelta(days=400))
    later = libs.audit(path)
    finding, = later["findings"]
    assert "is 400 days old: re-check" in finding["evidence"]
    assert "400 days old" in later["lifecycle_note"] and later["lifecycle_note"] in later["text"]
    monkeypatch.setattr(libs, "_today", lambda: dated + datetime.timedelta(days=10))
    now = libs.audit(path)
    assert "lifecycle_note" not in now and "days old" not in now["findings"][0]["evidence"]


def test_the_lifecycle_table_stays_small_dated_and_well_formed():
    """The mission condition: a small dated table of fixed-in versions, not a CVE feed."""
    import datetime
    import re

    from reforge import libs
    table = _table()
    datetime.date.fromisoformat(table["table_date"])
    assert set(table) == {"table_date", "scope", "components"}
    assert "not a CVE feed" in table["scope"]
    keywords = {kw for _, _, kw in libs._PATTERNS}
    advisories = 0
    for name, entry in table["components"].items():
        assert name in keywords, name                 # only what the fingerprinter can see
        assert set(entry) <= {"name", "sources", "branches", "advisories"}, name
        assert entry["sources"] and all(u.startswith(("https://", "http://"))
                                        for u in entry["sources"])
        for b in entry.get("branches") or []:
            datetime.date.fromisoformat(b["eol"])
            assert re.fullmatch(r"\d+(\.\d+)+", b["branch"])
        for adv in entry.get("advisories") or []:
            advisories += 1
            assert set(adv) == {"id", "summary", "affected"}
            assert re.fullmatch(r"CVE-\d{4}-\d{4,}", adv["id"])
            for rng in adv["affected"]:
                assert set(rng) <= {"introduced", "fixed"} and "fixed" in rng
                lo = libs.version_key(rng.get("introduced", "0"))
                hi = libs.version_key(rng["fixed"])
                assert lo is not None and hi is not None and lo < hi, (adv["id"], rng)
    assert advisories <= 60, "the table is a short list of fixed-in versions, not a feed"


@pytest.mark.parametrize("lower,higher", [
    ("1.0.2k", "1.0.2zd"), ("1.0.2", "1.0.2a"), ("1.0.2z", "1.0.2za"), ("1.1.1w", "3.0.0"),
    ("1.2.11", "1.2.12"), ("1.2.13", "1.3"), ("1.3", "1.3.1"), ("2.9.14", "2.11.7"),
    ("3.0.9", "3.0.19"),
])
def test_versions_order_as_upstream_numbers_them(lower, higher):
    from reforge import libs
    assert libs.version_key(lower) < libs.version_key(higher)
    assert libs.version_key("1.3") == libs.version_key("1.3.0")


@pytest.mark.parametrize("keyword,version,eol,cves", [
    ("openssl", "1.0.1f", True, ["CVE-2014-0160"]),
    ("openssl", "1.0.1g", True, []),                       # fixed, but the branch is dead
    ("openssl", "1.0.2k", True, ["CVE-2022-0778", "CVE-2023-0286"]),
    ("openssl", "1.0.2zd", True, ["CVE-2023-0286"]),       # two-letter suffix: past 0778's fix
    ("openssl", "3.0.13", True, ["CVE-2025-15467"]),
    ("openssl", "3.5.4", False, ["CVE-2025-15467"]),
    ("openssl", "3.5.5", False, []),                       # exactly the fixed-in version
    ("openssl", "3.2.1", True, []),                        # no 3.2 fix is listed: EOL only
    ("zlib", "1.2.11", False, ["CVE-2018-25032", "CVE-2022-37434"]),
    ("zlib", "1.2.12", False, ["CVE-2022-37434"]),
    ("zlib", "1.3.1", False, []),
    ("libxml2", "2.11.6", False, ["CVE-2024-25062"]),
    ("libxml2", "2.11.7", False, []),
    ("libxml2", "2.12.4", False, ["CVE-2024-25062"]),
    ("curl", "7.68.0", False, []),                          # before the SOCKS5 bug was introduced
    ("curl", "8.3.0", False, ["CVE-2023-38545"]),
    ("sqlite", "3.50.1", False, ["CVE-2025-6965"]),
    ("expat", "2.6.2", False, ["CVE-2024-45492"]),
    ("libpng", "1.6.50", False, ["CVE-2025-65018"]),
    ("libpng", "1.5.30", False, []),
    ("freetype", "2.13.0", False, ["CVE-2025-27363"]),
])
def test_the_table_is_matched_by_version_range(keyword, version, eol, cves):
    from reforge import libs
    life = libs.lifecycle(keyword, version)
    assert life["known"]
    assert life["end_of_life"] is eol
    assert [a["id"] for a in life["advisories"]] == cves


def test_end_of_life_is_judged_against_the_table_date_not_the_clock():
    from reforge import libs
    table = dict(_table(), table_date="2026-09-01")         # before 3.0's end of life
    assert libs.lifecycle("openssl", "3.0.19", table)["end_of_life"] is False
    table["table_date"] = "2026-09-08"
    assert libs.lifecycle("openssl", "3.0.19", table)["end_of_life"] is True
    unknown = libs.lifecycle("qt", "5.15.2")
    assert unknown["known"] is False and unknown["advisories"] == []


def _component_findings(tmp_path, rdata: bytes, name: str):
    from reforge import libs
    data = synth.build_pe(synth.PESpec(
        dll_characteristics=synth.FULLY_HARDENED,
        sections=list(_TEXT) + [synth.Section(".rdata", rdata, 0x40000040)]))
    return {f["title"]: f for f in libs.audit(str(_write(tmp_path, data, name)))["findings"]}


def test_the_pair_differs_in_severity_status_and_advisories(tmp_path):
    from reforge.engine import intake
    below = _component_findings(tmp_path, b"inflate 1.2.11 Copyright 1995-2017 Mark Adler\x00"
                                          b"OpenSSL 1.0.2k\x00", "below.exe")
    fixed = _component_findings(tmp_path, b"inflate 1.3.1 Copyright 1995-2024 Mark Adler\x00"
                                          b"OpenSSL 3.5.5\x00", "fixed.exe")
    zlib_old = below["Third-party library: zlib 1.2.11"]
    ssl_old = below["Third-party library: OpenSSL 1.0.2k"]
    assert zlib_old["severity"] == ssl_old["severity"] == "MEDIUM"
    assert "CVE-2018-25032" in zlib_old["evidence"] and "CVE-2022-37434" in zlib_old["evidence"]
    assert "end of life on 2019-12-31" in ssl_old["evidence"]
    assert f"table of {_table()['table_date']}" in ssl_old["evidence"]
    for f in fixed.values():
        assert f["severity"] == "LOW" and "CVE-" not in f["evidence"] + f["description"]
        assert "not evidence that the version is safe" in f["description"]
    admitted = {t: intake.admit(dict(f), origin=intake.ORIGIN_STATIC, tool="static_analysis")[0]
                for t, f in {**below, **fixed}.items()}
    assert admitted["Third-party library: zlib 1.2.11"]["status"] == "HYPOTHESIS"
    assert admitted["Third-party library: OpenSSL 1.0.2k"]["status"] == "HYPOTHESIS"
    assert admitted["Third-party library: zlib 1.3.1"]["status"] == "INDICATOR"
    assert admitted["Third-party library: OpenSSL 3.5.5"]["status"] == "INDICATOR"


def test_the_sarif_export_still_reads_the_component_title(tmp_path):
    """sbom_sarif parses "Third-party library: <lib> <version>": the title is unchanged."""
    below = _component_findings(tmp_path, b"OpenSSL 1.0.2k\x00", "x.exe")
    assert list(below) == ["Third-party library: OpenSSL 1.0.2k"]


def test_a_two_letter_openssl_suffix_is_read_whole():
    from reforge import libs
    comps = libs.scan(b"OpenSSL 1.0.2zd  15 Mar 2022\x00OpenSSL 1.1.1wxyz\x00")["components"]
    assert [(c["library"], c["version"]) for c in comps] == [("OpenSSL", "1.0.2zd")]



# =========================================================================== W4-5 fix round
import time  # noqa: E402


def _section_table(data: bytes):
    """(offset of the section table, number of sections) of a PE built by synth."""
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    n = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    opt = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    return e_lfanew + 24 + opt, n


def test_s1_overlapping_code_sections_are_read_once_and_the_scan_is_bounded(tmp_path):
    """PoC: 300 section headers all pointing at the same 2 MB of code."""
    import random

    from reforge import static_analysis

    import pefile

    from reforge import winsurface as ws
    rng = random.Random(1)
    code = bytes(rng.getrandbits(8) for _ in range(2 << 20))
    secs = [synth.Section(".text", code, _CODE)] + [
        synth.Section(f".t{i}", b"\x90" * 16, _CODE) for i in range(299)]
    data = bytearray(synth.build_pe(synth.PESpec(
        dll_characteristics=synth.FULLY_HARDENED, subsystem=synth.SUBSYSTEM_NATIVE,
        sections=secs, imports={"ntoskrnl.exe": _DRIVER_IMPORTS})))
    table, n = _section_table(bytes(data))
    raw, size = struct.unpack_from("<II", data, table + 20)[1], struct.unpack_from(
        "<I", data, table + 16)[0]
    for i in range(1, n):
        if data[table + 40 * i:table + 40 * i + 2] == b".t":
            struct.pack_into("<I", data, table + 40 * i + 16, size)
            struct.pack_into("<I", data, table + 40 * i + 20, raw)
    pe = pefile.PE(data=bytes(data), fast_load=True)
    sections, gaps = ws.code_sections(pe)
    assert sum(len(b) for _, b, _ in sections) <= len(data)       # each file byte once
    assert any("overlap" in g for g in gaps)
    began = time.monotonic()
    surface = ws.ioctl_surface(bytes(data))
    assert time.monotonic() - began < 20
    assert surface["applicable"] and ws.ioctl_findings(surface) == []
    # The whole static pass too: each section's entropy used to be measured over the same bytes.
    began = time.monotonic()
    res = static_analysis.analyze(str(_write(tmp_path, bytes(data), "ov.sys")))
    assert time.monotonic() - began < 20 and res["analysis_gaps"] == []
    assert len(res["sections"]) == n
    # The byte budget cuts the scan and says so.
    cut, gaps = ws.code_sections(pe, budget=1000)
    assert sum(len(b) for _, b, _ in cut) == 1000
    assert any("past the first 1000" in g for g in gaps)


def test_s1_sixteen_thousand_sibling_less_codes_are_bounded():
    """PoC: 16k dispatch-shaped codes, each alone in its DeviceType (the sibling lookup was
    quadratic)."""
    from reforge import winsurface as ws
    # Custom DeviceTypes, so each code alone still passes the strict listing (confidence 7).
    codes = [(dt << 16) | (0x800 << 2) | 3 for dt in range(0x8000, 0x8000 + 16384)]
    began = time.monotonic()
    surface = ws.ioctl_surface(_driver(synth.ioctl_dispatch(codes)))
    assert time.monotonic() - began < 20
    assert surface["dispatch"] == [] and ws.ioctl_findings(surface) == []
    assert any("not one driver's dispatch" in g for g in surface["coverage_gaps"])
    # Below the cap, the grouped lookup still rejects codes with no sibling, fast.
    listing = [dict(ws.decode_ioctl(c), dispatch=True, rva=0x1000, section=".text")
               for c in codes[:ws.MAX_DISPATCH_CODES]]
    began = time.monotonic()
    assert ws.dispatch_codes(listing) == []
    assert time.monotonic() - began < 1


def test_s1_a_run_of_compare_bytes_is_cut_at_the_site_bound():
    from reforge import winsurface as ws
    data = b"\x3d" * (ws.MAX_COMPARE_SITES + 4096)
    began = time.monotonic()
    res = ws.extract_ioctls([(".text", data, 0x1000)])
    assert time.monotonic() - began < 10
    assert any("compare-shaped" in g for g in res["coverage_gaps"])


def _elf_dyn(dyn, strtab: bytes) -> bytes:
    """A little-endian ELF64 with a PT_LOAD over the file and a PT_DYNAMIC holding `dyn`
    ([(d_tag, d_val)], DT_STRTAB and DT_STRSZ added in front) after `strtab`."""
    ehsize, phsize = 64, 56
    str_at = ehsize + 2 * phsize
    dyn_at = str_at + len(strtab) + (-(str_at + len(strtab)) % 8)
    entries = [(5, 0x400000 + str_at), (10, len(strtab))] + list(dyn) + [(0, 0)]
    blob = b"".join(struct.pack("<qQ", t, v) for t, v in entries)
    size = dyn_at + len(blob)
    header = struct.pack("<4sBBBBB7sHHIQQQIHHHHHH", b"\x7fELF", 2, 1, 1, 0, 0, b"\x00" * 7,
                         3, 62, 1, 0x401000, ehsize, 0, 0, ehsize, phsize, 2, 64, 0, 0)
    load = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, size, size, 0x1000)
    dynamic = struct.pack("<IIQQQQQQ", 2, 6, dyn_at, 0x400000 + dyn_at, 0x400000 + dyn_at,
                          len(blob), len(blob), 8)
    body = header + load + dynamic + strtab
    return body + b"\x00" * (dyn_at - len(body)) + blob


def test_s2_four_thousand_runpath_entries_of_a_colon_string_are_bounded():
    """PoC: 4096 DT_RUNPATH entries, each pointing at a string of 4095 colons."""
    from reforge import hardening
    data = _elf_dyn([(29, 1)] * 4096, b"\x00" + b":" * 4095 + b"\x00")
    began = time.monotonic()
    res = hardening.elf_search_paths(data)
    assert time.monotonic() - began < 2
    assert len(res["entries"]) == 1                              # one per tag
    assert len(res["unsafe"]) == hardening.MAX_UNSAFE_LISTED
    assert res["more_unsafe"] == hardening.MAX_ELEMENTS - hardening.MAX_UNSAFE_LISTED
    assert "4032 elements past the first 64" in res["coverage_gap"]
    finding, = hardening.search_path_findings(res)
    assert f"and {res['more_unsafe']} more unsafe elements" in finding["evidence"]
    assert len(finding["evidence"]) < 4000


def test_s2_the_last_runpath_entry_is_the_one_the_loader_uses():
    from reforge import hardening
    strtab = b"\x00$ORIGIN/lib\x00lib\x00"
    origin, rel = 1, 1 + len(b"$ORIGIN/lib\x00")
    last_unsafe = hardening.elf_search_paths(_elf_dyn([(29, origin), (29, rel)], strtab))
    assert [u["element"] for u in last_unsafe["unsafe"]] == ["lib"]   # was missed (first kept)
    last_safe = hardening.elf_search_paths(_elf_dyn([(29, rel), (29, origin)], strtab))
    assert last_safe["unsafe"] == [] and last_safe["entries"][0]["value"] == "$ORIGIN/lib"


def test_s3_a_long_version_banner_does_not_crash_the_baseline(tmp_path):
    from reforge import libs, static_analysis
    banner = b"OpenSSL " + b"9" * 5000 + b".1.1\x00zlib version 1.2." + b"1" * 6000 + b"\x00"
    data = synth.build_pe(synth.PESpec(
        dll_characteristics=synth.FULLY_HARDENED,
        sections=list(_TEXT) + [synth.Section(".rdata", banner, 0x40000040)]))
    res = static_analysis.analyze(str(_write(tmp_path, data)))
    assert "error" not in res and res["analysis_gaps"] == []
    assert not [f for f in res["findings"] if f["vuln_type"] == "third_party_component"]
    assert libs.version_key("1." + "9" * 5000) is None
    assert libs.version_key("1.2.3.4.5.6.7.8.9") is None


def test_s3_a_suffix_that_runs_on_does_not_backtrack_to_a_shorter_version():
    from reforge import libs
    for text in (b"OpenSSL 3.0.13abc", b"OpenSSL 3.0.1234567", b"libxml2 2.12.3456789"):
        assert libs.scan(text)["components"] == [], text
    assert [c["version"] for c in libs.scan(b"OpenSSL 3.0.13 30 Jan 2024")["components"]] == \
        ["3.0.13"]


def test_s4_an_optional_header_with_two_data_directories_is_still_audited(tmp_path):
    """PoC: NumberOfRvaAndSizes = 2, so there is no LOAD_CONFIG entry to read."""
    from reforge import hardening
    data = bytearray(synth.build_pe(synth.PESpec(dll_characteristics=0,
                                                 sections=list(_TEXT))))
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    struct.pack_into("<I", data, e_lfanew + 24 + 108, 2)     # PE32+ NumberOfRvaAndSizes
    res = hardening.audit(str(_write(tmp_path, bytes(data))))
    assert "error" not in res, res.get("error")
    titles = {f["title"] for f in res["findings"]}
    assert "Missing mitigation: Control Flow Guard" in titles
    assert any("NumberOfRvaAndSizes=2" in f["evidence"] for f in res["findings"])


@pytest.mark.parametrize("text,why", [
    (bytes.fromhex("488b3d03202200" "7502" "488b3d07202200" "7502"), "ModRM mov"),
    (bytes.fromhex("488d2d03202200" "7402" "488d2d07202200" "7402"), "ModRM lea"),
    (bytes.fromhex("813d03202200" "0b202200" "7402"), "cmp [rip], imm32"),
    (synth.ioctl_dispatch([0x8041FFFB, 0x8041FFFF]), "function >= 0xFC0"),
    (synth.ioctl_dispatch([0xFEEDFACF, 0xFEEDFACE]), "magic"),
    (synth.ioctl_dispatch([0x7379654B, 0x7379654F]), "printable tag"),
])
def test_s5_real_code_lookalikes_are_not_method_neither_codes(text, why):
    from reforge import winsurface as ws
    surface = ws.ioctl_surface(_driver(text))
    assert surface["applicable"]
    assert ws.ioctl_findings(surface) == [], why


def test_s5_a_dispatch_after_an_instruction_ending_in_a_modrm_free_byte_is_still_found():
    from reforge import winsurface as ws
    # `mov eax, [rax+18h]` ends in 0x18, the rel32 of each `je` ends in 0x00: neither is an
    # opcode that takes the next byte as ModRM, so the compares are read.
    surface = ws.ioctl_surface(_driver(synth.ioctl_dispatch([0x222003, 0x222007])))
    assert len(ws.ioctl_findings(surface)) == 2


@pytest.mark.parametrize("reader,module,name", [
    ("load-surface", "winsurface", "load_surface"),
    ("IOCTL", "winsurface", "ioctl_surface"),
    ("library-search-path", "hardening", "elf_search_paths"),
    ("Component fingerprinting", "libs", "audit"),
])
def test_s7_a_failing_reader_is_a_coverage_gap_not_a_lost_baseline(tmp_path, monkeypatch,
                                                                    reader, module, name):
    import importlib

    from reforge import static_analysis
    mod = importlib.import_module(f"reforge.{module}")

    def boom(*a, **k):
        raise RecursionError("hostile input")
    monkeypatch.setattr(mod, name, boom)
    if module == "hardening":
        data = synth.build_elf(synth.ELFSpec(pie=False, runpath="lib"))
    else:
        data = _driver(synth.ioctl_dispatch([0x222003, 0x222007])) if reader == "IOCTL" \
            else _surface_pe(dll_characteristics=0)
    res = static_analysis.analyze(str(_write(tmp_path, data)))
    gap, = res["analysis_gaps"]
    assert reader in gap and "RecursionError" in gap
    assert "## Coverage gaps" in res["report_markdown"]
    assert any(f["vuln_type"] == "hardening" for f in res["findings"])   # the rest is kept


def test_s7_a_missing_or_corrupt_lifecycle_table_falls_back(tmp_path, monkeypatch):
    from reforge import libs
    for content in (None, "{not json", '{"table_date": "soon", "components": {}}'):
        target = tmp_path / "table.json"
        if content is not None:
            target.write_text(content)
        elif target.exists():
            target.unlink()
        monkeypatch.setattr(libs, "LIFECYCLE_PATH", target)
        libs.lifecycle_table.cache_clear()
        try:
            life = libs.lifecycle("openssl", "1.0.2k")
            assert life["known"] is False and life["advisories"] == []
            data = synth.build_pe(synth.PESpec(
                dll_characteristics=synth.FULLY_HARDENED,
                sections=list(_TEXT) + [synth.Section(".rdata", b"OpenSSL 1.0.2k\x00",
                                                      0x40000040)]))
            res = libs.audit(str(_write(tmp_path, data)))
            finding, = res["findings"]
            assert finding["severity"] == "LOW"
            assert "could not be read" in res["lifecycle_note"]
        finally:
            libs.lifecycle_table.cache_clear()


def test_s8_the_static_job_runs_the_analysis_off_the_event_loop(tmp_path, monkeypatch):
    import asyncio
    import threading
    from types import SimpleNamespace

    from reforge import jobs, static_analysis
    from reforge.job_manager import manager
    seen = {}

    def analyze(path):
        seen["thread"] = threading.get_ident()
        return {"findings": []}

    class Store:
        def get(self, sid):
            return SimpleNamespace(target_path=str(tmp_path / "t.exe"))

    monkeypatch.setattr(static_analysis, "analyze_bounded", analyze)
    monkeypatch.setattr(jobs, "_registered", False)
    monkeypatch.setattr(manager, "_handlers", dict(manager._handlers))
    jobs.ensure_registered(Store(), None, None)

    async def run():
        seen["loop"] = threading.get_ident()
        return await manager._handlers["static_analysis"](None, session_id="p")
    assert asyncio.run(run())["findings"] == 0
    assert seen["thread"] != seen["loop"]


# --------------------------------------------------------------------------- fix round: SHOULD
def test_api_set_prefixes_and_path_names_and_the_known_dll_list():
    from reforge import winsurface as ws
    assert ws.classify("api-ms-win-core-file-l1-1-0.dll") == ws.API_SET
    assert ws.classify("ext-ms-win-ntuser-window-l1-1-0.dll") == ws.API_SET
    assert ws.classify("api-vendor.dll") == ws.SEARCH_ORDER       # only the contract prefixes
    assert ws.classify("ext-tools.dll") == ws.SEARCH_ORDER
    assert ws.classify("C:\\tools\\x.dll") == ws.PATH_NAME
    assert ws.classify("..\\x.dll") == ws.PATH_NAME
    assert ws.classify("MSCTF.dll") == ws.classify("shcore.dll") == ws.KNOWN_DLL
    # In \KnownDlls on every published dump of the object directory (smss maps the registry
    # DLLs' dependencies too): never searched, so never a candidate.
    for mapped in ("CRYPT32.dll", "WINTRUST.dll", "bcryptPrimitives.dll", "ucrtbase.dll",
                   "win32u.dll", "gdi32full.dll", "msvcp_win.dll"):
        assert ws.classify(mapped) == ws.KNOWN_DLL, mapped
    # In \KnownDlls on some builds only, or never: still candidates.
    for doubtful in ("bcrypt.dll", "cfgmgr32.dll", "msasn1.dll", "profapi.dll", "powrprof.dll",
                     "ncrypt.dll", "comctl32.dll"):
        assert ws.classify(doubtful) == ws.SEARCH_ORDER, doubtful
    surface = ws.load_surface(_surface_pe(imports={"kernel32.dll": ["CreateFileW"],
                                                   "C:\\tools\\x.dll": ["Run"]},
                                          delay_imports={}))
    assert surface["candidates"] == []


def test_build_dependent_known_dlls_stay_candidates_with_a_validation_step():
    from reforge import winsurface as ws
    mixed = ws.load_surface(_surface_pe(imports={"kernel32.dll": ["CreateFileW"],
                                                 "CRYPT32.dll": ["CertOpenStore"],
                                                 "WINTRUST.dll": ["WinVerifyTrust"],
                                                 "bcrypt.dll": ["BCryptGenRandom"],
                                                 "VERSION.dll": ["GetFileVersionInfoW"]},
                                        delay_imports={"PROFAPI.dll": ["X"]}))
    assert {c["dll"] for c in mixed["candidates"]} == {"bcrypt.dll", "VERSION.dll",
                                                        "PROFAPI.dll"}
    finding, = ws.findings(mixed)
    assert "CRYPT32" not in finding["evidence"] and "WINTRUST" not in finding["evidence"]
    step = finding["missing_validation_steps"][-1]
    assert step.startswith("bcrypt.dll, profapi.dll: mapped in \\KnownDlls on some Windows")
    assert "VERSION" not in step and "Procmon" in step
    # Without such a DLL the lead keeps its two steps: the note is not boilerplate.
    plain, = ws.findings(ws.load_surface(_surface_pe()))
    assert len(plain["missing_validation_steps"]) == 2
    assert not any("KnownDlls" in s for s in plain["missing_validation_steps"])
    # Only dependencies seen in \\KnownDlls on every dump are silent.
    mapped = _surface_pe(imports={"kernel32.dll": ["CreateFileW"],
                                  "CRYPT32.dll": ["CertOpenStore"],
                                  "ucrtbase.dll": ["malloc"]}, delay_imports={})
    assert ws.findings(ws.load_surface(mapped)) == []


def test_dll_names_from_the_target_cannot_break_the_report_table():
    from reforge import winsurface as ws
    surface = {"applicable": True, "imports": [], "candidates": [
        {"dll": "a|b](x)`.dll", "kind": "import", "offset": 16, "class": ws.SEARCH_ORDER}]}
    row = [line for line in ws.render(surface).splitlines() if line.startswith("| a")][0]
    assert row == "| a\\|b\\](x)\\`.dll | import | 0x10 |"


def test_the_load_surface_lead_is_not_counted_as_a_vulnerability_candidate():
    from reforge import workflow
    assert "dll_search_order" in workflow._NOT_VULN_TYPES


def test_secure_mode_step_names_the_elements_glibc_drops_there():
    from reforge import hardening
    # glibc (_dl_dst_substitute) drops, in secure execution, an element whose $ORIGIN is not
    # its leading component; token-free elements and $ORIGINAL (not a token) are kept.
    assert hardening._secure_mode_drops("lib/$ORIGIN")
    assert hardening._secure_mode_drops("/tmp/x/${ORIGIN}")
    assert hardening._secure_mode_drops("${ORIGIN}x")
    assert hardening._secure_mode_drops("$ORIGIN/../$ORIGIN")
    for kept in ("lib", "", "/tmp/plugins", "$ORIGINAL/lib", "$ORIGIN", "$ORIGIN/../lib",
                 "${ORIGIN}/a", "/tmp/$ORIGIN_X"):
        assert not hardening._secure_mode_drops(kept), kept
    res = _search(runpath="lib/$ORIGIN:/tmp/x/$ORIGIN:lib:/tmp/plugins")
    assert [u["element"] for u in res["unsafe"]] == ["lib/$ORIGIN", "/tmp/x/$ORIGIN", "lib",
                                                     "/tmp/plugins"]
    assert [bool(u.get("secure_mode_dropped")) for u in res["unsafe"]] == \
        [True, True, False, False]
    finding, = hardening.search_path_findings(res)
    secure, = [s for s in finding["missing_validation_steps"] if "AT_SECURE" in s]
    assert "the flagged elements without $ORIGIN still apply under glibc" in secure
    assert "'lib/$ORIGIN', '/tmp/x/$ORIGIN' hold $ORIGIN other than as their leading" in secure
    assert "glibc drops them in secure execution" in secure
    # No such element: the step does not mention dropping any.
    plain, = hardening.search_path_findings(_search(runpath="lib:/tmp/plugins"))
    step, = [s for s in plain["missing_validation_steps"] if "AT_SECURE" in s]
    assert "drops them" not in step


def test_runpath_text_is_one_line_and_origin_must_be_a_whole_component():
    from reforge import hardening
    res = _search(runpath="$ORIGINAL/lib:${ORIGIN}x:$ORIGIN:${ORIGIN}/a:/tmp/a`b\nc")
    assert [u["element"] for u in res["unsafe"]] == ["$ORIGINAL/lib", "${ORIGIN}x",
                                                     "/tmp/a'b c"]
    finding, = hardening.search_path_findings(res)
    assert "\n" not in finding["evidence"] and "`" not in finding["evidence"]
    assert "\n- unsafe" in hardening.render_search_paths(res)
    assert "`/tmp/a'b c`" in hardening.render_search_paths(res)
    assert "the binary" in finding["description"] and "executable" not in finding["description"]
    secure, = [step for step in finding["missing_validation_steps"] if "AT_SECURE" in step]
    # glibc keeps token-free elements in secure mode and filters only $ORIGIN: the step must
    # say the flagged (relative, /tmp) elements still apply, not leave it to the reader.
    assert "still apply under glibc" in secure and "_dl_dst_substitute" in secure
    assert "relative, empty and absolute" in secure and "LD_LIBRARY_PATH" in secure


def test_origin_reasons_hold_in_and_out_of_secure_execution():
    """glibc 2.28+ elf/dl-load.c: `is_dst` takes $ORIGIN only when no identifier character
    follows (or in braces); `_dl_dst_substitute` copies the binary's directory in place of the
    token anywhere in the element outside secure execution, and in secure execution empties an
    element whose $ORIGIN is not alone or followed by '/' at its start. Text that is not a token
    (`$ORIGINx`) is copied literally in both modes."""
    from reforge import hardening
    res = _search(runpath="$ORIGIN/lib:${ORIGIN}x:$ORIGINx:lib/$ORIGIN:lib")
    by = {u["element"]: u for u in res["unsafe"]}
    # $ORIGIN/lib: the binary's own directory tree in both modes (secure execution may drop it
    # for the executable outside system directories, which is not unsafe either).
    assert "$ORIGIN/lib" not in by
    assert list(by) == ["${ORIGIN}x", "$ORIGINx", "lib/$ORIGIN", "lib"]

    # ${ORIGIN}x: without secure execution an absolute sibling of the binary's directory, not
    # a path relative to the working directory; in secure execution the element is dropped.
    glued = by["${ORIGIN}x"]
    assert glued["secure_mode_dropped"] is True
    assert "working directory" not in glued["reason"]
    assert "for a binary in /opt/app/bin the loader searches '/opt/app/binx'" in glued["reason"]
    assert "beside the binary's directory rather than inside it" in glued["reason"]
    # More after the glued component: a path through the sibling, not the sibling itself
    # (it can climb out of it), with the same condition on who can create the sibling.
    for longer in ("${ORIGIN}x/lib", "${ORIGIN}x/../../../tmp"):
        why = hardening._search_path_element(longer)
        assert "a path through a directory beside the binary's directory, which whoever " \
               "can write the parent of the binary's directory can create" in why, longer
        assert "rather than inside it" not in why, longer
    assert "parent of the binary's directory" in glued["reason"]
    assert "in secure execution (AT_SECURE) glibc drops the element" in glued["reason"]
    # The illustration keeps the rest of the element and every further token.
    assert ("'/opt/app/binx/lib//opt/app/bin'"
            in hardening._search_path_element("${ORIGIN}x/lib/$ORIGIN"))
    assert "'/opt/app/binfoo'" in hardening._search_path_element("${ORIGIN}foo")
    assert "'/opt/app/bin.d'" in hardening._search_path_element("$ORIGIN.d")

    # $ORIGINx: not a token, so a literal relative directory in both modes and never dropped.
    literal = by["$ORIGINx"]
    assert not literal.get("secure_mode_dropped")
    assert literal["reason"].startswith("relative, so resolved against the current working "
                                        "directory (glibc does not expand it")
    assert "kept literally, in secure execution too" in literal["reason"]
    assert "drops" not in literal["reason"]
    for other in ("$HOME/lib", "${FOO}/lib", "$ORIGIN_X", "$LIBx"):
        assert "does not expand it" in hardening._search_path_element(other), other
    # A leading non-token with a real $ORIGIN later is substituted, so dropped in secure
    # execution: no "kept literally" note to contradict that.
    for mixed in ("$HOME/$ORIGIN", "$ORIGINx/$ORIGIN"):
        why = hardening._search_path_element(mixed)
        assert "does not expand it" not in why and "kept literally" not in why, mixed
        assert why.startswith("relative, so resolved against the current working directory "
                              "when the program runs without secure execution"), mixed
        assert "in secure execution (AT_SECURE) glibc drops the element" in why, mixed
        assert hardening._secure_mode_drops(mixed), mixed
    # Real tokens that expand to a relative name get no "not expanded" note.
    for token in ("$LIB/plugins", "${PLATFORM}/x", "$LIB"):
        assert hardening._search_path_element(token) == \
            "relative, so resolved against the current working directory", token

    # lib/$ORIGIN: relative after substitution without secure execution, dropped with it.
    inner = by["lib/$ORIGIN"]
    assert inner["secure_mode_dropped"] is True
    assert inner["reason"].startswith("relative, so resolved against the current working "
                                      "directory when the program runs without secure execution")
    assert "in secure execution (AT_SECURE) glibc drops the element" in inner["reason"]
    assert "under /tmp, which every local user can write to when the program runs without" in \
        hardening._search_path_element("/tmp/x/$ORIGIN")
    # A token-free element is kept in secure execution: no mode qualifier on its reason.
    assert by["lib"]["reason"] == "relative, so resolved against the current working directory"

    # The finding carries the reasons, and the AT_SECURE step still lists the dropped ones.
    finding, = hardening.search_path_findings(res)
    assert "'${ORIGIN}x' is an $ORIGIN token followed directly by other characters" in \
        finding["evidence"]
    secure, = [s for s in finding["missing_validation_steps"] if "AT_SECURE" in s]
    assert "'${ORIGIN}x', 'lib/$ORIGIN' hold $ORIGIN other than as their leading component " \
           "(alone or followed by '/')" in secure
    assert "`/opt/app/binx`" not in hardening.render_search_paths(res)
    assert "- unsafe: `${ORIGIN}x` is an $ORIGIN token" in hardening.render_search_paths(res)


@pytest.mark.parametrize("element,root,searched", [
    ("/tmp$ORIGIN", "/tmp", "/tmp/opt/app/bin"),
    ("/var/tmp${ORIGIN}/lib", "/var/tmp", "/var/tmp/opt/app/bin/lib"),
    ("/dev/shm$ORIGIN", "/dev/shm", "/dev/shm/opt/app/bin"),
    ("/opt/../tmp${ORIGIN}", "/tmp", "/opt/../tmp/opt/app/bin"),
    # Climbing back inside the binary's own directory stays under /tmp wherever it is.
    ("/tmp$ORIGIN/..", "/tmp", "/tmp/opt/app/bin/.."),
    ("/tmp$ORIGIN/$LIB", "/tmp", "/tmp/opt/app/bin/$LIB"),
    # Climbing out of it ends at /tmp or below for a binary at any depth: /tmp one level deep,
    # /tmp/tmp two levels deep, /tmp/<dir>/tmp deeper.
    ("/tmp$ORIGIN/../../tmp", "/tmp", "/tmp/opt/app/bin/../../tmp"),
    ("/tmp$ORIGIN/../../../../tmp", "/tmp", "/tmp/opt/app/bin/../../../../tmp"),
])
def test_origin_glued_after_a_world_writable_directory_resolves_under_it(element, root,
                                                                          searched):
    """glibc elf/dl-load.c `_dl_dst_substitute`: outside secure execution ORIGIN is replaced
    by the binary's directory, an absolute path, wherever it appears, so `/tmp$ORIGIN` is
    `/tmp/opt/app/bin` for a binary in /opt/app/bin, a directory any local user can create; in
    secure execution the element is dropped because the token does not start it."""
    from reforge import hardening
    why = hardening._search_path_element(element)
    assert why.startswith(f"under {root}, which every local user can write to: glibc "
                          "substitutes the binary's directory for the $ORIGIN glued to "), element
    assert f"so for a binary in /opt/app/bin the loader searches '{searched}' when the program " \
           "runs without secure execution; in secure execution (AT_SECURE) glibc drops the " \
           "element, because its $ORIGIN does not start it alone or followed by '/'" in why
    assert hardening._secure_mode_drops(element)


@pytest.mark.parametrize("element", [
    # $LIB and $PLATFORM expand to relative names (lib64, lib/x86_64-linux-gnu, x86_64): glued
    # to /tmp they complete its name, a directory at the root that only root can create.
    "/tmp$LIB", "/tmp${PLATFORM}/plugins", "/var/tmp$LIB", "/tmp$LIB$ORIGIN",
    # Not a world-writable directory once substituted.
    "/opt/app$ORIGIN", "/tmpdir$ORIGIN", "/var$ORIGIN", "/tmp/..$ORIGIN",
    # Not a token: a literal directory named 'tmp$ORIGINAL' at the root.
    "/tmp$ORIGINAL",
    # Under /dev/shm or /tmp only for a binary one level (or at least two levels) deep: what the
    # element names depends on where the binary is installed, so nothing is claimed.
    "/dev$ORIGIN/../shm", "/tmp$ORIGIN/../..",
    # '..' before the token leaves /tmp: '/tmp/..' is '/', so this is the binary's directory.
    "/tmp/..$ORIGIN", "/dev/shm/..$ORIGIN",
    # World-writable at every depth, but /var/tmp for a binary one level deep and /tmp deeper:
    # the reason names one directory, so nothing is claimed.
    "/tmp/$ORIGIN/../../var/tmp",
])
def test_tokens_that_do_not_put_the_element_under_a_world_writable_directory(element):
    from reforge import hardening
    assert hardening._search_path_element(element) == "", element


def test_climbing_out_of_origin_is_judged_at_every_binary_depth():
    """The rest after the first $ORIGIN is resolved for every depth from 1 to one more than its
    '..' count; past 64 '..' the conservative rule (never above the directory) applies."""
    from reforge import hardening
    # Not glued: the text shows /tmp, so the reason has no illustration.
    assert hardening._search_path_element("/tmp/$ORIGIN/../../tmp") == (
        "under /tmp, which every local user can write to when the program runs without secure "
        "execution; in secure execution (AT_SECURE) glibc drops the element, because its "
        "$ORIGIN does not start it alone or followed by '/'")
    deep = "/tmp$ORIGIN" + "/x" * 70 + "/.." * 70
    assert hardening._world_writable_root(deep) == "/tmp"
    # 65 '..' climb above /tmp for a shallow binary: the fallback refuses it.
    assert hardening._world_writable_root("/tmp$ORIGIN" + "/.." * 65 + "/tmp") == ""
    assert hardening._world_writable_root("/tmp$ORIGIN" + "/.." * 64 + "/tmp") == "/tmp"


def test_glued_origin_elements_reach_the_finding_and_its_secure_execution_step():
    from reforge import hardening
    res = _search(runpath="$ORIGIN/../lib:/tmp$ORIGIN:/tmp$LIB:/var/tmp${ORIGIN}/lib")
    assert [u["element"] for u in res["unsafe"]] == ["/tmp$ORIGIN", "/var/tmp${ORIGIN}/lib"]
    assert all(u["secure_mode_dropped"] for u in res["unsafe"])
    finding, = hardening.search_path_findings(res)
    assert (finding["status"], finding["severity"], finding["cwe"]) == \
        ("HYPOTHESIS", "MEDIUM", "CWE-426")
    assert "'/tmp$ORIGIN' is under /tmp, which every local user can write to" in \
        finding["evidence"]
    assert "the loader searches '/var/tmp/opt/app/bin/lib'" in finding["evidence"]
    secure, = [s for s in finding["missing_validation_steps"] if "AT_SECURE" in s]
    assert "'/tmp$ORIGIN', '/var/tmp${ORIGIN}/lib' hold $ORIGIN other than as their leading " \
           "component" in secure
    # Token-free and slash-separated elements keep their existing reasons.
    assert hardening._search_path_element("/tmp/$LIB") == \
        "under /tmp, which every local user can write to"
    assert hardening._search_path_element("/tmp/x$LIB") == \
        "under /tmp, which every local user can write to"
    # Linux reads a leading '//' as '/' (posixpath.normpath keeps it).
    assert hardening._search_path_element("//tmp/plugins") == \
        "under /tmp, which every local user can write to"


def test_a_clr_header_without_metadata_does_not_silence_native_mitigations(tmp_path):
    from reforge import hardening
    data = bytearray(synth.build_pe(synth.PESpec(dll_characteristics=0, sections=list(_TEXT),
                                                 clr=synth.CLRHeader())))
    real = hardening.audit(str(_write(tmp_path, bytes(data), "real.exe")))
    assert "Missing mitigation: Control Flow Guard" not in {f["title"] for f in real["findings"]}
    at = bytes(data).find(b"BSJB")
    data[at:at + 4] = b"XXXX"
    forged = hardening.audit(str(_write(tmp_path, bytes(data), "forged.exe")))
    assert "Missing mitigation: Control Flow Guard" in {f["title"] for f in forged["findings"]}
    assert not forged.get("not_applicable")


def test_the_ioctl_lead_s_potential_severity_is_high():
    from reforge import winsurface as ws
    surface = ws.ioctl_surface(_driver(synth.ioctl_dispatch([0x222003, 0x222007])))
    assert {f["potential_severity"] for f in ws.ioctl_findings(surface)} == {"HIGH"}
