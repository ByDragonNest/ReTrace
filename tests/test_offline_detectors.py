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
    assert "**0x0022200B**" in out and "compared at RVA 0x" in out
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


def test_the_lifecycle_table_is_recent():
    """A dated offline table goes stale: past 180 days it must be re-checked and re-dated."""
    from reforge import libs
    assert 0 <= libs.table_age_days() <= 180, (
        f"reforge/data/component_lifecycle.json is dated {_table()['table_date']}: re-check its "
        "entries against the upstream sources it lists and update table_date")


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
