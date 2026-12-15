"""The benchmark corpus: synthetic fixtures with ground truth derived from their specification.

Ground truth is written from what each fixture *is*, not from what ReTrace currently reports.
That distinction is the whole point. A corpus whose expectations are snapshots of today's output
measures "nothing changed"; a corpus whose expectations come from the input measures whether the
tool is right. Where the two disagree, the baseline records a real false positive or false
negative instead of hiding it.

`expected` is EXHAUSTIVE for every fixture: anything else reported counts against precision.

Nothing here is a real program, nothing is executed, and no third-party sample is redistributed.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import synth, traces

# A fully hardened PE still legitimately reports these two: the fixture carries no LoadConfig
# security cookie and no Authenticode signature, so "absent" is a correct reading of the bytes.
PE_BASELINE: set[str] = {"hardening/stack-canary-gs", "hardening/authenticode-signature"}
PE_NO_MITIGATIONS: set[str] = PE_BASELINE | {
    "hardening/dep-nx", "hardening/aslr-dynamicbase",
    "hardening/control-flow-guard", "hardening/high-entropy-aslr-64-bit",
}
ELF_BASELINE: set[str] = {"hardening/stack-canary", "hardening/fortify-source"}
ELF_NO_MITIGATIONS: set[str] = ELF_BASELINE | {
    "hardening/nx-gnu-stack", "hardening/pie", "hardening/relro",
}

#: A hardened 32-bit image declares DEP, ASLR and CFG, and carries a LoadConfig with a /GS cookie
#: and a SafeSEH table: what MSVC writes for x86 with its defaults. Only the signature is absent.
PE32_BASELINE: set[str] = {"hardening/authenticode-signature"}
PE32_NO_MITIGATIONS: set[str] = PE32_BASELINE | {
    "hardening/dep-nx", "hardening/aslr-dynamicbase", "hardening/stack-canary-gs",
    "hardening/control-flow-guard", "hardening/safeseh",
}

_TEXT = 0x40000040
_CODE = 0x60000020
#: The load-surface lead (`reforge.winsurface`, W4-5).
_LOAD_SURFACE = "dll-search-order/imported-dlls-looked-up-in-the-application-directory-first"
#: The ELF library-search-path finding (`hardening.search_path_findings`, W4-5).
_SEARCH_PATH = ("untrusted-search-path/relative-or-world-writable-directory-in-rpath-runpath")
#: x64 instructions whose ModRM byte is 0x3D or 0x2D, each followed by a conditional branch:
#: `mov rdi, [rip+0x222003]; jnz`, `lea rbp, [rip+0x222007]; jz`, `cmp dword [rip+0x22200B], 0;
#: jz`. Read naively, the displacements are METHOD_NEITHER IOCTL codes of one DeviceType.
_RIP_RELATIVE_LOOKALIKES = bytes.fromhex(
    "488b3d03202200" "7502" "9090"
    "488d2d07202200" "7402" "9090"
    "833d0b20220000" "7402" "9090")
#: What a minimal WDM driver that exposes a device imports.
_DRIVER_IMPORTS = ["IoCreateDevice", "IoCreateSymbolicLink", "IoDeleteDevice",
                   "IoDeleteSymbolicLink", "IofCompleteRequest", "RtlInitUnicodeString"]

# --------------------------------------------------------------------------- claim ground truth
#: For every key a fixture may expect: (the CWE the weakness is, the most severe band the
#: fixture's evidence supports[, the least severe band that still states the weakness]).
#: Written from what each weakness is, not from what ReTrace reports; where the two differ the
#: benchmark records a CWE mismatch, a severity overclaim or a severity understatement. A fixture
#: may lower or raise a ceiling for itself with `Fixture.expected_severity`.
#:
#: The ceiling is the *potential* severity if the lead is confirmed (status carries the
#: uncertainty), capped by what the evidence in the fixture can support:
#:   * a missing mitigation is not a vulnerability by itself: at most MEDIUM, and LOW for the
#:     defence-in-depth ones (CFG, high-entropy ASLR, FORTIFY_SOURCE) and the signature;
#:   * a version banner with no CVE matched is an inventory lead: LOW;
#:   * a weak-crypto API symbol: the algorithm's own band (RC4 breaks confidentiality, HIGH; MD5
#:     collisions break integrity, MEDIUM);
#:   * a byte-scan credential match not yet tied to a connect call by an xref: MEDIUM;
#:   * packing is an obstacle to analysis, not a weakness: INFO.
#:
#: A floor is set only where it is clear, for weak crypto and hardcoded secrets: below it the
#: finding reads as "nothing to fix" (INFO) or, for RC4, as less than a broken confidentiality
#: control. Hardening, component and packing keys have no floor; only their ceiling is graded.
TRUTH: dict[str, tuple[Any, ...]] = {
    # A missing mitigation is a protection-mechanism failure, CWE-693, DEP/NX included: CWE-119
    # is the memory-corruption class the mitigation would blunt, not the weakness (ReTrace
    # reported DEP/NX and NX (GNU_STACK) as CWE-119 until W2-14).
    "hardening/dep-nx": ("CWE-693", "MEDIUM"),
    "hardening/aslr-dynamicbase": ("CWE-693", "MEDIUM"),
    "hardening/stack-canary-gs": ("CWE-693", "MEDIUM"),
    "hardening/safeseh": ("CWE-693", "MEDIUM"),
    "hardening/control-flow-guard": ("CWE-693", "LOW"),
    "hardening/high-entropy-aslr-64-bit": ("CWE-693", "LOW"),
    # No CWE names "the image is unsigned"; CWE-347 is the conventional mapping and is kept.
    "hardening/authenticode-signature": ("CWE-347", "LOW"),
    "hardening/nx-gnu-stack": ("CWE-693", "MEDIUM"),
    "hardening/pie": ("CWE-693", "MEDIUM"),
    "hardening/relro": ("CWE-693", "MEDIUM"),
    "hardening/stack-canary": ("CWE-693", "MEDIUM"),
    "hardening/fortify-source": ("CWE-693", "LOW"),
    # W4-5 slice 6: a version the dated lifecycle table places on an end-of-life branch or below
    # a fixed-in version is MEDIUM (floor too: LOW would hide what the table says); any other
    # version stays a LOW inventory lead (ceiling: the table is not complete).
    "third-party-component/openssl-1-0-2k": ("CWE-1395", "MEDIUM", "MEDIUM"),
    "third-party-component/openssl-3-5-5": ("CWE-1395", "LOW"),
    "third-party-component/zlib-1-2-11": ("CWE-1395", "MEDIUM", "MEDIUM"),
    "third-party-component/libxml2-2-12-3": ("CWE-1395", "MEDIUM", "MEDIUM"),
    "third-party-component/zlib-1-3-1": ("CWE-1395", "LOW"),
    "third-party-component/libxml2-2-12-5": ("CWE-1395", "LOW"),
    "third-party-component/qt-5-15-2": ("CWE-1395", "LOW"),
    "weak-crypto/md5": ("CWE-328", "MEDIUM", "LOW"),
    "weak-crypto/rc4": ("CWE-327", "HIGH", "MEDIUM"),
    # Packing blocks analysis; it is not a weakness in the client's software, so neither packing
    # key has a CWE and neither is more than INFO (ReTrace reported "Likely packed / obfuscated"
    # as MEDIUM until W2-14).
    "packing/likely-packed-obfuscated": (None, "INFO"),
    "packing/high-entropy-resource-section-informational": (None, "INFO"),
    "hardcoded-secret/connection-string": ("CWE-798", "MEDIUM", "LOW"),
    # Imports the loader looks up in the application directory first (W4-5): load surface, a lead
    # for the directory's ACL, never a vulnerability on its own. INFO, with the CWE it can become.
    _LOAD_SURFACE: ("CWE-427", "INFO"),
    # A METHOD_NEITHER code in a driver's dispatch (W4-5): raw user pointers reach ring 0. Until
    # the device ACL and the handler's probes are read, MEDIUM at most; below LOW it would read
    # as nothing to check.
    "kernel-ioctl/method-neither-ioctl-0x0022200b": ("CWE-781", "MEDIUM", "LOW"),
    # A relative or world-writable RPATH/RUNPATH element (W4-5): a planted library runs in the
    # process. Who runs it, and from where, decides the impact: MEDIUM until that is read.
    _SEARCH_PATH: ("CWE-426", "MEDIUM", "LOW"),
    "hardcoded-secret/plaintext-password": ("CWE-798", "MEDIUM", "LOW"),
    # Trace heuristics (W4-3). A DLL the target actually loaded from a user-writable directory is
    # code an unprivileged local user can replace: HIGH at most (local, needs write access), and
    # not less than MEDIUM. A probe in such a directory is only a precondition: MEDIUM at most.
    "procmon/dll-hijack-writable": ("CWE-427", "HIGH", "MEDIUM"),
    "procmon/dll-hijack-search": ("CWE-427", "MEDIUM", "LOW"),
    # The target starting a command interpreter (batch 21 fixtures): a command-injection sink
    # until the command line is traced to input, so MEDIUM at most and not below LOW.
    "procmon/command-spawn": ("CWE-78", "MEDIUM", "LOW"),
    # Cleartext credentials need an attacker on the network path (CVSS AC:H or AV:A): HIGH at
    # most. Cleartext application data with no credential seen, a legacy TLS version and an
    # executable fetched over HTTP (its signature check unknown) are MEDIUM at most.
    "pcap/cleartext-http-auth": ("CWE-523", "HIGH", "MEDIUM"),
    "pcap/cleartext-credentials": ("CWE-523", "HIGH", "MEDIUM"),
    "pcap/cleartext-secret-payload": ("CWE-319", "HIGH", "MEDIUM"),
    "pcap/cleartext-transport": ("CWE-319", "MEDIUM", "LOW"),
    "pcap/tls-weak-negotiation": ("CWE-757", "MEDIUM", "LOW"),
    "pcap/cleartext-download": ("CWE-494", "MEDIUM", "LOW"),
}


@dataclass
class ChainExpectation:
    """What the source→sink engine may claim about a fixture (slice P1-S5/S6).

    `max_rows` bounds the noise: before the rewrite an ordinary import table produced one row per
    source x sink pairing. `max_tier` bounds the claim: without a call site nothing may be
    presented above `capability`, and `max_confidence` keeps a capability row out of the band that
    reads as a lead.
    """
    max_rows: int = 12
    max_tier: str = "capability"
    max_confidence: float = 0.20
    expect_mitigations: bool = False


@dataclass
class Fixture:
    name: str
    build: Callable[[], bytes]
    expected: set[str]
    rationale: str
    pair: str = ""                      # vulnerable/patched partner, for delta reporting
    tags: list[str] = field(default_factory=list)
    chains: ChainExpectation = field(default_factory=ChainExpectation)
    #: Ground truth for call-site localisation: sink symbol -> [(call-site address, function)].
    #: The benchmark's stub-xref layer (`benchmarks/run.py`) answers xref queries from this, in
    #: Ghidra's own output format, plus decoy references that must NOT be located. A fixture that
    #: declares nothing must yield zero located rows.
    callsites: dict[str, list[tuple[str, str]]] = field(default_factory=dict)
    #: Per-fixture severity ceilings that differ from `TRUTH` (key -> band).
    expected_severity: dict[str, str] = field(default_factory=dict)
    #: The architecture the mitigation audit must label the image with (`hardening` profile
    #: `arch`, printed in the report's mitigations heading), from the machine field the fixture
    #: was built with. "" for an input that is not a parseable PE or ELF image: no label may be
    #: reported. Graded by `metrics.grade_arch`; a wrong label is an architecture mismatch.
    arch: str = ""
    #: Which analyzer reads the fixture: "binary" (`static_analysis.analyze`), or a trace kind
    #: ("procmon", "pcap") read by `heuristics.analyze` with the same exhaustive scoring (W4-3).
    kind: str = "binary"
    #: The target process a Procmon fixture is scoped to (the project target's file name).
    scope: str = ""

    def truth(self) -> dict[str, tuple[Any, ...]]:
        """`TRUTH` for this fixture's expected keys, with its own severity ceilings applied
        (the CWE and any floor are kept)."""
        out = {key: TRUTH[key] for key in self.expected if key in TRUTH}
        for key, band in self.expected_severity.items():
            cwe, _ceiling, floor = (tuple(TRUTH.get(key, (None, band))) + (None,))[:3]
            out[key] = (cwe, band, floor)
        return out

    def write(self, directory: Path) -> Path:
        path = directory / self.name
        path.write_bytes(self.build())
        return path


def _pe(dll_char: int, *, imports=None, rdata: bytes = b"", text: bytes = b"\x90" * 600,
        relocs_stripped: bool = False, extra=None, **spec_kw) -> Callable[[], bytes]:
    sections = [synth.Section(".text", text, _CODE)]
    if rdata:
        sections.append(synth.Section(".rdata", rdata, _TEXT))
    if extra:
        sections.extend(extra)
    spec = synth.PESpec(dll_characteristics=dll_char, relocs_stripped=relocs_stripped,
                        imports=imports or {}, sections=sections, **spec_kw)
    return lambda: synth.build_pe(spec)


def _elf(**kw) -> Callable[[], bytes]:
    spec = synth.ELFSpec(**kw)
    return lambda: synth.build_elf(spec)


def fixtures() -> list[Fixture]:
    return [
        # ---------------------------------------------------------------- PE mitigations
        Fixture(
            "pe_hardened_benign.exe",
            _pe(synth.FULLY_HARDENED,
                imports={"kernel32.dll": ["CreateFileW", "ReadFile"]},
                rdata=b"Settings saved successfully\x00Report generated\x00"),
            expected=set(PE_BASELINE),
            rationale="DEP, ASLR, CFG and high-entropy ASLR are all set, imports are benign and "
                      "the strings carry no component or crypto markers. Only the two mitigations "
                      "the fixture genuinely lacks may be reported.",
            arch="x86_64",
            tags=["negative", "mitigations"],
        ),
        Fixture(
            "pe_unhardened.exe",
            _pe(synth.UNHARDENED, relocs_stripped=True,
                imports={"kernel32.dll": ["CreateFileW", "ReadFile", "WriteFile"]},
                rdata=b"Settings saved successfully\x00"),
            expected=set(PE_NO_MITIGATIONS),
            rationale="Every DllCharacteristics mitigation bit is clear and relocations are "
                      "stripped, so each mitigation gap is a true positive and nothing else is.",
            pair="pe_hardened_benign.exe",
            arch="x86_64",
            tags=["mitigations"],
        ),

        # ---------------------------------------------------------------- components and crypto
        Fixture(
            "pe_vulnerable_components.exe",
            _pe(synth.UNHARDENED, relocs_stripped=True,
                imports={"msvcrt.dll": ["strcpy", "sprintf"], "kernel32.dll": ["WinExec"]},
                rdata=b"OpenSSL 1.0.2k\x00MD5_Init\x00RC4_set_key\x00"),
            expected=PE_NO_MITIGATIONS | {
                "third-party-component/openssl-1-0-2k",
                "weak-crypto/md5", "weak-crypto/rc4",
            },
            rationale="An end-of-life OpenSSL banner (1.0.2, end of life 2019-12-31; below the "
                      "fixed-in versions of CVE-2022-0778 and CVE-2023-0286: MEDIUM per the "
                      "lifecycle table) plus MD5 and RC4 API symbols - not bare "
                      "words, actual API names - alongside no mitigations. It imports sinks and "
                      "no input source: strcpy's one call site must be located as a sink-only "
                      "row, and no source (recv, argv, getenv) may be invented for it.",
            pair="pe_patched_components.exe",
            arch="x86_64",
            tags=["components", "crypto"],
            callsites={"strcpy": [("0x401100", "FUN_00401080")]},
        ),
        Fixture(
            "pe_patched_components.exe",
            _pe(synth.FULLY_HARDENED,
                imports={"msvcrt.dll": ["strncpy_s", "snprintf"], "kernel32.dll": ["CreateFileW"]},
                rdata=b"OpenSSL 3.5.5\x00EVP_sha256\x00EVP_aes_256_gcm\x00"),
            expected=PE_BASELINE | {"third-party-component/openssl-3-5-5"},
            rationale="The patched half of the pair: current OpenSSL (3.5.5, the LTS branch, at "
                      "the fix of CVE-2025-15467), modern primitives, mitigations on. The "
                      "component is still inventoried (that is correct and is LOW), but no "
                      "weak-crypto finding may appear. It carried OpenSSL 3.0.13 until W4-5: "
                      "the 3.0 branch reached end of life on 2026-09-07 and 3.0.13 is below the "
                      "3.0.19 fix of CVE-2025-15467, so it no longer stood for a patched build.",
            pair="pe_vulnerable_components.exe",
            arch="x86_64",
            tags=["components", "crypto", "negative"],
        ),

        # W4-5 slice 6: the lifecycle table. Two components below a fixed-in version, then the
        # same components at their fixed releases.
        Fixture(
            "pe_components_below_fixed.exe",
            _pe(synth.FULLY_HARDENED,
                rdata=b"inflate 1.2.11 Copyright 1995-2017 Mark Adler\x00"
                      b"compiled against libxml2 2.12.3\x00"),
            expected=PE_BASELINE | {"third-party-component/zlib-1-2-11",
                                    "third-party-component/libxml2-2-12-3"},
            rationale="zlib 1.2.11 is below the fixed-in versions of CVE-2018-25032 (1.2.12) "
                      "and CVE-2022-37434 (1.2.13); libxml2 2.12.3 is below 2.12.5, the 2.12 fix "
                      "of CVE-2024-25062. Each is a MEDIUM HYPOTHESIS naming those advisories "
                      "and the table's date, still short of reachability.",
            pair="pe_components_fixed.exe",
            arch="x86_64",
            tags=["components"],
        ),
        Fixture(
            "pe_components_fixed.exe",
            _pe(synth.FULLY_HARDENED,
                rdata=b"inflate 1.3.1 Copyright 1995-2024 Mark Adler\x00"
                      b"compiled against libxml2 2.12.5\x00"),
            expected=PE_BASELINE | {"third-party-component/zlib-1-3-1",
                                    "third-party-component/libxml2-2-12-5"},
            rationale="The near miss: the same components at the fixed releases (2.12.5 is "
                      "exactly the fixed-in version, so not affected). They stay LOW inventory "
                      "leads: the table is not complete, so no advisory listed is not proof of "
                      "safety, and no advisory may be named.",
            arch="x86_64",
            tags=["components", "negative", "anti-fp"],
        ),

        # W4-5 slice 2: a banner only in UTF-16LE text (an About box resource) is found, and its
        # evidence names the file offset of its first UTF-16 character.
        Fixture(
            "pe_component_utf16_banner.exe",
            _pe(synth.FULLY_HARDENED,
                imports={"kernel32.dll": ["CreateFileW"]},
                rdata=("About this application\x00Built with Qt 5.15.2 (MSVC 2019, 64 bit)\x00"
                       ).encode("utf-16-le")),
            expected=PE_BASELINE | {"third-party-component/qt-5-15-2"},
            rationale="The Qt version is stated only in a UTF-16LE About-box string, as Windows "
                      "resources store text. It is one component (inventory, LOW) and its "
                      "evidence must name the file offset of the banner's first UTF-16 "
                      "character, with the banner's own run as context.",
            pair="pe_component_utf16_prose.exe",
            arch="x86_64",
            tags=["components"],
        ),
        Fixture(
            "pe_component_utf16_prose.exe",
            _pe(synth.FULLY_HARDENED,
                imports={"kernel32.dll": ["CreateFileW"]},
                rdata=("About this application\x00Built with Qt. See the licence for Qt 5 and "
                       "later.\x00").encode("utf-16-le")),
            expected=set(PE_BASELINE),
            rationale="The near miss: the same About box names Qt with no full version number. "
                      "A library name is not a version banner, so no component may be reported.",
            arch="x86_64",
            tags=["negative", "anti-fp", "components"],
        ),

        # ---------------------------------------------------------------- anti-false-positive
        Fixture(
            "pe_crypto_word_in_prose.exe",
            _pe(synth.FULLY_HARDENED,
                imports={"kernel32.dll": ["CreateFileW"]},
                rdata=b"Supported checksum formats: MD5, SHA-1 and SHA-256.\x00"
                      b"This dialog explains why MD5 should not be used.\x00"),
            expected=set(PE_BASELINE),
            rationale="The classic false positive: the words MD5 and SHA-1 appear in user-facing "
                      "prose, with no crypto API symbol anywhere. Documentation about a weak hash "
                      "is not use of a weak hash.",
            arch="x86_64",
            tags=["negative", "anti-fp", "crypto"],
        ),
        Fixture(
            "pe_compressed_resources.exe",
            _pe(synth.FULLY_HARDENED,
                imports={"kernel32.dll": ["CreateFileW", "ReadFile", "WriteFile",
                                          "CloseHandle", "GetLastError", "HeapAlloc",
                                          "HeapFree", "GetModuleHandleW", "LoadLibraryW"]},
                rdata=b"Application resources\x00",
                extra=[synth.Section(".rsrc", bytes(range(256)) * 24, _TEXT)]),
            expected=PE_BASELINE | {"packing/high-entropy-resource-section-informational"},
            rationale="A high-entropy .rsrc (compressed icons and media) with a normal import "
                      "table is an installer, not a packed binary. It must stay an INFO indicator "
                      "and must not become a MEDIUM packing finding - the documented anti-FP rule.",
            arch="x86_64",
            tags=["negative", "anti-fp", "packing"],
        ),
        Fixture(
            "pe_packed.exe",
            _pe(synth.UNHARDENED, relocs_stripped=True,
                imports={"kernel32.dll": ["LoadLibraryA", "GetProcAddress"]},
                text=bytes(range(256)) * 12,
                rdata=bytes(range(256)) * 12),
            expected=PE_NO_MITIGATIONS | {"packing/likely-packed-obfuscated"},
            rationale="Two corroborating signals as the rule requires: high-entropy code/data "
                      "sections AND a two-import table resolving everything dynamically.",
            pair="pe_compressed_resources.exe",
            arch="x86_64",
            tags=["packing"],
        ),

        # ---------------------------------------------------------------- source -> sink noise
        Fixture(
            "pe_ordinary_program.exe",
            _pe(synth.FULLY_HARDENED,
                imports={"kernel32.dll": ["CreateFileW", "ReadFile", "WriteFile", "CloseHandle",
                                          "GetCommandLineW", "CreateProcessW", "LoadLibraryW"],
                         "msvcrt.dll": ["getenv", "memcpy", "strncpy", "sprintf", "malloc",
                                        "fopen"],
                         "ws2_32.dll": ["recv"]},
                rdata=b"Ready\x00"),
            expected=set(PE_BASELINE),
            rationale="A perfectly ordinary program: several untrusted input sources and several "
                      "dangerous sinks, with no evidence connecting any of them. The mitigation "
                      "findings are correct; anything source-to-sink is capability, not a lead. "
                      "This is the cartesian-explosion case - 4 sources x 8 sinks used to yield 32 "
                      "rows at confidence 0.40-0.55. Call sites: memcpy is called from two "
                      "functions, sprintf and CreateProcessW from one each; strncpy, "
                      "LoadLibraryW, malloc and fopen have no caller, so they stay unlocated.",
            arch="x86_64",
            tags=["negative", "anti-fp", "source-to-sink"],
            chains=ChainExpectation(max_rows=12, max_tier="capability", max_confidence=0.20),
            callsites={"memcpy": [("0x401234", "FUN_00401200"), ("0x4013a0", "FUN_00401380")],
                       "sprintf": [("0x401560", "FUN_00401500")],
                       "CreateProcessW": [("0x401720", "FUN_00401700")]},
        ),
        Fixture(
            "pe_bounded_string_api.exe",
            _pe(synth.FULLY_HARDENED,
                imports={"kernel32.dll": ["GetCommandLineW", "CreateFileW"],
                         "msvcrt.dll": ["strcpy", "strcpy_s", "strncpy_s", "snprintf"]},
                rdata=b"Config loaded\x00"),
            expected=set(PE_BASELINE),
            rationale="The unsafe symbol is imported alongside its bounded counterparts, which is "
                      "what a codebase mid-migration looks like. The chain must still be reported "
                      "- strcpy is genuinely there - but the mitigating symbols must be recorded "
                      "against it rather than ignored.",
            arch="x86_64",
            tags=["negative", "anti-fp", "source-to-sink"],
            chains=ChainExpectation(max_rows=8, max_confidence=0.20, expect_mitigations=True),
        ),

        # ---------------------------------------------------------------- PE32 (x86)
        # Client applications in this repository's own evidence are 32-bit (Delphi). PE32 has
        # its own optional header, its own LoadConfig layout and SafeSEH, which PE32+ has not.
        Fixture(
            "pe32_unhardened.exe",
            _pe(synth.UNHARDENED, relocs_stripped=True, machine=synth.MACHINE_I386,
                imports={"kernel32.dll": ["CreateFileA", "ReadFile", "WriteFile"]},
                rdata=b"Settings saved successfully\x00"),
            expected=set(PE32_NO_MITIGATIONS),
            rationale="A 32-bit image with every DllCharacteristics bit clear, relocations "
                      "stripped and no LoadConfig: DEP, ASLR, /GS, CFG and SafeSEH are all absent "
                      "and it is unsigned. High-entropy ASLR is a 64-bit property and must not be "
                      "reported on a PE32.",
            pair="pe32_hardened.exe",
            arch="x86",
            tags=["mitigations", "pe32"],
        ),
        Fixture(
            "pe32_hardened.exe",
            _pe(synth.HARDENED_32, machine=synth.MACHINE_I386,
                load_config=synth.LoadConfig(security_cookie=True, seh_handlers=3),
                imports={"kernel32.dll": ["CreateFileA", "ReadFile"]},
                rdata=b"Settings saved successfully\x00"),
            expected=set(PE32_BASELINE),
            rationale="DEP, ASLR and CFG are declared, and the 32-bit LoadConfig carries a /GS "
                      "security cookie and a three-entry SafeSEH handler table. Only the missing "
                      "Authenticode signature is a correct finding.",
            arch="x86",
            tags=["negative", "mitigations", "pe32"],
        ),

        # ---------------------------------------------------------------- .NET (W4-5 slice 1)
        # csc writes HIGH_ENTROPY_VA | DYNAMICBASE | NX_COMPAT | NO_SEH and no LoadConfig. An
        # IL-only assembly has no native code, so a missing /GS cookie, CFG or SafeSEH table is
        # not a gap in it; a C++/CLI mixed-mode assembly has native code and is audited as such.
        Fixture(
            "pe_dotnet_il_only.exe",
            _pe(synth.HIGH_ENTROPY_VA | synth.DYNAMIC_BASE | synth.NX_COMPAT | synth.NO_SEH,
                imports={"mscoree.dll": ["_CorExeMain"]},
                rdata=b"Invoice exported\x00",
                clr=synth.CLRHeader(flags=synth.COMIMAGE_FLAGS_ILONLY)),
            expected={"hardening/authenticode-signature"},
            rationale="An IL-only .NET assembly (CLR header with COMIMAGE_FLAGS_ILONLY) with DEP, "
                      "ASLR and high-entropy ASLR declared. Its machine code comes from the JIT, "
                      "not from a C/C++ compiler, so the absent /GS cookie and CFG are not gaps: "
                      "until W4-5 both were reported. Only the missing signature is a finding.",
            arch="x86_64",
            tags=["negative", "anti-fp", "mitigations", "dotnet"],
        ),
        Fixture(
            "pe_dotnet_mixed_mode.exe",
            _pe(synth.HIGH_ENTROPY_VA | synth.DYNAMIC_BASE | synth.NX_COMPAT | synth.NO_SEH,
                imports={"mscoree.dll": ["_CorExeMain"]},
                rdata=b"Invoice exported\x00",
                clr=synth.CLRHeader(flags=0)),
            expected={"hardening/stack-canary-gs", "hardening/control-flow-guard",
                      "hardening/authenticode-signature"},
            rationale="The same assembly built as C++/CLI mixed mode: the CLR header is there but "
                      "COMIMAGE_FLAGS_ILONLY is clear, so the image carries native code and the "
                      "absent /GS cookie and CFG are real gaps. A CLR header alone must not "
                      "silence the native-code audit.",
            pair="pe_dotnet_il_only.exe",
            arch="x86_64",
            tags=["mitigations", "dotnet"],
        ),
        Fixture(
            "pe32_dotnet_il_only_no_aslr.exe",
            _pe(synth.NX_COMPAT | synth.NO_SEH, machine=synth.MACHINE_I386,
                imports={"mscoree.dll": ["_CorExeMain"]},
                rdata=b"Invoice exported\x00",
                clr=synth.CLRHeader(flags=synth.COMIMAGE_FLAGS_ILONLY)),
            expected={"hardening/aslr-dynamicbase", "hardening/authenticode-signature"},
            rationale="A 32-bit IL-only assembly (AnyCPU) without DYNAMICBASE: ASLR is a property "
                      "of the image and its absence is still a finding, as is the signature. /GS, "
                      "CFG and SafeSEH are native-code properties and stay silent; before W4-5 "
                      "the three were reported.",
            arch="x86",
            tags=["anti-fp", "mitigations", "dotnet", "pe32"],
        ),

        # ---------------------------------------------------------------- load surface (W4-5)
        Fixture(
            "pe_load_surface.exe",
            _pe(synth.FULLY_HARDENED,
                imports={"kernel32.dll": ["CreateFileW", "ReadFile"],
                         "VERSION.dll": ["GetFileVersionInfoW", "VerQueryValueW"]},
                delay_imports={"WINHTTP.dll": ["WinHttpOpen", "WinHttpConnect"]},
                rdata=b"Checking for updates\x00"),
            expected=PE_BASELINE | {_LOAD_SURFACE},
            rationale="VERSION.dll (imported) and WINHTTP.dll (delay-loaded) are System32 DLLs "
                      "that are not KnownDLLs, so the loader looks for them in the application "
                      "directory first: one INFO lead naming both descriptors and their file "
                      "offsets. It is not a vulnerability until the directory is shown to be "
                      "writable by a non-administrator, so INFO and INDICATOR are its ceiling.",
            pair="pe_load_surface_known_only.exe",
            arch="x86_64",
            tags=["load-surface"],
        ),
        Fixture(
            "pe_load_surface_known_only.exe",
            _pe(synth.FULLY_HARDENED,
                imports={"kernel32.dll": ["CreateFileW", "ReadFile"],
                         "USER32.dll": ["MessageBoxW"],
                         "api-ms-win-crt-runtime-l1-1-0.dll": ["_initterm"]},
                delay_imports={"SHELL32.dll": ["SHGetKnownFolderPath"]},
                rdata=b"Checking for updates\x00"),
            expected=set(PE_BASELINE),
            rationale="The near miss: KnownDLLs (kernel32, user32, and shell32 delay-loaded, in "
                      "any letter case) and an API set contract, which the loader maps through "
                      "its schema and never searches for. Nothing here is looked up in the "
                      "application directory, so silence is correct.",
            arch="x86_64",
            tags=["negative", "anti-fp", "load-surface"],
        ),

        # ---------------------------------------------------------------- hardcoded secrets
        # Secret-shaped values are written as adjacent literals (tests/test_no_secret_literals.py).
        Fixture(
            "pe_hardcoded_db_password.exe",
            _pe(synth.FULLY_HARDENED,
                imports={"odbc32.dll": ["SQLAllocHandle", "SQLDriverConnectW", "SQLExecDirectW"],
                         "kernel32.dll": ["CreateFileW", "ReadFile"]},
                rdata=b"Driver={SQL Server};Server=db01.billing.local;Database=Billing;"
                      b"Uid=svc_billing;Pwd=" b"Tr0ub4dor&3x;\x00"
                      b"Invoice exported\x00"),
            expected=PE_BASELINE | {"hardcoded-secret/connection-string", _LOAD_SURFACE},
            rationale="A thick client that imports an ODBC connect API and carries an ODBC "
                      "connection string with a literal password: one embedded database "
                      "credential (CWE-798), so one finding. A second finding for the password "
                      "inside the same connection string is a duplicate the analyst has to merge, "
                      "and counts as a false positive. odbc32.dll is not a KnownDLL, so it is "
                      "load surface (an INFO lead, W4-5).",
            pair="pe_password_ui_label.exe",
            arch="x86_64",
            tags=["secrets"],
        ),
        Fixture(
            "pe_password_ui_label.exe",
            _pe(synth.FULLY_HARDENED,
                imports={"user32.dll": ["GetWindowTextW", "SetWindowTextW"],
                         "odbc32.dll": ["SQLAllocHandle", "SQLDriverConnectW"]},
                rdata=b"User name:\x00Password:\x00Remember my password\x00"
                      b"The password is incorrect. Try again.\x00"),
            expected=PE_BASELINE | {_LOAD_SURFACE},
            rationale="The anti-false-positive twin: a login dialog's labels and messages - "
                      "'Password:' followed by the next NUL-terminated UI string - and no value "
                      "anywhere. A label is not a credential, so no secret finding may appear. "
                      "Its odbc32.dll import is load surface (an INFO lead, W4-5).",
            pair="pe_hardcoded_db_password.exe",
            arch="x86_64",
            tags=["negative", "anti-fp", "secrets"],
        ),
        # R2-25c: an unquoted value followed by more words in the same C string is a message.
        Fixture(
            "pe_hardcoded_service_password.exe",
            _pe(synth.FULLY_HARDENED,
                imports={"advapi32.dll": ["LogonUserW"]},
                rdata=b"Backup service starting\x00"
                      b"user=svc_backup password=" b"Bkp#2024!x" b" mode=full\x00"),
            expected=PE_BASELINE | {"hardcoded-secret/plaintext-password"},
            rationale="A service that logs on with a literal password: `password=<value>` "
                      "followed, in the same C string, by another `key=value` pair. One embedded "
                      "credential (CWE-798), so one finding: the pair after the value must not "
                      "read as prose.",
            pair="pe_password_policy_message.exe",
            arch="x86_64",
            tags=["secrets"],
        ),
        Fixture(
            "pe_password_policy_message.exe",
            _pe(synth.FULLY_HARDENED,
                imports={"user32.dll": ["SetWindowTextW", "MessageBoxW"],
                         "advapi32.dll": ["LogonUserW"]},
                rdata=b"User name:\x00Password: must be at least 8 characters\x00"
                      b"Password: Enter the password you were given\x00"
                      b"Passwd: does not match the confirmation\x00"),
            expected=set(PE_BASELINE),
            rationale="The anti-false-positive twin: a password-policy dialog whose messages put "
                      "one word after 'Password:' and then more words in the same C string "
                      "('must be at least 8 characters'). That is a UI message, not a credential "
                      "with 'must' as its value, so no secret finding may appear.",
            pair="pe_hardcoded_service_password.exe",
            arch="x86_64",
            tags=["negative", "anti-fp", "secrets"],
        ),

        # ---------------------------------------------------------------- kernel driver
        Fixture(
            "sys_minimal_driver.sys",
            _pe(synth.FULLY_HARDENED, subsystem=synth.SUBSYSTEM_NATIVE,
                imports={"ntoskrnl.exe": ["IoCreateDevice", "IoCreateSymbolicLink",
                                          "IoDeleteDevice", "IoDeleteSymbolicLink",
                                          "IofCompleteRequest", "RtlInitUnicodeString",
                                          "ExAllocatePoolWithTag", "ExFreePoolWithTag",
                                          "ProbeForRead", "memcpy"]},
                rdata="\\Device\\RetraceBench\x00".encode("utf-16-le")),
            expected=set(PE_BASELINE),
            rationale="A native-subsystem image importing only ntoskrnl.exe, with DEP, ASLR and "
                      "CFG declared: the static path legitimately reports the absent /GS cookie "
                      "and the missing signature (which a driver needs in order to load) and "
                      "nothing more. A user-mode finding (packing on a small import table, a "
                      "secret or crypto match on kernel API names) would be a false positive. "
                      "memcpy is a sink with no caller declared, so nothing may be located.",
            arch="x86_64",
            tags=["negative", "driver"],
        ),

        # ---------------------------------------------------------------- driver IOCTLs (W4-5)
        Fixture(
            "sys_ioctl_method_neither.sys",
            _pe(synth.FULLY_HARDENED, subsystem=synth.SUBSYSTEM_NATIVE,
                imports={"ntoskrnl.exe": _DRIVER_IMPORTS},
                text=synth.ioctl_dispatch([0x222000, 0x222004, 0x22200B]),
                rdata="\\Device\\RetraceBench\x00\\DosDevices\\RetraceBench\x00"
                      .encode("utf-16-le")),
            expected=PE_BASELINE | {"kernel-ioctl/method-neither-ioctl-0x0022200b"},
            rationale="A driver that creates a device and a DOS symbolic link and dispatches "
                      "three vendor IOCTLs of FILE_DEVICE_UNKNOWN as a compare chain. 0x0022200B "
                      "is METHOD_NEITHER with FILE_ANY_ACCESS: its handler receives raw user "
                      "pointers. One HYPOTHESIS (CWE-781) at its compare's RVA; the two "
                      "METHOD_BUFFERED codes are not findings.",
            pair="sys_ioctl_buffered.sys",
            arch="x86_64",
            tags=["driver"],
        ),
        Fixture(
            "sys_ioctl_buffered.sys",
            _pe(synth.FULLY_HARDENED, subsystem=synth.SUBSYSTEM_NATIVE,
                imports={"ntoskrnl.exe": _DRIVER_IMPORTS},
                text=(synth.ioctl_dispatch([0x222000, 0x222004, 0x222008])
                      + synth.ioctl_dispatch([0xC0000003, 0xC000000F, 0xC0000023])
                      + synth.ioctl_dispatch([0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD])),
                rdata="\\Device\\RetraceBench\x00\\DosDevices\\RetraceBench\x00"
                      .encode("utf-16-le")),
            expected=set(PE_BASELINE),
            rationale="The near miss: the same dispatch with three METHOD_BUFFERED codes, plus "
                      "two compare chains every driver has that are not IOCTLs: NTSTATUS values "
                      "(STATUS_INVALID_INFO_CLASS is METHOD_NEITHER by its bits, function 0) and "
                      "-1, -2, -3 (DeviceType 0xFFFF). No METHOD_NEITHER code is dispatched, so "
                      "silence is correct.",
            arch="x86_64",
            tags=["negative", "anti-fp", "driver"],
        ),

        Fixture(
            "sys_ioctl_lookalikes.sys",
            _pe(synth.FULLY_HARDENED, subsystem=synth.SUBSYSTEM_NATIVE,
                imports={"ntoskrnl.exe": _DRIVER_IMPORTS},
                text=(_RIP_RELATIVE_LOOKALIKES
                      + synth.ioctl_dispatch([0x8041FFFB, 0x8041FFFF])
                      + synth.ioctl_dispatch([0xFEEDFACF, 0xFEEDFACE])
                      + synth.ioctl_dispatch([0x7379654B, 0x7379654F])),
                rdata="\\Device\\RetraceBench\x00".encode("utf-16-le")),
            expected=set(PE_BASELINE),
            rationale="Byte sequences of real x64 code that read as METHOD_NEITHER compares "
                      "followed by a branch: RIP-relative mov/lea/cmp whose ModRM is 0x3D or "
                      "0x2D (the dword is a displacement), a negative constant (0x8041FFFB is "
                      "function 0xFFE), the Mach-O magic 0xFEEDFACF and two printable pool tags "
                      "('Keys', 'Oeys'). None is an IOCTL, so silence is correct.",
            arch="x86_64",
            tags=["negative", "anti-fp", "driver"],
        ),

        # ---------------------------------------------------------------- ELF
        Fixture(
            "elf_hardened",
            _elf(pie=True, nx=True, relro=True, bind_now=True,
                 strings=b"Configuration loaded\x00"),
            expected=set(ELF_BASELINE),
            rationale="PIE, NX via a non-executable GNU_STACK, and RELRO with BIND_NOW.",
            arch="x86_64",
            tags=["negative", "mitigations", "elf"],
        ),
        Fixture(
            "elf_unhardened",
            _elf(pie=False, nx=False, relro=False, bind_now=False,
                 strings=b"Configuration loaded\x00"),
            expected=set(ELF_NO_MITIGATIONS),
            rationale="ET_EXEC, an executable GNU_STACK and no GNU_RELRO segment.",
            pair="elf_hardened",
            arch="x86_64",
            tags=["mitigations", "elf"],
        ),
        Fixture(
            "elf_runpath_relative",
            _elf(pie=True, nx=True, relro=True, bind_now=True,
                 runpath="$ORIGIN/../lib:lib:/tmp/plugins",
                 strings=b"__stack_chk_fail\x00__memcpy_chk\x00Plugin host ready\x00"),
            expected={_SEARCH_PATH},
            rationale="A hardened PIE whose DT_RUNPATH holds '$ORIGIN/../lib' (safe: the binary's "
                      "own directory), 'lib' (relative: the caller's working directory) and "
                      "'/tmp/plugins' (any local user can create it). One HYPOTHESIS (CWE-426) "
                      "naming both unsafe elements and the dynamic entry's file offset.",
            pair="elf_runpath_origin",
            arch="x86_64",
            tags=["elf", "search-path"],
        ),
        Fixture(
            "elf_runpath_origin",
            _elf(pie=True, nx=True, relro=True, bind_now=True,
                 runpath="$ORIGIN/../lib:${ORIGIN}/plugins:/opt/vendor/lib",
                 rpath="lib:/tmp",
                 strings=b"__stack_chk_fail\x00__memcpy_chk\x00Plugin host ready\x00"),
            expected=set(),
            rationale="The near miss: DT_RUNPATH holds only $ORIGIN-relative and absolute "
                      "root-owned directories. The DT_RPATH beside it is unsafe ('lib', '/tmp') "
                      "but the loader ignores DT_RPATH when DT_RUNPATH is set, so silence is "
                      "correct.",
            arch="x86_64",
            tags=["negative", "anti-fp", "elf", "search-path"],
        ),
        Fixture(
            "elf_runpath_glued_origin",
            _elf(pie=True, nx=True, relro=True, bind_now=True,
                 runpath="$ORIGIN/../lib:/tmp$ORIGIN:/var/tmp${ORIGIN}/lib",
                 strings=b"__stack_chk_fail\x00__memcpy_chk\x00Plugin host ready\x00"),
            expected={_SEARCH_PATH},
            rationale="A hardened PIE whose only unsafe DT_RUNPATH elements glue $ORIGIN after a "
                      "world-writable directory: '/tmp$ORIGIN' and '/var/tmp${ORIGIN}/lib'. "
                      "Without secure execution glibc substitutes the binary's directory, which "
                      "is absolute, so a binary in /opt/app/bin searches /tmp/opt/app/bin and "
                      "/var/tmp/opt/app/bin/lib, which any local user can create; in secure "
                      "execution the elements are dropped. One HYPOTHESIS (CWE-426).",
            pair="elf_runpath_glued_dst",
            arch="x86_64",
            tags=["elf", "search-path"],
        ),
        Fixture(
            "elf_runpath_glued_dst",
            _elf(pie=True, nx=True, relro=True, bind_now=True,
                 runpath="$ORIGIN/../lib:/tmp$LIB:/tmp${PLATFORM}/plugins:/opt/app$ORIGIN:"
                         "/tmp$ORIGINAL",
                 strings=b"__stack_chk_fail\x00__memcpy_chk\x00Plugin host ready\x00"),
            expected=set(),
            rationale="The near miss: '/tmp$LIB' and '/tmp${PLATFORM}/plugins' glue tokens that "
                      "glibc expands to relative names (lib64, x86_64), so they name /tmplib64 "
                      "and /tmpx86_64/plugins at the root, which only root can create; "
                      "'/opt/app$ORIGIN' is /opt/app/opt/app/bin; '$ORIGINAL' is not a token, so "
                      "'/tmp$ORIGINAL' is a literal root-level directory. Silence is correct.",
            arch="x86_64",
            tags=["negative", "anti-fp", "elf", "search-path"],
        ),
        Fixture(
            "elf_arm_hardened",
            _elf(machine=synth.EM_ARM, bits=32, pie=True, nx=True, relro=True, bind_now=True,
                 strings=b"__stack_chk_fail\x00__memcpy_chk\x00Sensor daemon ready\x00"),
            expected=set(),
            rationale="A 32-bit ARM (EABI5) embedded binary built PIE, with a non-executable "
                      "GNU_STACK, RELRO and BIND_NOW, linking __stack_chk_fail and a FORTIFY "
                      "__memcpy_chk. Every mitigation the audit checks is present: the correct "
                      "answer is silence.",
            arch="ARM",
            tags=["negative", "mitigations", "elf", "arm"],
        ),
        Fixture(
            "elf_arm_unhardened",
            _elf(machine=synth.EM_ARM, bits=32, pie=False, nx=False, relro=False, bind_now=False,
                 strings=b"Sensor daemon ready\x00"),
            expected=set(ELF_NO_MITIGATIONS),
            rationale="The same 32-bit ARM target as ET_EXEC with an executable GNU_STACK, no "
                      "GNU_RELRO and neither canary nor FORTIFY symbols: the five ELF mitigation "
                      "gaps, read from the 32-bit program-header layout.",
            pair="elf_arm_hardened",
            arch="ARM",
            tags=["mitigations", "elf", "arm"],
        ),

        # ---------------------------------------------------------------- robustness / negatives
        Fixture(
            "malformed_truncated_pe.exe",
            lambda: synth.build_pe(synth.PESpec(imports={"kernel32.dll": ["CreateFileW"]},
                                                sections=[synth.Section(".text", b"\x90" * 600,
                                                                        _CODE)]))[:96],
            expected=set(),
            rationale="An MZ header and nothing coherent after it. The analyzers must decline it "
                      "without crashing and without inventing findings from the wreckage.",
            tags=["malformed", "robustness"],
        ),
        # R2-25d: a program-header table cut short by the end of the file.
        Fixture(
            "malformed_truncated_elf",
            lambda: synth.build_elf(synth.ELFSpec(pie=False, nx=False, relro=False,
                                                  bind_now=False,
                                                  strings=b"Sensor daemon ready\x00"))[:122],
            expected={"hardening/pie"},
            rationale="An ET_EXEC ELF64 whose second program header (GNU_STACK) is cut off by "
                      "the end of the file, two bytes into its type. The ELF header still says "
                      "ET_EXEC, so the missing PIE is a fact; "
                      "GNU_STACK and GNU_RELRO may be in the part that is gone, and the canary "
                      "and FORTIFY symbols too, so NX, RELRO, canary and FORTIFY are a coverage "
                      "gap, not findings. Until R2-25d the unbounded header loop raised and the "
                      "whole audit failed, so even PIE was lost.",
            arch="x86_64",
            tags=["malformed", "robustness", "mitigations", "elf"],
        ),
        # R2-25d fix round 1 (S4): headers whole, file cut before its symbols.
        Fixture(
            "malformed_cut_elf_symbols",
            lambda: synth.build_elf(synth.ELFSpec(
                pie=True, nx=True, relro=True, bind_now=True,
                strings=b"Sensor daemon ready\x00" + b"\x00" * 64
                        + b"__stack_chk_fail\x00__memcpy_chk\x00"))[:-34],
            expected=set(),
            rationale="A hardened ELF64 (PIE, non-executable GNU_STACK, RELRO) that links "
                      "__stack_chk_fail and __memcpy_chk, cut just before those two names. The "
                      "program headers are whole, but the PT_LOAD segment runs past the end of "
                      "the file, so the missing canary and FORTIFY symbols may be in the part "
                      "that is gone: a coverage gap, not two missing-mitigation findings.",
            arch="x86_64",
            tags=["malformed", "robustness", "mitigations", "elf"],
        ),
        Fixture(
            "malformed_header_only.bin",
            lambda: b"MZ" + bytes(range(256)) * 2,
            expected=set(),
            rationale="A magic number followed by noise. Same contract as above.",
            tags=["malformed", "robustness"],
        ),
        Fixture(
            "negative_plain_text.txt",
            lambda: (b"ReTrace benchmark corpus\n"
                     b"This file is plain text and contains no binary structure at all.\n") * 40,
            expected=set(),
            rationale="A non-binary file must produce nothing. Any finding here is pure noise.",
            tags=["negative", "robustness"],
        ),
        Fixture(
            "negative_empty.bin",
            lambda: b"",
            expected=set(),
            rationale="Zero bytes. The degenerate input every parser eventually meets.",
            tags=["negative", "robustness"],
        ),
    ] + trace_fixtures()


# --------------------------------------------------------------------------- traces (W4-3)
def _procmon(*groups: list[traces.Event]) -> Callable[[], bytes]:
    events = [ev for group in groups for ev in group]
    return lambda: traces.procmon_xml(events)


def _pcap(segments: list[traces.Segment], **kw) -> Callable[[], bytes]:
    return lambda: traces.pcap(segments, **kw)


#: Documentation addresses (RFC 5737) for the servers in the pcap fixtures.
_WEB = (198, 51, 100, 7)
_OCSP = (198, 51, 100, 20)
_CRL = (198, 51, 100, 21)
_NCSI = (198, 51, 100, 22)
_FTP = (203, 0, 113, 5)
_TLS = (203, 0, 113, 9)
_TEMP_DLL = "C:\\Users\\v\\AppData\\Local\\Temp\\AppUpdate\\helper.dll"


def trace_fixtures() -> list[Fixture]:
    """Procmon and pcap fixtures, each rule with a positive and a near-miss. Ground truth is the
    vulnerability the trace shows for the TARGET, not every pattern a rule could match."""
    t = traces
    seg = t.Segment
    return [
        # ---------------------------------------------------------------- Procmon: scope
        Fixture(
            "procmon_benign_unscoped.xml",
            _procmon(t.target_start(), t.loader_probes(),
                     [t.Event("app.exe", 1234, "ReadFile", t.APP_DIR + "\\settings.json"),
                      t.Event("app.exe", 1234, "TCP Connect",
                              "192.0.2.10:50410 -> 198.51.100.7:https")],
                     t.unrelated_processes()),
            expected=set(),
            rationale="A benign target in Program Files captured without a Procmon filter: the "
                      "loader's normal NAME NOT FOUND probes in its own admin-only directory, "
                      "then System32 loads; and five unrelated processes (Defender writing "
                      "mpcache-token.bin, Teams reading its roaming settings, explorer starting "
                      "cmd.exe, Chrome connecting, a service loading a ProgramData DLL). None of "
                      "it is a weakness of the target. Before W4-3 this trace produced six "
                      "findings, four HIGH.",
            tags=["negative", "anti-fp", "procmon", "trace"],
            kind="procmon", scope="app.exe",
        ),
        Fixture(
            "procmon_comspec_environment.xml",
            _procmon(t.target_start(environment=t.FULL_ENVIRONMENT), t.loader_probes(),
                     [t.Event("app.exe", 1234, "Process Create", t.APP_DIR + "\\helper.exe",
                              detail='PID: 2222, Command line: "' + t.APP_DIR
                                     + '\\helper.exe" --sync'),
                      t.Event("helper.exe", 2222, "Process Start", "",
                              detail="Parent PID: 1234, Command line: helper.exe --sync, "
                                     "Current directory: " + t.APP_DIR + "\\, Environment: "
                                     + t.FULL_ENVIRONMENT)]),
            expected=set(),
            rationale="A benign target with the environment every Windows process has: its "
                      "Process Start lists ComSpec=C:\\Windows\\system32\\cmd.exe and the "
                      "PowerShell module path, and it starts its own helper (not an "
                      "interpreter). Nothing launches a command interpreter. Before batch 21 the "
                      "ComSpec value in the environment block read as a launch of cmd.exe "
                      "(procmon.command.spawn, CWE-78).",
            pair="procmon_command_spawn.xml",
            tags=["negative", "anti-fp", "procmon", "trace"],
            kind="procmon", scope="app.exe",
        ),
        Fixture(
            "procmon_command_spawn.xml",
            _procmon(t.target_start(environment=t.FULL_ENVIRONMENT), t.loader_probes(),
                     [t.Event("app.exe", 1234, "Process Create",
                              "C:\\Windows\\System32\\cmd.exe",
                              detail="PID: 2400, Command line: cmd.exe /c update.bat"),
                      t.Event("cmd.exe", 2400, "Process Start", "",
                              detail="Parent PID: 1234, Command line: cmd.exe /c update.bat, "
                                     "Current directory: " + t.APP_DIR + "\\, Environment: "
                                     + t.FULL_ENVIRONMENT)]),
            expected={"procmon/command-spawn"},
            rationale="The same target and environment, and the target starting cmd.exe /c "
                      "update.bat: a command interpreter launched by the target, the sink a "
                      "command injection needs. One finding, citing the Process Create event; "
                      "cmd.exe's own Process Start (ComSpec in its environment) adds nothing.",
            pair="procmon_comspec_environment.xml",
            tags=["procmon", "trace"],
            kind="procmon", scope="app.exe",
        ),
        Fixture(
            "procmon_dll_from_temp.xml",
            _procmon(t.target_start(), t.loader_probes(),
                     [t.Event("app.exe", 1234, "Load Image", _TEMP_DLL,
                              detail="Image Base: 0x10000000, Image Size: 0x8000")],
                     t.unrelated_processes()),
            expected={"procmon/dll-hijack-writable"},
            rationale="The same capture, plus the target loading helper.dll from its user's "
                      "Temp directory: code a local user can replace runs in the target. One "
                      "finding, citing that event; the unrelated processes stay silent.",
            pair="procmon_dll_from_temp_other_process.xml",
            tags=["procmon", "trace"],
            kind="procmon", scope="app.exe",
        ),
        Fixture(
            "procmon_dll_from_temp_other_process.xml",
            _procmon(t.target_start(), t.loader_probes(),
                     [t.Event("updater.exe", 2900, "Load Image", _TEMP_DLL,
                              detail="Image Base: 0x10000000, Image Size: 0x8000")]),
            expected=set(),
            rationale="The near miss: the identical Temp DLL load, but by updater.exe, a process "
                      "the target did not start (its parent is not in the trace). It is not "
                      "the target's behaviour, so it is not the target's finding.",
            tags=["negative", "anti-fp", "procmon", "trace"],
            kind="procmon", scope="app.exe",
        ),
        Fixture(
            "procmon_child_dll_from_temp.xml",
            _procmon(t.target_start(),
                     [t.Event("app.exe", 1234, "Process Create",
                              t.APP_DIR + "\\helper.exe",
                              detail='PID: 2222, Command line: "helper.exe" --sync'),
                      t.Event("helper.exe", 2222, "Process Start", "",
                              detail="Parent PID: 1234, Command line: helper.exe --sync, "
                                     "Current directory: C:\\Program Files\\App\\, Environment: ;"),
                      t.Event("helper.exe", 2222, "Load Image", _TEMP_DLL,
                              detail="Image Base: 0x10000000, Image Size: 0x8000")]),
            expected={"procmon/dll-hijack-writable"},
            rationale="The target starts helper.exe (Process Create, PID 2222), which loads the "
                      "Temp DLL. A child the target started is part of the target, followed by "
                      "PID; the scope must not stop at the process name.",
            tags=["procmon", "trace"],
            kind="procmon", scope="app.exe",
        ),
        # ---------------------------------------------------------------- Procmon: writable dirs
        Fixture(
            "procmon_dll_from_programdata.xml",
            _procmon(t.target_start(),
                     [t.Event("app.exe", 1234, "Load Image",
                              "C:\\ProgramData\\Vendor\\Plugins\\export.dll",
                              detail="Image Base: 0x10000000, Image Size: 0x8000",
                              user="NT AUTHORITY\\SYSTEM", integrity="System")]),
            expected={"procmon/dll-hijack-writable"},
            rationale="The target, running as SYSTEM, loads a plug-in from a vendor folder under "
                      "ProgramData, where standard users may create files by default: the "
                      "classic local privilege-escalation plant. Reported for the analyst to "
                      "confirm the folder's ACL (an installer may have locked it).",
            pair="procmon_dll_defender_platform.xml",
            tags=["procmon", "trace"],
            kind="procmon", scope="app.exe",
        ),
        Fixture(
            "procmon_dll_defender_platform.xml",
            _procmon(t.target_start(),
                     [t.Event("app.exe", 1234, "Load Image",
                              "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\"
                              "4.18.24090.11-0\\MpOav.dll",
                              detail="Image Base: 0x7ffb30000000, Image Size: 0x40000"),
                      t.Event("app.exe", 1234, "Load Image",
                              "C:\\Program Files\\App\\Temp\\codec.dll",
                              detail="Image Base: 0x10000000, Image Size: 0x8000")]),
            expected=set(),
            rationale="The near miss: every process that uses AMSI loads Defender's MpOav.dll "
                      "from its platform directory under ProgramData, which only SYSTEM and "
                      "administrators can write; and a Temp folder inside Program Files is the "
                      "vendor's, not the user's. Neither directory is user-writable. Before the "
                      "W4-3 fix round the first was a HIGH (and a CONFIRMED_DYNAMIC lead).",
            tags=["negative", "anti-fp", "procmon", "trace"],
            kind="procmon", scope="app.exe",
        ),
        # ---------------------------------------------------------------- Procmon: search order
        Fixture(
            "procmon_dll_probe_writable.xml",
            _procmon(t.target_start(name="setup.exe", image="C:\\Users\\v\\Downloads\\setup.exe",
                                    cwd="C:\\Users\\v\\Downloads\\"),
                     t.loader_probes(name="setup.exe", app_dir="C:\\Users\\v\\Downloads")),
            expected={"procmon/dll-hijack-search"},
            rationale="An installer run from the user's Downloads directory probes there for "
                      "VERSION.dll, WINHTTP.dll and dwmapi.dll before System32: the classic "
                      "installer DLL-planting surface. One finding listing the probes.",
            pair="procmon_benign_unscoped.xml",
            tags=["procmon", "trace"],
            kind="procmon", scope="setup.exe",
        ),
        Fixture(
            "procmon_dll_probe_cwd.xml",
            _procmon(t.target_start(cwd="C:\\Users\\v\\Documents\\Projects\\"),
                     [t.Event("app.exe", 1234, "CreateFile",
                              "C:\\Users\\v\\Documents\\Projects\\dwmapi.dll", "NAME NOT FOUND",
                              "Desired Access: Read Attributes"),
                      t.Event("app.exe", 1234, "Load Image", "C:\\Windows\\System32\\dwmapi.dll")]),
            expected={"procmon/dll-hijack-search"},
            rationale="The target was started with a document folder as its current directory "
                      "and probes it for dwmapi.dll: a DLL planted next to a document is loaded "
                      "(binary planting). The probe is in the process's current directory, read "
                      "from its Process Start event. The benign capture is the near miss: there "
                      "the current directory is the admin-only install directory.",
            tags=["procmon", "trace"],
            kind="procmon", scope="app.exe",
        ),
        # ---------------------------------------------------------------- pcap: cleartext
        Fixture(
            "pcap_http_basic.pcap",
            _pcap(t.tcp_open(_WEB, 80) + [
                seg(t.CLIENT, _WEB, 50100, 80, t.http_request(
                    "GET", "/api/v1/profile", "api.vendor.example",
                    [("Authorization", "Basic " "c3ZjOmh1bnRlcjI=")])),
                seg(_WEB, t.CLIENT, 80, 50100, t.http_response("application/json", b"{}"))]),
            expected={"pcap/cleartext-http-auth", "pcap/cleartext-transport"},
            rationale="The client calls its API over plain HTTP with an Authorization: Basic "
                      "header: the credential is readable on the path (CWE-523), and so is the "
                      "rest of the exchange (CWE-319). Two findings citing frames 4 and 5.",
            pair="pcap_ocsp_only.pcap",
            tags=["pcap", "trace"],
            kind="pcap",
        ),
        Fixture(
            "pcap_ocsp_only.pcap",
            _pcap(t.tcp_open(_OCSP, 80, 50200) + [
                seg(t.CLIENT, _OCSP, 50200, 80, t.http_request(
                    "POST", "/", "ocsp.ca.example",
                    [("Content-Type", "application/ocsp-request")], b"\x30\x45" + b"\x00" * 8)),
                seg(_OCSP, t.CLIENT, 80, 50200,
                    t.http_response("application/ocsp-response", b"\x30\x82")),
                seg(t.CLIENT, _CRL, 50201, 80, t.http_request("GET", "/ca/root-g2.crl",
                                                              "crl3.ca.example")),
                seg(t.CLIENT, _NCSI, 50202, 80, t.http_request(
                    "GET", "/connecttest.txt", "www.msftconnecttest.com")),
                seg(t.CLIENT, _WEB, 50203, 80, flags=t.SYN)]
                + t.tcp_open(_TLS, 443, 50204)
                + [seg(t.CLIENT, _TLS, 50204, 443, t.tls_client_hello()),
                   seg(_TLS, t.CLIENT, 443, 50204, t.tls_server_hello(0x0303, 0xC02F)),
                   seg(t.CLIENT, _TLS, 50204, 443, t.tls_app_data())]),
            expected=set(),
            rationale="What every TLS client and the OS put on port 80: an OCSP request and "
                      "response, a CRL fetch, the Windows connectivity probe, and a bare SYN "
                      "with no payload; the application itself talks TLS 1.2. None is a "
                      "weakness of the target. Before W4-3 this was a HIGH CWE-319 finding.",
            tags=["negative", "anti-fp", "pcap", "trace"],
            kind="pcap",
        ),
        Fixture(
            "pcap_ocsp_host_then_basic.pcap",
            _pcap(t.tcp_open(_WEB, 80) + [
                seg(t.CLIENT, _WEB, 50100, 80, t.http_request(
                    "POST", "/", "ocsp.api.vendor.example",
                    [("Content-Type", "application/ocsp-request")], b"\x30\x45" + b"\x00" * 8)),
                seg(_WEB, t.CLIENT, 80, 50100,
                    t.http_response("application/ocsp-response", b"\x30\x82")),
                seg(t.CLIENT, _WEB, 50100, 80, t.http_request(
                    "GET", "/api/v1/admin", "api.vendor.example",
                    [("Authorization", "Basic " "c3ZjOmh1bnRlcjI=")]))]),
            expected={"pcap/cleartext-http-auth", "pcap/cleartext-transport"},
            rationale="One keep-alive connection: an OCSP-shaped request first, then the API "
                      "call with Basic credentials. The OCSP exclusion is per request, so the "
                      "first request's Host and Content-Type (the sender's words) neither hide "
                      "the credential nor the cleartext API exchange. Before the W4-3 fix round "
                      "the whole connection was excluded.",
            pair="pcap_ocsp_only.pcap",
            tags=["pcap", "trace"],
            kind="pcap",
        ),
        Fixture(
            "pcap_http_token_query_nsec.pcap",
            _pcap(t.tcp_open(_WEB, 80) + [
                seg(t.CLIENT, _WEB, 50100, 80, t.http_request(
                    "GET", "/api/v1/sync?user=ana&access_token=" "a1b2c3d4e5f6",
                    "api.vendor.example"))], nanoseconds=True),
            expected={"pcap/cleartext-secret-payload", "pcap/cleartext-transport"},
            rationale="A capture with nanosecond timestamps (magic a1b23c4d), which the decoder "
                      "used to reject: the client sends its access token in the query string of "
                      "a plain-HTTP request. The token marker is reported by name, never by "
                      "value.",
            pair="pcap_http_token_word.pcap",
            tags=["pcap", "trace"],
            kind="pcap",
        ),
        Fixture(
            "pcap_http_token_word.pcap",
            _pcap(t.tcp_open(_WEB, 80) + [
                seg(t.CLIENT, _WEB, 50100, 80, t.http_request(
                    "GET", "/docs/token-format.html", "help.vendor.example")),
                seg(_WEB, t.CLIENT, 80, 50100, t.http_response(
                    "text/html", b"<p>How password reset tokens work</p>"))]),
            expected={"pcap/cleartext-transport"},
            rationale="The near miss: plain HTTP (a real CWE-319 finding) whose path and page "
                      "mention 'token' and 'password' as words. A word is not a secret: no "
                      "key=value or header carries one.",
            tags=["anti-fp", "pcap", "trace"],
            kind="pcap",
        ),
        Fixture(
            "pcap_ftp_login.pcap",
            _pcap(t.tcp_open(_FTP, 21) + [
                seg(_FTP, t.CLIENT, 21, 50100, b"220 FTP ready\r\n"),
                seg(t.CLIENT, _FTP, 50100, 21, b"USER backup\r\n"),
                seg(_FTP, t.CLIENT, 21, 50100, b"331 Password required\r\n"),
                seg(t.CLIENT, _FTP, 50100, 21, b"PASS " b"Bkp-2024!\r\n")]),
            expected={"pcap/cleartext-credentials", "pcap/cleartext-transport"},
            rationale="The client logs on to its backup server over plain FTP: the PASS command "
                      "carries the password before any TLS (CWE-523), on a cleartext control "
                      "channel (CWE-319).",
            pair="pcap_ftp_auth_tls.pcap",
            tags=["pcap", "trace"],
            kind="pcap",
        ),
        Fixture(
            "pcap_ftp_auth_tls.pcap",
            _pcap(t.tcp_open(_FTP, 21) + [
                seg(_FTP, t.CLIENT, 21, 50100, b"220 FTP ready\r\n"),
                seg(t.CLIENT, _FTP, 50100, 21, b"AUTH TLS\r\n"),
                seg(_FTP, t.CLIENT, 21, 50100, b"234 Proceed with negotiation\r\n"),
                seg(t.CLIENT, _FTP, 50100, 21, t.tls_client_hello()),
                seg(_FTP, t.CLIENT, 21, 50100, t.tls_server_hello(0x0303, 0xC02F)),
                seg(t.CLIENT, _FTP, 50100, 21, t.tls_app_data())]),
            expected=set(),
            rationale="The near miss: the same server, but the client upgrades with AUTH TLS "
                      "before logging on, so USER and PASS travel inside TLS 1.2. Port 21 alone "
                      "is not a weakness.",
            tags=["negative", "anti-fp", "pcap", "trace"],
            kind="pcap",
        ),
        Fixture(
            "pcap_ftp_login_then_auth_tls.pcap",
            _pcap(t.tcp_open(_FTP, 21) + [
                seg(_FTP, t.CLIENT, 21, 50100, b"220 FTP ready\r\n"),
                seg(t.CLIENT, _FTP, 50100, 21, b"USER backup\r\n"),
                seg(t.CLIENT, _FTP, 50100, 21, b"PASS " b"Bkp-2024!\r\n"),
                seg(t.CLIENT, _FTP, 50100, 21, b"AUTH TLS\r\n"),
                seg(_FTP, t.CLIENT, 21, 50100, b"234 Proceed with negotiation\r\n"),
                seg(t.CLIENT, _FTP, 50100, 21, t.tls_client_hello()),
                seg(_FTP, t.CLIENT, 21, 50100, t.tls_server_hello(0x0303, 0xC02F))]),
            expected={"pcap/cleartext-credentials"},
            rationale="The client does switch to TLS, but only after USER and PASS: the "
                      "password crossed the path in clear (CWE-523), and the evidence names the "
                      "later AUTH TLS frame. The connection itself is not reported as cleartext "
                      "transport (it upgraded). Before the W4-3 fix round the upgrade hid the "
                      "login.",
            pair="pcap_ftp_auth_tls.pcap",
            tags=["pcap", "trace"],
            kind="pcap",
        ),
        # ---------------------------------------------------------------- pcap: TLS
        Fixture(
            "pcap_tls10.pcap",
            _pcap(t.tcp_open(_TLS, 443) + [
                seg(t.CLIENT, _TLS, 50100, 443, t.tls_client_hello()),
                seg(_TLS, t.CLIENT, 443, 50100, t.tls_server_hello(0x0301, 0x002F)),
                seg(t.CLIENT, _TLS, 50100, 443, t.tls_app_data())]),
            expected={"pcap/tls-weak-negotiation"},
            rationale="The server selects TLS 1.0 (RFC 8996 deprecates it) and the client "
                      "accepts: the session runs on a deprecated protocol version (CWE-757).",
            pair="pcap_tls13.pcap",
            tags=["pcap", "trace"],
            kind="pcap",
        ),
        Fixture(
            "pcap_tls13.pcap",
            _pcap(t.tcp_open(_TLS, 443) + [
                seg(t.CLIENT, _TLS, 50100, 443, t.tls_client_hello()),
                seg(_TLS, t.CLIENT, 443, 50100,
                    t.tls_server_hello(0x0303, 0x1301, selected=0x0304)),
                seg(t.CLIENT, _TLS, 50100, 443, t.tls_app_data())]),
            expected=set(),
            rationale="The near miss: TLS 1.3, selected through the supported_versions extension "
                      "while the legacy fields still say 0x0303 and the ClientHello's record "
                      "says 0x0301. Only the server's selection is negotiated.",
            tags=["negative", "anti-fp", "pcap", "trace"],
            kind="pcap",
        ),
        # ---------------------------------------------------------------- pcap: downloads
        Fixture(
            "pcap_http_update_exe.pcap",
            _pcap(t.tcp_open(_WEB, 80) + [
                seg(t.CLIENT, _WEB, 50100, 80, t.http_request(
                    "GET", "/releases/app-2.1-setup.exe", "update.vendor.example")),
                seg(_WEB, t.CLIENT, 80, 50100, t.http_response("application/x-msdownload",
                                                               b"MZ\x90\x00"))]),
            expected={"pcap/cleartext-download", "pcap/cleartext-transport"},
            rationale="The updater fetches its installer over plain HTTP: anyone on the path can "
                      "swap it (CWE-494 unless a signature is checked, which the capture cannot "
                      "show), on a cleartext channel (CWE-319).",
            pair="pcap_http_feed_json.pcap",
            tags=["pcap", "trace"],
            kind="pcap",
        ),
        Fixture(
            "pcap_http_feed_json.pcap",
            _pcap(t.tcp_open(_WEB, 80) + [
                seg(t.CLIENT, _WEB, 50100, 80, t.http_request(
                    "GET", "/releases/feed.json", "update.vendor.example")),
                seg(_WEB, t.CLIENT, 80, 50100, t.http_response("application/json", b"{}")),
                seg(t.CLIENT, _CRL, 50101, 80, t.http_request(
                    "GET", "/msdownload/update/v3/static/trustedr/en/authrootstl.cab",
                    "ctldl.windowsupdate.example"))]),
            expected={"pcap/cleartext-transport"},
            rationale="The near miss: the update feed itself over HTTP (a real CWE-319 finding) "
                      "but no executable fetched, and the OS's certificate trust list cabinet "
                      "(signed, certificate infrastructure) is not a download of code.",
            tags=["anti-fp", "pcap", "trace"],
            kind="pcap",
        ),
        # ---------------------------------------------------------------- pcap: robustness
        Fixture(
            "pcap_linktype_raw.pcap",
            _pcap([seg(t.CLIENT, _WEB, 50100, 80, t.http_request(
                "GET", "/", "api.vendor.example",
                [("Authorization", "Basic " "c3ZjOmh1bnRlcjI=")]))], linktype=101),
            expected=set(),
            rationale="A raw-IP capture (link type 101). The offline decoder reads Ethernet only, "
                      "so it must decline with a stated reason instead of reading IP headers as "
                      "MAC addresses and inventing or missing findings. tshark's audit covers it.",
            tags=["negative", "robustness", "pcap", "trace"],
            kind="pcap",
        ),
    ]


def pairs() -> dict[str, str]:
    """vulnerable -> patched, for the delta report."""
    out = {}
    for f in fixtures():
        if f.pair and "negative" not in f.tags:
            out[f.name] = f.pair
    return out
