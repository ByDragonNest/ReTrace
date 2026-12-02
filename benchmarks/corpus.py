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

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Set, Tuple

from . import synth

# A fully hardened PE still legitimately reports these two: the fixture carries no LoadConfig
# security cookie and no Authenticode signature, so "absent" is a correct reading of the bytes.
PE_BASELINE: Set[str] = {"hardening/stack-canary-gs", "hardening/authenticode-signature"}
PE_NO_MITIGATIONS: Set[str] = PE_BASELINE | {
    "hardening/dep-nx", "hardening/aslr-dynamicbase",
    "hardening/control-flow-guard", "hardening/high-entropy-aslr-64-bit",
}
ELF_BASELINE: Set[str] = {"hardening/stack-canary", "hardening/fortify-source"}
ELF_NO_MITIGATIONS: Set[str] = ELF_BASELINE | {
    "hardening/nx-gnu-stack", "hardening/pie", "hardening/relro",
}

#: A hardened 32-bit image declares DEP, ASLR and CFG, and carries a LoadConfig with a /GS cookie
#: and a SafeSEH table: what MSVC writes for x86 with its defaults. Only the signature is absent.
PE32_BASELINE: Set[str] = {"hardening/authenticode-signature"}
PE32_NO_MITIGATIONS: Set[str] = PE32_BASELINE | {
    "hardening/dep-nx", "hardening/aslr-dynamicbase", "hardening/stack-canary-gs",
    "hardening/control-flow-guard", "hardening/safeseh",
}

_TEXT = 0x40000040
_CODE = 0x60000020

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
TRUTH: Dict[str, Tuple[Any, ...]] = {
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
    "third-party-component/openssl-1-0-2k": ("CWE-1395", "LOW"),
    "third-party-component/openssl-3-0-13": ("CWE-1395", "LOW"),
    "weak-crypto/md5": ("CWE-328", "MEDIUM", "LOW"),
    "weak-crypto/rc4": ("CWE-327", "HIGH", "MEDIUM"),
    # Packing blocks analysis; it is not a weakness in the client's software, so neither packing
    # key has a CWE and neither is more than INFO (ReTrace reported "Likely packed / obfuscated"
    # as MEDIUM until W2-14).
    "packing/likely-packed-obfuscated": (None, "INFO"),
    "packing/high-entropy-resource-section-informational": (None, "INFO"),
    "hardcoded-secret/connection-string": ("CWE-798", "MEDIUM", "LOW"),
    "hardcoded-secret/plaintext-password": ("CWE-798", "MEDIUM", "LOW"),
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
    expected: Set[str]
    rationale: str
    pair: str = ""                      # vulnerable/patched partner, for delta reporting
    tags: List[str] = field(default_factory=list)
    chains: ChainExpectation = field(default_factory=ChainExpectation)
    #: Ground truth for call-site localisation: sink symbol -> [(call-site address, function)].
    #: The benchmark's stub-xref layer (`benchmarks/run.py`) answers xref queries from this, in
    #: Ghidra's own output format, plus decoy references that must NOT be located. A fixture that
    #: declares nothing must yield zero located rows.
    callsites: Dict[str, List[Tuple[str, str]]] = field(default_factory=dict)
    #: Per-fixture severity ceilings that differ from `TRUTH` (key -> band).
    expected_severity: Dict[str, str] = field(default_factory=dict)
    #: The architecture the mitigation audit must label the image with (`hardening` profile
    #: `arch`, printed in the report's mitigations heading), from the machine field the fixture
    #: was built with. "" for an input that is not a parseable PE or ELF image: no label may be
    #: reported. Graded by `metrics.grade_arch`; a wrong label is an architecture mismatch.
    arch: str = ""

    def truth(self) -> Dict[str, Tuple[Any, ...]]:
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


def fixtures() -> List[Fixture]:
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
            rationale="An end-of-life OpenSSL banner plus MD5 and RC4 API symbols - not bare "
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
                rdata=b"OpenSSL 3.0.13\x00EVP_sha256\x00EVP_aes_256_gcm\x00"),
            expected=PE_BASELINE | {"third-party-component/openssl-3-0-13"},
            rationale="The patched half of the pair: current OpenSSL, modern primitives, "
                      "mitigations on. The component is still inventoried (that is correct and "
                      "is LOW/HYPOTHESIS), but no weak-crypto finding may appear.",
            pair="pe_vulnerable_components.exe",
            arch="x86_64",
            tags=["components", "crypto", "negative"],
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
            expected=PE_BASELINE | {"hardcoded-secret/connection-string"},
            rationale="A thick client that imports an ODBC connect API and carries an ODBC "
                      "connection string with a literal password: one embedded database "
                      "credential (CWE-798), so one finding. A second finding for the password "
                      "inside the same connection string is a duplicate the analyst has to merge, "
                      "and counts as a false positive.",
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
            expected=set(PE_BASELINE),
            rationale="The anti-false-positive twin: a login dialog's labels and messages - "
                      "'Password:' followed by the next NUL-terminated UI string - and no value "
                      "anywhere. A label is not a credential, so no secret finding may appear.",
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
    ]


def pairs() -> Dict[str, str]:
    """vulnerable -> patched, for the delta report."""
    out = {}
    for f in fixtures():
        if f.pair and "negative" not in f.tags:
            out[f.name] = f.pair
    return out
