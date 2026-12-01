"""W2-14: the five static-path defects W2-11's benchmark fixtures exposed, one block per defect.

1. A "Password:" UI label followed by the next NUL-terminated string was a CWE-798 finding.
2. The `Pwd=` inside a reported connection string was reported again as a plaintext password.
3. A missing DEP/NX or NX (GNU_STACK) carried CWE-119; every other missing mitigation CWE-693.
4. The ELF audit labelled every 32-bit image x86 (it never read `e_machine`), and the label
   reaches the report's mitigations heading.
5. "Likely packed / obfuscated" was MEDIUM, so the report and the dashboard counted packing,
   an obstacle to analysis, as an unconfirmed vulnerability.

Secret-shaped inputs are adjacent string literals (tests/test_no_secret_literals.py). Nothing here
executes a binary: every input is bytes built in the test or by `benchmarks/synth.py`.
"""
from __future__ import annotations

import struct
import time
from pathlib import Path

import pytest

from benchmarks import corpus, metrics, synth
from reforge import cryptosec, hardening, static_analysis


def _fixture(name: str):
    return next(f for f in corpus.fixtures() if f.name == name)


def _analyze_fixture(name: str, tmp_path: Path):
    return static_analysis.analyze(str(_fixture(name).write(tmp_path)))


def _secret_types(data: bytes):
    return [s["type"] for s in cryptosec.scan(data)["secrets"]]


# --------------------------------------------------------------------------- 1. UI label
@pytest.mark.parametrize("sep", [b"\x00", b"\x01", b"\x1b", b"\x7f"])
def test_a_password_label_followed_by_a_control_byte_is_not_a_password(sep):
    """`Password:` then a control byte then the next string: the value class used to accept the
    control byte, so `\\0Remember` read as the value."""
    data = b"User name:\x00Password:" + sep + b"Remember my password\x00"
    assert "Plaintext password" not in _secret_types(data)


def test_an_api_key_label_followed_by_nul_is_not_a_key():
    """Same value class, same defect, on the `api_key=` / `secret_key:` pattern."""
    assert "API/secret key" not in _secret_types(b"API key:\x00Enter the key you were given\x00")
    assert "API/secret key" not in _secret_types(b"secret_key=\x00\x00\x00Generate\x00")


def test_a_password_value_is_still_found_and_ends_at_the_string_end():
    data = b"\x00\x00password=" b"hunter2hunter\x00Next string\x00"
    secrets = cryptosec.scan(data)["secrets"]
    assert [s["type"] for s in secrets] == ["Plaintext password"]
    assert secrets[0]["offset"] == 2
    # 9 + 13 bytes: the match stops at the NUL instead of running on into "\0Next".
    assert secrets[0]["evidence"].endswith("(22 char)"), secrets[0]["evidence"]
    keyed = cryptosec.scan(b"api_key=" b"abcdef0123456789\x00")["secrets"]
    assert [s["type"] for s in keyed] == ["API/secret key"]


def test_the_login_dialog_fixture_reports_no_secret(tmp_path):
    result = _analyze_fixture("pe_password_ui_label.exe", tmp_path)
    assert not [f for f in result["findings"] if f.get("vuln_type") == "hardcoded_secret"]


# --------------------------------------------------------------------------- 2. one credential
def test_the_db_password_fixture_reports_one_credential(tmp_path):
    result = _analyze_fixture("pe_hardcoded_db_password.exe", tmp_path)
    secrets = [f for f in result["findings"] if f.get("vuln_type") == "hardcoded_secret"]
    assert [f["title"] for f in secrets] == ["Hardcoded secret: Connection string"]
    assert secrets[0]["cwe"] == "CWE-798" and secrets[0]["severity"] == "LOW"
    data = _fixture("pe_hardcoded_db_password.exe").build()
    assert secrets[0]["location"] == cryptosec._ref(data.index(b"Server=db01"))


_CONN = b"Driver={SQL Server};Server=db01.local;Database=App;Uid=svc;Pwd=" b"S3cretValue1"


def test_a_password_outside_any_connection_string_is_still_reported():
    data = _CONN + b";\x00padding\x00password=" b"Another0ne\x00"
    secrets = cryptosec.scan(data)["secrets"]
    assert [s["type"] for s in secrets] == ["Plaintext password", "Connection string"]
    assert secrets[0]["offset"] == data.index(b"password=")


def test_a_repeated_connection_string_does_not_leak_its_password_as_a_second_finding():
    """The second copy is deduplicated as a connection string; its `Pwd=` must not come back as
    a plaintext password (its own redaction was never seen, so dedup would not stop it)."""
    data = _CONN + b";\x00\x00" + _CONN + b";\x00"
    assert _secret_types(data) == ["Connection string"]


def test_secrets_keep_the_pattern_order_and_offsets_stay_in_scan_order():
    data = (b"password=" b"FirstValue1\x00" + _CONN + b";\x00password=" b"SecondValue2\x00")
    secrets = cryptosec.scan(data)["secrets"]
    assert [s["type"] for s in secrets] == ["Plaintext password", "Plaintext password",
                                           "Connection string"]
    assert secrets[0]["offset"] < secrets[1]["offset"]


def test_inside_checks_the_span_boundaries():
    import re
    starts, ends = [10, 100], [50, 140]

    def at(pos):
        return re.compile(rb"x").search(b" " * pos + b"x")

    assert not cryptosec._inside(at(9), starts, ends)
    assert cryptosec._inside(at(10), starts, ends)
    assert cryptosec._inside(at(49), starts, ends)
    assert not cryptosec._inside(at(50), starts, ends)
    assert cryptosec._inside(at(120), starts, ends)
    assert not cryptosec._inside(at(140), starts, ends)
    assert not cryptosec._inside(at(5), [], [])


def test_a_connection_string_does_not_span_two_c_strings():
    """The pattern used to run `.*?` across NULs to a `pwd=` in an unrelated string."""
    data = b"Server=db01;Database=App;\x00Some label\x00pwd=" b"Unrelated1\x00"
    assert "Connection string" not in _secret_types(data)


# Linear in the size of the target: every rule changed here, on 1 MB of adversarial bytes, in CPU
# time (the pattern of tests/test_redaction_profiles.py). Before W2-14 the connection-string rule
# took 23 s of CPU on 200 KB of `server=ab;` (quadratic): about ten minutes on 1 MB.
_LINEAR_RATIO, _RATIO_FLOOR_S, _CEILING_S = 8.0, 0.05, 3.0
_MB = 1 << 20
ADVERSARIAL = {
    "server= run": b"server=",
    "server=ab; run": b"server=ab;",
    "server=ab;pwd run": b"server=ab;pwd",
    "many connection strings": b"Server=a;Pwd=" b"bbbb;",
    "connection strings with nested pwd": b"Server=a;Pwd=" b"bbbb;pwd=" b"cccc\x00",
    "password= run": b"password=",
    "password value run": b"password=" b"aaaa",
    "api_key= run": b"api_key=",
}


def _cpu_seconds(fn) -> float:
    t0 = time.process_time()
    fn()
    return time.process_time() - t0


def _assert_linear(data: bytes, label: str) -> None:
    quarter = _cpu_seconds(lambda: cryptosec.scan(data[: len(data) // 4]))
    full = _cpu_seconds(lambda: cryptosec.scan(data))
    assert full < _CEILING_S, f"{label}: {full:.2f}s CPU on {len(data)} bytes"
    assert full < _LINEAR_RATIO * max(quarter, _RATIO_FLOOR_S), (
        f"{label}: {quarter:.3f}s on 1/4 of the input but {full:.3f}s on all of it "
        f"(more than {_LINEAR_RATIO:.0f}x: not linear)")


@pytest.mark.parametrize("name", list(ADVERSARIAL))
def test_every_changed_secret_rule_is_linear_on_1mb_adversarial_input(name):
    unit = ADVERSARIAL[name]
    _assert_linear(unit * (_MB // len(unit)), name)


# --------------------------------------------------------------------------- 3. CWE-693
@pytest.mark.parametrize("name,key", [("pe_unhardened.exe", "hardening/dep-nx"),
                                      ("pe32_unhardened.exe", "hardening/dep-nx"),
                                      ("elf_unhardened", "hardening/nx-gnu-stack"),
                                      ("elf_arm_unhardened", "hardening/nx-gnu-stack")])
def test_a_missing_dep_or_nx_is_a_protection_mechanism_failure(name, key, tmp_path):
    audit = hardening.audit(str(_fixture(name).write(tmp_path)))
    by_key = {metrics.finding_key(f): f for f in audit["findings"]}
    assert by_key[key]["cwe"] == "CWE-693"
    # Every missing mitigation is CWE-693; only the signature keeps its own mapping.
    assert {f["cwe"] for k, f in by_key.items()
            if k != "hardening/authenticode-signature"} == {"CWE-693"}


def test_dep_and_nx_still_deduplicate_with_a_model_restatement():
    """Deduplication keys mitigation gaps on the canonical root cause, not the CWE: the offline
    DEP finding and a model's "Missing DEP" restatement with any CWE stay one finding."""
    from reforge.engine import dedup

    offline = {"title": "Missing mitigation: DEP / NX", "vuln_type": "hardening",
               "cwe": "CWE-693", "location": "PE/ELF headers"}
    restated = {"title": "DEP not enabled", "vuln_type": "hardening", "cwe": "CWE-119",
                "location": "optional header"}
    assert dedup.finding_id(offline, "ab" * 32) == dedup.finding_id(restated, "ab" * 32)


# --------------------------------------------------------------------------- 4. architecture
def _elf_header(machine: int, *, ei_class: int = 1, ei_data: int = 1) -> bytes:
    order = "<" if ei_data == 1 else ">"
    ident = b"\x7fELF" + bytes([ei_class, ei_data, 1]) + b"\x00" * 9
    return ident + struct.pack(order + "HH", 2, machine)


@pytest.mark.parametrize("machine,label", [(3, "x86"), (62, "x86_64"), (40, "ARM"),
                                           (183, "ARM64"), (8, "MIPS"), (20, "PPC"),
                                           (21, "PPC64"), (243, "RISC-V"), (0, "unknown"),
                                           (0xBEEF, "unknown")])
@pytest.mark.parametrize("ei_data", [1, 2])
def test_elf_arch_reads_e_machine_in_the_declared_byte_order(machine, label, ei_data):
    assert hardening.elf_arch(_elf_header(machine, ei_data=ei_data)) == label
    assert hardening.elf_arch(_elf_header(machine, ei_class=2, ei_data=ei_data)) == label


def test_elf_arch_does_not_guess_on_hostile_headers():
    arm = _elf_header(40)
    assert hardening.elf_arch(arm[:19]) == "unknown"                  # e_machine cut short
    assert hardening.elf_arch(b"") == "unknown"
    assert hardening.elf_arch(arm[:5] + b"\x00" + arm[6:]) == "unknown"   # EI_DATA 0
    assert hardening.elf_arch(arm[:5] + b"\x07" + arm[6:]) == "unknown"   # EI_DATA 7
    assert hardening.elf_arch(b"MZ" + arm[2:]) == "unknown"            # not ELF
    # Read big-endian, ARM's 40 is 0x2800: not a machine in the table.
    assert hardening.elf_arch(arm[:5] + b"\x02" + arm[6:]) == "unknown"


def test_a_truncated_elf_is_declined_without_crashing(tmp_path):
    path = tmp_path / "cut"
    path.write_bytes(_elf_header(40) + b"\x00" * 4)
    assert "error" in hardening.audit(str(path))


def _elf32_big_endian(machine: int, *, nx: bool) -> bytes:
    """A minimal big-endian ELF32 (MIPS and PowerPC ship this way) with a GNU_STACK header."""
    ehsize, phentsize = 52, 32
    phdr = struct.pack(">IIIIIIII", 0x6474E551, 0, 0, 0, 0, 0, 6 if nx else 7, 4)
    header = struct.pack(">4sBBBBB7sHHIIIIIHHHHHH", b"\x7fELF", 1, 2, 1, 0, 0, b"\x00" * 7,
                         2, machine, 1, 0x400000, ehsize, 0, 0, ehsize, phentsize, 1, 40, 0, 0)
    return header + phdr


def test_a_big_endian_mips_elf_is_labelled_and_audited(tmp_path):
    path = tmp_path / "mips"
    path.write_bytes(_elf32_big_endian(8, nx=True))
    audit = hardening.audit(str(path))
    assert audit["profile"]["arch"] == "MIPS" and audit["profile"]["bits"] == 32
    assert audit["text"].startswith("## Mitigations (ELF MIPS EXEC)")
    assert "hardening/nx-gnu-stack" not in {metrics.finding_key(f) for f in audit["findings"]}


def test_the_arm_fixture_heading_names_arm(tmp_path):
    result = _analyze_fixture("elf_arm_unhardened", tmp_path)
    assert result["hardening"]["profile"]["arch"] == "ARM"
    assert "## Mitigations (ELF ARM EXEC)" in result["report_markdown"]
    assert "ELF x86" not in result["report_markdown"]


def test_a_pe_label_comes_from_the_machine_field(tmp_path):
    """The PE audit inferred x86/x86_64 from the word size: an ARM64 PE read x86_64."""
    for machine, label in ((0xAA64, "ARM64"), (synth.MACHINE_AMD64, "x86_64"),
                           (synth.MACHINE_I386, "x86")):
        spec = synth.PESpec(machine=machine, imports={"kernel32.dll": ["CreateFileW"]},
                            sections=[synth.Section(".text", b"\x90" * 600, 0x60000020)])
        path = tmp_path / f"m{machine:x}.exe"
        path.write_bytes(synth.build_pe(spec))
        assert hardening.audit(str(path))["profile"]["arch"] == label, hex(machine)


def test_the_benchmark_grades_the_architecture_label():
    assert metrics.grade_arch("ARM", {"hardening": {"profile": {"arch": "ARM"}}}) == {
        "arch_mismatches": []}
    assert metrics.grade_arch("ARM", {"hardening": {"profile": {"arch": "x86"}}}) == {
        "arch_mismatches": ["reported x86, expected ARM"]}
    # No profile where one is expected, and a profile where none may exist.
    assert metrics.grade_arch("x86", {"hardening": {"error": "audit failed"}})[
        "arch_mismatches"] == ["reported no label, expected x86"]
    assert metrics.grade_arch("", {"hardening": {"profile": {"arch": "x86"}}})[
        "arch_mismatches"] == ["reported x86, expected no label"]
    assert metrics.grade_arch("", {})["arch_mismatches"] == []
    summary = metrics.breakdown([{"fixture": "elf_arm_hardened",
                                  "arch_mismatches": ["reported x86, expected ARM"]}])
    assert summary["arch_mismatches"] == 1
    assert summary["claim_defects"] == [
        "elf_arm_hardened: architecture mismatch reported x86, expected ARM"]


def test_every_pe_and_elf_fixture_declares_its_architecture():
    for fixture in corpus.fixtures():
        data = fixture.build()
        parseable = data[:4] == b"\x7fELF" or (data[:2] == b"MZ" and "malformed" not in fixture.tags)
        assert bool(fixture.arch) == parseable, fixture.name


def test_a_wrong_architecture_label_fails_the_gate_by_name(tmp_path, monkeypatch):
    """The pre-W2-14 behaviour (every 32-bit ELF labelled x86) against the committed baseline."""
    import json

    from benchmarks import run as runner

    real = hardening.elf_arch
    monkeypatch.setattr(hardening, "elf_arch",
                        lambda data: "x86" if len(data) > 4 and data[4] == 1 else real(data))
    run = runner.run_once(tmp_path)
    current = {"summary": runner.aggregate(run), "stability": {"deterministic": True}}
    base = json.loads((Path(runner.ROOT) / "benchmarks" / "baseline.json").read_text("utf-8"))
    problems = runner.compare(current, base)
    assert "architecture mismatches rose: 0 -> 2" in problems, problems
    for name in ("elf_arm_hardened", "elf_arm_unhardened"):
        assert (f"new claim defect: {name}: architecture mismatch reported x86, expected ARM"
                in problems), problems


# --------------------------------------------------------------------------- 5. packing
def test_packing_is_an_informational_indicator_with_no_cwe(tmp_path):
    result = _analyze_fixture("pe_packed.exe", tmp_path)
    packed = [f for f in result["findings"]
              if metrics.finding_key(f) == "packing/likely-packed-obfuscated"]
    assert len(packed) == 1
    f = packed[0]
    assert (f["severity"], f["status"], f.get("cwe")) == ("INFO", "INDICATOR", None)
    assert "Unpack before deeper static analysis" in f["description"]


def test_packing_is_an_observation_in_the_report_and_the_dashboard(tmp_path):
    """The report and the assessment snapshot bucket an engine-reviewed finding; at MEDIUM the
    packing finding was an unconfirmed vulnerability lead in both."""
    from reforge import assessment, report_pt
    from reforge.engine import intake

    f = next(f for f in _analyze_fixture("pe_packed.exe", tmp_path)["findings"]
             if f.get("vuln_type") == "packing")
    reviewed = intake.engine_review(dict(f))
    assert report_pt.bucket_of(reviewed) == "observations"
    assert assessment.classify(reviewed) == "informational"
    # What it was: the same finding at MEDIUM counted as a vulnerability.
    before = intake.engine_review({**f, "severity": "MEDIUM", "status": "HYPOTHESIS"})
    assert assessment.classify(before) == "vulnerability"
