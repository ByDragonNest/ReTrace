"""The benchmark harness itself must be trustworthy (slice P0-S6).

A benchmark nobody can trust is worse than no benchmark: it launders unverified claims. These
tests check the harness, not the product - that the corpus is well-formed, that scoring punishes
noise as well as misses, that results are reproducible, and that the committed baseline is not
silently stale.

The product numbers live in `benchmarks/baseline.json` and are produced by
`python -m benchmarks.run`.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from benchmarks import corpus, metrics, synth

ROOT = Path(__file__).resolve().parent.parent
BASELINE = ROOT / "benchmarks" / "baseline.json"


# --------------------------------------------------------------------------- corpus integrity
def test_every_fixture_builds_deterministically(tmp_path):
    """Byte-identical across runs, or cross-release comparison means nothing."""
    for fixture in corpus.fixtures():
        first, second = fixture.build(), fixture.build()
        assert first == second, f"{fixture.name} is not reproducible"


def test_fixture_names_are_unique():
    names = [f.name for f in corpus.fixtures()]
    assert len(names) == len(set(names))


def test_every_fixture_states_why_its_ground_truth_is_what_it_is():
    """Ground truth without a rationale is a snapshot, and a snapshot measures nothing."""
    for fixture in corpus.fixtures():
        assert len(fixture.rationale) > 40, f"{fixture.name} has no usable rationale"


def test_the_corpus_covers_positives_negatives_and_malformed_input():
    tags = {tag for f in corpus.fixtures() for tag in f.tags}
    for required in ("negative", "malformed", "anti-fp", "mitigations", "crypto", "packing", "elf"):
        assert required in tags, f"the corpus has no {required} fixture"


def test_negative_and_malformed_fixtures_expect_no_invented_findings():
    for fixture in corpus.fixtures():
        if "malformed" in fixture.tags or "robustness" in fixture.tags:
            if "mitigations" not in fixture.tags:
                assert not fixture.expected, \
                    f"{fixture.name} is malformed input; nothing should be derived from it"


def test_the_synthetic_pe_is_actually_parseable():
    """If pefile cannot read the fixtures, the corpus is measuring the wrong thing."""
    pefile = pytest.importorskip("pefile")
    data = synth.build_pe(synth.PESpec(
        dll_characteristics=synth.FULLY_HARDENED,
        imports={"kernel32.dll": ["CreateFileW"], "msvcrt.dll": ["strcpy"]},
        sections=[synth.Section(".text", b"\x90" * 600, 0x60000020)]))
    pe = pefile.PE(data=data)
    pe.parse_data_directories()
    names = {i.name.decode() for e in pe.DIRECTORY_ENTRY_IMPORT for i in e.imports if i.name}
    assert names == {"CreateFileW", "strcpy"}
    assert pe.OPTIONAL_HEADER.DllCharacteristics == synth.FULLY_HARDENED


def test_mitigation_flags_actually_change_what_the_analyzer_sees(tmp_path):
    """The fixtures must discriminate; otherwise precision and recall are measuring nothing."""
    from reforge import hardening
    common = dict(imports={"kernel32.dll": ["CreateFileW"]},
                  sections=[synth.Section(".text", b"\x90" * 600, 0x60000020)])
    hardened = tmp_path / "h.exe"
    hardened.write_bytes(synth.build_pe(synth.PESpec(
        dll_characteristics=synth.FULLY_HARDENED, **common)))
    weak = tmp_path / "w.exe"
    weak.write_bytes(synth.build_pe(synth.PESpec(
        dll_characteristics=synth.UNHARDENED, **common)))

    keys = lambda p: {metrics.finding_key(f) for f in hardening.audit(str(p)).get("findings", [])}
    assert "hardening/dep-nx" not in keys(hardened)
    assert "hardening/dep-nx" in keys(weak)
    assert keys(hardened) < keys(weak), "the hardened fixture must be a strict subset"


# --------------------------------------------------------------------------- scoring
def test_scoring_counts_unexpected_findings_against_precision():
    """Noise is the cost of this product category; a harness that ignores it is useless."""
    sc = metrics.score({"a/x"}, {"a/x", "a/noise"})
    assert sc.precision == 0.5 and sc.recall == 1.0
    assert sc.false_positives == {"a/noise"}


def test_scoring_counts_misses_against_recall():
    sc = metrics.score({"a/x", "a/y"}, {"a/x"})
    assert sc.recall == 0.5 and sc.precision == 1.0


def test_a_perfect_silence_on_a_negative_fixture_scores_perfectly():
    sc = metrics.score(set(), set())
    assert sc.precision == 1.0 and sc.recall == 1.0 and sc.f1 == 0.0 or sc.f1 == 1.0


def test_finding_key_is_stable_against_prefix_rewording():
    a = metrics.finding_key({"vuln_type": "hardening", "title": "Missing mitigation: DEP / NX"})
    b = metrics.finding_key({"vuln_type": "hardening", "title": "Mitigation absent: DEP / NX"})
    assert a == b == "hardening/dep-nx"


def test_finding_key_distinguishes_different_mitigations_sharing_one_cwe():
    """Six missing mitigations all map to CWE-693; scoring on CWE alone would hide five of them."""
    keys = {metrics.finding_key({"vuln_type": "hardening", "title": f"Missing mitigation: {m}"})
            for m in ("DEP / NX", "ASLR (DYNAMICBASE)", "Control Flow Guard", "Stack canary (/GS)")}
    assert len(keys) == 4


def test_percentiles_are_computed_the_same_way_every_time():
    values = [float(v) for v in range(1, 101)]
    assert metrics.percentile(values, 50) == 50.0
    assert metrics.percentile(values, 95) == 95.0
    assert metrics.percentile(values, 99) == 99.0


# --------------------------------------------------------------------------- the baseline
def test_a_baseline_is_committed():
    assert BASELINE.is_file(), "no baseline: release-over-release comparison is impossible"


def test_the_committed_baseline_is_complete():
    data = json.loads(BASELINE.read_text(encoding="utf-8"))
    summary = data["summary"]
    for field in ("precision", "recall", "f1", "false_positives", "false_negatives", "crashes",
                  "false_positives_per_artifact", "evidence_completeness", "latency_ms", "llm"):
        assert field in summary, f"the baseline does not record {field}"
    for pct in ("p50", "p95", "p99"):
        assert pct in summary["latency_ms"]
    assert data["stability"]["deterministic"] is True


def test_the_baseline_covers_the_current_corpus():
    """A fixture added without re-recording the baseline would silently go unmeasured."""
    data = json.loads(BASELINE.read_text(encoding="utf-8"))
    recorded = {row["fixture"] for row in data["fixtures"]}
    current = {f.name for f in corpus.fixtures()}
    assert recorded == current, (
        "baseline and corpus disagree; re-run `python -m benchmarks.run --write-baseline`. "
        f"only in baseline: {sorted(recorded - current)}; only in corpus: {sorted(current - recorded)}"
    )


def test_the_product_has_not_regressed_against_the_committed_baseline():
    """The gate. Runs the real corpus through the real analyzers."""
    import tempfile

    from benchmarks import run as runner

    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        result = {
            "summary": runner.aggregate(runner.run_once(directory)),
            "stability": runner.stability(directory, repeats=2),
        }
    baseline = json.loads(BASELINE.read_text(encoding="utf-8"))
    problems = runner.compare(result, baseline)
    assert not problems, "regression against benchmarks/baseline.json: " + "; ".join(problems)


def test_results_are_reproducible_across_identical_runs():
    """Acceptance criterion 9: same artifact, same tools, same configuration, same result."""
    import tempfile

    from benchmarks import run as runner

    with tempfile.TemporaryDirectory() as tmp:
        assert runner.stability(Path(tmp), repeats=3)["deterministic"] is True


# --------------------------------------------------------------------------- source→sink (P1-S5/S6)
# The engine used to emit the full cartesian product of sources x sinks. On an ordinary Windows
# program - 4 sources, 8 sinks - that was 32 "chains" at confidence 0.40-0.55, including
# `recv -> LoadLibraryW`, with no call site and no dataflow behind any of them.
def test_an_ordinary_program_yields_capability_rows_not_leads():
    from reforge import sinks
    from reforge import source_to_sink as s2s

    imports = ["CreateFileW", "ReadFile", "WriteFile", "CloseHandle", "GetCommandLineW",
               "getenv", "recv", "memcpy", "strncpy", "sprintf", "CreateProcessW",
               "LoadLibraryW", "malloc", "fopen"]
    inventory = sinks.inventory(imports)
    sink_names = [a for apis in inventory["sinks"].values() for a in apis]
    source_names = list(inventory["sources"].keys())
    emitted = s2s.build_candidate_chains(source_names, sink_names, all_symbols=imports)
    rows = [c for c in emitted if not c.get("_meta")]
    meta = next(c for c in emitted if c.get("_meta"))

    assert meta["pairings_considered"] == len(source_names) * len(sink_names)
    assert len(rows) < meta["pairings_considered"], "aggregation did nothing"
    assert all(r["tier"] == s2s.TIER_CAPABILITY for r in rows)
    assert all(r["confidence"] <= 0.20 for r in rows), \
        "a chain with no call site must not reach the confidence band that reads as a lead"


def test_no_symbol_is_lost_by_the_aggregation():
    """Grouping must reduce rows, not information."""
    from reforge import sinks
    from reforge import source_to_sink as s2s

    imports = ["GetCommandLineW", "getenv", "recv", "memcpy", "sprintf", "CreateProcessW"]
    inventory = sinks.inventory(imports)
    sink_names = [a for apis in inventory["sinks"].values() for a in apis]
    source_names = list(inventory["sources"].keys())
    rows = [c for c in s2s.build_candidate_chains(source_names, sink_names, all_symbols=imports)
            if not c.get("_meta")]
    named_sinks = {s.strip() for r in rows for s in r["sink"].split(",")}
    named_sources = {s.strip() for r in rows for s in r["source"].split(",")}
    assert set(sink_names) <= named_sinks
    assert set(source_names) <= named_sources


def test_a_call_site_promotes_a_chain_out_of_capability_tier():
    """The cap must not become a ceiling on real evidence."""
    from reforge import source_to_sink as s2s

    rows = [c for c in s2s.build_candidate_chains(["GetCommandLineW"], ["CreateProcessW"])
            if not c.get("_meta")]
    assert rows[0]["tier"] == s2s.TIER_CAPABILITY

    refined = s2s.refine_chain(rows[0], function="FUN_401200", callsite="0x4012af",
                               argument="lpCommandLine", validation_seen=False)
    assert refined["tier"] == s2s.TIER_PATH
    assert refined["confidence"] > rows[0]["confidence"]

    traced = s2s.refine_chain(refined, dataflow_traced=True)
    assert traced["tier"] == s2s.TIER_DATAFLOW
    confirmed = s2s.confirm_chain(traced, "E-0001")
    assert confirmed["tier"] == s2s.TIER_CONFIRMED
    assert confirmed["confidence"] > traced["confidence"]


def test_absence_of_validation_only_counts_once_someone_has_looked():
    """`validation_seen=False` meant "nobody looked", and it was being scored as evidence."""
    from reforge import source_to_sink as s2s

    no_callsite = s2s.Chain(source="getenv", sink="system", validation_seen=False)
    with_callsite = s2s.Chain(source="getenv", sink="system", validation_seen=False,
                              callsite="0x401000")
    assert s2s.compute_confidence(no_callsite) <= 0.20
    assert s2s.compute_confidence(with_callsite) > s2s.compute_confidence(no_callsite)


def test_a_bounded_counterpart_is_recorded_and_lowers_confidence():
    from reforge import source_to_sink as s2s

    plain = [c for c in s2s.build_candidate_chains(
        ["GetCommandLineW"], ["strcpy"], all_symbols=["GetCommandLineW", "strcpy"])
        if not c.get("_meta")][0]
    mitigated = [c for c in s2s.build_candidate_chains(
        ["GetCommandLineW"], ["strcpy"],
        all_symbols=["GetCommandLineW", "strcpy", "strcpy_s", "strncpy_s"])
        if not c.get("_meta")][0]

    assert mitigated["mitigating_symbols"] == ["strcpy_s", "strncpy_s"]
    assert not plain["mitigating_symbols"]
    assert mitigated["confidence"] <= plain["confidence"]
    assert "strcpy_s" in mitigated["notes"]


def test_a_pairing_needing_a_conversion_is_labelled_and_costs_confidence():
    """Network bytes really can become a DLL path - so it is labelled, not dropped."""
    from reforge import source_to_sink as s2s

    direct = [c for c in s2s.build_candidate_chains(["GetCommandLineW"], ["LoadLibraryW"])
              if not c.get("_meta")][0]
    converted = [c for c in s2s.build_candidate_chains(["recv"], ["LoadLibraryW"])
                 if not c.get("_meta")][0]
    assert direct["linkage"] == "direct"
    assert converted["linkage"] == "conversion"
    assert "parsed or reinterpreted" in converted["notes"]


def test_the_benchmark_detects_a_source_to_sink_regression():
    """The guard must actually fail when the engine gets noisier again."""
    from benchmarks import corpus
    from benchmarks import run as runner

    fixture = next(f for f in corpus.fixtures() if f.name == "pe_ordinary_program.exe")
    imports = ["GetCommandLineW", "getenv", "recv", "memcpy", "sprintf", "CreateProcessW",
               "LoadLibraryW", "fopen"]

    tight = runner._score_chains(fixture, {"imports": imports})
    assert tight["chain_violations"] == []

    fixture.chains = corpus.ChainExpectation(max_rows=1, max_confidence=0.20)
    try:
        loose = runner._score_chains(fixture, {"imports": imports})
        assert loose["chain_violations"], "an over-ceiling row count was not reported"
    finally:
        fixture.chains = corpus.ChainExpectation(max_rows=12, max_confidence=0.20)


def test_the_benchmark_detects_an_unjustified_confidence_claim():
    from benchmarks import corpus
    from benchmarks import run as runner

    fixture = next(f for f in corpus.fixtures() if f.name == "pe_ordinary_program.exe")
    fixture.chains = corpus.ChainExpectation(max_rows=99, max_confidence=0.01)
    try:
        report = runner._score_chains(fixture, {"imports": ["GetCommandLineW", "CreateProcessW"]})
        assert any("confidence" in v for v in report["chain_violations"])
    finally:
        fixture.chains = corpus.ChainExpectation(max_rows=12, max_confidence=0.20)


# --------------------------------------------------------------------------- per class and per CWE (W2-11)
# On the 15-fixture corpus 37 of 43 true positives were hardening keys: losing weak-crypto recall
# moved the aggregate by under 0.05, and a fix in one class could hide a regression in another.
def _run_corpus(tmp_path):
    from benchmarks import run as runner

    run = runner.run_once(tmp_path)
    return {"summary": runner.aggregate(run), "stability": {"deterministic": True},
            "fixtures": run["fixtures"]}


def _baseline():
    return json.loads(BASELINE.read_text(encoding="utf-8"))


def test_the_corpus_covers_the_formats_and_classes_clients_ship():
    """32-bit PE (the Delphi thick clients), ARM ELF (embedded), a kernel driver, and hardcoded
    secrets with an anti-false-positive twin."""
    tags = {tag for f in corpus.fixtures() for tag in f.tags}
    for required in ("pe32", "arm", "driver", "secrets"):
        assert required in tags, f"the corpus has no {required} fixture"
    secrets = [f for f in corpus.fixtures() if "secrets" in f.tags]
    assert any("anti-fp" in f.tags for f in secrets), "no secret-shaped decoy"
    assert any(any(k.startswith("hardcoded-secret/") for k in f.expected) for f in secrets)


def test_every_expected_key_has_a_ground_truth_cwe_and_severity():
    """A key with no truth could not be graded; `grade_claims` refuses it rather than skip it."""
    for fixture in corpus.fixtures():
        missing = sorted(fixture.expected - set(corpus.TRUTH))
        assert not missing, f"{fixture.name}: no TRUTH entry for {missing}"
    for key, entry in corpus.TRUTH.items():
        assert len(entry) in (2, 3), key
        cwe, band, floor = (tuple(entry) + (None,))[:3]
        assert cwe is None or cwe.startswith("CWE-"), key
        assert band in metrics.SEVERITY_BANDS, key
        if floor is not None:
            assert floor in metrics.SEVERITY_BANDS, key
            assert metrics.SEVERITY_BANDS.index(floor) >= metrics.SEVERITY_BANDS.index(band), \
                f"{key}: floor {floor} is above ceiling {band}"
    # Floors exist where they are clear: every weak-crypto and hardcoded-secret key has one.
    for key, entry in corpus.TRUTH.items():
        if key.startswith(("weak-crypto/", "hardcoded-secret/")):
            assert len(entry) == 3 and entry[2], f"{key} has no severity floor"
    with pytest.raises(KeyError):
        metrics.grade_claims([], {"hardening/made-up"}, {})


def test_the_synthetic_pe32_is_read_as_pe32_with_its_load_config():
    pefile = pytest.importorskip("pefile")
    data = synth.build_pe(synth.PESpec(
        machine=synth.MACHINE_I386, dll_characteristics=synth.HARDENED_32,
        load_config=synth.LoadConfig(security_cookie=True, seh_handlers=3),
        imports={"kernel32.dll": ["CreateFileA"], "msvcrt.dll": ["strcpy"]},
        sections=[synth.Section(".text", b"\x90" * 600, 0x60000020)]))
    pe = pefile.PE(data=data)
    assert pe.PE_TYPE == pefile.OPTIONAL_HEADER_MAGIC_PE            # 0x10B, not PE32+
    assert pe.FILE_HEADER.Machine == 0x14C
    assert pe.OPTIONAL_HEADER.DllCharacteristics == synth.HARDENED_32
    names = {i.name.decode() for e in pe.DIRECTORY_ENTRY_IMPORT for i in e.imports if i.name}
    assert names == {"CreateFileA", "strcpy"}, "4-byte import thunks were not read"
    lc = pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    assert lc.SecurityCookie and lc.SEHandlerTable and lc.SEHandlerCount == 3
    # pefile warns about byte statistics on any tiny image; structural warnings are what matter.
    structural = [w for w in pe.get_warnings() if "makes up" not in w]
    assert not structural, structural


def test_pe32_load_config_and_driver_subsystem_change_what_the_analyzer_sees(tmp_path):
    from reforge import hardening

    def keys(spec):
        path = tmp_path / "x.exe"
        path.write_bytes(synth.build_pe(spec))
        return {metrics.finding_key(f) for f in hardening.audit(str(path)).get("findings", [])}

    common = dict(machine=synth.MACHINE_I386, dll_characteristics=synth.HARDENED_32,
                  imports={"kernel32.dll": ["CreateFileA"]},
                  sections=[synth.Section(".text", b"\x90" * 600, 0x60000020)])
    bare = keys(synth.PESpec(**common))
    cookie = keys(synth.PESpec(**common, load_config=synth.LoadConfig(seh_handlers=2)))
    assert {"hardening/stack-canary-gs", "hardening/safeseh"} <= bare
    assert not cookie & {"hardening/stack-canary-gs", "hardening/safeseh"}
    assert "hardening/high-entropy-aslr-64-bit" not in bare, "a 64-bit check ran on a PE32"

    pefile = pytest.importorskip("pefile")
    driver = synth.build_pe(synth.PESpec(subsystem=synth.SUBSYSTEM_NATIVE,
                                         imports={"ntoskrnl.exe": ["IoCreateDevice"]},
                                         sections=[synth.Section(".text", b"\x90" * 600,
                                                                 0x60000020)]))
    assert pefile.PE(data=driver).OPTIONAL_HEADER.Subsystem == 1


def test_the_synthetic_arm_elf_is_32_bit_arm_and_discriminates(tmp_path):
    import struct

    from reforge import hardening

    def build(**kw):
        return synth.build_elf(synth.ELFSpec(machine=synth.EM_ARM, bits=32, **kw))

    data = build()
    assert data[4] == 1 and data[5] == 1, "not ELFCLASS32 little-endian"
    assert struct.unpack_from("<H", data, 18)[0] == synth.EM_ARM
    assert struct.unpack_from("<H", data, 40)[0] == 52, "e_ehsize of a 32-bit header"

    def keys(**kw):
        path = tmp_path / "arm"
        path.write_bytes(build(**kw))
        return {metrics.finding_key(f) for f in hardening.audit(str(path)).get("findings", [])}

    weak = keys(pie=False, nx=False, relro=False, bind_now=False)
    strong = keys(strings=b"__stack_chk_fail\x00__memcpy_chk\x00")
    assert {"hardening/nx-gnu-stack", "hardening/pie", "hardening/relro"} <= weak
    assert strong == set()


#: SHA-256 prefixes of the fixtures as built on main (d64b9b3), before synth.py learned PE32,
#: LoadConfig and ELF32. Changing a fixture's bytes changes what the baseline measured: do it
#: deliberately, update the digest here and re-record the baseline.
_FIXTURE_DIGESTS = {
    "pe_hardened_benign.exe": "bbfb80bf1c199767",
    "pe_unhardened.exe": "961eb4835be3a105",
    "pe_vulnerable_components.exe": "c9756129a64afe45",
    # W4-5 slice 6, deliberately: OpenSSL 3.0.13 -> 3.5.5. The 3.0 branch reached end of life
    # on 2026-09-07 and 3.0.13 is below the fix of CVE-2025-15467, so the fixture no longer stood
    # for a patched build once the lifecycle table judged it. Was 02b08aacc9c2df74.
    "pe_patched_components.exe": "d9d6f348f216cd9e",
    "pe_crypto_word_in_prose.exe": "7dac860b2269f9fb",
    "pe_compressed_resources.exe": "77c211b7ce7070bd",
    "pe_packed.exe": "5cdf23591428b3a5",
    "pe_ordinary_program.exe": "3777b62a8e748f3c",
    "pe_bounded_string_api.exe": "5afee7217397d829",
    # W25-5 fix round 1 (S4): the PT_LOAD segment's p_filesz is the file's size, as a linker
    # writes it (it was 0x1000, past the end of these ~250-byte files, which the hardening audit
    # now reads as a cut file). p_memsz is unchanged; every per-fixture number is unchanged.
    "elf_hardened": "100de4635c759ad5",
    "elf_unhardened": "739658e82ee9f0f1",
    "malformed_truncated_pe.exe": "a8910caf80440fbd",
    "malformed_header_only.bin": "a0a894d0a4bb6389",
    "negative_plain_text.txt": "5c55569318f61cca",
    "negative_empty.bin": "e3b0c44298fc1c14",
}


def test_existing_fixtures_keep_their_bytes():
    """The PE32 and ELF32 branches must not move a byte of the PE32+/ELF64 fixtures, or the
    baseline's per-fixture numbers would change for reasons unrelated to the analyzers."""
    import hashlib

    digest = {f.name: hashlib.sha256(f.build()).hexdigest()[:16] for f in corpus.fixtures()}
    moved = {name: (want, digest.get(name)) for name, want in _FIXTURE_DIGESTS.items()
             if digest.get(name) != want}
    assert not moved, f"fixture bytes changed (expected, now): {moved}"


def test_by_class_and_by_cwe_sum_to_the_aggregate(tmp_path):
    summary = _run_corpus(tmp_path)["summary"]
    for block in ("by_class", "by_cwe"):
        groups = summary[block]
        assert sum(g["tp"] for g in groups.values()) == summary["true_positives"], block
        assert sum(g["fp"] for g in groups.values()) == summary["false_positives"], block
        assert sum(g["fn"] for g in groups.values()) == summary["false_negatives"], block
    assert {"hardening", "weak-crypto", "hardcoded-secret", "packing",
            "third-party-component"} <= set(summary["by_class"])


def test_a_broken_weak_crypto_rule_fails_the_gate_while_the_aggregate_stays_high(
        tmp_path, monkeypatch):
    """The proposal's acceptance: RC4 detection removed; aggregate recall stays above 0.95, and
    the per-class and per-CWE gates name what broke."""
    from benchmarks import run as runner
    from reforge import cryptosec

    monkeypatch.setattr(cryptosec, "_WEAK", [w for w in cryptosec._WEAK if w[0] != "RC4"])
    current = _run_corpus(tmp_path)
    assert current["summary"]["recall"] >= 0.95
    problems = runner.compare(current, _baseline())
    assert any(p.startswith("class weak-crypto recall regressed") for p in problems), problems
    assert any(p.startswith("CWE CWE-327 ") for p in problems), problems


def _row(name, tp=(), fp=(), fn=(), cwe=None):
    return {"fixture": name, "tags": [], "crashed": False, "elapsed_ms": 1.0,
            "evidence_completeness": 1.0, "tp": len(tp), "tp_keys": sorted(tp),
            "false_positives": sorted(fp), "false_negatives": sorted(fn),
            "cwe": cwe or {}, "severity_overclaims": [], "cwe_mismatches": []}


def test_a_fix_in_one_class_cannot_hide_a_regression_in_another():
    """Same aggregate before and after - one hardening key fixed, one crypto key lost - so the
    aggregate gate passes. The per-class gate must not."""
    from benchmarks import run as runner

    cwe = {"hardening/a": "CWE-693", "hardening/b": "CWE-693", "weak-crypto/rc4": "CWE-327"}
    before = [_row("x", tp={"hardening/a"}, fn={"hardening/b"}, cwe=cwe),
              _row("y", tp={"weak-crypto/rc4"}, cwe=cwe)]
    after = [_row("x", tp={"hardening/a", "hardening/b"}, cwe=cwe),
             _row("y", fn={"weak-crypto/rc4"}, cwe=cwe)]
    base = {"summary": runner.aggregate({"fixtures": before})}
    cur = {"summary": runner.aggregate({"fixtures": after}), "stability": {"deterministic": True}}
    assert cur["summary"]["recall"] == base["summary"]["recall"]

    problems = runner.compare(cur, base)
    assert not any(p.startswith(("precision", "recall", "f1")) for p in problems)
    assert "class weak-crypto recall regressed: 1.0 -> 0.0" in problems
    assert "CWE CWE-327 recall regressed: 1.0 -> 0.0" in problems
    # And the improvement is not reported as a problem.
    assert not any("hardening" in p for p in problems)


def test_a_vanished_class_and_a_new_noisy_class_fail_the_gate():
    base = {"by_class": {"weak-crypto": {"tp": 2, "fp": 0, "fn": 0, "precision": 1.0,
                                         "recall": 1.0}}}
    cur = {"by_class": {"hardcoded-secret": {"tp": 0, "fp": 1, "fn": 0, "precision": 0.0,
                                             "recall": 1.0}}}
    problems = metrics.compare_breakdown(cur, base)
    assert any("weak-crypto disappeared" in p for p in problems)
    assert any("hardcoded-secret is new and has 1 false positive" in p for p in problems)


def test_a_schema_1_baseline_does_not_fail_on_the_new_blocks():
    """Per-class gates start from the first baseline that records them."""
    assert metrics.compare_breakdown({"by_class": {}, "severity_overclaims": 9}, {}) == []


def test_severity_and_cwe_are_graded_against_ground_truth():
    truth = {"weak-crypto/rc4": ("CWE-327", "HIGH"),
             "hardening/control-flow-guard": ("CWE-693", "LOW")}
    findings = [
        {"vuln_type": "weak_crypto", "title": "Weak crypto: RC4", "severity": "HIGH",
         "cwe": "CWE-327"},
        {"vuln_type": "hardening", "title": "Missing mitigation: Control Flow Guard",
         "severity": "MEDIUM", "cwe": "CWE-119"},
        {"vuln_type": "packing", "title": "Likely packed / obfuscated", "severity": "CRITICAL"},
    ]
    graded = metrics.grade_claims(findings, set(truth), truth)
    assert graded["tp_keys"] == ["hardening/control-flow-guard", "weak-crypto/rc4"]
    assert graded["severity_overclaims"] == ["hardening/control-flow-guard: MEDIUM above LOW"]
    assert graded["cwe_mismatches"] == [
        "hardening/control-flow-guard: reported CWE-119, expected CWE-693"]
    # A false positive is not graded (it should not exist) but is filed under its own CWE.
    assert graded["cwe"]["packing/likely-packed-obfuscated"] == metrics.NO_CWE
    assert metrics.overclaims("HIGH", "MEDIUM") and not metrics.overclaims("LOW", "MEDIUM")
    assert not metrics.overclaims("garbage", "INFO")

    # A fixture can tighten a ceiling for itself without changing the CWE.
    fx = corpus.Fixture("x", lambda: b"", expected={"weak-crypto/rc4"}, rationale="r" * 50,
                        expected_severity={"weak-crypto/rc4": "MEDIUM"})
    assert fx.truth() == {"weak-crypto/rc4": ("CWE-327", "MEDIUM", "MEDIUM")}
    tightened = metrics.grade_claims(findings[:1], fx.expected, fx.truth())
    assert tightened["severity_overclaims"] == ["weak-crypto/rc4: HIGH above MEDIUM"]


def test_severity_is_normalised_by_the_product_and_unreadable_severity_is_a_defect():
    """"8.1" is a CVSS score (HIGH) and must overclaim a MEDIUM ceiling; "Severe" is no band at
    all and must not slip through as "below INFO"."""
    truth = {"weak-crypto/md5": ("CWE-328", "MEDIUM", "LOW")}
    md5 = {"vuln_type": "weak_crypto", "title": "Weak crypto: MD5", "cwe": "CWE-328"}

    scored = metrics.grade_claims([{**md5, "severity": "8.1"}], set(truth), truth)
    assert scored["severity_overclaims"] == ["weak-crypto/md5: HIGH above MEDIUM"]
    assert scored["unparseable_severities"] == []

    vague = metrics.grade_claims([{**md5, "severity": "Severe"}], set(truth), truth)
    assert vague["unparseable_severities"] == ["weak-crypto/md5: 'Severe'"]
    assert vague["severity_overclaims"] == [] and vague["severity_understatements"] == []
    assert metrics.SEVERITY_BANDS == ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")

    row = {"fixture": "f", **vague}
    summary = metrics.breakdown([row])
    assert summary["unparseable_severities"] == 1
    assert "f: unparseable severity weak-crypto/md5: 'Severe'" in summary["claim_defects"]


def test_a_severity_below_its_floor_is_an_understatement(tmp_path, monkeypatch):
    """RC4 dropping from HIGH to INFO kept precision and recall and used to pass."""
    from benchmarks import run as runner
    from reforge import static_analysis

    truth = {"weak-crypto/rc4": ("CWE-327", "HIGH", "MEDIUM")}
    rc4 = {"vuln_type": "weak_crypto", "title": "Weak crypto: RC4", "cwe": "CWE-327"}
    assert metrics.grade_claims([{**rc4, "severity": "INFO"}], set(truth), truth)[
        "severity_understatements"] == ["weak-crypto/rc4: INFO below MEDIUM"]
    assert not metrics.grade_claims([{**rc4, "severity": "MEDIUM"}], set(truth), truth)[
        "severity_understatements"]

    real = static_analysis.analyze

    def muted(path):
        result = real(path)
        for f in result.get("findings") or []:
            if metrics.finding_key(f) == "weak-crypto/rc4":
                f["severity"] = "INFO"
        return result

    monkeypatch.setattr(static_analysis, "analyze", muted)
    current = _run_corpus(tmp_path)
    assert current["summary"]["recall"] == _baseline()["summary"]["recall"]
    problems = runner.compare(current, _baseline())
    assert any(p.startswith("severity understatements rose") for p in problems), problems
    assert ("new claim defect: pe_vulnerable_components.exe: severity understatement "
            "weak-crypto/rc4: INFO below MEDIUM") in problems


def test_every_finding_under_a_key_is_cwe_graded():
    """A second finding under the same key with a wrong CWE used to go unnoticed."""
    truth = {"weak-crypto/rc4": ("CWE-327", "HIGH", "MEDIUM")}
    rc4 = {"vuln_type": "weak_crypto", "title": "Weak crypto: RC4", "severity": "HIGH"}
    graded = metrics.grade_claims([{**rc4, "cwe": "CWE-327"}, {**rc4, "cwe": "CWE-326"}],
                                  set(truth), truth)
    assert graded["cwe_mismatches"] == ["weak-crypto/rc4: reported CWE-326, expected CWE-327"]
    # And the severity checks see every finding too: the worst against the ceiling, the
    # mildest against the floor.
    mixed = metrics.grade_claims([{**rc4, "cwe": "CWE-327", "severity": "CRITICAL"},
                                  {**rc4, "cwe": "CWE-327", "severity": "LOW"}],
                                 set(truth), truth)
    assert mixed["severity_overclaims"] == ["weak-crypto/rc4: CRITICAL above HIGH"]
    assert mixed["severity_understatements"] == ["weak-crypto/rc4: LOW below MEDIUM"]


# A baseline can record known defects (on main before W2-14: 2 false positives, 6 CWE mismatches,
# a severity overclaim). Counting them is not enough: fixing one and introducing another kept
# every count equal. These are the code review's three reproductions; each must fail by name.
# W2-14 fixed them, so the committed baseline records none: the reproductions run against a
# baseline recorded with those defects planted back, exactly as main's baseline recorded them.
def _patched_analyze(monkeypatch, edit):
    from reforge import static_analysis

    real = static_analysis.analyze

    def patched(path):
        result = real(path)
        result["findings"] = edit(Path(path).name, list(result.get("findings") or []))
        return result

    monkeypatch.setattr(static_analysis, "analyze", patched)


_PLANTED_SECRET = {"title": "Hardcoded secret: Plaintext password", "severity": "LOW",
                   "status": "INDICATOR", "vuln_type": "hardcoded_secret", "cwe": "CWE-798",
                   "evidence_source": "string scan", "evidence_type": "redacted match"}

#: Where main (707fd89) reported the plaintext-password false positives fixed by W2-14.
_PRE_W2_14_FP_FIXTURES = ("pe_hardcoded_db_password.exe", "pe_password_ui_label.exe")


def _pre_w2_14(name, findings, *, except_fp=(), except_cwe=()):
    """The findings as main reported them before W2-14: the plaintext-password false positive on
    the two secrets fixtures, DEP/NX and NX (GNU_STACK) as CWE-119, packing MEDIUM. `except_fp`
    and `except_cwe` make a fixture's false positive or CWE mismatch fixed, whatever the product
    reports, so each scenario is the same on any revision."""
    out = []
    for f in findings:
        f = dict(f)
        key = metrics.finding_key(f)
        if key == "hardcoded-secret/plaintext-password" and name in _PRE_W2_14_FP_FIXTURES:
            continue                                  # planted below, or fixed
        if key in ("hardening/dep-nx", "hardening/nx-gnu-stack"):
            f["cwe"] = "CWE-693" if name in except_cwe else "CWE-119"
        if key == "packing/likely-packed-obfuscated":
            f["severity"] = "MEDIUM"
        out.append(f)
    if name in _PRE_W2_14_FP_FIXTURES and name not in except_fp:
        out.append(dict(_PLANTED_SECRET))
    return out


def _defective_baseline(tmp_path, monkeypatch):
    """A baseline recorded with main's recorded defects planted back (and the patch removed)."""
    _patched_analyze(monkeypatch, _pre_w2_14)
    (tmp_path / "base").mkdir()
    base = _run_corpus(tmp_path / "base")
    monkeypatch.undo()
    s = base["summary"]
    # The planted defects are the ones main recorded, so these scenarios are the review's own.
    assert (s["false_positives"], s["false_positives_on_negative_fixtures"],
            s["cwe_mismatches"], s["severity_overclaims"]) == (2, 1, 6, 1), s
    return base


def test_review_b_a_fixed_fp_cannot_pay_for_a_new_one(tmp_path, monkeypatch):
    from benchmarks import run as runner

    base = _defective_baseline(tmp_path, monkeypatch)

    def edit(name, findings):
        findings = _pre_w2_14(name, findings, except_fp=("pe_password_ui_label.exe",))
        if name == "elf_arm_hardened":
            findings.append(dict(_PLANTED_SECRET))
        return findings

    _patched_analyze(monkeypatch, edit)
    current = _run_corpus(tmp_path)
    assert current["summary"]["false_positives"] == base["summary"]["false_positives"]
    problems = runner.compare(current, base)
    assert "new false positive: elf_arm_hardened::hardcoded-secret/plaintext-password" in problems
    # The fix is an improvement, not a problem.
    assert not any("pe_password_ui_label" in p for p in problems), problems


def test_review_c_a_fixed_cwe_cannot_pay_for_a_new_mismatch(tmp_path, monkeypatch):
    from benchmarks import run as runner

    base = _defective_baseline(tmp_path, monkeypatch)

    def edit(name, findings):
        findings = _pre_w2_14(name, findings, except_cwe=("pe_unhardened.exe",))
        for f in findings:
            if (name == "pe32_unhardened.exe"
                    and metrics.finding_key(f) == "hardening/control-flow-guard"):
                f["cwe"] = "CWE-119"
        return findings

    _patched_analyze(monkeypatch, edit)
    current = _run_corpus(tmp_path)
    assert current["summary"]["cwe_mismatches"] == base["summary"]["cwe_mismatches"]
    problems = runner.compare(current, base)
    assert problems == [
        "new claim defect: pe32_unhardened.exe: CWE mismatch hardening/control-flow-guard: "
        "reported CWE-119, expected CWE-693"], problems


def test_review_e_a_new_fp_on_a_negative_fixture_fails(tmp_path, monkeypatch):
    from benchmarks import run as runner

    base = _defective_baseline(tmp_path, monkeypatch)

    def edit(name, findings):
        findings = _pre_w2_14(name, findings, except_fp=("pe_password_ui_label.exe",))
        if name == "sys_minimal_driver.sys":
            findings.append(dict(_PLANTED_SECRET))
        return findings

    _patched_analyze(monkeypatch, edit)
    problems = runner.compare(_run_corpus(tmp_path), base)
    assert ("new false positive: sys_minimal_driver.sys::hardcoded-secret/plaintext-password"
            in problems), problems

    # And the negative-fixture count is gated in its own right: trade the duplicate on a
    # positive fixture for a false positive on a negative one.
    def trade(name, findings):
        findings = _pre_w2_14(name, findings, except_fp=("pe_hardcoded_db_password.exe",))
        if name == "sys_minimal_driver.sys":
            findings.append(dict(_PLANTED_SECRET))
        return findings

    monkeypatch.undo()                                  # drop the first patch before the second
    _patched_analyze(monkeypatch, trade)
    (tmp_path / "trade").mkdir()
    current = _run_corpus(tmp_path / "trade")
    assert current["summary"]["false_positives"] == base["summary"]["false_positives"]
    problems = runner.compare(current, base)
    assert any(p.startswith("false positives on negative fixtures rose: 1 -> 2")
               for p in problems), problems


def test_the_committed_baseline_no_longer_records_the_w2_14_defects():
    """W2-14 fixed the five defects W2-11's fixtures found. A re-recorded baseline that carried
    one of them again would turn it back into an accepted, known defect: it may not."""
    summary = _baseline()["summary"]
    assert not any(fp.endswith("::hardcoded-secret/plaintext-password")
                   for fp in summary["false_positive_ids"]), summary["false_positive_ids"]
    for defect in summary["claim_defects"]:
        assert "reported CWE-119" not in defect, defect
        assert "packing/likely-packed-obfuscated" not in defect, defect
        assert "architecture mismatch" not in defect, defect
    assert summary["arch_mismatches"] == 0
    assert summary["by_cwe"]["CWE-798"]["fp"] == 0


def test_the_class_table_does_not_lead_with_hardening():
    lines = metrics.render_breakdown({"by_class": {
        "hardening": {"tp": 55, "fp": 0, "fn": 0, "precision": 1.0, "recall": 1.0},
        "weak-crypto": {"tp": 2, "fp": 0, "fn": 0, "precision": 1.0, "recall": 1.0}}})
    rows = [line.split()[0] for line in lines[1:]]
    assert rows == ["weak-crypto", "hardening"]
    assert "(context)" in lines[2]


def test_a_planted_severity_drift_fails_the_gate(tmp_path, monkeypatch):
    """A Control Flow Guard gap drifting from LOW to HIGH is still a true positive, so precision
    and recall do not move; the severity gate must."""
    from benchmarks import run as runner
    from reforge import static_analysis

    real = static_analysis.analyze

    def drifted(path):
        result = real(path)
        for f in result.get("findings") or []:
            if metrics.finding_key(f) == "hardening/control-flow-guard":
                f["severity"] = "HIGH"
        return result

    monkeypatch.setattr(static_analysis, "analyze", drifted)
    current = _run_corpus(tmp_path)
    assert current["summary"]["precision"] == _baseline()["summary"]["precision"]
    assert current["summary"]["severity_overclaims"] > 0
    problems = runner.compare(current, _baseline())
    assert any(p.startswith("severity overclaims rose") for p in problems), problems


def test_a_cwe_drift_fails_the_gate(tmp_path, monkeypatch):
    from benchmarks import run as runner
    from reforge import static_analysis

    real = static_analysis.analyze

    def drifted(path):
        result = real(path)
        for f in result.get("findings") or []:
            if f.get("cwe") == "CWE-328":
                f["cwe"] = "CWE-327"
        return result

    monkeypatch.setattr(static_analysis, "analyze", drifted)
    problems = runner.compare(_run_corpus(tmp_path), _baseline())
    assert any(p.startswith("CWE mismatches rose") for p in problems), problems


def test_the_committed_baseline_records_the_per_class_view():
    data = _baseline()
    assert data["schema"] >= 2
    summary = data["summary"]
    for field in ("by_class", "by_cwe", "severity_overclaims", "severity_understatements",
                  "unparseable_severities", "cwe_mismatches", "arch_mismatches",
                  "claim_defects", "false_positive_ids",
                  "false_positives_on_negative_fixtures"):
        assert field in summary, f"the baseline does not record {field}"
    for group in list(summary["by_class"].values()) + list(summary["by_cwe"].values()):
        assert {"tp", "fp", "fn", "precision", "recall"} <= set(group)


def test_packing_findings_carry_no_cwe(tmp_path):
    """Packing blocks analysis; it is not a weakness in the client's software, so no CWE may be
    attached to make the evidence-completeness number look better. Ground truth agrees."""
    from reforge import static_analysis

    for name in ("pe_packed.exe", "pe_compressed_resources.exe"):
        fixture = next(f for f in corpus.fixtures() if f.name == name)
        result = static_analysis.analyze(str(fixture.write(tmp_path)))
        packed = [f for f in result["findings"] if f.get("vuln_type") == "packing"]
        assert packed and all(not f.get("cwe") for f in packed), name
    for key in ("packing/likely-packed-obfuscated",
                "packing/high-entropy-resource-section-informational"):
        assert corpus.TRUTH[key][0] is None
        assert corpus.TRUTH[key][1] in ("INFO", "LOW")
