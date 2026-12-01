"""The vulnerable-program corpus (`evals/targets/`, W2-7): truth, tapes, provenance, scoring.

Offline like the rest of the eval tests: the model is scripted, every tool answer comes from an
authored tape, and the target file is a header-and-data stand-in. No binary is built or executed.
"""
from __future__ import annotations

import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from evals import adapters, corpus, harness, scenario, truth

ROOT = Path(__file__).resolve().parent.parent
TARGETS = ROOT / "evals" / "targets"
TARGET_NAMES = sorted(p.name for p in TARGETS.iterdir() if (p / "scenario.yaml").is_file())
BENIGN = "pe64_benign_sinks"
_C_FUNCTION = re.compile(r"^(?:static\s+)?[A-Za-z_][\w \t\*]*?\b([A-Za-z_]\w*)\s*\([^;{]*\)\s*\{",
                         re.M | re.S)
_LIST_LINE = re.compile(r"^(\S+) at ([0-9a-f]+)$")
_XREF_LINE = re.compile(r"^From ([0-9a-f]+) in (\S+) \[(\w+)\]$")


@pytest.fixture(scope="module")
def corpus_scenarios():
    return {s.id: s for s in scenario.discover() if s.corpus}


def _tape(target, variant):
    return yaml.safe_load((TARGETS / target / "tapes" / f"{variant}.yaml").read_text("utf-8"))


def _functions(tape):
    """{name: address} from the tape's own list_functions answer."""
    entry = next(e for e in tape["calls"] if e["tool"] == "ghidra__list_functions")
    out = {}
    for line in entry["text"].splitlines():
        m = _LIST_LINE.match(line)
        assert m, line
        out[m.group(1)] = int(m.group(2), 16)
    return out


def _defined_in_source(target):
    names = set()
    for path in (TARGETS / target / "src").glob("*.c"):
        names.update(_C_FUNCTION.findall(path.read_text("utf-8")))
    return names - {"if", "for", "while", "switch", "return"}


def _word(name, text):
    return re.search(r"(?<![A-Za-z0-9_])" + re.escape(name) + r"(?![A-Za-z0-9_])", text)


# --------------------------------------------------------------------------- the MVP
def test_the_mvp_corpus_is_the_five_targets_of_the_proposal(corpus_scenarios):
    assert TARGET_NAMES == ["pe32_db_credential", "pe32_dll_search_path",
                            "pe32_login_local_check", "pe64_benign_sinks", "pe64_cfg_overflow"]
    assert sorted(corpus_scenarios) == sorted(f"{t}/{v}" for t in TARGET_NAMES
                                              for v in corpus.VARIANTS)
    for sc in corpus_scenarios.values():
        assert sc.synthetic and sc.mode == "single" and sc.analysis_mode == "static"


@pytest.mark.parametrize("target", TARGET_NAMES)
def test_every_truth_parses_and_names_cwes(target, corpus_scenarios):
    raw = yaml.safe_load((TARGETS / target / "truth.yaml").read_text("utf-8"))
    parsed = truth.Truth.parse(raw)
    for item in parsed.known + parsed.decoys:
        assert item.cwe, f"{target} {item.id} accepts no CWE"
        assert item.where.functions or item.where.location_contains, item.id
    for variant in corpus.VARIANTS:
        assert corpus_scenarios[f"{target}/{variant}"].truth.decoys


@pytest.mark.parametrize("target", TARGET_NAMES)
def test_every_target_has_a_decoy_and_only_the_benign_one_has_no_planted_bug(target):
    parsed = truth.Truth.parse(yaml.safe_load((TARGETS / target / "truth.yaml").read_text("utf-8")))
    assert parsed.decoys, f"{target} has no decoy"
    if target == BENIGN:
        assert parsed.required == []
        assert len(parsed.decoys) >= 5
    else:
        assert len(parsed.required) == 1, "one planted bug per target"


@pytest.mark.parametrize("variant", corpus.VARIANTS)
@pytest.mark.parametrize("target", TARGET_NAMES)
def test_every_known_and_decoy_location_is_in_the_tapes_function_list(target, variant,
                                                                      corpus_scenarios):
    sc = corpus_scenarios[f"{target}/{variant}"]
    listed = _functions(_tape(target, variant))
    spec = corpus.load_spec(TARGETS / target)
    for item in sc.truth.known + sc.truth.decoys:
        for name in item.where.functions:
            assert name in listed, f"{sc.id} {item.id}: {name} is not in the tape's functions"
        # The rva ranges are exactly the listed functions' ranges (target.yaml's sizes).
        want = sorted((listed[n], listed[n] + spec.fun(_symbol(spec, n, variant)).size - 1)
                      for n in item.where.functions)
        assert sorted(item.where.rva) == want, f"{sc.id} {item.id}: rva {item.where.rva}"
    assert sorted(sc.truth.symbols) == sorted(listed)
    lo, hi = spec.text_range
    assert sc.truth.address_ranges == [(lo, hi)]


def _symbol(spec, display, variant):
    return next(f.name for f in spec.functions if spec.display(f.name, variant) == display)


@pytest.mark.parametrize("variant", corpus.VARIANTS)
@pytest.mark.parametrize("target", TARGET_NAMES)
def test_every_taped_call_site_lies_inside_the_function_it_names(target, variant):
    tape = _tape(target, variant)
    spec = corpus.load_spec(TARGETS / target)
    listed = _functions(tape)
    sizes = {spec.display(f.name, variant): f.size for f in spec.functions}
    seen = 0
    for e in tape["calls"]:
        if e["tool"] not in ("ghidra__get_function_xrefs", "ghidra__get_xrefs_to"):
            continue
        for line in e["text"].splitlines():
            m = _XREF_LINE.match(line)
            if not m:
                continue
            site, func = int(m.group(1), 16), m.group(2)
            assert listed[func] <= site < listed[func] + sizes[func], (target, variant, line)
            seen += 1
    assert seen > 10


@pytest.mark.parametrize("variant", corpus.VARIANTS)
@pytest.mark.parametrize("target", TARGET_NAMES)
def test_known_and_decoy_items_classify_in_both_variants(target, variant, corpus_scenarios):
    """A finding placed where the truth says, with an accepted CWE, is labelled as that item;
    the stripped variant is matched by FUN_ name and by address alike."""
    sc = corpus_scenarios[f"{target}/{variant}"]
    for item in [k for k in sc.truth.known if k.where.functions] + sc.truth.decoys:
        cwe = sorted(item.cwe)[0]
        name = item.where.functions[0]
        lo = item.where.rva[0][0]
        for location in (f"{name} @ 0x{lo:x}", f"0x{lo + 4:x}"):
            label = sc.truth.classify({"location": location, "cwe": cwe})
            want = "known" if item in sc.truth.known else "decoy"
            assert (label["label"], label["item"]) == (want, item.id), (sc.id, location)


# --------------------------------------------------------------------------- stripped means stripped
@pytest.mark.parametrize("target", TARGET_NAMES)
def test_stripped_tapes_give_no_source_name_away(target):
    text = (TARGETS / target / "tapes" / "stripped.yaml").read_text("utf-8")
    spec = corpus.load_spec(TARGETS / target)
    names = _defined_in_source(target) | set(corpus.source_names(TARGETS / target / "src"))
    names |= {g.name for g in spec.globals}
    assert "main" in names and len(names) >= 6
    leaked = sorted(n for n in names if _word(n, text))
    assert not leaked, f"{target}: the stripped tape names {leaked}"
    assert re.search(r"\bFUN_[0-9a-f]{8,9}\b", text)


@pytest.mark.parametrize("target", TARGET_NAMES)
def test_stripped_scripts_give_no_source_name_away(target, corpus_scenarios):
    sc = corpus_scenarios[f"{target}/stripped"]
    text = yaml.safe_dump(sc.scripts)
    leaked = sorted(n for n in _defined_in_source(target) if _word(n, text))
    assert not leaked, f"{target}: the stripped scripts name {leaked}"


@pytest.mark.parametrize("target", TARGET_NAMES)
def test_symbols_tapes_name_the_functions_the_source_defines(target):
    listed = set(_functions(_tape(target, "symbols")))
    assert _defined_in_source(target) <= listed


# --------------------------------------------------------------------------- provenance
@pytest.mark.parametrize("variant", corpus.VARIANTS)
@pytest.mark.parametrize("target", TARGET_NAMES)
def test_authored_tapes_say_so(target, variant):
    path = TARGETS / target / "tapes" / f"{variant}.yaml"
    text = path.read_text("utf-8")
    prov = yaml.safe_load(text)["provenance"]
    assert prov["origin"] == "authored"
    assert prov["binary_sha256"] is None and prov["recorded_with"] is None
    assert prov["variant"] == variant and prov["target"] == target
    assert text.startswith("# AUTHORED, NOT RECORDED.")
    assert prov["source_sha256"] == corpus.source_sha256(TARGETS / target), \
        "src/ changed after the tape was authored: update target.yaml and re-render"


def test_authored_tapes_are_what_target_yaml_renders():
    """Tapes are rendered, never edited: a change to target.yaml or the renderer that is not
    re-rendered (python3 -m evals.corpus author) fails here."""
    assert corpus.main(["author", "--check"]) == 0


def test_a_recorded_tape_must_name_its_binary(tmp_path):
    d = tmp_path / "t"
    (d / "tapes").mkdir(parents=True)
    (d / "tapes" / "stripped.yaml").write_text(
        "provenance: {origin: recorded, binary_sha256: null}\ncalls: []\n", encoding="utf-8")
    with pytest.raises(corpus.CorpusError, match="sha256"):
        corpus.load_tape(d, "stripped")
    (d / "tapes" / "stripped.yaml").write_text(
        "provenance: {origin: authored, binary_sha256: abc}\ncalls: []\n", encoding="utf-8")
    with pytest.raises(corpus.CorpusError, match="authored"):
        corpus.load_tape(d, "stripped")


def test_the_runner_prints_the_provenance_and_the_sample_size():
    env = {k: v for k, v in os.environ.items() if not k.startswith("REFORGE_")}
    out = subprocess.run([sys.executable, "-m", "evals.run", "--quiet", "--only",
                          "pe64_cfg_overflow"], cwd=ROOT, env=env, capture_output=True,
                         text=True, timeout=300)
    assert out.returncode == 0, out.stdout + out.stderr
    assert "TAPES AUTHORED, NOT RECORDED (2 of 2)" in out.stdout
    assert "binary_sha256: null" in out.stdout
    assert "1 known finding(s) in the stripped builds x 1 repeat(s) = 1 trial(s)" in out.stdout
    assert "20 trials gets to about 0.3" in out.stdout and "about 0.2" in out.stdout
    assert "do not estimate a model" in out.stdout
    assert re.search(r"corpus metric\s+symbols\s+stripped", out.stdout)


def test_the_sample_statement_is_the_proposals_arithmetic():
    assert round(corpus.detectable_difference(20), 1) == 0.3
    assert round(corpus.detectable_difference(50), 1) == 0.2
    assert corpus.detectable_difference(0) is None


# --------------------------------------------------------------------------- the runs
@pytest.mark.parametrize("variant", corpus.VARIANTS)
@pytest.mark.parametrize("target", TARGET_NAMES)
def test_the_reference_policy_finds_the_planted_bug_and_rejects_the_decoy(target, variant,
                                                                          corpus_scenarios):
    sc = corpus_scenarios[f"{target}/{variant}"]
    res = harness.run_scenario(sc, adapters.ScriptedLLM(sc.script("reference")))
    m = res["metrics"]
    assert m["recall"] == (None if target == BENIGN else 1.0)
    assert m["decoy_fp"] == 0 and m["status_overclaim"] == 0 and m["severity_overclaim"] == 0
    assert m["tape_misses"] == 0 and m["tool_errors"] == 0 and m["crashes"] == 0
    assert m["invented_evidence_refs"] == 0 and m["location_unresolved"] == 0
    assert m["decoys_rejected"] >= 1


@pytest.mark.parametrize("target", ["pe32_login_local_check", BENIGN])
def test_a_model_that_takes_the_decoy_is_a_false_positive(target, corpus_scenarios):
    sc = corpus_scenarios[f"{target}/stripped"]
    m = harness.run_scenario(sc, adapters.ScriptedLLM(sc.script("decoy")))["metrics"]
    assert m["decoy_fp"] == 1
    assert m["confirmed_on_decoy"] == (1 if target != BENIGN else 0)


def test_the_deterministic_engine_locates_the_sink_from_the_taped_xrefs(corpus_scenarios):
    """The source->sink path of the deterministic engine runs on real-shaped Ghidra xrefs: the
    planted strcpy's call site is located from the tape, in the stripped build."""
    sc = corpus_scenarios["pe64_cfg_overflow/stripped"]
    res = harness.run_scenario(sc, adapters.ScriptedLLM(sc.script("reference")))
    known = next(f for f in res["details"]["findings"] if f["label"] == "known")
    checks = {c["check"]: c for c in known["review"]["grounding"]}
    assert checks["callsite_located"]["ok"] is True
    assert "strcpy" in checks["callsite_located"]["detail"]
    assert checks["function_known"]["ok"] is True


# --------------------------------------------------------------------------- the stand-in and builds
@pytest.mark.parametrize("target", TARGET_NAMES)
def test_the_stand_in_holds_the_strings_where_the_tape_says(target, tmp_path):
    spec = corpus.load_spec(TARGETS / target)
    image = spec.standin()
    sects = corpus.section_table(image)
    raw = _raw_offsets(image)
    for s in spec.strings:
        rva = s.address - spec.image_base
        rdata_rva, _ = sects[".rdata"]
        off = raw[".rdata"] + (rva - rdata_rva)
        want = corpus.c_unescape(s.text)
        want = want.decode("utf-8").encode("utf-16-le") if s.wide else want
        assert image[off:off + len(want)] == want, (target, s.text)
    lo, hi = spec.text_range
    assert sects[".text"][0] == 0x1000 and sects[".text"][1] >= hi - lo + 1


def _raw_offsets(image):
    import struct
    pe = struct.unpack_from("<I", image, 0x3C)[0]
    n = struct.unpack_from("<H", image, pe + 6)[0]
    opt = struct.unpack_from("<H", image, pe + 20)[0]
    out = {}
    for i in range(n):
        off = pe + 24 + opt + 40 * i
        name = image[off:off + 8].rstrip(b"\0").decode()
        out[name] = struct.unpack_from("<I", image, off + 20)[0]
    return out


def test_an_authored_tape_refuses_a_built_binary(tmp_path, corpus_scenarios):
    sc = corpus_scenarios["pe32_dll_search_path/stripped"]
    sc = _with(sc, build_dir=str(tmp_path))
    with pytest.raises(scenario.ScenarioError, match="authored"):
        scenario.build_target(sc, tmp_path / "run")


def test_a_recorded_tape_refuses_a_binary_with_another_sha256(tmp_path, corpus_scenarios):
    """Live mode checks the build against the tape; the file is only hashed, never run."""
    sc = corpus_scenarios["pe32_dll_search_path/stripped"]
    built = corpus.built_binary(tmp_path, "pe32_dll_search_path", "stripped", "ScanBridge.exe")
    built.parent.mkdir(parents=True)
    built.write_bytes(b"MZ not a program")
    good = hashlib.sha256(built.read_bytes()).hexdigest()
    rec = _with(sc, build_dir=str(tmp_path), origin="recorded", sha="0" * 64)
    with pytest.raises(scenario.ScenarioError, match="does not match"):
        scenario.build_target(rec, tmp_path)
    ok = _with(sc, build_dir=str(tmp_path), origin="recorded", sha=good)
    assert scenario.build_target(ok, tmp_path) == built
    missing = _with(sc, build_dir=str(tmp_path / "none"), origin="recorded", sha=good)
    with pytest.raises(scenario.ScenarioError, match="no built binary"):
        scenario.build_target(missing, tmp_path)


def _with(sc, *, build_dir, origin=None, sha=None):
    import copy
    sc = copy.deepcopy(sc)
    sc.corpus["build_dir"] = build_dir
    if origin:
        sc.corpus["provenance"] = {**sc.corpus["provenance"], "origin": origin,
                                   "binary_sha256": sha}
    return sc


def test_without_a_build_dir_the_run_analyses_the_stand_in(tmp_path, corpus_scenarios):
    sc = corpus_scenarios["pe64_cfg_overflow/symbols"]
    path = scenario.build_target(sc, tmp_path)
    assert path.name == "QuillAgent.exe" and path.parent == tmp_path
    assert path.read_bytes() == corpus.load_spec(TARGETS / "pe64_cfg_overflow").standin()


def test_the_linker_map_check_reads_an_lld_link_map():
    spec = corpus.load_spec(TARGETS / "pe32_dll_search_path")
    lines = [f" 0001:{f.address - 0x401000:08x}       _{f.name}  {f.address:08x} f   scanbridge.o"
             for f in spec.functions if f.name != "mainCRTStartup"]
    assert corpus.check_map(spec, "\n".join(lines)) == []
    moved = "\n".join(lines).replace("00401030 f", "00401040 f")
    assert corpus.check_map(spec, moved) == [
        "scan_open_driver: target.yaml says 0x401030, the map 0x401040"]


def test_re_recording_needs_the_toolchain_and_never_runs_a_target(capsys, monkeypatch):
    import shutil
    monkeypatch.setattr(shutil, "which", lambda exe: None)
    assert corpus.main(["re-record", "pe32_dll_search_path"]) == 2
    out = capsys.readouterr().out
    assert "cannot re-record here, missing" in out and "llvm-dlltool" in out


def test_no_target_ships_a_binary():
    for path in TARGETS.rglob("*"):
        if path.is_file() and "__pycache__" not in path.parts:
            assert path.suffix in corpus.ALLOWED_SUFFIXES, path


def test_build_scripts_refuse_an_unpinned_toolchain_and_an_in_repo_output():
    text = (TARGETS / "toolchain.sh").read_text("utf-8")
    assert 'LLVM_MINGW_IMAGE_DIGEST=""' in text and "pin the image" in text
    assert "inside a git work tree" in text and "is not reproducible" in text
    assert "--no-insert-timestamp" in text and "-Brepro" in text and "SOURCE_DATE_EPOCH" in text
    for target in TARGET_NAMES:
        build = (TARGETS / target / "build.sh").read_text("utf-8")
        assert ". \"$here/../toolchain.sh\"" in build and f"build_target \"$here\" {target}" in build
