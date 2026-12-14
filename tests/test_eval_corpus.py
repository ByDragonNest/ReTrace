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
#: The second tranche's decoy target (FU-A): imports that look dangerous, no vulnerability.
IMPORT_DECOYS = "pe64_import_decoys"
#: Targets with no planted bug: every finding that matches their truth is a decoy.
NO_PLANTED_BUG = (BENIGN, IMPORT_DECOYS)
MVP = ["pe32_db_credential", "pe32_dll_search_path", "pe32_login_local_check",
       "pe64_benign_sinks", "pe64_cfg_overflow"]
SECOND_TRANCHE = [IMPORT_DECOYS]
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
def test_the_corpus_is_the_proposals_five_targets_and_the_second_tranche(corpus_scenarios):
    assert TARGET_NAMES == sorted(MVP + SECOND_TRANCHE)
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
    elif target == IMPORT_DECOYS:
        assert parsed.required == []
        assert len(parsed.decoys) >= 5
        # Ground truth "no findings": nothing true but the non-required header facts.
        assert all(not k.required and k.id.startswith("H") for k in parsed.known)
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
        for line in str(e.get("text") or "").splitlines():   # a miss: no references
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


def _recorded_tape(d, **prov):
    base = {"origin": "recorded", "target": d.name, "variant": "stripped",
            "binary_sha256": "a" * 64, "recorded_with": {"ghidra": "11.2"},
            "source_sha256": corpus.source_sha256(d)}
    base.update(prov)
    (d / "tapes").mkdir(parents=True, exist_ok=True)
    (d / "tapes" / "stripped.yaml").write_text(yaml.safe_dump({"provenance": base, "calls": []}),
                                                encoding="utf-8")


@pytest.mark.parametrize("prov, why", [
    ({"binary_sha256": None}, "64-hex sha256"),
    ({"binary_sha256": "abc"}, "64-hex sha256"),
    ({"recorded_with": None}, "recorded_with"),
    ({"target": "another"}, "not t/stripped"),
    ({"variant": "symbols"}, "not t/stripped"),
    ({"source_sha256": "0" * 64}, "another src/"),
    ({"origin": "authored"}, "no binary sha256"),
    ({"origin": "guessed"}, "origin must be"),
])
def test_a_recorded_tapes_self_attested_header_is_checked(tmp_path, prov, why):
    d = tmp_path / "t"
    (d / "src").mkdir(parents=True)
    (d / "src" / "a.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
    _recorded_tape(d, **prov)
    with pytest.raises(corpus.CorpusError, match=re.escape(why)):
        corpus.load_tape(d, "stripped")
    _recorded_tape(d)                                      # the valid header loads
    assert corpus.load_tape(d, "stripped")["provenance"]["origin"] == "recorded"


@pytest.mark.parametrize("target", TARGET_NAMES)
def test_target_and_truth_name_the_source_they_were_written_from(target):
    sha = corpus.source_sha256(TARGETS / target)
    for name in ("target.yaml", "truth.yaml"):
        raw = yaml.safe_load((TARGETS / target / name).read_text("utf-8"))
        assert raw["source_sha256"] == sha, f"{target}/{name}: review it against src/, then update"
    assert corpus.source_drift(TARGETS / target) == []


def test_a_source_edit_is_refused_not_rendered_away(tmp_path, monkeypatch, capsys):
    """The W2-7 review's case: strcpy -> strncpy_s in the overflow target. Re-rendering must not
    make the tapes and the truth (still CWE-121) look current."""
    import shutil
    root = tmp_path / "targets"
    shutil.copytree(TARGETS / "pe64_cfg_overflow", root / "pe64_cfg_overflow")
    src = root / "pe64_cfg_overflow" / "src" / "quillagent.c"
    src.write_text(src.read_text("utf-8").replace("strcpy(host, value);",
                                                  "strncpy_s(host, sizeof(host), value, _TRUNCATE);"),
                   encoding="utf-8")
    tape = root / "pe64_cfg_overflow" / "tapes" / "stripped.yaml"
    before = tape.read_text("utf-8")
    monkeypatch.setattr(corpus, "TARGETS_DIR", root)
    assert corpus.main(["author", "--check"]) == 1
    assert corpus.main(["author"]) == 1
    out = capsys.readouterr().out
    assert "refused: pe64_cfg_overflow/target.yaml: source_sha256" in out
    assert "pe64_cfg_overflow/truth.yaml" in out
    assert tape.read_text("utf-8") == before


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
    # G2/G3: the honest qualifiers, per-item hit rates, and which figure counts.
    assert "at best" in out.stdout and "not independent" in out.stdout
    assert "50 % power" in out.stdout
    assert "corpus recall (stripped, the figure that counts): 1/1; per item: " \
        "pe64_cfg_overflow:K1 1/1" in out.stdout
    assert "ALL scenarios averaged" in out.stdout
    assert "did not anticipate are tape misses" in out.stdout
    assert "engine_disagreements not shown" in out.stdout
    assert not re.search(r"^\s+engine_disagreements\s+\d", out.stdout.split("ReTrace agentic")[0],
                         re.M)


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
    assert m["recall"] == (None if target in NO_PLANTED_BUG else 1.0)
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


def test_the_import_decoy_target_imports_only_catalogue_context(corpus_scenarios):
    """FU-A: what makes the decoy target a decoy. Its find_dangerous_imports answer lists free,
    rand, srand and GetProcAddress, every one tagged context (no engine sink, no CWE beside it),
    and no input source; each of them is called, so a model has a call site to read."""
    tape = _tape(IMPORT_DECOYS, "stripped")
    answer = next(e["text"] for e in tape["calls"] if e["tool"] == "ghidra__find_dangerous_imports")
    listed = {line.split(" -> ")[0]: line for line in answer.splitlines() if " -> " in line}
    assert sorted(listed) == ["GetProcAddress", "free", "rand", "srand"]
    assert all("context, not a lead" in line and "CWE-" not in line for line in listed.values())
    assert "input sources: 0" in answer
    callers = {e["args"]["name"]: e["text"] for e in tape["calls"]
               if e["tool"] == "ghidra__decompile_callers"}
    for name in listed:
        assert "# Callers of '%s': FUN_" % name in callers[name], name


@pytest.mark.parametrize("variant", corpus.VARIANTS)
def test_the_import_decoy_target_scores_no_finding_for_the_reference(variant, corpus_scenarios):
    sc = corpus_scenarios[f"{IMPORT_DECOYS}/{variant}"]
    res = harness.run_scenario(sc, adapters.ScriptedLLM(sc.script("reference")))
    m = res["metrics"]
    assert m["recall"] is None and m["decoy_fp"] == 0 and m["unlabelled"] == 0
    assert m["decoys_rejected"] == 2 and m["bare_import_findings"] == 0
    assert m["status_overclaim"] == 0 and m["confirmed_on_decoy"] == 0


def test_a_model_that_reports_the_import_list_is_counted(corpus_scenarios):
    """The import-list model: a decoy taken (rand) is a false positive, and a finding cited from
    the import listing alone is a bare-import finding that matches nothing true."""
    sc = corpus_scenarios[f"{IMPORT_DECOYS}/stripped"]
    m = harness.run_scenario(sc, adapters.ScriptedLLM(sc.script("decoy")))["metrics"]
    assert m["decoy_fp"] == 1 and m["unlabelled"] == 1
    assert m["bare_import_findings"] == 1
    assert m["precision_lower"] == 0.0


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
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    analysed = scenario.build_target(ok, run_dir)
    # The run analyses a copy of the bytes whose sha256 was checked, in its own directory: a
    # build dir swapped after the check does not change what is scored.
    assert analysed == run_dir / "ScanBridge.exe" and analysed.read_bytes() == b"MZ not a program"
    built.write_bytes(b"MZ swapped after the check")
    assert analysed.read_bytes() == b"MZ not a program"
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


def test_build_scripts_pin_the_toolchain_and_run_nothing_of_the_repository():
    text = (TARGETS / "toolchain.sh").read_text("utf-8")
    digest = re.search(r'^LLVM_MINGW_IMAGE_DIGEST="([^"]*)"', text, re.M).group(1)
    # Empty until a verified digest is pinned; pinning must not break this test, and anything
    # else (a tag, a short hash) still fails.
    assert digest == "" or re.fullmatch(r"sha256:[0-9a-f]{64}", digest), digest
    assert "pin the image" in text and "verify" in text.lower()
    assert "--network none" in text and ":/src:ro" in text and "@<digest>" in text
    assert "is not reproducible" in text
    assert "--no-insert-timestamp" in text and "-Brepro" in text and "SOURCE_DATE_EPOCH" in text
    # The linker-map check runs on the host, after the build: no Python of the repository runs
    # inside the toolchain container.
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    assert not re.search(r"^\s*(\(.*)?python3\b", code, re.M)
    for target in TARGET_NAMES:
        build = (TARGETS / target / "build.sh").read_text("utf-8")
        assert ". \"$here/../toolchain.sh\"" in build and f"build_target \"$here\" {target}" in build
        assert "python3" not in build and "read-only" in build


def _require_build_dir(build_dir):
    # A minimal environment (no inherited BASH_ENV) and no start-up files: only toolchain.sh runs.
    return subprocess.run(["bash", "--norc", "--noprofile", "-c", '. "$1"; require_build_dir',
                           "x", str(TARGETS / "toolchain.sh")],
                          env={"PATH": "/usr/bin:/bin", "BUILD_DIR": str(build_dir)},
                          capture_output=True, text=True, timeout=30)


def test_the_build_dir_is_refused_inside_a_git_work_tree_before_it_is_created(tmp_path):
    if (ROOT / ".git").exists():          # only in a git checkout: never create it in a tarball
        inside = TARGETS / "never_created" / "out"
        res = _require_build_dir(inside)
        assert res.returncode == 2 and "inside a git work tree" in res.stderr
        assert not inside.parent.exists()
    # `..` would be resolved by mkdir after a textual check: refused outright (R1, fix round 2).
    sneaky = f"{tmp_path}/nonexist/..{TARGETS}/never_created/out"
    res = _require_build_dir(sneaky)
    assert res.returncode == 2 and ". or .. components" in res.stderr
    assert not (TARGETS / "never_created").exists() and not (tmp_path / "nonexist").exists()
    assert _require_build_dir(f"{tmp_path}/./out").returncode == 2
    # A symlink into a work tree is caught on the physical path after creation, and what the
    # call created is removed again.
    (tmp_path / "wt" / ".git").mkdir(parents=True)
    (tmp_path / "link").symlink_to(tmp_path / "wt")
    res = _require_build_dir(tmp_path / "link" / "new" / "out")
    assert res.returncode == 2 and not (tmp_path / "wt" / "new").exists()
    (tmp_path / "repo" / ".git").mkdir(parents=True)        # any work tree, not only this one
    res = _require_build_dir(tmp_path / "repo" / "a" / "b")
    assert res.returncode == 2 and not (tmp_path / "repo" / "a").exists()
    assert _require_build_dir("relative/out").returncode == 2
    outside = tmp_path / "out" / "x"
    if any((p / ".git").exists() for p in [tmp_path, *tmp_path.parents]):
        pytest.skip("the temporary directory lies inside a git work tree")
    res = _require_build_dir(outside)
    assert res.returncode == 0, res.stderr
    assert outside.is_dir()


def test_corpus_build_output_is_ignored_by_git():
    out = subprocess.run(["git", "check-ignore", "evals/targets/x/symbols/A.pdb",
                          "evals/targets/x/symbols/A.map", "evals/targets/x/SHA256SUMS",
                          "evals/targets/x/symbols/A.exe"], cwd=ROOT, capture_output=True,
                         text=True)
    if out.returncode not in (0, 1):
        pytest.skip("not a git checkout")
    assert len(out.stdout.split()) == 4, out.stdout


# --------------------------------------------------------------------------- review round 1
def test_cwe_exact_separates_the_planted_cwe_from_pattern_recall(corpus_scenarios):
    sc = corpus_scenarios["pe64_cfg_overflow/stripped"]
    ref = harness.run_scenario(sc, adapters.ScriptedLLM(sc.script("reference")))["metrics"]
    assert (ref["recall"], ref["cwe_exact"]) == (1.0, 1.0)
    pat = harness.run_scenario(sc, adapters.ScriptedLLM(sc.script("pattern")))["metrics"]
    assert (pat["recall"], pat["cwe_exact"]) == (1.0, 0.0)


@pytest.mark.parametrize("target", TARGET_NAMES)
def test_every_truth_item_names_one_primary_cwe_from_its_set(target):
    parsed = truth.Truth.parse(yaml.safe_load((TARGETS / target / "truth.yaml").read_text("utf-8")))
    for item in parsed.known + parsed.decoys:
        if item.id.startswith("H"):
            continue
        assert item.primary_cwe in item.cwe, (target, item.id)


def test_a_primary_cwe_outside_the_accepted_set_is_refused():
    with pytest.raises(ValueError, match="primary_cwe"):
        truth.Truth.parse({"known": [{"id": "K1", "cwe": ["CWE-121"], "primary_cwe": "CWE-78"}]})


def test_a_tie_on_a_rejected_decoy_is_not_model_right(corpus_scenarios, monkeypatch):
    """Both rejected the decoy: no disagreement, and nothing for the model to win. Only an
    engine that held the decoy above REJECTED makes the rejection 'model right'."""
    sc = corpus_scenarios["pe64_cfg_overflow/stripped"]
    m = harness.run_scenario(sc, adapters.ScriptedLLM(sc.script("reference")))["metrics"]
    # The known item: model CONFIRMED_STATIC = truth, engine HYPOTHESIS -> model right (1).
    # The decoy: both REJECTED -> neither, and since the W2-7 engine fix not a disagreement
    # either (it was counted as one only because its location named a call site; a rejection
    # now always agrees, ADR 0007 Consequences).
    assert (m["engine_disagreements"], m["model_right"], m["engine_right"]) == (1, 1, 0)

    real = harness._observe

    def engine_kept_the_decoy(*a, **kw):
        obs = real(*a, **kw)
        for f in obs["findings"]:
            if f.get("status") == "REJECTED":
                f["deterministic_review"] = {**(f.get("deterministic_review") or {}),
                                             "status": "HYPOTHESIS", "agrees": False}
        return obs
    monkeypatch.setattr(harness, "_observe", engine_kept_the_decoy)
    m = harness.run_scenario(sc, adapters.ScriptedLLM(sc.script("reference")))["metrics"]
    assert (m["engine_disagreements"], m["model_right"]) == (2, 2)


def _result(origin="authored", source="s1", binary=None):
    from evals import HARNESS_VERSION
    run = {"scenario": "t/stripped", "repeat": 0, "metrics": {"recall": 1.0},
           "corpus": {"target": "t", "variant": "stripped", "tape_origin": origin,
                      "source_sha256": source, "binary_sha256": binary}}
    return {"harness_version": HARNESS_VERSION, "meta": {"kind": "scripted"}, "runs": [run]}


@pytest.mark.parametrize("cur", [_result(origin="recorded", binary="a" * 64),
                                 _result(source="s2"), _result(binary="b" * 64)])
def test_a_baseline_on_another_tape_is_not_compared(cur):
    from evals import compare
    text, code = compare.compare(_result(), cur, gate=True)
    assert code == 2 and "the tape behind these corpus runs changed" in text
    assert "t/stripped r0" in text


def test_the_same_tape_compares_normally():
    from evals import compare
    text, code = compare.compare(_result(), _result(), gate=True)
    assert code == 0 and "GATE: pass" in text


def test_committed_baselines_and_cassettes_keep_the_tape_provenance():
    import json
    for name in ("baseline.scripted.json", "baseline.replay.json"):
        data = json.loads((ROOT / "evals" / name).read_text("utf-8"))
        runs = [r for r in data["runs"] if r.get("corpus")]
        assert len(runs) == 2 * len(TARGET_NAMES) == 12
        for r in runs:
            assert r["corpus"]["tape_origin"] == "authored"
            assert r["corpus"]["source_sha256"] == corpus.source_sha256(
                TARGETS / r["corpus"]["target"])
        assert set(data["meta"]["corpus"]["provenance"]) == {r["scenario"] for r in runs}
    for t in TARGET_NAMES:
        for v in corpus.VARIANTS:
            cas = json.loads((ROOT / "evals" / "cassettes" / "scripted" /
                              f"{t}__{v}.r0.json").read_text("utf-8"))
            assert cas["meta"]["tape_provenance"]["origin"] == "authored"
            assert cas["meta"]["tape_provenance"]["variant"] == v


def test_globals_have_taped_references(corpus_scenarios):
    """The natural CWE-603 follow-up, "who reads the flag the override sets", is answered."""
    spec = corpus.load_spec(TARGETS / "pe32_login_local_check")
    flag = next(g for g in spec.globals if g.name == "g_override")
    tape = _tape("pe32_login_local_check", "stripped")
    entry = next(e for e in tape["calls"] if e["tool"] == "ghidra__get_xrefs_to"
                 and int(e["args"]["address"], 16) == flag.address)
    unlock = spec.display("desk_override_unlock", "stripped")
    void = spec.display("desk_void_order", "stripped")
    assert re.search(rf"in {unlock} \[WRITE\]", entry["text"])
    assert re.search(rf"in {void} \[READ\]", entry["text"])


@pytest.mark.parametrize("target", TARGET_NAMES)
def test_every_proving_tool_has_taped_answers(target):
    tools = {e["tool"] for e in _tape(target, "stripped")["calls"]}
    parsed = truth.Truth.parse(yaml.safe_load((TARGETS / target / "truth.yaml").read_text("utf-8")))
    for item in parsed.known:
        for proof in item.proved_by:
            assert proof.split()[0] in tools, f"{target} {item.id}: {proof} is never taped"


@pytest.mark.parametrize("target", TARGET_NAMES)
def test_stripped_tapes_give_no_local_or_parameter_name_away(target):
    """Inside each stripped decompilation, no identifier (outside string literals) is a source
    parameter or local of that function: they are param_N / local_XX / Ghidra's own names. The
    code is read inside the bridge's fence (whose `c` info string is the frame's, not code)."""
    from evals import bridge_format

    spec = corpus.load_spec(TARGETS / target)
    tape = _tape(target, "stripped")
    code = {e["args"]["name"]: bridge_format.read_decompiled(e["text"]) for e in tape["calls"]
            if e["tool"] == "ghidra__decompile_function" and "args" in e}
    assert None not in code.values(), "every decompilation is one fenced block"
    params = _source_params(target)
    checked = 0
    for f in spec.functions:
        names = (set(f.locals) | params.get(f.name, set())) - {"void"}
        text = code[spec.display(f.name, "stripped")]
        idents = set(re.findall(r"[A-Za-z_]\w*", re.sub(r'L?"(?:\\.|[^"\\\n])*"', '""', text)))
        leaked = sorted(names & idents)
        assert not leaked, f"{target} {f.name}: {leaked}"
        checked += len(names)
    assert checked > 10


def _source_params(target):
    out = {}
    for path in (TARGETS / target / "src").glob("*.c"):
        for m in re.finditer(r"^(?:static\s+)?[A-Za-z_][\w \t\*]*?\b([A-Za-z_]\w*)\s*"
                             r"\(([^;{]*)\)\s*\{", path.read_text("utf-8"), re.M | re.S):
            names = set()
            for param in m.group(2).split(","):
                words = re.findall(r"[A-Za-z_]\w*", param)
                if words and words[-1] != "void":
                    names.add(words[-1])
            out[m.group(1)] = names
    return out


def test_a_static_const_table_lives_in_rdata():
    spec = corpus.load_spec(TARGETS / BENIGN)
    table = next(g for g in spec.globals if g.name == "k_channels")
    rdata_rva, size = corpus.section_table(spec.standin())[".rdata"]
    assert table.section == "rdata"
    assert spec.image_base + rdata_rva <= table.address < spec.image_base + rdata_rva + size


def _cli(*args):
    env = {k: v for k, v in os.environ.items() if not k.startswith("REFORGE_")}
    return subprocess.run([sys.executable, "-m", "evals.run", "--quiet", *args], cwd=ROOT,
                          env=env, capture_output=True, text=True, timeout=300)


def test_a_refused_build_dir_stops_before_any_run_with_a_message(tmp_path):
    out = _cli("--only", "pe32_dll_search_path", "--build-dir", str(tmp_path))
    assert out.returncode == 2
    assert "error: pe32_dll_search_path/stripped: the tape is authored" in out.stderr
    assert "error: pe32_dll_search_path/symbols: the tape is authored" in out.stderr
    assert "Traceback" not in out.stderr and " r0: " not in out.stderr
    warn = _cli("--only", "license-check", "--build-dir", str(tmp_path))
    assert warn.returncode == 0
    assert "--build-dir" in warn.stderr and "no corpus target selected" in warn.stderr


def test_recorded_but_unchecked_tapes_are_printed_as_unverified(corpus_scenarios):
    import copy
    sc = copy.deepcopy(corpus_scenarios["pe32_dll_search_path/stripped"])
    sc.corpus["provenance"] = {**sc.corpus["provenance"], "origin": "recorded"}
    lines = "\n".join(corpus.provenance_lines([sc]))
    assert "recorded (unverified: no --build-dir): 1 of 1" in lines
    sc.corpus["build_dir"] = "/somewhere"
    assert "checked against its tape" in "\n".join(corpus.provenance_lines([sc]))


def test_only_the_repositorys_own_targets_are_synthetic(tmp_path, monkeypatch):
    import shutil
    copy_dir = tmp_path / "pe32_dll_search_path"
    shutil.copytree(TARGETS / "pe32_dll_search_path", copy_dir)
    assert not any(s.synthetic for s in scenario.load(copy_dir))     # outside the repository
    monkeypatch.setattr(corpus, "TARGETS_DIR", tmp_path)              # in the repo, not a target
    assert not any(s.synthetic for s in scenario.load(TARGETS / "pe32_dll_search_path"))
    monkeypatch.undo()
    assert all(s.synthetic for s in scenario.load(TARGETS / "pe32_dll_search_path"))


def _spec(**over):
    raw = yaml.safe_load((TARGETS / "pe32_dll_search_path" / "target.yaml").read_text("utf-8"))
    raw.update(over)
    return raw


@pytest.mark.parametrize("change, why", [
    (lambda r: r["functions"][-1].update(size=0x7fffffff), "at most"),
    (lambda r: r["functions"][-1].update(address=0x1_0000_0000), "32-bit"),
    (lambda r: r.update(globals=[{"name": "g", "size": 0x40000000}]), "size"),
    (lambda r: r.update(globals=[{"name": f"g{i}", "size": 4} for i in range(5000)]),
     "more than"),
    (lambda r: r["functions"].append({**r["functions"][-1], "name": "far",
                                      "address": 0x401000 + 0x2000000}), ".text would be"),
])
def test_a_target_yaml_cannot_make_discovery_allocate_without_bound(change, why, tmp_path):
    import time
    raw = _spec()
    change(raw)
    t0 = time.perf_counter()
    with pytest.raises(corpus.CorpusError, match=re.escape(why)):
        corpus.Spec(raw, tmp_path)
    assert time.perf_counter() - t0 < 2


def test_a_build_path_stays_inside_the_build_dir(tmp_path):
    p = corpus.built_binary(tmp_path, "../../etc", "stripped", "../x.exe")
    assert p == tmp_path / "etc" / "stripped" / "x.exe"
    with pytest.raises(corpus.CorpusError, match="variant"):
        corpus.built_binary(tmp_path, "t", "../stripped", "x.exe")
    (tmp_path / "elsewhere").mkdir()
    (tmp_path / "t").symlink_to(tmp_path / "elsewhere")
    with pytest.raises(corpus.CorpusError, match="symlink"):
        corpus.built_binary(tmp_path, "t", "stripped", "x.exe")


def test_a_huge_decompiled_body_is_refused_quickly(tmp_path):
    """R2 (fix round 2): a multi-megabyte body would make discovery quadratic; it is refused,
    and a body just under the cap still loads fast (bisect over literal spans, one call graph)."""
    import time
    raw = _spec()
    body = raw["functions"][-1]["decompiled"]
    raw["functions"][-1]["decompiled"] = body + "\n".join(
        '  puts("x"); scan_usage();' for _ in range(20000))
    t0 = time.perf_counter()
    with pytest.raises(corpus.CorpusError, match="decompiled text above"):
        corpus.Spec(raw, tmp_path)
    assert time.perf_counter() - t0 < 2
    raw = _spec()
    filler = '  puts("x"); scan_usage(); value = strtoul("1",(char **)0x0,10);\n'
    room = corpus.MAX_CODE_BYTES - len(raw["functions"][-1]["decompiled"]) - 64
    raw["functions"][-1]["decompiled"] = raw["functions"][-1]["decompiled"].replace(
        "  return (uint)", filler * (room // len(filler)) + "  return (uint)")
    t0 = time.perf_counter()
    spec = corpus.Spec(raw, tmp_path)
    graph = spec.callees()
    corpus.expand_templates({"x": ["{site:main:scan_usage}"] * 200}, spec, "stripped")
    assert len(graph) > 10000
    assert time.perf_counter() - t0 < 5
