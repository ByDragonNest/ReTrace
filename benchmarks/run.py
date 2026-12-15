#!/usr/bin/env python3
"""Run the ReTrace benchmark corpus and report precision, recall, cost and timing.

    python -m benchmarks.run                      # run and print
    python -m benchmarks.run --json out.json      # also write the machine-readable result
    python -m benchmarks.run --baseline benchmarks/baseline.json   # compare, non-zero on regression
    python -m benchmarks.run --write-baseline     # record a new baseline (deliberate act)

Scope, stated plainly so the numbers are not read as more than they are:

* This measures the **deterministic** analysis path - `static_analysis.analyze()` and everything
  under it. No LLM, no MCP server, no network. That path is the one that must be reproducible, and
  it is the one the product's precision claims rest on.
* The corpus is synthetic (`benchmarks/corpus.py`). It exercises header mitigations (PE32, PE32+,
  ELF64 x86-64, ELF32 ARM, a kernel driver), component fingerprinting, crypto markers, hardcoded
  secrets, packing heuristics and parser robustness, and it is scored per class and per CWE as
  well as in aggregate, with each true positive's severity and CWE graded. It does **not**
  exercise decompilation, call-graph reachability or dataflow, because those need a real
  compiled program and a live Ghidra. Those numbers do not exist yet and are not implied here.
* Call-site localisation is measured against a **stub-xref layer** (`StubXrefHost`): a fixture
  declares its call sites, and the stub answers xref queries from that declaration in Ghidra's
  own output format, with decoys. That measures what ReTrace does with xref output (which tool
  it picks, per-symbol queries, which references count as call sites, what a located row claims);
  it does not measure whether Ghidra finds the references in a real program.
* Token, latency and cost per model are not measured: nothing in this path calls a model.
  The columns exist in the schema so the LLM-orchestrated path can be added without changing the
  report format.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import platform
import re
import statistics
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

if __package__:                                   # python -m benchmarks.run
    from . import corpus, metrics, review
else:                                             # python benchmarks/run.py
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from benchmarks import corpus, metrics, review

ROOT = Path(__file__).resolve().parent.parent
REPEATS_FOR_STABILITY = 3


def _peak_rss_mb() -> float:
    """Peak resident set size. 0.0 on Windows, where `resource` does not exist.

    Imported here rather than at module level: `tests/test_benchmarks.py` imports this module,
    and a top-level `import resource` failed every one of those tests on the Windows runner.
    """
    try:
        import resource
    except ImportError:
        return 0.0
    usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    # Linux reports kilobytes, macOS bytes.
    return usage / (1024 * 1024) if sys.platform == "darwin" else usage / 1024


#: The artifact type `heuristics.analyze` dispatches on, per trace fixture kind.
_TRACE_TYPES = {"procmon": "procmon_xml", "pcap": "pcap"}
#: A trace evidence line names its event or frame: `#<n> ...` (W4-3).
_TRACE_REF = re.compile(r"^#\d+ ")


def trace_finding(f: dict[str, Any]) -> dict[str, Any]:
    """A heuristic result as the scorer reads a finding. Its key is the rule id
    (`procmon.dll_hijack.writable` -> `procmon/dll-hijack-writable`), its CWE the primary one;
    it counts as evidence-complete only when every evidence line cites an event or frame."""
    fid = str(f.get("id") or "")
    kind, _, rule = fid.partition(".")
    cwe = f.get("cwe") or []
    evidence = [str(e) for e in f.get("evidence") or []]
    located = bool(evidence) and all(_TRACE_REF.match(e) for e in evidence)
    return {"vuln_type": kind, "title": rule.replace(".", "-"),
            "severity": str(f.get("severity") or "").upper(),
            "cwe": (cwe[0] if isinstance(cwe, list) and cwe else cwe) or None,
            "evidence_source": kind if located else "",
            "evidence_type": "trace event" if located else "",
            "evidence": evidence}


def analyze_fixture(fixture, path: Path) -> dict[str, Any]:
    """The analyzer the product runs on this kind of input: `static_analysis.analyze` for a
    binary, `heuristics.analyze` (scoped to the fixture's target process) for a trace."""
    if fixture.kind == "binary":
        from reforge import static_analysis
        return static_analysis.analyze(str(path))
    from reforge import heuristics
    rec = {"path": str(path), "type": _TRACE_TYPES[fixture.kind], "name": fixture.name}
    result = heuristics.analyze(rec, target_names=[fixture.scope] if fixture.scope else None)
    return {**result, "findings": [trace_finding(f) for f in result.get("findings") or []]}


def run_once(directory: Path) -> dict[str, Any]:
    per_fixture: list[dict[str, Any]] = []
    for fixture in corpus.fixtures():
        path = fixture.write(directory)
        started = time.perf_counter()
        try:
            result = analyze_fixture(fixture, path)
            crashed = False
            error = result.get("error") or ""
        except Exception as exc:               # a crash is a result, not an excuse to stop
            result, crashed, error = {"findings": []}, True, f"{type(exc).__name__}: {exc}"
        elapsed_ms = (time.perf_counter() - started) * 1000

        findings = result.get("findings") or []
        actual = {metrics.finding_key(f) for f in findings}
        sc = metrics.score(fixture.expected, actual)
        chain_report = _score_chains(fixture, result)
        per_fixture.append({
            "fixture": fixture.name,
            "tags": fixture.tags,
            "bytes": path.stat().st_size,
            "crashed": crashed,
            "error": error,
            "elapsed_ms": round(elapsed_ms, 3),
            "findings": len(findings),
            "evidence_completeness": round(metrics.evidence_completeness(findings), 4),
            "findings_located": metrics.located_count(findings),
            **sc.as_dict(),
            **metrics.grade_claims(findings, fixture.expected, fixture.truth()),
            **metrics.grade_arch(fixture.arch, result),
            **chain_report,
        })
    return {"fixtures": per_fixture}


# --------------------------------------------------------------------------- stub-xref layer
class _StubTool:
    def __init__(self, name: str, props: list[str]):
        self.server = "ghidra"
        self.name = name
        self.qualified = f"ghidra__{name}"
        self.schema = {"type": "object", "properties": {p: {"type": "string"} for p in props}}


#: The xref-shaped tools of the bundled Ghidra bridge (`servers/bridge_mcp_ghidra.py`), so tool
#: selection is measured as well: only `get_function_xrefs` answers "who references this symbol".
_STUB_CATALOG = [
    _StubTool("decompile_callers", ["name", "limit"]),
    _StubTool("get_function_xrefs", ["name", "offset", "limit"]),
    _StubTool("get_xrefs_from", ["address", "offset", "limit"]),
    _StubTool("get_xrefs_to", ["address", "offset", "limit"]),
]
#: Where the stub puts its decoys: a sink's own thunk (the jump into the import), a function
#: pointer taken elsewhere, and a DATA reference from `operator[]`. None is a call site, and none
#: may be located.
_DECOY_THUNK = "00405000"
_DECOY_POINTER = ("00406010", "FUN_00406000")
#: A DATA reference from a function whose name ends in `[]`: its type must still be read as DATA.
_DECOY_OPERATOR = "00406020"


class StubXrefHost:
    """Answers xref queries from a fixture's declared call sites, in GhidraMCP's line format
    (`From 00401234 in FUN_00401200 [UNCONDITIONAL_CALL]`, addresses without `0x`).

    Every answer for a declared sink also carries the three decoys above, and any tool other than
    `get_function_xrefs` answers with addresses from decompiled code. A located row that is not a
    declared call site is therefore a measured defect, not a guess.
    """

    def __init__(self, callsites: dict[str, list[Any]]):
        self.callsites = callsites or {}
        self.calls: list[Any] = []

    def catalog(self):
        return list(_STUB_CATALOG)

    async def call(self, qualified: str, args: dict[str, Any]) -> dict[str, Any]:
        self.calls.append((qualified, dict(args)))
        tool = qualified.split("__", 1)[-1]
        if tool != "get_function_xrefs":
            return {"is_error": False,
                    "text": "## Caller @ 0xdead0000\n  uVar1 = 0x41414141;\n  FUN_0badf00d(0x7fff0000);"}
        name = str(args.get("name") or "")
        sites = self.callsites.get(name) or []
        if not sites:
            return {"is_error": False, "text": f"No references found to {name}"}
        lines = [f"From {addr[2:].zfill(8)} in {func} [UNCONDITIONAL_CALL]" for addr, func in sites]
        lines.append(f"From {_DECOY_THUNK} in {name} [UNCONDITIONAL_JUMP]")
        lines.append(f"From {_DECOY_POINTER[0]} in {_DECOY_POINTER[1]} [DATA]")
        lines.append(f"From {_DECOY_OPERATOR} in operator[] [DATA]")
        return {"is_error": False, "text": "\n".join(lines)}


def _localize(fixture, emitted: list[dict[str, Any]]) -> dict[str, Any]:
    """Run the product's localisation (`xref_enrich.query_sinks` + `localize`) against the stub."""
    from reforge import xref_enrich as _xe

    host = StubXrefHost(getattr(fixture, "callsites", None) or {})
    info = _xe._pick_xref_tool(host)
    symbols, _ = _xe.sink_symbols(emitted)        # the job's own fan-out, not a copy of it
    # The stub host runs nothing; the benchmark measures localisation, not the gate.
    results = asyncio.run(_xe.query_sinks(info, symbols,
                                          call=lambda i, a: host.call(i.qualified, a),
                                          max_sites=_xe.DEFAULT_SITES_PER_SINK))
    return _xe.localize(emitted, results, xref_tool=info.qualified if info else "")


def _norm_addr(addr: str) -> str:
    digits = addr[2:] if addr.lower().startswith("0x") else addr
    return "0x" + (digits.lower().lstrip("0") or "0")


def _score_callsites(fixture, emitted: list[dict[str, Any]], has_source: bool) -> dict[str, Any]:
    """Call-site localisation: located ÷ declared, and every located row must be a declared call
    site at `path` tier with a precise location and no invented source."""
    import re

    from reforge import source_to_sink as _s2s

    declared = {(sym, _norm_addr(addr), func)
                for sym, sites in (getattr(fixture, "callsites", None) or {}).items()
                for addr, func in sites}
    out = _localize(fixture, emitted) if emitted else {"located": []}
    located = out["located"]
    violations = []
    hits = set()
    for row in located:
        key = (row.get("sink", ""), row.get("callsite", ""), row.get("function", ""))
        if key not in declared:
            violations.append(f"located a call site nothing declares: {key[0]} at {key[1]} "
                              f"in {key[2] or '?'}")
            continue
        hits.add(key)
        if row.get("tier") != _s2s.TIER_PATH:
            violations.append(f"{key[0]} at {key[1]} claimed tier {row.get('tier')} from an xref")
        if row.get("confidence", 0.0) > _s2s._TIER_CEILING[_s2s.TIER_PATH] + 1e-9:
            violations.append(f"{key[0]} at {key[1]} exceeds the path-tier confidence ceiling")
        # The address is read from `callsite` only; `location` is display text built from it.
        if not re.fullmatch(r"0x[0-9a-f]{1,16}", str(row.get("callsite") or "")):
            violations.append(f"{key[0]} at {key[1]} has no well-formed call-site address")
        if row.get("location") != (f"{key[2]} @ {key[1]}" if key[2] else key[1]):
            violations.append(f"{key[0]} at {key[1]} has a location that does not match it")
        if not has_source and row.get("source"):
            violations.append(f"{key[0]} at {key[1]} names source {row['source']!r}, "
                              "but the binary imports none")
    return {
        "callsites_declared": len(declared),
        "callsites_located": len(hits),
        "callsite_rows": len(located),
        "callsite_max_confidence": round(max((r.get("confidence", 0.0) for r in located),
                                             default=0.0), 3),
        "callsite_violations": violations,
    }


def _score_chains(fixture, result: dict[str, Any]) -> dict[str, Any]:
    """Measure the source→sink output: how many rows, at what tier, at what confidence, and how
    many declared call sites the localisation finds.

    Separate from finding precision on purpose. Candidate chains are not findings - they are where
    to look - so counting them as false positives would be wrong. But their volume *is* the cost
    the analyst pays, so it is measured in its own right instead of going unmeasured because it did
    not fit the existing metric.

    The rows come from `source_to_sink.candidate_chains`, the function the product uses: a binary
    with sinks and no imported source yields sink-only rows, and any row naming a source there is
    a fabricated source and a violation.
    """
    from reforge import sinks as _sinks
    from reforge import source_to_sink as _s2s

    expectation = getattr(fixture, "chains", None)
    if expectation is None:
        return {}
    imports = result.get("imports") or []
    emitted = _s2s.candidate_chains(imports) if imports else []
    rows = [c for c in emitted if not c.get("_meta")]
    meta = next((c for c in emitted if c.get("_meta")), {})
    has_source = bool(_sinks.inventory(imports).get("sources")) if imports else False
    located = _score_callsites(fixture, emitted, has_source)
    if not rows:
        return {"chain_rows": 0, "chain_violations": located.pop("callsite_violations"),
                **located}

    violations = []
    if len(rows) > expectation.max_rows:
        violations.append(f"{len(rows)} rows exceeds the ceiling of {expectation.max_rows}")
    ceiling = _s2s.TIER_ORDER.index(expectation.max_tier)
    for row in rows:
        if _s2s.TIER_ORDER.index(row.get("tier", "capability")) > ceiling:
            violations.append(f"{row['sink_class']} claimed tier {row['tier']} with no call site")
            break
    worst = max((row.get("confidence", 0.0) for row in rows), default=0.0)
    if worst > expectation.max_confidence + 1e-9:
        violations.append(f"confidence {worst} exceeds the cap {expectation.max_confidence}")
    if expectation.expect_mitigations and not any(row.get("mitigating_symbols") for row in rows):
        violations.append("bounded counterparts are imported but were not recorded")
    if not has_source:
        invented = sorted({row["source"] for row in rows if row.get("source")})
        if invented:
            violations.append(f"no input source is imported, yet rows name {invented}")
    violations.extend(located.pop("callsite_violations"))

    return {
        "chain_rows": len(rows),
        "chain_pairings_considered": meta.get("pairings_considered", 0),
        "chain_max_confidence": round(worst, 3),
        "chain_violations": violations,
        **located,
    }


def _ratio(num: int, den: int) -> float:
    """num ÷ den, and 1.0 when nothing was declared (nothing to miss)."""
    return round(num / den, 4) if den else 1.0


def aggregate(run: dict[str, Any]) -> dict[str, Any]:
    rows = run["fixtures"]
    total = metrics.Score()
    for row in rows:
        total = total.merge(metrics.Score(
            true_positives={f"{row['fixture']}::{k}" for k in range(row["tp"])},
            false_positives={f"{row['fixture']}::{k}" for k in row["false_positives"]},
            false_negatives={f"{row['fixture']}::{k}" for k in row["false_negatives"]},
        ))
    timings = [row["elapsed_ms"] for row in rows]
    negatives = [row for row in rows if "negative" in row["tags"] or "malformed" in row["tags"]]
    fp_on_negatives = sum(len(row["false_positives"]) for row in negatives)
    return {
        "precision": round(total.precision, 4),
        "recall": round(total.recall, 4),
        "f1": round(total.f1, 4),
        "true_positives": len(total.true_positives),
        "false_positives": len(total.false_positives),
        "false_negatives": len(total.false_negatives),
        "false_positives_per_artifact": round(
            len(total.false_positives) / len(rows), 4) if rows else 0.0,
        "false_positives_on_negative_fixtures": fp_on_negatives,
        "crashes": sum(1 for row in rows if row["crashed"]),
        "chain_rows_total": sum(row.get("chain_rows", 0) for row in rows),
        "chain_pairings_considered": sum(row.get("chain_pairings_considered", 0) for row in rows),
        # Call-site localisation against the stub-xref layer: located ÷ declared. Before W2-4
        # this was 0.0 (grouped sink names were sent to the xref tool as one symbol).
        "callsites_declared": sum(row.get("callsites_declared", 0) for row in rows),
        "callsites_located": sum(row.get("callsites_located", 0) for row in rows),
        "callsite_rows_total": sum(row.get("callsite_rows", 0) for row in rows),
        "callsite_localization_recall": _ratio(
            sum(row.get("callsites_located", 0) for row in rows),
            sum(row.get("callsites_declared", 0) for row in rows)),
        "chain_violations": [f"{row['fixture']}: {v}"
                             for row in rows for v in row.get("chain_violations", [])],
        "evidence_completeness": round(
            statistics.fmean([row["evidence_completeness"] for row in rows]), 4) if rows else 1.0,
        # Share of all findings whose evidence names a position (file offset, RVA, program
        # header, trace event): the "where" of each finding (W4-5).
        "evidence_located": _ratio(sum(row.get("findings_located", 0) for row in rows),
                                   sum(row.get("findings", 0) for row in rows)),
        "latency_ms": {
            "total": round(sum(timings), 2),
            "mean": round(statistics.fmean(timings), 3) if timings else 0.0,
            "p50": round(metrics.percentile(timings, 50), 3),
            "p95": round(metrics.percentile(timings, 95), 3),
            "p99": round(metrics.percentile(timings, 99), 3),
            "max": round(max(timings), 3) if timings else 0.0,
        },
        # Deterministic path: no model is called, so these are structurally zero rather than
        # unmeasured. Stated explicitly so the absence is not mistaken for an omission.
        "llm": {"calls": 0, "input_tokens": 0, "output_tokens": 0, "estimated_cost_usd": 0.0},
        # Per class and per CWE, severity overclaims and CWE mismatches (W2-11).
        **metrics.breakdown(rows),
    }


def stability(directory: Path, repeats: int = REPEATS_FOR_STABILITY) -> dict[str, Any]:
    """Identical input, identical configuration, N runs. Any variation is a defect."""
    signatures = []
    for _ in range(repeats):
        run = run_once(directory)
        signatures.append(json.dumps(
            [[row["fixture"], sorted(row["false_positives"]), sorted(row["false_negatives"]),
              row["findings"], row.get("chain_rows", 0), row.get("callsite_rows", 0),
              row.get("callsites_located", 0), row.get("severity_overclaims", []),
              row.get("cwe_mismatches", [])] for row in run["fixtures"]], sort_keys=True))
    return {"repeats": repeats, "deterministic": len(set(signatures)) == 1}


def compare(current: dict[str, Any], baseline: dict[str, Any]) -> list[str]:
    """Regressions only. An improvement is reported but never fails the build."""
    problems = []
    cur, base = current["summary"], baseline["summary"]
    for metric in ("precision", "recall", "f1"):
        if cur[metric] < base[metric] - 1e-9:
            problems.append(f"{metric} regressed: {base[metric]} -> {cur[metric]}")
    if cur["false_positives"] > base["false_positives"]:
        problems.append(f"false positives rose: {base['false_positives']} -> {cur['false_positives']}")
    if cur["crashes"] > base["crashes"]:
        problems.append(f"crashes rose: {base['crashes']} -> {cur['crashes']}")
    if cur.get("chain_violations"):
        problems.extend(f"source->sink: {v}" for v in cur["chain_violations"])
    if cur.get("chain_rows_total", 0) > base.get("chain_rows_total", 10 ** 9):
        problems.append(f"source->sink rows rose: {base['chain_rows_total']} -> "
                        f"{cur['chain_rows_total']}")
    # Call-site localisation. A baseline recorded before W2-4 has no such keys, so nothing fails
    # against it; from then on recall, the located count and the located-row volume are gated.
    if "callsite_localization_recall" in base:
        if cur.get("callsite_localization_recall", 0.0) < base["callsite_localization_recall"] - 1e-9:
            problems.append(f"call-site localization recall regressed: "
                            f"{base['callsite_localization_recall']} -> "
                            f"{cur.get('callsite_localization_recall', 0.0)}")
        if cur.get("callsites_located", 0) < base.get("callsites_located", 0):
            problems.append(f"located call sites fell: {base.get('callsites_located', 0)} -> "
                            f"{cur.get('callsites_located', 0)}")
        if cur.get("callsite_rows_total", 0) > base.get("callsite_rows_total", 10 ** 9):
            problems.append(f"located call-site rows rose: {base['callsite_rows_total']} -> "
                            f"{cur.get('callsite_rows_total', 0)}")
    # Where each finding was seen (W4-5): the share that names a position may not fall.
    if ("evidence_located" in base
            and cur.get("evidence_located", 0.0) < base["evidence_located"] - 1e-9):
        problems.append(f"evidence located regressed: {base['evidence_located']} -> "
                        f"{cur.get('evidence_located', 0.0)}")
    # Per class and per CWE: a regression in a small class (weak crypto, secrets) fails on its
    # own instead of hiding inside an aggregate that is mostly hardening keys.
    problems.extend(metrics.compare_breakdown(cur, base))
    if not current["stability"]["deterministic"]:
        problems.append("results are no longer reproducible across identical runs")
    # The review dimension (W2-9, benchmarks/review.py): false alarms gated at zero, recall
    # against the baseline when it records one. A partial result without it (the test suite
    # compares the analyzers alone) is gated by tests/test_grounded_review.py instead.
    if "review" in current:
        problems.extend(review.compare(current["review"], baseline.get("review")))
    # Latency is a property of the machine as much as of the code: the committed baseline was
    # recorded on a laptop, and a CI runner on the same commit measured 4x its p95 (35 -> 143 ms)
    # with nothing changed. A 3x threshold therefore failed the build on hardware, not on a
    # regression. Precision, recall, false positives, crashes and reproducibility are the gate;
    # latency fails only for a catastrophic move (an accidental quadratic path), and is otherwise
    # reported so a real drift is visible in the artifact.
    p95_base, p95_cur = base["latency_ms"]["p95"], cur["latency_ms"]["p95"]
    if p95_cur > max(p95_base * 20, 500):
        problems.append(f"p95 latency regressed catastrophically: {p95_base} -> {p95_cur} ms")
    return problems


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--json", type=Path, help="write the full result here")
    ap.add_argument("--baseline", type=Path, help="compare against this baseline and fail on regression")
    ap.add_argument("--write-baseline", action="store_true",
                    help="record the current result as benchmarks/baseline.json")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    with tempfile.TemporaryDirectory(prefix="retrace-bench-") as tmp:
        directory = Path(tmp)
        run = run_once(directory)
        result = {
            "schema": 2,                  # 2: by_class, by_cwe, severity overclaims (W2-11)
            "summary": aggregate(run),
            "stability": stability(directory),
            "fixtures": run["fixtures"],
            "review": review.summary(review.run(directory)),
            "environment": {
                "python": platform.python_version(),
                "platform": platform.system(),
                "peak_rss_mb": round(_peak_rss_mb(), 1),
            },
        }

    if not args.quiet:
        _print(result)

    if args.json:
        args.json.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.write_baseline:
        target = ROOT / "benchmarks" / "baseline.json"
        target.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"\nbaseline written: {target}")
    if args.baseline:
        base = json.loads(args.baseline.read_text(encoding="utf-8"))
        problems = compare(result, base)
        if problems:
            print("\nREGRESSION:", file=sys.stderr)
            for p in problems:
                print(f"  - {p}", file=sys.stderr)
            return 1
        print("\nno regression against the baseline")
    return 0


def _print(result: dict[str, Any]) -> None:
    s = result["summary"]
    print(f"{'fixture':<34} {'find':>4} {'tp':>3} {'fp':>3} {'fn':>3} {'ms':>8}  notes")
    print("-" * 86)
    for row in result["fixtures"]:
        notes = []
        if row["crashed"]:
            notes.append("CRASH " + row["error"][:40])
        if row["false_positives"]:
            notes.append("FP: " + ", ".join(row["false_positives"])[:46])
        if row["false_negatives"]:
            notes.append("FN: " + ", ".join(row["false_negatives"])[:46])
        print(f"{row['fixture']:<34} {row['findings']:>4} {row['tp']:>3} {row['fp']:>3} "
              f"{row['fn']:>3} {row['elapsed_ms']:>8.2f}  {' | '.join(notes)}")
    print("-" * 86)
    print(f"precision {s['precision']:.3f}   recall {s['recall']:.3f}   F1 {s['f1']:.3f}   "
          f"FP/artifact {s['false_positives_per_artifact']:.3f}")
    print(f"crashes {s['crashes']}   FP on negative fixtures {s['false_positives_on_negative_fixtures']}"
          f"   evidence completeness {s['evidence_completeness']:.3f}"
          f"   located {s.get('evidence_located', 0.0):.3f}")
    print(f"source->sink  {s.get('chain_rows_total', 0)} rows from "
          f"{s.get('chain_pairings_considered', 0)} pairings   "
          f"violations {len(s.get('chain_violations', []))}")
    print(f"call sites    located {s.get('callsites_located', 0)}/"
          f"{s.get('callsites_declared', 0)} declared (stub xref)   "
          f"recall {s.get('callsite_localization_recall', 0.0):.3f}   "
          f"located rows {s.get('callsite_rows_total', 0)}")
    for line in metrics.render_breakdown(s):
        print(line)
    rv = result.get("review") or {}
    if rv:
        print(f"review        flagged {rv['flagged_ungrounded']}/{rv['ungrounded']} ungrounded "
              f"(recall {rv['hallucination_recall']:.3f}, {rv['blind_spots']} known blind spot)"
              f"   false alarms {rv['flagged_grounded']}/{rv['grounded']} grounded")
        if "lift_cases" in rv:
            # Batch 19 (P1-2): the strcpy/memcpy anti-FP rule lifted by a stop bound to the call
            # site, and the near misses that must leave it in place.
            print(f"review lift   {rv['lifted']}/{rv['lift_cases']} bound stop(s) lifted the "
                  f"anti-FP rule   near misses lifted {rv['near_misses_lifted']}/"
                  f"{rv['lift_near_misses']}   lifted and reviewed CONFIRMED "
                  f"{rv.get('lifted_confirmed', 0)}")
        if "rejection_cases" in rv:
            # Batch 21: model rejections the project's evidence contradicts are held open; the
            # near misses stand. Anti-FP coverage of the Win32 copy family and CreateFileA.
            print(f"review reject {rv['rejections_held']}/{rv['rejection_cases']} contradicted "
                  f"rejection(s) held   near misses held {rv['near_misses_held']}/"
                  f"{rv['rejection_near_misses']}   anti-FP mismatches "
                  f"{rv['antifp_mismatches']}/{rv['antifp_cases']}")
        if "ledger_cases" in rv:
            # Batch 22: the call-site ledger's own outcomes, and a model's refutations checked
            # against the stored call sites.
            print(f"review ledger outcome mismatches {rv['ledger_mismatches']}/"
                  f"{rv['ledger_cases']}   refutation errors {rv['ledger_refusal_errors']}/"
                  f"{rv['ledger_refusal_cases']}")
    lat = s["latency_ms"]
    print(f"latency  total {lat['total']:.1f} ms   p50 {lat['p50']:.2f}   p95 {lat['p95']:.2f}   "
          f"p99 {lat['p99']:.2f}   max {lat['max']:.2f}")
    print(f"peak RSS {result['environment']['peak_rss_mb']:.1f} MB   "
          f"reproducible across {result['stability']['repeats']} runs: "
          f"{result['stability']['deterministic']}")


if __name__ == "__main__":
    raise SystemExit(main())
