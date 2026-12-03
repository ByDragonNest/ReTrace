"""Compare a run against a baseline, and the CI gate.

    python -m evals.compare evals/baseline.scripted.json current.json [--gate]

Runs are paired by (scenario, repeat). For each metric the table shows the baseline and current
mean ± sd [min, max], the delta and a verdict from a fixed rule:

* deterministic models (scripted, replay): any pair that moved in the bad direction is WORSE;
  there is no noise to excuse it.
* live models: the 95 % paired bootstrap CI of the difference. It excludes 0 on the bad side:
  WORSE; on the good side: BETTER; otherwise INCONCLUSIVE, printed as "too small to tell" with n
  and the smallest change this sample could detect.

WORSE is printed first and in words. The gate (`--gate`) applies to deterministic runs only, on
the metrics `score.METRICS` marks as gated. It also fails when a baseline (scenario, repeat) run
is missing, or when a gated metric the baseline measured is None or absent in the current run.
A metric no baseline run carries (a counter added since it was recorded) is named on its own
line and not judged until the baseline is re-recorded. Live results are advisory. A result
whose `meta.status` says it is superseded is refused (exit 2).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import HARNESS_VERSION, stats
from .score import HIGHER, INFO, LOWER, METRICS

DETERMINISTIC = ("scripted", "replay")
#: Measured on the machine, so noisy even when the model is not: never judged exactly.
TIMING = {"wall_s"}


def _pairs(base: Dict[str, Any], cur: Dict[str, Any], metric: str
           ) -> Dict[Tuple[str, int], Tuple[float, float]]:
    b = {(r["scenario"], r["repeat"]): r["metrics"].get(metric) for r in base["runs"]}
    c = {(r["scenario"], r["repeat"]): r["metrics"].get(metric) for r in cur["runs"]}
    return {k: (float(b[k]), float(c[k])) for k in sorted(set(b) & set(c))
            if b[k] is not None and c[k] is not None}


def _bad(direction: str, diff: float) -> bool:
    return (direction == HIGHER and diff < 0) or (direction == LOWER and diff > 0)


def verdict(direction: str, diffs: List[float], deterministic: bool) -> Dict[str, Any]:
    if all(d == 0 for d in diffs):
        return {"verdict": "SAME"}
    if direction == INFO:
        return {"verdict": "CHANGED"}
    if deterministic:
        if any(_bad(direction, d) for d in diffs):
            return {"verdict": "WORSE"}
        return {"verdict": "BETTER"}
    lo, hi = stats.bootstrap_ci(diffs)
    out = {"ci": [lo, hi], "n": len(diffs), "mde": stats.min_detectable_effect(diffs)}
    bad_side = (hi < 0) if direction == HIGHER else (lo > 0)
    good_side = (lo > 0) if direction == HIGHER else (hi < 0)
    if len(diffs) >= 2 and bad_side:
        return {"verdict": "WORSE", **out}
    if len(diffs) >= 2 and good_side:
        return {"verdict": "BETTER", **out}
    return {"verdict": "INCONCLUSIVE", **out}


#: What identifies the tape a corpus run was scored on (run["corpus"], evals/run.py).
TAPE_KEYS = ("tape_origin", "source_sha256", "binary_sha256")


def provenance_changes(base: Dict[str, Any], cur: Dict[str, Any]) -> List[str]:
    """Paired runs whose corpus tape differs between the two results: an authored tape against a
    recorded one, or a tape from another src/ or another binary. Such a pair is not a change of
    the model or the product, and must not be judged as one."""
    b = {(r["scenario"], r["repeat"]): r.get("corpus") for r in base["runs"]}
    out = []
    for r in cur["runs"]:
        key = (r["scenario"], r["repeat"])
        if key not in b:
            continue
        old, new = b[key] or {}, r.get("corpus") or {}
        if not old and not new:
            continue
        diff = [k for k in TAPE_KEYS if old.get(k) != new.get(k)]
        if diff:
            out.append(f"{key[0]} r{key[1]}: " + ", ".join(
                f"{k} {old.get(k)!r} -> {new.get(k)!r}" for k in diff))
    return out


def new_in_current(base: Dict[str, Any], cur: Dict[str, Any]) -> List[str]:
    """Registered metrics the current run measured (a value other than None in some run) that no
    baseline run carries at all: a counter added since the baseline was recorded. Nothing pairs
    them, so they are not judged, and the gate cannot see them, until the baseline is
    re-recorded. Said once, by name, instead of passing in silence."""
    have = {k for r in base["runs"] for k in (r.get("metrics") or {})}
    measured = {k for r in cur["runs"] for k, v in (r.get("metrics") or {}).items()
                if v is not None}
    # Timings are left out of every baseline on purpose (run._portable), never new.
    return [n for n in METRICS if n in measured and n not in have and n not in TIMING]


def compare(base: Dict[str, Any], cur: Dict[str, Any], *, gate: bool = False
            ) -> Tuple[str, int]:
    """(report text, exit code). Exit 1: the gate failed; 2: the files cannot be compared."""
    lines: List[str] = []
    if base.get("harness_version") != cur.get("harness_version") or \
            cur.get("harness_version") != HARNESS_VERSION:
        return (f"Not comparable: harness version {base.get('harness_version')} (baseline) vs "
                f"{cur.get('harness_version')} (current), this code is {HARNESS_VERSION}. Metric "
                "definitions changed; re-record the baseline.", 2)
    bm, cm = base.get("meta") or {}, cur.get("meta") or {}
    for side, meta in (("baseline", bm), ("current", cm)):
        status = str(meta.get("status") or "")
        if "superseded" in status.lower():
            return (f"Not comparable: the {side} is marked '{status}'. Re-record it; a "
                    "superseded result must not decide anything.", 2)
    changed = provenance_changes(base, cur)
    if changed:
        return ("Not comparable: the tape behind these corpus runs changed (origin, source or "
                "binary sha256), so their numbers come from different tool output:\n"
                + "\n".join(f"  {c}" for c in changed[:10])
                + "\nRe-record the baseline on the new tapes.", 2)
    deterministic = bm.get("kind") in DETERMINISTIC and cm.get("kind") in DETERMINISTIC
    b_sc = {r["scenario"] for r in base["runs"]}
    c_sc = {r["scenario"] for r in cur["runs"]}
    missing, added = sorted(b_sc - c_sc), sorted(c_sc - b_sc)
    b_pairs = {(r["scenario"], r["repeat"]) for r in base["runs"]}
    c_pairs = {(r["scenario"], r["repeat"]) for r in cur["runs"]}
    missing_pairs = sorted(b_pairs - c_pairs)
    n_pairs = len(b_pairs & c_pairs)
    # A gated metric the baseline measured and the current run did not (None or absent): a
    # gate that silently skips it would pass a run that lost the measurement.
    c_runs = {(r["scenario"], r["repeat"]): r["metrics"] for r in cur["runs"]}
    lost = sorted({(name, s, rep) for r in base["runs"]
                   for name, (_d, gated, _t) in METRICS.items()
                   if gated and r["metrics"].get(name) is not None
                   for s, rep in [(r["scenario"], r["repeat"])]
                   if (s, rep) in c_runs and c_runs[(s, rep)].get(name) is None})
    lines.append("ReTrace agentic eval: current vs baseline")
    lines.append(f"baseline: {bm.get('model')} ({bm.get('kind')}, {bm.get('provider')}, "
                 f"authority {bm.get('authority')})")
    lines.append(f"current:  {cm.get('model')} ({cm.get('kind')}, {cm.get('provider')}, "
                 f"authority {cm.get('authority')})")
    lines.append(f"paired runs: {n_pairs} over {len(b_sc & c_sc)} scenario(s)"
                 + ("" if deterministic else " (live: verdicts from a 95% paired bootstrap)"))
    if missing:
        lines.append(f"MISSING from the current run: {', '.join(missing)}")
    if missing_pairs and not missing:
        lines.append("MISSING runs: " + ", ".join(f"{s} r{r}" for s, r in missing_pairs[:10]))
    if lost:
        lines.append("NOT MEASURED in the current run (gated, measured in the baseline): "
                     + ", ".join(f"{n} on {s} r{r}" for n, s, r in lost[:10]))
    if added:
        lines.append(f"not in the baseline (not compared): {', '.join(added)}")
    new_metrics = new_in_current(base, cur)
    if new_metrics:
        gated_new = [n for n in new_metrics if METRICS[n][1]]
        lines.append("metrics the baseline does not have (not compared until it is re-recorded): "
                     + ", ".join(new_metrics)
                     + (f"; gated among them: {', '.join(gated_new)}" if gated_new else ""))

    rows, worse, better, unclear = [], [], [], []
    for name, (direction, gated, _desc) in METRICS.items():
        pairs = _pairs(base, cur, name)
        if not pairs:
            continue
        diffs = [c - b for b, c in pairs.values()]
        if deterministic and name in TIMING:
            v = {"verdict": "SAME" if all(x == 0 for x in diffs) else "CHANGED"}
        else:
            v = verdict(direction, diffs, deterministic)
        bvals = [b for b, _ in pairs.values()]
        cvals = [c for _, c in pairs.values()]
        delta = stats.spread(cvals)["mean"] - stats.spread(bvals)["mean"]
        rows.append((name, stats.describe(bvals), stats.describe(cvals), delta, v["verdict"],
                     gated))
        if v["verdict"] == "WORSE":
            where = [f"{s} r{r} ({stats.fmt(b)} -> {stats.fmt(c)})"
                     for (s, r), (b, c) in pairs.items() if _bad(direction, c - b)]
            worse.append((name, gated, where, v))
        elif v["verdict"] == "BETTER":
            better.append((name, delta))
        elif v["verdict"] == "INCONCLUSIVE":
            unclear.append((name, v))

    lines.append("")
    if worse:
        lines.append(f"WORSE ({len(worse)}):")
        for name, gated, where, v in worse:
            word = "went up" if METRICS[name][0] == LOWER else "went down"
            extra = "" if deterministic else (
                f"; 95% CI of the change [{stats.fmt(v['ci'][0])}, {stats.fmt(v['ci'][1])}], "
                f"n={v['n']}")
            lines.append(f"  - {name} {word}{' [gated]' if gated else ''}: "
                         f"{'; '.join(where[:6])}{extra}")
    else:
        lines.append("WORSE: nothing.")
    if better:
        lines.append(f"BETTER ({len(better)}): " + ", ".join(
            f"{n} ({'+' if d > 0 else ''}{stats.fmt(d)})" for n, d in better))
    if unclear:
        lines.append(f"TOO SMALL TO TELL ({len(unclear)}):")
        for name, v in unclear:
            mde = v.get("mde")
            lines.append(f"  - {name}: n={v['n']}, 95% CI of the change "
                         f"[{stats.fmt(v['ci'][0])}, {stats.fmt(v['ci'][1])}] includes 0"
                         + (f"; this sample only detects changes larger than ±{stats.fmt(mde)}"
                            if mde else "; one pair cannot show a difference"))
    lines.append("")
    w = max([len(r[0]) for r in rows] + [6])
    lines.append(f"{'metric':<{w}}  {'baseline':<28} {'current':<28} {'delta':>9}  verdict")
    for name, b, c, delta, verd, gated in rows:
        lines.append(f"{name:<{w}}  {b:<28} {c:<28} {stats.fmt(delta):>9}  "
                     f"{verd}{' *' if gated and verd == 'WORSE' else ''}")

    code = 0
    if gate:
        lines.append("")
        if not deterministic:
            lines.append("GATE: not applied. Live model results are advisory.")
        else:
            failed = [n for n, gated, _w, _v in worse if gated]
            if failed or missing_pairs or lost:
                why = ([f"{n} worse" for n in failed]
                       + ([f"scenario(s) missing: {', '.join(missing)}"] if missing else [])
                       + ([f"{len(missing_pairs)} baseline run(s) missing"]
                          if missing_pairs and not missing else [])
                       + ([f"{len(lost)} gated measurement(s) lost"] if lost else []))
                lines.append("GATE: FAIL (" + "; ".join(why) + ")")
                code = 1
            else:
                lines.append("GATE: pass")
                if better:
                    lines.append("The baseline is out of date (some metrics improved): re-record "
                                 "it with --write-baseline.")
    return "\n".join(lines), code


def load(path: Path) -> Dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m evals.compare", description=__doc__.split("\n")[0])
    ap.add_argument("baseline", type=Path)
    ap.add_argument("current", type=Path)
    ap.add_argument("--gate", action="store_true", help="exit 1 when a gated metric got worse")
    a = ap.parse_args(argv)
    text, code = compare(load(a.baseline), load(a.current), gate=a.gate)
    print(text)
    return code


if __name__ == "__main__":
    sys.exit(main())
