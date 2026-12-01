"""Spread and the paired bootstrap. Standard library only; seeded, so a verdict is reproducible."""
from __future__ import annotations

import math
import random
import statistics
from typing import Dict, List, Optional, Sequence, Tuple


def spread(values: Sequence[float]) -> Dict[str, Optional[float]]:
    """mean, sd (sample; 0 for one value), min, max, n."""
    vals = [float(v) for v in values if v is not None]
    if not vals:
        return {"n": 0, "mean": None, "sd": None, "min": None, "max": None}
    return {"n": len(vals), "mean": statistics.fmean(vals),
            "sd": statistics.stdev(vals) if len(vals) > 1 else 0.0,
            "min": min(vals), "max": max(vals)}


def bootstrap_ci(diffs: Sequence[float], *, iters: int = 5000, seed: int = 0,
                 alpha: float = 0.05) -> Tuple[float, float]:
    """Percentile bootstrap CI of the mean of paired differences."""
    vals = [float(d) for d in diffs]
    if not vals:
        return (0.0, 0.0)
    rng = random.Random(seed)  # noqa: S311 - resampling, not secrecy
    n = len(vals)
    means = sorted(sum(rng.choice(vals) for _ in range(n)) / n for _ in range(iters))
    lo = means[int(math.floor(alpha / 2 * iters))]
    hi = means[min(iters - 1, int(math.ceil((1 - alpha / 2) * iters)) - 1)]
    return (lo, hi)


def min_detectable_effect(diffs: Sequence[float]) -> Optional[float]:
    """The smallest mean difference this sample would detect (alpha 0.05, power 0.8):
    (1.96 + 0.84) * sd / sqrt(n). None when n < 2."""
    vals = [float(d) for d in diffs]
    if len(vals) < 2:
        return None
    return 2.8 * statistics.stdev(vals) / math.sqrt(len(vals))


def fmt(v: Optional[float], digits: int = 3) -> str:
    if v is None:
        return "-"
    if float(v).is_integer() and abs(v) >= 1:
        return str(int(v))
    return f"{v:.{digits}g}" if abs(v) < 1000 else f"{v:.0f}"


def describe(values: List[float]) -> str:
    s = spread(values)
    if not s["n"]:
        return "-"
    if s["n"] == 1:
        return fmt(s["mean"])
    return f"{fmt(s['mean'])} ± {fmt(s['sd'])} [{fmt(s['min'])}, {fmt(s['max'])}]"
