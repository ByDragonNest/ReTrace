"""CVSS 3.1 base scores: the one strict implementation in ReTrace (W1-7).

Every score or vector a client reads is computed here, or not at all. Source: FIRST, "Common
Vulnerability Scoring System v3.1: Specification Document", §6 (vector string), §7.1 (base
equations), Table 16 (weights), Table 14 (qualitative scale) and Appendix A (Roundup).

API:

    parse(text) -> Vector            strict; raises CvssError
    from_metrics(mapping) -> Vector  the same rules for a {metric: value} dict
    check(metric, value) -> str      one base metric, validated and upper-cased
    vector(v) -> str                 canonical "CVSS:3.1/AV:../A:.." (base metrics, spec order)
    canonical(metrics) -> str        the same for a subset, marked " (incomplete)"
    score(v) -> float                base score, with the spec's integer-based Roundup
    band(score) -> str               NONE / LOW / MEDIUM / HIGH / CRITICAL
    roundup(x) -> float              Appendix A

Parsing rules. A vector is refused (CvssError) when:
- it is not a string, is empty or longer than MAX_LENGTH;
- it names a version other than 3.1 (`CVSS:3.0/`, `CVSS:4.0/`); a vector with no `CVSS:` label
  is read as 3.1, the version this module implements. A 3.0 vector is refused rather than
  rescored: its author chose the metrics under 3.0's rules (a different Roundup, and metric
  guidance 3.1 revised), and printing it under a 3.1 label would silently change the standard
  the score claims; the author restates it as 3.1;
- any component is not `METRIC:VALUE` (free text, a trailing "(estimated)", spaces, `//`, `=`);
- a metric is unknown, a value is not one the specification defines for it (`S:Q`), or a metric
  appears twice (§6: "must not include the same metric more than once");
- any of the eight base metrics is missing.

Accepted: metrics in any order (§6: "programs reading CVSS v3.1 vector strings must accept
metrics in any order"), lower-case letters (normalised), surrounding whitespace, and valid
temporal and environmental metrics. Those are kept on the Vector (`other`) but never scored or
printed: ReTrace reports base scores only, and `vector()` prints exactly what was scored.
"""
from __future__ import annotations

import math
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

VERSION = "3.1"
PREFIX = "CVSS:3.1/"
#: The longest legal 3.1 vector (8 base + 3 temporal + 11 environmental metrics) is ~120 chars.
MAX_LENGTH = 200

#: The eight base metrics in the order §6 Table 15 prints them.
BASE_METRICS: tuple[str, ...] = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")

#: Allowed values per base metric (§2, Table 15).
BASE_VALUES: dict[str, str] = {"AV": "NALP", "AC": "LH", "PR": "NLH", "UI": "NR", "S": "UC",
                               "C": "HLN", "I": "HLN", "A": "HLN"}

#: Temporal and environmental metrics (§3, §4, Table 15): validated, kept, never scored.
OTHER_VALUES: dict[str, str] = {
    "E": "XUPFH", "RL": "XOTWU", "RC": "XURC",
    "CR": "XLMH", "IR": "XLMH", "AR": "XLMH",
    "MAV": "XNALP", "MAC": "XLH", "MPR": "XNLH", "MUI": "XNR", "MS": "XUC",
    "MC": "XNLH", "MI": "XNLH", "MA": "XNLH",
}
_OTHER_ORDER: tuple[str, ...] = tuple(OTHER_VALUES)

# Table 16. PR depends on Scope: Low is 0.62 unchanged / 0.68 changed, High 0.27 / 0.5. (ADR 0006
# records the time these were inverted and overscored every PR:L/S:U vector, 7.2 for 7.1.)
W_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
W_AC = {"L": 0.77, "H": 0.44}
W_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
W_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
W_UI = {"N": 0.85, "R": 0.62}
W_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}

_COMPONENT = re.compile(r"([A-Za-z]{1,3}):([A-Za-z])")
# ASCII only: under Unicode case folding "ſ" (U+017F) matches "s" and "K" (U+212A) matches "k".
_LABEL = re.compile(r"CVSS:([^/]*)/", re.I | re.ASCII)


class CvssError(ValueError):
    """A vector or metric that is not a valid CVSS 3.1 base vector. Never carries the input's
    free text: only metric names the specification defines, or a component's position."""


@dataclass(frozen=True)
class Vector:
    """A parsed CVSS 3.1 vector. `base` holds the eight base metrics in spec order; `other`
    the temporal/environmental metrics that were present (validated, not scored)."""

    base: tuple[tuple[str, str], ...]
    other: tuple[tuple[str, str], ...] = ()

    @property
    def metrics(self) -> dict[str, str]:
        return dict(self.base)

    def __getitem__(self, metric: str) -> str:
        return dict(self.base)[metric]


def check(metric: Any, value: Any) -> str:
    """The upper-cased value of one base metric. Raises CvssError for anything else."""
    # ASCII only: "ſ".upper() is "S" and "ı".upper() is "I", which would accept look-alikes.
    m = metric.strip().upper() if isinstance(metric, str) and metric.isascii() else ""
    if m not in BASE_VALUES:
        raise CvssError("not a CVSS 3.1 base metric"
                        + (f": {m}" if re.fullmatch(r"[A-Z]{1,3}", m) else ""))
    v = value.strip().upper() if isinstance(value, str) and value.isascii() else ""
    if len(v) != 1 or v not in BASE_VALUES[m]:
        raise CvssError(f"invalid value for {m} (allowed: {', '.join(BASE_VALUES[m])})")
    return v


def _build(pairs) -> Vector:
    """Validate (metric, value) pairs; reject unknown, invalid, duplicate and missing metrics."""
    seen: dict[str, str] = {}
    for metric, value in pairs:
        m, v = metric.upper(), value.upper()
        allowed = BASE_VALUES.get(m) or OTHER_VALUES.get(m)
        if allowed is None:
            raise CvssError(f"unknown metric {m}")
        if len(v) != 1 or v not in allowed:
            raise CvssError(f"invalid value for {m} (allowed: {', '.join(allowed)})")
        if m in seen:
            raise CvssError(f"metric {m} appears more than once")
        seen[m] = v
    missing = [m for m in BASE_METRICS if m not in seen]
    if missing:
        raise CvssError("missing base metric(s): " + ", ".join(missing))
    return Vector(base=tuple((m, seen[m]) for m in BASE_METRICS),
                  other=tuple((m, seen[m]) for m in _OTHER_ORDER if m in seen))


def parse(text: Any) -> Vector:
    """Parse a CVSS 3.1 vector string strictly (see the module docstring)."""
    if not isinstance(text, str):
        raise CvssError("a CVSS vector must be a string")
    body = text.strip()
    if not body:
        raise CvssError("empty CVSS vector")
    if len(body) > MAX_LENGTH:
        raise CvssError(f"CVSS vector longer than {MAX_LENGTH} characters")
    label = _LABEL.match(body)
    if label:
        if label.group(1) != VERSION:
            raise CvssError("unsupported CVSS version (only 3.1 is scored)")
        body = body[label.end():]
    elif body[:5].upper() == "CVSS:":
        raise CvssError("malformed CVSS version label")
    pairs = []
    for i, part in enumerate(body.split("/"), 1):
        match = _COMPONENT.fullmatch(part)
        if not match:
            raise CvssError(f"component {i} is not METRIC:VALUE")
        pairs.append((match.group(1), match.group(2)))
    return _build(pairs)


def from_metrics(metrics: Any) -> Vector:
    """A Vector from a `{metric: value}` mapping, under the same rules as `parse`."""
    if not isinstance(metrics, Mapping):
        raise CvssError("CVSS metrics must be a mapping of metric to value")
    pairs = []
    for i, (k, v) in enumerate(metrics.items(), 1):
        if not isinstance(k, str) or not isinstance(v, str) or not _COMPONENT.fullmatch(
                f"{k.strip()}:{v.strip()}"):
            raise CvssError(f"entry {i} is not a metric and a one-letter value")
        pairs.append((k.strip(), v.strip()))
    return _build(pairs)


def vector(v: Vector) -> str:
    """The canonical vector string: the version label and the eight base metrics in spec order."""
    return PREFIX + "/".join(f"{m}:{val}" for m, val in v.base)


def canonical(metrics: Mapping[str, str]) -> str:
    """A canonical vector for a subset of base metrics (each validated with `check`), followed by
    " (incomplete)" when any of the eight is missing. Raises CvssError on an invalid metric."""
    known = {}
    for k, val in metrics.items():
        m = str(k).strip().upper()
        known[m] = check(m, val)
    text = PREFIX + "/".join(f"{m}:{known[m]}" for m in BASE_METRICS if m in known)
    return text if all(m in known for m in BASE_METRICS) else text + " (incomplete)"


def roundup(x: float) -> float:
    """Appendix A: the smallest number with one decimal place that is >= x, computed on
    integers so that 4.000000000000001 (a float artefact) rounds to 4.0, not 4.1."""
    int_input = int(math.floor(x * 100000 + 0.5))
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def score(v: Vector) -> float:
    """The CVSS 3.1 base score (§7.1)."""
    if not isinstance(v, Vector):
        raise CvssError("score() takes a parsed Vector; call parse() first")
    m = v.metrics
    changed = m["S"] == "C"
    iss = 1 - (1 - W_CIA[m["C"]]) * (1 - W_CIA[m["I"]]) * (1 - W_CIA[m["A"]])
    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    pr = (W_PR_CHANGED if changed else W_PR_UNCHANGED)[m["PR"]]
    exploitability = 8.22 * W_AV[m["AV"]] * W_AC[m["AC"]] * pr * W_UI[m["UI"]]
    if impact <= 0:
        return 0.0
    if changed:
        return roundup(min(1.08 * (impact + exploitability), 10))
    return roundup(min(impact + exploitability, 10))


#: Table 14, the qualitative severity rating scale.
BANDS = ("NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL")


def band(value: Any) -> str:
    """The qualitative rating of a base score (Table 14). Raises CvssError for a value that is
    not a number in [0.0, 10.0] (a bool, a string, NaN)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise CvssError("a CVSS score must be a number")
    s = float(value)
    if math.isnan(s) or s < 0.0 or s > 10.0:
        raise CvssError("a CVSS score must be between 0.0 and 10.0")
    if s == 0.0:
        return "NONE"
    if s < 4.0:
        return "LOW"
    if s < 7.0:
        return "MEDIUM"
    if s < 9.0:
        return "HIGH"
    return "CRITICAL"
