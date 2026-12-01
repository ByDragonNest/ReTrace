"""Finding identity and scoring for the benchmark harness.

A benchmark needs a stable answer to "is this the same finding?". CWE alone is too coarse - six
different missing mitigations all map to CWE-693 - and the full title is too brittle, since
rewording a sentence would look like a regression. The key is therefore the finding's
`vuln_type` plus the discriminating tail of its title, which is the part that names *which*
mitigation, library or algorithm was found.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

_SLUG = re.compile(r"[^a-z0-9]+")


def _slug(text: str) -> str:
    return _SLUG.sub("-", str(text or "").lower()).strip("-")


def finding_key(finding: Dict[str, Any]) -> str:
    """Stable identity, e.g. `hardening/dep-nx`, `weak_crypto/rc4`, `third_party/openssl-1-0-2k`."""
    vuln_type = _slug(finding.get("vuln_type") or finding.get("category") or "finding")
    title = str(finding.get("title") or "")
    # Drop a leading "<category>: " prefix so rewording the prefix is not a regression.
    tail = title.split(": ", 1)[1] if ": " in title else title
    return f"{vuln_type}/{_slug(tail)}"


@dataclass
class Score:
    """Confusion counts plus the identities behind them, so a failure is actionable."""
    true_positives: Set[str] = field(default_factory=set)
    false_positives: Set[str] = field(default_factory=set)
    false_negatives: Set[str] = field(default_factory=set)

    @property
    def precision(self) -> float:
        denom = len(self.true_positives) + len(self.false_positives)
        return len(self.true_positives) / denom if denom else 1.0

    @property
    def recall(self) -> float:
        denom = len(self.true_positives) + len(self.false_negatives)
        return len(self.true_positives) / denom if denom else 1.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if (p + r) else 0.0

    def merge(self, other: "Score") -> "Score":
        return Score(self.true_positives | other.true_positives,
                     self.false_positives | other.false_positives,
                     self.false_negatives | other.false_negatives)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "tp": len(self.true_positives), "fp": len(self.false_positives),
            "fn": len(self.false_negatives),
            "precision": round(self.precision, 4), "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
            "false_positives": sorted(self.false_positives),
            "false_negatives": sorted(self.false_negatives),
        }


def score(expected: Iterable[str], actual: Iterable[str]) -> Score:
    """Expected is EXHAUSTIVE: anything reported and not expected is a false positive.

    A benchmark that only checks "were the planted defects found" measures recall and calls it
    quality. The cost of a vulnerability-research tool is the noise, so the corpus declares the
    complete correct answer and everything else counts against precision.
    """
    exp, act = set(expected), set(actual)
    return Score(true_positives=exp & act, false_positives=act - exp, false_negatives=exp - act)


def percentile(values: List[float], pct: float) -> float:
    """Nearest-rank percentile: the smallest value at or above which `pct`% of the data falls.

    Spelled out rather than taken from a library because the definition must not drift. Several
    interpolation methods are in common use and they disagree by a whole rank on small samples -
    quietly switching between them would move a published p95 with no change to the product.
    """
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = math.ceil(pct / 100.0 * len(ordered))
    return ordered[max(1, min(len(ordered), rank)) - 1]


def evidence_completeness(findings: List[Dict[str, Any]]) -> float:
    """Share of findings that carry a source, an evidence type and a CWE.

    An unattributable finding cannot be defended to a customer, so this is tracked as a quality
    metric in its own right rather than folded into precision.
    """
    if not findings:
        return 1.0
    complete = sum(
        1 for f in findings
        if f.get("evidence_source") and f.get("evidence_type") and f.get("cwe")
    )
    return complete / len(findings)


# --------------------------------------------------------------------------- per class and per CWE
# One aggregate over every fixture is mostly one class: on the 15-fixture corpus 37 of 43 true
# positives were hardening keys, so losing a two-key class (weak crypto) moved aggregate recall by
# under 0.05, and a fix in one class could offset a regression in another without moving it at
# all. Everything below scores each class and each CWE on its own, and grades what a finding
# *claims* (its severity and its CWE) against the corpus's ground truth.

#: Most to least severe. `INFO` is the floor; an unknown band ranks below it.
SEVERITY_BANDS = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
NO_CWE = "none"


def finding_class(key: str) -> str:
    """`hardening/dep-nx` -> `hardening`: the finding's `vuln_type`, the first half of its key."""
    return key.split("/", 1)[0]


def severity_rank(band: Any) -> int:
    """0 for CRITICAL .. 4 for INFO; 5 for anything unrecognised (it claims nothing)."""
    text = str(band or "").strip().upper()
    return SEVERITY_BANDS.index(text) if text in SEVERITY_BANDS else len(SEVERITY_BANDS)


def overclaims(reported: Any, ceiling: str) -> bool:
    """True when `reported` is a more severe band than `ceiling` allows."""
    return severity_rank(reported) < severity_rank(ceiling)


def grade_claims(findings: List[Dict[str, Any]], expected: Iterable[str],
                 truth: Dict[str, Tuple[Optional[str], str]]) -> Dict[str, Any]:
    """Per-fixture claim grading, stored on the fixture's row.

    `truth` maps a finding key to `(cwe, severity ceiling)`: the CWE the weakness is, and the most
    severe band the fixture's evidence supports. A true positive reported above its ceiling is a
    severity overclaim; one reported under another CWE is a CWE mismatch. Both are defects an
    analyst would have to correct before the finding reaches a client, and neither changes
    whether the finding is a true positive.

    The row also records the CWE each key counts under in the per-CWE breakdown: the ground-truth
    CWE for an expected key (found or missed), the reported CWE for a false positive (there is no
    truth for something that should not exist).
    """
    exp = set(expected)
    reported: Dict[str, Dict[str, Any]] = {}
    for f in findings:
        key = finding_key(f)
        seen = reported.setdefault(key, {"severity": f.get("severity"), "cwe": f.get("cwe")})
        if severity_rank(f.get("severity")) < severity_rank(seen["severity"]):
            seen["severity"] = f.get("severity")         # the worst claim made under this key
    over: List[str] = []
    mismatched: List[str] = []
    cwe_of: Dict[str, str] = {}
    for key in sorted(exp | set(reported)):
        if key not in exp:
            cwe_of[key] = reported[key]["cwe"] or NO_CWE
            continue
        if key not in truth:
            raise KeyError(f"no ground-truth CWE and severity for expected key {key!r}")
        want_cwe, ceiling = truth[key]
        cwe_of[key] = want_cwe or NO_CWE
        got = reported.get(key)
        if got is None:
            continue
        if overclaims(got["severity"], ceiling):
            over.append(f"{key}: {str(got['severity']).upper()} above {ceiling}")
        if (got["cwe"] or None) != (want_cwe or None):
            mismatched.append(f"{key}: reported {got['cwe'] or NO_CWE}, "
                              f"expected {want_cwe or NO_CWE}")
    return {
        "tp_keys": sorted(exp & set(reported)),
        "cwe": cwe_of,
        "severity_overclaims": over,
        "cwe_mismatches": mismatched,
    }


def _group_scores(rows: List[Dict[str, Any]], group_of) -> Dict[str, Dict[str, Any]]:
    counts: Dict[str, Dict[str, int]] = {}
    for row in rows:
        for bucket, keys in (("tp", row.get("tp_keys", [])),
                             ("fp", row.get("false_positives", [])),
                             ("fn", row.get("false_negatives", []))):
            for key in keys:
                group = group_of(row, key)
                counts.setdefault(group, {"tp": 0, "fp": 0, "fn": 0})[bucket] += 1
    out = {}
    for group in sorted(counts):
        c = counts[group]
        sc = Score({str(i) for i in range(c["tp"])},
                   {f"fp{i}" for i in range(c["fp"])}, {f"fn{i}" for i in range(c["fn"])})
        out[group] = {**c, "precision": round(sc.precision, 4), "recall": round(sc.recall, 4),
                      "f1": round(sc.f1, 4)}
    return out


def breakdown(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The per-class and per-CWE blocks of the summary, plus the claim-grading totals."""
    defects = [f"{row['fixture']}: severity overclaim {v}"
               for row in rows for v in row.get("severity_overclaims", [])]
    defects += [f"{row['fixture']}: CWE mismatch {v}"
                for row in rows for v in row.get("cwe_mismatches", [])]
    return {
        "by_class": _group_scores(rows, lambda row, key: finding_class(key)),
        "by_cwe": _group_scores(rows, lambda row, key: row.get("cwe", {}).get(key, NO_CWE)),
        "severity_overclaims": sum(len(row.get("severity_overclaims", [])) for row in rows),
        "cwe_mismatches": sum(len(row.get("cwe_mismatches", [])) for row in rows),
        "claim_defects": defects,
    }


def compare_breakdown(cur: Dict[str, Any], base: Dict[str, Any]) -> List[str]:
    """Per-class and per-CWE regressions, and claim-grading regressions.

    A baseline recorded before per-class scoring (schema 1) has no `by_class`, so nothing here
    fails against it. From then on each class and each CWE is gated on its own: precision and
    recall may not fall and false positives may not rise in any group, a group with ground truth
    may not disappear, and a group that did not exist may not arrive with false positives.
    """
    problems: List[str] = []
    for block, label in (("by_class", "class"), ("by_cwe", "CWE")):
        if block not in base:
            continue
        now, then = cur.get(block, {}), base[block]
        for group, b in then.items():
            c = now.get(group)
            if c is None:
                if b.get("tp", 0) + b.get("fn", 0):
                    problems.append(f"{label} {group} disappeared from the results "
                                    f"({b.get('tp', 0)} true positives in the baseline)")
                continue
            for metric in ("recall", "precision"):
                if c[metric] < b[metric] - 1e-9:
                    problems.append(f"{label} {group} {metric} regressed: "
                                    f"{b[metric]} -> {c[metric]}")
            if c["fp"] > b["fp"]:
                problems.append(f"{label} {group} false positives rose: {b['fp']} -> {c['fp']}")
        for group, c in now.items():
            if group not in then and c.get("fp"):
                problems.append(f"{label} {group} is new and has {c['fp']} false positive(s)")
    for metric, label in (("severity_overclaims", "severity overclaims"),
                          ("cwe_mismatches", "CWE mismatches")):
        if metric in base and cur.get(metric, 0) > base[metric]:
            problems.append(f"{label} rose: {base[metric]} -> {cur.get(metric, 0)}")
    return problems


def render_breakdown(summary: Dict[str, Any]) -> List[str]:
    """Printable per-class and per-CWE tables for `python -m benchmarks.run`."""
    lines: List[str] = []
    for block, title in (("by_class", "class"), ("by_cwe", "CWE")):
        groups = summary.get(block) or {}
        if not groups:
            continue
        lines.append(f"{title:<26} {'tp':>4} {'fp':>4} {'fn':>4} {'precision':>10} {'recall':>8}")
        for group, g in groups.items():
            lines.append(f"  {group:<24} {g['tp']:>4} {g['fp']:>4} {g['fn']:>4} "
                         f"{g['precision']:>10.3f} {g['recall']:>8.3f}")
    if "severity_overclaims" in summary:
        lines.append(f"severity overclaims {summary['severity_overclaims']}   "
                     f"CWE mismatches {summary.get('cwe_mismatches', 0)}")
        lines.extend(f"  - {d}" for d in summary.get("claim_defects", []))
    return lines
