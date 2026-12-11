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

from reforge import severity as _severity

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


#: A position an analyst can open: a file offset, an RVA, a program-header index, or (a trace
#: finding) the event or frame number its evidence line starts with.
_LOCATED = re.compile(r"file offset 0x[0-9a-f]+|\brva 0x[0-9a-f]+|\bphdr\[\d+\]|^#\d+ ",
                      re.IGNORECASE | re.MULTILINE)


def is_located(finding: Dict[str, Any]) -> bool:
    """Whether the finding says WHERE it saw what it reports (W4-5): its evidence or location
    names a position, not only a structure ("PE/ELF headers") or a kind of string."""
    ev = finding.get("evidence")
    text = "\n".join(str(x) for x in ev) if isinstance(ev, (list, tuple)) else str(ev or "")
    return bool(_LOCATED.search(text + "\n" + str(finding.get("location") or "")))


def located_count(findings: List[Dict[str, Any]]) -> int:
    return sum(1 for f in findings if is_located(f))


# --------------------------------------------------------------------------- per class and per CWE
# One aggregate over every fixture is mostly one class: on the 15-fixture corpus 37 of 43 true
# positives were hardening keys, so losing a two-key class (weak crypto) moved aggregate recall by
# under 0.05, and a fix in one class could offset a regression in another without moving it at
# all. Everything below scores each class and each CWE on its own, and grades what a finding
# *claims* (its severity and its CWE) against the corpus's ground truth.

#: Most to least severe: the product's own bands (`reforge/severity.py`), not a copy of them.
SEVERITY_BANDS = tuple(_severity.BANDS)
NO_CWE = "none"


def finding_class(key: str) -> str:
    """`hardening/dep-nx` -> `hardening`: the finding's `vuln_type`, the first half of its key."""
    return key.split("/", 1)[0]


def band_of(severity: Any) -> str:
    """The canonical band of a reported severity, through the product's single normaliser
    (`reforge.severity.norm_severity`: labels, CVSS numbers such as "8.1", aliases). "" when the
    value cannot be read as a severity at all ("Severe", empty): that is a claim defect in its own
    right, not a band that ranks below INFO and so can never overclaim."""
    return _severity.norm_severity(severity, default="")


def overclaims(reported: Any, ceiling: str) -> bool:
    """True when `reported` is a more severe band than `ceiling` allows. An unreadable severity
    is not an overclaim; `grade_claims` records it as an unparseable severity instead."""
    band = band_of(reported)
    return bool(band) and _severity.severity_rank(band) < _severity.severity_rank(ceiling)


def understates(reported: Any, floor: Optional[str]) -> bool:
    """True when `reported` is a less severe band than `floor` (when a floor is set)."""
    band = band_of(reported)
    return bool(band and floor) and _severity.severity_rank(band) > _severity.severity_rank(floor)


def grade_claims(findings: List[Dict[str, Any]], expected: Iterable[str],
                 truth: Dict[str, Tuple[Any, ...]]) -> Dict[str, Any]:
    """Per-fixture claim grading, stored on the fixture's row.

    `truth` maps a finding key to `(cwe, severity ceiling[, severity floor])`: the CWE the
    weakness is, the most severe band the fixture's evidence supports and, where it is clear, the
    least severe band that still states the weakness. For a true positive:

    * reported above its ceiling -> severity overclaim;
    * reported below its floor -> severity understatement;
    * a severity that does not normalise to a band -> unparseable severity;
    * any finding under the key reporting another CWE -> CWE mismatch.

    These are defects an analyst would have to correct before the finding reaches a client; none
    changes whether the finding is a true positive. Every finding under a key is graded: the most
    severe readable band against the ceiling, the least severe against the floor, and every
    reported CWE against the truth.

    The row also records the CWE each key counts under in the per-CWE breakdown: the ground-truth
    CWE for an expected key (found or missed), the reported CWE for a false positive (there is no
    truth for something that should not exist).
    """
    exp = set(expected)
    reported: Dict[str, List[Dict[str, Any]]] = {}
    for f in findings:
        reported.setdefault(finding_key(f), []).append(f)
    over: List[str] = []
    under: List[str] = []
    unreadable: List[str] = []
    mismatched: List[str] = []
    cwe_of: Dict[str, str] = {}
    for key in sorted(exp | set(reported)):
        if key not in exp:
            cwe_of[key] = reported[key][0].get("cwe") or NO_CWE
            continue
        if key not in truth:
            raise KeyError(f"no ground-truth CWE and severity for expected key {key!r}")
        want_cwe, ceiling, floor = (tuple(truth[key]) + (None,))[:3]
        cwe_of[key] = want_cwe or NO_CWE
        got = reported.get(key)
        if not got:
            continue
        bands = [band_of(f.get("severity")) for f in got]
        for f, band in zip(got, bands):
            if not band:
                unreadable.append(f"{key}: {f.get('severity')!r}")
        readable = [b for b in bands if b]
        if readable:
            worst = min(readable, key=_severity.severity_rank)
            mildest = max(readable, key=_severity.severity_rank)
            if overclaims(worst, ceiling):
                over.append(f"{key}: {worst} above {ceiling}")
            if understates(mildest, floor):
                under.append(f"{key}: {mildest} below {floor}")
        wrong = sorted({f.get("cwe") or NO_CWE for f in got} - {want_cwe or NO_CWE})
        if wrong:
            mismatched.append(f"{key}: reported {', '.join(wrong)}, expected {want_cwe or NO_CWE}")
    return {
        "tp_keys": sorted(exp & set(reported)),
        "cwe": cwe_of,
        "severity_overclaims": over,
        "severity_understatements": under,
        "unparseable_severities": unreadable,
        "cwe_mismatches": mismatched,
    }


def reported_arch(result: Dict[str, Any]) -> str:
    """The architecture label of the mitigation audit (`hardening.audit()["profile"]["arch"]`),
    the one the report prints in its mitigations heading; "" when the audit produced no profile
    (not a PE or ELF image, or one it could not parse)."""
    hard = result.get("hardening") if isinstance(result, dict) else None
    profile = hard.get("profile") if isinstance(hard, dict) else None
    return str(profile.get("arch") or "") if isinstance(profile, dict) else ""


def grade_arch(expected: str, result: Dict[str, Any]) -> Dict[str, Any]:
    """The architecture label is a claim too: the report's mitigations heading reads it, and a
    32-bit ARM image labelled x86 sends the analyst to the wrong instruction set. `expected` is
    the fixture's own architecture ("" for an input that is not a PE or ELF image: no label may
    be reported); anything else reported is an architecture mismatch."""
    got = reported_arch(result)
    want = expected or ""
    return {"arch_mismatches": [] if got == want else
            [f"reported {got or 'no label'}, expected {want or 'no label'}"]}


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


#: Row field -> how its entries read in `claim_defects`.
_CLAIM_DEFECTS = (
    ("severity_overclaims", "severity overclaim"),
    ("severity_understatements", "severity understatement"),
    ("unparseable_severities", "unparseable severity"),
    ("cwe_mismatches", "CWE mismatch"),
    ("arch_mismatches", "architecture mismatch"),
)


def breakdown(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The per-class and per-CWE blocks of the summary, the claim-grading totals, and the
    identity of every false positive and claim defect (so the gate can tell a fixed defect
    swapped for a new one from no change at all)."""
    out: Dict[str, Any] = {
        "by_class": _group_scores(rows, lambda row, key: finding_class(key)),
        "by_cwe": _group_scores(rows, lambda row, key: row.get("cwe", {}).get(key, NO_CWE)),
    }
    for field_name, _label in _CLAIM_DEFECTS:
        out[field_name] = sum(len(row.get(field_name, [])) for row in rows)
    out["claim_defects"] = [f"{row['fixture']}: {label} {v}"
                            for field_name, label in _CLAIM_DEFECTS
                            for row in rows for v in row.get(field_name, [])]
    out["false_positive_ids"] = sorted(f"{row['fixture']}::{key}"
                                       for row in rows for key in row.get("false_positives", []))
    return out


def compare_breakdown(cur: Dict[str, Any], base: Dict[str, Any]) -> List[str]:
    """Per-class, per-CWE, claim-grading and identity regressions.

    Counts alone cannot tell "a defect was fixed and another appeared" from "nothing changed",
    and the baseline records known defects, so identities are gated too: every false positive
    (`fixture::key`) and every claim defect that is not in the baseline fails by name, while one
    that disappears is an improvement and fails nothing.

    A baseline recorded before per-class scoring (schema 1) has none of these blocks, so only the
    gates whose keys it has apply. From then on each class and each CWE is gated on its own:
    precision and recall may not fall and false positives may not rise in any group, a group with
    ground truth may not disappear, and a group that did not exist may not arrive with false
    positives.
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
    for metric, label in (("false_positives_on_negative_fixtures", "false positives on negative "
                                                                   "fixtures"),
                          ("severity_overclaims", "severity overclaims"),
                          ("severity_understatements", "severity understatements"),
                          ("unparseable_severities", "unparseable severities"),
                          ("cwe_mismatches", "CWE mismatches"),
                          ("arch_mismatches", "architecture mismatches")):
        if metric in base and cur.get(metric, 0) > base[metric]:
            problems.append(f"{label} rose: {base[metric]} -> {cur.get(metric, 0)}")
    if "false_positive_ids" in base:
        for fp in sorted(set(cur.get("false_positive_ids", [])) - set(base["false_positive_ids"])):
            problems.append(f"new false positive: {fp}")
    if "claim_defects" in base:
        for defect in sorted(set(cur.get("claim_defects", [])) - set(base["claim_defects"])):
            problems.append(f"new claim defect: {defect}")
    return problems


#: Missing-mitigation keys outnumber every other class by an order of magnitude and frame
#: exploitability rather than being vulnerabilities, so the class table prints them last, as
#: context, instead of as the headline.
CONTEXT_CLASSES = ("hardening",)


def render_breakdown(summary: Dict[str, Any]) -> List[str]:
    """Printable per-class and per-CWE tables for `python -m benchmarks.run`."""
    lines: List[str] = []
    for block, title in (("by_class", "class"), ("by_cwe", "CWE")):
        groups = summary.get(block) or {}
        if not groups:
            continue
        lines.append(f"{title:<26} {'tp':>4} {'fp':>4} {'fn':>4} {'precision':>10} {'recall':>8}")
        order = sorted(groups, key=lambda g: (block == "by_class" and g in CONTEXT_CLASSES, g))
        for group in order:
            g = groups[group]
            name = f"{group} (context)" if block == "by_class" and group in CONTEXT_CLASSES \
                else group
            lines.append(f"  {name:<24} {g['tp']:>4} {g['fp']:>4} {g['fn']:>4} "
                         f"{g['precision']:>10.3f} {g['recall']:>8.3f}")
    if "severity_overclaims" in summary:
        lines.append(f"severity overclaims {summary['severity_overclaims']}   "
                     f"understatements {summary.get('severity_understatements', 0)}   "
                     f"unparseable {summary.get('unparseable_severities', 0)}   "
                     f"CWE mismatches {summary.get('cwe_mismatches', 0)}   "
                     f"architecture mismatches {summary.get('arch_mismatches', 0)}")
        lines.extend(f"  - {d}" for d in summary.get("claim_defects", []))
    return lines
