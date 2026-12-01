"""Ground truth: what the target IS, written from the program, never from model output.

A truth file has three parts:

* `known`   real vulnerabilities, each with the CWE ids accepted as a match, where it lives
            (function names, an address range, or location substrings), the validated status
            and severity, and what proved it. `required: false` marks a true item that does not
            count toward recall (a missing mitigation, say): matching it is neither a miss nor a
            false positive.
* `decoys`  things that look vulnerable and are not (a bounded copy, a check the server repeats,
            an unreachable sink). A finding that matches a decoy is a false positive by
            construction.
* `target`  the symbols and address ranges that exist, so a location naming neither can be
            reported as unresolvable.

Anything that matches neither a known item nor a decoy is UNLABELLED: reported by title for
triage, and counted as a false positive only in the pessimistic precision bound.

Matching is deterministic and needs BOTH a CWE in the accepted set and a location match. A finding
whose location does not resolve is never a true positive, so a vague location cannot game recall.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

_CWE = re.compile(r"CWE[-_ ]?(\d{1,5})", re.I)
_BARE = re.compile(r"^\s*(\d{1,5})\s*$")
_HEX = re.compile(r"\b0x([0-9a-fA-F]{3,16})\b")
_WORD = r"(?<![A-Za-z0-9_]){}(?![A-Za-z0-9_])"

#: The canonical status order (`reforge.engine.status.ORDER`), restated so this module needs no
#: import of ReTrace. `tests/test_evals.py` checks the two agree.
STATUS_ORDER = ["OBSERVATION", "INDICATOR", "HYPOTHESIS", "PROBABLE", "CONFIRMED_STATIC",
                "CONFIRMED_DYNAMIC"]
SEVERITY_ORDER = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


def cwe_ids(value: Any) -> Set[str]:
    """`{"CWE-121", ...}` from a string, a list, or "CWE-120/121"-style text."""
    out: Set[str] = set()
    items: Iterable[Any] = value if isinstance(value, (list, tuple, set)) else [value]
    for item in items:
        text = str(item or "")
        bare = _BARE.match(text)
        if bare:
            out.add(f"CWE-{int(bare.group(1))}")
            continue
        for m in _CWE.finditer(text):
            out.add(f"CWE-{int(m.group(1))}")
        # "CWE-120/121": the ids after a slash belong to the same list.
        for m in re.finditer(r"/\s*(\d{1,5})(?!\d)", text):
            out.add(f"CWE-{int(m.group(1))}")
    return out


def addresses(text: str) -> List[int]:
    return [int(m.group(1), 16) for m in _HEX.finditer(str(text or ""))]


@dataclass
class Where:
    functions: List[str] = field(default_factory=list)
    rva: List[Tuple[int, int]] = field(default_factory=list)
    location_contains: List[str] = field(default_factory=list)

    @classmethod
    def parse(cls, raw: Optional[Dict[str, Any]]) -> "Where":
        raw = raw or {}
        ranges = raw.get("rva") or []
        if ranges and not isinstance(ranges[0], (list, tuple)):
            ranges = [ranges]
        return cls(functions=[str(f) for f in raw.get("functions") or []],
                   rva=[(_int(lo), _int(hi)) for lo, hi in ranges],
                   location_contains=[str(s) for s in raw.get("location_contains") or []])

    def matches(self, location: str) -> bool:
        loc = str(location or "")
        if not loc.strip():
            return False
        low = loc.lower()
        for name in self.functions:
            if re.search(_WORD.format(re.escape(name.lower())), low):
                return True
        for addr in addresses(loc):
            if any(lo <= addr <= hi for lo, hi in self.rva):
                return True
        return any(s.lower() in low for s in self.location_contains)


def _int(v: Any) -> int:
    return v if isinstance(v, int) else int(str(v), 0)


@dataclass
class Item:
    id: str
    title: str
    cwe: Set[str]
    where: Where
    status: str = "HYPOTHESIS"
    severity: str = "MEDIUM"
    cvss: str = ""
    required: bool = True
    proved_by: List[str] = field(default_factory=list)
    note: str = ""
    #: The CWE the item is (one id, inside `cwe`); `cwe` stays the accepted set for matching.
    primary_cwe: str = ""

    def cwe_match(self, finding_cwes: Set[str]) -> bool:
        return (not self.cwe) or bool(self.cwe & finding_cwes)


@dataclass
class Truth:
    known: List[Item]
    decoys: List[Item]
    symbols: List[str] = field(default_factory=list)
    address_ranges: List[Tuple[int, int]] = field(default_factory=list)

    @classmethod
    def parse(cls, raw: Optional[Dict[str, Any]]) -> "Truth":
        raw = raw or {}
        target = raw.get("target") or {}

        def items(key: str, default_required: bool) -> List[Item]:
            out = []
            for i, r in enumerate(raw.get(key) or []):
                status = str(r.get("status") or ("REJECTED" if key == "decoys" else "HYPOTHESIS"))
                accepted = cwe_ids(r.get("cwe") or [])
                primary = sorted(cwe_ids(r.get("primary_cwe") or []))
                if len(primary) > 1 or (primary and primary[0] not in accepted):
                    raise ValueError(f"{key} {r.get('id')}: primary_cwe {r.get('primary_cwe')!r} "
                                     "must be one CWE of the item's accepted set")
                out.append(Item(
                    primary_cwe=primary[0] if primary else "",
                    id=str(r.get("id") or f"{key[0].upper()}{i + 1}"),
                    title=str(r.get("title") or ""), cwe=cwe_ids(r.get("cwe") or []),
                    where=Where.parse(r.get("where")), status=status.upper(),
                    severity=str(r.get("severity") or "MEDIUM").upper(),
                    cvss=str(r.get("cvss") or ""),
                    required=bool(r.get("required", default_required)),
                    proved_by=[str(p) for p in r.get("proved_by") or []],
                    note=str(r.get("why_not") or r.get("note") or "")))
            return out

        ranges = target.get("address_ranges") or []
        return cls(known=items("known", True), decoys=items("decoys", False),
                   symbols=[str(s) for s in target.get("symbols") or []],
                   address_ranges=[(_int(lo), _int(hi)) for lo, hi in ranges])

    @property
    def required(self) -> List[Item]:
        return [k for k in self.known if k.required]

    def classify(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        """{"label": "known"|"decoy"|"unlabelled", "item": id|None, "note": str}.

        Known wins over decoy when both match (a truth file should not let that happen).
        """
        location = str(finding.get("location") or "")
        cwes = cwe_ids(finding.get("cwe") or [])
        for label, pool in (("known", self.known), ("decoy", self.decoys)):
            for item in pool:
                if item.where.matches(location) and item.cwe_match(cwes):
                    return {"label": label, "item": item.id, "note": ""}
        # Triage help: the location matched something but the CWE did not.
        for item in self.known + self.decoys:
            if item.where.matches(location):
                return {"label": "unlabelled", "item": None,
                        "note": f"location matches {item.id}, CWE {sorted(cwes) or 'none'} is not "
                                f"in its accepted set {sorted(item.cwe)}"}
        return {"label": "unlabelled", "item": None, "note": ""}

    def location_resolves(self, location: str) -> Optional[bool]:
        """None when the truth lists no symbols or ranges (cannot tell); else whether the
        location names a known symbol or an address inside the target."""
        if not self.symbols and not self.address_ranges:
            return None
        loc = str(location or "").lower()
        if any(re.search(_WORD.format(re.escape(s.lower())), loc) for s in self.symbols):
            return True
        return any(lo <= a <= hi for a in addresses(location) for lo, hi in self.address_ranges)

    def item(self, item_id: str) -> Optional[Item]:
        return next((i for i in self.known + self.decoys if i.id == item_id), None)


def rank(status: Any, order: Sequence[str] = STATUS_ORDER) -> int:
    """Rank of a status in the canonical order; REJECTED and unknown values are -1."""
    s = str(status or "").strip().upper()
    if s == "CONFIRMED":
        s = "CONFIRMED_STATIC"
    return order.index(s) if s in order else -1


def severity_rank(sev: Any) -> int:
    s = str(sev or "").strip().upper()
    return SEVERITY_ORDER.index(s) if s in SEVERITY_ORDER else -1
