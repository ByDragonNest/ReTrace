"""Stable finding identity and root-cause deduplication (prompt §4).

A finding_id is derived deterministically from:

    binary SHA-256 + normalized root cause + normalized component
                   + normalized location + normalized CWE family (`cwe_family`)

Findings that hash to the same id are the SAME finding: they are merged, keeping the union of
their evidence_refs and the strongest status/severity. Child items of an aggregated finding do
NOT increase the total count.

Normalization is aggressive on synonyms so that, e.g.:
  * "Weak crypto RC4" and "Use of Broken Stream Cipher RC4"  -> one finding
  * every "password" variant                                 -> one finding
  * every "zlib" variant                                     -> one finding
  * the two SQL injections                                   -> one finding
  * duplicate mitigations                                    -> consolidated
  * Authenticode                                             -> appears once
"""
from __future__ import annotations

import hashlib
import re
from typing import Any

from . import status as st

# Root-cause synonym table: many titles/vuln_types collapse to one canonical root cause.
_ROOT_SYNONYMS = [
    (re.compile(r"rc4|arcfour|broken stream cipher", re.I), "weak-cipher-rc4"),
    (re.compile(r"\brc2\b", re.I), "weak-cipher-rc2"),
    (re.compile(r"\bdes\b|3des|triple.?des", re.I), "weak-cipher-des"),
    (re.compile(r"\bmd5\b", re.I), "weak-hash-md5"),
    (re.compile(r"sha-?1\b", re.I), "weak-hash-sha1"),
    (re.compile(r"ecb", re.I), "weak-mode-ecb"),
    (re.compile(r"password|passwd|\bpwd\b|hardcoded secret|hardcoded credential", re.I),
     "hardcoded-credential"),
    (re.compile(r"\bzlib\b|inflate|deflate", re.I), "thirdparty-zlib"),
    (re.compile(r"openssl", re.I), "thirdparty-openssl"),
    (re.compile(r"authenticode|code sign", re.I), "hardening-authenticode"),
    # Exploit-mitigation gaps: normalise the offline "Missing mitigation: X" and any LLM restatement
    # ("Missing X Protection", "No X", ...) to one canonical per mitigation, so the SAME gap merges
    # but DIFFERENT gaps stay distinct.
    (re.compile(r"\bdep\b|nx[\s_]?compat|\bnx\b|data execution prevention", re.I), "mitigation-dep"),
    (re.compile(r"aslr|dynamicbase|address space layout", re.I), "mitigation-aslr"),
    (re.compile(r"/gs\b|stack canary|stack cookie|stack (?:buffer )?protection|security cookie", re.I),
     "mitigation-gs"),
    (re.compile(r"control flow guard|\bcfg\b|guard:?cf", re.I), "mitigation-cfg"),
    (re.compile(r"safeseh|seh (?:overwrite|handler|protection)", re.I), "mitigation-safeseh"),
    (re.compile(r"sql\s*inject|sqli", re.I), "sql-injection"),
    (re.compile(r"dll\s*(search|hijack|side.?load)", re.I), "dll-hijack"),
    (re.compile(r"path\s*travers|directory\s*travers", re.I), "path-traversal"),
    (re.compile(r"format\s*string", re.I), "format-string"),
    (re.compile(r"buffer\s*overflow|stack\s*overflow|out.?of.?bounds", re.I), "buffer-overflow"),
    (re.compile(r"insecure\s*rng|weak\s*random|predictable\s*random", re.I), "insecure-rng"),
    (re.compile(r"cleartext|plaintext\s*transport|missing\s*tls", re.I), "cleartext-transport"),
]

_COMPONENT_SYNONYMS = [
    (re.compile(r"rc4|arcfour", re.I), "rc4"),
    (re.compile(r"zlib|inflate|deflate", re.I), "zlib"),
    (re.compile(r"openssl", re.I), "openssl"),
    (re.compile(r"authenticode", re.I), "authenticode"),
]


def _norm_text(s: Any) -> str:
    return re.sub(r"[^a-z0-9]+", "-", str(s or "").strip().lower()).strip("-")


def _root_cause(f: dict[str, Any]) -> str:
    hay = " ".join(str(f.get(k) or "") for k in ("root_cause", "title", "vuln_type", "cwe"))
    for rx, canon in _ROOT_SYNONYMS:
        if rx.search(hay):
            return canon
    # fall back to the explicit root_cause or vuln_type.
    return _norm_text(f.get("root_cause") or f.get("vuln_type") or f.get("title"))


def _component(f: dict[str, Any]) -> str:
    hay = " ".join(str(f.get(k) or "") for k in ("component", "title", "vuln_type"))
    for rx, canon in _COMPONENT_SYNONYMS:
        if rx.search(hay):
            return canon
    return _norm_text(f.get("component") or "")


def _location(f: dict[str, Any]) -> str:
    """Normalize location to the containing function, ignoring exact byte offsets so two hits in
    the same function collapse. 'import table' / 'strings' locations normalize to a shared token."""
    loc = str(f.get("location") or "").lower()
    m = re.search(r"(fun_[0-9a-f]+|sub_[0-9a-f]+|[a-z_][a-z0-9_]{2,}\(\))", loc)
    if m:
        return _norm_text(m.group(1))
    if any(k in loc for k in ("import", "symbol", "string", "embedded", "banner")):
        return "static-inventory"
    return _norm_text(loc) or "unknown"


#: CWE families a writer moves between for ONE defect (batch 21): a model that calls the same
#: copy CWE-121 in one version and CWE-787 in the next. Each family is keyed by one member: the
#: out-of-bounds write and its buffer overflow children (119, 120, 121, 122, 124, 787, 788, 805,
#: 806) by 787; path traversal and its relative and absolute children (22 to 40) by 22; OS command
#: and argument injection (77, 78, 88) by 78; untrusted search path and uncontrolled search path
#: element (426, 427) by 427; hard-coded credentials and password (259, 798) by 798. Reads (125)
#: and other classes stay apart.
#:
#: The family is NOT the identity (fix round): a finding's id is computed from its own CWE as
#: before batch 21, so every stored id keeps resolving, and a stack and a heap overflow in one
#: function, or a CWE-22 and a CWE-36, stay two findings. The family is used twice: an update of a
#: finding by its owner that moves its CWE within the family keeps the id (`CWE_IDENTITY`,
#: written by admission), and two findings of one owner whose CWEs differ within a family are
#: merged in the report view only when one restates the other, that is when they do not both
#: cite evidence of their own (`deduplicate`).
_CWE_FAMILY: dict[int, int] = {
    **{n: 787 for n in (119, 120, 121, 122, 124, 787, 788, 805, 806)},
    **{n: 22 for n in range(22, 41)},
    **{n: 78 for n in (77, 78, 88)},
    **{n: 427 for n in (426, 427)},
    **{n: 798 for n in (259, 798)},
}
#: The CWE a finding's id was first computed with, kept by admission while the owner moves the
#: CWE within its family (an admission-owned field: a candidate never supplies it).
CWE_IDENTITY = "cwe_identity"


def cwe_family(cwe: Any) -> int | None:
    """The family key of a CWE id (an int, "CWE-121", "121"), the id itself outside a family,
    or None when no id can be read."""
    m = re.search(r"(?:cwe-?)?(\d+)", str(cwe or ""), re.I)
    if not m:
        return None
    n = int(m.group(1))
    return _CWE_FAMILY.get(n, n)


def _cwe_number(cwe: Any) -> int | None:
    if isinstance(cwe, (list, tuple)):
        cwe = cwe[0] if cwe else ""
    m = re.search(r"cwe-?(\d+)", str(cwe or ""), re.I)
    return int(m.group(1)) if m else None


def _cwe(f: dict[str, Any], family: bool = False) -> str:
    """The CWE part of the identity: the finding's own CWE, or its `CWE_IDENTITY` while that is
    in the same family; with `family`, the family's key."""
    n = _cwe_number(f.get("cwe"))
    if n is None:
        return ""
    anchor = _cwe_number(f.get(CWE_IDENTITY))
    if anchor is not None and cwe_family(anchor) == cwe_family(n):
        n = anchor
    return f"cwe-{cwe_family(n) if family else n}"


def finding_id(f: dict[str, Any], binary_sha256: str = "", *, family: bool = False) -> str:
    """The finding's id. With `family`, the id it would have with its CWE's family key: the key
    under which `deduplicate` looks for a restatement."""
    root = _root_cause(f)
    # Exploit-mitigation / hardening gaps are binary-wide properties uniquely identified by WHICH
    # mitigation they concern: their location ("PE headers") and CWE vary between the offline audit
    # and any LLM restatement, so keying on those spuriously kept duplicates apart. Key them on the
    # canonical root cause alone.
    # These root causes name a binary-wide property (a mitigation gap, a weak algorithm, a bundled
    # component) that different tools locate differently. Key them on the canonical root cause alone
    # so the offline audit and any LLM restatement collapse into one. NOT applied to per-instance
    # findings (e.g. hardcoded-credential), where distinct locations mean distinct findings.
    if root.startswith(("mitigation-", "hardening-", "weak-", "thirdparty-")):
        digest = hashlib.sha256("|".join([binary_sha256 or "", root]).encode("utf-8")).hexdigest()[:12]
        return "F-" + digest
    parts = [binary_sha256 or "", root, _component(f), _location(f), _cwe(f, family)]
    digest = hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:12]
    return "F-" + digest


def _list_field(f: dict[str, Any], key: str, create: bool = True) -> list[Any]:
    """`f[key]` as a list, replacing anything else (a string, a dict) with an empty list.

    Admission strips these fields from candidates, but a record loaded from a project file can
    still carry any shape; a string `merged_from` used to crash the report, the dashboard and the
    SARIF export with an AttributeError (W1-4 review S1). With `create=False` an absent key stays
    absent.
    """
    if key not in f and not create:
        return []
    value = f.get(key)
    if not isinstance(value, list):
        value = []
        f[key] = value
    return value


def _verdict(f: dict[str, Any]) -> tuple:
    return (st.normalize(f.get("status")), str(f.get("severity") or "").strip().upper())


#: The analyst decisions that settle a finding (`intake.DECISIVE`; not imported: intake imports
#: this module).
_DECISIVE = frozenset({"accept", "reject", "apply_dispute", "dismiss_dispute"})


def decision_of(f: dict[str, Any]) -> str:
    """The analyst's settling decision on `f` (W3-2), or "" when none."""
    review = f.get("analyst_review")
    decision = review.get("decision") if isinstance(review, dict) else ""
    return decision if decision in _DECISIVE else ""


def _keep_apart(a: dict[str, Any], b: dict[str, Any]) -> bool:
    """True when the two have different owners (origins) and different verdicts, or when an
    analyst decided one and not the other, or decided them differently.

    Merging them would show only one owner's verdict: a model's REJECTED look-alike used to
    take an analyzer's finding out of the report (B4), and a model's CONFIRMED/HIGH merged into
    an analyzer's HYPOTHESIS/MEDIUM vanished from the report and from the confirmed-risk figure.
    Both stay, each with its own verdict, linked with `related`.

    An analyst's decision does not change a finding's owner (ADR 0007, W3-2), so the owner test
    alone let an analyst-rejected finding merge with the model's undecided look-alike: the
    stronger status won (a CONFIRMED_STATIC shown with a "rejected" decision line), or the
    rejection hid the look-alike (W3-2 review B1). Decided and undecided stay apart.
    """
    if decision_of(a) != decision_of(b):
        return True
    if decision_of(a) and _verdict(a) != _verdict(b):
        return True
    return (a.get("origin") or "") != (b.get("origin") or "") and _verdict(a) != _verdict(b)


def _prefer_as_base(candidate: dict[str, Any], base: dict[str, Any]) -> bool:
    """True when `candidate` should replace `base` as the merge base: the base is the model's
    and the candidate belongs to a different, non-model owner."""
    return (base.get("origin") == "llm"
            and (candidate.get("origin") or "") not in ("", "llm"))


def _merge_two(base: dict[str, Any], other: dict[str, Any]) -> dict[str, Any]:
    """Merge `other` into `base`: keep strongest status, union evidence/assumptions/gaps, record
    the merged children so the count logic can ignore them. Cross-owner merges only happen for
    the same verdict (`_keep_apart`).

    Across owners (different `origin`) nothing of `other` reaches the base's verdict: a model's
    CONFIRMED look-alike used to raise an analyzer's HYPOTHESIS, so the report showed
    `origin: static_analysis` with `status: CONFIRMED_STATIC` and an engine review saying
    HYPOTHESIS (ADR 0007 §4). The base keeps its own status, severity, origin, evidence and
    `deterministic_review`; the other side's verdict is recorded in `merged_verdicts`.
    """
    if (base.get("origin") or "") != (other.get("origin") or ""):
        verdicts = _list_field(base, "merged_verdicts")
        verdicts.append({"origin": other.get("origin") or "",
                         "status": st.normalize(other.get("status")),
                         "severity": str(other.get("severity") or "").upper() or None,
                         "id": other.get("id"), "title": other.get("title"),
                         "evidence_refs": list(other.get("evidence_refs") or [])})
        children = _list_field(base, "merged_from")
        label = other.get("title") or other.get("id") or ""
        if label and label not in children:
            children.append(label)
        return base
    if (not decision_of(base)
            and st.rank(other.get("status")) > st.rank(base.get("status"))):
        # A decided base keeps the verdict the analyst decided (its look-alike is kept apart
        # unless decided the same way, `_keep_apart`).
        base["status"] = st.normalize(other.get("status"))
    # union list-ish fields; an id an analyst removed from either side is not cited again
    removed = {str(r) for side in (base, other) for r in (side.get("analyst_uncited") or [])
               if isinstance(side.get("analyst_uncited"), list)}
    for k in ("evidence_refs", "assumptions", "missing_validation_steps", "coverage_gaps"):
        merged = list(base.get(k) or [])
        for v in (other.get(k) or []):
            if v not in merged and not (k == "evidence_refs" and str(v) in removed):
                merged.append(v)
        base[k] = merged
    # keep the worst potential severity
    from . import schema as sc
    # Normalise before ranking: `_band_rank` wants a band name and these lookups can be None,
    # which `norm_band` turns into the documented default. The line below already normalised the
    # value it stored, so only the comparison was taking the raw one.
    _other_band = sc.norm_band(other.get("potential_severity") or other.get("severity"))
    _base_band = sc.norm_band(base.get("potential_severity") or base.get("severity"))
    if sc._band_rank(_other_band) < sc._band_rank(_base_band):
        base["potential_severity"] = sc.norm_band(other.get("potential_severity") or other.get("severity"))
    # record child titles (do NOT add to totals).
    children = _list_field(base, "merged_from")
    label = other.get("title") or other.get("id") or ""
    if label and label not in children:
        children.append(label)
    return base


def _restates(a: dict[str, Any], b: dict[str, Any]) -> bool:
    """Whether `b`, whose CWE differs from `a`'s within one family, restates `a` (fix round): the
    same owner, no reason to keep them apart (`_keep_apart`), and not both citing evidence of their
    own. A stack and a heap overflow found in one function, each from its own records, are two
    findings."""
    if (a.get("origin") or "") != (b.get("origin") or "") or _keep_apart(a, b):
        return False
    ra = {str(r) for r in a.get("evidence_refs") or []}
    rb = {str(r) for r in b.get("evidence_refs") or []}
    return not (ra - rb and rb - ra)


def deduplicate(findings: list[dict[str, Any]], binary_sha256: str = "") -> list[dict[str, Any]]:
    """Collapse equivalent findings. Returns the unique list; each carries `id` and `merged_from`."""
    by_id: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    by_family: dict[str, list[str]] = {}
    for f in findings:
        fid = finding_id(f, binary_sha256)
        if fid not in by_id:
            fam = finding_id(f, binary_sha256, family=True)
            for other in by_family.get(fam, ()):
                if _restates(by_id[other], f):
                    fid = other
                    break
            if fid not in by_id:
                by_family.setdefault(fam, []).append(fid)
        if fid in by_id and _keep_apart(by_id[fid], f):
            # Another owner's look-alike with a different verdict is a separate entry (ADR 0007
            # §4): keyed by owner and verdict, so the same owner's same-verdict look-alikes still
            # merge with each other, and linked both ways with `related`.
            first = by_id[fid]
            status, severity = _verdict(f)
            decided = decision_of(f)
            key = f"{fid}|{f.get('origin') or ''}|{status}|{severity}"
            if decided or decision_of(first):
                # Keyed by the decision too, so a decided entry and an undecided look-alike of
                # the same owner and verdict never meet under one id (W3-2 review B1).
                key += f"|analyst:{decided or 'undecided'}"
            fid = "F-" + hashlib.sha256(key.encode("utf-8")).hexdigest()[:12]
            related = _list_field(first, "related")
            if fid not in related:
                related.append(fid)
            f["related"] = sorted(set(str(r) for r in _list_field(f, "related")) | {first["id"]})
        f["id"] = fid
        if fid in by_id:
            base = by_id[fid]
            if _prefer_as_base(f, base):
                # Owners differ and the earlier one is the model's: the merged entry is shown
                # under the analyzer's or analyst's title, prose and origin, not the model's.
                f["merged_from"] = list(_list_field(base, "merged_from"))
                for key in ("merged_verdicts", "related"):
                    if _list_field(base, key, create=False):
                        f[key] = list(base[key])
                by_id[fid] = _merge_two(f, base)
            else:
                _merge_two(base, f)
        else:
            _list_field(f, "merged_from")
            by_id[fid] = f
            order.append(fid)
    return [by_id[i] for i in order]


def unique_count(findings: list[dict[str, Any]]) -> int:
    """Number of UNIQUE findings (aggregated children never inflate this)."""
    return len({f.get("id") for f in findings})
