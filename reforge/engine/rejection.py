"""A model's rejection, checked against what the project already holds (batch 21).

In a real run the model rejected a CreateProcessA call as a "dead import" while the project's own
evidence held a COMPUTED_CALL reference to it: the call launched a helper by bare name, an
untrusted search path lead (CWE-426/427), and the rejection was the final word. Until then a
rejection always agreed with the engine (`adapter.review`): the engine had no positive signal
to object with. Two deterministic ones now exist, and either HOLDS the rejection at HYPOTHESIS
until an analyst decides:

* **call evidence** - the rejection says the import or sink it is about is not called (a dead
  or unused import, "X is never called", "no xrefs to X"), and a Ghidra record the ReTrace host
  produced in this project shows a call to it: a call-type reference in an xref answer for that
  symbol, a CALL instruction or call-type reference line naming it, or a decompiled function
  calling it. The finding's subject is the sink it names in its title, location or evidence,
  or, when it names none, the sinks of the class its CWE names (CWE-78 exec, CWE-426/427 exec
  and load, the overflow family copies, ...);
* **open steps** - the rejection's own `missing_validation_steps` still ask about its subject
  (name the sink, the function or the address the rejection is about): the model rejected what
  it says it has not checked.

The hold is triggered by WORDING: the claim that a symbol is not called is recognised by its
phrasing ("dead import", "never called", "no xrefs to"), and a rejection phrased otherwise is
not checked for call evidence. It is a prompt for an analyst, never a verdict: the finding
stays open (HYPOTHESIS) until an analyst rejects or accepts it. Only code counts as a call: a
string or char literal and a comment are removed from each line first, so a target string
"CreateProcessA(" in decompiled code or a listing comment naming a sink holds nothing.

What the engine saw is said in fixed wording: ReTrace's evidence ids, addresses it formatted and
the canonical sink name from its own sink list. A function name read from the target stays in
`detail`, never in the reason or the note the model is shown.

Bounded: at most MAX_RECORDS records and MAX_LINES lines of each are read, only the stored
excerpt except for an xref answer about the subject (read whole through the grounding context
when one is given, up to grounding.MAX_TEXT), and at most MAX_SITES call sites are reported.
Nothing here calls a tool or a model.
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from .. import evidence as _ev

#: Records scanned, lines read in each, call sites reported, and characters of the finding read.
MAX_RECORDS = 4000
MAX_LINES = 400
MAX_SITES = 5
MAX_TEXT = 20_000
#: Sinks one finding is checked for.
MAX_SUBJECTS = 8

HELD = "HYPOTHESIS"
#: The marker a held rejection carries (admission-owned, `intake._ADMISSION_FIELDS`).
FIELD = "rejection_held"
CALL_EVIDENCE = "call_evidence"
OPEN_STEPS = "open_steps"
#: What a held rejection is called, per kind (batch 22): one short fixed line, under the
#: 160-character cut the agent applies to each engine reason, so the team lead's and the
#: agent's text can say why the engine holds the rejection without quoting the long reason. It
#: is the second of the review's reasons (the first stays the reason with the evidence ids) and
#: opens the status note. The ledger refuses a refutation stored call sites contradict with the
#: same check (`engine.ledger.record`).
HELD_CALL_SITES = "rejection held by the engine: stored call sites contradict it"
HELD_OPEN_STEPS = "rejection held by the engine: its own missing validation steps are still open"
NAMES = {CALL_EVIDENCE: HELD_CALL_SITES, OPEN_STEPS: HELD_OPEN_STEPS}

#: CWE id -> the sink classes it is about (`grounding.sink_classes`), for a finding that names
#: no sink itself.
_CWE_CLASSES: dict[int, frozenset[str]] = {
    **{n: frozenset({"exec"}) for n in (77, 78, 88)},
    426: frozenset({"exec", "load"}), 427: frozenset({"exec", "load"}),
    114: frozenset({"load"}),
    **{n: frozenset({"mem_copy", "unbounded"}) for n in (119, 120, 121, 122, 787)},
    134: frozenset({"format"}),
    **{n: frozenset({"file"}) for n in (22, 23, 36, 73)},
}

#: The rejection's claim that the import is not called. Import-level wordings stand on their
#: own; a symbol-anchored wording must name the subject (`_anchored`). "Never called" alone is
#: not enough: "FUN_x is never called" is a claim about the caller's reachability, which a call
#: site of the sink does not contradict.
_IMPORT_CLAIM = re.compile(
    r"\b(?:dead|unused|unreferenced|orphan(?:ed)?)\s+(?:import(?:ed)?|api|iat)(?:\s+(?:entry|"
    r"function|symbol))?s?\b|"
    r"\bimported\s+but\s+(?:is\s+|was\s+)?(?:never|not)\s+(?:actually\s+)?(?:called|used|"
    r"referenced|invoked)\b|"
    r"\b(?:import|api)\s+(?:is|was)\s+(?:never|not)\s+(?:actually\s+)?(?:called|used|"
    r"referenced|invoked)\b", re.I)
_NOT_CALLED = (r"(?:is|are|was|were)\s+(?:never|not)\s+(?:actually\s+|even\s+)?(?:called|"
               r"invoked|referenced|used)\b(?!\s+(?:with|on|from|by|using|when|unless|if|in a "
               r"way|to\b|as\b))")
_NO_REFS = (r"no\s+(?:code\s+|direct\s+)?(?:xrefs?|cross[- ]references?|references?|callers?|"
            r"call[- ]?sites?|calls?)")
_SUBJECT_NOUN = r"(?:\s*\(\))?(?:\s+(?:import|api|function|itself|entry|thunk))?"

#: A call-type reference type in a line (Ghidra's names).
_CALL_TYPE = re.compile(r"\[(?:UNCONDITIONAL_CALL|CONDITIONAL_CALL|COMPUTED_CALL|"
                        r"CALL_OVERRIDE_UNCONDITIONAL|COMPUTED_CALL_TERMINATOR|CALL_TERMINATOR|"
                        r"CONDITIONAL_CALL_TERMINATOR)\]")
_CALL_INSN = re.compile(r"(?<![A-Za-z0-9_])call(?![A-Za-z0-9_])", re.I)
_LEAD_ADDR = re.compile(r"^\s*(?:from\s+)?(?:[A-Za-z_][A-Za-z0-9_]{0,31}:)?(?:0x)?"
                        r"([0-9a-fA-F]{6,16})(?![0-9A-Za-z_])", re.I)
_HEX = re.compile(r"(?<![0-9A-Za-z_])0x([0-9a-fA-F]{4,16})(?![0-9A-Za-z_])")
_FUNC_TOKEN = re.compile(r"\b(?:FUN|sub|thunk_FUN)_[0-9A-Fa-f]{4,16}\b")
_IDENT = re.compile(r"(?<![0-9A-Za-z_])[A-Za-z_][A-Za-z0-9_]{1,63}")
_CLAIM_FIELDS = ("title", "description", "plain", "evidence", "impact", "dispute_reason",
                 "narrative", "assumptions")


@dataclass(frozen=True)
class Site:
    ref: str              # the record's E- id
    symbol: str           # canonical sink name (ReTrace's sink list)
    address: str          # 0x-prefixed, normalised by ReTrace; "" when the record gives none
    how: str              # fixed wording: what kind of record showed it
    function: str = ""    # the calling function as the record names it (target text)


def _canon(sym: str) -> str:
    from .. import xref_enrich as _xe
    return _xe.canonical(sym)


def _norm_addr(text: str) -> str:
    digits = text[2:] if text.lower().startswith("0x") else text
    return "0x" + (digits.lower().lstrip("0") or "0")


def _text(f: Mapping[str, Any], fields: Iterable[str]) -> str:
    parts = []
    for key in fields:
        value = f.get(key)
        if isinstance(value, (list, tuple)):
            value = " ".join(str(v) for v in value[:50])
        parts.append(str(value or ""))
    return " ".join(parts)[:MAX_TEXT]


def subjects(f: Mapping[str, Any]) -> list[tuple[str, str]]:
    """[(as written, canonical)] for the sinks the finding is about: those named in its title,
    location or evidence, at most MAX_SUBJECTS."""
    from . import grounding as _g
    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    for word in _g.named_sinks(f, ("title", "location", "evidence")):
        canon = _canon(word)
        if canon and canon not in seen:
            seen.add(canon)
            out.append((word, canon))
        if len(out) >= MAX_SUBJECTS:
            break
    return out


def cwe_classes(f: Mapping[str, Any]) -> frozenset[str]:
    """The sink classes the finding's CWE ids are about."""
    from . import dedup
    raw = f.get("cwe")
    items = raw if isinstance(raw, (list, tuple)) else [raw]
    out: set[str] = set()
    for item in items[:8]:
        for m in re.finditer(r"CWE-(\d{1,5})", str(item or ""), re.I):
            n = int(m.group(1))
            out |= _CWE_CLASSES.get(n, _CWE_CLASSES.get(dedup.cwe_family(n) or 0, frozenset()))
    return frozenset(out)


def _anchored(word: str) -> re.Pattern[str]:
    w = re.escape(word)
    return re.compile(
        rf"(?<![A-Za-z0-9_]){w}{_SUBJECT_NOUN}\s+{_NOT_CALLED}|"
        rf"\b{_NO_REFS}\s+(?:to|of|for|into)\s+(?:the\s+)?(?:import(?:ed)?\s+|api\s+)?"
        rf"{w}(?![A-Za-z0-9_])|"
        rf"(?<![A-Za-z0-9_]){w}{_SUBJECT_NOUN}\s+has\s+{_NO_REFS}\b", re.I)


def says_not_called(f: Mapping[str, Any], words: Iterable[str]) -> bool:
    """Whether the rejection's own text says its subject is not called: an import-level claim
    (a dead or unused import), or one of `words` with a not-called claim attached."""
    text = _text(f, _CLAIM_FIELDS)
    if _IMPORT_CLAIM.search(text):
        return True
    return any(_anchored(w).search(text) for w in words if w)


# --------------------------------------------------------------------------- the evidence
def _lines(text: str) -> list[str]:
    return text.split("\n")[:MAX_LINES]


def _words_canon(line: str, wanted: set[str]) -> set[str]:
    low = line.lower()
    if not any(w in low for w in wanted):
        return set()
    return {c for c in (_canon(m.group(0)) for m in _IDENT.finditer(line)) if c in wanted}


def _xref_sites(ref: str, rec: Mapping[str, Any], canon: str, text: str) -> list[Site]:
    from .. import xref_enrich as _xe
    out: list[Site] = []
    for line in _lines(text):
        parts = _xe.split_ghidra(line)
        if parts is None:
            continue
        addr, func, rtype = parts
        func = _xe.clean_name(func)
        if not rtype or not _xe.is_call_ref(rtype) or "CALL" not in rtype:
            continue
        if func and _canon(func) == canon:
            continue                                  # the sink's own thunk
        out.append(Site(ref, canon, addr, "a call-type reference in a Ghidra xref answer",
                        func))
    return out


_CALL_EXPR = re.compile(r"(?<![A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_]{1,63})\s*\(")
#: What is not code in a line (fix round): a string or char literal and a comment. A target's
#: string "CreateProcessA(" in decompiled code, or a listing comment naming a sink, is the
#: target's text, not a call, and must not hold a rejection.
_C_NOISE = re.compile(r'"(?:\\.|[^"\\])*"?|\'(?:\\.|[^\'\\]){0,8}\'|/\*.*?(?:\*/|$)|//.*$')
_LISTING_COMMENT = re.compile(r";.*$")


def _code_only(line: str, decompiled: bool) -> str:
    """`line` without its literals and comments (a listing's `;` comments too; in C `;` ends a
    statement)."""
    line = _C_NOISE.sub(" ", line)
    return line if decompiled else _LISTING_COMMENT.sub(" ", line)


def _line_sites(ref: str, rec: Mapping[str, Any], wanted: set[str], text: str,
                decompiled: bool) -> list[Site]:
    """Calls to `wanted` in a Ghidra record that is not an xref answer: a disassembly CALL line
    or a call-type reference line naming the sink (address read from the line's start), or, in
    decompiled code, the sink written as a call (the function the record decompiled, unless that
    is the sink's own thunk)."""
    out: list[Site] = []
    loc = rec.get("location") if isinstance(rec.get("location"), Mapping) else {}
    own_name = str(loc.get("function") or "")
    own = _canon(own_name) if own_name else ""
    for raw in _lines(text):
        line = _code_only(raw, decompiled)
        hits = _words_canon(line, wanted)
        if not hits:
            continue
        if decompiled:
            if not _CALL_EXPR.search(line):
                continue
            called = {_canon(m.group(1)) for m in _CALL_EXPR.finditer(line)}
            for canon in sorted(hits & called):
                if canon != own:
                    out.append(Site(ref, canon, "", "a decompiled function calling it",
                                    own_name))
            continue
        typed = bool(_CALL_TYPE.search(line))
        if not (typed or _CALL_INSN.search(line)):
            continue
        how = "a call-type reference naming it" if typed else "a CALL instruction naming it"
        m = _LEAD_ADDR.match(line)
        addr = _norm_addr(m.group(1)) if m else ""
        for canon in sorted(hits):
            out.append(Site(ref, canon, addr, how))
    return out


def call_sites(known: Mapping[str, Mapping[str, Any]] | None, wanted: Iterable[str], *,
               classes: frozenset[str] = frozenset(), context: Any = None) -> list[Site]:
    """Calls to the canonical sinks in `wanted` (or, with `classes`, to any sink of those
    classes) that host-produced Ghidra records in `known` show. At most MAX_SITES."""
    from .. import xref_enrich as _xe
    from . import grounding as _g

    want = {w for w in wanted if w}
    if not known or not (want or classes):
        return []
    out: list[Site] = []
    seen: set[tuple[str, str, str]] = set()
    for n, (ref, rec) in enumerate(known.items()):
        if n >= MAX_RECORDS or len(out) >= MAX_SITES:
            break
        if (not isinstance(rec, Mapping) or not _ev.is_host_produced(rec)
                or _ev.server_of(rec) != "ghidra" or rec.get("pasted")):
            continue
        tool = _ev.tool_of(rec)
        loc = rec.get("location") if isinstance(rec.get("location"), Mapping) else {}
        sym = str(loc.get("function") or "")
        text = str(rec.get("raw_excerpt") or "")
        found: list[Site] = []
        is_xref = bool(tool) and bool(_xe.XREF_TOOL_RE.search(tool)) and not \
            _xe.NOT_REFS_TO_NAME_RE.search(tool)
        canon = _canon(sym) if sym else ""
        if is_xref and canon and (canon in want or (classes and _g.sink_classes(sym) & classes)):
            if rec.get("truncated") and context is not None:
                full = context.full_text(rec)
                if full is not None and len(full) <= _g.MAX_TEXT:
                    text = full
            found = _xref_sites(str(ref), rec, canon, text)
        elif not is_xref and want:
            # Line scans look for the named sinks only: by class, every identifier of every
            # record would have to be classified.
            found = _line_sites(str(ref), rec, want, text,
                                decompiled="decompil" in tool.lower())
        for site in found:
            key = (site.ref, site.symbol, site.address or site.function)
            if key in seen:
                continue
            seen.add(key)
            out.append(site)
            if len(out) >= MAX_SITES:
                break
    return out


# --------------------------------------------------------------------------- the objection
def _location_tokens(f: Mapping[str, Any]) -> set[str]:
    loc = str(f.get("location") or "")[:500]
    out = {_norm_addr(m.group(1)) for m in _HEX.finditer(loc)}
    out |= {m.group(0).lower() for m in _FUNC_TOKEN.finditer(loc)}
    return out


def _open_step(f: Mapping[str, Any], subj: list[tuple[str, str]]) -> str:
    """The subject a missing validation step of the rejection still asks about (fixed wording:
    a canonical sink name, an address ReTrace formatted, or "its location"), or ""."""
    steps = f.get("missing_validation_steps")
    if isinstance(steps, str):
        steps = [steps]
    if not isinstance(steps, list):
        return ""
    tokens = _location_tokens(f)
    canon = {c: w for w, c in subj}
    for step in steps[:50]:
        text = str(step or "")[:2000]
        for m in _IDENT.finditer(text):
            c = _canon(m.group(0))
            if c in canon:
                return canon[c]
        for m in _HEX.finditer(text):
            if _norm_addr(m.group(1)) in tokens:
                return _norm_addr(m.group(1))
        for m in _FUNC_TOKEN.finditer(text):
            if m.group(0).lower() in tokens:
                return "its location"
    return ""


def objection(f: Mapping[str, Any], known: Mapping[str, Mapping[str, Any]] | None, *,
              context: Any = None) -> dict[str, Any] | None:
    """Why the engine does not let this rejection stand, or None.

    Returns {"kind", "name", "reason", "detail", "refs"}: `name` is the hold's fixed one-line
    name (`NAMES`); `reason` is fixed wording with ReTrace's ids, addresses and canonical sink
    names only (shown to the model and in the report); `detail` adds what the records name (the
    calling functions); `refs` the E- ids that show it."""
    subj = subjects(f)
    words = [w for w, _c in subj]
    classes = frozenset() if subj else cwe_classes(f)
    if (subj or classes) and says_not_called(f, words):
        sites = call_sites(known, [c for _w, c in subj], classes=classes, context=context)
        if sites:
            first = sites[0]
            # The sink as the finding wrote it: a word `named_sinks` matched against ReTrace's
            # sink list, so an identifier; the canonical name when the CWE chose the class.
            shown = next((w for w, c in subj if c == first.symbol), first.symbol)
            refs = list(dict.fromkeys(s.ref for s in sites))
            where = ", ".join(s.address for s in sites if s.address) or "an address not given"
            more = "" if len(sites) < MAX_SITES else f" (at least {MAX_SITES} shown)"
            reason = (f"the rejection says {shown} is not called, but "
                      f"{', '.join(refs)} (Ghidra output ReTrace recorded) shows "
                      f"{len(sites)} call{'s' if len(sites) != 1 else ''} to it{more}: "
                      f"{first.how}, at {where}")
            detail = "; ".join(
                f"{s.ref}: {s.symbol}" + (f" at {s.address}" if s.address else "")
                + (f" in {s.function[:120]!r}" if s.function else "") + f" ({s.how})"
                for s in sites)
            return {"kind": CALL_EVIDENCE, "name": HELD_CALL_SITES, "reason": reason,
                    "detail": detail, "refs": refs}
    asked = _open_step(f, subj)
    if asked:
        what = asked if asked != "its location" else "the location it rejects"
        reason = (f"the rejection's own missing_validation_steps still ask about {what}, the "
                  "subject of the rejection: it is not settled")
        return {"kind": OPEN_STEPS, "name": HELD_OPEN_STEPS, "reason": reason,
                "detail": reason, "refs": []}
    return None


def name_of(obj: Mapping[str, Any] | None) -> str:
    """The fixed one-line name of a hold (`NAMES`), also for a marker stored before batch 22
    (which carried no `name`); "" for anything else."""
    if not isinstance(obj, Mapping):
        return ""
    return NAMES.get(str(obj.get("kind") or ""), "")


def note(obj: Mapping[str, Any], held: str = HELD) -> str:
    """The status note of a held rejection (fixed wording): the hold's name first, then why."""
    settle = ("show why that call does not matter, citing the record" if
              obj.get("kind") == CALL_EVIDENCE else "do those checks first")
    name = name_of(obj)
    return (f"declared REJECTED, held at {held}: " + (f"{name}; " if name else "")
            + f"{obj['reason']}. The finding stays open until an analyst rejects or accepts "
            f"it; to settle it yourself, {settle}")
