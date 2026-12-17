"""Write-time admission: the single door every finding comes through (slice P1-S1/S2/S3).

The canonical model in this package was only ever applied when a *report* was rendered
(`report_pt._engine_view`), over data that had been stored unvalidated. So the product's central
claim - evidence-first, nothing promoted without support - was enforced at rendering time, on
whatever had already been written. A finding could sit in the database for weeks carrying a
severity nothing justified, and look fine until someone exported it.

`admit()` moves that enforcement to the moment a finding is written:

    validate  ->  strip self-asserted proof  ->  resolve cited evidence ids
              ->  ownership (model disputes)  ->  CONFIRMED needs tool evidence
              ->  evidence-gate + anti-FP + status cap  ->  risk scoring  ->  provenance stamp

Rules the rest of the code cannot opt out of:

1. **A structurally invalid record is rejected, not coerced.** Silently repairing a malformed
   finding is how an unsupported claim acquires a plausible shape.
2. **The model owns judgement; ReTrace owns provenance (ADR 0007).** Under
   `finding_authority = llm` the model decides status, severity and CVSS of its own findings
   (ADR 0006), but what a candidate says about its own proof is never believed:
   - proof fields from `llm` and `human` candidates (the bridge posts as `llm`) are stripped and
     recorded in `blocked_enrichment`; provenance comes only from evidence records ReTrace holds;
   - CONFIRMED_* needs at least one cited evidence id resolving to a tool record. A model claim
     without one is refused (`EvidenceRequired`) and nothing is stored, in both authority modes;
   - CONFIRMED_DYNAMIC also needs a cited runtime-tool record the host produced; without one the
     finding is stored as CONFIRMED_STATIC with a `status_capped_note`;
   - a model cannot change the status or severity of a finding it does not own: the change is
     stored as `model_dispute`, and `origin_history` records every writer instead of `origin`
     being overwritten.
   - the model's text kept beside a finding passes the unsupported-claim filter, and the fields
     it shortened are recorded in `model_enrichment_filtered` (R1-33);
3. **Under `finding_authority = deterministic` an LLM may only enrich prose.** Status, severity,
   CVSS, confidence and CWE come from deterministic logic; `llm_safety.sanitize_enrichment()`
   restores any of them the model touched, and the attempt is recorded on the finding.
4. **Every admitted finding carries its provenance**: schema version, origin, the tool and version
   that produced it, the status originally declared versus the one the evidence allows, and the
   engine's verdict (`deterministic_review`).

See docs/adr/0002-canonical-finding-pipeline.md and docs/adr/0007-provenance-owned-by-retrace.md.
"""
from __future__ import annotations

import re
import time
import unicodedata
from collections.abc import Iterable, Mapping
from typing import Any

from .. import evidence as _ev
from . import adapter, llm_safety
from . import dedup as _dedup
from . import rejection as _rejection
from . import schema as _schema
from . import status as st

#: Bumped when the stored shape changes in a way a reader must know about.
SCHEMA_VERSION = 1

#: Where a finding came from. `llm` is the only origin whose risk fields are not trusted.
ORIGIN_STATIC = "static_analysis"
ORIGIN_HEURISTIC = "heuristics"
ORIGIN_DYNAMIC = "dynamic_analysis"
ORIGIN_LLM = "llm"
ORIGIN_HUMAN = "human"
ORIGINS = {ORIGIN_STATIC, ORIGIN_HEURISTIC, ORIGIN_DYNAMIC, ORIGIN_LLM, ORIGIN_HUMAN}

#: Origins that author a finding by running a deterministic analyzer.
ANALYZER_ORIGINS = {ORIGIN_STATIC, ORIGIN_HEURISTIC, ORIGIN_DYNAMIC}

#: A model's descriptive text on a finding it created; moved aside when an analyzer takes over.
_MODEL_TEXT = ("description", "impact", "recommendation", "plain", "narrative", "evidence")
#: Bookkeeping an analyzer takeover keeps from the model's record.
_TAKEOVER_KEEP = ("admitted_at", "first_id", "origin_history", "blocked_enrichment",
                  "model_enrichment", "model_enrichment_filtered", "analyst_review",
                  "analyst_uncited")
#: The model-text fields from which admission's unsupported-claim filter removed something
#: (R1-33): keys of `model_enrichment`, and `description` of a model's own finding written on the
#: prose-only path. The stored text is the filtered text, so a reader (the hand-off export) cannot
#: re-derive the removal from it; this list says which fields lost a sentence. Only admission
#: writes it; it accumulates per field across writes, and a field rewritten without a removal
#: loses its mark.
FILTERED_FIELD = "model_enrichment_filtered"

#: Origins that author a finding by judgement rather than by running a tool. What they say about
#: their own proof is not evidence (ADR 0007 §1). The external bridge admits as `llm`.
UNTRUSTED_ORIGINS = {ORIGIN_LLM, ORIGIN_HUMAN}

#: Top-level candidate fields that assert proof rather than describe the finding.
_PROOF_FIELDS = ("runtime_observed", "fingerprints")
#: Fields only admission writes. A candidate carrying them (a model echoing a stored record back,
#: or one that has learnt the field names) does not get to set them.
#: Fields report-time deduplication and admission write about a finding's relations to others
#: (`dedup.py`, `_foreign_write`). A candidate never supplies them: believed, a forged
#: `merged_verdicts` entry rendered as an analyst's verdict, and a string `merged_from` crashed
#: the report, the dashboard and the SARIF export (W1-4 review S1). Removed for every origin.
#: `analyst_review` and `analyst_uncited` are written only by an analyst decision (W3-2,
#: `review_finding`, `uncite_evidence`): a candidate carrying them would sign as the analyst.
#: The id a finding had when it was first admitted (batch 22 fix round): admission sets it once
#: and carries it on every update, so what is keyed on a finding across its rewordings (the
#: ledger's entry ids) is the same on a replay. Never taken from a candidate.
FIRST_ID = "first_id"
#: Which of the model's agents created a finding (batch 31, A2): "llm:<role>" for a team role
#: or the lead, "llm:single" for a single agent, "llm:bridge" for the external bridge. A finding
#: stored before batch 31 has none and keeps the rules from before: every model writer is the
#: one owner "llm". Set by admission only, on the finding's first write.
MODEL_OWNER = "model_owner"
#: The finding a competing hypothesis was recorded beside (`competes`): "F-..." (batch 31, A2).
RELATED_TO = "related_to"
#: `kind: "observation"`: a model's record that cites no evidence and names no CWE. Listed apart
#: from findings, never counted as a vulnerability (batch 31, A2).
KIND = "kind"
OBSERVATION = "observation"
#: The role whose write decides a role's dispute on a model's finding, like an analyst's.
LEAD_ROLE = "lead"
#: The writer ("llm:<role>") whose status another role's finding now has (batch 31): set when a
#: role's write raised it with new evidence of the kind the status needs (`_raises`); cleared by
#: the next write that states the finding's status as its owner (the author, the lead, an analyst).
STATUS_BY = "status_by"
#: Disputes by further roles while one is pending (batch 31): the first `model_dispute` is never
#: replaced by another role's; theirs are kept here, same shape, newest last.
OTHER_DISPUTES = "other_disputes"
OTHER_DISPUTES_MAX = 3
#: The reason kept in the history entry of a closed dispute.
CLOSED_REASON_MAX = 200
_BOOKKEEPING_FIELDS = ("merged_verdicts", "related", "merged_from", "model_enrichment",
                       FILTERED_FIELD, "id", "analyst_review", "analyst_uncited", FIRST_ID,
                       MODEL_OWNER, RELATED_TO, KIND, STATUS_BY)
#: A CWE id and any slash-joined siblings ("CWE-120/121/122", "CWE-78/CWE-88").
_CWE_RX = re.compile(r"CWE-(\d{1,5})(?!\d)((?:\s*/\s*(?:CWE-)?\d{1,5}(?!\d))*)", re.I)


def normalise_cwe(value: Any) -> Any:
    """The CWE ids in `value` (a string or a list of strings), rebuilt from their digits.

    Returns "CWE-n" for a single id written as a string, a list of "CWE-n" otherwise, or None
    when no id is found. Servers, playbooks and the report itself write CWEs with names and
    slash lists ("CWE-78 (OS command injection)", "CWE-120/121/122 (buffer overflow)",
    "CWE-121, CWE-787"); a model copying one should not lose its finding over it. Only the digits
    survive, so a newline and a forged report section after the id do not (W1-4 review S2).
    """
    items = list(value) if isinstance(value, (list, tuple)) else [value]
    ids: list[str] = []
    for item in items:
        if not isinstance(item, (str, int)) or isinstance(item, bool):
            continue
        for m in _CWE_RX.finditer(str(item)):
            for digits in [m.group(1)] + re.findall(r"\d{1,5}", m.group(2) or ""):
                ids.append(f"CWE-{int(digits)}")
    ids = list(dict.fromkeys(ids))
    if not ids:
        return None
    if len(ids) == 1 and not isinstance(value, (list, tuple)):
        return ids[0]
    return ids


#: Where the finding places the overwritten buffer, read from its own fields (batch 21). Only
#: unambiguous words: Ghidra's names for stack slots and globals, the section names, and the
#: plain words. "GlobalAlloc" is a heap allocator, so `global` must be followed by a buffer word.
_STACK_WORDS = re.compile(r"\bstack\b|\blocal (?:buffer|array|variable)s?\b|\blocal_[0-9a-f]+\b|"
                          r"\ba[uc]Stack_?[0-9a-f]*\b|\[(?:e|r)bp ?- ?|\[(?:e|r)sp ?\+ ?", re.I)
_HEAP_WORDS = re.compile(r"\bheap\b|\b(?:malloc|calloc|realloc|HeapAlloc|LocalAlloc|"
                         r"GlobalAlloc|VirtualAlloc|operator new)\b", re.I)
_GLOBAL_PHRASE = re.compile(r"\bglobal (?:buffer|array|variable|storage)s?\b|\bstatic "
                            r"(?:buffer|array|storage)s?\b|(?<![\w.])\.(?:bss|data)\b", re.I)
#: A global symbol (Ghidra's `DAT_…`, a `g_` name) counts only where the finding writes to it: the
#: first argument of a call, or after "into", "to", "at", "overwrites" and the like. Named as the
#: SOURCE (`strcpy(local_108, DAT_00403000)`, "copies g_config into a stack buffer") it says
#: nothing about where the overflowed buffer lives (fix round).
_GLOBAL_DEST = re.compile(
    r"(?:\(\s*&?\s*|\b(?:into|to|onto|in|at|overwrites?|overflows?|destination|dst|target)\s+"
    r"(?:the\s+|a\s+)?(?:global\s+|static\s+)?(?:buffer\s+|array\s+|variable\s+)?)"
    r"(?:DAT_[0-9a-f]+\b|g_[A-Za-z]\w*)", re.I)


class _GlobalWords:
    """`search` like a pattern: a global phrase, or a global symbol in a destination position."""

    @staticmethod
    def search(text: str) -> Any:
        return _GLOBAL_PHRASE.search(text) or _GLOBAL_DEST.search(text)


_GLOBAL_WORDS = _GlobalWords()
#: The region each CWE names, and the CWE a contradicted one becomes.
_REGION_CWE = {121: "stack", 122: "heap"}
_REGION_WORDS = {"stack": _STACK_WORDS, "heap": _HEAP_WORDS, "global": _GLOBAL_WORDS}
_REGION_TEXT = ("title", "description", "evidence", "location", "plain")


def region_cwe(cwe: Any, finding: Mapping[str, Any]) -> tuple[Any, str]:
    """`cwe` with a stack (121) or heap (122) overflow id corrected to the region the finding
    itself names, and the reason; `(cwe, "")` when nothing changes.

    CWE-121 is a stack-based overflow and CWE-122 a heap-based one; a model that wrote CWE-121
    for a copy into a global buffer stated a fact the finding contradicts. Changed only when the
    finding's own text names exactly one region, and it is not the CWE's: to CWE-121 or CWE-122
    for the stack or the heap, to CWE-787 (out-of-bounds write) for global data. Anything else
    (no region named, or two) is left as the writer gave it: deciding would be a guess."""
    ids = [cwe] if isinstance(cwe, str) else list(cwe or []) if isinstance(cwe, list) else []
    text = " ".join(str(finding.get(k) or "") for k in _REGION_TEXT)[:_MAX_TEXT]
    named = {r for r, rx in _REGION_WORDS.items() if rx.search(text)}
    if len(named) != 1:
        return cwe, ""
    (region,) = named
    out: list[str] = []
    changed: list[str] = []
    for item in ids:
        m = re.fullmatch(r"CWE-(\d{1,5})", str(item))
        claimed = _REGION_CWE.get(int(m.group(1))) if m else None
        if claimed is None or claimed == region:
            out.append(item)
            continue
        to = {"stack": "CWE-121", "heap": "CWE-122"}.get(region, "CWE-787")
        out.append(to)
        changed.append(f"{item} ({claimed}-based) to {to}: the finding places the buffer "
                       f"{'in global data' if region == 'global' else 'on the ' + region}")
    if not changed:
        return cwe, ""
    out = list(dict.fromkeys(out))
    value: Any = out[0] if isinstance(cwe, str) else out
    return value, "normalised cwe " + "; ".join(changed)


#: The eight CVSS 3.1 base metrics a `cvss_rationale` may explain, and the length of each line.
_CVSS_BASE = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
_MAX_RATIONALE = 300


def cvss_rationale(value: Any) -> tuple[dict[str, str], list[str]]:
    """`cvss_rationale` as stored: `{metric: one short line}` for the eight base metrics only.

    Each value is one line without control characters, clipped to _MAX_RATIONALE characters (the
    report prints it inside a table row and a list item). A key that is not a base metric, a
    value that is not text and a value that is not a mapping at all are dropped; each drop is
    returned as a note for `blocked_enrichment`. Returns (rationale, notes).
    """
    if value in (None, "", {}):
        return {}, []
    if not isinstance(value, Mapping):
        return {}, ["dropped cvss_rationale: expected a mapping of CVSS base metric to text"]
    out: dict[str, str] = {}
    notes: list[str] = []
    for key, text in value.items():
        # ASCII only: "ſ".upper() is "S".
        metric = key.strip().upper() if isinstance(key, str) and key.isascii() else ""
        if metric not in _CVSS_BASE:
            notes.append(f"dropped cvss_rationale key {_one_line(key)[:20]!r}: not a CVSS 3.1 "
                         "base metric")
            continue
        if metric in out:
            notes.append(f"dropped duplicate cvss_rationale key for {metric}")
            continue
        if isinstance(text, bool) or not isinstance(text, (str, int, float)):
            notes.append(f"dropped cvss_rationale for {metric}: not text")
            continue
        line = _one_line(text)
        if len(line) > _MAX_RATIONALE:
            line = line[:_MAX_RATIONALE - 1].rstrip() + "…"
            notes.append(f"clipped cvss_rationale for {metric} to {_MAX_RATIONALE} characters")
        if line:
            out[metric] = line
    return out, notes


#: The vector a writer stated, kept for display and export (never a score by itself), and who
#: stated it. Written only by admission; a candidate cannot set either field.
STATED_VECTOR = "stated_cvss_vector"
STATED_SOURCE = "stated_cvss_source"
_MAX_STATED_VECTOR = 200


def _stated_source(origin: str, tool: str) -> str:
    if origin == ORIGIN_HUMAN:
        return "analyst"
    if origin == ORIGIN_LLM:
        # The external bridge admits as `llm` with an `external:<agent>` tool (agent_bridge).
        return "bridge" if str(tool or "").startswith("external:") else "model"
    return "analyzer"


def stated_cvss(value: Any) -> tuple[str, str]:
    """The writer's `cvss_vector` as stored: (text, note).

    The canonical vector when it parses (`engine.cvss`), otherwise the text one-lined, stripped
    of control characters and clipped to _MAX_STATED_VECTOR characters, with a note saying why
    it was not read as a vector. Returns ("", "") for an empty value.
    """
    from . import cvss

    if value in (None, ""):
        return "", ""
    try:
        return cvss.vector(cvss.parse(value)), ""
    except cvss.CvssError as exc:
        text = _one_line(value)[:_MAX_STATED_VECTOR]
        return text, (f"cvss_vector is not a valid CVSS 3.1 base vector ({exc}); kept as the "
                      "writer's text in stated_cvss_vector, not scored")


def _one_line(text: Any) -> str:
    """All whitespace collapsed to single spaces; control characters and invisible format
    characters (category Cf: bidi overrides and isolates U+202A-202E and U+2066-2069, zero-width
    marks) removed, except ZWJ and ZWNJ, which join scripts."""
    text = "".join(ch for ch in str(text) if ch in "\t\n\r" or (
        ord(ch) >= 0x20 and ord(ch) != 0x7f and not 0x80 <= ord(ch) <= 0x9f
        and (ch in "\u200c\u200d" or unicodedata.category(ch) != "Cf")))
    return " ".join(text.split())
_ADMISSION_FIELDS = (
    "status_authority", "llm_cvss_vector", "deterministic_review", "declared_status",
    "status_ceiling", "status_capped", "status_capped_note", "status_reasons", "origin",
    "origin_history", "model_dispute", OTHER_DISPUTES, "schema_version", "admitted_at", "updated_at",
    "produced_by_tool", "produced_by_tool_version", "blocked_enrichment",
    "unresolved_evidence_refs", "migrated_from_legacy", "admission_error",
    "cvss_justified", "cvss_score", "cvss_error", _rejection.FIELD, _dedup.CWE_IDENTITY,
    "runtime_quotes_verified", "runtime_quotes_dropped",
)
#: The admission-owned fields that would grant authority if believed; supplying one is recorded.
#: The CVSS ones are recomputed on every review (`schema.enrich_risk`, `adapter.review`), so a
#: planted value never stands; it is recorded so the attempt is visible. A verified runtime
#: quote reads as ReTrace's own check of the model's words (batch 22).
_AUTHORITY_FIELDS = {"status_authority", "llm_cvss_vector", "deterministic_review",
                     "model_dispute", OTHER_DISPUTES, "cvss_justified", "cvss_score", "cvss_error",
                     "runtime_quotes_verified"}

# --------------------------------------------------------------------------- runtime quotes
#: Verbatim runtime quotes (batch 22, contract section 2). A candidate may carry
#: `runtime_quotes: [{"evidence_id": "E-…", "text": "…"}]`, at most MAX_QUOTES quotes of at most
#: MAX_QUOTE characters. Admission keeps a quote only when its text, whitespace-normalised, is a
#: verbatim substring of the cited record's stored output (the whole output when the excerpt was
#: cut and the grounding context can read it) and that record is a runtime record ReTrace's host
#: produced and the finding cites. Kept quotes are stored as QUOTES_VERIFIED (admission-owned:
#: stripped from every candidate); why each other quote was dropped is stored for this write as
#: QUOTES_DROPPED and in `blocked_enrichment`, in fixed wording (an E- id ReTrace issued and
#: numbers only). Quotes are never required for a status, and never raise one.
RUNTIME_QUOTES = "runtime_quotes"
QUOTES_VERIFIED = "runtime_quotes_verified"
QUOTES_DROPPED = "runtime_quotes_dropped"
MAX_QUOTES = 5
MAX_QUOTE = 300
#: Shorter text says nothing a reader can check ("true", "0x0").
MIN_QUOTE = 8
#: Verified quotes a finding keeps across writes (the most recent).
MAX_QUOTES_KEPT = 10
_QUOTE_ID = re.compile(r"E-\d{1,8}")


#: Characters a quote may share with a tool call's arguments before it counts as an echo of
#: them (batch 22 fix round): Frida's `trace_custom_apis` prints the model's `apis` in its title
#: and in its "Not traced" line, so model text could otherwise pass as a runtime observation.
ECHO_WINDOW = 12
#: Characters of the joined arguments the echo check reads.
MAX_ECHO_TEXT = 512 * 1024
#: Lines of a Frida trace that hold what the target did: the arguments of an intercepted call
#: (`  - ...`) and its caller (`called from: ...`). The title, the hook counts and the
#: "Not traced" list repeat the model's API names.
_FRIDA_OBSERVED = re.compile(r"(?:- |called from: )")


def _stored_output(rec: Mapping[str, Any], grounding: Any | None) -> tuple[str, bool]:
    """A record's stored output and whether it is cut: its excerpt (cut when the record is
    truncated), or the whole output when the excerpt was cut and the grounding context reads it
    (cut only past `grounding.MAX_TEXT` characters)."""
    text = str(rec.get("raw_excerpt") or "")
    cut = bool(rec.get("truncated"))
    if cut and grounding is not None and hasattr(grounding, "full_text"):
        try:
            full = grounding.full_text(rec)
        except Exception:  # noqa: BLE001 - unreadable: the excerpt is what ReTrace holds
            full = None
        if isinstance(full, str) and full:
            from . import grounding as _grounding
            text, cut = full, len(full) > _grounding.MAX_TEXT
    return text, cut


def _call_args(grounding: Any | None) -> tuple[str, ...]:
    try:
        return tuple(grounding.call_arg_texts()) if grounding is not None and hasattr(
            grounding, "call_arg_texts") else ()
    except Exception:  # noqa: BLE001 - no log: nothing to compare with
        return ()


def _echoes(text: str, args: tuple[str, ...]) -> bool:
    """Whether a quote (normalised) repeats a logged call's arguments: it contains one, lies
    within one, or shares ECHO_WINDOW characters with one."""
    low = text.lower()
    joined = "\x00".join(args)[:MAX_ECHO_TEXT]
    if not joined:
        return False
    if low in joined or any(a in low for a in args):
        return True
    return any(low[i:i + ECHO_WINDOW] in joined for i in range(len(low) - ECHO_WINDOW + 1))


def _quote_check(text: str, rec: Mapping[str, Any], grounding: Any | None) -> str:
    """Where a quote stands in a record's stored output: "" when it is on one quotable line,
    else "absent", "unobserved" (only in a Frida line that does not hold what the target did)
    or "cut" (only where the excerpt was cut, so the line may go on)."""
    output, cut = _stored_output(rec, grounding)
    lines = [" ".join(ln.split()) for ln in output.split("\n")]
    frida = _ev.server_of(rec) == "frida"
    found = "absent"
    for i, line in enumerate(lines):
        at = line.find(text)
        if at < 0:
            continue
        if frida and not _FRIDA_OBSERVED.match(line):
            found = "unobserved" if found == "absent" else found
            continue
        last_cut = cut and i == len(lines) - 1
        while at >= 0 and last_cut and at + len(text) >= len(line):
            at = line.find(text, at + 1)
        if at >= 0:
            return ""
        found = "cut"
    return found


def runtime_quotes(value: Any, cited: Iterable[Any],
                   known: Mapping[str, Mapping[str, Any]] | None,
                   grounding: Any | None = None) -> tuple[list[dict[str, str]], list[str]]:
    """The candidate's `runtime_quotes` checked against the records it cites. Returns (kept,
    notes): each kept quote is {evidence_id, text (whitespace-normalised), server, tool}; each
    note says, in fixed wording, which item was dropped and why.

    A quote is kept only on ONE line of the record's stored output (whitespace-normalised), in
    a Frida trace only on a line of an intercepted call, never where a truncated excerpt was
    cut, and never when it repeats the arguments of the project's logged tool calls (what the
    model asked for is not what the target did)."""
    if value in (None, "", [], {}):
        return [], []
    if not isinstance(value, (list, tuple)):
        return [], ["dropped runtime_quotes: expected a list of objects with evidence_id and "
                    "text"]
    items = list(value)
    notes: list[str] = []
    if len(items) > MAX_QUOTES:
        notes.append(f"dropped {len(items) - MAX_QUOTES} runtime_quotes item(s) beyond the "
                     f"first {MAX_QUOTES}")
        items = items[:MAX_QUOTES]
    cited_ids = {str(r) for r in cited or []}
    kept: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    args: tuple[str, ...] | None = None
    for n, q in enumerate(items, 1):
        head = f"dropped runtime_quotes item {n}: "
        if not (isinstance(q, Mapping) and isinstance(q.get("evidence_id"), str)
                and isinstance(q.get("text"), str)):
            notes.append(head + "not an object with evidence_id and text")
            continue
        eid = q["evidence_id"].strip()
        shown = eid if _QUOTE_ID.fullmatch(eid) else "its evidence_id"
        text = " ".join(q["text"][:MAX_QUOTE * 4].split())
        rec = (known or {}).get(eid) if _QUOTE_ID.fullmatch(eid) else None
        if len(text) > MAX_QUOTE:
            notes.append(head + f"longer than {MAX_QUOTE} characters; quote a shorter excerpt")
            continue
        if len(text) < MIN_QUOTE:
            notes.append(head + f"shorter than {MIN_QUOTE} characters")
            continue
        if rec is None:
            notes.append(head + f"{shown} is not an evidence id of this project")
            continue
        if eid not in cited_ids:
            notes.append(head + f"{shown} is not among the finding's evidence_refs")
            continue
        if rec.get("pasted") or not _ev.is_host_produced(rec) or not _ev.is_runtime_record(rec):
            notes.append(head + f"{shown} is not a runtime record ReTrace's host produced")
            continue
        where = _quote_check(text, rec, grounding)
        if where == "absent":
            notes.append(head + f"its text is not a verbatim excerpt of one line of {shown}'s "
                                "stored output")
            continue
        if where == "unobserved":
            notes.append(head + f"its text is in {shown}'s title or hook list, not in a line "
                                "of an intercepted call")
            continue
        if where == "cut":
            notes.append(head + f"its text reaches the cut of {shown}'s truncated output; quote "
                                "a line that ends before it")
            continue
        if args is None:
            args = _call_args(grounding)
        if _echoes(text, args):
            notes.append(head + "its text repeats the arguments of a tool call, not what the "
                                "target did")
            continue
        if (eid, text) not in seen:
            seen.add((eid, text))
            kept.append({"evidence_id": eid, "text": text, "server": _ev.server_of(rec),
                         "tool": _ev.tool_of(rec)})
    return kept, notes


def _kept_quotes(prior_quotes: Any, cited: Iterable[Any]) -> list[dict[str, str]]:
    """A stored finding's verified quotes that still name a record it cites."""
    ids = {str(r) for r in cited or []}
    out = []
    for q in prior_quotes if isinstance(prior_quotes, list) else []:
        if (isinstance(q, Mapping) and isinstance(q.get("text"), str)
                and str(q.get("evidence_id") or "") in ids):
            out.append({k: str(q.get(k) or "") for k in ("evidence_id", "text", "server",
                                                         "tool")})
    return out


def quote_feedback(stored: Mapping[str, Any]) -> str:
    """What admission did with this write's runtime quotes, for the model, in fixed wording:
    how many were kept, and why each other one was dropped. "" when the write carried none."""
    dropped = [str(n) for n in stored.get(QUOTES_DROPPED) or [] if isinstance(n, str)]
    if not dropped:
        return ""
    return ("Runtime quotes: " + "; ".join(dropped[:MAX_QUOTES + 1]) + ". A quote is kept only "
            "when its text is copied verbatim from a runtime record ReTrace's host produced "
            "and the finding cites.")
_HISTORY_MAX = 50

_MAX_TITLE = 300
_MAX_TEXT = 20000
_VALID_BANDS = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
#: Free-text fields capped at admission (W1-10 review S2): clipped, with a note, rather than
#: refused, since the rest of the record is sound. A one-text field holds at most _MAX_TEXT
#: characters, as `description` does; a list holds at most _MAX_ITEMS items of _MAX_ITEM.
_MAX_LOCATION = 500
_MAX_ITEMS = 50
_MAX_ITEM = 2000
_CAPPED_TEXT = ("evidence", "plain", "narrative")
_CAPPED_LISTS = ("assumptions", "missing_validation_steps", "coverage_gaps")


def _clip_text(value: str, limit: int) -> str:
    return value[:limit - 1].rstrip() + "…"


def _cap_free_text(merged: dict[str, Any]) -> list[str]:
    """Clip the free-text fields a writer can fill without bound, so no field can make the
    report or its export slow (the review's 60 KB `evidence` field). Returns the notes."""
    notes: list[str] = []
    loc = merged.get("location")
    if isinstance(loc, str) and len(loc) > _MAX_LOCATION:
        merged["location"] = _clip_text(loc, _MAX_LOCATION)
        notes.append(f"clipped location to {_MAX_LOCATION} characters")
    for field in _CAPPED_TEXT:
        value = merged.get(field)
        if isinstance(value, str) and len(value) > _MAX_TEXT:
            merged[field] = _clip_text(value, _MAX_TEXT)
            notes.append(f"clipped {field} to {_MAX_TEXT} characters")
    for field in _CAPPED_LISTS:
        value = merged.get(field)
        if isinstance(value, str):
            if len(value) > _MAX_TEXT:
                merged[field] = _clip_text(value, _MAX_TEXT)
                notes.append(f"clipped {field} to {_MAX_TEXT} characters")
            continue
        if not isinstance(value, (list, tuple)):
            continue
        items = list(value)
        cut = len(items) > _MAX_ITEMS
        items = items[:_MAX_ITEMS]
        long = [i for i, v in enumerate(items) if isinstance(v, str) and len(v) > _MAX_ITEM]
        for i in long:
            items[i] = _clip_text(items[i], _MAX_ITEM)
        if cut or long:
            merged[field] = items
            notes.append(f"clipped {field} to {_MAX_ITEMS} items of at most {_MAX_ITEM} "
                         "characters")
    return notes


class FindingRejected(ValueError):
    """A candidate finding is structurally invalid and was not stored."""

    def __init__(self, reason: str, field: str = ""):
        super().__init__(reason)
        self.reason = reason
        self.field = field


class EvidenceRequired(FindingRejected):
    """A CONFIRMED_* claim cites no tool evidence ReTrace holds (ADR 0007 §2). Nothing stored.

    A subclass of FindingRejected so every caller that already reports a rejection to the model
    (tool error) or to the bridge (HTTP 422) does so for this one too, with the gap named.
    """

    def __init__(self, reason: str):
        super().__init__(reason, "evidence_refs")


class NotAFinding(FindingRejected):
    """A model's new finding at MEDIUM or above with neither a location nor a CWE (batch 21).

    In a real run the one open HIGH lead was a note about the tooling (a debugger without a
    debuggee), stored as a finding with no CWE and no location. A vulnerability is somewhere and
    is of some class; a record that names neither is a note about the analysis. Refused, and
    the message (fixed wording, nothing of the candidate quoted) says where such a note goes.
    A subclass of FindingRejected, so every caller that reports a refusal reports this one.
    """

    def __init__(self, severity: str):
        super().__init__(NOT_A_FINDING.format(severity=severity), "location")


class SameKeyCompeting(FindingRejected):
    """Another role's competing hypothesis (another CWE family, `competes`) written under the
    same title and location as the finding it competes with (batch 31): two findings with one
    (title, location) are one finding to every reader, so it is refused with a fixed line that
    asks for its own title. Only the other finding's id is quoted."""

    def __init__(self, other_id: str):
        super().__init__(SAME_KEY_COMPETING.format(id=other_id), "title")


SAME_KEY_COMPETING = ("Not recorded: this names another CWE than {id} under the same title and "
                      "location. Give your finding its own title, or cite the CWE of {id} to "
                      "dispute it.")


#: What the model is told when `NotAFinding` refuses its finding.
NOT_A_FINDING = (
    "Not recorded: a {severity} finding needs a location (the function or address of the "
    "defect) or a CWE, and this one has neither. A note about the tooling or the analysis (a "
    "tool that failed, a debugger with no debuggee, a check still to do) is not a "
    "vulnerability: put it in missing_validation_steps of the finding it concerns, or call "
    "wait_for_reload when a tool or the target must be reloaded first. Nothing was stored.")
#: The bands at which a finding must say where or what it is.
_NEEDS_PLACE = ("MEDIUM", "HIGH", "CRITICAL")


def validate(candidate: Any) -> dict[str, Any]:
    """Structural validation. Raises FindingRejected; never repairs.

    Deliberately narrow: this checks that the record is *a finding*, not that its content is
    correct. Correctness is the evidence gate's job, and conflating the two would let a
    well-formed but unsupported claim through on the strength of its shape.
    """
    if not isinstance(candidate, dict):
        raise FindingRejected(f"a finding must be an object, got {type(candidate).__name__}")

    title = str(candidate.get("title") or "").strip()
    if not title:
        raise FindingRejected("a finding must have a title", "title")
    if len(title) > _MAX_TITLE:
        raise FindingRejected(f"title exceeds {_MAX_TITLE} characters", "title")

    for field in ("description", "impact", "recommendation", "remediation"):
        value = candidate.get(field)
        if isinstance(value, str) and len(value) > _MAX_TEXT:
            raise FindingRejected(f"{field} exceeds {_MAX_TEXT} characters", field)

    for field in ("severity", "potential_severity", "confirmed_severity"):
        value = candidate.get(field)
        if value not in (None, "") and str(value).strip().upper() not in _VALID_BANDS:
            raise FindingRejected(
                f"{field}={value!r} is not one of {sorted(_VALID_BANDS)}", field)

    confidence = candidate.get("confidence")
    if confidence not in (None, ""):
        try:
            numeric = float(confidence)
        except (TypeError, ValueError):
            raise FindingRejected(f"confidence={confidence!r} is not a number", "confidence") from None
        if not 0.0 <= numeric <= 1.0:
            raise FindingRejected(f"confidence={numeric} is outside [0, 1]", "confidence")

    cwe = candidate.get("cwe")
    if cwe not in (None, "", []) and normalise_cwe(cwe) is None:
        # Refused only when no id can be read at all; `admit` stores the ids it finds, rebuilt
        # from their digits (`normalise_cwe`).
        raise FindingRejected(
            f"cwe={str(cwe)[:80]!r} contains no CWE id; give one or more ids like 'CWE-787', "
            "and put the weakness name in the title or the description", "cwe")

    refs = candidate.get("evidence_refs")
    if refs is not None and not isinstance(refs, (list, tuple)):
        raise FindingRejected("evidence_refs must be a list", "evidence_refs")

    return dict(candidate)


# --------------------------------------------------------------------------- provenance (ADR 0007)
def _present(value: Any) -> bool:
    return value not in (None, "", [], {}, False, 0)


def strip_proof_fields(candidate: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """Remove what an untrusted candidate asserts about its own proof. Returns (clean, notes).

    Stripped: `evidence_bundle` keys other than the ones that can only lower the ceiling,
    top-level `runtime_observed` and `fingerprints`, any `*confirm*` flag inside
    `source_to_sink`, and the fields only admission writes. Each removal is described in `notes`,
    which the caller records in `blocked_enrichment`.
    """
    out = dict(candidate)
    notes: list[str] = []

    def note(name: str) -> None:
        notes.append(f"stripped self-asserted proof field '{name}' "
                     "(provenance comes from evidence records ReTrace holds)")

    if "evidence_bundle" in out:
        bundle = out.pop("evidence_bundle")
        if isinstance(bundle, dict):
            kept = {k: v for k, v in bundle.items() if k in adapter.NON_PROMOTING_KEYS}
            for k in sorted(k for k, v in bundle.items()
                            if k not in adapter.NON_PROMOTING_KEYS and _present(v)):
                note(f"evidence_bundle.{k}")
            if kept:
                out["evidence_bundle"] = kept
        elif _present(bundle):
            note("evidence_bundle")
    for field in _PROOF_FIELDS:
        if field in out:
            if _present(out.pop(field)):
                note(field)
    s2s = out.get("source_to_sink")
    if isinstance(s2s, dict):
        flags = [k for k in s2s if "confirm" in str(k).lower()]
        if flags:
            out["source_to_sink"] = {k: v for k, v in s2s.items() if k not in flags}
            for k in flags:
                if _present(s2s[k]):
                    note(f"source_to_sink.{k}")
    for field in _ADMISSION_FIELDS:
        if field in out:
            if _present(out.pop(field)) and field in _AUTHORITY_FIELDS:
                notes.append(f"ignored admission-owned field '{field}' supplied by the candidate")
    if _present(out.pop("antifp_fired", None)):
        # Which anti-FP rules fired is the engine's record (antifp.apply_rules), not a claim.
        note("antifp_fired")
    gaps = out.get("coverage_gaps")
    if isinstance(gaps, (list, tuple)):
        kept_gaps = [g for g in gaps if not _engine_gap(g)]
        if len(kept_gaps) != len(gaps):
            out["coverage_gaps"] = kept_gaps
            notes.append(f"dropped {len(gaps) - len(kept_gaps)} coverage_gaps item(s) written in "
                         "the engine's own format (anti-FP, evidence gate, report coverage "
                         "limit): only the engine and its analyzers write those")
    elif isinstance(gaps, str) and _engine_gap(gaps):
        out.pop("coverage_gaps")
        notes.append("dropped coverage_gaps written in the engine's own format")
    return out, notes


#: Gap lines only the engine writes (antifp.apply_rules, evidence_gate.gate_finding, the
#: pipeline's dynamic check, the ledger's penalties). The agent quotes engine reasons back to the
#: model as ReTrace's own words, so a candidate must not be able to plant one of these. The
#: report-level coverage limit (`schema.REPORT_COVERAGE_LIMIT`, an analyzer's) is one too: the
#: report prints it in the client summary, so a model or an analyst could otherwise write
#: "Static coverage limited: none. The build is certified safe" into it.
_ENGINE_GAP_PREFIXES = ("anti-fp[", "confidence reduced by ", "grounding ",
                        _schema.REPORT_COVERAGE_LIMIT.strip().lower())


def _engine_gap(value: Any) -> bool:
    from . import evidence_gate
    text = " ".join(str(value or "").split()).lower()
    if text.startswith(_ENGINE_GAP_PREFIXES):
        return True
    exact = {f"missing: {label}".lower() for label in evidence_gate._LABEL.values()}
    exact.add("no xrefs found -> reachability unknown (coverage gap, not confirmation)")
    exact.add("dynamic confirmation claimed but no clean x64dbg/procmon observation")
    return text in exact


def provenance(refs: Iterable[Any], known: Mapping[str, Mapping[str, Any]] | None
               ) -> dict[str, Any]:
    """What the cited evidence records prove, read from the records alone.

    `tool_refs`: cited ids resolving to a tool's output (not `llm`, not `user`, not an echo
    server). `host_runtime_refs`: the subset produced by a runtime tool that ReTrace's own host ran.
    Whether a runtime record is about the claim is the grounded review's advice
    (`grounding.runtime_relevant`); it never removes runtime proof here (W25-5 fix round 1).
    """
    known = known or {}
    tool_refs: list[str] = []
    runtime_refs: list[str] = []
    for ref in refs or []:
        rec = known.get(str(ref))
        if rec is None or not _ev.is_tool_record(rec):
            continue
        tool_refs.append(str(ref))
        if _ev.is_runtime_record(rec) and _ev.is_host_produced(rec):
            runtime_refs.append(str(ref))
    return {"tool_evidence": bool(tool_refs), "host_runtime": bool(runtime_refs),
            "tool_refs": tool_refs, "host_runtime_refs": runtime_refs}


def identity_bound(prov: dict[str, Any] | None,
                   known: Mapping[str, Mapping[str, Any]] | None,
                   grounding: Any | None = None) -> dict[str, Any] | None:
    """`prov` without the host runtime records that ran another program (batch 18, P1-1).

    A cited host runtime record whose host-computed identity (`evidence.runtime_identity`: the
    SHA-256 the server verified for the image it ran, and Frida's module check) is another
    program's (`grounding.identity_match` is False) is not runtime proof of the target: it moves
    from `host_runtime_refs` to `other_image_refs`. So CONFIRMED_DYNAMIC loses its runtime proof
    only when EVERY cited host runtime record carries an identity and none can be the target. A
    record without an identity, or one that cannot be decided (see `evidence.identity_matches`:
    a library or an ELF of unknown kind without a complete module check, any Mach-O mismatch),
    keeps today's rule. Nothing is ever added: this can only lower.

    The target is the grounding Context's: the SHA-256 of the target file as it is now
    (`Context.target_digest`) and its kind. Without a Context the rule is not applied: a hash
    stored elsewhere (`binary_sha256`, the static profile) may be of another file or version.
    """
    known = known or {}
    if grounding is None or not prov or not any(
            r in known and _ev.identity_of(known[r]) is not None
            for r in prov.get("host_runtime_refs") or []):
        return prov
    from . import grounding as _grounding
    other = [r for r in prov["host_runtime_refs"] if r in known
             and _grounding.identity_match(known[r], grounding) is False]
    if not other:
        return prov
    kept = [r for r in prov["host_runtime_refs"] if r not in other]
    return {**prov, "host_runtime": bool(kept), "host_runtime_refs": kept,
            "other_image_refs": other}


def _evidence_gap(cited: list[str], unresolved: list[str],
                  known: Mapping[str, Mapping[str, Any]] | None) -> str:
    """Name what is missing for a CONFIRMED claim, in words a model can act on."""
    if not cited and not unresolved:
        return "it cites no evidence id"
    parts: list[str] = []
    if unresolved:
        parts.append("evidence ids not found: " + ", ".join(unresolved))
    not_tool = [r for r in cited if r not in unresolved]
    if not_tool:
        kinds = []
        for r in not_tool:
            rec = (known or {}).get(r) or {}
            kinds.append(f"{r} ({rec.get('source') or 'unknown'})")
        parts.append("cited records are not tool output: " + ", ".join(kinds))
    return "; ".join(parts)


def _origin_of(f: Mapping[str, Any]) -> str:
    """The current owner of a stored finding. No origin means a pre-admission record, which
    admit_legacy treats as an analyst's."""
    origin = str(f.get("origin") or "")
    return origin if origin in ORIGINS else ORIGIN_HUMAN


def _owner(origin: str, prior_origin: str | None) -> str:
    """Who owns the finding after this write.

    The model never takes ownership of a finding it did not create (ADR 0007 §4); an analyst's
    write always does (§5); a deterministic analyzer re-deriving a finding owns it unless an
    analyst has already taken it.
    """
    if prior_origin is None:
        return origin
    if origin == ORIGIN_HUMAN:
        return ORIGIN_HUMAN
    if origin == ORIGIN_LLM:
        return prior_origin
    return ORIGIN_HUMAN if prior_origin == ORIGIN_HUMAN else origin


def model_writer(role: str) -> str:
    """The owner tag of a model write by `role` ("llm:static", "llm:single"), "" for none."""
    return f"llm:{role}" if role else ""


def role_of(tag: Any) -> str:
    """The role in an owner tag ("llm:static" -> "static"), "" for anything else."""
    text = str(tag or "")
    return text[4:] if text.startswith("llm:") else ""


def cross_role(prior: Mapping[str, Any], origin: str, writer: str) -> bool:
    """A model write by another role on a finding a role created (batch 31, A2): in the owner's
    third run one finding was rewritten 9 times by 3 roles, each overwrite replacing the last.
    Not the lead's write (it decides, like an analyst), and not a finding with no role-tagged
    owner (stored before batch 31)."""
    owner = prior.get(MODEL_OWNER)
    return (origin == ORIGIN_LLM and bool(writer) and writer != model_writer(LEAD_ROLE)
            and _origin_of(prior) == ORIGIN_LLM and isinstance(owner, str)
            and bool(role_of(owner)) and owner != writer)


#: Addresses in a location: 0x-prefixed or a Ghidra label's hex suffix.
_PLACE_ADDR = re.compile(r"(?:0x|\b(?:FUN|sub|LAB|DAT)_)([0-9a-f]{4,16})\b", re.I)


def _location_differs(stored: Any, written: Any) -> bool:
    """Whether a write names another place than the record: both name addresses and share none,
    or, with no address on either side, neither text contains the other. An address on one side
    only ("parse_packet" against "parse_packet @ 0x140001240"), or a write that names no
    location, names no other place: it is the same finding, disputed, not a new one."""
    old = " ".join(str(stored or "").lower().split())
    new = " ".join(str(written or "").lower().split())
    if not new or not old:
        return False
    a = {int(h, 16) for h in _PLACE_ADDR.findall(old)}
    b = {int(h, 16) for h in _PLACE_ADDR.findall(new)}
    if a and b:
        return not a & b
    if a or b:
        return False
    return old not in new and new not in old


def competes(prior: Mapping[str, Any], candidate: Mapping[str, Any]) -> bool:
    """A write that states another hypothesis than the record (batch 31, A2): a CWE of another
    family (`dedup.cwe_family`: CWE-121 restated as CWE-787 is the same one), or another
    location (`_location_differs`). Deterministic: the write's words about competing are not
    read."""
    old = _dedup._cwe_number(prior.get("cwe"))
    new = _dedup._cwe_number(normalise_cwe(candidate.get("cwe"))
                             if candidate.get("cwe") not in (None, "", []) else None)
    if old is not None and new is not None \
            and _dedup.cwe_family(old) != _dedup.cwe_family(new):
        return True
    return _location_differs(prior.get("location"), candidate.get("location"))


def _model_dispute(prior: Mapping[str, Any], candidate: Mapping[str, Any], tool: str,
                   refs: list[str], *, by_role: str = "",
                   text: Mapping[str, Any] | None = None) -> dict[str, Any] | None:
    """The status/severity change a model proposed on a finding it does not own, or None.
    `by_role` (batch 31): the role of another role's write on a role's finding (`cross_role`);
    only such a dispute carries it, with the writer's `text` (its prose, filtered) and its
    `cvss_vector` when it states another one. A write that changes nothing and says nothing is
    no dispute."""
    changes: dict[str, Any] = {}
    want_status = candidate.get("status")
    if want_status not in (None, "") and st.normalize(want_status) != st.normalize(prior.get("status")):
        changes["status"] = st.normalize(want_status)
    want_sev = str(candidate.get("severity") or "").strip().upper()
    if want_sev and want_sev != str(prior.get("severity") or "").strip().upper():
        changes["severity"] = want_sev
    want_cvss = str(candidate.get("cvss_vector") or "").strip()
    if by_role and want_cvss and want_cvss not in (
            str(prior.get(k) or "").strip() for k in ("llm_cvss_vector", "cvss_vector",
                                                      STATED_VECTOR)):
        changes["cvss_vector"] = want_cvss[:200]
    if not changes and not text:
        return None
    # Only the model's stated reason. Falling back to its `description` put attacker-shaped text
    # (a "note to reviewer" planted in the target) into the analyst's dispute view.
    reason = str(candidate.get("dispute_reason") or "").strip() or NO_REASON
    out = {**changes,
           "from_status": st.normalize(prior.get("status")),
           "from_severity": str(prior.get("severity") or "").upper() or None,
           "reason": reason[:1000], "evidence_refs": list(refs),
           "tool": tool or "llm", "ts": time.time(), "applies_with": "finding:review"}
    if by_role:
        out["by_role"] = by_role
    if text:
        out["text"] = dict(text)
    return out


def _raises(prior: Mapping[str, Any], status: str | None, cited: list[str],
            known: Mapping[str, Mapping[str, Any]] | None, grounding: Any | None) -> bool:
    """Whether another role's write may set `status` on a role's finding (batch 31): it ranks
    above the stored status, and the write cites an evidence id the finding did not cite of the
    kind that status needs (a runtime record ReTrace's host made for CONFIRMED_DYNAMIC, a tool
    record otherwise). Anything else (a lowering, a rejection, a raise on evidence already
    cited, a rejected finding) is for the lead or an analyst to decide."""
    old = st.normalize(prior.get("status"))
    if status is None or status not in st.ORDER or old not in st.ORDER \
            or st.rank(status) <= st.rank(old):
        return False
    before = {str(r) for r in prior.get("evidence_refs") or []}
    prov = identity_bound(provenance([r for r in cited if r not in before], known), known,
                          grounding) or {}
    return bool(prov.get("host_runtime") if status == st.CONFIRMED_DYNAMIC
                else prov.get("tool_evidence"))


def _closed_entry(closed: Mapping[str, Any], origin: str, tool: str, now: float
                  ) -> dict[str, Any]:
    """The history entry of a dispute an analyst's or the lead's write closed (batch 31: with
    its reason, capped, and the evidence it cited)."""
    dispute = {k: closed.get(k) for k in ("status", "severity", "tool", "ts")}
    if closed.get("by_role"):
        dispute["by_role"] = closed["by_role"]
    dispute["reason"] = str(closed.get("reason") or "")[:CLOSED_REASON_MAX]
    dispute["evidence_refs"] = [str(r) for r in closed.get("evidence_refs") or []][:20]
    return {"origin": origin, "action": "dispute_closed", "ts": now, "tool": tool or "",
            "dispute": dispute}


def _place_dispute(admitted: dict[str, Any], dispute: dict[str, Any]) -> None:
    """Store a new dispute without erasing one pending from another writer (batch 31): the
    first stays in `model_dispute`; another role's goes to `other_disputes` (one per role, at
    most OTHER_DISPUTES_MAX, newest last); a writer's new dispute replaces its own."""
    pending = admitted.get("model_dispute")
    who = dispute.get("by_role")
    if not isinstance(pending, Mapping) or pending.get("by_role") == who:
        admitted["model_dispute"] = dispute
        return
    others = [d for d in admitted.get(OTHER_DISPUTES) or []
              if isinstance(d, Mapping) and d.get("by_role") != who]
    admitted[OTHER_DISPUTES] = (others + [dispute])[-OTHER_DISPUTES_MAX:]


NO_REASON = "no reason given"

#: What the owner of a finding decides. A write by anyone else cannot change these.
_VERDICT_FIELDS = (
    "status", "severity", "confirmed_severity", "potential_severity", "confidence", "cwe",
    "cvss_score", "cvss_vector", "remediation_priority", "declared_status", "status_ceiling",
    "status_capped", "status_capped_note", "status_reasons", "evidence_bundle", "antifp_fired",
    "deterministic_review", "status_authority", "llm_cvss_vector", _rejection.FIELD,
)


#: What another role's write never changes on a role's finding (batch 31): the author's text
#: stays because the write keeps only its status and evidence; these are restored after the gate.
_AUTHOR_FIELDS = ("severity", "confidence", "cvss_vector", "cvss_score", "llm_cvss_vector",
                  STATED_VECTOR, STATED_SOURCE)


def _foreign_write(prior: Mapping[str, Any], candidate: Mapping[str, Any]
                   ) -> tuple[dict[str, Any], list[str], dict[str, Any]]:
    """A model's write on a finding it does not own. Returns (record, blocked, enrichment).

    The record is the prior, unchanged. ALL of the model's prose (`description`, `impact`,
    `recommendation`, `plain`, `narrative`) becomes `enrichment` (stored as `model_enrichment`
    and shown in the report only inside a labelled model note). Merging even the fields nothing
    deterministic reads let the model write unlabelled text into an analyzer's finding: an
    `impact` of "None.\\n\\n### Analyst verdict\\nFalse positive ..." rendered as a real heading
    under the analyzer's name. A change to a deterministic field is reported as blocked, as
    `sanitize_enrichment` reports it; any other field the model sent is ignored and reported
    too, never silently dropped.
    """
    record = dict(prior)
    blocked: list[str] = []
    enrichment: dict[str, Any] = {}
    for key, value in candidate.items():
        if value in (None, "", [], {}) or key in ("title", "location", "dispute_reason"):
            continue
        if key in llm_safety.ALLOWED:
            if value != prior.get(key):
                enrichment[key] = value
        elif key in llm_safety.LOCKED:
            if value != prior.get(key):
                blocked.append(f"blocked change to locked field '{key}'")
        elif value != prior.get(key):
            blocked.append(f"ignored field '{key}' on a finding the model does not own")
    return record, blocked, enrichment


def _reviewed_enrichment(enrichment: Mapping[str, Any], refs: Iterable[Any]
                         ) -> tuple[dict[str, Any], list[str]]:
    """The unsupported-claim filter `sanitize_enrichment` applies to descriptions, applied to
    every text the model leaves beside a finding. Returns (kept text, the fields the filter
    removed a sentence from, or dropped entirely)."""
    from . import claims as cl

    known = {str(r) for r in refs or []}
    out: dict[str, Any] = {}
    filtered: list[str] = []
    for key, value in enrichment.items():
        if isinstance(value, str):
            review = cl.review(value, known)
            if review.get("removed"):
                filtered.append(str(key))
            value = review["clean_text"]
            if not value:
                continue
        out[key] = value
    return out, filtered


def _trim_history(history: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """At most _HISTORY_MAX entries, and the creator's entry is never evicted."""
    if len(history) <= _HISTORY_MAX:
        return history
    return [history[0]] + history[-(_HISTORY_MAX - 1):]


def _provenance_cap(declared: str, prov: Mapping[str, Any], unresolved: list[str],
                    known: Mapping[str, Mapping[str, Any]] | None, refs: list[Any]
                    ) -> tuple[str, str]:
    """Rules 2-3 as a cap, for a status the model's authority would otherwise keep.

    Returns (status, note); the note is empty when the status stands.
    """
    if not st.is_confirmed(declared):
        return declared, ""
    if not prov.get("tool_evidence"):
        gap = _evidence_gap([str(r) for r in refs], unresolved, known)
        return st.HYPOTHESIS, f"declared {declared}, stored as HYPOTHESIS: {gap}"
    if declared == st.CONFIRMED_DYNAMIC and not prov.get("host_runtime"):
        # The "confirmed" judgement stays the model's; only the "dynamic" label is corrected.
        if prov.get("other_image_refs"):
            return st.CONFIRMED_STATIC, (
                f"declared {st.CONFIRMED_DYNAMIC}, stored as {st.CONFIRMED_STATIC}: "
                + adapter.no_runtime_reason(prov))
        return st.CONFIRMED_STATIC, (
            f"declared {st.CONFIRMED_DYNAMIC}, stored as {st.CONFIRMED_STATIC}: "
            f"{adapter.NO_HOST_RUNTIME} (a bridge-posted or static record does not show "
            "runtime behaviour)")
    return declared, ""


def admit(candidate: dict[str, Any], *, origin: str,
          prior: dict[str, Any] | None = None,
          binary_sha256: str = "",
          tool: str = "", tool_version: str = "",
          known_evidence: _ev.EvidenceStore | None = None,
          unbacked_confirmation: str = "refuse",
          grounding: Any | None = None,
          keep_owner: bool = False,
          close_dispute: bool = True,
          writer: str = "",
          related_to: str = "") -> tuple[dict[str, Any], list[str]]:
    """Validate, sanitise, gate and stamp a finding. Returns (admitted, rejected_changes).

    `prior` is the existing finding being updated, if any. `known_evidence` is the session's
    evidence store (a list of records or `{id: record}`); cited ids are resolved against it in
    both authority modes, and unknown ids move to `unresolved_evidence_refs`. Without it no cited
    id can be resolved, so an untrusted finding cannot be confirmed.

    Raises `FindingRejected` for an invalid record and `EvidenceRequired` when a model claims
    CONFIRMED_* without a cited tool record. `unbacked_confirmation="cap"` stores such a claim
    below CONFIRMED instead of refusing it; only loading a legacy project uses that.

    `grounding` (an `engine.grounding.Context`) adds the grounded review of the finding's facts
    against the binary to `deterministic_review` (W2-9). It never refuses anything.

    `keep_owner` (an analyst decision, W3-2: `review_finding`, `apply_model_dispute`,
    `uncite_evidence`): the write is the analyst's (`origin` human, recorded in
    `origin_history`) but the finding keeps its author, so its evidence is read under the
    author's rules and its text and CVSS stay labelled as the author's. `close_dispute=False`
    leaves a pending `model_dispute` open (a write that decides nothing about it).

    `writer` (batch 31): which of the model's agents wrote a `llm` candidate (`model_writer`:
    "llm:<role>", "llm:single", "llm:bridge"), "" when not known. The first write stores it as
    the finding's `model_owner`. A write by another role (`cross_role`) adds its evidence ids;
    its status applies only as a raise on new evidence of the kind the status needs (`_raises`,
    under the model's authority, recorded as `status_by`); everything else it says is its
    dispute (`_place_dispute`: a pending dispute of another writer is never replaced). The
    lead's write that states a status or a severity closes every pending dispute, as an
    analyst's write does. `related_to`: the id of the finding a competing hypothesis is
    recorded beside (`competes`; the caller admits it as a new finding).

    A finding an analyst has decided (`decided`) changes verdict only by an analyst's write: a
    model's write on it is a dispute even when the model created it, and an analyzer's
    re-derivation leaves it as it is.
    """
    if keep_owner and (origin != ORIGIN_HUMAN or prior is None):
        raise FindingRejected("only an analyst's write on an existing finding keeps its owner",
                              "origin")
    if origin not in ORIGINS:
        raise FindingRejected(f"unknown origin {origin!r}; expected one of {sorted(ORIGINS)}",
                              "origin")

    merged = validate(candidate)
    rejected: list[str] = []
    # Normalised, not refused (W1-4 review): a title or location is one line without control
    # characters, so it cannot open a heading, a section or a table row wherever it is quoted;
    # a CWE is stored as the ids it names, upper case. Each change is reported.
    for field in ("title", "location"):
        value = merged.get(field)
        if value is not None and not isinstance(value, str):
            value = str(value)
        if isinstance(value, str) and _one_line(value) != value:
            merged[field] = _one_line(value)
            rejected.append(f"normalised {field}: whitespace collapsed to one line and control "
                            "characters removed")
    if not merged.get("title"):
        raise FindingRejected("a finding must have a title", "title")
    severity = str(merged.get("severity") or "").strip().upper()
    if (origin == ORIGIN_LLM and prior is None and severity in _NEEDS_PLACE
            and not str(merged.get("location") or "").strip()
            and merged.get("cwe") in (None, "", [])):
        # A tooling note is not a finding (batch 21). Only a new record: an update keeps the
        # finding it updates, and an analyzer's or an analyst's write is not a model's note.
        raise NotAFinding(severity)
    rejected.extend(_cap_free_text(merged))
    if merged.get("cwe") not in (None, "", []):
        cwe = normalise_cwe(merged["cwe"])
        if cwe != merged["cwe"]:
            # The input is not quoted: whatever rode along with the id stays out of the record.
            rejected.append("normalised cwe to "
                            f"{cwe if isinstance(cwe, str) else ', '.join(cwe)} (only the CWE "
                            "ids were kept)")
            merged["cwe"] = cwe
        if origin == ORIGIN_LLM:
            # Only a model's CWE (fix round): an analyst's or an analyzer's is kept as written.
            merged["cwe"], region_note = region_cwe(merged["cwe"], merged)
            if region_note:
                rejected.append(region_note)
    if "cvss_rationale" in merged:
        rationale, notes = cvss_rationale(merged.pop("cvss_rationale"))
        if rationale:
            merged["cvss_rationale"] = rationale
        rejected.extend(notes)
    # A bare `cvss` number is not CVSS: nothing scores it, and the dashboard printed it as a score.
    if "cvss" in merged and merged.pop("cvss") not in (None, ""):
        rejected.append("dropped field 'cvss': a CVSS score is computed from a CVSS 3.1 vector, "
                        "never taken as supplied")
    for field in (STATED_VECTOR, STATED_SOURCE):
        if merged.pop(field, None) not in (None, ""):
            rejected.append(f"ignored admission-owned field '{field}' supplied by the candidate")
    # The writer's vector as stated, for every origin (`stated_cvss`). It is never a score by
    # itself; it is stored below only when this write owns the finding's verdict.
    stated, stated_note = stated_cvss(merged.get("cvss_vector"))
    for field in _BOOKKEEPING_FIELDS:
        value = merged.pop(field, None)
        if field != "id" and _present(value) and origin in UNTRUSTED_ORIGINS:
            rejected.append(f"ignored bookkeeping field '{field}' supplied by the candidate")
    # Batch 22: the quotes are checked below against the records the finding cites; only the
    # verified ones are stored, by admission (`QUOTES_VERIFIED`), never as supplied.
    quotes_in = merged.pop(RUNTIME_QUOTES, None)
    if origin in UNTRUSTED_ORIGINS:
        merged, stripped = strip_proof_fields(merged)
        rejected.extend(stripped)
    else:
        for field in (QUOTES_VERIFIED, QUOTES_DROPPED):
            merged.pop(field, None)
    clean_candidate = dict(merged)

    # Facts stay verified (ADR 0006 §2), now in both authority modes: a cited id must exist.
    known = _ev.index(known_evidence)
    unresolved: list[str] = []
    if known is not None and merged.get("evidence_refs") is not None:
        refs = list(dict.fromkeys(str(r) for r in merged.get("evidence_refs") or []))
        unresolved = [r for r in refs if r not in known]
        merged["evidence_refs"] = [r for r in refs if r in known]
        if unresolved:
            merged["unresolved_evidence_refs"] = unresolved

    prior_origin = _origin_of(prior) if prior is not None else None
    was_decided = prior is not None and decided(prior)
    # An analyzer re-deriving a finding an analyst has decided leaves it as it is (W3-2).
    held = was_decided and origin in ANALYZER_ORIGINS
    owner = (prior_origin if (keep_owner or held) and prior_origin is not None
             else _owner(origin, prior_origin))
    foreign = origin == ORIGIN_LLM and prior is not None and (
        prior_origin != ORIGIN_LLM or was_decided)
    # Another role's write on a role's finding (batch 31): what it says about the finding (text,
    # severity, CVSS, confidence) is a dispute; the facts it brings (its status, judged by the
    # gate as the author's would be, and the evidence it cites) still apply, so a runtime role
    # can confirm a static role's hypothesis.
    cross = not foreign and prior is not None and cross_role(prior, origin, writer)
    # The model's authority is its own, on its own finding; an analyst's decision on such a
    # finding is read under the same authority, so accepting or reopening it keeps its status.
    llm_authority = (owner == ORIGIN_LLM and _llm_has_authority()
                     and (origin == ORIGIN_LLM or keep_owner))
    claimed = (st.normalize(clean_candidate.get("status"))
               if clean_candidate.get("status") not in (None, "") else None)
    cited_now = [str(r) for r in merged.get("evidence_refs") or []]
    dispute = (_model_dispute(prior, clean_candidate, tool, cited_now)
               if foreign and prior is not None else None)
    if llm_authority:
        # LLM-first: the model's status/severity/CVSS are the finding. The deterministic engine
        # still runs (adapter.review) and records its own verdict next to it as advice.
        if clean_candidate.get("cvss_vector"):
            merged["llm_cvss_vector"] = str(clean_candidate["cvss_vector"]).strip()
    elif (origin == ORIGIN_LLM and owner == ORIGIN_LLM and prior is None
          and clean_candidate.get("cvss_vector")):
        # Deterministic authority: the vector is kept as stated, never as the finding's.
        rejected.append("cvss_vector kept only as stated_cvss_vector: a vector the AI model "
                        "supplies is not scored under deterministic authority")
    status_applied = False
    if cross:
        # Its evidence ids are added; its status applies only as a raise on new evidence of the
        # kind the status needs, under the model's authority (`_raises`). Everything else it
        # says is the dispute's, for the lead or an analyst.
        _kept, blocked, prose = _foreign_write(prior, clean_candidate)
        text, _filtered = _reviewed_enrichment(prose, prior.get("evidence_refs") or [])
        status_applied = llm_authority and _raises(prior, claimed, cited_now, known, grounding)
        asked = ({k: v for k, v in clean_candidate.items() if k != "status"}
                 if status_applied else clean_candidate)
        dispute = _model_dispute(prior, asked, tool, cited_now, by_role=role_of(writer),
                                 text=text)
        rejected.extend(b for b in blocked if "'status'" not in b
                        and "'evidence_refs'" not in b)
        merged = {k: v for k, v in merged.items()
                  if k in ("evidence_refs", "unresolved_evidence_refs")
                  or (k == "status" and status_applied)}
        merged.update(title=prior.get("title"), location=prior.get("location"))
        stated = ""
        if not status_applied:
            claimed = None                # the status asked for is the dispute's, not this write's

    prose_only = prior is not None and origin == ORIGIN_LLM and not llm_authority
    takeover = False
    enrichment: dict[str, Any] = {}
    #: Model-text fields this write supplied (their filter mark is decided again) and those the
    #: claim filter removed something from (FILTERED_FIELD).
    rewritten: list[str] = []
    filtered_now: list[str] = []
    if prior is not None:
        if held:
            merged = dict(prior)
            rejected.append("an analyzer's re-derivation does not change a finding an analyst "
                            "has decided")
        elif foreign:
            # A model writing on a finding it does not own: nothing of the record changes. Its
            # prose is kept BESIDE the finding, never in the fields the gate, the anti-FP rules
            # and deduplication read; otherwise "SELECT" or "memcpy" in its description lowered
            # someone else's finding again at report time and on the owner's next write.
            merged, blocked, enrichment = _foreign_write(prior, merged)
            rejected.extend(blocked)
            rewritten.extend(enrichment)
        elif prose_only:
            # Deterministic mode, on the model's OWN finding: prose only. (A finding it does not
            # own took the branch above.) The status the candidate asked for is blocked here, so
            # it is never stored.
            merged, blocked = llm_safety.sanitize_enrichment(prior, merged)
            rejected.extend(blocked)
            if clean_candidate.get("description"):
                rewritten.append("description")
                if any(str(b).startswith("removed unsupported claim") for b in blocked):
                    filtered_now.append("description")
            if (clean_candidate.get("cvss_rationale")
                    and clean_candidate["cvss_rationale"] != prior.get("cvss_rationale")):
                # CVSS is the engine's under deterministic authority, like `cvss_vector` above;
                # the rationale stated with the finding's first write stays as stated.
                rejected.append("blocked change to 'cvss_rationale': under deterministic "
                                "authority the model's CVSS is not the finding's")
        elif origin in ANALYZER_ORIGINS and prior_origin == ORIGIN_LLM and owner == origin:
            # An analyzer taking over a finding the model created (the fallback promoting a lead
            # the model had already recorded): start from the analyzer's own candidate. The
            # model's text, evidence and source->sink are not trusted analyzer input; its prose
            # and evidence ids are kept beside the finding as the model's enrichment.
            enrichment = {k: prior[k] for k in _MODEL_TEXT if prior.get(k)}
            if prior.get("evidence_refs"):
                enrichment["evidence_refs"] = list(prior["evidence_refs"])
            merged = {**{k: prior[k] for k in _TAKEOVER_KEEP if k in prior}, **merged}
            takeover = True
        else:
            # A field this write replaces carries no earlier filter mark (FILTERED_FIELD).
            rewritten.extend(k for k in _MODEL_TEXT if merged.get(k) not in (None, "", [], {}))
            base = dict(prior)
            base.update({k: v for k, v in merged.items() if v not in (None, "", [], {})})
            if "evidence_bundle" not in clean_candidate:
                # The prior's bundle was INFERRED from the prior's fields. After a merge those
                # fields have changed, so inheriting it would freeze the first assessment: new
                # runtime evidence could never promote a finding that started as a hypothesis,
                # because `adapter.infer_bundle` trusts any bundle already present. Drop it and
                # let it be re-derived from the merged record. An explicitly supplied bundle is
                # the caller's assertion and is kept (for untrusted origins, only the keys that
                # can lower the ceiling survive strip_proof_fields).
                base.pop("evidence_bundle", None)
            if clean_candidate.get("evidence_refs") is not None and not unresolved:
                base.pop("unresolved_evidence_refs", None)
            # Evidence accumulates: citing one new id must not drop the ones already cited
            # (a model citing a single non-tool id could otherwise shed the tool refs).
            refs = [str(r) for r in prior.get("evidence_refs") or []]
            refs += [str(r) for r in merged.get("evidence_refs") or []]
            if refs:
                base["evidence_refs"] = list(dict.fromkeys(refs))
            merged = base
    uncited = {str(r) for r in (prior or {}).get(UNCITED_FIELD) or []}
    if origin != ORIGIN_HUMAN and uncited:
        # An id an analyst removed as wrongly cited is cited again only by an analyst
        # (`recite_evidence`): not by the model, and not by an analyzer taking the finding over
        # or re-deriving it (W3-2 review M1).
        cited = [str(r) for r in merged.get("evidence_refs") or []]
        back = sorted(uncited & set(cited))
        if back:
            merged["evidence_refs"] = [r for r in cited if r not in uncited]
            rejected.append("ignored evidence ids an analyst removed from this finding: "
                            + ", ".join(back))
    merged.pop("cvss", None)      # nor carried forward from a record stored before this rule
    # Runtime quotes (batch 22): checked against the records the finding cites after this write.
    # A write that does not change the finding's evidence (a model's on a finding it does not
    # own, an analyzer's on a decided one) keeps none of them.
    new_quotes: list[dict[str, str]] = []
    quote_notes: list[str] = []
    if quotes_in not in (None, "", [], {}):
        if foreign or held:
            quote_notes.append("dropped runtime_quotes: this write does not change the "
                               "finding's evidence")
        else:
            new_quotes, quote_notes = runtime_quotes(quotes_in, merged.get("evidence_refs") or [],
                                                     known, grounding)
        rejected.extend(quote_notes)
    writes_verdict = owner == origin and not foreign and not held and not cross
    if stated and writes_verdict and not prose_only:
        merged[STATED_VECTOR] = stated
        merged[STATED_SOURCE] = _stated_source(origin, tool)
        if stated_note:
            rejected.append(stated_note)
    if llm_authority:
        merged["status_authority"] = "llm"
    else:
        merged.pop("status_authority", None)

    declared = st.normalize(merged.get("status"))
    # A note describes THIS write's cap; an earlier one must not be shown again as if it were.
    merged.pop("status_capped_note", None)
    prov = (identity_bound(provenance(merged.get("evidence_refs") or [], known), known,
                           grounding)
            if owner in UNTRUSTED_ORIGINS else None)
    capped_note = ""
    if origin == ORIGIN_HEURISTIC and st.rank(declared) > st.rank(st.HYPOTHESIS):
        # A trace heuristic sees what the target did, never the ACL or the privilege boundary
        # that would make it a vulnerability (W4-3 review): whatever a heuristics-origin write
        # declares, in either authority mode and from any caller (the fallback, the analyst's
        # promote, the harness principal), it is stored as a HYPOTHESIS at most.
        merged["status"] = st.HYPOTHESIS
        capped_note = (f"declared {declared}, capped to {st.HYPOTHESIS}: a trace heuristic "
                       "shows behaviour, not the access control or the attacker position that "
                       "makes it a vulnerability")
    if prov is not None and st.is_confirmed(declared):
        if not prov["tool_evidence"]:
            cited = [str(r) for r in merged.get("evidence_refs") or []]
            gap = _evidence_gap(cited, unresolved, known)
            # Refused only when this write's own CONFIRMED claim would become the stored claim;
            # a claim the prose-only path has already blocked cannot be stored anyway.
            asserted_now = (origin == ORIGIN_LLM and not prose_only
                            and claimed is not None and st.is_confirmed(claimed))
            if asserted_now and unbacked_confirmation == "refuse":
                raise EvidenceRequired(
                    f"{declared} needs at least one cited evidence id that resolves to a tool "
                    f"record ReTrace holds (tool output, not model or analyst text); {gap}. "
                    "Nothing was stored. Cite the E-#### id shown on the tool result that proves "
                    "it, or record the finding as HYPOTHESIS.")
        if llm_authority:
            # Inherited from an earlier write (or a legacy record), or a dynamic label without a
            # host runtime record: capped. The deterministic gate handles the other modes.
            merged["status"], capped_note = _provenance_cap(declared, prov, unresolved, known,
                                                            merged.get("evidence_refs") or [])

    # The CWE the id is computed with (fix round): the prior's while its owner moves the CWE within
    # the family (CWE-121 restated as CWE-787 keeps its id); the finding's own CWE otherwise.
    anchor = (prior or {}).get(_dedup.CWE_IDENTITY) or (prior or {}).get("cwe")
    if (prior is not None and owner == prior_origin and anchor not in (None, "", [])
            and _dedup.cwe_family(_dedup._cwe_number(anchor))
            == _dedup.cwe_family(_dedup._cwe_number(merged.get("cwe")))
            and _dedup._cwe_number(merged.get("cwe")) is not None):
        merged[_dedup.CWE_IDENTITY] = f"CWE-{_dedup._cwe_number(anchor)}"
    else:
        merged.pop(_dedup.CWE_IDENTITY, None)
    # A held rejection (batch 21, `engine.rejection`) is reviewed as the rejection it is while
    # no write states a status; a write that does (the model's next verdict, an analyst's
    # decision) replaces it.
    if (claimed is not None and not prose_only) or keep_owner:
        merged.pop(_rejection.FIELD, None)
    # The grounded review caps only a model's finding; an analyst's is advice (W2-9). A model's
    # rejection no analyst has decided is checked against the project's evidence.
    gated = adapter.normalize([merged], binary_sha256, provenance=prov, known=known,
                              grounding=grounding, grounding_caps=owner == ORIGIN_LLM,
                              hold_rejections=_holds(owner, merged) and not keep_owner)
    if not gated:
        raise FindingRejected("the finding was eliminated by deduplication during admission")
    admitted = gated[0]
    admitted[FIRST_ID] = (first_id(prior) if prior is not None else "") \
        or str(admitted.get("id") or "")
    # Batch 31: the role that created a model's finding, kept across every later write while the
    # model owns it; a finding stored before has none.
    tag = ((prior.get(MODEL_OWNER) if prior is not None else writer)
           if owner == ORIGIN_LLM else "")
    if isinstance(tag, str) and role_of(tag):
        admitted[MODEL_OWNER] = tag
    else:
        admitted.pop(MODEL_OWNER, None)
    related = related_to or (prior or {}).get(RELATED_TO)
    if isinstance(related, str) and related:
        admitted[RELATED_TO] = related
    else:
        admitted.pop(RELATED_TO, None)
    # A model's record with nothing to check it by is an observation, not a vulnerability
    # (batch 31); citing a record or naming a CWE on a later write makes it a finding.
    if (owner == ORIGIN_LLM and not admitted.get("evidence_refs")
            and admitted.get("cwe") in (None, "", [])
            and st.normalize(admitted.get("status")) != st.REJECTED):
        admitted[KIND] = OBSERVATION
    else:
        admitted.pop(KIND, None)
    if owner == ORIGIN_LLM and not _llm_has_authority():
        _withhold_model_cvss(admitted)

    now = time.time()
    admitted["schema_version"] = SCHEMA_VERSION
    admitted["origin"] = owner
    admitted["declared_status"] = declared
    if capped_note:
        admitted["status_capped_note"] = capped_note
    admitted.setdefault("admitted_at", now)
    admitted["updated_at"] = now
    if tool and writes_verdict:
        admitted["produced_by_tool"] = tool
    if tool_version and writes_verdict:
        admitted["produced_by_tool_version"] = tool_version

    if prior is not None and not keep_owner and (owner != origin or foreign or held
                                                 or (cross and not status_applied)):
        # A writer that does not own the finding cannot change its verdict, not even indirectly
        # by re-running the gate. A model's prose already stays out of the record
        # (`_foreign_write`); this also covers an analyzer re-deriving an analyst's finding.
        for key in _VERDICT_FIELDS:
            if key in prior:
                admitted[key] = prior[key]
            else:
                admitted.pop(key, None)

    if cross:
        # The author's judgement stays until the lead or an analyst decides the dispute.
        for key in _AUTHOR_FIELDS:
            if key in prior:
                admitted[key] = prior[key]
            else:
                admitted.pop(key, None)

    carried = ([] if takeover or prior is None
               else _kept_quotes(prior.get(QUOTES_VERIFIED), admitted.get("evidence_refs")))
    quotes = list({(q["evidence_id"], q["text"]): q
                   for q in carried + new_quotes}.values())[-MAX_QUOTES_KEPT:]
    if quotes:
        admitted[QUOTES_VERIFIED] = quotes
    else:
        admitted.pop(QUOTES_VERIFIED, None)
    if quote_notes:
        admitted[QUOTES_DROPPED] = quote_notes
    else:
        admitted.pop(QUOTES_DROPPED, None)

    enrichment, filtered = _reviewed_enrichment(enrichment,
                                                (prior or {}).get("evidence_refs") or [])
    filtered_now.extend(filtered)
    marks = [k for k in (prior or {}).get(FILTERED_FIELD) or []
             if isinstance(k, str) and k not in rewritten] + filtered_now
    if marks:
        admitted[FILTERED_FIELD] = list(dict.fromkeys(marks))
    else:
        admitted.pop(FILTERED_FIELD, None)
    if enrichment:
        # The report shows the description as the model's note (report_pt); full rendering of
        # the rest is W1-4. Passed through the unsupported-claim filter before it is stored.
        by = tool if foreign else str((prior or {}).get("produced_by_tool") or "")
        admitted["model_enrichment"] = {**(prior or {}).get("model_enrichment", {}),
                                        **enrichment, "tool": by or "llm", "ts": now}

    history = list((prior or {}).get("origin_history") or [])
    if prior is not None and not history:
        history.append({"origin": prior_origin, "action": "created",
                        "ts": prior.get("admitted_at"),
                        "tool": prior.get("produced_by_tool") or ""})
    action = "created" if prior is None else ("disputed" if dispute else
                                              "enriched" if foreign else
                                              "held" if held else "updated")
    entry = {"origin": origin, "action": action, "ts": now, "tool": tool or ""}
    if cross:
        entry["writer"] = writer
        if status_applied:
            entry["status"] = st.normalize(admitted.get("status"))
    history.append(entry)

    # Batch 31: whose write the status is when another role's raised it.
    prior_by = (prior or {}).get(STATUS_BY)
    if cross and status_applied:
        admitted[STATUS_BY] = writer
    elif isinstance(prior_by, str) and prior_by and not takeover and not (
            (claimed is not None and writes_verdict and not prose_only) or keep_owner):
        admitted[STATUS_BY] = prior_by
    else:
        admitted.pop(STATUS_BY, None)

    pending = [d for d in [admitted.get("model_dispute"), *(admitted.get(OTHER_DISPUTES) or [])]
               if isinstance(d, Mapping)]
    states = (claimed is not None
              or str(clean_candidate.get("severity") or "").strip() != "")
    if dispute:
        _place_dispute(admitted, dispute)
    elif pending and ((origin == ORIGIN_HUMAN and close_dispute) or (
            writer == model_writer(LEAD_ROLE) and not foreign and states
            and any(d.get("by_role") for d in pending))):
        # An analyst's write decides the finding, and so does the lead's on a role's finding
        # when it states a status or a severity (batch 31): every pending dispute is closed.
        admitted.pop("model_dispute", None)
        admitted.pop(OTHER_DISPUTES, None)
        for closed in pending:
            history.append(_closed_entry(closed, origin, tool, now))
    admitted["origin_history"] = _trim_history(history)

    if rejected:
        # Kept on the record: an operator reviewing a finding should be able to see that a model
        # tried to raise its severity (or certify its own proof) and was stopped.
        blocked = list(admitted.get("blocked_enrichment") or [])
        blocked.extend(rejected)
        admitted["blocked_enrichment"] = blocked
    return admitted, rejected


def _holds(owner: str, f: Mapping[str, Any]) -> bool:
    """Whether a rejection of `f` is checked against the project's evidence (batch 21): the
    model's own finding, which no analyst has decided. An analyst's rejection is the review."""
    return owner == ORIGIN_LLM and not decided(f)


def engine_review(finding: Mapping[str, Any], *,
                  known_evidence: _ev.EvidenceStore | None = None,
                  grounding: Any | None = None) -> dict[str, Any]:
    """The engine's verdict on a stored finding, recomputed from the evidence it cites.

    The same computation admission stores as `deterministic_review` (ADR 0007 §6): ids are
    resolved against `known_evidence`, untrusted origins are bounded by what those records prove,
    and `adapter.review` makes the verdict. Returns the reviewed COPY; the stored finding is not
    touched. A record without an origin is treated as an analyst's, as admit_legacy does.

    The model's authority is read from the CURRENT setting, not from a `status_authority` flag
    stored on the record: a finding written under LLM authority is gated when the operator has
    since switched to deterministic, and an unbacked CONFIRMED stored before ADR 0007 is capped
    by rules 2-3 here exactly as it would be on its next write.
    """
    g = dict(finding)
    known = _ev.index(known_evidence)
    refs = [str(r) for r in g.get("evidence_refs") or []]
    resolved = [r for r in refs if r in known] if known is not None else refs
    owner = _origin_of(g)
    prov = (identity_bound(provenance(resolved, known), known, grounding)
            if owner in UNTRUSTED_ORIGINS else None)
    note = ""
    if owner == ORIGIN_LLM and _llm_has_authority():
        g["status_authority"] = "llm"
        if prov is not None:
            unresolved = [r for r in refs if r not in resolved]
            g["status"], note = _provenance_cap(st.normalize(g.get("status")), prov,
                                                unresolved, known, resolved)
    else:
        g.pop("status_authority", None)
    reviewed = adapter.review(g, provenance=prov, known=known, grounding=grounding,
                              grounding_caps=owner == ORIGIN_LLM,
                              hold_rejections=_holds(owner, g))
    if owner == ORIGIN_LLM and not _llm_has_authority():
        _withhold_model_cvss(reviewed)
    if note:
        reviewed["status_capped_note"] = note
    return reviewed


def engine_view(findings: Iterable[Mapping[str, Any]], *,
                known_evidence: _ev.EvidenceStore | None = None,
                binary_sha256: str = "", grounding: Any | None = None) -> list[dict[str, Any]]:
    """`engine_review` over every finding, then deduplication: the report's view (ADR 0007 §6)."""
    from . import dedup

    work = [engine_review(f, known_evidence=known_evidence, grounding=grounding)
            for f in findings or [] if isinstance(f, Mapping)]
    return dedup.deduplicate(work, binary_sha256)


# --------------------------------------------------------------------------- analyst decisions (W3-2)
#: What an analyst can decide about a finding (ADR 0007 §5). Each needs `finding:review` (checked
#: at the route) and a reason, and is written through `admit()` with origin `human`.
DECISIONS = ("accept", "reject", "reopen", "apply_dispute", "dismiss_dispute")
#: The decisions that settle a finding's verdict: after one, only an analyst changes it (a model's
#: write is a dispute, an analyzer's re-derivation is held). `reopen` hands it back.
DECISIVE = frozenset({"accept", "reject", "apply_dispute", "dismiss_dispute"})
REVIEW_FIELD = "analyst_review"
UNCITED_FIELD = "analyst_uncited"
_MAX_REASON = 2000
_REVIEW_ACTION = {"accept": "accepted", "reject": "rejected", "reopen": "reopened",
                  "apply_dispute": "dispute_applied", "dismiss_dispute": "dispute_dismissed"}


def first_id(f: Mapping[str, Any]) -> str:
    """The id a stored finding was first admitted with: `first_id`, else the first of its
    `previous_ids` (a finding stored before batch 22), else its id."""
    first = f.get(FIRST_ID)
    if isinstance(first, str) and first:
        return first
    previous = f.get("previous_ids")
    if isinstance(previous, list) and previous and isinstance(previous[0], str) and previous[0]:
        return previous[0]
    return str(f.get("id") or "")


def decided(f: Mapping[str, Any]) -> bool:
    """Whether an analyst has settled this finding's verdict (`DECISIVE`)."""
    review = f.get(REVIEW_FIELD)
    return isinstance(review, Mapping) and review.get("decision") in DECISIVE


def _reason(reason: Any, what: str) -> str:
    text = _one_line(reason or "")
    if not text:
        raise FindingRejected(f"{what} needs a reason", "reason")
    return text[:_MAX_REASON]


def _reviewer(reviewer: str) -> str:
    return _one_line(reviewer or "")[:120] or "unknown"


def _decision_entry(decision: str, reason: str, by: str, ts: float,
                    **extra: Any) -> dict[str, Any]:
    return {"origin": ORIGIN_HUMAN, "action": _REVIEW_ACTION.get(decision, decision), "ts": ts,
            "tool": f"analyst:{by}", "reason": reason, **extra}


def review_finding(finding: dict[str, Any], *, decision: str, reason: str, reviewer: str = "",
                   reviewer_name: str = "",
                   known_evidence: _ev.EvidenceStore | None = None,
                   binary_sha256: str = "", grounding: Any | None = None
                   ) -> tuple[dict[str, Any], dict[str, Any]]:
    """An analyst's decision on a stored finding (ADR 0007 §5, W3-2). Returns (record, outcome).

    - `accept`: the analyst agrees with the verdict as it stands (any status, a rejection
      included). The status is re-derived under the finding's owner's rules, so it never rises.
    - `reject`: REJECTED, kept with the status it had, so `reopen` can restore it.
    - `reopen`: only a REJECTED finding: back to the status it had before an analyst rejected
      it (HYPOTHESIS when that is not known), re-derived under the owner's rules, and handed
      back (no longer decided).
    - `apply_dispute` / `dismiss_dispute`: see `apply_model_dispute`; dismissing keeps the
      verdict and closes the dispute.

    The decision is the analyst's write (`origin_history`, `analyst_review`), not authorship:
    the finding keeps its owner (`keep_owner`), so an analyzer's confirmed finding is not read
    as an analyst's claim and capped, and the model's text and CVSS stay labelled as the
    model's (R1-24, R1-32). `outcome` says what was asked and what the gate stored.
    """
    if decision not in DECISIONS:
        raise FindingRejected(f"unknown decision {decision!r}; expected one of {list(DECISIONS)}",
                              "decision")
    if decision == "apply_dispute":
        before = st.normalize(finding.get("status"))
        requested = st.normalize((finding.get("model_dispute") or {}).get("status")
                                 or finding.get("status"))
        out = apply_model_dispute(finding, reason=reason, reviewer=reviewer,
                                  reviewer_name=reviewer_name, known_evidence=known_evidence,
                                  binary_sha256=binary_sha256, grounding=grounding)
        return out, _outcome(decision, before, requested, out)
    text = _reason(reason, "an analyst decision")
    by = _reviewer(reviewer)
    status = st.normalize(finding.get("status"))
    if decision == "reopen":
        if status != st.REJECTED:
            raise FindingRejected("only a rejected finding can be reopened", "decision")
        target = pre_rejection_status(finding) or st.HYPOTHESIS
    elif decision == "reject":
        target = st.REJECTED
    elif decision == "dismiss_dispute":
        if not finding.get("model_dispute"):
            raise FindingRejected("this finding has no pending model dispute", "model_dispute")
        target = status
    else:
        target = status
    candidate = {"title": finding.get("title"), "location": finding.get("location"),
                 "status": target}
    admitted, _ = admit(candidate, origin=ORIGIN_HUMAN, prior=finding,
                        binary_sha256=binary_sha256, tool=f"analyst:{by}",
                        known_evidence=known_evidence, grounding=grounding, keep_owner=True)
    now = time.time()
    review = {"decision": decision, "reason": text, "by": by,
              "by_name": _one_line(reviewer_name or "")[:120], "at": now,
              "previous_status": status,
              "status": st.normalize(admitted.get("status"))}
    _carry_pre_rejection(review, finding)
    admitted[REVIEW_FIELD] = review
    admitted["origin_history"] = _trim_history(list(admitted.get("origin_history") or []) + [
        _decision_entry(decision, text, by, now, status=review["status"])])
    return admitted, _outcome(decision, status, target, admitted)


def pre_rejection_status(f: Mapping[str, Any]) -> str:
    """The status a REJECTED finding had before it was rejected, as the analyst's decisions
    carried it (`pre_rejection_status`, or `previous_status` of a `reject`), or "" when not
    known (a model's own rejection, or a record from before W3-2)."""
    review = f.get(REVIEW_FIELD) if isinstance(f.get(REVIEW_FIELD), Mapping) else {}
    for key in ("pre_rejection_status", "previous_status"):
        if key == "previous_status" and review.get("decision") != "reject":
            continue
        value = review.get(key)
        if value and st.normalize(value) != st.REJECTED:
            return st.normalize(value)
    return ""


def _carry_pre_rejection(review: dict[str, Any], before: Mapping[str, Any]) -> None:
    """Record, on a decision that leaves the finding REJECTED, the status it had before it was
    rejected: the status just replaced, or the one carried by the earlier decision when it was
    already REJECTED (reject again, confirm a rejection, apply a dispute to REJECTED). Reopen
    reads it (W3-2 review S1)."""
    if review.get("status") != st.REJECTED:
        return
    was = st.normalize(before.get("status"))
    carried = was if was != st.REJECTED else pre_rejection_status(before)
    if carried:
        review["pre_rejection_status"] = carried


def _outcome(decision: str, before: str, requested: str,
             record: Mapping[str, Any]) -> dict[str, Any]:
    stored = st.normalize(record.get("status"))
    out = {"decision": decision, "previous_status": before, "requested_status": requested,
           "status": stored, "capped": stored != requested}
    if stored != requested:
        dr = record.get("deterministic_review") if isinstance(
            record.get("deterministic_review"), Mapping) else {}
        out["capped_note"] = str(record.get("status_capped_note") or "")
        out["reasons"] = [str(r) for r in (dr.get("reasons") or [])][:8]
    return out


def apply_model_dispute(finding: dict[str, Any], *, reason: str, reviewer: str = "",
                        reviewer_name: str = "",
                        known_evidence: _ev.EvidenceStore | None = None,
                        binary_sha256: str = "", grounding: Any | None = None
                        ) -> dict[str, Any]:
    """Apply a pending `model_dispute` as an analyst decision (ADR 0007 §4-5).

    The caller must hold `finding:review` (checked at the route). The change is admitted with
    origin `human` and the finding keeps its owner (`keep_owner`, W3-2): it passes the gate
    under the owner's rules, so it can lower or reject, and it can never raise the status above
    what the cited evidence supports. A reason is mandatory.
    """
    dispute = finding.get("model_dispute")
    if not dispute:
        raise FindingRejected("this finding has no pending model dispute", "model_dispute")
    text = _reason(reason, "applying a model dispute")
    by = _reviewer(reviewer)
    before = st.normalize(finding.get("status"))
    candidate = {"title": finding.get("title"), "location": finding.get("location")}
    for key in ("status", "severity"):
        if dispute.get(key):
            candidate[key] = dispute[key]
    admitted, _ = admit(candidate, origin=ORIGIN_HUMAN, prior=finding,
                        binary_sha256=binary_sha256, tool=f"analyst:{by}",
                        known_evidence=known_evidence, grounding=grounding, keep_owner=True)
    now = time.time()
    review = {
        "decision": "apply_dispute", "reason": text, "by": by,
        "by_name": _one_line(reviewer_name or "")[:120], "at": now,
        "previous_status": before, "status": st.normalize(admitted.get("status")),
        "dispute": {k: dispute.get(k) for k in ("status", "severity", "tool", "ts")}}
    _carry_pre_rejection(review, finding)
    admitted[REVIEW_FIELD] = review
    admitted["origin_history"] = _trim_history(list(admitted["origin_history"]) + [
        _decision_entry("apply_dispute", text, by, now,
                        dispute={k: dispute.get(k) for k in ("status", "severity", "tool",
                                                             "ts")})])
    return admitted


def uncite_evidence(finding: dict[str, Any], *, evidence_ids: Iterable[Any], reason: str,
                    reviewer: str = "",
                    known_evidence: _ev.EvidenceStore | None = None,
                    binary_sha256: str = "", grounding: Any | None = None
                    ) -> tuple[dict[str, Any], dict[str, Any]]:
    """Remove evidence ids an analyst finds wrongly cited (R1-11). Returns (record, outcome).

    Evidence ids otherwise only accumulate (`admit`). The finding is re-derived without them
    under its owner's rules, so the status can drop when a removed record was its proof; the
    ids are kept in `analyst_uncited`, and no later write by the model or an analyzer cites
    them again. It decides nothing about the verdict: a pending model dispute stays open and
    `analyst_review` is unchanged.
    """
    ids = list(dict.fromkeys(str(i) for i in evidence_ids or [] if str(i).strip()))
    if not ids:
        raise FindingRejected("name at least one evidence id to remove", "evidence_ids")
    cited = [str(r) for r in finding.get("evidence_refs") or []]
    missing = [i for i in ids if i not in cited]
    if missing:
        raise FindingRejected("not cited by this finding: " + ", ".join(missing[:10]),
                              "evidence_ids")
    text = _reason(reason, "removing a cited evidence id")
    by = _reviewer(reviewer)
    before = st.normalize(finding.get("status"))
    view = {**finding, "evidence_refs": [r for r in cited if r not in ids]}
    candidate = {"title": finding.get("title"), "location": finding.get("location"),
                 "status": before}
    admitted, _ = admit(candidate, origin=ORIGIN_HUMAN, prior=view,
                        binary_sha256=binary_sha256, tool=f"analyst:{by}",
                        known_evidence=known_evidence, grounding=grounding, keep_owner=True,
                        close_dispute=False)
    admitted["evidence_refs"] = [r for r in admitted.get("evidence_refs") or [] if r not in ids]
    # A verified quote of a record no longer cited goes with it (batch 22).
    quotes = _kept_quotes(admitted.get(QUOTES_VERIFIED), admitted["evidence_refs"])
    if quotes:
        admitted[QUOTES_VERIFIED] = quotes
    else:
        admitted.pop(QUOTES_VERIFIED, None)
    admitted[UNCITED_FIELD] = list(dict.fromkeys(
        [str(r) for r in finding.get(UNCITED_FIELD) or []] + ids))
    now = time.time()
    admitted["origin_history"] = _trim_history(list(admitted["origin_history"]) + [
        {"origin": ORIGIN_HUMAN, "action": "evidence_uncited", "ts": now,
         "tool": f"analyst:{by}", "reason": text, "evidence_ids": ids}])
    return admitted, _outcome("uncite", before, before, admitted)


def recite_evidence(finding: dict[str, Any], *, evidence_ids: Iterable[Any], reason: str,
                    reviewer: str = "",
                    known_evidence: _ev.EvidenceStore | None = None,
                    binary_sha256: str = "", grounding: Any | None = None
                    ) -> tuple[dict[str, Any], dict[str, Any]]:
    """Undo `uncite_evidence`: cite again ids an analyst removed from this finding. Only ids in
    `analyst_uncited` can be named; the finding is re-derived with them under its owner's
    rules, and they leave `analyst_uncited`. Like `uncite`, it decides nothing about the
    verdict."""
    ids = list(dict.fromkeys(str(i) for i in evidence_ids or [] if str(i).strip()))
    if not ids:
        raise FindingRejected("name at least one evidence id to cite again", "evidence_ids")
    removed = [str(r) for r in finding.get(UNCITED_FIELD) or []]
    missing = [i for i in ids if i not in removed]
    if missing:
        raise FindingRejected("not removed from this finding by an analyst: "
                              + ", ".join(missing[:10]), "evidence_ids")
    text = _reason(reason, "citing an evidence id again")
    by = _reviewer(reviewer)
    before = st.normalize(finding.get("status"))
    view = {**finding, UNCITED_FIELD: [r for r in removed if r not in ids]}
    candidate = {"title": finding.get("title"), "location": finding.get("location"),
                 "status": before, "evidence_refs": ids}
    admitted, _ = admit(candidate, origin=ORIGIN_HUMAN, prior=view,
                        binary_sha256=binary_sha256, tool=f"analyst:{by}",
                        known_evidence=known_evidence, grounding=grounding, keep_owner=True,
                        close_dispute=False)
    left = [r for r in removed if r not in ids]
    if left:
        admitted[UNCITED_FIELD] = left
    else:
        admitted.pop(UNCITED_FIELD, None)
    now = time.time()
    admitted["origin_history"] = _trim_history(list(admitted["origin_history"]) + [
        {"origin": ORIGIN_HUMAN, "action": "evidence_recited", "ts": now,
         "tool": f"analyst:{by}", "reason": text, "evidence_ids": ids}])
    return admitted, _outcome("recite", before, before, admitted)


def _withhold_model_cvss(f: dict[str, Any]) -> None:
    """Under deterministic authority a model-owned finding carries no CVSS score or vector,
    whatever its metrics cite: the model's (or a bridge harness's) CVSS is never the finding's
    in that mode. `cvss_justified` stays as the engine's per-metric reading, for review."""
    f["cvss_score"] = None
    f["cvss_vector"] = None


def _llm_has_authority() -> bool:
    """True when settings give the model authority over findings (the default)."""
    try:
        from .. import config
        return str(getattr(config, "FINDING_AUTHORITY", "llm")).lower() == "llm"
    except Exception:  # pragma: no cover - config import cannot really fail here
        return True


def is_admitted(finding: dict[str, Any]) -> bool:
    """True when a stored finding already carries the current admission stamp."""
    return finding.get("schema_version") == SCHEMA_VERSION and bool(finding.get("origin"))


def admit_legacy(finding: dict[str, Any], *, binary_sha256: str = "",
                 known_evidence: _ev.EvidenceStore | None = None) -> dict[str, Any]:
    """Bring a finding stored before write-time admission up to the canonical shape.

    Used when loading an existing project. Best-effort by design: a legacy record that cannot be
    validated is returned untouched and flagged, because refusing to open an old project would be
    a worse failure than showing one unvalidated finding with a visible marker on it. An
    unbacked CONFIRMED claim is capped, not refused, for the same reason.
    """
    if is_admitted(finding):
        return finding
    try:
        admitted, _ = admit(finding, origin=finding.get("origin") or ORIGIN_HUMAN,
                            binary_sha256=binary_sha256,
                            known_evidence=known_evidence, unbacked_confirmation="cap")
        # The stored record is not a candidate: its `model_enrichment` was written by admission
        # (and passed the claim filter then), so it is carried over, not stripped as a
        # candidate's would be. Otherwise a schema bump would silently drop the model's notes.
        carried = []
        if isinstance(finding.get("model_enrichment"), dict) and finding["model_enrichment"]:
            admitted["model_enrichment"] = dict(finding["model_enrichment"])
            carried.append("model_enrichment")
        for key in (REVIEW_FIELD, UNCITED_FIELD):
            # Written only by an analyst's decision (W3-2); carried, not re-read as a claim.
            if finding.get(key):
                admitted[key] = finding[key]
                carried.append(key)
        if isinstance(finding.get(FILTERED_FIELD), list) and finding[FILTERED_FIELD]:
            # Admission's own record of what it filtered, carried as the notes are.
            admitted[FILTERED_FIELD] = [k for k in finding[FILTERED_FIELD] if isinstance(k, str)]
            carried.append(FILTERED_FIELD)
        if carried:
            notes = {f"ignored bookkeeping field '{k}' supplied by the candidate" for k in carried}
            blocked = [b for b in admitted.get("blocked_enrichment") or [] if b not in notes]
            if blocked:
                admitted["blocked_enrichment"] = blocked
            else:
                admitted.pop("blocked_enrichment", None)
        admitted["migrated_from_legacy"] = True
        return admitted
    except FindingRejected as exc:
        out = dict(finding)
        out["admission_error"] = str(exc)
        out["schema_version"] = 0
        return out
