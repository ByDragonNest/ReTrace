"""Vulnerability research report — single, unified report generator (Phase: reporting).

Produces one complete, professional report structure covering the full lifecycle of a binary
vulnerability-research engagement:
  cover · definitions · classification/disclaimer · executive summary (with a plain-language
  digest) · methodology/CVSS · scope · vulnerability overview · CWE index · summary tables ·
  prioritized remediation · detailed findings (7A confirmed, 7B unconfirmed leads, 7C refuted,
  7D observations) · conclusions · appendices (tool execution log, evidence, validation warnings).

One bucketing feeds all of it: `report_view()` splits the engine view of the findings into
confirmed, unconfirmed, refuted and observations, and the dashboard (`assessment.snapshot`) and
the SARIF export read the same buckets. Each detailed finding carries its provenance: who claimed
it, the evidence ids behind it, the deterministic engine's review, any model dispute, merged or
related look-alikes and a capped status. Text the AI model wrote is labelled as the model's,
passes the unsupported-claim filter, and has ReTrace's own label phrases in it quoted and marked
(`neutralise_labels`). CVSS is shown only for confirmed findings, with its source,
and is never estimated (`cvss_assessment`, the function W1-7 replaces).

The backbone is fully DETERMINISTIC — built from the structured findings and the target profile —
so a complete, well-formatted report exists even with no LLM configured. If an LLM provider is
configured AND report enrichment is explicitly enabled (`REPORT_USE_LLM_ENRICHMENT`), an optional
executive narrative and prioritized remediation plan are appended through the model-text path
(`ai_appendix`: claim filter with no fallback, no block of the model's own, a size cap, an
"AI-assisted (model)" label); this never changes the deterministic numbers, tables or structure
above. Appendix C states the scope limits (`analysis_coverage`): a team run's roles not run,
roles paused and servers not fully available, the tools a single-agent run did not have, and the
calls that needed the operator's approval and did not run; the executive summary states them in
one sentence (`scope_summary`).

Output is Markdown, consumed by report_export.py (HTML/PDF) and report_docx.py (Word). A blank
fill-in template (same structure, placeholder values) is produced by `template()`.
"""
import json
import re as _re
import threading
import time
from collections import Counter, OrderedDict
from typing import Any

from . import findings as fx
from . import runtime_plan as _rplan
from .report_export import disarm_emphasis, escape_cell, escape_inline_html, lead_escape
from .session import Session

CLASSIFICATION = "INTERNAL USE — CONFIDENTIAL"

# Label pack. Kept as a dict so all display strings live in one place.
_STR = {
    "title": "Technical Report — Reverse Engineering & Vulnerability Analysis",
    "classif": CLASSIFICATION, "date": "Date", "tool": "Tool",
    "name": "Name", "role": "Role", "author": "Author", "reviewer": "Reviewer",
    "version": "Version", "changes": "Changes", "first": "First issue",
    "s1": "1. Definitions and acronyms", "term": "Term", "desc": "Description",
    "s2": "2. Classification and confidentiality", "disclaimer": "Disclaimer",
    "s3": "3. Executive Summary", "sev": "Severity",
    "nvuln": "Number of Vulnerabilities (confirmed + to validate)",
    "confirmed_col": "Confirmed", "tovalidate_col": "To validate",
    "risk_conf": "Confirmed risk", "risk_pot": "Risk if the open leads are confirmed",
    "crit": "Critical", "high": "High", "med": "Medium", "low": "Low", "info": "Informational",
    "s4": "4. Activity description", "obj": "Objectives and methodology",
    "cvss_def": "Definition", "perimeter": "Scope definition (technical data)",
    "elem": "Item", "value": "Value",
    "s5": "5. Vulnerability overview",
    "s6": "6. Vulnerability summary and assessment sheet",
    "vuln": "Vulnerability", "reco": "Recommendation",
    "s7": "7. Detailed vulnerability analysis",
    "s7a": "7A Confirmed vulnerabilities", "s7b": "7B Unconfirmed leads (to validate)",
    "s7c": "7C Refuted hypotheses", "s7d": "7D Observations (not vulnerabilities)",
    "kept_obs_h": "Leads kept as observations (not findings)",
    "kept_obs_intro": ("Leads the AI model recorded with no evidence id and no CWE. ReTrace "
                       "kept them as observations, not findings: they carry no severity here "
                       "and are not counted in the severity totals, in the risk if every open "
                       "lead were confirmed, or in the remediation plan."),
    "none_confirmed": "No vulnerability was confirmed.",
    "none_unconfirmed": "No unconfirmed lead remains open.",
    "none_unconfirmed_limited": "No unconfirmed lead remains open in what static analysis could "
                                "see, but static coverage is limited (see the coverage limits in "
                                "the executive summary): this is not a clean result.",
    "none_refuted": "No hypothesis was refuted.",
    "none_observations": "No observation recorded.",
    "fid": "Finding id", "conf_sev": "Confirmed severity",
    "pot_sev_worst": "Potential severity (worst case)", "prio_row": "Remediation priority",
    "prov_h": "Provenance", "limits_h": "Limits", "refuted_by": "Refuted by",
    "reason_l": "Reason",
    "field": "Field", "status": "Status", "confidence": "Confidence",
    "location": "Location", "evidences": "Evidence",
    "descr_l": "Description", "impact_l": "Impact", "evid_act": "Activity evidence", "reco_l": "Recommendation",
    "s8": "8. Conclusions", "validation": "Technical validation",
    "s9": "9. Appendices", "appA": "Appendix A — Tool execution summary",
    "appB": "Appendix B — Collected evidence", "appC": "Appendix C — Limits and validation",
    "appD": "Appendix D — Call-site outcomes",
    "appE": "Appendix E — Runtime plans",
    "tool_h": "Tool", "calls": "Calls", "errors": "Errors",
    "id": "ID", "source": "Source", "synth": "Summary",
    "end": "End of report", "no_detail": "No finding to detail.",
    "cwe_idx": "5.1 CWE index", "cwe_col": "CWE", "nfind": "Findings", "maxsev": "Max severity",
    "plain_h": "In plain language (executive digest)", "mitig_h": "4.1 Mitigation profile",
    "mitig_col": "Mitigation", "present": "Present", "absent": "Absent",
    "ai_h1": "10. Management summary (AI-assisted)",
    "ai_h2": "11. Prioritized remediation plan (AI-assisted)",
    "toc": "Contents", "total": "Total",
    "distrib": "Distribution by severity (confirmed vulnerabilities and unconfirmed leads)",
    "s6_1": "6.1 Confirmed vulnerabilities", "s6_2": "6.2 Unconfirmed leads (to validate)",
    "s6_3": "6.3 Remediation priorities", "prio": "Priority",
    "action": "Recommended action", "engine_col": "Engine review", "lead_col": "Lead",
    "claimed_col": "Claimed severity (not demonstrated)",
    "pot_col": "Potential severity (if confirmed)", "next_col": "Next step to validate",
    "basis_col": "Basis",
    "no_conf": "No confirmed vulnerability", "no_lead": "No open lead",
    "remediation_intro": "Actions ordered by the engine's remediation priority (P1 to P4), then "
                         "by severity. A confirmed vulnerability ranks above an unconfirmed lead "
                         "of the same priority; a lead is at best P3, because its first action is "
                         "to validate it.",
    "no_remediation": "No remediation required: no vulnerabilities were recorded.",
}

T = _STR  # module-level shortcut (single language)

# Severity bands, five of them everywhere: CRITICAL is never folded into HIGH.
_SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
_SEV_LABEL = {"CRITICAL": "Critical", "HIGH": "High", "MEDIUM": "Medium", "LOW": "Low", "INFO": "Informational"}
_BANDS = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")

#: Who wrote a finding, in the words the report uses. No origin means a record stored before
#: admission existed, which the engine treats as an analyst's (`intake._origin_of`).
_ORIGIN_LABEL = {"llm": "AI model", "human": "analyst", "static_analysis": "static analyzer",
                 "heuristics": "heuristic engine", "dynamic_analysis": "dynamic analyzer"}
_ANALYZER_ORIGINS = ("static_analysis", "heuristics", "dynamic_analysis")


def _band(v: Any) -> str:
    t = str(v or "").strip().upper()
    return t if t in _SEV_ORDER else "INFO"


def _sev(f) -> int:
    return _SEV_ORDER[_band(f.get("severity"))]


def _one_line(text: Any) -> str:
    """All whitespace, newlines included, collapsed: the text cannot open a heading, a section
    or a table row of its own. None is ""; a number prints as itself, 0 included (a zero total
    printed blank in the hand-off's usage section). Anything else that is empty or False is ""."""
    if text is False or (not text and not isinstance(text, (int, float))):
        return ""
    return " ".join(str(text).split())


def _strip_controls(text: str) -> str:
    """Control characters and invisible format characters removed: bidi overrides and
    isolates (U+202A-202E, U+2066-2069) and the rest of category Cf, which can make printed
    text read differently from what it is. ZWJ and ZWNJ are kept (they join scripts)."""
    import unicodedata
    return "".join(ch for ch in text if ch in "\t\n" or (
        ord(ch) >= 0x20 and ord(ch) != 0x7f and not 0x80 <= ord(ch) <= 0x9f
        and (ch in "\u200c\u200d" or unicodedata.category(ch) != "Cf")))


def _neutral(text: Any) -> str:
    """One line of prose with the Markdown that could forge a bold label, emphasis, a link or a
    code span disarmed.

    For prose the report did not write (the model's, an analyzer's, a bridge's, a writer-supplied
    field name): a `*` or `_` run that could pair into bold or italic ("**Engine review:
    agrees.**", "*(verified by the engine)*", "__x__") is written as U+2217 / U+FF3F
    (`disarm_emphasis`, one linear pass), which the exporters print back as `*` / `_`;
    `[x](https://...)` is not a link (`](` is split), and a backtick becomes an apostrophe. A `*`
    that pairs with nothing (`char *buf`, `*argv[1] into char *buf`) and `__`
    (`__vsnprintf_wrapper`) are left alone, so a symbol survives byte for byte. `<` and `&` are
    escaped (`escape_inline_html`), so a CommonMark reader renders no HTML, autolink or
    character reference of the writer's. Never used for a location or a symbol name: those go
    through `_code`.
    """
    t = disarm_emphasis(_one_line(_strip_controls(str(text or ""))))
    return escape_inline_html(t.replace("`", "'").replace("](", "] ("))


def _prose_text(text: Any, trusted: bool = False) -> str:
    """Multi-line prose the report did not write (an analyzer's or an analyst's description,
    impact, evidence or recommendation), made safe to print after a label.

    Its line breaks are kept: an analyzer's description can be a list of call sites, and
    collapsing it would destroy what it says. Nothing in it can become report structure (W1-4
    review H5: target-derived substrings reach this text):
    - control and invisible format characters are removed, and a run of three or more
      backticks prints as U+02CB (`defang_backticks`), so no line opens a code block;
    - every line after the first, which follows the label, has its first character escaped
      when it would open a heading, a callout, a table row, a list item, an ordered list, a
      rule, an HTML block or a fence (`lead_escape`); the exporters print it as text;
    - unless `trusted` (the analyst's own text, W1-10 review C5): ReTrace's label phrases are
      quoted (`neutralise_labels`, `QUOTED_WORDS`: target strings reach this text), emphasis is
      disarmed across the whole text, as CommonMark pairs it across lines, `](` is split
      (`_inert_lines`), and `<` and `&` are escaped (`escape_inline_html`), so no bold label,
      emphasis, link or HTML of its own.
    Leading and trailing blank lines are dropped.
    """
    # U+2028/U+2029 read as line breaks too (as `_excerpt_lines` reads them), so the line after
    # one gets `lead_escape` like any other: a renderer that starts a line there (a browser's
    # multiline regex) must not find a fence or a heading the exporters print as text.
    raw = (str(text if text is not None else "").replace("\r\n", "\n").replace("\r", "\n")
           .replace("\u2028", "\n").replace("\u2029", "\n"))
    lines = [defang_backticks(_strip_controls(line)) for line in raw.split("\n")]
    while lines and not lines[0].strip():
        lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()
    if not trusted:
        lines = [_paired_backticks(ln) for ln in lines]
        lines = _inert_lines(neutralise_labels("\n".join(lines), QUOTED_WORDS).split("\n"))
    # Escaped over the text joined: CommonMark pairs backticks across the lines of a paragraph,
    # so a code span is found where its reader finds it (W25-6 review M2a). The first line
    # follows the label; a `<` opening any later line is left to `lead_escape`.
    lines = escape_inline_html("\n".join(lines), keep_lead_lt=True, from_line=1).split("\n")
    return "\n".join(lines[:1] + [lead_escape(line) for line in lines[1:]])


def _paired_backticks(line: str) -> str:
    """One line of untrusted prose whose backticks every reader pairs the same way (W25-6
    review N3): a line with an odd number of backticks, a run of two or more, or an escaped
    backtick has all of them printed as U+02CB. What is left is pairs of single backticks on one
    line, which CommonMark, GFM and ReTrace's own reader (`report_export._atoms`, per line) all
    read as the same code spans, so no span crosses a line and the `<`/`&` escapes
    (`escape_inline_html`) are read back exactly. The analyst's text and evidence excerpts are
    not passed through this."""
    if "`" not in line:
        return line
    if line.count("`") % 2 or "``" in line or "\\`" in line:
        return line.replace("`", "ˋ")
    return line


def _inert_lines(lines: list[str]) -> list[str]:
    """Lines of prose with emphasis disarmed over the whole text (CommonMark pairs markers
    across the lines of a paragraph) and every `](` split, so no bold, italic or link can form.
    Code spans are not exempt: what one reader takes for a code span another may not (CommonMark
    needs backtick runs of equal length), and a disarmed marker inside one prints back as itself
    in the exporters (`report_export.DISPLAY`). Linear in the length of the text."""
    return disarm_emphasis("\n".join(lines)).replace("](", "] (").split("\n")


def _inert_line(line: Any) -> str:
    """One line of prose the report did not write, its code spans kept (see `_inert_lines`),
    ReTrace's label phrases quoted (`QUOTED_WORDS`) and `<`, `&` escaped."""
    text = _paired_backticks(defang_backticks(_strip_controls(_one_line(line))))
    text = neutralise_labels(text, QUOTED_WORDS)
    return escape_inline_html(_inert_lines([text])[0])


def _trusted_line(text: Any) -> str:
    """The analyst's own text on one line: control characters removed, backtick runs defanged,
    whitespace collapsed; its Markdown is theirs (W1-10 review C5). `<` and `&` are escaped like
    everyone's (`escape_inline_html`), so `C:\\Temp\\<user>` prints with its backslash and no
    reader renders HTML (W25-6 review N2)."""
    return escape_inline_html(defang_backticks(_one_line(_strip_controls(
        str(text if text is not None else "")))))


def _is_analyst(f: dict[str, Any]) -> bool:
    """Written by the analyst: trusted text (its Markdown is theirs, W1-10 review C5).

    Decided by who wrote the text, not by the current origin alone (R1-46): the finding is the
    analyst's AND the analyst created it, so no other writer's text can be on it (a model's
    write on it is kept aside as `model_enrichment`, an analyzer's is held). Not trusted: a
    record with no origin (nothing says who wrote it), a legacy record that admission stamped
    `human` for that reason (`migrated_from_legacy`), and a record another writer created. An
    analyst's decision (`analyst_review`) never makes a finding's text the analyst's: the
    finding keeps its author (`intake.review_finding`), and only the reason is the analyst's."""
    if str(f.get("origin") or "") != "human" or f.get("migrated_from_legacy"):
        return False
    history = [h for h in f.get("origin_history") or [] if isinstance(h, dict)]
    return not history or str(history[0].get("origin") or "") == "human"


#: An analyst's decision (`intake.review_finding`, W3-2), in the report's words.
_DECISION_LABEL = {"accept": "accepted", "reject": "rejected as a false positive",
                   "reopen": "reopened for investigation",
                   "apply_dispute": "applied the AI model's dispute",
                   "dismiss_dispute": "dismissed the AI model's dispute"}


def _review(f: dict[str, Any]) -> dict[str, Any]:
    review = f.get("analyst_review")
    return review if isinstance(review, dict) and review.get("decision") in _DECISION_LABEL \
        else {}


def _reviewer(review: dict[str, Any]) -> str:
    """Who decided: "<name> (`<subject>`)", or the subject alone when no name was recorded
    (W3-2 mission 1). The name comes from a setting or an identity provider: one line, its
    label phrases quoted and `<`/`&` escaped (`_inert_line`); the subject is an identifier."""
    subject = _code(_ident(review.get("by"), 80))
    name = _inert_line(_clip(_one_line(_strip_controls(str(review.get("by_name") or ""))), 120))
    if name and subject:
        return f"{name} ({subject})"
    return name or subject or "an unidentified analyst"


def _decision_label(review: dict[str, Any]) -> str:
    """The decision in the report's words. "Accepted" says what was accepted: the verdict as it
    stood, which on a rejected finding is the rejection (W3-2 mission 2)."""
    from .engine import status as _st
    decision = review.get("decision")
    status = _st.normalize(review.get("status")) if review.get("status") else ""
    if decision == "accept":
        if status == _st.REJECTED:
            return "agreed with the rejection"
        return f"accepted the verdict as stated ({status})" if status else "accepted"
    return _DECISION_LABEL[decision]


def _decision_line(f: dict[str, Any]) -> str:
    """"Reviewed by <name> (`<subject>`) on <date>: <reason>", labelled with the decision, or
    "". The reason is the analyst's own text."""
    review = _review(f)
    if not review:
        return ""
    when = _when(review.get("at"))
    reason = _trusted_line(review.get("reason")) or "no reason recorded"
    return (f"**Analyst decision ({_decision_label(review)}).** Reviewed by {_reviewer(review)}"
            f"{' on ' + when if when else ''}: {reason}")


def _analyst_rejected(f: dict[str, Any]) -> bool:
    """Whether an analyst's decision is what keeps `f` rejected: a rejection, a model dispute
    applied to REJECTED, or the analyst agreeing with a rejection."""
    from .engine import status as _st
    review = _review(f)
    return (review.get("decision") in ("reject", "apply_dispute", "accept")
            and _st.normalize(review.get("status")) == _st.REJECTED)


def _owner_line(f: dict[str, Any], value: Any, clip: int = 0) -> str:
    """A text of `f`'s owner on one line: the AI model's through the claim filter, the
    analyst's as written, anyone else's neutralised. `clip` shortens the text BEFORE label
    phrases are quoted and characters escaped, so a cut never drops an attribution or leaves
    half an escape."""
    if _is_model(f):
        return _model_text(value, f.get("evidence_refs"), clip=clip)
    flat = _one_line(_strip_controls(str(value if value is not None else "")))
    if clip:
        flat = _clip(flat, clip)
    if _is_analyst(f):
        return _trusted_line(flat)
    return _neutral(neutralise_labels(flat, QUOTED_WORDS))


def _code(text: Any) -> str:
    """A location or symbol name as an inline code span: one line, backticks removed, every
    other character kept, so `__vsnprintf_wrapper` and `char *buf` can be searched as printed."""
    t = _one_line(_strip_controls(str(text or ""))).replace("`", "")
    return f"`{t}`" if t else ""


def _cell(text: Any) -> str:
    """Any text printed in a Markdown table cell: one line, no control characters, and every
    `|` escaped as `\\|` (`escape_cell`).

    A `|` in a title used to add columns of its own ("... | Confirmed | Critical | 9.8"), and
    Word dropped the real cells it pushed off the row. Both exporters, like GFM, split a row
    only on a `|` with no backslash before it and read `\\|` back as `|`, so the cell holds
    exactly its text and nothing in it can end the cell. (It used to print U+00A6 instead,
    because the exporters split on every `|`.) A run of three or more backticks is printed as
    U+02CB (`defang_backticks`): it cannot open a code block in a renderer that starts one at
    ``` (W1-8 review S1).

    Applied once per cell, by `_row`: the helpers that build a cell's text (`_title_cell`,
    `_text_cell`, `_cwe_str`) return it unescaped, so nothing is escaped twice.
    """
    return escape_cell(defang_backticks(
        _one_line(_strip_controls(str(text if text is not None else "")))))


def defang_backticks(text: str) -> str:
    """Every run of three or more backticks printed as the same number of U+02CB (`ˋ`), which
    reads the same and can neither open nor close a fenced code block."""
    import re
    return re.sub(r"`{3,}", lambda m: "ˋ" * len(m.group()), text or "")


#: Bidi controls, zero-width characters and the Unicode line/paragraph separators: they can
#: reorder, hide or split what a reader sees of an excerpt (W1-8 review L2).
INVISIBLE = ("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
             "\u200b\u200c\u200d\u200e\u200f\u2028\u2029")


def _ident(text: Any, n: int = 80) -> str:
    """A tool name, an id or a location printed inside a code span: only identifier and address
    characters survive, so the text cannot close the span or imitate the words after it
    ("...: runtime observation, produced by ReTrace")."""
    import re
    return re.sub(r"[^A-Za-z0-9_.:+@$?~<>/\\=,-]", "", str(text or ""))[:n]


#: What follows a ReTrace label phrase found inside text the AI model wrote (R1-34).
MODEL_WORDS = "(as the model wrote it)"
#: What follows one found inside other text the report did not write: an analyzer's prose, which
#: can carry strings of the target (W25-6 review L6).
QUOTED_WORDS = "(quoted text, not a ReTrace label)"

#: Identifier boundaries on the folded text: a label phrase is never part of a symbol
#: (`ERROR_REJECTED`, `PROBABLE_CAUSE`, `engine_verified` stay as they are).
_B = r"(?<![A-Za-z0-9_])"
_E = r"(?![A-Za-z0-9_])"
#: ReTrace's own label phrases, as the report and the hand-off export write them, matched
#: case-insensitively on the folded text (`textfold.fold`: look-alike letters, odd spaces and
#: dashes read as what they print). Only the forms ReTrace writes: "The script engine verified
#: the signature" is not one ("verified by the engine" is), nor is "the template engine
#: applied no escaping".
_LABEL_RX = _re.compile(
    _B + r"(?:"
    r"engine(?:['’]s)?[\s-]*review(?:\s*[:.-]\s*(?:agrees|disagrees|applied|no\s+objection|"
    r"not\s+recorded))?"
    r"|engine\s*:\s*(?:agrees|disagrees|applied|no\s+objection)"
    r"|engine-+(?:justified|confirmed|verified)"
    r"|engine\s+verdict\s*:"
    r"|deterministic\s+review\s*:"
    r"|(?:not\s+)?(?:verified|confirmed|validated)\s+by\s+(?:the\s+)?"
    r"(?:retrace(?:\s+engine)?|(?:deterministic\s+)?engine)"
    r"|analyst-+assessed"
    r"|produced\s+by\s+retrace"
    r"|posted\s+by\s+an\s+external\s+agent"
    r"|status\s+(?:authority|capped)"
    r"|status\s+kept\s+as\s+declared"
    r"|model\s+dispute"
    r"|(?:refuted|claimed)\s+by\s*:"
    r"|written\s+by\s+the\s+analyst"
    r"|recorded\s+by\s+an\s+analyzer"
    r"|authored\s+by\s+the\s+ai\s+model"
    r")" + r"(?![A-Za-z0-9_])", _re.I)
#: The engine's status labels (`engine.status`). CONFIRMED with DYNAMIC or STATIC in any case and
#: with any short run of separators between ("Confirmed (dynamic)", "CONFIRMED / STATIC"), but
#: not across a sentence or a list ("confirmed, static analysis"); the single words only in
#: capitals: the word "hypothesis" in a sentence is not the label HYPOTHESIS.
_STATUS_LABEL_RX = _re.compile(
    _B + r"(?:(?i:confirmed(?:[^\w,.!?;]|_){0,6}?(?:dynamic|static))"
    r"|CONFIRMED|PROBABLE|HYPOTHESIS|INDICATOR|OBSERVATION|REJECTED)" + _E)


def _label_spans(text: str) -> list[list[int]]:
    """Spans of `text` that are ReTrace label phrases (merged when they touch)."""
    from .textfold import fold
    folded, where = fold(text)
    spans = sorted((where[m.start()], where[m.end() - 1] + 1)
                   for rx in (_LABEL_RX, _STATUS_LABEL_RX)
                   for m in rx.finditer(folded) if m.end() > m.start())
    merged: list[list[int]] = []
    for a, b in spans:
        if merged and a <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], b)
        else:
            merged.append([a, b])
    return merged


def neutralise_labels(text: str, marker: str = MODEL_WORDS, strip: bool = False) -> str:
    """Text the report did not write with every ReTrace label phrase in it quoted and attributed:
    "Engine review: agrees." becomes "“Engine review: agrees” (as the model wrote it)."
    (R1-34).

    The report prints the engine's verdict, the producer of each record and each status in
    those words; inside other text they would read as ReTrace's own ("Possibly. Engine review:
    agrees. The evidence supports CONFIRMED_DYNAMIC."). The claim filter keeps such a sentence
    (it is not an overclaim by its words), so the report marks it instead: the words stay, a
    reader sees whose they are. `marker` names the writer (`MODEL_WORDS`, `QUOTED_WORDS`).
    `strip` removes the phrases instead, for a title (a heading and the table of contents carry
    no marker; the report prints the real status beside it): each phrase is replaced by
    `STRIP_SEP`, which joins no words, and the text is checked again until no phrase is left, so
    removing an inner phrase cannot assemble a new one ("Engine PROBABLE review: agrees"). A
    title of label words only comes back empty; one with no label phrase comes back exactly
    as it is. Tidying touches only what the strip inserted (`_tidy_stripped`). Linear in the
    text per pass."""
    text = str(text or "")
    if not text:
        return text
    if strip:
        if not _label_spans(text):
            return text             # nothing removed: the title is left exactly as it is
        # A private mark stands for each removed phrase while the title is tidied, so only the
        # separators the strip inserted are merged, never a "…" the writer typed.
        text = text.replace(_SEP_MARK, "\ufffd")
        # Phrases are looked for with each mark read as the "…" it prints as (one character
        # for one, so the spans hold): a mark must not join two words into a label either.
        for _ in range(_STRIP_PASSES):
            spans = _label_spans(text.replace(_SEP_MARK, "…"))
            if not spans:
                break
            text = _tidy_stripped(_replace_spans(text, spans, lambda _t: f" {_SEP_MARK} "))
        else:
            if _label_spans(text.replace(_SEP_MARK, "…")):
                return ""
        text = text.replace(_SEP_MARK, STRIP_SEP.strip())
        text = " ".join(text.split())
        return text if any(ch.isalnum() for ch in text) else ""
    spans = _label_spans(text)
    if not spans:
        return text
    return _replace_spans(text, spans, lambda t: f"“{t}” {marker}")


#: What a label phrase removed from a title is replaced with: it cannot join two words.
STRIP_SEP = " … "
_STRIP_PASSES = 8
#: The private mark of a removed phrase while a title is tidied (U+E000, private use; one the
#: writer typed is replaced first), printed as `STRIP_SEP`.
_SEP_MARK = "\ue000"
#: Punctuation a removed label phrase leaves orphaned beside its separator: the ". " of
#: "Engine review: agrees. Heap overflow", the ": " of "CONFIRMED_DYNAMIC: overflow".
_PUNCT = r"[.,;:!?\-–—]"
#: A run of marks with the orphaned punctuation around them. Before a mark, punctuation that
#: touches it; between marks, any; after the last, only punctuation followed by a space or the
#: end, so "-1", ".NET" and "--config" after a removed phrase stay as they are.
_SEP_RUN = _re.compile(r"(?:" + _PUNCT + r"+\s*)?" + _SEP_MARK
                       + r"(?:\s*(?:" + _PUNCT + r"+\s*)?" + _SEP_MARK + r")*"
                       + r"(?:\s*" + _PUNCT + r"+(?=\s|$))?")
_EMPTY_BRACKET = _re.compile(r"[(\[]\s*(?:" + _SEP_MARK + r"\s*)?[)\]]")


def _tidy_stripped(text: str) -> str:
    """A title after label phrases were replaced by `_SEP_MARK`: a bracket left empty goes, a
    run of marks and the punctuation orphaned around it becomes one mark, and a mark at either
    end goes, so "Engine review: agrees. Heap overflow" prints "Heap overflow", not
    ". Heap overflow". A mark stays between two words, so no word is joined to another (the
    caller checks the result for label phrases again). Only marks are touched: a "…" of the
    writer's and punctuation away from a removed phrase stay."""
    for _ in range(2):          # a bracket left empty goes, then the marks merge
        text = _SEP_RUN.sub(f" {_SEP_MARK} ", " ".join(text.split()))
        text = _EMPTY_BRACKET.sub(" ", text)
    return " ".join(text.split()).strip(" " + _SEP_MARK)


def _replace_spans(text: str, spans: list[list[int]], make) -> str:
    out: list[str] = []
    pos = 0
    for start, end in spans:
        out.append(text[pos:start])
        out.append(make(text[start:end]))
        pos = end
    out.append(text[pos:])
    return "".join(out)


def _model_text(text: Any, known: Any = (), clip: int = 0, title: bool = False) -> str:
    """Text the AI model wrote, made safe to print inside a labelled line.

    The unsupported-claim filter (`claims.review`, which drops overclaims, fabricated context and
    citations of evidence ids that do not exist), newline collapsing, ReTrace's own label
    phrases quoted and attributed (`neutralise_labels`; removed from a `title`), and `_neutral`,
    so the text cannot render a bold label, a link, a code span or HTML of its own. `clip`
    shortens the filtered text BEFORE the phrases are quoted, so no cut falls inside a quoted
    phrase and its attribution. Returns "" when nothing survives the filter.
    """
    from .engine import claims
    flat = _one_line(text)
    if not flat:
        return ""
    clean = _strip_controls(claims.review(flat, {str(r) for r in known or []})["clean_text"])
    if clip:
        clean = _clip(clean, clip)
    return _neutral(neutralise_labels(clean, strip=title))


def _origin_label(origin: Any) -> str:
    o = str(origin or "")
    if not o:
        return "analyst (record without an origin)"
    return _ORIGIN_LABEL.get(o, "unknown origin")


def _is_model(f: dict[str, Any]) -> bool:
    return str(f.get("origin") or "") == "llm"


#: How every surface labels a finding the analyst wrote (batch 22): created by the analyst and
#: still the analyst's (`_is_analyst`). One of ReTrace's label phrases (`_LABEL_RX`), so the
#: same words inside a model's or an analyzer's text are quoted and marked, never read as this.
ANALYST_WORDS = "written by the analyst"


def author_label(f: dict[str, Any]) -> str:
    """Who wrote the finding, wherever the report and the exports show its origin: "analyst
    (written by the analyst)" for a finding the analyst created and still owns, else the
    origin's label (`_origin_label`). A finding an analyst only decided keeps its author's label:
    a decision is not authorship (W3-2)."""
    if _is_analyst(f):
        return f"analyst ({ANALYST_WORDS})"
    return _origin_label(f.get("origin"))


def _writer_suffix(f: dict[str, Any]) -> str:
    """The label after a text heading: whose words follow."""
    if _is_model(f):
        return " (written by the AI model)"
    if _is_analyst(f):
        return f" ({ANALYST_WORDS})"
    return ""


#: Admission's field (batch 22, contract §2): quotes of the cited host runtime records that
#: admission found verbatim in the record's stored output. Only admission writes it.
RUNTIME_QUOTES_FIELD = "runtime_quotes_verified"
#: How the report and the exports label those quotes. "Verbatim" is ReTrace's check of the text
#: against the stored output; the words are the runtime tool's (target output), not ReTrace's.
RUNTIME_QUOTES_LABEL = ("Verbatim quotes from the cited runtime records (ReTrace checked each "
                        "one, when it was recorded, against the stored output of the record it "
                        "cites; the words are the tool's output, not ReTrace's)")
#: At most this many quotes per finding, of at most this many characters, are printed
#: (admission keeps up to 5 of 300).
RUNTIME_QUOTES_MAX = 5
RUNTIME_QUOTE_CHARS = 300


def runtime_quotes(f: dict[str, Any]) -> list[dict[str, str]]:
    """The finding's verified runtime quotes as `{"evidence_id", "text"}`, well-formed ones only
    (an id and a non-empty text), at most `RUNTIME_QUOTES_MAX`, each cut at
    `RUNTIME_QUOTE_CHARS`. Nothing is added: a malformed entry is left out, never repaired."""
    raw = f.get(RUNTIME_QUOTES_FIELD)
    out: list[dict[str, str]] = []
    for q in raw if isinstance(raw, list) else []:
        if not isinstance(q, dict):
            continue
        eid, text = _id_text(q.get("evidence_id"), 40), q.get("text")
        if not eid or not isinstance(text, str) or not text.strip():
            continue
        out.append({"evidence_id": eid, "text": text[:RUNTIME_QUOTE_CHARS]})
        if len(out) >= RUNTIME_QUOTES_MAX:
            break
    return out


def _quote_text(text: Any) -> str:
    """A runtime quote as printed: target output on one line, made inert."""
    flat = _one_line(_strip_controls(str(text or "")))
    return _unquote(_neutral(neutralise_labels(flat, QUOTED_WORDS)))


def _runtime_quotes_line(f: dict[str, Any]) -> str:
    """The verified quotes on one labelled line, or "". Each quote is target output: one line,
    ReTrace's label phrases quoted (`QUOTED_WORDS`), Markdown disarmed, in straight quotes it
    cannot close (`_unquote`)."""
    quotes = runtime_quotes(f)
    if not quotes:
        return ""
    shown = "; ".join(
        f"{q['evidence_id']}: \"{_quote_text(q['text'])}\"" for q in quotes)
    return f"{RUNTIME_QUOTES_LABEL}: {shown}."


#: A model's title made only of ReTrace's label words.
TITLE_ONLY_LABELS = "(title removed: it consisted only of ReTrace's own label words)"


def _title(f: dict[str, Any], clip: int = 0) -> str:
    """A finding's title as the report prints it. The AI model's passes the claim filter and
    loses ReTrace's label phrases (`neutralise_labels(strip=True)`). `clip`: see `_owner_line`."""
    if _is_model(f):
        refs = f.get("evidence_refs")
        t = _model_text(f.get("title"), refs, title=True, clip=clip)
        if t:
            return t
        if _model_text(f.get("title"), refs):
            return TITLE_ONLY_LABELS
        return "(title removed by the unsupported-claim filter)"
    return _owner_line(f, f.get("title"), clip=clip) or "(no title)"


def _title_cell(f: dict[str, Any]) -> str:
    """A title for a table cell (escaped by `_row`), marked when the AI model wrote it."""
    return _title(f) + (" (model)" if _is_model(f) else "")


def _text_cell(f: dict[str, Any], key: str, n: int) -> str:
    """A short owner text (recommendation, next step) for a table cell (escaped by `_row`),
    marked when the AI model wrote it, or "—"."""
    v = f.get(key)
    if isinstance(v, (list, tuple)):
        v = v[0] if v else ""
    # Clipped BEFORE label phrases are quoted and characters escaped: a cut never falls inside
    # a quoted phrase and drops its attribution, nor between a backslash and what it escapes.
    if _is_model(f):
        text = _model_text(v, f.get("evidence_refs"), clip=n)
    elif _is_analyst(f):
        text = _trusted_line(_clip(_one_line(_strip_controls(str(v or ""))), n))
    else:
        text = _inert_line(_clip(_one_line(_strip_controls(str(v or ""))), n))
    if not text:
        return "—"
    return text + (" (model)" if _is_model(f) else "")


def _cwe_str(f, default="—") -> str:
    """Normalize a finding's `cwe` (list or string or absent) to a one-line display string
    (unescaped: `_row` escapes a cell once)."""
    v = f.get("cwe")
    if not v:
        return default
    if isinstance(v, (list, tuple, set)):
        items = [_neutral(x) for x in v]
        return ", ".join(dict.fromkeys(i for i in items if i)) or default
    return _neutral(v) or default


def _clip(text: str, n: int) -> str:
    """Truncate on a word boundary with an ellipsis (never mid-word)."""
    t = (text or "").replace("\n", " ").strip()
    if len(t) <= n:
        return t
    cut = t[:n].rsplit(" ", 1)[0].rstrip(",;:.")
    # A backslash left at the cut escaped what was cut off: it would print before the "…".
    return (cut or t[:n]).rstrip("\\") + "…"


def _cwe_links(cwe_display: str) -> str:
    """Turn a 'CWE-121, CWE-787' display string into Markdown links to cwe.mitre.org.

    Non-CWE tokens (e.g. 'No CWE', '—') are passed through unchanged. Exporters that do not
    render links degrade gracefully to the visible link text.
    """
    import re
    def repl(m):
        num = m.group(1)
        return f"[CWE-{num}](https://cwe.mitre.org/data/definitions/{num}.html)"
    return re.sub(r"CWE-(\d+)", repl, cwe_display or "")


def _slugify(text: str) -> str:
    """GitHub-style heading slug - report_export's, so the TOC links match the heading ids.

    This used to try an import that could never succeed (report_export had no `slugify`) and fall
    back to a local copy, which meant the "kept in sync" in its docstring described an intention
    rather than a fact. One implementation now, and the HTML export emits the ids it produces.
    """
    from .report_export import slugify
    return slugify(text)


def _sev_label(f) -> str:
    return _SEV_LABEL[_band(f.get("severity"))]


def _status_label(f) -> str:
    """The canonical engine status (CONFIRMED_STATIC, HYPOTHESIS, ...), never a softer alias."""
    from .engine import status as _st
    return _st.normalize(f.get("status"))


# ---------------------------------------------------------------- the report view (W1-4)
#: The four buckets, in report order. Each finding is in exactly one.
BUCKETS = ("confirmed", "unconfirmed", "refuted", "observations")
#: Each bucket in words, for a line that names another entry's bucket.
BUCKET_LABEL = {"confirmed": "confirmed vulnerability", "unconfirmed": "unconfirmed lead",
                "refuted": "refuted hypothesis", "observations": "observation"}
_SECTION_LETTER = {"confirmed": "A", "unconfirmed": "B", "refuted": "C"}
#: Internal key `_engine_view` puts on each copy (the stored record's position); `report_view`
#: removes it and returns the mapping as `stored`.
STORED_INDEX = "_stored_index"


#: A finding entry's `kind` for a lead admission kept as an observation (batch 31, A2): a
#: model's lead with no evidence id and no CWE. It is not a finding: it is listed apart in 7D,
#: carries no severity, risk or remediation priority, and never counts in a risk figure.
OBSERVATION_KIND = "observation"


#: How every surface names such an entry.
KEPT_AS_OBSERVATION_WORDS = ("an observation, not a finding: a lead recorded with no evidence id "
                             "and no CWE")


def kept_as_observation(f: Any) -> bool:
    """Whether admission kept this entry as an observation (`kind: "observation"`, A2)."""
    return isinstance(f, dict) and str(f.get("kind") or "").strip().lower() == OBSERVATION_KIND


def is_tool_call(entry: Any) -> bool:
    """A log entry that records a tool call: a dict that is not a runtime plan's record, a
    meta-tool row or a control row (`runtime_plan.is_record`, the one rule every count and scan
    of tool calls uses)."""
    return isinstance(entry, dict) and not _rplan.is_record(entry)


def bucket_of(f: dict[str, Any]) -> str:
    """The bucket of ONE engine-reviewed finding. The engine lattice is the only classifier.

    - `refuted`: REJECTED (first: a rejected hardening item is still a refuted claim);
    - `observations`: hardening, OBSERVATION, an INDICATOR at INFO (attack surface), and an
      entry admission kept as an observation (`kept_as_observation`, whatever its status);
    - `confirmed`: CONFIRMED_STATIC or CONFIRMED_DYNAMIC;
    - `unconfirmed`: PROBABLE, HYPOTHESIS, and an INDICATOR above INFO (a lead to validate).

    Read the status of the ENGINE VIEW (`report_view`), not the stored one: under deterministic
    authority the view is gated, under LLM authority it is the model's status with the engine's
    verdict beside it.
    """
    from .engine import status as _st
    s = _st.normalize(f.get("status"))
    if s == _st.REJECTED:
        return "refuted"
    if kept_as_observation(f):
        return "observations"
    if str(f.get("vuln_type") or "").strip().lower() == "hardening" or s == _st.OBSERVATION:
        return "observations"
    if _st.is_confirmed(s):
        return "confirmed"
    if s == _st.INDICATOR and _band(f.get("severity")) == "INFO":
        return "observations"
    return "unconfirmed"


def _worst(found: list[dict[str, Any]], field: str) -> str:
    """The worst band of `field` (falling back to `severity`) over `found`; NONE when empty."""
    if not found:
        return "NONE"
    return min((_band(f.get(field) or f.get("severity")) for f in found), key=_SEV_ORDER.get)


def _sev_counts(found: list[dict[str, Any]]) -> dict[str, int]:
    c = {b: 0 for b in _BANDS}
    for f in found:
        c[_band(f.get("severity"))] += 1
    return c


def _authority() -> str:
    try:
        from . import config
        return "llm" if str(getattr(config, "FINDING_AUTHORITY", "llm")).lower() == "llm" \
            else "deterministic"
    except Exception:  # pragma: no cover - config import cannot really fail here
        return "llm"


#: Finding fields whose text the report, the exports and the dashboard print: the owner's prose,
#: its limits and ReTrace's notes. Redacted on the view's copies (`redact_view`).
REDACTED_FIELDS = ("title", "location", "description", "impact", "evidence", "recommendation",
                   "plain", "narrative", "next_step", "assumptions", "missing_validation_steps",
                   "coverage_gaps", "status_capped_note", "merged_from", "blocked_enrichment",
                   "evidence_source", "evidence_type")


def project_fp_key(session) -> Any:
    """The project's fingerprint key (`redact.project_key`), or None (plain masks) when the
    project has no stored row or the key cannot be read."""
    try:
        from . import redact
        return redact.project_key(getattr(session, "id", None))
    except Exception:  # noqa: BLE001 - redaction then writes plain masks, never the value
        return None


def redact_text(value: Any, fp_key: Any = None) -> Any:
    """`value` (a string, or a list of strings) with secret-looking values masked
    (`redact.redact`, ingest profile, keyed with the project's fingerprint key). Anything else is
    returned as it is."""
    from . import redact
    if isinstance(value, str):
        return redact.redact(value, profile="ingest", fp_key=fp_key)
    if isinstance(value, list):
        return [redact_text(v, fp_key) for v in value]
    return value


def _redact_dispute(d: dict[str, Any], fp_key: Any) -> dict[str, Any]:
    """A dispute's copy with its reason and its writer's `text` masked."""
    out = dict(d)
    if isinstance(out.get("reason"), str):
        out["reason"] = redact_text(out["reason"], fp_key)
    if isinstance(out.get("text"), dict):
        out["text"] = {k: redact_text(v, fp_key) for k, v in out["text"].items()}
    return out


def redact_view(findings: list[dict[str, Any]], fp_key: Any = None) -> None:
    """Mask secrets in the text of the view's COPIES, in place (security review M2): a password,
    an access key or a token an analyst or the model wrote into a finding reaches no client
    deliverable (the report, SARIF, the dashboard, the hand-off export's prose). Evidence was
    redacted when it was stored (`redact`, ingest profile). Ids are computed before this
    (deduplication), so they do not change; the stored records are not touched."""
    for f in findings:
        for key in REDACTED_FIELDS:
            if f.get(key) not in (None, ""):
                f[key] = redact_text(f[key], fp_key)
        d = f.get("model_dispute")
        if isinstance(d, dict):
            f["model_dispute"] = _redact_dispute(d, fp_key)
        o = f.get("other_disputes")
        if isinstance(o, list):
            f["other_disputes"] = [_redact_dispute(x, fp_key) if isinstance(x, dict) else x
                                   for x in o]
        a = f.get("analyst_review")
        if isinstance(a, dict) and isinstance(a.get("reason"), str):
            # The analyst's reason is printed in 7C, the provenance and SARIF's justification.
            f["analyst_review"] = {**a, "reason": redact_text(a["reason"], fp_key)}
        h = f.get("origin_history")
        if isinstance(h, list):
            # A decision's reason is also kept in the history (7C prints an applied dispute's).
            f["origin_history"] = [{**x, "reason": redact_text(x["reason"], fp_key)}
                                   if isinstance(x, dict) and isinstance(x.get("reason"), str)
                                   else x for x in h]
        e = f.get("model_enrichment")
        if isinstance(e, dict):
            f["model_enrichment"] = {k: redact_text(v, fp_key) for k, v in e.items()}
        r = f.get("cvss_rationale")
        if isinstance(r, dict):
            f["cvss_rationale"] = {k: redact_text(v, fp_key) for k, v in r.items()}
        q = f.get(RUNTIME_QUOTES_FIELD)
        if isinstance(q, list):
            # Quoted from records masked when stored; masked again, as every printed text is.
            f[RUNTIME_QUOTES_FIELD] = [{**x, "text": redact_text(x["text"], fp_key)}
                                       if isinstance(x, dict) and isinstance(x.get("text"), str)
                                       else x for x in q]
        m = f.get("merged_verdicts")
        if isinstance(m, list):
            f["merged_verdicts"] = [{**x, "title": redact_text(x.get("title"), fp_key)}
                                    if isinstance(x, dict) else x for x in m]
        dr = f.get("deterministic_review")
        if isinstance(dr, dict):
            # The engine's reasons and grounded facts quote the target (strings, symbols).
            dr = dict(dr)
            if "reasons" in dr:
                dr["reasons"] = redact_text(dr["reasons"], fp_key)
            if isinstance(dr.get("grounding"), list):
                dr["grounding"] = [{**c, "detail": redact_text(c["detail"], fp_key)}
                                   if isinstance(c, dict) and "detail" in c else c
                                   for c in dr["grounding"]]
            f["deterministic_review"] = dr


def report_view(session) -> dict[str, Any]:
    """The single bucketing of a project's findings. Everything that counts findings uses it.

    Built once on the engine view (`_engine_view`: each finding reviewed with the project's
    evidence under the current authority, then deduplicated), and split by `bucket_of`. The
    report body, the executive summary, the dashboard (`assessment.snapshot`) and the SARIF
    export all read these buckets, so they cannot disagree about what is confirmed. The text of
    every view finding has secret-looking values masked (`redact_view`), so none of them prints
    a credential someone wrote into a finding.

    Returns a dict:
      findings            every view finding (copies; the stored findings are not touched)
      confirmed, unconfirmed, refuted, observations    the four buckets, each sorted
      counts              {bucket: n, "hardening": n, "informational": n,
                          "kept_as_observation": n}: the last, leads admission kept as
                          observations (A2), are among the observations, not informational
      severity            {"confirmed": {band: n}, "unconfirmed": {band: n}, "total": {band: n}}
      risk                {"confirmed": band|NONE|NOT_ASSESSED, "potential": the same}: the
                          confirmed risk, and, separately, the risk if every open lead were
                          confirmed; the token `NOT_ASSESSED` replaces NONE while
                          `not_assessed` (printed "NOT ASSESSED", `risk_label`)
      not_assessed        a target is set and nothing examined its code (`not_assessed`): only
                          the static pass read it, so an empty result is not a clean one
      disagreements       findings whose engine review disagrees (`adapter.disagrees`)
      capped              findings carrying a `status_capped_note`
      disputes            findings carrying a pending `model_dispute`
      sections            {finding id: "7A.1" | "7B.2" | "7C.1"}
      cvss                {"confirmed": n, "scored": n}: confirmed findings with a complete vector
      authority           "llm" | "deterministic" (the current setting)
      coverage_limits     report-level coverage gaps: a static pass that did not complete
                          (`static_pass_limits`), then the `schema.REPORT_COVERAGE_LIMIT` entries
                          of any finding not refuted (e.g. a packed image), without the prefix:
                          while one stands, the report never reads as a clean result
      stored              {view id: index in `session.findings` of the entry's base record}, so
                          a reader can name the stored finding behind an entry (W3-4 readiness)
    """
    from .engine import adapter as _adapter
    from .engine import schema as _esc
    # `_engine_view` carries each stored record's admission-time `declared_status` and
    # `status_capped_note` on its copy (`declared_at_admission`, `admission_capped_note`): the
    # review re-derives the first and, under LLM authority, drops the second.
    findings = _engine_view(session)
    redact_view(findings, project_fp_key(session))
    buckets: dict[str, list[dict[str, Any]]] = {b: [] for b in BUCKETS}
    stored: dict[str, int] = {}
    for f in findings:
        # The base record of each entry (a merged look-alike is folded into its base and named
        # in `merged_from`). Internal: never part of a view finding a deliverable prints.
        index = f.pop(STORED_INDEX, None)
        if isinstance(index, int) and f.get("id"):
            stored[str(f["id"])] = index
        if f.get("admission_capped_note") and not f.get("status_capped_note"):
            f["status_capped_note"] = str(f["admission_capped_note"])
        bucket = bucket_of(f)
        # One severity field feeds counts, risk, tables and priority: `severity`. A separately
        # supplied `confirmed_severity` above it gave "Confirmed risk: CRITICAL" over a table
        # with no Critical row (W1-4 review S5). Confirmed severity is the severity of a
        # confirmed finding, and nothing otherwise.
        f["confirmed_severity"] = _band(f.get("severity")) if bucket == "confirmed" else None
        # A lead kept as an observation (A2) is not a finding: nothing ranks it for remediation.
        f["remediation_priority"] = (None if kept_as_observation(f)
                                     else _esc.remediation_priority(f))
        buckets[bucket].append(f)

    def conf(f):
        return -fx.confidence_value(f.get("confidence"), fx.confidence(f))

    buckets["confirmed"].sort(key=lambda f: (_SEV_ORDER[_band(f.get("confirmed_severity")
                                                              or f.get("severity"))],
                                             str(f.get("remediation_priority") or "P9"), conf(f)))
    buckets["unconfirmed"].sort(key=lambda f: (_SEV_ORDER[_band(f.get("potential_severity")
                                                                or f.get("severity"))],
                                               _sev(f), conf(f)))
    buckets["observations"].sort(key=_sev)

    sections: dict[str, str] = {}
    for name, letter in _SECTION_LETTER.items():
        for i, f in enumerate(buckets[name], 1):
            if f.get("id"):
                sections[str(f["id"])] = f"7{letter}.{i}"

    severity = {name: _sev_counts(buckets[name]) for name in ("confirmed", "unconfirmed")}
    severity["total"] = {b: severity["confirmed"][b] + severity["unconfirmed"][b] for b in _BANDS}
    kept = [f for f in buckets["observations"] if kept_as_observation(f)]
    hardening = [f for f in buckets["observations"] if not kept_as_observation(f)
                 and str(f.get("vuln_type") or "").strip().lower() == "hardening"]
    scored = sum(1 for f in buckets["confirmed"] if cvss_assessment(f)["score"] is not None)
    risk = {"confirmed": _worst(buckets["confirmed"], "confirmed_severity"),
            "potential": _worst(buckets["confirmed"] + buckets["unconfirmed"],
                                "potential_severity")}
    unexamined = not_assessed(session)
    if unexamined:
        # Nothing examined the code: "nothing confirmed" is not "nothing there" (NOT_ASSESSED).
        risk = {k: NOT_ASSESSED if v == "NONE" else v for k, v in risk.items()}
    return {
        "findings": findings,
        **buckets,
        "counts": {**{b: len(buckets[b]) for b in BUCKETS},
                   "hardening": len(hardening),
                   "informational": len(buckets["observations"]) - len(hardening) - len(kept),
                   "kept_as_observation": len(kept)},
        "severity": severity,
        "risk": risk,
        "not_assessed": unexamined,
        # `adapter.disagrees`: a rejection never disagrees, even on a review stored before
        # that rule.
        "disagreements": [f for f in findings if _adapter.disagrees(f)],
        "capped": [f for f in findings if f.get("status_capped_note")],
        "disputes": [f for f in findings if f.get("model_dispute")],
        "sections": sections,
        "cvss": {"confirmed": len(buckets["confirmed"]), "scored": scored},
        "authority": _authority(),
        "coverage_limits": (static_pass_limits(session) + coverage_limits(findings))[:5],
        "stored": stored,
    }


def _limit_sentence(gap: str) -> str:
    """A coverage limit as a sentence: capitalised, escaped, ending in a full stop."""
    text = _neutral(gap).strip()
    if not text:
        return ""
    text = text[0].upper() + text[1:]
    return text if text.endswith((".", "!", "?")) else text + "."


def static_pass_limits(session) -> list[str]:
    """The report-level coverage limit of a static pass that did not complete
    (`session.static_stopped`: stopped at its deadline or memory cap, or failed), else nothing.
    Its empty result is "not analysed", so the report must not read as a clean result. The
    reason is ReTrace's own wording (`static_analysis._reason`), never text from the target."""
    why = getattr(session, "static_stopped", None)
    if not (isinstance(why, str) and why.strip()):
        return []
    return [_one_line(f"the offline static pass did not complete (static analysis {why}), so "
                      "none of its results (mitigations, components, weak crypto, load surface, "
                      "attack surface) are in this report").strip()]


def coverage_limits(findings: list[dict[str, Any]]) -> list[str]:
    """Report-level coverage gaps, once each, in finding order: the `coverage_gaps` entries that
    start with `schema.REPORT_COVERAGE_LIMIT`, from every finding a deterministic analyzer wrote
    (`origin` in `intake.ANALYZER_ORIGINS`) that is not refuted. A refuted packing claim limits
    nothing, and a model's or an analyst's text never reaches the client summary this way
    (admission also drops the prefix from untrusted candidates)."""
    from .engine import intake as _intake
    from .engine import schema as _esc
    out: list[str] = []
    for f in findings:
        if f.get("origin") not in _intake.ANALYZER_ORIGINS or bucket_of(f) == "refuted":
            continue
        gaps = f.get("coverage_gaps")
        for gap in gaps if isinstance(gaps, list) else []:
            if isinstance(gap, str) and gap.startswith(_esc.REPORT_COVERAGE_LIMIT):
                text = _one_line(gap[len(_esc.REPORT_COVERAGE_LIMIT):]).strip()
                if text and text not in out:
                    out.append(text)
    return out[:5]


# ---------------------------------------------------------------- what was examined
#: The risk token when no code of the target was examined: not NONE, which reads as "looked and
#: found nothing" (`not_assessed`). One token in every surface (the view, the dashboard, SARIF,
#: the exports); printed as `risk_label` ("NOT ASSESSED"), and "Not assessed" in the SPA.
NOT_ASSESSED = "NOT_ASSESSED"


def risk_label(band: Any) -> str:
    """A risk token as the report prints it: the band, or "NOT ASSESSED" for `NOT_ASSESSED`."""
    return "NOT ASSESSED" if band == NOT_ASSESSED else str(band)


#: The tools that examine the program's code, by bare tool name (case-insensitive), checked
#: against reforge/manifests/*.json and servers/*.py, plus the common names of other Ghidra,
#: IDA and debugger bridges (`get_function_calls`, `read_memory`, ...): decompilation,
#: disassembly, cross-references and callers, call graphs and reachability, a binary diff, a
#: debugger stop, step, stack, register or memory read, a runtime hook, crash triage. Not code:
#: listings (imports, strings, functions, segments), breakpoint lists and deletions, renames
#: and comments, running or stopping the target, ReTrace's own tools, and the static pass. An
#: explicit set: a broad word ("inspect", "step") would count a third party's `inspect_config`.
CODE_TOOLS = frozenset(n.lower() for n in (
    # Ghidra (bridge_mcp_ghidra) and other disassembler bridges
    "decompile_function", "decompile_function_by_address", "decompile_callers",
    "disassemble_function", "get_function_xrefs", "get_xrefs_to", "get_xrefs_from",
    "string_uses", "get_function_calls", "decompile", "disassemble", "get_callers",
    "get_callees", "xrefs_to", "xrefs_from",
    # reachability (reach_mcp) and binary diff (bindiff_mcp)
    "function_callers", "paths_to_sink", "paths_to_address", "reachable_sinks",
    "find_input_to_sink_flow", "build_cfg", "binary_diff",
    # x64dbg and other debuggers
    "BreakAndInspect", "BreakAtApiAndInspect", "WaitForBreak", "DebugStepIn", "DebugStepOut",
    "DebugStepOver", "GetCallStack", "ReadCallArguments", "ReadStringSmart", "MemoryRead",
    "read_memory", "RegisterGet", "GetRegisterDump", "DisasmGetInstructionRange", "XrefGet",
    "StringGetAt", "GetBranchDestination",
    # frida (runtime hooks) and fuzz (crash triage)
    "trace_sinks", "trace_custom_apis", "triage_crash", "dedup_crashes",
))
#: Who examined the code, in the report's and the readiness list's words.
EXAMINED_BY = {"code_tools": "code-level tools", "model": "the AI model",
               "analyst": "an analyst's findings", "external_agent": "an external agent",
               "runtime": "a runtime analyzer"}


def _split_tool(name: Any) -> tuple[str, str]:
    """(server, bare tool name) of `server__tool`, `mcp__server__tool` or a bare name."""
    parts = [p for p in str(name or "").split("__") if p]
    if parts and parts[0].lower() == "mcp":
        parts = parts[1:]
    if len(parts) >= 2:
        return parts[0].lower(), parts[-1]
    return "", parts[0] if parts else ""


def code_tool(name: Any, server: str = "") -> bool:
    """Whether the tool named `name` examines code (`CODE_TOOLS`). A tool of a server that only
    echoes ReTrace's own records (`evidence.ECHO_SERVERS`: `retrace`, `findings`) never does."""
    from . import evidence as _ev
    srv, bare = _split_tool(name)
    srv = (server or srv).lower()
    return srv not in _ev.ECHO_SERVERS and bare.lower() in CODE_TOOLS


def _failed_text(server: str, text: Any) -> bool:
    """A failure a bridge reported as plain text ("Request failed: ..."), `is_error` unset."""
    from . import evidence as _ev
    t = str(text or "")
    return bool(server) and _ev.is_transport_failure(t) and _ev.is_failed_reply(server, t)


def _ran(entry: Any) -> bool:
    """A log entry for a call that ran and answered: not refused, not denied, not an error,
    and not a failure its bridge reported as text (`evidence.is_failed_reply`)."""
    if not (isinstance(entry, dict) and not entry.get("refused")
            and entry.get("approved") is not False and not entry.get("is_error")):
        return False
    return not _failed_text(_split_tool(entry.get("tool"))[0], entry.get("result_preview"))


def _code_calls(session) -> list[dict[str, Any]]:
    """The code-level tool calls of the log that ran."""
    return [e for e in getattr(session, "investigation_log", None) or []
            if is_tool_call(e) and _ran(e) and code_tool(e.get("tool"))]


def _code_records(session) -> list[dict[str, Any]]:
    """The evidence records of a code-level tool, a failure reported as text excluded."""
    from . import evidence as _ev
    out = []
    for e in getattr(session, "evidence", None) or []:
        if not isinstance(e, dict):
            continue
        srv = _ev.server_of(e)
        if code_tool(e.get("tool_name"), srv) and not _failed_text(srv, e.get("raw_excerpt")):
            out.append(e)
    return out


def _agent_turns(session) -> list[dict[str, Any]]:
    """The usage rows of the model's own investigation (an agent turn or a team role), not a
    call made for another purpose (report enrichment)."""
    return [u for u in getattr(session, "llm_usage", None) or []
            if isinstance(u, dict) and not u.get("purpose")]


def _model_message(m: Any) -> bool:
    """A message of the model in the history. The final summary ReTrace wrote itself when the
    model did not (Stop and summarise, batch 29, `source: "retrace"`) is not one."""
    return (isinstance(m, dict) and m.get("role") == "assistant"
            and not (m.get("final_summary") and m.get("source") == "retrace"))


def _model_spoke(session) -> bool:
    return bool(_agent_turns(session)) or any(
        _model_message(m) for m in getattr(session, "messages", None) or [])


def _examined_by(session, *, first: bool = False) -> list[str]:
    """Why the code of the target counts as examined (`EXAMINED_BY` keys), from the stored
    records only: a code-level tool call that ran (the tool log) or a code-level tool record
    (the evidence store); the model's investigation (a model turn in the transcript or the
    usage, with a code-level call that ran or a finding the model wrote: a turn that only read
    the project status or the import list is not one); an analyst's or an external agent's
    finding; a runtime analyzer's finding. Nothing else: the static pass reads the file's
    headers and tables, not its code. `first`: stop at the first reason."""
    from .engine import intake as _intake
    out: list[str] = []
    code = bool(_code_calls(session) or _code_records(session))
    if code:
        out.append("code_tools")
        if first:
            return out
    found = [f for f in getattr(session, "findings", None) or [] if isinstance(f, dict)]
    if _model_spoke(session) and (code or any(_is_model(f) for f in found)):
        out.append("model")
    if any(f.get("origin") == _intake.ORIGIN_HUMAN for f in found):
        out.append("analyst")
    if any(str(f.get("produced_by_tool") or "").startswith("external:") for f in found):
        out.append("external_agent")
    if any(f.get("origin") == _intake.ORIGIN_DYNAMIC for f in found):
        out.append("runtime")
    return out[:1] if first else out


def not_assessed(session) -> bool:
    """True when a target is set and nothing examined its code (`_examined_by`): the static
    pass alone read its headers, imports and strings. The risk then reads NOT_ASSESSED, not
    NONE, in the report, the dashboard and the exports, and readiness blocks delivery."""
    return bool(getattr(session, "target_path", None)) and not _examined_by(session, first=True)


def _sink_names(session) -> list[str]:
    """The dangerous sinks of the attack surface (`session.attack_surface["sinks"]`, from the
    import table), sorted, once each."""
    surf = getattr(session, "attack_surface", None) or {}
    sinks = surf.get("sinks") if isinstance(surf, dict) else None
    names = set()
    for apis in (sinks.values() if isinstance(sinks, dict) else ()):
        for a in apis if isinstance(apis, (list, tuple)) else ():
            if isinstance(a, str) and a.strip():
                names.add(a.strip())
    return sorted(names, key=str.lower)


#: At most this much of one record's text is searched for sink names.
_TRACE_TEXT_MAX = 4000


def _traced_sinks(session, sinks: list[str]) -> set:
    """The sinks the code was examined at: named, as an identifier (exact case), by the
    arguments or the output preview of a code-level call that ran, by the summary, location or
    stored output (`raw_excerpt`) of a code-level tool record, or by the location of a finding
    not written by the static analyzers. A finding's prose (title, description, evidence)
    counts only a sink in code shape: called (`free(`), quoted in a code span, or after code
    punctuation (`->free`, `::free`, `kernel32!CreateFileW`): "use after free" or "gets control
    of the system" in a sentence names no sink. A Win32 `A`/`W` sink also matches its stem
    (`CreateProcessW`, `CreateProcess`). One pass of one pattern per text."""
    if not sinks:
        return set()
    from .engine import intake as _intake
    stems: dict[str, set] = {}
    for s in sinks:
        stems.setdefault(s, set()).add(s)
        if len(s) > 2 and s[-1] in "AW" and s[-2].islower():
            stems.setdefault(s[:-1], set()).add(s)
    alt = "(" + "|".join(_re.escape(k) for k in sorted(stems, key=len, reverse=True)) + ")"
    code_rx = _re.compile(r"(?<![A-Za-z0-9])" + alt + r"(?![A-Za-z0-9_])")
    prose_rx = _re.compile(r"(?<=[`.>:&*!])" + alt + r"(?![A-Za-z0-9_])"
                           r"|(?<![A-Za-z0-9])" + alt + r"(?=\s*\(|[`@])")
    code: list[str] = []
    prose: list[str] = []
    for e in _code_calls(session):
        code.append(json.dumps(e.get("args"), default=str)[:_TRACE_TEXT_MAX])
        code.append(str(e.get("result_preview") or "")[:_TRACE_TEXT_MAX])
    for e in _code_records(session):
        code.append(str(e.get("summary") or "")[:_TRACE_TEXT_MAX])
        code.append(json.dumps(e.get("location"), default=str)[:_TRACE_TEXT_MAX])
        code.append(str(e.get("raw_excerpt") or "")[:_TRACE_TEXT_MAX])
    for f in getattr(session, "findings", None) or []:
        if isinstance(f, dict) and f.get("origin") not in (_intake.ORIGIN_STATIC,
                                                           _intake.ORIGIN_HEURISTIC):
            code.append(str(f.get("location") or "")[:_TRACE_TEXT_MAX])
            for key in ("title", "description", "evidence"):
                prose.append(str(f.get(key) or "")[:_TRACE_TEXT_MAX])
    out: set = set()
    for rx, texts in ((code_rx, code), (prose_rx, prose)):
        for t in texts:
            for m in rx.finditer(t):
                out |= stems.get(next(g for g in m.groups() if g), set())
            if len(out) == len(sinks):
                return out
    return out


def examination(session) -> dict[str, Any]:
    """What this assessment examined, from the stored records (deterministic, no model):

      not_assessed   a target is set and nothing examined its code (`not_assessed`)
      by             why the code counts as examined (`EXAMINED_BY` keys), in that order
      static         "completed" | "stopped" | "not run": the static pass
      code_tools     [(tool, calls)], most called first: code-level calls that ran, and the
                     code-level tool records of the evidence store for a tool the log does not
                     name (a harness's posting)
      other_calls    tool calls that ran and are not code-level (listings, ReTrace's own tools)
      model          [(provider, model, calls)]: the model's investigation calls (`_agent_turns`)
      model_text     the transcript or a finding holds the model's text
      profile        the operating profile in force for this project (`effective_profile`)
      sinks          the dangerous sinks of the attack surface; `traced` and `untraced` split
                     them (`_traced_sinks`)
    """
    # Tool calls that ran; a runtime plan's record, a meta-tool row and a control row are not
    # calls (`is_tool_call`).
    log = [e for e in getattr(session, "investigation_log", None) or []
           if is_tool_call(e) and _ran(e)]
    code: Counter = Counter(str(e.get("tool")) for e in _code_calls(session))
    logged = set(code)
    for e in _code_records(session):
        if str(e.get("tool_name")) not in logged:
            code[str(e.get("tool_name"))] += 1
    turns: Counter = Counter((str(u.get("provider") or "unknown"), str(u.get("model") or "unknown"))
                             for u in _agent_turns(session))
    sinks = _sink_names(session)
    traced = _traced_sinks(session, sinks)
    if getattr(session, "static_stopped", None):
        static = "stopped"
    elif getattr(session, "static_done", False):
        static = "completed"
    else:
        static = "not run"
    return {
        "not_assessed": not_assessed(session),
        "by": _examined_by(session),
        "static": static,
        "code_tools": sorted(code.items(), key=lambda kv: (-kv[1], kv[0])),
        "other_calls": sum(1 for e in log if not code_tool(e.get("tool"))),
        "model": [(p, m, n) for (p, m), n in sorted(turns.items())],
        "model_text": _model_spoke(session) or any(
            isinstance(f, dict) and _is_model(f) for f in getattr(session, "findings", None) or []),
        "profile": effective_profile(session)[0],
        "sinks": sinks,
        "traced": [s for s in sinks if s in traced],
        "untraced": [s for s in sinks if s not in traced],
    }


def examination_data(session) -> dict[str, Any]:
    """`examination` as JSON data (the dashboard and the findings bundle): the tool and model
    rows as objects."""
    exam = examination(session)
    exam["code_tools"] = [{"tool": t, "calls": n} for t, n in exam["code_tools"]]
    exam["model"] = [{"provider": p, "model": m, "calls": n} for p, m, n in exam["model"]]
    return exam


# ---------------------------------------------------------------- CVSS (rendering side)
_CVSS_METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
_CVSS_SOURCE_LABEL = {"engine-justified": "engine-justified (every metric cites an evidence id)",
                      "model-authored": "authored by the AI model",
                      "analyst-assessed": "analyst-assessed"}


def _tool_justified(f: dict[str, Any], metrics: dict[str, str]) -> tuple:
    """The metrics a cited host tool record justifies, and the evidence id for each.

    Read from `cvss_justified`, which the engine review (`schema.enrich_risk`, run by
    `intake.engine_view` with the project's evidence) recomputes on every copy the report
    renders; a metric counts only if it still matches `cvss_metrics` and its id is still cited.
    """
    jd = f.get("cvss_justified") if isinstance(f.get("cvss_justified"), dict) else {}
    jm = jd.get("metrics") if isinstance(jd.get("metrics"), dict) else {}
    jr = jd.get("refs") if isinstance(jd.get("refs"), dict) else {}
    cited = {str(r) for r in f.get("evidence_refs") or []}
    kept: dict[str, str] = {}
    refs: dict[str, str] = {}
    for m in _CVSS_METRICS:
        if m in metrics and jm.get(m) == metrics[m] and str(jr.get(m)) in cited:
            kept[m] = metrics[m]
            refs[m] = str(jr[m])
    return kept, refs


def cvss_assessment(f: dict[str, Any]) -> dict[str, Any]:
    """What the report says about a finding's CVSS: the one place the report scores a vector.

    Every vector and score comes from `engine/cvss.py` (W1-7): `parse` / `from_metrics`
    (strict: unknown, duplicate, missing or invalid metrics and free text are refused),
    `vector` (canonical) and `score` (the specification's Roundup). The severity shown stays the
    finding's own band; nothing here derives a severity from a score. Rules (ADR 0007 §7):

    - no vector is ever invented or "estimated";
    - unconfirmed, refuted and observation entries carry no vector, whatever is stored;
    - a vector is shown with its source: `engine-justified` only for a deterministic analyzer's
      finding whose every metric maps to a cited evidence id resolving to a tool record the
      ReTrace host produced (`schema.justified_cvss`); a vector the AI model supplied is
      `model-authored` and an analyst's is `analyst-assessed`, even when each metric cites an
      evidence id (the author chose the metric and the citation);
    - the printed vector is rebuilt from the parsed metrics, never the stored text; a stored
      vector that does not parse is not printed;
    - a per-metric rationale is listed when one is stored (`cvss_rationale`, metric -> sentence,
      one-lined and bounded at admission; the evidence id is shown only when it is a tool record
      justifying that value), and a score without one says so.

    Returns {score, vector, source, label, note, rationale: [(metric, value, text, evidence id)]}
    where `label` is the one-cell summary for tables.
    """
    from . import knowledge as _kb
    from .engine import cvss as _cvss
    from .engine import schema as _esc
    out: dict[str, Any] = {"score": None, "vector": None, "source": None, "label": "",
                           "note": "", "rationale": []}
    bucket = bucket_of(f)
    if bucket == "refuted":
        out["label"] = "Not applicable (refuted)"
        return out
    if bucket == "observations":
        out["label"] = "Not applicable (observation)"
        return out
    if bucket == "unconfirmed":
        pot = _SEV_LABEL[_band(f.get("potential_severity") or f.get("severity"))]
        out["label"] = f"Withheld: not confirmed (potential severity: {pot})"
        if f.get("llm_cvss_vector") or f.get("cvss_vector"):
            out["note"] = ("A vector is recorded on this finding; it is not reported while the "
                           "finding is unconfirmed.")
        return out

    origin = str(f.get("origin") or "")
    source = ("engine-justified" if origin in _ANALYZER_ORIGINS
              else "model-authored" if origin == "llm" else "analyst-assessed")
    short = _CVSS_SOURCE_LABEL[source].split(" (")[0]
    metrics = _esc.valid_metrics(f.get("cvss_metrics"))
    try:
        stated = _cvss.from_metrics(f.get("cvss_metrics"))
    except _cvss.CvssError:
        stated = None
    rationale = f.get("cvss_rationale") if isinstance(f.get("cvss_rationale"), dict) else {}
    rationale = {k.strip().upper(): v for k, v in rationale.items()
                 if isinstance(k, str) and k.isascii()}
    justified, refs = _tool_justified(f, metrics)
    model_authority = f.get("status_authority") == "llm"

    if origin == "llm" and not model_authority:
        # Deterministic authority: the model's (or a bridge harness's) CVSS is never the
        # finding's, whatever it cites. Checked before the justified branch, so metrics the
        # model chose and pointed at a host record are not scored either.
        if (metrics or f.get("cvss_metrics") or f.get("llm_cvss_vector")
                or f.get("stated_cvss_vector")):
            out["label"] = ("Not scored: a vector authored by the AI model is not scored under "
                            "deterministic authority")
        else:
            out["label"] = "Not scored: no CVSS vector recorded"
        return out
    if model_authority and f.get("llm_cvss_vector"):
        # LLM-first: the model's own vector is the finding's (ADR 0006); never engine-justified.
        try:
            parsed = _cvss.parse(f["llm_cvss_vector"])
        except _cvss.CvssError as exc:
            out.update(source=source,
                       label=f"Not scored: incomplete or invalid vector ({short})",
                       note=_neutral("The recorded vector is not a valid CVSS 3.1 base vector: "
                                     f"{exc}."))
            return out
        if _kb.unscored_starting_point(f, f["llm_cvss_vector"]):
            # W4-1: the class guidance `exploitability` offered, copied without a rationale for
            # every metric, is ReTrace's suggestion, not the model's assessment of the evidence.
            out.update(source=source, label=_kb.STARTING_POINT_UNSCORED,
                       note=_neutral("The vector equals the CVSS guidance ReTrace offers for this "
                                     "class and has no rationale for all eight metrics, so it "
                                     "is not the finding's score."))
            return out
    elif len(justified) == len(_CVSS_METRICS):
        parsed = _cvss.from_metrics(justified)
    elif (stated is not None and all(_one_line(rationale.get(m)) for m in _CVSS_METRICS)
          and (origin in ("", "human") or (origin == "llm" and model_authority))):
        # Proposal cvss-honesty part 3: a complete vector with a rationale for every metric,
        # from the analyst (or the model under its own authority), is scored and labelled as
        # theirs, without waiting for an engine justifier nothing produces yet. A record with
        # no origin is an analyst's (`intake._origin_of`).
        parsed = stated
    elif metrics:
        # Only the metrics a cited tool record justifies (`justified_cvss`), marked incomplete.
        missing = [m for m in _CVSS_METRICS if m not in justified]
        out.update(vector=_cvss.canonical(justified) if justified else None,
                   source=source, label="Not scored: incomplete vector",
                   note="unjustified metrics dropped: " + ", ".join(missing))
        out["rationale"] = _rationale_rows(f, justified, rationale, refs)
        return out
    else:
        out["label"] = "Not scored: no CVSS vector recorded"
        return out

    values = parsed.metrics
    score = _cvss.score(parsed)
    rows = _rationale_rows(f, values, rationale,
                           {m: r for m, r in refs.items() if justified.get(m) == values[m]})
    out.update(vector=_cvss.vector(parsed), source=source, score=score, rationale=rows)
    bare = "" if any(text or ref for _m, _v, text, ref in rows) else "; no rationale recorded"
    out["label"] = f"{score:.1f} ({short}{bare})"
    notes: list[str] = []
    unjustified = [m for m in _CVSS_METRICS if justified.get(m) != values[m]]
    if source != "engine-justified":
        if unjustified:
            notes.append("The engine could not justify " + ", ".join(unjustified)
                         + " from cited evidence.")
        # A cited host record is not proof that it supports the metric (relevance is W2-9).
        notes.append("The engine has not verified these metrics; any evidence id shown was "
                     f"cited by {_CVSS_CITED_BY[source]}.")
    sev = _band(f.get("confirmed_severity") or f.get("severity"))
    cvss_band = _cvss.band(score)
    if (cvss_band if cvss_band != "NONE" else "INFO") != sev:
        notes.append(f"The CVSS base score band ({cvss_band.capitalize()}) differs from the "
                     f"finding's severity ({_SEV_LABEL[sev]}); the severity shown is the "
                     "finding's own.")
    out["note"] = " ".join(notes)
    return out


#: Who chose the evidence id printed beside a metric of a vector the engine did not author.
_CVSS_CITED_BY = {"model-authored": "the AI model", "analyst-assessed": "the analyst"}


def _rationale_rows(f, values: dict[str, str], rationale: dict[str, Any],
                    refs: dict[str, str]) -> list[tuple]:
    rows = []
    for m in _CVSS_METRICS:
        if m not in values:
            continue
        text = rationale.get(m)
        text = _owner_line(f, text)
        rows.append((m, values[m], text, _id_text(refs.get(m), 40)))
    return rows


def _cvss_cell(f) -> str:
    return cvss_assessment(f)["label"]


def _profile(session: Session) -> dict[str, Any]:
    return session.target_profile or {}


def _app_name(session: Session) -> str:
    """The application's name as the report prints it in headings and bold text: the original
    name of an uploaded target (`session.target_name`, W3-4: an upload is stored as
    `A-....bin`), else the target's file name, else the project's name. One line, neutralised
    like prose, with ReTrace's label phrases quoted (`neutralise_labels`): a file name is the
    uploader's or the target's, not the report's, and "app CONFIRMED_DYNAMIC by analyst.exe"
    printed in bold on the cover must not read as a label of ReTrace's."""
    p = _profile(session)
    name = _stored_target_name(session) or p.get("file") or session.name or session.id
    return _neutral(neutralise_labels(str(name), QUOTED_WORDS)) or "(unnamed target)"


def _stored_target_name(session: Session) -> str:
    """The analyst-facing name of an uploaded target, or "" (a local path names itself)."""
    from .session import clean_name
    return clean_name(getattr(session, "target_name", None))


def _missing_mitigations(rv: dict[str, Any]) -> list[str]:
    """Mitigation gaps that stand: observations only, so a refuted gap ("DEP is enforced by
    policy") is not listed as missing (W1-4 review C3)."""
    return [_neutral(neutralise_labels(f["title"].split(":", 1)[1], QUOTED_WORDS))
            for f in rv["observations"]
            if f.get("vuln_type") == "hardening"
            and str(f.get("title") or "").startswith("Missing mitigation")]


def _mitigation_rows(session: Session) -> list[dict[str, Any]]:
    return (session.target_profile or {}).get("mitigations") or []


def _tool_summary(session: Session) -> list[str]:
    """Aggregate the investigation log into per-tool call/error counts (deterministic)."""
    log = getattr(session, "investigation_log", []) or []
    calls: Counter[str] = Counter()
    errors: Counter[str] = Counter()
    for e in log:
        if not is_tool_call(e):
            continue                     # a runtime plan's record (Appendix E), a meta or control row
        tname = e.get("tool", "?")
        calls[tname] += 1
        if e.get("is_error"):
            errors[tname] += 1
    # Tool names come from the log, which a bridge writer fills: a code span, so the name can
    # be neither a link nor emphasis (W1-10 review S4).
    return [_row(_code(tname) or "?", n, errors.get(tname, 0)) for tname, n in calls.most_common()]


# ---------------------------------------------------------------- sections
#: Beside the time of a report or an export taken while a turn runs (batch 28): in the owner's
#: run the export and the report were taken a minute apart during the lead's last step, and their
#: counts differed because a delegation was still running.
RUNNING_NOTE = "generated while the analysis was running; counts may change"


def generated_while_running(session: Any) -> bool:
    """Whether a turn is running on the project now (`Session.busy`)."""
    return bool(getattr(session, "busy", False))


def _cover(session: Session, app_name: str) -> list[str]:
    today = time.strftime("%Y-%m-%d")
    running = ([f"> **Draft:** {RUNNING_NOTE}."] if generated_while_running(session) else [])
    return [
        f"# {T['title']}",
        f"## {app_name}",
        "",
        f"> **{T['classif']}**",
        f"> **{T['date']}:** {today} · **{T['tool']}:** ReTrace",
        *running,
        "",
        f"| | **{T['name']}** | **{T['role']}** |",
        "| --- | --- | --- |",
        f"| {T['author']} | _________________ | Security / Vulnerability Researcher |",
        f"| {T['reviewer']} | _________________ | Reviewer |",
        "",
        f"| {T['version']} | {T['date']} | {T['changes']} |",
        "| --- | --- | --- |",
        f"| 1.0 | {today} | {T['first']} |",
        "",
    ]


def _toc() -> list[str]:
    """Table of contents with anchor links to the always-present top-level sections."""
    keys = ["s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9"]
    L = [f"## {T['toc']}", ""]
    for k in keys:
        title = T[k]
        L.append(f"- [{title}](#{_slugify(title)})")
        if k == "s7":
            for sub in ("s7a", "s7b", "s7c", "s7d"):
                L.append(f"  - [{T[sub]}](#{_slugify(T[sub])})")
    return L + [""]


def _definitions() -> list[str]:
    rows = [
        ("Vulnerability", "A weakness in a system, procedure or control that can be exploited to compromise security."),
        ("Exploit", "Code or sequence designed to take advantage of a vulnerability."),
        ("CWE", "Common Weakness Enumeration: standard classification of software weaknesses."),
        ("CVSS", "Common Vulnerability Scoring System: severity score from 0 to 10."),
        ("Sink", "Function/point where untrusted data can cause a dangerous effect."),
        ("Source", "Entry point of untrusted data (arguments, files, network, environment)."),
        ("Static analysis", "Analysing the binary without running it (disassembly, decompilation, strings)."),
        ("Dynamic analysis", "Runtime analysis via a debugger (e.g. x64dbg) with breakpoints and inspection."),
    ]
    L = [f"## {T['s1']}", "", f"| **{T['term']}** | **{T['desc']}** |", "| --- | --- |"]
    L += [f"| {k} | {v} |" for k, v in rows]
    return L + [""]


def _classification() -> list[str]:
    return [
        f"## {T['s2']}", "",
        f"This document is classified as **{T['classif']}** and contains confidential information "
        "related to the authorized security analysis activities on the target application.",
        "", f"### {T['disclaimer']}",
        "The evidence, results and recommendations represent a point-in-time assessment of the "
        "security state of the analysed binary at the date of execution. These findings may no "
        "longer be current after changes to the software. Periodic repetition of the analysis is "
        "recommended, in particular upon new releases or significant changes.", "",
    ]


def _plural(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


def _plain_exec_summary(rv: dict[str, Any], miss: list[str],
                        limited_scope: bool = False) -> list[str]:
    """High-level, non-technical executive digest. Works fully offline, no LLM needed.

    Built from CONFIRMED findings only: an unconfirmed lead is mentioned as something still to
    check, never described as a problem the program has. With a static coverage limit or a scope
    limit (`limited_scope`: a tool not available, a runtime check not run) an empty result is
    never called clean. Its severity counts are the
    "Confirmed" column of the table above it. A plain-language line the AI model wrote passes
    the unsupported-claim filter and is marked as the model's.
    """
    risk_word = {"CRITICAL": "very high", "HIGH": "high", "MEDIUM": "medium",
                 "LOW": "low", "INFO": "negligible", "NONE": "not established",
                 NOT_ASSESSED: "not assessed"}
    confirmed, open_leads = rv["confirmed"], rv["unconfirmed"]
    limits = rv.get("coverage_limits") or []
    if not confirmed and not open_leads:
        if rv.get("not_assessed"):
            # Only the headers and tables were read: never the clean-result sentence.
            return ["> **" + T["plain_h"] + "** — No vulnerability was confirmed, but this is "
                    "not a clean result: no code of this program was examined. Only its headers, "
                    "import table and strings were read, so nothing can be said yet about "
                    "whether it is vulnerable."]
        if limits:
            # Never the clean-result sentence while the analysis could not see the program.
            return ["> **" + T["plain_h"] + "** — No vulnerability was confirmed and no lead is "
                    "open, but this is not a clean result: static coverage of this program was "
                    "limited. " + _limit_sentence(limits[0])]
        if limited_scope:
            # Nor while a tool was missing or a runtime check did not run (Scope limits).
            return ["> **" + T["plain_h"] + "** — No vulnerability was confirmed and no lead "
                    "remains open in what this assessment examined, but some analysis tools or "
                    "runtime checks were not available (see the scope limits above), so this "
                    "does not cover what they would have shown."]
        return ["> **" + T["plain_h"] + "** — No vulnerability was confirmed and no lead remains "
                "open in this program. It is still good practice to keep it up to date."]
    risk = risk_word[rv["risk"]["confirmed"]]
    out = [f"> **{T['plain_h']}** — The confirmed risk level of this program is **{risk}**. "
           f"Here is what was demonstrated and why it matters, without jargon.", ""]
    seen, picks = set(), []
    for f in confirmed:
        title = (f.get("title") or "").strip().lower()
        if f.get("plain") and title not in seen:
            seen.add(title)
            picks.append(f)
        if len(picks) >= 3:
            break
    for f in picks:
        if _is_model(f):
            text = _model_text(f["plain"], f.get("evidence_refs"))
            if text:
                out.append(f"- **{_title(f)}** — {text} *(written by the AI model)*")
        else:
            out.append(f"- **{_title(f)}** — {_owner_line(f, f['plain'])}")
    if picks:
        out.append("")
    sev = rv["severity"]["confirmed"]
    if sev["CRITICAL"] or sev["HIGH"]:
        parts = ", ".join(p for p in (f"{sev['CRITICAL']} critical" if sev["CRITICAL"] else "",
                                      f"{sev['HIGH']} high-severity" if sev["HIGH"] else "") if p)
        out.append(f"The most serious confirmed issues ({parts}) should be addressed first: they "
                   "carry the worst consequences if exploited.")
    if not confirmed:
        out.append("No problem has been demonstrated yet.")
    if open_leads:
        out.append(f"{_plural(len(open_leads), 'possible issue still needs', 'possible issues still need')} "
                   "to be checked before anyone can say whether "
                   f"{'it is' if len(open_leads) == 1 else 'they are'} real.")
    if rv.get("not_assessed"):
        out.append("No code of this program was examined, so what follows is not a complete "
                   "picture: only its headers, import table and strings were read.")
    if limits:
        out.append("Static coverage of this program was limited, so what follows may not be "
                   "complete. " + _limit_sentence(limits[0]))
    if miss:
        out.append("The program also does not have some standard protections enabled ("
                   + ", ".join(sorted(miss)) + "): not vulnerabilities by themselves, but they "
                   "lower the defenses.")
    out.append("Full technical details, evidence and recommendations follow in the next sections.")
    return out


def _risk_sentence(rv: dict[str, Any]) -> list[str]:
    """Confirmed risk first; the risk if the open leads were confirmed beside it, labelled."""
    c = rv["counts"]
    conf, pot = risk_label(rv["risk"]["confirmed"]), risk_label(rv["risk"]["potential"])
    if rv["risk"]["confirmed"] == NOT_ASSESSED:
        basis = ("no code of this program was examined, so no vulnerability could be confirmed "
                 "or ruled out (see \"What was examined\")")
    else:
        basis = (f"based only on the {_plural(c['confirmed'], 'confirmed vulnerability', 'confirmed vulnerabilities')}"
                 if c["confirmed"] else "no vulnerability has been confirmed")
    L = [f"> **{T['risk_conf']}: {conf}** — {basis}."]
    if c["unconfirmed"]:
        L += [">", f"> {T['risk_pot']}: **{pot}** — a separate, hypothetical value: it assumes "
              f"every one of the {_plural(c['unconfirmed'], 'open lead', 'open leads')} is "
              "confirmed. It is not the risk of the program as assessed."]
    return L + [""]


def authority_in_force(rv: dict[str, Any]) -> str:
    """The authority that decided the statuses this report prints: "llm" only when the
    setting gives the model authority AND a finding of the view is the model's (the model
    decides only the status of the findings it wrote); else "deterministic", whatever the
    setting, since every status is then the engine's verdict."""
    if rv.get("authority") == "llm" and any(_is_model(f) for f in rv.get("findings") or []):
        return "llm"
    return "deterministic"


def _authority_sentences(rv: dict[str, Any],
                         exam: dict[str, Any] | None = None) -> list[str]:
    """Who decided the statuses, and where the deterministic engine disagreed (ADR 0006/0007).
    The authority in force (`authority_in_force`), not only the setting: a run in which no
    model wrote a finding was not decided by the model."""
    c = rv["counts"]
    dis = {id(f) for f in rv["disagreements"]}
    disagree_conf = [f for f in rv["confirmed"] if id(f) in dis]
    # Unconfirmed leads only: 7D has no engine-review line to point to (W1-4 review C7).
    disagree_other = [f for f in rv["unconfirmed"] if id(f) in dis]
    llm = authority_in_force(rv) == "llm"
    L: list[str] = []
    if llm:
        L.append("**Status authority: the AI model (LLM-first).** The model decides the status "
                 "of the findings it wrote; the deterministic engine reviews each one against "
                 "the evidence ReTrace holds, and its verdict is printed beside the finding.")
    elif rv["authority"] == "llm":
        why = ("the operating profile (offline_deterministic) calls no model"
               if (exam or {}).get("profile") == "offline_deterministic"
               else "no finding in this report was written by the AI model")
        L.append("**Status authority: the deterministic engine.** The settings give the AI "
                 f"model authority over the findings it writes, but {why}, so every status in "
                 "this report is the engine's verdict on the evidence ReTrace holds.")
    else:
        L.append("**Status authority: the deterministic engine.** Every status in this report is "
                 "the engine's verdict on the evidence ReTrace holds.")
    if c["confirmed"] and llm:
        L.append(f"Of the {_plural(c['confirmed'], 'confirmed finding', 'confirmed findings')}, "
                 f"**{len(disagree_conf)}** "
                 f"{'was' if len(disagree_conf) == 1 else 'were'} confirmed by the AI model and "
                 "not by the deterministic engine (see 7A, \"Engine review\").")
    if disagree_other:
        L.append(f"**{len(disagree_other)}** other "
                 f"{'finding carries' if len(disagree_other) == 1 else 'findings carry'} a status "
                 "the engine does not support (see \"Engine review\").")
    if rv["capped"]:
        L.append(f"**{len(rv['capped'])}** declared "
                 f"{'status was' if len(rv['capped']) == 1 else 'statuses were'} capped to what "
                 "the cited evidence supports (see \"Status capped\").")
    if rv["disputes"]:
        L.append(f"**{len(rv['disputes'])}** "
                 f"{'finding has' if len(rv['disputes']) == 1 else 'findings have'} a change "
                 "proposed by the AI model that is not applied: a model cannot change the "
                 "verdict of a finding it does not own, and applying it needs an analyst's "
                 "review (see \"Model dispute\").")
        roles = sorted({r for f in rv["disputes"] for r in dispute_roles(f)})
        by_role = sum(1 for f in rv["disputes"] if dispute_roles(f))
        if roles:
            L.append(f"**{by_role}** of them {'is' if by_role == 1 else 'are'} disputed by "
                     f"another AI role than the one that wrote the finding ("
                     + ", ".join(f"the {r} role" for r in roles) + ").")
    return [" ".join(L), ""]


#: At most this many code-level tools, and untraced sinks, are named in "What was examined".
EXAMINED_TOOLS_MAX = 8
EXAMINED_SINKS_MAX = 25
_STATIC_TEXT = {
    "completed": "completed (headers, sections, import table, strings, mitigations)",
    "stopped": "did not complete (see the coverage limits)",
    "not run": "not run",
}


def _names(values: list[str], cap: int) -> str:
    """Identifiers as code spans (`_ident`: a name from the target cannot leave its span),
    at most `cap` of them, then how many more."""
    shown = [_code(_ident(v, 60)) for v in values[:cap]]
    shown = [v for v in shown if v]
    more = len(values) - cap
    return ", ".join(shown) + (f" and {more} more" if more > 0 else "")


def _model_line(exam: dict[str, Any]) -> str:
    """The model the investigation used, as the records show it: no model, no model name."""
    if exam["model"]:
        return "; ".join(f"{_code(_ident(p, 40))} / {_code(_ident(m, 80))}: "
                         f"{_plural(n, 'call', 'calls')}" for p, m, n in exam["model"])
    if exam["model_text"]:
        return ("no model call is recorded, although AI-model text is present; which model "
                "wrote it is not recorded")
    if exam["profile"] == "offline_deterministic":
        return "none: the operating profile (offline_deterministic) calls no model"
    return "none: no model call is recorded for this project"


def _examined_section(exam: dict[str, Any]) -> list[str]:
    """What the assessment examined: the static pass, the code-level tools that ran, the
    model, and the dangerous sinks of the attack surface traced and not traced. Counted from
    the stored records (`examination`); tool and sink names as code spans."""
    L = ["### What was examined", ""]
    if exam["not_assessed"]:
        L += ["**No code of this program was examined.** No code-level tool (decompiler, "
              "cross-references, debugger, reachability, data flow) ran and no AI model "
              "investigated it: only the automatic static pass read the file. The risk is "
              f"therefore **{risk_label(NOT_ASSESSED)}**, not a clean result.", ""]
    tools = exam["code_tools"]
    code = (", ".join(f"{_code(_ident(t)) or '?'} ({_plural(n, 'call', 'calls')})"
                      for t, n in tools[:EXAMINED_TOOLS_MAX])
            + (f" and {len(tools) - EXAMINED_TOOLS_MAX} more" if len(tools) > EXAMINED_TOOLS_MAX
               else "")) if tools else "none"
    L += [f"- Static pass on the file: {_STATIC_TEXT.get(exam['static'], exam['static'])}.",
          f"- Code-level tools run: {code}.",
          f"- Other tool calls: {exam['other_calls']} (listings, inventories and ReTrace's own "
          "tools).",
          f"- AI model: {_model_line(exam)}."]
    by = [EXAMINED_BY[k] for k in exam["by"] if k in EXAMINED_BY]
    if by:
        L.append(f"- Code examined by: {', '.join(by)}.")
    sinks, traced, untraced = exam["sinks"], exam["traced"], exam["untraced"]
    if sinks:
        L.append(f"- Dangerous sinks traced: **{len(traced)} of {len(sinks)}** (a sink counts "
                 "as traced when a code-level tool call or its output, or a finding not written "
                 "by the static analyzers, names it; the sinks come from the import table).")
        if untraced:
            L.append(f"- Dangerous sinks not traced: {_names(untraced, EXAMINED_SINKS_MAX)}. "
                     "Whether untrusted input reaches them was not examined.")
    else:
        L.append("- Dangerous sinks: none recorded in the attack surface.")
    return L + [""]


def _executive_summary(session: Session, app_name: str, rv: dict[str, Any],
                       cov: dict[str, Any] | None = None) -> list[str]:
    c = rv["counts"]
    sev = rv["severity"]
    L = [
        f"## {T['s3']}", "",
        f"A reverse-engineering and vulnerability-research activity was carried out on the application "
        f"**{app_name}**, to assess its security posture and identify exploitable defects.", "",
    ]
    L += _risk_sentence(rv)
    L += [f"Findings: **{c['confirmed']} confirmed** "
          f"{'vulnerability' if c['confirmed'] == 1 else 'vulnerabilities'} (section 7A), "
          f"**{c['unconfirmed']} unconfirmed** {'lead' if c['unconfirmed'] == 1 else 'leads'} "
          f"to validate (7B: not yet proven, so not counted as vulnerabilities), "
          f"**{c['refuted']} refuted** {'hypothesis' if c['refuted'] == 1 else 'hypotheses'} "
          f"(7C), and **{c['observations']}** "
          f"{'observation that is not a vulnerability' if c['observations'] == 1 else 'observations that are not vulnerabilities'} "
          f"(7D, e.g. missing exploit mitigations"
          + (f"; {c['kept_as_observation']} of them "
             + ("is a lead" if c['kept_as_observation'] == 1 else "are leads")
             + " recorded with no evidence id and no CWE, not counted as findings"
             if c.get("kept_as_observation") else "") + ").", ""]
    if rv.get("coverage_limits"):
        L += ["**Coverage limits.** Static coverage of this assessment is limited; the findings "
              "below cover only what the tools could see:", ""]
        L += [f"- {_limit_sentence(gap)}" for gap in rv["coverage_limits"]] + [""]
    # Tools a run did not have and runtime checks that did not run (`analysis_coverage`):
    # stated here, where a reader decides how far the result goes, and listed in Appendix C.
    scope = scope_summary(cov if cov is not None else analysis_coverage(session))
    if scope:
        L += [f"**Scope limits.** {scope} Appendix C lists each limit.", ""]
    exam = examination(session)
    L += _authority_sentences(rv, exam)
    L += ["The table counts confirmed vulnerabilities and unconfirmed leads by severity; a lead "
          "is listed at the severity claimed for it, which is not demonstrated.", "",
          f"| {T['sev']} | {T['nvuln']} | {T['confirmed_col']} | {T['tovalidate_col']} |",
          "| --- | --- | --- | --- |"]
    for band, key in (("CRITICAL", "crit"), ("HIGH", "high"), ("MEDIUM", "med"),
                      ("LOW", "low"), ("INFO", "info")):
        L.append(f"| {T[key]} | {sev['total'][band]} | {sev['confirmed'][band]} "
                 f"| {sev['unconfirmed'][band]} |")
    L += [f"| **{T['total']}** | **{c['confirmed'] + c['unconfirmed']}** | **{c['confirmed']}** "
          f"| **{c['unconfirmed']}** |", ""]
    L += _plain_exec_summary(rv, _missing_mitigations(rv), bool(scope)) + [""]
    L += _examined_section(exam)
    return L


def reproducibility(session: Session) -> dict[str, Any]:
    """Everything needed to reproduce this report, as structured data.

    Acceptance criterion 9 is that the same artifact, tools, versions and configuration produce the
    same result. That is only a checkable claim if the report records what those were. A customer
    disputing a finding, or an analyst re-running an assessment six months later, needs to know
    which prompt wrote the narrative and which analyzer version produced the evidence - otherwise
    "it says something different now" has no answer.

    Deliberately excluded: anything secret, any provider key, and the content of the analyzed
    binary. This section is identifiers and versions only.
    """
    from . import __version__
    from . import prompts as _prompts
    from .engine import intake as _intake

    prof = session.target_profile or {}
    tools: dict[str, str] = {"retrace": __version__, "finding_schema": str(_intake.SCHEMA_VERSION)}
    for finding in (session.findings or []):
        name = finding.get("produced_by_tool")
        if name:
            tools.setdefault(str(name), str(finding.get("produced_by_tool_version") or "unknown"))

    try:
        prompt_versions = _prompts.versions()
    except OSError:
        prompt_versions = {}

    return {
        "retrace_version": __version__,
        "artifact_sha256": prof.get("sha256", ""),
        "artifact_size": prof.get("size"),
        "tools": tools,
        "prompts": prompt_versions,
        "analysis_config": _analysis_config_fingerprint(session),
        "step_limits": _step_limits(session),
        "roles": _roles_used(session),
        # The analyst library (batch 26): the skills loaded, by version and hash, and the names
        # the model asked for that exist neither as a checklist nor as a skill.
        "skills": skills_loaded(session),
        "skills_missing": skills_missing(session),
        "model_use": _model_use(session),
        "model_binding": model_binding(session),
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
        "generated_while_running": generated_while_running(session),
    }


#: How a role's origin reads when its delegation report predates the record (batch 23).
ROLE_ORIGIN_UNRECORDED = "not recorded"
_HEX64 = _re.compile(r"[0-9a-f]{64}")


def _roles_used(session: Session) -> list[dict[str, Any]]:
    """The team roles this project's delegations ran, as their reports recorded them: the role,
    where its text came from (`team.ORIGIN_*`: built-in, analyst override, analyst-defined; or
    `library.ORIGIN`: analyst library, install or project) and the SHA-256 of the role text
    used, with how many delegations ran it; a library role also its `version`. A role whose
    text changed between delegations is listed once per text (and per library version: a
    restored version has an earlier one's hash). Reports written before this was recorded read
    `not recorded`."""
    seen: dict[tuple[str, str, str, int | None], int] = {}
    for rep in getattr(session, "role_reports", None) or []:
        if not isinstance(rep, dict):
            continue
        origin = str(rep.get("role_origin") or "")
        sha = str(rep.get("role_sha256") or "").lower()
        origin = origin if origin in _ROLE_ORIGINS else ROLE_ORIGIN_UNRECORDED
        version = rep.get("role_version")
        version = (version if origin in _LIBRARY_ORIGINS and isinstance(version, int)
                   and not isinstance(version, bool) and 1 <= version <= 9999 else None)
        # A role name in a plain table cell: the role grammar's characters only (`_who_text`).
        key = (_who_text(rep.get("role")), origin, sha if _HEX64.fullmatch(sha) else "", version)
        seen[key] = seen.get(key, 0) + 1
    return [{"role": r, "origin": o, "sha256": h, "delegations": n,
             **({"version": v} if v is not None else {})}
            for (r, o, h, v), n in seen.items()]


#: A library role's origin (`library.ORIGIN`, batch 26).
_LIBRARY_ORIGINS = ("analyst library (install)", "analyst library (project)")
_ROLE_ORIGINS = ("built-in", "analyst override", "analyst-defined") + _LIBRARY_ORIGINS
_SKILL_NAME = _re.compile(r"[a-z][a-z0-9_-]{1,47}")


def skills_loaded(session: Session) -> list[dict[str, Any]]:
    """The analyst skills this project's runs asked for (`session.library_usage`, read through
    `library.load_usage`): name, scope, version, SHA-256, `loads` (sent to the model) and
    `withheld` (asked for and kept from the model by the data policy; never counted as a load)."""
    from . import library
    rec = library.load_usage(getattr(session, "library_usage", None))
    return [{"name": e["name"], "scope": e["scope"], "version": e["version"],
             "sha256": e["sha256"], "loads": e["count"], "withheld": e["withheld"]}
            for e in sorted(rec["loads"], key=lambda e: (e["name"], e["scope"], e["version"]))
            if e["kind"] == library.KIND_SKILL]


def skills_missing(session: Session) -> list[dict[str, Any]]:
    """What the model asked vuln_checklist for that is neither a checklist nor a skill it may
    load (batch 23's record, `knowledge.load_misses`: keys in a key's shape only)."""
    from . import knowledge
    misses = knowledge.load_misses(getattr(session, "checklist_misses", None))
    return [{"name": k, "requests": n}
            for k, n in sorted(misses["keys"].items(), key=lambda kv: (-kv[1], kv[0]))]


def _model_use(session: Session) -> list[dict[str, Any]]:
    """Who made the project's model calls (`llm_cost.summarize`, by role: the lead, each team
    role, a single agent, or a call made outside the agent loop), with the provider and model
    each used, calls, tokens and the estimated cost; calls with no price are counted apart."""
    from . import llm_cost
    rows = [u for u in getattr(session, "llm_usage", None) or [] if isinstance(u, dict)]
    if not rows:
        return []
    keys = ("calls", "input_tokens", "output_tokens", "cache_creation_input_tokens",
            "cache_read_input_tokens", "estimated_cost_usd", "local_calls", "unpriced_calls",
            "provisional_calls", "models")
    by_role = llm_cost.summarize(rows)["by_role"]
    return [{"role": name, **{k: t.get(k) for k in keys}}
            for name, t in sorted(by_role.items(), key=lambda kv: (kv[0] != "lead", kv[0]))]


#: Where the setting in force came from, in the report's words (`role_models.effective`).
SOURCE_TEXT = {"project": "project override", "install": "install setting"}
#: The class of a resolved reference (`role_models.ref_class`), and the providers it names.
_CLASSES = ("local", "lab", "cloud")


def _ref_text(ref: Any) -> str:
    """A model reference as the report prints it (`role_models.show_ref`): "" for anything that
    is not one, credentials masked."""
    from . import role_models
    return role_models.show_ref(ref)


def _key_text(key: Any) -> str:
    """A binding key (`lead`, `*`, a role name) as printed; "?" for anything else."""
    from . import role_models
    return str(key) if role_models.is_key(key) else "?"


def _effective_settings(session: Any) -> dict[str, Any]:
    """`role_models.effective(session)` (through `session.effective_model_settings`); {} when it
    cannot be read (logged): the report still renders, and says the profile from the gateway."""
    from .session import effective_model_settings
    try:
        eff = effective_model_settings(session)
    except Exception:  # noqa: BLE001 - a report must not fail on the binding
        import logging
        logging.getLogger(__name__).exception("report: the model settings could not be read")
        return {}
    return eff if isinstance(eff, dict) else {}


def effective_profile(session: Any) -> tuple[str, str]:
    """(the operating profile in force for this project, "project" or "install"): a project's
    override decides its egress (ADR 0009, D3), else the install's profile."""
    from . import config, role_models
    from . import model_gateway as _mg
    eff = _effective_settings(session)
    profile = str(eff.get("profile") or "")
    source = (eff.get("source") or {}).get("profile") if isinstance(eff.get("source"), dict) \
        else None
    if source == "project" and profile in role_models.PROFILES:
        return profile, "project"
    # The install's profile, whatever project is bound now.
    return _mg.install_profile(config).value, "install"


def _resolved(session: Any, role: str) -> dict[str, Any] | None:
    """What `role_models.resolve(session, role)` gives, reduced to printable identifiers:
    {provider, model, class, fallback: {provider, model, class} | None}. None without the
    resolver cannot resolve the role (logged)."""
    from . import role_models
    try:
        r = role_models.resolve(session, role)
    except Exception:  # noqa: BLE001 - a report must not fail on one role
        import logging
        logging.getLogger(__name__).warning("report: the binding of a role could not be "
                                            "resolved")
        return None
    if not isinstance(r, dict):
        return None

    def shape(d: Any) -> dict[str, str] | None:
        if not isinstance(d, dict) or d.get("provider") not in role_models.PROVIDERS:
            return None
        cls = str(d.get("class") or "")
        return {"provider": d["provider"],
                "model": _re.sub(r"[^A-Za-z0-9._:/@+-]", "", str(d.get("model") or ""))[:120],
                "class": cls if cls in _CLASSES else ""}
    out = shape(r)
    if out is None:
        return None
    out["fallback"] = shape(r.get("fallback"))
    return out


def _fallback_from_text(value: Any) -> str:
    """The model a call fell back FROM, as a usage row records it (`fallback_from`): a
    {provider, model} object or a reference."""
    from . import llm_cost
    if isinstance(value, dict):
        return llm_cost.model_label(value.get("provider"), value.get("model"))
    ref = _ref_text(value)
    if ref and ref != "inherit":
        provider, model = ref.split(":", 1)
        return llm_cost.model_label(provider, model)
    return "not recorded"


def _fallback_reason_text(value: Any) -> str:
    """Why the call a fallback answered failed (batch 28): an HTTP status or an exception class,
    never a provider's message; "not recorded" for a row written before it was kept."""
    from . import llm_cost
    reason = value.get("reason") if isinstance(value, dict) else None
    return reason if isinstance(reason, str) and llm_cost.FALLBACK_REASON.match(reason) \
        else "not recorded"


def fallbacks_fired(session: Any) -> list[dict[str, Any]]:
    """Every fallback that fired (D4), from the usage rows that carry `fallback_from`: by role,
    the model that failed, why (`reason`) and the model that answered, with the calls. The
    answer is the fallback's; the report names it."""
    from . import llm_cost
    seen: dict[tuple[str, str, str, str], int] = {}
    for u in getattr(session, "llm_usage", None) or []:
        if not isinstance(u, dict) or not u.get("fallback_from"):
            continue
        key = (_who_text(u.get("role") or "single"), _fallback_from_text(u["fallback_from"]),
               _fallback_reason_text(u["fallback_from"]),
               llm_cost.model_label(u.get("provider"), u.get("model")))
        seen[key] = seen.get(key, 0) + 1
    return [{"role": r, "failed": f, "reason": why, "answered_by": a, "calls": n}
            for (r, f, why, a), n in seen.items()]


def model_binding(session: Any) -> dict[str, Any]:
    """The model settings in force for this project when the report is generated (ADR 0009): the
    operating profile and where it came from (the project's override or the install), and per
    role (`lead`, `*`, every bound role and every role a delegation ran) its reference, its
    fallback and what it resolves to; and every fallback that fired. The binding is today's: which
    model each call went to is recorded per call (`model_use`)."""
    from . import role_models
    eff = _effective_settings(session)
    profile, profile_source = effective_profile(session)
    source = eff.get("source") if isinstance(eff.get("source"), dict) else {}
    bindings = eff.get("role_models") if isinstance(eff.get("role_models"), dict) else {}
    fallbacks = eff.get("role_fallbacks") if isinstance(eff.get("role_fallbacks"), dict) else {}
    keys = ["lead", "*"]
    keys += sorted(k for k in set(bindings) | set(fallbacks)
                   if k not in keys and role_models.is_key(k))
    for rep in getattr(session, "role_reports", None) or []:
        name = rep.get("role") if isinstance(rep, dict) else None
        if isinstance(name, str) and name not in keys and role_models.is_key(name):
            keys.append(name)
    roles = []
    for key in keys:
        ref = _ref_text(bindings.get(key)) or ("inherit" if bindings.get(key) is None
                                               else "unreadable")
        fallback = fallbacks.get(key)
        roles.append({"role": key, "reference": ref,
                      "fallback": (_ref_text(fallback) or "unreadable") if fallback else "",
                      "resolves_to": None if key == "*" else _resolved(session, key)})
    return {"profile": profile, "profile_source": profile_source,
            "role_models_source": "project" if source.get("role_models") == "project"
            else "install",
            "role_fallbacks_source": "project" if source.get("role_fallbacks") == "project"
            else "install",
            "bound": bool(bindings or fallbacks),
            "roles": roles,
            "fallbacks_fired": fallbacks_fired(session)}


def _step_limits(session: Session) -> list[str]:
    """The step limit each recorded run had: "single: 40 (2 runs)", "static: none", in the
    order first seen. A run recorded before limits were kept is not listed."""
    from . import config
    seen: dict[str, dict[str, int]] = {}
    rows = [("single", r) for r in getattr(session, "agent_runs", None) or [] if isinstance(r, dict)]
    rows += [(str(r.get("role") or "role"), r)
             for r in getattr(session, "role_reports", None) or [] if isinstance(r, dict)]
    for who, rec in rows:
        if "step_limit" not in rec:
            continue
        label = config.step_limit_text(rec.get("step_limit"))
        seen.setdefault(_ident(who, 40), {}).setdefault(label, 0)
        seen[_ident(who, 40)][label] += 1
    return [f"{who}: " + ", ".join(f"{lim} ({n} run{'s' if n != 1 else ''})"
                                    for lim, n in limits.items())
            for who, limits in seen.items()]


def _analysis_config_fingerprint(session: Any = None) -> dict[str, Any]:
    """The configuration that can change a RESULT, plus a hash of it.

    Only settings that affect analysis: a different port or log level must not look like a
    different analysis. The hash is for comparing two reports at a glance; the values are listed
    so a difference can be explained rather than merely detected. With a project (`session`),
    its effective operating profile (a project override decides it, ADR 0009 D3) and, when one
    is bound, its model per role: both change which model saw what.
    """
    import hashlib

    from . import config
    from . import model_gateway as _mg
    profile = _mg.active_profile(config).value
    binding: dict[str, Any] = {}
    if session is not None:
        profile = effective_profile(session)[0]
        eff = _effective_settings(session)
        for key in ("role_models", "role_fallbacks"):
            value = eff.get(key)
            if isinstance(value, dict) and value:
                binding[key] = {str(k): _ref_text(v) or "unreadable"
                                for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))}
    provider = str(getattr(config, "LLM_PROVIDER", "") or "")
    # No model in force (no provider, or a profile that calls none): no model name either. The
    # configured default name ("claude-sonnet-4-5" with provider "none") was never called.
    in_force = provider.lower() not in ("", "none") and profile != "offline_deterministic"
    relevant = {
        "safety_mode": getattr(config, "SAFETY_MODE", ""),
        "allow_outside_workspace": getattr(config, "ALLOW_OUTSIDE_WORKSPACE", None),
        "report_use_llm_enrichment": getattr(config, "REPORT_USE_LLM_ENRICHMENT", None),
        "operating_profile": profile,
        "llm_provider": provider if in_force else "none",
        "model": (config.active_model() if hasattr(config, "active_model") else "")
        if in_force else "",
    }
    if in_force:
        # How the model was run: only when a model is in force, or a deterministic report's
        # fingerprint would change with settings that played no part in it.
        relevant.update(max_agent_steps=getattr(config, "MAX_AGENT_STEPS", None),
                        prompt_profile=getattr(config, "PROMPT_PROFILE", None),
                        max_run_minutes=getattr(config, "MAX_RUN_MINUTES", None))
        # Only when bound: a project with no binding keeps the fingerprint it always had.
        relevant.update(binding)
    blob = json.dumps(relevant, sort_keys=True, default=str)
    relevant["fingerprint"] = hashlib.sha256(blob.encode("utf-8")).hexdigest()[:12]
    return relevant


def _install_model_text(cfg: dict[str, Any]) -> str:
    """The install's model in force when the report was generated, or why there is none."""
    if cfg.get("model"):
        return f"{cfg['llm_provider']} / {cfg['model']}"
    if cfg.get("operating_profile") == "offline_deterministic":
        return "none: the operating profile (offline_deterministic) calls no model"
    return "none: no model provider is configured"


def _provider_cell(cfg: dict[str, Any], usage: Any = (), bound: bool = False) -> str:
    """The models the project's calls went to (`usage`: its `llm_usage` rows), each with its
    calls, and the install's default labelled as such, when any call is recorded or a model per
    role is `bound`. In the owner's first team run the cell named only the install default, a
    model that answered two fallback calls out of 299 (batch 28). Otherwise the install's model
    in force, as before. The fingerprint (`cfg`) is unchanged by this cell."""
    from . import llm_cost
    default = _install_model_text(cfg)
    rows = [u for u in usage or () if isinstance(u, dict)]
    if not rows and not bound:
        return default
    called = "; ".join(
        f"{llm_cost.model_label(m['provider'], m['model'])} ({_plural(m['calls'], 'call', 'calls')})"
        for m in llm_cost.totals(rows)["models"]) or "no model call recorded"
    return f"{called}; install default: {default}"


def _reproducibility_section(session: Session) -> list[str]:
    """Render the reproducibility data as a report section."""
    data = reproducibility(session)
    L = ["## Reproducibility", "",
         "The inputs and versions this report was produced from. Re-running with the same values "
         "on the same artifact produces the same findings; a difference here explains a difference "
         "in the result.", "",
         "| | |", "|---|---|",
         f"| ReTrace version | `{data['retrace_version']}` |"]
    if data["artifact_sha256"]:
        L.append(_row("Artifact SHA-256", f"`{_ident(data['artifact_sha256'], 128)}`"))
    cfg = data["analysis_config"]
    L += [f"| Analysis configuration | `{cfg['fingerprint']}` |",
          _row("LLM provider / model", _provider_cell(
              cfg, getattr(session, "llm_usage", None),
              bool((data.get("model_binding") or {}).get("bound")))),
          _row("LLM narrative enrichment",
               "off: no model in force" if not cfg["model"]
               else ("on" if cfg["report_use_llm_enrichment"] else "off")),
          _row("Step limit per run", "; ".join(data.get("step_limits") or [])
               or "not recorded"),
          *_binding_rows(data.get("model_binding")),
          f"| Generated | {data['generated_at']}"
          f"{'; ' + RUNNING_NOTE if data.get('generated_while_running') else ''} |", ""]
    L += _model_use_table(data.get("model_use") or [])
    L += _binding_table(data.get("model_binding"))
    L += _fallbacks_table(data.get("model_binding"))
    L += _roles_table(data.get("roles") or [])
    L += _skills_table(data.get("skills") or [], data.get("skills_missing") or [])
    if data["tools"]:
        # Tool names reach this table from finding records (a bridge writer names its own).
        L += ["**Analyzer versions**", "", "| tool | version |", "|---|---|"]
        L += [_row(f"`{_ident(name)}`", f"`{_ident(ver)}`")
              for name, ver in sorted(data["tools"].items())]
        L.append("")
    if data["prompts"]:
        L += ["**Prompt versions** (content hashes; a changed prompt changes its version)", "",
              "| prompt | version |", "|---|---|"]
        L += [_row(f"`{_ident(name)}`", f"`{_ident(ver)}`")
              for name, ver in sorted(data["prompts"].items())]
        L.append("")
    return L


def _binding_rows(mb: Any) -> list[str]:
    """The reproducibility rows on the operating profile in force and the model per role."""
    if not isinstance(mb, dict):
        return []
    rows = [_row("Operating profile in force",
                 f"{_ident(mb.get('profile'), 40)} (source: "
                 f"{SOURCE_TEXT.get(mb.get('profile_source'), 'install setting')})")]
    if not mb.get("bound"):
        rows.append(_row("Model per role", "none bound: every role, and the lead, inherits the "
                                           "install's model"))
    else:
        rows.append(_row("Model per role",
                         f"bound by the {SOURCE_TEXT.get(mb.get('role_models_source'))} "
                         f"(fallbacks: {SOURCE_TEXT.get(mb.get('role_fallbacks_source'))}); "
                         "see the table below"))
    return rows


def _resolved_text(r: Any) -> str:
    from . import llm_cost
    if not isinstance(r, dict):
        return "not resolved"
    text = llm_cost.model_label(r.get("provider"), r.get("model"))
    return f"{text} ({r['class']})" if r.get("class") else text


def _binding_table(mb: Any) -> list[str]:
    """The model per role in force when the report was generated: each key's reference and
    fallback as configured, and what it resolves to. Only when something is bound."""
    if not isinstance(mb, dict) or not mb.get("bound"):
        return []
    L = ["**Model per role** (the binding in force when this report was generated, from the "
         f"{SOURCE_TEXT.get(mb.get('role_models_source'))}; `*` is every role not named; "
         "which model each call actually went to is recorded per call, under Model use by "
         "role)", "",
         "| role | reference | fallback | resolves to |", "|---|---|---|---|"]
    for r in mb.get("roles") or []:
        if not isinstance(r, dict):
            continue
        resolved = "" if r.get("role") == "*" else _resolved_text(r.get("resolves_to"))
        fb = r.get("resolves_to", {}) or {}
        if r.get("fallback") and isinstance(fb, dict) and fb.get("fallback"):
            resolved += f"; fallback {_resolved_text(fb['fallback'])}"
        L.append(_row(_code(_key_text(r.get("role"))), _code(_ref_text(r.get("reference")))
                      or "unreadable",
                      _code(_ref_text(r.get("fallback"))) if r.get("fallback") else "none",
                      resolved or "—"))
    return L + [""]


def _fallbacks_table(mb: Any) -> list[str]:
    """Every fallback that fired (D4): the role, the model that failed and the model that
    answered in its place. Said as "none" when fallbacks are configured and none fired."""
    if not isinstance(mb, dict):
        return []
    fired = [f for f in mb.get("fallbacks_fired") or [] if isinstance(f, dict)]
    configured = any(isinstance(r, dict) and r.get("fallback") for r in mb.get("roles") or [])
    if not fired:
        return (["**Fallbacks that fired**: none. Every recorded call was answered by the model "
                 "it was sent to first.", ""] if configured else [])
    L = ["**Fallbacks that fired** (a call that failed on its model before any answer and was "
         "answered by the role's fallback, of the same class; the answer is the fallback "
         "model's)", "",
         "| role | model that failed | why it failed | model that answered | calls |",
         "|---|---|---|---|---|"]
    L += [_row(_who_text(f.get("role")), f.get("failed"), f.get("reason"), f.get("answered_by"),
               f.get("calls") or 0) for f in fired]
    return L + [""]


def _who_text(name: Any) -> str:
    """Who made a model call, as usage rows name it: a role, `lead`, `single`, or the purpose of
    a call outside the agent loop ("report enrichment"). Letters, digits, spaces, `_`, `-`."""
    return " ".join(_re.sub(r"[^A-Za-z0-9 _-]", "", str(name or "")).split())[:40] or "?"


def _model_use_table(rows: list[dict[str, Any]]) -> list[str]:
    """Which model each role used, with its calls, tokens and estimated cost. A call with no
    price is counted and said (`llm_cost.cost_text`), never shown as a cost of 0."""
    from . import llm_cost
    if not rows:
        return []
    L = ["**Model use by role** (the provider and model each call was sent to, as recorded "
         "when it was made; costs are estimates)", "",
         "| role | provider · model | model calls | input tokens | output tokens "
         "| cache tokens (written / read) | estimated cost |", "|---|---|---|---|---|---|---|"]
    for r in rows:
        L.append(_row(_who_text(r["role"]), llm_cost.models_text(r.get("models")),
                      r.get("calls") or 0, r.get("input_tokens") or 0,
                      r.get("output_tokens") or 0,
                      f"{r.get('cache_creation_input_tokens') or 0} / "
                      f"{r.get('cache_read_input_tokens') or 0}",
                      llm_cost.cost_text(r)))
    return L + [""]


def role_origin_text(r: dict[str, Any]) -> str:
    """A role's origin as the tables print it; a library role's with its version."""
    return (f"{r['origin']}, version {r['version']}" if isinstance(r.get("version"), int)
            else r["origin"])


def _roles_table(rows: list[dict[str, Any]]) -> list[str]:
    """The team roles the delegations ran, with the origin and SHA-256 of the role text used."""
    if not rows:
        return []
    L = ["**Team roles used** (origin of each role's text and the SHA-256 of the role file as "
         "it ran; an analyst override replaces the built-in role of the same name)", "",
         "| role | origin | role text SHA-256 | delegations |", "|---|---|---|---|"]
    L += [_row(r["role"], role_origin_text(r),
               f"`{r['sha256']}`" if r["sha256"] else "not recorded",
               r["delegations"]) for r in rows]
    return L + [""]


def loads_text(r: dict[str, Any]) -> str:
    """A skill's loads cell: the loads, and the requests the data policy withheld, apart."""
    withheld = int(r.get("withheld") or 0)
    return str(int(r.get("loads") or 0)) + (f"; withheld by data policy {withheld}"
                                             if withheld else "")


def _skills_table(rows: list[dict[str, Any]], missing: list[dict[str, Any]]) -> list[str]:
    """The analyst skills the runs loaded (batch 26), and the names asked for and not found."""
    L: list[str] = []
    if rows:
        L += ["**Analyst skills loaded** (guidance from the analyst library that a role loaded "
              "with vuln_checklist, by version and the SHA-256 of the text as it was loaded; a "
              "request the data policy kept from the model is counted apart, never as a load)",
              "", "| skill | scope | version | SHA-256 | loads |", "|---|---|---|---|---|"]
        L += [_row(r["name"] if _SKILL_NAME.fullmatch(str(r["name"])) else "?", r["scope"],
                   r["version"], f"`{_ident(r['sha256'], 64)}`", loads_text(r)) for r in rows]
        L.append("")
    if missing:
        L += ["Checklists or analyst skills requested and not available: "
              + ", ".join(f"`{_ident(m['name'], 48)}` ({m['requests']})" for m in missing[:50]),
              ""]
    return L


def _methodology(rv: dict[str, Any]) -> list[str]:
    scored, n_conf = rv["cvss"]["scored"], rv["cvss"]["confirmed"]
    return [
        f"## {T['s4']}", "", f"### {T['obj']}",
        "The analysis aims to assess the overall security level of the binary, documenting the "
        "presence or absence of exploitable vulnerabilities. It follows a structured workflow: "
        "**Triage → Classification → Capability mapping → Attack surface → Vulnerability hunting "
        "→ Exploitability → Reporting → Validation**, combining static analysis (disassembly/"
        "decompilation, strings, imports, attack surface) and, where applicable, dynamic analysis "
        "(debugger).",
        "", "### Common Vulnerability Scoring System (CVSS)",
        "Severity bands follow the CVSS v3.1 qualitative ranges in the table below.", "",
        f"| {T['sev']} | CVSS Score | {T['cvss_def']} |", "| --- | --- | --- |",
        f"| {T['crit']} | 9.0 – 10.0 | Immediate exploitation. Immediate intervention and patching. |",
        f"| {T['high']} | 7.0 – 8.9 | More complex exploitation but high impact. Prioritised patching. |",
        f"| {T['med']} | 4.0 – 6.9 | Present but not directly exploitable or with prerequisites. Planned patching. |",
        f"| {T['low']} | 0.1 – 3.9 | Not directly exploitable; increases the attack surface. |",
        f"| {T['info']} | N/A | No known vulnerability; hardening guidance. |", "",
        "A CVSS base score is given only for confirmed findings, and only from a complete vector "
        "recorded for the finding: no vector is estimated. Each vector is shown with its source: "
        "engine-justified (a deterministic analyzer's finding whose every metric cites an "
        "evidence id), authored by the AI model, or analyst-assessed, with the per-metric "
        "rationale where one was recorded. Unconfirmed leads carry no vector; their potential "
        f"severity is shown instead. **{scored} of {n_conf}** confirmed "
        f"{'finding carries' if n_conf == 1 else 'findings carry'} a complete vector.", "",
    ]


def _mitigation_profile(session: Session) -> list[str]:
    mits = _mitigation_rows(session)
    if not mits:
        return []
    L = [f"### {T['mitig_h']}", "", f"| **{T['mitig_col']}** | **{T['status']}** |", "| --- | --- |"]
    for m in mits:
        state = T["present"] if m.get("present") else T["absent"]
        L.append(_row(_neutral(m.get("name", "?")), state))
    return L + [""]


#: What each operating profile lets the model gateway send to a cloud provider
#: (`model_gateway._ALLOWED_REMOTE`), in the report's words.
_PROFILE_MEANING = {
    "offline_deterministic": "no model is called",
    "local_only": ("a model is called only at a loopback address or a declared local model host "
                   "(still redacted); no cloud provider"),
    "hybrid": ("a cloud provider may receive metadata and finding text, classified, redacted "
               "and recorded in the egress ledger; strings, disassembly, decompiled code and "
               "bytes of the artefact may not be sent to it"),
    "frontier": ("a cloud provider may receive any class of context, including decompiled code "
                 "and extracts of the artefact, classified, redacted and recorded in the egress "
                 "ledger"),
}

#: Where a recorded call went, from the verdict stored with it (`llm_cost.egress_at_call`,
#: which uses the gateway's endpoint classifier).
_WHERE_TEXT = {
    "cloud": ("cloud provider: the context of each request left the analysis host, classified "
              "and redacted under the operating profile, and the request is recorded in the "
              "egress ledger"),
    "loopback": ("local-model provider at a loopback endpoint when the call was made: requests "
                 "stayed on the analysis host"),
    "declared": ("local-model provider at a declared local model host (local_model_hosts) when "
                 "the call was made: the context of each request left the analysis host for "
                 "that host, redacted"),
    "network": ("local-model provider at an endpoint that was neither loopback nor a declared "
                "local model host when the call was made: the context of each request left the "
                "analysis host for that endpoint, classified, redacted and recorded in the "
                "egress ledger like a cloud request"),
    "unknown": "provider not recognised: where its requests went is not recorded",
    "unrecorded": ("local or unrecognised provider; the call was recorded before ReTrace kept "
                   "its endpoint, so where its requests went is not recorded"),
}


def _where_of(u: dict[str, Any]) -> str:
    """The egress verdict recorded with a usage row; a row from before W1-10 has none, and only
    a cloud provider's can then be stated."""
    from . import model_gateway as _mg
    where = str(u.get("egress") or "")
    if where in ("cloud", "loopback", "declared", "network", "unknown"):
        return where
    return "cloud" if _mg.is_remote(str(u.get("provider") or "")) else "unrecorded"


def model_use(session: Session) -> dict[str, Any]:
    """What the project records about model use, and the operating profile in force, for the
    scope section. Nothing here is assumed: a call's provider, model, profile and destination
    are those recorded with it when it was made (`session.llm_usage`, `llm_cost.usage_entry`);
    agents and AI-model text come from the findings and evidence.

    Returns {profile, profile_source ("project" when the project's override decides it, else
    "install"), profile_meaning, calls: [{provider, model, n, where, profiles}],
    external_agents: [names], model_findings: n, conversation: bool}.
    """
    profile, source = effective_profile(session)
    counts: Counter = Counter()
    profiles: dict[tuple, set] = {}
    for u in getattr(session, "llm_usage", None) or []:
        if isinstance(u, dict):
            key = (str(u.get("provider") or "unknown"), str(u.get("model") or "unknown"),
                   _where_of(u))
            counts[key] += 1
            if u.get("profile"):
                profiles.setdefault(key, set()).add(str(u["profile"]))
    calls = [{"provider": p, "model": m, "where": w, "n": n,
              "profiles": sorted(profiles.get((p, m, w), ()))}
             for (p, m, w), n in sorted(counts.items())]
    agents = sorted({str(f.get("produced_by_tool"))[len("external:"):] or "agent"
                     for f in session.findings or [] if isinstance(f, dict)
                     and str(f.get("produced_by_tool") or "").startswith("external:")})
    if any(isinstance(e, dict) and e.get("produced_by") == "bridge"
           for e in getattr(session, "evidence", None) or []) and not agents:
        agents = ["agent"]
    return {
        "profile": profile,
        "profile_source": source,
        "profile_meaning": _PROFILE_MEANING.get(profile, "unknown profile"),
        "calls": calls,
        "external_agents": agents,
        "model_findings": sum(1 for f in session.findings or []
                              if isinstance(f, dict) and _is_model(f)),
        "conversation": any(_model_message(m) for m in getattr(session, "messages", None) or []),
    }


def _model_use_rows(session: Session, enrichment: Any = None) -> list[str]:
    """The scope rows on model use and egress (`model_use`). They state what is recorded and
    what the settings permit; they never claim the analysis was offline or local-only unless
    the records show it. `enrichment` is the usage row of the call that drafted the report's
    AI-assisted sections, when there is one (W1-10 review C1)."""
    mu = model_use(session)
    # A project's own profile is said as such (ADR 0009, D3): it decided this project's egress.
    own = " (this project's override of the install setting)" \
        if mu.get("profile_source") == "project" else ""
    rows = [_row("Operating profile (when this report was generated)",
                 f"{mu['profile']}{own}: {mu['profile_meaning']}")]
    for c in mu["calls"]:
        under = (f" under the {', '.join(c['profiles'])} profile" if c["profiles"] else "")
        rows.append(_row("Model calls recorded",
                         f"{_ident(c['provider'], 40)} / {_ident(c['model'], 80)}: "
                         f"{_plural(c['n'], 'call', 'calls')}{under}; {_WHERE_TEXT[c['where']]}"))
    if not mu["calls"]:
        if mu["model_findings"] or mu["conversation"]:
            rows.append(_row("Model calls recorded",
                             "none metered for this project, although AI-model text is present; "
                             "which model wrote it, and where it ran, is not recorded"))
        else:
            rows.append(_row("Model calls recorded", "none: no model call is recorded for this "
                                                     "project"))
    if isinstance(enrichment, dict):
        rows.append(_row("AI-assisted report sections",
                         f"{T['ai_h1']} and {T['ai_h2']} were drafted by "
                         f"{_ident(enrichment.get('provider'), 40)} / "
                         f"{_ident(enrichment.get('model'), 80)} "
                         f"({_WHERE_TEXT[_where_of(enrichment)].split(':')[0]}) when this report "
                         "was generated; that call is counted above"))
    if mu["external_agents"]:
        # The fixed sentence first; the names the agents gave, as identifiers in code spans
        # (W1-10 review S5: a name is the writer's text).
        names = ", ".join(f"`{n}`" for n in (_ident(a, 60) for a in mu["external_agents"]) if n)
        rows.append(_row("External agent",
                         "Findings or evidence were posted by an external agent; ReTrace does "
                         "not record which model it used or where that model ran. Agent names "
                         f"as posted: {names or 'none given'}"))
    return rows


def _activity_window(session: Session) -> str:
    """First and last recorded tool call, or "" when the log holds no timestamp."""
    stamps = []
    for e in getattr(session, "investigation_log", None) or []:
        if not is_tool_call(e):
            continue                     # a runtime plan's record, a meta or control row
        try:
            stamps.append(float(e.get("ts")))
        except (AttributeError, TypeError, ValueError):
            continue
    if not stamps:
        return ""
    first, last = _when(min(stamps)), _when(max(stamps))
    if not first:
        return ""
    if len(stamps) == 1:
        return f"{first} (one recorded tool call)"
    calls = f"{len(stamps)} recorded tool calls"
    return f"{first} to {last} ({calls})" if last != first else f"{first} ({calls})"


def _scope(session: Session, app_name: str, enrichment: Any = None) -> list[str]:
    """The scope rows, from the target profile, the project's records and the settings in force.

    W1-10: this used to print "Local analysis via ReTrace (offline)" and "White box" whatever
    happened, under a default operating profile that permits cloud egress.
    """
    p = _profile(session)
    L = [f"### {T['perimeter']}", "", f"| {T['elem']} | {T['value']} |", "| --- | --- |",
         _row("Report generated", time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()))]
    window = _activity_window(session)
    if window:
        L.append(_row("Activity window", window))
    L += [_row("Analysed artefact", "Compiled binary; no source code"),
          *_model_use_rows(session, enrichment),
          _row("Application", app_name),
          # The stored artefact (W3-4): an upload's generated name, kept for traceability when
          # the application is named by its original file name.
          *([_row("Stored artefact", _code(_ident(p.get("file"), 120)))]
            if _stored_target_name(session) and p.get("file")
            and p.get("file") != _stored_target_name(session) else []),
          _row("Format / Architecture",
               f"{_neutral(p.get('format', 'n/a'))} · {_neutral(p.get('arch', 'n/a'))}"),
          _row("Size", f"{p['size']} bytes" if p.get("size") is not None else "n/a"),
          _row("MD5", _ident(p.get("md5"), 64) or "n/a"),
          _row("SHA-256", _ident(p.get("sha256"), 128) or "n/a"), ""]
    return L


def _cwe_index(rv: dict[str, Any]) -> list[str]:
    """5.1 — confirmed vulnerabilities and unconfirmed leads grouped by CWE, worst first.

    Refuted hypotheses and observations are not vulnerabilities and are not indexed here.
    """
    from collections import defaultdict
    no_cwe = "No CWE"
    by_cwe: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for f in rv["confirmed"] + rv["unconfirmed"]:
        by_cwe[_cwe_str(f, no_cwe)].append(f)
    if not by_cwe:
        return []
    L = [f"### {T['cwe_idx']}", "",
         f"| **{T['cwe_col']}** | **{T['nfind']}** | **{T['confirmed_col']}** "
         f"| **{T['tovalidate_col']}** | **{T['maxsev']}** |", "| --- | --- | --- | --- | --- |"]
    for cwe, fs in sorted(by_cwe.items(), key=lambda item: min(_sev(x) for x in item[1])):
        n_conf = sum(1 for f in fs if bucket_of(f) == "confirmed")
        L.append(_row(_cwe_links(cwe), len(fs), n_conf, len(fs) - n_conf,
                      _sev_label(sorted(fs, key=_sev)[0])))
    return L + [""]


def _overview(rv: dict[str, Any]) -> list[str]:
    intro = ("This section summarises the risk-exposure profile. The analysis, however thorough, "
             "cannot be considered exhaustive.")
    L = [f"## {T['s5']}", "", intro, "", f"**{T['distrib']}**", ""]
    sev = rv["severity"]
    total = sum(sev["total"].values())
    maxc = max(sev["total"].values()) if total else 0
    sevkeys = {"CRITICAL": T["crit"], "HIGH": T["high"], "MEDIUM": T["med"], "LOW": T["low"], "INFO": T["info"]}
    for band in _BANDS:
        n = sev["total"][band]
        pct = round(100 * n / total) if total else 0
        bar = "█" * int(round(20 * n / maxc)) if (maxc and n) else ""
        L.append(f"- **{sevkeys[band]}**: {n} ({pct}%; {sev['confirmed'][band]} confirmed, "
                 f"{sev['unconfirmed'][band]} to validate) {bar}".rstrip())
    L.append("")
    c = rv["counts"]
    L.append(f"{T['total']}: {total} — {c['confirmed']} confirmed "
             f"{'vulnerability' if c['confirmed'] == 1 else 'vulnerabilities'} and "
             f"{c['unconfirmed']} unconfirmed {'lead' if c['unconfirmed'] == 1 else 'leads'}.")
    L.append("")
    L += _cwe_index(rv)
    return L


def _engine_cell(f: dict[str, Any]) -> str:
    """One-cell form of the engine review, for the summary tables."""
    from .engine import adapter as _adapter
    dr = f.get("deterministic_review") or {}
    if not dr:
        return "not recorded"
    if _adapter.is_rejection(f):
        return "no objection"
    if _adapter.disagrees(f):
        wrong = [c for c in dr.get("grounding") or []
                 if isinstance(c, dict) and c.get("ok") is False]
        if wrong:
            return f"**disagrees**: {len(wrong)} fact check(s) failed"
        return f"**disagrees**: at most {dr.get('status')}"
    return "engine verdict" if dr.get("applied") else "agrees"


def _summary_table(rv: dict[str, Any]) -> list[str]:
    L = [f"## {T['s6']}", "",
         "Confirmed vulnerabilities and unconfirmed leads are listed apart. Refuted hypotheses "
         "(7C) and observations (7D) are not vulnerabilities and are not listed here.", "",
         f"### {T['s6_1']}", "",
         f"| # | {T['vuln']} | {T['sev']} | CVSS | CWE | {T['status']} | {T['engine_col']} "
         f"| {T['reco']} |",
         "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    if not rv["confirmed"]:
        L.append(f"| — | {T['no_conf']} | — | — | — | — | — | — |")
    for f in rv["confirmed"]:
        L.append(_row(rv["sections"].get(str(f.get("id")), "—"), _title_cell(f), _sev_label(f),
                      _cvss_cell(f), _cwe_str(f), _status_label(f), _engine_cell(f),
                      _text_cell(f, "recommendation", 80)))
    L += ["", f"### {T['s6_2']}", "",
          "A lead is a possible vulnerability that has not been demonstrated. Its severity is "
          "the one claimed for it; it carries no CVSS score until it is confirmed.", "",
          f"| # | {T['lead_col']} | {T['claimed_col']} | {T['pot_col']} | CWE | {T['status']} "
          f"| {T['engine_col']} | {T['next_col']} |",
          "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    if not rv["unconfirmed"]:
        L.append(f"| — | {T['no_lead']} | — | — | — | — | — | — |")
    for f in rv["unconfirmed"]:
        steps = f.get("missing_validation_steps")
        nxt = _text_cell(f, "missing_validation_steps" if steps else "recommendation", 80)
        L.append(_row(rv["sections"].get(str(f.get("id")), "—"), _title_cell(f), _sev_label(f),
                      _SEV_LABEL[_band(f.get("potential_severity") or f.get("severity"))],
                      _cwe_str(f), _status_label(f), _engine_cell(f), nxt))
    L += [""]
    L += _remediation_plan(rv)
    return L


_PRIORITY_RANK = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}
_BASIS = {"confirmed": "Confirmed", "unconfirmed": "To validate", "observations": "Observation"}


def _remediation_plan(rv: dict[str, Any]) -> list[str]:
    """Deterministic, always-present remediation priority list.

    Ordered by the engine's `remediation_priority` (P1..P4: an unconfirmed lead is at best P3,
    because the first action on it is to validate it), then by severity, then confirmed before
    unconfirmed, then by confidence. Refuted hypotheses are not listed. No LLM, no invented
    content.
    """
    # A lead kept as an observation (A2) is not a finding: it has no priority and is not listed.
    items = (rv["confirmed"] + rv["unconfirmed"]
             + [f for f in rv["observations"] if not kept_as_observation(f)])
    L = [f"### {T['s6_3']}", ""]
    if not items:
        return L + [T["no_remediation"], ""]
    order = {"confirmed": 0, "unconfirmed": 1, "observations": 2}
    ordered = sorted(items, key=lambda f: (
        _PRIORITY_RANK.get(str(f.get("remediation_priority") or ""), 4), _sev(f),
        order[bucket_of(f)], -fx.confidence_value(f.get("confidence"), fx.confidence(f))))
    L += [T["remediation_intro"], "",
          f"| # | {T['prio']} | {T['vuln']} | {T['basis_col']} | {T['sev']} | CVSS "
          f"| {T['action']} |",
          "| --- | --- | --- | --- | --- | --- | --- |"]
    for i, f in enumerate(ordered, 1):
        title = _title(f, clip=48) + (" (model)" if _is_model(f) else "")
        L.append(_row(i, f.get("remediation_priority") or "—", title, _BASIS[bucket_of(f)],
                      _sev_label(f), _cvss_cell(f), _text_cell(f, "recommendation", 90)))
    return L + [""]


def _row(*cells: Any) -> str:
    """One Markdown table row; every cell goes through `_cell` (W1-4 review S4)."""
    return "| " + " | ".join(_cell(c) for c in cells) + " |"


# ---------------------------------------------------------------- detailed findings
def _when(ts: Any) -> str:
    try:
        return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(float(ts)))
    except (TypeError, ValueError, OverflowError, OSError):
        return ""


def _title_of(entry: dict[str, Any]) -> str:
    """A title shown OUTSIDE its own finding's heading (a merged or related look-alike). A title
    the AI model wrote passes the claim filter there like any other model text."""
    if str(entry.get("origin") or "") == "llm":
        t = _model_text(entry.get("title"), entry.get("evidence_refs"))
        return f"\"{_unquote(t)}\"" if t else "(title removed by the unsupported-claim filter)"
    # A merged look-alike (`merged_verdicts`) carries no history: nothing says the analyst
    # created it, so its title is not trusted as the analyst's (W3-2 review).
    t = (_trusted_line(entry.get("title")) if _is_analyst(entry) and entry.get("origin_history")
         else _neutral(neutralise_labels(_one_line(_strip_controls(str(entry.get("title") or ""))),
                                         QUOTED_WORDS)))
    return f"\"{_unquote(t)}\"" if t else "(no title)"


def _unquote(text: str) -> str:
    """A `"` inside a quoted title printed as U+2033 (″): the title cannot close its own quotes
    and go on with labels of its own ('x" by analyst, CONFIRMED_DYNAMIC', W1-8 review H2)."""
    return text.replace('"', "″")


_ID_DROP = _re.compile(r"[^A-Za-z0-9.:-]")


def _id_text(value: Any, n: int = 40) -> str:
    """An evidence or finding id printed as text (not in a code span): letters, digits, `.`,
    `:` and `-` only (E-0001, F-1a2b3c...). A writer's cited id such as `<h2>VERIFIED</h2>` or
    `__x__` can then open no HTML and no emphasis (W25-6 review M2b); `_ident` keeps `<`, `>`,
    `/`, `=` and `_` for locations, which are printed in code spans."""
    return _ID_DROP.sub("", str(value or ""))[:n]


def _ids(values: Any, n: int = 40) -> str:
    """Evidence or finding ids as one comma-separated list (`_id_text`)."""
    if not isinstance(values, (list, tuple)):
        values = [values] if values else []
    return ", ".join(i for i in (_id_text(v, n) for v in values) if i)


def _location_text(loc: Any) -> str:
    """An evidence record's location: module+RVA when it has one, else its key=value pairs.

    The location comes from tool arguments (the model's, a bridge's) and from target symbol
    names, so only identifier and address characters survive (`_ident`): it is printed in a
    code span before the producer label and cannot imitate that label (W1-4 review S3).
    """
    if not isinstance(loc, dict) or not loc:
        return ""
    module = loc.get("module")
    rva = loc.get("rva") or loc.get("offset")
    if module and rva:
        return _ident(f"{module}+{rva}")
    return _ident(" ".join(f"{k}={v}" for k, v in loc.items() if v).replace(" ", ","))


#: Who made an evidence record, in the report's words (`evidence.make(produced_by=...)`).
PRODUCER_LABEL = {"host": "produced by ReTrace", "bridge": "posted by an external agent"}


def _evidence_items(refs: list[Any], index: dict[str, Any]) -> list[str]:
    from . import evidence as _ev
    out = []
    for r in refs:
        rid = _id_text(r, 40) or "?"
        rec = index.get(str(r))
        if rec is None:
            out.append(f"{rid} (not in the evidence store)")
            continue
        if _ev.is_runtime_record(rec):
            kind = "runtime observation"
        elif _ev.is_tool_record(rec):
            kind = "tool output"
        else:
            kind = "not tool output"
        producer = PRODUCER_LABEL.get(str(rec.get("produced_by") or ""), "producer not recorded")
        tool = _ident(rec.get("tool_name"), 60)
        src = _id_text(rec.get("source"), 20) or "?"
        loc = _location_text(rec.get("location"))
        # Writer-influenced parts (tool name, location) come first, in code spans of identifier
        # characters; the labels ReTrace computed come last.
        out.append(f"{rid} ({src}{' `' + tool + '`' if tool else ''}"
                   f"{' at `' + loc + '`' if loc else ''}: {kind}, {producer})")
    return out


def _rejection_line(f: dict[str, Any]) -> str:
    """The engine review of a rejected finding, in both authority modes (`adapter.review`: a
    rejection always agrees). Fixed wording: "agrees" would read as independent corroboration,
    and the engine derives nothing that could corroborate or contest a model's or an analyst's
    rejection."""
    owner = {"llm": "the AI model's", "human": "the analyst's", "": "the analyst's"}.get(
        str(f.get("origin") or ""))
    if _analyst_rejected(f):
        owner = "the analyst's"           # the analyst decided or confirmed it (W3-2)
    line = "Engine review: no objection. A rejection is its owner's decision and the engine keeps it"
    if owner is None:
        return line + "."
    line += (f"; it does not derive source->sink, fingerprints or anti-FP observations from "
             f"{owner} evidence, so the rejection rests on {owner} reasoning.")
    if (f.get("evidence_bundle") or {}).get("runtime_observed"):
        line += " A runtime record cited with a rejection is not read as evidence for the bug."
    return line


def _engine_review_line(f: dict[str, Any]) -> str:
    """The engine review, one labelled line (ADR 0006 consequences; ADR 0007 §6)."""
    from .engine import adapter as _adapter
    from .engine import status as _st
    dr = f.get("deterministic_review") or {}
    if not dr:
        return "Engine review: not recorded for this finding."
    status = _status_label(f)
    engine = _st.normalize(dr.get("status"))
    reasons = _neutral("; ".join(str(r) for r in dr.get("reasons") or [])) or "no reason recorded"
    wrong = [c for c in dr.get("grounding") or []
             if isinstance(c, dict) and c.get("ok") is False]
    if _adapter.is_rejection(f):
        return _rejection_line(f)
    if _adapter.disagrees(f):
        if wrong:
            # The grounded review (W2-9): facts the engine checked against the binary and knows
            # to be wrong (checks that could not tell are not counted). "At most" is said only
            # when the engine's status is below the declared one.
            facts = _neutral("; ".join(f"{c.get('check')}: {c.get('detail')}" for c in wrong))
            lower = _st.rank(engine) < _st.rank(_st.normalize(status))
            return (f"**Engine review: disagrees.** Checked against the binary, "
                    f"{len(wrong)} stated fact(s) do not hold: {facts}."
                    + (f" The engine would allow at most {engine}." if lower else "")
                    + " Status kept as declared by the AI model (LLM-first).")
        return (f"**Engine review: disagrees.** The deterministic engine would allow at most "
                f"{engine}: {reasons}. Status kept as declared by the AI model (LLM-first).")
    if dr.get("applied"):
        return (f"Engine review: applied. The reported status {status} is the deterministic "
                f"engine's verdict ({reasons}).")
    return (f"Engine review: agrees. The evidence supports {engine}, and the declared status "
            f"{status} does not exceed it ({reasons}).")


def _apart_reason(f: dict[str, Any], other: dict[str, Any]) -> str:
    """Why two look-alikes are separate entries (`dedup._keep_apart`)."""
    from .engine import dedup as _dedup
    if _dedup.decision_of(f) != _dedup.decision_of(other):
        return "an analyst decided one of them and not the other in the same way"
    if _dedup.decision_of(f):
        return "the analyst's decisions left them with different verdicts"
    return "a different owner gave a different verdict"


def role_name(value: Any) -> str:
    """A team role's name as printed ("validator", "static"): letters, digits, `-` and spaces
    only (an underscore reads as a space), at most 30 characters; "" when nothing is left."""
    return " ".join(_re.sub(r"[^A-Za-z0-9 -]", "", str(value or "").replace("_", " "))
                    .split())[:30].strip()


def related_to(f: dict[str, Any]) -> str:
    """The finding id this entry was recorded beside (`related_to`, batch 31, A2: a write that
    names a different CWE or location than an existing finding is admitted as its own entry and
    points to that one), as `_id_text` prints it; "" when there is none or it is not an F- id."""
    rid = f.get("related_to") if isinstance(f, dict) else None
    rid = _id_text(rid) if isinstance(rid, str) else ""
    return rid if rid.startswith("F-") and len(rid) > 2 else ""


def related_to_line(f: dict[str, Any], rv: dict[str, Any]) -> str:
    """"Related to F-...", with the other entry's computed verdict and section when it is in
    the view, or "" when the entry names none. The other entry's title comes last."""
    rid = related_to(f)
    if not rid:
        return ""
    why = ("recorded as its own entry because it names a different CWE or location than that "
           "finding")
    other = next((x for x in rv.get("findings") or [] if str(x.get("id")) == rid), None)
    if other is None:
        return (f"Related to {rid}: {why}; {rid} is not listed as an entry of this report (it "
                "may have been merged into another entry, or removed).")
    where = rv["sections"].get(rid) or ("7D" if bucket_of(other) == "observations" else "")
    verdict = (f"{KEPT_AS_OBSERVATION_WORDS} (no severity)" if kept_as_observation(other)
               else f"{_status_label(other)} / {_sev_label(other)}, "
                    f"{BUCKET_LABEL[bucket_of(other)]}")
    return (f"Related to {rid}: {why}; {rid} is {verdict}"
            f"{' (see ' + where + ')' if where else ''}: {_title_of(other)}.")


def disputed_by(f: dict[str, Any]) -> str:
    """The team role whose write on this finding is its open dispute (`model_dispute.by_role`,
    batch 31, A2: present only on a cross-role dispute), as `role_name` prints it; "" for a
    dispute that names no role."""
    d = f.get("model_dispute")
    return role_name(d.get("by_role")) if isinstance(d, dict) else ""


#: At most this many further roles' disputes are kept on a finding (`other_disputes`, A2).
OTHER_DISPUTES_MAX = 3


def open_disputes(f: dict[str, Any]) -> list[dict[str, Any]]:
    """The finding's open disputes: `model_dispute`, then each of `other_disputes` (further
    roles' disputes, same shape, at most OTHER_DISPUTES_MAX)."""
    first = f.get("model_dispute")
    out = [first] if isinstance(first, dict) and first else []
    others = f.get("other_disputes")
    out += [d for d in (others if isinstance(others, list) else [])
            if isinstance(d, dict) and d][:OTHER_DISPUTES_MAX]
    return out


def dispute_roles(f: dict[str, Any]) -> list[str]:
    """The roles that dispute this finding (`open_disputes` with a `by_role`), once each."""
    out: list[str] = []
    for d in open_disputes(f):
        role = role_name(d.get("by_role"))
        if role and role not in out:
            out.append(role)
    return out


def status_raised_by(f: dict[str, Any]) -> str:
    """The role whose status raise was applied to this finding (`status_by: "llm:<role>"`,
    batch 31), as `role_name` prints it; "" when none."""
    by = f.get("status_by")
    if not (isinstance(by, str) and by.startswith("llm:")):
        return ""
    return role_name(by[4:])


def status_by_line(f: dict[str, Any]) -> str:
    """"Confirmed by the <role> role (status raised with new evidence)" when another role's raise
    stands and the reported status is confirmed; when the reported status is lower (the gate
    capped it), the raise is stated with the status reported. "" when no role raised it."""
    from .engine import status as _st
    role = status_raised_by(f)
    if not role:
        return ""
    if _st.is_confirmed(_st.normalize(f.get("status"))):
        return f"Confirmed by the {role} role (status raised with new evidence)."
    return (f"Status raised by the {role} role with new evidence; the status reported here is "
            f"{_status_label(f)}.")


#: The fields of a dispute's `text` (the writer's prose, filtered at admission), in print order.
_DISPUTE_TEXT_FIELDS = ("title", "description", "impact", "recommendation", "plain", "narrative")
#: How much of each field of a dispute's `text` the report prints.
DISPUTE_TEXT_CLIP = 400


def _end(text: str) -> str:
    """`text` ending in a full stop (or the mark it has), so the next sentence starts cleanly."""
    text = text.rstrip()
    return text if not text or text.endswith((".", "!", "?", "…")) else text + "."


def _dispute_text_line(d: dict[str, Any], known: list[Any], role: str) -> str:
    """"What the <role> role wrote": the writer's own text, kept on the dispute and not applied
    (`text`), each field through the unsupported-claim filter, in quotes it cannot close, after
    the label. "" when there is none."""
    text = d.get("text")
    if not isinstance(text, dict) or not text:
        return ""
    keys = [k for k in _DISPUTE_TEXT_FIELDS if k in text] + sorted(
        str(k) for k in text if k not in _DISPUTE_TEXT_FIELDS)
    parts = []
    for k in keys:
        shown = _model_text(text.get(k), known, clip=DISPUTE_TEXT_CLIP)
        if shown:
            parts.append(f"{_id_text(k, 30) or 'text'}: \"{_unquote(shown)}\"")
    if not parts:
        return ""
    who = f"the {role} role" if role else "the AI model"
    return (f"What {who} wrote (AI model text, not verified, not applied to the finding): "
            + "; ".join(parts) + ".")


def _one_dispute(f: dict[str, Any], d: dict[str, Any], also: bool = False) -> list[str]:
    """One open dispute as report lines: the dispute itself, then what its writer wrote."""
    from .engine import intake as _intake
    from .engine import status as _st
    changes = []
    if d.get("status"):
        changes.append(f"status {_st.normalize(d.get('from_status'))} → {_st.normalize(d['status'])}")
    if d.get("severity"):
        changes.append(f"severity {_band(d.get('from_severity'))} → {_band(d['severity'])}")
    known = list(f.get("evidence_refs") or []) + list(d.get("evidence_refs") or [])
    raw = str(d.get("reason") or "")
    if not raw or raw == "no reason given":
        # The model gave no `dispute_reason` (add_finding's field for it, stored here by
        # admission; a dispute recorded before the field existed has none): its reasoning, if
        # any, is in its prose, which admission keeps beside the finding as the model's note
        # (`model_enrichment`), never in the dispute. Pointed to, not copied: the note is
        # printed, labelled, with the finding. A reason it gave is printed below as model text
        # (one line, through the unsupported-claim filter, in this line labelled as the AI
        # model's proposal).
        reason = ("none given as a separate reason; the text the AI model wrote with its "
                  "changes to this finding is its Model note." if _model_note(f)
                  else "none given.")
        written = ""
    else:
        written = _model_text(raw, known)
        reason = written or "removed by the unsupported-claim filter."
    cited = _ids(d.get("evidence_refs")) or "none"
    when = _when(d.get("ts"))
    role = role_name(d.get("by_role"))
    if not role:
        line = (f"**Model dispute (proposed by the AI model{' on ' + when if when else ''}; not "
                f"applied, it needs an analyst's review):** {'; '.join(changes) or 'no change'}. "
                f"The model's reason: {reason} Evidence it cites: {cited}.")
        text = _dispute_text_line(d, known, "")
        return [line] + ([text] if text else [])
    # A cross-role dispute (batch 31, A2): another AI role wrote on a role's finding. Who
    # disputes it and why come first; a reason the role's model gave is labelled before it starts.
    why = (f"(reason written by the AI model, not verified) {_end(written)}" if written
           else f"reason {reason}")
    proposed = []
    if d.get("status"):
        proposed.append(f"{_st.normalize(d['status'])} (the finding is "
                        f"{_st.normalize(d.get('from_status'))})")
    if d.get("severity"):
        proposed.append(f"severity {_band(d['severity'])} (the finding is "
                        f"{_band(d.get('from_severity'))})")
    what = ("It proposes " + " and ".join(proposed) if proposed
            else "It proposes no status or severity change")
    # Only the lead or an analyst decides a role's finding that no analyst has decided; on one
    # an analyst decided, or one no model role owns, only an analyst does.
    lead_can = _is_model(f) and not _intake.decided(f)
    decides = ("the finding keeps its author's text and verdict until an analyst or the lead "
               "decides" if lead_can else "it needs an analyst's review")
    head = "**Model dispute.** Also disputed" if also else "**Model dispute.** Disputed"
    line = (f"{head} by the {role} role: {why} {what}; not applied, {decides}. Evidence it "
            f"cites: {cited}.{' Proposed on ' + when + '.' if when else ''}")
    text = _dispute_text_line(d, known, role)
    return [line] + ([text] if text else [])


def dispute_lines(f: dict[str, Any]) -> list[str]:
    """Every open dispute of the finding (`open_disputes`), each with what its writer wrote."""
    out: list[str] = []
    for i, d in enumerate(open_disputes(f)):
        out += _one_dispute(f, d, also=i > 0)
    return out


def _dispute_line(f: dict[str, Any]) -> str:
    """The first line of the finding's `model_dispute` (`dispute_lines` has them all)."""
    lines = _one_dispute(f, f.get("model_dispute") or {})
    return lines[0]


def _provenance(f: dict[str, Any], rv: dict[str, Any], index: dict[str, Any]) -> list[str]:
    """Who claimed the finding, on what evidence, and what the engine and other owners said."""
    from .engine import status as _st
    L = [f"**{T['prov_h']}.**", ""]
    tool = _ident(f.get("produced_by_tool"), 60)
    ver = _ident(f.get("produced_by_tool_version"), 30)
    by = f"{author_label(f)} (`{_ident(f.get('origin'), 30) or 'none'}`)"
    if tool:
        by += f", via `{tool + ('@' + ver if ver else '')}`"
    L.append(f"- Claimed by: {by}.")
    from . import leads as _leads
    if str(f.get("produced_by_tool") or "") in (_leads.PROMOTED_LEAD_TOOL,
                                                _leads.PROMOTED_CALLSITE_TOOL,
                                                _leads.PROMOTED_HEURISTIC_TOOL):
        what = ("a call site the xref job located"
                if f.get("produced_by_tool") == _leads.PROMOTED_CALLSITE_TOOL
                else "an analyzer's pending lead")
        L.append(f"- Recorded at the analyst's request, from {what}: the analyzer's result, "
                 "not a judgement that it is a vulnerability.")
    history = [h for h in f.get("origin_history") or [] if isinstance(h, dict)]
    if len(history) > 1:
        steps = []
        for h in history:
            when = _when(h.get("ts"))
            steps.append(f"{_neutral(h.get('action') or 'written')} by "
                         f"{_origin_label(h.get('origin'))}{' on ' + when if when else ''}")
        L.append("- History: " + "; ".join(steps) + ".")
    refs = [str(r) for r in f.get("evidence_refs") or []]
    L.append("- Evidence: " + ("; ".join(_evidence_items(refs, index)) if refs
                               else "no evidence id is cited") + ".")
    quotes = _runtime_quotes_line(f)
    if quotes:
        L.append("- " + quotes)
    if f.get("unresolved_evidence_refs"):
        L.append("- Cited ids not found in the evidence store (set aside at admission): "
                 + (_ids(f["unresolved_evidence_refs"]) or "unreadable ids") + ".")
    authority = ("the AI model's own status (LLM-first)" if f.get("status_authority") == "llm"
                 else "the owner's status, capped by the deterministic gate to what the "
                      "evidence supports")
    declared = f.get("declared_at_admission")
    L.append(f"- Status: reported {_status_label(f)}"
             f"{'; declared at admission ' + _st.normalize(declared) if declared else ''}; "
             f"status authority: {authority}.")
    L.append("- " + _engine_review_line(f))
    decision = _decision_line(f)
    if decision:
        L.append("- " + decision)
    if f.get("status_capped_note"):
        L.append(f"- Status capped: {_neutral(f['status_capped_note'])}.")
    L += ["- " + line for line in dispute_lines(f)]
    raised = status_by_line(f)
    if raised:
        L.append("- " + raised)
    merged = f.get("merged_verdicts")
    for m in merged if isinstance(merged, list) else []:
        if not isinstance(m, dict):
            continue
        sev = f" / {_SEV_LABEL[_band(m.get('severity'))]}" if m.get("severity") else ""
        # The computed owner and verdict come BEFORE the writer's title (W1-8 review H2).
        L.append(f"- Merged look-alike by {_origin_label(m.get('origin'))}, "
                 f"rated {_st.normalize(m.get('status'))}{sev}; same verdict, so it is reported "
                 f"as this entry, under this owner's text: {_title_of(m)}. Its evidence: "
                 + (_ids(m.get("evidence_refs")) or "none") + ".")
    by_id = {str(x.get("id")): x for x in rv["findings"]}
    related = f.get("related")
    for rid in related if isinstance(related, list) else []:
        other = by_id.get(str(rid))
        if other is None:
            L.append(f"- Related entry `{_ident(rid, 40) or '?'}`: kept separate (different "
                     "owner and verdict).")
            continue
        where = rv["sections"].get(str(rid)) or ("7D" if bucket_of(other) == "observations"
                                                  else "")
        L.append(f"- Related entry by {_origin_label(other.get('origin'))}, "
                 f"{_status_label(other)} / {_sev_label(other)}, "
                 f"{BUCKET_LABEL[bucket_of(other)]}{' (see ' + where + ')' if where else ''}, "
                 f"kept separate because {_apart_reason(f, other)}: {_title_of(other)}.")
    rel = related_to_line(f, rv)
    if rel:
        L.append("- " + rel)
    enrichment = f.get("model_enrichment") if isinstance(f.get("model_enrichment"), dict) else {}
    if enrichment.get("evidence_refs"):
        L.append("- Evidence ids the AI model cited in its own earlier record of this finding: "
                 + (_ids(enrichment["evidence_refs"]) or "unreadable ids") + ".")
    blocked = [str(b) for b in f.get("blocked_enrichment") or []]
    if blocked:
        # The entries quote field names the writer chose: one line, clipped, neutralised.
        shown = "; ".join(_neutral(_clip(_one_line(b), 100)) for b in blocked[:5])
        more = f"; and {len(blocked) - 5} more" if len(blocked) > 5 else ""
        L.append(f"- Blocked at admission ({len(blocked)}; field names as the writer supplied "
                 f"them): {shown}{more}.")
    return L + [""]


def _cvss_block(f: dict[str, Any]) -> list[str]:
    """CVSS rationale and source, below the finding table, for a confirmed finding."""
    a = cvss_assessment(f)
    if not a["vector"] and not a["note"]:
        return []
    if not a["vector"]:
        return [f"**CVSS.** {a['note']}", ""]
    L: list[str] = []
    if a["vector"]:
        who = ("the AI model's rationale" if a["source"] == "model-authored"
               else "the analyst's rationale" if a["source"] == "analyst-assessed"
               else "the analyzer's rationale")
        what = (_CVSS_SOURCE_LABEL.get(a["source"], "") if a["score"] is not None
                else "incomplete or invalid, not scored")
        L.append(f"**CVSS rationale** (vector {what}; text is {who}).")
        L.append("")
        rows = a["rationale"]
        if rows and any(text or ref for _m, _v, text, ref in rows):
            cited_by = _CVSS_CITED_BY.get(a["source"])
            for m, v, text, ref in rows:
                ev = (f" (evidence {_one_line(ref)}, cited by {cited_by})" if ref and cited_by
                      else f" (evidence {_one_line(ref)})" if ref else "")
                L.append(f"- {m}:{v} — {text or 'no rationale recorded'}{ev}")
        else:
            L.append("- No per-metric rationale recorded.")
    if a["note"]:
        L.append(f"- {a['note']}")
    return L + [""]


def _prose(f: dict[str, Any], key: str) -> str:
    """The owner's text for `key`, to print after a label. The AI model's (on a finding it owns)
    passes the claim filter and is collapsed to one line (`_model_text`); an analyzer's or
    analyst's keeps its line breaks and is made inert line by line (`_prose_text`: no code
    block, heading, table row, bold label or link of its own; W1-8 review P4, W1-4 review H5)."""
    v = f.get(key)
    if isinstance(v, (list, tuple)):
        v = " ".join(str(x) for x in v)
    if not v:
        return ""
    if _is_model(f):
        return _model_text(v, f.get("evidence_refs"))
    return _prose_text(v, trusted=_is_analyst(f))


def _prose_line(f: dict[str, Any], key: str, clip: int = 0) -> str:
    """The owner's text for `key` on one line, for a sentence or a list item."""
    v = f.get(key)
    if isinstance(v, (list, tuple)):
        v = " ".join(str(x) for x in v)
    return _owner_line(f, v, clip=clip) if v else ""


def _limits(f: dict[str, Any]) -> list[str]:
    rows = []
    for key, label in (("assumptions", "Assumption"),
                       ("missing_validation_steps", "Still to validate"),
                       ("coverage_gaps", "Coverage gap")):
        vals = f.get(key) or []
        if isinstance(vals, str):
            vals = [vals]
        for v in vals:
            text = _owner_line(f, v)
            if text:
                rows.append(f"- {label}: {text}")
    if not rows:
        return []
    return [f"**{T['limits_h']}{_writer_suffix(f)}.**", ""] + rows + [""]


def _texts(f: dict[str, Any]) -> list[str]:
    """Description, Model note, impact, limits, activity evidence, recommendation."""
    who = _writer_suffix(f)
    L: list[str] = []
    text = _prose(f, "description")
    if text:
        L += [f"**{T['descr_l']}{who}.** {text}", ""]
    note = _model_note(f)
    if note:
        L += [f"**Model note (written by the AI model, not verified by the engine).** {note}", ""]
    text = _prose(f, "impact")
    if text:
        L += [f"**{T['impact_l']}{who}.** {text}", ""]
    L += _limits(f)
    text = _prose(f, "evidence")
    if text:
        L += [f"**{T['evid_act']}{who}.** {text}", ""]
    text = _prose(f, "recommendation")
    if text:
        L += [f"**{T['reco_l']}{who}.** {text}", ""]
    return L


def _finding_table(f: dict[str, Any], bucket: str) -> list[str]:
    refs = _ids(f.get("evidence_refs")) or "—"
    conf = f.get("confidence", fx.confidence(f))
    pot = _SEV_LABEL[_band(f.get("potential_severity") or f.get("severity"))]
    pairs = [(T["fid"], _id_text(f.get("id"), 60) or "—"), ("CWE", _cwe_str(f))]
    if bucket == "confirmed":
        pairs += [(T["conf_sev"], _SEV_LABEL[_band(f.get("confirmed_severity")
                                                   or f.get("severity"))]),
                  (T["pot_sev_worst"], pot)]
    elif bucket == "unconfirmed":
        pairs += [(T["conf_sev"], "— (not confirmed)"), (T["claimed_col"], _sev_label(f)),
                  (T["pot_col"], pot)]
    if bucket in ("confirmed", "unconfirmed"):
        a = cvss_assessment(f)
        pairs.append(("CVSS", a["label"]))
        if a["vector"]:
            pairs.append(("CVSS vector", a["vector"]))
    pairs.append((T["status"], _status_label(f)))
    if bucket in ("confirmed", "unconfirmed"):
        pairs += [(T["prio_row"], f.get("remediation_priority") or "—"),
                  (T["confidence"], f"{fx.confidence_pct(conf, fx.confidence(f))}%")]
    # The location is the writer's (a bridge's, the model's): a code span, never a link or
    # emphasis (W1-10 review S4).
    pairs += [(T["location"], _code(f.get("location")) or "—"), (T["evidences"], refs)]
    return ([f"| {T['field']} | {T['value']} |", "| --- | --- |"]
            + [_row(k, v) for k, v in pairs] + [""])


def _refutation(f: dict[str, Any]) -> list[str]:
    """Who refuted the finding and why, from text the refuter wrote (W1-4 review C1).

    The reason is, in order: the analyst's reason when a model dispute was applied
    (`origin_history`, `dispute_applied`); the description when the refuter also created the
    finding (it is then the refuter's own text). Otherwise the description on record is the
    creator's, not a reason for the refutation: it is printed apart, as the original
    description, and the reason reads "not recorded".
    """
    history = [h for h in f.get("origin_history") or [] if isinstance(h, dict)]
    owner = str(f.get("origin") or "")
    creator = str(history[0].get("origin") or "") if history else owner
    applied = [h for h in history if h.get("action") == "dispute_applied" and h.get("reason")]
    review = _review(f)
    if _analyst_rejected(f):
        # The analyst's own decision (W3-2): the reason is theirs, whoever wrote the finding.
        # When the analyst agreed with someone else's rejection, both are named.
        by = _reviewer(review)
        label = f"{T['reason_l']} (the analyst's)"
        if review.get("decision") == "accept" and owner != "human":
            who = f"{_origin_label(owner)}; the analyst {by} agreed with the rejection"
        elif review.get("decision") == "apply_dispute":
            who = (f"{_origin_label(owner)}, the AI model's dispute applied by the analyst "
                   f"{by}")
            label = f"{T['reason_l']} (the analyst's, applying the AI model's dispute)"
        else:
            who = f"analyst ({by})"
        L = [f"**{T['refuted_by']}:** {who}. **{label}:** "
             f"{_trusted_line(review.get('reason')) or 'not recorded.'}"]
        if creator != "human" or f.get("migrated_from_legacy"):
            text = _owner_line({**f, "origin": creator}, f.get("description"))
            if text:
                L += ["", f"**Original description (by {_origin_label(creator)}).** {text}"]
        return L + [""]
    L = [f"**{T['refuted_by']}:** {author_label(f)}."]
    if applied:
        L[0] += (f" **{T['reason_l']} (the analyst's, applying the AI model's dispute):** "
                 f"{_trusted_line(applied[-1]['reason'])}")
        return L + [""]
    if creator == owner:
        reason = _prose_line(f, "description")
        who = _writer_suffix(f)
        L[0] += f" **{T['reason_l']}{who}:** {reason or 'not recorded.'}"
        return L + [""]
    L[0] += f" **{T['reason_l']}:** not recorded."
    text = f.get("description")
    text = _owner_line({**f, "origin": creator}, text)
    if text:
        L += ["", f"**Original description (by {_origin_label(creator)}).** {text}"]
    return L + [""]


def _detailed(session: Session, rv: dict[str, Any]) -> list[str]:
    from . import evidence as _ev
    index = _ev.index(getattr(session, "evidence", None) or []) or {}
    L = [f"## {T['s7']}", ""]
    if not rv["findings"]:
        L += [T["no_detail"], ""]
    intros = {
        "confirmed": "Vulnerabilities whose reported status is CONFIRMED_STATIC or "
                     "CONFIRMED_DYNAMIC. Each one shows who confirmed it, on which evidence, and "
                     "whether the deterministic engine agrees.",
        "unconfirmed": "Possible vulnerabilities that have not been demonstrated. They carry no "
                       "CVSS score and are not counted in the confirmed risk; each lists what is "
                       "still to validate.",
        "refuted": "Hypotheses that were investigated and ruled out, with the reason. They are "
                   "not vulnerabilities and carry no severity in this report.",
    }
    heads = {"confirmed": T["s7a"], "unconfirmed": T["s7b"], "refuted": T["s7c"]}
    for bucket in ("confirmed", "unconfirmed", "refuted"):
        L += [f"### {heads[bucket]}", "", intros[bucket], ""]
        if not rv[bucket]:
            limited = bucket == "unconfirmed" and rv.get("coverage_limits")
            L += [T["none_unconfirmed_limited" if limited else "none_" + bucket], ""]
            continue
        for f in rv[bucket]:
            num = rv["sections"].get(str(f.get("id")), "")
            L += [f"#### {num} {_title(f)}".replace("  ", " "), ""]
            L += _finding_table(f, bucket)
            if bucket == "refuted":
                L += _refutation(f)
                L += _provenance(f, rv, index)
                note = _model_note(f)
                if note:
                    L += [f"**Model note (written by the AI model, not verified by the engine).** "
                          f"{note}", ""]
                continue
            L += _provenance(f, rv, index)
            L += _cvss_block(f)
            L += _texts(f)
    L += [f"### {T['s7d']}", "",
          "Facts about the binary that are not vulnerabilities by themselves (for example a "
          "missing exploit mitigation, or a dangerous API present in the import table with "
          "nothing else around it).", ""]
    kept = [f for f in rv["observations"] if kept_as_observation(f)]
    facts = [f for f in rv["observations"] if not kept_as_observation(f)]
    if not rv["observations"]:
        L += [T["none_observations"], ""]
    for f in facts:
        refs = _ids(f.get("evidence_refs")) or "none"
        rec = _prose_line(f, "recommendation", clip=160)
        L.append(f"- **{_title(f)}** — {_status_label(f)}; "
                 f"{_code(f.get('location')) or 'no location'}; claimed by "
                 f"{author_label(f)}; evidence: {refs}."
                 f"{' Recommendation' + (' (written by the AI model)' if _is_model(f) else '') + ': ' + rec if rec else ''}")
        L += _observation_notes(f, rv)
    if kept:
        # Listed apart (batch 31, A2): a lead with no evidence id and no CWE is not a finding.
        # No severity is printed for it, and it counts in no risk figure, total or priority.
        if facts:
            L.append("")
        L += [f"**{T['kept_obs_h']}.** {T['kept_obs_intro']}", ""]
        for f in kept:
            L.append(f"- **{_title(f)}**{' (model)' if _is_model(f) else ''} — "
                     f"{_code(f.get('location')) or 'no location'}; claimed by "
                     f"{author_label(f)}; evidence: none cited; CWE: none given.")
            L += _observation_notes(f, rv)
    return L + [""]


def _observation_notes(f: dict[str, Any], rv: dict[str, Any]) -> list[str]:
    """The dispute and the related entry of an observation in 7D, as nested list items."""
    out = []
    out += ["  - " + line for line in dispute_lines(f)]
    rel = related_to_line(f, rv)
    if rel:
        out.append("  - " + rel)
    return out


def _conclusions(app_name: str, rv: dict[str, Any]) -> list[str]:
    c = rv["counts"]
    conf, pot = risk_label(rv["risk"]["confirmed"]), risk_label(rv["risk"]["potential"])
    if c["confirmed"]:
        found = (f"{_plural(c['confirmed'], 'vulnerability was', 'vulnerabilities were')} "
                 "confirmed with evidence. It is recommended to address them following the "
                 "priority order in the assessment sheet (6.3) and to repeat the analysis after "
                 "the fixes.")
    elif rv.get("not_assessed"):
        found = ("No code of the program was examined during the activity (see \"What was "
                 "examined\"), so the absence of a confirmed vulnerability is not a clean "
                 "result.")
    else:
        found = "No vulnerability was confirmed with evidence during the activity."
    body = [f"The confirmed risk-exposure profile of **{app_name}** is **{conf}**. {found}", ""]
    if rv.get("coverage_limits"):
        body += ["Static coverage was limited, so the assessment of what the tools could not see "
                 "is incomplete. " + _limit_sentence(rv["coverage_limits"][0]), ""]
    if c["unconfirmed"]:
        body += [f"{_plural(c['unconfirmed'], 'lead remains', 'leads remain')} to validate (7B); "
                 f"if all were confirmed, the risk would be {pot}. Until they are validated or "
                 "refuted, the assessment of those areas is incomplete.", ""]
    if c["refuted"]:
        body += [f"{_plural(c['refuted'], 'hypothesis was', 'hypotheses were')} investigated and "
                 "refuted (7C).", ""]
    return [f"## {T['s8']}", ""] + body + ["_______________________  ", f"**{T['validation']}**", ""]


def _validation_warnings(session: Session, rv: dict[str, Any]) -> list[dict[str, str]]:
    """`findings.validate` over the confirmed vulnerabilities and unconfirmed leads only.

    A refuted hypothesis needs no validation (warning about it repeated the severity it no longer
    has), and an observation is not a hypothesis; over these two buckets the "unvalidated
    hypotheses" count is the report's unconfirmed count.
    """
    original = session.findings
    try:
        # The messages quote each title: the title as the report shows it, before escaping (the
        # caller neutralises the whole message), so ReTrace's label phrases in it are quoted or
        # removed as everywhere else, and ReTrace's own words in the message are left alone.
        session.findings = [{**f, "title": _warning_title(f)}
                            for f in rv["confirmed"] + rv["unconfirmed"]]
        return fx.validate(session)
    finally:
        session.findings = original


def _warning_title(f: dict[str, Any]) -> str:
    raw = _one_line(_strip_controls(str(f.get("title") or "")))
    if _is_model(f):
        return neutralise_labels(raw, strip=True) or TITLE_ONLY_LABELS
    if _is_analyst(f):
        return raw
    return neutralise_labels(raw, QUOTED_WORDS)


#: Appendix B prints at most this many lines of each cited evidence excerpt (W1-8).
EXCERPT_LINES = 20


def fence_for(text: str) -> str:
    """A backtick fence longer than the longest backtick run in `text` (at least three), so no
    line of the text can close it (CommonMark: a closing fence is at least as long as the
    opening one)."""
    import re
    longest = max((len(m) for m in re.findall(r"`+", text or "")), default=0)
    return "`" * max(3, longest + 1)


def _excerpt_lines(raw: Any) -> list[str]:
    """An excerpt as lines (`splitlines`, so CR, CRLF and the other line breaks count), with
    control characters, bidi controls and zero-width characters (`INVISIBLE`) removed, and
    trailing blank lines dropped."""
    text = str(raw or "").translate(dict.fromkeys(map(ord, INVISIBLE)))
    lines = [_strip_controls(line) for line in text.splitlines()]
    while lines and not lines[-1].strip():
        lines.pop()
    return lines


def _excerpt_block(rec: dict[str, Any]) -> list[str]:
    """The first EXCERPT_LINES lines of one evidence record's stored excerpt, for Appendix B.

    The excerpt is the target's code or a tool's output, so nothing in it may become report
    structure, in any of the three renderers the report goes through:
    - each line starts with its line number, so no line can open a heading, a table row, a list
      item, a quote or a rule in the line-based exporters (`report_docx` reads every line as
      Markdown and has no code blocks; `report_export` and the SPA do the same once outside a
      block);
    - a run of three or more backticks is printed as U+02CB (`ˋ`), because the HTML/PDF exporter
      and the SPA end a code block at the first three backticks anywhere (their fence rule); the
      fence is still longer than any backtick run left, which is what CommonMark needs.
    The raw export carries the excerpt exactly.
    """
    from . import evidence as _ev
    rid = _id_text(rec.get("id"), 40) or "?"
    # A server's frame (block label, fence, end line, tags) is not the output: only its content.
    lines = _excerpt_lines(_ev.unwrap_server_block(str(rec.get("raw_excerpt") or "")))
    tool = _ident(rec.get("tool_name"), 60)
    src = _id_text(rec.get("source"), 20) or "?"
    kind = ("runtime observation" if _ev.is_runtime_record(rec)
            else "tool output" if _ev.is_tool_record(rec)
            else "not tool output: text written by the AI model or an analyst")
    producer = PRODUCER_LABEL.get(str(rec.get("produced_by") or ""), "producer not recorded")
    head = (f"**Excerpt of {rid}** ({src}{' `' + tool + '`' if tool else ''}: {kind}, "
            f"{producer}")
    if not lines:
        return [head + "): no excerpt recorded.", ""]
    shown = lines[:EXCERPT_LINES]
    cut = []
    if len(lines) > len(shown):
        cut.append(f"first {len(shown)} of {len(lines)} lines")
    if rec.get("truncated") is True:
        cut.append(f"the stored excerpt holds only the first {_ev.EXCERPT_CAP} characters of "
                   "the tool output")
    head += ("; truncated: " + "; ".join(cut) if cut
             else f"; complete, {_plural(len(shown), 'line', 'lines')}") + ")."
    width = len(str(len(shown)))
    body = [f"{n:>{width}}  {defang_backticks(line)}".rstrip() for n, line in enumerate(shown, 1)]
    fence = fence_for("\n".join(body))
    return [head, "", fence, *body, fence, ""]


def cited_evidence(rv: dict[str, Any]) -> dict[str, list[str]]:
    """{evidence id: [view finding id, ...]} over the report view: the ids each finding cites,
    and the ids a look-alike merged into it cites (its provenance lists them). One answer for
    the report's Appendix B and the raw export's "Cited by" (W1-8 review C2)."""
    out: dict[str, list[str]] = {}
    for f in rv["findings"]:
        fid = str(f.get("id") or "")
        refs = list(f.get("evidence_refs") or [])
        for m in f.get("merged_verdicts") if isinstance(f.get("merged_verdicts"), list) else []:
            if isinstance(m, dict):
                refs += list(m.get("evidence_refs") or [])
        for r in refs:
            ids = out.setdefault(str(r), [])
            if fid not in ids:
                ids.append(fid)
    return out


def _cited_excerpts(evs: list[dict[str, Any]], rv: dict[str, Any]) -> list[str]:
    """Excerpts of the evidence records a reported finding cites, in evidence order (W1-8).

    Only cited records (`cited_evidence`): an uncited record supports no claim in this report.
    """
    cited = cited_evidence(rv)
    recs = [e for e in evs if isinstance(e, dict) and str(e.get("id")) in cited]
    if not recs:
        return []
    L = ["**Excerpts of the evidence cited by findings.** Up to "
         f"{EXCERPT_LINES} lines of each record's stored excerpt, with line numbers added. Runs "
         "of three or more backticks are printed as ˋ; the raw export carries every excerpt "
         "exactly.", ""]
    for rec in recs:
        L += _excerpt_block(rec)
    return L


# ---------------------------------------------------------------- call-site outcomes (batch 22)
#: The ledger's outcomes (`engine.ledger.OUTCOMES`, contract §1), in the order the report counts
#: them, with the words it prints.
LEDGER_OUTCOMES = ("open", "needs_runtime", "confirmed", "refuted", "blocked", "not_applicable")
LEDGER_OUTCOME_LABEL = {
    "open": "Open (no outcome recorded yet)",
    "needs_runtime": "Needs a runtime check",
    "confirmed": "Confirmed (a confirmed finding covers it)",
    "refuted": "Refuted",
    "blocked": "Blocked (could not be checked)",
    "not_applicable": "Not applicable",
}
#: Who recorded an entry's outcome (`decided_by`), in the report's words.
LEDGER_DECIDER_LABEL = {"engine": "ReTrace's engine", "llm": "AI model", "analyst": "analyst"}
#: What the report and the exports say when the ledger cannot be read: a limit, never "nothing
#: open".
LEDGER_UNREADABLE = ("ReTrace could not read the call-site ledger for this project, so the "
                     "outcome of each located call site and open lead is not stated here. This "
                     "is a limit of the report, not a clean result.")


def ledger_module():
    """`reforge.engine.ledger` (batch 22), or None when this build has none. Imported by name
    from `sys.modules` first, so a test's stand-in is the module read. Any other import failure
    propagates: the caller says the ledger could not be read."""
    import importlib
    name = f"{__package__}.engine.ledger"
    try:
        return importlib.import_module(name)
    except ModuleNotFoundError as exc:
        if exc.name == name:
            return None
        raise


#: The ledger's outcomes that settle an entry without a runtime check. Set by the AI model on a
#: HIGH or CRITICAL entry, they are listed apart (`model_settled`): no analyst and no runtime
#: record stands behind them.
LEDGER_SETTLING = ("refuted", "not_applicable", "blocked")
LEDGER_SETTLE_BANDS = ("CRITICAL", "HIGH")
#: Said of a runtime block whose wording is not one of the ledger's fixed sentences.
LEDGER_BLOCK_UNWORDED = "a runtime block is recorded for this project"
#: The heading over the entries the AI model alone settled, and what it means.
LEDGER_MODEL_SETTLED_HEAD = "Settled by the AI model only"
LEDGER_MODEL_SETTLED_INTRO = (
    "HIGH or CRITICAL entries whose outcome the AI model set to refuted, not applicable or "
    "blocked. No analyst recorded these outcomes and no runtime record stands behind them; the "
    "reasons are the AI model's. An analyst should check each before the report is relied on.")


def _ledger_band(e: dict[str, Any]) -> str:
    return str(e.get("severity") or "").strip().upper()


def model_settled(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """HIGH or CRITICAL entries whose outcome the AI model set to refuted, not applicable or
    blocked (`decided_by` "llm"): settled by the model only."""
    return [e for e in entries if str(e.get("decided_by") or "") == "llm"
            and str(e.get("outcome") or "") in LEDGER_SETTLING
            and _ledger_band(e) in LEDGER_SETTLE_BANDS]


def ledger_block(mod: Any, summary: Any, queue: list[dict[str, Any]]) -> str:
    """The project's runtime block (`engine.ledger.runtime_block`, carried by the summary and by
    every queue item as `blocked`), only when it is one of the ledger's fixed sentences
    (`BLOCK_*`): no other text is printed as ReTrace's reason. "" when nothing blocks."""
    raw = summary.get("blocked") if isinstance(summary, dict) else ""
    if not raw:
        raw = next((str(e.get("blocked")) for e in queue if e.get("blocked")), "")
    if not isinstance(raw, str) or not raw:
        return ""
    fixed = {v for k, v in vars(mod).items() if k.startswith("BLOCK_") and isinstance(v, str)}
    return raw if raw in fixed else LEDGER_BLOCK_UNWORDED


def ledger_data(session) -> dict[str, Any] | None:
    """The call-site ledger of `session` as the report reads it: `{"entries", "runtime_queue",
    "summary", "ledger_summary", "block", "omitted", "model_settled"}` (contract §1; dict entries
    only), `{"error": True}` when it could not be read, or None when this build has no ledger.
    Read from the session's own findings (the caller reads it before any view is swapped in).

    `block` is the project's runtime block in the ledger's fixed words ("" when none),
    `omitted` the entries beyond the ledger's listing cap (counted by the ledger, never listed),
    `model_settled` the HIGH or CRITICAL entries the AI model alone settled."""
    import logging
    try:
        mod = ledger_module()
        if mod is None:
            return None
        entries = [dict(e) for e in mod.entries(session) or [] if isinstance(e, dict)]
        queue = [dict(e) for e in mod.runtime_queue(session) or [] if isinstance(e, dict)]
        summary = mod.summary(session)
        block = ledger_block(mod, summary, queue)
    except Exception:  # noqa: BLE001 - said in the report, never taken as "nothing open"
        logging.getLogger(__name__).exception("report: the call-site ledger could not be read")
        return {"error": True}
    # Counted from the entries listed, so the counts always add up to what is listed; the
    # ledger's own summary is kept beside them, and the entries it did not list are counted.
    by_outcome = Counter(str(e.get("outcome") or "") for e in entries)
    omitted = summary.get("omitted") if isinstance(summary, dict) else 0
    omitted = omitted if isinstance(omitted, int) and omitted > 0 else 0
    return {"entries": entries, "runtime_queue": queue,
            "summary": {"total": len(entries),
                        "by_outcome": {o: by_outcome.get(o, 0) for o in LEDGER_OUTCOMES},
                        "runtime_queue": len(queue), "omitted": omitted},
            "ledger_summary": summary if isinstance(summary, dict) else None,
            "block": block, "omitted": omitted, "model_settled": model_settled(entries)}


def _ledger_where(e: dict[str, Any], fp_key: Any = None) -> str:
    """Where an entry is: the API at the call site's address in its function (code spans). Each
    part is masked first: a function name is read from a finding's location, which is the
    target's or a writer's text and can hold a secret."""
    def part(key: str) -> str:
        return _code(redact_text(str(e.get(key) or ""), fp_key)) if e.get(key) else ""

    api, address, function = part("api"), part("address"), part("function")
    parts = []
    if api:
        parts.append(api)
    if address:
        parts.append(("at " if parts else "") + address)
    if function:
        parts.append(("in " if parts else "") + function)
    return " ".join(p for p in parts if p.strip()) or "—"


def ledger_reason(e: dict[str, Any], fp_key: Any = None) -> str:
    """An entry's reason on one line, labelled with its writer: the AI model's through the
    claim filter, the analyst's as written, the engine's fixed wording (or anything else)
    neutralised and labelled as ReTrace's. Secret-looking values are masked first."""
    raw = redact_text(str(e.get("reason") or ""), fp_key)
    by = str(e.get("decided_by") or "")
    if not raw.strip():
        return "no reason recorded"
    if by == "llm":
        # A citation stands only when it is one of the entry's own evidence ids. With none, the
        # filter would take every cited id as known (`claims.classify_claim`), so a placeholder
        # that no id matches stands in.
        known = [str(r) for r in e.get("evidence_refs") or []] or ["E-none"]
        text = _model_text(raw, known, clip=300)
        return f"{text} (written by the AI model)" if text else \
            "removed by the unsupported-claim filter (written by the AI model)"
    if by == "analyst":
        return f"{_trusted_line(_clip(_one_line(raw), 300))} (the analyst's)"
    text = _neutral(neutralise_labels(_clip(_one_line(_strip_controls(raw)), 300),
                                      QUOTED_WORDS))
    return f"{text} (ReTrace's wording)"


def _ledger_rows(entries: list[dict[str, Any]], fp_key: Any) -> list[str]:
    head = ["| Entry | Kind | Where | Finding | Severity | Outcome | Reason | Decided by | "
            "Evidence |", "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    rows = []
    for e in entries:
        sev = _band(e.get("severity")) if e.get("severity") else ""
        rows.append(_row(
            _id_text(e.get("id"), 20) or "?",
            "lead" if e.get("kind") == "lead" else "call site",
            _ledger_where(e, fp_key),
            _id_text(e.get("finding_id"), 60) or "—",
            _SEV_LABEL[sev] if sev else "—",
            LEDGER_OUTCOME_LABEL.get(str(e.get("outcome") or ""), "unknown outcome"),
            ledger_reason(e, fp_key),
            LEDGER_DECIDER_LABEL.get(str(e.get("decided_by") or ""), "—"),
            _ids(e.get("evidence_refs")) or "none"))
    return head + rows


def _ledger_section(data: dict[str, Any] | None, fp_key: Any = None) -> list[str]:
    """Appendix D, the call-site outcomes: counts by outcome, then the runtime queue and the
    blocked entries with their reasons. [] when this build has no ledger."""
    if data is None:
        return []
    L = [f"### {T['appD']}", ""]
    if data.get("error"):
        return L + [LEDGER_UNREADABLE, ""]
    entries = data.get("entries") or []
    summary = data.get("summary") or {}
    L += ["Every dangerous-sink call site ReTrace located and every open HIGH or CRITICAL lead is "
          "tracked to an outcome. \"Needs a runtime check\" means that static analysis could not "
          "settle it; \"Blocked\" means that it could not be checked, for the reason stated. "
          "Neither is a confirmation or a refutation.", ""]
    if not entries:
        return L + ["No call site or open lead was recorded in the call-site ledger.", ""]
    by = summary.get("by_outcome") or {}
    L += ["| Outcome | Entries |", "| --- | --- |"]
    L += [_row(LEDGER_OUTCOME_LABEL[o], int(by.get(o) or 0)) for o in LEDGER_OUTCOMES]
    L += [f"| **{T['total']}** | **{len(entries)}** |", ""]
    omitted = int(data.get("omitted") or 0)
    if omitted:
        L += [f"The ledger holds {omitted} more "
              f"{'entry' if omitted == 1 else 'entries'} than it lists; "
              f"{'it is' if omitted == 1 else 'they are'} not counted above or listed below. "
              "This is a limit of the report, not a clean result.", ""]
    queue = data.get("runtime_queue") or []
    L += [f"#### Runtime queue ({len(queue)})", ""]
    block = str(data.get("block") or "")
    if block:
        L += [f"**Runtime block for this project (ReTrace's wording):** {_neutral(block)}. No "
              "runtime check can run while it holds, so the entries below stay unsettled.", ""]
    if queue:
        L += ["Entries that only a runtime check can settle: until one runs, they are neither "
              "confirmed nor refuted.", ""] + _ledger_rows(queue, fp_key) + [""]
    else:
        L += ["No entry waits for a runtime check.", ""]
    settled = data.get("model_settled") or []
    L += [f"#### {LEDGER_MODEL_SETTLED_HEAD} ({len(settled)})", ""]
    if settled:
        L += [LEDGER_MODEL_SETTLED_INTRO, ""] + _ledger_rows(settled, fp_key) + [""]
    else:
        L += ["No HIGH or CRITICAL entry was settled by the AI model alone.", ""]
    blocked = [e for e in entries if e.get("outcome") == "blocked"]
    L += [f"#### Blocked ({len(blocked)})", ""]
    if blocked:
        L += ["Entries that could not be checked, with the reason recorded: a limit of this "
              "assessment.", ""] + _ledger_rows(blocked, fp_key) + [""]
    else:
        L += ["No entry is blocked.", ""]
    return L


def _appendices(session: Session, rv: dict[str, Any],
                cov: dict[str, Any] | None = None,
                ledger: dict[str, Any] | None = None) -> list[str]:
    none_tool = "No tool calls recorded."
    none_ev = "No evidence recorded."
    none_warn = "No validation warnings."
    L = [f"## {T['s9']}", "", f"### {T['appA']}", ""]
    rows = _tool_summary(session)
    if rows:
        L += [f"| **{T['tool_h']}** | **{T['calls']}** | **{T['errors']}** |", "| --- | --- | --- |"] + rows
    else:
        L.append(none_tool)
    L += ["", f"### {T['appB']}", ""]
    evs = getattr(session, "evidence", []) or []
    # Only the records a reported finding cites (`cited_evidence`): an uncited record supports
    # no claim in this report, and listing every record let a bridge grow the deliverable
    # without bound (W1-10 security re-check N3). The raw export lists them all.
    cited = cited_evidence(rv)
    shown = [e for e in evs if isinstance(e, dict) and str(e.get("id")) in cited]
    others = sum(1 for e in evs if isinstance(e, dict)) - len(shown)
    if shown:
        L += [f"| **{T['id']}** | **{T['source']}** | **{T['location']}** | **{T['synth']}** |", "| --- | --- | --- | --- |"]
        for e in shown:
            location = e.get("location") if isinstance(e.get("location"), dict) else {}
            loc = " ".join(f"{k}={v}" for k, v in location.items() if v) or "—"
            # The summary is the tool output's first line (target- or bridge-written): it is
            # neutralised like prose, so it cannot render a bold label or a link in its cell.
            # Id, source and location are the writer's too: identifier characters, prose,
            # and a code span (W1-10 review S4).
            L.append(_row(_id_text(e.get("id"), 40) or "?", _neutral(e.get("source", "?")),
                          _code(loc) if loc != "—" else loc,
                          _neutral(neutralise_labels(_clip(_one_line(e.get("summary")), 90),
                                                     QUOTED_WORDS))))
        L += [""] + _cited_excerpts(evs, rv)
    else:
        L.append(none_ev if not others else "No evidence record is cited by a finding in this "
                                             "report.")
    if others:
        L += ["", f"{_plural(others, 'further evidence record is', 'further evidence records are')}"
                  " not cited by any finding in this report and not listed here; the raw export "
                  "lists every record."]
    L += ["", f"### {T['appC']}", ""]
    L += _coverage_lines(cov if cov is not None else analysis_coverage(session))
    warns = _validation_warnings(session, rv)
    if warns:
        # The messages quote finding titles: neutralised like any prose the report did not write.
        # In the client's wording: the analyst's advice ("confirm or reject them before
        # delivering") stays in the analyst's views.
        L += [f"- {'⚠️' if w['level'] == 'warn' else 'ℹ️'} {_neutral(_client_warning(w))}"
              for w in warns]
    else:
        L.append(none_warn)
    section = _ledger_section(ledger, project_fp_key(session))
    if section:
        L += [""] + section
    plans = _plans_section(runtime_plans(session), project_fp_key(session))
    if plans:
        L += [""] + plans
    return L + [""]


# ---------------------------------------------------------------- runtime plans (ADR 0008)
#: What every plan in Appendix E is, said once.
PLANS_INTRO = ("A runtime plan is one approval by the operator for one bounded runtime check of "
               "one lead: the breakpoints, memory reads and debugger tools it may use and how "
               "many times it may run the target. ReTrace enforced those bounds on every call; "
               "anything outside them asked the operator again. Approving a plan confirms "
               "nothing: a finding is confirmed at runtime only by the runtime records it cites.")
#: The decision, the binding and the end, in words.
PLAN_IMAGE_WORDS = {True: "SHA-256 of the debugged file verified against the target",
                    False: _rplan.NAME_ONLY_NOTE}
PLAN_END_WORDS = {
    "budget": "its run budget was spent",
    "expired": "it expired",
    "revoked": "the operator revoked it",
    "target_changed": "the debugger held another file than the one it was approved for",
    "no_debuggee": "the debugger had no live debuggee",
    "turn_end": "the analysis turn ended",
    "name_mismatch": "the debugged file was not named as the plan's file (hash not verified)",
    "role_end": "the role that proposed it returned to the lead",
    "mode_static": "the project was switched to static analysis",
    "unanswered": "a call outside the plan went unanswered by the operator",
    "wrap_up": "the operator ended the analysis",
}


def runtime_plans(session) -> list[dict[str, Any]]:
    """Each runtime plan's latest record in the investigation log, oldest first
    (`runtime_plan.logged_plans`)."""
    try:
        return _rplan.logged_plans(session)
    except Exception:  # noqa: BLE001 - a report without the appendix is still the report
        return []


def _count(value: Any) -> int:
    """A count from a stored record; 0 when it is not a non-negative whole number."""
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def _bp_text(value: Any) -> str:
    """A plan's breakpoint as printed: only what the plan grammar accepts
    (`runtime_plan.breakpoint_key`), in a code span; "?" otherwise."""
    return _code(_rplan.breakpoint_key(value)) or "?"


def _read_text(value: Any) -> str:
    """A plan's read expression as printed (`runtime_plan.read_key`), in a code span."""
    return _code(_rplan.read_key(value)) or "?"


def plan_decision_text(p: dict[str, Any]) -> str:
    """"approved by <who> at <when>" (or denied, or not answered), with what was narrowed."""
    d = p.get("decision") if isinstance(p.get("decision"), dict) else {}
    if not d:
        return "not answered"
    verb = "denied" if d.get("decision") == "deny" or p.get("state") == "denied" else "approved"
    text = f"{verb} by {_neutral(_one_line(d.get('by') or 'the operator'))} at " \
           f"{_neutral(_one_line(d.get('at') or '?'))}"
    narrowed = d.get("narrowed") if isinstance(d.get("narrowed"), dict) else {}
    bits = []
    runs = narrowed.get("max_runs") if isinstance(narrowed.get("max_runs"), dict) else None
    if runs:
        bits.append(f"runs lowered from {_count(runs.get('from'))} to {_count(runs.get('to'))}")
    bps = narrowed.get("breakpoints") if isinstance(narrowed.get("breakpoints"), list) else []
    if bps:
        bits.append("breakpoints removed: " + ", ".join(_bp_text(v) for v in bps))
    tools = narrowed.get("tools") if isinstance(narrowed.get("tools"), list) else []
    if tools:
        bits.append("tools removed: " + ", ".join(_code(_ident(v, 40)) for v in tools))
    reads = narrowed.get("reads") if isinstance(narrowed.get("reads"), list) else []
    if reads:
        bits.append("reads removed: " + ", ".join(
            _read_text(r.get("expr")) for r in reads if isinstance(r, dict)))
    if bits:
        text += "; narrowed by the operator (" + "; ".join(bits) + ")"
    return text


#: No evidence id is cited by a plan's hypothesis: `claims.review` then drops any E- id it names
#: (a known set that holds only an id no record has, so the check is never skipped).
_NO_CITATIONS = ("E-none",)


def plan_hypothesis(p: dict[str, Any], key: Any = None) -> str:
    """A plan's hypothesis as the report and the export print it: the model's line, its
    secret-looking values masked with the project's key, then the unsupported-claim filter with
    no citation allowed, one line, at most 300 characters. "" when nothing survives."""
    return _model_text(redact_text(str(p.get("hypothesis") or ""), key), _NO_CITATIONS,
                       clip=300)


def _plans_section(plans: list[dict[str, Any]], key: Any = None) -> list[str]:
    """Appendix E: every runtime plan, what it allowed, who decided and when, the runs it used,
    how it ended and the calls made under it. [] when no plan was proposed."""
    if not plans:
        return []
    L = [f"### {T['appE']}", "", PLANS_INTRO, ""]
    for p in plans:
        pid = _id_text(p.get("plan_id"), 12) or "?"
        lead = _id_text(p.get("finding_id"), 40) or "?"
        decision = plan_decision_text(p)
        L += [f"#### Runtime plan {pid} (lead {lead})", ""]
        L += ["| Field | Value |", "| --- | --- |"]
        L.append(_row("Lead checked", lead))
        L.append(_row("Hypothesis (AI model, unverified)",
                      plan_hypothesis(p, key) or "—"))
        L.append(_row("Bounds hash (SHA-256)", _code(_id_text(p.get("plan_sha256"), 64))))
        L.append(_row("Decision", decision))
        L.append(_row("Runs of the target", f"{_count(p.get('runs_used'))} used of "
                                            f"{_count(p.get('max_runs'))}"))
        end = str(p.get("end_reason") or "")
        L.append(_row("Ended", PLAN_END_WORDS.get(end, "not recorded (ReTrace was restarted "
                                                      "while it was active)")
                       if p.get("state") != "denied" else "denied, nothing ran under it"))
        verified = bool(p.get("image_verified"))
        L.append(_row("Target binding (image_verified: "
                      f"{'true' if verified else 'false'})", PLAN_IMAGE_WORDS[verified]))
        L.append(_row("Breakpoints", ", ".join(_bp_text(b) for b in p.get("breakpoints") or [])
                      or "—"))
        L.append(_row("Reads", ", ".join(
            f"{_read_text(r.get('expr'))} up to {_count(r.get('max_bytes'))} bytes"
            for r in p.get("reads") or [] if isinstance(r, dict)) or "—"))
        L.append(_row("Tools", ", ".join(_code(_ident(t, 40)) for t in p.get("tools") or [])
                      or "—"))
        L.append("")
        calls = [c for c in p.get("calls") or [] if isinstance(c, dict)]
        if calls:
            L += [f"Calls run under plan {pid}, {decision}:", "",
                  "| Time | Tool | Runs the target | Evidence |", "| --- | --- | --- | --- |"]
            for c in calls:
                L.append(_row(_one_line(c.get("at") or "—"), _code(_ident(c.get("tool"), 60)),
                              "yes" if c.get("run") else "no",
                              _id_text(c.get("evidence_id"), 40) or "—"))
            L.append("")
        elif p.get("state") != "denied":
            L += [f"No call ran under plan {pid}.", ""]
    return L


#: The tail of a `findings.validate` message that is advice to the analyst, by kind, and what a
#: client deliverable prints instead.
_CLIENT_WARNING_TAIL = {
    "single_source": (": consider independent corroboration.", "."),
    "truncated": (": a manual review may be needed.",
                  ": the part that was cut may not have been examined."),
}


def _client_warning(w: dict[str, Any]) -> str:
    """A `findings.validate` warning as a client deliverable prints it: a statement of the
    assessment's state, without the analyst's advice (what to do before delivering)."""
    kind = w.get("kind")
    msg = str(w.get("msg") or "")
    if kind == "unvalidated":
        n = int(w.get("count") or 0)
        return ("1 hypothesis remains unvalidated." if n == 1 else
                f"{n} hypotheses remain unvalidated.")
    tail = _CLIENT_WARNING_TAIL.get(str(kind or ""))
    if tail and msg.endswith(tail[0]):
        return msg[:-len(tail[0])] + tail[1]
    return msg


#: Role reports a project keeps (`Session.to_dict`): with this many on record, earlier ones may
#: have been dropped.
ROLE_REPORTS_KEPT = 200

#: What each built-in team role does, in the client's terms, and what its absence means for
#: coverage (W25-6 mission review: capability first, tools second). A role of the operator's own
#: is named by its id.
ROLE_CAPABILITY = {
    "recon": ("Reconnaissance of the binary (mitigations, imports and dangerous calls, embedded "
              "libraries, hard-coded secrets)",
              "The attack-surface map and the inventory of embedded components may be "
              "incomplete."),
    "deployment": ("Review of the deployment (install-directory and file permissions, services, "
                   "configuration files, DLL search order, drivers)",
                   "Weaknesses in how the application is installed and configured may be "
                   "under-represented."),
    "reconstruct": ("Reconstruction of the decompiled code (symbol and type recovery)",
                    "Where decompilation was poor, code may have been read with less context."),
    "static": ("Static source-to-sink analysis",
               "Weaknesses found by tracing input to dangerous calls in the code may be "
               "under-represented."),
    "dynamic": ("Runtime (dynamic) validation",
                "Weaknesses that only runtime testing confirms may be under-represented, and no "
                "finding can be confirmed at runtime."),
    "artifacts": ("Analysis of uploaded captures (process-monitor and network traces)",
                  "Behaviour visible only in such captures was not examined."),
    "validator": ("Adversarial validation review of the recorded findings",
                  "The findings were not challenged by a separate validation pass."),
}
#: What each server is for, in the client's terms.
SERVER_PURPOSE = {
    "ghidra": "decompilation", "x64dbg": "debugger", "frida": "instrumentation",
    "fuzz": "fuzzing", "reach": "reachability analysis",
    "attack_surface": "attack-surface mapping",
    "hardening": "mitigation audit", "crypto": "cryptography checks",
    "sbom": "component inventory", "bindiff": "version comparison", "driver": "driver analysis",
    "winsec": "Windows permission checks", "procmon": "process-monitor analysis",
    "tshark": "network-capture analysis",
}
#: The servers whose purpose is a plural noun phrase (`_server_plural`).
PLURAL_PURPOSE = frozenset(k for k, v in SERVER_PURPOSE.items() if v.endswith("checks"))
#: A server state in words (`team.server_report`).
_STATE_WORDS = {"offline": "offline", "degraded": "degraded",
                "disabled": "disabled", "not_configured": "not configured",
                "no_debuggee": "connected with no debuggee loaded",
                "unconfirmed_debuggee": "connected without a confirmed live debuggee",
                "wrong_debuggee": "connected to a debuggee that was not the project target"}


def _role_label(role: Any) -> str:
    name = str(role or "")
    if name in ROLE_CAPABILITY:
        return ROLE_CAPABILITY[name][0]
    return f"The `{_ident(name, 40) or '?'}` analysis activity"


def _server_label(server: Any) -> str:
    name = disarm_emphasis(_re.sub(r"[^A-Za-z0-9_.:-]", "", str(server or ""))[:40]) or "?"
    purpose = SERVER_PURPOSE.get(str(server or ""))
    return f"{purpose} ({name})" if purpose else f"the `{name}` tool"


def _server_plural(server: Any) -> bool:
    """Whether `_server_label(server)` is a plural noun phrase ("Windows permission checks
    (winsec)"), so a sentence that opens with it takes "were" and "they", not "was" and "it"."""
    return str(server or "") in PLURAL_PURPOSE


#: Why a call that needed the operator's approval did not run, read from the investigation log
#: (`Session.log_tool`, written by `agent._gated_mcp_call`): the key of each count in
#: `approvals_not_run`, and the words the report prints for it. `static_mode` never reached an
#: approval prompt: a static project refuses every call that runs the target before asking.
APPROVAL_OUTCOMES = (
    ("denied", "denied by the operator"),
    ("unanswered", "not run because an approval request in the same analysis run got no "
                   "answer in time"),
    ("after_denials", "not asked again after repeated denials in the same analysis run"),
    ("changed_after_approval", "approved, then not run because what was approved had changed "
                               "when it was about to run"),
    ("static_mode", "not run because the project is in static mode (the target is never run)"),
)
#: The outcomes of a call that reached, or was stopped because of, the approval flow.
APPROVAL_GATED = ("denied", "unanswered", "after_denials", "changed_after_approval")
_REFUSED_OUTCOME = {"approval_timeout": "unanswered", "denial_limit": "after_denials",
                    "changed_after_approval": "changed_after_approval",
                    "static_mode": "static_mode"}
#: Server states that limit a single-agent run: the server is enabled but did not answer as it
#: should ("unknown": a record without a state). A disabled server (by the operator, or not
#: started on this platform) is a choice of the deployment, listed apart for the analyst.
SINGLE_RUN_LIMIT_STATES = frozenset({"offline", "degraded", "unknown", "no_debuggee",
                                     "unconfirmed_debuggee", "wrong_debuggee"})
#: What the debugger answers in `state` when there is no live debuggee: none loaded
#: (`x64dbg_state`, and the wait tools), or the one loaded has exited (the wait tools
#: `WaitForBreak` and `x64dbg_wait_for_exit`; `terminated_confirmed` is the older name). A run in
#: which it answered one of these had a connected debugger with nothing to debug, for part of the
#: run or all of it: the plugin's ping alone read as connected (16 runs, x64dbg degraded in 1).
NO_DEBUGGEE_STATES = frozenset({"no_debuggee", "terminated", "terminated_confirmed"})
#: The debugger tools whose answer carries that `state`: the state check and the two waits.
DEBUGGEE_STATE_TOOLS = frozenset({"x64dbg_state", "WaitForBreak", "x64dbg_wait_for_exit"})
#: The answer's own leading field (`dbg_state` reads it the same way) when the logged preview is
#: not whole JSON: never text elsewhere in the answer, which can quote what the target wrote.
_DEBUGGEE_STATE = _re.compile(r'\A\s*\{\s*"state"\s*:\s*"([A-Za-z_]{1,40})"')
#: The host's target-state gate (`debuggee_gate`, `agent._target_gate`) logs the debugger calls it
#: refused with `refused="target_state"` and its fixed refusal text, whose first line names the
#: reason (`debuggee_gate.WHY`). Read from that first line only: the target's paths, framed,
#: come after it.
TARGET_STATE_REFUSED = "target_state"
_TARGET_STATE_WHY = (("does not exist on disk", "missing_file"),
                     ("is debugging a different file", "other_file"),
                     ("has no debuggee loaded", "no_debuggee"),
                     ("debuggee has terminated", "terminated"),
                     ("did not confirm a live debuggee", "unknown"))
#: Per reason: the coverage state a run is counted in, and the fixed phrase it is counted with.
NO_DEBUGGEE_REASON = ("the debugger reported no debuggee loaded, or the debuggee terminated")
DEBUGGEE_REASONS = {
    "no_debuggee": ("no_debuggee", NO_DEBUGGEE_REASON),
    "terminated": ("no_debuggee", NO_DEBUGGEE_REASON),
    "unknown": ("unconfirmed_debuggee", "the debugger did not confirm a live debuggee, so "
                                        "ReTrace refused its calls on the debuggee"),
    "missing_file": ("wrong_debuggee", "the debuggee was not the project target: the file the "
                                       "debugger was debugging did not exist on disk"),
    "other_file": ("wrong_debuggee", "the debuggee was not the project target: the debugger was "
                                     "debugging a different file"),
}
#: When a run had more than one of these, the one it is counted in.
_DEBUGGEE_RANK = ("wrong_debuggee", "no_debuggee", "unconfirmed_debuggee")
#: A host reason, or a part of one, that is advice to the operator (where to click, a setting,
#: a platform default), not a fact about the assessment: never printed in a client deliverable.
_ADVICE_RX = _re.compile(r"servers? panel|platform|\benable\b|enabled\b|mcp\.servers|"
                         r"--[a-z]|\bopen the target\b|\bremove it\b|details in", _re.I)


def _client_reasons(reasons: list[str]) -> list[str]:
    """The host's fixed reasons as a client deliverable prints them: each `;`-separated part
    that is advice to the operator (`_ADVICE_RX`) dropped, the rest kept."""
    out: list[str] = []
    for reason in reasons:
        kept = "; ".join(p.strip() for p in str(reason or "").split(";")
                         if p.strip() and not _ADVICE_RX.search(p))
        if kept and kept not in out:
            out.append(kept)
    return out


def client_coverage(cov: dict[str, Any]) -> dict[str, Any]:
    """`analysis_coverage` for a client deliverable (SARIF): reasons without operator advice
    (`_client_reasons`), and without the informational list of disabled servers."""
    if not isinstance(cov, dict):
        return cov
    out = dict(cov)
    for key in ("servers_not_connected", "single_servers_not_connected"):
        out[key] = [{**s, "reasons": _client_reasons(s.get("reasons") or [])}
                    for s in cov.get(key) or []]
    out.pop("single_servers_disabled", None)
    return out


def _approval_outcome(entry: dict[str, Any]) -> str:
    """The `APPROVAL_OUTCOMES` key of one log entry, or "" when the call ran or was stopped for
    another reason."""
    refused = str(entry.get("refused") or "")
    if refused:
        return _REFUSED_OUTCOME.get(refused, "")
    return "denied" if entry.get("approved") is False else ""


def _args_key(args: Any) -> str:
    """The identity of a call's arguments: a SHA-256 of their canonical JSON."""
    import hashlib
    try:
        text = json.dumps(args, sort_keys=True, default=str)
    except (TypeError, ValueError):
        text = repr(args)
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def _runs_target(tool: str) -> bool:
    """Whether `tool` runs the target (a runtime check), by its resolved risk class; a tool
    whose class cannot be read counts as one (`execution.runs_target`: unknown is execution)."""
    try:
        from . import execution, policy
        return execution.runs_target(str(policy.resolve_risk(tool).get("risk_class") or ""))
    except Exception:  # noqa: BLE001 - the conservative reading
        return True


#: Projects whose log argument digests are kept (least recently used first out).
ARGS_MEMO_MAX = 16
#: Per project, by log position: (the entry, its `args` object, the digest of its arguments).
_ARGS_MEMO: "OrderedDict[str, list[tuple[Any, Any, str]]]" = OrderedDict()
_ARGS_LOCK = threading.Lock()


def _log_args_keys(pid: str, log: list[Any]) -> list[str]:
    """`_args_key` of every entry of `log`, by position, reusing the digest computed on an
    earlier call for the SAME entry object holding the SAME `args` object (identity, not
    equality: the memo holds both, so an identity cannot be reused by another object). A log
    entry is written once by `Session.log_tool` and never rewritten; a `_Snapshot` copies the
    list, not its entries, so its reads hit too. A replaced log (a reload) or a new entry is
    hashed afresh. Without a project id nothing is kept."""
    with _ARGS_LOCK:
        cached = _ARGS_MEMO.get(pid) if pid else None
    cached = cached or []
    fresh: list[tuple[Any, Any, str]] = []
    for i, entry in enumerate(log):
        args = entry.get("args") if isinstance(entry, dict) else None
        if i < len(cached) and cached[i][0] is entry and cached[i][1] is args:
            fresh.append(cached[i])
        else:
            fresh.append((entry, args, _args_key(args) if isinstance(entry, dict) else ""))
    if pid:
        with _ARGS_LOCK:
            _ARGS_MEMO[pid] = fresh
            _ARGS_MEMO.move_to_end(pid)
            while len(_ARGS_MEMO) > ARGS_MEMO_MAX:
                _ARGS_MEMO.popitem(last=False)
    return [d for _e, _a, d in fresh]


def forget_coverage(pid: str) -> None:
    """Drop a project's kept log argument digests (the project was deleted)."""
    with _ARGS_LOCK:
        _ARGS_MEMO.pop(str(pid or ""), None)


def _gated_not_run(log: list[Any], pid: str = "") -> list[dict[str, Any]]:
    """Per tool, the distinct checks (tool and arguments) that needed the operator's approval
    and did not run, by the outcome of their last attempt; a check that ran later, with the
    same arguments, is not counted. A harness's posting (`produced_by`) and pasted output are
    not ReTrace's approval flow: a writer's `approved: false` there says nothing about the
    operator, so they count neither way."""
    last: dict[tuple[str, str], str] = {}
    log = list(log or [])
    digests = _log_args_keys(pid, log)
    for entry, digest in zip(log, digests):
        if not is_tool_call(entry) or entry.get("produced_by") or entry.get("pasted"):
            continue
        key = (str(entry.get("tool") or ""), digest)
        outcome = _approval_outcome(entry)
        if outcome:
            last.pop(key, None)
            last[key] = outcome
        elif not entry.get("refused") and entry.get("approved") is not False:
            last.pop(key, None)              # it ran: the earlier refusal is not a limit
    rows: dict[str, dict[str, Any]] = {}
    for (tool, _h), outcome in last.items():
        row = rows.get(tool)
        if row is None:
            row = rows[tool] = {"tool": tool, "server": tool.split("__", 1)[0]
                                if "__" in tool else "", "runs_target": _runs_target(tool),
                                "checks": 0, **{k: 0 for k, _w in APPROVAL_OUTCOMES}}
        row[outcome] += 1
        row["checks"] += 1
    # Runtime checks first, then by tool name.
    return [rows[t] for t in sorted(rows, key=lambda t: (not rows[t]["runs_target"], t))]


def _debuggee_reason(e: dict[str, Any]) -> str:
    """The `DEBUGGEE_REASONS` key a logged debugger call shows, or "": a call the target-state
    gate refused (`refused="target_state"`), or a state check or wait that answered with no live
    debuggee. A failed call, or any other refusal, shows none."""
    if e.get("refused"):
        if e.get("refused") != TARGET_STATE_REFUSED:
            return ""
        given = str(e.get("reason") or e.get("target_state") or "")
        if given in DEBUGGEE_REASONS:
            return given
        first = str(e.get("result_preview") or "").split("\n", 1)[0]
        return next((key for words, key in _TARGET_STATE_WHY if words in first), "unknown")
    if e.get("is_error"):
        return ""
    if str(e.get("tool") or "").partition("__")[2] not in DEBUGGEE_STATE_TOOLS:
        return ""
    text = str(e.get("result_preview") or "")
    state = None
    try:
        obj = json.loads(text)
        state = obj.get("state") if isinstance(obj, dict) else None
    except ValueError:
        m = _DEBUGGEE_STATE.match(text)
        state = m.group(1) if m else None
    if not isinstance(state, str) or state not in NO_DEBUGGEE_STATES:
        return ""
    return "no_debuggee" if state == "no_debuggee" else "terminated"


def _debuggee_marks(log: Any, records: list[dict[str, Any]], role: str | None
                    ) -> list[dict[str, tuple[str, list[str]]]]:
    """Per record (single-agent run records, or one role's reports, oldest first), the debugger
    servers that had no usable debuggee during it, read from ReTrace's own investigation log
    (`_debuggee_reason`): {server: (coverage state, [fixed reasons])}, the state by
    `_DEBUGGEE_RANK` when there were several. A single-agent run spans from its start to the
    next run's start, and owns the calls logged without a role; a role's delegation spans from
    its previous report to its own, and owns the calls logged under its name."""
    hits: list[tuple[float, str, str]] = []
    for e in log or []:
        if not is_tool_call(e) or (str(e.get("role") or "") or None) != role:
            continue
        key = _debuggee_reason(e)
        ts = e.get("ts")
        if key and isinstance(ts, (int, float)) and not isinstance(ts, bool):
            hits.append((float(ts), str(e.get("tool") or "").partition("__")[0], key))
    found: list[dict[str, dict[str, list[str]]]] = [{} for _ in records]
    times = [r.get("ts") if isinstance(r.get("ts"), (int, float)) else None for r in records]
    for ts, server, key in hits:
        for i, t in enumerate(times):
            if t is None:
                continue
            if role is None:              # a run starts at its record's time
                later = [x for x in times[i + 1:] if x is not None]
                inside = t <= ts and (not later or ts < later[0])
            else:                         # a delegation ends at its report's time
                earlier = [x for x in times[:i] if x is not None]
                inside = ts <= t and (not earlier or ts > earlier[-1])
            if inside:
                state, reason = DEBUGGEE_REASONS[key]
                reasons = found[i].setdefault(server, {}).setdefault(state, [])
                if reason not in reasons:
                    reasons.append(reason)
                break
    marks: list[dict[str, tuple[str, list[str]]]] = []
    for per in found:
        out = {}
        for server, states in per.items():
            state = next(st for st in _DEBUGGEE_RANK if st in states)
            out[server] = (state, [r for st in _DEBUGGEE_RANK for r in states.get(st, [])])
        marks.append(out)
    return marks


def _server_rows(records: list[dict[str, Any]], owner: dict[str, Any], count_key: str,
                 out: dict[str, dict[str, Any]], limits: frozenset | None = None,
                 marks: list[dict[str, tuple[str, list[str]]]] | None = None) -> int:
    """Fold the `servers` rows of `records` (role reports or single-agent run records) into
    `out`, per server: runs, runs not connected (in a state of `limits`, or any state but
    connected when `limits` is None), those states and the host's fixed reasons, and the other
    states apart (`other_states`). `marks` (`_debuggee_marks`, one per record): a server the
    record shows connected whose debugger had no usable debuggee during it counts in the state
    and with the reasons the mark gives (`no_debuggee`, `unconfirmed_debuggee`,
    `wrong_debuggee`). Returns the number of records with no server rows."""
    missing = 0
    for i, rec in enumerate(records):
        rows = rec.get("servers")
        if not isinstance(rows, list):
            missing += 1
            continue
        marked = marks[i] if marks is not None and i < len(marks) else {}
        for row in rows:
            if not isinstance(row, dict) or not row.get("server"):
                continue
            server = str(row["server"])
            e = out.setdefault(server, {**owner, "server": server, count_key: 0,
                                        "not_connected": 0, "states": {}, "reasons": [],
                                        "other_states": {}})
            e[count_key] += 1
            state = str(row.get("state") or "unknown")
            mark_reasons: list[str] = []
            if state == "connected" and server in marked:
                state, mark_reasons = marked[server]
            if state == "connected":
                continue
            if limits is not None and state not in limits:
                e["other_states"][state] = e["other_states"].get(state, 0) + 1
                continue
            e["not_connected"] += 1
            e["states"][state] = e["states"].get(state, 0) + 1
            for reason in mark_reasons or [str(row.get("reason") or "")]:
                if reason and reason not in e["reasons"]:
                    e["reasons"].append(reason)
    return missing


def _turn_calls(session) -> list[float]:
    """When the agent's model was called in a turn of its own (usage rows with no team role
    and no other purpose such as report enrichment), oldest first."""
    out = []
    for row in getattr(session, "llm_usage", None) or []:
        if isinstance(row, dict) and not row.get("role") and not row.get("purpose"):
            ts = row.get("ts")
            if isinstance(ts, (int, float)) and not isinstance(ts, bool):
                out.append(float(ts))
    return sorted(out)


def analysis_coverage(session) -> dict[str, Any]:
    """What the analysis runs and their tools covered, and which approval-gated calls did not
    run: the scope limits of this assessment (R2-19b; single-agent runs and approvals since the
    reporting follow-ups of 2026-12).

    Team mode (a role report is on record, or the project runs in team mode,
    `team.effective_mode`), else `team_mode: False` and the team keys stay empty:
    - `roles_run`: each role with a report, its delegations, and whether its last one paused
      (waiting for the operator, not finished);
    - `roles_not_run`: the roles of the current roster with no report, and the servers each
      names. A delegation refused because none of a role's servers was connected leaves no
      report, so it is counted here;
    - `reports_trimmed`: as many reports as a project keeps are on record (`ROLE_REPORTS_KEPT`),
      so a role in `roles_not_run` may have run before the oldest one;
    - `servers_not_connected`: per role and server, the delegations in which the server was not
      connected (offline, degraded, disabled, not configured: the role names it) with the
      states and the fixed reasons the host gave (`team.server_report`), and the delegations
      recorded;
    - `delegations_without_server_record`: reports stored before role reports carried their
      server rows, for which no server state is known.

    Single-agent runs, in any mode (`Session.agent_runs`, one record per single-agent turn
    with the state of every catalogued server when it started):
    - `single_runs`: the runs on record; `single_runs_trimmed`: as many as a project keeps;
    - `single_servers_not_connected`: per server, the runs in which it was enabled but not
      connected (`SINGLE_RUN_LIMIT_STATES`: offline, degraded), or connected with no usable
      debuggee (`_debuggee_marks`, also counted per delegation for a team role): its state
      check or a wait answered that none was loaded or it had terminated (`no_debuggee`), or
      the host's target-state gate refused its calls because the debuggee was unconfirmed
      (`unconfirmed_debuggee`) or not the project target (`wrong_debuggee`); with the states
      and the fixed reasons, and the runs recorded: the limits;
    - `single_servers_disabled`: per server, the runs in which it was disabled or not
      configured (an operator's or the platform's choice): informational, not a limit, with no
      reason (the host's reason for it is advice to the operator);
    - `single_runs_unrecorded`: the agent's model worked, outside team mode, before the first
      run record (or with none): which tools those runs had is not known.

    Approvals (`approvals_not_run`, `_gated_not_run`): per tool, the distinct checks that
    needed the operator's approval and did not run, by `APPROVAL_OUTCOMES` key, and whether
    the tool runs the target (`runs_target`: a runtime check).

    The fold over the investigation log reuses each entry's argument digest
    (`_log_args_keys`): the expensive part (about 10 ms at five thousand calls) is paid once
    per logged call, and everything else is read from the project on every call, so the
    coverage is never stale.
    """
    reports = [r for r in getattr(session, "role_reports", None) or [] if isinstance(r, dict)]
    try:
        from . import team as _team
        team_mode = bool(reports) or _team.effective_mode(session) == "team"
    except Exception:  # noqa: BLE001 - the stored mode is the fallback
        _team = None
        team_mode = bool(reports) or getattr(session, "agent_mode", None) == "team"
    from .session import AGENT_RUNS_KEPT
    runs = [r for r in getattr(session, "agent_runs", None) or [] if isinstance(r, dict)]
    trimmed = len(runs) >= AGENT_RUNS_KEPT
    out: dict[str, Any] = {"team_mode": team_mode, "roles_run": [], "roles_not_run": [],
                           "reports_trimmed": len(reports) >= ROLE_REPORTS_KEPT,
                           "servers_not_connected": [], "delegations_without_server_record": 0,
                           "single_runs": len(runs), "single_runs_trimmed": trimmed,
                           "single_servers_not_connected": [], "single_servers_disabled": [],
                           "single_runs_unrecorded": False, "approvals_not_run": []}
    single: dict[str, dict[str, Any]] = {}
    log = getattr(session, "investigation_log", None)
    _server_rows(runs, {}, "runs", single, limits=SINGLE_RUN_LIMIT_STATES,
                 marks=_debuggee_marks(log, runs, None))
    out["single_servers_not_connected"] = [
        {k: v for k, v in single[s].items() if k != "other_states"}
        for s in sorted(single) if single[s]["not_connected"]]
    out["single_servers_disabled"] = [
        {"server": s, "runs": single[s]["runs"], "states": dict(single[s]["other_states"])}
        for s in sorted(single) if single[s]["other_states"]]
    if not team_mode and not trimmed:
        calls = _turn_calls(session)
        first = min((float(r["ts"]) for r in runs if isinstance(r.get("ts"), (int, float))),
                    default=None)
        if first is None:
            out["single_runs_unrecorded"] = bool(calls) or (not runs and any(
                isinstance(m, dict) and m.get("role") == "assistant"
                for m in getattr(session, "messages", None) or []))
        else:
            out["single_runs_unrecorded"] = any(ts < first for ts in calls)
    out["approvals_not_run"] = _gated_not_run(getattr(session, "investigation_log", None),
                                              str(getattr(session, "id", "") or ""))
    if not team_mode:
        return out
    try:
        roster = _team.roles_for(session) if _team is not None else {}
    except Exception:  # noqa: BLE001 - the report still lists what the reports show
        roster = {}
    by_role: dict[str, list[dict[str, Any]]] = {}
    for rep in reports:
        by_role.setdefault(str(rep.get("role") or ""), []).append(rep)
    for name in sorted(roster):
        if name not in by_role:
            out["roles_not_run"].append({"role": name, "servers": [
                str(s) for s in roster[name].get("servers") or []]})
    for name in sorted(by_role):
        reps = by_role[name]
        out["roles_run"].append({"role": name, "delegations": len(reps),
                                 "paused": bool(reps[-1].get("paused"))})
        seen: dict[str, dict[str, Any]] = {}
        out["delegations_without_server_record"] += _server_rows(
            reps, {"role": name}, "delegations", seen, marks=_debuggee_marks(log, reps, name))
        out["servers_not_connected"] += [
            {k: v for k, v in seen[s].items() if k != "other_states"}
            for s in sorted(seen) if seen[s]["not_connected"]]
    return out


def _team_limited(cov: dict[str, Any]) -> bool:
    return bool(cov.get("team_mode") and (
        cov["roles_not_run"] or any(r["paused"] for r in cov["roles_run"])
        or cov["servers_not_connected"] or cov["delegations_without_server_record"]))


def scope_limited(cov: dict[str, Any]) -> bool:
    """Whether `analysis_coverage` names any limit: a team role not run or paused, a tool not
    fully available to a role, an enabled tool not connected for a single-agent run,
    availability not recorded, or a check that needed the operator's approval and did not run.
    A server disabled for a single-agent run is not one (`single_servers_disabled`)."""
    return bool(_team_limited(cov) or cov.get("single_servers_not_connected")
                or cov.get("single_runs_unrecorded") or cov.get("approvals_not_run"))


def scope_summary(cov: dict[str, Any]) -> str:
    """The limits of `analysis_coverage` in one plain sentence (no Markdown), for the executive
    summary, the dashboard and SARIF; "" when there is none. Appendix C lists each one."""
    if not scope_limited(cov):
        return ""
    parts: list[str] = []
    if cov.get("team_mode"):
        n = len(cov["roles_not_run"])
        if n:
            parts.append(_plural(n, "planned analysis activity was",
                                 "planned analysis activities were") + " not performed")
        n = sum(1 for r in cov["roles_run"] if r["paused"])
        if n:
            parts.append(f"{_plural(n, 'analysis activity', 'analysis activities')} did not "
                         "finish (waiting for an operator action)")
    servers = {s["server"] for s in cov.get("servers_not_connected") or []} | {
        s["server"] for s in cov.get("single_servers_not_connected") or []}
    if servers:
        parts.append(f"{_plural(len(servers), 'analysis tool was', 'analysis tools were')} not "
                     "fully available during some or all analysis runs")
    if (cov.get("team_mode") and cov["delegations_without_server_record"]) \
            or cov.get("single_runs_unrecorded"):
        parts.append("tool availability was not recorded for some analysis runs")
    gated = cov.get("approvals_not_run") or []

    def count(runtime: bool, keys) -> int:
        return sum(r.get(k, 0) for r in gated if bool(r["runs_target"]) is runtime for k in keys)

    asked = count(True, APPROVAL_GATED)
    static = count(True, ("static_mode",))
    other = count(False, [k for k, _w in APPROVAL_OUTCOMES])
    if asked:
        parts.append(f"{_plural(asked, 'runtime check', 'runtime checks')} that needed the "
                     "operator's approval did not run")
    if static:
        parts.append(f"{_plural(static, 'runtime check was', 'runtime checks were')} not run "
                     "because the project is in static mode (the target is never run)")
    if other:
        parts.append(f"{_plural(other, 'other action', 'other actions')} that needed the "
                     "operator's approval did not run")
    text = "; ".join(parts)
    return (f"In this assessment {text}. What these would have examined is not covered by this "
            "report.")


def _not_connected_line(s: dict[str, Any], count_key: str, of_what: str,
                        handoff: bool = False) -> str:
    """"<Tool> was not fully available during k of n <runs of ...> (<states>); reported
    reason: ... What it would have shown ... is not covered." The host's reasons are fixed
    phrases, printed neutralised; a client deliverable leaves out the parts that are advice to
    the operator (`_client_reasons`), the hand-off export keeps them."""
    states = ", ".join(f"{_STATE_WORDS.get(st, _id_text(st, 30) or '?')} in {n}"
                       for st, n in sorted(s["states"].items()))
    raw = s["reasons"] if handoff else _client_reasons(s["reasons"])
    reasons = "; ".join(_neutral(_clip(_one_line(x), 80)) for x in raw[:3]).rstrip(" .;:,")
    tool = _server_label(s["server"])
    # Agreement: "Debugger (x64dbg) was ... What it ..."; "Windows permission checks (winsec)
    # were ... What they ...".
    was, it = ("were", "they") if _server_plural(s["server"]) else ("was", "it")
    total = s[count_key]
    end = (f"What {it} would have shown in that run is not covered." if s["not_connected"] == 1
           else f"What {it} would have shown in those runs is not covered.")
    head = (f"- {tool[:1].upper() + tool[1:]} {was} not fully available during "
            f"{s['not_connected']} of {total} {'run' if total == 1 else 'runs'} of {of_what} "
            f"({states})")
    if not reasons:
        return f"{head}. {end}"
    # A reason cut with "…" takes no full stop after it ("…." read as a typo).
    return f"{head}; reported reason: {reasons}{' ' if reasons.endswith('…') else '. '}{end}"


def _approval_line(r: dict[str, Any], handoff: bool) -> str:
    """One tool's checks that needed the operator's approval and did not run, by outcome."""
    tool = _code(_ident(r["tool"], 80)) or "an unnamed tool"
    server = _ident(r.get("server"), 40)
    purpose = SERVER_PURPOSE.get(server)
    where = f"{purpose}, {server}" if purpose and server else (server or "")
    kind, one, many = (("Runtime check", "check", "checks") if r["runs_target"]
                       else ("Action", "call", "calls"))
    counts = "; ".join(f"{_plural(r[k], one, many)} {words}"
                       for k, words in APPROVAL_OUTCOMES if r.get(k))
    total = r.get("checks") or sum(r.get(k, 0) for k, _w in APPROVAL_OUTCOMES)
    shown = ("What it would have shown is not covered" if total == 1 else
             f"What these {many} would have shown is not covered")
    paren = [p for p in (where, "it runs the target" if r["runs_target"] else "") if p]
    return (f"- {kind} {tool}" + (f" ({'; '.join(paren)})" if paren else "")
            + f" did not run: {counts}. {shown}"
            + ("; section 7B lists, for each unconfirmed lead, what is still to validate."
               if r["runs_target"] else ".")
            + (" Counted once per tool and arguments, by the last attempt, from ReTrace's own "
               "investigation log; a check that ran later is not counted, nor is a harness's "
               "posting." if handoff else ""))


def _coverage_lines(cov: dict[str, Any], handoff: bool = False) -> list[str]:
    """The scope limits of `analysis_coverage`, for Appendix C: a team run's roles and servers,
    the enabled tools a single-agent run did not have, and the checks that needed the
    operator's approval and did not run. Each limit is the capability first
    (`ROLE_CAPABILITY`, `SERVER_PURPOSE`), then the tools, then what it means for coverage.
    `handoff` (the analyst's export) adds the role ids, the host's full reasons, the servers
    that were disabled (informational) and how each limit is counted. Names are identifiers
    (`_ident`); the host's reasons are fixed phrases, printed neutralised, and a client
    deliverable leaves out the parts that are advice to the operator. [] when nothing is on
    record (a single-agent project with no run and no gated call)."""
    team_mode = bool(cov.get("team_mode"))
    single = cov.get("single_servers_not_connected") or []
    gated = cov.get("approvals_not_run") or []
    unrecorded = bool(cov.get("single_runs_unrecorded"))
    if not (team_mode or single or gated or unrecorded or cov.get("single_runs")):
        return []
    L = ["**Analysis coverage.** What this assessment examined depends on which analysis "
         "activities ran and on the tools each had available. What an activity that did not "
         "run, or a tool that was not available, would have examined is not covered by this "
         "report.", ""]
    if team_mode:
        for r in cov["roles_not_run"]:
            servers = [x for x in r["servers"] if _ident(x, 40)]
            needs = ", ".join(_server_label(x) for x in servers)
            what = ROLE_CAPABILITY.get(r["role"], ("", ""))[1]
            where = ("not on record among the last "
                     f"{ROLE_REPORTS_KEPT} analysis runs (it may have run earlier)"
                     if cov.get("reports_trimmed") else "not performed in this assessment")
            L.append(f"- {_role_label(r['role'])} was {where}"
                     + (f" (it uses: {needs})" if needs else "") + "."
                     + (f" {what}" if what else "")
                     + (f" Role `{_ident(r['role'], 40) or '?'}`." if handoff else ""))
        for r in cov["roles_run"]:
            if r["paused"]:
                L.append(f"- {_role_label(r['role'])} was started but did not finish: it was "
                         "waiting for an operator action."
                         + (f" Role `{_ident(r['role'], 40) or '?'}`." if handoff else ""))
        for s in cov["servers_not_connected"]:
            role = _role_label(s["role"])
            L.append(_not_connected_line(s, "delegations", role[:1].lower() + role[1:], handoff)
                     + (f" Role `{_ident(s['role'], 40) or '?'}`, server "
                        f"`{_ident(s['server'], 40) or '?'}`." if handoff else ""))
        if cov["delegations_without_server_record"]:
            n = cov["delegations_without_server_record"]
            L.append("- Tool availability is not recorded for "
                     f"{_plural(n, 'analysis run', 'analysis runs')} (made before ReTrace "
                     "recorded it).")
    of_single = ("the single-agent analysis"
                 + (f" (the last {cov['single_runs']} on record)"
                    if cov.get("single_runs_trimmed") else ""))
    for s in single:
        L.append(_not_connected_line(s, "runs", of_single, handoff)
                 + (f" Server `{_ident(s['server'], 40) or '?'}`." if handoff else ""))
    if unrecorded:
        L.append("- Tool availability is not recorded for some single-agent analysis runs of "
                 "this project (made before ReTrace recorded it): which tools they had is not "
                 "known.")
    for r in gated:
        L.append(_approval_line(r, handoff))
    if not (_team_limited(cov) or single or unrecorded or gated):
        L.append("- All planned analysis activities ran with their tools available."
                 if team_mode else
                 "- Every enabled analysis tool was available to the single-agent analysis runs "
                 "on record.")
    if handoff:
        disabled = cov.get("single_servers_disabled") or []
        if disabled:
            names = ", ".join(_server_label(s["server"]) for s in disabled)
            L.append(f"- For information (not a limit stated to the client): disabled for "
                     f"single-agent runs by the operator or the platform: {names}.")
        L.append("- How this is counted: a delegation to a role is refused, and leaves no role "
                 "report, when none of the role's servers is connected; such a role is listed "
                 "as not performed. A single-agent run records the state of every catalogued "
                 "server when it starts; only an enabled server that is offline or degraded "
                 "is a limit. A debugger that answered its state check or a wait with no "
                 "debuggee loaded, or with the debuggee terminated, during a run or a "
                 "delegation, or whose calls ReTrace refused because it could not confirm the "
                 "project target loaded and alive, counts as not fully available for it (from "
                 "ReTrace's own investigation log), even when its plugin answered. A check that needed the operator's approval and did not run "
                 "(denied, unanswered, not asked again after denials, changed after approval, "
                 "or refused in a static project) is counted from ReTrace's own investigation "
                 "log.")
    return L + [""]


_ENRICH_EN = """\
You are drafting the report. Given the authoritative structured findings list and the binary's
mitigation profile, write ONLY two Markdown sections, concise and factual, in English, with level
## headings and these exact titles:

## 10. Management summary (AI-assisted)
3-5 sentences: what the target is, the overall risk, the most severe findings (with CWE).

## 11. Prioritized remediation plan (AI-assisted)
Numbered list by priority: what to fix first and why, tying severity to exploitability.

Do not invent evidence or vulnerabilities not present in the findings. Do not repeat the full list.
"""


#: The model's prose fields, in the order the note shows them, with their in-note labels.
_MODEL_NOTE_FIELDS = (("description", "Description"), ("impact", "Impact"),
                      ("recommendation", "Recommendation"), ("plain", "In plain words"),
                      ("narrative", "Narrative"))


def _model_note(f: dict[str, Any]) -> str:
    """The model's prose on a finding it does not own (`model_enrichment`, ADR 0007 §4), as ONE
    line for the labelled "Model note" block.

    Every field passes the unsupported-claim filter `sanitize_enrichment` applies to
    descriptions, and all whitespace, newlines included, is collapsed: the note cannot open a
    heading, a section or a table row of its own, so model text never appears outside the label
    (an `impact` of "None.\\n\\n### Analyst verdict\\n..." used to render as a real heading under
    the analyzer's name). The evidence ids of the model's earlier record are listed in the
    provenance block (`_provenance`).
    """
    enrichment = f.get("model_enrichment") or {}
    known = f.get("evidence_refs") or []
    parts = []
    for key, label in _MODEL_NOTE_FIELDS:
        text = _model_text(enrichment.get(key), known)
        if text:
            parts.append(f"{label}: {text}")
    return "; ".join(parts)


def _engine_view(session: Session) -> list[dict[str, Any]]:
    """Gated + risk-scored + deduplicated COPIES of the session findings (single choke point).

    Never mutates the stored findings: the raw status the analyst typed is preserved on disk; the
    delivered report shows the evidence-gated view (prompt §1/§4/§5/§13). Built from the same
    per-finding verdict admission and the validator use (`intake.engine_review`, ADR 0007 §6),
    with the project's evidence, so the report cannot trust proof a stored finding asserts.
    """
    from .engine import intake as _intake
    prof = getattr(session, "target_profile", None) or {}
    sha = prof.get("sha256") or prof.get("sha-256") or ""
    # Each copy carries its own record's admission-time fields under names the review does not
    # touch. Matching them back afterwards by (title, location) could attach another record's
    # fields when a legacy project holds two records with the same key (W1-4 review C2).
    # Deep copies: the review copies shallowly, and deduplication appends to `merged_from` and
    # `merged_verdicts`, which wrote into the STORED record's lists on every render.
    import copy
    # `STORED_INDEX`: the position of the stored record each copy came from, so `report_view`
    # can name the stored finding an entry stands for (readiness opens its case file). Removed
    # from every view finding before `report_view` returns.
    copies = [{**copy.deepcopy(f), "declared_at_admission": f.get("declared_status"),
               "admission_capped_note": f.get("status_capped_note"), STORED_INDEX: i}
              for i, f in enumerate(getattr(session, "findings", None) or []) if isinstance(f, dict)]
    ctx = None
    if callable(getattr(session, "grounding_context", None)):
        ctx = session.grounding_context()      # the grounded review (W2-9), as at admission
    return _intake.engine_view(copies,
                               known_evidence=getattr(session, "evidence", None) or [],
                               binary_sha256=sha, grounding=ctx)


def _deterministic(session: Session, enrichment: Any = None,
                   out: dict[str, Any] | None = None) -> str:
    """Build the full deterministic report body (no LLM), from the report view (`report_view`).

    Every count, band, table and section below is read from the one bucketing; the session's
    findings are swapped for the view only so the appendices' validation warnings read it too.
    `generate` passes a `_Snapshot`, so the swap never touches the live project. `enrichment` is
    the usage row of the call that drafted the AI-assisted sections, when there is one; the
    scope section names it. `out`, when given, receives the readiness list computed on the same
    view (`out["readiness"]`), so the report and its preview banner cannot disagree.
    """
    rv = report_view(session)
    # The analysis coverage, read once: the executive summary's scope sentence, Appendix C and
    # the readiness list's scope advice state the same limits.
    cov = analysis_coverage(session)
    # The call-site ledger, read once and before the swap below (it reads the stored findings):
    # Appendix D and the readiness list's runtime-queue blocker state the same entries.
    ledger = ledger_data(session)
    if out is not None:
        # Before the swap below: readiness names the STORED finding behind each entry.
        from . import readiness as _readiness
        out["readiness"] = _readiness.compute(session, rv, coverage=cov, ledger=ledger)
    original = session.findings
    try:
        session.findings = rv["findings"]
        app = _app_name(session)
        L: list[str] = []
        L += _cover(session, app)
        L += _toc()
        L += _definitions()
        L += _classification()
        L += _executive_summary(session, app, rv, cov)
        L += _methodology(rv)
        L += _reproducibility_section(session)
        L += _scope(session, app, enrichment)
        L += _mitigation_profile(session)
        L += _overview(rv)
        L += _summary_table(rv)
        L += _detailed(session, rv)
        L += _conclusions(app, rv)
        L += _appendices(session, rv, cov, ledger)
        L.append(f"*{T['end']} — ReTrace · {T['classif']}*")
        # A lone surrogate (a JSON "\\ud800" a writer sent) cannot be encoded as UTF-8: it would
        # fail the response and every export. Printed as U+FFFD.
        return _SURROGATE.sub("\ufffd", "\n".join(L))
    finally:
        session.findings = original


_SURROGATE = _re.compile("[\ud800-\udfff]")


class _Snapshot:
    """A copy of what the report reads from a project, taken on the event loop, so the report
    can be built in a worker thread (W1-10 review S2: a large report blocked the server) while
    the agent keeps writing to the live project. The findings and the target profile are deep
    copies; the evidence, the log, the usage rows and the messages are copied lists. Anything
    else is read from the session."""

    def __init__(self, session: Session):
        import copy
        self._session = session
        self.findings = copy.deepcopy(list(session.findings or []))
        self.target_profile = copy.deepcopy(getattr(session, "target_profile", None) or {})
        self.evidence = list(getattr(session, "evidence", None) or [])
        self.investigation_log = list(getattr(session, "investigation_log", None) or [])
        self.llm_usage = list(getattr(session, "llm_usage", None) or [])
        self.messages = list(getattr(session, "messages", None) or [])
        self.agent_runs = list(getattr(session, "agent_runs", None) or [])

    def __getattr__(self, name: str) -> Any:
        return getattr(self._session, name)


async def _render(session: Session, enrichment: Any = None,
                  out: dict[str, Any] | None = None) -> str:
    import asyncio
    snapshot: Any = _Snapshot(session)          # duck-types the Session the report reads
    return await asyncio.to_thread(_deterministic, snapshot, enrichment, out)


def _enrichment_client(session: Session, get_llm) -> tuple[str, str, Any]:
    """(provider, model, client) the report enrichment runs on: the model the lead is bound to
    in a team project, the `*` model in a single-agent one (`role_models.resolve`, ADR 0009),
    else the install's. A binding that cannot be read is not replaced by another model: no
    enrichment (None)."""
    from . import config, role_models
    from . import team as _team
    try:
        key = "lead" if _team.effective_mode(session) == "team" else "*"
        res = role_models.resolve(session, key)
    except Exception:  # noqa: BLE001 - logged; the deterministic report stands alone
        import logging
        logging.getLogger(__name__).warning("report enrichment: the model binding could not "
                                            "be read; no enrichment")
        return "", "", None
    if res.get("source") == "install":
        return config.LLM_PROVIDER, config.active_model(), get_llm()
    return res["provider"], res["model"], get_llm(res["provider"], res["model"])


async def generate(session: Session, lang: str | None = None,
                   out: dict[str, Any] | None = None) -> str:
    """The single, complete report.

    The structure, numbers, tables and CVSS mapping are always deterministic, and built in a
    worker thread from a snapshot of the project. If an LLM provider is configured AND
    `config.REPORT_USE_LLM_ENRICHMENT` is enabled, an optional AI-assisted management summary and
    remediation plan are appended (`ai_appendix`) — purely additive. The call that drafts them
    is recorded in the
    project's usage, and the report is rendered again after it, so its scope section lists that
    call and names the sections it wrote (W1-10 review C1). Safe to call with no LLM configured:
    returns the deterministic report unchanged.

    `lang` is accepted for call-site compatibility with the UI language setting. This module is
    currently single-language (English, ``T = _STR``); the parameter is reserved for a future
    multi-language table and is otherwise ignored.

    `out`, when given, receives the readiness list (`out["readiness"]`) computed on the view of
    the rendering returned, from the same snapshot (`_deterministic`).
    """
    base = await _render(session, out=out)

    try:
        from . import config
    except Exception:
        return base
    if not getattr(config, "REPORT_USE_LLM_ENRICHMENT", False):
        return base

    from .config import system_prompt
    from .llm import get_llm
    provider, model, llm = _enrichment_client(session, get_llm)
    if llm is None or not llm.available or not session.findings:
        return base
    try:
        # Only what the report stands behind, labelled by bucket: refuted hypotheses and
        # observations are not sent as findings to summarise (W1-4 review C5).
        import asyncio
        snapshot: Any = _Snapshot(session)
        rv = await asyncio.to_thread(report_view, snapshot)
        view = rv["confirmed"] + rv["unconfirmed"]
        buckets = {"confirmed_vulnerabilities": rv["confirmed"],
                   "unconfirmed_leads_not_proven": rv["unconfirmed"]}
        missing = _missing_mitigations(rv)
        payload = ("Findings by bucket (JSON). Only `confirmed_vulnerabilities` are demonstrated; "
                   "`unconfirmed_leads_not_proven` must be described as leads to validate, never "
                   "as vulnerabilities:\n" + json.dumps(buckets, indent=2, default=str)
                   + "\n\nMissing mitigations: " + (", ".join(missing) or "none") + "\n\n" + _ENRICH_EN)
        # Metered like every model call (`llm_cost.MeteredCall`): checked against the project's
        # spend ceiling before it is sent, and recorded whether or not the provider reported token
        # usage, with where it went. A failed call keeps its provisional row.
        from . import llm_cost, model_gateway
        metered = llm_cost.MeteredLLM(llm, session, provider=provider, model=model,
                                      purpose="report enrichment", cfg=config)
        try:
            extra = await metered.complete(system_prompt(), [], payload)
        except model_gateway.BudgetExceeded:
            return _with_note(base, _CEILING_NOTE)
        finally:
            try:
                session.persist()
            except Exception:
                pass
        entry = metered.last_row or {}
        if extra and extra.strip():
            # The model-text path (R1-27): the claim filter line by line with no fallback to
            # the unfiltered text, ReTrace's label phrases quoted, nothing that opens a block,
            # a size cap, and an "AI-assisted (model)" label under ReTrace's own headings.
            known = {str(r) for f in view for r in (f.get("evidence_refs") or [])}
            appendix = ai_appendix(extra, known, project_fp_key(session))
            base = await _render(session, enrichment=entry, out=out)
            return _with_note(base, "\n".join(appendix))
        return await _render(session, out=out)
    except Exception:
        pass
    return base


#: At most this many characters of the model's text (as printed, label phrases quoted) are
#: shown in the AI-assisted sections.
AI_APPENDIX_MAX_CHARS = 8000
#: The label under each AI-assisted heading (R1-27).
AI_LABEL = ("> **AI-assisted (model).** Written by the AI model when this report was generated, "
            "from the findings above; not verified by the engine. The sections above are the "
            "deterministic report and take precedence. Sentences the unsupported-claim filter "
            "flagged were removed; label phrases of ReTrace's that it recognises in the text are "
            f"quoted and marked {MODEL_WORDS}.")
_AI_EMPTY = ("No text from the model remains in this section: it wrote none, or the "
             "unsupported-claim filter removed all of it.")
_AI_CUT = ("Not shown: the model's text reached the size limit of the AI-assisted sections "
           "before this section.")
#: The words of each AI-assisted heading, matched with or without its number and "(AI-assisted)".
_AI_HEADS = {"management summary": "ai_h1", "prioritized remediation plan": "ai_h2",
             "prioritised remediation plan": "ai_h2"}


def _ai_heading(line: str) -> str:
    """The `T` key of the AI-assisted section a model's heading line opens, or ""."""
    t = line.strip()
    if not t.startswith("#"):
        return ""
    t = _re.sub(r"^#+\s*", "", t).strip(" *_").lower()
    t = _re.sub(r"^\d{1,2}\s*[.)]\s*", "", t)
    t = _re.sub(r"\s*\(ai[- ]assisted\)\s*$", "", t).strip()
    return _AI_HEADS.get(t, "")


def _filter_paragraph(lines: list[str], refs: set) -> tuple:
    """(the lines of one paragraph with the sentences the claim filter removes taken out, the
    number of sentences removed).

    The filter reads the paragraph joined, so a sentence the model broke over two lines is
    judged whole ("definitely" and "exploitable" on two lines); what it keeps is split back into
    the original lines. A line left empty is dropped. Nothing falls back to the unfiltered text:
    a removed sentence that cannot be located drops the whole paragraph."""
    from .engine import claims
    joined = "\n".join(lines)
    spaced = joined.replace("\n", " ")
    review = claims.review(spaced, refs)
    removed = len(review["removed"])
    if not removed:
        return lines, 0
    keep = [True] * len(joined)
    cursor = 0
    for c in review["claims"]:
        at = spaced.find(c["claim"], cursor)
        if at < 0:
            return [], removed
        cursor = at + len(c["claim"])
        if c["action"] == claims.REMOVE:
            keep[at:cursor] = [False] * (cursor - at)
    kept = "".join(ch if k or ch == "\n" else "" for ch, k in zip(joined, keep))
    return [_one_line(ln) for ln in kept.split("\n") if _one_line(ln)], removed


def ai_appendix(text: Any, known: Any = (), fp_key: Any = None) -> list[str]:
    """The AI-assisted management summary and remediation plan, as report lines (R1-27).

    The model's text goes through the same path as every other model text, paragraph by
    paragraph so its paragraphs and numbered steps survive:
    - the unsupported-claim filter (`claims.review`) on each paragraph joined
      (`_filter_paragraph`), with no fallback to the unfiltered text;
    - control and invisible characters removed, backtick runs defanged, ReTrace's label phrases
      quoted over the paragraph joined (`neutralise_labels`, so a phrase broken over two lines
      too), emphasis and links disarmed across the text (`_inert_lines`), `<` and `&` escaped
      (`escape_inline_html`), and every line escaped where it would open a block
      (`lead_escape`): the model's `##`, `>`, `|` or `-` print as text;
    - at most `AI_APPENDIX_MAX_CHARS` characters as printed (counted after the quoting), with
      a note saying where the text was cut.
    Only ReTrace writes the headings: the two section titles of `T` (`ai_h1`, `ai_h2`), each
    followed by the "AI-assisted (model)" label. A heading line of the model's that names one of
    them starts that section; text before any goes to the first. Returns [] for empty text.
    Secret-looking values are masked first (`redact_text`, keyed with `fp_key`), as in every
    finding's text (`redact_view`).
    """
    raw = str(text if text is not None else "").replace("\r\n", "\n").replace("\r", "\n")
    raw = redact_text(raw, fp_key)
    if not raw.strip():
        return []
    refs = {str(r) for r in known or []}
    paragraphs: dict[str, list[list[str]]] = {"ai_h1": [[]], "ai_h2": [[]]}
    current = "ai_h1"
    for line in raw.split("\n"):
        key = _ai_heading(line)
        if key:
            current = key
            paragraphs[current].append([])
            continue
        flat = _one_line(_strip_controls(line))
        if flat:
            paragraphs[current][-1].append(flat)
        elif paragraphs[current][-1]:
            paragraphs[current].append([])
    removed, used, cut = 0, 0, ""
    shown: dict[str, list[str]] = {"ai_h1": [], "ai_h2": []}
    for key in ("ai_h1", "ai_h2"):
        for para in paragraphs[key]:
            if cut or not para:
                continue
            kept, n = _filter_paragraph(para, refs)
            removed += n
            if not kept:
                continue
            lines = neutralise_labels("\n".join(
                _paired_backticks(defang_backticks(ln)) for ln in kept)).split("\n")
            if shown[key]:
                shown[key].append("")
            for ln in lines:
                if used + len(ln) > AI_APPENDIX_MAX_CHARS:
                    cut = key
                    break
                used += len(ln)
                shown[key].append(ln)
    L: list[str] = []
    for key in ("ai_h1", "ai_h2"):
        lines = shown[key]
        while lines and not lines[-1]:
            lines.pop()
        L += [f"## {T[key]}", "", AI_LABEL, ""]
        if lines:
            # Escaped over the section joined, so code spans are found as CommonMark pairs
            # backticks across the lines of a paragraph (W25-6 review M2a).
            joined = escape_inline_html("\n".join(_inert_lines(lines)), keep_lead_lt=True)
            L += [lead_escape(ln) if ln else "" for ln in joined.split("\n")] + [""]
        elif cut and cut != key:
            L += [_AI_CUT, ""]
        else:
            L += [_AI_EMPTY, ""]
    tail = []
    if removed:
        tail.append(f"The unsupported-claim filter removed "
                    f"{_plural(removed, 'sentence', 'sentences')} of the model's text in these "
                    "two sections.")
    if cut:
        tail.append(f"The model's text was cut where it reached the size limit of these "
                    f"sections ({AI_APPENDIX_MAX_CHARS} characters as printed); the rest is "
                    "not shown.")
    if tail:
        L += [f"*{' '.join(tail)}*", ""]
    return L


_CEILING_NOTE = ("> Note: the AI-assisted summary sections were not generated for this edition: the "
                 "project's model spend ceiling was reached. The sections above are the "
                 "deterministic report.")


def _with_note(base: str, note: str) -> str:
    """`base` with `note` placed before the report's closing line, or appended."""
    marker = f"\n*{T['end']}"
    idx = base.rfind(marker)
    if idx != -1:
        return base[:idx] + "\n" + note + "\n" + base[idx:]
    return base + "\n\n" + note


def template(lang: str | None = None) -> str:
    """Blank fill-in template (placeholders), same structure, for manual compilation.

    `lang` is accepted for call-site compatibility; the module is single-language (English) today.
    """
    today = "YYYY-MM-DD"
    return "\n".join([
        f"# {T['title']}",
        "## [APPLICATION NAME / VERSION]",
        "",
        f"> **{T['classif']}**",
        f"> **{T['date']}:** {today} · **{T['tool']}:** ReTrace",
        "",
        f"| | **{T['name']}** | **{T['role']}** |",
        "| --- | --- | --- |",
        f"| {T['author']} | [NAME] | Security / Vulnerability Researcher |",
        f"| {T['reviewer']} | [NAME] | Reviewer |",
        "",
        f"## {T['s1']}", "_(standard table)_", "",
        f"## {T['s2']}", "[confidentiality text] · [disclaimer]", "",
        f"## {T['s3']}",
        "From [YYYY-MM-DD] to [YYYY-MM-DD] the analysis of [APPLICATION] was carried out.",
        f"**{T['risk_conf']}: [NONE / LOW / MEDIUM / HIGH / CRITICAL]** — confirmed findings only.",
        f"{T['risk_pot']}: [BAND] — a separate, hypothetical value.", "",
        f"| {T['sev']} | {T['nvuln']} | {T['confirmed_col']} | {T['tovalidate_col']} |",
        "| --- | --- | --- | --- |",
        f"| {T['crit']} | [N] | [N] | [N] |", f"| {T['high']} | [N] | [N] | [N] |",
        f"| {T['med']} | [N] | [N] | [N] |", f"| {T['low']} | [N] | [N] | [N] |",
        f"| {T['info']} | [N] | [N] | [N] |", "",
        f"## {T['s4']}", f"### {T['obj']}", "[methodology and workflow]",
        "### CVSS", "_(standard severity table)_",
        f"### {T['perimeter']}",
        f"| {T['elem']} | {T['value']} |", "| --- | --- |",
        "| Report generated | [YYYY-MM-DD HH:MM UTC] |",
        "| Activity window | [first and last recorded tool call] |",
        "| Analysed artefact | Compiled binary; no source code |",
        "| Operating profile (when this report was generated) | [offline_deterministic / "
        "local_only / hybrid / frontier: what it permits] |",
        "| Model calls recorded | [provider / model: N calls; where the requests went] |",
        "| Application | [NAME] |", "| Format / Architecture | [PE/ELF · x86/x64] |",
        "| MD5 | [HASH] |", "| SHA-256 | [HASH] |", "",
        f"## {T['s5']}", "[strategic summary + distribution chart]", "",
        f"## {T['s6']}", f"### {T['s6_1']}",
        f"| # | {T['vuln']} | {T['sev']} | CVSS | CWE | {T['reco']} |",
        "| --- | --- | --- | --- | --- | --- |",
        "| 7A.1 | [TITLE] | [CRITICAL/HIGH/…] | [SCORE (SOURCE)] | [CWE-XXX] | [RECOMMENDATION] |",
        "", f"### {T['s6_2']}",
        f"| # | {T['lead_col']} | {T['claimed_col']} | {T['pot_col']} | CWE | {T['next_col']} |",
        "| --- | --- | --- | --- | --- | --- |",
        "| 7B.1 | [TITLE] | [BAND] | [BAND] | [CWE-XXX] | [WHAT TO CHECK] |", "",
        f"### {T['s6_3']}", "[P1..P4, then severity]", "",
        f"## {T['s7']}", f"### {T['s7a']}", "#### 7A.1 [VULNERABILITY TITLE]",
        f"| {T['field']} | {T['value']} |", "| --- | --- |",
        "| CWE | [CWE-XXX] |", f"| {T['conf_sev']} | [CRITICAL/HIGH/…] |",
        f"| {T['pot_sev_worst']} | [BAND] |",
        "| CVSS | [0.0-10.0] ([engine-justified / authored by the AI model / analyst-assessed]) |",
        "| CVSS vector | [CVSS:3.1/... — only for a confirmed finding, never estimated] |",
        f"| {T['location']} | [module+RVA / function @ offset] |",
        f"| {T['evidences']} | [E-####] |", "",
        f"**{T['prov_h']}.** [who claimed it; evidence ids; engine review; disputes]",
        "**CVSS rationale.** [one line per metric]",
        f"**{T['descr_l']}.** [TEXT]", f"**{T['impact_l']}.** [TEXT]",
        f"**{T['limits_h']}.** [assumptions; still to validate; coverage gaps]",
        f"**{T['evid_act']}.** [HOW THE VULN WAS REACHED]", f"**{T['reco_l']}.** [HOW TO FIX]", "",
        f"### {T['s7b']}", "[same fields; no CVSS; what is still to validate]", "",
        f"### {T['s7c']}", "[title; who refuted it; the reason]", "",
        f"### {T['s7d']}", "[facts that are not vulnerabilities]", "",
        f"## {T['s8']}", f"{T['risk_conf']}: **[BAND]**. [TEXT]", "",
        "_______________________  ", f"**{T['validation']}**", "",
        f"## {T['s9']}", f"### {T['appA']}", f"### {T['appB']}", f"### {T['appC']}", "",
        f"*ReTrace template · {T['classif']}*",
    ])
