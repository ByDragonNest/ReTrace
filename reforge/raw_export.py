"""Raw export: the analyst's hand-off of an investigation, as Markdown and as a JSON bundle.

WHY THIS EXISTS
---------------
GPI writes its client deliverables (in Italian) outside ReTrace, from this export, and the
operator may also drop it into any LLM or archive it. It must therefore carry what the client
report decides, not a second opinion of its own:

  * the findings, bucketed by the REPORT VIEW (`report_pt.report_view`: the same engine view and
    the same classifier the client report, the dashboard and SARIF use) into confirmed
    vulnerabilities, unconfirmed leads, refuted hypotheses and observations, each with its
    status, the engine review, origin and provenance, evidence ids, disputes, merges, related
    entries, capped-status notes, the model's text labelled as the model's, and CVSS;
  * every evidence record with its producer, runtime flag and stored excerpt;
  * the target profile, strings, imports, attack surface, artifacts, the Evidence Graph, the
    investigation log (tool calls, the AI model's meta-tool steps, delegations, finding events)
    with its operator and control record (pauses, resumes, operator messages by length and
    verdict only, Stop, Stop and summarise with its summary, escalations) and token usage.

`build_markdown` renders it for people and LLMs; `build_json` is the same content as data
(`SCHEMA`), served by the same route with `?format=json`.

The export is the analyst's full dump (`Permission.RAW_EXPORT`): nothing is cut or summarised
for the client. Secret-looking values are masked in finding text, graph labels and the log; the
strings section (4) is printed as extracted (it is the analyst's plaintext source). Finding text
comes from the report view, whose copies are masked (`report_pt.redact_view`, the ingest profile
with the project's fingerprint key), so `as_stored_unverified` is the stored text with any
password, key or token replaced by its keyed fingerprint; the Evidence Graph's node labels and
the investigation log are masked the same way here (`_masked`); evidence excerpts were masked
when they were stored. The fingerprint uses the project's key, so a masked value still matches
the same value in evidence and in ReTrace's deterministic findings (CWE-798 proof). It is plain
text, deterministic and offline: no model is called to produce it.

Everything printed comes from the model, a bridge or the target, so the Markdown uses the
report's helpers: `_cell` for table cells, `_neutral` / `_model_text` for prose, `_code` for
locations and symbols. Fenced text (excerpts, strings, imports) gets the report's Appendix B
treatment: runs of three or more backticks print as U+02CB, and bidi and zero-width characters
print as a visible `<U+XXXX>`, so neither a CommonMark reader nor a renderer that starts a code
block at ``` (ReTrace's own `to_html`) can be steered by the content. No heading, table row or
label can be forged from content. The JSON bundle carries the exact bytes and the exact text.
"""
from __future__ import annotations

import json
import logging
from typing import Any

from . import report_pt as rp
from . import runtime_plan, string_signal
from .session import error_line, first_line

log = logging.getLogger(__name__)

#: The JSON bundle's schema id. Bump the number on any incompatible change of its keys.
SCHEMA = "retrace.findings-bundle/1"

#: Caps the Markdown export applies (stated in its header). The JSON bundle has the same caps for
#: evidence (none beyond the store's own), carries the investigation log uncut (`timeline`), and
#: no strings, imports or graph.
STRINGS_PER_GROUP = 200
GRAPH_ROWS = 300
#: How much of a tool call's arguments, or of a role's brief, one log row prints. The log itself
#: is not capped: every logged call, approval, delegation and finding event is listed.
LOG_DETAIL_CHARS = 120
#: The JSON bundle's timeline keeps at most this many characters of a call's arguments (masked
#: first, then cut), with an omission marker saying how many were left out.
TIMELINE_ARGS_CHARS = 4096

_BUCKET_HEAD = {
    "confirmed": "2A. Confirmed vulnerabilities",
    "unconfirmed": "2B. Unconfirmed leads (not demonstrated; not reported to the client as "
                   "vulnerabilities)",
    "refuted": "2C. Refuted hypotheses (not vulnerabilities)",
    "observations": "2D. Observations (not vulnerabilities)",
}
_BUCKET_INTRO = {
    "confirmed": "Reported to the client as vulnerabilities (report section 7A). The reported "
                 "status is CONFIRMED_STATIC or CONFIRMED_DYNAMIC in the report view.",
    "unconfirmed": "Possible vulnerabilities that have not been demonstrated (report section "
                   "7B). The client report gives them no CVSS score and leaves them out of the "
                   "confirmed risk; a vector recorded on one is shown here, labelled unconfirmed.",
    "refuted": "Hypotheses that were investigated and ruled out (report section 7C). They are "
               "not vulnerabilities; their recorded severity is the original claim, not a "
               "rating.",
    "observations": "Facts about the binary that are not vulnerabilities by themselves (report "
                    "section 7D), and leads recorded with no evidence id and no CWE, which "
                    "ReTrace kept as observations: those are not findings, carry no severity "
                    "rating and count in no total, risk or priority.",
}
_HEAD_LABEL = {"confirmed": "Confirmed", "unconfirmed": "Lead", "refuted": "Refuted",
               "observations": "Observation"}
_BUCKET_LABEL = {
    "confirmed": "confirmed vulnerability",
    "unconfirmed": "unconfirmed lead (not demonstrated)",
    "refuted": "refuted hypothesis (not a vulnerability)",
    "observations": "observation (not a vulnerability)",
}
_UNCONFIRMED_CVSS = "unconfirmed (not reported to the client)"
#: `stated_cvss_source` (set by admission, W1-7) in words.
_STATED_SOURCE_LABEL = {"model": "authored by the AI model",
                        "bridge": "posted by an external agent (bridge)",
                        "analyst": "analyst-assessed",
                        "analyzer": "recorded by an analyzer"}
#: Marks a piece of the AI model's prose from which the claim filter removed something.
FILTERED = "(filtered: unsupported claims removed)"
#: Marks a piece of the AI model's prose from which admission's claim filter removed something
#: before it was stored (`intake.FILTERED_FIELD`, R1-33): the stored text no longer shows it.
FILTERED_AT_ADMISSION = ("(filtered when recorded: unsupported claims removed before the text "
                         "was stored)")
#: How the JSON bundle labels exact text: as stored by its writer, not checked by anything.
_UNVERIFIED = "not applied"
#: The owner's prose, in the order printed, with its label.
_TEXT_FIELDS = (("description", "Description"), ("impact", "Impact"),
                ("evidence", "Activity evidence"), ("recommendation", "Recommendation"),
                ("plain", "In plain words"), ("narrative", "Narrative"))
_LIMIT_FIELDS = (("assumptions", "Assumptions"),
                 ("missing_validation_steps", "Still to validate"),
                 ("coverage_gaps", "Coverage gaps"))


# ------------------------------------------------------------------ Markdown primitives
def _h(level: int, text: str) -> str:
    """A heading. `text` is the export's own words, or content passed through `_neutral`."""
    return f"{'#' * level} {rp._one_line(text)}\n"


def _kv(label: str, value: Any) -> str:
    """A `- **label:** value` line. `label` is the export's own; `value` is made one line here
    (callers that print content pass it through `_neutral`, `_code` or `_model_text` first)."""
    return f"- **{label}:** {rp._one_line(value)}\n"


def _clean(text: Any) -> str:
    """Text for a fenced block: CR/CRLF read as a line break, control characters removed (tab
    and newline kept), bidi and zero-width characters shown as `<U+XXXX>`, and runs of three or
    more backticks printed as U+02CB (`report_pt.defang_backticks`). The JSON bundle carries
    the exact bytes."""
    t = str(text if text is not None else "").replace("\r\n", "\n").replace("\r", "\n")
    t = "".join(f"<U+{ord(ch):04X}>" if ch in rp.INVISIBLE else ch for ch in t)
    return rp.defang_backticks(rp._strip_controls(t))


def _fenced(text: Any, lang: str = "") -> str:
    """`text` (cleaned, `_clean`) in a fenced block that no line of it can close."""
    body = _clean(text).rstrip("\n")
    fence = rp.fence_for(body)
    return f"{fence}{lang}\n{body}\n{fence}\n"


def _table(headers: list[str], rows: list[list[Any]]) -> str:
    if not rows:
        return "_(no data)_\n"
    out = "| " + " | ".join(headers) + " |\n"
    out += "| " + " | ".join("---" for _ in headers) + " |\n"
    for r in rows:
        out += rp._row(*r) + "\n"
    return out + "\n"


def _list(values: Any) -> list[Any]:
    if values is None or values == "":
        return []
    return list(values) if isinstance(values, (list, tuple)) else [values]


def _masked(value: Any, key: Any) -> str:
    """`value` as text with secret-looking values masked (`report_pt.redact_text`, the project's
    key): for the Evidence Graph labels and the investigation log, which quote finding titles
    and tool arguments."""
    return str(rp.redact_text(str(value if value is not None else ""), key))


def _yes(flag: Any) -> str:
    return "yes" if flag else "no"


# ------------------------------------------------------------------ shared facts
def _location_text(loc: Any) -> str:
    """An evidence location as text: module+RVA when it has one, else its key=value pairs. Kept
    byte for byte (printed through `_code`, which only drops backticks and newlines)."""
    if not isinstance(loc, dict) or not loc:
        return str(loc or "")
    module, rva = loc.get("module"), loc.get("rva") or loc.get("offset")
    if module and rva:
        return f"{module}+{rva}"
    return ", ".join(f"{k}={v}" for k, v in loc.items() if v)


def _producer(rec: dict[str, Any]) -> str:
    who = str(rec.get("produced_by") or "")
    return f"{who} ({rp.PRODUCER_LABEL[who]})" if who in rp.PRODUCER_LABEL else "not recorded"


def _ctx_of(session) -> Any:
    """The project's grounding Context (the target's identity), or None."""
    try:
        return session.grounding_context() if callable(
            getattr(session, "grounding_context", None)) else None
    except Exception:  # noqa: BLE001 - without it no record is judged by identity
        return None


def _other_program(rec: dict[str, Any], ctx: Any) -> bool:
    """Whether this runtime record ran another program, by the SHA-256 its server verified
    (batch 18, P1-1): it is then not runtime proof of the target."""
    from .engine import grounding as _grounding
    return _grounding.identity_match(rec, ctx) is False


def _kind(rec: dict[str, Any]) -> str:
    from . import evidence as _ev
    if _ev.is_runtime_record(rec):
        return "runtime observation"
    if _ev.is_tool_record(rec):
        return "tool output"
    return "not tool output (model or analyst text)"


def _parse_vector(value: Any) -> tuple:
    """(canonical CVSS 3.1 vector, "") when `value` parses (`engine.cvss`, a string or a metric
    mapping), else (None, why). `why` is the parser's message, which never quotes the input."""
    from .engine import cvss
    try:
        v = cvss.from_metrics(value) if isinstance(value, dict) else cvss.parse(value)
    except cvss.CvssError as exc:
        return None, str(exc)
    return cvss.vector(v), ""


def _stored_vectors(f: dict[str, Any]) -> list[dict[str, Any]]:
    """The writer's CVSS vector on an unconfirmed lead, which the client report withholds (owner
    decision, W1-4), with its source and whether ReTrace could parse it.

    One source of truth: `stated_cvss_vector` / `stated_cvss_source` (admission, W1-7); only a
    record stored before W1-7 falls back to `llm_cvss_vector` and `cvss_vector`. Metrics the
    writer gave as `cvss_metrics` are listed too when they say something else. Entries are
    deduplicated on the parsed canonical form; a vector is printed only canonical, never as the
    writer typed it (the exact text is under `as_stored_unverified`). No score is given: a lead
    carries none.
    """
    origin = str(f.get("origin") or "")
    owner = ("model" if origin == "llm" else "analyst" if origin in ("", "human")
             else "analyzer")
    source = str(f.get("stated_cvss_source") or "") or owner
    candidates = []
    if f.get("stated_cvss_vector") not in (None, ""):
        candidates.append(("stated_cvss_vector", f["stated_cvss_vector"], source))
    else:
        for field in ("llm_cvss_vector", "cvss_vector"):        # stored before W1-7
            if f.get(field) not in (None, ""):
                candidates.append((field, f[field], "model" if field == "llm_cvss_vector"
                                   else owner))
    if isinstance(f.get("cvss_metrics"), dict) and f["cvss_metrics"]:
        candidates.append(("cvss_metrics", f["cvss_metrics"], source))
    out: list[dict[str, Any]] = []
    seen = set()
    for field, raw, who in candidates:
        canonical, why = _parse_vector(raw)
        key = canonical or json.dumps(raw, sort_keys=True, default=str)
        if key in seen:
            continue
        seen.add(key)
        out.append({"vector": canonical, "parsed": canonical is not None,
                    "not_parsed_because": why or None, "field": field, "source": who,
                    "source_label": _STATED_SOURCE_LABEL.get(who, "source not recorded"),
                    "status": _UNCONFIRMED_CVSS, "score": None,
                    "as_stored_unverified": _unverified(who, text=raw)})
    return out


def _justified(f: dict[str, Any]) -> dict[str, Any] | None:
    """`cvss_justified` (the engine's reading, W1-7) per base metric: justified or not, with the
    value and the cited host record that justifies it."""
    from .engine import cvss
    jd = f.get("cvss_justified") if isinstance(f.get("cvss_justified"), dict) else {}
    if not jd:
        return None
    jm = jd.get("metrics") if isinstance(jd.get("metrics"), dict) else {}
    jr = jd.get("refs") if isinstance(jd.get("refs"), dict) else {}
    return {"metrics": [{"metric": m, "justified": m in jm,
                         "value": jm.get(m), "evidence_id": jr.get(m) if m in jm else None}
                        for m in cvss.BASE_METRICS],
            "note": jd.get("note") or None}


def _cvss(f: dict[str, Any], bucket: str) -> dict[str, Any]:
    """CVSS for the hand-off: what the client report says (`cvss_assessment`, called as is, the
    only place a score appears), and for confirmed findings and leads the engine's per-metric
    justification, the scoring error and the stated source; for a lead, the writer's vector the
    client report withholds."""
    live = bucket in ("confirmed", "unconfirmed")
    return {"client_report": rp.cvss_assessment(f),
            "stored_unconfirmed": _stored_vectors(f) if bucket == "unconfirmed" else [],
            "stated_source": (f.get("stated_cvss_source") or None) if live else None,
            "error": (f.get("cvss_error") or None) if live else None,
            "justified": _justified(f) if live else None}


# ------------------------------------------------------------------ findings (Markdown)
def _filtered(f: dict[str, Any], value: Any) -> bool:
    """True when the claim filter removed a sentence from this piece of the AI model's prose."""
    from .engine import claims
    if isinstance(value, (list, tuple)):
        value = " ".join(str(x) for x in value)
    flat = rp._one_line(value)
    if not (rp._is_model(f) and flat):
        return False
    known = {str(r) for r in f.get("evidence_refs") or []}
    return bool(claims.review(flat, known).get("removed"))


def _admission_marks(f: dict[str, Any]) -> list[str]:
    """The model-text fields admission's claim filter shortened (`intake.FILTERED_FIELD`): the
    finding's own fields when the AI model owns it, else keys of its `model_enrichment`."""
    from .engine import intake
    return [str(k) for k in _list(f.get(intake.FILTERED_FIELD)) if isinstance(k, str)]


def _own_marks(f: dict[str, Any]) -> list[str]:
    """Admission marks on the text of a finding the AI model owns."""
    return _admission_marks(f) if rp._is_model(f) else []


def _note_marks(f: dict[str, Any]) -> list[str]:
    """Admission marks on the model note (`model_enrichment`) of a finding the model does not
    own."""
    return [] if rp._is_model(f) else _admission_marks(f)


def _note_filtered(f: dict[str, Any]) -> bool:
    """True when the claim filter removed a sentence from the model note (`model_enrichment`,
    the model's prose on a finding it does not own)."""
    from .engine import claims
    e = f.get("model_enrichment") if isinstance(f.get("model_enrichment"), dict) else {}
    known = {str(r) for r in f.get("evidence_refs") or []}
    for key, _label in rp._MODEL_NOTE_FIELDS:
        flat = rp._one_line(e.get(key))
        if flat and claims.review(flat, known).get("removed"):
            return True
    return False


def _in_report(f: dict[str, Any], value: Any) -> str:
    """One piece of the owner's prose as the client report shows it: the AI model's through the
    claim filter (`_model_text`), an analyzer's or a record's without an origin with ReTrace's
    label phrases quoted (`QUOTED_WORDS`), and neutralised. One line either way."""
    if isinstance(value, (list, tuple)):
        value = " ".join(str(x) for x in value)
    if rp._is_model(f):
        return rp._model_text(value, f.get("evidence_refs"))
    if rp._is_analyst(f):
        return rp._neutral(value)
    return rp._neutral(rp.neutralise_labels(rp._one_line(value), rp.QUOTED_WORDS))


def _prose(f: dict[str, Any], value: Any, key: str = "") -> str:
    """`_in_report`, with `FILTERED` appended when the claim filter removed something now, and
    `FILTERED_AT_ADMISSION` when admission's filter removed something from field `key` before it
    was stored, so a reader of the export knows the model wrote more than is shown (W1-8 review
    C1, R1-33)."""
    text = _in_report(f, value)
    marks = [m for m, hit in ((FILTERED_AT_ADMISSION, key and key in _own_marks(f)),
                              (FILTERED, _filtered(f, value))) if hit]
    return " ".join([text] + marks if text else marks)


def _cvss_md(f: dict[str, Any], bucket: str) -> list[str]:
    c = _cvss(f, bucket)
    a = c["client_report"] or {}
    L = [_kv("CVSS in the client report", rp._neutral(a.get("label")) or "—")]
    if a.get("vector"):
        src = rp._CVSS_SOURCE_LABEL.get(str(a.get("source")), rp._neutral(a.get("source")))
        L.append(_kv("CVSS vector", f"{rp._code(a['vector'])} (source: {src or 'not recorded'})"))
    if a.get("score") is not None:
        L.append(_kv("CVSS score", rp._neutral(a["score"])))
    for row in a.get("rationale") or []:
        if isinstance(row, dict):
            m, v, text, ref = (row.get(k) for k in ("metric", "value", "text", "evidence_id"))
        elif isinstance(row, (list, tuple)) and len(row) >= 4:
            m, v, text, ref = row[:4]
        else:
            continue
        L.append(f"  - {rp._id_text(m, 4)}:{rp._id_text(v, 2)} — "
                 f"{rp._neutral(text) or 'no rationale recorded'}"
                 f"{' (evidence ' + rp._id_text(ref, 40) + ')' if ref else ''}\n")
    if a.get("note"):
        L.append(_kv("CVSS note", rp._neutral(a["note"])))
    if c["stated_source"]:
        L.append(_kv("Stated CVSS source", rp._code(c["stated_source"])))
    if c["error"]:
        L.append(_kv("CVSS scoring error", rp._neutral(c["error"])))
    j = c["justified"]
    if j:
        yes = [f"{rp._id_text(m['metric'], 4)}:{rp._id_text(m['value'], 2)} by host record "
               f"{rp._code(m['evidence_id']) or '(id not recorded)'}"
               for m in j["metrics"] if m["justified"]]
        no = [rp._id_text(m["metric"], 4) for m in j["metrics"] if not m["justified"]]
        L.append(_kv("CVSS metrics justified by cited evidence (engine)",
                     ("; ".join(yes) or "none") + "; not justified: " + (", ".join(no) or "none")
                     + (f"; note: {rp._neutral(j['note'])}" if j["note"] else "")))
    for s in c["stored_unconfirmed"]:
        where = f"source: {s['source_label']} (field `{s['field']}`)"
        if s["parsed"]:
            text = (f"{rp._code(s['vector'])}; {where}; a valid CVSS 3.1 vector as parsed by "
                    "ReTrace; no score is given for an unconfirmed lead")
        else:
            text = (f"not a valid CVSS 3.1 vector ({rp._neutral(s['not_parsed_because'])}); "
                    f"{where}; the writer's text is in the JSON bundle, labelled unverified")
        L.append(_kv(f"Stored CVSS vector, {s['status']}", text))
    return L


def _finding_md(f: dict[str, Any], bucket: str, n: int, rv: dict[str, Any],
                index: dict[str, Any], by_id: dict[str, dict[str, Any]]) -> list[str]:
    from . import findings as fx
    from .engine import status as _st
    model = rp._is_model(f)
    who = rp._writer_suffix(f)
    section = rv["sections"].get(str(f.get("id")), "7D" if bucket == "observations" else "")
    L = [_h(4, f"{_HEAD_LABEL[bucket]} {n}: {rp._title(f)}{' (model)' if model else ''}"), "\n"]
    L.append(_kv("Finding id", rp._code(f.get("id")) or "none"))
    kept = rp.kept_as_observation(f)
    L.append(_kv("Bucket", f"{_BUCKET_LABEL[bucket]}"
                 f"{'; ' + rp.KEPT_AS_OBSERVATION_WORDS if kept else ''}"
                 f"{'; report section ' + section if section else ''}"))
    declared = f.get("declared_at_admission")
    L.append(_kv("Status", f"{rp._code(rp._status_label(f))} (reported, report view)"
                 + (f"; declared at admission {rp._code(_st.normalize(declared))}"
                    if declared else "")))
    authority = ("the AI model's own status (LLM-first)" if f.get("status_authority") == "llm"
                 else "the owner's status, capped by the deterministic gate to what the "
                      "evidence supports")
    L.append(_kv("Status authority", f"{authority}; current setting: {rv['authority']}"))
    dr = f.get("deterministic_review") if isinstance(f.get("deterministic_review"), dict) else {}
    if dr:
        reasons = rp._neutral("; ".join(str(r) for r in _list(dr.get("reasons")))) or "none"
        L.append(_kv("Engine verdict",
                     f"agrees: {_agrees(dr)}; engine status "
                     f"{rp._code(_st.normalize(dr.get('status')))}; applied: "
                     f"{_yes(dr.get('applied'))}; reasons: {reasons}"))
    L.append("- " + rp._engine_review_line(f) + "\n")
    if f.get("status_capped_note"):
        L.append(_kv("Status capped", rp._neutral(f["status_capped_note"])))
    by = f"{rp.author_label(f)} ({rp._code(f.get('origin')) or 'no origin'})"
    tool = rp._code(f.get("produced_by_tool"))
    if tool:
        ver = rp._id_text(f.get("produced_by_tool_version"), 30)
        by += f", via {tool}{' version ' + ver if ver else ''}"
    L.append(_kv("Origin", by))
    history = [h for h in _list(f.get("origin_history")) if isinstance(h, dict)]
    if history:
        L.append(_kv("Origin history", "; ".join(
            f"{rp._neutral(h.get('action') or 'written')} by {rp._origin_label(h.get('origin'))}"
            f"{' on ' + rp._when(h.get('ts')) if rp._when(h.get('ts')) else ''}"
            for h in history)))
    pot = f.get("potential_severity") or f.get("severity")
    conf = f.get("confirmed_severity")
    if kept:
        # Not a finding (A2): the writer's band is shown as its claim, never as a rating.
        L.append(_kv("Severity", f"none: kept as an observation (the writer gave "
                                 f"{rp._band(f.get('severity'))}, which is not a rating and is "
                                 "counted in no total, risk or priority)"))
    else:
        L.append(_kv("Severity", f"claimed {rp._band(f.get('severity'))}; potential "
                                 f"{rp._band(pot)}; confirmed "
                                 f"{rp._band(conf) if conf else '— (not confirmed)'}"))
    L += _cvss_md(f, bucket)
    L.append(_kv("CWE", rp._cwe_str(f)))
    L.append(_kv("Location", rp._code(f.get("location")) or "none"))
    cv = f.get("confidence", fx.confidence(f))
    L.append(_kv("Confidence", f"{fx.confidence_pct(cv, fx.confidence(f))}%"))
    if f.get("remediation_priority"):
        L.append(_kv("Remediation priority", rp._id_text(f["remediation_priority"], 4)))
    refs = [str(r) for r in _list(f.get("evidence_refs"))]
    L.append(_kv("Evidence ids", rp._ids(refs) or "none cited"))
    if refs:
        L.append(_kv("Evidence", "; ".join(rp._evidence_items(refs, index))))
    quotes = rp.runtime_quotes(f)
    if quotes:
        L.append(_kv(rp.RUNTIME_QUOTES_LABEL, "; ".join(
            f"{q['evidence_id']}: \"{rp._quote_text(q['text'])}\"" for q in quotes)))
    if f.get("unresolved_evidence_refs"):
        L.append(_kv("Cited ids not found in the evidence store",
                     rp._ids(f["unresolved_evidence_refs"]) or "unreadable ids"))
    L += ["- " + line + "\n" for line in rp.dispute_lines(f)]
    raised = rp.status_by_line(f)
    if raised:
        L.append("- " + raised + "\n")
    decision = rp._decision_line(f)
    if decision:
        L.append("- " + decision + "\n")
    if _list(f.get("analyst_uncited")):
        L.append(_kv("Evidence ids an analyst removed as wrongly cited",
                     rp._ids(f["analyst_uncited"]) or "unreadable ids"))
    # Another entry: the computed owner, verdict and bucket come BEFORE its writer's title, and
    # the title cannot close its own quotes (`report_pt._title_of`, W1-8 review H2).
    for m in [m for m in _list(f.get("merged_verdicts")) if isinstance(m, dict)]:
        L.append(_kv("Merged look-alike (same verdict)",
                     f"by {rp._origin_label(m.get('origin'))}, rated "
                     f"{rp._code(_st.normalize(m.get('status')))}"
                     f"{' / ' + rp._band(m.get('severity')) if m.get('severity') else ''}; "
                     f"its evidence: {rp._ids(m.get('evidence_refs')) or 'none'}; "
                     f"title: {rp._title_of(m)}"))
    for rid in _list(f.get("related")):
        other = by_id.get(str(rid))
        if other is None:
            L.append(_kv("Related entry (kept separate)", f"{rp._code(rid)}; not in this view"))
            continue
        from .engine import dedup as _dedup
        why = (rp._apart_reason(f, other)
               if _dedup.decision_of(f) or _dedup.decision_of(other)
               else "different owner and verdict")
        L.append(_kv(f"Related entry (kept separate: {why})",
                     f"{rp._code(rid)} by {rp._origin_label(other.get('origin'))}, "
                     f"{rp._code(rp._status_label(other))} / {rp._band(other.get('severity'))}, "
                     f"bucket: {_BUCKET_LABEL[rp.bucket_of(other)]}; "
                     f"title: {rp._title_of(other)}"))
    rel = rp.related_to_line(f, rv)
    if rel:
        L.append("- " + rel + "\n")
    merged_from = _list(f.get("merged_from"))
    if merged_from:
        L.append(_kv("Merged from (titles as their writers gave them)",
                     "; ".join(f'"{rp._unquote(rp._neutral(t))}"' for t in merged_from)))
    enrichment = f.get("model_enrichment") if isinstance(f.get("model_enrichment"), dict) else {}
    if enrichment.get("evidence_refs"):
        L.append(_kv("Evidence ids the AI model cited in its own earlier record",
                     rp._ids(enrichment["evidence_refs"]) or "unreadable ids"))
    blocked = [str(b) for b in _list(f.get("blocked_enrichment"))]
    if blocked:
        L.append(_kv(f"Blocked at admission ({len(blocked)}; as the writer supplied them)",
                     "; ".join(rp._neutral(rp._clip(rp._one_line(b), 100)) for b in blocked)))
    for key, label in _TEXT_FIELDS:
        text = _prose(f, f.get(key), key)
        if text:
            L.append(_kv(label + who, text))
    for key, label in _LIMIT_FIELDS:
        items = [_prose(f, v) for v in _list(f.get(key))]
        items = [i for i in items if i]
        if items:
            L.append(_kv(label + who, "; ".join(items)))
    note = rp._model_note(f)
    marks = ([FILTERED_AT_ADMISSION] if _note_marks(f) else []) + (
        [FILTERED] if _note_filtered(f) else [])
    if note or marks:
        note = " ".join(([note] if note else ["(no text remains)"]) + marks)
        L.append(_kv("Model note (written by the AI model, not verified by the engine)", note))
    L.append("\n")
    if bucket == "refuted":
        L += [line + "\n" for line in rp._refutation(f)]
    return L


def _findings_md(session, rv: dict[str, Any]) -> list[str]:
    from . import evidence as _ev
    index = _ev.index(getattr(session, "evidence", None) or []) or {}
    c = rv["counts"]
    by_id = {str(x.get("id")): x for x in rv["findings"]}
    L = [_h(2, "2. Findings"),
         "\nBucketed by the report view (`report_pt.report_view`), the same one the client report "
         f"uses, under the current finding authority ({rv['authority']}). Confirmed: "
         f"{c['confirmed']}; unconfirmed leads: {c['unconfirmed']}; refuted: {c['refuted']}; "
         f"observations: {c['observations']}"
         + (f" (of them, {c['kept_as_observation']} "
            + ("is a lead" if c["kept_as_observation"] == 1 else "are leads")
            + " recorded with no evidence id and no CWE, not a finding)"
            if c.get("kept_as_observation") else "")
         + f". Confirmed risk: {rv['risk']['confirmed']}; risk "
         f"if every open lead were confirmed: {rv['risk']['potential']}.\n\n"]
    for bucket in rp.BUCKETS:
        L += [_h(3, f"{_BUCKET_HEAD[bucket]} ({len(rv[bucket])})"),
              "\n" + _BUCKET_INTRO[bucket] + "\n\n"]
        if not rv[bucket]:
            L.append("_(none)_\n\n")
        for n, f in enumerate(rv[bucket], 1):
            L += _finding_md(f, bucket, n, rv, index, by_id)
    L += _ledger_md(rp.ledger_data(session), rp.project_fp_key(session))
    return L


#: The hand-off's words for the call-site ledger (batch 22).
LEDGER_HEAD = "2E. Call-site outcomes (the call-site ledger)"
LEDGER_INTRO = ("Every dangerous-sink call site ReTrace located and every open HIGH or CRITICAL "
                "lead, with its outcome: open, needs a runtime check, confirmed, refuted, "
                "blocked (could not be checked, with the reason) or not applicable. The client "
                "report's Appendix D prints the counts, the runtime queue and the blocked "
                "entries; this lists every entry. A reason is labelled with its writer: the AI "
                "model's passes the unsupported-claim filter, the analyst's is as written, the "
                "engine's is ReTrace's fixed wording.")


def _ledger_md(data: dict[str, Any] | None, key: Any) -> list[str]:
    """Section 2E: every ledger entry, then the runtime queue's ids. [] when this build has no
    ledger; the client report's limit sentence when it could not be read."""
    if data is None:
        return []
    L = [_h(3, LEDGER_HEAD)]
    if data.get("error"):
        return L + ["\n" + rp.LEDGER_UNREADABLE + "\n\n"]
    entries = data.get("entries") or []
    by = (data.get("summary") or {}).get("by_outcome") or {}
    L.append("\n" + LEDGER_INTRO + " Counts: " + "; ".join(
        f"{rp.LEDGER_OUTCOME_LABEL[o].lower()}: {int(by.get(o) or 0)}"
        for o in rp.LEDGER_OUTCOMES) + f"; total: {len(entries)}.\n\n")
    rows = []
    for e in entries:
        sev = rp._band(e.get("severity")) if e.get("severity") else ""
        rows.append([rp._id_text(e.get("id"), 20) or "?",
                     "lead" if e.get("kind") == "lead" else "call site",
                     rp._ledger_where(e, key), rp._id_text(e.get("finding_id"), 60) or "—",
                     sev or "—", rp.LEDGER_OUTCOME_LABEL.get(str(e.get("outcome") or ""),
                                                            "unknown outcome"),
                     rp.LEDGER_DECIDER_LABEL.get(str(e.get("decided_by") or ""), "—"),
                     rp._when(e.get("updated_at")) or "—", rp.ledger_reason(e, key),
                     rp._ids(e.get("evidence_refs")) or "none"])
    L.append(_table(["entry", "kind", "where", "finding", "severity", "outcome", "decided by",
                     "updated", "reason", "evidence"], rows))
    queue = [rp._id_text(e.get("id"), 20) for e in data.get("runtime_queue") or []]
    L.append(_kv(f"Runtime queue ({len(queue)})", ", ".join(q for q in queue if q) or "empty"))
    if data.get("block"):
        L.append(_kv("Runtime block for this project (ReTrace's wording)",
                     rp._neutral(str(data["block"]))))
    settled = [rp._id_text(e.get("id"), 20) for e in data.get("model_settled") or []]
    L.append(_kv(f"{rp.LEDGER_MODEL_SETTLED_HEAD} ({len(settled)})",
                 ", ".join(q for q in settled if q) or "none"))
    if data.get("omitted"):
        L.append(_kv("Not listed", f"{int(data['omitted'])} more entries beyond the ledger's "
                     "listing cap; not counted above"))
    return L + ["\n"]


def _ledger_json(data: dict[str, Any] | None, key: Any) -> dict[str, Any] | None:
    """The ledger as data: every entry as stored by the ledger (its reason masked, and labelled
    with its writer), the runtime queue's ids and the counts. None when this build has no
    ledger; {"error": ...} when it could not be read."""
    if data is None:
        return None
    if data.get("error"):
        return {"error": rp.LEDGER_UNREADABLE}
    entries = []
    for e in data.get("entries") or []:
        out = {k: e.get(k) for k in ("id", "kind", "finding_id", "severity", "outcome",
                                      "decided_by", "updated_at")}
        # Where the entry is, masked: a function name is read from a finding's location, which
        # is the target's or a writer's text and can hold a secret.
        for k in ("api", "address", "function"):
            out[k] = rp.redact_text(e[k], key) if isinstance(e.get(k), str) else e.get(k)
        out["evidence_refs"] = [str(r) for r in _list(e.get("evidence_refs"))]
        out["reason"] = rp.redact_text(str(e.get("reason") or ""), key)
        out["reason_written_by"] = {"llm": "the AI model (not verified)",
                                    "analyst": "the analyst",
                                    "engine": "ReTrace's engine"}.get(
            str(e.get("decided_by") or ""), "not recorded")
        entries.append(out)
    return {"entries": entries,
            "runtime_queue": [str(e.get("id") or "") for e in data.get("runtime_queue") or []],
            "summary": data.get("summary"),
            "block": str(data.get("block") or ""),
            "omitted": int(data.get("omitted") or 0),
            "model_settled": [str(e.get("id") or "") for e in data.get("model_settled") or []]}


# ------------------------------------------------------------------ evidence (Markdown)
def _evidence_md(session, rv: dict[str, Any]) -> list[str]:
    from . import evidence as _ev
    recs = [e for e in getattr(session, "evidence", None) or [] if isinstance(e, dict)]
    cited = rp.cited_evidence(rv)
    ctx = _ctx_of(session)
    L = [_h(2, "3. Evidence records"),
         f"\nEvery evidence record of the project ({len(recs)}), with its stored excerpt (at "
         f"most {_ev.EXCERPT_CAP} characters of the tool output). In this document control "
         "characters are removed, bidi and zero-width characters are shown as <U+XXXX> and runs "
         "of three or more backticks as ˋ; the JSON bundle carries every excerpt exactly. The "
         "producer and the runtime flag are set by ReTrace when the record is made, never by "
         "the writer.\n\n"]
    if not recs:
        L.append("_(no evidence recorded)_\n\n")
    for rec in recs:
        rid = rp._id_text(rec.get("id"), 40)
        L.append(_h(3, rid or "(record without an id)"))
        L.append("\n")
        L.append(_kv("Evidence id", rp._code(rid) or "none"))
        L.append(_kv("Source", rp._code(rec.get("source")) or "not recorded"))
        L.append(_kv("Tool", rp._code(rec.get("tool_name")) or "not recorded"))
        L.append(_kv("Producer", _producer(rec)))
        flag = rec.get(_ev.RUNTIME_FLAG) is True
        other = _ev.is_runtime_record(rec) and _other_program(rec, ctx)
        L.append(_kv("Runtime observation",
                     ("yes (host-computed flag), of another program: the SHA-256 the tool "
                      "verified is not the target's, so it is not runtime proof of the target"
                      if other
                      else "yes (host-computed flag)" if _ev.is_runtime_record(rec)
                      else "no (the flag is set on a record that is not tool output)" if flag
                      else "no")))
        ident = _ev.identity_of(rec)
        if ident is not None:
            L.append(_kv("Image SHA-256 (verified by the tool)", rp._code(ident["sha256"])))
        L.append(_kv("Kind", _kind(rec)))
        L.append(_kv("Location", rp._code(_location_text(rec.get("location"))) or "none"))
        L.append(_kv("Summary", rp._neutral(rp.neutralise_labels(
            rp._one_line(rec.get("summary")), rp.QUOTED_WORDS)) or "none"))
        if rec.get("hash"):
            L.append(_kv("Hash of the full output", rp._code(rec["hash"])))
        refs = cited.get(str(rec.get("id")), [])
        L.append(_kv("Cited by", ", ".join(
            f"{rp._code(fid)}{' (' + rv['sections'][fid] + ')' if fid in rv['sections'] else ''}"
            for fid in refs) or "no finding"))
        excerpt = _clean(rec.get("raw_excerpt")).rstrip("\n")
        state = (f"truncated (the first {_ev.EXCERPT_CAP} characters of the tool output)"
                 if rec.get("truncated") is True else "complete")
        L.append(_kv("Excerpt", f"{len(excerpt.splitlines())} lines, {len(excerpt)} "
                                f"characters; {state}" if excerpt else "none recorded"))
        L.append("\n")
        if excerpt:
            L.append(_fenced(excerpt))
            L.append("\n")
    return L


# ------------------------------------------------------------------ Markdown export
def build_markdown(session) -> str:
    """Serialize the investigation to a single Markdown string (the analyst's hand-off)."""
    from datetime import datetime, timezone

    from . import evidence as _ev

    name = getattr(session, "name", None) or getattr(session, "id", "investigation")
    rv = rp.report_view(session)
    key = rp.project_fp_key(session)
    parts: list[str] = []
    parts.append(_h(1, f"ReTrace — Investigation export: {rp._neutral(name)}"))
    parts.append(_kv("Generated", datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
                     + (f"; {rp.RUNNING_NOTE}" if rp.generated_while_running(session) else "")))
    parts.append(_kv("Project ID", rp._code(getattr(session, "id", "")) or "—"))
    parts.append(
        "\n> The analyst's hand-off of this investigation (offline, deterministic). "
        "Secret-looking values are masked in finding text, graph labels and the log; the "
        "strings section (4) is printed as extracted. A mask carries a keyed fingerprint of "
        "the value (the project's key), so it matches the same value in evidence and in "
        "ReTrace's own findings. "
        "Findings are bucketed as in the client report: confirmed vulnerabilities, unconfirmed "
        "leads, refuted hypotheses and observations are kept apart, each with its status, "
        "engine review and evidence. The same findings and evidence are available as JSON "
        f"(`?format=json`, schema `{SCHEMA}`), which carries the exact bytes of every excerpt "
        "and the exact text of every finding (secret-looking values masked).\n"
        "> Text written by the AI model is shown as the client report shows it: on one line, "
        "through the unsupported-claim filter, and marked "
        f"\"{FILTERED}\" where the filter removed a sentence, or "
        f"\"{FILTERED_AT_ADMISSION}\" where it removed one when the text was recorded. ReTrace's "
        f"own label phrases inside it are quoted and marked {rp.MODEL_WORDS}. The JSON bundle "
        "carries it exactly as stored, labelled unverified.\n"
        f"> Caps: evidence excerpts hold at most {_ev.EXCERPT_CAP} characters of each tool "
        f"output; string groups list {STRINGS_PER_GROUP} items each; the Evidence Graph lists "
        f"{GRAPH_ROWS} nodes and {GRAPH_ROWS} relationships; the investigation log lists every "
        "tool call, approval decision (with the operator's note), meta-tool step, operator and "
        "control event (an operator message by its length and verdict only, never its text), "
        "delegation and finding event "
        f"on record, with {LOG_DETAIL_CHARS} characters of each call's arguments. Text written "
        "by the AI model is labelled as the model's.\n\n")

    # ---- Target -----------------------------------------------------------
    parts.append(_h(2, "1. Target"))
    prof = getattr(session, "target_profile", None) or {}
    if getattr(session, "target_path", None):
        parts.append(_kv("Path", rp._code(session.target_path)))
    if prof:
        for k in ("file", "format", "arch", "size", "md5", "sha256", "import_count"):
            if prof.get(k) is not None:
                parts.append(_kv(k, rp._code(prof[k])))
        if prof.get("mitigations"):
            parts.append(_kv("Mitigations", rp._neutral(json.dumps(prof["mitigations"],
                                                                   default=str))))
    if not prof and not getattr(session, "target_path", None):
        parts.append("_(no target binary set)_\n")
    parts.append("\n")
    # What the team's roles, the single-agent runs and their servers covered, and the gated
    # calls that did not run (R2-19b): the client report's Appendix C.
    cov = rp.analysis_coverage(session)
    coverage = rp._coverage_lines(cov, handoff=True)
    if coverage:
        parts.append(_h(3, "Analysis coverage (team roles and their servers)" if cov["team_mode"]
                        else "Analysis coverage (analysis runs, tools and approvals)"))
        parts.append("\n" + "\n".join(coverage) + "\n")

    # ---- Findings and evidence ---------------------------------------------
    parts += _findings_md(session, rv)
    parts += _evidence_md(session, rv)

    # ---- Strings (effective categories) -----------------------------------
    parts.append(_h(2, "4. High-signal strings (effective categories)"))
    overrides = dict(getattr(session, "string_overrides", {}) or {})
    if overrides:
        parts.append(_kv("Reclassifications applied", len(overrides)))
    ov = string_signal.grouped_overview(session)
    groups = ov.get("groups", {})
    if groups:
        cap = STRINGS_PER_GROUP
        for cat, items in groups.items():
            parts.append(f"**{rp._neutral(cat)}** ({len(items)})\n")
            more = "" if len(items) <= cap else f"\n… (+{len(items) - cap})"
            parts.append(_fenced("\n".join(str(i) for i in items[:cap]) + more))
    else:
        parts.append("_(no strings)_\n")
    parts.append("\n")

    # ---- Imports ----------------------------------------------------------
    imports = getattr(session, "static_imports", []) or []
    parts.append(_h(2, "5. Imports"))
    if imports:
        parts.append(_fenced("\n".join(str(i) for i in imports)))
    else:
        parts.append("_(no imports)_\n")
    parts.append("\n")

    # ---- Attack surface ---------------------------------------------------
    # Dangerous sinks and untrusted input sources: where to aim the analysis. Presence is not a
    # defect — only a demonstrated source→sink path is.
    surface = getattr(session, "attack_surface", {}) or {}
    sinks_map = surface.get("sinks") or {}
    sources_map = surface.get("sources") or {}
    parts.append(_h(2, "6. Attack surface (sinks and input sources)"))
    if sinks_map:
        parts.append("**Dangerous sinks**\n")
        for klass, apis in sinks_map.items():
            parts.append(f"- {rp._code(klass)}: " + ", ".join(rp._code(a) for a in sorted(apis))
                         + "\n")
        parts.append("\n")
    if sources_map:
        parts.append("**Untrusted input sources**\n")
        for sym, origin in sorted(sources_map.items()):
            parts.append(f"- {rp._code(sym)} — {rp._neutral(origin)}\n")
        parts.append("\n")
    if not sinks_map and not sources_map:
        parts.append("_(attack surface not mapped — run static analysis on a target)_\n")
    parts.append("\n")

    # ---- Artifacts: overview + heuristics ---------------------------------
    artifacts = getattr(session, "artifacts", []) or []
    parts.append(_h(2, "7. Uploaded artifacts and offline analysis"))
    parts.append("\nOffline heuristic detections on uploaded artifacts are leads for the "
                 "analysis, not findings: none of them is a vulnerability unless it is recorded "
                 "as a finding (section 2).\n\n")
    if not artifacts:
        parts.append("_(no artifact uploaded)_\n\n")
    for a in artifacts:
        parts.append(_h(3, f"{rp._neutral(a.get('name', '?'))}  ·  {rp._neutral(a.get('type', '?'))}"))
        parts.append(_kv("ID", rp._code(a.get("id")) or "—"))
        parts.append(_kv("Size", rp._neutral(a.get("size", "—"))))
        if a.get("sha256"):
            parts.append(_kv("SHA-256", rp._code(a["sha256"])))
        aov = a.get("overview") or {}
        if aov.get("headline"):
            parts.append(_kv("Overview", rp._neutral(aov["headline"])))
        for key, label in (("top_processes", "Top processes"), ("top_operations", "Top operations"),
                           ("top_talkers", "Top talkers"), ("top_ports", "Top ports"),
                           ("top_network", "Network"), ("sink_classes", "Sink classes"),
                           ("input_sources", "Input sources"),
                           ("notable_findings", "Notable findings")):
            if aov.get(key):
                vals = aov[key]
                rows = [[x[0], x[1]] if isinstance(x, (list, tuple)) else [x, ""] for x in vals[:10]]
                parts.append(f"\n_{label}_\n\n")
                parts.append(_table(["value", "n"], rows))
        he = a.get("heuristics") or {}
        if he.get("headline"):
            parts.append(f"\n**Offline heuristic analysis:** {rp._neutral(he['headline'])}\n\n")
        if he.get("findings"):
            parts.append(_heuristic_block(he["findings"]))
        elif he.get("error"):
            parts.append(_kv("Heuristic error", rp._neutral(he["error"])))
        parts.append("\n")

    # ---- Graph ------------------------------------------------------------
    parts.append(_h(2, "8. Evidence Graph"))
    try:
        from . import evidence_graph as eg
        g = eg.for_session(session)
        g.sync_from_session(session)
        gj = g.to_json()
        nodes = gj.get("nodes", [])
        edges = gj.get("edges", [])
        parts.append(_kv("Nodes", len(nodes)))
        parts.append(_kv("Relationships", len(edges)))
        if nodes:
            parts.append("\n_Nodes_ (the severity column is the stored claim of each node, not "
                         "a rating: section 2 has each finding's status)\n\n")
            # Node ids and labels carry finding titles: secrets masked as in section 2.
            rows = [[_masked(n.get("id", ""), key), n.get("type", ""),
                     _masked(n.get("label", ""), key), n.get("severity", "") or ""]
                    for n in nodes[:GRAPH_ROWS]]
            parts.append(_table(["id", "type", "label", "stored severity"], rows))
        if edges:
            parts.append("\n_Relationships_ (a function node is named by its entry address; "
                         "where the call happens is the \"at\" column: the call sites located "
                         "in it, or the call site the AI model named for a dataflow chain)\n\n")
            rows = [[_masked(e.get("source", e.get("src", "")), key),
                     e.get("type", e.get("edge_type", "")),
                     _masked(e.get("target", e.get("dst", "")), key),
                     _edge_at(e)]
                    for e in edges[:GRAPH_ROWS]]
            parts.append(_table(["from", "relationship", "to", "at"], rows))
    except Exception as exc:  # noqa: BLE001
        parts.append(f"_(graph unavailable: {rp._neutral(exc)})_\n")
    parts.append("\n")

    # ---- Investigation log ------------------------------------------------
    parts.append(_h(2, "9. Investigation log (actions performed)"))
    events = timeline(session, key)
    if events:
        parts.append(
            "_Every tool call ReTrace logged, with the operator's approval decision and note "
            "where the call needed one, every meta-tool step of the AI model (search_tools, "
            "read_evidence, review_leads and the like: its role, step and ReTrace's one-line "
            "summary, never its content; a delegate that ran and an add_finding that wrote a "
            "record are their delegation and finding rows), every operator and control event (listed again below), every "
            "delegation to a team role and every change to a finding's record, oldest first. Times are UTC, to the minute. A role's brief was "
            "written by the lead AI model._\n\n")
        rows = [[ev["when"] or "—", _log_kind(ev), _log_detail(ev)] for ev in events]
        parts.append(_table(["when", "type", "detail"], rows))
    else:
        parts.append("_(empty log)_\n")
    parts.append("\n")
    parts += _control_md(operator_control(session, key, events))

    # ---- Runtime plans (ADR 0008) -------------------------------------------
    parts += _plans_md(session, key)

    # ---- Token usage ------------------------------------------------------
    usage = [u for u in getattr(session, "llm_usage", None) or [] if isinstance(u, dict)]
    roles = rp._roles_used(session)
    skills = rp.skills_loaded(session)
    binding = rp.model_binding(session)
    shown = binding["bound"] or binding["profile_source"] == "project" \
        or binding["fallbacks_fired"]
    if usage or roles or skills or shown:
        parts.append(_h(2, "10. LLM usage"))
        if usage:
            parts += _usage_md(usage)
        parts += _roles_md(roles)
        parts += _skills_md(skills)
        parts += _binding_md(binding)
        parts.append("\n")

    # ---- Checklists the model asked for and ReTrace does not have -----------
    parts += _misses_md(getattr(session, "checklist_misses", None), key)

    parts.append("---\n_End of export. Document generated offline by ReTrace._\n")
    return "".join(parts)


def plans_json(session, key: Any = None) -> list[dict[str, Any]]:
    """Every runtime plan's latest record (`report_pt.runtime_plans`), the model's hypothesis
    masked and labelled unverified."""
    out = []
    for p in rp.runtime_plans(session):
        row = {k: p.get(k) for k in ("plan_id", "finding_id", "plan_sha256", "state",
                                    "end_reason", "decision", "runs_used", "max_runs",
                                    "image_verified", "image_name", "target_sha256",
                                    "breakpoints", "reads", "tools", "created_at",
                                    "expires_at", "ended_at", "calls")}
        row["image_note"] = None if p.get("image_verified") else runtime_plan.NAME_ONLY_NOTE
        row["hypothesis"] = _unverified("llm", text=_masked(str(p.get("hypothesis") or ""), key))
        out.append(row)
    return out


def _plans_md(session, key: Any = None) -> list[str]:
    """The export's "Runtime plans": each plan as the client report's Appendix E states it,
    with the calls made under it. [] when no plan was proposed."""
    plans = rp.runtime_plans(session)
    if not plans:
        return []
    parts = [_h(2, "Runtime plans"), "\n" + rp.PLANS_INTRO + "\n\n"]
    rows = []
    for p in plans:
        verified = bool(p.get("image_verified"))
        rows.append([rp._id_text(p.get("plan_id"), 12) or "?",
                     rp._id_text(p.get("finding_id"), 40) or "?",
                     rp._code(rp._id_text(p.get("plan_sha256"), 64)),
                     rp.plan_decision_text(p),
                     f"{rp._count(p.get('runs_used'))} of {rp._count(p.get('max_runs'))}",
                     (rp.PLAN_END_WORDS.get(str(p.get("end_reason") or ""), "not recorded")
                      if p.get("state") != "denied" else "denied"),
                     f"image_verified: {'true' if verified else 'false'}"
                     + ("" if verified else f" ({runtime_plan.NAME_ONLY_NOTE})"),
                     "; ".join(f"{c.get('at') or '?'} {rp._ident(c.get('tool'), 60)}"
                               + (f" {rp._id_text(c.get('evidence_id'), 40)}"
                                  if c.get("evidence_id") else "")
                               for c in p.get("calls") or [] if isinstance(c, dict)) or "none"])
    parts.append(_table(["plan", "lead", "bounds hash", "decision", "runs used", "ended",
                         "target binding", "calls under it"], rows))
    parts.append("\n")
    for p in plans:
        hyp = rp.plan_hypothesis(p, key)
        if hyp:
            parts.append(f"- {rp._id_text(p.get('plan_id'), 12)}: hypothesis (AI model, "
                         f"unverified): {hyp}\n")
    parts.append("\n")
    return parts


def _heuristic_block(findings: list[dict[str, Any]]) -> str:
    """Offline heuristic detections on an artifact: leads, labelled as such, never findings."""
    if not findings:
        return "_(no detections)_\n\n"
    out = ""
    for f in findings:
        cwe = ", ".join(str(c) for c in _list(f.get("cwe"))) or "—"
        out += _h(4, f"Heuristic lead: {rp._neutral(f.get('title', '?'))}")
        out += _kv("Severity hint (heuristic, not a rating)",
                   rp._band(f.get("severity")))
        out += _kv("Confidence", rp._neutral(f.get("confidence", "—")))
        out += _kv("CWE", rp._neutral(cwe))
        out += _kv("Occurrences", rp._neutral(f.get("count", len(_list(f.get("evidence"))))))
        if f.get("summary"):
            out += _kv("Summary", rp._neutral(f["summary"]))
        ev = _list(f.get("evidence"))
        if ev:
            out += "\nEvidence:\n"
            out += _fenced("\n".join(str(e) for e in ev))
        out += "\n"
    return out


def _edge_at(edge: dict[str, Any]) -> str:
    """Where a relationship happens, from its attributes: the call sites the xref job located
    (`callsites`), else the call site the AI model named (`claimed_callsites` on a call edge,
    `callsite` on a dataflow chain), labelled as the model's. "" when it records none."""
    from . import evidence_graph as eg
    return eg.edge_location(edge.get("attrs") if isinstance(edge, dict) else None)


# ------------------------------------------------------------------ investigation log
#: Why a logged call did not run although nobody denied it (`Session.log_tool`'s `refused`).
_REFUSED_WORDS = {
    "static_mode": "not run: the project is in static mode",
    "denial_limit": "not run: not asked again after repeated denials",
    "approval_timeout": "not run: the approval request got no answer in time",
    "changed_after_approval": "not run: what was approved changed before it ran",
    "card_redaction": "not run: its approval card could not be redacted",
    "undeclared_argument": "not run: it named an argument the tool does not declare",
    "target_state": ("not run: ReTrace could not confirm the project target loaded and alive "
                     "in the debugger"),
    "plan_name_mismatch": ("not run: under a runtime plan bound by file name, the debugger held "
                           "a file of another name (the plan ended)"),
}
#: Why the target-state gate refused a debugger call (`report_pt._debuggee_reason`), in words.
_TARGET_STATE_WORDS = {
    "no_debuggee": "x64dbg had no debuggee loaded",
    "terminated": "the debuggee had terminated",
    "unknown": "the debugger did not confirm a live debuggee",
    "missing_file": "the debuggee was not the project target (its file did not exist on disk)",
    "other_file": "the debuggee was not the project target (a different file)",
}
#: A finding record's history actions (`engine.intake`, `origin_history`), in words.
_FINDING_ACTION_WORDS = {
    "created": "recorded", "updated": "updated by its owner", "enriched":
    "text added beside it by a writer that does not own it", "disputed":
    "status or severity change proposed (a dispute, not applied)", "held": "kept as decided",
    "dispute_closed": "pending dispute closed",
}


#: The operator and control events of the investigation log (batch 31, A3: `kind: "control"`
#: rows), in words.
CONTROL_EVENTS = {"pause": "pause", "resume": "resume", "operator_message": "operator message",
                  "stop": "Stop", "wrap_up": "Stop and summarise", "escalation": "escalation"}
#: What a paused role waits for (`agent._PAUSE_KIND_WORDS`).
_PAUSE_KIND_WORDS = {"operator_action": "an operator action",
                     "process_ended": "a reload of the target"}
#: Who wrote a Stop and summarise summary (`agent._wrap_up_end`'s `source`).
_SUMMARY_SOURCE_WORDS = {"model": "written by the lead AI model, not verified by the engine",
                         "retrace": "ReTrace's digest of the project record (no model call)"}
#: How an operator message is reported: never its text, only its length and this verdict.
_MESSAGE_VERDICT_WORDS = {"resumed": "resumed the paused role",
                          "instruction": "taken as an instruction (did not resume a role)"}


def _count(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 \
        else None


def _meta_row(e: dict[str, Any], key: Any) -> dict[str, Any]:
    """A meta-tool row (A3: `{"kind": "meta", "tool", "role", "step", "summary"}`): the tool,
    the role and step, and ReTrace's one-line summary (never content), masked and cut."""
    return {"kind": "meta", "tool": rp._ident(e.get("tool"), 60) or "?",
            "role": rp.role_name(e.get("role")) or None,
            "step": _count(e.get("step")),
            "summary": _capped(_masked(rp._one_line(e.get("summary")), key))}


def _control_row(e: dict[str, Any], key: Any) -> dict[str, Any]:
    """An operator or control row as the host writes it (`Session.log_control`: `event`, a string
    `detail`, `role` when one is concerned, and the structured fields of `CONTROL_FIELDS`).

    - operator_message: `length` and `resumes` only. Its `detail` is not read either: the
      operator's text is never exported.
    - pause: `pause_kind`; its `detail` is the paused role's request, the AI model's text
      (redacted and capped by the host), masked again, cut and labelled unverified.
    - resume, escalation: `pause_kind`; `detail` is ReTrace's own line.
    - wrap_up: `source` (model or retrace); `detail` is ReTrace's own line.
    - stop: `detail`, ReTrace's own line."""
    event = str(e.get("event") or "")
    row: dict[str, Any] = {"kind": "control",
                           "event": event if event in CONTROL_EVENTS
                           else rp._ident(event, 30) or "unknown",
                           "role": rp.role_name(e.get("role")) or None}
    if event == "operator_message":
        resumes = e.get("resumes")
        row["length"] = _count(e.get("length"))
        row["verdict"] = ("resumed" if resumes is True else "instruction" if resumes is False
                          else None)
        return row
    detail = _capped(_masked(rp._one_line(e.get("detail")), key))
    if event in ("pause", "resume", "escalation"):
        row["pause_kind"] = rp._ident(e.get("pause_kind"), 30) or None
    if event == "pause":
        row["as_stored_unverified"] = _unverified("llm", request=detail or None)
        return row
    if event == "wrap_up":
        source = str(e.get("source") or "")
        row["source"] = source if source in _SUMMARY_SOURCE_WORDS else None
    row["detail"] = detail
    return row


def _num(value: Any) -> float | None:
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) \
        else None


def _capped(text: str, cap: int = TIMELINE_ARGS_CHARS) -> str:
    """`text` cut to `cap` characters, with a marker saying how many were left out."""
    if len(text) <= cap:
        return text
    return f"{text[:cap]}…[{len(text) - cap} characters omitted]"


def timeline(session, key: Any = None) -> list[dict[str, Any]]:
    """The investigation as events, oldest first (events without a time last, in their order):
    every logged tool call (`Session.investigation_log`, uncut) with its approval decision and
    the operator's note, every delegation to a team role (`Session.role_reports`), and every
    entry of a finding's history (`origin_history`). Arguments and briefs are masked like the
    rest of the hand-off (`_masked`, the project's key), then cut (`TIMELINE_ARGS_CHARS`), and
    labelled as stored and unverified (`as_stored_unverified`: a call's arguments as its caller
    wrote them, a brief as the lead AI model wrote it); finding text is not repeated here, the
    finding is named by its id."""
    events: list[dict[str, Any]] = []
    # "run under plan P-..., approved by <who> at <when>" (ADR 0008), from each plan's record.
    decided = {p.get("plan_id"): rp.plan_decision_text(p) for p in rp.runtime_plans(session)}
    for i, e in enumerate(getattr(session, "investigation_log", None) or []):
        if not isinstance(e, dict):
            continue
        ts = _num(e.get("ts", e.get("time")))
        if e.get("kind") == "meta":
            if not _repeats_another_row(e):
                events.append({"ts": ts, "seq": (0, i), **_meta_row(e, key)})
            continue
        if e.get("kind") == "control":
            events.append({"ts": ts, "seq": (0, i), **_control_row(e, key)})
            continue
        if not e.get("tool"):
            text = e.get("summary", e.get("detail", e.get("text", "")))
            row = {"ts": ts, "seq": (0, i), "kind": str(e.get("kind") or e.get("type")
                                                        or "entry"),
                   "detail": _masked(str(text or ""), key)}
            if e.get("kind") == "runtime_plan":
                row["plan_id"] = str(e.get("plan_id") or "")[:12] or None
                if e.get("operator_note"):
                    row["operator_note"] = _masked(str(e["operator_note"]), key)
            events.append(row)
            continue
        approved = e.get("approved")
        refused = str(e.get("refused") or "")
        decision = ("approved" if approved is True else "denied" if approved is False
                    else "")
        writer = ("bridge" if e.get("produced_by") == "bridge"
                  else "analyst" if e.get("pasted") else None)
        args = _capped(_masked(json.dumps(e.get("args") or {}, default=str, sort_keys=True),
                               key))
        ev: dict[str, Any] = {
            "ts": ts, "seq": (0, i), "kind": "tool_call", "tool": str(e["tool"]),
            "as_stored_unverified": _unverified(writer, args=args),
            "role": str(e.get("role") or "") or None,
            "approval": decision or None,
            "refused": refused or None,
            "is_error": bool(e.get("is_error")),
        }
        if refused == "target_state":
            ev["target_state"] = rp._debuggee_reason(e) or "unknown"
        if e.get("operator_note"):
            ev["operator_note"] = _masked(str(e["operator_note"]), key)
        if decision == "approved" and e.get("is_error"):
            # What failed (batch 29): the output's first line, masked whole, then cut ("" when
            # the tool wrote nothing).
            first = first_line(e.get("result_preview"))
            ev["error_line"] = error_line(_masked(first, key)) if first else ""
        if e.get("plan_id"):
            ev["plan_id"] = str(e["plan_id"])[:12]
            ev["plan_decision"] = decided.get(e["plan_id"]) or "not recorded"
        if e.get("produced_by"):
            ev["produced_by"] = str(e["produced_by"])
        if e.get("duration_ms") is not None:
            ev["duration_ms"] = e.get("duration_ms")
        events.append(ev)
    for i, r in enumerate(getattr(session, "role_reports", None) or []):
        if not isinstance(r, dict):
            continue
        events.append({
            "ts": _num(r.get("ts")), "seq": (1, i), "kind": "delegation",
            "role": str(r.get("role") or "") or None,
            "as_stored_unverified": _unverified(
                "llm", brief=_capped(_masked(str(r.get("task") or ""), key))),
            "outcome": _delegation_outcome(r),
            "tool_calls": r.get("tool_calls"), "findings_added": r.get("findings_added"),
            "steps": r.get("steps"),
            # A resumed run (`resume`: it continued a paused delegation and has its own row), and
            # on the delegation that paused, what its resumed runs did (A3: `resumes`, and
            # `after_resume`, counted apart from this row's own `tool_calls` and
            # `findings_added`, which stop at the pause).
            "resumed": r.get("resume") is True,
            "resumes": _count(r.get("resumes")),
            "after_resume": _after_resume(r),
            # Who answered and what it cost (batch 23); absent from reports written before.
            **_delegation_usage(r),
        })
    for j, f in enumerate(getattr(session, "findings", None) or []):
        if not isinstance(f, dict):
            continue
        for k, h in enumerate(f.get("origin_history") or []):
            if not isinstance(h, dict):
                continue
            events.append({
                "ts": _num(h.get("ts")), "seq": (2, j, k), "kind": "finding",
                "finding_id": str(f.get("id") or "") or None,
                "action": str(h.get("action") or ""), "origin": str(h.get("origin") or ""),
                "by": str(h.get("tool") or "") or None,
            })
    events.sort(key=lambda ev: (ev["ts"] is None, ev["ts"] or 0.0, ev["seq"]))
    for ev in events:
        ev.pop("seq", None)
        ev["when"] = rp._when(ev["ts"]) if ev["ts"] is not None else ""
    return events


def final_summaries(session, key: Any = None) -> list[dict[str, Any]]:
    """The Stop and summarise summaries kept in the transcript (`agent._wrap_up_end`: an
    assistant message with `final_summary`), oldest first: who wrote each (`source`: the lead AI
    model, or ReTrace's digest when no model answered) and its text, masked, labelled as stored
    and unverified."""
    out = []
    for m in getattr(session, "messages", None) or []:
        if not (isinstance(m, dict) and m.get("final_summary") and m.get("role") == "assistant"):
            continue
        source = str(m.get("source") or "")
        text = m.get("text") if isinstance(m.get("text"), str) else ""
        out.append({"source": source if source in _SUMMARY_SOURCE_WORDS else None,
                    "as_stored_unverified": _unverified(
                        "llm" if source == "model" else "retrace" if source == "retrace"
                        else None, text=_masked(text, key))})
    return out


def operator_control(session, key: Any = None,
                     events: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """The operator and control record (batch 31, A3): the control rows of the timeline (pauses,
    resumes, operator messages by length and verdict, Stop, Stop and summarise, escalations)
    and the final summaries kept in the transcript. `events`: the timeline, when already read."""
    events = timeline(session, key) if events is None else events
    return {"events": [ev for ev in events if ev.get("kind") == "control"],
            "final_summaries": final_summaries(session, key)}


def _control_md(control: dict[str, Any]) -> list[str]:
    L = [_h(3, "Operator and control"),
         "\n_Every pause a role asked for (what it waited for and its request, written by the "
         "AI model), every resume, every message the operator typed (its time, its length and "
         "whether it resumed a paused role or was taken as an instruction: the text itself is "
         "never exported), every Stop, Stop and summarise and escalation, oldest first. Times "
         "are UTC, to the minute._\n\n"]
    rows = [[ev.get("when") or "—",
             CONTROL_EVENTS.get(ev.get("event") or "", f"control event {ev.get('event')}"),
             ev.get("role") or "—", control_detail(ev)] for ev in control["events"]]
    if rows:
        L.append(_table(["when", "event", "role", "detail"], rows))
    else:
        L.append("_(no pause, resume, operator message, Stop, Stop and summarise or escalation "
                 "on record)_\n\n")
    for n, sm in enumerate(control["final_summaries"], 1):
        words = _SUMMARY_SOURCE_WORDS.get(sm.get("source") or "", "source not recorded")
        L.append(f"**Final summary {n} (Stop and summarise), {words}:**\n\n")
        L.append(_fenced(sm["as_stored_unverified"]["text"] or "(empty)"))
        L.append("\n")
    return L


_USAGE_INTS = ("input_tokens", "output_tokens", "cache_creation_input_tokens",
               "cache_read_input_tokens", "local_calls", "unpriced_calls")


def _delegation_usage(r: dict[str, Any]) -> dict[str, Any]:
    """A delegation report's model use, as `team._role_usage` stored it: the provider and model
    of its calls, tokens, the estimated cost (null: none priced) and the calls not priced."""
    from . import llm_cost
    if not isinstance(r.get("models"), list):
        return {}
    t = llm_cost.totals([])
    t.update({k: r[k] for k in _USAGE_INTS
              if isinstance(r.get(k), int) and not isinstance(r.get(k), bool) and r[k] >= 0})
    t["estimated_cost_usd"] = llm_cost._cost(r.get("estimated_cost_usd"))
    t["models"] = [{"provider": llm_cost._name(m.get("provider")),
                    "model": llm_cost._name(m.get("model")),
                    "calls": m["calls"] if isinstance(m.get("calls"), int)
                    and not isinstance(m.get("calls"), bool) and m["calls"] >= 0 else 0}
                   for m in r.get("models") or [] if isinstance(m, dict)]
    out = {k: t[k] for k in ("models", *_USAGE_INTS, "estimated_cost_usd")}
    out["model_text"] = llm_cost.models_text(t["models"])
    out["cost_text"] = llm_cost.cost_text(t)
    return out


def _after_resume(r: dict[str, Any]) -> dict[str, Any] | None:
    """A paused delegation's `after_resume` ({"tool_calls", "findings_added", "paused"}, written
    by `team._count_after_resume`), or None when no resumed run is counted on it."""
    after = r.get("after_resume")
    if not isinstance(after, dict):
        return None
    return {"tool_calls": _count(after.get("tool_calls")) or 0,
            "findings_added": _count(after.get("findings_added")) or 0,
            "paused": after.get("paused") is True}


def _delegation_outcome(r: dict[str, Any]) -> str:
    """How a delegation ended. A paused one that was resumed says so, and how its last resumed
    run ended (`after_resume.paused`); its own `paused` flag stays set by the host."""
    if r.get("closed"):
        return "paused, then closed by the operator"
    after = _after_resume(r)
    if r.get("paused") and after is not None:
        return ("paused, resumed, and paused again, waiting for the operator" if after["paused"]
                else "paused, then resumed and finished")
    if r.get("paused"):
        return "paused, waiting for the operator"
    return "finished"


#: A meta row the export does not list, because another row already says the same thing: a
#: `delegate` that ran is the delegation's own row (`team.delegation_summary` ends in ": not run"
#: when it did not run), and an `add_finding` that wrote a record is that finding's history row
#: (`agent._handle_finding`'s summary starts with "not recorded" when nothing was written).
def _repeats_another_row(e: dict[str, Any]) -> bool:
    summary = str(e.get("summary") or "")
    if e.get("tool") == "delegate":
        return not summary.endswith(": not run")
    if e.get("tool") == "add_finding":
        return not summary.startswith("not recorded")
    return False


def _log_kind(ev: dict[str, Any]) -> str:
    kind = ev.get("kind")
    if kind == "tool_call":
        role = f" ({ev['role']} role)" if ev.get("role") else ""
        if ev.get("plan_id"):
            return (f"tool call{role}, run under runtime plan {ev['plan_id']}, "
                    f"{ev.get('plan_decision') or 'not recorded'}")
        if ev.get("approval") == "approved":
            failed = ""
            if "error_line" in ev:
                failed = (f', failed: "{ev["error_line"]}" (first line of the tool\'s output)'
                          if ev["error_line"] else ", failed: (no output)")
            return f"tool call{role}, approved by the operator{failed}"
        if ev.get("approval") == "denied":
            return f"approval{role}: denied by the operator, not run"
        if ev.get("target_state"):
            return (f"tool call{role}, not run: "
                    + _TARGET_STATE_WORDS.get(ev["target_state"], _TARGET_STATE_WORDS["unknown"]))
        if ev.get("refused"):
            return f"tool call{role}, " + _REFUSED_WORDS.get(
                ev["refused"], "not run: " + str(ev["refused"]))
        if ev.get("produced_by") == "bridge":
            return f"tool call{role}, posted by an external agent"
        return f"tool call{role}"
    if kind == "delegation":
        return f"delegation to the {ev.get('role') or '?'} role"
    if kind == "finding":
        return "finding " + _FINDING_ACTION_WORDS.get(ev.get("action") or "",
                                                       str(ev.get("action") or "changed"))
    if kind == "runtime_plan":
        return "runtime plan"
    if kind == "meta":
        bits = [f"{ev['role']} role" if ev.get("role") else "",
                f"step {ev['step']}" if ev.get("step") is not None else ""]
        bits = [b for b in bits if b]
        return "meta tool" + (f" ({', '.join(bits)})" if bits else "")
    if kind == "control":
        name = CONTROL_EVENTS.get(ev.get("event") or "", f"control event {ev.get('event')}")
        return (f"operator and control: {name}"
                + (f" ({ev['role']} role)" if ev.get("role") else ""))
    return str(kind or "")


def control_detail(ev: dict[str, Any]) -> str:
    """A control row's detail in words. An operator message: its length and verdict, never its
    text. A request is the AI model's, labelled, made one line and inert."""
    event = ev.get("event")
    if event == "operator_message":
        length = (f"{ev['length']} character{'' if ev['length'] == 1 else 's'}"
                  if ev.get("length") is not None else "length not recorded")
        verdict = _MESSAGE_VERDICT_WORDS.get(ev.get("verdict") or "", "verdict not recorded")
        return f"{length}; {verdict}; the text is not exported"
    words = (_PAUSE_KIND_WORDS.get(ev["pause_kind"], f"kind {ev['pause_kind']}")
             if ev.get("pause_kind") else "")
    kind = (f"waiting for {words}" if event == "pause" else f"a pause for {words}") \
        if words else ""
    if event == "pause":
        # Only a pause carries the AI model's words: the role's request to the operator.
        request = (ev.get("as_stored_unverified") or {}).get("request") or ""
        bits = [kind] if kind else []
        if request:
            text = rp._neutral(rp.neutralise_labels(
                rp._one_line(request)[:LOG_DETAIL_CHARS], rp.MODEL_WORDS))
            bits.append(f"request (written by the AI model, not verified): {text}")
        return "; ".join(bits) or "no request recorded"
    detail = rp._neutral(str(ev.get("detail") or "")[:LOG_DETAIL_CHARS])
    if event == "wrap_up":
        # The host's line opens with the same source ("summary source: model; operator note:
        # N characters"): it is said once, from `source`.
        if detail.startswith("summary source:"):
            detail = detail.partition("; ")[2]
        source = _SUMMARY_SOURCE_WORDS.get(ev.get("source") or "", "not recorded")
        return f"summary source: {source}" + (f"; {detail}" if detail else "")
    if kind:
        detail = f"{kind}; {detail}" if detail else kind
    return detail or "no detail recorded"


def _log_detail(ev: dict[str, Any]) -> str:
    kind = ev.get("kind")
    if kind == "tool_call":
        # Masked BEFORE the cut, so no partial secret is left at the end of a row.
        text = f"{ev['tool']} {ev['as_stored_unverified']['args']}"[:LOG_DETAIL_CHARS]
        if ev.get("operator_note"):
            text += f"; operator's note: {ev['operator_note']}"
        return text
    if kind == "delegation":
        bits = [ev["outcome"]]
        for k, words in (("steps", "model step"), ("tool_calls", "tool call"),
                         ("findings_added", "new finding")):
            if isinstance(ev.get(k), int):
                bits.append(f"{ev[k]} {words}{'' if ev[k] == 1 else 's'}")
        if ev.get("model_text"):
            bits.append(f"{ev['model_text']}, {ev['input_tokens']} input / "
                        f"{ev['output_tokens']} output tokens, cost {ev['cost_text']}")
        after = ev.get("after_resume")
        if after:
            n, m = after["tool_calls"], after["findings_added"]
            bits.append(f"+{n} tool call{'' if n == 1 else 's'}, {m} finding"
                        f"{'' if m == 1 else 's'} after resume"
                        + (f" ({ev['resumes']} resumed run{'' if ev['resumes'] == 1 else 's'})"
                           if ev.get("resumes") else ""))
        if ev.get("resumed"):
            bits.append("a resumed run of a paused delegation (its calls and findings are also "
                        "counted on that delegation's row, after resume)")
        brief = ev["as_stored_unverified"].get("brief") or ""
        return ("; ".join(bits) + (f"; brief (by the lead AI model): {brief[:LOG_DETAIL_CHARS]}"
                                   if brief else ""))
    if kind == "finding":
        return (f"{ev.get('finding_id') or '?'} by {ev.get('origin') or '?'}"
                + (f" ({ev['by']})" if ev.get("by") else ""))
    if kind == "meta":
        # ReTrace's one-line summary of the step (never its content), masked before the cut.
        return f"{ev['tool']}: {ev.get('summary') or 'no summary recorded'}"[:LOG_DETAIL_CHARS]
    if kind == "control":
        return control_detail(ev)
    text = str(ev.get("detail") or "")[:LOG_DETAIL_CHARS]
    if kind == "runtime_plan" and ev.get("operator_note"):
        text += f"; operator's note: {ev['operator_note']}"
    return text


# ------------------------------------------------------------------ model usage
def usage_totals(usage: list[dict[str, Any]]) -> dict[str, Any]:
    """`llm_cost.summarize` over the project's usage rows: model calls (one per agent step),
    tokens, estimated cost and how many calls carry no price, overall and by role."""
    from . import llm_cost
    return llm_cost.summarize([u for u in usage or [] if isinstance(u, dict)])


def _usage_md(usage: list[dict[str, Any]]) -> list[str]:
    from . import llm_cost
    t = usage_totals(usage)
    out = [_kv("Model calls recorded (one per agent step)", t["calls"]),
           _kv("Provider · model", llm_cost.models_text(t["models"])),
           _kv("Total input tokens", t["input_tokens"]),
           _kv("Total output tokens", t["output_tokens"])]
    if t["cache_creation_input_tokens"] or t["cache_read_input_tokens"]:
        out.append(_kv("Cache tokens (written / read)",
                       f"{t['cache_creation_input_tokens']} / {t['cache_read_input_tokens']}"))
    out.append(_kv("Estimated cost", llm_cost.cost_text(t)))
    if t["provisional_calls"]:
        out.append(_kv("Calls still provisional (cut short, tokens estimated)",
                       t["provisional_calls"]))
    roles = t.get("by_role") or {}
    if len(roles) > 1 or (roles and next(iter(roles)) not in ("other", "single")):
        out.append("\n_By role (the lead, each team role, or the purpose of a call made outside "
                   "the agent loop)_\n\n")
        out.append(_table(["role", "provider · model", "model calls", "input tokens",
                           "output tokens", "cache tokens (written / read)", "cost"],
                          [[rp._who_text(name), llm_cost.models_text(r["models"]), r["calls"],
                            r["input_tokens"], r["output_tokens"],
                            f"{r['cache_creation_input_tokens']} / "
                            f"{r['cache_read_input_tokens']}", llm_cost.cost_text(r)]
                           for name, r in sorted(roles.items(),
                                                 key=lambda kv: (kv[0] != "lead", kv[0]))]))
    return out


def _roles_md(roles: list[dict[str, Any]]) -> list[str]:
    """The team roles the delegations ran (`report_pt._roles_used`): origin and role-text hash."""
    if not roles:
        return []
    return ["\n_Team roles used (origin of each role's text and the SHA-256 of the role file as "
            "it ran; an analyst override replaces the built-in role of the same name)_\n\n",
            _table(["role", "origin", "role text SHA-256", "delegations"],
                   [[r["role"], rp.role_origin_text(r), r["sha256"] or "not recorded",
                     r["delegations"]]
                    for r in roles])]


def _skills_md(skills: list[dict[str, Any]]) -> list[str]:
    """The analyst skills the runs loaded (`report_pt.skills_loaded`, batch 26)."""
    if not skills:
        return []
    return ["\n_Analyst skills loaded (guidance from the analyst library a role loaded with "
            "vuln_checklist; version and SHA-256 of the text as it was loaded; a request the "
            "data policy kept from the model is counted apart, never as a load)_\n\n",
            _table(["skill", "scope", "version", "SHA-256", "loads"],
                   [[r["name"], r["scope"], r["version"], r["sha256"], rp.loads_text(r)]
                    for r in skills])]


def _binding_md(mb: dict[str, Any]) -> list[str]:
    """The model settings in force when the export was made (`report_pt.model_binding`): the
    operating profile and its source, each role's reference, fallback and what it resolves to,
    and every fallback that fired. Always the profile; the rest when bound or fired."""
    out = ["\n_Model settings in force when this export was made (a project's override, else the "
           "install's settings; which model each call went to is recorded per call above)_\n\n",
           _kv("Operating profile in force",
               f"{rp._ident(mb.get('profile'), 40)} (source: "
               f"{rp.SOURCE_TEXT.get(mb.get('profile_source'), 'install setting')})")]
    if mb.get("bound"):
        out.append(_kv("Model per role bound by",
                       f"{rp.SOURCE_TEXT.get(mb.get('role_models_source'))} (fallbacks: "
                       f"{rp.SOURCE_TEXT.get(mb.get('role_fallbacks_source'))})"))
        rows = []
        for r in mb.get("roles") or []:
            resolved = "" if r.get("role") == "*" else rp._resolved_text(r.get("resolves_to"))
            fb = r.get("resolves_to") or {}
            if r.get("fallback") and isinstance(fb, dict) and fb.get("fallback"):
                resolved += f"; fallback {rp._resolved_text(fb['fallback'])}"
            rows.append([rp._key_text(r.get("role")), rp._ref_text(r.get("reference"))
                         or "unreadable", rp._ref_text(r.get("fallback")) or "none",
                         resolved or "—"])
        out.append("\n")
        out.append(_table(["role", "reference", "fallback", "resolves to"], rows))
    else:
        out.append(_kv("Model per role", "none bound: every role, and the lead, inherits the "
                                         "install's model"))
    fired = mb.get("fallbacks_fired") or []
    if fired:
        out.append("\n_Fallbacks that fired (a call that failed on its model before any answer, "
                   "answered by the role's fallback of the same class; the answer is the "
                   "fallback model's)_\n\n")
        out.append(_table(["role", "model that failed", "why it failed", "model that answered",
                           "calls"],
                          [[rp._who_text(f.get("role")), f.get("failed"), f.get("reason"),
                            f.get("answered_by"), f.get("calls")] for f in fired]))
    elif any(r.get("fallback") for r in mb.get("roles") or []):
        out.append(_kv("Fallbacks that fired", "none"))
    return out


def misses_json(record: Any, key: Any = None) -> dict[str, Any]:
    """The checklists the model asked for and ReTrace does not have (`knowledge.load_misses`):
    keys, most asked first, with how often, secret-looking values masked with the project's key
    (`key`, as the timeline); requests of another shape counted, never quoted."""
    from . import knowledge
    rec = knowledge.load_misses(record)
    return {"keys": [{"key": _masked(k, key), "requests": n}
                     for k, n in sorted(rec["keys"].items(), key=lambda kv: (-kv[1], kv[0]))],
            "malformed_requests": rec["malformed"], "requests_beyond_cap": rec["dropped"]}


def _misses_md(record: Any, key: Any) -> list[str]:
    from . import knowledge
    data = misses_json(record, key)
    if not (data["keys"] or data["malformed_requests"] or data["requests_beyond_cap"]):
        return []
    out = [_h(2, "11. Checklists requested but not available"),
           "_The vulnerability classes and analyst skill names the AI model asked vuln_checklist "
           "for that have neither a checklist in ReTrace nor a skill in the library it may load: "
           "what to write next. Only a request in a key's shape is "
           f"recorded, at most {knowledge.MISSES_MAX} keys per project._\n\n"]
    if data["keys"]:
        out.append(_table(["requested key", "requests"],
                          [[rp._code(r["key"]), r["requests"]]
                           for r in data["keys"]]))
    if data["malformed_requests"]:
        out.append(_kv("Requests not in a key's shape (counted, not recorded)",
                       data["malformed_requests"]))
    if data["requests_beyond_cap"]:
        out.append(_kv(f"Requests for further keys beyond the {knowledge.MISSES_MAX} recorded",
                       data["requests_beyond_cap"]))
    return out + ["\n"]


# ------------------------------------------------------------------ JSON bundle
def _agrees(dr: dict[str, Any]) -> str:
    return {True: "yes", False: "no"}.get(dr.get("agrees"), "not recorded")


def _unverified(written_by: Any, **text: Any) -> dict[str, Any]:
    """Text exactly as its writer stored it, labelled so no reader takes it as verified."""
    return {"written_by": written_by or None, "claim_filter": _UNVERIFIED, **text}


#: The dispute keys admission writes itself (`engine.intake._model_dispute`), the disputing
#: role and the writer's text kept apart (batch 31, A2). Any other key is exported only under
#: `as_stored_unverified`.
_DISPUTE_KEYS = ("status", "severity", "from_status", "from_severity", "evidence_refs", "tool",
                 "ts", "applies_with", "by_role")


def _one_dispute_json(f: dict[str, Any], d: dict[str, Any]) -> dict[str, Any]:
    """One open dispute with its reason as the report shows it, and what its writer wrote
    (`text`) as the report shows it; the exact reason and text labelled unverified. Who
    disputes it (`disputed_by_role`) is given beside the reason, which is the AI model's."""
    from .engine import intake
    raw = d.get("reason")
    known = list(f.get("evidence_refs") or []) + list(d.get("evidence_refs") or [])
    shown = (rp._model_text(raw, known) if raw and raw != intake.NO_REASON else "")
    text = d.get("text") if isinstance(d.get("text"), dict) else {}
    other = {k: v for k, v in d.items() if k not in _DISPUTE_KEYS + ("reason", "text")}
    stored: dict[str, Any] = {"reason": raw}
    if text:
        stored["text"] = text
    if other:
        stored["other_fields"] = other
    return {**{k: d[k] for k in _DISPUTE_KEYS if k in d},
            "disputed_by_role": rp.role_name(d.get("by_role")) or None,
            "reason_in_report": shown or None,
            "reason_written_by": "llm",
            # No separate reason: the model's text with its changes is its note (`enrichment`).
            "reason_in_model_note": bool(not shown and rp._model_note(f)),
            "text_in_report": {str(k): rp._model_text(v, known, clip=rp.DISPUTE_TEXT_CLIP)
                               for k, v in text.items()} or None,
            "as_stored_unverified": _unverified("llm", **stored)}


def _dispute_json(f: dict[str, Any]) -> dict[str, Any] | None:
    """`model_dispute` as data (`_one_dispute_json`), or None."""
    d = f.get("model_dispute")
    return _one_dispute_json(f, d) if isinstance(d, dict) and d else None


def _other_disputes_json(f: dict[str, Any]) -> list[dict[str, Any]]:
    """`other_disputes` (further roles' disputes, at most `report_pt.OTHER_DISPUTES_MAX`)."""
    return [_one_dispute_json(f, d) for d in rp.open_disputes(f)[1:]] \
        if isinstance(f.get("model_dispute"), dict) and f.get("model_dispute") else []


def _enrichment_json(f: dict[str, Any]) -> dict[str, Any] | None:
    """`model_enrichment` (the model's prose on a finding it does not own): the model note as
    the report shows it, the fields admission's claim filter shortened before storing them
    (R1-33), and the exact stored fields labelled."""
    e = f.get("model_enrichment")
    e = e if isinstance(e, dict) else {}
    marks = _note_marks(f)
    if not e and not marks:
        return None
    return {"note_in_report": rp._model_note(f) or None,
            "claim_filter_removed_at_admission": marks,
            "as_stored_unverified": _unverified("llm", fields=e)}


def _texts_json(f: dict[str, Any]) -> dict[str, Any]:
    """The owner's text: as the client report shows it, and exactly as stored (labelled)."""
    in_report: dict[str, Any] = {}
    stored: dict[str, Any] = {}
    filtered: list[str] = []
    for key, _label in _TEXT_FIELDS + _LIMIT_FIELDS:
        value = f.get(key)
        if value in (None, "", []):
            continue
        stored[key] = value
        if key in dict(_LIMIT_FIELDS):
            shown = [_in_report(f, v) for v in _list(value)]
            in_report[key] = [v for v in shown if v]
            hit = any(_filtered(f, v) for v in _list(value))
        else:
            in_report[key] = rp._prose(f, key) if key in ("description", "impact", "evidence",
                                                          "recommendation") \
                else _in_report(f, value)
            hit = _filtered(f, value)
        if hit:
            filtered.append(key)
    return {"text_in_report": in_report, "claim_filter_removed_from": filtered,
            "claim_filter_removed_at_admission": _own_marks(f),
            "as_stored_unverified": _unverified(f.get("origin"), title=f.get("title"),
                                                text=stored)}


def _finding_json(f: dict[str, Any], bucket: str, rv: dict[str, Any]) -> dict[str, Any]:
    """One finding of the report view as data. Verdict fields are the view's; prose is given as
    the client report shows it (`*_in_report`), and exactly as stored under
    `as_stored_unverified`, with its writer and `claim_filter: "not applied"`."""
    from .engine import status as _st
    dr = f.get("deterministic_review") if isinstance(f.get("deterministic_review"), dict) else {}
    declared = f.get("declared_at_admission")
    return {
        "id": f.get("id"),
        "title": rp._title(f),
        "bucket": bucket,
        # A lead recorded with no evidence id and no CWE (A2): an observation, not a finding;
        # its claimed band is the writer's, counted in no total, risk or priority.
        "kind": rp.OBSERVATION_KIND if rp.kept_as_observation(f) else None,
        "kept_as_observation": rp.kept_as_observation(f),
        "report_section": rv["sections"].get(str(f.get("id")),
                                             "7D" if bucket == "observations" else None),
        "status": {
            "reported": rp._status_label(f),
            "declared_at_admission": _st.normalize(declared) if declared else None,
            "authority": f.get("status_authority") or "deterministic",
            "capped_note": f.get("status_capped_note") or None,
        },
        "deterministic_review": dr or None,
        "engine_review": rp._engine_review_line(f),
        "origin": f.get("origin") or None,
        "origin_label": rp.author_label(f),
        "written_by_the_analyst": rp._is_analyst(f),
        "origin_history": _list(f.get("origin_history")),
        "produced_by_tool": f.get("produced_by_tool") or None,
        "produced_by_tool_version": f.get("produced_by_tool_version") or None,
        "severity": {"claimed": rp._band(f.get("severity")),
                     "potential": None if rp.kept_as_observation(f)
                     else rp._band(f.get("potential_severity") or f.get("severity")),
                     "confirmed": rp._band(f["confirmed_severity"])
                     if f.get("confirmed_severity") else None},
        "remediation_priority": f.get("remediation_priority"),
        "cvss": _cvss(f, bucket),
        "cwe": _list(f.get("cwe")),
        "location": f.get("location"),
        "confidence": f.get("confidence"),
        "vuln_type": f.get("vuln_type"),
        "evidence_refs": [str(r) for r in _list(f.get("evidence_refs"))],
        "unresolved_evidence_refs": [str(r) for r in _list(f.get("unresolved_evidence_refs"))],
        # Admission's verified quotes of the cited host runtime records (batch 22): exact text.
        "runtime_quotes_verified": {"label": rp.RUNTIME_QUOTES_LABEL,
                                    "quotes": rp.runtime_quotes(f)} if rp.runtime_quotes(f)
        else None,
        "model_dispute": _dispute_json(f),
        "other_disputes": _other_disputes_json(f),
        # The role whose status raise was applied (`status_by`, batch 31), and the line the
        # report prints for it.
        "status_by": f.get("status_by") if rp.status_raised_by(f) else None,
        "status_by_in_report": rp.status_by_line(f) or None,
        # The analyst's decision (W3-2): who, when, what and why, as admission stored it, with
        # secret-looking values in the reason masked on the view (`report_pt.redact_view`).
        "analyst_review": f.get("analyst_review") if isinstance(f.get("analyst_review"), dict)
        else None,
        "analyst_uncited": [str(r) for r in _list(f.get("analyst_uncited"))],
        "merged_verdicts": _list(f.get("merged_verdicts")),
        "related": _list(f.get("related")),
        # The finding this entry was recorded beside (A2: a different CWE or location), and
        # the line the report prints for it.
        "related_to": rp.related_to(f) or None,
        "related_to_in_report": rp.related_to_line(f, rv) or None,
        "merged_from": _list(f.get("merged_from")),
        "model_enrichment": _enrichment_json(f),
        "blocked_enrichment": _list(f.get("blocked_enrichment")),
        **_texts_json(f),
    }


def _evidence_json(rec: dict[str, Any], cited: dict[str, list[str]],
                   ctx: Any = None) -> dict[str, Any]:
    from . import evidence as _ev
    ident = _ev.identity_of(rec)
    other = _ev.is_runtime_record(rec) and _other_program(rec, ctx)
    return {
        "id": rec.get("id"),
        "source": rec.get("source"),
        "tool_name": rec.get("tool_name"),
        "produced_by": rec.get("produced_by"),
        "runtime_observation": rec.get(_ev.RUNTIME_FLAG) is True,
        "counts_as_runtime_proof": _ev.is_runtime_record(rec) and not other,
        "image_sha256": ident["sha256"] if ident is not None else None,
        "ran_another_program": other,
        "kind": _kind(rec),
        "location": rec.get("location") or {},
        "location_text": _location_text(rec.get("location")),
        "summary": rec.get("summary"),
        "hash": rec.get("hash"),
        "truncated": rec.get("truncated") is True,
        "excerpt": rec.get("raw_excerpt") or "",
        "cited_by": cited.get(str(rec.get("id")), []),
    }


def build_bundle(session) -> dict[str, Any]:
    """The findings bundle as a dict (`SCHEMA`): the report view's buckets, the evidence records
    with their excerpts, the target profile and the reproducibility block."""
    from datetime import datetime, timezone

    from . import evidence as _ev
    rv = rp.report_view(session)
    key = rp.project_fp_key(session)
    events = timeline(session, key)
    prof = getattr(session, "target_profile", None) or {}
    cited = rp.cited_evidence(rv)
    ctx = _ctx_of(session)
    try:
        repro: dict[str, Any] | None = rp.reproducibility(session)
    except Exception:  # noqa: BLE001 - a bundle without it is still the bundle
        log.exception("findings bundle: reproducibility() failed; exported as null")
        repro = None
    return {
        "schema": SCHEMA,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "generated_while_running": rp.generated_while_running(session),
        "project": {"id": getattr(session, "id", None), "name": getattr(session, "name", None)},
        "authority": rv["authority"],
        "about": ("Findings bucketed by the report view (the client report's classifier). "
                  "Confirmed findings are reported to the client; unconfirmed leads, refuted "
                  "hypotheses and observations are not vulnerabilities. cvss.client_report is "
                  "what the client report says, and the only score in this bundle; "
                  "cvss.stored_unconfirmed is the writer's vector on an unconfirmed lead, "
                  "withheld from the client report, canonical when ReTrace parsed it (parsed: "
                  "true) and never scored; cvss.justified is the engine's per-metric reading. Prose is given "
                  "twice: text_in_report (and title, reason_in_report, note_in_report) is what "
                  "the client report shows, with the AI model's text through the "
                  "unsupported-claim filter (claim_filter_removed_from names the fields it cut "
                  "now; claim_filter_removed_at_admission, here and under model_enrichment, the "
                  "fields it cut when the text was recorded, before it was stored, so the stored "
                  "text no longer shows what was removed); "
                  "as_stored_unverified is the exact text as its writer stored it "
                  "(written_by; 'llm' is the AI model), checked by nothing (claim_filter: 'not "
                  "applied'), except that secret-looking values are masked. Never present "
                  "as_stored_unverified text as a verified fact. Secret-looking values are "
                  "masked in finding text, graph labels and the log; the strings section (4) of "
                  "the Markdown export is printed as extracted. A mask carries a keyed "
                  "fingerprint of the value (the project's key), so it matches the same value "
                  "in evidence and in ReTrace's own findings. "
                  "analysis_coverage lists, for a team run, the roles not run, the roles paused "
                  "and the servers not fully available to a role (offline, degraded, disabled, "
                  "not configured); for single-agent runs, the servers not fully available when "
                  "a run started (single_servers_not_connected, or single_runs_unrecorded for "
                  "runs made before ReTrace recorded them); and, per tool, the calls that needed "
                  "the operator's approval and did not run (approvals_not_run: denied, "
                  "unanswered, after_denials, changed_after_approval, static_mode; runs_target "
                  "marks a runtime check): scope limits of this assessment. "
                  "examination is the client report's \"What was examined\": the code-level "
                  "tools that ran, the model's investigation calls, and the dangerous sinks of "
                  "the attack surface traced and not traced; while not_assessed is true no code "
                  "of the target was examined and risk carries NOT_ASSESSED in place of NONE. "
                  "timeline is the investigation log, uncut and oldest first: every tool call "
                  "ReTrace logged (as_stored_unverified.args: its arguments as the caller wrote "
                  "them, usually the AI model, masked and cut at "
                  f"{TIMELINE_ARGS_CHARS} characters with an omission marker; approval: "
                  "approved or denied by the operator, with operator_note, the note the "
                  "operator typed with the decision; refused: why a call did not run without "
                  "a denial, and target_state, for a debugger call the host refused, why it "
                  "could not confirm the project target loaded and alive), every delegation to "
                  "a team role (as_stored_unverified.brief: written by the lead AI model) and "
                  "every entry of a finding's history; kind meta rows are the AI model's "
                  "meta-tool steps (tool, role, step and ReTrace's one-line summary, never the "
                  "content; a delegate that ran and an add_finding that wrote a record are not "
                  "listed, their delegation and finding rows say it), kind control rows its "
                  "operator and control events (event: pause, resume, operator_message, stop, "
                  "wrap_up, escalation; only a pause's request is the AI model's text, "
                  "unverified, every other detail is ReTrace's; an operator message carries "
                  "only its length and verdict, resumed or instruction, never its text); a "
                  "delegation that paused carries resumes (its resumed runs) and after_resume "
                  "(tool_calls, findings_added and paused over those runs), counted apart from "
                  "its own tool_calls and findings_added, which stop at the pause; each resumed "
                  "run also has its own row (resumed: true); when is UTC to the minute, "
                  "ts the exact time. operator_control repeats the control rows and adds "
                  "final_summaries, the Stop and summarise summaries kept in the transcript "
                  "(source: model, the lead AI model's unverified text, or retrace, ReTrace's "
                  "digest). A finding's kind is observation for a lead recorded with no "
                  "evidence id and no CWE (kept_as_observation): not a finding, its claimed "
                  "severity counted in no total, risk or priority. model_dispute."
                  "disputed_by_role names the AI role that disputes a role's finding it did "
                  "not write; the reason is that role's model's text (reason_written_by: llm), "
                  "and text_in_report what that role wrote, filtered, not applied to the "
                  "finding; other_disputes lists further roles' disputes in the same form. "
                  "status_by (llm:<role>) names the role whose status raise, with new "
                  "evidence, was applied. related_to "
                  "is the finding an entry was recorded beside (a different CWE or location). "
                  "llm_usage is the model use on record: calls (one per agent step), tokens, "
                  "estimated_cost_usd (null when no call carries a price; local_calls and "
                  "unpriced_calls are not priced and not included), models (the provider and "
                  "model each call was sent to, with its calls), overall and by_role (lead, each "
                  "team role, or the purpose of a call made outside the agent loop); "
                  "reproducibility.model_use is the same by role, and reproducibility.roles the "
                  "team roles the delegations ran, with origin (built-in, analyst override, "
                  "analyst-defined; 'not recorded' before ReTrace kept it) and the SHA-256 of "
                  "the role file used. "
                  "reproducibility.model_binding is the model settings in force when the bundle "
                  "was made: profile and profile_source (project: the project's override of the "
                  "install setting decides its egress; install), the source of role_models and "
                  "role_fallbacks, and per role (lead, * for every role not named, each bound "
                  "role and each role a delegation ran) its reference (inherit, local:<model>, "
                  "anthropic:<model>, openrouter:<model>), its fallback and what it resolves_to "
                  "(provider, model, class: local, lab or cloud); fallbacks_fired lists, by "
                  "role, the model that failed, why (reason: an HTTP status or an exception "
                  "class, never a provider's message; not recorded for older rows) and the model "
                  "that answered in its place, with the calls (from the usage rows that carry "
                  "fallback_from). The binding is the "
                  "one in force now; the model each call went to is in llm_usage. "
                  "checklists_requested_not_available lists the checklist keys the AI model "
                  "asked vuln_checklist for that ReTrace does not have, with the number of "
                  "requests; a request not in a key's shape is only counted "
                  "(malformed_requests). "
                  "ledger is the call-site ledger (null when this ReTrace has none): every "
                  "located dangerous-sink call site and open HIGH or CRITICAL lead with its "
                  "outcome (open, needs_runtime, confirmed, refuted, blocked, not_applicable), "
                  "who decided it (decided_by: engine, llm or analyst) and the reason as its "
                  "writer stored it (reason_written_by; the AI model's is not verified), the "
                  "runtime queue's ids and the counts, block (the project's runtime block in "
                  "ReTrace's wording, empty when none), omitted (entries beyond the listing "
                  "cap, not listed) and model_settled (the ids of HIGH or CRITICAL entries the "
                  "AI model alone set to refuted, not_applicable or blocked). "
                  "runtime_plans lists every runtime plan (ADR 0008: one operator approval for "
                  "one bounded runtime check of one lead): plan_id, the lead (finding_id), "
                  "plan_sha256 (the hash of the approved bounds), the decision (by, at, "
                  "note_hmac, narrowed: what the operator removed or lowered), runs_used of "
                  "max_runs, end_reason, image_verified (false: the debugged file was matched "
                  "by name only, its hash not verified), the bounds and the calls made under "
                  "it; hypothesis is the AI model's line, unverified. A plan confirms nothing. "
                  "runtime_quotes_verified on a finding are "
                  "verbatim quotes of the cited host runtime records, each checked by ReTrace "
                  "against the record's stored output when the finding was recorded; the words "
                  "are the tool's output. origin_label reads 'analyst (written by the analyst)' "
                  "for a finding the analyst created and still owns (written_by_the_analyst). "
                  f"Evidence excerpts hold at most {_ev.EXCERPT_CAP} characters of the tool "
                  "output, given exactly."),
        "target": {"path": getattr(session, "target_path", None),
                   **{k: prof.get(k) for k in ("file", "format", "arch", "size", "md5",
                                               "sha256", "import_count", "mitigations")}},
        "reproducibility": repro,
        "analysis_coverage": rp.analysis_coverage(session),
        "examination": _examination(session),
        "counts": rv["counts"],
        "severity": rv["severity"],
        "risk": rv["risk"],
        "buckets": {b: [_finding_json(f, b, rv) for f in rv[b]] for b in rp.BUCKETS},
        "ledger": _ledger_json(rp.ledger_data(session), rp.project_fp_key(session)),
        "evidence": [_evidence_json(e, cited, ctx)
                     for e in getattr(session, "evidence", None) or [] if isinstance(e, dict)],
        "timeline": events,
        "operator_control": operator_control(session, key, events),
        "llm_usage": {k: v for k, v in usage_totals(
            getattr(session, "llm_usage", None) or []).items() if k != "by_phase"},
        "checklists_requested_not_available": misses_json(
            getattr(session, "checklist_misses", None), rp.project_fp_key(session)),
        "runtime_plans": plans_json(session, rp.project_fp_key(session)),
    }


def _examination(session) -> dict[str, Any] | None:
    """`report_pt.examination_data`; None (logged) when it cannot be read."""
    from . import report_pt as rp
    try:
        return rp.examination_data(session)
    except Exception:  # noqa: BLE001 - a bundle without it is still the bundle
        log.exception("findings bundle: examination() failed; exported as null")
        return None


def build_json(session) -> str:
    """The findings bundle as JSON text (UTF-8, English keys and labels)."""
    return json.dumps(build_bundle(session), indent=2, ensure_ascii=False, default=str)
