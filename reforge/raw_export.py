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
    investigation log and token usage.

`build_markdown` renders it for people and LLMs; `build_json` is the same content as data
(`SCHEMA`), served by the same route with `?format=json`.

The export is unredacted by design (`Permission.RAW_EXPORT`, "the unredacted dump"). It is plain
text, deterministic and offline: no model is called to produce it.

Everything printed comes from the model, a bridge or the target, so the Markdown uses the
report's helpers: `_cell` for table cells, `_neutral` / `_model_text` for prose, `_code` for
locations and symbols, and fences longer than any backtick run for excerpts. No heading, table
row or label can be forged from content.
"""
from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from . import report_pt as rp
from . import string_signal

#: The JSON bundle's schema id. Bump the number on any incompatible change of its keys.
SCHEMA = "retrace.findings-bundle/1"

#: Caps the Markdown export applies (stated in its header). The JSON bundle has the same caps for
#: evidence (none beyond the store's own) and carries no strings, imports, graph or log.
STRINGS_PER_GROUP = 200
GRAPH_ROWS = 300
LOG_ROWS = 200
LOG_DETAIL_CHARS = 120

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
                    "section 7D).",
}
_HEAD_LABEL = {"confirmed": "Confirmed", "unconfirmed": "Lead", "refuted": "Refuted",
               "observations": "Observation"}
_BUCKET_LABEL = {
    "confirmed": "confirmed vulnerability",
    "unconfirmed": "unconfirmed lead (not demonstrated)",
    "refuted": "refuted hypothesis (not a vulnerability)",
    "observations": "observation (not a vulnerability)",
}
#: Where a stored CVSS vector of an unconfirmed lead can be, in the order printed.
_STORED_CVSS = ("llm_cvss_vector", "cvss_vector", "cvss_metrics")
_UNCONFIRMED_CVSS = "unconfirmed (not reported to the client)"
#: `cvss_assessment` sources, in words (kept here: the CVSS helpers belong to W1-7).
_CVSS_SOURCE = {"engine-justified": "engine-justified (every metric cites an evidence id)",
                "model-authored": "authored by the AI model",
                "analyst-assessed": "analyst-assessed"}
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
    """Text for a fenced block: control characters removed (tab and newline kept), CR/CRLF read
    as a line break. Nothing else changes: the excerpt is the analyst's evidence."""
    t = str(text if text is not None else "").replace("\r\n", "\n").replace("\r", "\n")
    return rp._strip_controls(t)


def _fenced(text: Any, lang: str = "") -> str:
    """`text` in a fenced block that no line of it can close (`report_pt.fence_for`)."""
    body = _clean(text).rstrip("\n")
    fence = rp.fence_for(body)
    return f"{fence}{lang}\n{body}\n{fence}\n"


def _table(headers: List[str], rows: List[List[Any]]) -> str:
    if not rows:
        return "_(no data)_\n"
    out = "| " + " | ".join(headers) + " |\n"
    out += "| " + " | ".join("---" for _ in headers) + " |\n"
    for r in rows:
        out += rp._row(*r) + "\n"
    return out + "\n"


def _list(values: Any) -> List[Any]:
    if values is None or values == "":
        return []
    return list(values) if isinstance(values, (list, tuple)) else [values]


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


def _producer(rec: Dict[str, Any]) -> str:
    return {"host": "host (produced by ReTrace)",
            "bridge": "bridge (posted by an external agent)"}.get(
        str(rec.get("produced_by") or ""), "not recorded")


def _kind(rec: Dict[str, Any]) -> str:
    from . import evidence as _ev
    if _ev.is_runtime_record(rec):
        return "runtime observation"
    if _ev.is_tool_record(rec):
        return "tool output"
    return "not tool output (model or analyst text)"


def _stored_vectors(f: Dict[str, Any]) -> List[Dict[str, str]]:
    """The CVSS vectors recorded on an unconfirmed lead, with their source, as stored.

    The owner's decision (W1-4): the client report withholds them; the hand-off carries them,
    labelled with the source and as unconfirmed. They are not parsed, scored or validated here.
    """
    origin = str(f.get("origin") or "")
    owner = ("authored by the AI model" if origin == "llm"
             else "analyst-assessed" if origin in ("", "human")
             else f"recorded by the {rp._origin_label(origin)}")
    out: List[Dict[str, str]] = []
    seen = set()
    for field in _STORED_CVSS:
        value = f.get(field)
        if isinstance(value, dict):
            value = "/".join(f"{k}:{v}" for k, v in value.items())
        text = rp._one_line(value)
        if not text or text in seen:
            continue
        seen.add(text)
        source = "authored by the AI model" if field == "llm_cvss_vector" else owner
        out.append({"vector": text, "field": field, "source": source,
                    "status": _UNCONFIRMED_CVSS})
    return out


def _cvss(f: Dict[str, Any], bucket: str) -> Dict[str, Any]:
    """CVSS for the hand-off: what the client report says (`cvss_assessment`, called as is), and
    for an unconfirmed lead the stored vectors it withholds."""
    return {"client_report": rp.cvss_assessment(f),
            "stored_unconfirmed": _stored_vectors(f) if bucket == "unconfirmed" else []}


def _cited_by(rv: Dict[str, Any]) -> Dict[str, List[str]]:
    """{evidence id: [finding id, ...]} over the report view."""
    out: Dict[str, List[str]] = {}
    for f in rv["findings"]:
        for r in _list(f.get("evidence_refs")):
            out.setdefault(str(r), []).append(str(f.get("id") or ""))
    return out


# ------------------------------------------------------------------ findings (Markdown)
def _prose(f: Dict[str, Any], value: Any) -> str:
    """One piece of the owner's prose: the AI model's through the claim filter, anyone else's
    neutralised. One line either way."""
    if isinstance(value, (list, tuple)):
        value = " ".join(str(x) for x in value)
    if rp._is_model(f):
        return rp._model_text(value, f.get("evidence_refs"))
    return rp._neutral(value)


def _cvss_md(f: Dict[str, Any], bucket: str) -> List[str]:
    c = _cvss(f, bucket)
    a = c["client_report"] or {}
    L = [_kv("CVSS in the client report", rp._neutral(a.get("label")) or "—")]
    if a.get("vector"):
        src = _CVSS_SOURCE.get(str(a.get("source")), rp._neutral(a.get("source")))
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
        L.append(f"  - {rp._ident(m, 4)}:{rp._ident(v, 2)} — "
                 f"{rp._neutral(text) or 'no rationale recorded'}"
                 f"{' (evidence ' + rp._ident(ref, 40) + ')' if ref else ''}\n")
    if a.get("note"):
        L.append(_kv("CVSS note", rp._neutral(a["note"])))
    for s in c["stored_unconfirmed"]:
        L.append(_kv(f"Stored CVSS vector, {s['status']}",
                     f"{rp._code(rp._clip(s['vector'], 200))}; source: {s['source']} (field "
                     f"`{s['field']}`); as recorded, not validated or scored by ReTrace"))
    return L


def _finding_md(f: Dict[str, Any], bucket: str, n: int, rv: Dict[str, Any],
                index: Dict[str, Any]) -> List[str]:
    from .engine import status as _st
    from . import findings as fx
    model = rp._is_model(f)
    who = " (written by the AI model)" if model else ""
    section = rv["sections"].get(str(f.get("id")), "7D" if bucket == "observations" else "")
    L = [_h(4, f"{_HEAD_LABEL[bucket]} {n}: {rp._title(f)}{' (model)' if model else ''}"), "\n"]
    L.append(_kv("Finding id", rp._code(f.get("id")) or "none"))
    L.append(_kv("Bucket", f"{_BUCKET_LABEL[bucket]}"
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
                     f"agrees: {'no' if dr.get('agrees') is False else 'yes'}; engine status "
                     f"{rp._code(_st.normalize(dr.get('status')))}; applied: "
                     f"{_yes(dr.get('applied'))}; reasons: {reasons}"))
    L.append("- " + rp._engine_review_line(f) + "\n")
    if f.get("status_capped_note"):
        L.append(_kv("Status capped", rp._neutral(f["status_capped_note"])))
    by = f"{rp._origin_label(f.get('origin'))} ({rp._code(f.get('origin')) or 'no origin'})"
    tool = rp._code(f.get("produced_by_tool"))
    if tool:
        ver = rp._ident(f.get("produced_by_tool_version"), 30)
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
    L.append(_kv("Severity", f"claimed {rp._band(f.get('severity'))}; potential "
                             f"{rp._band(pot)}; confirmed {rp._band(conf) if conf else '— (not confirmed)'}"))
    L += _cvss_md(f, bucket)
    L.append(_kv("CWE", rp._cwe_str(f)))
    L.append(_kv("Location", rp._code(f.get("location")) or "none"))
    cv = f.get("confidence", fx.confidence(f))
    L.append(_kv("Confidence", f"{fx.confidence_pct(cv, fx.confidence(f))}%"))
    if f.get("remediation_priority"):
        L.append(_kv("Remediation priority", rp._ident(f["remediation_priority"], 4)))
    refs = [str(r) for r in _list(f.get("evidence_refs"))]
    L.append(_kv("Evidence ids", rp._ids(refs) or "none cited"))
    if refs:
        L.append(_kv("Evidence", "; ".join(rp._evidence_items(refs, index))))
    if f.get("unresolved_evidence_refs"):
        L.append(_kv("Cited ids not found in the evidence store",
                     rp._ids(f["unresolved_evidence_refs"]) or "unreadable ids"))
    if f.get("model_dispute"):
        L.append("- " + rp._dispute_line(f) + "\n")
    for m in [m for m in _list(f.get("merged_verdicts")) if isinstance(m, dict)]:
        L.append(_kv("Merged look-alike (same verdict)",
                     f"{rp._title_of(m)} by {rp._origin_label(m.get('origin'))}, rated "
                     f"{rp._code(_st.normalize(m.get('status')))}"
                     f"{' / ' + rp._band(m.get('severity')) if m.get('severity') else ''}; "
                     f"its evidence: {rp._ids(m.get('evidence_refs')) or 'none'}"))
    by_id = {str(x.get("id")): x for x in rv["findings"]}
    for rid in _list(f.get("related")):
        other = by_id.get(str(rid))
        if other is None:
            L.append(_kv("Related entry (kept separate)", f"{rp._code(rid)}; not in this view"))
            continue
        L.append(_kv("Related entry (kept separate: different owner and verdict)",
                     f"{rp._code(rid)} {rp._title_of(other)} by "
                     f"{rp._origin_label(other.get('origin'))}, "
                     f"{rp._code(rp._status_label(other))} / {rp._band(other.get('severity'))}, "
                     f"bucket: {_BUCKET_LABEL[rp.bucket_of(other)]}"))
    merged_from = _list(f.get("merged_from"))
    if merged_from:
        L.append(_kv("Merged from (titles as their writers gave them)",
                     "; ".join(rp._neutral(t) for t in merged_from)))
    enrichment = f.get("model_enrichment") if isinstance(f.get("model_enrichment"), dict) else {}
    if enrichment.get("evidence_refs"):
        L.append(_kv("Evidence ids the AI model cited in its own earlier record",
                     rp._ids(enrichment["evidence_refs"]) or "unreadable ids"))
    blocked = [str(b) for b in _list(f.get("blocked_enrichment"))]
    if blocked:
        L.append(_kv(f"Blocked at admission ({len(blocked)}; as the writer supplied them)",
                     "; ".join(rp._clip(rp._neutral(b), 100) for b in blocked)))
    for key, label in _TEXT_FIELDS:
        text = _prose(f, f.get(key))
        if text:
            L.append(_kv(label + who, text))
    for key, label in _LIMIT_FIELDS:
        items = [_prose(f, v) for v in _list(f.get(key))]
        items = [i for i in items if i]
        if items:
            L.append(_kv(label + who, "; ".join(items)))
    note = rp._model_note(f)
    if note:
        L.append(_kv("Model note (written by the AI model, not verified by the engine)", note))
    L.append("\n")
    if bucket == "refuted":
        L += [line + "\n" for line in rp._refutation(f)]
    return L


def _findings_md(session, rv: Dict[str, Any]) -> List[str]:
    from . import evidence as _ev
    index = _ev.index(getattr(session, "evidence", None) or []) or {}
    c = rv["counts"]
    L = [_h(2, "2. Findings"),
         "\nBucketed by the report view (`report_pt.report_view`), the same one the client report "
         f"uses, under the current finding authority ({rv['authority']}). Confirmed: "
         f"{c['confirmed']}; unconfirmed leads: {c['unconfirmed']}; refuted: {c['refuted']}; "
         f"observations: {c['observations']}. Confirmed risk: {rv['risk']['confirmed']}; risk "
         f"if every open lead were confirmed: {rv['risk']['potential']}.\n\n"]
    for bucket in rp.BUCKETS:
        L += [_h(3, f"{_BUCKET_HEAD[bucket]} ({len(rv[bucket])})"),
              "\n" + _BUCKET_INTRO[bucket] + "\n\n"]
        if not rv[bucket]:
            L.append("_(none)_\n\n")
        for n, f in enumerate(rv[bucket], 1):
            L += _finding_md(f, bucket, n, rv, index)
    return L


# ------------------------------------------------------------------ evidence (Markdown)
def _evidence_md(session, rv: Dict[str, Any]) -> List[str]:
    from . import evidence as _ev
    recs = [e for e in getattr(session, "evidence", None) or [] if isinstance(e, dict)]
    cited = _cited_by(rv)
    L = [_h(2, "3. Evidence records"),
         f"\nEvery evidence record of the project ({len(recs)}), with its stored excerpt exactly "
         f"as recorded (at most {_ev.EXCERPT_CAP} characters of the tool output; control "
         "characters removed). The producer and the runtime flag are set by ReTrace when the "
         "record is made, never by the writer.\n\n"]
    if not recs:
        L.append("_(no evidence recorded)_\n\n")
    for rec in recs:
        rid = rp._ident(rec.get("id"), 40)
        L.append(_h(3, rid or "(record without an id)"))
        L.append("\n")
        L.append(_kv("Evidence id", rp._code(rid) or "none"))
        L.append(_kv("Source", rp._code(rec.get("source")) or "not recorded"))
        L.append(_kv("Tool", rp._code(rec.get("tool_name")) or "not recorded"))
        L.append(_kv("Producer", _producer(rec)))
        flag = rec.get(_ev.RUNTIME_FLAG) is True
        L.append(_kv("Runtime observation",
                     ("yes (host-computed flag)" if _ev.is_runtime_record(rec)
                      else "no (the flag is set on a record that is not tool output)" if flag
                      else "no")))
        L.append(_kv("Kind", _kind(rec)))
        L.append(_kv("Location", rp._code(_location_text(rec.get("location"))) or "none"))
        L.append(_kv("Summary", rp._neutral(rec.get("summary")) or "none"))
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
    parts: List[str] = []
    parts.append(_h(1, f"ReTrace — Investigation export: {rp._neutral(name)}"))
    parts.append(_kv("Generated", datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")))
    parts.append(_kv("Project ID", rp._code(getattr(session, "id", "")) or "—"))
    parts.append(
        "\n> The analyst's hand-off of this investigation (offline, deterministic, unredacted). "
        "Findings are bucketed as in the client report: confirmed vulnerabilities, unconfirmed "
        "leads, refuted hypotheses and observations are kept apart, each with its status, "
        "engine review and evidence. The same findings and evidence are available as JSON "
        f"(`?format=json`, schema `{SCHEMA}`).\n"
        f"> Caps: evidence excerpts hold at most {_ev.EXCERPT_CAP} characters of each tool "
        f"output; string groups list {STRINGS_PER_GROUP} items each; the Evidence Graph lists "
        f"{GRAPH_ROWS} nodes and {GRAPH_ROWS} relationships; the investigation log lists the "
        f"last {LOG_ROWS} actions, {LOG_DETAIL_CHARS} characters each. Text written by the AI "
        "model is labelled as the model's.\n\n")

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
            rows = [[n.get("id", ""), n.get("type", ""), n.get("label", ""),
                     n.get("severity", "") or ""] for n in nodes[:GRAPH_ROWS]]
            parts.append(_table(["id", "type", "label", "stored severity"], rows))
        if edges:
            parts.append("\n_Relationships_\n\n")
            rows = [[e.get("source", e.get("src", "")), e.get("type", e.get("edge_type", "")),
                     e.get("target", e.get("dst", ""))] for e in edges[:GRAPH_ROWS]]
            parts.append(_table(["from", "relationship", "to"], rows))
    except Exception as exc:  # noqa: BLE001
        parts.append(f"_(graph unavailable: {rp._neutral(exc)})_\n")
    parts.append("\n")

    # ---- Investigation log ------------------------------------------------
    log = getattr(session, "investigation_log", []) or []
    parts.append(_h(2, "9. Investigation log (actions performed)"))
    if log:
        rows = []
        for e in log[-LOG_ROWS:]:
            rows.append([e.get("ts", e.get("time", "")), e.get("kind", e.get("type", "")),
                         str(e.get("summary", e.get("detail", e.get("text", ""))))[:LOG_DETAIL_CHARS]])
        parts.append(_table(["when", "type", "detail"], rows))
    else:
        parts.append("_(empty log)_\n")
    parts.append("\n")

    # ---- Token usage ------------------------------------------------------
    usage = getattr(session, "llm_usage", []) or []
    if usage:
        parts.append(_h(2, "10. LLM usage"))
        parts.append(_kv("Recorded calls", len(usage)))
        tot_in = sum(u.get("input_tokens", 0) or 0 for u in usage)
        tot_out = sum(u.get("output_tokens", 0) or 0 for u in usage)
        parts.append(_kv("Total input tokens", tot_in))
        parts.append(_kv("Total output tokens", tot_out))
        parts.append("\n")

    parts.append("---\n_End of export. Document generated offline by ReTrace._\n")
    return "".join(parts)


def _heuristic_block(findings: List[Dict[str, Any]]) -> str:
    """Offline heuristic detections on an artifact: leads, labelled as such, never findings."""
    if not findings:
        return "_(no detections)_\n\n"
    out = ""
    for f in findings:
        cwe = ", ".join(str(c) for c in _list(f.get("cwe", f.get("attck", [])))) or "—"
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


# ------------------------------------------------------------------ JSON bundle
def _finding_json(f: Dict[str, Any], bucket: str, rv: Dict[str, Any]) -> Dict[str, Any]:
    """One finding of the report view as data. Values are as stored on the view (exact); text
    fields are their writer's, named by `origin` (the AI model's when it is `llm`)."""
    from .engine import status as _st
    dr = f.get("deterministic_review") if isinstance(f.get("deterministic_review"), dict) else {}
    declared = f.get("declared_at_admission")
    return {
        "id": f.get("id"),
        "title": f.get("title"),
        "title_in_report": rp._title(f),
        "bucket": bucket,
        "report_section": rv["sections"].get(str(f.get("id")),
                                             "7D" if bucket == "observations" else None),
        "status": {
            "reported": rp._status_label(f),
            "declared_at_admission": _st.normalize(declared) if declared else None,
            "authority": f.get("status_authority") or "deterministic gate",
            "capped_note": f.get("status_capped_note") or None,
        },
        "deterministic_review": dr or None,
        "engine_review": rp._engine_review_line(f),
        "origin": f.get("origin") or None,
        "origin_label": rp._origin_label(f.get("origin")),
        "origin_history": _list(f.get("origin_history")),
        "produced_by_tool": f.get("produced_by_tool") or None,
        "produced_by_tool_version": f.get("produced_by_tool_version") or None,
        "severity": {"claimed": rp._band(f.get("severity")),
                     "potential": rp._band(f.get("potential_severity") or f.get("severity")),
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
        "model_dispute": f.get("model_dispute") or None,
        "merged_verdicts": _list(f.get("merged_verdicts")),
        "related": _list(f.get("related")),
        "merged_from": _list(f.get("merged_from")),
        "model_enrichment": f.get("model_enrichment") or None,
        "blocked_enrichment": _list(f.get("blocked_enrichment")),
        "text_written_by": f.get("origin") or None,
        "text": {key: f.get(key) for key, _label in _TEXT_FIELDS + _LIMIT_FIELDS
                 if f.get(key) not in (None, "", [])},
    }


def _evidence_json(rec: Dict[str, Any], cited: Dict[str, List[str]]) -> Dict[str, Any]:
    from . import evidence as _ev
    return {
        "id": rec.get("id"),
        "source": rec.get("source"),
        "tool_name": rec.get("tool_name"),
        "produced_by": rec.get("produced_by"),
        "runtime_observation": rec.get(_ev.RUNTIME_FLAG) is True,
        "counts_as_runtime_proof": _ev.is_runtime_record(rec),
        "kind": _kind(rec),
        "location": rec.get("location") or {},
        "location_text": _location_text(rec.get("location")),
        "summary": rec.get("summary"),
        "hash": rec.get("hash"),
        "truncated": rec.get("truncated") is True,
        "excerpt": rec.get("raw_excerpt") or "",
        "cited_by": cited.get(str(rec.get("id")), []),
    }


def build_bundle(session) -> Dict[str, Any]:
    """The findings bundle as a dict (`SCHEMA`): the report view's buckets, the evidence records
    with their excerpts, the target profile and the reproducibility block."""
    from datetime import datetime, timezone
    from . import evidence as _ev
    rv = rp.report_view(session)
    prof = getattr(session, "target_profile", None) or {}
    cited = _cited_by(rv)
    try:
        repro: Optional[Dict[str, Any]] = rp.reproducibility(session)
    except Exception:  # noqa: BLE001 - a bundle without it is still the bundle
        repro = None
    return {
        "schema": SCHEMA,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "project": {"id": getattr(session, "id", None), "name": getattr(session, "name", None)},
        "authority": rv["authority"],
        "about": ("Findings bucketed by the report view (the client report's classifier). "
                  "Confirmed findings are reported to the client; unconfirmed leads, refuted "
                  "hypotheses and observations are not vulnerabilities. cvss.client_report is "
                  "what the client report says; cvss.stored_unconfirmed lists vectors recorded "
                  "on an unconfirmed lead, withheld from the client report. Text fields are "
                  "exactly as their writer stored them; text_written_by 'llm' marks the AI "
                  "model's text, which the engine does not verify. Evidence excerpts hold at "
                  f"most {_ev.EXCERPT_CAP} characters of the tool output."),
        "target": {"path": getattr(session, "target_path", None),
                   **{k: prof.get(k) for k in ("file", "format", "arch", "size", "md5",
                                               "sha256", "import_count", "mitigations")}},
        "reproducibility": repro,
        "counts": rv["counts"],
        "severity": rv["severity"],
        "risk": rv["risk"],
        "buckets": {b: [_finding_json(f, b, rv) for f in rv[b]] for b in rp.BUCKETS},
        "evidence": [_evidence_json(e, cited) for e in getattr(session, "evidence", None) or []
                     if isinstance(e, dict)],
    }


def build_json(session) -> str:
    """The findings bundle as JSON text (UTF-8, English keys and labels)."""
    return json.dumps(build_bundle(session), indent=2, ensure_ascii=False, default=str)
