"""Anti-false-positive rules (prompt §11).

Each rule caps a finding that rests only on a weak signal. A rule fires when the *trigger* is
present but the *required corroboration* is absent; when it fires it forces the finding down to a
non-confirmed status and records why. These mirror the exact patterns the spec calls out.
"""
from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

from . import status as st

#: The unbounded copy and format APIs the overflow rule fires on (batch 21): the C runtime's
#: strcpy/strcat/sprintf/memcpy and their wide, multibyte and TCHAR twins, and the Win32
#: lstrcpy/lstrcat/wsprintf families (kernel32/user32) and shlwapi's StrCpyW/StrCatW. The bounded
#: ones are NOT matched: strcpy_s, strncpy, lstrcpyn, StrCpyN, StrCbCopy/StringCbCopy and
#: StringCchCopy take the destination size. A name glued to an identifier character on either
#: side is another name (my_strcpy, strcpy_s), so the boundaries are explicit; up to two
#: leading underscores are the CRT's own spelling (_mbscpy, _tcscpy).
UNBOUNDED_COPY = re.compile(
    r"(?i)(?<![A-Za-z0-9_])_{0,2}(strcpy|strcat|wcscpy|wcscat|mbscpy|mbscat|tcscpy|tcscat|"
    r"memcpy|wmemcpy|sprintf|vsprintf|wsprintf[aw]?|wvsprintf[aw]?|lstrcpy[aw]?|lstrcat[aw]?|"
    r"strcpyw|strcatw)(?![A-Za-z0-9_])")

# rule: (name, trigger_regex over evidence text, required corroboration keys in evidence_bundle,
#        explanation)
RULES = [
    ("packing_from_rsrc_entropy",
     re.compile(r"(?i)high entropy .*\.rsrc|\.rsrc .*entropy|packed\?.*rsrc"),
     ["entropy_whole_image_high", "import_table_tiny", "unpacking_stub_observed"],
     "High .rsrc entropy alone does not prove packing (resources are often compressed media)."),
    ("input_capture_claim_from_getkeystate",
     re.compile(r"(?i)getkeystate|getkeyboardstate"),
     ["untrusted_input_reaches_sink", "unbounded_copy_observed"],
     "GetKeyState/GetKeyboardState are ordinary input APIs. They matter only as an input SOURCE: "
     "the defect, if any, is in how the captured data is then handled."),
    ("registry_write_claim_from_regsetvalue",
     re.compile(r"(?i)regsetvalueex|regsetvalue"),
     ["weak_key_acl_observed", "untrusted_input_reaches_value"],
     "RegSetValueEx alone is not a vulnerability. It matters if the key is writable by an "
     "unprivileged user (CWE-732) or if the written value comes from untrusted input."),
    ("dll_hijack_from_loadlibrary",
     re.compile(r"(?i)\bloadlibrary"),
     ["unqualified_path_observed", "writable_search_dir_observed"],
     "LoadLibrary presence is not DLL hijacking without an unqualified/writable search path."),
    ("path_traversal_from_dotdot_string",
     re.compile(r"(?i)\.\.\\|\.\./|\bpath traversal\b"),
     ["untrusted_input_reaches_path", "no_canonicalization_observed"],
     "A '..' sequence in a string is not path traversal without untrusted input reaching the "
     "path."),
    ("toctou_from_gettempfilename",
     re.compile(r"(?i)gettempfilename"),
     ["check_use_gap_observed"],
     "GetTempFileName is not TOCTOU without an observed check-to-use race window."),
    ("arbitrary_write_from_createfile",
     re.compile(r"(?i)createfile(?:[aw]|2)?\b"),
     ["untrusted_path_to_createfile", "no_validation_observed"],
     "CreateFile (A or W) is not arbitrary file write without a controllable path reaching it."),
    ("overflow_from_strcpy_import",
     UNBOUNDED_COPY,
     ["call_site", "reachable", "dataflow_complete"],
     # The wording is unchanged since before batch 21 (the model reads it back; the replayed
     # evaluation's cassettes hold it): "strcpy/memcpy" names the family `UNBOUNDED_COPY` lists.
     "An imported strcpy/memcpy is not an overflow without a reachable, unbounded call site."),
    ("sqli_from_sql_string_and_sprintf",
     re.compile(r"(?i)\b(select|insert|update|delete)\b|sql inject"),
     ["untrusted_input_into_query", "no_parameterization_observed"],
     "SQL strings + sprintf are not SQL injection without untrusted input flowing into the query."),
]


def _text(f: dict[str, Any]) -> str:
    ev = f.get("evidence")
    ev = " ".join(str(x) for x in ev) if isinstance(ev, (list, tuple)) else str(ev or "")
    return " ".join([str(f.get("title") or ""), str(f.get("description") or ""),
                     str(f.get("vuln_type") or ""), ev, str(f.get("location") or "")])


#: The rule a runtime record bound to a resolved call site may lift (batch 19, P1-2; ADR 0007:
#: `adapter.review` with `grounding.bind_runtime_callsite`). No other rule is ever lifted.
LIFTABLE = "overflow_from_strcpy_import"


def would_fire(f: dict[str, Any], name: str) -> frozenset[str]:
    """The words of `f` that trigger rule `name` (lower case), when the rule would fire on `f`
    (its trigger matches and its corroboration keys are not all set); otherwise empty."""
    rule = next((r for r in RULES if r[0] == name), None)
    if rule is None:
        return frozenset()
    _name, trigger, required, _why = rule
    bundle = f.get("evidence_bundle") or {}
    if all(bundle.get(k) for k in required):
        return frozenset()
    return frozenset(m.group(0).lower() for m in trigger.finditer(_text(f)))


#: Each rule's note as the engine writes it now.
_NOTES = {f"anti-FP[{name}]:": f"anti-FP[{name}]: {why}" for name, _t, _r, why in RULES}


def _stale_notes(gaps: Any) -> list[Any] | None:
    """`gaps` without the notes a rule wrote with an earlier wording, or None when none is there.

    The path rule's note used to quote a string from one target, and it reached a client
    report; a stored finding keeps its coverage gaps, so the old wording is dropped here, where
    the rules run (admission and every report view). Only the engine writes the `anti-FP[`
    prefix (`intake.strip_proof_fields`), so the line is the engine's own."""
    if not isinstance(gaps, list):
        return None
    kept = [g for g in gaps if not (isinstance(g, str) and g.startswith("anti-FP[")
                                    and g.split(" ", 1)[0] in _NOTES
                                    and g != _NOTES[g.split(" ", 1)[0]])]
    return kept if len(kept) != len(gaps) else None


def apply_rules(f: dict[str, Any], lifted: Iterable[str] = ()) -> dict[str, Any]:
    """Cap `f` if any anti-FP rule fires. Mutates and returns f, recording fired rules.

    `lifted` names the rules not applied to THIS finding: only LIFTABLE counts, and only the
    caller that bound a runtime stop to the finding's call site passes it (`adapter.review`,
    which states why in the review). Every other rule fires as before."""
    text = _text(f)
    bundle = f.get("evidence_bundle") or {}
    lift = {LIFTABLE} & set(lifted or ())
    fired: list[str] = []
    stale = _stale_notes(f.get("coverage_gaps"))
    if stale is not None:
        f["coverage_gaps"] = stale
    for name, trigger, required, why in RULES:
        if not trigger.search(text):
            continue
        if all(bundle.get(k) for k in required):
            continue  # corroborated: do not cap.
        if name in lift:
            continue  # a runtime stop bound to this finding's call site (adapter.review).
        fired.append(name)
        cg = list(f.get("coverage_gaps") or [])
        note = f"anti-FP[{name}]: {why}"
        if note not in cg:
            cg.append(note)
        f["coverage_gaps"] = cg
    if fired:
        f["antifp_fired"] = fired
        # Force the finding to not-confirmed: strip any confirming bundle keys so the state model
        # cannot promote it past HYPOTHESIS on this weak signal.
        capped_bundle = dict(bundle)
        for k in ("reachable", "dataflow_complete", "control_absent", "runtime_observed"):
            capped_bundle[k] = False
        capped_bundle.setdefault("string_context", True)
        f["evidence_bundle"] = capped_bundle
        st.apply(f, None)
    return f
