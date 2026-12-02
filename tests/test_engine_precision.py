"""W25-5 engine precision: R1-33, R1-42, R2-25c, R2-25d, R2-08.

* R1-33: admission records which model-text fields its unsupported-claim filter shortened
  (`model_enrichment_filtered`), since the stored text no longer shows it.
* R1-42: a secret is shown with no character of its value: its length and, with the project
  key, its keyed fingerprint.
* R2-25c: "Password: must be at least 8 characters" is a UI message, not CWE-798.
* R2-25d: an ELF program-header table cut short is a coverage gap, not a failed audit.
* R2-08: graph function nodes are keyed by entry address; same-named functions do not merge.
"""
from __future__ import annotations

import re
import struct

import pytest

from benchmarks import synth
from reforge import cryptosec, hardening
from reforge.engine import intake
from reforge.session import Session

KEY = b"\x07" * 32


# --------------------------------------------------------------------------- R1-33
@pytest.fixture(params=["deterministic", "llm"])
def authority(request, monkeypatch):
    from reforge import config
    monkeypatch.setattr(config, "FINDING_AUTHORITY", request.param)
    return request.param


def _static(s):
    s.add_finding({"title": "Weak hash", "status": "HYPOTHESIS", "severity": "LOW",
                   "location": "FUN_00401000", "description": "MD5 import present."},
                  origin=intake.ORIGIN_STATIC, tool="static_analysis")


def test_a_filtered_model_note_is_recorded_at_admission(authority):
    s = Session("w255-note", "w255-note")
    _static(s)
    s.add_finding({"title": "Weak hash", "location": "FUN_00401000",
                   "description": "MD5 may be used for passwords. This is definitely "
                                  "exploitable in production.",
                   "recommendation": "Move to Argon2id."}, origin=intake.ORIGIN_LLM)
    f = s.findings[0]
    assert f["model_enrichment"]["description"] == "MD5 may be used for passwords."
    assert f[intake.FILTERED_FIELD] == ["description"]
    # A later note that rewrites the description without an unsupported claim clears its mark.
    s.add_finding({"title": "Weak hash", "location": "FUN_00401000",
                   "description": "MD5 may be used for a cache key."}, origin=intake.ORIGIN_LLM)
    assert intake.FILTERED_FIELD not in s.findings[0]


def test_a_note_dropped_whole_is_recorded_and_other_marks_are_kept(authority):
    s = Session("w255-note2", "w255-note2")
    _static(s)
    s.add_finding({"title": "Weak hash", "location": "FUN_00401000",
                   "impact": "This is definitely exploitable."}, origin=intake.ORIGIN_LLM)
    assert s.findings[0][intake.FILTERED_FIELD] == ["impact"]
    assert "impact" not in s.findings[0].get("model_enrichment", {})
    s.add_finding({"title": "Weak hash", "location": "FUN_00401000",
                   "recommendation": "Move to Argon2id."}, origin=intake.ORIGIN_LLM)
    assert s.findings[0][intake.FILTERED_FIELD] == ["impact"], "a field not rewritten keeps it"


def test_a_candidate_cannot_set_the_filter_record(authority):
    admitted, notes = intake.admit({"title": "x", intake.FILTERED_FIELD: ["description"]},
                                   origin=intake.ORIGIN_LLM)
    assert intake.FILTERED_FIELD not in admitted
    assert f"ignored bookkeeping field '{intake.FILTERED_FIELD}' supplied by the candidate" \
        in notes


def test_the_prose_only_path_records_a_filtered_description(monkeypatch):
    from reforge import config
    monkeypatch.setattr(config, "FINDING_AUTHORITY", "deterministic")
    s = Session("w255-prose", "w255-prose")
    s.add_finding({"title": "Overflow", "location": "FUN_00401000", "status": "HYPOTHESIS"},
                  origin=intake.ORIGIN_LLM)
    s.add_finding({"title": "Overflow", "location": "FUN_00401000",
                   "description": "The copy may overflow. It is definitely exploitable."},
                  origin=intake.ORIGIN_LLM)
    f = s.findings[0]
    assert f["description"] == "The copy may overflow."
    assert f[intake.FILTERED_FIELD] == ["description"]


def test_admit_legacy_carries_the_filter_record():
    stored = {"title": "Weak hash", "origin": "static_analysis", "location": "FUN_00401000",
              "model_enrichment": {"description": "MD5 may be used."},
              intake.FILTERED_FIELD: ["description"]}
    out = intake.admit_legacy(stored)
    assert out[intake.FILTERED_FIELD] == ["description"]
    assert not out.get("blocked_enrichment")


# --------------------------------------------------------------------------- R1-42
_SECRETS = {
    "password": b"Hunter2Hunter2",
    "conn": b"Sup3rS3cretPw!",
    "akia": b"AKIA" b"QWERTYUIOPASDFGH",
    "ghp": b"ghp_" b"abcdefghijklmnopqrstuvwxyz0123456789",
    "quoted": b"correct horse battery",
}
_IMAGE = (b"\x00\x00password=" + _SECRETS["password"] + b"\x00"
          b"Server=db01;Database=app;Uid=sa;Token=" b"tok3nV4lue;Pwd=" + _SECRETS["conn"]
          + b";\x00 " + _SECRETS["akia"] + b"\x00 " + _SECRETS["ghp"] + b"\x00"
          b'api_key="' + _SECRETS["quoted"] + b'"\x00'
          b"MD5_Init password=" b"Zz9Zz9Zz9\x00")


def _leaks(text: str, value: bytes) -> bool:
    """True when any 6-character run of the value's secret part appears in `text` (shorter runs
    occur in ReTrace's own words: "cret" in "secret")."""
    v = value.decode()
    for prefix in ("AKIA", "ghp_"):
        if v.startswith(prefix):
            v = v[len(prefix):]
    return any(v[i:i + 6] in text for i in range(len(v) - 5))


@pytest.mark.parametrize("fp_key", [None, KEY])
def test_no_character_of_a_secret_value_is_shown(fp_key):
    res = cryptosec.scan(_IMAGE, fp_key=fp_key)
    shown = res["text"] + "".join(
        str(f.get(k) or "") for f in res["findings"]
        for k in ("evidence", "description", "location", "title"))
    shown += "".join(str(s["evidence"]) + str(s["context"]) for s in res["secrets"])
    shown += "".join(str(w["context"]) for w in res["weak_crypto"])
    for name, value in _SECRETS.items():
        assert not _leaks(shown, value), name
    assert "tok3n" not in shown and "Zz9Zz9" not in shown
    lengths = {}
    for found in res["secrets"]:
        lengths.setdefault(found["type"], found["evidence"])
    if fp_key is None:
        assert lengths["Plaintext password"].startswith("password=<value withheld, 14 characters>")
    else:
        from reforge.redact import fingerprint
        assert fingerprint(_SECRETS["password"].decode(), fp_key) in \
            lengths["Plaintext password"]
    # A known non-secret format prefix is kept.
    assert lengths["AWS Access Key"].startswith("AKIA")


def test_the_mask_survives_a_redaction_pass():
    from reforge.redact import redact
    for fp_key in (None, KEY):
        masked = cryptosec.scan(b"password=" b"Hunter2Hunter2\x00", fp_key=fp_key)[
            "secrets"][0]["evidence"]
        assert redact(masked, profile="ingest", fp_key=fp_key) == masked
        assert redact(masked) == masked


def test_the_engine_secret_gate_keeps_no_value_character():
    from reforge.engine import secrets

    value = "Tr0ub4dor&3xyz"
    f = secrets.classify_secret({"value": value, "context": "assignment"}, fp_key=KEY)
    assert f["value_redacted"] == f"[REDACTED len={len(value)} {f['value_hash']}]"
    plain = secrets.classify_secret({"value": value, "context": "assignment"})
    assert plain["value_redacted"] == f"<value withheld, {len(value)} characters>"
    for out in (f, plain):
        assert not any(value[i:i + 3] in out["value_redacted"] for i in range(len(value) - 2))


# --------------------------------------------------------------------------- R2-25c
@pytest.mark.parametrize("data", [
    b"Password: must be at least 8 characters\x00",
    b"Password: Enter the password you were given\x00",
    b"api_key: missing from the configuration file\x00",
])
def test_an_unquoted_value_followed_by_prose_is_a_ui_message(data):
    assert cryptosec.scan(data)["secrets"] == []


@pytest.mark.parametrize("data, kind", [
    (b"user=svc_backup password=" b"Bkp#2024!x" b" mode=full\x00", "Plaintext password"),
    (b"password=" b"Bkp#2024!x" b"\x00", "Plaintext password"),
    (b"password: " b"Bkp#2024!x" b" (rotate monthly)\x00", "Plaintext password"),
    (b'Password="' b"must be at least" b'" next\x00', "Plaintext password"),
    (b"api_key=" b"abcdef0123456789" b" user: admin\x00", "API/secret key"),
])
def test_a_value_followed_by_a_pair_punctuation_or_nothing_is_still_found(data, kind):
    assert [s["type"] for s in cryptosec.scan(data)["secrets"]] == [kind]


def test_the_ui_message_lookahead_is_bounded():
    data = b"password=" b"abcd " + b"x" * 1_000_000 + b"\x00"
    import time
    t = time.process_time()
    cryptosec.scan(data)
    assert time.process_time() - t < 5


# --------------------------------------------------------------------------- R2-25d
def _elf(**kw) -> bytes:
    return synth.build_elf(synth.ELFSpec(pie=False, nx=False, relro=False, bind_now=False, **kw))


def test_a_program_header_table_cut_short_is_a_coverage_gap():
    res = hardening._audit_elf(_elf()[:122])
    assert "error" not in res
    assert [f["title"] for f in res["findings"]] == ["Missing mitigation: PIE"]
    assert [m["name"] for m in res["mitigations"]] == ["PIE"]
    assert res["coverage_gaps"] and "not wholly in the file" in res["coverage_gaps"][0]
    assert "Coverage gap:" in hardening.render(res)
    assert "All main mitigations are active" not in hardening.render(res)


def test_a_header_read_before_the_cut_still_decides():
    """GNU_STACK is the second header and GNU_RELRO the third: cut after the second, NX is known
    (an executable stack) and RELRO is not."""
    data = synth.build_elf(synth.ELFSpec(pie=False, nx=False, relro=True,
                                         bind_now=False))[:64 + 56 * 2 + 4]
    # Only p_type and p_flags (8 bytes) of a header are read: the second is whole here.
    assert hardening._audit_elf(data[:64 + 56 + 8])["mitigations"][0]["name"] == "NX (GNU_STACK)"
    res = hardening._audit_elf(data)
    titles = [f["title"] for f in res["findings"]]
    assert "Missing mitigation: NX (GNU_STACK)" in titles
    assert "Missing mitigation: RELRO" not in titles and res["coverage_gaps"]


@pytest.mark.parametrize("patch", ["entsize", "xnum", "far"])
def test_an_unreadable_table_never_fails_the_audit(patch):
    data = bytearray(_elf())
    if patch == "entsize":
        struct.pack_into("<H", data, 54, 8)              # e_phentsize too small for a header
    elif patch == "xnum":
        struct.pack_into("<H", data, 56, 0xFFFF)         # PN_XNUM: count in section 0
    else:
        struct.pack_into("<Q", data, 32, 0xFFFFFFFFFF)   # e_phoff far past the data
    res = hardening._audit_elf(bytes(data))
    assert "error" not in res and res["coverage_gaps"]
    assert [f["title"] for f in res["findings"]] == ["Missing mitigation: PIE"]


def test_a_whole_table_is_audited_as_before():
    res = hardening._audit_elf(_elf())
    assert "coverage_gaps" not in res
    assert {f["title"] for f in res["findings"]} >= {"Missing mitigation: NX (GNU_STACK)",
                                                     "Missing mitigation: RELRO"}


def test_a_short_elf_header_is_an_error_not_a_crash():
    assert hardening._audit_elf(b"\x7fELF\x02\x01" + b"\x00" * 20)["error"].startswith(
        "truncated ELF")


# --------------------------------------------------------------------------- R2-08
def _graph():
    from reforge import evidence_graph as eg
    return eg, eg.EvidenceGraph(path=":memory:")


def test_same_named_functions_at_different_entries_are_two_nodes():
    eg, g = _graph()
    g.record_callsites("", [
        {"sink": "memcpy", "callsite": "0x401234", "function": "Parser::read",
         "function_entry": "0x401200"},
        {"sink": "memcpy", "callsite": "0x402234", "function": "Parser::read",
         "function_entry": "0x402200"},
    ])
    srcs = {e["src"] for e in g.query_edges("FUNCTION_CALLS_IMPORT")}
    assert srcs == {eg.nid("function", "0x401200"), eg.nid("function", "0x402200")}
    assert g.get_node(eg.nid("function", "0x401200"))["label"] == "Parser::read"


def test_a_named_function_without_an_entry_is_never_merged_by_name():
    eg, g = _graph()
    g.record_callsites("", [
        {"sink": "memcpy", "callsite": "0x401234", "function": "parse"},
        {"sink": "memcpy", "callsite": "0x409234", "function": "parse"},
    ])
    srcs = {e["src"] for e in g.query_edges("FUNCTION_CALLS_IMPORT")}
    assert srcs == {eg.nid("function", "parse@0x401234"), eg.nid("function", "parse@0x409234")}


def test_a_ghidra_name_is_keyed_by_the_entry_it_encodes():
    eg, g = _graph()
    g.record_callsites("", [
        {"sink": "memcpy", "callsite": "0x401234", "function": "FUN_00401200"},
        {"sink": "memcpy", "callsite": "0x401260", "function": "FUN_00401200"},
    ])
    edge = next(e for e in g.query_edges("FUNCTION_CALLS_IMPORT"))
    assert edge["src"] == eg.nid("function", "0x401200")
    assert edge["attrs"]["callsites"] == ["0x401234", "0x401260"]
    assert re.fullmatch(r"0x[0-9a-f]+", eg.function_key("thunk_FUN_00401200"))
