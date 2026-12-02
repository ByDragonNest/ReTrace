"""W25-5 engine precision: R1-33, R1-42, R2-25c, R2-25d, R2-08.

* R1-33: admission records which model-text fields its unsupported-claim filter shortened
  (`model_enrichment_filtered`), since the stored text no longer shows it.
* R1-42: a secret is shown with no character of its value: its length and, with the project
  key, its keyed fingerprint.
* R2-25c: "Password: must be at least 8 characters" is a UI message, not CWE-798.
* R2-25d: an ELF program-header table cut short is a coverage gap, not a failed audit.
* R2-08: graph function nodes are keyed by entry address when known, else by name; a version
  diff matches named functions by name.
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


@pytest.mark.parametrize("data", [
    b"password=" b"Bkp#2024!x" b" now\x00",
    b"user=sa password=" b"Secret123" b" host db01\x00",
    b"Default password: " b"admin1" b" for user\x00",
])
def test_a_value_with_a_digit_or_symbol_is_a_credential_whatever_follows(data):
    """S2 (fix round 1): only an all-letter value can be the first word of a UI message."""
    assert [s["type"] for s in cryptosec.scan(data)["secrets"]] == ["Plaintext password"]


def test_an_all_letter_value_followed_by_words_is_the_documented_cost():
    assert cryptosec.scan(b"Password: " b"letmein" b" now\x00")["secrets"] == []


# --------------------------------------------------------------------------- R1-42 fix round 1
@pytest.mark.parametrize("token", [b"Bearer " b"abcdefghijklmnop12345",
                                   b"AKIA" b"QWERTYUIOPASDFGH",
                                   b"ghp_" b"abcdefghijklmnopqrstuvwxyz0123456789",
                                   b"eyJ" b"hbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlMTIz"])
def test_a_tokens_mask_is_the_one_ingest_writes(token):
    """N1: the format prefix is shown, and the length and fingerprint are of the whole token,
    as the ingest redaction writes them into evidence."""
    from reforge.redact import redact
    masked = cryptosec.scan(b"\x00" + token + b"\x00", fp_key=KEY)["secrets"][0]["evidence"]
    assert masked == redact(token.decode(), profile="ingest", fp_key=KEY)


def test_mask_value_counts_like_the_redaction():
    """N5: a value with surrounding spaces has the same length and digest in both."""
    from reforge.engine import secrets
    from reforge.redact import fingerprint
    for value in ("Hunter2Hunter2", " padded secret "):
        assert secrets.mask_value(value, KEY) == fingerprint(value, KEY)


_CONN_POCS = {
    "second key in a value": (b"\x00Server=db1;Uid=app Password=" b"hunter2X" b";Pwd="
                              b"x1yz" b";\x00", [b"hunter2X", b"x1yz"]),
    "secret in the server part": (b"\x00Server=tcp:db,1433 secret=" b"S3cr3tValue" b";Pwd="
                                  b"abcd1234" b";\x00", [b"S3cr3tValue", b"abcd1234"]),
    "user/pass@ in the source": (b"\x00Data Source=scott/" b"T1gerPass99" b"@orcl;Pwd="
                                 b"abcd1234" b";\x00", [b"T1gerPass99", b"abcd1234"]),
    "nested properties": (b'\x00Data Source=c:\\x.xls;Extended Properties="Excel 8.0;'
                          b"Password=" b"Nest3dPw" b'";Pwd=' b"abcd1234" b";\x00",
                          [b"Nest3dPw", b"abcd1234"]),
    "account key": (b"\x00Server=db1;AccountKey=" b"Zx9Qw8Er7Ty6Ui5" b";Pwd=" b"abcd1234"
                    b";\x00", [b"Zx9Qw8Er7Ty6Ui5", b"abcd1234"]),
    # Fix round 2 (N3): allow-listed keys whose value has a credential shape.
    "user/pass in User Id": (b"\x00Server=db;User Id=scott/" b"T1gerPass" b";Pwd=" b"abcd1234"
                             b";\x00", [b"T1gerPass"]),
    "second token in Uid": (b"\x00Server=db;Uid=sa " b"S3cr3tV4l" b";Pwd=" b"abcd1234" b";\x00",
                            [b"S3cr3tV4l"]),
    "tab in Uid": (b"\x00Server=db;Uid=sa\t" b"S3cr3tV4l" b";Pwd=" b"abcd1234" b";\x00",
                   [b"S3cr3tV4l"]),
    "colon in Database": (b"\x00Server=db;Database=prod:" b"S3cr3tV4l" b";Pwd=" b"abcd1234"
                          b";\x00", [b"S3cr3tV4l"]),
    "free text Application Name": (b"\x00Server=db;Application Name=" b"S3cr3tV4l" b";Pwd="
                                   b"abcd1234" b";\x00", [b"S3cr3tV4l"]),
    "second token in Server": (b"\x00Server=h,1433 " b"Kp4ssW0rd" b";Pwd=" b"abcd1234" b";\x00",
                               [b"Kp4ssW0rd"]),
    "url with password": (b"\x00Server=postgres://u:" b"S3cr3tV4l" b"@h:5432/db;Pwd=" b"abcd1234"
                          b";\x00", [b"S3cr3tV4l"]),
}


@pytest.mark.parametrize("name", sorted(_CONN_POCS))
@pytest.mark.parametrize("fp_key", [None, KEY])
def test_a_connection_string_shows_no_secret(name, fp_key):
    """M2: every pair value is masked except an allow-list of non-secret keys; a `user/pass@`
    in the server part is masked; the ingest redaction runs over the whole as a backstop."""
    data, values = _CONN_POCS[name]
    res = cryptosec.scan(data, fp_key=fp_key)
    shown = "".join(str(f.get(k) or "") for f in res["findings"]
                    for k in ("evidence", "description")) + res["text"]
    for value in values:
        assert value.decode() not in shown, (name, value)
    conn = [s for s in res["secrets"] if s["type"] == "Connection string"]
    # A tab is a control byte: it ends the C string the connection-string rule reads.
    assert conn or name == "tab in Uid", name


def test_a_connection_strings_non_secret_parts_stay_readable():
    data = (b"\x00Driver={SQL Server};Server=db01.billing.local;Database=Billing;"
            b"Uid=svc_billing;Pwd=" b"Tr0ub4dor&3x" b";\x00")
    conn = cryptosec.scan(data)["secrets"][0]["evidence"]
    assert conn == ("Server=db01.billing.local;Database=Billing;Uid=svc_billing;"
                    "Pwd=<value withheld, 12 characters>")


def test_a_weak_crypto_window_never_starts_inside_a_key():
    """L1: a window cut 40 bytes before the API name used to start at `ntKey=<value>`, which
    the redaction does not read as a key; it now starts at the pair boundary."""
    data = (b"\x00DefaultEndpointsProtocol=https;AccountName=acct;AccountKey=" b"Zx9Qw8Er7Ty6Ui5"
            b";Suffix=core.windows.net MD5_Init\x00")
    for fp_key in (None, KEY):
        ctx = cryptosec.scan(data, fp_key=fp_key)["weak_crypto"][0]["context"]
        assert "Zx9Qw8" not in ctx and "AccountKey=" in ctx and "MD5_Init" in ctx


def test_a_weak_crypto_window_stays_in_its_c_string():
    data = b"\x00" + b"ghp_" b"abcdefghijklmnopqrstuvwxyz0123456789" + b"\x00MD5_Init\x00"
    ctx = cryptosec.scan(data)["weak_crypto"][0]["context"]
    assert ctx == "\u2026MD5_Init\u2026"


# --------------------------------------------------------------------------- R2-25d
def _elf(**kw) -> bytes:
    return synth.build_elf(synth.ELFSpec(pie=False, nx=False, relro=False, bind_now=False, **kw))


def test_a_program_header_table_cut_short_is_a_coverage_gap():
    res = hardening._audit_elf(_elf()[:122])
    assert "error" not in res
    assert [f["title"] for f in res["findings"]] == ["Missing mitigation: PIE"]
    assert [m["name"] for m in res["mitigations"]] == ["PIE"]
    assert len(res["coverage_gaps"]) == 2, "an unread table and a cut file"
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


@pytest.mark.parametrize("patch", ["entsize", "xnum"])
def test_an_unusable_table_in_a_whole_file_still_scans_the_symbols(patch):
    """L6: a table that cannot be read (a bad entry size, extended numbering) in a whole file
    leaves NX and RELRO unknown, but the canary and FORTIFY symbols are still looked for."""
    data = bytearray(_elf())
    if patch == "entsize":
        struct.pack_into("<H", data, 54, 8)              # e_phentsize too small for a header
    else:
        struct.pack_into("<H", data, 56, 0xFFFF)         # PN_XNUM: count in section 0
    res = hardening._audit_elf(bytes(data))
    assert "error" not in res and len(res["coverage_gaps"]) == 1
    assert [f["title"] for f in res["findings"]] == [
        "Missing mitigation: PIE", "Missing mitigation: Stack canary",
        "Missing mitigation: FORTIFY_SOURCE"]


@pytest.mark.parametrize("patch", ["phoff", "load"])
def test_a_file_shorter_than_its_headers_say_is_cut(patch):
    """S4: a program header or a PT_LOAD segment past the end of the data means the file is cut:
    a missing symbol may be in the part that is gone."""
    data = bytearray(_elf())
    if patch == "phoff":
        struct.pack_into("<Q", data, 32, 0xFFFFFFFFFF)   # e_phoff far past the data
    else:
        struct.pack_into("<Q", data, 64 + 32, len(data) + 1)   # PT_LOAD p_filesz
    res = hardening._audit_elf(bytes(data))
    titles = [f["title"] for f in res["findings"]]
    assert "Missing mitigation: Stack canary" not in titles
    assert "Missing mitigation: FORTIFY_SOURCE" not in titles
    assert any("shorter than its program headers say" in gap for gap in res["coverage_gaps"])


def test_a_bogus_section_header_offset_does_not_hide_missing_mitigations():
    """Fix round 2 (N4): the loader ignores section headers, so an e_shoff past the end of a
    loadable file is not a cut file: the missing canary and FORTIFY are still reported."""
    data = bytearray(_elf())
    struct.pack_into("<Q", data, 40, 0xFFFFFF)            # e_shoff far past the data
    struct.pack_into("<HH", data, 58, 64, 4)
    res = hardening._audit_elf(bytes(data))
    titles = [f["title"] for f in res["findings"]]
    assert "Missing mitigation: Stack canary" in titles
    assert "Missing mitigation: FORTIFY_SOURCE" in titles
    assert "coverage_gaps" not in res


def test_symbols_in_a_cut_file_are_still_found_when_present():
    full = _elf(strings=b"__stack_chk_fail\x00__memcpy_chk\x00" + b"\x00" * 32)
    res = hardening._audit_elf(full[:-16])
    names = {m["name"]: m["present"] for m in res["mitigations"]}
    assert names["Stack canary"] is True and names["FORTIFY_SOURCE"] is True


def test_the_cut_symbols_fixture_reports_nothing():
    from benchmarks import corpus
    fx = {f.name: f for f in corpus.fixtures()}["malformed_cut_elf_symbols"]
    res = hardening._audit_elf(fx.build())
    assert res["findings"] == [] and res["coverage_gaps"]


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


def test_same_named_functions_at_known_entries_are_two_nodes():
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


def test_a_named_function_without_an_entry_is_keyed_by_its_name():
    eg, g = _graph()
    g.record_callsites("", [
        {"sink": "memcpy", "callsite": "0x401234", "function": "parse"},
        {"sink": "memcpy", "callsite": "0x401260", "function": "parse"},
    ])
    edges = g.query_edges("FUNCTION_CALLS_IMPORT")
    assert [e["src"] for e in edges] == [eg.nid("function", "parse")]
    assert edges[0]["attrs"]["callsites"] == ["0x401234", "0x401260"]


def test_a_ghidra_name_is_keyed_by_the_entry_it_encodes():
    eg, g = _graph()
    g.record_callsites("", [
        {"sink": "memcpy", "callsite": "0x401234", "function": "FUN_00401200"},
        {"sink": "memcpy", "callsite": "0x401260", "function": "FUN_00401200"},
    ])
    edge = next(e for e in g.query_edges("FUNCTION_CALLS_IMPORT"))
    assert edge["src"] == eg.nid("function", "0x401200")
    assert edge["attrs"]["callsites"] == ["0x401234", "0x401260"]
    assert eg.function_key("thunk_FUN_00401200") == "0x401200"
    assert eg.function_entry("Session::close") == ""


def test_located_rows_carry_the_entry_ghidra_gives():
    """Realistic GhidraMCP xref lines: a FUN_ caller carries its entry, a named one none."""
    from reforge import xref_enrich as xe

    text = "\n".join(["From 00401234 in FUN_00401200 [UNCONDITIONAL_CALL]",
                      "From 00402244 in Parser::read [UNCONDITIONAL_CALL]",
                      "From 00405000 in memcpy [UNCONDITIONAL_JUMP]"])
    sites = xe._parse_xrefs(text, "memcpy")[0]
    assert [(s["function"], s["callsite"]) for s in sites] == [
        ("FUN_00401200", "0x401234"), ("Parser::read", "0x402244")]
    from reforge import evidence_graph as eg
    assert [eg.function_entry(s["function"]) for s in sites] == ["0x401200", ""]


def test_a_version_diff_matches_named_functions_by_name():
    """A named function whose entry moved between builds is the same function, not a removal and
    an addition; FUN_ nodes (named by address) still compare by id."""
    from reforge import graph_diff

    eg, a = _graph()
    _eg, b = _graph()
    a.record_callsites("", [{"sink": "memcpy", "callsite": "0x401234", "function": "Parser::read",
                             "function_entry": "0x401200"},
                            {"sink": "strcpy", "callsite": "0x401534", "function": "FUN_00401500"}])
    b.record_callsites("", [{"sink": "memcpy", "callsite": "0x409234", "function": "Parser::read",
                             "function_entry": "0x409200"},
                            {"sink": "strcpy", "callsite": "0x409534", "function": "FUN_00409500"}])
    d = graph_diff.diff_objects(a, b)
    fn = d["by_type"].get("function", {})
    assert [x["label"] for x in fn.get("added", [])] == ["FUN_00409500"]
    assert [x["label"] for x in fn.get("removed", [])] == ["FUN_00401500"]
    assert not [e for e in d["edges"]["added"] if e["dst"] == eg.nid("sink", "memcpy")]
