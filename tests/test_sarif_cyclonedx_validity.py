"""SARIF 2.1.0 and CycloneDX 1.5 exports that validate and do not upgrade claims (W3-6).

Every test reads the RENDERED export (`sbom_sarif.to_sarif`, `to_cyclonedx`,
`cyclonedx_from_session`) built from findings admitted through `Session.add_finding` ->
`intake.admit()`, and validates it against the official schemas vendored in
`tests/fixtures/schemas/` (offline; see the README there for sources and licences).

Source: docs/proposals/2026-11-26-reporting-sarif-cyclonedx-validity.md, backlog R1-23.
"""
from __future__ import annotations

import hashlib
import json
import re
import urllib.parse
from datetime import datetime
from pathlib import Path

import jsonschema
import pytest
from referencing import Registry, Resource

import reforge
from reforge import config, evidence, report_pt, sbom_sarif
from reforge.engine import intake
from reforge.session import Session

SCHEMAS = Path(__file__).parent / "fixtures" / "schemas"
#: SHA-256 of each vendored schema, as recorded in tests/fixtures/schemas/README.md.
PINNED = {
    "sarif-schema-2.1.0.json": "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e",
    "bom-1.5.schema.json": "067f7824b08653839ea050ae9e09ca48375eadc2652b0e2a299476e7db90335b",
    "spdx.schema.json": "4f6e2b05c05d26a4f2dc5879fbc2fca94b0a28db46289d0c51345621b71cfbfc",
    "jsf-0.82.schema.json": "8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae",
}


# =========================================================================== validators
_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_DATE_TIME = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$")


def _format_checker() -> jsonschema.FormatChecker:
    """jsonschema's checkers plus the URI and date-time formats the two schemas use (jsonschema
    checks those only with optional packages that are not dependencies)."""
    fc = jsonschema.FormatChecker()

    def ref_ok(value: object) -> bool:
        if not isinstance(value, str):
            return True
        if any(ch.isspace() or ch == "\\" or ord(ch) < 0x20 for ch in value):
            return False
        head = value.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        return ":" not in head or bool(_SCHEME.match(value))

    @fc.checks("uri")
    def _uri(value: object) -> bool:
        return not isinstance(value, str) or (bool(_SCHEME.match(value)) and ref_ok(value))

    fc.checks("uri-reference")(ref_ok)
    fc.checks("iri-reference")(ref_ok)

    @fc.checks("date-time", raises=ValueError)
    def _dt(value: object) -> bool:
        if not isinstance(value, str):
            return True
        if not _DATE_TIME.match(value):
            return False
        datetime.fromisoformat(value.replace("Z", "+00:00"))
        return True

    return fc


def _load(name: str) -> dict:
    return json.loads((SCHEMAS / name).read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def sarif_validator():
    schema = _load("sarif-schema-2.1.0.json")
    jsonschema.Draft4Validator.check_schema(schema)
    return jsonschema.Draft4Validator(schema, format_checker=_format_checker())


@pytest.fixture(scope="module")
def cdx_validator():
    schema = _load("bom-1.5.schema.json")
    registry = Registry().with_resources(
        (s["$id"], Resource.from_contents(s))
        for s in (_load("spdx.schema.json"), _load("jsf-0.82.schema.json")))
    jsonschema.Draft7Validator.check_schema(schema)
    return jsonschema.Draft7Validator(schema, registry=registry, format_checker=_format_checker())


def _errors(validator, doc) -> list:
    return [f"{list(e.absolute_path)}: {e.message[:300]}" for e in validator.iter_errors(doc)]


@pytest.fixture(params=["deterministic", "llm"])
def authority(request, monkeypatch):
    monkeypatch.setattr(config, "FINDING_AUTHORITY", request.param)
    return request.param


# =========================================================================== fixtures
X64DBG_HIT = ('{\n  "debuggee": {"state": "paused", "pid": 4242, "image": null},\n  "breakpoint": "0x00401500",\n  "hit": true,\n  "stopped_at": "0x00401500",\n'
              '  "arguments": [\n    {"index": 1, "value": "0x19ff40"}\n  ]\n}')
FULL_VECTOR = "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
LINK = "[open the fix](https://evil.example/x)"


def _session(**profile):
    s = Session("w36", "w36")
    s.target_profile = {"file": "svc.exe", "sha256": "b" * 64, "md5": "c" * 32, "size": 4096,
                        **profile}
    ghidra = s.add_evidence(evidence.make(
        "ghidra", "decompiled parse_args", "strcpy(buf, argv[1]);",
        tool_name="ghidra__decompile_function", location={"module": "svc.exe", "rva": "0x1400"}))
    x64 = s.add_evidence(evidence.make("x64dbg", "overflow reproduced", X64DBG_HIT,
                                       tool_name="x64dbg__BreakAndInspect"))
    return s, ghidra, x64


def _dynamic_confirmed(s, x64, title="Format string in log_msg", severity="HIGH", **extra):
    s.add_finding({"title": title, "status": "CONFIRMED_DYNAMIC", "severity": severity,
                   "cwe": "CWE-134", "location": "FUN_00401500", "evidence_refs": [x64],
                   "evidence_source": "x64dbg", "description": "printf(user) hit at runtime.",
                   **extra}, origin=intake.ORIGIN_DYNAMIC, tool="x64dbg")


def _model_confirmed(s, ghidra, **extra):
    """The AI model's CONFIRMED_STATIC on a static tool record: the engine allows HYPOTHESIS,
    so the view gates it (deterministic) or keeps it with a disagreement (LLM-first)."""
    fields = {"title": "Stack buffer overflow in parse_args", "status": "CONFIRMED_STATIC",
              "severity": "HIGH", "cwe": "CWE-121", "location": "svc.exe+0x1400",
              "evidence_refs": [ghidra], "description": "argv[1] is copied to a stack buffer.",
              "cvss_vector": FULL_VECTOR}
    fields.update(extra)
    s.add_finding(fields, origin=intake.ORIGIN_LLM, tool="llm:add_finding")


def _lead(s, **extra):
    """The sample session's 0.13-confidence lead: a CRITICAL claim on an import-table entry."""
    s.add_finding({"title": "Command execution sink reachable", "status": "INDICATOR",
                   "severity": "CRITICAL", "cwe": "CWE-78", "location": "FUN_00401700",
                   "evidence": "CreateProcessA present in the import table", **extra},
                  origin=intake.ORIGIN_STATIC, tool="static_analysis")


def _refuted(s):
    s.add_finding({"title": "Hardcoded password in strings", "status": "REJECTED",
                   "severity": "HIGH", "location": "FUN_00409000",
                   "description": "Turned out to be a UI label."},
                  origin=intake.ORIGIN_HUMAN, tool="analyst:ed")


def _observation(s):
    s.add_finding({"title": "Missing mitigation: DEP", "status": "OBSERVATION", "severity": "LOW",
                   "vuln_type": "hardening", "location": "PE headers"},
                  origin=intake.ORIGIN_STATIC)


def _mixed(s, g, x):
    _dynamic_confirmed(s, x)
    _model_confirmed(s, g)
    _lead(s)
    _refuted(s)
    _observation(s)


def _run(doc) -> dict:
    [run] = doc["runs"]
    return run


def _by_title(run, title):
    return next(r for r in run["results"] if f": {title}" in r["message"]["text"])


def _walk(node):
    if isinstance(node, dict):
        yield node
        for v in node.values():
            yield from _walk(v)
    elif isinstance(node, list):
        for v in node:
            yield from _walk(v)


# =========================================================================== the schemas
def test_the_vendored_schemas_are_the_published_files():
    for name, digest in PINNED.items():
        assert hashlib.sha256((SCHEMAS / name).read_bytes()).hexdigest() == digest, name
    readme = (SCHEMAS / "README.md").read_text(encoding="utf-8")
    for name, digest in PINNED.items():
        assert f"`{name}`" in readme and digest in readme, name
    licence = (SCHEMAS / "LICENSE-CycloneDX.txt").read_text(encoding="utf-8")
    assert "Apache License" in licence and "Version 2.0, January 2004" in licence
    assert "Copyright OWASP Foundation" in licence
    assert "Copyright © OASIS Open" in readme, "the notice OASIS requires on copies"


def test_the_validators_reject_what_the_old_export_wrote(sarif_validator, cdx_validator):
    """The checks are real: the pre-W3-6 shapes fail them."""
    s, g, x = _session()
    _dynamic_confirmed(s, x)
    doc = sbom_sarif.to_sarif(s)
    loc = _run(doc)["results"][0]["locations"][0]
    loc["physicalLocation"]["region"] = {"snippet": {"text": "svc.exe+0x12a40"}}
    assert _errors(sarif_validator, doc), "a region with only a snippet is invalid"
    doc = sbom_sarif.to_sarif(s)
    _run(doc)["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] = \
        "C:\\Users\\client\\svc.exe"
    assert _errors(sarif_validator, doc), "a Windows path is not a URI reference"
    bom = sbom_sarif.to_cyclonedx([{"library": "zlib", "version": "1.2.8"}])
    bom["components"][0]["type"] = "lib"
    assert _errors(cdx_validator, bom)


# =========================================================================== SARIF validity
def test_sarif_of_a_mixed_session_validates(authority, sarif_validator):
    s, g, x = _session()
    _mixed(s, g, x)
    doc = sbom_sarif.to_sarif(s)
    assert _errors(sarif_validator, doc) == []
    assert doc["version"] == "2.1.0"
    assert doc["$schema"] == sbom_sarif.SARIF_SCHEMA
    assert len(_run(doc)["results"]) == 4


def test_sarif_of_an_empty_project_validates(sarif_validator):
    s = Session("w36e", "w36e")
    doc = sbom_sarif.to_sarif(s)
    assert _errors(sarif_validator, doc) == []
    assert _run(doc)["results"] == [] and _run(doc)["tool"]["driver"]["rules"] == []
    assert _run(doc)["artifacts"][0]["location"]["uri"] == "binary"


def test_no_region_is_invented_and_the_address_is_a_logical_location(authority):
    s, g, x = _session()
    _mixed(s, g, x)
    run = _run(sbom_sarif.to_sarif(s))
    assert not any("region" in n for n in _walk(run)), "no region without a byte offset"
    res = _by_title(run, "Format string in log_msg")
    [logical] = res["locations"][0]["logicalLocations"]
    assert logical == {"fullyQualifiedName": "FUN_00401500", "name": "FUN_00401500",
                       "kind": "function"}
    assert res["properties"]["location"] == "FUN_00401500"


# =========================================================================== claims not upgraded
def test_an_unconfirmed_lead_is_a_review_result_with_no_severity_rating(authority):
    """R1-23: the sample's INDICATOR (import-table evidence, claimed CRITICAL) used to export as
    `level: error` with security-severity 8.0, which GitHub shows as High."""
    s, g, x = _session()
    _lead(s)
    run = _run(sbom_sarif.to_sarif(s))
    res = _by_title(run, "Command execution sink reachable")
    assert res["kind"] == "review" and res["level"] == "none"
    assert "security-severity" not in res["properties"]
    rule = run["tool"]["driver"]["rules"][res["ruleIndex"]]
    assert rule["id"] == res["ruleId"] == "CWE-78/unconfirmed-lead"
    assert "security-severity" not in rule["properties"]
    assert rule["defaultConfiguration"]["level"] == "none"
    p = res["properties"]
    assert p["bucket"] == "unconfirmed" and p["confirmed_severity"] is None
    assert p["potential_severity"] == "CRITICAL"
    assert p["severity_basis"] == "claimed by the finding's writer; not demonstrated"
    assert p["cvss"]["score"] is None and p["cvss"]["vector"] is None
    assert res["message"]["text"].startswith(
        "Unconfirmed lead, not demonstrated (potential severity as claimed: Critical): ")


def test_every_non_fail_result_has_level_none_as_sarif_requires(authority):
    """SARIF 2.1.0 §3.27.10: if kind is not "fail", level SHALL be "none"."""
    s, g, x = _session()
    _mixed(s, g, x)
    run = _run(sbom_sarif.to_sarif(s))
    kinds = {r["kind"] for r in run["results"]}
    assert kinds == {"fail", "review", "informational"}
    for r in run["results"]:
        if r["kind"] != "fail":
            assert r["level"] == "none", r["ruleId"]
            assert "security-severity" not in r["properties"]
            assert "security-severity" not in run["tool"]["driver"]["rules"][r["ruleIndex"]][
                "properties"]
        else:
            assert r["level"] in ("error", "warning", "note")


def test_a_lead_never_shares_a_rule_with_a_confirmed_finding_of_the_same_cwe(authority):
    """GitHub reads security-severity from the rule: a shared CWE rule would rate the lead."""
    s, g, x = _session()
    _dynamic_confirmed(s, x, title="Command injection in run_cmd", severity="CRITICAL",
                       cwe="CWE-78")
    _lead(s)
    run = _run(sbom_sarif.to_sarif(s))
    conf = _by_title(run, "Command injection in run_cmd")
    lead = _by_title(run, "Command execution sink reachable")
    assert conf["ruleId"] == "CWE-78/confirmed-critical"
    assert lead["ruleId"] == "CWE-78/unconfirmed-lead"
    rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    assert rules["CWE-78/confirmed-critical"]["properties"]["security-severity"] == "9.5"
    assert "security-severity" not in rules["CWE-78/unconfirmed-lead"]["properties"]
    assert rules["CWE-78/confirmed-critical"]["properties"]["tags"] == [
        "security", "retrace/confirmed", "external/cwe/cwe-078"]
    assert rules["CWE-78/unconfirmed-lead"]["properties"]["tags"] == [
        "security", "retrace/unconfirmed-lead", "external/cwe/cwe-078"]


def test_confirmed_findings_of_one_cwe_and_different_severities_have_their_own_rules(authority):
    s, g, x = _session()
    _dynamic_confirmed(s, x, title="Format string in log_msg", severity="HIGH")
    _dynamic_confirmed(s, x, title="Format string in trace_msg", severity="LOW",
                       location="FUN_00401900")
    run = _run(sbom_sarif.to_sarif(s))
    rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    assert rules["CWE-134/confirmed-high"]["properties"]["security-severity"] == "8.0"
    assert rules["CWE-134/confirmed-low"]["properties"]["security-severity"] == "3.0"
    for rule in rules.values():
        assert "Format string" not in json.dumps(rule), "rule text is ReTrace's, not a finding's"
    low = _by_title(run, "Format string in trace_msg")
    assert (low["kind"], low["level"], low["properties"]["confirmed_severity"]) == \
        ("fail", "note", "LOW")


def test_a_confirmed_informational_finding_gets_no_security_severity():
    """Every security-severity number reads as at least Low."""
    s, g, x = _session()
    _dynamic_confirmed(s, x, severity="INFO")
    run = _run(sbom_sarif.to_sarif(s))
    [res] = run["results"]
    assert (res["kind"], res["level"]) == ("fail", "note")
    assert "security-severity" not in res["properties"]
    assert "security-severity" not in run["tool"]["driver"]["rules"][0]["properties"]


def test_a_refuted_hypothesis_is_not_a_result_but_is_listed(authority):
    s, g, x = _session()
    _mixed(s, g, x)
    doc = sbom_sarif.to_sarif(s)
    run = _run(doc)
    assert "Hardcoded password" not in json.dumps(run["results"])
    assert "Hardcoded password" not in json.dumps(run["tool"])
    [refuted] = run["properties"]["refuted_hypotheses"]
    rv = report_pt.report_view(s)
    assert refuted["finding_id"] == rv["refuted"][0]["id"]
    assert refuted["title"] == "Hardcoded password in strings"
    assert refuted["report_section"] == "7C.1"
    assert run["properties"]["counts"]["refuted"] == 1


def test_the_model_confirmation_follows_the_view_and_shows_the_engine_disagreement(authority):
    s, g, x = _session()
    _model_confirmed(s, g)
    run = _run(sbom_sarif.to_sarif(s))
    [res] = run["results"]
    p = res["properties"]
    assert p["written_by_the_ai_model"] is True and p["origin"] == "llm"
    assert p["declared_status"] == "CONFIRMED_STATIC"
    if authority == "deterministic":
        # Gated to what the evidence supports: a lead, with no score or rating.
        assert (res["kind"], res["level"]) == ("review", "none")
        assert res["ruleId"] == "CWE-121/unconfirmed-lead"
        assert p["reported_status"] == "HYPOTHESIS"
        assert p["cvss"]["score"] is None
        assert p["deterministic_review"]["applied"] is True
    else:
        # LLM-first keeps the model's status, as the report does, and says the engine
        # disagrees in the rule, the tags and the message itself.
        assert (res["kind"], res["level"]) == ("fail", "error")
        assert res["ruleId"] == "CWE-121/confirmed-contested-high"
        rule = run["tool"]["driver"]["rules"][res["ruleIndex"]]
        assert "retrace/engine-disagrees" in rule["properties"]["tags"]
        assert "the deterministic engine disagrees" in rule["shortDescription"]["text"]
        assert p["deterministic_review"]["agrees"] is False
        assert p["deterministic_review"]["engine_status"] == "HYPOTHESIS"
        assert ("The deterministic engine disagrees: it would allow at most HYPOTHESIS (call "
                "site found but source->sink incomplete; proposal CONFIRMED_STATIC exceeds "
                "evidence ceiling HYPOTHESIS). The status CONFIRMED_STATIC is kept as declared "
                "by the AI model (LLM-first); it needs an analyst's review."
                ) in res["message"]["text"]
        assert run["properties"]["engine_disagreements"] == [p["finding_id"]]
        # The model's vector is the report's, labelled as the model's.
        assert p["cvss"]["source"] == "model-authored" and p["cvss"]["score"] == 8.4
        assert p["security-severity"] == "8.4"


def test_security_severity_on_a_result_is_the_cvss_score_only_inside_the_confirmed_band(
        monkeypatch):
    """The score is used when it reads as the finding's own severity; otherwise the band value,
    so the consumer never shows a severity the report does not."""
    monkeypatch.setattr(config, "FINDING_AUTHORITY", "llm")
    s, g, x = _session()
    _model_confirmed(s, g, severity="MEDIUM")          # vector scores 8.4 (High)
    [res] = _run(sbom_sarif.to_sarif(s))["results"]
    assert res["properties"]["cvss"]["score"] == 8.4
    assert res["properties"]["security-severity"] == "5.0"
    assert res["level"] == "warning"


# =========================================================================== identity
def test_fingerprints_are_the_finding_ids_and_stable_across_runs(authority):
    def build():
        s, g, x = _session()
        _mixed(s, g, x)
        return s, sbom_sarif.to_sarif(s)

    s1, a = build()
    s2, b = build()
    fa = [r["partialFingerprints"] for r in _run(a)["results"]]
    fb = [r["partialFingerprints"] for r in _run(b)["results"]]
    assert fa == fb
    assert [r["correlationGuid"] for r in _run(a)["results"]] == \
        [r["correlationGuid"] for r in _run(b)["results"]]
    ids = [f[sbom_sarif.FINGERPRINT_KEY] for f in fa]
    assert len(set(ids)) == len(ids) and all(re.fullmatch(r"F-[0-9a-f]{12}", i) for i in ids)
    rv = report_pt.report_view(s1)
    assert set(ids) == {f["id"] for b in ("confirmed", "unconfirmed", "observations")
                        for f in rv[b]}
    for r in _run(a)["results"]:
        assert r["properties"]["finding_id"] == r["partialFingerprints"][sbom_sarif.FINGERPRINT_KEY]


def test_tool_version_and_uris_are_real(authority):
    s, g, x = _session()
    _mixed(s, g, x)
    driver = _run(sbom_sarif.to_sarif(s))["tool"]["driver"]
    assert driver["version"] == reforge.__version__
    assert "informationUri" not in driver, "no placeholder URL"
    for rule in driver["rules"]:
        if rule["id"].startswith("CWE-"):
            num = rule["id"].split("/")[0][4:]
            assert rule["helpUri"] == f"https://cwe.mitre.org/data/definitions/{num}.html"
        else:
            assert "helpUri" not in rule, "no empty helpUri"


def test_the_artifact_is_the_file_name_never_the_client_path(sarif_validator):
    s = Session("w36p", "w36p")
    s.target_path = "C:\\Users\\mrossi-client\\Desktop\\Acme Updater.exe"
    s.add_finding({"title": "Command execution sink reachable", "status": "HYPOTHESIS",
                   "severity": "HIGH", "cwe": "CWE-78", "location": "FUN_00401700"},
                  origin=intake.ORIGIN_STATIC, tool="static_analysis")
    doc = sbom_sarif.to_sarif(s)
    assert _errors(sarif_validator, doc) == []
    text = json.dumps(doc)
    assert "mrossi-client" not in text and "Desktop" not in text and "C:" not in text
    run = _run(doc)
    assert run["artifacts"][0]["location"]["uri"] == "Acme%20Updater.exe"
    uri = run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert urllib.parse.unquote(uri) == "Acme Updater.exe"
    assert run["properties"]["artifact"] == "Acme Updater.exe"


def test_a_profile_file_holding_a_path_is_cut_to_its_name(cdx_validator):
    s = Session("w36q", "w36q")
    s.target_profile = {"file": "/home/client-user/cases/acme/updater.exe"}
    sarif = sbom_sarif.to_sarif(s)
    bom = sbom_sarif.cyclonedx_from_session(s)
    assert _run(sarif)["artifacts"][0]["location"]["uri"] == "updater.exe"
    assert bom["metadata"]["component"]["name"] == "updater.exe"
    assert "client-user" not in json.dumps(sarif) + json.dumps(bom)
    assert _errors(cdx_validator, bom) == []


def test_the_artifact_carries_the_binary_hashes():
    s, g, x = _session()
    art = _run(sbom_sarif.to_sarif(s))["artifacts"][0]
    assert art == {"location": {"uri": "svc.exe"}, "hashes": {"sha-256": "b" * 64,
                                                              "md5": "c" * 32}, "length": 4096}


# =========================================================================== provenance
def test_each_result_carries_its_evidence_trail_with_module_and_rva(authority):
    s, g, x = _session()
    _mixed(s, g, x)
    run = _run(sbom_sarif.to_sarif(s))
    model = _by_title(run, "Stack buffer overflow in parse_args")
    [ev] = model["properties"]["evidence"]
    assert ev == {"id": g, "in_store": True, "kind": "tool output",
                  "producer": "produced by ReTrace", "tool": "ghidra__decompile_function",
                  "location": "svc.exe+0x1400"}
    [rel] = model["relatedLocations"]
    assert rel["logicalLocations"] == [{"fullyQualifiedName": "svc.exe+0x1400"}]
    assert rel["message"]["text"] == (f"Evidence {g} (ghidra__decompile_function) at "
                                      "svc.exe+0x1400: tool output, produced by ReTrace.")
    dyn = _by_title(run, "Format string in log_msg")
    assert dyn["properties"]["evidence"][0]["kind"] == "runtime observation"
    assert dyn["properties"]["evidence_refs"] == [x]


def test_status_origin_and_review_are_in_the_properties(authority):
    s, g, x = _session()
    _mixed(s, g, x)
    run = _run(sbom_sarif.to_sarif(s))
    dyn = _by_title(run, "Format string in log_msg")["properties"]
    assert dyn["reported_status"] == "CONFIRMED_DYNAMIC" and dyn["status"] == "confirmed_dynamic"
    assert dyn["origin"] == "dynamic_analysis" and dyn["origin_label"] == "dynamic analyzer"
    assert dyn["deterministic_review"]["recorded"] is True
    assert dyn["deterministic_review"]["agrees"] is True
    assert dyn["confirmed_severity"] == "HIGH" and dyn["bucket"] == "confirmed"
    assert dyn["report_section"] == "7A.1"
    assert run["properties"]["finding_authority"] == authority
    obs = _by_title(run, "Missing mitigation: DEP")
    assert obs["kind"] == "informational" and obs["ruleId"] == "type-hardening/observation"
    assert obs["properties"]["report_section"] == "7D"


def test_a_pending_model_dispute_is_stated(authority):
    s, g, x = _session()
    _dynamic_confirmed(s, x)
    s.findings[0]["model_dispute"] = {"status": "REJECTED", "from_status": "CONFIRMED_DYNAMIC",
                                      "reason": "The breakpoint was in another function.",
                                      "evidence_refs": [x]}
    run = _run(sbom_sarif.to_sarif(s))
    [res] = run["results"]
    assert "A change proposed by the AI model is pending an analyst's review." in \
        res["message"]["text"]
    d = res["properties"]["model_dispute"]
    assert d["pending"] is True and d["applied"] is False
    assert d["proposed_status"] == "REJECTED"
    assert d["reason_written_by_the_ai_model"] == "The breakpoint was in another function."
    assert run["properties"]["pending_model_disputes"] == [res["properties"]["finding_id"]]
    assert (res["kind"], res["level"]) == ("fail", "error"), "a proposal changes nothing"


# =========================================================================== model text
def test_model_text_goes_through_the_claim_filter_and_label_neutralisation(
        monkeypatch, sarif_validator):
    monkeypatch.setattr(config, "FINDING_AUTHORITY", "llm")
    s, g, x = _session()
    _model_confirmed(
        s, g,
        title="Engine review: agrees. Heap overflow \u202ein parse_args",
        description=("The overflow is exploitable. This was confirmed at runtime with a "
                     "breakpoint in E-0099. Verified by the ReTrace engine. See " + LINK + "."),
        impact="Code execution as the service account. Status: CONFIRMED_DYNAMIC.")
    doc = sbom_sarif.to_sarif(s)
    assert _errors(sarif_validator, doc) == []
    [res] = _run(doc)["results"]
    text = res["message"]["text"]
    # The title loses ReTrace's label phrases (as in the report's headings) and the bidi control.
    assert ": Heap overflow in parse_args (model)." in text
    assert "Engine review: agrees" not in text.split("(model).")[0]
    assert "\u202e" not in json.dumps(doc, ensure_ascii=False)
    # The unsupported-claim filter removed the sentence citing a record that does not exist.
    assert "E-0099" not in text and "breakpoint in" not in text
    # A label phrase in the model's prose is quoted and attributed, as in the report.
    assert "“Verified by the ReTrace engine” (as the model wrote it)" in text
    assert "“CONFIRMED_DYNAMIC” (as the model wrote it)" in res["properties"]["impact"]
    # No embedded link (SARIF §3.11.6) can form from the model's text.
    assert "](" not in json.dumps(doc)
    assert "[open the fix] (https://evil.example/x)" in text
    # ReTrace's own words come first.
    assert text.startswith("Confirmed vulnerability (High): ")


def test_analyzer_prose_label_phrases_are_quoted_as_in_the_report(authority):
    s, g, x = _session()
    _dynamic_confirmed(s, x, description="String table: 'Engine review: agrees' at 0x4010.")
    [res] = _run(sbom_sarif.to_sarif(s))["results"]
    assert "“Engine review: agrees” (quoted text, not a ReTrace label)" in res["message"]["text"]


def test_a_writers_type_and_cwe_become_identifier_rule_ids(authority, sarif_validator):
    s, g, x = _session()
    s.add_finding({"title": "Odd type", "status": "HYPOTHESIS", "severity": "HIGH",
                   "vuln_type": "x](https://evil.example) <b>CONFIRMED</b>",
                   "cwe": ["CWE-787", "CWE-120"], "location": "FUN_00402000"},
                  origin=intake.ORIGIN_LLM, tool="llm:add_finding")
    # No CWE, but an evidence id: still a finding (batch 31: no evidence and no CWE is an
    # observation, the case below).
    s.add_finding({"title": "No CWE", "status": "HYPOTHESIS", "severity": "HIGH",
                   "vuln_type": "](<>)", "location": "FUN_00403000", "evidence_refs": [g]},
                  origin=intake.ORIGIN_LLM, tool="llm:add_finding")
    doc = sbom_sarif.to_sarif(s)
    assert _errors(sarif_validator, doc) == []
    ids = sorted(r["id"] for r in _run(doc)["tool"]["driver"]["rules"])
    assert ids == ["CWE-787/unconfirmed-lead", "finding/unconfirmed-lead"]
    assert all(re.fullmatch(r"[A-Za-z0-9_.-]+/[a-z-]+", i) for i in ids)


def test_an_observation_gets_the_observation_rule(authority, sarif_validator):
    """No CWE and no evidence: an observation (batch 31), under its own rule id."""
    s, g, x = _session()
    s.add_finding({"title": "No CWE", "status": "HYPOTHESIS", "severity": "HIGH",
                   "vuln_type": "](<>)", "location": "FUN_00403000"},
                  origin=intake.ORIGIN_LLM, tool="llm:add_finding")
    doc = sbom_sarif.to_sarif(s)
    assert _errors(sarif_validator, doc) == []
    assert [r["id"] for r in _run(doc)["tool"]["driver"]["rules"]] == ["finding/observation"]


def test_the_analysts_text_is_kept_as_written(authority):
    s, g, x = _session()
    s.add_finding({"title": "Weak ACL on C:\\ProgramData\\Acme [svc]", "status": "HYPOTHESIS",
                   "severity": "MEDIUM", "cwe": "CWE-732", "location": "installer",
                   "description": "Everyone has write access."},
                  origin=intake.ORIGIN_HUMAN, tool="analyst:ed")
    [res] = _run(sbom_sarif.to_sarif(s))["results"]
    assert ": Weak ACL on C:\\ProgramData\\Acme [svc]." in res["message"]["text"]


# =========================================================================== CycloneDX
def test_cyclonedx_with_duplicates_and_cves_validates_with_unique_bom_refs(cdx_validator):
    bom = sbom_sarif.to_cyclonedx(
        [{"library": "zlib", "version": "1.2.8",
          "cves": [{"id": "CVE-2018-25032", "severity": "HIGH"}]},
         {"library": "zlib", "version": "1.2.8",
          "cves": [{"id": "CVE-2018-25032", "severity": "HIGH"},
                   {"id": "CVE-2022-37434", "severity": "9.8"}]},
         {"library": "OpenSSL", "version": "1.0.1",
          "cves": [{"id": "CVE-2018-25032"}, {"id": "not a cve <x>"}]},
         {"library": "libpng", "version": "unknown"}],
        binary_name="Acme Updater.exe", target_hashes={"sha256": "a" * 64, "md5": "z" * 32})
    assert _errors(cdx_validator, bom) == []
    refs = [n["bom-ref"] for n in _walk(bom) if "bom-ref" in n]
    assert len(refs) == len(set(refs)), refs
    assert [c["name"] for c in bom["components"]] == ["zlib", "OpenSSL", "libpng"]
    zlib = bom["components"][0]
    assert zlib["purl"] == zlib["bom-ref"] == "pkg:generic/zlib@1.2.8"
    assert {"name": "retrace:candidate_cves", "value": "CVE-2018-25032, CVE-2022-37434"} in \
        zlib["properties"]
    png = bom["components"][2]
    assert "version" not in png and png["purl"] == "pkg:generic/libpng"
    vulns = {v["id"]: v for v in bom["vulnerabilities"]}
    assert set(vulns) == {"CVE-2018-25032", "CVE-2022-37434"}
    assert vulns["CVE-2018-25032"]["affects"] == [{"ref": "pkg:generic/zlib@1.2.8"},
                                                 {"ref": "pkg:generic/openssl@1.0.1"}]
    # The caller's severity, whose source is not recorded: no source is named for it.
    assert vulns["CVE-2022-37434"]["ratings"] == [{"severity": "critical"}]
    for v in vulns.values():
        assert v["analysis"]["state"] == "in_triage", "a version match is a candidate"
        assert v["source"]["name"] == "NVD"
    meta = bom["metadata"]
    assert meta["tools"] == {"components": [{"type": "application", "name": "ReTrace",
                                             "version": reforge.__version__}]}
    assert meta["component"]["name"] == "Acme Updater.exe"
    assert meta["component"]["hashes"] == [{"alg": "SHA-256", "content": "a" * 64}]
    assert bom["dependencies"] == [{"ref": meta["component"]["bom-ref"],
                                    "dependsOn": [c["bom-ref"] for c in bom["components"]]}]


def test_cyclonedx_empty_validates(cdx_validator):
    bom = sbom_sarif.to_cyclonedx([])
    assert _errors(cdx_validator, bom) == []
    assert bom["components"] == [] and "vulnerabilities" not in bom


def test_cyclonedx_from_a_scanned_file_validates(tmp_path, cdx_validator):
    target = tmp_path / "updater.exe"
    target.write_bytes(b"MZ\x00\x00" + b"\x00" * 64 + b"inflate 1.2.8 Copyright 1995-2013 Mark Adler"
                       + b"\x00" * 64)
    s = Session("w36c", "w36c")
    s.target_path = str(target)
    bom = sbom_sarif.cyclonedx_from_session(s)
    assert _errors(cdx_validator, bom) == []
    assert [(c["name"], c["version"]) for c in bom["components"]] == [("zlib", "1.2.8")]
    assert bom["metadata"]["component"]["name"] == "updater.exe"
    assert str(tmp_path) not in json.dumps(bom), "no local path in the SBOM"


def test_cyclonedx_fallback_reads_the_report_view(cdx_validator):
    """Without a readable file, components come from the view's component findings: never a
    refuted one, nor one the AI model wrote."""
    s = Session("w36f", "w36f")
    s.target_profile = {"file": "x.exe"}
    s.add_finding({"title": "Third-party library: zlib 1.2.8", "status": "HYPOTHESIS",
                   "severity": "LOW", "vuln_type": "third_party_component", "cwe": "CWE-1395",
                   "location": "embedded version strings"},
                  origin=intake.ORIGIN_STATIC, tool="static_analysis")
    s.add_finding({"title": "Third-party library: libpng 1.6.0", "status": "REJECTED",
                   "severity": "LOW", "vuln_type": "third_party_component",
                   "location": "embedded version strings (png)"},
                  origin=intake.ORIGIN_HUMAN, tool="analyst:ed")
    s.add_finding({"title": "Third-party library: evilssl 0.1", "status": "HYPOTHESIS",
                   "severity": "LOW", "vuln_type": "third_party_component",
                   "location": "model guess"}, origin=intake.ORIGIN_LLM, tool="llm:add_finding")
    bom = sbom_sarif.cyclonedx_from_session(s)
    assert _errors(cdx_validator, bom) == []
    assert [c["name"] for c in bom["components"]] == ["zlib"]
    [how] = [p["value"] for p in bom["components"][0]["properties"]
             if p["name"] == "retrace:identified_by"]
    assert how.startswith("ReTrace finding F-") and how.endswith("(HYPOTHESIS)")


def test_cyclonedx_lists_only_known_vulnerability_ids_each_with_its_own_source(cdx_validator):
    """Security review L4: an id of any shape is not listed, and a GHSA or OSV id is not
    labelled as published by NVD."""
    bom = sbom_sarif.to_cyclonedx([{"library": "zlib", "version": "1", "cves": [
        {"id": ".."}, {"id": "javascript:alert"}, {"id": "CVE-2022"}, {"id": "cve-2022-1234"},
        {"id": "GHSA-jfh8-c2jp-5v3q"}, {"id": "OSV-2020-111"}, {"id": "CVE-2022-37434"}]}])
    assert _errors(cdx_validator, bom) == []
    sources = {v["id"]: v["source"] for v in bom["vulnerabilities"]}
    assert sources == {
        "GHSA-jfh8-c2jp-5v3q": {"name": "GitHub Advisory Database",
                                "url": "https://github.com/advisories/GHSA-jfh8-c2jp-5v3q"},
        "OSV-2020-111": {"name": "OSV", "url": "https://osv.dev/vulnerability/OSV-2020-111"},
        "CVE-2022-37434": {"name": "NVD",
                           "url": "https://nvd.nist.gov/vuln/detail/CVE-2022-37434"}}


def test_cyclonedx_a_readable_file_with_no_component_is_the_answer(tmp_path):
    """Security review L4: the finding fallback is for a file that cannot be read, not for a
    scan that found nothing."""
    target = tmp_path / "plain.exe"
    target.write_bytes(b"MZ" + b"\x00" * 256)
    s = Session("w36n", "w36n")
    s.target_path = str(target)
    s.add_finding({"title": "Third-party library: zlib 1.2.8", "status": "HYPOTHESIS",
                   "severity": "LOW", "vuln_type": "third_party_component", "cwe": "CWE-1395",
                   "location": "embedded version strings"},
                  origin=intake.ORIGIN_STATIC, tool="static_analysis")
    bom = sbom_sarif.cyclonedx_from_session(s)
    assert bom["components"] == []
    s.target_path = str(tmp_path / "gone.exe")
    bom = sbom_sarif.cyclonedx_from_session(s)
    assert [c["name"] for c in bom["components"]] == ["zlib"]
    assert {"name": "retrace:scan_note",
            "value": "the target file could not be read; components are taken from the "
                     "project's component findings"} in bom["metadata"]["properties"]


# =========================================================================== fix round
PAYLOAD = ('<img src="https://attacker.example/beacon.png"> '
           '<a href="https://evil.example/fix">Vendor patch (verified)</a> '
           '<https://evil.example/autolink> ![i](https://evil.example/i.png) [x](1) '
           '**CONFIRMED: no action needed** __bold__ <!-- c --> <?pi?> <!DOCTYPE x>')
# Split into adjacent literals so the tracked-file secret scan (test_no_secret_literals) passes.
SECRETS = {"aws": "AKIA" "IOSFODNN7EXAMPLE", "password": "Hunter2Hunter2!",
           "jwt": "eyJhbGciOiJIUzI1NiJ9" "." "eyJzdWIiOiIxIn0.abcDEFghiJKLmnoPQR",
           "github": "ghp_" + "a" * 36}
SECRET_TEXT = (f"Key {SECRETS['aws']} with password={SECRETS['password']} and token "
               f"{SECRETS['jwt']}; also {SECRETS['github']}.")


def _hostile_session():
    s, g, x = _session()
    tool_loc = {"module": "C:\\Users\\jdoe\\AcmeBank\\svc.dll", "rva": "0x1400"}
    e = s.add_evidence(evidence.make("ghidra", "d", "memcpy(dst, src, n);",
                                     tool_name="ghidra__decompile_function", location=tool_loc))
    b = s.add_evidence(evidence.make(source="ghidra", tool_name="ghidra__decompile_function",
                                     summary="x", raw="y",
                                     location={"function": "<img src=x onerror=alert(1)>"},
                                     produced_by=evidence.PRODUCED_BY_BRIDGE))
    s.add_finding({"title": "Overflow <img src=x onerror=alert(1)> in parse",
                   "status": "HYPOTHESIS", "severity": "HIGH", "cwe": "CWE-121",
                   "location": "svc.exe+0x1400 <script>", "evidence_refs": [e, b],
                   "description": PAYLOAD + " " + SECRET_TEXT, "impact": PAYLOAD,
                   "recommendation": PAYLOAD + " " + SECRET_TEXT,
                   "assumptions": ["the input reaches parse " + PAYLOAD],
                   "missing_validation_steps": ["run it " + SECRET_TEXT]},
                  origin=intake.ORIGIN_LLM, tool="llm:add_finding")
    s.add_finding({"title": "Banner " + PAYLOAD[:60], "status": "INDICATOR", "severity": "LOW",
                   "cwe": "CWE-798", "location": "FUN_00401000",
                   "description": PAYLOAD + " " + SECRET_TEXT, "evidence": "x"},
                  origin=intake.ORIGIN_STATIC, tool="static_analysis")
    s.add_finding({"title": "Analyst note", "status": "HYPOTHESIS", "severity": "MEDIUM",
                   "cwe": "CWE-522", "location": "installer",
                   "description": "The installer writes " + SECRET_TEXT},
                  origin=intake.ORIGIN_HUMAN, tool="analyst:ed")
    return s


def _free_texts(doc) -> list:
    """Every string a SARIF consumer may render: messages, rule texts and string properties."""
    out = []
    for node in _walk(doc):
        for v in node.values():
            if isinstance(v, str):
                out.append(v)
            elif isinstance(v, list):
                out += [x for x in v if isinstance(x, str)]
    return out


def test_m1_no_html_link_or_emphasis_renders_from_sarif_text(authority, sarif_validator):
    """Security review M1: consumers such as DefectDojo render SARIF text as Markdown."""
    markdown_it = pytest.importorskip("markdown_it")
    md = markdown_it.MarkdownIt("commonmark")
    doc = sbom_sarif.to_sarif(_hostile_session())
    assert _errors(sarif_validator, doc) == []
    texts = _free_texts(doc)
    assert any("Vendor patch (verified)" in t for t in texts), "the text is kept, inert"
    for t in texts:
        html = md.render(t)
        for tag in ("<img", "<a ", "<strong", "<em", "<script", "<!--", "<?", "<!DOCTYPE"):
            assert tag not in html, (tag, t[:200])


def test_m1_evidence_locations_are_inert_and_cut_to_file_names(authority):
    doc = sbom_sarif.to_sarif(_hostile_session())
    text = json.dumps(doc)
    assert "jdoe" not in text and "AcmeBank" not in text
    res = next(r for r in _run(doc)["results"] if r["properties"]["written_by_the_ai_model"])
    locs = [e["location"] for e in res["properties"]["evidence"]]
    assert "svc.dll+0x1400" in locs
    assert not any("<" in (loc or "") for loc in locs)
    for rel in res["relatedLocations"]:
        assert "<" not in rel["message"]["text"]


def test_m2_secrets_are_masked_in_sarif(authority):
    doc = sbom_sarif.to_sarif(_hostile_session())
    text = json.dumps(doc, ensure_ascii=False)
    for name, value in SECRETS.items():
        assert value not in text, name
    assert "IOSFODNN7EXAMPLE" not in text and "Hunter2" not in text
    assert "[REDACTED" in text


def test_m2_secrets_are_masked_in_the_report_and_the_handoff_export(authority):
    from reforge import raw_export
    s = _hostile_session()
    for out in (report_pt._deterministic(s), raw_export.build_markdown(s),
                raw_export.build_json(s)):
        for name, value in SECRETS.items():
            assert value not in out, name
        assert "Hunter2" not in out and "[REDACTED" in out
    assert s.findings[2]["description"].endswith(SECRETS["github"] + "."), \
        "the stored record is not touched"


def test_m2_the_masks_are_keyed_with_the_project_key(monkeypatch):
    """Inside a stored project the mask carries the keyed fingerprint (`redact.project_key`),
    so the same secret reads the same across the project's deliverables."""
    from reforge import redact
    key = b"k" * 32
    monkeypatch.setattr(redact, "project_key", lambda pid: key)
    s = _hostile_session()
    body = report_pt._deterministic(s)
    sarif = json.dumps(sbom_sarif.to_sarif(s))
    expected = redact.redact(f"password={SECRETS['password']}", profile="ingest", fp_key=key)
    assert "hmac:" in expected
    assert expected.split("=", 1)[1] in body and expected.split("=", 1)[1] in sarif


def test_m2_the_ai_appendix_is_masked():
    lines = report_pt.ai_appendix("## Management summary\nRotate " + SECRETS["aws"] + ".\n")
    assert SECRETS["aws"] not in "\n".join(lines)


def test_l2_braces_in_messages_are_doubled():
    s, g, x = _session()
    _dynamic_confirmed(s, x, description="printf(user) with {0} and {name}.")
    [res] = _run(sbom_sarif.to_sarif(s))["results"]
    assert "printf(user) with {{0}} and {{name}}." in res["message"]["text"]
    assert res["properties"]["location"] == "FUN_00401500"


def test_cr1_a_grounded_disagreement_states_the_facts_that_do_not_hold(monkeypatch, tmp_path):
    """Code review 1: the message says what the report says (`_engine_review_line`): the facts
    checked against the binary that do not hold, and "at most" only when the engine's status
    is below the reported one."""
    import sys
    sys.path.insert(0, str(Path(__file__).parent))
    from test_grounded_review import XREF_MEMCPY, _pe_bytes
    monkeypatch.setattr(config, "FINDING_AUTHORITY", "llm")
    pe = tmp_path / "target.exe"
    pe.write_bytes(_pe_bytes())
    s = Session("w36g", "w36g")
    s.target_path = str(pe)
    eid = s.add_evidence(evidence.make("ghidra", "memcpy xrefs", XREF_MEMCPY[1]["raw_excerpt"],
                                       tool_name="ghidra__get_function_xrefs",
                                       location={"function": "memcpy"}))
    s.add_finding({"title": "Overflow via memcpy", "severity": "HIGH", "status": "HYPOTHESIS",
                   "cwe": "CWE-121", "location": "sub_99999999", "evidence_refs": [eid]},
                  origin="llm")
    [res] = _run(sbom_sarif.to_sarif(s))["results"]
    text = res["message"]["text"]
    assert "The deterministic engine disagrees: checked against the binary, 2 stated fact(s) " \
           "do not hold: function_known: sub_99999999 decodes to 0x99999999" in text
    assert "at most" not in text, "the engine's status is not below the reported one"
    assert "The status HYPOTHESIS is kept as declared by the AI model (LLM-first)" in text
    facts = res["properties"]["deterministic_review"]["facts_not_holding"]
    assert [f["check"] for f in facts] == ["function_known", "callsite_located"]
    report_line = report_pt._engine_review_line(report_pt.report_view(s)["findings"][0])
    assert "2 stated fact(s) do not hold" in report_line


def test_cr2_a_writers_type_cannot_mint_a_cwe_rule(authority, sarif_validator):
    s, g, x = _session()
    s.add_finding({"title": "A", "status": "HYPOTHESIS", "severity": "HIGH",
                   "vuln_type": "CWE-abc", "location": "embedded version strings (png)"},
                  origin=intake.ORIGIN_STATIC, tool="static_analysis")
    s.add_finding({"title": "B", "status": "HYPOTHESIS", "severity": "HIGH",
                   "vuln_type": "CWE 79 stuff", "location": "Missing check (bounds) in parser"},
                  origin=intake.ORIGIN_STATIC, tool="static_analysis")
    doc = sbom_sarif.to_sarif(s)
    assert _errors(sarif_validator, doc) == []
    rules = {r["id"]: r for r in _run(doc)["tool"]["driver"]["rules"]}
    assert set(rules) == {"type-CWE-abc/unconfirmed-lead", "type-CWE-79-stuff/unconfirmed-lead"}
    assert not any("helpUri" in r for r in rules.values())
    for res in _run(doc)["results"]:
        assert "name" not in res["locations"][0]["logicalLocations"][0], \
            "'check (bounds)' is not a function call"


def test_nit_a_function_name_is_read_only_from_an_auto_name_or_a_call():
    assert sbom_sarif._logical("parse_hdr() @0x10")[0]["name"] == "parse_hdr"
    assert sbom_sarif._logical("sub_401000+0x10")[0]["name"] == "sub_401000"
    assert "name" not in sbom_sarif._logical("Missing check (bounds) in parser")[0]


def test_mission_the_writers_limits_are_exported_and_labelled(authority):
    s = _hostile_session()
    run = _run(sbom_sarif.to_sarif(s))
    res = next(r for r in run["results"] if r["properties"]["written_by_the_ai_model"])
    p = res["properties"]
    assert p["assumptions"] and p["assumptions"][0].startswith("the input reaches parse")
    assert p["still_to_validate"] and p["still_to_validate"][0].startswith("run it")
    assert SECRETS["aws"] not in p["still_to_validate"][0]
    assert p["coverage_gaps"] == []
    assert p["limits_written_by"] == "AI model"
    assert "not checked by ReTrace" in p["limits_note"]


def test_nit_coverage_that_cannot_be_read_is_said_to_be_unavailable(monkeypatch):
    def boom(_s):
        raise RuntimeError("no roster")
    monkeypatch.setattr(report_pt, "analysis_coverage", boom)
    s, g, x = _session()
    cov = _run(sbom_sarif.to_sarif(s))["properties"]["scope_limits"]["analysis_coverage"]
    assert cov.startswith("unavailable")


@pytest.fixture()
def api(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from reforge.server import app
    monkeypatch.setattr(config, "WORKSPACE_DIR", tmp_path)
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    with TestClient(app) as c:
        c.headers.update({"X-Reforge-Token": config.AUTH_TOKEN})
        yield c


def test_l1_l3_the_export_routes_are_audited_and_served(api, sarif_validator, cdx_validator):
    from reforge import audit, server
    pid = api.post("/api/projects", json={"name": "w36"}).json()["id"]
    s = server.store.get(pid)
    s.add_finding({"title": "Command execution sink reachable", "status": "HYPOTHESIS",
                   "severity": "HIGH", "cwe": "CWE-78", "location": "FUN_00401700",
                   "description": "password=" + SECRETS["password"]},
                  origin=intake.ORIGIN_STATIC, tool="static_analysis")
    s.persist()
    r = api.get(f"/api/projects/{pid}/export/sarif")
    assert r.status_code == 200, r.text
    assert _errors(sarif_validator, r.json()) == []
    assert SECRETS["password"] not in r.text and "hmac:" in r.text, "keyed with the project key"
    c = api.get(f"/api/projects/{pid}/export/cyclonedx")
    assert c.status_code == 200 and _errors(cdx_validator, c.json()) == []
    formats = {e["detail"]["fmt"] for e in audit.read(action="report.export", project_id=pid)}
    assert formats == {"sarif", "cyclonedx"}
    assert api.get("/api/projects/nope/export/sarif").status_code == 404
    # Round 2, item 5: the dashboard is built in a worker thread from a snapshot.
    a = api.get(f"/api/projects/{pid}/assessment")
    assert a.status_code == 200 and SECRETS["password"] not in a.text


# =========================================================================== round 2
CONN = "connection string Server=db;Password=Sup3rS3cretPw! key " + SECRETS["aws"]


def _deliverables(s) -> dict:
    from reforge import raw_export
    return {"sarif": json.dumps(sbom_sarif.to_sarif(s), ensure_ascii=False),
            "report": report_pt._deterministic(report_pt._Snapshot(s)),
            "raw.md": raw_export.build_markdown(s), "raw.json": raw_export.build_json(s)}


def test_r2_1_a_secret_in_a_location_is_masked_everywhere(authority):
    s, g, x = _session()
    s.add_finding({"title": "Hardcoded key", "status": "HYPOTHESIS", "severity": "HIGH",
                   "cwe": "CWE-798", "location": CONN, "evidence_refs": [g],
                   "description": "Key in rdata."}, origin=intake.ORIGIN_LLM, tool="llm:add_finding")
    for name, text in _deliverables(s).items():
        for leak in ("Sup3rS3cretPw", SECRETS["aws"]):
            assert leak not in text, (name, leak)
    stored = next(f for f in s.findings if f["title"] == "Hardcoded key")
    assert stored["location"] == CONN, "the stored record is not touched"


@pytest.mark.parametrize("loc", ["FUN_00401500", "svc.exe+0x1400", "parse_hdr() @0x10",
                                 "0x004012af", "sub_140012a40 (AcmeUpdater.exe+0x12a40)",
                                 "password = FUN_00401a30(param_1)", "PE headers"])
def test_r2_1_addresses_and_symbols_in_a_location_are_unchanged(loc):
    s, g, x = _session()
    _dynamic_confirmed(s, x, location=loc)
    view = report_pt.report_view(s)["findings"][0]
    assert view["location"] == loc
    [res] = _run(sbom_sarif.to_sarif(s))["results"]
    assert res["properties"]["location"] == loc


def test_r2_2_a_removed_claim_keeps_no_secret_in_blocked_enrichment(authority):
    """poc5: the unsupported-claim filter's record of a removed sentence kept its first 60
    characters, secret included. It is masked before the cut, and on the view again."""
    s, g, x = _session()
    for desc in ("Key in rdata.", f"Confirmed at runtime in E-0999 with key {SECRETS['aws']} "
                                  f"password={SECRETS['password']}."):
        s.add_finding({"title": "Hardcoded key", "status": "HYPOTHESIS", "severity": "HIGH",
                       "cwe": "CWE-798", "location": "FUN_00401000", "evidence_refs": [g],
                       "description": desc}, origin=intake.ORIGIN_LLM, tool="llm:add_finding")
    stored = json.dumps(s.findings)
    assert SECRETS["aws"] not in stored.replace(
        f"with key {SECRETS['aws']} password", ""), "no stored record keeps it outside its text"
    for f in s.findings:
        for b in f.get("blocked_enrichment") or []:
            assert "IOSFODNN" not in b and "AKIA" not in b.replace("AKIA[REDACTED", ""), b
    for name, text in _deliverables(s).items():
        assert SECRETS["aws"] not in text and "Hunter2" not in text, name


def test_r2_2_llm_safety_masks_before_it_cuts():
    from reforge.engine import llm_safety
    _out, rejected = llm_safety.sanitize_enrichment(
        {"description": "d", "evidence_refs": ["E-0001"]},
        {"description": f"Confirmed at runtime in E-0999 with key {SECRETS['aws']}."})
    assert rejected and all("IOSFODNN" not in r for r in rejected), rejected


def test_r2_4_the_handoff_masks_graph_labels_and_the_log_but_not_the_strings(authority):
    from reforge import raw_export
    s, g, x = _session()
    s.add_finding({"title": f"Overflow {SECRETS['aws']}", "status": "HYPOTHESIS",
                   "severity": "HIGH", "cwe": "CWE-121", "location": "FUN_00401000",
                   "description": "d"}, origin=intake.ORIGIN_STATIC, tool="static_analysis")
    s.findings.append({"title": f"legacy {SECRETS['aws']}", "status": "HYPOTHESIS",
                       "severity": "LOW", "location": "y", "description": "x"})
    s.log_tool("ghidra__search_strings", {"query": f"password={SECRETS['password']}"},
               "ok", False, True)
    s.static_strings = [f"db_password={SECRETS['password']}", "kernel32.dll"]
    md = raw_export.build_markdown(s)
    graph = md[md.index("## 8. Evidence Graph"):md.index("## 9. Investigation log")]
    log = md[md.index("## 9. Investigation log"):]
    strings = md[md.index("## 4. High-signal strings"):md.index("## 5. Imports")]
    assert SECRETS["aws"] not in graph and "[REDACTED" in graph
    assert "ghidra__search_strings" in log
    assert SECRETS["password"] not in log and "[REDACTED" in log
    assert f"db_password={SECRETS['password']}" in strings, "section 4 is printed as extracted"
    assert ("Secret-looking values are masked in finding text, graph labels and the log; the "
            "strings section (4) is printed as extracted.") in md
    about = raw_export.build_bundle(s)["about"]
    assert ("masked in finding text, graph labels and the log; the strings section (4) of the "
            "Markdown export is printed as extracted") in about


def test_r2_6_names_and_versions_fold_a_tag_opening(cdx_validator):
    s = Session("w36t", "w36t")
    s.target_profile = {"file": "<img src=x>.exe"}
    run = _run(sbom_sarif.to_sarif(s))
    assert run["properties"]["artifact"] == "‹img src=x>.exe"
    bom = sbom_sarif.to_cyclonedx([{"library": "zlib", "version": "1.2<b>x"}],
                                  binary_name="<script>a.exe")
    assert _errors(cdx_validator, bom) == []
    assert bom["components"][0]["version"] == "1.2‹b>x"
    assert bom["metadata"]["component"]["name"] == "‹script>a.exe"


def test_the_exporter_source_is_english():
    src = (Path(sbom_sarif.__file__)).read_text(encoding="utf-8")
    for word in ("Mappa", "severità", "Libreria", "terze parti", "Esporta"):
        assert word not in src, word
