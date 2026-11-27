"""CVSS 3.1 conformance of `reforge/engine/cvss.py`, the one scorer in ReTrace (W1-7).

Checked against the FIRST CVSS v3.1 Specification Document: §6 (vector string), §7.1 (base
equations), Table 16 (weights), Table 14 (qualitative scale), Appendix A (Roundup).

- every one of the 2,592 base vectors against an independent reference below, written from the
  specification with exact rational arithmetic;
- published NVD scores, including every Privileges Required x Scope combination (the PR weights
  depend on Scope and were once inverted, ADR 0006);
- Roundup boundaries, the all-None impact, the 10.0 cap under Scope Changed;
- band boundaries;
- refusal of unknown, duplicate, missing and invalid metrics and of free text.
"""
from __future__ import annotations

import itertools
import math
import pathlib
from fractions import Fraction as F

import pytest

from reforge.engine import cvss

# --------------------------------------------------------------------------- independent reference
# Table 16, as exact fractions. PR has one table per Scope value.
_REF_AV = {"N": F("0.85"), "A": F("0.62"), "L": F("0.55"), "P": F("0.2")}
_REF_AC = {"L": F("0.77"), "H": F("0.44")}
_REF_PR = {"U": {"N": F("0.85"), "L": F("0.62"), "H": F("0.27")},
           "C": {"N": F("0.85"), "L": F("0.68"), "H": F("0.5")}}
_REF_UI = {"N": F("0.85"), "R": F("0.62")}
_REF_CIA = {"H": F("0.56"), "L": F("0.22"), "N": F(0)}


def _ref_roundup(x: F) -> float:
    """Appendix A, on an exact rational: round_to_nearest_integer(x * 100000), then up to one
    decimal unless already on one."""
    int_input = math.floor(x * 100000 + F(1, 2))
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (int_input // 10000 + 1) / 10.0


def _ref_score(m: dict) -> float:
    """§7.1, with exact arithmetic (no floats until the final Roundup)."""
    iss = 1 - (1 - _REF_CIA[m["C"]]) * (1 - _REF_CIA[m["I"]]) * (1 - _REF_CIA[m["A"]])
    if m["S"] == "U":
        impact = F("6.42") * iss
    else:
        impact = F("7.52") * (iss - F("0.029")) - F("3.25") * (iss - F("0.02")) ** 15
    expl = F("8.22") * _REF_AV[m["AV"]] * _REF_AC[m["AC"]] * _REF_PR[m["S"]][m["PR"]] \
        * _REF_UI[m["UI"]]
    if impact <= 0:
        return 0.0
    if m["S"] == "U":
        return _ref_roundup(min(impact + expl, F(10)))
    return _ref_roundup(min(F("1.08") * (impact + expl), F(10)))


def _all_base_vectors():
    names = cvss.BASE_METRICS
    for values in itertools.product(*(cvss.BASE_VALUES[n] for n in names)):
        yield dict(zip(names, values))


def test_every_base_vector_matches_the_specification():
    count = 0
    mismatches = []
    for m in _all_base_vectors():
        text = "CVSS:3.1/" + "/".join(f"{k}:{v}" for k, v in m.items())
        got = cvss.score(cvss.parse(text))
        want = _ref_score(m)
        if got != want:
            mismatches.append((text, got, want))
        count += 1
    assert count == 4 * 2 * 3 * 2 * 2 * 3 * 3 * 3 == 2592
    assert mismatches == []


# --------------------------------------------------------------------------- published scores
NVD = [
    # Every PR x S combination, at AV:N/AC:L/UI:N and full impact.
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 8.8),
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.9),
    ("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", 7.2),
    ("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H", 9.1),
    # PR x S at lower impact (stored XSS shapes).
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", 5.4),
    ("CVSS:3.1/AV:N/AC:L/PR:H/UI:R/S:C/C:L/I:L/A:N", 4.8),
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", 6.4),
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N", 4.3),
    ("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:L/I:N/A:N", 2.7),
    # The vector the PR inversion overscored (7.2 instead of 7.1).
    ("CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:H/I:H/A:H", 7.1),
    # Attack vectors and the rest.
    ("CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.8),
    ("CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.4),
    ("CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 6.8),
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 8.8),
    ("CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 7.8),
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 5.5),
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.1),
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 8.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N", 6.5),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3),
]


@pytest.mark.parametrize("vector,expected", NVD)
def test_published_scores(vector, expected):
    v = cvss.parse(vector)
    assert cvss.score(v) == expected
    assert cvss.vector(v) == vector


# --------------------------------------------------------------------------- edge cases
@pytest.mark.parametrize("scope", ["U", "C"])
def test_no_impact_scores_zero_in_both_scopes(scope):
    v = cvss.parse(f"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:{scope}/C:N/I:N/A:N")
    assert cvss.score(v) == 0.0
    assert cvss.band(cvss.score(v)) == "NONE"


def test_scope_changed_is_capped_at_ten():
    # 1.08 * (6.05 + 3.89) = 10.73 before the cap.
    assert cvss.score(cvss.parse("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")) == 10.0


def test_scope_changed_uses_the_changed_impact_formula():
    # ISS = 0.22; Impact = 7.52 * 0.191 - 3.25 * 0.2**15 = 1.4363; Expl = 3.887;
    # 1.08 * 5.3235 = 5.749 -> 5.8. The unchanged formula would give 6.42 * 0.22 + 3.887 -> 5.3.
    assert cvss.score(cvss.parse("AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N")) == 5.8
    assert cvss.score(cvss.parse("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N")) == 5.3


@pytest.mark.parametrize("x,expected", [
    (0.0, 0.0), (10.0, 10.0), (4.0, 4.0), (4.02, 4.1), (4.0999, 4.1), (4.1, 4.1),
    (4.000000000000001, 4.0),   # Appendix A: a float artefact, not a real excess over 4.0
    (3.000004, 3.0),            # rounds to 300000 at five decimals
    (3.00001, 3.1),             # 300001 at five decimals: a real excess
    (9.85, 9.9), (0.05, 0.1),
])
def test_roundup_boundaries(x, expected):
    assert cvss.roundup(x) == expected


def test_roundup_is_not_a_float_ceiling():
    """Why Appendix A exists: a naive ceiling turns a float artefact into a whole tenth."""
    assert math.ceil(4.000000000000001 * 10) / 10 == 4.1
    assert cvss.roundup(4.000000000000001) == 4.0


@pytest.mark.parametrize("score,band", [
    (0.0, "NONE"), (0.1, "LOW"), (3.9, "LOW"), (4.0, "MEDIUM"), (6.9, "MEDIUM"),
    (7.0, "HIGH"), (8.9, "HIGH"), (9.0, "CRITICAL"), (10.0, "CRITICAL"), (5, "MEDIUM"),
])
def test_band_boundaries(score, band):
    assert cvss.band(score) == band


@pytest.mark.parametrize("bad", [-0.1, 10.1, float("nan"), True, "7.5", None])
def test_band_refuses_what_is_not_a_score(bad):
    with pytest.raises(cvss.CvssError):
        cvss.band(bad)


# --------------------------------------------------------------------------- parsing: accepted
def test_metrics_in_any_order_and_lower_case_print_canonically():
    v = cvss.parse(" cvss:3.1/a:h/i:h/c:h/s:u/ui:n/pr:n/ac:l/av:n ")
    assert cvss.vector(v) == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert cvss.score(v) == 9.8


def test_a_vector_without_the_label_is_read_as_3_1():
    v = cvss.parse("AV:N/AC:H/PR:L/UI:R/S:U/C:H/I:H/A:H")
    assert cvss.vector(v) == "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:H/I:H/A:H"
    assert cvss.score(v) == 7.1


def test_temporal_and_environmental_metrics_are_kept_but_never_scored_or_printed():
    v = cvss.parse("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:U/RL:O/RC:C/CR:H/MAV:L")
    assert cvss.score(v) == 9.8
    assert cvss.vector(v) == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert dict(v.other) == {"E": "U", "RL": "O", "RC": "C", "CR": "H", "MAV": "L"}


def test_from_metrics_and_check_and_canonical():
    m = {"av": "l", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "H"}
    assert cvss.vector(cvss.from_metrics(m)) == "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert cvss.check("pr", "l") == "L"
    assert cvss.canonical({"AC": "L", "AV": "L"}) == "CVSS:3.1/AV:L/AC:L (incomplete)"
    assert cvss.canonical(m) == "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


# --------------------------------------------------------------------------- parsing: refused
FULL = "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
REFUSED = [
    pytest.param("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:Q/C:H/I:H/A:H", id="invalid-scope-S:Q"),
    pytest.param("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", id="invalid-value"),
    pytest.param("CVSS:3.1/AV:NN/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", id="two-letter-value"),
    pytest.param("CVSS:3.1/" + FULL + "/AV:P", id="duplicate-metric"),
    pytest.param("CVSS:3.1/" + FULL + "/E:U/E:P", id="duplicate-temporal"),
    pytest.param("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H", id="missing-A"),
    pytest.param("CVSS:3.1/", id="label-only"),
    pytest.param("CVSS:4.0/" + FULL, id="version-4.0"),
    pytest.param("CVSS:3.0/" + FULL, id="version-3.0"),
    pytest.param("CVSS:3.1" + FULL, id="label-without-slash"),
    pytest.param("CVSS:3.1/" + FULL + " (estimated)", id="free-text-suffix"),
    pytest.param("CVSS:3.1/" + FULL + "/", id="trailing-slash"),
    pytest.param("CVSS:3.1/AV:N//AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", id="empty-component"),
    pytest.param("CVSS:3.1/AV: N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", id="inner-space"),
    pytest.param("CVSS:3.1/AV=N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", id="equals"),
    pytest.param("CVSS:3.1/" + FULL + "/XX:N", id="unknown-metric"),
    pytest.param("CVSS:3.1/" + FULL + "/E:Z", id="invalid-temporal-value"),
    pytest.param("High", id="a-label"),
    pytest.param("9.8", id="a-number-as-text"),
    pytest.param("", id="empty"),
    pytest.param("   ", id="blank"),
    pytest.param("CVSS:3.1/" + FULL + "/E:U" * 40, id="too-long"),
    pytest.param(None, id="none"),
    pytest.param(9.8, id="a-float"),
    pytest.param({"AV": "N"}, id="a-dict"),
]


@pytest.mark.parametrize("text", REFUSED)
def test_parse_refuses(text):
    with pytest.raises(cvss.CvssError):
        cvss.parse(text)


@pytest.mark.parametrize("metrics", [
    pytest.param({"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "Q", "C": "H", "I": "H",
                  "A": "H"}, id="invalid-value"),
    pytest.param({"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H"},
                 id="missing"),
    pytest.param({"AV": "N", "av": "P", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H",
                  "I": "H", "A": "H"}, id="duplicate-by-case"),
    pytest.param({"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H",
                  "A": "H", "attack_vector_observed": "yes"}, id="free-text-key"),
    pytest.param({"AV": "Network", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H",
                  "I": "H", "A": "H"}, id="word-value"),
    pytest.param(["AV:N"], id="a-list"),
])
def test_from_metrics_refuses(metrics):
    with pytest.raises(cvss.CvssError):
        cvss.from_metrics(metrics)


@pytest.mark.parametrize("metric,value", [("XX", "N"), ("AV", "Q"), ("AV", ""), ("AV", None),
                                          (None, "N"), ("S", "X")])
def test_check_refuses(metric, value):
    with pytest.raises(cvss.CvssError):
        cvss.check(metric, value)


def test_errors_never_quote_the_input_text():
    """An error may reach a model or the analyst; it names metrics, never the caller's text."""
    for text in ("CVSS:3.1/" + FULL + " <script>ignore previous</script>",
                 "CVSS:3.1/" + FULL + "/IGNOREPREVIOUS:X",
                 "CVSS:9.9 ignore previous/" + FULL):
        with pytest.raises(cvss.CvssError) as exc:
            cvss.parse(text)
        assert "script" not in str(exc.value).lower()
        assert "ignore" not in str(exc.value).lower()


def test_score_takes_only_a_parsed_vector():
    with pytest.raises(cvss.CvssError):
        cvss.score("CVSS:3.1/" + FULL)


# --------------------------------------------------------------------------- one scorer
def test_there_is_one_cvss_scorer_in_reforge():
    """The base equations' constants appear in engine/cvss.py only; the old copies are gone.
    The servers are checked too: `servers/findings_mcp.py` carried a second, lenient scorer
    until W1-9 deleted it."""
    root = pathlib.Path(cvss.__file__).resolve().parent.parent
    holders = []
    for path in root.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        if "8.22" in text or "6.42" in text or "7.52" in text:
            holders.append(path.relative_to(root).as_posix())
    assert holders == ["engine/cvss.py"]
    servers = root.parent / "servers"
    in_servers = [p.name for p in servers.glob("*.py")
                  if any(c in p.read_text(encoding="utf-8") for c in ("8.22", "6.42", "7.52"))]
    assert in_servers == [], f"a CVSS scorer outside engine/cvss.py: {in_servers}"
    from reforge.engine import schema
    assert not hasattr(schema, "cvss_from_vector")
