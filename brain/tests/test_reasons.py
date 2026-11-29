"""A finding's confidence and scoring reasons come from the snapshot and are untrusted: the brain keeps a confidence
only when it is one of three words, and a reason list only when every record is well formed with a code from its own
vocabulary. Every word shown is the brain's own."""
import json
import math

import pytest

from app import reasons as R

GOOD = [{"code": "kev", "part": "likelihood", "sets": True},
        {"code": "epss_high", "part": "likelihood", "sets": False, "value": 0.91},
        {"code": "cvss", "part": "impact", "sets": True, "value": 9.8},
        {"code": "severity_high", "part": "likelihood", "sets": False},
        {"code": "check_matched", "part": "confidence", "sets": True}]


def j(v):
    return json.dumps(v)


def test_a_good_list_is_kept():
    assert R.parse_reasons(j(GOOD)) == GOOD
    assert R.parse_reasons(j([])) == []
    assert R.parse_reasons(j([{"code": "cvss", "part": "impact", "sets": True}])) is not None   # a value is optional


@pytest.mark.parametrize("conf", ["confirmed", "likely", "possible"])
def test_the_three_confidences(conf):
    assert R.parse_confidence(conf) == conf


@pytest.mark.parametrize("conf", [None, "", "Confirmed", "confirmed ", "evidence", "excerpt", "minimal", 1, True, ["likely"], "<b>x</b>"])
def test_any_other_confidence_is_dropped(conf):
    assert R.parse_confidence(conf) is None


def rec(**kw):
    base = {"code": "kev", "part": "likelihood", "sets": True}
    base.update(kw)
    return base


BAD = {
    "not text": 7,
    "bytes": b"[]",
    "not json": "[{",
    "an object": j({"code": "kev"}),
    "a string": j("kev"),
    "too many": j([rec(sets=False)] * 17),
    "too long": j([rec()]) + " " * 4096,
    "not an object": j(["kev"]),
    "unknown code": j([rec(code="made_up")]),
    "code with markup": j([rec(code="<script>")]),
    "unknown part": j([rec(part="score")]),
    "part the code may not explain": j([rec(code="cvss", part="likelihood", value=9.8)]),
    "missing part": j([{"code": "kev", "sets": True}]),
    "missing sets": j([{"code": "kev", "part": "likelihood"}]),
    "sets as a number": j([rec(sets=1)]),
    "sets as text": j([rec(sets="true")]),
    "extra key": j([rec(note="free text")]),
    "value on a code without one": j([rec(value=1)]),
    "value as text": j([rec(code="cvss", part="impact", value="9.8")]),
    "value as a boolean": j([rec(code="cvss", part="impact", value=True)]),
    "value out of range": j([rec(code="cvss", part="impact", value=10.5)]),
    "negative value": j([rec(code="epss_low", value=-0.1)]),
    "epss above one": j([rec(code="epss_high", value=1.5)]),
    "null value": j([rec(code="cvss", part="impact", value=None)]),
    "NaN": '[{"code": "cvss", "part": "impact", "sets": true, "value": NaN}]',
    "Infinity": '[{"code": "cvss", "part": "impact", "sets": true, "value": Infinity}]',
    "huge number": '[{"code": "cvss", "part": "impact", "sets": true, "value": 1e999}]',
    "duplicate key": '[{"code": "kev", "part": "likelihood", "sets": true, "sets": false}]',
    "nested": j([rec(code=["kev"])]),
    "huge integer value": '[{"code": "cvss", "part": "impact", "sets": true, "value": 1%s}]' % ("0" * 400),
    "huge integer epss": '[{"code": "epss_high", "part": "likelihood", "sets": true, "value": 1%s}]' % ("0" * 400),
    "huge integer on a code without a value": '[{"code": "kev", "part": "likelihood", "sets": true, "value": 1%s}]' % ("0" * 400),
    "huge negative integer": '[{"code": "cvss", "part": "impact", "sets": true, "value": -1%s}]' % ("0" * 400),
    "deep nesting": "[" * 3000 + "]" * 3000,
    "lone surrogate in a code": '[{"code": "kev\\ud800", "part": "likelihood", "sets": true}]',
    "raw surrogate after the list": '[{"code": "kev", "part": "likelihood", "sets": true}]\ud800',
}


@pytest.mark.parametrize("name", sorted(BAD))
def test_any_malformed_list_is_dropped_whole(name):
    assert R.parse_reasons(BAD[name]) is None, name


def test_one_bad_record_drops_the_whole_list():
    assert R.parse_reasons(j(GOOD + [rec(code="nope")])) is None


def test_size_is_checked_before_parsing(monkeypatch):
    called = []
    monkeypatch.setattr(R.json, "loads", lambda *a, **k: called.append(1))
    assert R.parse_reasons("[" + " " * 5000 + "]") is None
    assert not called


def test_explain_words_everything_itself():
    row = {"impact": 4, "likelihood": 5, "confidence": "confirmed", "reasons_json": j(GOOD)}
    e = R.explain(row)
    assert e["likelihood_label"] == "Very high" and e["impact_label"] == "High"
    assert e["confidence"] == "confirmed" and e["confidence_label"] == "Confirmed"
    assert [r["code"] for r in e["reasons"]] == [r["code"] for r in GOOD]
    by = e["by_part"]
    assert [r["code"] for r in by["likelihood"]] == ["kev", "epss_high", "severity_high"]   # deciding first
    epss = next(r for r in e["reasons"] if r["code"] == "epss_high")
    assert "91%" in epss["sentence"]
    cvss = next(r for r in e["reasons"] if r["code"] == "cvss")
    assert "9.8" in cvss["sentence"]
    for r in e["reasons"]:
        assert set(r) == {"code", "part", "sets", "value", "sentence"}


def test_deciding_reasons_come_first_within_a_part():
    mixed = [{"code": "asset_owned", "part": "likelihood", "sets": False}, {"code": "kev", "part": "likelihood", "sets": True}]
    e = R.explain({"impact": 1, "likelihood": 5, "confidence": None, "reasons_json": j(mixed)})
    assert [r["code"] for r in e["by_part"]["likelihood"]] == ["kev", "asset_owned"]


def test_explain_without_reasons_or_with_bad_numbers():
    e = R.explain({"impact": 3, "likelihood": 2})
    assert e["reasons"] is None and e["confidence"] is None and e["confidence_label"] is None
    assert e["likelihood_label"] == "Low" and e["impact_label"] == "Medium"
    for bad in (0, 6, True, "4", None, 4.0, math.nan):
        assert R.explain({"impact": bad, "likelihood": bad})["impact_label"] is None


def test_every_code_and_confidence_has_words():
    assert set(R.SENTENCES) == set(R.CODES)
    assert set(R.CONFIDENCE_WORDS) == set(R.CONFIDENCES)
    assert sorted(R.LEVELS) == [1, 2, 3, 4, 5]
    for code, (parts, rng) in R.CODES.items():
        s = R.sentence(code, (rng[0] + rng[1]) / 2 if rng else None)
        assert s and s.endswith(".") and "{" not in s, code
        assert set(parts) <= set(R.PARTS)


def test_the_documentation_lists_every_code_with_its_sentence():
    import os
    import re
    import fixtures
    doc = open(os.path.join(fixtures.REPO, "docs", "likelihood-and-impact.md"), encoding="utf-8").read()
    rows = dict((m.group(1), (m.group(2), m.group(3))) for m in re.finditer(r"^\| `([a-z_]+)` \| ([a-z, ]+) \| (.+) \|$", doc, re.M))
    assert set(rows) == set(R.CODES)
    for code, (parts, text) in rows.items():
        assert tuple(p.strip() for p in parts.split(",")) == tuple(sorted(R.CODES[code][0], key=("impact", "likelihood", "confidence").index)), code
        assert text == R.SENTENCES[code].replace("{pct}", "N%").replace("{score}", "N"), code
    for n, label in R.LEVELS.items():
        assert f"| {n} | {label} |" in doc


def test_an_integer_value_in_range_is_kept_and_worded():
    assert R.parse_reasons(j([{"code": "cvss", "part": "impact", "sets": True, "value": 10}])) == [
        {"code": "cvss", "part": "impact", "sets": True, "value": 10}]
    assert R.sentence("cvss", 10) == "Its CVSS base score is 10.0."
    assert R.sentence("epss_high", 1) == "EPSS puts the chance of exploitation activity in the next 30 days at 100% (0.4 or more)."


@pytest.mark.parametrize("bad", ["4", 4.0, 4.5, 10 ** 400, -1, 0, 6, b"4", True, None, [4]])
def test_a_number_outside_one_to_five_is_no_number(bad):
    assert R.level(bad) is None and R.level_label(bad) is None
    e = R.explain({"impact": bad, "likelihood": bad, "confidence": b"confirmed", "reasons_json": b"[]"})
    assert e["impact_label"] is None and e["likelihood_label"] is None and e["confidence"] is None and e["reasons"] is None


def test_explain_never_raises_on_any_value():
    odd = [None, b"\x00", 10 ** 400, -10 ** 400, float("nan"), float("inf"), "\ud800", [], {}, True, "x" * 10000,
           '[{"code": "cvss", "part": "impact", "sets": true, "value": 1%s}]' % ("0" * 400)]
    for v in odd:
        for w in odd:
            R.explain({"impact": v, "likelihood": w, "confidence": v, "reasons_json": w})
