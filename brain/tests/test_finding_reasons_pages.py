"""The finding page, the findings list, and the API show likelihood and impact in words, the confidence, and the
reasons, in the brain's own words only. A snapshot without the two columns still lists and shows every finding."""
import json
import os
import sqlite3

import fixtures

ENV, GIT, CFG = fixtures.K["env"], fixtures.K["git"], fixtures.K["cfg"]
GOOD = [{"code": "exposure_tag", "part": "likelihood", "sets": True}, {"code": "asset_owned", "part": "likelihood", "sets": True},
        {"code": "epss_medium", "part": "likelihood", "sets": False, "value": 0.1},
        {"code": "internet_facing", "part": "likelihood", "sets": False},
        {"code": "triage_credential", "part": "impact", "sets": True}, {"code": "cvss", "part": "impact", "sets": False, "value": 7.5},
        {"code": "check_matched", "part": "confidence", "sets": True}, {"code": "verify_confirmed", "part": "confidence", "sets": False}]
HOSTILE_REASONS = json.dumps([{"code": "kev", "part": "likelihood", "sets": True, "note": fixtures.HOSTILE}])


def rewrite(settings, columns=True, rows=None):
    """Change the published snapshot's finding_observations: drop the two columns, or set them per finding key."""
    run = "full-2"
    path = os.path.join(settings.published_dir, "snapshots", f"{run}.sqlite")
    db = sqlite3.connect(path)
    try:
        if not columns:
            for col in ("confidence", "reasons_json"):
                db.execute(f"ALTER TABLE finding_observations DROP COLUMN {col}")
        for key, (conf, rj) in (rows or {}).items():
            db.execute("UPDATE finding_observations SET confidence=?, reasons_json=? WHERE finding_key=?", (conf, rj, key))
        db.commit()
    finally:
        db.close()
    fixtures.write_latest(settings.published_dir, run)


def test_a_snapshot_without_the_columns_still_lists_and_shows_findings(admin, published, settings):
    rewrite(settings, columns=False)
    rows = admin.get("/api/v1/findings?state=open").json()["rows"]
    assert {r["finding_key"] for r in rows} == {ENV, GIT, CFG}
    for r in rows:
        assert r["confidence"] is None and r["reasons"] is None and r["likelihood_label"] == "High" and r["impact_label"] == "High"
    assert admin.get("/api/v1/findings?confidence=confirmed").json()["rows"] == []
    d = admin.get(f"/api/v1/findings/{ENV}").json()
    assert d["finding"]["finding_key"] == ENV and d["finding"]["reasons"] is None
    page = admin.get(f"/findings/{ENV}").text
    assert "<strong>High</strong> (4 of 5)" in page and "not recorded" in page and 'class="reasons"' not in page
    assert ENV in admin.get("/findings").text
    assert ENV in admin.get("/").text                         # the overview's top open findings
    assert ENV in admin.get("/assets/target.demo.test").text


def test_the_finding_page_shows_words_and_reasons(admin, published, settings):
    rewrite(settings, rows={ENV: ("confirmed", json.dumps(GOOD)), GIT: ("likely", None)})
    page = admin.get(f"/findings/{ENV}").text
    assert "<dt>Likelihood</dt><dd><strong>High</strong> (4 of 5)" in page
    assert "<dt>Impact</dt><dd><strong>High</strong> (4 of 5)" in page
    assert '<span class="tag conf-confirmed">confirmed</span> A check observed the condition on the host.' in page
    like = page[page.index("<dt>Likelihood</dt>"):page.index("<dt>Impact</dt>")]
    order = [like.index(s) for s in ("The check is of a kind", "The host is yours.", "10%", "The scanner reached it")]
    assert order == sorted(order) and like.count('<span class="tag decides">decides</span>') == 2
    imp = page[page.index("<dt>Impact</dt>"):page.index("<dt>Confidence</dt>")]
    assert "Triage found a readable credential." in imp and "Its CVSS base score is 7.5." in imp
    assert imp.index("Triage found") < imp.index("CVSS base score")
    assert 'href="/docs/likelihood-and-impact"' in page
    for k in ("Score", "Band", "CVSS", "EPSS", "In KEV", "Fix within (days)"):
        assert f"<dt>{k}</dt>" in page
    git = admin.get(f"/findings/{GIT}").text
    assert "conf-likely" in git and 'class="reasons"' not in git


def test_untrusted_columns_are_dropped_and_never_shown(admin, published, settings):
    rewrite(settings, rows={ENV: ("<script>alert(1)</script>", HOSTILE_REASONS), GIT: ("Confirmed", "[" * 5000),
                            CFG: ("possible", '[{"code": "cvss", "part": "impact", "sets": true, "value": NaN}]')})
    for key in (ENV, GIT, CFG):
        page = admin.get(f"/findings/{key}").text
        assert "<script>alert(1)</script>" not in page and "&lt;script&gt;alert(1)&lt;/script&gt;" not in page
        assert 'class="reasons"' not in page and "Confirmed" not in page
        f = admin.get(f"/api/v1/findings/{key}").json()["finding"]
        assert f["reasons"] is None and "reasons_json" not in f
    assert admin.get(f"/api/v1/findings/{ENV}").json()["finding"]["confidence"] is None
    assert admin.get(f"/api/v1/findings/{CFG}").json()["finding"]["confidence"] == "possible"


def test_the_list_shows_labels_and_filters_by_confidence(admin, published, settings):
    rewrite(settings, rows={ENV: ("confirmed", json.dumps(GOOD)), GIT: ("likely", None), CFG: ("possible", None)})
    text = admin.get("/findings?state=open").text
    assert "<th>Likelihood · impact</th>" in text and "High · High" in text
    assert '<span class="tag conf-confirmed">confirmed</span>' in text and '<span class="tag conf-likely">likely</span>' in text
    assert '<select name="confidence">' in text
    for conf, key in (("confirmed", ENV), ("likely", GIT), ("possible", CFG)):
        rows = admin.get(f"/api/v1/findings?confidence={conf}").json()["rows"]
        assert [r["finding_key"] for r in rows] == [key]
        page = admin.get(f"/findings?confidence={conf}").text
        assert key in page and f'<option selected>{conf}</option>' in page
    assert admin.get("/api/v1/findings?confidence=evidence").status_code == 422
    assert ENV in admin.get("/findings?confidence=nonsense").text          # an unknown value is ignored, never echoed
    assert "nonsense" not in admin.get("/findings?confidence=nonsense").text


def test_the_api_finding_object(admin, published, settings):
    rewrite(settings, rows={ENV: ("confirmed", json.dumps(GOOD))})
    f = admin.get(f"/api/v1/findings/{ENV}").json()["finding"]
    assert f["confidence"] == "confirmed" and f["likelihood_label"] == "High" and f["impact_label"] == "High"
    assert [r["code"] for r in f["reasons"]] == [r["code"] for r in GOOD]
    epss = f["reasons"][2]
    assert epss == {"code": "epss_medium", "part": "likelihood", "sets": False, "value": 0.1,
                    "sentence": "EPSS puts the chance of exploitation activity in the next 30 days at 10% (0.1 to 0.4)."}
    assert f["reasons"][3]["value"] is None
    row = next(r for r in admin.get("/api/v1/findings?state=open").json()["rows"] if r["finding_key"] == ENV)
    assert row["reasons"] == f["reasons"] and "reasons_json" not in row


def test_marks_do_not_go_stale_when_reasons_change(admin, published, settings):
    from test_marks import mark
    mark(admin, ENV)
    rewrite(settings, rows={ENV: ("confirmed", json.dumps(GOOD))})
    assert admin.get(f"/api/v1/findings/{ENV}").json()["mark"]["stale"] is False


HUGE = '[{"code": "cvss", "part": "impact", "sets": true, "value": 1%s}]' % ("0" * 400)


def test_one_hostile_row_leaves_every_page_and_the_api_answering(admin, published, settings):
    rewrite(settings, rows={ENV: ("confirmed", HUGE), GIT: ("likely", json.dumps(GOOD))})
    for path in ("/", "/findings", "/findings?state=open", f"/findings/{ENV}", f"/findings/{GIT}", "/assets/target.demo.test",
                 "/api/v1/overview", "/api/v1/findings?state=open", f"/api/v1/findings/{ENV}", "/api/v1/assets/target.demo.test",
                 "/findings?confidence=confirmed"):
        assert admin.get(path).status_code == 200, path
    rows = {r["finding_key"]: r for r in admin.get("/api/v1/findings?state=open").json()["rows"]}
    assert set(rows) == {ENV, GIT, CFG}
    assert rows[ENV]["reasons"] is None and rows[ENV]["confidence"] == "confirmed"
    assert [r["code"] for r in rows[GIT]["reasons"]] == [r["code"] for r in GOOD]


def bad_numbers(settings, value):
    path = os.path.join(settings.published_dir, "snapshots", "full-2.sqlite")
    db = sqlite3.connect(path)
    try:
        db.execute("UPDATE finding_observations SET impact=?, likelihood=? WHERE finding_key=?", (value, value, ENV))
        db.commit()
    finally:
        db.close()
    fixtures.write_latest(settings.published_dir, "full-2")


import pytest  # noqa: E402


# INTEGER affinity stores "4" and 4.0 as the integer 4, so these are the values that stay what they are in the column
@pytest.mark.parametrize("value", ["four", 4.5, 10 ** 15, b"4", "<b>9</b>"])
def test_impact_and_likelihood_outside_one_to_five_are_null(admin, published, settings, value):
    bad_numbers(settings, value)
    d = admin.get(f"/api/v1/findings/{ENV}").json()
    for k in ("impact", "likelihood", "impact_label", "likelihood_label"):
        assert d["finding"][k] is None, k
    assert d["score"]["impact"] is None and d["score"]["likelihood"] is None
    row = next(r for r in admin.get("/api/v1/findings?state=open").json()["rows"] if r["finding_key"] == ENV)
    assert row["impact"] is None and row["likelihood"] is None and row["impact_label"] is None
    page = admin.get(f"/findings/{ENV}").text
    assert "of 5)" not in page[page.index("<dt>Likelihood</dt>"):page.index("<dt>Confidence</dt>")]
    assert "&lt;b&gt;9" not in page and "<b>9</b>" not in page
