"""Candidate CVEs: the label rule kept equal to the scanner's scoring, a candidate never above "possible", candidates
never in findings counts, bands, reports or marks, and the asset section, the estate page, the Overview notice, and
the API."""
import html
import itertools
import json
import os
import re
import sys

import pytest

import fixtures
from app import candidates as C, db as dbm, reasons
from app.nvd import parse, store
from conftest import make_settings
from nvd_helpers import app_db, confirm, recorded
from test_feeds import publish
from test_nvd_stack import snapshot_with

sys.path.insert(0, os.path.join(fixtures.REPO, "scanner", "pipeline"))
import scoring as scanner_scoring  # noqa: E402

HOSTS = ("a.demo.test", "b.demo.test")
ROWS = [(h, "PHP", "8.1.10") for h in HOSTS] + [("a.demo.test", "nginx", "1.18.0")]
CVSS = (None, 0, 0.1, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0, 10.0)
SEVERITY = (None, "CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE")
EPSS = (None, 0.0, 0.05, 0.0999, 0.1, 0.3999, 0.4, 0.97, 1.0)


# ---------------------------------------------------------------- the label rule and the scanner's scoring
def scanner_label(cvss, severity, epss, kev):
    cve = "CVE-2024-0001"
    f = {"source": "nvd", "severity": severity.lower() if severity else None, "cvss": cvss, "cve_ids": [cve], "tags": []}
    sc = scanner_scoring.score(f, {cve: epss} if epss is not None else {}, {cve} if kev else set())
    keep = [r for r in sc["reasons"] if r["part"] != "confidence" and not r["code"].startswith("asset_")]
    return sc["likelihood"], sc["impact"], keep


def test_the_label_rule_equals_the_scanners_scoring_for_cve_only_inputs():
    n = 0
    for cvss, sev, epss, kev in itertools.product(CVSS, SEVERITY, EPSS, (False, True)):
        lab = C.label(cvss, sev, epss, kev)
        sl, si, sr = scanner_label(cvss, sev, epss, kev)
        mine = [r for r in lab["reasons"] if r["part"] != "confidence"]
        assert (lab["likelihood"], lab["impact"]) == (sl, si), (cvss, sev, epss, kev)
        key = lambda r: (scanner_scoring.PARTS.index(r["part"]), not r["sets"], r["code"])  # noqa: E731
        assert sorted(mine, key=key) == sorted(sr, key=key), (cvss, sev, epss, kev)
        n += 1
    assert n == len(CVSS) * len(SEVERITY) * len(EPSS) * 2


def test_the_documented_examples():
    assert C.label(9.8, "CRITICAL", 0.94, True)["likelihood"] == 5
    assert (C.label(7.5, "HIGH", 0.2, False)["likelihood"], C.label(7.5, "HIGH", 0.2, False)["impact"]) == (3, 4)
    assert C.label(None, "MEDIUM", None, False) == {"likelihood": 2, "impact": 3, "confidence": "possible", "reasons": [
        {"code": "epss_none", "part": "likelihood", "sets": True}, {"code": "severity_medium", "part": "impact", "sets": True},
        {"code": "version_match", "part": "confidence", "sets": True}]}


# ---------------------------------------------------------------- never above possible
def test_a_candidate_is_never_above_possible():
    bad = ("nan", float("nan"), float("inf"), -1, 11, True, "9.8", [], {})
    for cvss, sev, epss, kev in itertools.product(CVSS + bad, SEVERITY + ("x", 3), EPSS + bad, (False, True, 1, None)):
        lab = C.label(cvss, sev, epss, kev)
        assert lab["confidence"] == "possible"
        assert [r for r in lab["reasons"] if r["part"] == "confidence"] == [{"code": "version_match", "part": "confidence", "sets": True}]
        assert 1 <= lab["likelihood"] <= 5 and 1 <= lab["impact"] <= 5
        w = C.words(lab)
        assert (w["confidence"], w["confidence_label"]) == ("possible", "Possible")


def test_no_snapshot_reason_list_can_claim_the_candidate_reason():
    assert "version_match" not in reasons.CODES
    assert reasons.parse_reasons(json.dumps([{"code": "version_match", "part": "confidence", "sets": True}])) is None
    assert reasons.sentence("version_match") == ("The version the scan read is in the range this CVE affects; nothing "
                                                 "checked the weakness itself.")


# ---------------------------------------------------------------- the computation
@pytest.fixture
def s(tmp_path):
    return make_settings(tmp_path, nvd_lookups=True)


def seed(st, product="php", version="8.1.10", name="php_8110.json"):
    db = app_db(st)
    try:
        page = parse.clean_page(recorded(name))
        store.store_answer(db, (store.VERSION, product, version),
                           {"cves": page["cves"], "total": page["total"], "skipped": page["skipped"], "incomplete": False},
                           dbm.iso(), keep={(store.VERSION, product, version)})
    finally:
        db.close()


def computed(st):
    db = app_db(st)
    try:
        return C.compute(st, db)
    finally:
        db.close()


def expected_php_ids():
    out = set()
    for c in parse.clean_page(recorded("php_8110.json"))["cves"]:
        if parse.match(c["entries"], "php", "8.1.10") is not None:
            out.add(c["id"])
    return out


def test_candidates_are_the_matched_cves_of_detected_mapped_versions(s):
    snapshot_with(s, ROWS)
    assert computed(s)["rows"] == []                       # nothing stored yet
    seed(s)
    rows = computed(s)["rows"]
    ids = expected_php_ids()
    assert ids and {r["id"] for r in rows} == ids
    for r in rows:
        assert (r["product"], r["product_name"], r["version"], r["hosts"]) == ("php", "PHP", "8.1.10", list(HOSTS))
        assert r["confidence"] == "possible" and r["kev_source"] == "nvd"


def test_the_order_and_which_known_exploited_source_wins(s):
    snapshot_with(s, ROWS)
    seed(s)
    nvd_kev = {r["id"] for r in computed(s)["rows"] if r["known_exploited"]}
    publish(s.published_dir, scores={"CVE-2022-31628": 0.9, "CVE-2099-109619": 0.3}, kev={"CVE-2022-31628": "2022-10-01"})
    from app import feeds as F
    assert F.refresh(s) == "loaded"
    rows = computed(s)["rows"]
    by = {r["id"]: r for r in rows}
    # the list decides both ways: CVE-2022-31628 is listed (NVD says nothing), the NVD-only ones are not
    assert by["CVE-2022-31628"]["known_exploited"] and by["CVE-2022-31628"]["kev_added"] == "2022-10-01"
    assert all(not by[i]["known_exploited"] for i in nvd_kev if i in by and i != "CVE-2022-31628")
    assert all(r["kev_source"] == "list" for r in rows)
    assert rows[0]["id"] == "CVE-2022-31628"
    order = [(not r["known_exploited"], -(r["epss"] if r["epss"] is not None else -1), r["published"]) for r in rows]
    assert [o[:2] for o in order] == sorted(o[:2] for o in order)
    assert by["CVE-2099-109619"]["likelihood"] == 3 and by["CVE-2099-109619"]["epss"] == 0.3


def test_the_caps(s, monkeypatch):
    snapshot_with(s, ROWS)
    seed(s)
    monkeypatch.setattr(C, "MAX_PER_VERSION", 1)
    got = computed(s)
    assert len(got["rows"]) == 1 and got["truncated"]
    monkeypatch.setattr(C, "MAX_PER_VERSION", 2000)
    monkeypatch.setattr(C, "MAX_VERSIONS", 0)
    got = computed(s)
    assert got["rows"] == [] and got["truncated"]


# ---------------------------------------------------------------- never in findings
def test_candidates_never_enter_findings_counts_bands_reports_or_marks(tmp_path):
    from conftest import Browser, ORIGIN, PASSWORD, bootstrap_token
    from app.web import create_app

    def snapshot_of(st):
        b = Browser(create_app(st, start_background=False))
        tok = bootstrap_token(st)
        pre = b.pre_token("/bootstrap")
        b.c.post("/bootstrap", data={"token": tok, "username": "admin", "password": PASSWORD, "password2": PASSWORD,
                                     "owner_rule": "yes", "csrf": pre}, headers={"Origin": ORIGIN})
        b.refresh_csrf()
        o = b.get("/api/v1/overview").json()
        f = b.get("/api/v1/findings").json()
        a = b.get(f"/api/v1/assets/{HOSTS[0]}").json()
        return b, {"counts": o["counts"], "latest": o["latest"], "top": [x["finding_key"] for x in o["top"]],
                   "total": f["total"], "keys": sorted(r["finding_key"] for r in f["rows"]),
                   "asset_findings": sorted(x["finding_key"] for x in a["findings"])}

    plain = make_settings(tmp_path / "plain", nvd_lookups=True)
    snapshot_with(plain, ROWS)
    _, before = snapshot_of(plain)
    st = make_settings(tmp_path / "with", nvd_lookups=True)
    snapshot_with(st, ROWS)
    seed(st)
    publish(st.published_dir, scores={"CVE-2024-4577": 0.9}, kev={"CVE-2024-4577": "2024-06-12"})
    from app import feeds as F
    F.refresh(st)
    C.record_seen(st)
    b, after = snapshot_of(st)
    assert after == before
    assert len(b.get("/api/v1/candidates").json()["rows"]) > 0
    body = json.dumps(b.get("/api/v1/findings").json()) + json.dumps(b.get("/api/v1/overview").json())
    assert not any(i in body for i in expected_php_ids())
    db = dbm.connect(st.db_path)
    try:
        assert db.execute("SELECT COUNT(*) FROM finding_marks").fetchone()[0] == 0
    finally:
        db.close()
    # the scanner's report reads only the scan database: no candidate code path writes outside the app database
    assert not any(n.startswith("candidate") for n in os.listdir(st.published_dir))


# ---------------------------------------------------------------- pages and API
def setup_seen(s, admin):
    snapshot_with(s, ROWS)
    confirm(s)
    seed(s)
    publish(s.published_dir, scores={"CVE-2024-4577": 0.9, "CVE-2022-31628": 0.01}, kev={"CVE-2024-4577": "2024-06-12"})
    from app import feeds as F
    F.refresh(s)
    C.record_seen(s)


@pytest.fixture
def settings(tmp_path):
    return make_settings(tmp_path, nvd_lookups=True)


def test_the_asset_page_shows_candidates_apart_from_findings(settings, admin):
    setup_seen(settings, admin)
    r = admin.get(f"/assets/{HOSTS[0]}")
    assert r.status_code == 200
    t = r.text
    sec = t[t.index('id="candidates"'):]
    assert "Candidate CVEs" in t and html.escape(C.WHAT_A_MATCH_PROVES).replace("&#x27;", "&#39;") in t and '/docs/likelihood-and-impact#candidate-cves' in sec
    assert "possible (version match only)" in sec and "CVE-2024-4577" in sec and "known exploited" in sec.lower()
    assert t.index('id="candidates"') > t.index("<h2>Findings</h2>")
    assert "90%" in sec                                     # EPSS as a percentage
    only = admin.get(f"/assets/{HOSTS[0]}?cand_kev=1").text
    only = only[only.index('id="candidates"'):]
    assert "CVE-2024-4577" in only and "CVE-2022-31628" not in only
    api = admin.get(f"/api/v1/assets/{HOSTS[0]}").json()["candidates"]
    assert api["count"] == len(expected_php_ids()) and api["rows"][0]["id"] == "CVE-2024-4577"
    assert api["rows"][0]["confidence"] == "possible" and api["rows"][0]["known_exploited"] is True
    assert api["feeds"]["kev_source"] == "list" and api["feeds"]["kev_version"] == "2026.11.27"


def test_the_estate_page_and_its_filters(settings, admin):
    setup_seen(settings, admin)
    t = admin.get("/candidates").text
    assert 'href="/candidates"' in admin.get("/").text      # in the sidebar
    assert "CVE-2024-4577" in t and "2 hosts" in t and "PHP 8.1.10" in t
    assert "CVE-2022-31628" not in admin.get("/candidates?kev=1").text
    assert "CVE-2024-4577" in admin.get("/candidates?product=php").text
    assert "CVE-2024-4577" not in admin.get("/candidates?product=nginx").text
    assert admin.get("/candidates?product=../x").status_code in (200, 422)
    recent = admin.get("/candidates?recent=1").text
    assert "CVE-2022-31628" not in recent
    j = admin.get("/api/v1/candidates?kev=true").json()
    assert [r["id"] for r in j["rows"]] == ["CVE-2024-4577"] and j["rows"][0]["host_count"] == 2
    assert j["rows"][0]["hosts"] == list(HOSTS)


def test_the_overview_notice_and_mark_as_seen(settings, admin):
    setup_seen(settings, admin)
    t = admin.get("/").text
    assert "New since you last looked" in t
    assert "CVE-2024-4577, known exploited, affects 2 hosts running PHP 8.1.10" in t
    assert t.count('class="notice-line"') <= C.NOTICE_LINES
    assert 'href="/candidates?new=1"' in t
    assert "CVE-2024-4577" in admin.get("/candidates?new=1").text
    # the anti-forgery token is required
    assert admin.post("/candidates/seen", csrf=False).status_code == 403
    r = admin.post("/candidates/seen")
    assert r.status_code == 303
    assert "New since you last looked" not in admin.get("/").text
    assert "CVE-2024-4577" not in admin.get("/candidates?new=1").text
    db = dbm.connect(settings.db_path)
    try:
        row = db.execute("SELECT actor, action FROM audit_log WHERE action='candidates-seen'").fetchone()
        assert tuple(row) == ("admin", "candidates-seen")
    finally:
        db.close()


def test_no_notice_when_nothing_is_new(settings, admin):
    snapshot_with(settings, ROWS)
    assert "New since you last looked" not in admin.get("/").text


def test_hostile_values_in_the_cache_never_reach_the_page_as_markup(settings, admin):
    setup_seen(settings, admin)
    t = admin.get("/candidates").text + admin.get(f"/assets/{HOSTS[0]}").text
    assert "<script>alert" not in t
    assert re.search(r"CVE-\d{4}-\d{4,7}", t)


# ---------------------------------------------------------------- addendum: cost, cache, prune, links, wording
@pytest.fixture(autouse=True)
def fresh_cache():
    C.forget()
    yield
    C.forget()


def big_store(st, versions=500, per=2000, pool=20000):
    """500 answered OpenSSL versions of 2,000 CVEs each, every CVE in range (the reviewer's bench shape)."""
    db = app_db(st)
    t = dbm.iso()
    ents = json.dumps([{"p": "openssl", "v": "*", "si": "1.0.0", "ee": "9.0.0"}])
    db.execute("BEGIN")
    db.executemany("INSERT INTO nvd_cves(id, published, severity, score, cvss_version, entries, stored_at) VALUES(?,?,?,?,?,?,?)",
                   [(f"CVE-2020-{i:05d}", "2024-01-01T00:00:00", "HIGH", 7.5, "3.1", ents, t) for i in range(pool)])
    pairs = {}
    for v in range(versions):
        ver = f"1.{v // 100}.{v % 100}"
        lid = db.execute("INSERT INTO nvd_lookups(kind, product, ref, state, fetched_at, answered_at) "
                         "VALUES('version','openssl',?,'answered',?,?)", (ver, t, t)).lastrowid
        db.executemany("INSERT INTO nvd_lookup_cves(lookup_id, cve_id) VALUES(?,?)",
                       [(lid, f"CVE-2020-{(v * 37 + j) % pool:05d}") for j in range(per)])
        pairs[("version", "openssl", ver)] = {f"h{v}-{k}.demo.test" for k in range(3)}
    db.execute("COMMIT")
    return db, pairs


def test_the_caps_hold_with_500_versions_of_2000_cves_each(s, monkeypatch):
    db, pairs = big_store(s)
    calls = []
    real = store.cves_of
    monkeypatch.setattr(C.store, "cves_of", lambda d, lid: calls.append(lid) or real(d, lid))
    try:
        got = C.compute(s, db, pairs=pairs)
    finally:
        db.close()
    assert len(got["rows"]) == C.MAX_TRIPLES and got["truncated"]
    assert len(calls) == C.MAX_TRIPLES // C.MAX_PER_VERSION      # the outer loop stops at the cap: 10 versions read


def test_no_answer_means_the_snapshot_is_not_read(s, monkeypatch):
    snapshot_with(s, ROWS)
    calls = []
    monkeypatch.setattr(C.store, "component_hosts", lambda st: calls.append(1) or {})
    db = app_db(s)
    try:
        assert C.compute(s, db)["rows"] == [] and calls == []
    finally:
        db.close()


def test_two_requests_with_an_unchanged_key_read_the_snapshot_once(settings, admin, monkeypatch):
    setup_seen(settings, admin)
    C.forget()
    calls = []
    real = C.compute                     # the one place candidates read the snapshot (store.component_hosts)
    monkeypatch.setattr(C, "compute", lambda st, d, pairs=None: calls.append(1) or real(st, d, pairs))
    assert admin.get("/candidates").status_code == 200
    assert admin.get(f"/assets/{HOSTS[0]}").status_code == 200
    assert admin.get("/").status_code == 200
    assert len(calls) == 1
    seed(settings, "nginx", "1.18.0", "nginx_1180.json")          # a stored answer changes the key
    assert admin.get("/candidates").status_code == 200
    assert len(calls) == 2
    from test_feeds import publish as pub
    from app import feeds as F
    pub(settings.published_dir, scores={"CVE-2024-4577": 0.5}, kev={})
    F.refresh(settings)                                          # new feeds change the key
    assert admin.get("/candidates").status_code == 200
    assert len(calls) == 3


def test_two_concurrent_requests_compute_once(s, monkeypatch):
    import threading
    import time as _time
    snapshot_with(s, ROWS)
    seed(s)
    calls = []

    def slow(st):
        calls.append(1)
        _time.sleep(0.3)
        return {}
    monkeypatch.setattr(C.store, "component_hosts", slow)

    def one():
        db = app_db(s)
        try:
            C.current(s, db)
        finally:
            db.close()
    ts = [threading.Thread(target=one) for _ in range(2)]
    for t in ts:
        t.start()
    for t in ts:
        t.join(5)
    assert len(calls) == 1


def test_pruning_never_removes_or_redates_a_current_triple(s, monkeypatch):
    """The reviewer's shape: one triple always current and seen first; four that come and go; the cap is 3."""
    db = app_db(s)
    db.execute("INSERT INTO nvd_lookups(kind, product, ref, state, fetched_at, answered_at) VALUES('version','php','8.1.1','answered','x','x')")
    db.close()
    monkeypatch.setattr(C, "MAX_SEEN", 3)
    cur = [{"id": "CVE-2024-0001", "product": "php", "version": "8.1.1"}]
    stale = [{"id": f"CVE-2024-{i:04d}", "product": "php", "version": "8.1.2"} for i in range(2, 6)]
    monkeypatch.setattr(C, "current", lambda st, d: {"rows": cur})
    C.record_seen(s, now="2026-01-01T00:00:00Z")
    for i, r in enumerate(stale):
        monkeypatch.setattr(C, "current", lambda st, d, r=r: {"rows": cur + [r]})
        C.record_seen(s, now=f"2026-01-0{i + 2}T00:00:00Z")
    monkeypatch.setattr(C, "current", lambda st, d: {"rows": cur})
    C.record_seen(s, now="2026-03-01T00:00:00Z")
    db = app_db(s)
    try:
        rows = {r["cve"]: r["first_seen"] for r in db.execute("SELECT cve, first_seen FROM candidate_seen")}
    finally:
        db.close()
    assert rows["CVE-2024-0001"] == "2026-01-01T00:00:00Z"        # kept, with its first date
    assert len(rows) <= 3 and "CVE-2024-0002" not in rows         # the oldest stale ones went


def test_a_mark_as_seen_between_compute_and_write_cannot_hide_a_new_triple(settings, admin, monkeypatch):
    snapshot_with(settings, ROWS)
    seed(settings)
    real = C.current

    def then_mark(st, d):
        got = real(st, d)
        db2 = dbm.connect(st.db_path)
        try:
            C.mark_seen(db2, 1, "admin", "127.0.0.1", 0)           # the person marks while the tick is between steps
        finally:
            db2.close()
        return got
    monkeypatch.setattr(C, "current", then_mark)
    assert C.record_seen(settings) > 0
    monkeypatch.setattr(C, "current", real)
    assert "New since you last looked" in admin.get("/").text


def test_host_names_are_linked_only_in_the_host_name_form(settings, admin, monkeypatch):
    setup_seen(settings, admin)
    bad = ["x/../../candidates?new=1#", 'a"b.demo.test', "<b>.demo.test"]
    monkeypatch.setattr(C.store, "component_hosts",
                        lambda st: {(store.VERSION, "php", "8.1.10"): set(HOSTS) | set(bad)})
    C.forget()
    t = admin.get("/candidates").text
    for h in HOSTS:
        assert f'href="/assets/{h}#candidates"' in t
    assert 'href="/assets/x' not in t and 'href="/assets/a%22' not in t and 'href="/assets/a"' not in t
    assert 'href="/assets/%3C' not in t and 'href="/assets/<' not in t
    assert "x/../../candidates?new=1#" in t and "a&#34;b.demo.test" in t and "&lt;b&gt;.demo.test" in t


def test_a_probability_under_a_tenth_of_a_percent_reads_under_0_1():
    assert C.pct(0.00001) == "under 0.1%" and C.pct(0.0) == "under 0.1%"
    assert C.pct(0.001) == "0.1%" and C.pct(0.9) == "90%" and C.pct(None) is None
    assert reasons.sentence("epss_low", 0.00004) == ("EPSS puts the chance of exploitation activity in the next 30 days at "
                                                     "under 0.1% (under 0.1).")


def test_a_listed_cve_without_a_date_shows_the_badge_without_a_date(settings, admin):
    snapshot_with(settings, ROWS)
    seed(settings)
    publish(settings.published_dir, scores={"CVE-2024-4577": 0.9}, kev={"CVE-2024-4577": None})
    from app import feeds as F
    assert F.refresh(settings) == "loaded"
    rows = admin.get("/api/v1/candidates").json()["rows"]
    r = [x for x in rows if x["id"] == "CVE-2024-4577"][0]
    assert r["known_exploited"] is True and r["kev_added"] is None and r["likelihood"] == 5
    t = admin.get("/candidates").text
    row = t[t.index("CVE-2024-4577"):]
    row = row[:row.index("</tr>")]
    assert "known exploited</span>" in row and "added" not in row
