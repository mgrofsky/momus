"""What one scanned site can make the brain ask NVD about: at most 3 versions of one product and 12 lookups per host,
inside the cap of 500, after the operator's own version-watch versions and watch CVE ids. Also the version routes
(every version valid_version accepts, nothing it refuses), host links on the product version page, the final URL
check's version form, the migration's product CHECK, the entries kept per CVE, and the listed count for a product
with two NVD pairs."""
import os
import re
import shutil
import sqlite3

import httpx2
import pytest

from app import db as dbm
from app.nvd import client as C, parse as P, store, views
from conftest import make_settings
from nvd_helpers import Clock, FakeNVD, add_watch, app_db, confirm, empty_answer, nvd_settings, step
from test_nvd_stack import NOW, _at_8, run_until_idle, snapshot_with

WATCH_KEYS = [("version", "apache-httpd", "2.4.49"), ("cve", "", "CVE-2021-41773")]


# ---------------------------------------------------------------- item 1: one host cannot fill the cap
def test_one_hostile_host_cannot_push_out_the_real_lookups(tmp_path):
    s = nvd_settings(tmp_path)
    rows = [("evil.demo.test", "jQuery", f"1.{i}.0") for i in range(520)]
    rows += [("real.demo.test", "nginx", "1.18.0"), ("real.demo.test", "PHP", "8.1.10")]
    snapshot_with(s, rows)
    add_watch(s)
    db = app_db(s)
    kept, more = store.limited(store.wanted_hosts(s, db))
    for k in WATCH_KEYS + [("version", "nginx", "1.18.0"), ("version", "php", "8.1.10")]:
        assert k in kept, k
    assert sum(1 for k in kept if k[1] == "jquery") == 0          # more than 3 versions of one product: none wanted
    assert more == 0


def test_a_host_adds_at_most_three_versions_of_a_product_and_twelve_lookups(tmp_path):
    s = nvd_settings(tmp_path)
    many = ["PHP", "nginx", "Apache", "Drupal", "WordPress", "Joomla", "jQuery", "Bootstrap", "Django", "Express",
            "Grafana", "Jenkins", "GitLab", "Moodle"]
    rows = [("evil.demo.test", n, v) for n in many for v in ("1.0", "1.1", "1.2")]          # 14 products x 3 versions
    snapshot_with(s, rows)
    want = store.wanted_hosts(s, app_db(s))
    assert len(want) == 12
    # by product id, then version: apache-httpd, bootstrap, django, drupal (3 each)
    assert sorted(want) == sorted(("version", p, v) for p in ("apache-httpd", "bootstrap", "django", "drupal") for v in ("1.0", "1.1", "1.2"))


def test_a_pair_another_host_reports_is_still_wanted(tmp_path):
    s = nvd_settings(tmp_path)
    rows = [("evil.demo.test", "Apache", f"2.4.{i}") for i in range(10)]       # over 3 versions: none on its account
    rows += [("evil.demo.test", n, "1.0") for n in ("Drupal", "Django", "Express", "Grafana", "Jenkins", "GitLab", "Moodle",
                                                      "Joomla", "jQuery", "Bootstrap", "Kibana", "Redis", "nginx")]
    rows += [("good.demo.test", "Apache", "2.4.3"), ("good.demo.test", "Redis", "1.0")]
    snapshot_with(s, rows)
    want = store.wanted_hosts(s, app_db(s))
    assert want[("version", "apache-httpd", "2.4.3")] == 1          # on good's account only (evil's Apache versions do not count)
    assert ("version", "apache-httpd", "2.4.0") not in want
    assert want[("version", "nginx", "1.0")] == 1                    # evil's 12th pair by product id
    assert want[("version", "redis", "1.0")] == 1                    # evil's 13th, still wanted on good's account


def test_fifty_hostile_hosts_cannot_remove_a_watch_version_or_cve(tmp_path, monkeypatch):
    s = nvd_settings(tmp_path)
    products_ = ["PHP", "nginx", "Drupal", "WordPress", "Joomla", "jQuery", "Bootstrap", "Django", "Express", "Grafana",
                 "Jenkins", "GitLab"]
    rows = [(f"evil{h}.demo.test", n, f"{h}.{v}") for h in range(50) for n in products_ for v in (1, 2, 3)]
    snapshot_with(s, rows)
    add_watch(s)
    want = store.wanted_hosts(s, app_db(s))
    assert len(want) > store.MAX_LOOKUPS
    kept, more = store.limited(want)
    assert len(kept) == store.MAX_LOOKUPS and more > 0
    for k in WATCH_KEYS:
        assert k in kept, k
    assert store.ranked(want)[:2] == WATCH_KEYS                   # watch versions first, then watch CVE ids


def test_look_up_now_still_works_when_components_fill_the_cap(tmp_path):
    s = nvd_settings(tmp_path)
    products_ = ["PHP", "nginx", "Drupal", "WordPress", "Joomla", "jQuery", "Bootstrap", "Django", "Express", "Grafana",
                 "Jenkins", "GitLab"]
    snapshot_with(s, [(f"evil{h}.demo.test", n, f"{h}.{v}") for h in range(50) for n in products_ for v in (1, 2, 3)])
    add_watch(s)
    confirm(s)
    nvd, clock = FakeNVD(), Clock()
    db = app_db(s)
    # every wanted lookup answered once, so nothing is "never asked"
    for k in store.limited(store.wanted_hosts(s, db))[0]:
        target = (k[0], k[1], k[2]) if k[0] == "version" else ("cve", [k[2]])
        store.store_answer(db, target, {"cves": [], "total": 0, "skipped": 0, "incomplete": False}, "2030-01-03T03:59:00Z")
    assert step(s, nvd, clock, NOW) == "idle"
    assert store.queue_watch(s, db, "httpd") == 2
    assert step(s, nvd, clock, NOW) == "answered"
    assert "apache:http_server:2.4.49" in nvd.requests[-1][0]


def test_the_asset_page_names_the_per_host_limits(tmp_path):
    s = nvd_settings(tmp_path)
    host = "target.demo.test"
    rows = [(host, "jQuery", f"3.{i}.0") for i in range(4)]
    rows += [(host, n, "1.0") for n in ("Drupal", "Django", "Express", "Grafana", "Jenkins", "GitLab", "Moodle", "Joomla",
                                         "Bootstrap", "Kibana", "Redis", "nginx", "WordPress")]
    snapshot_with(s, rows)
    confirm(s)
    from app.web import create_app
    from conftest import Browser, bootstrap_token, PASSWORD, ORIGIN
    app = create_app(s, start_background=False)
    b = Browser(app)
    pre = b.pre_token("/bootstrap")
    b.c.post("/bootstrap", data={"token": bootstrap_token(s), "username": "admin", "password": PASSWORD, "password2": PASSWORD,
                                 "owner_rule": "yes", "csrf": pre}, headers={"Origin": ORIGIN})
    b.refresh_csrf()
    lk = {(c["name"], c["version"]): c["lookup"] for c in b.get(f"/api/v1/assets/{host}").json()["components"]}
    assert lk[("jQuery", "3.0.0")]["reason"] == "host-versions"
    assert lk[("jQuery", "3.0.0")]["words"] == "Not looked up: this host reports more than 3 versions of this product."
    # 13 single-version products: by product id the 13th is wordpress
    assert lk[("WordPress", "1.0")]["reason"] == "host-cap"
    assert lk[("WordPress", "1.0")]["words"] == "Not looked up: this host already has 12 lookups."
    assert lk[("Drupal", "1.0")]["state"] == "waiting"
    html = b.get(f"/assets/{host}").text
    assert views.WORDS["host-versions"] in html and views.WORDS["host-cap"] in html


# ---------------------------------------------------------------- item 2: every version valid_version accepts has a page
def _signed_in(s):
    from app.web import create_app
    from conftest import Browser, bootstrap_token, PASSWORD, ORIGIN
    app = create_app(s, start_background=False)
    b = Browser(app)
    pre = b.pre_token("/bootstrap")
    b.c.post("/bootstrap", data={"token": bootstrap_token(s), "username": "admin", "password": PASSWORD, "password2": PASSWORD,
                                 "owner_rule": "yes", "csrf": pre}, headers={"Origin": ORIGIN})
    b.refresh_csrf()
    return b


GOOD_VERSIONS = ["8", "8.1", "123456.123456.1234.1"]          # the last is 20 characters
BAD_VERSIONS = ["123456.123456.12345.1", "8.", ".8", "08", "1.2.3.4.5", "10.89.47.10", "8a", "8.1.10p1", "8..1"]


def test_both_version_routes_take_every_version_valid_version_accepts(tmp_path):
    assert len(GOOD_VERSIONS[-1]) == 20 and all(P.valid_version(v) for v in GOOD_VERSIONS)
    assert not any(P.valid_version(v) for v in BAD_VERSIONS)
    s = nvd_settings(tmp_path)
    snapshot_with(s, [("target.demo.test", "PHP", "8")])
    add_watch(s, wid="php-w", product="php", cves=("CVE-2024-4577",), floors={"8.1": 10}, hosts=[("h.demo.test", "8.1", "PASS")])
    confirm(s)
    b = _signed_in(s)
    for v in GOOD_VERSIONS:
        assert b.get(f"/lookups/php/{v}").status_code == 200, v
    assert b.get("/version-watch/php-w/nvd/8.1").status_code == 200
    for v in ("8", GOOD_VERSIONS[-1]):            # the route takes it; no host in the watch's result reports it
        r = b.get(f"/version-watch/php-w/nvd/{v}")
        assert r.status_code == 404 and "No host in this watch" in r.text, v
    for v in BAD_VERSIONS:
        assert b.get(f"/lookups/php/{v}").status_code in (404, 422), v
        assert b.get(f"/version-watch/php-w/nvd/{v}").status_code in (404, 422), v
    nvd, clock = FakeNVD(), Clock()
    run_until_idle(s, nvd, clock)
    lk = {(c["name"], c["version"]): c["lookup"] for c in b.get("/api/v1/assets/target.demo.test").json()["components"]}
    assert lk[("PHP", "8")]["state"] == "looked-up"
    assert 'href="/lookups/php/8"' in b.get("/assets/target.demo.test").text


# ---------------------------------------------------------------- item 3: host names on the product version page
def test_host_names_on_the_product_version_page_are_checked_and_encoded(tmp_path):
    s = nvd_settings(tmp_path)
    names = ["../logout", "x?y#z", "<b>bold</b>.demo.test", "ok.demo.test"]
    snapshot_with(s, [(n, "PHP", "8.1.10") for n in names])
    confirm(s)
    b = _signed_in(s)
    html = b.get("/lookups/php/8.1.10").text
    hosts = re.search(r"Hosts in the current snapshot that run this version: (.*?)\. A candidate", html, re.S).group(1)
    assert '<a href="/assets/ok.demo.test"><code>ok.demo.test</code></a>' in hosts
    assert hosts.count("<a ") == 1
    for shown in ("<code>../logout</code>", "<code>x?y#z</code>", "<code>&lt;b&gt;bold&lt;/b&gt;.demo.test</code>"):
        assert shown in hosts, shown
    assert "<b>" not in hosts


# ---------------------------------------------------------------- item 4: the final URL check refuses what the builder refuses
BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString=cpe:2.3:a:"


def test_the_final_url_check_takes_only_strict_versions():
    assert P.VERSION_RE.pattern == r"(?=.{1,20}\Z)" + C._VERSION_RX          # the same strict form as the builder
    for v in ("abc", "1.2a", "01.2", "1..2", "1.2.3.4.5", "1.", ".1", "123456.123456.12345.1", "1234567", "a.b.c", "198.51.100.7z"):
        with pytest.raises(C.RefusedQuery):
            C.check_url(f"{BASE}php:php:{v}&noRejected")
    for v in ("8", "8.1.10", "123456.123456.1234.1", "0.0"):
        assert C.check_url(f"{BASE}php:php:{v}&noRejected")
    # the probe's other cases
    for u in (f"{BASE}joomla:joomla\\!:1.2&noRejected", f"{BASE}joomla:joomla%5c%21:1.2&noRejected",
              f"{BASE}php:php:1.2&noRejected\n", f"{BASE}nodejsXnode.js:1.2&noRejected"):
        with pytest.raises(C.RefusedQuery):
            C.check_url(u)
    assert C.check_url(f"{BASE}joomla:joomla%5C%21:1.2&noRejected") and C.check_url(f"{BASE}nodejs:node.js:1.2&noRejected")
    # a four-part value that reads as an IPv4 address: refused by the builder and by the final check
    for v in ("10.89.47.10", "203.0.113.9", "192.0.2.1"):
        with pytest.raises(C.RefusedQuery):
            C.version_query("php", v)
        with pytest.raises(C.RefusedQuery):
            C.check_url(f"{BASE}php:php:{v}&noRejected")
    assert C.check_url(f"{BASE}php:php:1.2.3.256&noRejected")                # four parts, not an address


# ---------------------------------------------------------------- item 5: the migration's CHECK holds only a product id
def test_the_product_check_takes_only_an_empty_text_or_an_id(tmp_path):
    path = _at_8(tmp_path)
    c = dbm.connect(path)
    for i in range(1, 51):
        c.execute("INSERT INTO nvd_lookups(kind,product,ref,state,fetched_at) VALUES('version','php',?,'answered','t')", (f"1.{i}",))
    c.execute("INSERT INTO nvd_lookups(kind,product,ref,state,fetched_at) VALUES('cve','','CVE-2021-41773','answered','t')")
    c.execute("INSERT INTO nvd_queue(kind,product,ref,wanted_at) VALUES('version','apache-httpd','2.4.49','t')")
    c.close()
    assert dbm.migrate(path) == [9, 10, 11, 12, 13, 14, 15]
    c = dbm.connect(path)
    try:
        assert c.execute("SELECT COUNT(*) FROM nvd_lookups").fetchone()[0] == 51
        assert c.execute("SELECT COUNT(*) FROM nvd_queue").fetchone()[0] == 1
        for ok in ("", "php", "x" * 32, "a-b", "9x", "jquery-ui"):
            c.execute("INSERT INTO nvd_queue(kind,product,ref,wanted_at) VALUES('version',?,'1','t')", (ok,))
            c.execute("DELETE FROM nvd_queue WHERE ref='1'")
        for bad in ("-", "-php", "a]", "a^", "ä", "php\n", "x" * 33, "PHP", 123, b"php", "a\\b", "[", "a*", "a_b", " php"):
            for sql in ("INSERT INTO nvd_queue(kind,product,ref,wanted_at) VALUES('version',?,'1','t')",
                        "INSERT INTO nvd_lookups(kind,product,ref,state,fetched_at) VALUES('version',?,'9','answered','t')"):
                with pytest.raises(sqlite3.IntegrityError):
                    c.execute(sql, (bad,))
        assert c.execute("PRAGMA foreign_key_check").fetchall() == [] and c.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    finally:
        c.close()


# ---------------------------------------------------------------- item 6: entries kept per CVE; distinct count for two pairs
def test_the_looked_up_products_entries_are_kept_first():
    others = [{"vulnerable": True, "criteria": f"cpe:2.3:a:wordpress:wordpress:1.{i}:*:*:*:*:*:*:*"} for i in range(60)]
    mine = {"vulnerable": True, "criteria": "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*", "versionEndExcluding": "8.1.20"}
    cve = {"id": "CVE-2026-1000", "published": "2026-01-01T00:00:00.000", "configurations": [{"nodes": [{"cpeMatch": others + [mine]}]}]}
    r = P.clean_cve(cve, product="php")
    assert len(r["entries"]) == P.MAX_ENTRIES_PER_CVE and r["entries"][0]["p"] == "php"
    assert P.match(r["entries"], "php", "8.1.10") is not None
    assert P.match(P.clean_cve(cve)["entries"], "php", "8.1.10") is None          # without the product: the old cut


def _cve(cid, crit):
    return {"cve": {"id": cid, "published": "2026-01-01T00:00:00.000",
                    "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": crit}]}]}]}}


def test_a_cve_listed_under_both_names_is_counted_once(tmp_path):
    s = nvd_settings(tmp_path)
    snapshot_with(s, [("a.demo.test", "IIS", "10.0")])
    confirm(s)
    a = _cve("CVE-2026-2000", "cpe:2.3:a:microsoft:internet_information_services:10.0:*:*:*:*:*:*:*")
    both = _cve("CVE-2026-2001", "cpe:2.3:a:microsoft:internet_information_services:10.0:*:*:*:*:*:*:*")
    b = _cve("CVE-2026-2002", "cpe:2.3:a:microsoft:internet_information_server:10.0:*:*:*:*:*:*:*")

    def answer(request):
        vulns = [a, both] if "internet_information_services:" in str(request.url) else [both, b]
        return httpx2.Response(200, json={**empty_answer(), "resultsPerPage": 2, "totalResults": 2, "vulnerabilities": vulns})
    nvd, clock = FakeNVD(answer), Clock()
    assert step(s, nvd, clock, NOW) == "answered"
    row = store.lookup(app_db(s), "version", "iis", "10.0")
    assert row["total"] == 3 and row["stored"] == 3
    b_ = _signed_in(s)
    assert "NVD listed 3 CVE(s) for this version" in b_.get("/lookups/iis/10.0").text


def test_an_answer_cut_by_the_page_cap_gives_no_exact_number(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "MAX_PAGES", 1)
    s = nvd_settings(tmp_path)
    snapshot_with(s, [("a.demo.test", "PHP", "8.1.10")])
    confirm(s)
    one = _cve("CVE-2026-3000", "cpe:2.3:a:php:php:8.1.10:*:*:*:*:*:*:*")
    nvd = FakeNVD(lambda r: httpx2.Response(200, json={**empty_answer(), "resultsPerPage": 1, "totalResults": 4, "vulnerabilities": [one]}))
    assert step(s, nvd, Clock(), NOW) == "incomplete"
    html = _signed_in(s).get("/lookups/php/8.1.10").text
    assert "NVD listed more CVEs for this version than the first pages of its answer hold" in html
    assert "NVD listed 4 CVE(s)" not in html
