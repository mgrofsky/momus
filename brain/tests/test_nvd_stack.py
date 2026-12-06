"""Vulnerability lookups for the software the scan detected: the product map, what is wanted from the snapshot's
components, the shape of every request the brain sends (whatever the snapshot holds), the order under the cap, the
consent statement and its re-confirmation after the upgrade, and the migration that lets the product be any mapped
product."""
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import sqlite3
import sys

import pytest

import fixtures
from app import db as dbm
from app.nvd import client as C, consent, parse as P, products, store
from app.web import create_app
from nvd_helpers import Clock, FakeNVD, add_watch, app_db, confirm, nvd_settings, step

NOW = dt.datetime(2030, 1, 3, 4, 0, 0, tzinfo=dt.timezone.utc)
sys.path.insert(0, os.path.join(fixtures.REPO, "scanner", "pipeline"))
import fingerprint  # noqa: E402  the scanner's catalog of component names

# The whole map, fixed here: product id, display name, component names, CPE pairs.
EXPECTED = [
    ("php", "PHP", ["PHP"], ["php:php"]),
    ("nginx", "nginx", ["nginx"], ["f5:nginx"]),
    ("apache-httpd", "Apache HTTP Server", ["Apache"], ["apache:http_server"]),
    ("openssl", "OpenSSL", ["OpenSSL"], ["openssl:openssl"]),
    ("openssh", "OpenSSH", ["OpenSSH"], ["openbsd:openssh"]),
    ("nodejs", "Node.js", ["Node.js"], ["nodejs:node.js"]),
    ("wordpress", "WordPress", ["WordPress"], ["wordpress:wordpress"]),
    ("drupal", "Drupal", ["Drupal"], ["drupal:drupal"]),
    ("joomla", "Joomla", ["Joomla"], ["joomla:joomla\\!"]),
    ("iis", "Microsoft IIS", ["IIS"], ["microsoft:internet_information_services", "microsoft:internet_information_server"]),
    ("express", "Express", ["Express"], ["openjsf:express"]),
    ("nextjs", "Next.js", ["Next.js"], ["vercel:next.js"]),
    ("laravel", "Laravel", ["Laravel"], ["laravel:laravel", "laravel:framework"]),
    ("django", "Django", ["Django"], ["djangoproject:django"]),
    ("jquery", "jQuery", ["jQuery"], ["jquery:jquery"]),
    ("jquery-ui", "jQuery UI", ["jQuery UI"], ["jqueryui:jquery_ui"]),
    ("bootstrap", "Bootstrap", ["Bootstrap"], ["getbootstrap:bootstrap"]),
    ("rails", "Ruby on Rails", ["Ruby on Rails"], ["rubyonrails:rails", "rubyonrails:ruby_on_rails"]),
    ("openresty", "OpenResty", ["OpenResty"], ["openresty:openresty"]),
    ("lighttpd", "lighttpd", ["lighttpd"], ["lighttpd:lighttpd"]),
    ("litespeed", "LiteSpeed", ["LiteSpeed"], ["litespeedtech:openlitespeed", "litespeedtech:litespeed_web_server"]),
    ("jetty", "Eclipse Jetty", ["Jetty"], ["eclipse:jetty"]),
    ("haproxy", "HAProxy", ["HAProxy"], ["haproxy:haproxy"]),
    ("mysql", "MySQL", ["MySQL"], ["oracle:mysql"]),
    ("mariadb", "MariaDB", ["MariaDB"], ["mariadb:mariadb"]),
    ("postgresql", "PostgreSQL", ["PostgreSQL"], ["postgresql:postgresql"]),
    ("redis", "Redis", ["Redis"], ["redis:redis"]),
    ("exim", "Exim", ["Exim"], ["exim:exim"]),
    ("postfix", "Postfix", ["Postfix"], ["postfix:postfix"]),
    ("dovecot", "Dovecot", ["Dovecot"], ["dovecot:dovecot"]),
    ("proftpd", "ProFTPD", ["ProFTPD"], ["proftpd:proftpd"]),
    ("vsftpd", "vsftpd", ["vsftpd"], ["vsftpd_project:vsftpd"]),
    ("phpmyadmin", "phpMyAdmin", ["phpMyAdmin"], ["phpmyadmin:phpmyadmin"]),
    ("grafana", "Grafana", ["Grafana"], ["grafana:grafana"]),
    ("jenkins", "Jenkins", ["Jenkins"], ["jenkins:jenkins"]),
    ("gitlab", "GitLab", ["GitLab"], ["gitlab:gitlab"]),
    ("magento", "Magento", ["Magento"], ["magento:magento", "adobe:magento"]),
    ("moodle", "Moodle", ["Moodle"], ["moodle:moodle"]),
    ("struts", "Apache Struts", ["Struts"], ["apache:struts"]),
    ("kibana", "Kibana", ["Kibana"], ["elastic:kibana"]),
    ("elasticsearch", "Elasticsearch", ["Elasticsearch"], ["elastic:elasticsearch"]),
]
# the same pairs as they must appear in a request URL, written out by hand (the test's own oracle)
URL_PAIRS = {"php:php", "f5:nginx", "apache:http_server", "openssl:openssl", "openbsd:openssh", "nodejs:node.js",
             "wordpress:wordpress", "drupal:drupal", "joomla:joomla%5C%21", "microsoft:internet_information_services",
             "microsoft:internet_information_server", "openjsf:express", "vercel:next.js", "laravel:laravel", "laravel:framework",
             "djangoproject:django", "jquery:jquery", "jqueryui:jquery_ui", "getbootstrap:bootstrap", "rubyonrails:rails",
             "rubyonrails:ruby_on_rails", "openresty:openresty", "lighttpd:lighttpd", "litespeedtech:openlitespeed",
             "litespeedtech:litespeed_web_server", "eclipse:jetty", "haproxy:haproxy", "oracle:mysql", "mariadb:mariadb",
             "postgresql:postgresql", "redis:redis", "exim:exim", "postfix:postfix", "dovecot:dovecot", "proftpd:proftpd",
             "vsftpd_project:vsftpd", "phpmyadmin:phpmyadmin", "grafana:grafana", "jenkins:jenkins", "gitlab:gitlab",
             "magento:magento", "adobe:magento", "moodle:moodle", "apache:struts", "elastic:kibana", "elastic:elasticsearch"}


# ---------------------------------------------------------------- the table
def test_the_product_map_is_fixed():
    got = [(pid, name, list(comps), [f"{v}:{p}" for v, p in pairs]) for pid, name, comps, pairs in products.TABLE]
    assert got == EXPECTED
    assert {products.url_pair(p) for pairs in products.PAIRS.values() for p in pairs} == URL_PAIRS


def test_every_component_name_in_the_map_is_one_the_scanner_catalog_stores():
    for pid, _, comps, _ in products.TABLE:
        for comp in comps:
            assert comp in fingerprint.CATALOG, comp
            assert fingerprint.canonical(comp) == comp, comp          # the catalog spelling, which canonical() keeps


def test_the_map_has_unique_ids_names_and_pairs_and_keeps_the_four_watch_products():
    ids = [r[0] for r in products.TABLE]
    assert len(ids) == len(set(ids)) and all(products.ID_RE.fullmatch(i) for i in ids)
    comps = [c for r in products.TABLE for c in r[2]]
    assert len(comps) == len(set(comps))
    pairs = [p for r in products.TABLE for p in r[3]]
    assert len(pairs) == len(set(pairs)) and all(1 <= len(r[3]) <= 2 for r in products.TABLE)
    assert all(products.PAIR_FIELD_RE.fullmatch(v) and products.PAIR_FIELD_RE.fullmatch(p) for v, p in pairs)
    # the version-watch products keep their ids and pairs, so cached rows and recorded answers stay valid
    assert {k: P.CPE_PRODUCTS[k] for k in ("php", "nginx", "apache-httpd", "openssl")} == {
        "php": (("php", "php"),), "nginx": (("f5", "nginx"),), "apache-httpd": (("apache", "http_server"),),
        "openssl": (("openssl", "openssl"),)}
    assert P.CPE_PRODUCTS == products.PAIRS
    from app import watches
    assert set(watches.PRODUCTS) <= set(products.PAIRS)


def test_matching_is_by_exact_name_only():
    assert products.product_of("PHP") == "php" and products.product_of("Apache") == "apache-httpd"
    for near in ("php", "Php", "PHP ", " PHP", "PHP\n", "PHP7", "PH", "PHP/8.1", "jquery", "JQuery", "Nginx", "NGINX",
                 "apache", "Apache2", "Apache HTTP Server", "Tomcat", "Spring", "Microsoft Exchange", "WordPres", "",
                 None, 7, b"PHP"):
        assert products.product_of(near) is None, near


# ---------------------------------------------------------------- what leaves: every request for a hostile snapshot
HOSTILE_NAMES = ["php", "Php", "PHP ", " PHP", "PHP\n", "PHP\x00", "PHP7", "PHq", "PHP/8.1.10", "https://evil.example.test/",
                 "target.demo.test", "10.89.47.10", "N" * 5000, "jquery", "Nginx", "Apache2", "Joomla!", "joomla",
                 "Microsoft Exchange", "Tomcat", "Spring", "WordPres", fixtures.HOSTILE]
HOSTILE_VERSIONS = ["8.1.10 http://evil.example.test/", "http://evil.example.test/8.1.10", "a.example.test", "10.89.47.10",
                    "192.0.2.1", "8.1.10\n", " 8.1.10", "8.1.10 ", "8.1.10\x00", "8.1.10p1", "1.1.1t", "8.1.10-rc1", "08.1.10",
                    "1.2.3.4.5", "9" * 30, "1." * 15 + "1", "", "٨.1.10", "8,1,10", "8.1.10;", fixtures.HOSTILE]


def snapshot_with(settings, rows, hosts_extra=()):
    """The fixture snapshot (non-hostile) plus component rows [(host, name, version)] in its newest run."""
    run = fixtures.build_published(settings.published_dir, hostile=False)
    path = os.path.join(settings.published_dir, "snapshots", f"{run}.sqlite")
    c = sqlite3.connect(path)
    hosts = {h for h, _, _ in rows} | set(hosts_extra)
    for h in sorted(hosts):
        if not c.execute("SELECT 1 FROM asset_observations WHERE run_id=? AND hostname=?", (run, h)).fetchone():
            c.execute("INSERT INTO asset_observations(run_id, hostname, apex, class) VALUES(?,?,?,?)", (run, h, "demo.test", "owned"))
    for h, name, version in rows:
        c.execute("INSERT INTO asset_components(run_id, hostname, category, name, version, source, evidence) VALUES(?,?,?,?,?,?,?)",
                  (run, h, "other", name, version, "httpx", "evidence http://evil.example.test/ " + fixtures.HOSTILE))
    c.commit()
    c.close()
    fixtures.write_latest(settings.published_dir, run)
    return run


def run_until_idle(s, nvd, clock, limit=400):
    out = []
    for _ in range(limit):
        r = step(s, nvd, clock, NOW)
        out.append(r)
        if r in ("idle", "unconfirmed", "off"):
            break
        clock.t += 7
    return out


REQ_RE = re.compile(r"https://services\.nvd\.nist\.gov/rest/json/cves/2\.0\?virtualMatchString=cpe:2\.3:a:"
                    r"([a-z0-9_.%A-F]+:[a-z0-9_.%A-F]+):([0-9.]+)&noRejected(?:&startIndex=[1-9][0-9]*)?")


def test_every_request_for_a_hostile_snapshot_is_a_fixed_pair_and_a_strict_version(tmp_path):
    s = nvd_settings(tmp_path)
    good = [("a.demo.test", "PHP", "8.1.10"), ("b.demo.test", "PHP", "8.1.10"), ("a.demo.test", "nginx", "1.18.0"),
            ("c.demo.test", "Joomla", "4.2.0"), ("c.demo.test", "IIS", "10.0")]
    bad = [("d.demo.test", n, "8.1.10") for n in HOSTILE_NAMES] + [("e.demo.test", "PHP", v) for v in HOSTILE_VERSIONS]
    bad += [("f.demo.test", "nginx", None), ("f.demo.test", 123, "1.2.3"), ("f.demo.test", b"PHP", "8.1.11"),
            ("f.demo.test", "PHP", b"8.1.12"), ("f.demo.test", "OpenSSL", "1.1.1"), ("f.demo.test", "OpenSSH", "8.9p1")]
    snapshot_with(s, good + bad)
    confirm(s)
    nvd, clock = FakeNVD(), Clock()
    outs = run_until_idle(s, nvd, clock)
    assert outs[-1] == "idle", outs
    seen = set()
    for url, headers in nvd.requests:
        m = REQ_RE.fullmatch(url)
        assert m, url
        assert m.group(1) in URL_PAIRS and P.valid_version(m.group(2)), url
        seen.add((m.group(1), m.group(2)))
        assert set(k.lower() for k in headers) <= {"host", "user-agent", "accept-encoding"}, headers
        for word in ("demo.test", "example", "10.89", "192.0.2", "evil", "script", "%20", "%0A", "%00", "PHP", "Joomla"):
            assert word not in url, (word, url)
    assert seen == {("php:php", "8.1.10"), ("f5:nginx", "1.18.0"), ("joomla:joomla%5C%21", "4.2.0"),
                    ("microsoft:internet_information_services", "10.0"), ("microsoft:internet_information_server", "10.0")}
    assert len(nvd.requests) == 5                         # one request per pair and version, whatever the number of hosts


def test_every_wanted_lookup_of_a_hostile_snapshot_builds_only_table_urls(tmp_path):
    s = nvd_settings(tmp_path)
    snapshot_with(s, [("d.demo.test", n, v) for n in HOSTILE_NAMES + ["PHP", "jQuery"] for v in HOSTILE_VERSIONS + ["3.4.1"]])
    db = app_db(s)
    want = store.wanted(s, db)
    assert want == {("version", "php", "3.4.1"), ("version", "jquery", "3.4.1")}
    for kind, product, ref in want:
        for i in range(len(products.PAIRS[product])):
            assert REQ_RE.fullmatch(C.version_query(product, ref, pair=i))


def test_the_url_check_refuses_anything_outside_the_table():
    ok = "https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString=cpe:2.3:a:joomla:joomla%5C%21:4.2.0&noRejected"
    assert C.version_query("joomla", "4.2.0") == ok and C.check_url(ok) == ok
    assert C.version_query("iis", "10.0", pair=1).endswith("cpe:2.3:a:microsoft:internet_information_server:10.0&noRejected")
    base = "https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString=cpe:2.3:a:"
    for bad in ("joomla:joomla\\!:4.2.0", "joomla:joomla!:4.2.0", "joomla:joomla%21:4.2.0", "joomla:joomla%5c%21:4.2.0",
                "nginx:nginx:1.18.0", "apache:tomcat:9.0.1", "microsoft:iis:10.0", "evil:evil:1.0", "php:php%3A:8.1.10",
                "node.js:node.js:1.0", "vercel:next.js:1.0/x", "php:php:8.1.10%20", "php:php:8.1.10&x=1", "php:php:" + "1" * 21,
                "php:php:8.1.10&noRejected&cpeName=x", "php:php:8.1.10#", "jqueryui:jquery_ui%5C%21:1.0"):
        with pytest.raises(C.RefusedQuery):
            C.check_url(base + bad + ("&noRejected" if "&noRejected" not in bad else ""))
    for bad in ("https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=php",
                "https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString=cpe:2.3:a:php:php:8.1.10",
                "https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString=cpe:2.3:a:php:php:8.1.10&noRejected&apiKey=x"):
        with pytest.raises(C.RefusedQuery):
            C.check_url(bad)
    for product, version in (("tomcat", "9.0.1"), ("spring", "5.3.0"), ("exchange", "15.2"), ("PHP", "8.1.10"), ("php", "8.1.10p1"),
                             ("php", "10.89.47.10"), ("joomla", "4.2.0 "), ("iis", "10.0")):
        if (product, version) == ("iis", "10.0"):
            with pytest.raises(C.RefusedQuery):
                C.version_query(product, version, pair=2)
            continue
        with pytest.raises(C.RefusedQuery):
            C.version_query(product, version)


def test_the_joomla_escape_is_read_back_from_an_answer():
    e = P.clean_entry({"vulnerable": True, "criteria": "cpe:2.3:a:joomla:joomla\\!:*:*:*:*:*:*:*:*", "versionEndExcluding": "4.2.8"})
    assert e == {"p": "joomla", "v": "*", "ee": "4.2.8"}
    assert P.match([e], "joomla", "4.2.0")["range"] == "up to, not including, 4.2.8"
    # any other escape is still not understood
    for crit in ("cpe:2.3:a:joomla:joomla\\!:4.2.0\\:x:*:*:*:*:*:*", "cpe:2.3:a:php:php\\!:*:*:*:*:*:*:*:*",
                 "cpe:2.3:a:joomla:joo\\mla\\!:*:*:*:*:*:*:*:*"):
        assert P.parse_cpe(crit) is None, crit
    two = P.clean_entry({"vulnerable": True, "criteria": "cpe:2.3:a:microsoft:internet_information_server:7.5:*:*:*:*:*:*:*"})
    assert two == {"p": "iis", "v": "7.5"}


# ---------------------------------------------------------------- what is wanted, and in what order
def test_components_join_the_watch_lookups_and_one_lookup_serves_both(tmp_path):
    s = nvd_settings(tmp_path)
    snapshot_with(s, [("a.demo.test", "Apache", "2.4.49"), ("b.demo.test", "Apache", "2.4.49"), ("a.demo.test", "PHP", "8.1.10"),
                      ("a.demo.test", "Tidewater-httpd", "1.4.2"), ("a.demo.test", "OpenSSL", "1.1.1"), ("a.demo.test", "OpenSSL", "3.0.7")])
    add_watch(s)                           # apache-httpd 2.4.49 on two hosts, CVE-2021-41773
    db = app_db(s)
    assert store.wanted(s, db) == {("version", "apache-httpd", "2.4.49"), ("version", "php", "8.1.10"),
                                   ("version", "openssl", "3.0.7"), ("cve", "", "CVE-2021-41773")}
    confirm(s)
    nvd, clock = FakeNVD(), Clock()
    run_until_idle(s, nvd, clock)
    urls = [u for u, _ in nvd.requests]
    assert sum("http_server:2.4.49" in u for u in urls) == 1 and len(urls) == 4


def test_only_each_hosts_newest_run_counts(tmp_path):
    s = nvd_settings(tmp_path)
    run = snapshot_with(s, [("target.demo.test", "PHP", "8.1.10")])
    c = sqlite3.connect(os.path.join(s.published_dir, "snapshots", f"{run}.sqlite"))
    c.execute("INSERT INTO asset_components(run_id, hostname, category, name, version) VALUES('full-1','target.demo.test','language','PHP','7.4.3')")
    c.commit()
    c.close()
    fixtures.write_latest(s.published_dir, run)
    assert store.wanted(s, app_db(s)) == {("version", "php", "8.1.10")}


def test_no_snapshot_means_no_component_lookups(tmp_path):
    s = nvd_settings(tmp_path)
    assert store.wanted(s, app_db(s)) == set()
    os.makedirs(os.path.join(s.published_dir, "snapshots"))
    with open(os.path.join(s.published_dir, "snapshots", "latest.json"), "w") as fh:
        fh.write("{}")
    assert store.wanted(s, app_db(s)) == set()


def test_under_the_cap_the_pairs_on_the_most_hosts_go_first(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "MAX_LOOKUPS", 3)
    s = nvd_settings(tmp_path)
    rows = [(f"h{i}.demo.test", "nginx", "1.18.0") for i in range(4)]            # 4 hosts
    rows += [(f"h{i}.demo.test", "PHP", "8.1.10") for i in range(2)]               # 2 hosts
    rows += [("h0.demo.test", "Drupal", "9.0.0"), ("h1.demo.test", "Apache", "2.4.49"), ("h2.demo.test", "Django", "4.0")]
    snapshot_with(s, rows)
    db = app_db(s)
    kept, more = store.limited(store.wanted_hosts(s, db))
    # nginx (4 hosts), php (2), then the one-host pairs by product id: apache-httpd before django and drupal
    assert kept == {("version", "nginx", "1.18.0"), ("version", "php", "8.1.10"), ("version", "apache-httpd", "2.4.49")}
    assert more == 2
    confirm(s)
    nvd, clock = FakeNVD(), Clock()
    run_until_idle(s, nvd, clock)
    assert [u.split("cpe:2.3:a:")[1].split("&")[0] for u, _ in nvd.requests] == ["f5:nginx:1.18.0", "php:php:8.1.10",
                                                                                "apache:http_server:2.4.49"]


def test_a_two_pair_product_makes_two_requests_and_one_lookup(tmp_path):
    s = nvd_settings(tmp_path)
    snapshot_with(s, [("a.demo.test", "IIS", "10.0")])
    confirm(s)
    nvd, clock = FakeNVD(), Clock()
    outs = run_until_idle(s, nvd, clock)
    assert outs[0] == "answered" and outs[-1] == "idle"
    assert len(nvd.requests) == 2
    db = app_db(s)
    rows = db.execute("SELECT kind, product, ref, state FROM nvd_lookups").fetchall()
    assert [tuple(r) for r in rows] == [("version", "iis", "10.0", "answered")]


def test_a_failed_second_request_fails_the_lookup(tmp_path):
    import httpx2
    s = nvd_settings(tmp_path)
    snapshot_with(s, [("a.demo.test", "IIS", "10.0")])
    confirm(s)

    def answer(request):
        if "internet_information_server:" in str(request.url):
            return httpx2.Response(500)
        return httpx2.Response(200, json={"resultsPerPage": 0, "startIndex": 0, "totalResults": 0, "vulnerabilities": []})
    nvd, clock = FakeNVD(answer), Clock()
    assert step(s, nvd, clock, NOW) == "failed:http-status"
    row = app_db(s).execute("SELECT state, reason FROM nvd_lookups").fetchone()
    assert tuple(row) == ("failed", "http-status")


# ---------------------------------------------------------------- the statement, and asking again after the upgrade
OLD_STATEMENT = (
    "Vulnerability lookups send requests to the National Vulnerability Database (NVD) API at services.nvd.nist.gov, operated "
    "by NIST. A request holds only a product name and a version number (for example php 8.1.10), or CVE ids listed in your "
    "watch definitions. The version is the one value that comes from a scanned site: the version the newest version-watch "
    "result read from a host's response headers. It is sent only when it is digits and dots in a strict form, and never "
    "when it reads as a full four-part IPv4 address, so a scanned site chooses the digits NVD sees, and nothing else. No "
    "host name, domain, or other text read from a target is sent. No API key is used. NVD learns that an install at this "
    "address runs, or is interested in, those product versions. Each answer is kept and asked again after 24 hours, within "
    "NVD's rate limits. Nothing is sent until you confirm, and you are asked again whenever this statement changes: whether "
    "a key is used, the proxy, or the refresh interval.")
OLD_SHA = "b4a94fa99daba2300718e2812b2c231a9beed3a4bb3e6b544e784289138e8d45"


NEW_SHA = "5515619ba48e521c1b1367b46087520a9a6000b92e723d83706c9885ee7ae61c"       # the statement with default settings


def test_the_statement_says_what_is_sent_now(tmp_path):
    st = consent.statement(nvd_settings(tmp_path))
    assert consent.statement_sha(nvd_settings(tmp_path)) == NEW_SHA
    for words in ("a product name from a fixed list", "CVE ids listed in your watch definitions", "newest version-watch results",
                  "software versions the scan last detected on each of your hosts", "strict form",
                  "No host name, domain, address, or other text read from a target is sent",
                  "your detected software stack, version by version"):
        assert words in st, words


def test_a_confirmation_of_the_old_statement_sends_nothing_until_the_new_one_is_confirmed(tmp_path):
    assert hashlib.sha256(OLD_STATEMENT.encode()).hexdigest() == OLD_SHA
    s = nvd_settings(tmp_path)
    assert consent.statement_sha(s) != OLD_SHA
    snapshot_with(s, [("a.demo.test", "PHP", "8.1.10")])
    add_watch(s)
    db = app_db(s)
    db.execute("INSERT INTO settings(key, value, updated_by, updated_at) VALUES(?,?,?,?)",
               (consent.KEY, json.dumps({"key": False, "proxy": "", "refresh_hours": 24, "statement_sha256": OLD_SHA}, sort_keys=True),
                "admin", "2030-01-01T00:00:00Z"))
    db.close()
    nvd, clock = FakeNVD(), Clock()
    for _ in range(5):
        assert step(s, nvd, clock, NOW) == "unconfirmed"
        clock.t += 60
    assert nvd.requests == [] and store.gate(s, app_db(s)) == "unconfirmed"
    confirm(s)
    assert step(s, nvd, clock, NOW) == "answered" and len(nvd.requests) == 1


def test_the_settings_page_asks_again_after_the_upgrade(tmp_path):
    s = nvd_settings(tmp_path)
    app = create_app(s, start_background=False)
    from conftest import Browser, bootstrap_token, PASSWORD, ORIGIN
    b = Browser(app)
    tok = bootstrap_token(s)
    pre = b.pre_token("/bootstrap")
    b.c.post("/bootstrap", data={"token": tok, "username": "admin", "password": PASSWORD, "password2": PASSWORD,
                                 "owner_rule": "yes", "csrf": pre}, headers={"Origin": ORIGIN})
    db = app_db(s)
    db.execute("INSERT INTO settings(key, value, updated_by, updated_at) VALUES(?,?,?,?)",
               (consent.KEY, json.dumps({"key": False, "proxy": "", "refresh_hours": 24, "statement_sha256": OLD_SHA}, sort_keys=True),
                "admin", "2030-01-01T00:00:00Z"))
    db.close()
    html = b.get("/settings").text
    assert "The statement changed since the last confirmation" in html and 'action="/settings/nvd/consent"' in html
    assert "Vulnerability lookups are on but not confirmed" in html


# ---------------------------------------------------------------- the migration (0009) on a database written by 0008
def _at_8(tmp_path):
    path = str(tmp_path / "old" / "brain.sqlite")
    os.makedirs(os.path.dirname(path))
    real, old = dbm.MIGRATIONS, tmp_path / "mig8"
    old.mkdir()
    for f in os.listdir(real):
        if f.endswith(".sql") and int(f[:4]) <= 8:
            shutil.copy(os.path.join(real, f), old / f)
    dbm.MIGRATIONS = str(old)
    try:
        assert dbm.migrate(path)[-1] == 8
    finally:
        dbm.MIGRATIONS = real
    return path


def _fill_8(path):
    c = dbm.connect(path)
    c.execute("INSERT INTO nvd_lookups(id, kind, product, ref, state, reason, fetched_at, answered_at, total, stored, skipped) "
              "VALUES(7, 'version', 'php', '8.1.10', 'answered', NULL, '2030-01-01T00:00:00Z', '2030-01-01T00:00:00Z', 40, 2, 1)")
    c.execute("INSERT INTO nvd_lookups(id, kind, product, ref, state, reason, fetched_at, answered_at, total, stored, skipped) "
              "VALUES(9, 'cve', '', 'CVE-2021-41773', 'failed', 'timeout', '2030-01-02T00:00:00Z', NULL, 0, 0, 0)")
    c.execute("INSERT INTO nvd_queue(kind, product, ref, wanted_at) VALUES('version', 'nginx', '1.18.0', '2030-01-01T00:00:00Z')")
    for cid in ("CVE-2024-1000", "CVE-2024-1001"):
        c.execute("INSERT INTO nvd_cves(id, published, entries, stored_at, score, severity) VALUES(?, '2024-01-01T00:00:00', "
                  "'[{\"p\":\"php\",\"v\":\"*\"}]', '2030-01-01T00:00:00Z', 9.8, 'CRITICAL')", (cid,))
        c.execute("INSERT INTO nvd_lookup_cves(lookup_id, cve_id) VALUES(7, ?)", (cid,))
    c.execute("INSERT INTO nvd_state(id, value) VALUES(1, '{\"failures\": 2}')")
    c.close()


def _dump(path):
    c = sqlite3.connect(path)
    try:
        return {t: sorted(c.execute(f"SELECT * FROM {t}").fetchall()) for t in   # nosec B608 -- fixed table names
                ("nvd_lookups", "nvd_queue", "nvd_cves", "nvd_lookup_cves", "nvd_state", "settings")}
    finally:
        c.close()


def test_the_migration_keeps_every_row_and_lets_any_mapped_product_in(tmp_path):
    path = _at_8(tmp_path)
    _fill_8(path)
    before = _dump(path)
    assert all(before[t] for t in ("nvd_lookups", "nvd_queue", "nvd_cves", "nvd_lookup_cves", "nvd_state"))
    assert dbm.migrate(path) == [9, 10, 11, 12, 13, 14, 15]  # 0009, then 0010 (feeds and candidates), 0011 (checks), 0012 (asset importance), 0013 (analyst scope), 0014 (TOTP) and 0015 (step problems), which touch no NVD table
    assert _dump(path) == before                                             # every row, ids included
    c = dbm.connect(path)
    try:
        assert dbm.schema_version(c) == 15
        assert c.execute("PRAGMA foreign_key_check").fetchall() == []
        fks = c.execute("PRAGMA foreign_key_list(nvd_lookup_cves)").fetchall()
        assert {(r["table"], r["from"], r["on_delete"]) for r in fks} == {("nvd_lookups", "lookup_id", "CASCADE"),
                                                                         ("nvd_cves", "cve_id", "CASCADE")}
        assert "nvd_lookup_cves_cve" in {r["name"] for r in c.execute("PRAGMA index_list(nvd_lookup_cves)")}
        assert not c.execute("SELECT name FROM sqlite_master WHERE name LIKE '%_new' OR name LIKE '%_old'").fetchall()
        # any product id of the right form goes in (the code checks it against the map); anything else is refused
        c.execute("INSERT INTO nvd_lookups(kind, product, ref, state, fetched_at) VALUES('version', 'joomla', '4.2.0', 'answered', 't')")
        c.execute("INSERT INTO nvd_queue(kind, product, ref, wanted_at) VALUES('version', 'jquery-ui', '1.13.2', 't')")
        for bad in ("Joomla", "evil product", "x" * 33, "php;", "jquery_ui"):
            with pytest.raises(sqlite3.IntegrityError):
                c.execute("INSERT INTO nvd_lookups(kind, product, ref, state, fetched_at) VALUES('version', ?, '1', 'answered', 't')", (bad,))
            with pytest.raises(sqlite3.IntegrityError):
                c.execute("INSERT INTO nvd_queue(kind, product, ref, wanted_at) VALUES('version', ?, '1', 't')", (bad,))
        with pytest.raises(sqlite3.IntegrityError):
            c.execute("INSERT INTO nvd_lookups(kind, product, ref, state, fetched_at) VALUES('version', 'php', '8.1.10', 'answered', 't')")
        # the cascade still works on the rebuilt tables
        c.execute("DELETE FROM nvd_lookups WHERE id=7")
        assert c.execute("SELECT COUNT(*) FROM nvd_lookup_cves").fetchone()[0] == 0
    finally:
        c.close()


def test_the_brain_starts_twice_on_a_migrated_database(tmp_path):
    path = _at_8(tmp_path)
    _fill_8(path)
    before = _dump(path)
    s = nvd_settings(tmp_path, data_dir=os.path.dirname(path))
    assert s.db_path == path
    create_app(s, start_background=False)
    create_app(s, start_background=False)
    assert dbm.migrate(path) == []
    after = _dump(path)
    assert {t: after[t] for t in after if t != "settings"} == {t: before[t] for t in before if t != "settings"}
    db = app_db(s)
    assert store.lookup(db, "version", "php", "8.1.10")["stored"] == 2
    assert len(store.cves_of(db, 7)) == 2
