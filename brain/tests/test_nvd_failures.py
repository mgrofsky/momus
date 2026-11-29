"""Vulnerability lookups under failure and hostile answers. A lookup step never fails silently, the gate is checked before every
request, one deadline covers the whole request, the size cap counts bytes off the wire, more wanted lookups than the
cap do not churn, OpenSSL 1.x is not looked up, an exact version with a qualifier is compared, the statement says
what is true, and a confirmation must name the statement that was shown."""
import dataclasses
import datetime as dt
import gzip
import re
import threading
import time

import httpx2
import pytest

from app import db as dbm
from app.config import from_env
from app.nvd import client as C, consent, parse as P, store
from conftest import make_settings
from helpers import said
from nvd_helpers import Clock, FakeNVD, add_watch, app_db, confirm, empty_answer, step

NOW = dt.datetime(2030, 1, 3, 4, 0, 0, tzinfo=dt.timezone.utc)


@pytest.fixture
def settings(tmp_path):
    return make_settings(tmp_path, nvd_lookups=True)


def http(nvd):
    return C.build_http(dataclasses.replace(from_env({}), nvd_lookups=True), transport=nvd.transport())


def wait_idle():
    for _ in range(200):
        if not C.busy():
            return
        time.sleep(0.02)
    raise AssertionError("a request thread did not end")


def run_until_idle(s, nvd, clock, limit=400):
    out = []
    for _ in range(limit):
        r = step(s, nvd, clock, NOW)
        out.append(r)
        if r == "idle":
            break
        clock.t += 7
    return out


# ---------------------------------------------------------------- A1: CVE batches always fit; nothing escapes step()
def test_a_cve_batch_of_the_largest_size_with_the_longest_ids_fits_the_url_cap():
    ids = [f"CVE-9999-{9999999 - i}" for i in range(C.MAX_CVE_IDS)]
    assert C.cve_query(ids, C.MAX_START)                       # no RefusedQuery
    with pytest.raises(C.RefusedQuery):
        C.cve_query(ids + ["CVE-9999-1000000"])               # one more is refused by the builder, not by the URL cap


def test_twenty_watches_with_twenty_cve_ids_each_are_all_looked_up(settings):
    for w in range(20):
        add_watch(settings, wid=f"w{w:02d}", cves=[f"CVE-2099-{1000 + w * 20 + j}" for j in range(20)],
                  hosts=[("a.demo.test", f"2.4.{w}", "PASS")])
    confirm(settings)
    nvd, clock = FakeNVD(), Clock()
    outs = run_until_idle(settings, nvd, clock)
    assert outs[-1] == "idle" and not [o for o in outs if o.startswith("failed")]
    db = app_db(settings)
    assert db.execute("SELECT COUNT(*) FROM nvd_lookups WHERE kind='cve' AND state='answered'").fetchone()[0] == 400
    assert db.execute("SELECT COUNT(*) FROM nvd_lookups WHERE kind='version' AND state='answered'").fetchone()[0] == 20
    assert all(len(u) <= 1400 for u, _ in nvd.requests)


def test_a_query_the_builder_refuses_is_a_failed_lookup_that_backs_off(settings, admin, monkeypatch):
    add_watch(settings)
    confirm(settings)

    def refuse(*a, **k):
        raise C.RefusedQuery("refused for the test")
    monkeypatch.setattr(C, "version_query", refuse)
    assert step(settings, FakeNVD(), Clock(), NOW) == "failed:refused"
    db = app_db(settings)
    row = store.lookup(db, "version", "apache-httpd", "2.4.49")
    assert (row["state"], row["reason"]) == ("failed", "refused") and store.load_state(db)["backoff"] == 60
    html = admin.get("/version-watch/httpd").text
    assert re.search(r"Failed at [0-9: -]+ UTC: the request was refused before it was sent\. Next try at [0-9: -]+ UTC\.", html)


def test_any_exception_in_an_attempt_is_a_failed_lookup(settings, monkeypatch):
    add_watch(settings)
    confirm(settings)
    monkeypatch.setattr(P, "clean_page", lambda doc: (_ for _ in ()).throw(KeyError("boom")))
    assert step(settings, FakeNVD(), Clock(), NOW) == "failed:error"
    db = app_db(settings)
    assert store.lookup(db, "version", "apache-httpd", "2.4.49")["reason"] == "error" and store.load_state(db)["failures"] == 1


# ---------------------------------------------------------------- A2: paging numbers from the answer are validated
@pytest.mark.parametrize("total, per", [(20000, 6000), (5, 0), (-1, 1), (10 ** 9, 1), (5, 2001)])
def test_paging_numbers_out_of_bounds_are_a_failed_lookup(settings, total, per):
    add_watch(settings)
    confirm(settings)

    def answer(request):
        q = request.url.query.decode() if isinstance(request.url.query, bytes) else request.url.query
        start = int(q.split("startIndex=")[1]) if "startIndex=" in q else 0
        vul = [{"cve": {"id": f"CVE-2026-{1000 + start}", "published": "2026-01-01T00:00:00.000"}}]
        return httpx2.Response(200, json={**empty_answer(), "startIndex": start, "totalResults": total, "resultsPerPage": per,
                                          "vulnerabilities": vul})
    assert step(settings, FakeNVD(answer), Clock(), NOW) == "failed:bad-paging"


# ---------------------------------------------------------------- B3: the gate before every request
def test_withdrawing_between_pages_stops_the_next_page(settings):
    add_watch(settings)
    confirm(settings)
    base = FakeNVD().recorded_answer

    def paged(request):
        q = request.url.query.decode() if isinstance(request.url.query, bytes) else request.url.query
        start = int(q.split("startIndex=")[1]) if "startIndex=" in q else 0
        if start == 0:
            other = dbm.connect(settings.db_path)
            try:
                consent.withdraw(other, "admin", "127.0.0.1")            # a person withdraws while page 1 is answered
            finally:
                other.close()
        doc = base(request).json()
        part = doc["vulnerabilities"][start:start + 2]
        return httpx2.Response(200, json={**doc, "startIndex": start, "resultsPerPage": len(part), "totalResults": 4, "vulnerabilities": part})
    nvd = FakeNVD(paged)
    assert step(settings, nvd, Clock(), NOW) == "unconfirmed"
    assert len(nvd.requests) == 1                                   # page 2 was never sent
    db = app_db(settings)
    assert store.lookup(db, "version", "apache-httpd", "2.4.49") is None and store.load_state(db)["backoff"] == 0


# ---------------------------------------------------------------- B4: one deadline for the whole request
def test_a_stall_before_the_headers_ends_at_the_deadline():
    release = threading.Event()

    def stall(request):
        release.wait(10)                                            # no status line, no headers
        return httpx2.Response(200, json=empty_answer())
    c = http(FakeNVD(stall))
    t0 = time.monotonic()
    with pytest.raises(C.Failed) as e:
        C.fetch(c, C.version_query("php", "8.1.10"), timeout=0.5)
    took = time.monotonic() - t0
    release.set()
    wait_idle()
    assert e.value.reason == "timeout" and took < 2.0
    assert c.is_closed                                              # the watchdog closed the client


def test_a_stall_in_the_body_ends_at_the_deadline():
    release = threading.Event()

    class Slow(httpx2.SyncByteStream):
        def __iter__(self):
            yield b'{"totalResults": 0'
            release.wait(10)
            yield b"}"
    t0 = time.monotonic()
    with pytest.raises(C.Failed) as e:
        C.fetch(http(FakeNVD(lambda r: httpx2.Response(200, stream=Slow()))), C.version_query("php", "8.1.10"), timeout=0.5)
    took = time.monotonic() - t0
    release.set()
    wait_idle()
    assert e.value.reason == "timeout" and took < 2.0


# ---------------------------------------------------------------- B5: the size cap counts bytes off the wire
def test_a_compressed_answer_is_refused_and_identity_is_asked_for():
    body = gzip.compress(b'{"totalResults": 0, "startIndex": 0, "resultsPerPage": 0, "vulnerabilities": []}')
    nvd = FakeNVD(lambda r: httpx2.Response(200, content=body, headers={"content-encoding": "gzip"}))
    with pytest.raises(C.Failed) as e:
        C.fetch(http(nvd), C.version_query("php", "8.1.10"))
    assert e.value.reason == "encoded"
    assert nvd.requests[0][1]["accept-encoding"] == "identity"


def test_a_9_mib_identity_answer_stops_at_the_cap():
    class Nine(httpx2.SyncByteStream):
        sent = 0

        def __iter__(self):
            while Nine.sent < 9 * 1024 * 1024:
                Nine.sent += 64 * 1024
                yield b" " * (64 * 1024)
    with pytest.raises(C.Failed) as e:
        C.fetch(http(FakeNVD(lambda r: httpx2.Response(200, stream=Nine(), headers={"content-encoding": "identity"}))),
                C.version_query("php", "8.1.10"))
    assert e.value.reason == "too-large" and Nine.sent <= C.MAX_BODY + 64 * 1024


# ---------------------------------------------------------------- B6: more wanted than the cap does not churn
def test_more_wanted_lookups_than_the_cap_do_not_churn(settings, admin, monkeypatch):
    monkeypatch.setattr(store, "MAX_LOOKUPS", 3)
    add_watch(settings, hosts=[("a.demo.test", f"2.4.{i}", "PASS") for i in range(5)])
    confirm(settings)
    nvd, clock = FakeNVD(), Clock()
    outs = run_until_idle(settings, nvd, clock, limit=50)
    assert outs[-1] == "idle" and len(nvd.requests) == 3                     # a stable first 3, then nothing
    db = app_db(settings)
    assert db.execute("SELECT COUNT(*) FROM nvd_lookups").fetchone()[0] == 3
    html = admin.get("/version-watch/httpd").text
    assert "3 lookup(s) are not made: more than 3 are wanted" in html


# ---------------------------------------------------------------- C7: OpenSSL 1.x is not looked up
def test_openssl_1x_versions_are_not_looked_up(settings, admin):
    add_watch(settings, wid="ossl", product="openssl", cves=("CVE-2022-4304",), floors={"3.0": 8},
              hosts=[("a.demo.test", "1.1.1", "PASS"), ("b.demo.test", "3.0.7", "FAIL")])
    confirm(settings)
    db = app_db(settings)
    assert ("version", "openssl", "1.1.1") not in store.wanted(settings, db)
    assert ("version", "openssl", "3.0.7") in store.wanted(settings, db)
    html = admin.get("/version-watch/ossl").text
    assert "Not looked up: version watch does not read OpenSSL 1.x release letters." in html
    assert "review" not in re.search(r"<code>a\.demo\.test</code>.*?</tr>", html, re.S).group(0)
    assert not P.valid_version("1.1.1t")                                       # no trailing letter is ever sent


# ---------------------------------------------------------------- C8: an exact version with a qualifier is compared
def test_an_exact_version_with_a_qualifier_is_compared():
    e = P.clean_entry({"vulnerable": True, "criteria": "cpe:2.3:a:php:php:5.3.0:rc1:*:*:*:*:*:*"})
    assert P.match([e], "php", "8.3.0") is None
    m = P.match([e], "php", "5.3.0")
    assert m and not m["unclear"] and m["range"] == "exactly 5.3.0 (rc1)"
    bad = P.clean_entry({"vulnerable": True, "criteria": "cpe:2.3:a:php:php:*:rc1:*:*:*:*:*:*"})
    assert P.match([bad], "php", "8.3.0")["unclear"]                           # truly unclear stays flagged


# ---------------------------------------------------------------- C9: the statement says what is true
def test_the_statement_says_the_version_comes_from_the_target(settings):
    text = consent.statement(settings)
    assert "never holds a host name, a domain, an address, or anything else read from a target" not in text
    assert "The version is the one value that comes from a scanned site" in text
    assert "a scanned site chooses the digits NVD sees, and nothing else" in text


# ---------------------------------------------------------------- C10: the strip, documented
def test_surrounding_spaces_are_ignored_and_documented():
    import os
    assert from_env({"MOMUS_NVD_LOOKUPS": " 1 "}).nvd_lookups is True
    doc = open(os.path.join(os.environ["MOMUS_REPO"], "docs", "configuration.md"), encoding="utf-8").read()
    assert "`1` turns lookups on (surrounding spaces are ignored)" in doc


# ---------------------------------------------------------------- C11: confirm what was shown
def test_confirmation_must_name_the_statement_shown(admin, settings):
    html = admin.get("/settings").text
    shown = re.search(r'name="statement_sha256" value="([0-9a-f]{64})"', html).group(1)
    assert shown == consent.statement_sha(settings)
    r = admin.post("/settings/nvd/consent", data={"confirm": "yes"})
    assert said(r.headers["location"]) == consent.E_CHANGED
    r = admin.post("/settings/nvd/consent", data={"confirm": "yes", "statement_sha256": "0" * 64})
    assert said(r.headers["location"]) == consent.E_CHANGED
    assert not consent.current(app_db(settings), settings)
    r = admin.post("/settings/nvd/consent", data={"confirm": "yes", "statement_sha256": shown})
    assert said(r.headers["location"]) == "Confirmed. Lookups start at the next scheduler tick."


# ---------------------------------------------------------------- seen in the browser run: a failed CVE id's words
def test_a_failed_cve_lookup_reads_as_failed_under_floor_suggestions(settings, admin):
    add_watch(settings)
    confirm(settings)
    clock = Clock()
    for i in range(2):
        assert step(settings, FakeNVD(lambda r: httpx2.Response(503)), clock, NOW).startswith("failed")
        clock.t += 7 * 3600
    html = admin.get("/version-watch/httpd").text
    assert "CVE-2021-41773 the lookup failed (see the state above)" in html
    assert "CVE-2021-41773 waiting for the first answer" not in html
