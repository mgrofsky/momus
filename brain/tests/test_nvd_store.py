"""Vulnerability lookups end to end, without a network: off means off, the gate, the cache and its bounds, the
migration from schema 7, the scheduler step (one lookup per tick, failures caught), and the consent."""
import dataclasses
import datetime as dt
import os
import shutil
import sqlite3

import httpx2
import pytest

from app import audit, db as dbm, jobs
from app.nvd import client as clientm, consent, limiter, store
from nvd_helpers import KEY, Clock, FakeNVD, add_watch, app_db, confirm, empty_answer, nvd_settings, step, with_key

NOW = dt.datetime(2030, 1, 3, 4, 0, 0, tzinfo=dt.timezone.utc)


@pytest.fixture
def s(tmp_path):
    return nvd_settings(tmp_path)


def no_client(monkeypatch):
    calls = []

    def refuse(*a, **k):
        calls.append(1)
        raise AssertionError("an HTTP client was built")
    monkeypatch.setattr(clientm, "build_http", refuse)
    monkeypatch.setattr(httpx2, "Client", refuse)
    return calls


def audit_actions(settings):
    db = app_db(settings)
    try:
        return [(r["action"], r["actor"], r["detail"]) for r in db.execute("SELECT * FROM audit_log ORDER BY id")]
    finally:
        db.close()


# ---------------------------------------------------------------- off means off
def test_off_unconfirmed_and_changed_statement_build_no_client(tmp_path, monkeypatch):
    calls = no_client(monkeypatch)
    off = nvd_settings(tmp_path, nvd_lookups=False)
    add_watch(off)
    assert store.step(off, now=NOW) == "off"
    on = dataclasses.replace(off, nvd_lookups=True)
    assert store.step(on, now=NOW) == "unconfirmed"                   # on, but nobody confirmed
    confirm(on)
    changed = with_key(on)                                            # the statement now says a key is used
    assert consent.statement(changed) != consent.statement(on)
    assert store.step(changed, now=NOW) == "unconfirmed"
    proxy_bad = dataclasses.replace(on, nvd_proxy_invalid=True)
    assert store.step(proxy_bad, now=NOW) == "proxy-invalid"
    assert calls == []
    with pytest.raises(store.NotAllowed):
        store.open_client(off, app_db(off))
    assert jobs.tick(off, NOW) is None and calls == []                # the scheduler's tick with lookups off: nothing
    assert store.kick(off, NOW) is False


def test_the_tick_with_lookups_off_starts_no_thread(s, monkeypatch):
    import threading
    started = []
    monkeypatch.setattr(threading.Thread, "start", lambda self: started.append(self.name))
    app_db(s).close()
    jobs.tick(dataclasses.replace(s, nvd_lookups=False), NOW)
    assert "momus-nvd" not in started


# ---------------------------------------------------------------- lookups and the cache
def test_a_lookup_stores_the_answer_and_a_fresh_one_is_not_asked_again(s):
    add_watch(s)
    confirm(s)
    nvd, clock = FakeNVD(), Clock()
    assert step(s, nvd, clock, NOW) == "answered"                       # the version 2.4.49 first
    assert [u for u, _ in nvd.requests] == ["https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString=cpe:2.3:a:apache:http_server:2.4.49&noRejected"]
    clock.t += 10
    assert step(s, nvd, clock, NOW) == "answered"                       # then the watch's CVE ids, in one request
    assert nvd.requests[1][0].endswith("?cveIds=CVE-2021-41773")
    clock.t += 10
    assert step(s, nvd, clock, NOW) == "idle" and len(nvd.requests) == 2           # fresh: not asked again
    later = NOW + dt.timedelta(hours=25)
    assert step(s, nvd, clock, later) == "answered" and len(nvd.requests) == 3     # stale after the refresh interval
    db = app_db(s)
    row = store.lookup(db, "version", "apache-httpd", "2.4.49")
    assert row["state"] == "answered" and row["stored"] == 4 and row["skipped"] == 0
    assert {c["id"] for c in store.cves_of(db, row["id"])} >= {"CVE-2021-41773", "CVE-2021-42013"}


def test_only_versions_from_the_newest_result_and_the_definitions_cve_ids_are_asked(s):
    add_watch(s, hosts=[("a.demo.test", "2.4.49", "FAIL"), ("b.demo.test", None, "UNKNOWN"), ("c.demo.test", "2.4.49", "PASS"),
                        ("d.demo.test", "2.4.50", "FAIL")])
    confirm(s)
    db = app_db(s)
    assert store.wanted(s, db) == {("version", "apache-httpd", "2.4.49"), ("version", "apache-httpd", "2.4.50"), ("cve", "", "CVE-2021-41773")}


def test_hostnames_never_reach_a_request(s):
    add_watch(s, hosts=[("secret-host.corp.test", "2.4.49", "PASS")])
    confirm(s)
    nvd, clock = FakeNVD(), Clock()
    for _ in range(3):
        step(s, nvd, clock, NOW)
        clock.t += 10
    blob = " ".join(u + repr(h) for u, h in nvd.requests)
    assert nvd.requests and "secret-host" not in blob and "corp.test" not in blob and "demo.test" not in blob


def test_the_key_is_sent_as_a_header_and_never_stored(s, capsys):
    k = with_key(s)
    add_watch(k)
    confirm(k)
    nvd, clock = FakeNVD(), Clock()
    assert step(k, nvd, clock, NOW) == "answered"
    assert nvd.requests[0][1]["apikey"] == KEY and KEY not in nvd.requests[0][0]
    raw = open(k.db_path, "rb").read() + b"".join(open(k.db_path + x, "rb").read() for x in ("-wal",) if os.path.exists(k.db_path + x))
    assert KEY.encode() not in raw
    assert all(KEY not in (d or "") for _, _, d in audit_actions(k))
    assert KEY not in capsys.readouterr().out


@pytest.mark.parametrize("answer, reason", [
    (lambda r: httpx2.Response(302, headers={"location": "https://evil.test/"}), "redirect"),
    (lambda r: httpx2.Response(403), "http-status"), (lambda r: httpx2.Response(429), "http-status"),
    (lambda r: httpx2.Response(404, headers={"message": "Invalid cpeName parameter, see documentation."}), "http-status"),
    (lambda r: httpx2.Response(500, text="<b>down</b>"), "http-status"),
    (lambda r: httpx2.Response(200, content=b"{"), "invalid-json"),
    (lambda r: httpx2.Response(200, json={"totalResults": "x"}), "bad-shape"),
    (lambda r: httpx2.Response(200, json={**empty_answer(), "startIndex": 7}), "bad-paging"),
])
def test_a_failed_lookup_is_recorded_with_a_fixed_reason_and_backs_off(s, answer, reason, capsys):
    add_watch(s)
    confirm(s)
    clock = Clock()
    assert step(s, FakeNVD(answer), clock, NOW) == f"failed:{reason}"
    db = app_db(s)
    row = store.lookup(db, "version", "apache-httpd", "2.4.49")
    assert (row["state"], row["reason"], row["answered_at"]) == ("failed", reason, None)
    st = store.load_state(db)
    assert st["backoff"] == 60 and st["failures"] == 1
    out = capsys.readouterr().out
    assert f"nvd: lookup failed: {reason}" in out and "down" not in out and "Invalid cpeName" not in out
    # backed off: the next tick does nothing, and builds no client
    nvd = FakeNVD()
    clock.t += 30
    assert step(s, nvd, clock, NOW) == "waiting" and nvd.requests == []
    clock.t += 60
    assert step(s, nvd, clock, NOW) == "answered"
    assert store.load_state(db)["backoff"] == 0


def test_a_failed_version_is_retried_after_the_backoff_while_the_rest_is_fresh(s):
    add_watch(s)
    confirm(s)
    nvd, clock = FakeNVD(), Clock()
    step(s, nvd, clock, NOW)
    clock.t += 10
    step(s, nvd, clock, NOW)                              # both answered: everything fresh
    clock.t += 10
    assert step(s, FakeNVD(lambda r: httpx2.Response(503)), clock, NOW + dt.timedelta(hours=25)) == "failed:http-status"
    clock.t += 30
    assert step(s, nvd, clock, NOW + dt.timedelta(hours=25)) == "waiting"       # backing off
    clock.t += 60
    assert step(s, nvd, clock, NOW + dt.timedelta(hours=25)) == "answered"
    assert nvd.requests[-1][0].endswith("http_server:2.4.49&noRejected")


def test_cookies_set_by_nvd_are_never_sent_back(s):
    add_watch(s)
    confirm(s)
    base = FakeNVD().recorded_answer

    def paged(request):
        q = request.url.query.decode() if isinstance(request.url.query, bytes) else request.url.query
        start = int(q.split("startIndex=")[1]) if "startIndex=" in q else 0
        doc = base(request).json()
        part = doc["vulnerabilities"][start:start + 2]
        return httpx2.Response(200, headers={"set-cookie": "__cf_bm=abc; Path=/; Domain=nist.gov; Secure"},
                               json={**doc, "startIndex": start, "resultsPerPage": len(part), "totalResults": 4, "vulnerabilities": part})
    nvd = FakeNVD(paged)
    assert step(s, nvd, Clock(), NOW) == "answered" and len(nvd.requests) == 2
    assert all("cookie" not in h for _, h in nvd.requests)


def test_a_failure_keeps_the_previous_answer(s):
    add_watch(s)
    confirm(s)
    clock = Clock()
    step(s, FakeNVD(), clock, NOW)                       # the version
    clock.t += 100
    step(s, FakeNVD(), clock, NOW)                       # the CVE ids
    clock.t += 100
    assert step(s, FakeNVD(lambda r: httpx2.Response(500)), clock, NOW + dt.timedelta(hours=30)).startswith("failed")
    db = app_db(s)
    row = store.lookup(db, "version", "apache-httpd", "2.4.49")
    assert row["state"] == "failed" and row["answered_at"] and row["stored"] == 4 and len(store.cves_of(db, row["id"])) == 4


def test_repeated_failures_are_audited_once(s):
    add_watch(s)
    confirm(s)
    clock = Clock()
    for i in range(6):
        assert step(s, FakeNVD(lambda r: httpx2.Response(503)), clock, NOW + dt.timedelta(days=i)).startswith("failed")
        clock.t += limiter.BACKOFF_CEILING + 1
    failed = [a for a in audit_actions(s) if a[0] == "nvd-failed"]
    assert len(failed) == 1 and failed[0][1] == "scheduler"
    assert step(s, FakeNVD(), clock, NOW + dt.timedelta(days=10)) == "answered"     # a success resets ...
    for i in range(3):                                                             # ... and a later run is audited again
        clock.t += limiter.BACKOFF_CEILING + 1
        assert step(s, FakeNVD(lambda r: httpx2.Response(503)), clock, NOW + dt.timedelta(days=20 + i)).startswith("failed")
    assert len([a for a in audit_actions(s) if a[0] == "nvd-failed"]) == 2


def test_paging_follows_start_index_up_to_five_pages_then_says_incomplete(s):
    add_watch(s)
    confirm(s)
    base = FakeNVD().recorded_answer

    def paged(request):
        q = str(request.url.query, "ascii") if isinstance(request.url.query, bytes) else request.url.query
        start = int(q.split("startIndex=")[1]) if "startIndex=" in q else 0
        doc = base(request).json()
        v = doc["vulnerabilities"][start % 4] if doc["vulnerabilities"] else None
        return httpx2.Response(200, json={**doc, "startIndex": start, "resultsPerPage": 1, "totalResults": 12, "vulnerabilities": [v] if v else []})
    nvd, clock = FakeNVD(paged), Clock()
    assert step(s, nvd, clock, NOW) == "incomplete"
    assert len(nvd.requests) == 5
    assert [u.split("&startIndex=")[1] if "startIndex" in u else "0" for u, _ in nvd.requests] == ["0", "1", "2", "3", "4"]
    assert clock.t - Clock().t >= 4 * 6                           # each page waited for the limiter (6 s gap, no key)
    db = app_db(s)
    row = store.lookup(db, "version", "apache-httpd", "2.4.49")
    assert row["state"] == "incomplete" and row["reason"] == "too-many-pages" and row["total"] == 12


def test_two_pages_are_read_whole(s):
    add_watch(s)
    confirm(s)
    base = FakeNVD().recorded_answer

    def paged(request):
        q = request.url.query.decode() if isinstance(request.url.query, bytes) else request.url.query
        start = int(q.split("startIndex=")[1]) if "startIndex=" in q else 0
        doc = base(request).json()
        part = doc["vulnerabilities"][start:start + 2]
        return httpx2.Response(200, json={**doc, "startIndex": start, "resultsPerPage": len(part), "totalResults": len(doc["vulnerabilities"]), "vulnerabilities": part})
    nvd = FakeNVD(paged)
    assert step(s, nvd, Clock(), NOW) == "answered" and len(nvd.requests) == 2
    db = app_db(s)
    assert store.lookup(db, "version", "apache-httpd", "2.4.49")["stored"] == 4


def test_a_hostile_answer_is_cleaned_and_stored_bounded(s):
    add_watch(s)
    confirm(s)
    H = "<script>alert(1)</script>"
    big = [{"cve": {"id": f"CVE-2026-{10000 + i}", "published": "2026-01-01T00:00:00.000", "vulnStatus": H,
                    "descriptions": [{"lang": "en", "value": H * 50}], "cisaExploitAdd": "2026-01-01", "cisaVulnerabilityName": H,
                    "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 1e308, "baseSeverity": H}}]},
                    "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
                                                                 "versionEndExcluding": H}]}]}]}} for i in range(3000)]
    big.append({"cve": {"id": H}})
    def answer(request):        # 3,000 entries on a page that says 2,000: more than a page holds is not read
        q = request.url.query.decode() if isinstance(request.url.query, bytes) else request.url.query
        start = int(q.split("startIndex=")[1]) if "startIndex=" in q else 0
        return httpx2.Response(200, json={**empty_answer(), "startIndex": start, "totalResults": 3001, "resultsPerPage": 2000,
                                          "vulnerabilities": big})
    nvd = FakeNVD(answer)
    assert step(s, nvd, Clock(), NOW) == "incomplete"
    db = app_db(s)
    row = store.lookup(db, "version", "apache-httpd", "2.4.49")
    assert row["stored"] == 2000 and row["state"] == "incomplete"
    r = db.execute("SELECT * FROM nvd_cves LIMIT 1").fetchone()
    assert r["vuln_status"] is None and r["severity"] is None and r["score"] == 10.0 and len(r["description"]) == 1000
    assert r["description_shortened"] == 1 and "\"ee\"" not in r["entries"] and '"u":"unclear"' in r["entries"]


def test_bounds_on_lookups_and_cve_rows(s, monkeypatch):
    monkeypatch.setattr(store, "MAX_LOOKUPS", 3)
    monkeypatch.setattr(store, "MAX_CVES", 5)
    db = app_db(s)
    t = "2030-01-01T00:00:00Z"
    for i in range(6):
        cv = [{"id": f"CVE-2026-{1000 + i * 3 + j}", "published": t, "last_modified": None, "vuln_status": None, "description": None,
               "description_shortened": False, "severity": None, "score": None, "cvss_version": None, "kev_added": None, "kev_due": None,
               "kev_name": None, "kev_action": None, "entries": []} for j in range(3)]
        store.store_answer(db, ("version", "php", f"8.1.{i}"), {"cves": cv, "total": 3, "skipped": 0, "incomplete": False},
                           f"2030-01-0{i + 1}T00:00:00Z", keep={("version", "php", "8.1.0")})
    refs = {r["ref"] for r in db.execute("SELECT ref FROM nvd_lookups")}
    assert db.execute("SELECT COUNT(*) FROM nvd_lookups").fetchone()[0] <= 3 and "8.1.0" in refs      # a wanted row stays
    assert db.execute("SELECT COUNT(*) FROM nvd_cves").fetchone()[0] <= 5
    assert db.execute("SELECT COUNT(*) FROM nvd_cves WHERE id NOT IN (SELECT cve_id FROM nvd_lookup_cves)").fetchone()[0] == 0


def test_the_migration_from_schema_7(tmp_path):
    path = str(tmp_path / "old" / "brain.sqlite")
    os.makedirs(os.path.dirname(path))
    real = dbm.MIGRATIONS
    old = tmp_path / "mig7"
    old.mkdir()
    for f in os.listdir(real):
        if f.endswith(".sql") and int(f[:4]) <= 7:
            shutil.copy(os.path.join(real, f), old / f)
    dbm.MIGRATIONS = str(old)
    try:
        assert dbm.migrate(path)[-1] == 7
    finally:
        dbm.MIGRATIONS = real
    conn = dbm.connect(path)
    conn.execute("INSERT INTO settings(key, value, updated_by, updated_at) VALUES('x', '1', 'a', 't')")
    conn.close()
    assert dbm.migrate(path) == [8, 9, 10, 11, 12, 13, 14, 15]
    conn = dbm.connect(path)
    assert dbm.schema_version(conn) == 15 and conn.execute("SELECT value FROM settings WHERE key='x'").fetchone()[0] == "1"
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("INSERT INTO nvd_lookups(kind, product, ref, state, fetched_at) VALUES('version', 'Evil product', '1', 'answered', 't')")
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("INSERT INTO nvd_state(id, value) VALUES(2, '{}')")
    conn.close()


# ---------------------------------------------------------------- the scheduler
def test_at_most_one_lookup_per_step(s):
    add_watch(s, hosts=[("a.demo.test", "2.4.49", "PASS"), ("b.demo.test", "2.4.50", "PASS"), ("c.demo.test", "2.4.51", "PASS")])
    confirm(s)
    nvd, clock = FakeNVD(), Clock()
    step(s, nvd, clock, NOW)
    assert len(nvd.requests) == 1
    step(s, nvd, clock, NOW)                 # the limiter's gap (6 s) has not passed: nothing
    assert len(nvd.requests) == 1


def test_a_failing_lookup_does_not_stop_job_scheduling(s, monkeypatch):
    def broken(*a, **k):
        raise RuntimeError("boom")
    monkeypatch.setattr(store, "step", broken)
    ran = []

    class T:
        def __init__(self, target, name, daemon):
            self.target = target

        def start(self):
            ran.append(1)
            self.target()                  # run the lookup thread's body right here: it must swallow the error
    monkeypatch.setattr(store.threading, "Thread", T)
    seen = []
    monkeypatch.setattr(jobs.scheduler, "decide", lambda row, now, busy: seen.append(row["kind"]) or None)
    app_db(s).close()
    jobs.tick(dataclasses.replace(s, scheduler_enabled=True), NOW)
    assert ran == [1] and seen                 # the lookup ran and failed, and the schedules were still looked at
    assert store._running.acquire(blocking=False)
    store._running.release()


def test_kick_runs_one_lookup_at_a_time(s, monkeypatch):
    import threading
    gate, calls = threading.Event(), []

    def slow(settings, now=None):
        calls.append(1)
        gate.wait(5)
    monkeypatch.setattr(store, "step", slow)
    assert store.kick(s, NOW) is True
    assert store.kick(s, NOW) is False          # one is still running
    gate.set()
    for _ in range(100):
        if store._running.acquire(blocking=False):
            store._running.release()
            break
        threading.Event().wait(0.01)
    assert calls == [1]


def test_look_up_now_queues_the_watchs_lookups(s):
    add_watch(s)
    confirm(s)
    nvd, clock = FakeNVD(), Clock()
    step(s, nvd, clock, NOW)
    clock.t += 10
    step(s, nvd, clock, NOW)
    clock.t += 10
    assert step(s, nvd, clock, NOW) == "idle"
    db = app_db(s)
    assert store.queue_watch(s, db, "httpd") == 2
    assert step(s, nvd, clock, NOW) == "answered" and len(nvd.requests) == 3       # asked again although fresh
    assert db.execute("SELECT COUNT(*) FROM nvd_queue").fetchone()[0] == 1
    clock.t += 10
    step(s, nvd, clock, NOW)
    assert db.execute("SELECT COUNT(*) FROM nvd_queue").fetchone()[0] == 0


def test_no_transaction_is_open_during_the_request(s):
    add_watch(s)
    confirm(s)
    states = []

    def check(request):
        other = dbm.connect(s.db_path)
        try:
            other.execute("BEGIN IMMEDIATE")          # would fail (locked) if the step held a write transaction
            other.execute("ROLLBACK")
            states.append("free")
        finally:
            other.close()
        return FakeNVD().recorded_answer(request)
    assert step(s, FakeNVD(check), Clock(), NOW) == "answered" and states == ["free"]


# ---------------------------------------------------------------- consent
def test_statement_text_and_hash(s):
    text = consent.statement(s)
    for part in ("services.nvd.nist.gov", "operated by NIST", "a product name from a fixed list and a version number", "CVE ids",
                 "The version is the one value that comes from a scanned site", "No API key is used", "NVD learns that an install at this address"):
        assert part in text, part
    import hashlib
    assert consent.statement_sha(s) == hashlib.sha256(text.encode()).hexdigest()
    assert "Your NVD API key is sent" in consent.statement(with_key(s)) and KEY not in consent.statement(with_key(s))
    px = dataclasses.replace(s, nvd_proxy="http://proxy.example:3128")
    assert "through the proxy http://proxy.example:3128" in consent.statement(px)


def test_key_presence_proxy_and_refresh_changes_ask_again(s):
    confirm(s)
    db = app_db(s)
    assert consent.current(db, s)
    for changed in (with_key(s), dataclasses.replace(s, nvd_proxy="http://proxy.example:3128"), dataclasses.replace(s, nvd_refresh_hours=6)):
        assert not consent.current(db, changed)
    assert consent.current(db, dataclasses.replace(s, nvd_key_source="MOMUS_NVD_API_KEY"))      # where a key comes from is not in it


def test_confirm_and_withdraw_are_audited(s):
    db = app_db(s)
    consent.confirm(db, s, "admin", "127.0.0.1")
    assert consent.withdraw(db, "admin", "127.0.0.1") is True
    assert consent.withdraw(db, "admin", "127.0.0.1") is False
    acts = [(a, actor) for a, actor, _ in audit_actions(s)]
    assert acts == [("nvd-consent", "admin"), ("nvd-withdraw", "admin")]
    assert not consent.current(db, s)
    assert {"nvd-consent", "nvd-withdraw", "nvd-failed"} <= set(audit.ACTIONS)
    with pytest.raises(ValueError):
        consent.confirm(db, dataclasses.replace(s, nvd_lookups=False), "admin", "127.0.0.1")
    with pytest.raises(ValueError):
        consent.confirm(db, dataclasses.replace(s, nvd_proxy_invalid=True), "admin", "127.0.0.1")
