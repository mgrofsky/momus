"""Targeted checks on the brain's side: the published template index read as untrusted input (strict, capped, one bad
row refusing the file, loaded only from the tick), the check words on every candidate row, "Check this" queueing a
cve-check job on the candidate's own hosts with every refusal, the JSON API, the outcome recorded from the status file,
and the brain's rules kept equal to the scanner's."""
import copy
import importlib.util
import json
import os
import sqlite3

import pytest

import fixtures
from app import checks as K, db as dbm, published
from conftest import make_settings
from helpers import routes
from test_candidates import HOSTS, ROWS, setup_seen
from test_jobs import add_domain, finish, finish_all, job_files, scanner_accepts

_spec = importlib.util.spec_from_file_location("momus_runner_checks", os.path.join(fixtures.REPO, "scanner", "runner.py"))
runner = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(runner)
import template_index as scanner_index  # noqa: E402  (fixtures puts scanner/pipeline on the path)

SAFE, ACTIVE, NONE = "CVE-2024-4577", "CVE-2022-31628", "CVE-2099-0001"


def publish_index(pub, rows=None, raw=None):
    d = os.path.join(pub, "templates")
    os.makedirs(d, exist_ok=True)
    if raw is None:
        rows = rows if rows is not None else [{"id": ACTIVE, "checks": 1, "profile": "active"}, {"id": SAFE, "checks": 2, "profile": "safe"}]
        raw = json.dumps({"schema": "momus-template-index-v1", "version": "v10.5.3", "created_at": "2026-11-29T10:00:00Z",
                          "cves": rows}).encode()
    p = os.path.join(d, "index.json")
    if os.path.lexists(p):
        os.unlink(p)
    with open(p, "wb") as fh:
        fh.write(raw)


@pytest.fixture
def settings(tmp_path):
    st = make_settings(tmp_path, nvd_lookups=True)
    dbm.migrate(st.db_path)
    return st


def loaded(s):
    db = dbm.connect(s.db_path)
    try:
        return dict(db.execute("SELECT cve, profile FROM template_checks").fetchall()), K.state(db)
    finally:
        db.close()


# ---------------------------------------------------------------- the published index: untrusted input
def test_the_index_loads_and_a_refused_file_keeps_what_was_loaded(settings):
    assert K.refresh(settings) == "none"
    publish_index(settings.published_dir)
    assert K.refresh(settings) == "loaded"
    assert loaded(settings)[0] == {SAFE: "safe", ACTIVE: "active"}
    assert K.refresh(settings) == "unchanged"
    good = {"schema": "momus-template-index-v1", "version": None, "created_at": "2026-11-29T10:00:00Z"}
    hostile = {
        "malformed": [b"not json", b'{"schema": "x"}', json.dumps({**good, "cves": [], "extra": 1}).encode(),
                      b'{"schema": "momus-template-index-v1", "schema": "momus-template-index-v1", "version": null, '
                      b'"created_at": "2026-11-29T10:00:00Z", "cves": []}',
                      json.dumps({**good, "version": "<b>", "cves": []}).encode(),
                      b'{"schema": "momus-template-index-v1", "version": null, "created_at": "2026-11-29T10:00:00Z", "cves": NaN}'],
        "row-malformed": [json.dumps({**good, "cves": [{"id": "cve-2024-4577", "checks": 1, "profile": "safe"}]}).encode(),
                          json.dumps({**good, "cves": [{"id": SAFE, "checks": 0, "profile": "safe"}]}).encode(),
                          json.dumps({**good, "cves": [{"id": SAFE, "checks": True, "profile": "safe"}]}).encode(),
                          json.dumps({**good, "cves": [{"id": SAFE, "checks": 1, "profile": "aggressive"}]}).encode(),
                          json.dumps({**good, "cves": [{"id": SAFE, "checks": 1, "profile": "safe", "path": "http/x.yaml"}]}).encode(),
                          json.dumps({**good, "cves": [{"id": SAFE, "checks": 1, "profile": "safe"}, "x"]}).encode()],
        "duplicate": [json.dumps({**good, "cves": [{"id": SAFE, "checks": 1, "profile": "safe"}] * 2}).encode()],
    }
    for reason, docs in hostile.items():
        for raw in docs:
            publish_index(settings.published_dir, raw=raw)
            assert K.refresh(settings) == "refused", raw[:80]
            rows, st = loaded(settings)
            assert rows == {SAFE: "safe", ACTIVE: "active"}          # what was loaded stays
            assert st["refused_reason"] == reason and st["refused_words"] == K.REASONS[reason]


def test_caps_links_and_fifos(settings, monkeypatch, tmp_path):
    monkeypatch.setattr(K, "MAX_BYTES", 200)
    publish_index(settings.published_dir, rows=[{"id": f"CVE-2024-{1000 + i}", "checks": 1, "profile": "safe"} for i in range(20)])
    assert K.refresh(settings) == "refused" and loaded(settings)[1]["refused_reason"] == "too-large"
    monkeypatch.setattr(K, "MAX_BYTES", 8 * 1024 * 1024)
    monkeypatch.setattr(K, "MAX_ROWS", 3)
    publish_index(settings.published_dir, rows=[{"id": f"CVE-2024-{1000 + i}", "checks": 1, "profile": "safe"} for i in range(4)])
    assert K.refresh(settings) == "refused" and loaded(settings)[1]["refused_reason"] == "too-many-rows"
    target = tmp_path / "elsewhere.json"
    target.write_text("{}")
    p = os.path.join(settings.published_dir, "templates", "index.json")
    os.unlink(p)
    os.symlink(target, p)
    assert K.refresh(settings) == "refused" and loaded(settings)[1]["refused_reason"] == "file-unreadable"
    os.unlink(p)
    os.mkfifo(p)
    assert K.refresh(settings) == "refused" and loaded(settings)[1]["refused_reason"] == "file-unreadable"


def test_settings_shows_the_index_and_a_refusal_in_fixed_words(settings, admin):
    publish_index(settings.published_dir)
    K.refresh(settings)
    t = admin.get("/settings").text
    assert "Template index" in t and "<code>2</code> CVE id(s) with a check" in t and "v10.5.3" in t
    publish_index(settings.published_dir, raw=b'{"schema": "<script>alert(1)</script>"}')
    K.refresh(settings)
    t = admin.get("/settings").text
    assert K.REASONS["malformed"] in t and "<script>alert(1)" not in t


def test_no_page_request_parses_the_index(settings, admin, published, monkeypatch):
    publish_index(settings.published_dir)
    assert K.refresh(settings) == "loaded"                 # the tick's work, done here once
    publish_index(settings.published_dir, rows=[{"id": NONE, "checks": 1, "profile": "safe"}])
    calls = []

    def trap(*a, **k):
        calls.append(a)
        raise AssertionError("the template index was parsed on a request")
    for name in ("_raw", "parse", "refresh", "signature"):
        monkeypatch.setattr(K, name, trap)
    n = 0
    for method, _, path in routes(admin.c.app):
        if method == "GET":
            assert admin.get(path).status_code < 500, path
            n += 1
    assert n > 30 and calls == []


# ---------------------------------------------------------------- the check words on candidate rows
def cell(page, cve):
    i = page.index(f"<code>{cve}</code>")
    row = page[i:page.index("</tr>", i)]
    return row[row.index("check-cell"):]


def test_every_candidate_row_shows_one_of_the_fixed_words(settings, admin):
    setup_seen(settings, admin)
    for page in (admin.get("/candidates").text, admin.get(f"/assets/{HOSTS[0]}").text):
        assert ">not known<" in cell(page, SAFE)                       # no index loaded yet
    publish_index(settings.published_dir)
    K.refresh(settings)
    for page in (admin.get("/candidates").text, admin.get(f"/assets/{HOSTS[0]}").text):
        assert ">check available<" in cell(page, SAFE)
        assert ">check available (active profile)<" in cell(page, ACTIVE)
        others = [c for c in K.CHECK_WORDS.values() if c != "check available"]
        assert any(f">{w}<" in page for w in others)
    rows = admin.get("/api/v1/candidates").json()["rows"]
    words = {r["id"]: r["check"]["words"] for r in rows}
    assert words[SAFE] == "check available" and words[ACTIVE] == "check available (active profile)"
    assert set(words.values()) <= set(K.CHECK_WORDS.values()) and "no check in the pinned set" in words.values()
    api = admin.get(f"/api/v1/assets/{HOSTS[0]}").json()["candidates"]["rows"]
    assert {r["check"]["words"] for r in api} <= set(K.CHECK_WORDS.values())
    for r in rows:                                                      # a candidate stays a version match
        assert r["confidence"] == "possible"


# ---------------------------------------------------------------- "Check this"
def approve(admin, hosts):
    """Approve the hosts by name. The fixture snapshot classes them owned with no address; a targeted check names a host
    the scanner classes owned now only when an owned range covers its address or the host is approved."""
    for h in hosts:
        assert "err=" not in admin.post("/scope/entries", data={"kind": "host", "value": h}).headers["location"]


def ready(settings, admin):
    """Candidates on owned (approved) hosts, the index, and a domain with its statement: a check can be queued."""
    setup_seen(settings, admin)
    publish_index(settings.published_dir)
    K.refresh(settings)
    add_domain(admin, "demo.test")
    approve(admin, HOSTS)
    finish_all(settings)


def check_form(cve=SAFE, **kw):
    return {"cve": cve, "product": "php", "version": "8.1.10", "origin": "candidates", **kw}


def the_job(settings):
    files = [f for f in job_files(settings) if f.startswith("chk-")]
    assert len(files) == 1, files
    return files[0], json.load(open(os.path.join(settings.jobs_dir, files[0])))


def test_check_this_queues_a_job_on_the_candidates_own_hosts(settings, admin):
    ready(settings, admin)
    r = admin.post("/checks", data=check_form(hosts="evil.test", host_list="evil.test"))
    assert r.status_code == 303 and "err=" not in r.headers["location"] and r.headers["location"].startswith("/runs")
    name, doc = the_job(settings)
    assert doc["type"] == "cve-check" and doc["options"] == {"cves": [SAFE], "hosts": sorted(HOSTS)}
    job = scanner_accepts(settings, name)                     # the scanner's own validation accepts it
    assert job["options"]["hosts"] == sorted(HOSTS) and "approval" not in job["scope"]
    db = dbm.connect(settings.db_path)
    try:
        row = db.execute("SELECT action, detail FROM audit_log WHERE target=?", (doc["id"],)).fetchone()
        assert row["action"] == "job-queue" and SAFE in row["detail"] and "2 host(s)" in row["detail"]
    finally:
        db.close()
    # a job in flight: refused with the fixed sentence
    r = admin.post("/checks", data=check_form())
    assert "err=in-flight" in r.headers["location"]
    finish(settings, doc["id"], "done", "cve-check")
    # the asset page's form checks that host only, and only a host of that candidate
    r = admin.post("/checks", data=check_form(origin="asset", host=HOSTS[1]))
    assert "err=" not in r.headers["location"]
    _, doc2 = [x for x in (the_job(settings),)][0]
    assert doc2["options"]["hosts"] == [HOSTS[1]]
    finish(settings, doc2["id"], "done", "cve-check")
    r = admin.post("/checks", data=check_form(origin="asset", host="other.demo.test"))
    assert "err=check-no-candidate" in r.headers["location"]


def test_a_refused_check_shows_its_reason_on_the_page_it_was_sent_from(settings, admin):
    ready(settings, admin)
    loc = admin.post("/checks", data=check_form(cve=ACTIVE, origin="asset", host=HOSTS[0])).headers["location"]
    assert loc.startswith(f"/assets/{HOSTS[0]}?err=check-active") and loc.endswith("#candidates")
    page = admin.get(loc.split("#")[0]).text
    assert f'<p class="flash err" role="alert">{K.needs_active(ACTIVE)}</p>' in page
    for origin, path in (("candidates", "/candidates?"), ("overview", "/?")):
        loc = admin.post("/checks", data=check_form(cve=ACTIVE, origin=origin)).headers["location"]
        assert loc.startswith(path + "err=check-active"), loc
        assert f'<p class="flash err" role="alert">{K.needs_active(ACTIVE)}</p>' in admin.get(loc).text, origin


def test_check_this_refusals(settings, admin, monkeypatch):
    ready(settings, admin)
    assert "err=check-none" in admin.post("/checks", data=check_form(cve="CVE-2022-31629")).headers["location"] \
        or "err=check-no-candidate" in admin.post("/checks", data=check_form(cve="CVE-2022-31629")).headers["location"]
    assert "err=check-active" in admin.post("/checks", data=check_form(cve=ACTIVE)).headers["location"]
    assert "err=check-no-candidate" in admin.post("/checks", data=check_form(version="9.9.9")).headers["location"]
    monkeypatch.setattr(K, "snapshot_hosts", lambda c, hosts: set())      # not in the base run (a full run) yet
    assert "err=check-after-full-run" in admin.post("/checks", data=check_form()).headers["location"]
    monkeypatch.undo()
    from app import services
    monkeypatch.setattr(services, "snapshot_names", lambda c: set())      # not in the newest snapshot at all
    r = admin.api_post("/api/v1/jobs", json={"type": "cve-check", "cves": [SAFE], "hosts": ["target.demo.test"]})
    assert r.status_code == 409 and r.json()["error"] == K.E_NOT_IN_SNAPSHOT
    monkeypatch.undo()
    assert admin.post("/checks", data=check_form(), csrf=False).status_code == 403
    assert not [f for f in job_files(settings) if f.startswith("chk-")]
    # a CVE id that has no check in the index
    publish_index(settings.published_dir, rows=[{"id": ACTIVE, "checks": 1, "profile": "active"}])
    K.refresh(settings)
    assert "err=check-none" in admin.post("/checks", data=check_form()).headers["location"]
    # the active profile allows the active check
    assert "err=" not in admin.post("/scope/profile", data={"check_profile": "active", "rate_profile": "low",
                                                           "evidence": "minimal"}).headers["location"]
    assert "err=" not in admin.post("/checks", data=check_form(cve=ACTIVE)).headers["location"]
    db = dbm.connect(settings.db_path)
    try:
        assert db.execute("SELECT COUNT(*) FROM audit_log WHERE action='job-refused' AND target='cve-check'").fetchone()[0] >= 4
    finally:
        db.close()


def test_no_check_without_an_index(settings, admin):
    setup_seen(settings, admin)
    add_domain(admin, "demo.test")
    approve(admin, HOSTS)
    finish_all(settings)
    assert "err=check-no-index" in admin.post("/checks", data=check_form()).headers["location"]
    publish_index(settings.published_dir)
    K.refresh(settings)
    assert "err=" not in admin.post("/checks", data=check_form()).headers["location"]     # no inventory approval is needed


def test_more_than_fifty_hosts_checks_the_first_fifty_and_says_so(settings, admin):
    many = [f"h{i:02d}.demo.test" for i in range(60)]
    from test_candidates import seed, confirm, publish as publish_feeds
    from test_nvd_stack import snapshot_with
    from app import candidates as C, feeds as F
    snapshot_with(settings, [(h, "PHP", "8.1.10") for h in many])
    confirm(settings)
    seed(settings)
    publish_feeds(settings.published_dir)
    F.refresh(settings)
    C.record_seen(settings)
    publish_index(settings.published_dir)
    K.refresh(settings)
    approve(admin, many)
    assert "checks the first 50 of 60 hosts" in cell(admin.get("/candidates").text, SAFE)
    add_domain(admin, "demo.test")
    finish_all(settings)
    assert "err=" not in admin.post("/checks", data=check_form()).headers["location"]
    assert the_job(settings)[1]["options"]["hosts"] == sorted(many)[:50]


def test_the_api_queues_a_check_with_the_same_rules(settings, admin):
    ready(settings, admin)
    bad = [{"type": "cve-check", "cves": [SAFE], "hosts": ["Evil.test"]}, {"type": "cve-check", "cves": ["cve-1"], "hosts": [HOSTS[0]]},
           {"type": "cve-check", "cves": [SAFE, SAFE], "hosts": [HOSTS[0]]}, {"type": "cve-check", "cves": [SAFE]},
           {"type": "cve-check", "cves": [SAFE], "hosts": ["not.in.snapshot.test"]}, {"type": "cve-check", "cves": [NONE], "hosts": [HOSTS[0]]},
           {"type": "cve-check", "cves": [ACTIVE], "hosts": [HOSTS[0]]}]
    for body in bad:
        assert admin.api_post("/api/v1/jobs", json=body).status_code == 409, body
    assert admin.api_post("/api/v1/jobs", json={"type": "full", "cves": [SAFE]}).status_code == 422
    assert admin.api_post("/api/v1/jobs", json={"type": "cve-check", "cves": [SAFE], "hosts": [f"h{i}.t" for i in range(51)]}).status_code == 422
    r = admin.api_post("/api/v1/jobs", json={"type": "cve-check", "cves": [SAFE], "hosts": [HOSTS[0]]})
    assert r.status_code == 200 and r.json()["type"] == "cve-check"
    name, doc = the_job(settings)
    assert doc["options"] == {"cves": [SAFE], "hosts": [HOSTS[0]]} and scanner_accepts(settings, name)


# ---------------------------------------------------------------- after a check
def status_with(settings, doc, cves, hosts, state="done"):
    d = os.path.join(settings.published_dir, "status")
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, f"{doc['id']}.json"), "w") as fh:
        json.dump({"schema": "momus-status-v1", "job_id": doc["id"], "state": state, "type": "cve-check", "lab": False,
                   "run_id": doc["id"], "queued_at": "2030-01-01T00:00:00Z", "ended_at": "2030-01-02T03:04:05Z",
                   "cve_check": {"cves": cves, "hosts": hosts}}, fh)


def cve_row(cve, matched=(), not_completed=(), templates=2):
    return {"id": cve, "templates": templates, "skipped": None, "matched": list(matched), "not_completed": list(not_completed)}


def tick(settings, monkeypatch):
    """The background tick, with the NVD and feed threads stood in for (this file is about checks)."""
    import datetime as dt
    from app import feeds, jobs
    from app.nvd import store
    monkeypatch.setattr(store, "kick", lambda *a, **k: None)
    monkeypatch.setattr(feeds, "kick", lambda *a, **k: None)
    jobs.tick(settings, dt.datetime.now(dt.timezone.utc))


def snapshot_finding(settings, host, cves, last_seen=None):
    """Give one open finding of the published snapshot this host and these CVE ids (and newest run); keep the
    candidate rows. Returns its key."""
    run = fixtures.build_published(settings.published_dir, hostile=False)
    p = os.path.join(settings.published_dir, "snapshots", f"{run}.sqlite")
    c = sqlite3.connect(p)
    key = c.execute("SELECT finding_key FROM findings WHERE status='open' ORDER BY finding_key LIMIT 1").fetchone()[0]
    c.execute("UPDATE findings SET hostname=?, cve_ids=?, last_seen_run=? WHERE finding_key=?",
              (host, cves, last_seen or run, key))
    for h, name, version in ROWS:
        if not c.execute("SELECT 1 FROM asset_observations WHERE run_id=? AND hostname=?", (run, h)).fetchone():
            c.execute("INSERT INTO asset_observations(run_id, hostname, apex, class) VALUES(?,?,?,?)", (run, h, "demo.test", "owned"))
        c.execute("INSERT INTO asset_components(run_id, hostname, category, name, version, source, evidence) VALUES(?,?,?,?,?,?,?)",
                  (run, h, "other", name, version, "httpx", "x"))
    c.commit()
    c.close()
    fixtures.write_latest(settings.published_dir, run)
    return key


def test_outcomes_show_on_the_candidate_and_the_runs_page(settings, admin, monkeypatch):
    ready(settings, admin)
    admin.post("/checks", data=check_form())
    _, doc = the_job(settings)
    status_with(settings, doc, [cve_row(SAFE)], [{"index": 0, "outcome": "not observed"}, {"index": 1, "outcome": "no known endpoint"}])
    assert "checked, not observed" not in cell(admin.get("/candidates").text, SAFE)      # a page never records
    tick(settings, monkeypatch)
    page = admin.get("/candidates").text
    assert 'checked, not observed <span class="nowrap">2030-01-02</span>' in cell(page, SAFE)
    assert "checked, not observed" in cell(admin.get(f"/assets/{HOSTS[0]}").text, SAFE)
    assert "checked, not observed" not in cell(admin.get(f"/assets/{HOSTS[1]}").text, SAFE)   # no endpoint: not checked
    runs = admin.get("/runs").text
    assert f"<code>{SAFE}</code>: 2 templates, matched on 0 hosts" in runs and f"{HOSTS[0]}: not observed" in runs
    assert f"{HOSTS[1]}: no known endpoint" in admin.get(f"/runs/{doc['id']}").text


def test_a_check_that_did_not_complete_is_never_shown_as_not_observed(settings, admin, monkeypatch):
    ready(settings, admin)
    admin.post("/checks", data=check_form())
    _, doc = the_job(settings)
    status_with(settings, doc, [cve_row(SAFE, not_completed=[0])], [{"index": 0, "outcome": "not completed"},
                                                                      {"index": 1, "outcome": "not observed"}])
    tick(settings, monkeypatch)
    one = cell(admin.get(f"/assets/{HOSTS[0]}").text, SAFE)
    assert 'check did not complete <span class="nowrap">2030-01-02</span>' in one and "checked, not observed" not in one
    assert "checked, not observed" in cell(admin.get(f"/assets/{HOSTS[1]}").text, SAFE)
    assert f"{HOSTS[0]}: not completed" in admin.get("/runs").text


def test_confirmed_by_a_check_needs_the_checks_own_match(settings, admin, monkeypatch):
    ready(settings, admin)
    # an open finding that carries the CVE, from another source, and no check: an open finding, never "confirmed by a check"
    key = snapshot_finding(settings, HOSTS[0], f"CVE-2099-0002,{SAFE}")
    page = cell(admin.get(f"/assets/{HOSTS[0]}").text, SAFE)
    assert f'href="/findings/{key}">open finding</a>' in page and "confirmed by a check" not in page
    # a check that matched on that host, and the finding's newest observation is that check's run: confirmed
    admin.post("/checks", data=check_form(origin="asset", host=HOSTS[0]))
    _, doc = the_job(settings)
    status_with(settings, doc, [cve_row(SAFE, matched=[0], templates=1)], [{"index": 0, "outcome": "matched"}])
    tick(settings, monkeypatch)
    assert "confirmed by a check" not in cell(admin.get(f"/assets/{HOSTS[0]}").text, SAFE)   # finding last seen elsewhere
    key = snapshot_finding(settings, HOSTS[0], SAFE, last_seen=doc["id"])
    page = cell(admin.get(f"/assets/{HOSTS[0]}").text, SAFE)
    assert f'href="/findings/{key}">confirmed by a check</a>' in page
    assert all(r["confidence"] == "possible" for r in admin.get("/api/v1/candidates").json()["rows"])


def test_outcomes_are_per_cve_and_host_and_only_for_the_job_document(settings, admin, monkeypatch):
    ready(settings, admin)
    r = admin.api_post("/api/v1/jobs", json={"type": "cve-check", "cves": [SAFE, ACTIVE], "hosts": list(HOSTS)})
    assert r.status_code == 409                        # the active check needs the active profile
    admin.post("/scope/profile", data={"check_profile": "active", "rate_profile": "low", "evidence": "minimal"})
    r = admin.api_post("/api/v1/jobs", json={"type": "cve-check", "cves": [SAFE, ACTIVE], "hosts": list(HOSTS)})
    assert r.status_code == 200, r.text
    _, doc = the_job(settings)
    # host 1 (position 0) matches only SAFE, host 2 only ACTIVE; a CVE id the job does not name is ignored
    status_with(settings, doc, [cve_row(SAFE, matched=[0]), cve_row(ACTIVE, matched=[1]), cve_row(NONE, matched=[0, 1])],
                [{"index": 0, "outcome": "matched"}, {"index": 1, "outcome": "matched"}])
    tick(settings, monkeypatch)
    db = dbm.connect(settings.db_path)
    try:
        got = sorted(tuple(x) for x in db.execute("SELECT cve, host, outcome FROM check_results"))
    finally:
        db.close()
    assert got == sorted([(SAFE, HOSTS[0], "matched"), (SAFE, HOSTS[1], "not observed"),
                          (ACTIVE, HOSTS[0], "not observed"), (ACTIVE, HOSTS[1], "matched")])


def test_a_status_out_of_form_records_nothing(settings, admin, monkeypatch):
    ready(settings, admin)
    admin.post("/checks", data=check_form())
    _, doc = the_job(settings)
    status_with(settings, doc, [{"id": "<b>", "templates": 1, "skipped": None, "matched": [], "not_completed": []}],
                [{"index": 0, "outcome": "not observed"}])
    tick(settings, monkeypatch)
    db = dbm.connect(settings.db_path)
    try:
        assert db.execute("SELECT COUNT(*) FROM check_results").fetchone()[0] == 0
    finally:
        db.close()
    assert published.clean_check({"cves": [], "hosts": [{"index": 99, "outcome": "matched"}]}) is None
    assert published.clean_check({"cves": [], "hosts": [{"index": 0, "outcome": "<i>x</i>"}]}) is None
    assert published.clean_check({"cves": [cve_row(SAFE, matched=[0], not_completed=[0])], "hosts": []}) is None
    assert published.clean_check({"cves": [cve_row(SAFE, matched=[50])], "hosts": []}) is None


def test_an_unfinished_job_does_not_hold_up_newer_ones(settings, admin, monkeypatch):
    ready(settings, admin)
    admin.post("/checks", data=check_form())
    _, first = the_job(settings)
    status_with(settings, first, [cve_row(SAFE)], [{"index": 0, "outcome": "not observed"}], state="running")
    db = dbm.connect(settings.db_path)        # a second job written later (its file is not needed for the record)
    try:
        db.execute("INSERT INTO jobs(id, type, created_at, created_by, trigger, file_sha256, summary, document) "
                   "SELECT 'chk-later-000001', type, '2099-01-01T00:00:00Z', created_by, trigger, file_sha256, summary, document "
                   "FROM jobs WHERE id=?", (first["id"],))
    finally:
        db.close()
    status_with(settings, {"id": "chk-later-000001"}, [cve_row(SAFE)], [{"index": 1, "outcome": "not observed"}])
    monkeypatch.setattr(K, "MAX_JOBS_PER_TICK", 1)
    tick(settings, monkeypatch)
    db = dbm.connect(settings.db_path)
    try:
        assert [r[0] for r in db.execute("SELECT job_id FROM check_jobs_recorded")] == ["chk-later-000001"]
    finally:
        db.close()


def test_no_get_route_records_outcomes_or_loads_the_index(settings, admin, published, monkeypatch):
    ready(settings, admin)
    admin.post("/checks", data=check_form())
    _, doc = the_job(settings)
    status_with(settings, doc, [cve_row(SAFE)], [{"index": 0, "outcome": "not observed"}])
    publish_index(settings.published_dir, rows=[{"id": NONE, "checks": 1, "profile": "safe"}])     # newer, not loaded

    def dump():
        db = dbm.connect(settings.db_path)
        try:
            return [list(map(tuple, db.execute(f"SELECT * FROM {t} ORDER BY 1"))) for t in   # nosec B608 -- fixed names
                    ("check_results", "check_jobs_recorded", "template_checks", "template_index_state")]
        finally:
            db.close()
    before = dump()
    for method, _, path in routes(admin.c.app):
        if method == "GET":
            assert admin.get(path).status_code < 500, path
    for path in ("/candidates", f"/assets/{HOSTS[0]}", "/", "/runs", f"/runs/{doc['id']}", "/api/v1/candidates"):
        admin.get(path)
    assert dump() == before


# ---------------------------------------------------------------- the brain's rules equal the scanner's
CORPUS = [{"cves": [SAFE], "hosts": [HOSTS[0]]}, {"cves": [SAFE, ACTIVE], "hosts": list(HOSTS)}, {"cves": [], "hosts": [HOSTS[0]]},
          {"cves": [SAFE], "hosts": []}, {"cves": [SAFE, SAFE], "hosts": [HOSTS[0]]}, {"cves": [SAFE], "hosts": [HOSTS[0]] * 2},
          {"cves": ["cve-2024-4577"], "hosts": [HOSTS[0]]}, {"cves": ["CVE-2024-123"], "hosts": [HOSTS[0]]},
          {"cves": ["CVE-2024-12345678"], "hosts": [HOSTS[0]]}, {"cves": [SAFE], "hosts": ["A.demo.test"]},
          {"cves": [SAFE], "hosts": ["a.demo.test."]}, {"cves": [SAFE], "hosts": ["*.demo.test"]}, {"cves": [SAFE], "hosts": ["192.0.2.1"]},
          {"cves": [SAFE], "hosts": [1]}, {"cves": SAFE, "hosts": [HOSTS[0]]}, {"cves": [SAFE]}, {"cves": [SAFE], "hosts": [HOSTS[0]], "x": 1},
          {"cves": [f"CVE-2024-{1000 + i}" for i in range(20)], "hosts": [HOSTS[0]]},
          {"cves": [f"CVE-2024-{1000 + i}" for i in range(21)], "hosts": [HOSTS[0]]},
          {"cves": [SAFE], "hosts": [f"h{i}.demo.test" for i in range(50)]}, {"cves": [SAFE], "hosts": [f"h{i}.demo.test" for i in range(51)]},
          {"cves": [SAFE], "hosts": ["a\n.demo.test"]}, {"cves": [None], "hosts": [HOSTS[0]]}, "x", None]


def scanner_options(opts):
    job = {"schema": "momus-job-v1", "id": "chk-contract", "type": "cve-check", "created_at": "2030-01-01T00:00:00Z",
           "scope": {"domains": ["demo.test"], "ownership": [{"apex": "demo.test", "statement": runner.S.OWNERSHIP_STATEMENT,
                                                             "attested_by": "admin", "attested_at": "2030-01-01T00:00:00Z"}]},
           "options": copy.deepcopy(opts)}
    try:
        return True, runner.validate_job(job, "chk-contract", None)["options"]
    except runner.Invalid:
        return False, None


@pytest.mark.parametrize("i", range(len(CORPUS)))
def test_options_are_accepted_exactly_when_the_scanner_accepts_them(i):
    s_ok, s_out = scanner_options(CORPUS[i])
    try:
        b_ok, b_out = True, K.validate_options(copy.deepcopy(CORPUS[i]))
    except ValueError:
        b_ok, b_out = False, None
    assert (b_ok, b_out) == (s_ok, s_out), CORPUS[i]


def test_the_constants_and_the_published_form_match_the_scanner():
    assert (K.MAX_CHECK_CVES, K.MAX_CHECK_HOSTS) == (runner.MAX_CHECK_CVES, runner.MAX_CHECK_HOSTS)
    for v in ("CVE-2024-4577", "CVE-2024-1234567", "CVE-2024-123", "CVE-2024-12345678", "cve-2024-4577", "CVE-24-4577", "CVE-2024-4577\n"):
        assert bool(K.CVE_RE.fullmatch(v)) == bool(runner.CVE_RE.fullmatch(v)) == bool(published.CHECK_CVE_RE.fullmatch(v)), v
    assert published.CHECK_SKIPS == runner.CHECK_SKIPS and published.CHECK_OUTCOMES == runner.CHECK_OUTCOMES
    assert K.INDEX_SCHEMA == scanner_index.PUBLISHED_SCHEMA and (K.INDEX_DIR, K.INDEX_FILE) == (scanner_index.PUBLISHED_DIR, scanner_index.PUBLISHED_FILE)
    ix = {"version": "v10.5.3", "templates": [{"path": "http/a.yaml", "id": "a", "cves": [SAFE], "tags": ["cve"], "severity": "high"},
                                               {"path": "http/b.yaml", "id": "b", "cves": [ACTIVE], "tags": ["rce"], "severity": "high"}]}
    doc = scanner_index.published_doc([ix], {"dos"})
    got = K.parse(json.dumps(doc).encode())
    assert got["rows"] == {SAFE: (1, "safe"), ACTIVE: (1, "active")} and got["version"] == "v10.5.3"
    # what the scanner's runner puts in a status file, the brain's reader keeps unchanged
    st = {"cves": [{"id": SAFE, "templates": 1, "skipped": None, "matched": [0], "not_completed": []}],
          "hosts": [{"index": 0, "outcome": "matched"}]}
    assert published.clean_check(st) == st
    import tempfile
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        json.dump({"cves": [{"id": SAFE, "templates": 2, "skipped": None, "matched_hosts": [HOSTS[1]], "incomplete_hosts": [HOSTS[0]]}],
                   "hosts": [{"host": HOSTS[0], "outcome": "not completed"}, {"host": HOSTS[1], "outcome": "matched"}]}, fh)
    made = runner.read_check_result(fh.name, {"cves": [SAFE], "hosts": sorted(HOSTS)})
    os.unlink(fh.name)
    assert made and published.clean_check(made) == made              # what the runner writes, the brain keeps unchanged



def test_a_cancelled_check_records_no_outcome_and_can_be_queued_again(settings, admin, monkeypatch):
    ready(settings, admin)
    admin.post("/checks", data=check_form())
    _, doc = the_job(settings)
    assert admin.api_post(f"/api/v1/jobs/{doc['id']}/cancel", json={"confirm": True}).status_code == 200
    # even a status that carried a check outcome records nothing once the job is cancelled
    status_with(settings, doc, [cve_row(SAFE, matched=[0])], [{"index": 0, "outcome": "matched"}], state="cancelled")
    tick(settings, monkeypatch)
    db = dbm.connect(settings.db_path)
    try:
        assert db.execute("SELECT COUNT(*) FROM check_results").fetchone()[0] == 0
    finally:
        db.close()
    assert "checked" not in cell(admin.get("/candidates").text, SAFE)
    r = admin.post("/checks", data=check_form())          # the one job in flight was released: it can be checked again
    assert "err=" not in r.headers["location"], r.headers["location"]
