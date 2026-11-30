"""Asset importance in the brain: the table equal to the scanner's, the setting's validation (equal to the scanner's
job validation), storage, the cap, the audit entry, the asset page and Assets list, the JSON API, the job field, and
candidate impact counting the host's importance at once."""
import importlib.util
import itertools
import json
import os
import sqlite3
import sys

import pytest

import fixtures
from app import candidates as C, importance as IMP, jobs, reasons
from conftest import make_settings
from nvd_helpers import app_db
from test_candidates import CVSS, EPSS, SEVERITY, scanner_label, seed
from test_jobs import add_domain, finish_all, job_files, scanner_accepts
from test_nvd_stack import snapshot_with

sys.path.insert(0, os.path.join(fixtures.REPO, "scanner", "pipeline"))
import importance as scanner_importance  # noqa: E402
import scoring as scanner_scoring  # noqa: E402

_spec = importlib.util.spec_from_file_location("momus_runner_imp", os.path.join(fixtures.REPO, "scanner", "runner.py"))
runner = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(runner)

HOST, OTHER = "target.demo.test", "shadow.demo.test"
EXPECTED = {
    "low":      {1: 1, 2: 1, 3: 2, 4: 3, 5: 4},
    "normal":   {1: 1, 2: 2, 3: 3, 4: 4, 5: 5},
    "high":     {1: 2, 2: 3, 3: 4, 4: 5, 5: 5},
    "critical": {1: 3, 2: 4, 3: 5, 4: 5, 5: 5},
}


# ---------------------------------------------------------------- the table
def test_every_importance_and_every_impact():
    for imp, row in EXPECTED.items():
        for n, want in row.items():
            assert IMP.adjust(n, imp) == want == scanner_importance.adjust(n, imp)


def test_the_brain_and_scanner_tables_are_the_same_table():
    assert IMP.VALUES == scanner_importance.VALUES
    assert IMP.DEFAULT == scanner_importance.DEFAULT
    assert IMP.TABLE == scanner_importance.TABLE
    assert IMP.MAX_HOSTS == scanner_importance.MAX_HOSTS
    for code in (c for _, c in IMP.TABLE.values() if c):
        assert reasons.CODES[code] == scanner_scoring.REASON_CODES[code]
        assert reasons.sentence(code)


# ---------------------------------------------------------------- validation equal to the scanner's
HOSTS = ["www.example.test", "WWW.Example.test.", "a_b.example.test", "-a.example.test", "a..example.test", "example",
         "www.example.123", "x" * 64 + ".example.test", "bad host.example.test", "", "a.example.test/", "a.example.test\n"]
VALUES = ["low", "normal", "high", "critical", "Low", "HIGH", "urgent", "", " high", "high\n"]


def test_a_setting_is_stored_exactly_when_the_scanner_would_accept_it(admin, published, settings):
    # every valid name is put in the snapshot once, so only the name and value rules decide
    snap = sqlite3.connect(os.path.join(settings.published_dir, "snapshots", "full-2.sqlite"))
    for norm in {IMP.clean_host(h) for h in HOSTS} - {None}:
        snap.execute("INSERT OR IGNORE INTO asset_observations(run_id, hostname, apex, class) VALUES('full-2', ?, 'example.test', 'owned')",
                     (norm,))
    snap.commit()
    snap.close()
    fixtures.write_latest(settings.published_dir, "full-2")
    n = 0
    for host, value in itertools.product(HOSTS, VALUES):
        norm = IMP.clean_host(host)
        r = admin.api_post("/api/v1/assets/importance", json={"host": host, "importance": value})
        try:
            runner.validate_job(_job([{"host": norm or host, "importance": value}]), "full-1")
            scanner_ok = True
        except runner.Invalid:
            scanner_ok = False
        assert (r.status_code == 200) == scanner_ok, (host, value, r.status_code, r.text[:200])
        n += scanner_ok
    assert 0 < n < len(HOSTS) * len(VALUES)


def _job(entries):
    import datetime as dt
    return {"schema": runner.SCHEMA, "id": "full-1", "type": "full", "created_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "scope": {"domains": ["example.test"], "asset_importance": entries}}


# ---------------------------------------------------------------- the setting on the asset page
def test_set_from_the_asset_page_and_audited(admin, published, settings):
    page = admin.get(f"/assets/{HOST}").text
    assert 'action="/assets/' + HOST + '/importance"' in page and 'name="csrf"' in page
    assert "Findings follow this setting at the next scan" in page and "candidate CVEs at once" in page
    r = admin.post(f"/assets/{HOST}/importance", data={"importance": "critical"})
    assert r.status_code == 303 and "err=" not in r.headers["location"], r.headers["location"]
    assert '<option value="critical" selected>' in admin.get(f"/assets/{HOST}").text
    r = admin.post(f"/assets/{HOST}/importance", data={"importance": "low"})
    assert "err=" not in r.headers["location"]
    r = admin.post(f"/assets/{HOST}/importance", data={"importance": "normal"})
    assert "err=" not in r.headers["location"]
    db = app_db(settings)
    try:
        rows = [tuple(x) for x in db.execute("SELECT target, detail FROM audit_log WHERE action='importance-change' ORDER BY id")]
        assert rows == [(HOST, "normal -> critical"), (HOST, "critical -> low"), (HOST, "low -> normal")]
        assert db.execute("SELECT COUNT(*) FROM asset_importance").fetchone()[0] == 0      # normal is not stored
    finally:
        db.close()
    # the same value again changes nothing and writes no entry
    admin.post(f"/assets/{HOST}/importance", data={"importance": "normal"})
    db = app_db(settings)
    try:
        assert db.execute("SELECT COUNT(*) FROM audit_log WHERE action='importance-change'").fetchone()[0] == 3
    finally:
        db.close()


def test_the_form_needs_the_anti_forgery_token(admin, published, settings):
    r = admin.post(f"/assets/{HOST}/importance", data={"importance": "high"}, csrf=False)
    assert r.status_code == 403
    r = admin.post(f"/assets/{HOST}/importance", data={"importance": "high"}, origin="https://evil.example.test")
    assert r.status_code == 403
    db = app_db(settings)
    try:
        assert db.execute("SELECT COUNT(*) FROM asset_importance").fetchone()[0] == 0
    finally:
        db.close()


def test_only_a_host_the_snapshot_holds_or_one_already_stored(admin, published, settings):
    r = admin.post("/assets/nothere.demo.test/importance", data={"importance": "high"})
    assert "err=" in r.headers["location"]
    r = admin.api_post("/api/v1/assets/importance", json={"host": "nothere.demo.test", "importance": "high"})
    assert r.status_code == 400 and "newest snapshot" in r.json()["error"]
    # stored while the snapshot held it, then the host left the snapshot: it can still be changed and cleared
    assert admin.api_post("/api/v1/assets/importance", json={"host": OTHER, "importance": "high"}).status_code == 200
    snap = sqlite3.connect(os.path.join(settings.published_dir, "snapshots", "full-2.sqlite"))
    snap.execute("DELETE FROM asset_observations WHERE hostname=?", (OTHER,))
    snap.commit()
    snap.close()
    fixtures.write_latest(settings.published_dir, "full-2")
    assert admin.api_post("/api/v1/assets/importance", json={"host": OTHER, "importance": "low"}).status_code == 200
    assert admin.api_post("/api/v1/assets/importance", json={"host": OTHER, "importance": "normal"}).status_code == 200
    assert admin.api_post("/api/v1/assets/importance", json={"host": OTHER, "importance": "high"}).status_code == 400


def test_the_cap(admin, published, settings):
    db = app_db(settings)
    try:
        db.executemany("INSERT INTO asset_importance(hostname, importance, updated_by, updated_at) VALUES(?,?,?,?)",
                       [(f"h{i:04d}.demo.test", "high", "admin", "2030-01-01T00:00:00Z") for i in range(IMP.MAX_HOSTS)])
        db.commit()
    finally:
        db.close()
    r = admin.api_post("/api/v1/assets/importance", json={"host": HOST, "importance": "high"})
    assert r.status_code == 400 and str(IMP.MAX_HOSTS) in r.json()["error"]
    # a stored one can still change, and normal is always accepted
    assert admin.api_post("/api/v1/assets/importance", json={"host": "h0001.demo.test", "importance": "low"}).status_code == 200
    assert admin.api_post("/api/v1/assets/importance", json={"host": HOST, "importance": "normal"}).status_code == 200


def test_the_database_refuses_a_value_outside_the_four(settings, admin):
    db = app_db(settings)
    try:
        for bad in ("normal", "urgent", "High", None):
            with pytest.raises(sqlite3.IntegrityError):
                db.execute("INSERT INTO asset_importance(hostname, importance, updated_by, updated_at) VALUES(?,?,?,?)",
                           ("a.demo.test", bad, "admin", "2030-01-01T00:00:00Z"))
    finally:
        db.close()


# ---------------------------------------------------------------- the Assets list and the API
def test_the_assets_list_shows_it_with_a_filter(admin, published, settings):
    admin.post(f"/assets/{HOST}/importance", data={"importance": "critical"})
    page = admin.get("/assets").text
    assert "<th>Importance</th>" in page and ">critical<" in page
    page = admin.get("/assets?importance=critical").text
    assert HOST in page and OTHER not in page
    page = admin.get("/assets?importance=normal").text
    assert OTHER in page and f"/assets/{HOST}" not in page
    page = admin.get("/assets?importance=%3Cb%3Ezz%3C/b%3E").text            # an unknown value is ignored, never echoed
    assert OTHER in page and HOST in page and "zz" not in page
    rows = admin.get("/api/v1/assets").json()["rows"]
    assert {r["hostname"]: r["importance"] for r in rows} == {HOST: "critical", OTHER: "normal"}
    d = admin.get(f"/api/v1/assets/{HOST}").json()
    assert d["importance"]["setting"] == "critical"


def test_the_snapshot_importance_is_shown_beside_the_setting(admin, published, settings):
    snap = sqlite3.connect(os.path.join(settings.published_dir, "snapshots", "full-2.sqlite"))
    snap.execute("UPDATE finding_observations SET importance='high' WHERE run_id='full-2'")
    snap.commit()
    snap.close()
    fixtures.write_latest(settings.published_dir, "full-2")
    d = admin.get(f"/api/v1/assets/{HOST}").json()
    assert d["importance"] == {"setting": "normal", "scored_with": "high"}
    assert "scored with importance high" in admin.get(f"/assets/{HOST}").text
    # a hostile value in the snapshot is never shown
    snap = sqlite3.connect(os.path.join(settings.published_dir, "snapshots", "full-2.sqlite"))
    snap.execute("UPDATE finding_observations SET importance=?", (fixtures.HOSTILE,))
    snap.commit()
    snap.close()
    fixtures.write_latest(settings.published_dir, "full-2")
    assert admin.get(f"/api/v1/assets/{HOST}").json()["importance"]["scored_with"] is None
    page = admin.get(f"/assets/{HOST}").text
    assert "scored with importance" not in page and fixtures.HOSTILE not in page


# ---------------------------------------------------------------- the row the pages read
def test_the_brain_reads_the_same_row_as_the_scanner():
    import ingest as scanner_ingest
    from app import queries
    assert queries.CURRENT_JOIN == scanner_ingest.CURRENT_JOIN


def _scanned(tmp_path, kind):
    """A scan database from the scanner's own ingest: a full run, then a run of `kind` that does not observe
    a.example.test after its importance was set to critical. Returns (root, run id of the second run)."""
    import contextlib, io
    import importlib.util
    import report as scanner_report
    spec = importlib.util.spec_from_file_location("scanner_test_importance",
                                                  os.path.join(fixtures.REPO, "scanner", "pipeline", "test_importance.py"))
    TIS = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(TIS)
    t = TIS.TestCurrentRow("test_after_a_recheck_that_did_not_retest_the_host")
    t.setUp()
    t.base()
    t.settings({"a.example.test": "critical"})
    if kind == "recheck":
        t.make_recheck("2030-01-02", "2030-01-01", ["b.example.test"], [("b.example.test", "exposed-panel", ("exposure", "panel"))])
    elif kind == "check":
        t.make_check("2030-01-02", [], hosts=("b.example.test",), templates=("other-template",))
    else:
        t.make_run("2030-01-02", [], coverage={"nuclei": t.HOSTS})
        mp = os.path.join(t.root, "runs", "2030-01-02", "manifest.json")
        m = json.load(open(mp))
        m["phases"] = [{"phase": n, "rc": 1 if n == 8 else 0, "start": "s", "end": "e"} for n in range(1, 9)]
        json.dump(m, open(mp, "w"))
    t.ingest("2030-01-02")
    argv = sys.argv
    sys.argv = ["report.py", "--root", t.root, "--run-id", "2030-01-02"]
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            scanner_report.main()
    finally:
        sys.argv = argv
    return t


@pytest.mark.parametrize("kind", ["recheck", "check", "full-failed-phase"])
def test_the_pages_counts_and_api_agree_with_the_report(admin, settings, kind, tmp_path):
    import csv
    t = _scanned(tmp_path, kind)
    try:
        snaps = os.path.join(settings.published_dir, "snapshots")
        os.makedirs(snaps, exist_ok=True)
        import shutil
        shutil.copyfile(os.path.join(t.root, "data", "scan.sqlite"), os.path.join(snaps, "2030-01-02.sqlite"))
        fixtures.write_latest(settings.published_dir, "2030-01-02")
        db = sqlite3.connect(os.path.join(t.root, "data", "scan.sqlite"))
        report_rows = {k: (sc, b) for k, sc, b in db.execute(
            "SELECT finding_key, score, band FROM finding_observations WHERE run_id='2030-01-02'")}
        open_keys = {r[0] for r in db.execute("SELECT finding_key FROM findings WHERE status='open'")}
        a_keys = {r[0] for r in db.execute("SELECT finding_key FROM findings WHERE status='open' AND hostname='a.example.test'")}
        db.close()
        with open(os.path.join(t.root, "reports", "2030-01-02-fixlist.csv"), newline="") as f:
            fix = {r["finding_key"]: r for r in csv.DictReader(f)}
        assert a_keys and a_keys <= set(report_rows)
        api = {r["finding_key"]: r for r in admin.get("/api/v1/findings?state=open").json()["rows"]}
        assert set(api) == open_keys
        for k in a_keys:
            assert (api[k]["score"], api[k]["band"]) == report_rows[k], (kind, k)
            if k in fix:
                assert (int(fix[k]["score"]), fix[k]["importance"]) == (api[k]["score"], "critical")
            one = admin.get(f"/api/v1/findings/{k}").json()
            assert (one["finding"]["score"], one["finding"]["band"]) == report_rows[k], (kind, k)
            assert "importance to critical, which raises impact by 2" in admin.get(f"/findings/{k}").text
        # the band counts are the open findings' rows as the pages read them
        counts = admin.get("/api/v1/overview").json()
        want = {}
        for k, r in api.items():
            want[r["band"]] = want.get(r["band"], 0) + 1
        got = counts["counts"]
        for b, n in want.items():
            assert got.get(b) == n, (kind, got, want)
        assert "scored with importance critical" in admin.get("/assets/a.example.test").text
    finally:
        t.tearDown()


def test_a_snapshot_without_the_table_reads_as_before(admin, published, settings):
    before = admin.get("/api/v1/findings?state=open").json()["rows"]
    snap = sqlite3.connect(os.path.join(settings.published_dir, "snapshots", "full-2.sqlite"))
    snap.execute("DROP TABLE finding_scored")
    snap.commit()
    snap.close()
    fixtures.write_latest(settings.published_dir, "full-2")
    assert admin.get("/api/v1/findings?state=open").json()["rows"] == before
    assert admin.get(f"/findings/{fixtures.K['env']}").status_code == 200


# ---------------------------------------------------------------- the job field
def test_every_job_carries_the_settings_and_the_scanner_accepts_them(admin, settings, published):
    add_domain(admin)
    finish_all(settings)
    admin.post(f"/assets/{HOST}/importance", data={"importance": "high"})
    admin.post(f"/assets/{OTHER}/importance", data={"importance": "low"})
    r = admin.post("/scope/check-now")
    assert "err=" not in r.headers["location"]
    f = [x for x in job_files(settings) if x.startswith("sync-")][-1]
    out = scanner_accepts(settings, f)
    assert out["scope"]["asset_importance"] == [{"host": OTHER, "importance": "low"}, {"host": HOST, "importance": "high"}]


def test_the_cap_fits_well_under_the_job_size_limit(settings, admin):
    db = app_db(settings)
    try:
        longest = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 61])
        db.executemany("INSERT INTO asset_importance(hostname, importance, updated_by, updated_at) VALUES(?,?,?,?)",
                       [(f"{i:04d}" + longest[4:], "critical", "admin", "2030-01-01T00:00:00Z") for i in range(IMP.MAX_HOSTS)])
        db.commit()
        sc = jobs.build_scope(db)
    finally:
        db.close()
    assert len(sc["asset_importance"]) == IMP.MAX_HOSTS
    assert len(json.dumps(sc["asset_importance"], indent=1, sort_keys=True).encode()) < jobs.JOB_MAX_BYTES // 3


# ---------------------------------------------------------------- candidates count the host's importance at once
def test_the_label_rule_equals_the_scanners_scoring_for_every_importance():
    n = 0
    for cvss, sev, epss, kev, imp in itertools.product(CVSS, SEVERITY, EPSS, (False, True), IMP.VALUES):
        lab = C.label(cvss, sev, epss, kev, imp)
        cve = "CVE-2024-0001"
        f = {"source": "nvd", "severity": sev.lower() if sev else None, "cvss": cvss, "cve_ids": [cve], "tags": []}
        sc = scanner_scoring.score(f, {cve: epss} if epss is not None else {}, {cve} if kev else set(), importance=imp)
        want = [r for r in sc["reasons"] if r["part"] != "confidence" and not r["code"].startswith("asset_")]
        mine = [r for r in lab["reasons"] if r["part"] != "confidence"]
        assert (lab["likelihood"], lab["impact"]) == (sc["likelihood"], sc["impact"]), (cvss, sev, epss, kev, imp)
        key = lambda r: (scanner_scoring.PARTS.index(r["part"]), not r["sets"], r["code"])  # noqa: E731
        assert sorted(mine, key=key) == sorted(want, key=key)
        assert lab["confidence"] == "possible"
        if imp == "normal":
            assert lab == C.label(cvss, sev, epss, kev)
        n += 1
    assert n == len(CVSS) * len(SEVERITY) * len(EPSS) * 2 * 4


def test_a_candidate_with_importance_is_never_above_possible():
    for cvss, imp in itertools.product(CVSS + ("x", float("nan")), IMP.VALUES):
        lab = C.label(cvss, "HIGH", 0.5, True, imp)
        assert lab["confidence"] == "possible" and 1 <= lab["impact"] <= 5
        assert [r for r in lab["reasons"] if r["part"] == "confidence"] == [{"code": "version_match", "part": "confidence", "sets": True}]


@pytest.fixture
def s(tmp_path):
    return make_settings(tmp_path, nvd_lookups=True)


def test_candidates_follow_the_setting_at_once(s):
    from app.web import create_app
    from conftest import Browser, bootstrap_token, ORIGIN, PASSWORD
    snapshot_with(s, [("a.demo.test", "PHP", "8.1.10"), ("b.demo.test", "PHP", "8.1.10")])
    seed(s)
    C.forget()
    app = create_app(s)
    b = Browser(app)
    tok = bootstrap_token(s)
    pre = b.pre_token("/bootstrap")
    b.c.post("/bootstrap", data={"token": tok, "username": "admin", "password": PASSWORD, "password2": PASSWORD,
                                 "owner_rule": "yes", "csrf": pre}, headers={"Origin": ORIGIN})
    b.refresh_csrf()
    before_a = b.get("/api/v1/assets/a.demo.test").json()["candidates"]["rows"]
    before_estate = b.get("/api/v1/candidates").json()["rows"]
    assert before_a
    assert b.api_post("/api/v1/assets/importance", json={"host": "a.demo.test", "importance": "critical"}).status_code == 200
    after_a = b.get("/api/v1/assets/a.demo.test").json()["candidates"]["rows"]
    after_b = b.get("/api/v1/assets/b.demo.test").json()["candidates"]["rows"]
    by_before = {r["id"]: r for r in before_a}
    for r in after_a:
        old = by_before[r["id"]]
        assert r["impact"] == EXPECTED["critical"][old["impact"]] and r["likelihood"] == old["likelihood"]
        assert r["confidence"] == "possible"
        assert any(x["code"] == "importance_critical" for x in r["reasons"])
    assert [(r["id"], r["impact"]) for r in after_b] == [(r["id"], r["impact"]) for r in before_a]
    # the estate row takes the highest importance among its hosts
    est = {r["id"]: r for r in b.get("/api/v1/candidates").json()["rows"]}
    for r in before_estate:
        assert est[r["id"]]["impact"] == EXPECTED["critical"][r["impact"]]
        assert est[r["id"]]["importance"] == "critical"
    assert b.api_post("/api/v1/assets/importance", json={"host": "a.demo.test", "importance": "normal"}).status_code == 200
    assert b.get("/api/v1/assets/a.demo.test").json()["candidates"]["rows"] == before_a
    C.forget()


# ---------------------------------------------------------------- the analyst's tools are unchanged
def _analyst_outputs(tmp_path, with_importance, metadata_only):
    from analyst_helpers import lab_settings
    from app import queries, snapshot
    from app.analyst import tools as toolsm
    from app.web import create_app
    from test_analyst_ignores_reasons import CALLS
    st_ = lab_settings(tmp_path)
    run = fixtures.build_published(st_.published_dir, hostile=True)
    path = os.path.join(st_.published_dir, "snapshots", f"{run}.sqlite")
    db = sqlite3.connect(path)
    if with_importance:
        db.execute("INSERT INTO asset_importance VALUES(?, ?, 'critical')", (run, HOST))
        db.execute("UPDATE finding_observations SET importance='critical', base_impact=impact")
    else:
        db.execute("DROP TABLE asset_importance")
        for col in ("importance", "base_impact"):
            db.execute(f"ALTER TABLE finding_observations DROP COLUMN {col}")
    db.commit()
    db.close()
    fixtures.write_latest(st_.published_dir, run)
    create_app(st_, start_background=False)
    st = snapshot.current(st_.published_dir, st_.snapshot_cache)
    assert st.ok
    ctx = toolsm.Ctx(st, toolsm.app_db_readonly(st_.db_path), st_.published_dir, metadata_only)
    out = [json.dumps(toolsm.call(ctx, name, args), ensure_ascii=False, default=str) for name, args in CALLS]
    c = snapshot.connect(st)
    try:
        out.append(json.dumps(queries.brief_facts(c), ensure_ascii=False, default=str))
    finally:
        c.close()
    return out


@pytest.mark.parametrize("metadata_only", [False, True])
def test_the_analysts_tools_give_the_same_bytes_with_and_without_importance(tmp_path, metadata_only):
    without = _analyst_outputs(tmp_path / "without", False, metadata_only)
    with_ = _analyst_outputs(tmp_path / "with", True, metadata_only)
    assert without == with_
    for a in with_:
        assert "importance" not in a
