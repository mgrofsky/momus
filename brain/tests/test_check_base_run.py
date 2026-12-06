"""A cve-check job reads its hosts and URLs from the scanner's newest snapshot run (scanner/pipeline/cve_check.py
newest_snapshot: a full, recheck or cve-check run that still holds a complete snapshot). An inventory run is never
one. The brain offers "Check this", and accepts a check, only for hosts that run holds: otherwise the fixed words
"after the next full run" with a link to the Runs page, and E_AFTER_FULL_RUN from the server."""
import json
import os
import sqlite3
import sys

import pytest

import fixtures
from app import checks as K
from test_checks import SAFE, cell, check_form
from test_candidates import HOSTS
from test_one_approval import chk_jobs, nvd_admin, nvd_settings, waiting_candidates  # noqa: F401  (fixtures)

sys.path.insert(0, os.path.join(fixtures.REPO, "scanner", "pipeline"))
import cve_check as scanner_cve_check  # noqa: E402
import ingest as scanner_ingest  # noqa: E402

AFTER = '<a class="note after-full-run" href="/runs">after the next full run</a>'


def scan_db(path, runs):
    """A scanner database with these runs, oldest first: [(run id, kind, snapshot, hosts)]."""
    db = sqlite3.connect(path)
    db.executescript(scanner_ingest.SCHEMA)
    scanner_ingest.migrate(db.cursor())
    for rid, kind, snap, hosts in runs:
        db.execute("INSERT INTO runs(run_id, inventory_only, kind, snapshot) VALUES(?,?,?,?)",
                   (rid, int(kind == "inventory"), kind, snap))
        for h in hosts:
            db.execute("INSERT INTO asset_observations(run_id, hostname, apex, class) VALUES(?,?,?,?)", (rid, h, "demo.test", "owned"))
    db.commit()
    return db


CASES = {
    "no runs": [],
    "inventory only": [("inv-1", "inventory", 0, ["a.demo.test"]), ("inv-2", "inventory", 0, ["a.demo.test"])],
    "full then inventory": [("full-1", "full", 1, ["a.demo.test"]), ("inv-1", "inventory", 0, ["a.demo.test", "b.demo.test"])],
    "pruned recheck": [("full-1", "full", 1, ["a.demo.test"]), ("re-1", "recheck", 0, ["a.demo.test"]),
                       ("re-2", "recheck", 1, ["a.demo.test"]), ("inv-1", "inventory", 0, ["b.demo.test"])],
    "cve-check newest": [("full-1", "full", 1, ["a.demo.test"]), ("chk-1", "cve-check", 1, ["a.demo.test"])],
    "inventory marked snapshot": [("full-1", "full", 1, ["a.demo.test"]), ("inv-1", "inventory", 1, ["b.demo.test"])],
}


def test_the_base_run_is_the_scanners():
    assert K.SNAPSHOT_KINDS == scanner_cve_check.SNAPSHOT_KINDS
    assert scanner_ingest.SNAPSHOT_KINDS == "(" + ",".join(f"'{k}'" for k in K.SNAPSHOT_KINDS) + ")"


@pytest.mark.parametrize("case", sorted(CASES))
def test_both_sides_pick_the_same_base_run_and_hosts(tmp_path, case):
    db = scan_db(str(tmp_path / "scan.sqlite"), CASES[case])
    want = {"no runs": None, "inventory only": None, "full then inventory": "full-1", "pruned recheck": "re-2",
            "cve-check newest": "chk-1", "inventory marked snapshot": "full-1"}[case]
    assert scanner_cve_check.newest_snapshot(db) == K.base_run(db) == want
    names = ["a.demo.test", "b.demo.test"]
    classes, _ = scanner_cve_check.snapshot_hosts(db, scanner_cve_check.newest_snapshot(db), names)
    ctx = type("Ctx", (), {"snap": db})()
    assert set(classes) == K.snapshot_hosts(ctx, names)


def test_a_snapshot_without_run_kinds_has_no_base_run(tmp_path):
    db = sqlite3.connect(str(tmp_path / "old.sqlite"))
    db.execute("CREATE TABLE runs(run_id TEXT, seq INTEGER)")
    db.execute("INSERT INTO runs VALUES('full-1', 1)")
    assert scanner_cve_check.newest_snapshot(db) is None and K.base_run(db) is None
    assert K.base_run(None) is None


def kinds(pub, run, set_kinds, extra_hosts=()):
    """Change the run kinds of the published snapshot ({run id: (kind, snapshot)}), and add asset rows to its newest run."""
    con = sqlite3.connect(os.path.join(pub, "snapshots", f"{run}.sqlite"))
    for rid, (kind, snap) in set_kinds.items():
        con.execute("UPDATE runs SET kind=?, snapshot=?, inventory_only=? WHERE run_id=?", (kind, snap, int(kind == "inventory"), rid))
    for h in extra_hosts:
        con.execute("INSERT INTO asset_observations(run_id, hostname, apex, class) VALUES(?,?,?,?)", (run, h, "demo.test", "owned"))
    con.commit()
    con.close()
    fixtures.write_latest(pub, run)


def only_inventory(s, admin):
    """The install seen: every run is an inventory run (kind inventory, snapshot 0), every host approved and owned."""
    waiting_candidates(s, admin, {h: "owned" for h in HOSTS})
    for h in HOSTS:
        admin.post("/scope/entries", data={"kind": "host", "value": h})
    run = json.load(open(os.path.join(s.published_dir, "snapshots", "latest.json")))["run_id"]
    con = sqlite3.connect(os.path.join(s.published_dir, "snapshots", f"{run}.sqlite"))
    rids = [r[0] for r in con.execute("SELECT run_id FROM runs")]
    con.close()
    kinds(s.published_dir, run, {r: ("inventory", 0) for r in rids})
    return run


def test_no_check_is_offered_or_queued_before_a_full_run(nvd_settings, nvd_admin):
    s, admin = nvd_settings, nvd_admin
    run = only_inventory(s, admin)
    db = sqlite3.connect(os.path.join(s.published_dir, "snapshots", f"{run}.sqlite"))
    assert scanner_cve_check.newest_snapshot(db) is None        # the scanner would refuse every host (host-class)
    db.close()
    c = cell(admin.get("/candidates").text, SAFE)
    assert AFTER in c and 'action="/checks"' not in c and "no approved host" not in c
    asset = admin.get(f"/assets/{HOSTS[0]}").text
    assert AFTER in asset[asset.index('id="candidates"'):] and 'action="/checks"' not in asset
    r = admin.post("/checks", data=check_form())
    assert "err=check-after-full-run" in r.headers["location"]
    assert f'<p class="flash err" role="alert">{K.E_AFTER_FULL_RUN}</p>' in admin.get(r.headers["location"]).text
    r = admin.api_post("/api/v1/jobs", json={"type": "cve-check", "cves": [SAFE], "hosts": [HOSTS[0]]})
    assert r.status_code == 409 and r.json()["error"] == K.E_AFTER_FULL_RUN
    assert chk_jobs(s) == []


def test_the_overview_line_says_after_the_next_full_run(nvd_settings, nvd_admin):
    s, admin = nvd_settings, nvd_admin
    only_inventory(s, admin)
    ov = admin.get("/").text
    assert 'class="notice-line"' in ov and AFTER in ov and 'action="/checks"' not in ov


def test_a_host_only_a_newer_inventory_found_waits_for_the_next_full_run(nvd_settings, nvd_admin):
    s, admin = nvd_settings, nvd_admin
    waiting_candidates(s, admin, {h: "owned" for h in HOSTS})
    for h in HOSTS:
        admin.post("/scope/entries", data={"kind": "host", "value": h})
    run = json.load(open(os.path.join(s.published_dir, "snapshots", "latest.json")))["run_id"]
    # the newest run becomes an inventory run; the full run before it held only HOSTS[0]
    con = sqlite3.connect(os.path.join(s.published_dir, "snapshots", f"{run}.sqlite"))
    con.execute("INSERT INTO runs(run_id, inventory_only, kind, snapshot) VALUES('full-0', 0, 'full', 1)")
    con.execute("UPDATE runs SET seq=(SELECT MIN(seq) FROM runs)-1 WHERE run_id='full-0'")
    con.execute("INSERT INTO asset_observations(run_id, hostname, apex, class) VALUES('full-0', ?, 'demo.test', 'owned')", (HOSTS[0],))
    others = [r[0] for r in con.execute("SELECT run_id FROM runs WHERE run_id NOT IN (?, 'full-0')", (run,))]
    for r in others:
        con.execute("UPDATE runs SET kind='inventory', snapshot=0, inventory_only=1 WHERE run_id=?", (r,))
    con.execute("UPDATE runs SET kind='inventory', snapshot=0, inventory_only=1 WHERE run_id=?", (run,))
    con.commit()
    assert scanner_cve_check.newest_snapshot(con) == K.base_run(con) == "full-0"
    con.close()
    fixtures.write_latest(s.published_dir, run)
    a1 = admin.get(f"/assets/{HOSTS[1]}").text
    assert AFTER in a1[a1.index('id="candidates"'):]
    r = admin.api_post("/api/v1/jobs", json={"type": "cve-check", "cves": [SAFE], "hosts": list(HOSTS)})
    assert r.status_code == 409 and r.json()["error"] == K.E_AFTER_FULL_RUN and chk_jobs(s) == []
    # the candidate's check names only the host the full run holds
    assert "err=" not in admin.post("/checks", data=check_form()).headers["location"]
    (name,) = chk_jobs(s)
    assert json.load(open(os.path.join(s.jobs_dir, name)))["options"]["hosts"] == [HOSTS[0]]
