"""Cancelling the job in flight: the Cancel run button and POST /api/v1/jobs/{id}/cancel write <id>.cancel in the jobs
folder with an audit entry; pages show "cancelling" until the scanner publishes "cancelled", a final state that
releases the one-job-in-flight rule; refusals are fixed sentences; the marker goes with the job file."""
import dataclasses
import datetime as dt
import json
import os

from app import db as dbm, jobs, live, published, scheduler, services
from test_jobs import add_domain, finish, finish_all, job_files, runner


def running(settings, jid, jtype="inventory"):
    d = os.path.join(settings.published_dir, "status")
    os.makedirs(d, exist_ok=True)
    prog = runner.new_progress(jtype, False)
    runner.progress_enter(prog, "scope", runner.now())
    with open(os.path.join(d, f"{jid}.json"), "w") as fh:
        json.dump({"schema": "momus-status-v1", "job_id": jid, "state": "running", "type": jtype, "lab": False,
                   "run_id": jid, "queued_at": dbm.iso(), "started_at": dbm.iso(), "phase": "scope", "progress": prog}, fh)


def queued_inventory(admin, settings):
    add_domain(admin)
    finish_all(settings)                       # the scope-sync job of the new domain ended
    r = admin.post("/jobs", data={"type": "inventory"})
    assert "err=" not in r.headers["location"], r.headers["location"]
    jid = next(f[:-5] for f in job_files(settings) if f.startswith("inv-"))
    return jid


def marker(settings, jid):
    return os.path.join(settings.jobs_dir, jid + jobs.CANCEL_SUFFIX)


def audit_rows(settings, action="job-cancel"):
    conn = dbm.connect(settings.db_path)
    try:
        return [tuple(r) for r in conn.execute("SELECT actor, target FROM audit_log WHERE action=?", (action,))]
    finally:
        conn.close()


def flash_code(location):
    return dict(p.split("=", 1) for p in location.split("?", 1)[1].split("&"))


def test_cancel_run_button_asks_the_scanner_to_stop_the_running_job(admin, settings):
    jid = queued_inventory(admin, settings)
    running(settings, jid)
    runs = admin.get("/runs").text
    assert "Cancel the job in flight" in runs and f'name="job_id" value="{jid}"' in runs and "Cancel run" in runs
    page = admin.get(f"/runs/{jid}").text
    assert "Cancel this run" in page and 'action="/runs/cancel"' in page and 'name="csrf"' in page

    r = admin.post("/runs/cancel", data={"job_id": jid, "origin": "job"})            # no confirmation
    assert flash_code(r.headers["location"])["err"] == "cancel-confirm" and not os.path.lexists(marker(settings, jid))
    r = admin.post("/runs/cancel", data={"job_id": jid, "confirm": "yes", "origin": "job"})
    assert r.status_code == 303 and r.headers["location"].startswith(f"/runs/{jid}?")
    assert flash_code(r.headers["location"])["msg"] == "job-cancel-asked"
    assert os.path.lexists(marker(settings, jid))
    assert json.load(open(marker(settings, jid)))["cancelled_by"] == "admin"
    assert audit_rows(settings) == [("admin", jid)]
    assert not [f for f in os.listdir(settings.jobs_dir) if ".tmp-" in f]

    # cancelling: shown everywhere a state is shown, the job still in flight, no second button
    page = admin.get(f"/runs/{jid}").text
    assert "s-cancelling" in page and "Cancelling: the scanner stops this job at its next check." in page
    assert "Cancel this run" not in page
    assert "Cancel asked for job" in admin.get(r.headers["location"]).text          # the flash line after the redirect
    runs = admin.get("/runs").text
    assert "s-cancelling" in runs and f"Cancelling <code>{jid}</code>" in runs and "Cancel the job in flight" not in runs
    api = admin.get("/api/v1/runs").json()
    assert next(j for j in api["jobs"] if j["job_id"] == jid)["state"] == "cancelling"
    assert api["queue"]["busy"] == jid and api["cancelling"] == jid and api["cancellable"] is None
    assert jobs.in_flight(settings) == jid
    strip = admin.get(f"/activity/live?job={jid}").text
    assert "Inventory cancelling; the scanner stops it at its next check." in strip
    r = admin.post("/runs/cancel", data={"job_id": jid, "confirm": "yes"})             # asked once only
    assert flash_code(r.headers["location"])["err"] == "cancel-again"
    assert audit_rows(settings) == [("admin", jid)]

    # the scanner's final status: cancelled ends the job; the marker and the job file go; new jobs can be queued
    finish(settings, jid, "cancelled", "inventory")
    assert jobs.in_flight(settings) is None
    runs = admin.get("/runs").text
    assert "s-cancelled" in runs
    assert not os.path.lexists(marker(settings, jid)) and not os.path.lexists(os.path.join(settings.jobs_dir, jid + ".json"))
    page = admin.get(f"/runs/{jid}").text
    assert "s-cancelled" in page and "Cancel this run" not in page and jobs.CANCEL_TOO_LATE not in page
    r = admin.post("/runs/cancel", data={"job_id": jid, "confirm": "yes"})
    assert flash_code(r.headers["location"])["err"] == "cancel-ended"
    r = admin.post("/jobs", data={"type": "inventory"})
    assert "err=" not in r.headers["location"], r.headers["location"]


def test_a_job_not_picked_up_yet_can_be_cancelled_and_the_scanner_never_runs_it(admin, settings, tmp_path):
    jid = queued_inventory(admin, settings)
    assert services.job_record(_ctx(admin, settings), jid)["state"] == "written"
    r = admin.api_post(f"/api/v1/jobs/{jid}/cancel", json={"confirm": True})
    assert r.status_code == 200 and r.json() == {"ok": True, "job_id": jid, "state": "cancelling"}
    assert admin.get("/api/v1/runs").json()["jobs"][0]["state"] == "cancelling"
    # the scanner's runner, reading the brain's own job folder and writing the published folder the brain reads
    r_ = runner.Runner(str(tmp_path / "scanner-root"), settings.jobs_dir, settings.published_dir, log=lambda *_: None,
                       trace=lambda *_: None)
    ran = []
    r_.run_step = lambda *a, **k: ran.append(a) or 0
    assert r_.step() is True
    st = published.job_status(settings.published_dir, jid)
    assert st["state"] == "cancelled" and st["reason"] == runner.CANCELLED and ran == []
    assert jobs.in_flight(settings) is None
    jobs.remove_finished_job_files(dbm.connect(settings.db_path), settings)
    assert not os.path.lexists(marker(settings, jid))


def test_api_cancel_refusals_are_fixed_sentences(admin, settings):
    jid = queued_inventory(admin, settings)
    running(settings, jid)
    r = admin.api_post(f"/api/v1/jobs/{jid}/cancel", json={})                       # no confirmation
    assert r.status_code == 409 and r.json()["error"] == jobs.CANCEL_CONFIRM
    r = admin.api_post("/api/v1/jobs/full-99/cancel", json={"confirm": True})         # never written by this brain
    assert r.status_code == 404 and r.json()["error"] == jobs.CANCEL_UNKNOWN
    r = admin.api_post("/api/v1/jobs/Not_An_Id/cancel", json={"confirm": True})
    assert r.status_code == 404 and r.json()["error"] == jobs.CANCEL_UNKNOWN
    assert admin.api_post(f"/api/v1/jobs/{jid}/cancel", json={"confirm": True}).status_code == 200
    r = admin.api_post(f"/api/v1/jobs/{jid}/cancel", json={"confirm": True})
    assert r.status_code == 409 and r.json()["error"] == jobs.CANCEL_AGAIN
    finish(settings, jid, "done", "inventory")
    r = admin.api_post(f"/api/v1/jobs/{jid}/cancel", json={"confirm": True})
    assert r.status_code == 409 and r.json()["error"] == jobs.CANCEL_ENDED
    assert audit_rows(settings) == [("admin", jid)]
    admin.get("/runs")                                     # any page that shows the queue removes finished job files
    assert not [f for f in os.listdir(settings.jobs_dir) if f.endswith(jobs.CANCEL_SUFFIX) or ".tmp-" in f]


def test_an_abandoned_job_cannot_be_cancelled(admin, settings):
    add_domain(admin)
    jid = job_files(settings)[0][:-5]
    conn = dbm.connect(settings.db_path)
    conn.execute("UPDATE jobs SET created_at='2020-01-01T00:00:00Z' WHERE id=?", (jid,))
    conn.close()
    assert admin.post("/runs/abandon", data={"job_id": jid, "confirm": "yes"}).status_code == 303
    r = admin.api_post(f"/api/v1/jobs/{jid}/cancel", json={"confirm": True})
    assert r.status_code == 409 and r.json()["error"] == jobs.CANCEL_ABANDONED
    assert not os.path.lexists(marker(settings, jid))


def test_a_cancel_that_came_too_late_is_shown_as_such(admin, settings):
    jid = queued_inventory(admin, settings)
    running(settings, jid)
    assert admin.api_post(f"/api/v1/jobs/{jid}/cancel", json={"confirm": True}).status_code == 200
    finish(settings, jid, "done", "inventory")              # the scanner had begun storing the results: it finished
    page = admin.get(f"/runs/{jid}").text
    assert "s-done" in page and jobs.CANCEL_TOO_LATE in page
    row = next(j for j in admin.get("/api/v1/runs").json()["jobs"] if j["job_id"] == jid)
    assert row["state"] == "done" and row["cancel_note"] == jobs.CANCEL_TOO_LATE


def test_abandoning_removes_a_cancel_marker_too(admin, settings):
    add_domain(admin)
    jid = job_files(settings)[0][:-5]
    assert admin.api_post(f"/api/v1/jobs/{jid}/cancel", json={"confirm": True}).status_code == 200
    conn = dbm.connect(settings.db_path)
    conn.execute("UPDATE jobs SET created_at='2020-01-01T00:00:00Z' WHERE id=?", (jid,))
    conn.close()
    assert admin.post("/runs/abandon", data={"job_id": jid, "confirm": "yes"}).status_code == 303
    assert not os.path.lexists(marker(settings, jid))


def test_a_marker_left_without_its_job_file_is_removed_once_the_job_is_final(admin, settings):
    with open(marker(settings, "full-3"), "w"):
        pass
    with open(marker(settings, "full-4"), "w"):
        pass
    finish(settings, "full-3", "cancelled", "full")          # full-4 has no final status: its marker stays
    jobs.remove_finished_job_files(dbm.connect(settings.db_path), settings)
    assert sorted(os.listdir(settings.jobs_dir)) == ["full-4.cancel"]


def test_cancelled_is_a_final_state_everywhere():
    assert "cancelled" in published.FINAL and "cancelled" in published.STATES
    assert "cancelled" in live.ENDED_STATES and "cancelling" in live.LIVE_STATES
    assert "cancelled" in runner.FINAL and runner.CANCEL_SUFFIX == jobs.CANCEL_SUFFIX
    assert set(runner.SKIP_REASONS) == set(published.SKIP_REASONS) and "cancelled" in live.SKIP_TEXT
    from app import flash
    assert "cancelled" in flash.STATES
    assert live._strip_status("Full run", "cancelled", None) == "Full run was cancelled."
    j = {"job_id": "full-1", "state": "cancelled", "type": "full", "started_at": "2030-01-01T00:00:00Z",
         "ended_at": "2030-01-01T00:01:00Z",
         "progress": {"phases": [{"key": "scope", "state": "done"},
                                 {"key": "recon:3-probe", "state": "skipped", "skip": "cancelled"}], "counts": {}}}
    v = live.view(j, ())
    assert v["final"] and v["status"] == "This job is cancelled; the lanes below are a record of what ran."
    assert v["lanes"][1]["skip_text"] == "the job was cancelled during this phase"
    a = live.activity(j)
    assert a["ended"] and a["note"] == live.NOTE_ENDED_NOTHING and not a["reload"]


def test_a_cancelled_scheduled_run_is_not_retried(settings):
    dbm.migrate(settings.db_path)
    s = dataclasses.replace(settings, scheduler_enabled=True)
    conn = dbm.connect(settings.db_path)
    try:
        from app import scope as scopem
        scopem.add_domain(conn, "admin", "example.test", True, None)
        now = dt.datetime.now(dt.timezone.utc).replace(second=30, microsecond=0)
        conn.execute("UPDATE schedules SET enabled=1, hour=?, minute=?, day_of_month=? WHERE kind='monthly-full'",
                     (now.hour, now.minute, now.day if now.day <= 28 else 28))
        if now.day > 28:
            now = now.replace(day=28)
        for f in job_files(s):                                  # the scope-sync of the new domain, if any, ended
            finish(s, f[:-5], "done", "scope-sync")
        jobs.remove_finished_job_files(conn, s)
    finally:
        conn.close()
    jobs.tick(s, now)
    queued = [f for f in job_files(s) if f.startswith("full-")]
    assert len(queued) == 1, job_files(s)
    jid = queued[0][:-5]
    with open(marker(s, jid), "w"):
        pass
    finish(s, jid, "cancelled", "full")
    jobs.tick(s, now + dt.timedelta(minutes=2))                 # the same slot: not run again
    assert [f for f in job_files(s) if f.startswith("full-")] == []
    conn = dbm.connect(s.db_path)
    row = dict(conn.execute("SELECT * FROM schedules WHERE kind='monthly-full'").fetchone())
    conn.close()
    assert row["last_outcome"] == f"queued {jid}"
    nxt = scheduler.next_run(row, now + dt.timedelta(minutes=2))
    jobs.tick(s, nxt + dt.timedelta(seconds=30))                 # the next slot runs at its normal time
    assert len([f for f in job_files(s) if f.startswith("full-")]) == 1


def _ctx(admin, settings):
    import sqlite3

    class C:
        pass
    c = C()
    c.settings, c.scanner = settings, {}
    c.db = sqlite3.connect(settings.db_path)
    c.db.row_factory = sqlite3.Row
    c.snap = None
    return c
