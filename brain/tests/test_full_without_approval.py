"""A full run with no inventory approval in force: the scanner lists and fingerprints hosts only (scanner/recon.sh), and
the brain says so on the queue form, the Schedules page, the queue answer, the flash line, the job page and its live
view, the Runs list, and the Overview. Pages are read as served (no script runs in these tests)."""
import json
import os
import sqlite3

from helpers import said

import fixtures
from app import db as dbm, live
from test_jobs import add_domain, finish, finish_all, job_files

NOTE = ("A full run without an approved inventory lists and fingerprints hosts only. The port scan, TLS scan, and templates "
        "run after an inventory is approved on the <a href=\"/scope#approval\">Scope page</a>.")
FULL_ROW = "inventory only: no approval"


def approve(b, settings, run="inv-ok"):
    finish(settings, run, "done", "inventory")
    r = b.post("/scope/approve", data={"inventory_run": run})
    assert "err=" not in r.headers["location"], r.headers["location"]


def ready(b, settings):
    """A domain with its statement, and nothing in flight."""
    add_domain(b)
    finish_all(settings)


def queued_full(b, settings):
    r = b.post("/jobs", data={"type": "full"})
    assert r.status_code == 303 and "err=" not in r.headers["location"], r.headers["location"]
    jid = r.headers["location"].split("&job=")[1]
    return jid, r.headers["location"]


def lanes(skip_active=None):
    out = [{"key": "scope", "state": "done"}, {"key": "recon:0-preflight", "state": "done"}]
    for k in ("recon:1-enumerate", "recon:2-resolve", "recon:3-probe", "recon:4-classify", "recon:5-fingerprint"):
        out.append({"key": k, "state": "done", "started_at": "2030-01-01T00:00:05Z", "ended_at": "2030-01-01T00:01:05Z"})
    for k in ("recon:6-portscan", "recon:7-tls", "recon:8-nuclei"):
        out.append({"key": k, "state": "skipped", "skip": skip_active} if skip_active else
                   {"key": k, "state": "done", "started_at": "2030-01-01T00:02:00Z", "ended_at": "2030-01-01T00:03:00Z"})
    out.append({"key": "recon:9-manifest", "state": "done"})
    return out


def status(settings, jid, state="done", jtype="full", skip_active=None, reason=None, counts=None, run_id=True,
           queued_at="2030-03-01T00:00:00Z"):
    d = os.path.join(settings.published_dir, "status")
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, f"{jid}.json"), "w") as fh:
        json.dump({"schema": "momus-status-v1", "job_id": jid, "type": jtype, "state": state, "lab": False,
                   "run_id": jid if run_id and state != "rejected" else None, "queued_at": queued_at,
                   "ended_at": "2030-01-01T00:10:00Z" if state not in ("queued", "running") else None, "reason": reason,
                   "phase": None, "counts": counts or {}, "exit_codes": {}, "progress": {"phases": lanes(skip_active)}}, fh)


def notice_of(page):
    """The data-notice code of the approval notice on a job page, or None."""
    import re
    m = re.search(r'class="flash info approval-notice" data-notice="([a-z-]+)"', page)
    return m.group(1) if m else None


# ---------------------------------------------------------------- before queueing
def test_queue_form_note_shows_only_without_an_approval(admin, settings):
    ready(admin, settings)
    page = admin.get("/runs").text
    assert NOTE in page and page.count(NOTE) == 1
    approve(admin, settings)
    assert NOTE not in admin.get("/runs").text


def test_queue_form_note_needs_a_full_run_that_can_be_queued(admin, settings):
    page = admin.get("/runs").text            # no domain: the full row says why it cannot be queued instead
    assert NOTE not in page and "Add a domain" in page


def test_schedules_page_note_follows_the_approval(admin, settings):
    ready(admin, settings)
    page = admin.get("/schedules").text
    assert page.count(NOTE) == 1
    assert page.index(NOTE) > page.index("Monthly full run") > page.index("Daily version watch")   # on the full run's card, the last
    assert admin.get("/api/v1/schedules").json()["approval"] is False
    approve(admin, settings)
    assert NOTE not in admin.get("/schedules").text
    assert admin.get("/api/v1/schedules").json()["approval"] is True


def test_scope_page_says_approval_turns_on_the_active_phases(admin, settings):
    ready(admin, settings)
    page = admin.get("/scope").text
    assert 'id="approval"' in page
    assert ("No inventory approved. Until one is, full runs list and fingerprint hosts only: approving an inventory is the "
            "step that turns on the port scan, TLS scan, and templates.") in page
    assert "Queue an inventory run on the <a href=\"/runs\">Runs page</a>, then review and approve it here." in page
    finish(settings, "inv-ok", "done", "inventory")
    assert "Review a finished inventory run below and approve it." in admin.get("/scope").text
    approve(admin, settings)
    assert "No inventory approved" not in admin.get("/scope").text


# ---------------------------------------------------------------- the queue answer and the flash line
def test_api_queue_answer_carries_inventory_only(admin, settings):
    ready(admin, settings)
    r = admin.api_post("/api/v1/jobs", json={"type": "full"})
    assert r.status_code == 200 and r.json()["inventory_only"] is True and r.json()["type"] == "full"
    finish_all(settings)
    r = admin.api_post("/api/v1/jobs", json={"type": "inventory"})
    assert r.status_code == 200 and r.json()["inventory_only"] is True
    finish_all(settings)
    approve(admin, settings)
    r = admin.api_post("/api/v1/jobs", json={"type": "full"})
    assert r.status_code == 200 and r.json()["inventory_only"] is False     # queued all the same in both cases
    finish_all(settings)
    r = admin.api_post("/api/v1/jobs", json={"type": "recheck"})
    assert r.status_code == 200 and r.json()["inventory_only"] is False


def test_flash_after_queueing_says_it_and_the_audit_detail_stays(admin, settings):
    ready(admin, settings)
    jid, loc = queued_full(admin, settings)
    assert said(loc) == (f"Queued full job {jid}. No inventory approval is in force, so it lists and fingerprints hosts only; "
                         "the port scan, TLS scan, and templates run after an inventory is approved on the Scope page.")
    assert f"{jid}.json" in job_files(settings)            # a notice, not a refusal
    conn = dbm.connect(settings.db_path)
    try:
        detail = conn.execute("SELECT detail FROM audit_log WHERE action='job-queue' AND target=?", (jid,)).fetchone()[0]
    finally:
        conn.close()
    assert detail.endswith("approved inventory none")
    assert "No inventory approval is in force" in admin.get(loc).text
    finish_all(settings)
    approve(admin, settings)
    jid2, loc2 = queued_full(admin, settings)
    assert said(loc2) == f"Queued full job {jid2}."


def test_withdrawn_approval_flash(admin, settings):
    ready(admin, settings)
    approve(admin, settings)
    r = admin.post("/scope/approve/withdraw")
    assert said(r.headers["location"]) == "Approval withdrawn: full runs list and fingerprint hosts only until an inventory is approved."


# ---------------------------------------------------------------- the job page and its live view
def test_job_page_says_the_active_phases_were_skipped(admin, settings):
    ready(admin, settings)
    jid, _ = queued_full(admin, settings)
    # written, not yet picked up: the brain's job document already says it carries no approval
    page = admin.get(f"/runs/{jid}").text
    assert notice_of(page) == "no-approval-ahead"               # what it will do, before it has run
    status(settings, jid, "running", skip_active="no-approval")
    for path in (f"/runs/{jid}", f"/runs/{jid}/live"):
        page = admin.get(path).text
        assert notice_of(page) == "no-approval-ahead", path
        assert live.APPROVAL_NOTICES["no-approval-ahead"] + ' <a href="/scope#approval">Scope page</a>.' in page
        assert page.index("approval-notice") < page.index('class="lanes"')            # above the lanes
    status(settings, jid, "done", skip_active="no-approval")
    page = admin.get(f"/runs/{jid}").text
    assert notice_of(page) == "no-approval"                     # what it did
    assert live.APPROVAL_NOTICES["no-approval"] + ' <a href="/scope#approval">Scope page</a>.' in page
    assert "approval-line" not in page


def _row_label(b, jid):
    page = b.get("/runs").text
    i = page.index(f'id="job-open-{jid}"')
    return FULL_ROW in page[i:page.index("</tr>", i)]


def test_failed_interrupted_abandoned_and_rejected_full_jobs_claim_nothing(admin, settings):
    """A full job queued with no approval that did not finish: no "inventory only" label and no sentence on what ran;
    a failed or interrupted one gets one line under its reason that it carried no approval."""
    ready(admin, settings)
    jid, _ = queued_full(admin, settings)
    for state, lanes_skip, reason in (("failed", None, None), ("interrupted", None, "the scanner stopped during this job"),
                                      ("failed", "no-approval", None)):
        status(settings, jid, state, skip_active=lanes_skip, reason=reason)
        page = admin.get(f"/runs/{jid}").text
        assert notice_of(page) is None, state
        assert "listed and fingerprinted" not in page and "lists and fingerprints" not in page
        i = page.index("<dt>Reason</dt>")
        assert page.index('<span class="note approval-line">This job carried no inventory approval.</span>') > i
        assert not _row_label(admin, jid), state
    status(settings, jid, "rejected", reason="scope.domains: not valid")
    page = admin.get(f"/runs/{jid}").text
    assert notice_of(page) is None and "approval-line" not in page and not _row_label(admin, jid)
    # abandoned: the brain's own row, no status file
    os.unlink(os.path.join(settings.published_dir, "status", f"{jid}.json"))
    conn = dbm.connect(settings.db_path)
    try:
        conn.execute("UPDATE jobs SET abandoned_at='2030-01-01T00:00:00Z', abandoned_by='admin' WHERE id=?", (jid,))
    finally:
        conn.close()
    page = admin.get(f"/runs/{jid}").text
    assert "abandoned" in page and notice_of(page) is None and "approval-line" not in page
    assert FULL_ROW not in admin.get("/runs").text


def test_failed_job_that_carried_an_approval_gets_the_general_line(admin, settings):
    ready(admin, settings)
    approve(admin, settings)
    jid, _ = queued_full(admin, settings)
    status(settings, jid, "failed", skip_active="no-approval")
    page = admin.get(f"/runs/{jid}").text
    assert notice_of(page) is None
    assert '<span class="note approval-line">The scanner found no valid inventory approval for this job.</span>' in page


def test_running_and_queued_labels_in_the_runs_list(admin, settings):
    ready(admin, settings)
    jid, _ = queued_full(admin, settings)
    assert _row_label(admin, jid)                      # written: the brain's job document carries no approval
    status(settings, jid, "running")
    assert _row_label(admin, jid)
    status(settings, jid, "done", skip_active="no-approval")
    assert _row_label(admin, jid)


def test_job_page_with_an_approval_shows_no_notice(admin, settings):
    ready(admin, settings)
    approve(admin, settings)
    jid, _ = queued_full(admin, settings)
    assert notice_of(admin.get(f"/runs/{jid}").text) is None
    status(settings, jid, "done")
    assert notice_of(admin.get(f"/runs/{jid}").text) is None
    assert notice_of(admin.get(f"/runs/{jid}/live").text) is None


def test_job_page_general_sentence_when_the_job_carried_an_approval(admin, settings):
    ready(admin, settings)
    approve(admin, settings)
    jid, _ = queued_full(admin, settings)
    status(settings, jid, "done", skip_active="no-approval")      # the scanner still found none valid
    assert notice_of(admin.get(f"/runs/{jid}").text) == "not-valid"
    status(settings, "full-other1", "done", skip_active="no-approval")   # no job document in this brain
    assert notice_of(admin.get("/runs/full-other1").text) == "not-valid"


def test_job_page_names_each_refusal_of_the_approval(admin, settings):
    ready(admin, settings)
    for jid, reason, code in (
            ("full-rej1", "scope.approval.inventory_run: no finished inventory run with that id on this scanner", "missing-inventory"),
            ("full-rej2", "scope.approval.inventory_run: that inventory covers none of this scope's domains; approve an inventory "
                          "of this scope <script>alert(1)</script>", "uncovered"),
            ("full-rej3", "scope.approval.inventory_run: that inventory does not cover every lab target of this job; approve an "
                          "inventory of these lab targets", "lab-uncovered"),
            ("full-rej4", "scope.domains: <b>not valid</b>", None)):
        status(settings, jid, "rejected", reason=reason)
        page = admin.get(f"/runs/{jid}").text
        assert notice_of(page) == code, jid
        assert "<script>alert(1)" not in page and "<b>not valid" not in page
    status(settings, "recheck-rej1", "rejected", jtype="recheck",
           reason="scope.approval.inventory_run: no finished inventory run with that id on this scanner")
    assert notice_of(admin.get("/runs/recheck-rej1").text) == "missing-inventory"


def test_job_page_held_back_domains(admin, settings):
    ready(admin, settings)
    status(settings, "full-held1", "done", counts={"domains_scanned": 1, "domains_held_back": 2, "domains_pending": 0})
    page = admin.get("/runs/full-held1").text
    assert notice_of(page) == "held-back"
    assert "2 domain(s) in scope are not in the approved inventory" in page
    status(settings, "full-held2", "done", counts={"domains_scanned": 2, "domains_held_back": 0, "domains_pending": 0})
    assert notice_of(admin.get("/runs/full-held2").text) is None


def test_refusals_match_the_scanner(admin):
    src = open(os.path.join(fixtures.REPO, "scanner", "runner.py")).read()
    for prefix, code in live.APPROVAL_REFUSALS:
        assert prefix in src, prefix
        assert code in live.APPROVAL_NOTICES


# ---------------------------------------------------------------- the Runs list
def _snapshot_with(published, settings, rows, drop_kind=False):
    """The fixture snapshot plus runs rows (run_id, kind, inventory_only); drop_kind removes the kind column (a snapshot
    from before it)."""
    p = os.path.join(published, "snapshots", "full-2.sqlite")
    db = sqlite3.connect(p)
    for i, (rid, kind, inv) in enumerate(rows):
        db.execute("INSERT INTO runs(run_id, started, finished, inventory_only, kind, snapshot) VALUES(?,?,?,?,?,?)",
                   (rid, f"2030-01-0{5 + i}T01:00:00Z", f"2030-01-0{5 + i}T02:00:00Z", inv, kind, 0))
    if drop_kind:
        db.execute("ALTER TABLE runs DROP COLUMN kind")
    db.commit()
    db.close()
    fixtures.write_latest(published, "full-2")


def _job_row(page, jid):
    i = page.index(f'id="job-open-{jid}"')
    return page[i:page.index("</tr>", i)]


def _run_row(page, rid):
    i = page.index(f"<code>{rid}</code></td><td")
    return page[i:page.index("</tr>", i)]


def test_runs_list_shows_a_full_job_that_ran_as_an_inventory(admin, settings, published):
    ready(admin, settings)
    jid, _ = queued_full(admin, settings)
    status(settings, jid, "done", skip_active="no-approval")
    _snapshot_with(published, settings, [(jid, "inventory", 1)])
    page = admin.get("/runs").text
    assert FULL_ROW in _job_row(page, jid)
    assert "inventory<br><span class=\"note\">queued as full</span>" in _run_row(page, jid)
    for other in ("full-1", "full-2"):                            # full runs that ran their active phases
        assert FULL_ROW not in _job_row(page, other)
        assert "queued as" not in _run_row(page, other)
    assert FULL_ROW in admin.get("/runs/live").text
    api = admin.get("/api/v1/runs").json()
    assert [j["inventory_only"] for j in api["jobs"] if j["job_id"] == jid] == [True]


def test_runs_list_reads_the_snapshot_alone_for_an_older_run(admin, settings, published):
    # no live lanes and no job document: the run's recorded kind is the only record
    status(settings, "full-old1", "done")
    status(settings, "full-old2", "done")
    _snapshot_with(published, settings, [("full-old1", None, 1), ("full-old2", None, 0)])
    page = admin.get("/runs").text
    assert FULL_ROW in _job_row(page, "full-old1")
    assert FULL_ROW not in _job_row(page, "full-old2")
    assert "<td class=\"nowrap\">inventory" in _run_row(page, "full-old1")


def test_runs_list_from_a_snapshot_without_the_kind_column(admin, settings, published):
    status(settings, "full-old3", "done")
    _snapshot_with(published, settings, [("full-old3", "inventory", 1)], drop_kind=True)
    page = admin.get("/runs").text
    assert FULL_ROW in _job_row(page, "full-old3")
    assert "<td class=\"nowrap\">inventory" in _run_row(page, "full-old3")
    assert "<td class=\"nowrap\">full" in _run_row(page, "full-2")


def test_runs_list_escapes_a_hostile_kind(admin, settings, published):
    _snapshot_with(published, settings, [("full-odd1", fixtures.HOSTILE, 0)])
    page = admin.get("/runs").text
    assert "<script>alert('momus-xss')" not in page and "&lt;script&gt;" in page


# ---------------------------------------------------------------- the Overview
def test_overview_says_so_once_when_the_last_full_run_had_no_approval(admin, settings, published):
    ready(admin, settings)
    jid, _ = queued_full(admin, settings)
    status(settings, jid, "done", skip_active="no-approval")
    page = admin.get("/").text
    assert page.count("approval-notice") == 1
    assert f'The last full run, <a href="/runs/{jid}"><code>{jid}</code></a>, listed and fingerprinted hosts only' in page
    assert '<a href="/scope#approval">Scope page</a>' in page
    assert admin.get("/api/v1/overview").json()["full_without_approval"] == {"job_id": jid, "code": "no-approval"}
    assert 'data-notice="no-approval"' in page and "no inventory approval was in force when it was queued" in page
    approve(admin, settings)                                    # an approval in force now: nothing
    assert "approval-notice" not in admin.get("/").text
    assert admin.get("/api/v1/overview").json()["full_without_approval"] is None


def test_overview_is_quiet_when_the_last_full_run_ran_its_active_phases(admin, settings, published):
    ready(admin, settings)
    status(settings, "full-ran0", "done", skip_active="no-approval", queued_at="2030-02-01T00:00:00Z")
    status(settings, "full-ran1", "done")           # the newest full run ran its active phases; an older one did not
    assert "approval-notice" not in admin.get("/").text


def test_overview_reads_an_older_run_from_the_snapshot(admin, settings, published):
    with open(os.path.join(settings.published_dir, "status", "full-old4.json"), "w") as fh:
        json.dump({"schema": "momus-status-v1", "job_id": "full-old4", "type": "full", "state": "done", "run_id": "full-old4",
                   "queued_at": "2030-02-01T00:00:00Z", "counts": {}, "exit_codes": {}}, fh)
    _snapshot_with(published, settings, [("full-old4", "inventory", 1)])
    assert 'The last full run, <a href="/runs/full-old4">' in admin.get("/").text


# ---------------------------------------------------------------- one decision for the job page, the Runs list and the Overview
def test_job_page_of_a_run_known_only_from_the_snapshot(admin, settings, published):
    """The case of test_runs_list_reads_the_snapshot_alone_for_an_older_run: no lanes and no job document, only the
    snapshot's run kind. The job page says what the Runs list says, with the general sentence."""
    status(settings, "full-old1", "done")
    status(settings, "full-old2", "done")
    _snapshot_with(published, settings, [("full-old1", None, 1), ("full-old2", None, 0)])
    assert FULL_ROW in _job_row(admin.get("/runs").text, "full-old1")
    assert notice_of(admin.get("/runs/full-old1").text) == "not-valid"
    assert notice_of(admin.get("/runs/full-old1/live").text) == "not-valid"
    assert notice_of(admin.get("/runs/full-old2").text) is None


def test_overview_not_valid_case_after_the_approval_is_withdrawn(admin, settings, published):
    ready(admin, settings)
    approve(admin, settings)
    jid, _ = queued_full(admin, settings)                       # the job document carries the approval
    status(settings, jid, "done", skip_active="no-approval")    # the scanner still found none valid
    assert "approval-notice" not in admin.get("/").text        # an approval is in force: nothing
    admin.post("/scope/approve/withdraw")
    page = admin.get("/").text
    assert page.count("approval-notice") == 1 and 'data-notice="not-valid"' in page
    assert "the scanner found no valid inventory approval for it" in page
    assert "no inventory approval was in force" not in page
    assert admin.get("/api/v1/overview").json()["full_without_approval"] == {"job_id": jid, "code": "not-valid"}
    assert notice_of(admin.get(f"/runs/{jid}").text) == "not-valid"     # the job page agrees


def test_overview_with_no_status_files(admin, settings):
    page = admin.get("/")
    assert page.status_code == 200 and "approval-notice" not in page.text
    assert admin.get("/api/v1/overview").json()["full_without_approval"] is None
    os.makedirs(os.path.join(settings.published_dir, "status"), exist_ok=True)      # an empty folder too
    assert "approval-notice" not in admin.get("/").text


def test_document_approval_reads_malformed_and_hostile_documents_safely():
    from app import jobs
    assert jobs.document_approval(json.dumps({"scope": {"approval": None}})) is False
    assert jobs.document_approval(json.dumps({"scope": {"approval": {"inventory_run": "inv-1"}}})) is True
    for bad in (None, "", "{", "[]", "null", "42", '"x"', json.dumps({"scope": None}), json.dumps({"scope": []}),
                json.dumps({"scope": {}}), json.dumps({"other": {"approval": None}}), "[" * 100000 + "]" * 100000,
                fixtures.HOSTILE, b"\xff".decode("latin-1")):
        assert jobs.document_approval(bad) is None, bad[:40] if isinstance(bad, str) else bad
    # a hostile value inside the approval is never read, only its presence
    assert jobs.document_approval(json.dumps({"scope": {"approval": {"inventory_run": fixtures.HOSTILE}}})) is True
    assert jobs.document_approval(json.dumps({"scope": {"approval": fixtures.HOSTILE}})) is False


def test_hostile_job_document_on_the_job_page(admin, settings):
    ready(admin, settings)
    jid, _ = queued_full(admin, settings)
    conn = dbm.connect(settings.db_path)
    try:
        conn.execute("UPDATE jobs SET document=? WHERE id=?", ("[" * 50000 + fixtures.HOSTILE, jid))
    finally:
        conn.close()
    status(settings, jid, "done")
    page = admin.get(f"/runs/{jid}")
    assert page.status_code == 200 and notice_of(page.text) is None and "<script>alert('momus-xss')" not in page.text
    assert not _row_label(admin, jid)


def test_api_queue_forms_note_carries_the_sentence(admin, settings):
    from app import jobs
    ready(admin, settings)
    full = [f for f in admin.get("/api/v1/runs").json()["queue"]["forms"] if f["type"] == "full"][0]
    assert full["no_approval"] is True and full["note"] == jobs.FULL_NEEDS_APPROVAL
    assert NOTE.replace('<a href="/scope#approval">Scope page</a>', "Scope page") == jobs.FULL_NEEDS_APPROVAL
    page = admin.get("/runs").text
    assert page.count("lists and fingerprints hosts only") == 1        # the note once, with its link
    approve(admin, settings)
    full = [f for f in admin.get("/api/v1/runs").json()["queue"]["forms"] if f["type"] == "full"][0]
    assert full["no_approval"] is False and full["note"] is None
