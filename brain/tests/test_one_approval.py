"""One approval: the approved-hosts list. Job documents carry no inventory approval (the scanner refuses one that
does); the Scope page lists the hosts waiting for approval (the newest snapshot's unverified hosts and the scanner's
held_back.json, less the approved hosts) with an Approve button each and one "Approve all" over exactly that list; a
done full or recheck job says how many hosts were scanned and how many wait; "Check this" and POST /checks need an
authorized host; the Findings page says why it is empty while no host is authorized; old job documents and status
files that carry the retired approval still load; the retired routes are gone."""
import json
import os
import sqlite3

import pytest

import fixtures
from app import audit, checks as K, db as dbm, jobs, live, published as pubm, scope as scopem
from conftest import make_settings
from test_checks import ACTIVE, SAFE, cell, check_form, publish_index
from test_candidates import HOSTS, setup_seen
from test_jobs import add_domain, finish, finish_all, job_files, queue, runner, scanner_accepts

HELD = "momus-held-back-v2"


def held_back(pub, hosts, run_id="full-2"):
    with open(os.path.join(pub, "held_back.json"), "w") as fh:
        json.dump({"schema": HELD, "updated_at": "2030-01-05T00:00:00Z", "run_id": run_id, "hosts": hosts}, fh)


def reclass(pub, classes, run="full-2", reasons=None, ips=None):
    """Set the class of hosts in the newest snapshot ({host: class}), and optionally their reason and addresses, and
    publish the pointer again."""
    con = sqlite3.connect(os.path.join(pub, "snapshots", f"{run}.sqlite"))
    for h, k in classes.items():
        con.execute("UPDATE asset_observations SET class=? WHERE run_id=? AND hostname=?", (k, run, h))
    for h, r in (reasons or {}).items():
        con.execute("UPDATE asset_observations SET reason=? WHERE run_id=? AND hostname=?", (r, run, h))
    for h, v in (ips or {}).items():
        con.execute("UPDATE asset_observations SET ips=? WHERE run_id=? AND hostname=?", (json.dumps(v), run, h))
    con.commit()
    con.close()
    fixtures.write_latest(pub, run)


def status(pub, jid, **kw):
    doc = {"schema": "momus-status-v1", "job_id": jid, "type": "full", "state": "done", "run_id": jid,
           "queued_at": "2030-01-05T00:00:00Z", "ended_at": "2030-01-05T00:30:00Z", "counts": {}}
    doc.update(kw)
    with open(os.path.join(pub, "status", f"{jid}.json"), "w") as fh:
        json.dump(doc, fh)


def approved(settings):
    con = dbm.connect(settings.db_path)
    try:
        return sorted(r[0] for r in con.execute("SELECT hostname FROM approved_hosts"))
    finally:
        con.close()


def waiting_card(page):
    i = page.index('<section class="card" id="waiting">')
    return page[i:page.index("</section>", i)]


# ---------------------------------------------------------------- job documents
def test_no_job_document_carries_an_approval_and_the_scanner_accepts_each(admin, settings):
    add_domain(admin)
    finish_all(settings)
    admin.post("/scope/entries", data={"kind": "host", "value": "www.example.test"})
    for jtype in ("inventory", "full", "recheck"):
        loc = queue(admin, jtype)
        assert "err=" not in loc, (jtype, loc)
        (name,) = [f for f in job_files(settings) if f.startswith(jobs.PREFIX[jtype] + "-")]
        doc = json.load(open(os.path.join(settings.jobs_dir, name)))
        assert "approval" not in doc["scope"] and doc["scope"]["approved_hosts"] == ["www.example.test"], jtype
        assert scanner_accepts(settings, name)["type"] == jtype
        finish_all(settings)
    # a full job is never inventory-only: the API says so from the job document alone
    assert jobs.inventory_only({"type": "full", "scope": {}}) is False and jobs.inventory_only({"type": "inventory"}) is True
    r = admin.api_post("/api/v1/jobs", json={"type": "full"})
    assert r.status_code == 200 and r.json()["inventory_only"] is False


def test_the_scanner_refuses_a_job_document_with_an_approval(admin, settings):
    add_domain(admin)
    finish_all(settings)
    queue(admin, "full")
    (name,) = [f for f in job_files(settings) if f.startswith("full-")]
    doc = json.load(open(os.path.join(settings.jobs_dir, name)))
    doc["scope"]["approval"] = {"approved_at": "2030-01-01T00:00:00Z", "inventory_run": "inv-1", "approved_by": "admin"}
    with pytest.raises(runner.Invalid):
        runner.validate_job(doc, name[:-5], None)


def test_the_queue_form_schedules_and_overview_say_nothing_of_an_inventory_approval(admin, settings, published):
    add_domain(admin)
    finish_all(settings)
    for path in ("/runs", "/schedules", "/"):
        page = admin.get(path).text
        assert "approved inventory" not in page and "inventory approval" not in page and "#approval" not in page, path
    assert "inventory only: no approval" not in admin.get("/runs").text
    assert admin.get("/api/v1/schedules").json().keys() == {"rows", "now"}


# ---------------------------------------------------------------- the retired routes
@pytest.mark.parametrize("path", ["/scope/approve", "/scope/approve/withdraw"])
def test_the_inventory_approval_pages_are_gone(admin, settings, path):
    finish(settings, "inv-1", "done", "inventory")
    r = admin.post(path, data={"inventory_run": "inv-1"})
    assert r.status_code in (404, 405)
    con = dbm.connect(settings.db_path)
    try:
        assert con.execute("SELECT COUNT(*) FROM inventory_approvals").fetchone()[0] == 0
    finally:
        con.close()


@pytest.mark.parametrize("path", ["/api/v1/scope/approve", "/api/v1/scope/approve/withdraw"])
def test_the_inventory_approval_api_is_gone(admin, settings, path):
    finish(settings, "inv-1", "done", "inventory")
    assert admin.api_post(path, json={"inventory_run": "inv-1"}).status_code in (404, 405)
    paths = admin.get("/openapi.json").json()["paths"] if admin.get("/openapi.json").status_code == 200 else {}
    assert path not in paths


def test_old_inventory_approval_audit_entries_still_show(admin, settings):
    con = dbm.connect(settings.db_path)
    try:
        audit.write(con, "admin", "inventory-approve", target="inv-1", detail="active phases approved")
        audit.write(con, "admin", "inventory-withdraw", target="approval")
        con.commit()
    finally:
        con.close()
    page = admin.get("/audit").text
    assert "inventory-approve" in page and "inventory-withdraw" in page


# ---------------------------------------------------------------- old documents and status files
def test_an_old_job_document_with_an_approval_still_renders(admin, settings, published):
    old = {"schema": "momus-job-v1", "id": "full-old", "type": "full", "created_at": "2030-01-04T00:00:00Z",
           "scope": {"domains": ["demo.test"], "approval": {"approved_at": "2030-01-01T00:00:00Z", "inventory_run": "inv-1",
                                                            "approved_by": "admin"}}}
    con = dbm.connect(settings.db_path)
    try:
        con.execute("INSERT INTO jobs(id, type, created_at, created_by, trigger, file_sha256, summary, document) VALUES(?,?,?,?,?,?,?,?)",
                    ("full-old", "full", "2030-01-04T00:00:00Z", "admin", "user", "0" * 64, "approved inventory inv-1", json.dumps(old)))
        con.commit()
    finally:
        con.close()
    lanes = [{"key": k, "state": "skipped", "skip": "no-approval"} for k in ("recon:6-portscan", "recon:7-tls", "recon:8-nuclei")]
    status(published, "full-old", counts={"held_back": 2, "domains_scanned": 1, "domains_held_back": 1, "domains_pending": 0},
           progress={"phases": lanes})
    r = admin.get("/runs/full-old")
    assert r.status_code == 200 and "<h1>Job <code>full-old</code></h1>" in r.text
    assert "<dt>Domains</dt><dd>1 scanned, 0 pending (not verified)</dd>" in r.text
    assert "host(s) scanned" not in r.text                                    # old counts: no host line, no error
    assert "approved inventory" not in r.text and "no-approval" not in r.text and "added after" not in r.text
    assert admin.get("/runs").status_code == 200 and admin.get("/api/v1/runs").status_code == 200
    assert admin.get("/runs/full-old/live").status_code in (200, 204)


# ---------------------------------------------------------------- the job page and the Runs list: hosts scanned and waiting
@pytest.mark.parametrize("jtype", ["full", "recheck"])
def test_a_done_job_says_how_many_hosts_were_scanned_and_how_many_wait(admin, published, jtype):
    status(published, "full-8", type=jtype, counts={"hosts_scanned": 4, "hosts_waiting": 3, "domains_scanned": 2, "domains_pending": 1})
    words = '4 host(s) scanned, <a href="/scope#waiting">3 waiting for approval</a>'
    page = admin.get("/runs/full-8").text
    assert words in page and "<dt>Domains</dt><dd>2 scanned, 1 pending (not verified)</dd>" in page
    assert words in admin.get("/runs").text
    status(published, "full-8", type=jtype, counts={"hosts_scanned": 5, "hosts_waiting": 0})
    page = admin.get("/runs/full-8").text
    assert "5 host(s) scanned, 0 waiting for approval" in page and 'href="/scope#waiting"' not in page
    assert "5 host(s) scanned, 0 waiting for approval" in admin.get("/runs").text


@pytest.mark.parametrize("doc", [dict(state="running"), dict(state="failed"), dict(type="inventory"), dict(type="cve-check"),
                                 dict(counts={"hosts_scanned": 4}), dict(counts={"hosts_waiting": 1}),
                                 dict(counts={"hosts_scanned": "x", "hosts_waiting": 1})])
def test_no_host_line_without_a_done_full_or_recheck_job_and_both_counts(admin, published, doc):
    status(published, "full-8", **{"counts": {"hosts_scanned": 4, "hosts_waiting": 3}, **doc})
    assert "host(s) scanned" not in admin.get("/runs/full-8").text
    assert "host(s) scanned" not in admin.get("/runs").text


def test_the_host_line_words_are_the_brains(admin, published):
    assert live.HOSTS_SCANNED.format(n=2) == "2 host(s) scanned" and live.HOSTS_WAITING.format(n=1) == "1 waiting for approval"
    assert "no-approval" not in live.SKIP_TEXT and "no-approval" not in pubm.SKIP_REASONS


# ---------------------------------------------------------------- the Scope page's waiting list
def test_waiting_is_the_snapshots_unverified_hosts_and_the_held_back_file_less_the_approved_hosts(admin, settings, published):
    held_back(published, [{"host": "held.demo.test", "reason": "not-approved", "ips": ["192.0.2.40", "nope"]},
                          {"host": "shadow.demo.test", "reason": "not-approved", "ips": ["192.0.2.99"]},
                          {"host": "gone.demo.test", "reason": "not-approved", "ips": []}])
    admin.post("/scope/entries", data={"kind": "host", "value": "gone.demo.test"})
    page = admin.get("/scope").text
    card = waiting_card(page)
    assert "<h2>Hosts waiting for approval</h2>" in card
    assert ("These hosts got discovery and fingerprinting only. Approving a host lets the next full run port-scan it, TLS-scan it, "
            "and run templates on it, at the addresses it resolves to then.") in card
    assert "<code>held.demo.test</code>" in card and "<code>192.0.2.40</code>" in card and "nope" not in card
    # the snapshot's own addresses win for a host it lists; an approved host is not waiting
    assert "<code>shadow.demo.test</code>" in card and "<code>10.89.47.12</code>" in card and "192.0.2.99" not in card
    assert "gone.demo.test" not in card
    assert "Awaiting approval" not in page and "Inventory approval" not in page
    api = admin.get("/api/v1/scope").json()
    assert [r["hostname"] for r in api["waiting"]] == ["held.demo.test", "shadow.demo.test"]
    assert {r["hostname"]: r["class"] for r in api["waiting"]} == {"held.demo.test": None, "shadow.demo.test": "unverified"}
    assert api["waiting_sha256"] == scopem.list_digest(["held.demo.test", "shadow.demo.test"])
    assert f'name="list_sha256" value="{api["waiting_sha256"]}"' in card
    for gone in ("approval", "approvable", "inventory_run", "inventory", "awaiting", "held_back", "unverified", "unverified_sha256"):
        assert gone not in api, gone


def test_each_waiting_host_has_its_own_approve_button(admin, settings, published):
    held_back(published, [{"host": "held.demo.test", "reason": "not-approved", "ips": ["192.0.2.40"]}])
    card = waiting_card(admin.get("/scope").text)
    for h in ("held.demo.test", "shadow.demo.test"):
        assert (f'<form method="post" action="/scope/entries" class="inline"><input type="hidden" name="csrf" value="{admin.csrf}">'
                f'<input type="hidden" name="kind" value="host"><input type="hidden" name="value" value="{h}">'
                '<button class="secondary small">Approve</button></form>') in card
    r = admin.post("/scope/entries", data={"kind": "host", "value": "held.demo.test"})
    assert r.status_code == 303 and "err=" not in r.headers["location"]
    assert approved(settings) == ["held.demo.test"]
    card = waiting_card(admin.get("/scope").text)
    assert "held.demo.test" not in card and "shadow.demo.test" in card
    assert admin.post("/scope/entries", data={"kind": "host", "value": "shadow.demo.test"}, csrf=False).status_code == 403


def test_approve_all_covers_exactly_the_listed_hosts_including_held_back_ones(admin, settings, published):
    held_back(published, [{"host": "held.demo.test", "reason": "not-approved", "ips": ["192.0.2.40"]}])
    page = admin.get("/scope").text
    assert "Approve all 2 hosts listed above" in page
    # a host the scanner holds back after the page was shown: the list changed, nothing is approved
    held_back(published, [{"host": "held.demo.test", "reason": "not-approved", "ips": ["192.0.2.40"]},
                          {"host": "late.demo.test", "reason": "not-approved", "ips": ["192.0.2.41"]}])
    import re
    sha = re.search(r'name="list_sha256" value="([0-9a-f]{64})"', page).group(1)
    r = admin.post("/scope/unverified/approve-all", data={"confirm": "yes", "list_sha256": sha}, follow_redirects=True)
    assert scopem.APPROVE_ALL_CHANGED in r.text and approved(settings) == []
    page = admin.get("/scope").text
    sha = re.search(r'name="list_sha256" value="([0-9a-f]{64})"', page).group(1)
    r = admin.post("/scope/unverified/approve-all", data={"confirm": "yes", "list_sha256": sha}, follow_redirects=True)
    assert "Hosts approved: 3. The next full run scans them." in r.text
    assert approved(settings) == ["held.demo.test", "late.demo.test", "shadow.demo.test"]
    page = admin.get("/scope").text
    assert "Approve all</button>" not in page and "<p class=\"note\">None.</p>" in waiting_card(page)


def test_first_run_guidance_without_a_snapshot(admin, settings):
    card = waiting_card(admin.get("/scope").text)
    assert "Queue an inventory or a full run, then approve the hosts it found." in card


def test_hostile_held_back_values_are_dropped_or_escaped(admin, settings, published):
    h = fixtures.HOSTILE
    held_back(published, [{"host": h, "reason": "not-approved", "ips": [h]},
                          {"host": "odd.demo.test", "reason": h, "ips": [h, "192.0.2.50"]},
                          {"host": "odd2.demo.test", "reason": "not-approved", "ips": "192.0.2.51"}], run_id=h)
    reclass(published, {"shadow.demo.test": "unverified"})
    con = sqlite3.connect(os.path.join(published, "snapshots", "full-2.sqlite"))
    con.execute("INSERT INTO asset_observations(run_id, hostname, apex, class, reason, ips) VALUES(?,?,?,?,?,?)",
                ("full-2", "odd2.demo.test", "demo.test", h, "x", json.dumps(["192.0.2.52"])))
    con.commit()
    con.close()
    fixtures.write_latest(published, "full-2")
    page = admin.get("/scope").text
    card = waiting_card(page)
    assert "<code>odd.demo.test</code>" in card and "<code>192.0.2.50</code>" in card
    odd = card[card.index("<code>odd.demo.test</code>"):]
    assert odd[:odd.index("</td>")].endswith('<span class="note unknown-reason">held back by the scanner: unknown reason</span>')
    assert "unknown reason" not in card[card.index("<code>shadow.demo.test</code>"):][:200]
    assert "<script>" not in page and "onerror=alert" not in card.replace("onerror=alert(1)&gt;", "")
    assert "&lt;script&gt;alert(" in card                                   # the snapshot's class, shown as text
    hb = pubm.held_back(published)
    assert [x["host"] for x in hb["hosts"]] == ["odd.demo.test", "odd2.demo.test"] and hb["run_id"] is None
    assert hb["hosts"][0]["reason"] == "unknown" and hb["hosts"][0]["ips"] == ["192.0.2.50"] and hb["hosts"][1]["ips"] == []


# ---------------------------------------------------------------- "Check this" and POST /checks
@pytest.fixture
def nvd_settings(tmp_path):
    st = make_settings(tmp_path, nvd_lookups=True)
    dbm.migrate(st.db_path)
    return st


@pytest.fixture
def nvd_admin(nvd_settings, capsys):
    from conftest import Browser, ORIGIN, PASSWORD, bootstrap_token
    from app.web import create_app
    app = create_app(nvd_settings, start_background=False)
    b = Browser(app)
    pre = b.pre_token("/bootstrap")
    r = b.c.post("/bootstrap", data={"token": bootstrap_token(nvd_settings), "username": "admin", "password": PASSWORD,
                                     "password2": PASSWORD, "owner_rule": "yes", "csrf": pre}, headers={"Origin": ORIGIN})
    assert r.status_code == 303
    b.refresh_csrf()
    return b


def waiting_candidates(s, admin, classes, reasons=None, ips=None, setup=None):
    (setup or setup_seen)(s, admin)
    publish_index(s.published_dir)
    K.refresh(s)
    add_domain(admin, "demo.test")
    finish_all(s)
    run = json.load(open(os.path.join(s.published_dir, "snapshots", "latest.json")))["run_id"]
    reclass(s.published_dir, classes, run, reasons, ips)


def chk_jobs(s):
    return [f for f in job_files(s) if f.startswith("chk-")]


def test_check_this_needs_an_authorized_host(nvd_settings, nvd_admin):
    s, admin = nvd_settings, nvd_admin
    waiting_candidates(s, admin, {h: "unverified" for h in HOSTS})
    c = cell(admin.get("/candidates").text, SAFE)
    assert '<a class="note no-approved-host" href="/scope#waiting">no approved host</a>' in c and 'action="/checks"' not in c
    r = admin.post("/checks", data=check_form())
    assert "err=check-no-approved-host" in r.headers["location"] and chk_jobs(s) == []
    assert K.E_NO_APPROVED_HOST == ("None of these hosts is approved for templates; nothing was queued. Approve the hosts waiting "
                                    "on the Scope page first.")
    r = admin.api_post("/api/v1/jobs", json={"type": "cve-check", "cves": [SAFE], "hosts": [HOSTS[0]]})
    assert r.status_code == 409 and r.json()["error"] == K.E_HOST_NOT_APPROVED and chk_jobs(s) == []
    assert K.E_HOST_NOT_APPROVED == ("A host is not approved for templates; nothing was queued. Approve the hosts waiting on the "
                                     "Scope page first.")
    con = dbm.connect(s.db_path)
    try:
        refused = con.execute("SELECT detail FROM audit_log WHERE action='job-refused' AND target='cve-check'").fetchall()
        assert sorted(r[0] for r in refused) == sorted([K.E_NO_APPROVED_HOST, K.E_HOST_NOT_APPROVED])
    finally:
        con.close()
    # one host approved: the form is back, and the job carries that host only
    admin.post("/scope/entries", data={"kind": "host", "value": HOSTS[1]})
    c = cell(admin.get("/candidates").text, SAFE)
    assert 'action="/checks"' in c and "no approved host" not in c
    r = admin.post("/checks", data=check_form())
    assert "err=" not in r.headers["location"]
    (name,) = chk_jobs(s)
    doc = json.load(open(os.path.join(s.jobs_dir, name)))
    assert doc["options"]["hosts"] == [HOSTS[1]] and "approval" not in doc["scope"] and scanner_accepts(s, name)


def test_a_held_back_host_is_not_authorized_whatever_its_class(nvd_settings, nvd_admin):
    s, admin = nvd_settings, nvd_admin
    waiting_candidates(s, admin, {HOSTS[0]: "owned", HOSTS[1]: "owned"})
    admin.post("/scope/entries", data={"kind": "host", "value": HOSTS[1]})       # owned by its approval
    held_back(s.published_dir, [{"host": HOSTS[0], "reason": "not-approved", "ips": []}])
    r = admin.api_post("/api/v1/jobs", json={"type": "cve-check", "cves": [SAFE], "hosts": list(HOSTS)})
    assert r.status_code == 409 and r.json()["error"] == K.E_HOST_NOT_APPROVED
    # a host the snapshot does not have is refused for that, not as a host to approve
    r = admin.api_post("/api/v1/jobs", json={"type": "cve-check", "cves": [SAFE], "hosts": ["nowhere.demo.test"]})
    assert r.status_code == 409 and r.json()["error"] == K.E_NOT_IN_SNAPSHOT
    assert "err=" not in admin.post("/checks", data=check_form()).headers["location"]
    (name,) = chk_jobs(s)
    assert json.load(open(os.path.join(s.jobs_dir, name)))["options"]["hosts"] == [HOSTS[1]]


# (snapshot class, its reason, its addresses, an owned range, approved) -> may a cve-check name the host? Exactly what
# scanner/pipeline/cve_check.py accepts, as far as the snapshot shows it: the scanner classes the host again from the
# job's DNS answers (owned range, CDN CNAME, third-party CNAME or range, then the approved list) and sends no HTTP probe
CHECK_CASES = [
    ("owned", "ip in owned_ranges", ["94.140.14.14"], "94.140.14.0/24", False, True),
    ("owned", "ip in owned_ranges", ["94.140.14.14"], None, False, False),           # the range is gone: it waits now
    ("owned", "host in approved_hosts", ["8.8.8.8"], None, True, True),
    ("owned", "host in approved_hosts", ["8.8.8.8"], None, False, False),            # the approval is withdrawn
    ("cdn_fronted", "cname -> edge-cdn.test", ["1.1.1.1"], None, False, True),
    ("cdn_fronted", "cdn/waf edge: cloudflare", ["1.1.1.1"], None, False, False),    # an edge the job cannot see
    ("cdn_fronted", "cdn/waf edge: cloudflare", ["1.1.1.1"], None, True, True),
    ("third_party", "cname -> vendor.test", ["1.0.0.1"], None, False, False),
    ("third_party", "cname -> vendor.test", ["1.0.0.1"], None, True, False),         # approval never overrides a provider
    ("unverified", "no owned range or provider match: direct A record", ["8.8.4.4"], None, False, False),
]


@pytest.mark.parametrize("klass,reason,ips,owned_range,approve,ok", CHECK_CASES)
def test_check_this_is_offered_and_accepted_exactly_where_the_scanner_accepts_the_host(nvd_settings, nvd_admin, klass, reason,
                                                                                         ips, owned_range, approve, ok):
    s, admin = nvd_settings, nvd_admin
    waiting_candidates(s, admin, {HOSTS[0]: klass, HOSTS[1]: "unverified"}, {HOSTS[0]: reason}, {HOSTS[0]: ips})
    if owned_range:
        admin.post("/scope/entries", data={"kind": "range", "value": owned_range})
    if approve:
        admin.post("/scope/entries", data={"kind": "host", "value": HOSTS[0]})
    c = cell(admin.get("/candidates").text, SAFE)
    assert ('action="/checks"' in c) is ok and ("no approved host" in c) is (not ok)
    loc = admin.post("/checks", data=check_form()).headers["location"]
    r = admin.api_post("/api/v1/jobs", json={"type": "cve-check", "cves": [SAFE], "hosts": [HOSTS[0]]})
    if ok:
        assert "err=" not in loc and r.status_code == 409 and r.json()["error"] != K.E_HOST_NOT_APPROVED   # 409: one job in flight
        (name,) = chk_jobs(s)
        assert json.load(open(os.path.join(s.jobs_dir, name)))["options"]["hosts"] == [HOSTS[0]]
    else:
        assert "err=check-no-approved-host" in loc and r.status_code == 409 and r.json()["error"] == K.E_HOST_NOT_APPROVED
        assert chk_jobs(s) == []


def test_the_check_classes_are_the_scanners():
    import sys
    sys.path.insert(0, os.path.join(fixtures.REPO, "scanner", "pipeline"))
    import classify as scanner_classify
    import cve_check as scanner_cve_check
    from app import services
    assert services.CHECK_CLASSES == scanner_cve_check.CHECK_CLASSES
    assert services.CDN_CNAME_REASON == scanner_classify.CNAME_REASON


def multi_version_setup(s, admin):
    """a.demo.test runs PHP 8.1.10 and b.demo.test PHP 8.1.11: one candidate CVE row with two product versions."""
    from nvd_helpers import confirm
    from test_candidates import seed
    from test_feeds import publish
    from test_nvd_stack import snapshot_with
    from app import candidates as C, feeds as F
    snapshot_with(s, [(HOSTS[0], "PHP", "8.1.10"), (HOSTS[1], "PHP", "8.1.11")])
    confirm(s)
    seed(s)
    seed(s, version="8.1.11")
    publish(s.published_dir, scores={SAFE: 0.9}, kev={SAFE: "2024-06-12"})
    F.refresh(s)
    C.record_seen(s)


def test_a_version_whose_hosts_all_wait_shows_the_fixed_words_and_the_refusal_shows_on_the_page(nvd_settings, nvd_admin):
    s, admin = nvd_settings, nvd_admin
    waiting_candidates(s, admin, {HOSTS[0]: "owned", HOSTS[1]: "unverified"}, setup=multi_version_setup)
    admin.post("/scope/entries", data={"kind": "host", "value": HOSTS[0]})
    c = cell(admin.get("/candidates").text, SAFE)
    assert c.count('action="/checks"') == 1 and 'name="version" value="8.1.10"' in c and 'value="8.1.11"' not in c
    assert '<span class="note">PHP 8.1.11:</span> <a class="note no-approved-host" href="/scope#waiting">no approved host</a>' in c
    # the server refuses that version's form exactly as the page says; /candidates shows the refusal
    r = admin.post("/checks", data=check_form(version="8.1.11"))
    assert r.headers["location"].startswith("/candidates?") and "err=check-no-approved-host" in r.headers["location"]
    page = admin.get(r.headers["location"]).text
    assert f'<p class="flash err" role="alert">{K.E_NO_APPROVED_HOST}</p>' in page and chk_jobs(s) == []
    assert "err=" not in admin.post("/checks", data=check_form(version="8.1.10")).headers["location"]
    (name,) = chk_jobs(s)
    assert json.load(open(os.path.join(s.jobs_dir, name)))["options"]["hosts"] == [HOSTS[0]]
    # both versions' hosts approved: a form for each
    finish_all(s)
    admin.post("/scope/entries", data={"kind": "host", "value": HOSTS[1]})
    c = cell(admin.get("/candidates").text, SAFE)
    assert c.count('action="/checks"') == 2 and "no approved host" not in c


def test_an_active_check_on_waiting_hosts_names_the_waiting_hosts_first(nvd_settings, nvd_admin):
    s, admin = nvd_settings, nvd_admin
    waiting_candidates(s, admin, {h: "unverified" for h in HOSTS})
    assert "no approved host" in cell(admin.get("/candidates").text, ACTIVE)


# ---------------------------------------------------------------- the Findings page's empty state
SENTENCE = ('No findings yet: no host is approved for port scans, TLS scans, and templates. Approve the hosts waiting on the '
            '<a href="/scope#waiting">Scope page</a>, then queue a full run.')


def test_findings_say_why_they_are_empty_while_no_host_is_authorized(admin, settings):
    os.makedirs(settings.published_dir, exist_ok=True)                      # nothing published yet
    assert SENTENCE in admin.get("/findings").text
    assert admin.get("/api/v1/findings").json()["no_authorized_host"] is True
    admin.post("/scope/entries", data={"kind": "range", "value": "1.1.1.0/24"})
    assert SENTENCE not in admin.get("/findings").text
    assert admin.get("/api/v1/findings").json()["no_authorized_host"] is False
    admin.post("/scope/entries", data={"kind": "range", "action": "remove", "value": "1.1.1.0/24"})
    admin.post("/scope/entries", data={"kind": "host", "value": "www.example.test"})
    assert admin.get("/api/v1/findings").json()["no_authorized_host"] is False


def test_a_snapshot_with_only_unverified_hosts_has_no_authorized_host(admin, settings):
    fixtures.build_published(settings.published_dir, hostile=False)
    con = sqlite3.connect(os.path.join(settings.published_dir, "snapshots", "full-2.sqlite"))
    con.execute("UPDATE asset_observations SET class='unverified'")
    con.execute("DELETE FROM findings")
    con.commit()
    con.close()
    fixtures.write_latest(settings.published_dir, "full-2")
    assert SENTENCE in admin.get("/findings?state=").text
    assert admin.get("/api/v1/findings").json()["no_authorized_host"] is True
    reclass(settings.published_dir, {"target.demo.test": "cdn_fronted"})
    assert SENTENCE not in admin.get("/findings?state=").text
    assert admin.get("/api/v1/findings").json()["no_authorized_host"] is False


def test_findings_with_an_owned_host_say_no_such_thing(admin, published):
    assert admin.get("/api/v1/findings").json()["no_authorized_host"] is False
    assert SENTENCE not in admin.get("/findings?state=").text
