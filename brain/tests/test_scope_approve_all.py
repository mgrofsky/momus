"""'Approve all' on the Scope page's "Hosts waiting for approval" card and POST /api/v1/scope/unverified/approve-all:
every listed host added to the approved hosts in one transaction, one host-approve audit entry per host, the limit
on approved hosts, a list that changed since it was shown, and a second press."""
import json
import os
import re
import sqlite3

import pytest

import fixtures
from app import db as dbm, scope as scopem

EXTRA = {"a.demo.test": ["192.0.2.21"], "b.demo.test": ["192.0.2.22", "2001:db8::22"]}
LISTED = ["a.demo.test", "b.demo.test", "shadow.demo.test"]      # the fixture's own unverified host, plus EXTRA
FORM = "/scope/unverified/approve-all"
API = "/api/v1/scope/unverified/approve-all"


def publish(pub, extra=EXTRA):
    """The test snapshot with more unverified hosts in its newest run."""
    fixtures.build_published(pub, hostile=False)
    snap = os.path.join(pub, "snapshots", "full-2.sqlite")
    con = sqlite3.connect(snap)
    for h, ips in extra.items():
        con.execute("INSERT INTO asset_observations(run_id, hostname, apex, class, reason, ips) VALUES(?,?,?,?,?,?)",
                    ("full-2", h, "demo.test", "unverified", "no owned address", json.dumps(ips)))
    con.commit()
    con.close()
    fixtures.write_latest(pub, "full-2")


@pytest.fixture
def pub(settings):
    publish(settings.published_dir)
    return settings.published_dir


def approved(settings):
    con = dbm.connect(settings.db_path)
    try:
        return sorted(r[0] for r in con.execute("SELECT hostname FROM approved_hosts"))
    finally:
        con.close()


def audit_rows(settings):
    con = dbm.connect(settings.db_path)
    try:
        return [tuple(r) for r in con.execute("SELECT action, target, detail FROM audit_log WHERE action='host-approve' ORDER BY id")]
    finally:
        con.close()


def fill_approved(settings, n):
    con = dbm.connect(settings.db_path)
    try:
        con.executemany("INSERT INTO approved_hosts(hostname, created_by, created_at) VALUES(?,?,?)",
                        [(f"h{i}.fill.test", "admin", "2030-01-01T00:00:00Z") for i in range(n)])
        con.commit()
    finally:
        con.close()


def digest(page):
    m = re.search(r'name="list_sha256" value="([0-9a-f]{64})"', page)
    return m.group(1) if m else None


def press(admin, page, confirm=True):
    data = {"list_sha256": digest(page)}
    if confirm:
        data["confirm"] = "yes"
    return admin.post(FORM, data=data, follow_redirects=True)


def test_the_card_lists_every_host_with_its_addresses_and_one_confirmed_action(admin, pub):
    page = admin.get("/scope").text
    for h in LISTED:
        assert f"<code>{h}</code>" in page
    for ip in ("192.0.2.21", "192.0.2.22", "2001:db8::22"):
        assert f"<code>{ip}</code>" in page
    assert '<form method="post" action="/scope/unverified/approve-all"' in page
    assert '<input type="checkbox" name="confirm" value="yes" required> Approve all 3 hosts listed above' in page
    assert "Approve all</button>" in page
    assert digest(page) == scopem.list_digest(LISTED)


def test_the_page_approves_every_listed_host_in_one_action(admin, settings, pub):
    r = press(admin, admin.get("/scope").text)
    assert "Hosts approved: 3. The next full run scans them." in r.text
    assert approved(settings) == LISTED
    assert audit_rows(settings) == [("host-approve", h, "approve all: 3 hosts") for h in LISTED]
    page = admin.get("/scope").text
    assert "Approve all</button>" not in page                         # the card is empty now
    assert '<form method="post" action="/scope/unverified/approve-all"' not in page


def test_a_second_press_changes_nothing(admin, settings, pub):
    page = admin.get("/scope").text
    press(admin, page)
    before = (approved(settings), audit_rows(settings))
    r = press(admin, page)                                           # the same form, sent again
    assert scopem.APPROVE_ALL_NONE in r.text
    assert (approved(settings), audit_rows(settings)) == before


def test_without_the_tick_nothing_is_approved(admin, settings, pub):
    r = press(admin, admin.get("/scope").text, confirm=False)
    assert scopem.APPROVE_ALL_TICK in r.text
    assert approved(settings) == [] and audit_rows(settings) == []


def test_a_list_that_changed_since_the_page_was_shown_is_refused(admin, settings, pub):
    page = admin.get("/scope").text
    publish(settings.published_dir, extra={**EXTRA, "c.demo.test": ["192.0.2.23"]})   # a new snapshot with one more host
    r = press(admin, page)
    assert scopem.APPROVE_ALL_CHANGED in r.text
    assert approved(settings) == [] and audit_rows(settings) == []
    r = admin.post(FORM, data={"confirm": "yes", "list_sha256": "0" * 64}, follow_redirects=True)
    assert scopem.APPROVE_ALL_CHANGED in r.text and approved(settings) == []


def test_the_limit_on_approved_hosts_refuses_the_whole_action(admin, settings, pub):
    lim = scopem.LIMITS["approved_hosts"]
    fill_approved(settings, lim - 2)                                  # room for two of the three
    r = press(admin, admin.get("/scope").text)
    assert scopem.APPROVE_ALL_LIMIT in r.text
    assert f"the limit of {lim} approved hosts" in scopem.APPROVE_ALL_LIMIT
    assert len(approved(settings)) == lim - 2 and audit_rows(settings) == []
    con = dbm.connect(settings.db_path)
    con.execute("DELETE FROM approved_hosts WHERE hostname='h0.fill.test'")
    con.commit()
    con.close()
    r = press(admin, admin.get("/scope").text)                       # exactly at the limit is allowed
    assert "Hosts approved: 3." in r.text and len(approved(settings)) == lim


def test_a_host_name_that_is_not_valid_is_never_listed_or_approved(admin, settings):
    publish(settings.published_dir, extra={**EXTRA, "Bad..Name": ["192.0.2.30"]})
    page = admin.get("/scope").text
    assert "Bad..Name" not in page and digest(page) == scopem.list_digest(LISTED)
    r = press(admin, page)
    assert "Hosts approved: 3." in r.text and approved(settings) == LISTED
    # the approved-hosts list itself still refuses a bad name in a list, whole
    con = dbm.connect(settings.db_path)
    try:
        with pytest.raises(scopem.ScopeError, match="not valid"):
            scopem.approve_hosts(con, "admin", ["c.demo.test", "Bad..Name"], "192.0.2.1")
    finally:
        con.close()
    assert approved(settings) == LISTED


def test_the_api_approves_the_list_it_was_given(admin, settings, pub):
    listed = [r["hostname"] for r in admin.get("/api/v1/scope").json()["waiting"]]
    assert sorted(listed) == LISTED
    r = admin.api_post(API, json={"hosts": listed})
    assert r.status_code == 400 and r.json()["error"] == scopem.APPROVE_ALL_TICK
    r = admin.api_post(API, json={"confirm": "yes", "hosts": listed})   # a strict boolean only
    assert r.status_code in (400, 422) and approved(settings) == []
    r = admin.api_post(API, json={"confirm": True, "hosts": listed[:2]})
    assert r.status_code == 409 and r.json()["error"] == scopem.APPROVE_ALL_CHANGED
    r = admin.api_post(API, json={"confirm": True, "hosts": list(reversed(listed))})
    assert r.status_code == 200 and r.json() == {"ok": True, "approved": LISTED, "count": 3}
    assert approved(settings) == LISTED
    assert audit_rows(settings) == [("host-approve", h, "approve all: 3 hosts") for h in LISTED]
    r = admin.api_post(API, json={"confirm": True, "hosts": listed})    # again: nothing is left to approve
    assert r.status_code == 409 and r.json()["error"] == scopem.APPROVE_ALL_NONE
    assert len(audit_rows(settings)) == 3


def test_the_api_refuses_past_the_limit(admin, settings, pub):
    fill_approved(settings, scopem.LIMITS["approved_hosts"] - 1)
    r = admin.api_post(API, json={"confirm": True, "hosts": LISTED})
    assert r.status_code == 409 and r.json()["error"] == scopem.APPROVE_ALL_LIMIT
    assert audit_rows(settings) == []


def test_signed_out_and_cross_site_requests_are_refused(admin, anon, settings, pub):
    assert anon.api_post(API, json={"confirm": True, "hosts": LISTED}).status_code in (401, 403)
    assert admin.api_post(API, json={"confirm": True, "hosts": LISTED}, origin="https://evil.example").status_code == 403
    assert admin.post(FORM, data={"confirm": "yes", "list_sha256": scopem.list_digest(LISTED)}, csrf=False).status_code == 403
    assert approved(settings) == []


def test_with_no_snapshot_there_is_nothing_to_approve(admin, settings):
    r = admin.api_post(API, json={"confirm": True, "hosts": []})
    assert r.status_code == 409 and r.json()["error"] == scopem.APPROVE_ALL_NONE
