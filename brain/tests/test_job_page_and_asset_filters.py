"""The job page (/runs/<job_id>) and the Assets page's filter row and open-findings counts."""
import json
import os

import pytest

from app import published as P, services
from helpers import live_problems
from test_jobs import _lost_job, add_domain, job_files

HOSTILE_ESCAPED = "&lt;script&gt;alert(&#39;momus-xss&#39;)&lt;/script&gt;"


def _status(pub, jid, **doc):
    base = {"schema": "momus-status-v1", "job_id": jid, "type": "full", "queued_at": "2030-01-05T00:00:00Z", "counts": {}}
    with open(os.path.join(pub, "status", f"{jid}.json"), "w") as fh:
        json.dump({**base, **doc}, fh)


# ---------------------------------------------------------------- the job page
@pytest.mark.parametrize("state", ["queued", "running", "done", "failed", "rejected", "interrupted"])
def test_the_job_page_shows_each_state(admin, published, state):
    _status(published, "full-7", state=state, phase="templates" if state == "running" else None,
            reason="the scanner stopped" if state in ("failed", "rejected", "interrupted") else None,
            started_at="2030-01-05T00:01:00Z", ended_at="2030-01-05T00:30:00Z" if state != "running" else None,
            counts={"assets": 4, "domains_scanned": 2, "domains_pending": 1, "hosts_scanned": 3, "hosts_waiting": 2},
            exit_codes={"nuclei": "0"})
    r = admin.get("/runs/full-7")
    assert r.status_code == 200
    page = r.text
    assert f'<span class="state s-{state}">{state}</span>' in page
    assert "<h1>Job <code>full-7</code></h1>" in page
    assert "<dt>Counts</dt><dd>assets 4;" in page and "nuclei <code>0</code>" in page
    assert "<dt>Domains</dt><dd>2 scanned, 1 pending (not verified)</dd>" in page
    # the host counts line only once the job is done
    assert ('3 host(s) scanned, <a href="/scope#waiting">2 waiting for approval</a>' in page) == (state == "done")
    if state == "running":
        assert "<dt>Phase</dt><dd>templates</dd>" in page
    if state in ("failed", "rejected", "interrupted"):
        if state == "rejected":         # a rejected job shows the brain's sentence for its code, never the status text
            assert f"<dt>Reason</dt><dd>{P.REFUSAL_UNKNOWN}</dd>".replace("'", "&#39;") in page and "the scanner stopped" not in page
        else:
            assert "<dt>Reason</dt><dd>the scanner stopped</dd>" in page


def test_the_job_page_lists_the_report_downloads(admin, published):
    page = admin.get("/runs/full-2").text
    assert 'href="/runs/full-2/files/full-2.html" download' in page
    assert 'href="/runs/full-2/files/full-2-findings.csv" download' in page
    runs = admin.get("/runs").text                     # the Jobs table shows a count and opens the job page
    assert 'class="row-open" href="/runs/full-2"' in runs and "2 files" in runs
    assert "/runs/full-2/files/" not in runs


def test_a_job_without_a_status_file_is_shown_from_the_brain_record(admin, settings):
    add_domain(admin)                                   # queues a scope-sync job; no status file exists for it
    jid = job_files(settings)[0][:-5]
    page = admin.get(f"/runs/{jid}").text
    assert "written, not yet picked up" in page and "(no status file from the scanner)" in page
    assert "<dt>Queued by</dt><dd>admin (scope-change)</dd>" in page


def test_an_abandoned_job_without_a_status_shows_who_abandoned_it(admin, settings):
    jid = _lost_job(admin, settings)
    r = admin.post("/runs/abandon", data={"job_id": jid, "confirm": "yes"})
    assert r.status_code == 303
    page = admin.get(f"/runs/{jid}").text
    assert '<span class="state s-abandoned">abandoned</span>' in page and "marked abandoned by admin" in page


def test_the_job_page_escapes_hostile_values(admin, published):
    r = admin.get("/runs/bad-1")                        # its reason carries the hostile text; a count name does too
    assert r.status_code == 200
    assert HOSTILE_ESCAPED in r.text and "<script>alert" not in r.text
    assert live_problems(r.text) == []
    assert "{{ 7*7 }}" in r.text


@pytest.mark.parametrize("bad", ["NOPE", "full_2", "-full", "full-", "a", "x" * 65, "full-2.json", "%2e%2e", "full-2%00",
                                 "ｆull-2"])
def test_a_bad_job_id_is_a_404(admin, published, bad):
    r = admin.get(f"/runs/{bad}")
    assert r.status_code == 404, (bad, r.status_code)


def test_an_unknown_job_is_a_404(admin, published):
    assert admin.get("/runs/full-99").status_code == 404


def test_the_job_page_needs_a_session(anon, published):
    r = anon.get("/runs/full-2")
    assert r.status_code == 303 and r.headers["location"].startswith("/login")
    r = anon.c.get("/runs/full-2", headers={"HX-Request": "true"}, follow_redirects=False)
    assert r.status_code == 401


def test_the_live_table_still_wins_over_the_job_route(admin, published):
    r = admin.get("/runs/live")
    assert r.status_code == 200 and 'id="jobs-live"' in r.text and "<h1>" not in r.text


# ---------------------------------------------------------------- the Assets page
def test_assets_lists_the_default_columns_and_open_finding_counts(admin, published):
    page = admin.get("/assets").text
    assert ("<th>Host</th><th>Class</th><th>Addresses</th><th>Web server</th><th>Importance</th>"
            "<th class=\"num\">Open findings</th>") in page
    for gone in ("<th>Title</th>", "<th>Hosting</th>", "<th>Technology</th>", "<th>Certificate</th>", "<th>Ports</th>"):
        assert gone not in page
    assert 'href="/findings?host=target.demo.test&amp;state=open&amp;marked=any">3</a>' in page
    found = admin.get("/findings", params={"host": "target.demo.test", "state": "open", "marked": "any"}).text
    assert "3 finding(s) on <code>target.demo.test</code>" in found


def test_the_asset_page_has_what_left_the_list(admin, published):
    page = admin.get("/assets/target.demo.test").text
    for label in ("Page title", "Hosting", "Technology", "Certificate", "Ports", "Web server"):
        assert f"<dt>{label}</dt>" in page
    assert "<dt>Ports</dt><dd>80/tcp </dd>" in page and 'expires <span class="nowrap">2031-01-01' in page


def test_the_host_filter_matches_part_of_a_name(admin, published):
    page = admin.get("/assets", params={"host": "shadow"}).text
    assert "shadow.demo.test" in page.split("<tbody>")[1] and "/assets/target.demo.test" not in page
    assert 'name="host" value="shadow"' in page
    page = admin.get("/assets", params={"host": "zzz-nothing"}).text
    assert "No host matches the filter." in page and "<tbody>" not in page


def test_the_class_filter_and_the_open_findings_filter(admin, published):
    page = admin.get("/assets", params={"class": "unverified"}).text
    assert "/assets/shadow.demo.test" in page and "/assets/target.demo.test" not in page
    assert "<option selected>unverified</option>" in page
    page = admin.get("/assets", params={"open": "1"}).text
    assert "/assets/target.demo.test" in page and "/assets/shadow.demo.test" not in page
    assert 'name="open" value="1" checked' in page


@pytest.mark.parametrize("bad", ["%", "demo%test", "'; DROP TABLE x; --", "<script>alert(1)</script>", "x" * 254,
                                 "target demo", "ｔarget", "target\x00", "*"])
def test_a_hostile_host_filter_is_ignored_and_not_echoed(admin, published, bad):
    r = admin.get("/assets", params={"host": bad})
    assert r.status_code == 200
    assert 'name="host" value=""' in r.text                     # dropped: not shown back in the form
    assert "/assets/target.demo.test" in r.text and "/assets/shadow.demo.test" in r.text
    assert "<script>alert(1)" not in r.text and live_problems(r.text) == []


def test_an_underscore_is_a_plain_character_not_a_wildcard(admin, published):
    page = admin.get("/assets", params={"host": "_"}).text      # a legal host-name character, so kept, and matches nothing here
    assert 'name="host" value="_"' in page and "No host matches the filter." in page


def test_like_wildcards_are_plain_characters_in_the_query(published, settings):
    from app import queries, snapshot
    st = snapshot.current(settings.published_dir, settings.snapshot_cache)
    db = snapshot.connect(st, 5)
    try:
        run = queries.latest_asset_run(db)
        assert sorted(r["hostname"] for r in queries.assets(db, run, host="demo.test")[1]) == ["shadow.demo.test", "target.demo.test"]
        assert queries.assets(db, run, host="%")[1] == [] and queries.assets(db, run, host="_")[1] == []
    finally:
        db.close()


@pytest.mark.parametrize("bad", ["owned' OR 1=1 --", "nonexistent", "x" * 41, "<b>owned</b>"])
def test_a_class_that_is_not_present_is_ignored(admin, published, bad):
    r = admin.get("/assets", params={"class": bad})
    assert r.status_code == 200
    assert "/assets/target.demo.test" in r.text and "/assets/shadow.demo.test" in r.text
    assert "<b>owned</b>" not in r.text


@pytest.mark.parametrize("bad", ["yes", "true", "on", "11", " 1"])
def test_the_open_filter_needs_exactly_1(admin, published, bad):
    r = admin.get("/assets", params={"open": bad})
    assert "/assets/shadow.demo.test" in r.text and 'value="1" checked' not in r.text


def test_asset_filters_are_read_strictly():
    f = services.asset_filters({"host": " Target.Demo ", "class": "owned", "open": "1", "importance": "high"})
    assert f == {"host": "target.demo", "klass": "owned", "open": True, "importance": "high"}
    assert services.asset_filters({"host": "a b", "class": "", "open": "0", "importance": "High"}) == {
        "host": "", "klass": "", "open": False, "importance": ""}
    assert services.asset_filters({}) == {"host": "", "klass": "", "open": False, "importance": ""}


def test_the_findings_host_filter_ignores_what_is_not_a_host_name(admin, published):
    page = admin.get("/findings", params={"host": "<script>x</script>", "state": "open", "marked": "any"}).text
    assert "finding(s) on" not in page and "<script>x" not in page
    assert 'name="host"' not in page


def test_the_open_finding_counts_are_one_bounded_query(published, settings, monkeypatch):
    from app import queries, snapshot
    seen = []
    real = queries._rows
    monkeypatch.setattr(queries, "_rows", lambda db, sql, args=(): seen.append(sql) or real(db, sql, args))
    st = snapshot.current(settings.published_dir, settings.snapshot_cache)
    db = snapshot.connect(st, 5)
    try:
        assert queries.open_counts(db) == {"target.demo.test": 3}
    finally:
        db.close()
    assert len(seen) == 1 and "GROUP BY hostname LIMIT" in seen[0]


# ---------------------------------------------------------------- detail pages wrap, list pages clip
def test_detail_pages_wrap_long_values_and_list_pages_clip(admin, published):
    import fixtures
    for path in ("/assets/target.demo.test", "/findings/" + fixtures.K["env"], "/runs/full-2", "/version-watch/" + fixtures.WATCH_ID):
        page = admin.get(path).text
        assert 'class="clip' not in page, path                    # the full value lives here: nothing is cut
    asset = admin.get("/assets/target.demo.test").text
    assert '<td class="wrap">' in asset                            # long values (DNS value, URLs, titles) wrap
    assert '<td class="wrap"><a class="row-open" href="/findings/' in asset
    for path in ("/assets", "/findings?state=", "/runs"):
        assert 'class="clip' in admin.get(path).text, path        # list pages clip with an ellipsis
    assert '<span class="nowrap">' in admin.get("/runs/full-2").text   # dates stay on one line


def test_a_stale_mark_is_shown_as_back_for_review_in_the_warning_tone(admin, published, settings):
    import fixtures
    from test_marks import mark
    fixed = fixtures.K["fixed"]
    mark(admin, fixed, "accepted_risk", "accepted for now")
    fixtures.build_published(settings.published_dir, hostile=True, reopen=True)    # a later run reopens it
    page = admin.get(f"/findings/{fixed}").text
    assert '<p class="flash warn" role="status"><strong>Back for review.</strong> This mark is stale' in page
    assert 'class="flash err">This mark is stale' not in page and 'class="flash info">This mark is stale' not in page


def test_the_queue_card_states_the_data_flows_before_the_buttons(admin):
    page = admin.get("/runs").text
    card = page.split("<h2>Queue a job</h2>")[1]
    assert card.index('href="/docs/data-flows"') < card.index('action="/jobs"')
