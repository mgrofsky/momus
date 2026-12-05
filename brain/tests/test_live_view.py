"""The live run view on the job page (/runs/<job_id>) and its own refresh (/runs/<job_id>/live)."""
import json
import os
import re

import pytest

import fixtures
from helpers import live_problems
from test_jobs import add_domain

REFRESH = 'hx-trigger="every 2s"'
LANES_FULL = ["scope", "recon:0-preflight", "recon:1-enumerate", "recon:2-resolve", "recon:3-probe", "recon:4-classify",
              "recon:5-fingerprint", "recon:6-portscan", "recon:7-tls", "recon:8-nuclei", "recon:9-manifest", "ingest",
              "snapshot", "report", "publish-report"]


def put(pub, jid, doc):
    with open(os.path.join(pub, "status", f"{jid}.json"), "w") as fh:
        json.dump(doc, fh)


def status(jid, state, lanes, **kw):
    doc = {"schema": "momus-status-v1", "job_id": jid, "type": "full", "state": state, "queued_at": "2030-01-05T00:00:00Z",
           "started_at": "2030-01-05T00:00:01Z", "updated_at": "2030-01-05T00:00:09Z", "counts": {}, "exit_codes": {},
           "progress": {"phases": lanes, "counts": {}}}
    doc.update(kw)
    return doc


def all_lanes(state, **extra):
    return [{"key": k, "state": state, **extra} for k in LANES_FULL]


def rows(page):
    """(data-state, data-figure) of each lane row."""
    return re.findall(r'<tr class="lane" data-state="([a-z]+)" data-figure="([a-z]+)" data-key="[a-z0-9:-]+">', page)


CASES = {
    "queued": status("job-q", "queued", all_lanes("waiting")),
    "running": fixtures.live_status("job-r"),
    "done": status("job-d", "done", all_lanes("done", started_at="2030-01-05T00:00:01Z", ended_at="2030-01-05T00:01:06Z")),
    "failed": status("job-f", "failed", [{"key": "scope", "state": "done", "started_at": "2030-01-05T00:00:01Z",
                                           "ended_at": "2030-01-05T00:00:02Z"},
                                          {"key": "recon:0-preflight", "state": "failed", "started_at": "2030-01-05T00:00:02Z",
                                           "ended_at": "2030-01-05T00:00:04Z"}]
                     + [{"key": k, "state": "skipped", "skip": "not-run"} for k in LANES_FULL[2:]]),
    "rejected": status("job-x", "rejected", [{"key": "scope", "state": "failed", "started_at": "2030-01-05T00:00:01Z",
                                              "ended_at": "2030-01-05T00:00:01Z"}]
                       + [{"key": k, "state": "skipped", "skip": "not-run"} for k in LANES_FULL[1:]], reason="approval refused"),
}


@pytest.mark.parametrize("state", list(CASES))
def test_page_and_fragment_for_each_job_state(admin, published, state):
    doc = CASES[state]
    jid = doc["job_id"]
    put(published, jid, doc)
    page = admin.get(f"/runs/{jid}").text
    frag = admin.get(f"/runs/{jid}/live")
    assert frag.status_code == 200
    for text in (page, frag.text):
        assert not live_problems(text)
        assert len(rows(text)) == len(doc["progress"]["phases"])
        assert (REFRESH in text) == (state in ("queued", "running"))   # the refresh stops once the job is final
        assert 'id="job-live"' in text
        assert (f'hx-get="/runs/{jid}/live"' in text) == (state in ("queued", "running"))
    assert '<p id="live-status" class="live-status" role="status" aria-live="polite">' in page
    assert '<script src="/static/live.js" defer></script>' in page
    assert page.index('id="job-live"') < page.index('<dl class="facts">')    # the live view sits above the facts
    assert ("<noscript>" in page) == (state in ("queued", "running"))
    assert '<button type="button" class="link live-motion" aria-pressed="false" hidden>Reduce motion</button>' in page


def test_lane_text_is_from_fixed_tables(admin, published):
    page = admin.get("/runs/live-1").text           # fixtures: a full job running recon:2-resolve with dnsx
    assert "Running: Resolve names, tool dnsx." in page
    assert '<span class="lane-state ls-running">running</span>' in page
    assert '<tr class="lane" data-state="running" data-figure="look" data-key="recon:2-resolve">' in page
    assert "Find host names" in page and "41 hosts found" in page
    assert "1 min 00 s" in page                     # the enumerate lane: 00:00:05 to 00:01:05
    assert fixtures.HOSTILE not in page and "momus-xss" not in page   # the hostile tool on a waiting lane is never shown
    frag = admin.get("/runs/full-2/live").text      # a status from a scanner before live progress: no lanes, no error
    assert "No progress was published for this job" in frag and REFRESH not in frag


def test_skipped_lanes_say_why(admin, published):
    lanes = all_lanes("done", started_at="2030-01-05T00:00:01Z", ended_at="2030-01-05T00:00:02Z")
    for x in lanes[7:10]:
        x.update(state="skipped", skip="inventory")
        del x["started_at"], x["ended_at"]
    put(published, "inv-9", status("inv-9", "done", lanes, type="inventory"))
    page = admin.get("/runs/inv-9").text
    assert page.count("an inventory runs no active checks") == 3
    assert "This job is done; the lanes below are a record of what ran." in page


def test_hostile_progress_never_reaches_the_page(admin, published):
    h = fixtures.HOSTILE
    doc = status("job-h", "running", [
        {"key": "scope", "state": "done", "started_at": h, "ended_at": "2030-01-05T00:00:02Z", "tool": h, "skip": h},
        {"key": h, "state": "running"}, {"key": "recon:0-preflight", "state": h},
        {"key": "recon:1-enumerate", "state": "running", "tool": h, "counts": {h: 1, "hosts_found": h}},
        {"key": "recon:6-portscan", "state": "skipped", "skip": h},
        {"key": "recon:8-nuclei", "state": "running", "tool": "nuclei", "counts": {"passes_done": 2, "passes_total": 10 ** 20}}])
    doc["progress"]["counts"] = {"hosts_found": h}
    doc["progress"]["domains"] = {h: {"hosts_found": 1}, "example.test": {"hosts_found": h, "hosts_resolved": 3}}
    put(published, "job-h", doc)
    for path in ("/runs/job-h", "/runs/job-h/live"):
        text = admin.get(path).text
        assert not live_problems(text)
        assert "momus-xss" not in text and "onerror" not in text
        assert [s for s, _ in rows(text)] == ["done", "running", "skipped", "running"]
        assert "the job ended before this phase" in text      # an unknown skip reason reads as "did not run"
        assert "pass 2 of 1000000000" in text


def test_domain_counts_show_only_the_brains_own_scope_domains(admin, published):
    page = admin.get("/runs/live-1").text
    assert "By domain" not in page                  # no domain in this brain's scope yet: nothing shown
    assert "2 domains in the scanner's progress are not in this scope and not shown." in page   # the third is not a name
    add_domain(admin, "example.test")
    page = admin.get("/runs/live-1").text
    assert "By domain" in page and '<td class="nowrap">example.test</td><td class="num">30</td><td class="num">22</td><td class="num">9</td>' in page
    assert "outside-scope.test" not in page
    assert "1 domain in the scanner's progress is not in this scope and not shown." in page


def test_omitted_domains_are_noted(admin, published):
    doc = fixtures.live_status("job-o")
    doc["progress"].pop("domains")
    doc["progress"]["domains_omitted"] = True
    put(published, "job-o", doc)
    assert "Per-domain counts were left out" in admin.get("/runs/job-o").text


def test_unknown_and_invalid_ids_and_signed_out_requests(admin, anon, published):
    assert admin.get("/runs/no-such-job/live").status_code == 404
    for bad in ("BAD", "a_b", "-x-", "x" * 70):
        assert admin.get(f"/runs/{bad}/live").status_code == 404, bad
    r = anon.get("/runs/live-1/live", headers={"HX-Request": "true"})
    assert r.status_code == 401 and "Running" not in r.text
    for path in ("/runs/live-1/live", "/runs/live-1"):
        r = anon.get(path)
        assert r.status_code == 303 and r.headers["location"].startswith("/login"), path


def test_runs_page_links_the_running_job_to_its_live_page(admin, published):
    runs = admin.get("/runs").text
    assert '<a href="/runs/live-1" id="job-phase-live-1">recon:2-resolve</a>' in runs   # the id keeps focus across a refresh
    assert 'href="/runs/full-2">' not in runs.replace('class="row-open" href="/runs/full-2"', "")   # finished: no phase link
    assert 'hx-trigger="every 5s"' in runs          # the Runs page's own poll stays as it was


def test_the_live_fragment_does_not_keep_a_session_alive():
    from app import web
    assert web.NO_TOUCH_RE.fullmatch("/runs/live-1/live")
    assert not web.NO_TOUCH_RE.fullmatch("/runs/live-1") and not web.NO_TOUCH_RE.fullmatch("/runs/live-1/live/x")


def test_no_list_or_api_carries_progress(admin, published):
    from app import published as P
    assert all("progress" not in st for st in P.all_status(published))
    assert P.job_status(published, "live-1")["progress"]["domains"]          # only the single-job read keeps it
    inv = fixtures.live_status("inv-live")
    inv.update(type="inventory", state="done", lab=False)
    put(published, "inv-live", inv)                                         # an approvable inventory with progress
    r = admin.get("/api/v1/runs")
    assert r.status_code == 200 and any(j["job_id"] == "live-1" for j in r.json()["jobs"])
    s = admin.get("/api/v1/scope")
    assert s.status_code == 200 and any(j["job_id"] == "inv-live" for j in s.json()["approvable"])
    for resp in (r, s):
        assert '"progress"' not in resp.text and "outside-scope.test" not in resp.text


def test_every_lane_key_and_skip_reason_has_its_words():
    from app import live, published as P
    assert set(live.LABELS) == set(P.PROGRESS_PHASE_KEYS) == set(live.FIGURES)
    assert set(live.SKIP_TEXT) == set(P.SKIP_REASONS)


def test_the_job_live_poll_does_not_keep_a_session_alive(admin, settings, published):
    from app import db as dbm
    from test_auth import _age_sessions
    _age_sessions(settings, minutes=10)
    conn = dbm.connect(settings.db_path)
    before = conn.execute("SELECT last_seen_at FROM sessions").fetchone()[0]
    assert admin.get("/runs/live-1/live", headers={"HX-Request": "true"}).status_code == 200
    assert conn.execute("SELECT last_seen_at FROM sessions").fetchone()[0] == before
    admin.get("/runs/live-1")
    assert conn.execute("SELECT last_seen_at FROM sessions").fetchone()[0] != before      # the page itself does
    conn.close()
    _age_sessions(settings, minutes=settings.session_idle_minutes + 1)
    assert admin.get("/runs/live-1/live", headers={"HX-Request": "true"}).status_code == 401


def test_the_now_panel_is_text_first_and_names_the_pose(admin, published):
    page = admin.get("/runs/live-1").text
    assert '<div class="now-panel"><span class="now-fig"></span><div class="now-text">' in page   # empty until the script draws
    assert '<p id="now-detail" class="note now-detail">41 hosts found</p>' in page
    frag = admin.get("/runs/live-1/live").text
    assert 'data-now-kind="look" data-now-pose="running" data-now-detail="41 hosts found"' in frag
    assert '<span class="lane-packets"></span>' in frag and frag.count('<span class="lane-packets">') == 1   # the running lane only
    for state, pose in (("done", "done"), ("failed", "failed"), ("rejected", "failed"), ("queued", "waiting")):
        doc = CASES[state]
        put(published, doc["job_id"], doc)
        text = admin.get(f"/runs/{doc['job_id']}/live").text
        assert f'data-now-pose="{pose}"' in text, state
    assert 'data-now-kind="look" data-now-pose="failed"' in admin.get("/runs/job-f/live").text   # the failed lane's figure


def test_failed_discovery_tool_runs_show_on_the_find_lane(admin, published):
    lanes = all_lanes("done", started_at="2030-01-05T00:00:01Z", ended_at="2030-01-05T00:00:02Z")
    lanes[2]["counts"] = {"hosts_found": 51, "sources_failed": 2}
    put(published, "src-1", status("src-1", "done", lanes))
    page = admin.get("/runs/src-1").text
    assert "51 hosts found, 2 discovery tool runs failed" in page
    lanes[2]["counts"] = {"hosts_found": 51, "sources_failed": 1}
    put(published, "src-2", status("src-2", "done", lanes))
    assert "51 hosts found, 1 discovery tool run failed" in admin.get("/runs/src-2").text
    lanes[2]["counts"] = {"hosts_found": 51, "sources_failed": 0}
    put(published, "src-3", status("src-3", "done", lanes))
    assert "discovery tool run" not in admin.get("/runs/src-3").text
