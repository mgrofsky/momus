"""A poll that finds nothing changed changes nothing on screen. Every polled fragment (a job's live lanes, the
Runs page's Jobs list, the Scope page's domains, the analyst's status) carries a short hash of its own content in an
hx-headers attribute; the poll sends it back in the X-Momus-Live request header, and the brain answers 204 No Content
(htmx does not swap) when the fragment it would send has the same hash. The value is accepted only in the exact form
the brain emits, is never echoed or logged, and a 204 keeps the polled paths' no-touch session rule."""
import datetime as dt
import json
import os
import re

import pytest

import fixtures
from app import db as dbm
from app import live
from conftest import Browser
from test_auth import _age_sessions
from test_jobs import add_domain, finish_all, write_scope_status
from test_live_view import put

HEADER = "X-Momus-Live"
ATTR = re.compile(r"""hx-headers='\{"X-Momus-Live": "([0-9a-f]{16})"\}'""")
HX = {"HX-Request": "true"}


def tag(text):
    """The hash in the fragment's hx-headers attribute (None when there is none). The activity strip's own refreshed
    part, on every signed-in page, is left out (test_activity_strip.py covers it)."""
    m = ATTR.findall(re.sub(r'<div id="activity-live"[^>]*>', "", text))
    assert len(m) <= 1, m
    return m[0] if m else None


def poll(b, path, h=None):
    return b.get(path, headers={**HX, **({HEADER: h} if h is not None else {})})


def running_analyst(settings, steps=1):
    conn = dbm.connect(settings.db_path)
    conn.execute("INSERT INTO agent_runs(started_at, trigger, status, kind, steps) VALUES (?, 'user', 'running', 'chat', ?)",
                 (dbm.iso(), steps))
    conn.commit()
    conn.close()


def step_analyst(settings):
    conn = dbm.connect(settings.db_path)
    conn.execute("UPDATE agent_runs SET steps = steps + 1 WHERE status='running'")
    conn.commit()
    conn.close()


def next_phase(settings):
    doc = fixtures.live_status("live-1")
    lanes = doc["progress"]["phases"]
    lanes[3].update(state="done", ended_at="2030-01-01T00:01:20Z")
    lanes[4].update(state="running", started_at="2030-01-01T00:01:20Z", tool="httpx")
    doc["phase"] = "recon:3-probe"
    put(settings.published_dir, "live-1", doc)


def new_job(settings):
    doc = fixtures.live_status("zz-new", state="queued")
    doc["queued_at"] = "2030-01-09T00:00:00Z"
    put(settings.published_dir, "zz-new", doc)


def scope_waiting(admin, settings):
    add_domain(admin)


def scope_published(settings):
    finish_all(settings)
    write_scope_status(settings)


# (fragment path, the page that includes it, how to make it poll, how to change what it shows)
ROUTES = {
    "job": ("/runs/live-1/live", "/runs/live-1", lambda a, s: None, lambda a, s: next_phase(s)),
    "jobs": ("/runs/live", "/runs", lambda a, s: None, lambda a, s: new_job(s)),
    "scope": ("/scope/live", "/scope", scope_waiting, lambda a, s: scope_published(s)),
    "analyst": ("/analyst/live", "/analyst", lambda a, s: running_analyst(s), lambda a, s: step_analyst(s)),
}


@pytest.fixture(params=list(ROUTES))
def route(request, admin, settings, published):
    path, page, setup, change = ROUTES[request.param]
    setup(admin, settings)
    return request.param, path, page, change


def test_fragment_carries_its_hash_and_the_page_carries_the_same_one(admin, route):
    _, path, page, _ = route
    r = poll(admin, path)
    assert r.status_code == 200
    h = tag(r.text)
    assert h, r.text[:400]
    assert tag(admin.get(page).text) == h          # the first poll after a page load already answers 204


def test_unchanged_poll_answers_204_with_an_empty_body(admin, route):
    _, path, _, _ = route
    h = tag(poll(admin, path).text)
    r = poll(admin, path, h)
    assert r.status_code == 204 and r.content == b""
    assert r.headers["cache-control"] == "no-store"
    assert h not in str(r.headers).lower()          # never echoed
    again = poll(admin, path, h)
    assert again.status_code == 204                  # stable while nothing changes


def test_changed_state_answers_200_with_a_new_hash(admin, settings, route):
    _, path, _, change = route
    h = tag(poll(admin, path).text)
    change(admin, settings)
    r = poll(admin, path, h)
    assert r.status_code == 200
    h2 = tag(r.text)
    assert r.headers["cache-control"] == "no-store"
    if h2 is not None:                                # the scope list stops polling once the record is published
        assert h2 != h
        assert poll(admin, path, h2).status_code == 204


def test_malformed_or_wrong_hash_answers_200(admin, route):
    _, path, _, _ = route
    h = tag(poll(admin, path).text)
    other = "0123456789abcdef" if h != "0123456789abcdef" else "fedcba9876543210"
    for bad in ("", h.upper(), h + "0", h[:-1], "x" * 16, "g" * 16, h + "," + h, "z" * 5000, other, "0x" + h[2:]):
        if bad == h:                                 # h.upper() of an all-digit hash is the hash itself
            continue
        r = poll(admin, path, bad)
        assert r.status_code == 200 and tag(r.text) == h, bad[:40]
    r = poll(admin, path, "deadbeefdeadbeef0")
    assert r.status_code == 200 and "deadbeef" not in r.text and "deadbeef" not in str(r.headers)    # never echoed


def test_the_hash_is_read_from_the_header_only(admin, route):
    _, path, _, _ = route
    h = tag(poll(admin, path).text)
    sep = "&" if "?" in path else "?"
    assert admin.get(f"{path}{sep}live={h}", headers=HX).status_code == 200


def test_signed_out_poll_is_refused_as_before(admin, anon, route):
    _, path, _, _ = route
    h = tag(poll(admin, path).text)
    r = poll(anon, path, h)
    assert r.status_code == 401 and r.headers.get("hx-redirect") == "/login" and h not in r.text
    r = anon.get(path, headers={HEADER: h})
    assert r.status_code == 303 and r.headers["location"].startswith("/login")


def test_a_204_does_not_keep_the_session_alive(admin, settings, route):
    _, path, page, _ = route
    h = tag(poll(admin, path).text)
    _age_sessions(settings, minutes=10)
    conn = dbm.connect(settings.db_path)
    before = conn.execute("SELECT last_seen_at FROM sessions").fetchone()[0]
    assert poll(admin, path, h).status_code == 204
    assert conn.execute("SELECT last_seen_at FROM sessions").fetchone()[0] == before
    admin.get(page)
    assert conn.execute("SELECT last_seen_at FROM sessions").fetchone()[0] != before      # a real page view does
    conn.close()
    _age_sessions(settings, minutes=settings.session_idle_minutes + 1)
    assert poll(admin, path, h).status_code == 401


def test_the_hash_is_in_no_log_line_and_no_audit_entry(admin, settings, route, capsys, caplog):
    _, path, _, change = route
    h = tag(poll(admin, path).text)
    poll(admin, path, h)
    poll(admin, path, h + "0")
    change(admin, settings)
    h2 = tag(poll(admin, path, h).text)
    out = capsys.readouterr()
    logged = out.out + out.err + caplog.text
    conn = dbm.connect(settings.db_path)
    audit = json.dumps([list(r) for r in conn.execute("SELECT * FROM audit_log").fetchall()])
    conn.close()
    for v in filter(None, (h, h2)):
        assert v not in logged and v not in audit


def test_one_helper_serves_every_fragment():
    """A fifth fragment gets the same answer in one line: pages.render_live."""
    from app import pages
    from app.analyst import web as analyst_web
    import inspect
    for mod in (pages, analyst_web):
        src = inspect.getsource(mod)
        for name in ("partials/job_live.html", "partials/jobs_table.html", "partials/scope_domains_live.html", "partials/analyst_live.html"):
            for line in src.splitlines():
                if f'"{name}"' in line and "render(" in line:
                    assert "render_live(" in line or "live_hash(" in line, line


def test_a_final_job_page_has_no_polling_and_no_hash(admin, published):
    doc = fixtures.live_status("job-done", state="done")
    for x in doc["progress"]["phases"]:
        x.update(state="done", started_at="2030-01-01T00:00:01Z", ended_at="2030-01-01T00:00:02Z")
    put(published, "job-done", doc)
    for path in ("/runs/job-done", "/runs/job-done/live"):
        text = admin.get(path).text
        assert "hx-trigger" not in text.split('id="job-live"')[1].split(">")[0]
        assert tag(text) is None


# ---- the elapsed time: shown as the value at render, ticked by the script, and not part of the hash
def _running_now(published, seconds):
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    doc = fixtures.live_status("job-t")
    lanes = doc["progress"]["phases"]
    start = (now - dt.timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")
    doc["started_at"] = start
    lanes[3]["started_at"] = start
    put(published, "job-t", doc)
    return now


def test_the_elapsed_time_moves_without_changing_the_hash(admin, published, monkeypatch):
    now = _running_now(published, 125)
    view = live.view
    clock = {"now": now}
    monkeypatch.setattr(live, "view", lambda j, names, now=None: view(j, names, now=clock["now"]))
    first = poll(admin, "/runs/job-t/live")
    h = tag(first.text)
    assert '<span class="lane-elapsed" data-elapsed="125">2 min 05 s</span>' in first.text        # readable without scripts
    assert 'data-now-elapsed="125"' in first.text
    page = admin.get("/runs/job-t").text
    assert "elapsed 2 min 05 s" in page                                                             # the now panel's text at load
    clock["now"] = now + dt.timedelta(seconds=7)
    later = poll(admin, "/runs/job-t/live")
    assert '<span class="lane-elapsed" data-elapsed="132">2 min 12 s</span>' in later.text
    assert tag(later.text) == h                                                                     # the clock alone is no change
    assert poll(admin, "/runs/job-t/live", h).status_code == 204


def test_duration_words_match_the_script():
    """live.js formats the ticking time with the same rule as live.duration (checked here on the boundaries)."""
    for s, words in ((0, "0 s"), (59, "59 s"), (60, "1 min 00 s"), (3599, "59 min 59 s"), (3600, "1 h 00 min"), (7322, "2 h 02 min")):
        assert live.words(s) == words
    with open(os.path.join(os.path.dirname(live.__file__), "static", "live.js")) as fh:
        js = fh.read()
    assert "`${s} s`" in js and "`${Math.floor(s / 60)} min ${pad(s % 60)} s`" in js and "`${Math.floor(s / 3600)} h ${pad(Math.floor(s % 3600 / 60))} min`" in js
