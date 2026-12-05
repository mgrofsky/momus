"""The activity strip on every signed-in page (base.html, partials/activity.html) and its own refresh (/activity/live):
present only while a job is active, fixed words and numbers only, answered 204 when nothing changed, never keeping a
session alive, and never sent to a signed-out visitor."""
import os
import re

import pytest

import fixtures
from app import db as dbm
from app import live
from conftest import Browser
from test_auth import _age_sessions
from test_jobs import add_domain, finish, finish_all
from test_live_view import LANES_FULL, put, status

PATH = "/activity/live"
HEADER = "X-Momus-Live"
HX = {"HX-Request": "true"}
ATTR = re.compile(r"""hx-headers='\{"X-Momus-Live": "([0-9a-f]{16})"\}'""")
PAGES = ("/", "/findings", "/assets", "/domains", "/runs", "/scope", "/schedules", "/version-watch", "/analyst", "/settings",
         "/audit", "/docs/data-flows")
REFRESHING = ("/", "/findings", "/assets", "/domains")


def strip(page):
    """The strip as a page draws it: from its opening tag to <main>."""
    start = page.index('<div class="activity" id="activity"')
    return page[start:page.index('<main id="main-content">', start)]


def part(text):
    """The refreshed element's opening tag (from a page or a poll's answer)."""
    return re.search(r'<div id="activity-live"[^>]*>', text).group(0)


def tag(text):
    m = ATTR.search(part(text))
    return m.group(1) if m else None


def poll(b, job=None, h=None):
    return b.get(PATH + (f"?job={job}" if job else ""), headers={**HX, **({HEADER: h} if h else {})})


def in_flight(settings, jid):
    """A job file in the jobs folder: jobs.in_flight reports the job while its status is not final."""
    with open(os.path.join(settings.jobs_dir, f"{jid}.json"), "w") as fh:
        fh.write("{}")


def running(settings, jid="live-1", jtype="full", lanes=None, **kw):
    doc = fixtures.live_status(jid)
    doc["type"] = jtype
    if lanes is not None:
        doc["progress"]["phases"] = lanes
    doc.update(kw)
    put(settings.published_dir, jid, doc)
    in_flight(settings, jid)
    return doc


def lanes_upto(n_done, running_key=None, **skips):
    """The full job's lanes: the first n_done done, then running_key running, the rest waiting; skips: key -> reason."""
    out = []
    for i, k in enumerate(LANES_FULL):
        if k in skips:
            out.append({"key": k, "state": "skipped", "skip": skips[k]})
        elif i < n_done:
            out.append({"key": k, "state": "done", "started_at": "2030-01-01T00:00:01Z", "ended_at": "2030-01-01T00:00:02Z"})
        elif k == running_key:
            out.append({"key": k, "state": "running", "started_at": "2030-01-01T00:00:02Z", "tool": "nmap" if k == "recon:6-portscan" else None})
        else:
            out.append({"key": k, "state": "waiting"})
    return out


# ---- absent, present, signed out
def test_absent_with_no_active_job(admin, published):
    for path in PAGES:
        s = strip(admin.get(path).text)
        assert 'data-job' not in s and "Open job" not in s, path
        assert '<p id="activity-status" class="activity-status" role="status" aria-live="polite"></p>' in s, path
        p = part(s)
        assert 'hx-get="/activity/live"' in p and 'hx-trigger="every 20s"' in p, path      # one slow poll, to learn of a start
    r = poll(admin)
    assert r.status_code == 200 and "data-job" not in r.text
    assert poll(admin, h=tag(r.text)).status_code == 204


@pytest.mark.parametrize("state", ["written", "queued", "running"])
def test_present_for_each_active_state(admin, settings, published, state):
    if state == "written":
        add_domain(admin)                      # queues a scope-sync: a job file and the brain's row, no status yet
        (f,) = os.listdir(settings.jobs_dir)
        jid = f[:-5]
    else:
        jid = "live-1"
        running(settings, state=state)
    for path in PAGES:
        page = admin.get(path).text
        s = strip(page)
        assert f'data-job="{jid}"' in s and f'href="/runs/{jid}" id="activity-open">Open job</a>' in s, (path, state)
        assert 'hx-trigger="every 4s"' in part(s)
        assert s.index("activity-status") < s.index('id="activity-live"')       # the status region is not the refreshed part
    words = {"written": "DNS proof check queued; the scanner has not picked it up yet.",
             "queued": "Full run queued; waiting for the scanner to start it.",
             "running": "Full run running: Resolve names, tool dnsx."}[state]
    assert f'role="status" aria-live="polite">{words}</p>' in admin.get("/").text
    assert f'data-status="{words}"' in poll(admin, jid).text


def test_signed_out_pages_send_nothing(anon, admin, settings, published):
    running(settings)
    for path in ("/login", "/bootstrap", "/no-such-page"):
        text = anon.get(path).text
        assert "hx-get" not in text and "hx-trigger" not in text and "activity" not in text, path
        assert "/static/live.js" not in text and "/static/poll.js" not in text, path
    err = admin.get("/runs/no-such-job")
    assert err.status_code == 404 and 'id="activity-live"' not in err.text      # an error page draws no strip


def test_the_page_and_its_first_poll_agree(admin, settings, published):
    running(settings)
    for path in PAGES:
        h = tag(admin.get(path).text)
        assert h and poll(admin, "live-1", h).status_code == 204, path        # the same bytes on every page


def test_only_the_data_pages_refresh_themselves(admin, settings, published):
    running(settings)
    for path in PAGES:
        refresh = 'data-refresh="auto"' in strip(admin.get(path).text)
        assert refresh == (path in REFRESHING), path
    key = re.search(r'href="/findings/([0-9a-f]+)"', admin.get("/findings").text).group(1)
    assert 'data-refresh="auto"' not in strip(admin.get(f"/findings/{key}").text)      # a finding's mark form


# ---- the words, by job type and phase
def note(text):
    return [n for n in re.findall(r'<span class="activity-note[^"]*">([^<]*)</span>', text)]


@pytest.mark.parametrize("jtype,lanes,want", [
    ("full", lanes_upto(4, "recon:3-probe"), [live.NOTE_SCAN]),
    ("recheck", lanes_upto(4, "recon:3-probe"), [live.NOTE_SCAN]),
    ("full", lanes_upto(6, "recon:5-fingerprint", **{"recon:6-portscan": "no-approval", "recon:7-tls": "no-approval",
                                                      "recon:8-nuclei": "no-approval"}), [live.NOTE_SCAN]),   # an old status file's skip reason
    ("inventory", lanes_upto(4, "recon:3-probe", **{"recon:6-portscan": "inventory", "recon:7-tls": "inventory",
                                                     "recon:8-nuclei": "inventory"}), [live.NOTE_INVENTORY]),
    ("full", lanes_upto(13, "report"), [live.NOTE_PUBLISHED_AUTO, live.NOTE_PUBLISHED]),
    ("version-watch", [{"key": "scope", "state": "done"}, {"key": "dns-proof", "state": "done"},
                       {"key": "version-watch", "state": "running", "started_at": "2030-01-01T00:00:02Z"}], [live.NOTE_OTHER["version-watch"]]),
    ("scope-sync", [{"key": "scope", "state": "done"}, {"key": "dns-proof", "state": "running", "tool": "dig"}],
     [live.NOTE_OTHER["scope-sync"]]),
    ("retention", [{"key": "scope", "state": "done"}, {"key": "retention", "state": "running"}], [live.NOTE_OTHER["retention"]]),
    ("update-templates", [{"key": "scope", "state": "done"}, {"key": "update-templates", "state": "running"}],
     [live.NOTE_OTHER["update-templates"]]),
    ("<b>odd</b>", [{"key": "scope", "state": "running"}], [live.NOTE_UNKNOWN]),
])
def test_the_sentence_by_job_type_and_phase(admin, settings, published, jtype, lanes, want):
    running(settings, jtype=jtype, lanes=lanes)
    text = poll(admin, "live-1").text
    assert note(text) == want, note(text)
    words = live.TYPE_WORDS.get(jtype, "Job")
    assert f'data-status="{words} running' in text
    assert "<b>odd</b>" not in text and "&lt;b&gt;" not in text                  # an unknown type is "Job", never its text


def test_the_phase_and_tool_come_from_the_fixed_tables(admin, settings, published):
    running(settings, lanes=lanes_upto(7, "recon:6-portscan"))
    text = poll(admin, "live-1").text
    assert 'data-status="Full run running: Port scan, tool nmap."' in text
    assert 'data-kind="knock" data-pose="running"' in text


def test_counts_and_elapsed(admin, settings, published, monkeypatch):
    import datetime as dt
    doc = running(settings)
    doc["progress"]["counts"] = {"hosts_found": 41, "hosts_resolved": 30, "hosts_answering": 9, "bursts_done": 3, "bursts_total": 8}
    put(settings.published_dir, "live-1", doc)
    now = dt.datetime(2030, 1, 1, 0, 3, 6, tzinfo=dt.timezone.utc)
    view = live.view
    monkeypatch.setattr(live, "view", lambda j, names, now_=None: view(j, names, now))
    text = poll(admin, "live-1").text
    assert '<span class="activity-counts">41 hosts found, 30 resolved, 9 answering, burst 3 of 8</span>' in text
    assert '<span class="activity-time">elapsed <span class="activity-elapsed" data-elapsed="185">3 min 05 s</span></span>' in text
    page = admin.get("/").text
    assert "3 min 05 s" in strip(page)                                            # plain text with the page, for no scripts


# ---- 204 and 200
def test_204_when_unchanged_and_200_when_the_phase_changes(admin, settings, published):
    running(settings, lanes=lanes_upto(4, "recon:3-probe"))
    h = tag(poll(admin, "live-1").text)
    r = poll(admin, "live-1", h)
    assert r.status_code == 204 and r.content == b""
    running(settings, lanes=lanes_upto(5, "recon:4-classify"))
    r = poll(admin, "live-1", h)
    assert r.status_code == 200 and tag(r.text) != h and 'data-status="Full run running: Classify hosts."' in r.text
    assert poll(admin, "live-1", tag(r.text)).status_code == 204


def test_the_clock_alone_is_no_change(admin, settings, published, monkeypatch):
    import datetime as dt
    running(settings)
    clock = {"now": dt.datetime(2030, 1, 1, 0, 3, 6, tzinfo=dt.timezone.utc)}
    view = live.view
    monkeypatch.setattr(live, "view", lambda j, names, now=None: view(j, names, clock["now"]))
    h = tag(poll(admin, "live-1").text)
    clock["now"] += dt.timedelta(seconds=9)
    assert poll(admin, "live-1", h).status_code == 204


# ---- the end of a job
def test_the_watched_job_is_shown_ended_and_then_stays_still(admin, settings, published):
    running(settings, lanes=lanes_upto(13, "report"))
    h = tag(poll(admin, "live-1").text)
    doc = status("live-1", "done", [dict(x, state="done") for x in lanes_upto(15)], ended_at="2030-01-01T00:09:00Z")
    put(settings.published_dir, "live-1", doc)
    r = poll(admin, "live-1", h)
    assert r.status_code == 200
    p = part(r.text)
    assert 'data-ended="yes"' in p and 'data-scan="yes"' in p and 'hx-trigger="every 20s"' in p
    assert 'data-status="Full run ended: done."' in p
    assert note(r.text) == [live.NOTE_ENDED_AUTO, live.NOTE_ENDED]
    assert '<a href="" class="when-manual" id="activity-reload">Reload</a>' in r.text
    assert "data-elapsed" not in r.text
    assert poll(admin, "live-1", tag(r.text)).status_code == 204                   # the ended state is stable: no loop
    assert "data-job" not in strip(admin.get("/").text)                             # a page drawn now has no strip


def test_a_failed_scan_that_published_nothing_says_so(admin, settings, published):
    running(settings)
    put(settings.published_dir, "live-1", status("live-1", "failed", lanes_upto(3)[:3] + [{"key": "recon:2-resolve", "state": "failed"}]))
    text = poll(admin, "live-1").text
    assert 'data-status="Full run ended: failed."' in text and note(text) == [live.NOTE_ENDED_NOTHING]
    assert "activity-reload" not in text


def test_a_second_job_right_after_the_first(admin, settings, published):
    running(settings)
    finish(settings, "live-1", "done", "full")
    running(settings, jid="zz-next", jtype="version-watch", state="queued", lanes=[])
    r = poll(admin, "live-1")
    p = part(r.text)
    assert 'data-job="zz-next"' in p and 'data-ended="no"' in p and 'hx-trigger="every 4s"' in p
    assert "Version watch queued" in r.text
    finish(settings, "zz-next", "done", "version-watch")
    r = poll(admin, "zz-next")
    assert 'data-ended="yes"' in part(r.text) and 'data-scan="no"' in part(r.text)
    assert note(r.text) == [live.NOTE_ENDED_OTHER] and "activity-reload" not in r.text


def test_a_watched_job_stays_while_it_is_active(admin, settings, published):
    running(settings, jid="aa-first")
    running(settings, jid="zz-second", state="queued")
    assert 'data-job="aa-first"' in part(poll(admin, "aa-first").text)


@pytest.mark.parametrize("bad", ["BAD", "a_b", "-x-", "x" * 70, "../live-1", "too-many-job-files", "no-such-job"])
def test_a_bad_or_unknown_watched_job_is_ignored(admin, settings, published, bad):
    r = admin.get(PATH, params={"job": bad}, headers=HX)
    assert r.status_code == 200 and "data-job" not in r.text
    running(settings)
    r = admin.get(PATH, params={"job": bad}, headers=HX)
    assert 'data-job="live-1"' in r.text


def test_an_unrecognized_job_in_flight_draws_no_strip(admin, settings, published):
    for name in ("too-many-job-files", "unrecognized-job"):
        in_flight(settings, name)
        assert "data-job" not in strip(admin.get("/").text)
        os.unlink(os.path.join(settings.jobs_dir, f"{name}.json"))


# ---- hostile status values
def test_hostile_status_values_never_reach_the_strip(admin, settings, published):
    h = fixtures.HOSTILE
    add_domain(admin, "example.test")          # a scope domain the job page would show by name
    finish_all(settings)
    doc = running(settings)
    doc.update(type=h, phase=h, reason=h)
    doc["progress"]["phases"][3]["tool"] = h
    doc["progress"]["counts"] = {"hosts_found": h, h: 3}
    put(settings.published_dir, "live-1", doc)
    for text in (poll(admin, "live-1").text, strip(admin.get("/").text), strip(admin.get("/findings").text)):
        assert "momus-xss" not in text and "onerror" not in text and "javascript:" not in text
        assert "example.test" not in text and "outside-scope.test" not in text       # no host or domain name
        assert 'data-status="Job running: Resolve names."' in text                   # the unknown tool is left out
        assert "hosts found" not in text


# ---- sessions
def test_the_poll_does_not_keep_a_session_alive(admin, settings, published):
    from app import web
    assert PATH in web.NO_TOUCH_PATHS
    running(settings)
    h = tag(poll(admin, "live-1").text)
    _age_sessions(settings, minutes=10)
    conn = dbm.connect(settings.db_path)
    before = conn.execute("SELECT last_seen_at FROM sessions").fetchone()[0]
    assert poll(admin, "live-1").status_code == 200 and poll(admin, "live-1", h).status_code == 204
    assert conn.execute("SELECT last_seen_at FROM sessions").fetchone()[0] == before
    admin.get("/")
    assert conn.execute("SELECT last_seen_at FROM sessions").fetchone()[0] != before
    conn.close()


LIVE_PARTS = (PATH, f"{PATH}?job=live-1", "/runs/live", "/scope/live", "/analyst/live", "/runs/live-1/live")


@pytest.mark.parametrize("path", LIVE_PARTS)
def test_an_ended_session_ends_every_live_part_in_a_move_to_sign_in(admin, anon, settings, published, path):
    """htmx follows HX-Redirect with a full-page move (location.href) before any swap, so no sign-in page is ever
    swapped into a refreshed part; a 401 is never swapped either (htmx's responseHandling)."""
    running(settings)
    for b in (anon, admin):
        if b is admin:
            _age_sessions(settings, minutes=settings.session_idle_minutes + 1)
        r = b.get(path, headers=HX)
        assert r.status_code == 401 and r.headers.get("hx-redirect") == "/login", (path, r.status_code)
        assert r.text == "Sign in first." and "<form" not in r.text
        r = b.get(path)
        assert r.status_code == 303 and r.headers["location"].startswith("/login")


def test_a_missing_cookie_ends_the_poll_the_same_way(app, settings, published):
    running(settings)
    b = Browser(app)
    r = b.get(PATH, headers=HX)
    assert r.status_code == 401 and r.headers.get("hx-redirect") == "/login"


def test_the_page_scripts_handle_the_strip():
    """live.js draws the strip (no second drawing code) and refreshes a data page once per job; poll.js skips the
    strip's poll while the tab is hidden."""
    here = os.path.join(os.path.dirname(live.__file__), "static")
    with open(os.path.join(here, "live.js")) as fh:
        js = fh.read()
    with open(os.path.join(here, "poll.js")) as fh:
        poll_js = fh.read()
    assert js.count("function build(") == 1 and "drawStrip" in js and "refreshed.has(shown.id)" in js
    assert "select: '#main-content'" in js and "location.reload" not in js
    assert "document.hidden && elt && elt.id === 'activity-live'" in poll_js
