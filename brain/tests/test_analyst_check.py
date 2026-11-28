"""Check connection on the Settings page: one request with the configured provider, reported as one fixed sentence.
Each result from a stub provider; one check at a time and at most one every 10 seconds; one audit entry per check made;
nothing from the provider's answer on the page, in the log or in the audit entry; lab mode refuses a real provider
and the mock provider answers; a signed-in person and the anti-forgery token are required."""
import dataclasses
import re

import pytest

import fixtures
from analyst_helpers import app_db, lab_settings
from app.analyst import check
from app.llm import base, factory
from app.web import create_app
from conftest import ORIGIN, Browser, PASSWORD, bootstrap_token

LEAK = "PROVIDER-TEXT-THAT-MUST-NOT-SHOW"


def signed_in(app, settings):
    b = Browser(app)
    tok = bootstrap_token(settings)
    pre = b.pre_token("/bootstrap")
    assert b.c.post("/bootstrap", data={"token": tok, "username": "admin", "password": PASSWORD, "password2": PASSWORD,
                                        "owner_rule": "yes", "csrf": pre}, headers={"Origin": ORIGIN}).status_code == 303
    b.refresh_csrf()
    return b


@pytest.fixture
def lab(tmp_path, capsys):
    s = lab_settings(tmp_path)
    fixtures.build_published(s.published_dir, hostile=False)
    app = create_app(s, start_background=False)
    return s, app, signed_in(app, s)


def said(resp):
    from app import flash
    from urllib.parse import parse_qs, urlsplit
    q = {k: v[0] for k, v in parse_qs(urlsplit(resp.headers["location"]).query).items()}
    return flash.render(q.get("msg") or q.get("err"), q)


def reset_interval(s):
    db = app_db(s)
    db.execute("DELETE FROM settings WHERE key=?", (check.LAST_KEY,))


class Stub:
    def __init__(self, outcome):
        self.outcome, self.timeout_seconds, self.calls = outcome, 30, 0

    def check_model(self):
        self.calls += 1
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        return LEAK


def failed(cls, status=None):
    e = cls()
    e.http_status = status
    return e


CASES = [
    (None, "ok"), (failed(base.AuthError, 401), "auth"), (failed(base.AuthError, 403), "access"), (base.NoAccess(), "access"),
    (base.BadModel(), "model"), (base.RateLimited(), "rate"), (base.Timeout(), "timeout"), (base.Unavailable(), "connect"),
    (base.RequestRejected(), "rejected"), (base.BadResponse(), "connect"), (base.NotConfigured(LEAK), "not-configured"),
    (RuntimeError(LEAK), "connect"),
]


@pytest.mark.parametrize("outcome,code", CASES)
def test_each_result_is_one_fixed_sentence_with_nothing_from_the_provider(lab, monkeypatch, outcome, code, capsys):
    s, app, b = lab
    stub = Stub(outcome)
    monkeypatch.setattr(factory, "build", lambda _s: stub)
    r = b.post("/settings/analyst/check")
    assert r.status_code == 303 and stub.calls == 1
    assert said(r) == check.RESULTS[code]
    page = b.get(r.headers["location"]).text
    assert check.RESULTS[code] in page and LEAK not in page
    a = app_db(s).execute("SELECT actor, target, detail FROM audit_log WHERE action='analyst-check'").fetchall()
    assert [tuple(x) for x in a] == [("admin", "mock", f"result {code}")]
    assert LEAK not in capsys.readouterr().out


def test_the_lab_mock_provider_answers_without_sending_anything(lab):
    s, app, b = lab
    r = b.post("/settings/analyst/check")
    assert said(r) == check.RESULTS["ok"] and "msg=" in r.headers["location"]


def test_at_most_one_check_every_ten_seconds(lab, monkeypatch):
    s, app, b = lab
    stub = Stub(None)
    monkeypatch.setattr(factory, "build", lambda _s: stub)
    assert said(b.post("/settings/analyst/check")) == check.RESULTS["ok"]
    r = b.post("/settings/analyst/check")
    assert said(r) == check.E_TOO_SOON and stub.calls == 1
    assert app_db(s).execute("SELECT COUNT(*) FROM audit_log WHERE action='analyst-check'").fetchone()[0] == 1
    db = app_db(s)
    db.execute("UPDATE settings SET value=? WHERE key=?", (repr(float(db.execute("SELECT value FROM settings WHERE key=?",
                                                                               (check.LAST_KEY,)).fetchone()[0]) - 11), check.LAST_KEY))
    assert said(b.post("/settings/analyst/check")) == check.RESULTS["ok"] and stub.calls == 2


def test_one_check_at_a_time(lab, monkeypatch):
    s, app, b = lab
    assert check._lock.acquire(blocking=False)
    try:
        r = b.post("/settings/analyst/check")
        assert said(r) == check.E_BUSY
    finally:
        check._lock.release()
    assert app_db(s).execute("SELECT COUNT(*) FROM audit_log WHERE action='analyst-check'").fetchone()[0] == 0


def test_a_real_provider_in_lab_mode_is_refused_and_nothing_is_built(tmp_path, capsys, monkeypatch):
    s = lab_settings(tmp_path, provider="openai", analyst_model="m")
    fixtures.build_published(s.published_dir, hostile=False)
    app = create_app(s, start_background=False)
    b = signed_in(app, s)
    monkeypatch.setattr(factory, "build", lambda _s: (_ for _ in ()).throw(AssertionError("built")))
    r = b.post("/settings/analyst/check")
    assert said(r) == check.RESULTS["not-configured"]
    assert app_db(s).execute("SELECT detail FROM audit_log WHERE action='analyst-check'").fetchone()[0] == "result not-configured"


def test_a_check_that_hangs_ends_as_a_timeout(lab, monkeypatch):
    import threading
    s, app, b = lab
    gate = threading.Event()

    class Slow(Stub):
        def check_model(self):
            gate.wait(30)
            return "late"
    slow = Slow(None)
    monkeypatch.setattr(factory, "build", lambda _s: slow)
    monkeypatch.setattr(check, "TIMEOUT", 1)
    monkeypatch.setattr(base, "DEADLINE_GRACE_SECONDS", 0)
    try:
        assert said(b.post("/settings/analyst/check")) == check.RESULTS["timeout"]
    finally:
        gate.set()


def test_signed_out_and_missing_token_are_refused(lab):
    s, app, b = lab
    assert b.post("/settings/analyst/check", csrf=False).status_code == 403
    anon = Browser(app)
    r = anon.c.post("/settings/analyst/check", headers={"Origin": ORIGIN})
    assert r.status_code in (303, 401, 403) and "/login" in r.headers.get("location", "/login")
    assert app_db(s).execute("SELECT COUNT(*) FROM audit_log WHERE action='analyst-check'").fetchone()[0] == 0


def test_the_settings_page_shows_the_button_the_note_and_the_table(lab):
    s, app, b = lab
    t = b.get("/settings").text
    form = re.search(r'<form method="post" action="/settings/analyst/check".*?</form>', t, re.S).group(0)
    assert 'name="csrf"' in form and "Check connection" in form and "no scan data" in form
    assert '<dd id="analyst-ready">yes</dd>' in t
    for name, doc in (("Anthropic", "anthropic"), ("OpenAI", "openai"), ("Gemini API", "gemini-api"), ("Amazon Bedrock", "amazon-bedrock"),
                      ("Vertex AI", "vertex-ai")):
        assert f'<a href="/docs/analyst#{doc}">{name}</a>' in t
    assert "MOMUS_ANALYST_CREDENTIALS_FILE" in t and "MOMUS_ANALYST_PROJECT" in t and "<code>oauth2.googleapis.com</code>" in t


def test_the_settings_page_names_the_one_missing_setting(tmp_path, capsys):
    from conftest import make_settings
    s = make_settings(tmp_path, analyst_provider="vertex", analyst_model="gemini-test-model", analyst_region="europe-west4")
    fixtures.build_published(s.published_dir, hostile=False)
    app = create_app(s, start_background=False)
    b = signed_in(app, s)
    t = b.get("/settings").text
    from app.llm import vertex_client
    assert f'<dd id="analyst-ready">no: {vertex_client.E_NO_PROJECT}</dd>' in t
    s2 = dataclasses.replace(s, analyst_project="example-project")
    assert factory.problem(s2) == vertex_client.E_NO_KEY_FILE


def test_every_result_sentence_has_a_status_line_entry():
    from app import flash
    for text in list(check.RESULTS.values()) + [check.E_BUSY, check.E_TOO_SOON]:
        assert flash.encode(text)[0] not in ("done", "refused"), text
