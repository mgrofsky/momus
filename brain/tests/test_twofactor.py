"""Two-step sign-in (app/twofactor.py, app/keys.py, the pages in app/pages.py and the gate in app/web.py)."""
import datetime as dt
import io
import os
import re
import sqlite3
import threading

import pytest
from fastapi.testclient import TestClient

from app import auth, db as dbm, keys, totp, twofactor
from app.web import ENROL_PATHS, StartupRefused, create_app
from conftest import ORIGIN, PASSWORD, Browser, bootstrap_token, make_settings
from helpers import PUBLIC, routes
from test_qr import decode as qr_decode

OTHER_PASSWORD = "another long password"


class Clock:
    def __init__(self):
        self.t = dbm.now()

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += dt.timedelta(seconds=seconds)

    @property
    def ts(self):
        return int(self.t.timestamp())


@pytest.fixture
def clock(monkeypatch):
    c = Clock()
    monkeypatch.setattr(twofactor, "now", c)
    return c


def db(settings):
    return dbm.connect(settings.db_path)


def enrol(b, clock):
    r = b.post("/settings/totp/start", {"password": PASSWORD})
    assert r.status_code == 303 and r.headers["location"] == "/settings/totp", r.text
    page = b.get("/settings/totp").text
    key = re.search(r'<code class="totp-key">([A-Z2-7 ]+)</code>', page).group(1).replace(" ", "")
    secret = totp.from_b32(key)
    r = b.post("/settings/totp/confirm", {"code": totp.code_at(secret, clock.ts)})
    assert r.status_code == 200, r.text
    codes = re.findall(r"<li><code>([0-9a-z]{5}-[0-9a-z]{5})</code></li>", r.text)
    assert len(codes) == 10
    return secret, codes


def password_step(b, username="admin", password=PASSWORD, nxt="/"):
    pre = b.pre_token("/login")
    return b.c.post("/login", data={"username": username, "password": password, "csrf": pre, "next": nxt},
                    headers={"Origin": ORIGIN})


def code_step(b, code, origin=ORIGIN, csrf=True):
    data = {"code": code}
    if csrf:
        data["csrf"] = b.c.cookies.get("momus_pre")
    return b.c.post("/login/code", data=data, headers={"Origin": origin} if origin else {})


def sign_in(app, clock, secret, username="admin", password=PASSWORD):
    """A new browser signed in with both steps (the code for the next step: the current one may be used)."""
    b = Browser(app)
    r = password_step(b, username, password)
    assert r.status_code == 303 and r.headers["location"] == "/login/code"
    clock.advance(30)
    r = code_step(b, totp.code_at(secret, clock.ts))
    assert r.status_code == 303, r.text
    b.refresh_csrf()
    return b


def audit_rows(settings, action=None):
    with db(settings) as c:
        rows = c.execute("SELECT actor, action, target, detail FROM audit_log WHERE ? IS NULL OR action=? ORDER BY id",
                         (action, action))
        return [dict(r) for r in rows]


def no_page(text):
    return "Enter your code" in text


# ---------------------------------------------------------------- the code step
def test_password_step_creates_no_session_and_sets_a_scoped_pending_cookie(app, admin, settings, clock):
    secret, _ = enrol(admin, clock)
    b = Browser(app)
    r = password_step(b)
    assert r.status_code == 303 and r.headers["location"] == "/login/code"
    cookies = [h for h in r.headers.get_list("set-cookie")]
    pending = [h for h in cookies if h.startswith("momus_signin=")]
    assert len(pending) == 1
    attrs = pending[0].lower()
    assert "httponly" in attrs and "samesite=strict" in attrs and "path=/login/code" in attrs and "max-age=300" in attrs
    assert not any(h.startswith("momus_session=") for h in cookies)
    assert b.get("/api/v1/me").status_code == 401
    with db(settings) as c:
        row = c.execute("SELECT * FROM signin_pending").fetchone()
        tok = b.c.cookies.get("momus_signin")
        assert row["token_hash"] == auth.token_hash(tok) and row["purpose"] == "totp-code" and tok not in row["token_hash"]
    assert [a["action"] for a in audit_rows(settings)][-1] == "login-password"


def test_code_step_creates_the_session_and_deletes_the_pending_token(app, admin, settings, clock):
    secret, _ = enrol(admin, clock)
    b = Browser(app)
    password_step(b, nxt="/findings")
    clock.advance(30)
    r = code_step(b, totp.code_at(secret, clock.ts))
    assert r.status_code == 303 and r.headers["location"] == "/findings"
    set_cookies = r.headers.get_list("set-cookie")
    assert any(h.startswith("momus_session=") and "httponly" in h.lower() and "samesite=strict" in h.lower() for h in set_cookies)
    b.refresh_csrf()
    assert b.get("/api/v1/me").json()["username"] == "admin"
    with db(settings) as c:
        assert c.execute("SELECT COUNT(*) FROM signin_pending").fetchone()[0] == 0
    last = audit_rows(settings, "login")[-1]
    assert last["detail"] == "password and a TOTP code"


def test_wrong_code_keeps_the_pending_token_until_five_tries(app, admin, settings, clock):
    secret, _ = enrol(admin, clock)
    b = Browser(app)
    password_step(b)
    clock.advance(30)
    good = totp.code_at(secret, clock.ts)
    bad = "000000" if good != "000000" else "111111"
    for _ in range(4):
        r = code_step(b, bad)
        assert r.status_code == 400 and twofactor.E_CODE_STEP in r.text
    assert code_step(b, good).status_code == 303           # the fifth try, right


def test_pending_token_is_void_after_five_wrong_codes(app, admin, settings, clock):
    secret, _ = enrol(admin, clock)
    b = Browser(app)
    password_step(b)
    clock.advance(30)
    good = totp.code_at(secret, clock.ts)
    bad = "000000" if good != "000000" else "111111"
    for _ in range(5):
        assert code_step(b, bad).status_code == 400
    with db(settings) as c:
        assert c.execute("SELECT COUNT(*) FROM signin_pending").fetchone()[0] == 0
    r = code_step(b, good)
    assert r.status_code in (400, 429)
    assert "voided after 5 codes" in audit_rows(settings, "login-code-failed")[-1]["detail"]


def test_pending_token_expires_after_five_minutes(app, admin, settings, clock):
    secret, _ = enrol(admin, clock)
    b = Browser(app)
    password_step(b)
    clock.advance(5 * 60)
    r = code_step(b, totp.code_at(secret, clock.ts))
    assert r.status_code == 400 and twofactor.E_CODE_STEP in r.text
    assert b.get("/api/v1/me").status_code == 401


def test_pending_token_just_inside_its_lifetime_works(app, admin, settings, clock):
    secret, _ = enrol(admin, clock)
    b = Browser(app)
    password_step(b)
    clock.advance(5 * 60 - 1)
    assert code_step(b, totp.code_at(secret, clock.ts)).status_code == 303


def test_replayed_code_at_sign_in_is_refused(app, admin, settings, clock):
    secret, _ = enrol(admin, clock)
    clock.advance(30)
    code = totp.code_at(secret, clock.ts)
    b1 = Browser(app)
    password_step(b1)
    assert code_step(b1, code).status_code == 303
    b2 = Browser(app)
    password_step(b2)
    assert code_step(b2, code).status_code == 400                  # same code, same step
    clock.advance(-30)
    assert code_step(b2, totp.code_at(secret, clock.ts)).status_code == 400   # an earlier step after a later one


def test_enrolment_code_cannot_be_replayed_at_sign_in(app, admin, settings, clock):
    secret, _ = enrol(admin, clock)
    b = Browser(app)
    password_step(b)
    assert code_step(b, totp.code_at(secret, clock.ts)).status_code == 400


def test_drift_window_at_sign_in(app, admin, settings, clock):
    secret, _ = enrol(admin, clock)
    clock.advance(300)
    for delta, ok in ((2, False), (-1, True), (1, True)):
        b = Browser(app)
        password_step(b)
        r = code_step(b, totp.code_at(secret, clock.ts + delta * 30))
        assert (r.status_code == 303) is ok, (delta, r.status_code)
    b = Browser(app)
    password_step(b)
    assert code_step(b, totp.code_at(secret, clock.ts - 2 * 30)).status_code == 400


def test_unknown_token_wrong_code_and_no_cookie_get_the_same_answer(app, admin, settings, clock):
    secret, _ = enrol(admin, clock)
    answers = []
    b = Browser(app)
    password_step(b)
    answers.append(code_step(b, "000001"))
    b2 = Browser(app)
    b2.pre_token("/login")
    b2.c.cookies.set("momus_signin", "x" * 43, path="/login/code")
    answers.append(code_step(b2, "000001"))
    b3 = Browser(app)
    b3.pre_token("/login")
    answers.append(code_step(b3, "000001"))

    def norm(r):
        return r.status_code, re.sub(r'name="csrf" value="[^"]+"', "", r.text)
    assert norm(answers[0]) == norm(answers[1]) == norm(answers[2])


def test_no_pending_sign_in_means_no_hash_and_the_same_answer(app, admin, settings, clock, monkeypatch):
    _, codes = enrol(admin, clock)
    calls = []
    real = auth.check_password
    monkeypatch.setattr(auth, "check_password", lambda pw, h: calls.append(1) or real(pw, h))

    def norm(r):
        return r.status_code, re.sub(r'name="csrf" value="[^"]+"', "", r.text)
    b = Browser(app)
    password_step(b)
    calls.clear()
    wrong = code_step(b, "abcde-fghjk")                     # a known pending sign-in: ten hashes
    assert len(calls) == twofactor.BACKUP_COUNT
    answers = []
    for cookie in (None, "x" * 43):                          # no token, an unknown token
        nb = Browser(app)
        nb.pre_token("/login")
        if cookie:
            nb.c.cookies.set("momus_signin", cookie, path="/login/code")
        calls.clear()
        answers.append(code_step(nb, codes[0]))
        assert calls == []
    assert norm(answers[0]) == norm(answers[1]) == norm(wrong)
    with db(settings) as c:                                  # still counted against the address
        assert c.execute("SELECT COUNT(*) FROM code_attempts WHERE user_id IS NULL AND ok=0").fetchone()[0] == 2


def test_password_step_answer_does_not_say_whether_an_account_has_totp(app, admin, settings, clock):
    with db(settings) as c:
        auth.create_account(c, settings, "admin", "plain user", OTHER_PASSWORD, "test")
    enrol(admin, clock)

    def wrong(name):
        b = Browser(app)
        r = password_step(b, name, "wrong password here")
        return r.status_code, re.sub(r'name="csrf" value="[^"]+"', "", r.text).replace(name, "NAME"), \
            [h.split("=")[0] for h in r.headers.get_list("set-cookie")]
    assert wrong("admin") == wrong("plain user") == wrong("nobody here")


def test_account_without_totp_signs_in_in_one_step(app, admin, settings, clock):
    with db(settings) as c:
        auth.create_account(c, settings, "admin", "plain user", OTHER_PASSWORD, "test")
    b = Browser(app)
    r = password_step(b, "plain user", OTHER_PASSWORD, nxt="/findings")
    assert r.status_code == 303 and r.headers["location"] == "/findings"
    assert not any(h.startswith("momus_signin=") for h in r.headers.get_list("set-cookie"))
    assert audit_rows(settings, "login")[-1]["actor"] == "plain user"


def test_code_step_needs_origin_and_the_pre_session_token(app, admin, settings, clock):
    secret, _ = enrol(admin, clock)
    b = Browser(app)
    password_step(b)
    clock.advance(30)
    code = totp.code_at(secret, clock.ts)
    assert code_step(b, code, origin="http://evil.example.test").status_code == 403
    assert code_step(b, code, csrf=False).status_code == 403
    assert code_step(b, code).status_code == 303


# ---------------------------------------------------------------- the pending token reaches nothing else
def test_pending_token_reaches_no_route(app, admin, settings, clock):
    secret, _ = enrol(admin, clock)
    b = Browser(app)
    password_step(b)
    tok = b.c.cookies.get("momus_signin")
    assert tok
    c = TestClient(app, base_url=ORIGIN, follow_redirects=False)
    checked = 0
    for method, template, path in routes(app):
        if template in PUBLIC or template == twofactor.CODE_PATH:
            continue
        r = c.request(method, path, headers={"Origin": ORIGIN, "Cookie": f"momus_signin={tok}; momus_session={tok}"})
        checked += 1
        if path.startswith("/api/"):
            assert r.status_code == 401, (method, path, r.status_code)
        elif method == "GET":
            assert r.status_code == 303 and r.headers["location"].startswith("/login"), (method, path, r.status_code)
        else:
            assert r.status_code == 401, (method, path, r.status_code)
    assert checked > 50
    for path in ("/static/style.css", "/favicon.ico"):          # public files: the same with or without it
        assert c.get(path, headers={"Cookie": f"momus_signin={tok}"}).content == c.get(path).content
    clock.advance(30)
    assert code_step(b, totp.code_at(secret, clock.ts)).status_code == 303     # the sweep did not use the token up


# ---------------------------------------------------------------- limits
def wrong_codes(app, n, clock, secret, username="admin"):
    out = []
    while len(out) < n:
        b = Browser(app)
        r = password_step(b, username)
        assert r.status_code == 303, r.status_code
        for _ in range(min(twofactor.PENDING_TRIES, n - len(out))):
            good = totp.code_at(secret, clock.ts)
            out.append(code_step(b, "000000" if good != "000000" else "111111").status_code)
    return out


def test_code_step_lockout_and_back_off(app, admin, settings, clock):
    secret, _ = enrol(admin, clock)
    assert wrong_codes(app, settings.login_max_failures, clock, secret) == [400] * settings.login_max_failures
    b = Browser(app)
    assert password_step(b).status_code == 303                # the password step is not locked
    code = totp.code_at(secret, clock.ts + 30)                # the next step: inside the window, not yet used
    r = code_step(b, code)
    assert r.status_code == 429 and "Wait 15 seconds" in r.text
    assert audit_rows(settings, "login-code-delay")[0]["target"] == "account:admin"
    clock.advance(auth.DELAY_BASE - 1)
    assert code_step(b, code).status_code == 429
    clock.advance(1)
    assert code_step(b, code).status_code == 303


def test_code_lockout_doubles(app, admin, settings, clock):
    secret, _ = enrol(admin, clock)
    wrong_codes(app, settings.login_max_failures, clock, secret)
    with db(settings) as c:
        w1 = twofactor.wait_seconds(c, settings, 1, "testclient", clock())
        c.execute("INSERT INTO code_attempts(user_id, address, at, ok) VALUES(1, 'testclient', ?, 0)", (dbm.iso(clock()),))
        w2 = twofactor.wait_seconds(c, settings, 1, "testclient", clock())
    assert w1 == auth.DELAY_BASE and w2 == 2 * auth.DELAY_BASE


def test_locked_code_step_leaves_the_password_step_alone(app, admin, settings, clock):
    secret, _ = enrol(admin, clock)
    wrong_codes(app, settings.login_max_failures * 2, clock, secret)
    with db(settings) as c:
        assert auth.wait_seconds(c, settings, "admin", "testclient") == 0
        assert c.execute("SELECT COUNT(*) FROM login_attempts WHERE ok=0").fetchone()[0] == 0


def test_locked_password_step_leaves_the_code_step_alone(app, admin, settings, clock):
    secret, _ = enrol(admin, clock)
    b = Browser(app)
    assert password_step(b).status_code == 303
    for _ in range(settings.login_max_failures):
        assert password_step(Browser(app), "admin", "wrong password here").status_code == 400
    assert password_step(Browser(app)).status_code == 429
    clock.advance(30)
    assert code_step(b, totp.code_at(secret, clock.ts)).status_code == 303


def test_unknown_tokens_count_against_the_address(app, admin, settings, clock):
    enrol(admin, clock)
    b = Browser(app)
    b.pre_token("/login")
    for _ in range(settings.login_max_failures * 2):
        assert code_step(b, "000000").status_code == 400
    assert code_step(b, "000000").status_code == 429


# ---------------------------------------------------------------- backup codes
def test_backup_code_signs_in_once_and_says_how_many_remain(app, admin, settings, clock):
    secret, codes = enrol(admin, clock)
    b = Browser(app)
    password_step(b)
    r = code_step(b, codes[3].upper().replace("-", " "))
    assert r.status_code == 303 and r.headers["location"] == "/settings/totp?msg=backup-used&fp_n=9"
    b.refresh_csrf()
    page = b.get(r.headers["location"]).text
    assert "Signed in with a backup code. 9 backup code(s) left." in page and "<strong>9</strong> of 10" in page
    use = audit_rows(settings, "backup-code-use")
    assert len(use) == 1 and use[0]["detail"] == "backup code used at sign-in; 9 left"
    b2 = Browser(app)
    password_step(b2)
    assert code_step(b2, codes[3]).status_code == 400


def test_backup_codes_format_entropy_and_storage(app, admin, settings, clock):
    _, codes = enrol(admin, clock)
    assert len(set(codes)) == 10
    for c in codes:
        assert re.fullmatch(r"[0-9a-hjkmnp-tv-z]{5}-[0-9a-hjkmnp-tv-z]{5}", c)
    assert len(twofactor.BACKUP_ALPHABET) == 32 and twofactor.BACKUP_LEN * 5 >= 50
    with db(settings) as c:
        hashes = [r[0] for r in c.execute("SELECT code_hash FROM backup_codes")]
    assert len(hashes) == 10 and all(h.startswith(f"scrypt${settings.scrypt_n}$8$1$") for h in hashes)
    assert len({h.split("$")[4] for h in hashes}) == 10                 # a salt each
    for code in codes:
        assert all(code.replace("-", "") not in h for h in hashes)


def test_backup_code_check_costs_ten_hashes_inside_the_hash_limit(app, admin, settings, clock, monkeypatch):
    _, codes = enrol(admin, clock)
    calls = []
    real = auth.check_password
    monkeypatch.setattr(auth, "check_password", lambda pw, h: calls.append(1) or real(pw, h))
    b = Browser(app)
    password_step(b)
    calls.clear()
    assert code_step(b, codes[0]).status_code == 303
    assert len(calls) == twofactor.BACKUP_COUNT
    b = Browser(app)
    password_step(b)
    monkeypatch.setattr(auth, "_hash_slots", lambda s: _Taken())        # every hash slot taken
    r = code_step(b, codes[1])
    assert r.status_code == 503
    with db(settings) as c:
        assert c.execute("SELECT tries FROM signin_pending").fetchone()[0] == 0      # a refusal for load is no try
        assert c.execute("SELECT COUNT(*) FROM code_attempts WHERE ok IS NULL").fetchone()[0] == 0


class _Taken:
    def acquire(self, timeout=None):
        return False

    def release(self):
        raise AssertionError("released a slot never taken")


def test_regenerating_backup_codes_voids_the_old_set(app, admin, settings, clock):
    secret, old = enrol(admin, clock)
    clock.advance(30)
    r = admin.post("/settings/totp/backup-codes", {"password": PASSWORD, "code": totp.code_at(secret, clock.ts)})
    assert r.status_code == 200
    new = re.findall(r"<li><code>([0-9a-z]{5}-[0-9a-z]{5})</code></li>", r.text)
    assert len(new) == 10 and not set(new) & set(old)
    assert audit_rows(settings, "backup-codes-regenerate")
    b = Browser(app)
    password_step(b)
    assert code_step(b, old[0]).status_code == 400
    assert code_step(b, new[0]).status_code == 303


# ---------------------------------------------------------------- both factors
def test_turning_off_needs_password_and_code(app, admin, settings, clock):
    secret, codes = enrol(admin, clock)
    r = admin.post("/settings/totp/disable", {"password": PASSWORD, "code": ""})
    assert r.headers["location"].endswith("err=totp-code-needed")
    clock.advance(30)
    r = admin.post("/settings/totp/disable", {"password": "wrong password here", "code": totp.code_at(secret, clock.ts)})
    assert r.headers["location"].endswith("err=pw-wrong")
    r = admin.post("/settings/totp/disable", {"password": PASSWORD, "code": "000000"})
    assert r.headers["location"].endswith("err=totp-code")
    with db(settings) as c:
        assert c.execute("SELECT totp_secret IS NOT NULL FROM users").fetchone()[0] == 1
    r = admin.post("/settings/totp/disable", {"password": PASSWORD, "code": codes[0]})     # a backup code also works
    assert "msg=totp-off" in r.headers["location"]
    with db(settings) as c:
        assert c.execute("SELECT totp_secret, totp_last_step FROM users").fetchone()[:] == (None, None)
        assert c.execute("SELECT COUNT(*) FROM backup_codes").fetchone()[0] == 0
    assert audit_rows(settings, "totp-disable")
    b = Browser(app)
    assert password_step(b).headers["location"] == "/"


def test_regenerating_needs_password_and_code(app, admin, settings, clock):
    secret, _ = enrol(admin, clock)
    r = admin.post("/settings/totp/backup-codes", {"password": PASSWORD, "code": "000000"})
    assert r.status_code == 303 and r.headers["location"].endswith("err=totp-code")
    clock.advance(30)
    r = admin.post("/settings/totp/backup-codes", {"password": "wrong password here", "code": totp.code_at(secret, clock.ts)})
    assert r.status_code == 303 and r.headers["location"].endswith("err=pw-wrong")


def test_password_change_needs_a_code_with_totp(app, admin, settings, clock):
    secret, _ = enrol(admin, clock)
    form = {"current": PASSWORD, "new": OTHER_PASSWORD, "new2": OTHER_PASSWORD}
    assert admin.post("/settings/password", form).headers["location"].endswith("err=totp-code-needed")
    assert admin.post("/settings/password", {**form, "code": "000000"}).headers["location"].endswith("err=totp-code")
    clock.advance(30)
    r = admin.post("/settings/password", {**form, "code": totp.code_at(secret, clock.ts)})
    assert "msg=password-changed" in r.headers["location"]
    assert 'name="code"' in admin.get("/settings").text


def test_password_change_without_totp_is_unchanged(app, admin, settings):
    r = admin.post("/settings/password", {"current": PASSWORD, "new": OTHER_PASSWORD, "new2": OTHER_PASSWORD})
    assert "msg=password-changed" in r.headers["location"]
    assert 'name="code"' not in admin.get("/settings").text


def test_a_code_used_for_a_change_cannot_sign_in(app, admin, settings, clock):
    secret, _ = enrol(admin, clock)
    clock.advance(30)
    code = totp.code_at(secret, clock.ts)
    admin.post("/settings/totp/backup-codes", {"password": PASSWORD, "code": code})
    b = Browser(app)
    password_step(b)
    assert code_step(b, code).status_code == 400


def test_failed_change_codes_count_toward_the_code_lockout(app, admin, settings, clock):
    secret, _ = enrol(admin, clock)
    for _ in range(settings.login_max_failures):
        admin.post("/settings/totp/backup-codes", {"password": PASSWORD, "code": "000000"})
    r = admin.post("/settings/totp/backup-codes", {"password": PASSWORD, "code": totp.code_at(secret, clock.ts + 30)})
    assert r.headers["location"].endswith("err=totp-code-wait")
    assert len(audit_rows(settings, "code-check-failed")) == settings.login_max_failures


# ---------------------------------------------------------------- sessions ended
def test_turning_on_and_off_ends_the_accounts_other_sessions(app, admin, settings, clock):
    other = Browser(app)
    other.login()
    assert other.get("/api/v1/me").status_code == 200
    secret, _ = enrol(admin, clock)
    assert other.get("/api/v1/me").status_code == 401
    assert admin.get("/api/v1/me").status_code == 200
    third = sign_in(app, clock, secret)
    clock.advance(30)
    admin.post("/settings/totp/disable", {"password": PASSWORD, "code": totp.code_at(secret, clock.ts)})
    assert third.get("/api/v1/me").status_code == 401
    assert admin.get("/api/v1/me").status_code == 200
    details = [a["detail"] for a in audit_rows(settings) if a["action"] in ("totp-enable", "totp-disable")]
    assert details[0].endswith("1 other session(s) signed out") and details[1].endswith("1 other session(s) signed out")


# ---------------------------------------------------------------- enrolment
def test_enrolment_needs_the_password(app, admin, settings, clock):
    r = admin.post("/settings/totp/start", {"password": "wrong password here"})
    assert r.headers["location"].endswith("err=pw-wrong")
    assert "totp-key" not in admin.get("/settings/totp").text


def test_enrolment_secret_is_not_usable_for_sign_in_until_confirmed(app, admin, settings, clock):
    admin.post("/settings/totp/start", {"password": PASSWORD})
    with db(settings) as c:
        assert c.execute("SELECT totp_secret FROM users").fetchone()[0] is None
    b = Browser(app)
    assert password_step(b).headers["location"] == "/"                    # one step: TOTP is not on


def test_enrolment_expires_and_can_be_restarted(app, admin, settings, clock):
    admin.post("/settings/totp/start", {"password": PASSWORD})
    page = admin.get("/settings/totp").text
    key = re.search(r'<code class="totp-key">([A-Z2-7 ]+)</code>', page).group(1).replace(" ", "")
    clock.advance(10 * 60)
    assert "totp-key" not in admin.get("/settings/totp").text
    assert admin.get("/settings/totp/qr.svg").status_code == 404
    r = admin.post("/settings/totp/confirm", {"code": totp.code_at(totp.from_b32(key), clock.ts)})
    assert r.headers["location"].endswith("err=totp-enrol")
    admin.post("/settings/totp/start", {"password": PASSWORD})
    key2 = re.search(r'<code class="totp-key">([A-Z2-7 ]+)</code>', admin.get("/settings/totp").text).group(1).replace(" ", "")
    assert key2 != key
    r = admin.post("/settings/totp/confirm", {"code": totp.code_at(totp.from_b32(key2), clock.ts)})
    assert r.status_code == 200


def test_enrolment_just_before_expiry_works(app, admin, settings, clock):
    admin.post("/settings/totp/start", {"password": PASSWORD})
    key = re.search(r'<code class="totp-key">([A-Z2-7 ]+)</code>', admin.get("/settings/totp").text).group(1).replace(" ", "")
    clock.advance(10 * 60 - 1)
    assert admin.post("/settings/totp/confirm", {"code": totp.code_at(totp.from_b32(key), clock.ts)}).status_code == 200


def test_enrolment_needs_a_valid_code(app, admin, settings, clock):
    admin.post("/settings/totp/start", {"password": PASSWORD})
    r = admin.post("/settings/totp/confirm", {"code": "000000"})
    assert r.headers["location"].endswith("err=totp-code")
    with db(settings) as c:
        assert c.execute("SELECT totp_secret FROM users").fetchone()[0] is None


def test_enrolment_belongs_to_the_session_that_started_it(app, admin, settings, clock):
    other = Browser(app)
    other.login()
    admin.post("/settings/totp/start", {"password": PASSWORD})
    assert "totp-key" not in other.get("/settings/totp").text
    assert other.get("/settings/totp/qr.svg").status_code == 404


def test_qr_route_headers_and_content(app, admin, settings, clock):
    admin.post("/settings/totp/start", {"password": PASSWORD})
    key = re.search(r'<code class="totp-key">([A-Z2-7 ]+)</code>', admin.get("/settings/totp").text).group(1).replace(" ", "")
    r = admin.get("/settings/totp/qr.svg")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("image/svg+xml")
    assert r.headers["cache-control"] == "no-store"
    assert "sandbox" in r.headers["content-security-policy"] and r.headers["x-content-type-options"] == "nosniff"
    svg = r.text
    assert set(re.findall(r"<(/?[a-zA-Z]+)", svg)) == {"svg", "rect", "/svg"} and "style" not in svg
    n = int(re.search(r'viewBox="0 0 (\d+) \d+"', svg).group(1))
    size = n - 8
    m = [[0] * size for _ in range(size)]
    for x, y, w in re.findall(r'<rect x="(\d+)" y="(\d+)" width="(\d+)" height="1"', svg):
        for i in range(int(w)):
            m[int(y) - 4][int(x) - 4 + i] = 1
    assert qr_decode(m).decode() == totp.provisioning_uri(key, "admin")
    assert Browser(app).get("/settings/totp/qr.svg").status_code == 303            # needs a session


def test_qr_is_never_logged(app, admin, settings, clock, capsys):
    admin.post("/settings/totp/start", {"password": PASSWORD})
    capsys.readouterr()
    admin.get("/settings/totp/qr.svg")
    assert capsys.readouterr().out == ""


# ---------------------------------------------------------------- requiring TOTP
def bootstrap(app, settings):
    b = Browser(app)
    tok = bootstrap_token(settings)
    pre = b.pre_token("/bootstrap")
    r = b.c.post("/bootstrap", data={"token": tok, "username": "admin", "password": PASSWORD, "password2": PASSWORD,
                                     "owner_rule": "yes", "csrf": pre}, headers={"Origin": ORIGIN})
    assert r.status_code == 303
    return b


def page_csrf(b):
    b.csrf = re.search(r'name="csrf" value="([^"]+)"', b.get("/settings/totp").text).group(1)


@pytest.fixture
def required(tmp_path, capsys):
    s = make_settings(tmp_path, require_totp=True)
    return s, create_app(s, start_background=False)


def test_require_setting_holds_the_first_account_at_enrolment(required, clock):
    settings, app = required
    b = bootstrap(app, settings)
    r = b.get("/scope")
    assert r.status_code == 303 and r.headers["location"] == "/settings/totp"
    assert b.get("/api/v1/me").status_code == 403
    assert b.get("/api/v1/me").json()["error"].startswith("Set up two-step sign-in first")
    page_csrf(b)
    checked = 0
    for method, template, path in routes(app):
        if template in PUBLIC or template in ENROL_PATHS:
            continue
        r = b.c.request(method, path, headers={"Origin": ORIGIN, "X-CSRF-Token": b.csrf})
        checked += 1
        if path.startswith("/api/"):
            assert r.status_code == 403, (method, path)
        elif method == "GET":
            assert r.status_code == 303 and r.headers["location"] == "/settings/totp", (method, path)
        else:
            assert r.status_code == 403 and r.headers["hx-redirect"] == "/settings/totp", (method, path)
    assert checked > 50
    r = b.post("/settings/totp/start", {"password": PASSWORD})
    assert r.status_code == 303
    key = re.search(r'<code class="totp-key">([A-Z2-7 ]+)</code>', b.get("/settings/totp").text).group(1).replace(" ", "")
    assert b.get("/settings/totp/qr.svg").status_code == 200
    r = b.post("/settings/totp/confirm", {"code": totp.code_at(totp.from_b32(key), clock.ts)})
    assert r.status_code == 200
    b.refresh_csrf()
    assert b.get("/scope").status_code == 200
    r = b.post("/settings/totp/disable", {"password": PASSWORD, "code": "000000"})
    assert r.headers["location"].endswith("err=totp-required")
    assert b.post("/logout").status_code == 303


def test_require_setting_applies_to_accounts_made_later(required, clock):
    settings, app = required
    b = bootstrap(app, settings)
    with db(settings) as c:
        auth.create_account(c, settings, "admin", "second user", OTHER_PASSWORD, "test")
    nb = Browser(app)
    r = password_step(nb, "second user", OTHER_PASSWORD)
    assert r.status_code == 303 and r.headers["location"] == "/"
    assert nb.get("/").headers["location"] == "/settings/totp"
    assert nb.get("/settings/totp").status_code == 200


def test_require_setting_off_by_default_and_shown():
    from app.config import from_env
    assert from_env({}).require_totp is False
    assert from_env({"MOMUS_REQUIRE_TOTP": "1"}).require_totp is True


# ---------------------------------------------------------------- recovery
def run_admin(settings, *argv):
    from tools import admin as admin_tool
    out, err = io.StringIO(), io.StringIO()
    code = admin_tool.main(list(argv), stdin=io.StringIO(""), stdout=out, stderr=err, settings=settings)
    return code, out.getvalue(), err.getvalue()


def test_recovery_command_turns_totp_off(app, admin, settings, clock):
    enrol(admin, clock)
    code, out, err = run_admin(settings, "disable-totp", "ADMIN")
    assert code == 0 and err == ""
    assert out.count("\n") == 1 and out.startswith("Two-step sign-in turned off for admin; backup codes voided; 1 session(s) ended.")
    with db(settings) as c:
        assert c.execute("SELECT totp_secret, totp_last_step FROM users").fetchone()[:] == (None, None)
        for table in ("backup_codes", "sessions", "signin_pending", "totp_enrolments"):
            assert c.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 0  # nosec B608 -- fixed table names
    entry = audit_rows(settings, "totp-recovery-disable")[-1]
    assert entry["actor"] == "recovery" and entry["target"] == "admin"
    assert admin.get("/api/v1/me").status_code == 401
    assert password_step(Browser(app)).headers["location"] == "/"


def test_recovery_command_refusals(app, admin, settings, tmp_path):
    assert run_admin(settings, "disable-totp")[0] == 2
    assert run_admin(settings, "disable-totp", "a", "b")[0] == 2
    code, out, err = run_admin(settings, "disable-totp", "nobody")
    assert code == 1 and "No such account" in err
    elsewhere = make_settings(tmp_path / "other")
    os.makedirs(elsewhere.data_dir)
    sqlite3.connect(elsewhere.db_path).close()
    code, out, err = run_admin(elsewhere, "disable-totp", "admin")
    assert code == 1 and "not the brain's data directory" in err


def test_recovery_is_a_reserved_name(app, admin, settings):
    r = admin.post("/settings/accounts", {"username": "Recovery", "password": OTHER_PASSWORD})
    assert r.headers["location"].endswith("err=reserved-username")


# ---------------------------------------------------------------- the install secret and the encrypted secret
def test_install_secret_file_is_created_owner_only(app, settings):
    p = keys.path(settings)
    st = os.stat(p)
    assert st.st_mode & 0o777 == 0o600
    with open(p, encoding="ascii") as fh:
        assert re.fullmatch(r"[0-9a-f]{64}\n", fh.read())


@pytest.mark.parametrize("problem", ["group-readable", "short", "not-hex", "symlink", "directory"])
def test_unusable_install_secret_refuses_start(tmp_path, problem):
    s = make_settings(tmp_path)
    os.makedirs(s.data_dir)
    p = keys.path(s)
    if problem == "symlink":
        with open(tmp_path / "elsewhere", "w") as fh:
            fh.write("a" * 64)
        os.chmod(tmp_path / "elsewhere", 0o600)
        os.symlink(tmp_path / "elsewhere", p)
    elif problem == "directory":
        os.makedirs(p)
    else:
        content = {"group-readable": "a" * 64, "short": "a" * 63, "not-hex": "g" * 64}[problem]
        with open(p, "w") as fh:
            fh.write(content)
        os.chmod(p, 0o640 if problem == "group-readable" else 0o600)
    with pytest.raises(StartupRefused):
        create_app(s, start_background=False)


def test_secret_is_stored_sealed_and_unreadable_with_another_install_secret(app, admin, settings, clock):
    secret, _ = enrol(admin, clock)
    with db(settings) as c:
        sealed = c.execute("SELECT totp_secret FROM users").fetchone()[0]
    assert sealed.startswith("v1$") and totp.b32(secret) not in sealed and secret.hex() not in sealed
    with open(keys.path(settings), encoding="ascii") as fh:
        right = keys.totp_key(bytes.fromhex(fh.read().strip()))
    assert keys.open_sealed(right, 1, sealed) == secret
    assert keys.open_sealed(right, 2, sealed) is None                          # another account's associated data
    assert keys.open_sealed(keys.totp_key(os.urandom(32)), 1, sealed) is None
    assert keys.seal(right, 1, secret) != keys.seal(right, 1, secret)           # a fresh nonce each time
    with open(settings.db_path, "rb") as fh:
        assert secret not in fh.read()


def test_a_replaced_install_secret_refuses_the_code(tmp_path, clock, capsys):
    s = make_settings(tmp_path)
    app = create_app(s, start_background=False)
    b = bootstrap(app, s)
    b.refresh_csrf()
    secret, _ = enrol(b, clock)
    os.chmod(keys.path(s), 0o600)
    with open(keys.path(s), "w") as fh:
        fh.write(os.urandom(32).hex() + "\n")
    app2 = create_app(s, start_background=False)
    nb = Browser(app2)
    password_step(nb)
    clock.advance(30)
    assert code_step(nb, totp.code_at(secret, clock.ts)).status_code == 400


# ---------------------------------------------------------------- no secret leaves the one showing
def test_no_secret_in_logs_audit_or_later_responses(app, admin, settings, clock, capsys, monkeypatch):
    canary = b"CANARY-totp-secret!!"
    assert len(canary) == 20
    monkeypatch.setattr(totp, "new_secret", lambda: canary)
    secret, codes = enrol(admin, clock)
    assert secret == canary
    shown = [totp.b32(canary), totp.provisioning_uri(totp.b32(canary), "admin"),
             " ".join(totp.b32(canary)[i:i + 4] for i in range(0, 32, 4))] + codes + [c.replace("-", "") for c in codes]
    later = []
    b = Browser(app)
    later.append(password_step(b))
    pending = b.c.cookies.get("momus_signin")
    clock.advance(30)
    typed = [totp.code_at(canary, clock.ts + 60), codes[0], totp.code_at(canary, clock.ts)]
    for code in typed:
        later.append(code_step(b, code))
    b.refresh_csrf()
    for path in ("/settings", "/settings/totp", "/audit", "/api/v1/me", "/api/v1/settings"):
        later.append(b.get(path))
    later.append(b.get("/settings/totp/qr.svg"))
    clock.advance(30)
    later.append(b.post("/settings/totp/disable", {"password": PASSWORD, "code": "999999"}))
    texts = [r.text + " ".join(f"{k}: {v}" for k, v in r.headers.items()) for r in later]
    log = capsys.readouterr()
    rows = audit_rows(settings)
    with db(settings) as c:
        stored = " ".join(str(v) for t in ("users", "backup_codes", "signin_pending", "code_attempts", "sessions")
                          for r in c.execute(f"SELECT * FROM {t}") for v in r)  # nosec B608 -- fixed table names
    for i, t in enumerate(texts):
        for s in shown:
            assert s not in t, (i, s)
        if i:                                            # the pending token is set once, by the password step
            assert pending not in t, i
    for s in shown + typed + [pending]:
        assert s not in log.out and s not in log.err
        assert all(s not in str(v) for r in rows for v in r.values())
        assert s not in stored


def test_api_password_change_needs_a_code_with_totp(app, admin, settings, clock):
    secret, _ = enrol(admin, clock)
    r = admin.api_post("/api/v1/settings/password", {"current": PASSWORD, "new": OTHER_PASSWORD})
    assert r.status_code == 400 and r.json()["error"] == twofactor.E_CODE_NEEDED
    clock.advance(30)
    r = admin.api_post("/api/v1/settings/password", {"current": PASSWORD, "new": OTHER_PASSWORD, "code": totp.code_at(secret, clock.ts)})
    assert r.status_code == 200 and r.json()["ok"] is True


def test_a_parallel_burst_on_one_pending_token_gets_at_most_five_tries(tmp_path, clock, capsys):
    settings = make_settings(tmp_path, login_max_failures=50)      # far above five: the per-token limit is what shows
    app = create_app(settings, start_background=False)
    admin = bootstrap(app, settings)
    admin.refresh_csrf()
    secret, _ = enrol(admin, clock)
    b = Browser(app)
    password_step(b)
    tok = b.c.cookies.get("momus_signin")
    errors = []

    def one():
        conn = dbm.connect(settings.db_path)
        try:
            twofactor.code_step(conn, settings, app.state.totp_key, tok, "000000", "192.0.2.7")
        except auth.AuthError as e:
            errors.append(type(e).__name__)
        finally:
            conn.close()
    threads = [threading.Thread(target=one) for _ in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    with db(settings) as c:
        counted = c.execute("SELECT COUNT(*) FROM code_attempts WHERE user_id IS NOT NULL AND ok=0").fetchone()[0]
    assert counted == twofactor.PENDING_TRIES and len(errors) == 12
    assert errors.count("Throttled") == 0


# ---------------------------------------------------------------- the code step's own ramp
def checks_per_day(settings, start_failures=0):
    """How many code checks a person holding the password gets in 24 hours, each sent as soon as it is allowed."""
    t, n, last, count = 0, start_failures, None, 0
    while t < 86400:
        d = twofactor.code_delay(n, settings.login_max_failures, settings)
        if last is not None and t < last + d:
            t = last + d
            continue
        if t >= 86400:
            break
        count, n, last = count + 1, n + 1, t
    return count


@pytest.mark.parametrize("cap", [30, 300])
def test_code_step_ramp_caps_at_one_hour_or_more(tmp_path, cap):
    s = make_settings(tmp_path, login_max_delay_seconds=cap)
    assert twofactor.code_delay(s.login_max_failures - 1, s.login_max_failures, s) == 0
    assert twofactor.code_delay(s.login_max_failures, s.login_max_failures, s) == auth.DELAY_BASE
    assert twofactor.code_delay(100, s.login_max_failures, s) == 3600
    assert checks_per_day(s) <= 40                        # first day: 5 free, the ramp, then one an hour
    assert checks_per_day(s, start_failures=100) == 24    # afterwards: one an hour
    assert auth.delay_for(100, s.login_max_failures, s) == cap        # the password step keeps its own cap


def test_code_step_ramp_follows_a_larger_setting(tmp_path):
    s = make_settings(tmp_path, login_max_delay_seconds=7200)
    assert twofactor.code_delay(100, s.login_max_failures, s) == 7200


def test_code_step_waits_an_hour_after_the_ramp(app, admin, settings, clock):
    enrol(admin, clock)
    with db(settings) as c:
        for i in range(40):
            c.execute("INSERT INTO code_attempts(user_id, address, at, ok) VALUES(1, '192.0.2.9', ?, 0)", (dbm.iso(clock()),))
        assert twofactor.wait_seconds(c, settings, 1, "203.0.113.1", clock()) == 3600


# ---------------------------------------------------------------- the notice of failed code checks
def test_failed_code_checks_are_shown_once_at_the_next_sign_in(app, admin, settings, clock):
    secret, _ = enrol(admin, clock)
    b = Browser(app)
    password_step(b)
    for _ in range(2):
        assert code_step(b, "000000" if totp.code_at(secret, clock.ts) != "000000" else "111111").status_code == 400
    last = dbm.iso(clock())
    clock.advance(600)
    b2 = sign_in(app, clock, secret)
    page = b2.get("/").text
    assert "2 failed code check(s) for this account since its previous sign-in" in page
    assert dbm.parse_iso(last).strftime("%Y-%m-%d %H:%M UTC") in page and "change it now" in page
    assert "failed code check(s)" not in b2.get("/").text                 # once
    notes = audit_rows(settings, "code-failures-notice")
    assert len(notes) == 1 and notes[0]["detail"].startswith("2 failed code check(s) since the previous sign-in")
    b3 = sign_in(app, clock, secret)
    assert "failed code check(s)" not in b3.get("/").text                 # counted from the previous sign-in


def test_the_notice_follows_a_backup_code_sign_in(app, admin, settings, clock):
    secret, codes = enrol(admin, clock)
    clock.advance(30)
    admin.post("/settings/totp/backup-codes", {"password": PASSWORD, "code": "000000"})   # a failed change check counts
    b = Browser(app)
    password_step(b)
    r = code_step(b, codes[0])
    b.refresh_csrf()
    page = b.get(r.headers["location"]).text
    assert "1 failed code check(s)" in page and "Signed in with a backup code" in page


def test_the_notice_follows_a_password_only_sign_in(app, admin, settings, clock):
    secret, _ = enrol(admin, clock)
    b = Browser(app)
    password_step(b)
    code_step(b, "000000" if totp.code_at(secret, clock.ts) != "000000" else "111111")
    assert run_admin(settings, "disable-totp", "admin")[0] == 0
    b2 = Browser(app)
    assert password_step(b2).headers["location"] == "/"
    assert "1 failed code check(s)" in b2.get("/").text


def test_no_notice_without_failures(app, admin, settings, clock):
    secret, _ = enrol(admin, clock)
    assert "failed code check(s)" not in sign_in(app, clock, secret).get("/").text
    assert audit_rows(settings, "code-failures-notice") == []


# ---------------------------------------------------------------- recovery commands and the code delay
def test_clear_login_delays_also_clears_the_code_delay(app, admin, settings, clock):
    secret, _ = enrol(admin, clock)
    wrong_codes(app, settings.login_max_failures, clock, secret)
    with db(settings) as c:
        c.execute("INSERT INTO code_attempts(user_id, address, at, ok) VALUES(NULL, '198.51.100.4', ?, 0)", (dbm.iso(clock()),))
    code, out, _ = run_admin(settings, "clear-login-delays", "Admin")
    assert code == 0 and f"and {settings.login_max_failures} failed or stale code check row(s)" in out
    entry = audit_rows(settings, "login-delay-clear")[-1]
    assert entry["detail"].startswith(f"0 failed or stale pending sign-in attempt row(s) and {settings.login_max_failures} failed")
    with db(settings) as c:
        assert c.execute("SELECT COUNT(*) FROM code_attempts WHERE user_id=1 AND (ok IS NULL OR ok=0)").fetchone()[0] == 0
        assert c.execute("SELECT COUNT(*) FROM code_attempts WHERE user_id IS NULL").fetchone()[0] == 1   # not this account's
    b = Browser(app)
    password_step(b)
    clock.advance(30)
    assert code_step(b, totp.code_at(secret, clock.ts)).status_code == 303
    code, out, _ = run_admin(settings, "clear-login-delays")
    assert "and 1 failed or stale code check row(s) for every username and address" in out


def test_disable_totp_removes_the_accounts_code_rows(app, admin, settings, clock):
    secret, _ = enrol(admin, clock)
    wrong_codes(app, 3, clock, secret)
    assert run_admin(settings, "disable-totp", "admin")[0] == 0
    # the three wrong codes and the password check that started enrolment
    assert "4 code check row(s) removed" in audit_rows(settings, "totp-recovery-disable")[-1]["detail"]
    with db(settings) as c:
        assert c.execute("SELECT COUNT(*) FROM code_attempts WHERE user_id=1").fetchone()[0] == 0


# ---------------------------------------------------------------- enrolment confirm against a restart
def test_confirm_refuses_when_another_session_restarts_enrolment_in_between(app, admin, settings, clock, monkeypatch):
    other = Browser(app)
    other.login()
    admin.post("/settings/totp/start", {"password": PASSWORD})
    key = re.search(r'<code class="totp-key">([A-Z2-7 ]+)</code>', admin.get("/settings/totp").text).group(1).replace(" ", "")
    real = totp.verify
    done = []

    def restart_between(*a, **k):
        out = real(*a, **k)
        if not done:          # after the code was checked, before the transaction: the other session starts again
            done.append(1)
            assert other.post("/settings/totp/start", {"password": PASSWORD}).status_code == 303
        return out
    monkeypatch.setattr(totp, "verify", restart_between)
    r = admin.post("/settings/totp/confirm", {"code": totp.code_at(totp.from_b32(key), clock.ts)})
    assert done and r.headers["location"].endswith("err=totp-enrol")
    with db(settings) as c:
        assert c.execute("SELECT totp_secret FROM users").fetchone()[0] is None
        assert c.execute("SELECT session_hash FROM totp_enrolments").fetchone()[0] == \
            auth.token_hash(other.c.cookies.get("momus_session"))


# ---------------------------------------------------------------- the current password on two-step pages
def test_wrong_current_passwords_count_in_the_code_limits(app, admin, settings, clock):
    secret, _ = enrol(admin, clock)
    for _ in range(settings.login_max_failures):
        r = admin.post("/settings/totp/backup-codes", {"password": "wrong password here", "code": totp.code_at(secret, clock.ts + 30)})
        assert r.headers["location"].endswith("err=pw-wrong")
    r = admin.post("/settings/totp/backup-codes", {"password": PASSWORD, "code": totp.code_at(secret, clock.ts + 30)})
    assert r.headers["location"].endswith("err=totp-code-wait")
    assert len(audit_rows(settings, "password-check-failed")) == settings.login_max_failures


def test_current_password_check_uses_a_hash_slot(app, admin, settings, clock, monkeypatch):
    monkeypatch.setattr(auth, "_hash_slots", lambda s: _Taken())
    r = admin.post("/settings/totp/start", {"password": PASSWORD})
    assert r.headers["location"].endswith("err=signin-busy")
    with db(settings) as c:
        assert c.execute("SELECT COUNT(*) FROM code_attempts").fetchone()[0] == 0          # no guess was made


def test_backup_code_hashes_are_computed_outside_any_write_transaction(app, admin, settings, clock, monkeypatch):
    secret, _ = enrol(admin, clock)
    locked = []
    real = auth.hash_password

    def probe(pw, n):
        conn = sqlite3.connect(settings.db_path, timeout=0, isolation_level=None)
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("ROLLBACK")
            locked.append(False)
        except sqlite3.OperationalError:
            locked.append(True)
        finally:
            conn.close()
        return real(pw, n)
    monkeypatch.setattr(auth, "hash_password", probe)
    clock.advance(30)
    r = admin.post("/settings/totp/backup-codes", {"password": PASSWORD, "code": totp.code_at(secret, clock.ts)})
    assert r.status_code == 200 and len(locked) == twofactor.BACKUP_COUNT and not any(locked)


# ---------------------------------------------------------------- the install secret's creation
def test_leftover_temporary_files_are_replaced(tmp_path):
    s = make_settings(tmp_path)
    os.makedirs(s.data_dir)
    left = os.path.join(s.data_dir, keys.TMP_PREFIX + "deadbeef" + keys.TMP_SUFFIX)
    open(left, "w").close()                               # a stop after the exclusive create, before the write
    secret = keys.load_or_create(s)
    assert len(secret) == 32 and not os.path.exists(left)
    assert [n for n in os.listdir(s.data_dir) if n.startswith(keys.TMP_PREFIX)] == []
    assert keys.load_or_create(s) == secret


def test_an_existing_secret_is_never_replaced(tmp_path):
    s = make_settings(tmp_path)
    os.makedirs(s.data_dir)
    with open(keys.path(s), "w") as fh:
        fh.write("ab" * 32 + "\n")
    os.chmod(keys.path(s), 0o600)
    keys._create(s.data_dir, keys.path(s))               # as if another start won the race: the link fails
    assert keys.read(keys.path(s)) == bytes.fromhex("ab" * 32)
    assert [n for n in os.listdir(s.data_dir) if n.startswith(keys.TMP_PREFIX)] == []


def test_a_folder_that_cannot_be_written_is_a_plain_refusal(tmp_path):
    s = make_settings(tmp_path)
    os.makedirs(s.data_dir)
    os.chmod(s.data_dir, 0o500)
    try:
        with pytest.raises(keys.SecretFileProblem) as e:
            keys.load_or_create(s)
        assert "could not be created" in str(e.value) and "Traceback" not in str(e.value)
    finally:
        os.chmod(s.data_dir, 0o700)


def test_a_folder_that_cannot_be_written_refuses_start(tmp_path, monkeypatch):
    s = make_settings(tmp_path)
    monkeypatch.setattr(keys, "_create", lambda folder, p: (_ for _ in ()).throw(PermissionError(13, "Permission denied")))
    with pytest.raises(StartupRefused) as e:
        create_app(s, start_background=False)
    assert "could not be created" in str(e.value) and "Permission denied" in str(e.value)


# ---------------------------------------------------------------- parallel uses of one code
def _race(*calls):
    barrier = threading.Barrier(len(calls))
    results = [None] * len(calls)

    def run(i, f):
        barrier.wait()
        try:
            f()
            results[i] = "ok"
        except auth.AuthError as e:
            results[i] = type(e).__name__
    threads = [threading.Thread(target=run, args=(i, f)) for i, f in enumerate(calls)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return results


def _pending(settings):
    conn = dbm.connect(settings.db_path)
    try:
        return twofactor.start_pending(conn, 1, "/")
    finally:
        conn.close()


def _code_step_call(app, settings, tok, code, address):
    def f():
        conn = dbm.connect(settings.db_path)
        try:
            twofactor.code_step(conn, settings, app.state.totp_key, tok, code, address)
        finally:
            conn.close()
    return f


def test_one_totp_code_signs_in_once_when_sent_twice_at_once(app, admin, settings, clock):
    secret, _ = enrol(admin, clock)
    clock.advance(30)
    code = totp.code_at(secret, clock.ts)
    t1, t2 = _pending(settings), _pending(settings)
    res = _race(_code_step_call(app, settings, t1, code, "192.0.2.1"), _code_step_call(app, settings, t2, code, "192.0.2.2"))
    assert sorted(res) == ["AuthError", "ok"]


def test_one_totp_code_serves_a_sign_in_or_a_change_not_both(app, admin, settings, clock):
    secret, _ = enrol(admin, clock)
    clock.advance(30)
    code = totp.code_at(secret, clock.ts)
    tok = _pending(settings)

    def change():
        conn = dbm.connect(settings.db_path)
        try:
            user = conn.execute("SELECT * FROM users WHERE id=1").fetchone()
            twofactor.second_factor(conn, settings, app.state.totp_key, user, code, "192.0.2.3", "test")
        finally:
            conn.close()
    res = _race(_code_step_call(app, settings, tok, code, "192.0.2.1"), change)
    assert sorted(res) == ["AuthError", "ok"]


def test_one_backup_code_works_once_when_sent_twice_at_once(app, admin, settings, clock):
    _, codes = enrol(admin, clock)
    t1, t2 = _pending(settings), _pending(settings)
    res = _race(_code_step_call(app, settings, t1, codes[0], "192.0.2.1"), _code_step_call(app, settings, t2, codes[0], "192.0.2.2"))
    assert sorted(res) == ["AuthError", "ok"]
    with db(settings) as c:
        assert c.execute("SELECT COUNT(*) FROM backup_codes WHERE used_at IS NOT NULL").fetchone()[0] == 1
