"""The Vertex AI adapter and the connection check under a stalling or hostile peer: one wall-clock deadline per request
with the client closed at it, no second check beside a stuck one, the token lock never held across a request, byte caps
counted off the wire with compressed answers refused, token counts clamped for every provider, the key parsed once
when the settings are read, the environment guard by prefix, and what the Settings page says a check sends."""
import builtins
import gzip
import json
import threading
import time

import httpx2
import pytest

from app.config import Settings, from_env
from app.llm import base, envguard, factory, vertex_client as vc
from test_vertex_adapter import (HOST, PROJECT, REGION, SCHEMA, answer, key_text, provider, rsa_key, token_ok,  # noqa: F401
                                 vertex_env)

LIMIT = 1_000_000_000


# ---------------------------------------------------------------- a transport that can stall, trickle or stream
class Peer:
    """Stands in for httpx2.HTTPTransport.handle_request and .close. handler(request) returns an httpx2.Response.
    `closed` is set when the client (and so its transport) is closed, as a real socket would fail then."""

    def __init__(self):
        self.closed, self.entered, self.seen = threading.Event(), threading.Event(), []
        self.handler = self.default

    def default(self, request):
        if request.url.host == vc.OAUTH_HOST:
            return httpx2.Response(200, content=json.dumps(token_ok(None)[1]).encode())
        return httpx2.Response(200, content=json.dumps(answer()).encode())

    def stall(self, request):
        self.entered.set()
        self.closed.wait(10)
        raise httpx2.ReadError("closed")


class Trickle(httpx2.SyncByteStream):
    """One byte every 0.2 s until the transport is closed."""

    def __init__(self, peer, step=b" ", every=0.2, limit=None):
        self.peer, self.step, self.every, self.limit, self.sent = peer, step, every, limit, 0

    def __iter__(self):
        end = time.monotonic() + 10                  # a bound for this test double only
        while not self.peer.closed.is_set() and time.monotonic() < end:
            if self.limit is not None and self.sent >= self.limit:
                return
            self.sent += 1
            yield self.step
            if self.every:
                time.sleep(self.every)
        raise httpx2.ReadError("closed")


@pytest.fixture
def peer(monkeypatch):
    p = Peer()

    def handle(self, request):
        request.read()
        p.seen.append(request)
        return p.handler(request)

    def close(self):
        p.closed.set()
    monkeypatch.setattr(httpx2.HTTPTransport, "handle_request", handle)
    monkeypatch.setattr(httpx2.HTTPTransport, "close", close)
    return p


def short(rsa_key, seconds=1):
    p = provider(rsa_key)
    p.timeout_seconds = seconds
    return p


# ---------------------------------------------------------------- 1. one deadline per request
def test_a_peer_that_stalls_before_the_headers_ends_at_the_deadline_with_the_client_closed(peer, rsa_key):
    peer.handler = peer.stall
    p = short(rsa_key)
    client = p._http
    t0 = time.monotonic()
    with pytest.raises(base.Timeout):
        p.chat_json("S", "U", SCHEMA, 100)
    assert time.monotonic() - t0 < 2.5
    assert peer.closed.is_set() and client.is_closed


def test_a_peer_that_trickles_the_body_ends_at_the_deadline_with_the_client_closed(peer, rsa_key):
    peer.handler = lambda request: httpx2.Response(200, stream=Trickle(peer))
    p = short(rsa_key)
    client = p._http
    t0 = time.monotonic()
    with pytest.raises(base.Timeout):
        p.chat_json("S", "U", SCHEMA, 100)
    assert time.monotonic() - t0 < 2.5
    assert peer.closed.is_set() and client.is_closed


def test_after_a_deadline_the_next_request_gets_a_new_client(peer, rsa_key):
    peer.handler = peer.stall
    p = short(rsa_key)
    with pytest.raises(base.Timeout):
        p.chat_json("S", "U", SCHEMA, 100)
    peer.handler = peer.default
    peer.closed.clear()
    assert p.chat_json("S", "U", SCHEMA, 100).data == {"answer": "ok"}


def test_the_token_lock_is_free_while_a_token_request_is_on_the_wire(peer, rsa_key):
    peer.handler = peer.stall
    p = short(rsa_key, seconds=3)
    t = threading.Thread(target=lambda: pytest.raises(base.LLMError, p.chat_json, "S", "U", SCHEMA, 100), daemon=True)
    t.start()
    assert peer.entered.wait(5)
    got = p._lock.acquire(timeout=0.5)
    if got:
        p._lock.release()
    peer.closed.set()
    t.join(10)
    assert got


@pytest.fixture
def lab_db(tmp_path, capsys):
    from analyst_helpers import app_db, lab_settings
    from app.web import create_app
    s = lab_settings(tmp_path)
    create_app(s, start_background=False)
    return s, app_db(s)


def test_no_check_starts_beside_a_check_whose_worker_is_still_running(lab_db, monkeypatch):
    from app.analyst import check
    s, db = lab_db
    gate = threading.Event()

    class Stuck:
        timeout_seconds = 30

        def check_model(self):
            gate.wait(20)
            return "late"
    monkeypatch.setattr(check, "TIMEOUT", 1)
    monkeypatch.setattr(base, "DEADLINE_GRACE_SECONDS", 0)
    try:
        assert check.run(db, s, "admin", "127.0.0.1", build=lambda _s: Stuck()) == "timeout"
        db.execute("DELETE FROM settings WHERE key=?", (check.LAST_KEY,))
        with pytest.raises(check.Refused) as e:
            check.run(db, s, "admin", "127.0.0.1", build=lambda _s: Stuck())
        assert str(e.value) == check.E_BUSY
    finally:
        gate.set()
    check._worker.join(10)
    db.execute("DELETE FROM settings WHERE key=?", (check.LAST_KEY,))
    assert check.run(db, s, "admin", "127.0.0.1", build=lambda _s: Stuck()) == "ok"


# ---------------------------------------------------------------- 2. byte caps off the wire
@pytest.mark.parametrize("where", ["token", "api"])
def test_a_compressed_answer_is_refused(peer, rsa_key, where):
    def handler(request):
        is_token = request.url.host == vc.OAUTH_HOST
        body = json.dumps(token_ok(None)[1] if is_token else answer()).encode()
        if is_token == (where == "token"):
            return httpx2.Response(200, content=gzip.compress(body), headers={"content-encoding": "gzip"})
        return httpx2.Response(200, content=body)
    peer.handler = handler
    p = provider(rsa_key)
    with pytest.raises(base.Unavailable):
        p.chat_json("S", "U", SCHEMA, 100)
    for r in peer.seen:
        assert r.headers.get("accept-encoding") == "identity"


@pytest.mark.parametrize("where,cap", [("token", vc.MAX_TOKEN_ANSWER), ("api", vc.MAX_API_ANSWER)])
def test_an_endless_identity_answer_stops_at_the_cap(peer, rsa_key, where, cap):
    streams = []

    def handler(request):
        if (request.url.host == vc.OAUTH_HOST) == (where == "token"):
            s = Trickle(peer, step=b"x" * 4096, every=0, limit=cap // 4096 * 4)
            streams.append(s)
            return httpx2.Response(200, stream=s)
        return peer.default(request)
    peer.handler = handler
    p = provider(rsa_key)
    with pytest.raises(base.Unavailable):
        p.chat_json("S", "U", SCHEMA, 100)
    assert streams and streams[0].sent * 4096 <= cap + 4096


# ---------------------------------------------------------------- 3. token counts are untrusted numbers
def test_the_shared_clamp():
    assert base.clamp_tokens(12) == 12 and base.clamp_tokens(0) == 0
    for bad in (-5, 3.5, "7", True, None, [1]):
        assert base.clamp_tokens(bad) == 0, bad
    assert base.clamp_tokens(10 ** 20) == LIMIT
    r = base.Result(tokens_in=10 ** 20, tokens_out=-3)
    assert (r.tokens_in, r.tokens_out) == (LIMIT, 0)
    assert base.tokens_of(base.spent(base.BadResponse(), 10 ** 30, 7)) == (LIMIT, 7)


@pytest.mark.parametrize("value,want", [(99999999999999999999, LIMIT), (-40, 0), (12.5, 0), ("12", 0), (True, 0)])
def test_vertex_token_counts_are_clamped(peer, rsa_key, value, want):
    body = answer()
    body["usageMetadata"] = {"promptTokenCount": value, "candidatesTokenCount": value, "thoughtsTokenCount": value}
    peer.handler = lambda r: (peer.default(r) if r.url.host == vc.OAUTH_HOST else httpx2.Response(200, content=json.dumps(body).encode()))
    r = provider(rsa_key).chat_json("S", "U", SCHEMA, 100)
    assert r.tokens_in == want and r.tokens_out == min(LIMIT, 2 * want)


# ---------------------------------------------------------------- 4. the key is parsed once
def test_the_key_is_parsed_once_when_the_settings_are_read(tmp_path, rsa_key, monkeypatch):
    calls = []
    real = vc._load_rsa
    monkeypatch.setattr(vc, "_load_rsa", lambda pem: calls.append(1) or real(pem))
    f = tmp_path / "key.json"
    f.write_text(key_text(rsa_key))
    s = from_env(vertex_env(f))
    assert len(calls) == 1
    for _ in range(5):
        assert factory.problem(s) is None
    assert isinstance(factory.build(s), vc.VertexProvider)
    assert len(calls) == 1


def test_without_cryptography_vertex_is_not_configured_with_a_fixed_sentence(tmp_path, rsa_key, monkeypatch):
    f = tmp_path / "key.json"
    f.write_text(key_text(rsa_key))
    real_import = builtins.__import__

    def no_crypto(name, *a, **kw):
        if name == "cryptography" or name.startswith("cryptography."):
            raise ImportError("no cryptography in this test")
        return real_import(name, *a, **kw)
    monkeypatch.setattr(builtins, "__import__", no_crypto)
    s = from_env(vertex_env(f))
    assert factory.problem(s) == vc.E_NO_CRYPTO
    with pytest.raises(base.NotConfigured) as e:
        factory.build(s)
    assert str(e.value) == vc.E_NO_CRYPTO


def test_a_settings_object_without_a_parsed_key_is_not_configured():
    s = Settings(analyst_provider="vertex", analyst_model="m", analyst_project=PROJECT, analyst_region=REGION)
    assert factory.problem(s) == vc.E_NO_KEY_FILE


# ---------------------------------------------------------------- 5. the environment guard by prefix
def test_google_metadata_and_cloud_variables_are_removed_by_prefix():
    for name in ("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "GOOGLE_CLOUD_ANYTHING_NEW", "GCE_METADATA_ANYTHING_NEW", "GCE_METADATA_HOST",
                 "GOOGLE_EXTERNAL_ACCOUNT_ID", "GOOGLE_EXTERNAL_ACCOUNT_OUTPUT_FILE",
                 "GOOGLE_API_PREVENT_AGENT_TOKEN_SHARING_FOR_GCP_SERVICES",
                 "GOOGLE_SDK_EXPERIMENTAL_PYTHON_REGIONAL_ACCESS_BOUNDARY_LOOKUP_ENABLED", "CLOUDSDK_CONTEXT_AWARE_USE_CLIENT_CERTIFICATE"):
        assert envguard.unwanted(name), name
    assert "GCE_METADATA_" in envguard.PREFIXES and "GOOGLE_CLOUD_" in envguard.PREFIXES
    assert not [n for n in envguard.EXACT if n.startswith(("GCE_METADATA_", "GOOGLE_CLOUD_"))]


# ---------------------------------------------------------------- 6. what the page says a check sends
def test_the_settings_page_says_what_a_check_sends_for_the_configured_provider(tmp_path, rsa_key, capsys):
    import fixtures
    from analyst_helpers import KEYS  # noqa: F401
    from app.analyst import check
    from app.web import create_app
    from conftest import Browser, ORIGIN, PASSWORD, bootstrap_token, make_settings
    f = tmp_path / "key.json"
    f.write_text(key_text(rsa_key))
    env = from_env(vertex_env(f))
    s = make_settings(tmp_path, **{k: getattr(env, k) for k in ("analyst_provider", "analyst_model", "analyst_project", "analyst_region",
                                                                 "analyst_credentials", "analyst_credentials_state",
                                                                 "analyst_credentials_problem", "analyst_vertex_account")})
    fixtures.build_published(s.published_dir, hostile=False)
    app = create_app(s, start_background=False)
    b = Browser(app)
    pre = b.pre_token("/bootstrap")
    assert b.c.post("/bootstrap", data={"token": bootstrap_token(s), "username": "admin", "password": PASSWORD, "password2": PASSWORD,
                                        "owner_rule": "yes", "csrf": pre}, headers={"Origin": ORIGIN}).status_code == 303
    t = b.get("/settings").text
    form = t[t.index('action="/settings/analyst/check"'):]
    form = form[:form.index("</form>")]
    from markupsafe import escape
    assert str(escape(check.SENDS["vertex"])) in form
    assert "the key itself is not sent) to oauth2.googleapis.com, then" in check.SENDS["vertex"]
    assert "the project, the region and the model name" in check.SENDS["vertex"]
    assert "before the statement is confirmed" in form and "no scan data" in form
    for provider_name in ("anthropic", "openai", "gemini", "bedrock", "vertex"):
        assert str(escape(check.SENDS[provider_name])) in t, provider_name
