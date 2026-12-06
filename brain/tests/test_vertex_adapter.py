"""The Vertex AI adapter (app/llm/vertex_client.py). Every request is answered by a stub put in place of the HTTP
transport's handle_request, so the real client the adapter builds (trust_env off, redirects off, the proxy setting) is
the one under test, and the stub records each request's host, proxy, headers and body. The service account key is
generated here at run time; the names are reserved (example-project, svc@example-project.iam.gserviceaccount.com).

Covered: only the two fixed hosts are contacted; nothing goes through the requests library, application default
credentials or the metadata server; the proxy setting reaches both requests and the environment's proxy and CA
variables do not; a redirect is an error and its Location is never requested; the JWT, the form body, token caching and
refresh, every failed token exchange; the key file's refusals; hostile project, region and model values; the adapter's
answers (finish reasons, safety blocks, usage, error bodies); and that neither the private key nor the access token
appears in a log line, an error, a repr, an audit entry, a page or an API response."""
import base64
import copy
import dataclasses
import json
import os
import subprocess
import sys
import textwrap
import urllib.parse
from types import SimpleNamespace as NS

import pytest

from app.config import Secret, Settings, from_env
from app.llm import base, factory, vertex_client as vc

EMAIL = "svc@example-project.iam.gserviceaccount.com"
KEY_ID = "0123456789abcdef0123456789abcdef01234567"
PROJECT = "example-project"
REGION = "europe-west4"
HOST = "europe-west4-aiplatform.googleapis.com"
TOKEN = "".join(["ya29.", "momus-test-access-", "token-Qx7Lm2Np9Rs4Tv8"])
SCHEMA = {"type": "object", "properties": {"answer": {"type": "string", "maxLength": 50}}, "required": ["answer"],
          "additionalProperties": False}
GOOD = json.dumps({"answer": "ok"})


# ---------------------------------------------------------------- the key, generated here
@pytest.fixture(scope="module")
def rsa_key():
    from cryptography.hazmat.primitives.asymmetric import rsa
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def pem(key, password=None):
    from cryptography.hazmat.primitives import serialization
    enc = serialization.BestAvailableEncryption(password) if password else serialization.NoEncryption()
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc).decode()


def key_text(key, **over):
    d = {"type": "service_account", "project_id": PROJECT, "private_key_id": KEY_ID, "private_key": pem(key),
         "client_email": EMAIL, "client_id": "100000000000000000001", "token_uri": vc.OAUTH_URL, "universe_domain": "googleapis.com"}
    d.update(over)
    return json.dumps({k: v for k, v in d.items() if v is not None})


def pem_body(key):
    """A run of the key's base64 text: if it appears anywhere, the key leaked."""
    lines = pem(key).splitlines()
    return lines[5]


# ---------------------------------------------------------------- the stub transport
class Wire:
    """Stands in for httpx2.HTTPTransport.handle_request. handler(req) returns (status, body, headers) or raises."""

    def __init__(self, handler=None):
        self.seen, self.handler = [], handler or default_handler

    def __call__(self, transport, request):
        import httpx2
        body = request.read()
        u = getattr(getattr(transport, "_pool", None), "_proxy_url", None)
        proxy = None if u is None else f"{u.scheme.decode()}://{u.host.decode()}:{u.port}"
        req = NS(host=request.url.host, url=str(request.url), method=request.method, proxy=proxy,
                 headers={k.lower(): v for k, v in request.headers.items()}, body=body)
        self.seen.append(req)
        status, payload, headers = self.handler(req)
        if not isinstance(payload, bytes):
            payload = json.dumps(payload).encode()
        return httpx2.Response(status, content=payload, headers=headers or {"content-type": "application/json"}, request=request)

    def hosts(self):
        return [r.host for r in self.seen]


def answer(text=GOOD, finish="STOP", tin=11, tout=5, thoughts=2, block=None):
    parts = [{"text": "thinking...", "thought": True}] + ([{"text": text}] if text is not None else [])
    out = {"candidates": [{"content": {"role": "model", "parts": parts}, "finishReason": finish}],
           "usageMetadata": {"promptTokenCount": tin, "candidatesTokenCount": tout, "thoughtsTokenCount": thoughts}}
    if block:
        out = {"promptFeedback": {"blockReason": block}, "usageMetadata": out["usageMetadata"]}
    return out


def token_ok(req):
    return 200, {"access_token": TOKEN, "expires_in": 3599, "token_type": "Bearer"}, None


def default_handler(req, model_answer=None):
    if req.host == vc.OAUTH_HOST:
        return token_ok(req)
    if req.url.endswith(":countTokens"):
        return 200, {"totalTokens": 1}, None
    return 200, model_answer or answer(), None


@pytest.fixture
def wire(monkeypatch):
    import httpx2
    w = Wire()
    monkeypatch.setattr(httpx2.HTTPTransport, "handle_request", lambda self, request: w(self, request))
    return w


def provider(rsa_key, region=REGION, proxy="", clock=None, **kw):
    return vc.VertexProvider("gemini-test-model", vc.parse_key(key_text(rsa_key)), PROJECT, region, 30, proxy=proxy,
                             **({"clock": clock} if clock else {}), **kw)


def b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


# ---------------------------------------------------------------- the transport guarantee
@pytest.fixture
def no_other_route(monkeypatch):
    """Every other way out raises: the requests library, application default credentials, the metadata server."""
    import requests
    import requests.adapters
    import google.auth
    from google.auth.compute_engine import _metadata

    def boom(*a, **kw):
        raise AssertionError("a request left through a forbidden route")
    for target, name in ((requests.Session, "send"), (requests.adapters.HTTPAdapter, "send"), (google.auth, "default"),
                         (_metadata, "get"), (_metadata, "ping"), (_metadata, "is_on_gce"), (_metadata, "get_project_id")):
        monkeypatch.setattr(target, name, boom)


def test_a_full_run_and_a_connection_check_use_only_the_two_fixed_hosts(tmp_path, wire, no_other_route, rsa_key, capsys):
    import fixtures
    from analyst_helpers import app_db, confirm, lab_settings, run
    from app.analyst import check
    from app.llm.mock import default_agent
    from app.web import create_app

    def handler(req):
        if req.host == vc.OAUTH_HOST:
            return token_ok(req)
        if req.url.endswith(":countTokens"):
            return 200, {"totalTokens": 1}, None
        d = json.loads(req.body)
        out = default_agent(d["systemInstruction"]["parts"][0]["text"], d["contents"][0]["parts"][0]["text"])
        return 200, answer(json.dumps(out)), None
    wire.handler = handler
    s = lab_settings(tmp_path)
    fixtures.build_published(s.published_dir, hostile=False)
    create_app(s, start_background=False)
    confirm(s)
    p = provider(rsa_key)
    r = run(s, p)
    assert r["outcome"] == "ok" and r["steps"] >= 3
    db = app_db(s)
    assert check.run(db, s, "admin", "127.0.0.1", build=lambda _s: p) == "ok"
    assert set(wire.hosts()) == {vc.OAUTH_HOST, HOST}
    assert wire.hosts().count(vc.OAUTH_HOST) == 1                       # one token, reused for every request of the run
    for req in wire.seen:
        assert req.url.startswith("https://") and req.method == "POST"
        if req.host == HOST:
            assert req.headers["authorization"] == "Bearer " + TOKEN
            assert req.url.startswith(f"https://{HOST}/v1beta1/projects/{PROJECT}/locations/{REGION}/publishers/google/models/gemini-test-model:")
        else:
            assert "authorization" not in req.headers
    # neither the key nor the token in the log, the run record, the audit log
    out = capsys.readouterr().out
    dump = json.dumps([dict(x) for x in db.execute("SELECT * FROM audit_log")] + [dict(x) for x in db.execute("SELECT * FROM agent_runs")]
                      + [dict(x) for x in db.execute("SELECT * FROM agent_steps")])
    for text in (out, dump, repr(p), str(p)):
        assert TOKEN not in text and pem_body(rsa_key) not in text and "PRIVATE KEY" not in text


def test_the_adapter_never_loads_requests_google_auth_or_the_sdk(tmp_path):
    """In a fresh interpreter: a token exchange, a generate call and a check, then none of those modules is loaded."""
    script = textwrap.dedent('''
        import json, os, sys
        sys.path.insert(0, os.path.join(os.environ["MOMUS_REPO"], "brain"))
        import httpx2
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.primitives import serialization
        from app.llm import vertex_client as vc
        k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
        acct = vc.parse_key(json.dumps({"type": "service_account", "private_key_id": "k1", "private_key": pem,
                                        "client_email": "svc@example-project.iam.gserviceaccount.com"}))
        def handle(self, request):
            if request.url.host == vc.OAUTH_HOST:
                body = {"access_token": "t", "expires_in": 3600}
            elif str(request.url).endswith(":countTokens"):
                body = {"totalTokens": 1}
            else:
                body = {"candidates": [{"content": {"parts": [{"text": "{}"}]}, "finishReason": "STOP"}]}
            return httpx2.Response(200, content=json.dumps(body).encode(), request=request)
        httpx2.HTTPTransport.handle_request = handle
        p = vc.VertexProvider("gemini-test-model", acct, "example-project", "global", 10)
        p.chat_json("s", "u", {"type": "object", "properties": {}, "required": [], "additionalProperties": False}, 10)
        p.check_model()
        print(json.dumps(sorted(m for m in sys.modules if m == "requests" or m.startswith(("requests.", "google.auth", "google.oauth2",
                                                                                          "google.genai", "urllib3")))))
    ''')
    path = tmp_path / "probe.py"
    path.write_text(script)
    r = subprocess.run([sys.executable, "-I", "-B", str(path)], capture_output=True, text=True, timeout=120, env=dict(os.environ))
    assert r.returncode == 0, r.stderr[-2000:]
    assert json.loads(r.stdout.strip().splitlines()[-1]) == []


def test_the_proxy_setting_reaches_both_requests(wire, rsa_key):
    p = provider(rsa_key, proxy="http://egress-proxy.invalid:3128")
    p.chat_json("S", "U", SCHEMA, 100)
    assert [(r.host, r.proxy) for r in wire.seen] == [(vc.OAUTH_HOST, "http://egress-proxy.invalid:3128"),
                                                       (HOST, "http://egress-proxy.invalid:3128")]


def test_proxy_and_ca_variables_in_the_environment_have_no_effect(wire, rsa_key, monkeypatch):
    for name in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy"):
        monkeypatch.setenv(name, "http://env-proxy.invalid:9")
    for name in ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"):
        monkeypatch.setenv(name, "/nonexistent/planted-ca.pem")
    monkeypatch.setenv("SSL_CERT_DIR", "/nonexistent/planted-ca-dir")
    monkeypatch.setenv("NO_PROXY", "*")
    p = provider(rsa_key)
    p.chat_json("S", "U", SCHEMA, 100)
    p.check_model()
    assert [r.proxy for r in wire.seen] == [None, None, None]
    assert p._http.trust_env is False and p._http.follow_redirects is False


@pytest.mark.parametrize("where", ["token", "api"])
def test_a_redirect_is_an_error_and_its_location_is_never_requested(wire, rsa_key, where, capsys):
    def handler(req):
        if (where == "token") == (req.host == vc.OAUTH_HOST):
            return 307, b"", {"location": "https://evil.invalid/steal"}
        return default_handler(req)
    wire.handler = handler
    p = provider(rsa_key)
    with pytest.raises(base.LLMError) as e:
        p.chat_json("S", "U", SCHEMA, 100)
    assert type(e.value) is base.Unavailable and str(e.value) == base.E_UNAVAILABLE
    assert "evil.invalid" not in " ".join(r.url for r in wire.seen)
    assert len(wire.seen) == (1 if where == "token" else 2)
    with pytest.raises(base.LLMError):
        p.check_model()
    assert "evil.invalid" not in " ".join(r.url for r in wire.seen)


def test_the_host_is_checked_before_each_send(wire, rsa_key):
    p = provider(rsa_key)
    p.host = "evil.invalid"                              # as if the derived host had been changed after validation
    with pytest.raises(base.Unavailable):
        p.chat_json("S", "U", SCHEMA, 100)
    assert wire.hosts() == [vc.OAUTH_HOST]
    with pytest.raises(base.Unavailable):
        p._send("token", "https://evil.invalid/token", 100)
    with pytest.raises(base.Unavailable):
        p._send("token", "http://oauth2.googleapis.com/token", 100)
    with pytest.raises(base.Unavailable):
        p._send("token", "https://oauth2.googleapis.com:8443/token", 100)
    assert wire.hosts() == [vc.OAUTH_HOST]


# ---------------------------------------------------------------- the token exchange
def test_the_jwt_and_the_form_body(wire, rsa_key):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    p = provider(rsa_key, clock=lambda: 1900000000.0)
    p.chat_json("S", "U", SCHEMA, 100)
    t = wire.seen[0]
    assert t.url == "https://oauth2.googleapis.com/token" and t.headers["content-type"] == "application/x-www-form-urlencoded"
    form = urllib.parse.parse_qs(t.body.decode(), strict_parsing=True)
    assert sorted(form) == ["assertion", "grant_type"] and form["grant_type"] == ["urn:ietf:params:oauth:grant-type:jwt-bearer"]
    h, c, sig = form["assertion"][0].split(".")
    header, claims = json.loads(b64d(h)), json.loads(b64d(c))
    assert header == {"alg": "RS256", "typ": "JWT", "kid": KEY_ID}
    assert claims == {"iss": EMAIL, "scope": "https://www.googleapis.com/auth/cloud-platform", "aud": "https://oauth2.googleapis.com/token",
                      "iat": 1900000000, "exp": 1900003600}
    rsa_key.public_key().verify(b64d(sig), f"{h}.{c}".encode(), padding.PKCS1v15(), hashes.SHA256())   # raises when wrong


def test_the_token_is_cached_until_shortly_before_it_expires(wire, rsa_key):
    now = [1900000000.0]
    p = provider(rsa_key, clock=lambda: now[0])
    p.chat_json("S", "U", SCHEMA, 100)
    now[0] += 3000                                       # expires_in 3599: still more than five minutes left
    p.chat_json("S", "U", SCHEMA, 100)
    assert wire.hosts().count(vc.OAUTH_HOST) == 1
    now[0] += 400                                        # less than five minutes left: a new token first
    p.chat_json("S", "U", SCHEMA, 100)
    assert wire.hosts() == [vc.OAUTH_HOST, HOST, HOST, vc.OAUTH_HOST, HOST]


def test_a_token_rejected_by_the_api_is_not_reused(wire, rsa_key):
    calls = []

    def handler(req):
        if req.host == HOST:
            calls.append(1)
            if len(calls) == 1:
                return 401, {"error": {"code": 401, "status": "UNAUTHENTICATED"}}, None
        return default_handler(req)
    wire.handler = handler
    p = provider(rsa_key)
    with pytest.raises(base.AuthError):
        p.chat_json("S", "U", SCHEMA, 100)
    p.chat_json("S", "U", SCHEMA, 100)
    assert wire.hosts() == [vc.OAUTH_HOST, HOST, vc.OAUTH_HOST, HOST]


def _token_case(kind):
    import httpx2
    if kind == "timeout":
        def h(req):
            if req.host == vc.OAUTH_HOST:
                raise httpx2.ReadTimeout("planted")
            return default_handler(req)
        return h
    answers = {
        "invalid_grant": (400, {"error": "invalid_grant", "error_description": "SECRET-IN-ERROR-BODY " + TOKEN}),
        "401": (401, {"error": "unauthorized_client", "error_description": "SECRET-IN-ERROR-BODY"}),
        "403": (403, {"error": "access_denied", "error_description": "SECRET-IN-ERROR-BODY"}),
        "500": (500, b"SECRET-IN-ERROR-BODY"),
        "bad-json": (200, b"{not json SECRET-IN-ERROR-BODY"),
        "no-token": (200, {"expires_in": 3600, "token_type": "Bearer", "note": "SECRET-IN-ERROR-BODY"}),
        "huge": (200, b'{"access_token": "' + b"A" * (200 * 1024) + b'", "expires_in": 3600}'),
        "token-with-newline": (200, {"access_token": "abc\r\nX-Injected: 1", "expires_in": 3600}),
    }
    status, body = answers[kind]
    return lambda req: (status, body, None) if req.host == vc.OAUTH_HOST else default_handler(req)


@pytest.mark.parametrize("kind,want", [("invalid_grant", base.AuthError), ("401", base.AuthError), ("403", base.NoAccess),
                                       ("500", base.Unavailable), ("timeout", base.Timeout), ("bad-json", base.Unavailable),
                                       ("no-token", base.Unavailable), ("huge", base.Unavailable),
                                       ("token-with-newline", base.Unavailable)])
def test_a_failed_token_exchange_is_one_fixed_error(wire, rsa_key, kind, want, capsys):
    wire.handler = _token_case(kind)
    p = provider(rsa_key)
    with pytest.raises(base.LLMError) as e:
        p.chat_json("S", "U", SCHEMA, 100)
    assert type(e.value) is want and str(e.value) == want.default
    assert e.value.__cause__ is None
    assert wire.hosts() == [vc.OAUTH_HOST]                       # no API request without a token
    out = capsys.readouterr().out
    assert "analyst: vertex token failed:" in out
    for text in (out, str(e.value), repr(e.value)):
        assert "SECRET-IN-ERROR-BODY" not in text and TOKEN not in text and pem_body(rsa_key) not in text


# ---------------------------------------------------------------- the key file
def vertex_env(path, **kw):
    e = {"MOMUS_ANALYST_PROVIDER": "vertex", "MOMUS_ANALYST_MODEL": "gemini-test-model", "MOMUS_ANALYST_PROJECT": PROJECT,
         "MOMUS_ANALYST_REGION": REGION, "MOMUS_ANALYST_CREDENTIALS_FILE": str(path)}
    e.update(kw)
    return e


def test_a_valid_key_file_is_read_whole_and_never_shown(tmp_path, rsa_key):
    f = tmp_path / "key.json"
    f.write_text(key_text(rsa_key))
    s = from_env(vertex_env(f))
    assert s.analyst_credentials_state == "ok" and factory.problem(s) is None
    assert pem_body(rsa_key) not in repr(s) and pem_body(rsa_key) not in str(s.analyst_credentials)
    acct = vc.parse_key(s.analyst_credentials.reveal())
    assert repr(acct) == str(acct) == "ServiceAccount()"
    with pytest.raises(TypeError):
        copy.deepcopy(acct)
    p = factory.build(s)
    assert isinstance(p, vc.VertexProvider) and pem_body(rsa_key) not in repr(p)


def test_the_key_never_comes_from_an_environment_variable(rsa_key):
    s = from_env({"MOMUS_ANALYST_PROVIDER": "vertex", "MOMUS_ANALYST_MODEL": "m", "MOMUS_ANALYST_PROJECT": PROJECT,
                  "MOMUS_ANALYST_REGION": REGION, "MOMUS_ANALYST_CREDENTIALS": key_text(rsa_key),
                  "GOOGLE_APPLICATION_CREDENTIALS": "/nonexistent/adc.json", "MOMUS_ANALYST_API_KEY": "dummy-not-a-key"})
    assert s.analyst_credentials_state == "" and not s.analyst_credentials
    assert factory.problem(s) == vc.E_NO_KEY_FILE


def _refusals(tmp_path, rsa_key):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    ec_pem = ec.generate_private_key(ec.SECP256R1()).private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                                    serialization.NoEncryption()).decode()
    cases = {
        "not-json": ("this is not json", vc.E_KEY_JSON),
        "json-list": ("[1, 2]", vc.E_KEY_JSON),
        "bom": ("﻿" + key_text(rsa_key), vc.E_KEY_JSON),
        "too-large": (key_text(rsa_key, padding="x" * (17 * 1024)), vc.E_KEY_SIZE),
        "other-type": (key_text(rsa_key, type="authorized_user"), vc.E_KEY_FIELDS),
        "no-email": (key_text(rsa_key, client_email=None), vc.E_KEY_FIELDS),
        "no-key-id": (key_text(rsa_key, private_key_id=None), vc.E_KEY_FIELDS),
        "no-key": (key_text(rsa_key, private_key=None), vc.E_KEY_FIELDS),
        "ec-key": (key_text(rsa_key, private_key=ec_pem), vc.E_KEY_FIELDS),
        "passphrase": (key_text(rsa_key, private_key=pem(rsa_key, b"momus-test-passphrase")), vc.E_KEY_FIELDS),
        "garbage-pem": (key_text(rsa_key, private_key="-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"), vc.E_KEY_FIELDS),
        "token-uri": (key_text(rsa_key, token_uri="https://evil.invalid/token"), vc.E_KEY_DEST),
        "token-uri-http": (key_text(rsa_key, token_uri="http://oauth2.googleapis.com/token"), vc.E_KEY_DEST),
        "universe": (key_text(rsa_key, universe_domain="evil.invalid"), vc.E_KEY_DEST),
    }
    return cases


def test_each_key_file_refusal_is_one_fixed_sentence_and_builds_nothing(tmp_path, rsa_key, wire):
    for name, (text, want) in _refusals(tmp_path, rsa_key).items():
        f = tmp_path / f"{name}.json"
        f.write_bytes(text.encode("utf-8"))
        s = from_env(vertex_env(f))
        assert factory.problem(s) == want, name
        with pytest.raises(base.NotConfigured) as e:
            factory.build(s)
        assert str(e.value) == want and "SECRET" not in str(e.value) and pem_body(rsa_key) not in str(e.value), name
    assert wire.seen == []


def test_a_link_a_folder_or_an_unreadable_file_is_refused(tmp_path, rsa_key):
    real = tmp_path / "real.json"
    real.write_text(key_text(rsa_key))
    link = tmp_path / "link.json"
    link.symlink_to(real)
    folder = tmp_path / "folder"
    folder.mkdir()
    for path in (link, folder, tmp_path / "missing.json"):
        s = from_env(vertex_env(path))
        assert s.analyst_credentials_state == "unreadable" and factory.problem(s) == vc.E_KEY_UNREADABLE, path
    locked = tmp_path / "locked.json"
    locked.write_text(key_text(rsa_key))
    locked.chmod(0)
    if os.access(locked, os.R_OK):                      # root reads it anyway; the test container runs as a normal user
        pytest.skip("running as root")
    s = from_env(vertex_env(locked))
    assert s.analyst_credentials_state == "unreadable" and factory.problem(s) == vc.E_KEY_UNREADABLE


# ---------------------------------------------------------------- project, region and model
HOSTILE = ("evil.example", "europe-west4/../x", "..", "https://evil.example", "europe-west4\n", "europe west4", "EUROPE-WEST4",
           "a" * 60, "europe-west4.evil.example", "us", "")


def test_hostile_values_are_refused_before_any_request(tmp_path, rsa_key, wire):
    f = tmp_path / "key.json"
    f.write_text(key_text(rsa_key))
    acct = vc.parse_key(key_text(rsa_key))
    for bad in HOSTILE:
        s = dataclasses.replace(from_env(vertex_env(f)), analyst_region=bad)
        assert factory.problem(s) in (vc.E_REGION, vc.E_NO_REGION), repr(bad)
        with pytest.raises(base.NotConfigured):
            vc.VertexProvider("gemini-test-model", acct, PROJECT, bad, 30)
    for bad in ("Example-Project", "exa", "example-project/..", "example project", "a" * 40, "-example-project", "example-project-",
                "example-project\n", "https://evil", "..", "example.project", ""):
        s = dataclasses.replace(from_env(vertex_env(f)), analyst_project=bad)
        assert factory.problem(s) in (vc.E_PROJECT, vc.E_NO_PROJECT), repr(bad)
        with pytest.raises(base.NotConfigured):
            vc.VertexProvider("gemini-test-model", acct, bad, REGION, 30)
    for bad in ("gemini/../x", "..", "a..b", "gemini x", "https://evil.example/m", "gemini\n", "x" * 150, "models/gemini", "gemini?x=1",
                "gemini#x", "gemini%2F..", "-gemini"):
        s = dataclasses.replace(from_env(vertex_env(f)), analyst_model=bad)
        assert factory.problem(s) in (vc.E_MODEL_NAME, "No model is configured: set MOMUS_ANALYST_MODEL."), repr(bad)
        with pytest.raises(base.NotConfigured):
            vc.VertexProvider(bad, acct, PROJECT, REGION, 30)
    assert wire.seen == []


def test_regions_and_global_map_to_their_hosts(wire, rsa_key):
    for region, host in (("europe-west4", "europe-west4-aiplatform.googleapis.com"), ("us-central1", "us-central1-aiplatform.googleapis.com"),
                         ("northamerica-northeast1", "northamerica-northeast1-aiplatform.googleapis.com"),
                         ("global", "aiplatform.googleapis.com")):
        wire.seen.clear()
        p = provider(rsa_key, region=region)
        p.chat_json("S", "U", SCHEMA, 100)
        assert wire.seen[-1].url == (f"https://{host}/v1beta1/projects/{PROJECT}/locations/{region}/publishers/google/models/"
                                     "gemini-test-model:generateContent"), region
        s = Settings(analyst_provider="vertex", analyst_model="m", analyst_project=PROJECT, analyst_region=region)
        assert factory.vertex_host(s) == host and host in factory.label(s)


# ---------------------------------------------------------------- the adapter's answers (shapes written from the documented REST API)
def make(rsa_key, wire, *answers):
    items = list(answers)

    def handler(req):
        if req.host == vc.OAUTH_HOST:
            return token_ok(req)
        item = items.pop(0)
        return item if isinstance(item, tuple) else (200, item, None)
    wire.handler = handler
    return provider(rsa_key)


def test_the_request_body(wire, rsa_key):
    p = make(rsa_key, wire, answer())
    r = p.chat_json("SYSTEM TEXT", "USER TEXT", SCHEMA, 1234)
    assert r.data == {"answer": "ok"} and (r.tokens_in, r.tokens_out) == (11, 7)
    req = wire.seen[-1]
    assert req.headers["content-type"] == "application/json"
    body = json.loads(req.body)
    assert body["contents"] == [{"role": "user", "parts": [{"text": "USER TEXT"}]}]
    assert body["systemInstruction"]["parts"] == [{"text": "SYSTEM TEXT\n\n" + base.JSON_SYSTEM_SUFFIX}]
    assert body["generationConfig"] == {"maxOutputTokens": 1234, "responseMimeType": "application/json",
                                        "responseJsonSchema": {"type": "object", "properties": {"answer": {"type": "string"}},
                                                               "required": ["answer"], "additionalProperties": False}}
    assert sorted(body) == ["contents", "generationConfig", "systemInstruction"]


def test_text_answers_and_thought_parts(wire, rsa_key):
    p = make(rsa_key, wire, answer("plain answer"))
    r = p.chat_text("S", "U", 100)
    assert r.text == "plain answer" and "generationConfig" in json.loads(wire.seen[-1].body)
    assert "responseMimeType" not in json.loads(wire.seen[-1].body)["generationConfig"]


@pytest.mark.parametrize("resp,want", [
    (answer(finish="MAX_TOKENS"), base.OutputLimit), (answer(finish="SAFETY"), base.Refused), (answer(finish="RECITATION"), base.Refused),
    (answer(finish="PROHIBITED_CONTENT"), base.Refused), (answer(block="SAFETY"), base.Refused), (answer(finish="OTHER"), base.BadResponse),
    ({"candidates": [], "usageMetadata": {"promptTokenCount": 3}}, base.BadResponse), (answer(text=None), base.BadResponse),
    (answer(text="   "), base.BadResponse), (answer(text="not json at all"), base.BadResponse), ([1, 2], base.BadResponse),
])
def test_finish_reasons_blocks_and_bad_answers(wire, rsa_key, resp, want):
    p = make(rsa_key, wire, resp)
    with pytest.raises(base.LLMError) as e:
        p.chat_json("S", "U", SCHEMA, 100)
    assert type(e.value) is want


def test_a_bad_answer_still_counts_its_tokens(wire, rsa_key):
    p = make(rsa_key, wire, answer(text="not json", tin=40, tout=9, thoughts=3))
    with pytest.raises(base.BadResponse) as e:
        p.chat_json("S", "U", SCHEMA, 100)
    assert base.tokens_of(e.value) == (40, 12)


@pytest.mark.parametrize("status,want", [(400, base.RequestRejected), (401, base.AuthError), (403, base.NoAccess), (404, base.BadModel),
                                         (429, base.RateLimited), (500, base.Unavailable), (503, base.Unavailable), (504, base.Timeout)])
def test_each_api_error_maps_to_one_fixed_message(wire, rsa_key, status, want, capsys):
    err = {"error": {"code": status, "message": "SECRET-IN-ERROR-BODY " + TOKEN, "status": "PERMISSION_DENIED"}}
    p = make(rsa_key, wire, (status, err, None), (status, err, None))
    with pytest.raises(base.LLMError) as e:
        p.chat_json("S", "U", SCHEMA, 100)
    assert type(e.value) is want and str(e.value) == want.default and e.value.__cause__ is None
    with pytest.raises(base.LLMError) as e2:
        p.check_model()
    assert type(e2.value) is want and getattr(e2.value, "http_status", None) == status
    out = capsys.readouterr().out
    assert f"analyst: vertex call failed: {want.__name__} status={status}" in out
    for text in (out, str(e.value), repr(e.value)):
        assert "SECRET-IN-ERROR-BODY" not in text and TOKEN not in text


def test_an_oversized_api_answer_is_refused(wire, rsa_key):
    p = make(rsa_key, wire, (200, b"x" * (vc.MAX_API_ANSWER + 10), None))
    with pytest.raises(base.Unavailable):
        p.chat_json("S", "U", SCHEMA, 100)


def test_the_connection_check_sends_only_the_fixed_word(wire, rsa_key):
    p = make(rsa_key, wire, {"totalTokens": 1})
    p.check_model()
    req = wire.seen[-1]
    assert req.url == f"https://{HOST}/v1beta1/projects/{PROJECT}/locations/{REGION}/publishers/google/models/gemini-test-model:countTokens"
    assert json.loads(req.body) == {"contents": [{"role": "user", "parts": [{"text": "ping"}]}]}
    p2 = make(rsa_key, wire, {"unexpected": True})
    with pytest.raises(base.BadResponse):
        p2.check_model()


def test_the_per_call_timeout_follows_the_providers_setting(wire, rsa_key, monkeypatch):
    seen = []
    import httpx2
    real = httpx2.Client.build_request

    def spy(self, *a, **kw):
        seen.append(kw.get("timeout"))
        return real(self, *a, **kw)
    monkeypatch.setattr(httpx2.Client, "build_request", spy)
    p = provider(rsa_key)
    p.timeout_seconds = 17                                # the loop lowers it as the run's time runs out
    p.chat_json("S", "U", SCHEMA, 100)
    assert seen == [17.0, 17.0]


# ---------------------------------------------------------------- the environment guard
NEW_NAMES = ("GCE_METADATA_HOST", "GCE_METADATA_ROOT", "GCE_METADATA_IP", "GCE_METADATA_TIMEOUT", "GCE_METADATA_DETECT_RETRIES",
             "GCE_METADATA_MTLS_MODE", "NO_GCE_CHECK", "GCLOUD_PROJECT", "GOOGLE_CLOUD_QUOTA_PROJECT", "GOOGLE_API_CERTIFICATE_CONFIG",
             "GOOGLE_API_ENABLE_RUNTIME_BOUND_TOKEN", "APPENGINE_RUNTIME", "CLOUDSDK_CONFIG", "CLOUDSDK_CORE_PROJECT",
             "GOOGLE_AUTH_TRUST_BOUNDARY_ENABLED", "GOOGLE_AUTH_WEBAUTHN_PLUGIN", "GOOGLE_APPLICATION_CREDENTIALS",
             "GOOGLE_CLOUD_PROJECT", "GOOGLE_CLOUD_LOCATION", "GOOGLE_API_USE_MTLS_ENDPOINT", "GOOGLE_API_USE_CLIENT_CERTIFICATE",
             "GOOGLE_CLOUD_UNIVERSE_DOMAIN", "GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES", "GOOGLE_EXTERNAL_ACCOUNT_ID",
             "GOOGLE_API_PREVENT_AGENT_TOKEN_SHARING_FOR_GCP_SERVICES",
             "GOOGLE_SDK_EXPERIMENTAL_PYTHON_REGIONAL_ACCESS_BOUNDARY_LOOKUP_ENABLED", "CLOUDSDK_CONTEXT_AWARE_USE_CLIENT_CERTIFICATE")


def test_the_google_auth_variables_are_removed_and_listed_by_name(monkeypatch, capsys):
    from app.llm import envguard
    for n in NEW_NAMES:
        monkeypatch.setenv(n, "planted-value-" + n.lower())
    gone = envguard.scrub_at_start()
    assert set(NEW_NAMES) <= set(gone) and not any(n in os.environ for n in NEW_NAMES)
    out = capsys.readouterr().out
    assert all(n in out for n in NEW_NAMES) and "planted-value-" not in out


def test_settings_repr_and_the_api_never_hold_the_key_text(rsa_key, tmp_path):
    f = tmp_path / "key.json"
    f.write_text(key_text(rsa_key))
    s = from_env(vertex_env(f))
    assert "analyst_credentials=" not in repr(s) and pem_body(rsa_key) not in repr(s)
    assert s.analyst_credentials == Secret(key_text(rsa_key)) and repr(s.analyst_credentials) == "Secret(set)"


def test_no_page_audit_entry_or_api_response_holds_the_key_or_the_token(tmp_path, rsa_key, wire, capsys):
    """A configured (not lab) install with Vertex AI: a run, a connection check, then every page and API response
    that shows the analyst, the run, the settings or the audit log."""
    import fixtures
    from analyst_helpers import confirm, run
    from app.llm.mock import default_agent
    from app.web import create_app
    from conftest import Browser, ORIGIN, PASSWORD, bootstrap_token, make_settings

    def handler(req):
        if req.host == vc.OAUTH_HOST:
            return token_ok(req)
        if req.url.endswith(":countTokens"):
            return 200, {"totalTokens": 1}, None
        d = json.loads(req.body)
        return 200, answer(json.dumps(default_agent(d["systemInstruction"]["parts"][0]["text"], d["contents"][0]["parts"][0]["text"]))), None
    wire.handler = handler
    f = tmp_path / "momus_analyst_vertex_key"
    f.write_text(key_text(rsa_key))
    env = from_env(vertex_env(f))
    s = make_settings(tmp_path, analyst_provider="vertex", analyst_model="gemini-test-model", analyst_project=PROJECT, analyst_region=REGION,
                      analyst_credentials=env.analyst_credentials, analyst_credentials_state=env.analyst_credentials_state,
                      analyst_credentials_problem=env.analyst_credentials_problem, analyst_vertex_account=env.analyst_vertex_account)
    assert factory.problem(s) is None
    fixtures.build_published(s.published_dir, hostile=False)
    app = create_app(s, start_background=False)
    b = Browser(app)
    pre = b.pre_token("/bootstrap")
    assert b.c.post("/bootstrap", data={"token": bootstrap_token(s), "username": "admin", "password": PASSWORD, "password2": PASSWORD,
                                        "owner_rule": "yes", "csrf": pre}, headers={"Origin": ORIGIN}).status_code == 303
    b.refresh_csrf()
    confirm(s)
    r = run(s, factory.build(s))
    assert r["outcome"] == "ok"
    chk = b.post("/settings/analyst/check")
    assert "msg=" in chk.headers["location"]
    assert set(wire.hosts()) == {vc.OAUTH_HOST, HOST}
    bodies = [b.get(p).text for p in ("/settings", "/analyst", f"/analyst/runs/{r['id']}", "/audit", chk.headers["location"])]
    bodies += [json.dumps(b.get(p).json()) for p in ("/api/v1/settings", "/api/v1/analyst", f"/api/v1/analyst/runs/{r['id']}", "/api/v1/audit")]
    assert "location europe-west4 (europe-west4-aiplatform.googleapis.com and" in bodies[0] and "read (its content is never shown)" in bodies[0]
    out = capsys.readouterr().out
    for text in bodies + [out]:
        assert TOKEN not in text and pem_body(rsa_key) not in text and "PRIVATE KEY" not in text and KEY_ID not in text
        assert str(f) not in text
