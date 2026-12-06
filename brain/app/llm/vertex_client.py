"""Adapter for Gemini models on Google Cloud Vertex AI, over the documented REST API, through one HTTP client built here.

Two requests, to two fixed hosts, and nothing else:
  token  POST https://oauth2.googleapis.com/token, form body grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer and
         assertion=<an RS256-signed JWT: iss the service account email, scope cloud-platform, aud the token endpoint,
         iat, exp at most one hour later>, signed with the service account key from MOMUS_ANALYST_CREDENTIALS_FILE.
  model  POST https://{host}/v1beta1/projects/{project}/locations/{location}/publishers/google/models/{model}:generateContent
         (and :countTokens for the connection check), "Authorization: Bearer <access token>". {host} is
         {region}-aiplatform.googleapis.com, or aiplatform.googleapis.com for the location global.

This module imports neither the google-genai SDK nor google-auth, and makes no request through the `requests` library,
through application default credentials, or to the metadata address 169.254.169.254. Here:
  - every request goes through one httpx2 client: trust_env=False, follow_redirects=False, the configured timeout,
    MOMUS_ANALYST_PROXY or no proxy;
  - before each send the URL is checked: https, port 443, and the host exactly oauth2.googleapis.com or the one API
    host derived from the validated region; a redirect answer is an error and its Location is never requested;
  - the token endpoint is a constant; a key file whose token_uri or universe_domain names anything else is refused;
  - the access token is held in memory only, reused until shortly before it expires, and never logged or shown.

Structured output is the provider's own (generationConfig.responseMimeType application/json and responseJsonSchema,
the field names the pinned SDK sends for Vertex). One attempt per request, no retries."""
import base64
import json
import re
import threading
import time

from .base import (AuthError, BadResponse, NoAccess, NotConfigured, OutputLimit, Provider, RateLimited, Refused, Timeout, Unavailable,
                   by_status, clamp_tokens, spent)
from .schema import wire

NAME = "vertex"
OAUTH_HOST = "oauth2.googleapis.com"
OAUTH_URL = "https://oauth2.googleapis.com/token"
SCOPE = "https://www.googleapis.com/auth/cloud-platform"
GRANT_TYPE = "urn:ietf:params:oauth:grant-type:jwt-bearer"
UNIVERSE = "googleapis.com"
API_VERSION = "v1beta1"      # the version the pinned google-genai SDK uses for Vertex AI; responseJsonSchema is sent as that SDK sends it
TOKEN_LIFETIME = 3600            # the JWT's exp - iat, the most Google accepts
REFRESH_MARGIN = 300             # a cached token is replaced this many seconds before it expires
MAX_TOKEN_ANSWER = 64 * 1024     # bytes read from the token endpoint at most
MAX_API_ANSWER = 4 * 1024 * 1024 # bytes read from the model endpoint at most
MAX_KEY_FILE_BYTES = 16 * 1024
CHECK_TEXT = "ping"              # the whole content of the connection check's countTokens request

REGION_RE = re.compile(r"[a-z]{2,15}-[a-z]{2,15}[0-9]{1,2}")              # always fullmatch; or the word global
PROJECT_RE = re.compile(r"[a-z][a-z0-9-]{4,28}[a-z0-9]")                 # Google Cloud project id rules
MODEL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@-]{0,127}")              # one path segment; ".." refused separately

E_NO_PROJECT = "Set MOMUS_ANALYST_PROJECT (the Google Cloud project id) for Vertex AI."
E_PROJECT = "MOMUS_ANALYST_PROJECT is not a Google Cloud project id (6 to 30 lower-case letters, digits and hyphens)."
E_NO_REGION = "Set MOMUS_ANALYST_REGION (a Google Cloud region such as europe-west4, or global) for Vertex AI."
E_REGION = "MOMUS_ANALYST_REGION is not a Google Cloud region name (for example europe-west4) or global."
E_MODEL_NAME = "MOMUS_ANALYST_MODEL is not a Vertex AI model id (for example gemini-2.5-flash)."
E_NO_KEY_FILE = "Set MOMUS_ANALYST_CREDENTIALS_FILE (the service account key file, as a Docker secret) for Vertex AI."
E_KEY_UNREADABLE = ("The file named by MOMUS_ANALYST_CREDENTIALS_FILE could not be read: it must be a regular file the brain "
                    "can read, not itself a symbolic link or a folder.")
E_KEY_SIZE = "The file named by MOMUS_ANALYST_CREDENTIALS_FILE is larger than 16 KiB, so it is not a service account key."
E_KEY_JSON = "The file named by MOMUS_ANALYST_CREDENTIALS_FILE is not a JSON service account key file."
E_KEY_FIELDS = ("The file named by MOMUS_ANALYST_CREDENTIALS_FILE is not a service account key with client_email, "
                "private_key_id and an unencrypted RSA private_key in PEM form.")
E_NO_CRYPTO = ("The Vertex AI adapter cannot load the cryptography library it signs token requests with, so Vertex AI is not "
               "configured in this image.")
E_KEY_DEST = ("The file named by MOMUS_ANALYST_CREDENTIALS_FILE names a token_uri other than https://oauth2.googleapis.com/token "
              "or a universe_domain other than googleapis.com, so it is refused.")
_COMPLETE = ("STOP",)
_OUTPUT_LIMIT = ("MAX_TOKENS",)
_DECLINED = ("SAFETY", "RECITATION", "LANGUAGE", "BLOCKLIST", "PROHIBITED_CONTENT", "SPII", "IMAGE_SAFETY",
             "IMAGE_PROHIBITED_CONTENT", "IMAGE_RECITATION", "MODEL_ARMOR")


# ---------------------------------------------------------------- settings checks (no I/O, no SDK)
def region_problem(region):
    if not region:
        return E_NO_REGION
    if region != "global" and not REGION_RE.fullmatch(region):
        return E_REGION
    return None


def project_problem(project):
    if not project:
        return E_NO_PROJECT
    if not PROJECT_RE.fullmatch(project):
        return E_PROJECT
    return None


def model_problem(model):
    if not MODEL_RE.fullmatch(model or "") or ".." in model:
        return E_MODEL_NAME
    return None


def api_host(region):
    if region_problem(region):
        raise NotConfigured(region_problem(region))
    return "aiplatform.googleapis.com" if region == "global" else f"{region}-aiplatform.googleapis.com"


# ---------------------------------------------------------------- the service account key
class ServiceAccount:
    """A parsed service account key. Only the email, the key id and the private key object are kept; repr shows
    none of them."""
    __slots__ = ("email", "key_id", "_key")

    def __init__(self, email, key_id, key):
        self.email, self.key_id, self._key = email, key_id, key

    def __repr__(self):
        return "ServiceAccount()"

    __str__ = __repr__

    def __reduce__(self):
        raise TypeError("a ServiceAccount cannot be pickled")

    def sign(self, data):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding
        return self._key.sign(data, padding.PKCS1v15(), hashes.SHA256())


def parse_key(text):
    """The ServiceAccount in a key file's text, or NotConfigured with one fixed sentence. Nothing from the file
    chooses a destination: token_uri and universe_domain are only compared with Google's public values."""
    account, why = _check_key(text)
    if why:
        raise NotConfigured(why)
    return account


def check_key(text):
    """(ServiceAccount or None, None or a fixed sentence): the one parse of a key file, done when the settings are read."""
    return _check_key(text)


def key_problem(text):
    """One of the fixed E_KEY_* sentences (or E_NO_KEY_FILE), or None when the key file is accepted."""
    return _check_key(text)[1]


def _check_key(text):
    """(ServiceAccount, None) or (None, a fixed sentence). The sentence is always one of this module's constants."""
    if not isinstance(text, str) or not text:
        return None, E_NO_KEY_FILE
    if len(text.encode("utf-8")) > MAX_KEY_FILE_BYTES:
        return None, E_KEY_SIZE
    try:
        d = json.loads(text)
    except (ValueError, RecursionError):
        d = None
    if not isinstance(d, dict):
        return None, E_KEY_JSON
    if ("token_uri" in d and d["token_uri"] != OAUTH_URL) or ("universe_domain" in d and d["universe_domain"] != UNIVERSE):
        return None, E_KEY_DEST
    email, kid, pem = d.get("client_email"), d.get("private_key_id"), d.get("private_key")
    if d.get("type") != "service_account" or not all(isinstance(v, str) and v for v in (email, kid, pem)):
        return None, E_KEY_FIELDS
    if len(email) > 320 or not re.fullmatch(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+", email) or len(kid) > 128:
        return None, E_KEY_FIELDS
    if not pem.lstrip().startswith(("-----BEGIN PRIVATE KEY-----", "-----BEGIN RSA PRIVATE KEY-----")):
        return None, E_KEY_FIELDS
    try:
        key = _load_rsa(pem)
    except ImportError:
        return None, E_NO_CRYPTO
    if key is None:
        return None, E_KEY_FIELDS
    return ServiceAccount(email, kid, key), None


def _load_rsa(pem):
    """The unencrypted RSA private key (2048 bits or more) in pem, or None. ImportError when cryptography is missing."""
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    try:
        key = load_pem_private_key(pem.encode("utf-8"), password=None)
    except Exception:        # encrypted, malformed, or an unsupported key: refused
        return None
    return key if isinstance(key, rsa.RSAPrivateKey) and key.key_size >= 2048 else None


def _b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def assertion(account, now):
    """The signed JWT for the token request."""
    header = {"alg": "RS256", "typ": "JWT", "kid": account.key_id}
    claims = {"iss": account.email, "scope": SCOPE, "aud": OAUTH_URL, "iat": int(now), "exp": int(now) + TOKEN_LIFETIME}
    signing = _b64(json.dumps(header, separators=(",", ":")).encode()) + "." + _b64(json.dumps(claims, separators=(",", ":")).encode())
    return signing + "." + _b64(account.sign(signing.encode("ascii")))


# ---------------------------------------------------------------- HTTP
def http_client(timeout_seconds, proxy=""):
    """trust_env=False (no proxy, CA bundle or netrc variable), no redirects, MOMUS_ANALYST_PROXY or no proxy."""
    import httpx2
    return httpx2.Client(trust_env=False, follow_redirects=False, timeout=float(timeout_seconds), proxy=proxy or None)


def _log(stage, cls, status):
    print(f"analyst: {NAME} {stage} failed: {cls.__name__} status={status}", flush=True)


def _fail(stage, cls, status=None):
    _log(stage, cls, status)
    e = cls()
    e.http_status = status
    return e


class VertexProvider(Provider):
    name = NAME
    structured = "native"

    def __init__(self, model, account, project, region, timeout_seconds, proxy="", http=None, clock=time.time):
        super().__init__(model, timeout_seconds)
        why = model_problem(model) or project_problem(project) or region_problem(region)
        if why:
            raise NotConfigured(why)
        if not isinstance(account, ServiceAccount):
            raise NotConfigured(E_NO_KEY_FILE)
        self._account, self.project, self.region = account, project, region
        self.host = api_host(region)
        self._make_http = (lambda: http) if http is not None else (lambda: http_client(timeout_seconds, proxy))
        self._http = self._make_http()
        self._http_lock = threading.Lock()
        self._clock = clock
        self._lock = threading.Lock()          # the token cache only; never held across a request
        self._token, self._expires = None, 0.0

    def __repr__(self):
        return f"VertexProvider(model={self.model!r}, project={self.project!r}, region={self.region!r})"

    # ---- one request, to one of the two hosts
    def _client(self):
        with self._http_lock:
            if self._http is None:                     # closed at an earlier deadline: a new client for the next request
                self._http = self._make_http()
            return self._http

    def _send(self, stage, url, cap, **kw):
        """One request under one wall-clock deadline (timeout_seconds) for all of it: connecting, a proxy's CONNECT, the
        status line, the headers and the body. The request runs in a worker thread; at the deadline the response and the
        client are closed, so a blocked read fails at once, and the next request gets a new client. Returns (status,
        body); the body is at most `cap` bytes counted as they come off the wire (Accept-Encoding identity; an answer
        with any other Content-Encoding is refused)."""
        import httpx2
        u = httpx2.URL(url)
        allowed = OAUTH_HOST if stage == "token" else api_host(self.region)
        if u.scheme != "https" or u.host != allowed or u.port not in (None, 443) or u.userinfo:
            raise _fail(stage, Unavailable)           # an explicit check, kept under python -O
        http = self._client()
        deadline = max(0.1, float(self.timeout_seconds))
        out = {}
        worker = threading.Thread(target=_exchange, args=(http, url, cap, deadline, dict(kw), out), name=f"momus-vertex-{stage}",
                                  daemon=True)
        worker.start()
        worker.join(deadline)
        if worker.is_alive():
            _close(out.get("resp"))                    # the watchdog: the blocked read fails under the worker
            _close(http)
            with self._http_lock:
                if self._http is http:
                    self._http = None
            raise _fail(stage, Timeout)
        if "err" in out:
            cls, status = out["err"]
            raise _fail(stage, cls, status)
        return out["ok"]

    # ---- the access token
    def _access_token(self):
        with self._lock:
            now = self._clock()
            if self._token and now < self._expires - REFRESH_MARGIN:
                return self._token
        body = {"grant_type": GRANT_TYPE, "assertion": assertion(self._account, now)}
        status, raw = self._send("token", OAUTH_URL, MAX_TOKEN_ANSWER, data=body,
                                 headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"})
        if 300 <= status < 400:
            raise _fail("token", Unavailable, status)
        if status != 200:
            raise _fail("token", _token_error(status), status)
        try:
            d = json.loads(raw)
        except (ValueError, UnicodeDecodeError, RecursionError):
            raise _fail("token", Unavailable, status) from None
        tok = d.get("access_token") if isinstance(d, dict) else None
        ttl = d.get("expires_in") if isinstance(d, dict) else None
        if not isinstance(tok, str) or not tok or len(tok) > 4096 or not tok.isascii() or any(c in tok for c in "\r\n "):
            raise _fail("token", Unavailable, status)
        ttl = ttl if isinstance(ttl, int) and not isinstance(ttl, bool) and ttl > 0 else 0
        with self._lock:
            self._token, self._expires = tok, now + min(ttl, TOKEN_LIFETIME)
        return tok

    def _model_url(self, method):
        return (f"https://{self.host}/{API_VERSION}/projects/{self.project}/locations/{self.region}/publishers/google/models/"
                f"{self.model}:{method}")

    def _api(self, method, payload):
        tok = self._access_token()
        status, raw = self._send("call", self._model_url(method), MAX_API_ANSWER,
                                 content=json.dumps(payload, separators=(",", ":")).encode("utf-8"),
                                 headers={"Authorization": "Bearer " + tok, "Content-Type": "application/json",
                                          "Accept": "application/json"})
        if 300 <= status < 400:
            raise _fail("call", Unavailable, status)
        if status != 200:
            if status == 401:
                with self._lock:
                    self._token, self._expires = None, 0.0      # a rejected token is not reused
            raise _fail("call", NoAccess if status == 403 else (by_status(status) or Unavailable), status)
        try:
            d = json.loads(raw)
        except (ValueError, UnicodeDecodeError, RecursionError):
            raise BadResponse() from None
        if not isinstance(d, dict):
            raise BadResponse()
        return d

    def _call(self, system, user, schema, max_tokens):
        cfg = {"maxOutputTokens": int(max_tokens)}
        if schema is not None:
            cfg.update(responseMimeType="application/json", responseJsonSchema=wire(schema))
        payload = {"contents": [{"role": "user", "parts": [{"text": user}]}],
                   "systemInstruction": {"role": "user", "parts": [{"text": system}]}, "generationConfig": cfg}
        r = self._api("generateContent", payload)
        u = r.get("usageMetadata") if isinstance(r.get("usageMetadata"), dict) else {}
        tin = clamp_tokens(u.get("promptTokenCount"))
        tout = clamp_tokens(clamp_tokens(u.get("candidatesTokenCount")) + clamp_tokens(u.get("thoughtsTokenCount")))
        fb = r.get("promptFeedback") if isinstance(r.get("promptFeedback"), dict) else {}
        if fb.get("blockReason"):
            raise spent(Refused(), tin, tout)
        cands = r.get("candidates") if isinstance(r.get("candidates"), list) else []
        if not cands or not isinstance(cands[0], dict):
            raise spent(BadResponse(), tin, tout)
        c = cands[0]
        finish = c.get("finishReason")
        if finish in _DECLINED:
            raise spent(Refused(), tin, tout)
        if finish in _OUTPUT_LIMIT:
            raise spent(OutputLimit(), tin, tout)
        if finish not in _COMPLETE:
            raise spent(BadResponse(), tin, tout)
        content = c.get("content") if isinstance(c.get("content"), dict) else {}
        parts = content.get("parts") if isinstance(content.get("parts"), list) else []
        text = "".join(p["text"] for p in parts
                       if isinstance(p, dict) and isinstance(p.get("text"), str) and p.get("thought") is not True)
        if not text.strip():
            raise spent(BadResponse(), tin, tout)
        return text, tin, tout

    def check_model(self):
        """The token exchange and one countTokens request whose whole content is the word "ping": no scan data."""
        r = self._api("countTokens", {"contents": [{"role": "user", "parts": [{"text": CHECK_TEXT}]}]})
        if not isinstance(r.get("totalTokens"), int):
            raise BadResponse()
        return f"model {self.model} is available in project {self.project}, location {self.region}"


def _token_error(status):
    """A failed token exchange: bad credentials (400 invalid_grant and the like, 401), no access (403), rate limited
    (429), timeout (408, 504), else unavailable."""
    if status in (400, 401):
        return AuthError
    if status == 403:
        return NoAccess
    cls = by_status(status)
    return cls if cls in (RateLimited, Timeout) else Unavailable


def _exchange(http, url, cap, timeout, kw, out):
    """The request itself, in the worker thread: out["ok"] = (status, body) or out["err"] = (error class, status)."""
    import httpx2
    status = None
    try:
        headers = dict(kw.pop("headers", None) or {})
        headers["Accept-Encoding"] = "identity"
        req = http.build_request("POST", url, timeout=timeout, headers=headers, **kw)
        resp = http.send(req, stream=True, follow_redirects=False)
        out["resp"] = resp
        try:
            status = resp.status_code
            if (resp.headers.get("content-encoding") or "identity").strip().lower() != "identity":
                out["err"] = (Unavailable, status)
                return
            if resp.is_stream_consumed and hasattr(resp, "_content"):
                chunks = [resp._content]               # a body an in-memory transport already holds: the same cap
            else:
                chunks = resp.iter_raw()               # bytes as they come off the wire: nothing is decompressed
            body = bytearray()
            for chunk in chunks:
                body += chunk
                if len(body) > cap:
                    out["err"] = (Unavailable, status)
                    return
            out["ok"] = (status, bytes(body))
        finally:
            resp.close()
    except httpx2.TimeoutException:
        out["err"] = (Timeout, status)
    except Exception:                                  # a transport error, or the client closed at the deadline
        out["err"] = (Unavailable, status)


def _close(thing):
    if thing is None:
        return
    try:
        thing.close()
    except Exception:  # nosec B110 -- best-effort close at the deadline; the request has already failed with Timeout
        pass


__all__ = ["VertexProvider", "ServiceAccount", "NoAccess", "parse_key", "key_problem", "api_host", "NAME", "OAUTH_URL"]
