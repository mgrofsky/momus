"""The NVD client: one fixed destination, a query that is closed by construction, and a bounded read.

Destination: https://services.nvd.nist.gov/rest/json/cves/2.0. The scheme, host and path are constants; the code
builds only the query, from these inputs and nothing else:
- a product id from the product map (app/nvd/products.py), mapped through that fixed table to one of its one or two
  NVD vendor and product pairs, and a version matching parse.VERSION_RE (digits and dots only, at most four parts, at
  most 20 characters, and not a four-part value that reads as an IPv4 address):
  ?virtualMatchString=cpe:2.3:a:<vendor>:<product>:<version>&noRejected
  The version is the one value that comes from a scanned site (version watch reads it from response headers; the
  scan's fingerprint phase from banners, headers, and page content). A pair's CPE escape (joomla\\!) is sent
  percent-encoded (joomla%5C%21).
- or 1 to 50 CVE ids matching CVE_RE: ?cveIds=CVE-...,CVE-...
- and a zero-based startIndex for the next page (a whole number), added only after the first page.
No function takes a host name, a domain, or free text. The final URL is checked against one pattern (at most 1,400
characters) and its host must be exactly services.nvd.nist.gov before the request is sent.

HTTP: httpx2.Client(trust_env=False, follow_redirects=False), so no proxy, CA bundle or netrc variable has any effect
and a redirect is a failure, never followed; the proxy is MOMUS_NVD_PROXY when set (passed explicitly), else none.
Headers: exactly User-Agent "momus" and Accept-Encoding "identity", plus apiKey when a key is set (per request,
never in the URL); the library's other default headers are removed. The cookie jar is cleared before and after every
request, so no cookie is ever sent. An answer with a Content-Encoding other than identity is refused, and the body is
read raw (iter_raw): the 8 MiB cap counts bytes as they come off the wire.
Time: the whole request (connecting, a proxy's CONNECT, the status line, the headers and the body) runs in a worker
thread under one wall-clock deadline of 30 s; at the deadline the client is closed and fetch() returns a timeout.
fetch() therefore returns within 30 s whatever stalls. One limit: name resolution is done by the system resolver and
cannot be interrupted; a worker stuck there ends when the resolver gives up, holds no lock and no database
transaction, and no new request starts while it lives (reason "stuck").
A non-200 status, a compressed or oversized body, the deadline, invalid JSON or an envelope that fails validation is
a failed lookup with a fixed reason key. Only the reason key and the HTTP status are logged: never the key, the
answer, or any response text."""
import json
import re
import threading
from urllib.parse import urlsplit

from ..watches import CVE_RE
from . import parse, products

SCHEME, HOST, PATH = "https", "services.nvd.nist.gov", "/rest/json/cves/2.0"
BASE = f"{SCHEME}://{HOST}{PATH}"
HEADERS = {"User-Agent": "momus", "Accept-Encoding": "identity"}
TIMEOUT_STEP = 10.0                # each step of the connection (connect, send, wait for bytes, pool)
MAX_BODY = 8 * 1024 * 1024
TIMEOUT_SECONDS = 30.0
MAX_CVE_IDS = 50                   # 50 ids of the longest form fit the URL cap (a test checks it)
MAX_START = 10000
# the version part is the strict form (parse.VERSION_RE without its length look-ahead, which is the (?=...) below);
# the four-part address rule is checked in code (parse.valid_version)
_VERSION_RX = r"(?:0|[1-9][0-9]{0,5})(?:\.(?:0|[1-9][0-9]{0,5})){0,3}"
# the pairs alternation is built from the product map's fixed strings, each escaped: no other vendor or product passes
_PAIRS_RX = "|".join(re.escape(products.url_pair(p)) for p in sorted(products.BY_PAIR))
URL_RE = re.compile(
    r"https://services\.nvd\.nist\.gov/rest/json/cves/2\.0\?"
    rf"(?:virtualMatchString=cpe:2\.3:a:(?:{_PAIRS_RX}):(?=[0-9.]{{1,20}}&noRejected){_VERSION_RX}&noRejected"
    r"|cveIds=CVE-[0-9]{4}-[0-9]{4,7}(?:,CVE-[0-9]{4}-[0-9]{4,7}){0,49})"
    r"(?:&startIndex=[1-9][0-9]{0,4})?")

_VERSION_IN_URL = re.compile(r":([0-9.]{1,20})&noRejected")

# fixed reason keys and their words (shown on pages; logged as the key only)
REASONS = {
    "redirect": "NVD answered with a redirect, which is never followed",
    "http-status": "NVD answered with an error status",
    "too-large": "the answer was larger than 8 MiB",
    "timeout": "NVD did not answer within 30 seconds",
    "invalid-json": "the answer was not valid JSON",
    "bad-shape": "the answer did not have the shape of an NVD answer",
    "network": "NVD could not be reached",
    "refused": "the request was refused before it was sent",
    "too-many-pages": "the answer has more than 5 pages; only the first 5 were read",
    "encoded": "the answer was compressed, which is refused (its size could not be capped)",
    "bad-paging": "the answer's page numbers were out of bounds",
    "stuck": "an earlier request had not ended yet",
    "error": "the lookup failed in an unexpected way",
}


class RefusedQuery(ValueError):
    """An input that may not be sent. The message is fixed; it never holds the value."""


class Failed(Exception):
    def __init__(self, reason, status=None):
        super().__init__(reason)
        self.reason, self.status = reason, status


def _start(start):
    if isinstance(start, bool) or not isinstance(start, int) or not 0 <= start <= MAX_START:
        raise RefusedQuery("startIndex must be a whole number from 0 to 10000")
    return f"&startIndex={start}" if start else ""


def version_query(product, version, start=0, pair=0):
    """The URL asking which CVEs affect one product version, for the product's pair number `pair` (0 or 1)."""
    if not products.is_product(product):
        raise RefusedQuery("not a product in the product map")
    if not parse.valid_version(version):
        raise RefusedQuery("not a version Momus sends")
    pairs = products.PAIRS[product]
    if isinstance(pair, bool) or not isinstance(pair, int) or not 0 <= pair < len(pairs):
        raise RefusedQuery("not one of the product's pairs")
    return check_url(f"{BASE}?virtualMatchString=cpe:2.3:a:{products.url_pair(pairs[pair])}:{version}&noRejected{_start(start)}")


def cve_query(cve_ids, start=0):
    """The URL asking for 1 to MAX_CVE_IDS (50) CVE records by id."""
    if not isinstance(cve_ids, (list, tuple)) or not 1 <= len(cve_ids) <= MAX_CVE_IDS:
        raise RefusedQuery("give 1 to 50 CVE ids")
    for c in cve_ids:
        if not isinstance(c, str) or not CVE_RE.fullmatch(c):
            raise RefusedQuery("not a CVE id")
    if len(set(cve_ids)) != len(cve_ids):
        raise RefusedQuery("a CVE id is given twice")
    return check_url(f"{BASE}?cveIds={','.join(cve_ids)}{_start(start)}")


def check_url(url):
    """The URL unchanged when it is one this client may send, else RefusedQuery."""
    if not isinstance(url, str) or len(url) > 1400 or not URL_RE.fullmatch(url):
        raise RefusedQuery("the URL is not one this client sends")
    m = _VERSION_IN_URL.search(url)
    if m and not parse.valid_version(m.group(1)):           # the four-part address rule, as the builder applies it
        raise RefusedQuery("the URL is not one this client sends")
    parts = urlsplit(url)
    if parts.scheme != SCHEME or parts.hostname != HOST or parts.netloc != HOST or parts.path != PATH or parts.fragment:
        raise RefusedQuery("the destination is not services.nvd.nist.gov")
    return url


def build_http(settings, transport=None):
    """The HTTP client. Called only by store.open_client(), after the gate (lookups on, proxy valid, consent current).
    `transport` is for the tests (a mock transport); in the brain it is always None."""
    import httpx2
    kw = {"transport": transport} if transport is not None else {"proxy": settings.nvd_proxy or None}
    c = httpx2.Client(trust_env=False, follow_redirects=False, timeout=TIMEOUT_STEP, **kw)
    c.headers = httpx2.Headers(HEADERS)
    for name in list(c.headers):             # the library's own defaults (Accept-Encoding, Connection) are not sent
        if name.lower() not in ("user-agent", "accept-encoding"):
            del c.headers[name]
    return c


def log_failure(reason, status=None):
    print(f"nvd: lookup failed: {reason}" + (f" (HTTP {int(status)})" if isinstance(status, int) else ""), flush=True)


def _reject_constant(name):
    raise ValueError("not a JSON number")


_workers = []
_workers_lock = threading.Lock()


def busy():
    """How many request threads are still running (a thread left behind by a timeout until its socket gives up)."""
    with _workers_lock:
        _workers[:] = [t for t in _workers if t.is_alive()]
        return len(_workers)


def _read(http, url, headers, out):
    """The request itself, run in a worker thread: status, encoding, and at most MAX_BODY raw bytes."""
    try:
        import httpx2
        timeout_errors, http_errors = (httpx2.TimeoutException,), (httpx2.HTTPError, httpx2.StreamError)
    except Exception:                            # only in a test that hands in a stub client
        timeout_errors, http_errors = (TimeoutError,), (OSError,)
    status = None
    try:
        with http.stream("GET", url, headers=headers) as resp:
            status = resp.status_code
            if 300 <= status < 400:
                raise Failed("redirect", status)
            if status != 200:
                raise Failed("http-status", status)
            enc = (resp.headers.get("content-encoding") or "identity").strip().lower()
            if enc != "identity":
                raise Failed("encoded", status)
            buf, size = [], 0
            if resp.is_stream_consumed and hasattr(resp, "_content"):
                # a body the library already holds in memory as given (an in-memory transport, never the network):
                # the same cap, on the same undecoded bytes
                chunks = [resp._content]
            else:
                chunks = resp.iter_raw()         # bytes as they came off the wire: nothing is decompressed
            for chunk in chunks:
                size += len(chunk)
                if size > MAX_BODY:
                    raise Failed("too-large", status)
                buf.append(chunk)
        out["ok"] = (b"".join(buf), status)
    except Failed as e:
        out["fail"] = (e.reason, e.status)
    except timeout_errors:
        out["fail"] = ("timeout", status)
    except http_errors:
        out["fail"] = ("network", status)
    except Exception:
        out["fail"] = ("network", status)


def _close(http):
    try:
        http.close()
    except Exception:  # nosec B110 -- best-effort close of the HTTP client; the lookup's result is already decided
        pass


def fetch(http, url, key=None, timeout=TIMEOUT_SECONDS):
    """GET one checked URL and return the decoded JSON object; Failed(reason, status) otherwise. `key` is the API key
    (a str) or None. One wall-clock deadline covers the whole request: the request runs in a worker thread, and when
    the deadline passes the client is closed (so a blocked read fails) and fetch() returns a timeout at once."""
    try:
        check_url(url)
    except RefusedQuery:
        raise Failed("refused") from None
    if urlsplit(url).hostname != HOST:          # asserted again right before the request
        raise Failed("refused")
    if busy():
        raise Failed("stuck")
    headers = {"apiKey": key} if key else None
    try:
        http.cookies.clear()               # no cookie is ever sent back (NVD's front end sets some)
    except Exception:  # nosec B110 -- best-effort clearing of the client's cookie jar before the request (NVD's front end sets cookies; the jar is also cleared after each request)
        pass
    out = {}
    worker = threading.Thread(target=_read, args=(http, url, headers, out), name="momus-nvd-request", daemon=True)
    with _workers_lock:
        _workers.append(worker)
    worker.start()
    worker.join(timeout)
    if worker.is_alive():
        _close(http)                       # the watchdog: the blocked connection is closed under the worker
        raise Failed("timeout")
    try:
        http.cookies.clear()
    except Exception:  # nosec B110 -- best-effort clearing of the cookie jar after a request; the answer is already read
        pass
    if "fail" in out:
        raise Failed(*out["fail"])
    body, status = out["ok"]
    try:
        doc = json.loads(body.decode("utf-8"), parse_constant=_reject_constant)
    except (ValueError, RecursionError, UnicodeDecodeError):
        raise Failed("invalid-json", status) from None
    if not isinstance(doc, dict):
        raise Failed("bad-shape", status)
    return doc
