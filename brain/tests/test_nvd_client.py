"""The NVD client (app/nvd/client.py): only the fixed destination, a query closed by construction, the key only as a
header, and every failure a fixed reason. No network: httpx2's MockTransport stands in for NVD."""
import dataclasses
import json

import httpx2
import pytest

from app.config import Secret, from_env
from app.nvd import client as C
from nvd_helpers import KEY, FakeNVD, recorded

HOSTILE = ["evil.test", "www.example.com", "192.0.2.1", "[2001:db8::1]", "<script>", "8.1.10&x=1", "8.1.10#frag", "8.1.10\n",
           "8.1.10\r\nHost: evil.test", "a" * 300, "8.1.10/../../", "8.1.10?x", "8.1.10 ", "8.1.10%0a", "@evil.test", "8.1.10:*:*"]


def http(nvd):
    s = from_env({})
    return C.build_http(dataclasses.replace(s, nvd_lookups=True), transport=nvd.transport())


# ---------------------------------------------------------------- query building
def test_the_exact_urls_the_client_can_build():
    assert C.version_query("php", "8.1.10") == "https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString=cpe:2.3:a:php:php:8.1.10&noRejected"
    assert C.version_query("nginx", "1.18.0") == "https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString=cpe:2.3:a:f5:nginx:1.18.0&noRejected"
    assert C.version_query("apache-httpd", "2.4.49", 2000).endswith("cpe:2.3:a:apache:http_server:2.4.49&noRejected&startIndex=2000")
    assert C.version_query("openssl", "3.0.7").endswith("cpe:2.3:a:openssl:openssl:3.0.7&noRejected")
    with pytest.raises(C.RefusedQuery):
        C.version_query("openssl", "1.1.1t")                         # no release letter is ever sent
    assert C.cve_query(["CVE-2021-41773", "CVE-2021-42013"]) == "https://services.nvd.nist.gov/rest/json/cves/2.0?cveIds=CVE-2021-41773,CVE-2021-42013"


@pytest.mark.parametrize("bad", HOSTILE)
def test_hostile_versions_are_refused_before_any_request(bad):
    with pytest.raises(C.RefusedQuery) as e:
        C.version_query("php", bad)
    assert bad not in str(e.value) or len(bad) < 3


@pytest.mark.parametrize("bad", HOSTILE + ["nginx:nginx", "f5", "PHP", "", None, 3, "php "])
def test_hostile_products_are_refused(bad):
    with pytest.raises(C.RefusedQuery):
        C.version_query(bad, "8.1.10")


@pytest.mark.parametrize("bad", [[], ["CVE-2021-41773"] * 2, ["evil.test"], ["CVE-2021-41773&x"], ["CVE-2021-41773\n"],
                                 [f"CVE-2021-{10000 + i}" for i in range(101)], "CVE-2021-41773", [None], ["<b>"], ["a" * 300]])
def test_hostile_cve_ids_are_refused(bad):
    with pytest.raises(C.RefusedQuery):
        C.cve_query(bad)


@pytest.mark.parametrize("bad", [-1, 10001, True, "5", 1.5])
def test_hostile_start_index_is_refused(bad):
    with pytest.raises(C.RefusedQuery):
        C.version_query("php", "8.1.10", bad)


@pytest.mark.parametrize("url", ["https://evil.test/rest/json/cves/2.0?cveIds=CVE-2021-41773",
                                 "http://services.nvd.nist.gov/rest/json/cves/2.0?cveIds=CVE-2021-41773",
                                 "https://services.nvd.nist.gov.evil.test/rest/json/cves/2.0?cveIds=CVE-2021-41773",
                                 "https://user@services.nvd.nist.gov/rest/json/cves/2.0?cveIds=CVE-2021-41773",
                                 "https://services.nvd.nist.gov:444/rest/json/cves/2.0?cveIds=CVE-2021-41773",
                                 "https://services.nvd.nist.gov/rest/json/cves/2.0?cveIds=CVE-2021-41773#x",
                                 "https://services.nvd.nist.gov/other?cveIds=CVE-2021-41773"])
def test_any_other_destination_is_refused_and_nothing_is_sent(url):
    nvd = FakeNVD()
    with pytest.raises(C.RefusedQuery):
        C.check_url(url)
    with pytest.raises(C.Failed) as e:
        C.fetch(http(nvd), url)
    assert e.value.reason == "refused" and nvd.requests == []


def test_the_query_builders_take_no_free_text_parameter():
    import inspect
    assert list(inspect.signature(C.version_query).parameters) == ["product", "version", "start", "pair"]   # pair: a whole number
    assert list(inspect.signature(C.cve_query).parameters) == ["cve_ids", "start"]


# ---------------------------------------------------------------- headers and the key
def test_headers_are_exactly_the_fixed_set_and_the_key_only_as_a_header(capsys):
    nvd = FakeNVD()
    url = C.version_query("nginx", "1.18.0")
    doc = C.fetch(http(nvd), url, KEY)
    assert doc["totalResults"] == 4
    sent_url, headers = nvd.requests[0]
    assert sent_url == url and KEY not in sent_url
    assert headers == {"host": "services.nvd.nist.gov", "user-agent": "momus", "accept-encoding": "identity", "apikey": KEY}
    C.fetch(http(nvd), url)
    assert nvd.requests[1][1] == {"host": "services.nvd.nist.gov", "user-agent": "momus", "accept-encoding": "identity"}
    assert KEY not in capsys.readouterr().out


def test_the_key_never_prints():
    s = dataclasses.replace(from_env({}), nvd_key=Secret(KEY))
    for text in (repr(s), str(s), repr(s.nvd_key), str(s.nvd_key), f"{s.nvd_key}"):
        assert KEY not in text
    s2 = from_env({"MOMUS_NVD_API_KEY": KEY, "MOMUS_NVD_LOOKUPS": "1"})
    assert s2.nvd_key.reveal() == KEY and KEY not in repr(s2) and s2.nvd_key_source == "MOMUS_NVD_API_KEY"


def test_the_key_never_reaches_an_error_or_a_log_line(capsys):
    def boom(request):
        raise httpx2.ConnectError(f"failed for {request.headers.get('apikey')}")
    nvd = FakeNVD(boom)
    with pytest.raises(C.Failed) as e:
        C.fetch(http(nvd), C.version_query("php", "8.1.10"), KEY)
    assert e.value.reason == "network" and KEY not in repr(e.value) and KEY not in str(e.value)
    assert e.value.__cause__ is None and e.value.__context__ is None
    C.log_failure(e.value.reason, e.value.status)
    assert KEY not in capsys.readouterr().out


# ---------------------------------------------------------------- failures
def resp(status, body=b"", headers=None):
    return lambda request: httpx2.Response(status, content=body, headers=headers or {})


@pytest.mark.parametrize("answer, reason, status", [
    (resp(301, headers={"location": "https://evil.test/"}), "redirect", 301),
    (resp(302, headers={"location": "https://services.nvd.nist.gov/x"}), "redirect", 302),
    (resp(403), "http-status", 403),
    # recorded: a bad parameter is HTTP 404 with an empty body and the reason in a "message" header
    (resp(404, headers={"message": "Invalid cpeName parameter, see documentation."}), "http-status", 404),
    (resp(429), "http-status", 429), (resp(500, b"<html>oops</html>"), "http-status", 500), (resp(503), "http-status", 503),
    (resp(200, b"not json"), "invalid-json", 200), (resp(200, b'{"a": NaN}'), "invalid-json", 200),
    (resp(200, b"[1,2]"), "bad-shape", 200), (resp(200, b"\xff\xfe"), "invalid-json", 200),
    (resp(200, b"[" * 100000 + b"]" * 100000), "invalid-json", 200),
    (resp(200, b'{"n": 1' + b"0" * 5000 + b"}"), "invalid-json", 200),
])
def test_each_failure_is_a_fixed_reason(answer, reason, status, capsys):
    nvd = FakeNVD(answer)
    with pytest.raises(C.Failed) as e:
        C.fetch(http(nvd), C.version_query("php", "8.1.10"), KEY)
    assert (e.value.reason, e.value.status) == (reason, status)
    assert reason in C.REASONS
    assert len(nvd.requests) == 1                     # a redirect is never followed
    C.log_failure(e.value.reason, e.value.status)
    out = capsys.readouterr().out
    assert "oops" not in out and "Invalid cpeName" not in out and KEY not in out


def test_a_timeout_is_a_failure():
    def slow(request):
        raise httpx2.ReadTimeout("slow")
    with pytest.raises(C.Failed) as e:
        C.fetch(http(FakeNVD(slow)), C.version_query("php", "8.1.10"))
    assert e.value.reason == "timeout"


class Counting(httpx2.SyncByteStream):
    def __init__(self, total, chunk=1024 * 1024):
        self.total, self.chunk, self.sent = total, chunk, 0

    def __iter__(self):
        while self.sent < self.total:
            self.sent += self.chunk
            yield b" " * self.chunk


def test_a_body_over_8_mib_stops_at_the_cap():
    stream = Counting(64 * 1024 * 1024)
    with pytest.raises(C.Failed) as e:
        C.fetch(http(FakeNVD(lambda r: httpx2.Response(200, stream=stream))), C.version_query("php", "8.1.10"))
    assert e.value.reason == "too-large"
    assert stream.sent <= C.MAX_BODY + 2 * 1024 * 1024          # reading stopped at the cap, not at 64 MiB


def test_a_recorded_answer_is_read():
    nvd = FakeNVD()
    doc = C.fetch(http(nvd), C.version_query("apache-httpd", "2.4.49"))
    assert doc["totalResults"] == len(recorded("httpd_2449.json")["vulnerabilities"])


def test_the_client_trusts_no_environment_and_follows_no_redirect(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy-from-env.invalid:3128")
    c = C.build_http(dataclasses.replace(from_env({}), nvd_lookups=True))
    assert c.trust_env is False and c.follow_redirects is False
    assert dict(c.headers) == {"user-agent": "momus", "accept-encoding": "identity"}
    assert (c.timeout.connect, c.timeout.read, c.timeout.write, c.timeout.pool) == (10.0, 10.0, 10.0, 10.0)
    assert len(c.cookies) == 0
    c.close()


def test_proxy_setting_uses_the_analyst_rules():
    ok = from_env({"MOMUS_NVD_PROXY": "http://Proxy.Example:3128/"})
    assert (ok.nvd_proxy, ok.nvd_proxy_invalid, ok.analyst_proxy) == ("http://proxy.example:3128", False, "")
    for bad in ("socks5://p:1", "http://user:pw@p:1", "http://p", "http://p:1/path", "p:3128", "http://p:99999"):
        s = from_env({"MOMUS_NVD_PROXY": bad})
        assert (s.nvd_proxy, s.nvd_proxy_invalid) == ("", True), bad


@pytest.mark.parametrize("v, on", [("1", True), (" 1 ", True), ("true", False), ("yes", False), ("on", False), ("0", False),
                                   ("", False), (None, False), ("11", False)])
def test_lookups_are_on_only_for_exactly_1(v, on):
    env = {} if v is None else {"MOMUS_NVD_LOOKUPS": v}
    assert from_env(env).nvd_lookups is on


def test_refresh_hours_default_and_minimum():
    assert from_env({}).nvd_refresh_hours == 24
    assert from_env({"MOMUS_NVD_REFRESH_HOURS": "1"}).nvd_refresh_hours == 2
    assert from_env({"MOMUS_NVD_REFRESH_HOURS": "x"}).nvd_refresh_hours == 24
    assert from_env({"MOMUS_NVD_REFRESH_HOURS": "48"}).nvd_refresh_hours == 48


def test_key_file_is_read_like_the_analysts(tmp_path):
    p = tmp_path / "k"
    p.write_text(KEY + "\nsecond line\n")
    s = from_env({"MOMUS_NVD_API_KEY_FILE": str(p)})
    assert s.nvd_key.reveal() == KEY and s.nvd_key_source == "file"
    assert not from_env({"MOMUS_NVD_API_KEY_FILE": str(tmp_path / "missing")}).nvd_key
    json.dumps({"x": repr(s)})
