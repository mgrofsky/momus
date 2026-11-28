"""The pages and the API with lookup data: each state in words, "review" for a PASS with candidates (neutral, never
the error style), the verdict and the counts unchanged, the NVD notice, and every NVD-sourced value escaped."""
import dataclasses
import re

import httpx2
import pytest

from app.nvd import consent, store
from conftest import make_settings
from helpers import said
from nvd_helpers import Clock, FakeNVD, add_watch, app_db, empty_answer, step

NOTICE = "This product uses the NVD API but is not endorsed or certified by the NVD."


@pytest.fixture
def settings(tmp_path):
    return make_settings(tmp_path, nvd_lookups=True)


def confirm_shown(b, extra=None):
    """Confirm the statement the Settings page shows, as a person does (its hash is in the form)."""
    sha = re.search(r'name="statement_sha256" value="([0-9a-f]{64})"', b.get("/settings").text).group(1)
    return b.post("/settings/nvd/consent", data={"confirm": "yes", "statement_sha256": sha, **(extra or {})})


def page(b, path):
    r = b.get(path)
    assert r.status_code == 200, (path, r.status_code)
    return r.text


def bands(html):
    return re.findall(r'<ul class="bands">.*?</ul>', html, re.S)


def verdicts(html):
    return re.findall(r'<span class="state v-([A-Z]+)">', html)


def answer_all(settings, nvd=None, n=2):
    nvd, clock = nvd or FakeNVD(), Clock()
    out = []
    for _ in range(n):
        out.append(step(settings, nvd, clock))
        clock.t += 10
    return out


def test_off_says_so_and_shows_no_nvd_data(tmp_path):
    from conftest import Browser, bootstrap_token, PASSWORD, ORIGIN
    from app.web import create_app
    s = make_settings(tmp_path)
    app = create_app(s, start_background=False)
    b = Browser(app)
    tok = bootstrap_token(s)
    pre = b.pre_token("/bootstrap")
    b.c.post("/bootstrap", data={"token": tok, "username": "admin", "password": PASSWORD, "password2": PASSWORD, "owner_rule": "yes",
                                 "csrf": pre}, headers={"Origin": ORIGIN})
    b.refresh_csrf()
    add_watch(s)
    html = page(b, "/version-watch/httpd")
    assert "Vulnerability lookups are off." in html and "<th>NVD</th>" not in html and "Look up now" not in html
    st = page(b, "/settings")
    assert consent.E_OFF in st and NOTICE in st and "I have read the statement above and agree that this is sent to NVD" not in st
    assert b.get("/version-watch/httpd/nvd/2.4.49").status_code == 404
    assert b.get("/api/v1/version-watch/httpd").json()["nvd"]["state"] == "off"
    r = b.post("/settings/nvd/consent", data={"confirm": "yes"})
    assert said(r.headers["location"]) == consent.E_OFF


def test_on_but_not_confirmed_then_confirmed_then_waiting(admin, settings):
    add_watch(settings)
    html = page(admin, "/version-watch/httpd")
    assert "Vulnerability lookups are on but not confirmed" in html
    st = page(admin, "/settings")
    assert consent.statement(settings).replace("'", "&#39;") in st and NOTICE in st
    r = admin.post("/settings/nvd/consent", data={})
    assert said(r.headers["location"]) == "Tick the box to confirm the statement."
    r = confirm_shown(admin)
    assert said(r.headers["location"]) == "Confirmed. Lookups start at the next scheduler tick."
    st = page(admin, "/settings")
    assert "Confirmed by admin" in st and "Withdraw the confirmation" in st
    html = page(admin, "/version-watch/httpd")
    assert "Waiting for the first answer." in html and "Look up now" in html and NOTICE in html


def test_answered_review_counts_and_verdicts(admin, settings):
    add_watch(settings, hosts=[("a.demo.test", "2.4.49", "FAIL"), ("b.demo.test", "2.4.49", "PASS"), ("c.demo.test", "2.4.99", "PASS")])
    before = page(admin, "/version-watch/httpd")
    confirm_shown(admin)
    assert answer_all(settings, n=3) == ["answered", "answered", "answered"]
    html = page(admin, "/version-watch/httpd")
    assert bands(html) == bands(before) and verdicts(html) == verdicts(before) == ["FAIL", "PASS", "PASS"]
    assert re.search(r"Answered at [0-9: -]+ UTC\.", html)
    rows = {m.group(1): m.group(0) for m in re.finditer(r"<tr><td class=\"nowrap\"><code>([a-z.]+)</code></td>.*?</tr>", html, re.S)}
    assert '<span class="tag review">review: 4</span>' in rows["b.demo.test"]                # PASS with candidates
    assert "review" not in rows["a.demo.test"] and "4 CVE(s)" in rows["a.demo.test"]         # a FAIL stays a FAIL
    assert "review" not in rows["c.demo.test"] and "0 CVE(s)" in rows["c.demo.test"]         # no candidates: no review
    for row in rows.values():
        assert "flash err" not in row and "v-FAIL\">review" not in row
    assert NOTICE in html
    # the suggestions from the watch's CVE id (CVE-2021-41773: an exact-version criteria, so no fixed release is named)
    assert "no fixed release named for this product" in html
    v = page(admin, "/version-watch/httpd/nvd/2.4.49")
    assert '<a href="https://nvd.nist.gov/vuln/detail/CVE-2021-41773" rel="noopener noreferrer">CVE-2021-41773</a>' in v
    assert v.index("CVE-2021-41773") < v.index("CVE-2021-44790")                  # known exploited first
    assert '<span class="tag kev">known exploited</span> added 2021-11-03' in v
    assert "exactly 2.4.49" in v and NOTICE in v and "3.1" in v
    # the API carries the same read-only data, and the counts are unchanged
    api = admin.get("/api/v1/version-watch/httpd").json()
    assert api["result"]["headline"] == {"hosts": 3, "fail": 1, "pass": 2, "unknown": 0, "unreachable": 0}
    nv = api["nvd"]
    assert nv["state"] == "on" and nv["notice"] == NOTICE
    v249 = next(x for x in nv["versions"] if x["version"] == "2.4.49")
    assert v249["count"] == 4 and v249["cves"][0]["id"] in ("CVE-2021-41773", "CVE-2021-42013") and v249["cves"][0]["kev_added"]
    lst = admin.get("/api/v1/version-watch").json()
    assert lst["watches"][0]["latest"]["headline"]["pass"] == 2


def test_floor_suggestions_from_a_cve_with_an_exclusive_end(admin, settings):
    add_watch(settings, wid="nginx-w", product="nginx", cves=("CVE-2021-23017",), floors={"1.20": 0},
              hosts=[("a.demo.test", "1.18.0", "PASS")])
    confirm_shown(admin)
    answer_all(settings)
    html = page(admin, "/version-watch/nginx-w")
    assert re.search(r"<td class=\"nowrap\">1.20</td><td class=\"nowrap\">1.20.1</td><td class=\"nowrap\"><a href=\"https://nvd.nist.gov/vuln/detail/CVE-2021-23017\" rel=\"noopener noreferrer\">CVE-2021-23017</a></td><td class=\"nowrap\">1.20.0</td>", html)
    assert "Display only: nothing is applied" in html
    db = app_db(settings)
    floors = db.execute("SELECT floors FROM version_watches WHERE id='nginx-w'").fetchone()[0]
    assert floors == '{"1.20": 0}'                                            # nothing applied


def test_failed_and_incomplete_states_in_words(admin, settings):
    add_watch(settings)
    confirm_shown(admin)
    assert step(settings, FakeNVD(lambda r: httpx2.Response(503)), Clock()) == "failed:http-status"
    html = page(admin, "/version-watch/httpd")
    assert re.search(r"Failed at [0-9: -]+ UTC: NVD answered with an error status\. Next try at [0-9: -]+ UTC\.", html)
    assert '<span class="note">failed</span>' in html and "0 CVE(s)" not in html      # never read as "none found"
    s2 = dataclasses.replace(settings)
    db = app_db(s2)
    db.execute("DELETE FROM nvd_state")

    def many(request):
        return httpx2.Response(200, json={**empty_answer(), "totalResults": 99999, "resultsPerPage": 1, "vulnerabilities": [
            {"cve": {"id": "CVE-2026-0001", "published": "2026-01-01T00:00:00.000"}}]})
    clock = Clock(2_000_000_000.0)
    assert store.step(settings, clock=clock, sleep=clock.sleep, transport=FakeNVD(many).transport()).startswith("failed")  # startIndex mismatch
    db.execute("DELETE FROM nvd_state")

    def pages(request):
        q = request.url.query.decode() if isinstance(request.url.query, bytes) else request.url.query
        start = int(q.split("startIndex=")[1]) if "startIndex=" in q else 0
        return httpx2.Response(200, json={**empty_answer(), "startIndex": start, "totalResults": 99999, "resultsPerPage": 1, "vulnerabilities": [
            {"cve": {"id": f"CVE-2026-{1000 + start}", "published": "2026-01-01T00:00:00.000"}}]})
    clock = Clock(2_100_000_000.0)
    db.execute("INSERT INTO nvd_queue(kind, product, ref, wanted_at) VALUES('version', 'apache-httpd', '2.4.49', '2030-01-01T00:00:00Z')")
    assert store.step(settings, clock=clock, sleep=clock.sleep, transport=FakeNVD(pages).transport()) == "incomplete"
    html = page(admin, "/version-watch/httpd")
    assert "Incomplete: the answer has more than 5 pages; only the first 5 were read" in html


def test_every_nvd_value_is_escaped(admin, settings):
    add_watch(settings, hosts=[("b.demo.test", "2.4.49", "PASS")])
    confirm_shown(admin)
    H = '<script>alert("nvd")</script><img src=x onerror=alert(1)>'

    def hostile(request):
        return httpx2.Response(200, json={**empty_answer(), "totalResults": 1, "resultsPerPage": 1, "vulnerabilities": [{"cve": {
            "id": "CVE-2026-0001", "published": "2026-01-01T00:00:00.000", "vulnStatus": H,
            "descriptions": [{"lang": "en", "value": H}], "cisaExploitAdd": "2026-01-02", "cisaVulnerabilityName": H, "cisaRequiredAction": H,
            "metrics": {"cvssMetricV31": [{"type": H, "source": H, "cvssData": {"baseScore": 5, "baseSeverity": "MEDIUM", "version": H}}]},
            "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
                                                         "versionEndExcluding": H}, {"vulnerable": True, "criteria": H}]}]}]}}]})
    assert step(settings, FakeNVD(hostile), Clock()) == "answered"
    for path in ("/version-watch/httpd", "/version-watch/httpd/nvd/2.4.49", "/settings"):
        html = page(admin, path)
        assert "<script>alert" not in html and "<img src=x" not in html, path
    v = page(admin, "/version-watch/httpd/nvd/2.4.49")
    assert "&lt;script&gt;alert(&#34;nvd&#34;)&lt;/script&gt;" in v                 # the description, escaped
    assert "range not understood" in v and "review: 1" in page(admin, "/version-watch/httpd")


def test_look_up_now_and_withdraw(admin, settings):
    add_watch(settings)
    r = admin.post("/version-watch/httpd/nvd-refresh")
    assert said(r.headers["location"]) == "Vulnerability lookups are off or not confirmed; nothing was queued."
    confirm_shown(admin)
    r = admin.post("/version-watch/httpd/nvd-refresh")
    assert said(r.headers["location"]) == "2 lookup(s) queued. They run one at a time within NVD's rate limits."
    assert admin.post("/version-watch/nope-w/nvd-refresh").status_code == 404
    r = admin.post("/settings/nvd/withdraw")
    assert said(r.headers["location"]) == "Confirmation withdrawn. No request is made to NVD until someone confirms again."
    r = admin.post("/settings/nvd/withdraw")
    assert said(r.headers["location"]) == "There was no confirmation to withdraw."
    db = app_db(settings)
    acts = [r[0] for r in db.execute("SELECT action FROM audit_log WHERE action LIKE 'nvd-%' ORDER BY id")]
    assert acts == ["nvd-consent", "nvd-withdraw"]
    assert store.gate(settings, db) == "unconfirmed"


def test_version_page_refuses_versions_not_in_the_result(admin, settings):
    add_watch(settings)
    confirm_shown(admin)
    for v in ("2.4.50", "192.0.2.1", "192.0.2.1.5", "x"):
        assert admin.get(f"/version-watch/httpd/nvd/{v}").status_code in (404, 422), v
