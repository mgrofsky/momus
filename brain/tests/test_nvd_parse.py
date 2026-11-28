"""Parsing and matching of NVD answers (app/nvd/parse.py): pure functions, checked against the recorded answers
(brain/tests/nvd_recorded/, recorded from the NVD API and shortened for tests) and small built entries."""
import json

import pytest

from app.nvd import parse as P
from nvd_helpers import recorded


def cves(name):
    p = P.clean_page(recorded(name))
    assert p["skipped"] == 0
    return {c["id"]: c for c in p["cves"]}


def candidates(name, product, version):
    return {cid: m for cid, c in cves(name).items() if (m := P.match(c["entries"], product, version)) is not None}


# ---------------------------------------------------------------- the recorded answers
def test_apache_2_4_49_includes_the_two_path_traversal_cves():
    got = candidates("httpd_2449.json", "apache-httpd", "2.4.49")
    assert {"CVE-2021-41773", "CVE-2021-42013"} <= set(got)
    assert got["CVE-2021-41773"] == {"range": "exactly 2.4.49", "fixed": None, "unclear": False}     # an exact-version criteria
    assert got["CVE-2021-42013"]["range"] == "exactly 2.4.49"
    assert "CVE-2021-42013" in candidates("httpd_2449.json", "apache-httpd", "2.4.50")
    assert "CVE-2021-41773" not in candidates("httpd_2449.json", "apache-httpd", "2.4.50")


def test_nginx_1_18_0_includes_cve_2021_23017_with_its_range_and_fix():
    got = candidates("nginx_1180.json", "nginx", "1.18.0")
    assert got["CVE-2021-23017"] == {"range": "from 0.6.18 up to, not including, 1.20.1", "fixed": "1.20.1", "unclear": False}
    assert "CVE-2021-23017" not in candidates("nginx_1180.json", "nginx", "1.20.1")        # the exclusive end itself
    assert "CVE-2021-23017" in candidates("nginx_1180.json", "nginx", "0.6.18")            # the inclusive start itself
    assert "CVE-2021-23017" not in candidates("nginx_1180.json", "nginx", "0.6.17")


def test_only_the_product_itself_counts_never_a_platform_or_a_co_listed_product():
    # CVE-2019-0190 lists openssl:openssl only as a platform (vulnerable false); httpd is the vulnerable product
    c = cves("openssl_307.json")["CVE-2019-0190"]
    assert P.match(c["entries"], "openssl", "1.1.1") is None and not [e for e in c["entries"] if e["p"] == "openssl"]
    assert "CVE-2019-0190" not in candidates("openssl_307.json", "openssl", "3.0.7")
    # the PHP answer's two CVEs with pan-os ranges are candidates for 8.1.10 through their php:php range only ...
    php = cves("php_8110.json")
    for cid in ("CVE-2026-109618", "CVE-2026-109619"):
        assert all(e["p"] == "php" for e in php[cid]["entries"])            # no pan-os entry is even kept
        m = P.match(php[cid]["entries"], "php", "8.1.10")
        assert m and m["fixed"] == "8.2.35"
    raw = json.dumps(recorded("php_8110.json"))
    assert raw.count("paloaltonetworks:pan-os") >= 6                         # (they are in the recorded answer)
    # ... and a version only a pan-os range covers is no candidate
    assert P.match(php["CVE-2026-109618"]["entries"], "php", "10.2.5") is None       # inside pan-os 10.2.0 to 10.2.7 only


def test_a_cve_whose_only_vulnerable_entries_are_pan_os_is_not_a_candidate():
    built = {"id": "CVE-2026-0001", "published": "2026-01-01T00:00:00.000",
             "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [
                 {"vulnerable": True, "criteria": "cpe:2.3:o:paloaltonetworks:pan-os:*:*:*:*:*:*:*:*", "versionEndExcluding": "11.0.1"},
                 {"vulnerable": False, "criteria": "cpe:2.3:a:php:php:8.1.10:*:*:*:*:*:*:*"}]}]}]}
    c = P.clean_cve(built)
    assert c["entries"] == [] and P.match(c["entries"], "php", "8.1.10") is None


def test_openssl_letter_versions_compare_in_order():
    got = candidates("openssl_307.json", "openssl", "1.1.1s")
    assert "CVE-2022-4304" in got and got["CVE-2022-4304"]["range"] == "from 1.1.1 up to, not including, 1.1.1t"
    assert "CVE-2022-4304" not in candidates("openssl_307.json", "openssl", "1.1.1t")
    assert "CVE-2022-4304" in candidates("openssl_307.json", "openssl", "1.1.1")
    assert P.version_key("1.1.1") < P.version_key("1.1.1a") < P.version_key("1.1.1t") < P.version_key("1.1.2")
    assert P.version_key("1.0.2y") < P.version_key("1.0.2z") < P.version_key("1.0.2za") < P.version_key("1.0.2zg") < P.version_key("1.0.3")
    assert "CVE-2022-4304" in candidates("openssl_307.json", "openssl", "1.0.2z")         # bound 1.0.2zg (two letters)
    assert not P.valid_version("1.0.2za") and not P.valid_version("1.1.1t")      # what Momus sends: no letter at all


def test_known_exploited_fields_and_severity_choice_from_the_recorded_answers():
    c = cves("apache_cve_kev.json")["CVE-2021-41773"]
    assert (c["kev_added"], c["kev_due"]) == ("2021-11-03", "2021-11-17")
    assert c["kev_name"] == "Apache HTTP Server Path Traversal Vulnerability"
    assert c["kev_action"] == "Apply updates per vendor instructions."
    assert (c["severity"], c["score"], c["cvss_version"]) == ("CRITICAL", 9.8, "3.1")        # V31 Primary over Secondary and V2
    php = cves("php_8110.json")["CVE-2026-109618"]          # V40 Secondary 9.2 beside V31 Primary 9.8: V40 wins
    assert (php["score"], php["cvss_version"]) == (9.2, "4.0")
    assert cves("nginx_1180.json")["CVE-2021-23017"]["kev_added"] is None


# ---------------------------------------------------------------- severity, built metrics
def metric(score, sev, typ="Primary", v2=False):
    m = {"source": "x", "type": typ, "cvssData": {"baseScore": score, "version": "2.0" if v2 else "3.1"}}
    if v2:
        m["baseSeverity"] = sev
    else:
        m["cvssData"]["baseSeverity"] = sev
    return m


def sev_of(metrics):
    return P._severity(metrics)


def test_severity_order_v40_v31_v30_v2_and_primary_first():
    assert sev_of({"cvssMetricV2": [metric(5.0, "MEDIUM", v2=True)], "cvssMetricV31": [metric(7.5, "HIGH")]}) == ("HIGH", 7.5, "3.1")
    assert sev_of({"cvssMetricV31": [metric(7.5, "HIGH")], "cvssMetricV40": [metric(6.9, "MEDIUM", "Secondary")]}) == ("MEDIUM", 6.9, "4.0")
    assert sev_of({"cvssMetricV30": [metric(4.0, "MEDIUM")], "cvssMetricV2": [metric(9.0, "HIGH", v2=True)]}) == ("MEDIUM", 4.0, "3.0")
    assert sev_of({"cvssMetricV2": [metric(9.0, "HIGH", v2=True)]}) == ("HIGH", 9.0, "2.0")          # V2 keeps baseSeverity outside cvssData
    assert sev_of({"cvssMetricV31": [metric(3.0, "LOW", "Secondary"), metric(9.1, "CRITICAL", "Primary")]}) == ("CRITICAL", 9.1, "3.1")
    assert sev_of({"cvssMetricV31": [metric(99, "EXTREME")]}) == (None, 10.0, "3.1")                  # clamped; unknown severity dropped
    assert sev_of({"cvssMetricV31": [metric("9.8", "HIGH"), metric(float("nan"), "HIGH")]}) == (None, None, None)
    assert sev_of("nope") == (None, None, None)


# ---------------------------------------------------------------- each bound type, built entries
def entry(**kw):
    return P.clean_entry({"vulnerable": True, "criteria": kw.pop("criteria", "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"), **kw})


@pytest.mark.parametrize("bounds, inside, outside, words", [
    ({"versionStartIncluding": "2.4.0", "versionEndExcluding": "2.4.51"}, ["2.4.0", "2.4.50"], ["2.3.99", "2.4.51"], "from 2.4.0 up to, not including, 2.4.51"),
    ({"versionStartExcluding": "2.4.0", "versionEndIncluding": "2.4.51"}, ["2.4.1", "2.4.51"], ["2.4.0", "2.4.52"], "after 2.4.0 up to and including 2.4.51"),
    ({"versionEndIncluding": "2.4.49"}, ["1.0", "2.4.49"], ["2.4.50"], "up to and including 2.4.49"),
    ({"versionEndExcluding": "2.4.49"}, ["2.4.48"], ["2.4.49"], "up to, not including, 2.4.49"),
    ({"versionStartIncluding": "2.4.49"}, ["2.4.49", "9.9"], ["2.4.48"], "from 2.4.49"),
    ({}, ["0.1", "2.4.49"], [], "every version"),
])
def test_each_bound_type(bounds, inside, outside, words):
    e = entry(**bounds)
    assert e.get("u") is None
    for v in inside:
        m = P.match([e], "apache-httpd", v)
        assert m and m["range"] == words and not m["unclear"], v
    for v in outside:
        assert P.match([e], "apache-httpd", v) is None, v


def test_two_part_versions_equal_their_dot_zero_form():
    e = entry(versionStartIncluding="2.4.0", versionEndExcluding="2.4.51")
    assert P.match([e], "apache-httpd", "2.4") is not None            # 2.4 is read as 2.4.0
    assert P.match([entry(criteria="cpe:2.3:a:apache:http_server:2.4.0:*:*:*:*:*:*:*")], "apache-httpd", "2.4")


@pytest.mark.parametrize("raw", [
    {"versionEndExcluding": "2.4.x51"}, {"versionStartIncluding": "<b>"}, {"versionEndIncluding": "2.4.51-rc1"},
    {"criteria": "cpe:2.3:a:apache:http_server:*:beta1:*:*:*:*:*:*"},
    {"criteria": "cpe:2.3:a:apache:http_server:2.4\\:49:*:*:*:*:*:*"},
    {"criteria": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*"},
    {"criteria": "cpe:2.3:a:apache:http_server:-:*:*:*:*:*:*:*"},
])
def test_an_entry_that_cannot_be_understood_keeps_the_cve_flagged(raw):
    e = entry(**raw)
    assert e is not None and e["u"] == P.UNCLEAR
    m = P.match([e], "apache-httpd", "2.4.49")
    assert m and m["unclear"] and m["range"].startswith("range not understood") and m["fixed"] is None
    # an understood entry that matches wins over the unclear one
    good = entry(criteria="cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*")
    assert P.match([e, good], "apache-httpd", "2.4.49") == {"range": "exactly 2.4.49", "fixed": None, "unclear": False}


def test_other_products_and_parts_are_never_kept():
    assert entry(criteria="cpe:2.3:o:apache:http_server:*:*:*:*:*:*:*:*") is None
    assert entry(criteria="cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*") is None
    assert P.clean_entry({"vulnerable": False, "criteria": "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*"}) is None
    assert P.clean_entry({"vulnerable": "true", "criteria": "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*"}) is None


def test_fixed_releases_per_branch():
    es = [entry(versionStartIncluding="2.4.0", versionEndExcluding="2.4.51"), entry(versionEndExcluding="2.2.34"),
          entry(versionEndExcluding="2.4.50"), entry(versionEndExcluding="x<y")]
    assert P.fixed_releases(es, "apache-httpd") == {"2.4": "2.4.51", "2.2": "2.2.34"}


# ---------------------------------------------------------------- validation of every field
H = '<script>alert(1)</script>"\'&'


def hostile_cve(**over):
    c = {"id": "CVE-2026-0002", "published": "2026-01-01T00:00:00.000", "lastModified": "2026-01-02T00:00:00.000",
         "vulnStatus": "Analyzed", "descriptions": [{"lang": "es", "value": "no"}, {"lang": "en", "value": H + " desc"}],
         "metrics": {"cvssMetricV31": [metric(7.5, "HIGH")]}, "cisaExploitAdd": "2026-01-03", "cisaActionDue": "2026-01-24",
         "cisaVulnerabilityName": H + " name\x00 x", "cisaRequiredAction": H, "unknownKey": {"x": [1, 2]},
         "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*",
                                                      "versionEndExcluding": "1.20.1"}]}]}]}
    c.update(over)
    return c


def test_text_fields_are_kept_as_untrusted_text_without_controls():
    c = P.clean_cve(hostile_cve())
    assert c["description"] == H + " desc" and not c["description_shortened"]      # escaped by the templates, never trusted
    assert "\x00" not in c["kev_name"] and " " not in c["kev_name"]
    assert c["vuln_status"] == "Analyzed"


def test_description_is_capped_and_labeled_shortened():
    c = P.clean_cve(hostile_cve(descriptions=[{"lang": "en", "value": "x" * 5000}]))
    assert len(c["description"]) == 1000 and c["description_shortened"] is True
    c = P.clean_cve(hostile_cve(descriptions=[{"lang": "en", "value": "y" * 1000}]))
    assert len(c["description"]) == 1000 and c["description_shortened"] is False


@pytest.mark.parametrize("over", [
    {"id": "CVE-26-1"}, {"id": "<b>"}, {"id": 5}, {"published": "2026-01-01 00:00"}, {"published": None}, {"published": "x" * 50},
])
def test_a_cve_with_a_bad_id_or_date_is_skipped(over):
    assert P.clean_cve(hostile_cve(**over)) is None


@pytest.mark.parametrize("over, field, want", [
    ({"vulnStatus": "<b>"}, "vuln_status", None), ({"cisaExploitAdd": "soon"}, "kev_added", None),
    ({"metrics": {"cvssMetricV31": [metric(10 ** 400, "HIGH")]}}, "score", 10.0),
    ({"metrics": {"cvssMetricV31": [metric(-3, "HIGH")]}}, "score", 0.0),
    ({"metrics": [1, 2]}, "score", None), ({"descriptions": "x"}, "description", None),
    ({"descriptions": [{"lang": "en", "value": 42}]}, "description", None), ({"lastModified": 7}, "last_modified", None),
    ({"configurations": {"nodes": 1}}, "entries", []), ({"configurations": [{"nodes": [{"cpeMatch": "x"}]}]}, "entries", []),
])
def test_wrong_types_are_dropped_field_by_field(over, field, want):
    assert P.clean_cve(hostile_cve(**over))[field] == want


def test_kev_text_is_dropped_without_a_valid_date():
    c = P.clean_cve(hostile_cve(cisaExploitAdd="<b>"))
    assert c["kev_added"] is None and c["kev_name"] is None and c["kev_action"] is None


@pytest.mark.parametrize("doc", [None, [], "x", {}, {"totalResults": "3", "startIndex": 0, "resultsPerPage": 0, "vulnerabilities": []},
                                 {"totalResults": 1, "startIndex": 0, "resultsPerPage": 1, "vulnerabilities": {}},
                                 {"totalResults": True, "startIndex": 0, "resultsPerPage": 1, "vulnerabilities": []}])
def test_a_bad_envelope_is_a_bad_shape(doc):
    with pytest.raises(P.BadShape):
        P.clean_page(doc)


def test_bad_entries_are_skipped_and_counted_and_the_page_is_bounded():
    vulns = [{"cve": hostile_cve(id=f"CVE-2026-{1000 + i}")} for i in range(3)] + [{"cve": "x"}, 5, {"cve": hostile_cve(id="bad")}]
    p = P.clean_page({"totalResults": 6, "startIndex": 0, "resultsPerPage": 6, "vulnerabilities": vulns})
    assert len(p["cves"]) == 3 and p["skipped"] == 3
    many = [{"cve": hostile_cve(id=f"CVE-2026-{10000 + i}")} for i in range(10000)]
    p = P.clean_page({"totalResults": 10000, "startIndex": 0, "resultsPerPage": 10000, "vulnerabilities": many})
    assert len(p["cves"]) == P.MAX_VULNS_PER_PAGE and p["over"] == 10000 - P.MAX_VULNS_PER_PAGE


def test_entries_per_cve_are_bounded():
    ms = [{"vulnerable": True, "criteria": f"cpe:2.3:a:php:php:8.1.{i}:*:*:*:*:*:*:*"} for i in range(500)]
    c = P.clean_cve(hostile_cve(configurations=[{"nodes": [{"cpeMatch": ms}]}]))
    assert len(c["entries"]) == P.MAX_ENTRIES_PER_CVE


def test_sort_known_exploited_then_score_then_date():
    rows = [{"id": "a", "kev_added": None, "score": 9.8, "published": "2024"}, {"id": "b", "kev_added": "2021-11-03", "score": 5.0, "published": "2020"},
            {"id": "c", "kev_added": None, "score": 9.8, "published": "2025"}, {"id": "d", "kev_added": None, "score": None, "published": "2026"}]
    assert [r["id"] for r in P.sort_rows(rows)] == ["b", "c", "a", "d"]


@pytest.mark.parametrize("v, ok", [("8.1.10", True), ("1.1.1t", False), ("2.4", True), ("203.0.113.400", True), ("198.51.100.7", False), ("192.0.2.1", False),
                                   ("198.51.100.7a", False), ("192.0.2.1.5", False),
                                   ("1.1.1tt", False), ("01.2", False), ("1.2.", False), ("", False), ("1" * 21, False),
                                   ("8.1.10\n", False), ("8.1.10&x", False), ("8.1.10#", False), ("a.b", False), ("8.1.10A", False)])
def test_version_pattern(v, ok):
    assert P.valid_version(v) is ok
