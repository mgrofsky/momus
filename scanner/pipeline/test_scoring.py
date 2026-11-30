import hashlib, itertools, json, unittest, sys, os
sys.path.insert(0, os.path.dirname(__file__))
import scoring as S

# Every combination of these inputs, scored with the default policy, hashes to NUMBERS_DIGEST: the numbers score()
# returns (impact, likelihood, score, band, sla_days) for the whole table.
GRID = {
    "severity": ("critical", "high", "medium", "low", "info", "unknown", None),
    "cvss": (None, 0, 0.1, 4.0, 7.0, 9.0, "bad"),
    "tags": ((), ("axfr",), ("exposure",), ("misconfig",), ("tech",)),
    "asset_class": ("owned", "cdn_fronted", "third_party", "unverified", None),
    "cve": ((), ("no-epss",), ("epss", 0.05), ("epss", 0.2), ("epss", 0.5), ("kev",)),
    "verdict": (None, "names_only", "empty", "redirect", "gone", "confirmed", "unverified"),
    "exposure": (None, "credential", "data", "source", "nothing", "config"),
    "host": (None, "a.strict.example"),
}
NUMBERS_DIGEST = "1c4eea2bd1f90ad5b070c7bf3d5ebf4f9415642f85c2596e967dae6d7168d494"
GRID_SIZE = 617400


def grid():
    for sev, cvss, tags, cls, cve, verdict, exposure, host in itertools.product(*GRID.values()):
        f = {"severity": sev, "cvss": cvss, "tags": list(tags), "asset_class": cls, "cve_ids": ["CVE-2099-0001"] if cve else []}
        epss = {"CVE-2099-0001": cve[1]} if cve and cve[0] == "epss" else {}
        kev = {"CVE-2099-0001"} if cve and cve[0] == "kev" else set()
        yield f, S.score(f, epss, kev, host=host, pci_suffixes=["strict.example"], verdict=verdict, exposure=exposure)


class TestNumbersUnchanged(unittest.TestCase):
    def test_the_whole_input_table_gives_the_same_numbers(self):
        h, n = hashlib.sha256(), 0
        for _, r in grid():
            h.update(json.dumps([r[k] for k in ("impact", "likelihood", "score", "band", "sla_days")]).encode())
            n += 1
        self.assertEqual(n, GRID_SIZE)
        self.assertEqual(h.hexdigest(), NUMBERS_DIGEST)


# Badly typed inputs the scoring accepted before it published reasons: the numbers stay the same and no exception is
# raised (ODD_ACCEPTED: the combinations it accepted; ODD_DIGEST: their numbers then).
ODD_X = "CVE-2099-0001"
ODD = [
    ({"severity": "high", "cve_ids": [ODD_X]}, {ODD_X: "abc"}, {ODD_X}),
    ({"severity": "high", "cve_ids": [ODD_X]}, {ODD_X: None}, {ODD_X}),
    ({"severity": "high", "cve_ids": [ODD_X]}, {ODD_X: [1]}, {ODD_X}),
    ({"severity": "high", "cve_ids": [ODD_X]}, {ODD_X: "abc"}, set()),
    ({"severity": "high", "cve_ids": [5]}, {}, set()),
    ({"severity": "high", "tags": [5]}, {}, set()),
    ({"severity": "high", "tags": [5], "cve_ids": [None]}, {}, set()),
    ({"severity": 5, "tags": ["axfr"]}, {}, set()),
    ({"severity": 5, "cvss": 9.0}, {}, set()),
    ({"severity": ["high"], "cvss": "7.5"}, {}, set()),
    ({"severity": 5, "tags": ["axfr"], "cve_ids": [ODD_X]}, {ODD_X: "abc"}, {ODD_X}),
    ({"severity": "low", "asset_class": ["owned"]}, {}, set()),
]
ODD_ACCEPTED = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29,
                30, 31, 32, 33, 34, 35, 39, 40, 41, 42, 43, 44, 51, 52, 53, 54, 55, 56, 63, 64, 65, 66, 67, 68, 75, 76, 77, 78,
                79, 80, 87, 88, 89, 90, 91, 92, 99, 100, 101, 102, 103, 104, 111, 112, 113, 114, 115, 116, 123, 124, 125, 126,
                127, 128, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143]
ODD_DIGEST = "752f26b2fd9e82588038c692c9b21affaba984a1e1036027463eeedb85581cba"


class TestOddInputs(unittest.TestCase):
    def test_badly_typed_inputs_give_the_same_numbers_and_never_raise(self):
        cases = list(itertools.product(ODD, (None, "gone", "names_only", "confirmed"), (None, "credential", "nothing")))
        h = hashlib.sha256()
        for i in ODD_ACCEPTED:
            (f, epss, kev), verdict, exposure = cases[i]
            r = S.score(dict(f), epss, kev, host="a.strict.example", pci_suffixes=["strict.example"], verdict=verdict, exposure=exposure)
            h.update(json.dumps([r[k] for k in ("impact", "likelihood", "score", "band", "sla_days")]).encode())
            self.assertIn(r["confidence"], S.CONFIDENCES)
            for x in r["reasons"]:
                self.assertIn(x["code"], S.REASON_CODES)
        self.assertEqual(h.hexdigest(), ODD_DIGEST)

    def test_an_unhashable_basis_or_class_degrades(self):
        r = S.score({"severity": "low", "basis": ["template"], "asset_class": {"x": 1}})
        self.assertEqual((r["confidence"], r["likelihood"]), ("possible", 2))


def deciding(r, part):
    return {x["code"] for x in r["reasons"] if x["part"] == part and x["sets"]}


def signals(r, part):
    return {x["code"] for x in r["reasons"] if x["part"] == part and not x["sets"]}


CVE = ["CVE-2099-0001"]
# (finding, score() keyword arguments, impact, likelihood, confidence, deciding impact codes, deciding likelihood codes)
TABLE = [
    # impact
    ({"severity": "low", "tags": ["axfr"], "basis": "dns"}, {}, 5, 4, "confirmed", {"zone_transfer"}, {"exposure_tag", "asset_owned"}),
    ({"severity": "low", "cvss": 9.8}, {}, 5, 2, "possible", {"cvss"}, {"severity_low", "asset_owned"}),
    ({"severity": "low", "cvss": 7.0}, {}, 4, 2, "possible", {"cvss"}, {"severity_low", "asset_owned"}),
    ({"severity": "high", "cvss": 5.0}, {}, 3, 3, "possible", {"cvss"}, {"severity_high", "asset_owned"}),
    ({"severity": "high", "cvss": 0.1}, {}, 2, 3, "possible", {"cvss"}, {"severity_high", "asset_owned"}),
    ({"severity": "high", "cvss": 0}, {}, 4, 3, "possible", {"severity_high"}, {"severity_high", "asset_owned"}),
    ({"severity": "high", "cvss": "bad"}, {}, 4, 3, "possible", {"severity_high"}, {"severity_high", "asset_owned"}),
    ({"severity": "critical"}, {}, 5, 3, "possible", {"severity_critical"}, {"severity_critical", "asset_owned"}),
    ({"severity": "medium"}, {}, 3, 3, "possible", {"severity_medium"}, {"severity_medium", "asset_owned"}),
    ({"severity": "info"}, {}, 1, 1, "possible", {"severity_info"}, {"info_only"}),
    ({"severity": "unknown"}, {}, 1, 2, "possible", {"severity_info"}, {"severity_info", "asset_owned"}),
    # likelihood
    ({"severity": "medium", "tags": ["exposure"], "asset_class": "owned"}, {"verdict": "names_only"}, 3, 1, "possible", {"severity_medium"}, {"verify_names_only"}),
    ({"severity": "medium", "tags": ["exposure"]}, {"verdict": "empty"}, 3, 1, "possible", {"severity_medium"}, {"verify_empty"}),
    ({"severity": "medium", "tags": ["exposure"]}, {"verdict": "redirect"}, 3, 1, "possible", {"severity_medium"}, {"verify_redirect"}),
    ({"severity": "medium", "tags": ["exposure"]}, {"verdict": "gone"}, 3, 1, "possible", {"severity_medium"}, {"verify_gone"}),
    ({"severity": "medium", "cve_ids": CVE, "asset_class": "third_party"}, {"kev": set(CVE)}, 3, 5, "possible", {"severity_medium"}, {"kev"}),
    ({"severity": "high", "cve_ids": CVE}, {"epss": {CVE[0]: 0.9}}, 4, 4, "possible", {"severity_high"}, {"epss_high"}),
    ({"severity": "high", "cve_ids": CVE}, {"epss": {CVE[0]: 0.2}}, 4, 3, "possible", {"severity_high"}, {"epss_medium"}),
    ({"severity": "high", "cve_ids": CVE}, {"epss": {CVE[0]: 0.01}}, 4, 2, "possible", {"severity_high"}, {"epss_low"}),
    ({"severity": "high", "cve_ids": CVE}, {}, 4, 2, "possible", {"severity_high"}, {"epss_none"}),
    ({"severity": "info", "tags": ["tech"], "asset_class": "owned"}, {}, 1, 1, "possible", {"severity_info"}, {"info_only"}),
    ({"severity": "high", "tags": ["takeover"], "asset_class": "owned"}, {}, 4, 4, "possible", {"severity_high"}, {"exposure_tag", "asset_owned"}),
    ({"severity": "high", "tags": ["takeover"], "asset_class": "cdn_fronted"}, {}, 4, 4, "possible", {"severity_high"}, {"exposure_tag", "asset_cdn_fronted"}),
    ({"severity": "high", "tags": ["takeover"], "asset_class": "third_party"}, {}, 4, 3, "possible", {"severity_high"}, {"exposure_tag", "asset_third_party"}),
    ({"severity": "high", "tags": ["takeover"], "asset_class": "unverified"}, {}, 4, 4, "possible", {"severity_high"}, {"exposure_tag", "asset_unverified"}),
    ({"severity": "low", "asset_class": "cdn_fronted"}, {}, 2, 2, "possible", {"severity_low"}, {"severity_low", "asset_cdn_fronted"}),
    ({"severity": "high", "asset_class": "third_party"}, {}, 4, 2, "possible", {"severity_high"}, {"asset_third_party"}),
    ({"severity": "high", "asset_class": "internal"}, {}, 4, 2, "possible", {"severity_high"}, {"severity_high"}),
    # floors
    ({"severity": "medium", "tags": ["exposure"]}, {"exposure": "credential"}, 4, 4, "possible", {"triage_credential"}, {"exposure_tag", "asset_owned"}),
    ({"severity": "medium", "tags": ["exposure"]}, {"exposure": "data"}, 4, 4, "possible", {"triage_data"}, {"exposure_tag", "asset_owned"}),
    ({"severity": "medium", "tags": ["exposure"]}, {"exposure": "credential", "host": "a.strict.example", "pci_suffixes": ["strict.example"]},
     5, 4, "possible", {"triage_credential", "strict_sla_host"}, {"exposure_tag", "asset_owned"}),
    ({"severity": "info", "tags": ["misc"]}, {"exposure": "data"}, 4, 4, "possible", {"triage_data"}, {"triage_data"}),
    ({"severity": "low", "tags": ["exposure"]}, {"exposure": "source"}, 3, 4, "possible", {"triage_source"}, {"exposure_tag", "asset_owned"}),
    ({"severity": "high", "tags": ["exposure"]}, {"verdict": "confirmed", "exposure": "nothing"}, 4, 1, "confirmed", {"severity_high"}, {"triage_nothing"}),
    ({"severity": "high", "tags": ["exposure"]}, {"exposure": "nothing"}, 4, 4, "possible", {"severity_high"}, {"exposure_tag", "asset_owned"}),
    # asset importance, applied last: deciding when it moved the number, a signal when the bounds kept it
    ({"severity": "high"}, {"importance": "critical"}, 5, 3, "possible", {"severity_high", "importance_critical"}, {"severity_high", "asset_owned"}),
    ({"severity": "medium"}, {"importance": "high"}, 4, 3, "possible", {"severity_medium", "importance_high"}, {"severity_medium", "asset_owned"}),
    ({"severity": "medium"}, {"importance": "low"}, 2, 3, "possible", {"severity_medium", "importance_low"}, {"severity_medium", "asset_owned"}),
    ({"severity": "critical"}, {"importance": "high"}, 5, 3, "possible", {"severity_critical"}, {"severity_critical", "asset_owned"}),
    ({"severity": "info"}, {"importance": "low"}, 1, 1, "possible", {"severity_info"}, {"info_only"}),
    ({"severity": "medium", "tags": ["exposure"]}, {"exposure": "credential", "importance": "low"}, 3, 4, "possible",
     {"triage_credential", "importance_low"}, {"exposure_tag", "asset_owned"}),
    # confidence
    ({"severity": "high", "source": "nuclei", "basis": "template"}, {}, 4, 3, "confirmed", {"severity_high"}, {"severity_high", "asset_owned"}),
    ({"severity": "high", "source": "nuclei", "basis": "template_version"}, {}, 4, 3, "likely", {"severity_high"}, {"severity_high", "asset_owned"}),
    ({"severity": "info", "source": "nuclei", "basis": "template_detection", "cve_ids": CVE}, {}, 1, 2, "possible", {"severity_info"}, {"epss_none"}),
    ({"severity": "medium", "source": "nmap", "basis": "port", "tags": ["exposure"]}, {}, 3, 4, "confirmed", {"severity_medium"}, {"exposure_tag", "asset_owned"}),
    ({"severity": "low", "source": "sslscan", "basis": "tls"}, {}, 2, 2, "confirmed", {"severity_low"}, {"severity_low", "asset_owned"}),
    ({"severity": "low", "source": "http", "basis": "http"}, {}, 2, 2, "confirmed", {"severity_low"}, {"severity_low", "asset_owned"}),
    ({"severity": "low", "basis": "something-else"}, {}, 2, 2, "possible", {"severity_low"}, {"severity_low", "asset_owned"}),
    ({"severity": "medium", "tags": ["exposure"], "basis": "template_version"}, {"verdict": "confirmed"}, 3, 4, "confirmed", {"severity_medium"}, {"exposure_tag", "asset_owned"}),
]
CONFIDENCE_DECIDING = {"template": "check_matched", "template_version": "version_in_range", "template_detection": "version_only",
                       "template_unread": "template_unread",
                       "port": "port_answered", "tls": "tls_observed", "dns": "dns_observed", "http": "http_observed"}


def all_results():
    """Every TABLE row, the whole grid with each basis, signal and verdict, and every reason code's own example."""
    for f, kw, *_ in TABLE:
        yield S.score(dict(f), **kw)
    for basis in list(CONFIDENCE_DECIDING) + [None]:
        for verdict in (None, "confirmed", "unverified", "gone"):
            for extra in ({"source": "nuclei", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "reached": True},
                          {"source": "dns", "reached": False}):
                yield S.score({"severity": "high", "tags": ["exposure"], "basis": basis, **extra}, verdict=verdict)
    for f, r in grid():
        yield r


class TestReasonsAndConfidence(unittest.TestCase):
    def test_the_scoring_table(self):
        for f, kw, i, l, conf, di, dl in TABLE:
            with self.subTest(f=f, kw=kw):
                r = S.score(dict(f), **kw)
                self.assertEqual((r["impact"], r["likelihood"], r["confidence"]), (i, l, conf))
                self.assertEqual(deciding(r, "impact"), di)
                self.assertEqual(deciding(r, "likelihood"), dl)
                self.assertEqual(len(deciding(r, "confidence")), 1)

    def test_each_basis_gives_its_confidence_and_reason(self):
        self.assertEqual({b for b, *_ in S.CONFIDENCE_RULES}, set(CONFIDENCE_DECIDING))
        for b, src, family, conf, code in S.CONFIDENCE_RULES:
            r = S.score({"severity": "low", "source": src, "basis": b})
            self.assertEqual(r["confidence"], conf)
            self.assertEqual(deciding(r, "confidence"), {CONFIDENCE_DECIDING[b]})
            self.assertEqual(code, CONFIDENCE_DECIDING[b])
        for basis in (None, "", "unknown"):
            r = S.score({"severity": "low", "basis": basis})
            self.assertEqual((r["confidence"], deciding(r, "confidence")), ("possible", {"no_basis"}))

    def test_verify_confirmed_raises_confidence_and_noise_leaves_it(self):
        for b in ("template_version", "template_detection", None):
            r = S.score({"severity": "low", "basis": b}, verdict="confirmed")
            self.assertEqual((r["confidence"], deciding(r, "confidence")), ("confirmed", {"verify_confirmed"}))
        r = S.score({"severity": "low", "basis": "template"}, verdict="confirmed")
        self.assertEqual((deciding(r, "confidence"), signals(r, "confidence")), ({"check_matched"}, {"verify_confirmed"}))
        for v in sorted(S.NOISE_VERDICTS):
            r = S.score({"severity": "low", "basis": "template_version", "tags": ["exposure"]}, verdict=v)
            self.assertEqual(r["confidence"], "likely")
            self.assertEqual(deciding(r, "likelihood"), {"verify_" + v})
        r = S.score({"severity": "low", "basis": "template"}, verdict="unverified")
        self.assertEqual((r["confidence"], signals(r, "confidence")), ("confirmed", {"verify_unverified"}))

    def test_signals_never_set_a_number(self):
        f = {"severity": "high", "source": "nuclei", "basis": "template", "reached": True,
             "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
        r = S.score(f)
        self.assertTrue({"public_check", "network_no_login", "internet_facing"} <= signals(r, "likelihood"))
        bare = S.score({k: v for k, v in f.items() if k not in ("source", "reached", "cvss_vector")})
        self.assertEqual([r[k] for k in ("impact", "likelihood", "score")], [bare[k] for k in ("impact", "likelihood", "score")])
        self.assertFalse({"public_check", "network_no_login", "internet_facing"} & signals(S.score({"severity": "high", "reached": False, "source": "dns"}), "likelihood"))

    def test_cvss_vector_parsing(self):
        yes = ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:3.0/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N",
               "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "AV:N/AC:L/Au:N/C:P/I:P/A:P")
        no = ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
              "AV:N/AC:L/Au:S/C:P/I:P/A:P", "CVSS:2.0/AV:N/PR:N", "CVSS:3.1/AV:N/PR:N/AV:L", "CVSS:3.1/AV:N/PR:N/<x>",
              "CVSS:3.1/AV:N/PR:N " + "x" * 200, "AV:N/PR:N", "", None, 3.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/")
        for v in yes:
            self.assertTrue(S.vector_network_no_login(v), v)
        for v in no:
            self.assertFalse(S.vector_network_no_login(v), v)

    def test_every_reason_is_well_formed_and_every_code_is_reachable(self):
        seen = set()
        for r in all_results():
            self.assertIn(r["confidence"], S.CONFIDENCES)
            self.assertLessEqual(len(r["reasons"]), S.MAX_REASONS)
            self.assertLessEqual(len(S.reasons_json(r["reasons"]).encode()), 4096)
            parts = [x["part"] for x in r["reasons"]]
            self.assertEqual(parts, sorted(parts, key=S.PARTS.index))
            for part in ("likelihood", "impact"):
                self.assertTrue(deciding(r, part), r)
            self.assertEqual(len(deciding(r, "confidence")), 1)
            for x in r["reasons"]:
                self.assertLessEqual(set(x), {"code", "part", "sets", "value"})
                allowed, rng = S.REASON_CODES[x["code"]]
                self.assertIn(x["part"], allowed)
                self.assertIsInstance(x["sets"], bool)
                if "value" in x:
                    self.assertIsNotNone(rng)
                    self.assertTrue(rng[0] <= x["value"] <= rng[1])
                seen.add(x["code"])
        self.assertEqual(seen, set(S.REASON_CODES))

    def test_reasons_json_is_compact_and_capped(self):
        many = [{"code": "kev", "part": "likelihood", "sets": False}] * 40
        self.assertEqual(len(json.loads(S.reasons_json(many))), S.MAX_REASONS)
        self.assertNotIn(" ", S.reasons_json(many))

    def test_the_old_entry_points_are_unchanged(self):
        f = {"severity": "medium", "tags": ["exposure"], "asset_class": "owned"}
        self.assertEqual(S.impact(f), 3)
        self.assertEqual(S.likelihood(f), 4)
        self.assertEqual(S.apply_exposure(3, 4, "credential", pci=True), (5, 4))
        self.assertEqual(S.apply_exposure(3, 4, "nothing", "confirmed"), (3, 1))


class TestScoring(unittest.TestCase):
    def test_key_ignores_ip_and_case(self):
        a = S.finding_key("Www.Example.com", "nuclei", "tech-detect", 443)
        b = S.finding_key("www.example.com", "nuclei", "tech-detect", 443)
        self.assertEqual(a, b)
        self.assertNotEqual(a, S.finding_key("www.example.com", "nuclei", "tech-detect", 80))

    def test_impact_from_cvss_beats_severity(self):
        self.assertEqual(S.impact({"severity": "low", "cvss": 9.8}), 5)
        self.assertEqual(S.impact({"severity": "high", "cvss": 5.0}), 3)
        self.assertEqual(S.impact({"severity": "high"}), 4)
        self.assertEqual(S.impact({"severity": "info"}), 1)
        self.assertEqual(S.impact({"severity": "low", "tags": ["axfr"]}), 5)

    def test_kev_is_max_likelihood(self):
        f = {"severity": "medium", "cve_ids": ["CVE-2099-0007"], "asset_class": "third_party"}
        self.assertEqual(S.likelihood(f, {}, {"CVE-2099-0007"}), 5)

    def test_epss_bands(self):
        f = {"severity": "high", "cve_ids": ["CVE-1"], "asset_class": "owned"}
        self.assertEqual(S.likelihood(f, {"CVE-1": 0.9}), 4)
        self.assertEqual(S.likelihood(f, {"CVE-1": 0.2}), 3)
        self.assertEqual(S.likelihood(f, {"CVE-1": 0.01}), 2)
        self.assertEqual(S.likelihood(f, {}), 2)  # CVE with no EPSS record

    def test_exposure_owned_vs_third_party(self):
        self.assertEqual(S.likelihood({"severity": "high", "tags": ["takeover"], "asset_class": "owned"}), 4)
        self.assertEqual(S.likelihood({"severity": "high", "tags": ["takeover"], "asset_class": "third_party"}), 3)

    def test_info_is_one(self):
        self.assertEqual(S.likelihood({"severity": "info", "tags": ["tech"], "asset_class": "owned"}), 1)

    def test_score_bands(self):
        r = S.score({"severity": "critical", "cve_ids": ["CVE-X"], "asset_class": "owned"}, {}, {"CVE-X"})
        self.assertEqual((r["score"], r["band"], r["sla_days"]), (25, "Critical", 30))
        r = S.score({"severity": "medium", "tags": ["misconfig"], "asset_class": "owned"})
        self.assertEqual((r["score"], r["band"]), (9, "Medium"))
        r = S.score({"severity": "info", "tags": ["tech"], "asset_class": "third_party"})
        self.assertEqual((r["score"], r["band"]), (1, "Low"))

    def test_fix_by_days_follow_the_sla_policy(self):
        high = {"severity": "high", "tags": ["exposure"], "asset_class": "owned"}   # 4 x 4 = 16, High
        self.assertEqual(S.score(high)["sla_days"], 90)
        self.assertEqual(S.score(high, host="app1.alpha.example", pci_suffixes=["app1.alpha.example"])["sla_days"], 30)
        self.assertEqual(S.score(high, host="a.app1.alpha.example", pci_suffixes=["app1.alpha.example"])["sla_days"], 30)
        self.assertEqual(S.score(high, host="www.alpha.example", pci_suffixes=["app1.alpha.example"])["sla_days"], 90)
        self.assertEqual(S.sla_days("Medium"), 180)
        self.assertEqual(S.sla_days("Low"), 180)
        self.assertEqual(S.band(13), ("High", 90))

    def test_verdict_noise_drops_likelihood(self):
        listing = {"severity": "medium", "tags": ["config", "listing", "exposure"], "asset_class": "owned"}
        self.assertEqual(S.score(listing)["band"], "High")   # 3 x 4 = 12 by name alone
        for v in ("names_only", "empty", "redirect", "gone"):
            self.assertEqual(S.likelihood(listing, verdict=v), 1)
            self.assertEqual(S.score(listing, verdict=v)["band"], "Low")
        for v in ("confirmed", "unverified", None):
            self.assertEqual(S.likelihood(listing, verdict=v), 4)
            self.assertEqual(S.score(listing, verdict=v)["band"], "High")

    def test_verdict_does_not_touch_kev(self):
        f = {"severity": "high", "cve_ids": ["CVE-K"], "tags": ["exposure"], "asset_class": "owned"}
        self.assertEqual(S.likelihood(f, {}, {"CVE-K"}, verdict="confirmed"), 5)

    def test_exposure_credential_and_data(self):
        f = {"severity": "medium", "tags": ["config", "exposure"], "asset_class": "owned"}   # 3 x 4 = 12 High
        for e in ("credential", "data"):
            r = S.score(f, exposure=e)
            self.assertEqual((r["impact"], r["likelihood"], r["band"]), (4, 4, "High"))
            r = S.score(f, host="app2.bravo.example", pci_suffixes=["bravo.example"], exposure=e)
            self.assertEqual((r["impact"], r["score"], r["band"], r["sla_days"]), (5, 20, "Critical", 30))
        low = {"severity": "info", "tags": ["misc"], "asset_class": "owned"}             # 1 x 1
        self.assertEqual(S.score(low, exposure="credential")["band"], "High")

    def test_exposure_never_lowers(self):
        crit = {"severity": "critical", "cve_ids": ["CVE-K"], "asset_class": "owned"}
        for e in ("credential", "data", "source", "config", "internal", "names", "nothing", "unknown", None):
            r = S.score(crit, {}, {"CVE-K"}, exposure=e)
            self.assertEqual((r["impact"], r["likelihood"]), (5, 5))
        f = {"severity": "high", "tags": ["exposure"], "asset_class": "owned"}
        for e in ("config", "internal", "names", "unknown", None):
            self.assertEqual(S.score(f, verdict="confirmed", exposure=e)["score"], 16)
        self.assertEqual(S.score({"severity": "low", "tags": ["exposure"], "asset_class": "owned"}, exposure="source")["impact"], 3)

    def test_exposure_nothing_on_confirmed_drops(self):
        f = {"severity": "high", "tags": ["exposure"], "asset_class": "owned"}
        self.assertEqual(S.score(f, verdict="confirmed", exposure="nothing")["likelihood"], 1)
        self.assertEqual(S.score(f, verdict=None, exposure="nothing")["likelihood"], 4)   # e.g. a port that rejects the scanner

if __name__ == "__main__":
    unittest.main()
