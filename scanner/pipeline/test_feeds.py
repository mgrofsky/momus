"""The EPSS and KEV feeds: the capped, checked download, the strict row form, and the derived files published for the
brain. No test touches the network: every download goes through a fake opener."""
import gzip
import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(__file__))
import feeds as FD   # noqa: E402

TODAY = "2026-11-28"


def epss_text(rows, header="cve,epss,percentile", comment="#model_version:v2025.03.14,score_date:2026-11-28T12:55:00Z"):
    lines = ([comment] if comment else []) + [header] + [",".join(r) for r in rows]
    return ("\n".join(lines) + "\n").encode()


def epss_rows(n, start=1):
    return [(f"CVE-2024-{i:05d}", f"{(i % 1000) / 1000:.5f}", "0.50000") for i in range(start, start + n)]


def kev_doc(n, extra=()):
    vulns = [{"cveID": f"CVE-2023-{i:05d}", "dateAdded": "2024-01-02", "vendorProject": "x", "product": "y"} for i in range(1, n + 1)]
    return json.dumps({"title": "CISA Catalog", "catalogVersion": "2026.11.27", "dateReleased": "2026-11-27T00:00:00Z",
                       "count": n, "vulnerabilities": vulns + list(extra)}).encode()


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


def opener_for(body):
    calls = []

    def opener(req, timeout=None):
        calls.append((req.full_url, timeout))
        if isinstance(body, Exception):
            raise body
        return FakeResponse(body)
    opener.calls = calls
    return opener


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.cache = os.path.join(self.tmp, "epss")
        self.kcache = os.path.join(self.tmp, "kev")
        self.logs = []
        self.small = {"epss": 5, "kev": 3}     # floors for these tests (the real floors are FD.FLOOR)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def good_epss_copy(self, day="2026-11-27", n=10):
        os.makedirs(self.cache, exist_ok=True)
        p = os.path.join(self.cache, f"epss-{day}.csv.gz")
        with open(p, "wb") as fh:
            fh.write(gzip.compress(epss_text(epss_rows(n)), mtime=0))
        return p

    def refresh(self, kind, body, floor=None):
        cache = self.cache if kind == "epss" else self.kcache
        return FD.refresh(kind, cache, TODAY, opener=opener_for(body), log=self.logs.append,
                          floor=self.small[kind] if floor is None else floor)


class TestHardenedDownload(Base):
    def test_a_good_download_is_kept_under_todays_name(self):
        r = self.refresh("epss", gzip.compress(epss_text(epss_rows(10))))
        self.assertEqual((r.state, r.reason), ("new", None))
        self.assertEqual(sorted(os.listdir(self.cache)), [f"epss-{TODAY}.csv.gz"])
        scores, date = FD.load("epss", r.path)
        self.assertEqual((len(scores), date), (10, "2026-11-28T12:55:00Z"))

    def test_oversized_body_keeps_the_last_good_copy(self):
        old = self.good_epss_copy()
        big = b"\x1f\x8b" + b"\0" * (FD.MAX_DOWNLOAD["epss"] + 10)
        r = self.refresh("epss", big)
        self.assertEqual((r.state, r.reason), ("refused", "too-large"))
        self.assertEqual(FD.newest(self.cache, "epss"), old)
        self.assertEqual(sorted(os.listdir(self.cache)), ["epss-2026-11-27.csv.gz"])     # nothing half-written left
        self.assertTrue(any("too-large" in x for x in self.logs))

    def test_gzip_bomb_is_refused_without_unpacking_it_all(self):
        old = self.good_epss_copy()
        # a small compressed body that unpacks past the cap
        bomb = gzip.compress(epss_text(epss_rows(10)) + b"0" * (FD.MAX_UNPACKED["epss"] + 1))
        self.assertLess(len(bomb), FD.MAX_DOWNLOAD["epss"])
        r = self.refresh("epss", bomb)
        self.assertEqual((r.state, r.reason), ("refused", "too-large-unpacked"))
        self.assertEqual(FD.newest(self.cache, "epss"), old)

    def test_truncated_file_is_refused(self):
        old = self.good_epss_copy()
        whole = gzip.compress(epss_text(epss_rows(50)))
        r = self.refresh("epss", whole[: len(whole) // 2])
        self.assertEqual((r.state, r.reason), ("refused", "not-gzip"))
        self.assertEqual(FD.newest(self.cache, "epss"), old)
        os.makedirs(self.kcache, exist_ok=True)
        r = self.refresh("kev", kev_doc(10)[:-40])
        self.assertEqual((r.state, r.reason), ("refused", "not-parsed"))
        self.assertEqual(os.listdir(self.kcache), [])

    def test_an_html_error_page_is_refused(self):
        page = b"<!doctype html><html><head><title>503</title></head><body>Service unavailable</body></html>"
        r = self.refresh("epss", page)
        self.assertEqual((r.state, r.reason), ("refused", "not-gzip"))
        r = self.refresh("kev", page)
        self.assertEqual((r.state, r.reason), ("refused", "not-parsed"))
        # an HTML page served gzip-compressed has no cve and epss columns
        r = self.refresh("epss", gzip.compress(page))
        self.assertEqual((r.state, r.reason), ("refused", "not-parsed"))
        self.assertIsNone(FD.newest(self.cache, "epss"))
        self.assertIsNone(FD.newest(self.kcache, "kev"))

    def test_hostile_rows_are_dropped_and_too_few_kept_rows_refuse_the_file(self):
        hostile = [("CVE-2024-1", "0.1", "0.5"), ("cve-2024-12345", "0.1", "0.5"), ("CVE-2024-12345\x00", "0.1", "0.5"),
                   ("CVE-2024-12346", "1.5", "0.5"), ("CVE-2024-12347", "-0.1", "0.5"), ("CVE-2024-12348", "nan", "0.5"),
                   ("CVE-2024-12349", "inf", "0.5"), ("CVE-2024-12350", "0x1", "0.5"), ("CVE-2024-12351", "", "0.5"),
                   ("CVE-2024-12352", "0.1", "0.5", "extra"), ("<script>alert(1)</script>", "0.1", "0.5"),
                   ("CVE-2024-12353 ", "0.1", "0.5"), ("CVE-2024-123456789", "0.1", "0.5")]
        good = epss_rows(6)
        r = self.refresh("epss", gzip.compress(epss_text(good + hostile + [good[0]])))     # a repeated id is dropped too
        self.assertEqual(r.state, "new")
        scores, _ = FD.load("epss", r.path)
        self.assertEqual(set(scores), {c for c, _, _ in good})
        self.assertTrue(all(FD.CVE_RE.fullmatch(c) for c in scores))
        self.assertEqual(r.dropped, len(hostile) + 1)
        os.unlink(r.path)
        r = self.refresh("epss", gzip.compress(epss_text(good[:3] + hostile)))
        self.assertEqual((r.state, r.reason), ("refused", "too-few-rows"))
        self.assertIsNone(FD.newest(self.cache, "epss"))

    def test_hostile_kev_rows_are_dropped(self):
        extra = [{"cveID": "CVE-2023-1"}, {"cveID": 7}, {"cveID": "CVE-2023-99999", "dateAdded": "yesterday"},
                 {"cveID": "CVE-2023-99998", "dateAdded": "2024-02-30"}, "not an object", {"dateAdded": "2024-01-01"}]
        r = self.refresh("kev", kev_doc(4, extra))
        self.assertEqual(r.state, "new")
        ids, version = FD.load("kev", r.path)
        # scoring keys on the id alone; a row without a valid date is scored but never published
        self.assertEqual(set(ids), {f"CVE-2023-{i:05d}" for i in range(1, 5)} | {"CVE-2023-99999", "CVE-2023-99998"})
        self.assertEqual(version, "2026.11.27")
        self.assertIsNone(ids["CVE-2023-99999"])
        self.assertEqual(r.dropped, 4)

    def test_a_kev_file_with_a_repeated_key_or_nan_is_not_parsed(self):
        for body in (b'{"vulnerabilities": [], "vulnerabilities": []}', b'{"catalogVersion": NaN, "vulnerabilities": []}',
                     b'[]', b'{"vulnerabilities": {}}', "﻿{}".encode()):
            r = self.refresh("kev", body, floor=0)
            self.assertEqual((r.state, r.reason), ("refused", "not-parsed"), body)

    def test_the_floor_applies_to_downloads_only(self):
        r = self.refresh("epss", gzip.compress(epss_text(epss_rows(10))), floor=FD.FLOOR["epss"])
        self.assertEqual((r.state, r.reason), ("refused", "too-few-rows"))
        self.assertGreater(FD.FLOOR["epss"], 10)
        p = self.good_epss_copy(n=10)        # a cached copy below the floor still loads
        self.assertEqual(len(FD.load("epss", p)[0]), 10)

    def test_a_failed_fetch_keeps_the_last_good_copy(self):
        old = self.good_epss_copy()
        r = self.refresh("epss", OSError("connection refused"))
        self.assertEqual((r.state, r.reason), ("refused", "fetch-failed"))
        self.assertEqual(FD.newest(self.cache, "epss"), old)

    def test_todays_copy_is_not_fetched_again_and_no_download_when_offline(self):
        self.good_epss_copy(day=TODAY)
        op = opener_for(b"unused")
        r = FD.refresh("epss", self.cache, TODAY, opener=op, log=self.logs.append, floor=1)
        self.assertEqual((r.state, op.calls), ("cached", []))
        r = FD.refresh("epss", os.path.join(self.tmp, "other"), TODAY, opener=op, log=self.logs.append, offline=True)
        self.assertEqual((r.state, op.calls), ("offline", []))

    def test_only_the_two_fixed_urls_are_fetched_with_a_timeout(self):
        op = opener_for(gzip.compress(epss_text(epss_rows(10))))
        FD.refresh("epss", self.cache, TODAY, opener=op, log=self.logs.append, floor=1)
        self.assertEqual(op.calls, [(FD.URLS["epss"], FD.TIMEOUT)])
        self.assertTrue(all(u.startswith("https://") for u in FD.URLS.values()))

    def test_newest_skips_a_cached_copy_that_does_not_pass(self):
        old = self.good_epss_copy(day="2026-11-26")
        with open(os.path.join(self.cache, "epss-2026-11-27.csv.gz"), "wb") as fh:
            fh.write(b"<html>not gzip</html>")
        with open(os.path.join(self.cache, ".epss-2026-11-28.csv.gz.tmp-1"), "wb") as fh:
            fh.write(gzip.compress(epss_text(epss_rows(10))))
        os.symlink(old, os.path.join(self.cache, "epss-2026-11-29.csv.gz"))
        self.assertEqual(FD.newest(self.cache, "epss"), old)


class TestParseMemory(Base):
    def test_a_body_of_very_short_lines_at_the_cap_is_refused_before_it_is_split(self):
        import tracemalloc
        body = b"cve,epss\n" + b"ab\n" * ((FD.MAX_UNPACKED["epss"] - 9) // 3)
        self.assertLessEqual(len(body), FD.MAX_UNPACKED["epss"])
        raw = gzip.compress(body, 6)
        del body
        tracemalloc.start()
        try:
            with self.assertRaises(FD.Refused) as e:
                FD.check("epss", raw)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertEqual(e.exception.reason, "too-many-rows")
        # the unpacked bytes (64 MiB, plus the growing buffer's copy) and nothing in proportion to the line count:
        # splitting 22 million lines would take more than 1 GiB
        self.assertLess(peak, 3 * FD.MAX_UNPACKED["epss"])
        with self.assertRaises(FD.Refused) as e:
            FD.parse_epss("cve,epss\n" + "a\n" * (FD.MAX_ROWS["epss"] + 3))
        self.assertEqual(e.exception.reason, "too-many-rows")

    def test_the_unpacked_cap_is_64_mib(self):
        self.assertEqual(FD.MAX_UNPACKED["epss"], 64 * 1024 * 1024)


class Chunked(FakeResponse):
    """A response read in chunks; each read advances a fake clock by `step` seconds."""
    def __init__(self, body, clock, step, url=None):
        super().__init__(body)
        self.clock, self.step, self.url = clock, step, url

    def read(self, n=-1):
        self.clock.t += self.step
        return super().read(min(n, 1024) if n and n > 0 else 1024)

    def geturl(self):
        return self.url or FD.URLS["epss"]


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


class TestDeadlineAndRedirects(Base):
    def test_a_slow_body_is_refused_at_the_total_deadline(self):
        old = self.good_epss_copy()
        clock = Clock()
        body = gzip.compress(epss_text(epss_rows(2000)))
        resp = Chunked(body, clock, step=FD.DEADLINE / 4)      # every chunk well within the socket timeout
        r = FD.refresh("epss", self.cache, TODAY, opener=lambda req, timeout=None: resp, log=self.logs.append, floor=1,
                       clock=clock)
        self.assertEqual((r.state, r.reason), ("refused", "too-slow"))
        self.assertEqual(FD.newest(self.cache, "epss"), old)
        clock = Clock()
        resp = Chunked(gzip.compress(epss_text(epss_rows(10))), clock, step=0.01)
        r = FD.refresh("epss", self.cache, TODAY, opener=lambda req, timeout=None: resp, log=self.logs.append, floor=1,
                       clock=clock)
        self.assertEqual(r.state, "new")

    def test_a_final_address_that_is_not_https_is_refused(self):
        for url in ("http://epss.example.test/epss.csv.gz", "ftp://x.example.test/f", "file:///etc/passwd"):
            clock = Clock()
            resp = Chunked(gzip.compress(epss_text(epss_rows(10))), clock, 0.0, url=url)
            r = FD.refresh("epss", self.cache, TODAY, opener=lambda req, timeout=None: resp, log=self.logs.append, floor=1)
            self.assertEqual((r.state, r.reason), ("refused", "redirect-not-https"), url)

    def test_the_default_opener_follows_a_redirect_only_to_https(self):
        import urllib.request
        h = FD._HttpsOnlyRedirects()
        req = urllib.request.Request(FD.URLS["kev"])
        for url in ("http://www.cisa.gov/x.json", "HTTP://a.example.test/", "ftp://a.example.test/", "//a.example.test/x"):
            with self.assertRaises(FD.Refused) as e:
                h.redirect_request(req, None, 302, "Found", {}, url)
            self.assertEqual(e.exception.reason, "redirect-not-https")
        self.assertIsNotNone(h.redirect_request(req, None, 302, "Found", {}, "https://epss.example.test/x.csv.gz"))

    def test_a_refusal_inside_the_opener_keeps_its_reason(self):
        def opener(req, timeout=None):
            raise FD.Refused("redirect-not-https")
        r = FD.refresh("kev", self.kcache, TODAY, opener=opener, log=self.logs.append, floor=1)
        self.assertEqual((r.state, r.reason), ("refused", "redirect-not-https"))


class TestLabFixture(Base):
    def test_a_fixture_pair_is_checked_and_installed_as_todays_copy(self):
        src = os.path.join(self.tmp, "src")
        os.makedirs(src)
        with open(os.path.join(src, "epss.csv"), "wb") as fh:
            fh.write(epss_text(epss_rows(3)))
        with open(os.path.join(src, "kev.json"), "wb") as fh:
            fh.write(kev_doc(2))
        out = FD.install_fixtures(src, {"epss": self.cache, "kev": self.kcache}, TODAY, log=self.logs.append)
        self.assertEqual(out, {"epss": "new", "kev": "new"})
        self.assertEqual(len(FD.load("epss", FD.newest(self.cache, "epss"))[0]), 3)
        self.assertEqual(len(FD.load("kev", FD.newest(self.kcache, "kev"))[0]), 2)

    def test_a_lab_run_neither_replaces_nor_shadows_a_real_cached_copy(self):
        import ingest
        root = os.path.join(self.tmp, "root")
        real = ingest.feed_dirs(root)
        os.makedirs(real["epss"]); os.makedirs(real["kev"])
        epss_real = os.path.join(real["epss"], f"epss-{TODAY}.csv.gz")
        kev_real = os.path.join(real["kev"], f"kev-{TODAY}.json")
        with open(epss_real, "wb") as fh:
            fh.write(gzip.compress(epss_text(epss_rows(10, start=500)), mtime=0))
        with open(kev_real, "wb") as fh:
            fh.write(kev_doc(4))
        def read_all():
            out = {}
            for p in (epss_real, kev_real):
                with open(p, "rb") as fh:
                    out[p] = fh.read()
            return out
        before = read_all()
        src = os.path.join(self.tmp, "fixtures")
        os.makedirs(src)
        with open(os.path.join(src, "epss.csv"), "wb") as fh:
            fh.write(epss_text(epss_rows(3)))
        with open(os.path.join(src, "kev.json"), "wb") as fh:
            fh.write(kev_doc(2))
        lab_epss, lab_kev = ingest.feed_paths(root, True, src, today=TODAY)
        self.assertTrue(lab_epss.startswith(os.path.join(root, "data", "lab-feeds")))
        self.assertEqual(len(FD.load("epss", lab_epss)[0]), 3)
        self.assertEqual(before, read_all())      # byte-identical
        # a job that is not a lab job, after it, scores from the real copy
        e, k = ingest.feed_paths(root, True, None, today=TODAY)
        self.assertEqual((e, k), (epss_real, kev_real))
        self.assertEqual(len(ingest.load_epss(e)[0]), 10)

    def test_a_bad_fixture_is_refused(self):
        src = os.path.join(self.tmp, "src")
        os.makedirs(src)
        with open(os.path.join(src, "epss.csv"), "wb") as fh:
            fh.write(b"<html></html>")
        os.symlink("/etc/hostname", os.path.join(src, "kev.json"))
        out = FD.install_fixtures(src, {"epss": self.cache, "kev": self.kcache}, TODAY, log=self.logs.append)
        self.assertEqual(out, {"epss": "not-parsed", "kev": "unreadable"})
        self.assertIsNone(FD.newest(self.cache, "epss"))


class TestDerivedFiles(Base):
    def test_the_three_files_have_their_exact_forms(self):
        scores = {"CVE-2024-00002": 0.123456789, "CVE-2023-0001": 1.0, "CVE-2024-00001": 0.0, "CVE-2022-1234567": 4e-06}
        kev = {"CVE-2023-0001": "2024-01-02", "CVE-2021-44228": "2021-12-10", "CVE-2020-0001": None}
        files = FD.derive(scores, "2026-11-28T12:55:00Z", kev, "2026.11.27", created_at="2026-11-28T13:00:00Z")
        self.assertEqual(files["epss.csv"], b"CVE-2022-1234567,0.00000\nCVE-2023-0001,1.00000\nCVE-2024-00001,0.00000\n"
                                            b"CVE-2024-00002,0.12346\n")
        k = json.loads(files["kev.json"])
        self.assertEqual(k, {"schema": "momus-kev-v1", "catalog_version": "2026.11.27",
                             "cves": [{"id": "CVE-2020-0001", "added": None}, {"id": "CVE-2021-44228", "added": "2021-12-10"},
                                      {"id": "CVE-2023-0001", "added": "2024-01-02"}]})
        latest = json.loads(files["latest.json"])
        self.assertEqual(latest, {"schema": "momus-feeds-v1", "created_at": "2026-11-28T13:00:00Z",
                                  "epss": {"file": "epss.csv", "sha256": hashlib.sha256(files["epss.csv"]).hexdigest(),
                                           "bytes": len(files["epss.csv"]), "rows": 4, "score_date": "2026-11-28"},
                                  "kev": {"file": "kev.json", "sha256": hashlib.sha256(files["kev.json"]).hexdigest(),
                                          "bytes": len(files["kev.json"]), "rows": 3}})
        for line in files["epss.csv"].decode().splitlines():
            self.assertRegex(line, FD.EPSS_LINE_RE)

    def test_the_ids_scoring_uses_are_the_ids_published(self):
        """Contract: every KEV id ingest scores from (ingest.load_kev) is in kev.json, with null when its date is not
        a date; and nothing else is."""
        import ingest
        extra = [{"cveID": "CVE-2023-99999", "dateAdded": "yesterday"}, {"cveID": "CVE-2023-99998"},
                 {"cveID": "CVE-2023-99997", "dateAdded": "2024-02-30"}, {"cveID": "bad"}]
        os.makedirs(self.kcache)
        path = os.path.join(self.kcache, "kev-2026-11-27.json")
        with open(path, "wb") as fh:
            fh.write(kev_doc(4, extra))
        scored, version = ingest.load_kev(path)
        kev, v2 = FD.load("kev", path)
        files = FD.derive({"CVE-2024-0001": 0.5}, None, kev, v2, created_at="2026-11-28T13:00:00Z")
        published = json.loads(files["kev.json"])["cves"]
        self.assertEqual({r["id"] for r in published}, scored)
        self.assertEqual(len(scored), 7)
        self.assertEqual({r["id"] for r in published if r["added"] is None}, {"CVE-2023-99999", "CVE-2023-99998", "CVE-2023-99997"})
        self.assertEqual(json.loads(files["latest.json"])["kev"]["rows"], 7)

    def test_a_score_date_or_catalog_version_out_of_form_is_null(self):
        files = FD.derive({"CVE-2024-0001": 0.5}, "epss-2026-11-28.csv.gz", {}, "<b>v</b>", created_at="2026-11-28T13:00:00Z")
        self.assertIsNone(json.loads(files["latest.json"])["epss"]["score_date"])
        self.assertIsNone(json.loads(files["kev.json"])["catalog_version"])

    def test_nothing_unvalidated_is_derived(self):
        with self.assertRaises(ValueError):
            FD.derive({"cve-2024-0001": 0.5}, None, {}, None, created_at="2026-11-28T13:00:00Z")
        with self.assertRaises(ValueError):
            FD.derive({"CVE-2024-0001": 2.0}, None, {}, None, created_at="2026-11-28T13:00:00Z")
        with self.assertRaises(ValueError):
            FD.derive({}, None, {"CVE-2024-0001": "2024-13-01"}, None, created_at="2026-11-28T13:00:00Z")


if __name__ == "__main__":
    unittest.main()
