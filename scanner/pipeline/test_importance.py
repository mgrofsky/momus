"""Asset importance: the impact table, the job field (runner validation and the scope file), the file ingest reads,
scoring with importance applied after every other impact rule, and ingest applying it to every open finding of a
host, carried ones included, while fixed findings keep their numbers."""
import contextlib
import io
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))
import importance as IM  # noqa: E402
import ingest as I  # noqa: E402
import report as RP  # noqa: E402
import runner as R  # noqa: E402
import jobctl as J  # noqa: E402
import scoring as S  # noqa: E402
import test_ingest as TI  # noqa: E402
import test_runner as TR  # noqa: E402
import test_scoring as TS  # noqa: E402

# every importance x every impact 1 to 5: the impact after importance
EXPECTED = {
    "low":      {1: 1, 2: 1, 3: 2, 4: 3, 5: 4},
    "normal":   {1: 1, 2: 2, 3: 3, 4: 4, 5: 5},
    "high":     {1: 2, 2: 3, 3: 4, 4: 5, 5: 5},
    "critical": {1: 3, 2: 4, 3: 5, 4: 5, 5: 5},
}


class TestTable(unittest.TestCase):
    def test_every_importance_and_every_impact(self):
        self.assertEqual(IM.VALUES, ("low", "normal", "high", "critical"))
        for imp, row in EXPECTED.items():
            for n, want in row.items():
                self.assertEqual(IM.adjust(n, imp), want, (imp, n))
        self.assertEqual(set(EXPECTED), set(IM.TABLE))

    def test_anything_else_is_refused(self):
        for bad in ("Normal", "HIGH", "urgent", "", None, 1, ["high"], " high"):
            with self.assertRaises(IM.ImportanceError):
                IM.adjust(3, bad)

    def test_the_reason_codes_are_in_the_vocabulary(self):
        for imp, (_, code) in IM.TABLE.items():
            if imp == "normal":
                self.assertIsNone(code)
            else:
                self.assertEqual(S.REASON_CODES[code], (("impact",), None))


class TestScoring(unittest.TestCase):
    def test_normal_changes_nothing_over_the_whole_grid(self):
        n = 0
        for sev, cvss, tags, cls, cve, verdict, exposure, host in _grid_args():
            f = {"severity": sev, "cvss": cvss, "tags": list(tags), "asset_class": cls, "cve_ids": ["CVE-2099-0001"] if cve else []}
            epss = {"CVE-2099-0001": cve[1]} if cve and cve[0] == "epss" else {}
            kev = {"CVE-2099-0001"} if cve and cve[0] == "kev" else set()
            kw = dict(host=host, pci_suffixes=["strict.example"], verdict=verdict, exposure=exposure)
            self.assertEqual(S.score(dict(f), epss, kev, importance="normal", **kw), S.score(dict(f), epss, kev, **kw))
            n += 1
        self.assertEqual(n, TS.GRID_SIZE)

    def test_importance_moves_impact_only_after_every_floor(self):
        for sev, cvss, tags, cls, cve, verdict, exposure, host in _grid_args(step=7):
            f = {"severity": sev, "cvss": cvss, "tags": list(tags), "asset_class": cls, "cve_ids": ["CVE-2099-0001"] if cve else []}
            epss = {"CVE-2099-0001": cve[1]} if cve and cve[0] == "epss" else {}
            kev = {"CVE-2099-0001"} if cve and cve[0] == "kev" else set()
            kw = dict(host=host, pci_suffixes=["strict.example"], verdict=verdict, exposure=exposure)
            base = S.score(dict(f), epss, kev, **kw)
            for imp in ("low", "high", "critical"):
                r = S.score(dict(f), epss, kev, importance=imp, **kw)
                self.assertEqual(r["impact"], EXPECTED[imp][base["impact"]])
                self.assertEqual((r["likelihood"], r["confidence"]), (base["likelihood"], base["confidence"]))
                self.assertEqual(r["score"], r["impact"] * r["likelihood"])
                self.assertEqual(r["band"], S.band(r["score"])[0])
                self.assertEqual(r["sla_days"], S.sla_days(r["band"], host, ["strict.example"]))
                imp_reasons = [x for x in r["reasons"] if x["code"].startswith("importance_")]
                self.assertEqual(imp_reasons, [{"code": "importance_" + imp, "part": "impact", "sets": r["impact"] != base["impact"]}])
                # every other reason is the one scoring at normal importance gave
                self.assertEqual([x for x in r["reasons"] if not x["code"].startswith("importance_")],
                                 [x for x in base["reasons"]][:S.MAX_REASONS - 1] if len(base["reasons"]) == S.MAX_REASONS else base["reasons"])

    def test_worked_examples(self):
        # a high-severity finding (impact 4) on a critical host: 4 + 2, never above 5
        r = S.score({"severity": "high", "tags": ["exposure"], "asset_class": "owned"}, importance="critical")
        self.assertEqual((r["impact"], r["likelihood"], r["score"], r["band"]), (5, 4, 20, "Critical"))
        # a medium-severity finding (impact 3) on a low host: 3 - 1
        r = S.score({"severity": "medium", "tags": ["exposure"], "asset_class": "owned"}, importance="low")
        self.assertEqual((r["impact"], r["likelihood"], r["score"], r["band"]), (2, 4, 8, "Medium"))
        # a readable credential on a strict-SLA host floors impact at 5; low importance then takes it to 4
        r = S.score({"severity": "medium", "tags": ["exposure"]}, exposure="credential", host="a.strict.example",
                    pci_suffixes=["strict.example"], importance="low")
        self.assertEqual(r["impact"], 4)

    def test_apply_importance_is_reversible_from_the_base_impact(self):
        f = {"severity": "medium", "tags": ["exposure"], "asset_class": "owned"}
        base = S.score(f)
        crit = S.apply_importance(base, "critical")
        back = S.apply_importance({**crit, "impact": base["impact"]}, "normal")
        self.assertEqual(back, base)
        low = S.apply_importance({**crit, "impact": base["impact"]}, "low")
        self.assertEqual(low, S.score(f, importance="low"))

    def test_an_unknown_importance_is_refused(self):
        with self.assertRaises(IM.ImportanceError):
            S.score({"severity": "high"}, importance="urgent")


def _grid_args(step=1):
    import itertools
    for n, args in enumerate(itertools.product(*TS.GRID.values())):
        if n % step == 0:
            yield args


# ---------------------------------------------------------------- the job field and the scope file
class TestJobField(TR.Validation):
    def entries(self, *pairs):
        return [{"host": h, "importance": v} for h, v in pairs]

    def test_absent_means_every_asset_normal(self):
        j = self.ok(TR.good_job())
        self.assertEqual(j["scope"]["asset_importance"], [])

    def test_accepted_and_sorted(self):
        job = TR.good_job()
        job["scope"]["asset_importance"] = self.entries(("www.example.test", "critical"), ("api.example.test", "low"),
                                                        ("b.example.test", "normal"), ("c.example.test", "high"))
        j = self.ok(job)
        self.assertEqual(j["scope"]["asset_importance"], self.entries(("api.example.test", "low"), ("b.example.test", "normal"),
                                                                      ("c.example.test", "high"), ("www.example.test", "critical")))

    def test_refused(self):
        cases = [
            ("x", "must be a list"),
            ({"www.example.test": "high"}, "must be a list"),
            (["www.example.test"], "exactly host and importance"),
            ([{"host": "www.example.test"}], "exactly host and importance"),
            ([{"host": "www.example.test", "importance": "high", "by": "x"}], "exactly host and importance"),
            ([{"host": "WWW.example.test", "importance": "high"}], "not a valid host name"),
            ([{"host": "www.example.test.", "importance": "high"}], "not a valid host name"),
            ([{"host": "bad host", "importance": "high"}], "not a valid host name"),
            ([{"host": 5, "importance": "high"}], "must be a string"),
            ([{"host": "www.example.test", "importance": "High"}], "must be one of low, normal, high, critical"),
            ([{"host": "www.example.test", "importance": "urgent"}], "must be one of"),
            ([{"host": "www.example.test", "importance": None}], "must be one of"),
            ([{"host": "www.example.test", "importance": 2}], "must be one of"),
            (self.entries(("www.example.test", "high"), ("www.example.test", "low")), "listed twice"),
            (self.entries(*[(f"h{i}.example.test", "high") for i in range(IM.MAX_HOSTS + 1)]), f"more than {IM.MAX_HOSTS} entries"),
        ]
        for value, msg in cases:
            with self.subTest(value=str(value)[:80]):
                job = TR.good_job()
                job["scope"]["asset_importance"] = value
                got = self.bad(job, contains=msg)
                self.assertTrue(got.startswith("scope.asset_importance"), got)
                self.assertNotIn("urgent", got)
                self.assertNotIn("bad host", got)

    def test_the_cap_keeps_the_job_well_under_its_limit(self):
        longest = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 61])
        self.assertEqual(len(longest), 253)
        entries = [{"host": (str(i).rjust(4, "0") + longest[4:]), "importance": "critical"} for i in range(IM.MAX_HOSTS)]
        size = len(json.dumps(entries, indent=1, sort_keys=True).encode())
        self.assertLess(size, R.MAX_JOB_BYTES // 3)


class TestScopeFile(TR.Base):
    def test_written_beside_the_other_scope_files_and_read_back(self):
        job = TR.good_job()
        job["scope"]["asset_importance"] = [{"host": "www.example.test", "importance": "critical"},
                                            {"host": "api.example.test", "importance": "low"}]
        self.r.write_scope(R.validate_job(job, "full-1"))
        p = os.path.join(self.root, "scope", IM.FILE)
        self.assertEqual(TR.rd(p), "api.example.test low\nwww.example.test critical\n")
        self.assertEqual(IM.read_file(p), {"api.example.test": "low", "www.example.test": "critical"})
        # a later job without settings leaves an empty file: every asset normal
        self.r.write_scope(R.validate_job(TR.good_job(jid="full-2"), "full-2"))
        self.assertEqual(TR.rd(p), "")
        self.assertEqual(IM.read_file(p), {})

    def test_jobctl_carries_the_settings(self):
        st = os.path.join(self.tmp, "jobctl-state")
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            J.main(["--jobs", self.jobs, "--published", self.pub, "--state", st, "attest", "example.test", "--by", "Ada Owner"])
            rc = J.main(["--jobs", self.jobs, "--published", self.pub, "--state", st, "submit", "full", "--id", "full-8",
                         "--importance", "www.example.test=high", "--importance", "a.example.test=low"])
        self.assertEqual(rc, 0)
        job = R.validate_job(TR.rj(os.path.join(self.jobs, "full-8.json")), "full-8")   # what jobctl writes, the runner accepts
        self.assertEqual(job["scope"]["asset_importance"], [{"host": "a.example.test", "importance": "low"},
                                                            {"host": "www.example.test", "importance": "high"}])


class TestReadFile(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.p = os.path.join(self.d, IM.FILE)

    def write(self, data):
        with open(self.p, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode())

    def test_missing_means_every_asset_normal(self):
        self.assertEqual(IM.read_file(self.p), {})

    def test_exactly_the_runners_form(self):
        self.write(IM.file_text({"b.example.test": "high", "a.example.test": "normal"}))
        self.assertEqual(IM.read_file(self.p), {"a.example.test": "normal", "b.example.test": "high"})

    def test_anything_else_is_refused(self):
        for text in ("a.example.test high", "a.example.test  high\n", " a.example.test high\n", "a.example.test high\r\n",
                     "a.example.test\n", "a.example.test high extra\n", "A.example.test high\n", "a.example.test. high\n",
                     "a.example.test High\n", "a.example.test urgent\n", "b.example.test high\na.example.test low\n",
                     "a.example.test high\na.example.test low\n", "\n", "# comment\n", b"a.example.test hi\xffgh\n",
                     "".join(f"h{i:04d}.example.test high\n" for i in range(IM.MAX_HOSTS + 1))):
            with self.subTest(text=str(text)[:60]):
                self.write(text)
                with self.assertRaises(IM.ImportanceError) as cm:
                    IM.read_file(self.p)
                self.assertNotIn("urgent", str(cm.exception))

    def test_a_link_or_a_folder_is_refused(self):
        target = os.path.join(self.d, "elsewhere")
        with open(target, "w") as f:
            f.write("a.example.test high\n")
        os.symlink(target, self.p)
        with self.assertRaises(IM.ImportanceError):
            IM.read_file(self.p)
        os.unlink(self.p)
        os.mkdir(self.p)
        with self.assertRaises(IM.ImportanceError):
            IM.read_file(self.p)

    def test_too_large_is_refused_before_reading(self):
        self.write("a" * (IM.MAX_FILE_BYTES + 1))
        with self.assertRaises(IM.ImportanceError):
            IM.read_file(self.p)


# ---------------------------------------------------------------- ingest
class TestIngest(unittest.TestCase):
    HOSTS = TI.TestFixedEndToEnd.HOSTS
    setUp, tearDown = TI.TestFixedEndToEnd.setUp, TI.TestFixedEndToEnd.tearDown
    make_run, ingest = TI.TestFixedEndToEnd.make_run, TI.TestFixedEndToEnd.ingest
    make_check, rows = TI.TestTargetedCheck.make_check, TI.TestTargetedCheck.rows
    FINDINGS = [("a.example.test", "exposed-panel", ("exposure", "panel")),
                ("a.example.test", "cve-2099-0001-check", ("cve",)),
                ("b.example.test", "exposed-panel", ("exposure", "panel"))]

    def settings(self, mapping):
        with open(os.path.join(self.root, "scope", IM.FILE), "w") as f:
            f.write(IM.file_text(mapping))

    def obs(self, run_id):
        return {(h, c): (i, l, s, b, d, imp, base, json.loads(rs)) for h, c, i, l, s, b, d, imp, base, rs in self.rows(
            "SELECT f.hostname, f.check_id, o.impact, o.likelihood, o.score, o.band, o.sla_days, o.importance, o.base_impact, "
            "o.reasons_json FROM finding_observations o JOIN findings f ON f.finding_key=o.finding_key WHERE o.run_id=?", run_id)}

    def codes(self, reasons):
        return [r["code"] for r in reasons if r["code"].startswith("importance_")]

    def test_observed_findings_follow_the_setting(self):
        self.settings({"a.example.test": "critical"})
        self.make_run("2030-01-01", self.FINDINGS, coverage={"nuclei": self.HOSTS})
        self.ingest("2030-01-01")
        o = self.obs("2030-01-01")
        a = o[("a.example.test", "exposed-panel")]
        b = o[("b.example.test", "exposed-panel")]
        self.assertEqual((a[0], a[5], a[6]), (5, "critical", 4))
        self.assertEqual((a[2], a[3]), (5 * a[1], S.band(5 * a[1])[0]))
        self.assertEqual(self.codes(a[7]), ["importance_critical"])
        self.assertEqual((b[0], b[5], b[6], self.codes(b[7])), (4, "normal", 4, []))
        self.assertEqual(self.rows("SELECT hostname, importance FROM asset_importance WHERE run_id=?", "2030-01-01"),
                         [("a.example.test", "critical")])

    def test_carried_findings_follow_the_setting_and_fixed_ones_keep_their_numbers(self):
        self.settings({"a.example.test": "high"})
        self.make_run("2030-01-01", self.FINDINGS, coverage={"nuclei": self.HOSTS})
        self.ingest("2030-01-01")
        first = self.obs("2030-01-01")
        # a targeted check re-runs one template on a and does not match: that finding is fixed; the rest is carried
        self.settings({"a.example.test": "low", "b.example.test": "critical"})
        self.make_check("2030-01-02", [], hosts=("a.example.test",))
        self.ingest("2030-01-02")
        now = self.obs("2030-01-02")
        self.assertNotIn(("a.example.test", "cve-2099-0001-check"), now)
        self.assertEqual(self.rows("SELECT status FROM findings WHERE check_id='cve-2099-0001-check' AND hostname='a.example.test'"),
                         [("fixed",)])
        # the fixed finding's last observation keeps the numbers it had
        self.assertEqual(self.obs("2030-01-01")[("a.example.test", "cve-2099-0001-check")], first[("a.example.test", "cve-2099-0001-check")])
        a = now[("a.example.test", "exposed-panel")]
        b = now[("b.example.test", "exposed-panel")]
        self.assertEqual((a[0], a[5], a[6], self.codes(a[7])), (EXPECTED["low"][4], "low", 4, ["importance_low"]))
        self.assertEqual((b[0], b[5], b[6], self.codes(b[7])), (5, "critical", 4, ["importance_critical"]))
        for x in (a, b):
            self.assertEqual(x[2], x[0] * x[1])
            self.assertEqual(x[3], S.band(x[2])[0])
            self.assertEqual(x[4], S.sla_days(x[3]))
        # likelihood never moves
        self.assertEqual(a[1], first[("a.example.test", "exposed-panel")][1])
        # every open finding of a host has the same importance in the run
        self.assertEqual(self.rows("SELECT f.hostname, COUNT(DISTINCT o.importance) FROM finding_observations o JOIN findings f "
                                   "ON f.finding_key=o.finding_key WHERE o.run_id=? GROUP BY f.hostname", "2030-01-02"),
                         [("a.example.test", 1), ("b.example.test", 1)])
        # back to normal: the carried rows return to the numbers they had before any importance
        self.settings({})
        self.make_check("2030-01-03", [], hosts=("b.example.test",), templates=("other-template",))
        self.ingest("2030-01-03")
        back = self.obs("2030-01-03")
        for v in back.values():
            self.assertEqual((v[5], self.codes(v[7])), ("normal", []))
            self.assertEqual(v[0], v[6])
        self.assertEqual(back[("b.example.test", "exposed-panel")][:5], _normal(first[("b.example.test", "exposed-panel")])[:5])

    def test_a_bad_settings_file_stops_the_ingest(self):
        with open(os.path.join(self.root, "scope", IM.FILE), "w") as f:
            f.write("a.example.test urgent\n")
        self.make_run("2030-01-01", self.FINDINGS, coverage={"nuclei": self.HOSTS})
        with self.assertRaises(SystemExit) as cm:
            self.ingest("2030-01-01")
        self.assertIn(IM.FILE, str(cm.exception.code))
        self.assertNotIn("urgent", str(cm.exception.code))

    def test_without_settings_every_number_is_unchanged(self):
        """The same run ingested with no settings file, with an empty one, and with every host set to normal (and a host
        the run does not hold set high) stores the same numbers and reasons."""
        results = []
        for content in (None, {}, {"a.example.test": "normal", "b.example.test": "normal", "z.example.test": "high"}):
            p = os.path.join(self.root, "scope", IM.FILE)
            if content is None:
                if os.path.exists(p):
                    os.unlink(p)
            else:
                self.settings(content)
            shutil.rmtree(os.path.join(self.root, "runs"), ignore_errors=True)
            if os.path.exists(os.path.join(self.root, "data", "scan.sqlite")):
                os.unlink(os.path.join(self.root, "data", "scan.sqlite"))
            self.make_run("2030-01-01", self.FINDINGS, coverage={"nuclei": self.HOSTS})
            self.ingest("2030-01-01")
            results.append(self.rows("SELECT finding_key, impact, likelihood, score, band, sla_days, confidence, reasons_json, "
                                     "importance, base_impact FROM finding_observations ORDER BY finding_key"))
        self.assertEqual(results[0], results[1])
        self.assertEqual(results[0], results[2])
        for row in results[0]:
            self.assertEqual((row[8], row[9]), ("normal", row[1]))
            self.assertNotIn("importance_", row[7])
        self.assertEqual(self.rows("SELECT COUNT(*) FROM finding_scored"), [(0,)])


class TestCurrentRow(unittest.TestCase):
    """After a run that did not observe a host's findings, the row the brain's join selects for each open finding of
    that host carries the importance in effect and the numbers it gives (ingest.CURRENT_JOIN, kept equal to the brain's
    queries.CURRENT_JOIN by brain/tests/test_importance.py)."""
    HOSTS = TI.TestFixedEndToEnd.HOSTS
    setUp, tearDown = TI.TestFixedEndToEnd.setUp, TI.TestFixedEndToEnd.tearDown
    make_run, ingest = TI.TestFixedEndToEnd.make_run, TI.TestFixedEndToEnd.ingest
    make_check, rows = TI.TestTargetedCheck.make_check, TI.TestTargetedCheck.rows
    settings = TestIngest.settings
    FINDINGS = TestIngest.FINDINGS

    def current(self):
        """{(host, check): (importance, impact, base_impact, likelihood, score, band, sla_days, reasons)} for every open finding."""
        return {(h, c): (imp, i, b, l, s, band, d, json.loads(rj or "[]")) for h, c, imp, i, b, l, s, band, d, rj in self.rows(
            "SELECT f.hostname, f.check_id, o.importance, o.impact, o.base_impact, o.likelihood, o.score, o.band, o.sla_days, "
            f"o.reasons_json {I.CURRENT_JOIN} WHERE f.status='open'")}

    def assert_follows(self, host, imp):
        cur = self.current()
        mine = {k: v for k, v in cur.items() if k[0] == host}
        self.assertTrue(mine)
        for k, (got, i, base, l, sc, band, days, rs) in mine.items():
            self.assertEqual(got, imp, k)
            self.assertEqual(i, EXPECTED[imp][base], k)
            self.assertEqual((sc, band, days), (i * l, S.band(i * l)[0], S.sla_days(S.band(i * l)[0])), k)
            self.assertEqual([r["code"] for r in rs if r["code"].startswith("importance_")],
                             [] if imp == "normal" else ["importance_" + imp], k)
        return cur

    def base(self):
        self.make_run("2030-01-01", self.FINDINGS, coverage={"nuclei": self.HOSTS})
        self.ingest("2030-01-01")

    def make_recheck(self, run_id, base_run, hosts, findings=()):
        d = os.path.join(self.root, "runs", run_id)
        os.makedirs(d)
        with open(os.path.join(d, "assets.jsonl"), "w") as f:
            for h in hosts:
                f.write(json.dumps({"hostname": h, "apex": "example.test", "class": "unverified", "ips": ["8.8.8.8"],
                                    "cnames": [], "endpoints": [], "reason": "x"}) + "\n")
        with open(os.path.join(d, "recheck_hosts.txt"), "w") as f:
            f.write("".join(h + "\n" for h in hosts))
        with open(os.path.join(d, "apexes.txt"), "w") as f:
            f.write("example.test\n")
        with open(os.path.join(d, "nuclei_owned.jsonl"), "w") as f:
            for h, tid, tags in findings:
                f.write(json.dumps(TI.rec(tid, h, "high", tags=tags, matched=f"https://{h}/")) + "\n")
        with open(os.path.join(d, "manifest.json"), "w") as f:
            json.dump({"run_id": run_id, "inventory_only": False, "recheck": True, "base_run": base_run,
                       "nuclei_passes": "generic,tech,tp,dns,fp", "started": run_id + "T00:00:00Z", "finished": run_id + "T01:00:00Z",
                       "phases": [{"phase": n, "rc": 0, "start": "s", "end": "e"} for n in range(1, 9)]}, f)

    def test_after_a_recheck_that_did_not_retest_the_host(self):
        self.base()
        self.settings({"a.example.test": "critical"})
        self.make_recheck("2030-01-02", "2030-01-01", ["b.example.test"], [("b.example.test", "exposed-panel", ("exposure", "panel"))])
        self.ingest("2030-01-02")
        self.assert_follows("a.example.test", "critical")
        self.assert_follows("b.example.test", "normal")
        # a later recheck with the setting unchanged keeps the numbers, from its own carried row
        self.make_recheck("2030-01-03", "2030-01-01", ["b.example.test"], [("b.example.test", "exposed-panel", ("exposure", "panel"))])
        self.ingest("2030-01-03")
        self.assert_follows("a.example.test", "critical")
        # and back to normal
        self.settings({})
        self.make_recheck("2030-01-04", "2030-01-01", ["b.example.test"], [("b.example.test", "exposed-panel", ("exposure", "panel"))])
        self.ingest("2030-01-04")
        self.assert_follows("a.example.test", "normal")
        # every earlier run's rows are as they were written
        self.assertEqual({r[0] for r in self.rows("SELECT importance FROM finding_observations WHERE run_id='2030-01-01'")}, {"normal"})
        # (the carried rows of older rechecks are pruned as before; none is left pointed to)
        self.assertEqual(self.rows("SELECT COUNT(*) FROM finding_scored s LEFT JOIN finding_observations o ON "
                                   "o.finding_key=s.finding_key AND o.run_id=s.run_id WHERE o.finding_key IS NULL"), [(0,)])

    def test_after_a_targeted_check_that_did_not_retest_the_host(self):
        self.base()
        self.settings({"b.example.test": "low"})
        self.make_check("2030-01-02", [("a.example.test", "cve-2099-0001-check")], hosts=("a.example.test",))
        self.ingest("2030-01-02")
        self.assert_follows("b.example.test", "low")
        self.assert_follows("a.example.test", "normal")

    def test_after_a_full_run_with_a_failed_phase(self):
        self.base()
        self.settings({"a.example.test": "high"})
        self.make_run("2030-01-02", [], coverage={"nuclei": self.HOSTS})
        mp = os.path.join(self.root, "runs", "2030-01-02", "manifest.json")
        with open(mp) as f:
            m = json.load(f)
        m["phases"] = [{"phase": n, "rc": 1 if n == 8 else 0, "start": "s", "end": "e"} for n in range(1, 9)]
        with open(mp, "w") as f:
            json.dump(m, f)
        self.ingest("2030-01-02")
        self.assertEqual(self.rows("SELECT COUNT(*) FROM findings WHERE status='open'"), [(3,)])     # nothing was fixed
        self.assert_follows("a.example.test", "high")
        self.assert_follows("b.example.test", "normal")
        # the finding is observed again: its own observation holds the numbers, and no pointer is left
        self.make_run("2030-01-03", self.FINDINGS, coverage={"nuclei": self.HOSTS})
        self.ingest("2030-01-03")
        self.assert_follows("a.example.test", "high")
        self.assertEqual(self.rows("SELECT COUNT(*) FROM finding_scored"), [(0,)])

    def test_a_fixed_finding_leaves_no_pointer(self):
        self.base()
        self.settings({"a.example.test": "high"})
        self.make_check("2030-01-02", [], hosts=("b.example.test",), templates=("other-template",))
        self.ingest("2030-01-02")
        self.assertTrue(self.rows("SELECT COUNT(*) FROM finding_scored")[0][0] > 0)
        self.make_run("2030-01-03", [], coverage={"nuclei": self.HOSTS})
        self.ingest("2030-01-03")
        self.assertEqual(self.rows("SELECT COUNT(*) FROM findings WHERE status='open'"), [(0,)])
        self.assertEqual(self.rows("SELECT COUNT(*) FROM finding_scored"), [(0,)])

    def test_with_no_importance_set_no_pointer_is_ever_written(self):
        self.base()
        self.make_recheck("2030-01-02", "2030-01-01", ["b.example.test"], [])
        self.ingest("2030-01-02")
        self.make_check("2030-01-03", [], hosts=("a.example.test",))
        self.ingest("2030-01-03")
        self.make_run("2030-01-04", [], coverage={"nuclei": self.HOSTS})
        mp = os.path.join(self.root, "runs", "2030-01-04", "manifest.json")
        with open(mp) as f:
            m = json.load(f)
        m["phases"] = [{"phase": n, "rc": 1 if n == 8 else 0, "start": "s", "end": "e"} for n in range(1, 9)]
        with open(mp, "w") as f:
            json.dump(m, f)
        self.ingest("2030-01-04")
        self.assertEqual(self.rows("SELECT COUNT(*) FROM finding_scored"), [(0,)])
        # the brain's join then selects the last observation, as before
        self.assertEqual(self.rows(f"SELECT COUNT(*) {I.CURRENT_JOIN} WHERE f.status='open' AND o.run_id=f.last_seen_run"),
                         self.rows("SELECT COUNT(*) FROM findings WHERE status='open'"))


def _normal(v):
    i, l, s, b, d, imp, base, rs = v
    return (base, l, base * l, S.band(base * l)[0], S.sla_days(S.band(base * l)[0]), "normal", base, rs)


# ---------------------------------------------------------------- the report and the CSV files
class TestReport(unittest.TestCase):
    def test_the_report_and_csv_files_carry_the_importance(self):
        e2e = TI.TestFixedEndToEnd("test_no_coverage_data_keeps_old_rule")
        e2e.setUp()
        self.addCleanup(e2e.tearDown)
        with open(os.path.join(e2e.root, "scope", IM.FILE), "w") as f:
            f.write("a.example.test critical\n")
        e2e.make_run("2030-01-01", e2e.FINDINGS)
        e2e.ingest("2030-01-01")
        argv = sys.argv
        sys.argv = ["report.py", "--root", e2e.root, "--run-id", "2030-01-01"]
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                RP.main()
        finally:
            sys.argv = argv
        rep = os.path.join(e2e.root, "reports")
        import csv
        with open(os.path.join(rep, "2030-01-01-fixlist.csv"), newline="") as f:
            rows = list(csv.DictReader(f))
        self.assertTrue(rows)
        self.assertEqual({r["hostname"]: r["importance"] for r in rows}, {"a.example.test": "critical", "b.example.test": "normal"})
        with open(os.path.join(rep, "2030-01-01-inventory.csv"), newline="") as f:
            self.assertIn("importance", next(csv.reader(f)))
        with open(os.path.join(rep, "2030-01-01.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertIn("Asset importance", page)
        self.assertIn("<code>a.example.test</code>: critical", page)


if __name__ == "__main__":
    unittest.main()
