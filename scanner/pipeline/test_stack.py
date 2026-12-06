"""Unit tests for stack.py: the exact-name product map, the per-host selection (class, scope gate output, profile,
excluded tags, the known-exploited rule for low and info severity, the caps), the plan's files, and the result. No
tool runs and nothing touches the network."""
import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

import feeds as FD
import stack as K
import template_index as TI

CPE = "cpe:2.3:a:{v}:{p}:*:*:*:*:*:*:*:*"


def template(tid, severity="high", tags="cve", cve="CVE-2099-0001", product="php:php"):
    v, p = product.split(":")
    return (f"id: {tid}\ninfo:\n  name: {tid}\n  severity: {severity}\n  tags: {tags}\n  classification:\n"
            f"    cve-id: {cve}\n    cpe: {CPE.format(v=v, p=p)}\nhttp:\n  - method: GET\n    path:\n"
            "      - \"{{BaseURL}}/\"\n")


def wr(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)


def row(path, severity="high", tags=("cve",), cves=("CVE-2099-0001",), tid=None):
    return {"path": path, "id": tid or os.path.basename(path)[:-5], "severity": severity, "tags": list(tags), "cves": list(cves)}


EXCL = {"dos", "intrusive", "fuzz"}


class Map(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="stackmap-")
        self.p = os.path.join(self.tmp, "map.txt")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_exact_names_case_folded(self):
        wr(self.p, "# comment\nPHP\tphp:php\njQuery UI\tjqueryui:jquery_ui\nIIS\tmicrosoft:a\nIIS\tmicrosoft:b\n\n")
        m = K.load_map(self.p)
        self.assertEqual(K.products_of(["php"], m), {"php:php"})
        self.assertEqual(K.products_of(["PHP"], m), {"php:php"})
        self.assertEqual(K.products_of(["jquery ui"], m), {"jqueryui:jquery_ui"})
        self.assertEqual(K.products_of(["IIS"], m), {"microsoft:a", "microsoft:b"})
        for near in ("PHP-FPM", "php ", " php", "ph", "PHP 8", "jQuery", "UI", "PHPMyAdmin", "", None):
            self.assertEqual(K.products_of([near], m), set(), near)    # no substring, prefix, or fuzzy match

    def test_a_bad_line_refuses_the_whole_map(self):
        for bad in ("PHP php:php\n", "PHP\tphp\n", "PHP\tphp:php\textra\n", " PHP\tphp:php\n", "PHP\tPHP:PHP\n",
                    "PHP\tphp:php\nPHP\tphp:php\n", "\tphp:php\n", "# only comments\n", "PH\x01P\tphp:php\n"):
            wr(self.p, bad)
            with self.assertRaises(K.MapError, msg=repr(bad)):
                K.load_map(self.p)
        os.remove(self.p)
        with self.assertRaises(K.MapError):
            K.load_map(self.p)

    def test_shipped_map_reads(self):
        here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "config", K.MAP_FILE)
        m = K.load_map(here)
        self.assertEqual(K.products_of(["PHP"], m), {"php:php"})
        self.assertEqual(K.products_of(["Joomla"], m), {"joomla:joomla\\!"})


class Select(unittest.TestCase):
    def cands(self, *rows, product="php:php"):
        return [("/t", r, product) for r in rows]

    def test_product_match_only(self):
        c = self.cands(row("http/a.yaml")) + [("/t", row("http/n.yaml"), "f5:nginx")]
        got, cut, _ = K.select(c, {"h1": {"php:php"}, "h2": {"f5:nginx"}, "h3": {"other:x"}}, EXCL, "safe", set())
        self.assertEqual({h: [r["path"] for _, r in e] for h, e in got.items()}, {"h1": ["http/a.yaml"], "h2": ["http/n.yaml"]})
        self.assertEqual(cut, [])

    def test_severity_and_known_exploited_rule(self):
        c = self.cands(row("http/crit.yaml", "critical"), row("http/med.yaml", "medium"),
                       row("http/low.yaml", "low", cves=("CVE-2099-0002",)), row("http/info.yaml", "info", cves=("CVE-2099-0003",)),
                       row("http/lowkev.yaml", "low", cves=("CVE-2099-0004",)), row("http/infokev.yaml", "info", cves=("CVE-2099-0005",)),
                       row("http/lownocve.yaml", "low", cves=()), row("http/unknown.yaml", "unknown", cves=("CVE-2099-0004",)))
        got, _, _ = K.select(c, {"h": {"php:php"}}, EXCL, "safe", {"CVE-2099-0004", "CVE-2099-0005"})
        self.assertEqual([r["path"] for _, r in got["h"]],
                         ["http/crit.yaml", "http/med.yaml", "http/lowkev.yaml", "http/infokev.yaml"])
        got, _, _ = K.select(c, {"h": {"php:php"}}, EXCL, "safe", set())
        self.assertEqual([r["path"] for _, r in got["h"]], ["http/crit.yaml", "http/med.yaml"])

    def test_profile_and_excluded_tags(self):
        c = self.cands(row("http/plain.yaml"), row("http/rce.yaml", tags=("cve", "rce")),
                       row("http/dos.yaml", tags=("cve", "dos")), row("http/dosrce.yaml", tags=("intrusive", "sqli")))
        safe, _, _ = K.select(c, {"h": {"php:php"}}, EXCL, "safe", set())
        active, _, _ = K.select(c, {"h": {"php:php"}}, EXCL, "active", set())
        odd, _, _ = K.select(c, {"h": {"php:php"}}, EXCL, "unexpected", set())
        self.assertEqual([r["path"] for _, r in safe["h"]], ["http/plain.yaml"])
        self.assertEqual([r["path"] for _, r in active["h"]], ["http/plain.yaml", "http/rce.yaml"])
        self.assertEqual([r["path"] for _, r in odd["h"]], ["http/plain.yaml"])          # anything but active is safe

    def test_template_cap_keeps_the_most_severe_and_says_so(self):
        c = self.cands(*[row(f"http/m{i:03}.yaml", "medium") for i in range(K.TEMPLATE_CAP)], row("http/zz.yaml", "critical"))
        got, cut, _ = K.select(c, {"h": {"php:php"}, "small": set()}, EXCL, "safe", set())
        self.assertEqual(len(got["h"]), K.TEMPLATE_CAP)
        self.assertEqual(got["h"][0][1]["path"], "http/zz.yaml")
        self.assertEqual(cut, ["h"])
        self.assertNotIn("small", got)

    def test_grouping_and_call_cap(self):
        a, b = ("/t", row("http/a.yaml")), ("/t", row("http/b.yaml"))
        per = {"h1": [a], "h2": [a], "h3": [a, b]}
        calls, dropped = K.group(per)
        self.assertEqual([c["hosts"] for c in calls], [["h1", "h2"], ["h3"]])
        self.assertEqual(dropped, [])
        per = {f"h{i:02}": [("/t", row(f"http/t{i}.yaml"))] for i in range(K.CALL_CAP + 3)}
        calls, dropped = K.group(per)
        self.assertEqual(len(calls), K.CALL_CAP)
        self.assertEqual(dropped, ["h20", "h21", "h22"])


class Plan(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="stackplan-")
        self.root = os.path.join(self.tmp, "root")
        self.run = os.path.join(self.root, "runs", "r1")
        self.conf = os.path.join(self.tmp, "config")
        self.tpl = os.path.join(self.tmp, "templates")
        os.makedirs(self.run)
        wr(os.path.join(self.conf, "exclude_tags.txt"), "dos\nintrusive\n")
        wr(os.path.join(self.conf, K.MAP_FILE), "PHP\tphp:php\nnginx\tf5:nginx\n")
        wr(os.path.join(self.tpl, "http", "cves", "php-1.yaml"), template("php-1"))
        wr(os.path.join(self.tpl, "http", "cves", "php-rce.yaml"), template("php-rce", tags="cve,rce"))
        wr(os.path.join(self.tpl, "http", "cves", "php-low.yaml"), template("php-low", "low", cve="CVE-2099-0009"))
        wr(os.path.join(self.tpl, "http", "cves", "nginx-1.yaml"), template("nginx-1", product="f5:nginx"))
        wr(os.path.join(self.tpl, "network", "php-net.yaml"), template("php-net").replace("http:", "tcp:"))
        prods = {}
        ix = TI.build(self.tpl, "v1.0.0", products=prods)
        TI.write_index(self.tpl, ix)
        TI.write_products(self.tpl, ix, prods)
        assets = [
            {"hostname": "php.example.test", "class": "owned", "ips": ["8.8.8.8"], "cnames": [],
             "endpoints": [{"url": "https://php.example.test", "server": "Apache", "tech": ["PHP:8.2.20"]}]},
            {"hostname": "plain.example.test", "class": "owned", "ips": ["8.8.4.4"], "cnames": [],
             "endpoints": [{"url": "https://plain.example.test", "server": "Tidewater-web/1.4.2", "tech": []}]},
            {"hostname": "tp.example.test", "class": "third_party", "ips": ["1.1.1.1"], "cnames": [],
             "endpoints": [{"url": "https://tp.example.test", "tech": ["PHP"]}]},
            {"hostname": "gated.example.test", "class": "owned", "ips": ["1.0.0.1"], "cnames": [],
             "endpoints": [{"url": "https://gated.example.test", "tech": ["PHP"]}]},
            {"hostname": "ngx.example.test", "class": "cdn_fronted", "ips": ["9.9.9.9"], "cnames": [],
             "endpoints": [{"url": "https://ngx.example.test", "server": "nginx/1.25.0"}]},
            # waits for approval: never planned, even if its URL reached this step
            {"hostname": "wait.example.test", "class": "unverified", "ips": ["9.9.9.10"], "cnames": [],
             "endpoints": [{"url": "https://wait.example.test", "server": "nginx/1.25.0"}]},
        ]
        wr(os.path.join(self.run, "assets.jsonl"), "".join(json.dumps(a) + "\n" for a in assets))
        # the scope gate's output: gated.example.test did not pass it
        wr(os.path.join(self.run, "stack_targets.txt"),
           "https://php.example.test\nhttps://plain.example.test\nhttps://tp.example.test\nhttps://ngx.example.test\n"
           "https://wait.example.test\n")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def plan(self, profile="safe", lab=None, env=None):
        argv = ["plan", "--root", self.root, "--run-dir", self.run, "--templates", self.tpl, "--config", self.conf,
                "--check-profile", profile] + (["--lab-templates", lab] if lab else [])
        with mock.patch.dict(os.environ, env or {}, clear=False), contextlib.redirect_stdout(io.StringIO()):
            rc = K.main(argv)
        doc = json.load(open(os.path.join(self.run, K.PLAN_FILE))) if os.path.exists(os.path.join(self.run, K.PLAN_FILE)) else None
        return rc, doc

    def call_files(self, n):
        d = os.path.join(self.run, K.CALLS_DIR)
        return (open(os.path.join(d, f"call-{n}.targets")).read().split(), open(os.path.join(d, f"call-{n}.templates")).read().split())

    def test_hosts_classes_gates_and_files(self):
        rc, doc = self.plan()
        self.assertEqual(rc, 0)
        self.assertEqual(doc["hosts"], {"ngx.example.test": ["f5:nginx"], "php.example.test": ["php:php"]})
        self.assertEqual([(c["hosts"], c["template_ids"]) for c in doc["calls"]],
                         [(["ngx.example.test"], ["nginx-1"]), (["php.example.test"], ["php-1"])])
        targets, files = self.call_files(2)
        self.assertEqual(targets, ["https://php.example.test"])
        self.assertEqual(files, [os.path.realpath(os.path.join(self.tpl, "http", "cves", "php-1.yaml"))])
        self.assertEqual((doc["cut_by_template_cap"], doc["dropped_by_call_cap"]), ([], []))
        self.assertEqual((doc["template_cap"], doc["call_cap"]), (K.TEMPLATE_CAP, K.CALL_CAP))

    def test_active_profile_and_known_exploited_low(self):
        os.makedirs(os.path.join(self.root, "data", "kev"))
        kev = {"catalogVersion": "2026.11.01", "dateReleased": "2026-11-01T00:00:00.000Z", "count": 1,
               "vulnerabilities": [{"cveID": "CVE-2099-0009"}]}
        with mock.patch.object(FD, "newest", return_value="kev.json"), mock.patch.object(FD, "load", return_value=(["CVE-2099-0009"], "2026.11.01")):
            rc, doc = self.plan("active")
        self.assertEqual(rc, 0, kev)
        php = next(c for c in doc["calls"] if c["hosts"] == ["php.example.test"])
        self.assertEqual(php["template_ids"], ["php-1", "php-low", "php-rce"])
        self.assertEqual(doc["kev_version"], "2026.11.01")

    def test_no_mapped_component_means_no_call(self):
        wr(os.path.join(self.run, "stack_targets.txt"), "https://plain.example.test\n")
        rc, doc = self.plan()
        self.assertEqual((rc, doc["calls"], doc["hosts"]), (0, [], {}))
        self.assertEqual(os.listdir(os.path.join(self.run, K.CALLS_DIR)), [])

    def test_fail_closed(self):
        os.remove(os.path.join(self.tpl, TI.PRODUCTS_FILE))
        rc, doc = self.plan()
        self.assertEqual((rc, doc["calls"]), (0, []))                 # no products file: no template has a product
        wr(os.path.join(self.conf, K.MAP_FILE), "PHP php:php\n")
        rc, doc = self.plan()
        self.assertEqual((rc, doc), (1, None))                        # a bad map: no plan, nothing runs
        wr(os.path.join(self.conf, K.MAP_FILE), "PHP\tphp:php\n")
        wr(os.path.join(self.conf, "exclude_tags.txt"), "# none\n")
        rc, doc = self.plan()
        self.assertEqual((rc, doc), (1, None))

    def test_a_changed_template_is_not_run(self):
        wr(os.path.join(self.tpl, "http", "cves", "php-1.yaml"), template("php-1", tags="cve,dos"))
        rc, doc = self.plan()
        self.assertEqual([c["hosts"] for c in doc["calls"]], [["ngx.example.test"]])
        wr(os.path.join(self.tpl, "http", "cves", "php-1.yaml"), template("php-1", product="f5:nginx"))
        rc, doc = self.plan()
        self.assertEqual([c["hosts"] for c in doc["calls"]], [["ngx.example.test"]])

    def test_lab_templates_only_in_lab_mode(self):
        lab = os.path.join(self.tmp, "lab")
        wr(os.path.join(lab, "http", "cves", "CVE-2099-109618.yaml"), template("CVE-2099-109618", cve="CVE-2099-109618"))
        _, doc = self.plan(lab=lab)
        self.assertNotIn("CVE-2099-109618", json.dumps(doc))
        _, doc = self.plan(lab=lab, env={"SCAN_LAB": "1"})
        php = next(c for c in doc["calls"] if c["hosts"] == ["php.example.test"])
        self.assertEqual(php["template_ids"], ["CVE-2099-109618", "php-1"])


class Retest(Plan):
    """A finding only the stack pass raised is re-tested on its host whatever is detected now: its template goes first
    in the host's list, so the caps cut product matches before it."""
    def open_findings(self, rows):
        import sqlite3
        os.makedirs(os.path.join(self.root, "data"), exist_ok=True)
        db = sqlite3.connect(os.path.join(self.root, "data", "scan.sqlite"))
        db.executescript("CREATE TABLE findings(finding_key TEXT PRIMARY KEY, hostname TEXT, source TEXT, check_id TEXT, status TEXT);"
                         "CREATE TABLE stack_observed(finding_key TEXT PRIMARY KEY, run_id TEXT);")
        for n, (host, check_id, status, stack) in enumerate(rows):
            db.execute("INSERT INTO findings VALUES(?,?,?,?,?)", (f"k{n}", host, "nuclei", check_id, status))
            if stack:
                db.execute("INSERT INTO stack_observed VALUES(?, 'r0')", (f"k{n}",))
        db.commit()
        db.close()

    def test_a_host_with_no_product_now_gets_its_open_findings_templates(self):
        self.open_findings([("plain.example.test", "php-1:matcher", "open", True),
                            ("plain.example.test", "nginx-1", "fixed", True),       # closed: not re-tested
                            ("plain.example.test", "php-low", "open", False),       # not a stack-pass finding
                            ("tp.example.test", "php-1", "open", True)])            # third_party: no stack pass
        rc, doc = self.plan()
        plain = [c for c in doc["calls"] if "plain.example.test" in c["hosts"]]
        self.assertEqual([(c["hosts"], c["template_ids"]) for c in plain], [(["php.example.test", "plain.example.test"], ["php-1"])])
        self.assertEqual(doc["retest"], {"plain.example.test": ["php-1"]})
        self.assertEqual(doc["retest_gone"], [])
        self.assertEqual(plain[0]["call"], 1)                                         # a call with a re-test comes first
        targets, files = self.call_files(plain[0]["call"])
        self.assertEqual(targets, ["https://php.example.test", "https://plain.example.test"])

    def test_retest_goes_first_and_skips_the_severity_rule_not_the_tag_rules(self):
        self.open_findings([("ngx.example.test", "php-low", "open", True), ("ngx.example.test", "php-rce", "open", True),
                            ("ngx.example.test", "gone-1", "open", True)])
        rc, doc = self.plan()
        ngx = next(c for c in doc["calls"] if "ngx.example.test" in c["hosts"])
        _, files = self.call_files(ngx["call"])
        self.assertEqual([os.path.basename(f) for f in files], ["php-low.yaml", "nginx-1.yaml"])   # low, no KEV: re-tested anyway
        # php-rce carries an active tag (safe profile); gone-1 is not in the current set: neither runs, both are listed
        self.assertEqual(doc["retest_gone"], [["ngx.example.test", "gone-1"], ["ngx.example.test", "php-rce"]])
        rc, doc = self.plan("active")
        self.assertEqual(doc["retest_gone"], [["ngx.example.test", "gone-1"]])

    def test_caps_cut_product_matches_first_then_retests(self):
        self.open_findings([("ngx.example.test", "php-1", "open", True), ("ngx.example.test", "php-low", "open", True)])
        with mock.patch.object(K, "TEMPLATE_CAP", 2):
            _, doc = self.plan()
        ngx = next(c for c in doc["calls"] if "ngx.example.test" in c["hosts"])
        self.assertEqual(ngx["template_ids"], ["php-1", "php-low"])                 # nginx-1, a product match, was cut
        self.assertEqual((doc["cut_by_template_cap"], doc["retest_cut"]), (["ngx.example.test"], []))
        with mock.patch.object(K, "TEMPLATE_CAP", 1):
            _, doc = self.plan()
        ngx = next(c for c in doc["calls"] if "ngx.example.test" in c["hosts"])
        self.assertEqual(ngx["template_ids"], ["php-1"])
        self.assertEqual(doc["retest_cut"], [["ngx.example.test", "php-low"]])      # more re-tests than the cap

    def test_the_call_cap_keeps_calls_with_retests_first(self):
        self.open_findings([("ngx.example.test", "php-1", "open", True)])
        with mock.patch.object(K, "CALL_CAP", 1):
            _, doc = self.plan()
        self.assertEqual([c["hosts"] for c in doc["calls"]], [["ngx.example.test"]])
        self.assertEqual(doc["dropped_by_call_cap"], ["php.example.test"])

    def test_no_database_means_no_retest(self):
        rc, doc = self.plan()
        self.assertEqual((rc, doc["retest"], doc["retest_gone"]), (0, {}, []))

    def test_a_changed_file_is_not_run_for_any_change(self):
        p = os.path.join(self.tpl, "http", "cves", "php-1.yaml")
        with open(p, "a") as fh:
            fh.write("# a comment changes no field\n")
        rc, doc = self.plan()
        self.assertEqual([c["hosts"] for c in doc["calls"]], [["ngx.example.test"]])      # php-1's hash no longer matches

    def test_the_lab_folder_gets_its_hashes_when_the_plan_builds_it(self):
        lab = os.path.join(self.tmp, "lab")
        wr(os.path.join(lab, "http", "cves", "CVE-2099-109618.yaml"), template("CVE-2099-109618", cve="CVE-2099-109618"))
        self.assertFalse(os.path.exists(os.path.join(lab, TI.PRODUCTS_FILE)))
        _, doc = self.plan(lab=lab, env={"SCAN_LAB": "1"})
        php = next(c for c in doc["calls"] if c["hosts"] == ["php.example.test"])
        self.assertIn("CVE-2099-109618", php["template_ids"])
        self.assertFalse(os.path.exists(os.path.join(lab, TI.PRODUCTS_FILE)))      # built in memory; the mount is read-only


class Result(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="stackres-")
        os.makedirs(os.path.join(self.tmp, K.CALLS_DIR))
        wr(os.path.join(self.tmp, K.PLAN_FILE), json.dumps({"calls": [
            {"call": 1, "hosts": ["a"], "template_ids": ["t1"], "templates": 2},
            {"call": 2, "hosts": ["b"], "template_ids": ["t2"], "templates": 1},
            {"call": 3, "hosts": ["c"], "template_ids": ["t3"], "templates": 1}]}))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_complete_only_with_exit_0_and_every_template_loaded(self):
        d = os.path.join(self.tmp, K.CALLS_DIR)
        wr(os.path.join(d, "call-1.rc"), "0 1000 2000\n")
        wr(os.path.join(d, "call-1.stats"), '{"templates": "2"}\n')
        wr(os.path.join(d, "call-2.rc"), "0 2000 3000\n")
        wr(os.path.join(d, "call-2.stats"), '{"templates": "0"}\n')
        wr(os.path.join(d, "call-3.rc"), "1 3000 4000\n")
        wr(os.path.join(d, "call-3.stats"), '{"templates": "1"}\n')
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(K.main(["result", "--run-dir", self.tmp]), 0)
        r = json.load(open(os.path.join(self.tmp, K.RESULT_FILE)))
        self.assertEqual([c["complete"] for c in r["calls"]], [True, False, False])
        self.assertEqual(r["calls"][0]["start_ms"], 1000)
        self.assertEqual(open(os.path.join(self.tmp, "nuclei_failed_passes.txt")).read(), "stack 2\n")


if __name__ == "__main__":
    unittest.main()
