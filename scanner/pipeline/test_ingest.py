import json, os, shutil, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(__file__))
import ingest as I
import redact as R

# Synthetic nuclei JSONL records (invented hosts and addresses; nothing here is a real scan result).
def rec(tid, host, severity, tags=(), matched=None, cves=None):
    d = {"template-id": tid, "host": host, "matched-at": matched or host,
         "info": {"name": tid, "severity": severity, "tags": list(tags)}}
    if cves:
        d["info"]["classification"] = {"cve-id": cves}
    return d

class TestNormNuclei(unittest.TestCase):
    def run_dir(self, records, filename="nuclei_dns.jsonl"):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, filename), "w") as f:
            for r in records:
                f.write(json.dumps(r) + "\n")
        return d

    def kinds(self, records):
        return [(k, h, p.get("template") or p.get("check_id")) for k, h, p in I.norm_nuclei(self.run_dir(records), {})]

    def test_dns_fingerprints_become_tech_not_findings(self):
        out = self.kinds([
            rec("dns-internal-ip-disclosure", "box1.example.test", "info", tags=("dns", "internal")),
            rec("aaaa-fingerprint", "box1.example.test", "info", tags=("dns", "aaaa")),
            rec("ec2-detection", "box1.example.test", "info", tags=("dns", "aws")),
        ])
        self.assertEqual([k for k, _, _ in out], ["tech", "tech", "tech"])

    def test_unknown_severity_noise_template_is_tech(self):
        # nuclei reports severity "unknown" for dns-rebinding; the info-only gate must still class it as tech
        out = self.kinds([rec("dns-rebinding", "box2.example.test", "unknown", tags=("dns", "rebinding"))])
        self.assertEqual(out, [("tech", "box2.example.test", "dns-rebinding")])

    def test_fp_pass_output_is_read_and_routed_to_tech(self):
        # the nuclei "fp" pass (recon.sh, -tags tech -severity info) writes nuclei_fp.jsonl; every row is inventory
        d = self.run_dir([rec("tech-detect", "www.example.test", "info", tags=("tech",), matched="https://www.example.test")], "nuclei_fp.jsonl")
        out = list(I.norm_nuclei(d, {}))
        self.assertEqual([(k, h, p.get("template")) for k, h, p in out], [("tech", "www.example.test", "tech-detect")])

    def test_a_waiting_host_is_never_a_sibling_a_finding_or_an_error_is_carried_to(self):
        d = self.run_dir([rec("exposed-panel", "www.example.test", "high", tags=("panel",), matched="https://www.example.test/")],
                         "nuclei_owned.jsonl")
        with open(os.path.join(d, "nuclei_groups.json"), "w") as f:
            json.dump({"https://www.example.test": ["https://www.example.test", "https://a.example.test", "https://b.example.test"]}, f)
        with open(os.path.join(d, "nuclei_errors_generic.jsonl"), "w") as f:
            f.write(json.dumps({"template": "/t/x.yaml", "input": "https://www.example.test/", "address": "www.example.test:443",
                                "kind": "network-temporary-error"}) + "\n")
        held = {"run_id": os.path.basename(d), "hosts": {"a.example.test": "not-approved"}, "addresses": {}, "scanned": 2,
                "domains": {"scanned": ["example.test"], "pending": []}}
        with open(os.path.join(d, "held_back.json"), "w") as f:
            json.dump(held, f)
        (f1,) = [p for k, _, p in I.norm_nuclei(d, {}) if k == "finding"]
        self.assertEqual(f1["raw"]["siblings"], ["b.example.test"])
        self.assertNotIn("a.example.test", f1["description"])
        errs = I.load_nuclei_errors(d)["http"]
        self.assertIn("b.example.test", errs)
        self.assertNotIn("a.example.test", errs)
        with open(os.path.join(d, "held_back.json"), "w") as f:              # a file of another shape: nothing is carried
            json.dump({**held, "hosts": None}, f)
        (f1,) = [p for k, _, p in I.norm_nuclei(d, {}) if k == "finding"]
        self.assertEqual(f1["raw"]["siblings"], [])
        self.assertEqual(set(I.load_nuclei_errors(d)["http"]), {"www.example.test"})

    def test_real_finding_still_a_finding(self):
        out = list(I.norm_nuclei(self.run_dir([
            rec("elasticbeanstalk-takeover", "shop.example.test", "high", tags=("dns", "takeover"),
                matched="shop.example.test"),
            rec("dns-rebinding", "shop.example.test", "unknown", tags=("dns",), cves=["CVE-2099-0001"]),
        ]), {"shop.example.test": "cdn_fronted"}))
        kinds = [(k, p.get("check_id")) for k, _, p in out]
        self.assertEqual(kinds, [("finding", "elasticbeanstalk-takeover"), ("finding", "dns-rebinding")])
        self.assertEqual(out[0][2]["asset_class"], "cdn_fronted")
        self.assertEqual(out[0][2]["severity"], "high")

class TestTriageStorage(unittest.TestCase):
    def db(self):
        import sqlite3
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.executescript(I.SCHEMA)
        return db, db.cursor()

    def test_migrate_adds_the_later_columns_once(self):
        import sqlite3
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.execute("CREATE TABLE runs(seq INTEGER PRIMARY KEY, run_id TEXT, inventory_only INTEGER)")
        db.execute("CREATE TABLE finding_observations(run_id TEXT, finding_key TEXT, band TEXT)")
        cur = db.cursor(); I.migrate(cur); I.migrate(cur)
        cols = [r[1] for r in cur.execute("PRAGMA table_info(finding_observations)")]
        self.assertEqual(cols[3:], ["verdict", "verification", "exposure", "confidence", "reasons_json", "importance", "base_impact"])

    def test_carry_triage_only_for_carried_keys(self):
        db, cur = self.db()
        for run in ("r1", "r2"):
            for k in ("a", "b"):
                cur.execute("INSERT INTO finding_observations(run_id, finding_key, band) VALUES(?,?,?)", (run, k, "High"))
        cur.execute("INSERT INTO finding_triage VALUES('r1','a','credential','old a','fix a','[]','[]',0,'t')")
        cur.execute("INSERT INTO finding_triage VALUES('r1','b','internal','old b','fix b','[]','[]',0,'t')")
        cur.execute("INSERT INTO finding_triage VALUES('r2','a','nothing','new a','fix a2','[]','[]',0,'t')")
        self.assertEqual(I.carry_triage(cur, "r2", "r1", {"a"}), 1)
        got = dict(cur.execute("SELECT finding_key, summary FROM finding_triage WHERE run_id='r2'").fetchall())
        self.assertEqual(got, {"a": "new a", "b": "old b"})


# ---------------------------------------------------------------- "fixed" needs coverage
class TestFixedRule(unittest.TestCase):
    COV = {"nuclei": {"a.example.test"}, "dns": set(), "http": set(), "nmap": set(), "sslscan": set()}

    def test_pure_rule(self):
        self.assertEqual(I.fixed_allowed("nuclei", "a.example.test", ["exposure"], self.COV, "safe"), (True, None))
        self.assertFalse(I.fixed_allowed("nuclei", "b.example.test", ["exposure"], self.COV, "safe")[0])   # skipped by a control
        self.assertFalse(I.fixed_allowed("nmap", "a.example.test", [], self.COV, "safe")[0])
        self.assertFalse(I.fixed_allowed("nuclei", "a.example.test", ["sqli", "cve"], self.COV, "safe")[0])
        self.assertTrue(I.fixed_allowed("nuclei", "a.example.test", ["sqli", "cve"], self.COV, "active")[0])
        self.assertTrue(I.fixed_allowed("nmap", "b.example.test", [], None, None)[0])          # no coverage data: old rule
        self.assertTrue(I.fixed_allowed("nuclei", "b.example.test", ["xss"], None, None)[0])

    def test_load_coverage(self):
        d = tempfile.mkdtemp()
        self.assertIsNone(I.load_coverage(d, {}))
        os.makedirs(os.path.join(d, "coverage"))
        with open(os.path.join(d, "coverage", "nuclei.txt"), "w") as f:
            f.write("a.example.test\n")
        cov = I.load_coverage(d, {"coverage": {"nuclei": 1}})
        self.assertEqual(cov["nuclei"], {"a.example.test"})
        self.assertEqual(cov["nmap"], set())
        with open(os.path.join(d, "coverage", "http.txt"), "w") as f:
            f.write("a.example.test\n")
        with open(os.path.join(d, "held_back.json"), "w") as f:
            json.dump({"run_id": os.path.basename(d), "hosts": {"a.example.test": "not-approved"}, "addresses": {}, "scanned": 0,
                       "domains": {"scanned": [], "pending": []}}, f)
        cov = I.load_coverage(d, {"coverage": {"nuclei": 1}})
        self.assertEqual(cov["nuclei"], set())                  # held back: not covered by any active source
        self.assertEqual(cov["http"], {"a.example.test"})       # the web inventory did look at it

    def test_load_coverage_with_an_incomplete_held_back_file_covers_nothing_active(self):
        d = tempfile.mkdtemp()
        os.makedirs(os.path.join(d, "coverage"))
        srcs = ("http", "dns") + I.ACTIVE_COVERAGE_SOURCES
        for src in srcs:
            with open(os.path.join(d, "coverage", src + ".txt"), "w") as f:
                f.write("a.example.test\nb.example.test\n")
        good = {"run_id": os.path.basename(d), "hosts": {"b.example.test": "not-approved"}, "addresses": {}, "scanned": 1,
                "domains": {"scanned": [], "pending": []}}
        for bad in ({**good, "hosts": None}, {k: v for k, v in good.items() if k != "hosts"}, {**good, "run_id": "another-run"},
                    {**good, "hosts": ["b.example.test"]}):
            with open(os.path.join(d, "held_back.json"), "w") as f:
                json.dump(bad, f)
            cov = I.load_coverage(d, {"coverage": {s: 1 for s in srcs}})
            for src in I.ACTIVE_COVERAGE_SOURCES:
                self.assertEqual(cov[src], set(), (src, bad))
            self.assertEqual(cov["http"], {"a.example.test", "b.example.test"})
        with open(os.path.join(d, "held_back.json"), "w") as f:                       # control: the exact shape
            json.dump(good, f)
        self.assertEqual(I.load_coverage(d, {"coverage": {s: 1 for s in srcs}})["nuclei"], {"a.example.test"})

    def test_load_coverage_drops_only_the_held_hosts_from_every_active_source(self):
        d = tempfile.mkdtemp()
        os.makedirs(os.path.join(d, "coverage"))
        both = "a.example.test\nb.example.test\n"
        srcs = ("http", "dns") + I.ACTIVE_COVERAGE_SOURCES
        for src in srcs:
            with open(os.path.join(d, "coverage", src + ".txt"), "w") as f:
                f.write(both)
        # b waits for approval; a domains list holds back no host by domain
        with open(os.path.join(d, "held_back.json"), "w") as f:
            json.dump({"run_id": os.path.basename(d), "hosts": {"b.example.test": "not-approved"},
                       "addresses": {"b.example.test": ["8.8.4.4"]}, "scanned": 1,
                       "domains": {"scanned": [], "pending": ["example.test"]}}, f)
        cov = I.load_coverage(d, {"coverage": {s: 1 for s in srcs}})
        for src in ("nmap", "sslscan", "nuclei") + I.NUCLEI_PASS_SOURCES:
            self.assertEqual(cov[src], {"a.example.test"}, src)
        self.assertEqual(cov["http"], {"a.example.test", "b.example.test"})


class TestFixedEndToEnd(unittest.TestCase):
    """Two offline ingests: the first run observes findings, the second observes none."""
    HOSTS = ("a.example.test", "b.example.test")

    def setUp(self):
        self.root = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.root, "data"))
        os.makedirs(os.path.join(self.root, "scope"))

    def tearDown(self):
        R.set_scope_suffixes([])      # ingest registers the scope's domains process-wide
        shutil.rmtree(self.root, ignore_errors=True)

    def make_run(self, run_id, findings, coverage=None, profile=None):
        d = os.path.join(self.root, "runs", run_id)
        os.makedirs(d)
        with open(os.path.join(d, "assets.jsonl"), "w") as f:
            for h in self.HOSTS:
                f.write(json.dumps({"hostname": h, "apex": "example.test", "class": "unverified", "ips": ["8.8.8.8"],
                                    "cnames": [], "endpoints": [], "reason": "x"}) + "\n")
        with open(os.path.join(d, "apexes.txt"), "w") as f:
            f.write("example.test\n")
        with open(os.path.join(d, "nuclei_owned.jsonl"), "w") as f:
            for h, tid, tags in findings:
                f.write(json.dumps(rec(tid, h, "high", tags=tags, matched=f"https://{h}/")) + "\n")
        m = {"run_id": run_id, "inventory_only": False, "nuclei_passes": "generic,tech,tp,dns,fp",
             "started": run_id + "T00:00:00Z", "finished": run_id + "T01:00:00Z",
             "phases": [{"phase": n, "rc": 0, "start": "s", "end": "e"} for n in range(1, 9)]}
        if coverage is not None:
            m["coverage"] = {k: len(v) for k, v in coverage.items()}
            os.makedirs(os.path.join(d, "coverage"))
            for k, v in coverage.items():
                with open(os.path.join(d, "coverage", k + ".txt"), "w") as f:
                    f.write("".join(h + "\n" for h in v))
        if profile:
            m["check_profile"] = profile
        with open(os.path.join(d, "manifest.json"), "w") as f:
            json.dump(m, f)

    def ingest(self, run_id):
        import contextlib, io
        argv = sys.argv
        sys.argv = ["ingest.py", "--root", self.root, "--run-id", run_id, "--offline"]
        try:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                I.main()
        finally:
            sys.argv = argv

    def status(self):
        import sqlite3
        db = sqlite3.connect(os.path.join(self.root, "data", "scan.sqlite"))
        try:
            return dict(db.execute("SELECT hostname || ' ' || check_id, status FROM findings").fetchall())
        finally:
            db.close()

    FINDINGS = [("a.example.test", "exposed-panel", ("exposure", "panel")),
                ("b.example.test", "exposed-panel", ("exposure", "panel")),
                ("a.example.test", "sqli-error", ("sqli", "injection"))]

    def test_skipped_host_and_active_tags(self):
        self.make_run("2030-01-01", self.FINDINGS, coverage={"nuclei": self.HOSTS}, profile="active")
        self.ingest("2030-01-01")
        # second run: b was skipped by a scope control; safe profile
        self.make_run("2030-02-01", [], coverage={"nuclei": ["a.example.test"]}, profile="safe")
        self.ingest("2030-02-01")
        self.assertEqual(self.status(), {"a.example.test exposed-panel": "fixed", "b.example.test exposed-panel": "open",
                                         "a.example.test sqli-error": "open"})
        # an active run that tested a marks the active-only finding fixed
        self.make_run("2030-03-01", [], coverage={"nuclei": ["a.example.test"]}, profile="active")
        self.ingest("2030-03-01")
        self.assertEqual(self.status()["a.example.test sqli-error"], "fixed")
        self.assertEqual(self.status()["b.example.test exposed-panel"], "open")

    def test_held_back_hosts_are_not_covered(self):
        self.make_run("2030-01-01", self.FINDINGS[:2], coverage={"nuclei": self.HOSTS})
        self.ingest("2030-01-01")
        # second run: b waits for approval (held back); even if a coverage file named it, it was not tested
        self.make_run("2030-02-01", [], coverage={"nuclei": self.HOSTS})
        with open(os.path.join(self.root, "runs", "2030-02-01", "held_back.json"), "w") as f:
            json.dump({"run_id": "2030-02-01", "hosts": {"b.example.test": "not-approved"}, "addresses": {"b.example.test": []},
                       "scanned": 1, "domains": {"scanned": ["example.test"], "pending": []}}, f)
        self.ingest("2030-02-01")
        self.assertEqual(self.status(), {"a.example.test exposed-panel": "fixed", "b.example.test exposed-panel": "open"})

    def test_dns_pass_coverage_does_not_fix_an_http_finding(self):
        # second run: the generic pass never got a or b (say httpx missed them), but the DNS-template pass looked at
        # both names; that is not a re-test of an HTTP finding
        self.make_run("2030-01-01", self.FINDINGS[:2], coverage={"nuclei": self.HOSTS})
        self.ingest("2030-01-01")
        self.make_run("2030-02-01", [], coverage={"nuclei": ["a.example.test"], "nuclei_dns": self.HOSTS, "nuclei_tp": [], "nuclei_fp": self.HOSTS})
        self.ingest("2030-02-01")
        self.assertEqual(self.status(), {"a.example.test exposed-panel": "fixed", "b.example.test exposed-panel": "open"})

    def test_failed_requests_keep_the_finding_open(self):
        self.make_run("2030-01-01", self.FINDINGS[:2], coverage={"nuclei": self.HOSTS})
        self.ingest("2030-01-01")
        self.make_run("2030-02-01", [], coverage={"nuclei": self.HOSTS, "nuclei_dns": self.HOSTS, "nuclei_tp": [], "nuclei_fp": []})
        d = os.path.join(self.root, "runs", "2030-02-01")
        with open(os.path.join(d, "nuclei_errors_generic.jsonl"), "w") as f:     # nuclei -elog: b's request for the check timed out
            f.write(json.dumps({"template": "/t/http/exposures/exposed-panel.yaml", "type": "http", "input": "https://b.example.test/.env",
                                "address": "b.example.test:443", "error": "cause=\"context deadline exceeded\"",
                                "kind": "network-temporary-error"}) + "\n")
            # another template failing on a (a TLS probe on a web port, as on every host) says nothing about this check
            f.write(json.dumps({"template": "/t/ssl/weak-cipher-suites.yaml", "type": "ssl", "input": "a.example.test:443",
                                "address": "a.example.test:443", "error": "cause=\"could not connect to host\""}) + "\n")
        with open(os.path.join(d, "nuclei_errors_dns.jsonl"), "w") as f:         # a DNS-pass error says nothing about HTTP
            f.write(json.dumps({"type": "dns", "input": "a.example.test", "address": "a.example.test", "error": "x"}) + "\n")
        self.ingest("2030-02-01")
        self.assertEqual(self.status(), {"a.example.test exposed-panel": "fixed", "b.example.test exposed-panel": "open"})

    def test_errors_on_a_representative_keep_its_siblings_open(self):
        self.make_run("2030-01-01", self.FINDINGS[:2], coverage={"nuclei": self.HOSTS})
        self.ingest("2030-01-01")
        self.make_run("2030-02-01", [], coverage={"nuclei": self.HOSTS, "nuclei_dns": [], "nuclei_tp": [], "nuclei_fp": []})
        d = os.path.join(self.root, "runs", "2030-02-01")
        with open(os.path.join(d, "nuclei_groups.json"), "w") as f:              # a represents b (same application)
            json.dump({"https://a.example.test/": ["https://a.example.test/", "https://b.example.test/"]}, f)
        with open(os.path.join(d, "nuclei_errors_tech.jsonl"), "w") as f:
            f.write(json.dumps({"template": "/t/http/exposed-panel.yaml", "type": "http", "input": "https://a.example.test/x",
                                "address": "a.example.test:443", "error": "reset"}) + "\n")
        self.ingest("2030-02-01")
        self.assertEqual(set(self.status().values()), {"open"})

    def test_a_clustered_request_failure_is_caught_by_its_path(self):
        # nuclei logged the failed GET of b's panel path under another template of the same cluster
        self.make_run("2030-01-01", self.FINDINGS[:2], coverage={"nuclei": self.HOSTS})
        self.ingest("2030-01-01")
        self.make_run("2030-02-01", [], coverage={"nuclei": self.HOSTS, "nuclei_dns": [], "nuclei_tp": [], "nuclei_fp": []})
        with open(os.path.join(self.root, "runs", "2030-02-01", "nuclei_errors_generic.jsonl"), "w") as f:
            f.write(json.dumps({"template": "/t/http/other-panel-check.yaml", "input": "https://b.example.test/",
                                "address": "b.example.test:443", "error": "timeout", "kind": "network-temporary-error"}) + "\n")
        self.ingest("2030-02-01")
        self.assertEqual(self.status(), {"a.example.test exposed-panel": "fixed", "b.example.test exposed-panel": "open"})
        self.assertEqual(I.url_path("http://h.test:80/.git/config?x=1"), "/.git/config")
        self.assertEqual(I.url_path("https://h.test"), "/")
        self.assertIsNone(I.url_path("h.test:443"))

    # -elog lines copied in shape from real lab runs (nuclei v3.11.1), host names invented. The finding fixtures match
    # at the root path ("https://<host>/").
    NON_HTTP_ERRORS = [
        {"template": "weak-cipher-suites", "type": "ssl", "input": "{h}:443", "address": "{h}:443",
         "error": "cause=\"could not connect to host\"", "kind": "unknown-error"},
        {"template": "/t/network/misconfig/ganglia-xml-grid-monitor.yaml", "type": "tcp", "input": "{h}:443", "address": "{h}:443",
         "error": "cause=\"EOF\"", "kind": "unknown-error"},
        {"template": "/t/network/detection/exposed-adb.yaml", "type": "tcp", "input": "{h}:443", "address": "{h}:443",
         "error": "cause=\"i/o timeout\"", "kind": "network-temporary-error"},
        {"template": "mDNS-enum", "type": "javascript", "input": "{h}:5353", "address": "{h}:5353", "error": "connection refused"},
    ]
    PROXY_UNREADABLE = {"template": "/t/http/misconfiguration/proxy/open-proxy-external.yaml", "type": "http",
                        "input": "https://{h}", "address": "{h}:443",
                        "error": "cause=\"ReadStatusLine: ReadVersion: expected 'H', got '<' at position 0\"", "kind": "unknown-error"}

    def write_errors(self, run_id, lines, host="b.example.test"):
        with open(os.path.join(self.root, "runs", run_id, "nuclei_errors_generic.jsonl"), "w") as f:
            for d in lines:
                f.write(json.dumps({k: v.replace("{h}", host) for k, v in d.items()}) + "\n")

    def two_runs(self, lines):
        shutil.rmtree(self.root, ignore_errors=True)      # a fresh findings store for each pair of runs
        self.setUp()
        self.make_run("2030-01-01", self.FINDINGS[:2], coverage={"nuclei": self.HOSTS})
        self.ingest("2030-01-01")
        self.make_run("2030-02-01", [], coverage={"nuclei": self.HOSTS, "nuclei_dns": [], "nuclei_tp": [], "nuclei_fp": []})
        self.write_errors("2030-02-01", lines)
        self.ingest("2030-02-01")
        return self.status()["b.example.test exposed-panel"]

    def test_root_finding_fixed_despite_non_http_errors_and_an_unreadable_answer_at_root(self):
        # every web host logs these on every run: non-HTTP templates against a web port, and open-proxy-external's own
        # odd request at "/" getting an answer nuclei cannot read as HTTP. None says the panel check went unanswered.
        self.assertEqual(self.two_runs(self.NON_HTTP_ERRORS + [self.PROXY_UNREADABLE]), "fixed")

    def test_root_finding_open_after_a_no_answer_error_at_root_from_another_template(self):
        # a clustered GET / that timed out, logged under another template of the cluster
        timeout = {"template": "/t/http/exposures/other-root-check.yaml", "type": "http", "input": "https://{h}",
                   "address": "{h}:443", "error": "cause=\"context deadline exceeded (Client.Timeout exceeded while awaiting headers)\"",
                   "kind": "network-temporary-error"}
        self.assertEqual(self.two_runs(self.NON_HTTP_ERRORS + [self.PROXY_UNREADABLE, timeout]), "open")
        refused = dict(timeout, error="port closed or filtered", kind="network-permanent-error")
        self.assertEqual(self.two_runs([refused]), "open")
        deadline = dict(timeout, error="cause=\"context deadline exceeded\"", kind="deadline-error")
        self.assertEqual(self.two_runs([deadline]), "open")

    def test_unknown_error_on_the_findings_own_template_keeps_it_open(self):
        own = dict(self.PROXY_UNREADABLE, template="/t/http/exposures/exposed-panel.yaml")
        self.assertEqual(self.two_runs([own]), "open")

    def test_a_line_without_a_kind_adds_no_path(self):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "nuclei_errors_generic.jsonl"), "w") as f:
            f.write(json.dumps({"template": "/t/http/other-root-check.yaml", "type": "http", "input": "https://a.example.test/",
                                "address": "a.example.test:443", "error": "timeout"}) + "\n")
            f.write(json.dumps(dict(self.PROXY_UNREADABLE, input="https://a.example.test/x", address="a.example.test:443")) + "\n")
            f.write(json.dumps({"template": "/t/http/third.yaml", "type": "http", "input": "https://a.example.test/y",
                                "address": "a.example.test:443", "error": "timeout", "kind": "network-temporary-error"}) + "\n")
        e = I.load_nuclei_errors(d)
        self.assertEqual(e["http"], {"a.example.test": {"other-root-check", "open-proxy-external", "third", "path:/y"}})
        # and end to end: a no-kind failure at "/" from another template does not hold the root finding open
        self.assertEqual(self.two_runs([{"template": "/t/http/other-root-check.yaml", "type": "http", "input": "https://{h}/",
                                         "address": "{h}:443", "error": "timeout"}]), "fixed")

    def test_a_failed_pass_fixes_nothing_it_would_have_observed(self):
        self.make_run("2030-01-01", self.FINDINGS[:2], coverage={"nuclei": self.HOSTS})
        self.ingest("2030-01-01")
        self.make_run("2030-02-01", [], coverage={"nuclei": self.HOSTS, "nuclei_dns": self.HOSTS, "nuclei_tp": [], "nuclei_fp": []})
        mp = os.path.join(self.root, "runs", "2030-02-01", "manifest.json")
        with open(mp) as f:
            m = json.load(f)
        m["nuclei_failed_passes"] = ["tech"]
        with open(mp, "w") as f:
            json.dump(m, f)
        self.ingest("2030-02-01")
        self.assertEqual(set(self.status().values()), {"open"})

    def test_dns_finding_fixed_by_the_dns_pass_only(self):
        d0 = os.path.join(self.root, "runs", "2030-01-01")
        self.make_run("2030-01-01", [], coverage={"nuclei": [], "nuclei_dns": self.HOSTS, "nuclei_tp": [], "nuclei_fp": []})
        with open(os.path.join(d0, "nuclei_dns.jsonl"), "w") as f:
            f.write(json.dumps({**rec("dangling-cname", "a.example.test", "high", tags=["dns", "takeover"]), "type": "dns"}) + "\n")
        self.ingest("2030-01-01")
        self.assertEqual(self.status(), {"a.example.test dangling-cname": "open"})
        self.make_run("2030-02-01", [], coverage={"nuclei": self.HOSTS, "nuclei_dns": [], "nuclei_tp": [], "nuclei_fp": []})
        self.ingest("2030-02-01")
        self.assertEqual(self.status(), {"a.example.test dangling-cname": "open"})     # HTTP passes cannot fix it
        self.make_run("2030-03-01", [], coverage={"nuclei": [], "nuclei_dns": self.HOSTS, "nuclei_tp": [], "nuclei_fp": []})
        self.ingest("2030-03-01")
        self.assertEqual(self.status(), {"a.example.test dangling-cname": "fixed"})    # the DNS pass re-tested it (type kept)

    def test_template_id_read_from_the_template_file(self):
        t = tempfile.mkdtemp()
        os.makedirs(os.path.join(t, "http"))
        with open(os.path.join(t, "http", "odd-name.yaml"), "w") as f:
            f.write("# comment\nid: real-template-id\ninfo:\n  name: x\n")
        outside = os.path.join(tempfile.mkdtemp(), "other.yaml")
        with open(outside, "w") as f:
            f.write("id: should-not-be-read\n")
        cache = {}
        self.assertEqual(I.template_id(os.path.join(t, "http", "odd-name.yaml"), t, cache), "real-template-id")
        self.assertEqual(I.template_id(outside, t, cache), "other")                       # outside the folder: file name only
        self.assertEqual(I.template_id(os.path.join(t, "http", "gone.yaml"), t, cache), "gone")
        self.assertEqual(I.template_id(os.path.join(t, "http", "odd-name.yaml"), None, {}), "odd-name")
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "nuclei_errors_generic.jsonl"), "w") as f:
            f.write(json.dumps({"template": os.path.join(t, "http", "odd-name.yaml"), "address": "a.example.test:80"}) + "\n")
            f.write(json.dumps({"address": "b.example.test:80", "error": "no template"}) + "\n")
            f.write("not json\n")
        e = I.load_nuclei_errors(d, t)
        self.assertEqual(e["http"], {"a.example.test": {"real-template-id"}, "b.example.test": {"*"}})

    def test_nuclei_kind_and_old_runs(self):
        self.assertEqual(I.nuclei_kind(json.dumps({"type": "dns"}), "owned"), "dns")
        self.assertEqual(I.nuclei_kind(json.dumps({"type": "http"}), "third_party"), "tp")
        self.assertEqual(I.nuclei_kind(json.dumps({"type": "http"}), "unverified"), "http")
        self.assertEqual(I.nuclei_kind(None, "owned"), "http")
        old = {"nuclei": {"a.example.test"}}           # a run from before the per-pass coverage: everything under nuclei
        self.assertTrue(I.fixed_allowed("nuclei", "a.example.test", [], old, "safe", kind="dns")[0])
        new = {"nuclei": {"a.example.test"}, "nuclei_dns": set()}
        self.assertEqual(I.fixed_allowed("nuclei", "a.example.test", [], new, "safe", kind="dns"), (False, "nuclei_dns: host not tested"))
        err = {"http": {"a.example.test": {"exposed-panel"}}}
        self.assertEqual(I.fixed_allowed("nuclei", "a.example.test", [], old, "safe", errors=err, check_id="exposed-panel:matcher-1"),
                         (False, "nuclei http: requests for this check to this host failed this run"))
        self.assertTrue(I.fixed_allowed("nuclei", "a.example.test", [], old, "safe", errors=err, check_id="git-config")[0])
        self.assertFalse(I.fixed_allowed("nuclei", "a.example.test", [], old, "safe", errors={"http": {"a.example.test": {"*"}}},
                                         check_id="git-config")[0])       # an error without a template blocks every check

    def test_no_coverage_data_keeps_old_rule(self):
        self.make_run("2030-01-01", self.FINDINGS)
        self.ingest("2030-01-01")
        self.make_run("2030-02-01", [])
        self.ingest("2030-02-01")
        self.assertEqual(set(self.status().values()), {"fixed"})

    def test_malformed_own_networks_file_is_one_clear_error(self):
        import unittest.mock
        import fingerprint as F
        bad = os.path.join(self.root, "own_networks.txt")
        with open(bad, "w") as f:
            f.write("# own networks\nexample-colo Example colo\n")
        self.make_run("2030-01-01", [])
        with unittest.mock.patch.object(F, "OWN_NETWORKS", None), unittest.mock.patch.object(F, "OWN_NETWORKS_FILE", bad):
            with self.assertRaises(SystemExit) as cm:
                self.ingest("2030-01-01")
        self.assertEqual(str(cm.exception.code), f"error: {bad}:2: expected 'substring<TAB>label', got 'example-colo Example colo'")
        self.assertFalse(os.path.exists(os.path.join(self.root, "data", "scan.sqlite")))   # stopped before any database work

    def test_ingest_registers_scope_domains_for_hostnames(self):
        with open(os.path.join(self.root, "scope", "domains.txt"), "w") as f:
            f.write("example.test\nalpha.example\n")
        self.assertEqual(R.internal_names("db1.alpha.example"), [])
        self.make_run("2030-01-01", [])
        self.ingest("2030-01-01")
        self.assertEqual(sorted(R.scope_suffixes()), ["alpha.example", "example.test"])
        self.assertEqual(R.internal_names("see db1.alpha.example and a.example.test"), ["db1.alpha.example", "a.example.test"])

if __name__ == "__main__":
    unittest.main()


class TestTargetedCheck(unittest.TestCase):
    """A cve-check run marks fixed, reopened or absent only a finding of the same (host, template) it re-ran; every
    other finding stays as it was and is carried into the run as persistent."""
    HOSTS = TestFixedEndToEnd.HOSTS
    setUp, tearDown = TestFixedEndToEnd.setUp, TestFixedEndToEnd.tearDown
    make_run, ingest, status = TestFixedEndToEnd.make_run, TestFixedEndToEnd.ingest, TestFixedEndToEnd.status
    FINDINGS = [("a.example.test", "cve-2099-0001-check", ("cve",)),
                ("a.example.test", "exposed-panel", ("exposure", "panel")),
                ("b.example.test", "cve-2099-0001-check", ("cve",))]

    def make_check(self, run_id, matches, hosts=("a.example.test",), templates=("cve-2099-0001-check",), coverage=None,
                   failed=False):
        d = os.path.join(self.root, "runs", run_id)
        os.makedirs(d)
        with open(os.path.join(d, "apexes.txt"), "w") as f:
            f.write("example.test\n")
        with open(os.path.join(d, "assets.jsonl"), "w") as f:     # what the check's hold-back wrote: not an observation
            for h in hosts:
                f.write(json.dumps({"hostname": h, "ips": ["8.8.8.8"], "class": "owned", "cnames": []}) + "\n")
        with open(os.path.join(d, "nuclei_cve.jsonl"), "w") as f:
            for h, tid in matches:
                f.write(json.dumps(rec(tid, h, "high", tags=("cve",), matched=f"https://{h}/", cves=["CVE-2099-0001"])) + "\n")
        with open(os.path.join(d, "cve_plan.json"), "w") as f:
            json.dump({"base_run": None, "cves": [{"id": "CVE-2099-0001", "templates": list(templates), "skipped": None}],
                       "hosts": [{"host": h, "urls": 1} for h in hosts], "template_ids": list(templates)}, f)
        cov = coverage if coverage is not None else list(hosts)
        os.makedirs(os.path.join(d, "coverage"))
        with open(os.path.join(d, "coverage", "nuclei.txt"), "w") as f:
            f.write("".join(h + "\n" for h in cov))
        m = {"run_id": run_id, "inventory_only": False, "cve_check": True, "nuclei_passes": "cve", "check_profile": "safe",
             "started": run_id + "T00:00:00Z", "finished": run_id + "T01:00:00Z", "coverage": {"nuclei": len(cov)},
             "nuclei_failed_passes": ["cve"] if failed else [],
             "phases": [{"phase": n, "rc": 0, "start": "s", "end": "e"} for n in (0, 8)]}
        with open(os.path.join(d, "manifest.json"), "w") as f:
            json.dump(m, f)

    def rows(self, sql, *args):
        import sqlite3
        db = sqlite3.connect(os.path.join(self.root, "data", "scan.sqlite"))
        try:
            return db.execute(sql, args).fetchall()
        finally:
            db.close()

    def base(self):
        self.make_run("2030-01-01", self.FINDINGS, coverage={"nuclei": self.HOSTS})
        self.ingest("2030-01-01")

    def test_a_targeted_check_never_marks_another_finding_fixed(self):
        self.base()
        self.make_check("2030-01-02", [])            # re-ran cve-2099-0001-check on a only; nothing matched
        self.ingest("2030-01-02")
        self.assertEqual(self.status(), {"a.example.test cve-2099-0001-check": "fixed",
                                         "a.example.test exposed-panel": "open",          # same host, other template
                                         "b.example.test cve-2099-0001-check": "open"})   # same template, other host
        kind, snap = self.rows("SELECT kind, snapshot FROM runs WHERE run_id='2030-01-02'")[0]
        self.assertEqual((kind, snap), ("cve-check", 1))
        # the run holds the whole estate: every open finding carried as persistent, every asset carried
        carried = dict(self.rows("SELECT f.hostname || ' ' || f.check_id, o.state FROM finding_observations o "
                                 "JOIN findings f USING(finding_key) WHERE o.run_id='2030-01-02'"))
        self.assertEqual(carried, {"a.example.test exposed-panel": "persistent", "b.example.test cve-2099-0001-check": "persistent"})
        self.assertEqual(self.rows("SELECT COUNT(*) FROM asset_observations WHERE run_id='2030-01-02'")[0][0], 2)

    def test_a_match_is_a_finding_and_reopens_only_its_own_key(self):
        self.base()
        self.make_check("2030-01-02", [])
        self.ingest("2030-01-02")
        self.make_check("2030-01-03", [("a.example.test", "cve-2099-0001-check")])
        self.ingest("2030-01-03")
        self.assertEqual(self.status()["a.example.test cve-2099-0001-check"], "open")
        state, conf = self.rows("SELECT o.state, o.confidence FROM finding_observations o JOIN findings f USING(finding_key) "
                                "WHERE o.run_id='2030-01-03' AND f.hostname='a.example.test' AND f.check_id='cve-2099-0001-check'")[0]
        self.assertEqual(state, "reopened")
        self.assertIn(conf, ("confirmed", "likely"))

    def test_an_untested_host_or_a_failed_pass_fixes_nothing(self):
        self.base()
        self.make_check("2030-01-02", [], coverage=[])          # the gate handed the host to nothing
        self.ingest("2030-01-02")
        self.make_check("2030-01-03", [], failed=True)          # the pass exited with an error
        self.ingest("2030-01-03")
        self.assertEqual(set(self.status().values()), {"open"})

    def test_components_are_never_marked_gone_by_a_targeted_check(self):
        self.base()
        before = self.rows("SELECT status, COUNT(*) FROM components GROUP BY status")
        self.make_check("2030-01-02", [])
        self.ingest("2030-01-02")
        self.assertEqual(self.rows("SELECT status, COUNT(*) FROM components GROUP BY status"), before)

    def test_a_full_run_does_not_fix_what_only_a_targeted_check_observed(self):
        self.make_run("2030-01-01", [], coverage={"nuclei": self.HOSTS})
        self.ingest("2030-01-01")
        self.make_check("2030-01-02", [("a.example.test", "cve-2099-0001-check")])
        self.ingest("2030-01-02")
        # the next full run picks its templates itself and did not run this one: the finding stays open and visible
        self.make_run("2030-02-01", [], coverage={"nuclei": self.HOSTS})
        self.ingest("2030-02-01")
        self.assertEqual(self.status(), {"a.example.test cve-2099-0001-check": "open"})
        self.assertEqual(self.rows("SELECT o.state FROM finding_observations o WHERE o.run_id='2030-02-01'"), [("persistent",)])
        # once a full run observes it, it is an ordinary finding again and the next full run may fix it
        self.make_run("2030-03-01", [("a.example.test", "cve-2099-0001-check", ("cve",))], coverage={"nuclei": self.HOSTS})
        self.ingest("2030-03-01")
        self.make_run("2030-04-01", [], coverage={"nuclei": self.HOSTS})
        self.ingest("2030-04-01")
        self.assertEqual(self.status(), {"a.example.test cve-2099-0001-check": "fixed"})


class TestTargetedOnlyFindings(unittest.TestCase):
    """A full run or a recheck handles a finding a targeted check observed like any other nuclei finding, except a
    finding no full run or recheck ever observed, on a host the run covered: that one is carried forward."""
    HOSTS = TestFixedEndToEnd.HOSTS
    setUp, tearDown = TestFixedEndToEnd.setUp, TestFixedEndToEnd.tearDown
    make_run, ingest, status = TestFixedEndToEnd.make_run, TestFixedEndToEnd.ingest, TestFixedEndToEnd.status
    make_check, rows = TestTargetedCheck.make_check, TestTargetedCheck.rows
    def test_first_seen_by_a_full_run_reconfirmed_by_a_check_then_a_clean_full_run_fixes_it(self):
        self.make_run("2030-01-01", [("a.example.test", "cve-2099-0001-check", ("cve",))], coverage={"nuclei": self.HOSTS})
        self.ingest("2030-01-01")
        self.make_check("2030-01-02", [("a.example.test", "cve-2099-0001-check")])
        self.ingest("2030-01-02")
        self.make_run("2030-02-01", [], coverage={"nuclei": self.HOSTS})
        self.ingest("2030-02-01")
        self.assertEqual(self.status(), {"a.example.test cve-2099-0001-check": "fixed"})

    def test_three_clean_full_runs_after_a_reconfirmation(self):
        self.make_run("2030-01-01", [("a.example.test", "cve-2099-0001-check", ("cve",))], coverage={"nuclei": self.HOSTS})
        self.ingest("2030-01-01")
        self.make_check("2030-01-02", [("a.example.test", "cve-2099-0001-check")])
        self.ingest("2030-01-02")
        for r in ("2030-02-01", "2030-03-01", "2030-04-01"):
            self.make_run(r, [], coverage={"nuclei": self.HOSTS})
            self.ingest(r)
        self.assertEqual(self.status(), {"a.example.test cve-2099-0001-check": "fixed"})
        self.assertEqual(self.rows("SELECT fixed_run FROM findings"), [("2030-02-01",)])

    def test_a_host_that_is_gone_is_not_carried(self):
        self.make_run("2030-01-01", [], coverage={"nuclei": self.HOSTS})
        self.ingest("2030-01-01")
        self.make_check("2030-01-02", [("a.example.test", "cve-2099-0001-check")])
        self.ingest("2030-01-02")
        self.HOSTS = ("b.example.test",)              # a was decommissioned: the full run sees b only
        self.make_run("2030-02-01", [], coverage={"nuclei": ["b.example.test"]})
        self.ingest("2030-02-01")
        self.assertEqual(self.rows("SELECT COUNT(*) FROM finding_observations WHERE run_id='2030-02-01'"), [(0,)])
        self.assertEqual(self.status(), {"a.example.test cve-2099-0001-check": "open"})    # as any finding of an untested host

    def test_a_targeted_only_finding_closes_by_a_check_that_does_not_match(self):
        self.make_run("2030-01-01", [], coverage={"nuclei": self.HOSTS})
        self.ingest("2030-01-01")
        self.make_check("2030-01-02", [("a.example.test", "cve-2099-0001-check")])
        self.ingest("2030-01-02")
        self.make_run("2030-02-01", [], coverage={"nuclei": self.HOSTS})      # covered: carried, not fixed
        self.ingest("2030-02-01")
        self.assertEqual(self.status(), {"a.example.test cve-2099-0001-check": "open"})
        self.make_check("2030-02-02", [])
        self.ingest("2030-02-02")
        self.assertEqual(self.status(), {"a.example.test cve-2099-0001-check": "fixed"})


class TestStackPass(unittest.TestCase):
    """A finding the stack pass raised is marked fixed only by a full run or recheck whose stack pass ran its template
    on its host in a complete call; a failed or absent stack pass fixes nothing; other findings are untouched."""
    HOSTS = TestFixedEndToEnd.HOSTS
    setUp, tearDown = TestFixedEndToEnd.setUp, TestFixedEndToEnd.tearDown
    ingest, status = TestFixedEndToEnd.ingest, TestFixedEndToEnd.status
    rows = TestTargetedCheck.rows
    TPL = "CVE-2099-0002"

    def make_run(self, run_id, generic=(), stack=(), plan=None, result=None, passes="generic,tech,tp,dns,fp,stack",
                 errors=(), gone=()):
        """generic, stack: [(host, template id)] observed by the generic pass and by the stack pass. plan: {host:
        [template ids]} the stack pass ran, one call per host; result: {host: (rc, loaded)} per call (default: complete)."""
        TestFixedEndToEnd.make_run(self, run_id, [(h, t, ("exposure",)) for h, t in generic], coverage={"nuclei": self.HOSTS})
        d = os.path.join(self.root, "runs", run_id)
        m = json.load(open(os.path.join(d, "manifest.json")))
        m["nuclei_passes"] = passes
        json.dump(m, open(os.path.join(d, "manifest.json"), "w"))
        with open(os.path.join(d, "nuclei_stack.jsonl"), "w") as f:
            for h, t in stack:
                f.write(json.dumps(rec(t, h, "high", tags=("cve",), matched=f"https://{h}/", cves=[self.TPL])) + "\n")
        with open(os.path.join(d, "nuclei_errors_stack.jsonl"), "w") as f:
            for h, t in errors:
                f.write(json.dumps({"template": t, "input": f"https://{h}/x", "address": f"{h}:443", "kind": "unknown-error"}) + "\n")
        if plan is not None:
            calls, res = [], []
            for n, (h, tids) in enumerate(sorted(plan.items()), 1):
                calls.append({"call": n, "hosts": [h], "template_ids": tids, "templates": len(tids)})
                rc, loaded = (result or {}).get(h, (0, len(tids)))
                res.append({"call": n, "rc": rc, "templates_given": len(tids), "templates_loaded": loaded,
                            "complete": rc == 0 and loaded == len(tids)})
            json.dump({"calls": calls, "retest_gone": [list(g) for g in gone]}, open(os.path.join(d, "stack_plan.json"), "w"))
            json.dump({"calls": res}, open(os.path.join(d, "stack_result.json"), "w"))

    def base(self):
        # a: raised by the stack pass; b: the same template raised by the generic pass; a exposed-panel: generic
        self.make_run("2030-01-01", generic=[("b.example.test", self.TPL), ("a.example.test", "exposed-panel")],
                      stack=[("a.example.test", self.TPL)], plan={"a.example.test": [self.TPL]})
        self.ingest("2030-01-01")
        self.assertEqual(self.rows("SELECT f.hostname FROM stack_observed s JOIN findings f USING(finding_key)"), [("a.example.test",)])

    def test_a_complete_stack_call_that_ran_the_template_fixes_it(self):
        self.base()
        self.make_run("2030-01-02", plan={"a.example.test": [self.TPL]})
        self.ingest("2030-01-02")
        self.assertEqual(self.status(), {"a.example.test " + self.TPL: "fixed", "b.example.test " + self.TPL: "fixed",
                                         "a.example.test exposed-panel": "fixed"})

    def test_a_failed_or_absent_stack_pass_fixes_nothing_it_raised(self):
        self.base()
        cases = [("absent: no stack in the passes", dict(passes="generic,tech,tp,dns,fp")),
                 ("no plan or result files", dict()),
                 ("the call exited non-zero", dict(plan={"a.example.test": [self.TPL]}, result={"a.example.test": (1, 1)})),
                 ("nuclei loaded fewer templates", dict(plan={"a.example.test": [self.TPL]}, result={"a.example.test": (0, 0)})),
                 ("the template was not in the host's list", dict(plan={"a.example.test": ["other-template"]})),
                 ("the host was not in the plan", dict(plan={"b.example.test": [self.TPL]}))]
        for n, (why, kw) in enumerate(cases, 2):
            run = f"2030-01-{n:02}"
            self.make_run(run, **kw)
            self.ingest(run)
            st = self.status()
            self.assertEqual(st["a.example.test " + self.TPL], "open", why)
            # the stack-pass finding stays visible in the run, as persistent; the other findings follow the usual rule
            self.assertEqual(self.rows("SELECT o.state FROM finding_observations o JOIN findings f USING(finding_key) "
                                       "WHERE o.run_id=? AND f.hostname='a.example.test' AND f.check_id=?", run, self.TPL),
                             [("persistent",)], why)
        self.assertEqual(st["b.example.test " + self.TPL], "fixed")         # raised by the generic pass: the usual rule
        self.assertEqual(st["a.example.test exposed-panel"], "fixed")

    def test_product_gone_the_finding_is_retested_and_fixed_on_a_clean_complete_call(self):
        self.base()
        # the product is no longer detected on a; the plan re-tests the finding's template there anyway
        self.make_run("2030-01-02", plan={"a.example.test": [self.TPL]})
        self.ingest("2030-01-02")
        self.assertEqual(self.status()["a.example.test " + self.TPL], "fixed")

    def test_retested_and_still_matched_stays_open(self):
        self.base()
        self.make_run("2030-01-02", stack=[("a.example.test", self.TPL)], plan={"a.example.test": [self.TPL]})
        self.ingest("2030-01-02")
        self.assertEqual(self.status()["a.example.test " + self.TPL], "open")
        self.assertEqual(self.rows("SELECT o.state FROM finding_observations o JOIN findings f USING(finding_key) "
                                   "WHERE o.run_id='2030-01-02' AND f.hostname='a.example.test' AND f.check_id=?", self.TPL),
                         [("persistent",)])

    def test_a_template_gone_from_the_set_follows_the_usual_rule(self):
        self.base()
        self.make_run("2030-01-02", plan={})                                     # not listed as gone: stays open
        self.ingest("2030-01-02")
        self.assertEqual(self.status()["a.example.test " + self.TPL], "open")
        # the plan found the template no longer in the current set: like a technology-pass finding whose template left
        # the set, a covered host and a pass that ran mark it fixed
        self.make_run("2030-01-03", plan={}, gone=[("a.example.test", self.TPL)])
        self.ingest("2030-01-03")
        self.assertEqual(self.status()["a.example.test " + self.TPL], "fixed")

    def test_a_template_gone_from_the_set_still_needs_the_pass_to_have_run(self):
        self.base()
        self.make_run("2030-01-02", plan={}, gone=[("a.example.test", self.TPL)], passes="generic,tech,tp,dns,fp")
        self.ingest("2030-01-02")
        self.assertEqual(self.status()["a.example.test " + self.TPL], "open")

    def test_a_request_error_in_the_stack_call_keeps_it_open(self):
        self.base()
        self.make_run("2030-01-02", plan={"a.example.test": [self.TPL]}, errors=[("a.example.test", self.TPL)])
        self.ingest("2030-01-02")
        self.assertEqual(self.status()["a.example.test " + self.TPL], "open")

    def test_once_another_pass_observes_it_the_usual_rule_applies(self):
        self.base()
        self.make_run("2030-01-02", generic=[("a.example.test", self.TPL)])
        self.ingest("2030-01-02")
        self.assertEqual(self.rows("SELECT COUNT(*) FROM stack_observed"), [(0,)])
        self.make_run("2030-01-03", passes="generic,tech,tp,dns,fp")
        self.ingest("2030-01-03")
        self.assertEqual(self.status()["a.example.test " + self.TPL], "fixed")

    def test_observed_by_both_passes_is_one_finding_and_not_a_stack_finding(self):
        self.make_run("2030-01-01", generic=[("a.example.test", self.TPL)], stack=[("a.example.test", self.TPL)],
                      plan={"a.example.test": [self.TPL]})
        self.ingest("2030-01-01")
        self.assertEqual(self.rows("SELECT COUNT(*) FROM findings WHERE check_id=?", self.TPL), [(1,)])
        self.assertEqual(self.rows("SELECT COUNT(*) FROM stack_observed"), [(0,)])

    def test_a_targeted_check_is_unchanged(self):
        self.base()
        TestTargetedCheck.make_check(self, "2030-01-02", [], templates=(self.TPL,))
        self.ingest("2030-01-02")
        self.assertEqual(self.status()["a.example.test " + self.TPL], "fixed")    # the check re-ran it: its own rule


class TestLabTemplateRead(unittest.TestCase):
    """A template file is read from the run's templates folder, and from the lab's only for a lab run in lab mode."""
    def test_roots(self):
        import tempfile
        d = tempfile.mkdtemp()
        lab, run_set = os.path.join(d, "lab"), os.path.join(d, "set")
        for root in (lab, run_set):
            os.makedirs(os.path.join(root, "http"))
            with open(os.path.join(root, "http", "t.yaml"), "w") as f:
                f.write("id: t\ninfo:\n  severity: high\nhttp:\n  - method: GET\n")
        rec = {"template-path": os.path.join(lab, "http", "t.yaml")}
        self.assertEqual(I.nuclei_basis(rec, [], ["CVE-2099-0001"], run_set, {}), "template_unread")       # outside the run's set
        self.assertEqual(I.nuclei_basis(rec, [], ["CVE-2099-0001"], (run_set, lab), {}), "template")       # lab folder allowed
        self.assertEqual(I.nuclei_basis({"template-path": os.path.join(d, "x.yaml")}, [], [], (run_set, lab), {}), "template_unread")
        shutil.rmtree(d)
