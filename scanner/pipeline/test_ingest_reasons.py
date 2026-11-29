"""Each normalizer records what its check observed (the basis of the finding's confidence), whether the scanner
reached the host, and the tool's CVSS vector; ingest stores the confidence and the reasons with the numbers."""
import json, os, shutil, sqlite3, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(__file__))
import ingest as I
import redact as R
import scoring as S
import test_ingest as TI

VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def nuclei_rec(tid, host, severity, tags=(), cves=None, path=None, typ="http", vector=None):
    d = {"template-id": tid, "host": host, "matched-at": f"https://{host}/", "type": typ,
         "info": {"name": tid, "severity": severity, "tags": list(tags), "classification": {}}}
    if cves:
        d["info"]["classification"]["cve-id"] = cves
    if vector:
        d["info"]["classification"]["cvss-metrics"] = vector
    if path:
        d["template-path"] = path
    return d


class TestBasis(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.templates = os.path.join(self.tmp, "templates")
        os.makedirs(os.path.join(self.templates, "http"))

    def template(self, name, text, folder=None):
        p = os.path.join(folder or os.path.join(self.templates, "http"), name)
        with open(p, "w") as f:
            f.write(text)
        return p

    def nuclei(self, records, templates_dir=None):
        d = tempfile.mkdtemp(dir=self.tmp)
        with open(os.path.join(d, "nuclei_owned.jsonl"), "w") as f:
            for r in records:
                f.write(json.dumps(r) + "\n")
        return {p["check_id"]: p for k, _, p in I.norm_nuclei(d, {}, templates_dir) if k == "finding"}

    def test_nuclei_basis_from_tags_and_the_template_file(self):
        ranged = self.template("ranged.yaml", "id: ranged\nmatchers:\n  - type: dsl\n    dsl:\n      - compare_versions(version, '<= 2.4.49')\n")
        plain = self.template("plain.yaml", "id: plain\nmatchers:\n  - type: word\n    words: [root:x]\n")
        outside = self.template("outside.yaml", "id: outside\n  - compare_versions(version, '< 1')\n", self.tmp)
        link = os.path.join(self.templates, "http", "link.yaml")
        os.symlink(outside, link)
        out = self.nuclei([
            nuclei_rec("plain", "a.example.test", "high", ("exposure",), path=plain),
            nuclei_rec("ranged", "a.example.test", "high", ("cve",), cves=["CVE-2099-0001"], path=ranged),
            nuclei_rec("tagged-vd", "a.example.test", "high", ("cve", "vd"), cves=["CVE-2099-0002"]),
            nuclei_rec("tagged-version-detect", "a.example.test", "high", ("version-detect",)),
            nuclei_rec("outside", "a.example.test", "high", ("cve",), cves=["CVE-2099-0003"], path=outside),
            nuclei_rec("link", "a.example.test", "high", ("cve",), cves=["CVE-2099-0004"], path=link),
            nuclei_rec("detect-with-cve", "a.example.test", "info", ("detect", "panel"), cves=["CVE-2099-0005"]),
            nuclei_rec("detect-without-cve", "a.example.test", "low", ("detect", "panel")),
            nuclei_rec("chiyu-tech-is-not-tech", "a.example.test", "high", ("chiyu-tech",), cves=["CVE-2099-0006"]),
        ], self.templates)
        self.assertEqual({k: v["basis"] for k, v in out.items()}, {
            "plain": "template", "ranged": "template_version", "tagged-vd": "template_version",
            "tagged-version-detect": "template_version", "outside": "template_unread", "link": "template_unread",
            "detect-with-cve": "template_detection", "detect-without-cve": "template_unread",
            "chiyu-tech-is-not-tech": "template_unread"})
        # without a templates folder no file is read, so the result cannot be called confirmed
        self.assertEqual(self.nuclei([nuclei_rec("ranged", "a.example.test", "high", path=ranged)])["ranged"]["basis"], "template_unread")

    def test_template_reading_is_bounded(self):
        big = self.template("big.yaml", "id: big\n" + "#" * (1 << 20) + "\ncompare_versions(v, '< 1')\n")
        notyaml = self.template("x.txt", "compare_versions(v, '< 1')\n")
        plain = self.template("plain.yaml", "id: plain\n")
        ranged = self.template("ranged.yaml", "id: ranged\n  - compare_versions(v, '< 1')\n")
        cache = {}
        self.assertIs(I.template_compares_versions(plain, self.templates, cache), False)
        self.assertIs(I.template_compares_versions(ranged, self.templates, cache), True)
        # None: the file could not be read, so it cannot tell
        self.assertIsNone(I.template_compares_versions(big, self.templates, cache))
        self.assertIsNone(I.template_compares_versions(notyaml, self.templates, cache))
        self.assertIsNone(I.template_compares_versions(os.path.join(self.templates, "http", "gone.yaml"), self.templates, cache))
        for bad in (None, "", 7, ["x"], b"x.yaml", plain + "\x00.yaml"):
            self.assertIsNone(I.template_compares_versions(bad, self.templates, {}))
        for bad_dir in (7, ["x"], b"/tmp", self.templates + "\x00"):
            self.assertIsNone(I.template_compares_versions(plain, bad_dir, {}))

    def test_each_way_the_read_can_fail_is_not_confirmed(self):
        plain = self.template("plain.yaml", "id: plain\n")
        locked = self.template("locked.yaml", "id: locked\n")
        os.chmod(locked, 0)
        self.addCleanup(os.chmod, locked, 0o644)
        big = self.template("big.yaml", "id: big\n" + "#" * (1 << 20))
        outside = self.template("outside.yaml", "id: outside\n", self.tmp)
        cases = {"missing": os.path.join(self.templates, "http", "gone.yaml"), "outside": outside, "oversize": big,
                 "no-path": None, "nul": plain + "\x00", "not-text": 7}
        if os.geteuid() != 0:
            cases["unreadable"] = locked
        out = self.nuclei([nuclei_rec(k, "a.example.test", "high", path=v) for k, v in cases.items()], self.templates)
        self.assertEqual({k: v["basis"] for k, v in out.items()}, {k: "template_unread" for k in cases})
        for bad_dir in (7, b"/x", self.templates + "\x00"):
            out = self.nuclei([nuclei_rec("plain", "a.example.test", "high", path=plain)], bad_dir)   # ingest goes on
            self.assertEqual(out["plain"]["basis"], "template_unread")
        r = S.score({"severity": "high", "source": "nuclei", "basis": "template_unread"})
        self.assertEqual(r["confidence"], "likely")
        self.assertIn({"code": "template_unread", "part": "confidence", "sets": True}, r["reasons"])

    def test_template_id_never_raises(self):
        plain = self.template("odd.yaml", "id: real-id\n")
        self.assertEqual(I.template_id(plain, self.templates, {}), "real-id")
        self.assertEqual(I.template_id(plain + "\x00", self.templates, {}), I.M.ident("odd.yaml\x00", 100) or "*")
        for bad_dir in (7, ["x"], b"/x", self.templates + "\x00"):
            self.assertEqual(I.template_id(plain, bad_dir, {}), "odd")
        for bad in (7, None, ["x"]):
            self.assertEqual(I.template_id(bad, self.templates, {}), "*")
        d = tempfile.mkdtemp(dir=self.tmp)
        with open(os.path.join(d, "nuclei_errors_generic.jsonl"), "w") as f:
            f.write(json.dumps({"template": plain + "\x00", "address": "a.example.test:80"}) + "\n")
        for bad_dir in (7, self.templates + "\x00", None):
            self.assertIn("a.example.test", I.load_nuclei_errors(d, bad_dir)["http"])

    def test_nuclei_vector_and_reach(self):
        out = self.nuclei([nuclei_rec("web", "a.example.test", "high", vector=VECTOR),
                           nuclei_rec("dnsrec", "a.example.test", "high", typ="dns")])
        self.assertEqual((out["web"]["cvss_vector"], out["web"]["reached"]), (VECTOR, True))
        self.assertEqual((out["dnsrec"]["cvss_vector"], out["dnsrec"]["reached"]), (None, False))

    def test_the_other_sources(self):
        assets = [{"hostname": "int.example.test", "class": "internal", "ips": ["10.0.0.1"], "cnames": [], "endpoints": []},
                  {"hostname": "web.example.test", "class": "owned", "ips": ["192.0.2.1"], "cnames": [],
                   "endpoints": [{"url": "http://web.example.test/", "status": 200}]}]
        (_, _, internal), = I.norm_internal(assets)
        (_, _, http), = I.norm_http_only(assets)
        self.assertEqual((internal["basis"], internal["reached"]), ("dns", False))
        self.assertEqual((http["basis"], http["reached"]), ("http", True))
        d = tempfile.mkdtemp(dir=self.tmp)
        with open(os.path.join(d, "axfr.json"), "w") as f:
            json.dump([{"apex": "example.test", "ns": "ns1.example.test", "success": True, "records": 3}], f)
        (_, _, axfr), = I.norm_axfr(d, {})
        self.assertEqual((axfr["basis"], axfr["reached"]), ("dns", True))
        with open(os.path.join(d, "nmap.xml"), "w") as f:
            f.write('<nmaprun><host><address addr="192.0.2.1" addrtype="ipv4"/><ports>'
                    '<port protocol="tcp" portid="6379"><state state="open"/><service name="redis"/></port>'
                    '</ports></host></nmaprun>')
        (_, _, port), = I.norm_nmap(d, {"192.0.2.1": "web.example.test"}, {})
        self.assertEqual((port["basis"], port["reached"]), ("port", True))
        with open(os.path.join(d, "sslscan.xml"), "w") as f:
            f.write('<document><ssltest host="web.example.test" port="443">'
                    '<protocol type="tls" version="1.0" enabled="1"/></ssltest></document>')
        tls = list(I.norm_sslscan(d, {}))
        self.assertTrue(tls)
        for _, _, p in tls:
            self.assertEqual((p["basis"], p["reached"]), ("tls", True))


class TestStored(unittest.TestCase):
    """Offline ingests (the TestFixedEndToEnd run layout) write the confidence and the reasons."""
    HOSTS = TI.TestFixedEndToEnd.HOSTS
    setUp = TI.TestFixedEndToEnd.setUp
    tearDown = TI.TestFixedEndToEnd.tearDown
    make_run = TI.TestFixedEndToEnd.make_run
    ingest = TI.TestFixedEndToEnd.ingest

    def rows(self, run_id):
        db = sqlite3.connect(os.path.join(self.root, "data", "scan.sqlite"))
        try:
            return db.execute("SELECT finding_key, likelihood, impact, confidence, reasons_json FROM finding_observations "
                              "WHERE run_id=? ORDER BY finding_key", (run_id,)).fetchall()
        finally:
            db.close()

    def test_ingest_stores_confidence_and_reasons(self):
        self.make_run("2030-01-01", [("a.example.test", "exposed-panel", ("exposure", "panel"))])
        self.ingest("2030-01-01")
        (key, l, i, conf, rj), = self.rows("2030-01-01")
        self.assertEqual(conf, "likely")   # the offline run has no templates folder: the template could not be read
        reasons = json.loads(rj)
        self.assertLessEqual(len(rj.encode()), 4096)
        self.assertTrue(all(r["code"] in S.REASON_CODES for r in reasons))
        self.assertIn({"code": "template_unread", "part": "confidence", "sets": True}, reasons)
        self.assertIn({"code": "internet_facing", "part": "likelihood", "sets": False}, reasons)
        self.assertIn({"code": "exposure_tag", "part": "likelihood", "sets": True}, reasons)
        self.assertIn({"code": "public_check", "part": "likelihood", "sets": False}, reasons)
        self.assertEqual((l, i), (4, 4))

    def test_a_lab_run_never_says_internet_facing(self):
        self.make_run("2030-01-01", [("a.example.test", "exposed-panel", ("exposure", "panel"))])
        mp = os.path.join(self.root, "runs", "2030-01-01", "manifest.json")
        with open(mp) as fh:
            m = json.load(fh)
        m["lab"] = {"lab": True, "cidr": "10.89.47.0/24", "targets": 2, "dns_proof": "not required in lab mode"}
        with open(mp, "w") as fh:
            json.dump(m, fh)
        self.ingest("2030-01-01")
        (_, _, _, _, rj), = self.rows("2030-01-01")
        self.assertNotIn("internet_facing", {r["code"] for r in json.loads(rj)})
        self.assertIn("public_check", {r["code"] for r in json.loads(rj)})

    def test_a_recheck_carries_the_columns(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.executescript(I.SCHEMA)
        cur = db.cursor()
        cur.execute("INSERT INTO findings(finding_key, status) VALUES('k', 'open')")
        cur.execute("INSERT INTO finding_observations(run_id, finding_key, band, confidence, reasons_json) VALUES('r1', 'k', 'High', 'likely', '[]')")
        self.assertEqual(I.carry_findings(cur, "r2", "r1"), 1)
        self.assertEqual(cur.execute("SELECT state, confidence, reasons_json FROM finding_observations WHERE run_id='r2'").fetchone(),
                         ("persistent", "likely", "[]"))

    def test_rows_written_before_the_columns_and_by_an_older_build(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        old_schema = I.SCHEMA.replace(", confidence TEXT, reasons_json TEXT", "")
        self.assertNotEqual(old_schema, I.SCHEMA)
        db.executescript(old_schema)
        cur = db.cursor()
        cur.execute("INSERT INTO finding_observations(run_id, finding_key, band) VALUES('old', 'k', 'Low')")
        I.migrate(cur)
        self.assertEqual(cur.execute("SELECT confidence, reasons_json FROM finding_observations").fetchone(), (None, None))
        # an older build names its columns, so its rows leave the two new ones empty
        cur.execute("INSERT INTO finding_observations(run_id, finding_key, asset_class, matched, description, remediation, reference, tags, "
                    "cvss, epss, kev, impact, likelihood, score, band, sla_days, state, raw_json, verdict, verification, exposure) "
                    "VALUES('older', 'k', 'owned', '', '', '', '[]', '[]', NULL, NULL, 0, 2, 2, 4, 'Low', 180, 'new', '{}', NULL, NULL, NULL)")
        self.assertEqual(cur.execute("SELECT confidence, reasons_json FROM finding_observations WHERE run_id='older'").fetchone(), (None, None))


if __name__ == "__main__":
    unittest.main()
