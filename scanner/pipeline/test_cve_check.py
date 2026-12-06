"""Unit tests for cve_check.py: each refusal rejects the whole job with its code and writes no target list; the plan
takes templates only from the index and targets only from the newest snapshot; the result is fixed words and counts.
No tool runs and nothing touches the network: the resolver's answers are written as dns.jsonl by the test (public
addresses are well-known resolver addresses, as in the shim test: the address gate refuses documentation ranges)."""
import contextlib
import io
import json
import os
import shutil
import sqlite3
import tempfile
import unittest
from unittest import mock

import cve_check as C
import scope as S
import template_index as TI

TEMPLATE = """id: {tid}
info:
  name: {tid}
  severity: high
  tags: {tags}
  classification:
    cve-id: {cve}
http:
  - method: GET
    path:
      - "{{{{BaseURL}}}}/"
"""


def wr(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)


class Base(unittest.TestCase):
    HOSTS = ["app.example.test", "www.example.test"]

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="cvecheck-")
        self.root = os.path.join(self.tmp, "root")
        self.scope = os.path.join(self.root, "scope")
        self.run = os.path.join(self.root, "runs", "chk-1")
        self.conf = os.path.join(self.tmp, "config")
        self.tpl = os.path.join(self.tmp, "templates")
        os.makedirs(self.run)
        wr(os.path.join(self.scope, "domains.txt"), "example.test\n")
        wr(os.path.join(self.scope, "exclude.txt"), "excluded.example.test\n")
        wr(os.path.join(self.scope, "owned_ranges.txt"), "94.140.14.0/24\n")    # the hosts' address: classed owned
        wr(os.path.join(self.conf, "exclude_tags.txt"), "dos\nintrusive\n")
        wr(os.path.join(self.conf, "third_party_ranges.txt"), "")
        secret, _ = S.load_secret(os.path.join(self.root, "state"), create=True)
        S.save_ownership(self.scope, {"example.test": {"apex": "example.test", "statement": S.OWNERSHIP_STATEMENT,
                                                       "attested_by": "Ada", "attested_at": "2030-01-01T00:00:00Z",
                                                       "key_id": S.key_id(secret), "state": "verified",
                                                       "verified_at": "2030-01-01T00:00:00Z"}})
        wr(os.path.join(self.run, "apexes.txt"), "example.test\n")
        self.dns({h: ["94.140.14.14"] for h in self.HOSTS})
        for tid, tags, cve in (("t-one", "cve", "CVE-2099-0001"), ("t-one-rce", "cve,rce", "CVE-2099-0001"),
                               ("t-two-rce", "rce", "CVE-2099-0002"), ("t-three-dos", "dos", "CVE-2099-0003")):
            wr(os.path.join(self.tpl, "http", "cves", tid + ".yaml"), TEMPLATE.format(tid=tid, tags=tags, cve=cve))
        wr(os.path.join(self.tpl, "network", "t-net.yaml"), TEMPLATE.format(tid="t-net", tags="cve", cve="CVE-2099-0004"))
        TI.write_index(self.tpl, TI.build(self.tpl))
        self.db({"app.example.test": ["https://app.example.test", "https://app.example.test/login", "http://app.example.test:8080/"],
                 "www.example.test": []})
        self.job({"cves": ["CVE-2099-0001"], "hosts": self.HOSTS})

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def approve(self, hosts):
        wr(os.path.join(self.scope, "approved_hosts.txt"), "".join(h + "\n" for h in hosts))

    def set_class(self, cls, host=None):
        """The newest snapshot's class for host (every host when None); cls None removes host from the snapshot."""
        db = sqlite3.connect(os.path.join(self.root, "data", "scan.sqlite"))
        if cls is None:
            db.execute("DELETE FROM asset_observations WHERE hostname=?", (host,))
        elif host:
            db.execute("UPDATE asset_observations SET class=? WHERE hostname=?", (cls, host))
        else:
            db.execute("UPDATE asset_observations SET class=?", (cls,))
        db.commit()
        db.close()

    def dns(self, answers, cnames=None):
        wr(os.path.join(self.run, "dns.jsonl"), "".join(json.dumps({"host": h, "a": ips, **({"cname": (cnames or {})[h]} if h in (cnames or {}) else {})}) + "\n"
                                                        for h, ips in answers.items()))

    def db(self, endpoints):
        p = os.path.join(self.root, "data", "scan.sqlite")
        os.makedirs(os.path.dirname(p), exist_ok=True)
        if os.path.exists(p):
            os.remove(p)
        db = sqlite3.connect(p)
        db.executescript("CREATE TABLE runs(seq INTEGER PRIMARY KEY, run_id TEXT, kind TEXT, snapshot INTEGER);"
                         "CREATE TABLE asset_observations(run_id TEXT, hostname TEXT, class TEXT);"
                         "CREATE TABLE endpoints(run_id TEXT, url TEXT, hostname TEXT);")
        db.execute("INSERT INTO runs(run_id, kind, snapshot) VALUES('full-1', 'full', 1)")
        db.execute("INSERT INTO runs(run_id, kind, snapshot) VALUES('inv-1', 'inventory', 0)")
        for h, urls in endpoints.items():
            db.execute("INSERT INTO asset_observations VALUES('full-1', ?, 'owned')", (h,))
            for u in urls:
                db.execute("INSERT INTO endpoints VALUES('full-1', ?, ?)", (u, h))
        db.execute("INSERT INTO endpoints VALUES('inv-1', 'https://www.example.test', 'www.example.test')")   # not a snapshot run
        db.execute("INSERT INTO endpoints VALUES('full-1', 'https://evil.test', 'www.example.test')")      # another host's URL
        db.commit()
        db.close()

    def job(self, opts):
        self.jobfile = os.path.join(self.run, "cve_job.json")
        wr(self.jobfile, json.dumps(opts))

    def call(self, *argv):
        with contextlib.redirect_stdout(io.StringIO()):
            return C.main(list(argv))

    def names(self):
        return self.call("names", "--scope", self.scope, "--run-dir", self.run, "--job", self.jobfile)

    def plan(self, profile="active", *extra):
        return self.call("plan", "--root", self.root, "--scope", self.scope, "--run-dir", self.run, "--job", self.jobfile,
                         "--templates", self.tpl, "--config", self.conf, "--check-profile", profile, *extra)

    def refused(self):
        with open(os.path.join(self.run, C.RESULT_FILE)) as fh:
            return json.load(fh).get("refused")

    def assert_refused(self, rc, code):
        self.assertEqual((rc, self.refused()), (3, code))
        for f in ("cve_targets_raw.txt", "cve_templates.txt", C.PLAN_FILE):
            self.assertFalse(os.path.exists(os.path.join(self.run, f)), f)   # nothing for nuclei to read


class Names(Base):
    def test_hosts_pass(self):
        self.assertEqual(self.names(), 0)
        with open(os.path.join(self.run, "cve_hosts.txt")) as fh:
            self.assertEqual(fh.read().split(), self.HOSTS)

    def test_a_host_outside_the_scope_refuses_the_whole_job(self):
        for h in ("www.outside.test", "excluded.example.test", "deep.excluded.example.test"):
            self.job({"cves": ["CVE-2099-0001"], "hosts": ["app.example.test", h]})
            self.assert_refused(self.names(), "host-scope")
            self.assertFalse(os.path.exists(os.path.join(self.run, "cve_hosts.txt")))

    def test_a_domain_without_this_jobs_dns_proof_refuses(self):
        wr(os.path.join(self.run, "apexes.txt"), "")
        self.assert_refused(self.names(), "dns-proof")


class Plan(Base):
    def test_templates_from_the_index_and_targets_from_the_newest_snapshot(self):
        self.assertEqual(self.plan("active"), 0)
        with open(os.path.join(self.run, "cve_targets_raw.txt")) as fh:
            self.assertEqual(fh.read().split(), ["http://app.example.test:8080", "https://app.example.test"])
        with open(os.path.join(self.run, "cve_templates.txt")) as fh:
            self.assertEqual([os.path.basename(x) for x in fh.read().split()], ["t-one-rce.yaml", "t-one.yaml"])
        with open(os.path.join(self.run, C.PLAN_FILE)) as fh:
            p = json.load(fh)
        self.assertEqual(p["hosts"], [{"host": "app.example.test", "urls": 2}, {"host": "www.example.test", "urls": 0}])
        self.assertEqual(p["base_run"], "full-1")

    def test_safe_profile_leaves_out_active_templates_and_says_so(self):
        self.job({"cves": ["CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003"], "hosts": self.HOSTS})
        self.assertEqual(self.plan("safe"), 0)
        with open(os.path.join(self.run, C.PLAN_FILE)) as fh:
            rows = {r["id"]: r for r in json.load(fh)["cves"]}
        self.assertEqual(rows["CVE-2099-0001"]["templates"], ["t-one"])
        self.assertEqual((rows["CVE-2099-0002"]["templates"], rows["CVE-2099-0002"]["skipped"]), ([], "active-profile"))
        self.assertEqual((rows["CVE-2099-0003"]["templates"], rows["CVE-2099-0003"]["skipped"]), ([], "excluded-tags"))

    def test_an_id_outside_the_index_refuses_the_whole_job(self):
        for cve in ("CVE-2099-0999", "CVE-2099-0004"):      # unknown; declared only outside http/
            self.job({"cves": ["CVE-2099-0001", cve], "hosts": self.HOSTS})
            self.assert_refused(self.plan(), "cve-not-in-index")

    def test_no_valid_index_means_no_checks(self):
        os.remove(os.path.join(self.tpl, TI.INDEX_FILE))
        self.assert_refused(self.plan(), "cve-not-in-index")

    def test_a_changed_template_is_not_run(self):
        wr(os.path.join(self.tpl, "http", "cves", "t-one.yaml"), TEMPLATE.format(tid="t-one", tags="cve", cve="CVE-2099-0555"))
        self.assertEqual(self.plan("safe"), 0)
        with open(os.path.join(self.run, C.PLAN_FILE)) as fh:
            row = json.load(fh)["cves"][0]
        self.assertEqual((row["templates"], row["skipped"]), ([], "unreadable"))

    def test_cname_and_address_gates_refuse(self):
        self.dns({"app.example.test": ["94.140.14.14"], "www.example.test": ["94.140.14.14"]},
                 cnames={"www.example.test": ["excluded.example.test"]})
        self.assert_refused(self.plan(), "host-gate")
        for bad in (["10.0.0.5"], ["169.254.169.254"], ["94.140.14.14", "127.0.0.1"], []):
            self.dns({"app.example.test": ["94.140.14.14"], "www.example.test": bad})
            self.assert_refused(self.plan(), "host-gate")

    def no_owned_range(self):
        wr(os.path.join(self.scope, "owned_ranges.txt"), "")

    def test_a_host_waiting_for_approval_refuses_until_it_is_approved(self):
        self.no_owned_range()
        self.approve(["app.example.test"])
        self.set_class("unverified", "www.example.test")       # no owned range, no provider match, not approved
        self.assert_refused(self.plan(), "held-back")
        with open(os.path.join(self.run, "scope_rejected.jsonl")) as fh:
            self.assertIn("(not-approved)", fh.read())
        self.approve(["app.example.test"])                     # another host's approval changes nothing
        self.assert_refused(self.plan(), "held-back")
        self.approve(["app.example.test", "www.example.test"])                     # approved since the snapshot: classed owned, as classify would
        self.assertEqual(self.plan(), 0)
        with open(os.path.join(self.run, S.HELD_BACK_FILE)) as fh:
            self.assertEqual(json.load(fh)["hosts"], {})
        with open(os.path.join(self.run, "assets.jsonl")) as fh:
            self.assertEqual({r["hostname"]: r["class"] for r in map(json.loads, fh)},
                             {"app.example.test": "owned", "www.example.test": "owned"})

    def test_an_approval_withdrawn_since_the_snapshot_holds_the_host_back(self):
        # owned in the snapshot by its approval; the approval is gone and no owned range covers it now
        self.no_owned_range()
        self.approve([])
        self.assert_refused(self.plan(), "held-back")
        self.approve(self.HOSTS)
        self.assertEqual(self.plan(), 0)

    def test_an_address_in_an_owned_range_now_needs_no_approval(self):
        self.set_class("unverified", "www.example.test")       # unverified in the snapshot; its address is owned now
        self.assertEqual(self.plan(), 0)

    def test_no_approval_is_needed_for_owned_hosts(self):
        self.assertFalse(os.path.exists(os.path.join(self.scope, "approved_hosts.txt")))
        self.assertEqual(self.plan(), 0)

    def test_lab_templates_only_for_a_lab_job_in_lab_mode(self):
        lab = os.path.join(self.tmp, "lab-templates")
        wr(os.path.join(lab, "http", "lab.yaml"), TEMPLATE.format(tid="lab-check", tags="cve", cve="CVE-2099-0777"))
        self.job({"cves": ["CVE-2099-0777"], "hosts": self.HOSTS})
        self.assert_refused(self.plan("safe", "--lab-templates", lab), "cve-not-in-index")      # not a lab run
        with mock.patch.dict(os.environ, {"SCAN_LAB": "1"}):
            self.assert_refused(self.plan("safe", "--lab-templates", lab), "cve-not-in-index")  # still no lab.json
        # a lab run in lab mode: the lab target, its lab address, owned in the newest snapshot
        host = "vulnerable.demo.test"
        wr(os.path.join(self.run, "lab.json"), json.dumps({"cidr": "10.89.47.0/24", "hosts": [host]}))
        self.dns({host: ["10.89.47.10"]})
        self.db({host: [f"http://{host}"]})
        self.job({"cves": ["CVE-2099-0777"], "hosts": [host]})
        with mock.patch.dict(os.environ, {"SCAN_LAB": "1"}):
            self.assert_refused(self.plan("safe", "--lab-templates", lab), "held-back")     # the lab target is not approved
        self.approve([host])
        for f in ("cve_check_result.json", "scope_rejected.jsonl"):
            if os.path.exists(os.path.join(self.run, f)):
                os.remove(os.path.join(self.run, f))
        with mock.patch.dict(os.environ, {"SCAN_LAB": "1"}):
            rc = self.plan("safe", "--lab-templates", lab)
        self.assertEqual(rc, 0)
        with open(os.path.join(self.run, "cve_templates.txt")) as fh:
            self.assertEqual(fh.read().split(), [os.path.realpath(os.path.join(lab, "http", "lab.yaml"))])


class Result(Base):
    def result(self, matches=(), errors=(), loaded=None, failed=False):
        wr(os.path.join(self.run, "nuclei_cve.jsonl"), "".join(json.dumps(m) + "\n" for m in matches) + "not json\n")
        wr(os.path.join(self.run, "nuclei_errors_cve.jsonl"), "".join(json.dumps(e) + "\n" for e in errors))
        with open(os.path.join(self.run, "cve_templates.txt")) as fh:
            given = len(fh.read().split())
        wr(os.path.join(self.run, "nuclei_cve_stats.jsonl"), "[WRN] a line that is no JSON\n" + json.dumps(
            {"templates": str(given if loaded is None else loaded), "hosts": "1", "matched": "0"}) + "\n")
        wr(os.path.join(self.run, "nuclei_failed_passes.txt"), "cve 1\n" if failed else "")
        self.assertEqual(self.call("result", "--run-dir", self.run), 0)
        with open(os.path.join(self.run, C.RESULT_FILE)) as fh:
            return json.load(fh)

    def path(self, tid):
        return os.path.realpath(os.path.join(self.tpl, "http", "cves", tid + ".yaml"))

    def test_fixed_words_and_counts(self):
        self.assertEqual(self.plan("active"), 0)
        r = self.result([{"template-id": "t-one", "template-path": self.path("t-one"), "host": "https://app.example.test",
                          "matched-at": "https://app.example.test/"},
                         {"template-id": "t-other", "host": "https://app.example.test"}])      # not a template that ran
        self.assertEqual(r["cves"], [{"id": "CVE-2099-0001", "templates": 2, "matched_hosts": ["app.example.test"],
                                      "incomplete_hosts": [], "skipped": None}])
        self.assertEqual(r["hosts"], [{"host": "app.example.test", "outcome": "matched"},
                                      {"host": "www.example.test", "outcome": "no known endpoint"}])
        self.assertEqual(self.result(failed=True)["hosts"][0]["outcome"], "not completed")
        r = self.result([{"template-id": "t-other", "host": "https://app.example.test"}])
        self.assertEqual((r["cves"][0]["matched_hosts"], r["hosts"][0]["outcome"]), ([], "not observed"))

    def test_a_request_error_in_the_host_port_form_is_not_completed(self):
        self.assertEqual(self.plan("active"), 0)
        r = self.result(errors=[{"template": self.path("t-one"), "input": "https://app.example.test", "address": "app.example.test:443",
                                 "error": "context deadline exceeded", "kind": "network-timeout"}])
        self.assertEqual(r["hosts"][0], {"host": "app.example.test", "outcome": "not completed"})
        r = self.result(errors=[{"template": self.path("t-one"), "address": "app.example.test:443", "kind": "network-timeout"}])
        self.assertEqual(r["cves"][0]["incomplete_hosts"], ["app.example.test"])      # the address alone is read too
        self.assertEqual(C._host_of("app.example.test:443"), "app.example.test")

    def test_fewer_templates_loaded_than_given_is_not_completed(self):
        self.assertEqual(self.plan("active"), 0)
        r = self.result(loaded=1)                     # two files given, nuclei says it loaded one
        self.assertEqual((r["templates_given"], r["templates_loaded"], r["hosts"][0]["outcome"]), (2, 1, "not completed"))
        self.assertEqual(self.result()["hosts"][0]["outcome"], "not observed")

    def test_outcomes_per_cve_and_host(self):
        for tid, cve in (("t-a", "CVE-2099-0011"), ("t-b", "CVE-2099-0012")):
            wr(os.path.join(self.tpl, "http", "cves", tid + ".yaml"), TEMPLATE.format(tid=tid, tags="cve", cve=cve))
        TI.write_index(self.tpl, TI.build(self.tpl))
        self.db({"app.example.test": ["https://app.example.test"], "www.example.test": ["https://www.example.test"]})
        self.job({"cves": ["CVE-2099-0011", "CVE-2099-0012"], "hosts": self.HOSTS})
        self.assertEqual(self.plan("active"), 0)
        r = self.result([{"template-id": "t-a", "template-path": self.path("t-a"), "host": "https://app.example.test"},
                         {"template-id": "t-b", "template-path": self.path("t-b"), "host": "https://www.example.test"}])
        by = {c["id"]: c["matched_hosts"] for c in r["cves"]}
        self.assertEqual(by, {"CVE-2099-0011": ["app.example.test"], "CVE-2099-0012": ["www.example.test"]})


class HostClass(Base):
    """The class that decides is the one a full run would give the host now, from this job's DNS answers and the scope
    as it is now (classify.Rules); the newest snapshot must hold the host (its URLs are the targets), its class there
    decides nothing."""
    def reset(self):
        for f in ("cve_targets_raw.txt", "cve_templates.txt", C.PLAN_FILE, C.RESULT_FILE):    # as recon.sh does at the start
            if os.path.exists(os.path.join(self.run, f)):
                os.remove(os.path.join(self.run, f))

    def test_a_third_party_host_is_refused_whole_with_no_target_list(self):
        wr(os.path.join(self.conf, "third_party_cnames.txt"), "vendor.example.net\n")
        self.approve(self.HOSTS)                               # on the approved list: still third_party, still refused
        self.dns({h: ["8.8.8.8"] for h in self.HOSTS}, cnames={h: ["x.vendor.example.net"] for h in self.HOSTS})
        self.assert_refused(self.plan("active"), "host-class")

    def test_an_approved_owned_host_that_now_points_at_a_provider_is_refused(self):
        # owned (approved) in the snapshot; its name now CNAMEs to a third-party provider: a full run would class it
        # third_party whatever the approved list says
        wr(os.path.join(self.conf, "third_party_cnames.txt"), "vendor.example.net\n")
        wr(os.path.join(self.scope, "owned_ranges.txt"), "")
        self.approve(self.HOSTS)
        self.dns({"app.example.test": ["8.8.8.8"], "www.example.test": ["8.8.4.4"]})
        self.assertEqual(self.plan("active"), 0)               # control: approved, plain addresses: owned
        self.reset()
        self.dns({"app.example.test": ["8.8.8.8"], "www.example.test": ["8.8.4.4"]}, cnames={"www.example.test": ["shop.vendor.example.net"]})
        self.assert_refused(self.plan("active"), "host-class")
        with open(os.path.join(self.run, "scope_rejected.jsonl")) as fh:
            self.assertIn("classed third_party now", fh.read())

    def test_a_cdn_fronted_host_that_now_resolves_to_an_unowned_address_waits(self):
        # cdn_fronted in the snapshot; this job finds no CDN CNAME and an address outside the owned ranges, and nobody
        # approved the host: without an HTTP probe its class cannot be told, so it waits for approval
        wr(os.path.join(self.conf, "cdn_cnames.txt"), "edge-cdn.example.net\n")
        wr(os.path.join(self.scope, "owned_ranges.txt"), "")
        self.set_class("cdn_fronted")
        self.dns({h: ["1.1.1.1"] for h in self.HOSTS}, cnames={h: ["d1.edge-cdn.example.net"] for h in self.HOSTS})
        self.assertEqual(self.plan("active"), 0)               # control: still behind the CDN by its CNAME
        self.reset()
        self.dns({h: ["8.8.8.8"] for h in self.HOSTS})
        self.assert_refused(self.plan("active"), "held-back")
        self.approve(self.HOSTS)                               # approved: owned, or cdn_fronted by an edge; either is checked
        self.reset()
        self.assertEqual(self.plan("active"), 0)

    def test_the_snapshot_class_decides_nothing_but_the_host_must_be_in_the_snapshot(self):
        for cls in ("dead", "internal", "third_party", "unverified", "owned", "cdn_fronted"):
            self.set_class(cls)                                # this job's addresses are in an owned range: owned now
            self.assertEqual(self.plan("active"), 0, cls)
            self.reset()
        self.set_class(None, host="www.example.test")
        self.assert_refused(self.plan("active"), "host-class")

    def test_the_targeted_check_and_a_full_run_class_alike(self):
        """classify.Rules decides both: the inventory's classes equal the check's for the same answers, except where
        only the HTTP probe can tell (a CDN edge)."""
        import classify as CL
        wr(os.path.join(self.conf, "cdn_cnames.txt"), "edge-cdn.example.net\n")
        wr(os.path.join(self.conf, "third_party_cnames.txt"), "vendor.example.net\n")
        wr(os.path.join(self.scope, "approved_hosts.txt"), "ok.example.test\n")
        rules = CL.Rules(self.scope, self.conf, S.Scope(self.scope, self.run))
        cases = {("r.example.test", ("94.140.14.14",), ()): "owned", ("c.example.test", ("1.1.1.1",), ("d.edge-cdn.example.net",)): "cdn_fronted",
                 ("t.example.test", ("8.8.8.8",), ("s.vendor.example.net",)): "third_party", ("ok.example.test", ("8.8.4.4",), ()): "owned",
                 ("u.example.test", ("8.8.4.4",), ()): "unverified", ("p.example.test", ("10.0.0.1",), ()): "internal"}
        for (h, ips, cn), want in cases.items():
            self.assertEqual(rules.classify(h, list(ips), list(cn), [])[0], want, h)
            got = rules.classify(h, list(ips), list(cn), None)[0]
            self.assertEqual(got, CL.UNKNOWN if want in ("owned", "unverified") and h != "r.example.test" else want, h)
        self.assertEqual(rules.classify("e.example.test", ["8.8.4.4"], [], ["cloudflare"])[0], "cdn_fronted")


class ReRead(Base):
    def test_the_copy_that_runs_must_pass_the_tag_rules_itself(self):
        # indexed as a safe template; the file then gains an always-excluded tag, then an active tag
        wr(os.path.join(self.tpl, "http", "cves", "t-one.yaml"), TEMPLATE.format(tid="t-one", tags="cve,dos", cve="CVE-2099-0001"))
        self.assertEqual(self.plan("active"), 0)
        with open(os.path.join(self.run, C.PLAN_FILE)) as fh:
            self.assertEqual(json.load(fh)["cves"][0]["templates"], ["t-one-rce"])
        wr(os.path.join(self.tpl, "http", "cves", "t-one.yaml"), TEMPLATE.format(tid="t-one", tags="cve,sqli", cve="CVE-2099-0001"))
        self.assertEqual(self.plan("safe"), 0)
        with open(os.path.join(self.run, C.PLAN_FILE)) as fh:
            row = json.load(fh)["cves"][0]
        self.assertEqual((row["templates"], row["skipped"]), ([], "unreadable"))
        wr(os.path.join(self.tpl, "http", "cves", "t-one.yaml"), TEMPLATE.format(tid="t-one", tags="cve", cve="CVE-2099-0001")
           + "flow: http(1)\n")
        self.assertEqual(self.plan("safe"), 0)
        with open(os.path.join(self.run, C.PLAN_FILE)) as fh:
            self.assertEqual(json.load(fh)["cves"][0]["templates"], [])      # no longer a plain HTTP template


if __name__ == "__main__":
    unittest.main()
