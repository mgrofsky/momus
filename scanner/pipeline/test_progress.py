"""Unit tests for the live progress object the job runner publishes in a status file (runner.py, "live progress").
Host-side, standard library only: no containers, no network, no tools run."""
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import runner as R   # noqa: E402
from test_runner import Base, good_job, make_db, wr   # noqa: E402

NOW = int(time.time())
RECON = list(R.RECON_LANES)
TAIL = ["ingest", "snapshot", "report", "publish-report"]


def lanes(st):
    return [(x["key"], x["state"], x.get("skip")) for x in st["progress"]["phases"]]


def recon_doc(phases, cur=0, tool="", counts=None, inventory_only=0):
    return {"phase": cur, "tool": tool, "inventory_only": inventory_only,
            "phases": {str(k): v for k, v in phases.items()}, "counts": counts or {}}


ALL_DONE = {n: [NOW - 60 + n, NOW - 59 + n, 0] for n in range(10)}


class Lists(unittest.TestCase):
    def test_lane_list_of_each_job_type(self):
        self.assertEqual(R.JOB_LANES["scope-sync"], ("scope", "dns-proof"))
        self.assertEqual(list(R.JOB_LANES["inventory"]), ["scope"] + RECON + TAIL)
        self.assertEqual(list(R.JOB_LANES["full"]), ["scope"] + RECON + TAIL)
        self.assertEqual(list(R.JOB_LANES["recheck"]), ["scope", "recheck-targets"] + RECON + TAIL)
        self.assertEqual(R.JOB_LANES["version-watch"], ("scope", "dns-proof", "version-watch"))
        self.assertEqual(R.JOB_LANES["retention"], ("scope", "retention"))
        self.assertEqual(R.JOB_LANES["update-templates"], ("scope", "update-templates"))
        self.assertEqual(set(R.JOB_LANES), set(R.JOB_TYPES))
        self.assertEqual(RECON, ["recon:0-preflight", "recon:1-enumerate", "recon:2-resolve", "recon:3-probe",
                                 "recon:4-classify", "recon:5-fingerprint", "recon:6-portscan", "recon:7-tls",
                                 "recon:8-nuclei", "recon:9-manifest"])
        for keys in R.JOB_LANES.values():   # every lane key is in the published allowlist, once
            self.assertLessEqual(set(keys), set(R.PROGRESS_PHASE_KEYS))
            self.assertEqual(len(keys), len(set(keys)))
        self.assertEqual(len(R.PROGRESS_PHASE_KEYS), len(set(R.PROGRESS_PHASE_KEYS)))

    def test_new_progress_skips_what_cannot_run(self):
        p = R.new_progress("inventory", False)
        self.assertEqual([(x["key"], x["state"], x.get("skip")) for x in p["phases"] if x["state"] != "waiting"],
                         [(k, "skipped", "inventory") for k in R.ACTIVE_LANES])
        self.assertTrue(all(x["state"] == "waiting" for x in R.new_progress("full", False)["phases"]))
        self.assertEqual(R.new_progress("version-watch", True)["phases"][1], {"key": "dns-proof", "state": "skipped", "skip": "lab"})
        self.assertEqual(R.new_progress("version-watch", False)["phases"][1], {"key": "dns-proof", "state": "waiting"})


class Transitions(Base):
    def recon_fake(self, docs, rcs=None):
        """run_step that writes recon's progress file (one doc per step call of recon) and then does what the real
        run_step does at the end of a step: one last progress read."""
        rcs = rcs or {}
        calls = []

        def run_step(self_, key, job, phase, argv, logname, extra_env=None, cwd=None):
            calls.append(phase)
            self_.set_status(key, phase=phase)
            if phase == "recon":
                rdir = os.path.join(self.root, "runs", job["id"])
                os.makedirs(rdir, exist_ok=True)
                wr(os.path.join(rdir, "progress.json"), json.dumps(docs))
            if phase == "ingest":
                make_db(os.path.join(self.root, "data", "scan.sqlite"), job["id"])
            if phase == "report":
                os.makedirs(os.path.join(self.root, "reports"), exist_ok=True)
                wr(os.path.join(self.root, "reports", f"{job['id']}.html"), "<html></html>")
            self_.progress(key, job, phase, final=True)
            return rcs.get(phase, 0)
        return calls, run_step

    def test_queued_status_lists_every_lane_waiting(self):
        self.put("full-1.json", good_job())
        with mock.patch.object(R.Runner, "run_job", lambda self_, key, job: None):
            self.r.step()
        st = self.status("full-1")
        self.assertEqual(st["state"], "queued")
        self.assertEqual(lanes(st), [(k, "waiting", None) for k in ["scope"] + RECON + TAIL])

    def test_full_job_every_lane_done_with_times(self):
        self.put("full-1.json", good_job())
        doc = recon_doc(ALL_DONE, cur=9, counts={"hosts_found": 4, "hosts_resolved": 3, "hosts_answering": 2,
                                                  "bursts_done": 1, "bursts_total": 1, "passes_done": 5, "passes_total": 5})
        calls, fake = self.recon_fake(doc)
        with mock.patch.object(R.Runner, "run_step", fake):
            self.r.step()
        st = self.status("full-1")
        self.assertEqual(st["state"], "done")
        self.assertEqual(lanes(st), [(k, "done", None) for k in ["scope"] + RECON + TAIL])
        for x in st["progress"]["phases"]:
            self.assertTrue(R.ISO_RE.fullmatch(x["started_at"]) and R.ISO_RE.fullmatch(x["ended_at"]), x)
            self.assertNotIn("tool", x)
        by = {x["key"]: x for x in st["progress"]["phases"]}
        self.assertEqual(by["recon:1-enumerate"]["counts"], {"hosts_found": 4})
        self.assertEqual(by["recon:6-portscan"]["counts"], {"bursts_done": 1, "bursts_total": 1})
        self.assertEqual(by["recon:8-nuclei"]["counts"], {"passes_done": 5, "passes_total": 5})
        self.assertEqual(st["progress"]["counts"]["hosts_answering"], 2)
        self.assertEqual(by["recon:3-probe"]["started_at"], R._epoch_iso(NOW - 57))

    def test_failed_step_fails_its_lane_and_the_rest_did_not_run(self):
        self.put("full-1.json", good_job())
        doc = recon_doc({0: [NOW, NOW, 0], 1: [NOW, NOW + 1, 0], 2: [NOW + 1, NOW + 2, 1], 9: [NOW + 2, NOW + 3, 0]}, cur=9)
        calls, fake = self.recon_fake(doc, {"recon": 1})
        with mock.patch.object(R.Runner, "run_step", fake):
            self.r.step()
        st = self.status("full-1")
        self.assertEqual(st["state"], "failed")
        want = ([("scope", "done", None), (RECON[0], "done", None), (RECON[1], "done", None), (RECON[2], "failed", None)]
                + [(k, "skipped", "not-run") for k in RECON[3:9]] + [(RECON[9], "done", None)]
                + [(k, "skipped", "not-run") for k in TAIL])
        self.assertEqual(lanes(st), want)

    def test_full_recheck_and_cve_check_lanes_are_never_skipped_for_an_approval(self):
        """A full job is never inventory-only: recon's progress file cannot skip its active lanes, even one written by an
        older recon.sh that still says inventory_only 1 and approved 0."""
        self.assertNotIn("no-approval", R.SKIP_REASONS)
        ph = {n: v for n, v in ALL_DONE.items() if n < 6}
        for jtype in ("full", "recheck", "cve-check"):
            p = R.new_progress(jtype, False)
            R.progress_recon(p, dict(recon_doc(ph, cur=5, inventory_only=1), approved=0), jtype)
            active = [(x["key"], x["state"]) for x in p["phases"] if x["key"] in R.ACTIVE_LANES]
            self.assertTrue(active and all(state == "waiting" for _, state in active), (jtype, active))
            self.assertFalse([x for x in p["phases"] if x.get("skip")], jtype)
        p = R.new_progress("inventory", False)                 # control: an inventory job skips them from the start
        self.assertEqual({x.get("skip") for x in p["phases"] if x["key"] in R.ACTIVE_LANES}, {"inventory"})

    def test_full_job_that_left_out_the_active_phases_marks_them_not_run(self):
        self.put("full-1.json", good_job())
        ph = {n: v for n, v in ALL_DONE.items() if n not in (6, 7, 8)}
        calls, fake = self.recon_fake(recon_doc(ph, cur=9, inventory_only=1))
        with mock.patch.object(R.Runner, "run_step", fake):
            self.r.step()
        st = self.status("full-1")
        self.assertEqual([x for x in lanes(st) if x[1] != "done"], [(k, "skipped", "not-run") for k in R.ACTIVE_LANES])

    def test_inventory_job_skips_the_active_lanes_from_the_start(self):
        self.put("inv-1.json", good_job(jid="inv-1", jtype="inventory"))
        ph = {n: v for n, v in ALL_DONE.items() if n not in (6, 7, 8)}
        calls, fake = self.recon_fake(recon_doc(ph, cur=9, inventory_only=1))
        with mock.patch.object(R.Runner, "run_step", fake):
            self.r.step()
        st = self.status("inv-1")
        self.assertEqual(st["state"], "done")
        self.assertEqual([x for x in lanes(st) if x[1] != "done"], [(k, "skipped", "inventory") for k in R.ACTIVE_LANES])

    def test_short_jobs(self):
        for jid, jtype, extra in (("sync-1", "scope-sync", {}), ("ret-1", "retention", {"options": {"retention_days": 30}})):
            self.put(f"{jid}.json", good_job(jid=jid, jtype=jtype, **extra))
            calls, fake = self.recon_fake({})
            with mock.patch.object(R.Runner, "run_step", fake):
                self.r.step()
            st = self.status(jid)
            self.assertEqual(lanes(st), [(k, "done", None) for k in R.JOB_LANES[jtype]], jid)

    def test_running_lane_shows_its_tool(self):
        self.put("sync-1.json", good_job(jid="sync-1", jtype="scope-sync"))
        seen = []

        def fake(self_, key, job, phase, argv, logname, extra_env=None, cwd=None):
            self_.set_status(key, phase=phase)
            seen.append(lanes(self.status(key)))
            seen.append(self.status(key)["progress"]["phases"][1].get("tool"))
            return 0
        with mock.patch.object(R.Runner, "run_step", fake):
            self.r.step()
        self.assertEqual(seen, [[("scope", "done", None), ("dns-proof", "running", None)], "dig"])
        self.assertNotIn("tool", self.status("sync-1")["progress"]["phases"][1])

    def test_rejected_for_an_approval_field(self):
        self.put("full-1.json", good_job(scope=dict(good_job()["scope"], approval=None)))
        self.r.step()
        st = self.status("full-1")
        self.assertEqual((st["state"], st["reason"]), ("rejected", "scope: unknown field 'approval'"))
        self.assertNotIn("progress", st)                # refused by the validator, before any lane exists

    def test_interrupted_job_closes_its_lanes(self):
        self.put("full-1.json", good_job())

        def fake(self_, key, job, phase, argv, logname, extra_env=None, cwd=None):
            self_.set_status(key, phase=phase)
            raise SystemExit("stopped")     # the process ends during recon; a new one recovers
        with mock.patch.object(R.Runner, "run_step", fake):
            with self.assertRaises(SystemExit):
                self.r.step()
        self.assertEqual(self.status("full-1")["state"], "running")
        R.Runner(self.root, self.jobs, self.pub, keep_snapshots=2, app=self.tmp, log=self.logs.append).recover()
        st = self.status("full-1")
        self.assertEqual(st["state"], "interrupted")
        self.assertEqual(lanes(st)[0], ("scope", "done", None))
        self.assertTrue(all(x[1:] == ("skipped", "not-run") for x in lanes(st)[1:]))


class Hostile(Base):
    """Whatever recon's progress file holds, only phase numbers, allowlisted tool keys and clamped integers get out."""
    def published(self, raw, jtype="full"):
        self.put("full-1.json", good_job(jtype=jtype))
        test = self

        def fake(self_, key, job, phase, argv, logname, extra_env=None, cwd=None):
            self_.set_status(key, phase=phase)
            if phase == "recon":
                rdir = os.path.join(test.root, "runs", job["id"])
                os.makedirs(rdir, exist_ok=True)
                p = os.path.join(rdir, "progress.json")
                if callable(raw):
                    raw(p)
                else:
                    wr(p, raw if isinstance(raw, str) else json.dumps(raw))
                self_.progress(key, job, phase, final=True)
                test.mid = test.status(key)
            return 1 if phase == "recon" else 0
        with mock.patch.object(R.Runner, "run_step", fake):
            self.r.step()
        return self.mid

    def assert_clean(self, st):
        p = st["progress"]
        self.assertLessEqual(set(p), {"phases", "counts", "domains", "domains_omitted"})
        self.assertLessEqual(len(p["phases"]), len(R.PROGRESS_PHASE_KEYS))
        for x in p["phases"]:
            self.assertLessEqual(set(x), {"key", "state", "skip", "tool", "started_at", "ended_at", "counts"})
            self.assertIn(x["key"], R.PROGRESS_PHASE_KEYS)
            self.assertIn(x["state"], R.LANE_STATES)
            if "skip" in x:
                self.assertIn(x["skip"], R.SKIP_REASONS)
            if "tool" in x:
                self.assertIn(x["tool"], R.PROGRESS_TOOLS)
            for k in ("started_at", "ended_at"):
                if k in x:
                    self.assertTrue(R.ISO_RE.fullmatch(x[k]), x[k])
            for k, v in (x.get("counts") or {}).items():
                self.assertIn(k, R.PROGRESS_COUNT_KEYS)
                self.assertTrue(type(v) is int and 0 <= v <= R.MAX_PROGRESS_COUNT)
        for k, v in p["counts"].items():
            self.assertIn(k, R.PROGRESS_COUNT_KEYS)
            self.assertTrue(type(v) is int and 0 <= v <= R.MAX_PROGRESS_COUNT)
        text = json.dumps(st)
        for bad in ("<", ">", "evil", "script", "extra", "1e999", "999999999999"):
            self.assertNotIn(bad, text)

    def test_extra_keys_wrong_types_markup_and_huge_numbers(self):
        st = self.published({"phase": "3<script>", "tool": "<img src=x onerror=alert(1)>", "extra": "evil",
                             "inventory_only": "1", "approved": [0],
                             "phases": {"0": [NOW, NOW, 0, "extra"], "1": ["<b>", NOW, 0], "2": [NOW, "x", "y"],
                                        "3": [NOW, NOW, 10 ** 30], "4": {"evil": 1}, "11": [NOW, NOW, 0], "evil": [NOW],
                                        "5": [True, NOW, 0], "6": [NOW + 10 ** 12, NOW, 0], "7": [NOW, NOW, -5]},
                             "counts": {"hosts_found": 10 ** 30, "hosts_resolved": "12", "hosts_answering": -4,
                                        "bursts_done": 1.5, "bursts_total": True, "evil": 3, "passes_done": None}})
        self.assert_clean(st)
        by = {x["key"]: x for x in st["progress"]["phases"]}
        self.assertEqual(st["progress"]["counts"], {"hosts_found": R.MAX_PROGRESS_COUNT, "hosts_answering": 0})
        self.assertEqual(by[RECON[0]]["state"], "done")          # extra items after the three are ignored
        self.assertEqual(by[RECON[1]]["state"], "waiting")       # a start that is not a number: no lane change
        self.assertEqual((by[RECON[2]]["state"], by[RECON[2]].get("tool")), ("running", None))   # bad end: still running; bad tool dropped
        self.assertEqual(by[RECON[3]]["state"], "failed")        # a huge exit code is clamped, still not 0
        self.assertEqual(by[RECON[4]]["state"], "waiting")       # not a list
        self.assertEqual(by[RECON[5]]["state"], "waiting")       # a bool is not a time
        self.assertEqual(by[RECON[6]]["state"], "waiting")       # a time beyond 2100
        self.assertEqual(by[RECON[7]]["state"], "done")          # a negative exit code is clamped to 0

    def test_ten_thousand_phases_and_deep_nesting(self):
        st = self.published({"phase": 1, "tool": "subfinder", "phases": {str(i): [NOW, NOW, 0] for i in range(10000)},
                             "counts": {"hosts_found": [[[[1]]]]}})
        self.assert_clean(st)
        self.assertEqual(len(st["progress"]["phases"]), len(R.JOB_LANES["full"]))
        st = self.published("[" * 100000 + "]" * 100000)
        self.assert_clean(st)

    def test_not_an_object_too_big_or_a_link(self):
        for raw in ("not json", "[1,2]", "null", json.dumps({"phase": 1, "pad": "x" * (R.MAX_RECON_PROGRESS_BYTES + 1),
                                                                "phases": {"0": [NOW, NOW, 0]}})):
            st = self.published(raw)
            self.assert_clean(st)
            self.assertTrue(all(x["state"] == "waiting" for x in st["progress"]["phases"][1:]), raw[:20])
            shutil.rmtree(self.root + "/runs", ignore_errors=True)
            os.unlink(self.status_path("full-1"))
            shutil.rmtree(os.path.join(self.root, "state", "finished"), ignore_errors=True)
        target = os.path.join(self.tmp, "elsewhere.json")
        wr(target, json.dumps(recon_doc(ALL_DONE)))
        st = self.published(lambda p: os.symlink(target, p))
        self.assertTrue(all(x["state"] == "waiting" for x in st["progress"]["phases"][1:]))

    def status_path(self, key):
        return os.path.join(self.pub, "status", f"{key}.json")


class Domains(Base):
    def run_with_lists(self, domains, lists, apexes=None, lab=False):
        """A full job whose scope has `domains`; recon writes apexes.txt and the target lists, then one progress read."""
        job = good_job(scope=dict(good_job()["scope"], domains=domains, ownership=[]))
        if lab:
            job["lab"] = {"targets": ["target.demo.test"], "cidr": "10.89.47.0/24"}
            self.r = R.Runner(self.root, self.jobs, self.pub, lab_env=R.ipaddress.ip_network("10.89.47.0/24"),
                              keep_snapshots=2, app=self.tmp, log=self.logs.append)
        self.put("full-1.json", job)
        test = self

        def fake(self_, key, job, phase, argv, logname, extra_env=None, cwd=None):
            self_.set_status(key, phase=phase)
            if phase == "recon":
                rdir = os.path.join(test.root, "runs", job["id"])
                os.makedirs(os.path.join(rdir, "coverage"), exist_ok=True)
                wr(os.path.join(rdir, "apexes.txt"), "".join(d + "\n" for d in (domains if apexes is None else apexes)))
                for name, hosts in lists.items():
                    wr(os.path.join(rdir, name), "".join(h + "\n" for h in hosts))
                self_.progress(key, job, phase, final=True)
                test.mid = test.status(key)
            return 1 if phase == "recon" else 0
        with mock.patch.object(R.Runner, "run_step", fake):
            self.r.step()
        return self.mid

    def test_hosts_counted_under_the_longest_scope_domain(self):
        st = self.run_with_lists(["example.test", "shop.example.test", "other.test"], {
            "subdomains.txt": ["www.example.test", "a.shop.example.test", "shop.example.test", "x.unrelated.test",
                               "<b>.example.test", "example.test"],
            "resolved_hosts.txt": ["www.example.test", "a.shop.example.test"],
            "coverage/http.txt": ["a.shop.example.test"]}, apexes=["example.test", "shop.example.test"])
        self.assertEqual(st["progress"]["domains"], {
            "example.test": {"hosts_found": 2, "hosts_resolved": 1, "hosts_answering": 0},
            "shop.example.test": {"hosts_found": 2, "hosts_resolved": 1, "hosts_answering": 1}})
        text = json.dumps(st)
        for host in ("www.example", "a.shop", "unrelated", "other.test"):   # no host name; an unproven domain is left out
            self.assertNotIn(host, text)

    def test_lab_run_has_no_domains(self):
        st = self.run_with_lists(["example.test"], {"subdomains.txt": ["www.example.test"]}, lab=True)
        self.assertNotIn("domains", st["progress"])

    def test_two_hundred_domains_fit_and_more_are_omitted(self):
        names = [f"d{i:03d}-{'x' * 30}.example-company.test" for i in range(200)]
        hosts = [f"www.{d}" for d in names]
        st = self.run_with_lists(names, {"subdomains.txt": hosts, "resolved_hosts.txt": hosts, "coverage/http.txt": hosts})
        self.assertEqual(len(st["progress"]["domains"]), 200)
        size = os.path.getsize(os.path.join(self.pub, "status", "full-1.json"))
        self.assertLess(size, 40 * 1024, size)   # far under the brain's 64 KiB cap
        p = R.new_progress("full", False)
        R.progress_domains(p, {f"d{i}.test": {"hosts_found": 1} for i in range(201)}, False)
        self.assertEqual((p.get("domains"), p.get("domains_omitted")), (None, True))

    def test_longest_names_fall_back_to_omitted_by_bytes(self):
        label = "a" * 63
        names = [f"{i:03d}{label[3:]}.{label}.{label}.{'b' * 56}.test" for i in range(200)]
        self.assertEqual(len(names[0]), 253)
        st = self.run_with_lists(names, {"subdomains.txt": names})
        self.assertNotIn("domains", st["progress"])
        self.assertIs(st["progress"]["domains_omitted"], True)
        self.assertLess(os.path.getsize(os.path.join(self.pub, "status", "full-1.json")), 16 * 1024)


class Throttle(Base):
    def setUp(self):
        super().setUp()
        self.job = R.validate_job(good_job(), "full-1")
        self.rdir = os.path.join(self.root, "runs", "full-1")
        os.makedirs(self.rdir)
        self.r.write_scope(self.job)
        self.r.set_status("full-1", state="running", type="full", phase="scope", progress=R.new_progress("full", False))
        self.r.set_status("full-1", phase="recon")
        self.writes = 0
        real = self.r.set_status

        def counting(key, **kw):
            self.writes += 1
            return real(key, **kw)
        self.r.set_status = counting

    def at(self, t, doc=None):
        if doc is not None:
            wr(os.path.join(self.rdir, "progress.json"), json.dumps(doc))
        with mock.patch.object(R.time, "monotonic", return_value=t):
            self.r.progress("full-1", self.job, "recon")

    def test_at_most_every_two_seconds_and_only_on_change(self):
        self.r._prog_at = self.r._log_at = 1000.0
        self.at(1000.5, recon_doc({0: [NOW]}))
        self.assertEqual(self.writes, 0)                 # changed, but less than 2 s since the last publish
        self.at(1002.0)
        self.assertEqual(self.writes, 1)
        self.at(1004.5)
        self.assertEqual(self.writes, 1)                 # nothing changed: nothing written
        self.at(1005.0, recon_doc({0: [NOW, NOW, 0], 1: [NOW]}, cur=1, tool="subfinder"))
        self.assertEqual(self.writes, 2)
        self.at(1006.0, recon_doc({0: [NOW, NOW, 0], 1: [NOW]}, cur=1, tool="assetfinder"))
        self.assertEqual(self.writes, 2)
        with mock.patch.object(R.time, "monotonic", return_value=1006.1):
            self.r.progress("full-1", self.job, "recon", final=True)   # the end of a step: published at once
        self.assertEqual(self.writes, 3)
        lane = self.status("full-1")["progress"]["phases"][2]
        self.assertEqual((lane["key"], lane["state"], lane["tool"]), ("recon:1-enumerate", "running", "assetfinder"))

    def test_phase_string_from_the_log_every_ten_seconds_as_before(self):
        wr(os.path.join(self.rdir, "recon.log"), "2030-01-01T00:00:00Z === phase 3 probe start\n")   # recon log() form
        self.r._prog_at = self.r._log_at = 1000.0
        self.at(1009.0)
        self.assertEqual(self.status("full-1")["phase"], "recon")
        self.at(1010.0)
        self.assertEqual(self.status("full-1")["phase"], "recon:3-probe")
        self.assertEqual(self.writes, 1)

    def test_other_steps_publish_nothing_from_the_tick(self):
        self.at(5000.0, recon_doc({0: [NOW]}))
        self.writes = 0
        with mock.patch.object(R.time, "monotonic", return_value=9000.0):
            self.r.progress("full-1", self.job, "ingest")
        self.assertEqual(self.writes, 0)


class RealStep(Base):
    def test_a_phase_that_starts_and_ends_between_two_polls_is_published_done(self):
        job = R.validate_job(good_job(), "full-1")
        self.r.write_scope(job)
        self.r.set_status("full-1", state="running", type="full", phase="scope", progress=R.new_progress("full", False))
        rdir = os.path.join(self.root, "runs", "full-1")
        os.makedirs(rdir)
        doc = json.dumps(recon_doc({0: [NOW, NOW, 0], 1: [NOW, NOW, 0]}, cur=1))
        script = f"import os; open(os.path.join({rdir!r}, 'progress.json'), 'w').write({doc!r})"
        rc = self.r.run_step("full-1", job, "recon", [sys.executable, "-I", "-B", "-c", script], "recon")
        self.assertEqual(rc, 0)
        self.assertEqual(lanes(self.status("full-1"))[:4], [("scope", "done", None), (RECON[0], "done", None),
                                                           (RECON[1], "done", None), (RECON[2], "waiting", None)])


if __name__ == "__main__":
    unittest.main()


class LogCannotMoveLanes(Base):
    """Addendum 1, A1: recon.log also holds tool output, so nothing read from it may move a lane; the phase string is
    taken only from whole lines in recon's own log form naming one of the ten fixed phases."""
    TS = "2030-01-01T00:00:00Z"

    def setUp(self):
        super().setUp()
        self.job = R.validate_job(good_job(), "full-1")
        self.rdir = os.path.join(self.root, "runs", "full-1")
        os.makedirs(self.rdir)
        self.r.write_scope(self.job)
        self.r.set_status("full-1", state="running", type="full", phase="scope", progress=R.new_progress("full", False))
        self.r.set_status("full-1", phase="recon")

    def tick(self, log, t):
        wr(os.path.join(self.rdir, "recon.log"), log)
        self.r._log_at = self.r._prog_at = t - 20
        with mock.patch.object(R.time, "monotonic", return_value=t):
            self.r.progress("full-1", self.job, "recon")
        return self.status("full-1")

    def test_hostile_log_lines_move_no_lane_and_set_no_phase(self):
        own = f"{self.TS} === phase 3 probe start\n"
        for n, hostile in enumerate((
                f"{self.TS} subfinder said: === phase 8 nuclei start\n",        # a marker in the middle of a line
                f"   {self.TS} === phase 8 nuclei start\n",                     # tool output with leading spaces
                f"{self.TS} === phase 8 scan start\n",                          # a wrong name for the number
                f"{self.TS} === phase 12 nuclei start\n",                       # no such phase
                f"=== phase 8 nuclei start\n",                                  # no timestamp
                f"{self.TS} === phase 8 nuclei start trailing\n")):             # not the whole line
            st = self.tick(own + hostile, 1000.0 + 100 * n)
            self.assertEqual(st["phase"], "recon:3-probe", hostile)
            self.assertTrue(all(x["state"] == "waiting" for x in st["progress"]["phases"][1:]), (hostile, lanes(st)))

    def test_a_log_line_in_recons_own_form_sets_only_the_phase_string(self):
        st = self.tick(f"{self.TS} === phase 3 probe start\n{self.TS} === phase 8 nuclei start\n", 1000.0)
        self.assertEqual(st["phase"], "recon:8-nuclei")       # bounded: one of the ten fixed values
        self.assertTrue(all(x["state"] == "waiting" for x in st["progress"]["phases"][1:]), lanes(st))

    def test_recon_strings_never_move_a_lane(self):
        p = R.new_progress("full", False)
        for k in R.RECON_LANES:
            R.progress_enter(p, k, R.now())
        self.assertTrue(all(x["state"] == "waiting" for x in p["phases"]))

    def test_failing_recon_without_a_readable_progress_file_leaves_unstarted_lanes_not_run(self):
        for raw in (None, "garbage{"):
            self.put("full-2.json", good_job(jid="full-2"))
            test = self

            def fake(self_, key, job, phase, argv, logname, extra_env=None, cwd=None):
                self_.set_status(key, phase=phase)
                if phase == "recon":
                    rdir = os.path.join(test.root, "runs", job["id"])
                    os.makedirs(rdir, exist_ok=True)
                    wr(os.path.join(rdir, "recon.log"), f"{test.TS} === phase 8 nuclei start\n")
                    if raw is not None:
                        wr(os.path.join(rdir, "progress.json"), raw)
                    self_._log_at = -100.0
                    self_.progress(key, job, phase)
                    self_.progress(key, job, phase, final=True)
                return 1 if phase == "recon" else 0
            with mock.patch.object(R.Runner, "run_step", fake):
                self.r.step()
            st = self.status("full-2")
            self.assertEqual(st["state"], "failed")
            self.assertEqual(lanes(st)[0], ("scope", "done", None))
            self.assertTrue(all(x[1:] == ("skipped", "not-run") for x in lanes(st)[1:]), (raw, lanes(st)))
            os.unlink(os.path.join(self.pub, "status", "full-2.json"))
            shutil.rmtree(os.path.join(self.root, "state", "finished"), ignore_errors=True)
            shutil.rmtree(os.path.join(self.root, "runs", "full-2"), ignore_errors=True)


class FailedSources(unittest.TestCase):
    def test_failed_discovery_tool_runs_reach_the_enumerate_lane_only(self):
        p = R.new_progress("full", False)
        R.progress_recon(p, recon_doc({1: [NOW - 9, NOW - 1, 0]}, cur=1, counts={"hosts_found": 7, "sources_failed": 2}), "full")
        lane = {x["key"]: x for x in p["phases"]}
        self.assertEqual(lane["recon:1-enumerate"]["counts"], {"hosts_found": 7, "sources_failed": 2})
        self.assertEqual(p["counts"]["sources_failed"], 2)
        self.assertNotIn("counts", lane["recon:2-resolve"])

    def test_a_bad_count_is_left_out(self):
        p = R.new_progress("full", False)
        R.progress_recon(p, recon_doc({1: [NOW - 9]}, cur=1, counts={"sources_failed": "<b>2</b>"}), "full")
        self.assertNotIn("sources_failed", p["counts"])
