"""dedupe.py: one representative URL per application, chosen among authorized hosts only. A host waiting for approval
is never a representative and never in a group, so an approved host on the same address and application is always
covered. Names are invented (example.test); addresses are well-known public resolvers."""
import json, os, subprocess, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import approve as A  # noqa: E402

DEDUPE = os.path.join(HERE, "dedupe.py")


def ep(url, **kw):
    return {"url": url, "status": 200, "title": "same app", "content_length": 100, "server": "nginx", **kw}


class Dedupe(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        self.sc = os.path.join(self.root, "scope"); os.makedirs(self.sc)
        self.run = os.path.join(self.root, "runs", "r-1"); os.makedirs(self.run)
        for p in (os.path.join(self.sc, "domains.txt"), os.path.join(self.run, "apexes.txt")):
            with open(p, "w") as fh:
                fh.write("example.test\n")
        # a.example.test waits for approval; www.example.test is approved (owned); both serve one app on one address
        self.assets = [{"hostname": "a.example.test", "ips": ["8.8.8.8"], "class": "unverified", "endpoints": [ep("https://a.example.test")]},
                       {"hostname": "www.example.test", "ips": ["8.8.8.8"], "class": "owned", "endpoints": [ep("https://www.example.test")]},
                       {"hostname": "cdn.example.test", "ips": ["1.1.1.1"], "class": "cdn_fronted", "endpoints": [ep("https://cdn.example.test")]},
                       {"hostname": "saas.example.test", "ips": ["1.0.0.1"], "class": "third_party", "endpoints": [ep("https://saas.example.test")]}]
        self.allowed = ["https://a.example.test", "https://www.example.test", "https://cdn.example.test", "https://saas.example.test"]

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, held=True):
        with open(os.path.join(self.run, "assets.jsonl"), "w") as fh:
            fh.write("".join(json.dumps(a) + "\n" for a in self.assets))
        with open(os.path.join(self.run, "allowed.txt"), "w") as fh:
            fh.write("".join(u + "\n" for u in self.allowed))
        if held:
            A.hold_back(self.sc, self.run)

    def dedupe(self, *extra):
        p = subprocess.run([sys.executable, "-I", "-B", DEDUPE, self.run, "--allowed", os.path.join(self.run, "allowed.txt"), *extra],
                           capture_output=True, text=True)
        groups = None
        if p.returncode == 0:
            with open(os.path.join(self.run, "nuclei_groups.json")) as fh:
                groups = json.load(fh)
        return p.returncode, groups

    def test_a_waiting_sibling_is_never_the_representative(self):
        self.write()
        rc, groups = self.dedupe()
        self.assertEqual(rc, 0)
        self.assertEqual(groups, {"https://www.example.test": ["https://www.example.test"],
                                  "https://cdn.example.test": ["https://cdn.example.test"]})
        with open(os.path.join(self.run, "nuclei_targets.txt")) as fh:
            targets = fh.read().split()
        self.assertEqual(targets, ["https://cdn.example.test", "https://www.example.test"])
        self.assertNotIn("a.example.test", json.dumps(groups))
        with open(os.path.join(self.run, "held_back.json")) as fh:              # the counts agree: one scanned in the
            d = json.load(fh)
        self.assertEqual((list(d["hosts"]), d["scanned"]), (["a.example.test"], 3))   # pair, one waiting

    def test_a_held_host_is_left_out_whatever_its_class_says(self):
        self.write()
        self.assets[0]["class"] = "owned"                 # assets.jsonl says owned, the run's held_back.json holds it
        with open(os.path.join(self.run, "assets.jsonl"), "w") as fh:
            fh.write("".join(json.dumps(a) + "\n" for a in self.assets))
        rc, groups = self.dedupe()
        self.assertEqual(rc, 0)
        self.assertEqual(groups["https://www.example.test"], ["https://www.example.test"])
        self.assertNotIn("a.example.test", json.dumps(groups))

    def test_a_url_the_gate_refused_is_not_grouped_and_its_sibling_stands_in(self):
        self.assets[0]["class"] = "owned"                 # authorized, but its URL did not pass the gate (say its CNAME chain)
        self.allowed.remove("https://a.example.test")
        self.write()
        rc, groups = self.dedupe()
        self.assertEqual(groups["https://www.example.test"], ["https://www.example.test"])

    def test_recheck_picks_the_representative_again_among_authorized_members(self):
        self.write()
        base = os.path.join(self.root, "runs", "r-0"); os.makedirs(base)
        with open(os.path.join(base, "nuclei_groups.json"), "w") as fh:     # in the base run a was owned and the representative
            json.dump({"https://a.example.test": ["https://a.example.test", "https://www.example.test"],
                       "https://saas.example.test": ["https://saas.example.test"]}, fh)
        rc, groups = self.dedupe("--base-groups", os.path.join(base, "nuclei_groups.json"))
        self.assertEqual(rc, 0)
        self.assertEqual(groups, {"https://www.example.test": ["https://www.example.test"]})

    def test_no_held_back_file_means_no_target_list(self):
        self.write(held=False)
        rc, _ = self.dedupe()
        self.assertNotEqual(rc, 0)
        self.assertFalse(os.path.exists(os.path.join(self.run, "nuclei_targets.txt")))


if __name__ == "__main__":
    unittest.main()
