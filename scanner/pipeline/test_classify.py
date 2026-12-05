"""End-to-end checks for classify.py on a synthetic run directory. Names are invented. Addresses that must be
public are well-known public resolvers: RFC 5737/3849 documentation ranges are deliberately NOT used because
ipaddress treats them as non-global, which is exactly what the internal rule keys on."""
import json, os, pathlib, subprocess, sys, tempfile, unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
CLASSIFY = ROOT / "pipeline" / "classify.py"


def _write(p, text):
    p.write_text(text)


class ClassifyTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = pathlib.Path(self.tmp.name)
        self.run, self.scope = t / "run", t / "scope"
        self.run.mkdir(); self.scope.mkdir()
        _write(self.run / "apexes.txt", "example.test\n")
        hosts = {
            "cgnat.example.test": {"a": ["100.79.0.5"]},                       # CGNAT only -> internal
            "rfc1918.example.test": {"a": ["10.1.2.3"]},                       # -> internal
            "dual.example.test": {"a": ["172.31.0.9"], "aaaa": ["2001:4860:4860::8888"]},  # private next to public -> internal
            "plain.example.test": {"a": ["8.8.8.8"]},                     # no owned range, no provider -> unverified
            "ok.example.test": {"a": ["8.8.4.4"]},                        # in approved_hosts.txt -> owned
            "edge.example.test": {"a": ["208.67.220.220"], "cname": ["x.shipped-cdn.test"]},  # shipped cdn list -> cdn_fronted
            "dropip.example.test": {"a": ["94.140.15.15"]},               # address in an excluded CIDR -> excluded
            "mail.example.test": {"a": ["208.67.222.222"]},                      # in third_party_ranges -> third_party
            "www.example.test": {"a": ["8.8.4.4"], "cname": ["cdn.webflow.test"]},  # suffix -> third_party
            "drop.example.test": {"a": ["9.9.9.9"]},                      # excluded
            "range.example.test": {"a": ["94.140.14.14"]},                        # owned_ranges -> owned
        }
        _write(self.run / "dns.jsonl", "".join(json.dumps({"host": h, **v}) + "\n" for h, v in hosts.items()))
        _write(self.run / "subdomains.txt", "".join(h + "\n" for h in hosts) + "gone.example.test\n")
        _write(self.run / "httpx.jsonl", "")
        _write(self.scope / "exclude.txt", "# never touch\ndrop.example.test   # inline comment\n94.140.15.0/24\n")
        _write(self.scope / "approved_hosts.txt", "ok.example.test\n")
        self.config = t / "config"; self.config.mkdir()
        _write(self.config / "cdn_cnames.txt", "shipped-cdn.test   # provider\n")
        _write(self.scope / "owned_ranges.txt", "94.140.14.0/24  # owned\n")
        _write(self.scope / "third_party_ranges.txt", "208.67.222.0/24   # some provider\n")
        _write(self.scope / "third_party_cnames.txt", "cdn.webflow.test\n")
        _write(self.scope / "cdn_cnames.txt", "")

    def tearDown(self):
        self.tmp.cleanup()

    def classes(self):
        r = subprocess.run([sys.executable, "-I", "-B", str(CLASSIFY), "--run-dir", str(self.run), "--scope", str(self.scope),
                            "--config", str(self.config)],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("bad CIDR", r.stderr)
        return {json.loads(l)["hostname"]: json.loads(l) for l in (self.run / "assets.jsonl").read_text().splitlines()}

    def test_classes(self):
        a = self.classes()
        self.assertEqual(a["cgnat.example.test"]["class"], "internal")
        self.assertEqual(a["rfc1918.example.test"]["class"], "internal")
        self.assertEqual(a["dual.example.test"]["class"], "internal")
        self.assertEqual(a["plain.example.test"]["class"], "unverified")
        self.assertEqual(a["ok.example.test"]["class"], "owned")
        self.assertEqual(a["edge.example.test"]["class"], "cdn_fronted")
        self.assertNotIn("dropip.example.test", a)
        self.assertEqual(a["range.example.test"]["reason"], "ip in owned_ranges")
        self.assertEqual(a["mail.example.test"]["class"], "third_party")
        self.assertIn("third_party_ranges", a["mail.example.test"]["reason"])
        self.assertEqual(a["www.example.test"]["class"], "third_party")
        self.assertEqual(a["gone.example.test"]["class"], "dead")
        self.assertNotIn("drop.example.test", a)

    def test_owned_ips_public_only(self):
        self.classes()
        ips = (self.run / "owned_ips.txt").read_text().split()
        self.assertEqual(sorted(ips), sorted(["94.140.14.14", "8.8.4.4"]))
        self.assertEqual((self.run / "unverified_hosts.txt").read_text().split(), ["plain.example.test"])
        tp = (self.run / "tp_hosts.txt").read_text().split()
        self.assertEqual(sorted(tp), ["mail.example.test", "www.example.test"])

    def test_tls_list_holds_only_hosts_that_reach_active_phases(self):
        """https_hosts.txt (the TLS scan's list) holds the https endpoints of owned, cdn_fronted and third_party hosts:
        never one of a host waiting for approval (unverified)."""
        _write(self.run / "httpx.jsonl", "".join(json.dumps({"input": h, "url": f"https://{h}" + p}) + "\n" for h, p in (
            ("plain.example.test", ""), ("ok.example.test", ":8443"), ("edge.example.test", ""), ("mail.example.test", ""),
            ("range.example.test", ""))))
        self.classes()
        self.assertEqual((self.run / "https_hosts.txt").read_text().split(),
                         ["edge.example.test:443", "mail.example.test:443", "ok.example.test:8443", "range.example.test:443"])
        self.assertEqual((self.run / "unverified_urls.txt").read_text().split(), ["https://plain.example.test"])   # inventory keeps it

    def test_approved_hosts_never_override_a_provider_class(self):
        """approved_hosts.txt is checked after the CDN and third-party checks: a CDN or third-party host on the list keeps
        its class (never a port scan); an approved host with a plain public address is owned; an unapproved one waits."""
        more = {"apcdn.example.test": {"a": ["1.1.1.1"], "cname": ["d9.shipped-cdn.test"]},     # CDN CNAME
                "aptp.example.test": {"a": ["1.0.0.1"], "cname": ["site.cdn.webflow.test"]},  # third-party CNAME
                "aprange.example.test": {"a": ["208.67.222.220"]},                            # third-party range
                "apedge.example.test": {"a": ["1.0.0.2"]},                                    # CDN edge seen by httpx
                "applain.example.test": {"a": ["8.8.4.4"]},                                   # plain public address
                "waiting.example.test": {"a": ["8.8.8.8"]}}                                   # same, not approved
        with open(self.run / "dns.jsonl", "a") as fh:
            fh.write("".join(json.dumps({"host": h, **v}) + "\n" for h, v in more.items()))
        with open(self.run / "subdomains.txt", "a") as fh:
            fh.write("".join(h + "\n" for h in more))
        _write(self.run / "httpx.jsonl", json.dumps({"input": "apedge.example.test", "url": "https://apedge.example.test",
                                                     "cdn": True, "cdn_name": "shipped", "cdn_type": "cdn"}) + "\n")
        _write(self.scope / "approved_hosts.txt", "ok.example.test\n" + "".join(h + "\n" for h in more if h.startswith("ap")))
        a = self.classes()
        got = {h: a[h]["class"] for h in more}
        self.assertEqual(got, {"apcdn.example.test": "cdn_fronted", "aptp.example.test": "third_party",
                               "aprange.example.test": "third_party", "apedge.example.test": "cdn_fronted",
                               "applain.example.test": "owned", "waiting.example.test": "unverified"})
        self.assertEqual(a["apcdn.example.test"]["via_cname"], "shipped-cdn.test")
        self.assertEqual(a["applain.example.test"]["reason"], "host in approved_hosts")
        owned_ips = (self.run / "owned_ips.txt").read_text().split()
        for ip in ("1.1.1.1", "1.0.0.1", "208.67.222.220", "1.0.0.2"):     # no provider address is handed to the port scan
            self.assertNotIn(ip, owned_ips)
        self.assertIn("8.8.4.4", owned_ips)

if __name__ == "__main__":
    unittest.main()
