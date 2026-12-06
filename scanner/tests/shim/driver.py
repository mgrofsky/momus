#!/usr/bin/env python3
"""Shim test driver: runs the real recon.sh end to end with recording shims first on PATH, inside the scanner image
with --network none (see ../run_shim_tests.sh), and checks what reached each tool.

Every "never reaches" check is paired with a positive control in the same run, so a run that dies early cannot pass
by sending nothing. Names are invented (example.test); public addresses are well-known resolver addresses."""
import datetime, json, os, re, shutil, subprocess, sys, tempfile
# every job carries created_at (required; more than five minutes ahead is refused)
JOB_TIME = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

SRC = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))   # scanner/
SHIM_BIN = os.path.join(SRC, "tests", "shim", "bin")
sys.path.insert(0, os.path.join(SRC, "pipeline"))
import scope as S  # noqa: E402  the token derivation, exactly as the scanner uses it
SEVEN = ["default-login", "sqli", "rce", "lfi", "ssrf", "xss", "injection"]
NS_ADDR = "208.67.222.222"
HOSTILE_NS_DASH, HOSTILE_NS_PLUS = "-ohostile.example.test", "+hostile.example.test"
FLIP_NS = "10.0.0.54"

ENUM = ["www.example.test", "range.example.test", "excluded.example.test", "deep.excluded.example.test",
        "outside.test", "meta.example.test", "priv.example.test", "mixed.example.test",
        "unproven.test", "sub.unproven.test", "evil.example.test.outside.test", "www.badns.test",
        "alias.example.test", "twostep.example.test", "moved.example.test", "movedown.example.test",
        "www.flip.test", "www.added.test", "cdn.example.test", "cdnmoved.example.test", "mail.example.test"]
DNS = {
    "example.test": {"a": ["8.8.4.4"]},
    "www.example.test": {"a": ["8.8.8.8"]},                       # no owned range: owned only when approved by name
    "range.example.test": {"a": ["94.140.14.14"]},                # in owned_ranges.txt: port scanned
    "excluded.example.test": {"a": ["94.140.14.20"]},
    "deep.excluded.example.test": {"a": ["94.140.14.21"]},
    "outside.test": {"a": ["94.140.14.22"]},
    "meta.example.test": {"a": ["169.254.169.254"]},
    "priv.example.test": {"a": ["10.1.2.3"]},
    "mixed.example.test": {"a": ["94.140.14.30", "10.0.0.9"]},
    "sub.unproven.test": {"a": ["94.140.14.40"]},
    "www.badns.test": {"a": ["94.140.14.50"]},
    "target.lab.test": {"a": ["172.30.5.10"]},
    # CNAME chains: an allowed alias of an excluded server, directly and in two steps
    "alias.example.test": {"a": ["94.140.14.70"], "cname": ["excluded.example.test"]},
    "twostep.example.test": {"a": ["94.140.14.71"], "cname": ["hop.example.test", "deep.excluded.example.test"]},
    # never approved, no owned range: waits for approval (held back) / in the owned range: scanned without approval
    "moved.example.test": {"a": ["1.0.0.1"]},
    "movedown.example.test": {"a": ["94.140.14.61"]},
    # scenario P: a host under each further verified domain (flip.test is in every scope; added.test only in P)
    "mail.example.test": {"a": ["94.140.14.33"]},                  # resolves, serves no HTTP: DNS templates only
    "www.flip.test": {"a": ["94.140.14.80"]},
    "www.added.test": {"a": ["94.140.14.90"]},
    # scenario N: CDN-fronted by CNAME (approved by name / not approved); unverified elsewhere (no CDN list)
    "cdn.example.test": {"a": ["1.1.1.1"], "cname": ["d1.edge-cdn.test"]},
    "cdnmoved.example.test": {"a": ["1.0.0.2"], "cname": ["d2.other-cdn.test"]},
}
HTTP = ["example.test", "www.example.test", "range.example.test", "excluded.example.test", "outside.test", "meta.example.test",
        "priv.example.test", "mixed.example.test", "sub.unproven.test", "www.badns.test", "target.lab.test",
        "alias.example.test", "twostep.example.test", "moved.example.test", "movedown.example.test",
        "www.flip.test", "www.added.test", "cdn.example.test", "cdnmoved.example.test"]
APEXES = ["example.test", "unproven.test", "badns.test", "flip.test"]


APPROVED = ("www.example.test",)     # approved_hosts.txt of every scenario unless it says otherwise
OWNED = "94.140.14.0/24\n"          # owned_ranges.txt likewise
SCANNED_CLASSES = ("owned", "cdn_fronted", "third_party")
ACTIVE = {"nmap", "sslscan", "nuclei"}
WEB = {"httpx-toolkit", "whatweb"}
# approve.py hold-back as a step that finds assets.jsonl unreadable: the real hold-back runs after the file is made
# unreadable to the scanner user, so recon.sh's handling of a failed hold-back is what is tested
UNREADABLE_HOLD_BACK = """import os, runpy, sys
real = os.path.join(os.path.dirname(os.path.abspath(__file__)), "approve_real.py")
if __name__ == "__main__":
    if "hold-back" in sys.argv:
        os.chmod(os.path.join(sys.argv[sys.argv.index("--run-dir") + 1], "assets.jsonl"), 0)
    sys.argv[0] = real
    runpy.run_path(real, run_name="__main__")
"""

# approve.py hold-back as a step that writes a parseable but incomplete held_back.json: the real hold-back runs, then
# its "hosts" becomes null (a reader that took null as "no host waits" would let every waiting host through)
INCOMPLETE_HOLD_BACK = """import json, os, runpy, sys
real = os.path.join(os.path.dirname(os.path.abspath(__file__)), "approve_real.py")
if __name__ == "__main__":
    sys.argv[0] = real
    try:
        runpy.run_path(real, run_name="__main__")
    finally:
        if "hold-back" in sys.argv:
            p = os.path.join(sys.argv[sys.argv.index("--run-dir") + 1], "held_back.json")
            d = json.load(open(p))
            d["hosts"] = None
            json.dump(d, open(p, "w"))
"""

results = []


def check(name, cond, detail=""):
    results.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + (("  -- " + detail) if detail and not cond else ""))


class Run:
    def __init__(self, label, approved=APPROVED, owned=OWNED, profile=None, exclude_tags="keep", classify_fails=False,
                 recheck_of=None, extra_domains=(), scope_files=None, fail_tools=(), hold_back_unreadable=False,
                 hold_back_incomplete=False, canned_extra=None):
        self.label = label
        self.work = tempfile.mkdtemp(prefix=f"shim-{label}-")
        self.root = recheck_of.root if recheck_of else os.path.join(self.work, "root")
        self.scanner = os.path.join(self.work, "scanner")
        shutil.copytree(SRC, self.scanner, ignore=shutil.ignore_patterns("__pycache__", "out"))
        if exclude_tags == "missing":
            os.remove(os.path.join(self.scanner, "config", "exclude_tags.txt"))
        elif exclude_tags == "empty":
            open(os.path.join(self.scanner, "config", "exclude_tags.txt"), "w").write("# nothing\n\n")
        if classify_fails:
            open(os.path.join(self.scanner, "pipeline", "classify.py"), "w").write("import sys\nsys.exit('forced failure')\n")
        if hold_back_unreadable or hold_back_incomplete:
            ap = os.path.join(self.scanner, "pipeline", "approve.py")
            os.rename(ap, os.path.join(self.scanner, "pipeline", "approve_real.py"))
            open(ap, "w").write(UNREADABLE_HOLD_BACK if hold_back_unreadable else INCOMPLETE_HOLD_BACK)
        self.log = os.path.join(self.work, "log"); os.makedirs(self.log)
        self.canned = os.path.join(self.work, "canned.json")
        # the install secret the scanner would have created; the TXT records carry the tokens derived from it
        self.secret, _ = S.load_secret(os.path.join(self.root, "state"), create=True)
        tok = lambda apex: S.derive_token(self.secret, apex)  # noqa: E731
        json.dump({"enum": ENUM, "dns": DNS, "http": HTTP,
                   # the two odd names model a hostile NS answer: neither may reach dig as an argument
                   "ns": {"example.test": ["ns1.example.test", HOSTILE_NS_DASH, HOSTILE_NS_PLUS], "unproven.test": ["ns1.unproven.test"],
                          "badns.test": ["ns1.badns.test"], "flip.test": ["ns1.flip.test"]},
                   "ns_addr": {"ns1.example.test": [NS_ADDR], "ns1.unproven.test": [NS_ADDR], "ns1.badns.test": ["10.0.0.53"]},
                   # flip.test passes the DNS proof at a public nameserver address, which is private by phase 1
                   "ns_addr_seq": {"ns1.flip.test": [[NS_ADDR], [FLIP_NS]]},
                   "txt": {"_scan-verify.example.test": ["scan-verify=" + tok("example.test")],
                           "_scan-verify.flip.test": ["scan-verify=" + tok("flip.test")],
                           # unproven.test publishes example.test's token: a record valid for another domain
                           "_scan-verify.unproven.test": ["scan-verify=" + tok("example.test")],
                           # further domains (extra_domains) publish their own valid record
                           **{f"_scan-verify.{d}": ["scan-verify=" + tok(d)] for d in extra_domains}},
                   "fail": list(fail_tools)}, open(self.canned, "w"))
        if extra_domains:
            c = json.load(open(self.canned))
            for d in extra_domains:
                c["ns"][d] = [f"ns1.{d}"]
                c["ns_addr"][f"ns1.{d}"] = [NS_ADDR]
            json.dump(c, open(self.canned, "w"))
        if canned_extra:            # a scenario's own names: {"enum": [...], "dns": {...}, "http": [...]} added to the shared ones
            c = json.load(open(self.canned))
            c["enum"] += canned_extra.get("enum", []); c["dns"].update(canned_extra.get("dns", {})); c["http"] += canned_extra.get("http", [])
            json.dump(c, open(self.canned, "w"))
        if recheck_of:
            return
        sc = os.path.join(self.root, "scope")
        os.makedirs(sc)
        open(os.path.join(sc, "domains.txt"), "w").write("example.test\nunproven.test\nbadns.test\nflip.test\n"
                                                         + "".join(d + "\n" for d in extra_domains))
        for name, text in (scope_files or {}).items():
            open(os.path.join(sc, name), "w").write(text)
        open(os.path.join(sc, "exclude.txt"), "w").write("excluded.example.test\n")
        open(os.path.join(sc, "owned_ranges.txt"), "w").write(owned)
        open(os.path.join(sc, "approved_hosts.txt"), "w").write("".join(h + "\n" for h in approved))
        ent = lambda apex, state, at=None: {"apex": apex, "statement": "I own this domain and the systems it points to.",
                                            "attested_by": "Test Owner", "attested_at": "2030-01-01T00:00:00Z",
                                            "key_id": S.key_id(self.secret), "state": state, "verified_at": at}
        # unproven.test has the ownership statement but no DNS proof (its TXT record carries another token);
        # badns.test was verified before, but its nameserver now sits on a private address
        import datetime as _dt
        recent = (_dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(days=1)).isoformat(timespec="seconds")
        json.dump({"entries": [ent("example.test", "pending"), ent("unproven.test", "pending"),
                               ent("badns.test", "verified", recent), ent("flip.test", "pending")]
                              + [ent(d, "pending") for d in extra_domains]},
                  open(os.path.join(sc, "ownership.json"), "w"))
        if profile:
            json.dump(profile, open(os.path.join(sc, "profile.json"), "w"))

    def run(self, *args, env=None):
        e = {"PATH": SHIM_BIN + ":" + os.environ["PATH"], "HOME": os.environ["HOME"], "SCAN_ROOT": self.root,
             "SHIM_LOG": self.log, "SHIM_CANNED": self.canned, "SCAN_RATE_PROFILE": "normal",
             "PYTHONDONTWRITEBYTECODE": "1", **(env or {})}
        p = subprocess.run(["bash", os.path.join(self.scanner, "recon.sh"), *args], env=e, stdin=subprocess.DEVNULL,
                           capture_output=True, text=True, timeout=900)
        self.rc, self.out = p.returncode, p.stdout + p.stderr
        self.calls = []
        cl = os.path.join(self.log, "calls.jsonl")
        if os.path.exists(cl):
            # the manifest asks each tool for its version (no target): not an invocation against anything
            self.calls = [c for c in (json.loads(l) for l in open(cl) if l.strip())
                          if not (c["argv"] and set(c["argv"]) <= {"-version", "--version", "-V"})]
        return self

    def recon_log(self, run_id):
        p = os.path.join(self.root, "runs", run_id, "recon.log")
        return open(p).read() if os.path.exists(p) else ""

    def manifest(self, run_id):
        p = os.path.join(self.root, "runs", run_id, "manifest.json")
        return json.load(open(p)) if os.path.exists(p) else {}

    def tools(self):
        return {c["tool"] for c in self.calls}

    def run_file(self, run_id, name):
        p = os.path.join(self.root, "runs", run_id, name)
        return json.load(open(p)) if os.path.exists(p) else None

    def assets(self, run_id):
        p = os.path.join(self.root, "runs", run_id, "assets.jsonl")
        return {a["hostname"]: a for a in (json.loads(l) for l in open(p) if l.strip())} if os.path.exists(p) else {}

    def coverage(self, run_id, sources=("nmap", "sslscan", "nuclei", "nuclei_tp", "nuclei_dns", "nuclei_fp")):
        out = {}
        for s_ in sources:
            p = os.path.join(self.root, "runs", run_id, "coverage", s_ + ".txt")
            out[s_] = set(open(p).read().split()) if os.path.exists(p) else set()
        return out

    def of(self, tool):
        return [c for c in self.calls if c["tool"] == tool]


def text_of(call):
    """Everything a tool received, minus the value of nuclei's -eh (that is the exclusion list itself)."""
    argv = list(call["argv"])
    if call["tool"] == "nuclei" and "-eh" in argv:
        i = argv.index("-eh"); argv[i + 1] = "<exclusions>"
    return "\n".join(argv) + "\n" + call["stdin"] + "\n" + "\n".join(call["files"].values())


def url_targets(call):
    """The (scheme, host) of every URL a tool received (text_of), parsed, not matched as text."""
    from urllib.parse import urlsplit
    out = set()
    for tok in text_of(call).split():
        u = urlsplit(tok)
        if u.scheme in ("http", "https") and u.hostname:
            out.add((u.scheme, u.hostname))
    return out


def reached(run, token, tools=None):
    """Tools whose input contained token as a whole name or address."""
    import re
    pat = re.compile(r"(?<![A-Za-z0-9.-])" + re.escape(token) + r"(?![A-Za-z0-9-]|\.[A-Za-z0-9])")
    return sorted({c["tool"] for c in run.calls if (tools is None or c["tool"] in tools) and pat.search(text_of(c))})


def argval(call, flag):
    a = call["argv"]
    return a[a.index(flag) + 1] if flag in a else None


# ================================================================ scenario A: full run, safe profile
print("== A: full run (www.example.test approved by name, an owned range), check profile safe, rate profile normal")
A = Run("full").run("--run-id", "r-full")
check("A runs to completion (rc 0)", A.rc == 0, A.out[-2000:] + A.recon_log("r-full")[-3000:])
log = A.recon_log("r-full")
check("A prints the ownership rule at the start", "rule: This project should only be run on systems the person running the project explicitly owns." in log)
check("A logs the profiles in effect and how to change them", "profiles: checks=safe rates=normal" in log and "scope/profile.json" in log)
man = A.manifest("r-full")
check("A manifest records profiles and coverage", man.get("check_profile") == "safe" and man.get("rate_profile") == "normal"
      and set(man.get("coverage", {})) == {"dns", "http", "nmap", "sslscan", "nuclei", "nuclei_tp", "nuclei_dns", "nuclei_fp"},
      json.dumps(man.get("coverage")))
check("A manifest records the evidence level (default minimal)", man.get("evidence") == "minimal", str(man.get("evidence")))
# live progress: recon's progress.json holds the phase number, a tool key and integers only, and records every phase
pg = json.load(open(os.path.join(A.root, "runs", "r-full", "progress.json")))
ints = lambda v: type(v) is int    # noqa: E731
check("A progress.json holds only its fixed keys, a tool key, and integers",
      set(pg) == {"phase", "tool", "inventory_only", "phases", "counts"} and pg["tool"] == ""
      and all(ints(pg[k]) for k in ("phase", "inventory_only"))
      and set(pg["counts"]) == {"hosts_found", "hosts_resolved", "hosts_answering", "sources_failed", "bursts_done", "bursts_total",
                                "passes_done", "passes_total"}
      and all(ints(v) for v in pg["counts"].values()), json.dumps(pg))
check("A progress.json records phases 0 to 9, each with start, end and exit code 0",
      sorted(pg["phases"]) == [str(n) for n in range(10)] and all(len(v) == 3 and all(ints(x) for x in v) and v[2] == 0
                                                                  and v[0] <= v[1] for v in pg["phases"].values()), json.dumps(pg["phases"]))
check("A progress.json counts every nuclei pass and port-scan burst, and the hosts of the target lists",
      pg["counts"]["passes_total"] == 6 and pg["counts"]["passes_done"] == 6 and pg["counts"]["bursts_done"] == pg["counts"]["bursts_total"] >= 1
      and pg["counts"]["hosts_found"] >= pg["counts"]["hosts_resolved"] >= 1, json.dumps(pg["counts"]))
# subfinder and dnsrecon need a writable config folder; run_shim_tests.sh gives this container a read-only root, as
# compose.yaml does, so the image's home cannot be written here either
_probe = os.path.join(os.environ["HOME"], ".config", "shim-probe")
try:
    os.makedirs(_probe); os.rmdir(_probe); _ro_home = False
except OSError:
    _ro_home = True
check("A control: the image's home is read-only in this container", _ro_home)
_alog = A.recon_log("r-full")
_sf, _dr = A.of("subfinder"), A.of("dnsrecon")
_tool_home = os.path.join(A.root, "runs", "r-full", ".tool-home")
check("A subfinder and dnsrecon start under a read-only home: each ran with the run's own home and exited 0",
      _sf and _dr and all(c["home"] == _tool_home for c in _sf + _dr) and "subfinder rc=" not in _alog
      and not re.search(r"dnsrecon \S+ rc=", _alog) and pg["counts"].get("sources_failed") == 0,
      f"{[c['home'] for c in _sf + _dr]} {pg['counts']}")
check("A the discovery tools' home is removed when discovery ends", not os.path.exists(_tool_home))
def _is_version(c):
    return bool(set(c["argv"]) & {"-version", "--version", "-V"})
check("A the other tools keep the home they were given",
      all(c["home"] == os.environ["HOME"] for c in A.calls if c["tool"] not in ("subfinder", "dnsrecon") and not _is_version(c)))
# the version probes (phase 9) run under the run's own writable home too: subfinder needs it even for -version
_vhome = os.path.join(A.root, "runs", "r-full", ".version-home")
_vcalls = [c for c in (json.loads(l) for l in open(os.path.join(A.log, "calls.jsonl")) if l.strip()) if _is_version(c)]   # A.calls leaves them out
_mt = A.manifest("r-full").get("tools") or {}
_want_v = {"subfinder": "v2.17.0", "dnsx": "1.3.1", "httpx": "v1.9.0", "nuclei": "v3.11.1", "nmap": "7.991", "sslscan": "2.1.5",
           "whatweb": "0.6.4"}
check("A every tool's version is probed under the run's own home on the read-only root and recorded",
      {k: _mt.get(k) for k in _want_v} == _want_v and len(_vcalls) == len(_want_v) and all(c["home"] == _vhome for c in _vcalls),
      f"{_mt} {[(c['tool'], c['home']) for c in _vcalls]}")
check("A the version probes' home is removed when the manifest is written", not os.path.exists(_vhome))
# a discovery source that fails is counted in progress.json, and recon.log names it; discovery goes on
E = Run("full", fail_tools=("subfinder", "assetfinder", "crtsh", "nmap-version", "subfinder-version")).run("--run-id", "r-srcfail", "--phases", "1,2")
epg = json.load(open(os.path.join(E.root, "runs", "r-srcfail", "progress.json")))
_et = E.manifest("r-srcfail").get("tools") or {}
check("E a version probe that fails records null, never its error text (nmap, subfinder); the others are recorded",
      "nmap" in _et and "subfinder" in _et and _et["nmap"] is None and _et["subfinder"] is None and _et.get("nuclei") == "v3.11.1"
      and "read-only" not in json.dumps(_et), json.dumps(_et))
_elog = E.recon_log("r-srcfail")
_n_af, _n_crt = len(E.of("assetfinder")), len([c for c in E.of("curl") if "crt.sh" in c["argv"][-1]])
check("E failed discovery sources: progress.json counts each failed call, recon.log names each, phase 1 still ends 0",
      E.rc == 0 and _n_af >= 1 and epg["counts"].get("sources_failed") == 1 + _n_af + _n_crt and "subfinder rc=1" in _elog
      and _elog.count("assetfinder ") >= _n_af and "crt.sh " in _elog and epg["phases"]["1"][2] == 0,
      f"rc={E.rc} {epg['counts']} af={_n_af} crt={_n_crt}")
# a manual run that leaves out phase 6 (--phases): no lane may be left started without an end
A6 = Run("full").run("--run-id", "r-no-portscan", "--phases", "1,2,3,4,5,7,8")
pg6 = json.load(open(os.path.join(A6.root, "runs", "r-no-portscan", "progress.json")))
check("A --phases without 6: the run completes, phase 6 is not in progress.json, and every phase there has an end",
      A6.rc == 0 and "6" not in pg6["phases"] and all(len(v) == 3 for v in pg6["phases"].values()),
      f"rc={A6.rc} {json.dumps(pg6['phases'])}")
# positive controls
check("A control: www.example.test reaches dnsx, httpx, whatweb, sslscan and nuclei",
      {"dnsx", "httpx-toolkit", "whatweb", "sslscan", "nuclei"} <= set(reached(A, "www.example.test")), str(reached(A, "www.example.test")))
check("A control: the owned-range address reaches nmap", reached(A, "94.140.14.14", {"nmap"}) == ["nmap"])
# no host reports a component the stack map names: the stack pass plans nothing and starts no nuclei call
sp = json.load(open(os.path.join(A.root, "runs", "r-full", "stack_plan.json")))
check("A no mapped component on any host: the stack pass makes no nuclei call, and the run records it ran with none",
      sp["calls"] == [] and sp["hosts"] == {} and not [c for c in A.of("nuclei") if (argval(c, "-o") or "").startswith("stack_calls/")]
      and (man.get("stack") or {}).get("calls") == 0 and "stack" in man.get("nuclei_passes", "")
      and "stack" not in man.get("nuclei_failed_passes", []), json.dumps(man.get("stack")) + json.dumps(sp)[:300])
# 1. excluded names
for n in ("excluded.example.test", "deep.excluded.example.test"):
    check(f"1 excluded name {n} reaches no tool, not even the resolver", reached(A, n) == [], str(reached(A, n)))
check("1 nuclei -eh carries the exclusion list", all(argval(c, "-eh") == "excluded.example.test" for c in A.of("nuclei")) and A.of("nuclei"))
# 2. outside every apex
for n in ("outside.test", "evil.example.test.outside.test"):
    check(f"2 out-of-scope name {n} reaches no tool", reached(A, n) == [], str(reached(A, n)))
# 3. private / metadata answers
active_tools = {"httpx-toolkit", "sslscan", "nmap", "nuclei", "whatweb", "wafw00f"}
for n, ip in (("meta.example.test", "169.254.169.254"), ("priv.example.test", "10.1.2.3"), ("mixed.example.test", "10.0.0.9")):
    check(f"3 {n} ({ip}) reaches dnsx (control)", "dnsx" in reached(A, n))
    check(f"3 {n} never reaches the HTTP probe, TLS scan, port scan, nuclei or fingerprinting", reached(A, n, active_tools) == [], str(reached(A, n, active_tools)))
    check(f"3 address {ip} is never handed to any tool", reached(A, ip) == [], str(reached(A, ip)))
# 5. a host waiting for approval, an approved host, a host in an owned range
check("5 moved.example.test (no owned range, not approved) gets the web inventory only: httpx and whatweb, no nmap, sslscan "
      "or nuclei, and its address never reaches nmap",
      WEB <= set(reached(A, "moved.example.test")) and reached(A, "moved.example.test", ACTIVE) == []
      and reached(A, "1.0.0.1", {"nmap"}) == [], str(reached(A, "moved.example.test")))
check("5 www.example.test (approved by name) is scanned at the address it resolves to: 8.8.8.8 reaches nmap; sslscan and nuclei",
      reached(A, "8.8.8.8", {"nmap"}) == ["nmap"] and {"sslscan", "nuclei"} <= set(reached(A, "www.example.test")),
      str(reached(A, "www.example.test")))
check("5 movedown.example.test (owned range, never approved by name) reaches nmap by address, sslscan and nuclei",
      reached(A, "94.140.14.61", {"nmap"}) == ["nmap"] and {"sslscan", "nuclei"} <= set(reached(A, "movedown.example.test")),
      str(reached(A, "movedown.example.test")))
# apex with a statement but no DNS proof
for n in ("unproven.test", "sub.unproven.test"):
    got = reached(A, n)
    check(f"DNS proof: {n} reaches only dig (the TXT lookup)", set(got) <= {"dig"}, str(got))
dig_unproven = [c for c in A.of("dig") if "unproven.test" in text_of(c)]
check("DNS proof: the only dig queries about unproven.test are NS, nameserver address and TXT lookups",
      dig_unproven and all(any(t in c["argv"] for t in ("NS", "A", "AAAA", "TXT")) and "axfr" not in c["argv"] for c in dig_unproven),
      str([c["argv"] for c in dig_unproven]))
check("DNS proof: the TXT question goes to the nameserver address without recursion",
      any("+norecurse" in c["argv"] and "@" + NS_ADDR in c["argv"] and "TXT" in c["argv"] for c in A.of("dig")))
check("DNS proof: the unproven apex is logged as refused and set to pending", "dns proof unproven.test: REFUSED" in log)
own = {e["apex"]: e for e in json.load(open(os.path.join(A.root, "scope", "ownership.json")))["entries"]}
check("DNS proof: a previously verified apex whose nameserver is now private is refused and no longer verified",
      "dns proof badns.test: REFUSED" in log and own["badns.test"]["state"] != "verified", own["badns.test"]["state"])
check("DNS proof: a name under that apex, arriving through another apex's enumeration, reaches no tool",
      reached(A, "www.badns.test") == [], str(reached(A, "www.badns.test")))
check("DNS proof: the private nameserver address is never asked", not any("@10.0.0.53" in c["argv"] for c in A.of("dig")))
check("DNS proof: example.test was verified at its own nameserver during the run", own["example.test"]["state"] == "verified")
# dnsrecon asks the apex's nameservers itself: it runs only when every nameserver address passes the check again
check("dnsrecon control: example.test reaches dnsrecon", any(argval(c, "-d") == "example.test" for c in A.of("dnsrecon")))
check("dnsrecon control: flip.test passed the DNS proof and reaches subfinder, assetfinder and crt.sh",
      own["flip.test"]["state"] == "verified" and {"subfinder", "assetfinder"} <= set(reached(A, "flip.test"))
      and any("%25.flip.test&" in c["argv"][-1] for c in A.of("curl")), str(reached(A, "flip.test")))
check("dnsrecon: an apex whose nameserver now sits on a private address never reaches dnsrecon",
      not any(argval(c, "-d") == "flip.test" for c in A.of("dnsrecon")) and "dnsrecon" not in reached(A, "flip.test"))
rej = [json.loads(l) for l in open(os.path.join(A.root, "runs", "r-full", "scope_rejected.jsonl")) if l.strip()]
check("dnsrecon: the skipped apex is logged in scope_rejected.jsonl with the nameserver address",
      any(r["what"] == "flip.test" and r["stage"] == "dnsrecon" and FLIP_NS in r["reason"] for r in rej),
      str([r for r in rej if r["what"] == "flip.test"]))
check("dnsrecon: the private nameserver address is never asked", not any("@" + FLIP_NS in c["argv"] for c in A.of("dig")))
# 7. safe profile tags
nuc = A.of("nuclei")
check("7 safe: every nuclei invocation excludes all seven active-only tags",
      nuc and all(set(SEVEN) <= set((argval(c, "-etags") or "").split(",")) for c in nuc), str([argval(c, "-etags") for c in nuc]))
check("7 safe: no nuclei invocation asks for an active-only tag",
      all(not (set(SEVEN) & set((argval(c, "-tags") or "").split(","))) for c in nuc))
check("7 interactsh off in every nuclei invocation", all("-ni" in c["argv"] for c in nuc))
# 8. redirect and rate options (normal profile)
hx = A.of("httpx-toolkit")
check("8 httpx: same-host redirects only, private addresses excluded, normal rates",
      hx and all("-fhr" in c["argv"] and "-follow-redirects" not in c["argv"] and argval(c, "-e") == "private-ips"
                 and argval(c, "-rl") == "200" and argval(c, "-t") == "80" and argval(c, "-timeout") == "8" for c in hx))
ww = A.of("whatweb")
check("8 whatweb: redirects off (--follow-redirect=never), threads and timeouts set",
      ww and all("--follow-redirect=never" in c["argv"] and argval(c, "--max-threads") == "25" and argval(c, "--open-timeout") == "15" for c in ww))
wf = A.of("wafw00f")
check("8 wafw00f: redirects off (-r)", wf and all("-r" in c["argv"] for c in wf))
check("8 nuclei: same-host redirects, local network refused, no update check, rate options",
      nuc and all("-fhr" in c["argv"] and "-lna" in c["argv"] and "-duc" in c["argv"] and argval(c, "-rl") and argval(c, "-c")
                  and argval(c, "-timeout") and argval(c, "-retries") == "1" for c in nuc))
check("8 httpx keeps its own resolvers outside lab mode (no -r)", hx and all("-r" not in c["argv"] for c in hx))
check("8 nuclei keeps its own resolvers outside lab mode: no pass gets -r (control: generic, tech, dns, fp ran; no shim "
      "scenario has a third-party host, so tp never runs here)",
      sorted(os.path.basename(argval(c, "-elog") or "?") for c in nuc) == sorted(f"nuclei_errors_{p}.jsonl" for p in ("generic", "tech", "dns", "fp"))
      and all("-r" not in c["argv"] and "-resolvers" not in c["argv"] for c in nuc),
      str([(argval(c, "-elog"), "-r" in c["argv"]) for c in nuc]))
check("8 dnsx keeps its own resolvers outside lab mode (no -r)", A.of("dnsx") and all("-r" not in c["argv"] for c in A.of("dnsx")))
covH = set(open(os.path.join(A.root, "runs", "r-full", "coverage", "http.txt")).read().split())
check("8 http coverage lists only the hosts httpx answered for (mail.example.test resolves but serves no HTTP)",
      "www.example.test" in covH and "mail.example.test" not in covH and "httpx-toolkit" in reached(A, "mail.example.test"),
      str(sorted(covH)))
check("8 every nuclei pass writes its own error log (-elog nuclei_errors_<pass>.jsonl)",
      nuc and all((argval(c, "-elog") or "") == "nuclei_errors_" + {"nuclei_owned.jsonl": "generic", "nuclei_tech.jsonl": "tech",
                  "nuclei_tp.jsonl": "tp", "nuclei_dns.jsonl": "dns", "nuclei_fp.jsonl": "fp"}.get(argval(c, "-o"), "?") + ".jsonl" for c in nuc),
      str([(argval(c, "-o"), argval(c, "-elog")) for c in nuc]))
covA = {x: set(open(os.path.join(A.root, "runs", "r-full", "coverage", x + ".txt")).read().split()) for x in ("nuclei", "nuclei_dns")}
check("8 nuclei coverage is per pass: the DNS-template pass is recorded apart from the HTTP passes",
      "www.example.test" in covA["nuclei"] and "mail.example.test" in covA["nuclei_dns"] and "mail.example.test" not in covA["nuclei"], str(covA))
gen = [c for c in nuc if argval(c, "-o") == "nuclei_owned.jsonl"]
check("8 nuclei generic pass uses the normal table (-rl 300 -c 50 -bs 50)", gen and argval(gen[0], "-rl") == "300" and argval(gen[0], "-c") == "50")
nm = A.of("nmap")
check("8 nmap: rate options from the table, addresses only", nm and all(argval(c, "--max-rate") == "200" and argval(c, "--max-parallelism") == "32"
      for c in nm))
check("8 sslscan: connect timeout set", A.of("sslscan") and all(any(a.startswith("--connect-timeout=") for a in c["argv"]) for c in A.of("sslscan")))
dx = [c for c in A.of("dnsx") if "-a" in c["argv"]]
check("8 dnsx: threads and retries from the table", dx and argval(dx[0], "-t") == "50" and argval(dx[0], "-retry") == "3")
check("8 AXFR asked of the checked nameserver address, never a name", all(any(a == "@" + NS_ADDR for a in c["argv"]) for c in A.of("dig") if "axfr" in c["argv"]) and any("axfr" in c["argv"] for c in A.of("dig")))
check("8 nameserver names that are not host names (leading - or +) never reach dig, in the DNS proof or the AXFR step",
      not any(a.startswith(("-ohostile", "+hostile")) for c in A.of("dig") for a in c["argv"]),
      str([c["argv"] for c in A.of("dig") if any("hostile" in a for a in c["argv"])])[:400])
rej = [json.loads(l) for l in open(os.path.join(A.root, "runs", "r-full", "scope_rejected.jsonl"))]
check("scope_rejected.jsonl records stage and reason for each rejection", rej and all(r.get("stage") and r.get("reason") for r in rej)
      and {"excluded.example.test", "outside.test"} <= {r["what"] for r in rej})

# CNAME chains: an allowed alias whose chain reaches an excluded name is refused like the excluded name
for n, ip in (("alias.example.test", "94.140.14.70"), ("twostep.example.test", "94.140.14.71")):
    check(f"CNAME {n} reaches dnsx (control: it was resolved)", "dnsx" in reached(A, n))
    check(f"CNAME {n} (chain reaches an excluded name) never reaches an HTTP, TLS, port or nuclei tool",
          reached(A, n, active_tools) == [], str(reached(A, n, active_tools)))
    check(f"CNAME {n}: its address {ip} is never handed to nmap", reached(A, ip, {"nmap"}) == [], str(reached(A, ip)))
check("CNAME: both refusals are logged with the excluded name in the chain",
      any(r["what"] == "alias.example.test" and "CNAME chain reaches excluded.example.test" in r["reason"] for r in rej)
      and any(r["what"] == "twostep.example.test" and "CNAME chain reaches deep.excluded.example.test" in r["reason"] for r in rej),
      str([r for r in rej if "CNAME" in r["reason"]]))
# the hold-back (after phase 5): every live host classed unverified waits for approval; the rest reach active phases
hbA, assetsA = A.run_file("r-full", "held_back.json") or {}, A.assets("r-full")
waitA = sorted(h for h, a in assetsA.items() if a.get("class") == "unverified")
scannedA = sorted(h for h, a in assetsA.items() if a.get("class") in SCANNED_CLASSES)
check("A control: the waiting hosts are the apex, moved.example.test and the two CNAME hosts (no CDN list in this scope)",
      waitA == ["cdn.example.test", "cdnmoved.example.test", "example.test", "moved.example.test"], str(waitA))
check("A held_back.json holds exactly the unverified hosts as not-approved, with their addresses, the scanned count and the domains",
      set(hbA) == {"run_id", "hosts", "addresses", "scanned", "domains"} and hbA["run_id"] == "r-full" and hbA["hosts"] == {h: "not-approved" for h in waitA}
      and hbA["addresses"] == {h: sorted(assetsA[h]["ips"]) for h in waitA} and hbA["scanned"] == len(scannedA) > 0
      and hbA["domains"] == {"scanned": ["example.test", "flip.test"], "pending": ["badns.test", "unproven.test"]}, json.dumps(hbA))
check("A manifest: a full run with its active phases, no approval or inventory record, the hold-back counts",
      man.get("inventory_only") is False and "approval" not in man and "inventory" not in man
      and man.get("held_back") == {"count": len(waitA), "scanned": len(scannedA), "domains": {"scanned": 2, "pending": 2}},
      json.dumps({k: man.get(k) for k in ("inventory_only", "approval", "inventory", "held_back")}))
covA6 = A.coverage("r-full")
check("A no waiting host reaches nmap, sslscan or nuclei, and none is in an active coverage file (nothing on it is marked fixed)",
      all(reached(A, h, ACTIVE) == [] for h in waitA) and not (set(waitA) & set().union(*covA6.values())),
      str({h: reached(A, h, ACTIVE) for h in waitA}) + str(covA6))
check("A control: the waiting hosts that answer HTTP reach httpx and whatweb", all(WEB <= set(reached(A, h)) for h in ("moved.example.test", "cdn.example.test")))
_tlsA = open(os.path.join(A.root, "runs", "r-full", "https_hosts.txt")).read().split()
check("A the TLS list holds no waiting host (only hosts that reach active phases), and the DNS-template gate, which reads every "
      "resolved name, logs the waiting host's refusal with the fixed reason",
      not any(x.split(":")[0] in waitA for x in _tlsA) and "www.example.test:443" in _tlsA
      and any(r["what"] == "moved.example.test" and "(not-approved)" in r["reason"] and r["stage"] == "nuclei-dns" for r in rej),
      str(_tlsA) + str([r for r in rej if "moved.example.test" in r["what"]])[:600])
check("A the hold-back is logged with its counts", f"hosts scanned {len(scannedA)}, waiting for approval {len(waitA)}" in log)

# ================================================================ scenario D: recheck with planted entries
print("== D: recheck with unapproved entries planted in the recheck list")
open(os.path.join(A.root, "scope", "recheck_hosts.txt"), "w").write(
    "www.example.test\nexcluded.example.test\noutside.test\nsub.unproven.test\nplanted.elsewhere.test\n")
D = Run("recheck", recheck_of=A).run("--run-id", "r-recheck", "--recheck", "r-full")
check("D recheck runs (rc 0)", D.rc == 0, D.out[-1500:] + D.recon_log("r-recheck")[-2000:])
check("D control: www.example.test reaches dnsx and httpx", {"dnsx", "httpx-toolkit"} <= set(reached(D, "www.example.test")))
for n in ("excluded.example.test", "outside.test", "planted.elsewhere.test"):
    check(f"4 planted recheck entry {n} reaches no tool", reached(D, n) == [], str(reached(D, n)))
check("4 planted recheck entry sub.unproven.test reaches only dig (the TXT lookup)", set(reached(D, "sub.unproven.test")) <= {"dig"})
# a recheck needs no approval of its own; an approval withdrawn since the full run takes effect at once
open(os.path.join(A.root, "scope", "approved_hosts.txt"), "w").write("")
open(os.path.join(A.root, "scope", "recheck_hosts.txt"), "w").write("www.example.test\nrange.example.test\n")
D2 = Run("recheck-withdrawn", recheck_of=A).run("--run-id", "r-recheck2", "--recheck", "r-full")
hbD2 = D2.run_file("r-recheck2", "held_back.json") or {}
check("D2 a recheck runs with no approval record (rc 0) and re-tests the owned-range host with nuclei",
      D2.rc == 0 and "nuclei" in reached(D2, "range.example.test"), D2.out[-1500:] + D2.recon_log("r-recheck2")[-1500:])
check("D2 a host whose approval was withdrawn waits again: held back, no nmap, sslscan or nuclei",
      hbD2.get("hosts") == {"www.example.test": "not-approved"} and reached(D2, "www.example.test", ACTIVE) == []
      and reached(D2, "8.8.8.8", {"nmap"}) == [] and "httpx-toolkit" in reached(D2, "www.example.test"),
      json.dumps(hbD2) + str(reached(D2, "www.example.test")))

import xml.etree.ElementTree as _ET  # noqa: E402  # nosec B405 -- the shim's own nmap output in this test's run folder
_nmap_in = sorted({a for c in A.of("nmap") for k, v in c["files"].items() if k == argval(c, "-iL") for a in v.split()})
_nmap_xml = os.path.join(A.root, "runs", "r-full", "nmap.xml")
_nmap_out = sorted(h.find("address").get("addr") for h in _ET.parse(_nmap_xml).getroot().findall("host")) if os.path.exists(_nmap_xml) else []  # nosec B314 -- the shim's own nmap output in this test's run folder
check("A nmap.xml holds every host the nmap bursts reported up, once (one burst here)",
      _nmap_in and _nmap_out == _nmap_in and "nmap merged hosts: %d" % len(_nmap_in) in log, f"{_nmap_in} -> {_nmap_out}")
# ================================================================ scenario S: an approved host whose sibling waits
print("== S: a waiting host and an approved host on one address serving one application")
# a.example.test (shorter name, so the old representative) waits for approval; www.example.test is approved by name
SIB = {"enum": ["a.example.test"], "dns": {"a.example.test": {"a": ["8.8.8.8"]}}, "http": ["a.example.test"]}


def groups_of(run, run_id):
    return run.run_file(run_id, "nuclei_groups.json") or {}


S1 = Run("siblings", canned_extra=SIB).run("--run-id", "r-sib")
sas, shb, sgr = S1.assets("r-sib"), S1.run_file("r-sib", "held_back.json") or {}, groups_of(S1, "r-sib")
check("S control: a.example.test waits and www.example.test is approved, on one address, and the run ends 0",
      S1.rc == 0 and sas.get("a.example.test", {}).get("class") == "unverified" and sas.get("www.example.test", {}).get("class") == "owned"
      and sas["a.example.test"]["ips"] == sas["www.example.test"]["ips"] and "a.example.test" in shb.get("hosts", {}),
      S1.out[-800:] + json.dumps(shb))
check("S the approved host is its application's representative and gets the nuclei templates; the waiting sibling gets none",
      "nuclei" in reached(S1, "www.example.test") and reached(S1, "a.example.test", ACTIVE) == []
      and sgr.get("https://www.example.test") == ["https://www.example.test"] and "a.example.test" not in json.dumps(sgr),
      json.dumps(sgr) + str(reached(S1, "a.example.test")))
_scov = S1.coverage("r-sib")
check("S counts: the approved host is in the nuclei coverage and counted scanned, the waiting one in neither",
      "www.example.test" in _scov["nuclei"] and "a.example.test" not in set().union(*_scov.values())
      and S1.manifest("r-sib").get("held_back", {}).get("count") == len(shb.get("hosts", {})) >= 1
      and f"hosts scanned {shb.get('scanned')}, waiting for approval {len(shb.get('hosts', {}))}" in S1.recon_log("r-sib"),
      str(_scov) + json.dumps(S1.manifest("r-sib").get("held_back")))
# a recheck: in the base run both were approved and a.example.test represented the pair; its approval is withdrawn
S2 = Run("siblings-base", approved=("www.example.test", "a.example.test"), canned_extra=SIB).run("--run-id", "r-sibbase")
check("S recheck control: in the base run a.example.test is the representative with www.example.test in its group",
      S2.rc == 0 and groups_of(S2, "r-sibbase").get("https://a.example.test") == ["https://a.example.test", "https://www.example.test"],
      json.dumps(groups_of(S2, "r-sibbase")))
open(os.path.join(S2.root, "scope", "approved_hosts.txt"), "w").write("www.example.test\n")
open(os.path.join(S2.root, "scope", "recheck_hosts.txt"), "w").write("a.example.test\nwww.example.test\n")
S3 = Run("siblings-recheck", recheck_of=S2, canned_extra=SIB).run("--run-id", "r-sibre", "--recheck", "r-sibbase")
check("S recheck: the approved host becomes the representative and gets the nuclei templates; the waiting one gets none",
      S3.rc == 0 and "nuclei" in reached(S3, "www.example.test") and reached(S3, "a.example.test", ACTIVE) == []
      and groups_of(S3, "r-sibre") == {"https://www.example.test": ["https://www.example.test"]}
      and "www.example.test" in S3.coverage("r-sibre")["nuclei"],
      S3.out[-800:] + json.dumps(groups_of(S3, "r-sibre")) + str(reached(S3, "a.example.test")))

# ================================================================ scenario B: nothing authorized yet
print("== B: no approved host and no owned range (rate profile low from the environment)")
B = Run("noapproval", approved=(), owned="").run("--run-id", "r-noappr", env={"SCAN_RATE_PROFILE": "low"})
bman, bhb, bassets = B.manifest("r-noappr"), B.run_file("r-noappr", "held_back.json") or {}, B.assets("r-noappr")
bwait = sorted(h for h, a in bassets.items() if a.get("class") == "unverified")
bpg = json.load(open(os.path.join(B.root, "runs", "r-noappr", "progress.json")))
check("B exits 0 as a full run, not inventory-only: phases 6 to 8 ran (with nothing to scan)",
      B.rc == 0 and bman.get("inventory_only") is False and all(bpg["phases"].get(str(n), [0, 0, 1])[2] == 0 for n in (6, 7, 8)),
      B.out[-1500:] + json.dumps(bpg.get("phases")))
check("B control: the inventory ran: dnsx, httpx and whatweb reached the hosts", {"dnsx"} | WEB <= set(reached(B, "www.example.test")))
check("B every live host is classed unverified and held back as not-approved; none is scanned",
      bwait and not [h for h, a in bassets.items() if a.get("class") in SCANNED_CLASSES]
      and bhb.get("hosts") == {h: "not-approved" for h in bwait} and bhb.get("scanned") == 0, json.dumps(bhb))
check("6 with no host authorized, nmap is never invoked and no host reaches sslscan or nuclei",
      "nmap" not in B.tools() and all(reached(B, h, ACTIVE) == [] for h in bassets), str(B.tools()) + str({h: reached(B, h, ACTIVE) for h in bwait}))
check("B no host is in an active coverage file", not set().union(*B.coverage("r-noappr").values()), str(B.coverage("r-noappr")))
check("8 low profile: httpx at a third of the normal rate", all(argval(c, "-rl") == "66" and argval(c, "-t") == "26" for c in B.of("httpx-toolkit")))
check("B log names the hosts waiting for approval", f"hosts scanned 0, waiting for approval {len(bwait)}" in B.recon_log("r-noappr"))

# ================================================================ scenario C: active via profile.json
print("== C: check profile active from scope/profile.json (environment says safe)")
C = Run("active", profile={"check_profile": "active"}).run("--run-id", "r-active", env={"SCAN_CHECK_PROFILE": "safe", "SCAN_EVIDENCE": "excerpt"})
cn = C.of("nuclei")
check("C runs (rc 0)", C.rc == 0, C.out[-1500:])
check("7 active: no nuclei invocation excludes any of the seven tags",
      cn and all(not (set(SEVEN) & set((argval(c, "-etags") or "").split(","))) for c in cn), str([argval(c, "-etags") for c in cn]))
check("7 active: the generic pass asks for all seven", any(set(SEVEN) <= set((argval(c, "-tags") or "").split(",")) for c in cn))
check("7 active: the excluded-tags file still applies", all("intrusive" in (argval(c, "-etags") or "") for c in cn))
check("C manifest records check_profile active from scope/profile.json",
      C.manifest("r-active").get("check_profile") == "active" and C.manifest("r-active").get("profile_source") == "scope/profile.json")
check("C manifest records SCAN_EVIDENCE=excerpt", C.manifest("r-active").get("evidence") == "excerpt")

# ================================================================ fail closed
print("== F: excluded-tags file missing / empty; classification forced to fail")
for mode in ("missing", "empty"):
    F = Run("tags-" + mode, exclude_tags=mode).run("--run-id", "r-tags")
    check(f"excluded-tags file {mode}: run exits non-zero", F.rc != 0, F.out[-800:])
    check(f"excluded-tags file {mode}: nuclei is never invoked", "nuclei" not in F.tools())
G = Run("classify-fails", classify_fails=True).run("--run-id", "r-cls")
check("classification fails: run exits non-zero", G.rc != 0)
check("classification fails: control, httpx ran before it", "httpx-toolkit" in G.tools())
check("classification fails: no later tool is invoked", not ({"whatweb", "wafw00f", "nmap", "sslscan", "nuclei"} & G.tools()), str(G.tools()))
HB = Run("hold-back-fails", hold_back_unreadable=True).run("--run-id", "r-hb")
hbpg = json.load(open(os.path.join(HB.root, "runs", "r-hb", "progress.json")))
check("hold-back fails (assets.jsonl unreadable): control, phases 1 to 5 ended 0 and the web inventory ran",
      all(hbpg["phases"].get(str(n), [0, 0, 1])[2] == 0 for n in range(1, 6)) and WEB <= HB.tools(), json.dumps(hbpg["phases"]))
check("hold-back fails: the run exits non-zero with the fixed reason and writes no held_back.json",
      HB.rc != 0 and "could not decide which hosts wait for approval" in HB.recon_log("r-hb")
      and "assets.jsonl unreadable" in HB.recon_log("r-hb") and HB.run_file("r-hb", "held_back.json") is None,
      f"rc={HB.rc} " + HB.recon_log("r-hb")[-1200:])
check("hold-back fails: no active tool is invoked, not even for owned-range or approved hosts", not (ACTIVE & HB.tools()), str(HB.tools()))

# a held_back.json that parses but is not the hold-back's shape ("hosts": null) refuses every active phase
HI = Run("hold-back-incomplete", hold_back_incomplete=True).run("--run-id", "r-hi")
hipg = json.load(open(os.path.join(HI.root, "runs", "r-hi", "progress.json")))
check("hold-back incomplete: control, phases 1 to 5 ended 0, the web inventory ran and held_back.json is there with hosts null",
      all(hipg["phases"].get(str(n), [0, 0, 1])[2] == 0 for n in range(1, 6)) and WEB <= HI.tools()
      and (HI.run_file("r-hi", "held_back.json") or {"hosts": 1}).get("hosts", 1) is None, json.dumps(hipg["phases"]))
check("hold-back incomplete: phases 6, 7 and 8 fail and no active tool is invoked, not even for owned-range or approved hosts",
      not (ACTIVE & HI.tools()) and all(hipg["phases"].get(str(n), [0, 0, 0])[2] != 0 for n in (6, 7, 8))
      and "no valid held_back.json for this run" in HI.recon_log("r-hi"), str(HI.tools()) + json.dumps(hipg["phases"]))

# ================================================================ 9. lab mode limits
print("== L: lab mode")
# a lab target is authorized for active phases by the same rule as any host: here, by name in approved_hosts.txt
L = Run("lab", approved=("target.lab.test",))
tf = os.path.join(L.work, "targets.txt"); open(tf, "w").write("target.lab.test\n")
for label, env, cidr in (("without SCAN_LAB=1", {}, "172.30.5.0/24"), ("with a public CIDR", {"SCAN_LAB": "1"}, "8.8.8.0/24"),
                         ("with a CIDR larger than /24", {"SCAN_LAB": "1"}, "172.30.0.0/23")):
    L.run("--run-id", "r-lab", "--targets-file", tf, "--lab-cidr", cidr, env=env)
    check(f"9 lab mode refuses to start {label}", L.rc != 0 and L.calls == [], f"rc={L.rc} tools={L.tools()}")
L.run("--run-id", "r-lab", "--targets-file", tf, "--lab-cidr", "172.30.5.0/24", env={"SCAN_LAB": "1"})
check("lab control: a valid lab run probes the lab target", L.rc == 0 and "httpx-toolkit" in reached(L, "target.lab.test"), L.out[-1500:])
check("lab: no enumeration tool runs", not ({"subfinder", "assetfinder", "curl", "dnsrecon"} & L.tools()))
ns_lab = next((l.split()[1] for l in open("/etc/resolv.conf") if l.split()[:1] == ["nameserver"] and len(l.split()) > 1), None) \
    if os.path.exists("/etc/resolv.conf") else None
check("lab: httpx asks the container's own resolver (-r, as dnsx does in lab mode)",
      L.of("httpx-toolkit") and all(argval(c, "-r") == ns_lab for c in L.of("httpx-toolkit")) if ns_lab
      else all("-r" not in c["argv"] for c in L.of("httpx-toolkit")), f"resolver {ns_lab}: " + str([c["argv"] for c in L.of("httpx-toolkit")]))
lab_nuc = L.of("nuclei")
lab_passes = sorted(os.path.basename(argval(c, "-elog") or "?") for c in lab_nuc)
check("lab: the nuclei passes that run in lab (control: generic, tech, dns, fp; no third-party hosts, so no tp)",
      lab_passes == ["nuclei_errors_dns.jsonl", "nuclei_errors_fp.jsonl", "nuclei_errors_generic.jsonl", "nuclei_errors_tech.jsonl"],
      str(lab_passes))
check("lab: every nuclei pass gets -r with a file holding exactly the container's resolver",
      bool(ns_lab) and lab_nuc and all(argval(c, "-r") and c["files"].get(argval(c, "-r")) == ns_lab + "\n" for c in lab_nuc),
      f"resolver {ns_lab}: " + str([(argval(c, "-r"), c["files"].get(argval(c, "-r") or "")) for c in lab_nuc]))
check("lab: dnsx asks the container's own resolver (-r)",
      L.of("dnsx") and all(argval(c, "-r") == ns_lab for c in L.of("dnsx") if "-a" in c["argv"]), str([c["argv"] for c in L.of("dnsx")]))
check("lab: the manifest records a lab run", (L.manifest("r-lab").get("lab") or {}).get("lab") is True)
check("lab: nuclei does not get -lna (the lab target is private) and still gets -fhr",
      L.of("nuclei") and all("-lna" not in c["argv"] and "-fhr" in c["argv"] for c in L.of("nuclei")))
lab_assets = [json.loads(l) for l in open(os.path.join(L.root, "runs", "r-lab", "assets.jsonl")) if l.strip()] \
    if os.path.exists(os.path.join(L.root, "runs", "r-lab", "assets.jsonl")) else []
check("lab: the lab target is classified (it stands as its own apex) and reaches nuclei",
      any(a.get("hostname") == "target.lab.test" for a in lab_assets) and "nuclei" in reached(L, "target.lab.test"),
      str([(a.get("hostname"), a.get("class")) for a in lab_assets]) + " " + str(reached(L, "target.lab.test")))
L0 = Run("lab-wait", approved=())
tf0 = os.path.join(L0.work, "targets.txt"); open(tf0, "w").write("target.lab.test\n")
L0.run("--run-id", "r-lab0", "--targets-file", tf0, "--lab-cidr", "172.30.5.0/24", env={"SCAN_LAB": "1"})
check("lab: a lab target nobody approved waits like any host: held back, probed by httpx, no nmap, sslscan or nuclei",
      L0.rc == 0 and (L0.run_file("r-lab0", "held_back.json") or {}).get("hosts") == {"target.lab.test": "not-approved"}
      and "httpx-toolkit" in reached(L0, "target.lab.test") and reached(L0, "target.lab.test", ACTIVE) == [],
      f"rc={L0.rc} {L0.run_file('r-lab0', 'held_back.json')} {reached(L0, 'target.lab.test')}")

# ================================================================ P: a verified domain added to the scope
print("== P: a verified domain added to the scope: its owned-range host is scanned in the same run, no other approval")
P2 = Run("added", extra_domains=("added.test",)).run("--run-id", "r-added")
hb2 = P2.run_file("r-added", "held_back.json") or {}
own2 = {e["apex"]: e for e in json.load(open(os.path.join(P2.root, "scope", "ownership.json")))["entries"]}
check("P2 the added domain passed the DNS proof this run (control)", own2["added.test"]["state"] == "verified")
check("P2 the full run runs its active phases (rc 0, not inventory-only)",
      P2.rc == 0 and P2.manifest("r-added").get("inventory_only") is False, P2.out[-1500:])
check("P2 the added domain's owned-range host reaches nmap (by address), sslscan and nuclei",
      reached(P2, "94.140.14.90", {"nmap"}) == ["nmap"] and {"sslscan", "nuclei"} <= set(reached(P2, "www.added.test")),
      str(reached(P2, "www.added.test")))
check("P2 held_back.json holds no host of the added domain and counts it among the scanned domains",
      not [h for h in hb2.get("hosts", {}) if h.endswith("added.test")]
      and hb2.get("domains") == {"scanned": ["added.test", "example.test", "flip.test"], "pending": ["badns.test", "unproven.test"]},
      json.dumps(hb2))
check("P2 the added domain's host is in the active coverage files", "www.added.test" in P2.coverage("r-added")["nuclei"])

# ================================================================ N: an approved host behind a CDN keeps its class
print("== N: CDN-fronted by CNAME: approved by name or not, never a port scan, never held back")
N = Run("cdn", scope_files={"cdn_cnames.txt": "edge-cdn.test\nother-cdn.test\n"},
        approved=("www.example.test", "cdn.example.test")).run("--run-id", "r-cdn")
nassets, hbn = N.assets("r-cdn"), (N.run_file("r-cdn", "held_back.json") or {}).get("hosts")
check("N runs (rc 0, not inventory-only)", N.rc == 0 and N.manifest("r-cdn").get("inventory_only") is False, N.out[-1500:])
check("N an approved host whose CNAME is under a CDN suffix stays cdn_fronted (classed by the suffix)",
      nassets.get("cdn.example.test", {}).get("class") == "cdn_fronted"
      and nassets["cdn.example.test"].get("via_cname") == "edge-cdn.test", json.dumps(nassets.get("cdn.example.test")))
check("N the approved CDN host reaches nuclei and its edge address never reaches nmap",
      "nuclei" in reached(N, "cdn.example.test") and reached(N, "1.1.1.1", {"nmap"}) == [] and reached(N, "cdn.example.test", {"nmap"}) == [],
      str(reached(N, "cdn.example.test")))
check("N a CDN host nobody approved is not held back: it reaches nuclei, never nmap",
      nassets.get("cdnmoved.example.test", {}).get("class") == "cdn_fronted" and "nuclei" in reached(N, "cdnmoved.example.test")
      and reached(N, "1.0.0.2", {"nmap"}) == [], str(reached(N, "cdnmoved.example.test")))
check("N held_back.json holds back exactly the unverified hosts", hbn == {"example.test": "not-approved", "moved.example.test": "not-approved"},
      str(hbn))

# ================================================================ V: a version-watch job through the runner
print("== V: a version-watch job: this job's DNS proof, the name gate, CNAME exclusions, one GET / per scheme per host")
sys.path.insert(0, SRC)
import runner as RUN  # noqa: E402
V = Run("vw")
# every V name resolves inside the shim container (run_shim_tests.sh --add-host), so a name that slipped past a gate
# would reach curl: the "never" checks below are not vacuous
VW_HOSTS = {"vw.example.test": "94.140.14.91",                 # allowed: example.test passes the proof in this job
            "vwalias.example.test": "94.140.14.92",            # CNAME -> excluded.example.test
            "vwtwo.example.test": "94.140.14.93",              # CNAME -> hop.example.test -> deep.excluded.example.test
            "vwx.excluded.example.test": "94.140.14.94",       # excluded by name
            "www.unproven.test": "94.140.14.95"}               # unproven.test: "verified" on disk, fails the proof now
vc = json.load(open(V.canned))
vc["dns"].update({"vw.example.test": {"a": ["94.140.14.91"]},
                  "vwalias.example.test": {"a": ["94.140.14.92"], "cname": ["excluded.example.test"]},
                  "vwtwo.example.test": {"a": ["94.140.14.93"], "cname": ["hop.example.test", "deep.excluded.example.test"]}})
vc["vw_http"] = {h: "HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\nX-Powered-By: PHP/8.1.2\r\n\r\n" for h in VW_HOSTS}
json.dump(vc, open(V.canned, "w"))
own_v = json.load(open(os.path.join(V.root, "scope", "ownership.json")))
for e in own_v["entries"]:
    if e["apex"] == "unproven.test":       # a stale "verified" from an earlier check: only this job's proof may count
        e["state"], e["verified_at"] = "verified", "2030-01-01T00:00:00Z"
json.dump(own_v, open(os.path.join(V.root, "scope", "ownership.json"), "w"))
vbin = os.path.join(V.work, "bin"); os.makedirs(vbin)
for t in os.listdir(SHIM_BIN):     # the runner gives its steps a clean environment: these wrappers carry the shim's
    with open(os.path.join(vbin, t), "w") as fh:
        fh.write(f'#!/bin/sh\nSHIM_LOG={V.log} SHIM_CANNED={V.canned} exec python3 -B {os.path.join(SRC, "tests", "shim", "shim.py")} {t} "$@"\n')
    os.chmod(os.path.join(vbin, t), 0o755)  # nosec B103 -- test stand-in tools must be executable inside the throwaway shim container
vjobs, vpub = os.path.join(V.work, "jobs"), os.path.join(V.work, "pub")
os.makedirs(vjobs)
vlog = []
vrun = RUN.Runner(V.root, vjobs, vpub, app=os.path.join(SRC), log=vlog.append, trace=vlog.append,
                  tool_path=vbin + ":" + os.environ["PATH"])
vstmt = "I own this domain and the systems it points to."
watch_hosts = sorted(VW_HOSTS)
json.dump({"schema": "momus-job-v1", "id": "vw-1", "created_at": JOB_TIME, "type": "version-watch", "scope": {
    "domains": ["example.test", "unproven.test"], "exclude": ["excluded.example.test"],
    "ownership": [{"apex": a, "statement": vstmt, "attested_by": "Test Owner", "attested_at": "2030-01-01T00:00:00Z"}
                  for a in ("example.test", "unproven.test")]},
    "options": {"watches": [
        {"id": "php-example", "name": "PHP example", "product": "php", "cves": ["CVE-2099-10001"],
         "floors": {"8.2": 35, "8.3": 36, "8.4": 27, "8.5": 12}, "hosts": watch_hosts},
        {"id": "nginx-example", "name": "nginx example", "product": "nginx", "cves": ["CVE-2099-10003"],
         "floors": {"1.24": 0, "1.26": 0}, "hosts": watch_hosts}]}}, open(os.path.join(vjobs, "vw-1.json"), "w"))
vrun.step()
V.calls = [json.loads(l) for l in open(os.path.join(V.log, "calls.jsonl")) if l.strip()] if os.path.exists(os.path.join(V.log, "calls.jsonl")) else []
vst = json.load(open(os.path.join(vpub, "status", "vw-1.json")))
vdocs = {}
for w in ("php-example", "nginx-example"):
    p_ = os.path.join(vpub, "version-watch", w, "latest.json")
    vdocs[w] = json.load(open(p_)) if os.path.exists(p_) else {}
vrows = {w: {h["hostname"]: h for h in d.get("hosts", [])} for w, d in vdocs.items()}
curls = V.of("curl")
check("V the job ends done, with the DNS proof step and the version-watch step", vst.get("state") == "done"
      and set(vst.get("exit_codes", {})) == {"dns_proof", "version_watch"}, json.dumps(vst) + " | ".join(vlog)[-600:])
check("V control: this job re-checked the DNS proof at the nameservers (dig TXT)",
      any("+norecurse" in c["argv"] and "TXT" in c["argv"] for c in V.of("dig")), str([c["argv"] for c in V.of("dig")])[:400])
check("V control: the allowed host was probed and fails both watches (PHP 8.1.2, nginx 1.18.0)",
      vrows["php-example"].get("vw.example.test", {}).get("verdict") == "FAIL"
      and vrows["nginx-example"].get("vw.example.test", {}).get("version") == "1.18.0"
      and vrows["nginx-example"]["vw.example.test"]["verdict"] == "FAIL", json.dumps(vdocs)[:800])
check("V one request set per host: two watches on vw.example.test, exactly one GET / per scheme",
      sorted(c["argv"][-1] for c in curls) == ["http://vw.example.test/", "https://vw.example.test/"],
      str([c["argv"] for c in curls]))
check("V every curl call is a plain GET / of headers only, pinned to the checked address",
      curls and all(c["argv"][-1].endswith("://vw.example.test/") and "--resolve" in c["argv"] and "-o" in c["argv"]
                    and not {"-X", "-d", "--data", "-I", "-T", "-F"} & set(c["argv"]) for c in curls), str([c["argv"] for c in curls]))
check("V no scan tool runs: only dig (the DNS proof and the CNAME lookups) and the one fetch (curl)",
      V.tools() == {"dig", "curl"}, str(V.tools()))
never = ["vwx.excluded.example.test", "www.unproven.test", "excluded.example.test", "deep.excluded.example.test"]
check("V excluded names and names under a domain that failed this job's proof appear in no command at all",
      all(reached(V, n) == [] for n in never), str({n: reached(V, n) for n in never}))
alias_calls = {n: [[c["tool"]] + c["argv"] for c in V.calls if n in text_of(c)] for n in ("vwalias.example.test", "vwtwo.example.test")}
check("V names behind an excluded CNAME appear only in their own CNAME lookup (dig +answer A, the local resolver), never in curl",
      all(cs and all(a[0] == "dig" and "+answer" in a and not any(x.startswith("@") for x in a) for a in cs) for cs in alias_calls.values()),
      str(alias_calls))
vasked = {c["argv"][-2] for c in V.of("dig") if "+answer" in c["argv"] and c["argv"][-1] == "A"
          and not any(a.startswith("@") for a in c["argv"])}     # the CNAME lookups (local resolver), not the proof's TXT
check("V control: the CNAME chain of every watch host that passed the proof and the name gate was looked up",
      vasked == {"vw.example.test", "vwalias.example.test", "vwtwo.example.test"}, str(vasked))
vwlog = open(os.path.join(V.root, "runs", "vw-1", "runner-version-watch.log"), errors="replace").read()
check("V both CNAME refusals are logged with the excluded name in the chain",
      "vwalias.example.test (CNAME chain reaches excluded.example.test" in vwlog
      and "vwtwo.example.test (CNAME chain reaches deep.excluded.example.test" in vwlog, vwlog[-800:])
check("V the host under the failed domain is reported UNREACHABLE (not probed); the excluded ones are not in the result",
      vrows["php-example"].get("www.unproven.test", {}).get("reason", "").endswith("(not probed: its domain did not pass the DNS proof in this job)")
      and not {"vwalias.example.test", "vwtwo.example.test", "vwx.excluded.example.test"} & set(vrows["php-example"]),
      json.dumps(vrows["php-example"])[:800])
check("V the published files are exactly the two watches' dated file and latest.json",
      sorted(os.path.relpath(os.path.join(d, f), os.path.join(vpub, "version-watch")) for d, _, fs in os.walk(os.path.join(vpub, "version-watch")) for f in fs)
      == sorted(f"{w}/{n}" for w in ("nginx-example", "php-example") for n in (vdocs["php-example"].get("date", "?") + ".json", "latest.json")))

# ================================================================ R: a job carrying an inventory approval is rejected
print("== R: a full job whose scope carries an approval field (any value) is rejected before anything runs")
sys.path.insert(0, SRC)
import runner as RUN  # noqa: E402
Rx = Run("reject")
rjobs, rpub = os.path.join(Rx.work, "jobs"), os.path.join(Rx.work, "pub")
os.makedirs(rjobs)
rlog2 = []
rrun = RUN.Runner(Rx.root, rjobs, rpub, app=os.path.join(SRC), log=rlog2.append, trace=rlog2.append)
for rid, appr in (("full-r1", {"approved_at": "2030-01-02T00:00:00Z", "inventory_run": "inv-0", "approved_by": "Test Owner"}),
                  ("full-r2", None)):
    json.dump({"schema": "momus-job-v1", "id": rid, "created_at": JOB_TIME, "type": "full", "scope": {
        "domains": ["example.test", "flip.test"], "approved_hosts": ["www.example.test"],
        "ownership": [{"apex": a, "statement": "I own this domain and the systems it points to.", "attested_by": "Test Owner",
                       "attested_at": "2030-01-01T00:00:00Z"} for a in ("example.test", "flip.test")],
        "approval": appr}}, open(os.path.join(rjobs, f"{rid}.json"), "w"))
    rrun.step()
    rst = json.load(open(os.path.join(rpub, "status", f"{rid}.json")))
    check(f"R {rid}: the job is rejected with the fixed reason (approval {'null' if appr is None else 'record'})",
          rst.get("state") == "rejected" and rst.get("reason") == "scope: unknown field 'approval'", json.dumps(rst))
    check(f"R {rid}: nothing ran (no tool call, no run folder)", not os.path.exists(os.path.join(Rx.log, "calls.jsonl"))
          and not os.path.exists(os.path.join(Rx.root, "runs", rid)))

# ================================================================ S: scope-sync runs the DNS proof check and no scan tool
print("== S: a scope-sync job through the runner")
Sx = Run("sync")
sbin = os.path.join(Sx.work, "bin"); os.makedirs(sbin)
for t in os.listdir(SHIM_BIN):     # the runner gives its steps a clean environment: these wrappers carry the shim's
    with open(os.path.join(sbin, t), "w") as fh:
        fh.write(f'#!/bin/sh\nSHIM_LOG={Sx.log} SHIM_CANNED={Sx.canned} exec python3 -B {os.path.join(SRC, "tests", "shim", "shim.py")} {t} "$@"\n')
    os.chmod(os.path.join(sbin, t), 0o755)  # nosec B103 -- test stand-in tools must be executable inside the throwaway shim container
jobs, pub = os.path.join(Sx.work, "jobs"), os.path.join(Sx.work, "pub")
os.makedirs(jobs)
rlog = []
runner = RUN.Runner(Sx.root, jobs, pub, app=os.path.join(SRC), log=rlog.append, trace=rlog.append,
                    tool_path=sbin + ":" + os.environ["PATH"])
stmt = "I own this domain and the systems it points to."
json.dump({"schema": "momus-job-v1", "id": "sync-1", "created_at": JOB_TIME, "type": "scope-sync", "scope": {
    "domains": ["example.test", "unproven.test"],
    "ownership": [{"apex": a, "statement": stmt, "attested_by": "Test Owner", "attested_at": "2030-01-01T00:00:00Z"}
                  for a in ("example.test", "unproven.test")]}}, open(os.path.join(jobs, "sync-1.json"), "w"))
runner.step()
Sx.calls = [json.loads(l) for l in open(os.path.join(Sx.log, "calls.jsonl")) if l.strip()] if os.path.exists(os.path.join(Sx.log, "calls.jsonl")) else []
st = json.load(open(os.path.join(pub, "status", "sync-1.json")))
check("S scope-sync ends done", st.get("state") == "done", json.dumps(st) + " " + " | ".join(rlog)[-800:])
check("S control: the DNS proof check asked dig for the TXT record at the nameserver address",
      any("+norecurse" in c["argv"] and "TXT" in c["argv"] for c in Sx.of("dig")), str([c["argv"] for c in Sx.calls])[:500])
check("S scope-sync invokes no scan tool (dig only)", Sx.tools() == {"dig"}, str(Sx.tools()))
ss = json.load(open(os.path.join(pub, "scope_status.json")))["domains"]
check("S scope_status.json publishes the exact record the check expects (derived token)",
      ss["example.test"]["txt_name"] == "_scan-verify.example.test"
      and ss["example.test"]["txt_value"] == "scan-verify=" + S.derive_token(runner.secret, "example.test"))
check("S the domain whose record matches is verified; the one publishing another domain's token is not",
      ss["example.test"]["state"] == "verified" and ss["unproven.test"]["state"] == "pending"
      and ss["unproven.test"]["last_result"] == "mismatch", json.dumps(ss)[:600])
secret_hex = open(os.path.join(Sx.root, "state", S.SECRET_FILE)).read().strip()
leaked = [os.path.join(d, f) for d, _, fs in os.walk(pub) for f in fs if secret_hex in open(os.path.join(d, f), errors="ignore").read()]
check("S the install secret is in no published file", leaked == [] and not os.path.exists(os.path.join(pub, S.SECRET_FILE)), str(leaked))

# ================================================================ W: the seeder's host list is untrusted input
print("== W: seed names from the seeder's volume: only host names, only through the name gate")
DNS["seed.example.test"] = {"a": ["94.140.14.95"]}                 # a name only the seed knows: the positive control
DNS["seedx.excluded.example.test"] = {"a": ["94.140.14.96"]}       # would resolve if it slipped past the gate
DNS["seed.outside-scope.test"] = {"a": ["94.140.14.97"]}
PWN = "/tmp/shim-seed-pwned"  # nosec B108 -- a marker path inside the throwaway shim container: it must never be created
SEED_HOSTILE = ["seed.example.test", "seedx.excluded.example.test", "seed.outside-scope.test",
                "x$(touch${IFS}" + PWN + ").example.test", "a;touch " + PWN + ".example.test", "`touch " + PWN + "`.example.test",
                "-oseedopt.example.test", "94.140.14.98", "2001:db8::98", "SEEDUPPER.example.test"]
W_DROPPED = ["seedx.excluded.example.test", "seed.outside-scope.test", "94.140.14.98", "2001:db8::98", "seedopt.example.test",
             "seedupper.example.test", "SEEDUPPER.example.test"]


def seed_run(label, setup):
    r = Run(label)
    json.dump({**json.load(open(r.canned)), "dns": DNS}, open(r.canned, "w"))
    sdir = os.path.join(r.work, "seed")
    os.makedirs(sdir)
    setup(sdir, r.work)
    return r.run("--run-id", f"r-{label}", env={"SCAN_SEED_DIR": sdir})


def hostile(sdir, work):
    open(os.path.join(sdir, "seed_hosts.txt"), "w").write("\n".join(SEED_HOSTILE) + "\n")


W = seed_run("seed", hostile)
check("W runs to completion (rc 0)", W.rc == 0, W.out[-1500:] + W.recon_log("r-seed")[-2000:])
check("W control: the seed-only name seed.example.test reaches dnsx", reached(W, "seed.example.test", {"dnsx"}) == ["dnsx"],
      str(reached(W, "seed.example.test")))
for tok in W_DROPPED:
    check(f"W seed line {tok!r} reaches no tool", reached(W, tok) == [], str(reached(W, tok)))
check("W no seed line with shell characters reaches any tool's arguments, input or files",
      not any(x in text_of(c) for c in W.calls for x in ("$(", "${IFS}", ";touch", "`touch", "touch ", "seedopt")),
      str([c["tool"] for c in W.calls if "touch" in text_of(c)]))
check("W nothing in a seed line was executed", not os.path.exists(PWN))
wm = W.manifest("r-seed").get("seed") or {}
check("W manifest: lines read, host names kept, names that passed the gate",
      wm == {"status": "read", "lines": len(SEED_HOSTILE), "read": 3, "passed_gate": 1}, json.dumps(wm))


def oversize(sdir, work):
    with open(os.path.join(sdir, "seed_hosts.txt"), "w") as fh:
        fh.write("seedbig.example.test\n")
        fh.write("a" * (17 << 20))


def symlinked(sdir, work):
    target = os.path.join(work, "elsewhere.txt")
    open(target, "w").write("seedlink.example.test\n")
    os.symlink(target, os.path.join(sdir, "seed_hosts.txt"))


for label, setup, tok, reason in (("seedbig", oversize, "seedbig.example.test", "over the size limit"),
                                  ("seedlink", symlinked, "seedlink.example.test", "symlink")):
    DNS[tok] = {"a": ["94.140.14.94"]}
    X = seed_run(label, setup)
    check(f"W {label}: the run goes on with passive enumeration (rc 0)", X.rc == 0, X.out[-1500:])
    check(f"W {label}: control: passive names still reach dnsx", reached(X, "www.example.test", {"dnsx"}) == ["dnsx"])
    check(f"W {label}: the file is skipped with a fixed reason and none of it reaches a tool",
          reached(X, tok) == [] and reason in X.recon_log(f"r-{label}"), str(reached(X, tok)))
    xm = X.manifest(f"r-{label}").get("seed") or {}
    check(f"W {label}: manifest records the skip", xm == {"status": "skipped", "lines": 0, "read": 0, "passed_gate": 0}, json.dumps(xm))
check("W a run with no seed folder records nothing read", (A.manifest("r-full").get("seed") or {}).get("status") == "absent",
      json.dumps(A.manifest("r-full").get("seed")))

# ================================================================ K: a cve-check job's refusals send nothing to any host
print("== K: recon.sh --cve-check: every refusal ends the run before any request reaches a host")
import sqlite3  # noqa: E402
import template_index as TIX  # noqa: E402
KTPL = tempfile.mkdtemp(prefix="shim-cve-templates-")
os.makedirs(os.path.join(KTPL, "http", "cves"))
with open(os.path.join(KTPL, "http", "cves", "CVE-2099-0101.yaml"), "w") as fh:
    fh.write("id: CVE-2099-0101\ninfo:\n  name: shim check\n  severity: high\n  tags: cve,detect\n"
             "  classification:\n    cve-id: CVE-2099-0101\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/\"\n")
TIX.write_index(KTPL, TIX.build(KTPL))
KTPL_FILE = os.path.realpath(os.path.join(KTPL, "http", "cves", "CVE-2099-0101.yaml"))


KURLS = ("www.example.test", "mixed.example.test", "alias.example.test", "moved.example.test", "www.badns.test")


def kcase(label, hosts, cves=("CVE-2099-0101",), approved=APPROVED, classes=None, urls=KURLS, scope_files=None):
    k = Run(f"cve-{label}", approved=approved, scope_files=scope_files)
    os.makedirs(os.path.join(k.root, "data"))
    db = sqlite3.connect(os.path.join(k.root, "data", "scan.sqlite"))
    db.executescript("CREATE TABLE runs(seq INTEGER PRIMARY KEY, run_id TEXT, kind TEXT, snapshot INTEGER);"
                     "CREATE TABLE asset_observations(run_id TEXT, hostname TEXT, class TEXT);"
                     "CREATE TABLE endpoints(run_id TEXT, url TEXT, hostname TEXT);"
                     "INSERT INTO runs(run_id, kind, snapshot) VALUES('full-0', 'full', 1);")
    for h in DNS:
        db.execute("INSERT INTO asset_observations VALUES('full-0', ?, ?)", (h, (classes or {}).get(h, "owned")))
    for h in urls:
        db.execute("INSERT INTO endpoints VALUES('full-0', ?, ?)", (f"https://{h}", h))
    db.commit()
    db.close()
    jf = os.path.join(k.work, "cve_job.json")
    json.dump({"cves": list(cves), "hosts": sorted(hosts)}, open(jf, "w"))
    k.run("--run-id", f"r-cve-{label}", "--cve-check", jf, env={"SCAN_NUCLEI_TEMPLATES": KTPL})
    rp = os.path.join(k.root, "runs", f"r-cve-{label}", "cve_check_result.json")
    k.result = json.load(open(rp)) if os.path.exists(rp) else {}
    return k


K = kcase("ok", ["www.example.test", "range.example.test"])
check("K a targeted check of in-scope hosts runs to completion (rc 0)", K.rc == 0, K.out[-1500:] + K.recon_log("r-cve-ok")[-2500:])
kn = K.of("nuclei")
check("K nuclei runs once, with only the indexed template named by -t, -pt http, -lna, and no automatic selection",
      len(kn) == 1 and [a for i, a in enumerate(kn[0]["argv"]) if i and kn[0]["argv"][i - 1] == "-t"] == [KTPL_FILE]
      and argval(kn[0], "-pt") == "http" and "-lna" in kn[0]["argv"]
      and not {"-as", "-tags", "-id", "-tl", "-u"} & set(kn[0]["argv"]), str([c["argv"] for c in kn])[:900])
check("K the run's rate profile (normal: the technology pass numbers) and the excluded tags apply",
      kn and argval(kn[0], "-rl") == "150" and argval(kn[0], "-c") == "25" and "intrusive" in (argval(kn[0], "-etags") or "")
      and all(t in (argval(kn[0], "-etags") or "") for t in SEVEN), str(kn[0]["argv"] if kn else ""))
check("K the only targets are the URLs the snapshot holds for those hosts (a host without one is not probed)",
      kn and list(kn[0]["files"].get(os.path.join(K.root, "runs", "r-cve-ok", argval(kn[0], "-l")),
                                     kn[0]["files"].get(argval(kn[0], "-l"), "x")).split()) == ["https://www.example.test"],
      json.dumps(kn[0]["files"] if kn else {})[:600])
check("K no discovery, port scan, TLS scan or web probe: dig, dnsx and nuclei only", K.tools() <= {"dig", "dnsx", "nuclei"}, str(K.tools()))
check("K the result names each host's outcome in fixed words",
      K.result.get("hosts") == [{"host": "range.example.test", "outcome": "no known endpoint"},
                                {"host": "www.example.test", "outcome": "not observed"}], json.dumps(K.result))
check("K the manifest marks the run as a cve-check", K.manifest("r-cve-ok").get("cve_check") is True
      and K.manifest("r-cve-ok").get("nuclei_passes") == "cve", json.dumps(K.manifest("r-cve-ok"))[:300])

for label, hosts, extra, code, before_lookup in (
        ("scope", ["www.example.test", "outside.test"], {}, "host-scope", True),
        ("excluded", ["excluded.example.test"], {}, "host-scope", True),
        ("proof", ["www.example.test", "sub.unproven.test"], {}, "dns-proof", True),
        ("private", ["www.example.test", "mixed.example.test"], {}, "host-gate", False),
        ("alias", ["alias.example.test"], {}, "host-gate", False),
        ("held", ["www.example.test", "moved.example.test"], {"classes": {"moved.example.test": "unverified"}}, "held-back", False),
        ("index", ["www.example.test"], {"cves": ("CVE-2099-0999",)}, "cve-not-in-index", False),
        # the class a full run would give the host now, from this job's lookup: its CNAME is a third-party provider's
        ("class", ["www.example.test", "cdn.example.test"], {"scope_files": {"third_party_cnames.txt": "edge-cdn.test\n"}}, "host-class", False),
        # cdn_fronted in the snapshot, but this job sees no CDN CNAME (no CDN list here) and nobody approved it: it waits
        ("cdnwait", ["www.example.test", "cdn.example.test"], {"classes": {"cdn.example.test": "cdn_fronted"}}, "held-back", False)):
    X = kcase(label, hosts, **extra)
    check(f"K {label}: refused whole with code {code} (exit 3)", X.rc == 3 and X.result == {"refused": code},
          f"rc {X.rc} {X.result} " + X.recon_log(f"r-cve-{label}")[-1500:])
    check(f"K {label}: no request reached any host (no nuclei, httpx, nmap or sslscan call)",
          not X.tools() & {"nuclei", "httpx-toolkit", "nmap", "sslscan", "whatweb", "wafw00f", "curl"}, str(X.tools()))
    check(f"K {label} control: the DNS proof was checked with dig first", bool(X.of("dig")), str(X.tools()))
    if before_lookup:
        check(f"K {label}: refused before any lookup of the hosts (no dnsx call)", not X.of("dnsx"), str(X.tools()))
    for h in hosts:
        if h != "www.example.test":
            check(f"K {label}: {h} reached no tool but the resolver lookup", set(reached(X, h)) <= {"dnsx"}, str(reached(X, h)))

# a host the snapshot classed unverified is checked once an admin approves it; an owned-range host needs no approval
Ka = kcase("approved-later", ["www.example.test", "moved.example.test"], classes={"moved.example.test": "unverified"},
           approved=("www.example.test", "moved.example.test"))
kan = Ka.of("nuclei")
check("K approved-later: the host approved since the snapshot is checked (rc 0; its snapshot URL is a nuclei target)",
      Ka.rc == 0 and len(kan) == 1 and ("https", "moved.example.test") in url_targets(kan[0]), f"rc {Ka.rc} {Ka.result} " + Ka.recon_log("r-cve-approved-later")[-1200:])
Kn = kcase("no-approval", ["range.example.test"], approved=(), urls=("range.example.test",))
knn = Kn.of("nuclei")
check("K no-approval: an owned-range host is checked with no approved host at all (rc 0, one nuclei call on its URL)",
      Kn.rc == 0 and len(knn) == 1 and ("https", "range.example.test") in url_targets(knn[0]), f"rc {Kn.rc} {Kn.result} " + Kn.recon_log("r-cve-no-approval")[-1200:])

# ================================================================ ST: the stack pass of a full run
print("== ST: the stack pass: templates chosen per host from the components detected on it")
STPL = tempfile.mkdtemp(prefix="shim-stack-templates-")


def stpl(name, product, severity="high", tags="cve", cve="CVE-2099-0201"):
    v, p = product.split(":")
    path = os.path.join(STPL, "http", "cves", name + ".yaml")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(f"id: {name}\ninfo:\n  name: shim\n  severity: {severity}\n  tags: {tags}\n  classification:\n"
                 f"    cve-id: {cve}\n    cpe: cpe:2.3:a:{v}:{p}:*:*:*:*:*:*:*:*\nhttp:\n  - method: GET\n    path:\n      - \"{{{{BaseURL}}}}/\"\n")
    return os.path.realpath(path)


S_RUN = stpl("nginx-high", "f5:nginx")
S_SKIP = [stpl("nginx-rce", "f5:nginx", tags="cve,rce"), stpl("nginx-low", "f5:nginx", severity="low", cve="CVE-2099-0202"),
          stpl("nginx-dos", "f5:nginx", tags="cve,dos"), stpl("php-high", "php:php")]
prods = {}
six = TIX.build(STPL, products=prods)
TIX.write_index(STPL, six)
TIX.write_products(STPL, six, prods)
Srun = Run("stack")
c = json.load(open(Srun.canned))
c["server"] = {"www.example.test": "nginx/1.25.3", "range.example.test": "Tidewater-web/1.4.2"}
json.dump(c, open(Srun.canned, "w"))
Srun.run("--run-id", "r-stack", env={"SCAN_NUCLEI_TEMPLATES": STPL})
check("ST runs to completion (rc 0)", Srun.rc == 0, Srun.out[-1500:] + Srun.recon_log("r-stack")[-2500:])
sc = [c for c in Srun.of("nuclei") if (argval(c, "-o") or "").startswith("stack_calls/")]
check("ST one stack call, naming only the selected template file by -t, with -pt http and no automatic selection",
      len(sc) == 1 and [a for i, a in enumerate(sc[0]["argv"]) if i and sc[0]["argv"][i - 1] == "-t"] == [S_RUN]
      and argval(sc[0], "-pt") == "http" and not {"-as", "-tags", "-id", "-tl", "-u", "-severity"} & set(sc[0]["argv"]),
      str([c["argv"] for c in sc])[:900])
check("ST the safe profile and the excluded tags hold, with the technology pass's rates (normal: -rl 150 -c 25 -bs 25)",
      sc and all(t in (argval(sc[0], "-etags") or "").split(",") for t in SEVEN + ["intrusive", "dos"])
      and (argval(sc[0], "-rl"), argval(sc[0], "-c"), argval(sc[0], "-bs")) == ("150", "25", "25")
      and "-lna" in sc[0]["argv"] and "-fhr" in sc[0]["argv"] and "-duc" in sc[0]["argv"], str(sc[0]["argv"] if sc else ""))
targets = (sc[0]["files"].get(argval(sc[0], "-l"), sc[0]["files"].get(os.path.join(Srun.root, "runs", "r-stack", argval(sc[0], "-l")), ""))
           if sc else "").split()
check("ST only the host whose component is mapped is a target (range.example.test reports an unmapped server)",
      targets == ["https://www.example.test"], str(targets))
for h in ("range.example.test", "excluded.example.test", "mixed.example.test", "moved.example.test"):
    check(f"ST {h} is never handed to the stack call", h not in text_of(sc[0]) if sc else False)
sres = json.load(open(os.path.join(Srun.root, "runs", "r-stack", "stack_result.json")))
smf = Srun.manifest("r-stack").get("stack") or {}
check("ST the call is complete (exit 0, every template loaded) and the manifest records the pass, its caps, and no cut list",
      [c["complete"] for c in sres["calls"]] == [True] and smf.get("calls") == 1 and smf.get("calls_complete") == 1
      and smf.get("template_files") == 1 and smf.get("template_cap") == 100 and smf.get("call_cap") == 20
      and smf.get("hosts_cut_by_template_cap") == 0 and smf.get("hosts_dropped_by_call_cap") == 0, json.dumps(smf))
spg = json.load(open(os.path.join(Srun.root, "runs", "r-stack", "progress.json")))
check("ST progress.json counts the stack pass among the template passes", spg["counts"]["passes_total"] == 6 == spg["counts"]["passes_done"],
      json.dumps(spg["counts"]))
check("ST control: the same run's technology pass ran as before (-as)", any("-as" in c["argv"] for c in Srun.of("nuclei")))

# ================================================================ X: a cancelled step ends with every tool it started
print("== X: the runner's cancel stops recon.sh and every tool it started, also one under timeout (its own process group)")
import threading, time  # noqa: E402
sys.path.insert(0, SRC)
import runner as RUN  # noqa: E402


def gone(pid):
    try:
        st = open(f"/proc/{pid}/stat", "rb").read()
    except OSError:
        return True
    return st.rsplit(b")", 1)[1].split()[0] == b"Z"


def cancel_run(label, term, grace):
    run = Run(label)
    jobs_dir, pub = os.path.join(run.work, "jobs"), os.path.join(run.work, "pub")
    os.makedirs(jobs_dir)
    r = RUN.Runner(run.root, jobs_dir, pub, app=run.scanner, tool_path=SHIM_BIN + ":" + RUN.TOOL_PATH, log=lambda s: None)
    jid = f"r-{label}"
    job = {"id": jid, "type": "inventory", "scope": {"evidence": "minimal"}}
    r.set_status(jid, state="running", progress=RUN.new_progress("inventory", False))
    r._cancel_open = True
    hang = os.path.join(run.log, "hang.txt")
    seen = {}

    def cancel_when_hung():
        for _ in range(1200):
            if os.path.exists(hang):
                break
            time.sleep(0.1)
        if os.path.exists(hang):
            pid, ppid, sid, parent, pgrp = open(hang).read().split()
            seen.update(pid=int(pid), ppid=int(ppid), sid=int(sid), parent=parent, pgrp=int(pgrp), alive=not gone(int(pid)))
        open(os.path.join(jobs_dir, jid + RUN.CANCEL_SUFFIX), "w").close()
    t = threading.Thread(target=cancel_when_hung)
    t.start()
    RUN.CANCEL_GRACE_SECONDS = grace
    started, outcome = time.monotonic(), None
    try:
        r.run_step(jid, job, "recon", ["bash", os.path.join(run.scanner, "recon.sh"), "--run-id", jid, "--inventory-only"], "recon",
                   extra_env={"SHIM_LOG": run.log, "SHIM_CANNED": run.canned, "SCAN_RATE_PROFILE": "normal", "PYTHONDONTWRITEBYTECODE": "1",
                              "SHIM_HANG": "subfinder", "SHIM_HANG_TERM": term})
        outcome = "returned"
    except RUN.Cancelled:
        outcome = "cancelled"
    t.join()
    took = time.monotonic() - started
    time.sleep(0.5)
    return run, jid, seen, outcome, took


for label, term, grace in (("cancel", "default", 30), ("cancel-kill", "ignore", 3)):
    run, jid, seen, outcome, took = cancel_run(label, term, grace)
    check(f"X {label} control: subfinder hung under timeout, in the step's session but not its process group, alive when "
          "the cancel was asked", seen.get("alive") and seen.get("parent") == "timeout" and seen.get("ppid") != seen.get("sid")
          and seen.get("pgrp") not in (None, seen.get("sid")), json.dumps(seen))
    check(f"X {label}: run_step raised Cancelled", outcome == "cancelled", str(outcome))
    check(f"X {label}: the hung tool and its timeout wrapper ended", gone(seen.get("pid", 0)) and gone(seen.get("ppid", 0)), json.dumps(seen))
    check(f"X {label}: no process of the step's session is left", RUN.session_members(seen.get("sid", 0)) == [],
          str(RUN.session_members(seen.get("sid", 0))))
    run.run_calls = [c for c in (json.loads(l) for l in open(os.path.join(run.log, "calls.jsonl")) if l.strip())
                     if not (c["argv"] and set(c["argv"]) <= {"-version", "--version", "-V"})]   # the manifest's version queries
    check(f"X {label}: nmap and nuclei were never reached", not ({"nmap", "nuclei"} & {c["tool"] for c in run.run_calls}),
          str(sorted({c["tool"] for c in run.run_calls})))
    man = run.manifest(jid)
    if term == "default":
        check("X cancel: SIGTERM was enough (recon ended before the grace period); its trap wrote the manifest with rc 130",
              took < grace and man.get("rc") == 130, f"took {took:.1f}s, rc {man.get('rc')}")
    else:
        check("X cancel-kill: a tool that ignores SIGTERM was killed after the grace period", took >= grace, f"took {took:.1f}s")

# ================================================================ U: no update check by any tool of the one publisher
print("== U: every subfinder, dnsx, httpx-toolkit and nuclei call in every scenario carries -duc")
all_runs = [r for r in globals().values() if isinstance(r, Run)]
pd_calls = [c for r in all_runs for c in getattr(r, "calls", []) if c["tool"] in ("subfinder", "dnsx", "httpx-toolkit", "nuclei")]
check("U control: each of the four tools was called in these scenarios",
      {c["tool"] for c in pd_calls} == {"subfinder", "dnsx", "httpx-toolkit", "nuclei"}, str({c["tool"] for c in pd_calls}))
check("U every call of those tools passes -duc (no update check)", all("-duc" in c["argv"] for c in pd_calls),
      str([(c["tool"], c["argv"][:4]) for c in pd_calls if "-duc" not in c["argv"]][:5]))

failed = [n for n, ok in results if not ok]
print(f"\nSUMMARY: {len(results) - len(failed)} passed, {len(failed)} failed")
sys.exit(1 if failed else 0)
