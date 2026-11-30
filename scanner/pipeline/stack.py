#!/usr/bin/env python3
"""stack.py - the plan and the result of the stack pass of a full scan or a recheck (recon.sh phase 8, after the other
nuclei passes). Standard library only.

  stack.py plan   --root DIR --run-dir DIR --templates DIR --config DIR --check-profile P [--lab-templates DIR]
  stack.py result --run-dir DIR

plan: the hosts are those of <run dir>/stack_targets.txt (the URLs of the technology pass, through the scope gate again
immediately before this step) whose class in this run's assets.jsonl is owned, cdn_fronted or unverified. A host's
products are those config/stack_products.txt maps from a component the fingerprint rules (fingerprint.normalize, as
ingest reads them) record for the host in this run: exact names, case folded, no substring or fuzzy match. A host's
templates are the indexed templates of the current set (and, for a lab job in lab mode, of the lab folder) whose
declared product is one of the host's products, whatever version was detected, that:
  - carry no always-excluded tag (config/exclude_tags.txt) and, under the safe profile, no active tag;
  - have severity medium, high or critical, or severity low or info with a CVE id in the cached known-exploited list
    (the scanner's newest checked copy at the time of the run; for a lab job, the lab's own copy);
  - read again from their file, keep the same id, the same product, a plain HTTP template's keys and passing tags.
Each host's list is ordered by severity (critical first), known-exploited first, then path, and cut at TEMPLATE_CAP.
Hosts with the same list share one nuclei call; calls are ordered by their number of hosts (most first), then by
their first host, and those past CALL_CAP are not made. Writes stack_plan.json and, per call, stack_calls/call-N.targets
(the URLs) and stack_calls/call-N.templates (absolute template paths, one per line).

The technology pass picks its templates inside nuclei (-as): which templates it ran on a host is not recorded, so the
stack pass may request a template the technology pass already ran there. A finding both passes raise has one finding
key and is stored once at ingest.

result: per call, its exit code (stack_calls/call-N.rc: "RC START_MS END_MS", written by recon.sh), the number of
templates nuclei loaded (its -stats lines in stack_calls/call-N.stats) and the number it was given. A call is complete
when it exited 0 and loaded every template it was given. Writes stack_result.json; ingest marks a stack-pass finding
fixed only on a host of a complete call that ran its template.
"""
import argparse
import hashlib
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import feeds as FD  # noqa: E402
import fingerprint as F  # noqa: E402
import template_index as TI  # noqa: E402

MAP_FILE = "stack_products.txt"
PLAN_FILE, RESULT_FILE, CALLS_DIR = "stack_plan.json", "stack_result.json", "stack_calls"
TEMPLATE_CAP = 100          # templates per host
CALL_CAP = 20               # nuclei calls per run
STACK_CLASSES = ("owned", "cdn_fronted", "unverified")   # the classes the technology pass reaches
RUN_SEVERITIES = ("critical", "high", "medium")
KEV_SEVERITIES = ("low", "info")
SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
URL_RE = re.compile(r"^(https?)://([a-z0-9._-]+)(?::(\d{1,5}))?(?:[/?#].*)?$", re.I)
NAME_RE = re.compile(r"^[^\x00-\x1f\x7f\t]{1,64}$")


class MapError(Exception):
    pass


def say(msg):
    print(f"stack: {msg}", flush=True)


def load_map(path):
    """{case-folded component name: frozenset of products} from the map file. A line is a component name, one tab and
    a product (vendor:product); '#' starts a comment line. Any other line refuses the whole file (MapError naming the
    line): with no map there is no stack pass."""
    out = {}
    raw = TI._read_regular(path, 1 << 16)
    if raw is None:
        raise MapError(f"{path}: missing, not a regular file, or too large")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise MapError(f"{path}: not UTF-8") from None
    for n, line in enumerate(text.split("\n"), 1):
        if not line.strip() or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) != 2 or parts[0] != parts[0].strip() or not NAME_RE.fullmatch(parts[0]) \
                or not TI.PRODUCT_RE.fullmatch(parts[1]):
            raise MapError(f"{path} line {n}: not 'component<TAB>vendor:product'")
        key = parts[0].casefold()
        if parts[1] in out.get(key, ()):
            raise MapError(f"{path} line {n}: a repeated line")
        out[key] = out.get(key, frozenset()) | {parts[1]}
    if not out:
        raise MapError(f"{path}: no line")
    return out


def products_of(names, mapping):
    """The products mapped from these component names: exact equality after case folding."""
    out = set()
    for n in names:
        if isinstance(n, str):
            out |= mapping.get(n.casefold(), frozenset())
    return out


def eligible(row, excluded, profile, kev):
    """Whether an indexed template may run in the stack pass: its tags, the profile and its severity."""
    tags = set(row["tags"])
    if tags & excluded:
        return False
    if profile != "active" and tags & set(TI.ACTIVE_TAGS):
        return False
    if row["severity"] in RUN_SEVERITIES:
        return True
    return row["severity"] in KEV_SEVERITIES and bool(set(row["cves"]) & kev)


def order_key(entry, kev):
    _, row = entry
    return (SEV_RANK.get(row["severity"], 9), 0 if set(row["cves"]) & kev else 1, row["path"])


def select(candidates, host_products, excluded, profile, kev, cap=None, retests=None):
    """candidates: [(root, row, product)]. host_products: {host: set of products}. retests: {host: [(root, row)]}, the
    templates of the host's open stack-pass findings, already checked against the tag rules. A host's list is its
    re-test templates first (in their order), then its product matches (eligible, ordered by order_key); the list is
    cut at cap (TEMPLATE_CAP), so product matches are cut before any re-test template. Returns ({host: [(root, row)]},
    [hosts whose list was cut], [(host, template id) of re-test templates cut]); a host with no template is left out."""
    cap = TEMPLATE_CAP if cap is None else cap
    retests = retests or {}
    by_product = {}
    for root, row, prod in candidates:
        if eligible(row, excluded, profile, kev):
            by_product.setdefault(prod, []).append((root, row))
    per_host, cut, retest_cut = {}, [], []
    for h in sorted(set(host_products) | set(retests)):
        seen, first, picked = set(), [], []
        for e in retests.get(h, []):
            k = (e[0], e[1]["path"])
            if k not in seen:
                seen.add(k)
                first.append(e)
        for p in sorted(host_products.get(h, ())):
            for e in by_product.get(p, []):
                k = (e[0], e[1]["path"])
                if k not in seen:
                    seen.add(k)
                    picked.append(e)
        picked.sort(key=lambda e: order_key(e, kev))
        both = first + picked
        if not both:
            continue
        if len(both) > cap:
            cut.append(h)
            retest_cut += [(h, row["id"]) for _, row in first[cap:]]
            both = both[:cap]
        per_host[h] = both
    return per_host, cut, retest_cut


def group(per_host, call_cap=None, retest_hosts=()):
    """Hosts with the same template list share one call. Calls holding a host with a re-test template come first, then
    by number of hosts (most first) and first host; those past call_cap (CALL_CAP) are not made. Returns
    ([{"hosts", "entries"}], [hosts left out by the call cap])."""
    call_cap = CALL_CAP if call_cap is None else call_cap
    groups = {}
    for h, entries in per_host.items():
        key = tuple((r, row["path"]) for r, row in entries)
        g = groups.setdefault(key, {"hosts": [], "entries": entries})
        g["hosts"].append(h)
    calls = sorted(groups.values(), key=lambda g: (0 if set(g["hosts"]) & set(retest_hosts) else 1, -len(g["hosts"]),
                                                   sorted(g["hosts"])[0]))
    for g in calls:
        g["hosts"].sort()
    dropped = sorted(h for g in calls[call_cap:] for h in g["hosts"])
    return calls[:call_cap], dropped


def open_stack_findings(root, hosts):
    """{host: [template ids]} of the open findings only the stack pass raised (ingest's stack_observed) on these hosts,
    read from the scan database opened read-only; empty when there is no database or no such table."""
    import sqlite3
    path = os.path.join(root, "data", "scan.sqlite")
    if not os.path.isfile(path):
        return {}
    out = {}
    try:
        db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        try:
            rows = db.execute("SELECT f.hostname, f.check_id FROM stack_observed s JOIN findings f ON f.finding_key = s.finding_key "
                              "WHERE f.status = 'open' AND f.source = 'nuclei'").fetchall()
        finally:
            db.close()
    except sqlite3.Error:
        return {}
    for h, check_id in rows:
        tid = (check_id or "").split(":", 1)[0]
        if h in hosts and tid and tid not in out.get(h, []):
            out.setdefault(h, []).append(tid)
    return {h: sorted(t) for h, t in out.items()}


def _jsonl(path):
    out = []
    try:
        with open(path, errors="replace") as fh:
            for line in fh:
                try:
                    d = json.loads(line)
                except ValueError:
                    continue
                if isinstance(d, dict):
                    out.append(d)
    except OSError:
        pass
    return out


def host_components(run_dir, hosts, templates_dirs):
    """{host: set of component names} recorded for these hosts in this run, by the rules ingest stores them with
    (fingerprint.normalize on httpx, whatweb, wafw00f, nuclei detections, nmap and sslscan evidence)."""
    import ingest as I     # imported here: its module settings load only when a plan is made
    assets = [a for a in _jsonl(os.path.join(run_dir, "assets.jsonl")) if isinstance(a.get("hostname"), str)]
    asset_class = {a["hostname"]: a.get("class") for a in assets}
    ip_to_host = {}
    for a in sorted(assets, key=lambda r: (len(r["hostname"]), r["hostname"])):
        for ip in a.get("ips") or []:
            ip_to_host.setdefault(ip, a["hostname"])
    whatweb, waf = I.load_whatweb(run_dir), I.load_waf(run_dir)
    tech = {}
    for kind, host, payload in I.norm_nuclei(run_dir, asset_class, templates_dirs):
        if kind == "tech":
            tech.setdefault(host, []).append(payload)
    nmap_svc = I.nmap_services(run_dir, ip_to_host)
    ssl_sum = I.sslscan_summary(run_dir)
    out = {}
    for a in assets:
        h = a["hostname"]
        if h not in hosts:
            continue
        ev = {"endpoints": a.get("endpoints") or [], "whatweb": whatweb.get(h, {}), "waf": waf.get(h),
              "nuclei": tech.get(h, []), "nmap": nmap_svc.get(h, []), "sslscan": ssl_sum.get(h),
              "cnames": a.get("cnames") or [], "ips": a.get("ips") or [], "asn": None, "owned_aws": [],
              "third_party_suffixes": []}
        out[h] = {c["name"] for c in F.normalize(ev) if c.get("category") != "tls"}
    return out


def read_kev(root, lab):
    """The CVE ids of the newest checked cached copy of the known-exploited list (no download), and its version."""
    d = os.path.join(root, "data", "lab-feeds", "kev") if lab else os.path.join(root, "data", "kev")
    path = FD.newest(d, "kev")
    ids, version = FD.load("kev", path) if path else ([], None)
    return set(ids), version


def _host_of(u):
    m = URL_RE.fullmatch(u.strip()) if isinstance(u, str) else None
    return m.group(2).lower().rstrip(".") if m else None


def reread(root, row, prod, excluded, profile, sha256):
    """The template's absolute path when its file, read again, has the SHA-256 recorded when the set was indexed (any
    change to the file refuses it), and then still keeps the indexed id and product, a plain HTTP template's keys, and
    tags that pass the rules; else None."""
    p = os.path.join(root, row["path"])
    real = os.path.realpath(p)
    if not real.startswith(root + os.sep):
        return None
    raw = TI._read_regular(p, TI.MAX_TEMPLATE_BYTES)
    if raw is None or hashlib.sha256(raw).hexdigest() != sha256:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    again = TI.read_template(text)
    if not again or again["id"] != row["id"] or not TI.is_check_template(row["path"], again) \
            or TI.read_product(text) != prod:
        return None
    tags = set(again["tags"])
    if tags & excluded or (profile != "active" and tags & set(TI.ACTIVE_TAGS)):
        return None
    return real


def write_json(path, doc):
    tmp = os.path.join(os.path.dirname(path), "." + os.path.basename(path) + ".tmp")
    with open(tmp, "w") as fh:
        json.dump(doc, fh, indent=1, sort_keys=True)
        fh.write("\n")
    os.replace(tmp, path)


def plan(a):
    run_dir = a.run_dir
    cdir = os.path.join(run_dir, CALLS_DIR)
    os.makedirs(cdir, exist_ok=True)
    for f in os.listdir(cdir):
        os.unlink(os.path.join(cdir, f))
    for f in (PLAN_FILE, RESULT_FILE):
        if os.path.lexists(os.path.join(run_dir, f)):
            os.unlink(os.path.join(run_dir, f))
    excluded = TI.read_exclude_tags(a.config)
    if excluded is None:
        say("the excluded-tags file is missing or empty; nothing runs")
        return 1
    try:
        mapping = load_map(os.path.join(a.config, MAP_FILE))
    except MapError as e:
        say(f"product map refused ({e}); nothing runs")
        return 1
    urls = {}
    try:
        with open(os.path.join(run_dir, "stack_targets.txt")) as fh:
            for line in fh:
                h = _host_of(line)
                if h:
                    urls.setdefault(h, []).append(line.strip())
    except OSError:
        pass
    classes = {x.get("hostname"): x.get("class") for x in _jsonl(os.path.join(run_dir, "assets.jsonl"))}
    hosts = {h for h in urls if classes.get(h) in STACK_CLASSES}
    lab = bool(a.lab_templates) and os.environ.get("SCAN_LAB") == "1" and os.path.isdir(a.lab_templates)
    roots = []
    tpl_root = os.path.realpath(a.templates)
    ix = TI.load_index(a.templates)
    prods = TI.load_products(a.templates, ix)
    if ix is None or prods is None:
        say("the current template set has no valid index or products file: no template has a product")
    else:
        roots.append((tpl_root, ix, prods))
    if lab:
        lp = {}
        lix = TI.build(a.lab_templates, products=lp)
        roots.append((os.path.realpath(a.lab_templates), lix, lp))
    files = {(r, row["path"]): (row, p[row["path"]]) for r, ix_, p in roots for row in ix_["templates"] if row["path"] in p}
    candidates = [(r, row, v["product"]) for (r, _), (row, v) in files.items() if v["product"]]
    kev, kev_version = read_kev(a.root, lab)
    comps = host_components(run_dir, hosts, [r for r, _, _ in roots] or [tpl_root])
    host_products = {h: products_of(comps.get(h, ()), mapping) for h in hosts}
    host_products = {h: p for h, p in host_products.items() if p}
    # the templates of the open findings only this pass raised, on these hosts, whatever is detected now: in the
    # current set (and the lab folder), plain HTTP, and passing the tag rules; no severity rule (the finding exists)
    by_id = {}
    for (r, _), (row, _) in sorted(files.items(), key=lambda kv: (kv[0][0], kv[0][1])):
        by_id.setdefault(row["id"], []).append((r, row))
    retests, gone = {}, []
    for h, tids in sorted(open_stack_findings(a.root, hosts).items()):
        for t in tids:
            ok = [e for e in by_id.get(t, []) if e[1]["path"].startswith(TI.CHECK_FOLDER + "/")
                  and not set(e[1]["tags"]) & excluded
                  and (a.check_profile == "active" or not set(e[1]["tags"]) & set(TI.ACTIVE_TAGS))]
            if ok:
                retests.setdefault(h, []).extend(ok)
            else:
                gone.append([h, t])
    per_host, cut, retest_cut = select(candidates, host_products, excluded, a.check_profile, kev, retests=retests)
    # each selected file read again; a template whose file changed in any way is dropped from every list
    checked = {}
    for entries in per_host.values():
        for r, row in entries:
            k = (r, row["path"])
            if k not in checked:
                v = files[k][1]
                checked[k] = reread(r, row, v["product"], excluded, a.check_profile, v["sha256"])
    per_host = {h: [e for e in entries if checked[(e[0], e[1]["path"])]] for h, entries in per_host.items()}
    per_host = {h: e for h, e in per_host.items() if e}
    retest_run = {h: sorted({row["id"] for r, row in per_host.get(h, []) if (r, row) in [(rr, rw) for rr, rw in retests.get(h, [])]})
                  for h in retests}
    retest_run = {h: t for h, t in retest_run.items() if t}
    calls, dropped = group(per_host, retest_hosts=set(retest_run))
    rows = []
    for n, g in enumerate(calls, 1):
        files = [checked[(r, row["path"])] for r, row in g["entries"]]
        with open(os.path.join(cdir, f"call-{n}.targets"), "w") as fh:
            fh.write("".join(u + "\n" for h in g["hosts"] for u in urls[h]))
        with open(os.path.join(cdir, f"call-{n}.templates"), "w") as fh:
            fh.write("".join(f + "\n" for f in files))
        rows.append({"call": n, "hosts": g["hosts"], "template_ids": sorted({row["id"] for _, row in g["entries"]}),
                     "templates": len(files)})
    doc = {"template_cap": TEMPLATE_CAP, "call_cap": CALL_CAP, "check_profile": a.check_profile,
           "kev_version": kev_version, "hosts_considered": len(hosts), "hosts_with_products": len(host_products),
           "hosts": {h: sorted(p) for h, p in sorted(host_products.items())},
           "calls": rows, "cut_by_template_cap": sorted(cut), "dropped_by_call_cap": dropped,
           "retest": retest_run, "retest_gone": sorted(gone), "retest_cut": sorted([list(x) for x in retest_cut])}
    write_json(os.path.join(run_dir, PLAN_FILE), doc)
    say(f"{len(host_products)} of {len(hosts)} host(s) with a mapped product; {len(rows)} call(s), "
        f"{sum(r['templates'] for r in rows)} template file(s); {len(cut)} list(s) cut at {TEMPLATE_CAP} templates; "
        f"{len(dropped)} host(s) past the cap of {CALL_CAP} calls; {sum(len(t) for t in retest_run.values())} re-test "
        f"template(s), {len(gone)} whose template left the set or its rules, {len(retest_cut)} cut")
    return 0


def loaded_templates(path):
    """The number of templates nuclei says it loaded (its -stats lines), or None."""
    n = None
    for d in _jsonl(path):
        v = d.get("templates")
        if isinstance(v, str) and v.isdigit():
            n = int(v)
        elif isinstance(v, int) and not isinstance(v, bool):
            n = v
    return n


def result(run_dir):
    try:
        with open(os.path.join(run_dir, PLAN_FILE)) as fh:
            p = json.load(fh)
    except (OSError, ValueError):
        say("no plan; no result")
        return 1
    cdir = os.path.join(run_dir, CALLS_DIR)
    out = []
    for c in p.get("calls") or []:
        n = c["call"]
        rc, start, end = None, None, None
        try:
            with open(os.path.join(cdir, f"call-{n}.rc")) as fh:
                parts = fh.read().split()
            rc, start, end = int(parts[0]), int(parts[1]), int(parts[2])
        except (OSError, ValueError, IndexError):
            pass
        loaded = loaded_templates(os.path.join(cdir, f"call-{n}.stats"))
        out.append({"call": n, "rc": rc, "templates_given": c["templates"], "templates_loaded": loaded,
                    "complete": rc == 0 and loaded == c["templates"], "start_ms": start, "end_ms": end})
    write_json(os.path.join(run_dir, RESULT_FILE), {"calls": out})
    bad = [c["call"] for c in out if not c["complete"]]
    if bad:
        with open(os.path.join(run_dir, "nuclei_failed_passes.txt"), "a") as fh:
            fh.write(f"stack {len(bad)}\n")
    say(f"{len(out) - len(bad)} of {len(out)} call(s) complete" + (f"; not complete: {bad}" if bad else ""))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="the stack pass of a full scan")
    sub = ap.add_subparsers(dest="cmd", required=True)
    pl = sub.add_parser("plan")
    for k in ("--root", "--run-dir", "--templates", "--config", "--check-profile"):
        pl.add_argument(k, required=True)
    pl.add_argument("--lab-templates")
    rs = sub.add_parser("result")
    rs.add_argument("--run-dir", required=True)
    a = ap.parse_args(argv)
    if a.cmd == "plan":
        if a.check_profile not in ("safe", "active"):
            say("unknown check profile")
            return 2
        return plan(a)
    return result(a.run_dir)


if __name__ == "__main__":
    sys.exit(main())
