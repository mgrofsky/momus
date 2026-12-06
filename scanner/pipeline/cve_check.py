#!/usr/bin/env python3
"""cve_check.py - the gates, the plan and the result of a cve-check job (recon.sh --cve-check). Standard library only.

  cve_check.py names  --scope DIR --run-dir DIR --job FILE
  cve_check.py plan   --root DIR --scope DIR --run-dir DIR --job FILE --templates DIR --config DIR --check-profile P
                      [--lab-templates DIR]
  cve_check.py result --run-dir DIR

The job file holds the job's validated options: {"cves": [CVE ids], "hosts": [host names]}. Each step either passes
every host and every CVE id or refuses the whole job: it writes <run dir>/cve_check_result.json {"refused": CODE} and
exits 3, and recon.sh stops before any request reaches a host. A person asked for these hosts and these ids; checking
some and silently dropping others would read as "checked, clean" for the ones dropped.

names (before any lookup): for every host, its domain passed the DNS proof in this job (<run dir>/apexes.txt; lab
targets need none) and the name gate (scope.Scope.name_allowed) passes. Refusals: dns-proof, host-scope. Writes
cve_hosts.txt, which recon.sh resolves with dnsx into dns.jsonl (the resolver's answers, as in phase 2).

plan (after the lookup): for every host, no name in its CNAME chain is excluded and every address passes the address
gate (refusal host-gate); the newest snapshot holds the host (refusal host-class); the host's class now, as a full run
would decide it (classify.Rules: owned range, CDN CNAME, third-party CNAME, third-party range, then the approved list)
from this job's addresses and CNAME chain and the scope as it is now, is owned or cdn_fronted (third_party, internal or
dead: refusal host-class). The job sends no HTTP probe, so a CDN edge cannot be seen: a host matching none of the DNS
rules counts as owned when approved (owned or cdn_fronted by an edge, both get CVE templates) and as unverified when
not. The hold-back (approve.py hold_back, from assets.jsonl built here from those classes) holds none of them back: a
host classed unverified is refused (refusal held-back). Then every CVE id must be declared by a check of the current set's index (and, for a lab job in
lab mode, of the lab folder) (refusal cve-not-in-index). The templates run for an id are those checks less any carrying
an always-excluded tag and, under the safe profile, an active tag; each is read again, and the copy that runs must
carry the same id and CVE id, still be a plain HTTP template, and pass the same tag rules on its own tags. The targets
are the URLs the newest snapshot run holds for those hosts (the endpoints the scan found), as scheme://host[:port]; a
host with none is reported "no known endpoint" and never probed blind. Writes cve_targets_raw.txt, cve_templates.txt
(absolute paths) and cve_plan.json.

result (after nuclei): per CVE id the number of template files run, the hosts that matched one of them, and the hosts
whose requests did not all complete and that did not match (a request error in nuclei's error log for one of its
templates on the host, read with ingest's host parser; a failed pass; or nuclei loading another number of templates
than it was given, read from its -stats lines); per host one of "matched", "not observed", "not completed", "no known
endpoint", "not run". Writes cve_check_result.json.
"""
import argparse
import json
import os
import re
import sqlite3
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import approve as A  # noqa: E402
import classify as CL  # noqa: E402
import scope as S  # noqa: E402
import template_index as TI  # noqa: E402
from ingest import hostname_of  # noqa: E402  the parser ingest reads nuclei's output with

RESULT_FILE, PLAN_FILE = "cve_check_result.json", "cve_plan.json"
REFUSED = 3
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
URL_RE = re.compile(r"^(https?)://([a-z0-9._-]+)(?::(\d{1,5}))?(?:[/?#].*)?$", re.I)
SNAPSHOT_KINDS = ("full", "recheck", "cve-check")
CHECK_CLASSES = ("owned", "cdn_fronted")   # the classes a full run sends CVE templates to (brain/app/services.py copy)


class Refused(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def write_json(path, doc):
    tmp = f"{path}.tmp-{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=1, sort_keys=True)
        fh.write("\n")
    os.replace(tmp, path)


def say(msg):
    print(f"cve-check: {msg}", flush=True)


def load_job(path):
    """The job's options, checked again: {"cves": [...], "hosts": [...]}, both non-empty, strict, no repeat."""
    with open(path, encoding="utf-8") as fh:
        d = json.load(fh)
    if not isinstance(d, dict) or set(d) != {"cves", "hosts"}:
        raise ValueError("job file: needs cves and hosts")
    cves, hosts = d["cves"], d["hosts"]
    if not (isinstance(cves, list) and 0 < len(cves) <= 20 and all(isinstance(c, str) and CVE_RE.fullmatch(c) for c in cves)):
        raise ValueError("job file: cves")
    if not (isinstance(hosts, list) and 0 < len(hosts) <= 50 and all(isinstance(h, str) and S.norm_name(h) == h for h in hosts)):
        raise ValueError("job file: hosts")
    if len(set(cves)) != len(cves) or len(set(hosts)) != len(hosts):
        raise ValueError("job file: a repeat")
    return {"cves": sorted(cves), "hosts": sorted(hosts)}


def refuse(run_dir, code, sc=None, what=None, why=None):
    if sc is not None and what:
        sc.reject(what, "cve-check", why or code)
    write_json(os.path.join(run_dir, RESULT_FILE), {"refused": code})
    say(f"refused ({code}){': ' + what if what else ''}{' (' + why + ')' if why else ''}; nothing was sent to any host")
    return REFUSED


# ---------------------------------------------------------------- names
def names(scope_dir, run_dir, job):
    sc = S.Scope(scope_dir, run_dir)
    usable = {n for n in (S.norm_name(x) for x in S.read_list(os.path.join(run_dir, "apexes.txt"))) if n}
    for h in job["hosts"]:
        lab_host = sc.lab_net is not None and h in sc.lab_hosts
        ax = sc.apex_of(h)
        if not lab_host and ax is not None and not sc.name_excluded(h) and ax not in usable:
            return refuse(run_dir, "dns-proof", sc, h, f"{ax} did not pass the DNS proof in this job")
        ok, why = sc.name_allowed(h)
        if not ok:
            return refuse(run_dir, "host-scope", sc, h, why)
    with open(os.path.join(run_dir, "cve_hosts.txt"), "w") as fh:
        fh.write("".join(h + "\n" for h in job["hosts"]))
    say(f"{len(job['hosts'])} host(s) pass the name gate")
    return 0


# ---------------------------------------------------------------- the newest snapshot
def newest_snapshot(db):
    try:
        row = db.execute("SELECT run_id FROM runs WHERE kind IN (?,?,?) AND snapshot=1 ORDER BY seq DESC LIMIT 1",
                         SNAPSHOT_KINDS).fetchone()
    except sqlite3.Error:
        return None
    return row[0] if row and isinstance(row[0], str) else None


def open_db(root):
    p = os.path.join(root, "data", "scan.sqlite")
    if not os.path.isfile(p):
        return None
    try:
        return sqlite3.connect(f"file:{p}?mode=ro", uri=True)
    except sqlite3.Error:
        return None


def snapshot_hosts(db, run_id, hosts):
    """({host: class}, {host: [base URLs]}) of the newest snapshot run, for these hosts only."""
    classes, urls = {}, {h: [] for h in hosts}
    if db is None or run_id is None:
        return classes, urls
    for h in hosts:
        try:
            r = db.execute("SELECT class FROM asset_observations WHERE run_id=? AND hostname=?", (run_id, h)).fetchone()
            if r and isinstance(r[0], str):
                classes[h] = r[0]
            seen = set()
            for (u,) in db.execute("SELECT url FROM endpoints WHERE run_id=? AND hostname=? ORDER BY url", (run_id, h)):
                m = URL_RE.match(u) if isinstance(u, str) else None
                if not m or m.group(2).lower() != h:
                    continue
                port = m.group(3)
                if port is not None and not 0 < int(port) < 65536:
                    continue
                base = f"{m.group(1).lower()}://{h}" + (f":{int(port)}" if port else "")
                if base not in seen:
                    seen.add(base)
                    urls[h].append(base)
        except sqlite3.Error:
            continue
    return classes, urls


# ---------------------------------------------------------------- plan
def plan(a, job):
    run_dir = a.run_dir
    sc = S.Scope(a.scope, run_dir)
    dmap, chains = S.dns_records(run_dir)
    for h in job["hosts"]:
        why = sc.chain_refusal(chains.get(h, []))
        if why:
            return refuse(run_dir, "host-gate", sc, h, why)
        ips = sorted(dmap.get(h, []))
        if not ips:
            return refuse(run_dir, "host-gate", sc, h, "not resolved by this job's lookup")
        ok, why = sc.ips_allowed(h, ips)
        if not ok:
            return refuse(run_dir, "host-gate", sc, h, why)
    db = open_db(a.root)
    base_run = newest_snapshot(db) if db is not None else None
    classes, urls = snapshot_hosts(db, base_run, job["hosts"])
    if db is not None:
        db.close()
    # the URLs come from the newest snapshot: a host it does not hold has nothing to check
    for h in job["hosts"]:
        if h not in classes:
            return refuse(run_dir, "host-class", sc, h, "not in the newest snapshot")
    # each host is classed again, as a full run would class it now (classify.Rules, provider rules before the approved
    # list), from this job's own DNS answers. This job sends no HTTP probe, so a CDN edge cannot be seen: a host whose
    # class turns on one is cdn_fronted or owned when approved (both get CVE templates) and waits when not.
    rules = CL.Rules(a.scope, a.config, sc)
    now = {}
    for h in job["hosts"]:
        klass, reason, _ = rules.classify(h, sorted(dmap.get(h, [])), chains.get(h, []), None)
        if klass == CL.UNKNOWN:
            klass = "owned" if h in sc.approved_hosts else "unverified"
        if klass not in CHECK_CLASSES + S.WAITING_CLASSES:
            return refuse(run_dir, "host-class", sc, h, f"classed {klass} now ({reason}): it gets no CVE templates")
        now[h] = klass
    # the hold-back, exactly as for the active phases of a full run: a host classed unverified now waits for approval
    with open(os.path.join(run_dir, "assets.jsonl"), "w") as fh:
        for h in job["hosts"]:
            fh.write(json.dumps({"hostname": h, "ips": sorted(dmap.get(h, [])), "class": now[h],
                                 "cnames": chains.get(h, [])}) + "\n")
    try:
        A.hold_back(a.scope, run_dir)
    except S.ScopeError as e:
        return refuse(run_dir, "held-back", sc, None, str(e))
    sc = S.Scope(a.scope, run_dir)          # held_back.json now in place: the name gate refuses a held host
    for h in job["hosts"]:
        ok, why = sc.name_allowed(h)
        if not ok:
            return refuse(run_dir, "held-back", sc, h, why)
    # the index: the current set's, and the lab folder's for a lab job in lab mode
    excluded = TI.read_exclude_tags(a.config)
    if excluded is None:
        say("the excluded-tags file is missing or empty; nothing runs")
        return 1
    roots = [(os.path.realpath(a.templates), TI.load_index(a.templates))]
    if a.lab_templates and os.environ.get("SCAN_LAB") == "1" and sc.lab_net is not None and os.path.isdir(a.lab_templates):
        roots.append((os.path.realpath(a.lab_templates), TI.build(a.lab_templates)))
    if roots[0][1] is None:
        say("the current template set has no valid index: it has no CVE checks")
    cve_rows, files = [], []
    for c in job["cves"]:
        declared = [(r, t) for r, ix in roots for t in (ix or {}).get("templates", [])
                    if c in t["cves"] and t["path"].startswith(TI.CHECK_FOLDER + "/")]
        if not declared:
            return refuse(run_dir, "cve-not-in-index", None, None, c)
        run_ids, run_files, skipped = [], [], None
        for r, t in declared:
            if not TI.checks({"templates": [t]}, c, excluded, a.check_profile):
                continue
            p = os.path.join(r, t["path"])
            real = os.path.realpath(p)
            raw = TI._read_regular(p, TI.MAX_TEMPLATE_BYTES) if real.startswith(r + os.sep) else None
            try:
                again = TI.read_template(raw.decode("utf-8")) if raw is not None else None
            except UnicodeDecodeError:
                again = None
            # the copy that runs is read again: the same id and CVE, still a plain HTTP template, and its own tags
            # pass the always-excluded tags and the profile's
            if not again or again["id"] != t["id"] or c not in again["cves"] or not TI.is_check_template(t["path"], again) \
                    or not TI.checks({"templates": [{**t, "tags": again["tags"]}]}, c, excluded, a.check_profile):
                continue
            run_ids.append(t["id"])
            run_files.append(real)
            if real not in files:
                files.append(real)
        if not run_files:
            if all(set(t["tags"]) & excluded for _, t in declared):
                skipped = "excluded-tags"
            elif a.check_profile == "safe" and all(set(t["tags"]) & (excluded | set(TI.ACTIVE_TAGS)) for _, t in declared):
                skipped = "active-profile"
            else:
                skipped = "unreadable"
        cve_rows.append({"id": c, "templates": sorted(set(run_ids)), "files": sorted(set(run_files)), "skipped": skipped})
    targets = [u for h in job["hosts"] for u in urls[h]]
    with open(os.path.join(run_dir, "cve_targets_raw.txt"), "w") as fh:
        fh.write("".join(u + "\n" for u in targets))
    with open(os.path.join(run_dir, "cve_templates.txt"), "w") as fh:
        fh.write("".join(f + "\n" for f in files))
    write_json(os.path.join(run_dir, PLAN_FILE), {
        "base_run": base_run, "cves": cve_rows,
        "hosts": [{"host": h, "urls": len(urls[h])} for h in job["hosts"]],
        "template_ids": sorted({t for r in cve_rows for t in r["templates"]}), "template_files": len(files)})
    say(f"{len(files)} template(s) for {len(job['cves'])} CVE id(s); {len(targets)} URL(s) of "
        f"{sum(1 for h in job['hosts'] if urls[h])} of {len(job['hosts'])} host(s) from snapshot run {base_run}")
    return 0


# ---------------------------------------------------------------- result
def _host_of(u):
    """The host of a URL or of a host:port address (ingest.py hostname_of, the parser ingest reads nuclei with)."""
    h = hostname_of(u) if isinstance(u, str) and u.strip() else None
    return S.norm_name(h) if h else None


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


def loaded_templates(run_dir):
    """The number of templates nuclei says it loaded for the pass (the "templates" field of its -stats lines, which
    -silent keeps), or None when it said nothing readable."""
    n = None
    for d in _jsonl(os.path.join(run_dir, "nuclei_cve_stats.jsonl")):
        v = d.get("templates")
        if isinstance(v, str) and v.isdigit():
            n = int(v)
        elif isinstance(v, int) and not isinstance(v, bool):
            n = v
    return n


def result(run_dir):
    """Per CVE id: the template files run, the hosts that matched, and the hosts whose requests did not all complete
    (a request error for one of its templates on the host, a failed pass, or nuclei loading another number of
    templates than it was given), and nothing matched; per host one fixed word."""
    with open(os.path.join(run_dir, PLAN_FILE), encoding="utf-8") as fh:
        p = json.load(fh)
    hosts_with_urls = {h["host"] for h in p["hosts"] if h["urls"]}
    file_cve = {}
    for c in p["cves"]:
        for f in c["files"]:
            file_cve.setdefault(f, set()).add(c["id"])
    id_cve = {}
    for c in p["cves"]:
        for t in c["templates"]:
            id_cve.setdefault(t, set()).add(c["id"])

    every = {c["id"] for c in p["cves"]}

    def cves_of(d, unknown):
        """The CVE ids whose templates a nuclei line is about; unknown when its template is not one that was run (a
        match then counts for none, a request error for every id)."""
        path = d.get("template-path") or d.get("template")
        if isinstance(path, str) and os.path.realpath(path) in file_cve:
            return file_cve[os.path.realpath(path)]
        tid = d.get("template-id") or d.get("templateID")
        return id_cve.get(tid, unknown) if isinstance(tid, str) else unknown
    matched = set()          # (cve, host)
    for d in _jsonl(os.path.join(run_dir, "nuclei_cve.jsonl")):
        h = _host_of(d.get("matched-at") or d.get("host") or d.get("url"))
        if h in hosts_with_urls:
            matched.update((c, h) for c in cves_of(d, set()))
    errored = set()          # (cve, host)
    for d in _jsonl(os.path.join(run_dir, "nuclei_errors_cve.jsonl")):
        h = _host_of(d.get("input")) or _host_of(d.get("address"))
        if h in hosts_with_urls:
            errored.update((c, h) for c in cves_of(d, every))
    try:
        with open(os.path.join(run_dir, "nuclei_failed_passes.txt")) as fh:
            failed = any(l.split()[:1] == ["cve"] for l in fh)
    except OSError:
        failed = False
    given = p.get("template_files", 0)
    loaded = loaded_templates(run_dir)
    short = given > 0 and hosts_with_urls and loaded != given      # nuclei did not load every template it was given
    cves = []
    for c in p["cves"]:
        ran = bool(c["files"]) and bool(hosts_with_urls)
        m = sorted(h for h in hosts_with_urls if (c["id"], h) in matched)
        inc = sorted(h for h in hosts_with_urls if ran and h not in m and (failed or short or (c["id"], h) in errored))
        cves.append({"id": c["id"], "templates": len(c["files"]) if ran else 0, "matched_hosts": m, "incomplete_hosts": inc,
                     "skipped": c["skipped"]})
    hosts = []
    for h in p["hosts"]:
        name = h["host"]
        if not h["urls"]:
            outcome = "no known endpoint"
        elif not p["template_ids"]:
            outcome = "not run"
        elif any(name in c["matched_hosts"] for c in cves):
            outcome = "matched"
        elif any(name in c["incomplete_hosts"] for c in cves):
            outcome = "not completed"
        else:
            outcome = "not observed"
        hosts.append({"host": name, "outcome": outcome})
    write_json(os.path.join(run_dir, RESULT_FILE), {"cves": cves, "hosts": hosts, "templates_given": given,
                                                    "templates_loaded": loaded})
    say(f"nuclei loaded {loaded} of {given} template file(s); results: "
        + ", ".join(f"{c['id']} matched on {len(c['matched_hosts'])} host(s), not completed on {len(c['incomplete_hosts'])}"
                    for c in cves))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="the gates, the plan and the result of a cve-check job")
    sub = ap.add_subparsers(dest="cmd", required=True)
    n = sub.add_parser("names")
    for k in ("--scope", "--run-dir", "--job"):
        n.add_argument(k, required=True)
    pl = sub.add_parser("plan")
    for k in ("--root", "--scope", "--run-dir", "--job", "--templates", "--config", "--check-profile"):
        pl.add_argument(k, required=True)
    pl.add_argument("--lab-templates")
    r = sub.add_parser("result")
    r.add_argument("--run-dir", required=True)
    a = ap.parse_args(argv)
    try:
        if a.cmd == "result":
            return result(a.run_dir)
        job = load_job(a.job)
        if a.cmd == "names":
            return names(a.scope, a.run_dir, job)
        if a.check_profile not in ("safe", "active"):
            raise ValueError("check profile")
        return plan(a, job)
    except (S.ScopeError, OSError, ValueError, KeyError, TypeError) as e:
        say(f"stopped: {type(e).__name__}: {str(e)[:200]}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
