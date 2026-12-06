#!/usr/bin/env python3
"""dedupe.py - collapse the URLs of the hosts that reach the generic and technology passes (owned and cdn_fronted)
into one representative URL per application.

  dedupe.py RUN_DIR --allowed FILE                       a full run: groups from this run's assets.jsonl
  dedupe.py RUN_DIR --allowed FILE --base-groups FILE    a recheck: the base run's groups, kept to this run's URLs

Many hostnames point at the same load balancer and serve the same app; scanning each with the full nuclei set
multiplies runtime for no new information. Group key = (first IP, scheme:port, status, title, content-length,
server). Representative = shortest hostname, then alphabetical (deterministic, so trends stay stable).

Only authorized URLs are grouped: a URL must be in --allowed (the URLs that passed the nuclei gate a moment ago), its
host must be classed owned or cdn_fronted in this run's assets.jsonl, and the host must not be in this run's
held_back.json (read strictly, scope.read_held_back; no file or a bad one stops here, exit 1). So a host waiting for
approval is never a representative and never in a group, and an authorized host is never dropped with a waiting one.
A recheck keeps each base group's members that are authorized now and picks the representative again among them.
Writes nuclei_targets.txt (one URL per group) and nuclei_groups.json {representative_url: [all urls in group]}.
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import scope as S  # noqa: E402

GROUP_CLASSES = ("owned", "cdn_fronted")      # the classes the generic and technology passes reach


def hostof(u):
    return u.split("://")[1].split("/")[0].split(":")[0]


def order(urls):
    return sorted(set(urls), key=lambda x: (len(x.split("://")[1].split("/")[0]), x))


def authorized(rd, allowed_file):
    """(assets of the hosts that may be grouped, the set of URLs that may be grouped)."""
    hd = S.read_held_back(rd)
    if hd is None:
        raise S.ScopeError("no held_back.json for this run")
    held = set(hd["hosts"])
    with open(allowed_file, errors="ignore") as fh:
        allowed = {l.strip() for l in fh if l.strip()}
    assets = []
    with open(os.path.join(rd, "assets.jsonl"), errors="ignore") as fh:
        for line in fh:
            try:
                a = json.loads(line)
            except ValueError:
                continue
            if isinstance(a, dict) and a.get("class") in GROUP_CLASSES and S.norm_name(a.get("hostname", "")) not in held:
                assets.append(a)
    hosts = {S.norm_name(a["hostname"]) for a in assets}
    urls = {u for u in allowed if "://" in u and S.norm_name(hostof(u)) in hosts}
    return assets, urls


def full_groups(assets, ok):
    groups = {}
    for a in assets:
        for e in a.get("endpoints") or []:
            u = e.get("url")
            if not u or u not in ok:
                continue
            hp = u.split("://")[1].split("/")[0]
            scheme_port = u.split("://")[0] + ":" + (hp.split(":")[1] if ":" in hp else "")
            key = (a["ips"][0] if a.get("ips") else a["hostname"], scheme_port, e.get("status"), (e.get("title") or "")[:40],
                   e.get("content_length"), e.get("server"))
            groups.setdefault(key, []).append(u)
    reps = {}
    for key, urls in groups.items():
        if (key[2] or 0) >= 500:
            continue  # 5xx application: nothing behind it to test; headers/TLS are already covered by httpx/sslscan
        urls = order(urls)
        reps[urls[0]] = urls
    # when a host has both an http and an https representative, keep only https (http normally just redirects)
    https_hosts = {hostof(r) for r in reps if r.startswith("https://")}
    for r in list(reps):
        if r.startswith("http://") and hostof(r) in https_hosts:
            https_rep = next(x for x in reps if x.startswith("https://") and hostof(x) == hostof(r))
            reps[https_rep] = sorted(set(reps[https_rep] + reps.pop(r)))
    return reps


def recheck_groups(base_file, ok):
    try:
        with open(base_file) as fh:
            base = json.load(fh)
    except (OSError, ValueError):
        base = {}
    reps = {}
    for urls in (base.values() if isinstance(base, dict) else []):
        members = order(u for u in (urls if isinstance(urls, list) else []) if isinstance(u, str) and u in ok)
        if members:
            reps[members[0]] = members
    return reps


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("run_dir")
    ap.add_argument("--allowed", required=True)
    ap.add_argument("--base-groups")
    a = ap.parse_args(argv)
    rd = a.run_dir
    try:
        assets, ok = authorized(rd, a.allowed)
    except (S.ScopeError, OSError) as e:
        print(f"dedupe: {e}; no target list", file=sys.stderr)
        return 1
    reps = recheck_groups(a.base_groups, ok) if a.base_groups else full_groups(assets, ok)
    with open(os.path.join(rd, "nuclei_targets.txt"), "w") as f:
        f.write("".join(r + "\n" for r in sorted(reps)))
    with open(os.path.join(rd, "nuclei_groups.json"), "w") as f:
        json.dump(reps, f, indent=1)
    print(f"endpoints {sum(len(v) for v in reps.values())} -> representatives {len(reps)}"
          + (f" (recheck, from {os.path.basename(os.path.dirname(a.base_groups))})" if a.base_groups else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
