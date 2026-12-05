#!/usr/bin/env python3
"""approve.py - the human steps before a scan, and the hold-back that applies the host approvals.

  approve.py attest APEX --by NAME        record "I own this domain and the systems it points to." for APEX and
                                          print the DNS record that proves control of it (state: pending). The
                                          token in that record is derived from this install's secret
                                          (scope.derive_token); nothing accepts a token from outside.
  approve.py verify APEX                  look the record up at APEX's own nameservers; on a match: verified
  approve.py hold-back --run-dir D --config C
                                          after phase 5: write <run dir>/held_back.json, the live hosts classed
                                          unverified (not in an owned range, no provider match, not in
                                          approved_hosts.txt). Every gate from phase 6 on refuses them.

Scope directory: --scope, else $SCAN_ROOT/scope (default /var/lib/scan/scope). Install secret: --state, else
$SCAN_ROOT/state.
"""
import argparse, json, os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import scope as S  # noqa: E402



def attest(scope_dir, apex, by, now=None, state_dir=None):
    """Record the ownership statement. Returns the entry plus the derived "token" (for printing only; the token
    itself is never stored)."""
    ax = S.norm_name(apex)
    if not ax:
        raise S.ScopeError(f"{apex!r} is not a valid domain name")
    if not (by or "").strip():
        raise S.ScopeError("--by NAME is required: the person making the ownership statement")
    secret, _ = S.load_secret(state_dir or S.default_state_dir(scope_dir), create=True)
    entries = S.load_ownership(scope_dir)
    ent = {"apex": ax, "statement": S.OWNERSHIP_STATEMENT, "attested_by": by.strip(),
           "attested_at": S.iso(now or S.now_utc()), "state": "pending", "key_id": S.key_id(secret)}
    entries[ax] = ent
    S.save_ownership(scope_dir, entries)
    return dict(ent, token=S.derive_token(secret, ax))


def verify(scope_dir, apex, lookup=None, now=None, log=print, state_dir=None, secret=None):
    ax = S.norm_name(apex)
    if not ax:
        raise S.ScopeError(f"{apex!r} is not a valid domain name")
    return ax in S.verify_apexes(scope_dir, [ax], lookup=lookup, now=now, log=log, secret=secret,
                                 state_dir=state_dir or S.default_state_dir(scope_dir))


def domain_summary(scope_dir, run_dir):
    """{"scanned": [...], "pending": [...]} for this run's scope domains: verified this run (listed in <run
    dir>/apexes.txt, recon.sh phase 0) or not (nothing is sent to them). A lab run checks no DNS proof, so its apexes
    file is empty and every scope domain counts as pending."""
    domains = {d for d in (S.norm_name(x) for x in S.read_list(os.path.join(scope_dir, "domains.txt"))) if d}
    verified = {d for d in (S.norm_name(x) for x in S.read_list(os.path.join(run_dir, "apexes.txt"))) if d} & domains
    return {"scanned": sorted(verified), "pending": sorted(domains - verified)}


def hold_back(scope_dir, run_dir):
    """Write <run dir>/held_back.json from this run's classified hosts (assets.jsonl):
      {"run_id": the run folder's name, "hosts": {host: "not-approved"}, "addresses": {host: [addresses]},
       "scanned": N, "domains": {"scanned", "pending"}}
    (read back strictly by scope.read_held_back)
    scanned: the live hosts whose class reaches active phases (scope.SCANNED_CLASSES). Raises ScopeError (and writes
    nothing) when assets.jsonl cannot be read: then no active phase may run at all."""
    p = os.path.join(run_dir, "assets.jsonl")
    assets = []
    try:
        with open(p, errors="ignore") as fh:
            for line in fh:
                try:
                    a = json.loads(line)
                except ValueError:
                    continue
                if isinstance(a, dict):
                    assets.append(a)
    except OSError:
        raise S.ScopeError("assets.jsonl unreadable; refusing to guess which hosts are approved")
    held = S.compute_held_back(assets)
    addresses, scanned = {}, set()
    for a in assets:
        h = S.norm_name(a.get("hostname", ""))
        if not h:
            continue
        if h in held:
            addresses[h] = sorted({str(o) for o in (S.parse_ip(x) for x in a.get("ips") or [] if isinstance(x, str)) if o is not None})
        elif a.get("class") in S.SCANNED_CLASSES:
            scanned.add(h)
    out = os.path.join(run_dir, S.HELD_BACK_FILE)
    with open(out + ".tmp", "w") as fh:
        json.dump({"run_id": S.run_id_of(run_dir), "hosts": dict(sorted(held.items())), "addresses": dict(sorted(addresses.items())), "scanned": len(scanned),
                   "domains": domain_summary(scope_dir, run_dir)}, fh, indent=1)
    os.replace(out + ".tmp", out)
    return held


def main(argv=None):
    root = os.environ.get("SCAN_ROOT") or "/var/lib/scan"
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--scope", help="scope directory (default $SCAN_ROOT/scope)")
    ap.add_argument("--root", default=root, help="scan root (default $SCAN_ROOT)")
    ap.add_argument("--state", help="install secret folder (default $SCAN_ROOT/state)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a1 = sub.add_parser("attest"); a1.add_argument("apex"); a1.add_argument("--by", required=True)
    a2 = sub.add_parser("verify"); a2.add_argument("apex")
    a5 = sub.add_parser("hold-back", help="after phase 5: write <run dir>/held_back.json, the hosts waiting for approval")
    a5.add_argument("--run-dir", required=True)
    a = ap.parse_args(argv)
    sdir = a.scope or os.path.join(a.root, "scope")
    state = a.state or os.path.join(a.root, "state")
    try:
        if a.cmd == "attest":
            ent = attest(sdir, a.apex, a.by, state_dir=state)
            name, value = S.record_for(ent["apex"], ent["token"])
            print(f"{S.OWNERSHIP_RULE}\nRecorded for {ent['apex']}: \"{ent['statement']}\" (by {ent['attested_by']}).")
            print(f"Publish this DNS record, then run: approve.py verify {ent['apex']}\n  {name}.  TXT  \"{value}\"")
            return 0
        if a.cmd == "verify":
            return 0 if verify(sdir, a.apex, state_dir=state) else 1
        if a.cmd == "hold-back":
            held = hold_back(sdir, a.run_dir)
            with open(os.path.join(a.run_dir, S.HELD_BACK_FILE)) as fh:
                d = json.load(fh)
            print(f"hosts scanned {d['scanned']}, waiting for approval {len(held)}; "
                  f"domains scanned {len(d['domains']['scanned'])}, pending {len(d['domains']['pending'])}")
            return 0
    except S.ScopeError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    return 1


if __name__ == "__main__":
    sys.exit(main())
