"""What the pages and the API show of the lookup cache. Read-only. Every value shown comes from the checked cache
(app/nvd/parse.py) and is escaped by the templates like any other text; nothing here changes a verdict, a count, or
a published or stored result: the floors stay the verdict, and "review" is a second, neutral state."""
import datetime as dt
import time

from ..db import parse_iso
from ..watches import CVE_RE
from . import client as clientm, consent, parse, store

NVD_DETAIL = "https://nvd.nist.gov/vuln/detail/"


def when(v):
    """A stored time as the pages write times, with seconds (a retry can be a minute away): 2026-01-31 09:05:00 UTC."""
    try:
        return parse_iso(v).astimezone(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (ValueError, TypeError, OverflowError, AttributeError):
        return "an unknown time"


def state_words(settings, db, row, on, clock=time.time):
    """(state, words) of one lookup row (None: never answered)."""
    if row is None:
        return ("waiting", "Waiting for the first answer.") if on else ("not-asked", "Not asked.")
    at = when(row["answered_at"] or row["fetched_at"])
    if row["state"] == "answered":
        return "answered", f"Answered at {when(row['answered_at'])}."
    if row["state"] == "incomplete":
        return "incomplete", (f"Incomplete: {clientm.REASONS['too-many-pages']} (answered at {at}). The list below may "
                              "miss CVEs.")
    nxt = store.next_try_words(settings, db, clock)
    nxt = when(nxt) if nxt else "the next tick"
    shown = f" The list below is from the answer of {when(row['answered_at'])}." if row["answered_at"] else ""
    return "failed", f"Failed at {when(row['fetched_at'])}: {clientm.REASONS.get(row['reason'], 'the lookup failed')}. Next try at {nxt}.{shown}"


def cve_row(c, m):
    cid = c["id"] if CVE_RE.fullmatch(c["id"] or "") else None
    return {"id": cid, "url": NVD_DETAIL + cid if cid else None, "severity": c["severity"], "score": c["score"],
            "cvss_version": c["cvss_version"], "published": (c["published"] or "")[:10], "range": m["range"],
            "fixed": m["fixed"], "range_unclear": m["unclear"], "kev_added": c["kev_added"], "kev_due": c["kev_due"],
            "kev_name": c["kev_name"], "kev_action": c["kev_action"], "description": c["description"],
            "description_shortened": bool(c["description_shortened"]), "vuln_status": c["vuln_status"]}


def version_info(settings, db, product, version, on, with_rows=True, kept=None):
    """One version's lookup state and candidates. kept: the lookups within the cap (store.limited); None = all."""
    row = store.lookup(db, store.VERSION, product, version)
    state, words = state_words(settings, db, row, on)
    skip = store.skipped_version(product, version)
    if skip is None and kept is not None and (store.VERSION, product, version) not in kept:
        skip = (f"Not looked up: more than {store.MAX_LOOKUPS} lookups are wanted, and only the first "
                f"{store.MAX_LOOKUPS} (versions first, in a fixed order) are made.")
    if skip:
        row, state, words = None, "not-looked-up", skip
    rows = []
    if row and row["answered_at"]:
        for c in store.cves_of(db, row["id"]):
            m = parse.match(c["entries"], product, version)
            if m is not None:
                rows.append(cve_row(c, m))
    rows = parse.sort_rows(rows)
    out = {"version": version, "state": state, "words": words, "count": len(rows),
           "unclear": sum(1 for r in rows if r["range_unclear"]), "known_exploited": sum(1 for r in rows if r["kev_added"]),
           "answered_at": row["answered_at"] if row else None, "nvd_total": row["total"] if row else None,
           "skipped": row["skipped"] if row else 0}
    if with_rows:
        out["cves"] = rows
    return out


def suggestions(db, definition):
    """Floor suggestions from the watch's CVE ids: per branch, the highest first fixed release NVD names among the
    listed CVEs, with the CVE that needs it. Display only: nothing is applied."""
    if not definition:
        return [], []
    product, best, per_cve = definition["product"], {}, []
    for cid in definition["cves"]:
        row = store.lookup(db, store.CVE, "", cid)
        if not row or not row["answered_at"]:
            per_cve.append({"cve": cid, "state": "waiting" if not row else row["state"], "fixed": {}})
            continue
        cves = store.cves_of(db, row["id"])
        fixed = parse.fixed_releases(cves[0]["entries"], product) if cves else {}
        per_cve.append({"cve": cid, "state": "answered" if cves else "unknown", "fixed": fixed})
        for b, rel in fixed.items():
            if b not in best or parse.version_key(rel) > parse.version_key(best[b]["release"]):
                best[b] = {"branch": b, "release": rel, "source": cid}
    floors = definition.get("floors") or {}
    out = []
    for b in sorted(best, key=lambda x: parse.version_key(x + ".0") or ((0,), "")):
        s = best[b]
        cur = floors.get(b)
        out.append({**s, "url": NVD_DETAIL + s["source"], "floor": f"{b}.{cur}" if cur is not None else None})
    return out, per_cve


def for_watch(c, d, with_rows=False):
    """The NVD part of one watch's page and API answer, or {"state": off...} when lookups are off."""
    s, db = c.settings, c.db
    g = store.global_state(s, db)
    out = {"state": g["state"], "words": g["words"], "next_try": g["next_try"], "notice": consent.NOTICE, "versions": [],
           "suggestions": [], "per_cve": [], "not_looked_up": 0, "cap": store.MAX_LOOKUPS}
    if g["state"] == "off":
        return out
    on = g["state"] in ("on", "failed")
    r = d.get("result")
    if r and r["watch"]["product"] in parse.CPE_PRODUCTS:
        product = r["watch"]["product"]
        seen = sorted({h["version"] for h in r["hosts"] if parse.valid_version(h.get("version"))}, key=parse.version_key)
        kept, out["not_looked_up"] = store.limited(store.wanted(s, db))
        out["cap"] = store.MAX_LOOKUPS
        out["versions"] = [version_info(s, db, product, v, on, with_rows, kept) for v in seen]
        out["product"] = product
    out["suggestions"], out["per_cve"] = suggestions(db, d.get("definition"))
    return out


def host_marks(nvd, hosts):
    """{hostname: {"count", "review"}}: "review" for a PASS host whose version has at least one candidate CVE."""
    by_v = {v["version"]: v for v in nvd.get("versions") or []}
    out = {}
    for h in hosts or []:
        v = by_v.get(h.get("version"))
        if v is not None:
            out[h["hostname"]] = {"count": v["count"], "review": h.get("verdict") == "PASS" and v["count"] > 0,
                                  "state": v["state"], "answered": v["answered_at"] is not None}
    return out


def settings_info(c):
    s = c.settings
    return {"on": s.nvd_lookups, "problem": consent.problem(s), "key": ("set (" + s.nvd_key_source + ")") if s.nvd_key else "not set",
            "proxy": s.nvd_proxy or None, "proxy_invalid": s.nvd_proxy_invalid, "refresh_hours": s.nvd_refresh_hours,
            "statement": consent.statement(s), "statement_sha256": consent.statement_sha(s), "consent": consent.stored(c.db), "consent_current": consent.current(c.db, s),
            "state": store.global_state(s, c.db), "notice": consent.NOTICE}
