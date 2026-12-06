"""Candidate CVEs: the CVEs whose NVD record covers a product version the scan detected. A candidate is (host, mapped
product, version, CVE): the newest verified snapshot's component rows, through the product map (store.component_hosts),
joined to the stored NVD answer for that product and version and kept when parse.match says the version is in range.

Computed here, in the brain, from the snapshot and the app database; nothing is written anywhere the scanner reads,
and nothing here is a finding: candidates are never counted with findings, banded on Overview, put in a report, or
marked. Every candidate's confidence is "possible", with the one deciding reason "version_match".

Likelihood and impact (label) follow scanner/pipeline/scoring.py for a finding that has only CVE data: known
exploited is likelihood 5; otherwise the EPSS bands (0.4 and above 4, 0.1 and above 3, else 2; no EPSS record counts
as 0); impact from the CVSS score bands, else from the severity NVD gives, then moved by the host's asset importance
(app/importance.py, the scanner's table). brain/tests/test_candidates.py and brain/tests/test_importance.py run both on
the same inputs. The importance is applied when a page or the API reads the candidates, so a change counts at once: on
an asset page the host's own, on the estate page the highest among the CVE's hosts.

Known exploited: when the scanner's published KEV list is loaded (app/feeds.py) it decides, both ways, and the page
shows the list's catalog version; only when no list is loaded does the NVD record's own known-exploited date count.
EPSS comes only from the published feed."""
import datetime as dt
import threading

from . import db as dbm, feeds as feedsm, importance as importancem, published, reasons, snapshot
from .nvd import parse, products, store

# Caps on one computation.
MAX_VERSIONS = 500                # product versions considered (the lookup cap), the most hosts first
MAX_PER_VERSION = 2000            # candidate CVEs kept for one product version
MAX_TRIPLES = 20000               # (CVE, product, version) candidates in all (the CVE cache holds at most 20,000 CVEs)
MAX_SEEN = 50000                  # first-seen rows kept; the oldest are removed first
PAGE = 50                         # rows per page on the asset page and the estate page
MAX_PAGE = 400
HOSTS_SHOWN = 50                  # host names listed under one CVE on the estate page
NOTICE_LINES = 5
RECENT_DAYS = 30
CHUNK = 500                       # ids per SQL IN list

SEV_IMPACT = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "unknown": 1}
SEVERITY_CODE = {"critical": "severity_critical", "high": "severity_high", "medium": "severity_medium", "low": "severity_low"}
WHAT_A_MATCH_PROVES = ("A version match means the version the scan read falls in the range a CVE's NVD record lists. "
                       "It does not show that the weakness is present: a vendor can backport a fix without changing the "
                       "version, a module can be off, and a banner can be changed.")


def _r(code, part, sets, value=None):
    rec = {"code": code, "part": part, "sets": sets}
    if value is not None:
        rec["value"] = value
    return rec


def _num(v, lo, hi):
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) and lo <= v <= hi else None


def label(cvss, severity, epss, known_exploited, importance=importancem.DEFAULT):
    """{"likelihood", "impact", "confidence", "reasons"} for one candidate. cvss: the NVD base score or None; severity:
    NVD's severity word or None; epss: the EPSS probability or None (no record); known_exploited: bool; importance: the
    host's asset importance, which moves impact last (as the scanner's scoring does)."""
    cvss, epss = _num(cvss, 0.0, 10.0), _num(epss, 0.0, 1.0)
    sev = severity.lower() if isinstance(severity, str) else "unknown"
    sev_code = SEVERITY_CODE.get(sev, "severity_info")
    # impact: the CVSS score bands, else the severity
    if cvss is not None and cvss > 0:
        impact = 5 if cvss >= 9.0 else 4 if cvss >= 7.0 else 3 if cvss >= 4.0 else 2
        ir = [_r("cvss", "impact", True, cvss), _r(sev_code, "impact", False)]
    else:
        impact = SEV_IMPACT.get(sev, 1)
        ir = [_r(sev_code, "impact", True)]
    code = importancem.TABLE[importance][1] if importance in importancem.TABLE else None
    if code:
        moved = importancem.adjust(impact, importance)
        ir.append(_r(code, "impact", moved != impact))
        impact = moved

    def epss_reason(sets):
        if epss is None:
            return _r("epss_none", "likelihood", sets)
        code = "epss_high" if epss >= 0.4 else "epss_medium" if epss >= 0.1 else "epss_low"
        return _r(code, "likelihood", sets, epss)
    if known_exploited:
        likelihood, lr = 5, [_r("kev", "likelihood", True), epss_reason(False)]
    else:
        e = epss or 0.0
        likelihood, lr = (4 if e >= 0.4 else 3 if e >= 0.1 else 2), [epss_reason(True)]
    return {"likelihood": likelihood, "impact": impact, "confidence": "possible",
            "reasons": lr + ir + [_r("version_match", "confidence", True)]}


def words(lab):
    """The labels and sentences shown for a label() result (every word from reasons.py's tables)."""
    rs = [{**r, "value": r.get("value"), "sentence": reasons.sentence(r["code"], r.get("value"))} for r in lab["reasons"]]
    conf = reasons.CONFIDENCE_WORDS["possible"]
    return {"likelihood": lab["likelihood"], "impact": lab["impact"], "likelihood_label": reasons.level_label(lab["likelihood"]),
            "impact_label": reasons.level_label(lab["impact"]), "confidence": "possible", "confidence_label": conf[0],
            "reasons": rs, "by_part": {p: [r for r in rs if r["part"] == p] for p in reasons.PARTS}}


# ---------------------------------------------------------------- feeds as loaded in the app database
def _chunks(ids):
    ids = sorted(ids)
    for i in range(0, len(ids), CHUNK):
        yield ids[i:i + CHUNK]


def feed_values(db, ids):
    """({id: epss}, {id: date added} or None when no KEV list is loaded, the feed state)."""
    st = feedsm.state(db)
    epss, kev = {}, ({} if st["loaded"] else None)
    for part in _chunks(ids):
        marks = ",".join("?" * len(part))
        for r in db.execute(f"SELECT cve, epss FROM feed_epss WHERE cve IN ({marks})", part):  # nosec B608 -- marks is only "?" placeholders
            epss[r["cve"]] = r["epss"]
        if kev is not None:
            for r in db.execute(f"SELECT cve, added FROM feed_kev WHERE cve IN ({marks})", part):  # nosec B608 -- marks is only "?" placeholders
                kev[r["cve"]] = r["added"]
    return epss, kev, st


# ---------------------------------------------------------------- computing the candidates
def _order(rows):
    """Known exploited first, then EPSS high to low, then newest published, then CVSS high to low; id last."""
    rows = sorted(rows, key=lambda r: r["id"])
    rows = sorted(rows, key=lambda r: -(r["score"] if r["score"] is not None else -1.0))
    rows = sorted(rows, key=lambda r: r["published"] or "", reverse=True)
    return sorted(rows, key=lambda r: (not r["known_exploited"], -(r["epss"] if r["epss"] is not None else -1.0)))


def compute(settings, db, pairs=None):
    """{"rows": [triple], "truncated": bool, "feeds": feed state}. A triple is one (CVE, product, version) with the
    hosts running that version, the CVE's checked fields, and its label; rows in the candidate order."""
    if pairs is None:
        if not db.execute("SELECT 1 FROM nvd_lookups WHERE answered_at IS NOT NULL LIMIT 1").fetchone():
            return {"rows": [], "truncated": False, "feeds": feedsm.state(db)}       # no answer: the snapshot is not read
        pairs = store.component_hosts(settings)
    keys = sorted(pairs, key=lambda k: (-len(pairs[k]), k[1], parse.version_key(k[2]) or ((0,), ""), k[2]))
    truncated = len(keys) > MAX_VERSIONS
    found = []
    for kind, pid, version in keys[:MAX_VERSIONS]:
        if len(found) >= MAX_TRIPLES:
            truncated = True
            break
        row = store.lookup(db, kind, pid, version)
        if not row or not row["answered_at"]:
            continue
        n = 0
        for c in store.cves_of(db, row["id"]):
            if not isinstance(c.get("id"), str) or not feedsm.CVE_RE.fullmatch(c["id"]):
                continue
            m = parse.match(c["entries"], pid, version)
            if m is None:
                continue
            n += 1
            if n > MAX_PER_VERSION or len(found) >= MAX_TRIPLES:
                truncated = True
                break
            found.append((c, m, pid, version, sorted(pairs[(kind, pid, version)])))
    epss, kev, st = feed_values(db, {c["id"] for c, *_ in found})
    rows = []
    for c, m, pid, version, hosts in found:
        if kev is not None:
            ke, added, source = c["id"] in kev, kev.get(c["id"]), "list"
        else:
            ke, added, source = bool(c.get("kev_added")), c.get("kev_added"), "nvd"
        score = c.get("score") if isinstance(c.get("score"), (int, float)) and not isinstance(c.get("score"), bool) else None
        lab = label(score, c.get("severity"), epss.get(c["id"]), ke)
        rows.append({"id": c["id"], "product": pid, "product_name": products.NAMES[pid], "version": version, "hosts": hosts,
                     "published": (c.get("published") or "")[:10] or None, "severity": c.get("severity"), "score": score,
                     "cvss_version": c.get("cvss_version"), "known_exploited": ke, "kev_added": added if ke else None,
                     "kev_source": source, "epss": epss.get(c["id"]), "epss_pct": pct(epss.get(c["id"])), "range": m["range"],
                     "range_unclear": m["unclear"],
                     **words(lab)})
    return {"rows": _order(rows), "truncated": truncated, "feeds": st}


# ---------------------------------------------------------------- one computed result, kept in memory
# compute() reads the snapshot's component rows and the stored answers; its result depends only on the verified
# snapshot, the stored NVD answers (nvd_generation, bumped by triggers on every write), and the loaded feeds. One
# result is kept per process with the key it was computed for; the tick computes it, and a request computes only when
# the key it sees has no result yet, one at a time.
_lock = threading.Lock()
_cached = {"key": None, "value": None}


def _db_key(db):
    gen = db.execute("SELECT n FROM nvd_generation WHERE id=1").fetchone()
    loaded = db.execute("SELECT loaded_at, epss_sha, kev_sha FROM feed_state WHERE id=1").fetchone()
    return gen[0] if gen else None, tuple(loaded) if loaded else None


def cache_key(settings, db):
    st = snapshot.current(settings.published_dir, settings.snapshot_cache, settings.snapshot_max_mb * snapshot.MIB)
    return (settings.db_path, settings.published_dir, st.info.get("sha256") if st.ok else None, *_db_key(db))


def current(settings, db):
    """The candidates for the current snapshot, answers, and feeds: the kept result when its key still holds, else
    computed once (under a lock, so two requests never compute at the same time)."""
    key = cache_key(settings, db)
    if _cached["key"] == key:
        return _cached["value"]
    with _lock:
        if _cached["key"] == key:
            return _cached["value"]
        value = compute(settings, db)
        _cached.update(key=key, value=value)
        return value


def forget():
    """Drop the kept results (tests)."""
    with _lock:
        _cached.update(key=None, value=None)
    with _pinned_lock:
        _pinned.update(key=None, value=None)


# ---------------------------------------------------------------- the candidates of one given snapshot (the analyst)
# An analyst run reads the snapshot it pinned at its start. pinned() computes the candidates from that snapshot's
# component rows, read through the run's own open connection: it never resolves the current snapshot, so it never
# verifies, copies, or prunes a snapshot file. One result is kept, under a key holding that snapshot's SHA-256 with
# the NVD generation and the loaded feeds. The work is compute()'s, with its caps (500 product versions, 2,000 CVEs
# per version, 20,000 candidates), plus one read of at most 200,000 rows of each snapshot table
# (store.component_hosts_in), under the connection's query deadline.
_pinned_lock = threading.Lock()
_pinned = {"key": None, "value": None}


def pinned(settings, db, state, c):
    """{"rows", "truncated", "feeds", "components"} for the snapshot `state` read through its open connection c.
    "components" is store.component_hosts_in(c): {(kind, product, version): hosts} after the per-host limits. A query
    past c's deadline raises snapshot.Timeout."""
    key = (settings.db_path, state.info.get("sha256"), *_db_key(db))
    with _pinned_lock:
        if _pinned["key"] == key:
            return _pinned["value"]
        comps = store.component_hosts_in(c)
        if db.execute("SELECT 1 FROM nvd_lookups WHERE answered_at IS NOT NULL LIMIT 1").fetchone():
            value = compute(settings, db, comps)
        else:
            value = {"rows": [], "truncated": False, "feeds": feedsm.state(db)}
        value["components"] = comps
        _pinned.update(key=key, value=value)
        return value


def pct(v):
    """An EPSS probability as reasons.percent writes it ("90%", "1.2%", "under 0.1%"); None when there is no record."""
    return None if v is None else reasons.percent(v)


def recent_cutoff(today=None):
    return ((today or dt.datetime.now(dt.timezone.utc).date()) - dt.timedelta(days=RECENT_DAYS)).isoformat()


def keep(rows, recent=False, kev=False, product=None, new_keys=None):
    out = rows
    if recent:
        cut = recent_cutoff()
        out = [r for r in out if r["published"] and r["published"] >= cut]
    if kev:
        out = [r for r in out if r["known_exploited"]]
    if product:
        out = [r for r in out if r["product"] == product]
    if new_keys is not None:
        out = [r for r in out if (r["id"], r["product"], r["version"]) in new_keys]
    return out


def _page(rows, page):
    page = min(max(1, page or 1), MAX_PAGE)
    return rows[(page - 1) * PAGE: page * PAGE], page, len(rows) > page * PAGE


def with_importance(row, importance):
    """A candidate row labelled again with an asset importance (the row as compute() made it, at normal)."""
    out = dict(row, importance=importance)
    if importance != importancem.DEFAULT:
        out.update(words(label(row["score"], row["severity"], row["epss"], row["known_exploited"], importance)))
    return out


def host_rows(settings, db, host, got=None):
    """(the candidates of one host in the candidate order, labelled with its asset importance; the computed result).
    got: a computed result (pinned() for an analyst run); by default the current snapshot's (current()). The asset page
    and the analyst's candidate_cves tool both read them here."""
    got = current(settings, db) if got is None else got
    imp = importancem.get(db, host)
    return [with_importance({k: v for k, v in r.items() if k != "hosts"}, imp) for r in got["rows"] if host in r["hosts"]], got


def for_host(c, host, recent=False, kev=False, page=1):
    """The asset page's candidates for one host: {"rows", "count", "page", "more", "filters", "feeds", "truncated"}.
    Impact counts the host's asset importance."""
    mine, got = host_rows(c.settings, c.db, host)
    sel = keep(mine, recent, kev)
    rows, page, more = _page(sel, page)
    from . import checks
    checks.annotate(c, rows, host=host)          # the check words, outcome and form of each row
    return {"rows": rows, "count": len(sel), "total": len(mine), "page": page, "more": more,
            "filters": {"recent": recent, "kev": kev}, "feeds": _feeds_words(got["feeds"]), "truncated": got["truncated"]}


def estate(c, recent=False, kev=False, product=None, new=False, page=1):
    """One row per CVE across the estate: the hosts it affects (count and the first HOSTS_SHOWN names) and the product
    versions, in the candidate order, with the filters and a page."""
    got = current(c.settings, c.db)
    new_keys = new_triples(c.db, c.session["user_id"], got["rows"]) if new else None
    sel = keep(got["rows"], recent, kev, product, new_keys)
    by = {}
    for r in sel:
        e = by.get(r["id"])
        if e is None:
            e = by[r["id"]] = {k: v for k, v in r.items() if k not in ("hosts", "product", "product_name", "version", "range",
                                                                      "range_unclear")}
            e["versions"], e["host_set"] = [], set()
        e["versions"].append({"product": r["product"], "product_name": r["product_name"], "version": r["version"],
                              "range": r["range"], "range_unclear": r["range_unclear"], "hosts": len(r["hosts"]),
                              "all_hosts": sorted(r["hosts"])})
        e["host_set"].update(r["hosts"])
    rows = []
    settings_ = importancem.all_settings(c.db)
    for e in by.values():
        hosts = sorted(e.pop("host_set"))
        # impact counts the highest asset importance among the CVE's hosts
        top = max((settings_.get(h, importancem.DEFAULT) for h in hosts), key=importancem.rank, default=importancem.DEFAULT)
        e.update(with_importance(e, top))
        e["host_count"], e["hosts"], e["hosts_more"] = len(hosts), hosts[:HOSTS_SHOWN], max(0, len(hosts) - HOSTS_SHOWN)
        e["all_hosts"] = hosts
        # a name the scanner wrote is linked only when it has the host-name form; any other name is plain text
        e["host_links"] = [{"name": h, "link": published.is_hostname(h)} for h in e["hosts"]]
        rows.append(e)
    rows = _order(rows)
    shown, page, more = _page(rows, page)
    from . import checks
    checks.annotate(c, shown)                    # the check words, outcome and forms of the rows on this page
    for r in rows:
        r.pop("all_hosts", None)
        for v in r["versions"]:
            v.pop("all_hosts", None)
    names = sorted({(r["product"], r["product_name"]) for r in got["rows"]}, key=lambda x: x[1].lower())
    return {"rows": shown, "count": len(rows), "page": page, "more": more, "products": [{"id": p, "name": n} for p, n in names],
            "filters": {"recent": recent, "kev": kev, "product": product, "new": new}, "feeds": _feeds_words(got["feeds"]),
            "truncated": got["truncated"]}


def _feeds_words(st):
    return {"loaded": st["loaded"], "kev_version": st["kev_version"], "epss_date": st["epss_date"],
            "kev_source": "list" if st["loaded"] else "nvd"}


# ---------------------------------------------------------------- first seen, the marker, and the Overview notice
def stamp():
    """A first-seen or marker time with microseconds, so a triple recorded after a "Mark as seen" always sorts after it."""
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def record_seen(settings, now=None):
    """From the background tick: give each current (CVE, product, version) its first-seen time, once. The time is
    taken inside the write transaction (a "Mark as seen" runs either wholly before it or wholly after it). Past
    MAX_SEEN rows, the oldest triples that are not current are removed; a current triple is never removed or
    re-dated. Returns the number of new rows."""
    db = dbm.connect(settings.db_path)
    try:
        if not db.execute("SELECT 1 FROM nvd_lookups WHERE answered_at IS NOT NULL LIMIT 1").fetchone():
            return 0                    # no stored answer: no candidate, and the snapshot is not read
        got = current(settings, db)
        keys = {(r["id"], r["product"], r["version"]) for r in got["rows"]}
        db.execute("BEGIN IMMEDIATE")
        try:
            t = now or stamp()
            before = db.total_changes
            db.executemany("INSERT OR IGNORE INTO candidate_seen(cve, product, version, first_seen) VALUES(?,?,?,?)",
                           [(c, p, v, t) for c, p, v in sorted(keys)])
            added = db.total_changes - before
            n = db.execute("SELECT COUNT(*) FROM candidate_seen").fetchone()[0]
            if n > MAX_SEEN:
                old = [(r["cve"], r["product"], r["version"]) for r in db.execute(
                    "SELECT cve, product, version FROM candidate_seen ORDER BY first_seen, cve, product, version")]
                gone = [k for k in old if k not in keys][:n - MAX_SEEN]
                db.executemany("DELETE FROM candidate_seen WHERE cve=? AND product=? AND version=?", gone)
            db.execute("COMMIT")
        except BaseException:
            db.execute("ROLLBACK")
            raise
        return added
    finally:
        db.close()


def marker(db, user_id):
    r = db.execute("SELECT seen_at FROM candidate_marker WHERE user_id=?", (user_id,)).fetchone()
    return r["seen_at"] if r else None


def new_triples(db, user_id, rows):
    """The (CVE, product, version) keys among rows first seen after this person's marker (every recorded one when they
    have never marked)."""
    at = marker(db, user_id)
    want = {(r["id"], r["product"], r["version"]) for r in rows}
    out = set()
    for r in db.execute("SELECT cve, product, version FROM candidate_seen WHERE first_seen > ?", (at or "",)):
        k = (r["cve"], r["product"], r["version"])
        if k in want:
            out.add(k)
    return out


def notice(c):
    """The Overview notice: {"lines", "count"} for the candidates new to this person (None when nothing is new). Each
    line is built from fixed words and checked values only."""
    got = current(c.settings, c.db)
    new = new_triples(c.db, c.session["user_id"], got["rows"])
    rows = [r for r in got["rows"] if (r["id"], r["product"], r["version"]) in new]
    if not rows:
        return None
    lines = []
    for r in rows[:NOTICE_LINES]:
        n = len(r["hosts"])
        lines.append({"id": r["id"], "product": r["product"], "version": r["version"], "hosts": list(r["hosts"]),
                      "text": f"{r['id']}{', known exploited' if r['known_exploited'] else ''}, affects {n} "
                              f"host{'' if n == 1 else 's'} running {r['product_name']} {r['version']}"})
    from . import checks
    checks.annotate(c, lines)                    # whether each has a check, and its "Check this" form
    for line in lines:
        line.pop("hosts")
    return {"lines": lines, "count": len(rows)}


def mark_seen(db, user_id, actor, address, count):
    """Move this person's marker to now; audited in the same transaction."""
    from . import audit
    db.execute("BEGIN IMMEDIATE")
    try:
        db.execute("INSERT INTO candidate_marker(user_id, seen_at) VALUES(?, ?) ON CONFLICT(user_id) DO UPDATE SET "
                   "seen_at=excluded.seen_at", (user_id, stamp()))
        audit.write(db, actor, "candidates-seen", detail=f"{int(count)} new candidate(s) marked as seen", address=address)
        db.execute("COMMIT")
    except BaseException:
        db.execute("ROLLBACK")
        raise
