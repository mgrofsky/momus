"""The lookup cache, the gate, and the scheduler's step.

What is looked up: every distinct (product, version) in the newest published result of each version watch, where the
scanner reported a version that passes parse.VERSION_RE (the product is the one the result names); every distinct
(product, version) among the components the newest verified snapshot records for each host's newest run, where the
component's name is exactly one in the product map (app/nvd/products.py) and its version, used exactly as stored,
passes the same strict form; and the CVE ids listed in each watch definition (for floor suggestions). Nothing else.
One lookup per (product, version), however many hosts run it and whichever source wants it; a product with two NVD
pairs makes one request per pair within that lookup.

What one scanned host can add: a host that reports more than MAX_HOST_VERSIONS (3) distinct versions of one product
adds none of them, and a host adds at most MAX_HOST_PAIRS (12) pairs (by product id, then version). Within the cap of
MAX_LOOKUPS (500) the version-watch versions come first, then the watch definitions' CVE ids, then component pairs by
the number of hosts that add them, then product id and version.

The gate (gate()) is the only way to a client: lookups on (MOMUS_NVD_LOOKUPS=1), the proxy setting valid, and the
confirmation current for the statement as it reads now. open_client() calls it before it builds the HTTP client.

step() is run by the scheduler thread, at most one lookup per call. It never holds a database transaction open
during the HTTP call: the limiter slot is claimed in one short transaction before each request, and the answer is
stored in another afterwards. Any failure is caught and recorded with a fixed reason; nothing raises out of step()."""
import datetime as dt
import json
import sqlite3
import threading
import time

from .. import audit, db as dbm, published, snapshot, watches as watchesm
from ..db import iso
from . import client as clientm, consent, limiter, parse, products

MAX_LOOKUPS = 500
MAX_CVES = 20000
MAX_PAGES = 5
PAGE_WAIT_MAX = 60.0              # longest wait for the limiter between two pages of one lookup
VERSION, CVE = "version", "cve"


class NotAllowed(RuntimeError):
    pass


def gate(settings, db):
    """None when a request may be made; otherwise the state in one word: off, proxy-invalid, unconfirmed."""
    if not settings.nvd_lookups:
        return "off"
    if settings.nvd_proxy_invalid:
        return "proxy-invalid"
    if not consent.current(db, settings):
        return "unconfirmed"
    return None


def open_client(settings, db, transport=None):
    """The only place the HTTP client is built, and only past the gate. `transport`: the tests' mock transport."""
    why = gate(settings, db)
    if why:
        raise NotAllowed(why)
    return clientm.build_http(settings, transport=transport)


# ---------------------------------------------------------------- the limiter's state
def load_state(db):
    r = db.execute("SELECT value FROM nvd_state WHERE id=1").fetchone()
    if not r:
        return limiter.empty()
    try:
        return limiter.clean(json.loads(r["value"]))
    except ValueError:
        return limiter.empty()


def save_state(db, state):
    db.execute("INSERT INTO nvd_state(id, value) VALUES(1, ?) ON CONFLICT(id) DO UPDATE SET value=excluded.value",
               (json.dumps(limiter.clean(state), sort_keys=True),))


def _tx(db, fn):
    db.execute("BEGIN IMMEDIATE")
    try:
        out = fn()
        db.execute("COMMIT")
        return out
    except BaseException:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise


def claim(db, keyed, clock, settings=None):
    """Claim one request slot: 0 when claimed (recorded), else the seconds to wait. One short transaction. With
    settings, the gate is checked again first (NotAllowed): a withdrawal stops the next request, not the next lookup."""
    def go():
        if settings is not None:
            why = gate(settings, db)
            if why:
                raise NotAllowed(why)
        st = load_state(db)
        w = limiter.wait_for(st, clock(), keyed)
        if w > 0:
            return w
        save_state(db, limiter.record_request(st, clock(), keyed))
        return 0
    return _tx(db, go)


# ---------------------------------------------------------------- what is looked up
MAX_SNAPSHOT_ROWS = 200000        # rows read from the snapshot per query when building what is wanted
MAX_HOST_VERSIONS = 3             # a host reporting more distinct versions of one product adds none of them
MAX_HOST_PAIRS = 12               # pairs one host adds at most (by product id, then version)
HOST_VERSIONS, HOST_CAP = "host-versions", "host-cap"


def host_pairs(pairs):
    """One host's strict (product, version) pairs -> (the pairs it adds, {pair: why not}) under the per-host limits."""
    by_product = {}
    for pid, version in pairs:
        by_product.setdefault(pid, set()).add(version)
    why, ok = {}, []
    for pid, versions in by_product.items():
        if len(versions) > MAX_HOST_VERSIONS:
            why.update({(pid, v): HOST_VERSIONS for v in versions})
        else:
            ok += [(pid, v) for v in versions]
    ok.sort(key=lambda pv: (pv[0], parse.version_key(pv[1]) or ((0,), ""), pv[1]))
    why.update({pv: HOST_CAP for pv in ok[MAX_HOST_PAIRS:]})
    return set(ok[:MAX_HOST_PAIRS]), why


def component_hosts(settings):
    """{(VERSION, product, version): {host names}} from the newest verified snapshot (component_hosts_in). {} when
    there is no verified snapshot or it cannot be read in time."""
    st = snapshot.current(settings.published_dir, settings.snapshot_cache, settings.snapshot_max_mb * snapshot.MIB)
    if not st.ok:
        return {}
    try:
        c = snapshot.connect(st, settings.snapshot_query_seconds)
    except (sqlite3.Error, OSError):
        return {}
    try:
        return component_hosts_in(c)
    except (snapshot.Timeout, sqlite3.Error):
        return {}
    finally:
        c.close()


def component_hosts_in(c):
    """{(VERSION, product, version): {host names}} from one open snapshot connection: for each host, the components of
    its newest run whose name is exactly a mapped component name and whose version passes the strict form as stored
    (and is not skipped), within the per-host limits (host_pairs). At most MAX_SNAPSHOT_ROWS rows of each table are
    read. A query past the connection's deadline raises snapshot.Timeout (or sqlite3.Error)."""
    per_host = {}
    newest = {}
    for r in c.execute("SELECT a.hostname AS h, a.run_id AS run, r.seq AS seq FROM asset_observations a "
                       "JOIN runs r ON r.run_id=a.run_id LIMIT ?", (MAX_SNAPSHOT_ROWS,)):
        seq = r["seq"] if isinstance(r["seq"], int) and not isinstance(r["seq"], bool) else -1
        if isinstance(r["h"], str) and isinstance(r["run"], str) and (r["h"] not in newest or seq > newest[r["h"]][0]):
            newest[r["h"]] = (seq, r["run"])
    names = sorted(products.BY_COMPONENT)
    marks = ",".join("?" * len(names))
    for r in c.execute(f"SELECT run_id, hostname, name, version FROM asset_components WHERE name IN ({marks}) LIMIT ?",  # nosec B608 -- marks is only "?" placeholders; every value is a bound parameter
                       (*names, MAX_SNAPSHOT_ROWS)):
        h, name, version = r["hostname"], r["name"], r["version"]
        pid = products.product_of(name)                 # exact equality on a str, checked again here
        if pid is None or not isinstance(h, str) or newest.get(h, (None, None))[1] != r["run_id"]:
            continue
        if not parse.valid_version(version) or skipped_version(pid, version):
            continue
        per_host.setdefault(h, set()).add((pid, version))
    out = {}
    for h, pairs in per_host.items():
        for pid, version in host_pairs(pairs)[0]:
            out.setdefault((VERSION, pid, version), set()).add(h)
    return out


class Wanted(dict):
    """{(kind, product, ref): number of hosts}, with .watch: the version keys a version-watch result wants."""
    watch = frozenset()


def wanted_hosts(settings, db, components=None):
    """{(kind, product, ref): number of hosts} for the current watches, their newest published results, and the newest
    snapshot's components (or `components`, component_hosts_in() of a given snapshot). A version seen by both sources
    is one entry; its hosts are counted once."""
    hosts, watch = {}, set()
    for w in watchesm.all_watches(db):
        for c in w["cves"]:
            if isinstance(c, str) and watchesm.CVE_RE.fullmatch(c):
                hosts.setdefault((CVE, "", c), set())
        res = published.watch_result(settings.published_dir, w["id"])["result"]
        if res:
            for k, hs in result_version_hosts(res).items():
                hosts.setdefault(k, set()).update(hs)
                watch.add(k)
    for k, hs in (component_hosts(settings) if components is None else components).items():
        hosts.setdefault(k, set()).update(hs)
    out = Wanted({k: len(v) for k, v in hosts.items()})
    out.watch = frozenset(watch)
    return out


def wanted(settings, db):
    """{(kind, product, ref)}: every lookup wanted now (see wanted_hosts)."""
    return set(wanted_hosts(settings, db))


OPENSSL_MIN_MAJOR = watchesm.MIN_FLOOR_MAJOR["openssl"]      # 3: version watch reads OpenSSL 1.1.1t as 1.1.1
NOT_OPENSSL_1 = "Not looked up: version watch does not read OpenSSL 1.x release letters."


def skipped_version(product, version):
    """Why a version the result reports is not looked up (words), or None. OpenSSL below 3.0: the release letter that
    names the fix (1.1.1t) is not in what version watch reads, so a lookup would list CVEs a patched host does not have."""
    if product == "openssl" and parse.version_key(version) and parse.version_key(version)[0][0] < OPENSSL_MIN_MAJOR:
        return NOT_OPENSSL_1
    return None


def result_version_hosts(res):
    """{(VERSION, product, version): {host names}} from one version-watch result."""
    product = (res.get("watch") or {}).get("product")
    if product not in parse.CPE_PRODUCTS:
        return {}
    out = {}
    for h in res.get("hosts") or []:
        if parse.valid_version(h.get("version")) and not skipped_version(product, h["version"]):
            out.setdefault((VERSION, product, h["version"]), set()).add(h.get("hostname"))
    return out


def result_versions(res):
    return set(result_version_hosts(res))


def group(k, watch):
    """0: a version a version-watch result wants; 1: a CVE id from a watch definition; 2: a component pair."""
    return 1 if k[0] == CVE else (0 if k in watch else 2)


def _rank(k, counts, watch):
    return (group(k, watch), -counts.get(k, 0), k[1], parse.version_key(k[2]) if k[0] == VERSION else ((0,), ""), k[2])


def ranked(want):
    """The wanted lookups in their fixed order: the version-watch versions, then the watch definitions' CVE ids (both
    the operator's own), then component pairs by the number of hosts that add them, ties by product id and version.
    `want` is wanted_hosts(); a plain set counts every version as a watch version and every host count as 0."""
    counts = want if isinstance(want, dict) else {}
    watch = want.watch if isinstance(want, Wanted) else {k for k in want if k[0] == VERSION}
    return sorted(want, key=lambda k: _rank(k, counts, watch))


def limited(want):
    """(the stable first MAX_LOOKUPS wanted lookups, how many more are wanted), in ranked() order, so the same ones are
    looked up every time and nothing churns."""
    ordered = ranked(want)
    return set(ordered[:MAX_LOOKUPS]), max(len(ordered) - MAX_LOOKUPS, 0)


def kept_now(settings, db):
    """limited(wanted_hosts(...))[0]: the lookups within the cap now."""
    return limited(wanted_hosts(settings, db))[0]


def watch_wanted(settings, db, wid):
    w = watchesm.get(db, wid)
    out = set()
    if w:
        out |= {(CVE, "", c) for c in w["cves"]}
        res = published.watch_result(settings.published_dir, wid)["result"]
        if res:
            out |= result_versions(res)
    return out


def queue_watch(settings, db, wid):
    """"Look up now": every lookup of one watch is asked again at the next allowed tick. Returns how many."""
    items = watch_wanted(settings, db, wid)
    t = iso()

    def go():
        for kind, product, ref in sorted(items):
            if not ((kind == CVE and product == "") or (kind == VERSION and products.is_product(product))):
                continue
            db.execute("INSERT INTO nvd_queue(kind, product, ref, wanted_at) VALUES(?,?,?,?) "
                       "ON CONFLICT(kind, product, ref) DO UPDATE SET wanted_at=excluded.wanted_at", (kind, product, ref, t))
        return len(items)
    return _tx(db, go)


def rows(db):
    return {(r["kind"], r["product"], r["ref"]): dict(r) for r in db.execute("SELECT * FROM nvd_lookups")}


def next_due(settings, db, now):
    """The next lookup to make: ("version", product, version) or ("cve", [ids]); None when nothing is due. Asked for
    ("Look up now") first, then never asked, versions before CVE ids, then the oldest answer older than the refresh
    interval."""
    wh = wanted_hosts(settings, db)
    order_all = ranked(wh)
    want = set(order_all[:MAX_LOOKUPS])
    if not want:
        return None
    pos = {k: i for i, k in enumerate(order_all)}
    have = rows(db)
    queued = {(r["kind"], r["product"], r["ref"]) for r in db.execute("SELECT kind, product, ref FROM nvd_queue")} & want
    stale_before = iso(now - dt.timedelta(hours=settings.nvd_refresh_hours))

    def due(k):
        r = have.get(k)
        # a failed lookup is due again at once: the limiter's back-off (global) decides when the next request goes
        return k in queued or r is None or r["state"] == "failed" or r["fetched_at"] < stale_before

    def order(k):
        r = have.get(k)
        return (0 if k in queued else 1, 0 if r is None else 1, group(k, wh.watch), r["fetched_at"] if r else "", pos[k])

    due_items = sorted((k for k in want if due(k)), key=order)
    if not due_items:
        return None
    first = due_items[0]
    if first[0] == VERSION:
        return (VERSION, first[1], first[2])
    ids = [k[2] for k in due_items if k[0] == CVE][:clientm.MAX_CVE_IDS]
    return (CVE, ids)


# ---------------------------------------------------------------- one lookup
MAX_TOTAL = 1_000_000            # a totalResults above this is not believed (NVD holds about 300,000 CVEs)


def fetch_all(db, http, target, key, keyed, clock, sleep, settings=None):
    """Every page of one lookup -> {"cves", "total", "skipped", "incomplete"}; client.Failed on a failed request,
    NotAllowed when the gate closes between two requests. A product with two NVD pairs is asked once per pair, each
    with its own pages (at most MAX_PAGES each); a failure of either fails the lookup, and total counts each CVE once
    (the distinct CVEs stored plus those that failed validation); with one pair it is what NVD reported."""
    cves, skipped, total, incomplete, first = {}, 0, 0, False, True
    pairs = len(products.PAIRS.get(target[1], ((),))) if target[0] == VERSION else 1
    for pair in range(pairs):
        start, pair_total = 0, 0
        for page in range(MAX_PAGES + 1):
            if page == MAX_PAGES:
                incomplete = True
                break
            url = (clientm.version_query(target[1], target[2], start, pair) if target[0] == VERSION
                   else clientm.cve_query(target[1], start))
            waited = 0.0
            while True:
                w = claim(db, keyed, clock, settings)
                if w <= 0:
                    break
                if first or waited + w > PAGE_WAIT_MAX:
                    raise clientm.Failed("rate-wait")
                sleep(w)
                waited += w
            first = False
            doc = clientm.fetch(http, url, key)
            try:
                p = parse.clean_page(doc, target[1] if target[0] == VERSION else None)
            except parse.BadShape:
                raise clientm.Failed("bad-shape", 200) from None
            # the paging numbers are checked before the next page is computed: start index as asked, page size 0 to
            # 2,000 (0 only for an empty answer), total 0 to MAX_TOTAL
            if (p["start"] != start or not 0 <= p["per_page"] <= parse.MAX_VULNS_PER_PAGE or not 0 <= p["total"] <= MAX_TOTAL
                    or (p["per_page"] == 0 and p["total"] > start)):
                raise clientm.Failed("bad-paging", 200)
            pair_total = p["total"]
            skipped += p["skipped"]
            incomplete = incomplete or p["over"] > 0
            for c in p["cves"]:
                cves[c["id"]] = c
            start += p["per_page"]
            if p["per_page"] == 0 or start >= pair_total:
                break
        total += pair_total
    if pairs > 1:
        total = len(cves) + skipped
    return {"cves": list(cves.values()), "total": min(total, MAX_TOTAL), "skipped": skipped, "incomplete": incomplete}


def _put_cve(db, c, t):
    entries = json.dumps(c["entries"], sort_keys=True, separators=(",", ":"))
    db.execute("INSERT INTO nvd_cves(id, published, last_modified, vuln_status, description, description_shortened, severity, score, "
               "cvss_version, kev_added, kev_due, kev_name, kev_action, entries, stored_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
               "ON CONFLICT(id) DO UPDATE SET published=excluded.published, last_modified=excluded.last_modified, "
               "vuln_status=excluded.vuln_status, description=excluded.description, description_shortened=excluded.description_shortened, "
               "severity=excluded.severity, score=excluded.score, cvss_version=excluded.cvss_version, kev_added=excluded.kev_added, "
               "kev_due=excluded.kev_due, kev_name=excluded.kev_name, kev_action=excluded.kev_action, entries=excluded.entries, "
               "stored_at=excluded.stored_at",
               (c["id"], c["published"], c["last_modified"], c["vuln_status"], c["description"], 1 if c["description_shortened"] else 0,
                c["severity"], c["score"], c["cvss_version"], c["kev_added"], c["kev_due"], c["kev_name"], c["kev_action"], entries, t))


def _put_lookup(db, kind, product, ref, state, reason, t, answer=None):
    """Upsert one lookup row; with an answer, replace its CVE links. Returns the row id. The product is checked
    against the product map here (the table's CHECK holds only its form)."""
    if not ((kind == CVE and product == "") or (kind == VERSION and products.is_product(product))):
        raise ValueError("not a product in the product map")
    db.execute("INSERT INTO nvd_lookups(kind, product, ref, state, reason, fetched_at, answered_at, total, stored, skipped) "
               "VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(kind, product, ref) DO UPDATE SET state=excluded.state, reason=excluded.reason, "
               "fetched_at=excluded.fetched_at, answered_at=COALESCE(excluded.answered_at, nvd_lookups.answered_at), "
               "total=CASE WHEN excluded.answered_at IS NULL THEN nvd_lookups.total ELSE excluded.total END, "
               "stored=CASE WHEN excluded.answered_at IS NULL THEN nvd_lookups.stored ELSE excluded.stored END, "
               "skipped=CASE WHEN excluded.answered_at IS NULL THEN nvd_lookups.skipped ELSE excluded.skipped END",
               (kind, product, ref, state, reason, t, t if answer is not None else None,
                *((answer["total"], len(answer["ids"]), answer["skipped"]) if answer is not None else (0, 0, 0))))
    lid = db.execute("SELECT id FROM nvd_lookups WHERE kind=? AND product=? AND ref=?", (kind, product, ref)).fetchone()["id"]
    if answer is not None:
        db.execute("DELETE FROM nvd_lookup_cves WHERE lookup_id=?", (lid,))
        db.executemany("INSERT OR IGNORE INTO nvd_lookup_cves(lookup_id, cve_id) VALUES(?,?)", [(lid, i) for i in answer["ids"]])
    db.execute("DELETE FROM nvd_queue WHERE kind=? AND product=? AND ref=?", (kind, product, ref))
    return lid


def store_answer(db, target, res, t, keep=()):
    def go():
        for c in res["cves"]:
            _put_cve(db, c, t)
        state = "incomplete" if res["incomplete"] else "answered"
        reason = "too-many-pages" if res["incomplete"] else None
        if target[0] == VERSION:
            _put_lookup(db, VERSION, target[1], target[2], state, reason, t,
                        {"total": res["total"], "skipped": res["skipped"], "ids": [c["id"] for c in res["cves"]]})
        else:
            got = {c["id"] for c in res["cves"]}
            for cid in target[1]:
                _put_lookup(db, CVE, "", cid, state, reason, t,
                            {"total": 1 if cid in got else 0, "skipped": 0, "ids": [cid] if cid in got else []})
        prune(db, keep)
    _tx(db, go)


def store_failure(db, target, reason, t):
    refs = [(VERSION, target[1], target[2])] if target[0] == VERSION else [(CVE, "", c) for c in target[1]]

    def go():
        for kind, product, ref in refs:
            _put_lookup(db, kind, product, ref, "failed", reason, t)
    _tx(db, go)


def prune(db, keep=()):
    """At most MAX_LOOKUPS lookups and MAX_CVES CVE rows. A wanted lookup (keep) is never removed: lookups no longer
    wanted go, oldest attempt first; CVE rows no lookup refers to are removed. (next_due only ever looks up the stable
    first MAX_LOOKUPS wanted, so the wanted rows alone stay within the lookup cap.)"""
    keep = set(keep)
    unwanted = sorted((dict(r) for r in db.execute("SELECT id, kind, product, ref, fetched_at FROM nvd_lookups")
                       if (r["kind"], r["product"], r["ref"]) not in keep), key=lambda r: (r["fetched_at"], r["id"]))
    n = db.execute("SELECT COUNT(*) FROM nvd_lookups").fetchone()[0]
    for r in unwanted[:max(n - MAX_LOOKUPS, 0)]:
        db.execute("DELETE FROM nvd_lookups WHERE id=?", (r["id"],))
    unwanted = unwanted[max(n - MAX_LOOKUPS, 0):]
    db.execute("DELETE FROM nvd_cves WHERE id NOT IN (SELECT cve_id FROM nvd_lookup_cves)")
    while unwanted and db.execute("SELECT COUNT(*) FROM nvd_cves").fetchone()[0] > MAX_CVES:
        db.execute("DELETE FROM nvd_lookups WHERE id=?", (unwanted.pop(0)["id"],))
        db.execute("DELETE FROM nvd_cves WHERE id NOT IN (SELECT cve_id FROM nvd_lookup_cves)")
    db.execute("DELETE FROM nvd_queue WHERE (kind, product, ref) NOT IN (SELECT kind, product, ref FROM nvd_lookups) "
               "AND wanted_at < ?", (iso(dbm.now() - dt.timedelta(days=7)),))


def _after(db, ok, clock):
    """Record success or failure in the limiter; audit the turn to a failed state once."""
    def go():
        st = load_state(db)
        if ok:
            save_state(db, limiter.record_success(st))
            return
        st = limiter.record_failure(st, clock())
        if st["failures"] >= limiter.FAILED_AFTER and not st["failed_audited"]:
            audit.write(db, "scheduler", "nvd-failed", target="services.nvd.nist.gov",
                        detail=f"{st['failures']} failed lookups in a row; next try in {int(st['backoff'])} s")
            st["failed_audited"] = 1
        save_state(db, st)
    _tx(db, go)


def step(settings, now=None, clock=time.time, sleep=time.sleep, transport=None):
    """At most one lookup. Returns a short outcome word (for tests and the log): off, proxy-invalid, unconfirmed,
    idle, waiting, answered, incomplete, failed:<reason>."""
    now = now or dbm.now()
    db = dbm.connect(settings.db_path)
    try:
        why = gate(settings, db)
        if why:
            return why
        target = next_due(settings, db, now)
        if target is None:
            return "idle"
        keyed = bool(settings.nvd_key)
        if limiter.wait_for(load_state(db), clock(), keyed) > 0:
            return "waiting"
        t = iso(now)
        http = None
        try:                      # one catch around the whole attempt: building the client, the queries, every page
            http = open_client(settings, db, transport)
            res = fetch_all(db, http, target, settings.nvd_key.reveal() or None, keyed, clock, sleep, settings)
        except NotAllowed as e:   # the gate closed between two requests: nothing more is sent, nothing is a failure
            return str(e)
        except Exception as e:
            if isinstance(e, clientm.Failed) and e.reason == "rate-wait":
                return "waiting"
            reason, status = ((e.reason if e.reason in clientm.REASONS else "network"), e.status) if isinstance(e, clientm.Failed) \
                else ("refused" if isinstance(e, clientm.RefusedQuery) else "error", None)
            clientm.log_failure(reason, status)
            store_failure(db, target, reason, t)
            _after(db, False, clock)
            return f"failed:{reason}"
        finally:
            if http is not None:
                try:
                    http.close()
                except Exception:  # nosec B110 -- best-effort close of the HTTP client after the tick; failures are recorded by the lookup itself
                    pass
        store_answer(db, target, res, t, keep=kept_now(settings, db))
        _after(db, True, clock)
        return "incomplete" if res["incomplete"] else "answered"
    finally:
        db.close()


_running = threading.Lock()


def kick(settings, now=None):
    """Called from the scheduler's tick: run step() in its own thread so a slow answer never holds up the schedule
    loop. At most one lookup at a time; a call while one runs does nothing."""
    if not settings.nvd_lookups:
        return False
    if not _running.acquire(blocking=False):
        return False

    def run():
        try:
            step(settings, now)
        except Exception as e:      # never let a lookup break the scheduler
            print(f"nvd: lookup step failed: {type(e).__name__}", flush=True)
        finally:
            _running.release()
    threading.Thread(target=run, name="momus-nvd", daemon=True).start()
    return True


# ---------------------------------------------------------------- reading the cache (pages and API)
def global_state(settings, db, clock=time.time):
    """The state of lookups as a whole: {"state", "words", "next_try"}."""
    why = gate(settings, db)
    if why == "off":
        return {"state": "off", "words": "Vulnerability lookups are off.", "next_try": None}
    if why == "proxy-invalid":
        return {"state": "proxy-invalid", "words": consent.problem(settings), "next_try": None}
    if why == "unconfirmed":
        return {"state": "unconfirmed", "words": "Vulnerability lookups are on but not confirmed: an admin confirms what is "
                                                 "sent on the Settings page. No request is made until then.", "next_try": None}
    st = load_state(db)
    nxt = iso(dt.datetime.fromtimestamp(st["next_try"], dt.timezone.utc).replace(microsecond=0)) if st["next_try"] > clock() else None
    if st["failures"] >= limiter.FAILED_AFTER:
        return {"state": "failed", "words": f"Lookups are failing ({st['failures']} failed in a row); the next try is at {nxt or 'the next tick'}.",
                "next_try": nxt}
    return {"state": "on", "words": "Vulnerability lookups are on and confirmed.", "next_try": nxt}


def lookup(db, kind, product, ref):
    r = db.execute("SELECT * FROM nvd_lookups WHERE kind=? AND product=? AND ref=?", (kind, product, ref)).fetchone()
    return dict(r) if r else None


def cves_of(db, lookup_id):
    out = []
    for r in db.execute("SELECT c.* FROM nvd_cves c JOIN nvd_lookup_cves l ON l.cve_id=c.id WHERE l.lookup_id=?", (lookup_id,)):
        d = dict(r)
        try:
            d["entries"] = json.loads(d["entries"])
        except ValueError:
            d["entries"] = []
        out.append(d)
    return out


def next_try_words(settings, db, clock=time.time):
    st = load_state(db)
    if st["next_try"] > clock():
        return iso(dt.datetime.fromtimestamp(st["next_try"], dt.timezone.utc).replace(microsecond=0))
    return None

