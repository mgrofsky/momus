"""The lookup cache, the gate, and the scheduler's step.

What is looked up: every distinct (product, version) in the newest published result of each version watch, where the
scanner reported a version that passes parse.VERSION_RE (the product is the one the result names); and the CVE ids
listed in each watch definition (for floor suggestions). Nothing else.

The gate (gate()) is the only way to a client: lookups on (MOMUS_NVD_LOOKUPS=1), the proxy setting valid, and the
confirmation current for the statement as it reads now. open_client() calls it before it builds the HTTP client.

step() is run by the scheduler thread, at most one lookup per call. It never holds a database transaction open
during the HTTP call: the limiter slot is claimed in one short transaction before each request, and the answer is
stored in another afterwards. Any failure is caught and recorded with a fixed reason; nothing raises out of step()."""
import datetime as dt
import json
import threading
import time

from .. import audit, db as dbm, published, watches as watchesm
from ..db import iso
from . import client as clientm, consent, limiter, parse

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
def wanted(settings, db):
    """{(kind, product, ref)} for the current watches and their newest published results."""
    out = set()
    for w in watchesm.all_watches(db):
        for c in w["cves"]:
            if isinstance(c, str) and watchesm.CVE_RE.fullmatch(c):
                out.add((CVE, "", c))
        res = published.watch_result(settings.published_dir, w["id"])["result"]
        if res:
            out |= result_versions(res)
    return out


OPENSSL_MIN_MAJOR = watchesm.MIN_FLOOR_MAJOR["openssl"]      # 3: version watch reads OpenSSL 1.1.1t as 1.1.1
NOT_OPENSSL_1 = "Not looked up: version watch does not read OpenSSL 1.x release letters."


def skipped_version(product, version):
    """Why a version the result reports is not looked up (words), or None. OpenSSL below 3.0: the release letter that
    names the fix (1.1.1t) is not in what version watch reads, so a lookup would list CVEs a patched host does not have."""
    if product == "openssl" and parse.version_key(version) and parse.version_key(version)[0][0] < OPENSSL_MIN_MAJOR:
        return NOT_OPENSSL_1
    return None


def result_versions(res):
    product = (res.get("watch") or {}).get("product")
    if product not in parse.CPE_PRODUCTS:
        return set()
    return {(VERSION, product, h["version"]) for h in res.get("hosts") or []
            if parse.valid_version(h.get("version")) and not skipped_version(product, h["version"])}


def _rank(k):
    return (0 if k[0] == VERSION else 1, k[1], parse.version_key(k[2]) if k[0] == VERSION else ((0,), ""), k[2])


def limited(want):
    """(the stable first MAX_LOOKUPS wanted lookups, how many more are wanted): versions first, then CVE ids, each in
    a fixed order, so the same ones are looked up every time and nothing churns."""
    ordered = sorted(want, key=_rank)
    return set(ordered[:MAX_LOOKUPS]), max(len(ordered) - MAX_LOOKUPS, 0)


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
    want, _ = limited(wanted(settings, db))
    if not want:
        return None
    have = rows(db)
    queued = {(r["kind"], r["product"], r["ref"]) for r in db.execute("SELECT kind, product, ref FROM nvd_queue")} & want
    stale_before = iso(now - dt.timedelta(hours=settings.nvd_refresh_hours))

    def due(k):
        r = have.get(k)
        # a failed lookup is due again at once: the limiter's back-off (global) decides when the next request goes
        return k in queued or r is None or r["state"] == "failed" or r["fetched_at"] < stale_before

    def order(k):
        r = have.get(k)
        return (0 if k in queued else 1, 0 if r is None else 1, 0 if k[0] == VERSION else 1, r["fetched_at"] if r else "", k)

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
    NotAllowed when the gate closes between two requests."""
    cves, skipped, start, total, incomplete = {}, 0, 0, 0, False
    for page in range(MAX_PAGES + 1):
        if page == MAX_PAGES:
            incomplete = True
            break
        url = (clientm.version_query(target[1], target[2], start) if target[0] == VERSION else clientm.cve_query(target[1], start))
        waited = 0.0
        while True:
            w = claim(db, keyed, clock, settings)
            if w <= 0:
                break
            if page == 0 or waited + w > PAGE_WAIT_MAX:
                raise clientm.Failed("rate-wait")
            sleep(w)
            waited += w
        doc = clientm.fetch(http, url, key)
        try:
            p = parse.clean_page(doc)
        except parse.BadShape:
            raise clientm.Failed("bad-shape", 200) from None
        # the paging numbers are checked before the next page is computed: start index as asked, page size 0 to
        # 2,000 (0 only for an empty answer), total 0 to MAX_TOTAL
        if (p["start"] != start or not 0 <= p["per_page"] <= parse.MAX_VULNS_PER_PAGE or not 0 <= p["total"] <= MAX_TOTAL
                or (p["per_page"] == 0 and p["total"] > start)):
            raise clientm.Failed("bad-paging", 200)
        total = p["total"]
        skipped += p["skipped"]
        incomplete = incomplete or p["over"] > 0
        for c in p["cves"]:
            cves[c["id"]] = c
        start += p["per_page"]
        if p["per_page"] == 0 or start >= total:
            break
    return {"cves": list(cves.values()), "total": total, "skipped": skipped, "incomplete": incomplete}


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
    """Upsert one lookup row; with an answer, replace its CVE links. Returns the row id."""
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
        store_answer(db, target, res, t, keep=limited(wanted(settings, db))[0])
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

