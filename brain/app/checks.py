"""Targeted checks (the cve-check job) on the brain's side.

The template index (published/templates/index.json, scanner/pipeline/template_index.py published_doc) is untrusted
input, read only here and only from the background tick, never on a page request, with the rules of the feed files
(app/feeds.py): the fixed name, opened by descriptor without following a link, a size cap on the open handle, strict
JSON (no repeated key, no NaN), strict CVE ids, no repeated id, a row cap; one malformed row refuses the whole file and
the rows loaded before stay. A refusal records a fixed reason (REASONS), shown on Settings.

Each candidate CVE shows one of the fixed CHECK_WORDS: whether the pinned template set has a check for it, and whether
that check needs the active check profile. A person can start a check for one candidate on that candidate's own hosts
(the brain looks the hosts up again from the computed candidates; the form never carries a host list). The job's
options are checked here with the scanner's own rules (validate_options, kept equal by test_scanner_contract.py).

After a check, the background tick records each (CVE, host) outcome from the job's status file (CVE ids, counts, fixed
words, and each host as its position in the job's own host list; only ids and hosts of the job document this brain
wrote), and a candidate row shows "confirmed by a check" with a link to the finding that check's run observed, "open
finding" with a link when an open finding carries the CVE from any other source, "checked, not observed" or "check did
not complete" with the date. A candidate itself never becomes a
finding and is never above "possible"."""
import hashlib
import json
import os
import re

from . import db as dbm, published, scope as scopem
from .published import Unsafe, open_dir_under, open_regular

INDEX_DIR, INDEX_FILE = "templates", "index.json"
INDEX_SCHEMA = "momus-template-index-v1"
MAX_BYTES = 8 * 1024 * 1024        # about 4,000 rows of about 70 bytes today
MAX_ROWS = 100_000
MAX_CHECKS = 100_000
CVE_RE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,7}")         # always fullmatch; scanner/runner.py CVE_RE
VERSION_RE = re.compile(r"v?[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}")
TIME_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
PROFILES = ("safe", "active")
# scanner/runner.py: the options of a cve-check job, and the fixed words of its status
MAX_CHECK_CVES, MAX_CHECK_HOSTS = 20, 50
CHECK_SKIPS, CHECK_OUTCOMES = published.CHECK_SKIPS, published.CHECK_OUTCOMES
MAX_JOBS_PER_TICK = 200

REASONS = {
    "malformed": "index.json is not in the expected form",
    "file-unreadable": "index.json is not a regular file",
    "too-large": "index.json is larger than its cap",
    "row-malformed": "a row is not in the strict form",
    "duplicate": "a CVE id appears twice",
    "too-many-rows": "index.json has more rows than its cap",
}
CHECK_WORDS = {
    "available": "check available",
    "active": "check available (active profile)",
    "none": "no check in the pinned set",
    "unknown": "not known",
}
SKIP_WORDS = {"excluded-tags": "every check carries an always-excluded tag", "active-profile": "needs the active check profile",
              "unreadable": "the checks changed since they were indexed"}

E_NO_INDEX = "No template index is loaded yet; nothing was queued."
E_NO_CANDIDATE = "That candidate is not in the current list; nothing was queued."
E_NOT_IN_SNAPSHOT = "A host is not in the newest snapshot; nothing was queued."
E_AFTER_FULL_RUN = ("A check reads the hosts and endpoints of the newest full run, and a host is not in one yet; nothing "
                    "was queued. Check it after the next full run.")
E_BAD = "Choose one to 20 CVE ids and one to 50 host names; nothing was queued."
E_NO_APPROVED_HOST = ("None of these hosts is approved for templates; nothing was queued. Approve the hosts waiting on the "
                      "Scope page first.")
E_HOST_NOT_APPROVED = ("A host is not approved for templates; nothing was queued. Approve the hosts waiting on the Scope "
                       "page first.")
NO_APPROVED_HOST = "no approved host"     # the words in place of "Check this" when none of a row's hosts is authorized
AFTER_FULL_RUN = "after the next full run"   # ... when some are, but none is in the newest full run (base_run) yet
# scanner/pipeline/cve_check.py SNAPSHOT_KINDS: the kinds of run a cve-check job reads its hosts and URLs from
# (test_check_base_run.py runs both rules over the same databases)
SNAPSHOT_KINDS = ("full", "recheck", "cve-check")


def no_check(cve):
    return f"The pinned template set has no check for {cve}; nothing was queued."


def needs_active(cve):
    return f"The check for {cve} needs the active check profile (Scope page); nothing was queued."


class Refused(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class CheckError(Exception):
    """A targeted check cannot be queued; the message is a fixed sentence (app/flash.py)."""


def _no_constant(name):
    raise ValueError(name)


def _no_repeat(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("repeated key")
        out[k] = v
    return out


def _count(v, lo, hi):
    return isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi


# ---------------------------------------------------------------- reading the published index
def _raw(pub):
    """The bytes of index.json, or None when there is none. Refused for a link, a non-regular file or too large."""
    fd = open_dir_under(pub, [INDEX_DIR])
    if fd is None:
        return None
    try:
        try:
            with open_regular(INDEX_FILE, MAX_BYTES, dir_fd=fd) as fh:
                raw = fh.read(MAX_BYTES + 1)
        except FileNotFoundError:
            return None
        except Unsafe as e:
            raise Refused("too-large" if "large" in str(e) else "file-unreadable")
        except OSError:
            raise Refused("file-unreadable")
    finally:
        os.close(fd)
    if len(raw) > MAX_BYTES:
        raise Refused("too-large")
    return raw


def parse(raw):
    """{"version", "created_at", "rows": {CVE id: (checks, profile)}} from index.json's bytes, or Refused."""
    if raw.count(b"{") > MAX_ROWS + 1:
        raise Refused("too-many-rows")
    try:
        d = json.loads(raw.decode("utf-8"), parse_constant=_no_constant, object_pairs_hook=_no_repeat)
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise Refused("malformed")
    if not isinstance(d, dict) or set(d) != {"schema", "version", "created_at", "cves"} or d["schema"] != INDEX_SCHEMA \
            or not isinstance(d["cves"], list) or not isinstance(d["created_at"], str) or not TIME_RE.fullmatch(d["created_at"]) \
            or not (d["version"] is None or (isinstance(d["version"], str) and VERSION_RE.fullmatch(d["version"]))):
        raise Refused("malformed")
    if len(d["cves"]) > MAX_ROWS:
        raise Refused("too-many-rows")
    rows = {}
    for c in d["cves"]:
        if not isinstance(c, dict) or set(c) != {"id", "checks", "profile"} or not isinstance(c["id"], str) \
                or not CVE_RE.fullmatch(c["id"]) or not _count(c["checks"], 1, MAX_CHECKS) or c["profile"] not in PROFILES:
            raise Refused("row-malformed")
        if c["id"] in rows:
            raise Refused("duplicate")
        rows[c["id"]] = (c["checks"], c["profile"])
    return {"version": d["version"], "created_at": d["created_at"], "rows": rows}


def signature(pub):
    """The size, time and mode of index.json (lstat only), or None when there is none."""
    fd = open_dir_under(pub, [INDEX_DIR])
    if fd is None:
        return None
    try:
        st = os.stat(INDEX_FILE, dir_fd=fd, follow_symlinks=False)
    except OSError:
        return None
    finally:
        os.close(fd)
    return f"{st.st_size}:{st.st_mtime_ns}:{st.st_mode}:{st.st_ino}"


def _state_row(db):
    r = db.execute("SELECT * FROM template_index_state WHERE id=1").fetchone()
    return dict(r) if r else None


def _set_state(db, **values):
    db.execute("INSERT OR IGNORE INTO template_index_state(id) VALUES(1)")
    cols = ", ".join(f"{k}=?" for k in values)                      # keys are fixed names from this module
    db.execute(f"UPDATE template_index_state SET {cols} WHERE id=1", tuple(values.values()))  # nosec B608 -- column names are constants written in this module


def refresh(settings):
    """Load index.json when it changed: "loaded", "unchanged", "none" (nothing published) or "refused"."""
    sig = signature(settings.published_dir)
    if sig is None:
        return "none"
    db = dbm.connect(settings.db_path)
    try:
        cur = _state_row(db) or {}
        if cur.get("attempt") == sig:
            return "unchanged"
        try:
            raw = _raw(settings.published_dir)
            if raw is None:
                return "none"
            got = parse(raw)
        except Refused as e:
            db.execute("BEGIN IMMEDIATE")
            try:
                _set_state(db, attempt=sig, refused_reason=e.reason, refused_at=dbm.iso())
                db.execute("COMMIT")
            except BaseException:
                db.execute("ROLLBACK")
                raise
            print(f"checks: published template index refused ({e.reason})", flush=True)
            return "refused"
        sha = hashlib.sha256(raw).hexdigest()
        db.execute("BEGIN IMMEDIATE")
        try:
            if cur.get("sha") != sha:
                db.execute("DELETE FROM template_checks")
                db.executemany("INSERT INTO template_checks(cve, checks, profile) VALUES(?,?,?)",
                               [(k, n, p) for k, (n, p) in sorted(got["rows"].items())])
            _set_state(db, sha=sha, rows=len(got["rows"]), version=got["version"], created_at=got["created_at"],
                       loaded_at=dbm.iso(), attempt=sig, refused_reason=None, refused_at=None)
            db.execute("COMMIT")
        except BaseException:
            db.execute("ROLLBACK")
            raise
        return "loaded"
    finally:
        db.close()


def state(db):
    """What Settings shows, from the app database only."""
    r = _state_row(db) or {}
    reason = r.get("refused_reason") if r.get("refused_reason") in REASONS else None
    return {"loaded": bool(r.get("loaded_at")), "rows": r.get("rows"), "version": r.get("version"),
            "created_at": r.get("created_at"), "loaded_at": r.get("loaded_at"), "sha": r.get("sha"),
            "refused_reason": reason, "refused_words": REASONS.get(reason), "refused_at": r.get("refused_at") if reason else None}


def entries(db, ids):
    """({CVE id: (checks, profile)} for the ids that have a check, loaded: bool)."""
    loaded = bool((_state_row(db) or {}).get("loaded_at"))
    out = {}
    ids = sorted({i for i in ids if isinstance(i, str) and CVE_RE.fullmatch(i)})
    for i in range(0, len(ids), 500):
        part = ids[i:i + 500]
        marks = ",".join("?" * len(part))
        for r in db.execute(f"SELECT cve, checks, profile FROM template_checks WHERE cve IN ({marks})", part):  # nosec B608 -- marks is only "?" placeholders
            out[r["cve"]] = (r["checks"], r["profile"])
    return out, loaded


def word(entry, loaded):
    """(code, words) of CHECK_WORDS for one CVE id."""
    if not loaded:
        code = "unknown"
    elif entry is None:
        code = "none"
    else:
        code = "active" if entry[1] == "active" else "available"
    return code, CHECK_WORDS[code]


# ---------------------------------------------------------------- the job's options (the scanner's rules)
def validate_options(opts):
    """scanner/runner.py validate_check_options: exactly {"cves", "hosts"}, 1..20 CVE ids and 1..50 host names in the
    exact form, no repeat; returned sorted. Raises ValueError."""
    if not isinstance(opts, dict) or set(opts) != {"cves", "hosts"}:
        raise ValueError("options")
    cves, hosts = opts["cves"], opts["hosts"]
    if not isinstance(cves, list) or not 0 < len(cves) <= MAX_CHECK_CVES:
        raise ValueError("cves")
    if not all(isinstance(c, str) and CVE_RE.fullmatch(c) for c in cves) or len(set(cves)) != len(cves):
        raise ValueError("cves")
    if not isinstance(hosts, list) or not 0 < len(hosts) <= MAX_CHECK_HOSTS:
        raise ValueError("hosts")
    if not all(isinstance(h, str) and scopem.norm_name(h) == h for h in hosts) or len(set(hosts)) != len(hosts):
        raise ValueError("hosts")
    return {"cves": sorted(cves), "hosts": sorted(hosts)}


def base_run(snap):
    """The run a cve-check job reads its hosts and URLs from, by the scanner's own rule (cve_check.py newest_snapshot):
    the newest run of a kind in SNAPSHOT_KINDS that still holds a complete snapshot (snapshot=1). An inventory run is
    never one: it has no port scan, TLS scan or templates for the check's result to be carried with. None without
    such a run, or when the snapshot cannot say (the scanner then refuses every host)."""
    if snap is None:
        return None
    marks = ",".join("?" * len(SNAPSHOT_KINDS))
    try:
        row = snap.execute(f"SELECT run_id FROM runs WHERE kind IN ({marks}) AND snapshot=1 ORDER BY seq DESC LIMIT 1",  # nosec B608 -- marks is only "?" placeholders
                           SNAPSHOT_KINDS).fetchone()
    except Exception:
        return None
    return row[0] if row and isinstance(row[0], str) else None


def snapshot_hosts(c, hosts):
    """The hosts of the list that the base run's inventory holds (base_run): the hosts the scanner's targeted check
    finds in its newest snapshot."""
    run_id = base_run(c.snap)
    if not run_id:
        return set()
    out = set()
    hosts = sorted(set(hosts))
    try:
        for i in range(0, len(hosts), 500):
            part = hosts[i:i + 500]
            marks = ",".join("?" * len(part))
            for r in c.snap.execute(f"SELECT hostname FROM asset_observations WHERE run_id=? AND hostname IN ({marks})",  # nosec B608 -- marks is only "?" placeholders
                                    [run_id, *part]):
                out.add(r[0])
    except Exception:
        return set()
    return out


def checkable(c, hosts):
    """(authorized, checkable): the hosts of the list a cve-check job may name by approval and class
    (services.check_hosts), and of those the ones the base run holds (snapshot_hosts), each in the list's order.
    "Check this" is offered, and POST /checks and the API accept a host, exactly when it is checkable."""
    from . import services
    ok = services.check_hosts(c, hosts)
    there = snapshot_hosts(c, ok) if ok else set()
    return ok, [h for h in ok if h in there]


def prepare(c, cves, hosts):
    """The options of a cve-check job for these ids and hosts, or CheckError with a fixed sentence: the scanner's
    rules, every host one the scanner's targeted check accepts (services.check_hosts: a host waiting for approval, or
    one it would class third_party, is refused, since the scanner refuses the whole job for it) and in the base run
    (snapshot_hosts; else E_AFTER_FULL_RUN, or E_NOT_IN_SNAPSHOT for a host the newest snapshot does not have at all),
    every id with a check in the loaded index, and none that needs the active profile while the scope's profile is
    safe."""
    from . import services
    try:
        opts = validate_options({"cves": cves, "hosts": hosts})
    except ValueError:
        raise CheckError(E_BAD)
    have, loaded = entries(c.db, opts["cves"])
    if not loaded:
        raise CheckError(E_NO_INDEX)
    profile = scopem.profile(c.db)["check_profile"]
    for cve in opts["cves"]:
        if cve not in have:
            raise CheckError(no_check(cve))
        if have[cve][1] == "active" and profile != "active":
            raise CheckError(needs_active(cve))
    if not set(opts["hosts"]) <= set(services.snapshot_names(c)):
        raise CheckError(E_NOT_IN_SNAPSHOT)
    ok, there = checkable(c, opts["hosts"])
    if len(ok) != len(opts["hosts"]):
        raise CheckError(E_HOST_NOT_APPROVED)
    if len(there) != len(opts["hosts"]):
        raise CheckError(E_AFTER_FULL_RUN)
    return opts


def candidate_hosts(c, cve, product, version, host=None):
    """The hosts a check may name (checkable) of the computed candidate (cve, product, version), sorted (the first
    MAX_CHECK_HOSTS of them), and how many it has. host: only that host, which must be one of them. CheckError when
    there is no such candidate, when none of its hosts (or the host given) is authorized (E_NO_APPROVED_HOST), or when
    none of the authorized ones is in the base run yet (E_AFTER_FULL_RUN)."""
    from . import candidates
    got = candidates.current(c.settings, c.db)
    for r in got["rows"]:
        if r["id"] == cve and r["product"] == product and r["version"] == version:
            hosts = sorted(r["hosts"])
            if host is not None:
                if host not in hosts:
                    break
                hosts = [host]
            ok, hosts = checkable(c, hosts)
            if not ok:
                raise CheckError(E_NO_APPROVED_HOST)
            if not hosts:
                raise CheckError(E_AFTER_FULL_RUN)
            return hosts[:MAX_CHECK_HOSTS], len(hosts)
    raise CheckError(E_NO_CANDIDATE)


# ---------------------------------------------------------------- outcomes recorded from status files (the tick)
def record_results(settings):
    """From the background tick only: for each cve-check job of this brain that has a final status and is not recorded
    yet, write its (CVE, host) outcomes into check_results (the newest check of a pair wins) and mark it recorded.
    Only CVE ids and hosts of the job document this brain wrote are recorded; anything else in the status is ignored.
    A job without a final status is passed over and never holds up the others. Returns the number of jobs recorded."""
    db = dbm.connect(settings.db_path)
    try:
        rows = db.execute("SELECT j.id, j.document FROM jobs j WHERE j.type='cve-check' AND NOT EXISTS "
                          "(SELECT 1 FROM check_jobs_recorded r WHERE r.job_id=j.id) ORDER BY j.created_at LIMIT ?",
                          (MAX_JOBS_PER_TICK * 5,)).fetchall()
        n = 0
        for r in rows:
            if n >= MAX_JOBS_PER_TICK:
                break
            st = published.job_status(settings.published_dir, r["id"])
            if st is None or st["state"] not in published.FINAL:
                continue
            pairs = outcomes(st, r["document"])
            db.execute("BEGIN IMMEDIATE")
            try:
                for cve, host, outcome, at in pairs:
                    db.execute("INSERT INTO check_results(cve, host, outcome, job_id, checked_at) VALUES(?,?,?,?,?) "
                               "ON CONFLICT(cve, host) DO UPDATE SET outcome=excluded.outcome, job_id=excluded.job_id, "
                               "checked_at=excluded.checked_at WHERE excluded.checked_at >= check_results.checked_at",
                               (cve, host, outcome, r["id"], at))
                db.execute("INSERT OR IGNORE INTO check_jobs_recorded(job_id, recorded_at) VALUES(?, ?)", (r["id"], dbm.iso()))
                db.execute("COMMIT")
            except BaseException:
                db.execute("ROLLBACK")
                raise
            n += 1
            print(f"checks: outcomes of job {r['id']} recorded at {dbm.iso()} ({len(pairs)} CVE and host pair(s); the job "
                  f"ended at {st.get('ended_at') or '-'})", flush=True)
        return n
    finally:
        db.close()


def outcomes(st, document):
    """[(CVE id, host, outcome, time)] of a finished cve-check job: for each CVE id of the job document that ran
    templates, each host of the document that the check reached is "matched", "not completed" or "not observed" for
    that id, from the status's per-CVE host positions. A CVE id or position the document does not have is ignored."""
    try:
        opts = validate_options(json.loads(document or "{}").get("options"))
    except (ValueError, AttributeError, TypeError):
        return []
    res = (st or {}).get("cve_check")
    when = st.get("ended_at") if isinstance(st.get("ended_at"), str) and TIME_RE.fullmatch(st["ended_at"]) else None
    if not res or st.get("state") != "done" or not when:
        return []
    reached = {h["index"] for h in res["hosts"] if h["outcome"] in ("matched", "not observed", "not completed")}
    out = []
    for cv in res["cves"]:
        if cv["id"] not in opts["cves"] or cv["templates"] == 0:
            continue
        for i, host in enumerate(opts["hosts"]):
            if i not in reached:
                continue
            word_ = "matched" if i in cv["matched"] else ("not completed" if i in cv["not_completed"] else "not observed")
            out.append((cv["id"], host, word_, when))
    return out


def _open_findings(c, cve, hosts):
    """{host: (finding key, newest observation's run id)} of the open findings of the newest snapshot on hosts that
    carry cve."""
    if c.snap is None or not hosts:
        return {}
    hosts = sorted(hosts)[:500]
    marks = ",".join("?" * len(hosts))
    out = {}
    try:
        for key, host, last in c.snap.execute(
                f"SELECT finding_key, hostname, last_seen_run FROM findings WHERE status='open' AND (',' || cve_ids || ',') LIKE ? "  # nosec B608 -- marks is only "?" placeholders
                f"AND hostname IN ({marks}) ORDER BY hostname, finding_key", [f"%,{cve},%", *hosts]):
            if published.is_id(key) and host not in out:
                out[host] = (key, last)
    except Exception:
        return {}
    return out


def annotate(c, rows, host=None):
    """Add to each candidate row (asset page: host given; estate rows: their own hosts) its check words, what is known
    from checks and findings, and what its "Check this" form may do. Reads the app database and the snapshot only.

    checked: "confirmed" (a recorded check matched on the host and the open finding carrying the CVE was last observed
    by that check's run), else "open-finding" (an open finding carries the CVE, from any source), else the newest
    recorded check of the row's hosts: "not-observed" or "not-completed", with its date."""
    have, loaded = entries(c.db, [r["id"] for r in rows])
    profile = scopem.profile(c.db)["check_profile"]
    def row_hosts(r):
        return [host] if host else list(r.get("all_hosts") or r.get("hosts") or [])
    every = {h for r in rows for h in row_hosts(r)} | {h for r in rows for v in r.get("versions") or [] for h in v.get("all_hosts") or []}
    authorized, allowed = checkable(c, sorted(every))
    authorized, allowed = set(authorized), set(allowed)       # allowed: the hosts POST /checks would accept
    for r in rows:
        hosts = row_hosts(r)
        entry = have.get(r["id"])
        code, words = word(entry, loaded)
        r["check"] = {"code": code, "words": words}
        found = _open_findings(c, r["id"], hosts)
        recs = []
        if hosts:
            part = sorted(hosts)[:500]
            marks = ",".join("?" * len(part))
            recs = c.db.execute(f"SELECT host, outcome, job_id, checked_at FROM check_results WHERE cve=? AND host IN ({marks}) "  # nosec B608 -- marks is only "?" placeholders
                                "ORDER BY checked_at DESC", [r["id"], *part]).fetchall()
        checked = None
        for rec in recs:
            f = found.get(rec["host"])
            if rec["outcome"] == "matched" and f and f[1] == rec["job_id"]:
                checked = {"state": "confirmed", "finding": f[0], "host": rec["host"]}
                break
        if checked is None and found:
            h = sorted(found)[0]
            checked = {"state": "open-finding", "finding": found[h][0], "host": h}
        if checked is None and recs and recs[0]["outcome"] in ("not observed", "not completed"):
            checked = {"state": recs[0]["outcome"].replace(" ", "-"), "date": (recs[0]["checked_at"] or "")[:10]}
        r["checked"] = checked
        n = len([h for h in hosts if h in allowed])      # the hosts a check would run on
        why = None
        if code in ("none", "unknown"):
            why = "no check"
        elif hosts and not n:           # the server refuses it: no live form, the way out instead
            why = AFTER_FULL_RUN if any(h in authorized for h in hosts) else NO_APPROVED_HOST
        elif code == "active" and profile != "active":
            why = "needs the active check profile"
        r["check_form"] = {"allowed": why is None and n > 0, "why": why, "hosts": n, "checked_hosts": min(n, MAX_CHECK_HOSTS)}
        # an estate row's product versions each post their own form (candidate_hosts takes that version's hosts only):
        # a version none of whose hosts a check may name is refused by the server, so it gets the fixed words instead
        for v in r.get("versions") or []:
            if "all_hosts" in v:
                v["check_hosts"] = len([h for h in v["all_hosts"] if h in allowed])
                v["check_allowed"] = v["check_hosts"] > 0
                v["check_why"] = None if v["check_allowed"] else (
                    AFTER_FULL_RUN if any(h in authorized for h in v["all_hosts"]) else NO_APPROVED_HOST)
    return rows


def run_view(st, document):
    """The per-CVE and per-host outcome of a cve-check job for the Runs and job pages: host names from the brain's own
    job document, every word from the fixed tables. None when there is nothing to show."""
    res = (st or {}).get("cve_check")
    try:
        opts = validate_options(json.loads(document or "{}").get("options"))
    except (ValueError, AttributeError, TypeError):
        opts = None
    if not res or not opts:
        return None
    names = opts["hosts"]
    hosts = [{"host": names[h["index"]], "outcome": h["outcome"]} for h in res["hosts"] if h["index"] < len(names)]
    cves = [{"id": cv["id"], "templates": cv["templates"], "skipped": cv["skipped"], "skipped_words": SKIP_WORDS.get(cv["skipped"]),
             "matched": [names[i] for i in cv["matched"] if i < len(names)],
             "not_completed": [names[i] for i in cv["not_completed"] if i < len(names)]}
            for cv in res["cves"] if cv["id"] in opts["cves"]]
    return {"cves": cves, "hosts": hosts}
