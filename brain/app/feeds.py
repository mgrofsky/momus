"""The EPSS and KEV files the scanner publishes under published/feeds/ (scanner/pipeline/feeds.py derive): untrusted
input, read only here and only from the background tick, never on a page request.

Reading (read): the folder and each file are opened by descriptor without following a link; only the three fixed
names are opened (nothing in latest.json is used as a path); each file must be a regular file within its cap
(MAX_BYTES, checked on the open handle and again on the bytes read); its size and SHA-256 must equal what latest.json
says; every row must have the strict form; a repeated id, a row count other than latest.json's, or more rows than
MAX_ROWS refuses the file. One bad row refuses the whole pair. Parsing stops at a deadline.

Loading (refresh): a pair that passes replaces the rows of feed_epss and feed_kev in one transaction, after it is
fully parsed. A pair that does not pass leaves the stored rows as they were and records a fixed reason (REASONS),
shown on Settings. The pair last tried is remembered by the hash of latest.json and the size and time of the two
files, so a refused pair is not parsed again until it changes."""
import datetime as dt
import hashlib
import json
import os
import re
import threading
import time

from . import db as dbm
from .published import Unsafe, open_dir_under, open_regular

EPSS_FILE, KEV_FILE, LATEST_FILE = "epss.csv", "kev.json", "latest.json"
FEEDS_SCHEMA, KEV_SCHEMA = "momus-feeds-v1", "momus-kev-v1"
# Caps (the same in scanner/pipeline/feeds.py PUBLISHED_MAX_*): today's EPSS feed is about 300,000 rows, about 7 MiB
# in this form; a line is at most 25 bytes, so the cap of 1,000,000 rows fits in 32 MiB. The KEV list is about
# 1,500 rows of about 45 bytes.
MAX_ROWS = {"epss": 1_000_000, "kev": 50_000}
MAX_BYTES = {"epss": 32 * 1024 * 1024, "kev": 4 * 1024 * 1024, "latest": 64 * 1024}
TIME_BUDGET = 60.0                  # seconds to read and check one pair; past it the pair is refused ("timeout")
CHECK_EVERY = 20000                 # rows between two looks at the clock

# Patterns, always used with fullmatch (the scanner writes the same forms).
CVE_RE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,7}")
EPSS_LINE_RE = re.compile(r"(CVE-[0-9]{4}-[0-9]{4,7}),(0(?:\.[0-9]{1,5})?|1(?:\.0{1,5})?)")
DATE_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
VERSION_RE = re.compile(r"[0-9A-Za-z][0-9A-Za-z.\-]{0,31}")
SHA_RE = re.compile(r"[0-9a-f]{64}")
TIME_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")

REASONS = {
    "latest-malformed": "latest.json is not in the expected form",
    "file-unreadable": "a feed file is missing or is not a regular file",
    "too-large": "a feed file is larger than its cap",
    "size-mismatch": "a feed file's size is not the size latest.json gives",
    "hash-mismatch": "a feed file's SHA-256 is not the one latest.json gives",
    "row-malformed": "a row is not in the strict form",
    "duplicate": "a CVE id appears twice",
    "too-many-rows": "a feed file has more rows than its cap",
    "row-count-mismatch": "a feed file's row count is not the count latest.json gives",
    "timeout": "reading the feed files took longer than allowed",
}


class Refused(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def _no_constant(name):
    raise ValueError(name)


def _no_repeat(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("repeated key")
        out[k] = v
    return out


def _strict_json(raw):
    return json.loads(raw.decode("utf-8"), parse_constant=_no_constant, object_pairs_hook=_no_repeat)


def is_date(v):
    if not isinstance(v, str) or not DATE_RE.fullmatch(v):
        return False
    try:
        dt.date.fromisoformat(v)
    except ValueError:
        return False
    return True


def _count(v, cap):
    return isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= cap


def _check_latest(d):
    """The checked latest.json, or Refused("latest-malformed")."""
    ok = isinstance(d, dict) and set(d) == {"schema", "created_at", "epss", "kev"} and d["schema"] == FEEDS_SCHEMA \
        and isinstance(d["created_at"], str) and bool(TIME_RE.fullmatch(d["created_at"]))
    for k, name, keys in (("epss", EPSS_FILE, {"file", "sha256", "bytes", "rows", "score_date"}),
                          ("kev", KEV_FILE, {"file", "sha256", "bytes", "rows"})):
        e = d.get(k) if ok else None
        ok = ok and isinstance(e, dict) and set(e) == keys and e["file"] == name and isinstance(e["sha256"], str) \
            and bool(SHA_RE.fullmatch(e["sha256"])) and _count(e["bytes"], MAX_BYTES[k]) and _count(e["rows"], MAX_ROWS[k])
        if ok and k == "epss":
            ok = e["score_date"] is None or is_date(e["score_date"])
    if not ok:
        raise Refused("latest-malformed")
    return d


def _read_file(dir_fd, name, cap, want):
    """The bytes of one feed file, opened by its fixed name in the feeds folder, checked against latest.json's entry."""
    try:
        with open_regular(name, cap, dir_fd=dir_fd) as fh:
            raw = fh.read(cap + 1)
    except Unsafe as e:
        raise Refused("too-large" if "large" in str(e) else "file-unreadable")
    except OSError:
        raise Refused("file-unreadable")
    if len(raw) > cap:
        raise Refused("too-large")
    if len(raw) != want["bytes"]:
        raise Refused("size-mismatch")
    if hashlib.sha256(raw).hexdigest() != want["sha256"]:
        raise Refused("hash-mismatch")
    return raw


def _deadline_passed(deadline):
    if deadline is not None and time.monotonic() > deadline:
        raise Refused("timeout")


def _parse_epss(raw, rows, deadline=None):
    """{CVE id: probability} from epss.csv: every line "CVE-YYYY-NNNN,0.12345" and nothing else. The lines are
    counted on the bytes before anything is decoded or split."""
    if raw.count(b"\n") > MAX_ROWS["epss"]:
        raise Refused("too-many-rows")
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        raise Refused("row-malformed")
    if text and not text.endswith("\n"):
        raise Refused("row-malformed")
    lines = text[:-1].split("\n") if text else []
    if len(lines) > MAX_ROWS["epss"]:
        raise Refused("too-many-rows")
    out = {}
    for i, line in enumerate(lines):
        if i % CHECK_EVERY == 0:
            _deadline_passed(deadline)
        m = EPSS_LINE_RE.fullmatch(line)
        if not m:
            raise Refused("row-malformed")
        if m.group(1) in out:
            raise Refused("duplicate")
        out[m.group(1)] = float(m.group(2))
    if len(out) != rows:
        raise Refused("row-count-mismatch")
    return out


def _parse_kev(raw, rows, deadline=None):
    """({CVE id: date added or None}, catalog version or None) from kev.json. A null date added is a listed CVE whose
    date the scanner could not read. Objects are counted on the bytes before the JSON is parsed."""
    if raw.count(b"{") > MAX_ROWS["kev"] + 1:
        raise Refused("too-many-rows")
    try:
        d = _strict_json(raw)
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise Refused("row-malformed")
    if not isinstance(d, dict) or set(d) != {"schema", "catalog_version", "cves"} or d["schema"] != KEV_SCHEMA \
            or not isinstance(d["cves"], list):
        raise Refused("row-malformed")
    version = d["catalog_version"]
    if version is not None and not (isinstance(version, str) and VERSION_RE.fullmatch(version)):
        raise Refused("row-malformed")
    if len(d["cves"]) > MAX_ROWS["kev"]:
        raise Refused("too-many-rows")
    out = {}
    for i, c in enumerate(d["cves"]):
        if i % CHECK_EVERY == 0:
            _deadline_passed(deadline)
        if not isinstance(c, dict) or set(c) != {"id", "added"} or not isinstance(c["id"], str) \
                or not CVE_RE.fullmatch(c["id"]) or not (c["added"] is None or is_date(c["added"])):
            raise Refused("row-malformed")
        if c["id"] in out:
            raise Refused("duplicate")
        out[c["id"]] = c["added"]
    if len(out) != rows:
        raise Refused("row-count-mismatch")
    return out, version


def _latest_raw(dir_fd):
    """The bytes of latest.json, or None when there is none (nothing published yet)."""
    try:
        with open_regular(LATEST_FILE, MAX_BYTES["latest"], dir_fd=dir_fd) as fh:
            raw = fh.read(MAX_BYTES["latest"] + 1)
    except FileNotFoundError:
        return None
    except (OSError, Unsafe):
        raise Refused("latest-malformed")
    if len(raw) > MAX_BYTES["latest"]:
        raise Refused("latest-malformed")
    return raw


def read(pub, deadline=None):
    """The checked pair: {"epss", "kev", "kev_version", "score_date", "epss_rows", "kev_rows", "epss_sha", "kev_sha",
    "latest_sha", "created_at"}; None when nothing is published. Raises Refused with a key of REASONS."""
    fd = open_dir_under(pub, ["feeds"])
    if fd is None:
        return None
    try:
        raw = _latest_raw(fd)
        if raw is None:
            return None
        try:
            latest = _check_latest(_strict_json(raw))
        except (ValueError, UnicodeDecodeError, RecursionError):
            raise Refused("latest-malformed")
        e, k = latest["epss"], latest["kev"]
        epss_raw = _read_file(fd, EPSS_FILE, MAX_BYTES["epss"], e)
        kev_raw = _read_file(fd, KEV_FILE, MAX_BYTES["kev"], k)
    finally:
        os.close(fd)
    epss = _parse_epss(epss_raw, e["rows"], deadline)
    kev, version = _parse_kev(kev_raw, k["rows"], deadline)
    return {"epss": epss, "kev": kev, "kev_version": version, "score_date": e["score_date"], "epss_rows": e["rows"],
            "kev_rows": k["rows"], "epss_sha": e["sha256"], "kev_sha": k["sha256"],
            "latest_sha": hashlib.sha256(raw).hexdigest(), "created_at": latest["created_at"]}


def signature(pub):
    """What identifies the published pair without parsing it: the SHA-256 of latest.json and the size and time of the
    two files (lstat only). None when nothing is published."""
    fd = open_dir_under(pub, ["feeds"])
    if fd is None:
        return None
    try:
        try:
            raw = _latest_raw(fd)
        except Refused:
            raw = b"unreadable"
        if raw is None:
            return None
        parts = [hashlib.sha256(raw).hexdigest()]
        for name in (EPSS_FILE, KEV_FILE):
            try:
                st = os.stat(name, dir_fd=fd, follow_symlinks=False)
                parts.append(f"{st.st_size}:{st.st_mtime_ns}:{st.st_mode}")
            except OSError:
                parts.append("-")
        return "|".join(parts)
    finally:
        os.close(fd)


# ---------------------------------------------------------------- the app database
def _state_row(db):
    r = db.execute("SELECT * FROM feed_state WHERE id=1").fetchone()
    return dict(r) if r else None


def _insert_epss(db, rows):
    db.executemany("INSERT INTO feed_epss(cve, epss) VALUES(?, ?)", rows)


def _insert_kev(db, rows):
    db.executemany("INSERT INTO feed_kev(cve, added) VALUES(?, ?)", rows)


def _set_state(db, **values):
    db.execute("INSERT OR IGNORE INTO feed_state(id) VALUES(1)")
    cols = ", ".join(f"{k}=?" for k in values)                      # keys are fixed names from this module
    db.execute(f"UPDATE feed_state SET {cols} WHERE id=1", tuple(values.values()))  # nosec B608 -- column names are constants written in this module


def refresh(settings, clock=time.monotonic, budget=TIME_BUDGET):
    """Load the published pair when it changed: "loaded", "unchanged", "none" (nothing published) or "refused"."""
    sig = signature(settings.published_dir)
    if sig is None:
        return "none"
    db = dbm.connect(settings.db_path)
    try:
        cur = _state_row(db) or {}
        if cur.get("attempt") == sig:
            return "unchanged"
        try:
            got = read(settings.published_dir, deadline=clock() + budget)
        except Refused as e:
            db.execute("BEGIN IMMEDIATE")
            try:
                _set_state(db, attempt=sig, refused_reason=e.reason, refused_at=dbm.iso())
                db.execute("COMMIT")
            except BaseException:
                db.execute("ROLLBACK")
                raise
            print(f"feeds: published feeds refused ({e.reason})", flush=True)
            return "refused"
        if got is None:
            return "none"
        db.execute("BEGIN IMMEDIATE")
        try:
            if (cur.get("epss_sha"), cur.get("kev_sha")) != (got["epss_sha"], got["kev_sha"]):
                db.execute("DELETE FROM feed_epss")
                _insert_epss(db, got["epss"].items())
                db.execute("DELETE FROM feed_kev")
                _insert_kev(db, got["kev"].items())
            _set_state(db, epss_sha=got["epss_sha"], epss_rows=got["epss_rows"], epss_date=got["score_date"],
                       kev_sha=got["kev_sha"], kev_rows=got["kev_rows"], kev_version=got["kev_version"],
                       created_at=got["created_at"], loaded_at=dbm.iso(), attempt=sig, refused_reason=None, refused_at=None)
            db.execute("COMMIT")
        except BaseException:
            db.execute("ROLLBACK")
            raise
        return "loaded"
    finally:
        db.close()


def state(db):
    """What Settings shows: {"loaded", "epss_rows", "epss_date", "kev_rows", "kev_version", "created_at", "loaded_at",
    "epss_sha", "kev_sha", "refused_reason", "refused_words", "refused_at"}. Read from the app database only."""
    r = _state_row(db) or {}
    reason = r.get("refused_reason") if r.get("refused_reason") in REASONS else None
    return {"loaded": bool(r.get("loaded_at")), "epss_rows": r.get("epss_rows"), "epss_date": r.get("epss_date"),
            "kev_rows": r.get("kev_rows"), "kev_version": r.get("kev_version"), "created_at": r.get("created_at"),
            "loaded_at": r.get("loaded_at"), "epss_sha": r.get("epss_sha"), "kev_sha": r.get("kev_sha"),
            "refused_reason": reason, "refused_words": REASONS.get(reason), "refused_at": r.get("refused_at") if reason else None}


_running = threading.Lock()


def kick(settings, after=None):
    """Called from the scheduler's tick: refresh() and then after(settings) in their own thread, so reading a large
    feed never holds up the schedule loop. A call while one runs does nothing."""
    if not _running.acquire(blocking=False):
        return False

    def run():
        try:
            refresh(settings)
        except Exception as e:      # never let a feed break the scheduler
            print(f"feeds: refresh failed: {type(e).__name__}", flush=True)
        try:
            if after:
                after(settings)
        except Exception as e:
            print(f"feeds: follow-up failed: {type(e).__name__}", flush=True)
        finally:
            _running.release()
    threading.Thread(target=run, name="momus-feeds", daemon=True).start()
    return True
