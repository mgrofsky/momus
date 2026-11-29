"""feeds.py - the two public vulnerability feeds scoring uses: FIRST's EPSS scores (a gzip CSV) and CISA's Known
Exploited Vulnerabilities list (JSON).

Download (refresh): one of two fixed https URLs, at most once a day per feed. What is read is capped (MAX_DOWNLOAD,
and MAX_UNPACKED for the unpacked EPSS text). A new copy replaces the cached one only after it passes: it unpacks,
it parses, and at least FLOOR rows have the strict form. It is written to a dot-prefixed temporary name in the cache
folder and renamed into place. A copy that does not pass is never written; the last good copy stays, and the log
names a fixed reason (REASONS).

Rows: an EPSS row is kept when its id has the strict CVE form and its probability is a finite number from 0 to 1;
a KEV row when its cveID has the strict CVE form (its dateAdded is kept when it is a real YYYY-MM-DD date, else
published as null). Every other row, and a repeated id, is dropped and counted.

Derived files (derive): the minimal files the runner publishes under published/feeds/ for the brain: epss.csv,
kev.json, and latest.json with each file's SHA-256, size and row count. Only validated rows are written.

Standard library only."""
import datetime as dt
import glob
import gzip
import hashlib
import io
import json
import math
import os
import re
import stat
import time
import urllib.request
import zlib

URLS = {"epss": "https://epss.cyentia.com/epss_scores-current.csv.gz",
        "kev": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"}
CACHE = {"epss": ("epss", ".csv.gz"), "kev": ("kev", ".json")}     # data/<kind>/<prefix>-YYYY-MM-DD<ext>
TIMEOUT = 120                     # each socket operation
DEADLINE = 300                    # the whole download, body read in chunks against it
CHUNK = 1024 * 1024
USER_AGENT = "momus-ingest/0.1.0"
# Caps. Today the EPSS file is about 2 MiB compressed and 10 MiB unpacked (about 300,000 rows); the KEV file is
# about 1.5 MiB (about 1,500 rows).
MAX_DOWNLOAD = {"epss": 32 * 1024 * 1024, "kev": 16 * 1024 * 1024}
MAX_UNPACKED = {"epss": 64 * 1024 * 1024}
MAX_ROWS = {"epss": 2_000_000, "kev": 100_000}
# A downloaded copy with fewer kept rows is refused (a cached copy or a lab fixture is not held to it).
FLOOR = {"epss": 50_000, "kev": 500}
REASONS = {
    "fetch-failed": "the download failed",
    "too-large": "the download is larger than its cap",
    "not-gzip": "the download is not a complete gzip file",
    "too-large-unpacked": "the unpacked file is larger than its cap",
    "not-parsed": "the file does not parse as the expected format",
    "too-many-rows": "the file has more rows than its cap",
    "too-few-rows": "too few rows have the strict form",
    "unreadable": "the file is not a readable regular file",
    "too-slow": "the download took longer than its deadline",
    "redirect-not-https": "the download was redirected to an address that is not https",
}

# Patterns, always used with fullmatch.
CVE_RE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,7}")
DATE_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
NUMBER_RE = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,20})?(?:[eE]-?[0-9]{1,3})?")
VERSION_RE = re.compile(r"[0-9A-Za-z][0-9A-Za-z.\-]{0,31}")
CACHED_RE = {k: re.compile(re.escape(p) + r"-[0-9]{4}-[0-9]{2}-[0-9]{2}" + re.escape(e)) for k, (p, e) in CACHE.items()}

# The published files: fixed names, schemas, and line form (the brain checks the same ones: brain/app/feeds.py).
EPSS_FILE, KEV_FILE, LATEST_FILE = "epss.csv", "kev.json", "latest.json"
FEEDS_SCHEMA, KEV_SCHEMA = "momus-feeds-v1", "momus-kev-v1"
EPSS_LINE_RE = r"(CVE-[0-9]{4}-[0-9]{4,7}),(0(?:\.[0-9]{1,5})?|1(?:\.0{1,5})?)"
# Caps on the published files, the same in the brain's reader: today's EPSS feed is about 300,000 rows (about 7 MiB
# derived); a line is at most 25 bytes, so 1,000,000 rows fit in 32 MiB. A pair over a cap is not published.
PUBLISHED_MAX_ROWS = {"epss": 1_000_000, "kev": 50_000}
PUBLISHED_MAX_BYTES = {"epss": 32 * 1024 * 1024, "kev": 4 * 1024 * 1024, "latest": 64 * 1024}


class Refused(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class Result:
    """What refresh did: state "new", "cached", "offline" or "refused"; reason (refused only); path (a new copy);
    dropped (rows of a new copy left out)."""
    def __init__(self, state, reason=None, path=None, dropped=0):
        self.state, self.reason, self.path, self.dropped = state, reason, path, dropped


def is_date(v):
    if not isinstance(v, str) or not DATE_RE.fullmatch(v):
        return False
    try:
        dt.date.fromisoformat(v)
    except ValueError:
        return False
    return True


def probability(v):
    """A probability from a feed row as a float, or None when it is not a plain finite number from 0 to 1."""
    if not isinstance(v, str) or not NUMBER_RE.fullmatch(v):
        return None
    x = float(v)
    return x if math.isfinite(x) and 0.0 <= x <= 1.0 else None


# ---------------------------------------------------------------- parsing
def unpack(raw, cap):
    """The unpacked bytes of a gzip body, reading at most cap + 1 bytes of output. Refused: not-gzip,
    too-large-unpacked."""
    out = bytearray()
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as g:
            while True:
                chunk = g.read(min(1024 * 1024, cap + 1 - len(out)))
                if not chunk:
                    break
                out += chunk
                if len(out) > cap:
                    raise Refused("too-large-unpacked")
    except (OSError, EOFError, zlib.error):
        raise Refused("not-gzip")
    return bytes(out)


def parse_epss(text):
    """(scores {CVE id: probability}, score date or None, rows dropped) from the EPSS CSV text. The first line may be
    a comment holding score_date; the header names the columns, which must include cve and epss. Refused:
    not-parsed, too-many-rows."""
    if text.count("\n") > MAX_ROWS["epss"] + 2:            # a comment, a header, and the rows; counted before splitting
        raise Refused("too-many-rows")
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    date, i = None, 0
    if lines and lines[0].startswith("#"):
        m = re.search(r"score_date:([0-9A-Za-z:+.\-]{1,40})", lines[0])
        date = m.group(1) if m else None
        i = 1
    if i >= len(lines):
        raise Refused("not-parsed")
    header = lines[i].rstrip("\r").split(",")
    if "cve" not in header or "epss" not in header or len(header) > 16:
        raise Refused("not-parsed")
    ci, ei, width = header.index("cve"), header.index("epss"), len(header)
    rows = lines[i + 1:]
    if len(rows) > MAX_ROWS["epss"]:
        raise Refused("too-many-rows")
    scores, dropped = {}, 0
    for line in rows:
        cells = line.rstrip("\r").split(",")
        p = probability(cells[ei]) if len(cells) == width else None
        if p is None or not CVE_RE.fullmatch(cells[ci]) or cells[ci] in scores:
            dropped += 1
            continue
        scores[cells[ci]] = p
    return scores, date, dropped


def _no_constant(name):
    raise ValueError(name)


def _no_repeat(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("repeated key")
        out[k] = v
    return out


def parse_kev(raw):
    """({CVE id: date added or None}, catalog version or None, rows dropped) from the KEV JSON bytes. Strict JSON: no
    NaN or Infinity, no repeated key. Refused: not-parsed, too-many-rows."""
    try:
        d = json.loads(raw.decode("utf-8"), parse_constant=_no_constant, object_pairs_hook=_no_repeat)
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise Refused("not-parsed")
    if not isinstance(d, dict) or not isinstance(d.get("vulnerabilities"), list):
        raise Refused("not-parsed")
    vulns = d["vulnerabilities"]
    if len(vulns) > MAX_ROWS["kev"]:
        raise Refused("too-many-rows")
    cv = d.get("catalogVersion")
    version = cv if isinstance(cv, str) and VERSION_RE.fullmatch(cv) else None
    out, dropped = {}, 0
    for v in vulns:
        cid = v.get("cveID") if isinstance(v, dict) else None
        if not isinstance(cid, str) or not CVE_RE.fullmatch(cid) or cid in out:
            dropped += 1
            continue
        added = v.get("dateAdded")
        out[cid] = added if is_date(added) else None
    return out, version, dropped


def check(kind, raw, packed=True):
    """Parse one feed body as refresh would keep it: (parsed, extra, dropped), where extra is the EPSS score date or
    the KEV catalog version. packed: the EPSS body is gzip (False for a lab fixture's plain CSV)."""
    if kind == "epss":
        text = unpack(raw, MAX_UNPACKED["epss"]) if packed else raw
        if len(text) > MAX_UNPACKED["epss"]:
            raise Refused("too-large-unpacked")
        if text.count(b"\n") > MAX_ROWS["epss"] + 2:      # counted before the text is decoded or split
            raise Refused("too-many-rows")
        try:
            return parse_epss(text.decode("utf-8"))
        except UnicodeDecodeError:
            raise Refused("not-parsed")
    return parse_kev(raw)


def _read_regular(path, cap):
    """The bytes of a regular file (no symbolic link followed at the last step), at most cap. Refused: unreadable,
    too-large."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        raise Refused("unreadable")
    with os.fdopen(fd, "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise Refused("unreadable")
        raw = fh.read(cap + 1)
    if len(raw) > cap:
        raise Refused("too-large")
    return raw


def load(kind, path):
    """The scoring data of a cached copy: EPSS ({id: probability}, score date) or KEV ({id: date added or None},
    catalog version). ({}, None) when there is no path or the copy does not pass."""
    if not path:
        return {}, None
    try:
        parsed, extra, _ = check(kind, _read_regular(path, MAX_DOWNLOAD[kind]))
    except Refused:
        return {}, None
    if kind == "epss" and extra is None:
        extra = os.path.basename(path)
    return parsed, extra


def newest(cache_dir, kind):
    """The newest cached copy (by the date in its name) that is a regular file and passes check, or None."""
    files = sorted((f for f in glob.glob(os.path.join(cache_dir, "*")) if CACHED_RE[kind].fullmatch(os.path.basename(f))),
                   reverse=True)
    for f in files:
        try:
            check(kind, _read_regular(f, MAX_DOWNLOAD[kind]))
            return f
        except Refused:
            continue
    return None


# ---------------------------------------------------------------- download
class _HttpsOnlyRedirects(urllib.request.HTTPRedirectHandler):
    """Follows a redirect only to an https address; any other is refused before a request is made to it."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not isinstance(newurl, str) or not newurl.lower().startswith("https://"):
            raise Refused("redirect-not-https")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def default_opener(req, timeout):
    return urllib.request.build_opener(_HttpsOnlyRedirects).open(req, timeout=timeout)  # nosec B310 -- only the fixed https URLS are requested, and a redirect only to https


def _read_body(r, cap, clock):
    """At most cap + 1 bytes of a response, in chunks, against one deadline for the whole download."""
    end, out = clock() + DEADLINE, bytearray()
    while len(out) <= cap:
        chunk = r.read(min(CHUNK, cap + 1 - len(out)))
        if not chunk:
            break
        out += chunk
        if clock() > end:
            raise Refused("too-slow")
    return bytes(out)


def _write_new(cache_dir, name, data):
    os.makedirs(cache_dir, exist_ok=True)
    tmp = os.path.join(cache_dir, f".{name}.tmp-{os.getpid()}")
    with open(tmp, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    final = os.path.join(cache_dir, name)
    os.replace(tmp, final)
    return final


def refresh(kind, cache_dir, today, opener=None, log=print, offline=False, floor=None, clock=time.monotonic):
    """Download today's copy of one feed unless it is cached or offline is set; keep it only when it passes."""
    prefix, ext = CACHE[kind]
    name = f"{prefix}-{today}{ext}"
    if offline:
        return Result("offline")
    if os.path.exists(os.path.join(cache_dir, name)):
        return Result("cached")
    floor = FLOOR[kind] if floor is None else floor
    opener = opener or default_opener
    try:
        req = urllib.request.Request(URLS[kind], headers={"User-Agent": USER_AGENT})  # nosec B310 -- one of two fixed https constants (URLS), never input
        try:
            with opener(req, timeout=TIMEOUT) as r:
                final = r.geturl() if hasattr(r, "geturl") else URLS[kind]
                if not isinstance(final, str) or not final.lower().startswith("https://"):
                    raise Refused("redirect-not-https")
                raw = _read_body(r, MAX_DOWNLOAD[kind], clock)
        except Refused:
            raise
        except Exception:   # any other failure of the request itself: the last good copy stays
            raise Refused("fetch-failed")
        if len(raw) > MAX_DOWNLOAD[kind]:
            raise Refused("too-large")
        parsed, _, dropped = check(kind, raw)
        if len(parsed) < floor:
            raise Refused("too-few-rows")
    except Refused as e:
        log(f"feeds: {kind} download refused ({e.reason}: {REASONS[e.reason]}); the last good copy is kept")
        return Result("refused", e.reason)
    path = _write_new(cache_dir, name, raw)
    log(f"feeds: {kind} downloaded, {len(parsed)} rows kept, {dropped} dropped")
    return Result("new", path=path, dropped=dropped)


def install_fixtures(src_dir, cache_dirs, today, log=print):
    """Lab mode: install a fixture pair (src_dir/epss.csv, plain text, and src_dir/kev.json) as today's cached copies,
    after the same checks as a download, with no floor. {kind: "new" or a refusal reason}."""
    out = {}
    for kind, fname in (("epss", EPSS_FILE), ("kev", KEV_FILE)):
        try:
            raw = _read_regular(os.path.join(src_dir, fname), MAX_DOWNLOAD[kind])
            check(kind, raw, packed=False)
        except Refused as e:
            log(f"feeds: lab {kind} fixture refused ({e.reason})")
            out[kind] = e.reason
            continue
        prefix, ext = CACHE[kind]
        data = gzip.compress(raw, mtime=0) if kind == "epss" else raw
        _write_new(cache_dirs[kind], f"{prefix}-{today}{ext}", data)
        out[kind] = "new"
    return out


# ---------------------------------------------------------------- derived files
def _epss_line(cid, p):
    if not isinstance(cid, str) or not CVE_RE.fullmatch(cid) or isinstance(p, bool) or not isinstance(p, (int, float)) \
            or not math.isfinite(p) or not 0.0 <= p <= 1.0:
        raise ValueError("an EPSS row out of form")
    line = f"{cid},{p:.5f}\n"
    if not re.fullmatch(EPSS_LINE_RE, line[:-1]):
        raise ValueError("an EPSS row out of form")
    return line


def derive(scores, score_date, kev, catalog_version, created_at):
    """{file name: bytes} of the three published files from validated feed data. Raises ValueError for any value out
    of form (nothing unchecked is written). A KEV row whose date added is not a valid date is written with "added":
    null, so the brain sees every id scoring uses."""
    epss = "".join(_epss_line(c, scores[c]) for c in sorted(scores)).encode("ascii")
    rows = []
    for cid in sorted(kev):
        added = kev[cid]
        if not isinstance(cid, str) or not CVE_RE.fullmatch(cid):
            raise ValueError("a KEV id out of form")
        if added is not None and not is_date(added):
            raise ValueError("a KEV date out of form")
        rows.append({"id": cid, "added": added})      # added is null for a listed CVE whose dateAdded is not a date
    version = catalog_version if isinstance(catalog_version, str) and VERSION_RE.fullmatch(catalog_version) else None
    kevb = json.dumps({"schema": KEV_SCHEMA, "catalog_version": version, "cves": rows}, sort_keys=True,
                      separators=(",", ":")).encode("ascii")
    day = score_date[:10] if isinstance(score_date, str) and is_date(score_date[:10]) else None
    latest = {"schema": FEEDS_SCHEMA, "created_at": created_at,
              "epss": {"file": EPSS_FILE, "sha256": hashlib.sha256(epss).hexdigest(), "bytes": len(epss), "rows": len(scores),
                       "score_date": day},
              "kev": {"file": KEV_FILE, "sha256": hashlib.sha256(kevb).hexdigest(), "bytes": len(kevb), "rows": len(rows)}}
    if len(scores) > PUBLISHED_MAX_ROWS["epss"] or len(rows) > PUBLISHED_MAX_ROWS["kev"] \
            or len(epss) > PUBLISHED_MAX_BYTES["epss"] or len(kevb) > PUBLISHED_MAX_BYTES["kev"]:
        raise ValueError("over a published cap")
    return {EPSS_FILE: epss, KEV_FILE: kevb, LATEST_FILE: json.dumps(latest, sort_keys=True, indent=1).encode("ascii")}
