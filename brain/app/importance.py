"""Asset importance: a per-host setting (low, normal, high, critical; normal by default and never stored) that an admin
makes on the asset page or through the API. Every job carries the stored settings in its scope ("asset_importance");
the scanner counts them in each finding's impact at the next scan's ingest, and the brain counts them in a candidate
CVE's impact at once (app/candidates.py).

The table and the cap are copies of scanner/pipeline/importance.py (tests/test_importance.py checks they are equal). A
host name is checked with the scope's rule (app/scope.py), and a setting can be made only for a host the newest
snapshot holds or one already stored. Each change writes one audit entry with the old and new value, in the same
transaction."""
import sqlite3

from . import audit, scope as scopem
from .db import iso

VALUES = ("low", "normal", "high", "critical")
DEFAULT = "normal"
# importance -> (how many steps impact moves, the reason code shown when the importance is not normal)
TABLE = {"low": (-1, "importance_low"), "normal": (0, None), "high": (1, "importance_high"), "critical": (2, "importance_critical")}
MAX_HOSTS = 1000                  # settings stored, and so carried by a job: well under the job's 1 MiB limit
E_VALUE = "Importance must be one of low, normal, high, critical."
E_HOST = "Not a valid host name: use lower-case labels of a-z, 0-9, '-' and '_', separated by dots."
E_UNKNOWN = "That host is not in the newest snapshot. Set importance for a host the scan has found."
E_CAP = f"At most {MAX_HOSTS} hosts can have an importance other than normal."


class ImportanceError(Exception):
    pass


def adjust(impact, importance):
    """Impact (1 to 5) moved by the importance's step and kept within 1 to 5."""
    if not isinstance(importance, str) or importance not in TABLE:
        raise ImportanceError(E_VALUE)
    return max(1, min(5, impact + TABLE[importance][0]))


def rank(importance):
    return VALUES.index(importance) if importance in VALUES else 1


def clean_host(v):
    """The host name in the scope's form, or None."""
    return scopem.norm_name(v) if isinstance(v, str) else None


def get(db, host):
    r = db.execute("SELECT importance FROM asset_importance WHERE hostname=?", (host,)).fetchone()
    return r[0] if r and r[0] in VALUES else DEFAULT


def all_settings(db):
    """{host: importance} for every stored (not normal) setting."""
    return {r[0]: r[1] for r in db.execute("SELECT hostname, importance FROM asset_importance ORDER BY hostname LIMIT ?",
                                           (MAX_HOSTS,)) if r[1] in VALUES}


def for_job(db):
    """The job's scope.asset_importance: every stored setting, sorted by host."""
    return [{"host": h, "importance": v} for h, v in sorted(all_settings(db).items())]


def set_importance(db, snap, actor, host, value, address):
    """Store one host's importance (normal removes the row). Returns (old, new), or None when nothing changed. Raises
    ImportanceError with a fixed message; nothing the request sent is repeated."""
    if not isinstance(value, str) or value not in VALUES:
        raise ImportanceError(E_VALUE)
    h = clean_host(host)
    if not h:
        raise ImportanceError(E_HOST)
    in_snapshot = snap is not None and _in_snapshot(snap, h)

    def go():
        old = get(db, h)
        stored = db.execute("SELECT 1 FROM asset_importance WHERE hostname=?", (h,)).fetchone() is not None
        if not stored and not in_snapshot:
            raise ImportanceError(E_UNKNOWN)
        if old == value:
            return None
        if value == DEFAULT:
            db.execute("DELETE FROM asset_importance WHERE hostname=?", (h,))
        else:
            if not stored and db.execute("SELECT COUNT(*) FROM asset_importance").fetchone()[0] >= MAX_HOSTS:
                raise ImportanceError(E_CAP)
            db.execute("INSERT INTO asset_importance(hostname, importance, updated_by, updated_at) VALUES(?,?,?,?) "
                       "ON CONFLICT(hostname) DO UPDATE SET importance=excluded.importance, updated_by=excluded.updated_by, "
                       "updated_at=excluded.updated_at", (h, value, actor, iso()))
        audit.write(db, actor, "importance-change", target=h, detail=f"{old} -> {value}", address=address)
        return old, value
    return scopem._tx(db, go)


def _in_snapshot(snap, host):
    from . import queries
    run_id = queries.latest_asset_run(snap)
    if not run_id:
        return False
    return snap.execute("SELECT 1 FROM asset_observations WHERE run_id=? AND hostname=? LIMIT 1", (run_id, host)).fetchone() is not None


def scored_with(snap, host):
    """The importance the host's open findings, as the pages show them, were scored with, or None when the snapshot
    does not record it, the host has no open finding, or the rows disagree. A value outside the four is not used."""
    from . import queries
    try:
        vals = {r[0] for r in snap.execute(f"SELECT DISTINCT COALESCE(o.importance, 'normal') {queries.finding_join(snap)} "  # nosec B608 -- finding_join returns one of two fixed literals
                                           "WHERE f.hostname=? AND f.status='open' AND o.finding_key IS NOT NULL", (host,))}
    except sqlite3.Error:                   # an older snapshot without the column
        return None
    if len(vals) != 1:
        return None
    v = vals.pop()
    return v if isinstance(v, str) and v in VALUES else None
