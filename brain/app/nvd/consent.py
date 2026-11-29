"""The admin's confirmation of what vulnerability lookups send to NVD, copied from the analyst's design
(app/analyst/consent.py). No request is made until a signed-in person has confirmed the plain statement below on the
Settings page. The confirmation stores the SHA-256 of the statement's exact text and counts only while that equals
the hash of the statement as it reads now: a change to what it says (what is sent and where it comes from, whether a
key is used, the proxy, the refresh interval) asks again. Each confirmation (nvd-consent) and each withdrawal (nvd-withdraw) is one audit entry."""
import hashlib
import json

from .. import audit
from ..db import iso

KEY = "nvd_consent"
NOTICE = "This product uses the NVD API but is not endorsed or certified by the NVD."


def statement(settings):
    s = settings
    via = (f", through the proxy {s.nvd_proxy} (MOMUS_NVD_PROXY; the proxy sees that NVD is contacted and how much is "
           "sent, not the content)" if s.nvd_proxy else "")
    key = ("Your NVD API key is sent with each request, only as its credential (the apiKey header)." if s.nvd_key
           else "No API key is used.")
    return ("Vulnerability lookups send requests to the National Vulnerability Database (NVD) API at "
            f"services.nvd.nist.gov, operated by NIST{via}. A request holds only a product name from a fixed list and a "
            "version number (for example php 8.1.10), or CVE ids listed in your watch definitions. The versions come from "
            "two places: the newest version-watch results (the version a host's response headers name), and the "
            "software versions the scan last detected on each of your hosts, for each product in the fixed list. The "
            "version is the one value that comes from a scanned site. It is sent only when it is digits and dots in a "
            "strict form, and never when it reads as a full four-part IPv4 address, so a scanned site chooses the digits NVD "
            "sees, and nothing else. No host name, domain, address, or other text read from a target is sent. "
            f"{key} NVD learns that an install at this address runs, or is interested in, those product versions: that "
            "is your detected software stack, version by version. "
            f"Each answer is kept and asked again after {s.nvd_refresh_hours} hours, within NVD's rate limits. Nothing "
            "is sent until you confirm, and you are asked again whenever this statement changes: what is sent and where "
            "it comes from, whether a key is used, the proxy, or the refresh interval.")


def statement_sha(settings):
    return hashlib.sha256(statement(settings).encode("utf-8")).hexdigest()


def basis(settings):
    return {"key": bool(settings.nvd_key), "proxy": settings.nvd_proxy or "", "refresh_hours": settings.nvd_refresh_hours}


def stored(db):
    r = db.execute("SELECT value, updated_by, updated_at FROM settings WHERE key=?", (KEY,)).fetchone()
    if not r:
        return None
    try:
        v = json.loads(r["value"])
    except ValueError:
        return None
    return {**v, "by": r["updated_by"], "at": r["updated_at"]} if isinstance(v, dict) else None


def current(db, settings):
    """The confirmation counts only for the statement exactly as it reads now (its SHA-256)."""
    st = stored(db)
    return bool(st) and st.get("statement_sha256") == statement_sha(settings) and all(st.get(k) == v for k, v in basis(settings).items())


E_OFF = "Vulnerability lookups are off (MOMUS_NVD_LOOKUPS is not 1). The brain makes no request to NVD."
E_PROXY = ("MOMUS_NVD_PROXY is set but is not one http:// or https:// URL with a host and a port. Lookups are stopped; "
           "they never go direct instead.")


E_CHANGED = ("The statement changed since this page was loaded, so nothing was confirmed. Read the statement below "
             "again and confirm it if you agree.")


def problem(settings):
    """Why lookups cannot be confirmed or run, in words; None when they can."""
    if not settings.nvd_lookups:
        return E_OFF
    if settings.nvd_proxy_invalid:
        return E_PROXY
    return None


def confirm(db, settings, actor, address):
    if problem(settings):
        raise ValueError(problem(settings))
    value = json.dumps({**basis(settings), "statement_sha256": statement_sha(settings)}, sort_keys=True)
    db.execute("BEGIN IMMEDIATE")
    try:
        db.execute("INSERT INTO settings(key, value, updated_by, updated_at) VALUES(?,?,?,?) "
                   "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_by=excluded.updated_by, updated_at=excluded.updated_at",
                   (KEY, value, actor, iso()))
        b = basis(settings)
        audit.write(db, actor, "nvd-consent", target="services.nvd.nist.gov",
                    detail=f"key {'used' if b['key'] else 'not used'}; proxy {b['proxy'] or '-'}; refresh {b['refresh_hours']} h; "
                           f"statement sha256 {statement_sha(settings)}", address=address)
        db.execute("COMMIT")
    except Exception:
        db.execute("ROLLBACK")
        raise


def withdraw(db, actor, address):
    """Remove the confirmation: no request is made until someone confirms again. False when there was none."""
    db.execute("BEGIN IMMEDIATE")
    try:
        gone = db.execute("DELETE FROM settings WHERE key=?", (KEY,)).rowcount
        if gone:
            audit.write(db, actor, "nvd-withdraw", target="services.nvd.nist.gov", detail="confirmation withdrawn", address=address)
        db.execute("COMMIT")
        return bool(gone)
    except Exception:
        db.execute("ROLLBACK")
        raise
