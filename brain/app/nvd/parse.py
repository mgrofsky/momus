"""NVD answers reduced to checked fields, and the matching rule. Pure functions: no I/O, no clock, no database.

Every field of an NVD answer is untrusted input. It is validated here before anything is stored, in the style of
app/published.py: ids through CVE_RE, dates through strict patterns, scores as finite numbers clamped to 0..10,
severities and statuses from fixed sets, text fields (the English description, the CISA name and required action)
kept as untrusted plain text with control characters removed and a cap, marked as shortened when cut. Unknown keys
are ignored. A CVE that fails validation is skipped and counted, never stored in part.

Matching (is a CVE a candidate for one product version?) is decided here, not by NVD: an NVD answer by product
version also lists CVEs where the product is only a platform or a co-listed product. See match()."""
import math
import re
import unicodedata

from ..watches import CVE_RE
from . import products

# Momus product -> its NVD (vendor, product) pairs, one or two, from the product map (app/nvd/products.py)
CPE_PRODUCTS = products.PAIRS
_BY_CPE = products.BY_PAIR

# a version Momus may send: digits and dots only, at most four numeric parts, at most 20 characters. No trailing
# letter: version watch never reads one (it reads OpenSSL 1.1.1t as 1.1.1), and OpenSSL below 3.0 is not looked up.
VERSION_RE = re.compile(r"(?=.{1,20}\Z)(?:0|[1-9][0-9]{0,5})(?:\.(?:0|[1-9][0-9]{0,5})){0,3}")
# a version or bound as NVD writes it, parsed for comparison: the same shape, but leading zeros allowed and up to two
# trailing letters (OpenSSL 1.0.2 went on from 1.0.2z to 1.0.2za ... 1.0.2zl, and text order is release order)
_CMP_RE = re.compile(r"([0-9]{1,6}(?:\.[0-9]{1,6}){0,3})([a-z]{0,2})")
# a bound kept for display (anything else is not stored: the entry is kept as "range not understood")
BOUND_RE = re.compile(r"[0-9A-Za-z._+~-]{1,40}")
TIME_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z?")
DATE_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
# cpe:2.3:part:vendor:product:version:update:edition:language:sw_edition:target_sw:target_hw:other (13 parts)
_CPE_FIELD = re.compile(r"[A-Za-z0-9._~+*-]{1,100}")

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE")
STATUSES = ("Received", "Awaiting Analysis", "Undergoing Analysis", "Analyzed", "Modified", "Deferred", "Rejected")
METRICS = (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0"))

DESC_CAP = 1000
KEV_NAME_CAP = 200
KEV_ACTION_CAP = 500
MAX_ENTRIES_PER_CVE = 50          # mapped-product match entries kept per CVE (the looked-up product's first)
MAX_VULNS_PER_PAGE = 2000         # NVD's largest page; more in one answer is not read
MAX_DESCRIPTIONS = 50
MAX_METRICS = 20
MAX_CONFIGS = 200
MAX_NODES = 200
MAX_MATCHES = 5000                # cpeMatch entries looked at per CVE (all nodes)

UNDERSTOOD, UNCLEAR = "ok", "unclear"


class BadShape(ValueError):
    """The answer as a whole is not an NVD CVE API answer."""


# ---------------------------------------------------------------- small checked readers
def text(v, cap):
    """Untrusted text: control, format and separator characters removed, whitespace runs collapsed, capped.
    Returns (text or None, shortened)."""
    if not isinstance(v, str):
        return None, False
    s = "".join(ch if unicodedata.category(ch)[0] != "C" and unicodedata.category(ch) not in ("Zl", "Zp") else " " for ch in v[:cap * 4])
    s = " ".join(s.split())
    if not s:
        return None, False
    if len(s) > cap or len(v) > cap * 4:
        return s[:cap].rstrip(), True
    return s, False


def _pat(v, rx, cap=40):
    return v if isinstance(v, str) and len(v) <= cap and rx.fullmatch(v) else None


def _int(v, lo=0, hi=10 ** 9):
    if isinstance(v, bool) or not isinstance(v, int):
        return None
    return v if lo <= v <= hi else None


def _score(v):
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    try:
        f = float(v)
    except OverflowError:               # an integer too large for a float
        f = 10.0 if v > 0 else 0.0
    if not math.isfinite(f):
        return None
    return round(min(max(f, 0.0), 10.0), 1)


def _list(v, cap):
    return v[:cap] if isinstance(v, list) else []


def _dict(v):
    return v if isinstance(v, dict) else {}


# ---------------------------------------------------------------- versions
def version_key(v):
    """A version as a comparable key: four integers (missing parts are 0, so 2.4 == 2.4.0) and the trailing letters
    ("" sorts before "a", so 1.1.1 < 1.1.1a < 1.1.1t; 1.0.2z < 1.0.2za). None when it cannot be parsed."""
    if not isinstance(v, str) or len(v) > 40:
        return None
    m = _CMP_RE.fullmatch(v)
    if not m:
        return None
    nums = [int(x) for x in m.group(1).split(".")]
    return tuple(nums + [0] * (4 - len(nums))), m.group(2)


def valid_version(v):
    """A version Momus may send. Four numeric parts that read as an IPv4 address (each 0 to 255) are refused too:
    an address must never travel as a version."""
    if not isinstance(v, str) or not VERSION_RE.fullmatch(v):
        return False
    parts = v.split(".")
    return not (len(parts) == 4 and all(p.isdigit() and int(p) <= 255 for p in parts))


def parse_cpe(criteria):
    """(part, vendor, product, version, update) from a cpe:2.3 string with exactly 13 plain fields, or None (an
    escaped character, a quoted field, a missing or extra field). The one escape read is the one a mapped pair's own
    product field holds (joomla\\!), and only in that field of that pair."""
    if not isinstance(criteria, str) or len(criteria) > 600 or "?" in criteria:
        return None
    parts = criteria.split(":")
    if len(parts) != 13 or parts[0] != "cpe" or parts[1] != "2.3" or parts[2] not in ("a", "o", "h"):
        return None
    escaped = parts[2] == "a" and (parts[3], parts[4]) in products.ESCAPED_PAIRS
    if "\\" in criteria and not (escaped and criteria.count("\\") == parts[4].count("\\")):
        return None
    if not all(_CPE_FIELD.fullmatch(p) for i, p in enumerate(parts[3:], 3) if not (escaped and i == 4)):
        return None
    return parts[2], parts[3], parts[4], parts[5], parts[6]


def _names_product(criteria):
    """The mapped (vendor, product) a malformed criteria string still names (":vendor:product:"), or None."""
    if not isinstance(criteria, str):
        return None
    for pair in _BY_CPE:
        if f":{pair[0]}:{pair[1]}:" in criteria[:600]:
            return pair
    return None


BOUND_KEYS = ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding")
_SHORT = {"versionStartIncluding": "si", "versionStartExcluding": "se", "versionEndIncluding": "ei", "versionEndExcluding": "ee"}


def clean_entry(m):
    """One cpeMatch entry -> a stored entry {"p": momus product, "v": criteria version, "si"/"se"/"ei"/"ee": bounds,
    "u": "unclear" when it cannot be understood}, or None when it is not a vulnerable entry for a mapped product."""
    if not isinstance(m, dict) or m.get("vulnerable") is not True:
        return None
    c = parse_cpe(m.get("criteria"))
    if c is None:
        pair = _names_product(m.get("criteria"))
        return {"p": _BY_CPE[pair], "u": UNCLEAR} if pair else None
    part, vendor, product, version, update = c
    if part != "a" or (vendor, product) not in _BY_CPE:
        return None
    e = {"p": _BY_CPE[(vendor, product)]}
    unclear = False
    if version == "*":
        e["v"] = "*"
    elif _pat(version, BOUND_RE) and version_key(version) is not None:
        e["v"] = version
    else:
        unclear = True
    if update not in ("*", "-"):
        # an exact version with a qualifier (5.3.0:rc1) is still that version: compared, the qualifier only narrows
        if e.get("v") not in (None, "*") and _pat(update, BOUND_RE) and not any(k in m for k in BOUND_KEYS):
            e["q"] = update
        else:
            unclear = True
    for k in BOUND_KEYS:
        if k in m:
            b = _pat(m[k], BOUND_RE)
            if b is None or version_key(b) is None:
                unclear = True
                if b is not None:
                    e[_SHORT[k]] = b
            else:
                e[_SHORT[k]] = b
    if e.get("v") not in (None, "*") and any(k in e for k in _SHORT.values()):
        unclear = True              # an exact version with bounds: not a shape NVD uses
    if unclear:
        e["u"] = UNCLEAR
    return e


def _severity(metrics):
    """(severity, score, cvss version) chosen: cvssMetricV40, then V31, V30, V2; within one, type Primary first."""
    metrics = _dict(metrics)
    for key, ver in METRICS:
        items = [x for x in _list(metrics.get(key), MAX_METRICS) if isinstance(x, dict)]
        items.sort(key=lambda x: 0 if x.get("type") == "Primary" else 1)
        for x in items:
            data = _dict(x.get("cvssData"))
            score = _score(data.get("baseScore"))
            sev = data.get("baseSeverity") if key != "cvssMetricV2" else x.get("baseSeverity", data.get("baseSeverity"))
            sev = sev if isinstance(sev, str) and sev in SEVERITIES else None
            if score is not None:
                return sev, score, ver
    return None, None, None


def clean_cve(cve, product=None):
    """One vulnerabilities[].cve object -> the checked record, or None (skipped and counted by the caller). product: the
    product id the lookup asked about; its entries are kept before other mapped products' entries."""
    if not isinstance(cve, dict):
        return None
    cid = cve.get("id")
    if not isinstance(cid, str) or not CVE_RE.fullmatch(cid):
        return None
    published = _pat(cve.get("published"), TIME_RE)
    modified = _pat(cve.get("lastModified"), TIME_RE)
    if published is None:
        return None
    status = cve.get("vulnStatus") if isinstance(cve.get("vulnStatus"), str) and cve.get("vulnStatus") in STATUSES else None
    desc, short = None, False
    for d in _list(cve.get("descriptions"), MAX_DESCRIPTIONS):
        if isinstance(d, dict) and d.get("lang") == "en":
            desc, short = text(d.get("value"), DESC_CAP)
            if desc:
                break
    sev, score, cvss = _severity(cve.get("metrics"))
    kev_added = _pat(cve.get("cisaExploitAdd"), DATE_RE)
    kev_due = _pat(cve.get("cisaActionDue"), DATE_RE)
    kev_name, _ = text(cve.get("cisaVulnerabilityName"), KEV_NAME_CAP)
    kev_action, _ = text(cve.get("cisaRequiredAction"), KEV_ACTION_CAP)
    entries, keys, seen = [], set(), 0
    for cfg in _list(cve.get("configurations"), MAX_CONFIGS):
        for node in _list(_dict(cfg).get("nodes"), MAX_NODES):
            for m in _list(_dict(node).get("cpeMatch"), MAX_MATCHES):
                seen += 1
                if seen > MAX_MATCHES:
                    break
                e = clean_entry(m)
                k = tuple(sorted(e.items())) if e is not None else None
                if k is not None and k not in keys:
                    keys.add(k)
                    entries.append(e)
    entries.sort(key=lambda e: 0 if product and e.get("p") == product else 1)        # stable: NVD's order otherwise
    entries = entries[:MAX_ENTRIES_PER_CVE]
    return {"id": cid, "published": published, "last_modified": modified, "vuln_status": status,
            "description": desc, "description_shortened": short, "severity": sev, "score": score, "cvss_version": cvss,
            "kev_added": kev_added, "kev_due": kev_due if kev_added else None, "kev_name": kev_name if kev_added else None,
            "kev_action": kev_action if kev_added else None, "entries": entries}


def clean_page(doc, product=None):
    """One answer page -> {"total", "start", "per_page", "cves": [records], "skipped": n, "over": n}. BadShape when
    the envelope is not an NVD CVE API answer."""
    if not isinstance(doc, dict):
        raise BadShape("not an object")
    # whole numbers only here; their bounds are checked by the caller, which knows what it asked (store.fetch_all)
    total = _int(doc.get("totalResults"), -10 ** 18, 10 ** 18)
    start = _int(doc.get("startIndex"), -10 ** 18, 10 ** 18)
    per = _int(doc.get("resultsPerPage"), -10 ** 18, 10 ** 18)
    vulns = doc.get("vulnerabilities")
    if total is None or start is None or per is None or not isinstance(vulns, list):
        raise BadShape("envelope")
    cves, skipped = [], 0
    for v in vulns[:MAX_VULNS_PER_PAGE]:
        r = clean_cve(_dict(v).get("cve"), product)
        if r is None:
            skipped += 1
        else:
            cves.append(r)
    return {"total": total, "start": start, "per_page": per, "cves": cves, "skipped": skipped,
            "over": max(len(vulns) - MAX_VULNS_PER_PAGE, 0)}


# ---------------------------------------------------------------- matching
def _covers(e, key):
    """Does one understood entry cover the version key? (True / False)"""
    if e["v"] != "*":
        return version_key(e["v"]) == key
    lo_i, lo_x, hi_i, hi_x = e.get("si"), e.get("se"), e.get("ei"), e.get("ee")
    if lo_i is not None and key < version_key(lo_i):
        return False
    if lo_x is not None and key <= version_key(lo_x):
        return False
    if hi_i is not None and key > version_key(hi_i):
        return False
    if hi_x is not None and key >= version_key(hi_x):
        return False
    return True


def range_words(e):
    """The entry's range in words, for example "from 2.4.0 up to, not including, 2.4.51"."""
    if e.get("u") == UNCLEAR and not any(k in e for k in ("v", "si", "se", "ei", "ee")):
        return "range not understood"
    if e.get("v") not in (None, "*"):
        return f"exactly {e['v']}" + (f" ({e['q']})" if e.get("q") else "")
    parts = []
    if "si" in e:
        parts.append(f"from {e['si']}")
    if "se" in e:
        parts.append(f"after {e['se']}")
    if "ei" in e:
        parts.append(f"up to and including {e['ei']}")
    if "ee" in e:
        parts.append(f"up to, not including, {e['ee']}")
    return " ".join(parts) if parts else "every version"


def match(entries, product, version):
    """Is a CVE (its stored entries) a candidate for this product version? Returns None (not a candidate) or
    {"range": words, "fixed": the exclusive end NVD names (or None), "unclear": bool}.

    A candidate needs a vulnerable entry whose criteria names exactly the mapped vendor and product (part a) and
    covers the version: the criteria's own version equals it, or the criteria's version is * and the bounds include
    it. An entry for the product that cannot be understood (an unparseable bound or version, an update field, an
    escaped criteria) keeps the CVE, flagged "range not understood", unless an understood entry already matches."""
    key = version_key(version)
    mine = [e for e in entries or () if isinstance(e, dict) and e.get("p") == product]
    if key is None:
        return {"range": "range not understood", "fixed": None, "unclear": True} if mine else None
    unclear = None
    for e in mine:
        if e.get("u") == UNCLEAR:
            exact = version_key(e["v"]) if e.get("v") not in (None, "*") else None
            if exact is not None and exact != key:
                continue                # it names another version exactly: not a candidate, whatever else is unclear
            unclear = unclear or e
            continue
        if _covers(e, key):
            return {"range": range_words(e), "fixed": e.get("ee"), "unclear": False}
    if unclear is not None:
        w = range_words(unclear)
        return {"range": "range not understood" if w == "range not understood" else f"range not understood ({w})",
                "fixed": None, "unclear": True}
    return None


def branch_of(release):
    k = version_key(release)
    if k is None:
        return None
    return f"{k[0][0]}.{k[0][1]}"


def fixed_releases(entries, product):
    """{branch: fixed release} from the exclusive ends NVD names for the product (understood entries only)."""
    out = {}
    for e in entries or ():
        if isinstance(e, dict) and e.get("p") == product and e.get("u") != UNCLEAR and e.get("ee"):
            b = branch_of(e["ee"])
            if b and (b not in out or version_key(e["ee"]) > version_key(out[b])):
                out[b] = e["ee"]
    return out


def sort_rows(rows):
    """Known exploited first, then score (highest first), then published date (newest first)."""
    rows = sorted(rows, key=lambda r: r.get("published") or "", reverse=True)
    return sorted(rows, key=lambda r: (0 if r.get("kev_added") else 1, -(r["score"] if r.get("score") is not None else -1.0)))
