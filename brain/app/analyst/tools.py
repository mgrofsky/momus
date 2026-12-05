"""The analyst's tools: typed, read-only views of the scan snapshot and the app database, built on the brain's own
query layer (queries.py, published.py, marks.py, watches.py). Nothing here writes, and nothing reaches the network,
a shell, the file system beyond those readers, the jobs folder, the scope or the settings.

Every tool:
  - checks its arguments against its schema (unknown fields, wrong types, values outside fixed lists or patterns are
    refused with a fixed message);
  - caps rows and field lengths;
  - returns {"data": ..., "untrusted": ...}. "data" holds only identifiers that fullmatch their strict pattern,
    numbers, and values from fixed vocabularies. "untrusted" holds every piece of text that came from a scanned site or
    other target (titles, descriptions, evidence, banners, page titles, DNS values...), keyed by the identifier it
    belongs to, each value redacted with the scanner's redaction module (strict field mode) and capped. In
    metadata-only mode the "untrusted" part is omitted entirely and replaced by {"omitted": "metadata-only"}.

A run limited to one domain (Ctx.scope, analyst/scoping.py) reads only that domain: list tools filter and count over
it, a single finding or host of another domain reads as one that does not exist, and a number about a run or the
estate that cannot be computed over the domain is replaced by scoping.NOT_GIVEN. With all domains (scoping.ALL) every
result is what it was before the scope existed.

The registries (TOOLS, offered to every run, and REPORT_TOOLS, offered to a report run only) are the complete list;
test_analyst_tools and test_analyst_report_tools enumerate them."""
import json
import re
import sqlite3
import types
import urllib.parse

from .. import candidates as candidatesm, checks as checksm, importance as importancem, marks as marksm, published, queries, \
    reasons as reasonsm, snapshot, watches as watchesm
from ..llm import redaction
from ..llm.schema import validate
from ..nvd import parse as nvdparse, products as productsm, store as nvdstore
from . import scoping

FINDING_KEY_RE = re.compile(r"[0-9a-f]{8,64}")
CHECK_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,99}")
CVE_RE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,7}")
VERSION_RE = re.compile(r"[0-9]{1,6}(?:\.[0-9]{1,6}){0,3}[a-z]?")
DATE_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}(?:[T ][0-9]{2}:[0-9]{2}(?::[0-9]{2})?(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:?[0-9]{2})?)?")
SECRET_TYPE_RE = re.compile(r"[a-z0-9_]{1,40}")
CATEGORY_RE = re.compile(r"[a-z_]{1,40}")
CLASSES = ("owned", "unverified", "cdn_fronted", "third_party", "unknown", "parked", "internal", "lab")
VERDICTS = ("confirmed", "likely", "possible", "unconfirmed", "not_vulnerable", "unknown", "suspect", "error")
MAX_ROWS = 50
# The record types the scanner's pipeline writes to dns_records (scanner/pipeline/evidence.py: dnsx answers for
# A/AAAA/CNAME and MX/TXT/NS/CAA/SOA, TXT split into SPF/DMARC/DKIM, the nuclei DNS templates, PTR from nmap).
# Any other value is shown as "record": it is a key of the untrusted part, so it is never free text.
DNS_RTYPES = frozenset(("A", "AAAA", "CNAME", "MX", "TXT", "SPF", "DMARC", "DKIM", "NS", "CAA", "SOA", "SRV", "PTR",
                        "WILDCARD"))
MAX_TEXT = 500
MAX_EVIDENCE = 2000
MAX_RESULT_CHARS = 24000
METADATA_ONLY = {"omitted": "metadata-only"}
VW_REASON_RES = [re.compile(p) for p in (
    r"[0-9.]{1,20} is below [0-9.]{1,20}",
    r"[0-9.]{1,20} is at or above [0-9.]{1,20}",
    r"[0-9.]{1,20} is newer than the [0-9.]{1,12} branch; released after the fix",
    r"[0-9.]{1,20} is on branch [0-9.]{1,12}: no fixed release on this branch",
    r"HTTP (?:[0-9]{3}|-) \(https\) / (?:[0-9]{3}|-) \(http\), no (PHP|nginx|Apache HTTP Server|OpenSSL) version in the headers "
    r"\(hidden or not \1\)",
    r"no HTTP response on https or http \((?:the address check refused it|timed out|no answer|not probed: its CNAME chain "
    r"could not be looked up|not probed: its domain did not pass the DNS proof in this job)\)")]


class ToolError(Exception):
    """A fixed message about the call (never about the data): returned to the model as the tool's result."""


class SnapshotGone(Exception):
    """The snapshot the run started with cannot be read any more (or a query ran past its deadline)."""


class Ctx:
    """What a tool may read. Built by the loop: the verified snapshot State the run pinned at its start, a read-only
    connection to the app database, the published folder (read through published.py's bounded readers), and the
    metadata-only switch. settings: the brain's settings, which the stack tools read (the lookups setting, and the
    snapshot reader the candidate CVEs use); requester: who started the run (a review state is that person's); scope:
    the run's scoping.Scope (all domains when not given)."""

    def __init__(self, snap_state, app_db, published_dir, metadata_only, query_seconds=10, settings=None, requester=None, scope=None):
        self.snap_state, self.app_db, self.published_dir = snap_state, app_db, published_dir
        self.metadata_only, self.query_seconds = metadata_only, query_seconds
        self.settings, self.requester = settings, requester
        self.scope = scope or scoping.ALL

    @property
    def scoped(self):
        return not self.scope.all

    def snap(self):
        try:
            return self.scope.register(snapshot.connect(self.snap_state, self.query_seconds))
        except sqlite3.Error:
            raise SnapshotGone() from None


def app_db_readonly(db_path):
    """A connection to the app database that cannot write: opened read-only, query_only on."""
    uri = "file:" + urllib.parse.quote(db_path) + "?mode=ro"
    c = sqlite3.connect(uri, uri=True, check_same_thread=False, timeout=10)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA query_only=ON")
    return c


# ---------------------------------------------------------------- value helpers
def key(v):
    return v if isinstance(v, str) and FINDING_KEY_RE.fullmatch(v) else None


def host(v):
    return v if published.is_hostname(v) else None


def run(v):
    return v if published.is_id(v) else None


def vocab(v, allowed):
    return v if isinstance(v, str) and v in allowed else ("other" if v not in (None, "") else None)


def pat(v, rx):
    return v if isinstance(v, str) and rx.fullmatch(v) else None


def num(v):
    if isinstance(v, bool):
        return int(v)
    if isinstance(v, int):
        return v
    if isinstance(v, float) and v == v and abs(v) < 1e12:
        return round(v, 4)
    return None


def text(v, cap=MAX_TEXT):
    """Target-derived text for the untrusted part: redacted (strict field mode) and capped. None and "" stay out."""
    if v is None or v == "":
        return None
    if not isinstance(v, str):
        v = json.dumps(v, ensure_ascii=False, default=str)
    return redaction.field(v[:cap * 4], cap=cap)


def put(untrusted, ident, field, value, cap=MAX_TEXT):
    t = text(value, cap)
    if t:
        untrusted.setdefault(ident, {})[field] = t


def _snap_call(ctx, fn):
    c = ctx.snap()
    try:
        return fn(c)
    except snapshot.Timeout:
        raise SnapshotGone() from None
    finally:
        c.close()


def finding_row(r, untrusted):
    """The data part of one finding row; its title goes to untrusted."""
    k = key(r.get("finding_key"))
    if not k:
        return None
    put(untrusted, k, "title", r.get("title"))
    cid = pat(r.get("check_id"), CHECK_ID_RE)
    if r.get("check_id") and not cid:
        put(untrusted, k, "check_id", r.get("check_id"), 100)
    h = host(r.get("hostname"))
    if r.get("hostname") and not h:
        put(untrusted, k, "hostname", r.get("hostname"), 253)
    return {"finding_key": k, "hostname": h, "domain": host(r.get("apex")), "source": vocab(r.get("source"), queries.SOURCES),
            "check_id": cid, "port": num(r.get("port")), "band": vocab(r.get("band"), queries.BANDS),
            "score": num(r.get("score")), "status": vocab(r.get("status"), ("open", "fixed")),
            "state": vocab(r.get("state"), queries.STATES), "asset_class": vocab(r.get("asset_class"), CLASSES),
            "verdict": vocab(r.get("verdict"), VERDICTS), "kev": num(r.get("kev")), "epss": num(r.get("epss")),
            "cvss": num(r.get("cvss")), "first_seen_run": run(r.get("first_seen_run")),
            "last_seen_run": run(r.get("last_seen_run")), "fixed_run": run(r.get("fixed_run")),
            "cves": [c for c in queries.listish(r.get("cve_ids"), 20) if CVE_RE.fullmatch(c)]}


# ---------------------------------------------------------------- the tools
def t_list_runs(ctx, a):
    rows, more = _snap_call(ctx, lambda c: queries.runs(c, a.get("page", 1), per=MAX_ROWS))
    return {"runs": [{"run_id": run(r.get("run_id")), "seq": num(r.get("seq")), "kind": vocab(r.get("kind"), ("inventory", "full", "recheck")),
                      "started": pat(r.get("started"), DATE_RE), "finished": pat(r.get("finished"), DATE_RE),
                      "inventory_only": num(r.get("inventory_only"))} for r in rows if run(r.get("run_id"))],
            "more": more}, {}


def t_run_summary(ctx, a):
    def go(c):
        seq = queries.run_seq(c, a["run_id"])
        if seq is None:
            raise ToolError("No run with that id in the snapshot.")
        s = next((x for x in queries.summaries(c, 1000) if x["run_id"] == a["run_id"]), None)
        return seq, s
    seq, s = _snap_call(ctx, go)
    d = {"run_id": a["run_id"], "seq": seq}
    if s and ctx.scoped:
        # the stored summary counts the whole estate: under a scope its band counts and total are not given, and the
        # changes are counted again over the domain's findings
        ch = _snap_call(ctx, lambda c: queries.run_changes(c, a["run_id"]))
        d.update(kind=vocab(s.get("kind"), ("inventory", "full", "recheck")), started=pat(s.get("started"), DATE_RE),
                 open_by_band=scoping.NOT_GIVEN, new=ch["new"], reopened=ch["reopened"], fixed=ch["fixed"], total=scoping.NOT_GIVEN)
    elif s:
        d.update(kind=vocab(s.get("kind"), ("inventory", "full", "recheck")), started=pat(s.get("started"), DATE_RE),
                 open_by_band=s["bands"], new=s["new"], reopened=s["reopened"], fixed=s["fixed"], total=s["total"])
    return d, {}


def t_search_findings(ctx, a):
    lim = a.get("limit", 20)
    untrusted = {}

    def go(c):
        return queries.findings(c, band=a.get("band"), state=a.get("state"), domain=a.get("domain"), source=a.get("source"),
                                sort=a.get("sort", "priority"), limit=lim, offset=a.get("offset", 0), host=a.get("hostname"),
                                **({"scoped": True} if ctx.scoped else {}))
    rows, total = _snap_call(ctx, go)
    out = [x for x in (finding_row(r, untrusted) for r in rows) if x]
    return {"total_matching": total, "returned": len(out), "findings": out}, untrusted


def t_get_finding(ctx, a):
    d = _snap_call(ctx, lambda c: queries.finding(c, a["finding_key"]))
    if not d or not ctx.scope.has(d["finding"].get("hostname")):
        raise ToolError("No finding with that key in the snapshot.")
    untrusted = {}
    k = a["finding_key"]
    row = finding_row(d["finding"], untrusted)
    for f in ("description", "remediation", "matched", "verification"):
        put(untrusted, k, f, d.get(f))
    put(untrusted, k, "evidence", d.get("evidence_text"), MAX_EVIDENCE)
    if d.get("tags"):
        put(untrusted, k, "tags", ", ".join(d["tags"][:20]), 300)
    tri = d.get("triage") or {}
    for f in ("summary", "fix"):
        put(untrusted, k, "triage_" + f, tri.get(f))
    if tri.get("exposed"):
        put(untrusted, k, "triage_exposed", "; ".join(tri["exposed"][:20]), 1000)
    secrets = [{"type": pat(s.get("type"), SECRET_TYPE_RE) or "other", "line": num(s.get("line"))} for s in tri.get("secrets", [])[:20]]
    sc = d.get("score") or {}
    hist = [{"run_id": run(h.get("run_id")), "state": vocab(h.get("state"), queries.STATES), "band": vocab(h.get("band"), queries.BANDS),
             "score": num(h.get("score"))} for h in d.get("history", [])[:20]]
    return {"finding": row, "score": {k2: num(sc.get(k2)) for k2 in ("impact", "likelihood", "score", "sla_days", "cvss", "epss", "kev")},
            "triage_exposure": vocab(tri.get("exposure"), ("credential", "data", "source", "config", "internal", "nothing")) if tri else None,
            "secrets_found": secrets, "history": hist,
            "references_count": len(d.get("references") or [])}, untrusted


def t_get_asset(ctx, a):
    if not ctx.scope.has(a["hostname"]):
        raise ToolError("No host with that name in the snapshot.")
    d = _snap_call(ctx, lambda c: queries.asset(c, a["hostname"]))
    if not d:
        raise ToolError("No host with that name in the snapshot.")
    h = a["hostname"]
    untrusted = {}
    o = d["asset"]
    for f in ("title", "server", "reason", "waf"):
        put(untrusted, h, f, o.get(f))
    put(untrusted, h, "technology", ", ".join(o.get("tech") or [])[:1000], 500)
    prof = d.get("profile") or {}
    for f in ("hosting", "cdn", "web_server", "cms", "framework", "cert_issuer"):
        put(untrusted, h, "profile_" + f, prof.get(f), 200)
    comps = []
    for i, cpt in enumerate(d.get("components", [])[:MAX_ROWS]):
        put(untrusted, f"{h}#component{i}", "name", cpt.get("name"), 100)
        comps.append({"index": i, "category": pat(cpt.get("category"), CATEGORY_RE),
                      "version": pat(cpt.get("version"), VERSION_RE), "eol": num(cpt.get("eol")),
                      "eol_date": pat(cpt.get("eol_date"), DATE_RE)})
    for i, e in enumerate(d.get("endpoints", [])[:20]):
        put(untrusted, f"{h}#endpoint{i}", "url", e.get("url"), 300)
        put(untrusted, f"{h}#endpoint{i}", "title", e.get("title"), 200)
    for i, r in enumerate(d.get("dns", [])[:30]):
        rtype = r.get("rtype")
        put(untrusted, f"{h}#dns{i}", rtype if isinstance(rtype, str) and rtype in DNS_RTYPES else "record", r.get("value"), 300)
    ports = [{"port": num(p.get("port")), "proto": vocab(p.get("proto"), ("tcp", "udp")), "risky": num(p.get("risky"))}
             for p in d.get("ports", [])[:MAX_ROWS]]
    certs = [{"port": num(x.get("port")), "not_after": pat(x.get("not_after"), DATE_RE), "days_left": num(x.get("days_left")),
              "expired": num(x.get("expired")), "self_signed": num(x.get("self_signed")), "key_bits": num(x.get("key_bits"))}
             for x in d.get("certificates", [])[:20]]
    fnd = [x for x in (finding_row(r, untrusted) for r in d.get("findings", [])[:MAX_ROWS]) if x]
    return {"hostname": h, "run_id": run(d.get("run_id")), "domain": host(o.get("apex")), "class": vocab(o.get("class"), CLASSES),
            "status_code": num(o.get("status_code")), "addresses": published._ips(o.get("ips"), 20),
            "ports": ports, "certificates": certs, "components": comps, "findings": fnd}, untrusted


def t_list_components(ctx, a):
    run_id, rows = _snap_call(ctx, lambda c: queries.components(c, a.get("hostname"), a.get("limit", 50), **({"scoped": True} if ctx.scoped else {})))
    untrusted, out = {}, []
    for i, r in enumerate(rows):
        h = host(r.get("hostname"))
        if not h:
            continue
        put(untrusted, f"{h}#component{i}", "name", r.get("name"), 100)
        out.append({"index": i, "hostname": h, "category": pat(r.get("category"), CATEGORY_RE),
                    "version": pat(r.get("version"), VERSION_RE), "eol": num(r.get("eol")), "eol_date": pat(r.get("eol_date"), DATE_RE)})
    return {"run_id": run(run_id), "components": out}, untrusted


def t_expiring_certificates(ctx, a):
    run_id, rows = _snap_call(ctx, lambda c: queries.expiring_certificates(c, a.get("days", 30), MAX_ROWS, **({"scoped": True} if ctx.scoped else {})))
    untrusted, out = {}, []
    for i, r in enumerate(rows):
        h = host(r.get("hostname"))
        if not h:
            continue
        put(untrusted, f"{h}#cert{i}", "issuer", r.get("issuer"), 200)
        put(untrusted, f"{h}#cert{i}", "subject", r.get("subject"), 200)
        out.append({"index": i, "hostname": h, "port": num(r.get("port")), "not_after": pat(r.get("not_after"), DATE_RE),
                    "days_left": num(r.get("days_left")), "expired": num(r.get("expired")), "self_signed": num(r.get("self_signed"))})
    return {"run_id": run(run_id), "within_days": a.get("days", 30), "certificates": out}, untrusted


def t_domain_posture(ctx, a):
    run_id, rows = _snap_call(ctx, queries.domains)
    if ctx.scoped:
        rows = [r for r in rows if ctx.scope.has(r.get("apex"))]
    untrusted, out = {}, []
    for r in rows[:MAX_ROWS]:
        d = host(r.get("apex"))
        if not d:
            continue
        for f in ("spf_policy", "dmarc_policy", "dmarc_sp", "mx_provider", "ns_provider"):
            put(untrusted, d, f, r.get(f), 200)
        put(untrusted, d, "mx", ", ".join(r.get("mx") or []), 300)
        put(untrusted, d, "nameservers", ", ".join(r.get("nameservers") or []), 300)
        put(untrusted, d, "caa_issuers", ", ".join(r.get("caa_issuers") or []), 300)
        row = {"domain": d, **{f: num(r.get(f)) for f in ("spf", "dmarc", "dkim", "caa", "hosts_with_spf", "hosts_with_dkim")}}
        if ctx.scoped and ctx.scope.nested:
            # the scanner counts these over every host ending in the apex, a nested scope domain's hosts included
            row.update({f: scoping.NOT_GIVEN for f in ("dkim", "hosts_with_spf", "hosts_with_dkim")})
        out.append(row)
    return {"run_id": run(run_id), "domains": out}, untrusted


def t_diff_runs(ctx, a):
    def go(c):
        if not (queries.run_exists(c, a["run_a"]) and queries.run_exists(c, a["run_b"])):
            raise ToolError("Both runs must exist in the snapshot.")
        return queries.diff_runs(c, a["run_a"], a["run_b"], MAX_ROWS, **({"scoped": True} if ctx.scoped else {}))
    d = _snap_call(ctx, go)
    return {"run_a": a["run_a"], "run_b": a["run_b"], **{k: [x for x in v if key(x)] for k, v in d.items()}}, {}


def _vw_reason(v):
    return v if isinstance(v, str) and any(rx.fullmatch(v) for rx in VW_REASON_RES) else ("unrecognized reason" if v else None)


def t_version_watch_status(ctx, a):
    """Through published.watch_result, the brain's own reader (4 MiB per file, 5,000 hosts, 5,000 changes, 100 history
    rows). The only target-derived field of version-watch-v1, hosts[].server, goes to the untrusted part."""
    wid = a.get("watch_id")
    if not wid:
        defined = {w["id"]: w for w in watchesm.all_watches(ctx.app_db)}
        ids = sorted(set(defined) | set(published.watch_folders(ctx.published_dir)))[:MAX_ROWS]
        out = []
        for i in ids:
            r = published.watch_result(ctx.published_dir, i)
            res = r["result"]
            out.append({"watch_id": i, "defined": i in defined, "product": res["watch"]["product"] if res else None,
                        "date": res["date"] if res else None,
                        "headline": (scoping.NOT_GIVEN if ctx.scoped else res["headline"]) if res else None,
                        "suspect": bool(r["suspect"])})
        return {"watches": out}, {}
    r = published.watch_result(ctx.published_dir, wid)
    res = r["result"]
    if not r["folder"] or not res:
        raise ToolError("No published result for that watch.")
    if ctx.scoped:      # the domain's hosts and changes; the headline and history count the estate
        mine = [h for h in res["hosts"] if ctx.scope.has(h["hostname"])]
        res = {**res, "hosts": mine, "headline": scoping.NOT_GIVEN, "history": scoping.NOT_GIVEN,
               "changes": {**res["changes"], "items": [x for x in res["changes"]["items"] if ctx.scope.has(x["hostname"])]}}
    untrusted, hosts = {}, []
    for h in res["hosts"][:a.get("limit", 50)]:
        put(untrusted, h["hostname"], "server", h.get("server"), 100)
        hosts.append({k: h.get(k) for k in ("hostname", "domain", "version", "verdict", "read_from", "https_status", "http_status",
                                             "scan_db_version", "source")} | {"reason": _vw_reason(h.get("reason"))})
    return {"watch_id": wid, "product": res["watch"]["product"], "cves": res["cves"], "floors": res["floors"],
            "date": res["date"], "headline": res["headline"], "suspect": bool(r["suspect"]),
            "hosts_total": len(res["hosts"]), "hosts": hosts,
            "changes": res["changes"]["items"][:MAX_ROWS], "history": res["history"] if ctx.scoped else res["history"][-20:]}, untrusted


def t_hosts_held_back(ctx, a):
    hb = published.held_back(ctx.published_dir)
    if not hb:
        return {"held_back": None}, {}
    if ctx.scoped:
        hb = {**hb, "hosts": [h for h in hb["hosts"] if ctx.scope.has(h["host"])]}
    # the held-back file names hosts only (momus-held-back-v2): each with its reason code and its addresses
    return {"run_id": hb["run_id"],
            "hosts": [{"hostname": h["host"], "reason": h["reason"], "current_ips": h["ips"][:10]} for h in hb["hosts"][:MAX_ROWS]],
            "hosts_total": len(hb["hosts"])}, {}


def t_existing_marks(ctx, a):
    def go(c):
        m = marksm.with_staleness(ctx.app_db, c)
        if ctx.scoped:
            hosts = queries.finding_hosts(c, set(m))
            m = {k: v for k, v in m.items() if ctx.scope.has(hosts.get(k))}
        return m
    m = _snap_call(ctx, go)
    untrusted, out = {}, []
    for k, v in list(m.items())[:MAX_ROWS]:
        if not key(k):
            continue
        from_proposal = bool(v.get("proposal_id"))
        left_out = not from_proposal and ctx.scope.names_other(v.get("reason"))
        if not from_proposal and not left_out:      # a reason a person typed; never the model's own text from an accepted proposal
            put(untrusted, k, "mark_reason", v.get("reason"), 500)
        out.append({"finding_key": k, "kind": vocab(v.get("kind"), tuple(marksm.KINDS)), "run_id": run(v.get("run_id")),
                    "stale": bool(v.get("stale")), "created_at": pat(v.get("created_at"), DATE_RE),
                    "from_accepted_analyst_proposal": from_proposal, **({"mark_reason": scoping.TEXT_LEFT_OUT} if left_out else {})})
    return {"marks": out, "total": len(m)}, untrusted


def t_accepted_notes(ctx, a):
    if ctx.scoped:
        got = [dict(r) for r in ctx.app_db.execute("SELECT id, finding_key, body, source, created_at, agent_run_id FROM notes "
                                                   "ORDER BY id DESC LIMIT 1000")]
        rows = _snap_call(ctx, lambda c: scoping.keep_notes(ctx.scope, ctx.app_db, c, got))[:MAX_ROWS]
    else:
        rows = [dict(r) for r in ctx.app_db.execute("SELECT id, finding_key, body, source, created_at FROM notes ORDER BY id DESC LIMIT ?",
                                                    (MAX_ROWS,))]
    untrusted, out = {}, []
    for r in rows:
        if not r.get("left_out"):
            put(untrusted, f"note{r['id']}", "body", r["body"], 1000)
        out.append({"note_id": r["id"], "finding_key": key(r["finding_key"]), "source": vocab(r["source"], ("human", "agent")),
                    "created_at": pat(r["created_at"], DATE_RE), **({"body": scoping.TEXT_LEFT_OUT} if r.get("left_out") else {})})
    return {"notes": out}, untrusted


# ---------------------------------------------------------------- the stack tools: candidate CVEs and the detected stack
# Both read only the run's pinned snapshot (through the connection each call opens, under its query deadline) and the
# app database: the candidates are computed for that snapshot (candidates.pinned, which never resolves the current
# snapshot, so nothing is verified, copied, or pruned), and a call never starts a lookup. No text that came from NVD
# (descriptions, reference titles and URLs, the CISA name and action, the record's status) is read into a result: only
# CVE ids, numbers, dates, the product map's ids and names, the strict versions, and the fixed words below.
CAND_STATUS = ("listed", "lookups-off", "not-considered", "no-finished-lookup", "none-matched")
LOOKUPS = ("on", "off", "proxy-invalid", "unconfirmed")
LOOKUP_STATES = ("answered", "incomplete", "failed", "waiting", "not-considered", "not-in-map", "no-version", "version-form",
                 "openssl-1", "off", "proxy-invalid", "unconfirmed")
SEVERITY_ORDER = ("NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL")
TEMPLATE_STATES = tuple(checksm.CHECK_WORDS)
CHECK_STATES = ("confirmed", "open-finding", "not-observed", "not-completed")
REASON_CODES = frozenset(reasonsm.CODES) | frozenset(reasonsm.CANDIDATE_CODES)
CAND_DEFAULT = 20
STACK_ROWS_READ = 200000


def _settings(ctx):
    if ctx.settings is None:
        raise ToolError("This tool is not available here.")
    return ctx.settings


def _pinned(ctx, c):
    """The candidates of the run's pinned snapshot, and the lookups the planner keeps for it (store.limited over the
    watches' versions and CVE ids and this snapshot's components): the same rule the lookups follow."""
    got = candidatesm.pinned(ctx.settings, ctx.app_db, ctx.snap_state, c)
    kept = nvdstore.limited(nvdstore.wanted_hosts(ctx.settings, ctx.app_db, components=got["components"]))[0]
    return got, kept


def _lookups(ctx):
    return nvdstore.gate(ctx.settings, ctx.app_db) or "on"


def _codes(rs, part):
    return [r["code"] for r in rs if r.get("part") == part and r.get("code") in REASON_CODES]


def _review(ctx, rows):
    """{(CVE, product, version): "new" | "seen"} for the person who started the run; {} for a run nobody asked for
    (the loop passes a requester only for a run a person started)."""
    r = ctx.app_db.execute("SELECT id FROM users WHERE username=?", (ctx.requester,)).fetchone() \
        if isinstance(ctx.requester, str) else None
    if not r:
        return {}
    new = candidatesm.new_triples(ctx.app_db, r[0], rows)
    return {(x["id"], x["product"], x["version"]): "new" if (x["id"], x["product"], x["version"]) in new else "seen" for x in rows}


def _checked(v):
    if not isinstance(v, dict) or v.get("state") not in CHECK_STATES:
        return None
    return {"state": v["state"], "date": pat(v.get("date"), DATE_RE), "finding_key": key(v.get("finding"))}


def _candidate(r, review):
    pid = r.get("product") if productsm.is_product(r.get("product")) else None
    return {"cve": pat(r.get("id"), CVE_RE), "product": pid, "version": pat(r.get("version"), VERSION_RE),
            "likelihood": num(r.get("likelihood")), "likelihood_reasons": _codes(r.get("reasons") or [], "likelihood"),
            "impact": num(r.get("impact")), "impact_reasons": _codes(r.get("reasons") or [], "impact"),
            "importance": vocab(r.get("importance"), importancem.VALUES),
            "known_exploited": bool(r.get("known_exploited")), "kev_added": pat(r.get("kev_added"), DATE_RE),
            "epss": num(r.get("epss")), "cvss": num(r.get("score")), "severity": vocab(r.get("severity"), nvdparse.SEVERITIES),
            "published": pat(r.get("published"), DATE_RE), "review": review.get((r.get("id"), r.get("product"), r.get("version"))),
            "template": vocab((r.get("check") or {}).get("code"), TEMPLATE_STATES), "check": _checked(r.get("checked"))}


def _host_pairs(comps):
    """The host's mapped (product, version) pairs a lookup could send, and those the per-host limits let it add."""
    pairs = set()
    for cpt in comps or ():
        pid, version = productsm.product_of(cpt.get("name")), cpt.get("version")
        if pid and nvdparse.valid_version(version) and not nvdstore.skipped_version(pid, version):
            pairs.update(((pid, version),))
    return pairs, nvdstore.host_pairs(pairs)[0]


def t_candidate_cves(ctx, a):
    s = _settings(ctx)
    h, lim, off = a["hostname"], a.get("limit", CAND_DEFAULT), a.get("offset", 0)

    def go(c):
        d = queries.asset(c, h) if ctx.scope.has(h) else None
        if not d:
            raise ToolError("No host with that name in the snapshot.")
        got, kept = _pinned(ctx, c)
        mine, _ = candidatesm.host_rows(s, ctx.app_db, h, got=got)
        sel = mine[off:off + lim]
        checksm.annotate(types.SimpleNamespace(db=ctx.app_db, snap=c, settings=s), sel, host=h)
        lookups = _lookups(ctx)
        valid, allowed = _host_pairs(d.get("components"))
        considered = [p for p in allowed if (nvdstore.VERSION, *p) in kept]
        finished = any((nvdstore.lookup(ctx.app_db, nvdstore.VERSION, *p) or {}).get("answered_at") for p in considered)
        if mine:
            status = "listed"
        elif finished:
            status = "none-matched"
        elif lookups == "off":
            status = "lookups-off"
        elif valid and not considered:
            status = "not-considered"
        else:
            status = "no-finished-lookup"
        feeds = got["feeds"]
        review = _review(ctx, mine)
        return {"hostname": h, "importance": importancem.get(ctx.app_db, h), "lookups": lookups, "confidence": "possible",
                "cap": MAX_ROWS, "status": status, "known_exploited_source": "list" if feeds.get("loaded") else "nvd",
                "epss_date": pat(feeds.get("epss_date"), DATE_RE), "computation_capped": bool(got["truncated"]),
                "total": len(mine), "offset": off, "more": len(mine) > off + len(sel),
                "candidates": [_candidate(r, review) for r in sel]}
    return _snap_call(ctx, go), {}


def _lookup_state(states, gate, kept, name, version):
    pid = productsm.product_of(name)
    if pid is None:
        return "not-in-map"
    if not isinstance(version, str) or not version:
        return "no-version"
    if not nvdparse.valid_version(version):
        return "version-form"
    if nvdstore.skipped_version(pid, version):
        return "openssl-1"
    st = states.get((pid, version))
    if st in ("answered", "incomplete", "failed"):
        return st
    if gate:
        return gate
    return "waiting" if (nvdstore.VERSION, pid, version) in kept else "not-considered"


def _sev_rank(v):
    return SEVERITY_ORDER.index(v) + 1 if v in SEVERITY_ORDER else 0


def t_stack_summary(ctx, a):
    s = _settings(ctx)
    lim = a.get("limit", MAX_ROWS)

    def go(c):
        rows = queries.stack_components(c, STACK_ROWS_READ + 1, **({"scoped": True} if ctx.scoped else {}))
        got, kept = _pinned(ctx, c)
        return rows, got, kept
    rows, got, kept = _snap_call(ctx, go)
    rows_capped = len(rows) > STACK_ROWS_READ
    rows = rows[:STACK_ROWS_READ]
    cand = got["rows"]
    if ctx.scoped:      # the read above holds only the domain's hosts; only the candidates of a version one of them runs
        cand = [r for r in cand if any(ctx.scope.has(h) for h in r.get("hosts") or ())]
    groups, hosts = {}, set()
    for r in rows:
        name, version = r.get("name"), r.get("version")
        if not isinstance(name, str) or not name or not isinstance(r.get("hostname"), str):
            continue
        hosts.update((r["hostname"],))
        g = groups.setdefault((name, version if isinstance(version, str) else None),
                              {"hosts": set(), "category": pat(r.get("category"), CATEGORY_RE), "eol": None, "eol_date": None})
        g["hosts"].update((r["hostname"],))
        e = num(r.get("eol"))
        if e is not None and (g["eol"] is None or e > g["eol"]):
            g["eol"] = e
        g["eol_date"] = g["eol_date"] or pat(r.get("eol_date"), DATE_RE)
    per = {}
    for r in cand:
        p = per.setdefault((r["product"], r["version"]), {"n": 0, "kev": 0, "sev": None})
        p["n"] += 1
        p["kev"] += 1 if r["known_exploited"] else 0
        if _sev_rank(r.get("severity")) > _sev_rank(p["sev"]):
            p["sev"] = r["severity"]
    gate = nvdstore.gate(s, ctx.app_db)
    states = {(r[0], r[1]): r[2] for r in ctx.app_db.execute("SELECT product, ref, state FROM nvd_lookups WHERE kind=?",
                                                                  (nvdstore.VERSION,))}
    out = []
    for (name, version), g in groups.items():
        pid = productsm.product_of(name)
        p = per.get((pid, version), {"n": 0, "kev": 0, "sev": None}) if pid else None
        out.append({"product": pid, "product_name": productsm.NAMES.get(pid) if pid else None, "version": pat(version, VERSION_RE),
                    "category": g["category"], "hosts": len(g["hosts"]), "lookup": _lookup_state(states, gate, kept, name, version),
                    "candidates": p["n"] if p else None, "known_exploited": p["kev"] if p else None,
                    "highest_severity": p["sev"] if p else None, "eol": g["eol"], "eol_date": g["eol_date"], "_name": name})
    out.sort(key=lambda x: (-(x["known_exploited"] or 0), -_sev_rank(x["highest_severity"]), -(x["candidates"] or 0),
                            -(x["eol"] or 0), -x["hosts"], (x["product_name"] or x["_name"]).lower(), x["_name"], x["version"] or ""))
    shown, cut = out[:lim], out[lim:]
    untrusted = {}
    for i, x in enumerate(shown):
        name = x.pop("_name")
        x["index"] = i
        if x["product"] is None:
            put(untrusted, f"stack#{i}", "name", name, 100)
    return {"lookups": _lookups(ctx), "cap": MAX_ROWS, "rows_capped": rows_capped, "computation_capped": bool(got["truncated"]),
            "components_total": len(out), "hosts_total": len(hosts), "components": shown,
            "left_out": {"components": len(cut), "host_detections": sum(x["hosts"] for x in cut),
                         "candidates": sum(x["candidates"] or 0 for x in cut),
                         "known_exploited": sum(x["known_exploited"] or 0 for x in cut)}}, untrusted


# ---------------------------------------------------------------- the report's tools (offered to a report run only)
# Same reading rules as the stack tools: the run's pinned snapshot (through the connection each call opens) and the app
# database, never the current snapshot, never a lookup, no text from NVD. A host waits for approval when the snapshot
# classes it unverified and it is not on the approved-hosts list now (the snapshot half of services.waiting_hosts).
SOFTWARE_HOSTS_CAP = 100
SOFTWARE_CVES_CAP = 50
EOL_CAP = 50
EOL_HOSTS = 20
PROFILE_HOSTS = 4            # hosts per host_profiles call: four at every cap below fit one result (MAX_RESULT_CHARS)
PROFILE_ROWS = 10            # components, ports and open findings per host
PROFILE_CERTS = 3
PROFILE_ADDRESSES = 4
PROFILE_CVES = 3
FINDING_SEVERITIES = ("critical", "high", "medium", "low", "info")


def _approved(ctx):
    return {r[0] for r in ctx.app_db.execute("SELECT hostname FROM approved_hosts LIMIT 100000")}


def _waiting(klass, h, approved):
    return klass == "unverified" and h not in approved


def _host_rows(c, hosts):
    """{host: asset row of the snapshot's newest inventory run} for the given hosts (class, status code, title)."""
    run_id = queries.latest_asset_run(c)
    hosts = sorted(h for h in hosts if isinstance(h, str))[:100000]
    if not run_id or not hosts:
        return {}
    return {r["hostname"]: dict(r) for r in c.execute(
        "SELECT hostname, class, status_code, title FROM asset_observations WHERE run_id=? AND hostname IN "
        "(SELECT value FROM json_each(?)) LIMIT 100000", (run_id, json.dumps(hosts)))}


def t_software_hosts(ctx, a):
    pid, version, lim = a["product"], a.get("version"), a.get("limit", SOFTWARE_HOSTS_CAP)

    def go(c):
        rows = queries.stack_components(c, STACK_ROWS_READ + 1, **({"scoped": True} if ctx.scoped else {}))
        per = {}
        for r in rows[:STACK_ROWS_READ]:
            h = host(r.get("hostname"))
            if h and productsm.product_of(r.get("name")) == pid and (version is None or r.get("version") == version):
                v = pat(r.get("version"), VERSION_RE)
                per.setdefault(h, set()).update(((v or ""),))
        return per, _host_rows(c, per)
    per, info = _snap_call(ctx, go)
    approved = _approved(ctx)
    untrusted, out = {}, []
    for h in sorted(per)[:lim]:
        o = info.get(h) or {}
        put(untrusted, h, "title", o.get("title"), 200)
        klass = vocab(o.get("class"), CLASSES)
        out.append({"hostname": h, "versions": sorted(v for v in per[h] if v), "class": klass, "status_code": num(o.get("status_code")),
                    "waiting": _waiting(klass, h, approved)})
    return {"product": pid, "product_name": productsm.NAMES[pid], "version": version, "cap": SOFTWARE_HOSTS_CAP,
            "hosts_total": len(per), "more": len(per) > len(out), "hosts": out}, untrusted


def t_software_cves(ctx, a):
    s = _settings(ctx)
    pid, version, lim = a["product"], a["version"], a.get("limit", SOFTWARE_CVES_CAP)

    def go(c):
        got, _ = _pinned(ctx, c)
        rows = [dict(r) for r in got["rows"] if r.get("product") == pid and r.get("version") == version
                and (not ctx.scoped or any(ctx.scope.has(h) for h in r.get("hosts") or ()))]
        rows.sort(key=lambda r: r["id"])
        rows.sort(key=lambda r: -(r["epss"] if isinstance(r.get("epss"), (int, float)) else -1.0))
        rows.sort(key=lambda r: -(r["score"] if isinstance(r.get("score"), (int, float)) else -1.0))
        rows.sort(key=lambda r: not r.get("known_exploited"))
        sel = rows[:lim]
        for r in sel:
            r["hosts"] = [h for h in r.get("hosts") or () if ctx.scope.has(h)]
        checksm.annotate(types.SimpleNamespace(db=ctx.app_db, snap=c, settings=s), sel)
        return rows, sel, got
    rows, sel, got = _snap_call(ctx, go)
    return {"product": pid, "product_name": productsm.NAMES[pid], "version": pat(version, VERSION_RE), "lookups": _lookups(ctx),
            "confidence": "possible", "known_exploited_source": "list" if got["feeds"].get("loaded") else "nvd",
            "computation_capped": bool(got["truncated"]), "cap": SOFTWARE_CVES_CAP, "total": len(rows), "more": len(rows) > len(sel),
            "candidates": [{"cve": pat(r.get("id"), CVE_RE), "cvss": num(r.get("score")),
                            "severity": vocab(r.get("severity"), nvdparse.SEVERITIES), "known_exploited": bool(r.get("known_exploited")),
                            "kev_added": pat(r.get("kev_added"), DATE_RE), "epss": num(r.get("epss")),
                            "published": pat(r.get("published"), DATE_RE), "hosts_total": len(r["hosts"]),
                            "template": vocab((r.get("check") or {}).get("code"), TEMPLATE_STATES)} for r in sel]}, {}


def t_host_profiles(ctx, a):
    names = a["hostnames"]
    if len(set(names)) != len(names):
        raise ToolError("Name each host once.")
    for i, h in enumerate(names):
        if not ctx.scope.has(h):
            raise ToolError(f"No host with that name in the snapshot: hostnames[{i}].")

    def go(c):
        out = []
        for i, h in enumerate(names):
            d = queries.asset(c, h)
            if not d:
                raise ToolError(f"No host with that name in the snapshot: hostnames[{i}].")
            out.append(d)
        return out
    got = _snap_call(ctx, go)
    approved = _approved(ctx)
    untrusted, hosts = {}, []
    for h, d in zip(names, got):
        o = d["asset"]
        for f in ("title", "server"):
            put(untrusted, h, f, o.get(f), 200)
        comps = []
        for i, cpt in enumerate(d.get("components", [])[:PROFILE_ROWS]):
            pid = productsm.product_of(cpt.get("name"))
            if pid is None:
                put(untrusted, h, f"component{i}", cpt.get("name"), 100)
            comps.append({"index": i, "product": pid, "category": pat(cpt.get("category"), CATEGORY_RE),
                          "version": pat(cpt.get("version"), VERSION_RE), "eol": num(cpt.get("eol")),
                          "eol_date": pat(cpt.get("eol_date"), DATE_RE)})
        fnd = []
        for r in [x for x in d.get("findings", []) if x.get("status") == "open"][:PROFILE_ROWS]:
            k = key(r.get("finding_key"))
            if not k:
                continue
            put(untrusted, k, "title", r.get("title"), 200)
            fnd.append({"finding_key": k, "band": vocab(r.get("band"), queries.BANDS), "check_id": pat(r.get("check_id"), CHECK_ID_RE),
                        "port": num(r.get("port")), "verdict": vocab(r.get("verdict"), VERDICTS),
                        "cves": [x for x in queries.listish(r.get("cve_ids"), 20) if CVE_RE.fullmatch(x)][:PROFILE_CVES]})
        klass = vocab(o.get("class"), CLASSES)
        hosts.append({"hostname": h, "domain": host(o.get("apex")), "class": klass, "waiting": _waiting(klass, h, approved),
                      "status_code": num(o.get("status_code")), "addresses": published._ips(o.get("ips"), PROFILE_ADDRESSES),
                      "components": comps,
                      "ports": [{"port": num(p.get("port")), "proto": vocab(p.get("proto"), ("tcp", "udp")), "risky": num(p.get("risky"))}
                                for p in d.get("ports", [])[:PROFILE_ROWS]],
                      "findings": fnd,
                      "certificates": [{"port": num(x.get("port")), "days_left": num(x.get("days_left")), "expired": num(x.get("expired"))}
                                       for x in d.get("certificates", [])[:PROFILE_CERTS]]})
    return {"hosts": hosts}, untrusted


def t_end_of_life(ctx, a):
    lim = a.get("limit", 20)
    rows = _snap_call(ctx, lambda c: queries.stack_components(c, STACK_ROWS_READ + 1, **({"scoped": True} if ctx.scoped else {})))
    groups = {}
    for r in rows[:STACK_ROWS_READ]:
        h, name, version = host(r.get("hostname")), r.get("name"), r.get("version")
        if not h or not isinstance(name, str) or not name or not num(r.get("eol")):
            continue
        g = groups.setdefault((name, version if isinstance(version, str) else None),
                              {"hosts": set(), "category": pat(r.get("category"), CATEGORY_RE), "eol_date": None})
        g["hosts"].update((h,))
        g["eol_date"] = g["eol_date"] or pat(r.get("eol_date"), DATE_RE)
    order = sorted(groups.items(), key=lambda kv: (-len(kv[1]["hosts"]), kv[1]["eol_date"] or "9999", kv[0][0], kv[0][1] or ""))
    untrusted, out = {}, []
    for i, ((name, version), g) in enumerate(order[:lim]):
        pid = productsm.product_of(name)
        if pid is None:
            put(untrusted, f"eol#{i}", "name", name, 100)
        out.append({"index": i, "product": pid, "product_name": productsm.NAMES.get(pid) if pid else None,
                    "version": pat(version, VERSION_RE), "category": g["category"], "eol_date": g["eol_date"],
                    "hosts_total": len(g["hosts"]), "hosts": sorted(g["hosts"])[:EOL_HOSTS]})
    return {"cap": EOL_CAP, "components_total": len(groups), "more": len(groups) > len(out), "components": out}, untrusted


# ---------------------------------------------------------------- argument schemas (validated by llm.schema.validate)
def _obj(props, required=()):
    return {"type": "object", "properties": props, "required": list(required), "additionalProperties": False}


S_KEY = {"type": "string", "pattern": FINDING_KEY_RE.pattern}
S_HOST = {"type": "string", "pattern": published.HOSTNAME_RE.pattern, "maxLength": 253}
S_RUN = {"type": "string", "pattern": published.ID_RE.pattern}


def _int(lo, hi):
    return {"type": "integer", "minimum": lo, "maximum": hi}


TOOLS = {
    "list_runs": (t_list_runs, "Scan runs in the snapshot, newest first, 50 per page.", _obj({"page": _int(1, 1000)})),
    "run_summary": (t_run_summary, "One run's open findings by band and its new, reopened and fixed counts.", _obj({"run_id": S_RUN}, ["run_id"])),
    "search_findings": (t_search_findings, "Findings matching filters, highest priority first (at most 50).", _obj({
        "band": {"type": "string", "enum": list(queries.BANDS)}, "state": {"type": "string", "enum": list(queries.STATES)},
        "domain": S_HOST, "hostname": S_HOST, "source": {"type": "string", "enum": list(queries.SOURCES)},
        "sort": {"type": "string", "enum": list(queries.SORTS)}, "limit": _int(1, MAX_ROWS), "offset": _int(0, 10000)})),
    "get_finding": (t_get_finding, "One finding: facts, score, history, and its stored text (untrusted).", _obj({"finding_key": S_KEY}, ["finding_key"])),
    "get_asset": (t_get_asset, "One host from its latest run: class, ports, certificates, components, findings.", _obj({"hostname": S_HOST}, ["hostname"])),
    "list_components": (t_list_components, "Software components and versions from the latest run, optionally for one host.",
                        _obj({"hostname": S_HOST, "limit": _int(1, MAX_ROWS)})),
    "expiring_certificates": (t_expiring_certificates, "Certificates that expire within N days (default 30) or have expired.",
                              _obj({"days": _int(0, 365)})),
    "domain_posture": (t_domain_posture, "SPF, DMARC, DKIM, CAA and mail and name servers per domain.", _obj({})),
    "diff_runs": (t_diff_runs, "Findings seen only in run_b, only in run_a, reopened in run_b, and fixed in run_b.",
                  _obj({"run_a": S_RUN, "run_b": S_RUN}, ["run_a", "run_b"])),
    "version_watch_status": (t_version_watch_status, "Version watches (no watch_id) or one watch's latest published result.",
                             _obj({"watch_id": {"type": "string", "pattern": published.VW_WATCH_ID_RE.pattern}, "limit": _int(1, MAX_ROWS)})),
    "hosts_held_back": (t_hosts_held_back, "Hosts the latest full or recheck run kept from active checks (waiting for approval).", _obj({})),
    "existing_marks": (t_existing_marks, "Marks people have put on findings, and whether each is stale. The reason is "
                       "included only for marks a person wrote by hand.", _obj({})),
    "accepted_notes": (t_accepted_notes, "Notes a person has accepted.", _obj({})),
    "candidate_cves": (t_candidate_cves, "One host's candidate CVEs (version matches, never findings), in the asset page's order: "
                       "likelihood, impact, known exploited, EPSS, CVSS, whether the pinned set has a check, and the latest check.",
                       _obj({"hostname": S_HOST, "limit": _int(1, MAX_ROWS), "offset": _int(0, 10000)}, ["hostname"])),
    "stack_summary": (t_stack_summary, "The detected software across the snapshot: per product and version, the hosts it runs on "
                      "(a count), its lookup state, candidate CVE counts, and end of life; no host names. Most known exploited first, then "
                      "highest severity, most candidates, end of life, most hosts.",
                      _obj({"limit": _int(1, MAX_ROWS)})),
}

# What each tool's untrusted part may hold (for the documentation and the registry test)
UNTRUSTED_FIELDS = {
    "list_runs": (), "run_summary": (), "diff_runs": (), "hosts_held_back": (),
    "search_findings": ("title", "check_id (when not a plain id)", "hostname (when not a valid host name)"),
    "get_finding": ("title", "description", "remediation", "matched", "verification", "evidence", "tags", "triage_summary",
                    "triage_fix", "triage_exposed"),
    "get_asset": ("title", "server", "reason", "waf", "technology", "profile_*", "component name", "endpoint url and title",
                  "DNS record values", "finding titles"),
    "list_components": ("component name",), "expiring_certificates": ("issuer", "subject"),
    "domain_posture": ("spf_policy", "dmarc_policy", "dmarc_sp", "mx_provider", "ns_provider", "mx", "nameservers", "caa_issuers"),
    "version_watch_status": ("hosts[].server",), "existing_marks": ("mark_reason (manual marks only)",), "accepted_notes": ("body",),
    "candidate_cves": (), "stack_summary": ("name of a component the product map does not hold",),
}


S_PRODUCT = {"type": "string", "enum": sorted(productsm.PAIRS)}
S_VERSION = {"type": "string", "pattern": VERSION_RE.pattern, "maxLength": 32}

# The tools a report run is offered on top of TOOLS. A brief or a chat question is offered TOOLS only, and a call to one
# of these from such a run is refused like a call to a tool that does not exist.
REPORT_TOOLS = {
    "software_hosts": (t_software_hosts, "The hosts that run one product (optionally one version) in the snapshot: host name, "
                       "versions, class, HTTP status, and whether the host waits for approval (at most 100).",
                       _obj({"product": S_PRODUCT, "version": S_VERSION, "limit": _int(1, SOFTWARE_HOSTS_CAP)}, ["product"])),
    "software_cves": (t_software_cves, "The candidate CVEs (version matches, never findings) of one product version: CVSS, "
                      "severity, known exploited and when it was added, EPSS, published date, in-scope hosts running it, and "
                      "whether the pinned template set has a check. Known exploited first, then CVSS, then EPSS (at most 50).",
                      _obj({"product": S_PRODUCT, "version": S_VERSION, "limit": _int(1, SOFTWARE_CVES_CAP)}, ["product", "version"])),
    "host_profiles": (t_host_profiles, "One to four hosts at once: class, whether it waits for approval, HTTP status, addresses, "
                      "components with versions and end of life, open ports, open findings, and certificate days left "
                      "(at most 10 components, ports and findings per host).",
                      _obj({"hostnames": {"type": "array", "items": S_HOST, "minItems": 1, "maxItems": PROFILE_HOSTS}}, ["hostnames"])),
    "end_of_life": (t_end_of_life, "Detected components past end of life: product, version, end-of-life date, how many hosts "
                    "run it and up to 20 of their names. Most hosts first.", _obj({"limit": _int(1, EOL_CAP)})),
}
REPORT_UNTRUSTED_FIELDS = {
    "software_hosts": ("page title",), "software_cves": (),
    "host_profiles": ("title", "server", "name of a component the product map does not hold", "finding titles"),
    "end_of_life": ("name of a component the product map does not hold",),
}
KINDS = ("brief", "chat", "report")


def registry(kind="brief"):
    """The tools offered to a run of this kind."""
    if kind not in KINDS:                      # an explicit check, kept under python -O
        raise AssertionError(kind)
    return {**TOOLS, **REPORT_TOOLS} if kind == "report" else TOOLS


def describe(kind="brief"):
    """The tool list as shown to the model."""
    return [{"name": n, "description": d, "arguments": s} for n, (_, d, s) in registry(kind).items()]


def call(ctx, name, args, kind="brief"):
    """Run one tool. Returns the result dict {"tool", "data", "untrusted"}; raises ToolError for an unknown tool or
    bad arguments (fixed messages), SnapshotGone when the pinned snapshot cannot be read. kind: the run's kind; a tool
    not offered to it is refused like an unknown one."""
    tools = registry(kind)
    if name not in tools:
        raise ToolError("There is no tool with that name.")
    fn, _, schema = tools[name]
    if not isinstance(args, dict):
        raise ToolError("The arguments must be a JSON object.")
    problems = validate(args, schema)
    if problems:
        raise ToolError("Invalid arguments: " + "; ".join(p.replace("$.", "").replace("$:", "arguments:") for p in problems[:3]) + ".")
    data, untrusted = fn(ctx, args)
    res = {"tool": name, "data": data, "untrusted": METADATA_ONLY if ctx.metadata_only else untrusted}
    text_ = json.dumps(res, ensure_ascii=False, default=str)
    if len(text_) > MAX_RESULT_CHARS:
        # cut the untrusted part first, then rows; the result says so
        res["untrusted"] = METADATA_ONLY if ctx.metadata_only else {"omitted": "too large; ask for fewer rows"}
        res["truncated"] = True
        text_ = json.dumps(res, ensure_ascii=False, default=str)
        if len(text_) > MAX_RESULT_CHARS:
            res["data"] = {"omitted": "too large; ask for fewer rows"}
    return res
