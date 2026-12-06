"""The vulnerability report, an analyst run of kind `report`: the basis the brain states itself, the validator that runs
on the model's final report, and the CVE facts the pages add to it.

The basis is computed by the brain when the run starts, from the run's pinned snapshot and the app database, through
the run's scope: the snapshot's run, the hosts scanned and waiting for approval, the counts, and fixed sentences on what
was not tested. It is stored in facts_json and shown as the application's, never as the model's.

The validator keeps only what the brain can verify. Every host and finding an item names must be in the run's snapshot
(and in the run's domain when the run is limited to one); an item with a bad reference is dropped, and so is a priority
item with no host, or an empty title, reason or step. Every host of an item must carry its evidence: one of its open
findings (confirmed_finding) or its product version detected (candidate_version); a host without it is removed, and an
item left with no host is dropped. A CVE id the brain does not know for the item's remaining hosts (from their
findings, or from the candidates of its product version on them) is removed. Prose (every
text field) is checked for names only: a CVE id the item or row does not list, or a host under a scope domain the item
or row does not name, drops it; a step naming a URL or any other host is removed. Numbers and claims in prose stay the
model's. Each drop is recorded with a fixed reason, never the model's text. The report's schema has no field for KEV, EPSS, CVSS or a date:
those come from the brain's own records when the page is drawn (cve_facts)."""
import json
import re
import unicodedata

from .. import candidates as candidatesm, published, queries
from ..nvd import products as productsm, store as nvdstore
from . import prompts, scoping

CVE_RE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,7}")
VERSION_RE = re.compile(r"[0-9]{1,6}(?:\.[0-9]{1,6}){0,3}[a-z]?")
RUN_KINDS = ("inventory", "full", "recheck", "cve-check")
SCANNED_CLASSES = ("owned", "cdn_fronted", "third_party")
NOT_TESTED = {
    "waiting": "Hosts waiting for approval got discovery and fingerprinting only: no port scan, TLS scan, or templates.",
    "lookups": "Vulnerability lookups are off or not confirmed: candidate CVEs come only from answers stored before, if any.",
    "unverified": "Some scope domains are not verified, so their hosts were not scanned.",
}
LIMIT_SENTENCES = (
    "A candidate CVE is a version match, not a finding: the version the scan read is in a range a CVE record lists. "
    "Confirm the version on the host before acting on it.",
    "The scan sees each host from outside. Software it could not fingerprint, and anything behind a login, is not in "
    "this report.",
)
STEP_WORDS = {"this_week": "This week", "confirm": "Confirm on the host", "lasting_fix": "Lasting fix"}
FIX_WORDS = {"this_week": "This week", "30_days": "Within 30 days", "90_days": "Within 90 days"}
TOPIC_WORDS = {"certificate": "Certificate", "mail_dns": "Mail and DNS", "end_of_life": "End of life", "other": "Other"}
EVIDENCE_WORDS = {"confirmed_finding": "confirmed by findings in the scan",
                  "candidate_version": "software version the scan detected, with candidate CVEs (possible, not confirmed)"}
MAX_ROWS = 200000
# Shown above every priority item's steps, and when the run read text that reads like instructions to an AI system.
STEP_WARNING = ("These steps were written by the model. Check each one before you run it, and never paste a command that "
                "downloads and runs code from the internet.")
INSTRUCTION_WARNING = ("During this run, text a tool returned from scan data contained wording that reads like instructions "
                       "to an AI system (a page title, a server banner, a DNS record, a finding). Someone who controls a scanned "
                       "site may have written it to steer this report: read its steps with extra care. (A hint from a word "
                       "list, not a control: its absence proves nothing.)")

# A step is removed when it names a URL (a scheme followed by ":/", or "www."), pipes into a shell or another
# interpreter (or runs one on a download through "$(" or "<("), or names a host name other than the item's own hosts and
# the run's scope domains. A host name here is a run of dot-separated labels in the step, case folded, whose last label
# is two or more letters, and that is not: a path component (right after one "/"), a key (followed by "="), a name whose
# last label is one of the file name endings below (none of them is a top-level domain, so "php.ini", "nginx.service"
# and "web.config" stay; "install.sh" is a host name), or a DNS record name under an allowed name ("_dmarc.demo.test").
URL_RE = re.compile(r"[a-z][a-z0-9+.-]*:/|www\.")
SHELL_RE = re.compile(r"\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:env\s+)?(?:(?:ba|z|da|k|c|tc|fi)?sh|python[0-9.]*|perl|ruby|node|php)\b"
                      r"|(?:\$\(|<\(|`)\s*(?:curl|wget|fetch)\b")
STEP_NAME_RE = re.compile(r"(?<![a-z0-9_.-])((?:[a-z0-9_-]+\.)+[a-z][a-z0-9-]*[a-z0-9])(?![a-z0-9_-]|\.[a-z0-9_-])")
FILE_ENDINGS = frozenset((
    "conf cnf cfg config ini service socket timer mount php phtml html htm js mjs cjs ts json xml yml yaml toml txt log bash "
    "zsh rb lua go jar war ear jsp asp aspx cgi css svg png jpg jpeg gif ico pem crt cer key csr der pfx gz tgz tar xz rpm deb "
    "apk lock sock bak old orig dist sample local list rules env htaccess htpasswd sql db sqlite rst csv tpl twig vcl repo "
    "plist policy jks keystore crl").split())
STEP_NAMES_ALLOWED = frozenset(("asp.net",))
STEP_REMOVED = "step(s) naming a URL, piping into a shell, or naming a host the item does not name removed"
STEP_NONE_LEFT = "no step left after removing steps that name a URL, pipe into a shell, or name a host the item does not name"


def record_owner(name):
    """A DNS record name read as the name it belongs to: the labels after the last one that starts with "_"
    ("_dmarc.demo.test" and "sel._domainkey.demo.test" read as "demo.test"); any other name as it is."""
    labels = name.split(".")
    under = [i for i, x in enumerate(labels) if x.startswith("_")]
    return ".".join(labels[under[-1] + 1:]) if under else name


# A CVE id in prose: case ignored, and the hyphens may be any dash, a space or an underscore, or left out.
CVE_PROSE_RE = re.compile(r"cve[\s_\u2010-\u2015\u2212-]?([0-9]{4})[\s_\u2010-\u2015\u2212-]?([0-9]{4,})", re.I)


def prose_cves(text):
    """The CVE ids a text names, written the canonical way."""
    return {f"CVE-{a}-{b}" for a, b in CVE_PROSE_RE.findall(text)}


def prose_hosts(text, domains):
    """The host names a text names under one of the scope domains (a name on a label boundary, case folded, that ends in
    a dot and a scope domain; the scope domain itself is not counted). A name under no scope domain is not returned."""
    out = set()
    for m in scoping.NAME_RE.finditer(text[:20000].casefold()):
        name = record_owner(m.group(0).strip("-"))
        if any(name.endswith("." + d) for d in domains):
            out.add(name)
    return out


def clean_text(v):
    """A report text field as stored: line breaks, tabs and other control characters (Cc), and line and paragraph
    separators become a space; format characters (Cf: the bidirectional controls U+202A-U+202E, U+2066-U+2069, U+200E,
    U+200F, zero-width characters, the soft hyphen) are removed, so none can hide or reorder what a reader sees."""
    if not isinstance(v, str):
        return ""
    out = []
    for ch in v:
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Zl", "Zp"):
            out.append(" ")
        elif cat != "Cf":
            out.append(ch)
    return "".join(out)


def step_names_other(text, hosts, domains):
    """Whether a step names a URL, pipes into a shell, or names a host name that is neither one of `hosts` nor one of the
    scope `domains` (see the rule above STEP_NAME_RE)."""
    t = text.casefold()
    if URL_RE.search(t) or SHELL_RE.search(t):
        return True
    ok = {h.casefold() for h in hosts} | {d.casefold() for d in domains} | STEP_NAMES_ALLOWED
    for m in STEP_NAME_RE.finditer(t):
        name, at, end = m.group(1), m.start(1), m.end(1)
        if name in ok or record_owner(name) in ok or name.rsplit(".", 1)[-1] in FILE_ENDINGS:
            continue
        if at >= 1 and t[at - 1] == "/" and not (at >= 2 and t[at - 2] == "/"):
            continue                        # a component of a path, not a host
        if t[end:].lstrip(" ").startswith("="):
            continue                        # a key: opcache.enable=1, -dlog4j2.formatmsgnolookups=true
        return True
    return False


def _int(v):
    return v if isinstance(v, int) and not isinstance(v, bool) else 0


# ---------------------------------------------------------------- the basis
def basis(ctx, c):
    """The brain's own statement of what the report rests on (stored in facts_json["basis"]). ctx: the run's tools.Ctx
    (pinned snapshot, read-only app database, settings, scope); c: an open connection to the pinned snapshot."""
    s, scope, info = ctx.settings, ctx.scope, ctx.snap_state.info or {}
    run_id = info.get("run_id") if published.is_id(info.get("run_id")) else None
    sha = info.get("sha256") if isinstance(info.get("sha256"), str) else ""
    kind = queries.run_kinds(c, [run_id]).get(run_id) if run_id else None
    kind = kind if kind in RUN_KINDS else None
    row = c.execute("SELECT finished FROM runs WHERE run_id=?", (run_id,)).fetchone() if run_id else None
    finished = row[0] if row and isinstance(row[0], str) and len(row[0]) <= 40 else None
    approved = {r[0] for r in ctx.app_db.execute("SELECT hostname FROM approved_hosts LIMIT 100000")}
    asset_run = queries.latest_asset_run(c)
    assets = scanned = waiting = 0
    for r in (c.execute("SELECT hostname, class, ips FROM asset_observations WHERE run_id=? LIMIT ?", (asset_run, MAX_ROWS))
              if asset_run else ()):
        h = r[0]
        if not published.is_hostname(h) or not scope.has(h):
            continue
        assets += 1
        live = bool(queries.listish(r[2], 5))
        if live and r[1] in SCANNED_CLASSES:
            scanned += 1
        elif live and r[1] == "unverified" and h not in approved:
            waiting += 1
    scoped = {"scoped": True} if ctx.scoped else {}
    bands = queries.band_counts(c, **scoped)
    got = candidatesm.pinned(s, ctx.app_db, ctx.snap_state, c)
    cand = [r for r in got["rows"] if any(scope.has(h) for h in r.get("hosts") or ())]
    stack_hosts = {r["hostname"] for r in queries.stack_components(c, MAX_ROWS, **scoped) if isinstance(r.get("hostname"), str)}
    gate = nvdstore.gate(s, ctx.app_db)
    not_tested = []
    if waiting:
        not_tested.append(NOT_TESTED["waiting"])
    if gate:
        not_tested.append(NOT_TESTED["lookups"])
    if scope.all:
        ss = (published.scope_status(s.published_dir) or {}).get("domains") or {}
        names = [r[0] for r in ctx.app_db.execute("SELECT name FROM domains WHERE kind='domain' LIMIT 10000")]
        if any((ss.get(n) or {}).get("state") != "verified" for n in names):
            not_tested.append(NOT_TESTED["unverified"])
    return {"run_id": run_id, "snapshot_sha256": sha[:64], "run_kind": kind, "finished": finished, "inventory": kind == "inventory",
            "inventory_sentence": prompts.INVENTORY_SENTENCE if kind == "inventory" else None, "scope": scope.label(),
            "assets": assets, "hosts_scanned": scanned, "hosts_waiting": waiting, "open_by_band": bands,
            "candidate_cves": len({r["id"] for r in cand}), "known_exploited": len({r["id"] for r in cand if r.get("known_exploited")}),
            "hosts_with_stack": len(stack_hosts), "lookups": gate or "on", "not_tested": not_tested}


# ---------------------------------------------------------------- the validator
def _findings(c, keys):
    """{key: {"host", "open", "verdict", "cves"}} for the given finding keys that are in the snapshot."""
    keys = sorted(k for k in keys if isinstance(k, str))[:MAX_ROWS]
    if not keys:
        return {}
    out = {}
    for r in c.execute("SELECT f.finding_key, f.hostname, f.status, f.cve_ids, o.verdict FROM findings f LEFT JOIN finding_observations o "
                       "ON o.finding_key=f.finding_key AND o.run_id=f.last_seen_run WHERE f.finding_key IN (SELECT value FROM json_each(?)) "
                       "LIMIT ?", (json.dumps(keys), MAX_ROWS)):
        out[r[0]] = {"host": r[1], "open": r[2] == "open", "verdict": r[4],
                     "cves": {x for x in queries.listish(r[3], 50) if isinstance(x, str) and CVE_RE.fullmatch(x)}}
    return out


def _detected(c, scoped):
    """{host: {(product id, version)}}: the mapped components of each host's newest run (the asset page's)."""
    out = {}
    for r in queries.stack_components(c, MAX_ROWS, **({"scoped": True} if scoped else {})):
        pid, h, v = productsm.product_of(r.get("name")), r.get("hostname"), r.get("version")
        if pid and isinstance(h, str) and isinstance(v, str):
            out.setdefault(h, set()).update(((pid, v),))
    return out


def _uniq(xs):
    out = []
    for x in xs:
        if x not in out:
            out.append(x)
    return out


SHORTENED = "shortened: {n} text field(s) cut at the length cap"
EXTRA = "extra {what} left out: {n} over the cap of {cap}"


def cut_text(v, cap):
    """(v at most cap characters, whether it was cut): a longer text is cut at the last space in the second half of
    what fits, with prompts.REPORT_ELLIPSIS appended."""
    if len(v) <= cap:
        return v, False
    room = cap - len(prompts.REPORT_ELLIPSIS)
    head = v[:room]
    sp = head.rfind(" ")
    if sp >= room // 2:
        head = head[:sp]
    return head.rstrip() + prompts.REPORT_ELLIPSIS, True


def cut_list(xs, cap, what, drops, where, index=None):
    """The first cap entries of xs; a fixed drop reason with the count when there were more."""
    if len(xs) > cap:
        drops.append({"what": where, "index": index, "why": EXTRA.format(what=what, n=len(xs) - cap, cap=cap)})
    return xs[:cap]


class _Text:
    """The prose checks every text field gets: control and format characters are filtered (clean_text), a text over its
    cap is cut (cut_text; counted in shortened), whitespace-only is empty, and in a run limited to one domain a text
    that names another of the scope's domains is replaced by scoping.TEXT_LEFT_OUT."""

    def __init__(self, scope):
        self.scope, self.left_out, self.shortened = scope, False, 0

    def note(self, drops, what, index):
        """The drop reason for the fields this checker cut, if any."""
        if self.shortened:
            drops.append({"what": what, "index": index, "why": SHORTENED.format(n=self.shortened)})

    def __call__(self, v, cap):
        v, cut = cut_text(clean_text(v), cap)
        self.shortened += cut
        if self.scope.names_other(v):
            self.left_out = True
            return scoping.TEXT_LEFT_OUT
        return v


def validate(final, known, c, scope, got, domains=()):
    """(the cleaned report, drops). final: the model's report (schema-valid); known: proposals.Known for the run; c: the
    pinned snapshot; scope: the run's scoping.Scope; got: the run's candidates (candidates.pinned); domains: the names of
    the scope table's domains."""
    domains = tuple(sorted({d.casefold() for d in tuple(domains) + scope.domains if isinstance(d, str) and d}))
    caps = prompts.REPORT_CAPS
    out = json.loads(json.dumps(final))           # a copy
    drops = []
    items = out.get("priority_items") or []
    found = _findings(c, {k for it in items for k in it.get("findings") or ()})
    detected = _detected(c, not scope.all)
    cand = {}
    for r in got.get("rows") or ():
        cand.setdefault((r.get("product"), r.get("version")), {}).setdefault(r.get("id"), set()).update(r.get("hosts") or ())

    def hosts_bad(hosts):
        return [{"kind": "host", "id": h} for h in hosts if not known.exists({"kind": "host", "id": h})]

    keep = []
    for i, it in enumerate(items):
        what = "priority item"
        txt = _Text(scope)
        it["title"], it["why"] = txt(it.get("title"), caps["title"]), txt(it.get("why"), caps["why"])
        it["steps"] = [{"when": st["when"], "text": txt(st.get("text"), caps["step"])} for st in it.get("steps") or ()]
        if not it["title"].strip() or not it["why"].strip() or not it["steps"] or any(not st["text"].strip() for st in it["steps"]):
            drops.append({"what": what, "index": i, "why": "a title, reason or step is empty"})
            continue
        hosts = _uniq(it.get("hosts") or [])
        if not hosts:
            drops.append({"what": what, "index": i, "why": "names no host"})
            continue
        bad = hosts_bad(hosts)
        keys = _uniq(it.get("findings") or [])
        bad += [{"kind": "finding", "id": k} for k in keys if not known.exists({"kind": "finding", "id": k})]
        if bad:
            drops.append({"what": what, "index": i, "why": known.why(bad, f"references {len(bad)} id(s) not in this run's snapshot")})
            continue
        if any(found.get(k, {}).get("host") not in hosts for k in keys):
            drops.append({"what": what, "index": i, "why": "names a finding on a host the item does not name"})
            continue
        product, version = it.get("product") or "", it.get("version") or ""
        pair_ok = bool(product and version and VERSION_RE.fullmatch(version))

        def runs_pair(h):
            return pair_ok and (product, version) in detected.get(h, ())
        # every host must carry the item's evidence: one of its open findings, or its product version detected
        if it["evidence"] == "confirmed_finding":
            live = {found[k]["host"] for k in keys if found[k]["open"] and found[k]["verdict"] != "not_vulnerable"}
            covered = [h for h in hosts if h in live]
            if not covered:
                drops.append({"what": what, "index": i, "why": "evidence confirmed_finding without an open finding on its hosts"})
                continue
            if len(covered) < len(hosts):
                drops.append({"what": what, "index": i, "why": f"{len(hosts) - len(covered)} host(s) without one of the item's open findings removed"})
        else:
            covered = [h for h in hosts if runs_pair(h)]
            if not covered:
                drops.append({"what": what, "index": i, "why": "evidence candidate_version without that product version detected on its hosts"})
                continue
            if len(covered) < len(hosts):
                drops.append({"what": what, "index": i, "why": f"{len(hosts) - len(covered)} host(s) without the item's product version detected removed"})
        hosts = covered
        keys = [k for k in keys if found[k]["host"] in hosts]
        if it["evidence"] == "confirmed_finding" and (product or version) and not all(runs_pair(h) for h in hosts):
            drops.append({"what": what, "index": i, "why": "a product version not detected on its hosts was removed"})
            product = version = ""
        # a CVE id must be known for the remaining hosts: in one of their findings, or a candidate of the product version on one
        allowed = set().union(*(found[k]["cves"] for k in keys)) if keys else set()
        if product and version:
            allowed |= {cid for cid, hs in cand.get((product, version), {}).items() if hs & set(hosts)}
        cves = _uniq(it.get("cves") or [])
        kept = [x for x in cves if x in allowed and CVE_RE.fullmatch(x)]
        if len(kept) < len(cves):
            drops.append({"what": what, "index": i, "why": f"{len(cves) - len(kept)} CVE id(s) not known for this item removed"})
        hosts = cut_list(hosts, caps["item_hosts"], "hosts", drops, what, i)
        kept = cut_list(kept, caps["cves"], "CVE ids", drops, what, i)
        keys = [k for k in keys if found[k]["host"] in hosts]
        # prose: a CVE id the item does not list, or a host under a scope domain the item does not name, drops the item
        texts = [it["title"], it["why"]] + [st["text"] for st in it["steps"]]
        if any(prose_cves(t) - set(kept) for t in texts):
            drops.append({"what": what, "index": i, "why": "its text names a CVE id the item does not list"})
            continue
        if any(prose_hosts(t, domains) - {h.casefold() for h in hosts} for t in texts):
            drops.append({"what": what, "index": i, "why": "its text names a host the item does not list"})
            continue
        steps = [st for st in it["steps"] if not step_names_other(st["text"], hosts, domains)]
        if not steps:
            drops.append({"what": what, "index": i, "why": STEP_NONE_LEFT})
            continue
        if len(steps) < len(it["steps"]):
            drops.append({"what": what, "index": i, "why": f"{len(it['steps']) - len(steps)} {STEP_REMOVED}"})
        it["steps"] = steps
        if txt.left_out:
            drops.append({"what": what, "index": i, "why": "text naming another of your domains left out"})
        txt.note(drops, what, i)
        keys = cut_list(keys, caps["findings"], "findings", drops, what, i)
        steps = cut_list(steps_in_order(it["steps"]), caps["steps"], "steps", drops, what, i)
        keep.append({"title": it["title"], "hosts": hosts, "evidence": it["evidence"], "findings": keys,
                     "product": product, "version": version, "cves": kept, "why": it["why"], "steps": steps})
    out["priority_items"] = keep = cut_list(keep, caps["items"], "priority items", drops, "priority items")

    for field, what, text_key, cap, rows_cap in (("fix_order", "fix-order row", "what", caps["fix_what"], caps["fix_order"]),
                                                 ("also_noted", "also-noted row", "text", caps["noted_text"], caps["also_noted"])):
        rows = []
        for i, r in enumerate(out.get(field) or []):
            txt = _Text(scope)
            r[text_key] = txt(r.get(text_key), cap)
            r["hosts"] = cut_list(_uniq(r.get("hosts") or []), caps["row_hosts"], "hosts", drops, what, i)
            if not r[text_key].strip():
                drops.append({"what": what, "index": i, "why": "its text is empty"})
                continue
            bad = hosts_bad(r["hosts"])
            if bad:
                drops.append({"what": what, "index": i, "why": known.why(bad, f"references {len(bad)} id(s) not in this run's snapshot")})
                continue
            # prose: a CVE id must be listed by a kept priority item that names one of the row's hosts (so it has a row in
            # that item's CVE table); a host under a scope domain must be one of the row's hosts
            listed = {x for it in keep if set(it["hosts"]) & set(r["hosts"]) for x in it["cves"]}
            if prose_cves(r[text_key]) - listed:
                drops.append({"what": what, "index": i, "why": "its text names a CVE id no kept item lists for its hosts"})
                continue
            if prose_hosts(r[text_key], domains) - {h.casefold() for h in r["hosts"]}:
                drops.append({"what": what, "index": i, "why": "its text names a host the row does not list"})
                continue
            if txt.left_out:
                drops.append({"what": what, "index": i, "why": "text naming another of your domains left out"})
            txt.note(drops, what, i)
            rows.append(r)
        out[field] = cut_list(rows, rows_cap, "rows", drops, what + "s")
    limits = []
    for i, v in enumerate(out.get("limits") or []):
        txt = _Text(scope)
        v = txt(v, caps["limit"])
        if not v.strip():
            drops.append({"what": "limit", "index": i, "why": "its text is empty"})
            continue
        if prose_cves(v):
            drops.append({"what": "limit", "index": i, "why": "it names a CVE id"})
            continue
        if prose_hosts(v, domains):
            drops.append({"what": "limit", "index": i, "why": "it names a host"})
            continue
        if txt.left_out:
            drops.append({"what": "limit", "index": i, "why": "text naming another of your domains left out"})
        txt.note(drops, "limit", i)
        limits.append(v)
    out["limits"] = cut_list(limits, caps["limits"], "rows", drops, "limits")
    return out, drops


# ---------------------------------------------------------------- what the pages add (the brain's numbers)
def cve_facts(db, result):
    """{CVE id: {"known_exploited", "kev_added", "epss", "cvss", "severity", "published"}} for every CVE id the kept items
    name, from the brain's own records as they are now: the loaded KEV and EPSS lists (or, without a KEV list, the KEV
    date NVD stored) and the stored NVD records. Never the model's numbers: the report's schema has no field for them."""
    ids = sorted({x for it in ((result or {}).get("priority_items") or []) for x in it.get("cves") or []
                  if isinstance(x, str) and CVE_RE.fullmatch(x)})[:1000]
    if not ids:
        return {}
    epss, kev, _ = candidatesm.feed_values(db, ids)
    nvd = {r[0]: r for r in db.execute("SELECT id, published, severity, score, kev_added FROM nvd_cves WHERE id IN "
                                       "(SELECT value FROM json_each(?))", (json.dumps(ids),))}
    out = {}
    for i in ids:
        n = nvd.get(i)
        added = (kev or {}).get(i) if kev is not None else (n[4] if n else None)
        out[i] = {"known_exploited": (i in kev) if kev is not None else bool(n and n[4]), "kev_added": added,
                  "epss": epss.get(i), "cvss": n[3] if n else None, "severity": n[2] if n else None,
                  "published": (n[1] or "")[:10] or None if n else None}
    return out


def product_name(pid):
    return productsm.NAMES.get(pid, "") if pid else ""


def steps_in_order(steps):
    """The steps as one numbered list, grouped this week, confirm on the host, lasting fix."""
    order = {w: n for n, w in enumerate(prompts.STEP_WHEN)}
    return sorted(steps or [], key=lambda st: order.get(st.get("when"), 9))
