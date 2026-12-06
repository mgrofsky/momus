"""Data for each page, shared by the HTML pages and the JSON API so both show the same thing."""
import datetime as dt
import json
import os
import re

from . import audit, importance as importancem, live, marks as marksm, published, queries, reasons, scheduler, scope as scopem, watches as watchesm

KEY_RE = re.compile(r"[0-9a-f]{8,64}")           # always used with fullmatch
COUNT_NAME_RE = re.compile(r"[a-z][a-z0-9_.-]{0,39}")   # a count or exit-code name shown on a job page; fullmatch
JOBS_PER_PAGE = 50


def heartbeat(c):
    s = c.scanner
    if not s:
        return None
    age = published.heartbeat_age(s)
    # the scanner refreshes its heartbeat about every 30 s while idle and while a job runs, so an old one means
    # stopped; one dated in the future is stale too (published.heartbeat_stale)
    return {**s, "age_seconds": int(age) if age is not None else None, "stale": published.heartbeat_stale(s)}


def snap_info(c):
    st = c.snap_state
    return {"state": st.kind, "message": st.message, "run_id": st.info.get("run_id"), "created_at": st.info.get("created_at"),
            "sha256": st.info.get("sha256"), "folder": published.folder_state(c.settings.published_dir)}


def overview(c):
    out = {"snapshot": snap_info(c), "scanner": heartbeat(c), "counts": None, "latest": None, "trend": [], "top": []}
    if c.snap is None:
        return out
    out["counts"] = queries.band_counts(c.snap)
    sums = queries.summaries(c.snap, 30)
    scored = [s for s in sums if s.get("kind") != "inventory"]
    out["latest"] = scored[-1] if scored else None
    out["trend"] = scored[-20:]
    m = marksm.with_staleness(c.db, c.snap)
    out["top"] = [readable({**f, "mark": m.get(f["finding_key"])}) for f in queries.top_open(c.snap, 3, readable=True)]
    return out


def trend_bars(trend, width=600, height=120):
    """Bar geometry for the trend chart (numbers only; drawn with SVG attributes, no inline style)."""
    if not trend:
        return []
    top = max(1, max(t["total"] for t in trend))
    bw = width / max(len(trend), 1)
    bars = []
    for i, t in enumerate(trend):
        y = height
        segs = []
        for band in ("Low", "Medium", "High", "Critical"):
            h = round(t["bands"].get(band, 0) / top * (height - 10), 1)
            y -= h
            if h > 0:
                segs.append({"band": band, "y": round(y, 1), "h": h})
        bars.append({"x": round(i * bw + 2, 1), "w": round(max(bw - 4, 2), 1), "segs": segs, "run_id": t["run_id"], "total": t["total"]})
    return bars


def findings(c, p):
    out = {"snapshot": snap_info(c), "rows": [], "total": 0, "facets": {"domains": [], "classes": []}, "filters": p,
           "no_authorized_host": no_authorized_host(c)}
    if c.snap is None:
        return out
    m = marksm.with_staleness(c.db, c.snap)
    current = {k for k, v in m.items() if not v["stale"]}
    rows, total = queries.findings(c.snap, band=p.get("band"), state=p.get("state"), domain=p.get("domain"), klass=p.get("klass"),
                                   source=p.get("source"), marked=p.get("marked"), marked_keys=current, sort=p.get("sort") or "priority",
                                   limit=100, offset=100 * max(0, (p.get("page") or 1) - 1), host=p.get("host"),
                                   confidence=p.get("confidence"), readable=True)
    for r in rows:
        r["mark"] = m.get(r["finding_key"])
        readable(r)
    out.update(rows=rows, total=total, facets=queries.facets(c.snap))
    return out


def readable(r):
    """Adds a finding row's confidence, likelihood and impact labels, and its reasons with the brain's sentences
    (reasons.explain); impact and likelihood become None unless they are integers from 1 to 5; the stored reasons_json
    itself is removed."""
    e = reasons.explain(r)
    r.pop("reasons_json", None)
    r.update(impact=reasons.level(r.get("impact")), likelihood=reasons.level(r.get("likelihood")), confidence=e["confidence"],
             likelihood_label=e["likelihood_label"], impact_label=e["impact_label"], reasons=e["reasons"])
    return r


def finding(c, key, hist_page=1):
    if not isinstance(key, str) or not KEY_RE.fullmatch(key) or c.snap is None:
        return None
    d = queries.finding(c.snap, key, hist_page, readable=True)
    if not d:
        return None
    readable(d["finding"])
    for k in ("impact", "likelihood"):   # 1 to 5, or None (the same check as the finding object's)
        d["score"][k] = reasons.level(d["score"].get(k))
    d["mark"] = marksm.with_staleness(c.db, c.snap).get(key)
    d["mark_history"] = marksm.history(c.db, key)
    return d


ASSET_HOST_RE = re.compile(r"[a-z0-9_.-]{1,253}")     # what the host filter may contain; always used with fullmatch


def asset_filters(q):
    """The Assets page's filters from the query string, read strictly: host, part of a host name (lower-case letters,
    digits, '.', '-' and '_' only); class, one of the classes present (checked in assets()); open, exactly "1". Any
    other value is ignored, never echoed."""
    host = q.get("host")
    host = host.strip().lower() if isinstance(host, str) else ""
    klass = q.get("class")
    imp = q.get("importance")
    return {"host": host if ASSET_HOST_RE.fullmatch(host) else "",
            "klass": klass if isinstance(klass, str) and 0 < len(klass) <= 40 else "",
            "open": q.get("open") == "1",
            "importance": imp if isinstance(imp, str) and imp in importancem.VALUES else ""}


def assets(c, f=None):
    """The latest inventory's hosts, each with its count of open findings, and the classes present. f: the checked
    filters of asset_filters(); none by default (the API's list)."""
    f = {"host": "", "klass": "", "open": False, "importance": "", **(f or {})}
    out = {"snapshot": snap_info(c), "run_id": None, "rows": [], "classes": [], "filters": dict(f), "filtered": False}
    if c.snap is not None:
        run_id = queries.latest_asset_run(c.snap)
        if run_id:
            out["classes"] = queries.asset_classes(c.snap, run_id)
            if f["klass"] not in out["classes"]:
                out["filters"]["klass"] = ""
            flt = out["filters"]
            out["filtered"] = bool(flt["host"] or flt["klass"] or flt["open"] or flt["importance"])
            out["run_id"], out["rows"] = queries.assets(c.snap, run_id, host=flt["host"] or None, klass=flt["klass"] or None,
                                                        with_open=flt["open"])
            counts = queries.open_counts(c.snap)
            imp = importancem.all_settings(c.db)
            for r in out["rows"]:
                r["open_findings"] = counts.get(r["hostname"], 0)
                r["importance"] = imp.get(r["hostname"], importancem.DEFAULT)
            if flt["importance"]:
                out["rows"] = [r for r in out["rows"] if r["importance"] == flt["importance"]]
    return out


def asset(c, host, cert_page=1, tls_page=1, cand=None):
    """cand: the candidate filters {"recent", "kev", "page"} (app/candidates.py for_host)."""
    if not published.is_hostname(host) or c.snap is None:
        return None
    d = queries.asset(c.snap, host, cert_page, tls_page, readable=True)
    for r in (d or {}).get("findings") or []:
        readable(r)
    if d:
        from . import candidates
        from .nvd import views as nvd_views          # each component's vulnerability lookup state, in words
        nvd_views.component_lookups(c.settings, c.db, d["components"])
        d["candidates"] = candidates.for_host(c, host, **(cand or {}))     # kept apart from the findings
        # the brain's setting (candidates count it at once) and what the newest scored run applied to the findings
        d["importance"] = {"setting": importancem.get(c.db, host), "scored_with": importancem.scored_with(c.snap, host)}
    return d


def flag(v):
    """A filter switch from a query string: "1", "true", "on" or "yes"."""
    return isinstance(v, str) and v.lower() in ("1", "true", "on", "yes")


def page_number(v):
    return int(v) if isinstance(v, str) and v.isascii() and v.isdigit() and 0 < len(v) <= 4 else 1


NOT_FINAL = ("written", "queued", "running")      # the brain's and the scanner's states of a job that has not ended


def cancel_view(c, j, asked_before=None, abandoned=False, known=True):
    """A job's cancel state, set on j: "cancelling" in place of its state while <id>.cancel is in the jobs folder and no
    final status has arrived; "cancellable" when a Cancel run button applies (a job this brain wrote, known, that has
    not ended, is not abandoned, and has no cancel asked yet);
    "cancel_note" (jobs.CANCEL_TOO_LATE) for a job that ended other than cancelled after a cancel was asked for it.
    asked_before: the ids with a job-cancel audit entry (jobs.cancel_requested), for that note."""
    from . import jobs as jobsm
    jid = j.get("job_id")
    if j.get("state") in NOT_FINAL:
        asked = jobsm.cancel_asked(c.settings, jid)
        if asked:
            j["state"] = "cancelling"
        j["cancellable"] = known and not asked and not abandoned
    else:
        j["cancellable"] = False
    j["cancel_note"] = (jobsm.CANCEL_TOO_LATE if asked_before is not None and jid in asked_before
                        and j.get("state") in published.FINAL and j.get("state") != "cancelled" else None)
    return j


def domains(c):
    out = {"snapshot": snap_info(c), "run_id": None, "rows": []}
    if c.snap is not None:
        out["run_id"], out["rows"] = queries.domains(c.snap)
    return out


def runs(c, runs_page=1, jobs_page=1):
    sts = published.all_status(c.settings.published_dir)
    mine = {r["id"]: dict(r) for r in c.db.execute("SELECT * FROM jobs ORDER BY created_at DESC LIMIT 500")}
    for s in sts:
        j = mine.get(s["job_id"])
        s["domains"] = published.domain_counts(s) if s.get("type") in ("full", "recheck") else None
        s["hosts"] = host_counts(s)
        s["created_by"] = j["created_by"] if j else None
        s["trigger"] = j["trigger"] if j else None
        if s.get("type") == "cve-check":       # per CVE and per host, host names from the brain's own job document
            from . import checks
            s["check"] = checks.run_view(s, j["document"] if j else None)
    seen = {s["job_id"] for s in sts}
    waiting = [{"job_id": k, "state": "abandoned" if j["abandoned_at"] else "written", "type": j["type"], "created_by": j["created_by"],
                "trigger": j["trigger"], "queued_at": j["created_at"], "reports": [],
                "reason": f"marked abandoned by {j['abandoned_by']}" if j["abandoned_at"] else None, "refusal": None}
               for k, j in mine.items() if k not in seen]
    scan_runs, runs_more = queries.runs(c.snap, runs_page) if c.snap is not None else ([], False)
    # a run shows the kind the scanner recorded and, beside it, the type of the job the person queued
    bare = [r.get("run_id") for r in scan_runs if "inventory_only" not in r]       # a snapshot from before the kind column
    older = queries.run_kinds(c.snap, bare) if bare else {}
    scan_runs = [dict(r, kind=queries.run_kind(r) or older.get(r.get("run_id")), job_type=(mine.get(r.get("run_id")) or {}).get("type"))
                 for r in scan_runs]
    from . import jobs as jobsm
    # jobs that never reached a final status (for example, their status file was lost): the admin may mark them
    # abandoned after confirming that the scanner is not running them
    stuck = [j for j in waiting + sts if j["state"] not in published.FINAL and j["state"] != "abandoned" and _older_than(j.get("queued_at"), 600)
             and not (mine.get(j["job_id"]) or {}).get("abandoned_at")
             and jobsm.abandonable(c.settings, c.scanner, j["job_id"]) is None]
    jobs_all = waiting + sts
    jp = queries.page_number(jobs_page)
    page_jobs = jobs_all[(jp - 1) * JOBS_PER_PAGE:jp * JOBS_PER_PAGE]
    for j in page_jobs:        # report folders are listed only for the jobs on this page
        j["reports"] = published.report_files(c.settings.published_dir, j.get("run_id")) if j["state"] == "done" and j.get("run_id") else []
    asked = jobsm.cancel_requested(c.db, [j["job_id"] for j in page_jobs])
    for j in page_jobs:
        cancel_view(c, j, asked, abandoned=bool((mine.get(j["job_id"]) or {}).get("abandoned_at")), known=j["job_id"] in mine)
    # the job in flight, when a Cancel run button applies to it (the same check that blocks queueing)
    cur = jobsm.in_flight(c.settings, c.scanner)
    cj = job_record(c, cur) if cur and published.is_id(cur) else None
    return {"jobs": page_jobs, "jobs_page": jp, "jobs_more": len(jobs_all) > jp * JOBS_PER_PAGE,
            "scan_runs": scan_runs, "runs_page": queries.page_number(runs_page), "runs_more": runs_more,
            "snapshot": snap_info(c), "scanner": heartbeat(c), "abandonable": [j["job_id"] for j in stuck],
            "cancellable": cj["job_id"] if cj and cj.get("cancellable") else None,
            "cancelling": cj["job_id"] if cj and cj.get("state") == "cancelling" else None}


def job_record(c, job_id):
    """One job: the scanner's status file (published.job_status, validated there) and the brain's own record of queuing
    it. None when the id is not a job id, or when neither exists."""
    if not published.is_id(job_id):
        return None
    st = published.job_status(c.settings.published_dir, job_id)
    row = c.db.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
    row = dict(row) if row else None
    if st is None and row is None:
        return None
    if st is None:      # written by the brain, not (yet) picked up by the scanner, or marked abandoned
        st = {"job_id": job_id, "state": "abandoned" if row.get("abandoned_at") else "written", "type": row["type"],
              "queued_at": row["created_at"], "reason": f"marked abandoned by {row['abandoned_by']}" if row.get("abandoned_at") else None,
              "run_id": None, "counts": {}, "exit_codes": {}, "no_status": True, "refusal": None}
    j = dict(st)
    # count and exit-code names come from the scanner; only plain names (assets, domains_scanned, ...) are shown
    j["counts"] = {k: v for k, v in (st.get("counts") or {}).items() if COUNT_NAME_RE.fullmatch(k)}
    j["exit_codes"] = {k: v for k, v in (st.get("exit_codes") or {}).items() if COUNT_NAME_RE.fullmatch(k)}
    j["created_by"] = row["created_by"] if row else None
    j["trigger"] = row["trigger"] if row else None
    from . import jobs as jobsm
    cancel_view(c, j, jobsm.cancel_requested(c.db, [job_id]), abandoned=bool(row and row.get("abandoned_at")), known=row is not None)
    if j.get("type") == "cve-check":
        from . import checks
        j["check"] = checks.run_view(st, row["document"] if row else None)
    return j


def job(c, job_id):
    """One job for its page: job_record, its report files, and the live view. None when job_record is None."""
    j = job_record(c, job_id)
    if j is None:
        return None
    j["domains"] = published.domain_counts(j) if j.get("type") in ("full", "recheck") and not j.get("no_status") else None
    j["reports"] = published.report_files(c.settings.published_dir, j.get("run_id")) if j["state"] == "done" and j.get("run_id") else []
    j["hosts"] = host_counts(j) if not j.get("no_status") else None
    j["live"] = live.view(j, {r["name"] for r in scopem.domains(c.db) if r["kind"] == "domain"})
    return j


def host_counts(st):
    """{"scanned", "waiting", "scanned_text", "waiting_text"} for a done full or recheck job whose status file has both
    counts (numbers only, worded by live.HOSTS_SCANNED and live.HOSTS_WAITING), or None."""
    if st.get("type") not in ("full", "recheck") or st.get("state") != "done":
        return None
    hc = published.host_counts(st)
    if hc is None:
        return None
    return {**hc, "scanned_text": live.HOSTS_SCANNED.format(n=hc["scanned"]), "waiting_text": live.HOSTS_WAITING.format(n=hc["waiting"])}


def _active(j):
    return j is not None and j.get("state") not in live.ENDED_STATES


def activity(c, watched=None):
    """The activity strip (live.activity), or None when it is absent. watched: the job the strip showed when it polled
    (any other value is ignored). While that job is active it stays on the strip; otherwise the job in flight
    (jobs.in_flight, the same check that blocks queueing) is shown; when nothing is in flight, the watched job is shown
    as ended, so the page learns that it ended. Reads only the status file and the brain's row of each job."""
    from . import jobs
    w = job_record(c, watched) if published.is_id(watched) else None
    if _active(w):
        return live.activity(w)
    cur = jobs.in_flight(c.settings, c.scanner)
    j = (w if cur == watched else job_record(c, cur)) if cur else None
    if _active(j):
        return live.activity(j)
    return live.activity(w) if w is not None else None


def _older_than(stamp, seconds):
    """True when the ISO time stamp is more than seconds ago (a job just written is not offered for abandoning)."""
    try:
        t = dt.datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return True
    if t.tzinfo is None:
        t = t.replace(tzinfo=dt.timezone.utc)
    return (dt.datetime.now(dt.timezone.utc) - t).total_seconds() > seconds


def scope_page(c):
    from . import jobs
    pub = c.settings.published_dir
    ss = published.scope_status(pub)
    doms = scopem.domains(c.db)
    for d in doms:
        d["published"] = (ss or {}).get("domains", {}).get(d["name"]) if ss else None
        # the part of the record name before the domain, which most DNS panels ask for (e.g. "_scan-verify")
        tn = (d["published"] or {}).get("txt_name")
        d["txt_short"] = tn[:-len(d["name"]) - 1] if tn and tn.endswith("." + d["name"]) else None
    out = {"domains": doms, "scope_status_at": ss["updated_at"] if ss else None, "notice": ss["notice"] if ss else None,
           **scopem.lists(c.db), "profile": scopem.profile(c.db),
           "snapshot": snap_info(c), "scanner": heartbeat(c), "sync_pending": jobs.sync_pending(c.db), "lab": c.lab}
    out["waiting"] = waiting_hosts(c)
    out["waiting_sha256"] = scopem.list_digest(r["hostname"] for r in out["waiting"])
    out["domain_counts"] = latest_domain_counts(pub)
    out["refresh"] = scope_waiting(c, doms, out["sync_pending"])
    return out


# ---------------------------------------------------------------- the one approval: the approved-hosts list
# A host gets the port scan, TLS scan, and templates when the newest snapshot classes it owned (an owned range or an
# approved host), cdn_fronted or third_party, and it is not waiting. A host waits when the snapshot classes it
# unverified, or the scanner's held_back.json lists it, and it is not an approved host.
AUTHORIZED_CLASSES = ("owned", "cdn_fronted", "third_party")


def _snapshot_hosts(c):
    """{host name: asset row} of the newest snapshot's inventory, or {} without a snapshot."""
    if c.snap is None:
        return {}
    _, rows = queries.assets(c.snap)
    return {r["hostname"]: r for r in rows if isinstance(r.get("hostname"), str)}


def snapshot_names(c):
    """The host names of the newest snapshot's inventory."""
    return set(_snapshot_hosts(c))


def _approved(c):
    return {x["hostname"] for x in scopem.lists(c.db)["approved_hosts"]}


def waiting_hosts(c, snap_hosts=None, approved=None):
    """The hosts waiting for approval, in name order: [{"hostname", "class", "ips", "unknown_reason"}]. The newest snapshot's hosts classed
    unverified, and the hosts in the scanner's held_back.json, that are not approved hosts. Only names the approved-hosts
    list accepts (scope.norm_name) are listed. Addresses: the snapshot's, else those held_back.json gives. unknown_reason:
    held_back.json gives a reason other than "not-approved" for the host (published.UNKNOWN_REASON). The one list
    the Scope page shows, its digest covers, and "Approve all" approves."""
    snap_hosts = _snapshot_hosts(c) if snap_hosts is None else snap_hosts
    approved = _approved(c) if approved is None else approved
    out = {}
    for h, r in snap_hosts.items():
        if r.get("class") == "unverified":
            out[h] = {"hostname": h, "class": "unverified", "ips": list(r.get("ips") or []), "unknown_reason": False}
    hb = published.held_back(c.settings.published_dir)
    for x in (hb or {}).get("hosts", []):
        h = x["host"]
        r = snap_hosts.get(h) or {}
        if h not in out:
            out[h] = {"hostname": h, "class": r.get("class") if isinstance(r.get("class"), str) else None,
                      "ips": list(r.get("ips") or []) or x["ips"], "unknown_reason": False}
        # held back for a reason other than "not-approved" (published.held_back keeps it as "unknown")
        out[h]["unknown_reason"] = out[h]["unknown_reason"] or x["reason"] != "not-approved"
    return [out[h] for h in sorted(out) if h not in approved and scopem.norm_name(h) == h]


def authorized_hosts(c, hosts):
    """The hosts of the list that get the port scan, TLS scan, and templates (AUTHORIZED_CLASSES in the newest
    snapshot, or an approved host; and not waiting), in the list's order."""
    snap_hosts = _snapshot_hosts(c)
    approved = _approved(c)
    waiting = {r["hostname"] for r in waiting_hosts(c, snap_hosts, approved)}
    return [h for h in hosts if h not in waiting
            and (h in approved or (snap_hosts.get(h) or {}).get("class") in AUTHORIZED_CLASSES)]


# The classes a cve-check job's hosts may have (scanner/pipeline/cve_check.py CHECK_CLASSES; test_one_approval keeps
# them equal). The scanner classes each host again from the job's own DNS answers (addresses and CNAMEs; it sends no
# HTTP probe): an address in an owned range is owned, a CNAME under a CDN suffix is cdn_fronted, a third-party CNAME or
# range is third_party (refused), and otherwise only an approved host passes (owned, or cdn_fronted by an edge the job
# cannot see). CDN_CNAME_REASON: the start of classify.py's reason for a host classed cdn_fronted by its CNAME.
CHECK_CLASSES = ("owned", "cdn_fronted")
CDN_CNAME_REASON = "cname -> "


def check_hosts(c, hosts):
    """The hosts of the list a cve-check job may name, in the list's order: authorized (authorized_hosts) and, by the
    newest snapshot's addresses and class with the scope as it is now, in a class cve_check.py accepts: an address in an
    owned range, or classed cdn_fronted by a CNAME, or an approved host the snapshot does not class third_party. "Check
    this" is offered, and POST /checks and the API accept a host, exactly when this holds."""
    import ipaddress
    snap_hosts = _snapshot_hosts(c)
    approved = _approved(c)
    nets = []
    for r in scopem.lists(c.db)["owned_ranges"]:
        try:
            nets.append(ipaddress.ip_network(r["cidr"], strict=False))
        except (ValueError, TypeError, KeyError):
            continue

    def in_range(ips):
        for ip in ips or []:
            try:
                o = ipaddress.ip_address(ip)
            except (ValueError, TypeError):
                continue
            if any(o.version == n.version and o in n for n in nets):
                return True
        return False

    def ok(h):
        r = snap_hosts.get(h) or {}
        klass, reason = r.get("class"), r.get("reason") if isinstance(r.get("reason"), str) else ""
        if in_range(r.get("ips")):
            return True
        if klass == "cdn_fronted" and reason.startswith(CDN_CNAME_REASON):
            return True
        if klass == "third_party":
            return False
        return h in approved
    return [h for h in authorized_hosts(c, hosts) if ok(h)]


def no_authorized_host(c):
    """True when no host is approved for the port scan, TLS scan, and templates yet: no approved host, no owned range,
    and no host of the newest snapshot in AUTHORIZED_CLASSES."""
    lists = scopem.lists(c.db)
    if lists["approved_hosts"] or lists["owned_ranges"]:
        return False
    return not any(r.get("class") in AUTHORIZED_CLASSES for r in _snapshot_hosts(c).values())


def approve_unverified(c, confirm, names=None, digest=None):
    """Approve every host waiting for approval (waiting_hosts) in one transaction. The caller states which list it saw
    (the names, or their digest); a list that changed since is refused. Raises scope.ScopeError."""
    if confirm is not True:
        raise scopem.ScopeError(scopem.APPROVE_ALL_TICK)
    now = [r["hostname"] for r in waiting_hosts(c)]
    if not now:
        raise scopem.ScopeError(scopem.APPROVE_ALL_NONE)
    seen = scopem.list_digest(names) if names is not None else digest
    if seen != scopem.list_digest(now):
        raise scopem.ScopeError(scopem.APPROVE_ALL_CHANGED)
    return scopem.approve_hosts(c.db, c.user, now, c.address)


def scope_waiting(c, doms, sync_pending):
    """True while the Scope page waits on the scanner: a domain (not a lab target) has no published TXT record yet, a
    scope sync is pending, or the job in flight is a scope-sync job (after "Check DNS proof now"). The domains card
    refreshes itself only then."""
    from . import jobs
    if sync_pending or any(d["kind"] != "lab" and not (d["published"] or {}).get("txt_name") for d in doms):
        return True
    busy = jobs.in_flight(c.settings, c.scanner)
    return bool(busy and busy.startswith(jobs.PREFIX["scope-sync"] + "-"))


def latest_domain_counts(pub):
    """The domain counts of the newest full or recheck job that has them: {"job_id", "scanned", "pending"}."""
    for st in published.all_status(pub):
        if st.get("type") in ("full", "recheck"):
            dc = published.domain_counts(st)
            if dc is not None:
                return {"job_id": st["job_id"], **dc}
    return None


def schedules(c):
    now = dt.datetime.now(dt.timezone.utc)
    rows = [dict(r) for r in c.db.execute("SELECT * FROM schedules ORDER BY kind")]
    for r in rows:
        r["next_run"] = scheduler.slot_key(scheduler.next_run(r, now)) if r["enabled"] else None
    return {"rows": rows, "now": scheduler.slot_key(now.replace(second=0, microsecond=0))}


def set_schedule(c, kind, enabled, hour, minute, day_of_month):
    if kind not in scheduler.KINDS:
        raise ValueError("Unknown schedule.")
    if not (0 <= hour <= 23 and 0 <= minute <= 59) or (kind == "monthly-full" and not 1 <= (day_of_month or 0) <= 31):
        raise ValueError("Hour 0-23, minute 0-59, day of month 1-31.")
    cur = dict(c.db.execute("SELECT * FROM schedules WHERE kind=?", (kind,)).fetchone())
    new = {"enabled": int(bool(enabled)), "hour": hour, "minute": minute, "day_of_month": day_of_month if kind == "monthly-full" else None}
    changed = {k: (cur[k], v) for k, v in new.items() if cur[k] != v}
    if not changed:
        return False
    # last_slot moves to "now" so that turning a schedule on, or moving its time to the past, never fires a slot
    # that is already past; the first run is the next slot after this change
    now_key = scheduler.slot_key(dt.datetime.now(dt.timezone.utc))
    c.db.execute("BEGIN IMMEDIATE")
    try:
        c.db.execute("UPDATE schedules SET enabled=?, hour=?, minute=?, day_of_month=?, last_slot=?, updated_by=?, updated_at=? WHERE kind=?",
                     (new["enabled"], hour, minute, new["day_of_month"], now_key, c.user, now_key, kind))
        audit.write(c.db, c.user, "schedule-change", target=kind,
                    detail="; ".join(f"{k}: {a} -> {b}" for k, (a, b) in sorted(changed.items())) + " (times in UTC)", address=c.address)
        c.db.execute("COMMIT")
    except Exception:
        c.db.execute("ROLLBACK")
        raise
    return True


def instance(c):
    s = c.settings
    from .db import schema_version
    return {
        "data_dir": s.data_dir, "jobs_dir": s.jobs_dir, "published_dir": s.published_dir,
        "allowed_origins": list(s.allowed_origins), "cookie_secure": s.cookie_secure,
        "session_idle_minutes": s.session_idle_minutes, "session_max_hours": s.session_max_hours,
        "password_min_length": s.password_min_length, "login_max_failures": s.login_max_failures,
        "login_lookback_hours": 24, "login_max_delay_seconds": s.login_max_delay_seconds,
        "login_hash_concurrency": s.login_hash_concurrency, "require_totp": s.require_totp,
        "snapshot_query_seconds": s.snapshot_query_seconds,
        "snapshot_max_mb": s.snapshot_max_mb, "trusted_proxy": s.trusted_proxy or None, "scheduler_enabled": s.scheduler_enabled,
        "lab": s.lab, "lab_cidr": s.lab_cidr or None, "schema_version": schema_version(c.db),
        "jobs_dir_writable": os.access(s.jobs_dir, os.W_OK), "published_dir_state": published.folder_state(s.published_dir),
        "model_provider": s.analyst_provider, "model": s.analyst_model or None,
        "nvd_lookups": s.nvd_lookups, "nvd_key": "set" if s.nvd_key else "not set", "nvd_proxy": s.nvd_proxy or None,
        "nvd_refresh_hours": s.nvd_refresh_hours,
    }


def proxy_warning(s):
    """The start-up warning of auth.PROXY_WARNING, also shown on the Settings page, or None."""
    from . import auth
    https = any(o.lower().startswith("https://") for o in s.allowed_origins)
    return auth.PROXY_WARNING if https and not s.trusted_proxy else None


# ---------------------------------------------------------------- version watch
PROBE_STATEMENT = ("One GET / per host per run, over https and then http, response headers only. It follows at most three "
                   "redirects, and only to the same host name; such a redirect may lead to another path or port on that host. "
                   "It starts no request to any other path, and uses no other method and no request body. Hosts are probed only under domains whose DNS proof "
                   "passed in that job. Hosts waiting for approval are still watched, because this probe is no more than the web "
                   "inventory already sends.")


def _definition(w):
    return {**w, "product_name": watchesm.PRODUCTS.get(w["product"], "unknown"),
            "floor_texts": [f"{b}.{p}" for b, p in w["floors"].items()]}


def version_watch(c):
    """The watch definitions, each with its latest published result's headline (or the suspect marker), and the
    result folders of watches that are no longer defined."""
    pub = c.settings.published_dir
    defs = watchesm.all_watches(c.db)
    rows = []
    for w in defs:
        r = published.watch_result(pub, w["id"])
        res = r["result"]
        rows.append({**_definition(w), "latest": {"date": res["date"], "generated_at": res["generated_at"], "job_id": res["job_id"],
                                                  "headline": res["headline"]} if res else None,
                     "suspect": r["suspect"]})
    ids = {w["id"] for w in defs}
    retired = [f for f in published.watch_folders(pub) if f not in ids]
    return {"watches": rows, "retired": retired, "folder": published.folder_state(pub), "max_watches": watchesm.MAX_WATCHES,
            "full": len(defs) >= watchesm.MAX_WATCHES, "probe": PROBE_STATEMENT,
            "products": [{"id": k, "name": v} for k, v in watchesm.PRODUCTS.items()]}


def version_watch_one(c, wid, nvd_rows=False):
    """One watch: its definition (None when it is no longer defined) and its checked published result, or None when
    there is neither a definition nor a results folder. "nvd": the vulnerability lookups' read-only data (app/nvd/views.py;
    only the state and the notice when lookups are off); with nvd_rows, each version's candidate CVEs too."""
    if not published.is_watch_id(wid):
        return None
    w = watchesm.get(c.db, wid)
    r = published.watch_result(c.settings.published_dir, wid)
    if w is None and not r["folder"]:
        return None
    out = {"id": wid, "watched": w is not None, "definition": _definition(w) if w else None, **r, "probe": PROBE_STATEMENT,
           "products": [{"id": k, "name": v} for k, v in watchesm.PRODUCTS.items()]}
    from .nvd import views as nvd_views
    out["nvd"] = nvd_views.for_watch(c, out, with_rows=nvd_rows)
    return out
