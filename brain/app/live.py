"""The live run view on a job's page: the lanes of the job's status file progress object (validated by
published.clean_progress before it gets here), with a fixed label, state word, figure, and tool name per key. Every
text on the view comes from the tables below, from numbers, or from the brain's own scope; nothing from the scanner is
shown as text except through these fixed lookups."""
import datetime as dt

LABELS = {
    "scope": "Write the scope",
    "dns-proof": "Check the DNS proof",
    "recheck-targets": "Pick the hosts to recheck",
    "recon:0-preflight": "Check scope, DNS proof, approval",
    "recon:1-enumerate": "Find host names",
    "recon:2-resolve": "Resolve names",
    "recon:3-probe": "Probe web servers",
    "recon:4-classify": "Classify hosts",
    "recon:5-fingerprint": "Fingerprint web apps",
    "recon:6-portscan": "Port scan",
    "recon:7-tls": "Check TLS",
    "recon:8-nuclei": "Run template checks",
    "recon:9-manifest": "Write the run manifest",
    "ingest": "Store the results",
    "snapshot": "Publish the snapshot",
    "report": "Build the report",
    "publish-report": "Publish the report",
    "version-watch": "Read versions",
    "retention": "Remove old data",
    "update-templates": "Download templates",
}

# the motion each lane's figure acts out while the lane runs (live.js): look, listen, knock, read (a certificate), check (a list)
FIGURES = {
    "scope": "check", "dns-proof": "look", "recheck-targets": "check", "recon:0-preflight": "look",
    "recon:1-enumerate": "look", "recon:2-resolve": "look", "recon:3-probe": "listen", "recon:4-classify": "check",
    "recon:5-fingerprint": "listen", "recon:6-portscan": "knock", "recon:7-tls": "read", "recon:8-nuclei": "check",
    "recon:9-manifest": "check", "ingest": "check", "snapshot": "check", "report": "check", "publish-report": "check",
    "version-watch": "listen", "retention": "check", "update-templates": "check",
}

SKIP_TEXT = {
    "inventory": "an inventory runs no active checks",
    "no-approval": "no approved inventory, so the job ran as an inventory",
    "lab": "a lab job checks no DNS proof",
    "not-run": "the job ended before this phase",
    "cancelled": "the job was cancelled during this phase",
}

# The sentence above the lanes when a full or recheck job did not get its active phases, or some of them, for want of
# an approval that covers the scope. Decided in services.approval_notice (services.approval_case for a full job that
# runs as an inventory) from the brain's own job document, the status file's skip reasons and state, the scanner's
# fixed refusal reasons, the snapshot's run kind, and the domain counts. "-ahead": the job has not ended (what it
# does); without the suffix: it is done (what it did). Every sentence ends with a link to the Scope page's approval
# section.
APPROVAL_NOTICES = {
    "no-approval-ahead": "This run carries no inventory approval, so the scanner lists and fingerprints hosts only and "
                         "skips the port scan, TLS scan, and templates. They run after an inventory run is approved on the",
    "no-approval": "The port scan, TLS scan, and templates were skipped in this run: no inventory approval was in force when "
                   "it was queued, so the scanner listed and fingerprinted hosts only. They run after an inventory run is "
                   "approved on the",
    "not-valid-ahead": "The scanner found no valid inventory approval for this scope, so this run lists and fingerprints "
                       "hosts only and skips the port scan, TLS scan, and templates. They run after an inventory run that "
                       "covers this scope is approved on the",
    "not-valid": "The port scan, TLS scan, and templates were skipped in this run: the scanner found no valid inventory "
                 "approval for this scope, so it listed and fingerprinted hosts only. They run after an inventory run that "
                 "covers this scope is approved on the",
    "missing-inventory": "The scanner refused this job before sending anything: it does not have the inventory run that the "
                         "approval names. Queue an inventory run, then approve it on the",
    "uncovered": "The scanner refused this job before sending anything: the approved inventory covers none of the domains "
                 "now in scope. Queue an inventory run, then approve it on the",
    "lab-uncovered": "The scanner refused this job before sending anything: the approved inventory does not cover every lab "
                     "target now in scope. Queue an inventory run, then approve it on the",
    "held-back": "{n} domain(s) in scope are not in the approved inventory: their hosts got no port scan, TLS scan, or "
                 "templates in this run. To include them, queue an inventory run, then approve it on the",
}
# A full job that failed or was interrupted makes no claim about what ran: one line under its reason says what it carried.
APPROVAL_LINES = {
    "no-approval": "This job carried no inventory approval.",
    "not-valid": "The scanner found no valid inventory approval for this job.",
}
# The Overview's line on the newest finished full run that ran as an inventory (shown only while no approval is in force)
OVERVIEW_LINES = {
    "no-approval": "listed and fingerprinted hosts only: no inventory approval was in force when it was queued, so the port "
                   "scan, TLS scan, and templates did not run.",
    "not-valid": "listed and fingerprinted hosts only: the scanner found no valid inventory approval for it, so the port "
                 "scan, TLS scan, and templates did not run.",
}
# the start of the scanner's fixed reasons for refusing an approval (scanner/runner.py write_scope)
APPROVAL_REFUSALS = (
    ("scope.approval.inventory_run: no finished inventory run with that id", "missing-inventory"),
    ("scope.approval.inventory_run: that inventory covers none of this scope's domains", "uncovered"),
    ("scope.approval.inventory_run: that inventory does not cover every lab target", "lab-uncovered"),
)

TOOL_NAMES = {"crtsh": "crt.sh", "hold-back": "hold-back check", "classify": "classifier", "enrich": "enrichment",
              "seed": "seed list", "nuclei-stack": "nuclei, stack pass"}

LIVE_STATES = ("written", "queued", "running", "cancelling")      # the job is not final: the view refreshes itself
RUNNING_STATES = ("running", "cancelling")          # the scanner is (or may be) running the job: its current lane shows


def _time(v):
    try:
        t = dt.datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else None


def seconds(start, end, now):
    """Whole seconds from start to end (or to now), or None when the start is unknown or after the end."""
    a, b = _time(start), (_time(end) if end else now)
    if a is None or b is None or b < a:
        return None
    return int((b - a).total_seconds())


def words(s):
    """'45 s', '3 min 05 s', '2 h 07 min'. live.js ticks a running time with the same rule (its words function)."""
    if s < 60:
        return f"{s} s"
    if s < 3600:
        return f"{s // 60} min {s % 60:02d} s"
    return f"{s // 3600} h {s % 3600 // 60:02d} min"


def duration(start, end, now):
    """seconds() in words, or None."""
    s = seconds(start, end, now)
    return None if s is None else words(s)


def counts_text(lane):
    """The lane's counters in words. The host counters are taken when the phase ends, so a running lane shows only the
    counters that move while it runs (port-scan bursts, template passes)."""
    c = lane.get("counts") or {}
    out = []
    if lane["state"] != "running":
        for k, word in (("hosts_found", "found"), ("hosts_resolved", "resolved"), ("hosts_answering", "answering")):
            if k in c:
                out.append(f"{c[k]} host{'' if c[k] == 1 else 's'} {word}")
    if c.get("sources_failed"):
        out.append(f"{c['sources_failed']} discovery tool run{'' if c['sources_failed'] == 1 else 's'} failed")
    for done, total, word in (("bursts_done", "bursts_total", "burst"), ("passes_done", "passes_total", "pass")):
        if total in c and c[total]:
            out.append(f"{word} {min(c.get(done, 0), c[total])} of {c[total]}")
    return ", ".join(out) or None


def totals_text(c):
    """The run's counters so far, in words (zeros left out)."""
    out = [f"{c[k]} host{'' if c[k] == 1 else 's'} {w}" for k, w in
           (("hosts_found", "found"), ("hosts_resolved", "resolved"), ("hosts_answering", "answering")) if c.get(k)]
    for done, total, word in (("bursts_done", "bursts_total", "burst"), ("passes_done", "passes_total", "pass")):
        if c.get(total):
            out.append(f"{word} {min(c.get(done, 0), c[total])} of {c[total]}")
    return out


def now_panel(j, lanes, current, now):
    """The "now" panel above the lanes: which figure acts (the current lane's kind), in which pose, and one line of
    detail (counters so far, time elapsed). Fixed values and numbers only."""
    state = j.get("state")
    ran = [x for x in lanes if x["state"] in ("running", "done", "failed")]
    if state in ("written", "queued"):
        pose, kind = "waiting", "look"
    elif state in RUNNING_STATES:
        pose, kind = ("running", current["figure"]) if current else ("waiting", ran[-1]["figure"] if ran else "look")
    else:
        failed = next((x for x in lanes if x["state"] == "failed"), None)
        pose = "done" if state == "done" else "waiting" if state == "cancelled" else "failed"
        kind = (failed or (ran[-1] if ran else None) or {"figure": "check"})["figure"]
    parts = totals_text((j.get("progress") or {}).get("counts") or {})
    took = seconds(j.get("started_at"), j.get("ended_at") if state not in LIVE_STATES else None, now)
    elapsed, base = None, None
    if took is not None and state not in ("written", "queued"):
        if state in LIVE_STATES:
            elapsed = took          # still running: the page's script ticks it on from this value
        base = ", ".join(parts)
        parts.append(("took " if state not in LIVE_STATES else "elapsed ") + words(took))
    detail = ", ".join(parts) or "No counters yet."
    # base: the detail without the running time, for the script to add its own ticking value to (the poll's hash
    # leaves the clock out, so a poll in which only the clock moved changes nothing on screen)
    return {"kind": kind, "pose": pose, "detail": detail, "elapsed": elapsed, "base": base if elapsed is not None else detail}


def status_line(state, current):
    """The sentence the page reads out: it changes only when the job state, the phase, or the tool changes."""
    if state in ("written", "queued"):
        return "Waiting for the scanner to start this job."
    if state == "cancelling":
        return "Cancelling: the scanner stops this job at its next check."
    if state == "running":
        if current is None:
            return "Running, between phases."
        tool = f", tool {current['tool']}" if current.get("tool") else ""
        return f"Running: {current['label']}{tool}."
    return f"This job is {state}; the lanes below are a record of what ran."


def view(j, scope_names, now=None):
    """The live view of job j (services.job's dict). scope_names: the brain's own scope domain names; a published domain
    count is shown only under a name in that set, and only that name (the brain's copy) is displayed."""
    now = now or dt.datetime.now(dt.timezone.utc)
    prog = j.get("progress") or {}
    lanes = []
    for x in prog.get("phases") or []:
        tool = x.get("tool")
        lanes.append({
            "key": x["key"], "label": LABELS[x["key"]], "state": x["state"], "figure": FIGURES[x["key"]],
            "skip_text": SKIP_TEXT.get(x.get("skip") or "not-run") if x["state"] == "skipped" else None,
            "tool": TOOL_NAMES.get(tool, tool) if tool else None,
            "counts": counts_text(x), "started_at": x.get("started_at"),
            "duration": duration(x.get("started_at"), x.get("ended_at"), now) if x["state"] in ("running", "done", "failed") else None,
            # a running lane's time so far, in seconds: the page shows it in words at render and its script ticks it on
            "elapsed": seconds(x.get("started_at"), None, now) if x["state"] == "running" else None,
        })
    state = j.get("state")
    current = next((x for x in lanes if x["state"] == "running"), None) if state in RUNNING_STATES else None
    published = prog.get("domains") or {}
    names = {n for n in scope_names if isinstance(n, str)}
    domains = [(n, published[n]) for n in sorted(published) if n in names]
    return {"lanes": lanes, "status": status_line(state, current), "final": state not in LIVE_STATES,
            "now": now_panel(j, lanes, current, now),
            "domains": domains, "domains_unlisted": len(published) - len(domains),
            "domains_omitted": bool(prog.get("domains_omitted"))}


# ---------------------------------------------------------------- the activity strip (every signed-in page)
# What a job of each type is called on the strip. The status file's type is free text from the scanner: anything not
# in this table is shown as "Job".
TYPE_WORDS = {"inventory": "Inventory", "full": "Full run", "recheck": "Recheck", "version-watch": "Version watch",
              "scope-sync": "DNS proof check", "retention": "Retention clean-up", "update-templates": "Template update"}
SCAN_TYPES = ("inventory", "full", "recheck")          # the job types that publish a snapshot (scanner job_scan)
ENDED_STATES = ("done", "failed", "rejected", "interrupted", "cancelled", "abandoned")

# One sentence on when the data on the pages changes, by job type (scanner/runner.py: Overview, Findings, Assets and
# Domains read only the published snapshot, which job_scan publishes at its "snapshot" phase).
NOTE_SCAN = "Results here are from the last scan until this run publishes its own."
NOTE_INVENTORY = "An inventory adds no findings; its hosts reach Assets and Scope when it publishes."
NOTE_NO_APPROVAL = "No approved inventory, so it runs as an inventory and adds no findings."
NOTE_PUBLISHED = "Its results are published; reload a page to see them."
NOTE_PUBLISHED_AUTO = "Its results are published; this page refreshes when it ends."
NOTE_ENDED = "Its results are published."
NOTE_ENDED_AUTO = "The data below was refreshed to include its results."
NOTE_ENDED_NOTHING = "It published no new results."
NOTE_ENDED_OTHER = "Its job page shows what ran."
NOTE_OTHER = {
    "version-watch": "It updates Version watch; findings and assets do not change.",
    "scope-sync": "It checks DNS proof for Scope; findings and assets do not change.",
    "retention": "It removes old data; the current findings and assets stay as they are.",
    "update-templates": "It downloads templates; findings and assets do not change.",
}
NOTE_UNKNOWN = "Findings and assets change only when a scan publishes its snapshot."


def strip_counts(c):
    """The run's counters so far, short: '41 hosts found, 30 resolved, 9 answering, burst 3 of 8' (zeros left out)."""
    hosts = [(c[k], w) for k, w in (("hosts_found", "found"), ("hosts_resolved", "resolved"), ("hosts_answering", "answering")) if c.get(k)]
    out = [f"{n} host{'' if n == 1 else 's'} {w}" if i == 0 else f"{n} {w}" for i, (n, w) in enumerate(hosts)]
    for done, total, word in (("bursts_done", "bursts_total", "burst"), ("passes_done", "passes_total", "pass")):
        if c.get(total):
            out.append(f"{word} {min(c.get(done, 0), c[total])} of {c[total]}")
    return out


def _strip_status(words_, state, current):
    """The strip's status sentence (its status region): it changes only when the job state, the phase or the tool does."""
    if state == "written":
        return f"{words_} queued; the scanner has not picked it up yet."
    if state == "queued":
        return f"{words_} queued; waiting for the scanner to start it."
    if state == "running":
        if current is None:
            return f"{words_} running, between phases."
        tool = f", tool {current['tool']}" if current.get("tool") else ""
        return f"{words_} running: {current['label']}{tool}."
    if state == "cancelling":
        return f"{words_} cancelling; the scanner stops it at its next check."
    if state == "abandoned":
        return f"{words_} was marked abandoned."
    if state == "cancelled":
        return f"{words_} was cancelled."
    if state in ENDED_STATES:
        return f"{words_} ended: {state}."
    return f"{words_}: state unknown."


def activity(j, now=None):
    """The activity strip for job j (services.job_record's dict): fixed words, numbers and the job id only. No host or
    domain name is read: the lanes come from view() with an empty scope, and only the run's total counters are used.
    note: the sentence on when the pages' data changes; note_auto: the same for a page that refreshes its own data when
    the job ends (Overview, Findings, Assets, Domains), or None when it reads the same there."""
    v = view(j, (), now)
    jtype = j.get("type")
    words_ = TYPE_WORDS.get(jtype, "Job")
    state = j.get("state")
    ended = state in ENDED_STATES
    lanes = v["lanes"]
    current = next((x for x in lanes if x["state"] == "running"), None) if state in RUNNING_STATES else None
    snapshot_done = any(x["key"] == "snapshot" and x["state"] == "done" for x in lanes)
    scan = jtype in SCAN_TYPES
    note, note_auto, reload = NOTE_UNKNOWN, None, False
    if ended:
        if scan and snapshot_done:
            note, note_auto, reload = NOTE_ENDED, NOTE_ENDED_AUTO, True
        elif scan and lanes:
            note = NOTE_ENDED_NOTHING
        else:
            note = NOTE_ENDED_OTHER
    elif scan:
        if snapshot_done:
            note, note_auto = NOTE_PUBLISHED, NOTE_PUBLISHED_AUTO
        elif jtype == "inventory":
            note = NOTE_INVENTORY
        elif any(x["state"] == "skipped" and x["skip_text"] == SKIP_TEXT["no-approval"] for x in lanes):
            note = NOTE_NO_APPROVAL
        else:
            note = NOTE_SCAN
    elif jtype in NOTE_OTHER:
        note = NOTE_OTHER[jtype]
    elapsed = v["now"]["elapsed"] if not ended else None
    counts = strip_counts((j.get("progress") or {}).get("counts") or {})
    return {"job_id": j["job_id"], "type": words_, "scan": scan, "ended": ended,
            "status": _strip_status(words_, state, current), "counts": ", ".join(counts) or None,
            "elapsed": elapsed, "elapsed_words": words(elapsed) if elapsed is not None else None,
            "note": note, "note_auto": note_auto, "reload": reload, "kind": v["now"]["kind"], "pose": v["now"]["pose"]}
