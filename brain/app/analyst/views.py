"""Data for the analyst's pages and API, shared so both show the same thing. Every count and list shown as fact on
the brief comes from facts_json, which the application computed from the snapshot (queries.brief_facts); the model's
text is shown separately, labeled as the model's, as plain escaped text."""
import json

from .. import marks as marksm, queries
from ..llm import factory
from . import check, consent, proposals, report as reportm, runner, scoping

RUNS_PER_PAGE = 20

# The set-up table on the Analyst page (no provider) and the Settings page: the settings each provider needs, where its
# credential goes, and the hosts the brain contacts. doc is the heading id of its section in docs/analyst.md.
SETUP = (
    {"provider": "anthropic", "name": "Anthropic", "doc": "anthropic",
     "settings": ("MOMUS_ANALYST_PROVIDER=anthropic", "MOMUS_ANALYST_MODEL"),
     "credential": "an API key in the file named by MOMUS_ANALYST_API_KEY_FILE (or MOMUS_ANALYST_API_KEY)",
     "hosts": ("api.anthropic.com",)},
    {"provider": "openai", "name": "OpenAI", "doc": "openai",
     "settings": ("MOMUS_ANALYST_PROVIDER=openai", "MOMUS_ANALYST_MODEL"),
     "credential": "an API key in the file named by MOMUS_ANALYST_API_KEY_FILE (or MOMUS_ANALYST_API_KEY)",
     "hosts": ("api.openai.com",)},
    {"provider": "gemini", "name": "Gemini API", "doc": "gemini-api",
     "settings": ("MOMUS_ANALYST_PROVIDER=gemini", "MOMUS_ANALYST_MODEL"),
     "credential": "an API key in the file named by MOMUS_ANALYST_API_KEY_FILE (or MOMUS_ANALYST_API_KEY)",
     "hosts": ("generativelanguage.googleapis.com",)},
    {"provider": "bedrock", "name": "Amazon Bedrock", "doc": "amazon-bedrock",
     "settings": ("MOMUS_ANALYST_PROVIDER=bedrock", "MOMUS_ANALYST_MODEL", "MOMUS_ANALYST_REGION"),
     "credential": "a Bedrock API key in the file named by MOMUS_ANALYST_API_KEY_FILE, or none: the default AWS credential chain",
     "hosts": ("bedrock-runtime.<region>.amazonaws.com", "bedrock.<region>.amazonaws.com")},
    {"provider": "vertex", "name": "Vertex AI", "doc": "vertex-ai",
     "settings": ("MOMUS_ANALYST_PROVIDER=vertex", "MOMUS_ANALYST_MODEL", "MOMUS_ANALYST_PROJECT", "MOMUS_ANALYST_REGION"),
     "credential": "a service account key file (JSON) named by MOMUS_ANALYST_CREDENTIALS_FILE",
     "hosts": ("<region>-aiplatform.googleapis.com (aiplatform.googleapis.com for global)", "oauth2.googleapis.com")},
)


def _j(v, default):
    try:
        return json.loads(v) if v else default
    except ValueError:
        return default


def run_row(r):
    d = dict(r)
    d["result"] = _j(d.pop("result_json", None), None)
    d["facts"] = _j(d.pop("facts_json", None), None)
    d["dropped"] = _j(d.pop("dropped_json", None), [])
    d["tools"] = _j(d.pop("tools_json", None), [])
    d["limits"] = _j(d.pop("limits_json", None), {})
    d["outcome_text"] = runner.OUTCOMES.get(d.get("outcome") or "", "Running." if d.get("status") == "running" else "")
    d["scope"] = scoping.label(d.get("scope_domain"))       # a run stored before the scope existed reads as all domains
    return d


def state(c):
    s = c.settings
    return {"provider": s.analyst_provider, "provider_label": factory.label(s), "model": s.analyst_model or None,
            "problem": runner.readiness(c.db, s), "metadata_only": s.analyst_metadata_only, "auto_brief": s.analyst_auto_brief,
            "auto_brief_per_domain": s.analyst_auto_brief_per_domain, "running": _running(c.db), "lab": s.lab}


def _running(db):
    r = db.execute("SELECT id, kind, started_at, steps FROM agent_runs WHERE status='running' ORDER BY id DESC LIMIT 1").fetchone()
    return dict(r) if r else None


def latest_brief(db):
    r = db.execute("SELECT * FROM agent_runs WHERE kind='brief' AND status='done' ORDER BY id DESC LIMIT 1").fetchone()
    return run_row(r) if r else None


def with_report(db, d):
    """A report run's row with what the page adds from the brain's own records: KEV, EPSS, CVSS, severity and published
    date per CVE id the report names (report.cve_facts), the product map's display names, and the fixed warnings (above
    each item's steps, and when the run read text that reads like instructions)."""
    if d and d.get("kind") == "report":
        d["step_warning"], d["instruction_warning"] = reportm.STEP_WARNING, reportm.INSTRUCTION_WARNING
    if d and d.get("kind") == "report" and d.get("result"):
        d["cve_facts"] = reportm.cve_facts(db, d["result"])
        d["report_limits"] = list(reportm.LIMIT_SENTENCES)
        d["product_names"] = {it.get("product"): reportm.product_name(it.get("product"))
                              for it in d["result"].get("priority_items") or [] if it.get("product")}
    return d


def latest_report(db):
    r = db.execute("SELECT * FROM agent_runs WHERE kind='report' AND status='done' ORDER BY id DESC LIMIT 1").fetchone()
    return with_report(db, run_row(r)) if r else None


def recent_chats(db, n=5):
    return [run_row(r) for r in db.execute("SELECT * FROM agent_runs WHERE kind='chat' ORDER BY id DESC LIMIT ?", (n,))]


def runs_page(db, page=1):
    p = queries.page_number(page)
    rows = [run_row(r) for r in db.execute("SELECT * FROM agent_runs ORDER BY id DESC LIMIT ? OFFSET ?",
                                           (RUNS_PER_PAGE + 1, (p - 1) * RUNS_PER_PAGE))]
    return rows[:RUNS_PER_PAGE], p, len(rows) > RUNS_PER_PAGE


def page(c, runs_page_no=1):
    rows, p, more = runs_page(c.db, runs_page_no)
    pend = proposals.pending(c.db)
    return {"state": state(c), "brief_domains": scoping.choices(c.db, c.settings), "brief": latest_brief(c.db),
            "report": latest_report(c.db), "pending": pend,
            "decided": proposals.recent_decided(c.db),
            "chats": recent_chats(c.db), "runs": rows, "runs_page": p, "runs_more": more}


def run_detail(c, run_id):
    r = c.db.execute("SELECT * FROM agent_runs WHERE id=?", (run_id,)).fetchone()
    if not r:
        return None
    d = with_report(c.db, run_row(r))
    d["steps"] = [dict(x) for x in c.db.execute("SELECT step, kind, tool, arguments, result_bytes, tokens_in, tokens_out, error, problems, "
                                                "created_at FROM agent_steps WHERE agent_run_id=? ORDER BY id LIMIT 200", (run_id,))]
    from . import runner
    for x in d["steps"]:
        x["problems"] = runner.step_problems(_j(x.get("problems"), []) if isinstance(x.get("problems"), str) else [])
    d["proposals"] = [dict(x) for x in c.db.execute("SELECT id, kind, finding_key, status FROM proposals WHERE agent_run_id=? ORDER BY id",
                                                    (run_id,))]
    d["messages"] = [dict(x) for x in c.db.execute("SELECT seq, role, content FROM agent_messages WHERE agent_run_id=? ORDER BY id LIMIT 200",
                                                   (run_id,))]
    return d


def current_sha(c):
    """The SHA-256 of the snapshot this request reads (the value an accept must have been shown)."""
    return (c.snap_state.info or {}).get("sha256") if c.snap_state.ok else None


def proposal_detail(c, pid):
    """One proposal with what the page shows and binds the accept to: the finding's current evidence, its fingerprint
    and the snapshot's SHA-256 (shown_*), whether it is out of date and why, and the run's instruction flag."""
    p = proposals.get(c.db, pid)
    if not p:
        return None
    out = {"proposal": p, "finding": None, "evidence_changed": False, "mark": None,
           "shown_evidence_fp": "", "shown_snapshot_sha256": current_sha(c) or "",
           "out_of_date": proposals.out_of_date(c.snap, p, c.db) if p["finding_key"] else (proposals.LEFT_SCOPE if
                                                                                         proposals.left_scope(c.db, c.snap, p) else None)}
    r = c.db.execute("SELECT instruction_seen FROM agent_runs WHERE id=?", (p["agent_run_id"],)).fetchone()
    out["run_instruction_warning"] = bool(r and r["instruction_seen"])
    if p["finding_key"] and c.snap is not None:
        d = queries.finding(c.snap, p["finding_key"])
        if d:
            out["finding"] = d
            out["shown_evidence_fp"] = d["evidence_fp"]
            out["evidence_changed"] = bool(p["evidence_fp"]) and p["evidence_fp"] != d["evidence_fp"]
            out["mark"] = marksm.with_staleness(c.db, c.snap).get(p["finding_key"])
            # recomputed from the stored text now, so the hint also covers text that changed after the proposal
            out["instruction_warning"] = bool(p["instruction_warning"]) or proposals.reads_like_instructions(*proposals.finding_texts(d))
    elif p["finding_key"]:
        out["out_of_date"] = "there is no verified scan snapshot to compare it with"
    out.setdefault("instruction_warning", bool(p["instruction_warning"]))
    return out


CREDENTIALS_STATE = {"": "not set", "ok": "read (its content is never shown)", "unreadable": "could not be read",
                     "too-large": "larger than 16 KiB"}


def settings_info(c):
    """The Settings page's analyst section (read-only configuration, usage today, and the confirmation)."""
    s = c.settings
    return {"provider": s.analyst_provider, "provider_label": factory.label(s), "model": s.analyst_model or None,
            "region": s.analyst_region or None, "key": ("set (" + s.analyst_key_source + ")") if s.analyst_key else "not set",
            "project": (s.analyst_project or None) if s.analyst_provider == "vertex" else None,
            "credentials_file": CREDENTIALS_STATE.get(s.analyst_credentials_state, "not set") if s.analyst_provider == "vertex" else None,
            "ready": factory.problem(s) is None,
            "check_sends": check.SENDS.get(s.analyst_provider, ""), "check_when": check.WHEN,
            "problem": factory.problem(s), "limits": runner.limits(s), "auto_brief": s.analyst_auto_brief,
            "auto_brief_per_domain": s.analyst_auto_brief_per_domain, "auto_brief_max_domains": runner.AUTO_BRIEF_MAX_DOMAINS,
            "debug": s.analyst_debug and not s.lab, "debug_requested": s.analyst_debug, "memory_chars": s.analyst_memory_chars,
            "tokens_today": runner.tokens_today(c.db), "runs_today": c.db.execute(
                "SELECT COUNT(*) AS n FROM agent_runs WHERE started_at >= ?", (runner.today_start(),)).fetchone()["n"],
            "statement": consent.statement(s), "statement_sha256": consent.statement_sha(s), "consent": consent.stored(c.db), "consent_current": consent.current(c.db, s)}
