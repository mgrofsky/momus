"""The admin's confirmation of what the analyst sends, and to whom. The analyst refuses to run until a signed-in
person has confirmed the plain statement below on the Settings page. The confirmation stores the SHA-256 of the
statement's exact text, and it counts only while that equals the hash of the statement as it reads now:
any change to what the statement says (the provider, its region or project, the model, the metadata-only, automatic-brief
or per-domain setting, the proxy) asks again. Each confirmation is one audit entry (analyst-consent) under the signed-in person."""
import hashlib
import json

from .. import audit
from ..db import iso
from ..llm import factory
from .scoping import AUTO_BRIEF_MAX_DOMAINS

KEY = "analyst_consent"


def basis(settings):
    b = {"provider": settings.analyst_provider,
         "region": settings.analyst_region if settings.analyst_provider in ("bedrock", "vertex") else "",
         "metadata_only": bool(settings.analyst_metadata_only)}
    if settings.analyst_provider == "vertex":
        b["project"] = settings.analyst_project
    return b


# What the stack tools (candidate_cves, stack_summary) add to every statement.
STACK_PART = (", candidate CVE ids per host (with likelihood, impact and their reason codes, the host's asset importance, "
              "CVSS, EPSS, whether each is known exploited, whether the pinned template set has a check for it, the outcome "
              "of targeted checks, whether the person who started the run has seen each candidate, and dates: published, "
              "added to the known exploited list, the EPSS score date, the targeted check, end of life), a summary of the "
              "detected stack (product names and versions, component categories, host counts, lookup states, candidate CVE "
              "counts, and end-of-life flags; no text from NVD), and for a vulnerability report also the hosts that run a "
              "product version (with their classes, HTTP status codes and page titles, and whether each waits for approval), "
              "the candidate CVEs of a product version, profiles of up to four hosts at a time, and the components past end of "
              "life with their hosts")


# What a brief or a report limited to one domain sends, in every statement.
SCOPE_PART = ("A brief or a report for one verified domain sends only that domain's hosts (with their addresses, ports and DNS records), its "
              "mail and DNS settings, its findings, components, certificates, candidate CVEs, held-back hosts and version-watch "
              "results, the counts computed over them, and the notes and marks attached to them, leaving out the text of any note "
              "or mark that names another of your domains; it still sends what is not tied to a host: scan run ids, kinds and "
              "dates, version-watch ids, products, CVE ids and version floors, and lookup states and capped flags that depend on "
              "the whole estate. A brief for all domains, a report for all domains, and every chat question read all domains.")


def statement(settings):
    s = settings
    sent = ("identifiers (finding keys, host names, run ids, watch ids), severities, scores, versions, counts and fixed "
            f"vocabulary values (states, verdicts, classes){STACK_PART}, and the IP addresses of your hosts (sent in every mode, "
            "metadata-only included)")
    if s.analyst_metadata_only:
        text_part = ("Metadata-only mode is on: text taken from scanned sites (titles, descriptions, evidence, banners, DNS values), "
                     "accepted notes and the reasons people typed for marks are not sent.")
    else:
        text_part = ("Text taken from the scanned sites is sent too: finding titles, descriptions, remediation text, stored evidence "
                     "excerpts, page titles, server banners, certificate names and DNS values, after best-effort redaction by the "
                     "scanner's redaction module; the notes a person has accepted; and the reasons people typed for manual marks. "
                     "Redaction will miss some secrets; turn on metadata-only mode (MOMUS_ANALYST_METADATA_ONLY=1) to keep all of that "
                     "text out.")
    if not s.analyst_auto_brief:
        when = "only when a person asks for a brief, a report or a chat answer (the automatic brief is off)"
    elif s.analyst_auto_brief_per_domain:
        when = ("when a person asks for a brief, a report or a chat answer, and automatically for each new scan snapshot "
                "(MOMUS_ANALYST_AUTO_BRIEF=1) as one brief per verified domain (MOMUS_ANALYST_AUTO_BRIEF_PER_DOMAIN=1, at most "
                f"{AUTO_BRIEF_MAX_DOMAINS} domains per snapshot)")
    else:
        when = ("when a person asks for a brief, a report or a chat answer, and automatically for each new scan snapshot "
                "(MOMUS_ANALYST_AUTO_BRIEF=1) as one brief for all domains (MOMUS_ANALYST_AUTO_BRIEF_PER_DOMAIN=0)")
    via = (f", through the proxy {s.analyst_proxy} (MOMUS_ANALYST_PROXY; it sees which provider is contacted and how much is "
           "sent, not the content: TLS inspection by the proxy is not supported)" if getattr(s, "analyst_proxy", "") else "")
    if s.analyst_provider == "vertex":
        return _vertex(s, via, when, sent, text_part)
    return (f"The analyst sends requests to {factory.label(s)}, model {s.analyst_model or '(the test model)'}{via}, {when}. "
            f"Each request holds fixed instructions, the task (for chat, the question as typed), and the tool results so far: {sent}. "
            f"{SCOPE_PART} {text_part} The provider's API key is sent only as its credential. Nothing is sent until you confirm, and you "
            "are asked again whenever this statement changes: the provider, its region, the model, the metadata-only, automatic-brief or "
            "per-domain setting, or the proxy.")


GLOBAL_NOTE = ("The location is global: Google serves each request from any region where the model is available, so the "
               "region where the data is processed is not controlled (the global endpoint offers no data residency). ")


def _vertex(s, via, when, sent, text_part):
    region = "" if s.analyst_region == "global" else f" The location is {s.analyst_region}: the requests go to that region's endpoint. "
    return (f"The analyst sends requests to {factory.label(s)}, model {s.analyst_model}{via}, {when}. "
            f"Each request holds fixed instructions, the task (for chat, the question as typed), and the tool results so far: {sent}. "
            f"{SCOPE_PART} {text_part}{region or ' ' + GLOBAL_NOTE}"
            "The service account key never leaves the brain: it signs a token request to oauth2.googleapis.com, and only the "
            "short-lived access token it returns is sent, as the credential, to "
            f"{factory.vertex_host(s)}. Nothing is sent until you confirm, and you are asked again whenever this statement "
            "changes: the provider, its project or location, the model, the metadata-only, automatic-brief or per-domain setting, or "
            "the proxy.")


E_CHANGED = ("The statement changed since this page was loaded, so nothing was confirmed. Read the statement below "
             "again and confirm it if you agree.")


def statement_sha(settings):
    return hashlib.sha256(statement(settings).encode("utf-8")).hexdigest()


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


def confirm(db, settings, actor, address):
    if factory.problem(settings):
        raise ValueError("There is no usable model provider to confirm.")
    value = json.dumps({**basis(settings), "statement_sha256": statement_sha(settings)}, sort_keys=True)
    db.execute("BEGIN IMMEDIATE")
    try:
        db.execute("INSERT INTO settings(key, value, updated_by, updated_at) VALUES(?,?,?,?) "
                   "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_by=excluded.updated_by, updated_at=excluded.updated_at",
                   (KEY, value, actor, iso()))
        b = basis(settings)
        audit.write(db, actor, "analyst-consent", target=b["provider"],
                    detail=f"{'project ' + b['project'] + '; ' if 'project' in b else ''}region {b['region'] or '-'}; metadata-only {'on' if b['metadata_only'] else 'off'}; statement sha256 "
                           f"{statement_sha(settings)}", address=address)
        db.execute("COMMIT")
    except Exception:
        db.execute("ROLLBACK")
        raise
