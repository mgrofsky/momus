"""Check connection: one minimal request with the configured provider, its outcome reported as one fixed sentence.

What is sent: the credential and the model name, and for Vertex AI the token exchange plus a countTokens request whose
only content is the word "ping"; no scan data, no prompt. The adapters' check_model() makes the request (models.retrieve,
models.get, Bedrock's get_foundation_model or get_inference_profile, Vertex AI's countTokens); the mock provider answers
without sending anything. It needs no confirmed consent statement. Rules: a signed-in person, the anti-forgery token
(web.py), one check at a time, at most one every INTERVAL seconds per install, refused in lab mode for a real provider
(factory.problem), and one audit entry (analyst-check) per check made, naming the provider and the result code. A
check that passes its deadline is reported as a timeout; no new check starts while its worker is still alive.

The result is a code from RESULTS; nothing from the provider's answer (its text, its error message, the model's
description) reaches the page, the log or the audit entry."""
import threading
import time

from .. import audit
from ..db import iso
from ..llm import base, factory

INTERVAL = 10                 # seconds between two checks, per install
TIMEOUT = 20                  # seconds one check may take (the provider's own timeout setting, if lower, wins)
LAST_KEY = "analyst_check_last"

RESULTS = {
    "ok": "Check connection: the provider is reachable and the model is available.",
    "auth": "Check connection: the provider refused the key or credentials.",
    "access": "Check connection: the credentials were accepted but have no access (a missing permission, or the API is not enabled).",
    "model": "Check connection: the model was not found or cannot be used with these credentials.",
    "rate": "Check connection: the provider is rate limiting or out of quota.",
    "timeout": "Check connection: the provider did not answer in time.",
    "connect": "Check connection: the provider could not be reached or failed on its side.",
    "rejected": "Check connection: the provider rejected the request.",
    "not-configured": "Check connection: the analyst is not configured, so nothing was sent.",
}
# What one check sends, per provider (shown beside the button and in the provider table on the Settings page)
SENDS = {
    "anthropic": "Anthropic: the API key and the model name, to api.anthropic.com (a request that reads the model).",
    "openai": "OpenAI: the API key and the model name, to api.openai.com (a request that reads the model).",
    "gemini": "Gemini API: the API key and the model name, to generativelanguage.googleapis.com (a request that reads the model).",
    "bedrock": ("Amazon Bedrock: a request signed with the AWS credentials (or carrying the Bedrock API key) that names the "
                "model or inference profile, to bedrock.<region>.amazonaws.com."),
    "vertex": ("Vertex AI: a token request signed with the service account key (the service account's email and the "
               "cloud-platform scope; the key itself is not sent) to oauth2.googleapis.com, then, with the access token it "
               "returns, the project, the region and the model name in one countTokens request whose only text is the word "
               "\"ping\", to the region's aiplatform.googleapis.com host."),
    "mock": "The mock provider: nothing; it answers inside the brain.",
    "susceptible": "The susceptible provider: nothing; it answers inside the brain.",
}
WHEN = ("It sends no scan data, so it can be used before the statement is confirmed. At most one every 10 seconds; "
        "written to the audit log.")
E_BUSY = "A connection check is already running. Nothing was sent."
E_TOO_SOON = "A connection check ran less than 10 seconds ago. Wait a moment and try again; nothing was sent."
OK_RESULTS = ("ok",)

_lock = threading.Lock()
_worker = None                # the last check's worker thread: no new check starts while it is still alive


class Refused(Exception):
    """A check that was not made (one already running, or too soon). str(e) is a fixed sentence."""


def result_of(exc):
    """The RESULTS code for an adapter error."""
    if isinstance(exc, base.NotConfigured):
        return "not-configured"
    if isinstance(exc, base.AuthError):
        return "access" if isinstance(exc, base.NoAccess) or getattr(exc, "http_status", None) == 403 else "auth"
    if isinstance(exc, base.BadModel):
        return "model"
    if isinstance(exc, base.RateLimited):
        return "rate"
    if isinstance(exc, base.Timeout):
        return "timeout"
    if isinstance(exc, base.RequestRejected):
        return "rejected"
    return "connect"


def _claim(db):
    """Take the install's slot for one check (BEGIN IMMEDIATE: one writer), or raise Refused."""
    now = time.time()
    db.execute("BEGIN IMMEDIATE")
    try:
        r = db.execute("SELECT value FROM settings WHERE key=?", (LAST_KEY,)).fetchone()
        try:
            last = float(r["value"]) if r else 0.0
        except (TypeError, ValueError):
            last = 0.0
        if 0 <= now - last < INTERVAL:
            db.execute("ROLLBACK")
            raise Refused(E_TOO_SOON)
        db.execute("INSERT INTO settings(key, value, updated_by, updated_at) VALUES(?,?,?,?) ON CONFLICT(key) DO UPDATE SET "
                   "value=excluded.value, updated_by=excluded.updated_by, updated_at=excluded.updated_at",
                   (LAST_KEY, repr(now), "analyst-check", iso()))
        db.execute("COMMIT")
    except Refused:
        raise
    except Exception:
        db.execute("ROLLBACK")
        raise


def _with_deadline(fn, seconds):
    global _worker
    box = {}

    def go():
        try:
            box["ok"] = fn()
        except BaseException as e:          # handed to the caller below
            box["err"] = e
    t = threading.Thread(target=go, name="momus-analyst-check", daemon=True)
    _worker = t
    t.start()
    t.join(seconds + base.DEADLINE_GRACE_SECONDS)
    if t.is_alive():
        raise base.Timeout()
    if "err" in box:
        raise box["err"]
    return box["ok"]


def run(db, settings, actor, address, build=None):
    """Make one check; returns a RESULTS code. Raises Refused when no check was made."""
    if not _lock.acquire(blocking=False):
        raise Refused(E_BUSY)
    if _worker is not None and _worker.is_alive():      # an earlier check that passed its deadline is still sending
        _lock.release()
        raise Refused(E_BUSY)
    try:
        _claim(db)
        provider = settings.analyst_provider
        if factory.problem(settings):
            code = "not-configured"
        else:
            try:
                p = (build or factory.build)(settings)
                p.timeout_seconds = min(int(p.timeout_seconds), TIMEOUT)
                _with_deadline(p.check_model, p.timeout_seconds)
                code = "ok"
            except base.LLMError as e:
                code = result_of(e)
            except Exception as e:              # an unexpected adapter failure: logged by class name only
                print(f"analyst: check connection failed: {type(e).__name__}", flush=True)
                code = "connect"
        audit.write(db, actor, "analyst-check", target=provider, detail=f"result {code}", address=address)
        return code
    finally:
        _lock.release()
