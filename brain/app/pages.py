"""Server-rendered pages. Every value is escaped by the templates (autoescape on, no |safe anywhere)."""
import hashlib
import hmac
import os
import re
import urllib.parse

from fastapi import Depends, Form, Path, Request
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse, Response, StreamingResponse
from starlette.exceptions import HTTPException

from . import audit, auth, flash as flashm, markdown, marks as marksm, published, qr, reasons, scope as scopem, services, totp, \
    twofactor, watches as watchesm, live
from .db import iso as dbm_iso
from .web import DOWNLOAD_CSP, Ctx, get_ctx, new_pre_token

NEXT_RE = re.compile(r"^/(?!/)[A-Za-z0-9/_.\-?=&%]{0,300}$")
KEY = Path(..., pattern=r"^[0-9a-f]{8,64}$")
HOST = Path(..., pattern=r"^[a-z0-9_.-]{1,253}$")
RUN = Path(..., pattern=r"^[a-z0-9][a-z0-9-]{0,62}[a-z0-9]$")
WATCH = Path(..., pattern=r"^[a-z0-9][a-z0-9-]{0,30}[a-z0-9]$")
NVD_VERSION = Path(..., pattern=r"^[0-9.]{1,20}$")                # then app/nvd/parse.valid_version decides
NVD_PRODUCT = Path(..., pattern=r"^[a-z0-9-]{1,32}$")             # then app/nvd/products.is_product


def _html(c: Ctx, name, nav=None, **kw):
    tpl = c.app.state.env.get_template(name)
    from .jobs import lab_disagreement
    if c.user and not name.startswith("partials/"):
        # a whole page for a signed-in person: base.html calls this once to draw the activity strip
        kw.setdefault("activity_strip", lambda: activity_strip(c))
        if not kw.get("hashing") and c.session.get("notice_failures"):
            # failed code checks before this sign-in (twofactor.take_notice): shown on the first page, then cleared
            kw["signin_notice"] = {"n": c.session["notice_failures"], "last": c.session["notice_last_at"]}
            c.db.execute("UPDATE sessions SET notice_failures=NULL, notice_last_at=NULL WHERE token_hash=?",
                         (c.session["token_hash"],))
            c.session["notice_failures"] = None
    return tpl.render(user=c.user, csrf=(c.session or {}).get("csrf"), nav=nav, lab=c.lab, lab_cidr=c.settings.lab_cidr,
                      lab_warning=lab_disagreement(c.settings, c.scanner) if c.user else None, **kw)


def render(c: Ctx, name, nav=None, status=200, **kw):
    return HTMLResponse(_html(c, name, nav=nav, **kw), status_code=status)


# A polled fragment carries a short hash of its own content (in hx-headers, so htmx sends it back as this header on the
# next poll); when the fragment the brain would send has the same hash, the answer is 204 No Content and htmx swaps
# nothing. The hash is over the fragment rendered with hashing=True: no hash attribute, and no running clock (a
# template shows a ticking time only when hashing is false, and the page's script ticks it). The value a browser sends
# back is accepted only in the exact form emitted here and is never echoed or logged; anything else means "send it".
LIVE_HEADER = "x-momus-live"
LIVE_HASH_RE = re.compile(r"[0-9a-f]{16}")


def live_hash(c: Ctx, name, **kw):
    """The hash of a polled fragment's content: what render_live compares, and what a page that includes the fragment
    puts in its first copy (live_hash=...), so the first poll after a page load already answers 204."""
    html = _html(c, name, hashing=True, **kw)
    return hashlib.sha256(html.encode("utf-8")).hexdigest()[:16]


ACTIVITY = "partials/activity.html"


def activity_strip(c: Ctx):
    """The activity strip as a page draws it: its view (services.activity; None when no job is active) and the hash of
    its fragment, so the strip's first poll after a page load already answers 204."""
    a = services.activity(c)
    return {"a": a, "hash": live_hash(c, ACTIVITY, a=a)}


def render_live(c: Ctx, name, **kw):
    """A polled fragment, or 204 when the poll's X-Momus-Live header holds the hash of what would be sent. One line per
    route: return render_live(c, "partials/<fragment>.html", ...)."""
    h = live_hash(c, name, **kw)
    sent = c.request.headers.get(LIVE_HEADER) or ""
    if LIVE_HASH_RE.fullmatch(sent) and hmac.compare_digest(sent, h):
        return Response(status_code=204)
    return render(c, name, live_hash=h, **kw)


def _clear(resp, settings, name):
    """Delete a cookie with the same flags it was set with (a __Host- cookie is only cleared by a Secure deletion)."""
    resp.delete_cookie(name, path="/", secure=settings.cookie_secure, httponly=True, samesite="strict")


def back(url):
    return RedirectResponse(url, status_code=303)


def flash_url(url, msg=None, err=None):
    """The redirect target with the status line as a short code from the fixed table (app/flash.py)."""
    return flashm.url(url, msg=msg, err=err)


def flash(request):
    """The status line for this request, looked up in the fixed table; never the query string's own text."""
    return flashm.read(request)


DIAGRAM_DARK = "momus-dataflow.svg"
DIAGRAM_LIGHT = "momus-dataflow-light.svg"
DIAGRAM_SIZE = (3580, 3231)          # the exports' own width and height attributes (tests check they match)
DIAGRAM_ALT = ("Momus data flow diagram: your browser and the brain (the web application) on top, the scanner below it, "
               "joined only by the jobs and published folders; the optional seeder under the scanner; the model provider, "
               "NVD for the optional vulnerability lookups, and the third-party services along the edges; red arrows mark the flows that carry a credential, and "
               "numbered tabs mark the flows listed below.")
# on the data flows page, the heading over the document itself, so its lead paragraphs do not read as part of the legend
WHAT_IS_SENT = "What is sent, and how to turn it off"
DIAGRAM_HEADERS = {"X-Content-Type-Options": "nosniff",
                   "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; font-src data:; sandbox",
                   "Cross-Origin-Resource-Policy": "same-origin"}

# the enrolment QR code: an image of the otpauth:// URI, served only to the session that started the enrolment
QR_HEADERS = {"Cache-Control": "no-store", "Content-Security-Policy": "default-src 'none'; sandbox",
              "X-Content-Type-Options": "nosniff", "Cross-Origin-Resource-Policy": "same-origin"}

MAX_REPORT = 512 * 1024 * 1024
CHUNK = 1024 * 1024


def _stream(fh, size):
    try:
        left = size
        while left > 0:
            chunk = fh.read(min(CHUNK, left))
            if not chunk:
                break
            left -= len(chunk)
            yield chunk
    finally:
        fh.close()


def register(app):
    # ---------------------------------------------------------------- sign in
    def login_page(c, request, error=None, status=200, next_url="/"):
        pre = request.cookies.get(c.settings.pre_cookie_name) or new_pre_token()
        resp = render(c, "login.html", status=status, pre=pre, error=error, next_url=next_url, bootstrap_open=auth.bootstrap_open(c.db))
        resp.set_cookie(c.settings.pre_cookie_name, pre, httponly=True, samesite="strict", secure=c.settings.cookie_secure, path="/")
        return resp

    @app.get("/login", response_class=HTMLResponse, include_in_schema=False)
    def login_get(request: Request, c: Ctx = Depends(get_ctx)):
        if c.session:
            return back("/")
        nxt = request.query_params.get("next") or "/"
        return login_page(c, request, next_url=nxt if NEXT_RE.fullmatch(nxt) else "/")

    @app.post("/login", response_class=HTMLResponse, include_in_schema=False)
    def login_post(request: Request, username: str = Form(""), password: str = Form(""), next: str = Form("/"),
                   c: Ctx = Depends(get_ctx)):
        try:
            u = auth.login(c.db, c.settings, username, password, c.address)
        except auth.AuthError as e:
            return login_page(c, request, error=str(e), status=429 if isinstance(e, auth.Throttled) else 503 if isinstance(e, auth.Busy) else 400,
                              next_url=next if NEXT_RE.fullmatch(next) else "/")
        if u["totp_secret"] is not None:            # two-step sign-in: no session until the code step
            ptok = twofactor.start_pending(c.db, u["id"], next if NEXT_RE.fullmatch(next) else "/")
            resp = back(twofactor.CODE_PATH)
            resp.set_cookie(c.settings.signin_cookie_name, ptok, max_age=int(twofactor.PENDING_LIFETIME.total_seconds()),
                            httponly=True, samesite="strict", secure=c.settings.cookie_secure, path=twofactor.CODE_PATH)
            return resp
        notice = twofactor.take_notice(c.db, u["id"], u["username"], c.address)
        tok = auth.create_session(c.db, u["id"], c.address, request.headers.get("user-agent"), notice=notice)
        resp = back(next if NEXT_RE.fullmatch(next) else "/")
        resp.set_cookie(c.settings.cookie_name, tok, httponly=True, samesite="strict", secure=c.settings.cookie_secure, path="/")
        _clear(resp, c.settings, c.settings.pre_cookie_name)
        return resp

    def code_page(c, request, error=None, status=200):
        pre = request.cookies.get(c.settings.pre_cookie_name) or new_pre_token()
        resp = render(c, "login_code.html", status=status, pre=pre, error=error, tries=twofactor.PENDING_TRIES,
                      minutes=int(twofactor.PENDING_LIFETIME.total_seconds() // 60))
        resp.set_cookie(c.settings.pre_cookie_name, pre, httponly=True, samesite="strict", secure=c.settings.cookie_secure, path="/")
        return resp

    @app.get(twofactor.CODE_PATH, response_class=HTMLResponse, include_in_schema=False)
    def login_code_get(request: Request, c: Ctx = Depends(get_ctx)):
        if c.session:
            return back("/")
        return code_page(c, request)

    @app.post(twofactor.CODE_PATH, response_class=HTMLResponse, include_in_schema=False)
    def login_code_post(request: Request, code: str = Form(""), c: Ctx = Depends(get_ctx)):
        if c.session:
            return back("/")
        ptok = request.cookies.get(c.settings.signin_cookie_name) or ""
        try:
            u, nxt, method, left = twofactor.code_step(c.db, c.settings, c.app.state.totp_key, ptok, code, c.address)
        except auth.AuthError as e:
            return code_page(c, request, error=str(e), status=429 if isinstance(e, auth.Throttled) else 503 if isinstance(e, auth.Busy) else 400)
        notice = twofactor.take_notice(c.db, u["id"], u["username"], c.address)
        tok = auth.create_session(c.db, u["id"], c.address, request.headers.get("user-agent"), notice=notice)
        if method == "backup":
            target = flash_url("/settings/totp", msg=f"Signed in with a backup code. {left} backup code(s) left.")
        else:
            target = nxt if NEXT_RE.fullmatch(nxt or "") else "/"
        resp = back(target)
        resp.set_cookie(c.settings.cookie_name, tok, httponly=True, samesite="strict", secure=c.settings.cookie_secure, path="/")
        _clear(resp, c.settings, c.settings.pre_cookie_name)
        resp.delete_cookie(c.settings.signin_cookie_name, path=twofactor.CODE_PATH, secure=c.settings.cookie_secure,
                           httponly=True, samesite="strict")
        return resp

    @app.post("/logout", include_in_schema=False)
    def logout(request: Request, c: Ctx = Depends(get_ctx)):
        auth.delete_session(c.db, request.cookies.get(c.settings.cookie_name) or "")
        audit.write(c.db, c.user, "logout", target=c.user, address=c.address)
        resp = back("/login")
        _clear(resp, c.settings, c.settings.cookie_name)
        return resp

    @app.get("/bootstrap", response_class=HTMLResponse, include_in_schema=False)
    def bootstrap_get(request: Request, c: Ctx = Depends(get_ctx)):
        if not auth.bootstrap_open(c.db):
            return render(c, "message.html", status=404, title="Already set up",
                          text="The first account exists, so the bootstrap token no longer works. Sign in instead.", link="/login")
        pre = request.cookies.get(c.settings.pre_cookie_name) or new_pre_token()
        resp = render(c, "bootstrap.html", pre=pre, error=None, min_len=c.settings.password_min_length)
        resp.set_cookie(c.settings.pre_cookie_name, pre, httponly=True, samesite="strict", secure=c.settings.cookie_secure, path="/")
        return resp

    @app.post("/bootstrap", response_class=HTMLResponse, include_in_schema=False)
    def bootstrap_post(request: Request, token: str = Form(""), username: str = Form(""), password: str = Form(""),
                       password2: str = Form(""), owner_rule: str = Form(""), c: Ctx = Depends(get_ctx)):
        pre = request.cookies.get(c.settings.pre_cookie_name) or new_pre_token()
        err = None
        if password != password2:
            err = "The two passwords differ."
        elif owner_rule != "yes":
            err = "Confirm that you will only scan systems you explicitly own."
        if not err:
            try:
                uid = auth.bootstrap(c.db, c.settings, token.strip(), username.strip(), password, c.address)
            except auth.AuthError as e:
                err = str(e)
        if err:
            return render(c, "bootstrap.html", status=400, pre=pre, error=err, min_len=c.settings.password_min_length)
        tok = auth.create_session(c.db, uid, c.address, request.headers.get("user-agent"))
        resp = back("/scope")
        resp.set_cookie(c.settings.cookie_name, tok, httponly=True, samesite="strict", secure=c.settings.cookie_secure, path="/")
        _clear(resp, c.settings, c.settings.pre_cookie_name)
        return resp

    # ---------------------------------------------------------------- read-only pages
    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    def overview(c: Ctx = Depends(get_ctx)):
        d = services.overview(c)
        from . import candidates
        return render(c, "overview.html", nav="overview", d=d, bars=services.trend_bars(d["trend"]), notice=candidates.notice(c),
                      overview_lines=live.OVERVIEW_LINES)

    def finding_params(request):
        q = request.query_params
        # host: one host name, from the Assets page's open-findings link; anything that is not a host name is ignored
        host = q.get("host") if published.is_hostname(q.get("host")) else None
        if not any(k in q for k in ("band", "state", "domain", "class", "source", "confidence", "marked", "sort", "page", "host")):
            return {"state": "open", "marked": "unmarked", "sort": "priority", "page": 1, "default": True, "host": None}
        try:
            page = max(1, min(int(q.get("page") or 1), 10000))
        except ValueError:
            page = 1
        return {"band": q.get("band") or None, "state": q.get("state") or None, "domain": (q.get("domain") or None),
                "klass": q.get("class") or None, "source": q.get("source") or None, "marked": q.get("marked") or None,
                "confidence": q.get("confidence") if q.get("confidence") in reasons.CONFIDENCES else None,
                "sort": q.get("sort") or "priority", "page": page, "default": False, "host": host}

    @app.get("/findings", response_class=HTMLResponse, include_in_schema=False)
    def findings_page(request: Request, c: Ctx = Depends(get_ctx)):
        p = finding_params(request)
        return render(c, "findings.html", nav="findings", d=services.findings(c, p), p=p)

    @app.get("/findings/{key}", response_class=HTMLResponse, include_in_schema=False)
    def finding_page(request: Request, key: str = KEY, c: Ctx = Depends(get_ctx)):
        d = services.finding(c, key, request.query_params.get("hist_page"))
        if not d:
            raise HTTPException(404, "No such finding in the current snapshot.")
        return render(c, "finding.html", nav="findings", d=d, kinds=marksm.KINDS, f=flash(request), words=reasons.CONFIDENCE_WORDS)

    @app.post("/findings/{key}/mark", include_in_schema=False)
    def finding_mark(key: str = KEY, kind: str = Form(""), reason: str = Form(""), evidence_fp: str = Form(""),
                     c: Ctx = Depends(get_ctx)):
        try:
            # the form carries the evidence fingerprint the page showed; a mark is refused for evidence nobody saw
            marksm.add(c.db, c.snap, c.user, key, kind, reason, c.address, shown_fp=evidence_fp)
        except marksm.MarkError as e:
            return back(flash_url(f"/findings/{key}", err=str(e)))
        return back(flash_url(f"/findings/{key}", msg="Mark saved. It does not change the finding's score, verdict or status."))

    @app.post("/findings/{key}/unmark", include_in_schema=False)
    def finding_unmark(key: str = KEY, c: Ctx = Depends(get_ctx)):
        try:
            marksm.withdraw(c.db, c.user, key, c.address)
        except marksm.MarkError as e:
            return back(flash_url(f"/findings/{key}", err=str(e)))
        return back(flash_url(f"/findings/{key}", msg="Mark withdrawn."))

    @app.get("/assets", response_class=HTMLResponse, include_in_schema=False)
    def assets_page(request: Request, c: Ctx = Depends(get_ctx)):
        return render(c, "assets.html", nav="assets", d=services.assets(c, services.asset_filters(request.query_params)))

    @app.get("/assets/{host}", response_class=HTMLResponse, include_in_schema=False)
    def asset_page(request: Request, host: str = HOST, c: Ctx = Depends(get_ctx)):
        q = request.query_params
        cand = {"recent": services.flag(q.get("cand_recent")), "kev": services.flag(q.get("cand_kev")),
                "page": services.page_number(q.get("cand_page"))}
        d = services.asset(c, host, q.get("cert_page"), q.get("tls_page"), cand)
        if not d:
            raise HTTPException(404, "No such host in the current snapshot.")
        from .candidates import WHAT_A_MATCH_PROVES
        return render(c, "asset.html", nav="assets", d=d, host=host, proves=WHAT_A_MATCH_PROVES)

    @app.post("/assets/{host}/importance", include_in_schema=False)
    def asset_importance(host: str = HOST, importance: str = Form(""), c: Ctx = Depends(get_ctx)):
        from . import importance as importancem
        where = f"/assets/{host}"
        try:
            changed = importancem.set_importance(c.db, c.snap, c.user, host, importance, c.address)
        except importancem.ImportanceError as e:
            return back(flash_url(where, err=str(e)))
        if changed is None:
            return back(flash_url(where, msg="Importance unchanged."))
        return back(flash_url(where, msg=f"Importance set to {changed[1]}. Candidate CVEs count it now; findings follow it at the next scan."))

    @app.get("/candidates", response_class=HTMLResponse, include_in_schema=False)
    def candidates_page(request: Request, c: Ctx = Depends(get_ctx)):
        from . import candidates
        from .nvd import products
        q = request.query_params
        product = q.get("product") if products.is_product(q.get("product")) else None
        d = candidates.estate(c, services.flag(q.get("recent")), services.flag(q.get("kev")), product,
                              services.flag(q.get("new")), services.page_number(q.get("page")))
        return render(c, "candidates.html", nav="candidates", d=d, f=flash(request), proves=candidates.WHAT_A_MATCH_PROVES)

    @app.post("/candidates/seen", include_in_schema=False)
    def candidates_seen(c: Ctx = Depends(get_ctx)):
        from . import candidates
        n = candidates.notice(c)
        candidates.mark_seen(c.db, c.session["user_id"], c.user, c.address, n["count"] if n else 0)
        return back("/")

    @app.get("/domains", response_class=HTMLResponse, include_in_schema=False)
    def domains_page(c: Ctx = Depends(get_ctx)):
        return render(c, "domains.html", nav="domains", d=services.domains(c))

    @app.get("/runs", response_class=HTMLResponse, include_in_schema=False)
    def runs_page(request: Request, c: Ctx = Depends(get_ctx)):
        from . import jobs
        q = request.query_params
        d = services.runs(c, q.get("runs_page"), q.get("jobs_page"))
        return render(c, "runs.html", nav="runs", d=d, q=jobs.queue_info(c), f=flash(request),
                      live_hash=live_hash(c, "partials/jobs_table.html", d=d))

    @app.get("/activity/live", response_class=HTMLResponse, include_in_schema=False)
    def activity_live(request: Request, c: Ctx = Depends(get_ctx)):
        """The activity strip's own refresh (every signed-in page). job: the job the strip showed (published.is_id)."""
        return render_live(c, ACTIVITY, a=services.activity(c, request.query_params.get("job")))

    @app.get("/runs/live", response_class=HTMLResponse, include_in_schema=False)
    def runs_live(request: Request, c: Ctx = Depends(get_ctx)):
        return render_live(c, "partials/jobs_table.html", d=services.runs(c, 1, request.query_params.get("jobs_page")))

    # after /runs/live, which the id pattern would also match
    @app.get("/runs/{job_id}", response_class=HTMLResponse, include_in_schema=False)
    def job_page(job_id: str, request: Request, c: Ctx = Depends(get_ctx)):
        d = services.job(c, job_id)          # None for anything that is not a job id (published.is_id) or an unknown job
        if not d:
            raise HTTPException(404, "No such job.")
        return render(c, "job.html", nav="runs", j=d, f=flash(request), live_hash=live_hash(c, "partials/job_live.html", j=d))

    @app.get("/runs/{job_id}/live", response_class=HTMLResponse, include_in_schema=False)
    def job_live(job_id: str, c: Ctx = Depends(get_ctx)):
        d = services.job(c, job_id)          # the live lanes of the job page, for its own refresh
        if not d:
            raise HTTPException(404, "No such job.")
        return render_live(c, "partials/job_live.html", j=d)

    @app.get("/runs/{run_id}/files/{name}", include_in_schema=False)
    def report_download(run_id: str = RUN, name: str = Path(..., pattern=r"^[a-z0-9][a-z0-9_.-]{1,200}$"), c: Ctx = Depends(get_ctx)):
        try:
            fh = published.open_report(c.settings.published_dir, run_id, name, MAX_REPORT)
        except (OSError, published.Unsafe):
            fh = None
        if fh is None:
            raise HTTPException(404, "No such report file.")
        ctype = "text/csv; charset=utf-8" if name.endswith(".csv") else "text/html; charset=utf-8"
        # streamed from the handle opened above (no second open, so no swap in between), 1 MiB at a time, and never
        # more than the size the file had when it was opened; no Content-Length is promised
        return StreamingResponse(_stream(fh, os.fstat(fh.fileno()).st_size), media_type=ctype, headers={
            "Content-Disposition": f'attachment; filename="{name}"', "Content-Security-Policy": DOWNLOAD_CSP,
            "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"})

    # ---------------------------------------------------------------- version watch
    def watch_list(c, request, form=None, error=None, status=200):
        return render(c, "version_watch.html", nav="version-watch", status=status, d=services.version_watch(c), f=flash(request),
                      form=form or watchesm.form_values({}), error=error)

    def watch_detail(c, request, d, form=None, error=None, status=200):
        from .nvd import views as nvd_views
        return render(c, "version_watch_detail.html", nav="version-watch", status=status, d=d, f=flash(request),
                      form=form or watchesm.form_values(d["definition"] or {}), error=error,
                      nvd_marks=nvd_views.host_marks(d["nvd"], (d.get("result") or {}).get("hosts")))

    @app.get("/version-watch", response_class=HTMLResponse, include_in_schema=False)
    def version_watch(request: Request, c: Ctx = Depends(get_ctx)):
        return watch_list(c, request)

    @app.get("/version-watch/{watch_id}", response_class=HTMLResponse, include_in_schema=False)
    def version_watch_one(request: Request, watch_id: str = WATCH, c: Ctx = Depends(get_ctx)):
        d = services.version_watch_one(c, watch_id)
        if not d:
            raise HTTPException(404, "No such watch, and no published results under that id.")
        return watch_detail(c, request, d)

    @app.post("/version-watch/watches", include_in_schema=False)
    def version_watch_save(request: Request, watch_id: str = Form(""), name: str = Form(""), product: str = Form(""),
                           cves: str = Form(""), floors: str = Form(""), hosts: str = Form(""), edit: str = Form(""),
                           c: Ctx = Depends(get_ctx)):
        editing = edit == "1"
        try:
            raw = watchesm.parse_form(watch_id, name, product, cves, floors, hosts)
            outcome, w = watchesm.save(c.db, c.user, raw, c.address, mode="edit" if editing else "add")
        except watchesm.WatchError as e:
            typed = watchesm.raw_form_values(watch_id, name, product, cves, floors, hosts)
            d = services.version_watch_one(c, watch_id.strip()) if editing else None
            if d and d["watched"]:
                return watch_detail(c, request, d, form=typed, error=str(e), status=400)
            return watch_list(c, request, form=typed, error=str(e), status=400)
        if outcome == "added":
            return back(flash_url("/version-watch", msg=f"Watch {w['id']} added. The next version-watch job carries it."))
        if outcome == "edited":
            return back(flash_url(f"/version-watch/{w['id']}", msg=f"Watch {w['id']} saved. The next version-watch job carries the change."))
        return back(flash_url(f"/version-watch/{w['id']}", msg="Nothing changed."))

    @app.get("/version-watch/{watch_id}/nvd/{version}", response_class=HTMLResponse, include_in_schema=False)
    def version_watch_nvd(watch_id: str = WATCH, version: str = NVD_VERSION, c: Ctx = Depends(get_ctx)):
        """One version's candidate CVEs from the lookup cache (read-only)."""
        from .nvd import parse as nvd_parse, views as nvd_views
        d = services.version_watch_one(c, watch_id)
        if not d or not nvd_parse.valid_version(version) or d["nvd"]["state"] == "off":
            raise HTTPException(404, "No lookup data for that version.")
        v = next((x for x in d["nvd"]["versions"] if x["version"] == version), None)
        if v is None:
            raise HTTPException(404, "No host in this watch's result reports that version.")
        from .nvd import store as nvd_store
        kept = nvd_store.kept_now(c.settings, c.db)
        info = nvd_views.version_info(c.settings, c.db, d["nvd"]["product"], version, d["nvd"]["state"] in ("on", "failed"),
                                      kept=kept)
        hosts = [h for h in d["result"]["hosts"] if h.get("version") == version]
        return render(c, "version_watch_nvd.html", nav="version-watch", d=d, v=info, hosts=hosts)

    @app.get("/lookups/{product}/{version}", response_class=HTMLResponse, include_in_schema=False)
    def lookup_version(product: str = NVD_PRODUCT, version: str = NVD_VERSION, c: Ctx = Depends(get_ctx)):
        """One mapped product version's candidate CVEs from the lookup cache (read-only), for the asset page."""
        from .nvd import consent as nvd_consent, parse as nvd_parse, products as nvd_products, store as nvd_store, views as nvd_views
        if not nvd_products.is_product(product) or not nvd_parse.valid_version(version) or nvd_store.gate(c.settings, c.db) == "off":
            raise HTTPException(404, "No lookup data for that product version.")
        g = nvd_store.global_state(c.settings, c.db)
        info = nvd_views.version_info(c.settings, c.db, product, version, g["state"] in ("on", "failed"),
                                      kept=nvd_store.kept_now(c.settings, c.db))
        return render(c, "nvd_version.html", nav="assets", v=info, pname=nvd_products.NAMES[product],
                      hosts=[{"name": h, "link": published.is_hostname(h)} for h in nvd_views.hosts_running(c.settings, product, version)],
                      notice=nvd_consent.NOTICE)

    @app.post("/version-watch/{watch_id}/nvd-refresh", include_in_schema=False)
    def version_watch_nvd_refresh(watch_id: str = WATCH, c: Ctx = Depends(get_ctx)):
        """"Look up now": queue this watch's lookups for the next allowed tick (the same limiter applies)."""
        from .nvd import store as nvd_store
        here = f"/version-watch/{watch_id}"
        if not watchesm.get(c.db, watch_id):
            raise HTTPException(404, "No such watch.")
        why = nvd_store.gate(c.settings, c.db)
        if why:
            return back(flash_url(here, err="Vulnerability lookups are off or not confirmed; nothing was queued."))
        n = nvd_store.queue_watch(c.settings, c.db, watch_id)
        return back(flash_url(here, msg=f"{n} lookup(s) queued. They run one at a time within NVD's rate limits."))

    @app.post("/version-watch/watches/{watch_id}/remove", include_in_schema=False)
    def version_watch_remove(watch_id: str = WATCH, confirm: str = Form(""), c: Ctx = Depends(get_ctx)):
        try:
            watchesm.remove(c.db, c.user, watch_id, confirm == "yes", c.address)
        except watchesm.WatchError as e:
            known = published.is_watch_id(watch_id) and str(e) != watchesm.E_NO_SUCH
            here = f"/version-watch/{watch_id}" if known else "/version-watch"
            return back(flash_url(here, err=str(e)))
        return back(flash_url("/version-watch", msg=f"Watch {watch_id} removed. Its published results stay until the scanner's "
                                                    "retention removes them (90 days after its last result)."))

    @app.get("/audit", response_class=HTMLResponse, include_in_schema=False)
    def audit_page(request: Request, c: Ctx = Depends(get_ctx)):
        q = request.query_params
        action = q.get("action") if q.get("action") in audit.ACTIONS else None
        before = audit.before_id(q.get("before"))
        rows = audit.query(c.db, action=action, actor=(q.get("actor") or None)[:100] if q.get("actor") else None,
                           q=(q.get("q") or None)[:100] if q.get("q") else None, limit=audit.PER_PAGE + 1, before=before)
        more = len(rows) > audit.PER_PAGE
        rows = rows[:audit.PER_PAGE]
        sel = {"action": action or "", "actor": (q.get("actor") or "")[:100], "q": (q.get("q") or "")[:100]}
        older = {**{k: v for k, v in sel.items() if v}, "before": rows[-1]["id"]} if more and rows else None
        return render(c, "audit.html", nav="audit", rows=rows, actions=audit.ACTIONS, sel=sel, older=older, newest=bool(before))

    def doc_page(c, name, title, nav, diagram=False):
        """A documentation page rendered from its docs/ file by app/markdown.py (escaped, links rewritten by rule)."""
        text, why = markdown.read_doc(os.path.join(c.settings.docs_dir, name))
        kw = {"source": f"docs/{name}", "title": title, "missing": None, "toc": [], "blocks": [], "diagram": None,
              "body_heading": None}
        if text is None:
            kw["missing"] = (f"docs/{name} is not in this image. Read it in the repository: docs/{name}" if why == "missing" else
                             f"docs/{name} is too large to show here (over 512 KiB). Read it in the repository: docs/{name}")
            return render(c, "doc.html", nav=nav, **kw)
        slug = markdown.Slugger()
        heading, blocks = markdown.document(text, slug)
        kw.update(title=heading or title, blocks=blocks, toc=markdown.outline(blocks))
        if diagram:
            kw.update(_diagram_parts(c, slug), body_heading=WHAT_IS_SENT)
            kw["toc"] = [("diagram", "Data flow diagram"), ("numbered-flows", "Numbered flows"),
                         ("colors-and-lines", "Colors and lines"), ("what-is-sent", WHAT_IS_SENT)] + kw["toc"]
        return render(c, "doc.html", nav=nav, **kw)

    def _diagram_parts(c, slug):
        """The diagram, and the numbered flows and color legend taken by heading from docs/diagrams/README.md."""
        text, why = markdown.read_doc(os.path.join(c.settings.docs_dir, "diagrams", "README.md"))
        blocks = markdown.parse(text, slug) if text is not None else []

        def missing(what, heading):
            if why == "missing":
                return f"The {what} is not shown: docs/diagrams/README.md is not in this image."
            if why:
                return f"The {what} is not shown: docs/diagrams/README.md is over 512 KiB."
            return f"The {what} is not shown: docs/diagrams/README.md has no section headed \"{heading}\"."
        return {"diagram": {"dark": "/docs/diagrams/" + DIAGRAM_DARK, "light": "/docs/diagrams/" + DIAGRAM_LIGHT,
                            "width": DIAGRAM_SIZE[0], "height": DIAGRAM_SIZE[1], "alt": DIAGRAM_ALT,
                            "flows_missing": missing("list of numbered flows", "Numbered flows"),
                            "legend_missing": missing("color legend", "Colors and lines")},
                "flows": markdown.section(blocks, "Numbered flows"),
                "legend": markdown.section(blocks, "Colors and lines")}

    @app.get("/docs/data-flows", response_class=HTMLResponse, include_in_schema=False)
    def data_flows(c: Ctx = Depends(get_ctx)):
        return doc_page(c, "data-flows.md", "Data flows", "docs-data-flows", diagram=True)

    @app.get("/docs/version-watch", response_class=HTMLResponse, include_in_schema=False)
    def version_watch_doc(c: Ctx = Depends(get_ctx)):
        return doc_page(c, "version-watch.md", "Version watch", "docs-version-watch")

    @app.get("/docs/analyst", response_class=HTMLResponse, include_in_schema=False)
    def analyst_doc(c: Ctx = Depends(get_ctx)):
        return doc_page(c, "analyst.md", "The analyst", "docs-analyst")

    @app.get("/docs/likelihood-and-impact", response_class=HTMLResponse, include_in_schema=False)
    def likelihood_doc(c: Ctx = Depends(get_ctx)):
        return doc_page(c, "likelihood-and-impact.md", "Likelihood and impact", "docs-likelihood")

    # The two data flow diagram exports, served from the docs folder by fixed name (no path parameter). Shown through
    # <img> an SVG runs no script; opened directly, this policy still forbids script and allows only the file's own
    # inline styles and its embedded (data:) font.
    def diagram_file(c, name):
        path = os.path.join(c.settings.docs_dir, "diagrams", name)
        if not os.path.isfile(path):
            raise HTTPException(404, "The diagram is not in this image. It is in the repository under docs/diagrams/.")
        return FileResponse(path, media_type="image/svg+xml", headers=DIAGRAM_HEADERS)

    @app.get("/docs/diagrams/" + DIAGRAM_DARK, include_in_schema=False)
    def diagram_dark(c: Ctx = Depends(get_ctx)):
        return diagram_file(c, DIAGRAM_DARK)

    @app.get("/docs/diagrams/" + DIAGRAM_LIGHT, include_in_schema=False)
    def diagram_light(c: Ctx = Depends(get_ctx)):
        return diagram_file(c, DIAGRAM_LIGHT)

    # ---------------------------------------------------------------- schedules
    @app.get("/schedules", response_class=HTMLResponse, include_in_schema=False)
    def schedules_page(request: Request, c: Ctx = Depends(get_ctx)):
        return render(c, "schedules.html", nav="schedules", d=services.schedules(c), f=flash(request))

    @app.post("/schedules", include_in_schema=False)
    def schedules_post(kind: str = Form(""), enabled: str = Form(""), hour: int = Form(...), minute: int = Form(...),
                       day_of_month: int = Form(1), c: Ctx = Depends(get_ctx)):
        try:
            services.set_schedule(c, kind, enabled == "on", hour, minute, day_of_month)
        except ValueError as e:
            return back(flash_url("/schedules", err=str(e)))
        return back(flash_url("/schedules", msg="Schedule saved."))

    # ---------------------------------------------------------------- settings
    @app.get("/settings", response_class=HTMLResponse, include_in_schema=False)
    def settings_page(request: Request, c: Ctx = Depends(get_ctx)):
        cur = auth.token_hash(request.cookies.get(c.settings.cookie_name) or "")
        sess = auth.list_sessions(c.db, c.session["user_id"])
        for s in sess:
            s["current"] = s["token_hash"] == cur
            s["id"] = s.pop("token_hash")[:16]
        users = [dict(r) for r in c.db.execute("SELECT username, role, created_at, password_changed_at FROM users ORDER BY username")]
        from .analyst import check as analyst_check, views as analyst_views
        from . import checks as checksm, feeds as feedsm
        from .nvd import views as nvd_views
        return render(c, "settings.html", nav="settings", sessions=sess, users=users, inst=services.instance(c), f=flash(request),
                      totp=twofactor.status(c.db, c.session["user_id"]),
                      proxy_warning=services.proxy_warning(c.settings),
                      min_len=c.settings.password_min_length, analyst=analyst_views.settings_info(c), analyst_setup=analyst_views.SETUP, check_sends=analyst_check.SENDS,
                      nvd=nvd_views.settings_info(c), feeds=feedsm.state(c.db), tindex=checksm.state(c.db))

    @app.post("/settings/nvd/consent", include_in_schema=False)
    def settings_nvd_consent(confirm: str = Form(""), statement_sha256: str = Form(""), c: Ctx = Depends(get_ctx)):
        from .nvd import consent as nvd_consent
        if confirm != "yes":
            return back(flash_url("/settings", err="Tick the box to confirm the statement."))
        if nvd_consent.problem(c.settings):
            return back(flash_url("/settings", err=nvd_consent.problem(c.settings)))
        if statement_sha256 != nvd_consent.statement_sha(c.settings):      # confirm only the statement that was shown
            return back(flash_url("/settings", err=nvd_consent.E_CHANGED))
        try:
            nvd_consent.confirm(c.db, c.settings, c.user, c.address)
        except ValueError as e:
            return back(flash_url("/settings", err=str(e)))
        return back(flash_url("/settings", msg="Confirmed. Lookups start at the next scheduler tick."))

    @app.post("/settings/nvd/withdraw", include_in_schema=False)
    def settings_nvd_withdraw(c: Ctx = Depends(get_ctx)):
        from .nvd import consent as nvd_consent
        gone = nvd_consent.withdraw(c.db, c.user, c.address)
        return back(flash_url("/settings", msg="Confirmation withdrawn. No request is made to NVD until someone confirms again."
                              if gone else "There was no confirmation to withdraw."))

    @app.post("/settings/password", include_in_schema=False)
    def settings_password(request: Request, current: str = Form(""), new: str = Form(""), new2: str = Form(""), code: str = Form(""),
                          c: Ctx = Depends(get_ctx)):
        if new != new2:
            return back(flash_url("/settings", err="The two new passwords differ."))
        try:
            n = auth.change_password(c.db, c.settings, c.session, request.cookies.get(c.settings.cookie_name) or "", current, new, c.address,
                                     code=code, key=c.app.state.totp_key)
        except auth.AuthError as e:
            return back(flash_url("/settings", err=str(e)))
        return back(flash_url("/settings", msg=f"Password changed. {n} other session(s) were signed out."))

    # ---------------------------------------------------------------- two-step sign-in (app/twofactor.py)
    def _session_token(request, c):
        return request.cookies.get(c.settings.cookie_name) or ""

    @app.get("/settings/totp", response_class=HTMLResponse, include_in_schema=False)
    def totp_page(request: Request, c: Ctx = Depends(get_ctx)):
        st = twofactor.status(c.db, c.session["user_id"])
        pend = None if st["on"] else twofactor.pending_enrolment(c.db, c.app.state.totp_key, c.session, _session_token(request, c))
        secret = totp.b32(pend[0]) if pend else None
        return render(c, "totp.html", nav="settings", twostep=st, f=flash(request), required=c.settings.require_totp,
                      secret_groups=[secret[i:i + 4] for i in range(0, len(secret), 4)] if secret else None,
                      expires=dbm_iso(pend[1]) if pend else None, enrol_minutes=int(twofactor.ENROL_LIFETIME.total_seconds() // 60),
                      backup_count=twofactor.BACKUP_COUNT)

    @app.post("/settings/totp/start", include_in_schema=False)
    def totp_start(request: Request, password: str = Form(""), c: Ctx = Depends(get_ctx)):
        try:
            twofactor.start_enrolment(c.db, c.settings, c.app.state.totp_key, c.session, _session_token(request, c), password, c.address)
        except auth.AuthError as e:
            return back(flash_url("/settings/totp", err=str(e)))
        return back("/settings/totp")

    @app.get("/settings/totp/qr.svg", include_in_schema=False)
    def totp_qr(request: Request, c: Ctx = Depends(get_ctx)):
        pend = twofactor.pending_enrolment(c.db, c.app.state.totp_key, c.session, _session_token(request, c))
        if pend is None:
            raise HTTPException(404, "No two-step sign-in setup is in progress in this session.")
        uri = totp.provisioning_uri(totp.b32(pend[0]), c.user)
        return Response(qr.svg(qr.encode(uri)), media_type="image/svg+xml", headers=QR_HEADERS)

    @app.post("/settings/totp/confirm", response_class=HTMLResponse, include_in_schema=False)
    def totp_confirm(request: Request, code: str = Form(""), c: Ctx = Depends(get_ctx)):
        try:
            codes, n = twofactor.confirm_enrolment(c.db, c.settings, c.app.state.totp_key, c.session, _session_token(request, c), code, c.address)
        except auth.AuthError as e:
            return back(flash_url("/settings/totp", err=str(e)))
        return render(c, "backup_codes.html", nav="settings", codes=[twofactor.show_backup(x) for x in codes], ended=n, enrolled=True)

    @app.post("/settings/totp/backup-codes", response_class=HTMLResponse, include_in_schema=False)
    def totp_regenerate(password: str = Form(""), code: str = Form(""), c: Ctx = Depends(get_ctx)):
        try:
            codes = twofactor.regenerate(c.db, c.settings, c.app.state.totp_key, c.session, password, code, c.address)
        except auth.AuthError as e:
            return back(flash_url("/settings/totp", err=str(e)))
        return render(c, "backup_codes.html", nav="settings", codes=[twofactor.show_backup(x) for x in codes], ended=None, enrolled=False)

    @app.post("/settings/totp/disable", include_in_schema=False)
    def totp_disable(request: Request, password: str = Form(""), code: str = Form(""), c: Ctx = Depends(get_ctx)):
        try:
            n = twofactor.disable(c.db, c.settings, c.app.state.totp_key, c.session, _session_token(request, c), password, code, c.address)
        except auth.AuthError as e:
            return back(flash_url("/settings/totp", err=str(e)))
        return back(flash_url("/settings/totp", msg=f"Two-step sign-in is off and the backup codes no longer work. {n} other session(s) were signed out."))

    @app.post("/settings/sessions/revoke", include_in_schema=False)
    def settings_revoke(session_id: str = Form(""), c: Ctx = Depends(get_ctx)):
        try:
            auth.revoke_session(c.db, c.session, session_id, c.address)
        except auth.AuthError as e:
            return back(flash_url("/settings", err=str(e)))
        return back(flash_url("/settings", msg="Session signed out."))

    @app.post("/settings/accounts", include_in_schema=False)
    def settings_account(username: str = Form(""), password: str = Form(""), c: Ctx = Depends(get_ctx)):
        try:
            auth.create_account(c.db, c.settings, c.user, username.strip(), password, c.address)
        except auth.AuthError as e:
            return back(flash_url("/settings", err=str(e)))
        return back(flash_url("/settings", msg="Account created (admin)."))

    # ---------------------------------------------------------------- scope (domains and jobs: see jobs.py)
    @app.get("/scope", response_class=HTMLResponse, include_in_schema=False)
    def scope_page(request: Request, c: Ctx = Depends(get_ctx)):
        from . import jobs
        d = services.scope_page(c)
        return render(c, "scope.html", nav="scope", d=d, q=jobs.queue_info(c), f=flash(request),
                      live_hash=live_hash(c, "partials/scope_domains_live.html", d=d))

    @app.get("/scope/live", response_class=HTMLResponse, include_in_schema=False)
    def scope_live(c: Ctx = Depends(get_ctx)):
        """The domains card's live part only (polled by the Scope page while it waits on the scanner)."""
        return render_live(c, "partials/scope_domains_live.html", d=services.scope_page(c))

    @app.post("/scope/entries", include_in_schema=False)
    def scope_entry(kind: str = Form(""), value: str = Form(""), action: str = Form("add"), c: Ctx = Depends(get_ctx)):
        if kind not in ("exclusion", "range", "host") or action not in ("add", "remove"):
            raise HTTPException(400, "Unknown scope list.")
        try:
            if action == "add":
                scopem.add_entry(c.db, c.user, kind, value, c.address)
            else:
                scopem.remove_entry(c.db, c.user, kind, value, c.address)
        except scopem.ScopeError as e:
            return back(flash_url("/scope", err=str(e)))
        return back(flash_url("/scope", msg="Scope saved. The next job carries it."))

    @app.post("/scope/unverified/approve-all", include_in_schema=False)
    def scope_approve_unverified(confirm: str = Form(""), list_sha256: str = Form(""), c: Ctx = Depends(get_ctx)):
        try:
            added = services.approve_unverified(c, confirm == "yes", digest=list_sha256)
        except scopem.ScopeError as e:
            return back(flash_url("/scope", err=str(e)))
        return back(flash_url("/scope", msg=f"Hosts approved for port scans: {len(added)}. The next job carries them."))

    @app.post("/scope/profile", include_in_schema=False)
    def scope_profile(check_profile: str = Form(None), rate_profile: str = Form(None), evidence: str = Form(None), c: Ctx = Depends(get_ctx)):
        try:
            scopem.set_profile(c.db, c.user, c.address, check_profile=check_profile, rate_profile=rate_profile, evidence=evidence)
        except scopem.ScopeError as e:
            return back(flash_url("/scope", err=str(e)))
        return back(flash_url("/scope", msg="Profile saved. The next job carries it."))

    from . import jobs
    jobs.register_pages(app, render, back, flash_url)
    from .analyst import web as analyst_web
    analyst_web.register(app, render, back, flash_url)
