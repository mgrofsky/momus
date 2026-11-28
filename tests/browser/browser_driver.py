#!/usr/bin/env python3
"""browser_driver.py - drives the lab brain in Chromium for tests/e2e/run_browser.sh, by clicking and typing in the
pages as a person would. Runs inside the test-only browser container (tests/browser/Dockerfile), which joins only the
lab brain's internal network and opens http://brain:8080. Playwright sync API only. Prints PASS/FAIL lines in the
form of tests/e2e/ui_driver.py, plus XFAIL lines for the known layout failures listed below; exit 1 if any FAIL.

  browser_driver.py --base http://brain:8080 [--shots DIR]   (BOOTSTRAP_TOKEN in the environment)

Every page the test opens, in the flows and in the sweep, is watched for console errors, uncaught exceptions, failed
or 4xx/5xx same-origin requests, and content-security-policy violations. The one request failure allowed is an
aborted request for a live part (/runs/live, /scope/live, /analyst/live) when the page navigates away mid-poll.
"""
import argparse
import os
import re
import sys
import time
import urllib.parse

from playwright.sync_api import TimeoutError as PWTimeout
from playwright.sync_api import sync_playwright

results = []
xfails = []
USER = "browser-admin"
PASSWORD = "browser lab password 1"
TARGETS = ("target.demo.test", "notice.demo.test")
PROOF_DOMAIN = "proof.example.test"
LIVE_PATHS = ("/runs/live", "/scope/live", "/analyst/live")

# The sweep: every page in the sidebar, one asset page, one finding page, and the three /docs pages. To cover a new
# page, add one line. "sidebar" marks the pages that must match the sidebar's links exactly.
PAGES = [
    # key,                 path,                    sidebar
    ("overview",           "/",                     True),
    ("findings",           "/findings",             True),
    ("assets",             "/assets",               True),
    ("domains",            "/domains",              True),
    ("runs",               "/runs",                 True),
    ("scope",              "/scope",                True),
    ("schedules",          "/schedules",            True),
    ("version-watch",      "/version-watch",        True),
    ("analyst",            "/analyst",              True),
    ("settings",           "/settings",             True),
    ("audit",              "/audit",                True),
    ("asset",              "{asset}",               False),
    ("finding",            "{finding}",             False),
    ("docs-data-flows",    "/docs/data-flows",      False),
    ("docs-version-watch", "/docs/version-watch",   False),
    ("docs-analyst",       "/docs/analyst",         False),
]
WIDTHS = {"desktop": (1440, 900), "narrow": (390, 844)}
THEMES = ("light", "dark")

# Known layout failures for step 17: (page key, width name) -> what fails. The horizontal-scroll check for these is
# reported as XFAIL. If a listed page stops scrolling sideways, the check FAILs, so the fix has to remove its line.
KNOWN_LAYOUT_FAILURES = {}

CSP_LISTENER = """
document.addEventListener('securitypolicyviolation', (e) => {
  try { window.__momusCspViolation(e.violatedDirective + ' blocked ' + (e.blockedURI || '(inline)') + ' at ' +
                                   (e.sourceFile || document.location.pathname) + ':' + e.lineNumber); } catch (_) {}
});
"""


def check(name, ok, detail=""):
    results.append(bool(ok))
    print(f"{'PASS' if ok else 'FAIL'} {name}" + ("" if ok or not detail else f"  [{str(detail)[:400]}]"), flush=True)
    return ok


def expected_failure(name, ok, reason, detail=""):
    """A check marked as a known failure: XFAIL while it fails, FAIL once it passes (so the marker gets removed)."""
    if ok:
        return check(f"{name} (marked as a known layout failure for step 17, but it passes now: remove the marker)", False)
    xfails.append(name)
    print(f"XFAIL {name}  [known layout failure for step 17: {reason}; {str(detail)[:200]}]", flush=True)
    return True


class Watch:
    """Collects every problem a page in this browser context reports, until taken."""

    def __init__(self, ctx, base):
        self.origin = urllib.parse.urlsplit(base)._replace(path="", query="", fragment="").geturl()
        self.problems = []
        ctx.expose_binding("__momusCspViolation", lambda _src, d: self.problems.append(f"CSP violation: {d}"))
        ctx.add_init_script(CSP_LISTENER)
        ctx.on("console", self.on_console)
        ctx.on("weberror", lambda e: self.problems.append(f"page error: {e.error}"))
        ctx.on("requestfailed", self.on_failed)
        ctx.on("response", self.on_response)

    def same_origin(self, url):
        return url.startswith(self.origin + "/") or url == self.origin

    def on_console(self, m):
        text = m.text
        if m.type == "error":
            self.problems.append(f"console error: {text}")
        elif "content security policy" in text.lower() or "content-security-policy" in text.lower():
            self.problems.append(f"console names the policy: {text}")

    def on_failed(self, r):
        if not self.same_origin(r.url):
            return
        err = r.failure or ""
        if "ERR_ABORTED" in err and urllib.parse.urlsplit(r.url).path in LIVE_PATHS:
            return      # a live part's poll cut short by a navigation
        self.problems.append(f"request failed: {r.method} {r.url} {err}")

    def on_response(self, r):
        if self.same_origin(r.url) and r.status >= 400:
            self.problems.append(f"HTTP {r.status}: {r.request.method} {r.url}")

    def take(self):
        p, self.problems = self.problems, []
        return p


def page_clean(watch, name):
    p = watch.take()
    return check(f"{name}: no console error, page error, failed same-origin request or CSP violation", not p, p[:5])


def nav(page, label):
    """Open a page from the sidebar (desktop) as a person would."""
    with page.expect_navigation():
        page.locator("nav#sidebar-nav").get_by_role("link", name=label, exact=True).click()


def wait_idle(ctx, base, timeout=600):
    """Wait until no job is in flight. Reads the brain's own API with the signed-in session; used only for waiting."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        r = ctx.request.get(base + "/api/v1/runs")
        if r.ok and not (r.json().get("queue") or {}).get("busy"):
            return True
        time.sleep(2)
    return False


def job_state_in_page(page, job_id, timeout):
    """Read a job's state from the Runs page's live table, without reloading, until it ends or time runs out."""
    deadline = time.time() + timeout
    state = None
    while time.time() < deadline:
        row = page.locator("#jobs-live tbody tr").filter(has=page.locator("code", has_text=job_id))
        if row.count():
            state = row.first.locator(".state").inner_text().strip()
            if state in ("done", "failed", "rejected", "interrupted"):
                return state
        time.sleep(3)
    return state


def track_navigations(page):
    navs = []
    page.on("framenavigated", lambda f: navs.append(f.url) if f == page.main_frame else None)
    page.evaluate("() => { window.__momusNoReload = 'still here'; }")
    return navs


def survived(page, navs):
    marker = page.evaluate("() => window.__momusNoReload || null")
    return marker == "still here" and not navs, f"marker={marker!r} navigations={navs}"


def queue_job(page, ctx, base, label):
    nav(page, "Runs")
    check(f"browser 3 no job in flight before '{label}'", wait_idle(ctx, base))
    nav(page, "Runs")       # the queue card is drawn with the page; open it again now that nothing is in flight
    btn = page.get_by_role("button", name=label, exact=True)
    check(f"browser 3 the Runs page offers '{label}'", btn.is_enabled())
    with page.expect_navigation():
        btn.click()
    q = urllib.parse.parse_qs(urllib.parse.urlsplit(page.url).query)
    job = (q.get("job") or [None])[0]
    check(f"browser 3 '{label}' queued a job ({job})", job, page.url)
    return job


def flows(page, ctx, base, token, watch):
    found = {}

    # 1. first account
    page.goto(base + "/bootstrap")
    check("browser 1 the first-run page opens", page.get_by_role("heading", name="First run: create the admin account").is_visible())
    page.get_by_label("Bootstrap token").fill(token)
    page.get_by_label("Username").fill(USER)
    page.get_by_label(re.compile(r"^Password \(at least")).fill(PASSWORD)
    page.get_by_label("Password again").fill(PASSWORD)
    page.get_by_label("I will only scan systems I explicitly own.").check()
    with page.expect_navigation():
        page.get_by_role("button", name="Create the admin account").click()
    check("browser 1 creating the admin lands signed in on the Scope page",
          urllib.parse.urlsplit(page.url).path == "/scope" and page.locator(".account-name").inner_text() == USER, page.url)
    page_clean(watch, "browser 1 first run")

    # 2. scope: the lab targets, then a domain whose DNS proof record must appear without a reload
    form = page.locator('form[action="/scope/domains"]')
    live = page.locator("#scope-domains-live")
    for t in TARGETS:
        form.get_by_label("Domain", exact=True).fill(t)
        form.get_by_label("Kind").select_option("lab")
        form.get_by_role("checkbox").check()
        with page.expect_navigation():
            form.get_by_role("button", name="Add", exact=True).click()
        check(f"browser 2 lab target {t} added with the ownership statement",
              live.locator("code", has_text=t).first.is_visible() and not page.locator(".flash.err").count(),
              page.locator(".flash").all_inner_texts())
    check("browser 2 no job in flight before adding a domain", wait_idle(ctx, base))
    form.get_by_label("Domain", exact=True).fill(PROOF_DOMAIN)
    form.get_by_label("Kind").select_option("domain")
    form.get_by_role("checkbox").check()
    with page.expect_navigation():
        form.get_by_role("button", name="Add", exact=True).click()
    check(f"browser 2 domain {PROOF_DOMAIN} added with the ownership statement",
          live.locator("code", has_text=PROOF_DOMAIN).first.is_visible() and not page.locator(".flash.err").count(),
          page.locator(".flash").all_inner_texts())
    waiting = live.get_attribute("hx-get") == "/scope/live" and not live.locator("dl.facts").count()
    check("browser 2 right after the add, the Scope page waits for the record and polls for it (so the next check is not vacuous)",
          waiting, live.inner_text()[:300])
    navs = track_navigations(page)
    try:
        live.locator("dl.facts").wait_for(state="visible", timeout=300_000)
        facts = live.locator("dl.facts").evaluate(
            "dl => Object.fromEntries([...dl.querySelectorAll('dt')].map(dt => [dt.textContent.trim(), "
            "dt.nextElementSibling.querySelector('code').textContent.trim()]))")
    except PWTimeout:
        facts = None
    still, why = survived(page, navs)
    ok = (facts and facts.get("Type") == "TXT" and facts.get("Name") == f"_scan-verify.{PROOF_DOMAIN}"
          and facts.get("Value", "").startswith("scan-verify="))
    check("browser 2 the domain's DNS proof record (Type, Name, Value) appears in the page without a reload or a navigation",
          ok and still, f"record={facts} {why}" if facts else f"no record in the page after 300s; {why}")
    page_clean(watch, "browser 2 scope")

    # 3. runs: inventory, approval, full run
    inv = queue_job(page, ctx, base, "Queue an inventory run")
    status = page.locator(".flash[role=status]").filter(has_text="A job is in progress")
    cls = status.first.get_attribute("class") if status.count() else ""
    check("browser 3 the in-progress status line is shown in the neutral style, not the error style",
          status.count() == 1 and status.first.is_visible() and "info" in cls.split() and "err" not in cls.split(), cls)
    navs = track_navigations(page)
    st = job_state_in_page(page, inv, 900) if inv else None
    still, why = survived(page, navs)
    check("browser 3 the inventory job reaches done in the Runs page without a reload", st == "done" and still, f"state={st} {why}")
    page_clean(watch, "browser 3 runs (inventory)")

    nav(page, "Scope")
    item = page.locator("li").filter(has=page.locator("code", has_text=inv or "-"))
    with page.expect_navigation():
        item.get_by_role("button", name="Approve after review").click()
    check("browser 3 the inventory is approved", "(approved)" in item.first.inner_text() and not page.locator(".flash.err").count(),
          page.locator(".flash").all_inner_texts())
    approved = page.locator("section.card").filter(has=page.get_by_role("heading", name="Approved hosts (port scans allowed)"))
    approved.get_by_label("Add", exact=True).fill("target.demo.test")
    with page.expect_navigation():
        approved.get_by_role("button", name="Add", exact=True).click()
    check("browser 3 the lab target is approved for port scans",
          approved.locator("code", has_text="target.demo.test").first.is_visible() and not page.locator(".flash.err").count(),
          page.locator(".flash").all_inner_texts())
    profile = page.locator('form[action="/scope/profile"]').filter(has=page.get_by_label("Rate"))
    profile.get_by_label("Rate").select_option("fast")
    with page.expect_navigation():
        profile.get_by_role("button", name="Save").click()
    check("browser 3 the rate profile is set to fast", page.get_by_label("Rate").input_value() == "fast")
    page_clean(watch, "browser 3 scope (approval)")

    full = queue_job(page, ctx, base, "Queue a full run")
    t0 = time.time()
    st = job_state_in_page(page, full, 2400) if full else None
    check(f"browser 3 the full job reaches done in the Runs page ({int(time.time() - t0)}s)", st == "done", st)
    page_clean(watch, "browser 3 runs (full)")

    # 4. assets
    nav(page, "Assets")
    link = page.locator("main table a").filter(has_text="target.demo.test")
    check("browser 4 the Assets table lists the lab host", link.count() >= 1)
    if link.count():
        with page.expect_navigation():
            link.first.click()
        found["asset"] = urllib.parse.urlsplit(page.url).path
        check("browser 4 the asset's own page opens", page.locator("main h1").inner_text().strip() == "target.demo.test", page.url)
    page_clean(watch, "browser 4 assets")

    # 5. findings
    nav(page, "Findings")
    links = page.locator('main table a[href^="/findings/"]')
    check("browser 5 the findings list shows findings", links.count() >= 1, links.count())
    if links.count():
        pick = page.locator("main table tr").filter(has_text="generic-env").locator('a[href^="/findings/"]')
        with page.expect_navigation():
            (pick.first if pick.count() else links.first).click()
        found["finding"] = urllib.parse.urlsplit(page.url).path
        section = page.locator("section").filter(has=page.get_by_role("heading", name="Stored evidence"))
        evidence = section.locator("pre").inner_text().strip() if section.count() else ""
        check("browser 5 the finding's page shows its stored evidence", page.locator("main h1").is_visible() and evidence
              and evidence != "-", evidence[:200] or page.url)
    page_clean(watch, "browser 5 findings")
    return found


def csp_self_test(page, watch, base):
    """Prove the CSP listener works: an inline style the page adds must be blocked and reported."""
    page.goto(base + "/login")
    watch.take()
    page.evaluate("() => { const s = document.createElement('style'); s.textContent = 'body{}'; document.head.appendChild(s); }")
    page.wait_for_timeout(500)
    p = watch.take()
    check("browser 0 the test's CSP listener reports a violation (an inline style added to the page is blocked)",
          any(x.startswith("CSP violation: style-src") for x in p), p)
    wide = page.evaluate("() => { const d = document.createElement('div'); d.style.width = '3000px'; d.style.height = '1px';"
                         " document.body.appendChild(d); const r = document.documentElement.scrollWidth >"
                         " document.documentElement.clientWidth; d.remove(); return r; }")
    check("browser 0 the sideways-scroll check detects a page wider than the window (a 3000px element added to it)", wide)


def sweep(browser, base, state, found, shots):
    paths = {"asset": found.get("asset"), "finding": found.get("finding")}
    backgrounds = {}
    for width_name, (w, h) in WIDTHS.items():
        for theme in THEMES:
            ctx = browser.new_context(viewport={"width": w, "height": h}, color_scheme=theme, storage_state=state)
            watch = Watch(ctx, base)
            page = ctx.new_page()
            page.set_default_timeout(15_000)
            for key, path, in_sidebar in PAGES:
                name = f"sweep {key} {width_name} {theme}"
                path = paths.get(key) if path.startswith("{") else path
                if not path:
                    check(f"{name}: page found in the flows", False)
                    continue
                resp = page.goto(base + path)
                page.wait_for_load_state("load")
                page.wait_for_timeout(300)
                if key == "overview" and width_name == "desktop":
                    backgrounds[theme] = page.evaluate("() => getComputedStyle(document.body).backgroundColor")
                    if theme == "light":
                        links = page.locator("nav#sidebar-nav a.nav-link").evaluate_all("as => as.map(a => a.getAttribute('href'))")
                        want = [p for _, p, s in PAGES if s]
                        check("sweep the page table lists every sidebar page, in order", links == want, f"sidebar={links}")
                heading = page.locator("main h1").first
                menu_ok, menu_detail = True, ""
                if width_name == "narrow":
                    mnav = page.get_by_role("navigation", name="Mobile menu")
                    hidden_before = not mnav.is_visible()
                    page.locator("details.mobile-menu > summary").click()
                    menu_ok = hidden_before and mnav.is_visible() and mnav.get_by_role("link", name="Findings").is_visible()
                    menu_detail = f"hidden before click: {hidden_before}"
                    page.locator("details.mobile-menu > summary").click()
                else:
                    menu_ok = page.locator("nav#sidebar-nav").is_visible()
                    menu_detail = "sidebar navigation not visible"
                problems = watch.take()
                check(f"{name}: loads (HTTP {resp.status if resp else '-'}), heading visible, "
                      f"{'menu control opens the navigation' if width_name == 'narrow' else 'sidebar visible'}, "
                      f"no console/page error, failed request or CSP violation",
                      resp and resp.status == 200 and heading.is_visible() and menu_ok and not problems,
                      problems[:5] or (menu_detail if not menu_ok else f"heading visible: {heading.is_visible()}"))
                sw, cw = page.evaluate("() => [document.documentElement.scrollWidth, document.documentElement.clientWidth]")
                over = f"scrollWidth {sw} > clientWidth {cw}"
                label = f"{name}: the document does not scroll horizontally"
                if (key, width_name) in KNOWN_LAYOUT_FAILURES:
                    expected_failure(label, sw <= cw, KNOWN_LAYOUT_FAILURES[(key, width_name)], over)
                else:
                    check(label, sw <= cw, over)
                if shots:
                    page.screenshot(path=os.path.join(shots, f"{key}-{width_name}-{theme}.png"), full_page=True)
            ctx.close()
    check("sweep light and dark themes really differ (the page background changes with the color scheme)",
          backgrounds.get("light") and backgrounds.get("dark") and backgrounds["light"] != backgrounds["dark"], backgrounds)


def sign_out(page, base, watch):
    with page.expect_navigation():
        page.get_by_role("button", name="Sign out").click()
    check("browser 6 signing out lands on the sign-in page", urllib.parse.urlsplit(page.url).path == "/login", page.url)
    page.goto(base + "/findings")
    check("browser 6 a protected page then redirects to sign-in",
          urllib.parse.urlsplit(page.url).path == "/login" and page.get_by_role("heading", name="Sign in").is_visible(), page.url)
    page_clean(watch, "browser 6 sign out")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", required=True)
    ap.add_argument("--shots", default="")
    a = ap.parse_args()
    base = a.base.rstrip("/")
    token = os.environ.get("BOOTSTRAP_TOKEN", "")
    if a.shots:
        os.makedirs(a.shots, exist_ok=True)
    with sync_playwright() as p:
        # A person reaches the brain at http://localhost or over HTTPS, both trustworthy origins. The test reaches it
        # at http://brain:8080 on the internal network, so Chromium is told to treat that one origin the same way;
        # otherwise it logs a console error about the Cross-Origin-Opener-Policy header on every page.
        browser = p.chromium.launch(args=[f"--unsafely-treat-insecure-origin-as-secure={base}"])
        ctx = browser.new_context(viewport={"width": 1440, "height": 900}, color_scheme="light")
        watch = Watch(ctx, base)
        page = ctx.new_page()
        page.set_default_timeout(15_000)
        try:
            csp_self_test(page, watch, base)
            found = flows(page, ctx, base, token, watch)
            sweep(browser, base, ctx.storage_state(), found, a.shots)
            sign_out(page, base, watch)
        except Exception as e:      # a step that cannot go on is a failure with its reason, not a traceback
            check(f"browser the run stopped at {page.url}", False, f"{type(e).__name__}: {e}")
        browser.close()
    print(f"driver: {sum(results)} passed, {len(results) - sum(results)} failed, {len(xfails)} expected failures", flush=True)
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
