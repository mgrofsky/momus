#!/usr/bin/env python3
"""browser_driver.py - drives the lab brain in Chromium for tests/e2e/run_browser.sh, by clicking and typing in the
pages as a person would. Runs inside the test-only browser container (tests/browser/Dockerfile), which joins only the
lab brain's internal network and opens http://brain:8080. Playwright sync API only. Prints PASS/FAIL lines in the
form of tests/e2e/ui_driver.py; exit 1 if any FAIL.

  browser_driver.py --base http://brain:8080 [--shots DIR]   (BOOTSTRAP_TOKEN in the environment)

Every page the test opens, in the flows and in the sweep, is watched for console errors, uncaught exceptions, failed
or 4xx/5xx same-origin requests, and content-security-policy violations. The one request failure allowed is an
aborted request for a live part (/runs/live, /scope/live, /analyst/live, /activity/live, a job's /runs/<id>/live) when
the page navigates away mid-poll.

The live run view (the job page during the full run) is watched in its own tab: its lanes must change without a reload
and end done or skipped, each lane has an aria-hidden SVG figure, the figures move (and do not with reduced motion,
asked by the browser or by the page's "Reduce motion" button, which is kept across a reload), and with JavaScript off
the same lanes and states are in the table.
The activity strip (every signed-in page) is watched during the full run on Overview and Findings (motion and reduced
motion) and on Scope with text typed into the add-domain field: its status words change without a reload, unchanged
polls answer 204, its figure slot is never empty and the page below it never moves, and when the job ends Findings
swaps in its new findings once with no navigation while Scope keeps the typed text and offers a Reload link. A page
whose session cookie is gone moves itself to the sign-in page at its next poll. With answers served by the test, a job
followed straight away by another fetches the page's data once per job, and a hidden page's strip sends no poll.
Two-step sign-in: a second account sets TOTP up from the key the page shows (the test computes each code from it),
keeps its backup codes, signs out, and signs in with the password and a code; the enrolment page, the backup codes
page and the code step are checked and photographed at both widths in both themes.
After the inventory, the Scope page's "Hosts waiting for approval" card lists both lab targets, each with its own
Approve button, and Findings says why it is empty, at both widths in both themes. The test approves target.demo.test
with its Approve button and leaves notice.demo.test waiting. After the full run, its job page and its Jobs row say how
many hosts were scanned and that one waits for approval, the waiting part linked to the Scope page's waiting card.
"""
import argparse
import base64
import hashlib
import hmac
import json
import struct
import os
import re
import sys
import time
import urllib.parse

from playwright.sync_api import TimeoutError as PWTimeout
from playwright.sync_api import sync_playwright

results = []
USER = "browser-admin"
PASSWORD = "browser lab password 1"
TOTP_USER = "browser-totp"
TOTP_PASSWORD = "browser lab password 2"
TARGETS = ("target.demo.test", "notice.demo.test")
PROOF_DOMAIN = "proof.example.test"
BRIEF_DOMAIN_REFUSED = "Choose all domains or one verified domain from the list."     # brain/app/analyst/scoping.py E_DOMAIN
LIVE_PATHS = ("/runs/live", "/scope/live", "/analyst/live", "/activity/live")
JOB_LIVE_RE = re.compile(r"/runs/[a-z0-9][a-z0-9-]{0,62}[a-z0-9]/live")

# The sweep: every page in the sidebar (the /docs pages among them), one asset page, one job page, one finding
# page, and the findings list filtered by confidence. To cover a new page, add one line. "sidebar" marks the pages
# that must match the sidebar's links exactly.
PAGES = [
    # key,                 path,                    sidebar
    ("overview",           "/",                     True),
    ("findings",           "/findings",             True),
    ("assets",             "/assets",               True),
    ("candidates",         "/candidates",           True),
    ("domains",            "/domains",              True),
    ("runs",               "/runs",                 True),
    ("scope",              "/scope",                True),
    ("schedules",          "/schedules",            True),
    ("version-watch",      "/version-watch",        True),
    ("analyst",            "/analyst",              True),
    ("settings",           "/settings",             True),
    ("audit",              "/audit",                True),
    ("asset",              "{asset}",               False),
    ("job",                "{job}",                 False),
    ("job-inventory",      "{inventory}",           False),     # the live view of an inventory: active lanes skipped
    ("finding",            "{finding}",             False),
    ("docs-data-flows",    "/docs/data-flows",      True),
    ("docs-version-watch", "/docs/version-watch",   True),
    ("docs-analyst",       "/docs/analyst",         True),
    ("docs-likelihood",    "/docs/likelihood-and-impact", True),
    ("findings-confirmed", "/findings?state=open&confidence=confirmed", False),   # the confidence filter
]
WIDTHS = {"desktop": (1440, 900), "narrow": (390, 844)}
THEMES = ("light", "dark")

# The design system's checks (type scale, controls, sticky table headers, one-line identifiers, contrast) run on these
# pages at both widths in both themes.
LAYOUT_PAGES = ("assets", "scope", "runs")
# Detail pages hold the full value: no table cell on them is clipped (long values wrap), while identifiers and dates
# still stay on one line. List pages clip long values with an ellipsis.
DETAIL_PAGES = ("asset", "finding", "job", "job-inventory", "version-watch-detail", "version-watch-nvd", "asset-lookups",
                "lookups-version")
# The documentation pages (docs/*.md rendered by the brain): type scale and contrast, the "On this page" list, and on
# the data flows page the diagram.
DOC_PAGES = ("docs-data-flows", "docs-version-watch", "docs-analyst", "docs-likelihood")
FONT_SIZES = (28, 20, 15, 13, 12, 11)
FONT_WEIGHTS = ("400", "600")
# table columns whose cells hold a host name, a job or run id, an address or a date: they must stay on one line
ONE_LINE_HEADERS = r"^(host|job|run|addresses|addresses now|name|queued|ended|started|finished|when|date|cve|published)$"

CSP_LISTENER = """
document.addEventListener('securitypolicyviolation', (e) => {
  try { window.__momusCspViolation(e.violatedDirective + ' blocked ' + (e.blockedURI || '(inline)') + ' at ' +
                                   (e.sourceFile || document.location.pathname) + ':' + e.lineNumber); } catch (_) {}
});
"""

# In-page helpers for the design-system checks. Each returns a short list of problems (empty when the page passes).
TEXT_JS = """
([sizes, weights]) => {
  const out = [];
  const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (walk.nextNode()) {
    const n = walk.currentNode, el = n.parentElement;
    if (!el || !n.textContent.trim() || !el.getClientRects().length) continue;
    const cs = getComputedStyle(el);
    if (cs.visibility === 'hidden' || el.closest('svg, option, script, style')) continue;
    const size = parseFloat(cs.fontSize), weight = cs.fontWeight;
    if (!sizes.includes(size) || !weights.includes(weight))
      out.push(el.tagName.toLowerCase() + '.' + el.className + ' ' + size + 'px/' + weight + ' "' + n.textContent.trim().slice(0, 30) + '"');
  }
  return [...new Set(out)].slice(0, 8);
}
"""

CONTRAST_JS = """
() => {
  const rgb = (s) => { const m = s.match(/rgba?\\(([^)]+)\\)/); if (!m) return null;
    const p = m[1].split(/[ ,\\/]+/).filter(Boolean).map(Number); return [p[0], p[1], p[2], p.length > 3 ? p[3] : 1]; };
  const lum = (c) => { const f = (v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); };
    return 0.2126 * f(c[0]) + 0.7152 * f(c[1]) + 0.0722 * f(c[2]); };
  const blend = (top, under) => [0, 1, 2].map(i => top[i] * top[3] + under[i] * (1 - top[3])).concat([1]);
  const background = (el) => {
    const layers = [];
    for (let e = el; e; e = e.parentElement) { const b = rgb(getComputedStyle(e).backgroundColor); if (b && b[3] > 0) { layers.push(b); if (b[3] >= 1) break; } }
    let c = layers.length && layers[layers.length - 1][3] >= 1 ? layers.pop() : rgb(getComputedStyle(document.documentElement).backgroundColor) || [255, 255, 255, 1];
    if (c[3] < 1) c = blend(c, [255, 255, 255, 1]);
    while (layers.length) c = blend(layers.pop(), c);
    return c;
  };
  const out = []; let checked = 0;
  const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (walk.nextNode()) {
    const n = walk.currentNode, el = n.parentElement;
    if (!el || !n.textContent.trim() || !el.getClientRects().length || el.closest('svg, option, [disabled]')) continue;
    const bg = background(el), fg = blend(rgb(getComputedStyle(el).color), bg);
    const a = lum(fg), b = lum(bg), ratio = (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
    checked++;
    if (ratio < 4.5) out.push(ratio.toFixed(2) + ' ' + el.tagName.toLowerCase() + '.' + el.className + ' "' + n.textContent.trim().slice(0, 30) + '"');
  }
  return {checked, problems: [...new Set(out)].slice(0, 8)};
}
"""

CONTROLS_JS = """
() => {
  const sel = 'main input:not([type=checkbox]):not([type=hidden]), main select, main textarea, main button:not(.small):not(.link)';
  const seen = {};
  for (const el of document.querySelectorAll(sel)) {
    if (!el.getClientRects().length) continue;
    const cs = getComputedStyle(el), k = 'min-height ' + cs.minHeight + ', radius ' + cs.borderTopLeftRadius + ', font ' + cs.fontSize;
    (seen[k] = seen[k] || []).push(el.tagName.toLowerCase() + (el.name ? '[' + el.name + ']' : '') + (el.textContent.trim() ? ' "' + el.textContent.trim().slice(0, 20) + '"' : ''));
  }
  return seen;
}
"""

ONE_LINE_JS = """
(pattern) => {
  const re = new RegExp(pattern, 'i'), out = []; let checked = 0;
  for (const table of document.querySelectorAll('main table')) {
    const cols = [...table.querySelectorAll('thead th')].map((th, i) => re.test(th.textContent.trim()) ? i : -1).filter(i => i >= 0);
    for (const tr of table.querySelectorAll('tbody tr')) {
      for (const i of cols) {
        const td = tr.children[i];
        if (!td || !td.getClientRects().length || !td.textContent.trim()) continue;
        // the height of the cell's own text (a Range over its contents), not of the cell: a taller neighbour sets
        // the row's height
        const lh = parseFloat(getComputedStyle(td).lineHeight), range = document.createRange();
        range.selectNodeContents(td);
        const h = range.getBoundingClientRect().height;
        checked++;
        if (h > lh * 1.5) out.push(td.textContent.trim().slice(0, 40) + ' is ' + Math.round(h) + 'px tall, line ' + Math.round(lh) + 'px');
      }
    }
  }
  // every date written anywhere in the page (YYYY-MM-DD HH:MM UTC) stays on one line
  const dre = /\\d{4}-\\d{2}-\\d{2}\\s\\d{2}:\\d{2}\\sUTC/g;
  const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (walk.nextNode()) {
    const n = walk.currentNode;
    if (!n.parentElement || !n.parentElement.getClientRects().length) continue;
    for (const m of n.textContent.matchAll(dre)) {
      const r = document.createRange(); r.setStart(n, m.index); r.setEnd(n, m.index + m[0].length);
      const tops = new Set([...r.getClientRects()].map(x => Math.round(x.top)));
      checked++;
      if (tops.size > 1) out.push('date "' + m[0] + '" breaks across ' + tops.size + ' lines');
    }
  }
  return {checked, problems: out.slice(0, 6)};
}
"""

CLIPPED_JS = """
() => {
  const out = []; let checked = 0;
  for (const td of document.querySelectorAll('main td')) {
    if (!td.getClientRects().length) continue;
    checked++;
    const cs = getComputedStyle(td);
    if (cs.textOverflow === 'ellipsis' || td.scrollWidth > td.clientWidth + 1)
      out.push(td.textContent.trim().slice(0, 40) + ' (scrollWidth ' + td.scrollWidth + ' > ' + td.clientWidth + ', text-overflow ' + cs.textOverflow + ')');
  }
  return {checked, problems: out.slice(0, 6)};
}
"""

STICKY_JS = """
() => {
  const wrap = [...document.querySelectorAll('main .scroll')].find(w => w.querySelector('thead th') && w.getClientRects().length);
  if (!wrap) return {error: 'no table wrapper on the page'};
  const before = wrap.style.maxHeight;
  wrap.style.maxHeight = '56px';               // CSSOM, allowed by the policy: makes the wrapper scroll with few rows
  wrap.scrollTop = 40;
  const th = wrap.querySelector('thead th');
  const r = {scrolled: wrap.scrollTop, headerTop: Math.round(th.getBoundingClientRect().top), wrapTop: Math.round(wrap.getBoundingClientRect().top),
             position: getComputedStyle(th).position};
  wrap.scrollTop = 0; wrap.style.maxHeight = before;
  return r;
}
"""


def layout_checks(page, name, width_name):
    """The design system on one page: type scale, control sizes, sticky table header (desktop), identifiers on one
    line, and contrast of every visible text against its background."""
    bad = page.evaluate(TEXT_JS, [list(FONT_SIZES), list(FONT_WEIGHTS)])
    check(f"{name}: every visible text is at one of the six type sizes and weight 400 or 600", not bad, bad)
    seen = page.evaluate(CONTROLS_JS)
    check(f"{name}: every visible input, select and button in the main column has one min-height, radius and font size ({len(seen)} kind)",
          len(seen) == 1, seen)
    lines = page.evaluate(ONE_LINE_JS, ONE_LINE_HEADERS)
    check(f"{name}: no host, id, address or date cell is taller than one line, and no date anywhere breaks ({lines['checked']} checked)",
          lines["checked"] > 0 and not lines["problems"], lines["problems"] or "no such cell found")
    con = page.evaluate(CONTRAST_JS)
    check(f"{name}: all visible text has a contrast of at least 4.5:1 against its background ({con['checked']} texts)",
          con["checked"] > 0 and not con["problems"], con["problems"])
    if width_name == "desktop":
        st = page.evaluate(STICKY_JS)
        ok = not st.get("error") and st["scrolled"] > 0 and st["position"] == "sticky" and abs(st["headerTop"] - st["wrapTop"]) <= 2
        check(f"{name}: the table header stays in view when its wrapper is scrolled (sticky)", ok, st)



def detail_checks(page, name):
    """A detail page shows every value in full: no clipped cell; identifiers and dates on one line."""
    clipped = page.evaluate(CLIPPED_JS)
    check(f"{name}: no table cell on this detail page is clipped (long values wrap) ({clipped['checked']} cells)",
          not clipped["problems"], clipped["problems"])
    lines = page.evaluate(ONE_LINE_JS, ONE_LINE_HEADERS)
    check(f"{name}: identifiers and dates stay on one line ({lines['checked']} checked)",
          lines["checked"] > 0 and not lines["problems"], lines["problems"] or "nothing checked")


DIAGRAM_JS = """() => { const i = document.querySelector('.diagram img'); if (!i) return null;
  const r = i.getBoundingClientRect();
  return {complete: i.complete, natural: i.naturalWidth, width: r.width, height: r.height, src: i.currentSrc}; }"""
TOC_JS = """(id) => { const h = document.getElementById(id); if (!h) return null;
  const top = h.getBoundingClientRect().top;
  const atEnd = Math.ceil(window.scrollY + window.innerHeight) >= document.documentElement.scrollHeight - 1;
  return {top: top, scrollY: window.scrollY, atEnd: atEnd, hash: location.hash, inner: window.innerHeight}; }"""


def doc_checks(page, name, key, theme):
    """A documentation page: type scale and contrast; on the data flows page, the diagram is shown at a real size and
    the export loaded matches the color scheme; an "On this page" link moves the page to its heading."""
    bad = page.evaluate(TEXT_JS, [list(FONT_SIZES), list(FONT_WEIGHTS)])
    check(f"{name}: every visible text is at one of the six type sizes and weight 400 or 600", not bad, bad)
    con = page.evaluate(CONTRAST_JS)
    check(f"{name}: all visible text has a contrast of at least 4.5:1 against its background ({con['checked']} texts)",
          con["checked"] > 0 and not con["problems"], con["problems"])
    if key == "docs-data-flows":
        try:
            page.wait_for_function("() => { const i = document.querySelector('.diagram img'); return i && i.complete && i.naturalWidth > 0; }",
                                   timeout=10_000)
        except PWTimeout:
            pass
        d = page.evaluate(DIAGRAM_JS) or {}
        want = "/docs/diagrams/momus-dataflow.svg" if theme == "dark" else "/docs/diagrams/momus-dataflow-light.svg"
        check(f"{name}: the data flow diagram is loaded and shown at a non-zero size",
              d.get("complete") and d.get("natural", 0) > 0 and d.get("width", 0) > 0 and d.get("height", 0) > 0, d)
        check(f"{name}: the diagram file loaded is the {theme} export (currentSrc)",
              urllib.parse.urlsplit(d.get("src") or "").path == want, d.get("src"))
    links = page.locator("nav.doc-toc a")
    n = links.count()
    if not n:
        check(f"{name}: the page has an \"On this page\" list", False)
        return
    link = links.nth(n // 2)
    frag = (link.get_attribute("href") or "").lstrip("#")
    link.click()
    page.wait_for_timeout(200)
    t = page.evaluate(TOC_JS, frag) or {}
    ok = (t.get("hash") == "#" + frag and t.get("scrollY", 0) > 0 and t.get("top") is not None
          and -2 <= t["top"] <= (t["inner"] if t.get("atEnd") else 80))
    check(f"{name}: the \"On this page\" link to #{frag} moves the page to its heading", ok, t)
    page.evaluate("() => window.scrollTo(0, 0)")


REASONS_JS = """() => {
  const dd = (label) => { const dt = [...document.querySelectorAll('main dl.facts dt')].find(e => e.textContent.trim() === label);
    return dt ? dt.nextElementSibling : null; };
  const part = (label) => { const d = dd(label); if (!d) return null;
    const items = [...d.querySelectorAll('ul.reasons li')];
    const firstSignal = items.findIndex(li => !li.querySelector('.tag.decides'));
    const lastDecides = items.map(li => !!li.querySelector('.tag.decides')).lastIndexOf(true);
    return {text: d.textContent.replace(/\\s+/g, ' ').trim().slice(0, 80), items: items.length,
            decides: items.filter(li => li.querySelector('.tag.decides')).length,
            orderOk: firstSignal === -1 || lastDecides < firstSignal}; };
  return {likelihood: part('Likelihood'), impact: part('Impact'), confidence: part('Confidence'),
          internet: (document.querySelector('main') || document.body).textContent.includes('reached it from the internet'),
          badge: (document.querySelector('main dl.facts .tag[class*="conf-"]') || {}).textContent || null}; }"""
LIST_JS = """() => ({header: [...document.querySelectorAll('main thead th')].some(th => th.textContent.trim() === 'Likelihood · impact'),
  rows: document.querySelectorAll('main tbody tr').length,
  badges: [...document.querySelectorAll('main tbody .tag[class*="conf-"]')].map(t => t.textContent.trim()),
  labels: [...document.querySelectorAll('main tbody tr')].map(tr => tr.children[2] ? tr.children[2].textContent.replace(/\\s+/g, ' ').trim() : ''),
  select: !!document.querySelector('main select[name="confidence"]')})"""
LEVEL_RE = re.compile(r"^(Very low|Low|Medium|High|Very high) \([1-5] of 5\)")


def reason_checks(page, name, key):
    """The finding page shows likelihood and impact in words with their reasons, deciding ones first and marked, and
    the confidence; the findings list shows the two labels and a confidence badge, and the filter keeps only its rows."""
    if key == "finding":
        r = page.evaluate(REASONS_JS)
        ok = all(r.get(k) and r[k]["items"] > 0 and r[k]["decides"] >= 1 and r[k]["orderOk"] for k in ("likelihood", "impact", "confidence"))
        check(f"{name}: likelihood, impact and confidence each list their reasons, the deciding ones first and marked", ok, r)
        check(f"{name}: likelihood and impact read as a label and \"N of 5\", and a confidence badge is shown",
              all(r.get(k) and LEVEL_RE.match(r[k]["text"]) for k in ("likelihood", "impact")) and r.get("badge") in ("confirmed", "likely", "possible"), r)
        check(f"{name}: a lab finding does not say the scanner reached it from the internet", r.get("internet") is False, r)
    elif key in ("findings", "findings-confirmed"):
        r = page.evaluate(LIST_JS)
        labels_ok = r["rows"] > 0 and all(re.fullmatch(r"(Very low|Low|Medium|High|Very high) · (Very low|Low|Medium|High|Very high)( (confirmed|likely|possible))?", x) for x in r["labels"])
        check(f"{name}: the list has the likelihood and impact column with two labels and a confidence badge per row (never clipped), and the confidence filter",
              r["header"] and labels_ok and len(r["badges"]) == r["rows"] and r["select"], r)
        if key == "findings-confirmed":
            check(f"{name}: the confidence filter keeps only confirmed findings", r["rows"] > 0 and set(r["badges"]) == {"confirmed"}, r["badges"])


def outside_click_stays(page):
    """A click on the page heading, outside every table, must not navigate (a stretched link that escaped its row
    would take it)."""
    before = page.url
    page.locator("main h1").first.click()
    page.wait_for_timeout(300)
    return page.url == before


def row_click_checks(page, base, name, key, found):
    """A click on a non-link cell opens the row's page; a click outside the table does nothing."""
    want = found.get("asset") if key == "assets" else found.get("job")
    check(f"{name}: a click outside the table does not navigate", outside_click_stays(page), page.url)
    row = page.locator("main table tbody tr.row-link").filter(has=page.locator(f'a.row-open[href="{want}"]'))
    if not row.count():
        check(f"{name}: a click on a non-link cell opens the row's page", False, f"no row linking {want}")
        return
    row.first.locator("td").nth(1).scroll_into_view_if_needed()
    click_cell(page, row.first.locator("td").nth(1))
    check(f"{name}: a click on a non-link cell opens the row's page", urllib.parse.urlsplit(page.url).path == want, page.url)
    page.goto(base + ("/assets" if key == "assets" else "/runs"))


def filter_checks(page, base, name):
    form = page.locator('form[action="/assets"]')
    form.get_by_label("Host contains").fill("target.demo")
    with page.expect_navigation():
        form.get_by_role("button", name="Filter").click()
    rows = page.locator("main table tbody tr")
    kept = rows.count() == 1 and "target.demo.test" in rows.first.inner_text() and form.is_visible()
    form.get_by_label("Host contains").fill("zzz-no-such-host")
    with page.expect_navigation():
        form.get_by_role("button", name="Filter").click()
    empty = page.locator("main p.empty")
    none = not page.locator("main table").count() and empty.count() == 1 and empty.inner_text().strip() == "No host matches the filter."
    check(f"{name}: the filter row keeps the matching row, stays in place, and shows the one-sentence empty state for no match",
          kept and none and form.is_visible(), page.url)
    page.goto(base + "/assets")


def webkit_rows(p, base, state, found):
    """The stretched row link in WebKit too (Safari's engine), whose handling of a positioned table row differs
    historically: a non-link cell opens the row's page, and a click outside the table does nothing."""
    try:
        wk = p.webkit.launch()
    except Exception as e:                   # the browser image ships WebKit; say so plainly if it does not
        check("webkit the engine starts", False, f"{type(e).__name__}: {e}")
        return
    ctx = wk.new_context(viewport={"width": 1440, "height": 900}, storage_state=state)
    page = ctx.new_page()
    page.set_default_timeout(15_000)
    for key, path in (("assets", "/assets"), ("runs", "/runs")):
        page.goto(base + path)
        row_click_checks(page, base, f"webkit {key} desktop", key, found)
    ctx.close()
    wk.close()


def check(name, ok, detail=""):
    results.append(bool(ok))
    print(f"{'PASS' if ok else 'FAIL'} {name}" + ("" if ok or not detail else f"  [{str(detail)[:400]}]"), flush=True)
    return ok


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
        path = urllib.parse.urlsplit(r.url).path
        if "ERR_ABORTED" in err and (path in LIVE_PATHS or JOB_LIVE_RE.fullmatch(path)):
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


ICON_LINKS = ("/static/favicon.svg", "/static/favicon-32.png", "/static/apple-touch-icon.png")
ICON_TYPES = {"/static/favicon.svg": ("image/svg+xml",), "/static/favicon-32.png": ("image/png",),
              "/static/apple-touch-icon.png": ("image/png",), "/favicon.ico": ("image/x-icon", "image/vnd.microsoft.icon")}


def favicon_checks(page, base, name, shots=""):
    """The page's icon links point at the three files; each, and /favicon.ico, answers 200 with its type and a body."""
    hrefs = page.eval_on_selector_all('head link[rel="icon"], head link[rel="apple-touch-icon"]',
                                      "els => els.map(e => new URL(e.href).pathname)")
    check(f"{name} favicon: the head links the SVG icon, the 32 px PNG and the touch icon", sorted(hrefs) == sorted(ICON_LINKS), hrefs)
    bad = []
    for path, types in ICON_TYPES.items():
        r = page.request.get(base + path, max_redirects=0)
        ctype = (r.headers.get("content-type") or "").split(";")[0].strip()
        if r.status != 200 or ctype not in types or not r.body():
            bad.append((path, r.status, ctype))
    check(f"{name} favicon: each icon file and /favicon.ico answers 200 with its type and a body", not bad, bad)
    if shots:
        # a picture for a person to look at: the icon at 16 and 32 px on light and dark backgrounds, drawn in a separate
        # browser context (no page of the brain, so none of its checks apply) from the bytes the brain served
        import base64
        data = {src: base64.b64encode(page.request.get(base + src).body()).decode()
                for src in ("/static/favicon.svg", "/static/favicon-32.png")}
        kinds = {"/static/favicon.svg": "image/svg+xml", "/static/favicon-32.png": "image/png"}
        cells = "".join(f'<div style="background:{bg};padding:12px;display:inline-block">'
                        + "".join(f'<img src="data:{kinds[src]};base64,{b64}" width="{n}" height="{n}" style="margin:6px">'
                                  for src, b64 in data.items() for n in (16, 32)) + "</div>"
                        for bg in ("#ffffff", "#f1f3f4", "#202124", "#000000"))
        other = page.context.browser.new_context(viewport={"width": 600, "height": 120})
        sp = other.new_page()
        sp.set_content(f"<body style='margin:0'>{cells}</body>")
        sp.wait_for_load_state("load")
        sp.screenshot(path=os.path.join(shots, "favicon-16-32-light-dark.png"), full_page=True)
        other.close()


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


def click_cell(page, cell):
    """Click the middle of a table cell with the mouse, as a person would. A plain locator click refuses, because the
    row's stretched link lies over the cell: that link is what is meant to receive the click."""
    box = cell.bounding_box()
    with page.expect_navigation():
        page.mouse.click(box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)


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


LANES_JS = """() => [...document.querySelectorAll('#job-live tr.lane')].map(r =>
  [r.cells[0].innerText.trim(), r.querySelector('.lane-state').innerText.trim()])"""
FIGS_JS = """() => [...document.querySelectorAll('#job-live tr.lane .lane-fig, .now-fig, #job-live .lane-packets')].map(slot => {
  const svg = slot.querySelector('svg');
  return svg ? [svg.getAttribute('aria-hidden'), svg.getAttribute('focusable'),
                [...svg.querySelectorAll('[transform], circle')].map(g => (g.getAttribute('transform') || '') + '@' +
                  (g.getAttribute('cx') || '')).join('|')] : null; })"""
# the "now" panel: [its text, rendered height of its figure (0 when absent)], and the smallest lane figure height
PANEL_JS = """() => { const p = document.querySelector('.now-panel'); const f = document.querySelector('.now-fig svg');
  const lanes = [...document.querySelectorAll('#job-live .lane-fig svg')].map(s => s.getBoundingClientRect().height);
  const box = document.querySelector('.now-fig');
  return [p ? p.innerText.trim() : '', f ? f.getBoundingClientRect().height : 0,
          lanes.length ? Math.min(...lanes) : 0, box ? box.getBoundingClientRect().height : -1]; }"""


def still_figures(page, tries=6):
    """Two samples of every figure's transforms, 900 ms apart, while the lane states stay the same: (moved, detail)."""
    for _ in range(tries):
        a_l, a_f = page.evaluate(LANES_JS), page.evaluate(FIGS_JS)
        page.wait_for_timeout(900)
        b_l, b_f = page.evaluate(LANES_JS), page.evaluate(FIGS_JS)
        if a_l == b_l and a_f and None not in a_f:
            return a_f != b_f, f"{a_f[:3]} / {b_f[:3]}"
    return None, "the lanes kept changing between samples"


# No flicker. Installed before any page script in the watcher contexts only. From the window's load event on
# (live.js has drawn by then, and the first poll is 2 s away) it looks at the job page on every DOM mutation and on
# every animation frame: a lane, the running lane's packets or the "now" panel without its SVG figure is an empty slot;
# the lanes table's width and height and each lane row's height are recorded per view of the lanes (the Phase, State,
# Tool, Progress and Started texts: what a poll may legitimately change; the ticking Duration is left out). Every poll
# of the lanes is recorded as [HTTP status, whether the lane states changed]. On the Runs page it counts the Jobs
# list's polls.
FLICKER_JS = r"""
(() => {
  const W = window.__flick = { obs: 0, empty: 0, by: { frame: [0, 0], mutation: [0, 0] }, notes: [], geo: {}, polls: [] };
  const lanes = () => [...document.querySelectorAll('#job-live tr.lane')];
  const states = () => lanes().map(r => r.getAttribute('data-state')).join(',');
  const view = () => lanes().map(r => [...r.cells].slice(0, 5).map(c => c.innerText.trim()).join('|')).join('\n');
  const half = (v) => Math.round(v * 2) / 2;
  function look(kind) {
    const live = document.getElementById('job-live');
    if (!live) return;
    W.obs++;
    W.by[kind][0]++;
    const miss = [];
    for (const r of lanes()) {
      if (!r.querySelector('.lane-fig svg')) miss.push('lane ' + r.getAttribute('data-key'));
      if (r.getAttribute('data-state') === 'running' && !r.querySelector('.lane-packets svg')) miss.push('packets ' + r.getAttribute('data-key'));
    }
    if (!document.querySelector('.now-fig svg')) miss.push('now panel');
    if (miss.length) {
      W.empty++;
      W.by[kind][1]++;
      if (W.notes.length < 4) W.notes.push(kind + ': ' + miss.slice(0, 3).join(', '));
    }
    const t = live.querySelector('table.lanes');
    if (!t) return;
    const b = t.getBoundingClientRect();
    const g = [half(b.width), half(b.height)].concat(lanes().map(r => half(r.getBoundingClientRect().height))).join(',');
    const m = W.geo[view()] || (W.geo[view()] = {});
    m[g] = (m[g] || 0) + 1;
  }
  function frame() { look('frame'); requestAnimationFrame(frame); }
  window.addEventListener('load', () => {
    if (/^\/runs\/[a-z0-9][a-z0-9-]*[a-z0-9]$/.test(location.pathname)) {
      new MutationObserver(() => look('mutation')).observe(document.body, { subtree: true, childList: true, characterData: true });
      requestAnimationFrame(frame);
    }
    // htmx:beforeOnLoad fires on the polled element before any swap (htmx:afterRequest fires after it, on the old,
    // detached element, so it never reaches the body when the part was replaced)
    document.body.addEventListener('htmx:beforeOnLoad', (e) => {
      const elt = e.detail.elt;
      if (!elt || (elt.id !== 'job-live' && elt.id !== 'jobs-live')) return;
      const status = e.detail.xhr ? e.detail.xhr.status : 0;
      const id = elt.id, was = states();
      window.setTimeout(() => W.polls.push([id, status, id === 'job-live' && was !== states()]), 100);
    });
  });
})();
"""


def flicker_watch(browser, base, state, jid):
    """Open the watcher tabs while the full job is queued: the job page at desktop width (motion on, the 'Reduce motion'
    button focused), the job page with reduced motion, and the Runs page at narrow width with its Jobs table scrolled
    sideways and the job's link focused. They collect on their own while the rest of the test runs (no waiting here);
    flicker_results reads them at the end."""
    tabs = {}
    for name, opts, url in (("motion", {"viewport": {"width": 1440, "height": 900}}, f"/runs/{jid}"),
                            ("reduced", {"viewport": {"width": 1440, "height": 900}, "reduced_motion": "reduce"}, f"/runs/{jid}"),
                            ("runs", {"viewport": {"width": WIDTHS["narrow"][0], "height": WIDTHS["narrow"][1]}}, "/runs")):
        c = browser.new_context(storage_state=state, **opts)
        c.add_init_script(FLICKER_JS)
        w = Watch(c, base)
        p = c.new_page()
        p.set_default_timeout(15_000)
        p.goto(base + url)
        p.wait_for_load_state("load")
        tabs[name] = (c, w, p)
    p = tabs["motion"][2]
    p.locator(".live-motion").focus()
    tabs["motion_focus"] = p.evaluate("() => [document.activeElement === document.querySelector('.live-motion'), window.__flick.polls.length]")
    p = tabs["runs"][2]
    tabs["runs_set"] = p.evaluate("""(jid) => {
      const box = document.querySelector('#jobs-live .scroll'), link = document.querySelector('#jobs-live a.row-open[href="/runs/' + jid + '"]');
      if (!box || !link) return [null, null, false, 0, 'no Jobs table or no link for the job'];
      const room = box.scrollWidth - box.clientWidth;
      box.scrollLeft = Math.floor(room / 2);
      link.focus({ preventScroll: true });
      return [box.scrollLeft, room, document.activeElement === link, window.__flick.polls.length, ''];
    }""", jid)
    return tabs


def flicker_results(tabs, jid):
    """The no-flicker checks, read from the watcher tabs once the full job is final."""
    c, w, p = tabs["motion"]
    f = p.evaluate("() => window.__flick")
    polls = [x for x in f["polls"] if x[0] == "job-live"]
    n204 = [x for x in polls if x[1] == 204 and not x[2]]
    n200 = [x for x in polls if x[1] == 200 and x[2]]
    counts = f"{len(polls)} polls: {sum(1 for x in polls if x[1] == 204)} answered 204, {sum(1 for x in polls if x[1] == 200)} answered 200"
    check(f"browser 3f the job page was watched across at least five polls of its lanes while the job ran ({len(polls)})",
          len(polls) >= 5, counts)
    check("browser 3f no observation (on every DOM mutation and every frame) finds a lane, the running lane's packets or the "
          "now panel without its figure", f["obs"] > 0 and f["empty"] == 0,
          f"{f['empty']} of {f['obs']} observations had an empty slot (frames {f['by']['frame'][1]} of {f['by']['frame'][0]}, "
          f"mutations {f['by']['mutation'][1]} of {f['by']['mutation'][0]}); first: {f['notes']}")
    moved, row_d, box_d = 0, 0.0, 0.0
    for sizes in f["geo"].values():
        if len(sizes) > 1:
            moved += 1
            cols = list(zip(*[[float(v) for v in k.split(",")] for k in sizes]))
            box_d = max([box_d] + [max(c) - min(c) for c in cols[:2]])
            row_d = max([row_d] + [max(c) - min(c) for c in cols[2:]])
    check("browser 3f the lanes table's box and each lane row's height do not change while the lane states and counters "
          "stay the same", f["geo"] and moved == 0,
          f"{moved} of {len(f['geo'])} lane views changed size between observations; largest row-height change {row_d:g}px, "
          f"largest table width/height change {box_d:g}px")
    check("browser 3f a poll that finds nothing changed answers 204 and swaps nothing", n204, counts)
    check("browser 3f a poll after a phase change answers 200 and swaps in the new lanes", n200, counts)
    focus, at = tabs["motion_focus"]
    now = p.evaluate("() => [document.activeElement === document.querySelector('.live-motion'), window.__flick.polls.length]")
    check(f"browser 3f the focused 'Reduce motion' button keeps focus across the polls ({now[1] - at})",
          focus and now[0] and now[1] - at >= 2, f"focused at start {focus}, still focused {now[0]}")
    page_clean(w, "browser 3f job page watcher (motion)")
    c.close()

    c, w, p = tabs["reduced"]
    f = p.evaluate("() => window.__flick")
    polls = [x for x in f["polls"] if x[0] == "job-live"]
    check(f"browser 3f with reduced motion no observation finds a lane or the now panel without its figure ({len(polls)} polls)",
          len(polls) >= 5 and f["obs"] > 0 and f["empty"] == 0,
          f"{f['empty']} of {f['obs']} observations had an empty slot; first: {f['notes']}")
    page_clean(w, "browser 3f job page watcher (reduced motion)")
    c.close()

    c, w, p = tabs["runs"]
    left, room, focused, at, why = tabs["runs_set"]
    now = p.evaluate("""(jid) => {
      const box = document.querySelector('#jobs-live .scroll') || document.querySelector('.scroll');
      const a = document.activeElement;
      return [box ? box.scrollLeft : null, window.__flick.polls.filter(x => x[0] === 'jobs-live').length,
              Boolean(a && a.matches && a.matches('a.row-open[href="/runs/' + jid + '"]')),
              window.__flick.polls.filter(x => x[0] === 'jobs-live').map(x => x[1]).join(' ')]; }""", jid)
    polls = now[1] - at
    check(f"browser 3f the Runs page's Jobs table, scrolled sideways at narrow width, keeps its scroll position across the polls ({polls})",
          not why and room and room > 0 and left and left > 0 and now[0] == left and polls >= 2,
          f"{why}scrollLeft {left} of {room} before, {now[0]} after; poll statuses {now[3]}")
    check(f"browser 3f a focused job link in the Jobs table keeps focus across the polls ({polls})",
          focused and now[2] and polls >= 2, f"focused at start {focused}, still focused {now[2]}")
    page_clean(w, "browser 3f Runs page watcher (narrow)")
    c.close()


# The activity strip. Installed before any page script in the strip watcher contexts. From the window's load
# event on it looks at the strip on every DOM mutation and every animation frame: while the strip names a job, a figure
# slot without its SVG is an empty slot, and the top of <main> (the page below the strip) is recorded, which must keep
# one value. Every distinct status sentence is recorded in order, and every poll of the strip as [HTTP status, the job
# it names afterwards].
STRIP_JS = r"""
(() => {
  const W = window.__strip = { obs: 0, empty: 0, notes: [], tops: {}, texts: [], polls: [] };
  function look(kind) {
    const bar = document.getElementById('activity');
    const part = document.getElementById('activity-live');
    if (!bar || !part || !part.hasAttribute('data-job')) return;
    W.obs++;
    if (!bar.querySelector('.activity-fig svg')) {
      W.empty++;
      if (W.notes.length < 4) W.notes.push(kind + ': ' + (part.getAttribute('data-status') || ''));
    }
    const main = document.getElementById('main-content');
    if (main) {
      const top = Math.round((main.getBoundingClientRect().top + window.scrollY) * 2) / 2;
      W.tops[top] = (W.tops[top] || 0) + 1;
    }
    const s = document.getElementById('activity-status');
    const t = s ? s.textContent : '';
    if (t && W.texts[W.texts.length - 1] !== t) W.texts.push(t);
  }
  function frame() { look('frame'); requestAnimationFrame(frame); }
  window.addEventListener('load', () => {
    new MutationObserver(() => look('mutation')).observe(document.body, { subtree: true, childList: true, characterData: true, attributes: true });
    requestAnimationFrame(frame);
    document.body.addEventListener('htmx:beforeOnLoad', (e) => {
      const elt = e.detail.elt;
      if (!elt || elt.id !== 'activity-live') return;
      const status = e.detail.xhr ? e.detail.xhr.status : 0;
      window.setTimeout(() => {
        const p = document.getElementById('activity-live');
        W.polls.push([status, p ? p.getAttribute('data-job') || '' : '', p ? p.getAttribute('data-ended') || '' : '']);
      }, 100);
    });
  });
})();
"""
STRIP_FIG_JS = """() => { const svg = document.querySelector('#activity .activity-fig svg');
  return svg ? [...svg.querySelectorAll('[transform]')].map(g => g.getAttribute('transform')).join('|') : null; }"""
STRIP_BOX_JS = """() => { const bar = document.getElementById('activity'), h1 = document.querySelector('main h1'),
  top = document.querySelector('header.topbar'), fig = document.querySelector('#activity .activity-fig svg');
  const b = bar ? bar.getBoundingClientRect() : null;
  return { status: (document.getElementById('activity-status') || {}).textContent || '', height: b ? b.height : 0,
           h1: h1 ? h1.getBoundingClientRect().top - top.getBoundingClientRect().bottom : null,
           fig: fig ? fig.getBoundingClientRect().height : 0, text: bar ? bar.innerText.replace(/\\s+/g, ' ').trim() : '' }; }"""
FINDING_LINKS_JS = "() => document.querySelectorAll('main a[href^=\"/findings/\"]').length"


def strip_watch(browser, base, state):
    """Open the strip watcher tabs while the full job is queued: Overview and Findings at desktop width, Findings with
    reduced motion, and Scope with text typed into the add-domain field (focus left in it)."""
    tabs = {}
    for name, opts, url in (("overview", {}, "/"), ("findings", {}, "/findings"),
                            ("reduced", {"reduced_motion": "reduce"}, "/findings"), ("scope", {}, "/scope")):
        c = browser.new_context(storage_state=state, viewport={"width": 1440, "height": 900}, **opts)
        c.add_init_script(STRIP_JS)
        w = Watch(c, base)
        p = c.new_page()
        p.set_default_timeout(15_000)
        gets = []
        p.on("request", lambda r, gets=gets, path=url: gets.append(r.url) if urllib.parse.urlsplit(r.url).path == path
             and r.resource_type != "document" else None)
        p.goto(base + url)
        p.wait_for_load_state("load")
        navs = track_navigations(p)
        tabs[name] = (c, w, p, navs, gets)
    p = tabs["findings"][2]
    tabs["findings_before"] = p.evaluate(FINDING_LINKS_JS)
    p = tabs["scope"][2]
    field = p.locator('form[action="/scope/domains"]').get_by_label("Domain", exact=True)
    field.fill("typed.example.test")
    field.focus()
    return tabs


def strip_running(browser, base, state, jid, shots):
    """Mid-run: Overview and Findings at both widths in both themes show the strip naming the running phase, on one line
    on desktop and three on narrow, pushing the page title down by no more than its own height; and a page whose
    session cookie is gone moves itself to the sign-in page at the strip's next poll."""
    for key, path in (("overview", "/"), ("findings", "/findings")):
        for wname, (w, h) in WIDTHS.items():
            for theme in THEMES:
                sctx = browser.new_context(viewport={"width": w, "height": h}, color_scheme=theme, storage_state=state)
                swatch = Watch(sctx, base)
                sp = sctx.new_page()
                sp.goto(base + path)
                sp.wait_for_timeout(600)
                b = sp.evaluate(STRIP_BOX_JS)
                lines = 1 if wname == "desktop" else 3
                check(f"browser 3s strip on {key} while running, {wname} {theme}: it names the job and its phase in words "
                      f"({b['status']!r})", b["status"].startswith("Full run running") or b["status"].startswith("Full run queued"), b["text"])
                check(f"browser 3s strip on {key} while running, {wname} {theme}: {lines} line{'s' if lines > 1 else ''} high "
                      f"({b['height']:g}px), its figure drawn, the page title below it by no more than its height",
                      0 < b["height"] <= 18 * lines + 14 and b["fig"] >= 16 and b["h1"] is not None and b["h1"] <= b["height"] + 32,
                      b)
                sw, cw = sp.evaluate("() => [document.documentElement.scrollWidth, document.documentElement.clientWidth]")
                check(f"browser 3s strip on {key} while running, {wname} {theme}: no sideways scroll", sw <= cw, f"{sw} > {cw}")
                if shots:
                    sp.screenshot(path=os.path.join(shots, f"strip-running-{key}-{wname}-{theme}.png"), full_page=False)
                page_clean(swatch, f"browser 3s strip on {key} while running, {wname} {theme}")
                sctx.close()
    # no session: the strip's poll is answered 401 with HX-Redirect, and htmx moves the whole page to the sign-in page
    for path in ("/findings", f"/runs/{jid}"):
        octx = browser.new_context(viewport={"width": 1440, "height": 900}, storage_state=state)
        Watch(octx, base)           # the 401 that ends the session is expected here: this watch is not checked
        op = octx.new_page()
        op.goto(base + path)
        op.wait_for_load_state("load")
        octx.clear_cookies()
        try:
            op.wait_for_url(re.compile(r".*/login(\?.*)?$"), timeout=20_000)
        except PWTimeout:
            pass
        at = urllib.parse.urlsplit(op.url).path
        check(f"browser 3s with the session cookie gone, {path} moves itself to the sign-in page at its next poll (no sign-in "
              "form swapped into a part of the old page)", at == "/login" and op.locator("#activity").count() == 0
              and op.locator("form[action='/login']").count() == 1, op.url)
        octx.close()


def strip_results(tabs, shots):
    """The strip checks, read from the watcher tabs once the full job is final."""
    c, w, p, navs, gets = tabs["findings"]
    deadline = time.time() + 30
    while time.time() < deadline and p.evaluate(FINDING_LINKS_JS) == 0:
        p.wait_for_timeout(1000)
    after = p.evaluate(FINDING_LINKS_JS)
    still, why = survived(p, navs)
    check(f"browser 3s when the job ends, Findings shows the new findings without a reload ({tabs['findings_before']} "
          f"finding links before, {after} after)", tabs["findings_before"] == 0 and after > 0 and still, why)
    check(f"browser 3s exactly one page load happened on Findings: no navigation, and the page's data was fetched once ({len(gets)})",
          still and len(gets) == 1, f"{why} background GETs {gets}")
    for name in ("overview", "findings", "reduced"):
        c, w, p, navs, gets = tabs[name]
        deadline = time.time() + 15          # each tab learns of the end at its own next poll (every 4 s)
        while time.time() < deadline and p.evaluate("() => (window.__strip.texts.slice(-1)[0] || '')") != "Full run ended: done.":
            p.wait_for_timeout(500)
        f = p.evaluate("() => window.__strip")
        n204 = [x for x in f["polls"] if x[0] == 204]
        tops = f["tops"]
        check(f"browser 3s strip on {name}: its status words changed without a reload as the phases moved ({len(f['texts'])} "
              "distinct)", len(f["texts"]) >= 3 and survived(p, navs)[0], f["texts"][:6])
        check(f"browser 3s strip on {name}: the last words say the job ended ({f['texts'][-1:]})",
              f["texts"] and f["texts"][-1] == "Full run ended: done.",
              f"{f['texts'][-3:]} polls {f['polls'][-6:]} of {len(f['polls'])}")
        check(f"browser 3s strip on {name}: an unchanged poll answers 204 ({len(n204)} of {len(f['polls'])})", n204,
              [x[0] for x in f["polls"]][:30])
        check(f"browser 3s strip on {name}: no observation (every DOM mutation and frame) finds its figure slot empty",
              f["obs"] > 0 and f["empty"] == 0, f"{f['empty']} of {f['obs']}; first: {f['notes']}")
        check(f"browser 3s strip on {name}: the page below the strip never moved while the strip was shown",
              len(tops) == 1, tops)
        if name == "overview":
            ended = p.evaluate(STRIP_BOX_JS)
            check("browser 3s strip on overview after the end: it says the data below was refreshed, and offers no Reload link",
                  "refreshed to include its results" in ended["text"] and not p.locator("#activity-reload").is_visible(), ended["text"])
            if shots:       # after this tab's checks: a narrow viewport gives the strip its three-line height
                for wname, (wd, ht) in WIDTHS.items():
                    for theme in THEMES:
                        p.set_viewport_size({"width": wd, "height": ht})
                        p.emulate_media(color_scheme=theme)
                        p.wait_for_timeout(200)
                        p.screenshot(path=os.path.join(shots, f"strip-ended-overview-{wname}-{theme}.png"), full_page=False)
        page_clean(w, f"browser 3s strip watcher ({name})")
    c, w, p, navs, gets = tabs["findings"]
    if shots:       # after the checks above: a narrow viewport gives the strip its two-line height
        for wname, (wd, ht) in WIDTHS.items():
            for theme in THEMES:
                p.set_viewport_size({"width": wd, "height": ht})
                p.emulate_media(color_scheme=theme)
                p.wait_for_timeout(200)
                p.screenshot(path=os.path.join(shots, f"strip-ended-findings-{wname}-{theme}.png"), full_page=False)
        p.set_viewport_size({"width": 1440, "height": 900})
        p.emulate_media(color_scheme="light")
    c, w, p, navs, gets = tabs["reduced"]
    a = p.evaluate(STRIP_FIG_JS)
    check("browser 3s strip with reduced motion: its figure is drawn, still", a is not None)
    c, w, p, navs, gets = tabs["scope"]
    deadline = time.time() + 15
    while time.time() < deadline and p.locator("#activity-status").inner_text() != "Full run ended: done.":
        p.wait_for_timeout(500)
    still, why = survived(p, navs)
    field = p.locator('form[action="/scope/domains"]').get_by_label("Domain", exact=True)
    check("browser 3s on Scope, with text typed into the add-domain field, the job's end does not reload the page and the "
          "text is still there", still and field.input_value() == "typed.example.test" and not gets, f"{why} gets={gets}")
    check("browser 3s on Scope the strip says the job ended and offers a Reload link",
          p.locator("#activity-status").inner_text() == "Full run ended: done." and p.locator("#activity-reload").is_visible(),
          p.locator("#activity").inner_text())
    if shots:
        p.evaluate("() => window.scrollTo(0, 0)")
        p.screenshot(path=os.path.join(shots, "strip-ended-scope-desktop-light.png"), full_page=False)
    page_clean(w, "browser 3s strip watcher (scope)")
    for name in ("overview", "findings", "reduced", "scope"):
        tabs[name][0].close()


def strip_motion(tabs):
    """While the job runs: the strip's figure moves on Findings, and holds still with reduced motion."""
    out = []
    for name in ("findings", "reduced"):
        p = tabs[name][2]
        moved = None
        for _ in range(6):
            a = p.evaluate(STRIP_FIG_JS)
            p.wait_for_timeout(900)
            b = p.evaluate(STRIP_FIG_JS)
            if a is not None and b is not None and p.evaluate("() => document.getElementById('activity-live').getAttribute('data-pose')") == "running":
                moved = a != b
                break
        out.append(moved)
    check("browser 3s the strip's figure moves while the job runs", out[0] is True, out)
    check("browser 3s with reduced motion the strip's figure holds still", out[1] is False, out)


def stub_part(jid, ended):
    """A refreshed part of the strip as /activity/live sends it, for a scan job (served by the test, not the brain)."""
    return (f'<div id="activity-live" class="activity-live" hx-get="/activity/live?job={jid}" hx-trigger="every 1s" '
            f'hx-swap="outerHTML" data-job="{jid}" data-scan="yes" data-ended="{"yes" if ended else "no"}" '
            f'data-status="Full run {"ended: done" if ended else "running, between phases"}." data-kind="check" '
            f'data-pose="{"done" if ended else "running"}"><span class="activity-details"><span class="activity-note">'
            f'test</span></span><a class="activity-open" href="/runs/{jid}" id="activity-open">Open job</a></div>')


def strip_stubbed(browser, base, state):
    """With no job active, two pages whose strip polls are answered by the test: on a visible Findings page a scan job
    is followed straight away by a second one, which then ends (the page's data is fetched once for each job, never a
    third time, with no navigation); on a page whose document reports itself hidden, the strip sends no poll."""
    seq = [stub_part("stub-first", False), stub_part("stub-second", False), stub_part("stub-second", True)]
    vis = browser.new_context(storage_state=state, viewport={"width": 1440, "height": 900})
    vwatch = Watch(vis, base)
    vp = vis.new_page()
    served, gets = [], []

    def answer(route):
        body = seq[min(len(served), len(seq) - 1)]
        served.append(1)
        route.fulfill(status=200, content_type="text/html; charset=utf-8", body=body)
    vp.route(re.compile(r".*/activity/live.*"), answer)
    vp.on("request", lambda r: gets.append(r.url) if urllib.parse.urlsplit(r.url).path == "/findings"
          and r.resource_type != "document" else None)
    hid = browser.new_context(storage_state=state, viewport={"width": 1440, "height": 900})
    hid.add_init_script("Object.defineProperty(Document.prototype, 'hidden', { get: () => true });"
                        "Object.defineProperty(Document.prototype, 'visibilityState', { get: () => 'hidden' });")
    hwatch = Watch(hid, base)
    hp = hid.new_page()
    hidden_polls = []
    hp.on("request", lambda r: hidden_polls.append(r.url) if urllib.parse.urlsplit(r.url).path == "/activity/live" else None)
    vp.goto(base + "/findings")
    hp.goto(base + "/findings")
    navs = track_navigations(vp)
    vp.wait_for_timeout(29_000)          # the first poll comes 20 s after the load, then one a second
    still, why = survived(vp, navs)
    check(f"browser 3s a scan job followed straight away by another, which then ends: the page's data is fetched once per job "
          f"({len(gets)} fetches, {len(served)} polls) with no navigation", len(served) >= 5 and len(gets) == 2 and still,
          f"{why} {gets}")
    check(f"browser 3s a hidden page's strip sends no poll ({len(hidden_polls)} in 29 s)", not hidden_polls, hidden_polls[:3])
    page_clean(vwatch, "browser 3s strip, stubbed job change")
    page_clean(hwatch, "browser 3s strip, hidden page")
    vis.close()
    hid.close()


def live_checks(page, ctx, base, jid, watch, shots):
    """The live run view of the full job, while it runs and when it ends. page shows the Runs page after queueing."""
    status = page.locator(".flash[role=status]").filter(has_text="A job is in progress")
    check("browser 3l the Runs page's in-progress line links to the job's live page",
          status.locator(f'a[href="/runs/{jid}"]').count() == 1, status.all_inner_texts())
    browser = ctx.browser
    state = ctx.storage_state()
    tabs = flicker_watch(browser, base, state, jid)
    strips = strip_watch(browser, base, state)
    live = ctx.new_page()
    live.set_default_timeout(15_000)
    live.goto(f"{base}/runs/{jid}")
    navs = track_navigations(live)
    try:      # the scanner picks the job up within its poll interval; the lanes then appear without a reload
        live.wait_for_selector("#job-live tr.lane", timeout=60_000)
    except PWTimeout:
        pass
    first = live.evaluate(LANES_JS)
    check("browser 3l the live page lists the full job's lanes as soon as it opens", len(first) == 15, first)
    seen, motion_checked, mid, t0 = [first], False, False, time.time()
    while time.time() - t0 < 2400:
        if live.locator('#job-live[data-final="yes"]').count():
            break
        lanes = live.evaluate(LANES_JS)
        if lanes != seen[-1]:
            seen.append(lanes)
        running = [n for n, st in lanes if st == "running"]
        done = sum(1 for _, st in lanes if st == "done")
        if running and not motion_checked:
            motion_checked = True
            figs = live.evaluate(FIGS_JS)
            check("browser 3l every lane, the now panel and the packets have their figure: an SVG with aria-hidden=true and focusable=false",
                  figs and all(f and f[0] == "true" and f[1] == "false" for f in figs), figs)
            for _ in range(3):      # the panel and the lanes are read a moment apart: retry if a refresh fell between
                label = next((n for n, st in live.evaluate(LANES_JS) if st == "running"), "-")
                text, now_h, lane_h, _ = live.evaluate(PANEL_JS)
                if label in text:
                    break
                live.wait_for_timeout(700)
            check(f"browser 3l the now panel names the running phase ({label}) and its figure is at least 64 px tall (desktop)",
                  label in text and now_h >= 64, f"{text!r} figure {now_h}px")
            check("browser 3l the lane figures are at least 32 px tall on desktop", lane_h >= 32, f"{lane_h}px")
            moved, why = still_figures(live)
            check("browser 3l the figures move while the job runs", moved is True, why)
            strip_motion(strips)
            rctx = browser.new_context(viewport={"width": 1440, "height": 900}, reduced_motion="reduce", storage_state=state)
            rwatch = Watch(rctx, base)
            rp = rctx.new_page()
            rp.goto(f"{base}/runs/{jid}")
            rp.wait_for_timeout(500)
            r_moved, why = still_figures(rp)
            check("browser 3l with reduced motion the figures hold still (no animation loop)", r_moved is False, why)
            check("browser 3l with reduced motion the 'Reduce motion' button is pressed and disabled",
                  rp.locator(".live-motion").get_attribute("aria-pressed") == "true" and rp.locator(".live-motion").is_disabled())
            page_clean(rwatch, "browser 3l live page (reduced motion)")
            rctx.close()
        if running and done >= 5 and not mid:
            mid = True
            njs = browser.new_context(viewport={"width": 1440, "height": 900}, java_script_enabled=False, storage_state=state)
            np_ = njs.new_page()
            same = False
            for _ in range(4):
                np_.goto(f"{base}/runs/{jid}")
                nojs = np_.locator("#job-live tr.lane").evaluate_all(
                    "rs => rs.map(r => [r.cells[0].innerText.trim(), r.querySelector('.lane-state').innerText.trim()])")
                same = nojs == live.evaluate(LANES_JS)
                if same:
                    break
                live.wait_for_timeout(2500)
            check("browser 3l with JavaScript off the table shows the same lanes and states (mid-run)", same, nojs)
            check("browser 3l with JavaScript off the page offers a Reload link", np_.locator("noscript").count() == 1
                  and "Reload" in (np_.locator("noscript").first.inner_html() or ""))
            text, now_h, _, box_h = np_.evaluate(PANEL_JS)
            check("browser 3l with JavaScript off the now panel shows its text and no empty figure box",
                  text.startswith("Running:") and now_h == 0 and box_h == 0, f"{text!r} box {box_h}px")
            boxes = np_.evaluate("""() => [...document.querySelectorAll('#job-live .lane-fig, #job-live .lane-packets')]
              .map(s => { const b = s.getBoundingClientRect(); return b.width * b.height; }).filter(a => a > 0).length""")
            check("browser 3l with JavaScript off no lane shows an empty figure box (the slots are absent or zero-size)",
                  boxes == 0 and np_.locator("#job-live tr.lane").count() > 0, f"{boxes} slots with a size")
            njs.close()
            for wname, (w, h) in WIDTHS.items():
                for theme in THEMES:
                    sctx = browser.new_context(viewport={"width": w, "height": h}, color_scheme=theme, storage_state=state)
                    swatch = Watch(sctx, base)
                    sp = sctx.new_page()
                    sp.goto(f"{base}/runs/{jid}")
                    sp.wait_for_timeout(700)
                    text, now_h, _, _ = sp.evaluate(PANEL_JS)
                    check(f"browser 3l live page while running, {wname} {theme}: the now panel names the running phase and "
                          "its figure is at least 64 px tall", "Running:" in text and now_h >= 64, f"{text!r} figure {now_h}px")
                    sw, cw = sp.evaluate("() => [document.documentElement.scrollWidth, document.documentElement.clientWidth]")
                    check(f"browser 3l live page while running, {wname} {theme}: no sideways scroll", sw <= cw, f"{sw} > {cw}")
                    if shots:
                        sp.screenshot(path=os.path.join(shots, f"live-running-{wname}-{theme}.png"), full_page=True)
                    page_clean(swatch, f"browser 3l live page while running, {wname} {theme}")
                    sctx.close()
            strip_running(browser, base, state, jid, shots)
        live.wait_for_timeout(1500)
    end = live.evaluate(LANES_JS)
    if end != seen[-1]:
        seen.append(end)
    still, why = survived(live, navs)
    check(f"browser 3l the lane states changed without a reload ({len(seen)} distinct views)", len(seen) >= 4 and still, why)
    check("browser 3l at the end every lane says done or skipped", end and all(st in ("done", "skipped") for _, st in end), end)
    check("browser 3l once the job is final the lanes stop refreshing", live.locator("#job-live[hx-trigger]").count() == 0)
    check("browser 3l the status line says the job is done",
          live.locator("#live-status").inner_text().startswith("This job is done"), live.locator("#live-status").inner_text())
    njs = browser.new_context(viewport={"width": 1440, "height": 900}, java_script_enabled=False, storage_state=state)
    np_ = njs.new_page()
    np_.goto(f"{base}/runs/{jid}")
    nojs = np_.locator("#job-live tr.lane").evaluate_all(
        "rs => rs.map(r => [r.cells[0].innerText.trim(), r.querySelector('.lane-state').innerText.trim()])")
    check("browser 3l with JavaScript off the final table shows the same lanes and states", nojs == end, nojs)
    njs.close()
    btn = live.locator(".live-motion")
    btn.click()
    pressed = btn.get_attribute("aria-pressed")
    live.reload()
    check("browser 3l the 'Reduce motion' button is a real button, and its choice is kept across a reload",
          live.locator("button.live-motion").count() == 1 and pressed == "true"
          and live.locator(".live-motion").get_attribute("aria-pressed") == "true", pressed)
    live.locator(".live-motion").click()                  # back to the default for the rest of the test
    check("browser 3l pressing it again turns motion back on", live.locator(".live-motion").get_attribute("aria-pressed") == "false")
    page_clean(watch, "browser 3l live page")
    live.close()
    flicker_results(tabs, jid)
    strip_results(strips, shots)
    strip_stubbed(browser, base, state)


WAITING_NOTE = "These hosts got discovery and fingerprinting only."                      # scope.html, card id="waiting"
NO_AUTHORIZED_HOST = "No findings yet: no host is approved for port scans, TLS scans, and templates."   # findings.html
HOST_COUNTS_RE = re.compile(r"(\d+) host\(s\) scanned, (\d+) waiting for approval")   # live.HOSTS_SCANNED, HOSTS_WAITING


def waiting_row(page, host):
    """The row of the Scope page's "Hosts waiting for approval" card that names host."""
    return page.locator("section#waiting tbody tr").filter(has=page.locator("code", has_text=host))


def approve_waiting(page, host):
    """Approve one host with its own Approve button in the Scope page's waiting card; True when it worked."""
    row = waiting_row(page, host)
    if not row.count():
        return False
    with page.expect_navigation():
        row.first.get_by_role("button", name="Approve", exact=True).click()
    return not page.locator(".flash.err").count()


def waiting_card_checks(page, base, watch, shots):
    """After the inventory, before any host is approved: the Scope page's "Hosts waiting for approval" card lists every
    lab target with its own Approve button and the Approve all form, at both widths in both themes, and the Findings
    page says why it is empty, with a link to that card."""
    for wname, (w, h) in WIDTHS.items():
        for theme in THEMES:
            page.set_viewport_size({"width": w, "height": h})
            page.emulate_media(color_scheme=theme)
            page.goto(base + "/scope")
            card = page.locator("section#waiting")
            name = f"browser 3a waiting card after the inventory, {wname} {theme}"
            check(f"{name}: the card shows its heading and note",
                  card.count() == 1 and card.get_by_role("heading", name="Hosts waiting for approval").is_visible()
                  and WAITING_NOTE in card.inner_text(), card.inner_text()[:300] if card.count() else "no card")
            for t in TARGETS:
                row = waiting_row(page, t)
                check(f"{name}: {t} is listed with its own Approve button",
                      row.count() == 1 and row.get_by_role("button", name="Approve", exact=True).count() == 1,
                      card.inner_text()[:400] if card.count() else "no card")
            check(f"{name}: the Approve all form covers the listed hosts",
                  card.locator('form[action="/scope/unverified/approve-all"]').count() == 1
                  and card.get_by_role("button", name="Approve all").count() == 1)
            sw, cw = page.evaluate("() => [document.documentElement.scrollWidth, document.documentElement.clientWidth]")
            check(f"{name}: no sideways scroll", sw <= cw, f"{sw} > {cw}")
            if shots and card.count():
                card.scroll_into_view_if_needed()
                card.screenshot(path=os.path.join(shots, f"waiting-card-{wname}-{theme}.png"))
            page_clean(watch, name)
    page.set_viewport_size({"width": WIDTHS["desktop"][0], "height": WIDTHS["desktop"][1]})
    page.emulate_media(color_scheme="light")
    page.goto(base + "/findings")
    empty = page.locator("main p.no-authorized-host")
    check("browser 3a with no host approved, Findings says why it is empty and links to the waiting card",
          empty.count() == 1 and NO_AUTHORIZED_HOST in empty.inner_text()
          and empty.get_by_role("link", name="Scope page").get_attribute("href") == "/scope#waiting",
          empty.inner_text() if empty.count() else page.inner_text("main")[:300])
    page_clean(watch, "browser 3a findings before any approval")


def host_counts_checks(page, base, watch, shots, jid, waiting_host):
    """After the full run: its job page and its Jobs row on the Runs page say how many hosts were scanned and how many
    wait for approval; the waiting part links to the Scope page's waiting card, which lists waiting_host (the lab
    target no one approved). Checked at both widths in both themes."""
    views = (("job", f"/runs/{jid}", "#job-live p.host-counts"), ("runs", "/runs", None))
    for wname, (w, h) in WIDTHS.items():
        for theme in THEMES:
            page.set_viewport_size({"width": w, "height": h})
            page.emulate_media(color_scheme=theme)
            for key, path, sel in views:
                page.goto(base + path)
                name = f"browser 3h {key} page after the full run, {wname} {theme}"
                if key == "runs":
                    row = page.locator("#jobs-live tbody tr").filter(has=page.locator("code", has_text=jid)).first
                    target = row.locator(".host-counts")
                else:
                    target = page.locator(sel)
                text = target.first.inner_text() if target.count() else ""
                m = HOST_COUNTS_RE.search(text)
                link = target.first.locator('a[href="/scope#waiting"]') if target.count() else target
                check(f"{name}: the host line says at least one host scanned and one waiting for approval, the waiting part "
                      "linked to the Scope page's waiting card",
                      target.count() == 1 and m is not None and int(m.group(1)) >= 1 and m.group(2) == "1"
                      and link.count() == 1 and link.inner_text().strip() == "1 waiting for approval", text or "no host line")
                sw, cw = page.evaluate("() => [document.documentElement.scrollWidth, document.documentElement.clientWidth]")
                check(f"{name}: no sideways scroll", sw <= cw, f"{sw} > {cw}")
                if shots and (wname, theme) in (("desktop", "light"), ("narrow", "dark")) and target.count():
                    target.first.scroll_into_view_if_needed()
                    shot = target.first if key == "job" else page.locator("#jobs-live")
                    shot.screenshot(path=os.path.join(shots, f"host-counts-{key}-{wname}-{theme}.png"))
                page_clean(watch, name)
    page.set_viewport_size({"width": WIDTHS["desktop"][0], "height": WIDTHS["desktop"][1]})
    page.emulate_media(color_scheme="light")
    page.goto(base + f"/runs/{jid}")
    link = page.locator('#job-live p.host-counts a[href="/scope#waiting"]')
    links = link.count()          # counted on the job page, before the click leaves it
    if links:
        with page.expect_navigation():
            link.first.click()
    card = page.locator("section#waiting")
    check(f"browser 3h following the waiting link lands on the Scope page's waiting card, which lists {waiting_host}",
          links == 1 and urllib.parse.urlsplit(page.url).path == "/scope" and urllib.parse.urlsplit(page.url).fragment == "waiting"
          and waiting_row(page, waiting_host).count() == 1,
          f"{page.url} links={links} {card.first.inner_text()[:400] if card.count() else 'no card'}")
    page_clean(watch, "browser 3h scope after the full run")


def flows(page, ctx, base, token, watch, shots=""):
    found = {}

    # 1. first account
    page.goto(base + "/bootstrap")
    check("browser 1 the first-run page opens", page.get_by_role("heading", name="First run: create the admin account").is_visible())
    favicon_checks(page, base, "browser 1 first run (no session)")
    page.get_by_label("Bootstrap token").fill(token)
    page.get_by_label("Username").fill(USER)
    page.get_by_label(re.compile(r"^Password \(at least")).fill(PASSWORD)
    page.get_by_label("Password again").fill(PASSWORD)
    page.get_by_label("I will only scan systems I explicitly own.").check()
    with page.expect_navigation():
        page.get_by_role("button", name="Create the admin account").click()
    check("browser 1 creating the admin lands signed in on the Scope page",
          urllib.parse.urlsplit(page.url).path == "/scope" and page.locator(".account-name").inner_text() == USER, page.url)
    favicon_checks(page, base, "browser 1 signed in", shots)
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

    # 3. runs: inventory, approval of one lab target from the waiting card, full run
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

    waiting_card_checks(page, base, watch, shots)
    nav(page, "Scope")
    ok = approve_waiting(page, TARGETS[0])
    approved = page.locator("section.card").filter(has=page.get_by_role("heading", name="Approved hosts (port scans allowed)"))
    check(f"browser 3 the lab target {TARGETS[0]} is approved with its Approve button in the waiting card; {TARGETS[1]} still waits",
          ok and approved.locator("code", has_text=TARGETS[0]).first.is_visible() and not waiting_row(page, TARGETS[0]).count()
          and waiting_row(page, TARGETS[1]).count() == 1, page.locator(".flash").all_inner_texts())
    profile = page.locator('form[action="/scope/profile"]').filter(has=page.get_by_label("Rate"))
    profile.get_by_label("Rate").select_option("fast")
    with page.expect_navigation():
        profile.get_by_role("button", name="Save").click()
    check("browser 3 the rate profile is set to fast", page.get_by_label("Rate").input_value() == "fast")
    page_clean(watch, "browser 3 scope (approval)")

    found["inventory"] = f"/runs/{inv}" if inv else None
    full = queue_job(page, ctx, base, "Queue a full run")
    t0 = time.time()
    if full:
        live_checks(page, ctx, base, full, watch, shots)
    st = job_state_in_page(page, full, 2400) if full else None
    check(f"browser 3 the full job reaches done in the Runs page ({int(time.time() - t0)}s)", st == "done", st)
    page_clean(watch, "browser 3 runs (full)")
    if full and st == "done":
        host_counts_checks(page, base, watch, shots, full, TARGETS[1])

    # 3b. a Jobs row opens the job page: click a cell that is not a link (the job's type)
    nav(page, "Runs")
    row = page.locator("#jobs-live tbody tr").filter(has=page.locator("code", has_text=full or "-"))
    if row.count():
        click_cell(page, row.first.locator("td").nth(1))      # the job's type, not the link
        found["job"] = urllib.parse.urlsplit(page.url).path
    check("browser 3 clicking a non-link cell of a Jobs row opens that job's page",
          found.get("job") == f"/runs/{full}" and page.locator("main h1").inner_text().strip() == f"Job {full}", page.url)
    page_clean(watch, "browser 3 job page")

    # 4. assets
    nav(page, "Assets")
    link = page.locator("main table a").filter(has_text="target.demo.test")
    check("browser 4 the Assets table lists the lab host", link.count() >= 1)
    if link.count():
        page.get_by_role("button", name="Filter").focus()
        page.keyboard.press("Tab")
        focus = page.evaluate("() => { const a = document.activeElement; const cs = getComputedStyle(a);"
                              " return [a.className, cs.outlineStyle, cs.outlineWidth]; }")
        check("browser 4 keyboard focus lands on the row's link and shows the focus ring", focus == ["row-open", "solid", "2px"], focus)
        if shots:
            page.screenshot(path=os.path.join(shots, "assets-focus-desktop-light.png"))
        row = page.locator("main table tbody tr").filter(has=page.locator("a.row-open", has_text="target.demo.test"))
        click_cell(page, row.first.locator("td").nth(1))      # the class cell, not the link
        found["asset"] = urllib.parse.urlsplit(page.url).path
        check("browser 4 clicking a non-link cell of an Assets row opens the asset's own page",
              page.locator("main h1").inner_text().strip() == "target.demo.test", page.url)
    nav(page, "Assets")
    form = page.locator('form[action="/assets"]')
    form.get_by_label("Host contains").fill("target.demo")
    with page.expect_navigation():
        form.get_by_role("button", name="Filter").click()
    rows = page.locator("main table tbody tr")
    check("browser 4 the Assets filter keeps the lab host's row when part of its name is typed",
          rows.count() == 1 and "target.demo.test" in rows.first.inner_text(), page.url)
    form.get_by_label("Host contains").fill("zzz-no-such-host")
    with page.expect_navigation():
        form.get_by_role("button", name="Filter").click()
    empty = page.locator("main p.empty")
    check("browser 4 a filter that matches nothing shows the one-sentence empty state",
          not page.locator("main table").count() and empty.count() == 1 and empty.inner_text().strip() == "No host matches the filter.",
          empty.all_inner_texts())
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

    # 6. the analyst's Check connection on Settings, against the lab's mock provider (nothing leaves the brain)
    nav(page, "Settings")
    card = page.locator("section#analyst")
    check("browser 6 Settings shows that the analyst is ready, the provider table and the Check connection button",
          card.locator("#analyst-ready").inner_text().strip() == "yes" and card.locator("#analyst-providers").count() == 1
          and card.get_by_role("button", name="Check connection").is_visible(), card.inner_text()[:300])
    with page.expect_navigation():
        card.get_by_role("button", name="Check connection").click()
    line = page.locator("p.flash.ok")
    check("browser 6 Check connection reports the fixed result for the mock provider",
          line.count() == 1 and line.inner_text().strip() == "Check connection: the provider is reachable and the model is available.",
          page.locator("p.flash").all_inner_texts())
    with page.expect_navigation():
        page.locator("section#analyst").get_by_role("button", name="Check connection").click()
    line = page.locator("p.flash.err")
    check("browser 6 a second click within 10 seconds is refused with the fixed sentence",
          line.count() == 1 and line.inner_text().strip().startswith("A connection check ran less than 10 seconds ago."),
          page.locator("p.flash").all_inner_texts())
    page_clean(watch, "browser 6 check connection")

    # 7. the brief form's scope control on the Analyst page: all domains first, then each verified domain (in lab mode
    # the lab targets); a domain the server does not accept is refused with the one fixed sentence. The form is shown
    # once an admin has confirmed what the analyst sends, so the statement is confirmed first on Settings.
    consent = page.locator('form[action="/settings/analyst/consent"]')
    if consent.count():
        consent.get_by_role("checkbox").check()
        with page.expect_navigation():
            consent.get_by_role("button", name="Confirm").click()
    check("browser 7 an admin confirms on Settings what the analyst sends", page.locator("p.flash.ok").count() == 1
          or not consent.count(), page.locator("p.flash").all_inner_texts())
    nav(page, "Analyst")
    form = page.locator('form[action="/analyst/brief"]')
    pick = form.get_by_label("Domains")
    options = pick.locator("option").all_inner_texts() if pick.count() else []
    check("browser 7 the brief form offers All domains first, then each verified domain in name order",
          options == ["All domains"] + sorted(TARGETS) and pick.input_value() == "" and PROOF_DOMAIN not in options, options)
    pick.select_option(sorted(TARGETS)[0])
    with page.expect_navigation():
        form.get_by_role("button", name="Write a brief now").click()
    lines = [x.strip() for x in page.locator("p.flash").all_inner_texts()]
    check("browser 7 a brief for one listed domain is accepted by the server's domain check",
          lines and BRIEF_DOMAIN_REFUSED not in lines, lines)
    form = page.locator('form[action="/analyst/brief"]')
    form.locator('select[name="domain"] option').first.evaluate(f"o => {{ o.value = {json.dumps(PROOF_DOMAIN)}; }}")
    form.get_by_label("Domains").select_option(index=0)
    with page.expect_navigation():
        form.get_by_role("button", name="Write a brief now").click()
    lines = [x.strip() for x in page.locator("p.flash.err").all_inner_texts()]
    check("browser 7 a domain that is not verified is refused with the fixed sentence", lines == [BRIEF_DOMAIN_REFUSED], lines)
    page_clean(watch, "browser 7 brief scope")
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
    # the design-system detectors fire on a planted problem (so their passes are not vacuous)
    page.evaluate("() => { const p = document.createElement('p'); p.id = 'planted-size'; p.textContent = 'planted 17px text';"
                  " p.style.fontSize = '17px'; document.querySelector('main').appendChild(p);"
                  " const t = document.createElement('table'); t.id = 'planted-table';"
                  " t.innerHTML = '<thead><tr><th>Host</th></tr></thead><tbody><tr><td>planted host name that wraps 2026-01-01 00:00 UTC</td></tr></tbody>';"
                  " t.querySelector('td').style.width = '60px'; t.querySelector('td').style.whiteSpace = 'normal';"
                  " t.style.width = '80px'; t.style.tableLayout = 'fixed'; document.querySelector('main').appendChild(t); }")
    bad = page.evaluate(TEXT_JS, [list(FONT_SIZES), list(FONT_WEIGHTS)])
    check("browser 0 the type-scale check reports a planted 17px text", any("17px" in x for x in bad), bad)
    lines = page.evaluate(ONE_LINE_JS, ONE_LINE_HEADERS)
    check("browser 0 the one-line check reports a planted wrapped host cell and a wrapped date",
          any(x.startswith("planted host") for x in lines["problems"]) and any(x.startswith("date ") for x in lines["problems"]), lines)
    page.evaluate("() => { document.getElementById('planted-size').remove(); document.getElementById('planted-table').remove(); }")


def sweep(browser, base, state, found, shots, pages=None):
    paths = {"asset": found.get("asset"), "finding": found.get("finding"), "job": found.get("job"),
             "job-inventory": found.get("inventory")}
    backgrounds = {}
    for width_name, (w, h) in WIDTHS.items():
        for theme in THEMES:
            ctx = browser.new_context(viewport={"width": w, "height": h}, color_scheme=theme, storage_state=state)
            watch = Watch(ctx, base)
            page = ctx.new_page()
            page.set_default_timeout(15_000)
            for key, path, in_sidebar in (pages or PAGES):
                name = f"sweep {key} {width_name} {theme}"
                path = (paths.get(key) or found.get(path.strip("{}"))) if path.startswith("{") else path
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
                check(f"{name}: the document does not scroll horizontally", sw <= cw, over)
                if shots:
                    page.screenshot(path=os.path.join(shots, f"{key}-{width_name}-{theme}.png"), full_page=True)
                if key in LAYOUT_PAGES:
                    layout_checks(page, name, width_name)
                if key in DETAIL_PAGES:
                    detail_checks(page, name)
                if key in DOC_PAGES:
                    doc_checks(page, name, key, theme)
                if key in ("finding", "findings", "findings-confirmed"):
                    reason_checks(page, name, key)
                if key in ("assets", "runs"):
                    row_click_checks(page, base, name, key, found)
                if key == "assets":
                    filter_checks(page, base, name)
            ctx.close()
    if pages is None:
        check("sweep light and dark themes really differ (the page background changes with the color scheme)",
              backgrounds.get("light") and backgrounds.get("dark") and backgrounds["light"] != backgrounds["dark"], backgrounds)


def totp_code(key_b32, t):
    """RFC 6238 (SHA-1, 6 digits, 30 s) for the key the enrolment page shows."""
    key = base64.b32decode(key_b32 + "=" * (-len(key_b32) % 8))
    mac = hmac.new(key, struct.pack(">Q", int(t) // 30), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    return str((struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % 1_000_000).zfill(6)


def shoot_states(page, name, shots, label):
    """The current page at both widths in both themes: no horizontal scroll, no page problem; a screenshot each."""
    for width_name, (w, h) in WIDTHS.items():
        page.set_viewport_size({"width": w, "height": h})
        for theme in THEMES:
            page.emulate_media(color_scheme=theme)
            page.wait_for_timeout(200)
            sw, cw = page.evaluate("() => [document.documentElement.scrollWidth, document.documentElement.clientWidth]")
            check(f"{label} {width_name} {theme}: the document does not scroll horizontally", sw <= cw, f"{sw} > {cw}")
            if shots:
                page.screenshot(path=os.path.join(shots, f"{name}-{width_name}-{theme}.png"), full_page=True)
    page.set_viewport_size({"width": 1440, "height": 900})
    page.emulate_media(color_scheme="light")


def totp_flow(browser, base, page, shots):
    """Two-step sign-in end to end with a second account (the first keeps signing in with its password alone)."""
    page.goto(base + "/settings")
    page.get_by_label("Username").fill(TOTP_USER)
    page.locator("form[action='/settings/accounts']").get_by_label("Password").fill(TOTP_PASSWORD)
    with page.expect_navigation():
        page.get_by_role("button", name="Create account").click()
    ctx = browser.new_context(viewport={"width": 1440, "height": 900}, color_scheme="light")
    watch = Watch(ctx, base)
    p = ctx.new_page()
    p.set_default_timeout(15_000)
    try:
        p.goto(base + "/login")
        p.get_by_label("Username").fill(TOTP_USER)
        p.get_by_label("Password").fill(TOTP_PASSWORD)
        with p.expect_navigation():
            p.get_by_role("button", name="Sign in").click()
        check("browser 9 an account without TOTP signs in with its password alone", urllib.parse.urlsplit(p.url).path == "/", p.url)
        p.goto(base + "/settings")
        with p.expect_navigation():
            p.get_by_role("link", name="Set up two-step sign-in").click()
        p.get_by_label("Current password").fill(TOTP_PASSWORD)
        with p.expect_navigation():
            p.get_by_role("button", name="Start setup").click()
        key = p.locator("code.totp-key").inner_text().replace(" ", "")
        qr_ok = p.evaluate("() => { const i = document.querySelector('img.totp-qr'); return !!i && i.complete && i.naturalWidth > 0; }")
        check("browser 9 the enrolment page shows a 32-character key and the QR code image loads",
              re.fullmatch(r"[A-Z2-7]{32}", key) is not None and qr_ok, f"key length {len(key)}, qr loaded {qr_ok}")
        shoot_states(p, "totp-enrol", shots, "browser 9 enrolment page")
        p.get_by_label("Code from your app").fill(totp_code(key, time.time()))
        with p.expect_navigation():
            p.get_by_role("button", name="Turn two-step sign-in on").click()
        codes = p.locator("ol.backup-codes code").all_inner_texts()
        check("browser 9 a valid code turns TOTP on and the next page shows ten backup codes once",
              len(codes) == 10 and all(re.fullmatch(r"[0-9a-z]{5}-[0-9a-z]{5}", c) for c in codes), codes[:2])
        shoot_states(p, "totp-backup-codes", shots, "browser 9 backup codes page")
        p.goto(base + "/settings/totp")
        check("browser 9 the codes are not shown again", p.locator("ol.backup-codes").count() == 0
              and "10</strong> of 10" in p.content(), p.url)
        with p.expect_navigation():
            p.get_by_role("button", name="Sign out").click()
        p.get_by_label("Username").fill(TOTP_USER)
        p.get_by_label("Password").fill(TOTP_PASSWORD)
        with p.expect_navigation():
            p.get_by_role("button", name="Sign in").click()
        check("browser 9 the right password leads to the code step, not into the app",
              urllib.parse.urlsplit(p.url).path == "/login/code" and p.get_by_role("heading", name="Enter your code").is_visible(), p.url)
        shoot_states(p, "totp-code-step", shots, "browser 9 code step")
        # a wrong code from another browser (its 400 answer is expected, so that context is not watched)
        other = browser.new_context(viewport={"width": 1440, "height": 900})
        try:
            o = other.new_page()
            o.goto(base + "/login")
            o.get_by_label("Username").fill(TOTP_USER)
            o.get_by_label("Password").fill(TOTP_PASSWORD)
            with o.expect_navigation():
                o.get_by_role("button", name="Sign in").click()
            good = {totp_code(key, time.time() + d) for d in (-30, 0, 30, 60)}
            o.get_by_label("Code").fill(next(c for c in ("000000", "111111", "222222", "333333", "444444") if c not in good))
            with o.expect_navigation():
                o.get_by_role("button", name="Sign in").click()
            check("browser 9 a wrong code is refused", o.get_by_role("alert").count() == 1, o.url)
        finally:
            other.close()
        p.get_by_label("Code").fill(totp_code(key, time.time() + 30))      # the next step: the current one was used
        with p.expect_navigation():
            p.get_by_role("button", name="Sign in").click()
        check("browser 9 a code from the key signs in", urllib.parse.urlsplit(p.url).path == "/"
              and p.locator(".account-name").inner_text() == TOTP_USER, p.url)
        notice = p.locator("main p.flash.warn", has_text="failed code check(s)")
        check("browser 9 the first page after sign-in shows the failed code check since the previous sign-in",
              notice.count() == 1 and notice.inner_text().startswith("1 failed code check(s) for this account"), p.url)
        if shots:
            p.screenshot(path=os.path.join(shots, "totp-notice-desktop-light.png"), full_page=True)
        p.set_viewport_size({"width": 390, "height": 844})
        p.emulate_media(color_scheme="dark")
        if shots:
            p.screenshot(path=os.path.join(shots, "totp-notice-narrow-dark.png"), full_page=True)
        sw, cw = p.evaluate("() => [document.documentElement.scrollWidth, document.documentElement.clientWidth]")
        check("browser 9 the notice at narrow width: the document does not scroll horizontally", sw <= cw, f"{sw} > {cw}")
        p.set_viewport_size({"width": 1440, "height": 900})
        p.emulate_media(color_scheme="light")
        p.reload()
        check("browser 9 the notice is shown once", p.locator("main p.flash.warn", has_text="failed code check(s)").count() == 0, p.url)
        page_clean(watch, "browser 9 two-step sign-in")
    finally:
        ctx.close()


def sign_out(page, base, watch):
    with page.expect_navigation():
        page.get_by_role("button", name="Sign out").click()
    check("browser 6 signing out lands on the sign-in page", urllib.parse.urlsplit(page.url).path == "/login", page.url)
    page.goto(base + "/findings")
    check("browser 6 a protected page then redirects to sign-in",
          urllib.parse.urlsplit(page.url).path == "/login" and page.get_by_role("heading", name="Sign in").is_visible(), page.url)
    page_clean(watch, "browser 6 sign out")


# ---------------------------------------------------------------- vulnerability lookups (NVD), run by run_browser.sh
# The lab brain runs with MOMUS_NVD_LOOKUPS=1 (tests/e2e/compose.browser-e2e.yaml) and has no route off the machine,
# so a lookup fails ("NVD could not be reached"). Pass "confirm" confirms the statement, defines a watch for the demo
# target's PHP and runs it, and checks the failed state in words; the runner then fills one answer from a recorded
# fixture through the app's own store functions (docker exec), and pass "seeded" checks what a person sees.
NVD_WATCH, NVD_VERSION = "nvd-php", "8.2.20"            # the demo target sends X-Powered-By: PHP/8.2.20
NVD_HOST = "target.demo.test"
NVD_PAGES = [("version-watch-detail", f"/version-watch/{NVD_WATCH}", False),
             ("version-watch-nvd", f"/version-watch/{NVD_WATCH}/nvd/{NVD_VERSION}", False),
             ("asset-lookups", f"/assets/{NVD_HOST}", False),
             ("lookups-version", f"/lookups/php/{NVD_VERSION}", False),
             ("candidates-all", "/candidates", False),
             ("candidates-recent", "/candidates?recent=1", False),
             ("candidates-kev", "/candidates?kev=1", False),
             ("candidates-php", "/candidates?product=php", False),
             ("candidates-new", "/candidates?new=1", False),
             ("overview-notice-before", "/", False)]


def sign_in(page, base):
    page.goto(base + "/login")
    page.get_by_label("Username").fill(USER)
    page.get_by_label("Password").fill(PASSWORD)
    with page.expect_navigation():
        page.get_by_role("button", name="Sign in").click()


def nvd_card(page):
    return page.locator("section#nvd")


def nvd_confirm(page, base, watch):
    nav(page, "Settings")
    card = nvd_card(page)
    text = card.inner_text()
    check("nvd 1 Settings shows the statement and that lookups are on but not confirmed",
          "What lookups send, and to whom" in text and "Vulnerability lookups are on but not confirmed" in text
          and "The version is the one value that comes from a scanned site" in text, text[:400])
    card.get_by_label(re.compile("I have read the statement above and agree that this is sent to NVD")).check()
    with page.expect_navigation():
        card.get_by_role("button", name="Confirm").click()
    text = nvd_card(page).inner_text()
    check("nvd 1 after confirming, the state reads on and confirmed, with who confirmed it",
          "Vulnerability lookups are on and confirmed." in text and f"Confirmed by {USER}" in text, text[:400])
    page_clean(watch, "nvd 1 settings")


def nvd_watch_and_run(page, ctx, base, watch):
    nav(page, "Version watch")
    form = page.locator('form[action="/version-watch/watches"]')
    form.get_by_label("Id", exact=True).fill(NVD_WATCH)
    form.get_by_label("Name", exact=True).fill("PHP with NVD lookups")
    form.locator("select[name=product]").select_option("php")
    form.get_by_label("CVE ids", exact=True).fill("CVE-2024-4577")
    form.get_by_label("Fixed releases", exact=True).fill("8.2.20")     # the demo host reads as PASS: "review" can show
    with page.expect_navigation():
        form.get_by_role("button", name="Add watch").click()
    check("nvd 2 the watch is added through the form", NVD_WATCH in page.inner_text("main"), page.url)
    job = queue_job(page, ctx, base, "Queue a version-watch run")
    st = job_state_in_page(page, job, 900) if job else None
    check("nvd 2 the version-watch job reaches done", st == "done", st)
    page_clean(watch, "nvd 2 runs (version watch)")


FAILED_RE = re.compile(r"Failed at [0-9: -]+ UTC: (NVD could not be reached|NVD did not answer within 30 seconds)\. "
                       r"Next try at [0-9: -]+ UTC\.")


def nvd_failed_state(page, base, watch, timeout=420):
    """In the lab the request cannot leave: the version's lookup must read as failed, with the reason and next try."""
    deadline, text = time.time() + timeout, ""
    while time.time() < deadline:
        page.goto(base + f"/version-watch/{NVD_WATCH}")
        text = nvd_card(page).inner_text() if nvd_card(page).count() else ""
        row = page.locator("section#nvd table tbody tr").filter(has_text=NVD_VERSION)
        if row.count() and FAILED_RE.search(row.first.inner_text()):
            break
        time.sleep(5)
    row = page.locator("section#nvd table tbody tr").filter(has_text=NVD_VERSION)
    check("nvd 3 the watch page says, in words, that the lookup failed, why, and when it is tried next",
          row.count() and FAILED_RE.search(row.first.inner_text()), text[:500])
    host = page.locator("main table tbody tr").filter(has=page.locator("code", has_text="target.demo.test")).first
    check("nvd 3 the host's NVD cell says failed (never a count of 0)", host.count() and "failed" in host.inner_text()
          and "CVE(s)" not in host.inner_text(), host.inner_text() if host.count() else "no host row")
    check("nvd 3 the verdict column still shows the floors' verdict (PASS)", host.count() and "PASS" in host.inner_text())
    page_clean(watch, "nvd 3 watch page (failed)")


def nvd_seeded(page, base, watch):
    page.goto(base + f"/version-watch/{NVD_WATCH}")
    host = page.locator("main table tbody tr").filter(has=page.locator("code", has_text="target.demo.test")).first
    htext = host.inner_text() if host.count() else ""
    review = host.locator(".tag.review")
    check("nvd 4 beside the PASS verdict: the neutral review state with the candidate count",
          "PASS" in htext and review.count() == 1 and re.fullmatch(r"review: [1-9][0-9]*", review.inner_text().strip()), htext)
    colors = page.evaluate("() => { const r = document.querySelector('.tag.review'); if (!r) return null;"
                           " const s = document.createElement('span'); s.style.color = 'var(--err)'; document.body.appendChild(s);"
                           " const err = getComputedStyle(s).color; s.remove();"
                           " return {review: getComputedStyle(r).color, err: err}; }")
    check("nvd 4 review is not drawn in the error colour (computed colours compared)",
          colors and colors["review"] and colors["err"] and colors["review"] != colors["err"], colors)
    vrow = page.locator("section#nvd table tbody tr").filter(has_text=NVD_VERSION).first
    check("nvd 4 the versions table says the version was answered, with the time",
          re.search(r"Answered at [0-9: -]+ UTC\.", vrow.inner_text()), vrow.inner_text())
    check("nvd 4 the NVD notice is on the watch page",
          "This product uses the NVD API but is not endorsed or certified by the NVD." in nvd_card(page).inner_text())
    page_clean(watch, "nvd 4 watch page (answered)")
    with page.expect_navigation():
        host.get_by_role("link", name="list").click()
    check("nvd 5 the review link opens the per-version CVE table",
          urllib.parse.urlsplit(page.url).path == f"/version-watch/{NVD_WATCH}/nvd/{NVD_VERSION}", page.url)
    rows = page.locator("main table tbody tr")
    first = rows.first
    link = first.locator("td").first.locator("a")
    href, rel = (link.get_attribute("href"), link.get_attribute("rel")) if link.count() else (None, None)
    check("nvd 5 the CVE id links to nvd.nist.gov with rel=noopener noreferrer",
          href and re.fullmatch(r"https://nvd\.nist\.gov/vuln/detail/CVE-[0-9]{4}-[0-9]{4,7}", href) and rel == "noopener noreferrer", (href, rel))
    cells = first.locator("td").all_inner_texts()
    check("nvd 5 a row shows severity, score, its CVSS version, the published date and the range in words",
          len(cells) == 7 and cells[1] in ("CRITICAL", "HIGH", "MEDIUM", "LOW") and re.fullmatch(r"[0-9]+(\.[0-9])?", cells[2])
          and cells[3] in ("4.0", "3.1", "3.0", "2.0") and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", cells[4])
          and "up to, not including," in cells[5], cells)
    check("nvd 5 a known-exploited CVE carries the badge with the date CISA added it",
          re.search(r"known exploited added [0-9]{4}-[0-9]{2}-[0-9]{2}", first.inner_text()), first.inner_text())
    check("nvd 5 the descriptions are listed below the table, one per CVE, as plain text",
          page.locator("main dl.facts dt").count() == rows.count() > 0, page.locator("main dl.facts dt").all_inner_texts())
    check("nvd 5 the NVD notice is on the per-version page",
          "This product uses the NVD API but is not endorsed or certified by the NVD." in page.inner_text("main"))
    page_clean(watch, "nvd 5 per-version page")


def nvd_asset(page, base, watch):
    """The asset page shows each component's lookup state in words; the answered PHP version links to its CVE list."""
    page.goto(base + f"/assets/{NVD_HOST}")
    table = page.locator("main h2", has_text="Components").locator("xpath=following-sibling::div[1]")
    php = table.locator("tbody tr").filter(has_text="PHP").filter(has_text=NVD_VERSION).first
    cell = php.locator("td.lookup") if php.count() else php
    text = cell.inner_text().strip() if php.count() else ""
    check("nvd 7 the asset page shows PHP's lookup state in words, with the count of matching CVEs",
          re.fullmatch(r"Looked up: [0-9]+ CVE\(s\) match this version\.", text), text)
    other = table.locator("tbody tr td.lookup").filter(has_text="not in the product map")
    check("nvd 7 a component outside the product map says it is not looked up",
          other.count() >= 1, table.inner_text()[:400] if table.count() else "no components table")
    page_clean(watch, "nvd 7 asset page (lookups)")
    link = cell.locator("a")
    check("nvd 7 the state links to the product version's CVE list",
          link.count() == 1 and link.get_attribute("href") == f"/lookups/php/{NVD_VERSION}", link.count())
    if link.count() == 1:
        with page.expect_navigation():
            link.click()
    check("nvd 8 the product version's page lists its candidate CVEs and the hosts that run it",
          page.locator("main h1").inner_text().strip() == f"Candidate CVEs for PHP {NVD_VERSION}"
          and page.locator("main a code", has_text=NVD_HOST).count() == 1, page.url)
    check("nvd 8 the NVD notice is on the product version's page",
          "This product uses the NVD API but is not endorsed or certified by the NVD." in page.inner_text("main"))
    page_clean(watch, "nvd 8 product version page")


NOTICE_RE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,7}(, known exploited)?, affects 1 host running PHP " + re.escape(NVD_VERSION))


def nvd_candidates(page, base, watch, timeout=180):
    """Candidate CVEs from the seeded answer: the asset section apart from findings, the estate page with each filter,
    and the Overview notice (first-seen times are recorded by the brain's background tick)."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        page.goto(base + "/")
        if page.locator("section.notice-new").count():
            break
        time.sleep(5)
    notice = page.locator("section.notice-new")
    lines = notice.locator(".notice-line").all_inner_texts() if notice.count() else []
    check("cand 1 Overview shows the notice of new candidates, at most five lines in the fixed form",
          notice.count() == 1 and 0 < len(lines) <= 5 and all(NOTICE_RE.fullmatch(x.strip()) for x in lines), lines)
    check("cand 1 the notice links to the estate page filtered to new ones",
          notice.locator('a[href="/candidates?new=1"]').count() == 1)
    page_clean(watch, "cand 1 overview with the notice")
    page.goto(base + f"/assets/{NVD_HOST}")
    sec = page.locator("section#candidates")
    text = sec.inner_text() if sec.count() else ""
    rows = sec.locator("tbody tr")
    check("cand 2 the asset page has a Candidate CVEs section after the findings, each row possible (version match only)",
          sec.count() == 1 and rows.count() > 0 and sec.locator(".tag.version-match").count() == rows.count()
          and "A version match means" in text, text[:300])
    check("cand 2 the section links the documentation page",
          sec.locator('a[href="/docs/likelihood-and-impact#candidate-cves"]').count() == 1)
    page_clean(watch, "cand 2 asset candidates")
    n_all = None
    for q, label in (("", "all"), ("?recent=1", "published in the last 30 days"), ("?kev=1", "known exploited only"),
                     ("?product=php", "PHP"), ("?new=1", "new")):
        page.goto(base + "/candidates" + q)
        body = page.locator("main").inner_text()
        m = re.search(r"([0-9]+) CVE\(s\), one row each", body)
        n = int(m.group(1)) if m else None
        n_all = n if q == "" else n_all
        ok = n is not None and (q == "" and n > 0 or q != "" and n_all is not None and n <= n_all)
        if q == "?kev=1":
            ok = ok and page.locator("main tbody tr").count() == page.locator("main tbody tr .tag.kev").count()
        check(f"cand 3 the estate page, {label}: {n} CVE(s)", ok, body[:300])
        page_clean(watch, f"cand 3 estate page {label}")
    # the lab's known exploited list gives CVE-2099-109619 no valid date: the badge shows alone
    page.goto(base + "/candidates?kev=1")
    row = page.locator("main tbody tr").filter(has_text="CVE-2099-109619")
    cell = row.locator("td").nth(5) if row.count() else row
    check("cand 3 a known-exploited row whose list date is not valid shows the badge with no date",
          row.count() == 1 and cell.locator(".tag.kev").count() == 1 and "added" not in cell.inner_text(),
          row.first.inner_text() if row.count() else "no row")


def nvd_mark_seen(page, base, watch):
    page.goto(base + "/")
    with page.expect_navigation():
        page.locator("section.notice-new").get_by_role("button", name="Mark as seen").click()
    check("cand 4 after Mark as seen the notice is gone", page.locator("section.notice-new").count() == 0, page.url)
    page.goto(base + "/audit")
    check("cand 4 the audit log records it", "candidates-seen" in page.inner_text("main"))
    page_clean(watch, "cand 4 mark as seen")


def nvd_withdraw_and_confirm(page, base, watch):
    nav(page, "Settings")
    with page.expect_navigation():
        nvd_card(page).get_by_role("button", name="Withdraw the confirmation").click()
    text = nvd_card(page).inner_text()
    check("nvd 6 after withdrawing, Settings reads on but not confirmed", "Vulnerability lookups are on but not confirmed" in text, text[:300])
    page.goto(base + f"/version-watch/{NVD_WATCH}")
    check("nvd 6 the watch page says so too", "Vulnerability lookups are on but not confirmed" in nvd_card(page).inner_text())
    nav(page, "Settings")
    card = nvd_card(page)
    card.get_by_label(re.compile("I have read the statement above and agree that this is sent to NVD")).check()
    with page.expect_navigation():
        card.get_by_role("button", name="Confirm").click()
    check("nvd 6 confirming again reads on and confirmed", "Vulnerability lookups are on and confirmed." in nvd_card(page).inner_text())
    page_clean(watch, "nvd 6 withdraw and confirm")


CHECK_HOST, CHECK_CVE = "vulnerable.demo.test", "CVE-2099-109618"   # the lab site that serves the lab template's marker


def candidate_row(page, cve):
    return page.locator("section#candidates tbody tr").filter(has=page.locator("code", has_text=cve)).first


def check_now(page, ctx, base, host, label):
    """Click "Check this" on the candidate row of CHECK_CVE on host's asset page; return the queued job id."""
    check(f"check {label}: no job in flight", wait_idle(ctx, base))
    page.goto(base + f"/assets/{host}#candidates")
    row = candidate_row(page, CHECK_CVE)
    btn = row.get_by_role("button", name="Check this")
    check(f"check {label}: the candidate row offers Check this", btn.count() == 1, row.inner_text() if row.count() else "no row")
    with page.expect_navigation():
        btn.click()
    q = urllib.parse.parse_qs(urllib.parse.urlsplit(page.url).query)
    job = (q.get("job") or [None])[0]
    check(f"check {label}: a cve-check job is queued and the Runs page says so ({job})",
          job and job.startswith("chk-") and page.locator(".flash.ok", has_text=f"Queued cve-check job {job}.").count() == 1,
          page.locator(".flash").all_inner_texts())
    return job


def check_flow(browser, page, ctx, base, watch, shots):
    """Targeted checks in the lab: a third lab target that serves the marker of the lab's detection template for the
    invented CVE-2099-109618, its candidate row before ("check available", Check this) and after ("confirmed by a
    check", a link to the finding), the Runs page's outcome, and target.demo.test, which runs the same PHP version
    without the marker ("checked, not observed")."""
    nav(page, "Scope")
    form = page.locator('form[action="/scope/domains"]')
    form.get_by_label("Domain", exact=True).fill(CHECK_HOST)
    form.get_by_label("Kind").select_option("lab")
    form.get_by_role("checkbox").check()
    with page.expect_navigation():
        form.get_by_role("button", name="Add", exact=True).click()
    check(f"check 1 lab target {CHECK_HOST} added", not page.locator(".flash.err").count(), page.locator(".flash").all_inner_texts())
    inv = queue_job(page, ctx, base, "Queue an inventory run")
    check("check 1 the inventory of the three lab targets reaches done", job_state_in_page(page, inv, 900) == "done")
    nav(page, "Scope")
    check(f"check 1 {CHECK_HOST} waits for approval after that inventory, and is approved with its Approve button",
          approve_waiting(page, CHECK_HOST) and not waiting_row(page, CHECK_HOST).count(), page.locator(".flash").all_inner_texts())
    full = queue_job(page, ctx, base, "Queue a full run")
    check("check 1 the full run of the three lab targets reaches done", job_state_in_page(page, full, 2400) == "done")
    page.goto(base + f"/assets/{CHECK_HOST}#candidates")
    row = candidate_row(page, CHECK_CVE)
    text = row.inner_text() if row.count() else ""
    check("check 2 before: the candidate row says check available, possible (version match only), with Check this",
          "check available" in text and "possible (version match only)" in text and row.get_by_role("button", name="Check this").count() == 1, text)
    page.goto(base + "/candidates")
    erow = page.locator("main tbody tr").filter(has=page.locator("code", has_text=CHECK_CVE)).first
    check("check 2 before: the estate row has the same words and one Check this form",
          erow.count() and "check available" in erow.inner_text() and erow.get_by_role("button", name="Check this").count() == 1,
          erow.inner_text() if erow.count() else "no row")
    page_clean(watch, "check 2 candidate rows before")
    sweep(browser, base, ctx.storage_state(), {}, shots,
          pages=[("asset-check-before", f"/assets/{CHECK_HOST}", False), ("candidates-check-before", "/candidates", False)])
    job = check_now(page, ctx, base, CHECK_HOST, "3")
    st = job_state_in_page(page, job, 900) if job else None
    check("check 3 the cve-check job reaches done in the Runs page", st == "done", st)
    row = page.locator("#jobs-live tbody tr").filter(has=page.locator("code", has_text=job or "-")).first
    rtext = row.inner_text() if row.count() else ""
    check("check 3 the Runs page shows the outcome per CVE and per host",
          f"{CHECK_CVE}: 1 template, matched on 1 host" in rtext and f"{CHECK_HOST}: matched" in rtext, rtext)
    page_clean(watch, "check 3 runs page")
    deadline = time.time() + 300
    while True:              # the outcome is recorded from the status file by the brain's background tick only
        page.goto(base + f"/assets/{CHECK_HOST}")         # no fragment: a fragment-only change would not reload the page
        link = candidate_row(page, CHECK_CVE).get_by_role("link", name="confirmed by a check")
        if link.count() or time.time() > deadline:
            break
        time.sleep(5)
    check("check 4 after: the candidate row links to the finding (confirmed by a check) and stays possible",
          link.count() == 1 and "possible (version match only)" in candidate_row(page, CHECK_CVE).inner_text(),
          candidate_row(page, CHECK_CVE).inner_text() if candidate_row(page, CHECK_CVE).count() else "no row")
    finding = None
    if link.count() == 1:
        with page.expect_navigation():
            link.click()
        finding = urllib.parse.urlsplit(page.url).path
        body = page.inner_text("main")
        check("check 4 the finding is the scanner's: it names the CVE, the host, and a confidence of confirmed or likely",
              CHECK_CVE in body and CHECK_HOST in body and re.search(r"Confidence\W+(confirmed|likely)", body, re.I), body[:400])
    page_clean(watch, "check 4 the finding")
    job2 = check_now(page, ctx, base, "target.demo.test", "5")
    check("check 5 the cve-check of target.demo.test (same PHP version, no marker) reaches done",
          job_state_in_page(page, job2, 900) == "done" if job2 else False)
    deadline, text = time.time() + 300, ""
    while time.time() < deadline:          # the outcome is recorded from the status file by the brain's tick only
        page.goto(base + "/assets/target.demo.test")      # no fragment: a fragment-only change would not reload the page
        text = candidate_row(page, CHECK_CVE).inner_text() if candidate_row(page, CHECK_CVE).count() else ""
        if "checked, not observed" in text:
            break
        time.sleep(5)
    check("check 5 after: the candidate row on target.demo.test says checked, not observed, with the date",
          re.search(r"checked, not observed [0-9]{4}-[0-9]{2}-[0-9]{2}", text), text)
    page_clean(watch, "check 5 not observed")
    sweep(browser, base, ctx.storage_state(), {"finding": finding, "job": f"/runs/{job}" if job else None}, shots,
          pages=[("asset-check-after", f"/assets/{CHECK_HOST}", False), ("asset-check-not-observed", "/assets/target.demo.test", False),
                 ("candidates-check-after", "/candidates", False), ("runs-check", "/runs", False),
                 ("finding-check", "{finding}", False), ("job-check", "{job}", False)])


def nvd_main(p, base, part, shots):
    browser = p.chromium.launch(args=[f"--unsafely-treat-insecure-origin-as-secure={base}"])
    ctx = browser.new_context(viewport={"width": 1440, "height": 900}, color_scheme="light")
    watch = Watch(ctx, base)
    page = ctx.new_page()
    page.set_default_timeout(15_000)
    try:
        sign_in(page, base)
        if part == "confirm":
            nvd_confirm(page, base, watch)
            nvd_watch_and_run(page, ctx, base, watch)
            nvd_failed_state(page, base, watch)
        else:
            nvd_seeded(page, base, watch)
            nvd_asset(page, base, watch)
            nvd_candidates(page, base, watch)
            nvd_withdraw_and_confirm(page, base, watch)
            sweep(browser, base, ctx.storage_state(), {}, shots, pages=NVD_PAGES)
            nvd_mark_seen(page, base, watch)
            sweep(browser, base, ctx.storage_state(), {}, shots, pages=[("overview-notice-after", "/", False)])
            check_flow(browser, page, ctx, base, watch, shots)
    except Exception as e:
        check(f"nvd the run stopped at {page.url}", False, f"{type(e).__name__}: {e}")
    browser.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", required=True)
    ap.add_argument("--shots", default="")
    ap.add_argument("--nvd", choices=("confirm", "seeded"), default="")
    a = ap.parse_args()
    if a.nvd:
        if a.shots:
            os.makedirs(a.shots, exist_ok=True)
        with sync_playwright() as p:
            nvd_main(p, a.base.rstrip("/"), a.nvd, a.shots)
        print(f"driver: {sum(results)} passed, {len(results) - sum(results)} failed", flush=True)
        return 0 if all(results) else 1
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
            found = flows(page, ctx, base, token, watch, a.shots)
            webkit_rows(p, base, ctx.storage_state(), found)
            sweep(browser, base, ctx.storage_state(), found, a.shots)
            totp_flow(browser, base, page, a.shots)
            sign_out(page, base, watch)
        except Exception as e:      # a step that cannot go on is a failure with its reason, not a traceback
            check(f"browser the run stopped at {page.url}", False, f"{type(e).__name__}: {e}")
        browser.close()
    print(f"driver: {sum(results)} passed, {len(results) - sum(results)} failed", flush=True)
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
