"""The in-app documentation pages: the Markdown renderer (app/markdown.py and templates/_markdown.html), the three
/docs pages rendered from their real source files, the data flow diagram, and the two diagram file responses."""
import html.parser
import os
import re
import shutil
import time

import pytest

from app import markdown as md
from app.web import create_app, make_env
from conftest import ORIGIN, PASSWORD, Browser, bootstrap_token, make_settings
from helpers import routes

REPO = os.environ.get("MOMUS_REPO") or os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DOCS = os.path.join(REPO, "docs")
SOURCES = ("data-flows.md", "version-watch.md", "analyst.md", "likelihood-and-impact.md", "diagrams/README.md")
PAGES = {"/docs/data-flows": ("data-flows.md", 7), "/docs/version-watch": ("version-watch.md", 4), "/docs/analyst": ("analyst.md", 3),
         "/docs/likelihood-and-impact": ("likelihood-and-impact.md", 4)}

# what the rendered documentation may contain: these tags, these attributes, nothing else
TAGS = {"article", "h1", "h2", "h3", "h4", "p", "code", "pre", "strong", "em", "a", "ul", "ol", "li", "div", "table", "thead",
        "tbody", "tr", "th", "td", "blockquote", "nav", "section", "figure", "figcaption", "picture", "source", "img"}
ATTRS = {"class", "id", "href", "rel", "start", "scope", "aria-labelledby", "media", "srcset", "src", "width", "height", "alt"}
HREF_RE = re.compile(r"#[a-z0-9-]+|/docs/(data-flows|version-watch|analyst|likelihood-and-impact)(#[a-z0-9-]+)?|/docs/diagrams/momus-dataflow(-light)?\.svg|https://[^\s\"'<>]+")


class Tags(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags, self.bad = [], []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))
        if tag not in TAGS:
            self.bad.append(f"tag {tag}")
        for k, v in attrs:
            if k not in ATTRS:
                self.bad.append(f"attribute {k} on {tag}")
            if k in ("href", "src", "srcset") and not HREF_RE.fullmatch(v or ""):
                self.bad.append(f"{k}={v!r}")
            if k == "id" and not re.fullmatch(r"[a-z0-9-]+", v or ""):
                self.bad.append(f"id={v!r}")
            if k == "rel" and v != "noopener noreferrer":
                self.bad.append(f"rel={v!r}")


def scan(text):
    t = Tags()
    t.feed(text)
    return t


_ENV = None


def render(source):
    global _ENV
    if _ENV is None:
        _ENV = make_env(None)
    tpl = _ENV.from_string('{% import "_markdown.html" as m %}{{ m.blocks(b) }}')
    return tpl.render(b=md.parse(source))


def safe(out):
    t = scan(out)
    assert not t.bad, t.bad
    return t


# ---------------------------------------------------------------- each supported construct
def test_headings_paragraphs_and_inline_marks():
    out = render("# Title\n\n## Second *level*\n\n### Third\n\n#### Fourth\n\n##### Fifth\n\nA para with `code`, **bold**, "
                 "*emphasis*, and \\*escaped\\* stars.\nSecond line.")
    safe(out)
    assert '<h2 id="title">Title</h2>' in out          # a later level-1 heading is shown at level 2 (the page owns h1)
    assert '<h2 id="second-level">Second <em>level</em></h2>' in out
    assert '<h3 id="third">Third</h3>' in out and '<h4 id="fourth">Fourth</h4>' in out and '<h4 id="fifth">Fifth</h4>' in out
    assert "<p>A para with <code>code</code>, <strong>bold</strong>, <em>emphasis</em>, and *escaped* stars.\nSecond line.</p>" in out


def test_no_space_is_added_around_inline_marks():
    out = render("**a**. `b`, [c](#c).")
    assert "<p><strong>a</strong>. <code>b</code>, <a href=\"#c\">c</a>.</p>" in out


def test_lists_ordered_unordered_nested_and_loose():
    out = render("- one\n- two\n  - nested a\n  - nested b\n- three\n\n3. third\n\n4. fourth\n   - under fourth\n\nAfter.")
    safe(out)
    assert out.count("<ul>") == 3 and out.count("<ol") == 1
    assert '<ol start="3">' in out
    assert "<li>two<ul>" in out and "<li>nested b</li>" in out
    assert "<li>fourth<ul>" in out and "<li>under fourth</li>" in out
    assert "<p>After.</p>" in out


def test_a_list_can_follow_a_paragraph_line_directly():
    out = render("Before anything is sent:\n- every value\n- then each segment")
    assert "<p>Before anything is sent:</p>" in out and "<li>every value</li>" in out


def test_table_with_header_code_and_escaped_pipe():
    out = render("| A | B |\n|---|:---:|\n| `x | y` | c \\| d |\n| short |")
    safe(out)
    assert out.count("<table>") == 1 and '<div class="scroll"><table>' in out
    assert '<th scope="col">A</th><th scope="col">B</th>' in out
    assert "<td><code>x | y</code></td><td>c | d</td>" in out
    assert "<td>short</td><td></td>" in out              # a short row is padded to the header's width


def test_fenced_code_quote_and_link():
    out = render("```json\n{\"a\": \"<b>\"}\n  indented\n```\n\n> **Note.** quoted `x`\n> second\n\nSee [the docs](https://example.com/a?b=1&c=2).")
    safe(out)
    assert "<pre><code>{&#34;a&#34;: &#34;&lt;b&gt;&#34;}\n  indented</code></pre>" in out
    assert "<blockquote>" in out and "<strong>Note.</strong> quoted <code>x</code>\nsecond" in out
    assert '<a href="https://example.com/a?b=1&amp;c=2" rel="noopener noreferrer">the docs</a>' in out


def test_an_image_is_shown_as_its_text_and_path_never_as_an_image():
    out = render("![A diagram](momus-dataflow.png) and ![x](https://example.com/x.png)")
    safe(out)
    assert "<img" not in out and "A diagram (<code>momus-dataflow.png</code>)" in out
    assert "x (<code>https://example.com/x.png</code>)" in out


def test_unsupported_constructs_are_shown_as_text():
    out = render("    indented code\n\n---\n\nTitle\n=====\n\n<div>raw</div>\n\n[ref]: https://example.com\n\n_under_")
    safe(out)
    assert "&lt;div&gt;raw&lt;/div&gt;" in out and "<div>raw" not in out
    assert "<p>indented code</p>" in out and "<p>---</p>" in out and "_under_" in out and "<em>" not in out


# ---------------------------------------------------------------- hostile text is escaped
@pytest.mark.parametrize("src, must_not", [
    ("<script>alert(1)</script>", "<script"),
    ('<img src=x onerror="alert(1)">', "<img"),
    ("# <script>alert(1)</script> heading", "<script"),
    ("| <b onmouseover=alert(1)>h</b> |\n|---|\n| <iframe src=x></iframe> |", "<iframe"),
    ("```\n</code></pre><script>alert(1)</script>\n```", "<script"),
    ("[<img src=x onerror=alert(1)>](#x)", "<img"),
    ('[a](https://example.com "title\\" onmouseover=\\"alert(1)")', "onmouseover"),
    ('[a](https://example.com/"onmouseover="alert(1))', 'href="https://example.com/"'),
    ("**<svg onload=alert(1)>**", "<svg"),
    ("> <style>*{}</style>", "<style"),
    ("- <a href=javascript:alert(1)>x</a>", "<a href=javascript"),
])
def test_hostile_text_is_escaped(src, must_not):
    out = render(src)
    t = safe(out)
    assert must_not not in out, out
    assert all(tag not in ("script", "img", "iframe", "svg", "style") for tag, _ in t.tags)


def test_an_entity_in_the_source_is_shown_literally():
    out = render("Write &lt;b&gt; or &amp; or &#60;script&#62;.")
    assert "Write &amp;lt;b&amp;gt; or &amp;amp; or &amp;#60;script&amp;#62;." in out


# ---------------------------------------------------------------- links are rewritten by rule
@pytest.mark.parametrize("target", [
    "javascript:alert(1)", "JavaScript:alert(1)", "JAVASCRIPT:alert(1)", " javascript:alert(1)", "\x01javascript:alert(1)",
    "java\tscript:alert(1)", "java\nscript:alert(1)", "&#106;avascript:alert(1)", "&#x6A;avascript:alert(1)",
    "javascript&colon;alert(1)", "%6Aavascript:alert(1)", "vbscript:msgbox(1)", "data:text/html,<script>alert(1)</script>",
    "data:image/svg+xml;base64,PHN2Zz4=", "//evil.example/x", "///evil.example", "\\\\evil.example", "/\\evil.example",
    "https:\\\\evil.example", "http://example.com", "ftp://example.com", "file:///etc/passwd", "mailto:a@example.com",
    "https://user@evil.example", "https://good.example\\@evil.example", "https://exa mple.com", "https://", "https:///x",
    "https://[::1]/", "https://example.com/\"onmouseover=x", "https://example.com/<x>", "https://éxample.com",
    "../threat-model.md", "README.md", "docs/roadmap.md", "data-flows.md.evil", "docs/../data-flows.md", "./data-flows.md",
    "/docs/data-flows", "data-flows.md#Bad_Fragment", "data-flows.md#a%20b", "#", "#UPPER", "#a b", "#%61", "",
    "https://example.com\x00", "&#104;ttps://example.com ",
])
def test_every_disallowed_link_form_is_not_a_link(target):
    assert md.link(target) == ("path", None)
    out = render(f"[click]({target})")
    assert "<a " not in out, out
    safe(out)


@pytest.mark.parametrize("target, want", [
    ("#never-sent", ("internal", "#never-sent")),
    ("data-flows.md", ("internal", "/docs/data-flows")),
    ("docs/data-flows.md", ("internal", "/docs/data-flows")),
    ("version-watch.md#the-verdicts", ("internal", "/docs/version-watch#the-verdicts")),
    ("docs/analyst.md#tools", ("internal", "/docs/analyst#tools")),
    ("https://excalidraw.com", ("external", "https://excalidraw.com")),
    ("HTTPS://example.com/a?b=c", ("external", "https://example.com/a?b=c")),
    ("https://example.com:8443/x#y", ("external", "https://example.com:8443/x#y")),
])
def test_allowed_links(target, want):
    assert md.link(target) == want


def test_a_disallowed_link_is_shown_as_its_text_and_its_path():
    out = render("[threat model](../threat-model.md) and [x](javascript:alert('1'))")
    assert "threat model (<code>../threat-model.md</code>)" in out
    assert "x (<code>javascript:alert(&#39;1&#39;)</code>)" in out and "<a " not in out


def test_an_external_link_gets_noopener_noreferrer():
    out = render("[x](https://example.com)")
    assert '<a href="https://example.com" rel="noopener noreferrer">x</a>' in out


# ---------------------------------------------------------------- heading ids
def test_heading_ids_are_safe_and_unique():
    out = render("## Same\n\n## Same\n\n## same!\n\n## <b>\"Quote\"</b> & 'x' été\n\n## ***\n\n## Main content\n\n## On this page\n\n## Same-2")
    ids = re.findall(r' id="([^"]*)"', out)
    assert ids == ["same", "same-2", "same-3", "bquoteb-x-t", "section", "main-content-2", "on-this-page-2", "same-2-2"]
    assert all(re.fullmatch(r"[a-z0-9-]+", i) for i in ids) and len(set(ids)) == len(ids)


# ---------------------------------------------------------------- bounds
def test_the_size_cap(tmp_path):
    p = tmp_path / "big.md"
    p.write_bytes(b"a" * (md.MAX_BYTES + 1))
    assert md.read_doc(str(p)) == (None, "large")
    p.write_bytes(b"a" * md.MAX_BYTES)
    assert md.read_doc(str(p))[1] is None
    assert md.read_doc(str(tmp_path / "none.md")) == (None, "missing")


def test_a_wide_table_is_capped():
    row = "|" + "|".join("c" for _ in range(500)) + "|"
    out = render(row + "\n|" + "---|" * 500 + "\n" + row)
    assert out.count("<th ") == md.MAX_COLUMNS and out.count("<td>") == md.MAX_COLUMNS


@pytest.mark.parametrize("line", [
    "*" * 200_000, "**a " * 60_000, "*a " * 80_000, "[" * 200_000, "[a](" * 60_000, "[a]" * 80_000, "](" * 100_000,
    "`" * 200_000, "`a" * 100_000, "``a`" * 60_000, "\\" * 200_000, "|" * 200_000, ">" * 200_000, "#" * 200_000,
    "![" * 100_000, "**`" * 60_000, "*[`" * 60_000, "a*b**c***" * 25_000, "[**`*]" * 30_000 + "(",
])
def test_pathological_input_finishes_quickly(line):
    t0 = time.monotonic()
    out = render(line)
    assert time.monotonic() - t0 < 3, "too slow"
    safe(out)


def test_pathological_structure_finishes_quickly():
    srcs = ["- a\n  - b\n" * 20_000, "> " * 5_000 + "x\n", ("> > > > > > x\n") * 5_000, "| a |\n|---|\n" + "| b |\n" * 30_000,
            "```\n" + "x\n" * 50_000, "1. a\n\n" * 20_000, "#" * 6 + " h\n" * 20_000]
    for src in srcs:
        t0 = time.monotonic()
        render(src)
        assert time.monotonic() - t0 < 3


# ---------------------------------------------------------------- the real sources
def source_ids(name):
    return {b["id"] for b in _walk_headings(md.parse(md.read_doc(os.path.join(DOCS, name))[0]))}


def _walk_headings(blocks):
    for b in blocks:
        if b["t"] == "heading":
            yield b
        elif b["t"] == "quote":
            yield from _walk_headings(b["c"])


@pytest.mark.parametrize("name", SOURCES)
def test_every_link_in_the_sources_maps_to_a_page_or_is_shown_as_a_path(name, app):
    """Adding a link later cannot produce a dead in-app link silently: an in-app link must reach an existing route and,
    with a fragment, an existing heading of that document."""
    text, why = md.read_doc(os.path.join(DOCS, name))
    assert why is None
    paths = {p for _, p, _ in routes(app)}
    by_route = {route: doc for doc, route in md.ROUTES.items()}
    found = md.links(md.parse(text))
    for n in found:
        if n["t"] == "path":
            assert md.link(n["s"]) == ("path", None) or n["s"].endswith((".png", ".svg")), n["s"]
            continue
        href = n["href"]
        if n["external"]:
            assert href.startswith("https://")
            continue
        route, _, frag = href.partition("#")
        if route:
            assert route in paths, href
            doc = by_route[route]
        else:
            doc = name
        if frag:
            assert frag in source_ids(doc), f"{name}: {href} names no heading of {doc}"


@pytest.mark.parametrize("name", SOURCES)
def test_the_sources_render_without_markdown_left_over(name):
    out = render(md.read_doc(os.path.join(DOCS, name))[0])
    safe(out)
    assert "**" not in out and "](" not in out and "<em>" not in out


# ---------------------------------------------------------------- the pages
def article(text):
    a, b = text.index('<article class="doc"'), text.index("</article>")
    return text[a:b + len("</article>")]


@pytest.mark.parametrize("path", sorted(PAGES))
def test_each_page_renders_its_source_as_html(admin, path):
    name, tables = PAGES[path]
    r = admin.get(path)
    assert r.status_code == 200
    text = r.text
    for line in text.splitlines():
        s = line.strip()
        assert not s.startswith(("#", "|", "```", "~~~")), line
    assert "**" not in text and "](" not in text
    assert "</code>, as plain text." not in text and "<pre class=\"doc\">" not in text
    body = article(text)
    t = safe(body)
    assert body.count("<table>") == tables
    assert "<em>" not in body
    assert f"<code>docs/{name}</code>" in body
    links = [a.get("href", "") for tag, a in t.tags if tag == "a"]
    assert any(h.startswith(("#", "/docs/", "https://")) for h in links)
    title = md.document(md.read_doc(os.path.join(DOCS, name))[0])[0]
    assert f"<h1>{title}</h1>" in body and f"<title>{title} · Momus</title>" in text
    toc = re.search(r'<nav class="doc-toc".*?</nav>', body, re.S).group(0)
    for frag in re.findall(r'href="#([a-z0-9-]+)"', toc):
        assert f' id="{frag}"' in body, frag


def test_the_data_flows_page_opens_with_the_diagram_then_the_flows_then_the_document(admin):
    body = article(admin.get("/docs/data-flows").text)
    pic = re.search(r"<picture>.*?</picture>", body, re.S).group(0)
    assert '<source media="(prefers-color-scheme: dark)" srcset="/docs/diagrams/momus-dataflow.svg">' in pic
    assert 'src="/docs/diagrams/momus-dataflow-light.svg"' in pic
    for name in ("momus-dataflow.svg", "momus-dataflow-light.svg"):
        head = open(os.path.join(DOCS, "diagrams", name), encoding="utf-8").read(400)
        w, h = re.search(r'<svg[^>]* width="(\d+)" height="(\d+)"', head).groups()
        assert f'width="{w}" height="{h}"' in pic
    alt = re.search(r'alt="([^"]+)"', pic).group(1)
    assert len(alt) > 60
    assert '<a href="/docs/diagrams/momus-dataflow-light.svg" class="diagram-link"><picture>' in body
    order = [body.index(x) for x in ("<picture>", 'id="numbered-flows"', "<strong>Sign-in.</strong>", 'id="colors-and-lines"',
                                     "Double-headed red arrow", 'id="sent-to-third-parties-during-a-scan"', 'id="never-sent"')]
    assert order == sorted(order)
    flows = body[body.index('id="numbered-flows"'):body.index('id="colors-and-lines"')]
    assert re.search(r'href="#colors-and-lines">Colors and lines</a></li>\s*<li><a href="#what-is-sent">', body)
    assert flows.count("<li>") == 16 and "threat model (<code>../threat-model.md</code>)" in flows


def test_the_data_flows_document_has_its_own_heading_after_the_legend(admin):
    """The document's lead paragraphs must not read as part of "Colors and lines": a heading sits between them."""
    body = article(admin.get("/docs/data-flows").text)
    head = '<h2 id="what-is-sent">What is sent, and how to turn it off</h2>'
    assert body.count(head) == 1 and body.count('id="what-is-sent"') == 1
    legend_end = body.index("</table>", body.index('id="colors-and-lines"'))
    first_para = body.index("<p>This page lists what Momus sends")
    assert legend_end < body.index(head) < first_para
    # nothing but whitespace and the section's end between the heading and the document's first paragraph
    assert body[body.index(head) + len(head):first_para].strip() == ""
    # on the other pages there is no such heading
    for path in ("/docs/version-watch", "/docs/analyst"):
        assert 'id="what-is-sent"' not in admin.get(path).text


def test_what_is_sent_is_a_reserved_id():
    assert "what-is-sent" in md.RESERVED_IDS
    assert ' id="what-is-sent-2"' in render("## What is sent")


def docs_admin(tmp_path, docs_dir):
    s = make_settings(tmp_path / "instance", docs_dir=str(docs_dir))
    b = Browser(create_app(s, start_background=False))
    tok = bootstrap_token(s)
    pre = b.pre_token("/bootstrap")
    b.c.post("/bootstrap", data={"token": tok, "username": "admin", "password": PASSWORD, "password2": PASSWORD, "owner_rule": "yes",
                                 "csrf": pre}, headers={"Origin": ORIGIN})
    return b


def copy_docs(tmp_path):
    d = tmp_path / "docs"
    (d / "diagrams").mkdir(parents=True)
    for name in SOURCES + ("diagrams/momus-dataflow.svg", "diagrams/momus-dataflow-light.svg"):
        shutil.copy(os.path.join(DOCS, name), d / name)
    return d


def test_a_missing_readme_section_is_named_and_the_rest_still_renders(tmp_path):
    d = copy_docs(tmp_path)
    readme = (d / "diagrams" / "README.md").read_text(encoding="utf-8").replace("## Numbered flows", "## Flows, renamed")
    (d / "diagrams" / "README.md").write_text(readme, encoding="utf-8")
    body = article(docs_admin(tmp_path, d).get("/docs/data-flows").text)
    assert "docs/diagrams/README.md has no section headed &#34;Numbered flows&#34;." in body
    assert "Double-headed red arrow" in body and body.count("<table>") == 7 and "<picture>" in body


def test_a_missing_readme_is_named_and_the_rest_still_renders(tmp_path):
    d = copy_docs(tmp_path)
    (d / "diagrams" / "README.md").unlink()
    body = article(docs_admin(tmp_path, d).get("/docs/data-flows").text)
    assert body.count("docs/diagrams/README.md is not in this image.") == 2
    assert body.count("<table>") == 6 and 'id="never-sent"' in body


def test_hostile_text_in_a_source_file_is_escaped_on_the_page(tmp_path):
    d = copy_docs(tmp_path)
    (d / "analyst.md").write_text("# <script>alert(1)</script> Title\n\n## <img src=x onerror=alert(1)>\n\n"
                                  "| <b>x</b> | [y](javascript:alert(1)) |\n|---|---|\n| `<i>` | &lt;z&gt; |\n", encoding="utf-8")
    r = docs_admin(tmp_path, d).get("/docs/analyst")
    body = article(r.text)
    safe(body)
    assert "<script" not in r.text.lower().replace('<script src="/static/', "") and "<img src=x" not in body
    assert "<h1>&lt;script&gt;alert(1)&lt;/script&gt; Title</h1>" in body
    assert "&amp;lt;z&amp;gt;" in body and "y (<code>javascript:alert(1)</code>)" in body


def test_a_source_over_the_cap_is_refused(tmp_path):
    d = copy_docs(tmp_path)
    (d / "version-watch.md").write_bytes(b"# x\n" + b"a" * md.MAX_BYTES)
    body = article(docs_admin(tmp_path, d).get("/docs/version-watch").text)
    assert "docs/version-watch.md is too large to show here (over 512 KiB)." in body and "<table>" not in body


def test_the_sidebar_and_mobile_menu_link_the_documentation_pages(admin):
    text = admin.get("/").text
    for href, label in (("/docs/data-flows", "Data flows"), ("/docs/version-watch", "Version watch guide"), ("/docs/analyst", "Analyst guide"),
                        ("/docs/likelihood-and-impact", "Likelihood and impact")):
        assert text.count(f'href="{href}" aria-label="{label}"') == 2      # sidebar and mobile menu
    page = admin.get("/docs/analyst").text
    assert page.count('href="/docs/analyst" aria-label="Analyst guide" title="Analyst guide" aria-current="page"') == 2


# ---------------------------------------------------------------- the diagram files
@pytest.mark.parametrize("name", ["momus-dataflow.svg", "momus-dataflow-light.svg"])
def test_the_diagram_responses(admin, anon, name):
    r = admin.get("/docs/diagrams/" + name)
    assert r.status_code == 200
    assert r.headers["content-type"] == "image/svg+xml"
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["content-security-policy"] == "default-src 'none'; style-src 'unsafe-inline'; font-src data:; sandbox"
    assert "script-src" not in r.headers["content-security-policy"]
    assert r.headers["cache-control"] == "no-store"
    assert r.content == open(os.path.join(DOCS, "diagrams", name), "rb").read()
    assert b"<script" not in r.content
    a = anon.get("/docs/diagrams/" + name)
    assert a.status_code == 303 and a.headers["location"].startswith("/login")


def test_only_the_two_diagram_names_are_served(admin, tmp_path):
    for path in ("/docs/diagrams/momus-dataflow.png", "/docs/diagrams/README.md", "/docs/diagrams/../data-flows.md",
                 "/docs/diagrams/momus-ai-lineage.svg", "/docs/diagrams/%2e%2e/data-flows.md", "/docs/data-flows.md"):
        assert admin.get(path).status_code == 404, path
    d = copy_docs(tmp_path)
    (d / "diagrams" / "momus-dataflow.svg").unlink()
    assert docs_admin(tmp_path, d).get("/docs/diagrams/momus-dataflow.svg").status_code == 404
