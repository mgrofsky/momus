"""The favicon: three links in the head of every page (signed in, sign-in, first run), the four files served without a
session with their content types, /favicon.ico without a session and without a redirect, and an SVG with no style,
script or external reference."""
import os
import re

import pytest

STATIC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app", "static")
LINKS = ('<link rel="icon" href="/static/favicon.svg" type="image/svg+xml">',
         '<link rel="icon" href="/static/favicon-32.png" type="image/png" sizes="32x32">',
         '<link rel="apple-touch-icon" href="/static/apple-touch-icon.png">')
FILES = {"/static/favicon.svg": "image/svg+xml", "/static/favicon-32.png": "image/png", "/static/apple-touch-icon.png": "image/png",
         "/static/favicon.ico": ("image/x-icon", "image/vnd.microsoft.icon")}


def head(html):
    return html[:html.index("</head>")]


def test_the_links_are_in_the_head_of_a_signed_in_page(admin, published):
    h = head(admin.get("/").text)
    for link in LINKS:
        assert link in h, link


def test_the_links_are_in_the_head_of_the_sign_in_page(anon, admin):
    h = head(anon.get("/login").text)
    for link in LINKS:
        assert link in h, link


def test_the_first_run_page_has_the_links(app, settings):
    from conftest import Browser
    h = head(Browser(app).get("/bootstrap").text)
    for link in LINKS:
        assert link in h, link


@pytest.mark.parametrize("path", list(FILES) + ["/favicon.ico"])
def test_each_file_is_served_without_a_session(anon, path):
    r = anon.get(path, follow_redirects=False)
    assert r.status_code == 200, (path, r.status_code, r.headers.get("location"))
    want = FILES.get(path, FILES["/static/favicon.ico"])
    ctype = r.headers["content-type"].split(";")[0].strip()
    assert ctype in (want if isinstance(want, tuple) else (want,)), (path, ctype)
    assert len(r.content) > 0


def test_favicon_ico_is_the_static_icon(anon):
    with open(os.path.join(STATIC, "favicon.ico"), "rb") as fh:
        assert anon.get("/favicon.ico").content == fh.read()


def test_the_ico_holds_a_16_and_a_32_pixel_png():
    import struct
    data = open(os.path.join(STATIC, "favicon.ico"), "rb").read()
    reserved, kind, count = struct.unpack("<HHH", data[:6])
    assert (reserved, kind, count) == (0, 1, 2)
    sizes = []
    for i in range(count):
        w, h, _, _, _, _, size, offset = struct.unpack("<BBBBHHII", data[6 + 16 * i:22 + 16 * i])
        assert data[offset:offset + 8] == b"\x89PNG\r\n\x1a\n" and offset + size <= len(data)
        sizes.append((w, h))
    assert sorted(sizes) == [(16, 16), (32, 32)]


def test_the_svg_has_no_style_script_or_external_reference():
    svg = open(os.path.join(STATIC, "favicon.svg"), encoding="utf-8").read()
    low = svg.lower()
    assert "<style" not in low and "style=" not in low and "<script" not in low and "javascript:" not in low
    assert "href" not in low and "url(" not in low and "<image" not in low and "<foreignobject" not in low
    assert "@import" not in low and "<metadata" not in low and "data:" not in low
    assert re.findall(r"https?://[^\"' ]+", svg) == ["http://www.w3.org/2000/svg"]


def test_the_png_files_carry_no_text_chunks():
    for name, size in (("favicon-32.png", 32), ("apple-touch-icon.png", 180)):
        data = open(os.path.join(STATIC, name), "rb").read()
        assert data[:8] == b"\x89PNG\r\n\x1a\n"
        assert int.from_bytes(data[16:20], "big") == size and int.from_bytes(data[20:24], "big") == size
        for chunk in (b"tEXt", b"iTXt", b"zTXt", b"eXIf"):
            assert chunk not in data, (name, chunk)
