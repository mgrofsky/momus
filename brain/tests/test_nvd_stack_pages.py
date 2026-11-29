"""Where a person sees the lookups of the detected stack: each component's state in words on the asset page and in
GET /api/v1/assets/{host}, the per-version list for a product version, the Settings rows, the documented product
list kept equal to the map, and the analyst's tools unchanged by stored lookups."""
import json
import os
import re
import sqlite3

import pytest

import fixtures
from app.nvd import client as C, products, views
from conftest import make_settings
from nvd_helpers import Clock, FakeNVD, app_db, step
from test_nvd_stack import snapshot_with

HOST = "target.demo.test"
ROWS = [(HOST, "PHP", "8.1.10"), (HOST, "nginx", "1.18.0"), (HOST, "Joomla", "4.2.0"), (HOST, "OpenSSH", "8.9p1"),
        (HOST, "Caddy", "2.7.6"), (HOST, "jQuery", None), (HOST, "OpenSSL", "1.1.1"), (HOST, "Drupal", "10.1.0")]


@pytest.fixture
def settings(tmp_path):
    return make_settings(tmp_path, nvd_lookups=True)


def confirm_shown(b):
    sha = re.search(r'name="statement_sha256" value="([0-9a-f]{64})"', b.get("/settings").text).group(1)
    return b.post("/settings/nvd/consent", data={"confirm": "yes", "statement_sha256": sha})


def lookups_by_name(b):
    r = b.get(f"/api/v1/assets/{HOST}")
    assert r.status_code == 200
    return {(c["name"], c["version"]): c["lookup"] for c in r.json()["components"]}


def test_each_component_shows_its_lookup_state_in_words(settings, admin):
    snapshot_with(settings, ROWS)
    # not confirmed yet
    lk = lookups_by_name(admin)
    assert lk[("PHP", "8.1.10")] == {"state": "not-looked-up", "reason": "unconfirmed", "product": "php", "count": None,
                                     "words": views.WORDS["unconfirmed"]}
    assert lk[("Caddy", "2.7.6")]["reason"] == "not-in-map" and lk[("Caddy", "2.7.6")]["product"] is None
    assert lk[("OpenSSH", "8.9p1")]["reason"] == "version-form" and lk[("OpenSSH", "8.9p1")]["product"] == "openssh"
    assert lk[("jQuery", None)]["reason"] == "no-version"
    assert lk[("OpenSSL", "1.1.1")]["reason"] == "openssl-1"
    assert confirm_shown(admin).status_code == 303
    lk = lookups_by_name(admin)
    assert lk[("PHP", "8.1.10")]["state"] == "waiting" and lk[("PHP", "8.1.10")]["words"] == "Waiting for the first answer."

    def answer(request):
        import httpx2
        if "drupal" in str(request.url):
            return httpx2.Response(503)
        return nvd.recorded_answer(request)
    nvd, clock = FakeNVD(), Clock()
    nvd.answer = answer
    for _ in range(6):
        step(settings, nvd, clock)
        clock.t += 400                      # past any back-off
    lk = lookups_by_name(admin)
    php = lk[("PHP", "8.1.10")]
    assert php["state"] == "looked-up" and php["product"] == "php" and isinstance(php["count"], int) and php["count"] > 0
    assert php["words"] == f"Looked up: {php['count']} CVE(s) match this version."
    assert lk[("nginx", "1.18.0")]["state"] == "looked-up"
    assert lk[("Joomla", "4.2.0")] == {"state": "looked-up", "reason": "looked-up", "product": "joomla", "count": 0,
                                       "words": "Looked up: 0 CVE(s) match this version."}
    drupal = lk[("Drupal", "10.1.0")]
    assert drupal["state"] == "failed" and drupal["words"] == f"Failed: {C.REASONS['http-status']}."
    html = admin.get(f"/assets/{HOST}").text
    assert "Vulnerability lookup" in html and php["words"] in html
    assert f'href="/lookups/php/8.1.10"' in html and views.WORDS["not-in-map"] in html
    assert views.WORDS["version-form"] in html and views.WORDS["openssl-1"] in html
    assert 'href="/docs/data-flows#products-vulnerability-lookups-look-up"' in html


def test_lookups_off_say_so_on_the_asset_page(tmp_path):
    from conftest import Browser, bootstrap_token, PASSWORD, ORIGIN
    from app.web import create_app
    s = make_settings(tmp_path)
    snapshot_with(s, ROWS)
    app = create_app(s, start_background=False)
    b = Browser(app)
    pre = b.pre_token("/bootstrap")
    b.c.post("/bootstrap", data={"token": bootstrap_token(s), "username": "admin", "password": PASSWORD, "password2": PASSWORD,
                                 "owner_rule": "yes", "csrf": pre}, headers={"Origin": ORIGIN})
    b.refresh_csrf()
    lk = lookups_by_name(b)
    assert lk[("PHP", "8.1.10")]["reason"] == "off" and lk[("Caddy", "2.7.6")]["reason"] == "not-in-map"
    assert views.WORDS["off"] in b.get(f"/assets/{HOST}").text
    assert b.get("/lookups/php/8.1.10").status_code == 404


def test_the_per_version_list_for_a_product_version(settings, admin):
    snapshot_with(settings, ROWS)
    confirm_shown(admin)
    nvd, clock = FakeNVD(), Clock()
    for _ in range(8):
        step(settings, nvd, clock)
        clock.t += 10
    html = admin.get("/lookups/php/8.1.10").text
    assert "Candidate CVEs for PHP 8.1.10" in html and re.search(r'href="https://nvd\.nist\.gov/vuln/detail/CVE-', html)
    assert f'<a href="/assets/{HOST}"><code>{HOST}</code></a>' in html
    assert "This product uses the NVD API but is not endorsed or certified by the NVD." in html
    for bad in ("/lookups/tomcat/9.0.1", "/lookups/php/8.1.10p1", "/lookups/PHP/8.1.10", "/lookups/php/10.89.47.10"):
        assert admin.get(bad).status_code in (404, 422), bad


def test_settings_shows_the_map_size_and_the_queue(settings, admin):
    html = admin.get("/settings").text
    assert re.search(rf'products in the map</dt><dd><a href="/docs/data-flows#products-vulnerability-lookups-look-up">{len(products.TABLE)}</a>', html)
    assert "queued (Look up now)" in html and "lookups cached" in html


def test_the_documented_product_list_is_the_map():
    with open(os.path.join(fixtures.REPO, "docs", "data-flows.md"), encoding="utf-8") as fh:
        text = fh.read()
    section = text.split("### Products vulnerability lookups look up", 1)[1].split("\n#", 1)[0]
    rows = [ln for ln in section.splitlines() if ln.startswith("| ") and not ln.startswith("| Product |")]
    got = []
    for ln in rows:
        cells = [c.strip() for c in ln.strip("|").split("|")]
        got.append((cells[0], [c.strip("` ") for c in cells[1].split(",")], [c.strip("` ") for c in cells[2].split(",")]))
    want = [(name, list(comps), [f"{v}:{p}" for v, p in pairs]) for _, name, comps, pairs in products.TABLE]
    assert got == want


# ---------------------------------------------------------------- the analyst's tools do not change
def test_every_analyst_tool_gives_the_same_bytes_with_and_without_lookups_stored(tmp_path):
    from analyst_helpers import lab_settings
    from test_analyst_ignores_reasons import CALLS
    from app import queries, snapshot
    from app.analyst import tools as toolsm
    from app.web import create_app

    def outputs(path, with_lookups):
        s = lab_settings(path, nvd_lookups=True)
        snapshot_with(s, ROWS)
        create_app(s, start_background=False)
        if with_lookups:
            from nvd_helpers import confirm
            confirm(s)
            nvd, clock = FakeNVD(), Clock()
            for _ in range(8):
                step(s, nvd, clock)
                clock.t += 10
            assert app_db(s).execute("SELECT COUNT(*) FROM nvd_lookups WHERE state='answered'").fetchone()[0] >= 2
        st = snapshot.current(s.published_dir, s.snapshot_cache)
        ctx = toolsm.Ctx(st, toolsm.app_db_readonly(s.db_path), s.published_dir, False)
        out = [json.dumps(toolsm.call(ctx, name, args), ensure_ascii=False, default=str) for name, args in CALLS]
        c = snapshot.connect(st)
        try:
            out.append(json.dumps(queries.brief_facts(c), ensure_ascii=False, default=str))
        finally:
            c.close()
        return out

    without, with_ = outputs(tmp_path / "without", False), outputs(tmp_path / "with", True)
    for a, b in zip(without, with_):
        assert a == b
    assert any('"PHP"' in a for a in without)                              # the components are in the tools' output
    assert all("lookup" not in a and "looked-up" not in a for a in with_)
