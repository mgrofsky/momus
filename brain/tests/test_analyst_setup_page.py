"""The Analyst page with no provider (the default) is a working page: what the analyst does and does not do, what it
would send and to whom, and the set-up steps for each provider, each linking its section of the documentation page. No
error style. Past runs and proposals from an earlier configuration stay readable. The JSON consent route confirms only
the statement the caller read."""
import re

import pytest

from analyst_helpers import KEYS, app_db, confirm, final, lab_settings, run, tool
from app.analyst import consent
from app.llm.mock import MockProvider

PROVIDERS = (("Anthropic", "anthropic"), ("OpenAI", "openai"), ("Gemini API", "gemini-api"), ("Amazon Bedrock", "amazon-bedrock"),
             ("Vertex AI", "vertex-ai"))


def test_the_page_with_no_provider_explains_and_sets_up(admin, published):
    t = admin.get("/analyst").text
    sec = re.search(r'<section class="analyst-section" id="analyst-setup">.*?</section>', t, re.S).group(0)
    assert "never queues a scan" in sec and "A person accepts or rejects each one" in sec
    assert "What it sends, and to whom" in sec and '/docs/analyst#what-the-provider-receives' in sec
    for name, doc in PROVIDERS:
        assert f'<a href="/docs/analyst#{doc}">{name}</a>' in sec, name
    for setting in ("MOMUS_ANALYST_PROVIDER=vertex", "MOMUS_ANALYST_PROJECT", "MOMUS_ANALYST_CREDENTIALS_FILE", "MOMUS_ANALYST_REGION",
                    "MOMUS_ANALYST_API_KEY_FILE"):
        assert setting in sec, setting
    assert "Restart the brain" in sec and 'href="/settings#analyst"' in sec
    assert 'class="empty"' not in t and "not available" not in t and 'class="rule"' not in sec


def test_each_documentation_link_has_its_heading(admin):
    t = admin.get("/docs/analyst").text
    for name, doc in PROVIDERS:
        assert re.search(rf'<h3 id="{doc}"[^>]*>', t), doc
    assert 'id="what-the-provider-receives"' in t


def test_past_runs_and_proposals_stay_readable_with_no_provider(tmp_path, capsys):
    import dataclasses
    import fixtures
    from app.web import create_app
    from conftest import Browser, ORIGIN, PASSWORD, bootstrap_token
    s = lab_settings(tmp_path)
    fixtures.build_published(s.published_dir, hostile=False)
    create_app(s, start_background=False)
    confirm(s)
    r = run(s, MockProvider("mock-1", script=[tool("search_findings", {"state": "open"}),
                                               final("brief", proposals=[{"kind": "false_positive", "finding_key": KEYS["env"],
                                                                          "text": "Proposed in an earlier configuration.",
                                                                          "references": [{"kind": "finding", "id": KEYS["env"]}]}])]))
    off = dataclasses.replace(s, analyst_provider="none", analyst_model="")
    app = create_app(off, start_background=False)
    b = Browser(app)
    pre = b.pre_token("/bootstrap")
    assert b.c.post("/bootstrap", data={"token": bootstrap_token(off), "username": "admin", "password": PASSWORD, "password2": PASSWORD,
                                        "owner_rule": "yes", "csrf": pre}, headers={"Origin": ORIGIN}).status_code == 303
    t = b.get("/analyst").text
    assert 'id="analyst-setup"' in t and f'href="/analyst/runs/{r["id"]}"' in t
    pid = r["proposals_rows"][0]["id"]
    assert f'href="/analyst/proposals/{pid}"' in t
    assert b.get(f"/analyst/runs/{r['id']}").status_code == 200 and b.get(f"/analyst/proposals/{pid}").status_code == 200


@pytest.fixture
def lab_admin(tmp_path, capsys):
    import fixtures
    from app.web import create_app
    from conftest import Browser, ORIGIN, PASSWORD, bootstrap_token
    s = lab_settings(tmp_path)
    fixtures.build_published(s.published_dir, hostile=False)
    app = create_app(s, start_background=False)
    b = Browser(app)
    pre = b.pre_token("/bootstrap")
    assert b.c.post("/bootstrap", data={"token": bootstrap_token(s), "username": "admin", "password": PASSWORD, "password2": PASSWORD,
                                        "owner_rule": "yes", "csrf": pre}, headers={"Origin": ORIGIN}).status_code == 303
    b.refresh_csrf()
    return s, b


def test_the_json_consent_route_needs_the_statement_hash(lab_admin):
    s, b = lab_admin
    db = app_db(s)
    for body in ({"confirm": True}, {"confirm": True, "statement_sha256": "0" * 64}, {"confirm": True, "statement_sha256": ""}):
        r = b.api_post("/api/v1/settings/analyst/consent", body)
        assert r.status_code == 409 and r.json()["error"] == consent.E_CHANGED, body
    assert not consent.current(db, s)
    assert db.execute("SELECT COUNT(*) FROM audit_log WHERE action='analyst-consent'").fetchone()[0] == 0
    sha = b.get("/api/v1/settings").json()["analyst"]["statement_sha256"]
    assert sha == consent.statement_sha(s)
    r = b.api_post("/api/v1/settings/analyst/consent", {"confirm": True, "statement_sha256": sha})
    assert r.status_code == 200 and r.json()["confirmed"] is True and consent.current(db, s)
    assert b.api_post("/api/v1/settings/analyst/consent", {"confirm": False, "statement_sha256": sha}).status_code == 400
