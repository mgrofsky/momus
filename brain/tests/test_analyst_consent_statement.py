"""The consent statement says that host IP addresses are sent in every mode and that the
reasons people typed for manual marks are sent unless metadata-only is on; and the confirmation counts only while the
stored statement hash equals the hash of the statement as it reads now, so any change to it asks again."""
import dataclasses

from analyst_helpers import app_db, confirm, lab_settings
from app.analyst import consent
from app.config import Settings, from_env
from app.llm import factory


def test_the_statement_names_ip_addresses_in_every_mode_and_typed_mark_reasons():
    s = Settings(analyst_provider="anthropic", analyst_model="m-1")
    t = consent.statement(s)
    assert "IP addresses of your hosts (sent in every mode, metadata-only included)" in t
    assert "the reasons people typed for manual marks" in t
    m = consent.statement(dataclasses.replace(s, analyst_metadata_only=True))
    assert "IP addresses of your hosts (sent in every mode, metadata-only included)" in m
    assert "the reasons people typed for marks are not sent" in m


def test_the_statement_names_the_model_the_automatic_brief_and_the_proxy():
    s = Settings(analyst_provider="openai", analyst_model="m-1")
    assert "model m-1" in consent.statement(s) and "the automatic brief is off" in consent.statement(s)
    assert "automatically for each new scan snapshot" in consent.statement(dataclasses.replace(s, analyst_auto_brief=True))
    p = consent.statement(dataclasses.replace(s, analyst_proxy="http://egress:3128"))
    assert "through the proxy http://egress:3128" in p and "TLS inspection by the proxy is not supported" in p


def test_any_change_to_the_statement_asks_again(tmp_path, capsys):
    s = lab_settings(tmp_path)
    from app.web import create_app
    create_app(s, start_background=False)
    confirm(s)
    db = app_db(s)
    assert consent.current(db, s)
    for change in (dict(analyst_model="mock-2"),                 # a model change alone asks again
                   dict(analyst_auto_brief=True),                # ... and so did the automatic brief
                   dict(analyst_metadata_only=True),
                   dict(analyst_proxy="http://egress:3128")):
        changed = dataclasses.replace(s, **change)
        assert not consent.current(db, changed), change
    assert consent.current(db, s)


def test_the_proxy_setting_is_validated_and_an_invalid_value_stops_the_analyst():
    ok = {"http://egress-proxy:3128": "http://egress-proxy:3128", "HTTPS://Proxy.Example.Test:8443/": "https://proxy.example.test:8443",
          "http://[2001:db8::1]:3128": "http://[2001:db8::1]:3128", "http://192.0.2.10:8080": "http://192.0.2.10:8080"}
    for raw, norm in ok.items():
        s = from_env({"MOMUS_ANALYST_PROXY": raw})
        assert (s.analyst_proxy, s.analyst_proxy_invalid) == (norm, False), raw
    for bad in ("egress:3128", "socks5://egress:1080", "http://user:pw@egress:3128", "http://egress", "http://egress:3128/path",
                "http://egress:99999", "http://egress:3128?x=1", "http://-bad:3128", "ftp://egress:21"):
        s = from_env({"MOMUS_ANALYST_PROXY": bad, "MOMUS_ANALYST_PROVIDER": "anthropic", "MOMUS_ANALYST_MODEL": "m", "MOMUS_ANALYST_API_KEY": "k"})
        assert (s.analyst_proxy, s.analyst_proxy_invalid) == ("", True), bad
        assert factory.problem(s) == factory.E_PROXY


# ---------------------------------------------------------------- the statements of anthropic, openai, gemini and bedrock
GOLDEN = {   # SHA-256 of each statement for _golden_settings(); "all" = metadata-only, automatic brief, proxy
    ("anthropic", "plain"): "cf2de664cef7a30a79567659d1a3b2e137e13d4499682666483fd86c2bbe0e6b",
    ("anthropic", "all"): "47854fc66093f989e4129eb53db7f53d6cd5257131a0d192bd4542c72890349c",
    ("openai", "plain"): "002edc0cdaa21228b4f9542a8f7b28b2d691b296810a451e05e396eb71ad4fe0",
    ("openai", "all"): "d775d5b68a3b74ee9e8b087606e96aa12569c1868fc8fb28deda877103434f6b",
    ("gemini", "plain"): "c79190fa2d7998185bac6a6b45f70867892a6d27b32f114471c8cfd0ed402a45",
    ("gemini", "all"): "02a1d13318d38d69a329108f97633b343e292cb208836189d3b48dceff77ae90",
    ("bedrock", "plain"): "d1f68320291ea6abea8eb9f90bb5bc335d83dd85a0597d638a073a7c2fe88453",
    ("bedrock", "all"): "cf44b61778b9bd71973e17810a046517db06554a039f6d4064002a1ede332c5e",
}
BEFORE_STACK_TOOLS = {   # the same statements before they named what the stack tools send
    ("anthropic", "plain"): "d0c74cb525ab7e65a10035b973d6400f9243c2596a25f1f1454ace201fea7d42",
    ("anthropic", "all"): "f9e629ecf0cd3425f0bad31f76895cdcbc30203483188b35b6d6c021af9c26c1",
    ("openai", "plain"): "7e3068c146edeef0852bfb105d2109a75003842198ce4f65207c930689d4dfc9",
    ("openai", "all"): "b0d84df6f4f5edc017c9f56a79e8ae7eb7736a791b2833af3346a260c126718a",
    ("gemini", "plain"): "0ab5b1129fdec4837a0207decb7eef8552558abf36bc75708ee8f2928b253ec2",
    ("gemini", "all"): "4e8001f04c769f129e3ae1d22325a2820a35733bdd0d9e4730c0de09a038770d",
    ("bedrock", "plain"): "06c792ce1ed74e560550a9b86ab122dbce5406d21f1f5efe2d6b069cbcc8f9e1",
    ("bedrock", "all"): "59e9046188b7c27ebbf942498d01f0b4148052a1b50669c1e787830aa0c9d5fa",
}


def _golden_settings(provider, variant):
    s = Settings(analyst_provider=provider, analyst_model="m-1", analyst_region="eu-west-1" if provider == "bedrock" else "")
    if variant == "all":
        s = dataclasses.replace(s, analyst_metadata_only=True, analyst_auto_brief=True, analyst_proxy="http://egress-proxy:3128")
    return s


def test_the_anthropic_openai_gemini_and_bedrock_statements_match_their_golden_hashes():
    for (provider, variant), sha in GOLDEN.items():
        assert consent.statement_sha(_golden_settings(provider, variant)) == sha, (provider, variant)


def test_a_stored_confirmation_without_a_project_counts_for_the_other_providers(tmp_path, capsys):
    """For anthropic, openai, gemini and bedrock the stored row holds provider, region, metadata_only and statement_sha256."""
    import json
    s = lab_settings(tmp_path)
    from app.web import create_app
    create_app(s, start_background=False)
    db = app_db(s)
    for provider in ("anthropic", "openai", "gemini", "bedrock"):
        ps = _golden_settings(provider, "plain")
        old = {"provider": provider, "region": ps.analyst_region if provider == "bedrock" else "", "metadata_only": False,
               "statement_sha256": GOLDEN[(provider, "plain")]}
        db.execute("INSERT INTO settings(key, value, updated_by, updated_at) VALUES('analyst_consent', ?, 'admin', '2030-01-01T00:00:00Z') "
                   "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (json.dumps(old, sort_keys=True),))
        assert consent.current(db, ps), provider
        assert consent.basis(ps) == {k: v for k, v in old.items() if k != "statement_sha256"}


VERTEX = Settings(analyst_provider="vertex", analyst_model="gemini-test-model", analyst_project="example-project",
                  analyst_region="europe-west4")


def test_the_vertex_statement_names_the_project_the_location_and_both_hosts():
    t = consent.statement(VERTEX)
    assert "Google Cloud Vertex AI, project example-project, location europe-west4" in t
    assert "(europe-west4-aiplatform.googleapis.com and oauth2.googleapis.com), model gemini-test-model," in t
    assert "is sent, as the credential, to europe-west4-aiplatform.googleapis.com." in t
    assert "The service account key never leaves the brain" in t
    assert "the provider, its project or location, the model" in t and "not controlled" not in t
    assert "IP addresses of your hosts (sent in every mode, metadata-only included)" in t
    g = consent.statement(dataclasses.replace(VERTEX, analyst_region="global"))
    assert "location global (aiplatform.googleapis.com and oauth2.googleapis.com)" in g
    assert consent.GLOBAL_NOTE in g and "region where the data is processed is not controlled" in g
    p = consent.statement(dataclasses.replace(VERTEX, analyst_proxy="http://egress:3128"))
    assert "through the proxy http://egress:3128" in p


def test_a_change_of_vertex_project_or_region_asks_again(tmp_path, capsys):
    import json
    s = lab_settings(tmp_path)
    from app.web import create_app
    create_app(s, start_background=False)
    db = app_db(s)
    value = json.dumps({**consent.basis(VERTEX), "statement_sha256": consent.statement_sha(VERTEX)}, sort_keys=True)
    db.execute("INSERT INTO settings(key, value, updated_by, updated_at) VALUES('analyst_consent', ?, 'admin', '2030-01-01T00:00:00Z')",
               (value,))
    assert consent.current(db, VERTEX)
    assert consent.basis(VERTEX)["project"] == "example-project" and consent.basis(VERTEX)["region"] == "europe-west4"
    for change in (dict(analyst_project="other-project"), dict(analyst_region="us-central1"), dict(analyst_region="global"),
                   dict(analyst_model="gemini-other")):
        assert not consent.current(db, dataclasses.replace(VERTEX, **change)), change


def test_a_confirmation_of_a_statement_from_before_the_stack_tools_no_longer_counts(tmp_path, capsys):
    import json
    s = lab_settings(tmp_path)
    from app.web import create_app
    create_app(s, start_background=False)
    db = app_db(s)
    for (provider, variant), sha in BEFORE_STACK_TOOLS.items():
        ps = _golden_settings(provider, variant)
        assert consent.statement_sha(ps) != sha
        assert consent.statement_sha(ps) == GOLDEN[(provider, variant)]
        old = {**consent.basis(ps), "statement_sha256": sha}
        db.execute("INSERT INTO settings(key, value, updated_by, updated_at) VALUES('analyst_consent', ?, 'admin', '2030-01-01T00:00:00Z') "
                   "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (json.dumps(old, sort_keys=True),))
        assert not consent.current(db, ps), (provider, variant)
        new = {**consent.basis(ps), "statement_sha256": GOLDEN[(provider, variant)]}
        db.execute("UPDATE settings SET value=? WHERE key='analyst_consent'", (json.dumps(new, sort_keys=True),))
        assert consent.current(db, ps), (provider, variant)
