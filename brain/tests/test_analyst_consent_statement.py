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


def test_both_statements_say_what_a_scoped_brief_sends_and_name_the_per_domain_setting():
    for base in (Settings(analyst_provider="anthropic", analyst_model="m-1"), VERTEX):
        assert consent.SCOPE_PART in consent.statement(base)
        assert "MOMUS_ANALYST_AUTO_BRIEF_PER_DOMAIN" not in consent.statement(base)          # no automatic brief, no per-domain setting
        on = dataclasses.replace(base, analyst_auto_brief=True)
        assert "(MOMUS_ANALYST_AUTO_BRIEF=1) as one brief for all domains (MOMUS_ANALYST_AUTO_BRIEF_PER_DOMAIN=0)" in consent.statement(on)
        per = consent.statement(dataclasses.replace(on, analyst_auto_brief_per_domain=True))
        assert ("(MOMUS_ANALYST_AUTO_BRIEF=1) as one brief per verified domain (MOMUS_ANALYST_AUTO_BRIEF_PER_DOMAIN=1, at most 20 domains "
                "per snapshot)") in per
        assert "metadata-only, automatic-brief or per-domain setting" in per
    assert "sends only that domain's hosts" in consent.SCOPE_PART and "names another of your domains" in consent.SCOPE_PART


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
    on = dataclasses.replace(s, analyst_auto_brief=True)
    confirm(on)
    assert consent.current(db, on) and not consent.current(db, dataclasses.replace(on, analyst_auto_brief_per_domain=True))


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
GOLDEN = {   # SHA-256 of each statement for _golden_settings(); "all" = metadata-only, automatic brief, proxy; "per" = "all" with
    # the automatic brief per domain
    ("anthropic", "plain"): "28ce272393a653d8c263a3d31e7a4d4182210de0a2afeb353f6e7e888923e077",
    ("anthropic", "all"): "86e4299292da050c4f7443b0031c4c84dbeea728a91060ebc6f437c641f5068e",
    ("anthropic", "per"): "d4abd0a9082b7ca2324d1ba872cc926c725ab4baf5737abf1a39f51a503ddb24",
    ("openai", "plain"): "ca2cdebdbda0af07510ce3ef24dfe247fe5e867d869c8701ac456f0c0721b14f",
    ("openai", "all"): "6f9a34daa76eb738d1e552a41ce032d429a6b90460667bb6dd35a724e99b0359",
    ("openai", "per"): "6a22b3ab908f66b681a7a24c10b605e57160795ce55549b2c65013f42241e23f",
    ("gemini", "plain"): "65ac0267b355d19e870de65d120c3bc11a43d2302ac6722e69921aff3608cdd0",
    ("gemini", "all"): "a4af3a74bb2ca52fc6568b74a6fc4b998b873ce2be83c8e1a562e45d81a89f3e",
    ("gemini", "per"): "69a9a5946104d8c834f978e6d63695ec07fbf985e47617778bcfc527b67150df",
    ("bedrock", "plain"): "f18bd76809d35192b9d9adf3e60d3c688f9c0c8c73420236a0a29eee5242680a",
    ("bedrock", "all"): "a22e66720fa00e73eaf10d404f6fef9ede97414995c167faeebe019528b6305e",
    ("bedrock", "per"): "b48ff26badb522776eca5c262d2bd0e79862beae07ce241cf1548a32eb52bd3e",
}
BEFORE_REPORT = {   # the same statements before they named the vulnerability report and its tools
    ("anthropic", "plain"): "c9b90ba509e8af76b8bcbffecc353b98b123c4d3fea863694b6d5050a1493f2d",
    ("anthropic", "all"): "2ff3e71716541d59d0af76ba8b4a70abdc9cfd70ddc034138034f33e7e4ffb26",
    ("anthropic", "per"): "0150c02bd98fbbfff843f70ad0292bb7e20f3f68660804dac45613cbc09c9743",
    ("openai", "plain"): "251d81c9fe279f42729a5be72bd3a327e3cdcd3d46e3807c9f850f3a8fc9d7ca",
    ("openai", "all"): "84d16423f129dee809b10698c5ecd5478dd13a7c19db2164801b2408de9539e8",
    ("openai", "per"): "1332e60b1f31be3d18e3d4393f3ff4291cde859308e4408b711a798ca1981e52",
    ("gemini", "plain"): "483d10c1b2a1d384604cf413f94488232e56c73b4b0b9333eecc4dfc886be99c",
    ("gemini", "all"): "e7caa956701ea8aa3ec633889466d5fab9b1bbf1f7afa2e005a0f7d692a73c11",
    ("gemini", "per"): "c67345009f66f94b8fd8f357ed4594033c2a681ccdb9306f4014a94296e78f29",
    ("bedrock", "plain"): "504ecf7751f944f25d4532fd755c9d660f56ff3d1b3ef0553db819fc187dcce3",
    ("bedrock", "all"): "dd4cdde2f39ca60db3f0a6944063b5ed14356124fd6cf0ced2711247ca597be0",
    ("bedrock", "per"): "ea992c02fd7a16fa3ba6d87dc03bc0229debc59481083ee809b7f4e8ad28b0e7",
}
BEFORE_BRIEF_SCOPE = {   # the same statements before they said what a brief for one domain sends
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
    if variant in ("all", "per"):
        s = dataclasses.replace(s, analyst_metadata_only=True, analyst_auto_brief=True, analyst_proxy="http://egress-proxy:3128",
                                analyst_auto_brief_per_domain=variant == "per")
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


def test_a_confirmation_of_a_statement_from_before_the_stack_tools_or_the_brief_scope_no_longer_counts(tmp_path, capsys):
    import json
    s = lab_settings(tmp_path)
    from app.web import create_app
    create_app(s, start_background=False)
    db = app_db(s)
    for (provider, variant), sha in list(BEFORE_STACK_TOOLS.items()) + list(BEFORE_BRIEF_SCOPE.items()) + list(BEFORE_REPORT.items()):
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


def test_both_statements_name_the_report_and_what_its_tools_send():
    for base in (Settings(analyst_provider="anthropic", analyst_model="m-1"), VERTEX):
        t = consent.statement(base)
        assert "a brief, a report or a chat answer" in t and consent.STACK_PART in t
        for words in ("for a vulnerability report also the hosts that run a product version", "whether each waits for approval",
                      "profiles of up to four hosts at a time", "the components past end of life"):
            assert words in t, words
    assert consent.SCOPE_PART.startswith("A brief or a report for one verified domain sends only that domain's hosts")
