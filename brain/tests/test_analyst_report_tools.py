"""The report's four tools (software_hosts, software_cves, host_profiles, end_of_life): offered to a report run only,
read-only, on the run's pinned snapshot only, capped, scope-filtered, no text from NVD, target text only in the
untrusted part (omitted in metadata-only mode), every data string a strict value, every field placed by the
statement, and the fifteen other tools' output and the brief's prompts unchanged."""
import json
import os

import pytest

import fixtures
from analyst_helpers import confirm as analyst_confirm, edit_snapshot, final, mock, run, tool
from app import candidates as C, db as dbm, snapshot
from app.analyst import prompts, tools as toolsm
from app.llm import base
from app.nvd import store
from test_analyst_stack_tools import (NVD_CANARY, ctx_of, plant_nvd_text, seed_many, settings, setup_stack,  # noqa: F401
                                      trap_current, tree_digest, write)
from test_candidates import HOSTS

NEW = ("software_hosts", "software_cves", "host_profiles", "end_of_life")
CALLS = (("software_hosts", {"product": "php"}), ("software_cves", {"product": "php", "version": "8.1.10"}),
         ("host_profiles", {"hostnames": list(HOSTS)}), ("end_of_life", {}))


def eol(s, host, name, version, date="2022-11-28"):
    """Mark a component of the newest run past end of life."""
    run_id = json.load(open(os.path.join(s.published_dir, "snapshots", "latest.json")))["run_id"]
    edit_snapshot(s.published_dir, [("UPDATE asset_components SET eol=1, eol_date=? WHERE run_id=? AND hostname=? AND name=? AND version=?",
                                     (date, run_id, host, name, version))], run=run_id)


# ---------------------------------------------------------------- the registry per kind
def test_the_report_tools_are_offered_to_a_report_run_only():
    assert set(toolsm.REPORT_TOOLS) == set(NEW) == set(toolsm.REPORT_UNTRUSTED_FIELDS)
    assert not set(NEW) & set(toolsm.TOOLS)
    assert set(toolsm.registry("brief")) == set(toolsm.registry("chat")) == set(toolsm.TOOLS)
    assert set(toolsm.registry("report")) == set(toolsm.TOOLS) | set(NEW)
    for kind in ("brief", "chat"):
        assert set(prompts.turn_schema(kind)["properties"]["tool"]["enum"]) == set(toolsm.TOOLS) | {"none"}
        assert not any(n in prompts.tool_list_text(kind) for n in NEW)
    assert set(prompts.turn_schema("report")["properties"]["tool"]["enum"]) == set(toolsm.TOOLS) | set(NEW) | {"none"}
    assert all(f"- {n}:" in prompts.tool_list_text("report") for n in NEW)
    for name, (fn, desc, schema) in toolsm.REPORT_TOOLS.items():
        assert callable(fn) and desc and schema["type"] == "object" and schema["additionalProperties"] is False
        assert fn.__module__ == "app.analyst.tools"           # under the module's import and writer checks (test_analyst_tools)


def test_a_report_tool_in_a_brief_or_chat_run_is_refused_like_an_unknown_tool(settings, app, admin):
    setup_stack(settings)
    c = ctx_of(settings)
    for name, args in CALLS:
        for kind in ("brief", "chat"):
            with pytest.raises(toolsm.ToolError) as e:
                toolsm.call(c, name, args, kind=kind)
            assert str(e.value) == "There is no tool with that name."
            with pytest.raises(toolsm.ToolError):
                toolsm.call(c, name, args)                    # the default is a brief's list
        assert toolsm.call(c, name, args, kind="report")["tool"] == name
    analyst_confirm(settings)
    for kind in ("brief", "chat"):
        r = run(settings, mock([tool("software_hosts", {"product": "php"}, kind=kind), final(kind)]), kind=kind,
                question="q" if kind == "chat" else None)
        st = r["steps_rows"][0]
        # the brief's and the chat's answer schema does not list the tool, so the answer is invalid before any call
        assert r["outcome"] == "ok" and st["kind"] == "invalid" and st["tool"] is None and st["arguments"] is None
        assert st["error"] == base.E_BAD and "software_hosts" not in r["tools_json"]


# ---------------------------------------------------------------- each tool
def test_software_hosts_lists_the_hosts_running_a_product(settings, app, admin):
    setup_stack(settings)
    write(settings, "INSERT INTO approved_hosts(hostname, created_by, created_at) VALUES('b.demo.test', 'admin', 'x')")
    run_id = json.load(open(os.path.join(settings.published_dir, "snapshots", "latest.json")))["run_id"]
    edit_snapshot(settings.published_dir, [("UPDATE asset_observations SET class='unverified', title=? WHERE hostname IN ('a.demo.test', 'b.demo.test')",
                                            ("Shop " + fixtures.HOSTILE,))], run=run_id)
    c = ctx_of(settings)
    r = toolsm.call(c, "software_hosts", {"product": "php"}, kind="report")
    d = r["data"]
    assert d["product"] == "php" and d["product_name"] == "PHP" and d["hosts_total"] == 2 and d["more"] is False
    assert [(h["hostname"], h["versions"], h["class"], h["waiting"]) for h in d["hosts"]] == [
        ("a.demo.test", ["8.1.10"], "unverified", True), ("b.demo.test", ["8.1.10"], "unverified", False)]
    assert "Shop" in r["untrusted"]["a.demo.test"]["title"] and "<script>" not in json.dumps(d)
    assert toolsm.call(c, "software_hosts", {"product": "php", "version": "8.1.11"}, kind="report")["data"]["hosts"] == []
    assert [h["hostname"] for h in toolsm.call(c, "software_hosts", {"product": "nginx"}, kind="report")["data"]["hosts"]] == ["a.demo.test"]
    for bad in ({}, {"product": "Widget Server"}, {"product": "php", "version": "8.x"}, {"product": "php", "limit": 101}):
        with pytest.raises(toolsm.ToolError) as e:
            toolsm.call(c, "software_hosts", bad, kind="report")
        assert str(e.value).startswith("Invalid arguments"), bad


def test_software_hosts_is_capped(settings, app, admin):
    rows = [(f"h{i:03d}.demo.test", "PHP", "8.1.10") for i in range(130)]
    setup_stack(settings, rows=rows, answers=False, feeds=False)
    r = toolsm.call(ctx_of(settings), "software_hosts", {"product": "php"}, kind="report")
    d = r["data"]
    assert d["hosts_total"] == 130 and len(d["hosts"]) == toolsm.SOFTWARE_HOSTS_CAP and d["more"] is True and "truncated" not in r
    assert len(toolsm.call(ctx_of(settings), "software_hosts", {"product": "php", "limit": 5}, kind="report")["data"]["hosts"]) == 5


def test_software_cves_lists_one_versions_candidates_known_exploited_first_with_no_nvd_text(settings, app, admin):
    setup_stack(settings)
    plant_nvd_text(settings)
    C.forget()
    c = ctx_of(settings)
    r = toolsm.call(c, "software_cves", {"product": "php", "version": "8.1.10"}, kind="report")
    d = r["data"]
    assert r["untrusted"] == {} and d["confidence"] == "possible" and d["total"] >= 2
    rows = d["candidates"]
    assert rows[0]["cve"] == "CVE-2024-4577" and rows[0]["known_exploited"] is True and rows[0]["kev_added"] == "2024-06-12"
    assert rows[0]["hosts_total"] == 2 and rows[0]["epss"] == 0.9
    kev = [x["known_exploited"] for x in rows]
    assert kev == sorted(kev, reverse=True)
    rest = [x for x in rows if not x["known_exploited"]]
    assert [x["cvss"] or -1 for x in rest] == sorted([x["cvss"] or -1 for x in rest], reverse=True)
    assert set(rows[0]) == {"cve", "cvss", "severity", "known_exploited", "kev_added", "epss", "published", "hosts_total", "template"}
    assert NVD_CANARY not in json.dumps(r) and "nvd-reference" not in json.dumps(r)
    assert toolsm.call(c, "software_cves", {"product": "nginx", "version": "1.18.0"}, kind="report")["data"]["candidates"] == []
    for bad in ({"product": "php"}, {"version": "8.1.10"}, {"product": "php", "version": "8.1.10", "limit": 51}):
        with pytest.raises(toolsm.ToolError):
            toolsm.call(c, "software_cves", bad, kind="report")


def test_software_cves_is_capped(settings, app, admin):
    setup_stack(settings)
    seed_many(settings, 70)
    C.forget()
    r = toolsm.call(ctx_of(settings), "software_cves", {"product": "php", "version": "8.1.10"}, kind="report")
    d = r["data"]
    assert len(d["candidates"]) == toolsm.SOFTWARE_CVES_CAP and d["more"] is True and d["total"] > 70 and "truncated" not in r


def test_host_profiles_reads_up_to_four_hosts_and_refuses_an_unknown_one(settings, app, admin):
    setup_stack(settings)
    c = ctx_of(settings)
    r = toolsm.call(c, "host_profiles", {"hostnames": ["target.demo.test", "a.demo.test"]}, kind="report")
    t, a = r["data"]["hosts"]
    assert t["hostname"] == "target.demo.test" and t["class"] == "owned" and t["waiting"] is False and t["addresses"]
    assert {f["finding_key"] for f in t["findings"]} == {fixtures.K["env"], fixtures.K["git"], fixtures.K["cfg"]}
    assert t["ports"][0]["port"] == 80 and t["certificates"][0]["days_left"] == 365
    assert {(x["product"], x["version"]) for x in a["components"]} >= {("php", "8.1.10"), ("nginx", "1.18.0")}
    assert "title" in r["untrusted"][fixtures.K["env"]]
    for bad, msg in (({"hostnames": ["target.demo.test", "nope.demo.test"]}, "No host with that name in the snapshot: hostnames[1]."),
                     ({"hostnames": ["a.demo.test", "a.demo.test"]}, "Name each host once.")):
        with pytest.raises(toolsm.ToolError) as e:
            toolsm.call(c, "host_profiles", bad, kind="report")
        assert str(e.value) == msg
    for bad in ({"hostnames": []}, {"hostnames": [f"h{i}.demo.test" for i in range(5)]}, {"hostnames": ["A.DEMO.TEST"]}):
        with pytest.raises(toolsm.ToolError) as e:
            toolsm.call(c, "host_profiles", bad, kind="report")
        assert str(e.value).startswith("Invalid arguments")


def test_host_profiles_at_every_cap_fit_one_result(settings, app, admin):
    names = [f"{'p' * 60}{i}.{'q' * 62}.{'r' * 62}.{'s' * 55}.demo.test" for i in range(toolsm.PROFILE_HOSTS)]
    assert all(len(h) == 253 for h in names)
    rows = [(h, f"Gadget-{'g' * 90}{j}", f"100000.100000.100000.{j}") for h in names for j in range(30)]
    setup_stack(settings, rows=rows, answers=False, feeds=False)
    run_id = json.load(open(os.path.join(settings.published_dir, "snapshots", "latest.json")))["run_id"]
    sql = []
    for n, h in enumerate(names):
        sql.append(("UPDATE asset_observations SET apex=?, ips=?, title=?, server=? WHERE run_id=? AND hostname=?",
                    (h, json.dumps([f"2001:db8:{n}::{i}" for i in range(20)]), "T" * 600, "S" * 600, run_id, h)))
        for j in range(30):
            sql.append(("INSERT INTO host_ports(run_id, hostname, ip, port, proto, service, product, risky, web) VALUES(?,?,?,?,?,?,?,?,?)",
                        (run_id, h, "2001:db8::1", 10000 + j, "tcp", "x", "x", 1, 0)))
            sql.append(("INSERT INTO findings VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (f"{n:02d}{j:02d}" + "e" * 60, h, "demo.test", "nuclei", "c" * 100, 10000 + j, "F" * 600, "high",
                         json.dumps([f"CVE-2099-{1000000 + k}" for k in range(20)]), run_id, run_id, "open", None)))
    edit_snapshot(settings.published_dir, sql, run=run_id)
    r = toolsm.call(ctx_of(settings), "host_profiles", {"hostnames": names}, kind="report")
    # at every cap the data part still fits (the untrusted part, dropped first by the result cap, may not)
    assert "omitted" not in r["data"] and len(json.dumps(r)) <= toolsm.MAX_RESULT_CHARS, len(json.dumps(r))
    assert len(r["data"]["hosts"]) == toolsm.PROFILE_HOSTS
    for h in r["data"]["hosts"]:
        assert len(h["components"]) == len(h["ports"]) == len(h["findings"]) == toolsm.PROFILE_ROWS


def test_end_of_life_groups_components_past_end_of_life(settings, app, admin):
    setup_stack(settings)
    eol(settings, "a.demo.test", "PHP", "8.1.10")
    eol(settings, "b.demo.test", "PHP", "8.1.10")
    eol(settings, "a.demo.test", "Widget Server", "4.2", date="2020-01-01")
    r = toolsm.call(ctx_of(settings), "end_of_life", {}, kind="report")
    d = r["data"]
    assert d["components_total"] == 2
    first, second = d["components"]
    assert (first["product"], first["version"], first["hosts_total"], first["hosts"], first["eol_date"]) == (
        "php", "8.1.10", 2, ["a.demo.test", "b.demo.test"], "2022-11-28")
    assert second["product"] is None and second["hosts"] == ["a.demo.test"]
    assert "Widget Server" in r["untrusted"]["eol#1"]["name"] and "eol#0" not in r["untrusted"]
    assert toolsm.call(ctx_of(settings), "end_of_life", {"limit": 1}, kind="report")["data"]["more"] is True


# ---------------------------------------------------------------- shared rules
def test_metadata_only_omits_every_untrusted_part_and_keeps_the_data(settings, app, admin):
    setup_stack(settings)
    eol(settings, "a.demo.test", "Widget Server", "4.2")
    full, meta = ctx_of(settings), ctx_of(settings, metadata_only=True)
    for name, args in CALLS:
        a, b = toolsm.call(full, name, args, kind="report"), toolsm.call(meta, name, args, kind="report")
        assert b["untrusted"] == toolsm.METADATA_ONLY and a["data"] == b["data"], name


def test_every_string_in_the_report_tools_data_is_a_strict_value(settings, app, admin):
    from test_analyst_redaction_segments import STACK_VOCAB, strict, strings
    setup_stack(settings)
    eol(settings, "a.demo.test", "PHP", "8.1.10")
    c = ctx_of(settings)
    bad, seen = [], 0
    for name, args in CALLS + (("host_profiles", {"hostnames": ["target.demo.test", "shadow.demo.test"]}),):
        for path, v in strings(toolsm.call(c, name, args, kind="report")["data"]):
            seen += 1
            if not strict(v, STACK_VOCAB):
                bad.append((name, path, v[:80]))
    assert seen > 30 and bad == []


def test_the_report_tools_write_nothing_start_no_lookup_and_read_only_the_pinned_snapshot(settings, app, admin, monkeypatch):
    setup_stack(settings)
    c = ctx_of(settings)
    seen = []
    for f in ("open_client", "step", "kick"):
        monkeypatch.setattr(store, f, lambda *a, _f=f, **k: seen.append(_f))
    trap_current(monkeypatch)
    C.forget()
    before = tree_digest(settings)
    for name, args in CALLS:
        toolsm.call(c, name, args, kind="report")
    assert tree_digest(settings) == before and seen == []


def test_a_snapshot_published_during_the_run_changes_nothing_they_return(settings, app, admin):
    setup_stack(settings)
    c = ctx_of(settings)
    before = [toolsm.call(c, n, a, kind="report") for n, a in CALLS]
    write_rows = [("INSERT INTO asset_components(run_id, hostname, category, name, version, source, evidence) "
                   "SELECT run_id, 'b.demo.test', 'other', 'PHP', '8.1.11', 'httpx', 'x' FROM runs ORDER BY seq DESC LIMIT 1", ())]
    run_id = json.load(open(os.path.join(settings.published_dir, "snapshots", "latest.json")))["run_id"]
    edit_snapshot(settings.published_dir, write_rows, run=run_id)
    assert snapshot.current(settings.published_dir, settings.snapshot_cache).info["sha256"] != c.snap_state.info["sha256"]
    assert [toolsm.call(c, n, a, kind="report") for n, a in CALLS] == before


def test_under_a_scope_they_return_only_the_domains_hosts(tmp_path):
    from app.analyst import scoping
    from test_analyst_scope import DEMO, OTHER, WWW, ctx, two_domains
    s = two_domains(tmp_path)
    w = dbm.connect(s.db_path)
    names = [r[0] for r in w.execute("SELECT name FROM domains")]
    w.close()
    run_id = json.load(open(os.path.join(s.published_dir, "snapshots", "latest.json")))["run_id"]
    edit_snapshot(s.published_dir, [("INSERT INTO asset_components(run_id, hostname, category, name, version, source, evidence) VALUES(?,?,?,?,?,?,?)",
                                     (run_id, h, "other", "PHP", "8.1.10", "httpx", "x")) for h in ("target.demo.test", WWW)], run=run_id)
    for domain, mine, other in ((DEMO, "target.demo.test", WWW), (OTHER, WWW, "target.demo.test")):
        c = ctx(s, scope=scoping.Scope(domain, names))
        hosts = [h["hostname"] for h in toolsm.call(c, "software_hosts", {"product": "php"}, kind="report")["data"]["hosts"]]
        assert hosts == [mine], domain
        with pytest.raises(toolsm.ToolError) as e:
            toolsm.call(c, "host_profiles", {"hostnames": [mine, other]}, kind="report")
        assert str(e.value) == "No host with that name in the snapshot: hostnames[1]."
        assert toolsm.call(c, "host_profiles", {"hostnames": [mine]}, kind="report")["data"]["hosts"][0]["hostname"] == mine
        text = json.dumps([toolsm.call(c, n, a, kind="report") for n, a in
                           (("software_hosts", {"product": "php"}), ("end_of_life", {}), ("software_cves", {"product": "php", "version": "8.1.10"}))])
        assert other not in text, domain


def test_the_statement_places_every_field_the_report_tools_return(settings, app, admin):
    from app.analyst import consent
    from test_analyst_scope import FIELD_CLASS, keys_of
    setup_stack(settings)
    eol(settings, "a.demo.test", "PHP", "8.1.10")
    c = ctx_of(settings)
    sent = set()
    for name, args in CALLS:
        keys_of(toolsm.call(c, name, args, kind="report")["data"], sent)
    assert not sorted(sent - set(FIELD_CLASS)), sorted(sent - set(FIELD_CLASS))
    for words in set(FIELD_CLASS.values()):
        assert words in consent.SCOPE_PART, words


def test_the_fifteen_tools_output_and_the_brief_prompts_are_unchanged(tmp_path):
    from test_analyst_stack_tools import GOLDEN, digests, old_ctx
    c, _ = old_ctx(tmp_path)
    assert digests(c) == GOLDEN
