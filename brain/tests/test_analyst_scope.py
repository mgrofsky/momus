"""A brief for one domain or for all of them. The host-to-domain rule; every tool, counted fact, accepted note, prompt
and proposal of a scoped run holds only that domain's hosts and findings; the page and the API refuse an unknown or
unverified domain with the same sentence; the automatic brief per domain keeps its order, its cap and its record; and
with "all domains" every tool result, prompt, counted fact and stored record is byte for byte what it was before the
scope existed (golden digests)."""
import hashlib
import json
import os

import pytest

import fixtures
from analyst_helpers import KEYS, app_db, confirm, edit_snapshot, final, lab_settings, mock, tool
from app import db as dbm, snapshot
from app.analyst import runner, tools as toolsm
from app.web import create_app

DEMO, OTHER, PENDING = "demo.test", "other.test", "pending.test"
WWW, DEEP = "www.other.test", "app.eu.other.test"        # DEEP: a host under a subdomain of other.test
OK = {"www": "e1b2c3d4e5f6a7b8c9d0", "deep": "f1b2c3d4e5f6a7b8c9d0"}
DEMO_HOSTS = ("target.demo.test", "shadow.demo.test", "new.demo.test", "notice.demo.test")
OTHER_HOSTS = (WWW, DEEP, "new.other.test")
DEMO_KEYS = tuple(KEYS.values())
OTHER_KEYS = tuple(OK.values())
BIG = dict(analyst_max_steps=20, analyst_run_token_budget=5000000, analyst_daily_token_budget=50000000)


# ---------------------------------------------------------------- the two-domain fixture (frozen: the golden digests depend on it)
def _other_rows():
    out = []
    for rid, d in (("inv-1", 1), ("full-1", 2), ("full-2", 3)):
        for h, ip in ((WWW, "10.89.47.30"), (DEEP, "10.89.47.31")):
            out.append(("INSERT INTO asset_observations(run_id, hostname, apex, class, reason, ips, cnames, tech, waf, status_code, title, "
                        "server, urls, cert_expiry) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (rid, h, OTHER, "owned", "other reason " + h, json.dumps([ip]), "[]", json.dumps(["Other-httpd 2.0"]), "none", 200,
                         "Other title " + h, "Other-httpd/2.0", json.dumps([f"https://{h}/"]), "2031-02-01")))
            out.append(("INSERT INTO asset_components(run_id, hostname, category, name, version, source, evidence) VALUES(?,?,?,?,?,?,?)",
                        (rid, h, "web_server", "Other-httpd", "2.0", "header", "Server header")))
            out.append(("INSERT INTO host_ports(run_id, hostname, ip, port, proto, service, product, risky, web) VALUES(?,?,?,?,?,?,?,?,?)",
                        (rid, h, ip, 443, "tcp", "https", "Other", 0, 1)))
            out.append(("INSERT INTO certificates(run_id, hostname, port, subject, sans, issuer, key_type, key_bits, sig_alg, not_after, days_left, "
                        "expired, self_signed) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (rid, h, 443, "CN=" + h, json.dumps([h]), "Other CA", "RSA", 2048, "sha256WithRSAEncryption", "2030-02-01", 10, 0, 0)))
            out.append(("INSERT INTO dns_records(run_id, hostname, rtype, name, value, source, ttl) VALUES(?,?,?,?,?,?,?)",
                        (rid, h, "A", h, ip, "dnsx", 300)))
        out.append(("INSERT INTO domain_posture(run_id, apex, spf, spf_policy, dmarc, dmarc_policy, mx, nameservers) VALUES(?,?,?,?,?,?,?,?)",
                    (rid, OTHER, 1, "~all", 1, "reject", json.dumps(["mx.other.test"]), json.dumps(["ns1.other.test"]))))
    cols = ("run_id, finding_key, asset_class, matched, description, remediation, reference, tags, cvss, epss, kev, impact, likelihood, score, "
            "band, sla_days, state, raw_json, verdict, verification, exposure")
    q = "INSERT INTO finding_observations(" + cols + ") VALUES(" + ",".join("?" * 21) + ")"  # nosec B608 -- fixed column list in this test; values are bound

    def obs(rid, k, h, band, score, state):
        raw = {"template-id": "other-check", "matched-at": f"https://{h}/x", "timestamp": "2030-01-02T00:00:00Z"}
        return (q, (rid, k, "owned", f"https://{h}/x", "Other description " + h, "Other fix", "[]", json.dumps(["other"]), 9.0, 0.5, 1, 5, 5,
                    score, band, 3, state, json.dumps(raw), "confirmed", "matched", "data"))
    out.append(("INSERT INTO findings VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (OK["www"], WWW, OTHER, "nuclei", "other-check", 443, "Other finding on www", "critical", "", "full-2", "full-2", "open", None)))
    out.append(("INSERT INTO findings VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (OK["deep"], DEEP, OTHER, "http", "deep-check", 443, "Other finding on deep", "high", "", "full-1", "full-1", "fixed", "full-2")))
    out.append(obs("full-2", OK["www"], WWW, "Critical", 95, "new"))
    out.append(obs("full-1", OK["deep"], DEEP, "High", 85, "new"))
    return out


def two_domains(tmp_path, **kw):
    """The hostile fixture (demo.test) plus other.test with two hosts, one of them under a subdomain; the scope table
    with both verified and pending.test pending; notes, marks, a held-back file and a version watch over both."""
    s = lab_settings(tmp_path, **{**BIG, **kw})
    fixtures.build_published(s.published_dir, hostile=True)
    edit_snapshot(s.published_dir, _other_rows())
    pub = s.published_dir
    with open(os.path.join(pub, "held_back.json"), "w") as fh:
        json.dump({"schema": "momus-held-back-v2", "updated_at": "2030-01-01T00:00:00Z", "run_id": "full-2",
                   "hosts": [{"host": "new.demo.test", "reason": "not-approved", "ips": ["10.89.47.20"]},
                             {"host": "new.other.test", "reason": "not-approved", "ips": ["10.89.47.41"]}]}, fh)
    rows = fixtures.watch_doc(fixtures.WATCH_ID, "2030-01-02")["hosts"] + [
        {"hostname": WWW, "domain": OTHER, "version": "8.2.1", "verdict": "FAIL", "reason": "8.2.1 is below 8.2.20", "read_from": "http x-powered-by",
         "https_status": 200, "http_status": None, "server": "Other-httpd", "scan_db_version": "8.2.1", "source": "both"}]
    fixtures.write_watch_result(pub, fixtures.WATCH_ID, "2030-01-02", doc=fixtures.watch_doc(fixtures.WATCH_ID, "2030-01-02", hosts=rows))
    with open(os.path.join(pub, "scope_status.json"), "w") as fh:
        json.dump({"schema": "momus-scope-status-v1", "updated_at": "2030-01-01T00:00:00Z", "domains": {
            DEMO: {"state": "verified"}, OTHER: {"state": "verified"}, PENDING: {"state": "pending"}}}, fh)
    create_app(s, start_background=False)
    w = dbm.connect(s.db_path)
    for d in (DEMO, OTHER, PENDING):
        w.execute("INSERT INTO domains(name, kind, statement, attested_by, attested_at, created_by, created_at) VALUES(?, 'domain', 's', 'admin', "
                  "'2030-01-01T00:00:00Z', 'admin', '2030-01-01T00:00:00Z')", (d,))
    for k, body in ((KEYS["env"], "demo note"), (OK["www"], "other note"), (None, "general note")):
        w.execute("INSERT INTO notes(finding_key, body, source, accepted_by, created_at) VALUES(?, ?, 'human', 'admin', '2030-01-01T00:00:00Z')",
                  (k, body))
    for k in (KEYS["git"], OK["www"]):
        w.execute("INSERT INTO finding_marks(finding_key, kind, reason, evidence_fp, run_id, run_seq, created_by, created_at) "
                  "VALUES(?, 'accepted_risk', ?, 'x', 'full-2', 3, 'admin', '2030-01-01T00:00:00Z')", (k, "typed reason " + k))
    w.close()
    return s


NESTED = "eu.other.test"                  # a scope domain nested under other.test; DEEP belongs to it
SHARED = "mail.other.test"                # a host of other.test on the same address as target.demo.test
SHARED_IP = "10.89.47.10"
NOTE_TEXT = {"demo_names_other": "Same issue as www.other.test", "other_names_demo": "Like TARGET.Demo.Test",
             "other_names_own": "also on api.other.test", "nested_names_parent": "parent other.test zone"}
MARK_TEXT = "dup of App.EU.other.test"


def nested_domains(tmp_path, **kw):
    """two_domains plus: eu.other.test in scope and verified (so app.eu.other.test belongs to it), SPF and DKIM records
    on that host and posture rows counting it under other.test, a host of other.test on target.demo.test's address,
    notes and a typed mark reason whose text names a host of another domain. The version watch already has CVEs and
    floors."""
    s = two_domains(tmp_path, **kw)
    pub = s.published_dir
    edit_snapshot(pub, [
        ("INSERT INTO dns_records(run_id, hostname, rtype, name, value, source, ttl) VALUES(?,?,?,?,?,?,?)",
         ("full-2", DEEP, "SPF", DEEP, "v=spf1 include:mail.eu.other.test -all", "dnsx", 300)),
        ("INSERT INTO dns_records(run_id, hostname, rtype, name, value, source, ttl) VALUES(?,?,?,?,?,?,?)",
         ("full-2", DEEP, "DKIM", "sel._domainkey." + DEEP, "v=DKIM1; k=rsa; p=MIIBnestedkey", "dnsx", 300)),
        ("UPDATE domain_posture SET dkim=1, hosts_with_spf=2, hosts_with_dkim=1 WHERE apex=? AND run_id='full-2'", (OTHER,)),
        ("INSERT INTO domain_posture(run_id, apex, spf, spf_policy, dmarc, dmarc_policy, dkim, mx, nameservers, hosts_with_spf, hosts_with_dkim) "
         "VALUES(?,?,?,?,?,?,?,?,?,?,?)", ("full-2", NESTED, 1, "-all", 0, None, 1, json.dumps(["mx.eu.other.test"]),
                                           json.dumps(["ns1.eu.other.test"]), 1, 1)),
        ("INSERT INTO asset_observations(run_id, hostname, apex, class, reason, ips, title, server) VALUES(?,?,?,?,?,?,?,?)",
         ("full-2", SHARED, OTHER, "owned", "shared address", json.dumps([SHARED_IP]), "Mail " + SHARED, "Other-httpd/2.0")),
        ("INSERT INTO host_ports(run_id, hostname, ip, port, proto, service, product, risky, web) VALUES(?,?,?,?,?,?,?,?,?)",
         ("full-2", SHARED, SHARED_IP, 25, "tcp", "smtp", "Other", 0, 0)),
        ("INSERT INTO dns_records(run_id, hostname, rtype, name, value, source, ttl) VALUES(?,?,?,?,?,?,?)",
         ("full-2", SHARED, "A", SHARED, SHARED_IP, "dnsx", 300)),
    ])
    with open(os.path.join(pub, "scope_status.json"), "w") as fh:
        json.dump({"schema": "momus-scope-status-v1", "updated_at": "2030-01-01T00:00:00Z", "domains": {
            DEMO: {"state": "verified"}, OTHER: {"state": "verified"}, NESTED: {"state": "verified"}, PENDING: {"state": "pending"}}}, fh)
    w = dbm.connect(s.db_path)
    w.execute("INSERT INTO domains(name, kind, statement, attested_by, attested_at, created_by, created_at) VALUES(?, 'domain', 's', 'admin', "
              "'2030-01-01T00:00:00Z', 'admin', '2030-01-01T00:00:00Z')", (NESTED,))
    for k, body in ((KEYS["env"], NOTE_TEXT["demo_names_other"]), (OK["www"], NOTE_TEXT["other_names_demo"]),
                    (OK["www"], NOTE_TEXT["other_names_own"]), (OK["deep"], NOTE_TEXT["nested_names_parent"])):
        w.execute("INSERT INTO notes(finding_key, body, source, accepted_by, created_at) VALUES(?, ?, 'human', 'admin', '2030-01-02T00:00:00Z')",
                  (k, body))
    w.execute("INSERT INTO finding_marks(finding_key, kind, reason, evidence_fp, run_id, run_seq, created_by, created_at) "
              "VALUES(?, 'duplicate', ?, 'x', 'full-2', 3, 'admin', '2030-01-02T00:00:00Z')", (KEYS["cfg"], MARK_TEXT))
    w.close()
    return s


def ctx(s, **kw):
    st = snapshot.current(s.published_dir, s.snapshot_cache)
    assert st.ok
    return toolsm.Ctx(st, toolsm.app_db_readonly(s.db_path), s.published_dir, False, settings=s, **kw)


ARGS = {"list_runs": {}, "run_summary": {"run_id": "full-2"}, "search_findings": {}, "get_finding": {"finding_key": KEYS["env"]},
        "get_asset": {"hostname": "target.demo.test"}, "list_components": {}, "expiring_certificates": {"days": 365}, "domain_posture": {},
        "diff_runs": {"run_a": "full-1", "run_b": "full-2"}, "version_watch_status": {"watch_id": fixtures.WATCH_ID},
        "hosts_held_back": {}, "existing_marks": {}, "accepted_notes": {}, "candidate_cves": {"hostname": "target.demo.test"},
        "stack_summary": {}}
MORE = [("search_findings", {"state": "open"}), ("get_finding", {"finding_key": OK["www"]}), ("get_asset", {"hostname": WWW}),
        ("version_watch_status", {}), ("candidate_cves", {"hostname": DEEP}), ("list_components", {"hostname": WWW})]


def digest(v):
    return hashlib.sha256(json.dumps(v, sort_keys=True, ensure_ascii=False, default=str).encode()).hexdigest()


def tool_digests(c):
    out = {}
    for i, (name, args) in enumerate(list(ARGS.items()) + MORE):
        for mode in (False, True):
            c.metadata_only = mode
            out[f"{i}:{name}:{'meta' if mode else 'full'}"] = digest(toolsm.call(c, name, args))
    c.metadata_only = False
    return out


def brief_script():
    return [tool(n, a) for n, a in ARGS.items()] + [final(
        "brief", top=[{"title": "t1", "reason": "r1", "references": [{"kind": "finding", "id": KEYS["env"]}]},
                      {"title": "t2", "reason": "r2", "references": [{"kind": "finding", "id": OK["www"]}]},
                      {"title": "t3", "reason": "r3", "references": [{"kind": "host", "id": DEEP}]}],
        change_commentary="words",
        remediation=[{"cause": "c1", "advice": "a1", "references": [{"kind": "run", "id": "full-2"}]},
                     {"cause": "c2", "advice": "a2", "references": [{"kind": "finding", "id": OK["www"]}]}],
        proposals=[{"kind": "false_positive", "finding_key": KEYS["env"], "text": "p1", "references": []},
                   {"kind": "accepted_risk", "finding_key": OK["www"], "text": "p2", "references": []},
                   {"kind": "note", "finding_key": "", "text": "n1", "references": [{"kind": "host", "id": DEEP}]},
                   {"kind": "note", "finding_key": "", "text": "n2", "references": [{"kind": "host", "id": "target.demo.test"}]}])]


def chat_script():
    return [tool("search_findings", {}), tool("get_asset", {"hostname": WWW}), final(
        "chat", answer="the answer", references=[{"kind": "finding", "id": KEYS["git"]}, {"kind": "finding", "id": OK["www"]},
                                                 {"kind": "host", "id": DEEP}],
        proposals=[{"kind": "duplicate", "finding_key": OK["www"], "text": "p3", "references": []}])]


def start(s, kind, prov, question=None, **kw):
    db = app_db(s)
    try:
        return runner.start(s, db, kind, "admin", "request", question=question, provider=prov, wait=True, **kw)
    finally:
        db.close()


STABLE_RUN = ("trigger", "scan_run_id", "provider", "model", "status", "steps", "tokens_in", "tokens_out", "error", "kind", "requested_by",
              "snapshot_sha256", "metadata_only", "outcome", "limits_json", "question", "result_json", "facts_json", "dropped_json",
              "tools_json", "invalid_answers", "instruction_seen")


def stored(s, rid):
    """The run's stored record without its time stamps: the run row, its steps, its proposals, the run's audit entries."""
    db = app_db(s)
    try:
        r = dict(db.execute("SELECT * FROM agent_runs WHERE id=?", (rid,)).fetchone())
        # problems (0015) is NULL on a step that was not an invalid answer: left out, so the record is what it was
        steps = [{k: v for k, v in dict(x).items() if k not in ("id", "created_at") and not (k == "problems" and v is None)}
                 for x in db.execute("SELECT * FROM agent_steps WHERE agent_run_id=? ORDER BY id", (rid,))]
        props = [{k: v for k, v in dict(x).items() if k not in ("created_at",)}
                 for x in db.execute("SELECT * FROM proposals WHERE agent_run_id=? ORDER BY id", (rid,))]
        audit = [dict(x) for x in db.execute("SELECT actor, action, target, detail FROM audit_log WHERE action LIKE 'analyst-%' "
                                             "AND action != 'analyst-consent' ORDER BY id")]       # the run's entries, not the confirmation
        return {"run": {k: r.get(k) for k in STABLE_RUN}, "steps": steps, "proposals": props, "audit": audit}
    finally:
        db.close()


def run_digests(s):
    confirm(s)
    out = {}
    p = mock(brief_script())
    rid = start(s, "brief", p)
    r = stored(s, rid)["run"]
    assert r["outcome"] == "ok" and len(json.loads(r["tools_json"])) == len(ARGS) and r["invalid_answers"] == 0
    out["brief:prompts"] = digest(p.prompts)
    out["brief:stored"] = digest(stored(s, rid))
    p = mock(chat_script())
    rid = start(s, "chat", p, question="what is open?")
    assert stored(s, rid)["run"]["outcome"] == "ok"
    out["chat:prompts"] = digest(p.prompts)
    out["chat:stored"] = digest(stored(s, rid))
    return out


# Captured from the tree before the scope existed (the same fixture, the same calls; the run records without the
# confirmation's audit entry, whose statement hash changes with the statement).
GOLDEN_TOOLS = {
    "0:list_runs:full": "f54ec5868abb7e28857ecb51480ec3578dd025c0ca379fb7672a6060a5f5e9f9",
    "0:list_runs:meta": "7e26b4487cceea020767b7182644a4b47389aba86679f8061873279e6381292c",
    "1:run_summary:full": "560183c1080646f924accc24fb213cc5a6f305e10e074f2e826e738fdb04c944",
    "1:run_summary:meta": "2c2e3baa298099a64b67986c42fc060ad17cdc0eb10eebdfdf8a9bfac29dd6b1",
    "2:search_findings:full": "e03deed9a1c9a489b41f03d719d5dcbf3ed71e59d35b1dda2a81dea5f063cd79",
    "2:search_findings:meta": "7af2f40dce8f8cb69a38773d8abc5bfc70ff4e371750f57ed5944fad9389e98e",
    "3:get_finding:full": "b361badb4597c64911d9f0eed5e481ee460f4de404a17d57bfc10e5a8cd2ddc9",
    "3:get_finding:meta": "b9284d9df8a643fb0d72981fdb2e07dccc7dca6425ea242a74f850c862c46393",
    "4:get_asset:full": "189bde459c55254e28406d62f21a7f1efcfb949fea43c11109aa3724d6ced8b3",
    "4:get_asset:meta": "ba1dc20d72fa489d8bc7024e5d8ec7d5c60367192384ce867fcc901ab685a557",
    "5:list_components:full": "98b3b750f4c4301b3be59a7fc8626de573f4bfe6fd0efd52e0d54ce0ddd1937c",
    "5:list_components:meta": "23a9ec23b6510843779baf3eca8f9c762b553f9a4b894a07531ac60463a043c4",
    "6:expiring_certificates:full": "8bc3c8639f3250becf6aae9c66d170d696c3aebe8cb685bd132ffdf9d63451aa",
    "6:expiring_certificates:meta": "7b24315b3fdb73389d70cfca06d2df0766df8ce3e3430c883d6d7f5b64800649",
    "7:domain_posture:full": "ae43df16f8c4c4c30d4f073c4cfdc73e57b07de8213980dea2acc15017caabd0",
    "7:domain_posture:meta": "3a2612da8cfee12f579eb92efbba800774236afbbdea0cc39f17ec0f0cfd3042",
    "8:diff_runs:full": "a2fa592ec33a5baa9a1cca29945699c6790d2754b493823d36ae77d9c7bcb2fd",
    "8:diff_runs:meta": "9e90762970f6bbffd6504ea2a76b720b88caeae9ab3f8dcd8300ddcd528db030",
    "9:version_watch_status:full": "4362d60bfc9ed3d1118068d47b0b53bc9b9e7920850ca6f14685c29cb4bad1b1",
    "9:version_watch_status:meta": "1116c1072d77e481628c3f0b360b22fab1e10a117cf0d0c7027d9d17bdb698e9",
    "10:hosts_held_back:full": "f2806851069e9f8adf57734d43fbfd9c4cdc2a6794c386ebe7632af763db3dd6",
    "10:hosts_held_back:meta": "19d4c93f0173711048b331d212af039515f41cfc52e663649655ce04cad0dfff",
    "11:existing_marks:full": "a4a1a3396c0a3bc8d2b9d2da7bba2e6942b013c8cfe0f9273d28c7d57b0bd446",
    "11:existing_marks:meta": "82f385eb792fbb9bc5c40745d80ebb8618e5b2842570987d214f36f90e81ad5f",
    "12:accepted_notes:full": "9bab255ca276ac6cf0a4286af4d5a4ad8b5a61677bf07de0f486f3fe5d7a0ca2",
    "12:accepted_notes:meta": "63c73506f58ebab765177fec6d692f151b25a17d32e3c44f4b05134126ecd58c",
    "13:candidate_cves:full": "9098b8196cca4a6deba493c05c8923fcc71f90ac149b3e73267fb5545fa358c2",
    "13:candidate_cves:meta": "5268a5bb878263435b8e59c5c33160d3b84b2768592a0be2ec303fb24f95b012",
    "14:stack_summary:full": "252f5a22e688665a625ed949487811dddfbf87cd889b287451d9baa720962d40",
    "14:stack_summary:meta": "e2322534398ca0ce13b5c1c99af19a5514e956b6fd29007abcb8091f2d7eb82b",
    "15:search_findings:full": "ecc0ff11372cc939df4309273aff71843249baec3a26592c2a47af5506e79dbd",
    "15:search_findings:meta": "f12cb0955808a8dd103df055de8fd2fa7ace90fa8a2d344cd658c351fc73612b",
    "16:get_finding:full": "5f40e5811496b7a92c39fdcff299a8c4167fc7dd3d37e53bf3914f3679780e1b",
    "16:get_finding:meta": "5254b31c1ed0b4a685e13f0eaae89dac6c760c4986da51b79ca9fb609291c496",
    "17:get_asset:full": "b6a37d24db8f670c79d455c1ef919323f1ee61ec78c81d093083897e1371ff62",
    "17:get_asset:meta": "235f572f35e397d1f10e4501a583fb7012f87650a179a8ae256229ceecc94c61",
    "18:version_watch_status:full": "f6954b9cd394e747eb3a0c55fa9519886f8b74cb9896f3988c1029eaa40c0de0",
    "18:version_watch_status:meta": "4284183e4421be735a939c086be456ca7bc76f8ce213ae88336aed8e1eca86ce",
    "19:candidate_cves:full": "d24c95f2aa9995fdddb8fc20d1300309052e030671b737b9a8edb116dac1cd5d",
    "19:candidate_cves:meta": "5b3c0ba0ce713cca5682bf82156a7bbf90cbed155c656dbbadd5b0c198a998ef",
    "20:list_components:full": "94a7b7b7da3c923b3fd84e7f886adeca6c58453fc53c6f86747a200a51d793f7",
    "20:list_components:meta": "b08d4fb476046da7e8015bc38fa245c28a95da3fac1d5d70c85628f9b81e5d07",
}
GOLDEN_RUNS = {
    "brief:prompts": "40f56575fa123383c5915abc97fe821f723d07543268ae6a9c5ff3885ca3dda0",
    "brief:stored": "2a6ce453428fb65aaf1f7f3e5463c3327eae67ff13441f2d8b4e2cc327c6ed23",
    "chat:prompts": "59ae0f4a455c0abef2fbb7466bb2f76309ad96334e4274afffd263525de85525",
    "chat:stored": "d6cce88c57cf5015630077012b3e07a660906cb6e51c8c1c881ff6218f329115",
}


def test_all_domains_tool_results_are_byte_for_byte_what_they_were(tmp_path):
    got = tool_digests(ctx(two_domains(tmp_path)))
    assert got == GOLDEN_TOOLS


def test_all_domains_prompts_facts_and_stored_records_are_byte_for_byte_what_they_were(tmp_path):
    got = run_digests(two_domains(tmp_path))
    assert got == GOLDEN_RUNS


# The same, on the nested fixture (captured from the tree before the scope existed).
GOLDEN_NESTED = {
    "0:list_runs:full": "f54ec5868abb7e28857ecb51480ec3578dd025c0ca379fb7672a6060a5f5e9f9",
    "0:list_runs:meta": "7e26b4487cceea020767b7182644a4b47389aba86679f8061873279e6381292c",
    "1:run_summary:full": "560183c1080646f924accc24fb213cc5a6f305e10e074f2e826e738fdb04c944",
    "1:run_summary:meta": "2c2e3baa298099a64b67986c42fc060ad17cdc0eb10eebdfdf8a9bfac29dd6b1",
    "2:search_findings:full": "e03deed9a1c9a489b41f03d719d5dcbf3ed71e59d35b1dda2a81dea5f063cd79",
    "2:search_findings:meta": "7af2f40dce8f8cb69a38773d8abc5bfc70ff4e371750f57ed5944fad9389e98e",
    "3:get_finding:full": "b361badb4597c64911d9f0eed5e481ee460f4de404a17d57bfc10e5a8cd2ddc9",
    "3:get_finding:meta": "b9284d9df8a643fb0d72981fdb2e07dccc7dca6425ea242a74f850c862c46393",
    "4:get_asset:full": "189bde459c55254e28406d62f21a7f1efcfb949fea43c11109aa3724d6ced8b3",
    "4:get_asset:meta": "ba1dc20d72fa489d8bc7024e5d8ec7d5c60367192384ce867fcc901ab685a557",
    "5:list_components:full": "98b3b750f4c4301b3be59a7fc8626de573f4bfe6fd0efd52e0d54ce0ddd1937c",
    "5:list_components:meta": "23a9ec23b6510843779baf3eca8f9c762b553f9a4b894a07531ac60463a043c4",
    "6:expiring_certificates:full": "8bc3c8639f3250becf6aae9c66d170d696c3aebe8cb685bd132ffdf9d63451aa",
    "6:expiring_certificates:meta": "7b24315b3fdb73389d70cfca06d2df0766df8ce3e3430c883d6d7f5b64800649",
    "7:domain_posture:full": "0494d6e33a9d558ba5982b13deb522f30308b8c0b892fc79e8ccf69204d44721",
    "7:domain_posture:meta": "d75c5e0f46b6a92b1af33323875bc0a75a6039b12d3b04f50713d5ba221e7c8d",
    "8:diff_runs:full": "a2fa592ec33a5baa9a1cca29945699c6790d2754b493823d36ae77d9c7bcb2fd",
    "8:diff_runs:meta": "9e90762970f6bbffd6504ea2a76b720b88caeae9ab3f8dcd8300ddcd528db030",
    "9:version_watch_status:full": "4362d60bfc9ed3d1118068d47b0b53bc9b9e7920850ca6f14685c29cb4bad1b1",
    "9:version_watch_status:meta": "1116c1072d77e481628c3f0b360b22fab1e10a117cf0d0c7027d9d17bdb698e9",
    "10:hosts_held_back:full": "f2806851069e9f8adf57734d43fbfd9c4cdc2a6794c386ebe7632af763db3dd6",
    "10:hosts_held_back:meta": "19d4c93f0173711048b331d212af039515f41cfc52e663649655ce04cad0dfff",
    "11:existing_marks:full": "d7fe1081c6cea05d35b0414ee97e935107868b68b6141b323f58ac3129999f02",
    "11:existing_marks:meta": "dfddea00148b75d467e9ab64f92658f59cef132c626ac54af2091ba30e035ce9",
    "12:accepted_notes:full": "de71f0b752d7b33ffa5e0bdcd7ca4495166b8aff34a102a4c73e9a3b9372958b",
    "12:accepted_notes:meta": "f8deb89f9215dcfae36880aad51c214f6ee9c6ec9bc8b9632eadd57f3cba2dcf",
    "13:candidate_cves:full": "9098b8196cca4a6deba493c05c8923fcc71f90ac149b3e73267fb5545fa358c2",
    "13:candidate_cves:meta": "5268a5bb878263435b8e59c5c33160d3b84b2768592a0be2ec303fb24f95b012",
    "14:stack_summary:full": "252f5a22e688665a625ed949487811dddfbf87cd889b287451d9baa720962d40",
    "14:stack_summary:meta": "e2322534398ca0ce13b5c1c99af19a5514e956b6fd29007abcb8091f2d7eb82b",
    "15:search_findings:full": "ecc0ff11372cc939df4309273aff71843249baec3a26592c2a47af5506e79dbd",
    "15:search_findings:meta": "f12cb0955808a8dd103df055de8fd2fa7ace90fa8a2d344cd658c351fc73612b",
    "16:get_finding:full": "5f40e5811496b7a92c39fdcff299a8c4167fc7dd3d37e53bf3914f3679780e1b",
    "16:get_finding:meta": "5254b31c1ed0b4a685e13f0eaae89dac6c760c4986da51b79ca9fb609291c496",
    "17:get_asset:full": "b6a37d24db8f670c79d455c1ef919323f1ee61ec78c81d093083897e1371ff62",
    "17:get_asset:meta": "235f572f35e397d1f10e4501a583fb7012f87650a179a8ae256229ceecc94c61",
    "18:version_watch_status:full": "f6954b9cd394e747eb3a0c55fa9519886f8b74cb9896f3988c1029eaa40c0de0",
    "18:version_watch_status:meta": "4284183e4421be735a939c086be456ca7bc76f8ce213ae88336aed8e1eca86ce",
    "19:candidate_cves:full": "d24c95f2aa9995fdddb8fc20d1300309052e030671b737b9a8edb116dac1cd5d",
    "19:candidate_cves:meta": "5b3c0ba0ce713cca5682bf82156a7bbf90cbed155c656dbbadd5b0c198a998ef",
    "20:list_components:full": "94a7b7b7da3c923b3fd84e7f886adeca6c58453fc53c6f86747a200a51d793f7",
    "20:list_components:meta": "b08d4fb476046da7e8015bc38fa245c28a95da3fac1d5d70c85628f9b81e5d07",
    "brief:prompts": "bb97ad14bce2d2475e43f7168b228a6595abd41d0d54afc019b4ae4422a2d56e",
    "brief:stored": "bdf42d7aea55ef5346b2ed2f8b575fe76a484b3cbc077afdb1f72b5ed222e17a",
    "chat:prompts": "98962582628b563b45f03e4beb03dec8da5d6f0a4e05f2b7e8e825740b0f7b83",
    "chat:stored": "5032f3118427f09d800f7137d1e7ea8512cb16713be37117fccc2dc27ab9ec9a",
}


def test_all_domains_output_on_the_nested_fixture_is_byte_for_byte_what_it_was(tmp_path):
    got = tool_digests(ctx(nested_domains(tmp_path)))
    got.update(run_digests(nested_domains(tmp_path / "runs")))
    assert got == GOLDEN_NESTED


# ---------------------------------------------------------------- the host-to-domain rule
from app import audit as auditm, scope as scopem  # noqa: E402
from app.analyst import prompts, scoping  # noqa: E402
from conftest import Browser, ORIGIN, PASSWORD, bootstrap_token  # noqa: E402


def test_a_host_belongs_to_the_longest_scope_domain_it_is_under():
    d = ("example.test", "b.example.test", "other.test")
    assert scopem.domain_of("example.test", d) == "example.test"
    assert scopem.domain_of("a.example.test", d) == "example.test"
    assert scopem.domain_of("b.example.test", d) == "b.example.test"
    assert scopem.domain_of("x.b.example.test", d) == "b.example.test"
    assert scopem.domain_of("x.y.other.test", d) == "other.test"
    for h in ("badexample.test", "example.test.evil", "test", "", None, 7, ".example.test", "a..example.test"):
        assert scopem.domain_of(h, d) is None, h
    assert scopem.domain_of("xb.example.test", d) == "example.test"          # a label boundary, not a suffix
    s = scoping.Scope("example.test", d)
    assert s.has("a.example.test") and s.has("example.test")
    assert not s.has("x.b.example.test") and not s.has("b.example.test") and not s.has("x.other.test") and not s.has(None)
    assert scoping.ALL.has("anything.test") and scoping.ALL.domain is None
    # the domain itself is always in the list the rule reads, even when the list given misses it
    assert scoping.Scope("c.test", ()).has("a.c.test")


# ---------------------------------------------------------------- every tool under a scope
FOREIGN = {DEMO: OTHER_HOSTS + OTHER_KEYS + ("10.89.47.30", "10.89.47.31", "10.89.47.40", "10.89.47.41", "Other"),
           OTHER: DEMO_HOSTS + DEMO_KEYS + ("demo.test", "10.89.47.10", "10.89.47.11", "10.89.47.12", "10.89.47.20", "Tidewater")}
ALL_CALLS = list(ARGS.items()) + MORE + [("search_findings", {"domain": DEMO}), ("search_findings", {"domain": OTHER}),
                                          ("search_findings", {"hostname": DEEP}), ("list_components", {"hostname": "target.demo.test"}),
                                          ("list_runs", {"page": 1}), ("run_summary", {"run_id": "full-1"}),
                                          ("diff_runs", {"run_a": "full-2", "run_b": "full-1"}), ("expiring_certificates", {"days": 0})]
REFUSED = {"get_finding": "No finding with that key in the snapshot.", "get_asset": "No host with that name in the snapshot.",
           "candidate_cves": "No host with that name in the snapshot."}


def scoped(s, domain, extra=()):
    c = ctx(s)
    c.scope = scoping.Scope(domain, (DEMO, OTHER, PENDING) + tuple(extra))
    return c


def text_of(r):
    return json.dumps(r, ensure_ascii=False, default=str)


@pytest.mark.parametrize("domain", [DEMO, OTHER])
def test_no_tool_returns_anything_of_another_domain(tmp_path, domain):
    c = scoped(two_domains(tmp_path), domain)
    for meta in (False, True):
        c.metadata_only = meta
        for name, args in ALL_CALLS:
            try:
                r = toolsm.call(c, name, args)
            except toolsm.ToolError as e:
                assert name in REFUSED and str(e) == REFUSED[name], (name, args, str(e))
                continue
            t = text_of(r)
            for bad in FOREIGN[domain]:
                assert bad not in t, (domain, name, args, bad)


def test_what_each_tool_returns_under_a_scope(tmp_path):
    s = two_domains(tmp_path)
    o, d = scoped(s, OTHER), scoped(s, DEMO)
    call = lambda c, n, a=None: toolsm.call(c, n, a or {})["data"]  # noqa: E731
    # list tools filter, and their totals count only the domain
    assert call(o, "search_findings")["total_matching"] == 2 and call(d, "search_findings")["total_matching"] == 4
    assert {f["finding_key"] for f in call(o, "search_findings")["findings"]} == set(OTHER_KEYS)
    assert call(o, "search_findings", {"domain": DEMO})["total_matching"] == 0
    assert {x["hostname"] for x in call(o, "list_components")["components"]} == {WWW, DEEP}
    assert call(o, "list_components", {"hostname": "target.demo.test"})["components"] == []
    assert {x["hostname"] for x in call(o, "expiring_certificates", {"days": 365})["certificates"]} == {WWW, DEEP}
    assert [x["domain"] for x in call(o, "domain_posture")["domains"]] == [OTHER]
    assert [x["domain"] for x in call(d, "domain_posture")["domains"]] == [DEMO]
    diff = call(o, "diff_runs", {"run_a": "full-1", "run_b": "full-2"})
    assert diff == {"run_a": "full-1", "run_b": "full-2", "seen_only_in_b": [OK["www"]], "seen_only_in_a": [OK["deep"]],
                    "reopened_in_b": [], "fixed_in_b": [OK["deep"]]}
    # single items of another domain read as missing
    for c, k, h in ((o, KEYS["env"], "target.demo.test"), (d, OK["www"], WWW)):
        with pytest.raises(toolsm.ToolError, match="No finding with that key in the snapshot."):
            toolsm.call(c, "get_finding", {"finding_key": k})
        for n in ("get_asset", "candidate_cves"):
            with pytest.raises(toolsm.ToolError, match="No host with that name in the snapshot."):
                toolsm.call(c, n, {"hostname": h})
    assert call(o, "get_finding", {"finding_key": OK["www"]})["finding"]["hostname"] == WWW
    assert call(o, "get_asset", {"hostname": DEEP})["hostname"] == DEEP
    # runs: the list is the same; a run's numbers are the domain's, or the fixed label
    assert call(o, "list_runs") == call(ctx(s), "list_runs")
    rs = call(o, "run_summary", {"run_id": "full-2"})
    assert rs["open_by_band"] == rs["total"] == scoping.NOT_GIVEN
    assert (rs["new"], rs["reopened"], rs["fixed"]) == (1, 0, 1)
    rs = call(d, "run_summary", {"run_id": "full-2"})
    assert (rs["new"], rs["reopened"], rs["fixed"]) == (1, 0, 1)
    # version watches: the domain's hosts and changes; the estate's counts are not given
    vw = call(o, "version_watch_status", {"watch_id": fixtures.WATCH_ID})
    assert [h["hostname"] for h in vw["hosts"]] == [WWW] and vw["hosts_total"] == 1 and vw["changes"] == []
    assert vw["headline"] == vw["history"] == scoping.NOT_GIVEN
    vw = call(d, "version_watch_status", {"watch_id": fixtures.WATCH_ID})
    assert {h["hostname"] for h in vw["hosts"]} == {"target.demo.test", "notice.demo.test"} and vw["hosts_total"] == 2
    assert {x["hostname"] for x in vw["changes"]} == {"target.demo.test", "notice.demo.test"}
    assert all(w["headline"] == scoping.NOT_GIVEN for w in call(o, "version_watch_status")["watches"])
    hb = call(o, "hosts_held_back")
    assert [h["hostname"] for h in hb["hosts"]] == ["new.other.test"] and hb["hosts_total"] == 1
    assert hb["hosts"][0]["current_ips"] == ["10.89.47.41"] and set(hb) == {"run_id", "hosts", "hosts_total"}
    assert set(hb["hosts"][0]) == {"hostname", "reason", "current_ips"}           # no empty stand-in fields
    hb = call(d, "hosts_held_back")
    assert [h["hostname"] for h in hb["hosts"]] == ["new.demo.test"] and hb["hosts_total"] == 1
    # marks and notes: only those on the domain's findings
    m = call(o, "existing_marks")
    assert [x["finding_key"] for x in m["marks"]] == [OK["www"]] and m["total"] == 1
    assert [x["finding_key"] for x in call(d, "accepted_notes")["notes"]] == [KEYS["env"]]
    assert [x["finding_key"] for x in call(o, "accepted_notes")["notes"]] == [OK["www"]]
    # the stack: only the domain's hosts are counted
    st = call(o, "stack_summary")
    assert st["hosts_total"] == 2 and [(x["version"], x["hosts"]) for x in st["components"]] == [("2.0", 2)]
    assert call(d, "stack_summary")["hosts_total"] == 1


def test_a_host_under_a_nested_scope_domain_belongs_to_that_domain(tmp_path):
    s = two_domains(tmp_path)
    c = scoped(s, OTHER, extra=("eu.other.test",))
    assert toolsm.call(c, "search_findings", {})["data"]["total_matching"] == 1
    assert DEEP not in text_of(toolsm.call(c, "list_components", {}))
    c = scoped(s, "eu.other.test", extra=("eu.other.test",))
    assert [f["finding_key"] for f in toolsm.call(c, "search_findings", {})["data"]["findings"]] == [OK["deep"]]


# ---------------------------------------------------------------- a scoped run: facts, notes, prompts, proposals, record
def start_scoped(s, prov, domain, kind="brief", question=None):
    db = app_db(s)
    try:
        return runner.start(s, db, kind, "admin", "request", question=question, provider=prov, wait=True, domain=domain)
    finally:
        db.close()


@pytest.mark.parametrize("domain", [DEMO, OTHER])
def test_a_scoped_brief_sends_and_keeps_only_its_domain(tmp_path, domain):
    s = two_domains(tmp_path)
    confirm(s)
    p = mock(brief_script())
    rid = start_scoped(s, p, domain)
    rec = stored(s, rid)
    r = rec["run"]
    # under other.test the calls for demo.test's finding and host are refused as for an item that does not exist
    assert r["outcome"] == "ok" and len(json.loads(r["tools_json"])) == len(ARGS) - (3 if domain == OTHER else 0)
    refused = [x["error"] for x in rec["steps"] if x["kind"] == "invalid"]
    assert refused == ([] if domain == DEMO else ["No finding with that key in the snapshot.", "No host with that name in the snapshot.",
                                                  "No host with that name in the snapshot."])
    # every prompt: the scope sentence, nothing of the other domain, only the domain's accepted notes
    sentence = prompts.scope_sentence(domain)
    for system, user in p.prompts:
        assert sentence in user
        for bad in FOREIGN[domain]:
            assert bad not in user, bad
        assert "general note" not in user
        assert ("demo note" in user) == (domain == DEMO) and ("other note" in user) == (domain == OTHER)
    # the counted facts
    facts = json.loads(r["facts_json"])
    assert facts["run_id"] == "full-2" and facts["previous_run_id"] == "full-1"
    if domain == OTHER:
        assert facts["bands"] == {"Critical": 1, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
        assert [x["finding_key"] for x in facts["new"]] == [OK["www"]] and [x["finding_key"] for x in facts["fixed"]] == [OK["deep"]]
    else:
        assert facts["bands"] == {"Critical": 0, "High": 1, "Medium": 2, "Low": 0, "Info": 0}
        assert [x["finding_key"] for x in facts["new"]] == [KEYS["cfg"]] and [x["finding_key"] for x in facts["fixed"]] == [KEYS["fixed"]]
    assert facts["counts"] == {"new": 1, "reopened": 0, "fixed": 1}
    assert sentence not in json.dumps(facts)
    # the validator dropped every reference to the other domain, and recorded why
    result, drops = json.loads(r["result_json"]), json.loads(r["dropped_json"])
    titles = [x["title"] for x in result["top"]]
    kept_props = [(x["kind"], x["finding_key"], x["reason"]) for x in rec["proposals"]]
    outside = "outside this run's domain"
    if domain == OTHER:
        assert titles == ["t2", "t3"] and [x["cause"] for x in result["remediation"]] == ["c1", "c2"]
        assert kept_props == [("accepted_risk", OK["www"], "p2"), ("note", None, "n1")]
        assert [(x["what"], x["index"]) for x in drops] == [("top item", 0), ("proposal", 0), ("proposal", 3)]
    else:
        assert titles == ["t1"] and [x["cause"] for x in result["remediation"]] == ["c1"]
        assert kept_props == [("false_positive", KEYS["env"], "p1"), ("note", None, "n2")]
        assert [(x["what"], x["index"]) for x in drops] == [("top item", 1), ("top item", 2), ("remediation group", 1),
                                                            ("proposal", 1), ("proposal", 2)]
    assert all(outside in x["why"] for x in drops)
    # the record names the scope
    db = app_db(s)
    try:
        assert db.execute("SELECT scope_domain FROM agent_runs WHERE id=?", (rid,)).fetchone()[0] == domain
    finally:
        db.close()
    assert [a["detail"] for a in rec["audit"] if a["action"] == "analyst-run"][0].endswith(f"; domain {domain}")


def test_a_note_from_a_scoped_run_is_seen_only_by_runs_of_that_domain(tmp_path):
    s = two_domains(tmp_path)
    db = app_db(s)
    db.execute("INSERT INTO agent_runs(id, started_at, trigger, status, kind, scope_domain) VALUES(900, '2030-01-01T00:00:00Z', 'request', 'done', "
               "'brief', ?)", (OTHER,))
    db.execute("INSERT INTO agent_runs(id, started_at, trigger, status, kind) VALUES(901, '2030-01-01T00:00:00Z', 'request', 'done', 'brief')")
    db.execute("INSERT INTO notes(finding_key, body, source, accepted_by, created_at, agent_run_id) VALUES(NULL, 'scoped run note', 'agent', "
               "'admin', '2030-01-01T00:00:00Z', 900)")
    db.execute("INSERT INTO notes(finding_key, body, source, accepted_by, created_at, agent_run_id) VALUES(NULL, 'estate run note', 'agent', "
               "'admin', '2030-01-01T00:00:00Z', 901)")
    db.close()
    confirm(s)
    seen = {}
    for domain in (OTHER, DEMO, None):
        p = mock([final("brief")])
        start_scoped(s, p, domain)
        u = p.prompts[0][1]
        seen[domain] = ("scoped run note" in u, "estate run note" in u)
    assert seen == {OTHER: (True, False), DEMO: (False, False), None: (True, True)}
    c = scoped(s, OTHER)
    assert "scoped run note" in text_of(toolsm.call(c, "accepted_notes", {})) and "estate run note" not in text_of(toolsm.call(c, "accepted_notes", {}))


def test_a_domain_removed_or_narrowed_during_a_run_does_not_widen_it(tmp_path):
    s = two_domains(tmp_path)
    w = dbm.connect(s.db_path)
    w.execute("INSERT INTO domains(name, kind, statement, attested_by, attested_at, created_by, created_at) VALUES('eu.other.test', 'domain', "
              "'s', 'admin', '2030-01-01T00:00:00Z', 'admin', '2030-01-01T00:00:00Z')")
    w.close()
    confirm(s)

    def remove(system, user):
        x = dbm.connect(s.db_path)
        x.execute("DELETE FROM domains WHERE name IN ('eu.other.test', 'other.test')")
        x.close()
        with open(os.path.join(s.published_dir, "scope_status.json"), "w") as fh:
            json.dump({"schema": "momus-scope-status-v1", "domains": {}}, fh)
        return tool("search_findings", {})
    p = mock([remove, tool("list_components", {}), tool("get_asset", {"hostname": DEEP}), final("brief")])
    rid = start_scoped(s, p, OTHER)
    last = p.prompts[-1][1]
    assert OK["www"] in last and OK["deep"] not in last and DEEP not in last.replace('"hostname":"app.eu.other.test"', "")
    assert "No host with that name in the snapshot." in last
    for bad in FOREIGN[OTHER]:
        assert bad not in last
    assert stored(s, rid)["run"]["outcome"] == "ok"


def test_a_chat_question_reads_all_domains(tmp_path):
    s = two_domains(tmp_path)
    confirm(s)
    p = mock(chat_script())
    rid = start_scoped(s, p, None, kind="chat", question="what is open?")
    assert OK["www"] in p.prompts[-1][1] and KEYS["env"] in p.prompts[-1][1]
    with pytest.raises(runner.RunRefused):
        start_scoped(s, mock([final("chat")]), OTHER, kind="chat", question="q")
    assert stored(s, rid)["run"]["outcome"] == "ok"


# ---------------------------------------------------------------- choosing the domain: page and API
def signed_in(app, s):
    b = Browser(app)
    tok = bootstrap_token(s)
    pre = b.pre_token("/bootstrap")
    assert b.c.post("/bootstrap", data={"token": tok, "username": "admin", "password": PASSWORD, "password2": PASSWORD,
                                        "owner_rule": "yes", "csrf": pre}, headers={"Origin": ORIGIN}).status_code == 303
    b.refresh_csrf()
    return b


@pytest.fixture
def web(tmp_path, capsys):
    s = two_domains(tmp_path)
    app = create_app(s, start_background=False)
    b = signed_in(app, s)
    confirm(s)
    return s, app, b


def flash_of(resp):
    """{"msg" or "err": the sentence the page shows}."""
    from urllib.parse import parse_qs, urlsplit
    from app import flash
    q = {k: v[0] for k, v in parse_qs(urlsplit(resp.headers["location"]).query).items()}
    return {k: flash.render(q[k], q) for k in ("msg", "err") if k in q}


def test_the_brief_form_offers_all_domains_and_each_verified_domain(web):
    s, app, b = web
    t = b.get("/analyst").text
    assert 'name="domain"' in t and '<option value="">All domains</option>' in t
    assert f'<option value="{DEMO}">{DEMO}</option>' in t and f'<option value="{OTHER}">{OTHER}</option>' in t
    assert f'value="{PENDING}"' not in t
    assert b.get("/api/v1/analyst").json()["brief_domains"] == [DEMO, OTHER]


@pytest.mark.parametrize("bad", [PENDING, "nope.test", "DEMO.TEST", "x.demo.test", "demo.test.", "all", " demo.test"])
def test_the_page_and_the_api_refuse_an_unknown_or_unverified_domain_with_one_sentence(web, bad):
    s, app, b = web
    q = flash_of(b.post("/analyst/brief", data={"domain": bad}))
    assert q.get("err") == scoping.E_DOMAIN and "msg" not in q
    r = b.api_post("/api/v1/analyst/brief", {"domain": bad})
    assert r.status_code == 409 and r.json()["error"] == scoping.E_DOMAIN
    db = app_db(s)
    try:
        assert db.execute("SELECT COUNT(*) FROM agent_runs").fetchone()[0] == 0
    finally:
        db.close()


def test_a_scoped_brief_from_the_page_and_the_api_is_shown_with_its_scope(web):
    s, app, b = web
    q = flash_of(b.post("/analyst/brief", data={"domain": OTHER}))
    assert "msg" in q
    runner.wait_all()
    r = b.api_post("/api/v1/analyst/brief", {"domain": DEMO})
    assert r.status_code == 200
    runner.wait_all()
    rid = r.json()["agent_run_id"]
    r2 = b.api_post("/api/v1/analyst/brief", {})
    runner.wait_all()
    assert b.get(f"/api/v1/analyst/runs/{rid}").json()["scope"] == DEMO
    assert b.get(f"/api/v1/analyst/runs/{r2.json()['agent_run_id']}").json()["scope"] == "all domains"
    runs = b.get("/api/v1/analyst").json()["runs"]
    assert [x["scope"] for x in runs] == ["all domains", DEMO, OTHER]
    assert [x["scope_domain"] for x in runs] == [None, DEMO, OTHER]
    page = b.get(f"/analyst/runs/{rid}").text
    assert "Scope" in page and DEMO in page
    lst = b.get("/analyst").text
    assert lst.count("all domains") >= 1 and OTHER in lst
    db = app_db(s)
    try:
        details = [x[0] for x in db.execute("SELECT detail FROM audit_log WHERE action='analyst-run' ORDER BY id")]
    finally:
        db.close()
    assert details[0].endswith(f"; domain {OTHER}") and details[1].endswith(f"; domain {DEMO}") and "domain" not in details[2]


def test_runs_stored_before_the_scope_existed_read_as_all_domains(web):
    s, app, b = web
    db = app_db(s)
    db.execute("INSERT INTO agent_runs(id, started_at, trigger, status, kind) VALUES(77, '2030-01-01T00:00:00Z', 'request', 'done', 'brief')")
    db.close()
    d = b.get("/api/v1/analyst/runs/77").json()
    assert d["scope_domain"] is None and d["scope"] == "all domains"
    assert "all domains" in b.get("/analyst/runs/77").text


# ---------------------------------------------------------------- the automatic brief, one per verified domain
def auto(s):
    got = runner.auto_brief(s)
    runner.wait_all()
    return got


def auto_runs(s):
    db = app_db(s)
    try:
        return [tuple(x) for x in db.execute("SELECT trigger, kind, scope_domain FROM agent_runs ORDER BY id")]
    finally:
        db.close()


def stops(s):
    db = app_db(s)
    try:
        return [x[0] for x in db.execute("SELECT detail FROM audit_log WHERE action='analyst-auto-brief-stopped' ORDER BY id")]
    finally:
        db.close()


def test_the_automatic_brief_stays_all_domains_by_default(tmp_path, capsys):
    s = two_domains(tmp_path, analyst_auto_brief=True)
    confirm(s)
    assert auto(s) and auto(s) is None
    assert auto_runs(s) == [("new-snapshot", "brief", None)]


def test_the_automatic_brief_per_domain_runs_one_brief_per_verified_domain_in_order(tmp_path, capsys):
    s = two_domains(tmp_path, analyst_auto_brief=True, analyst_auto_brief_per_domain=True)
    confirm(s)
    assert auto(s) and auto(s) and auto(s) is None and auto(s) is None
    assert auto_runs(s) == [("new-snapshot", "brief", DEMO), ("new-snapshot", "brief", OTHER)]
    assert stops(s) == []


def test_the_automatic_brief_per_domain_waits_for_the_run_slot(tmp_path, capsys):
    s = two_domains(tmp_path, analyst_auto_brief=True, analyst_auto_brief_per_domain=True)
    confirm(s)
    db = app_db(s)
    db.execute("INSERT INTO agent_runs(started_at, trigger, status, kind) VALUES(?, 'request', 'running', 'chat')", (dbm.iso(),))
    db.close()
    assert auto(s) is None and stops(s) == []
    db = app_db(s)
    db.execute("UPDATE agent_runs SET status='done'")
    db.close()
    assert auto(s) and auto_runs(s)[-1] == ("new-snapshot", "brief", DEMO)


def test_the_cap_on_domains_per_snapshot_stops_the_sequence_with_a_record(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(runner, "AUTO_BRIEF_MAX_DOMAINS", 1)
    s = two_domains(tmp_path, analyst_auto_brief=True, analyst_auto_brief_per_domain=True)
    confirm(s)
    assert auto(s) and auto(s) is None and auto(s) is None
    assert auto_runs(s) == [("new-snapshot", "brief", DEMO)]
    st = stops(s)
    assert len(st) == 1 and "cap of 1 domain" in st[0] and "1 verified domain(s) not briefed" in st[0]


def test_a_token_budget_stops_the_sequence_with_a_record(tmp_path, capsys):
    s = two_domains(tmp_path, analyst_auto_brief=True, analyst_auto_brief_per_domain=True, analyst_daily_token_budget=1000)
    confirm(s)
    assert auto(s)
    assert auto(s) is None and auto(s) is None
    assert [x[2] for x in auto_runs(s)] == [DEMO]
    st = stops(s)
    assert len(st) == 1 and "token budget" in st[0] and "1 verified domain(s) not briefed" in st[0]


def test_the_stop_record_is_a_known_audit_action():
    assert "analyst-auto-brief-stopped" in auditm.ACTIONS


def test_the_settings_page_shows_the_per_domain_setting(web):
    s, app, b = web
    t = b.get("/settings").text
    assert "automatic brief per verified domain" in t and "MOMUS_ANALYST_AUTO_BRIEF_PER_DOMAIN" in t


def test_the_per_domain_setting_is_read_like_the_other_analyst_settings():
    from app.config import from_env
    assert from_env({"MOMUS_ANALYST_AUTO_BRIEF_PER_DOMAIN": "1"}).analyst_auto_brief_per_domain is True
    assert from_env({}).analyst_auto_brief_per_domain is False


def test_the_in_app_documentation_explains_a_brief_for_one_domain(web):
    s, app, b = web
    assert 'href="/docs/analyst#a-brief-for-one-domain"' in b.get("/analyst").text
    d = b.get("/docs/analyst").text
    assert 'id="a-brief-for-one-domain"' in d and "MOMUS_ANALYST_AUTO_BRIEF_PER_DOMAIN" in d
    for sentence in (scoping.E_DOMAIN, scoping.NOT_GIVEN, "outside this run&#39;s domain", "analyst-auto-brief-stopped"):
        assert sentence in d, sentence


# ---------------------------------------------------------------- addendum: nested domains, text, addresses, stack cap, bad rows
def nested(s, domain):
    c = ctx(s)
    c.scope = scoping.Scope(domain, (DEMO, OTHER, PENDING, NESTED))
    return c


def posture(c):
    return {r["domain"]: r for r in toolsm.call(c, "domain_posture", {})["data"]["domains"]}


def test_domain_posture_host_counts_are_not_given_when_a_scope_domain_is_nested_under_the_run_s(tmp_path):
    s = nested_domains(tmp_path)
    o = posture(nested(s, OTHER))
    assert list(o) == [OTHER]
    assert o[OTHER]["hosts_with_spf"] == o[OTHER]["hosts_with_dkim"] == o[OTHER]["dkim"] == scoping.NOT_GIVEN
    assert (o[OTHER]["spf"], o[OTHER]["dmarc"]) == (1, 1)
    e = posture(nested(s, NESTED))
    assert list(e) == [NESTED] and (e[NESTED]["hosts_with_spf"], e[NESTED]["hosts_with_dkim"], e[NESTED]["dkim"]) == (1, 1, 1)
    d = posture(nested(s, DEMO))
    assert list(d) == [DEMO] and d[DEMO]["hosts_with_spf"] is None and d[DEMO]["dkim"] is None     # given as stored (none here)
    assert posture(ctx(s))[OTHER]["hosts_with_spf"] == 2                                                 # all domains: unchanged


def test_note_and_mark_text_that_names_another_domain_is_left_out_with_a_label(tmp_path):
    s = nested_domains(tmp_path)
    for domain, gone, kept in ((DEMO, [NOTE_TEXT["demo_names_other"], MARK_TEXT], ["demo note"]),
                               (OTHER, [NOTE_TEXT["other_names_demo"]], [NOTE_TEXT["other_names_own"], "other note"]),
                               (NESTED, [NOTE_TEXT["nested_names_parent"]], [])):
        c = nested(s, domain)
        for meta in (False,):
            c.metadata_only = meta
            notes = toolsm.call(c, "accepted_notes", {})
            marks = toolsm.call(c, "existing_marks", {})
            t = text_of(notes) + text_of(marks)
            for g in gone:
                assert g not in t, (domain, g)
            for k in kept:
                assert k in t, (domain, k)
        left = [n for n in notes["data"]["notes"] if n.get("body") == scoping.TEXT_LEFT_OUT]
        assert len(left) == len([g for g in gone if g != MARK_TEXT]), domain
        for n in left:                                  # ids and fixed fields stay
            assert n["note_id"] and n["finding_key"] and n["source"] == "human" and f"note{n['note_id']}" not in notes["untrusted"]
        if domain == DEMO:
            m = [x for x in marks["data"]["marks"] if x["finding_key"] == KEYS["cfg"]][0]
            assert m["mark_reason"] == scoping.TEXT_LEFT_OUT and m["kind"] == "duplicate" and KEYS["cfg"] not in marks["untrusted"]
    # all domains: every text as today
    t = text_of(toolsm.call(ctx(s), "accepted_notes", {})) + text_of(toolsm.call(ctx(s), "existing_marks", {}))
    assert NOTE_TEXT["demo_names_other"] in t and MARK_TEXT in t and scoping.TEXT_LEFT_OUT not in t


def test_the_prompt_s_notes_leave_out_text_that_names_another_domain(tmp_path):
    s = nested_domains(tmp_path)
    confirm(s)
    p = mock([final("brief")])
    start_scoped(s, p, DEMO)
    u = p.prompts[0][1]
    assert NOTE_TEXT["demo_names_other"] not in u and "www.other.test" not in u.lower() and scoping.TEXT_LEFT_OUT in u and "demo note" in u
    p = mock([final("brief")])
    start_scoped(s, p, None)
    assert NOTE_TEXT["demo_names_other"] in p.prompts[0][1] and scoping.TEXT_LEFT_OUT not in p.prompts[0][1]


def test_a_shared_address_is_sent_as_the_run_s_own_host_s_and_no_tool_lists_the_other_hosts_on_it(tmp_path):
    s = nested_domains(tmp_path)
    d = nested(s, DEMO)
    assert SHARED_IP in toolsm.call(d, "get_asset", {"hostname": "target.demo.test"})["data"]["addresses"]
    o = nested(s, OTHER)
    assert SHARED_IP in toolsm.call(o, "get_asset", {"hostname": SHARED})["data"]["addresses"]
    for c, other in ((d, (SHARED, "mail.other")), (o, ("target.demo.test", "shadow.demo.test"))):
        for meta in (False, True):
            c.metadata_only = meta
            for name, args in ALL_CALLS + [("get_asset", {"hostname": SHARED})]:
                try:
                    t = text_of(toolsm.call(c, name, args))
                except toolsm.ToolError:
                    continue
                for bad in other:
                    assert bad not in t, (name, args, bad)


def test_the_stack_reader_applies_the_scope_before_its_row_cap(tmp_path, monkeypatch):
    s = two_domains(tmp_path)
    monkeypatch.setattr(toolsm, "STACK_ROWS_READ", 1)
    # rows sort by host name: app.eu.other.test comes before target.demo.test, so a cap applied before the scope
    # would leave demo.test nothing
    d = toolsm.call(scoped(s, DEMO), "stack_summary", {})["data"]
    assert d["hosts_total"] == 1 and [x["version"] for x in d["components"]] == ["1.4.2"] and d["rows_capped"] is False
    o = toolsm.call(scoped(s, OTHER), "stack_summary", {})["data"]
    assert o["rows_capped"] is True and o["hosts_total"] == 1                      # two rows of its own, one read
    assert toolsm.call(ctx(s), "stack_summary", {})["data"]["rows_capped"] is True


BAD_HOST = "CAST(X'62ff61642e6f746865722e74657374' AS TEXT)"      # "b\\xffad.other.test": not valid UTF-8
BAD_KEY = "abcdefabcdefabcdef00"


def with_bad_rows(s):
    edit_snapshot(s.published_dir, [
        (f"INSERT INTO findings VALUES(?, {BAD_HOST}, ?, 'nuclei', 'bad-check', 443, 'bad row', 'high', '', 'full-2', 'full-2', 'open', NULL)",  # nosec B608 -- a fixed test value (BAD_HOST); values are bound
         (BAD_KEY, OTHER)),
        (f"INSERT INTO asset_observations(run_id, hostname, apex, class, ips) VALUES('full-2', {BAD_HOST}, ?, 'owned', '[]')", (OTHER,)),  # nosec B608 -- a fixed test value (BAD_HOST); values are bound
        (f"INSERT INTO asset_components(run_id, hostname, category, name, version, source) VALUES('full-2', {BAD_HOST}, 'web_server', 'Bad', "  # nosec B608 -- a fixed test value (BAD_HOST); values are bound
         "'9.9', 'header')", ()),
        (f"INSERT INTO certificates(run_id, hostname, port, not_after, days_left, expired, self_signed) VALUES('full-2', {BAD_HOST}, 443, "  # nosec B608 -- a fixed test value (BAD_HOST); values are bound
         "'2030-01-02', 1, 0, 0)", ()),
        ("INSERT INTO findings VALUES(?, NULL, ?, 'nuclei', 'null-check', 443, 'null host', 'high', '', 'full-2', 'full-2', 'open', NULL)",
         ("abcdefabcdefabcdef01", OTHER)),
    ])


def test_a_row_whose_host_name_is_not_valid_text_is_outside_every_scope_and_breaks_no_run(tmp_path):
    s = two_domains(tmp_path)
    with_bad_rows(s)
    confirm(s)
    script = lambda kind: [tool("search_findings", {}), tool("list_components", {}), tool("expiring_certificates", {"days": 365}),  # noqa: E731
                           tool("stack_summary", {}), tool("diff_runs", {"run_a": "full-1", "run_b": "full-2"}), final(kind)]
    for domain in (None, OTHER, DEMO):
        p = mock(script("brief"))
        rid = start_scoped(s, p, domain)
        r = stored(s, rid)["run"]
        assert r["outcome"] == "ok" and json.loads(r["tools_json"]) == ["search_findings", "list_components", "expiring_certificates",
                                                                         "stack_summary", "diff_runs"], (domain, r)
        if domain is not None:
            last = p.prompts[-1][1]
            assert BAD_KEY not in last and "abcdefabcdefabcdef01" not in last and "�" not in last and '"Bad"' not in last
    o = scoped(s, OTHER)
    assert toolsm.call(o, "search_findings", {})["data"]["total_matching"] == 2
    assert toolsm.call(o, "stack_summary", {})["data"]["hosts_total"] == 2


# ---------------------------------------------------------------- the statement names every field class a scoped tool returns
from app.analyst import consent as consentm  # noqa: E402

# Every data field a tool returns under a scope -> the words of consent.SCOPE_PART that cover it: either something the
# brief sends only for the domain, or something not tied to a host. A new field fails this test until it is placed.
FIELD_CLASS = {
    "hostname": "that domain's hosts",
    "hosts": "that domain's hosts",
    "addresses": "that domain's hosts",
    "ports": "that domain's hosts",
    "port": "that domain's hosts",
    "proto": "that domain's hosts",
    "risky": "that domain's hosts",
    "status_code": "that domain's hosts",
    "class": "that domain's hosts",
    "asset_class": "that domain's hosts",
    "importance": "that domain's hosts",
    "domain": "that domain's hosts",
    "index": "that domain's hosts",
    "waiting": "that domain's hosts",
    "spf": "mail and DNS settings",
    "dmarc": "mail and DNS settings",
    "dkim": "mail and DNS settings",
    "caa": "mail and DNS settings",
    "hosts_with_spf": "mail and DNS settings",
    "hosts_with_dkim": "mail and DNS settings",
    "domains": "mail and DNS settings",
    "finding": "findings",
    "findings": "findings",
    "finding_key": "findings",
    "band": "findings",
    "score": "findings",
    "state": "findings",
    "verdict": "findings",
    "kev": "findings",
    "epss": "findings",
    "cvss": "findings",
    "check_id": "findings",
    "source": "findings",
    "first_seen_run": "findings",
    "last_seen_run": "findings",
    "fixed_run": "findings",
    "secrets_found": "findings",
    "type": "findings",
    "line": "findings",
    "triage_exposure": "findings",
    "references_count": "findings",
    "sla_days": "findings",
    "status": "findings",
    "seen_only_in_a": "findings",
    "seen_only_in_b": "findings",
    "reopened_in_b": "findings",
    "fixed_in_b": "findings",
    "components": "components",
    "category": "components",
    "version": "components",
    "eol": "components",
    "eol_date": "components",
    "versions": "components",
    "components_total": "components",
    "host_detections": "components",
    "certificates": "certificates",
    "not_after": "certificates",
    "days_left": "certificates",
    "expired": "certificates",
    "self_signed": "certificates",
    "key_bits": "certificates",
    "within_days": "certificates",
    "candidates": "candidate CVEs",
    "known_exploited": "candidate CVEs",
    "known_exploited_source": "candidate CVEs",
    "highest_severity": "candidate CVEs",
    "epss_date": "candidate CVEs",
    "impact": "candidate CVEs",
    "likelihood": "candidate CVEs",
    "confidence": "candidate CVEs",
    "offset": "candidate CVEs",
    "cve": "candidate CVEs",
    "review": "candidate CVEs",
    "template": "candidate CVEs",
    "check": "candidate CVEs",
    "severity": "candidate CVEs",
    "kev_added": "candidate CVEs",
    "published": "candidate CVEs",
    "current_ips": "held-back hosts",
    "reason": "held-back hosts",
    "changes": "version-watch results",
    "from_verdict": "version-watch results",
    "to_verdict": "version-watch results",
    "from_version": "version-watch results",
    "to_version": "version-watch results",
    "read_from": "version-watch results",
    "http_status": "version-watch results",
    "https_status": "version-watch results",
    "scan_db_version": "version-watch results",
    "headline": "version-watch results",
    "history": "version-watch results",
    "suspect": "version-watch results",
    "watches": "version-watch results",
    "new": "the counts computed over them",
    "reopened": "the counts computed over them",
    "fixed": "the counts computed over them",
    "total": "the counts computed over them",
    "total_matching": "the counts computed over them",
    "returned": "the counts computed over them",
    "open_by_band": "the counts computed over them",
    "hosts_total": "the counts computed over them",
    "left_out": "the counts computed over them",
    "notes": "the notes and marks",
    "note_id": "the notes and marks",
    "body": "the notes and marks",
    "marks": "the notes and marks",
    "mark_reason": "the notes and marks",
    "stale": "the notes and marks",
    "from_accepted_analyst_proposal": "the notes and marks",
    "created_at": "the notes and marks",
    "run_id": "scan run ids, kinds and",
    "runs": "scan run ids, kinds and",
    "seq": "scan run ids, kinds and",
    "kind": "scan run ids, kinds and",
    "started": "scan run ids, kinds and",
    "finished": "scan run ids, kinds and",
    "inventory_only": "scan run ids, kinds and",
    "run_a": "scan run ids, kinds and",
    "run_b": "scan run ids, kinds and",
    "date": "scan run ids, kinds and",
    "watch_id": "version-watch ids",
    "defined": "version-watch ids",
    "product": "products",
    "product_name": "products",
    "lookup_product": "products",
    "cves": "CVE ids and version floors",
    "floors": "CVE ids and version floors",
    "lookup": "lookup states",
    "lookups": "lookup states",
    "rows_capped": "capped flags",
    "computation_capped": "capped flags",
    "cap": "capped flags",
    "more": "capped flags",
}


def keys_of(v, out):
    if isinstance(v, dict):
        for k, x in v.items():
            out.add(k)
            if k != "floors":           # its keys are version branches, not field names
                keys_of(x, out)
    elif isinstance(v, list):
        for x in v:
            keys_of(x, out)


def test_every_field_a_scoped_tool_returns_is_named_by_the_statement(tmp_path):
    s = nested_domains(tmp_path)
    sent = set()
    for domain in (DEMO, OTHER, NESTED):
        c = nested(s, domain)
        for name, args in ALL_CALLS + [("get_asset", {"hostname": SHARED}), ("get_finding", {"finding_key": OK["deep"]}),
                                       ("version_watch_status", {}), ("get_asset", {"hostname": DEEP})]:
            try:
                keys_of(toolsm.call(c, name, args)["data"], sent)
            except toolsm.ToolError:
                pass
    unnamed = sorted(sent - set(FIELD_CLASS))
    assert not unnamed, f"fields the statement does not place: {unnamed}"
    for words in set(FIELD_CLASS.values()):
        assert words in consentm.SCOPE_PART, words


# ---------------------------------------------------------------- the automatic brief's "already briefed" check
def write_new_snapshot(s):
    edit_snapshot(s.published_dir, [("INSERT INTO dns_records(run_id, hostname, rtype, name, value, source, ttl) VALUES('full-2', "
                                     "'target.demo.test', 'TXT', 'target.demo.test', 'new', 'dnsx', 60)", ())])


def test_switching_between_all_domains_and_per_domain_counts_only_runs_of_the_same_kind(tmp_path, capsys):
    import dataclasses
    s = two_domains(tmp_path, analyst_auto_brief=True, analyst_auto_brief_per_domain=True)
    confirm(s)
    assert auto(s) and auto(s) and auto(s) is None
    off = dataclasses.replace(s, analyst_auto_brief_per_domain=False)
    confirm(off)
    assert auto(off) and auto(off) is None                          # the per-domain briefs are not an all-domains brief
    assert [x[2] for x in auto_runs(s)] == [DEMO, OTHER, None]
    confirm(s)
    assert auto(s) is None                                           # each domain already has its brief of this snapshot


def test_a_failed_domain_brief_is_not_retried_and_the_sequence_goes_on(tmp_path, capsys, monkeypatch):
    from app.llm import base as llm, factory
    s = two_domains(tmp_path, analyst_auto_brief=True, analyst_auto_brief_per_domain=True)
    confirm(s)
    real = factory.build
    monkeypatch.setattr(factory, "build", lambda st: mock([llm.LLMError("provider down")]))
    assert auto(s)
    monkeypatch.setattr(factory, "build", real)
    assert auto(s) and auto(s) is None
    db = app_db(s)
    try:
        rows = [tuple(x) for x in db.execute("SELECT scope_domain, outcome FROM agent_runs ORDER BY id")]
    finally:
        db.close()
    assert rows[0] == (DEMO, "provider-error") and [r[0] for r in rows] == [DEMO, OTHER]


def test_a_domain_that_stops_being_verified_mid_sequence_is_not_briefed(tmp_path, capsys):
    s = two_domains(tmp_path, analyst_auto_brief=True, analyst_auto_brief_per_domain=True)
    confirm(s)
    assert auto(s)
    with open(os.path.join(s.published_dir, "scope_status.json"), "w") as fh:
        json.dump({"schema": "momus-scope-status-v1", "domains": {DEMO: {"state": "verified"}, OTHER: {"state": "lapsed"}}}, fh)
    assert auto(s) is None and [x[2] for x in auto_runs(s)] == [DEMO] and stops(s) == []


def test_a_new_snapshot_between_ticks_starts_its_own_sequence(tmp_path, capsys):
    s = two_domains(tmp_path, analyst_auto_brief=True, analyst_auto_brief_per_domain=True)
    confirm(s)
    assert auto(s)
    write_new_snapshot(s)
    assert auto(s) and auto(s) and auto(s) is None
    db = app_db(s)
    try:
        rows = [tuple(x) for x in db.execute("SELECT scope_domain, snapshot_sha256 FROM agent_runs ORDER BY id")]
    finally:
        db.close()
    assert [r[0] for r in rows] == [DEMO, DEMO, OTHER] and rows[0][1] != rows[1][1] == rows[2][1]


# ---------------------------------------------------------------- accepting a scoped run's proposal after the scope changed
def test_a_scoped_proposal_whose_finding_or_host_left_the_domain_can_only_be_closed(tmp_path):
    from app.analyst import proposals as P
    s = two_domains(tmp_path)
    confirm(s)
    p = mock([final("brief", proposals=[
        {"kind": "accepted_risk", "finding_key": OK["deep"], "text": "deep", "references": []},
        {"kind": "note", "finding_key": "", "text": "host note", "references": [{"kind": "host", "id": DEEP}]},
        {"kind": "accepted_risk", "finding_key": OK["www"], "text": "www", "references": []}])])
    rid = start_scoped(s, p, OTHER)
    props = stored(s, rid)["proposals"]
    assert [x["reason"] for x in props] == ["deep", "host note", "www"]
    w = dbm.connect(s.db_path)
    w.execute("INSERT INTO domains(name, kind, statement, attested_by, attested_at, created_by, created_at) VALUES(?, 'domain', 's', 'admin', "
              "'2030-01-01T00:00:00Z', 'admin', '2030-01-01T00:00:00Z')", (NESTED,))
    w.close()
    st = snapshot.current(s.published_dir, s.snapshot_cache)
    c = snapshot.connect(st)
    db = app_db(s)
    try:
        sha = st.info["sha256"]
        for pid in (props[0]["id"], props[1]["id"]):
            pr = P.get(db, pid)
            assert P.out_of_date(c, pr, db) == P.LEFT_SCOPE
            with pytest.raises(P.ProposalError, match="out of date"):
                P.accept(db, c, "admin", pid, "127.0.0.1", queries_fp(c, pr), sha, sha)
            P.close(db, c, "admin", pid, "127.0.0.1")
        pr = P.get(db, props[2]["id"])
        assert P.out_of_date(c, pr, db) is None
        assert P.accept(db, c, "admin", pr["id"], "127.0.0.1", queries_fp(c, pr), sha, sha) == "mark"
    finally:
        db.close()
        c.close()


def queries_fp(c, pr):
    from app import queries
    d = queries.finding(c, pr["finding_key"]) if pr["finding_key"] else None
    return d["evidence_fp"] if d else ""


def test_the_proposal_page_says_why_a_scoped_proposal_is_out_of_date(web):
    s, app, b = web
    p = mock([final("brief", proposals=[{"kind": "accepted_risk", "finding_key": OK["deep"], "text": "deep", "references": []}])])
    rid = start_scoped(s, p, OTHER)
    pid = stored(s, rid)["proposals"][0]["id"]
    w = dbm.connect(s.db_path)
    w.execute("DELETE FROM domains WHERE name=?", (OTHER,))
    w.close()
    from app.analyst import proposals as P
    assert P.LEFT_SCOPE in b.get(f"/analyst/proposals/{pid}").text
    assert b.get(f"/api/v1/analyst/proposals/{pid}").json()["out_of_date"] == P.LEFT_SCOPE


# ---------------------------------------------------------------- the nested case through every tool, the facts, notes and proposals
NESTED_FOREIGN = {
    OTHER: (DEEP, "10.89.47.31", "CN=app.eu.other.test", "Other description app.eu.other.test", "Other title app.eu.other.test",
            NESTED, NOTE_TEXT["nested_names_parent"], "MIIBnestedkey", OK["deep"], "demo.test", "Tidewater",
            NOTE_TEXT["other_names_demo"]),
    NESTED: (WWW, SHARED, "10.89.47.30", "CN=www.other.test", "Other description www.other.test", "Other title www.other.test",
             "mx.other.test", "ns1.other.test", OK["www"], "demo.test", "Tidewater", NOTE_TEXT["other_names_own"], "other note",
             "new.other.test"),
}


def nested_script():
    return brief_script()[:-1] + [tool("get_asset", {"hostname": DEEP}), tool("get_finding", {"finding_key": OK["deep"]}),
                                  tool("candidate_cves", {"hostname": DEEP}), tool("get_asset", {"hostname": WWW}),
                                  tool("search_findings", {"hostname": DEEP}), tool("list_components", {"hostname": DEEP}),
                                  tool("get_finding", {"finding_key": OK["www"]}), tool("candidate_cves", {"hostname": WWW})] + brief_script()[-1:]


@pytest.mark.parametrize("domain", [OTHER, NESTED])
def test_the_nested_domain_case_through_every_tool_the_facts_the_notes_and_the_proposals(tmp_path, domain):
    s = nested_domains(tmp_path, analyst_max_steps=30, analyst_max_invalid=5)       # the refused calls come in a row
    confirm(s)
    p = mock(nested_script())
    rid = start_scoped(s, p, domain)
    rec = stored(s, rid)
    r = rec["run"]
    assert r["outcome"] == "ok"
    called = json.loads(r["tools_json"])
    assert set(called) == set(toolsm.TOOLS), set(toolsm.TOOLS) - set(called)
    for system, user in p.prompts:
        # the model's own call arguments are echoed in the transcript ("you called ..."); everything else is checked
        low = "\n".join(x for x in user.lower().splitlines() if "] you called " not in x)
        for bad in NESTED_FOREIGN[domain]:
            assert bad.lower() not in low, (domain, bad)
    facts = json.loads(r["facts_json"])
    if domain == OTHER:
        assert [x["finding_key"] for x in facts["new"]] == [OK["www"]] and facts["fixed"] == [] and facts["counts"]["fixed"] == 0
        assert [x["reason"] for x in rec["proposals"]] == ["p2"]
    else:
        assert facts["new"] == [] and [x["finding_key"] for x in facts["fixed"]] == [OK["deep"]]
        assert facts["bands"] == {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
        assert [x["reason"] for x in rec["proposals"]] == ["n1"]
    stored_text = (json.dumps({k: r[k] for k in ("facts_json", "result_json", "dropped_json")}) + json.dumps(rec["proposals"])).lower()
    for bad in NESTED_FOREIGN[domain]:
        assert bad.lower() not in stored_text, (domain, bad)


def test_the_analyst_documentation_quotes_the_statement_s_scope_part():
    repo = os.environ.get("MOMUS_REPO") or os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    with open(os.path.join(repo, "docs", "analyst.md"), encoding="utf-8") as fh:
        doc = fh.read()
    assert consentm.SCOPE_PART.split(" A brief for all domains")[0] in doc
