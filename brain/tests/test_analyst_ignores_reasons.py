"""The analyst's view of findings does not include a finding's confidence or its scoring reasons: every analyst tool,
and the facts of the automatic brief, give byte-identical output on a snapshot whose findings carry the two columns and
on the same snapshot without them."""
import json
import os
import sqlite3

import pytest

import fixtures
from analyst_helpers import KEYS, lab_settings
from app import queries, snapshot
from app.analyst import tools as toolsm
from app.web import create_app

REASONS = json.dumps([{"code": "kev", "part": "likelihood", "sets": True},
                      {"code": "epss_high", "part": "likelihood", "sets": False, "value": 0.91},
                      {"code": "cvss", "part": "impact", "sets": True, "value": 9.8},
                      {"code": "check_matched", "part": "confidence", "sets": True}])

CALLS = [("list_runs", {}), ("run_summary", {"run_id": "full-2"}), ("search_findings", {}),
         ("search_findings", {"state": "open"}), ("search_findings", {"band": "High"}), ("search_findings", {"sort": "host"}),
         ("get_asset", {"hostname": "target.demo.test"}), ("list_components", {}), ("expiring_certificates", {"days": 365}),
         ("domain_posture", {}), ("diff_runs", {"run_a": "full-1", "run_b": "full-2"}),
         ("version_watch_status", {"watch_id": fixtures.WATCH_ID}), ("hosts_held_back", {}), ("existing_marks", {}),
         ("accepted_notes", {})] + [("get_finding", {"finding_key": k}) for k in KEYS.values()]


def _columns(path, with_columns):
    db = sqlite3.connect(path)
    try:
        have = {r[1] for r in db.execute("PRAGMA table_info(finding_observations)")}
        for col in ("confidence", "reasons_json"):
            if with_columns and col not in have:
                db.execute(f"ALTER TABLE finding_observations ADD COLUMN {col} TEXT")
            if not with_columns and col in have:
                db.execute(f"ALTER TABLE finding_observations DROP COLUMN {col}")
        if with_columns:
            db.execute("UPDATE finding_observations SET confidence='confirmed', reasons_json=?", (REASONS,))
        db.commit()
    finally:
        db.close()


def _outputs(tmp_path, with_columns, metadata_only):
    s = lab_settings(tmp_path)
    run = fixtures.build_published(s.published_dir, hostile=True)
    _columns(os.path.join(s.published_dir, "snapshots", f"{run}.sqlite"), with_columns)
    fixtures.write_latest(s.published_dir, run)
    create_app(s, start_background=False)
    st = snapshot.current(s.published_dir, s.snapshot_cache)
    assert st.ok
    ctx = toolsm.Ctx(st, toolsm.app_db_readonly(s.db_path), s.published_dir, metadata_only)
    out = [json.dumps(toolsm.call(ctx, name, args), ensure_ascii=False, default=str) for name, args in CALLS]
    c = snapshot.connect(st)
    try:
        out.append(json.dumps(queries.brief_facts(c), ensure_ascii=False, default=str))
        cols = {r[1] for r in c.execute("PRAGMA table_info(finding_observations)")}
    finally:
        c.close()
    assert ("confidence" in cols) is with_columns and ("reasons_json" in cols) is with_columns
    return out


@pytest.mark.parametrize("metadata_only", [False, True])
def test_every_analyst_tool_gives_the_same_bytes_with_and_without_the_columns(tmp_path, metadata_only):
    without = _outputs(tmp_path / "without", False, metadata_only)
    with_ = _outputs(tmp_path / "with", True, metadata_only)
    assert len(without) == len(CALLS) + 1
    for (name, args), a, b in zip(CALLS + [("brief_facts", {})], without, with_):
        assert a == b, (name, args)
    # the outputs are real results, not refusals or empty lists
    assert '"finding_key": "%s"' % KEYS["env"] in without[2]
    for a in without:
        assert "confidence" not in a and "reasons" not in a and "epss_high" not in a


# ---------------------------------------------------------------- callers outside the pages read no raw reason column
from analyst_helpers import edit_snapshot, final, mock, run  # noqa: E402
from test_analyst_proposals import P, admin, app, settings  # noqa: E402,F401  (fixtures)

BASE_KEYS = {c.strip().split(".")[1] for c in queries.FINDING_COLS.split(",")}


def test_the_queries_return_the_reason_columns_only_to_a_caller_that_words_them(tmp_path):
    s = lab_settings(tmp_path)
    run_id = fixtures.build_published(s.published_dir, hostile=True)
    _columns(os.path.join(s.published_dir, "snapshots", f"{run_id}.sqlite"), True)
    fixtures.write_latest(s.published_dir, run_id)
    create_app(s, start_background=False)
    st = snapshot.current(s.published_dir, s.snapshot_cache)
    c = snapshot.connect(st)
    try:
        plain = [queries.finding(c, KEYS["env"])["finding"], queries.findings(c)[0][0], queries.top_open(c)[0],
                 queries.asset(c, "target.demo.test")["findings"][0]]
        for row in plain:
            assert set(row) == BASE_KEYS
        rich = queries.finding(c, KEYS["env"], readable=True)["finding"]
        assert {"confidence", "reasons_json", "impact", "likelihood"} <= set(rich)
    finally:
        c.close()


def test_the_proposal_page_and_api_show_no_reason_column(settings, app, admin):
    r = run(settings, mock([final("brief", proposals=[P("false_positive", KEYS["env"])])]))
    pid = r["proposals_rows"][0]["id"]
    before = admin.get(f"/api/v1/analyst/proposals/{pid}").json()
    hostile = json.dumps([{"code": "kev", "part": "likelihood", "sets": True, "note": fixtures.HOSTILE}])
    edit_snapshot(settings.published_dir, [("UPDATE finding_observations SET confidence=?, reasons_json=?", ("<b>raw-conf</b>", hostile))])
    after = admin.get(f"/api/v1/analyst/proposals/{pid}").json()
    assert after["finding"] == before["finding"]
    assert "raw-conf" not in json.dumps(after) and "reasons_json" not in json.dumps(after)
    page = admin.get(f"/analyst/proposals/{pid}").text
    assert "raw-conf" not in page and "conf-" not in page
