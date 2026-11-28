"""The status file's progress object (published.clean_progress): every value is checked against a fixed tuple, the
timestamp pattern, the domain rule or the count clamp; anything else is dropped, never passed on and never an error."""
import json

import fixtures
from app import published as P

BAD = fixtures.HOSTILE


def lane(**kw):
    return {"key": "recon:1-enumerate", "state": "running", **kw}


def test_a_clean_object_passes_through():
    p = P.clean_progress(fixtures.live_status("live-1")["progress"])
    assert [x["key"] for x in p["phases"]][:4] == ["scope", "recon:0-preflight", "recon:1-enumerate", "recon:2-resolve"]
    assert p["phases"][3] == {"key": "recon:2-resolve", "state": "running", "skip": None, "tool": "dnsx",
                              "started_at": "2030-01-01T00:01:05Z", "ended_at": None, "counts": {}}
    assert p["phases"][2]["counts"] == {"hosts_found": 41}
    assert p["counts"] == {"hosts_found": 41, "hosts_resolved": 0, "hosts_answering": 0}
    assert p["domains"]["example.test"] == {"hosts_found": 30, "hosts_resolved": 22, "hosts_answering": 9}
    assert p["phases"][4]["tool"] is None              # a tool is kept on a running lane only, and only a known one


def test_missing_or_wrong_shapes_give_an_empty_progress():
    empty = {"phases": [], "counts": {}, "domains": {}, "domains_omitted": False}
    for v in (None, 1, "x", [], [{"key": "scope"}], True, BAD, {"phases": "x"}, {"phases": {"0": lane()}}):
        got = P.clean_progress(v)
        assert got["phases"] == [] and got["counts"] == {} and got["domains"] == {}, v
    assert P.clean_progress(None) == empty
    assert P._status({"state": "done"}, "job-1")["progress"] == empty          # an older scanner wrote no progress


def test_wrong_types_unknown_keys_and_markup_at_every_level():
    p = P.clean_progress({
        "extra": BAD, "phases": [
            lane(tool=BAD), lane(key=BAD), lane(state=BAD), {"key": "recon:9-manifest", "state": "skipped", "skip": BAD},
            {"key": "recon:7-tls", "state": "done", "started_at": BAD, "ended_at": "2030-01-01T00:00:00Z\n", "extra": BAD},
            {"key": ["scope"], "state": "done"}, {"key": "scope", "state": {"x": 1}}, "scope", 7, None, [lane()],
            {"key": "recon:0-preflight", "state": "running", "tool": "nuclei", "started_at": 1893456000, "counts": BAD},
            {"key": "Scope", "state": "Done"}, {"key": "scope ", "state": "done"}],
        "counts": {"hosts_found": BAD, "hosts_resolved": "12", "evil": 3, BAD: 4, "passes_done": 1.5, "passes_total": True},
        "domains": {BAD: {"hosts_found": 1}, "example.test": {"hosts_found": BAD, BAD: 2, "hosts_resolved": [1]},
                    "Example.TEST": {"hosts_found": 1}, "a..test": {}, "x": {"hosts_found": 1}}})
    assert [x["key"] for x in p["phases"]] == ["recon:1-enumerate", "recon:9-manifest", "recon:7-tls", "recon:0-preflight"]
    first, skipped, tls, pre = p["phases"]
    assert first["tool"] is None                                       # the first lane of a key wins; duplicates go
    assert skipped["skip"] is None
    assert tls["started_at"] is None and tls["ended_at"] is None       # not the timestamp pattern (a trailing newline too)
    assert set(tls) == {"key", "state", "skip", "tool", "started_at", "ended_at", "counts"}
    assert pre["started_at"] is None and pre["counts"] == {} and pre["tool"] == "nuclei"
    assert p["counts"] == {}                                           # only integers count
    assert list(p["domains"]) == ["example.test"] and p["domains"]["example.test"] == {}
    assert "<" not in json.dumps(p) and "script" not in json.dumps(p)


def test_counts_are_clamped():
    p = P.clean_progress({"phases": [lane(counts={"hosts_found": -5, "passes_total": 10 ** 30})],
                          "counts": {"bursts_done": -1, "bursts_total": 10 ** 12}, "domains": {"a.test": {"hosts_found": -2}}})
    assert p["phases"][0]["counts"] == {"hosts_found": 0, "passes_total": P.MAX_COUNT}
    assert p["counts"] == {"bursts_done": 0, "bursts_total": P.MAX_COUNT}
    assert p["domains"]["a.test"] == {"hosts_found": 0}


def test_ten_thousand_entries_and_deep_nesting():
    many = [lane(key=k) for k in P.PROGRESS_PHASE_KEYS] * 500
    p = P.clean_progress({"phases": many, "domains": {f"d{i}.test": {"hosts_found": i} for i in range(10000)}})
    assert len(p["phases"]) == len(P.PROGRESS_PHASE_KEYS) <= P.MAX_PROGRESS_PHASES
    assert p["domains"] == {} and p["domains_omitted"] is True       # more than 200: none shown, the omission noted
    deep = lane()
    for _ in range(5000):
        deep = {"phases": [deep], "counts": deep}
    assert P.clean_progress(deep)["phases"] == []
    beyond = [{"key": "scope", "state": "done"}] * 40 + [{"key": "report", "state": "done"}]
    assert [x["key"] for x in P.clean_progress({"phases": beyond})["phases"]] == ["scope"]   # only the first 40 are read


def test_a_status_file_with_hostile_progress_is_read_through_the_published_folder(tmp_path):
    (tmp_path / "status").mkdir()
    doc = fixtures.live_status("live-1")
    doc["progress"]["phases"][3]["tool"] = BAD
    (tmp_path / "status" / "live-1.json").write_text(json.dumps(doc))
    st = P.job_status(str(tmp_path), "live-1")
    assert st["progress"]["phases"][3]["tool"] is None
    assert BAD[:10] not in json.dumps(st["progress"])
    (tmp_path / "status" / "live-1.json").write_text(json.dumps(doc)[:-1])   # truncated: no status, not an error
    assert P.job_status(str(tmp_path), "live-1") is None
