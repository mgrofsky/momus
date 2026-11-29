"""The EPSS and KEV files the scanner publishes (published/feeds/): read as untrusted input, every row in the strict
form, the hashes in latest.json checked, one bad row refusing the whole file; loaded into the app database in one
transaction from the background tick, never on a page request."""
import hashlib
import json
import os
import time

import pytest

import fixtures  # noqa: F401  puts scanner/pipeline on the path
import feeds as scanner_feeds
from app import db as dbm, feeds as F
from conftest import make_settings
from helpers import routes

CREATED = "2026-11-28T13:00:00Z"
SCORES = {"CVE-2024-4577": 0.9421, "CVE-2022-31628": 0.01234, "CVE-2021-44228": 0.94358}
KEV = {"CVE-2024-4577": "2024-06-12", "CVE-2021-44228": "2021-12-10"}


def publish(pub, scores=SCORES, kev=KEV, version="2026.11.27", score_date="2026-11-27T12:55:00Z", edit=None):
    """Write published/feeds/ as the scanner's runner does (scanner/pipeline/feeds.py derive), optionally changing the
    files afterwards: edit(files) returns the files to write, and latest.json is rewritten with matching hashes unless
    edit says otherwise ("_keep_latest")."""
    files = dict(scanner_feeds.derive(scores, score_date, kev, version, created_at=CREATED))
    if edit:
        files = edit(files)
        if not files.pop("_keep_latest", False):
            latest = json.loads(files["latest.json"])
            for k, name in (("epss", "epss.csv"), ("kev", "kev.json")):
                latest[k]["sha256"] = hashlib.sha256(files[name]).hexdigest()
                latest[k]["bytes"] = len(files[name])
            files["latest.json"] = json.dumps(latest).encode()
    d = os.path.join(pub, "feeds")
    os.makedirs(d, exist_ok=True)
    for name, data in files.items():
        with open(os.path.join(d, name), "wb") as fh:
            fh.write(data)
    return files


def latest_with(**changes):
    def edit(files):
        latest = json.loads(files["latest.json"])
        for path, v in changes.items():
            node = latest
            *head, last = path.split("__")
            for h in head:
                node = node[h]
            if v is KeyError:
                node.pop(last)
            else:
                node[last] = v
        files["latest.json"] = json.dumps(latest).encode()
        files["_keep_latest"] = True
        return files
    return edit


def epss_lines(*lines, rows=None):
    def edit(files):
        files["epss.csv"] = "".join(x + "\n" for x in lines).encode()
        latest = json.loads(files["latest.json"])
        latest["epss"]["rows"] = len(lines) if rows is None else rows
        files["latest.json"] = json.dumps(latest).encode()
        return files
    return edit


def kev_doc(doc, rows=None):
    def edit(files):
        files["kev.json"] = json.dumps(doc).encode() if not isinstance(doc, bytes) else doc
        latest = json.loads(files["latest.json"])
        latest["kev"]["rows"] = rows if rows is not None else (len(doc.get("cves", [])) if isinstance(doc, dict) else 0)
        files["latest.json"] = json.dumps(latest).encode()
        return files
    return edit


@pytest.fixture
def s(tmp_path):
    st = make_settings(tmp_path)
    dbm.migrate(st.db_path)
    return st


def refused(pub):
    with pytest.raises(F.Refused) as e:
        F.read(pub)
    return e.value.reason


# ---------------------------------------------------------------- the reader
def test_the_scanners_files_are_read(s):
    publish(s.published_dir)
    got = F.read(s.published_dir)
    assert got["epss"] == {"CVE-2024-4577": 0.9421, "CVE-2022-31628": 0.01234, "CVE-2021-44228": 0.94358}
    assert got["kev"] == KEV
    assert (got["kev_version"], got["score_date"], got["epss_rows"], got["kev_rows"]) == ("2026.11.27", "2026-11-27", 3, 2)


def test_nothing_published_is_not_a_refusal(s):
    assert F.read(s.published_dir) is None
    os.makedirs(os.path.join(s.published_dir, "feeds"))
    assert F.read(s.published_dir) is None


@pytest.mark.parametrize("line", [
    "CVE-2024-1,0.1", "cve-2024-4577,0.1", "CVE-2024-4577,1.5", "CVE-2024-4577,-0.1", "CVE-2024-4577,0.123456",
    "CVE-2024-4577,nan", "CVE-2024-4577,1e-3", "CVE-2024-4577,0.1,extra", "CVE-2024-4577, 0.1", " CVE-2024-4577,0.1",
    "CVE-2024-4577,0.1\r", "CVE-2024-4577", "", "<script>alert(1)</script>,0.1", "CVE-2024-12345678,0.1",
    "CVE-2024-4577,1.00001", "CVE-2024-4577,0.", "CVE-٢٠٢٤-4577,0.1"])
def test_one_malformed_epss_row_refuses_the_whole_file(s, line):
    publish(s.published_dir, edit=epss_lines("CVE-2021-44228,0.94358", line, "CVE-2024-4577,0.94210"))
    assert refused(s.published_dir) == "row-malformed"


def test_a_repeated_id_refuses_the_file(s):
    publish(s.published_dir, edit=epss_lines("CVE-2024-4577,0.1", "CVE-2024-4577,0.1"))
    assert refused(s.published_dir) == "duplicate"
    publish(s.published_dir, edit=kev_doc({"schema": "momus-kev-v1", "catalog_version": None,
                                           "cves": [{"id": "CVE-2024-4577", "added": "2024-06-12"}] * 2}))
    assert refused(s.published_dir) == "duplicate"


def test_a_missing_final_newline_or_non_ascii_bytes_refuse_the_file(s):
    def no_newline(files):
        files["epss.csv"] = files["epss.csv"][:-1]
        return files
    publish(s.published_dir, edit=no_newline)
    assert refused(s.published_dir) == "row-malformed"

    def latin(files):
        files["epss.csv"] = b"CVE-2024-4577,0.1\xe9\n"
        latest = json.loads(files["latest.json"])
        latest["epss"]["rows"] = 1
        files["latest.json"] = json.dumps(latest).encode()
        return files
    publish(s.published_dir, edit=latin)
    assert refused(s.published_dir) == "row-malformed"


@pytest.mark.parametrize("cve", [
    {"id": "CVE-2024-4577"}, {"id": "CVE-2024-4577", "added": "2024-02-30"}, {"id": "CVE-2024-4577", "added": "2024-6-12"},
    {"id": "CVE-2024-4577", "added": "2024-06-12", "x": 1}, {"id": 4577, "added": "2024-06-12"}, ["CVE-2024-4577"],
    {"id": "CVE-2024-4577 ", "added": "2024-06-12"}, {"id": "CVE-2024-4577", "added": ""}])
def test_one_malformed_kev_row_refuses_the_whole_file(s, cve):
    good = {"id": "CVE-2021-44228", "added": "2021-12-10"}
    publish(s.published_dir, edit=kev_doc({"schema": "momus-kev-v1", "catalog_version": "1", "cves": [good, cve]}))
    assert refused(s.published_dir) == "row-malformed"


@pytest.mark.parametrize("raw", [b"[]", b'{"schema": "momus-kev-v1", "catalog_version": null}',
                                 b'{"schema": "momus-kev-v2", "catalog_version": null, "cves": []}',
                                 b'{"schema": "momus-kev-v1", "catalog_version": null, "cves": [], "x": 1}',
                                 b'{"schema": "momus-kev-v1", "schema": "momus-kev-v1", "catalog_version": null, "cves": []}',
                                 b'{"schema": "momus-kev-v1", "catalog_version": NaN, "cves": []}',
                                 b'{"schema": "momus-kev-v1", "catalog_version": "<b>", "cves": []}', b"\xff\xfe"])
def test_a_kev_document_out_of_form_is_refused(s, raw):
    publish(s.published_dir, edit=kev_doc(raw, rows=0))
    assert refused(s.published_dir) == "row-malformed"


def test_the_hashes_sizes_and_row_counts_must_match(s):
    publish(s.published_dir, edit=latest_with(epss__sha256="0" * 64))
    assert refused(s.published_dir) == "hash-mismatch"
    publish(s.published_dir, edit=latest_with(kev__bytes=5))
    assert refused(s.published_dir) == "size-mismatch"
    publish(s.published_dir, edit=latest_with(epss__rows=2))
    assert refused(s.published_dir) == "row-count-mismatch"
    publish(s.published_dir, edit=latest_with(kev__rows=3))
    assert refused(s.published_dir) == "row-count-mismatch"


@pytest.mark.parametrize("change", [
    {"schema": "momus-feeds-v2"}, {"created_at": "yesterday"}, {"epss__file": "../../etc/passwd"}, {"kev__file": "epss.csv"},
    {"epss__sha256": "ABC"}, {"epss__bytes": -1}, {"epss__bytes": True}, {"epss__rows": 1.0}, {"epss__score_date": "2026-13-01"},
    {"kev__score_date": "2026-11-27"}, {"extra": 1}, {"epss__rows": KeyError}, {"kev": KeyError},
    {"epss__bytes": F.MAX_BYTES["epss"] + 1}, {"kev__rows": F.MAX_ROWS["kev"] + 1}])
def test_a_latest_json_out_of_form_is_refused_and_no_name_in_it_is_used_as_a_path(s, change):
    publish(s.published_dir, edit=latest_with(**change))
    assert refused(s.published_dir) == "latest-malformed"


def test_latest_json_strictness_and_size(s):
    def dup(files):
        files["latest.json"] = files["latest.json"].replace(b'"schema"', b'"schema": "momus-feeds-v1", "schema"', 1)
        files["_keep_latest"] = True
        return files
    publish(s.published_dir, edit=dup)
    assert refused(s.published_dir) == "latest-malformed"

    def big(files):
        files["latest.json"] = b" " * (F.MAX_BYTES["latest"] + 1)
        files["_keep_latest"] = True
        return files
    publish(s.published_dir, edit=big)
    assert refused(s.published_dir) == "latest-malformed"


def test_links_and_folders_are_not_followed(s, tmp_path):
    publish(s.published_dir)
    d = os.path.join(s.published_dir, "feeds")
    outside = tmp_path / "outside.csv"
    outside.write_bytes(open(os.path.join(d, "epss.csv"), "rb").read())
    os.unlink(os.path.join(d, "epss.csv"))
    os.symlink(outside, os.path.join(d, "epss.csv"))
    assert refused(s.published_dir) == "file-unreadable"
    os.unlink(os.path.join(d, "epss.csv"))
    os.mkdir(os.path.join(d, "epss.csv"))
    assert refused(s.published_dir) == "file-unreadable"
    os.rmdir(os.path.join(d, "epss.csv"))
    assert refused(s.published_dir) == "file-unreadable"          # missing


def test_the_size_cap_is_checked_on_the_open_handle(s, monkeypatch):
    publish(s.published_dir)
    monkeypatch.setitem(F.MAX_BYTES, "epss", 10)
    assert refused(s.published_dir) in ("too-large", "latest-malformed")


def test_too_many_rows_and_the_time_bound(s, monkeypatch):
    publish(s.published_dir)
    monkeypatch.setitem(F.MAX_ROWS, "epss", 2)
    assert refused(s.published_dir) == "latest-malformed"           # latest.json already names 3 rows
    monkeypatch.setitem(F.MAX_ROWS, "epss", 1_000_000)
    assert refused_at(s.published_dir, deadline=time.monotonic() - 1) == "timeout"


def refused_at(pub, deadline):
    with pytest.raises(F.Refused) as e:
        F.read(pub, deadline=deadline)
    return e.value.reason


# ---------------------------------------------------------------- loading into the app database
def counts(st):
    db = dbm.connect(st.db_path)
    try:
        return (db.execute("SELECT COUNT(*) FROM feed_epss").fetchone()[0], db.execute("SELECT COUNT(*) FROM feed_kev").fetchone()[0])
    finally:
        db.close()


def test_a_good_pair_is_loaded_and_a_bad_one_keeps_the_old_data_with_a_fixed_reason(s):
    publish(s.published_dir)
    assert F.refresh(s) == "loaded"
    assert counts(s) == (3, 2)
    assert F.refresh(s) == "unchanged"
    publish(s.published_dir, edit=epss_lines("CVE-2024-4577,0.1", "CVE-2024-4577,oops"))
    assert F.refresh(s) == "refused"
    assert counts(s) == (3, 2)
    db = dbm.connect(s.db_path)
    try:
        st = F.state(db)
    finally:
        db.close()
    assert st["refused_reason"] == "row-malformed" and st["refused_words"] == F.REASONS["row-malformed"]
    assert st["epss_rows"] == 3 and st["kev_version"] == "2026.11.27" and st["epss_date"] == "2026-11-27"
    assert F.refresh(s) == "unchanged"                    # a refused file is not parsed again until it changes
    publish(s.published_dir, scores={"CVE-2024-4577": 0.5}, kev={})
    assert F.refresh(s) == "loaded"
    assert counts(s) == (1, 0)
    db = dbm.connect(s.db_path)
    try:
        assert F.state(db)["refused_reason"] is None
        assert db.execute("SELECT epss FROM feed_epss").fetchone()[0] == 0.5
    finally:
        db.close()


def test_nothing_published_loads_nothing_and_shows_no_reason(s):
    assert F.refresh(s) == "none"
    db = dbm.connect(s.db_path)
    try:
        st = F.state(db)
    finally:
        db.close()
    assert st["loaded"] is False and st["refused_reason"] is None


def test_the_replace_is_one_transaction(s, monkeypatch):
    publish(s.published_dir)
    F.refresh(s)
    publish(s.published_dir, scores={"CVE-2020-0001": 0.2, "CVE-2020-0002": 0.3}, kev={"CVE-2020-0001": "2020-01-01"})
    real = F._insert_kev

    def boom(db, rows):
        real(db, rows)
        raise RuntimeError("disk full")
    monkeypatch.setattr(F, "_insert_kev", boom)
    with pytest.raises(RuntimeError):
        F.refresh(s)
    assert counts(s) == (3, 2)                            # the old rows, untouched


def test_the_migration_holds_only_strict_values(s):
    import sqlite3
    db = dbm.connect(s.db_path)
    try:
        for sql, args in (("INSERT INTO feed_epss(cve, epss) VALUES(?, ?)", ("CVE-2024-4577", 1.5)),
                          ("INSERT INTO feed_epss(cve, epss) VALUES(?, ?)", ("x", 0.1)),
                          ("INSERT INTO feed_kev(cve, added) VALUES(?, ?)", ("CVE-2024-4577", "June")),
                          ("INSERT INTO feed_state(id) VALUES(?)", (2,))):
            with pytest.raises(sqlite3.IntegrityError):
                db.execute(sql, args)
    finally:
        db.close()


# ---------------------------------------------------------------- no page request parses a feed file
def test_no_page_request_parses_a_feed_file(settings, admin, published, monkeypatch):
    publish(settings.published_dir)
    assert F.refresh(settings) == "loaded"          # the tick's work, done here once
    publish(settings.published_dir, scores={"CVE-2020-0001": 0.2}, kev={})     # a newer pair waits for the next tick
    calls = []

    def trap(*a, **k):
        calls.append(a)
        raise AssertionError("a feed file was parsed on a request")
    for name in ("read", "_parse_epss", "_parse_kev", "refresh"):
        monkeypatch.setattr(F, name, trap)
    n = 0
    for method, _, path in routes(admin.c.app):
        if method == "GET":
            r = admin.get(path)
            assert r.status_code < 500, path
            n += 1
    assert n > 30 and calls == []


# ---------------------------------------------------------------- a FIFO in the published folder never blocks a read
def _within_a_second(fn):
    import threading
    out = {}

    def go():
        try:
            out["value"] = fn()
        except Exception as e:          # the refusal itself
            out["error"] = e
    t = threading.Thread(target=go, daemon=True)
    t.start()
    t.join(1.0)
    assert not t.is_alive(), "the read blocked on a FIFO"
    return out


@pytest.mark.parametrize("name", ["latest.json", "epss.csv"])
def test_a_fifo_named_like_a_feed_file_is_refused_within_a_second(s, name):
    publish(s.published_dir)
    path = os.path.join(s.published_dir, "feeds", name)
    os.unlink(path)
    os.mkfifo(path)
    out = _within_a_second(lambda: F.read(s.published_dir))
    assert isinstance(out.get("error"), F.Refused)
    assert out["error"].reason == ("latest-malformed" if name == "latest.json" else "file-unreadable")
    out = _within_a_second(lambda: F.refresh(s))
    assert out.get("value") == "refused"


def test_a_fifo_on_the_snapshot_side_is_refused_within_a_second(tmp_path):
    from app import published, snapshot
    st = make_settings(tmp_path)
    fixtures.build_published(st.published_dir, hostile=False)
    snaps = os.path.join(st.published_dir, "snapshots")
    os.unlink(os.path.join(snaps, "latest.json"))
    os.mkfifo(os.path.join(snaps, "latest.json"))
    out = _within_a_second(lambda: snapshot.current(st.published_dir, st.snapshot_cache))
    assert "error" not in out and not out["value"].ok
    out = _within_a_second(lambda: published.read_json(os.path.join(snaps, "latest.json")))
    assert "error" not in out and out["value"] is None
    os.mkfifo(os.path.join(st.published_dir, "scanner-fifo.json"))
    out = _within_a_second(lambda: published.open_regular(os.path.join(st.published_dir, "scanner-fifo.json")))
    assert isinstance(out.get("error"), published.Unsafe)


# ---------------------------------------------------------------- a listed CVE without a date
def test_a_kev_row_with_a_null_date_is_loaded_as_listed(s):
    publish(s.published_dir, kev={"CVE-2024-4577": None, "CVE-2021-44228": "2021-12-10"})
    got = F.read(s.published_dir)
    assert got["kev"] == {"CVE-2024-4577": None, "CVE-2021-44228": "2021-12-10"} and got["kev_rows"] == 2
    assert F.refresh(s) == "loaded"
    db = dbm.connect(s.db_path)
    try:
        assert dict(db.execute("SELECT cve, added FROM feed_kev").fetchall()) == {"CVE-2024-4577": None, "CVE-2021-44228": "2021-12-10"}
    finally:
        db.close()


# ---------------------------------------------------------------- parse memory
def test_a_feed_of_very_short_lines_is_refused_before_it_is_decoded_or_split(monkeypatch):
    import tracemalloc
    raw = b"ab\n" * (F.MAX_BYTES["epss"] // 3)
    tracemalloc.start()
    try:
        with pytest.raises(F.Refused) as e:
            F._parse_epss(raw, 5)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert e.value.reason == "too-many-rows"
    assert peak < 1024 * 1024                    # nothing in proportion to the 11 million lines
    with pytest.raises(F.Refused) as e:
        F._parse_kev(b'{"cves": [' + b"{}," * (F.MAX_ROWS["kev"] + 1) + b'{}]}', 1)
    assert e.value.reason == "too-many-rows"
