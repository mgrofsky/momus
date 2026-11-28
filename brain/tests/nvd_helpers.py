"""Helpers for the NVD lookup tests: the recorded answers (brain/tests/nvd_recorded/, recorded from the NVD API and
shortened for tests), a mock NVD behind httpx2's MockTransport that records every request it is sent, a fake clock,
and a watch with a published result."""
import copy
import dataclasses
import json
import os

import httpx2

import fixtures
from app import db as dbm, watches as watchesm
from app.nvd import consent, store
from conftest import make_settings

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "nvd_recorded")
KEY = "".join(["nvd-test-", "key-", "5f1c0e7a9b"])        # assembled at run time; not a real key


def recorded(name):
    with open(os.path.join(HERE, name), encoding="utf-8") as fh:
        return json.load(fh)


ANSWERS = {
    "virtualMatchString=cpe:2.3:a:apache:http_server:2.4.49&noRejected": "httpd_2449.json",
    "virtualMatchString=cpe:2.3:a:f5:nginx:1.18.0&noRejected": "nginx_1180.json",
    "virtualMatchString=cpe:2.3:a:php:php:8.1.10&noRejected": "php_8110.json",
    "virtualMatchString=cpe:2.3:a:openssl:openssl:3.0.7&noRejected": "openssl_307.json",
    "cveIds=CVE-2021-41773": "apache_cve_kev.json",
}


def empty_answer():
    return {"resultsPerPage": 0, "startIndex": 0, "totalResults": 0, "format": "NVD_CVE", "version": "2.0",
            "timestamp": "2026-11-28T05:00:00.000", "vulnerabilities": []}


class FakeNVD:
    """A mock NVD. `answer(request)` may be replaced; every request is recorded as (url, headers)."""

    def __init__(self, answer=None):
        self.requests = []
        self.answer = answer or self.recorded_answer

    def recorded_answer(self, request):
        q = request.url.query.decode() if isinstance(request.url.query, bytes) else request.url.query
        q = q.split("&startIndex=")[0]          # the whole recorded answer; a paging test cuts its own pages
        name = ANSWERS.get(q)
        if name:
            return httpx2.Response(200, json=recorded(name))
        if q.startswith("cveIds="):
            ids = q[len("cveIds="):].split(",")
            vulns = [v for n in ANSWERS.values() for v in recorded(n)["vulnerabilities"] if v["cve"]["id"] in ids]
            seen, out = set(), []
            for v in vulns:
                if v["cve"]["id"] not in seen:
                    seen.add(v["cve"]["id"])
                    out.append(v)
            return httpx2.Response(200, json={**empty_answer(), "resultsPerPage": len(out), "totalResults": len(out), "vulnerabilities": out})
        return httpx2.Response(200, json=empty_answer())

    def handler(self, request):
        self.requests.append((str(request.url), dict(request.headers)))
        return self.answer(request)

    def transport(self):
        return httpx2.MockTransport(self.handler)


class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t

    def sleep(self, s):
        self.t += s


def nvd_settings(tmp_path, **kw):
    base = dict(nvd_lookups=True, nvd_refresh_hours=24)
    base.update(kw)
    return make_settings(tmp_path, **base)


def with_key(settings):
    from app.config import Secret
    return dataclasses.replace(settings, nvd_key=Secret(KEY), nvd_key_source="file")


def app_db(settings):
    dbm.migrate(settings.db_path)
    return dbm.connect(settings.db_path)


def confirm(settings, actor="admin"):
    db = app_db(settings)
    try:
        consent.confirm(db, settings, actor, "127.0.0.1")
    finally:
        db.close()


def host(name, version, verdict):
    return {"hostname": name, "domain": "demo.test", "version": version, "verdict": verdict, "reason": "r", "read_from": "http server",
            "https_status": 200, "http_status": None, "server": "s", "scan_db_version": version, "source": "both"}


def add_watch(settings, wid="httpd", product="apache-httpd", cves=("CVE-2021-41773",), floors=None, hosts=None, date="2030-01-02"):
    """A watch definition in the app database and a published result for it (hosts: [(name, version, verdict)])."""
    db = app_db(settings)
    try:
        watchesm.save(db, "admin", {"id": wid, "name": f"Watch {wid}", "product": product, "cves": list(cves),
                                    "floors": floors or {"2.4": 51}, "hosts": []}, "127.0.0.1", mode="upsert")
    finally:
        db.close()
    rows = [host(*h) for h in (hosts if hosts is not None else [("a.demo.test", "2.4.49", "FAIL"), ("b.demo.test", "2.4.49", "PASS")])]
    doc = copy.deepcopy(fixtures.watch_doc(wid, date, hostile=False, hosts=rows))
    doc["watch"].update(product=product, product_name=watchesm.PRODUCTS[product])
    fixtures.write_watch_result(settings.published_dir, wid, date, doc=doc)
    return doc


def step(settings, nvd, clock, now=None):
    return store.step(settings, now=now, clock=clock, sleep=clock.sleep, transport=nvd.transport())
