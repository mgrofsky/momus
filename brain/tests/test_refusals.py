"""A rejected job shows the brain's fixed sentence for its refusal code on the job page, the Runs list and the API
object, never the status file's own text."""
import json
import os

import pytest

from app import published as P

HOSTILE_REASON = "cve-check: refused (host-class): a.demo.test (not in the newest snapshot) <script>x</script>"


def put_status(pub, jid, **kw):
    doc = {"schema": "momus-status-v1", "job_id": jid, "type": "cve-check", "state": "rejected",
           "queued_at": "2030-01-05T00:00:00Z", "ended_at": "2030-01-05T00:01:00Z", "reason": HOSTILE_REASON}
    doc.update(kw)
    os.makedirs(os.path.join(pub, "status"), exist_ok=True)
    with open(os.path.join(pub, "status", f"{jid}.json"), "w") as fh:
        json.dump(doc, fh)


@pytest.mark.parametrize("code", sorted(P.REFUSAL_WORDS))
def test_each_code_shows_its_sentence_everywhere(settings, admin, code):
    jid = "chk-20300105-000000-ab12"
    put_status(settings.published_dir, jid, refusal=code)
    words = P.REFUSAL_WORDS[code]
    page = admin.get(f"/runs/{jid}").text
    runs = admin.get("/runs").text
    api = [j for j in admin.get("/api/v1/runs").json()["jobs"] if j["job_id"] == jid][0]
    assert words.replace("'", "&#39;") in page and words.replace("'", "&#39;") in runs
    assert f'<span class="refusal">{words}</span>'.replace("'", "&#39;") in runs
    assert api["reason"] == words and api["refusal"] == code
    for text in (page, runs, json.dumps(api)):
        assert "not in the newest snapshot" not in text and "a.demo.test" not in text


@pytest.mark.parametrize("code", [None, "made-up", 7])
def test_a_missing_or_unknown_code_shows_the_fixed_fallback(settings, admin, code):
    jid = "chk-20300105-000000-cd34"
    put_status(settings.published_dir, jid, **({} if code is None else {"refusal": code}))
    api = [j for j in admin.get("/api/v1/runs").json()["jobs"] if j["job_id"] == jid][0]
    assert api["reason"] == P.REFUSAL_UNKNOWN and api["refusal"] == "unknown"
    assert P.REFUSAL_UNKNOWN.replace("'", "&#39;") in admin.get(f"/runs/{jid}").text


def test_other_states_keep_their_reason_and_have_no_code(settings, admin):
    jid = "full-20300105-000000-ef56"
    put_status(settings.published_dir, jid, type="full", state="interrupted", reason="the scanner stopped during this job",
               refusal="host-class")
    api = [j for j in admin.get("/api/v1/runs").json()["jobs"] if j["job_id"] == jid][0]
    assert api["reason"] == "the scanner stopped during this job" and api["refusal"] is None
