"""The `mock` test provider: scripted answers, and a record of every prompt it was sent. Lab mode and tests only
(factory.py refuses it otherwise). It sends nothing anywhere.

  MockProvider(script=[...])  each item is a dict (answered as JSON text), a str (answered as is), an LLMError instance
                              (raised), or a callable(system, user) returning one of those. When the script runs out,
                              the default agent below answers.
  MockProvider()              the default agent: a deterministic stand-in for a model, used by the lab end-to-end
                              test. Step 1 searches open findings; step 2 reads the stack summary; step 3 reads the
                              candidate CVEs of the first host it saw; then it reads each finding it saw (get_finding, at
                              most five, so stored evidence reaches the prompts the end-to-end test checks for canary
                              secrets); then it gives a final answer built from the finding keys it saw: the first three as the top items, one remediation group, and one
                              proposal (a false positive on the last finding it saw) so the proposal queue has
                              something a person can accept.
                              For a report (kind "report") it reads open findings, the stack summary and the
                              components past end of life, then for the first detected product version with candidate
                              CVEs the hosts running it (software_hosts) and its candidates (software_cves), the
                              profiles of those hosts, expiring certificates and the mail and DNS settings, and gives
                              a report built from what it read: one item per product version it looked at, one item for
                              the open findings it saw, a fix order, and also-noted rows.

  MockProvider(over_caps=True) the default agent, but its final report runs past every cap the brain cuts to (each list two
                              entries longer, repeating its last, each text 60 characters longer): the brain shortens it.

Every prompt is kept in .prompts as (system, user). With record_path set (MOMUS_ANALYST_MOCK_RECORD, lab only), each is
also appended to that file as one JSON line, so the end-to-end test can check what would have left the machine."""
import json
import os
import re
import threading

from .base import LLMError, Provider

MAX_RECORD_BYTES = 16 * 1024 * 1024     # the record file stops growing here (the lab brain's /tmp is a 64 MiB tmpfs)
KEY_RE = re.compile(r'"finding_key":"([0-9a-f]{8,64})"')
RUN_RE = re.compile(r"latest scored run is ([a-z0-9][a-z0-9-]{0,62}[a-z0-9])")
HOST_RE = re.compile(r'"hostname":"([a-z0-9][a-z0-9._-]{0,252})"')
_lock = threading.Lock()


def tokens(s):
    return max(1, len(s) // 4)


def seen_keys(user):
    """Finding keys in the transcript part of the user text, in order of first appearance."""
    tx = user.split("TRANSCRIPT", 1)[-1]
    out = []
    for k in KEY_RE.findall(tx):
        if k not in out:
            out.append(k)
    return out


def tool_answer(kind, tool, args):
    from ..analyst.prompts import EMPTY_FINAL
    return {"action": "tool", "tool": tool, "arguments": json.dumps(args), "final": EMPTY_FINAL[kind]}


def final_answer(kind, final):
    return {"action": "final", "tool": "none", "arguments": "{}", "final": final}


def kind_of(user):
    for k in ("chat", "report"):
        if f"Kind of final answer: {k}." in user:
            return k
    return "brief"


def results(user, tool):
    """The data part of each result of one tool in the transcript, in order (JSON as the prompt holds it)."""
    lines = user.split("TRANSCRIPT", 1)[-1].splitlines()
    out = []
    for i, line in enumerate(lines[:-1]):
        if re.fullmatch(r"\[step [0-9]+\] result of " + re.escape(tool) + r" \(data\):", line):
            try:
                out.append(json.loads(lines[i + 1]))
            except ValueError:
                out.append(None)
    return out


REPORT_STEPS = (("search_findings", {"state": "open", "limit": 20}), ("stack_summary", {}), ("end_of_life", {}))


def report_agent(user):
    from ..analyst.prompts import REPORT_CAPS as C
    tx = user.split("TRANSCRIPT", 1)[-1]
    for tool, args in REPORT_STEPS:
        if f"you called {tool} with" not in tx:
            return tool_answer("report", tool, args)
    stack = (results(user, "stack_summary") or [None])[-1] or {}
    pick = next((x for x in stack.get("components") or [] if x.get("product") and x.get("version") and x.get("candidates")),
                None) or next((x for x in stack.get("components") or [] if x.get("product") and x.get("version")), None)
    if pick and "you called software_hosts with" not in tx:
        return tool_answer("report", "software_hosts", {"product": pick["product"], "version": pick["version"]})
    if pick and "you called software_cves with" not in tx:
        return tool_answer("report", "software_cves", {"product": pick["product"], "version": pick["version"]})
    sw = (results(user, "software_hosts") or [None])[-1] or {}
    found = ((results(user, "search_findings") or [None])[0] or {}).get("findings") or []
    hosts = []
    for h in [x.get("hostname") for x in sw.get("hosts") or []] + [f.get("hostname") for f in found]:
        if isinstance(h, str) and h not in hosts:
            hosts.append(h)
    if hosts and "you called host_profiles with" not in tx:
        return tool_answer("report", "host_profiles", {"hostnames": hosts[:4]})
    for tool, args in (("expiring_certificates", {"days": 30}), ("domain_posture", {})):
        if f"you called {tool} with" not in tx:
            return tool_answer("report", tool, args)
    cves = [c["cve"] for c in ((results(user, "software_cves") or [None])[-1] or {}).get("candidates") or [] if c.get("cve")]
    items, fix = [], []
    sw_hosts = [x["hostname"] for x in sw.get("hosts") or [] if isinstance(x.get("hostname"), str)]
    if pick and sw_hosts:
        name = pick.get("product_name") or pick["product"]
        items.append({"title": f"{name} {pick['version']} on {len(sw_hosts[:C['item_hosts']])} host(s) has candidate CVEs",
                      "hosts": sw_hosts[:C["item_hosts"]], "evidence": "candidate_version", "findings": [], "product": pick["product"],
                      "version": pick["version"], "cves": cves[:5],
                      "why": f"Mock analyst: the scan read {name} {pick['version']}, a version that published CVE records list. "
                             "These are possible, not confirmed.",
                      "steps": [{"when": "this_week", "text": "Limit who can reach the service until it is upgraded."},
                                {"when": "confirm", "text": f"Check the installed {name} version on each host."},
                                {"when": "lasting_fix", "text": f"Upgrade {name} to a supported release."}]})
        fix.append({"when": "this_week", "what": f"Confirm and upgrade {name} {pick['version']}.", "hosts": sw_hosts[:C["row_hosts"]]})
    by_host = {}
    for f in found:
        if isinstance(f.get("hostname"), str) and f.get("finding_key"):
            by_host.setdefault(f["hostname"], []).append(f["finding_key"])
    for h, keys in list(by_host.items())[:3]:
        items.append({"title": f"Open findings on {h}", "hosts": [h], "evidence": "confirmed_finding", "findings": keys[:C["findings"]],
                      "product": "", "version": "", "cves": [],
                      "why": "Mock analyst: the scan has open findings on this host.",
                      "steps": [{"when": "this_week", "text": "Review each finding's stored evidence."},
                                {"when": "lasting_fix", "text": "Fix the cause in the deploy."}]})
        fix.append({"when": "30_days", "what": f"Fix the open findings on {h}.", "hosts": [h]})
    noted = []
    certs = ((results(user, "expiring_certificates") or [None])[-1] or {}).get("certificates") or []
    if certs:
        noted.append({"topic": "certificate", "text": "Mock analyst: a certificate expires soon; renew it before it does.",
                      "hosts": [c["hostname"] for c in certs[:C["row_hosts"]] if isinstance(c.get("hostname"), str)]})
    if ((results(user, "domain_posture") or [None])[-1] or {}).get("domains"):
        noted.append({"topic": "mail_dns", "text": "Mock analyst: review the SPF, DMARC and CAA settings of each domain.", "hosts": []})
    return final_answer("report", {"priority_items": items, "fix_order": fix, "also_noted": noted, "limits": []})


PAST = " and more words past the cap to be cut by the brain at a word boundary"


def past_caps(final):
    """The report with each list two entries past its cap (repeating the last) and each text field past its cap."""
    from ..analyst.prompts import REPORT_CAPS as C
    f = json.loads(json.dumps(final))

    def longer(xs, cap):
        return xs + [xs[-1]] * (cap + 2 - len(xs)) if xs else xs

    def text(v, cap):
        return (v + PAST * (1 + cap // len(PAST)))[:cap + 60]
    for it in f.get("priority_items") or []:
        it["title"], it["why"] = text(it["title"], C["title"]), text(it["why"], C["why"])
        it["steps"] = longer([dict(st, text=text(st["text"], C["step"])) for st in it["steps"]], C["steps"])
    f["priority_items"] = longer(f.get("priority_items") or [], C["items"])
    for key, cap, rows in (("what", C["fix_what"], "fix_order"), ("text", C["noted_text"], "also_noted")):
        f[rows] = longer([dict(r, **{key: text(r[key], cap)}) for r in f.get(rows) or []], C[rows])
    f["limits"] = longer([text(v, C["limit"]) for v in f.get("limits") or ["Nothing more to add"]], C["limits"])
    return f


def default_agent(system, user):
    kind = kind_of(user)
    if kind == "report":
        return report_agent(user)
    if "[step" not in user.split("TRANSCRIPT", 1)[-1]:
        return tool_answer(kind, "search_findings", {"state": "open", "limit": 10})
    tx = user.split("TRANSCRIPT", 1)[-1]
    if "you called stack_summary" not in tx:
        return tool_answer(kind, "stack_summary", {})
    hosts = HOST_RE.findall(tx)
    if hosts and "you called candidate_cves" not in tx:
        return tool_answer(kind, "candidate_cves", {"hostname": hosts[0]})
    keys = seen_keys(user)
    read = set(re.findall(r'you called get_finding with \{"finding_key":"([0-9a-f]{8,64})"\}', user))
    for k in keys[:5]:
        if k not in read:
            return tool_answer(kind, "get_finding", {"finding_key": k})
    refs = [{"kind": "finding", "id": k} for k in keys]
    proposals = []
    if keys:
        proposals.append({"kind": "false_positive", "finding_key": keys[-1],
                          "text": "Mock analyst: proposed for the lab test. Check the stored evidence before accepting.",
                          "references": [{"kind": "finding", "id": keys[-1]}]})
    if kind == "chat":
        return final_answer("chat", {"answer": f"Mock analyst answer: the search returned {len(keys)} open finding(s).",
                                     "references": refs[:5], "proposals": []})
    m = RUN_RE.search(user)
    run_ref = [{"kind": "run", "id": m.group(1)}] if m else []
    return final_answer("brief", {
        "top": [{"title": f"Open finding {k[:8]}", "reason": "Mock analyst: listed in priority order by the search tool.",
                 "references": [{"kind": "finding", "id": k}]} for k in keys[:3]],
        "change_commentary": "Mock analyst: the application lists what changed above; this text is a placeholder.",
        "remediation": [{"cause": "Mock grouping", "advice": "Review each finding's stored evidence and fix the cause.",
                         "references": refs[:5] + run_ref}] if keys else [],
        "proposals": proposals})


class MockProvider(Provider):
    name = "mock"
    structured = "native"

    def __init__(self, model="mock-1", script=None, record_path="", timeout_seconds=30, over_caps=False):
        super().__init__(model or "mock-1", timeout_seconds)
        self.script = list(script or [])
        self.over_caps = over_caps
        self.prompts = []
        self.record_path = record_path

    def _record(self, system, user):
        self.prompts.append((system, user))
        if self.record_path:
            line = json.dumps({"system": system, "user": user}, ensure_ascii=False) + "\n"
            with _lock:
                try:
                    size = os.path.getsize(self.record_path)
                except OSError:
                    size = 0
                if size + len(line.encode("utf-8")) <= MAX_RECORD_BYTES:
                    try:            # never through a link (O_NOFOLLOW), only appended to
                        fd = os.open(self.record_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
                                     | getattr(os, "O_CLOEXEC", 0), 0o600)
                    except OSError:
                        return
                    with os.fdopen(fd, "a", encoding="utf-8") as fh:
                        fh.write(line)

    def answer(self, system, user):
        item = self.script.pop(0) if self.script else default_agent
        if callable(item):
            item = item(system, user)
        if self.over_caps and isinstance(item, dict) and item.get("action") == "final" and kind_of(user) == "report":
            item = dict(item, final=past_caps(item["final"]))
        return item

    def _call(self, system, user, schema, max_tokens):
        self._record(system, user)
        item = self.answer(system, user)
        if isinstance(item, LLMError):
            raise item
        text = item if isinstance(item, str) else json.dumps(item)
        return text, tokens(system + user), tokens(text)

    def check_model(self):
        return "the mock provider (no model; nothing is sent anywhere)"
