"""Read CodeQL's SARIF results and fail on any result that is not accepted in tests/security/codeql-accepted.json.
Standard library only. Used by the CodeQL jobs in .github/workflows/security.yml and by tests/security/run_codeql.sh.

    python3 -B check_codeql.py ROOT ACCEPTED.json RESULT.sarif [RESULT.sarif ...]

ACCEPTED.json is a list of entries, each {"rule": "<query id>", "file": "<path from the repository root>",
"line": "<the flagged source line, stripped of leading and trailing spaces>", "sources": ["<file>: <line>", ...],
"reason": "<why it is accepted>"}. "sources" lists where each data flow of the result starts (the first step of each
of its code flows, as file and stripped line text; empty for a query without data flow). Line texts are the anchor,
not line numbers, so an entry keeps matching when lines above it move, and stops matching (the result must be judged
again) when the flagged line changes or a flow from a new source reaches it. Every result counts, at any level; a SARIF
file without a run, or a run that did not finish, fails too."""
import json
import os
import sys


def line_text(root, uri, n):
    try:
        with open(os.path.join(root, uri), encoding="utf-8") as fh:
            lines = fh.read().splitlines()
        return lines[n - 1].strip() if 0 < n <= len(lines) else ""
    except (OSError, UnicodeDecodeError):
        return ""


def flow_sources(root, result):
    out = set()
    for cf in result.get("codeFlows", []):
        for tf in cf.get("threadFlows", []):
            locs = tf.get("locations") or []
            if locs:
                pl = locs[0].get("location", {}).get("physicalLocation", {})
                uri = pl.get("artifactLocation", {}).get("uri", "?")
                out.add(f"{uri}: {line_text(root, uri, pl.get('region', {}).get('startLine', 0))}")
    return tuple(sorted(out))


def main(argv):
    root, accepted_path, sarifs = argv[1], argv[2], argv[3:]
    with open(accepted_path, encoding="utf-8") as fh:
        accepted = json.load(fh)
    problems, keys = [], {}
    for i, e in enumerate(accepted):
        if not all(isinstance(e.get(k), str) and e.get(k).strip() for k in ("rule", "file", "line", "reason")) or len(e["reason"]) < 10:
            problems.append(f"{accepted_path} entry {i}: needs rule, file, line and a reason of at least 10 characters")
            continue
        if not isinstance(e.get("sources", []), list):
            problems.append(f"{accepted_path} entry {i}: sources must be a list")
            continue
        keys[(e["rule"], e["file"], e["line"].strip(), tuple(sorted(e.get("sources", []))))] = e["reason"]
    used, found, runs = set(), [], 0
    if not sarifs:
        problems.append("no SARIF file was given: the analysis did not write results")
    for path in sarifs:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        for run in data.get("runs", []):
            runs += 1
            for inv in run.get("invocations", []):
                if inv.get("executionSuccessful") is False:
                    problems.append(f"{path}: the CodeQL run did not finish successfully")
            for r in run.get("results", []):
                loc = (r.get("locations") or [{}])[0].get("physicalLocation", {})
                uri = loc.get("artifactLocation", {}).get("uri", "?")
                n = loc.get("region", {}).get("startLine", 0)
                text = line_text(root, uri, n)
                srcs = flow_sources(root, r)
                key = (r.get("ruleId", "?"), uri, text, srcs)
                msg = r.get("message", {}).get("text", "").replace("\n", " ")[:200]
                where = f"{r.get('ruleId', '?')} {uri}:{n}: {msg}"
                if key in keys:
                    used.add(key)
                    print(f"ACCEPTED {where}: {keys[key]}")
                else:
                    found.append(f"{where}\n     line: {text}" + "".join(f"\n     from: {s}" for s in srcs))
    if sarifs and runs == 0:
        problems.append("the SARIF files hold no run: the analysis did not happen")
    for f in found:
        print(f"FAIL {f}")
    for p in problems:
        print(f"FAIL {p}")
    for key in sorted(set(keys) - used):
        print(f"NOTE accepted entry {key[0]} {key[1]} ({key[2][:60]}) matched nothing in this run")
    print(f"codeql: {runs} run(s), {len(found)} result(s) not accepted, {len(problems)} other problem(s)")
    return 1 if found or problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
