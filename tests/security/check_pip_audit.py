"""Read pip-audit's JSON results and fail on any advisory that is not accepted in tests/security/pip-audit-accepted.txt,
and on any accepted entry whose review-by date has passed. Standard library only.

    python3 -B check_pip_audit.py ACCEPTED_FILE TODAY RESULT.json [RESULT.json ...]

Accepted file: one entry per line, "ADVISORY-ID  package  YYYY-MM-DD  reason" (whitespace between the first three
fields, the rest of the line is the reason, at least 10 characters). The id may be the advisory's own id or one of
its aliases (a CVE or GHSA id). Lines starting with # and blank lines are ignored."""
import datetime
import json
import re
import sys

LINE = re.compile(r"^(\S+)\s+(\S+)\s+(\d{4}-\d{2}-\d{2})\s+(\S.{9,})$")


def norm(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def load_accepted(path, today):
    entries, bad = {}, []
    with open(path, encoding="utf-8") as fh:
        for n, raw in enumerate(fh, 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            m = LINE.match(line)
            if not m:
                bad.append(f"{path}:{n}: expected 'ADVISORY-ID package YYYY-MM-DD reason'")
                continue
            vid, pkg, date, reason = m.groups()
            try:
                due = datetime.date.fromisoformat(date)
            except ValueError:
                bad.append(f"{path}:{n}: {date} is not a date")
                continue
            if due < today:
                bad.append(f"{path}:{n}: the review-by date {date} for {vid} ({pkg}) has passed: review it, then renew or remove the entry")
            entries[(vid, norm(pkg))] = reason
    return entries, bad


def main(argv):
    accepted_path, today = argv[1], datetime.date.fromisoformat(argv[2])
    accepted, problems = load_accepted(accepted_path, today)
    used, found, audited = set(), [], 0
    for result in argv[3:]:
        with open(result, encoding="utf-8") as fh:
            data = json.load(fh)
        for dep in data.get("dependencies", []):
            audited += 1
            if dep.get("skip_reason"):
                problems.append(f"{result}: {dep['name']} was not audited: {dep['skip_reason']}")
            for v in dep.get("vulns", []):
                ids = [v["id"], *v.get("aliases", [])]
                hit = next(((i, norm(dep["name"])) for i in ids if (i, norm(dep["name"])) in accepted), None)
                fix = ", ".join(v.get("fix_versions") or []) or "no fixed version"
                line = f"{dep['name']}=={dep['version']}: {v['id']} ({', '.join(v.get('aliases', [])) or 'no alias'}; fixed in {fix})"
                if hit:
                    used.add(hit)
                    print(f"ACCEPTED {line}: {accepted[hit]}")
                else:
                    found.append(line)
    for line in found:
        print(f"FAIL {line}")
    for p in problems:
        print(f"FAIL {p}")
    for key in sorted(set(accepted) - used):
        print(f"NOTE accepted entry {key[0]} ({key[1]}) matched nothing in this run; remove it if the package moved on")
    print(f"pip-audit: {audited} pinned packages audited, {len(found)} advisory(ies) not accepted, {len(problems)} other problem(s)")
    return 1 if found or problems or audited == 0 else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
