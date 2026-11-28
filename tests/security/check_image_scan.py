"""Apply the image policy to Grype's JSON results. Standard library only; used by tests/security/run_image_scan.sh.

    python3 -B check_image_scan.py IMAGE FAIL_SEVERITIES ACCEPTED_FILE TODAY RESULT.json [SUMMARY.md]

IMAGE is brain, seeder or scanner (the name in the accepted file). FAIL_SEVERITIES is a comma list (HIGH,CRITICAL for
the brain and the seeder; CRITICAL for the scanner). A finding fails the check when its severity is in that list, a
fixed version exists (Grype's fix state "fixed"), and it is not accepted. Every finding, failing or not, is written
to SUMMARY.md when given (the job summary in CI).

Accepted file: one entry per line, "VULN-ID  image  package  YYYY-MM-DD  reason" (the id is the advisory id Grype
reports, a CVE or GHSA id; image is brain, seeder, scanner or * for all three; the date is when the entry must be
reviewed again, and the check fails after it). Lines starting with # and blank lines are ignored."""
import collections
import datetime
import json
import re
import sys

LINE = re.compile(r"^(\S+)\s+(brain|seeder|scanner|\*)\s+(\S+)\s+(\d{4}-\d{2}-\d{2})\s+(\S.{9,})$")
ORDER = ["Critical", "High", "Medium", "Low", "Negligible", "Unknown"]


def load_accepted(path, image, today):
    entries, problems = {}, []
    with open(path, encoding="utf-8") as fh:
        for n, raw in enumerate(fh, 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            m = LINE.match(line)
            if not m:
                problems.append(f"{path}:{n}: expected 'VULN-ID image package YYYY-MM-DD reason'")
                continue
            vid, img, pkg, date, reason = m.groups()
            if img not in (image, "*"):
                continue
            if datetime.date.fromisoformat(date) < today:
                problems.append(f"{path}:{n}: the review-by date {date} for {vid} ({img} {pkg}) has passed: review it, then renew or remove it")
            entries[(vid, pkg)] = reason
    return entries, problems


def main(argv):
    image, fail_sev, accepted_path, today, result = argv[1], argv[2].upper().split(","), argv[3], argv[4], argv[5]
    summary = argv[6] if len(argv) > 6 else None
    accepted, problems = load_accepted(accepted_path, image, datetime.date.fromisoformat(today))
    with open(result, encoding="utf-8") as fh:
        data = json.load(fh)
    rows, failing, used = [], [], set()
    for m in data.get("matches", []):
        v, a = m["vulnerability"], m["artifact"]
        sev = v.get("severity", "Unknown")
        fixed = v.get("fix", {}).get("state") == "fixed"
        fix = ", ".join(v.get("fix", {}).get("versions") or []) or "-"
        key = (v["id"], a["name"])
        status = "below the bar"
        if sev.upper() in fail_sev and fixed:
            if key in accepted:
                used.add(key)
                status = "accepted: " + accepted[key]
            else:
                status = "FAIL"
                failing.append(f"{v['id']} {sev} in {a['name']} {a['version']} ({a['type']}), fixed in {fix}")
        elif not fixed:
            status = "no fix available"
        rows.append((ORDER.index(sev) if sev in ORDER else 9, sev, v["id"], a["name"], a["version"], a["type"], fix, status))
    rows.sort()
    if image == "scanner" and not any(r[5] == "deb" for r in rows):
        # Kali always has findings in its Debian packages; none means they were not matched at all (the distro
        # override was lost), and the check would pass for the wrong reason
        problems.append("no Debian package of the scanner image was matched: the scan did not read Kali's packages")
    counts = collections.Counter(r[1] for r in rows)
    fixable = collections.Counter(r[1] for r in rows if r[6] != "-")
    head = (f"{image}: {len(rows)} finding(s) "
            f"({', '.join(f'{s} {counts[s]} ({fixable[s]} with a fix)' for s in ORDER if counts[s])}); "
            f"the check fails on {'/'.join(fail_sev)} with a fix that is not accepted")
    for r in rows:
        if r[7].startswith("accepted"):
            print(f"ACCEPTED {r[2]} {r[1]} in {r[3]} {r[4]}: {r[7][10:]}")
    for f in failing:
        print(f"FAIL {f}")
    for p in problems:
        print(f"FAIL {p}")
    for key in sorted(set(accepted) - used):
        print(f"NOTE accepted entry {key[0]} ({key[1]}) for {image} matched nothing in this run; remove it if it is gone")
    print(head)
    if summary:
        with open(summary, "a", encoding="utf-8") as out:
            out.write(f"### Image scan: {image}\n\n{head}.\n\n")
            if failing or problems:
                out.write("**Failing:**\n\n" + "".join(f"- {x}\n" for x in failing + problems) + "\n")
            out.write("<details><summary>Every finding</summary>\n\n| severity | id | package | version | type | fixed in | status |\n"
                      "|---|---|---|---|---|---|---|\n")
            for r in rows:
                out.write(f"| {r[1]} | {r[2]} | {r[3]} | {r[4]} | {r[5]} | {r[6]} | {r[7].replace('|', '/')} |\n")
            out.write("\n</details>\n\n")
    return 1 if failing or problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
