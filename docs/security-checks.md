# Security checks

Momus checks its own code, its dependencies, its images, and its running web application on every pull request and
every push to `main`, in `.github/workflows/security.yml`. Each check runs as its own job, fails the run on a finding
that is not accepted, and is the same script a contributor runs locally. Each needs Docker; none needs the tool
installed on your machine.

| Check | Local command | What it reads | Network | Accepted exceptions |
|---|---|---|---|---|
| Bandit | `tests/security/run_bandit.sh` | Every Python file: the brain, its tools, the scanner, the seeder, the lab demo, and all test code | none while checking | `# nosec BXXX -- reason` on the line |
| CodeQL | `tests/security/run_codeql.sh` | Python and JavaScript (`brain/app/static/*.js`) | the pinned bundle, downloaded once | `tests/security/codeql-accepted.json` |
| shellcheck | `tests/security/run_shellcheck.sh` | Every shell script (found, not listed) | none | `# shellcheck disable=SCxxxx` with the reason on the line above |
| hadolint | `tests/security/run_hadolint.sh` | Every Dockerfile (found, not listed) | none | `.hadolint.yaml`, or `# hadolint ignore=DLxxxx` with the reason on the line above |
| actionlint | `tests/security/run_actionlint.sh` | `.github/workflows/*.yml` | none | none (fix the workflow) |
| ZAP baseline | `tests/security/run_zap.sh` | The lab brain, signed out and signed in | none (internal networks only) | `tests/security/zap-accepted.tsv` |
| pip-audit | `tests/security/run_pip_audit.sh` | The pinned Python requirements | PyPI's advisory API | `tests/security/pip-audit-accepted.txt` |
| Image scan | `tests/security/run_image_scan.sh` | The brain, seeder, and scanner images | Grype's database | `tests/security/image-scan-accepted.txt` |

Every tool is pinned: each container image by digest (in the script that runs it), each Python tool by exact version
with hashes (`tests/security/requirements-bandit.txt`, `tests/security/requirements-pip-audit.txt`, installed only
into the throwaway image built from `tests/security/Dockerfile`), the CodeQL bundle by SHA-256
(`tests/security/codeql_bundle.sh`), and each action by commit. None of these tools enters a runtime image. Results
are written to a temporary folder outside the repository and removed; nothing is uploaded. The workflow's token can
only read the repository, and it uses no secret.

The scripts take the repository folder as their first argument (default: this checkout), so a check can be run on a
scratch copy. Run the ZAP check on its own, not at the same time as the end-to-end scripts.

## Recording an accepted exception

An exception says which finding is accepted and why, in the place the table names, in the same pull request as the
code it covers. The reason must be true and specific: what makes the finding harmless here, or what the fix waits on.
"False positive" alone is not a reason. The pull request's reviewer (the code owner, `.github/CODEOWNERS`) reviews
every new or changed exception like code. Exceptions with a review-by date (pip-audit and the image scan, whose
findings change as advisories are published) fail the check once the date passes: review the entry then, and renew
it with a new date or remove it.

- **Bandit:** append `# nosec B608 -- t is from the fixed CARRY_TABLES list; run_id is bound` to the flagged line:
  one or more rule ids, then ` -- ` and the reason. A comment that skips a rule without an id or a reason fails the
  check (`tests/security/check_annotations.py`). For a statement that spans several lines, put it on the line Bandit
  names, or, if that line is inside a string, on the statement's last line.
- **CodeQL:** add an entry to `tests/security/codeql-accepted.json`: the rule id, the file, the flagged source line
  (stripped of leading and trailing spaces), the start of each data flow that reaches it (`sources`, each "file: line";
  empty for a query without data flow), and the reason. Line texts are the anchor, not numbers, so the entry keeps
  matching when lines above it move, and stops matching (the finding comes back) when the flagged line changes or a
  flow from a new source reaches it. A result with fewer flows than the entries for its line name is still accepted
  (a flow was removed); one flow start that no entry names is new, and fails. The check prints those sources for a
  result it does not accept. The workflow analyzes the whole tree on a pull request as well
  (`CODEQL_ACTION_DIFF_INFORMED_QUERIES: "false"`): by default the action reports, on a pull request, only the flows
  that touch its diff, and the same code would then be judged differently there than on `main` or in a local run.
  `MOMUS_CODEQL_SARIF=/some/folder/outside/the/repo tests/security/run_codeql.sh` keeps the SARIF files, with each
  result's data flow, for reading.
- **shellcheck:** put `# shellcheck disable=SC2086` directly above the command, with the reason as a comment on the
  line above it. A directive right after the header, before the first command, covers the whole file; use that only
  when the reason holds for every line of the file.
- **hadolint:** list a rule under `ignored:` in `.hadolint.yaml` with its reason on the same line, only if the reason
  holds for every Dockerfile; otherwise put `# hadolint ignore=DL3008` above the instruction, with the reason on the
  line above it.
- **ZAP:** add a line to `tests/security/zap-accepted.tsv` in the baseline's rule file format, tab-separated: the rule
  id, `IGNORE`, the rule's name in brackets, and the reason. Then explain the alert in the list below.
- **pip-audit:** add `ADVISORY-ID package YYYY-MM-DD reason` to `tests/security/pip-audit-accepted.txt` (the id or one
  of its aliases, a CVE or GHSA id; the date is when to review it again, at most three months ahead).
- **Image scan:** add `VULN-ID image package YYYY-MM-DD reason` to `tests/security/image-scan-accepted.txt` (image is
  `brain`, `seeder`, `scanner`, or `*`; the date at most three months ahead, and for the scanner no later than the
  next base-image move).

## Bandit

Two passes. The application code with every rule on (`tests/security/bandit.yaml` skips nothing), then the test code
(`brain/tests`, `scanner/tests`, `seeder/tests`, `tests/`, and `scanner/pipeline/test_*.py`) with
`tests/security/bandit-tests.yaml`, which switches off, for test code only, the rules whose reason holds for every
test: `assert` (how the tests check results), fixed passwords and tokens for throwaway test accounts, and starting
subprocesses (the code under test, Docker, the shell scripts) with argument lists. Every other rule applies to tests,
and each hit is accepted on its line. The lab demo (`demo/`), the deliberately weak lab target and its browser
bridge, is scanned like the rest and accepted line by line.

Fails on any finding at low severity or above, at any confidence, that is not accepted.

## CodeQL

The query suite is `security-extended`: every security query in the default suite plus the security queries with
lower precision or severity. `security-and-quality` would add maintainability and reliability queries, which report
code style rather than weaknesses, and every result fails this check. The vendored htmx bundle
(`brain/app/static/vendor`) is excluded in `tests/security/codeql-config.yml`: it is a pinned, minified upstream
release whose findings cannot be read or fixed here.

In CI the pinned CodeQL action runs `init` and `analyze` with the bundle `tests/security/codeql_bundle.sh` downloads
and checks (so the action does not pick a version itself), `upload: never` and no database upload, and writes SARIF
to the runner's temporary folder; `tests/security/check_codeql.py` then fails the job on any result not accepted.
Uploading to code scanning would need the `security-events: write` permission, which the workflow does not have.
Locally, `tests/security/run_codeql.sh` runs the same bundle's command-line tool directly in a container with no
network, with the same configuration and check. The bundle is cached in `~/.cache/momus-codeql`.

## shellcheck and hadolint

shellcheck reads every tracked file named `*.sh` and every tracked file that starts with a shell `#!` line (the
scanner's test stand-ins in `scanner/tests/shim/bin` have no extension), at every severity. hadolint reads every file
named `Dockerfile`. Both find their files each run, so a new script or Dockerfile is covered without a change here.

## ZAP baseline scan

`tests/security/run_zap.sh` starts the lab brain alone, in its own Compose project (`momus-zap`), with a ZAP
container from the official image that joins only the brain's internal network and scans `http://brain:8080`
(`tests/security/compose.zap.yaml`). Nothing is published on the host. Before scanning, the script proves from inside
both containers that no outside name resolves (their resolver is a dead address on the internal network) and that no
outside address can be reached. ZAP runs with `-silent`, so it makes no request of its own (no update check, no
add-on download) and uses only the rules shipped in the pinned image.

The scan is the baseline scan only: a spider and the passive rules, no attack. It runs twice, signed out and signed
in. For the signed-in scan the script creates the first account with the bootstrap token and ZAP sends that session
cookie on every request, through ZAP's own variables `ZAP_AUTH_HEADER` and `ZAP_AUTH_HEADER_VALUE`. The spider does
not submit POST forms, so it cannot sign out or change anything; the script checks that the signed-in scan reached
pages only a signed-in person can open, that the session still works afterwards, and that the audit log holds
only the bootstrap entry (every change the brain makes is audited).

Any alert that `zap-baseline.py` reports as WARN or FAIL fails the check unless `tests/security/zap-accepted.tsv`
accepts it.

### Accepted alerts

- **Private IP Disclosure (rule 2), lab only.** In lab mode (`MOMUS_LAB=1`) every page carries a banner that names
  the lab network, `10.89.47.0/24`. A real install has no lab banner. Its signed-in pages do show your own hosts'
  addresses (the assets and findings pages), which is what they are for; no page shows them before sign-in.

### Reported, not counted

`zap-baseline.py` skips alerts of informational risk when it counts WARN and FAIL (`zap_common.py` in the image: "Ignore all info alerts"); the JSON report still lists them. These appear and need no change:

- **Session Management Response Identified (10112)** and **Authentication Request Identified (10111):** ZAP noticing
  the pre-session cookie and a request carrying a user name (the account-creation API it found).
- **User Controllable HTML Element Attribute (10031):** a value from the address put back into the page: the sign-in
  page's `next` field (checked against a fixed pattern, a local path only) and the filter fields of the audit and
  findings pages (shown back in their filter forms). The templates escape every value, and the content security
  policy allows no inline script.

### What the lab does not exercise

The lab serves plain HTTP, so ZAP's rules for a missing `Strict-Transport-Security` header and for a cookie without
the `Secure` flag do not apply and do not fire. In a real install behind a TLS reverse proxy, `MOMUS_COOKIE_SECURE=1`
marks the session cookie `Secure` with the `__Host-` prefix (the lab sets `MOMUS_COOKIE_SECURE=0`), and the proxy is
the place to send `Strict-Transport-Security` (see [operations](operations.md#running-behind-a-reverse-proxy-with-tls)).
The brain's own headers (content security policy, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`,
`Permissions-Policy`) are present on every page and pass.

## pip-audit

`tests/security/run_pip_audit.sh` audits exactly the pins in `brain/requirements.txt`, `brain/requirements-dev.txt`,
`seeder/requirements.txt`, `tests/browser/requirements.txt`, and the two tool files in `tests/security/`, without
resolving or installing anything (`--require-hashes --no-deps --disable-pip`). It asks PyPI's JSON API
(`pypi.org`) for each pinned package's advisories; a request names the package and its version, nothing else.

## Image scan

`tests/security/run_image_scan.sh` builds the three runtime images from the tree under their own tags
(`momus-imagescan-brain` and so on), saves each to a file, and scans the file with Grype from its pinned image. Grype
was chosen over Trivy because of the scanner image: Kali names a distribution neither tool tracks, Trivy then matches
none of its Debian packages and reported no Go binaries either (a scan of the scanner image found nothing at all),
while Grype can be told which Debian release to match against. Grype downloads its vulnerability database from `grype.anchore.io` (checked against the
listed SHA-256); nothing about the images is sent anywhere.

**Policy.**

- **Brain and seeder** (Debian-based Python images): the check fails on any HIGH or CRITICAL finding that has a fixed
  version and is not accepted.
- **Scanner** (Kali rolling with dozens of scan tools): this image always has findings, many with no fix in Kali
  yet, and the scan tools are Kali's builds, which Momus does not rebuild. The check scans it on every run, writes
  every finding to the job summary, and fails only on a CRITICAL finding that has a fixed version and is not accepted.
  Kali rolling is built from Debian testing, so the script matches the image as Debian testing (`KALI_AS` in the
  script, now Debian 14; move it when Debian's testing release changes). It fails if no Debian package of the image
  was matched at all, so a lost setting cannot make it pass. A finding in a Kali package is fixed by moving the base
  image pin ([base image](base-image.md)); accepted scanner entries are reviewed at each move.

## Dependabot

`.github/dependabot.yml` opens weekly grouped pull requests for the actions and the base images. The Python
requirements files are kept by hand as [CONTRIBUTING.md](../CONTRIBUTING.md) ("Updating Python packages") describes,
and pip-audit (above) checks their pins for known vulnerabilities. The browser-test image (`tests/browser/Dockerfile`)
is also updated by hand, together with the Playwright package in `tests/browser/requirements.txt`: the image ships
the browsers for one Playwright version, and the package must be that version.
