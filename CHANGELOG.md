# Changelog

All notable changes to this project are recorded in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Grouped sidebar navigation with a collapse control, an icon-only view, and a saved menu preference. A mobile menu keeps the same destinations available on small screens.
- An animated scout mark in the application header and sidebar.
- A localhost-only lab browser bridge, so the demo can be explored through the web UI without giving the scanner or brain an outbound network.
- Browser tests (`tests/e2e/run_browser.sh`): the lab driven in Chromium, with every page checked at two widths in light and dark themes for script errors, failed requests, content-security-policy violations, and sideways scrolling.
- A live run view on each job's page (`/runs/<job id>`): one lane per phase of the job, in order, with its state in words and as a shape, the tool running, counters (hosts found, resolved and answering, port-scan bursts, template passes), the start and the duration, and per-domain counts for verified scope domains. It checks for changes every 2 seconds while the job runs and is a plain table without scripts. A small original figure per lane, drawn as inline SVG by a script served from the brain, acts out what the phase is doing; it is decoration only, stops for reduced motion, and has a "Reduce motion" button.
- An activity strip below the top bar of every signed-in page while a job is written, queued, or running: the job type, its phase in words and the tool running, the run's host counts so far, the elapsed time, one sentence on when the pages' data changes for that job type and phase, a small scout figure, and a link to the job's page. It refreshes every 4 seconds and answers `204 No Content` when nothing changed. When its scan job ends, Overview, Findings, Assets, and Domains fetch their data once without a reload; other pages offer a Reload link. With no job active, a signed-in page sends one request every 20 seconds while its tab is visible. A page whose session has ended moves itself to the sign-in page at its next refresh.
- The in-app documentation pages (data flows, version watch, the analyst) are rendered as HTML from their `docs/` files by a small built-in Markdown renderer that escapes all text and rewrites links by rule, with an "On this page" list and a Documentation group in the sidebar. The data flows page opens with the data flow diagram (the dark or light export, matching the theme), its numbered flows, and its color legend.

- **A new, optional outbound connection: vulnerability lookups at the National Vulnerability Database (NVD).** Off by default (`MOMUS_NVD_LOOKUPS=1` turns it on), and no request is made until an admin confirms on the Settings page a plain statement of what is sent. When on, the brain asks the NVD API (`services.nvd.nist.gov`) which CVEs affect each product version the newest version-watch results report, and fetches the CVE ids in each watch definition. A request holds only a product name and a version number, or CVE ids; the version, read from the host's headers by version watch, is the one value from a target, sent only as digits and dots, and no host name or domain is sent; NVD learns that an install at your address runs or is interested in those versions. One fixed destination, no redirects, no cookies, no compressed answers, an 8 MiB cap and one 30-second deadline per request, NVD's rate limits with back-off, an optional egress proxy (`MOMUS_NVD_PROXY`) and API key as a Docker secret (`MOMUS_NVD_API_KEY_FILE`), and answers cached in the app database (`MOMUS_NVD_REFRESH_HOURS`, default 24). The confirmation and its withdrawal are audited.
- The data flow diagram (`docs/diagrams/`) shows the vulnerability lookups as numbered flow 16: version-watch versions into the lookup box beside its pre-request safeguard, the optional NVD API key, the request and answer to the NVD API in its own internet zone, and the candidate CVEs back to the version-watch pages; its header now names the brain's two optional outbound connections.
- On a version watch's page: the candidate CVEs for each host's version (severity and score, publication date, affected range, and CISA's "known exploited" badge), a neutral "review" state for a `PASS` host whose version has candidates, floor suggestions from the watch's CVE ids, and a "Look up now" button. The floors stay the verdict: lookups change no verdict, count, or stored result. The same data is in `GET /api/v1/version-watch/{watch_id}` under `nvd`.
- Security checks on every pull request and push to `main` (`.github/workflows/security.yml`, [docs/security-checks.md](docs/security-checks.md)), each failing the run on a finding that is not accepted, each with a documented way to accept one with its reason, and each runnable locally with one command in a container: Bandit and CodeQL on the code (CodeQL runs without uploading, so the workflow stays read-only), shellcheck on every shell script, hadolint on every Dockerfile, actionlint on the workflows, a passive ZAP baseline scan of the lab brain signed out and signed in (on its internal network only, with no route off the machine), pip-audit on the pinned Python requirements, and a Grype scan of the brain, seeder, and scanner images (the scanner, Kali rolling, fails only on a fixable critical finding and lists every finding in the job summary). Every tool and action is pinned by digest, commit, or hash.

### Changed

- **License:** Momus is now licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-only). Version 0.1.0 was released under the MIT License and stays under it.
- The Runs page shows a job in progress as a neutral status line, not in the red error style, so a click that worked no longer looks refused. The red line is kept for a click that was turned down.
- Reworked the web interface on one set of design tokens: system fonts at six sizes and two weights, one spacing scale, one control height and focus ring, cards without shadows, and less helper text (one sentence per section, linking the documentation for the rest). Tables keep their header in view while they scroll, keep host names, ids, addresses, and dates on one line, clip long values, and open the row's detail page from anywhere in the row. Red is used only for errors.
- The Assets page lists host, class, addresses, web server, and a count of open findings that links to the findings for that host, with a filter row above the table (host name contains, class, with open findings). Title, hosting, technology, certificate, and ports moved to the asset's own page.
- The Runs page's Jobs table shows each job's report files as a count; each job has its own page (`/runs/<job id>`) with its facts and its report downloads.
- Status files carry a `progress` object: every phase of the job as a lane (waiting, running, done, skipped with a fixed reason, or failed) with its times, the tool running, counters, and per-domain counts. recon writes its own progress as numbers and fixed keys only, and the job runner publishes it through fixed lists (a progress change at most every 2 seconds while recon runs). The status rule now reads: a status never holds text taken from a scan target, and the only job content it holds is the names of verified scope domains in `progress.domains`, which `scope_status.json` already publishes. The brain validates `progress` as strictly as every other published field.
- Dependabot now also updates the base images of the lab browser bridge and the security tools image. The Python requirements files stay hand-curated, and pip-audit checks their pins; the browser-test image is updated by hand together with its Playwright package.
- The Google Cloud script check pins its shellcheck image by digest (and moves to shellcheck 0.11.0).
- Pinned the scanner image's baked nuclei templates to a SHA-256-verified release archive, avoiding the updater's rate-limited build step.

### Fixed

- The Scope page now shows a new domain's DNS proof record without a reload: the domains list checks every few seconds while it waits for the scanner and updates itself when the record arrives, and shows the record as the separate Type, Name, and Value fields a DNS panel asks for.
- Browser asset delivery now includes the files used by the refreshed interface.
- Fixed what the new checks found: four guards written as `assert` (in the audit log, the flash-message table, the analyst runner, and the scanner's job status) are explicit checks that stay in force under `python -O`; the scanner's finding-key hash is marked as not used for security; a value list in the scanner entrypoint is quoted; and small shell defects in the test scripts (an unchecked `cd`, a one-item loop, unused loop counters).
- The browser test pins the NVD host name to a documentation address for the lab brain, so its vulnerability-lookup pass never sends a DNS question for it.
- The live parts of the pages (a job's lanes, the Runs page's Jobs list, the Scope page's domains, and the analyst's status) no longer flicker. A poll that finds nothing changed now gets 204 No Content and changes nothing on screen: each part carries a short hash of its content, sent back in a request header. When something did change, the lane figures are drawn before the browser paints, their slots keep a fixed size, a running time ticks in the page, and a scrolled table keeps its position and a focused link or button keeps focus.
- The analyst's confirmation on the Settings page now confirms only the statement the page showed: the form carries that statement's SHA-256, and when the statement changed after the page was loaded nothing is confirmed and the current statement is shown again, as the NVD confirmation already does.

## [0.1.0] - 2026-11-25

Initial tagged release.

### Added

- The scanner: a Kali Linux container that runs open-source scan tools against domains you own, behind an ownership statement, a DNS proof, an approval of each inventory, scope gates, and an egress firewall. It stores minimized, redacted evidence and publishes snapshots and reports.
- The brain: the web application (pages and JSON API) with accounts, sessions, sign-in limits, scope, schedules, findings, marks, version watch, and an audit log. It shares no network with the scanner.
- The analyst (optional, off until configured and confirmed): an AI assistant in the brain that writes run briefs, answers questions, and proposes marks that a person must accept. It supports Anthropic, OpenAI, Google Gemini, and Amazon Bedrock.
- The seeder (optional): lists host names from DNS services you control (Route 53, zone transfer, PowerDNS, zone files) for DNS-verified domains.
- The lab demo: a deliberately weak target on internal Docker networks, and end-to-end tests for the scanner and the web pages.
- Cloud examples: an AWS CloudFormation template and a Google Cloud script for one scanner host.

[Unreleased]: https://github.com/mgrofsky/momus/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/mgrofsky/momus/tree/v0.1.0
