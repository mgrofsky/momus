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
- A live run view on each job's page (`/runs/<job id>`): one lane per phase of the job, in order, with its state in words and as a shape, the tool running, counters (hosts found, resolved and answering, port-scan bursts, template passes), the start and the duration, and per-domain counts for verified scope domains. It refreshes every 2 seconds while the job runs and is a plain table without scripts. A small original figure per lane, drawn as inline SVG by a script served from the brain, acts out what the phase is doing; it is decoration only, stops for reduced motion, and has a "Reduce motion" button.
- The in-app documentation pages (data flows, version watch, the analyst) are rendered as HTML from their `docs/` files by a small built-in Markdown renderer that escapes all text and rewrites links by rule, with an "On this page" list and a Documentation group in the sidebar. The data flows page opens with the data flow diagram (the dark or light export, matching the theme), its numbered flows, and its color legend.

### Changed

- **License:** Momus is now licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-only). Version 0.1.0 was released under the MIT License and stays under it.
- The Runs page shows a job in progress as a neutral status line, not in the red error style, so a click that worked no longer looks refused. The red line is kept for a click that was turned down.
- Reworked the web interface on one set of design tokens: system fonts at six sizes and two weights, one spacing scale, one control height and focus ring, cards without shadows, and less helper text (one sentence per section, linking the documentation for the rest). Tables keep their header in view while they scroll, keep host names, ids, addresses, and dates on one line, clip long values, and open the row's detail page from anywhere in the row. Red is used only for errors.
- The Assets page lists host, class, addresses, web server, and a count of open findings that links to the findings for that host, with a filter row above the table (host name contains, class, with open findings). Title, hosting, technology, certificate, and ports moved to the asset's own page.
- The Runs page's Jobs table shows each job's report files as a count; each job has its own page (`/runs/<job id>`) with its facts and its report downloads.
- Status files carry a `progress` object: every phase of the job as a lane (waiting, running, done, skipped with a fixed reason, or failed) with its times, the tool running, counters, and per-domain counts. recon writes its own progress as numbers and fixed keys only, and the job runner publishes it through fixed lists (a progress change at most every 2 seconds while recon runs). The status rule now reads: a status never holds text taken from a scan target, and the only job content it holds is the names of verified scope domains in `progress.domains`, which `scope_status.json` already publishes. The brain validates `progress` as strictly as every other published field.
- Pinned the scanner image's baked nuclei templates to a SHA-256-verified release archive, avoiding the updater's rate-limited build step.

### Fixed

- The Scope page now shows a new domain's DNS proof record without a reload: the domains list updates itself every few seconds while it waits for the scanner, and shows the record as the separate Type, Name, and Value fields a DNS panel asks for.
- Browser asset delivery now includes the files used by the refreshed interface.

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
