# Roadmap

This page lists the planned work: for each item, the plan, the constraints it keeps, and what "done" means. An item moves to the Shipped list when the [changelog](../CHANGELOG.md) records it. The choices that wait on the maintainer are under Decisions open; comments on them are welcome in an issue.

The one rule does not change: only the scanner sends packets to targets, and the two containers share no network.

## Summary

| # | Item | What changes for a user | Depends on |
|---|---|---|---|
| 6 | [Stack-aware CVE focus and exploitability](#6-stack-aware-cve-focus-and-exploitability) | Each asset lists the CVEs that affect the software the scan detected on it, a person can start a targeted check for one, and every finding says how likely and how serious it is, with the reasons | 4 |

## 6. Stack-aware CVE focus and exploitability

**Plan.**

- **Lookups follow the detected stack (brain).** A curated map from the component names the scan records to NVD product names: about 30 common server-side products to start (PHP, Node.js, nginx, Apache HTTP Server, OpenSSL, OpenSSH, WordPress, Drupal, Joomla, Tomcat, IIS, Express, Next.js, Laravel, Django, Spring, jQuery, and similar). A component outside the map is shown as not looked up. Versions are parsed strictly. The gate, the confirmed statement, the rate limiter, the cache, and the queue are the ones vulnerability lookups use today; the statement changes, so it is confirmed again. Only a product name and a version, or a CVE id, leave the machine.
- **Candidate CVEs (brain).** Per asset and across the estate: the CVEs that affect the versions seen, shown apart from findings and labelled "possible (version match only)". Ordered by known exploited, then EPSS, then newest, then CVSS, with filters for the last 30 days and for known exploited. The scanner publishes the EPSS and known-exploited feed files it already downloads, and the brain reads them from the published folder, strictly validated. Overview shows new matches since the last look, for example "CVE-X, known exploited, affects 14 hosts running PHP 8.1".
- **Targeted checks (scanner, started from the brain).** A job type `cve-check`: CVE ids and in-scope hosts, nothing free-form. The scanner resolves the ids against its pinned template index and runs only those templates on only those hosts; excluded tags and the DNS proof apply. A person queues it from a candidate or from the Overview notice. Each candidate shows whether the pinned template set has a check for it. Full scans select templates per host from that host's detected components, including low-severity templates where the CVE is known exploited. The template archive stays pinned and verified, with a scripted, tested bump (version and hash, a lab run in continuous integration).
- **Likelihood and impact a person can read.** Scoring gains an evidence level (confirmed: a template observed it; likely: a verified version in a vulnerable range; possible: a version string only), likelihood signals (known exploited, EPSS, a public check exists, reachable over the network without a login according to the CVSS vector, internet-facing as scanned), and impact signals (the impact part of CVSS, and the asset's importance), and it publishes the reasons with the numbers. Asset importance is a per-asset setting in the brain (low, normal, high, critical; normal by default), sent to the scanner the way scope settings are. Every finding and every candidate shows a plain label and its reasons. A candidate is never above "possible". A documentation page explains the labels and what a version match proves.
- **Analyst.** Two read-only tools: the candidate CVEs of a host, and a summary of the detected stack.

**Constraints kept.** Only the scanner sends packets to targets. Detection templates only: no exploit is ever run. The brain reads only files the scanner publishes and gains no outbound destination. Every tool and template set is pinned. Excluded tags are honored. Lookups are off by default.

**Done means.**

- With lookups on, an asset page lists the candidate CVEs for every mapped component detected on it, ranked as above, each marked possible, with whether a check exists.
- In the lab, a `cve-check` job against a vulnerable fixture turns a candidate into a confirmed finding, and against a patched fixture does not.
- Every finding shows likelihood, impact, evidence level, and reasons; tests fix the scoring table.
- A malformed feed file, an unknown CVE id in a job, and an out-of-scope host are each refused, with tests.
- Data flows, the threat model, the job format, the published layout, and the diagram describe the new job type and files.

## Shipped

1. **Interface rework.** Shipped: see the [changelog](../CHANGELOG.md).
2. **In-app documentation pages.** Shipped: see the [changelog](../CHANGELOG.md).
3. **Live run view.** Shipped: see the [changelog](../CHANGELOG.md).
4. **Vulnerability lookups for version watch.** Shipped: see the [changelog](../CHANGELOG.md).
5. **Test and security tooling.** Shipped: see the [changelog](../CHANGELOG.md).

## Decisions open

- **Host names in live progress** (item 3). The live run view shows counts per scope domain. Should a status file also carry the names of the hosts a tool is working on? A status file holds no job content except those domain names, so the answer changes a stated rule and comes with a threat-model entry.

## Fixed rules

- Momus scans from the outside, with no credentials for the target and no agent on it, and only domains that passed the DNS proof.
- A person accepts or rejects every mark the analyst proposes.
- Momus is self-hosted.

## Contributing

The plan for an item is settled in an issue before code is written, because most items touch a documented guarantee. See [contributing](../CONTRIBUTING.md), and report security problems through the [security policy](../SECURITY.md), not a public issue.
