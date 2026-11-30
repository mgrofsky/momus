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
- **Candidate CVEs (brain).** Done: see the [changelog](../CHANGELOG.md).
- **Targeted checks (scanner, started from the brain).** The `cve-check` job, the template index, and the check state on each candidate are in the [changelog](../CHANGELOG.md). Still to come: full scans select templates per host from that host's detected components, including low-severity templates where the CVE is known exploited; the template archive stays pinned and verified, with a scripted, tested bump (version and hash, a lab run in continuous integration).
- **Likelihood and impact a person can read, for candidates and asset importance.** The labels, confidence, and reasons on findings and on candidate CVEs are in the [changelog](../CHANGELOG.md). Still to come: asset importance as a per-asset setting in the brain (low, normal, high, critical; normal by default), sent to the scanner the way scope settings are and counted in impact.
- **Analyst.** Two read-only tools: the candidate CVEs of a host, and a summary of the detected stack.

**Constraints kept.** Only the scanner sends packets to targets. Detection templates only: no exploit is ever run. The brain reads only files the scanner publishes and gains no outbound destination. Every tool and template set is pinned. Excluded tags are honored. Lookups are off by default.

**Done means.**

- A candidate's impact counts the asset's importance; tests fix the table (the rest is in the changelog).
- The diagram describes the `cve-check` job and `templates/index.json`.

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
