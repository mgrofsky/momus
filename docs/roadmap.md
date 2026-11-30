# Roadmap

This page lists the planned work: for each item, the plan, the constraints it keeps, and what "done" means. An item moves to the Shipped list when the [changelog](../CHANGELOG.md) records it. The choices that wait on the maintainer are under Decisions open; comments on them are welcome in an issue.

The one rule does not change: only the scanner sends packets to targets, and the two containers share no network.

## Summary

Every item planned so far has shipped (below). A new item is settled in an issue before work starts (see "Contributing" below).

## Shipped

1. **Interface rework.** Shipped: see the [changelog](../CHANGELOG.md).
2. **In-app documentation pages.** Shipped: see the [changelog](../CHANGELOG.md).
3. **Live run view.** Shipped: see the [changelog](../CHANGELOG.md).
4. **Vulnerability lookups for version watch.** Shipped: see the [changelog](../CHANGELOG.md).
5. **Test and security tooling.** Shipped: see the [changelog](../CHANGELOG.md).
6. **Stack-aware CVE focus and exploitability.** Shipped: see the [changelog](../CHANGELOG.md).

## Decisions open

- **Host names in live progress** (item 3). The live run view shows counts per scope domain. Should a status file also carry the names of the hosts a tool is working on? A status file holds no job content except those domain names, so the answer changes a stated rule and comes with a threat-model entry.

## Fixed rules

- Momus scans from the outside, with no credentials for the target and no agent on it, and only domains that passed the DNS proof.
- A person accepts or rejects every mark the analyst proposes.
- Momus is self-hosted.

## Contributing

The plan for an item is settled in an issue before code is written, because most items touch a documented guarantee. See [contributing](../CONTRIBUTING.md), and report security problems through the [security policy](../SECURITY.md), not a public issue.
