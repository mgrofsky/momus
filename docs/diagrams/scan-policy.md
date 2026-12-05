# Scan authorization policy diagram

![Momus: scan authorization policy](momus-scan-policy.png)

`momus-scan-policy.excalidraw` is the source. It is drawn in Excalidraw's hand-drawn style: the code font (Comic Shanns) for all text and sloppiness 2 on every element. `momus-scan-policy.svg` and `momus-scan-policy.png` are the dark-theme export, the primary one; `momus-scan-policy-light.svg` and `momus-scan-policy-light.png` are the light-theme export of the same scene. Both PNGs are 3200 pixels wide, and both SVGs embed the font they use. No export embeds the scene.

The diagram answers one question: what decides whether Momus sends anything to a host, and how much. [Scope and authorization](../scope-and-authorization.md) describes each control in words, with the tests that show it.

## Reading the diagram

The columns run left to right in the order a decision moves:

1. **Who sets it.** The admin on the Scope page (carried to the scanner in the job file), the environment set in `compose.yaml` and `compose.lab.yaml`, the scanner itself on its first start, or the scanner image.
2. **Policy input, where it is kept.** The brain's app database, the scope the job runner writes from each job, the scanner's install secret, the answers your DNS gives, and the lists built into the image.
3. **Enforcement, in the order it runs.** Green boxes, top to bottom in the order the code runs them, each on the row of the input it checks: the brain's checks before a job is written, the job runner, the DNS proof, the name gate, the CNAME check, the nameserver check, the address gate, the hold-back, the per-tool limits, and the egress firewall last.
4. **Outcome, what the admin sees.** Rejected, not verified, refused by a gate, an inventory job, held back, web checks only, full active checks, a targeted check refused whole, and a packet the firewall stops. Each says where the result is written and which page shows it.

The brain is on top, the two shared folders under it, and the scanner below them. Your DNS, your hosts, and the public services the inventory asks run along the bottom band. The legend is at top right and the numbered flows at lower right.

What it shows at a glance:

- The brain never sends anything to your hosts. Its checks only decide whether a job file is written to `jobs/`.
- The scanner checks every job again on its own, and every packet it sends leaves through the egress firewall, the last green box.
- The inventory is not passive. Whether or not a host is approved, names under a verified domain that pass the name gate are resolved, and hosts that also pass the CNAME check and the address gate get HTTP and HTTPS requests with a TLS handshake and the whatweb and wafw00f requests (flow 6). The hold-back and the per-tool limits decide only the active tools: nmap, sslscan, and nuclei.
- The scanner's install secret is the only credential, and its red arrows stay inside the scanner. Only the TXT value derived from it is published.
- The arrow for the inventory's probes runs down a lane left of the green column and crosses the input arrows of the hold-back and the per-tool limits. Those are the only crossings.

### Colors and lines

| Mark | Meaning |
|---|---|
| Blue box | Application code: the brain's pages, the scanner itself |
| Green box | Safeguards: a check on the input on its row |
| Amber box | Untrusted input (what the admin types, what your DNS answers), or a third-party service |
| Gray box | Server-only data: the app database, folders, environment settings, lists built into the image, and the outcome records |
| Red box or arrow | A credential, or a flow that carries one (the scanner's install secret) |
| Dashed rectangle with a tab | A trust zone |
| Small dark tab with a number | The start of a numbered flow |

The diagram has no model provider, so no purple box. The analyst's own policy (what it may send to a provider) is in [the analyst page](../analyst.md).

In the dark export Excalidraw's own dark theme shifts every color, so the same roles read as lighter strokes on dark fills.

## Trust boundaries and what crosses each

- **Your browser.** What the admin types is untrusted input: domains with the ownership statement, exclusions, owned ranges, approved hosts, profiles (flow 1), and the approval of each host that waits (7). Back out come the Scope, Runs, and Audit pages (10).
- **Brain container.** It stores the scope in its app database and checks it before it writes a job (`build_job` in `brain/app/jobs.py`). A refused job is never written: the reason is shown on the page and an audit entry `job-refused` is written. It reads `MOMUS_LAB` and `MOMUS_LAB_CIDR` from its own environment. It never contacts a host. Its two optional outbound connections, the analyst's model provider and vulnerability lookups at NVD, are in the [data flow diagram](README.md).
- **Shared folders.** `jobs/` carries each job file from the brain to the scanner, which mounts it read-only (flows 2 and 3). `published/` carries the scanner's results back: the status of each job with its live progress, `scope_status.json` (each domain's state and the TXT record to publish, flow 4), `held_back.json`, and `templates/index.json`, the CVE ids with a check in the pinned template set, which the brain reads before it writes a targeted check (flow 11). The brain only reads it.
- **Scanner container.** It trusts nothing in a job it has not checked. The job runner validates the file and the scope before it writes the scope. The DNS proof, the gates, and the hold-back run inside the scan. The scanner's install secret is created here on first start, kept in an owner-only file, and never leaves.
- **Internet: your DNS and your hosts.** Every packet crosses here through the egress firewall: the DNS proof, nameserver, and zone-transfer questions to your nameservers (flow 5); the inventory's probes and the active checks to your hosts (flows 6 and 9); and domain names and DNS questions to public services (subfinder's and assetfinder's sources, crt.sh, public resolvers). Every answer from here is untrusted.

## Numbered flows

The flows follow one host from "added to scope" to "actively scanned".

1. **Domain added, with the ownership statement.** The admin adds the domain on the Scope page and ticks the statement. The brain stores it with who attested and when.
2. **Brain checks the scope and writes the job file.** Every domain must carry the exact statement, and a lab job needs a lab target and a lab range. The file is at most 1 MiB, and only one job is in flight at a time.
3. **Job runner reads and checks the job.** It must be a regular file of at most 1 MiB and strict JSON, and every field is checked. A job carrying a token or a verification state is rejected. So is a job older than `SCAN_JOB_MAX_AGE_HOURS` (72 hours by default), a job with lab fields outside lab mode, or a scope that carries an `approval` field (`scope: unknown field 'approval'`). A rejected job gets a final status with a fixed reason and never runs.
4. **Scope status published: the TXT record you publish.** `scope_status.json` gives each domain's state and the exact TXT record to publish at `_scan-verify.<domain>`. The Scope page shows it, and you publish the record in your DNS.
5. **DNS proof: TXT question to each of your nameservers.** At the start of every run, the scanner asks each of the domain's nameservers directly, with no recursion. Every nameserver that answers must return the token derived from the scanner's install secret. If the lookup fails, the domain still counts for 7 days after its last match. A domain that is pending, refused, or lapsed gets nothing.
6. **Inventory: probes to every host that passes the gates.** Before each tool, the names it is given pass the gates again. Whether or not a host is approved, names that pass the name gate are resolved, and every host that also passes the CNAME check and the address gate gets the inventory's probes: HTTP and HTTPS with a TLS handshake, whatweb, and wafw00f. dnsrecon and the zone transfer run only against nameservers whose addresses pass again.
7. **Admin approves the hosts waiting for approval.** The Scope page lists, under "Hosts waiting for approval", each host the newest snapshot classes `unverified` and each host in `held_back.json` that is not on the approved-hosts list, with its addresses. The admin approves one with its Approve button, or all of them with "Approve all". Each approved name joins the approved-hosts list, with one `host-approve` audit entry per host, and travels in the scope of every later job.
8. **Full job: hosts not yet approved are held back.** Every full job runs the inventory phases, then the hold-back. A live host the run classes `unverified` (no address in an owned range, no provider match, and not on the approved-hosts list) is held back with the reason `not-approved`: from the port scan on, every gate refuses it, so it gets discovery and fingerprinting only. An approved name is scanned at whatever addresses it resolves to in that run. Held-back hosts are listed in `held_back.json` and under "Hosts waiting for approval" on the Scope page.
9. **Active checks to authorized hosts only; stack pass by detected product.** nmap runs only on the IPv4 addresses of `owned` hosts: every address in an owned range, or the host in the approved-hosts list. The provider checks run before the approved-hosts list, so an approved name with a provider CNAME or address keeps its `cdn_fronted` or `third_party` class. `cdn_fronted` and `third_party` hosts get web checks only. `third_party` hosts get nuclei without CVE or exposure templates. Held-back hosts get no TLS scan and no templates. Active-tag templates run only with the `active` check profile, and the excluded tags never run. The stack pass, the last nuclei pass of a full job or a recheck, sends each `owned` and `cdn_fronted` host only the indexed plain HTTP templates whose declared product the built-in component-to-product map (`scanner/config/stack_products.txt`) gives for a component detected on that host in the run, and re-tests that host's open findings that only this pass raised, within fixed caps per host and per run.
10. **Admin reads each outcome.** The Runs page shows each job's state and reason, and each job's own page (`/runs/<job id>`) shows one lane per phase, with the active phases marked skipped for an inventory job, the line "N host(s) scanned, M waiting for approval" (linking the Scope page's list), and the domains scanned and pending. The Scope page shows verification and the hosts waiting for approval, and the Audit page shows the audit log.
11. **Targeted check: refused whole, or run on the snapshot's URLs.** A `cve-check` job carries only CVE ids and host names; the brain checks that every host is in the newest snapshot and not waiting for approval, and that each id has a check in the template index the scanner published, and the job runner checks the job like any other. The scanner then checks this job's DNS proof, the name gate, the CNAME check, the address gate, the host's class in the newest snapshot (only `owned`, `cdn_fronted`, and `unverified` hosts pass; refusal `host-class`), and the hold-back for every host, with a host the snapshot classed `owned` or `unverified` classed again from the job's scope (`owned` when its name is on the approved-hosts list or an address is in an owned range; otherwise it waits, refusal `held-back`), and its own template index for every id. One failure rejects the whole job with a fixed reason on the Runs page, before any request reaches a host. Otherwise only the indexed plain HTTP templates for those ids run, of every severity, without the always-excluded tags (and, under the safe profile, the active tags), on the URLs the newest snapshot holds for those hosts.

## Not drawn

- The scope-sync job. It writes the scope and runs only the DNS proof, so it sends DNS questions and nothing else.
- The version watch. Its job runs the DNS proof first (except in lab mode), then sends one `GET /` per listed host per run, over https and then http, headers only, following at most three redirects on the same host, after the same name, CNAME, and address checks, with the connection pinned to the checked address. Hosts waiting for approval are still probed.
- The retention and template-update jobs, which send nothing to your hosts.
- Host names from the optional seeder. They are untrusted discovery input and pass the same name gate as any other name ([data flow diagram](README.md), flow 15).
- The brain's optional outbound connections: the analyst's model provider and vulnerability lookups at NVD (a product name and a version, or CVE ids; off by default). Neither sends anything to your hosts; both are in the [data flow diagram](README.md).
- The rate profiles. They set how fast each tool sends, not what it may send to.
- How the other nuclei passes choose their templates. Every pass runs inside the per-tool limits box, on the classes flow 9 names, with the same gates and excluded tags.
- Classification itself (which rule puts a host in `owned`, `cdn_fronted`, `third_party`, `unverified`, `internal`, or `dead`). It is folded into the per-tool limits box; [section 9 of Scope and authorization](../scope-and-authorization.md#9-host-classes-and-what-each-receives) has the table.

## Editing and re-exporting

Follow [Editing and re-exporting](README.md#editing-and-re-exporting) in the data flow diagram's page, with this diagram's files.
