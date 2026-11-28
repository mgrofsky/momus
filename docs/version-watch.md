# Version watch

A version watch tells you which of your hosts run a product version below the lowest fixed release of its branch, for the CVEs you care about. You define the watch; the scanner reads the version each host advertises in its response headers and compares it with your floors.

## What the scanner sends

**One `GET /` per host per run, over https and then http, response headers only. From each scheme's `GET /` it follows at most three redirects (so up to three for https and three for http), and only to the same host name; such a redirect may lead to another path or port on that host. It starts no request to any other path, and uses no other method and no request body.** A host listed by several watches is still asked once per run; every watch then judges the same answer.

Before any request, every host must pass four checks, in this order:

1. **The DNS proof of its domain, checked in this job.** A version-watch job starts with the same DNS proof check a scan runs at its start. If that check cannot run at all, the job fails and nothing is probed. A host under a domain whose proof did not pass in that job is not probed, and is reported `UNREACHABLE` with the reason "not probed: its domain did not pass the DNS proof in this job". A lab job skips the DNS proof and probes only its lab targets.
2. **The scope's name gate:** under a domain in scope, and not excluded.
3. **The exclusions through CNAMEs:** every name in the host's CNAME chain must pass the exclusions. A host whose chain cannot be looked up is not probed, and is reported `UNREACHABLE`.
4. **The address check:** every address of the host must be allowed, and the connection is pinned to the address that was checked.

A host that fails the name gate, or whose CNAME chain reaches an excluded name, is left out of the results; the scanner's log names it.

Hosts under a domain that is **held back from active checks** (added after the inventory you approved) are still watched. This probe sends no more than the web inventory already does.

The user agent is `momus-version-watch`, so the requests are easy to find in WAF and access logs.

## Defining a watch

On the Version watch page, an admin adds, edits, or removes watches. Every change is recorded in the audit log. Each `version-watch` job, whether queued by hand or by the daily schedule, carries every current watch.

| Field | Rule |
|---|---|
| Id | 2 to 32 characters: `a-z`, `0-9`, and `-`, starting and ending with a letter or digit. It names the results folder, so it cannot be changed. |
| Name | 1 to 80 characters: letters, digits, spaces, and `. _ , -`, starting with a letter or digit. |
| Product | One of the products in the table below. |
| CVEs | 1 to 20 ids such as `CVE-2099-12345`, each listed once. |
| Floors | 1 to 16 lines, one per branch, each the lowest fixed release of that branch, written `x.y.z`. For example `8.2.35` means "on branch 8.2, 8.2.35 and later are fixed". Branch numbers have up to four digits and no leading zeros; the patch number is 0 to 99999. |
| Extra hosts | Optional, up to 100 host names. They pass the same checks as every other host. A watch never widens the scope. |

A job can never carry a pattern, a header name, a path, or a URL. How a version is read is fixed in code, per product.

Up to 20 watches can be defined.

**Which hosts a watch looks at:**

- every host the scan database lists as running the product;
- the watch's extra hosts;
- every host on the watch's newest earlier result (not a suspect one) that is still answering. A host that starts hiding its version therefore reads `UNKNOWN`, never as fixed. A carried host that no longer answers is dropped, and shows in the result's changes as gone.

## The verdicts

The rule is the same for every product:

| Verdict | Meaning |
|---|---|
| `PASS` | On a branch that has a floor: at or above it. Or on a branch newer than every listed branch. |
| `FAIL` | On a branch that has a floor: below it. On any other branch: "no fixed release on this branch". |
| `UNKNOWN` | The host answered on https or http, but its headers show no version of this product. The version may be hidden, or the host may not run the product. |
| `UNREACHABLE` | No HTTP answer on either scheme, or the host was not probed. The reason says which. |

A version without a patch number (`PHP/8.2`) counts as patch 0.

A run in which more than half of a watch's hosts are `UNREACHABLE` is marked **suspect**. It is kept as a dated file but does not replace the latest result, because a network problem on the scanner's side must not read as a result.

## Products

| Product | Matches scan component | Headers read | Version read | In because |
|---|---|---|---|---|
| PHP (`php`) | `PHP` | `X-Powered-By`, then `Server` | `PHP/x.y` or `PHP/x.y.z` | PHP still advertises its version in `X-Powered-By` by default (`expose_php`), and branch-plus-patch numbering matches the floor rule. |
| nginx (`nginx`) | `nginx` | `Server` | `nginx/x.y.z` | nginx sends `nginx/x.y.z` unless `server_tokens off`. Numbering is numeric. `cloudflare-nginx` and `openresty/...` do not match. |
| Apache HTTP Server (`apache-httpd`) | `Apache` | `Server` | `Apache/x.y.z` | `ServerTokens` defaults to the full version. `Apache-Coyote` (Tomcat) does not match. |
| OpenSSL (`openssl`) | `OpenSSL` | `Server` | `OpenSSL/x.y.z` | Apache with `mod_ssl` adds `OpenSSL/x.y.z` to `Server`. Releases before 3.0 carry a letter (`1.1.1w`). Only the numeric part is read, and floors must be on branch 3.0 or newer, so a lettered 1.x release always lands on a branch without a floor and fails. |

A version with a fourth number (`1.21.4.1`) is not read as its first three parts.

Considered and left out:

- **Microsoft IIS** (`Microsoft-IIS/10.0`): the header carries only the major and minor version. Fixes arrive as Windows updates that do not change it.
- **ASP.NET** (`X-AspNet-Version: 4.0.30319`): the value names the runtime band, not a patch level.
- **Express** (`X-Powered-By: Express`): there is no version in the header.
- **OpenResty** (`openresty/1.21.4.1`): it uses four-part versions, which do not fit the branch-and-patch rule.
- **lighttpd** (`lighttpd/1.4.x`): it fits the rule but is not in the table. Adding it takes one entry in the product table of `scanner/pipeline/version_watch.py`, the same entry in its copy in `brain/app/watches.py`, and a test.
- **Tomcat and Jetty:** they rarely put a full version in the headers of `GET /`.

## Example definition (an example only)

> **This is an example.** It is an example watch for PHP. Its CVE ids (`CVE-2099-0001`, `CVE-2099-0002`) are placeholders, and its floors are only for illustration. For a real watch, use the real CVE ids and confirm the fixed release of every branch against the vendor's advisory. Fixed versions change when new releases come out.

| Field | Value |
|---|---|
| Id | `example-php-watch` |
| Name | `Example PHP watch` |
| Product | PHP |
| CVEs | `CVE-2099-0001`, `CVE-2099-0002` |
| Floors | `8.2.35`, `8.3.36`, `8.4.27`, `8.5.12` |

With these floors, 8.2.34 fails ("8.2.34 is below 8.2.35"), and 8.2.35 and 8.6.0 pass. 8.1.x, and anything older, fails with "no fixed release on this branch".

The same definition as the developer tool `jobctl.py --watches-file` takes it (a list of watches). The API (`POST /api/v1/version-watch/watches`) takes one watch at a time: the object inside the list.

```json
[{"id": "example-php-watch", "name": "Example PHP watch", "product": "php",
  "cves": ["CVE-2099-0001", "CVE-2099-0002"],
  "floors": {"8.2": 35, "8.3": 36, "8.4": 27, "8.5": 12}, "hosts": []}]
```

## Vulnerability lookups (NVD)

Optional, and off by default. With `MOMUS_NVD_LOOKUPS=1` and an admin's confirmation on the Settings page, the brain asks the National Vulnerability Database (NVD) which CVEs affect each product version the newest result of each watch reports, and fetches the CVE ids listed in each definition. [Data flows](data-flows.md#sent-to-nvd-by-vulnerability-lookups-the-brain) says exactly what is sent (a product name and a version number, or CVE ids; the version is the one value taken from the host, and no host name or domain is sent) and what NVD learns. OpenSSL versions below 3.0 are not looked up: version watch reads `OpenSSL/1.1.1t` as `1.1.1`, without the release letter that names the fix, so a lookup would list CVEs a patched host does not have. The settings are in [configuration](configuration.md#vulnerability-lookups-nvd).

On a watch's page:

- **Beside each host's verdict**, the number of candidate CVEs for its version, linking to a table for that version: each CVE (linked to its NVD page), its severity and score with the CVSS version (4.0 when NVD has it, else 3.1, 3.0, then 2.0; NVD's primary score first), its publication date, the affected range in words (for example "from 0.6.18 up to, not including, 1.20.1"), and a "known exploited" badge with the date CISA added it to its catalog. Known exploited CVEs come first, then the highest scores, then the newest.
- **"review"**: a `PASS` host (at or above every floor) whose version has at least one candidate CVE shows a second, neutral state, "review", with the count. It is not a failure.
- **Floor suggestions**: for the CVE ids in the definition, the first fixed release NVD names per branch (the highest among the listed CVEs), with the CVE it comes from and the floor you have now. Nothing is applied: edit the fixed releases yourself if you agree.
- **The state of the lookups**, in words: off; on but not confirmed; not looked up (OpenSSL below 3.0, or more lookups wanted than the 500 cached; the same first 500 are always made, versions first); waiting for the first answer; answered (with the time); failed (with the reason and the time of the next try; the last answer, if any, stays shown); incomplete (an answer with more than five pages, of which only five were read).
- A **Look up now** button asks again for that watch's versions and CVE ids at the next allowed moment, within the same rate limits.

The same data is in `GET /api/v1/version-watch/{watch_id}`, under `nvd`.

**How a candidate is chosen.** NVD's answer for a product version also lists CVEs where the product is only a platform or appears beside another product, so the brain decides itself. A CVE is a candidate only if one of its match entries is marked vulnerable, names exactly the mapped vendor and product as an application, and covers the version: the entry's own version equals it, or the entry's version is a wildcard and its start and end bounds include it. Versions compare as numbers part by part (a missing part counts as 0, so `2.4` equals `2.4.0`), and trailing letters in NVD's own bounds after the numbers (`1.1.1` < `1.1.1a` < `1.1.1t`; Momus never sends a letter). An exact version with a qualifier (`5.3.0`, update `rc1`) is compared as that version: another version is not a candidate. An entry for the product that cannot be read (a bound or version that is not plain numbers, a qualifier on a wildcard version, an escaped name) keeps the CVE, flagged "range not understood", rather than dropping or matching it silently.

**What a listed CVE does and does not prove.**

- A candidate is not a finding. It says that NVD's data names this product version in a vulnerable range, nothing about the host itself.
- The version string can be wrong: a host can advertise a version it does not run, or a proxy in front of it can answer instead.
- Vendors and distributions backport fixes: a host that reports an old version number may carry the fix. This is why the floors stay the verdict.
- NVD's ranges can be incomplete, late, or later corrected; an empty list does not mean the version is safe.
- "review" means a person should look at the listed CVEs and decide; it changes no verdict, count, or stored result.

This product uses the NVD API but is not endorsed or certified by the NVD.

## Results

Results are written per watch, to `published/version-watch/<watch id>/<YYYY-MM-DD>.json` and `latest.json` (schema `version-watch-v1`). There is one dated file per UTC day; a later run on the same day replaces it. The newest 90 dated files are kept. A watch you remove keeps its results until its newest result is 90 days old; the next version-watch or retention job after that deletes them. After each version-watch and retention job, the published folder is made to match the scanner's own copy, so it does not grow without limit.

Every value in a result is fixed text, a number, a strictly parsed version or HTTP status, a checked host name, or part of your own definition, with one exception: `hosts[].server`, the raw `Server` header. That value comes from the target. It is cut to 100 characters and passed through the scanner's redaction, and the file lists it under `target_derived`. Treat it as untrusted text. The brain shows it as plain text only.
