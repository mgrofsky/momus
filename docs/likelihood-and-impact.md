# Likelihood and impact

Every finding has a likelihood and an impact, each from 1 to 5. Their product is the score (1 to 25), which sets the band and the fix-by days ([findings and evidence](findings-and-evidence.md#how-scores-are-computed)). Each finding also has a confidence: how sure the scan is that the finding is real. The scanner's scoring (`scanner/pipeline/scoring.py`) publishes the reasons for each number with the numbers, and the finding page shows them in words.

The confidence is not the evidence level of a run, which sets how much of each finding's evidence is stored ([evidence levels](findings-and-evidence.md#evidence-levels)).

## Labels

The finding page reads "Likelihood: High (4 of 5)". The same words are used for impact, on the findings list, and in the HTTP API (`likelihood_label`, `impact_label`).

| Number | Label |
|---|---|
| 1 | Very low |
| 2 | Low |
| 3 | Medium |
| 4 | High |
| 5 | Very high |

## How impact is reached

The first rule that applies sets impact:

1. A zone transfer (the `axfr` tag): 5.
2. A CVSS score above 0: 9.0 and above is 5, 7.0 and above is 4, 4.0 and above is 3, above 0 is 2.
3. The severity the tool reported: critical 5, high 4, medium 3, low 2, info or unknown 1.

## How likelihood is reached

The first rule that applies sets likelihood:

1. The content check found nothing readable (verdict `names_only`, `empty`, `redirect`, or `gone`): 1.
2. A CVE of the finding is in CISA's Known Exploited Vulnerabilities (KEV) list: 5.
3. The finding has CVEs: from the highest EPSS score among them, 0.4 and above is 4, 0.1 and above is 3, otherwise 2. A CVE with no EPSS record counts as 0.
4. Severity info with no exposure tag: 1.
5. An exposure tag (such as `exposure`, `config`, `backup`, `default-login`, `takeover`, `rce`, `sqli`): 4 on a host that is yours (`owned`, `cdn_fronted`, or `unverified`), 3 on a third-party host.
6. A host that is yours: 3 for critical, high, or medium severity, otherwise 2.
7. Otherwise 2.

Three signals are shown beside the likelihood and never change it:

- a public check exists for it: a pinned nuclei template matched;
- reachable over the network without a login: the CVSS vector the template carries says attack vector network (`AV:N`) and no privileges (`PR:N`, CVSS 3.0, 3.1, and 4.0) or no authentication (`Au:N`, CVSS 2). The vector comes from the template's `classification` in nuclei's output;
- internet-facing as scanned: the scanner reached the host from outside. Outside lab mode the scanner's egress firewall lets it reach only public addresses, so a host it reached is reachable from the internet. Every finding from nmap, sslscan, and HTTP has it, and so do zone transfers and nuclei findings from any template that is not a DNS template. A nuclei DNS template's finding, a public record with an internal address, and every finding of a lab run (which reaches its targets over the internal lab network) do not.

## Floors from triage

When triage reads what a finding exposes, the result raises the numbers as floors:

- a readable credential (`credential`) or personal data (`data`): impact at least 4, or at least 5 on a host in the strict-SLA host list, and likelihood at least 4;
- readable source code (`source`): impact at least 3;
- nothing readable (`nothing`) on a finding whose content check said `confirmed`: likelihood 1.

A floor that changed a number is the reason that decided it; the earlier reasons are then shown as signals. A floor that changed nothing is shown as a signal.

## Asset importance

An admin sets each host's importance on its asset page or through the HTTP API: low, normal, high, or critical. Normal is the default. The importance moves impact after every rule above and every floor, so those still decide the starting number:

| Importance | Impact |
|---|---|
| low | impact minus 1, never below 1 |
| normal | unchanged |
| high | impact plus 1, never above 5 |
| critical | impact plus 2, never above 5 |

The score, the band, and the fix-by days then follow from the new impact by the usual rules. Likelihood and confidence never change with importance. Because importance comes after the floors, it can take a floored number down: a readable credential on a strict-SLA host is floored at impact 5, and on a low host it scores impact 4, with the reason "asset importance: low" shown beside the floor's.

Two worked examples. A finding of high severity with an exposure tag on a host you own has impact 4 and likelihood 4: score 16, High. On a critical host its impact is 5 (4 plus 2, held at 5): score 20, Critical. A finding of medium severity with an exposure tag has impact 3 and likelihood 4: score 12, High. On a low host its impact is 2: score 8, Medium.

A host that is not normal adds one impact reason to each of its findings, "asset importance: low", "high", or "critical" (codes `importance_low`, `importance_high`, `importance_critical`). It decides the number when it changed it, and is a signal when the bounds of 1 and 5 kept the number where it was. The reasons that set the starting number stay as they were.

**When it takes effect.** Findings follow the setting at the next scan: when a full run, a recheck, or a targeted check is ingested, every open finding of the host is scored with the importance in effect, so a host's open findings never mix two importances. A finding the run observed is scored as it is stored. An open finding the run did not observe (a host a recheck or a targeted check did not re-test, or a phase that did not run) whose importance changed gets a row in that run, copied from the row that held its numbers and scored again from its impact before importance, and the snapshot's `finding_scored` table names that run; the findings list, the band counts, the finding page, the asset page, the HTTP API, the report, and the spreadsheets all read that row. The pointer moves to each later run that carries the finding, and is removed when the finding is observed again or marked fixed. A fixed finding shows the numbers of its last observation. No earlier run's row is changed. With every host normal no pointer is written, and every finding reads from its last observation as before. Each observation stores the importance it was scored with and its impact before importance (`importance` and `base_impact` in `finding_observations`), so a later change starts from the same number. Candidate CVEs follow the setting at once (below). The asset page shows the setting and, when it differs, the importance its open findings were scored with.

A setting never removes or hides a finding. Only the number moves, and the reason says why.

**Where it is kept.** The brain stores the settings that are not normal (at most 1,000 hosts) and sends them in every job's scope ([job format](reference/job-format.md#scopeasset_importance)). The scanner writes them to `scope/asset_importance.txt`, reads them back as untrusted input at ingest, and records the settings in effect at each run's ingest in the snapshot's `asset_importance` table. The report shows them in the asset inventory and in an `importance` column of the `inventory` and `fixlist` spreadsheets, and the finding details name a non-normal importance beside impact and likelihood.

## Confidence

| Confidence | What it proves |
|---|---|
| confirmed | A check observed the condition on the host: a nuclei template's matchers saw it in the host's answer, a port answered, the TLS scan or a DNS query returned it, or the content check confirmed it. One case the rule cannot tell apart: a template that matches a version string with a plain word or regex matcher is counted as confirmed. |
| likely | A version read from the host falls in a known vulnerable range. The weakness itself was not tested. |
| possible | Only a version string or banner points to it. Nothing tested the weakness. |

A version match proves that the host reported a version that a vulnerable range includes. It does not prove that the weakness is present: a vendor can backport a fix without changing the version, a module can be turned off, a front end can report its own version or another host's, and a banner can be changed. A likely finding is worth checking by hand before it is treated as confirmed.

A content check that confirms a finding (verdict `confirmed`) makes it confirmed. A verdict that found nothing readable leaves the confidence where the observation put it; the likelihood's reasons say what the content check saw. A finding scanned before confidence was recorded shows "not recorded".

## Candidate CVEs

A candidate CVE is a CVE whose NVD record lists a range that includes a product version the scan detected on a host. The brain computes candidates from the newest verified snapshot's components, through the product map ([data flows](data-flows.md#products-vulnerability-lookups-look-up)), and the stored answers of vulnerability lookups (`brain/app/candidates.py`). A candidate is shown on the asset page in its own section, apart from the findings, on the Candidate CVEs page (`/candidates`, one row per CVE with the hosts it affects), and in the HTTP API. Candidates are not findings: they are never counted with findings, banded on Overview, put in a report, or marked.

**What a version match proves.** The version the scan read falls in a range the CVE's record lists. It does not show that the weakness is present: a vendor can backport a fix without changing the version, a module can be off, and a banner can be changed. Every candidate's confidence is therefore possible, shown as "possible (version match only)", with one deciding reason of its own: "The version the scan read is in the range this CVE affects; nothing checked the weakness itself." (code `version_match`). That code is the brain's own: a reason list read from a snapshot that names it is dropped whole, so nothing the scanner writes can claim it.

**The label rule.** A candidate's likelihood and impact follow the same rules scoring uses for a finding that has only CVE data:

- likelihood: known exploited is 5; otherwise from the CVE's EPSS score, 0.4 and above is 4, 0.1 and above is 3, otherwise 2 (no EPSS record counts as 0);
- impact: from the CVSS score NVD gives, 9.0 and above is 5, 7.0 and above is 4, 4.0 and above is 3, above 0 is 2; with no score, from NVD's severity word (critical 5, high 4, medium 3, low 2, otherwise 1); then moved by the host's [asset importance](#asset-importance) with the same table.

The brain applies the importance when a page or the API reads the candidates, from its own setting, so a change counts at once. On an asset page a candidate counts that host's importance; on the Candidate CVEs page a row counts the highest importance among the hosts it affects, and the API's row says which (`importance`). A candidate is never above possible, whatever the importance.

The reasons use the codes in the table below (`kev`, the `epss_` codes, `cvss`, the `severity_` codes, the `importance_` codes). `brain/tests/test_candidates.py::test_the_label_rule_equals_the_scanners_scoring_for_cve_only_inputs` runs the brain's rule and the scanner's scoring on the same CVE-only inputs and compares the numbers and the reasons; `brain/tests/test_importance.py::test_the_label_rule_equals_the_scanners_scoring_for_every_importance` does the same for each of the four importances.

**Known exploited and EPSS.** The scanner publishes the EPSS scores and CISA's known exploited list it downloads ([published folder layout](reference/published-layout.md#feeds)), and the brain loads them. When the list is loaded it decides whether a candidate is known exploited, either way, and the pages show the list's catalog version (a listed CVE whose date the list does not give in a valid form is known exploited, shown with no date); only when no list is loaded does the known-exploited date in the CVE's NVD record count. EPSS comes only from the published scores. Both are as fresh as the last scan job that downloaded them.

**The order.** Known exploited first, then EPSS from high to low, then the newest published date, then the CVSS score from high to low. The filters are "published in the last 30 days" and "known exploited only", and on the Candidate CVEs page also a product and "new since you last looked". A page holds 50 rows.

**Caps.** One computation considers at most 500 product versions (the most hosts first), keeps at most 2,000 candidates per product version and 20,000 in all (it stops reading once it has them), and says so when a list is cut. With no stored NVD answer it reads nothing. One result is kept in memory and computed again only when the verified snapshot, the stored NVD answers, or the loaded feeds change. An EPSS score below 0.1% is shown as "under 0.1%".

**New since you last looked.** The brain records when each (CVE, product, version) first matched, from its background tick, keeping at most 50,000 such times: past that, the oldest of the triples that no longer match are removed, and a triple that still matches is never removed or re-dated. Overview lists up to five candidates that first matched after your marker, known exploited first, each as one line such as "CVE-2026-0001, known exploited, affects 14 hosts running PHP 8.1.10", with a link to the new ones on the Candidate CVEs page. "Mark as seen" moves your marker to now and is recorded in the audit log (`candidates-seen`). With nothing new there is no notice.

The tests that show it: `brain/tests/test_candidates.py::test_a_candidate_is_never_above_possible`, `brain/tests/test_candidates.py::test_no_snapshot_reason_list_can_claim_the_candidate_reason`, `brain/tests/test_candidates.py::test_candidates_never_enter_findings_counts_bands_reports_or_marks`, `brain/tests/test_candidates.py::test_the_order_and_which_known_exploited_source_wins`.

## Targeted checks

A candidate shows whether the scanner's pinned template set has a detection template for its CVE, in one of four
fixed words: "check available", "check available (active profile)" (every such template carries a tag the safe check
profile excludes), "no check in the pinned set", or "not known" (no template index loaded yet). The words come from the
index the scanner publishes ([published folder layout](reference/published-layout.md#templatesindexjson)).

"Check this" on a candidate row (the asset page, the Candidate CVEs page, or the Overview notice) queues a `cve-check`
job: the scanner runs only those templates, only on that candidate's hosts (at most 50; the form says how many when
there are more), only on the URLs the scan found for them. It is refused when a job is in flight, when the index has no
check for the CVE, when the check needs the active profile and the scope's profile is safe, or when a host is not in the
newest snapshot. See the [job format](reference/job-format.md#options-of-a-cve-check-job) for every refusal.

**What a targeted check adds.** A template that matches is evidence from the host's own answer, not a version range:
the scanner raises a finding, scored by the rules above, with the confidence those rules give its template: confirmed
when its matchers inspected the host's answer (`template`), likely when it compares a version read from the host
(`template_version`), and possible for a detection template tagged `tech`, `detect`, or `fingerprint` that only names
the CVE (`template_detection`).
The candidate row then says "confirmed by a check" and links to that finding: only when a recorded check matched on
the host and the finding's newest observation is that check's run. An open finding that carries the CVE from any
other source (a full run's pass, an earlier run) is shown as "open finding" with its link. When the check ran on a host
and did not match, the row says "checked, not observed" with the date; when a request of the check failed, or nuclei
loaded another number of templates than it was given, and nothing matched, it says "check did not complete" with the
date, never "checked, not observed". Outcomes are kept per CVE id and host, from the background tick, so a row shows
them within a minute or so of the job's end. A candidate itself still never becomes a finding and is
never above possible: the finding is the scanner's, kept apart from the candidate. A check that did not match is not
proof of absence: a template can miss a weakness that a site hides or that needs another request.

The tests that show it: `brain/tests/test_checks.py::test_every_candidate_row_shows_one_of_the_fixed_words`,
`brain/tests/test_checks.py::test_outcomes_show_on_the_candidate_and_the_runs_page`,
`scanner/pipeline/test_ingest.py::TestTargetedCheck::test_a_match_is_a_finding_and_reopens_only_its_own_key`.

## The scoring table

Each finding source sets what its check observed, and that sets the confidence (`CONFIDENCE_RULES` in `scanner/pipeline/scoring.py`):

| Source | Check | Confidence | Reason code |
|---|---|---|---|
| nuclei | a template whose matchers inspected the host's answer | confirmed | `check_matched` |
| nuclei | a template that compares a version read from the host: its file calls `compare_versions`, or it is tagged `vd` or `version-detect` | likely | `version_in_range` |
| nuclei | a detection template (tagged `tech`, `detect`, or `fingerprint`) that carries CVE ids and compares no version | possible | `version_only` |
| nuclei | a template whose file could not be read (no path in nuclei's output, outside the run's templates folder, missing, unreadable, or over 1 MiB) | likely | `template_unread` |
| nmap | an open port answered: a risky service, an open port, or a front that accepts every port | confirmed | `port_answered` |
| sslscan | the TLS handshake: legacy protocols, weak ciphers, Heartbleed, insecure renegotiation, and the certificate's expiry, issuer, and signature | confirmed | `tls_observed` |
| dns | a zone transfer returned the zone, or a public record holds an internal address | confirmed | `dns_observed` |
| http | the host answered over HTTP with no HTTPS endpoint | confirmed | `http_observed` |

Ingest reads a template file only from the run's templates folder, only a regular `.yaml` file under 1 MiB. A template whose file it cannot read is likely, never confirmed. A finding without a known source check is possible (`no_basis`).

## Reason codes

Each reason is a record with a code, the part it explains (likelihood, impact, or confidence), whether it decided the number, and at most one number: an EPSS probability or a CVSS score. The brain writes every sentence itself from the code; nothing the scanner wrote is shown as text. The finding page lists the deciding reasons first, marked "decides".

| Code | Part | Sentence |
|---|---|---|
| `kev` | likelihood | CISA lists a CVE of this finding as known to be exploited. |
| `epss_high` | likelihood | EPSS puts the chance of exploitation activity in the next 30 days at N% (0.4 or more). |
| `epss_medium` | likelihood | EPSS puts the chance of exploitation activity in the next 30 days at N% (0.1 to 0.4). |
| `epss_low` | likelihood | EPSS puts the chance of exploitation activity in the next 30 days at N% (under 0.1). |
| `epss_none` | likelihood | The finding names CVEs, and none has an EPSS score. |
| `info_only` | likelihood | The check reports information only, with no exposure. |
| `exposure_tag` | likelihood | The check is of a kind that exposes something directly (a takeover, a panel, a file, an injection). |
| `asset_owned` | likelihood | The host is yours. |
| `asset_cdn_fronted` | likelihood | The host is yours, behind a CDN. |
| `asset_third_party` | likelihood | The host is run by a third party. |
| `asset_unverified` | likelihood | The host's ownership is not verified; it is scored as yours. |
| `verify_names_only` | likelihood | The content check saw only names, nothing readable. |
| `verify_empty` | likelihood | The content check found it empty. |
| `verify_redirect` | likelihood | The content check was redirected away. |
| `verify_gone` | likelihood | The content check found it gone. |
| `public_check` | likelihood | A public check for it exists: a pinned nuclei template matched. |
| `network_no_login` | likelihood | Its CVSS vector says it is reachable over the network without a login. |
| `internet_facing` | likelihood | The scanner reached it from the internet. |
| `severity_critical` | impact, likelihood | The tool rates it critical. |
| `severity_high` | impact, likelihood | The tool rates it high. |
| `severity_medium` | impact, likelihood | The tool rates it medium. |
| `severity_low` | impact, likelihood | The tool rates it low. |
| `severity_info` | impact, likelihood | The tool rates it informational. |
| `cvss` | impact | Its CVSS base score is N. |
| `zone_transfer` | impact | The name server hands the whole zone to anyone who asks. |
| `triage_credential` | impact, likelihood | Triage found a readable credential. |
| `triage_data` | impact, likelihood | Triage found readable personal data. |
| `triage_source` | impact | Triage found readable source code. |
| `triage_nothing` | likelihood | Triage found nothing readable behind it. |
| `strict_sla_host` | impact | The host is on the strict-SLA list, which raises the floor for exposed credentials and data. |
| `importance_low` | impact | An admin set this host's importance to low, which lowers impact by 1 (never below 1). |
| `importance_high` | impact | An admin set this host's importance to high, which raises impact by 1 (never above 5). |
| `importance_critical` | impact | An admin set this host's importance to critical, which raises impact by 2 (never above 5). |
| `check_matched` | confidence | A nuclei template's matchers observed it in the host's answer. |
| `port_answered` | confidence | The port answered the scanner. |
| `tls_observed` | confidence | The TLS scan observed it in the handshake or certificate. |
| `dns_observed` | confidence | A DNS query returned it. |
| `http_observed` | confidence | The host answered over HTTP with no HTTPS endpoint. |
| `version_in_range` | confidence | The check compares a version read from the host with a vulnerable range. |
| `version_only` | confidence | A detection check reported the product or version only. |
| `template_unread` | confidence | A nuclei template matched; its file could not be read to tell whether it compares a version. |
| `no_basis` | confidence | The scan did not record what its check observed. |
| `verify_confirmed` | confidence | The content check confirmed it. |
| `verify_unverified` | confidence | The content check could not check it. |

## Where it is stored

Ingest writes two columns of `finding_observations`: `confidence` (one of the three words) and `reasons_json` (a JSON list of at most 16 reason records). A recheck carries both forward with the rest of an observation it did not repeat. Rows written before the columns existed keep them empty.

The brain treats both as untrusted input. It keeps a confidence only when it is one of the three words. It keeps a reason list only when it is at most 4 KiB of strict JSON (no `NaN`, no `Infinity`, no repeated key) holding at most 16 records, each with a code from the brain's own copy of the vocabulary, a part that code may explain, a true or false value, and an optional finite number in the range its code allows (0 to 1 for EPSS, 0 to 10 for CVSS). Anything else drops the whole list, and the page shows the numbers and labels alone. A snapshot without the two columns still loads.

The tests that show it: `scanner/pipeline/test_scoring.py::TestNumbersUnchanged::test_the_whole_input_table_gives_the_same_numbers`, `scanner/pipeline/test_scoring.py::TestReasonsAndConfidence::test_the_scoring_table`, `scanner/pipeline/test_scoring.py::TestReasonsAndConfidence::test_every_reason_is_well_formed_and_every_code_is_reachable`, `scanner/pipeline/test_ingest_reasons.py::TestBasis::test_nuclei_basis_from_tags_and_the_template_file`, `brain/tests/test_reasons.py::test_any_malformed_list_is_dropped_whole`, `brain/tests/test_scanner_contract.py::test_reason_vocabulary_matches_the_scanner`, `brain/tests/test_finding_reasons_pages.py::test_a_snapshot_without_the_columns_still_lists_and_shows_findings`.

The tests that show asset importance: `scanner/pipeline/test_importance.py::TestTable::test_every_importance_and_every_impact`, `scanner/pipeline/test_importance.py::TestScoring::test_normal_changes_nothing_over_the_whole_grid`, `scanner/pipeline/test_importance.py::TestScoring::test_importance_moves_impact_only_after_every_floor`, `scanner/pipeline/test_importance.py::TestScoring::test_worked_examples`, `scanner/pipeline/test_importance.py::TestJobField::test_refused`, `scanner/pipeline/test_importance.py::TestReadFile::test_anything_else_is_refused`, `scanner/pipeline/test_importance.py::TestIngest::test_carried_findings_follow_the_setting_and_fixed_ones_keep_their_numbers`, `scanner/pipeline/test_importance.py::TestIngest::test_without_settings_every_number_is_unchanged`, `brain/tests/test_importance.py::test_the_brain_and_scanner_tables_are_the_same_table`, `brain/tests/test_importance.py::test_a_setting_is_stored_exactly_when_the_scanner_would_accept_it`, `brain/tests/test_importance.py::test_candidates_follow_the_setting_at_once`.
