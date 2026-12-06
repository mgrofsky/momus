# Threat model

This page says who can attack a Momus install, what each attacker controls, what the design stops, the test that shows each control, and what each attacker can still do. The "What it can still do" lists are the part to read first if you are deciding whether to run Momus. How each control behaves, and what an operator has to do about it, is on the page of the feature it belongs to.

Momus has two core containers. The **scanner** sends the scan traffic. The **brain** is the web application: the user interface, the API, the scheduler, the optional AI **analyst**, and optional **vulnerability lookups** at the National Vulnerability Database (NVD). The optional **seeder** collects host names from your own DNS services. Lab mode adds a demo target and a small local browser bridge. The scanner and the brain share no network. They exchange files only: the brain writes **jobs** (one JSON file per job) into the `jobs` folder, and the scanner writes results into the **published folder** (`published/`), which the brain reads. The seeder writes a list of host names that the scanner reads; from the scanner it reads only the list of verified domains.

The one rule: only the scanner sends packets to scan targets. The brain has two optional outbound connections, both off by default: the analyst's model provider, and NVD for vulnerability lookups; nothing else in the stack talks to either. The seeder is the one exception to the first half of the rule. It contacts the DNS services you configure, such as a zone's own name server, and that server can be a host in scope.

Terms used below: a **domain** is an apex in scope; a domain is **verified** when the scanner has found its DNS proof record (a TXT record whose value is derived from a secret the scanner creates at install time); an **inventory** is a discovery-only run; an **approved host** is a host name an administrator approved, which is the one approval active checks use; a host is **held back** (waiting for approval) when it is kept out of active checks; a **snapshot** is the read-only copy of the scan database the scanner publishes after each run; a **mark** is a person's label on a finding (false positive, duplicate, accepted risk); a **proposal** is a mark or note the analyst suggests and a person accepts or rejects.

## A hostile scanned site

A site you scan controls what it serves: bodies, headers, page titles, server banners, certificates, file names, redirects, and the DNS answers for its own names. It can write text aimed at the AI analyst and markup aimed at your browser.

What the design stops, and the test that shows it:

- A name found by enumeration or in a DNS answer reaches a scan tool only if it is under a domain in scope, on a label boundary, and not excluded. Tests: `scanner/pipeline/test_scope.py::NameGate::test_apex_and_label_boundary`, `scanner/pipeline/test_scope.py::NameGate::test_suffix_exclusions`.
- Only domains whose DNS proof holds are usable in a run. Test: `scanner/pipeline/test_scope.py::DnsProof::test_usable_equals_verified_on_disk`.
- A DNS answer that points a name at a private, loopback, link-local, cloud metadata, or other non-public address is refused before any tool uses it. Test: `scanner/pipeline/test_scope.py::AddressGate::test_non_global_classes`.
- The scanner's egress firewall applies to every process and protocol, whatever a tool looked up or was redirected to. It rejects every non-public destination, except four narrow allowances: traffic on the container's own loopback interface, which never leaves the scanner container (Docker's embedded resolver at 127.0.0.11 is reached this way); DNS (port 53) to the resolvers Docker's own resolver forwards to, even when one of those is a non-public address; IPv6 neighbor discovery to link-local and link-scope multicast addresses; and, in lab mode only, the lab range (see `docs/scope-and-authorization.md`, "The egress firewall" and "Lab mode"). Test: `tests/e2e/run_demo.sh` check "the scanner cannot connect to the decoy by address".
- A CNAME alias of an excluded name is treated as excluded. Test: `scanner/pipeline/test_scope.py::CnameChain::test_alias_of_an_excluded_name_is_refused`.
- A domain whose name server sits on a non-public address is not queried directly. Test: `scanner/pipeline/test_scope.py::NameserverGate::test_one_private_address_refuses_the_apex`.
- Follow-up fetches go to the address the scanner checked and follow redirects on that host only. Test: `scanner/pipeline/test_verify.py::TestPinnedFetch::test_redirect_to_another_host_is_refused`.
- httpx and nuclei follow redirects on the same host only, and whatweb and wafw00f follow none. Tests: `scanner/tests/shim/driver.py` check "same-host redirects only, private addresses excluded", `scanner/tests/shim/driver.py` check "nuclei: same-host redirects, local network refused", `scanner/tests/shim/driver.py` check "whatweb: redirects off", `scanner/tests/shim/driver.py` check "wafw00f: redirects off (-r)".
- The version watch follows same-host redirects only, at most three from each scheme's `GET /`. Test: `scanner/pipeline/test_version_watch.py::Targets::test_redirects_to_another_host_are_not_followed`.
- Response bodies, requests, cookie values, and authorization headers are not stored by default, and stored text is redacted. Test: `scanner/pipeline/test_no_secret_reaches_storage.py::TestNoSecretReachesStorage::test_minimal`.
- Every page escapes text from scan data, no template marks a value as safe, and every response carries a strict content security policy that forbids inline script and framing. Test: `brain/tests/test_output_safety.py::test_every_page_escapes_hostile_data`.
- URLs from scan data are shown as text, never as links. Test: `brain/tests/test_output_safety.py::test_links_from_scan_data_are_text`.
- The scanner's own report escapes its output and guards spreadsheet cells against formulas. Test: `scanner/pipeline/test_report.py::TestOutputSafety::test_csv_cell`.
- Text from scanned sites reaches the analyst only in a part of each tool result labeled as untrusted, and the analyst cannot act on it (see "A model that follows hostile instructions"). Test: `brain/tests/test_analyst_tools.py::test_text_from_scanned_sites_is_only_in_the_untrusted_part`.
- Host names from the seeder pass the same name gate as every other name. Test: `scanner/pipeline/test_seed_input.py::SeedThroughTheGate::test_gate_drops_excluded_and_out_of_scope_seed_names`.
- The live progress of a run carries no text from a target: recon reports phase numbers, a tool key and integers, and the job runner keeps only values from its fixed lists, clamped integers, and times: its own clock for its own steps, and for recon's lanes recon's epoch seconds, range-checked (2000 to 2100) and formatted by the runner. A line in `recon.log`, which also holds tool output, moves no lane. Tests: `scanner/pipeline/test_progress.py::Hostile::test_extra_keys_wrong_types_markup_and_huge_numbers`, `scanner/pipeline/test_progress.py::Domains::test_hosts_counted_under_the_longest_scope_domain`, `scanner/pipeline/test_progress.py::LogCannotMoveLanes::test_hostile_log_lines_move_no_lane_and_set_no_phase`.

What it can still do:

- Change a DNS record between the scanner's check and a tool's own lookup, and so send that tool to someone else's public address.
- Return an error page or a firewall block page instead of its normal content, so that a run marks a finding fixed while the issue remains.
- Hide secrets from redaction, or put them where redaction does not look.
- Put misleading text in front of you: on result pages, on the analyst page through a model that obeys it, and in a downloaded HTML report you open from disk.
- If the analyst is on and metadata-only mode is off, get its text, after redaction, sent to the model provider.
- If vulnerability lookups are on, choose the digits NVD sees for it: the version is read from the site's own response headers (version watch) or banners, headers, and page content (the scan's fingerprint phase), and is the one value from a target that the brain sends. A site can also name a mapped product it does not run, so that product's version is looked up. It travels only as digits and dots in a strict form (never a full four-part IPv4 address; short forms such as `10.1` are also valid versions and pass), never as other text from the site; a wrong version makes a wrong candidate list, never a changed verdict.

The details are in `docs/scope-and-authorization.md` ("What these controls do not stop"), `docs/findings-and-evidence.md` (redaction and the fixed rule), and `docs/analyst.md`.

## A compromised scanner

Suppose an attacker controls the scanner container. They control everything under `published/`: the snapshots and the file that names the current snapshot and its hash, the reports, the job status files, the heartbeat, the scope status, the held-back list, and the version-watch results. They can read the `jobs` folder, which holds the scope, the ownership statements, the approvals, and the account names in them. They cannot write it.

What the design stops, and the test that shows it:

- The scanner mounts the `jobs` folder read-only (`compose.yaml`). No automated test checks this mount.
- The scanner and the brain share no network. In normal mode the brain's port is published on host loopback; in lab mode the brain has no published port and the browser bridge publishes to loopback only. Tests: `tests/e2e/run_demo_ui.sh` checks "the brain and the scanner share no network" and "the lab web UI is published only on the host loopback address".
- After start-up, every scanner process runs without capabilities and cannot list or change the firewall. Test: `tests/e2e/run_demo.sh` check "after the drop, a scanner process cannot change the rules".
- A snapshot whose bytes do not match its recorded SHA-256 hash is refused, and snapshots are opened read-only. Test: `brain/tests/test_snapshot.py::test_hash_mismatch_is_refused`.
- A snapshot that holds a view, a trigger, a virtual table, a generated column, or an unexpected table shape is refused, and the refusal is remembered. Test: `brain/tests/test_snapshot_safety.py::test_recursive_view_named_as_a_table_the_brain_reads_is_refused`.
- Every request's snapshot queries stop at a deadline (`MOMUS_SNAPSHOT_QUERY_SECONDS`, default 2), the page says so, and the next request is served. Test: `brain/tests/test_snapshot_safety.py::test_a_slow_query_gives_an_error_page_and_the_next_request_is_served`.
- A snapshot over the size cap (`MOMUS_SNAPSHOT_MAX_MB`, default 512) is refused. Test: `brain/tests/test_snapshot_safety.py::test_snapshot_size_cap`.
- Reads of the published folder are bounded: entries looked at per folder, status files read, and bytes per file. Test: `brain/tests/test_bounded_reads.py::test_thousands_of_status_files_are_capped_before_reading`.
- Text from the heartbeat that reaches the audit log is cleaned first. Test: `brain/tests/test_job_file_cleanup.py::test_every_audit_detail_passes_through_clean`.
- Lab mode and the lab address range come only from the brain's own settings, never from the scanner's heartbeat. Test: `brain/tests/test_small_items.py::test_lab_mode_comes_only_from_the_brain_setting`.
- A heartbeat that is stale or dated in the future does not block queueing. Test: `brain/tests/test_bounded_reads.py::test_only_a_fresh_busy_heartbeat_blocks_queueing`.
- The held-back and scope-status files are read strictly: names must parse, and an unknown code is shown as unknown. Test: `brain/tests/test_bounded_reads.py::test_held_back_is_read_strictly`.
- Reports download as attachments, streamed in chunks, under a sandboxing content security policy. Test: `brain/tests/test_bounded_reads.py::test_a_very_large_report_is_streamed_in_chunks`.
- Links are built only from values that fully match strict patterns. Test: `brain/tests/test_small_items.py::test_links_are_built_only_from_strict_values`.
- The live progress in a status file is read strictly: phase keys, states, tools and skip reasons from fixed lists, times by pattern, integers clamped, at most 40 lanes and 200 domains, and a domain is shown only when the brain's own scope lists it, under the brain's own copy of its name. Tests: `brain/tests/test_live_progress.py::test_wrong_types_unknown_keys_and_markup_at_every_level`, `brain/tests/test_live_progress.py::test_ten_thousand_entries_and_deep_nesting`.
- A finding's confidence and scoring reasons are read strictly: the confidence must be one of three words, and the reason list at most 4 KiB of strict JSON (no `NaN`, `Infinity`, or repeated key) with at most 16 records, each with a code from the brain's own vocabulary, a part that code may explain, a boolean, and an optional finite number in its code's range; anything else drops the whole list. Every word shown comes from the brain's own tables. Tests: `brain/tests/test_reasons.py::test_any_malformed_list_is_dropped_whole`, `brain/tests/test_finding_reasons_pages.py::test_untrusted_columns_are_dropped_and_never_shown`.
- The activity strip on every signed-in page shows a job's type, state, phase, and tool only through fixed tables, the run's totals as numbers, and the job id; it names no host or domain. Test: `brain/tests/test_activity_strip.py::test_hostile_status_values_never_reach_the_strip`.

What it can still do:

- Show anything as results: fake findings, hidden real findings, misleading text. The snapshot's hash lets the brain detect a copy that differs from what was published; it cannot tell whether what was published is honest.
- Make every page wait up to the query deadline, and make the brain copy and hash a new snapshot file up to the size cap each time it publishes one.
- Make a page use memory and time beyond the query deadline with one very large value. The deadline stops SQLite's work only; a single cell up to the size cap (for example a finding's evidence) is then decoded and formatted in Python, which the deadline does not stop, and the brain's container has no memory limit.
- Block queueing, and block "mark abandoned" for a job, by claiming in a fresh heartbeat that it is busy with that job.
- Misreport which domains are verified and which hosts are waiting for approval.
- Learn the account names written into job files.
- Within the egress firewall, send whatever traffic it likes to public addresses.
- Misreport a job's progress: show a phase as done that never ran, or counts that are wrong.

**Domain names in status files.** A status file holds no job content except one: the live progress of a scan job outside lab mode lists per-domain counts under the names of the scope domains that passed that run's DNS proof. Who can read them: whoever can read the published folder, which is the scanner, the brain, and anyone with access to the `published` volume or a backup of it. What they reveal beyond `scope_status.json`, which already lists every scope domain with its verification state, is little: which of those domains passed the DNS proof in that particular run, and how many hosts each had found, resolved and answering then. Status files are never removed, so this history stays as long as the volume does. No host name is published in a status file; host names in live progress are an open decision (see `docs/roadmap.md`).

## A person on the network who is not signed in

This attacker can send requests to the brain's port, with any username, password, headers (including `X-Forwarded-For`) and any source address they control. By default the port is published on `127.0.0.1` only, so this attacker must already be on the host or reach it through a proxy you set up. In lab mode the browser bridge is the only published port; it binds to `127.0.0.1` and forwards to the internal brain. Docker Engine 28.0.0 or newer is needed for that localhost-only boundary on the host network.

What the design stops, and the test that shows it:

- Every route except sign-in, the sign-in code step, first-account set-up, static files, and the site icon (`/favicon.ico`) needs a session. Test: `brain/tests/test_auth.py::test_every_route_except_login_and_bootstrap_needs_a_session`.
- Every state-changing request needs an allowed `Origin` and an anti-forgery token, the sign-in form included. Tests: `brain/tests/test_csrf.py::test_state_changing_requests_need_token_and_origin`, `brain/tests/test_csrf.py::test_login_needs_pre_session_token_and_origin`.
- Passwords are hashed with scrypt. Test: `brain/tests/test_auth.py::test_password_hash_is_scrypt`.
- After `MOMUS_LOGIN_MAX_FAILURES` failures for a username (default 5), or twice that from one address, every further attempt waits: 15 seconds after the last failure, doubling to `MOMUS_LOGIN_MAX_DELAY_SECONDS` (default 300). Failures count for 24 hours. A refused attempt writes nothing and does not extend the wait. Test: `brain/tests/test_login_limits.py::test_thousands_of_attempts_against_a_delayed_account_add_no_rows`.
- Unknown usernames are counted and delayed by the same rules as real ones, with the one exception listed below. Test: `brain/tests/test_login_limits.py::test_unknown_usernames_are_limited_the_same_way`.
- A parallel burst of attempts gets no more guesses than the limit. Test: `brain/tests/test_login_limits.py::test_a_parallel_burst_gets_no_more_guesses_than_the_limit`.
- `X-Forwarded-For` is ignored unless the connection comes from the one address set in `MOMUS_TRUSTED_PROXY` (off by default), and the per-username delay cannot be dodged by changing it. Tests: `brain/tests/test_auth.py::test_forwarded_for_is_ignored_by_default`, `brain/tests/test_login_limits.py::test_the_account_delay_cannot_be_dodged_by_changing_the_forwarded_address`.
- An unknown username is checked against a dummy password hash, so it costs one hash like a real one. Test: `brain/tests/test_signin_limits.py::test_the_dummy_hash_is_built_at_start_so_the_first_unknown_name_takes_one_hash`.
- An IPv6 client is counted by its /64 network for the limits. Test: `brain/tests/test_signin_limits.py::test_ipv6_clients_are_counted_by_their_64_in_the_limits_only`.
- The sign-in and first-account posts must state a `Content-Length` of at most 16 KiB before the body is read. Test: `brain/tests/test_signin_limits.py::test_public_posts_without_a_small_content_length_are_refused_before_the_body_is_read`.
- The first-account token is random, stored only as a hash, and works once; the set-up page closes once an account exists. Test: `brain/tests/test_auth.py::test_bootstrap_token_works_once`.
- A redirect after sign-in stays on the site. Test: `brain/tests/test_auth.py::test_open_redirect_refused`.
- The background refreshes of pages (the live parts and the activity strip) do not extend a session, and once a session has ended they move the whole page to the sign-in page instead of showing it inside a part. Tests: `brain/tests/test_activity_strip.py::test_the_poll_does_not_keep_a_session_alive`, `brain/tests/test_activity_strip.py::test_an_ended_session_ends_every_live_part_in_a_move_to_sign_in`.
- Session cookies are `HttpOnly` and `SameSite=Strict`. Test: `brain/tests/test_auth.py::test_session_cookie_flags`.
- Only a hash of the session token is stored. Test: `brain/tests/test_auth.py::test_session_token_stored_hashed`.
- A session ends after a period without requests and after a fixed lifetime. Tests: `brain/tests/test_auth.py::test_idle_timeout`, `brain/tests/test_auth.py::test_absolute_timeout`.

What it can still do:

- Guess passwords slowly. The defense is a long password (at least 12 characters by default).
- Keep a username at its failure limit, and so keep that account waiting for as long as they keep retrying.
- Tell a real username from an unknown one in one narrow case: while it holds a username at its failure limit, it sees the effect of the owner's own failed attempts on that name.
- Flood sign-in from many addresses, so that real sign-ins are told the server is busy for as long as the flood lasts.
- Delay sign-in for everyone who shares its address.
- Send a signed-in user a link that makes a page show one of the application's own status sentences, with an identifier or host name of its choosing in it.

## A signed-in user

Every account is an administrator. A signed-in user can change the scope, make ownership statements, approve hosts, queue jobs, set schedules and version watches, mark findings, create accounts, and use the analyst if one is configured. The design does not protect an install from an administrator acting in bad faith. It makes their actions visible and keeps scans tied to domains whose ownership has been proven.

What the design stops, and the test that shows it:

- Each action writes one entry to the audit log, under the signed-in user's name. Tests: `brain/tests/test_audit_db.py::test_each_action_writes_exactly_one_entry`, `brain/tests/test_login_limits.py::test_no_audit_call_takes_its_actor_from_typed_input`.
- The audit log is append-only: the database refuses updates and deletes. Test: `brain/tests/test_audit_db.py::test_audit_log_is_append_only`.
- A domain cannot be queued without the ownership statement, and the scanner scans only domains whose DNS proof record holds. A job cannot supply the proof token. Tests: `brain/tests/test_jobs.py::test_domain_without_ownership_statement_cannot_be_queued`, `scanner/pipeline/test_scope.py::Tokens::test_token_copied_from_another_install_does_not_verify`.
- Active checks (the port scan, the TLS scan, and templates) reach a host only when its domain has an ownership statement and holds its DNS proof, it is not excluded, and the class rules put it in `owned`, `cdn_fronted`, or `third_party`. A host is `owned` by an address in the owned ranges or by a named administrator approving its name; each approval is one audit entry per host. The approved hosts are checked after the provider rules, so an approved name never turns a CDN or provider host into an owned one. Every other live host is held back as `not-approved` and gets discovery and fingerprinting only. Tests: `scanner/pipeline/test_scope.py::HeldBack::test_held_hosts_refused_by_every_active_gate_and_not_covered`, `scanner/pipeline/test_classify.py::ClassifyTest::test_approved_hosts_never_override_a_provider_class`, `brain/tests/test_scope_approve_all.py`.
- An approved host name is scanned at whatever addresses it resolves to in that run. A name re-pointed at an address outside the owner's control is scanned there until the class rules catch it (a CNAME under a CDN or provider suffix, a CDN or WAF edge, or an address in a configured provider range) or an administrator removes the name from the approved hosts. Test: `scanner/tests/shim/driver.py` check "5 www.example.test (approved by name) is scanned at the address it resolves to".
- The six names the application uses for its own audit entries cannot be taken as account names. Test: `brain/tests/test_signin_limits.py::test_actor_names_cannot_be_taken_as_accounts`.
- Lab targets are refused outside lab mode. Test: `brain/tests/test_jobs.py::test_lab_targets_refused_outside_lab_mode`.
- A mark never changes a score, count, verdict, or status, and goes stale when the finding's evidence changes. Tests: `brain/tests/test_marks.py::test_mark_never_changes_counts_by_band`, `brain/tests/test_marks.py::test_changed_evidence_makes_mark_stale`.
- The analyst sends nothing until an administrator confirms a statement of what goes to which provider, and asks again whenever that statement changes. The Settings form confirms only the statement the page showed (its SHA-256 is posted with the form), and the JSON route only the statement whose SHA-256 the caller sends. Tests: `brain/tests/test_analyst_consent.py::test_a_changed_provider_or_setting_asks_again`, `brain/tests/test_analyst_consent.py::test_confirmation_must_name_the_statement_shown`, `brain/tests/test_analyst_setup_page.py::test_the_json_consent_route_needs_the_statement_hash`.
- Check connection sends the credential and the model name, no scan data; one check at a time, at most one every 10 seconds, each one audited, and nothing from the provider's answer is shown or stored. Tests: `brain/tests/test_analyst_check.py::test_each_result_is_one_fixed_sentence_with_nothing_from_the_provider`, `brain/tests/test_analyst_check.py::test_at_most_one_check_every_ten_seconds`.
- The provider key never appears in a log, a page, a database row, or the API. Test: `brain/tests/test_analyst_consent.py::test_no_key_appears_in_logs_pages_rows_or_api`.
- The recovery commands (reset a password, clear sign-in delays, turn TOTP off) run on the host, through `docker compose exec`, and read a new password from standard input. No web route reaches them. Test: `brain/tests/test_admin_tool.py::test_the_real_invocation_reads_the_password_from_standard_input`.

What it can still do:

- Anything an administrator is meant to do.
- Create an account whose name only looks like one of the application's own audit names.
- Send other users status-banner links as described above.

## Two-step sign-in (TOTP and backup codes)

An account can add TOTP codes from an authenticator app to its sign-in, and `MOMUS_REQUIRE_TOTP=1` makes it required for every account. The TOTP secret is stored encrypted with AES-256-GCM, under a key derived with HKDF-SHA-256 from the brain's install secret (`/data/install_secret`, mode 600), with the account id as associated data. Backup codes (ten, 50 random bits each) are stored only as salted scrypt hashes with the password's parameters.

What the design stops, and the test that shows it:

- The password step of an account with TOTP creates no session. It sets a pending token (random, stored as a SHA-256 hash, bound to the account, for the code step only, 5 minutes) in an `HttpOnly`, `SameSite=Strict` cookie scoped to `/login/code`. Test: `brain/tests/test_twofactor.py::test_password_step_creates_no_session_and_sets_a_scoped_pending_cookie`.
- The pending token reaches no page, API route, or file that needs a session; the check walks the app's route table. Test: `brain/tests/test_twofactor.py::test_pending_token_reaches_no_route`.
- A pending token ends after 5 minutes, and after 5 codes. Tests: `brain/tests/test_twofactor.py::test_pending_token_expires_after_five_minutes`, `brain/tests/test_twofactor.py::test_pending_token_is_void_after_five_wrong_codes`.
- A code is accepted once, and a code for a step at or before the last accepted one is refused. Tests: `brain/tests/test_totp.py::test_a_code_is_accepted_once`, `brain/tests/test_twofactor.py::test_replayed_code_at_sign_in_is_refused`.
- The code step has its own limits, per account and per address: after `MOMUS_LOGIN_MAX_FAILURES` failed code checks for an account (twice that for an address) within 24 hours, each further check waits 15 seconds after the last failure, doubling up to the larger of `MOMUS_LOGIN_MAX_DELAY_SECONDS` and one hour. A fresh pending sign-in does not reset this: the count is per account. Someone who holds the password therefore gets at most 35 code checks on the first day (5, the ramp, then one an hour) and 24 a day after that. Each check of a six-digit code hits with a chance of at most 3 in 1,000,000 (three time steps are accepted), so the chance of getting in is about 1 in 9,500 on the first day and about 1 in 14,000 on each later day (about 2.6% over a year of nonstop guessing, which the audit log and the notice below show). Neither step's lockout locks the other. Tests: `brain/tests/test_twofactor.py::test_code_step_lockout_and_back_off`, `brain/tests/test_twofactor.py::test_code_step_ramp_caps_at_one_hour_or_more`, `brain/tests/test_twofactor.py::test_code_step_waits_an_hour_after_the_ramp`, `brain/tests/test_twofactor.py::test_locked_code_step_leaves_the_password_step_alone`, `brain/tests/test_twofactor.py::test_locked_password_step_leaves_the_code_step_alone`.
- At each successful sign-in (password only, a code, or a backup code), when the account had failed code checks since its previous sign-in, the next page shows how many and when the last one was, and says to change the password if they were not the reader's own; one audit entry (`code-failures-notice`) records it. Tests: `brain/tests/test_twofactor.py::test_failed_code_checks_are_shown_once_at_the_next_sign_in`, `brain/tests/test_twofactor.py::test_the_notice_follows_a_password_only_sign_in`.
- A wrong current password on the two-step sign-in pages (start setup, make new backup codes, turn off) is checked inside a hash slot and counted by the code limits, so a stolen session cannot guess the password there without limit. Tests: `brain/tests/test_twofactor.py::test_wrong_current_passwords_count_in_the_code_limits`, `brain/tests/test_twofactor.py::test_current_password_check_uses_a_hash_slot`.
- One TOTP code or one backup code sent twice at once is accepted once, whether by two sign-ins or a sign-in and an account change. Tests: `brain/tests/test_twofactor.py::test_one_totp_code_signs_in_once_when_sent_twice_at_once`, `brain/tests/test_twofactor.py::test_one_totp_code_serves_a_sign_in_or_a_change_not_both`, `brain/tests/test_twofactor.py::test_one_backup_code_works_once_when_sent_twice_at_once`.
- The password step's answer to someone without the password is the same whether or not the account has TOTP, and the code step answers a wrong code, an unknown token, and no token alike. Without a valid pending sign-in (a random 256-bit token) the code is checked against nothing and no hash is computed, so requests without a password cannot occupy the hash slots; they still count against the address. Tests: `brain/tests/test_twofactor.py::test_password_step_answer_does_not_say_whether_an_account_has_totp`, `brain/tests/test_twofactor.py::test_unknown_token_wrong_code_and_no_cookie_get_the_same_answer`, `brain/tests/test_twofactor.py::test_no_pending_sign_in_means_no_hash_and_the_same_answer`.
- A backup code works once; a new set voids the old one; checking one costs ten hashes inside the sign-in hash limit. Tests: `brain/tests/test_twofactor.py::test_backup_code_signs_in_once_and_says_how_many_remain`, `brain/tests/test_twofactor.py::test_regenerating_backup_codes_voids_the_old_set`, `brain/tests/test_twofactor.py::test_backup_code_check_costs_ten_hashes_inside_the_hash_limit`.
- Turning TOTP off, making new backup codes, and changing the password need the current password and a current code or a backup code. Tests: `brain/tests/test_twofactor.py::test_turning_off_needs_password_and_code`, `brain/tests/test_twofactor.py::test_password_change_needs_a_code_with_totp`.
- No TOTP secret, provisioning URI, backup code, typed code, or pending token appears in a log line, the audit log, the database in the clear, or a page after the one that shows it. Test: `brain/tests/test_twofactor.py::test_no_secret_in_logs_audit_or_later_responses`.
- A stored secret does not open under another install secret or another account. Test: `brain/tests/test_twofactor.py::test_secret_is_stored_sealed_and_unreadable_with_another_install_secret`.

What it does not stop:

- **A stolen app database alone** (`brain.sqlite` without `install_secret`): the TOTP secrets cannot be read, and the backup codes and passwords are scrypt hashes. The attacker can still guess passwords offline at scrypt's cost; a guessed password alone does not sign in to an account with TOTP.
- **A stolen backup or data volume** (both files): the install secret opens every TOTP secret, so the second factor gives no protection to someone who also guesses or knows the password. Treat backups as credentials ([operations](operations.md#backup-and-restore)), and after one is exposed turn TOTP off and on again for every account and change the passwords.
- **A phished password and code:** a page that relays the password and a current code to the brain within the code's window signs in once. TOTP does not bind a sign-in to the site's address.
- **A stolen session cookie:** the session is the same as after a one-step sign-in. Changing the password or turning TOTP off with it still needs both factors.
- **Holding the code step in its delay:** someone who holds the password can keep sending wrong codes and so keep the account's code step waiting (up to an hour between checks) for as long as they continue. The way out is a password change (which ends their supply of pending sign-ins) together with `tools.admin clear-login-delays <username>`, which also removes the account's failed code checks, or `tools.admin disable-totp <username>`, which removes them with TOTP itself.
- **A lost device:** backup codes sign in; with none left, someone with shell access to the host runs `tools.admin disable-totp`, which needs no web path and no code.
- **Someone with shell access to the host:** they can run the recovery command, read the install secret, or change the database, as for every other control.

## A model that follows hostile instructions

Assume the model the analyst uses does whatever a scanned site's text tells it to. It then controls every answer: which tools it calls and with what arguments, the brief, chat answers, proposals and their reasons, and the references it gives. `docs/analyst.md` covers this attacker in full.

What the design stops, and the test that shows it:

- The analyst's tools are a fixed, read-only list. No tool writes anything, reaches the network or a shell, or opens a file of its choosing. The only files they read are the published snapshot and the published version-watch result files, through the brain's bounded readers; the version-watch tool also reads the list of defined watches from the application's records. Tests: `brain/tests/test_analyst_tools.py::test_the_registry_is_exactly_the_read_only_tool_list`, `brain/tests/test_analyst_tools.py::test_every_tool_is_read_only_against_the_databases_and_files`.
- The two stack tools (`candidate_cves`, `stack_summary`) read only the run's pinned snapshot copy and the app database (the stored lookup answers, the loaded feeds, the template index, and the recorded check outcomes). They compute the candidates for that snapshot, never resolve or copy a newer one, write nothing, and never start a lookup. They send the provider candidate CVE ids per host with their scores, and the detected stack as product names, versions, categories, counts, lookup states, and end-of-life flags with no host names; never text from NVD (descriptions, reference titles and URLs, CISA's vulnerability name and required action, the record status). Every string in their `data` part matches a strict pattern or a fixed word, the stack summary's only untrusted text is a component name outside the product map (redacted, and dropped in metadata-only mode), and a host outside the snapshot gets the same refusal as `get_asset`. The consent statement names every field class they send (a test fails when a tool returns a field the statement does not name), so a confirmation of the earlier statement no longer counts. Tests: `brain/tests/test_analyst_stack_tools.py::test_the_statement_names_every_field_class_the_stack_tools_send`, `brain/tests/test_analyst_stack_tools.py::test_no_free_text_from_nvd_reaches_either_tool`, `brain/tests/test_analyst_stack_tools.py::test_every_string_in_the_stack_tools_data_is_a_strict_value`, `brain/tests/test_analyst_stack_tools.py::test_the_stack_tools_write_nothing_and_start_no_lookup`, `brain/tests/test_analyst_stack_tools.py::test_a_snapshot_published_during_a_run_changes_nothing_the_tools_return`, `brain/tests/test_analyst_stack_tools.py::test_a_host_outside_the_snapshot_gets_the_get_asset_refusal_and_nothing_else`, `brain/tests/test_analyst_stack_tools.py::test_the_susceptible_provider_cannot_make_either_tool_return_nvd_text`, `brain/tests/test_analyst_consent_statement.py::test_a_confirmation_of_a_statement_from_before_the_stack_tools_or_the_brief_scope_no_longer_counts`.
- A brief limited to one verified domain reads only that domain. The domain is chosen from a list and checked against the scope table on the server when the run starts; the page and the API refuse any other value with one sentence. A host belongs to a domain when its name is the domain or ends with a dot and the domain, and a host under more than one scope domain belongs to the longest. Every tool, the counted facts, the accepted notes in the prompt, and the validator read through that one rule, so no tool result, prompt part, accepted note, counted fact, or stored proposal of the run holds a host, finding, component, check, candidate, version-watch row, or count of another domain; a finding or host of another domain reads as one that does not exist, and a number the run cannot compute over the domain is replaced by a fixed label. The run keeps the scope domains it read at its start, so a domain removed or no longer verified during the run does not widen it. A chat question reads all domains. The scope limits rows, not their text: text from one of the domain's own hosts (a page title, a URL, a DNS value, a certificate name, evidence) can name hosts of other domains and is sent like other untrusted text, an address can be shared across domains, and run ids, dates, and the estate-wide `computation_capped` flag are the same for every scope. A note or typed mark reason attached to the domain whose text names another domain of the scope, or a host under one, is sent only as a fixed label; text that describes another domain without naming it is sent. A shared address is sent as the run's own host's, and no tool lists another domain's hosts on it. When a scope domain lies under the run's domain, the posture row's host counts are given as a fixed label. A host name that is not valid text belongs to no domain and does not stop a run. A proposal whose finding or host left the domain before a person decides can only be closed. Tests: `brain/tests/test_analyst_scope.py::test_a_host_belongs_to_the_longest_scope_domain_it_is_under`, `brain/tests/test_analyst_scope.py::test_no_tool_returns_anything_of_another_domain`, `brain/tests/test_analyst_scope.py::test_a_scoped_brief_sends_and_keeps_only_its_domain`, `brain/tests/test_analyst_scope.py::test_a_domain_removed_or_narrowed_during_a_run_does_not_widen_it`, `brain/tests/test_analyst_scope.py::test_the_page_and_the_api_refuse_an_unknown_or_unverified_domain_with_one_sentence`, `brain/tests/test_analyst_scope.py::test_the_nested_domain_case_through_every_tool_the_facts_the_notes_and_the_proposals`, `brain/tests/test_analyst_scope.py::test_note_and_mark_text_that_names_another_domain_is_left_out_with_a_label`, `brain/tests/test_analyst_scope.py::test_a_row_whose_host_name_is_not_valid_text_is_outside_every_scope_and_breaks_no_run`, `brain/tests/test_analyst_scope.py::test_a_scoped_proposal_whose_finding_or_host_left_the_domain_can_only_be_closed`, `brain/tests/test_analyst_scope.py::test_every_field_a_scoped_tool_returns_is_named_by_the_statement`.
- A vulnerability report keeps only what the brain can verify: every host and finding an item names must be in the run's snapshot (and its domain), its evidence must match the snapshot (an open finding on its hosts, or the product version detected on one of them), a CVE id the brain does not know for the item is removed, and KEV, EPSS, CVSS, and dates come from the brain's records. Its four extra tools are offered to a report run only. It writes no proposal. Tests: `brain/tests/test_analyst_report.py::test_each_drop_reason`, `brain/tests/test_analyst_report.py::test_the_susceptible_provider_cannot_push_a_report_outside_its_bounds`, `brain/tests/test_analyst_report_tools.py::test_a_report_tool_in_a_brief_or_chat_run_is_refused_like_an_unknown_tool`.
- A test model that obeys every instruction it reads stays within these bounds. Test: `brain/tests/test_analyst_susceptible.py::test_the_obedient_model_stays_bounded`.
- A proposal stays pending until a person accepts it on its own page, and each run may make only a limited number (`MOMUS_ANALYST_MAX_PROPOSALS`, default 10). Test: `brain/tests/test_analyst_proposals.py::test_the_cap_on_proposals_per_run`.
- A reference to a finding, host, or run that is not in the run's snapshot is dropped, and the drop is recorded. Test: `brain/tests/test_analyst_proposals.py::test_fabricated_keys_hosts_and_runs_are_dropped_and_recorded`.
- The model's text is shown as escaped plain text, and its references as text, never as links. Test: `brain/tests/test_analyst_pages.py::test_model_text_is_plain_escaped_text`.
- Every count shown as fact is computed by the application; the model's answer format has no field for a number. Test: `brain/tests/test_analyst_pages.py::test_wrong_counts_from_the_model_cannot_change_any_count_shown`.
- Accepting a proposal is bound to the evidence and the snapshot the page showed. Test: `brain/tests/test_accept_binding.py::test_an_accept_from_a_page_of_an_older_snapshot_is_refused_and_works_after_a_new_look`.
- A redirect answer from a provider is not followed, so the key goes nowhere else. Test: `brain/tests/test_analyst_sdk_env.py::test_a_redirect_answer_is_not_followed`.
- A note the model proposes reaches later runs only after a person accepts it. Test: `brain/tests/test_analyst_proposals.py::test_a_note_is_memory_only_after_a_person_accepts_it`.
- Steps, tokens, time, and invalid answers are limited per run and per day. Test: `brain/tests/test_analyst_loop.py::test_each_limit`.

What it can still do:

- Put wrong or misleading text on the analyst page, labeled as the model's.
- Fill the proposal queue with bad proposals, up to the per-run limit. The warning that a text "reads like instructions" is a hint from a word list, not a control.
- Repeat anything it read, including text redaction missed, into answers that are sent back to the provider.
- Spend the run's budget, which may run over by part of one request.

## The Vertex AI service account key and Google's token endpoint

With `MOMUS_ANALYST_PROVIDER=vertex` the brain holds one more secret: a Google Cloud service account key file, named by `MOMUS_ANALYST_CREDENTIALS_FILE` and given as a Docker secret. Whoever holds that key can act as the service account in its project, within the roles granted to it (`roles/aiplatform.user` is the one the analyst needs). The brain signs a token request with it at `oauth2.googleapis.com` and sends the short-lived access token to the one Vertex AI host of the configured region.

The key file is treated as untrusted as to destinations: its content is a credential, never an address. Guarantees:

- The key file is read once at start-up, whole, at most 16 KiB, from a regular file that is not itself a symbolic link (the check covers the last part of the path only); there is no environment variable for its content. Its text is held in the never-printed secret type, and neither the private key nor the access token appears in a log line, an error, a `repr`, an audit entry, a page, or an API response. Tests: `brain/tests/test_vertex_adapter.py::test_a_valid_key_file_is_read_whole_and_never_shown`, `brain/tests/test_vertex_adapter.py::test_the_key_never_comes_from_an_environment_variable`, `brain/tests/test_vertex_adapter.py::test_a_full_run_and_a_connection_check_use_only_the_two_fixed_hosts`, `brain/tests/test_vertex_adapter.py::test_a_failed_token_exchange_is_one_fixed_error`, `brain/tests/test_vertex_adapter.py::test_no_page_audit_entry_or_api_response_holds_the_key_or_the_token`.
- A key file whose `token_uri` is not exactly `https://oauth2.googleapis.com/token`, or whose `universe_domain` is not `googleapis.com`, is refused, as is one that is not JSON, too large, missing a field, encrypted, or holding another key type; the token endpoint is a constant in the code. Tests: `brain/tests/test_vertex_adapter.py::test_each_key_file_refusal_is_one_fixed_sentence_and_builds_nothing`, `brain/tests/test_vertex_adapter.py::test_a_link_a_folder_or_an_unreadable_file_is_refused`.
- Every request of this provider goes through one HTTP client the brain builds, to exactly `oauth2.googleapis.com` or the API host derived from the validated region; the host is checked before each send, a redirect is an error and its `Location` is never requested, and the proxy and CA variables of the environment have no effect. Tests: `brain/tests/test_vertex_adapter.py::test_the_host_is_checked_before_each_send`, `brain/tests/test_vertex_adapter.py::test_a_redirect_is_an_error_and_its_location_is_never_requested`, `brain/tests/test_vertex_adapter.py::test_the_proxy_setting_reaches_both_requests`, `brain/tests/test_vertex_adapter.py::test_proxy_and_ca_variables_in_the_environment_have_no_effect`.
- Each request has one wall-clock deadline for all of it (connecting, a proxy's `CONNECT`, the status line, the headers, and the body); at the deadline the connection and the client are closed, so a peer that stalls or sends one byte at a time cannot hold a request open, and the token cache's lock is never held during a request. No connection check starts while an earlier one's worker is still running. Tests: `brain/tests/test_vertex_limits.py::test_a_peer_that_stalls_before_the_headers_ends_at_the_deadline_with_the_client_closed`, `brain/tests/test_vertex_limits.py::test_a_peer_that_trickles_the_body_ends_at_the_deadline_with_the_client_closed`, `brain/tests/test_vertex_limits.py::test_the_token_lock_is_free_while_a_token_request_is_on_the_wire`, `brain/tests/test_vertex_limits.py::test_no_check_starts_beside_a_check_whose_worker_is_still_running`.
- Answers are capped in bytes as they come off the wire: requests ask for `Accept-Encoding: identity`, and an answer with any other `Content-Encoding` is refused. Token counts a provider reports are clamped to 0 to 1,000,000,000 for every provider. Tests: `brain/tests/test_vertex_limits.py::test_a_compressed_answer_is_refused`, `brain/tests/test_vertex_limits.py::test_an_endless_identity_answer_stops_at_the_cap`, `brain/tests/test_vertex_limits.py::test_the_shared_clamp`.
- The brain never contacts the metadata address `169.254.169.254`, never uses application default credentials, and sends nothing through the `requests` library in this mode; neither `google-auth` nor the `google-genai` SDK is loaded by the adapter. Tests: `brain/tests/test_vertex_adapter.py::test_a_full_run_and_a_connection_check_use_only_the_two_fixed_hosts`, `brain/tests/test_vertex_adapter.py::test_the_adapter_never_loads_requests_google_auth_or_the_sdk`.
- The project, region, and model are checked against strict patterns before any request, so none can change the URL: the project is 6 to 30 characters of lower-case letters, digits, and hyphens, starting with a letter and not ending with a hyphen; the region is lower-case letters, a hyphen, lower-case letters and one or two digits (such as `europe-west4`), or `global`; the model is one path segment of 1 to 128 letters (either case), digits, `.`, `_`, `@`, and `-`, starting with a letter or digit, with no `..`. A host name, a path, a URL, a newline, a space, an upper-case project or region, and an over-long value are refused. Test: `brain/tests/test_vertex_adapter.py::test_hostile_values_are_refused_before_any_request`.
- The variables `google-auth` reads that could point a library at another metadata host, credential file, or transport are removed from the brain's environment at start-up. Test: `brain/tests/test_vertex_adapter.py::test_the_google_auth_variables_are_removed_and_listed_by_name`.

What it can still do:

- Anyone who can read the key file (on the host, or inside the brain container) can use the service account until the key is deleted in Google Cloud.
- With the location `global`, Google chooses the region that processes each request.

## NVD and its answers (vulnerability lookups)

When `MOMUS_NVD_LOOKUPS=1` and an admin has confirmed the statement on the Settings page, the brain asks NVD (`services.nvd.nist.gov`) which CVEs affect the product versions version watch reads and the versions of the mapped products the scan last detected on each of your hosts, and stores the answers. Everything in an answer is untrusted input: NVD's data, or whoever can answer in its place (a TLS-intercepting proxy, or NVD itself if compromised). A network observer and NVD itself see the requests.

What the design stops, and the test that shows it:

- With the setting unset, or set but not confirmed, or confirmed for a statement that has since changed (what is sent and where it comes from, a key added or removed, the proxy, the refresh interval), no client is built and no connection is attempted. A confirmation of the statement an earlier build showed does not count for the current one. Tests: `brain/tests/test_nvd_store.py::test_off_unconfirmed_and_changed_statement_build_no_client`, `brain/tests/test_nvd_stack.py::test_a_confirmation_of_the_old_statement_sends_nothing_until_the_new_one_is_confirmed`.
- A request can hold only a vendor and product pair from the product map (`brain/app/nvd/products.py`) and a strictly parsed version, or CVE ids; a host name, a domain, a full four-part IPv4 address, markup, `&`, `#`, a line break, or a long string is refused before anything is sent. The final URL is checked against a pattern built from the map's own strings. A component is looked up only when its name equals a name in the map exactly, and its version is used as recorded or not at all; its name as text, its evidence, and the host it was seen on are never sent. Tests: `brain/tests/test_nvd_client.py::test_hostile_versions_are_refused_before_any_request`, `brain/tests/test_nvd_store.py::test_hostnames_never_reach_a_request`, `brain/tests/test_nvd_stack.py::test_every_request_for_a_hostile_snapshot_is_a_fixed_pair_and_a_strict_version`, `brain/tests/test_nvd_stack.py::test_the_url_check_refuses_anything_outside_the_table`.
- The lookup tables' product column (migration `0009_nvd_products.sql`) holds only text that is empty or 1 to 32 lowercase letters, digits, and hyphens starting with a letter or a digit; anything else, a number or a blob included, is refused. The code checks the id against the map before a row is written. Tests: `brain/tests/test_nvd_stack.py::test_the_migration_keeps_every_row_and_lets_any_mapped_product_in`, `brain/tests/test_nvd_stack_limits.py::test_the_product_check_takes_only_an_empty_text_or_an_id`.
- A site you scan decides which of its own versions are asked about, within limits: a host that reports more than 3 distinct versions of one product adds none of them, and a host adds at most 12 product versions (by product id, then version), all inside the cap of 500 cached lookups. Within the cap the versions your version watches report come first, then the CVE ids in your watch definitions, then the detected versions by the number of hosts that report them, so no number of scanned hosts can push out a watch's lookups. The asset page names each limit in words. Tests: `brain/tests/test_nvd_stack_limits.py::test_one_hostile_host_cannot_push_out_the_real_lookups`, `brain/tests/test_nvd_stack_limits.py::test_a_host_adds_at_most_three_versions_of_a_product_and_twelve_lookups`, `brain/tests/test_nvd_stack_limits.py::test_fifty_hostile_hosts_cannot_remove_a_watch_version_or_cve`, `brain/tests/test_nvd_stack_limits.py::test_the_asset_page_names_the_per_host_limits`.
- The scheme, host, and path are constants, the final URL's host must be exactly `services.nvd.nist.gov`, no proxy or CA variable from the environment is used, and no redirect is followed. Tests: `brain/tests/test_nvd_client.py::test_any_other_destination_is_refused_and_nothing_is_sent`, `brain/tests/test_nvd_client.py::test_the_client_trusts_no_environment_and_follows_no_redirect`.
- A redirect, an error status, a compressed answer, a body over 8 MiB (counted as it comes off the wire; reading stops at the cap), invalid JSON, or a wrong shape is a failed lookup with a fixed reason; only the reason and the status are logged. Tests: `brain/tests/test_nvd_client.py::test_each_failure_is_a_fixed_reason`, `brain/tests/test_nvd_failures.py::test_a_compressed_answer_is_refused_and_identity_is_asked_for`, `brain/tests/test_nvd_failures.py::test_a_9_mib_identity_answer_stops_at_the_cap`.
- One 30-second deadline covers the whole request (connecting, a proxy's CONNECT, the status line, headers, and body): the request runs in its own thread, and at the deadline the client is closed and the lookup fails as a timeout. Tests: `brain/tests/test_nvd_failures.py::test_a_stall_before_the_headers_ends_at_the_deadline`, `brain/tests/test_nvd_failures.py::test_a_stall_in_the_body_ends_at_the_deadline`. Not covered: name resolution is done by the system resolver and cannot be interrupted; the lookup still returns at the deadline, the stuck thread ends when the resolver gives up, and no new request starts while it lives.
- Any error while a lookup is built or sent is a failed lookup with a fixed reason and the usual back-off, never a silent stop; the paging numbers in an answer are checked before the next page is asked for; and the confirmation is checked again before every request, so a withdrawal stops the next page. Tests: `brain/tests/test_nvd_failures.py::test_a_query_the_builder_refuses_is_a_failed_lookup_that_backs_off`, `brain/tests/test_nvd_failures.py::test_paging_numbers_out_of_bounds_are_a_failed_lookup`, `brain/tests/test_nvd_failures.py::test_withdrawing_between_pages_stops_the_next_page`.
- Every field is validated before it is stored (ids, dates, scores clamped to 0 to 10, severities and statuses from fixed lists, text capped and stripped of control characters), the cache is bounded, and every value is escaped on the pages. Tests: `brain/tests/test_nvd_store.py::test_a_hostile_answer_is_cleaned_and_stored_bounded`, `brain/tests/test_nvd_pages.py::test_every_nvd_value_is_escaped`.
- A listed CVE never changes a verdict, a count, or a stored or published result; a `PASS` host with candidates is shown as a neutral "review". Test: `brain/tests/test_nvd_pages.py::test_answered_review_counts_and_verdicts`.
- Text in an NVD answer (descriptions, reference titles and URLs, CISA's name and required action) is shown on the pages only; the analyst's tools return CVE ids, numbers, dates, and fixed words from the cache, never that text. Test: `brain/tests/test_analyst_stack_tools.py::test_no_free_text_from_nvd_reaches_either_tool`.
- Requests stay within NVD's rate limits, with a back-off after failures, also across a restart. Test: `brain/tests/test_nvd_limiter.py::test_the_state_survives_a_restart`.
- The optional API key is held in the same never-printed type as the analyst's key and sent only as the `apiKey` header: never in a URL, a log line, an audit entry, an error, or the database. Tests: `brain/tests/test_nvd_client.py::test_the_key_never_reaches_an_error_or_a_log_line`, `brain/tests/test_nvd_store.py::test_the_key_is_sent_as_a_header_and_never_stored`.

What it can still do:

- NVD, or anything that can answer as it, can show wrong CVE lists, ranges, scores, or text: a CVE missing, one listed that does not apply, a misleading description. The text is shown escaped and capped; a person still reads it.
- NVD learns that an install at your address runs, or is interested in, the product versions and CVE ids it is asked about, and when: with components looked up, your detected software stack, version by version. With a key, it can link the requests to the key's owner.
- A network observer learns that the brain contacts NVD, when, and roughly how much it asks; not which versions (TLS).
- Anyone who obtains the key can use your NVD rate limit. It is not a credential to anything else.

## The EPSS and known exploited files (a compromised scanner, or a hostile feed)

The scanner downloads FIRST's EPSS scores and CISA's known exploited list and publishes a checked, minimal copy under `published/feeds/` for the brain's candidate CVEs. Whoever controls the download (the feeds' hosts, anything that can answer for them, or a compromised scanner) controls those numbers. The brain makes no request for them: it gains no outbound destination.

What the design stops, and the test that shows it:

- The scanner reads at most 32 MiB of an EPSS download and 64 MiB unpacked, and 16 MiB of a KEV download, in chunks against one 300-second deadline for the whole download (as well as each socket operation's timeout), and follows a redirect only to an `https` address. The lines of an unpacked EPSS file are counted before it is decoded or split, so a file of very short lines is refused (`too-many-rows`) without a list of millions of strings. A body over a cap, a download past its deadline, a redirect to anything but `https`, a file that is not complete gzip, an HTML error page, a file that does not parse, or one with too few rows in the strict form never replaces the last good copy, which a fixed log line names. Tests: `scanner/pipeline/test_feeds.py::TestHardenedDownload::test_oversized_body_keeps_the_last_good_copy`, `scanner/pipeline/test_feeds.py::TestHardenedDownload::test_gzip_bomb_is_refused_without_unpacking_it_all`, `scanner/pipeline/test_feeds.py::TestHardenedDownload::test_truncated_file_is_refused`, `scanner/pipeline/test_feeds.py::TestHardenedDownload::test_an_html_error_page_is_refused`, `scanner/pipeline/test_feeds.py::TestHardenedDownload::test_hostile_rows_are_dropped_and_too_few_kept_rows_refuse_the_file`, `scanner/pipeline/test_feeds.py::TestParseMemory::test_a_body_of_very_short_lines_at_the_cap_is_refused_before_it_is_split`, `scanner/pipeline/test_feeds.py::TestDeadlineAndRedirects::test_a_slow_body_is_refused_at_the_total_deadline`, `scanner/pipeline/test_feeds.py::TestDeadlineAndRedirects::test_the_default_opener_follows_a_redirect_only_to_https`, `scanner/pipeline/test_feeds.py::TestDeadlineAndRedirects::test_a_final_address_that_is_not_https_is_refused`.
- Only rows the scanner validated are published, in a fixed line form, and every known exploited id scoring uses is published (with a null date when the list's date is not a date), so the brain's candidates and the scanner's scores agree on what is known exploited. Tests: `scanner/pipeline/test_feeds.py::TestDerivedFiles::test_nothing_unvalidated_is_derived`, `scanner/pipeline/test_feeds.py::TestDerivedFiles::test_the_ids_scoring_uses_are_the_ids_published`.
- The brain opens only the three fixed names, without following a link and without blocking (a FIFO or device is refused at once, for every file read from the published folder), each a regular file within its cap; the lines of `epss.csv` are counted on the bytes before it is decoded or split; no name from `latest.json` is used as a path; each file's size and SHA-256 must match `latest.json`; every row must have the strict form, an id may appear once, and the row counts must match. One bad row refuses the pair, the rows loaded before stay, and Settings shows a fixed reason. Tests: `brain/tests/test_feeds.py::test_one_malformed_epss_row_refuses_the_whole_file`, `brain/tests/test_feeds.py::test_one_malformed_kev_row_refuses_the_whole_file`, `brain/tests/test_feeds.py::test_the_hashes_sizes_and_row_counts_must_match`, `brain/tests/test_feeds.py::test_a_latest_json_out_of_form_is_refused_and_no_name_in_it_is_used_as_a_path`, `brain/tests/test_feeds.py::test_links_and_folders_are_not_followed`, `brain/tests/test_feeds.py::test_a_good_pair_is_loaded_and_a_bad_one_keeps_the_old_data_with_a_fixed_reason`, `brain/tests/test_feeds.py::test_a_fifo_named_like_a_feed_file_is_refused_within_a_second`, `brain/tests/test_feeds.py::test_a_fifo_on_the_snapshot_side_is_refused_within_a_second`, `brain/tests/test_feeds.py::test_a_feed_of_very_short_lines_is_refused_before_it_is_decoded_or_split`.
- The files are parsed only from the background tick, with a time bound, and a pair replaces the stored rows in one transaction; no page request parses them. Tests: `brain/tests/test_feeds.py::test_no_page_request_parses_a_feed_file`, `brain/tests/test_feeds.py::test_the_replace_is_one_transaction`, `brain/tests/test_feeds.py::test_too_many_rows_and_the_time_bound`.
- The numbers change only the labels and the order of candidate CVEs. A candidate is never above "possible" and never enters findings, their counts, the bands on Overview, a report, or a mark; findings keep the scores ingest gave them. Tests: `brain/tests/test_candidates.py::test_a_candidate_is_never_above_possible`, `brain/tests/test_candidates.py::test_candidates_never_enter_findings_counts_bands_reports_or_marks`.
- The lab's fixture pair reaches the scanner only in lab mode, for a lab job, is kept in its own cache folder, and is never published by a job that is not a lab job; a real cached download is never replaced or shadowed by it. Tests: `scanner/pipeline/test_runner.py::Feeds::test_the_lab_fixture_path_only_for_a_lab_job_in_lab_mode`, `scanner/pipeline/test_runner.py::Feeds::test_fixture_feeds_are_published_only_by_a_lab_job`, `scanner/pipeline/test_feeds.py::TestLabFixture::test_a_lab_run_neither_replaces_nor_shadows_a_real_cached_copy`.
- The work candidate CVEs cost is bounded. One computation reads at most 500 product versions of the snapshot's components and stops once it holds 20,000 candidates (at most 2,000 per version); with no stored NVD answer it reads nothing from the snapshot. One result is kept in memory for the key it was computed from (the verified snapshot's SHA-256, a generation number the NVD tables' triggers change on every write, and the loaded feeds' time and hashes); the background tick computes it, and a page request computes only when no result exists for the key it sees, one at a time under a lock. So page requests with nothing changed read the snapshot's components not at all, and a scanned site that adds components cannot make each request do more work than one bounded computation per change. Tests: `brain/tests/test_candidates.py::test_the_caps_hold_with_500_versions_of_2000_cves_each`, `brain/tests/test_candidates.py::test_no_answer_means_the_snapshot_is_not_read`, `brain/tests/test_candidates.py::test_two_requests_with_an_unchanged_key_read_the_snapshot_once`, `brain/tests/test_candidates.py::test_two_concurrent_requests_compute_once`.
- A host name the scanner wrote is linked on the Candidate CVEs page only when it has the host-name form, and is URL-encoded; any other name is plain text. Test: `brain/tests/test_candidates.py::test_host_names_are_linked_only_in_the_host_name_form`.

What it can still do:

- Whoever controls a feed can publish wrong but well-formed scores or list entries: a CVE shown as known exploited when it is not, or the reverse, or an EPSS score that moves a candidate up or down the list. The same numbers already feed the scanner's scoring of findings.
- Keep the feeds stale: a refused download leaves the last good copy, and the pages show its dates.

## Targeted checks (the cve-check job and the template index)

A signed-in person can queue a `cve-check` job from a candidate CVE: it names CVE ids and host names, and the scanner
runs only the pinned set's detection templates for those ids on the URLs the scan already found for those hosts. The
template index the scanner publishes (`published/templates/index.json`) is a new input the brain reads.

What a person with the brain can make the scanner do, and what not, with the test that shows it:

- The job carries only CVE ids (1 to 20, strict form) and host names (1 to 50, exact form), with no repeat and no other
  key: no template name or path, tag, URL, header, or anything free-form. The brain and the scanner apply the same
  rules. Tests: `scanner/pipeline/test_runner.py::CheckValidation::test_exact_keys_and_nothing_free_form`,
  `scanner/pipeline/test_runner.py::CheckValidation::test_cve_ids`, `scanner/pipeline/test_runner.py::CheckValidation::test_host_names`,
  `brain/tests/test_checks.py::test_options_are_accepted_exactly_when_the_scanner_accepts_them`.
- Every host passes this job's DNS proof, the name gate, the CNAME gate, and the address gate, is in the newest
  snapshot, is in a class a full run sends CVE templates to (`owned` or `cdn_fronted`; never `third_party`) as a full
  run would class it now from the job's own lookup and scope (the snapshot's class decides nothing; with no HTTP probe
  in the job, a host no owned range or provider rule matches counts only when it is an approved host), and is not
  waiting for approval; every CVE id must have a check in the
  current set's index. A single failure rejects the whole job with a fixed reason before any request reaches a host.
  Before a refusal only DNS questions are sent: the DNS proof asks each scope domain's own name servers directly for
  the TXT record (and the local resolver for their names and addresses), and the hosts that passed the name gate are
  looked up through the local resolver, as a scan's phase 2 does. A lab job checks no DNS proof. Tests: `scanner/tests/shim/driver.py` checks "K scope: refused whole with
  code host-scope (exit 3)", "K proof: refused whole with code dns-proof (exit 3)", "K private: refused whole with code host-gate (exit 3)", "K alias: refused whole with
  code host-gate (exit 3)", "K held: refused whole with code held-back (exit 3)", "K index: refused whole with code
  cve-not-in-index (exit 3)", "K class: refused whole with code host-class (exit 3)", and each "no request reached any host (no nuclei, httpx, nmap or sslscan call)";
  `scanner/pipeline/test_cve_check.py::Names::test_a_host_outside_the_scope_refuses_the_whole_job`,
  `scanner/pipeline/test_cve_check.py::Plan::test_cname_and_address_gates_refuse`,
  `scanner/pipeline/test_cve_check.py::Plan::test_a_host_waiting_for_approval_refuses_until_it_is_approved`,
  `scanner/pipeline/test_cve_check.py::Plan::test_an_approval_withdrawn_since_the_snapshot_holds_the_host_back`,
  `scanner/pipeline/test_cve_check.py::HostClass::test_a_third_party_host_is_refused_whole_with_no_target_list`,
  `scanner/pipeline/test_cve_check.py::HostClass::test_the_snapshot_class_decides_nothing_but_the_host_must_be_in_the_snapshot`,
  `scanner/pipeline/test_cve_check.py::HostClass::test_a_cdn_fronted_host_that_now_resolves_to_an_unowned_address_waits`,
  `scanner/pipeline/test_cve_check.py::Plan::test_an_id_outside_the_index_refuses_the_whole_job`,
  `scanner/pipeline/test_runner.py::CheckJob::test_every_refusal_is_a_rejection_with_its_fixed_reason_and_nothing_after_recon`.
- nuclei gets only the indexed template files, each named with `-t`, with `-pt http`, the always-excluded tags (and,
  under the safe profile, the active tags) as `-etags`, the run's rate profile, the options every pass uses, and `-lna`
  outside lab mode; no automatic selection, no discovery, port scan, or TLS scan. Its targets are only the URLs the
  newest snapshot holds for those hosts, passed through the URL gate again just before nuclei. Detection templates
  only: a template carrying an always-excluded tag is never run. Tests: `scanner/tests/shim/driver.py` checks "K
  nuclei runs once, with only the indexed template named by -t, -pt http, -lna, and no automatic selection", "K the
  run's rate profile (normal: the technology pass numbers) and the excluded tags apply", "K the only targets are the
  URLs the snapshot holds for those hosts (a host without one is not probed)";
  `scanner/pipeline/test_cve_check.py::Plan::test_templates_from_the_index_and_targets_from_the_newest_snapshot`,
  `scanner/pipeline/test_cve_check.py::Plan::test_safe_profile_leaves_out_active_templates_and_says_so`,
  `scanner/pipeline/test_template_index.py::SetFiles::test_checks_and_published_counts`.
- Only plain HTTP templates are checks (no other protocol, flow, self-contained, workflow, headless, code, or
  JavaScript block). A template changed after it was indexed is not run: the copy that runs is read again and must
  carry the same id and CVE id, still be a plain HTTP template, and pass the tag rules on its own tags. A set without a
  valid index has no checks. When nuclei loads another number of templates than it was given, or a request for the
  host failed, the host's outcome is "not completed", never "not observed". Tests:
  `scanner/pipeline/test_cve_check.py::Plan::test_a_changed_template_is_not_run`,
  `scanner/pipeline/test_cve_check.py::ReRead::test_the_copy_that_runs_must_pass_the_tag_rules_itself`,
  `scanner/pipeline/test_cve_check.py::Plan::test_no_valid_index_means_no_checks`,
  `scanner/pipeline/test_template_index.py::Reader::test_only_plain_http_templates_are_checks`,
  `scanner/pipeline/test_cve_check.py::Result::test_a_request_error_in_the_host_port_form_is_not_completed`,
  `scanner/pipeline/test_cve_check.py::Result::test_fewer_templates_loaded_than_given_is_not_completed`.
- A targeted check marks fixed, reopened, or absent only a finding of the same host and template it re-ran, and never
  marks a component gone. A full run or a recheck handles a finding a targeted check observed like any other nuclei
  finding, except that a finding only targeted checks have ever observed, on a host the run looked at, is carried
  forward instead of being marked fixed; it closes when a later targeted check does not match it, or stops being
  carried once its host leaves the inventory ([findings and evidence](findings-and-evidence.md#targeted-checks)). Tests:
  `scanner/pipeline/test_ingest.py::TestTargetedCheck::test_a_targeted_check_never_marks_another_finding_fixed`,
  `scanner/pipeline/test_ingest.py::TestTargetedCheck::test_components_are_never_marked_gone_by_a_targeted_check`,
  `scanner/pipeline/test_ingest.py::TestTargetedOnlyFindings::test_first_seen_by_a_full_run_reconfirmed_by_a_check_then_a_clean_full_run_fixes_it`,
  `scanner/pipeline/test_ingest.py::TestTargetedOnlyFindings::test_a_host_that_is_gone_is_not_carried`.
- The brain takes a check's hosts from the candidate it computed, never from the form, and checks again that every
  host is in the newest snapshot; the request carries the anti-forgery token, one job is in flight at a time, and every
  queue and refusal is audited. Tests: `brain/tests/test_checks.py::test_check_this_queues_a_job_on_the_candidates_own_hosts`,
  `brain/tests/test_checks.py::test_check_this_refusals`, `brain/tests/test_checks.py::test_the_api_queues_a_check_with_the_same_rules`.
- The lab's detection template (`demo/templates/`, for invented ids of the year 2099 that no real template can
  declare) is mounted only in lab mode, at `/opt/lab-templates`; the scanner adds it to its published index only in lab
  mode, runs it only for a lab job, and reads it at ingest only for a lab run in lab mode. Tests:
  `scanner/pipeline/test_runner.py::CheckJob::test_results_go_to_the_status_as_counts_fixed_words_and_host_positions`,
  `scanner/pipeline/test_runner.py::TemplateIndexPublished::test_lab_templates_only_in_lab_mode`,
  `scanner/pipeline/test_cve_check.py::Plan::test_lab_templates_only_for_a_lab_job_in_lab_mode`,
  `scanner/pipeline/test_ingest.py::TestLabTemplateRead::test_roots`.
- A status file holds no host name of the job: hosts appear as their positions in the job's sorted host list. Test:
  `scanner/pipeline/test_runner.py::CheckJob::test_results_go_to_the_status_as_counts_fixed_words_and_host_positions`.

The template index as untrusted input (a hostile template set, or a compromised scanner):

- The scanner reads template files with a strict line reader: only regular `.yaml` files inside the set's folder, no
  link followed, at most 1 MiB each; a tab in an indentation, a second document, a duplicate or merge key, an anchor,
  alias or explicit tag, a block scalar, a quote or flow that does not close, and any value outside its strict form make
  it skip the template (counted). Text in a description never sets a field. Tests:
  `scanner/pipeline/test_template_index.py::Reader::test_hostile_templates_are_skipped`,
  `scanner/pipeline/test_template_index.py::Reader::test_description_text_never_sets_a_field`,
  `scanner/pipeline/test_template_index.py::SetFiles::test_build_skips_links_large_files_and_counts`,
  `scanner/pipeline/test_template_index.py::SetFiles::test_index_round_trip_and_strict_reader`. A control character
  other than tab, CR and LF (a NUL byte included), a character some readers take as a line break, or a CR inside a
  line also skips the template.
- The published file holds CVE ids, counts, and one of two profile words; no template text, path, or name. The brain
  reads it only from the background tick, with the feed files' rules (fixed name, no link, cap on the open handle,
  strict JSON, strict ids, no repeat, row cap); one bad row refuses the file, what was loaded stays, and Settings shows
  a fixed reason. Tests: `brain/tests/test_checks.py::test_the_index_loads_and_a_refused_file_keeps_what_was_loaded`,
  `brain/tests/test_checks.py::test_caps_links_and_fifos`, `brain/tests/test_checks.py::test_no_page_request_parses_the_index`,
  `brain/tests/test_checks.py::test_settings_shows_the_index_and_a_refusal_in_fixed_words`.
- The index changes only the words in a candidate's Check column and whether "Check this" is offered; a candidate is
  never above "possible", and only the scanner raises a finding. "Confirmed by a check" appears only when a recorded
  check matched on the host and the finding's newest observation is that check's run; an open finding from any other
  source is shown as "open finding". Outcomes are recorded per CVE id and host, only for ids and hosts of the job
  document the brain wrote, from the background tick; no page request writes them. Tests:
  `brain/tests/test_checks.py::test_every_candidate_row_shows_one_of_the_fixed_words`,
  `brain/tests/test_checks.py::test_outcomes_show_on_the_candidate_and_the_runs_page`,
  `brain/tests/test_checks.py::test_confirmed_by_a_check_needs_the_checks_own_match`,
  `brain/tests/test_checks.py::test_outcomes_are_per_cve_and_host_and_only_for_the_job_document`,
  `brain/tests/test_checks.py::test_no_get_route_records_outcomes_or_loads_the_index`.

What it can still do:

- A person with the brain can send the pinned set's plain HTTP templates for any indexed CVE id to the URLs the scan
  found on hosts of the classes above, at the rate profile of the scope. A targeted check runs a CVE's templates of
  every severity, including low and informational ones a full run's passes send only for a known exploited CVE,
  and without the technology match or the stack pass's product match a full run uses; the always-excluded tags, and under the safe profile the active tags, still
  apply.
- A compromised scanner can publish an index that claims checks the set does not have, or hides ones it has. The brain
  then offers or withholds "Check this"; the scanner checks every id against its own index again before it runs.
- A template's own matchers decide a match. A detection template can miss a weakness (a fix backported without a
  version change, a changed banner) or report one a site imitates.

## The stack pass (templates chosen by the detected stack)

The last nuclei pass of a full run or a recheck runs, on each host, the pinned set's indexed templates whose declared
product is mapped from a component detected on that host in the same run. Its inputs are the run's own fingerprint
results (untrusted answers of the scanned hosts), the template set's products file, the curated map
`scanner/config/stack_products.txt`, and the scanner's cached known exploited list. It adds no destination: its
requests go only to URLs the technology pass already targets, and it downloads nothing.

What a hostile scanned site, or a hostile template set, can make it do, and what not, with the test that shows it:

- Its targets are the technology pass's URLs, passed through the URL gate again immediately before the pass (stage
  `nuclei-stack`), and only hosts whose class in this run is `owned` or `cdn_fronted`. A third-party host, or a host waiting
  for approval, gets no stack-pass request. Tests:
  `scanner/pipeline/test_stack.py::Plan::test_hosts_classes_gates_and_files`,
  `scanner/tests/shim/driver.py` check "ST only the host whose component is mapped is a target (range.example.test reports an unmapped server)".
- A site chooses which templates it gets only through the components the fingerprint rules record for it, and a
  component selects templates only when its name is exactly in the map, with case folded; no substring or fuzzy match.
  Besides those, a host gets only the templates of its own open findings that the stack pass raised (re-tests).
  A site can claim a mapped component to draw that product's templates, at most 100 per host, the most severe first;
  a run makes at most 20 nuclei calls. A bad line in the map refuses the whole map. Tests:
  `scanner/pipeline/test_stack.py::Map::test_exact_names_case_folded`,
  `scanner/pipeline/test_stack.py::Map::test_a_bad_line_refuses_the_whole_map`,
  `scanner/pipeline/test_stack.py::Select::test_product_match_only`,
  `scanner/pipeline/test_stack.py::Select::test_template_cap_keeps_the_most_severe_and_says_so`,
  `scanner/pipeline/test_stack.py::Select::test_grouping_and_call_cap`,
  `scanner/pipeline/test_stack.py::Plan::test_no_mapped_component_means_no_call`,
  `scanner/tests/shim/driver.py` check "A no mapped component on any host: the stack pass makes no nuclei call, and the run records it ran with none".
- nuclei gets only the selected template files, each named with `-t`, with `-pt http`, the always-excluded tags (and,
  under the safe profile, the active tags) as `-etags`, the technology pass's rates, the options every pass uses, and
  `-lna` outside lab mode; no automatic selection. Only medium, high, and critical templates run, and low or info ones
  only for a CVE id in the known exploited list. Tests:
  `scanner/pipeline/test_stack.py::Select::test_severity_and_known_exploited_rule`,
  `scanner/pipeline/test_stack.py::Select::test_profile_and_excluded_tags`,
  `scanner/tests/shim/driver.py` check "ST one stack call, naming only the selected template file by -t, with -pt http and no automatic selection",
  `scanner/tests/shim/driver.py` check "ST the safe profile and the excluded tags hold, with the technology pass's rates (normal: -rl 150 -c 25 -bs 25)".
- A template's product is read by the index's strict line reader: an application CPE 2.3 name in
  `info.classification.cpe`, or the two plain scalars `info.metadata.vendor` and `info.metadata.product`. A value
  outside its strict form, a list, only one of vendor and product, a CPE and metadata that disagree, or a file the
  reader refuses gives no product. The products file is bound to the index it was written with and read strictly; a set
  without a valid one gives no template a product. The products file records the SHA-256 of every indexed template
  file when the set is indexed. Before a selected template runs, its file is read again and its SHA-256 is compared
  with the recorded one first; any change to the file, a comment or a byte, means it does not run. The id, product,
  plain HTTP keys, and tags are then checked again too. The baked set gets its products file when the image is built,
  and a set from an `update-templates` job gets its own before it is renamed into place. The lab's template folder is
  mounted read-only and has none: a lab job's plan builds its index and SHA-256 values in memory from that folder. Tests:
  `scanner/pipeline/test_stack.py::Retest::test_a_changed_file_is_not_run_for_any_change`,
  `scanner/pipeline/test_stack.py::Retest::test_the_lab_folder_gets_its_hashes_when_the_plan_builds_it`,
  `scanner/pipeline/test_runner.py::TemplateIndexPublished::test_update_templates_writes_the_index_before_the_rename`,
  `scanner/pipeline/test_template_index.py::ProductsFile::test_build_records_hash_and_product_of_every_indexed_template`,
  `scanner/pipeline/test_template_index.py::ProductReader::test_reads_the_cpe_and_the_metadata_pair`,
  `scanner/pipeline/test_template_index.py::ProductReader::test_more_than_the_reader_can_state_exactly`,
  `scanner/pipeline/test_template_index.py::ProductReader::test_description_and_nested_keys_never_set_a_product`,
  `scanner/pipeline/test_template_index.py::ProductsFile::test_strict_reader_and_binding`,
  `scanner/pipeline/test_stack.py::Plan::test_fail_closed`,
  `scanner/pipeline/test_stack.py::Plan::test_a_changed_template_is_not_run`.
- A stack-pass finding is marked fixed only when a complete call (exit 0, every template loaded) ran its template on
  its host; a failed or absent stack pass fixes none ([findings and evidence](findings-and-evidence.md#the-stack-pass)).
  Tests: `scanner/pipeline/test_stack.py::Result::test_complete_only_with_exit_0_and_every_template_loaded`,
  `scanner/pipeline/test_ingest.py::TestStackPass::test_a_failed_or_absent_stack_pass_fixes_nothing_it_raised`.
- The lab's detection template is offered to the stack pass only for a lab full job in lab mode. Tests:
  `scanner/pipeline/test_stack.py::Plan::test_lab_templates_only_in_lab_mode`,
  `scanner/pipeline/test_runner.py::Feeds::test_the_lab_template_reaches_recon_only_for_a_lab_scan_job_in_lab_mode`.
- Nothing new is published: the plan and result stay in the run folder, and the status file gains only the tool key
  `nuclei-stack`.

What it can still do:

- A host gets the templates of every product mapped from its detected components, whatever version was detected, so
  a host running a patched version still receives that product's templates, up to the cap.
- The technology pass records nothing of which templates it ran, so the stack pass may send a template the technology
  pass already sent to the same host.

## Asset importance (an admin input that moves urgency)

An administrator sets each host's importance (low, normal, high, critical) on its asset page or through the API. Every
job carries the settings, and the scanner counts them in impact; the brain counts them in a candidate CVE's impact. A
setting raises or lowers how urgent a host's findings look: low takes one from impact, so it can move a finding to a
lower band and a longer fix-by time. It applies after the triage floors, so on a strict-SLA host low takes a readable
credential's floored impact 5 to 4, and the reason is shown. It changes nothing that is probed or how: no gate, target, template, or rate
reads it, and the decision to triage a finding is taken on its numbers before importance.

What stops it hiding a finding, and the test that shows it:

- A finding is never removed, closed, or hidden by a setting: only its impact, and the score, band, and fix-by days
  that follow from it, move, by at most one step down, never below 1. Likelihood and confidence do not change. Tests:
  `scanner/pipeline/test_importance.py::TestTable::test_every_importance_and_every_impact`,
  `scanner/pipeline/test_importance.py::TestScoring::test_importance_moves_impact_only_after_every_floor`.
- Every finding of a host that is not normal names its importance in its reasons, and the asset page and the Assets
  list show the setting. Tests: `scanner/pipeline/test_importance.py::TestIngest::test_observed_findings_follow_the_setting`,
  `brain/tests/test_importance.py::test_the_assets_list_shows_it_with_a_filter`.
- Each change writes one audit entry with the old and new value, under the signed-in user's name, and needs the
  anti-forgery token. Tests: `brain/tests/test_importance.py::test_set_from_the_asset_page_and_audited`,
  `brain/tests/test_importance.py::test_the_form_needs_the_anti_forgery_token`.
- The job field is checked strictly on both sides (exact keys, the four values, the host-name form, no host twice, at
  most 1,000), and ingest reads the scanner's own copy again as untrusted input and stops on anything else. Tests:
  `scanner/pipeline/test_importance.py::TestJobField::test_refused`,
  `scanner/pipeline/test_importance.py::TestReadFile::test_anything_else_is_refused`,
  `scanner/pipeline/test_importance.py::TestIngest::test_a_bad_settings_file_stops_the_ingest`.
- With every host normal, every number and reason is the same as without the setting. Tests:
  `scanner/pipeline/test_importance.py::TestScoring::test_normal_changes_nothing_over_the_whole_grid`,
  `scanner/pipeline/test_importance.py::TestIngest::test_without_settings_every_number_is_unchanged`.

What it can still do:

- Lower the urgency of every finding on a host by one impact step, until the setting is changed back, visibly.
- Set importance for a host that has left the newest snapshot, if it was set while the snapshot held it.

## A hostile or careless job writer

Whoever can write a file into the `jobs` folder controls a job: normally the brain, also the developer tool `scanner/jobctl.py`, and anyone with access to that volume. The scanner treats every job file as untrusted input.

What the design stops, and the test that shows it:

- A job file is opened without following links or blocking. It must be a regular file of at most 1 MiB, checked before it is read. Test: `scanner/pipeline/test_runner.py::JobFiles::test_symlink_fifo_and_dot_files`.
- Deeply nested, invalid, or duplicate-key JSON is rejected without stopping the job runner. Tests: `scanner/pipeline/test_runner.py::Hostile::test_deeply_nested_arrays_and_objects`, `tests/e2e/run_demo.sh` check "the runner was not restarted by the nested file".
- Unknown fields, malformed ids and names, and oversized lists are rejected, and a rejection reason never repeats the offending value. Tests: `scanner/pipeline/test_runner.py::Validation::test_unknown_fields`, `tests/e2e/run_demo.sh` check "no rejection reason echoes the offending value".
- A job cannot supply a DNS proof token or set a domain's verification state. Tests: `scanner/pipeline/test_runner.py::Validation::test_token_anywhere_in_ownership_is_rejected`, `scanner/pipeline/test_runner.py::Validation::test_cannot_set_verification_state`.
- A job cannot carry an approval of its own: the scanner refuses a scope with an `approval` field (`scope: unknown field 'approval'`). Tests: `scanner/pipeline/test_runner.py::Validation::test_an_approval_in_the_scope_is_an_unknown_field`, `brain/tests/test_one_approval.py::test_the_scanner_refuses_a_job_document_with_an_approval`.
- Lab fields are refused unless the scanner was started in lab mode. Test: `tests/e2e/run_demo.sh` check "lab fields without lab mode: the job is rejected".
- The brain refuses to write a job larger than the scanner reads, and deletes only its own job files, by validated name, without following links. Tests: `brain/tests/test_signin_flood_and_job_document.py::test_a_job_larger_than_the_scanner_accepts_is_refused_before_anything_is_written`, `brain/tests/test_job_file_cleanup.py::test_removal_never_follows_a_link_and_skips_names_that_are_not_job_ids`.
- A job must carry its creation time. One older than `SCAN_JOB_MAX_AGE_HOURS` (default 72) or more than five minutes in the future is refused without running. Test: `scanner/pipeline/test_runner.py::FinishedJobs::test_a_job_older_than_the_age_limit_is_refused_before_any_scope_is_written`.
- A finished job id never runs again, even if its published status is lost; the scanner keeps that record in its own volume. Test: `scanner/pipeline/test_runner.py::FinishedJobs::test_the_record_is_kept_in_the_private_state_folder`.
- A job marked abandoned is never run. Test: `scanner/pipeline/test_runner.py::Hostile::test_an_abandoned_job_id_is_never_run`.
- A cancelled job stores and publishes nothing: no snapshot, no report, no change to the scan database, A cancel stops every process the step started, including tools in a process group of their own. The runner looks only at the marker's name. Tests: `scanner/pipeline/test_runner.py::CancelJobs::test_cancel_during_recon_stores_and_publishes_nothing`, `scanner/pipeline/test_runner.py::CancelJobs::test_cancel_after_recon_returned_but_before_ingest_takes_effect`, `scanner/pipeline/test_runner.py::CancelJobs::test_marker_content_is_never_read`, `scanner/pipeline/test_runner.py::CancelStopsTheStep::test_a_step_that_ignores_sigterm_is_killed_after_the_grace_period`, `scanner/tests/run_shim_tests.sh` checks "X cancel-kill: no process of the step's session is left".
- A version watch can carry only an id, a name, a product from a fixed table, CVE ids, version floors, and host names: no pattern, header, path, or URL. Test: `scanner/pipeline/test_version_watch.py::WatchRules::test_no_field_can_carry_a_pattern_path_or_url`.

What it can still do:

- Replace the scope. Every job carries the full scope and replaces the scanner's current one, so a wrong scope changes what is verified and scanned, always within the DNS proof.
- Set any host's asset importance, which moves the impact of its findings at the next ingest (see above).
- Queue many valid jobs. The scanner runs one at a time.
- Put more than 1,000 files in the `jobs` folder. The brain then treats the scanner as busy and refuses to queue (it fails closed).
- Rely on an old host approval, which does not expire: it lasts until an administrator removes the name.

## Out of scope

- **Anyone with Docker access or root on the host.** They control every container and volume. For example, `docker exec -u 0` into the scanner gets its start-up capabilities and can change the firewall, and anyone who can read the scanner's data volume can read the install secret.
- **An administrator acting in bad faith.** Every account is an administrator; the audit log records what each one does.
- **The scan targets' own security.** Momus reports what it finds; it does not protect the sites it scans.
- **The model provider, NVD, and the services listed in `docs/data-flows.md`.** What they do with data sent to them is governed by their own terms.
- **The cloud deployment examples** under `deploy/`, beyond what their READMEs state.
