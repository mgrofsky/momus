# Brain HTTP API

The brain serves a JSON API under `/api/v1/` with the same accounts, sessions, and data as its web pages. This page
lists every route, how a client signs in, the anti-forgery rules, request bodies, response shapes, status codes, and
error forms, for anyone who writes a script or client against the brain. The routes are defined in
`brain/app/api.py`, `brain/app/jobs.py` (`register_api`), and `brain/app/analyst/web.py`.

## Signing in and the session

There is no API sign-in route and no API key. A client signs in through the same form a browser uses, keeps the
session cookie, and reads the anti-forgery token from the API:

1. `GET /login`. The response sets the pre-session cookie (`momus_pre`) and contains a form whose hidden field `csrf`
   holds the same value.
2. `POST /login` as `application/x-www-form-urlencoded` with the fields `username`, `password`, `next` (a local path
   such as `/`), and `csrf` (the value from the `GET /login` answer), sending the `momus_pre` cookie, an `Origin` header from
   `MOMUS_ALLOWED_ORIGINS`, and a `Content-Length` header of at most 16 KiB (no `Transfer-Encoding`). On success the
   answer is a `303` redirect that sets the session cookie `momus_session`. A wrong name or password gives `400`, too
   many failures give `429`, and a sign-in refused because the server is busy hashing gives `503`; each of these
   answers is an HTML page.
   For an account with two-step sign-in, the answer to a right password is instead a `303` redirect to `/login/code`
   that sets the pending sign-in cookie `momus_signin` (no session yet). Then `POST /login/code` with the fields
   `code` (a current TOTP code or an unused backup code) and `csrf` (the same pre-session value), sending the
   `momus_pre` and `momus_signin` cookies, an allowed `Origin`, and a `Content-Length` of at most 16 KiB. On success
   the answer is a `303` redirect that sets `momus_session`, as above. A wrong or used code, and an unknown, expired,
   or used-up pending sign-in, give `400`; too many wrong codes give `429`; busy gives `503`. A pending sign-in allows
   5 codes within 5 minutes; then start again at step 2. The brain has no API keys or API tokens: scripts sign in
   through these same steps, and nothing else about the session or the API changes.
3. `GET /api/v1/me` with the session cookie. The answer holds `csrf_token`, the session's anti-forgery token.
4. Send the session cookie with every request, and with every state-changing request also the headers
   `X-CSRF-Token: <csrf_token>` and `Origin: <an allowed origin>`.

| Item | Value |
|---|---|
| Session cookie | `momus_session`; `__Host-momus_session` when `MOMUS_COOKIE_SECURE=1` |
| Pre-session cookie (sign-in form only) | `momus_pre`; `__Host-momus_pre` when `MOMUS_COOKIE_SECURE=1` |
| Pending sign-in cookie (two-step sign-in only) | `momus_signin`; `__Secure-momus_signin` when `MOMUS_COOKIE_SECURE=1`. `HttpOnly`, `SameSite=Strict`, `Path=/login/code`, `Max-Age=300`, `Secure` as the session cookie. It opens only the code step. |
| Cookie flags | `HttpOnly`, `SameSite=Strict`, `Path=/`, and `Secure` when `MOMUS_COOKIE_SECURE=1` |
| Idle timeout | `MOMUS_SESSION_IDLE_MINUTES`, default 30 (5 to 1,440) |
| Absolute lifetime | `MOMUS_SESSION_MAX_HOURS`, default 12 (1 to 168) |
| Anti-forgery token | one random token per session, returned by `GET /api/v1/me` as `csrf_token` |
| Sign out | `POST /logout` (a page route) with the token and an allowed `Origin`; changing the password signs out every other session |
| Two-step sign-in required | With `MOMUS_REQUIRE_TOTP=1`, a session of an account without TOTP gets `403` with `{"error": "Set up two-step sign-in first: ..."}` from every API route until the account has set TOTP up on `/settings/totp` |

The brain stores only a hash of the session token. An expired session is deleted when it is next presented. Every
account has the role `admin`; the API has no finer permissions, so any signed-in account can call every route.

## Rules for every request

These are enforced for every path, in this order:

1. **Origin.** Every request whose method is not `GET` or `HEAD` must carry an `Origin` header that equals one of
   `MOMUS_ALLOWED_ORIGINS` (compared without case and without a trailing `/`; default `http://127.0.0.1:8080` and
   `http://localhost:8080`). Without an `Origin` header, the scheme, host, and port of the `Referer` header are used
   instead. Otherwise: `403`.
2. **Session.** Every path except `/login`, `/bootstrap`, `/static/`, and `/favicon.ico` needs a valid session cookie. Otherwise, under
   `/api/`: `401` with `{"error": "sign in first"}`.
3. **Anti-forgery token.** Every request whose method is not `GET` or `HEAD` must carry the session's token, in the
   `X-CSRF-Token` header (or, for a form-encoded or multipart body, in a form field named `csrf`). Otherwise: `403`.

API requests with a body send JSON (`Content-Type: application/json`).

## Responses and errors

- **Success.** A JSON object, written compactly, with `<`, `>`, and `&` written as the JSON escapes `\u003c`, `\u003e`, and
  `\u0026`, so no response holds a live HTML tag. Every response has `Cache-Control: no-store` and the brain's security headers
  (`Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and others).
- **Errors.** Every error under `/api/` is `{"error": "<fixed text>"}`. Error texts never repeat what the client sent.

| Status | When | `error` |
|---|---|---|
| `400` | the request was understood but refused (route-specific text in the tables below) | a fixed sentence |
| `401` | no valid session | `sign in first` |
| `403` | `Origin` (or `Referer`) not allowed | `Cross-site request refused: the Origin is not one of this instance's addresses.` |
| `403` | anti-forgery token missing or wrong | `The anti-forgery token is missing or wrong. Reload the page and try again.` |
| `404` | the object does not exist (route-specific), or an unknown path after sign-in | a fixed sentence, or `Not Found` |
| `409` | the action conflicts with the current state (a job is in flight, a proposal was already decided, and so on) | a fixed sentence |
| `422` | a body, path, or query value is missing, has the wrong type, or is out of range | `The request had a missing or invalid value.` |
| `500` | an unexpected server error (its type is logged, nothing else) | `Something went wrong on the server. The error was logged (type only).` |
| `503` | a query on the scan snapshot ran past `MOMUS_SNAPSHOT_QUERY_SECONDS` | `Reading the scan snapshot took longer than <n> seconds, so this request was stopped. ...` |

Read routes that depend on the scan snapshot return a `snapshot` object (`state`, `message`, `run_id`, `created_at`,
`sha256`, `folder`). When there is no usable snapshot, `state` says why (`missing`, `empty`, `none`, `bad-pointer`,
`mismatch`, `too-large`, `refused`, or `unreadable`) and the lists are empty.

## Path parameters

| Parameter | Rule (a value that fails gives `422`) |
|---|---|
| `{key}` (finding key) | `[0-9a-f]{8,64}` |
| `{host}` | `[a-z0-9_.-]{1,253}` |
| `{watch_id}` | `[a-z0-9][a-z0-9-]{0,30}[a-z0-9]` |
| `{agent_run_id}`, `{proposal_id}` | an integer from 1 to 10^12 |

## Routes

The tables list every route. "Body" fields are JSON keys; a field marked optional may be left out. In the Response
column, braces with bare names (such as `{"ok": true, "job_id", "type"}`) list the keys of the response object; they
are not literal JSON. Every route needs a
session; every `POST` also needs `Origin` and `X-CSRF-Token`.

### Account and instance

| Method and path | Body | Response | Route errors |
|---|---|---|---|
| `GET /api/v1/me` | | `{"username", "role", "csrf_token"}` | |
| `GET /api/v1/settings` | | `{"instance": {...}, "analyst": {...}, "sessions": [...]}`. `instance`: the configuration (folders, allowed origins, cookie and session settings, sign-in limits, snapshot limits, trusted proxy, scheduler, lab mode, schema version, folder states, model provider and model). `analyst`: the analyst's configuration (for Vertex AI also `project` and `credentials_file`, which says only whether the key file was read, never its path or content), `ready` and `problem` (the one setting that is missing, as a fixed sentence), today's usage, the data statement, its SHA-256 (`statement_sha256`, the value the Settings form and `POST /api/v1/settings/analyst/consent` send), and its confirmation. `sessions`: this account's sessions, each `{"created_at", "last_seen_at", "address", "user_agent", "id"}`, newest first. | |
| `POST /api/v1/settings/password` | `current` (string, at most 1,024), `new` (string, at most 1,024), `code` (string, at most 64; a current TOTP code or a backup code, needed when the account has two-step sign-in) | `{"ok": true, "other_sessions_signed_out": <n>}` | `400` wrong current password, the new one breaks the rules, or a missing, wrong, or used code |
| `POST /api/v1/settings/accounts` | `username` (1 to 64 characters), `password` (at most 1,024) | `{"ok": true}` | `400` invalid, reserved, or taken name, or a password that breaks the rules |
| `POST /api/v1/settings/sessions/revoke` | `session_id` (exactly 16 characters: an `id` from `GET /api/v1/settings`) | `{"ok": true}` | `400` `Unknown session.` |
| `GET /api/v1/audit` | query: `action` (an audit action name; any other value is ignored), `actor` and `q` (text, first 100 characters used), `before` (integer, at least 1) | `{"entries": [{"id", "at", "actor", "action", "target", "detail", "address"}], "next_before"}`: at most 200 entries, newest first. Pass `next_before` as `before` for older ones; it is `null` on the last page. | |
| `GET /api/v1/openapi.json` | | the OpenAPI document of these routes (request bodies and parameters; it describes no response shapes) | |

### Findings, assets, and domains (from the scan snapshot)

| Method and path | Body or query | Response | Route errors |
|---|---|---|---|
| `GET /api/v1/overview` | | `{"snapshot", "scanner", "counts", "latest", "trend", "top"}`: open findings per band, the latest scored run's summary, the last 20 scored run summaries (the latest included), the top three open findings with their marks, the scanner heartbeat with `age_seconds` and `stale` | |
| `GET /api/v1/findings` | query: `band` (`Critical`, `High`, `Medium`, `Low`, `Info`), `state` (`open`, `fixed`, `new`, `reopened`, `persistent`), `domain`, `class`, `source` (`dns`, `http`, `nmap`, `sslscan`, `nuclei`), `confidence` (`confirmed`, `likely`, `possible`), `marked` (`any`, `marked`, `unmarked`), `sort` (`priority` (default), `score`, `host`, `title`, `first_seen`, `last_seen`, `source`), `page` (integer, clamped to 1 to 10,000). An unknown `band`, `state`, or `source` is ignored. | `{"snapshot", "rows", "total", "facets": {"domains", "classes"}, "filters", "no_authorized_host"}`; 100 rows per page, each with its current `mark` and the fields of a finding object (below). `no_authorized_host` is `true` while no host is approved or otherwise authorized for the port scan, TLS scan, and templates (the Findings page then says so and links the Scope page) | `422` for a `confidence`, `marked`, or `sort` value outside the list |
| `GET /api/v1/findings/{key}` | query: `hist_page` (1 to 10,000) | `{"finding", "description", "remediation", "matched", "verification", "tags", "references", "score", "evidence_text", "triage", "history", "history_page", "history_more", "evidence_fp", "mark", "mark_history"}` | `404` `No such finding in the current snapshot.` |
| `POST /api/v1/findings/{key}/mark` | `kind` (`false_positive`, `accepted_risk`, `duplicate`), `reason` (3 to 2,000 characters), `evidence_fp` (1 to 64 characters: the `evidence_fp` from `GET /api/v1/findings/{key}`) | `{"ok": true}` | `400`, for example `The evidence changed since this page was shown. Nothing was saved: review the finding again.` A mark never changes a finding's score, verdict, or status. |
| `POST /api/v1/findings/{key}/unmark` | none | `{"ok": true}` | `400` `That finding has no mark.` |

Every finding object (each row of `GET /api/v1/findings`, `finding` in `GET /api/v1/findings/{key}`, `top` in the overview, and `findings` of an asset) has these fields from scoring ([likelihood and impact](../likelihood-and-impact.md)):

| Field | Value |
|---|---|
| `impact`, `likelihood` | 1 to 5 |
| `impact_label`, `likelihood_label` | `Very low`, `Low`, `Medium`, `High`, `Very high`; `null` when the number is missing |
| `confidence` | `confirmed`, `likely`, `possible`, or `null` when none was recorded or the recorded value is not one of the three |
| `reasons` | a list of `{"code", "part", "sets", "value", "sentence"}`: a code from the fixed vocabulary, the part it explains (`likelihood`, `impact`, `confidence`), whether it decided the number, a number or `null`, and the brain's sentence for it; `null` when no valid list was recorded |

| Method and path | Body or query | Response | Route errors |
|---|---|---|---|
| `GET /api/v1/assets` | | `{"snapshot", "run_id", "rows"}`: the inventory of the latest run with assets. Each row carries `importance`, the host's [asset importance](../likelihood-and-impact.md#asset-importance) as the brain stores it (`low`, `normal`, `high`, or `critical`). | |
| `GET /api/v1/assets/{host}` | query: `cert_page`, `tls_page` (1 to 10,000), `cand_recent`, `cand_kev` (booleans), `cand_page` (1 to 400) | `{"run_id", "asset", "profile", "components", "certificates", "certificates_page", "certificates_more", "tls", "tls_page", "tls_more", "ports", "endpoints", "dns", "findings", "candidates", "importance"}`. `importance` is `{"setting", "scored_with"}`: the host's asset importance as the brain stores it, and the importance the newest scored run applied to its findings (`null` when the snapshot does not record it). `candidates` is the host's candidate CVEs (below): `{"rows", "count", "total", "page", "more", "filters", "feeds", "truncated"}`, 50 rows per page, `count` after the filters and `total` before them. Each component carries `lookup`, its vulnerability lookup: `{"state", "reason", "product", "count", "words"}`. `state` is `looked-up`, `waiting`, `failed`, or `not-looked-up`; `reason` one of `looked-up`, `incomplete`, `waiting`, `cap` (more than 500 lookups wanted), `failed`, `not-in-map`, `no-version`, `version-form`, `openssl-1`, `host-versions` (the host reports more than 3 versions of the product), `host-cap` (the host already has 12 lookups), `off`, `proxy-invalid`, `unconfirmed`; `product` the product map's id (`null` for a name not in the map); `count` the CVEs that match the version (`null` until an answer is stored); `words` the state as the asset page shows it. | `404` `No such host in the current snapshot.` |
| `GET /api/v1/domains` | | `{"snapshot", "run_id", "rows"}`: email and DNS posture per domain | |
| `GET /api/v1/candidates` | query: `recent` (published in the last 30 days), `kev` (known exploited only), `new` (first matched since your marker), all booleans; `product` (a product map id; another value is ignored); `page` (1 to 400) | `{"rows", "count", "page", "more", "products", "filters", "feeds", "truncated"}`: candidate CVEs across the estate, one row per CVE, 50 per page, in the candidate order. Each row has the candidate fields below without `product`, `product_name`, `version`, and `range`, plus `versions` (`[{"product", "product_name", "version", "range", "range_unclear", "hosts"}]`), `host_count`, `hosts` (the first 50 names), `hosts_more`, and `importance`, the highest asset importance among the CVE's hosts, which the row's impact counts. | `422` for a `product` outside the id form |

A candidate CVE ([likelihood and impact](../likelihood-and-impact.md#candidate-cves)) is a version match, not a finding; it is never in the findings, their counts, or the overview. Each candidate row has `id`, `product` (a product map id), `product_name`, `version`, `published` (`YYYY-MM-DD` or `null`), `severity` and `score` (NVD's CVSS severity and base score), `cvss_version`, `known_exploited`, `kev_added`, `kev_source` (`list`: CISA's list as the scanner published it; `nvd`: the NVD record, when no list is loaded), `epss` (`null` without a record) and `epss_pct`, `range` and `range_unclear`, `importance` (the asset importance the impact counts), `likelihood`, `impact`, `likelihood_label`, `impact_label`, `confidence` (always `possible`), `confidence_label`, and `reasons` and `by_part` as for findings, with the candidate's own reason `version_match`. `check` is
`{"code", "words"}`: `available` ("check available"), `active` ("check available (active profile)"), `none` ("no check
in the pinned set"), or `unknown` ("not known", no template index loaded). `checked` is `null`, `{"state": "confirmed",
"finding", "host"}` (an open finding of the newest snapshot on one of the row's hosts carries the CVE), or
`{"state": "not-observed", "date"}` (the newest targeted check of the row's hosts ran and did not match). `check_form`
is `{"allowed", "why", "hosts", "checked_hosts"}`: whether a targeted check can be queued for the row, and on how many
of its authorized hosts (at most 50). A host is authorized when the snapshot classes it `owned`, `cdn_fronted`, or
`third_party` and it is not waiting for approval; a check may name a host only when it is also in the newest full run
(the newest `full`, `recheck`, or `cve-check` run of the snapshot that holds a complete snapshot). `why` is
`no approved host` when none of the row's hosts is authorized, and `after the next full run` when some are but no such
run holds them yet; `POST /api/v1/jobs` then refuses a `cve-check` naming such a host with `409` and that sentence. `feeds` is `{"loaded", "kev_version", "epss_date", "kev_source"}`; `truncated` is true when a cap cut the list.

### Runs and jobs

| Method and path | Body or query | Response | Route errors |
|---|---|---|---|
| `GET /api/v1/runs` | query: `runs_page`, `jobs_page` (1 to 10,000) | `{"jobs", "jobs_page", "jobs_more", "scan_runs", "runs_page", "runs_more", "snapshot", "scanner", "abandonable", "cancellable", "cancelling", "queue"}`. `jobs`: 50 per page, from the scanner's status files and the brain's own job rows (a `rejected` job has `refusal`, the scanner's fixed code or `unknown`, and `reason`, the brain's fixed sentence for that code, never the status file's text; any other job has `refusal` `null`; a job with no status yet has `state` `written` or `abandoned`; a job not final whose cancel was asked has `state` `cancelling`). Each job has `cancellable` (a Cancel run button applies to it) and `cancel_note` (a sentence when a cancel was asked but the job ended otherwise, or `null`). A `full` or `recheck` job has `domains` (`{"scanned", "pending"}` from its status counts, or `null`), and each job with a status file has `hosts`: `{"scanned", "waiting", "scanned_text", "waiting_text"}` for a done `full` or `recheck` job whose status has both host counts (the texts are "N host(s) scanned" and "M waiting for approval", as the job page and the Runs list show them), otherwise `null`. Each of `scan_runs` has `kind` (as the scanner recorded it; for a run from before the `kind` column, `inventory` when `inventory_only` is 1 and `full` otherwise) and `job_type` (the type of the brain's job with that id, or `null`). A `cve-check` job also has `cve_check`, as its status file gives it (per CVE id `templates`, `matched` and `not_completed` host positions, `skipped`; per host `index` and `outcome`), and `check`, the same with host names from the brain's own job document: `{"cves": [{"id", "templates", "skipped", "skipped_words", "matched", "not_completed"}], "hosts": [{"host", "outcome"}]}`, the outcome one of `matched`, `not observed`, `not completed`, `no known endpoint`, `not run`. `abandonable`: ids that may be marked abandoned. `cancellable`: the id of the job in flight when it may be cancelled, or `null`. `cancelling`: the id of the job in flight when its cancel was asked, or `null`. `queue`: `{"ready", "busy", "why", "forms", "lab", "sync_pending"}`; each of `forms` is `{"type", "label", "enabled", "note"}`: `note` is a sentence about that job type or `null`. | |
| `POST /api/v1/jobs` | `type` (`inventory`, `full`, `recheck`, `version-watch`, `retention`, `update-templates`, `scope-sync`, `cve-check`), `retention_days` (optional, 1 to 3,650, default 30; used by `retention`), `cves` and `hosts` (`cve-check` only, both required there: 1 to 20 CVE ids and 1 to 50 host names, each host in the newest snapshot and in its newest full run; the scanner's rules, see the job format reference) | `{"ok": true, "job_id", "type", "inventory_only"}`. `inventory_only` is `true` for an `inventory` job, which lists and fingerprints hosts only, and `false` for every other type. | `409` when the job cannot be queued, for example `A job is in flight (<job id>). The scanner runs one job at a time; queue this after it ends.`; for `cve-check` also `Choose one to 20 CVE ids and one to 50 host names; nothing was queued.`, `The pinned template set has no check for <CVE id>; nothing was queued.`, `The check for <CVE id> needs the active check profile (Scope page); nothing was queued.`, `A host is not in the newest snapshot; nothing was queued.`, `No template index is loaded yet; nothing was queued.`, and `A host is not approved for templates; nothing was queued. Approve the hosts waiting on the Scope page first.` `422` for `cves` or `hosts` on another type, or more than 20 or 50 of them. |
| `POST /api/v1/jobs/{job_id}/cancel` | `confirm` (boolean; must be `true`) | `{"ok": true, "job_id", "state": "cancelling"}`. The brain writes `<job id>.cancel` in the jobs folder and an audit entry (`job-cancel`); the scanner stops the job, or never starts it, and publishes `cancelled`. A job that has begun storing its results finishes. | `404` `No job with that id was written by this brain.`; `409` `This job has already ended; there is nothing to cancel.`, `A cancel was already asked for this job; the scanner stops it at its next check.`, `This job is marked abandoned; the scanner never runs it.`, or `Confirm that this run should be stopped.` |
| `POST /api/v1/jobs/abandon` | `job_id` (2 to 64 characters), `confirm` (boolean; must be `true`) | `{"ok": true, "job_id"}` | `409`, for example when the job already has a final status, the scanner reports it as running, or `confirm` is not `true` |

### Scope

| Method and path | Body | Response | Route errors |
|---|---|---|---|
| `GET /api/v1/scope` | | `{"domains", "scope_status_at", "notice", "exclusions", "owned_ranges", "approved_hosts", "profile", "snapshot", "scanner", "sync_pending", "lab", "waiting", "waiting_sha256", "domain_counts"}`. Each domain carries `published`, the scanner's entry from `scope_status.json` (the TXT record and state). `waiting`: the hosts waiting for approval, in name order, each `{"hostname", "class", "ips", "unknown_reason"}`: the hosts the newest snapshot classes `unverified` and the hosts in the scanner's `held_back.json`, less the approved hosts; `unknown_reason` is `true` when `held_back.json` gives a reason the brain does not know. `waiting_sha256` is the SHA-256 of the `waiting` host names in name order, joined by newlines (no newline at the end). `domain_counts`: `{"job_id", "scanned", "pending"}` from the newest `full` or `recheck` job whose status has the domain counts, or `null`. | |
| `POST /api/v1/scope/domains` | `name` (1 to 253 characters), `statement` (boolean; must be `true`, confirming the ownership statement), `kind` (optional: `domain` (default) or `lab`, lab mode only) | `{"ok": true, "name", "scope_sync_pending"}`. Adding a domain queues a `scope-sync` job when the scanner is idle; otherwise `scope_sync_pending` is `true` and the job is queued later. | `400` |
| `POST /api/v1/scope/domains/remove` | `name` (1 to 253 characters) | `{"ok": true}` | `400` |
| `POST /api/v1/scope/check-now` | none | `{"ok": true, "job_id"}`: a `scope-sync` job was queued | `409` when it cannot be queued |
| `POST /api/v1/scope/entries` | `kind` (`exclusion`, `range`, `host`), `value` (1 to 300 characters), `action` (optional: `add` (default) or `remove`) | `{"ok": true, "value"}` (the value as stored) | `400` |
| `POST /api/v1/scope/unverified/approve-all` | `confirm` (`true`; a strict boolean), `hosts` (the host names of `waiting` in `GET /api/v1/scope`, any order; at most 10,000 names of at most 300 characters) | `{"ok": true, "approved", "count"}`: every listed host was added to the approved hosts in one transaction, with one `host-approve` audit entry per host | `400` `Tick the box to confirm approving every listed host.` without `confirm`; `409` with a fixed sentence when `hosts` is not the current list, a listed name is not valid, no host is waiting, or the approved hosts would pass 5,000. Nothing changes on a refusal. |
| `POST /api/v1/assets/importance` | `host` (a host name, checked with the scope's rule; a host of the newest snapshot or one already set), `importance` (`low`, `normal`, `high`, `critical`) | `{"ok": true, "changed", "host", "importance"}`. Normal removes the setting. Each change writes one audit entry (`importance-change`) with the old and new value. Every job carries the settings; findings follow at the next scan, candidate CVEs at once. | `400` with a fixed sentence: not one of the four values, not a valid host name, not in the newest snapshot, or more than 1,000 hosts set |
| `POST /api/v1/scope/profile` | `check_profile` (`safe`, `active`), `rate_profile` (`low`, `normal`, `fast`), `evidence` (`minimal`, `excerpt`); each optional | `{"ok": true, "changed", "profile"}` | `400` |

### Schedules

| Method and path | Body | Response | Route errors |
|---|---|---|---|
| `GET /api/v1/schedules` | | `{"rows", "now"}`. Each row: `kind`, `enabled`, `hour`, `minute`, `day_of_month`, `last_slot`, `last_outcome`, `updated_by`, `updated_at`, `next_run` (`null` when disabled). Times are UTC. | |
| `POST /api/v1/schedules` | `kind` (`daily-recheck`, `monthly-full`, `daily-version-watch`), `enabled` (boolean), `hour` (0 to 23), `minute` (0 to 59), `day_of_month` (optional, 1 to 31, default 1; used by `monthly-full` only) | the same shape as `GET /api/v1/schedules` | `400` |

Schedules queue jobs only when the brain runs with `MOMUS_SCHEDULER=1`.

### Version watch

| Method and path | Body | Response | Route errors |
|---|---|---|---|
| `GET /api/v1/version-watch` | | `{"watches", "retired", "folder", "max_watches", "full", "probe", "products"}`. Each watch is its definition plus `product_name`, `floor_texts`, `latest` (`{"date", "generated_at", "job_id", "headline"}` or `null`), and `suspect`. `retired`: result folders of watches that are not defined. | |
| `GET /api/v1/version-watch/{watch_id}` | | `{"id", "watched", "definition", "folder", "result", "suspect", "dates", "probe", "products", "nvd"}`. `result` is the checked result document described in the version-watch schema reference. `nvd` is the read-only vulnerability-lookup data: `{"state", "words", "next_try", "notice", "product", "versions", "suggestions", "per_cve"}`. `state` is `off`, `proxy-invalid`, `unconfirmed`, `on`, or `failed` (with `off` nothing else is filled in). Each of `versions` is `{"version", "state", "words", "count", "unclear", "known_exploited", "answered_at", "nvd_total", "skipped", "cves"}`, its `state` `waiting`, `answered`, `incomplete`, or `failed`, and each of `cves` `{"id", "url", "severity", "score", "cvss_version", "published", "range", "fixed", "range_unclear", "kev_added", "kev_due", "kev_name", "kev_action", "description", "description_shortened", "vuln_status"}`, the candidate CVEs as NVD gives them. `suggestions`: `{"branch", "release", "source", "url", "floor"}` per branch. Nothing here changes `result`. | `404` `No such watch, and no published results under that id.` |
| `POST /api/v1/version-watch/watches` | one watch object: `id`, `name`, `product`, `cves`, `floors`, and optional `hosts`, with exactly the rules of `options.watches[]` in the job format reference. Values are not converted: a number sent as a string is refused. | `{"ok": true, "outcome", "watch"}`; `outcome` is `added`, `edited`, or `unchanged`; `watch` is the normalized watch | `400` with a fixed sentence naming the problem, or when 20 watches exist already; `422` when the body is not a JSON object |
| `POST /api/v1/version-watch/watches/{watch_id}/remove` | `confirm` (must be the JSON boolean `true`) | `{"ok": true}`. The published results stay until the scanner's retention removes them. | `400` `Tick the box to confirm the removal.`; `404` `No such watch.` |

### Analyst

| Method and path | Body | Response | Route errors |
|---|---|---|---|
| `GET /api/v1/analyst` | | `{"state", "brief_domains", "brief", "report", "pending", "decided", "chats", "runs", "runs_page", "runs_more"}`. `brief_domains`: the verified domains a brief or a report can be limited to, sorted. `report`: the latest finished vulnerability report, or `null`; its `facts.basis` is the application's basis, `result` the model's report after the validator, `cve_facts` the brain's known-exploited flag and date, EPSS, CVSS, severity and published date per CVE id it names, `product_names` the product map's names, and `report_limits` the brain's fixed limit sentences. Each run object has `scope_domain` (`null` for all domains, including every run stored before the scope existed) and `scope` (`all domains` or the domain). | |
| `GET /api/v1/analyst/runs/{agent_run_id}` | | the run row (with `scope_domain` and `scope`; `kind` is `brief`, `chat`, or `report`) plus `outcome_text`, `steps` (at most 200), `proposals`, and `messages` (at most 200); a finished report also has `cve_facts`, `product_names`, and `report_limits` as in `GET /api/v1/analyst` | `404` `No such analyst run.` |
| `GET /api/v1/analyst/proposals/{proposal_id}` | | `{"proposal", "finding", "evidence_changed", "mark", "shown_evidence_fp", "shown_snapshot_sha256", "out_of_date", "run_instruction_warning", "instruction_warning"}` | `404` `No such proposal.` |
| `POST /api/v1/analyst/brief` | none, or `domain`: `""` for all domains (the default) or one of `brief_domains` | `{"agent_run_id"}` | `409` when a run cannot start (fixed sentence); for a domain that is not one of the verified domains of the scope table, `Choose all domains or one verified domain from the list.` |
| `POST /api/v1/analyst/report` | none, or `domain`: `""` for all domains (the default) or one of `brief_domains` | `{"agent_run_id"}` | `409` when a run cannot start (fixed sentence), with the same domain sentence as `POST /api/v1/analyst/brief` |
| `POST /api/v1/analyst/chat` | `question` (1 to 2,000 characters) | `{"agent_run_id"}` | `409` when a run cannot start |
| `POST /api/v1/analyst/proposals/{proposal_id}/decide` | `decision` (`accept`, `reject`, `close`); for `accept` also `evidence_fp` and `snapshot_sha256` (each at most 64 characters): the `shown_evidence_fp` and `shown_snapshot_sha256` from `GET /api/v1/analyst/proposals/{proposal_id}` | `{"outcome"}`: `mark` or `note` (accepted), `rejected`, or `closed` | `409`, for example when the proposal was already decided, is out of date (it can then only be closed), or the evidence or snapshot changed since it was shown |
| `POST /api/v1/settings/analyst/consent` | `confirm` (must be the JSON boolean `true`) and `statement_sha256` (at most 64 characters): the `analyst.statement_sha256` from `GET /api/v1/settings`, the statement the caller read | `{"confirmed": true, "statement"}` | `400` when `confirm` is not `true`; `409` when there is no usable model provider to confirm, or when `statement_sha256` is missing or is not the SHA-256 of the statement as it reads when the request arrives (`The statement changed since this page was loaded, so nothing was confirmed. Read the statement below again and confirm it if you agree.`) |

### API documentation page

`GET /api/docs` (outside `/api/v1/`, signed-in users only) is an HTML page that lists every route in the OpenAPI
document with its method, path, and one-line summary. It and `/api/v1/openapi.json` are not themselves listed there.

## Example

Queue an inventory job (the origin, cookie, and token values are placeholders):

```
POST /api/v1/jobs HTTP/1.1
Host: 127.0.0.1:8080
Origin: http://127.0.0.1:8080
Cookie: momus_session=<session token>
X-CSRF-Token: <csrf_token from GET /api/v1/me>
Content-Type: application/json

{"type": "inventory"}
```

```json
{"ok": true, "job_id": "inv-20300101-100000-d4e5f6", "type": "inventory", "inventory_only": true}
```

The same request while another job has no final status:

```json
{"error": "A job is in flight (sync-20300101-090000-a1b2c3). The scanner runs one job at a time; queue this after it ends."}
```
