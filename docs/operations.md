# Operations

How to start Momus the first time, recover access, back it up, upgrade it, put it behind a reverse proxy, and find out why a scan found nothing. `docs/architecture.md` describes the containers, folders, and databases this page refers to.

## First start and the bootstrap token

Start the scanner and the brain:

    docker compose up -d --build

While no account exists, the brain prints a one-time **bootstrap token** to its log at every start:

    docker compose logs brain

The log lines say where to use it: the `/bootstrap` page at the first address in `MOMUS_ALLOWED_ORIGINS` (by default `http://127.0.0.1:8080/bootstrap`). Paste the token there and choose a username and password to create the first account.

- The token has no time limit. It works until it is used or until the brain restarts; each start replaces it with a new one until the first account exists.
- Only its SHA-256 is stored in the app database.
- Once the first account exists, the token is cleared, no new token is printed, and `/bootstrap` tells you to sign in instead.
- Further accounts are created by a signed-in user on the Settings page. Every account has the same admin role.

The first scan then goes in this order: add each domain on the Scope page and publish its DNS record until it shows
`verified`; queue an inventory or a full run on the Runs page; then review the hosts it found in the Scope page's "Hosts waiting
for approval" card and approve the ones you own; then queue a full run. Every full run scans the hosts in your owned
ranges, the approved hosts, and CDN and provider hosts by their class, and holds back the rest until an admin approves
them.

## Host recovery commands

Three commands help when nobody can sign in. They run inside the brain's container, so only someone with shell access to the host can use them. No web route reaches them, and nothing is sent over the network. `clear-login-delays` and `reset-password` each write one audit entry with the fixed actor `host-admin`; `disable-totp` writes one with the fixed actor `recovery`. The code is in `brain/tools/admin.py`.

    docker compose exec brain python -B -m tools.admin clear-login-delays [username]
    docker compose exec brain python -B -m tools.admin reset-password <username>
    docker compose exec brain python -B -m tools.admin disable-totp <username>

- **`clear-login-delays`** removes the failed sign-in attempts that the sign-in delay counts (and attempts left pending for more than five minutes), and the same for the failed code checks of two-step sign-in. With a username, it clears that username's failures and that account's code checks only, and reports how many failed attempts remain for other usernames: those can still hold the per-address delay. Without a username, it clears every username and address. Its output and audit entry give both counts.
- **`reset-password`** sets a new password for an existing account and ends every session of that account. The password is read from standard input: at a terminal it asks twice without echo; otherwise it reads one line. It is never taken from an argument or an environment variable, and it must pass the same rules as any password (`MOMUS_PASSWORD_MIN_LENGTH`). To pipe it in, add `-T`: `docker compose exec -T brain python -B -m tools.admin reset-password <username>`.
- **`disable-totp`** turns two-step sign-in off for an existing account, voids its backup codes, its enrolment in progress, and its pending sign-ins, removes its code checks (so its code delay ends), ends every session of that account, and prints one line. Use it when someone lost their authenticator device and their backup codes, or when the brain's install secret was lost. It refuses to run unless both the app database and the install secret are in `MOMUS_DATA_DIR`, as they are inside the brain container. The person signs in with the password alone afterwards (or, with `MOMUS_REQUIRE_TOTP=1`, sets TOTP up again before reaching anything else).

The commands refuse to run before the brain has created its database (start it once first). Exit codes: 0 done, 1 refused, 2 usage error.

## Two-step sign-in

Any account can add TOTP codes to its sign-in, on Settings, "Two-step sign-in" (`/settings/totp`):

1. Enter the current password and choose "Start setup". The page shows a key in Base32 and a QR code of it. Scan the QR code with an authenticator app, or type the key into it. The setup ends after 10 minutes if it is not finished, and can be started again; until it is finished the key signs nobody in, and only the session that started it sees the key.
2. Enter the six-digit code the app shows. TOTP is now on, the account's other sessions are signed out, and the page shows ten backup codes once. Each has the form `xxxxx-xxxxx` (ten characters from 32 letters and digits without `i`, `l`, `o`, or `u`: 50 random bits) and works once in place of a code. Store them away from the device.

From then on, sign-in has two steps: the password, then a code from the app or a backup code. A sign-in allows 5 codes within 5 minutes; after that, start again from the password. Failed code checks for the account (wrong codes, and wrong current passwords on the two-step sign-in pages) make each further check wait: 15 seconds, doubling up to an hour (or `MOMUS_LOGIN_MAX_DELAY_SECONDS` if that is longer). At the next successful sign-in, the first page says how many code checks failed since the previous sign-in and when the last one was; if they were not yours, someone knows your password: change it, and run `clear-login-delays <username>` to end the wait. When a backup code is used, the page that follows says how many are left. The Two-step sign-in page shows how many remain, makes a new set (which voids the old one), and turns TOTP off; both, and a password change, need the current password and a current code or a backup code. Turning TOTP on or off signs out the account's other sessions. The audit log records each of these actions, each backup code used, and each wrong code.

To require two-step sign-in for every account, set `MOMUS_REQUIRE_TOTP=1` in `.env` and restart the brain. An account without TOTP that passes its password then reaches only the enrolment page and sign-out until it has set TOTP up. The first account on a new install follows the same rule right after it is created.

The TOTP secrets are stored encrypted (AES-256-GCM) with a key derived from the brain's install secret, `/data/install_secret` in the `brain_data` volume. The brain creates it on first start with mode 600 and refuses to start if its permissions are opened up or its content is damaged. Keep it with the app database: the backup below copies both. If it is lost, no stored TOTP secret can be read, every code is refused, and each account with TOTP needs `disable-totp` (above) before it can sign in again. The brain makes a new install secret at its next start if the file is gone.

## Backup and restore

The state that matters lives in four Docker volumes:

| Volume | What it holds |
|---|---|
| `brain_data` | the app database (`brain.sqlite` and its write-ahead-log files), the brain's install secret (`install_secret`, which encrypts the stored TOTP secrets), and the brain's snapshot cache |
| `scan_data` | the scan database (`data/scan.sqlite`), the current scope, raw run output, reports, fetched templates, and the scanner's `state/` folder with the install secret and the record of finished jobs |
| `published` | job statuses, snapshots, reports, scope status, the heartbeat |
| `jobs` | job files not yet removed |

Compose names them `momus_<volume>`, for example `momus_brain_data`; `docker volume ls` shows them. The seeder's volumes (`seed`, `seed_scope`) need no backup: the scanner rewrites `seed_scope`, and the next seeder run rewrites `seed`.

**Take a consistent copy with both containers stopped.** Both databases are SQLite files. The app database runs in write-ahead-log mode, so copying `brain.sqlite` alone while the brain runs can miss committed changes that are still in the log. Stopping the containers and copying whole volumes avoids that. Write the backup to a folder outside the repository: the archives hold the install secret, password hashes, raw tool output, and scan results, and a folder inside the repository can be committed by mistake or end up in an image build context (`.gitignore` and `.dockerignore` exclude `backup/`, `backups/`, and `*.tar.gz`, but only as a second line of defense). For example, with the existing brain image (it includes `tar`) and no network:

    BACKUP="$HOME/momus-backups/$(date -u +%Y-%m-%d)"      # outside the repository
    docker compose stop
    mkdir -p "$BACKUP" && chmod 700 "$BACKUP"
    for v in brain_data scan_data published jobs; do
      docker run --rm --network none --user 0 -v "momus_$v:/from:ro" -v "$BACKUP:/to" \
        --entrypoint tar momus-brain -C /from -czf "/to/$v.tar.gz" .
    done
    docker compose start

The archives keep file owners and permissions; they are written as root on the host. If you cannot stop the brain, copy the app database only with SQLite's backup API (for example Python's `sqlite3.Connection.backup`), never with a plain file copy. Check a backup by restoring it into a separate Compose project before you rely on it.

**Protect the backup like a credential.** It holds the scanner's install secret (`state/install_secret` in `scan_data`). DNS proof tokens are derived from that secret, so another scanner install holding a copy would derive the same tokens and pass the DNS proof for your domains. The backup also holds the brain's install secret together with the TOTP secrets it encrypts, the scan results and stored evidence, the audit log, and the password and backup code hashes. Someone holding the backup can read every account's TOTP secret, so after a backup is lost or exposed, turn TOTP off and on again for every account (new secrets) and change the passwords.

**Restore all four volumes from the same backup, before starting either container.** They depend on each other: job records in the app database match statuses in `published`, and snapshots in `published` are copies of the scan database. Then start the scanner first and the brain second. At start the scanner marks jobs left running as `interrupted`, and for each job file still in the jobs folder that it has already finished, it publishes the recorded final status again, so the brain sees those jobs as ended on its first read. For example:

    BACKUP="$HOME/momus-backups/<the backup's folder>"      # the backup folder to restore from
    docker compose down                    # keeps the volumes; never add -v here
    docker compose up --no-start           # creates any missing volume
    for v in brain_data scan_data published jobs; do
      docker run --rm --network none --user 0 -v "momus_$v:/to" -v "$BACKUP:/from:ro" \
        --entrypoint sh momus-brain -c "find /to -mindepth 1 -delete && tar -C /to -xzpf /from/$v.tar.gz"
    done
    docker compose start scanner
    docker compose start brain

If `scan_data` is lost and cannot be restored, the scanner creates a new install secret at its next start. Every domain then returns to "pending" with a new token, the Scope page shows the new TXT record to publish, and nothing is scanned on a domain until its new record is in place.

## Storage: local volumes only

Keep every volume on a local disk. Network file shares (NFS, SMB, and the like) are unsupported for the volumes: SQLite's locking is not reliable on them, and write-ahead-log mode requires every process using the database to be on the same host.

## Upgrades and migrations

To upgrade, update your copy of the source and rebuild:

    docker compose up -d --build

- **App database:** at every start, the brain applies any migration in `brain/app/migrations/` that the database has not yet recorded, in number order. Each migration runs in its own transaction together with its version row. If one fails, its changes are not committed and the brain does not start.
- **Scan database:** the scanner's ingest step creates missing tables and adds missing columns each time it runs.
- **Downgrades do not work.** There are no reverse migrations, and an older brain does not check whether the database was migrated by a newer one. Take a backup (above) before every upgrade; to go back, restore that backup together with the older images.

## Updating the base images

The scanner's `FROM` line pins the Kali base image by digest. Kali is a rolling release, so move the pin at least monthly and whenever a security fix lands in a package the scanner uses. The steps are in `docs/base-image.md`. The brain and the seeder pin their Python base image by digest the same way (`brain/Dockerfile`, `seeder/Dockerfile`).

## Updating the nuclei templates

A scan never updates the templates. There are two ways to get newer ones:

- **An `update-templates` job.** On the Runs page, "Update the scanner's templates" queues one. The scanner downloads the template set from the internet through its egress firewall into its data volume, and switches to it only when the download finished and holds more than 1,000 templates; otherwise the job fails and the earlier set stays in use. Once such a job has succeeded, that downloaded set is used in preference to the set baked into the image, also after you rebuild the image; queue another `update-templates` job to refresh it. The Overview page shows the template count, the source ("update-templates job" or "baked into the image"), and the date.
- **A rebuild of the scanner image** without cache (`docker build --no-cache -t momus-scanner scanner/`) bakes in the version pinned in `scanner/Dockerfile`. To bake in a newer set, move the pin first (below).

`scanner/update-templates.sh` updates the image's own copy inside a throwaway container with a writable filesystem and network access:

    docker run --rm -it --user 10001 --entrypoint /app/scanner/update-templates.sh momus-scanner

With `--rm`, that update is discarded when the container exits: it changes neither the image nor any volume. It is useful to check that an update works; to keep newer templates, use one of the two ways above.

### Moving the pinned template set

`scanner/bump-templates.sh` moves the pin in `scanner/Dockerfile` to another [ProjectDiscovery release](https://github.com/projectdiscovery/nuclei-templates/releases):

    scanner/bump-templates.sh VERSION

It downloads, into a temporary folder, the tagged archive and the release's own checksum file, `nuclei-templates-VERSION_checksums.txt` (`--archive FILE` with `--checksums FILE` uses local copies instead; one needs the other). It refuses the bump, and changes no file, when either download fails, when the checksum file does not list the archive's name, `nuclei-templates-VERSION.tar.gz`, with exactly one digest, or when the archive's SHA-256 is not that digest. It also refuses when the archive is smaller than 1 MiB, holds more than 60,000 entries or more than 512 MiB uncompressed, is not a gzip-compressed tar whose entries are only regular files and folders under the one top folder `nuclei-templates-VERSION` (no absolute path, no `..`, no link) holding more than 1,000 `.yaml` files, when the version is not of the form `N.N.N`, or when that version is already pinned. The digest is read apart from any message and must be 64 lower-case hex characters. The script then builds the template index of the archive pinned now (checked against the pinned SHA-256; `--current-archive FILE` uses a local copy) and of the new one, and prints both counts. When the pinned archive cannot be fetched or does not match its SHA-256, the "index before" line says so, no index before is built, and the bump goes on. Only then does it rewrite the version and SHA-256 in the install line of `scanner/Dockerfile` and in the nuclei templates entry of `THIRD-PARTY-TOOLS.md`: both new texts are checked in full, written to new temporary files beside their targets, and only then renamed into place, so a failure before the renames leaves both files as they were. Last, it lists the other files that still name the old version, such as the diagrams' versions line and examples in the docs; it does not rewrite them.

Review the diff and the two counts, then rebuild the image. Its test is `bash scanner/tests/test_bump_templates.sh` (local fixture archives and a `curl` stand-in that always fails, so it uses no network).

In continuous integration every job builds the scanner image from `scanner/Dockerfile` with no cache, so a pull request that moves the pin downloads the new archive, checks its SHA-256, builds its index and products file, and runs it in the lab. `tests/e2e/run_demo.sh` checks that the full job's manifest names the pinned version (`nuclei_templates_version`).

## Retention

Raw tool output is kept in one folder per run in the scanner's data volume. A **retention** job (Runs page, "Queue retention clean-up", with a number of days from 1 to 3650, 30 by default) removes run folders older than that, except the most recent full run that was not cancelled and any run a recheck is based on. It also trims the published snapshots to `SCAN_KEEP_SNAPSHOTS` and removes version-watch folders whose newest result is older than 90 days. Retention never runs on a schedule: it runs only when someone queues it. It does not remove rows from the scan database. What is stored, and for how long, is in `docs/findings-and-evidence.md`.

## Running behind a reverse proxy with TLS

The brain serves plain HTTP on `127.0.0.1:8080`. To reach it from other machines, put a reverse proxy with TLS in front of it and set three settings in `.env` together.

**The three settings:**

- `MOMUS_ALLOWED_ORIGINS`: the public address the browser uses, for example `https://momus.example.internal`. Every state-changing request must carry an `Origin` (or, failing that, a `Referer`) that matches one of these addresses, or it is refused with status 403.
- `MOMUS_COOKIE_SECURE=1`: marks the session cookie `Secure` and gives it the `__Host-` name prefix, so the browser sends it only over HTTPS.
- `MOMUS_TRUSTED_PROXY`: the proxy's one IP address, as the brain sees it.

**Start-up checks:**

- An `https://` address in `MOMUS_ALLOWED_ORIGINS` with `MOMUS_COOKIE_SECURE` off: the brain refuses to start and logs why.
- An `https://` address in `MOMUS_ALLOWED_ORIGINS` with `MOMUS_TRUSTED_PROXY` empty: the brain starts, logs a warning, and shows the same warning on the Settings page.
- A `MOMUS_TRUSTED_PROXY` value that is not one IP address (a name, a range, or a list) leaves the setting off.
- While running, if a request carries `X-Forwarded-For` but does not come from the `MOMUS_TRUSTED_PROXY` address, the brain logs a warning once per start. This is the sign that the proxy's address has changed.

**Which client address the brain uses.** The sign-in limits and the audit log use the client's address. By default that is the address of the connection itself. When the connection comes from exactly the `MOMUS_TRUSTED_PROXY` address, the brain uses the **last** `X-Forwarded-For` entry, taken across all `X-Forwarded-For` header lines, which is the entry the proxy itself appended. Earlier entries are never used. If that last entry is not a bare IP address (brackets, a port, `unknown`), the proxy's own address is used and the brain logs that once per start. From any other connection, `X-Forwarded-For` is ignored. The setting trusts that one address completely: anything that can connect to the brain from it chooses the client address the limits and the audit log see, so make sure only the proxy can.

**When the setting is wrong.** If `MOMUS_TRUSTED_PROXY` is empty, or does not match the proxy's address, every client appears to come from the proxy's address. The sign-in limits then treat all users as one address: after twice `MOMUS_LOGIN_MAX_FAILURES` failed sign-ins (ten by default) from anyone, every further sign-in attempt, from everyone, has to wait, with a delay that doubles up to `MOMUS_LOGIN_MAX_DELAY_SECONDS`. The audit log records the proxy's address for every request. The brain warns about this in its log and on the Settings page; the sign-in page says nothing. The same sharing happens without a proxy when many clients reach the brain from one address, for example behind a NAT: anyone among them who fails ten times (by default) delays sign-in for all of them.

**Give the proxy a fixed address.** Compose gives a container a new address when it is recreated, and the setting must match exactly. `compose.yaml` gives `brain_net` no fixed subnet. `.env.example` shows one way: a `compose.override.yaml` beside `compose.yaml` that gives `brain_net` a fixed subnet and the proxy service a fixed address on it, for example:

    networks:  { brain_net: { ipam: { config: [ { subnet: 172.30.81.0/24 } ] } } }
    services:  { proxy: { networks: { brain_net: { ipv4_address: 172.30.81.10 } } } }

with `MOMUS_TRUSTED_PROXY=172.30.81.10`. The proxy then reaches the brain at `brain:8080` on that network.

**What the proxy must do:**

- Terminate TLS and forward requests to the brain.
- Append the client's address, as a bare IP address, as the last entry of `X-Forwarded-For`.
- Pass the browser's `Origin` and `Referer` headers and the cookies through unchanged.
- Send the sign-in post (`POST /login`) and the first-account post (`POST /bootstrap`) to the brain with a `Content-Length` header and no `Transfer-Encoding` header; it must not re-frame these bodies as chunked. The brain checks this before it reads the body: no `Content-Length`, a value that is not 1 to 7 ASCII digits, or any `Transfer-Encoding` header gets status 411; a body larger than 16 KiB gets status 413.

Put the UI behind a network control as well (a VPN, or an allow-list at the proxy or a firewall), not on the open internet.

## Watching a job

While a job is written, queued, or running, every signed-in page shows an activity strip below the top bar: the job type, its phase in words and the tool running, the run's host counts so far, the elapsed time, one sentence on when the pages' data changes, and a link to the job's page, where the live run view lists every phase. Overview, Findings, Assets, and Domains show only the published snapshot, which an inventory, full run, recheck, or cve-check publishes at its "Publish the snapshot" step near its end (an inventory adds hosts but no findings; version-watch, DNS proof, retention, and template jobs change none of the four). When the strip's scan job ends, those four pages fetch their data once without a reload; other pages, where you may be typing, offer a Reload link instead.

The strip refreshes itself every 4 seconds while a job is active. With no job active, a settled signed-in page sends one request to `/activity/live` every 20 seconds while its tab is visible, answered `204 No Content` until a job starts. These background requests, like the other live parts of pages, do not keep a session alive: a page left open is signed out after the idle timeout and moves itself to the sign-in page at its next request.

## When a scan finds nothing

Check these, in order:

1. **The job's status.** The Runs page shows each job's state and phase or reason; open the job for its exit codes, counts, and full reason. A rejected job shows the brain's fixed sentence for the scanner's refusal code (the file, its checks, its age, its date, or one of the targeted check's refusals); the scanner's log has the details. A job that failed or was rejected did not scan.
2. **DNS proof.** The Scope page shows each domain's verification state and the TXT record to publish. The scanner sends nothing to a domain that is not verified. "Check DNS proof now" queues a `scope-sync` job that checks again. When no domain passes the DNS proof, the run stops with "no apex passed the DNS proof check; nothing may be scanned" in the run's `recon.log`.
3. **Hosts waiting for approval.** A full run discovers and fingerprints every host, then holds back each live host classed `unverified` (no address in your owned ranges, no CDN or provider match, and not an approved host). Those hosts get no port scan, TLS scan, or templates. The job's page and the Runs list show "N host(s) scanned, M waiting for approval", and the waiting count links to the Scope page's "Hosts waiting for approval" card, where "Approve" adds one host and "Approve all" adds every listed host. The next full run scans them. A recheck holds back the same hosts, and a targeted check naming a waiting host is refused whole before anything is sent.
4. **Scope.** Exclusions remove hosts and addresses. The port scan runs only on addresses inside your owned ranges or on hosts listed as approved hosts. A host classed `unverified` waits for approval (item 3) ([scope and authorization](scope-and-authorization.md#9-host-classes-and-what-each-receives)). In the run folder, `scope_rejected.jsonl` lists every rejection by the scope checks, and `coverage/<source>.txt` lists the hosts handed to each tool.
5. **Addresses and the firewall.** A host is probed only when every one of its addresses is globally routable and not excluded. A host with even one private or other non-global address is skipped, and the rejection is written to `scope_rejected.jsonl`. The firewall also blocks every non-global destination, except four narrow allowances: traffic on the container's own loopback interface, which never leaves the scanner container; DNS (port 53) to the resolvers Docker's own resolver forwards to, even when one of those is a non-public address; IPv6 neighbor discovery to link-local and link-scope multicast addresses; and, in lab mode only, the lab range ([the egress firewall](scope-and-authorization.md#6-the-egress-firewall)).
6. **Discovery tools.** The job page's "Find host names" lane shows how many discovery tool runs failed (subfinder, assetfinder, the crt.sh query, and dnsrecon). Each failure is a line in `recon.log`, such as `subfinder rc=1` or `crt.sh example.com rc=28`. Discovery goes on with the other sources, so a failed source can lower the host count from one run to the next.
7. **Lab mode.** In lab mode (`compose.lab.yaml`) the scanner is on an internal network with no route off the machine, and the brain queues only inventory, full, and version-watch runs of lab targets. Real domains are not scanned in lab mode, and lab targets are scanned only in lab mode.
8. **Check profile.** `safe`, the default, excludes the templates tagged `default-login`, `sqli`, `rce`, `lfi`, `ssrf`, `xss`, and `injection`; only `active` runs them.
9. **Rate profile.** `low`, the default, is the slowest. A target that drops or times out requests can make tools miss responses; compare the error share in `recon.log` with a run at a slower rate. Outside lab mode, dnsx, httpx, and nuclei look names up through their own public resolvers (`docs/data-flows.md`); a host whose lookup fails there, for example under load, drops out of that run's probe.

**Logs to read:**

- `docker compose logs scanner`: the firewall set-up, and one line per job when it starts, is rejected, and ends.
- `docker compose logs brain`: start-up warnings, refused settings, and errors (exception type only).
- The run folder in the scanner's data volume, `/var/lib/scan/runs/<job id>/`: `recon.log` (every phase, with its start, end, and exit code), `runner-<step>.log` for each step, `scope_rejected.jsonl`, `coverage/`, and `manifest.json`. For example:

      docker compose exec -u 10001 scanner tail -n 100 /var/lib/scan/runs/<job id>/recon.log

## Abandoning a stuck job

Only one job is in flight at a time, and a job stays in flight until the scanner publishes its final status. If that status is lost (for example, the `published` volume was replaced), nothing new can be queued. After ten minutes, the Runs page lists such a job under "Jobs with no final status" with a **Mark abandoned** button and a checkbox confirming that the scanner is not running it. The API offers the same action.

The brain refuses when the job already has a final status, when the scanner's heartbeat (no older than 180 seconds) says it is running that job, when the job is already marked abandoned, or when the brain has neither a record nor a job file for that id. Otherwise it writes the marker file `<job id>.abandoned` in the jobs folder, records the change and an audit entry, and removes the job file. The scanner never runs a job id that has this marker, even if its job file is still there.

## Cancelling a run

An admin can cancel the job in flight, whether the scanner has started it or not. The Runs page shows a **Cancel run** button for the job in flight, and the job's own page shows the same button while the job is written, queued, or running. Both need a checkbox confirming that the run should stop. The API offers the same action: `POST /api/v1/jobs/{job_id}/cancel` with `{"confirm": true}`.

The brain writes the marker file `<job id>.cancel` in the jobs folder (a temporary name, then a rename) and an audit entry (`job-cancel`, with the job id and the account). Until the scanner publishes a final status, pages and the API show the job as `cancelling`, and it stays in flight. The scanner looks for the marker when it would start the job and every second while a step runs:

- **Not started yet.** The scanner does not run the job. Its final status is `cancelled`; no scope is written and nothing is sent.
- **Running.** The scanner stops the step and every tool it started: SIGTERM to the step's whole session, then SIGKILL to anything left after 10 seconds. It skips the remaining steps, and the final status is `cancelled` with the reason `cancelled by an admin; the job stopped and stored nothing from this run`. The lanes on the job's page are closed: the lane that was running shows "the job was cancelled during this phase".
- **Storing its results.** A cancel takes effect only until the job starts storing or publishing its results: the ingest of a scan run, the version-watch step, the retention step, and the switch to a downloaded template set. After that the job finishes, and its page says that the cancel came too late.

A cancelled run publishes no snapshot and no report and changes nothing in the scan database, so it marks no finding fixed; Overview, Findings, and Assets keep showing the previous run. Its run folder keeps the files written so far, with `cancelled.json`, and is removed by retention like any other. A cancelled inventory run cannot be approved. A cancelled scheduled run is not retried; the schedule's next run starts at its normal time.

The brain refuses when the job already has a final status (including `cancelled`), when a cancel was already asked for it, when it is marked abandoned, or when this brain did not write it. Once the final status arrives, new jobs can be queued, and the brain removes the marker together with the job file. If the scanner is stopped, a cancelled job stays `cancelling` until the scanner starts again; when the scanner cannot come back for that job, mark it abandoned instead.

## The analyst

The analyst is off by default. Its settings, what it sends, and its limits are in `docs/analyst.md`.

**Try a provider first** with the smoke test, `brain/tools/smoke_provider.py`. Put `MOMUS_ANALYST_PROVIDER` and `MOMUS_ANALYST_MODEL` (and, for Bedrock, `MOMUS_ANALYST_REGION`) in `.env`; `docker compose run` gives the brain's settings from `.env` to this one-off container too. Leave `MOMUS_ANALYST_API_KEY` empty, because a key there is used instead of the file. Put the key in a file, `secrets/momus_analyst_api_key` beside `compose.yaml`, with an editor rather than `echo`, so that it never appears on a command line or in your shell history. The brain reads the first line of that file, and the file must be readable by the container's user (uid 10001). Never commit the `secrets` folder. Then run:

    docker compose run --rm --no-deps \
      -v "$PWD/secrets/momus_analyst_api_key:/run/secrets/momus_analyst_api_key:ro" \
      -e MOMUS_ANALYST_API_KEY_FILE=/run/secrets/momus_analyst_api_key \
      --entrypoint python3 brain -B -m tools.smoke_provider

For Bedrock the key is optional; without one, leave out the two lines that name the key file. For Vertex AI, put `MOMUS_ANALYST_PROJECT` and `MOMUS_ANALYST_REGION` in `.env` too, and mount the service account key file instead: `-v "$PWD/secrets/momus_analyst_vertex_key:/run/secrets/momus_analyst_vertex_key:ro"` and `-e MOMUS_ANALYST_CREDENTIALS_FILE=/run/secrets/momus_analyst_vertex_key`. It checks the model, runs one brief on built-in demo data in a temporary folder (two hosts, three findings, none of your data), and prints the outcome, each step, the token use, and the brief. The demo data and the prompts are sent to the provider. The key is never printed. Exit code 0 means the brief finished.

Run the smoke test once after you configure a provider, before the first real brief. In the running brain, **Check connection** on the Settings page makes one request with the configured provider (no scan data) and shows a fixed result.

**The Vertex AI key file is a secret.** `MOMUS_ANALYST_PROVIDER=vertex` takes a Google Cloud service account key file (JSON) instead of an API key. Save it as `secrets/momus_analyst_vertex_key` beside `compose.yaml`, readable by uid 10001, uncomment the `momus_analyst_vertex_key` lines in `compose.yaml`, and set `MOMUS_ANALYST_CREDENTIALS_FILE=/run/secrets/momus_analyst_vertex_key`. Grant the service account `roles/aiplatform.user` only. The brain reads the file once at start-up: after you replace or rotate the key, restart the brain. To revoke it, delete the key in Google Cloud. Never commit the `secrets` folder.

**Outbound traffic.** Once a provider is set, the brain connects to it from `brain_net` (for Vertex AI, to `oauth2.googleapis.com` and the region's `aiplatform.googleapis.com` host), an ordinary bridge network. Docker cannot limit a container's outbound traffic by destination, so nothing in Compose stops the brain from reaching other destinations. To enforce "the provider only", put an egress proxy or a host firewall rule in front of that network. Two settings limit what leaves:

- `MOMUS_ANALYST_PROXY`: an egress proxy for the provider requests, `http://host:port` or `https://host:port`, with no user name, password, or path. An invalid value stops the analyst; it never falls back to a direct connection. The proxy sees which provider is contacted, not the content; TLS inspection by the proxy is not supported. The proxy is named in the statement an admin confirms on the Settings page.
- `MOMUS_ANALYST_METADATA_ONLY=1`: sends no text taken from scanned sites, no accepted notes, and no reasons people typed for marks. Identifiers, host names, IP addresses, severities, scores, versions, and counts are still sent, as is a chat question as typed.

## Vulnerability lookups (NVD)

Off by default. To turn them on, set `MOMUS_NVD_LOOKUPS=1` in `.env`, recreate the brain, and confirm on the Settings page what is sent ([version watch](version-watch.md#vulnerability-lookups-nvd) and [data flows](data-flows.md#sent-to-nvd-by-vulnerability-lookups-the-brain)). The Settings page also withdraws the confirmation, which stops every request.

- **The key.** Optional: without one NVD allows 5 requests in 30 seconds, with one 50. Request one from NVD, then give it as a Docker secret, the same way as the analyst's key: put it in `secrets/momus_nvd_api_key` beside `compose.yaml` with an editor, readable by uid 10001, uncomment the `momus_nvd_api_key` lines in `compose.yaml`, and set `MOMUS_NVD_API_KEY_FILE=/run/secrets/momus_nvd_api_key`. Leave `MOMUS_NVD_API_KEY` empty, because a key there is used instead of the file. The key is never shown, logged, or stored by the brain; adding or removing it changes the statement, so an admin confirms again.
- **The proxy.** `MOMUS_NVD_PROXY` (`http://host:port` or `https://host:port`, no user name, password, or path) sends the NVD requests through an egress proxy; an invalid value stops lookups and never falls back to a direct connection. The proxy is named in the confirmed statement. Like the analyst, the brain's network does not limit destinations by itself: to enforce "the model provider and NVD only", put the proxy or a host firewall rule in front of `brain_net`.
- **When it fails.** The watch's page and the Settings page say so, with the reason and the next try; the brain backs off from 1 minute up to 6 hours, and the audit log records the turn to a failed state once (`nvd-failed`).

## The EPSS and known exploited feeds

The scanner downloads EPSS scores and CISA's known exploited list during ingest, at most once a day, and publishes a checked copy for the brain after the job's snapshot (`published/feeds/`). So the feeds are as fresh as the last scan job that ran on a new day; with no scan job, they age. Settings shows the loaded EPSS score date, the known exploited list's catalog version, when the brain loaded them, and a fixed reason when the newest published files were refused (the data loaded before stays in use). A refused download keeps the last good copy and is named in the scanner's log (`feeds: epss download refused (...)`). Candidate CVEs use these feeds for their labels and order ([likelihood and impact](likelihood-and-impact.md#candidate-cves)).

## Targeted checks

A candidate CVE's Check column says whether the scanner's pinned template set has a detection template for it.
"Check this" (asset page, Candidate CVEs page, Overview notice) queues a `cve-check` job that runs only those templates,
only on that candidate's hosts (at most 50), only on the URLs the scan found for them. It runs only on hosts the
scanner's targeted check accepts: not waiting for approval, and, by the newest snapshot and the scope as it is now, an
address in an owned range, `cdn_fronted` by a CNAME, or an approved host that is not `third_party`. A check reads its
hosts and URLs from the newest full run (or the recheck or check that carried it forward); an inventory run is never
its base, since it holds no port scan, TLS scan, or templates. So a host qualifies only when that run holds it. Where no
host of a product version qualifies, the Overview, Candidate CVEs, and asset pages show "no approved host", linked to
the Scope page, or, when hosts are approved but no full run holds them yet, "after the next full run", linked to the
Runs page, in place of the button, and the server refuses that version's form with the same rule. A refusal shows at the top of
the page the form was sent from. A check follows the same one-job-at-a-time rule as every job; a check that needs the active profile is offered only when the
scope's check profile is active (Scope page). The scanner refuses the whole job, with a fixed sentence for its refusal
code on the job's page, the Runs page, and the API,
when a host's domain does not pass this job's DNS proof, a host fails a scope gate, is not in the newest snapshot,
is classed now by the job's own lookup in a class that gets no CVE templates (only owned and cdn_fronted hosts get
them), or waits for approval, or a CVE id has no check in its index;
nothing is sent to any host then. A finished check shows its templates and matches per CVE and an
outcome per host on the Runs page and the job's page, publishes a snapshot and a report like a recheck, and turns a
match into a finding; once the brain's background tick has recorded the outcome, the candidate links to that finding
("confirmed by a check"), or says "checked, not observed" or "check did not complete" with the date.

The scanner publishes its template index at start-up and after an `update-templates` job (`published/templates/index.json`).
Settings shows when the brain loaded it, how many CVE ids have a check, the template set's version, and a fixed reason
when the newest published file was refused (the index loaded before stays in use). The update-templates job's counts
include how many of the new set's templates were indexed and how many the strict reader skipped.

## The stack pass

The last nuclei pass of a full run or a recheck runs, on each `owned` or `cdn_fronted` host, the indexed templates whose declared product is mapped from a component detected on that host in the same run ([scope and authorization](scope-and-authorization.md#9-host-classes-and-what-each-receives)). The job's page shows it as "nuclei, stack pass" in the nuclei lane, whose pass counter counts six passes. The products come from a second file in the template set's folder, `.momus-template-products`, written with the index at image build and by an `update-templates` job; a set without a valid products file gives none of its templates a product.

In the run folder, `stack_plan.json` lists the hosts with their products, the calls with their hosts and templates, the hosts whose list was cut at the 100-template cap, the hosts left out by the 20-call cap, and the version of the known exploited list used. `stack_result.json` gives each call's exit code, the templates given and loaded, and whether it completed. The run's `manifest.json` has the counts under `stack` (`null` when no plan could be made), and a call that did not complete, or a missing plan, adds `stack` to `nuclei_failed_passes`. A stack-pass finding is fixed only by a later complete call that ran its template on its host ([findings and evidence](findings-and-evidence.md#the-stack-pass)).

To change which components select templates, edit `scanner/config/stack_products.txt` and `brain/app/nvd/products.py` together; `brain/tests/test_stack_products.py` keeps them equal.

## The seeder and the cloud examples

**Cloud examples.** `deploy/aws/` (a CloudFormation template) and `deploy/gcp/` (a script for Google Cloud) each set up one scanner host. Each README lists what it creates and how it is checked.

**Seeder limits.** Run it once with `docker compose --profile seed run --rm seeder`, or on an interval with `SEED_INTERVAL_MINUTES` (15 to 10080) and `docker compose --profile seed up -d seeder`. Its settings are in `.env.example` and belong in `seed.env`.

- A zone file larger than 16 MiB is skipped.
- A PowerDNS answer larger than 8 MiB is refused (`pdns-answer-too-large` in `status.json`).
- The container's memory is capped at 512 MiB (`compose.yaml`).
- A zone file is read into memory whole and split into all of its lines at once, so its memory use grows with its size. The largest accepted zone file stays under the memory cap, but with little margin.
- Compose never restarts the seeder (`restart: "no"`). In interval mode, a seeder stopped by the memory cap stays down until you start it again. The time in `status.json` in the `seed` volume shows how old the seed list is.
- At most 50,000 host names are written per run, shared equally among the enabled sources.
