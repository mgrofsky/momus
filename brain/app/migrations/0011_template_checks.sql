-- Targeted checks (app/checks.py). The template index the scanner publishes (published/templates/index.json), as the
-- brain last loaded it: per CVE id, how many checks the pinned template set has and whether they need the active
-- check profile. Each load replaces every row in one transaction; only rows in the strict form are stored.
CREATE TABLE template_checks (
  cve TEXT PRIMARY KEY CHECK(typeof(cve) = 'text' AND length(cve) BETWEEN 13 AND 16 AND cve GLOB 'CVE-[0-9][0-9][0-9][0-9]-[0-9]*'
    AND substr(cve, 10) NOT GLOB '*[^0-9]*'),
  checks INTEGER NOT NULL CHECK(typeof(checks) = 'integer' AND checks BETWEEN 1 AND 100000),
  profile TEXT NOT NULL CHECK(profile IN ('safe', 'active'))
) WITHOUT ROWID;
-- One row: the index loaded (hash, row count, template set version, its time), the file last tried (attempt), and the
-- fixed reason the last one was refused, if it was.
CREATE TABLE template_index_state (
  id INTEGER PRIMARY KEY CHECK(id = 1),
  sha TEXT, rows INTEGER, version TEXT, created_at TEXT, loaded_at TEXT,
  attempt TEXT CHECK(attempt IS NULL OR length(attempt) <= 300),
  refused_reason TEXT CHECK(refused_reason IS NULL OR length(refused_reason) <= 40),
  refused_at TEXT
);
-- The newest outcome of a targeted check for each (CVE id, host), taken by the tick from the job's status file.
CREATE TABLE check_results (
  cve TEXT NOT NULL CHECK(typeof(cve) = 'text' AND length(cve) BETWEEN 13 AND 16 AND cve GLOB 'CVE-[0-9][0-9][0-9][0-9]-[0-9]*'
    AND substr(cve, 10) NOT GLOB '*[^0-9]*'),
  host TEXT NOT NULL CHECK(typeof(host) = 'text' AND length(host) BETWEEN 1 AND 253),
  outcome TEXT NOT NULL CHECK(outcome IN ('matched', 'not observed', 'not completed')),
  job_id TEXT NOT NULL CHECK(length(job_id) BETWEEN 2 AND 64),
  checked_at TEXT NOT NULL,
  PRIMARY KEY(cve, host)
) WITHOUT ROWID;
-- cve-check jobs whose final status the tick has read (each is read once).
CREATE TABLE check_jobs_recorded (
  job_id TEXT PRIMARY KEY CHECK(length(job_id) BETWEEN 2 AND 64),
  recorded_at TEXT NOT NULL
) WITHOUT ROWID;
