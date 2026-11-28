-- Vulnerability lookups at NVD (app/nvd; off unless MOMUS_NVD_LOOKUPS=1). A cache of checked answers, bounded by
-- the code (app/nvd/store.py): at most 500 lookups and 20,000 CVE rows, the oldest unused removed first.
-- One lookup per (kind, product, ref): kind 'version' is a product version (ref the version), kind 'cve' one CVE id
-- (product empty, ref the id). state is the last outcome; reason a fixed key (app/nvd/client.py REASONS).
CREATE TABLE nvd_lookups (
  id INTEGER PRIMARY KEY,
  kind TEXT NOT NULL CHECK(kind IN ('version', 'cve')),
  product TEXT NOT NULL CHECK(product IN ('', 'php', 'nginx', 'apache-httpd', 'openssl')),
  ref TEXT NOT NULL CHECK(length(ref) BETWEEN 1 AND 20),
  state TEXT NOT NULL CHECK(state IN ('answered', 'failed', 'incomplete')),
  reason TEXT CHECK(reason IS NULL OR length(reason) <= 40),
  fetched_at TEXT NOT NULL,                 -- the last attempt
  answered_at TEXT,                         -- the last answer that was stored
  total INTEGER NOT NULL DEFAULT 0,         -- totalResults NVD reported
  stored INTEGER NOT NULL DEFAULT 0,        -- CVEs that passed validation
  skipped INTEGER NOT NULL DEFAULT 0,       -- CVEs that failed validation (not stored)
  UNIQUE(kind, product, ref)
);
-- "Look up now": lookups asked for again at the next allowed tick, whether or not they have an answer yet.
CREATE TABLE nvd_queue (
  kind TEXT NOT NULL CHECK(kind IN ('version', 'cve')),
  product TEXT NOT NULL CHECK(product IN ('', 'php', 'nginx', 'apache-httpd', 'openssl')),
  ref TEXT NOT NULL CHECK(length(ref) BETWEEN 1 AND 20),
  wanted_at TEXT NOT NULL,
  PRIMARY KEY(kind, product, ref)
);
-- The checked CVE fields (app/nvd/parse.py clean_cve). entries: the vulnerable match entries for the four mapped
-- products only, as JSON, each bound checked against a strict pattern.
CREATE TABLE nvd_cves (
  id TEXT PRIMARY KEY CHECK(length(id) BETWEEN 13 AND 20),
  published TEXT NOT NULL,
  last_modified TEXT,
  vuln_status TEXT,
  description TEXT CHECK(description IS NULL OR length(description) <= 1000),
  description_shortened INTEGER NOT NULL DEFAULT 0,
  severity TEXT CHECK(severity IS NULL OR severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'NONE')),
  score REAL CHECK(score IS NULL OR (score >= 0 AND score <= 10)),
  cvss_version TEXT CHECK(cvss_version IS NULL OR cvss_version IN ('4.0', '3.1', '3.0', '2.0')),
  kev_added TEXT,
  kev_due TEXT,
  kev_name TEXT CHECK(kev_name IS NULL OR length(kev_name) <= 200),
  kev_action TEXT CHECK(kev_action IS NULL OR length(kev_action) <= 500),
  entries TEXT NOT NULL DEFAULT '[]' CHECK(length(CAST(entries AS BLOB)) <= 65536),
  stored_at TEXT NOT NULL
);
CREATE TABLE nvd_lookup_cves (
  lookup_id INTEGER NOT NULL REFERENCES nvd_lookups(id) ON DELETE CASCADE,
  cve_id TEXT NOT NULL REFERENCES nvd_cves(id) ON DELETE CASCADE,
  PRIMARY KEY(lookup_id, cve_id)
);
CREATE INDEX nvd_lookup_cves_cve ON nvd_lookup_cves(cve_id);
-- The limiter's state (app/nvd/limiter.py), one row: recent request times, back-off, consecutive failures.
CREATE TABLE nvd_state (
  id INTEGER PRIMARY KEY CHECK(id = 1),
  value TEXT NOT NULL CHECK(length(value) <= 8192)
);
