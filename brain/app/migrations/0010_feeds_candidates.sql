-- The EPSS and KEV files the scanner publishes (published/feeds/), as the brain last loaded them (app/feeds.py). Each
-- load replaces every row in one transaction. Only rows in the strict form are stored.
CREATE TABLE feed_epss (
  cve TEXT PRIMARY KEY CHECK(typeof(cve) = 'text' AND length(cve) BETWEEN 13 AND 16 AND cve GLOB 'CVE-[0-9][0-9][0-9][0-9]-[0-9]*'
    AND substr(cve, 10) NOT GLOB '*[^0-9]*'),
  epss REAL NOT NULL CHECK(typeof(epss) = 'real' AND epss >= 0 AND epss <= 1)
) WITHOUT ROWID;
CREATE TABLE feed_kev (
  cve TEXT PRIMARY KEY CHECK(typeof(cve) = 'text' AND length(cve) BETWEEN 13 AND 16 AND cve GLOB 'CVE-[0-9][0-9][0-9][0-9]-[0-9]*'
    AND substr(cve, 10) NOT GLOB '*[^0-9]*'),
  added TEXT CHECK(added IS NULL OR (typeof(added) = 'text' AND added GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]'
    AND date(added) = added))      -- null: listed, with no valid date in the list
) WITHOUT ROWID;
-- One row: the pair loaded (hashes, row counts, the EPSS score date, the KEV catalog version), the pair last tried
-- (attempt: the signature of the published files), and the fixed reason the last one was refused, if it was.
CREATE TABLE feed_state (
  id INTEGER PRIMARY KEY CHECK(id = 1),
  epss_sha TEXT, epss_rows INTEGER, epss_date TEXT,
  kev_sha TEXT, kev_rows INTEGER, kev_version TEXT,
  created_at TEXT, loaded_at TEXT,
  attempt TEXT CHECK(attempt IS NULL OR length(attempt) <= 300),
  refused_reason TEXT CHECK(refused_reason IS NULL OR length(refused_reason) <= 40),
  refused_at TEXT
);
-- Candidate CVEs (app/candidates.py): the first time each (CVE, product, version) matched a detected component.
-- Recorded by the background tick; at most MAX_SEEN rows are kept, the oldest removed first.
CREATE TABLE candidate_seen (
  cve TEXT NOT NULL CHECK(typeof(cve) = 'text' AND length(cve) BETWEEN 13 AND 16 AND cve GLOB 'CVE-[0-9][0-9][0-9][0-9]-[0-9]*'),
  product TEXT NOT NULL CHECK(typeof(product) = 'text' AND length(product) BETWEEN 1 AND 32 AND product NOT GLOB '*[^a-z0-9-]*'),
  version TEXT NOT NULL CHECK(typeof(version) = 'text' AND length(version) BETWEEN 1 AND 20 AND version NOT GLOB '*[^0-9.]*'),
  first_seen TEXT NOT NULL,
  PRIMARY KEY(cve, product, version)
) WITHOUT ROWID;
CREATE INDEX candidate_seen_first ON candidate_seen(first_seen);
-- "Mark as seen": each person's marker; a candidate first seen after it is new to that person.
CREATE TABLE candidate_marker (
  user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  seen_at TEXT NOT NULL
);
-- A generation of the stored NVD answers: one number that changes whenever a lookup, its CVE list, or a CVE row is
-- written or removed. Candidate CVEs (app/candidates.py) are computed again only when it, the verified snapshot, or
-- the loaded feeds change.
CREATE TABLE nvd_generation (
  id INTEGER PRIMARY KEY CHECK(id = 1),
  n INTEGER NOT NULL
);
INSERT INTO nvd_generation(id, n) VALUES(1, 0);
CREATE TRIGGER nvd_gen_lookups_i AFTER INSERT ON nvd_lookups BEGIN UPDATE nvd_generation SET n = n + 1 WHERE id = 1; END;
CREATE TRIGGER nvd_gen_lookups_u AFTER UPDATE ON nvd_lookups BEGIN UPDATE nvd_generation SET n = n + 1 WHERE id = 1; END;
CREATE TRIGGER nvd_gen_lookups_d AFTER DELETE ON nvd_lookups BEGIN UPDATE nvd_generation SET n = n + 1 WHERE id = 1; END;
CREATE TRIGGER nvd_gen_links_i AFTER INSERT ON nvd_lookup_cves BEGIN UPDATE nvd_generation SET n = n + 1 WHERE id = 1; END;
CREATE TRIGGER nvd_gen_links_d AFTER DELETE ON nvd_lookup_cves BEGIN UPDATE nvd_generation SET n = n + 1 WHERE id = 1; END;
CREATE TRIGGER nvd_gen_cves_i AFTER INSERT ON nvd_cves BEGIN UPDATE nvd_generation SET n = n + 1 WHERE id = 1; END;
CREATE TRIGGER nvd_gen_cves_u AFTER UPDATE ON nvd_cves BEGIN UPDATE nvd_generation SET n = n + 1 WHERE id = 1; END;
CREATE TRIGGER nvd_gen_cves_d AFTER DELETE ON nvd_cves BEGIN UPDATE nvd_generation SET n = n + 1 WHERE id = 1; END;
