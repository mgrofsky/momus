-- Vulnerability lookups for any product in the product map (app/nvd/products.py). The product column holds a
-- product id: '' for a CVE lookup, else 1 to 32 lowercase letters, digits, and hyphens starting with a letter or a
-- digit, always stored as text (the column has no type affinity, so a number or a blob is refused, not converted);
-- the code checks the id against the map. Every row is kept, ids included. The child table nvd_lookup_cves is copied
-- and dropped before nvd_lookups is dropped, so no row is removed by its ON DELETE CASCADE.
CREATE TABLE nvd_lookups_new (
  id INTEGER PRIMARY KEY,
  kind TEXT NOT NULL CHECK(kind IN ('version', 'cve')),
  product NOT NULL CHECK(typeof(product) = 'text' AND (product = '' OR (length(product) BETWEEN 1 AND 32
    AND product NOT GLOB '*[^a-z0-9-]*' AND substr(product, 1, 1) GLOB '[a-z0-9]'))),
  ref TEXT NOT NULL CHECK(length(ref) BETWEEN 1 AND 20),
  state TEXT NOT NULL CHECK(state IN ('answered', 'failed', 'incomplete')),
  reason TEXT CHECK(reason IS NULL OR length(reason) <= 40),
  fetched_at TEXT NOT NULL,                 -- the last attempt
  answered_at TEXT,                         -- the last answer that was stored
  total INTEGER NOT NULL DEFAULT 0,         -- totalResults NVD reported (two pairs: the distinct CVEs listed)
  stored INTEGER NOT NULL DEFAULT 0,        -- CVEs that passed validation
  skipped INTEGER NOT NULL DEFAULT 0,       -- CVEs that failed validation (not stored)
  UNIQUE(kind, product, ref)
);
INSERT INTO nvd_lookups_new(id, kind, product, ref, state, reason, fetched_at, answered_at, total, stored, skipped)
  SELECT id, kind, product, ref, state, reason, fetched_at, answered_at, total, stored, skipped FROM nvd_lookups;
CREATE TABLE nvd_lookup_cves_new (
  lookup_id INTEGER NOT NULL REFERENCES nvd_lookups_new(id) ON DELETE CASCADE,
  cve_id TEXT NOT NULL REFERENCES nvd_cves(id) ON DELETE CASCADE,
  PRIMARY KEY(lookup_id, cve_id)
);
INSERT INTO nvd_lookup_cves_new(lookup_id, cve_id) SELECT lookup_id, cve_id FROM nvd_lookup_cves;
DROP TABLE nvd_lookup_cves;
DROP TABLE nvd_lookups;
ALTER TABLE nvd_lookups_new RENAME TO nvd_lookups;
ALTER TABLE nvd_lookup_cves_new RENAME TO nvd_lookup_cves;
CREATE INDEX nvd_lookup_cves_cve ON nvd_lookup_cves(cve_id);
-- "Look up now": the same rows, with the same product rule.
CREATE TABLE nvd_queue_new (
  kind TEXT NOT NULL CHECK(kind IN ('version', 'cve')),
  product NOT NULL CHECK(typeof(product) = 'text' AND (product = '' OR (length(product) BETWEEN 1 AND 32
    AND product NOT GLOB '*[^a-z0-9-]*' AND substr(product, 1, 1) GLOB '[a-z0-9]'))),
  ref TEXT NOT NULL CHECK(length(ref) BETWEEN 1 AND 20),
  wanted_at TEXT NOT NULL,
  PRIMARY KEY(kind, product, ref)
);
INSERT INTO nvd_queue_new(kind, product, ref, wanted_at) SELECT kind, product, ref, wanted_at FROM nvd_queue;
DROP TABLE nvd_queue;
ALTER TABLE nvd_queue_new RENAME TO nvd_queue;
