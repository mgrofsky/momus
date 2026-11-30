-- Asset importance (app/importance.py): one row per host whose importance is not normal. Every job carries the rows
-- in its scope (asset_importance); the scanner counts them in impact. A host without a row is normal.
CREATE TABLE asset_importance (
  hostname TEXT PRIMARY KEY CHECK(typeof(hostname) = 'text' AND length(hostname) BETWEEN 1 AND 253
    AND hostname NOT GLOB '*[^a-z0-9._-]*'),
  importance TEXT NOT NULL CHECK(importance IN ('low', 'high', 'critical')),
  updated_by TEXT NOT NULL,
  updated_at TEXT NOT NULL
) WITHOUT ROWID;
