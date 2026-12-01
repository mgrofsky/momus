-- The scope of an analyst run: NULL for all domains (every run stored before this column), or the one verified
-- domain the run was limited to, as validated against the scope table when the run started.
ALTER TABLE agent_runs ADD COLUMN scope_domain TEXT CHECK(scope_domain IS NULL OR (typeof(scope_domain) = 'text'
  AND length(scope_domain) BETWEEN 1 AND 253 AND scope_domain NOT GLOB '*[^a-z0-9._-]*'));
