-- Two-step sign-in (app/twofactor.py). An account's TOTP secret is stored only sealed with AES-256-GCM under a key
-- derived from the brain's install secret (app/keys.py); NULL means TOTP is off. totp_last_step is the last time step
-- accepted, so a code for that step or an earlier one is refused.
ALTER TABLE users ADD COLUMN totp_secret TEXT CHECK(totp_secret IS NULL OR (typeof(totp_secret) = 'text' AND length(totp_secret) BETWEEN 1 AND 512));
ALTER TABLE users ADD COLUMN totp_last_step INTEGER;
ALTER TABLE users ADD COLUMN totp_enabled_at TEXT;
-- failed code checks since the account's last successful sign-in (shown once at the next sign-in, then reset)
ALTER TABLE users ADD COLUMN code_failures INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN code_failure_last_at TEXT;
-- that count and time, carried by the session the next sign-in created until one page has shown them
ALTER TABLE sessions ADD COLUMN notice_failures INTEGER;
ALTER TABLE sessions ADD COLUMN notice_last_at TEXT;

-- an enrolment in progress: the sealed secret, the session that started it (hash), and when (it expires)
CREATE TABLE totp_enrolments(
  user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  secret TEXT NOT NULL CHECK(length(secret) BETWEEN 1 AND 512),
  session_hash TEXT NOT NULL,
  created_at TEXT NOT NULL
);

-- backup codes: salted scrypt hashes only; used_at is set when one is used
CREATE TABLE backup_codes(
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL,
  created_at TEXT NOT NULL,
  used_at TEXT
);
CREATE INDEX backup_codes_user ON backup_codes(user_id);

-- a sign-in whose password was accepted and whose code is still due: only the SHA-256 of the cookie value is stored
CREATE TABLE signin_pending(
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  purpose TEXT NOT NULL CHECK(purpose = 'totp-code'),
  created_at TEXT NOT NULL,
  tries INTEGER NOT NULL DEFAULT 0,
  next_url TEXT NOT NULL DEFAULT '/'
);
CREATE INDEX signin_pending_user ON signin_pending(user_id);

-- failed and pending code checks, counted by the code step's own limits (separate from login_attempts);
-- user_id is NULL for a code sent with an unknown or expired pending token
CREATE TABLE code_attempts(
  id INTEGER PRIMARY KEY,
  user_id INTEGER,
  address TEXT NOT NULL,
  at TEXT NOT NULL,
  ok INTEGER CHECK(ok IS NULL OR ok IN (0, 1))
);
CREATE INDEX code_attempts_user ON code_attempts(user_id, at);
CREATE INDEX code_attempts_addr ON code_attempts(address, at);
