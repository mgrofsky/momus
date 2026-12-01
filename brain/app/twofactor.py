"""Two-step sign-in: TOTP enrolment, backup codes, the pending sign-in between the password and the code, the code
step's own rate limit and lockout, and the both-factor check for account changes.

The pending sign-in. When the password of an account with TOTP is right, auth.login's caller creates no session: it
calls start_pending, which stores the SHA-256 of a random token (signin_pending) bound to the account, for one purpose
(the code step), for PENDING_LIFETIME, and the page sets it in a cookie scoped to CODE_PATH. The code step accepts a
TOTP code or a backup code; on success the caller creates the session exactly as a password-only sign-in does, and
the pending row is deleted. A wrong code keeps the row until PENDING_TRIES codes were tried; then it is deleted and
the person starts again from the password.

Limits. Every code check (the code step and the both-factor check of an account change) records an attempt in
code_attempts before it checks, inside BEGIN IMMEDIATE, so a parallel burst gets no more tries than the limit. From
MOMUS_LOGIN_MAX_FAILURES failures for an account, or twice that for an address (auth.limit_address), within 24
hours, each further check waits DELAY_BASE seconds after the last failure, doubling up to the larger of
MOMUS_LOGIN_MAX_DELAY_SECONDS and CODE_DELAY_FLOOR (one hour): after the ramp, at most about 24 checks a day. A
wrong current password on the two-step sign-in pages is counted the same way. These counters are separate from
login_attempts: a locked code step does not lock the password step and the reverse. A code sent with a missing,
unknown, expired or used-up pending token counts against the address only and is checked against nothing (no hash):
the answer is the same as for a wrong code.

Notice. Each failed code check of a known account adds to users.code_failures; the next successful sign-in moves
that count and the time of the last one into its session (take_notice) and writes one audit entry, and the next
page shows it once."""
import datetime as dt
import hmac
import secrets

from . import audit, auth, keys, totp
from .auth import ANONYMOUS, RECOVERY
from .db import iso, now, parse_iso

PENDING_LIFETIME = dt.timedelta(minutes=5)
PENDING_TRIES = 5
ENROL_LIFETIME = dt.timedelta(minutes=10)
CODE_PATH = "/login/code"
CODE_DELAY_FLOOR = 3600                                  # the code step's longest wait is at least one hour
BACKUP_COUNT = 10
BACKUP_ALPHABET = "0123456789abcdefghjkmnpqrstvwxyz"     # Crockford's Base32: no i, l, o or u
BACKUP_LEN = 10                                          # 10 characters of 5 bits: 50 bits
_BACKUP_MAP = str.maketrans({"i": "1", "l": "1", "o": "0"})

E_CODE = "The code is wrong, or it was already used."
E_CODE_NEEDED = "Enter a code from your authenticator app, or a backup code."
E_CODE_STEP = ("That code was not accepted. A sign-in allows 5 codes within 5 minutes; after that, sign in with your "
               "password again.")
E_CODE_WAIT = "Too many wrong codes for this account or address. Wait a few minutes and try again."
E_ENROL = "The setup expired or was started in another session. Start again."
E_ALREADY_ON = "Two-step sign-in is already on for this account."
E_NOT_ON = "Two-step sign-in is not on for this account."
E_REQUIRED = "Two-step sign-in is required on this instance (MOMUS_REQUIRE_TOTP), so it cannot be turned off."
E_WRONG_CURRENT = "The current password is wrong."
E_KEY = ("The stored TOTP secret cannot be read with this brain's install secret. Ask someone with shell access to the "
         "host to run the recovery command (tools/admin.py disable-totp).")
_DUMMY_SECRET = secrets.token_bytes(totp.SECRET_BYTES)


# ---------------------------------------------------------------- state
def status(db, user_id):
    r = db.execute("SELECT totp_secret IS NOT NULL AS on_, totp_enabled_at FROM users WHERE id=?", (user_id,)).fetchone()
    left = db.execute("SELECT COUNT(*) FROM backup_codes WHERE user_id=? AND used_at IS NULL", (user_id,)).fetchone()[0]
    return {"on": bool(r and r["on_"]), "since": r["totp_enabled_at"] if r else None, "backup_left": left}


def has_totp(db, user_id):
    r = db.execute("SELECT totp_secret IS NOT NULL FROM users WHERE id=?", (user_id,)).fetchone()
    return bool(r and r[0])


# ---------------------------------------------------------------- backup codes
def new_backup_codes():
    return ["".join(secrets.choice(BACKUP_ALPHABET) for _ in range(BACKUP_LEN)) for _ in range(BACKUP_COUNT)]


def show_backup(code):
    return code[:5] + "-" + code[5:]


def normalize_backup(text):
    """A typed backup code in its stored form (lower case, no spaces or hyphens, i/l read as 1, o as 0), or None."""
    if not isinstance(text, str) or len(text) > 64:
        return None
    s = "".join(text.split()).replace("-", "").lower().translate(_BACKUP_MAP)
    if len(s) != BACKUP_LEN or any(ch not in BACKUP_ALPHABET for ch in s):
        return None
    return s


def _hash_codes(settings, codes):
    """The salted scrypt hashes of a new set, computed inside one slot of the sign-in hash limit, before any
    transaction is opened."""
    slots = auth._hash_slots(settings)
    if not slots.acquire(timeout=auth.HASH_WAIT_SECONDS):
        raise auth.Busy(auth.BUSY)
    try:
        return [auth.hash_password(c, settings.scrypt_n) for c in codes]
    finally:
        slots.release()


def _store_backup_codes(db, user_id, hashes, t):
    """Replace the account's set with these hashes (inside the caller's transaction; no hashing here)."""
    db.execute("DELETE FROM backup_codes WHERE user_id=?", (user_id,))
    for h in hashes:
        db.execute("INSERT INTO backup_codes(user_id, code_hash, created_at) VALUES(?,?,?)", (user_id, h, iso(t)))


# ---------------------------------------------------------------- one code check
def _verify(db, settings, key, user, code, t):
    """(method, detail) for a matching code: ("totp", step) or ("backup", backup row id); or (None, None). user is a
    known account. A backup-shaped code costs exactly BACKUP_COUNT hashes (the unused ones, padded with the dummy
    hash), inside one slot of the sign-in hash limit."""
    typed_totp = totp.normalize(code)
    typed_backup = None if typed_totp else normalize_backup(code)
    secret = keys.open_sealed(key, user["id"], user["totp_secret"]) if user is not None and user["totp_secret"] else None
    real = secret is not None
    if typed_backup is None:
        step = totp.verify(secret if real else _DUMMY_SECRET, code if typed_totp else "", int(t.timestamp()),
                           user["totp_last_step"] if user is not None else None)
        return ("totp", step) if real and step is not None else (None, None)
    rows = db.execute("SELECT id, code_hash FROM backup_codes WHERE user_id=? AND used_at IS NULL ORDER BY id LIMIT ?",
                      (user["id"] if user is not None else -1, BACKUP_COUNT)).fetchall()
    hashes = [(r["id"], r["code_hash"]) for r in rows]
    hashes += [(None, auth._dummy_hash(settings.scrypt_n))] * (BACKUP_COUNT - len(hashes))
    slots = auth._hash_slots(settings)
    if not slots.acquire(timeout=auth.HASH_WAIT_SECONDS):
        raise auth.Busy(auth.BUSY)
    try:
        results = [(rid, auth.check_password(typed_backup, h)) for rid, h in hashes]
    finally:
        slots.release()
    hit = next((rid for rid, ok in results if ok and rid is not None), None)
    return ("backup", hit) if real and hit is not None else (None, None)


def _counted(db, col, value, t):
    r = db.execute(f"SELECT COUNT(*), MAX(at) FROM code_attempts WHERE {col}=? AND (ok IS NULL OR ok=0) AND at>=?",  # nosec B608 -- col is one of two fixed column names from wait_seconds; values are bound
                   (value, iso(t - auth.LOOKBACK))).fetchone()
    return r[0], r[1]


def code_delay(failures, threshold, settings):
    """Seconds to wait after the last failed code check: the password step's ramp (auth.delay_for) with a cap of at
    least CODE_DELAY_FLOOR."""
    if failures < threshold:
        return 0
    return min(auth.DELAY_BASE * 2 ** min(failures - threshold, 20), max(settings.login_max_delay_seconds, CODE_DELAY_FLOOR))


def wait_seconds(db, settings, user_id, lim, t):
    """How long the next code check for this account or from this address must wait (0: it may go ahead)."""
    waits = [0]
    pairs = [("address", lim, settings.login_max_failures * 2)]
    if user_id is not None:
        pairs.insert(0, ("user_id", user_id, settings.login_max_failures))
    for col, value, threshold in pairs:
        n, last = _counted(db, col, value, t)
        d = code_delay(n, threshold, settings)
        if d and last:
            waits.append((parse_iso(last) + dt.timedelta(seconds=d) - t).total_seconds())
    return max(0, int(max(waits) + 0.999))


def _delay_entry(db, settings, user_id, username, lim, addr, t):
    """One login-code-delay entry when a delay starts for an account or an address (once per 24 hours per label)."""
    since = iso(t - auth.LOOKBACK)
    pairs = [("address", lim, settings.login_max_failures * 2, f"address:{lim}", "this address")]
    if user_id is not None:
        pairs.insert(0, ("user_id", user_id, settings.login_max_failures, f"account:{audit.clean(username, 64)}",
                         f"account {audit.clean(username, 64)}"))
    for col, value, threshold, label, what in pairs:
        n, _ = _counted(db, col, value, t)
        if n < threshold:
            continue
        if db.execute("SELECT 1 FROM audit_log WHERE action='login-code-delay' AND target=? AND at>=? LIMIT 1",
                      (label, since)).fetchone():
            continue
        audit.write(db, ANONYMOUS, "login-code-delay", target=label,
                    detail=f"{n} failed code checks for {what}: each further code check waits {auth.DELAY_BASE} s after the "
                           f"last failure, doubling up to {max(settings.login_max_delay_seconds, CODE_DELAY_FLOOR)} s",
                    address=addr)


def _housekeeping(db, t):
    db.execute("UPDATE code_attempts SET ok=0 WHERE ok IS NULL AND at<?", (iso(t - auth.PENDING_EXPIRY),))
    db.execute("DELETE FROM code_attempts WHERE at<?", (iso(t - auth.LOOKBACK - dt.timedelta(minutes=5)),))
    db.execute("DELETE FROM signin_pending WHERE created_at<=?", (iso(t - PENDING_LIFETIME),))
    db.execute("DELETE FROM totp_enrolments WHERE created_at<=?", (iso(t - ENROL_LIFETIME),))


def _begin(db, settings, user_id, lim, t, pending_hash=None):
    """Decide and record a pending code attempt in one immediate transaction; a refusal writes nothing. With
    pending_hash (the code step), the pending sign-in is looked up and its try counted inside the same transaction,
    so a parallel burst on one token gets no more than PENDING_TRIES; user_id then comes from that row (None when
    the token is unknown, expired or used up). Returns (wait, attempt id, pending row)."""
    db.execute("BEGIN IMMEDIATE")
    try:
        row = None
        if pending_hash is not None:
            row = db.execute("SELECT * FROM signin_pending WHERE token_hash=? AND purpose='totp-code' AND tries<? "
                             "AND created_at>?", (pending_hash, PENDING_TRIES, iso(t - PENDING_LIFETIME))).fetchone()
            user_id = row["user_id"] if row else None
        wait = wait_seconds(db, settings, user_id, lim, t)
        attempt = None
        if not wait:
            attempt = db.execute("INSERT INTO code_attempts(user_id, address, at, ok) VALUES(?,?,?,NULL)",
                                 (user_id, lim, iso(t))).lastrowid
            if row is not None:
                db.execute("UPDATE signin_pending SET tries=tries+1 WHERE token_hash=?", (pending_hash,))
        db.execute("ROLLBACK" if wait else "COMMIT")
    except BaseException:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise
    return wait, attempt, row


def _consume(db, user, method, detail):
    """Use the matched code inside the caller's transaction; False when a parallel check used it first."""
    if method == "totp":
        return db.execute("UPDATE users SET totp_last_step=? WHERE id=? AND (totp_last_step IS NULL OR totp_last_step<?)",
                          (detail, user["id"], detail)).rowcount == 1
    if method == "backup":
        return db.execute("UPDATE backup_codes SET used_at=? WHERE id=? AND user_id=? AND used_at IS NULL",
                          (iso(), detail, user["id"])).rowcount == 1
    return False


def _count_failure(db, user_id, t):
    """One more failed code check since the account's last successful sign-in (inside the caller's transaction)."""
    db.execute("UPDATE users SET code_failures=code_failures+1, code_failure_last_at=? WHERE id=?", (iso(t), user_id))


def take_notice(db, user_id, username, address):
    """At a successful sign-in: (failed code checks since the previous one, time of the last) or None, and the
    account's count reset to zero, with one audit entry. The caller passes it to auth.create_session."""
    db.execute("BEGIN IMMEDIATE")
    try:
        r = db.execute("SELECT code_failures, code_failure_last_at FROM users WHERE id=?", (user_id,)).fetchone()
        out = None
        if r and r["code_failures"]:
            out = (r["code_failures"], r["code_failure_last_at"])
            db.execute("UPDATE users SET code_failures=0, code_failure_last_at=NULL WHERE id=?", (user_id,))
            audit.write(db, username, "code-failures-notice", target=username,
                        detail=f"{out[0]} failed code check(s) since the previous sign-in, the last at {out[1]}; "
                               "shown at this sign-in", address=address)
        db.execute("COMMIT")
    except BaseException:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise
    return out


def _left(db, user_id):
    return db.execute("SELECT COUNT(*) FROM backup_codes WHERE user_id=? AND used_at IS NULL", (user_id,)).fetchone()[0]


# ---------------------------------------------------------------- the code step of sign-in
def start_pending(db, user_id, next_url):
    """Store a pending sign-in for an account whose password was right; returns the token for the cookie."""
    tok = secrets.token_urlsafe(32)
    t = now()
    db.execute("BEGIN IMMEDIATE")
    try:
        _housekeeping(db, t)
        db.execute("INSERT INTO signin_pending(token_hash, user_id, purpose, created_at, tries, next_url) VALUES(?,?,?,?,0,?)",
                   (auth.token_hash(tok), user_id, "totp-code", iso(t), next_url))
        db.execute("COMMIT")
    except BaseException:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise
    return tok


def _pending_hash(token):
    return auth.token_hash(token) if isinstance(token, str) and 20 <= len(token) <= 100 else None


def code_step(db, settings, key, token, code, address):
    """The code step: (user row, next url, method, backup codes left) or AuthError with one fixed message for a
    wrong code, a used code, and an unknown, expired or used-up pending token (Throttled and Busy as at sign-in)."""
    addr = (address or "unknown")[:64]
    lim = auth.limit_address(addr)
    t = now()
    th = _pending_hash(token) or ""                    # "" matches no row: the same lookup for a missing token
    wait, attempt, row = _begin(db, settings, None, lim, t, th)
    uid = row["user_id"] if row else None
    if wait:
        raise auth.Throttled(wait)
    user = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone() if uid is not None else None
    try:
        # no pending sign-in: nothing to check against, so no hash is computed (the token cannot be guessed)
        method, detail = _verify(db, settings, key, user, code, t) if user is not None else (None, None)
    except auth.Busy:
        db.execute("DELETE FROM code_attempts WHERE id=?", (attempt,))       # no guess was made
        if row:
            db.execute("UPDATE signin_pending SET tries=tries-1 WHERE token_hash=? AND tries>0", (th,))
        raise
    db.execute("BEGIN IMMEDIATE")
    try:
        t2 = now()
        ok = row is not None and user is not None and method is not None and _consume(db, user, method, detail)
        db.execute("UPDATE code_attempts SET ok=? WHERE id=?", (int(ok), attempt))
        left = None
        if ok:
            db.execute("DELETE FROM signin_pending WHERE token_hash=?", (th,))
            how = "a TOTP code"
            if method == "backup":
                left = _left(db, user["id"])
                how = "a backup code"
                audit.write(db, user["username"], "backup-code-use", target=user["username"],
                            detail=f"backup code used at sign-in; {left} left", address=addr)
            audit.write(db, user["username"], "login", target=user["username"], detail=f"password and {how}", address=addr)
        elif row is not None and user is not None:
            tries = db.execute("SELECT tries FROM signin_pending WHERE token_hash=?", (th,)).fetchone()
            voided = tries is None or tries[0] >= PENDING_TRIES
            if voided:
                db.execute("DELETE FROM signin_pending WHERE token_hash=?", (th,))
            audit.write(db, ANONYMOUS, "login-code-failed", target=user["username"],
                        detail="wrong or used code at the code step" + (
                            f"; the pending sign-in was voided after {PENDING_TRIES} codes" if voided else ""), address=addr)
            _count_failure(db, user["id"], t2)
            _delay_entry(db, settings, user["id"], user["username"], lim, addr, t2)
        _housekeeping(db, t2)
        db.execute("COMMIT")
    except BaseException:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise
    if not ok:
        raise auth.AuthError(E_CODE_STEP)
    return user, row["next_url"], method, left


# ---------------------------------------------------------------- both factors for account changes
def second_factor(db, settings, key, user, code, address, action_label):
    """Check a TOTP code or a backup code for a signed-in account's change (counted by the code step's limits).
    Raises AuthError with a fixed message; on success the code is used and its audit entry written."""
    addr = (address or "unknown")[:64]
    lim = auth.limit_address(addr)
    if not (isinstance(code, str) and code.strip()):
        raise auth.AuthError(E_CODE_NEEDED)
    t = now()
    wait, attempt, _ = _begin(db, settings, user["id"], lim, t)
    if wait:
        raise auth.AuthError(E_CODE_WAIT)
    user = db.execute("SELECT * FROM users WHERE id=?", (user["id"],)).fetchone()
    if user["totp_secret"] and keys.open_sealed(key, user["id"], user["totp_secret"]) is None:
        db.execute("DELETE FROM code_attempts WHERE id=?", (attempt,))
        raise auth.AuthError(E_KEY)
    try:
        method, detail = _verify(db, settings, key, user, code, t)
    except auth.Busy:
        db.execute("DELETE FROM code_attempts WHERE id=?", (attempt,))
        raise
    db.execute("BEGIN IMMEDIATE")
    try:
        ok = method is not None and _consume(db, user, method, detail)
        db.execute("UPDATE code_attempts SET ok=? WHERE id=?", (int(ok), attempt))
        if ok and method == "backup":
            audit.write(db, user["username"], "backup-code-use", target=user["username"],
                        detail=f"backup code used to confirm: {action_label}; {_left(db, user['id'])} left", address=addr)
        elif not ok:
            audit.write(db, user["username"], "code-check-failed", target=user["username"],
                        detail=f"wrong or used code to confirm: {action_label}", address=addr)
            _count_failure(db, user["id"], now())
            _delay_entry(db, settings, user["id"], user["username"], lim, addr, now())
        db.execute("COMMIT")
    except BaseException:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise
    if not ok:
        raise auth.AuthError(E_CODE)
    return method


def _password(db, settings, user_id, password, address, action_label):
    """The current password on a two-step sign-in page: counted by the code limits for the account and the address
    (a wait refuses before any hash), checked inside one slot of the sign-in hash limit."""
    addr = (address or "unknown")[:64]
    lim = auth.limit_address(addr)
    t = now()
    wait, attempt, _ = _begin(db, settings, user_id, lim, t)
    if wait:
        raise auth.AuthError(E_CODE_WAIT)
    row = db.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    slots = auth._hash_slots(settings)
    if not slots.acquire(timeout=auth.HASH_WAIT_SECONDS):
        db.execute("DELETE FROM code_attempts WHERE id=?", (attempt,))       # no guess was made
        raise auth.Busy(auth.BUSY)
    try:
        ok = bool(row) and isinstance(password, str) and len(password) <= auth.PASSWORD_MAX \
            and auth.check_password(password, row["pw_hash"])
    finally:
        slots.release()
    db.execute("BEGIN IMMEDIATE")
    try:
        db.execute("UPDATE code_attempts SET ok=? WHERE id=?", (int(ok), attempt))
        if not ok and row:
            audit.write(db, row["username"], "password-check-failed", target=row["username"],
                        detail=f"wrong current password to confirm: {action_label}", address=addr)
            _delay_entry(db, settings, row["id"], row["username"], lim, addr, now())
        db.execute("COMMIT")
    except BaseException:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise
    if not ok:
        raise auth.AuthError(E_WRONG_CURRENT)
    return row


def both_factors(db, settings, key, session, password, code, address, action_label):
    """The current password and, when the account has TOTP, a current code or a backup code."""
    row = _password(db, settings, session["user_id"], password, address, action_label)
    if row["totp_secret"] is not None:
        second_factor(db, settings, key, row, code, address, action_label)
    return row


# ---------------------------------------------------------------- enrolment
def start_enrolment(db, settings, key, session, session_token, password, address):
    row = _password(db, settings, session["user_id"], password, address, "start two-step sign-in setup")
    if row["totp_secret"] is not None:
        raise auth.AuthError(E_ALREADY_ON)
    sealed = keys.seal(key, row["id"], totp.new_secret())
    t = now()
    db.execute("BEGIN IMMEDIATE")
    try:
        _housekeeping(db, t)
        db.execute("INSERT INTO totp_enrolments(user_id, secret, session_hash, created_at) VALUES(?,?,?,?) "
                   "ON CONFLICT(user_id) DO UPDATE SET secret=excluded.secret, session_hash=excluded.session_hash, "
                   "created_at=excluded.created_at", (row["id"], sealed, auth.token_hash(session_token), iso(t)))
        audit.write(db, row["username"], "totp-enrol-start", target=row["username"],
                    detail=f"two-step sign-in setup started; it expires in {int(ENROL_LIFETIME.total_seconds() // 60)} minutes",
                    address=address)
        db.execute("COMMIT")
    except BaseException:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise


def pending_enrolment(db, key, session, session_token):
    """(secret bytes, expires at, sealed value) of this session's enrolment in progress, or None (none, expired, or
    another session's). An enrolling secret never signs anyone in: only the code step reads users.totp_secret."""
    r = db.execute("SELECT * FROM totp_enrolments WHERE user_id=?", (session["user_id"],)).fetchone()
    if not r:
        return None
    created = parse_iso(r["created_at"])
    if now() - created >= ENROL_LIFETIME:
        return None
    if not hmac.compare_digest(r["session_hash"].encode(), auth.token_hash(session_token or "").encode()):
        return None
    secret = keys.open_sealed(key, session["user_id"], r["secret"])
    return (secret, created + ENROL_LIFETIME, r["secret"]) if secret is not None else None


def confirm_enrolment(db, settings, key, session, session_token, code, address):
    """Turn TOTP on with one valid code; returns the ten backup codes (shown once) and the sessions ended."""
    pend = pending_enrolment(db, key, session, session_token)
    if pend is None:
        raise auth.AuthError(E_ENROL)
    secret, _, checked = pend
    t = now()
    step = totp.verify(secret, code, int(t.timestamp()), None)
    if step is None:
        raise auth.AuthError(E_CODE)
    codes = new_backup_codes()
    hashes = _hash_codes(settings, codes)
    this_session = auth.token_hash(session_token or "")
    db.execute("BEGIN IMMEDIATE")
    try:
        enr = db.execute("SELECT * FROM totp_enrolments WHERE user_id=?", (session["user_id"],)).fetchone()
        row = db.execute("SELECT username, totp_secret FROM users WHERE id=?", (session["user_id"],)).fetchone()
        # the enrolment must still be this session's, with the very secret the code was checked against
        if not enr or row["totp_secret"] is not None \
                or not hmac.compare_digest(enr["session_hash"].encode(), this_session.encode()) \
                or not hmac.compare_digest(enr["secret"].encode(), checked.encode()) \
                or parse_iso(enr["created_at"]) + ENROL_LIFETIME <= now():
            raise auth.AuthError(E_ENROL)
        db.execute("UPDATE users SET totp_secret=?, totp_last_step=?, totp_enabled_at=? WHERE id=?",
                   (enr["secret"], step, iso(t), session["user_id"]))
        db.execute("DELETE FROM totp_enrolments WHERE user_id=?", (session["user_id"],))
        _store_backup_codes(db, session["user_id"], hashes, t)
        n = _end_other_sessions(db, session["user_id"], session_token)
        audit.write(db, row["username"], "totp-enable", target=row["username"],
                    detail=f"two-step sign-in turned on; {BACKUP_COUNT} backup codes issued; {n} other session(s) signed out",
                    address=address)
        db.execute("COMMIT")
    except BaseException:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise
    return codes, n


def _end_other_sessions(db, user_id, session_token):
    n = db.execute("DELETE FROM sessions WHERE user_id=? AND token_hash!=?",
                   (user_id, auth.token_hash(session_token or ""))).rowcount
    db.execute("DELETE FROM signin_pending WHERE user_id=?", (user_id,))
    return n


def disable(db, settings, key, session, session_token, password, code, address):
    if settings.require_totp:
        raise auth.AuthError(E_REQUIRED)
    row = _password(db, settings, session["user_id"], password, address, "turn two-step sign-in off")
    if row["totp_secret"] is None:
        raise auth.AuthError(E_NOT_ON)
    second_factor(db, settings, key, row, code, address, "turn two-step sign-in off")
    db.execute("BEGIN IMMEDIATE")
    try:
        db.execute("UPDATE users SET totp_secret=NULL, totp_last_step=NULL, totp_enabled_at=NULL WHERE id=?", (row["id"],))
        db.execute("DELETE FROM backup_codes WHERE user_id=?", (row["id"],))
        db.execute("DELETE FROM totp_enrolments WHERE user_id=?", (row["id"],))
        n = _end_other_sessions(db, row["id"], session_token)
        audit.write(db, row["username"], "totp-disable", target=row["username"],
                    detail=f"two-step sign-in turned off; backup codes voided; {n} other session(s) signed out", address=address)
        db.execute("COMMIT")
    except BaseException:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise
    return n


def regenerate(db, settings, key, session, password, code, address):
    row = _password(db, settings, session["user_id"], password, address, "make new backup codes")
    if row["totp_secret"] is None:
        raise auth.AuthError(E_NOT_ON)
    second_factor(db, settings, key, row, code, address, "make new backup codes")
    codes = new_backup_codes()
    hashes = _hash_codes(settings, codes)
    db.execute("BEGIN IMMEDIATE")
    try:
        _store_backup_codes(db, row["id"], hashes, now())
        audit.write(db, row["username"], "backup-codes-regenerate", target=row["username"],
                    detail=f"{BACKUP_COUNT} new backup codes issued; the earlier set no longer works", address=address)
        db.execute("COMMIT")
    except BaseException:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise
    return codes


# ---------------------------------------------------------------- recovery (tools/admin.py)
def recovery_disable(db, user_id, username):
    """Turn TOTP off for an account, void its backup codes, enrolment, pending sign-ins and every session."""
    db.execute("BEGIN IMMEDIATE")
    try:
        was_on = db.execute("SELECT totp_secret IS NOT NULL FROM users WHERE id=?", (user_id,)).fetchone()[0]
        db.execute("UPDATE users SET totp_secret=NULL, totp_last_step=NULL, totp_enabled_at=NULL WHERE id=?", (user_id,))
        b = db.execute("DELETE FROM backup_codes WHERE user_id=?", (user_id,)).rowcount
        db.execute("DELETE FROM totp_enrolments WHERE user_id=?", (user_id,))
        db.execute("DELETE FROM signin_pending WHERE user_id=?", (user_id,))
        c = db.execute("DELETE FROM code_attempts WHERE user_id=?", (user_id,)).rowcount
        n = db.execute("DELETE FROM sessions WHERE user_id=?", (user_id,)).rowcount
        audit.write(db, RECOVERY, "totp-recovery-disable", target=username,
                    detail=f"two-step sign-in {'turned off' if was_on else 'was already off'} by the recovery command; "
                           f"{b} backup code(s) voided; {c} code check row(s) removed; {n} session(s) ended")
        db.execute("COMMIT")
    except BaseException:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise
    return bool(was_on), n
