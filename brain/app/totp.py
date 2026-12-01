"""Time-based one-time passwords (RFC 6238): HMAC-SHA-1, 6 digits, a 30-second step, a 160-bit secret shown in Base32.
Standard library only. A code is checked against the current step and one step either side; verify() returns the
step it matched, and refuses a step at or before the last one accepted, so a code is accepted once."""
import base64
import hashlib
import hmac
import re
import secrets
import struct
import urllib.parse

DIGITS = 6
STEP = 30
WINDOW = 1                       # steps accepted either side of the current one
SECRET_BYTES = 20                # 160 bits
ISSUER = "Momus"
CODE_RE = re.compile(r"[0-9]{6}")


def new_secret():
    return secrets.token_bytes(SECRET_BYTES)


def b32(secret):
    """The secret as an authenticator app takes it: Base32, upper case, no padding (32 characters)."""
    return base64.b32encode(secret).decode("ascii").rstrip("=")


def from_b32(text):
    s = "".join(text.split()).upper()
    return base64.b32decode(s + "=" * (-len(s) % 8))


def hotp(key, counter, digits=DIGITS):
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    n = struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF
    return str(n % 10 ** digits).zfill(digits)


def code_at(key, t, digits=DIGITS):
    return hotp(key, int(t) // STEP, digits)


def normalize(code):
    """A typed code without spaces, or None when it is not six ASCII digits."""
    if not isinstance(code, str) or len(code) > 64:
        return None
    s = "".join(code.split())
    return s if CODE_RE.fullmatch(s) else None


def verify(key, code, t, last_step):
    """The step the code matches within the window, or None. Every step in the window is computed and compared in
    constant time; a step at or before last_step (the last accepted) is refused."""
    typed = normalize(code)
    now_step = int(t) // STEP
    matched = None
    probe = (typed or "x" * DIGITS).encode("ascii")
    for step in range(now_step - WINDOW, now_step + WINDOW + 1):
        hit = hmac.compare_digest(hotp(key, step).encode("ascii"), probe)
        if hit and matched is None and (last_step is None or step > last_step):
            matched = step
    return matched if typed is not None else None


def provisioning_uri(secret_b32, account):
    """The otpauth:// URI an authenticator app reads from the QR code: issuer and account percent-encoded."""
    label = urllib.parse.quote(ISSUER, safe="") + ":" + urllib.parse.quote(account, safe="")
    q = (f"secret={secret_b32}&issuer={urllib.parse.quote(ISSUER, safe='')}"
         f"&algorithm=SHA1&digits={DIGITS}&period={STEP}")
    return f"otpauth://totp/{label}?{q}"
