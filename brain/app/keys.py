"""The brain's install secret and the key that encrypts stored TOTP secrets.

The install secret is 32 random bytes, kept as 64 hexadecimal characters in <MOMUS_DATA_DIR>/install_secret. The
brain creates it on first start: it writes a new temporary file in the same folder (exclusive create, no link
followed, mode 0600), syncs it, and links it to the final name, which fails if that name exists, so a stop at any
point leaves either no secret or a whole one; temporary files left by an earlier stop are removed. A folder it cannot
write is a refusal with a plain message. It refuses to start when
the file is not a regular file, can be read or written by group or others, or does not hold exactly 64 hexadecimal
characters. The TOTP key is HKDF-SHA-256 of the install secret with a fixed purpose label; a TOTP secret is sealed
with AES-256-GCM (the pinned cryptography package) under a fresh 12-byte nonce, with the account id as associated
data, so a sealed value copied to another account does not open. Without the install secret no stored TOTP secret
can be read; the recovery command (tools/admin.py disable-totp) turns TOTP off for an account."""
import base64
import os
import re
import secrets
import stat

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

FILE_NAME = "install_secret"
TMP_PREFIX = ".install_secret."
TMP_SUFFIX = ".tmp"
SECRET_BYTES = 32
TOTP_LABEL = b"momus brain: TOTP secret encryption, v1"
SEALED_PREFIX = "v1$"
NONCE_BYTES = 12
_HEX_RE = re.compile(r"[0-9a-f]{64}")


class SecretFileProblem(Exception):
    """The install secret file cannot be used (fixed message, never its content)."""


def path(settings):
    return os.path.join(settings.data_dir, FILE_NAME)


def load_or_create(settings):
    """The install secret's 32 bytes, creating the file when it does not exist."""
    p = path(settings)
    try:
        os.makedirs(settings.data_dir, exist_ok=True)
        if not os.path.lexists(p):
            _create(settings.data_dir, p)
    except OSError as e:
        raise SecretFileProblem(f"The brain's install secret ({p}) could not be created: the data folder "
                                f"{settings.data_dir} cannot be written ({e.strerror or type(e).__name__}).") from None
    return read(p)


def _create(folder, p):
    for name in os.listdir(folder):                     # left by a stop before the link: never the secret
        if name.startswith(TMP_PREFIX) and name.endswith(TMP_SUFFIX):
            try:
                os.unlink(os.path.join(folder, name))
            except FileNotFoundError:
                pass
    tmp = os.path.join(folder, TMP_PREFIX + secrets.token_hex(8) + TMP_SUFFIX)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(fd, "w", encoding="ascii") as fh:
            fh.write(secrets.token_bytes(SECRET_BYTES).hex() + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.link(tmp, p)                             # fails if the name exists: an existing secret is never replaced
        except FileExistsError:
            pass
        dfd = os.open(folder, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass


def read(p):
    try:
        fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        raise SecretFileProblem(f"The brain's install secret ({p}) cannot be opened.") from None
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        raise SecretFileProblem(f"The brain's install secret ({p}) is not a regular file.")
    with os.fdopen(fd, "rb") as fh:
        if st.st_mode & 0o077:
            raise SecretFileProblem(f"The brain's install secret ({p}) can be read or written by others: "
                                    "set its mode to 600 (chmod 600) and start the brain again.")
        data = fh.read(SECRET_BYTES * 2 + 2)
    text = data.decode("ascii", "replace").strip()
    if not _HEX_RE.fullmatch(text):
        raise SecretFileProblem(f"The brain's install secret ({p}) does not hold 64 hexadecimal characters.")
    return bytes.fromhex(text)


def totp_key(install_secret):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=TOTP_LABEL).derive(install_secret)


def _aad(user_id):
    return f"momus-totp-secret:account:{int(user_id)}".encode("ascii")


def seal(key, user_id, plaintext):
    nonce = secrets.token_bytes(NONCE_BYTES)
    ct = AESGCM(key).encrypt(nonce, plaintext, _aad(user_id))
    return SEALED_PREFIX + base64.b64encode(nonce + ct).decode("ascii")


def open_sealed(key, user_id, sealed):
    """The plaintext, or None when the value does not open under this key and account."""
    if not isinstance(sealed, str) or not sealed.startswith(SEALED_PREFIX) or len(sealed) > 512:
        return None
    try:
        raw = base64.b64decode(sealed[len(SEALED_PREFIX):], validate=True)
        if len(raw) < NONCE_BYTES + 16:
            return None
        return AESGCM(key).decrypt(raw[:NONCE_BYTES], raw[NONCE_BYTES:], _aad(user_id))
    except (InvalidTag, ValueError):
        return None
