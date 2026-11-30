"""importance.py - asset importance: a per-host setting an admin makes in the brain (low, normal, high, critical).

The brain sends the settings in every job's scope ("asset_importance": a list of {"host", "importance"}); the runner
checks them with validate() and writes them to scope/asset_importance.txt, one "<host> <importance>" line per host,
sorted by host. Ingest reads that file again with read_file(), which accepts exactly what the runner writes and
nothing else, and scoring.py applies adjust() to impact after every other impact rule and floor.

A host without a setting is normal. A missing file means every host is normal. The same table is kept in
brain/app/importance.py; brain/tests/test_importance.py checks that the two are equal."""
import os
import stat
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import scope as SC  # noqa: E402

VALUES = ("low", "normal", "high", "critical")
DEFAULT = "normal"
# importance -> (how many steps impact moves, the reason code shown when the importance is not normal)
TABLE = {"low": (-1, "importance_low"), "normal": (0, None), "high": (1, "importance_high"), "critical": (2, "importance_critical")}
MAX_HOSTS = 1000                  # settings a job may carry (and the brain may store); see docs/reference/job-format.md
FILE = "asset_importance.txt"
ENTRY_KEYS = {"host", "importance"}
MAX_FILE_BYTES = MAX_HOSTS * 300  # the longest host name (253) and the longest value, with room to spare


class ImportanceError(ValueError):
    """A setting or a settings file that is not exactly in the documented form. The message never repeats a value."""


def adjust(impact, importance):
    """Impact (1 to 5) moved by the importance's step and kept within 1 to 5. Raises ImportanceError for anything
    that is not one of VALUES."""
    if not isinstance(importance, str) or importance not in TABLE:
        raise ImportanceError("importance: must be one of " + ", ".join(VALUES))
    return max(1, min(5, impact + TABLE[importance][0]))


def validate(entries, where="scope.asset_importance", name_check=None):
    """The checked list of a job's settings: a list of at most MAX_HOSTS objects with exactly the keys host and
    importance, each host a host name in the scope's form and listed once, each importance one of VALUES. Returns
    {host: importance}, normal entries included. name_check(value, where) returns the checked name or raises; by
    default scope.py's rule is used and ImportanceError raised."""
    if not isinstance(entries, list):
        raise ImportanceError(f"{where}: must be a list")
    if len(entries) > MAX_HOSTS:
        raise ImportanceError(f"{where}: more than {MAX_HOSTS} entries")
    out = {}
    for i, e in enumerate(entries):
        w = f"{where}[{i}]"
        if not isinstance(e, dict) or set(e) != ENTRY_KEYS:
            raise ImportanceError(f"{w}: must be an object with exactly host and importance")
        host = name_check(e["host"], f"{w}.host") if name_check else _name(e["host"], f"{w}.host")
        if host in out:
            raise ImportanceError(f"{w}.host: listed twice")
        imp = e["importance"]
        if not isinstance(imp, str) or imp not in VALUES:
            raise ImportanceError(f"{w}.importance: must be one of " + ", ".join(VALUES))
        out[host] = imp
    return out


def _name(v, where):
    if not isinstance(v, str) or not v or SC.norm_name(v) != v:
        raise ImportanceError(f"{where}: not a valid host name (lower case, labels a-z 0-9 - _, no trailing dot)")
    return v


def file_text(settings):
    """The file the runner writes from validate()'s result: one "<host> <importance>" line per host, sorted."""
    return "".join(f"{h} {settings[h]}\n" for h in sorted(settings))


def read_file(path):
    """{host: importance} from a settings file, or {} when there is none. The file is checked as untrusted input: a
    regular file of at most MAX_FILE_BYTES of UTF-8, every line exactly "<host> <importance>" ending in a newline,
    hosts in the scope's form, sorted and each listed once, at most MAX_HOSTS lines. Anything else raises
    ImportanceError naming the line."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except FileNotFoundError:
        return {}
    except OSError:
        raise ImportanceError(f"{FILE}: cannot be opened as a regular file")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ImportanceError(f"{FILE}: not a regular file")
        if st.st_size > MAX_FILE_BYTES:
            raise ImportanceError(f"{FILE}: larger than {MAX_FILE_BYTES} bytes")
        os.set_blocking(fd, True)
        with os.fdopen(fd, "rb") as fh:
            fd = None
            raw = fh.read(MAX_FILE_BYTES + 1)
    finally:
        if fd is not None:
            os.close(fd)
    if len(raw) > MAX_FILE_BYTES:
        raise ImportanceError(f"{FILE}: larger than {MAX_FILE_BYTES} bytes")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ImportanceError(f"{FILE}: not UTF-8")
    if text and not text.endswith("\n"):
        raise ImportanceError(f"{FILE}: the last line has no newline")
    lines = text.split("\n")[:-1] if text else []
    if len(lines) > MAX_HOSTS:
        raise ImportanceError(f"{FILE}: more than {MAX_HOSTS} lines")
    out, last = {}, None
    for n, line in enumerate(lines, 1):
        parts = line.split(" ")
        if len(parts) != 2:
            raise ImportanceError(f"{FILE} line {n}: not \"<host> <importance>\"")
        host, imp = parts
        if not host or SC.norm_name(host) != host:
            raise ImportanceError(f"{FILE} line {n}: not a valid host name")
        if imp not in VALUES:
            raise ImportanceError(f"{FILE} line {n}: importance must be one of " + ", ".join(VALUES))
        if last is not None and host <= last:
            raise ImportanceError(f"{FILE} line {n}: hosts must be sorted and listed once")
        out[host] = imp
        last = host
    return out
