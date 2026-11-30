#!/usr/bin/env python3
"""template_index.py - the index of a nuclei template set: for every template file, its id, the CVE ids it declares
(info.classification.cve-id), its tags, its severity and its path relative to the set's folder. Standard library only.

    python3 -I -B template_index.py build --templates DIR [--version V | --version-from CONFIG.json]

The scanner has no YAML library. read_template() is a strict line reader: it takes the few fields above only where it
can read them unambiguously, and returns None for a file it cannot read that way (the file is skipped and counted).
It refuses: a control character other than tab, CR and LF (a NUL byte included), a character some readers take as a
line break (NEL, U+2028, U+2029), a CR that does not end a line, a tab in an indentation, a document marker (--- or ...), a duplicate key at the top level, under info or
under info.classification, a quoted string or flow collection that does not close on its line, a block scalar, an
anchor, alias or explicit tag in a value it reads, and any value outside its strict form. Only regular .yaml files are
read, at most MAX_TEMPLATE_BYTES each, found without following a link, inside the set's folder.

The index is written into the set's own folder as INDEX_FILE (no .yaml or .json suffix, so nuclei never loads it as
a template): when the image is built (the baked set) and by the update-templates job before the new set is renamed
into place, so a set never becomes current without its index. load_index() reads it back strictly; a set without a
valid index has no CVE checks.

Only plain HTTP templates are indexed: under http/ of their folder, with top-level keys id, info, http and at most
variables (no other protocol, flow, self-contained, workflows, headless, code, javascript or unknown key); every other
readable template is counted as not a check. A check for a CVE id is an indexed template that declares the id. The published file
(published/templates/index.json, PUBLISHED_SCHEMA) is derived from the index: per CVE id, how many checks a
cve-check job would run after the always-excluded tags (config/exclude_tags.txt) are removed, and "active" when every
such check carries a tag the safe profile excludes. It holds no template text, path or name.
"""
import argparse
import datetime as dt
import hashlib
import json
import os
import re
import stat
import sys

INDEX_FILE = ".momus-template-index"
INDEX_SCHEMA = "momus-template-set-index-v1"
PRODUCTS_FILE = ".momus-template-products"
PRODUCTS_SCHEMA = "momus-template-products-v2"
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
PUBLISHED_SCHEMA = "momus-template-index-v1"
PUBLISHED_DIR, PUBLISHED_FILE = "templates", "index.json"
MAX_TEMPLATE_BYTES = 1 << 20
MAX_INDEX_BYTES = 64 << 20
MAX_TEMPLATES = 200000
CHECK_FOLDER = "http"                 # the protocol folder whose templates take the URLs a scan found
ACTIVE_TAGS = ("default-login", "sqli", "rce", "lfi", "ssrf", "xss", "injection")   # recon.sh ACTIVE_TAGS
SEVERITIES = ("info", "low", "medium", "high", "critical", "unknown")

ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
TAG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
VERSION_RE = re.compile(r"^v?\d{1,4}\.\d{1,4}\.\d{1,4}$")
PATH_RE = re.compile(r"^(?:[A-Za-z0-9_][A-Za-z0-9._-]{0,127}/){0,12}[A-Za-z0-9_][A-Za-z0-9._-]{0,127}\.yaml$")
KEY_RE = re.compile(r"^([A-Za-z0-9_][A-Za-z0-9_.-]*):(?:\s+(.*))?$")
BLOCK_SCALAR_RE = re.compile(r"^[|>][0-9+-]*\s*(?:#.*)?$")
CONTAINERS = ((), ("info",), ("info", "classification"))
WANTED = {("id",): "id", ("info", "severity"): "severity", ("info", "tags"): "tags",
          ("info", "classification", "cve-id"): "cves"}


class Unreadable(Exception):
    """The template cannot be read unambiguously by the line reader."""


def _quote_end(v):
    """The index of the quote closing the quoted string that starts v ("..." with backslash escapes, '...' with ''),
    or -1 when it does not close on this line."""
    q, i = v[0], 1
    while i < len(v):
        c = v[i]
        if q == '"' and c == "\\":
            i += 2
            continue
        if c == q:
            if q == "'" and v[i + 1:i + 2] == "'":
                i += 2
                continue
            return i
        i += 1
    return -1


def _strip_comment(v):
    """A plain value without a trailing ' #' comment; a quoted value is kept whole (its closing quote is checked)."""
    if v[:1] in ("'", '"'):
        end = _quote_end(v)
        if end < 0:
            raise Unreadable("a quoted value that does not close on its line")
        rest = v[end + 1:].strip()
        if rest and not rest.startswith("#"):
            raise Unreadable("text after a quoted value")
        return v[:end + 1]
    m = re.search(r"\s#", v)
    return (v[:m.start()] if m else v).strip()


def _scalar(v):
    """The plain or simply quoted scalar v, or Unreadable. No escapes, anchors, aliases or explicit tags."""
    v = _strip_comment(v.strip())
    if v[:1] in ("'", '"'):
        inner = v[1:-1]
        if "\\" in inner or "'" in inner or '"' in inner:
            raise Unreadable("an escape inside a quoted value")
        return inner.strip()
    if v[:1] in ("&", "*", "!", "[", "{", "|", ">", "%", "@", "`"):
        raise Unreadable("an anchor, alias, tag, collection or block scalar where a plain value is read")
    return v


def _items(v):
    """A one-line value read as a list: a flow list [a, b] or a comma-separated scalar."""
    v = _strip_comment(v.strip())
    if v.startswith("["):
        if not v.endswith("]") or v.count("[") != 1 or v.count("]") != 1:
            raise Unreadable("a flow list that does not close on its line")
        return [_scalar(x) for x in v[1:-1].split(",") if x.strip()]
    if v.startswith("{"):
        raise Unreadable("a flow mapping where a list is read")
    return [x.strip() for x in _scalar(v).split(",") if x.strip()]


# A check is a plain HTTP template: its top-level keys are id, info, http and at most variables. Any other top-level
# key (another protocol, a flow, self-contained, workflows, an unknown key) makes the template no check.
CHECK_TOP_KEYS = {"id", "info", "http", "variables"}
# characters the reader refuses outright: control characters other than tab, CR and LF, and the characters some
# readers take as line breaks (NEL, LINE SEPARATOR, PARAGRAPH SEPARATOR)
BAD_CHARS = frozenset(chr(c) for c in list(range(32)) + [0x7f, 0x85, 0x2028, 0x2029] if chr(c) not in "\t\r\n")


def read_template(text):
    """{"id", "cves", "tags", "severity", "keys"} read from a template's text (keys: its top-level keys, sorted), or
    None when it cannot be read unambiguously."""
    try:
        return _read(text)
    except Unreadable:
        return None


def _read(text):
    found, seen = _scan(text, WANTED, CONTAINERS)
    return _fields(found, seen)


def _scan(text, wanted, containers):
    """(found, seen): the raw values of the wanted paths and the keys seen in each container, read with the strict
    rules above; Unreadable otherwise."""
    found = {}          # path -> the raw value after "key:" (a string), or the list of its block items
    seen = {c: set() for c in containers}
    child_indent = {(): 0}   # container -> the indentation of its keys (the first key sets it)
    stack = []          # [(indent, key)]: the open block-mapping keys
    block = None        # indent of a key whose block scalar is being skipped
    if BAD_CHARS.intersection(text):
        raise Unreadable("a control character, or a character read as a line break")
    lines = text.split("\n")
    if any("\r" in ln[:-1] for ln in lines):
        raise Unreadable("a CR that does not end a line")
    for raw in (ln[:-1] if ln.endswith("\r") else ln for ln in lines):
        if not raw.strip() or raw.lstrip(" ").startswith("#"):
            continue
        body = raw.lstrip(" ")
        indent = len(raw) - len(body)
        if body[:1] == "\t":
            raise Unreadable("a tab in an indentation")
        if block is not None:
            if indent > block:
                continue
            block = None
        if indent == 0 and body.rstrip() in ("---", "..."):
            raise Unreadable("a document marker")
        item = body == "-" or body.startswith("- ")
        if item and stack and stack[-1][0] == indent:
            path = tuple(k for _, k in stack)
        else:
            while stack and stack[-1][0] >= indent:
                stack.pop()
            path = tuple(k for _, k in stack)
        if item:
            if path in wanted:
                if not isinstance(found.get(path), list):
                    raise Unreadable("list items after a value")
                found[path].append(_scalar(body[1:]))
            elif path in containers:
                raise Unreadable("a list item where keys are expected")
            else:
                content = body[1:].strip()
                km = KEY_RE.match(content)
                if BLOCK_SCALAR_RE.match(content) or (km and BLOCK_SCALAR_RE.match((km.group(2) or "").strip())):
                    block = indent              # "- |" or "- key: |": the block's lines are deeper than the dash
            continue
        if path in wanted:
            raise Unreadable("a line inside a value that is read")
        m = KEY_RE.match(body.rstrip())
        if path in containers:
            if not m:
                raise Unreadable("a line that is not a plain key where keys are expected")
            if child_indent.setdefault(path, indent) != indent:
                raise Unreadable("keys of one mapping at different indentations")
        elif not m:
            continue
        key, value = m.group(1), (m.group(2) or "").strip()
        if value.startswith("#"):
            value = ""
        full = path + (key,)
        if path in containers:
            if key in seen[path] or key == "<<":
                raise Unreadable("a duplicate or merge key")
            seen[path].add(key)
        if full in containers and value:
            raise Unreadable("a mapping read as a value")
        if BLOCK_SCALAR_RE.match(value):
            if full in wanted:
                raise Unreadable("a block scalar where a value is read")
            block = indent
            continue
        if value[:1] in ("'", '"'):
            _strip_comment(value)                   # refuses a quote that does not close on its line
        elif value[:1] in ("[", "{") and not _strip_comment(value).endswith(("]", "}")):
            raise Unreadable("a flow collection that does not close on its line")
        if full in wanted:
            found[full] = value if value else []
        if not value:
            stack.append((indent, key))
    return found, seen


def _fields(found, seen):
    if not isinstance(found.get(("id",)), str) or "info" not in seen[()]:
        raise Unreadable("no id or no info block")
    tid = _scalar(found[("id",)])
    if not ID_RE.fullmatch(tid):
        raise Unreadable("an id outside its strict form")
    sev = found.get(("info", "severity"), "unknown")
    sev = _scalar(sev).lower() if isinstance(sev, str) else None
    if sev not in SEVERITIES:
        raise Unreadable("a severity outside its strict form")
    out = {"id": tid, "severity": sev, "keys": sorted(seen[()])}
    for path, name, rule, norm in ((("info", "tags"), "tags", TAG_RE, str.lower),
                                   (("info", "classification", "cve-id"), "cves", CVE_RE, str.upper)):
        v = found.get(path, [])
        if isinstance(v, str) and _strip_comment(v).lower() in ("null", "~"):
            v = []
        vals = _items(v) if isinstance(v, str) else v
        clean = []
        for x in vals:
            x = norm(x.strip())
            if not rule.fullmatch(x):
                raise Unreadable(f"a value of {name} outside its strict form")
            if x not in clean:
                clean.append(x)
        if len(clean) > 64:
            raise Unreadable(f"more than 64 values of {name}")
        out[name] = sorted(clean)
    return out


# ---------------------------------------------------------------- the product a template declares
# Read apart from the index fields, with the same strict line reader: a template whose product cannot be read is still
# indexed, with no product. info.metadata is a container here only, so a template the index reads is never skipped
# because of its metadata.
PRODUCT_CONTAINERS = CONTAINERS + (("info", "metadata"),)
PRODUCT_WANTED = {("info", "classification", "cpe"): "cpe", ("info", "metadata", "vendor"): "vendor",
                  ("info", "metadata", "product"): "product"}
VENDOR_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
PRODUCT_FIELD_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}(?:\\!)?$")
# a CPE 2.3 name of an application: cpe:2.3:a:VENDOR:PRODUCT and eight more fields with no colon, escape or space
CPE_RE = re.compile(r"^cpe:2\.3:a:([a-z0-9][a-z0-9_.-]{0,63}):([a-z0-9][a-z0-9_.-]{0,63}(?:\\!)?)(?::[^:\\\s]+){8}$")
PRODUCT_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}:[a-z0-9][a-z0-9_.-]{0,63}(?:\\!)?$")   # vendor:product


def read_product(text):
    """The product a template declares, as "vendor:product" (lower case), or None. From info.classification.cpe (an
    application CPE 2.3 name) and info.metadata vendor and product (two plain scalars). None when the template
    declares neither, when a declared value is outside its strict form or is a list, when only one of vendor and
    product is given, when the CPE and the metadata name different products, or when the reader refuses the file."""
    try:
        found, _ = _scan(text, PRODUCT_WANTED, PRODUCT_CONTAINERS)
        cpe, vendor, product = (found.get(("info", "classification", "cpe")), found.get(("info", "metadata", "vendor")),
                                found.get(("info", "metadata", "product")))
        pairs = set()
        if cpe is not None:
            if not isinstance(cpe, str):
                return None
            m = CPE_RE.fullmatch(_scalar(cpe).lower())
            if not m:
                return None
            pairs.add(f"{m.group(1)}:{m.group(2)}")
        if vendor is not None and product is not None:
            if not isinstance(vendor, str) or not isinstance(product, str):
                return None
            v, p = _scalar(vendor).lower(), _scalar(product).lower()
            if not VENDOR_RE.fullmatch(v) or not PRODUCT_FIELD_RE.fullmatch(p):
                return None
            pairs.add(f"{v}:{p}")
        return pairs.pop() if len(pairs) == 1 else None
    except Unreadable:
        return None


# ---------------------------------------------------------------- reading a set
def _read_regular(path, limit):
    """The bytes of a regular file of at most limit bytes, opened without following a link; None otherwise."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
            return None
        chunks, n = [], 0
        while n <= limit:
            b = os.read(fd, min(1 << 20, limit + 1 - n))
            if not b:
                break
            chunks.append(b)
            n += len(b)
        return None if n > limit else b"".join(chunks)
    except OSError:
        return None
    finally:
        os.close(fd)


def walk(root):
    """Relative paths of the .yaml files under root, found without following a link (a linked folder or file is not
    entered or read), sorted."""
    out = []
    base = os.path.realpath(root)

    def visit(d, rel):
        try:
            with os.scandir(d) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            return
        for e in entries:
            if e.name.startswith("."):
                continue
            r = f"{rel}/{e.name}" if rel else e.name
            try:
                if e.is_symlink():
                    continue
                if e.is_dir(follow_symlinks=False):
                    visit(e.path, r)
                elif e.is_file(follow_symlinks=False) and e.name.endswith(".yaml"):
                    out.append(r)
            except OSError:
                continue
    if os.path.isdir(base) and not os.path.islink(root):
        visit(base, "")
    return out


def build(root, version=None, now=None, products=None):
    """The index of the set in root: {"schema", "version", "created_at", "files", "read", "skipped", "not_checks",
    "templates"}. Only plain HTTP templates under http/ are indexed (is_check_template); a template the reader cannot
    read is counted in skipped, a readable one that is no plain HTTP template in not_checks. products: a dict filled
    with {path: {"sha256": the file's SHA-256 as read, "product": "vendor:product" or None (read_product)}} for every
    indexed template."""
    base = os.path.realpath(root)
    rows, skipped, files, other = [], 0, 0, 0
    for rel in walk(root):
        files += 1
        p = os.path.join(base, rel)
        real = os.path.realpath(p)
        raw = None
        if real.startswith(base + os.sep) and PATH_RE.fullmatch(rel):
            raw = _read_regular(p, MAX_TEMPLATE_BYTES)
        t = None
        if raw is not None:
            try:
                t = read_template(raw.decode("utf-8"))
            except UnicodeDecodeError:
                t = None
        if t is None or len(rows) >= MAX_TEMPLATES:
            skipped += 1
            continue
        if not is_check_template(rel, t):
            other += 1
            continue
        rows.append({"path": rel, **{k: v for k, v in t.items() if k != "keys"}})
        if products is not None:
            products[rel] = {"sha256": hashlib.sha256(raw).hexdigest(), "product": read_product(raw.decode("utf-8"))}
    return {"schema": INDEX_SCHEMA, "version": version if isinstance(version, str) and VERSION_RE.fullmatch(version) else None,
            "created_at": (now or dt.datetime.now(dt.timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "files": files, "read": len(rows), "skipped": skipped, "not_checks": other, "templates": rows}


def is_check_template(rel, t):
    """A template read by read_template is a check when it lies under http/ and its top-level keys are a plain HTTP
    template's (CHECK_TOP_KEYS, with http among them)."""
    return rel.startswith(CHECK_FOLDER + "/") and "http" in t["keys"] and set(t["keys"]) <= CHECK_TOP_KEYS


def _write_new(path, data):
    """data into a new file at path (refused when the name exists, a link is never followed), mode 644: the baked
    index is written by root at build time and read by the scanner user; the published file is read by the brain's
    user, another uid."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o644)
    try:
        os.fchmod(fd, 0o644)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fd = None
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
    finally:
        if fd is not None:
            os.close(fd)


def write_index(root, index):
    """INDEX_FILE in root: a dot-named temporary file, then one rename. Returns its path."""
    path = os.path.join(root, INDEX_FILE)
    tmp = os.path.join(root, f".{INDEX_FILE}.tmp-{os.getpid()}")
    if os.path.lexists(tmp):
        os.unlink(tmp)
    _write_new(tmp, json.dumps(index, separators=(",", ":"), sort_keys=True) + "\n")
    os.replace(tmp, path)
    return path


class _Dup(ValueError):
    pass


def _no_dup(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise _Dup()
        d[k] = v
    return d


def check_index(doc):
    """The index doc when every field and row is in its strict form, else None (the set then has no CVE checks)."""
    if not isinstance(doc, dict) or set(doc) != {"schema", "version", "created_at", "files", "read", "skipped", "not_checks", "templates"}:
        return None
    if doc["schema"] != INDEX_SCHEMA or not isinstance(doc["templates"], list) or len(doc["templates"]) > MAX_TEMPLATES:
        return None
    if doc["version"] is not None and not (isinstance(doc["version"], str) and VERSION_RE.fullmatch(doc["version"])):
        return None
    for k in ("files", "read", "skipped", "not_checks"):
        if isinstance(doc[k], bool) or not isinstance(doc[k], int) or doc[k] < 0:
            return None
    paths = set()
    for t in doc["templates"]:
        if not isinstance(t, dict) or set(t) != {"path", "id", "cves", "tags", "severity"}:
            return None
        if not isinstance(t["path"], str) or not PATH_RE.fullmatch(t["path"]) or t["path"] in paths:
            return None
        paths.add(t["path"])
        if not isinstance(t["id"], str) or not ID_RE.fullmatch(t["id"]) or t["severity"] not in SEVERITIES:
            return None
        for k, rule in (("cves", CVE_RE), ("tags", TAG_RE)):
            v = t[k]
            if not isinstance(v, list) or len(v) > 64 or len(set(v)) != len(v) or not all(isinstance(x, str) and rule.fullmatch(x) for x in v):
                return None
    return doc


def load_index(root):
    """The checked index of the set in root, or None (no file, a link, too large, not strict JSON, or a bad row)."""
    if not root or not os.path.isdir(root):
        return None
    raw = _read_regular(os.path.join(root, INDEX_FILE), MAX_INDEX_BYTES)
    if raw is None:
        return None
    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_dup)
    except (ValueError, UnicodeDecodeError, RecursionError):
        return None
    return check_index(doc)


# ---------------------------------------------------------------- the products file
def write_products(root, index, products):
    """PRODUCTS_FILE in root: every indexed template's SHA-256 at build and its product (or null), bound to the index
    written with it (its created_at and version): a dot-named temporary file, then one rename. Returns its path."""
    doc = {"schema": PRODUCTS_SCHEMA, "index_created_at": index["created_at"], "version": index["version"],
           "templates": {k: {"sha256": products[k]["sha256"], "product": products[k]["product"]} for k in sorted(products)}}
    path = os.path.join(root, PRODUCTS_FILE)
    tmp = os.path.join(root, f".{PRODUCTS_FILE}.tmp-{os.getpid()}")
    if os.path.lexists(tmp):
        os.unlink(tmp)
    _write_new(tmp, json.dumps(doc, separators=(",", ":"), sort_keys=True) + "\n")
    os.replace(tmp, path)
    return path


def check_products(doc, index):
    """{path: {"sha256", "product"}} when doc is a products file in its strict form, bound to this index (the same
    created_at and version) and naming exactly the paths the index holds, each with a SHA-256 (64 lower-case hex) and
    a product (vendor:product) or null; else None (the set then has no products and no template runs by product)."""
    if not isinstance(doc, dict) or not isinstance(index, dict) or set(doc) != {"schema", "index_created_at", "version", "templates"}:
        return None
    if doc["schema"] != PRODUCTS_SCHEMA or doc["index_created_at"] != index.get("created_at") or doc["version"] != index.get("version"):
        return None
    rows = doc["templates"]
    paths = {t["path"] for t in index.get("templates") or []}
    if not isinstance(rows, dict) or set(rows) != paths:
        return None
    out = {}
    for k, v in rows.items():
        if not isinstance(v, dict) or set(v) != {"sha256", "product"}:
            return None
        if not isinstance(v["sha256"], str) or not SHA256_RE.fullmatch(v["sha256"]):
            return None
        if v["product"] is not None and not (isinstance(v["product"], str) and PRODUCT_RE.fullmatch(v["product"])):
            return None
        out[k] = {"sha256": v["sha256"], "product": v["product"]}
    return out


def load_products(root, index):
    """The checked products file of the set in root for its loaded index, or None (no file, a link, too large, not
    strict JSON, not bound to this index, or a bad row)."""
    if not root or not os.path.isdir(root) or index is None:
        return None
    raw = _read_regular(os.path.join(root, PRODUCTS_FILE), MAX_INDEX_BYTES)
    if raw is None:
        return None
    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_dup)
    except (ValueError, UnicodeDecodeError, RecursionError):
        return None
    return check_products(doc, index)


# ---------------------------------------------------------------- what a cve-check job may run
def read_exclude_tags(config_dir):
    """The always-excluded tags (config/exclude_tags.txt), or None when the file is missing, unreadable or empty
    (fail closed: nothing is counted or run without it)."""
    raw = _read_regular(os.path.join(config_dir, "exclude_tags.txt"), 1 << 16)
    if raw is None:
        return None
    tags = set()
    for line in raw.decode("utf-8", "replace").splitlines():
        line = line.split("#", 1)[0].strip().lower()
        if line:
            tags.add(line)
    return tags or None


def checks(index, cve, excluded, profile=None):
    """The rows of index that are checks for cve and that a job runs: under http/, no always-excluded tag, and under
    the safe profile no active tag. profile None: both profiles (what the published counts describe)."""
    out = []
    for t in (index or {}).get("templates") or []:
        if cve not in t["cves"] or not t["path"].startswith(CHECK_FOLDER + "/"):
            continue
        tags = set(t["tags"])
        if tags & excluded:
            continue
        if profile == "safe" and tags & set(ACTIVE_TAGS):
            continue
        out.append(t)
    return out


def merge(*indexes):
    """One index from several (the set and, for a lab job, the lab folder): rows keep their own folder's path under a
    "root" key the caller sets. Used only in memory."""
    rows = []
    for ix in indexes:
        rows.extend((ix or {}).get("templates") or [])
    return {"templates": rows}


def published_doc(indexes, excluded, now=None):
    """The published/templates/index.json document for the given indexes (the set, plus the lab folder in lab mode)."""
    per = {}
    version = None
    for ix in indexes:
        if not ix:
            continue
        version = version or ix.get("version")
        for t in ix["templates"]:
            if not t["path"].startswith(CHECK_FOLDER + "/") or set(t["tags"]) & excluded:
                continue
            active = bool(set(t["tags"]) & set(ACTIVE_TAGS))
            for c in t["cves"]:
                n, all_active = per.get(c, (0, True))
                per[c] = (n + 1, all_active and active)
    cves = [{"id": c, "checks": n, "profile": "active" if a else "safe"} for c, (n, a) in sorted(per.items())]
    return {"schema": PUBLISHED_SCHEMA, "version": version,
            "created_at": (now or dt.datetime.now(dt.timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ"), "cves": cves}


def publish(published_dir, doc):
    """Write published/templates/index.json atomically, unless its version and rows are already the same.
    Returns True when written."""
    d = os.path.join(published_dir, PUBLISHED_DIR)
    os.makedirs(d, exist_ok=True)
    path = os.path.join(d, PUBLISHED_FILE)
    cur = _read_regular(path, MAX_INDEX_BYTES)
    if cur is not None:
        try:
            old = json.loads(cur)
            if isinstance(old, dict) and old.get("version") == doc["version"] and old.get("cves") == doc["cves"]:
                return False
        except ValueError:
            pass
    tmp = os.path.join(d, f".{PUBLISHED_FILE}.tmp-{os.getpid()}")
    if os.path.lexists(tmp):
        os.unlink(tmp)
    _write_new(tmp, json.dumps(doc, indent=1, sort_keys=True) + "\n")
    os.replace(tmp, path)
    return True


def digest(doc):
    return hashlib.sha256(json.dumps(doc, sort_keys=True).encode()).hexdigest()


def version_from(config_path):
    try:
        with open(config_path, encoding="utf-8") as fh:
            v = json.load(fh).get("nuclei-templates-version")
        return v if isinstance(v, str) and VERSION_RE.fullmatch(v) else None
    except (OSError, ValueError, AttributeError):
        return None


def main(argv=None):
    ap = argparse.ArgumentParser(description="the index of a nuclei template set")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help=f"write {INDEX_FILE} into the set's folder")
    b.add_argument("--templates", required=True)
    b.add_argument("--version")
    b.add_argument("--version-from", help="a nuclei .templates-config.json holding nuclei-templates-version")
    a = ap.parse_args(argv)
    if a.cmd == "build":
        version = a.version if a.version else (version_from(a.version_from) if a.version_from else None)
        prods = {}
        ix = build(a.templates, version, products=prods)
        write_index(a.templates, ix)
        write_products(a.templates, ix, prods)
        n = sum(1 for t in ix["templates"] if t["cves"])
        np = sum(1 for v in prods.values() if v["product"])
        print(f"template index: {ix['files']} files; {ix['read']} plain HTTP templates indexed ({n} declaring a CVE id, "
              f"{np} declaring a product); {ix['not_checks']} not plain HTTP templates; {ix['skipped']} skipped "
              "(not read unambiguously)")
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
