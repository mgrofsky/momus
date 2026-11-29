"""A small Markdown renderer for the in-app documentation pages (docs/*.md). Standard library only.

Safe by construction, not by filtering: parse() turns the source into a tree of a few known node types, and the
template _markdown.html writes fixed tags for them, with every text value going through the templates' own
autoescape. Nothing here builds HTML, and no source text reaches the page except as an escaped text value, so raw
HTML in a source file is shown as text. Links are rewritten by rule (link()); a link that is not allowed is shown as
its text followed by its target in a code span.

Node types. Every node is a plain dict with a "t" key; key names are chosen so that none is a dict method name in
templates (no "items", "keys", "values", "get"):
  block:  heading {level 1-4, id, c}   para {c}   code {s}   quote {c: blocks}   table {head: [cells], rows: [[cells]]}
          list {ordered, start, entries: [{c, sub: list node or None}]}
  inline: text {s}   code {s}   strong {c}   em {c}   link {href, external, c}   path {c, s}
A cell is a list of inline nodes.

Supported, and nothing else: ATX headings (# to ####; ##### and ###### are shown as level 4), paragraphs, unordered
and ordered lists with one level of nesting, pipe tables with a header row, fenced code blocks (the info string is
ignored), block quotes, inline code, bold (**), emphasis (*), links, and backslash escapes. An image is shown as its
alt text followed by its path, never as an image. Anything else is shown as text: indented code blocks, setext
headings, horizontal rules, HTML, reference-style links, underscore emphasis, hard line breaks.

Bounded: a source over MAX_BYTES is refused by the caller (read_doc); block quotes nest at most MAX_QUOTE_DEPTH, inline
spans at most MAX_INLINE_DEPTH; a table has at most MAX_COLUMNS columns; and every inline delimiter search remembers a
failure, so no input makes the parser scan the same text over and over. No regular expression here has a nested
quantifier.
"""
import bisect
import html
import re
import urllib.parse

MAX_BYTES = 512 * 1024
MAX_QUOTE_DEPTH = 3
MAX_INLINE_DEPTH = 4
MAX_COLUMNS = 16
MAX_BACKTICKS = 8
MAX_ORDERED_START = 999_999_999

# the documents that have an in-app page: a link to one of them (with or without "docs/", with or without a fragment)
# becomes its route
ROUTES = {"data-flows.md": "/docs/data-flows", "version-watch.md": "/docs/version-watch", "analyst.md": "/docs/analyst",
          "likelihood-and-impact.md": "/docs/likelihood-and-impact"}
# ids the page itself uses: a heading never gets one of these
RESERVED_IDS = ("main-content", "sidebar-nav", "on-this-page", "diagram", "numbered-flows", "colors-and-lines", "what-is-sent",
                "document")

FRAGMENT_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,99}")                      # fullmatch only
LABEL_RE = re.compile(r"[a-z0-9-]{1,63}")                                 # fullmatch only; one host name label
URL_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~:/?#[]@!$&()*+,;=%")
PUNCT = frozenset("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~")
LIST_RE = re.compile(r"( {0,3})([-*+]|[0-9]{1,9}[.)])( +|$)")             # match at line start
FENCE_RE = re.compile(r" {0,3}(`{3,}|~{3,})")
HEADING_RE = re.compile(r" {0,3}(#{1,6})( |$)")
DELIM_CELL_RE = re.compile(r" *:?-+:? *")                                  # fullmatch only


# ---------------------------------------------------------------- reading
def read_doc(path):
    """(text, None) for a readable source of at most MAX_BYTES, else (None, reason) with reason 'missing' or 'large'."""
    try:
        with open(path, "rb") as fh:
            data = fh.read(MAX_BYTES + 1)
    except OSError:
        return None, "missing"
    if len(data) > MAX_BYTES:
        return None, "large"
    return data.decode("utf-8", "replace"), None


def normalize(text):
    return text.replace("\r\n", "\n").replace("\r", "\n").replace("\t", "    ").replace("\x00", "\ufffd")


# ---------------------------------------------------------------- links
def link(target):
    """How a link target is shown: ("internal", href), ("external", href), or ("path", None) for anything else.

    Decided on the decoded target (HTML entities, then percent escapes) with a strict allowlist. A target with any
    space, control character, backslash, quote or angle bracket, before or after decoding, is never a link."""
    if not isinstance(target, str) or not target or len(target) > 2000:
        return "path", None
    decoded = html.unescape(target)
    unquoted = urllib.parse.unquote(decoded)
    for form in (target, decoded, unquoted):
        if any(ch <= " " or ch in "\x7f\\\"'<>`" or "\x80" <= ch <= "\x9f" for ch in form):
            return "path", None
    if decoded.startswith("#"):
        frag = decoded[1:]
        return ("internal", "#" + frag) if FRAGMENT_RE.fullmatch(frag) and frag == unquoted[1:] else ("path", None)
    if decoded[:8].lower() == "https://":
        if any(ch not in URL_CHARS for ch in decoded):
            return "path", None
        parts = urllib.parse.urlsplit(decoded)
        if parts.scheme != "https" or "@" in parts.netloc or not parts.hostname:
            return "path", None
        host, _, port = parts.netloc.partition(":")
        if host.lower() != parts.hostname or not _host_ok(parts.hostname):
            return "path", None
        if port and not (port.isascii() and port.isdigit() and len(port) <= 5):
            return "path", None
        return "external", "https://" + decoded[8:]
    base, hash_, frag = decoded.partition("#")
    name = base[5:] if base.startswith("docs/") else base
    if name in ROUTES and decoded == unquoted:
        if not hash_:
            return "internal", ROUTES[name]
        if FRAGMENT_RE.fullmatch(frag):
            return "internal", ROUTES[name] + "#" + frag
    return "path", None


def _host_ok(host):
    labels = host.split(".")
    return len(host) <= 253 and all(LABEL_RE.fullmatch(x) and x[0] != "-" and x[-1] != "-" for x in labels)


# ---------------------------------------------------------------- inline
class _Inline:
    """Inline parser for one span of text. Every delimiter search that fails is remembered, so later openers of the
    same kind skip the search: the work is linear in the text length times the (capped) nesting depth."""

    def __init__(self, text):
        self.s = text
        self.no_close = {}         # delimiter -> position from which no closer exists

    def find(self, delim, start):
        lim = self.no_close.get(delim)
        if lim is not None and start >= lim:
            return -1
        i = self.s.find(delim, start)
        if i < 0:
            self.no_close[delim] = start if lim is None else min(lim, start)
        return i


def inline(text, depth=0, in_link=False):
    return _parse_inline(_Inline(text), 0, len(text), depth, in_link)


def _code_end(p, i, end):
    """For a run of backticks at i: (run length, index of the matching closing run or -1)."""
    s = p.s
    n = 1
    while i + n < end and s[i + n] == "`":
        n += 1
    if n > MAX_BACKTICKS:
        return n, -1
    j = i + n
    while True:
        k = p.find("`" * n, j)
        if k < 0 or k + n > end:
            return n, -1
        m = k + n
        if (m < end and s[m] == "`") or (k > 0 and s[k - 1] == "`"):
            # part of a longer run: skip the whole run
            while m < end and s[m] == "`":
                m += 1
            j = m
            continue
        return n, k


def _code_spans(p, start, end):
    """Sorted (open, close_end) of the code spans in s[start:end], found left to right."""
    s, out, i = p.s, [], start
    while i < end:
        ch = s[i]
        if ch == "\\" and i + 1 < end and s[i + 1] in PUNCT:
            i += 2
            continue
        if ch == "`":
            n, k = _code_end(p, i, end)
            if k >= 0:
                out.append((i, k + n))
                i = k + n
                continue
            i += n
            continue
        i += 1
    return out


def _in_code(spans, pos):
    k = bisect.bisect_right(spans, (pos, float("inf"))) - 1
    return k >= 0 and spans[k][0] <= pos < spans[k][1]


def _find_closer(p, delim, start, end, spans):
    """The next delim at or after start, before end, not inside a code span and not escaped; -1 if none."""
    j = start
    while True:
        k = p.find(delim, j)
        if k < 0 or k + len(delim) > end:
            return -1
        if _in_code(spans, k) or (k > 0 and p.s[k - 1] == "\\"):
            j = k + 1
            continue
        return k


def _parse_inline(p, start, end, depth, in_link):
    s = p.s
    out, buf = [], []
    spans = _code_spans(p, start, end)

    def flush():
        if buf:
            out.append({"t": "text", "s": "".join(buf)})
            buf.clear()

    i = start
    while i < end:
        ch = s[i]
        if ch == "\\" and i + 1 < end and s[i + 1] in PUNCT:
            buf.append(s[i + 1])
            i += 2
            continue
        if ch == "`":
            n, k = _code_end(p, i, end)
            if k >= 0:
                body = s[i + n:k].replace("\n", " ")
                if len(body) >= 2 and body[0] == " " and body[-1] == " " and body.strip(" "):
                    body = body[1:-1]
                flush()
                out.append({"t": "code", "s": body})
                i = k + n
            else:
                buf.append(s[i:i + n])
                i += n
            continue
        if ch == "*" and depth < MAX_INLINE_DEPTH:
            strong = s.startswith("**", i)
            delim = "**" if strong else "*"
            w = len(delim)
            if i + w < end and not s[i + w].isspace() and s[i + w] != "*":
                k = _find_closer(p, delim, i + w, end, spans)
                if strong is False:
                    # a single star must not close on half of a double one
                    while k >= 0 and (s.startswith("**", k) or (k > 0 and s[k - 1] == "*")):
                        k = _find_closer(p, delim, k + 2, end, spans)
                if k > i + w and not s[k - 1].isspace():
                    flush()
                    out.append({"t": "strong" if strong else "em", "c": _parse_inline(p, i + w, k, depth + 1, in_link)})
                    i = k + w
                    continue
            buf.append(delim)
            i += w
            continue
        if (ch == "[" or (ch == "!" and i + 1 < end and s[i + 1] == "[")) and not in_link and depth < MAX_INLINE_DEPTH:
            image = ch == "!"
            o = i + 1 if image else i
            close = _find_closer(p, "]", o + 1, end, spans)
            inner_open = _find_closer(p, "[", o + 1, end, spans)
            if close > o and (inner_open < 0 or inner_open > close) and close + 1 < end and s[close + 1] == "(":
                rp = p.find(")", close + 2)
                if 0 <= rp < end and "(" in s[close + 2:rp]:
                    # one pair of parentheses inside the target, as in "alert('1')"
                    rp2 = s.find(")", rp + 1, end)
                    rp = rp2 if rp2 >= 0 else rp
                if 0 <= rp < end and "\n" not in s[close + 2:rp]:
                    dest = s[close + 2:rp].strip(" ")
                    target, _, title = dest.partition(" ")
                    if title and title.lstrip(" ")[:1] not in ("\"", "'"):
                        target = dest          # a space inside the target: not a link (link() refuses spaces)
                    # a quoted title after the target is dropped
                    label = _parse_inline(p, o + 1, close, depth + 1, True)
                    kind, href = ("path", None) if image else link(target)
                    flush()
                    if kind == "path":
                        out.append({"t": "path", "c": label, "s": target})
                    else:
                        out.append({"t": "link", "href": href, "external": kind == "external", "c": label})
                    i = rp + 1
                    continue
            buf.append(ch)
            i += 1
            continue
        buf.append(ch)
        i += 1
    flush()
    return out


def plain(nodes):
    """The text of inline nodes, without markup (for heading ids, titles, and the page's section list)."""
    out = []
    for n in nodes:
        if n["t"] in ("text", "code"):
            out.append(n["s"])
        else:
            out.append(plain(n["c"]))
    return "".join(out)


# ---------------------------------------------------------------- blocks
class Slugger:
    """Heading ids from their text: lowercase ASCII letters, digits, and hyphens; a repeated id gets -2, -3, ..."""

    def __init__(self, reserved=RESERVED_IDS):
        self.seen = {r: 1 for r in reserved}

    def __call__(self, text):
        out, dash = [], False
        for ch in text.lower():
            if ("a" <= ch <= "z") or ("0" <= ch <= "9"):
                out.append(ch)
                dash = False
            elif (ch in " -_") and out and not dash:
                out.append("-")
                dash = True
        base = "".join(out).strip("-")[:80].strip("-") or "section"
        n = self.seen.get(base, 0)
        self.seen[base] = n + 1
        if n == 0:
            return base
        while True:
            n += 1
            cand = f"{base}-{n}"
            if cand not in self.seen:
                self.seen[cand] = 1
                return cand


def parse(text, slugger=None):
    """The block nodes of a Markdown source (see the module docstring)."""
    lines = normalize(text).split("\n")
    return _blocks(lines, slugger or Slugger(), 0)


def _is_table_start(lines, i):
    if i + 1 >= len(lines):
        return False
    head, delim = lines[i].strip(), lines[i + 1].strip()
    if not head.startswith("|") or not delim.startswith("|") or "-" not in delim:
        return False
    cells = _split_row(delim)
    return bool(cells) and all(DELIM_CELL_RE.fullmatch(c) for c in cells)


def _split_row(line):
    """The raw cells of a table row: split on | outside code spans and not escaped."""
    row = line.strip()
    if row.startswith("|"):
        row = row[1:]
    cells, cur, i, n = [], [], 0, len(row)
    while i < n:
        ch = row[i]
        if ch == "\\" and i + 1 < n and row[i + 1] == "|":
            cur.append("|")
            i += 2
            continue
        if ch == "`":
            j = i
            while j < n and row[j] == "`":
                j += 1
            run = row[i:j]
            k = row.find(run, j)
            if 0 < len(run) <= MAX_BACKTICKS and k >= 0:
                cur.append(row[i:k + len(run)])
                i = k + len(run)
                continue
            cur.append(run)
            i = j
            continue
        if ch == "|":
            cells.append("".join(cur))
            cur = []
            i += 1
            continue
        cur.append(ch)
        i += 1
    if "".join(cur).strip():
        cells.append("".join(cur))
    return [c.strip() for c in cells]


def _starts_block(lines, i):
    line = lines[i]
    return bool(FENCE_RE.match(line) or HEADING_RE.match(line) or line.lstrip(" ").startswith(">")
                or LIST_RE.match(line) or _is_table_start(lines, i))


def _blocks(lines, slug, qdepth):
    out, i, n = [], 0, len(lines)
    while i < n:
        line = lines[i]
        if not line.strip():
            i += 1
            continue
        m = FENCE_RE.match(line)
        if m:
            fence = m.group(1)
            body, i = [], i + 1
            while i < n:
                c = FENCE_RE.match(lines[i])
                if c and c.group(1)[0] == fence[0] and len(c.group(1)) >= len(fence) and not lines[i].strip(" ")[len(c.group(1)):].strip():
                    i += 1
                    break
                body.append(lines[i])
                i += 1
            out.append({"t": "code", "s": "\n".join(body)})
            continue
        m = HEADING_RE.match(line)
        if m:
            level = min(len(m.group(1)), 4)
            content = line[m.end():].strip()
            stripped = content.rstrip("#")
            if stripped != content and (not stripped or stripped.endswith(" ")):
                content = stripped.strip()
            c = inline(content)
            out.append({"t": "heading", "level": level, "id": slug(plain(c)), "c": c})
            i += 1
            continue
        if line.lstrip(" ").startswith(">") and len(line) - len(line.lstrip(" ")) <= 3:
            body = []
            while i < n and lines[i].lstrip(" ").startswith(">"):
                q = lines[i].lstrip(" ")[1:]
                body.append(q[1:] if q.startswith(" ") else q)
                i += 1
            if qdepth + 1 < MAX_QUOTE_DEPTH:
                out.append({"t": "quote", "c": _blocks(body, slug, qdepth + 1)})
            else:
                out.append({"t": "quote", "c": [{"t": "para", "c": inline("\n".join(body))}]})
            continue
        if _is_table_start(lines, i):
            head = _split_row(lines[i])[:MAX_COLUMNS]
            width = len(head)
            rows, i = [], i + 2
            while i < n and lines[i].strip().startswith("|"):
                cells = _split_row(lines[i])[:width]
                cells += [""] * (width - len(cells))
                rows.append([inline(c) for c in cells])
                i += 1
            out.append({"t": "table", "head": [inline(c) for c in head], "rows": rows})
            continue
        if LIST_RE.match(line):
            node, i = _list(lines, i)
            out.append(node)
            continue
        para = [line.strip()]
        i += 1
        while i < n and lines[i].strip() and not _starts_block(lines, i):
            para.append(lines[i].strip())
            i += 1
        out.append({"t": "para", "c": inline("\n".join(para))})
    return out


def _marker(m):
    tok = m.group(2)
    ordered = tok[0].isdigit()
    return ordered, (tok[-1] if ordered else tok)


def _list(lines, i):
    """A list starting at lines[i], with at most one level of nesting (deeper items join the nested list)."""
    n = len(lines)
    m = LIST_RE.match(lines[i])
    ordered, kind = _marker(m)
    base_indent = len(m.group(1))
    start = min(int(m.group(2)[:-1]), MAX_ORDERED_START) if ordered else None
    entries = []
    while i < n:
        line = lines[i]
        if not line.strip():
            # a blank line: the list goes on only if the next line is another item of the same list
            j = i + 1
            while j < n and not lines[j].strip():
                j += 1
            mm = LIST_RE.match(lines[j]) if j < n else None
            if mm and len(mm.group(1)) <= base_indent + 1 and _marker(mm) == (ordered, kind):
                i = j
                continue
            break
        mm = LIST_RE.match(line)
        indent = len(line) - len(line.lstrip(" "))
        if mm and indent <= base_indent + 1:
            if _marker(mm) != (ordered, kind):
                break
            entries.append({"text": [line[mm.end():].strip()], "sub": None})
            i += 1
            continue
        if not entries:
            break
        cur = entries[-1]
        if mm and indent >= base_indent + 2:
            o2, k2 = _marker(mm)
            if cur["sub"] is None or (cur["sub"]["ordered"], cur["sub"]["kind"]) != (o2, k2):
                cur["sub"] = {"ordered": o2, "kind": k2, "start": min(int(mm.group(2)[:-1]), MAX_ORDERED_START) if o2 else None,
                              "entries": [], "prev": cur["sub"]}
            cur["sub"]["entries"].append([line[mm.end():].strip()])
            i += 1
            continue
        if indent >= 2 or not _starts_block(lines, i):
            # a continuation line: joins the nested item if there is one, else this item
            if cur["sub"] is not None and indent >= base_indent + 2:
                cur["sub"]["entries"][-1].append(line.strip())
            else:
                cur["text"].append(line.strip())
            i += 1
            continue
        break

    def sub_node(sub):
        if sub is None:
            return None
        # two nested lists of different kinds under one item: keep the later one and fold the earlier one's entries in
        entries_ = []
        while sub is not None:
            entries_ = sub["entries"] + entries_
            last = sub
            sub = sub["prev"]
        return {"t": "list", "ordered": last["ordered"], "start": last["start"],
                "entries": [{"c": inline("\n".join(e)), "sub": None} for e in entries_]}

    return ({"t": "list", "ordered": ordered, "start": start,
             "entries": [{"c": inline("\n".join(e["text"])), "sub": sub_node(e["sub"])} for e in entries]}, i)


# ---------------------------------------------------------------- whole documents and sections
def document(text, slugger=None):
    """(title, blocks) where title is the plain text of the first level-1 heading (removed from blocks), or None."""
    blocks = parse(text, slugger)
    for k, b in enumerate(blocks):
        if b["t"] == "heading" and b["level"] == 1:
            return plain(b["c"]), blocks[:k] + blocks[k + 1:]
    return None, blocks


def section(blocks, title):
    """The blocks under the heading whose text is exactly title, up to the next heading of the same or a higher level;
    None if there is no such heading."""
    for k, b in enumerate(blocks):
        if b["t"] == "heading" and plain(b["c"]) == title:
            out = []
            for nb in blocks[k + 1:]:
                if nb["t"] == "heading" and nb["level"] <= b["level"]:
                    break
                out.append(nb)
            return out
    return None


def outline(blocks, level=2):
    """(id, text) of the headings at one level, for the page's "On this page" list."""
    return [(b["id"], plain(b["c"])) for b in blocks if b["t"] == "heading" and b["level"] == level]


def links(blocks):
    """Every link and path node in blocks, in order (used by the tests)."""
    found = []

    def walk_inline(nodes):
        for n in nodes:
            if n["t"] in ("link", "path"):
                found.append(n)
            if n["t"] in ("strong", "em", "link", "path"):
                walk_inline(n["c"])

    def walk(bs):
        for b in bs:
            t = b["t"]
            if t in ("heading", "para"):
                walk_inline(b["c"])
            elif t == "quote":
                walk(b["c"])
            elif t == "table":
                for cell in b["head"]:
                    walk_inline(cell)
                for row in b["rows"]:
                    for cell in row:
                        walk_inline(cell)
            elif t == "list":
                for e in b["entries"]:
                    walk_inline(e["c"])
                    if e["sub"]:
                        walk([e["sub"]])
    walk(blocks)
    return found
