"""Checks that the web interface uses its design tokens. Standard library only; reads files, runs nothing.

    python3 -B -m unittest discover -s tests/docs

brain/app/static/style.css declares every type size, weight, line height, spacing step and radius once, as a CSS
variable in a token block (a `:root` rule, or a `:root` rule inside a media query: the dark theme). Every other rule
may give these properties only `var(--…)`, `0`, `auto`, `inherit`, `normal`, or a `calc()` of those:

    font-size, font-weight, line-height, letter-spacing, padding*, margin*, gap, row-gap, column-gap, border-radius

and may not use the `font` shorthand (it hides a raw size). The token block defines at most six font sizes
(`--fs-*`) and at most two weights (`--fw-*`). No template has a `style=` attribute or a `<style>` element (the
content security policy blocks both anyway). The checker's own rules are tested on small hostile inputs first.
"""
import glob
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CSS = os.path.join(ROOT, "brain", "app", "static", "style.css")
TEMPLATES = os.path.join(ROOT, "brain", "app", "templates")

CHECKED = re.compile(r"^(font-size|font-weight|line-height|letter-spacing|padding(-[a-z-]+)?|margin(-[a-z-]+)?|gap|row-gap|"
                     r"column-gap|border-radius|border-(top|bottom)-(left|right)-radius)$")
ALLOWED_WORDS = {"0", "auto", "inherit", "normal"}


def strip_comments(text):
    return re.sub(r"/\*.*?\*/", "", text, flags=re.S)


def rules(text):
    """(selector chain, declarations) for every rule, with at-rule preludes kept in the chain. @keyframes bodies are
    returned with the chain ending in the @keyframes prelude."""
    text = strip_comments(text)
    out, stack, buf, i = [], [], "", 0
    while i < len(text):
        ch = text[i]
        if ch == "{":
            stack.append(buf.strip())
            buf = ""
        elif ch == "}":
            if buf.strip() and stack:
                out.append((tuple(stack), buf.strip()))
            buf = ""
            if stack:
                stack.pop()
        elif ch == ";" and not stack:
            buf = ""                                   # a top-level statement such as @import
        else:
            buf += ch
        i += 1
    return out


def declarations(body):
    for part in body.split(";"):
        if ":" in part:
            prop, _, value = part.partition(":")
            yield prop.strip().lower(), value.strip()


def is_token_block(chain):
    return chain[-1] == ":root" or chain[-1].startswith(":root:not(") or chain[-1].startswith(":root[")


def value_ok(value):
    v = value.replace("!important", "").strip()
    for token in tokens_of(v):
        if token not in ALLOWED_WORDS and not re.fullmatch(r"var\(--[a-z0-9-]+\)", token):
            return False
    return True


def tokens_of(v):
    """Split a value into top-level parts: var(…) kept whole; calc(…) opened and its parts checked; operators dropped."""
    parts, depth, cur = [], 0, ""
    for ch in v:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch in " \t\n" and depth == 0:
            if cur:
                parts.append(cur)
            cur = ""
        else:
            cur += ch
    if cur:
        parts.append(cur)
    out = []
    for p in parts:
        if p.startswith("calc(") and p.endswith(")"):
            inner = p[5:-1]
            inner = re.sub(r"(?<![a-z0-9-])([*/+-])(?![a-z0-9-])", " ", inner)     # operators between terms
            out.extend(tokens_of(inner))
        elif re.fullmatch(r"[*/+-]", p):
            continue
        else:
            out.append(p)
    return out


def problems(css_text):
    found = []
    sizes, weights = set(), set()
    for chain, body in rules(css_text):
        if any(c.startswith("@keyframes") for c in chain):
            continue
        token_block = is_token_block(chain)
        for prop, value in declarations(body):
            if token_block:
                if prop.startswith("--fs-"):
                    sizes.add(prop)
                elif prop.startswith("--fw-"):
                    weights.add(prop)
                continue
            if prop == "font":
                found.append(f"{chain[-1]}: the font shorthand is not allowed ({value})")
            elif CHECKED.match(prop) and not value_ok(value):
                found.append(f"{chain[-1]}: {prop}: {value}")
    if len(sizes) > 6:
        found.append(f"the token block defines {len(sizes)} font sizes (at most 6): {sorted(sizes)}")
    if len(weights) > 2:
        found.append(f"the token block defines {len(weights)} font weights (at most 2): {sorted(weights)}")
    return found


def template_problems(paths):
    found = []
    for p in paths:
        with open(p, encoding="utf-8") as fh:
            text = fh.read()
        rel = os.path.relpath(p, ROOT)
        if re.search(r"\sstyle\s*=", text, re.I):
            found.append(f"{rel}: a style= attribute")
        if re.search(r"<style[\s>]", text, re.I):
            found.append(f"{rel}: a <style> element")
    return found


class CheckerRules(unittest.TestCase):
    def test_raw_values_outside_the_token_block_are_caught(self):
        css = (":root { --fs-body:13px; --sp-2:8px; }\n"
               ".a { font-size:15px; }\n.b { padding:var(--sp-2) 11px; }\n.c { margin:0 auto; gap:var(--sp-2); }\n"
               "@media (max-width:500px) { .d { letter-spacing:-.05em; } }\n.e { font:13px/1.4 sans-serif; }\n"
               ".f { line-height:calc(var(--sp-2) + var(--sp-2)); margin-left:calc(var(--sp-2) - var(--sp-1)); border-radius:6px; }\n.g { margin-top:-6px; }\n"
               ".h { padding:calc(var(--sp-2) + 3px); }\n.i { gap:calc(var(--sp-2) * 2); }\n")
        p = problems(css)
        self.assertTrue(any(".a: font-size" in x for x in p), p)
        self.assertTrue(any(".b: padding" in x for x in p), p)
        self.assertFalse(any(x.startswith(".c:") for x in p), p)
        self.assertTrue(any(".d: letter-spacing" in x for x in p), p)
        self.assertTrue(any(".e: the font shorthand" in x for x in p), p)
        self.assertTrue(any(".f: border-radius" in x for x in p), p)
        self.assertFalse(any(".f: line-height" in x or ".f: margin-left" in x for x in p), p)
        self.assertTrue(any(".g: margin-top" in x for x in p), p)
        self.assertTrue(any(".h: padding" in x for x in p), p)
        self.assertTrue(any(".i: gap" in x for x in p), p)          # a bare number in calc() is a raw value too

    def test_token_blocks_and_keyframes_are_exempt(self):
        css = (":root { --sp-1:4px; }\n@media (prefers-color-scheme:dark) { :root:not([data-theme=\"light\"]) { --x:1px; } }\n"
               "@keyframes k { 0% { margin-top:3px; } }\n.a { padding:var(--sp-1); }\n")
        self.assertEqual(problems(css), [])

    def test_too_many_sizes_or_weights_are_caught(self):
        css = ":root {" + "".join(f" --fs-{i}:{10 + i}px;" for i in range(7)) + " --fw-a:400; --fw-b:600; --fw-c:700; }"
        p = problems(css)
        self.assertTrue(any("7 font sizes" in x for x in p), p)
        self.assertTrue(any("3 font weights" in x for x in p), p)

    def test_inline_style_in_a_template_is_caught(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            a, b, c = (os.path.join(d, n) for n in ("a.html", "b.html", "c.html"))
            for path, text in ((a, '<p style="color:red">x</p>'), (b, "<style>p{}</style>"), (c, '<p class="style">x</p>')):
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(text)
            p = template_problems([a, b, c])
        self.assertEqual(len(p), 2, p)


class DesignTokens(unittest.TestCase):
    def test_the_stylesheet_uses_only_tokens(self):
        with open(CSS, encoding="utf-8") as fh:
            p = problems(fh.read())
        self.assertEqual(p, [], f"{len(p)} problem(s) in brain/app/static/style.css:\n" + "\n".join(p))

    def test_no_template_has_an_inline_style(self):
        paths = sorted(glob.glob(os.path.join(TEMPLATES, "**", "*.html"), recursive=True))
        self.assertTrue(paths)
        p = template_problems(paths)
        self.assertEqual(p, [], "\n".join(p))


if __name__ == "__main__":
    unittest.main()
