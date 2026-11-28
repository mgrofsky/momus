"""Every accepted exception in the tree names its rule and says why. Standard library only; run by the check scripts in
tests/security/ and on its own:

    python3 -B tests/security/check_annotations.py [ROOT]

- Bandit: an exception comment in a Python file (the word Bandit looks for after "#") must name one or more rule ids,
  then " -- " and a reason of at least 10 characters; the exact form is in docs/security-checks.md. A bare one, one
  without a rule id, or one without a reason fails.
- shellcheck: a "# shellcheck disable=SCxxxx" directive must have a plain comment line (the reason) directly above it.
- hadolint: a "# hadolint ignore=DLxxxx" directive in a Dockerfile must have a plain comment line directly above it, and
  every rule listed under "ignored:" in .hadolint.yaml must carry a comment with its reason on the same line.

Files are found by walking the tree (not from a fixed list), skipping .git and node_modules. Exit status 1 on any
problem, with one line per problem."""
import os
import re
import sys

MARK = "no" + "sec"          # spelled in two parts so this file holds no exception marker of its own
BANDIT_OK = re.compile(r"#\s*" + MARK + r" (B\d{3}(?:, ?B\d{3})*) -- (\S.{9,})$")
BANDIT_ANY = re.compile(r"#.*\b" + MARK + r"\b")
SC_DIRECTIVE = re.compile(r"^\s*#\s*shellcheck\s+disable=")
SC_OK = re.compile(r"^\s*#\s*shellcheck\s+disable=SC\d{4}(,SC\d{4})*\s*$")
HL_DIRECTIVE = re.compile(r"^\s*#\s*hadolint\s+ignore=")
HL_OK = re.compile(r"^\s*#\s*hadolint\s+ignore=DL\d{4}(,DL\d{4}|,SC\d{4})*\s*$")
SKIP_DIRS = {".git", "node_modules", "__pycache__"}


def walk(root):
    for d, dirs, files in os.walk(root):
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS)
        for f in sorted(files):
            yield os.path.join(d, f)


def is_shell(path):
    if path.endswith(".sh"):
        return True
    try:
        with open(path, "rb") as fh:
            first = fh.readline(80)
    except OSError:
        return False
    return re.match(rb"#!\s*\S*/(env\s+)?(ba|da)?sh\b", first) is not None


def reason_above(lines, i):
    """The line directly above is a plain comment (not another directive) with some words in it."""
    if i == 0:
        return False
    above = lines[i - 1].strip()
    return (above.startswith("#") and not SC_DIRECTIVE.match(above) and not HL_DIRECTIVE.match(above)
            and len(above.lstrip("#").strip()) >= 10)


def check_python(path, rel, lines, out):
    for n, line in enumerate(lines, 1):
        if BANDIT_ANY.search(line) and not BANDIT_OK.search(line.rstrip()):
            out.append(f"{rel}:{n}: a Bandit exception must read '# {MARK} BXXX -- reason' (rule id and a reason)")


def check_directives(rel, lines, directive, ok, tool, out):
    for i, line in enumerate(lines):
        if directive.match(line):
            if not ok.match(line):
                out.append(f"{rel}:{i + 1}: a {tool} directive must name its rule ids only, like the examples in docs/security-checks.md")
            elif not reason_above(lines, i):
                out.append(f"{rel}:{i + 1}: a {tool} directive needs its reason as a comment on the line directly above")


def check_hadolint_config(path, rel, lines, out):
    inside = False
    for n, line in enumerate(lines, 1):
        s = line.rstrip()
        if re.match(r"^ignored:\s*(#.*)?$", s):
            inside = True
            continue
        if inside and re.match(r"^\S", s):
            inside = False
        if inside and re.match(r"^\s*-\s*\S", s):
            m = re.match(r"^\s*-\s*(DL\d{4}|SC\d{4})\s+#\s*(\S.{9,})$", s)
            if not m:
                out.append(f"{rel}:{n}: every ignored hadolint rule needs its reason as a comment on the same line")
        if re.match(r"^\s*ignored:\s*\[", s):
            out.append(f"{rel}:{n}: list ignored hadolint rules one per line, each with its reason")


def problems(root):
    out = []
    for path in walk(root):
        rel = os.path.relpath(path, root)
        base = os.path.basename(path)
        want_py = path.endswith(".py")
        want_sh = is_shell(path)
        want_df = base == "Dockerfile" or base.endswith(".Dockerfile")
        want_hl = rel == ".hadolint.yaml"
        if not (want_py or want_sh or want_df or want_hl):
            continue
        try:
            with open(path, encoding="utf-8") as fh:
                lines = fh.read().splitlines()
        except (OSError, UnicodeDecodeError):
            continue
        if want_py:
            check_python(path, rel, lines, out)
        if want_sh:
            check_directives(rel, lines, SC_DIRECTIVE, SC_OK, "shellcheck", out)
        if want_df:
            check_directives(rel, lines, HL_DIRECTIVE, HL_OK, "hadolint", out)
        if want_hl:
            check_hadolint_config(path, rel, lines, out)
    return out


def main(argv):
    root = argv[1] if len(argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
    found = problems(os.path.abspath(root))
    for p in found:
        print("FAIL " + p)
    print(f"annotations: {len(found)} problem(s)")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
