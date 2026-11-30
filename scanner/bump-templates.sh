#!/usr/bin/env bash
# bump-templates.sh - move the pinned nuclei template release (scanner/Dockerfile) to another version.
#
# Usage: scanner/bump-templates.sh VERSION [--archive FILE --checksums FILE] [--current-archive FILE] [--root DIR]
#
# Downloads, into a temporary folder, the tagged archive of VERSION and the release's own checksum file,
# nuclei-templates-VERSION_checksums.txt (--archive FILE and --checksums FILE: local copies instead; one needs the
# other). It refuses, changing no file, unless the archive's SHA-256 is the one that checksum file lists for the
# archive's name, nuclei-templates-VERSION.tar.gz (a name listed twice must carry one digest). It also refuses the
# archive when it is smaller than 1 MiB, or not a gzip-compressed tar of at most 60000 entries and 512 MiB
# uncompressed whose entries are regular files and folders under the one top folder nuclei-templates-VERSION (no
# absolute path, no "..", no link or device) holding more than 1000 .yaml files. The digest is taken apart from any
# message and must be 64 lower-case hex. It then builds the template index (pipeline/template_index.py) of the
# archive pinned now (downloaded and checked against the pinned SHA-256; --current-archive FILE: a local copy) and of
# the new one, and prints both counts; when the pinned archive cannot be fetched or does not match its SHA-256, it says
# so, builds no index before, and goes on. Only then does it rewrite the version and SHA-256 where the repository
# states them: the install line of scanner/Dockerfile and the nuclei templates entry of THIRD-PARTY-TOOLS.md. Both new
# texts are checked in full, written to temporary files created new (exclusive create) beside their targets, and only
# then renamed into place; a failure before the renames removes the temporary files and leaves both files as they
# were. Last, it lists the other files that still name the old version, which it does not rewrite. --root DIR: the
# repository folder (default: the one this script is in).
set -euo pipefail

usage(){ echo "usage: bump-templates.sh VERSION [--archive FILE --checksums FILE] [--current-archive FILE] [--root DIR]" >&2; exit 2; }
refuse(){ echo "bump refused: $*; no file was changed" >&2; exit 1; }

[ $# -ge 1 ] || usage
version=$1; shift
archive_in="" checksums_in="" current_in=""
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
while [ $# -gt 0 ]; do
  case "$1" in
    --archive) [ $# -ge 2 ] || usage; archive_in=$2; shift 2;;
    --checksums) [ $# -ge 2 ] || usage; checksums_in=$2; shift 2;;
    --current-archive) [ $# -ge 2 ] || usage; current_in=$2; shift 2;;
    --root) [ $# -ge 2 ] || usage; root=$2; shift 2;;
    *) usage;;
  esac
done
[[ $version =~ ^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$ ]] || refuse "the version '$version' is not of the form N.N.N"
if [ -n "$archive_in" ] && [ -z "$checksums_in" ]; then refuse "--archive needs --checksums (the release's checksum file)"; fi
if [ -z "$archive_in" ] && [ -n "$checksums_in" ]; then refuse "--checksums needs --archive"; fi
dockerfile=$root/scanner/Dockerfile
pipeline=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/pipeline
[ -f "$dockerfile" ] || refuse "$dockerfile not found"
pin=$(sed -n 's/^RUN momus-install-templates \([0-9.]*\) \([0-9a-f]\{64\}\)$/\1 \2/p' "$dockerfile")
[ "$(printf '%s\n' "$pin" | grep -c .)" = 1 ] || refuse "scanner/Dockerfile does not hold exactly one pinned install line"
old_version=${pin% *}; old_digest=${pin#* }
[ "$old_version" != "$version" ] || refuse "v$version is already pinned"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
url(){ printf 'https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/v%s.tar.gz' "$1"; }
sums_url(){ printf 'https://github.com/projectdiscovery/nuclei-templates/releases/download/v%s/nuclei-templates-%s_checksums.txt' "$1" "$1"; }
get(){ # get URL LOCAL_COPY OUT
  if [ -n "$2" ]; then cp -- "$2" "$3" 2>/dev/null
  else curl --fail --location --silent --show-error --retry 3 --retry-all-errors --retry-delay 3 --connect-timeout 15 \
         --max-time 300 --output "$3" "$1"
  fi
}
fetch(){ get "$(url "$1")" "$2" "$3"; }   # fetch VERSION LOCAL_COPY OUT
# check ARCHIVE VERSION: prints the SHA-256 when the archive passes every check above, else names what failed (exit 1)
check(){
  python3 -I -B - "$1" "$2" <<'PY'
import hashlib, os, sys, tarfile
path, version = sys.argv[1:3]
MAX_ENTRIES, MAX_BYTES = 60000, 512 << 20
size = os.path.getsize(path)
if size < 1 << 20:
    sys.exit(f"the archive is {size} bytes, under 1 MiB")
with open(path, "rb") as fh:
    if fh.read(2) != b"\x1f\x8b":
        sys.exit("the archive is not gzip-compressed")
top, yaml, entries, total = f"nuclei-templates-{version}", 0, 0, 0
try:
    with tarfile.open(path, "r:gz") as tf:
        for m in tf:
            entries += 1
            total += max(m.size, 0)
            if entries > MAX_ENTRIES:
                sys.exit(f"the archive holds more than {MAX_ENTRIES} entries")
            if total > MAX_BYTES:
                sys.exit(f"the archive holds more than {MAX_BYTES} bytes uncompressed")
            parts = m.name.split("/")
            if m.name.startswith("/") or ".." in parts or parts[0] != top:
                sys.exit(f"an entry outside the top folder {top}: {m.name[:120]!r}")
            if not (m.isfile() or m.isdir()):
                sys.exit(f"an entry that is not a regular file or a folder: {m.name[:120]!r}")
            yaml += m.isfile() and m.name.endswith(".yaml")
except (tarfile.TarError, EOFError, OSError) as e:
    sys.exit(f"the archive is not a readable tar ({type(e).__name__})")
if yaml <= 1000:
    sys.exit(f"the archive holds {yaml} .yaml files, not more than 1000")
with open(path, "rb") as fh:
    print(hashlib.file_digest(fh, "sha256").hexdigest())
PY
}
# counts ARCHIVE VERSION LABEL: extracts the archive and prints the counts of its template index
counts(){
  local dir=$tmp/$3
  mkdir -p "$dir"
  python3 -I -B -c 'import sys, tarfile; tarfile.open(sys.argv[1], "r:gz").extractall(sys.argv[2], filter="data")' "$1" "$dir"
  printf 'index %s (v%s): ' "$3" "$2"
  python3 -I -B "$pipeline/template_index.py" build --templates "$dir/nuclei-templates-$2" --version "v$2"
}

fetch "$version" "$archive_in" "$tmp/new.tar.gz" || refuse "the download of v$version failed"
get "$(sums_url "$version")" "$checksums_in" "$tmp/sums.txt" || refuse "the release checksum file of v$version could not be fetched"
# the digest from standard output only; messages go to their own file
digest=$(check "$tmp/new.tar.gz" "$version" 2>"$tmp/check.err") || refuse "$(cat "$tmp/check.err")"
[[ $digest =~ ^[0-9a-f]{64}$ ]] || refuse "the archive's SHA-256 could not be computed"
listed=$(python3 -I -B - "$tmp/sums.txt" "nuclei-templates-$version.tar.gz" 2>"$tmp/sums.err" <<'PY'
import re, sys
path, name = sys.argv[1:3]
with open(path, "rb") as fh:
    raw = fh.read((1 << 16) + 1)
if len(raw) > 1 << 16:
    sys.exit("the release checksum file is larger than 64 KiB")
found = set()
for line in raw.decode("utf-8", "replace").splitlines():
    m = re.fullmatch(r"([0-9a-fA-F]{64})\s+\*?(\S+)\s*", line)
    if m and m.group(2) == name:
        found.add(m.group(1).lower())
if len(found) != 1:
    sys.exit(f"the release checksum file does not list {name}" if not found else f"the release checksum file lists {name} with two digests")
print(found.pop())
PY
) || refuse "$(cat "$tmp/sums.err")"
[ "$listed" = "$digest" ] || refuse "the archive's SHA-256 $digest is not the one the release checksum file lists ($listed)"
echo "v$version: SHA-256 $digest, as listed for nuclei-templates-$version.tar.gz in nuclei-templates-${version}_checksums.txt ($(wc -c < "$tmp/new.tar.gz" | tr -d ' ') bytes)"
if fetch "$old_version" "$current_in" "$tmp/old.tar.gz" && old_check=$(check "$tmp/old.tar.gz" "$old_version" 2>/dev/null) \
    && [ "$old_check" = "$old_digest" ]; then
  counts "$tmp/old.tar.gz" "$old_version" before
else
  echo "index before (v$old_version): not built; the pinned archive could not be fetched or does not match its SHA-256 (reported; the bump goes on)"
fi
counts "$tmp/new.tar.gz" "$version" after

python3 -I -B - "$root" "$old_version" "$old_digest" "$version" "$digest" <<'PY'
import os, sys
root, old, old_d, new, new_d = sys.argv[1:6]
edits = {
    "scanner/Dockerfile": [(f"RUN momus-install-templates {old} {old_d}\n", f"RUN momus-install-templates {new} {new_d}\n", 1)],
    "THIRD-PARTY-TOOLS.md": [(old_d, new_d, 1), (f"nuclei-templates-{old}_checksums.txt", f"nuclei-templates-{new}_checksums.txt", 1),
                             (f"/tag/v{old})", f"/tag/v{new})", 1), (f"[v{old} tagged archive]", f"[v{new} tagged archive]", 1)],
}
out = {}
for rel, subs in edits.items():
    path = os.path.join(root, rel)
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError:
        sys.exit(f"bump refused: {rel} could not be read; no file was changed")
    for a, b, n in subs:
        if text.count(a) != n:
            sys.exit(f"bump refused: {rel} does not state {a.strip()!r} exactly {n} time(s); no file was changed")
        text = text.replace(a, b)
    out[rel] = (path, text)
# both new texts into temporary files created new beside their targets; any failure removes them and changes nothing
made = []
try:
    for rel, (path, text) in out.items():
        tmp = os.path.join(os.path.dirname(path), "." + os.path.basename(path) + f".bump-{os.getpid()}")
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        except OSError:
            raise RuntimeError(rel)
        made.append((tmp, path))
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, os.stat(path).st_mode & 0o7777)
except (RuntimeError, OSError) as e:
    for tmp, _ in made:
        os.unlink(tmp)
    what = e.args[0] if isinstance(e, RuntimeError) else "a rewritten file"
    sys.exit(f"bump refused: {what} could not be prepared; no file was changed")
for tmp, path in made:
    os.replace(tmp, path)
    print(f"rewritten: {os.path.relpath(path, root)}")
PY
others=$(grep -rIlF --exclude-dir=.git -e "$old_version" "$root" 2>/dev/null | sed "s|^$root/||" | sort || true)
if [ -n "$others" ]; then
  echo "still naming $old_version (not rewritten; check each):"
  printf '%s\n' "$others" | sed 's/^/  /'
fi
echo "pinned v$version. Build the image and run the lab (tests/e2e/run_demo.sh), as continuous integration does on the pull request."
