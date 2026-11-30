#!/usr/bin/env bash
# Exercise scanner/bump-templates.sh with local fixture archives; no network (a curl stand-in that always fails is
# first on PATH, so a download attempt is a failed download). Every refusal must leave the pinned files unchanged.
set -euo pipefail

scanner=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
repo=$(cd "$scanner/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin"
printf '#!/bin/sh\necho "curl: (6) no network in this test" >&2\nexit 6\n' > "$tmp/bin/curl"
chmod 755 "$tmp/bin/curl"
export PATH="$tmp/bin:$PATH"
fails=0
ok(){ echo "PASS $1"; }
bad(){ echo "FAIL $1"; fails=$((fails + 1)); }

# make_archive VERSION OUT [YAML_COUNT] [KIND]: a template archive with a top folder nuclei-templates-VERSION, a
# 1.1 MiB incompressible file (so the size check passes), YAML_COUNT plain HTTP templates (two declare a CVE id, one
# of them a product), or another form (KIND: small without that file, dotdot, link, top, many: past the entry cap,
# huge: past the uncompressed size cap)
make_archive(){
  python3 -I -B - "$@" <<'PY'
import io, os, sys, tarfile
version, out = sys.argv[1], sys.argv[2]
count = int(sys.argv[3]) if len(sys.argv) > 3 else 1001
kind = sys.argv[4] if len(sys.argv) > 4 else ""
top = f"nuclei-templates-{version}" if kind != "top" else "something-else"
def add(tf, name, data):
    ti = tarfile.TarInfo(name)
    ti.size, ti.mode = len(data), 0o644
    tf.addfile(ti, io.BytesIO(data))
with tarfile.open(out, "w:gz") as tf:
    add(tf, f"{top}/LICENSE.md", b"MIT License\n")
    if kind != "small":
        add(tf, f"{top}/helpers/blob.bin", os.urandom(1100 * 1024))
    for i in range(count):
        body = f"id: t{i}\ninfo:\n  name: t{i}\n  severity: high\n  tags: misc\nhttp:\n  - method: GET\n"
        if i < 2:
            body = body.replace("  tags: misc\n", f"  tags: cve\n  classification:\n    cve-id: CVE-2099-{i + 1:04d}\n" +
                                ("    cpe: cpe:2.3:a:php:php:*:*:*:*:*:*:*:*\n" if i == 0 else ""))
        add(tf, f"{top}/http/t{i}.yaml", body.encode())
    if kind == "dotdot":
        add(tf, f"{top}/../escape.yaml", b"id: x\n")
    if kind == "many":
        for i in range(60001):
            add(tf, f"{top}/many/e{i}.txt", b"")
    if kind == "huge":
        class Zeros:
            def __init__(self, n): self.n = n
            def read(self, k=-1):
                k = self.n if k is None or k < 0 else min(k, self.n)
                self.n -= k
                return bytes(k)
        ti = tarfile.TarInfo(f"{top}/helpers/huge.bin")
        ti.size = (512 << 20) + 1
        tf.addfile(ti, Zeros(ti.size))
    if kind == "link":
        ti = tarfile.TarInfo(f"{top}/http/link.yaml")
        ti.type, ti.linkname = tarfile.SYMTYPE, "/etc/passwd"
        tf.addfile(ti)
PY
}
sha(){ python3 -I -B -c 'import hashlib,sys; print(hashlib.file_digest(open(sys.argv[1],"rb"),"sha256").hexdigest())' "$1"; }

make_archive 0.0.1 "$tmp/old.tar.gz"
make_archive 0.0.2 "$tmp/new.tar.gz"
old_sha=$(sha "$tmp/old.tar.gz")
new_sha=$(sha "$tmp/new.tar.gz")
# checksums ARCHIVE OUT [NAME]: a release checksum file listing ARCHIVE's SHA-256 under NAME (default: the archive's
# name, nuclei-templates-0.0.2.tar.gz), next to another line
checksums(){ printf '%s  nuclei-templates-0.0.2.zip\n%s  %s\n' "$(printf '%064d' 7)" "$(sha "$1")" "${3:-nuclei-templates-0.0.2.tar.gz}" > "$2"; }
checksums "$tmp/new.tar.gz" "$tmp/new.sums"
checksums "$tmp/new.tar.gz" "$tmp/unlisted.sums" nuclei-templates-0.0.2-other.tar.gz
printf '%s  nuclei-templates-0.0.2.tar.gz\n' "$(printf '%064d' 1)" > "$tmp/differs.sums"
real=$(sed -n 's/^RUN momus-install-templates \([0-9.]*\) \([0-9a-f]\{64\}\)$/\1 \2/p' "$scanner/Dockerfile")
real_v=${real% *}; real_d=${real#* }

# a copy of the two pinned files, moved to the fixture's 0.0.1 and its SHA-256
fresh_tree(){
  rm -rf "$tmp/tree"; mkdir -p "$tmp/tree/scanner"
  sed -e "s/$real_d/$old_sha/g" -e "s/${real_v//./\\.}/0.0.1/g" "$scanner/Dockerfile" > "$tmp/tree/scanner/Dockerfile"
  sed -e "s/$real_d/$old_sha/g" -e "s/${real_v//./\\.}/0.0.1/g" "$repo/THIRD-PARTY-TOOLS.md" > "$tmp/tree/THIRD-PARTY-TOOLS.md"
  sums=$(cat "$tmp/tree/scanner/Dockerfile" "$tmp/tree/THIRD-PARTY-TOOLS.md" | sha /dev/stdin)
}
unchanged(){ [ "$(cat "$tmp/tree/scanner/Dockerfile" "$tmp/tree/THIRD-PARTY-TOOLS.md" | sha /dev/stdin)" = "$sums" ]; }
bump(){ "$scanner/bump-templates.sh" "$@" --root "$tmp/tree" > "$tmp/out.log" 2>&1; }

# refusals: each exits non-zero with its reason and changes no file
make_archive 0.0.2 "$tmp/small.tar.gz" 1001 small
printf 'not an archive' > "$tmp/plain.bin"; head -c 1200000 /dev/zero >> "$tmp/plain.bin"
python3 -I -B -c 'import gzip,os,sys; open(sys.argv[1],"wb").write(gzip.compress(os.urandom(1200000)))' "$tmp/gz-not-tar.gz"
make_archive 0.0.2 "$tmp/few.tar.gz" 999
python3 -I -B -c 'import os,sys; d=open(sys.argv[1],"rb").read(); open(sys.argv[2],"wb").write(d+os.urandom(1200000) if len(d) < 1<<20 else d)' "$tmp/few.tar.gz" "$tmp/few2.tar.gz"
make_archive 0.0.2 "$tmp/dotdot.tar.gz" 1001 dotdot
make_archive 0.0.2 "$tmp/link.tar.gz" 1001 link
make_archive 0.0.2 "$tmp/top.tar.gz" 1001 top
make_archive 0.0.2 "$tmp/many.tar.gz" 1001 many
make_archive 0.0.2 "$tmp/huge.tar.gz" 1001 huge
for f in small plain gz-not-tar few2 dotdot link top many huge; do
  ext=tar.gz; [ "$f" = plain ] && ext=bin; [ "$f" = gz-not-tar ] && ext=gz
  checksums "$tmp/$f.$ext" "$tmp/$f.sums"
done
while IFS='|' read -r label args reason; do
  fresh_tree
  # the arguments of a case are words split on purpose (each line of the table below holds several)
  # shellcheck disable=SC2086
  if bump $args; then bad "refusal ($label): the bump went ahead"; continue; fi
  if unchanged && grep -q "bump refused: .*$reason" "$tmp/out.log"; then ok "refusal ($label): no file changed"
  else bad "refusal ($label): $(tail -2 "$tmp/out.log")"; fi
done <<EOF
download fails|0.0.2|the download of v0.0.2 failed
missing local archive|0.0.2 --archive $tmp/nothing-here.tar.gz --checksums $tmp/new.sums|the download of v0.0.2 failed
a local archive without --checksums|0.0.2 --archive $tmp/new.tar.gz|--archive needs --checksums
no checksum file|0.0.2 --archive $tmp/new.tar.gz --checksums $tmp/nothing-here.sums|the release checksum file of v0.0.2 could not be fetched
archive not listed|0.0.2 --archive $tmp/new.tar.gz --checksums $tmp/unlisted.sums|does not list nuclei-templates-0.0.2.tar.gz
digest differs|0.0.2 --archive $tmp/new.tar.gz --checksums $tmp/differs.sums|is not the one the release checksum file lists
too small|0.0.2 --archive $tmp/small.tar.gz --checksums $tmp/small.sums|under 1 MiB
not gzip|0.0.2 --archive $tmp/plain.bin --checksums $tmp/plain.sums|not gzip-compressed
gzip but not tar|0.0.2 --archive $tmp/gz-not-tar.gz --checksums $tmp/gz-not-tar.sums|not a readable tar
too few templates|0.0.2 --archive $tmp/few2.tar.gz --checksums $tmp/few2.sums|not more than 1000
an entry with ..|0.0.2 --archive $tmp/dotdot.tar.gz --checksums $tmp/dotdot.sums|outside the top folder
a link|0.0.2 --archive $tmp/link.tar.gz --checksums $tmp/link.sums|not a regular file or a folder
another top folder|0.0.2 --archive $tmp/top.tar.gz --checksums $tmp/top.sums|outside the top folder
more entries than the cap|0.0.2 --archive $tmp/many.tar.gz --checksums $tmp/many.sums|more than 60000 entries
larger than the size cap|0.0.2 --archive $tmp/huge.tar.gz --checksums $tmp/huge.sums|more than 536870912 bytes
a bad version|0.0.2-rc1 --archive $tmp/new.tar.gz --checksums $tmp/new.sums|not of the form
the pinned version|0.0.1 --archive $tmp/new.tar.gz --checksums $tmp/new.sums|already pinned
EOF

# a pinned file not in the expected form refuses the bump, and neither file is written
fresh_tree
sed -i.orig "s/nuclei-templates-0.0.1_checksums.txt/checksums.txt/" "$tmp/tree/THIRD-PARTY-TOOLS.md"; rm -f "$tmp/tree/THIRD-PARTY-TOOLS.md.orig"
sums=$(cat "$tmp/tree/scanner/Dockerfile" "$tmp/tree/THIRD-PARTY-TOOLS.md" | sha /dev/stdin)
if bump 0.0.2 --archive "$tmp/new.tar.gz" --checksums "$tmp/new.sums" --current-archive "$tmp/old.tar.gz"; then bad "a pinned file out of form: the bump went ahead"
elif unchanged && grep -q "THIRD-PARTY-TOOLS.md does not state" "$tmp/out.log"; then ok "a pinned file out of form: no file changed"
else bad "a pinned file out of form: $(tail -2 "$tmp/out.log")"; fi

# a valid bump: both files rewritten, the index counts printed before and after
fresh_tree
if bump 0.0.2 --archive "$tmp/new.tar.gz" --checksums "$tmp/new.sums" --current-archive "$tmp/old.tar.gz"; then
  if grep -qx "RUN momus-install-templates 0.0.2 $new_sha" "$tmp/tree/scanner/Dockerfile" \
      && ! grep -q "0\.0\.1\|$old_sha" "$tmp/tree/scanner/Dockerfile" \
      && grep -q "\[v0.0.2 tagged archive\](https://github.com/projectdiscovery/nuclei-templates/releases/tag/v0.0.2)" "$tmp/tree/THIRD-PARTY-TOOLS.md" \
      && grep -q "$new_sha" "$tmp/tree/THIRD-PARTY-TOOLS.md" && grep -q "nuclei-templates-0.0.2_checksums.txt" "$tmp/tree/THIRD-PARTY-TOOLS.md" \
      && ! grep -q "$old_sha" "$tmp/tree/THIRD-PARTY-TOOLS.md"; then ok "a valid bump rewrites the version and SHA-256 in both files"
  else bad "a valid bump: the files were not rewritten as expected"; fi
  if grep -q "^index before (v0.0.1): template index: 1001 files; 1001 plain HTTP templates indexed (2 declaring a CVE id, 1 declaring a product)" "$tmp/out.log" \
      && grep -q "^index after (v0.0.2): template index: 1001 files; 1001 plain HTTP templates indexed" "$tmp/out.log" \
      && grep -q "SHA-256 $new_sha, as listed for nuclei-templates-0.0.2.tar.gz in nuclei-templates-0.0.2_checksums.txt" "$tmp/out.log" \
      && ! grep -q "compare it with" "$tmp/out.log"; then ok "a valid bump prints the SHA-256 and the index counts before and after"
  else bad "a valid bump: counts not printed: $(cat "$tmp/out.log")"; fi
else
  bad "a valid bump was refused: $(cat "$tmp/out.log")"
fi

# a failure while the two files are prepared leaves both as they were: the second file's folder is read-only, so its
# temporary file cannot be created; the first file's temporary file is removed and neither file is renamed
fresh_tree
chmod 555 "$tmp/tree"
if bump 0.0.2 --archive "$tmp/new.tar.gz" --checksums "$tmp/new.sums" --current-archive "$tmp/old.tar.gz"; then bad "a read-only second target: the bump went ahead"
elif unchanged && grep -q "bump refused: THIRD-PARTY-TOOLS.md could not be prepared" "$tmp/out.log" \
    && [ -z "$(find "$tmp/tree" -name '.*.bump*')" ]; then ok "a read-only second target: neither file changed, no temporary file left"
else bad "a read-only second target: $(tail -2 "$tmp/out.log")"; fi
chmod 755 "$tmp/tree"

# the pinned archive that no longer matches its SHA-256: no counts before, the bump still goes ahead
fresh_tree
if bump 0.0.2 --archive "$tmp/new.tar.gz" --checksums "$tmp/new.sums" --current-archive "$tmp/new.tar.gz" && grep -q "^index before (v0.0.1): not built" "$tmp/out.log"; then
  ok "a pinned archive that does not match its SHA-256 builds no index before"
else bad "a pinned archive that does not match: $(cat "$tmp/out.log")"; fi

[ "$fails" = 0 ] && echo "template bump: every refusal changes no file; a valid bump rewrites both pinned files" || exit 1
