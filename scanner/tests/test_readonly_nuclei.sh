#!/usr/bin/env bash
# The production scanner has a read-only root filesystem. Nuclei must start with only image-baked config.
# subfinder and dnsrecon create a config folder under $HOME when they start: recon.sh gives them an empty, writable
# home of their own. This checks they start with one, and (the control) that they fail on the image's own home.
set -euo pipefail
image=${1:-momus-scanner}
ro=(docker run --rm --read-only --tmpfs "/tmp:size=64m,mode=1777" --network none --user 10001:10001)
"${ro[@]}" --entrypoint nuclei "$image" \
  -validate -t /home/scanner/.local/nuclei-templates/http/exposures/configs/git-config.yaml \
  -duc -ni -nc

# the same home recon.sh's phase 1 sets up: HOME and XDG_CONFIG_HOME on an empty folder the scanner user can write
# the script runs inside the container, so its expansions are meant for the container's shell
# shellcheck disable=SC2016
discovery='set -u
h=/tmp/tool-home; mkdir -p "$h/.config"; cd /tmp
if [ "$1" = own ]; then export HOME="$h" XDG_CONFIG_HOME="$h/.config"; fi
rc=0; timeout 60 subfinder -duc -d example.test -silent -timeout 2 -max-time 1 >/dev/null 2>&1 || rc=$?; echo "subfinder $rc"
rc=0; timeout 60 dnsrecon -d example.test -t std -j /tmp/d.json >/dev/null 2>&1 || rc=$?; echo "dnsrecon $rc"'
own=$("${ro[@]}" --entrypoint bash "$image" -c "$discovery" _ own)
image_home=$("${ro[@]}" --entrypoint bash "$image" -c "$discovery" _ image)
fail=0
for t in subfinder dnsrecon; do
  if ! grep -qx "$t 0" <<<"$own"; then echo "FAIL $t does not start on a read-only root with its own home: $own"; fail=1; fi
  if grep -qx "$t 0" <<<"$image_home"; then echo "FAIL control: $t started on the image's read-only home: $image_home"; fail=1; fi
done
[ "$fail" -eq 0 ] && echo "PASS nuclei, subfinder and dnsrecon start on a read-only root"
exit "$fail"
