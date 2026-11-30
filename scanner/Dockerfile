# Scanner image: the recon tools from Kali's own packages, Python 3, the nuclei templates baked in at build time,
# the pipeline, and the job runner. Build it yourself; it is never published prebuilt.
#   docker build -t momus-scanner scanner/        (or: docker compose build scanner)
# Start-up (entrypoint.sh): as root with NET_ADMIN (+ SETUID, SETGID, SETPCAP for the drop itself), install the
# egress firewall, verify it, then drop to uid 10001 with no capabilities and no-new-privileges and run runner.py.
# Base image pinned by digest (the multi-architecture index, so amd64 and arm64 builds both resolve from it), so a
# rebuild never silently picks up a different base. Kali is a rolling release: update the pin at least monthly and
# whenever a security fix lands in a package the scanner uses, as described in docs/base-image.md. The tag is kept
# for readers only; the digest is what Docker uses.
FROM kalilinux/kali-rolling@sha256:69a9a33d98a584a537bd0f7144d20c3b6d23f3bafa9ffcf0cadf4c5f186d02ff

ARG DEBIAN_FRONTEND=noninteractive
# Kali is a rolling release: a package version is removed from the mirror soon after a newer one lands, so pinned
# versions would stop building. The base image is pinned by digest instead and moved on purpose (docs/base-image.md).
# hadolint ignore=DL3008
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      nmap subfinder assetfinder dnsx dnsrecon httpx-toolkit whatweb wafw00f sslscan nuclei \
      dnsutils curl ca-certificates python3 procps \
 && rm -rf /var/lib/apt/lists/*

# Non-root user; everything it writes lives under SCAN_ROOT, the published folder, /tmp or its own home.
ENV SCAN_ROOT=/var/lib/scan
RUN useradd --create-home --home-dir /home/scanner --uid 10001 --shell /bin/bash scanner \
 && mkdir -p "$SCAN_ROOT" \
 && chown scanner:scanner "$SCAN_ROOT"

USER scanner
ENV HOME=/home/scanner
WORKDIR /home/scanner
# Templates are part of the image; a scan never updates them. Update with an update-templates job or a rebuild.
# The tagged archive uses GitHub's static download path instead of nuclei's rate-limited release lookup.
# The version and the archive's SHA-256 change together, with scanner/bump-templates.sh VERSION (docs/operations.md):
# it refuses unless the archive's SHA-256 is the digest the release's nuclei-templates-VERSION_checksums.txt lists for
# nuclei-templates-VERSION.tar.gz, checks the archive's form, prints the index counts before and after, and rewrites both.
COPY --chown=root:root --chmod=0755 install-templates.sh /usr/local/bin/momus-install-templates
RUN momus-install-templates 10.5.3 6a4b0670b52c5186391ed41bbe26de5f14a682aa7dc37aa9bec6e896accf2be5
# The production scanner is read-only. Let nuclei create its local config files during the build, without network,
# so a scan never needs to write under /home/scanner. Validation also catches incompatible template syntax.
RUN --network=none nuclei -validate -t /home/scanner/.local/nuclei-templates/http/exposures/configs/git-config.yaml -duc -ni -nc

# Firewall tool for the entrypoint (its own layer, so the tool and template layers above stay cached).
# The entrypoint starts as root only to install the egress firewall, then drops to the scanner user for the runner
# (scanner/entrypoint.sh, part 4); compose.yaml gives it only the capabilities that needs.
# hadolint ignore=DL3002
USER root
# The same rolling-release reason as the first apt-get install above.
# hadolint ignore=DL3008
RUN apt-get update \
 && apt-get install -y --no-install-recommends iptables \
 && rm -rf /var/lib/apt/lists/*

# Mount points for the named volumes, owned by the scanner user so a fresh volume inherits that owner
# (the entrypoint has no CHOWN or DAC_OVERRIDE capability and cannot fix ownership later).
#   /var/lib/scan   scan data: scope/, runs/, data/scan.sqlite, reports/ (read-write)
#   /srv/jobs       job files written by the brain (mounted read-only here)
#   /srv/published  status, snapshots, reports, scope status, heartbeat (read-write here, read-only in the brain)
#   /srv/jobctl     state of the developer stand-in for the brain (jobctl.py, compose service "jobctl" only)
#   /srv/seed       the optional seeder's host list (mounted read-only here). Owned by the seeder's uid 10002, not by
#                   the scanner user, exactly as in the seeder image: a fresh volume gets that owner whichever container
#                   mounts it first, so the seeder can write it and the scanner never can.
#   /srv/seed-scope verified_domains.json for the optional seeder (written here; read-only in the seeder). Owned by
#                   the scanner user here AND in the seeder image, so a fresh volume gets that owner either way.
ENV SCAN_JOBS=/srv/jobs SCAN_PUBLISHED=/srv/published SCAN_SEED_DIR=/srv/seed
RUN mkdir -p /srv/jobs /srv/published /srv/jobctl /srv/seed /srv/seed-scope /home/scanner/.cache \
 && chown scanner:scanner /srv/jobs /srv/published /srv/jobctl /srv/seed-scope /home/scanner/.cache \
 && chmod 0755 /srv/seed-scope \
 && chown 10002:10002 /srv/seed && chmod 0755 /srv/seed

# The pipeline, owned by root and read-only to the scanner user. Tests and caches stay out (.dockerignore).
COPY --chown=root:root --chmod=0755 entrypoint.sh recon.sh update-templates.sh runner.py jobctl.py /app/scanner/
COPY --chown=root:root pipeline/ /app/scanner/pipeline/
COPY --chown=root:root config/ /app/scanner/config/
RUN find /app/scanner -type d -exec chmod 0755 {} + \
 && find /app/scanner -type f -name '*.py' ! -name 'test_*' -exec chmod 0644 {} + \
 && chmod 0755 /app/scanner/entrypoint.sh /app/scanner/recon.sh /app/scanner/update-templates.sh \
 && rm -f /app/scanner/pipeline/test_*.py \
 && date -u +%Y-%m-%dT%H:%M:%SZ > /app/scanner/BUILD_DATE
# The baked set's index (pipeline/template_index.py: id, CVE ids, tags, severity and path of every template) and its
# products file (the product each indexed template declares), built with no network. A cve-check job and the stack
# pass run only templates this index names; a set without a valid index has no CVE checks, and without a valid
# products file no template has a product.
RUN --network=none python3 -I -B /app/scanner/pipeline/template_index.py build --templates /home/scanner/.local/nuclei-templates \
      --version-from /home/scanner/.config/nuclei/.templates-config.json \
 && chmod 0644 /home/scanner/.local/nuclei-templates/.momus-template-index /home/scanner/.local/nuclei-templates/.momus-template-products

# The entrypoint must start as root to install the firewall; it never runs anything else as root.
WORKDIR /var/lib/scan
ENTRYPOINT ["/app/scanner/entrypoint.sh"]
