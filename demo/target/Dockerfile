# Demo target for lab mode only (see server.py). Build context is demo/ so the shared canaries.json is included:
#   docker build -f demo/target/Dockerfile -t momus-demo-target demo/
# Base image pinned by digest (the multi-architecture index of python:3.14-slim, so amd64 and arm64 builds both resolve
# from it); the tag is kept for readers only. Update it as docs/base-image.md describes for the scanner.
FROM python:3.15-slim@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d
RUN useradd --uid 10002 --no-create-home --shell /usr/sbin/nologin demo && mkdir -m 0755 /srv/demo
COPY --chown=root:root --chmod=0644 target/server.py canaries.json /srv/demo/
USER demo
EXPOSE 80
ENTRYPOINT ["python3", "-I", "-B", "/srv/demo/server.py", "--canaries", "/srv/demo/canaries.json"]
