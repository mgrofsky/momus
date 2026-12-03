# Test-only tools image for the checks in tests/security/ (run_bandit.sh, run_pip_audit.sh). Never used by a runtime
# service: no runtime Dockerfile copies anything from this folder, and these tools are in no runtime requirements file.
#
# The same Python base image as the brain and the seeder (by digest). Each tool is installed with --require-hashes,
# --no-deps and --only-binary=:all: from its own pinned file into its own folder, so the two never share a package.
# The build needs the network (PyPI) once; the checks then run in a container started from this image.
FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e AS base
ENV PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

FROM base AS bandit
COPY requirements-bandit.txt /opt/requirements.txt
RUN python3 -m pip install --no-compile --require-hashes --no-deps --only-binary=:all: --target /opt/tool -r /opt/requirements.txt
ENV PYTHONPATH=/opt/tool
USER nobody

FROM base AS pip-audit
COPY requirements-pip-audit.txt /opt/requirements.txt
RUN python3 -m pip install --no-compile --require-hashes --no-deps --only-binary=:all: --target /opt/tool -r /opt/requirements.txt
ENV PYTHONPATH=/opt/tool \
    HOME=/tmp
USER nobody
