# Test-only browser image for tests/e2e/run_browser.sh. Never used by a runtime service: no file from this folder is
# copied into the brain, scanner, seeder, or demo images (their Dockerfiles copy named paths only).
#
# Base: the official Playwright image for Python, pinned by tag and by the digest of its multi-platform index, with
# the browsers already installed under /ms-playwright. The image does not include the Python package, so it is
# installed here at the same version, with hashes, from wheels only, into its own folder (the image has pip but no
# venv module).
# The tests launch Chromium only.
FROM mcr.microsoft.com/playwright/python:v1.65.2-noble@sha256:38dd67fc654b56b3cba611e4c8eb71cd33750e1cd29eea2a5dc00b484817a75f

COPY requirements.txt /opt/browser-test/requirements.txt
RUN python3 -m pip install --no-cache-dir --disable-pip-version-check --no-compile --require-hashes \
      --only-binary=:all: --target /opt/browser-test/site -r /opt/browser-test/requirements.txt

ENV PYTHONPATH=/opt/browser-test/site \
    PYTHONDONTWRITEBYTECODE=1 \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
# pwuser is the image's own unprivileged user
USER pwuser
WORKDIR /home/pwuser
