"""Create the lab brain's first account with the bootstrap token and print the session cookie as a Cookie header
value ("momus_session=..."), for tests/security/run_zap.sh. Runs inside the ZAP container (standard library only),
against http://brain:8080 on the brain's internal network. The token comes in the environment (BOOTSTRAP_TOKEN);
the password is random and is never printed.

    BOOTSTRAP_TOKEN=... python3 -B - < zap_session.py"""
import http.cookiejar
import os
import re
import secrets
import sys
import urllib.parse
import urllib.request

BASE = "http://brain:8080"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        return None


jar = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), NoRedirect)
page = op.open(BASE + "/bootstrap", timeout=30).read().decode()
m = re.search(r'name="csrf" value="([^"]+)"', page)
if not m:
    sys.exit("no anti-forgery token on /bootstrap")
password = secrets.token_urlsafe(24)
body = urllib.parse.urlencode({"token": os.environ["BOOTSTRAP_TOKEN"], "username": "zap-admin", "password": password,
                               "password2": password, "owner_rule": "yes", "csrf": m.group(1)}).encode()
req = urllib.request.Request(BASE + "/bootstrap", data=body, method="POST",
                             headers={"Origin": BASE, "Content-Type": "application/x-www-form-urlencoded"})
try:
    op.open(req, timeout=30)
    sys.exit("bootstrap did not redirect")
except urllib.error.HTTPError as e:
    if e.code != 303:
        sys.exit(f"bootstrap answered {e.code}")
    jar.extract_cookies(e, req)
session = [c for c in jar if c.name == "momus_session"]
if not session:
    sys.exit("no session cookie after bootstrap")
print(f"momus_session={session[0].value}")
