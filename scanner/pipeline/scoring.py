"""scoring.py - likelihood x impact scoring for normalized findings.

Score = impact (1-5) x likelihood (1-5) -> 1..25
Bands: 20-25 Critical, 12-19 High, 6-11 Medium, 1-5 Low
Fix-by days per band follow the SLA policy (settings.py; override in config/policy.json). Defaults:
Critical 30, High 30 on a host in the strict-SLA host list (scope/strict_sla_hosts.txt suffixes) or 90 elsewhere,
Medium 180, Low 180.
A host in the strict-SLA list also has a higher impact floor: a readable credential or personal data is floored at
impact 5 there instead of 4 (apply_exposure).
The asset's importance (importance.py: low, normal, high, critical) moves impact last, after every other impact rule and
floor (apply_importance); normal changes nothing. So on a strict-SLA host set to low, that floored 5 becomes 4, with the
importance_low reason shown.

A normalized finding is a dict with (at least):
  source      nuclei | nmap | sslscan | dns | http
  severity    critical|high|medium|low|info   (as reported by the tool, or assigned by the normalizer)
  cvss        float or None
  cve_ids     list[str]
  tags        list[str]   (nuclei tags, or normalizer-assigned tags like 'tls-legacy', 'axfr', 'headers')
  asset_class owned | cdn_fronted | third_party
  basis       what the source's check observed (CONFIDENCE_RULES); optional
  cvss_vector the CVSS vector the tool reported; optional
  reached     True when the scanner reached the host from outside; optional
Enrichment is passed in: epss (dict cve->float), kev (set of cve ids).

score() also returns a confidence (confirmed, likely, possible: how sure the scan is of the finding, from its basis
and verify's verdict) and the reasons for each number: records with a code from REASON_CODES, the part it explains,
whether it decided the number, and at most one number. No reason carries text or any value read from a target other
than an EPSS probability or a CVSS score.
"""
import hashlib
import json
import math
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import importance as IM  # noqa: E402
import settings  # noqa: E402

POLICY = settings.load()
SEV_IMPACT = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "unknown": 1}
BANDS = [(20, "Critical"), (12, "High"), (6, "Medium"), (1, "Low")]
SLA_DAYS = POLICY["sla_days"]                 # ordinary hosts
STRICT_SLA_DAYS = POLICY["strict_sla_days"]   # hosts in the strict-SLA list; other bands fall back to SLA_DAYS
POLICY_DAYS = {**SLA_DAYS, **STRICT_SLA_DAYS}  # per band on a strict-SLA host
HIGH_NON_PCI_DAYS = SLA_DAYS["High"]
EXPOSURE_TAGS = {"takeover", "exposure", "default-login", "exposed-panel", "panel", "config", "backup", "creds", "token", "disclosure", "axfr", "rce", "sqli", "lfi", "ssrf", "xss"}
MISCONFIG_TAGS = {"misconfig", "tls-legacy", "weak-cipher", "cert-expired", "cert-expiring", "headers", "cors", "redirect", "ssl", "tls", "dns", "cve"}

def finding_key(hostname, source, check_id, port):
    """Stable identity across runs: hostname (not IP) + source + check id + port."""
    raw = f"{hostname.lower()}|{source}|{check_id}|{port if port is not None else ''}"
    return hashlib.sha1(raw.encode(), usedforsecurity=False).hexdigest()[:20]   # an identifier, not a security use

# Reason codes: each record a finding's score publishes is {"code", "part", "sets"} plus at most one number ("value").
# code -> (the parts it may explain, the range its value must lie in, or None when it carries no value).
# "sets" marks the reasons that decided the number; the others are signals shown beside it.
PARTS = ("likelihood", "impact", "confidence")
L, I, C = ("likelihood",), ("impact",), ("confidence",)
REASON_CODES = {
    "kev": (L, None),                     # CISA known exploited vulnerabilities
    "epss_high": (L, (0.0, 1.0)),         # EPSS >= 0.4
    "epss_medium": (L, (0.0, 1.0)),       # EPSS >= 0.1
    "epss_low": (L, (0.0, 1.0)),          # EPSS < 0.1
    "epss_none": (L, None),               # CVE ids, none with an EPSS record
    "info_only": (L, None),
    "exposure_tag": (L, None),
    "asset_owned": (L, None),
    "asset_cdn_fronted": (L, None),
    "asset_third_party": (L, None),
    "asset_unverified": (L, None),
    "verify_names_only": (L, None),
    "verify_empty": (L, None),
    "verify_redirect": (L, None),
    "verify_gone": (L, None),
    "public_check": (L, None),            # a pinned public nuclei template matched
    "network_no_login": (L, None),        # CVSS vector: attack vector network, no privileges or authentication
    "internet_facing": (L, None),         # the scanner reached it from outside
    "severity_critical": (I + L, None),
    "severity_high": (I + L, None),
    "severity_medium": (I + L, None),
    "severity_low": (I + L, None),
    "severity_info": (I + L, None),
    "cvss": (I, (0.0, 10.0)),
    "zone_transfer": (I, None),
    "triage_credential": (I + L, None),
    "triage_data": (I + L, None),
    "triage_source": (I, None),
    "triage_nothing": (L, None),
    "strict_sla_host": (I, None),
    "importance_low": (I, None),          # asset importance (importance.py), applied after every other impact rule
    "importance_high": (I, None),
    "importance_critical": (I, None),
    "check_matched": (C, None),
    "port_answered": (C, None),
    "tls_observed": (C, None),
    "dns_observed": (C, None),
    "http_observed": (C, None),
    "version_in_range": (C, None),
    "version_only": (C, None),
    "template_unread": (C, None),
    "no_basis": (C, None),
    "verify_confirmed": (C, None),
    "verify_unverified": (C, None),
}
MAX_REASONS = 16
CONFIDENCES = ("confirmed", "likely", "possible")
# What each finding source's check observed (the "basis" a normalizer in ingest.py sets on a finding), and the
# confidence it gives. confirmed: a check observed the condition on the host. likely: a version read from the host
# was compared with a known vulnerable range, with no check of the weakness itself. possible: a version string or
# banner alone. A finding without a known basis is "possible".
#   basis               source   check family                                                  confidence  reason
CONFIDENCE_RULES = (
    ("template",          "nuclei", "template whose matchers inspected the host's answer",     "confirmed", "check_matched"),
    ("template_version",  "nuclei", "template that compares a version read from the host "
                                    "(compare_versions, or tagged vd or version-detect)",      "likely",    "version_in_range"),
    ("template_detection", "nuclei", "detection template (tagged tech, detect or fingerprint) "
                                     "with CVE ids and no version comparison",                 "possible",  "version_only"),
    ("template_unread",   "nuclei", "template whose file could not be read to tell whether it "
                                    "compares a version",                                      "likely",    "template_unread"),
    ("port",              "nmap",   "open port answered (risky service, open port, or a front "
                                    "that accepts every port)",                                "confirmed", "port_answered"),
    ("tls",               "sslscan", "TLS handshake: protocol, cipher, certificate, heartbeat "
                                     "or renegotiation test",                                  "confirmed", "tls_observed"),
    ("dns",               "dns",    "DNS answer: zone transfer returned, or a public record "
                                    "with an internal address",                                "confirmed", "dns_observed"),
    ("http",              "http",   "HTTP answered with no HTTPS endpoint",                    "confirmed", "http_observed"),
)
CONFIDENCE = {b: (conf, code) for b, _, _, conf, code in CONFIDENCE_RULES}
SEVERITY_CODE = {"critical": "severity_critical", "high": "severity_high", "medium": "severity_medium", "low": "severity_low"}
CLASS_CODE = {"owned": "asset_owned", "cdn_fronted": "asset_cdn_fronted", "third_party": "asset_third_party", "unverified": "asset_unverified"}
VECTOR_PART = re.compile(r"[A-Za-z]{1,4}:[A-Za-z]{1,2}")   # one metric of a CVSS vector, always used with fullmatch


def _r(code, part, sets, value=None):
    rec = {"code": code, "part": part, "sets": bool(sets)}
    if value is not None:
        rec["value"] = value
    return rec


def _finite(v, lo, hi):
    """v as a float when it is a finite number in [lo, hi], else None."""
    try:
        x = float(v)
    except (TypeError, ValueError):
        return None
    return x if math.isfinite(x) and lo <= x <= hi else None


def _sev_code(f, default):
    """The severity's reason code, or None when the severity is not text (a reason is then left out)."""
    sev = f.get("severity") or default
    return SEVERITY_CODE.get(sev.lower(), "severity_info") if isinstance(sev, str) else None


def _keep(*recs):
    return [r for r in recs if r is not None]


def _impact(f):
    """(impact 1-5, its reasons). The number is reached exactly as impact() always reached it; a reason that cannot be
    formed from a badly typed field is left out."""
    cvss = f.get("cvss")
    if "axfr" in (f.get("tags") or []):
        return 5, [_r("zone_transfer", "impact", True)]
    if cvss is not None:
        try:
            c = float(cvss)
            n = 5 if c >= 9.0 else 4 if c >= 7.0 else 3 if c >= 4.0 else 2 if c > 0 else None
            if n is not None:
                code = _sev_code(f, "unknown")
                return n, _keep(_r("cvss", "impact", True, _finite(c, 0.0, 10.0)), code and _r(code, "impact", False))
        except (TypeError, ValueError):
            pass
    n = SEV_IMPACT.get((f.get("severity") or "unknown").lower(), 1)
    return n, [_r(_sev_code(f, "unknown"), "impact", True)]


def impact(f):
    return _impact(f)[0]

# verify.py verdicts that mean the finding exposes nothing readable: verified noise, likelihood 1
NOISE_VERDICTS = {"names_only", "empty", "redirect", "gone"}


def _likelihood(f, epss=None, kev=None, verdict=None):
    """(likelihood 1-5, its reasons). The number is reached exactly as likelihood() always reached it, field by field in
    the same order; reasons are formed only from values already checked, and one that cannot be formed is left out.
    Reasons that did not decide the number are signals (sets false)."""
    shown = f.get("asset_class") or "owned"
    class_code = CLASS_CODE.get(shown) if isinstance(shown, str) else None

    def with_class(n, deciding, class_sets=False):
        rs = list(deciding)
        if class_code:
            rs.append(_r(class_code, "likelihood", class_sets))
        return n, rs

    if verdict in NOISE_VERDICTS:
        return with_class(1, [_r("verify_" + verdict, "likelihood", True)])
    epss = epss or {}
    kev = kev or set()
    cves = [c.upper() for c in (f.get("cve_ids") or [])]
    tags = {t.lower() for t in (f.get("tags") or [])}
    cls = shown
    if cls == "unverified":   # scored like owned; shown under its own name
        cls = "owned"
    sev = (f.get("severity") or "info").lower()

    def epss_reason(sets):
        """The EPSS reason for the finding's CVEs, or none when the EPSS values are not numbers."""
        try:
            recorded = [epss[c] for c in cves if c in epss]
            if not recorded:
                return [_r("epss_none", "likelihood", sets)]
            best = max(epss.get(c, 0.0) for c in cves)
            code = "epss_high" if best >= 0.4 else "epss_medium" if best >= 0.1 else "epss_low"
            return [_r(code, "likelihood", sets, _finite(best, 0.0, 1.0))]
        except (TypeError, ValueError, AttributeError):
            return []

    if any(c in kev for c in cves):
        return with_class(5, [_r("kev", "likelihood", True)] + (epss_reason(False) if cves else []))
    best_epss = max((epss.get(c, 0.0) for c in cves), default=None)
    if best_epss is not None and cves:
        n = 4 if best_epss >= 0.4 else 3 if best_epss >= 0.1 else 2
        return with_class(n, epss_reason(True))
    if sev == "info" and not (tags & EXPOSURE_TAGS):
        return with_class(1, [_r("info_only", "likelihood", True)])
    if tags & EXPOSURE_TAGS:
        return with_class(4 if cls in ("owned", "cdn_fronted") else 3, [_r("exposure_tag", "likelihood", True)], True)
    sev_code = SEVERITY_CODE.get(sev, "severity_info")
    if cls in ("owned", "cdn_fronted"):
        return with_class(3 if sev in ("critical", "high", "medium") else 2, [_r(sev_code, "likelihood", True)], True)
    return with_class(2, [] if class_code else [_r(sev_code, "likelihood", True)], True)


def likelihood(f, epss=None, kev=None, verdict=None):
    return _likelihood(f, epss, kev, verdict)[0]

def band(score):
    """(band name, fix-by days for a host outside the strict-SLA list)."""
    for lo, name in BANDS:
        if score >= lo:
            return name, sla_days(name)
    return "Low", sla_days("Low")

def is_pci(host, pci_suffixes=()):
    h = (host or "").strip().lower().rstrip(".")
    return bool(h) and any(h == s or h.endswith("." + s) for s in (x.strip().lower().lstrip(".") for x in pci_suffixes) if s)

def sla_days(band_name, host=None, pci_suffixes=()):
    """Fix-by days for a band; pci_suffixes is the strict-SLA host list."""
    if band_name in STRICT_SLA_DAYS and is_pci(host, pci_suffixes):
        return STRICT_SLA_DAYS[band_name]
    return SLA_DAYS.get(band_name, SLA_DAYS["Low"])

# triage.py exposures: what a finding actually lets anyone read. Floors only; an exposure never lowers a score,
# except "nothing" on a finding whose verdict said confirmed (the content check saw something, triage found it empty).
def _floor(part, n, reasons, new, code):
    """Apply one floor's result to a part: when it changed the number the floor decides it and the earlier reasons
    become signals; otherwise the floor is a signal."""
    if new == n:
        return n, reasons + [_r(code, part, False)]
    return new, [{**r, "sets": False} for r in reasons] + [_r(code, part, True)]


def _exposure(i, ir, l, lr, exposure, verdict=None, pci=False):
    if exposure in ("credential", "data"):
        code = "triage_" + exposure
        new_i = max(i, 5 if pci else 4)
        i2, ir = _floor("impact", i, ir, new_i, code)
        if pci and i < 5:
            ir = ir + [_r("strict_sla_host", "impact", True)]
        l2, lr = _floor("likelihood", l, lr, max(l, 4), code)
        return i2, ir, l2, lr
    if exposure == "source":
        i2, ir = _floor("impact", i, ir, max(i, 3), "triage_source")
        return i2, ir, l, lr
    if exposure == "nothing" and verdict == "confirmed":
        l2, lr = _floor("likelihood", l, lr, 1, "triage_nothing")
        return i, ir, l2, lr
    return i, ir, l, lr


def apply_exposure(i, l, exposure, verdict=None, pci=False):
    i, _, l, _ = _exposure(i, [], l, [], exposure, verdict, pci)
    return i, l


def vector_network_no_login(vector):
    """True when a CVSS vector (v2, v3.0, v3.1 or v4.0) says attack vector network and no privileges (v3, v4) or no
    authentication (v2). Anything that is not a well-formed vector is False."""
    if not isinstance(vector, str) or not 0 < len(vector) <= 200:
        return False
    parts = vector.split("/")
    if parts[0] in ("CVSS:3.0", "CVSS:3.1", "CVSS:4.0"):
        login = "PR"
        parts = parts[1:]
    elif parts[0].startswith("CVSS:"):
        return False
    else:
        login = "Au"
    metrics = {}
    for p in parts:
        if not VECTOR_PART.fullmatch(p):
            return False
        k, v = p.split(":")
        if k in metrics:
            return False
        metrics[k] = v
    return metrics.get("AV") == "N" and metrics.get(login) == "N"


def _confidence(f, verdict=None):
    """(confidence, its reasons): from the finding's basis (CONFIDENCE_RULES); verify's content check confirming it
    makes it confirmed. A verdict that found nothing readable leaves it at its observation's level."""
    basis = f.get("basis")
    conf, code = CONFIDENCE.get(basis, ("possible", "no_basis")) if isinstance(basis, str) else ("possible", "no_basis")
    rs = [_r(code, "confidence", True)]
    if verdict == "confirmed":
        if conf == "confirmed":
            rs.append(_r("verify_confirmed", "confidence", False))
        else:
            conf, rs = "confirmed", [{**rs[0], "sets": False}, _r("verify_confirmed", "confidence", True)]
    elif verdict == "unverified":
        rs.append(_r("verify_unverified", "confidence", False))
    return conf, rs


def _signals(f):
    rs = []
    if f.get("source") == "nuclei":
        rs.append(_r("public_check", "likelihood", False))
    if vector_network_no_login(f.get("cvss_vector")):
        rs.append(_r("network_no_login", "likelihood", False))
    if f.get("reached") is True:
        rs.append(_r("internet_facing", "likelihood", False))
    return rs


def _order(reasons):
    """Likelihood, impact, confidence; within each part the deciding reasons first; at most MAX_REASONS."""
    key = lambda r: (PARTS.index(r["part"]), not r["sets"])  # noqa: E731
    return sorted(reasons, key=key)[:MAX_REASONS]


IMPORTANCE_CODES = {code for _, code in IM.TABLE.values() if code}


def score(f, epss=None, kev=None, host=None, pci_suffixes=(), verdict=None, exposure=None, importance=IM.DEFAULT):
    """importance: the asset's importance (importance.VALUES); it moves impact after every other rule and floor."""
    i, ir = _impact(f)
    l, lr = _likelihood(f, epss, kev, verdict)
    i, ir, l, lr = _exposure(i, ir, l, lr, exposure, verdict, is_pci(host, pci_suffixes))
    conf, cr = _confidence(f, verdict)
    s = i * l
    b, _ = band(s)
    out = {"impact": i, "likelihood": l, "score": s, "band": b, "sla_days": sla_days(b, host, pci_suffixes),
           "confidence": conf, "reasons": _order(lr + _signals(f) + ir + cr)}
    return apply_importance(out, importance, host, pci_suffixes)


def apply_importance(result, importance, host=None, pci_suffixes=()):
    """A score() result with the asset's importance applied. result["impact"] is the impact every other rule and floor
    reached (the base impact); its reasons may name an earlier importance, which is replaced. Impact moves by the
    importance table (importance.adjust), the score, band and fix-by days follow by the usual rules, and likelihood and
    confidence never change. A non-normal importance adds one impact reason, deciding when it changed the number and a
    signal when the bounds 1 and 5 kept it. Normal importance on reasons without one returns the result unchanged."""
    base = result["impact"]
    i = IM.adjust(base, importance)
    code = IM.TABLE[importance][1]
    old = [r for r in result["reasons"] if r.get("code") in IMPORTANCE_CODES]
    if not code and not old:
        return result
    rs = [r for r in result["reasons"] if r.get("code") not in IMPORTANCE_CODES]
    if code:
        rs.append(_r(code, "impact", i != base))
    s = i * result["likelihood"]
    b, _ = band(s)
    return {**result, "impact": i, "score": s, "band": b, "sla_days": sla_days(b, host, pci_suffixes), "reasons": _order(rs)}


def reasons_json(reasons):
    """The stored form of a reason list: compact JSON, at most MAX_REASONS records."""
    return json.dumps(list(reasons)[:MAX_REASONS], separators=(",", ":"), sort_keys=True)
