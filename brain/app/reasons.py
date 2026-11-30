"""A finding's confidence and the reasons for its likelihood and impact, as the scanner's scoring wrote them into the
snapshot (finding_observations.confidence and reasons_json). Both are untrusted input: a confidence is kept only when
it is one of three words, and a reason list only when it is at most MAX_BYTES of strict JSON holding at most
MAX_REASONS records, each with a code from CODES (a copy of scanner/pipeline/scoring.py REASON_CODES), a part that
code may explain, a boolean, and an optional finite number in the range the code allows. Anything else drops the
whole list. Every word shown comes from the tables here; nothing the scanner wrote is shown as text."""
import json
import math

PARTS = ("likelihood", "impact", "confidence")
CONFIDENCES = ("confirmed", "likely", "possible")
MAX_REASONS = 16
MAX_BYTES = 4096
_L, _I, _C = ("likelihood",), ("impact",), ("confidence",)
CODES = {
    "kev": (_L, None),
    "epss_high": (_L, (0.0, 1.0)),
    "epss_medium": (_L, (0.0, 1.0)),
    "epss_low": (_L, (0.0, 1.0)),
    "epss_none": (_L, None),
    "info_only": (_L, None),
    "exposure_tag": (_L, None),
    "asset_owned": (_L, None),
    "asset_cdn_fronted": (_L, None),
    "asset_third_party": (_L, None),
    "asset_unverified": (_L, None),
    "verify_names_only": (_L, None),
    "verify_empty": (_L, None),
    "verify_redirect": (_L, None),
    "verify_gone": (_L, None),
    "public_check": (_L, None),
    "network_no_login": (_L, None),
    "internet_facing": (_L, None),
    "severity_critical": (_I + _L, None),
    "severity_high": (_I + _L, None),
    "severity_medium": (_I + _L, None),
    "severity_low": (_I + _L, None),
    "severity_info": (_I + _L, None),
    "cvss": (_I, (0.0, 10.0)),
    "zone_transfer": (_I, None),
    "triage_credential": (_I + _L, None),
    "triage_data": (_I + _L, None),
    "triage_source": (_I, None),
    "triage_nothing": (_L, None),
    "strict_sla_host": (_I, None),
    "importance_low": (_I, None),
    "importance_high": (_I, None),
    "importance_critical": (_I, None),
    "check_matched": (_C, None),
    "port_answered": (_C, None),
    "tls_observed": (_C, None),
    "dns_observed": (_C, None),
    "http_observed": (_C, None),
    "version_in_range": (_C, None),
    "version_only": (_C, None),
    "template_unread": (_C, None),
    "no_basis": (_C, None),
    "verify_confirmed": (_C, None),
    "verify_unverified": (_C, None),
}

LEVELS = {1: "Very low", 2: "Low", 3: "Medium", 4: "High", 5: "Very high"}
CONFIDENCE_WORDS = {
    "confirmed": ("Confirmed", "A check observed the condition on the host."),
    "likely": ("Likely", "A version read from the host falls in a known vulnerable range; the weakness itself was not tested."),
    "possible": ("Possible", "Only a version string or banner points to it; nothing tested the weakness."),
}
SENTENCES = {
    "kev": "CISA lists a CVE of this finding as known to be exploited.",
    "epss_high": "EPSS puts the chance of exploitation activity in the next 30 days at {pct} (0.4 or more).",
    "epss_medium": "EPSS puts the chance of exploitation activity in the next 30 days at {pct} (0.1 to 0.4).",
    "epss_low": "EPSS puts the chance of exploitation activity in the next 30 days at {pct} (under 0.1).",
    "epss_none": "The finding names CVEs, and none has an EPSS score.",
    "info_only": "The check reports information only, with no exposure.",
    "exposure_tag": "The check is of a kind that exposes something directly (a takeover, a panel, a file, an injection).",
    "asset_owned": "The host is yours.",
    "asset_cdn_fronted": "The host is yours, behind a CDN.",
    "asset_third_party": "The host is run by a third party.",
    "asset_unverified": "The host's ownership is not verified; it is scored as yours.",
    "verify_names_only": "The content check saw only names, nothing readable.",
    "verify_empty": "The content check found it empty.",
    "verify_redirect": "The content check was redirected away.",
    "verify_gone": "The content check found it gone.",
    "public_check": "A public check for it exists: a pinned nuclei template matched.",
    "network_no_login": "Its CVSS vector says it is reachable over the network without a login.",
    "internet_facing": "The scanner reached it from the internet.",
    "severity_critical": "The tool rates it critical.",
    "severity_high": "The tool rates it high.",
    "severity_medium": "The tool rates it medium.",
    "severity_low": "The tool rates it low.",
    "severity_info": "The tool rates it informational.",
    "cvss": "Its CVSS base score is {score}.",
    "zone_transfer": "The name server hands the whole zone to anyone who asks.",
    "triage_credential": "Triage found a readable credential.",
    "triage_data": "Triage found readable personal data.",
    "triage_source": "Triage found readable source code.",
    "triage_nothing": "Triage found nothing readable behind it.",
    "strict_sla_host": "The host is on the strict-SLA list, which raises the floor for exposed credentials and data.",
    "importance_low": "An admin set this host's importance to low, which lowers impact by 1 (never below 1).",
    "importance_high": "An admin set this host's importance to high, which raises impact by 1 (never above 5).",
    "importance_critical": "An admin set this host's importance to critical, which raises impact by 2 (never above 5).",
    "check_matched": "A nuclei template's matchers observed it in the host's answer.",
    "port_answered": "The port answered the scanner.",
    "tls_observed": "The TLS scan observed it in the handshake or certificate.",
    "dns_observed": "A DNS query returned it.",
    "http_observed": "The host answered over HTTP with no HTTPS endpoint.",
    "version_in_range": "The check compares a version read from the host with a vulnerable range.",
    "version_only": "A detection check reported the product or version only.",
    "template_unread": "A nuclei template matched; its file could not be read to tell whether it compares a version.",
    "no_basis": "The scan did not record what its check observed.",
    "verify_confirmed": "The content check confirmed it.",
    "verify_unverified": "The content check could not check it.",
}
# A candidate CVE's own reason (app/candidates.py). It is not in CODES, so parse_reasons never accepts it from a
# snapshot: no reason list the scanner writes can claim it.
CANDIDATE_CODES = {"version_match": (_C, None)}
CANDIDATE_SENTENCES = {
    "version_match": "The version the scan read is in the range this CVE affects; nothing checked the weakness itself.",
}
RECORD_KEYS = {"code", "part", "sets", "value"}


class _Bad(ValueError):
    pass


def _no_constant(name):
    raise _Bad(name)


def _no_duplicates(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise _Bad("duplicate key")
        out[k] = v
    return out


def parse_confidence(v):
    """The confidence when it is exactly one of CONFIDENCES, else None."""
    return v if isinstance(v, str) and v in CONFIDENCES else None


def _record(x):
    if not isinstance(x, dict) or not {"code", "part", "sets"} <= set(x) or not set(x) <= RECORD_KEYS:
        raise _Bad("record")
    code, part, sets = x["code"], x["part"], x["sets"]
    if not isinstance(code, str) or code not in CODES or not isinstance(part, str) or part not in CODES[code][0]:
        raise _Bad("code or part")
    if not isinstance(sets, bool):
        raise _Bad("sets")
    out = {"code": code, "part": part, "sets": sets}
    if "value" in x:
        v, rng = x["value"], CODES[code][1]
        if rng is None or isinstance(v, bool) or not isinstance(v, (int, float)):
            raise _Bad("value")
        # an int is compared exactly (a float function on a huge int raises OverflowError); a float must be finite
        if isinstance(v, float) and not math.isfinite(v):
            raise _Bad("value")
        if not rng[0] <= v <= rng[1]:
            raise _Bad("value")
        out["value"] = v
    return out


def parse_reasons(v):
    """The reason records of reasons_json, or None when it is missing or anything about it is malformed."""
    if not isinstance(v, str) or len(v.encode("utf-8", "surrogatepass")) > MAX_BYTES:
        return None
    try:
        data = json.loads(v, parse_constant=_no_constant, object_pairs_hook=_no_duplicates)
        if not isinstance(data, list) or len(data) > MAX_REASONS:
            return None
        return [_record(x) for x in data]
    except (ValueError, TypeError, RecursionError, OverflowError, MemoryError):
        return None


def percent(p):
    """A probability from 0 to 1 as a percentage with at most one decimal ("90%", "1.2%"); below 0.1% it reads
    "under 0.1%" (never "0%")."""
    if p < 0.001:
        return "under 0.1%"
    return f"{p * 100:.1f}".rstrip("0").rstrip(".") + "%"


def sentence(code, value=None):
    s = SENTENCES[code] if code in SENTENCES else CANDIDATE_SENTENCES[code]
    if "{pct}" in s:
        pct = "an unknown share" if value is None else percent(value)
        return s.replace("{pct}", pct)
    if "{score}" in s:
        return s.replace("{score}", "not recorded" if value is None else f"{value:.1f}")
    return s


def level(n):
    """n when it is an integer from 1 to 5, else None."""
    return n if isinstance(n, int) and not isinstance(n, bool) and 1 <= n <= 5 else None


def level_label(n):
    return LEVELS.get(level(n))


def explain(row):
    """The words for a finding's likelihood, impact, and confidence, and its reasons with the brain's sentences
    (None when no valid list was recorded), grouped by part with the deciding reasons first."""
    conf = parse_confidence(row.get("confidence"))
    recs = parse_reasons(row.get("reasons_json"))
    reasons = None if recs is None else [{**r, "value": r.get("value"), "sentence": sentence(r["code"], r.get("value"))} for r in recs]
    by_part = {p: sorted((r for r in reasons or [] if r["part"] == p), key=lambda r: not r["sets"]) for p in PARTS}
    words = CONFIDENCE_WORDS.get(conf, (None, None))
    return {"likelihood_label": level_label(row.get("likelihood")), "impact_label": level_label(row.get("impact")),
            "confidence": conf, "confidence_label": words[0], "confidence_sentence": words[1],
            "reasons": reasons, "by_part": by_part}
