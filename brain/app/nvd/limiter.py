"""The request limiter for NVD: pure functions on a small state dict, persisted by app/nvd/store.py in the app
database so that a restart does not start a burst.

NVD's published limits (its start-here page): 5 requests in a rolling 30 seconds without a key, 50 with one; NVD
recommends six seconds between requests. Momus keeps both: a rolling window (5 or 50 per 30 s) and a minimum gap
(6 s without a key, 1 s with one). After a failed request it backs off: 60 s, doubled after each further failure, at
most 6 hours, back to nothing after a success."""
WINDOW_SECONDS = 30.0
BACKOFF_START = 60.0
BACKOFF_CEILING = 6 * 3600.0
FAILED_AFTER = 3          # consecutive failures before lookups are shown (and audited, once) as failed


def limits(keyed):
    """(requests per window, minimum gap in seconds)."""
    return (50, 1.0) if keyed else (5, 6.0)


def empty():
    return {"window": [], "last": 0.0, "backoff": 0.0, "next_try": 0.0, "failures": 0, "failed_audited": 0}


def clean(state):
    """A stored state with every field checked (a damaged row counts as a fresh limiter that waits one full gap)."""
    s = empty()
    if not isinstance(state, dict):
        return s
    w = state.get("window")
    if isinstance(w, list):
        s["window"] = sorted(float(t) for t in w[:100] if isinstance(t, (int, float)) and not isinstance(t, bool))[-50:]
    for k in ("last", "backoff", "next_try"):
        v = state.get(k)
        if isinstance(v, (int, float)) and not isinstance(v, bool) and v >= 0:
            s[k] = float(v)
    s["backoff"] = min(s["backoff"], BACKOFF_CEILING)
    for k in ("failures", "failed_audited"):
        v = state.get(k)
        if isinstance(v, int) and not isinstance(v, bool) and v >= 0:
            s[k] = min(v, 10 ** 6)
    return s


def wait_for(state, now, keyed):
    """Seconds until one more request is allowed (0 when it is allowed now)."""
    per, gap = limits(keyed)
    recent = [t for t in state["window"] if now - t < WINDOW_SECONDS]
    waits = [0.0]
    if len(recent) >= per:
        waits.append(recent[-per] + WINDOW_SECONDS - now)
    if state["last"]:
        waits.append(state["last"] + gap - now)
    if state["next_try"]:
        waits.append(state["next_try"] - now)
    # a clock that went backwards: never allow more than the window holds
    if any(t > now for t in state["window"]):
        waits.append(gap)
    return max(waits)


def record_request(state, now, keyed):
    per, _ = limits(keyed)
    s = dict(state)
    s["window"] = [t for t in state["window"] if now - t < WINDOW_SECONDS][-(per - 1):] + [now] if per > 1 else [now]
    s["last"] = now
    return s


def record_failure(state, now):
    s = dict(state)
    s["backoff"] = BACKOFF_START if not state["backoff"] else min(state["backoff"] * 2, BACKOFF_CEILING)
    s["next_try"] = now + s["backoff"]
    s["failures"] = state["failures"] + 1
    return s


def record_success(state):
    s = dict(state)
    s.update(backoff=0.0, next_try=0.0, failures=0, failed_audited=0)
    return s
