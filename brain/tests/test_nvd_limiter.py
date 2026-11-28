"""The NVD rate limiter with a fake clock: the rolling window, the minimum gap, with and without a key, the back-off
and its ceiling, and its state surviving a restart (stored in the app database)."""
from app import db as dbm
from app.nvd import limiter as L, store
from nvd_helpers import app_db, nvd_settings


def burst(keyed, t0=1000.0, step=0.0):
    s, t, sent = L.empty(), t0, []
    for _ in range(200):
        w = L.wait_for(s, t, keyed)
        if w > 0:
            t += w
        if t - t0 >= 30:
            break
        s = L.record_request(s, t, keyed)
        sent.append(t)
        t += step
    return sent


def in_any_window(times):
    return max(sum(1 for x in times if t <= x < t + 30) for t in times)


def test_without_a_key_five_per_30_seconds_and_six_seconds_apart():
    sent = burst(False)
    assert len(sent) == 5 and all(b - a >= 6 for a, b in zip(sent, sent[1:]))
    assert in_any_window(sent) <= 5


def test_with_a_key_fifty_per_30_seconds_and_one_second_apart():
    assert L.limits(True) == (50, 1.0) and L.limits(False) == (5, 6.0)
    sent = burst(True)
    assert len(sent) == 30 and all(b - a >= 1 for a, b in zip(sent, sent[1:]))   # the 1 s gap binds first
    s, t = L.empty(), 0.0
    for i in range(50):
        s = L.record_request(s, t + i * 0.01, True)                  # (a gap ignored on purpose: the window still binds)
    assert L.wait_for(dict(s, last=0.0), 0.6, True) > 0


def test_the_window_is_rolling():
    s = L.empty()
    for t in (0, 6, 12, 18, 24):
        s = L.record_request(s, float(t), False)
    assert L.wait_for(s, 25.0, False) == 5.0          # the window frees at 30 (and the gap at 30)
    assert L.wait_for(s, 30.0, False) == 0
    s = L.record_request(s, 30.0, False)
    assert L.wait_for(s, 31.0, False) == 5.0          # the gap now, then the window's next free slot at 36


def test_backoff_doubles_to_its_ceiling_and_resets_on_success():
    s, seen = L.empty(), []
    for _ in range(12):
        s = L.record_failure(s, 0.0)
        seen.append(s["backoff"])
    assert seen[:4] == [60, 120, 240, 480] and max(seen) == L.BACKOFF_CEILING == 6 * 3600 and seen[-1] == 6 * 3600
    assert L.wait_for(s, 100.0, False) == 6 * 3600 - 100
    s = L.record_success(s)
    assert (s["backoff"], s["next_try"], s["failures"]) == (0.0, 0.0, 0)


def test_a_damaged_state_is_cleaned():
    s = L.clean({"window": ["x", 5, True, -1.0, 7.5], "last": "now", "backoff": 10 ** 9, "failures": -2})
    assert s["window"] == [-1.0, 5.0, 7.5] and s["last"] == 0.0 and s["backoff"] == L.BACKOFF_CEILING and s["failures"] == 0
    assert L.clean("junk") == L.empty()


def test_a_clock_that_went_backwards_does_not_open_the_window():
    s = L.record_request(L.empty(), 1000.0, False)
    assert L.wait_for(s, 10.0, False) > 0


def test_the_state_survives_a_restart(tmp_path):
    s = nvd_settings(tmp_path)
    db = app_db(s)
    clock = [5000.0]
    for _ in range(5):
        assert store.claim(db, False, lambda: clock[0]) == 0
        clock[0] += 6
    db.close()
    clock[0] -= 3                                         # 3 s after the fifth request
    db = dbm.connect(s.db_path)                           # a restart: a new connection reads the stored state
    w = store.claim(db, False, lambda: clock[0])
    assert w == 3                                         # the gap is kept across the restart: no burst
    st = store.load_state(db)
    assert len(st["window"]) == 5
    db.execute("BEGIN IMMEDIATE")
    store.save_state(db, L.record_failure(st, clock[0]))
    db.execute("COMMIT")
    db.close()
    db = dbm.connect(s.db_path)
    assert store.load_state(db)["backoff"] == 60 and store.claim(db, False, lambda: clock[0] + 59) > 0
    assert store.claim(db, False, lambda: clock[0] + 60) == 0
    db.close()
