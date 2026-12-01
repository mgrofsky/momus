"""TOTP (RFC 6238) and the code check's window and replay rule (app/totp.py)."""
import pytest

from app import totp

RFC_KEY = b"12345678901234567890"          # RFC 6238 appendix B, the SHA-1 seed
RFC_VECTORS = [(59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"), (1234567890, "89005924"),
               (2000000000, "69279037"), (20000000000, "65353130")]


@pytest.mark.parametrize("t,want", RFC_VECTORS)
def test_rfc6238_appendix_b_sha1(t, want):
    assert totp.code_at(RFC_KEY, t, digits=8) == want


def test_six_digit_codes_are_the_last_six_of_the_rfc_values():
    for t, want in RFC_VECTORS:
        assert totp.code_at(RFC_KEY, t) == want[-6:]


def test_secret_is_160_bits_and_base32_round_trips():
    s = totp.new_secret()
    assert len(s) == 20
    b = totp.b32(s)
    assert len(b) == 32 and b.isupper() and "=" not in b
    assert totp.from_b32(b) == s
    assert totp.from_b32(b.lower()) == s and totp.from_b32(" ".join([b[:16], b[16:]])) == s


def test_accepts_the_current_step_and_one_either_side():
    t = 1_000_000_020                     # inside step 33333334
    step = t // 30
    for d in (-1, 0, 1):
        code = totp.code_at(RFC_KEY, (step + d) * 30)
        assert totp.verify(RFC_KEY, code, t, last_step=None) == step + d


def test_refuses_the_steps_just_outside_the_window():
    t = 1_000_000_020
    step = t // 30
    for d in (-2, 2):
        code = totp.code_at(RFC_KEY, (step + d) * 30)
        assert totp.verify(RFC_KEY, code, t, last_step=None) is None


def test_a_code_is_accepted_once():
    t = 1_000_000_020
    code = totp.code_at(RFC_KEY, t)
    got = totp.verify(RFC_KEY, code, t, last_step=None)
    assert got == t // 30
    assert totp.verify(RFC_KEY, code, t, last_step=got) is None          # replay of the accepted code
    assert totp.verify(RFC_KEY, code, t + 29 - t % 30, last_step=got) is None


def test_a_code_for_an_earlier_step_after_a_later_one_is_refused():
    t = 1_000_000_020
    step = t // 30
    later = totp.code_at(RFC_KEY, (step + 1) * 30)
    assert totp.verify(RFC_KEY, later, t, last_step=None) == step + 1
    earlier = totp.code_at(RFC_KEY, step * 30)
    assert totp.verify(RFC_KEY, earlier, t, last_step=step + 1) is None
    previous = totp.code_at(RFC_KEY, (step - 1) * 30)
    assert totp.verify(RFC_KEY, previous, t, last_step=step + 1) is None


@pytest.mark.parametrize("code", ["", "12345", "1234567", "12a456", None, "١٢٣٤٥٦", 123456])
def test_malformed_codes_are_refused(code):
    assert totp.verify(RFC_KEY, code, 1_000_000_020, last_step=None) is None


def test_spaces_in_a_typed_code_are_ignored():
    t = 1_000_000_020
    code = totp.code_at(RFC_KEY, t)
    assert totp.verify(RFC_KEY, f" {code[:3]} {code[3:]} ", t, last_step=None) == t // 30


def test_provisioning_uri_percent_encodes_issuer_and_account():
    uri = totp.provisioning_uri("JBSWY3DPEHPK3PXP", "ann b@example.test")
    assert uri == ("otpauth://totp/Momus:ann%20b%40example.test?secret=JBSWY3DPEHPK3PXP&issuer=Momus"
                   "&algorithm=SHA1&digits=6&period=30")
