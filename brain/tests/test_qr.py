"""The QR encoder (app/qr.py): known-good matrices, the standard's format and version information and Reed-Solomon
example, and a round trip through a decoder written here."""
import json
import os
import re

import pytest

from app import qr, totp

HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(HERE, "qr_reference.json"), encoding="utf-8") as fh:
    REFERENCE = json.load(fh)["vectors"]

# ISO/IEC 18004 Table C.1: the format information bit strings for level M, masks 0 to 7
FORMAT_M = ["101010000010010", "101000100100101", "101111001111100", "101101101001011",
            "100010111111001", "100000011001110", "100111110010111", "100101010100000"]
# ISO/IEC 18004 Table D.1: version information for versions 7 to 15
VERSION_INFO = {7: 0x07C94, 8: 0x085BC, 9: 0x09A99, 10: 0x0A4D3, 11: 0x0BBF6, 12: 0x0C762, 13: 0x0D847, 14: 0x0E60D,
                15: 0x0F928}


def rows(m):
    return ["".join(map(str, r)) for r in m]


@pytest.mark.parametrize("vec", REFERENCE, ids=lambda v: f"v{v['version']}-{len(v['payload'])}")
def test_known_good_matrices(vec):
    assert rows(qr.encode(vec["payload"])) == vec["rows"]


def test_the_reference_set_covers_version_information_and_every_remainder_length():
    versions = {v["version"] for v in REFERENCE}
    assert {1, 2, 6} <= versions                      # remainder 0 and 7 bits, no version information
    assert {7, 8, 9, 11, 12} <= versions               # version information present
    assert {14, 15} <= versions                       # remainder 3 bits


def test_format_information_bits():
    assert [format(qr.format_bits(k), "015b") for k in range(8)] == FORMAT_M


def test_version_information_bits():
    assert {v: qr.version_bits(v) for v in VERSION_INFO} == VERSION_INFO


def test_reed_solomon_against_the_standards_worked_example():
    # ISO/IEC 18004 Annex I: "01234567", version 1-M, its 16 data codewords and 10 error correction codewords
    data = [0x10, 0x20, 0x0C, 0x56, 0x61, 0x80, 0xEC, 0x11, 0xEC, 0x11, 0xEC, 0x11, 0xEC, 0x11, 0xEC, 0x11]
    assert qr.rs_remainder(data, 10) == [0xA5, 0x24, 0xD4, 0xC1, 0xED, 0x36, 0xC7, 0x87, 0x2C, 0x55]


def test_block_table_totals():
    # total codewords per version (ISO/IEC 18004 Table 1)
    totals = {1: 26, 2: 44, 3: 70, 4: 100, 5: 134, 6: 172, 7: 196, 8: 242, 9: 292, 10: 346, 11: 404, 12: 466, 13: 532,
              14: 581, 15: 655}
    for v, (ec, groups) in qr.EC_M.items():
        assert sum(n * (k + ec) for n, k in groups) == totals[v]
        size = 17 + 4 * v
        assert len(qr.final_codewords(b"x", v)) == totals[v]
        assert size >= 21


def test_longest_username_uri_fits():
    uri = totp.provisioning_uri("A" * 32, "@" * 64)
    assert len(uri) <= qr.capacity(qr.MAX_VERSION)
    assert decode(qr.encode(uri)) == uri.encode()


def test_too_long_is_refused():
    with pytest.raises(qr.TooLong):
        qr.encode(b"x" * (qr.capacity(qr.MAX_VERSION) + 1))


# ---------------------------------------------------------------- an independent decoder
def _gf():
    exp, log = [0] * 512, [0] * 256
    x = 1
    for i in range(255):
        exp[i], log[x] = x, i
        x <<= 1
        if x & 0x100:
            x ^= 0x11D
    for i in range(255, 512):
        exp[i] = exp[i - 255]
    return exp, log


EXP, LOG = _gf()


def _syndromes_zero(block, ec):
    for i in range(ec):
        acc = 0
        for c in block:                   # Horner at alpha^i
            acc = (EXP[LOG[acc] + i] if acc else 0) ^ c
        if acc:
            return False
    return True


def _bch_format(data):
    v = data << 10
    for i in range(14, 9, -1):
        if v >> i & 1:
            v ^= 0x537 << (i - 10)
    return ((data << 10) | v) ^ 0x5412


def _function_map(size, version):
    f = [[False] * size for _ in range(size)]

    def box(x0, y0, w, h):
        for y in range(max(0, y0), min(size, y0 + h)):
            for x in range(max(0, x0), min(size, x0 + w)):
                f[y][x] = True
    box(0, 0, 9, 9)
    box(size - 8, 0, 8, 9)
    box(0, size - 8, 9, 8)
    box(6, 0, 1, size)
    box(0, 6, size, 1)
    centers = qr.ALIGN[version]
    corners = {(6, 6), (6, size - 7), (size - 7, 6)}          # the three that would overlap a finder pattern
    for cy in centers:
        for cx in centers:
            if (cx, cy) not in corners:
                box(cx - 2, cy - 2, 5, 5)
    if version >= 7:
        box(size - 11, 0, 3, 6)
        box(0, size - 11, 6, 3)
    return f


def decode(m):
    size = len(m)
    version = (size - 17) // 4
    assert size == 17 + 4 * version
    # format bits 0-7 run down column 8 (skipping the timing row), bits 8-14 left along row 8; the second copy
    # runs along row 8 from the right edge, then down column 8 to the bottom edge
    word = sum(m[y][8] << i for i, y in enumerate((0, 1, 2, 3, 4, 5, 7, 8))) | \
        sum(m[8][x] << (8 + i) for i, x in enumerate((7, 5, 4, 3, 2, 1, 0)))
    second = sum(m[8][size - 1 - i] << i for i in range(8)) | sum(m[size - 15 + i][8] << i for i in range(8, 15))
    assert word == second, "the two copies of the format information differ"
    match = [d for d in range(32) if _bch_format(d) == word]
    assert match, "no valid format word"
    ec_bits, mask = match[0] >> 3, match[0] & 7
    assert ec_bits == 0b00, "not level M"
    if version >= 7:
        vbits = sum(m[i // 3][size - 11 + i % 3] << i for i in range(18))
        assert vbits >> 12 == version
    fmap = _function_map(size, version)
    masks = [lambda x, y: (x + y) % 2 == 0, lambda x, y: y % 2 == 0, lambda x, y: x % 3 == 0,
             lambda x, y: (x + y) % 3 == 0, lambda x, y: (y // 2 + x // 3) % 2 == 0,
             lambda x, y: (x * y) % 2 + (x * y) % 3 == 0, lambda x, y: ((x * y) % 2 + (x * y) % 3) % 2 == 0,
             lambda x, y: ((x + y) % 2 + (x * y) % 3) % 2 == 0]
    bits = []
    col = size - 1
    up = True
    while col > 0:
        if col == 6:
            col -= 1
        ys = range(size - 1, -1, -1) if up else range(size)
        for y in ys:
            for x in (col, col - 1):
                if not fmap[y][x]:
                    bits.append(m[y][x] ^ (1 if masks[mask](x, y) else 0))
        up = not up
        col -= 2
    words = [int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits) - len(bits) % 8, 8)]
    ec, groups = qr.EC_M[version]
    lens = [k for n, k in groups for _ in range(n)]
    data_blocks = [[] for _ in lens]
    pos = 0
    for i in range(max(lens)):
        for b, k in enumerate(lens):
            if i < k:
                data_blocks[b].append(words[pos])
                pos += 1
    ec_blocks = [[] for _ in lens]
    for i in range(ec):
        for b in range(len(lens)):
            ec_blocks[b].append(words[pos])
            pos += 1
    for d, e in zip(data_blocks, ec_blocks):
        assert _syndromes_zero(d + e, ec), "a block fails its Reed-Solomon check"
    stream = "".join(format(w, "08b") for blk in data_blocks for w in blk)
    assert stream[:4] == "0100", "not byte mode"
    nbits = 8 if version <= 9 else 16
    count = int(stream[4:4 + nbits], 2)
    start = 4 + nbits
    return bytes(int(stream[start + 8 * i:start + 8 * i + 8], 2) for i in range(count))


@pytest.mark.parametrize("payload", [b"M", b"Momus", "otpauth://totp/Momus:a?secret=AAAA".encode(), bytes(range(256))[:200],
                                     b"\x00\xff" * 150, totp.provisioning_uri("B" * 32, "x y@example.test").encode()])
def test_round_trip_through_the_decoder(payload):
    assert decode(qr.encode(payload)) == payload


@pytest.mark.parametrize("vec", REFERENCE, ids=lambda v: f"v{v['version']}")
def test_decoder_reads_the_reference_matrices(vec):
    m = [[int(c) for c in r] for r in vec["rows"]]
    assert decode(m) == vec["payload"].encode()


def test_every_mask_decodes():
    for k in range(8):
        assert decode(qr.encode(b"mask test", mask=k)) == b"mask test"


def test_svg_is_rectangles_with_attributes_only():
    s = qr.svg(qr.encode("Momus"))
    assert s.startswith("<svg ") and s.endswith("</svg>")
    tags = set(re.findall(r"<(/?[a-zA-Z]+)", s))
    assert tags == {"svg", "rect", "/svg"}
    assert "style" not in s and "script" not in s and "href" not in s and " on" not in s
