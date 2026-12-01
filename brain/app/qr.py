"""A QR code encoder for the two-step sign-in enrolment page (ISO/IEC 18004). Standard library only.

Byte mode, error correction level M, versions 1 to 15 (up to 412 bytes; an otpauth:// URI with the longest username
needs about 300). Reed-Solomon over GF(256) with the polynomial 0x11D; blocks and alignment positions from the
standard's tables for level M; the mask is the one with the lowest penalty under the standard's four rules. svg()
draws the matrix as rectangles with attributes only (no style, no script), dark on light with a 4-module quiet zone."""

# version -> (error correction codewords per block, [(number of blocks, data codewords per block), ...]) for level M
EC_M = {
    1: (10, [(1, 16)]), 2: (16, [(1, 28)]), 3: (26, [(1, 44)]), 4: (18, [(2, 32)]), 5: (24, [(2, 43)]),
    6: (16, [(4, 27)]), 7: (18, [(4, 31)]), 8: (22, [(2, 38), (2, 39)]), 9: (22, [(3, 36), (2, 37)]),
    10: (26, [(4, 43), (1, 44)]), 11: (30, [(1, 50), (4, 51)]), 12: (22, [(6, 36), (2, 37)]),
    13: (22, [(8, 37), (1, 38)]), 14: (24, [(4, 40), (5, 41)]), 15: (24, [(5, 41), (5, 42)]),
}
ALIGN = {
    1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34], 7: [6, 22, 38], 8: [6, 24, 42],
    9: [6, 26, 46], 10: [6, 28, 50], 11: [6, 30, 54], 12: [6, 32, 58], 13: [6, 34, 62], 14: [6, 26, 46, 66],
    15: [6, 26, 48, 70],
}
REMAINDER_BITS = {v: (0 if v == 1 else 7 if v <= 6 else 0 if v <= 13 else 3) for v in EC_M}
MAX_VERSION = max(EC_M)
EC_LEVEL_M_BITS = 0b00
QUIET = 4


class TooLong(ValueError):
    pass


# ---------------------------------------------------------------- GF(256) and Reed-Solomon
_EXP = [0] * 512
_LOG = [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i] = _x
    _LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _EXP[_i] = _EXP[_i - 255]


def gf_mul(a, b):
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def rs_generator(degree):
    """Coefficients (highest power first, leading 1 dropped) of prod(x - a^i) for i in 0..degree-1."""
    g = [1]
    for i in range(degree):
        nxt = [0] * (len(g) + 1)
        for j, c in enumerate(g):
            nxt[j] ^= c
            nxt[j + 1] ^= gf_mul(c, _EXP[i])
        g = nxt
    return g[1:]


def rs_remainder(data, degree):
    gen = rs_generator(degree)
    rem = [0] * degree
    for b in data:
        factor = b ^ rem[0]
        rem = rem[1:] + [0]
        for i, c in enumerate(gen):
            rem[i] ^= gf_mul(c, factor)
    return rem


# ---------------------------------------------------------------- codewords
def capacity(version):
    """Bytes of data a version holds in byte mode at level M."""
    _, blocks = EC_M[version]
    data_bits = 8 * sum(n * k for n, k in blocks)
    return (data_bits - 4 - (8 if version <= 9 else 16)) // 8


def choose_version(n):
    for v in range(1, MAX_VERSION + 1):
        if n <= capacity(v):
            return v
    raise TooLong(f"at most {capacity(MAX_VERSION)} bytes")


def data_codewords(payload, version):
    _, blocks = EC_M[version]
    total = sum(n * k for n, k in blocks)
    bits = []

    def put(value, length):
        bits.extend((value >> (length - 1 - i)) & 1 for i in range(length))

    put(0b0100, 4)
    put(len(payload), 8 if version <= 9 else 16)
    for b in payload:
        put(b, 8)
    put(0, min(4, total * 8 - len(bits)))
    if len(bits) % 8:
        put(0, 8 - len(bits) % 8)
    out = [int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8)]
    pad = 0
    while len(out) < total:
        out.append((0xEC, 0x11)[pad % 2])
        pad += 1
    return out


def final_codewords(payload, version):
    """Data and error correction codewords, interleaved as the standard places them."""
    ec_len, groups = EC_M[version]
    data = data_codewords(payload, version)
    blocks, pos = [], 0
    for n, k in groups:
        for _ in range(n):
            blocks.append(data[pos:pos + k])
            pos += k
    ecs = [rs_remainder(b, ec_len) for b in blocks]
    out = []
    for i in range(max(len(b) for b in blocks)):
        out.extend(b[i] for b in blocks if i < len(b))
    for i in range(ec_len):
        out.extend(e[i] for e in ecs)
    return out


# ---------------------------------------------------------------- format and version information
def format_bits(mask, ec_bits=EC_LEVEL_M_BITS):
    data = (ec_bits << 3) | mask
    rem = data
    for _ in range(10):
        rem = (rem << 1) ^ ((rem >> 9) * 0x537)
    return ((data << 10) | rem) ^ 0x5412


def version_bits(version):
    rem = version
    for _ in range(12):
        rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
    return (version << 12) | rem


# ---------------------------------------------------------------- the matrix
class _Matrix:
    def __init__(self, version):
        self.version = version
        self.size = 17 + 4 * version
        self.m = [[0] * self.size for _ in range(self.size)]
        self.fn = [[False] * self.size for _ in range(self.size)]
        self._function_patterns()

    def set_fn(self, x, y, dark):
        self.m[y][x] = 1 if dark else 0
        self.fn[y][x] = True

    def _finder(self, cx, cy):
        for dy in range(-4, 5):
            for dx in range(-4, 5):
                x, y = cx + dx, cy + dy
                if 0 <= x < self.size and 0 <= y < self.size:
                    d = max(abs(dx), abs(dy))
                    self.set_fn(x, y, d not in (2, 4))

    def _function_patterns(self):
        s = self.size
        for i in range(s):
            self.set_fn(6, i, i % 2 == 0)
            self.set_fn(i, 6, i % 2 == 0)
        self._finder(3, 3)
        self._finder(s - 4, 3)
        self._finder(3, s - 4)
        pos = ALIGN[self.version]
        last = len(pos) - 1
        for i, ay in enumerate(pos):
            for j, ax in enumerate(pos):
                if (i, j) in ((0, 0), (0, last), (last, 0)):
                    continue
                for dy in range(-2, 3):
                    for dx in range(-2, 3):
                        self.set_fn(ax + dx, ay + dy, max(abs(dx), abs(dy)) != 1)
        self.draw_format(0)            # reserves the areas; drawn again with the chosen mask
        if self.version >= 7:
            bits = version_bits(self.version)
            for i in range(18):
                dark = (bits >> i) & 1
                a, b = s - 11 + i % 3, i // 3
                self.set_fn(a, b, dark)
                self.set_fn(b, a, dark)

    def draw_format(self, mask):
        s = self.size
        bits = format_bits(mask)
        bit = [(bits >> i) & 1 for i in range(15)]
        for i in range(6):
            self.set_fn(8, i, bit[i])
        self.set_fn(8, 7, bit[6])
        self.set_fn(8, 8, bit[7])
        self.set_fn(7, 8, bit[8])
        for i in range(9, 15):
            self.set_fn(14 - i, 8, bit[i])
        for i in range(8):
            self.set_fn(s - 1 - i, 8, bit[i])
        for i in range(8, 15):
            self.set_fn(8, s - 15 + i, bit[i])
        self.set_fn(8, s - 8, 1)       # the dark module

    def place(self, codewords):
        s = self.size
        total = len(codewords) * 8
        i = 0
        right = s - 1
        while right >= 1:
            if right == 6:
                right = 5
            for vert in range(s):
                for j in range(2):
                    x = right - j
                    upward = ((right + 1) & 2) == 0
                    y = s - 1 - vert if upward else vert
                    if not self.fn[y][x] and i < total:
                        self.m[y][x] = (codewords[i >> 3] >> (7 - (i & 7))) & 1
                        i += 1
            right -= 2

    def apply_mask(self, mask):
        f = MASKS[mask]
        for y in range(self.size):
            row, fnrow = self.m[y], self.fn[y]
            for x in range(self.size):
                if not fnrow[x] and f(x, y):
                    row[x] ^= 1


MASKS = (
    lambda x, y: (x + y) % 2 == 0,
    lambda x, y: y % 2 == 0,
    lambda x, y: x % 3 == 0,
    lambda x, y: (x + y) % 3 == 0,
    lambda x, y: (x // 3 + y // 2) % 2 == 0,
    lambda x, y: x * y % 2 + x * y % 3 == 0,
    lambda x, y: (x * y % 2 + x * y % 3) % 2 == 0,
    lambda x, y: ((x + y) % 2 + x * y % 3) % 2 == 0,
)
def _runs(line):
    """[(colour, length), ...] of a row or column."""
    out = []
    for v in line:
        if out and out[-1][0] == v:
            out[-1][1] += 1
        else:
            out.append([v, 1])
    return out


def _finder_like(runs):
    """Rule 3 matches in one line: a dark-light-dark-light-dark sequence in the ratio 1:1:3:1:1 (any module width n)
    with a light area at least 4n wide before or after it; the quiet zone outside the symbol counts as light."""
    big = 10 ** 6
    padded = [(0, big)] + [tuple(r) for r in runs] + [(0, big)]
    merged = []
    for v, n in padded:
        if merged and merged[-1][0] == v:
            merged[-1] = (v, merged[-1][1] + n)
        else:
            merged.append((v, n))
    hits = 0
    for i in range(1, len(merged) - 5):
        seq = merged[i:i + 5]
        if seq[0][0] != 1:
            continue
        n = seq[0][1]
        if [r[1] for r in seq] != [n, n, 3 * n, n, n]:
            continue
        if merged[i - 1][1] >= 4 * n or merged[i + 5][1] >= 4 * n:
            hits += 1
    return hits


def penalty(m):
    """The standard's four penalty rules (ISO/IEC 18004:2015, 7.8.3): runs of five or more modules of one colour in a
    row or column (3 + run - 5), 2x2 blocks of one colour (3 each), the 1:1:3:1:1 finder-like pattern with a light
    area 4 wide on either side (40 each), and the dark share (10 for each full 5% step away from 50%)."""
    size = len(m)
    score = 0
    lines = [list(r) for r in m] + [[m[y][x] for y in range(size)] for x in range(size)]
    for line in lines:
        runs = _runs(line)
        score += sum(3 + n - 5 for _, n in runs if n >= 5)
        score += 40 * _finder_like(runs)
    for y in range(size - 1):
        for x in range(size - 1):
            v = m[y][x]
            if v == m[y][x + 1] == m[y + 1][x] == m[y + 1][x + 1]:
                score += 3
    dark = sum(map(sum, m))
    total = size * size
    score += 10 * (abs(dark * 100 // total - 50) // 5) if dark * 2 != total else 0
    return score


def encode(payload, mask=None):
    """The module matrix (rows of 0 and 1, 1 dark) for bytes or text; the mask with the lowest penalty unless
    one is given."""
    if isinstance(payload, str):
        payload = payload.encode("utf-8")
    version = choose_version(len(payload))
    words = final_codewords(payload, version)
    best = None
    for k in (range(8) if mask is None else (mask,)):
        mx = _Matrix(version)
        mx.place(words)
        mx.apply_mask(k)
        mx.draw_format(k)
        p = penalty(mx.m)
        if best is None or p < best[0]:
            best = (p, mx.m)
    return best[1]


def svg(matrix, module_px=6, dark="#000000", light="#ffffff"):
    """The matrix as an SVG image: one light rectangle, then one rectangle per horizontal run of dark modules.
    Attributes only: no style attribute or element, no script, no link."""
    n = len(matrix) + 2 * QUIET
    px = n * module_px
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{px}" height="{px}" viewBox="0 0 {n} {n}" '
             f'shape-rendering="crispEdges" role="img">',
             f'<rect x="0" y="0" width="{n}" height="{n}" fill="{light}"/>']
    for y, row in enumerate(matrix):
        x = 0
        while x < len(row):
            if row[x]:
                start = x
                while x < len(row) and row[x]:
                    x += 1
                parts.append(f'<rect x="{start + QUIET}" y="{y + QUIET}" width="{x - start}" height="1" fill="{dark}"/>')
            else:
                x += 1
    parts.append("</svg>")
    return "".join(parts)
