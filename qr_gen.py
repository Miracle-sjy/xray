"""Zero-dependency ISO/IEC 18004 QR Code encoder (PNG & SVG) with LRU cache."""

from __future__ import annotations

from collections import OrderedDict
import hashlib
import struct
import threading
import zlib


# Total codewords, EC codewords per block, and block counts for Versions 1-25
# Format per version: (ec_cw_per_block, group1_blocks, group1_data_cw, group2_blocks, group2_data_cw)
_EC_TABLE_M: dict[int, tuple[int, int, int, int, int]] = {
    1: (10, 1, 16, 0, 0),
    2: (16, 1, 28, 0, 0),
    3: (26, 1, 44, 0, 0),
    4: (18, 2, 32, 0, 0),
    5: (24, 2, 43, 0, 0),
    6: (16, 4, 27, 0, 0),
    7: (18, 4, 31, 0, 0),
    8: (22, 2, 38, 2, 39),
    9: (22, 3, 36, 2, 37),
    10: (26, 4, 43, 1, 44),
    11: (30, 1, 50, 4, 51),
    12: (22, 6, 36, 2, 37),
    13: (22, 8, 37, 1, 38),
    14: (24, 4, 40, 5, 41),
    15: (24, 5, 41, 5, 42),
    16: (28, 7, 45, 3, 46),
    17: (28, 10, 46, 1, 47),
    18: (26, 9, 43, 4, 44),
    19: (26, 3, 44, 11, 45),
    20: (26, 3, 41, 13, 42),
    21: (26, 17, 42, 0, 0),
    22: (28, 17, 46, 0, 0),
    23: (28, 4, 47, 14, 48),
    24: (28, 6, 45, 14, 46),
    25: (28, 8, 47, 13, 48),
}

_EC_TABLE_L: dict[int, tuple[int, int, int, int, int]] = {
    1: (7, 1, 19, 0, 0),
    2: (10, 1, 34, 0, 0),
    3: (15, 1, 55, 0, 0),
    4: (20, 1, 80, 0, 0),
    5: (26, 1, 108, 0, 0),
    6: (18, 2, 68, 0, 0),
    7: (20, 2, 78, 0, 0),
    8: (24, 2, 97, 0, 0),
    9: (30, 2, 116, 0, 0),
    10: (18, 2, 68, 2, 69),
    11: (20, 4, 81, 0, 0),
    12: (24, 2, 92, 2, 93),
    13: (26, 4, 107, 0, 0),
    14: (30, 3, 115, 1, 116),
    15: (22, 5, 87, 1, 88),
    16: (24, 5, 98, 1, 99),
    17: (28, 1, 107, 5, 108),
    18: (30, 5, 120, 1, 121),
    19: (28, 3, 113, 4, 114),
    20: (28, 3, 107, 5, 108),
    21: (28, 4, 116, 4, 117),
    22: (28, 2, 111, 7, 112),
    23: (30, 4, 121, 5, 122),
    24: (30, 6, 117, 4, 118),
    25: (26, 8, 106, 4, 107),
}

_ALIGNMENT_POSITIONS: dict[int, tuple[int, ...]] = {
    1: (),
    2: (6, 18),
    3: (6, 22),
    4: (6, 26),
    5: (6, 30),
    6: (6, 34),
    7: (6, 22, 38),
    8: (6, 24, 42),
    9: (6, 26, 46),
    10: (6, 28, 50),
    11: (6, 30, 54),
    12: (6, 32, 58),
    13: (6, 34, 62),
    14: (6, 26, 46, 66),
    15: (6, 26, 48, 70),
    16: (6, 26, 50, 74),
    17: (6, 30, 54, 78),
    18: (6, 30, 56, 82),
    19: (6, 30, 58, 86),
    20: (6, 34, 62, 90),
    21: (6, 28, 50, 72, 94),
    22: (6, 26, 50, 74, 98),
    23: (6, 30, 54, 78, 102),
    24: (6, 28, 54, 80, 106),
    25: (6, 32, 58, 84, 110),
}

# GF(256) lookup tables for Reed-Solomon (primitive polynomial 0x11D)
_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_x = 1
for _i in range(255):
    _GF_EXP[_i] = _x
    _GF_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]

_RS_GEN_CACHE: dict[int, list[int]] = {}


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_generator(degree: int) -> list[int]:
    cached = _RS_GEN_CACHE.get(degree)
    if cached is not None:
        return cached
    poly = [1]
    for i in range(degree):
        root = _GF_EXP[i]
        next_poly = [0] * (len(poly) + 1)
        for j, coef in enumerate(poly):
            next_poly[j] ^= coef
            next_poly[j + 1] ^= _gf_mul(coef, root)
        poly = next_poly
    _RS_GEN_CACHE[degree] = poly
    return poly


def _rs_remainder(data: bytes | list[int], ec_len: int) -> list[int]:
    gen = _rs_generator(ec_len)
    result = [0] * ec_len
    for byte in data:
        factor = byte ^ result[0]
        result = result[1:] + [0]
        if factor:
            for i in range(ec_len):
                result[i] ^= _gf_mul(gen[i + 1], factor)
    return result


def _choose_version(byte_len: int) -> tuple[int, str, tuple[int, int, int, int, int]]:
    for ec_level, table in (("M", _EC_TABLE_M), ("L", _EC_TABLE_L)):
        for version in range(1, 26):
            ec_cw, g1_b, g1_d, g2_b, g2_d = table[version]
            total_data_cw = g1_b * g1_d + g2_b * g2_d
            count_bits = 8 if version < 10 else 16
            header_bits = 4 + count_bits
            capacity_bytes = (total_data_cw * 8 - header_bits) // 8
            if byte_len <= capacity_bytes:
                return version, ec_level, (ec_cw, g1_b, g1_d, g2_b, g2_d)
    raise ValueError("QR payload is too large")


def _encode_data_codewords(
    payload: bytes, version: int, spec: tuple[int, int, int, int, int]
) -> bytes:
    ec_cw, g1_b, g1_d, g2_b, g2_d = spec
    total_data_cw = g1_b * g1_d + g2_b * g2_d
    total_bits = total_data_cw * 8

    bits: list[int] = []

    def append_bits(val: int, length: int) -> None:
        for shift in range(length - 1, -1, -1):
            bits.append((val >> shift) & 1)

    # Byte mode indicator = 0100
    append_bits(0b0100, 4)
    append_bits(len(payload), 8 if version < 10 else 16)
    for b in payload:
        append_bits(b, 8)

    # Terminator (up to 4 zero bits)
    term = min(4, total_bits - len(bits))
    bits.extend([0] * term)
    # Pad to byte boundary
    while len(bits) % 8:
        bits.append(0)

    data = bytearray()
    for i in range(0, len(bits), 8):
        byte = 0
        for bit in bits[i : i + 8]:
            byte = (byte << 1) | bit
        data.append(byte)

    pad_bytes = (0xEC, 0x11)
    pad_idx = 0
    while len(data) < total_data_cw:
        data.append(pad_bytes[pad_idx & 1])
        pad_idx += 1

    # Split into blocks and compute Reed-Solomon EC codewords
    data_blocks: list[bytes] = []
    ec_blocks: list[list[int]] = []
    offset = 0
    for block_count, block_data_len in ((g1_b, g1_d), (g2_b, g2_d)):
        for _ in range(block_count):
            chunk = bytes(data[offset : offset + block_data_len])
            offset += block_data_len
            data_blocks.append(chunk)
            ec_blocks.append(_rs_remainder(chunk, ec_cw))

    # Interleave data codewords, then EC codewords
    interleaved = bytearray()
    max_data_len = max(len(b) for b in data_blocks)
    for i in range(max_data_len):
        for block in data_blocks:
            if i < len(block):
                interleaved.append(block[i])
    for i in range(ec_cw):
        for block in ec_blocks:
            interleaved.append(block[i])
    return bytes(interleaved)


def _format_bits(ec_level: str, mask: int) -> int:
    # EC format indicator: L=01, M=00
    ec_bits = 0b00 if ec_level == "M" else 0b01
    data = (ec_bits << 3) | mask
    rem = data << 10
    for shift in range(4, -1, -1):
        if rem & (1 << (shift + 10)):
            rem ^= 0x537 << shift
    return ((data << 10) | rem) ^ 0x5412


def _version_bits(version: int) -> int:
    rem = version << 12
    for shift in range(5, -1, -1):
        if rem & (1 << (shift + 12)):
            rem ^= 0x1F25 << shift
    return (version << 12) | rem


def _build_base_matrix(version: int) -> tuple[list[list[int]], list[list[bool]]]:
    size = version * 4 + 17
    modules = [[0] * size for _ in range(size)]
    is_func = [[False] * size for _ in range(size)]

    def set_func(r: int, c: int, val: int) -> None:
        if 0 <= r < size and 0 <= c < size:
            modules[r][c] = val
            is_func[r][c] = True

    def draw_finder(top: int, left: int) -> None:
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = top + dr, left + dc
                if not (0 <= r < size and 0 <= c < size):
                    continue
                if dr in (-1, 7) or dc in (-1, 7):
                    set_func(r, c, 0)
                elif dr in (0, 6) or dc in (0, 6) or (2 <= dr <= 4 and 2 <= dc <= 4):
                    set_func(r, c, 1)
                else:
                    set_func(r, c, 0)

    draw_finder(0, 0)
    draw_finder(0, size - 7)
    draw_finder(size - 7, 0)

    # Alignment patterns
    positions = _ALIGNMENT_POSITIONS[version]
    for r_center in positions:
        for c_center in positions:
            if is_func[r_center][c_center]:
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    val = 1 if max(abs(dr), abs(dc)) != 1 else 0
                    set_func(r_center + dr, c_center + dc, val)

    # Timing patterns
    for i in range(8, size - 8):
        bit = 1 if i % 2 == 0 else 0
        if not is_func[6][i]:
            set_func(6, i, bit)
        if not is_func[i][6]:
            set_func(i, 6, bit)

    # Dark module & reserve format info cells
    set_func(size - 8, 8, 1)
    for i in range(9):
        if not is_func[8][i]:
            set_func(8, i, 0)
        if not is_func[i][8]:
            set_func(i, 8, 0)
    for i in range(8):
        if not is_func[8][size - 1 - i]:
            set_func(8, size - 1 - i, 0)
        if not is_func[size - 1 - i][8]:
            set_func(size - 1 - i, 8, 0)

    # Version information (Version >= 7)
    if version >= 7:
        vbits = _version_bits(version)
        for i in range(18):
            bit = (vbits >> i) & 1
            r = i // 3
            c = size - 11 + (i % 3)
            set_func(r, c, bit)
            set_func(c, r, bit)

    return modules, is_func


def _place_codewords(
    modules: list[list[int]], is_func: list[list[bool]], codewords: bytes
) -> None:
    size = len(modules)
    bit_idx = 0
    total_bits = len(codewords) * 8
    col = size - 1
    upward = True
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for r in rows:
            for dc in (0, -1):
                c = col + dc
                if not is_func[r][c]:
                    if bit_idx < total_bits:
                        bit = (codewords[bit_idx >> 3] >> (7 - (bit_idx & 7))) & 1
                        bit_idx += 1
                    else:
                        bit = 0
                    modules[r][c] = bit
        col -= 2
        upward = not upward


def _apply_format(modules: list[list[int]], ec_level: str, mask: int) -> None:
    size = len(modules)
    fbits = _format_bits(ec_level, mask)
    # Top-left copy
    for i in range(6):
        modules[i][8] = (fbits >> i) & 1
    modules[7][8] = (fbits >> 6) & 1
    modules[8][8] = (fbits >> 7) & 1
    modules[8][7] = (fbits >> 8) & 1
    for i in range(9, 15):
        modules[8][14 - i] = (fbits >> i) & 1
    # Split copy
    for i in range(8):
        modules[8][size - 1 - i] = (fbits >> i) & 1
    for i in range(8, 15):
        modules[size - 15 + i][8] = (fbits >> i) & 1


_MASK_FNS = (
    lambda r, c: (r + c) % 2 == 0,
    lambda r, c: r % 2 == 0,
    lambda r, c: c % 3 == 0,
    lambda r, c: (r + c) % 3 == 0,
    lambda r, c: (r // 2 + c // 3) % 2 == 0,
    lambda r, c: ((r * c) % 2) + ((r * c) % 3) == 0,
    lambda r, c: (((r * c) % 2) + ((r * c) % 3)) % 2 == 0,
    lambda r, c: (((r + c) % 2) + ((r * c) % 3)) % 2 == 0,
)


def _penalty(modules: list[list[int]]) -> int:
    size = len(modules)
    score = 0
    dark = 0
    # Rule 1 (runs >= 5) & Rule 3 (1:1:3:1:1 finder-like pattern with 4 light modules)
    for r in range(size):
        row = modules[r]
        run_val = row[0]
        run_len = 1
        bits = row[0]
        dark += run_val
        for c in range(1, size):
            v = row[c]
            dark += v
            bits = ((bits << 1) & 0x7FF) | v
            if c >= 10 and bits in (0b00001011101, 0b10111010000):
                score += 40
            if v == run_val:
                run_len += 1
            else:
                if run_len >= 5:
                    score += run_len - 2
                run_val = v
                run_len = 1
        if run_len >= 5:
            score += run_len - 2

    for c in range(size):
        run_val = modules[0][c]
        run_len = 1
        bits = run_val
        for r in range(1, size):
            v = modules[r][c]
            bits = ((bits << 1) & 0x7FF) | v
            if r >= 10 and bits in (0b00001011101, 0b10111010000):
                score += 40
            if v == run_val:
                run_len += 1
            else:
                if run_len >= 5:
                    score += run_len - 2
                run_val = v
                run_len = 1
        if run_len >= 5:
            score += run_len - 2

    # Rule 2 (2x2 blocks)
    for r in range(size - 1):
        row0 = modules[r]
        row1 = modules[r + 1]
        for c in range(size - 1):
            v = row0[c]
            if v == row0[c + 1] == row1[c] == row1[c + 1]:
                score += 3

    # Rule 4 (dark/light balance)
    total = size * size
    deviation = abs(dark * 20 - total * 10) // total
    score += deviation * 10
    return score


def encode_qr_matrix(text: str) -> list[list[int]]:
    """Encode a UTF-8 string into a square 0/1 QR matrix (1 = dark module)."""
    payload = text.encode("utf-8")
    version, ec_level, spec = _choose_version(len(payload))
    codewords = _encode_data_codewords(payload, version, spec)
    base, is_func = _build_base_matrix(version)
    _place_codewords(base, is_func, codewords)

    size = len(base)
    best_matrix: list[list[int]] | None = None
    best_score = 1 << 30
    for mask_id, mask_fn in enumerate(_MASK_FNS):
        cand = [
            [
                base[r][c] ^ (1 if (not is_func[r][c] and mask_fn(r, c)) else 0)
                for c in range(size)
            ]
            for r in range(size)
        ]
        _apply_format(cand, ec_level, mask_id)
        sc = _penalty(cand)
        if sc < best_score:
            best_score = sc
            best_matrix = cand
    assert best_matrix is not None
    return best_matrix


def render_svg(matrix: list[list[int]], border: int = 4) -> bytes:
    """Render a QR matrix as a compact, razor-sharp SVG."""
    size = len(matrix)
    full = size + border * 2
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {full} {full}" '
        f'shape-rendering="crispEdges" role="img" aria-label="QR Code">',
        f'<rect width="{full}" height="{full}" fill="#ffffff"/>',
        '<path fill="#0b1220" d="',
    ]
    path_cmds: list[str] = []
    for r, row in enumerate(matrix):
        y = r + border
        c = 0
        while c < size:
            if row[c]:
                start = c
                while c < size and row[c]:
                    c += 1
                width = c - start
                path_cmds.append(f"M{start + border},{y}h{width}v1h-{width}z")
            else:
                c += 1
    parts.append("".join(path_cmds))
    parts.append('"/></svg>')
    return "".join(parts).encode("utf-8")


def _png_chunk(tag: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(tag)
    crc = zlib.crc32(data, crc) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)


def render_png(matrix: list[list[int]], scale: int = 8, border: int = 4) -> bytes:
    """Render a QR matrix as a crisp 1-bit grayscale PNG using stdlib only."""
    size = len(matrix)
    full = (size + border * 2) * scale
    row_bytes = (full + 7) // 8
    white_row = b"\x00" + bytes([0xFF] * row_bytes)

    raw = bytearray()
    for _ in range(border * scale):
        raw.extend(white_row)

    for row in matrix:
        buf = bytearray([0xFF] * row_bytes)
        for c, bit in enumerate(row):
            if bit:
                px_start = (c + border) * scale
                for px in range(px_start, px_start + scale):
                    buf[px >> 3] &= ~(0x80 >> (px & 7))
        scanline = b"\x00" + bytes(buf)
        for _ in range(scale):
            raw.extend(scanline)

    for _ in range(border * scale):
        raw.extend(white_row)

    ihdr = struct.pack(">IIBBBBB", full, full, 1, 0, 0, 0, 0)
    compressed = zlib.compress(bytes(raw), level=6)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", compressed)
        + _png_chunk(b"IEND", b"")
    )


class QRCache:
    """Thread-safe bounded LRU cache for dynamically rendered QR codes."""

    def __init__(self, max_entries: int = 128) -> None:
        self.max_entries = max(16, int(max_entries))
        self._lock = threading.Lock()
        self._entries: OrderedDict[tuple[str, str], bytes] = OrderedDict()

    def get_or_render(self, uri: str, fmt: str = "png") -> tuple[bytes, str]:
        normalized = "svg" if fmt == "svg" else "png"
        digest = hashlib.sha256(uri.encode("utf-8")).hexdigest()
        key = (digest, normalized)
        with self._lock:
            cached = self._entries.get(key)
            if cached is not None:
                self._entries.move_to_end(key)
                return cached, digest
        matrix = encode_qr_matrix(uri)
        rendered = render_svg(matrix) if normalized == "svg" else render_png(matrix)
        with self._lock:
            self._entries[key] = rendered
            self._entries.move_to_end(key)
            while len(self._entries) > self.max_entries:
                self._entries.popitem(last=False)
        return rendered, digest


__all__ = ["QRCache", "encode_qr_matrix", "render_png", "render_svg"]
