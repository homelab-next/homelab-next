# SPDX-License-Identifier: Apache-2.0
"""Reads the code the phone app draws for another phone (ISO/IEC 18004), written against the standard
and not against the app: no square is guessed or corrected, so one wrong square is an error."""

from __future__ import annotations

import re

#: size -> data bytes per block, check bytes per block, blocks, at correction level M
BLOCKS = {1: (16, 10, 1), 2: (28, 16, 1), 3: (44, 26, 1), 4: (32, 18, 2), 5: (43, 24, 2), 6: (27, 16, 4)}  # fmt: skip
#: the fifteen format bits of level M with the masks 0 to 7 (table C.1 of the standard)
FORMATS = [0x5412, 0x5125, 0x5E7C, 0x5B4B, 0x45F9, 0x40CE, 0x4F97, 0x4AA0]
MASKS = [
    lambda i, j: (i + j) % 2 == 0,
    lambda i, j: i % 2 == 0,
    lambda i, j: j % 3 == 0,
    lambda i, j: (i + j) % 3 == 0,
    lambda i, j: (i // 2 + j // 3) % 2 == 0,
    lambda i, j: i * j % 2 + i * j % 3 == 0,
    lambda i, j: (i * j % 2 + i * j % 3) % 2 == 0,
    lambda i, j: ((i + j) % 2 + i * j % 3) % 2 == 0,
]
FINDER = ["1111111", "1000001", "1011101", "1011101", "1011101", "1000001", "1111111"]
ALIGN = ["11111", "10001", "10101", "10001", "11111"]


def times(a: int, b: int) -> int:
    out = 0
    while b:
        out ^= a if b & 1 else 0
        a = a << 1 ^ (0x11D if a & 0x80 else 0)
        b >>= 1
    return out


def grid(path: str) -> list[str]:
    """The lines of the drawing without its light margin of four squares."""
    dark = {(int(y) - 4, int(x) - 4) for x, y in re.findall(r"M(\d+) (\d+)h1v1h-1z", path)}
    assert re.sub(r"M\d+ \d+h1v1h-1z", "", path) == ""
    wide = max(max(at) for at in dark) + 1
    assert min(min(at) for at in dark) == 0 and (wide - 17) % 4 == 0
    return ["".join("01"[(y, x) in dark] for x in range(wide)) for y in range(wide)]


def read(lines: list[str]) -> str:
    wide, size = len(lines), (len(lines) - 17) // 4

    def part(y: int, x: int, high: int, across: int) -> list[str]:
        return [line[x : x + across] for line in lines[y : y + high]]

    for y, x in ((0, 0), (0, wide - 7), (wide - 7, 0)):
        assert part(y, x, 7, 7) == FINDER
    assert {*lines[7][:8], *lines[7][-8:], *lines[-8][:8]} == {"0"}
    assert {line[7] for line in lines[:8] + lines[-8:]} == {"0"} == {line[-8] for line in lines[:8]}
    timing = "".join("10"[n % 2] for n in range(8, wide - 8))
    assert lines[6][8:-8] == timing == "".join(line[6] for line in lines[8:-8])
    assert size == 1 or part(wide - 9, wide - 9, 5, 5) == ALIGN
    assert lines[wide - 8][8] == "1"
    up = [
        *(lines[y][8] for y in (0, 1, 2, 3, 4, 5, 7, 8)),
        *(lines[8][x] for x in (7, 5, 4, 3, 2, 1, 0)),
    ]
    across = [
        *(lines[8][wide - 1 - n] for n in range(8)),
        *(lines[wide - 7 + n][8] for n in range(7)),
    ]
    assert up == across
    mask = MASKS[FORMATS.index(int("".join(reversed(up)), 2))]

    def kept(y: int, x: int) -> bool:
        corner = (y < 9 and (x < 9 or x > wide - 9)) or (y > wide - 9 and x < 9)
        aligned = size > 1 and wide - 10 < y < wide - 4 and wide - 10 < x < wide - 4
        return corner or aligned or 6 in (y, x)

    bits = []
    for n, x in enumerate([*range(wide - 1, 6, -2), 5, 3, 1]):
        for y in range(wide) if n % 2 else range(wide - 1, -1, -1):
            bits += [int(lines[y][at]) ^ mask(y, at) for at in (x, x - 1) if not kept(y, at)]
    words = [int("".join(map(str, bits[n : n + 8])), 2) for n in range(0, len(bits) - 7, 8)]
    data, checks, blocks = BLOCKS[size]
    assert len(words) == (data + checks) * blocks
    text = []
    for b in range(blocks):
        block = words[b : data * blocks : blocks] + words[data * blocks + b :: blocks]
        root = 1
        for _ in range(checks):  # a right block is zero at every root of the check polynomial
            rest = 0
            for word in block:
                rest = times(rest, root) ^ word
            assert rest == 0, "the check bytes are wrong"
            root = times(root, 2)
        text += block[:data]
    stream = "".join(f"{w:08b}" for w in text)
    assert stream[:4] == "0100"
    end = 12 + 8 * int(stream[4:12], 2)
    assert stream[end : end + 4] == "0000"
    pads = [stream[n : n + 8] for n in range(end + 4, len(stream), 8)]
    assert pads == ["11101100", "00010001"] * (len(pads) // 2) + ["11101100"] * (len(pads) % 2)
    return bytes(int(stream[n : n + 8], 2) for n in range(12, end, 8)).decode()
