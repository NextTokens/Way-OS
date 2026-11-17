#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Dense work, simple reference: every layer copies input[0]; final sign differs."""
import pathlib
import struct
import sys
import zlib


def model(path, layers, sign):
    offset = 32 + 32 * len(layers)
    table, body, params = bytearray(), bytearray(), 0
    for index, (n, m) in enumerate(layers):
        table += struct.pack('<IIIIBBHiiI', n, m, offset, offset + n*m*2,
                             16, 0, 0, 0, 0, 0)
        weights = bytearray(n*m*2)
        struct.pack_into('<h', weights, 0, sign if index == len(layers)-1 else 1)
        body += weights + bytes(m*4)
        offset += n*m*2 + m*4
        params += n*m+m
    data = struct.pack('<4sHHIIIIII', b'WAYM', 1, len(layers), offset+4,
                       4, 1, params, 0, 0) + table + body
    assert len(data)+4 <= 16 << 20
    path.write_bytes(data + struct.pack('<I', zlib.crc32(data)))


out = pathlib.Path(sys.argv[1])
model(out/'heavy.waym', [(4, 2800), (2800, 2800), (2800, 1)], 1)
model(out/'replacement.waym', [(4, 1)], -1)
