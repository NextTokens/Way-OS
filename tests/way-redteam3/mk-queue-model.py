#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Three-layer max-magnitude signed-weight fixture for extreme state calls."""
import struct
import sys
import zlib

width = int(sys.argv[2]) if len(sys.argv) > 2 else 2000
assert 1 <= width <= 2000
layers = [(4, width), (width, width), (width, 1)]
offset = 32 + 32 * len(layers)
table = bytearray()
params = 0
for n, m in layers:
    table += struct.pack('<IIIIBBHiiI', n, m, offset, offset + n*m*2,
                         16, 0, 0, 0, 0, 0)
    offset += n*m*2 + m*4
    params += n*m + m
header = struct.pack('<4sHHIIIIII', b'WAYM', 1, len(layers), offset + 4,
                     4, 1, params, 0, 0)
body = bytearray()
for n, m in layers:
    for row in range(m):
        for col in range(n):
            body += struct.pack('<h', 32767 if (row + col) % 2 else -32768)
    body += bytes(m*4)
data = header + table + body
assert len(data) == offset
with open(sys.argv[1], 'wb') as stream:
    stream.write(data)
    stream.write(struct.pack('<I', zlib.crc32(data)))
