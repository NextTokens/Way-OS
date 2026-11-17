#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Zero-weight three-layer engine fixture, with enough work to expose a queue."""
import struct
import sys
import zlib

width = 300
layers = [(4, width), (width, width), (width, 1)]
offset = 32 + 32 * len(layers)
table = bytearray()
params = 0
for n, m in layers:
    table += struct.pack('<IIIIBBHiiI', n, m, offset, offset + n*m,
                         8, 0, 0, 0, 0, 0)
    offset += n*m + m*4
    params += n*m + m
header = struct.pack('<4sHHIIIIII', b'WAYM', 1, len(layers), offset + 4,
                     4, 1, params, 0, 0)
data = header + table + bytes(offset - len(header) - len(table))
with open(sys.argv[1], 'wb') as stream:
    stream.write(data)
    stream.write(struct.pack('<I', zlib.crc32(data)))
