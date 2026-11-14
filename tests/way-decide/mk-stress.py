#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Test fixture only: zero-weight, wide three-layer model with a 4 -> 1 ABI.
import struct
import sys
import zlib
layers = [(4, 3000), (3000, 3000), (3000, 1)]
offset = 32 + 32 * len(layers)
table = bytearray()
params = 0
for n, m in layers:
    table += struct.pack('<IIIIBBHiiI', n, m, offset, offset + n*m, 8, 0, 0, 0, 0, 0)
    offset += n*m + m*4
    params += n*m + m
header = struct.pack('<4sHHIIIIII', b'WAYM', 1, len(layers), offset+4, 4, 1, params, 0, 0)
data = header + table + bytes(offset-len(header)-len(table))
with open(sys.argv[1], 'wb') as stream:
    stream.write(data)
    stream.write(struct.pack('<I', zlib.crc32(data)))
