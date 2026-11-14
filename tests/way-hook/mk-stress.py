# SPDX-License-Identifier: GPL-3.0-or-later
"""A zero-weight 4 -> 4000 -> 4000 -> 1 model for an in-flight unbind."""
import struct
import sys
import zlib

layers = [(4, 4000), (4000, 4000), (4000, 1)]
offset = 32 + 32 * len(layers)
table = bytearray()
params = 0
for width, outputs in layers:
    table += struct.pack("<IIIIBBHiiI", width, outputs, offset,
                         offset + width * outputs, 8, 0, 0, 0, 0, 0)
    offset += width * outputs + outputs * 4
    params += width * outputs + outputs
header = struct.pack("<4sHHIIIIII", b"WAYM", 1, len(layers),
                     offset + 4, 4, 1, params, 0, 0)
data = header + table + bytes(offset - len(header) - len(table))
with open(sys.argv[1], "wb") as stream:
    stream.write(data)
    stream.write(struct.pack("<I", zlib.crc32(data)))
