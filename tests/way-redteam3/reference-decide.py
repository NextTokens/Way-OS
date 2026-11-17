#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Independent integer reference from the actual model bytes staged for QEMU."""
from pathlib import Path
import struct
import sys
import zlib

EXTREME = (2**31 - 1, -(2**31), -1, 0)

data = Path(sys.argv[1]).read_bytes()
magic, version, count, length, inputs, outputs, params, flags, reserved = struct.unpack_from(
    '<4sHHIIIIII', data)
assert (magic, version, count, inputs, outputs, flags, reserved) == (
    b'WAYM', 1, 3, 4, 1, 0, 0)
assert length == len(data) and zlib.crc32(data[:-4]) == struct.unpack_from('<I', data, len(data)-4)[0]
layers = []
for layer in range(count):
    n, m, weight_at, bias_at, bits, shift, options, lo, hi, spare = struct.unpack_from(
        '<IIIIBBHiiI', data, 32 + 32*layer)
    assert bits == 16 and shift == options == spare == 0
    assert weight_at + n*m*2 == bias_at and bias_at + m*4 <= len(data)-4
    weights = struct.unpack_from(f'<{n*m}h', data, weight_at)
    biases = struct.unpack_from(f'<{m}i', data, bias_at)
    layers.append((n, m, weights, biases))
assert [n for n, _, _, _ in layers] == [4, 2000, 2000]
assert [m for _, m, _, _ in layers] == [2000, 2000, 1]
assert params == sum(n*m + m for n, m, _, _ in layers)


def score(row):
    values = row
    peak = 0
    for layer, (width_in, width_out, weights, biases) in enumerate(layers):
        assert len(values) == width_in
        out = []
        for j in range(width_out):
            acc = sum(weights[j*width_in + i] * x
                      for i, x in enumerate(values)) + biases[j]
            peak = max(peak, abs(acc))
            if layer < len(layers) - 1:
                acc = max(-(2**31), min(2**31 - 1, acc))
            out.append(acc)
        values = out
    return values[0], peak


def confidence(left, right):
    assert left != right
    denominator = max(abs(left) + abs(right), 1)
    gap = abs(left - right)
    shift = max(denominator.bit_length() - 48, 0)
    return min(((gap >> shift) * 65535) // (denominator >> shift), 65535)


with open(sys.argv[2], 'w', encoding='ascii') as stream:
    for pass_no in range(8):
        results = [score([EXTREME[(pattern + col + pass_no) % 4]
                          for col in range(4)]) for pattern in (0, 1)]
        (left, peak_left), (right, peak_right) = results
        assert left != right, 'reference tie would abstain'
        assert max(peak_left, peak_right) < 2**62
        print(pass_no, int(right > left), confidence(left, right), left, right,
              max(peak_left, peak_right), file=stream)
    for near, delta in enumerate((1, -1)):
        (left, peak_left) = score([1000, 1000, 0, 0])
        (right, peak_right) = score([1000 + delta, 1000 + delta, 0, 0])
        assert left != right and 0 < confidence(left, right) < 100
        print('near', near, int(right > left), confidence(left, right),
              left, right, max(peak_left, peak_right), file=stream)
