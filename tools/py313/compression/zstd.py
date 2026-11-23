# SPDX-License-Identifier: GPL-3.0-or-later
"""compression.zstd of Python 3.14, the part this tree's readers use, over python3-zstandard.

compress(data) makes one frame with its content size. ZstdDecompressor().decompress(data,
max_length) returns at most max_length bytes and keeps the rest for the next call, with eof,
needs_input and unused_data as Python 3.14's. Unlike Python 3.14's, each call decompresses the
input it is given whole before it hands out max_length bytes: the readers feed it bounded chunks.
"""
import zstandard


def compress(data, level=None):
    return zstandard.ZstdCompressor(level=3 if level is None else level).compress(bytes(data))


def decompress(data):
    out, stream = [], ZstdDecompressor()
    out.append(stream.decompress(data))
    while not stream.eof and not stream.needs_input:
        out.append(stream.decompress(b''))
    return b''.join(out)


class ZstdDecompressor:
    def __init__(self):
        self._object = zstandard.ZstdDecompressor().decompressobj()
        self._pending = b''

    def decompress(self, data, max_length=-1):
        if data:
            self._pending += self._object.decompress(bytes(data))
        if max_length is None or max_length < 0:
            out, self._pending = self._pending, b''
        else:
            out, self._pending = self._pending[:max_length], self._pending[max_length:]
        return out

    @property
    def eof(self):
        return bool(self._object.eof) and not self._pending

    @property
    def needs_input(self):
        return not self._pending and not self._object.eof

    @property
    def unused_data(self):
        return self._object.unused_data
