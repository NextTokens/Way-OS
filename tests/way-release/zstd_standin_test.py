#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host test of tools/py313/compression/zstd.py, the stand-in for Python 3.14's
compression.zstd that a Debian 13 builder guest (Python 3.13) uses over python3-zstandard.

python3-zstandard is built for Debian's Python and not loaded here: a double of the part of its
interface the stand-in uses (ZstdCompressor().compress, ZstdDecompressor().decompressobj() with
decompress, eof and unused_data) is made over this interpreter's own compression.zstd. Then the
stand-in, as tools/release/signatures.py and tools/product-kernel.py drive it, gives what
compression.zstd gives: the same bytes through max_length-bounded calls, eof, needs_input and the
input left after the frame.
On an interpreter without compression.zstd (Debian 13's Python 3.13, tests/way-tools/py313.sh) there
is no 3.14 module to compare with: the stand-in then runs over the real python3-zstandard, as in a
builder guest, and gives the frame's bytes, eof and the input left after it.
"""
import importlib.util
from pathlib import Path
import sys
import types

ROOT = Path(__file__).resolve().parents[2]


def double():
    from compression import zstd as real

    class Object:
        def __init__(self):
            self.inner = real.ZstdDecompressor()

        def decompress(self, data):
            return self.inner.decompress(data)

        @property
        def eof(self):
            return self.inner.eof

        @property
        def unused_data(self):
            return self.inner.unused_data

    module = types.ModuleType('zstandard')
    module.ZstdCompressor = lambda level=3: types.SimpleNamespace(compress=lambda data: real.compress(data))
    module.ZstdDecompressor = lambda: types.SimpleNamespace(decompressobj=Object)
    return module


def drive(make, data, step):
    """As signatures.py reads: bounded calls until eof, fed in chunks."""
    engine, out, fed = make(), [], 0
    while not engine.eof:
        given = b''
        if getattr(engine, 'needs_input', True):
            given = data[fed:fed + 1000]
            fed += len(given)
            if not given:
                break
        out.append(engine.decompress(given, step))
    return b''.join(out), engine.eof, engine.unused_data


def main():
    try:
        from compression import zstd as real  # Python 3.14: the reference
    except ImportError:
        real = None  # Debian 13's Python 3.13: the real python3-zstandard under the stand-in
    if real is not None:
        sys.modules['zstandard'] = double()
    spec = importlib.util.spec_from_file_location('standin', ROOT / 'tools/py313/compression/zstd.py')
    standin = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(standin)
    failures = 0

    def check(label, good, detail=''):
        nonlocal failures
        failures += not good
        print(f"zstd-standin test: {'ok' if good else 'FAIL'} {label}" + ('' if good else f': {detail}'))

    payload = bytes(range(256)) * 4000 + b'tail'
    if real is not None:
        frame = real.compress(payload)
        read_back = real.decompress
    else:
        import zstandard
        frame = zstandard.ZstdCompressor().compress(payload)
        read_back = zstandard.ZstdDecompressor().decompress
    check('compress makes a frame the real module reads back', read_back(standin.compress(payload)) == payload)
    check('decompress reads a whole frame', standin.decompress(frame) == payload)
    for step in (1, 7, 4096, 10 ** 9):
        got = drive(standin.ZstdDecompressor, frame + b'after', step)
        want = drive(real.ZstdDecompressor, frame + b'after', step) if real is not None else (payload, True, b'after')
        check(f'bounded reads of {step} bytes give what compression.zstd gives', got == want and got[0] == payload,
              f'{len(got[0])} {got[1]} {got[2][:8]!r} / {len(want[0])} {want[1]} {want[2][:8]!r}')
    engine = standin.ZstdDecompressor()
    first = engine.decompress(frame, 10)
    check('max_length bounds one call and keeps the rest', len(first) == 10 and not engine.needs_input and not engine.eof)
    print('zstd-standin test: ' + ('PASS' if not failures else f'FAIL ({failures})'))
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
