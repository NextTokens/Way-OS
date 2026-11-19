#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""A passing product fixture and a deliberately failing test-double fixture."""
import importlib.util
from pathlib import Path
import tempfile

root = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('checker', root / 'image/product_ai_check.py')
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)
scratch = root / 'local/tmp/way-aimode'
scratch.mkdir(parents=True, exist_ok=True)
with tempfile.TemporaryDirectory(dir=scratch) as directory:
    payload = Path(directory)
    (payload / 'ask/bin').mkdir(parents=True)
    (payload / 'guest').mkdir()
    for name in ('wayllm-broker', 'way-askd', 'ai'):
        (payload / 'ask/bin' / name).write_bytes(b'product binary fixture')
    checker.check(payload)
    (payload / 'ask/bin/wayllm-broker').write_bytes(b'test binary [mock] reverse=abc')
    try:
        checker.check(payload)
    except ValueError as error:
        assert 'test double' in str(error), error
    else:
        raise AssertionError('mock-containing image passed')
    (payload / 'ask/bin/wayllm-broker').write_bytes(b'product binary fixture')
    (payload / 'keys').mkdir()
    try:
        checker.check(payload)
    except ValueError as error:
        assert 'credential' in str(error), error
    else:
        raise AssertionError('credential-containing image passed')
print('product AI payload check and failing examples: PASS')
