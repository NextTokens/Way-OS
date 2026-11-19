#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Real product binaries pass; a real test-double broker fails the image gate."""
import importlib.util
from pathlib import Path
import shutil
import subprocess
import tempfile

root = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('checker', root / 'image/product_ai_check.py')
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)
scratch = root / 'local/tmp/way-aimode'
scratch.mkdir(parents=True, exist_ok=True)
with tempfile.TemporaryDirectory(dir=scratch) as directory:
    work = Path(directory)
    payload = work / 'payload'
    output = work / 'build'
    (payload / 'ask/bin').mkdir(parents=True)
    (payload / 'guest').mkdir()
    def build(mock):
        subprocess.run(['make', '-C', str(root / 'services'), '-f', 'broker/Makefile',
                        'way-ask', f'OUT_ROOT={output}', f'TEST_MOCK={int(mock)}',
                        'EXTRA_CFLAGS=-Werror'], check=True, stdout=subprocess.DEVNULL)
        return output / ('plain' if mock else 'product') / 'bin'
    product = build(False)
    for name in ('wayllm-broker', 'way-askd', 'ai'):
        shutil.copy2(product / name, payload / 'ask/bin' / name)
    checker.check(payload)
    mock = build(True)
    shutil.copy2(mock / 'wayllm-broker', payload / 'ask/bin/wayllm-broker')
    try:
        checker.check(payload)
    except ValueError as error:
        assert 'test double' in str(error), error
    else:
        raise AssertionError('mock-containing image passed')
    shutil.copy2(product / 'wayllm-broker', payload / 'ask/bin/wayllm-broker')
    (payload / 'keys').mkdir()
    try:
        checker.check(payload)
    except ValueError as error:
        assert 'credential' in str(error), error
    else:
        raise AssertionError('credential-containing image passed')
    (payload / 'keys').rmdir()
    fixture = payload / 'guest/test-fixture'
    for marker in (b'way-ai-test-ca', b'--ca-file', b'WAY_AI_SETUP_TEST_ROOT'):
        fixture.write_bytes(marker)
        try:
            checker.check(payload)
        except ValueError as error:
            assert 'test credential' in str(error), error
        else:
            raise AssertionError(f'test artifact marker passed: {marker!r}')
    fixture.unlink()
print('product AI payload check and failing examples: PASS')
