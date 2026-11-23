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
    # The preview stack's form: the payload carries the Ask sources and the guest builds them.
    stack = work / 'stack'
    (stack / 'src/services/broker').mkdir(parents=True)
    (stack / 'guest').mkdir()
    (stack / 'brand').mkdir()
    (stack / 'src/services/broker/provider_mock.c').write_bytes(b'"[mock] reverse=" --ca-file')
    (stack / 'src/product_ai_check.py').write_bytes((root / 'image/product_ai_check.py').read_bytes())
    build_script = stack / 'guest-build.sh'
    build_script.write_text('make -f broker/Makefile TEST_MOCK=0\n')
    (stack / 'brand/brand.conf').write_text('NAME="WayLinux"\n')
    (stack / 'guest/99-way-kernel-exposure.conf').write_text('kernel.kptr_restrict = 2\n')
    checker.check(stack)
    for name, change, expected in (
            ('a guest build with the test double', lambda: build_script.write_text('make\n'),
             'neither staged nor built'),
            ('another configuration file', lambda: (stack / 'guest/providers.conf').write_text('x\n'),
             'provider configuration'),
            ('a test credential outside the sources', lambda: (stack / 'guest/x').write_bytes(b'way-ai-test-ca'),
             'test credential')):
        saved = {p: p.read_bytes() for p in stack.rglob('*') if p.is_file()}
        change()
        try:
            checker.check(stack)
        except ValueError as error:
            assert expected in str(error), (name, error)
        else:
            raise AssertionError(f'stack payload passed with {name}')
        for p in [p for p in stack.rglob('*') if p.is_file() and p not in saved]:
            p.unlink()
        for p, data in saved.items():
            p.write_bytes(data)
    checker.check(stack)
    # The earlier base's Ask-only guest build (ask-src/, ask-build.sh) is not a guest build any more.
    earlier = work / 'earlier-stack'
    shutil.copytree(stack / 'guest', earlier / 'guest')
    shutil.copytree(stack / 'brand', earlier / 'brand')
    shutil.copytree(stack / 'src', earlier / 'ask-src')
    (earlier / 'ask-build.sh').write_text('make -f broker/Makefile TEST_MOCK=0\n')
    try:
        checker.check(earlier)
    except ValueError as error:
        assert 'neither staged nor built' in str(error), error
    else:
        raise AssertionError('the earlier base\'s Ask-only guest build passed')
    # The binary rule, used in the guest (guest-build.sh) and on the built image (check.py).
    checker.check_binaries(product)
    try:
        checker.check_binaries(mock)
    except ValueError as error:
        assert 'test double' in str(error), error
    else:
        raise AssertionError('mock-containing programs passed the binary rule')
print('product AI payload check and failing examples: PASS')
