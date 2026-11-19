#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Refuse an image payload that contains an answer test double or test credential."""
from pathlib import Path
import sys

TEST_DOUBLE = (
    b'[mock] reverse=', b'provider_mock', b'--default mock', b'AI MOCK',
)
CREDENTIAL = (
    b'way-ask-test-ca', b'way-ai-test-ca', b'https://localhost:',
    b'https://127.0.0.1:', b'key_name = fixture', b'Bearer fixture',
    b'WAY_AI_SETUP_TEST_ROOT',
)


def check(root: Path) -> None:
    for name in ('wayllm-broker', 'way-askd', 'ai'):
        if not (root / 'ask/bin' / name).is_file():
            raise ValueError(f'missing product answer binary: {name}')
    if any(path.name == 'keys' or path.suffix in ('.key', '.pem')
           for path in root.rglob('*')):
        raise ValueError('credential file staged in product image')
    for path in root.rglob('*'):
        if path.is_symlink():
            raise ValueError(f'symlink in product payload: {path.relative_to(root)}')
        if not path.is_file():
            continue
        data = path.read_bytes()
        if any(marker in data for marker in CREDENTIAL) or (
            path.parent != root / 'ask/bin' and b'--ca-file' in data
        ) or (
            path.parent == root / 'ask/bin' and
            any(marker in data for marker in TEST_DOUBLE)
        ):
            raise ValueError(f'test double or test credential in {path.relative_to(root)}')
    if any(root.rglob('*.conf')):
        raise ValueError('provider configuration staged in product image')


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit('usage: product_ai_check.py PAYLOAD')
    try:
        check(Path(sys.argv[1]))
    except ValueError as error:
        raise SystemExit(f'way-image: refusing AI test artifact: {error}')
    print('way-image: product AI payload check: PASS')
