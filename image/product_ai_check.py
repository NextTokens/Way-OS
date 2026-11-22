#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Refuse an image payload that contains an answer test double or test credential.

    product_ai_check.py PAYLOAD          the staged payload (image/build.sh, every image build)
    product_ai_check.py --binaries DIR   the Ask programs as built (image/ask-build.sh or
                                         image/guest-build.sh, in the builder guest, before
                                         they are installed)

The preview stack builds the Ask programs in the builder guest from staged sources (ask-src/,
image/ask-build.sh) instead of staging host-built ones in ask/bin. The sources carry the test
double's code (behind TEST_MOCK) and the broker's --ca-file option, and they never enter the
image: the payload disk is not part of it. So in that form the payload check requires that the
guest build is the product one (TEST_MOCK=0) and leaves ask-src/ out of its scan, and the built
programs get the binary rule: here in the guest, and on the built image through
image/packages/check.py, which applies check_binary to every program recorded as built there.
"""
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
ASK = ('wayllm-broker', 'way-askd', 'ai')
# The sources the builder guest compiles (image/build.sh stages them) and the script that
# compiles them: the Ask programs' (ask-src/, image/ask-build.sh) on the earlier base, every
# program's (src/, image/guest-build.sh) on Debian.
SOURCES = {'ask-src': 'ask-build.sh', 'src': 'guest-build.sh'}
# Configuration files of the stack's other units that the payload carries and that configure no
# AI provider: the brand's one configuration (brand/README.md) and the kernel exposure
# settings (docs/interfaces/way-image.md). Exact paths; any other .conf is refused.
NOT_PROVIDER_CONF = {
    'brand/brand.conf': 'the WayLinux brand values (name, palette, addresses)',
    'brand-src/brand.conf': 'the same file, beside the brand sources the Debian builder builds its packages from',
    'guest/99-way-kernel-exposure.conf': 'the kernel exposure sysctl settings',
    'mke2fs.conf': "the image's file system settings (image/mke2fs.conf, the Debian fresh-root builder's mkfs)",
}


def check_binary(name, data: bytes) -> None:
    """One built Ask program: no test double, no test credential."""
    if any(marker in data for marker in CREDENTIAL + TEST_DOUBLE):
        raise ValueError(f'test double or test credential in {name}')


def check_binaries(folder: Path) -> None:
    for name in ASK:
        if not (folder / name).is_file():
            raise ValueError(f'missing product answer binary: {name}')
        check_binary(name, (folder / name).read_bytes())


def check(root: Path) -> None:
    staged = root / 'ask/bin'
    if staged.is_dir():
        for name in ASK:
            if not (staged / name).is_file():
                raise ValueError(f'missing product answer binary: {name}')
    else:
        builds = [root / build for folder, build in SOURCES.items()
                  if (root / folder).is_dir() and (root / build).is_file()]
        if len(builds) != 1 or 'TEST_MOCK=0' not in builds[0].read_text():
            raise ValueError('the Ask programs are neither staged nor built in the guest as the '
                             'product (ask-build.sh or guest-build.sh with TEST_MOCK=0)')
    paths = [path for path in root.rglob('*')
             if not set(SOURCES) & set(path.relative_to(root).parts[:1])]
    if any(path.name == 'keys' or path.suffix in ('.key', '.pem') for path in paths):
        raise ValueError('credential file staged in product image')
    for path in paths:
        if path.is_symlink():
            raise ValueError(f'symlink in product payload: {path.relative_to(root)}')
        if not path.is_file():
            continue
        data = path.read_bytes()
        if any(marker in data for marker in CREDENTIAL) or (
            path.parent != staged and b'--ca-file' in data
        ) or (
            path.parent == staged and
            any(marker in data for marker in TEST_DOUBLE)
        ):
            raise ValueError(f'test double or test credential in {path.relative_to(root)}')
    if any(path.suffix == '.conf' and str(path.relative_to(root)) not in NOT_PROVIDER_CONF
           for path in paths):
        raise ValueError('provider configuration staged in product image')


if __name__ == '__main__':
    arguments = sys.argv[1:]
    try:
        if len(arguments) == 2 and arguments[0] == '--binaries':
            check_binaries(Path(arguments[1]))
            print('way-image: product AI programs check: PASS')
        elif len(arguments) == 1:
            check(Path(arguments[0]))
            print('way-image: product AI payload check: PASS')
        else:
            raise SystemExit('usage: product_ai_check.py PAYLOAD | --binaries DIR')
    except ValueError as error:
        raise SystemExit(f'way-image: refusing AI test artifact: {error}')
