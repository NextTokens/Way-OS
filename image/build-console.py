#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Require the package-step console proof before accepting a builder disk."""
from collections import Counter
from pathlib import Path
import re
import sys


# One list of the lines an honest build must print for each mode. The recheck record adds every
# call made by the guest, including repeated calls and conditional boot-purge calls.
REQUIRED_LINES = (
    (('ubuntu', 'debian'), 'WAY-PACKAGES apparmor sync:', 1),
    (('ubuntu', 'debian', 'debian-fresh', 'debian-secureboot'), 'WAY-PACKAGES apparmor enforce:', 1),
    (('ubuntu', 'debian', 'debian-fresh', 'debian-secureboot'), 'WAY-PACKAGES apparmor seal-enforce:', 1),
    (('ubuntu', 'debian', 'debian-fresh', 'debian-secureboot'), 'WAY-PACKAGES apparmor seal:', 1),
    (('debian',), 'WAY-ARCHIVE recheck boot-purge:', 1),
    (('debian',), 'WAY-ARCHIVE recheck boot-purge-policy:', 1),
    (('debian',), 'WAY-ARCHIVE recheck boot-purge-install-plan:', 1),
    (('debian',), 'WAY-ARCHIVE recheck boot-purge-upgrade-plan:', 1),
    (('debian-fresh', 'debian-secureboot'), 'WAY-ARCHIVE recheck builder-tools:', 1),
    (('debian-fresh', 'debian-secureboot'), 'WAY-ARCHIVE recheck brand-build:', 1),
    (('debian-fresh', 'debian-secureboot'), 'WAY-ARCHIVE recheck bootstrap:', 1),
    (('debian-fresh', 'debian-secureboot'), 'WAY-ARCHIVE recheck brand-install:', 1),
    (('debian-fresh', 'debian-secureboot'), 'WAY-ARCHIVE recheck enforce:', 1),
    (('debian',), 'WAY-ARCHIVE recheck apt-get:', 4),
    (('debian-fresh', 'debian-secureboot'), 'WAY-ARCHIVE recheck apt-get:', 2),
    (('debian',), 'WAY-ARCHIVE recheck apt-get-check:', 2),
    (('debian-fresh', 'debian-secureboot'), 'WAY-ARCHIVE recheck apt-get-check:', 2),
    (('debian',), 'WAY-ARCHIVE recheck versions:', 2),
    (('debian-fresh', 'debian-secureboot'), 'WAY-ARCHIVE recheck versions:', 2),
    (('debian',), 'WAY-ARCHIVE recheck seal:', 1),
    (('debian-fresh', 'debian-secureboot'), 'WAY-ARCHIVE recheck seal:', 2),
    # The shipped qcow2, written in the guest with the pinned qemu-utils (tools/guest-qemu-img.sh).
    (('debian-fresh', 'debian-secureboot'), 'WAY-QCOW2 qemu-utils in the guest:', 1),
    (('debian-fresh', 'debian-secureboot'), 'WAY-QCOW2 shipped qcow2 made in the guest: way-image.qcow2 ', 1),
    # The Secure Boot image on the fresh root (image/secureboot/debian-loader.sh): the recheck before
    # its one package transaction, and its boot chain made and signed in the guest: the tools and
    # their versions, three signatures (the kernel, systemd-boot, the UKI), the UKI, the firmware.
    (('debian-secureboot',), 'WAY-ARCHIVE recheck secureboot-tools:', 1),
    (('debian-secureboot',), 'WAY-SECUREBOOT tools in the guest:', 1),
    (('debian-secureboot',), 'WAY-SECUREBOOT signed in the guest:', 3),
    (('debian-secureboot',), 'WAY-SECUREBOOT UKI assembled in the guest:', 1),
    (('debian-secureboot',), 'WAY-SECUREBOOT firmware made in the guest:', 1),
    (('debian-secureboot',), 'WAY-SECUREBOOT boot chain made and signed in the guest', 1),
    # The agentic image on the fresh root (services/agentic/image.sh; image/debian/builder.sh
    # agentic): its two programs in the guest build's record, its package installed in the root.
    (('debian-agentic',), 'WAY-AGENTIC payload verified:', 1),
    (('debian-agentic',), 'WAY-AGENTIC programs built in the guest:', 1),
    (('debian-agentic',), 'WAY-AGENTIC image package installed', 1),
)
# A mode that requires every line of another mode as well as its own: the agentic image is the
# fresh root's standard image with one package more.
INHERITS = {'debian-agentic': 'debian-fresh'}
MODES = ('ubuntu', 'debian', 'debian-fresh', 'debian-secureboot', 'debian-agentic')


def required(base):
    """The (prefix, minimum) pairs a console of this mode must hold."""
    return [(prefix, minimum) for modes, prefix, minimum in REQUIRED_LINES
            if base in modes or INHERITS.get(base) in modes]


def fail(message):
    raise SystemExit('way-image: required console line missing or invalid: ' + message)


def newline_lines(path, *, errors=None):
    with path.open('r', errors=errors, newline='') as stream:
        return stream.read().split('\n')


def check(base, console, record):
    if base not in MODES:
        fail('unknown base')
    lines = newline_lines(console, errors='replace')
    for prefix, minimum in required(base):
        if sum(line.startswith(prefix) for line in lines) < minimum:
            fail(prefix)
    count = 0
    if base != 'ubuntu':
        if not record.is_file() or record.is_symlink():
            fail('the Debian recheck record')
        recorded = newline_lines(record)
        if recorded[-1] == '':
            recorded.pop()
        if not recorded:
            fail('the Debian recheck record is empty')
        for line, needed in Counter(recorded).items():
            if not re.fullmatch(r'WAY-ARCHIVE recheck [a-z0-9-]+: .+', line):
                fail('an invalid Debian recheck record line')
            if lines.count(line) < needed:
                fail(line)
            count += needed
    print(f'way-image: required console lines PASS (base={base}, rechecks={count})')


if __name__ == '__main__':
    if len(sys.argv) != 4:
        fail('usage: build-console.py BASE CONSOLE RECHECK-RECORD')
    check(sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3]))
