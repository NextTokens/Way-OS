#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host test: the Debian base's purge and pin cover every package the pinned archive offers that
carries a kernel of the distribution, a shim, a MOK manager or an EFI program the distribution
signed, as tools/instance/payloads/boot-packages derived it from the pinned indexes.

The recorded answer (image/debian/boot-packages.txt) and the recorded signers
(tools/distributor-signers.txt) name the indexes they were derived from; both must name the
indexes of tools/instance/debian/archive-pins, so a moved pin fails here until the payload is run
again and its answer recorded. Every recorded name must then be
  - pinned out by a Package glob of image/debian/way-boot.pref (priority -1),
  - purged by image/debian/boot-purge.sh (its kernel or loader pattern),
  - refused in the dpkg database by tools/preview-kernels.py (its package pattern).
A case for each: a name the pin, the purge or the check does not cover is reported, and a
recorded answer of another pin is refused. Nothing is booted and nothing is fetched.
"""
import fnmatch
import importlib.util
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[2]
ANSWER = ROOT / 'image/debian/boot-packages.txt'
SIGNERS = ROOT / 'tools/distributor-signers.txt'
PINS = ROOT / 'tools/instance/debian/archive-pins'
PREF = ROOT / 'image/debian/way-boot.pref'
PURGE = ROOT / 'image/debian/boot-purge.sh'


def pinned_indexes():
    return sorted(line.split(None, 1)[1] for line in PINS.read_text().splitlines()
                  if line.startswith('index '))


def recorded_indexes(text):
    return sorted(line.split(None, 2)[2] for line in text.splitlines() if line.startswith('# index '))


def names(text):
    return [line.split('\t', 1)[0] for line in text.splitlines() if line.strip() and not line.startswith('#')]


def pref_globs(text):
    """The Package globs of the stanzas that pin to priority -1."""
    globs = []
    for stanza in text.split('\n\n'):
        lines = [line for line in stanza.splitlines() if not line.startswith('#')]
        package = [line.split(None, 1)[1] for line in lines if line.startswith('Package:')]
        if package and 'Pin-Priority: -1' in lines and 'Pin: version *' in lines:
            globs += package[0].split()
    return globs


def purge_patterns(text):
    found = dict(re.findall(r"^(kernel_re|loader_re)='([^']+)'$", text, re.M))
    return [re.compile(found[key]) for key in ('kernel_re', 'loader_re')]


def uncovered(answer, pref, purge, kernel_package):
    globs, patterns = pref_globs(pref), purge_patterns(purge)
    missing = []
    for name in names(answer):
        if not any(fnmatch.fnmatchcase(name, glob) for glob in globs):
            missing.append(f'{name}: not pinned by {PREF.name}')
        if not any(pattern.search(name) for pattern in patterns):
            missing.append(f'{name}: not purged by {PURGE.name}')
        if not kernel_package.fullmatch(name):
            missing.append(f'{name}: not refused in dpkg by preview-kernels.py')
    return missing


def main():
    spec = importlib.util.spec_from_file_location('preview_kernels', ROOT / 'tools/preview-kernels.py')
    kernels = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(kernels)
    answer, signers = ANSWER.read_text(), SIGNERS.read_text()
    pref, purge = PREF.read_text(), PURGE.read_text()
    failures = []

    def check(label, good, detail=''):
        print(f"boot-packages test: {'ok' if good else 'FAIL'} {label}" + ('' if good else f': {detail}'))
        if not good:
            failures.append(label)

    pins = pinned_indexes()
    check('the recorded answer was derived from the pinned indexes',
          bool(pins) and recorded_indexes(answer) == pins, recorded_indexes(answer))
    check('the recorded signers were derived from the pinned indexes',
          set(pins) <= set(recorded_indexes(signers)), recorded_indexes(signers))
    listed = names(answer)
    check('the answer names a kernel, a shim and a signed loader',
          any(name.startswith('linux-image-') for name in listed) and 'shim-signed' in listed and
          'grub-efi-amd64-signed' in listed, listed[:5])
    missing = uncovered(answer, pref, purge, kernels.KERNEL_PACKAGE)
    check('every recorded name is pinned out, purged and refused', not missing, missing)
    check('the signers load', bool(kernels.load_signers(SIGNERS)))
    # Controls: each rule's absence is seen.
    control = answer + 'way-fixture-loader-x\tsigned-efi\tway-fixture\n'
    found = uncovered(control, pref, purge, kernels.KERNEL_PACKAGE)
    check('a name nothing covers is reported three times', len(found) == 3 and
          all(item.startswith('way-fixture-loader-x:') for item in found), found)
    narrow = pref.replace(' systemd-boot-efi-amd64-signed', '')
    found = uncovered(answer, narrow, purge, kernels.KERNEL_PACKAGE)
    check('a pin without a recorded name is reported', found == [
        f'systemd-boot-efi-amd64-signed: not pinned by {PREF.name}'], found)
    narrow = purge.replace('|systemd-boot-efi-amd64-signed', '')
    found = uncovered(answer, pref, narrow, kernels.KERNEL_PACKAGE)
    check('a purge without a recorded name is reported', found == [
        f'systemd-boot-efi-amd64-signed: not purged by {PURGE.name}'], found)
    moved = answer.replace(pins[0].split()[-1], '0' * 64)
    check('an answer of another pin is refused', recorded_indexes(moved) != pins)
    print('boot-packages test: ' + ('PASS' if not failures else f'FAIL ({len(failures)})'))
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
