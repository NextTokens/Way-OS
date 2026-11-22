#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host test: the Debian base's purge, pin and image check deny every package of the recorded
answer of the pinned archive, and the recorded answer and signer list are the derivation's
output whole (tools/instance/payloads/boot-packages, derive.py).

The rules it holds, each with a control that must fail:
  - WHOLE. image/debian/boot-packages.txt and tools/distributor-signers.txt each end with the
    derivation's closing line `# end rows=<n> sha256=<digest>`: n rows, and the SHA-256 of every
    byte before that line. A deleted, added or changed row, a deleted signer and a cut-off file
    change one or both and fail here.
  - PINNED. Both name the indexes of tools/instance/debian/archive-pins: a moved pin fails until
    the payload is run again and its output recorded.
  - SCOPE. The answer's header names what was read: the suites, the component and the
    architectures. They must be what the image's package sources name: the suites and
    components of tools/instance/debian/image.env, from which image/packages/debian/debian.py
    writes the image's sources, and amd64 with all, no foreign architecture in the guest and no
    tracked file of the image or the instance that adds one. A component, a suite or an
    architecture added later fails until the derivation is run again.
  - DENIED. Every row's class is one the derivation gives (kernel, mok-manager, shim, signed-efi,
    signed-source, unexamined), and every row, whatever its class, is pinned out by
    image/debian/way-boot.pref (priority -1), purged by image/debian/boot-purge.sh and refused in
    the dpkg database by tools/preview-kernels.py. An unexamined package is denied as a
    distribution's boot package is.
  - SIGNERS. Every signer line is well formed and loaded by tools/preview-kernels.py.
  - READER. The answer names the SHA-256 of the reader of signed programs it was derived with
    (tools/release/signatures.py, the image check's too, staged beside derive.py by
    tools/boot-packages.sh); it must be the tracked file's: a changed reader fails until the
    payload is run again.
Nothing is booted and nothing is fetched.
"""
import fnmatch
import hashlib
import importlib.util
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
ANSWER = ROOT / 'image/debian/boot-packages.txt'
SIGNERS = ROOT / 'tools/distributor-signers.txt'
PINS = ROOT / 'tools/instance/debian/archive-pins'
ENV = ROOT / 'tools/instance/debian/image.env'
SOURCES = ROOT / 'image/packages/debian/debian.py'
PREF = ROOT / 'image/debian/way-boot.pref'
PURGE = ROOT / 'image/debian/boot-purge.sh'
CLASSES = {'kernel', 'mok-manager', 'shim', 'signed-efi', 'signed-source', 'unexamined'}
CLOSING = re.compile(r'# end rows=([0-9]+) sha256=([0-9a-f]{64})')


def whole(text, label):
    """Faults of a file that is not the derivation's output whole."""
    lines = text.split('\n')
    if text.endswith('\n'):
        lines = lines[:-1]
    if not lines or not CLOSING.fullmatch(lines[-1]) or not text.endswith('\n'):
        return [f'{label}: no closing line (a file cut off, or one not written by the derivation)']
    rows, digest = CLOSING.fullmatch(lines[-1]).groups()
    body = text[:len(text) - len(lines[-1]) - 1]
    faults = []
    counted = sum(1 for line in lines[:-1] if line and not line.startswith('#'))
    if int(rows) != counted:
        faults.append(f'{label}: {counted} rows, the closing line says {rows}')
    if hashlib.sha256(body.encode()).hexdigest() != digest:
        faults.append(f'{label}: the body is not the one the closing line was written for')
    return faults


def reader(answer):
    """Faults when the answer was derived with another reader of signed programs than the
    tracked one (tools/release/signatures.py, staged by tools/boot-packages.sh beside derive.py)."""
    tracked = hashlib.sha256((ROOT / 'tools/release/signatures.py').read_bytes()).hexdigest()
    recorded = header(answer, 'reader')
    if recorded != f'signatures.py sha256={tracked}':
        return [f'the answer was derived with the reader {recorded!r}, the tracked one is sha256={tracked}']
    return []


def pinned_indexes():
    return sorted(line.split(None, 1)[1] for line in PINS.read_text().splitlines()
                  if line.startswith('index '))


def recorded_indexes(text):
    return sorted(line.split(None, 2)[2] for line in text.splitlines() if line.startswith('# index '))


def header(text, key):
    found = [line[len(key) + 3:] for line in text.splitlines() if line.startswith(f'# {key} ')]
    return found[0] if len(found) == 1 else None


def environment():
    values = {}
    for line in ENV.read_text().splitlines():
        match = re.fullmatch(r'(WL_[A-Z_]+)="([^"]*)"', line)
        if match:
            values[match[1]] = match[2]
    return values


def scope(answer):
    """Faults of an answer whose header does not name what the image's sources name."""
    values, faults = environment(), []
    suites = ' '.join(sorted((values['WL_ARCHIVE_SUITES'] + ' ' + values['WL_ARCHIVE_SECURITY_SUITES']).split()))
    if header(answer, 'suites') != suites:
        faults.append(f'suites read {header(answer, "suites")!r}, the image\'s sources name {suites!r}')
    if header(answer, 'components') != values['WL_ARCHIVE_COMPONENTS']:
        faults.append(f'components read {header(answer, "components")!r}, the image\'s sources name '
                      f'{values["WL_ARCHIVE_COMPONENTS"]!r}')
    if header(answer, 'architectures') != 'amd64 all' or header(answer, 'dpkg') != 'native amd64 foreign none':
        faults.append(f'architectures read {header(answer, "architectures")!r} with dpkg '
                      f'{header(answer, "dpkg")!r}; the image has amd64 and all, no foreign one')
    return faults


def image_sources():
    """Faults where the image's sources would name more than image.env does."""
    faults = []
    text = SOURCES.read_text()
    for needle in ("values['WL_ARCHIVE_SUITES']", "values['WL_ARCHIVE_SECURITY_SUITES']",
                   'Components: {values["WL_ARCHIVE_COMPONENTS"]}'):
        if needle not in text:
            faults.append(f'{SOURCES.name} no longer writes the image\'s sources from {needle}')
    added = subprocess.run(['git', '-C', str(ROOT), 'grep', '-l', '-E', r'add-architecture|^\s*Architectures:',
                            '--', 'image', 'tools/instance'], capture_output=True, text=True).stdout.split()
    if added:
        faults.append(f'a tracked file adds an architecture: {added}')
    return faults


def rows(text):
    return [line.split('\t') for line in text.splitlines() if line.strip() and not line.startswith('#')]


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


def denied(answer, pref, purge, kernel_package):
    """Faults of a row whose class is unknown or that the pin, the purge or the check lets by."""
    globs, patterns, faults = pref_globs(pref), purge_patterns(purge), []
    for row in rows(answer):
        if len(row) != 3 or not row[1]:
            faults.append(f'{row}: not a row of name, classes, source')
            continue
        name, classes = row[0], row[1].split(',')
        unknown = sorted(set(classes) - CLASSES)
        if unknown:
            faults.append(f'{name}: class {",".join(unknown)} is none the derivation gives')
        if not any(fnmatch.fnmatchcase(name, glob) for glob in globs):
            faults.append(f'{name} ({row[1]}): not pinned by {PREF.name}')
        if not any(pattern.search(name) for pattern in patterns):
            faults.append(f'{name} ({row[1]}): not purged by {PURGE.name}')
        if not kernel_package.fullmatch(name):
            faults.append(f'{name} ({row[1]}): not refused in dpkg by preview-kernels.py')
    return faults


def signer_faults(text, load):
    faults = []
    for row in rows(text):
        line = ' '.join(row)
        if not re.fullmatch(r'[0-9a-f]{40}([0-9a-f]{24})? [0-9a-f]{64} \S.*', line):
            faults.append(f'not a signer line: {line[:60]}')
    try:
        loaded = load(SIGNERS)
    except ValueError as error:
        return faults + [str(error)]
    missing = [row[0] for row in rows(text) if bytes.fromhex(row[0].split()[0]) not in loaded]
    if missing:
        faults.append(f'signers preview-kernels.py does not load: {missing}')
    return faults


def main():
    spec = importlib.util.spec_from_file_location('preview_kernels', ROOT / 'tools/preview-kernels.py')
    kernels = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(kernels)
    answer, signers = ANSWER.read_text(), SIGNERS.read_text()
    pref, purge = PREF.read_text(), PURGE.read_text()
    failures = []

    def check(label, faults):
        print(f"boot-packages test: {'ok' if not faults else 'FAIL'} {label}" + ('' if not faults else f': {faults[:6]}'))
        if faults:
            failures.append(label)

    def control(label, faults):
        """A control: the faults it must show."""
        check(f'control: {label} is refused', [] if faults else ['the change was not seen'])

    pins = pinned_indexes()
    check('the answer is the derivation\'s output whole', whole(answer, ANSWER.name))
    check('the signer list is the derivation\'s output whole', whole(signers, SIGNERS.name))
    check('both were derived from the pinned indexes', [] if pins and recorded_indexes(answer) == pins ==
          recorded_indexes(signers) else [recorded_indexes(answer), recorded_indexes(signers)])
    check('the answer read what the image\'s sources name', scope(answer) + image_sources())
    check('the answer was derived with the tracked reader of signed programs', reader(answer))
    listed = [row[0] for row in rows(answer)]
    check('the answer names a kernel, a shim and a signed loader', [] if any(
        name.startswith('linux-image-') for name in listed) and 'shim-signed' in listed and
        'grub-efi-amd64-signed' in listed else [listed[:5]])
    check('every row of every class is pinned out, purged and refused', denied(answer, pref, purge,
                                                                             kernels.KERNEL_PACKAGE))
    check('every signer is well formed and loaded by the image check', signer_faults(signers, kernels.load_signers))
    # Controls, each on a copy of the text.
    first = next(line for line in answer.splitlines() if line.startswith('linux-image-'))
    control('a deleted row', whole(answer.replace(first + '\n', '', 1), ANSWER.name))
    signed = next(line for line in answer.splitlines() if line.startswith('systemd-boot-efi-amd64-signed\t'))
    changed = answer.replace(signed, signed.split('\t')[0] + '\tunsigned\t' + signed.split('\t')[2], 1)
    control('a changed class (digest)', whole(changed, ANSWER.name))
    control('a changed class (class)', denied(changed, pref, purge, kernels.KERNEL_PACKAGE))
    signer = next(line for line in signers.splitlines() if line and not line.startswith('#'))
    control('a deleted signer', whole(signers.replace(signer + '\n', '', 1), SIGNERS.name))
    control('a cut-off file', whole(answer[:len(answer) // 2], ANSWER.name))
    added = answer.replace('\n# end ', '\nway-fixture-loader\tsigned-efi\tway-fixture\n# end ', 1)
    control('an added row (digest)', whole(added, ANSWER.name))
    control('an added row (denied)', denied(added, pref, purge, kernels.KERNEL_PACKAGE))
    control('an unexamined row nothing denies', denied(
        answer + 'way-fixture-unknown\tunexamined\tway-fixture\n', pref, purge, kernels.KERNEL_PACKAGE))
    control('a pin without a recorded name', denied(answer, pref.replace(' systemd-boot-efi-amd64-signed', ''),
                                                    purge, kernels.KERNEL_PACKAGE))
    control('a purge without a recorded name', denied(answer, pref, purge.replace('|systemd-boot-efi-amd64-signed', ''),
                                                      kernels.KERNEL_PACKAGE))
    control('an answer of another pin', [] if recorded_indexes(
        answer.replace(pins[0].split()[-1], '0' * 64)) == pins else ['moved'])
    control('a component added to the sources', scope(answer.replace('# components main\n', '# components main contrib\n')))
    control('an answer derived with another reader', reader(answer.replace('# reader signatures.py sha256=',
                                                                            '# reader signatures.py sha256=0', 1)))
    control('an architecture read beyond amd64 and all', scope(answer.replace('# architectures amd64 all', '# architectures amd64 all i386')))
    print('boot-packages test: ' + ('PASS' if not failures else f'FAIL ({len(failures)})'))
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
