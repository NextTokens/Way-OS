#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host test: on Debian the release steps that sign or finalise run in the builder guest.

Owner decision 10: no signing or finalising step on the development machine. A text check over the
tracked release scripts:
  - tools/release/build-test-image.sh (the Debian base's alone) runs tools/release/guest-release-run.sh and
    names no host signer, variable store tool, re-signing step or the earlier scratch's tools;
  - tools/release/guest-release-run.sh (the host side) runs none of them either: it stages,
    checks and copies;
  - tools/release/build-kernel.sh's guest branch makes no gate record on this machine, and on
    Debian build-test-image.sh makes the guest kernel build the default and refuses a host one
    before it builds the kernel;
  - on Debian tools/release/common.sh puts no earlier scratch's libraries on PYTHONPATH;
  - tools/release/guest-release.sh (the guest side) refuses outside the builder guest, mounts a
    tmpfs for the keys before it copies them, signs there, and removes the keys and unmounts
    the tmpfs before it writes the results.
The checks are shown to find a host step put back.
"""
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
HOST_SIGNING = re.compile(r'\b(sbsign|sbattach|virt-fw-vars|resign-image\.py|sign-efi|manifest-create|record-guest-modules|'
                          r'embed-kernel|sbat-set)\b|tools/usr/(bin|lib)')


def code(text):
    """The text's command lines: comments and echo/printf messages left out."""
    lines = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith('#') or re.match(r"(echo|printf|fail) ", stripped):
            continue
        lines.append(line)
    return '\n'.join(lines)


def debian_branch(text):
    """The release image's steps: the whole builder, Debian's alone (the earlier base's branch has
    left the tree)."""
    if re.search(r'^if \[ "\$DIST" = ', text, re.M):
        raise SystemExit('guest-release test: build-test-image.sh branches on the base again')
    return text


def guest_branch(text):
    start = text.index('if [ "$WL_KERNEL_BUILDER" = guest ]; then')
    return text[start:text.index('\nfi\n', start)]


def faults(image, runner, kernel, guest):
    found = []
    branch = code(debian_branch(image))
    if 'tools/release/guest-release-run.sh' not in branch:
        found.append('build-test-image.sh does not run the release guest step')
    for name, text in (('build-test-image.sh (Debian branch)', branch), ('guest-release-run.sh', code(runner)),
                       ('build-kernel.sh (guest branch)', code(guest_branch(kernel)))):
        hit = HOST_SIGNING.search(text)
        if hit:
            found.append(f'{name}: a host signing or finalising step: {hit[0]}')
    g = code(guest)
    if 'refusing to run outside the builder guest' not in guest:
        found.append('guest-release.sh: no refusal outside the builder guest')
    try:
        mount, copy = g.index('mount -t tmpfs'), g.index('cp -a "$here/release/." "$keys/"')
        sign, removed = g.index('resign-image.py'), g.index('umount "$keys" || fail')
        results = g.index('out=$WAY_RESULTS/release')
        if not mount < copy < sign < removed < results:
            found.append('guest-release.sh: the keys are not on their tmpfs from before the copy until before the results')
    except ValueError as error:
        found.append(f'guest-release.sh: a step is missing ({error})')
    return found


def main():
    failures = 0

    def check(label, good, detail=''):
        nonlocal failures
        failures += not good
        print(f"guest-release test: {'ok' if good else 'FAIL'} {label}" + ('' if good else f': {detail}'))

    texts = [(ROOT / p).read_text() for p in ('tools/release/build-test-image.sh', 'tools/release/guest-release-run.sh',
                                               'tools/release/build-kernel.sh', 'tools/release/guest-release.sh')]
    found = faults(*texts)
    check('no signing or finalising step on this machine on Debian; the guest keeps its keys on a tmpfs', not found, '; '.join(found))
    image, runner, kernel, guest = texts
    put_back = image.replace('\nsh tools/release/guest-release-run.sh\n',
                             '\nsh tools/release/guest-release-run.sh\npython3 tools/release/resign-image.py "$A" "$B" "$C"\n')
    check('a host re-signing put back into the builder is found', put_back != image and faults(put_back, runner, kernel, guest) != [])
    check('the earlier scratch\'s variable store tool in the host step is found',
          faults(image, runner + '\npython3 "$WL_SECUREBOOT_SCRATCH/tools/usr/bin/virt-fw-vars" -i x\n', kernel, guest) != [])
    check('a key copied before its tmpfs is mounted is found',
          faults(image, runner, kernel, guest.replace('cp -a "$here/release/." "$keys/"\n', '', 1).replace(
              'mount -t tmpfs', 'cp -a "$here/release/." "$keys/"\nmount -t tmpfs', 1)) != [])
    # Before the Debian branch: the release kernel. On Debian build-test-image.sh makes the guest
    # build the default and refuses a host one, before it builds the kernel (a host build signs
    # the modules here, tools/release/build-kernel.sh's host branch).
    def kernel_faults(text):
        found = []
        case = text[text.index('case "$DIST" in'):text.index('\nesac\n', text.index('case "$DIST" in'))]
        debian = case[case.index('debian)'):case.index('\n*)')]
        if 'guest) export WL_KERNEL_BUILDER=guest ;;' not in debian or 'case "${WL_KERNEL_BUILDER:-guest}" in' not in debian \
                or 'exit 2' not in debian:
            found.append('the Debian base does not default to the guest kernel build and refuse a host one')
        if text.index('case "$DIST" in') > text.index('tools/kernel-variant.sh'):
            found.append('the kernel is built before the base is settled')
        return found
    check('on Debian the release kernel is built in the guest by default and a host build is refused, before the build',
          not kernel_faults(image), '; '.join(kernel_faults(image)))
    check('a Debian branch without that default is found',
          kernel_faults(image.replace('guest) export WL_KERNEL_BUILDER=guest ;;', 'guest) ;;')) != [])

    # The earlier scratch's libraries on PYTHONPATH: never (the earlier base has left the tree).
    def python_path(base, text=None):
        common = ROOT / 'tools/release/common.sh'
        script = text if text is not None else common.read_text()
        env = {k: v for k, v in os.environ.items() if k != 'PYTHONPATH'}
        env.update(WL_INSTANCE_DIST=base, WL=str(ROOT))
        done = subprocess.run(['sh', '-c', script.split('\n# Every scratch, and every folder')[0] + '\nprintf "%s" "${PYTHONPATH:-}"'],
                              cwd=ROOT, env=env, capture_output=True, text=True, timeout=60)
        return done.stdout
    for base in ('debian', 'ubuntu'):
        check(f'with WL_INSTANCE_DIST={base} no earlier scratch is on PYTHONPATH', 'tools/usr/lib' not in python_path(base),
              python_path(base))
    common_text = (ROOT / 'tools/release/common.sh').read_text()
    marker = '\n# Every scratch, and every folder'
    put_back = common_text.replace(marker, '\nexport PYTHONPATH="$WL_SECUREBOOT_SCRATCH/tools/usr/lib/python3/dist-packages"' + marker, 1)
    check('an earlier scratch put back on PYTHONPATH is found', put_back != common_text and
          'tools/usr/lib' in python_path('debian', put_back))
    # The gate's canonical unsigned bytes: the PE checksum zero (release.py zero_checksum), and the
    # audit zeroes it in what sbattach --remove gives back, whichever build of sbsigntool ran.
    sys.path[:0] = [str(ROOT / 'tools/release'), str(ROOT / 'tests/way-release')]
    import tempfile
    import fixtures
    import release
    with tempfile.TemporaryDirectory(dir=ROOT / 'local/tmp') as folder:
        path = Path(folder) / 'image.efi'
        data = fixtures.with_checksum(fixtures.pe_image({'.text': b'way' * 100}))
        path.write_bytes(data)
        pe = int.from_bytes(data[0x3c:0x40], 'little')
        release.zero_checksum(path)
        after = path.read_bytes()
        check('a stated PE checksum is made zero, nothing else changed',
              data[pe + 88:pe + 92] != bytes(4) and after[pe + 88:pe + 92] == bytes(4) and
              after[:pe + 88] == data[:pe + 88] and after[pe + 92:] == data[pe + 92:])
        path.write_bytes(b'not a program')
        try:
            release.zero_checksum(path)
            refused = False
        except ValueError:
            refused = True
        check('a file that is not a PE image is refused', refused)
    audit_text = (ROOT / 'tools/release/audit.py').read_text()
    check('the audit zeroes the checksum of what it strips', "struct.pack_into('<I', result, layout.optional + 64, 0)" in audit_text)
    print('guest-release test: ' + ('PASS' if not failures else f'FAIL ({failures})'))
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
