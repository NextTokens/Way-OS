#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host test of image/guest/purge-plan.sh, the guard of the boot purge (guest/boot-purge.sh).

The plan of a purge (apt-get -s purge) must remove only the listed kernel and loader packages,
whichever way apt prints a removal: Purg or Remv action lines, the "will be REMOVED" block, or
only the count in its summary. Each wrong plan below must be refused; the plan of the real
standard-image build (its shape, wave 13) must pass. Nothing is installed and nothing boots.
"""
from pathlib import Path
import secrets
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
GUARD = ROOT / 'image/guest/purge-plan.sh'
LISTED = ['fwupd-signed', 'grub-efi-amd64-signed', 'linux-image-7.0.0-38-generic',
          'linux-modules-7.0.0-38-generic', 'shim-signed']
HEAD = """Reading package lists...
Building dependency tree...
Reading state information...
The following packages were automatically installed and are no longer required:
  efibootmgr grub-efi-amd64-bin sbsigntool
Use 'apt autoremove' to remove them.
"""
BLOCK = """The following packages will be REMOVED:
  fwupd-signed* grub-efi-amd64-signed* linux-image-7.0.0-38-generic*
  linux-modules-7.0.0-38-generic* shim-signed*
WARNING: The following essential packages will be removed.
This should NOT be done unless you know exactly what you are doing!
  shim-signed grub-efi-amd64-signed (due to shim-signed)
"""


def summary(remove, installed=0, upgraded=0):
    return f'{upgraded} upgraded, {installed} newly installed, {remove} to remove and 79 not upgraded.\n'


def actions(kind='Purg', names=LISTED):
    return ''.join(f'{kind} {name} [1.0]\n' for name in names)


REAL = HEAD + BLOCK + summary(5) + actions()


def main():
    work = ROOT / 'local/tmp' / ('purge-plan-test-' + secrets.token_hex(4))
    work.mkdir(parents=True)
    failures = 0
    (work / 'list').write_text(''.join(name + '\n' for name in sorted(LISTED)))

    def case(name, plan, code, expected=()):
        nonlocal failures
        (work / 'plan').write_text(plan)
        result = subprocess.run(['sh', str(GUARD), str(work / 'list'), str(work / 'plan')],
                                capture_output=True, text=True)
        text = result.stdout + result.stderr
        good = result.returncode == code and all(item in text for item in expected)
        failures += not good
        print(f"purge-plan test: {'ok' if good else 'FAIL'} {name} (exit {result.returncode})")
        if not good:
            print(text[-1500:])

    try:
        case('real-plan', REAL, 0)
        case('remv-lines-only', HEAD + summary(5) + actions('Remv'), 0)
        case('block-only', HEAD + BLOCK + summary(5), 0)
        case('arch-suffix', HEAD + summary(5) + actions('Purg', [n + ':amd64' for n in LISTED]), 0)
        case('extra-purg-line', REAL + 'Purg cloud-init [25.1]\n', 1, ['plan also removes: cloud-init'])
        case('extra-remv-line', REAL + 'Remv apparmor [4.1]\n', 1, ['plan also removes: apparmor'])
        case('extra-in-block-only', HEAD + BLOCK.replace('  shim-signed*\n', '  shim-signed* ubuntu-minimal*\n', 1)
             .replace('linux-modules-7.0.0-38-generic* shim-signed*', 'linux-modules-7.0.0-38-generic* shim-signed* ubuntu-minimal*')
             + summary(6), 1, ['plan also removes: ubuntu-minimal'])
        case('count-beyond-names', HEAD + summary(6) + actions(), 2, ['plan removes 6 packages and names only 5'])
        case('installs-something', REAL + 'Inst linux-image-7.0.0-43-generic (7.0.0-43.43 Ubuntu)\n', 1,
             ['plan also does: Inst linux-image-7.0.0-43-generic'])
        case('newly-installed-count', HEAD + BLOCK + summary(5, installed=1) + actions(), 1,
             ['plan also installs or upgrades'])
        case('no-summary', HEAD + BLOCK + actions(), 2, ['plan has no summary line'])
        case('empty-plan', '', 2, ['plan has no summary line'])
    finally:
        shutil.rmtree(work)
    print('purge-plan test: ' + ('PASS' if not failures else f'FAIL ({failures})'))
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
