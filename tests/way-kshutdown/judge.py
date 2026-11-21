# SPDX-License-Identifier: GPL-3.0-or-later
"""Judge one boot of tests/way-kshutdown from its serial console (guest-made data: run it
under `prlimit --core=1:1 --`, as run.sh does).

Usage: python3 -B -I judge.py <console log>
Prints one line: start=<yes|no> down=<yes|no> txq=<n> anchor=<n> other=<n> failed=<n>
control=<yes|no> early=<n>, then each kernel line it counted, prefixed "  kernel: ".
start: the guest program said it goes down (the console is open for priority 0 to 4 from
there); down: the kernel's own last line ("reboot: Power down" or "reboot: Restarting
system") came after it; txq: the network driver's transmit queue failure; anchor: the Way
module's "audit chain: TPM register ... could not be ..."; other: any other kernel line after
the start; failed: WAY-KSHUTDOWN FAILED lines; early: kernel records of priority 0 to 4 made
before the start (the guest prints them itself).
"""
import re
import sys

STAMP = re.compile(r'\[\s*\d+\.\d+\] (.*)$')
END = ('reboot: Power down', 'reboot: Restarting system')


def main(path):
    with open(path, 'rb') as f:
        data = f.read(64 << 20).decode('utf-8', 'replace')
    lines = data.replace('\r', '\n').split('\n')
    start = down = control = False
    counts = {'txq': 0, 'anchor': 0, 'other': 0, 'failed': 0, 'early': 0}
    shown = []
    for line in lines:
        if line.startswith('WAY-KSHUTDOWN FAILED'):
            counts['failed'] += 1
            shown.append(line)
        elif line.startswith('WAY-KSHUTDOWN early '):
            counts['early'] += 1
            shown.append(line)
        elif line.startswith('WAY-KSHUTDOWN ok control'):
            control = True
        elif line.startswith('WAY-KSHUTDOWN going-down '):
            start = True
        m = STAMP.search(line)
        if not start or not m:
            continue
        text = m.group(1)
        if text.startswith(END):
            down = True
            continue
        if 'Unexpected TXQ' in text:
            counts['txq'] += 1
        elif 'audit chain: TPM register' in text:
            counts['anchor'] += 1
        else:
            counts['other'] += 1
        shown.append('  kernel: ' + text)
    print('start=%s down=%s txq=%d anchor=%d other=%d failed=%d control=%s early=%d' % (
        'yes' if start else 'no', 'yes' if down else 'no', counts['txq'], counts['anchor'],
        counts['other'], counts['failed'], 'yes' if control else 'no', counts['early']))
    for line in shown[:40]:
        print(line[:300])


if __name__ == '__main__':
    main(sys.argv[1])
