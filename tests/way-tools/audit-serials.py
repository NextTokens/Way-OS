#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Are all of a boot's Linux-audit records in its kernel log?

Usage: python3 tests/way-tools/audit-serials.py <log>...
A log is anything that holds the kernel's copies of audit records ("audit: type=T
audit(TIME:SERIAL): ..."): an instance's serial.txt (the hand-over's print), a walk's
kernel.log (the journal export), a console. The guests run no audit daemon, so the kernel
copies every record to its log, rate-limited (kernel/audit.c, kauditd_printk_skb). A boot
whose copies were all kept holds every serial from 1 to its last and no notice
"kauditd_printk_skb: N callbacks suppressed".

Prints one line a log: how many records, the serials, how many are missing, how many
suppression notices. Exit status 0 when every log is whole in that sense, 1 otherwise, 2 when
a log cannot be read or holds no audit record.
"""
import re
import sys

AUDIT = re.compile(rb'audit: type=\d+ audit\([0-9.]+:(\d+)\): ')
NOTICE = re.compile(rb'kauditd_printk_skb: (\d+) callbacks suppressed')


def main():
    if len(sys.argv) < 2:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    status = 0
    for path in sys.argv[1:]:
        try:
            data = open(path, 'rb').read()
        except OSError as error:
            print(f'audit-serials: {path}: {error}')
            return 2
        serials = {int(m.group(1)) for m in AUDIT.finditer(data)}
        notices = [int(m.group(1)) for m in NOTICE.finditer(data)]
        if not serials:
            print(f'audit-serials: {path}: no audit record')
            return 2
        last = max(serials)
        missing = [s for s in range(1, last + 1) if s not in serials]
        whole = not missing and not notices
        print(f'audit-serials: {"whole" if whole else "NOT WHOLE"}: {len(serials)} records, serials 1..{last}, '
              f'{len(missing)} missing{" (" + ", ".join(map(str, missing[:5])) + ("..." if len(missing) > 5 else "") + ")" if missing else ""}, '
              f'{len(notices)} suppression notices{" (" + ", ".join(map(str, notices)) + " dropped)" if notices else ""}: {path}')
        if not whole:
            status = 1
    return status


if __name__ == '__main__':
    sys.exit(main())
