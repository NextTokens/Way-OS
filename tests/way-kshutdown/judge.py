# SPDX-License-Identifier: GPL-3.0-or-later
"""Judge one boot of tests/way-kshutdown from its serial console (guest-made data: run it
under `prlimit --core=1:1 --`, as run.sh does).

Usage: python3 -B -I judge.py <console log> <kernel records out> [<expected text>...]
Prints one line:
  open=<yes|no> start=<yes|no> down=<yes|no> seconds=<s|-> txq=<n> anchor=<n> tpm=<n>
  other=<n> failed=<n> control=<yes|no> early=<n> napi_tx=<value|->
then each kernel line it counted, prefixed "  kernel: ".
start: the guest said it goes down (going-down, with the time t since boot; printed while
the console takes no kernel message); open: it then said the console takes the kernel's
priority 0 to 4 (console-open); down: the kernel's own last line ("reboot: Power down" or
"reboot: Restarting system") came after going-down; seconds: that line's time stamp minus t; txq: the network driver's transmit
queue failure; anchor: the Way module's "audit chain: TPM register ... could not be ...";
tpm: the TPM driver's own lines ("tpm tpm0: ..."); other: any other kernel line after
going-down; failed: WAY-KSHUTDOWN FAILED lines; early: kernel records of priority 0 to 4
made before console-open (the guest prints them itself). A console line that a kernel line
cut is split where the kernel line's time stamp begins.
<kernel records out> gets every kernel line counted in the form tools/judge-log.sh takes
(`<w>` and the line for a console line, `<P>` and the text for an early record), except
"reboot: Restarting system" and any line that holds one of the expected texts: what the case itself
asserts on is judged by run.sh, everything else by the project's judge.
"""
import re
import sys

STAMP = re.compile(r'\[\s*(\d+\.\d+)\] (.*)$')
# A kernel line may cut a line a program was printing; the time stamp is where it begins.
CUT = re.compile(r'(?=\[\s*\d+\.\d+\] )')
EARLY = re.compile(r'^WAY-KSHUTDOWN early <([0-7])>(.*)$')
GOING = re.compile(r'^WAY-KSHUTDOWN going-down \S+ \S+ t=(\d+\.\d+)')
NAPI = re.compile(r'^WAY-KSHUTDOWN note napi_tx=(\S*)')
END = ('reboot: Power down', 'reboot: Restarting system')


def main(path, out, expected):
    with open(path, 'rb') as f:
        data = f.read(64 << 20).decode('utf-8', 'replace')
    lines = []
    for raw in data.replace('\r', '\n').split('\n'):
        lines.extend(part for part in CUT.split(raw) if part)
    opened = start = down = control = False
    t0 = seconds = None
    napi = '-'
    counts = {'txq': 0, 'anchor': 0, 'tpm': 0, 'other': 0, 'failed': 0, 'early': 0}
    shown, records = [], []
    for line in lines:
        early = EARLY.match(line)
        going = GOING.match(line)
        napi_line = NAPI.match(line)
        if line.startswith('WAY-KSHUTDOWN FAILED'):
            counts['failed'] += 1
            shown.append(line)
        elif early:
            counts['early'] += 1
            shown.append(line)
            if not any(e in early.group(2) for e in expected):
                records.append('<%s>%s' % (early.group(1), early.group(2)))
        elif line.startswith('WAY-KSHUTDOWN ok control'):
            control = True
        elif line.startswith('WAY-KSHUTDOWN console-open'):
            opened = True
        elif going:
            start = True
            t0 = float(going.group(1))
        elif napi_line:
            napi = napi_line.group(1) or '-'
        m = STAMP.match(line)
        if not start or not m:
            continue
        text = m.group(2)
        if text.startswith(END):
            # The power-off line has its allow-list entry; the restart line is the case's.
            if text.startswith(END[0]):
                records.append('<w>[%s] %s' % (m.group(1), text))
            if start and not down:
                down = True
                if t0 is not None:
                    seconds = float(m.group(1)) - t0
            continue
        if 'Unexpected TXQ' in text:
            counts['txq'] += 1
        elif 'audit chain: TPM register' in text:
            counts['anchor'] += 1
        elif text.startswith('tpm tpm'):
            counts['tpm'] += 1
        else:
            counts['other'] += 1
        shown.append('  kernel: ' + text)
        if not any(e in text for e in expected):
            records.append('<w>[%s] %s' % (m.group(1), text))
    with open(out, 'w') as f:
        for r in records:
            f.write(r[:1000] + '\n')
    print('open=%s start=%s down=%s seconds=%s txq=%d anchor=%d tpm=%d other=%d failed=%d '
          'control=%s early=%d napi_tx=%s' % (
              'yes' if opened else 'no', 'yes' if start else 'no', 'yes' if down else 'no',
              '%.3f' % seconds if seconds is not None else '-', counts['txq'], counts['anchor'],
              counts['tpm'], counts['other'], counts['failed'], 'yes' if control else 'no',
              counts['early'], napi))
    for line in shown[:40]:
        print(line[:300])


if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2], sys.argv[3:])
