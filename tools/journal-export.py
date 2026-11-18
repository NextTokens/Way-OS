#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""The kernel's records of a boot out of ONE journal query, for tools/judge-boot.sh --journal.

Input (standard input): a line "WAY-JOURNAL-BEGIN" (what stands before it is ignored: the
login's echo of the command, which names the markers, never holds them alone on a line when
the command builds them with printf), what one `journalctl -o json` query for the boot's
kernel records printed (one JSON object a line, with PRIORITY, MESSAGE and
_SOURCE_MONOTONIC_TIMESTAMP among its fields), then the line the same command printed after it:
    WAY-JOURNAL-TAIL status=<s> missed=<n> [stopped=<n>]
s being the query's exit status, missed how often the journal of that boot says it missed
kernel messages, stopped (after a power-off) how often it recorded its own stop.

Output (standard output), in the order the journal holds the records:
    WAY-JOURNAL-RECORDS
    <P>[    T.UUUUUU] message          one line a record: its priority and its time
    ...
    WAY-JOURNAL-END status=<s> missed=<n> total=<count> [stopped=<n>]
total counts the records above it, so the judge can require that every record exported came
with its priority: priority and text come from the same query, and no record can arrive
between a count and the lists it is checked against (the eight queries of one priority
each, and a count before them, that walks made before could miss a record that came in
between). Control bytes in a message are written as \\xNN, as the kernel's own record form
does, so a record is one line.

A line of the input that is no JSON object is kept in the output where it stood: the judge
does not understand it and fails the export. Input that a console carried may have a
kernel line of the console cut into a JSON line (from its time stamp to the end of the
line); such a cut is put together again, as tools/judge-boot.sh does for consoles.
Exit status: 0 when the begin and tail lines were there, 1 otherwise (the output then has
no end line, and the judge fails it).
"""
import json
import re
import sys

STAMP = re.compile(r'\[ *[0-9]+\.[0-9]{6}\] ')
TAIL = re.compile(r'^WAY-JOURNAL-TAIL status=([0-9]+) missed=([0-9]+)( stopped=[0-9]+)?$')


def text(value):
    if isinstance(value, list):     # a message that is not valid UTF-8 comes as its bytes
        value = bytes(value).decode('utf-8', 'replace')
    value = '' if value is None else str(value)
    return re.sub(r'[\x00-\x1f\x7f]', lambda m: '\\x%02x' % ord(m.group()), value)


def main():
    out = ['WAY-JOURNAL-RECORDS']
    count = 0
    tail = None
    carry = ''
    begun = False
    for raw in sys.stdin.buffer.read().decode('utf-8', 'replace').replace('\r', '').split('\n'):
        if not begun:
            begun = raw == 'WAY-JOURNAL-BEGIN'
            continue
        line = carry + raw
        carry = ''
        if TAIL.match(line):
            tail = TAIL.match(line)
            break
        if line.startswith('{'):
            try:
                record = json.loads(line)
            except ValueError:
                cut = STAMP.search(line)
                if cut:     # a console's kernel line began in the middle: the rest follows
                    carry = line[:cut.start()]
                    continue
                out.append(line)
                continue
            try:
                priority = int(record['PRIORITY'])
                micro = int(record.get('_SOURCE_MONOTONIC_TIMESTAMP') or record['__MONOTONIC_TIMESTAMP'])
            except (KeyError, TypeError, ValueError):
                out.append('WAY-JOURNAL-BROKEN a record without its priority or time: ' + line[:200])
                continue
            out.append('<%d>[%5d.%06d] %s' % (priority, micro // 1000000, micro % 1000000, text(record.get('MESSAGE'))))
            count += 1
        elif line.strip():
            if STAMP.match(line) or line.startswith('WAY-CMD-'):
                continue    # a kernel line of the console, or the login's own frame
            out.append(line)
    sys.stdout.write('\n'.join(out) + '\n')
    if tail is None:
        return 1
    sys.stdout.write('WAY-JOURNAL-END status=%s missed=%s total=%d%s\n'
                     % (tail.group(1), tail.group(2), count, tail.group(3) or ''))
    return 0


if __name__ == '__main__':
    sys.exit(main())
