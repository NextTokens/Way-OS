#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Judge a run by the record of its egress relay (tools/egress-relay.py).

Usage:
  check-egress.py --name <run> (--expect <host>:<port>... | --expect-none) [--may-be-quiet]
                  [--relay-status <n>|none] <record>

The record is a file on the build machine, out of the guest's reach. It is read with bounds
(16 MiB, 100,000 lines, 4096 bytes a line) and the run passes only when all of this holds:
  whole      the file is a regular file (not a link) with a first line of kind `start` and a
             last line of kind `end` that counts the lines before it, every line ends with a
             line break, and the sequence numbers run 0, 1, 2 ... without a gap: a record cut
             short, a line lost and a half line all fail;
  well-formed  every line is a JSON object with exactly the fields of its kind, each of its
             type and within its range (a time, a known reason word, a host that is a name);
  clean      no line of kind `refuse`, `limit`, `unreached` or `error`: one refused connection,
             one bound reached, one approved host that could not be reached and one transfer
             that failed each fail the run, whatever the guest did after it (a fetch that failed
             is not hidden by another that worked);
  counted    the end line's byte totals are the sums of the lines' bytes, and its count of
             connections the number of connection lines: no line lost, no byte left out;
  ended      the relay ended as a run ends: its watched descriptor reached its end (run-ended)
             or the runner stopped it (signal). Any other end (it never listened, its parent
             went away, a bound, a record it could not write) fails the run; so does a seal
             whose acknowledgement says a tunnel was still open (incomplete);
  expected   every tunnel that ran (`allow`, `idle`, `error`) went to a pair of the expected set, and the start
             line's list holds no pair outside it; with --expect-none no tunnel ran at all
             (whatever the relay's list);
  used       unless --may-be-quiet or --expect-none, at least one tunnel ran: a networked run
             that fetched nothing through the relay fetched nothing, or not through it.
With --relay-status (tools/instance/egress.sh gives it, from egress_stop), the relay's own exit
status is part of the verdict: anything but 0 (a record it could not write out, say), or `none`
(the relay was not stopped before its record was judged), fails the run on the one verdict line.
Lines of kind `idle` (a tunnel closed after it carried nothing for the relay's idle time: a
client may keep a connection open between fetches) and `seal` (closed-all) do not fail the run.

Prints one verdict line on standard output, the reasons on standard error:
  WAY-VERDICT egress/<run> PASS|FAIL lines=N tunnels=N refused=N limits=N unreached=N
      errors=N idle=N sealed=yes|no up=N down=N pairs=<host:port,...|->
Exit status: 0 when the run passes, 1 when it does not, 2 when called wrongly.
"""
import json
import os
import re
import stat
import sys

MAX_BYTES = 16 << 20
MAX_LINES = 100000
MAX_LINE = 4096
NAME = re.compile(r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?')
TIME = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z')
WORD = re.compile(r'[a-z][a-z0-9-]{0,39}')
PAIR = re.compile(r'([a-z0-9.-]{1,253}):([1-9][0-9]{0,4})')
TUNNELS = ('allow', 'idle', 'error')
FAILING = ('refuse', 'limit', 'unreached', 'error')
ENDS = ('run-ended', 'signal')
CONNECTION_LIMITS = ('concurrent', 'connections', 'bytes-up', 'bytes-down')
COMMON = {'seq', 'time', 'kind', 'host', 'port', 'up', 'down', 'reason'}
FIELDS = {
    'start': (COMMON | {'pairs', 'pid'}, set()),
    'allow': (COMMON | {'ms'}, {'address'}),
    'refuse': (COMMON, {'ms', 'address'}),
    'limit': (COMMON, {'ms', 'address'}),
    'unreached': (COMMON | {'ms'}, {'address'}),
    'error': (COMMON | {'ms'}, {'address'}),
    'idle': (COMMON | {'ms'}, {'address'}),
    'seal': (COMMON | {'open'}, set()),
    'end': (COMMON | {'events', 'connections'}, set()),
}


class Usage(Exception):
    pass


def number(value, least=0, most=1 << 62):
    return type(value) is int and least <= value <= most


def pair_word(text):
    m = PAIR.fullmatch(text) if isinstance(text, str) else None
    if not m or not NAME.fullmatch(m[1]) or int(m[2]) > 65535:
        return None
    return m[1], int(m[2])


def line_fault(entry, n):
    """Why one parsed line is not a well-formed record line, or None."""
    if not isinstance(entry, dict):
        return f'line {n + 1} is not an object'
    kind = entry.get('kind')
    if kind not in FIELDS:
        return f'line {n + 1} has no known kind'
    need, may = FIELDS[kind]
    keys = set(entry)
    if not need <= keys or not keys <= need | may:
        return f'line {n + 1} ({kind}) has not the fields of its kind'
    if entry['seq'] != n or type(entry['seq']) is not int:
        return f'line {n + 1} has the sequence number {entry["seq"]!r}, not {n}: a line is missing or out of place'
    if not isinstance(entry['time'], str) or not TIME.fullmatch(entry['time']):
        return f'line {n + 1} has no time'
    host, port = entry['host'], entry['port']
    if not (host == '-' and port == 0) and not (isinstance(host, str) and NAME.fullmatch(host) and number(port, 1, 65535)):
        return f'line {n + 1} names no host and port'
    if kind in TUNNELS and host == '-':
        return f'line {n + 1} is a tunnel to no host'
    if not (number(entry['up']) and number(entry['down'])):
        return f'line {n + 1} has no byte counts'
    if not isinstance(entry['reason'], str) or not (WORD.fullmatch(entry['reason']) or
                                                     (kind == 'start' and re.fullmatch(r'list [a-z0-9-]{1,40}', entry['reason']))):
        return f'line {n + 1} has no reason word'
    for key in ('ms', 'pid', 'open', 'events', 'connections'):
        if key in entry and not number(entry[key]):
            return f'line {n + 1} has a {key} that is no count'
    if 'address' in entry and not (isinstance(entry['address'], str) and re.fullmatch(r'[0-9a-fA-F:.]{2,45}', entry['address'])):
        return f'line {n + 1} has an address that is none'
    if kind == 'start' and not (isinstance(entry['pairs'], list) and len(entry['pairs']) <= 64 and
                                all(pair_word(p) for p in entry['pairs'])):
        return f'line {n + 1} has no list of pairs'
    return None


def read_record(path):
    """The record's lines, or the reason it cannot be judged."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError as error:
        return None, f'the record {path} cannot be opened ({error.strerror}): it is missing or a link'
    with os.fdopen(fd, 'rb') as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):
            return None, f'the record {path} is not a regular file'
        data = f.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        return None, f'the record is larger than {MAX_BYTES} bytes'
    if not data:
        return None, 'the record is empty: the relay did not start'
    pieces = data.split(b'\n')
    if pieces[-1]:
        return None, 'the record ends inside a line: it was cut short'
    raw = pieces[:-1]
    if len(raw) > MAX_LINES:
        return None, f'the record has more than {MAX_LINES} lines'
    lines = []
    for n, line in enumerate(raw):
        if len(line) > MAX_LINE:
            return None, f'line {n + 1} is longer than {MAX_LINE} bytes'
        try:
            entry = json.loads(line.decode('ascii'))
        except (UnicodeDecodeError, ValueError):
            return None, f'line {n + 1} is not a JSON line: the record is damaged'
        why = line_fault(entry, n)
        if why:
            return None, why
        lines.append(entry)
    return lines, None


def judge(lines, expect, none, quiet):
    faults = []
    if lines[0]['kind'] != 'start' or any(e['kind'] == 'start' for e in lines[1:]):
        faults.append('the record does not open with its one start line')
    if lines[-1]['kind'] != 'end' or any(e['kind'] == 'end' for e in lines[:-1]):
        faults.append('the record does not close with its end line: the relay did not finish it')
    else:
        end = lines[-1]
        if end['events'] != len(lines) - 1:
            faults.append(f'the end line counts {end["events"]} lines before it, and there are {len(lines) - 1}')
        if end['reason'] not in ENDS:
            faults.append(f'the relay did not end as a run ends: {end["reason"]}')
        body = lines[1:-1]
        up, down = sum(e['up'] for e in body), sum(e['down'] for e in body)
        if (end['up'], end['down']) != (up, down):
            faults.append(f'the end line counts {end["up"]} bytes up and {end["down"]} down; the lines hold {up} and {down}')
        made = sum(1 for e in body if e['kind'] in TUNNELS + ('refuse', 'unreached') or
                   (e['kind'] == 'limit' and e['reason'] in CONNECTION_LIMITS))
        if end['connections'] != made:
            faults.append(f'the end line counts {end["connections"]} connections; the lines hold {made}')
    if lines[0]['kind'] == 'start' and not none:
        extra = sorted(p for p in lines[0]['pairs'] if pair_word(p) not in expect)
        if extra:
            faults.append(f'the relay let through pairs outside the expected set: {", ".join(extra)}')
    for e in lines:
        if e['kind'] in FAILING:
            where = f'{e["host"]}:{e["port"]}' if e['host'] != '-' else 'a connection'
            faults.append(f'line {e["seq"] + 1}: {e["kind"]} {e["reason"]} ({where})')
        if e['kind'] == 'seal' and e['reason'] != 'closed-all':
            faults.append(f'line {e["seq"] + 1}: the seal did not close every tunnel ({e["reason"]})')
        if e['kind'] in TUNNELS and (e['host'], e['port']) not in expect:
            faults.append(f'line {e["seq"] + 1}: a tunnel to {e["host"]}:{e["port"]}, outside the expected set')
    tunnels = [e for e in lines if e['kind'] in TUNNELS]
    if none and tunnels:
        faults.append(f'{len(tunnels)} tunnel(s) ran in a run that was to make none')
    if not none and not quiet and not tunnels:
        faults.append('no tunnel ran: the run fetched nothing through the relay')
    return faults, tunnels


def options(argv):
    name, expect, none, quiet, record, status = None, set(), False, False, None, None
    rest = list(argv)
    while rest:
        a = rest.pop(0)
        if a == '--name' and rest:
            name = rest.pop(0)
            if not re.fullmatch(r'[A-Za-z0-9._+-]{1,128}', name):
                raise Usage('--name takes one word')
        elif a == '--expect' and rest:
            pair = pair_word(rest.pop(0))
            if not pair:
                raise Usage('--expect takes <host>:<port>, the host a name')
            expect.add(pair)
        elif a == '--expect-none':
            none = True
        elif a == '--may-be-quiet':
            quiet = True
        elif a == '--relay-status' and rest and status is None:
            status = rest.pop(0)
            if not re.fullmatch(r'none|[0-9]{1,3}', status):
                raise Usage('--relay-status takes the relay\'s exit status or none')
        elif not a.startswith('--') and record is None:
            record = a
        else:
            raise Usage(f'unknown or incomplete argument {a}')
    if name is None or record is None:
        raise Usage('usage: check-egress.py --name <run> (--expect <host>:<port>... | --expect-none) [--may-be-quiet] <record>')
    if none == bool(expect):
        raise Usage('name the expected pairs with --expect, or --expect-none, and not both')
    return name, expect, none, quiet, record, status


def status_fault(status):
    """Why the relay's own end fails the run, or None."""
    if status is None or status == '0':
        return None
    if status == 'none':
        return 'the relay was not stopped before its record was judged'
    return f'the relay ended with status {status}: its record is not taken'


def main(argv):
    try:
        name, expect, none, quiet, record, status = options(argv)
    except Usage as error:
        print(f'check-egress: {error}', file=sys.stderr)
        return 2
    lines, why = read_record(record)
    if why:
        print(f'check-egress: {name}: {why}', file=sys.stderr)
        if status_fault(status):
            print(f'check-egress: {name}: {status_fault(status)}', file=sys.stderr)
        print(f'WAY-VERDICT egress/{name} FAIL lines=0 tunnels=0 refused=0 limits=0 unreached=0 errors=0 idle=0 '
              'sealed=no up=0 down=0 pairs=-')
        return 1
    faults, tunnels = judge(lines, expect, none, quiet)
    if status_fault(status):
        faults.append(status_fault(status))
    for fault in faults[:20]:
        print(f'check-egress: {name}: {fault}', file=sys.stderr)
    if len(faults) > 20:
        print(f'check-egress: {name}: and {len(faults) - 20} more', file=sys.stderr)
    count = {k: sum(1 for e in lines if e['kind'] == k) for k in FIELDS}
    pairs = ','.join(sorted({f'{e["host"]}:{e["port"]}' for e in tunnels})) or '-'
    up = sum(e['up'] for e in tunnels)
    down = sum(e['down'] for e in tunnels)
    print(f'WAY-VERDICT egress/{name} {"FAIL" if faults else "PASS"} lines={len(lines)} tunnels={len(tunnels)} '
          f'refused={count["refuse"]} limits={count["limit"]} unreached={count["unreached"]} '
          f'errors={count["error"]} idle={count["idle"]} '
          f'sealed={"yes" if count["seal"] else "no"} up={up} down={down} pairs={pairs}')
    return 1 if faults else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
