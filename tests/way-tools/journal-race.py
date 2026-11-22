#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host-side control: a kernel warning that reaches the journal WHILE a live walk fetches it.

No guest. The walk's kernel_log() (tests/way-image/walk.py) sends one shell command through
the serial login and judges what comes back. Here the command really runs, in sh, with a
stand-in `journalctl` first on PATH that behaves as a live journal: a boot's records, and a
priority-4 record ("way: a warning that came late") that arrives during the fetch.

The model of the arrival: the record comes in right after the fetch has read the records of
priority 4. For the fetch of eight queries, one a priority, after a count (the walks until
this round), that is between the PRIORITY=4 query and the PRIORITY=5 query: the count was
taken before it came, so it is in none of the eight lists, and the sum still meets the count.
For the fetch of one query, the stand-in journal takes the record while that query streams
the boot's records, and the query reads on to the journal's end, as journalctl does: the
record is in the export. A walk must fail on it.

Usage: python3 tests/way-tools/journal-race.py [--old <commit>]
  --old <commit>  also run the walk code and judges of that commit (git show), and require
                  that they PASS the same boot: the control shows the hole it closes
Prints one verdict line per code and exits 0 when the current code fails the boot (and, with
--old, the old code passes it); 1 otherwise.
"""
import argparse
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
SCRATCH = Path(os.environ.get('WL_TOOLS_TEST_SCRATCH', ROOT / 'local/tmp/way-tools-test')) / 'journal-race'
FIRST = 'Linux version 7.3.4-way+ (way@waylinux) (gcc 15.2.0, GNU ld 2.46) #1 SMP PREEMPT_DYNAMIC'
LATE = 'way: a warning that came late'

# The stand-in journal. State in $JOURNAL_STATE: "arrived" once the late record is there.
JOURNALCTL = r'''#!/bin/sh
state=$JOURNAL_STATE
records() {   # priority, seconds, text; the late record once it has arrived
    printf '5\t0\t%s\n' "$FIRST"
    printf '6\t1\t%s\n' 'Run /sbin/init as init process'
    printf '6\t3\t%s\n' 'EXT4-fs (vda1): re-mounted r/w.'
    printf '5\t5\t%s\n' 'audit: type=1400 audit(1795021850.100:200): apparmor=\"DENIED\" operation=\"open\" profile=\"who\" name=\"/tmp/way-flush-0f1e2d3c4b5a6978\" pid=4242 comm=\"who\"'
    guest_home=$(printf '/%s/%s' home wayuser)
    printf '5\t6\t%s\n' "audit: type=1400 audit(1795021850.100:201): apparmor=\\\"DENIED\\\" operation=\\\"open\\\" profile=\\\"tcpdump\\\" name=\\\"$guest_home/.way-flush-0f1e2d3c4b5a6978\\\" pid=4243 comm=\\\"tcpdump\\\""
    [ ! -f "$state" ] || printf '4\t9\t%s\n' "$LATE"
}
case " $* " in *" _TRANSPORT=driver "*) exit 0 ;; esac
priority=""; json=0
for word in "$@"; do
    case "$word" in PRIORITY=*) priority=${word#PRIORITY=} ;; -o) ;; json) json=1 ;; esac
done
if [ "$json" = 1 ]; then
    # One query streams to the journal's end: the record that arrives meanwhile is read.
    records | head -n 2 | while IFS="$(printf '\t')" read -r p t m; do
        printf '{"__CURSOR":"s","PRIORITY":"%s","_SOURCE_MONOTONIC_TIMESTAMP":"%s","MESSAGE":"%s"}\n' "$p" "$((t * 1000000))" "$m"
    done
    : > "$state"
    records | tail -n +3 | while IFS="$(printf '\t')" read -r p t m; do
        printf '{"__CURSOR":"s","PRIORITY":"%s","_SOURCE_MONOTONIC_TIMESTAMP":"%s","MESSAGE":"%s"}\n' "$p" "$((t * 1000000))" "$m"
    done
    exit 0
fi
records | while IFS="$(printf '\t')" read -r p t m; do
    [ -z "$priority" ] || [ "$p" = "$priority" ] || continue
    printf '[%5d.000000] way-instance kernel: %s\n' "$t" "$m"
done
[ "$priority" != 4 ] || : > "$state"    # it arrives right after the priority-4 records were read
exit 0
'''


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def walk_of(label, source_root):
    """A boot object of the walk class from source_root (tests/way-image/walk.py and the
    tools it calls), whose serial command runs in sh against the stand-in journal."""
    module = load(f'walk_{label}', source_root / 'tests/way-image/walk.py')
    module.ROOT = source_root
    module.secrets = type('FixedToken', (), {'token_hex': staticmethod(lambda n=16: '0f1e2d3c4b5a6978')})
    run = SCRATCH / label
    shutil.rmtree(run, ignore_errors=True)
    run.mkdir(parents=True)
    bin_dir = SCRATCH / 'bin'
    bin_dir.mkdir(exist_ok=True)
    (bin_dir / 'journalctl').write_text(JOURNALCTL)
    (bin_dir / 'journalctl').chmod(0o755)
    boot = module.Boot.__new__(module.Boot)
    boot.run = run
    boot.log = run / 'serial.log'
    boot.log.write_text('[    0.000000] ' + FIRST + '\r\nway-instance login: wayuser\r\n')
    boot.acted = None
    state = run / 'arrived'

    def command(command, expected=0, timeout=30):
        # The walk's flush of the rate limiter (tests/way-image/walk.py), answered as a guest would.
        if command.endswith('> /tmp/way-flush.sh'):
            return command + '\n\nWAY-CMD-1:0\n'
        if command == 'sh /tmp/way-flush.sh':
            return command + '\nWAY-FLUSH window=1\n\nWAY-CMD-1:0\n'
        env = dict(os.environ, PATH=f'{bin_dir}:{os.environ["PATH"]}', JOURNAL_STATE=str(state),
                   FIRST=FIRST, LATE=LATE)
        done = subprocess.run(['sh', '-c', command], capture_output=True, text=True, env=env)
        if expected is not None and done.returncode != expected:
            raise AssertionError(f'command exited {done.returncode}')
        return '$ ' + command[:50] + '\n' + done.stdout + '\nWAY-CMD-1:0\n'
    boot.command = command
    return boot


def verdict(boot):
    try:
        boot.kernel_log()
    except AssertionError as error:
        return 'FAIL', str(error)
    return 'PASS', ''


def old_root(commit):
    root = SCRATCH / f'old-{commit}'
    shutil.rmtree(root, ignore_errors=True)
    for path in ['tests/way-image/walk.py', 'tools/judge-boot.sh', 'tools/judge-log.sh', 'tools/kernel-log.allow']:
        data = subprocess.run(['git', '-C', str(ROOT), 'show', f'{commit}:{path}'], capture_output=True, check=True).stdout
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_bytes(data)
    # What walk.py loads from the tree besides (the desktop driver, the phrase reader) comes
    # from the current tree: the control is about the journal's fetch and its judge.
    for folder in ['tests/way-desktop', 'tests/way-sak']:
        (root / folder).symlink_to(ROOT / folder)
    return root


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--old')
    args = parser.parse_args()
    SCRATCH.mkdir(parents=True, exist_ok=True)
    os.environ.setdefault('TMPDIR', str(SCRATCH))
    good = True
    got, detail = verdict(walk_of('new', ROOT))
    seen = LATE in (SCRATCH / 'new/kernel.log').read_text() if (SCRATCH / 'new/kernel.log').exists() else False
    print(f'journal-race: current code: {got} (the late warning {"is" if seen else "is NOT"} in the export)')
    if detail:
        print('journal-race:   ' + detail.strip().splitlines()[-1][:300])
    good &= got == 'FAIL' and seen and 'warning: <4>' in detail
    if args.old:
        got, detail = verdict(walk_of('old', old_root(args.old)))
        print(f'journal-race: code of {args.old}: {got} (wanted PASS: the hole this control closes)')
        good &= got == 'PASS'
    print('journal-race: ' + ('PASS' if good else 'FAIL'))
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
