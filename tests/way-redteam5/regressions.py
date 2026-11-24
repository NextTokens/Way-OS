#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Unchanged baseline payloads, with private build paths and guest names."""
import os
from pathlib import Path
import shlex
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from rewrite import Rewrites  # noqa: E402
run = Path(sys.argv[1])
# Every copy is rewritten and checked before any of them runs (tools/rewrite.py).
rw = Rewrites('tests/way-redteam5/regressions.py')
builders = []
for suite, mode in (('lsm', 'normal'), ('audit', 'notpm'), ('consent', 'normal')):
    source = ROOT / f'tests/way-{suite}/build.sh'
    text = source.read_text()
    text = rw.line(text, 'WL=$(cd ', 'WL=' + shlex.quote(str(ROOT)), key=f'tests/way-{suite}/build.sh: root')
    text = rw.sub(text, f'$WL/local/tmp/way-{suite}', str(run / suite), key=f'tests/way-{suite}/build.sh: scratch')
    builder = run / f'build-{suite}.sh'
    builder.write_text(text)
    builders.append((suite, mode, builder))
rw.check()
# Each boot passes on its guest's own lines (tools/instance/guest-lines.sh, vm_boot), those its
# suite's run.sh looks for in that mode; the audit tests are read from that run.sh's own table.
audit_tests = (ROOT / 'tests/way-audit/run.sh').read_text().split("<<'TESTS'\n", 1)[1].split('\nTESTS\n', 1)[0]
audit_notpm = [line.split()[0] for line in audit_tests.splitlines() if 'notpm' in line.split()[1:]]
WANT = {
    'lsm': ('WAY-LSMTEST FAILED', 'WAY-LSMTEST ok no_test_code_in_image\nWAY-LSMTEST [1-9][0-9]* tests, 0 failed'),
    'audit': ('WAY-AUDITTEST FAILED', ''.join(f'WAY-AUDITTEST ok {test}\n' for test in audit_notpm)
              + f'WAY-AUDITTEST {len(audit_notpm)} tests, 0 failed'),
    'consent': ('WAY-CONSENT FAILED', 'WAY-CONSENT ok real_chain_hashes \\([0-9]+ records\\)\nWAY-CONSENT [1-9][0-9]* tests, 0 failed'),
}
BOOT = '''. "$WL/tools/instance/guest-lines.sh"
INSTANCE_SUITE=$1 INSTANCE_FAILED=$2 GUEST_LINES_OUT=$4
vm_boot "$3" "$3" "$5"
printf '%s\\n' "$vm_console" > "$6"'''
for suite, mode, builder in builders:
    env = dict(os.environ, WL_TEST_OUT=str(run / suite / 'payload'))
    with (run / f'{suite}.log').open('w') as log:
        made = subprocess.run(['sh', str(builder), mode], env=env, text=True,
                              stdout=subprocess.PIPE, stderr=log, check=True)
        payload = Path(made.stdout.strip().splitlines()[-1])
        assert payload.is_relative_to(run) and (payload / 'test.sh').exists()
        env.update(WL_GUEST_PAYLOAD=str(payload), WL_GUEST_MODULES='none')
        name = 'way-coverage-image-' + suite
        command = ['sh', str(ROOT / 'tools/mk-initramfs.sh'), name]
        log.write('$ ' + shlex.join(command) + '\n'); log.flush()
        subprocess.run(command, env=env, stdout=log, stderr=subprocess.STDOUT, check=True)
        marker, want = WANT[suite]
        console = run / f'{suite}.console'
        console.unlink(missing_ok=True)
        log.write(f'$ vm_boot {name}\n'); log.flush()
        # The runner's output goes to the log; the helper's refusal, if any, to this standard
        # error, and the boot's status is this script's.
        booted = subprocess.run(['sh', '-c', BOOT, 'sh', f'baseline {suite} {mode}', marker, name,
                                 str(run / f'{suite}.boot.out'), want, str(console)],
                                env=dict(env, WL=str(ROOT)), stdout=log)
        if booted.returncode != 0:
            sys.exit(booted.returncode)
    print(f'baseline {suite} {mode}: PASS ({console.read_text().strip()}, {run / (suite + ".log")})', flush=True)
