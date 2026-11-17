#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Unchanged baseline payloads, with private build paths and guest names."""
import os
from pathlib import Path
import shlex
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
run = Path(sys.argv[1])
for suite, mode in (('lsm', 'normal'), ('audit', 'notpm'), ('consent', 'normal')):
    source = ROOT / f'tests/way-{suite}/build.sh'
    text = source.read_text()
    lines = text.splitlines()
    roots = [i for i, line in enumerate(lines) if line.startswith('WL=$(cd ')]
    assert len(roots) == 1
    lines[roots[0]] = 'WL=' + shlex.quote(str(ROOT))
    text = '\n'.join(lines) + '\n'
    text = text.replace(f'$WL/local/tmp/way-{suite}', str(run / suite))
    builder = run / f'build-{suite}.sh'
    builder.write_text(text)
    env = dict(os.environ, WL_TEST_OUT=str(run / suite / 'payload'))
    with (run / f'{suite}.log').open('w') as log:
        made = subprocess.run(['sh', str(builder), mode], env=env, text=True,
                              stdout=subprocess.PIPE, stderr=log, check=True)
        payload = Path(made.stdout.strip().splitlines()[-1])
        assert payload.is_relative_to(run) and (payload / 'test.sh').exists()
        env.update(WL_GUEST_PAYLOAD=str(payload), WL_GUEST_MODULES='none')
        name = 'way-coverage-image-' + suite
        for command in (['sh', str(ROOT / 'tools/mk-initramfs.sh'), name],
                        ['sh', str(ROOT / 'tools/run-vm.sh'), name]):
            log.write('$ ' + shlex.join(command) + '\n'); log.flush()
            subprocess.run(command, env=env, stdout=log, stderr=subprocess.STDOUT, check=True)
    print(f'baseline {suite} {mode}: PASS ({run / (suite + ".log")})', flush=True)
