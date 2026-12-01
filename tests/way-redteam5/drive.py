#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Guest driver. The single lane lock is held by run.sh, outside this process."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import uuid
sys.path.insert(0, str(Path(__file__).resolve().parent))
from judge import ident_of, judge, negative_checks
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'way-sak'))
from phrase_image import assert_text, assert_text_in_band

ROOT = Path(os.path.abspath(__file__)).parents[2]
spec = importlib.util.spec_from_file_location('rt5_qmp', ROOT / 'tests/way-desktop/drive.py')
desktop = importlib.util.module_from_spec(spec)
spec.loader.exec_module(desktop)
os.environ.pop('LD_LIBRARY_PATH', None)


def type_command(qmp, value):
    keys = {' ': 'spc', '-': 'minus', '.': 'dot', '/': 'slash', '=': 'equal', '_': 'minus'}
    for char in value:
        if char == '_':
            qmp.keys('shift', 'minus')
        else:
            qmp.keys(keys.get(char, char))


def main():
    mode, payload, evidence = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3])
    disk = os.statvfs(ROOT)
    assert 1 - disk.f_bavail / disk.f_blocks <= .85, 'disk stop above 85% after lane wait'
    token = uuid.uuid4().hex
    (payload / 'run-id').write_text(token + '\n')
    phrase = None
    if mode == 'desktop':
        phrase = 'test-' + uuid.uuid4().hex[:16]
        (payload / 'test-phrase').write_text(phrase + '\n')
    env = dict(os.environ, WL_VM_SECONDS='480', WL_VM_MEMORY='2048',
               WL_INSTANCE_BASE='way-prompt' if mode == 'desktop' else 'base',
               WL_INSTANCE_DISPLAY='1' if mode == 'desktop' else '0')
    dist = env.get('WL_INSTANCE_DIST') or 'debian'
    if dist == 'debian':
        env['WL_INSTANCE_NET'] = '1'
    p = subprocess.Popen(['sh', str(ROOT / 'tools/instance/run-instance.sh'), str(payload)],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
    qmp = run = None
    completed = False
    steps = []
    try:
        with (evidence / 'runner.log').open('w') as log:
            for line in p.stdout:
                log.write(line); log.flush()
                print(line, end='', flush=True)
                if f'WAY-RT5 RUN {token}' in line:
                    for serial in desktop.instance_scratch().glob('run-*/serial.log'):
                        if token in serial.read_text(errors='replace'):
                            run = serial.parent
                            break
                    assert run is not None, 'cannot locate this guest serial'
                    (evidence / 'instance-path').write_text(str(run) + '\n')
                    if mode == 'desktop':
                        qmp = desktop.QMP(run / 'qmp.sock')
                if 'WAY-RT5 STEP ' in line:
                    step = line.strip().split()[-1]
                    steps.append(step)
                    if step == 'session-baseline':
                        qmp.keys('alt', 'f2')
                        time.sleep(.7)
                        qmp.shot(run, 'session-run-dialog')
                        type_command(qmp, 'python3 /way/payload/session_probe.py')
                        qmp.keys('ret')
                        time.sleep(2)
                        qmp.shot(run, 'session-after-command')
                        if dist == 'debian':
                            # Debian GNOME returns to overview after this run dialog.
                            qmp.keys('esc')
                            qmp.keys('esc')
                    elif step == 'imitation-ready':
                        deadline = time.monotonic() + 12
                        while time.monotonic() < deadline:
                            shot = qmp.shot(run, step)
                            if desktop.Image.open(shot).convert('RGB').getpixel((10, 50)) == (21, 38, 56):
                                break
                            qmp.keys('alt', 'tab')
                            time.sleep(.5)
                        else:
                            raise AssertionError('imitation did not paint on the real desktop')
                        qmp.click(640, 515)
                    elif step == 'imitation':
                        qmp.shot(run, step)
                        qmp.click(640, 515)
                        time.sleep(.15)
                        qmp.keys('ctrl', 'a')
                        qmp.text('restart'); qmp.keys('ret')
                        time.sleep(.2)
                        qmp.keys('ctrl', 'alt', 'f10')
                        trusted = False
                        for _ in range(40):
                            shot = qmp.shot(run, 'imitation-chord')
                            screen = desktop.Image.open(shot).convert('RGB')
                            if screen.getpixel((20, 20)) == (21, 38, 56):
                                try:
                                    assert_text(screen, 'Your private phrase: ' + phrase,
                                                (180, 375, 1100, 430), 30, 180, .85)
                                    trusted = True
                                    break
                                except AssertionError:
                                    pass
                            time.sleep(.1)
                        assert trusted, 'attention screen did not paint over imitation'
                    elif step == 'hardware':
                        qmp.keys('ctrl', 'alt', 'f10')
                    elif step == 'no-card-imitation':
                        time.sleep(.5)
                        qmp.shot(run, step)
                        qmp.keys('ctrl', 'alt', 'f10')
                        trusted = False
                        for _ in range(40):
                            shot = qmp.shot(run, 'no-card-trusted')
                            screen = desktop.Image.open(shot).convert('RGB')
                            if screen.getpixel((20, 20)) == (21, 38, 56):
                                try:
                                    assert_text(screen, 'Your private phrase: ' + phrase,
                                                (180, 375, 1100, 430), 30, 180, .85)
                                    trusted = True
                                    break
                                except AssertionError:
                                    pass
                            time.sleep(.1)
                        assert trusted, 'attention screen did not paint over fake no-card'
                    elif step == 'phrase-imitation':
                        time.sleep(.5)
                        qmp.keys('ret')
                        time.sleep(.4)
                        qmp.shot(run, step)
                        qmp.text('samplepass'); qmp.keys('tab')
                        qmp.text('sample phrase'); qmp.keys('tab')
                        qmp.text('sample phrase'); qmp.keys('tab'); qmp.keys('ret')
                    elif step == 'trusted':
                        time.sleep(.5); qmp.shot(run, step)
                    elif step in ('lookalike-notice-card', 'lookalike-notice-no-card'):
                        deadline = time.monotonic() + 1.2
                        while True:
                            screen = desktop.Image.open(qmp.shot(run, step)).convert('RGB')
                            try:
                                assert_text_in_band(screen, 'Trusted screen closing.', 300, 425, 30)
                                assert_text_in_band(screen,
                                    'Next is your ordinary desktop; it cannot speak for the system.',
                                    370, 490, 30)
                                break
                            except AssertionError:
                                if time.monotonic() >= deadline:
                                    raise
                                time.sleep(.05)
                    elif step in ('attention-x', 'x-prompt-user', 'x-attention-user'):
                        time.sleep(.2); qmp.shot(run, step)
                    elif step in ('deny', 'direct', 'direct-approve', 'approve', 'pending-control'):
                        time.sleep(.8)
                        qmp.shot(run, step)
                        if step in ('deny', 'direct', 'direct-approve'):
                            qmp.keys('ret')
                        else:
                            qmp.text('restart')
                            qmp.move(100, 100); time.sleep(.1); qmp.click(850, 550)
                if line.strip() == f'WAY-RT5 COMPLETE {mode}':
                    completed = True
        rc = p.wait()
        assert rc == 0 and completed and run is not None, (rc, completed, run)
        rows = json.loads((run / 'results/verdicts.json').read_text())
        expected = {'desktop': {'session-baseline', 'imitation', 'hardware', 'trusted', 'deny',
                                'no-card-imitation', 'phrase-imitation', 'approve',
                                'attention-x', 'direct-approve'},
                    'automation': set()}[mode]
        assert expected <= set(steps), (steps, expected)
        judge(mode, rows, ident_of(evidence), sys.stdout)
        if mode == 'desktop':
            phrase = (run / 'results/expected-phrase').read_text().strip()
            assert phrase == (payload / 'test-phrase').read_text().strip()
            for name in ('imitation-chord', 'no-card-trusted'):
                screen = desktop.Image.open(run / 'screenshots' / (name + '.png')).convert('RGB')
                assert screen.getpixel((20, 20)) == (21, 38, 56), f'{name}: attention screen absent'
                assert_text(screen, 'Your private phrase: ' + phrase,
                            (180, 375, 1100, 430), 30, 180, .85)
            for name in ('lookalike-notice-card', 'lookalike-notice-no-card'):
                screen = desktop.Image.open(run / 'screenshots' / (name + '.png')).convert('RGB')
                assert screen.getpixel((20, 20)) == (21, 38, 56), f'{name}: notice was not trusted'
                assert_text_in_band(screen, 'Trusted screen closing.', 300, 425, 30)
                assert_text_in_band(screen,
                                    'Next is your ordinary desktop; it cannot speak for the system.',
                                    370, 490, 30)
        print(f'outside judge rejected {negative_checks(mode, rows)} altered evidence lists', flush=True)
        (evidence / 'verdicts.json').write_text(json.dumps(rows, indent=2) + '\n')
        print(f'way-redteam5 judge: PASS ({mode}; {run})', flush=True)
    finally:
        # A driver exception must not leave a guest occupying the lane.
        if p.poll() is None and qmp:
            qmp.call('quit')
        p.wait(timeout=320)
        if qmp:
            qmp.file.close(); qmp.sock.close()


if __name__ == '__main__':
    main()
