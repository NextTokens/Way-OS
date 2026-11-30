#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Outside judge: QMP virtual hardware input, independent screenshots and outcomes.
No connection to the host display or any host desktop bus.
"""
import json
import os
import re
from PIL import Image, ImageChops
from pathlib import Path
import socket
import subprocess
import sys
import time
import uuid

ROOT = Path(os.path.abspath(__file__)).parents[2]   # as invoked: a short link keeps socket paths short

def instance_scratch():
    """The run folders of the chosen base (WL_INSTANCE_DIST), as tools/instance/base.sh names them."""
    return Path(subprocess.check_output(
        ['sh', '-c', 'WL=$1; . "$WL/tools/instance/base.sh"; printf %s "$INSTANCE_SCRATCH"', 'sh', str(ROOT)],
        text=True))


class QMP:
    def __init__(self, path):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(4)
        # From inside the run folder, by the socket's relative name, as QEMU made it
        # (tools/instance/boot.sh): a run folder in a deep checkout can be longer than a socket
        # address may be (107 bytes). The working folder is put back at once.
        back = os.open('.', os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.chdir(Path(path).parent)
            self.sock.connect(Path(path).name)
        finally:
            os.fchdir(back)
            os.close(back)
        self.file = self.sock.makefile('rwb', buffering=0)
        self.file.readline()
        self.call('qmp_capabilities')

    def call(self, command, **arguments):
        self.file.write(json.dumps({'execute': command, 'arguments': arguments}).encode() + b'\n')
        while True:
            result = json.loads(self.file.readline())
            if 'error' in result:
                raise RuntimeError(result)
            if 'return' in result:
                return result['return']

    def keys(self, *keys, hold=20):
        self.call('send-key', keys=[{'type': 'qcode', 'data': k} for k in keys], **{'hold-time': hold})
        time.sleep((hold + 15) / 1000)

    def text(self, text):
        for char in text:
            self.keys('spc' if char == ' ' else char, hold=10)

    def move(self, x, y):
        self.call('input-send-event', events=[
            {'type': 'abs', 'data': {'axis': 'x', 'value': round(x * 32767 / 1279)}},
            {'type': 'abs', 'data': {'axis': 'y', 'value': round(y * 32767 / 799)}}])

    def click(self, x=710, y=542):
        self.move(x, y)
        self.call('input-send-event', events=[{'type': 'btn', 'data': {'down': True, 'button': 'left'}}])
        time.sleep(.015)
        self.call('input-send-event', events=[{'type': 'btn', 'data': {'down': False, 'button': 'left'}}])

    def shot(self, run, name):
        out = run / 'screenshots' / f'{name}.png'
        out.parent.mkdir(exist_ok=True)
        self.call('screendump', filename=str(out), format='png')
        print(f'SCREENSHOT {out}', flush=True)
        return out


def verify(run):
    images = {path.stem: Image.open(path).convert('RGB') for path in (run / 'screenshots').glob('*.png')}
    assert len(images) == 4 and all(im.size == (1280, 800) for im in images.values())
    bar = (100, 433, 1180, 780)
    assert ImageChops.difference(images['01-desktop'].crop(bar), images['02-ask-open'].crop(bar)).getbbox()
    assert not ImageChops.difference(images['01-desktop'].crop(bar), images['04-ask-closed'].crop(bar)).getbbox(), 'Escape did not close bar'
    answer = images['03-labelled-answer']
    rows = []
    for y in range(568, 752):
        if any(g > r + 25 and b > r + 15 for r, g, b in [answer.getpixel((x, y)) for x in range(122, 195)]):
            if not rows or y > rows[-1][-1] + 1:
                rows.append([])
            rows[-1].append(y)
    assert len(rows) >= 8, 'labelled answer rows missing'
    assert not (run / 'results' / 'presenter.log').exists(), 'old presenter ran'
    evidence = {'screenshots': 4, 'visible_labelled_rows': len(rows), 'old_dialog_absent': True}
    (run / 'results' / 'outside-judge.json').write_text(json.dumps(evidence, indent=2) + '\n')
    print('outside Ask Bar and absence checks: PASS', evidence)


def main():
    payload = Path(sys.argv[1])
    token = uuid.uuid4().hex
    (payload / 'run-id').write_text(token + '\n')
    env = os.environ.copy()
    env.update(WL_INSTANCE_BASE='desktop', WL_INSTANCE_DISPLAY='1', WL_VM_MEMORY='2048', WL_VM_SECONDS='180')
    # Without WL_KERNEL_OUT, run-instance.sh boots the instance variant (built when absent).
    process = subprocess.Popen(['sh', str(ROOT / 'tools/instance/run-instance.sh'), str(payload)],
                               env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    run = None
    qmp = None
    completed = False
    for line in process.stdout:
        print(line, end='', flush=True)
        if f'WAY-DESKTOP RUN {token}' in line:
            for path in instance_scratch().glob('run-*/serial.log'):
                if token in path.read_text(errors='replace'):
                    run = path.parent
                    break
            assert run, 'own instance not found'
            qmp = QMP(run / 'qmp.sock')
        if 'WAY-DESKTOP STEP ' not in line:
            continue
        step = line.strip().split()[-1]
        if step == 'ask':
            qmp.shot(run, '01-desktop')
            qmp.keys('meta_l', 'slash')
            time.sleep(.4)
            qmp.shot(run, '02-ask-open')
            qmp.text('hello kernel')
            qmp.keys('ret')
        elif step == 'answer':
            time.sleep(.6)
            qmp.shot(run, '03-labelled-answer')
            qmp.keys('esc')
            time.sleep(.2)
            qmp.shot(run, '04-ask-closed')
            completed = True
    rc = process.wait()
    if qmp:
        qmp.file.close()
        qmp.sock.close()
    if rc or not completed:
        raise SystemExit(f'desktop outside judge: FAIL (instance={rc}, completed={completed})')
    verify(run)
    print(f'desktop outside judge: PASS ({run})')

if __name__ == '__main__':
    main()
