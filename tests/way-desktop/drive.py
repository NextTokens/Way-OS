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
    assert len(images) == 10 and all(im.size == (1280, 800) for im in images.values())
    # Inspect the rendered pixels, without asking the extension for its state.
    bar = (100, 433, 1180, 780)
    assert ImageChops.difference(images['01-desktop'].crop(bar), images['02-ask-open'].crop(bar)).getbbox()
    assert not ImageChops.difference(images['01-desktop'].crop(bar), images['04-ask-closed'].crop(bar)).getbbox(), 'Escape did not close bar'
    answer = images['03-labelled-answer']
    # Each visible mock row must have coloured glyphs in its prefix column.
    # The screenshots retain the actual label text for visual inspection.
    rows = []
    for y in range(568, 752):
        if any(g > r + 25 and b > r + 15 for r, g, b in [answer.getpixel((x, y)) for x in range(122, 195)]):
            if not rows or y > rows[-1][-1] + 1:
                rows.append([])
            rows[-1].append(y)
    assert len(rows) >= 8, 'labelled answer rows missing'
    modal = (270, 200, 1008, 418)
    before = images['07-wrong-noun']
    covered = images['08-window-below-modal']
    assert not ImageChops.difference(before.crop(modal), covered.crop(modal)).getbbox(), 'ordinary window covered the card'
    assert ImageChops.difference(before.crop((0, 60, 250, 740)), covered.crop((0, 60, 250, 740))).getbbox(), 'cover attempt did not change background'
    results = run / 'results'
    presenter = (results / 'presenter.log').read_text()
    early = re.search(r'action=APPROVE result=0 age_ms=(\d+) status=Wait for the approval to arm', presenter)
    assert early and int(early[1]) < 600, 'early click did not reach the helper inside 600 ms'
    approvals = re.findall(r'action=APPROVE result=1 age_ms=(\d+) status=Approved', presenter)
    assert len(approvals) == 1 and int(approvals[0]) >= 600
    assert 'action=DENY result=1' in presenter and 'type the verb noun' in presenter
    assert (results / 'starts').read_text().splitlines() == ['start', 'start'], 'service restart count'
    assert 'outcome status=-11' in (results / 'denied.log').read_text()
    approved = (results / 'approved.log').read_text()
    assert 'outcome status=0' in approved and approved.count('repoll status=0') == 2
    assert (results / 'baseline.log').read_text().count('REACHABLE socket=') == 3
    confined = (results / 'confinement.log').read_text()
    assert confined.count('DENIED socket=') == 4 and 'DENIED /dev/uinput errno=13' in confined
    assert 'refused non-Shell peer' in (results / 'auth.log').read_text()
    probe = (results / 'x-probe.log').read_text()
    xtest = 'shown' if re.search(r"own X window [1-9][0-9]* time", probe) else 'not shown (positive control failed)'
    evidence = {'xtest_card_case': xtest,
                'screenshots': 10, 'visible_labelled_rows': len(rows), 'early_click_ms': int(early[1]),
                'successful_approvals': 1, 'service_restarts': 1, 'repeat_polls': 2,
                'input_paths_denied': 5, 'modal_survived_cover_attempt': True}
    (results / 'outside-judge.json').write_text(json.dumps(evidence, indent=2) + '\n')
    print('outside pixel and outcome checks: PASS', evidence)
    return xtest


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
        elif step == 'first-request':
            qmp.move(710, 542)
        elif step == 'early':
            start = time.monotonic()
            qmp.click()
            qmp.shot(run, '05-early-click')
            print(f'EARLY QMP event and screenshot in {1000*(time.monotonic()-start):.0f} ms', flush=True)
            time.sleep(.8)
            qmp.text('restart')
            qmp.keys('tab')
            qmp.shot(run, '06-noun-enter-denies')
            qmp.keys('ret')
        elif step == 'wrong-noun':
            time.sleep(.8)
            qmp.text('wrong')
            qmp.click()
            time.sleep(.2)
            qmp.shot(run, '07-wrong-noun')
        elif step == 'cover':
            time.sleep(.5)
            qmp.shot(run, '08-window-below-modal')
            # The entry keeps keyboard focus while an ordinary client asks for it.
            qmp.keys('ctrl', 'a')
            qmp.text('restart')
            qmp.shot(run, '09-armed-confirmation')
            qmp.click()
        elif step == 'done':
            time.sleep(.4)
            qmp.shot(run, '10-approved')
            completed = True
    rc = process.wait()
    if qmp:
        qmp.file.close()
        qmp.sock.close()
    if rc or not completed:
        raise SystemExit(f'desktop outside judge: FAIL (instance={rc}, completed={completed})')
    xtest = verify(run)
    # The final verdict names what it does not cover (the XTEST case where its control failed).
    shown = '' if xtest == 'shown' else 'XTEST not shown; '
    print(f'desktop outside judge: PASS ({shown}{run})')

if __name__ == '__main__':
    main()
