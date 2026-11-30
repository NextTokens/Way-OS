#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Only QMP virtual hardware events; never a connection to the host desktop."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import uuid
from PIL import Image, ImageChops
sys.dont_write_bytecode = True
from verify import verify
ROOT = Path(os.path.abspath(__file__)).parents[2]   # as invoked: a short link keeps socket paths short
spec = importlib.util.spec_from_file_location('desktop_qmp', ROOT / 'tests/way-desktop/drive.py')
desktop = importlib.util.module_from_spec(spec)
spec.loader.exec_module(desktop)
payload = Path(sys.argv[1])
token = uuid.uuid4().hex
(payload / 'run-id').write_text(token + '\n')
env = os.environ.copy()
# 300 s: payload limit 240 s (run-instance.sh: less 60), over 2x its 112 s on an idle host; 180 s ran out under load.
env.update(WL_INSTANCE_BASE='way-prompt', WL_INSTANCE_DISPLAY='1', WL_VM_MEMORY='2048', WL_VM_SECONDS='300')
# Without WL_KERNEL_OUT, run-instance.sh boots the instance variant (built when absent).
process = subprocess.Popen(['sh', str(ROOT / 'tools/instance/run-instance.sh'), str(payload)], env=env,
    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors='replace')
run = qmp = None
entry_y = button_y = None

def controls(image):
    # The first wide white row is the noun field, the second is DENY. Their
    # centers stay valid for the matching APPROVE button beside DENY.
    rows = []
    start = None
    for y in range(430, 670):
        white = min(image.getpixel((500, y))) > 210
        if white and start is None:
            start = y
        elif not white and start is not None:
            if y - start >= 25:
                rows.append((start + y - 1) // 2)
            start = None
    assert len(rows) >= 2, 'card entry and buttons did not paint'
    return rows[0], rows[1]

complete = False
for line in process.stdout:
    print(line, end='', flush=True)
    if f'WAY-PROMPT RUN {token}' in line:
        for path in desktop.instance_scratch().glob('run-*/serial.log'):
            if token in path.read_text(errors='replace'):
                run = path.parent
                break
        assert run
        qmp = desktop.QMP(run / 'qmp.sock')
    if 'WAY-PROMPT STEP ' not in line:
        continue
    step = line.strip().split()[-1]
    if step == 'desktop':
        qmp.shot(run, '01-desktop')
    elif step == 'deny':
        waiting = Image.open(qmp.shot(run, '02-waiting')).convert('RGB')
        entry_y, button_y = controls(waiting)
        qmp.click(850, button_y)
        time.sleep(.3)
        qmp.shot(run, '02-prompt-deny')
        time.sleep(.65)
        qmp.text('restart')
        qmp.keys('ret')
    elif step == 'card-notice':
        time.sleep(.12)
        qmp.shot(run, '10-card-notice')
    elif step == 'restored':
        baseline = Image.open(run / 'screenshots/01-desktop.png').convert('RGB')
        region = (80, 100, 1100, 700)
        deadline = time.monotonic() + 6
        while True:
            restored = Image.open(qmp.shot(run, '03-restored')).convert('RGB')
            if not ImageChops.difference(baseline.crop(region), restored.crop(region)).getbbox():
                break
            if time.monotonic() >= deadline:
                raise AssertionError('desktop framebuffer did not restore after notice')
            time.sleep(.1)
    elif step == 'approved-notice':
        time.sleep(.12)
        qmp.shot(run, '11-approved-notice')
    elif step == 'approve':
        time.sleep(.7)
        qmp.shot(run, '04-isolated')
        qmp.keys('ctrl', 'alt', 'f2')
        time.sleep(.15)
        qmp.shot(run, '08-vt-switch-refused')
        qmp.text('wrong')
        qmp.move(100, 100)
        time.sleep(.05)
        qmp.click(850, button_y)
        time.sleep(.2)
        qmp.shot(run, '09-wrong-noun')
        qmp.click(330, entry_y)
        qmp.keys('ctrl', 'a')
        qmp.text('restart')
        time.sleep(.15)
        qmp.shot(run, '05-armed')
        qmp.move(100, 100)
        time.sleep(.05)
        qmp.click(850, button_y)
    elif step == 'lookalike':
        deadline = time.monotonic() + 3
        while True:
            shot = Image.open(qmp.shot(run, '06-lookalike-no-token')).convert('RGB')
            if shot.getpixel((30, 30))[0] > 220:
                break
            if time.monotonic() >= deadline:
                raise AssertionError('ordinary desktop look-alike did not paint')
            time.sleep(.1)
    elif step == 'done':
        qmp.shot(run, '07-fallback')
        complete = True
rc = process.wait()
if qmp:
    qmp.file.close(); qmp.sock.close()
if rc or not complete:
    raise SystemExit(f'prompt outside judge: FAIL (instance={rc}, completed={complete}, run={run})')
verify(run)
print(f'prompt outside judge: PASS ({run})')
