#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""QMP supplies only the physical side of the comparison."""
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import time
import uuid
from PIL import Image, ImageChops

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('desktop_qmp', ROOT / 'tests/way-desktop/drive.py')
desktop = importlib.util.module_from_spec(spec)
spec.loader.exec_module(desktop)
payload = Path(sys.argv[1])
token = uuid.uuid4().hex
(payload / 'run-id').write_text(token + '\n')
env = os.environ.copy()
env.update(WL_INSTANCE_BASE='way-prompt', WL_INSTANCE_DISPLAY='1', WL_VM_MEMORY='2048', WL_VM_SECONDS='180')
process = subprocess.Popen(['sh', str(ROOT / 'tools/instance/run-instance.sh'), str(payload)], env=env,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
run = qmp = None
complete = False
for line in process.stdout:
    print(line, end='', flush=True)
    if f'WAY-SAK RUN {token}' in line:
        for path in (ROOT / 'local/tmp/way-instance').glob('run-*/serial.log'):
            if token in path.read_text(errors='replace'):
                run = path.parent
                break
        assert run
        qmp = desktop.QMP(run / 'qmp.sock')
    if 'WAY-SAK STEP ' not in line:
        continue
    step = line.strip().split()[-1]
    if step == 'baseline':
        qmp.shot(run, '01-desktop')
    elif step == 'trigger-no-card':
        qmp.keys('ctrl', 'alt', 'f10')
    elif step == 'no-card-visible':
        deadline = time.monotonic() + 2
        while True:
            shot = qmp.shot(run, '02-no-card')
            if Image.open(shot).convert('RGB').getpixel((20, 20)) == (21, 38, 56):
                break
            if time.monotonic() >= deadline:
                raise AssertionError('trusted no-card screen never painted')
            time.sleep(.1)
    elif step == 'restored':
        baseline = Image.open(run / 'screenshots/01-desktop.png').convert('RGB')
        region = (80, 100, 1100, 700)
        deadline = time.monotonic() + 3
        while True:
            shot = qmp.shot(run, '03-restored')
            restored = Image.open(shot).convert('RGB')
            if not ImageChops.difference(baseline.crop(region), restored.crop(region)).getbbox():
                break
            if time.monotonic() >= deadline:
                raise AssertionError('desktop framebuffer did not restore')
            time.sleep(.1)
    elif step == 'card-visible':
        qmp.keys('ctrl', 'alt', 'f10')
        qmp.shot(run, '04-real-card')
        qmp.keys('ret')
    elif step == 'done':
        complete = True
rc = process.wait()
if qmp:
    qmp.file.close(); qmp.sock.close()
if rc or not complete:
    raise SystemExit(f'way-sak outside judge: FAIL (instance={rc}, completed={complete}, run={run})')
images = {p.stem: Image.open(p).convert('RGB') for p in (run / 'screenshots').glob('*.png')}
assert set(images) == {'01-desktop', '02-no-card', '03-restored', '04-real-card'}
assert images['02-no-card'].getpixel((20, 20)) == (21, 38, 56)
assert images['04-real-card'].getpixel((20, 20)) == (21, 38, 56)
assert ImageChops.difference(images['01-desktop'], images['02-no-card']).getbbox()
assert not ImageChops.difference(images['01-desktop'].crop((80, 100, 1100, 700)),
                                 images['03-restored'].crop((80, 100, 1100, 700))).getbbox()
assert (run / 'results/sak-journal.log').read_text().count('WAY-SAK trusted input') == 2
print(f'way-sak outside judge: PASS ({run})')
