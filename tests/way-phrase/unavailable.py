#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Judge the real unavailable attention screen through QMP pixels."""
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import time
import uuid

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('desktop_qmp', ROOT / 'tests/way-desktop/drive.py')
desktop = importlib.util.module_from_spec(spec)
spec.loader.exec_module(desktop)
sys.path.insert(0, str(ROOT / 'tests/way-sak'))
from phrase_image import assert_text

payload = Path(sys.argv[1])
token = uuid.uuid4().hex
(payload / 'run-id').write_text(token + '\n')
env = dict(os.environ, WL_INSTANCE_BASE='way-prompt', WL_INSTANCE_DISPLAY='1',
           WL_VM_MEMORY='2048', WL_VM_SECONDS='180')
process = subprocess.Popen(['sh', str(ROOT / 'tools/instance/run-instance.sh'), str(payload)],
                           env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
run = qmp = None
visible = complete = False
try:
    for line in process.stdout:
        print(line, end='', flush=True)
        if f'WAY-PHRASE UNAVAILABLE TRIGGER {token}' in line:
            for path in (ROOT / 'local/tmp/way-instance').glob('run-*/serial.log'):
                if token in path.read_text(errors='replace'):
                    run = path.parent
                    break
            assert run
            qmp = desktop.QMP(run / 'qmp.sock')
            qmp.keys('ctrl', 'alt', 'f10')
        elif 'WAY-PHRASE UNAVAILABLE VISIBLE' in line:
            assert qmp
            deadline = time.monotonic() + 4
            while True:
                shot = qmp.shot(run, 'unavailable')
                image = desktop.Image.open(shot).convert('RGB')
                if image.getpixel((20, 20)) == (21, 38, 56):
                    break
                if time.monotonic() >= deadline:
                    raise AssertionError('unavailable trusted screen did not paint')
                time.sleep(.1)
            assert_text(image, 'Private phrase unavailable. Do not approve.',
                        (180, 375, 1100, 430), 30, 180, .9)
            visible = True
        elif 'WAY-PHRASE UNAVAILABLE PASS' in line:
            complete = True
finally:
    if qmp:
        qmp.file.close()
        qmp.sock.close()
rc = process.wait()
if rc or not visible or not complete:
    raise SystemExit(f'way-phrase unavailable outside judge: FAIL '
                     f'(instance={rc}, visible={visible}, complete={complete}, run={run})')
print(f'way-phrase unavailable outside judge: PASS ({run})')
