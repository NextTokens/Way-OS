#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Outside judge: the only phrase input is the real SAK kiosk in QEMU."""
import importlib.util
import os
from pathlib import Path
import re
import secrets
import sys
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('image_walk', ROOT / 'tests/way-image/walk.py')
walk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(walk)
from phrase_image import assert_phrase, assert_text, text_score


def trusted_screen(boot, name, phrase):
    boot.qmp.keys('ctrl', 'alt', 'f10')
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        image = walk.desktop.Image.open(boot.shot(name)).convert('RGB')
        if image.getpixel((20, 20)) == (21, 38, 56):
            assert_phrase(image, phrase, card=False)
            return
        time.sleep(.2)
    raise AssertionError('trusted attention screen did not appear')


def restore(boot, name):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        image = walk.desktop.Image.open(boot.shot(name)).convert('RGB')
        if image.getpixel((20, 20)) != (21, 38, 56) and image.getpixel((640, 400))[0] > 35:
            time.sleep(1)
            return
        time.sleep(.2)
    raise AssertionError('trusted screen did not restore the desktop')


def edit(boot, current, desired, password, name):
    trusted_screen(boot, name + '-before', current)
    boot.qmp.click(640, 725)
    time.sleep(.3)
    boot.shot(name + '-form')
    if not password:
        boot.qmp.click(640, 470)
        time.sleep(.3)
        boot.shot(name + '-submitted')
        boot.qmp.click(640, 525)
        restore(boot, name + '-return')
        return
    time.sleep(.5)
    boot.qmp.click(400, 318)
    boot.type(password)
    time.sleep(1)
    boot.qmp.click(400, 365)
    boot.type(desired)
    time.sleep(1)
    boot.qmp.click(400, 413)
    boot.type(desired)
    time.sleep(1)
    boot.shot(name + '-filled')
    boot.qmp.click(640, 465)
    time.sleep(.5)
    boot.shot(name + '-submitted')
    if password == 'wrongpassword':
        message = 'Password refused. Press Ctrl+Alt+F10 to try again.'
        region = (100, 560, 1180, 630)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            image = walk.desktop.Image.open(boot.shot(name + '-refused')).convert('RGB')
            if text_score(image, message, region, 30, 180) >= .8:
                assert_text(image, message, region, 30, 180, .8)
                break
            time.sleep(.1)
        else:
            raise AssertionError('wrong password refusal was not visible on the trusted screen')
    restore(boot, name + '-return')
    boot.command('journalctl -b -u way-phrase.service --no-pager')


def main():
    medium = Path(sys.argv[1]).resolve()
    run = Path(os.environ.get('WL_PHRASE_SCRATCH', ROOT / 'local/tmp/way-phrase')) / ('change-' + secrets.token_hex(4))
    run.mkdir(parents=True)
    print(f'way-phrase evidence: {run}', flush=True)
    disk = run / 'installed.qcow2'
    walk.install(medium, disk)
    password = 'walk' + secrets.token_hex(8)
    first = walk.fresh_phrase()
    second = walk.fresh_phrase()
    while second == first:
        second = walk.fresh_phrase()
    boot = walk.Boot(disk, run / 'guest')
    try:
        boot.setup(password, 'yes', 'yes')
        boot.login(password)
        boot.graphical_login(password)
        boot.command('test ! -r /etc/way-prompt/indicators/$(id -u)')
        boot.command('test ! -x /run/way-prompt')
        def invocation():
            return re.search(r'(?m)^[0-9a-f]{32}$',
                             boot.command('systemctl show way-w1-harmless -p InvocationID --value'))[0]
        before = invocation()
        boot.command('systemctl start --no-block way-image-restart.service')
        time.sleep(6)
        assert invocation() == before, 'card without a phrase executed'
        no_phrase_card = boot.command('journalctl -b -u way-image-restart --no-pager')
        assert 'outcome status=-11' in no_phrase_card, 'card without a phrase was not denied'
        boot.set_phrase(password, first)
        edit(boot, first, second, '', '01-no-password')
        trusted_screen(boot, '02-after-no-password', first)
        restore(boot, '02-after-no-password-return')
        edit(boot, first, second, 'wrongpassword', '03-wrong-password')
        trusted_screen(boot, '04-after-wrong-password', first)
        restore(boot, '04-after-wrong-password-return')
        edit(boot, first, second, password, '05-correct-password')
        trusted_screen(boot, '06-after-change', second)
        restore(boot, '06-after-change-return')
        boot.command('test ! -r /etc/way-prompt/indicators/$(id -u) -a ! -x /run/way-prompt')
        print('way-phrase outside judge: PASS', flush=True)
    finally:
        boot.close()
        disk.unlink(missing_ok=True)


if __name__ == '__main__':
    main()
