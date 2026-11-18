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
from phrase_image import assert_phrase, assert_text, assert_text_in_band, text_score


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
    boot.wait_desktop(name)


def focus_field(boot, name, x, y):
    boot.qmp.click(x, y)
    boot.wait_screen(name, lambda im: im.getpixel((138, y - 16))[2] >
                     im.getpixel((138, y - 16))[0] + 30)


def edit(boot, current, desired, password, name):
    opened_at = time.monotonic()
    trusted_screen(boot, name + '-before', current)
    boot.qmp.click(640, 725)
    boot.wait_screen(name + '-form', lambda im: min(im.getpixel((200, 318))) > 220)
    if not password:
        boot.qmp.click(640, 470)
        image = boot.wait_screen(name + '-submitted', lambda im: text_score(
            im, 'Check the password and matching 8–40 character phrase.',
            (100, 560, 1180, 620), 30, 180) > .9)
        assert_text_in_band(image,
                            'Approvals and phrase changes never ask for your password or phrase in a desktop window.',
                            690, 795, 18)
        boot.qmp.click(640, 525)
        restore(boot, name + '-return')
        return
    focus_field(boot, name + '-password-focus', 400, 318)
    boot.type_masked(password, 318, name + '-password')
    focus_field(boot, name + '-phrase-focus', 400, 365)
    boot.type_masked(desired, 365, name + '-phrase')
    focus_field(boot, name + '-repeat-focus', 400, 413)
    boot.type_masked(desired, 413, name + '-repeat')
    # Keep the real editor connected past the SAK helper's first five seconds.
    remaining = 6 - (time.monotonic() - opened_at)
    if remaining > 0:
        time.sleep(remaining)
    boot.shot(name + '-filled')
    boot.qmp.click(640, 465)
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
    boot.wait_journal('way-phrase.service', lambda data: 'way-phrase' in data,
                      'phrase service journal')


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
        boot.wait_journal('way-image-restart', lambda data: 'outcome status=-11' in data,
                          'card denied without a phrase', timeout=15)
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
        cgroup = '/sys/fs/cgroup/system.slice/way-sak.service'
        resource = boot.command(
            f'printf "WAY-SAK-RESOURCE %s %s\\n" '
            f'"$(cat {cgroup}/pids.peak)" "$(cat {cgroup}/memory.peak)"')
        peak = re.search(r'(?m)^WAY-SAK-RESOURCE (\d+) (\d+)$', resource)
        assert peak, 'installed SAK cgroup peak counters missing'
        tasks, memory = map(int, peak.groups())
        assert tasks < 16 and memory < 16 * 1024 * 1024, (tasks, memory)
        print(f'way-phrase installed SAK peak during phrase entry: '
              f'tasks={tasks} memory_bytes={memory}', flush=True)
        boot.kernel_log()
        print('way-phrase outside judge: PASS', flush=True)
    finally:
        boot.close()
        disk.unlink(missing_ok=True)


if __name__ == '__main__':
    main()
