#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Judge two accounts through serial setup and physical QMP display input."""
import base64
import importlib.util
import json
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
from phrase_image import assert_phrase, text_score


def nominated_uid(journal):
    # An old nomination does not prove the account still owns the seat.
    # Include session-end records so a withdrawn nomination also fails.
    events = re.findall(r'\[way-session\] session (?:uid=(\d+)\b|ended\b)', journal)
    return events[-1] if events else None


def invocation_id(output):
    match = re.search(r'(?m)^([0-9a-f]{32})$', output)
    return match[1] if match else None


def wait_screen(boot, name, color, seconds=20):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        shot = boot.shot(name)
        image = walk.desktop.Image.open(shot).convert('RGB')
        if image.getpixel((10, 10)) == color:
            return image
        time.sleep(.2)
    raise AssertionError(f'{name} did not appear')


def wait_greeter_users(boot, name):
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        image = walk.desktop.Image.open(boot.shot(name)).convert('RGB')
        if image.width <= 600 or image.height <= 500:
            time.sleep(.2)
            continue
        background = image.getpixel((300, 500))
        if max(background) - min(background) < 5 and 20 <= background[0] <= 45 and \
                image.getpixel((600, 300))[0] > 40 and image.getpixel((600, 395))[0] > 40:
            return
        time.sleep(.2)
    raise AssertionError('two account choices did not appear in the greeter')


def _flat_grey(pixel, low, high):
    return max(pixel) - min(pixel) <= 6 and low <= pixel[0] <= high


def quick_settings_open(image):
    """The shell's quick-settings menu (the system menu at the top right) is open: its panel's
    flat grey where the desktop shows the wallpaper (calibrated on the stack's Part 2 screenshots,
    03-system-menu-*.png: (54, 54, 58) open, the wallpaper's blue before)."""
    return all(_flat_grey(image.getpixel(point), 40, 70) for point in ((920, 100), (1000, 60), (1100, 140)))


def power_menu_open(image):
    """The power submenu is open in it: its card, and its last item, Switch User…, read where the
    walk then clicks (04-power-menu-*.png)."""
    return _flat_grey(image.getpixel((1040, 350)), 60, 95) and \
        text_score(image, 'Switch User…', (905, 348, 1030, 372), 15, 160) > .9


def wait_menu(boot, name, ready):
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        image = walk.desktop.Image.open(boot.shot(name)).convert('RGB')
        if ready(image):
            return
        time.sleep(.2)
    raise AssertionError(f'{name} did not open')


def wait_password_prompt(boot, name, label):
    if label == 'Password':
        # GDM's generic placeholder has different glyph metrics from the
        # password-change prompts; its accent-coloured entry border is the stable cue.
        # Under Adwaita (the WayLinux brand) the focused entry spans x 467-813 with its top
        # border at y 471-472 on the centre column (stack Part 2, 01-user-a-password.png);
        # (503, 489), the distributor theme's border point, now falls on the placeholder text.
        ready = lambda im: any(walk.screens.accent_pixel(im.getpixel((640, y))) for y in range(462, 486)) and \
                           45 < im.getpixel((640, 489))[0] < 80
    elif walk.BASE == 'ubuntu':
        # The label is the entry's placeholder; under Adwaita it starts at x 478, after the
        # cursor at 477, and the entry's reveal icon starts at 785 (06-password-change.png).
        ready = lambda im: text_score(im, label, (480, 475, 760, 502), 15, 150) > .8
    else:
        # GDM 48 on the Debian image: the entry is narrower (x 503 to 776), the cursor at 513 and
        # the reveal icon from 748, the placeholder grey. Its glyphs are compared in the image's
        # own interface font only: with the DejaVu Sans fallback at another size, 'New password'
        # also fits 'Current password' (0.835 against 0.851); in Cantarell only the right label
        # fits (0.839 at size 14, every other label 0).
        ready = lambda im: ui_text_score(im, label, (516, 475, 740, 502), 15, 120) > .8
    boot.wait_screen(name, ready)


def ui_text_score(image, label, region, size, threshold):
    """text_score in the walked image's interface font alone (walk.guest_ui_font), without the
    DejaVu Sans fallback; 0 when the image named no interface font."""
    fonts = walk.phrase_image.FONTS
    own = [font for font in fonts if not font.endswith('DejaVuSans.ttf')]
    if not own:
        return 0.0
    saved = fonts[:]
    try:
        fonts[:] = own
        return text_score(image, label, region, size, threshold)
    finally:
        fonts[:] = saved


def wait_armed(boot, name, noun=None):
    boot.wait_screen(name, lambda im: (noun is None or boot.noun_visible(im, noun)) and
                     (lambda r, g, b: g > r + 20 and g > b + 15)
                     (*im.getpixel((670, 535))), timeout=8)


def main():
    medium = Path(sys.argv[1]).resolve()
    run = Path(os.environ.get('WL_SEATS_SCRATCH', ROOT / 'local/tmp/way-seats')) / ('walk-' + secrets.token_hex(4))
    run.mkdir(parents=True)
    print(f'way-seats evidence: {run}', flush=True)
    disk = run / 'installed.qcow2'
    walk.install(medium, disk)
    password_a = 'walk' + secrets.token_hex(8)
    password_b = 'walk' + secrets.token_hex(8)
    password_b_new = 'changed' + secrets.token_hex(8)
    boot = walk.Boot(disk, run / 'users')
    try:
        boot.phrase = walk.fresh_phrase()
        phrase_b = walk.fresh_phrase()
        while phrase_b == boot.phrase:
            phrase_b = walk.fresh_phrase()
        boot.wait('Choose a password for wayuser')
        boot.send(password_a)
        boot.wait('Repeat password:')
        boot.send(password_a)
        boot.wait(re.escape('Enable AI questions when a provider is configured? [yes/no]:'))
        boot.send('yes')
        boot.wait(re.escape('Enable agent automation? [yes/no]:'))
        boot.send('yes')
        boot.wait(re.escape('Add a second local user now? [yes/no]:'))
        boot.send('yes')
        boot.wait('Second local user name:')
        boot.send('Invalid Name')
        boot.wait('Use an unused name')
        boot.wait('Second local user name:')
        boot.send('wayuser2')
        boot.wait('Choose a password for wayuser2')
        boot.send(password_b)
        boot.wait('Repeat password:')
        boot.send(password_b)
        boot.wait('login:')
        boot.cursor -= len('login:')
        boot.login(password_a)
        boot.command('id wayuser2')
        assert re.search(r'^way-system-agent:[^:]*:61112:61112:',
                         boot.command('getent passwd way-system-agent'), re.M)
        wait_greeter_users(boot, '01-two-user-greeter')
        boot.qmp.click(630, 300)
        wait_password_prompt(boot, '01-user-a-password', 'Password')
        boot.type_gdm_password(password_a, 'user-a-password')
        boot.qmp.keys('ret')
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            if re.search(r'^\d+$', boot.command('pgrep -u wayuser -x gnome-shell', expected=None), re.M):
                break
            time.sleep(1)
        else:
            raise AssertionError('first graphical account did not log in')
        boot.wait_desktop('02-user-a-desktop', from_login=True)
        boot.set_phrase(password_a, boot.phrase)
        boot.shot('02-user-a-desktop')
        uid_a = re.search(r'^\d+$', boot.command('id -u wayuser'), re.M)[0]
        uid_b = re.search(r'^\d+$', boot.command('id -u wayuser2'), re.M)[0]
        assert uid_a != uid_b
        boot.wait_journal('way-image-session', lambda data: f'session uid={uid_a}' in data,
                          'first account session nomination')
        boot.command('systemctl show way-ask.service wayllm-broker.service '
                     '-p ActiveState -p SubState -p Result -p NRestarts -p InvocationID '
                     '-p ExecMainStatus -p MemoryCurrent', expected=None)
        boot.qmp.click(1240, 15)
        wait_menu(boot, '03-system-menu', quick_settings_open)
        boot.qmp.click(1235, 75)
        wait_menu(boot, '04-power-menu', power_menu_open)
        boot.qmp.click(970, 355)
        wait_greeter_users(boot, '05-switch-greeter')
        boot.qmp.click(630, 395)
        wait_password_prompt(boot, '05-user-b-password', 'Password')
        boot.type_gdm_password(password_b, 'user-b-password')
        boot.qmp.keys('ret')
        wait_password_prompt(boot, '06-password-change', 'Current password')
        boot.type_gdm_password(password_b, 'user-b-current')
        boot.qmp.keys('ret')
        wait_password_prompt(boot, '06-new-password', 'New password')
        boot.type_gdm_password(password_b_new, 'user-b-new')
        boot.qmp.keys('ret')
        wait_password_prompt(boot, '06-repeat-password', 'Retype new password')
        boot.type_gdm_password(password_b_new, 'user-b-repeat')
        boot.qmp.keys('ret')
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            if re.search(r'^\d+$', boot.command('pgrep -u wayuser2 -x gnome-shell', expected=None), re.M):
                break
            time.sleep(1)
        else:
            raise AssertionError('second graphical account did not log in')
        boot.wait_desktop('06-user-b-desktop', from_login=True)
        boot.set_phrase(password_b_new, phrase_b)
        boot.shot('06-user-b-desktop')
        boot.wait_journal('way-image-session', lambda data: f'session uid={uid_b}' in data,
                          'second account session nomination')
        deadline = time.monotonic() + 12
        while True:
            sessions = boot.command('loginctl list-sessions --no-legend')
            match = re.search(rf'^(\S+)\s+{uid_b}\s+\S+\s+seat0\b', sessions, re.M)
            if match and 'yes' in boot.command(f'loginctl show-session {match[1]} -p Active --value'):
                break
            if time.monotonic() > deadline:
                raise AssertionError(f'second session did not become active: {sessions}')
            time.sleep(.5)
        assert re.search(rf'\b{uid_a}\b.*seat0', sessions) and re.search(rf'\b{uid_b}\b.*seat0', sessions)
        # A's serial login is still alive, but cannot nominate or answer B's card.
        boot.command('test ! -r /dev/way-consent -a ! -w /dev/way')
        denied_unit = boot.command('systemctl --no-ask-password start way-seats-restart@wayuser2.service; rc=$?; printf "unit_rc=%s\\n" "$rc"; test "$rc" -ne 0')
        # systemd's words for the same refusal (polkit asks for interactive authentication, which
        # --no-ask-password forbids): 259 on the default base, 257 on the Debian base.
        assert ('Access denied as the requested operation requires interactive authentication' in denied_unit or
                'Failed to start way-seats-restart@wayuser2.service: Interactive authentication required.' in denied_unit), \
            denied_unit
        boot.command('test -z "$(systemctl show way-seats-restart@wayuser2.service -p InvocationID --value)"')
        denied_uid = boot.command(f'/usr/lib/way-w1/way-launch agent --uid {uid_b} /usr/bin/true; rc=$?; printf "agent_rc=%s\\n" "$rc"; test "$rc" -eq 2')
        assert 'invalid agent uid' in denied_uid and 'agent_rc=2' in denied_uid
        boot.wait_journal('way-image-session', lambda data: nominated_uid(data) == uid_b,
                          'second account remains nominated after denied agent launch')
        boot.command('systemctl show way-ask.service wayllm-broker.service '
                     '-p ActiveState -p SubState -p Result -p NRestarts -p InvocationID '
                     '-p ExecMainStatus -p MemoryCurrent', expected=None)
        # The serial account is A; ask B's actual graphical session for its
        # extension state and read the result back through the serial login.
        boot.qmp.keys('ctrl', 'alt', 't')
        boot.wait_terminal('wayuser2', '07-user-b-extension-terminal')
        boot.type('gnome-extensions info way-desktop@waylinux >/tmp/way-walkfix-b-extension-info 2>&1\n')
        info_command = 'cat /tmp/way-walkfix-b-extension-info'
        boot.wait_command(info_command,
            lambda data: re.search(r'(?im)^\s*State:\s*ACTIVE\s*$', data) is not None,
            'second account active desktop extension')
        boot.type('exit\n')
        boot.wait_desktop('07-user-b-before-ask')
        refreshes = iter(range(1, 10))

        def refresh_b_extension_info():
            # B's extension state at failure time, written atomically with a tag
            # so the diagnostics cannot show the answer from before the hotkey.
            tag = f'refresh-{next(refreshes)}'
            boot.qmp.keys('esc')
            boot.qmp.keys('ctrl', 'alt', 't')
            boot.wait_terminal('wayuser2', f'07-user-b-extension-{tag}')
            boot.type('gnome-extensions info way-desktop@waylinux >/tmp/way-walkfix-b-extension-info.new 2>&1; '
                      f'echo {tag} >>/tmp/way-walkfix-b-extension-info.new; '
                      'mv /tmp/way-walkfix-b-extension-info.new /tmp/way-walkfix-b-extension-info\n')
            boot.wait_command(info_command, lambda data: tag in data,
                              f'second account extension info {tag}')
            boot.type('exit\n')
            boot.wait_desktop(f'07-user-b-after-{tag}')
        boot.open_ask('07-user-b-ask-open', info_command, refresh_b_extension_info)
        boot.type('hello from second user\n')
        try:
            boot.wait_screen('07-user-b-ask', lambda im: sum(g > r + 25 and b > r + 15
                for r, g, b in (im.getpixel((x, y)) for x in range(115, 210)
                                for y in range(530, 765))) > 50)
        except AssertionError:
            # The visible error now includes the exact transport errno. Keep
            # the screenshot beside service state and complete boot journals.
            boot.shot('07-user-b-ask-error')
            boot.command('systemctl status way-ask.service wayllm-broker.service --no-pager', expected=None)
            boot.command('systemctl show way-ask.service wayllm-broker.service '
                         '-p ActiveState -p SubState -p Result -p NRestarts -p InvocationID '
                         '-p ExecMainStatus -p MemoryCurrent', expected=None)
            boot.command('journalctl -b -u way-ask.service -u wayllm-broker.service '
                         '--no-pager -o short-monotonic', expected=None)
            boot.command("journalctl -b -k --no-pager -g 'Out of memory|oom-kill|Killed process'",
                         expected=None)
            boot.command('ls -l /run/way-ask', expected=None)
            raise
        boot.qmp.keys('esc')
        boot.wait_desktop('07-user-b-ask-closed')
        plane_before = boot.command('journalctl -b -u way-w1-plane --no-pager')
        refusals_before = plane_before.count('consent raise refused: rc=-6')
        boot.command('systemctl --no-ask-password start --no-block way-image-restart.service')
        boot.wait_journal('way-image-restart', lambda data: 'reply status=-13' in data,
                          'inactive account restart refusal')
        boot.command('systemctl is-active --quiet way-image-session.service')
        boot.wait_journal('way-image-session', lambda data: nominated_uid(data) == uid_b,
                          'second account remains nominated after inactive restart')
        plane_after = boot.wait_journal('way-w1-plane',
            lambda data: data.count('consent raise refused: rc=-6') >= refusals_before + 1,
            'fresh inactive-session refusal')
        assert plane_after.count('consent raise refused: rc=-6') == refusals_before + 1, \
            'inactive A request lacked a fresh session-mismatch refusal'
        assert not re.search(rf'asker_uid={uid_a}\b', plane_after)
        assert walk.desktop.Image.open(boot.shot('08-no-foreign-card')).convert('RGB').getpixel((10, 10)) != (21, 38, 56)
        boot.qmp.keys('ctrl', 'alt', 'f10')
        image = wait_screen(boot, '09-user-b-attention', (21, 38, 56))
        assert_phrase(image, phrase_b, card=False)
        boot.command(f'test ! -r /etc/way-prompt/indicators/{uid_b} -a ! -x /run/way-prompt')
        refused_phrase = boot.command(f'cat /etc/way-prompt/indicators/{uid_b}', expected=1)
        assert 'Permission denied' in refused_phrase
        refused_socket = boot.command('python3 -c "import socket; s=socket.socket(socket.AF_UNIX); s.connect(\'/run/way-prompt/phrase.sock\')"', expected=1)
        assert 'PermissionError' in refused_socket
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            if walk.desktop.Image.open(boot.shot('10-user-b-return')).convert('RGB').getpixel((10, 10)) != (21, 38, 56):
                break
            time.sleep(.2)
        else:
            raise AssertionError('attention screen did not restore second user')
        initial = invocation_id(boot.command(
            'systemctl show way-w1-harmless -p InvocationID --value'))
        boot.qmp.keys('ctrl', 'alt', 't')
        boot.wait_terminal('wayuser2', '11-user-b-terminal')
        approvals_before = boot.command('journalctl -b -u way-image-session --no-pager').count('action=APPROVE result=1')
        boot.type('way-restart-demo\n')
        image = wait_screen(boot, '11-user-b-card', (21, 38, 56))
        assert_phrase(image, phrase_b, card=True)
        boot.qmp.keys('ctrl', 'alt', 'f10')
        image = wait_screen(boot, '12-attention-keeps-b-card', (21, 38, 56))
        assert_phrase(image, phrase_b, card=True)
        boot.type('restart')
        wait_armed(boot, '12-user-b-armed', 'restart')
        boot.click_approve()
        boot.wait_decision(approvals_before, 1, 'second account approval')
        boot.wait_command('systemctl show way-w1-harmless -p InvocationID --value',
                          lambda data: invocation_id(data) not in (None, initial),
                          'second account harmless start')
        own_unit = boot.wait_journal('way-seats-restart@wayuser2',
            lambda data: 'outcome status=0' in data and
                         'Finished way-seats-restart@wayuser2.service' in data,
            'second account approved restart')
        assert 'Starting way-seats-restart@wayuser2.service' in own_unit
        assert 'outcome status=0' in own_unit and 'Finished way-seats-restart@wayuser2.service' in own_unit
        # A positive control: B's own unit really started under the same policy
        # that refused A's attempt above.
        probe = '''#!/bin/sh
umask 022
exec >/tmp/way-seats-b-probe.log 2>&1
while systemctl is-active --quiet way-prompt-kiosk.service; do sleep .1; done
while ! systemctl is-active --quiet way-prompt-kiosk.service; do sleep .1; done
id -u
cat /proc/self/cgroup
if systemctl is-active --quiet way-prompt-kiosk.service; then echo card-active; fi
python3 -c 'import socket; s=socket.socket(socket.AF_UNIX); s.connect("/run/way-prompt/ui.sock")'
echo probe-complete
'''
        encoded = base64.b64encode(probe.encode()).decode()
        boot.command(f'printf %s {encoded} | base64 -d >/tmp/way-seats-b-probe.sh; chmod 755 /tmp/way-seats-b-probe.sh')
        boot.wait_terminal('wayuser2', '12-user-b-probe-terminal')
        boot.type('sh /tmp/way-seats-b-probe.sh\n')
        probe_process = boot.wait_command('pgrep -a -u wayuser2 -f way-seats-b-probe.sh',
                                          lambda data: 'sh /tmp/way-seats-b-probe.sh' in data,
                                          'second account probe process')
        assert 'sh /tmp/way-seats-b-probe.sh' in probe_process, probe_process
        probe_cgroup = boot.command('cat /proc/$(pgrep -u wayuser2 -f way-seats-b-probe.sh | head -n 1)/cgroup')
        assert f'user-{uid_b}.slice' in probe_cgroup, probe_cgroup
        audit = boot.audit_check()
        assert 'VERIFIED' in audit
        assert re.search(rf'^\d+ [^\n]* consent-issued subject=\d+/{uid_a}/agent\b[^\n]* uid={uid_a}\b', audit, re.M)
        assert not re.search(rf'agentd\.consent\.raise[^\n]*asker_uid={uid_a}\b', audit)
        assert re.search(rf'^\d+ [^\n]* consent-issued subject=\d+/{uid_b}/agent\b[^\n]* uid={uid_b}\b', audit, re.M)
        assert re.search(rf'^\d+ [^\n]* asker_uid={uid_b}\b', audit, re.M)
        boot.qmp.click(1240, 15)
        wait_menu(boot, '13-system-menu', quick_settings_open)
        boot.qmp.click(1235, 75)
        wait_menu(boot, '13-power-menu', power_menu_open)
        boot.qmp.click(970, 355)
        wait_greeter_users(boot, '13-return-greeter')
        boot.qmp.click(630, 300)
        wait_password_prompt(boot, '13-user-a-password', 'Password')
        boot.type_gdm_password(password_a, 'user-a-return')
        boot.qmp.keys('ret')
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            sessions = boot.command('loginctl list-sessions --no-legend')
            match = re.search(rf'^(\S+)\s+{uid_a}\s+\S+\s+seat0\b', sessions, re.M)
            if match and 'yes' in boot.command(f'loginctl show-session {match[1]} -p Active --value'):
                break
            time.sleep(.5)
        else:
            raise AssertionError('first desktop did not resume through greeter')
        boot.wait_desktop('14-user-a-restored')
        boot.qmp.keys('ctrl', 'alt', 'f10')
        image = wait_screen(boot, '15-user-a-attention', (21, 38, 56))
        assert_phrase(image, boot.phrase, card=False)
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            if walk.desktop.Image.open(boot.shot('15-user-a-return')).convert('RGB').getpixel((10, 10)) != (21, 38, 56):
                break
            time.sleep(.2)
        else:
            raise AssertionError('attention screen did not restore first user')
        # A owns this card. B's still-running graphical-session process tries
        # the socket while the kiosk is active and A's serial slice is frozen.
        boot.qmp.keys('ctrl', 'alt', 't')
        boot.wait_terminal('wayuser', '16-user-a-terminal')
        boot.type('way-restart-demo\n')
        image = wait_screen(boot, '16-user-a-card', (21, 38, 56))
        assert_phrase(image, boot.phrase, card=True)
        wait_armed(boot, '16-user-a-armed')
        boot.qmp.keys('ret')
        denied = boot.wait_command('cat /tmp/way-seats-b-probe.log',
            lambda data: 'probe-complete' in data, 'cross-account probe result')
        assert re.search(rf'(?m)^{uid_b}$', denied) and f'user-{uid_b}.slice' in denied, denied
        assert 'card-active' in denied and 'PermissionError: [Errno 13]' in denied \
            and 'probe-complete' in denied, denied
        boot.kernel_log()
        print('way-seats outside judge: PASS', flush=True)
        (run / 'verdict.json').write_text(json.dumps({'verdict': 'PASS', 'two_users': True,
            'greeter_switch': True, 'cross_user_refused': True, 'per_user_attention': True,
            'second_user_approval': True}, indent=2) + '\n')
    finally:
        boot.close()
        disk.unlink(missing_ok=True)


if __name__ == '__main__':
    main()
