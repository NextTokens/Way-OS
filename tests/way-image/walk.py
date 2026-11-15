#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Judge an installed system using its serial login and virtual display only.
No payload disk, guest test unit, direct-kernel boot or product testing API.
"""
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import subprocess
import sys
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('desktop_driver', ROOT / 'tests/way-desktop/drive.py')
desktop = importlib.util.module_from_spec(spec)
spec.loader.exec_module(desktop)
sys.path.insert(0, str(ROOT / 'tests/way-sak'))
from phrase_image import assert_text


def fresh_phrase():
    return 'SAK-' + ''.join(secrets.choice('MO') for _ in range(20))

class Boot:
    def __init__(self, disk, run):
        self.run = run
        run.mkdir()
        self.log = run / 'serial.log'
        self.output = (run / 'boot.log').open('wb')
        env = dict(os.environ, WL_INSTANCE_DISK_BOOT='1', WL_INSTANCE_CONSOLE='1',
                   WL_INSTANCE_DISPLAY='1', WL_VM_SECONDS='300', WL_VM_MEMORY='3072')
        self.process = subprocess.Popen(['sh', str(ROOT / 'tools/instance/boot.sh'),
            'way-image', str(disk), str(self.log)], env=env, stdin=subprocess.PIPE,
            stdout=self.output, stderr=subprocess.STDOUT)
        self.cursor = 0
        self.number = 0
        self.qmp = None
        self.wait_path(run / 'qmp.sock')
        self.qmp = desktop.QMP(run / 'qmp.sock')

    def text(self):
        # Keep cursors in the append-only stream: stripping an incomplete OSC
        # during polling would make earlier offsets move when its tail arrives.
        return self.log.read_text(errors='replace').replace('\r', '') if self.log.exists() else ''

    @staticmethod
    def clean(raw):
        # Distribution shells emit OSC command metadata and bracketed-paste CSI.
        raw = re.sub(r'\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)', '', raw)
        return re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]', '', raw)

    def wait_path(self, path):
        deadline = time.monotonic() + 30
        while not path.exists():
            if time.monotonic() > deadline or self.process.poll() is not None:
                raise AssertionError(f'guest did not start: {self.run}')
            time.sleep(.05)

    def wait(self, pattern, timeout=60):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            found = re.search(pattern, self.text()[self.cursor:], re.M)
            if found:
                data = self.text()[self.cursor:self.cursor + found.end()]
                self.cursor += found.end()
                return data
            if self.process.poll() is not None:
                break
            time.sleep(.05)
        raise AssertionError(f'timed out waiting for {pattern!r}; see {self.log}')

    def send(self, line):
        self.process.stdin.write((line + '\n').encode())
        self.process.stdin.flush()

    def setup(self, password, ai, agents):
        self.wait('Choose a password for wayuser')
        self.send(password)
        self.wait('Repeat password:')
        self.send(password)
        self.wait(re.escape('Enable local AI features? [yes/no]:'))
        self.send(ai)
        self.wait(re.escape('Enable agent automation? [yes/no]:'))
        self.send(agents)
        self.wait(re.escape('Add a second local user now? [yes/no]:'))
        self.send('no')
        # getty can take over the serial TTY between bytes of the final line.
        self.wait('login:')
        self.cursor -= len('login:')
        self.setup_choices = (ai, agents)
        print(f'first boot: account created, AI={ai}, agents={agents}', flush=True)

    def login(self, password):
        self.wait('login:')
        self.send('wayuser')
        self.wait('Password:')
        self.send(password)
        self.wait(r'wayuser@[^\n]+\$ ')
        self.send('stty -echo')
        time.sleep(.1)
        self.command('id -u')
        if hasattr(self, 'setup_choices'):
            ai, agents = ('enabled' if value == 'yes' else 'disabled'
                          for value in self.setup_choices)
            setup = self.command('cat /etc/way/setup')
            assert f'recorded=1\nai={ai}\nagents={agents}\n' in setup
        print('serial password login: PASS', flush=True)

    def command(self, command, expected=0, timeout=30):
        self.number += 1
        marker = f'WAY-CMD-{self.number}'
        self.cursor = len(self.text())
        self.send(command + f"; printf '\\n{marker}:%s\\n' \"$?\"")
        data = self.clean(self.wait(rf'^\s*{marker}:(\d+)\n', timeout))
        status = int(re.search(rf'{marker}:(\d+)\n', data)[1])
        if expected is not None and status != expected:
            raise AssertionError(f'command {command!r} exited {status}, expected {expected}: {data}')
        with (self.run / 'commands.log').open('a') as file:
            file.write(f'$ {command}\n{data}\n')
        return data

    def type(self, value):
        keys = {' ': 'spc', '-': 'minus', '.': 'dot', '/': 'slash', '=': 'equal',
                '\n': 'ret', ';': 'semicolon', ',': 'comma'}
        shifted = {'_': 'minus', '>': 'dot', ':': 'semicolon', '"': 'apostrophe'}
        for char in value:
            if char in shifted:
                self.qmp.keys('shift', shifted[char], hold=12)
            elif char.isupper():
                self.qmp.keys('shift', char.lower(), hold=12)
            else:
                self.qmp.keys(keys.get(char, char), hold=12)

    def shot(self, name):
        return self.qmp.shot(self.run, name)

    def graphical_login(self, password):
        # The first-boot account can appear in GDM after its greeter starts.
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            shot = self.shot('01-login')
            if desktop.Image.open(shot).convert('RGB').getpixel((640, 350))[0] > 45:
                break
            time.sleep(.25)
        else:
            raise AssertionError('first-boot user did not appear in greeter')
        self.qmp.keys('ret')
        time.sleep(2)
        self.type(password)
        self.qmp.keys('ret')
        deadline = time.monotonic() + 40
        while time.monotonic() < deadline:
            text = self.command('pgrep -u wayuser -x gnome-shell', expected=None)
            if re.search(r'^\d+$', text, re.M):
                time.sleep(4)
                self.shot('02-desktop')
                uid = re.search(r'^\d+$', self.command('id -u wayuser'), re.M)[0]
                assert f'session uid={uid}' in self.command('journalctl -b -u way-image-session --no-pager')
                print('graphical password login and nominated presenter: PASS', flush=True)
                return
            time.sleep(1)
        raise AssertionError('graphical login failed')

    def set_phrase(self, password, phrase):
        self.qmp.keys('ctrl', 'alt', 'f10')
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            image = desktop.Image.open(self.shot('00-no-phrase')).convert('RGB')
            if image.getpixel((20, 20)) == (21, 38, 56):
                assert_text(image, 'No phrase set. Do not approve.',
                            (180, 375, 1100, 430), 30, 180, .8)
                break
            time.sleep(.1)
        else:
            raise AssertionError('trusted no-phrase screen did not appear')
        self.qmp.click(640, 725)
        time.sleep(.3)
        self.shot('00-phrase-form')
        self.type(password)
        time.sleep(.5)
        self.qmp.keys('tab')
        self.type(phrase)
        time.sleep(.5)
        self.qmp.keys('tab')
        self.type(phrase)
        time.sleep(1)
        self.qmp.keys('tab')
        self.qmp.keys('ret')
        time.sleep(1)
        self.shot('00-phrase-result')
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if desktop.Image.open(self.shot('00-phrase-return')).convert('RGB').getpixel((20, 20)) != (21, 38, 56):
                break
            time.sleep(.2)
        else:
            raise AssertionError('phrase screen did not restore desktop')
        self.command('test ! -x /run/way-prompt -a ! -r /etc/way-prompt/indicators/$(id -u)')
        self.command('journalctl -b -u way-sak.service --no-pager')
        self.qmp.keys('ctrl', 'alt', 'f10')
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            image = desktop.Image.open(self.shot('00-phrase-check')).convert('RGB')
            if image.getpixel((20, 20)) == (21, 38, 56):
                from phrase_image import assert_phrase
                assert_phrase(image, phrase, card=False)
                break
            time.sleep(.2)
        else:
            raise AssertionError('trusted phrase check did not appear')
        time.sleep(6)

    def poweroff(self):
        self.send('systemctl poweroff')
        rc = self.process.wait(timeout=30)
        assert rc == 0, f'guest did not power itself off: {rc}'
        print('guest powered itself off: PASS', flush=True)

    def desktop_poweroff(self):
        # End the serial login so the desktop does not need authorization to
        # terminate another session. The remaining input is virtual hardware.
        self.send('exit')
        self.wait('login:')
        self.qmp.keys('ctrl', 'alt', 't')
        time.sleep(1)
        self.type('gnome-session-quit --power-off\n')
        time.sleep(1)
        shot = self.shot('08-power-dialog')
        im = desktop.Image.open(shot).convert('RGB')
        bottom = max(y for y in range(300, 650) if min(im.getpixel((640, y))) > 220)
        self.qmp.click(730, bottom - 44)
        try:
            rc = self.process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            self.shot('09-power-pending')
            raise AssertionError('desktop power-off confirmation did not end the guest')
        assert rc == 0, f'power-off returned {rc}'
        print('desktop power-off confirmation ended the guest: PASS', flush=True)

    def close(self):
        if self.process.poll() is None and self.qmp:
            try:
                self.qmp.call('quit')
            except (OSError, ValueError):
                pass
        self.process.wait(timeout=30)
        if self.qmp:
            self.qmp.file.close()
            self.qmp.sock.close()
        self.output.close()

def install(medium, target):
    info = json.loads(subprocess.check_output(['qemu-img', 'info', '--output=json', str(medium)]))
    subprocess.run(['qemu-img', 'create', '-q', '-f', 'qcow2', str(target), str(info['virtual-size'])], check=True)
    subprocess.run(['python3', str(ROOT / 'image/install.py'), str(medium), str(target)], check=True)
    # An installed disk is no longer blank; the installer must refuse it.
    refused = subprocess.run(['python3', str(ROOT / 'image/install.py'), str(medium), str(target)], capture_output=True)
    assert refused.returncode and b'target is not blank' in refused.stderr

def on_walk(boot, password):
    boot.setup(password, 'yes', 'yes')
    boot.login(password)
    assert '7.3.4-way' in boot.command('uname -r')
    assert 'running' in boot.command('systemctl is-system-running --wait')
    assert 'ai=enabled' in boot.command('cat /etc/way/setup')
    boot.command('test -c /dev/way -a -c /dev/way-consent -a -c /dev/way-store -a -c /dev/way-engine -a -c /dev/way-decide')
    boot.command('test ! -r /dev/way-consent -a ! -w /dev/way -a ! -x /run/way-prompt')
    answer = boot.command('ai --provider mock hello kernel')
    assert '[AI MOCK]' in answer
    assert re.search(r'^active$', boot.command('systemctl is-active way-sak.service'), re.M)
    boot.qmp.keys('ctrl', 'alt', 'f10')
    deadline = time.monotonic() + 4
    while time.monotonic() < deadline:
        shot = boot.shot('00-greeter-attention')
        image = desktop.Image.open(shot).convert('RGB')
        if image.getpixel((20, 20)) == (21, 38, 56):
            # No account owns the greeter, so it must not disclose a user's phrase.
            assert_text(image, 'No local user is active.', (180, 375, 1100, 430), 30, 180, .85)
            break
        time.sleep(.1)
    else:
        raise AssertionError('secure attention did not appear over the greeter')
    deadline = time.monotonic() + 7
    while time.monotonic() < deadline:
        shot = boot.shot('00-greeter-return')
        if desktop.Image.open(shot).convert('RGB').getpixel((20, 20)) != (21, 38, 56):
            break
        time.sleep(.1)
    else:
        raise AssertionError('secure attention did not return to the greeter')
    print('greeter secure attention and private phrase: PASS', flush=True)
    boot.graphical_login(password)
    boot.phrase = fresh_phrase()
    boot.set_phrase(password, boot.phrase)
    # Desktop terminal commands must affect the session and never the serial TTY.
    before = len(boot.text())
    boot.qmp.keys('ctrl', 'alt', 't')
    time.sleep(2)
    boot.type('echo way-image-terminal; echo way-image-terminal > /home/wayuser/terminal-witness\n')
    time.sleep(.5)
    boot.shot('03-terminal')
    assert 'way-image-terminal' not in boot.text()[before:]
    assert 'way-image-terminal' in boot.command('cat /home/wayuser/terminal-witness')
    boot.type('exit\n')
    time.sleep(.4)
    boot.qmp.keys('meta_l', 'slash')
    time.sleep(.4)
    boot.type('hello kernel\n')
    time.sleep(1.5)
    shot = boot.shot('04-ask')
    im = desktop.Image.open(shot).convert('RGB')
    green = sum(g > r + 25 and b > r + 15 for r, g, b in
                (im.getpixel((x, y)) for x in range(115, 210) for y in range(530, 765)))
    assert green > 50, 'labelled mock answer not visible in the Ask Bar'
    boot.qmp.keys('esc')
    initial = boot.command('systemctl show way-w1-harmless -p InvocationID --value')
    boot.command('systemctl start --no-block way-image-restart.service')
    # A VT switch can leave a black frame while the kiosk compositor starts.
    # Wait for the card before typing the approval noun into the new session.
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        shot = boot.shot('05-consent')
        pixel = desktop.Image.open(shot).convert('RGB').getpixel((10, 10))
        if pixel == (21, 38, 56):
            break
        time.sleep(.25)
    else:
        raise AssertionError('consent card did not appear after VT switch')
    boot.type('restart')
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        shot = boot.shot('06-armed')
        r, g, b = desktop.Image.open(shot).convert('RGB').getpixel((670, 535))
        if g > r + 20 and g > b + 15:
            break
        time.sleep(.2)
    else:
        raise AssertionError('consent button never became visibly armed')
    boot.qmp.move(100, 100)
    time.sleep(.05)
    boot.qmp.click(850, 550)
    time.sleep(2)
    boot.shot('07-approved')
    result = boot.command('journalctl -b -u way-image-restart --no-pager')
    assert 'outcome status=0' in result and result.count('repoll status=0') == 2
    prompt = boot.command('journalctl -b -u way-image-session --no-pager')
    assert 'frozen=yes' in prompt and 'action=APPROVE result=1' in prompt
    assert boot.command('systemctl show way-w1-harmless -p InvocationID --value') != initial
    starts = boot.command("journalctl -b -u way-w1-harmless --no-pager | grep -c 'Started way-w1-harmless.service'")
    assert re.search(r'^2$', starts, re.M), starts
    audit = boot.command('way-audit-check')
    assert 'VERIFIED' in audit and 'UNANCHORED' not in audit and 'FAILED' not in audit
    assert 'history: complete since boot' in audit
    assert 'dropped: 0 events in 0 gap records, 0 not yet stated' in audit
    for kind in ('consent-issued', 'consent-shown', 'consent-answered', 'consent-redeemed'):
        assert kind in audit, f'audit missing {kind}'
    assert 'running' in boot.command('systemctl is-system-running --wait')
    print('AI, desktop terminal, Ask Bar, one approved restart, TPM audit: PASS', flush=True)
    boot.desktop_poweroff()

def off_walk(boot, password):
    boot.setup(password, 'no', 'no')
    boot.login(password)
    assert 'AI is off' in boot.command('ai hello kernel', expected=1)
    # Bypass ai and the answer route: a direct protocol client still gets denied.
    code = "import socket,struct;s=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET);s.connect('/run/way-ask/wayllm-broker.sock');s.send(struct.pack('<HHIQIIII16s48s',3,17,1,0,32,0,0,5,b'mock',b'')+b'hello');r=s.recv(4096);print('direct-broker-status='+str(struct.unpack_from('<i',r,8)[0]));assert struct.unpack_from('<i',r,8)[0]==-11"
    assert 'direct-broker-status=-11' in boot.command('python3 -c ' + shlex.quote(code))
    boot.command('way-restart-demo', expected=1)
    assert 'reply status=-14' in boot.command('journalctl -b -u way-image-restart --no-pager')
    assert re.search(r'^1$', boot.command("journalctl -b -u way-w1-harmless --no-pager | grep -c 'Started way-w1-harmless.service'"), re.M)
    print('disabled AI and direct broker refused; disabled agent gate refused: PASS', flush=True)
    boot.poweroff()

def main():
    medium = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(os.environ.get('WL_IMAGE_OUT', ROOT / 'local/build/way-image')) / 'way-test.qcow2'
    run = Path(os.environ.get('WL_IMAGE_SCRATCH', ROOT / 'local/tmp/way-image')) / ('walk-' + time.strftime('%Y%m%d-%H%M%S') + '-' + secrets.token_hex(3))
    run.mkdir()
    print(f'way-image walk evidence: {run}', flush=True)
    start = time.monotonic()
    password = 'walk' + secrets.token_hex(8)  # generated per test; never printed or tracked
    disk = run / 'installed.qcow2'
    install(medium, disk)
    boot = Boot(disk, run / 'enabled')
    try:
        on_walk(boot, password)
    finally:
        boot.close()
    boot = Boot(disk, run / 'returning')
    try:
        boot.login(password)
        assert 'Choose a password' not in boot.text() and 'Enable local AI' not in boot.text()
        assert '[AI MOCK]' in boot.command('ai hello again')
        assert 'ai=enabled\nagents=enabled' in boot.command('cat /etc/way/setup')
        assert 'boots=2' in boot.command('way-audit-check')
        boot.poweroff()
    finally:
        boot.close()
    off_disk = run / 'disabled.qcow2'
    install(medium, off_disk)
    boot = Boot(off_disk, run / 'disabled')
    try:
        off_walk(boot, password)
    finally:
        boot.close()
    elapsed = round(time.monotonic() - start, 1)
    (run / 'verdict.json').write_text(json.dumps({'verdict': 'PASS', 'seconds': elapsed,
        'disk_boot': True, 'payload_disks': 0, 'returning_boot': True,
        'ai_disabled_refused': True, 'agents_disabled_refused': True}, indent=2) + '\n')
    print(f'way-image outside judge: PASS ({elapsed}s; {run})')

if __name__ == '__main__':
    main()
