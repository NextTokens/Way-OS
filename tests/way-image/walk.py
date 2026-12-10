#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Judge an installed system using its serial login and virtual display.

The private installed disk gets one test-only root probe unit for live kiosk
introspection; the product medium and its kiosk units remain unchanged.

WL_WALK_SHUTDOWN_STATUS=1 (a diagnosis; unset, empty or 0 is off, any other value is refused):
every private installed disk this walk makes (install(), through install_flush_at_stop) also gets
the test-only manager drop-in tests/way-image/shutdown-status.conf at SHUTDOWN_STATUS_DROPIN, so
that systemd shows its status (each unit it starts and stops, by name, and the job a shutdown
waits on) on the serial console. Off, the private disk gets exactly what it gets without the
switch. Neither way does the medium, or any image build, see the drop-in; the power-off limit
and every verdict are the same (docs/interfaces/way-secureboot.md, "Shutdown status").

WL_WALK_HANG_PROBE=1 (a diagnosis, the same values and rules): the private disks also get the
test-only sysctl drop-in tests/way-image/hang-probe.conf at HANG_PROBE_DROPIN, which allows the
SysRq log level and dumps (the product kernel allows no SysRq function), and a power-off that
did not end within the walk's wait has the guest dump its blocked tasks, every CPU and every
task on the console through SysRq keys (Boot.hang_probe) before the walk fails with the same
line ("Hang probe"). A power-off that ends sends nothing.

WL_IMAGE_SETUP_SCREEN=1 (the same values and rules): the enabled boot answers first boot on the
VM's screen with QMP keys alone (Boot.screen_setup: image/guest/firstboot-screen.js), then shows
that root's login and the owner's name with a guessed password are refused; the disabled boot
still answers on the serial console, the recovery path. Off, both boots use the console as before.
"""
import base64
import hashlib
import importlib.util
import json
import os
from dataclasses import dataclass
from pathlib import Path
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import time
from PIL import ImageOps
# The checkout is ROOT, and every path into it is taken from ROOT, never from this file's place:
# a harness that runs a copy of this walk from its scratch swaps this one line
# (tests/way-agentic/image.sh), so the copy finds the same tools/ and tests/.
ROOT = Path(__file__).resolve().parents[2]
sys.path.append(str(ROOT / 'tools'))
import toolroot_path  # noqa: E402,F401  tools/toolroot-bin first in PATH: the tool root's qemu-img

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location('desktop_driver', ROOT / 'tests/way-desktop/drive.py')
desktop = importlib.util.module_from_spec(spec)
spec.loader.exec_module(desktop)
sys.path.insert(0, str(ROOT / 'tests/way-sak'))
sys.path.insert(0, str(ROOT / 'image'))
from phrase_image import approval_label_visible, assert_text, assert_text_in_band, text_score
import phrase_image
from reproducible import partitions
sys.path.insert(0, str(ROOT / 'tools'))
import readback
spec = importlib.util.spec_from_file_location('screens', ROOT / 'tests/way-image/screens.py')
screens = importlib.util.module_from_spec(spec)
spec.loader.exec_module(screens)
# The base the walked image is built on (image/build.sh, WL_INSTANCE_DIST): debian, the one base,
# whose kernel log is judged with that base's scope too. The disk has a boot partition (since the
# fresh root, unit B3b: image/debian/layout). The earlier base is retired: naming it is refused.
BASE = os.environ.get('WL_INSTANCE_DIST', 'debian')
if BASE == 'ubuntu':
    raise SystemExit('walk: WL_INSTANCE_DIST=' + BASE + ' is the retired earlier base; the walk judges the debian image only')
if BASE != 'debian':
    raise SystemExit(f'walk: WL_INSTANCE_DIST is debian, not {BASE}')
HAS_BOOT = True


# Installed card.js from the prior ASCII, responsive-layout and contrast revisions.
TIMER_ONLY_CARD_SHA256 = {
    '6677085f5af739730706d6b3830d3743660abea5dc41d52dbdd3ea440759e489',
    'fba98c1eb5b9bb58c8aebbf6a9d996ba1ccb7e590b6cc6ee2be32609dd08ec6f',
    '4f409cccd1ac0792d92e8c6a91309f9451ac817161baa75371e1badb8dc43550',
}


def ui_text_score(image, label, region, size, threshold):
    """text_score in the walked image's interface font alone (guest_ui_font), without the DejaVu
    Sans fallback (at another size the fallback let one GDM placeholder fit another's place); 0
    when the image named no interface font."""
    fonts = phrase_image.FONTS
    own = [font for font in fonts if not font.endswith('DejaVuSans.ttf')]
    if not own:
        return 0.0
    saved = fonts[:]
    try:
        fonts[:] = own
        return text_score(image, label, region, size, threshold)
    finally:
        fonts[:] = saved


def greeter_score(image, label, region, size, threshold):
    """The greeter's glyphs, in the image's interface font alone (ui_text_score)."""
    return ui_text_score(image, label, region, size, threshold)


def disk_layout(raw):
    """The walked disk's partitions (reproducible.partitions) in its base's layout."""
    return partitions(raw, HAS_BOOT)


# The partitions a test probe written into the root must leave as they were: the boot (where
# there is one) and EFI partitions.
PROTECTED = ('boot', 'esp') if HAS_BOOT else ('esp',)
# The Debian image's desktop is our wallpaper (the brand, unit B6): its settings, read once over the
# serial login (desktop_brand) and shared by every boot of the walk, must name the brand's
# wallpaper, drawn with "zoom" (what the marker is rendered as). The screen then shows it over the
# centre and both side strips (screens.wallpaper_desktop_visible).
DESKTOP_BRAND = []
DEBIAN_WALLPAPER = f"'file:///usr/share/backgrounds/waylinux/waylinux-{screens.brand.conf()['DESKTOP_WALLPAPER']}.png'"


# The serial console of the Debian image speaks the brand (unit B6): the issue line before each
# login prompt is the brand's PRETTY_NAME, the message of the day is the brand's attribution
# (its not-affiliated sentence; neither of Debian's own motd sentences), and a systemd
# "Welcome to" banner, if one is shown, names no base. The kernel's own log is not this check's.
DEBIAN_MOTD = ('The programs included with the Debian GNU/Linux system', 'Debian GNU/Linux comes with ABSOLUTELY NO WARRANTY')


def serial_brand_faults(text):
    """What in the console text up to the first shell prompt is not the brand's (empty: none)."""
    values = screens.brand.conf(base='debian')
    pretty = values['PRETTY_NAME']
    text = Boot.clean(text.replace('\r', ''))
    faults = []
    issues = [line for line in text.splitlines() if re.search(r' ttyS\d+\s*$', line)]
    if not issues:
        faults.append('no issue line before the login prompt')
    faults += [f'issue line {line.strip()!r} is not the brand\'s' for line in issues
               if not line.startswith(pretty + ' ') or re.search(r'\b(Debian|Ubuntu)\b', line)]
    faults += [f'Debian\'s message of the day: {sentence!r}' for sentence in DEBIAN_MOTD if sentence in text]
    attribution = ' '.join(screens.brand.legal(values, 'debian').split())
    flat = ' '.join(text.split())
    not_affiliated = attribution.split('. ')[-2] if attribution.count('. ') >= 2 else attribution
    if not_affiliated not in flat:
        faults.append(f'the brand\'s attribution is not on the console ({not_affiliated[:60]!r})')
    faults += [f'banner {line.strip()!r}' for line in text.splitlines()
               if 'Welcome to' in line and re.search(r'\b(Debian|Ubuntu)\b', line)]
    return faults

def trusted_notice(image):
    try:
        assert image.getpixel((20, 20)) == (21, 38, 56)
        assert_text_in_band(image, 'Trusted screen closing.', 300, 425, 30)
        assert_text_in_band(image,
                            'Next is your ordinary desktop; it cannot speak for the system.',
                            370, 490, 30)
        return True
    except AssertionError:
        return False


def trusted_advice(image, phrase_set, card=False):
    first = ('This screen shows your private phrase. A screen without it is not the system’s.'
             if phrase_set else
             'Once you set a private phrase, this screen will show it. Then a screen without it is not the system’s.')
    bottom = ('Change your phrase only on the attention screen. Your old phrase is never requested.'
              if card else
              'Change your phrase only here, after the attention key. Your old phrase is never requested.')
    for line in (first,
                 'On a supported keyboard, Ctrl+Alt+F10 brings the real screen from anywhere.',
                 'Approvals and phrase changes never ask for your password or phrase in a desktop window.', bottom):
        assert_text_in_band(image, line, 670 if card else 585,
                            795 if card else 720, 18)


def card_identity(image, principal, account, uid):
    """The kernel's requester above the request-data panel (desktop/prompt/card_state.rs)."""
    assert_text_in_band(image, f'Requesting agent: Way principal #{principal}', 170, 400, 20)
    assert_text_in_band(image, f'Acts for user: {account} (UID {uid})', 195, 430, 20)
    heading = 'REQUEST DETAILS - requester supplied data'
    assert max(text_score(image, heading, (80, y, 1200, y + 22), 16, 180)
               for y in range(200, 419)) >= .95, 'request-data heading missing'
    assert_text_in_band(image, 'Args: way-w1-harmless', 250, 500, 19)


def card_pending(image):
    """The pending state line and a readable deadline beside it, and the denial controls."""
    assert max(text_score(image, 'Card state: PENDING', (80, y, 640, y + 26), 20, 180)
               for y in range(200, 330)) >= .95, 'pending state line missing'
    assert max(text_score(image, f'Expires in {n} s', (640, y, 1200, y + 26), 20, 180)
               for y in range(200, 330) for n in range(1, 121)) >= .95, 'deadline line missing'
    deny = ImageOps.invert(image.crop((240, 521, 628, 576)))
    assert_text_in_band(deny, 'DENY', 0, 55, 21)
    assert_text_in_band(image, 'Enter and Escape always deny.', 576, 620, 16)


def card_closing(image, state):
    """The closing frame and the card's final state under it."""
    try:
        assert trusted_notice(image)
        assert_text_in_band(image, f'Card state: {state}', 400, 520, 30)
        return True
    except AssertionError:
        return False


def partition_digest(raw, extent):
    offset, length = extent
    digest = hashlib.sha256()
    with raw.open('rb') as stream:
        stream.seek(offset)
        while length:
            chunk = stream.read(min(length, 1024 * 1024))
            if not chunk:
                raise ValueError('truncated installed disk partition')
            digest.update(chunk)
            length -= len(chunk)
    return digest.digest()


def install_kiosk_probe(disk, run):
    # Add only a test probe to this private installed copy. The normal login
    # has no root rights, so it reads the probe's root-owned run logs instead.
    raw = run / 'kiosk-probe.raw'
    staged = run / 'kiosk-probe.qcow2'
    raw_tr = os.environ.get('WL_TOOLROOT')
    tr_root = Path(raw_tr) if raw_tr and Path(raw_tr).is_absolute() else ROOT / (raw_tr or 'local/toolroot-debian')
    debugfs = tr_root / 'usr/sbin/debugfs'
    try:
        subprocess.run(['qemu-img', 'convert', '-O', 'raw', '-S', '4k', str(disk), str(raw)], check=True)
        layout = disk_layout(raw)
        protected = {name: partition_digest(raw, layout[name]) for name in PROTECTED}
        root_offset, _ = layout['root']
        volume = f'{raw}?offset={root_offset}'
        for source, target in (
            (ROOT / 'tests/way-prompt/kiosk_isolation.py',
             '/usr/lib/way-prompt/kiosk-isolation-test.py'),
            (ROOT / 'tests/way-image/kiosk-probe.service',
             '/etc/systemd/system/way-kiosk-probe.service'),
        ):
            result = subprocess.run([str(debugfs), '-w', '-R', f'write {source} {target}', volume],
                                    capture_output=True, text=True, check=True)
            assert 'Allocated inode:' in result.stdout, result
        link = '/etc/systemd/system/multi-user.target.wants/way-kiosk-probe.service'
        subprocess.run([str(debugfs), '-w', '-R',
                        f'symlink {link} /etc/systemd/system/way-kiosk-probe.service', volume],
                       check=True, capture_output=True)
        for path in ('/usr/lib/way-prompt/kiosk-isolation-test.py',
                     '/etc/systemd/system/way-kiosk-probe.service', link):
            result = subprocess.run([str(debugfs), '-R', f'stat {path}', volume],
                                    capture_output=True, text=True, check=True)
            assert 'Inode:' in result.stdout, (path, result)
        if disk_layout(raw) != layout or any(partition_digest(raw, layout[name]) != protected[name]
                                             for name in protected):
            raise ValueError('kiosk probe changed a boot or EFI partition')
        subprocess.run(['qemu-img', 'convert', '-O', 'qcow2', '-S', '4k',
                        str(raw), str(staged)], check=True)
        subprocess.run(['qemu-img', 'check', str(staged)], check=True)
        os.replace(staged, disk)
        print('way-image private disk: root kiosk test probe installed', flush=True)
    finally:
        raw.unlink(missing_ok=True)
        staged.unlink(missing_ok=True)


def kiosk_probe_result(boot, label, unit):
    path = f'/run/way-kiosk-probe/{label}.log'
    result = boot.wait_command(f'cat {path} 2>/dev/null',
                               lambda data: 'WAY-KIOSK PASS' in data or 'WAY-KIOSK FAIL' in data,
                               f'{unit} live isolation result', timeout=15)
    assert f'WAY-KIOSK PASS {unit}:' in result and 'WAY-KIOSK FAIL' not in result, result
    print(result, flush=True)


# What a failed walk saves from the guest, as the Secure Boot flake
# investigation did by hand: unit states, seats, the consent and answer
# services' journals, the boot journal and the audit check.
DIAGNOSIS = (
    'systemctl --failed --no-pager; systemctl list-units --all --no-pager "way*" "wayllm*"',
    'systemctl show way-image-session way-w1-plane way-w1-gate wayllm-broker way-ask '
    'way-prompt-kiosk way-sak-kiosk -p Id -p ActiveState -p SubState -p Result -p NRestarts '
    '-p ExecMainStatus -p ActiveEnterTimestampMonotonic',
    'loginctl list-sessions --no-legend; cat /proc/uptime',
    'journalctl -b --no-pager -o short-monotonic -u way-w1-plane -u way-w1-gate '
    '-u way-image-session -u way-image-restart -u way-prompt-kiosk -u way-sak-kiosk | tail -n 300',
    'journalctl -b --no-pager -o short-monotonic -u way-ask -u wayllm-broker -u way-firstboot '
    '| tail -n 120; ls -la /run/way-ask/',
    'journalctl -b --no-pager -o short-monotonic | grep -v "apparmor=" | tail -n 600',
    'way-audit-check 2>&1 | tail -n 80',
)
ANSWER_UNITS = ('wayllm-broker.service', 'way-ask.service')


def fresh_phrase():
    return 'SAK-' + ''.join(secrets.choice('MO') for _ in range(20))

class Boot:
    vm_seconds = 300

    def __init__(self, disk, run):
        self.run = run
        self.disk = disk
        # Private (tools/instance/boot.sh refuses another display folder: whoever can open its
        # control socket drives the instance); no bound on its path: the sockets are made and
        # reached from inside it by their relative names.
        run.mkdir(mode=0o700)
        os.chmod(run, 0o700)
        self.log = run / 'serial.log'
        self.output = (run / 'boot.log').open('wb')
        env = dict(os.environ, WL_INSTANCE_DISK_BOOT='1', WL_INSTANCE_CONSOLE='1',
                   WL_INSTANCE_DISPLAY='1', WL_VM_SECONDS=str(self.vm_seconds),
                   WL_VM_MEMORY='3072')
        self.process = subprocess.Popen(['sh', str(ROOT / 'tools/instance/boot.sh'),
            'way-image', str(disk), str(self.log)], env=env, stdin=subprocess.PIPE,
            stdout=self.output, stderr=subprocess.STDOUT)
        self.cursor = 0
        self.number = 0
        self.qmp = None
        self.logged_in = False
        self.wait_path(run / 'qmp.sock')
        self.qmp = desktop.QMP(run / 'qmp.sock')
        self.watch_input()

    def watch_input(self):
        """Note how long the console was when this walk first gave the guest
        input: a line typed on the serial port, a key or the pointer. The
        product image holds no test code. The walk's private installed disk holds
        two test-only units, both written by the combined installer
        (install_with_kiosk_probe): the kiosk probe, which starts at boot and
        writes its results only under /run/way-kiosk-probe and its journal, and
        the shutdown flush unit, which runs only as the guest goes down and
        writes to the console only when one of its waits runs out. So no test
        text stands on the console above that point (systemd's own status lines
        aside); tools/judge-boot.sh looks there, and
        only there, for the firmware's word that it failed to measure the boot
        (--before-test). Looking at the screen is no input. Every Boot calls
        this once its process and its QMP connection exist."""
        self.acted = None

        def note():
            if self.acted is None:
                self.acted = self.log.stat().st_size if self.log.exists() else 0

        class Noted:
            """The guest's serial input, noting the first write."""
            def __init__(self, stream):
                self._stream = stream

            def write(self, data):
                note()
                return self._stream.write(data)

            def __getattr__(self, name):
                return getattr(self._stream, name)

        self.process.stdin = Noted(self.process.stdin)
        call = self.qmp.call

        def noted_call(command, **arguments):
            if command in ('send-key', 'input-send-event'):
                note()
            return call(command, **arguments)
        self.qmp.call = noted_call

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
        assert 'AI is not configured.' in self.text(), 'first boot did not explain AI mode'
        self.send(password)
        self.wait('Repeat password:')
        self.send(password)
        self.wait(re.escape('Enable AI questions when a provider is configured? [yes/no]:'))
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

    def screen_setup(self, password, ai, agents):
        """First boot answered on the VM's screen with QMP keys alone: the setup screen on the
        trusted screens' background, focus in the owner's password field; Tab walks the fields
        and the yes/no pairs (each starts unchosen), Space chooses, Return finishes. The console
        must say the answers came from the screen; nothing is typed there until the login, and
        then a login as root and as the owner with a guessed password must both be refused."""
        self.wait(re.escape("The same questions are on the VM's screen."))
        self.wait_screen('setup-01-shown', lambda im: im.getpixel((20, 20)) == (21, 38, 56), timeout=90)
        time.sleep(2)  # the presenter connects within its 500 ms retry; Finish is inactive until then
        self.type(password, hold=50)
        self.qmp.keys('tab')
        self.type(password, hold=50)
        for answer in (ai, agents, 'no'):
            self.qmp.keys('tab')  # to Yes; after each answer the focus is on its No
            if answer == 'no':
                self.qmp.keys('tab')
            self.qmp.keys('spc')
            if answer == 'yes':
                self.qmp.keys('tab')
        self.qmp.keys('tab')  # to Finish (the hidden second-user fields take no focus)
        self.shot('setup-02-answered')
        self.qmp.keys('ret')
        self.wait(re.escape('The answers were given on the setup screen.'), timeout=60)
        self.shot('setup-03-done')
        for name, guess in (('root', ''), ('wayuser', 'wayuser')):
            self.wait('login:')
            self.send(name)
            self.wait('Password:')
            self.send(guess)
            self.wait('Login incorrect', timeout=30)
        self.wait('login:')
        self.cursor -= len('login:')
        self.setup_choices = (ai, agents)
        print(f'first boot on the screen: account created, AI={ai}, agents={agents}; '
              'root and a guessed owner password refused', flush=True)

    def login(self, password):
        self.wait('login:')
        self.send('wayuser')
        self.wait('Password:')
        self.send(password)
        self.wait(r'wayuser@[^\n]+\$ ')
        self.send('stty -echo')
        time.sleep(.1)
        self.logged_in = True
        faults = serial_brand_faults(self.text())
        assert not faults, f'the serial console is not the brand\'s: {faults}; see {self.run}'
        print('walk: the serial console speaks the brand (issue, message of the day)', flush=True)
        self.command('id -u')
        # The image/seat walkers can be given an archived medium. Identify its
        # installed UI before a kiosk visit, when the serial account is active.
        card = '/usr/lib/way-prompt/card.js'
        digest = self.command(f'test ! -e {card} || sha256sum {card}').split()
        self.timer_only_card = any(value in TIMER_ONLY_CARD_SHA256 for value in digest)
        if hang_probe_on():
            armed = re.search(r'^(\d+)\s*$', self.command('cat /proc/sys/kernel/sysrq', expected=None), re.M)
            print(f'walk: hang probe: kernel.sysrq is {armed[1] if armed else "unread"} (the drop-in sets 10)', flush=True)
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

    def audit_check(self, timeout=120):
        # The live check waits up to 60 s for a lagging collector. Exit 3 is its
        # inconclusive verdict (collector lag): a failure here, named as such.
        data = self.command('way-audit-check', expected=None, timeout=timeout)
        # The marker of this command (a subclass may run more commands after it).
        status = int(re.findall(r'WAY-CMD-\d+:(\d+)\n', data)[-1])
        if status == 3:
            raise AssertionError(f'way-audit-check inconclusive: collector lag (exit 3): {data}')
        if status != 0:
            raise AssertionError(f'way-audit-check exited {status}, expected 0: {data}')
        return data

    def type(self, value, hold=30):
        keys = {' ': 'spc', '-': 'minus', '.': 'dot', '/': 'slash', '=': 'equal',
                '\n': 'ret', ';': 'semicolon', ',': 'comma'}
        shifted = {'_': 'minus', '>': 'dot', ':': 'semicolon', '"': 'apostrophe',
                   '@': '2', '&': '7'}
        for char in value:
            if char in shifted:
                self.qmp.keys('shift', shifted[char], hold=hold)
            elif char.isupper():
                self.qmp.keys('shift', char.lower(), hold=hold)
            else:
                self.qmp.keys(keys.get(char, char), hold=hold)

    def masked_count(self, name, y, start=145, end=700, bright=False):
        path = self.run / 'screenshots' / f'{name}-input.png'
        path.parent.mkdir(exist_ok=True)
        self.qmp.call('screendump', filename=str(path), format='png')
        image = desktop.Image.open(path).convert('RGB')
        count = 0
        width = 0
        for x in range(start, end):
            pixel = image.getpixel((x, y))
            if min(pixel) > 180 if bright else max(pixel) < 80:
                width += 1
            else:
                count += width >= 4
                width = 0
        return count + (width >= 4), path

    def type_masked(self, value, y, name, start=145, end=700):
        count, _ = self.masked_count(name, y, start, end)
        if count:
            raise AssertionError(f'{name} was not empty before typing: {count} bullets')
        for index, char in enumerate(value):
            for attempt in range(2):
                self.type(char)
                deadline = time.monotonic() + 2
                while time.monotonic() < deadline:
                    count, shot = self.masked_count(name, y, start, end)
                    if count == index + 1:
                        break
                    if count > index + 1:
                        raise AssertionError(f'{name} received extra input at position {index}')
                    time.sleep(.05)
                else:
                    if attempt:
                        raise AssertionError(f'{name} missed input at position {index}; see {shot}')
                    evidence = shot.with_name(f'{name}-missed-{index}.png')
                    shutil.copyfile(shot, evidence)
                    with (self.run / 'commands.log').open('a') as file:
                        file.write(f'GUI input not received: {name} position={index}; '
                                   f'repeat one key after screenshot {evidence.name}\n')
                    continue
                break

    def type_gdm_password(self, value, name):
        # GDM scrolls the masked entry after 17 bullets, so its pixels cannot
        # acknowledge later characters individually. Hold each virtual key
        # long enough for the greeter and require the visible entry to fill.
        self.type(value, hold=70)
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            count, shot = self.masked_count(name, 489, 513, 745, bright=True)
            if count >= min(len(value), 17):
                return
            time.sleep(.1)
        raise AssertionError(f'{name} lacks visible password input; see {shot}')

    def shot(self, name):
        return self.qmp.shot(self.run, name)

    def wait_screen(self, name, ready, timeout=20):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            image = desktop.Image.open(self.shot(name)).convert('RGB')
            if ready(image):
                return image
            if self.process.poll() is not None:
                break
            time.sleep(.2)
        raise AssertionError(f'{name} did not reach its expected screen; see {self.run}')

    def desktop_brand(self):
        """The Debian image's desktop settings, as the logged-in user has them: the brand's
        wallpaper, drawn with "zoom" (a guest that named another picture could otherwise have
        another screen taken for its desktop)."""
        if not DESKTOP_BRAND:
            for key, want in (('picture-uri', DEBIAN_WALLPAPER), ('picture-options', "'zoom'")):
                got = self.command(f'gsettings get org.gnome.desktop.background {key}')
                assert re.search(rf'^{re.escape(want)}$', got, re.M), f'the desktop {key} is {got.strip()!r}, not {want}'
            print('walk: the Debian image\'s desktop is the brand\'s wallpaper (its settings)', flush=True)
            DESKTOP_BRAND.append(True)
        return True

    def desktop_visible(self, image):
        # Our own wallpaper, unobscured over the centre and both side strips (which Shell 48's
        # Overview does not show), distinguishes the ready desktop from an open terminal, the Ask
        # Bar or the overview (screens.py).
        return self.desktop_brand() and screens.wallpaper_desktop_visible(image)

    def wait_desktop(self, name='desktop-ready', timeout=20, from_login=False):
        """The desktop, ready. from_login: the session has just started, and Shell 48 starts it
        in the Overview: Esc leaves it, as a person would, once it shows (each Esc is noted in
        commands.log). Anywhere else the Overview fails the wait."""
        if not from_login:
            return self.wait_screen(name, self.desktop_visible, timeout)
        self.desktop_brand()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            image = desktop.Image.open(self.shot(name)).convert('RGB')
            if screens.wallpaper_desktop_visible(image):
                return image
            if screens.wallpaper_overview_visible(image):
                with (self.run / 'commands.log').open('a') as file:
                    file.write(f'{name}: the session started in the Overview; Esc leaves it\n')
                self.qmp.keys('esc')
                time.sleep(1)
                continue
            if self.process.poll() is not None:
                break
            time.sleep(.2)
        raise AssertionError(f'{name} did not reach its expected screen; see {self.run}')

    def wait_terminal(self, user='wayuser', name='terminal-ready', timeout=12):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            image = desktop.Image.open(self.shot(name)).convert('RGB')
            # user@host with the brand's host name, wherever the window was placed.
            if screens.terminal_visible(image, user):
                return image
            # A GNOME Terminal Preferences window is a different application
            # state and cannot receive the shell command.
            if text_score(image, 'General', (260, 200, 365, 230), 15, 150) > .9 \
                    and text_score(image, 'Preferences', (570, 110, 680, 140), 16, 130) > .8:
                raise AssertionError(f'{name} opened Terminal Preferences instead of a shell; '
                                     f'see {self.run}')
            time.sleep(.2)
        raise AssertionError(f'{name} did not show a shell title; see {self.run}')

    def wait_command(self, command, ready, description, timeout=10):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            remaining = max(1, min(5, deadline - time.monotonic()))
            result = self.command(command, expected=None, timeout=remaining)
            if ready(result):
                return result
            time.sleep(.2)
        raise AssertionError(f'timed out waiting for {description}; see {self.run / "commands.log"}')

    def wait_journal(self, unit, ready, description, timeout=10):
        return self.wait_command(f'journalctl -b -u {shlex.quote(unit)} --no-pager',
                                 ready, description, timeout)

    @staticmethod
    def ask_visible(image):
        hints = ('Enter asks your provider · Ctrl+Enter opens Terminal · Esc closes',
                 'Enter asks · Ctrl+Enter opens Terminal · Esc closes',
                 'restart way-w1-harmless asks for approval · Esc closes',
                 'Answers only · Super+/ opens · Esc closes')
        return any(text_score(image, hint, (118, 487, 560, 514), 14, 120) > .9 for hint in hints)

    def extension_info(self, command=None):
        command = command or ('XDG_RUNTIME_DIR=/run/user/1000 '
                              'DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus '
                              'gnome-extensions info way-desktop@waylinux')
        info = self.command(command, expected=None)
        if not re.search(r'(?im)^\s*State:\s*ACTIVE\s*$', info):
            raise AssertionError(f'way-desktop extension is not active: {info}')
        return info

    def ask_diagnostics(self, info_command):
        info = self.command(info_command, expected=None)
        journal = self.command('journalctl -b /usr/bin/gnome-shell --no-pager', expected=None)
        print(f'Ask Bar extension info:\n{info}\nGNOME Shell journal:\n{journal}', flush=True)

    def open_ask(self, name, info_command=None, refresh=None):
        info_command = info_command or ('XDG_RUNTIME_DIR=/run/user/1000 '
            'DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus '
            'gnome-extensions info way-desktop@waylinux')
        self.extension_info(info_command)
        for attempt in range(2):
            self.qmp.keys('meta_l', 'slash')
            try:
                return self.wait_screen(name, self.ask_visible, timeout=6 if attempt == 0 else 20)
            except AssertionError:
                if refresh:
                    # Re-read the extension state now, not the answer from before the hotkey.
                    try:
                        refresh()
                    except AssertionError as error:
                        print(f'{name}: extension state refresh failed: {error}', flush=True)
                self.ask_diagnostics(info_command)
                if attempt == 0:
                    print(f'{name}: Ask Bar absent after hotkey; retrying once', flush=True)
        raise AssertionError(f'{name}: Ask Bar absent after one logged retry; see {self.run}')

    @staticmethod
    def noun_entry_top(image):
        # The first wide white field above the buttons' row (y 521) is the noun
        # entry; the card above it grows upward when it gains lines.
        start = None
        for y in range(420, 521):
            if min(image.getpixel((500, y))) > 210:
                if start is None:
                    start = y
            elif start is not None:
                if y - start >= 25:
                    return start
                start = None
        return None

    @staticmethod
    def noun_visible(image, noun):
        # The entry has dark ink on white. This crop excludes its border and
        # the instruction above; text_score also checks the glyph width.
        top = Boot.noun_entry_top(image)
        return top is not None and text_score(ImageOps.invert(image), noun,
                                              (249, top + 3, 380, top + 28), 22, 140) > .9

    @staticmethod
    def approval_is_green(im):
        r, g, b = im.getpixel((670, 535))
        return g > r + 20 and g > b + 15

    def wait_word_needed(self, name, partial=None):
        # The old presenter showed a green button as soon as the timer expired,
        # including with a partial word. Only those known images get that rule.
        def ready(im):
            if partial is not None and not self.noun_visible(im, partial):
                return False
            if self.timer_only_card:
                return self.approval_is_green(im) and approval_label_visible(im, 'APPROVE - ARMED')
            return approval_label_visible(im, 'Type to approve')
        return self.wait_screen(name, ready, timeout=8)

    def wait_noun_armed(self, name, noun='restart'):
        return self.wait_screen(name, lambda im: self.noun_visible(im, noun) and
            self.approval_is_green(im) and approval_label_visible(im, 'APPROVE - ARMED'), timeout=8)

    def wait_decision(self, previous, result, description):
        needle = f'action=APPROVE result={result}'
        try:
            return self.wait_journal('way-image-session',
                lambda data: data.count(needle) > previous, description, timeout=10)
        except AssertionError:
            self.shot('approval-decision-missing')
            journal = self.command('journalctl -b -u way-image-session --no-pager', expected=None)
            print(f'way-image-session journal after {description}:\n{journal}', flush=True)
            raise

    def click_approve(self):
        # QMP acknowledges queued input before the compositor consumes it.
        # Put the pointer over the button before sending the press.
        self.qmp.move(850, 550)
        time.sleep(.15)
        self.qmp.click(850, 550)

    def assert_key_repeat(self, hold_ms):
        # Negative control for the held hotkey: it proves the binding ignores
        # autorepeat only if the compositor repeats a held key within the hold.
        session = ('XDG_RUNTIME_DIR=/run/user/1000 '
                   'DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus ')
        schema = 'org.gnome.desktop.peripherals.keyboard'
        repeat = self.command(f'{session}gsettings get {schema} repeat')
        delay = re.search(r'^uint32 (\d+)$', self.command(f'{session}gsettings get {schema} delay'), re.M)
        interval = re.search(r'^uint32 (\d+)$',
                             self.command(f'{session}gsettings get {schema} repeat-interval'), re.M)
        assert re.search(r'^true$', repeat, re.M), f'keyboard repeat is off: {repeat}'
        assert delay and interval, 'keyboard repeat delay or interval unreadable'
        repeats = (hold_ms - int(delay[1])) // max(int(interval[1]), 1)
        assert repeats >= 10, f'a {hold_ms} ms hold gives only {repeats} repeats'
        print(f'keyboard repeat on: delay {delay[1]} ms, interval {interval[1]} ms, '
              f'about {repeats} repeats during the hold', flush=True)

    def hold_ask_hotkey(self):
        key = lambda name, down: {'type': 'key', 'data': {
            'key': {'type': 'qcode', 'data': name}, 'down': down}}
        info_command = ('XDG_RUNTIME_DIR=/run/user/1000 '
                        'DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus '
                        'gnome-extensions info way-desktop@waylinux')
        self.assert_key_repeat(2000)
        self.qmp.call('input-send-event', events=[key('meta_l', True), key('slash', True)])
        try:
            try:
                self.wait_screen('04-hold-open', self.ask_visible, timeout=5)
            except AssertionError:
                self.ask_diagnostics(info_command)
                raise
            for index in range(20):
                time.sleep(.1)
                image = desktop.Image.open(self.shot(f'04-hold-{index:02d}')).convert('RGB')
                if not self.ask_visible(image):
                    # Diagnose while the keys are still held, as the bar closed.
                    self.ask_diagnostics(info_command)
                    raise AssertionError(f'Ask Bar closed during held hotkey at frame {index}; see {self.run}')
        finally:
            self.qmp.call('input-send-event', events=[key('slash', False), key('meta_l', False)])
        print('held Super+/ for two seconds: Ask Bar stayed open', flush=True)

    def graphical_login(self, password):
        # The first-boot account can appear in GDM after its greeter starts.
        login = self.wait_screen('01-login', lambda im: greeter_score(
            im, 'wayuser', (550, 337, 650, 365), 20, 160) > .9, timeout=40)
        # The brand's logo on the greeter (GDM's own defaults outrank the brand's override if
        # they name another: only the screen shows which one won).
        share = screens.greeter_logo_share(login)
        assert share >= .75, f'the greeter does not show the brand\'s logo (wordmark match {share:.2f}); see {self.run}'
        print(f'walk: the greeter shows the brand\'s logo (wordmark match {share:.2f})', flush=True)
        self.qmp.keys('ret')
        self.wait_screen('01-password-entry', lambda im: greeter_score(
            im, 'wayuser', (575, 414, 705, 448), 27, 160) > .9)
        self.type_gdm_password(password, 'gdm-password')
        self.qmp.keys('ret')
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            text = self.command('pgrep -u wayuser -x gnome-shell', expected=None)
            if re.search(r'^\d+$', text, re.M):
                self.wait_desktop('02-desktop', from_login=True)
                uid = re.search(r'^\d+$', self.command('id -u wayuser'), re.M)[0]
                self.wait_journal('way-image-session', lambda data: f'session uid={uid}' in data,
                                  'nominated graphical session')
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
                trusted_advice(image, phrase_set=False)
                break
            time.sleep(.1)
        else:
            raise AssertionError('trusted no-phrase screen did not appear')
        self.qmp.click(640, 725)
        self.wait_screen('00-phrase-form', lambda im: min(im.getpixel((200, 318))) > 220)
        for label, y, value in (('password', 318, password),
                                ('phrase', 366, phrase), ('repeat', 414, phrase)):
            self.qmp.click(400, y)
            self.wait_screen(f'00-{label}-focus', lambda im: im.getpixel((138, y - 16))[2] >
                             im.getpixel((138, y - 16))[0] + 30)
            self.type_masked(value, y, f'00-{label}')
        self.qmp.click(640, 465)
        self.shot('00-phrase-result')
        self.wait_desktop('00-phrase-return')
        self.command('test ! -x /run/way-prompt -a ! -r /etc/way-prompt/indicators/$(id -u)')
        self.wait_journal('way-sak.service', lambda data: 'way-sak' in data,
                          'secure attention journal')
        self.qmp.keys('ctrl', 'alt', 'f10')
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            image = desktop.Image.open(self.shot('00-phrase-check')).convert('RGB')
            if image.getpixel((20, 20)) == (21, 38, 56):
                from phrase_image import assert_phrase
                assert_phrase(image, phrase, card=False)
                trusted_advice(image, phrase_set=True)
                break
            time.sleep(.2)
        else:
            raise AssertionError('trusted phrase check did not appear')
        self.wait_screen('00-phrase-check-notice', trusted_notice, timeout=8)
        self.wait_desktop('00-phrase-check-return', timeout=20)

    def diagnose(self, tag):
        """Save the guest's journals and unit states after a failed walk step.
        Best effort: nothing to save before the serial login or after logout."""
        if not getattr(self, 'logged_in', False) or self.process.poll() is not None:
            print(f'diagnosis {tag}: no guest shell to ask', flush=True)
            return
        path = self.run / f'diagnosis-{tag}.txt'
        self.process.stdin.write(b'\x03')  # end a command that may still be running
        self.process.stdin.flush()
        time.sleep(.5)
        with path.open('w') as out:
            for command in DIAGNOSIS:
                try:
                    data = self.command(command, expected=None, timeout=90)
                except Exception as error:  # the guest may be gone or its shell stuck
                    out.write(f'$ {command}\n{error!r}\n')
                    break
                out.write(f'$ {command}\n{data}\n')
        print(f'diagnosis {tag}: {path}', flush=True)

    def answer_units(self, when):
        """Neither answer unit failed or needed a restart on this boot."""
        self.command('systemctl is-system-running --wait', expected=None, timeout=120)
        data = self.command('systemctl show ' + ' '.join(ANSWER_UNITS) +
                            ' -p Id -p ActiveState -p Result -p NRestarts --no-pager')
        units = {}
        for block in data.split('\n\n'):
            fields = dict(line.split('=', 1) for line in block.splitlines() if '=' in line)
            if fields.get('Id') in ANSWER_UNITS:
                units[fields['Id']] = fields
        for unit in ANSWER_UNITS:
            fields = units.get(unit, {})
            state = (fields.get('ActiveState'), fields.get('Result'), fields.get('NRestarts'))
            assert state == ('active', 'success', '0'), \
                f'{when}: {unit} is {state} (ActiveState, Result, NRestarts), expected active, success, 0 ' \
                '(a start-up failure such as 226/NAMESPACE, or a restart that hid one)'
        print(f'{when}: answer units active, never failed or restarted: PASS', flush=True)

    def consent_claimed(self):
        """The approved card was claimed by its requester and the desktop's
        consent session was never torn down and started again."""
        plane = self.command('journalctl -b -u way-w1-plane --no-pager -o cat | '
                             'grep -E "consent (approve|begin):|DENY CONSENT_NEXT"', expected=None)
        approved = re.findall(r'consent approve: corr=(\d+) task=(\d+) actor_pid=\d+ result=0', plane)
        assert approved, 'no approved card in the consent plane journal'
        corr, task = approved[-1]
        session = self.command('journalctl -b -u way-image-session --no-pager -o cat | '
                               'grep -F "[way-session]"', expected=None)
        started = session.count('[way-session] session uid=')
        ended = session.count('[way-session] session ended')
        assert re.search(rf'consent begin: corr={corr} task={task} ', plane), \
            f'approved card corr={corr} task={task} was never claimed (no consent begin); ' \
            f'way-session started {started} and ended {ended} session(s): ' \
            + ('the session was torn down under the approved card'
               if ended else 'see the plane journal')
        assert started == 1 and ended == 0, \
            f'way-session started {started} and ended {ended} session(s) during the walk, expected one and none'
        # way-session starts its prompt only once nominated: no early poll is refused.
        early = plane.count('DENY CONSENT_NEXT')
        assert early == 0, \
            f'the plane refused {early} CONSENT_NEXT poll(s) from a prompt that was not yet nominated'
        print(f'approved card corr={corr} claimed; one consent session throughout: PASS', flush=True)

    def judge_boot(self, *kernel_log):
        # --measured: an image's boot has a TPM where it has firmware to measure into it.
        # --before-test: the console's length at this walk's first input (watch_input); a
        # walk that gave none had no test text on its console at all.
        if not hasattr(self, 'acted'):
            raise AssertionError(f'boot {self.run.name!r} did not note its first input (watch_input)')
        before = self.log.stat().st_size if self.acted is None else self.acted
        judged = subprocess.run(['sh', str(ROOT / 'tools/judge-boot.sh'), '--name', self.run.name, '--measured',
                                 '--scope', 'guest:image', '--scope', 'walk:' + self.run.name,
                                 '--scope', 'base:' + BASE,
                                 '--before-test', str(before),
                                 '--console', str(self.log), *kernel_log], capture_output=True, text=True)
        if judged.returncode:
            raise AssertionError(f'kernel log of boot {self.run.name!r} did not pass; see {self.run}:\n'
                                 + judged.stderr)

    def shutdown_log(self, start):
        """After the guest has powered itself off: read the kernel's records of
        this boot out of the journal on its disk (tools/boot-journal.sh) and
        have tools/judge-boot.sh judge them, with the console from byte `start`
        on, where the power-off was asked for. The journal holds the boot from
        its first record until the journal stopped in the shutdown, and it is
        read from outside, so nothing in the guest has a say in it. What the
        kernel said after the journal stopped is NOT judged by a walk: an
        installed system's console takes errors only, and the walk's user
        cannot change that (tests/way-tools/image-shutdown.py is the one check
        of an installed image's whole shutdown). The console from the power-off
        request on is kept with the run for reading. poweroff() and
        desktop_poweroff() end every boot of a walk through here."""
        journal = self.run / 'kernel.log'
        tail = self.run / 'power-off.log'
        tail.write_bytes(self.log.read_bytes()[start:])
        priority = self.run / 'kernel-priority-0-4.log' if os.environ.get('WL_KERNEL_PRIORITY_LOG') == '1' else None
        read_args = ['sh', str(ROOT / 'tools/boot-journal.sh'), str(self.disk), str(journal)]
        if priority:
            read_args.append(str(priority))
        read = subprocess.run(read_args,
                              capture_output=True, text=True)
        if read.returncode:
            raise AssertionError(f'kernel log of boot {self.run.name!r} could not be read from its disk:\n'
                                 + read.stderr)
        if priority:
            # A print for the run's log, taken from the same export the judge reads (one
            # query); the judge's verdict on these lines is the one that counts.
            lines = [line for line in priority.read_text(errors='replace').splitlines() if line.strip()]
            for line in lines:
                print(f'kernel priority 0-4 {self.run.name}: {line}', flush=True)
            if not lines:
                print(f'kernel priority 0-4 {self.run.name}: none', flush=True)
        self.flushed(journal.read_text(errors='replace'))
        self.judge_boot('--journal', str(journal), '--powered-off')
        self.audit_count(journal)
        self.shutdown_record_line(journal)
        print(f'{self.run.name}: kernel log of the boot read from its disk and judged, up to the '
              'journal\'s stop, no splat: PASS', flush=True)

    # The flush of printk's rate limiter, as a script of the image's user: wait out the guest's
    # own window (kernel.printk_ratelimit, read there, not assumed) and a margin, then have a
    # program open a file of this flush's own token, which its AppArmor profile denies (see
    # flush_limiter). The image's AppArmor has no profile for `who`; Debian's tcpdump profile
    # (enforced, tcpdump is in the image's list) denies, and audits, every file whose name begins
    # with a dot in the user's home (`audit deny @{HOME}/.* mrwkl`): tcpdump is asked to read one
    # named by the token, and the file goes again.
    FLUSH_SCRIPT = (
        'w=$(cat /proc/sys/kernel/printk_ratelimit)\n'
        'touch "$HOME/.way-flush-{token}"\n'
        'sleep "$w.3"\n'
        'tcpdump -r "$HOME/.way-flush-{token}" > /dev/null 2>&1\n'
        'unlink "$HOME/.way-flush-{token}"\n'
        'echo "WAY-FLUSH window=$w"\n')

    def prepare_flush(self):
        """Write the flush script for this boot's ending into the guest, through the serial
        login, with a token of its own; flushed() looks for that token in the export."""
        self.flush_token = secrets.token_hex(8)
        script = self.FLUSH_SCRIPT.format(token=self.flush_token)
        encoded = base64.b64encode(script.encode()).decode()
        self.command(f'printf %s {encoded} | base64 -d > /tmp/way-flush.sh')
        return '/tmp/way-flush.sh'

    def flush_limiter(self):
        """Flush printk's rate limiter, as the LAST thing the walk has the guest do before its
        kernel log is exported or before it is told to power off. The image runs no audit
        daemon, so the kernel copies every Linux-audit record to its log under that limiter,
        and says how many it dropped only when the limiter is called again after its window
        has turned over (lib/ratelimit.c): a walk whose last act dropped copies would leave that
        unsaid. The walk's user is not root, so the flush through the login is a
        record the user can make for certain: after waiting out the window, the
        distribution's `tcpdump` is asked to read ~/.way-flush-<token>, a file its AppArmor profile
        does not allow; the denial is a Linux-audit record that kauditd copies through the same
        printk_ratelimit() call (file denials are not cached by AppArmor, only capability ones
        are, security/apparmor/capability.c), and it names the token, which ties it to this
        flush; the export must hold it, or the walk fails. Through the serial login, at every
        ending through it. The desktop power-off does not use it: its last interaction is the
        click that confirms it, so its flush is the test-only shutdown unit of the walk's private
        disk (install_flush_at_stop; with the kiosk probe, one of the disk's two test-only units
        from the combined installer), as the guest goes down. Cost: one window (a
        second on the image) and the command."""
        path = self.prepare_flush()
        data = self.command(f'sh {path}')
        assert re.search(r'(?m)^WAY-FLUSH window=\d+\s*$', data), f'the flush of the rate limiter did not run: {data!r}'

    def flushed(self, export):
        """The judged flush's own audit record must stand in the export: the denial of `tcpdump`
        that names this ending's token (flush_limiter), or, for the desktop power-off, the
        refusal the shutdown unit makes with this disk's token (install_flush_at_stop)."""
        token = getattr(self, 'flush_token', None)
        assert token, f'boot {self.run.name!r} was not flushed before its kernel log was exported (flush_limiter)'
        if getattr(self, 'flush_at_stop', False):
            mark = re.compile(r'apparmor="STATUS" operation="profile_remove" .*name="way-walk-flush-' + token + '"')
            what = f'the shutdown unit, token {token}'
        else:
            mark = re.compile(r'apparmor="DENIED" .*profile="tcpdump" .*name="/home/[^"/]+/\.way-flush-' + token + '"')
            what = f'tcpdump, token {token}'
        said = ''
        if getattr(self, 'flush_at_stop', False):
            said = flush_unit_detail(self.log.read_bytes().decode(errors='replace'))
        assert any(mark.search(line) for line in export.splitlines()), \
            f'kernel log of boot {self.run.name!r}: the flush of the rate limiter ({what}) made no audit record in it{said}'

    def shutdown_record_line(self, export_path):
        """Print in the walk's log which serial the shutdown flush unit's record has in this
        boot's export, and whether it is the export's last audit record (shutdown_record)."""
        try:
            token = flush_token_of(self.disk)
        except OSError:
            print(f'{self.run.name}: shutdown flush record: this disk has no shutdown flush unit', flush=True)
            return
        serial, last = shutdown_record(Path(export_path).read_text(errors='replace'), token)
        if serial is None:
            where = 'not in the export'
        elif serial == last:
            where = f'serial {serial}, the export\'s last audit record'
        else:
            where = f'serial {serial}; the export\'s last audit record is serial {last}'
        print(f'{self.run.name}: shutdown flush record (way-walk-flush-{token}): {where}', flush=True)

    def audit_count(self, export_path):
        """Print the boot's Linux-audit records in the walk's own log: how many, and whether a
        serial is missing (tests/way-tools/audit-serials.py; the judge has already failed a
        boot whose log says copies were dropped)."""
        result = subprocess.run([sys.executable, str(ROOT / 'tests/way-tools/audit-serials.py'), str(export_path)],
                                capture_output=True, text=True)
        line = result.stdout.strip().split(': ' + str(export_path))[0]
        print(f'{self.run.name}: Linux-audit records of the boot: {line.removeprefix("audit-serials: ")}', flush=True)

    def kernel_log(self):
        """For a walk that ends a boot without powering it off (it stops the
        machine from outside): fetch the kernel log through the serial login
        and have tools/judge-boot.sh judge it. The journal is asked for the
        kernel's own records by transport and facility, and for how often it
        missed kernel messages; the end line proves the answer was not cut
        short. There is no shutdown to judge in such a boot."""
        # ONE query, whose records carry their priority (tools/judge-boot.sh): a count and
        # eight queries of one priority each could miss a record that came in between. The
        # markers are built by printf, so the login's echo of this command never holds them
        # alone on a line; tools/journal-export.py takes what stands between them.
        self.flush_limiter()
        data = self.command(
            "printf 'WAY-JOURNAL-%s\\n' BEGIN; "
            'journalctl -b -q --no-pager -o json --output-fields=PRIORITY,MESSAGE,_SOURCE_MONOTONIC_TIMESTAMP '
            '_TRANSPORT=kernel SYSLOG_FACILITY=0; s=$?; '
            "printf 'WAY-JOURNAL-%s status=%s missed=%s\\n' TAIL \"$s\" \"$(journalctl -b --no-pager -o cat "
            '_TRANSPORT=driver | grep -c "Missed [0-9]* kernel messages")"', timeout=240)
        path = self.run / 'kernel.log'
        (self.run / 'kernel.json').write_text(data)
        export = subprocess.run([sys.executable, '-I', str(ROOT / 'tools/journal-export.py')],
                                input=data, capture_output=True, text=True)
        path.write_text(export.stdout)
        self.flushed(export.stdout)
        self.judge_boot('--journal', str(path))
        self.audit_count(path)
        print(f'{self.run.name}: kernel log fetched and judged, no splat: PASS', flush=True)

    # How long a walk waits for the guest to end after its power-off was asked: the shutdown
    # flush unit may take up to its TimeoutStopSec (30 s, tests/way-image/flush-at-stop.service)
    # on top of the rest of the shutdown, so twice that.
    POWEROFF_WAIT = 60

    def power_pending(self, start, what):
        """The failure line of a power-off that did not end, with what the console shows of the
        shutdown flush unit (flush_unit_detail)."""
        detail = flush_unit_detail(self.log.read_bytes()[start:].decode(errors='replace'))
        if shutdown_status_on():
            # The diagnosis's own print (the switch at the module's head); the failure is the same.
            for line in shutdown_status_tail(self.log.read_bytes()[start:].decode(errors='replace')):
                print(f'{self.run.name}: shutdown status: {line}', flush=True)
        if hang_probe_on():
            # After the failure line's detail is taken: the dumps do not change what it says.
            self.hang_probe(start)
        raise AssertionError(f'{what} within {self.POWEROFF_WAIT} s{detail}')

    # The hang probe (WL_WALK_HANG_PROBE, the module's head): its SysRq keys in order. The
    # console's log level to 8 first (quiet leaves it at 4, and the dumps are printed at priority
    # 6), then the blocked tasks, every CPU's backtrace and every task. After each key the probe
    # waits for the console to stay unchanged HANG_PROBE_QUIET s, HANG_PROBE_LIMIT s at most.
    HANG_PROBE_KEYS = ('8', 'w', 'l', 't')
    HANG_PROBE_QUIET = 2
    HANG_PROBE_LIMIT = 30

    def hang_probe(self, start):
        """On a power-off that did not end (power_pending), with the switch on only: press
        Alt+SysRq with each of HANG_PROBE_KEYS on the guest's keyboard through QMP, let the
        console settle after each, and keep the console from the power-off request on as
        hang-probe.log beside the serial log (which keeps the whole console). The private disk's
        sysctl drop-in allows these functions (install_flush_at_stop). A key that cannot be sent
        (the guest has gone, QMP refuses) ends the probe; it never changes the walk's verdict."""
        sent = []
        for key in self.HANG_PROBE_KEYS:
            if self.process.poll() is not None:
                break
            try:
                self.qmp.keys('alt', 'sysrq', key, hold=100)
            except (OSError, ValueError, RuntimeError, AttributeError) as error:
                print(f'{self.run.name}: hang probe: SysRq {key} not sent: {error!r}', flush=True)
                break
            sent.append(key)
            self.console_settles()
        kept = self.run / 'hang-probe.log'
        kept.write_bytes(self.log.read_bytes()[start:])
        print(f'{self.run.name}: hang probe: SysRq {" ".join(sent) or "none"} sent; the console from the '
              f'power-off request on is kept in {kept}', flush=True)

    def console_settles(self):
        """Wait until the console has not grown for HANG_PROBE_QUIET s, HANG_PROBE_LIMIT s at most."""
        deadline = time.monotonic() + self.HANG_PROBE_LIMIT
        size, since = self.log.stat().st_size, time.monotonic()
        while time.monotonic() < deadline and self.process.poll() is None:
            time.sleep(.2)
            now = self.log.stat().st_size
            if now != size:
                size, since = now, time.monotonic()
            elif time.monotonic() - since >= self.HANG_PROBE_QUIET:
                return

    def poweroff(self):
        self.flush_limiter()
        self.logged_in = False
        start = self.log.stat().st_size
        self.send('systemctl poweroff')
        try:
            rc = self.process.wait(timeout=self.POWEROFF_WAIT)
        except subprocess.TimeoutExpired:
            self.shot('09-power-pending')
            self.power_pending(start, 'the guest did not power itself off')
        assert rc == 0, f'guest did not power itself off: {rc}'
        self.shutdown_log(start)
        print('guest powered itself off: PASS', flush=True)

    def desktop_poweroff(self):
        # End the serial login so the desktop does not need authorization to
        # terminate another session. The remaining input is virtual hardware.
        # The judged flush of the rate limiter comes after the click that confirms the power-off,
        # the boot's last interaction: the test-only unit of this disk makes it as the guest goes
        # down, after every ordinary service, every session and the display manager have stopped
        # (install_flush_at_stop); the export read from the disk must hold its record.
        self.flush_token = flush_token_of(self.disk)
        self.flush_at_stop = True
        self.logged_in = False
        self.send('exit')
        self.wait('login:')
        self.wait_desktop('08-desktop-before-poweroff')
        self.qmp.keys('ctrl', 'alt', 't')
        self.wait_terminal(name='08-power-terminal')
        self.type('gnome-session-quit --power-off\n')
        # The shell's power-off dialog under the WayLinux look (Adwaita, dark): its flat grey at
        # four points of the dialog and its Power Off button's grey on the column x 730 (the stack's
        # Part 2 screenshot 09-power-pending.png). The former test, two bright pixels, also took an
        # open terminal's white for the distributor's light dialog.
        def flat(pixel, colour):
            return all(abs(a - b) <= 4 for a, b in zip(pixel, colour))

        def power_button_rows(im):
            return [y for y in range(380, 560) if flat(im.getpixel((730, y)), (74, 74, 77))]

        def power_dialog(im):
            # Shell 48's dialog is short and ends above y 500: its fourth point is under the
            # buttons (the walk's screenshot 08-power-dialog.png; the same grey, so a terminal, the
            # desktop or a light dialog still fails it).
            fourth = (640, 481)
            return all(flat(im.getpixel(point), (54, 54, 58))
                       for point in ((450, 315), (830, 485), (640, 320), fourth)) and \
                len(power_button_rows(im)) >= 20
        im = self.wait_screen('08-power-dialog', power_dialog)
        rows = power_button_rows(im)
        start = self.log.stat().st_size
        self.qmp.click(730, (rows[0] + rows[-1]) // 2)
        try:
            rc = self.process.wait(timeout=self.POWEROFF_WAIT)
        except subprocess.TimeoutExpired:
            self.shot('09-power-pending')
            self.power_pending(start, 'desktop power-off confirmation did not end the guest')
        assert rc == 0, f'power-off returned {rc}'
        self.shutdown_log(start)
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

UI_FONTS = {}
# The image's own files the walk reads (tools/readback.py): a schema, the font packages' lists and
# one font (on the images of record: 0.9 MiB the font, under 10 KB each list, at most 5025
# entries in /var/lib/dpkg/info). A file of 16 MiB at most: the font is loaded whole later.
IMAGE_READ = readback.Bounds(entries=100_000, depth=32, file_bytes=16 * 1024 ** 2, total_bytes=256 * 1024 ** 2,
                             directory=16 * 1024 ** 2, metadata=256 * 1024 ** 2, seconds=300, path=1024)
FILE_READ = 16 * 1024 ** 2
# What the key scan copies of /var/log, /home and /etc (--skip-special): 256 MiB a file, 1 GiB in
# all, the journal included; each copied file is then searched in pieces (readback.search), never
# read whole. A walked disk of record: 1155 files and 398 folders, 31.8 MB, the largest file
# 8 MiB (a journal file), 655 links (not copied), 10 folders deep, paths of at most 105 bytes.
DISK_COPY = readback.Bounds(entries=200_000, depth=32, file_bytes=256 * 1024 ** 2, total_bytes=1024 ** 3,
                            directory=16 * 1024 ** 2, metadata=1024 ** 3, seconds=1800, path=2048)
UI_FONT_DEFAULT = re.compile(r'<key name="font-name" type="s">\s*<default>\'([A-Za-z ]+) [0-9.]+\'</default>')


def guest_ui_font(medium, run):
    """The walked image's own UI font, for the glyph comparisons (tests/way-sak/phrase_image.py,
    use_font): the family of GNOME's default font-name in the image's schema, and its Regular
    file from the image's font packages, read from a raw copy of the image (tools/readback.py,
    within IMAGE_READ). None when the image names no such font file (the comparisons then use
    DejaVu Sans alone, as before)."""
    raw = run / 'ui-font.raw'
    try:
        subprocess.run(['qemu-img', 'convert', '-U', '-O', 'raw', '-S', '4k', str(medium), str(raw)], check=True)
        root_offset, _ = disk_layout(raw)['root']
        with readback.Reader(raw, root_offset, IMAGE_READ) as image:

            def read(path):
                try:
                    return image.read(path, FILE_READ).decode('utf-8', 'replace')
                except readback.Absent:
                    return ''
            match = UI_FONT_DEFAULT.search(read('/usr/share/glib-2.0/schemas/org.gnome.desktop.interface.gschema.xml'))
            families = [match[1]] if match else []
            # Where the schema's family has no file in the image, the family a schema override of
            # the distribution sets (the last one read wins, as glib-compile-schemas reads them):
            # Debian 13 sets Cantarell, as it has no Adwaita Sans, GNOME 48's default.
            overridden = None
            for name in sorted(n for n in image.listing('/usr/share/glib-2.0/schemas') if n.endswith('.gschema.override')):
                section = None
                for line in read(f'/usr/share/glib-2.0/schemas/{name}').splitlines():
                    line = line.strip()
                    if line.startswith('['):
                        section = line.strip('[]')
                    elif section == 'org.gnome.desktop.interface' and re.match(r'font-name\s*=', line):
                        found = re.search(r"'([A-Za-z ]+) [0-9.]+'", line)
                        overridden = found[1] if found else overridden
            if overridden and overridden not in families:
                families.append(overridden)
            lists = sorted(n for n in image.listing('/var/lib/dpkg/info') if n.startswith('fonts-') and n.endswith('.list'))
            for family in families:
                # Its Regular file, or, where the family ships only a variable font (Debian 13's
                # Cantarell: Cantarell-VF.otf), that font at its default instance.
                stem = family.replace(' ', '')
                for wanted in (f'{stem}-Regular.ttf', f'{stem}-Regular.otf', f'{stem}-VF.otf', f'{stem}-VF.ttf'):
                    for name in lists:
                        for line in read(f'/var/lib/dpkg/info/{name}').splitlines():
                            if line.endswith('/' + wanted):
                                target = run / wanted
                                image.save(line, target)
                                print(f'walk glyphs: also in the image\'s UI font {family} ({line})', flush=True)
                                return target
        return None
    finally:
        raw.unlink(missing_ok=True)


def install(medium, target):
    # The diagnostic switches are read before anything is made: a refused value leaves no target.
    shutdown_status_on()
    hang_probe_on()
    if str(medium) not in UI_FONTS:
        UI_FONTS[str(medium)] = guest_ui_font(medium, target.parent)
        if UI_FONTS[str(medium)]:
            phrase_image.use_font(UI_FONTS[str(medium)])
    info = json.loads(subprocess.check_output(['qemu-img', 'info', '--output=json', str(medium)]))
    subprocess.run(['qemu-img', 'create', '-q', '-f', 'qcow2', str(target), str(info['virtual-size'])], check=True)
    subprocess.run(['python3', str(ROOT / 'image/install.py'), str(medium), str(target)], check=True)
    # An installed disk is no longer blank; the installer must refuse it.
    refused = subprocess.run(['python3', str(ROOT / 'image/install.py'), str(medium), str(target)], capture_output=True)
    assert refused.returncode and b'target is not blank' in refused.stderr
    install_flush_at_stop(target)


# The diagnostic switch (the module's head): the drop-in's source and its place on the private disk.
SHUTDOWN_STATUS_SOURCE = ROOT / 'tests/way-image/shutdown-status.conf'
SHUTDOWN_STATUS_DIR = '/etc/systemd/system.conf.d'
SHUTDOWN_STATUS_DROPIN = SHUTDOWN_STATUS_DIR + '/way-walk-shutdown-status.conf'


# The hang probe's switch (the module's head): its sysctl drop-in's source and place on the
# private disk. "zz-" puts it last in sysctl.d's order (every folder's files by name), so no
# earlier file sets kernel.sysrq after it.
HANG_PROBE_SOURCE = ROOT / 'tests/way-image/hang-probe.conf'
HANG_PROBE_DIR = '/etc/sysctl.d'
HANG_PROBE_DROPIN = HANG_PROBE_DIR + '/zz-way-walk-hang-probe.conf'


def switch_on(name):
    """A walk's diagnostic switch: '1' on; unset, '' or '0' off; any other value is refused."""
    value = os.environ.get(name, '')
    if value not in ('', '0', '1'):
        raise SystemExit(f'walk: {name} is 1 (on) or 0 or unset (off), not {value!r}')
    return value == '1'


def shutdown_status_on():
    """WL_WALK_SHUTDOWN_STATUS (switch_on)."""
    return switch_on('WL_WALK_SHUTDOWN_STATUS')


def hang_probe_on():
    """WL_WALK_HANG_PROBE (switch_on)."""
    return switch_on('WL_WALK_HANG_PROBE')


def screen_setup_on():
    """WL_IMAGE_SETUP_SCREEN (switch_on)."""
    return switch_on('WL_IMAGE_SETUP_SCREEN')


def install_dropin(debugfs, volume, source, folder, target):
    """Write one test-only drop-in (`source`) into the private disk's root volume as `target`,
    root-owned and 0644, making its `folder` (root-owned, 0755) only when the root has none, and
    read both back: the drop-in must be there with exactly the source's bytes."""
    def stat(path):
        return subprocess.run([str(debugfs), '-R', f'stat {path}', volume], capture_output=True, text=True, check=True)
    commands = []
    if 'Inode:' not in stat(folder).stdout:
        commands += [f'mkdir {folder}', f'sif {folder} uid 0', f'sif {folder} gid 0', f'sif {folder} mode 040755']
    commands += [f'write {source} {target}', f'sif {target} uid 0', f'sif {target} gid 0', f'sif {target} mode 0100644']
    for command in commands:
        subprocess.run([str(debugfs), '-w', '-R', command, volume], check=True, capture_output=True)
    made = stat(folder).stdout
    assert 'Inode:' in made and 'Type: directory' in made, (folder, made[:300])
    result = stat(target).stdout
    assert 'Inode:' in result and 'User:     0' in result and 'Group:     0' in result \
        and 'Mode:  0644' in result, (target, result[:300])
    written = subprocess.run([str(debugfs), '-R', f'cat {target}', volume], capture_output=True, check=True).stdout
    assert written == source.read_bytes(), f'{target} is not the source\'s bytes'


def shutdown_status_tail(console, count=40):
    """The console's last `count` lines with text (escape sequences and carriage returns taken
    out): what systemd's status showed last, for the run's log of a power-off that did not end."""
    lines = [line.strip() for line in Boot.clean(console).replace('\r', '\n').splitlines()]
    return [line for line in lines if line][-count:]


def install_flush_at_stop(disk):
    """Write the test-only unit tests/way-image/flush-at-stop.service, its script and a token of
    this disk into the private installed disk (root-owned, as debugfs would otherwise give them the
    host user's uid): as the guest goes down, after every ordinary service, every session and the
    display manager, it waits out the kernel log's rate-limiter window and has AppArmor refuse to
    remove the profile way-walk-flush-<token>, an audited refusal, so that copies dropped up to
    then are said in the boot's journal. The token is kept beside the disk (flush_token_of);
    desktop_poweroff() requires the record in the export. A fresh disk, a fresh token."""
    status, probe = shutdown_status_on(), hang_probe_on()
    token = secrets.token_hex(8)
    work = Path(f'{disk}.flush-stage')
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir()
    raw = work / 'disk.raw'
    raw_tr = os.environ.get('WL_TOOLROOT')
    tr_root = Path(raw_tr) if raw_tr and Path(raw_tr).is_absolute() else ROOT / (raw_tr or 'local/toolroot-debian')
    debugfs = tr_root / 'usr/sbin/debugfs'
    try:
        (work / 'flush-token').write_text(token + '\n')
        subprocess.run(['qemu-img', 'convert', '-O', 'raw', '-S', '4k', str(disk), str(raw)], check=True)
        layout = disk_layout(raw)
        protected = {name: partition_digest(raw, layout[name]) for name in PROTECTED}
        root_offset, _ = layout['root']
        volume = f'{raw}?offset={root_offset}'
        unit = '/etc/systemd/system/way-image-flush-at-stop.service'
        link = '/etc/systemd/system/multi-user.target.wants/way-image-flush-at-stop.service'
        commands = ['mkdir /usr/lib/way-image-test', 'mkdir /var/lib/way-image-test',
                    f'write {ROOT / "tests/way-image/flush-at-stop.sh"} /usr/lib/way-image-test/flush-at-stop.sh',
                    f'write {ROOT / "tests/way-image/flush-at-stop.service"} {unit}',
                    f'write {work / "flush-token"} /var/lib/way-image-test/flush-token',
                    f'symlink {link} {unit}']
        for path, mode in (('/usr/lib/way-image-test', '040755'), ('/var/lib/way-image-test', '040700'),
                           ('/usr/lib/way-image-test/flush-at-stop.sh', '0100755'), (unit, '0100644'),
                           ('/var/lib/way-image-test/flush-token', '0100600')):
            commands += [f'sif {path} uid 0', f'sif {path} gid 0', f'sif {path} mode {mode}']
        for command in commands:
            subprocess.run([str(debugfs), '-w', '-R', command, volume], check=True, capture_output=True)
        for path in ('/usr/lib/way-image-test/flush-at-stop.sh', unit, link, '/var/lib/way-image-test/flush-token'):
            result = subprocess.run([str(debugfs), '-R', f'stat {path}', volume], capture_output=True, text=True, check=True)
            assert 'Inode:' in result.stdout and ('User:     0' in result.stdout or path == link), (path, result.stdout[:300])
        if status:
            install_dropin(debugfs, volume, SHUTDOWN_STATUS_SOURCE, SHUTDOWN_STATUS_DIR, SHUTDOWN_STATUS_DROPIN)
        if probe:
            install_dropin(debugfs, volume, HANG_PROBE_SOURCE, HANG_PROBE_DIR, HANG_PROBE_DROPIN)
        if disk_layout(raw) != layout or any(partition_digest(raw, layout[name]) != protected[name]
                                             for name in protected):
            raise ValueError('the shutdown flush unit changed a boot or EFI partition')
        subprocess.run(['qemu-img', 'convert', '-O', 'qcow2', '-S', '4k', str(raw), str(work / 'disk.qcow2')], check=True)
        os.replace(work / 'disk.qcow2', disk)
        Path(f'{disk}.flush-token').write_text(token + '\n')
        print('way-image private disk: test-only shutdown flush of the rate limiter installed', flush=True)
        if status:
            print('way-image private disk: test-only shutdown status drop-in installed '
                  f'({SHUTDOWN_STATUS_DROPIN}, WL_WALK_SHUTDOWN_STATUS=1)', flush=True)
        if probe:
            print('way-image private disk: test-only hang probe sysctl drop-in installed '
                  f'({HANG_PROBE_DROPIN}, WL_WALK_HANG_PROBE=1)', flush=True)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def flush_unit_lines(console):
    """(the shutdown flush unit's own lines, systemd's lines about the unit) on a console. The
    unit writes its own, prefixed "way-image-flush-at-stop:", only when one of its waits ran out
    or the journal could not be synced (tests/way-image/flush-at-stop.sh); systemd's name the
    unit (way-image-flush-at-stop.service: a stop that timed out, a failure) or its description
    (flush of the kernel log)."""
    own, systemd = [], []
    for line in console.splitlines():
        if 'way-image-flush-at-stop:' in line:
            own.append(line.strip())
        elif 'way-image-flush-at-stop' in line or 'flush of the kernel log' in line:
            systemd.append(line.strip())
    return own, systemd


def flush_unit_detail(console):
    """What a failure line says of the shutdown flush unit: what the console showed, and no more."""
    own, systemd = flush_unit_lines(console)
    detail = ('; the shutdown flush unit reported: ' + ' | '.join(own)[-600:] if own
              else '; the shutdown flush unit printed no timeout or sync error on the console')
    if systemd:
        detail += '; systemd about the unit: ' + ' | '.join(systemd)[-400:]
    return detail


AUDIT_SERIAL = re.compile(r'audit: type=\d+ audit\([0-9.]+:(\d+)\): (.*)')


def shutdown_record(export_text, token):
    """(serial of the shutdown flush unit's record with this token, the export's last audit
    serial); the first is None when the record is not there, the second None when no record is."""
    serial, last = None, None
    for match in AUDIT_SERIAL.finditer(export_text):
        number = int(match.group(1))
        last = number if last is None else max(last, number)
        if serial is None and re.search(r'apparmor="STATUS" operation="profile_remove" .*name="way-walk-flush-'
                                        + re.escape(token) + '"', match.group(2)):
            serial = number
    return serial, last


def flush_token_of(disk):
    """The token install_flush_at_stop() gave this disk."""
    return Path(f'{disk}.flush-token').read_text().strip()

@dataclass(frozen=True)
class KioskProbe:
    disk: Path


def install_with_kiosk_probe(medium, target, run):
    """Install into a private disk and add the live kiosk probe as one operation. The one
    place where a disk gets both the probe and the shutdown flush unit: install() writes the
    unit into every private walk disk (install_flush_at_stop), and this installer checks that
    this disk carries its token before it returns the disk-bound token on_walk() requires
    (desktop_poweroff() needs the unit's record)."""
    install(medium, target)
    install_kiosk_probe(target, run)
    flush_token_of(target)
    return KioskProbe(target.resolve())


# What the booted image's kernel exposes (image/guest/99-way-kernel-exposure.conf, whose
# values docs/interfaces/way-image.md explains): the lowest and highest value accepted
# under /proc/sys; a lower value, or one that can be switched back, is weaker and fails.
KERNEL_EXPOSURE = {
    'kernel/kptr_restrict': (2, 2),
    'kernel/dmesg_restrict': (1, 1),
    'kernel/perf_event_paranoid': (2, None),
    'kernel/unprivileged_bpf_disabled': (1, 1),
    'kernel/yama/ptrace_scope': (2, 3),
    'kernel/kexec_load_disabled': (1, 1),
}


# The shipped image's own timer set (the builder guest masks every timer and scheduler for the
# build only, image/guest/scheduler.sh; none of that may reach the image). Active on the booted
# image: the base's daily jobs that keep it in order (the trim timer, the cleaning of temporary
# files, the backup of dpkg's status, the manual pages' index, the file systems' scrub). Masked:
# exactly what the image itself masks on purpose (automatic package updates: no archive is
# enabled), and no scheduler. The image does not turn automatic security updates on
# (unattended-upgrades is refused).
SHIPPED_TIMERS = {
    'debian': ({'dpkg-db-backup.timer', 'e2scrub_all.timer', 'fstrim.timer', 'man-db.timer',
                'systemd-tmpfiles-clean.timer'},
               {'apt-daily.timer', 'apt-daily-upgrade.timer'}),
}
SCHEDULERS = {'cron.service', 'anacron.service', 'atd.service', 'sysstat.service'}


def shipped_timer_problems(base, masked_output, timers_output):
    """What is wrong with the booted image's timer set: `systemctl list-unit-files --state=masked
    --no-legend --plain` and `systemctl list-timers --no-legend --plain` (the active timers)."""
    required, intended = SHIPPED_TIMERS[base]
    masked = {line.split()[0] for line in masked_output.splitlines() if line.split()}
    active = {word for line in timers_output.splitlines() for word in line.split() if word.endswith('.timer')}
    jobs = {name[:-len('.timer')] + '.service' for name in required}
    problems = []
    scheduled = {name for name in masked if name.endswith('.timer') or name in SCHEDULERS | jobs}
    if scheduled != intended:
        problems.append(f'masked timers, jobs or schedulers {sorted(scheduled)}, not {sorted(intended)}')
    if required - active:
        problems.append(f'timers not active: {sorted(required - active)}')
    return problems


def assert_shipped_timers(boot):
    masked = boot.command('systemctl list-unit-files --state=masked --no-legend --plain --no-pager --full', expected=None)
    timers = boot.command('systemctl list-timers --no-legend --plain --no-pager --full', expected=None)
    problems = shipped_timer_problems(BASE, masked, timers)
    assert not problems, f'the shipped timer set: {"; ".join(problems)}'
    print(f'shipped timers: {" ".join(sorted(SHIPPED_TIMERS[BASE][0]))} active; masked only '
          f'{" ".join(sorted(SHIPPED_TIMERS[BASE][1]))}: PASS', flush=True)


def assert_kernel_exposure(boot):
    """Read the settings in the guest, as the logged-in user, and fail on a weaker one."""
    paths = ' '.join(f'/proc/sys/{key}' for key in KERNEL_EXPOSURE)
    data = boot.command(f"for f in {paths}; do printf 'WAY-SYSCTL %s %s\\n' \"$f\" \"$(cat \"$f\")\"; done")
    values = {}
    for key, (low, high) in KERNEL_EXPOSURE.items():
        found = re.search(rf'(?m)^WAY-SYSCTL /proc/sys/{re.escape(key)} (-?\d+)$', data)
        assert found, f'{key} not readable in the guest: {data}'
        values[key] = value = int(found[1])
        assert value >= low and (high is None or value <= high), \
            f'{key} is {value}, weaker than the image sets ({low})'
    print('kernel exposure settings: PASS ' +
          ' '.join(f'{key.rsplit("/", 1)[-1]}={value}' for key, value in values.items()), flush=True)


# The owner's AI setup (docs/interfaces/way-ai-modes.md, "The setup service"): the client in the
# owner's terminal hands that terminal to the setup service (way-ai-setup.socket), which runs
# outside the session, asks polkit about the client's own process (the desktop's dialog, the
# owner's own password, AUTH_SELF, never kept), then reads the endpoint, model and key on that
# terminal itself. Everything else is refused before any prompt and leaves no provider record.
AI_SETUP_HELPER = '/usr/lib/way-image/way-ai-setup'
# PAM's line for a wrong password in the dialog.
POLKIT_AUTH_FAILED = re.compile(r'pam_unix\(polkit-1:auth\): authentication failure;.*\buser=wayuser\b')
POLKIT_JOURNAL = ("journalctl -b --no-pager -o cat | grep -E 'polkit-1:auth|org\\.waylinux\\.ai-setup' || true")
# What the walk saves when a request does not go on: polkitd's, the dialog's and the service's lines.
POLKIT_EVIDENCE = ("journalctl -b --no-pager -o short-monotonic -t polkitd -t polkit-agent-helper-1 "
                   "-t gnome-shell -u 'way-ai-setup@*' | tail -n 80")
SERVICE_JOURNAL = "journalctl -b --no-pager -o cat -u 'way-ai-setup@*' | tail -n 20"
# A USER record as way-audit-verify --dump prints it (tests/way-audit/verify/wa_dump.c): the
# subject, the actor fields, then the 236-byte payload (version, category, severity, key[64],
# value[160]) as ONE quoted string with zero bytes as dots.
SETUP_ROW = re.compile(
    r'^(?P<seq>\d+) \S+ user subject=(?P<id>\d+)/(?P<acts>\d+)(?P<agent>/agent)? pid=(?P<pid>\d+) '
    r'tid=\d+ uid=(?P<uid>\d+) euid=(?P<euid>\d+) result=-?\d+ "\.{12}provider\.key\.'
    r'(?P<name>[a-z]+\.[a-z]+)\.+actor_uid=(?P<actor>\d+) host=(?P<host>[a-zA-Z0-9.-]+) '
    r'result=(?P<result>[a-z-]+)\.*"$')
# The throwaway key the walk typed, kept for the disk scan after the first boot (never printed).
AI_SETUP_KEY = []


def setup_rows(output, after=0):
    """The provider records of an audit dump after sequence number `after`, as dicts."""
    return [match.groupdict() for line in output.splitlines()
            if (match := SETUP_ROW.match(line.strip())) and int(match['seq']) > after]


def audit_last_seq(output):
    seqs = [int(line.split(' ', 1)[0]) for line in output.splitlines() if re.match(r'^\d+ \d', line)]
    return max(seqs, default=0)


def setup_record(output, name, host, result, owner=None, after=0):
    """A provider record (name like 'provider.key.set.outcome') with exactly this host and result,
    written by the setup service (subject 0/0, no agent, uid and euid 0) for a person (the
    owner's uid when given; never 0)."""
    short = name.removeprefix('provider.key.')
    return any(row['name'] == short and row['host'] == host and row['result'] == result and
               row['id'] == '0' and row['acts'] == '0' and not row['agent'] and row['uid'] == '0' and
               row['euid'] == '0' and row['actor'] != '0' and (owner is None or row['actor'] == str(owner))
               for row in setup_rows(output, after))


def setup_transaction(output, after, expected, owner):
    """The provider records after `after` are exactly `expected` ('name host result'), in order,
    all of one service process, each by the service (subject 0/0, uid and euid 0) for the owner;
    and no device request was refused between the first and the last (a refused record emit)."""
    rows = setup_rows(output, after)
    got = [f"{row['name']} {row['host']} {row['result']}" for row in rows]
    assert got == expected, f'provider records {got}, expected {expected}'
    assert len({row['pid'] for row in rows}) == 1, f'records of more than one process: {rows}'
    assert all(row['id'] == '0' and row['acts'] == '0' and not row['agent'] and row['uid'] == '0' and
               row['euid'] == '0' and row['actor'] == str(owner) for row in rows), rows
    first, last = int(rows[0]['seq']), int(rows[-1]['seq'])
    span = [line for line in output.splitlines() if re.match(r'^\d+ \d', line.strip()) and
            first <= int(line.strip().split(' ', 1)[0]) <= last]
    assert not any(' refuse-device ' in line for line in span), f'a refused device request: {span}'


def ai_configuration_on_disk(disk, run, key=None):
    """(keys, provider files) the powered-off disk holds: the key folder is the broker's 0700
    folder, which no login can list, so it is read from the disk itself. With a key: also that
    no file under the journal, /home, /var/log or /etc holds it (freed blocks are not read). Both
    read the disk with tools/readback.py: the folders' names, and a copy of the regular files of
    /var/log, /home and /etc (links and special files are not copied) within DISK_COPY."""
    raw = run / 'ai-configuration.raw'
    copy = run / 'ai-configuration-files'
    try:
        subprocess.run(['qemu-img', 'convert', '-O', 'raw', '-S', '4k', str(disk), str(raw)], check=True)
        root_offset, _ = disk_layout(raw)['root']
        found = []
        with readback.Reader(raw, root_offset, IMAGE_READ) as image:
            for folder in ('/etc/wayllm/keys', '/etc/wayllm/providers.d'):
                kind = image.kind(folder)
                assert kind == 'folder', f'{folder} is missing on the disk: {kind or "not there"}'
                found.append(image.listing(folder))
        if key:
            readback.extract(raw, copy, [('/var/log', 'log'), ('/home', 'home'), ('/etc', 'etc')],
                             strict=False, bounds=DISK_COPY, offset=root_offset)
            files = [path for path in copy.rglob('*') if path.is_file() and not path.is_symlink()]
            assert any(path.parent.name == 'journal' or 'journal' in path.parts for path in files), \
                'the journal was not read from the disk'
            needle = re.escape(key.encode())
            holders = [str(path.relative_to(copy)) for path in files if readback.search(path, needle, len(key.encode()))]
            assert not holders, f'the throwaway key is in {holders}'
            print(f'AI setup: the throwaway key is in none of {len(files)} files of the journal, /var/log, '
                  '/home and /etc on the disk: PASS', flush=True)
        return tuple(found)
    finally:
        raw.unlink(missing_ok=True)
        shutil.rmtree(copy, ignore_errors=True)


def audit_dump(boot, ready, description, timeout=60):
    """way-audit-check's dump, again until ready(dump) (it may wait up to a minute on the collector)."""
    deadline = time.monotonic() + timeout
    while True:
        dump = boot.command('way-audit-check', expected=None, timeout=120)
        if ready(dump):
            return dump
        if time.monotonic() > deadline:
            raise AssertionError(f'timed out waiting for {description}; see {boot.run / "commands.log"}')
        time.sleep(1)


# A failure of the AI setup case: recorded, so that the refusals, the power-off and the later
# boots still run; main() fails the walk with it at the end (the verdict is never PASS with one).
AI_SETUP_FAILURES = []


def ai_setup_prompt(boot, password):
    """The owner's AI setup end to end and its refusals. The password is the walk's throwaway owner
    password; the key is a throwaway generated here. Set, Ctrl+C at a replacement's key prompt,
    remove; main() then reads the key and provider folders and scans the journal on the powered-off
    disk. Both parts run; a failure of either raises at the end with both named."""
    failures = []
    try:
        ai_setup_active(boot, password)
    except AssertionError as error:
        failures.append(f'active session: {error}')
        boot.shot('10-ai-setup-failed')
        boot.command(POLKIT_EVIDENCE, expected=None)
        boot.qmp.keys('ctrl', 'c')
        boot.type('exit\n')
        try:
            boot.wait_desktop('10-after-ai-setup-failure')
        except AssertionError as restore:
            failures.append(f'desktop not restored: {restore}')
    try:
        ai_setup_refusals(boot)
    except AssertionError as error:
        failures.append(f'refusals: {error}')
    if failures:
        raise AssertionError('AI setup: ' + '; '.join(failures))


def ai_authorise(boot, password, after, name, wrong_first=False):
    """The service asks polkit; the desktop shows its dialog; the owner answers. The prepare
    records come only once that is done."""
    boot.wait_command('pgrep -x pkcheck', lambda data: re.search(r'^[0-9]+$', data, re.M),
                      'the setup service asking polkit', timeout=20)
    time.sleep(2)
    boot.shot(f'10-ai-{name}-dialog')
    if wrong_first:
        boot.type('wrong' + secrets.token_hex(4) + '\n')
        journal = boot.wait_command(POLKIT_JOURNAL, lambda data: POLKIT_AUTH_FAILED.search(data),
                                    'the refusal of a wrong password', timeout=20)
        dump = boot.command('way-audit-check', expected=None, timeout=120)
        assert not setup_rows(dump, after), 'a provider record before the owner\'s password'
        # GNOME's dialog says "Sorry, that didn't work" and starts a new authentication; give it time.
        time.sleep(5)
        boot.shot(f'10-ai-{name}-dialog-again')
    boot.type(password)
    boot.qmp.keys('ret')
    try:
        return audit_dump(boot, lambda dump: setup_record(dump, 'provider.key.prepare.outcome', 'none', 'ready',
                                                          after=after),
                          f'the service\'s first prompt ({name})')
    except AssertionError:
        boot.shot(f'10-ai-{name}-no-prompt')
        boot.command(POLKIT_EVIDENCE, expected=None)
        raise


def ai_setup_active(boot, password):
    """In the active session on seat0: set a throwaway key (a wrong password first), exact records;
    a replacement cancelled with Ctrl+C at its key prompt; removal. Each request asks again."""
    owner = int(re.search(r'^(\d+)$', boot.command('id -u wayuser'), re.M)[1])
    # boot.command's output ends with its own status marker: the answer is a line of it.
    assert re.search(r'^no-pkexec$', boot.command('command -v pkexec || echo no-pkexec'), re.M), 'pkexec is installed'
    assert re.search(r'^active$', boot.command('systemctl is-active way-ai-setup.socket'), re.M)
    assert 'root wayuser 660' in boot.command("stat -c '%U %G %a' /run/way-ai-setup.sock")
    start = audit_last_seq(boot.command('way-audit-check', expected=None, timeout=120))
    boot.wait_desktop('10-before-ai-setup')
    boot.qmp.keys('ctrl', 'alt', 't')
    boot.wait_terminal(name='10-ai-setup-terminal')
    # Set, end to end.
    key = secrets.token_hex(16)  # throwaway; typed once, never printed or recorded
    AI_SETUP_KEY[:] = [key]
    boot.type('way-ai-setup set\n')
    ai_authorise(boot, password, start, 'set', wrong_first=True)
    boot.type('https://example.invalid/v1\n')
    boot.type('walk-model\n')
    time.sleep(3)
    boot.shot('10-ai-set-key-prompt')
    boot.type(key + '\n')
    dump = audit_dump(boot, lambda dump: setup_record(dump, 'provider.key.set.outcome', 'example.invalid',
                                                      'activated', after=start),
                      'the activated record', timeout=90)
    setup_transaction(dump, start, ['prepare.intent none pending', 'prepare.outcome none ready',
                                    'set.intent example.invalid pending', 'set.outcome example.invalid activated'],
                      owner)
    time.sleep(1)
    boot.shot('10-ai-set-configured')
    config = boot.command('cat /etc/wayllm/providers.d/primary.conf')
    assert 'base_url = https://example.invalid/v1' in config and 'allowed_hosts = example.invalid' in config \
        and re.search(r'^key_name = primary-[0-9a-f]{16}\s*$', config, re.M) and key not in config, config
    modes = boot.command("stat -c '%n %U:%G %a' /etc/wayllm/keys /etc/wayllm/providers.d/primary.conf")
    assert '/etc/wayllm/keys way-ask:way-ask 700' in modes and \
        '/etc/wayllm/providers.d/primary.conf root:root 644' in modes, modes
    assert boot.command('ls /etc/wayllm/keys', expected=None).count('Permission denied') == 1
    assert key not in boot.text(), 'the key reached the serial console'
    print('AI setup: the owner set a throwaway key through the setup service in the active session '
          '(a wrong password refused first): records exact, the service as subject, the owner as actor: PASS',
          flush=True)
    # A replacement cancelled with Ctrl+C at its key prompt.
    start = audit_last_seq(dump)
    boot.type('way-ai-setup replace\n')
    ai_authorise(boot, password, start, 'replace')
    boot.type('https://example.invalid/v2\n')
    boot.type('walk-model\n')
    time.sleep(3)
    boot.shot('10-ai-replace-key-prompt')
    boot.qmp.keys('ctrl', 'c')
    dump = audit_dump(boot, lambda dump: setup_record(dump, 'provider.key.replace.outcome', 'none', 'unchanged',
                                                      after=start), 'the cancelled record')
    setup_transaction(dump, start, ['prepare.intent none pending', 'prepare.outcome none ready',
                                    'replace.outcome none unchanged'], owner)
    boot.wait_command("pgrep -f '^/usr/lib/way-image/way-ai-setup serve$' || echo service-gone",
                      lambda data: 'service-gone' in data, 'the setup service to end', timeout=10)
    assert 'base_url = https://example.invalid/v1' in boot.command('cat /etc/wayllm/providers.d/primary.conf')
    # Echo is back: the shell restores, before a command, the terminal state it found at its prompt,
    # so stty run from there reports what the cancelled setup left.
    boot.type('stty -a > /home/wayuser/way-ai-echo-state\n')
    state = boot.wait_command("test -s /home/wayuser/way-ai-echo-state && "
                              "tr -s ' ;' '\\n' < /home/wayuser/way-ai-echo-state | grep -x -e echo -e -echo",
                              lambda data: re.search(r'^-?echo$', data, re.M), 'the terminal state', timeout=10)
    assert re.search(r'^echo$', state, re.M) and not re.search(r'^-echo$', state, re.M), \
        f'echo stayed off after Ctrl+C: {state}'
    boot.command('rm -f /home/wayuser/way-ai-echo-state')
    time.sleep(1)
    boot.shot('10-ai-replace-cancelled')
    print('AI setup: Ctrl+C at a replacement\'s key prompt: unchanged, the active pair kept, echo back: PASS', flush=True)
    # Removal, back to "AI not configured".
    start = audit_last_seq(dump)
    boot.type('way-ai-setup remove\n')
    ai_authorise(boot, password, start, 'remove')
    dump = audit_dump(boot, lambda dump: setup_record(dump, 'provider.key.remove.outcome', 'example.invalid',
                                                      'removed', after=start), 'the removal record')
    setup_transaction(dump, start, ['prepare.intent none pending', 'prepare.outcome none ready',
                                    'remove.intent example.invalid pending', 'remove.outcome example.invalid removed'],
                      owner)
    boot.command('test ! -e /etc/wayllm/providers.d/primary.conf')
    assert '[AI ERROR] AI not configured.' in boot.command('ai hello kernel', expected=3)
    boot.type('exit\n')
    boot.wait_desktop('10-after-ai-setup')
    print('AI setup: removal through the service: records exact, AI not configured again: PASS', flush=True)


def ai_setup_refusals(boot):
    """Outside the active session's terminal: refused before any prompt, and no provider record.
    (A process of the owner's user manager, which has no session, is not a case here: polkit counts
    it to the owner's display session and the desktop asks the owner's password; that is a stated
    limit, docs/LIMITATIONS.md.)"""
    start = audit_last_seq(boot.command('way-audit-check', expected=None, timeout=120))
    # The owner on the serial console: its terminal is a serial line, refused by the service.
    # --foreground: timeout would otherwise move the client out of the terminal's foreground.
    out = boot.command('timeout --foreground 20 way-ai-setup set < /dev/null', expected=None, timeout=60)
    assert "the descriptor is not the requester's own controlling terminal" in out and \
        'confirm with your password' not in out and 'HTTPS provider endpoint' not in out, \
        f'the setup client from the serial login: {out}'
    assert "the descriptor is not the requester's own controlling terminal" in boot.command(SERVICE_JOURNAL)
    print('AI setup from the serial login: refused before any prompt', flush=True)
    # The helper itself, started by the owner: it is no setuid program.
    out = boot.command(f'{AI_SETUP_HELPER} remove', expected=1)
    assert 'run as administrator inside an installed Way guest' in out, out
    # The client in the background of its terminal: it refuses before it connects.
    out = boot.command('way-ai-setup remove & wait $!', expected=None)
    assert 'run it in the foreground of its terminal' in out or 'run it on the terminal of a login session' in out, out
    dump = boot.command('way-audit-check', expected=None, timeout=120)
    assert not setup_rows(dump, start), f'a refused request wrote a provider record: {setup_rows(dump, start)}'
    print('AI setup refused outside the active session\'s terminal (serial login, the helper itself, a '
          'background job), no provider record: PASS', flush=True)


def on_walk(boot, password, probe):
    if not isinstance(probe, KioskProbe) or probe.disk != boot.disk.resolve():
        raise ValueError('on_walk requires the kiosk probe installed on this boot disk')
    try:
        flush_token_of(boot.disk)
    except OSError:
        raise ValueError('on_walk requires the shutdown flush unit installed on this boot disk') from None
    if screen_setup_on():
        boot.screen_setup(password, 'yes', 'yes')
    else:
        boot.setup(password, 'yes', 'yes')
    boot.login(password)
    assert_kernel_exposure(boot)
    cpu_output = boot.command("printf 'WAY-CPUS %s\\n' \"$(grep -c '^processor' /proc/cpuinfo)\"")
    measured = re.search(r'(?m)^WAY-CPUS (\d+)$', cpu_output)
    assert measured, cpu_output
    cpu_count = int(measured[1])
    expected_cpus = int(os.environ.get('WL_VM_CPUS', '4'))
    assert cpu_count == expected_cpus, (cpu_count, expected_cpus)
    print(f'way-image guest CPUs: {cpu_count}', flush=True)
    assert '7.3.4-way' in boot.command('uname -r')
    boot.answer_units('first boot')
    assert 'running' in boot.command('systemctl is-system-running --wait')
    assert_shipped_timers(boot)
    assert 'ai=enabled' in boot.command('cat /etc/way/setup')
    boot.command('test -c /dev/way -a -c /dev/way-consent -a -c /dev/way-store -a -c /dev/way-engine -a -c /dev/way-decide')
    boot.command('test ! -r /dev/way-consent -a ! -w /dev/way -a ! -x /run/way-prompt')
    answer = boot.command('ai hello kernel', expected=3)
    assert '[AI ERROR] AI not configured.' in answer
    assert '[AI ERROR] AI not configured.' in boot.command('ai --provider mock hello kernel', expected=3)
    code = "import socket,struct;s=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET);s.connect('/run/way-ask/wayllm-broker.sock');s.send(struct.pack('<HHIQIIII16s48s',3,17,1,0,32,0,0,5,b'',b'')+b'hello');r=s.recv(4096);print('direct-broker-status='+str(struct.unpack_from('<i',r,8)[0]));assert struct.unpack_from('<i',r,8)[0]==-21"
    assert 'direct-broker-status=-21' in boot.command('python3 -c ' + shlex.quote(code))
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
    kiosk_probe_result(boot, 'attention', 'way-sak-kiosk')
    boot.wait_screen('00-greeter-notice', trusted_notice, timeout=8)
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
    boot.wait_desktop('03-before-terminal')
    boot.qmp.keys('ctrl', 'alt', 't')
    boot.wait_terminal(name='03-terminal-ready')
    boot.type('echo way-image-terminal; echo way-image-terminal > /home/wayuser/terminal-witness\n')
    boot.wait_command('test "$(cat /home/wayuser/terminal-witness)" = way-image-terminal && echo witness-ready',
                      lambda data: 'witness-ready' in data,
                      'desktop terminal witness', timeout=10)
    boot.shot('03-terminal')
    assert 'way-image-terminal' not in boot.text()[before:]
    boot.type('exit\n')
    boot.wait_desktop('04-before-ask')
    boot.extension_info()
    boot.hold_ask_hotkey()
    boot.type('hello kernel\n')
    def labelled_answer(im):
        return sum(r > g + 25 and r > b + 25 for r, g, b in
                   (im.getpixel((x, y)) for x in range(115, 210) for y in range(530, 765))) > 50
    boot.wait_screen('04-ask', labelled_answer)
    boot.qmp.keys('esc')
    boot.wait_desktop('04-ask-closed')
    initial = boot.command('systemctl show way-w1-harmless -p InvocationID --value')
    decisions_before = boot.command('journalctl -b -u way-image-session --no-pager')
    refusals_before = decisions_before.count('action=APPROVE result=0')
    approvals_before = decisions_before.count('action=APPROVE result=1')
    identities_before = decisions_before.count('identity task=')
    boot.command('systemctl start --no-block way-image-restart.service')
    # The card names its requester by the kernel ticket (desktop/prompt/card_state.rs).
    identity_log = boot.wait_journal('way-image-session',
        lambda data: data.count('identity task=') > identities_before,
        'kernel requester identity', timeout=20)
    identities = re.findall(r'identity task=(\d+) principal=(\d+) acts_for=(\d+) user=(\S*)', identity_log)
    assert identities, 'card has no kernel identity record'
    _, principal, acts_for, account = identities[-1]
    assert int(principal) > 0
    uid = re.search(r'(?m)^\d+$', boot.command('id -u wayuser'))
    assert uid and account == 'wayuser' and acts_for == uid[0], (account, acts_for)
    # A VT switch can leave a black frame while the kiosk compositor starts.
    # Wait for the card before typing the approval noun into the new session.
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        shot = boot.shot('05-consent')
        image = desktop.Image.open(shot).convert('RGB')
        pixel = image.getpixel((10, 10))
        if pixel == (21, 38, 56):
            try:
                trusted_advice(image, phrase_set=True, card=True)
                card_identity(image, principal, account, acts_for)
                card_pending(image)
                break
            except AssertionError:
                pass
        time.sleep(.25)
    else:
        raise AssertionError('consent card did not appear after VT switch')
    # A short noun must be refused without consuming the card. This also
    # proves the success path waits for the last key to reach the kiosk.
    boot.type('restar')
    boot.wait_word_needed('06-short-noun', 'restar')
    boot.click_approve()
    refusal = 'No approval sent; type the verb noun to approve.'

    def refused_on_card(image):
        try:
            assert boot.noun_visible(image, 'restar')
            assert_text_in_band(image, refusal, 600, 670, 16)
            card_pending(image)
            return True
        except AssertionError:
            return False
    refused = boot.wait_screen('06-noun-refused', refused_on_card, timeout=4)
    print('noun refused on screen, card still pending; its journal record is checked after the approval',
          flush=True)
    entry_top = boot.noun_entry_top(refused)
    assert entry_top is not None, 'noun entry disappeared after refusal'
    boot.qmp.click(330, entry_top + 16)
    time.sleep(.1)
    boot.type('t')
    armed = boot.wait_noun_armed('06-armed')
    try:
        assert_text_in_band(armed, refusal, 600, 670, 16)
    except AssertionError:
        pass
    else:
        raise AssertionError('card status did not clear when typing resumed')
    boot.click_approve()
    boot.wait_screen('07-card-notice', lambda im: card_closing(im, 'APPROVED'), timeout=5)
    prompt = boot.wait_decision(approvals_before, 1, 'approved presenter result')
    assert prompt.count('action=APPROVE result=0') > refusals_before and \
           'No approval sent; type the verb noun to approve.' in prompt
    print('noun refused: PASS (screen and journal)', flush=True)
    boot.wait_desktop('07-approved')
    # The root probe ran during the card; this serial user's slice was frozen
    # then, so read its result only after the ordinary session is restored.
    kiosk_probe_result(boot, 'card', 'way-prompt-kiosk')
    # The session unit's peaks while the card was requested (its task limit is 16), and that the
    # kiosk check ran in its path (session-control runs it before the card).
    group = '/sys/fs/cgroup/system.slice/way-image-session.service'
    peaks = boot.command(f"printf 'PEAKS %s %s %s\\n' \"$(cat {group}/pids.peak)\" \"$(cat {group}/memory.peak)\" "
                         "\"$(systemctl show -p TasksMax --value way-image-session)\"")
    found = re.search(r'PEAKS (\d+) (\d+) (\S+)', peaks)
    assert found, peaks
    print(f'way-image-session peaks: tasks={found[1]} memory_bytes={found[2]} TasksMax={found[3]}', flush=True)
    checks = boot.command("printf 'CHECKS %s\\n' \"$(journalctl -b -u way-image-session --no-pager -o cat | "
                          "grep -c '^kiosk-session: PASS')\"", expected=None)
    found = re.search(r'CHECKS (\d+)', checks)
    assert found and int(found[1]) >= 1, f'the kiosk check did not run before the card: {checks}'
    checks = found[1]
    print(f'kiosk check in the card path: {checks} PASS line(s) in way-image-session', flush=True)
    try:
        result = boot.wait_journal('way-image-restart',
            lambda data: 'outcome status=0' in data and data.count('repoll status=0') == 2,
            'approved restart and both repolls')
    except AssertionError:
        boot.consent_claimed()  # names a lost claim instead of a timeout
        raise
    boot.consent_claimed()
    assert 'outcome status=0' in result and result.count('repoll status=0') == 2
    prompt = boot.wait_journal('way-image-session',
        lambda data: 'frozen=yes' in data and 'action=APPROVE result=1' in data,
        'approved presenter result')
    assert 'frozen=yes' in prompt and 'action=APPROVE result=1' in prompt
    assert prompt.count('final Card state: APPROVED') == 1, 'approved card state not recorded'
    assert boot.command('systemctl show way-w1-harmless -p InvocationID --value') != initial
    starts = boot.wait_command("journalctl -b -u way-w1-harmless --no-pager | grep -c 'Started way-w1-harmless.service'",
                               lambda data: bool(re.search(r'^2$', data, re.M)), 'second harmless start')
    assert re.search(r'^2$', starts, re.M), starts
    audit = boot.audit_check()
    assert 'VERIFIED' in audit and 'UNANCHORED' not in audit and 'FAILED' not in audit
    assert 'history: complete since boot' in audit
    assert 'dropped: 0 events in 0 gap records, 0 not yet stated' in audit
    for kind in ('consent-issued', 'consent-shown', 'consent-answered', 'consent-redeemed'):
        assert kind in audit, f'audit missing {kind}'
    assert 'running' in boot.command('systemctl is-system-running --wait')
    # A second card, refused with Escape: the closing frame names the REFUSED state.
    identities_before = boot.command('journalctl -b -u way-image-session --no-pager -o cat',
                                     expected=None).count('identity task=')
    boot.command('systemctl start --no-block way-image-restart.service')
    identity_log = boot.wait_journal('way-image-session',
        lambda data: data.count('identity task=') > identities_before,
        'second card requester identity', timeout=20)
    _, second, second_uid, second_account = re.findall(
        r'identity task=(\d+) principal=(\d+) acts_for=(\d+) user=(\S*)', identity_log)[-1]
    assert int(second) > 0 and (second_uid, second_account) == (acts_for, account)

    def pending_card(image):
        try:
            assert image.getpixel((10, 10)) == (21, 38, 56)
            card_identity(image, second, account, acts_for)
            card_pending(image)
            return True
        except AssertionError:
            return False
    boot.wait_screen('08-refusal-card', pending_card, timeout=20)
    boot.qmp.keys('esc')
    boot.wait_screen('08-refused-notice', lambda im: card_closing(im, 'REFUSED'), timeout=5)
    boot.wait_journal('way-image-session', lambda data: 'final Card state: REFUSED' in data,
                      'refused card state')
    boot.wait_journal('way-image-restart', lambda data: 'outcome status=-11' in data,
                      'refused restart request')
    boot.wait_desktop('08-refused-desktop')
    print('card states on screen: PENDING with deadline, APPROVED, REFUSED: PASS', flush=True)
    try:
        ai_setup_prompt(boot, password)
    except AssertionError as error:
        AI_SETUP_FAILURES.append(str(error))
        print(f'{error}: FAIL (recorded; the walk goes on and fails at its end)', flush=True)
    print('AI not configured in CLI and Ask Bar; desktop terminal, one approved restart, TPM audit: PASS', flush=True)
    boot.desktop_poweroff()

def off_walk(boot, password):
    boot.setup(password, 'no', 'no')
    boot.login(password)
    assert_kernel_exposure(boot)
    boot.answer_units('AI-off first boot')
    assert 'AI is off' in boot.command('ai hello kernel', expected=1)
    # Bypass ai and the answer route: a direct protocol client still gets denied.
    code = "import socket,struct;s=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET);s.connect('/run/way-ask/wayllm-broker.sock');s.send(struct.pack('<HHIQIIII16s48s',3,17,1,0,32,0,0,5,b'mock',b'')+b'hello');r=s.recv(4096);print('direct-broker-status='+str(struct.unpack_from('<i',r,8)[0]));assert struct.unpack_from('<i',r,8)[0]==-11"
    assert 'direct-broker-status=-11' in boot.command('python3 -c ' + shlex.quote(code))
    boot.command('way-restart-demo', expected=1)
    boot.wait_journal('way-image-restart', lambda data: 'reply status=-14' in data,
                      'disabled agent refusal')
    boot.wait_command("journalctl -b -u way-w1-harmless --no-pager | grep -c 'Started way-w1-harmless.service'",
                      lambda data: bool(re.search(r'^1$', data, re.M)),
                      'one harmless start with agents disabled')
    print('disabled AI and direct broker refused; disabled agent gate refused: PASS', flush=True)
    boot.poweroff()

def returning_walk(boot, password):
    boot.login(password)
    assert_kernel_exposure(boot)
    assert 'Choose a password' not in boot.text() and 'Enable AI questions' not in boot.text()
    boot.answer_units('returning boot')
    assert '[AI ERROR] AI not configured.' in boot.command('ai hello again', expected=3)
    assert 'ai=enabled\nagents=enabled' in boot.command('cat /etc/way/setup')
    assert 'boots=2' in boot.audit_check()
    boot.poweroff()

def main():
    suffix = '-' + BASE
    medium = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(os.environ.get('WL_IMAGE_OUT', ROOT / f'local/build/way-image{suffix}')) / 'way-test.qcow2'
    run = Path(os.environ.get('WL_IMAGE_SCRATCH', ROOT / f'local/tmp/way-image{suffix}')) / ('walk-' + time.strftime('%Y%m%d-%H%M%S') + '-' + secrets.token_hex(3))
    run.mkdir()
    print(f'way-image walk evidence: {run}', flush=True)
    start = time.monotonic()
    password = 'walk' + secrets.token_hex(8)  # generated per test; never printed or tracked
    disk = run / 'installed.qcow2'
    probe = install_with_kiosk_probe(medium, disk, run)
    boot = Boot(disk, run / 'enabled')
    try:
        on_walk(boot, password, probe)
    except Exception:
        boot.diagnose('enabled')
        raise
    finally:
        boot.close()
    keys, providers = ai_configuration_on_disk(disk, run, AI_SETUP_KEY[0] if AI_SETUP_KEY else None)
    assert keys == [] and providers == [], f'the AI setup left keys {keys} providers {providers}'
    print('AI setup: after set, a cancelled replacement and removal, the key folder and the provider folder '
          'are empty on the disk: PASS', flush=True)
    boot = Boot(disk, run / 'returning')
    try:
        returning_walk(boot, password)
    except Exception:
        boot.diagnose('returning')
        raise
    finally:
        boot.close()
    off_disk = run / 'disabled.qcow2'
    install(medium, off_disk)
    boot = Boot(off_disk, run / 'disabled')
    try:
        off_walk(boot, password)
    except Exception:
        boot.diagnose('disabled')
        raise
    finally:
        boot.close()
    elapsed = round(time.monotonic() - start, 1)
    if AI_SETUP_FAILURES:
        (run / 'verdict.json').write_text(json.dumps({'verdict': 'FAIL', 'seconds': elapsed,
            'ai_setup': AI_SETUP_FAILURES}, indent=2) + '\n')
        raise AssertionError('way-image outside judge: FAIL, ' + '; '.join(AI_SETUP_FAILURES))
    (run / 'verdict.json').write_text(json.dumps({'verdict': 'PASS', 'seconds': elapsed,
        'disk_boot': True, 'payload_disks': 0, 'returning_boot': True,
        'ai_disabled_refused': True, 'agents_disabled_refused': True}, indent=2) + '\n')
    print(f'way-image outside judge: PASS ({elapsed}s; {run})')

if __name__ == '__main__':
    main()
