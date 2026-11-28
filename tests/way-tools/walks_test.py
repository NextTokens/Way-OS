#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host-side cases for the kernel-log judges of the walks. No guest.

The walks boot installed or signed images through tools/instance/boot.sh or
image/secureboot/boot.sh and judge them with code of their own. Each must fetch the
kernel log of every boot and hand it to tools/judge-boot.sh.

1. The login walks share one boot class (tests/way-image/walk.py, and its subclass in
   tests/way-secureboot/walk.py). Its two judges are run here on a boot object that was
   never started:
   - shutdown_log(), for a boot that powered itself off: the journal is read from the
     boot's disk afterwards (tools/boot-journal.sh, replaced here by a stand-in that
     gives a prepared journal) and judged. A clean boot passes; a splat in the journal
     fails, so does a journal that cannot be read, or one without its own stop. What
     the kernel said after the journal stopped is not judged by a walk and not claimed:
     the walk does not offer the console of its power-off as evidence;
   - kernel_log(), for a boot the walk stops from outside: the journal is fetched
     through the login (the serial command is replaced by a prepared answer).
   poweroff() must judge after the guest has gone, with the console from the moment the
   power-off was asked for.
2. Each walk reaches a judge for every boot it logs in to: the calls are looked for in
   the walks' sources, before the line that prints their verdict.
3. The signed test-image boots (a kernel and the small guest's initramfs in one signed
   file, whose first process hands the kernel log over as in the small guest) call
   tools/judge-boot.sh --printed on each boot's console before they print PASS.
   tools/judge-boot.sh itself is exercised on prepared logs of that shape by run.sh.

Usage: python3 tests/way-tools/walks_test.py   (WL_TOOLS_TEST_SCRATCH for the scratch)
"""
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
SCRATCH = Path(os.environ.get('WL_TOOLS_TEST_SCRATCH', ROOT / 'local/tmp/way-tools-test')) / 'walks'
FAKE = SCRATCH / 'root'
FIRST = 'Linux version 7.3.4-way+ (way@waylinux) (gcc 15.2.0, GNU ld 2.46) #1 SMP PREEMPT_DYNAMIC'
STAMP = '[   {}.000000] way-instance kernel: '
TAIL = 'WAY-JOURNAL-TAIL status=0 missed=0'
FLUSH_TOKEN = '0f1e2d3c4b5a6978'
FLUSHED = ('audit: type=1400 audit(1795021850.100:200): apparmor="DENIED" operation="open" class="file" '
           'profile="tcpdump" name="/' + 'home/wayuser/.way-flush-' + FLUSH_TOKEN +
           '" pid=4242 comm="tcpdump" requested_mask="r" denied_mask="r" fsuid=1000 ouid=1000')
FETCH = ("printf 'WAY-JOURNAL-%s\\n' BEGIN; "
         'journalctl -b -q --no-pager -o json --output-fields=PRIORITY,MESSAGE,_SOURCE_MONOTONIC_TIMESTAMP '
         '_TRANSPORT=kernel SYSLOG_FACILITY=0; s=$?; '
         "printf 'WAY-JOURNAL-%s status=%s missed=%s\\n' TAIL \"$s\" \"$(journalctl -b --no-pager -o cat "
         '_TRANSPORT=driver | grep -c "Missed [0-9]* kernel messages")"')

cases = 0
wrong = 0


def expect(name, ok, detail=''):
    global cases, wrong
    cases += 1
    if ok:
        print(f'walks: ok {name}')
    else:
        wrong += 1
        print(f'walks: WRONG {name}{": " + detail if detail else ""}', file=sys.stderr)


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def record(priority, seconds, text):
    return json.dumps({'__CURSOR': 's=1', '__MONOTONIC_TIMESTAMP': str(seconds * 1000000 + 5),
                       '_SOURCE_MONOTONIC_TIMESTAMP': str(seconds * 1000000), 'PRIORITY': str(priority),
                       'MESSAGE': text})


def journal(*messages, first=True, end=TAIL, flush=True):
    """What the login answers the walk's one journal query with: its begin line, the
    kernel's records in the journal's order, each with its priority, then the tail line
    (end). A message is of priority 6, or a pair (priority, text)."""
    lines = ['$ ' + FETCH[:60], 'WAY-JOURNAL-BEGIN']
    if first:
        lines.append(record(5, 0, FIRST))
    lines.append(record(6, 1, 'Run /sbin/init as init process'))
    if flush:   # the walk's flush of the rate limiter: a denial with its token
        lines.append(record(5, 30, FLUSHED))
    for message in messages:
        priority, words = message if isinstance(message, tuple) else (6, message)
        lines.append(record(priority, 12, words))
    lines += [end] if end else []
    return '\n'.join(lines) + '\n\nWAY-CMD-7:0\n'


def exported(answer):
    """The same records as tools/boot-journal.sh writes them for the judge."""
    return subprocess.run([sys.executable, '-I', str(ROOT / 'tools/journal-export.py')],
                          input=answer, capture_output=True, text=True).stdout


def console(*kernel_lines):
    lines = ['[    0.000000] ' + FIRST, '[    0.926226] Run /sbin/init as init process',
             *kernel_lines, 'way-instance login: wayuser', 'Password:', 'wayuser@way-instance:~$ ']
    return '\r\n'.join(lines) + '\r\n'


class Stopped(Exception):
    pass


def boot_of(cls, name, answer, serial=None):
    """A boot object of the walk's class that never started a guest."""
    run = SCRATCH / name
    shutil.rmtree(run, ignore_errors=True)
    run.mkdir(parents=True)
    boot = cls.__new__(cls)
    boot.run = run
    boot.disk = run / 'installed.qcow2'
    boot.log = run / 'serial.log'
    boot.log.write_text(console() if serial is None else serial)
    boot.asked = []
    boot.sent = []
    boot.logged_in = True
    boot.flush_token = FLUSH_TOKEN   # as prepare_flush() leaves it; shutdown_log() is called directly here
    boot.acted = None   # as watch_input() leaves it for a walk that gave the guest no input

    def command(command, expected=0, timeout=30):
        boot.asked.append(command)
        if command.endswith('> /tmp/way-flush.sh'):
            return command + '\n\nWAY-CMD-5:0\n'
        if command == 'sh /tmp/way-flush.sh':
            return command + '\nWAY-FLUSH window=1\n\nWAY-CMD-6:0\n'
        if isinstance(answer, Exception):
            raise answer
        return answer
    boot.command = command
    boot.send = boot.sent.append
    return boot


def judged(call):
    """'pass', 'fail' (the judge refused the log) or the error that stopped it."""
    try:
        call()
    except AssertionError as error:
        return 'fail', str(error)
    except Exception as error:  # the fetch itself
        return type(error).__name__, str(error)
    return 'pass', ''


POWER_OFF = '         Unmounting boot.mou[   21.610001] {}\r\n[   21.789888] reboot: Power down\r\n'


def powered_off(cls, module, name, messages=(), end=TAIL + ' stopped=1', late='EXT4-fs (vda1): unmounting filesystem.',
                power_off=True, readable=True, flush=True):
    """shutdown_log() of a boot whose disk holds the given journal and whose console ended
    with the given power-off."""
    boot = boot_of(cls, name, None)
    start = boot.log.stat().st_size
    with boot.log.open('a') as file:
        file.write(POWER_OFF.format(late) if power_off else 'Stopped target graphical.target\r\n')
    (FAKE / 'journal').write_text(exported(journal(*messages, end=end, flush=flush)))
    (FAKE / 'readable').write_text('yes' if readable else 'no')
    real, module.ROOT = module.ROOT, FAKE
    try:
        return judged(lambda: boot.shutdown_log(start))
    finally:
        module.ROOT = real


def boot_class_cases(label, cls, module):
    module.secrets = type('FixedToken', (), {'token_hex': staticmethod(lambda n=16: FLUSH_TOKEN)})
    if not hasattr(cls, 'shutdown_log') or not hasattr(cls, 'kernel_log'):
        expect(f'{label}: the boot class judges the kernel log of a boot', False, 'no shutdown_log() or kernel_log()')
        return
    # A boot that powered itself off: the journal from its disk, and the console of the power-off.
    got, detail = powered_off(cls, module, 'off-clean', ['EXT4-fs (vda1): re-mounted r/w.'])
    expect(f'{label}: a clean boot and power-off pass', got == 'pass', detail)
    for name, message in [
            ('a warning with its call trace', 'WARNING: security/way/core.c:120 at way_task_alloc+0x4c/0x90, CPU#2: rt/312'),
            ('a lockdep report', '[ BUG: Invalid wait context ]'),
            ('a BUG', 'BUG: sleeping function called from invalid context at kernel/locking/mutex.c:580'),
            ('a sanitizer report', 'UBSAN: array-index-out-of-bounds in drivers/way/engine/run.c:88:17'),
            ('an RCU stall', 'rcu: INFO: rcu_preempt self-detected stall on CPU')]:
        got, detail = powered_off(cls, module, 'off-splat', [message])
        expect(f'{label}: {name} in the journal of the boot fails the walk',
               got == 'fail' and message in detail, f'{got}: {detail[:200]}')
    boot = boot_of(cls, 'unmeasured', None, 'EFI stub: WARNING: Failed to measure data for event 1: 0x8000000000000007\r\n' + console())
    start = boot.log.stat().st_size
    (FAKE / 'journal').write_text(exported(journal(end=TAIL + ' stopped=1')))
    (FAKE / 'readable').write_text('yes')
    real, module.ROOT = module.ROOT, FAKE
    try:
        got, detail = judged(lambda: boot.shutdown_log(start))
    finally:
        module.ROOT = real
    expect(f'{label}: a boot whose firmware failed to measure it fails the walk',
           got == 'fail' and 'failed to measure' in detail, f'{got}: {detail[:200]}')
    got, detail = powered_off(cls, module, 'off-no-event-log',
                              ['efi: SMBIOS=0x7b9d0000 TPMFinalLog=0x7bbd7000 ACPI=0x7bb7e000'])
    expect(f'{label}: a boot whose kernel names no TPM event log fails the walk (walks are measured boots)',
           got == 'fail' and 'TPMEventLog' in detail, f'{got}: {detail[:200]}')
    # The stub's words count only above the walk's first input: below it they are a test's.
    words = 'EFI stub: WARNING: Failed to measure data for event 1: 0x8000000000000007\r\n'
    boot = boot_of(cls, 'stub-words', None)
    boot.acted = boot.log.stat().st_size
    with boot.log.open('a') as file:
        file.write('$ sh probe.sh\r\n' + words)
    start = boot.log.stat().st_size
    (FAKE / 'journal').write_text(exported(journal(end=TAIL + ' stopped=1')))
    (FAKE / 'readable').write_text('yes')
    real, module.ROOT = module.ROOT, FAKE
    try:
        got, detail = judged(lambda: boot.shutdown_log(start))
        expect(f'{label}: the stub\'s words below the walk\'s first input are a test\'s', got == 'pass', f'{got}: {detail[:200]}')
        del boot.acted
        got, detail = judged(lambda: boot.shutdown_log(start))
        expect(f'{label}: a boot that did not note its first input is not judged',
               got == 'fail' and 'watch_input' in detail, f'{got}: {detail[:200]}')
    finally:
        module.ROOT = real
    # watch_input(): the first line typed, key pressed or pointer moved; looking is no input.
    boot = boot_of(cls, 'input', None)

    class Wire:
        def __init__(self):
            self.written = b''

        def write(self, data):
            self.written += data

        def flush(self):
            pass

    class Monitor:
        def __init__(self):
            self.calls = []

        def call(self, command, **arguments):
            self.calls.append(command)

    class Guest:
        pass
    boot.process, boot.qmp = Guest(), Monitor()
    boot.process.stdin = Wire()
    wire = boot.process.stdin
    boot.watch_input()
    boot.qmp.call('screendump', filename='x', format='png')
    looked = boot.acted
    with boot.log.open('a') as file:
        file.write('more of the boot\r\n')
    size = boot.log.stat().st_size
    boot.qmp.call('send-key', keys=[])
    with boot.log.open('a') as file:
        file.write('and what the key did\r\n')
    boot.process.stdin.write(b'ls\n')
    boot.process.stdin.flush()
    expect(f'{label}: watch_input() notes the console\'s length at the first key, and looking at the screen is no input',
           looked is None and boot.acted == size and wire.written == b'ls\n'
           and boot.qmp.calls == ['screendump', 'send-key'], f'{looked} {boot.acted} {size}')
    boot = boot_of(cls, 'typed', None)
    boot.process, boot.qmp = Guest(), Monitor()
    boot.process.stdin = Wire()
    boot.watch_input()
    size = boot.log.stat().st_size
    boot.process.stdin.write(b'wayuser\n')
    with boot.log.open('a') as file:
        file.write('wayuser\r\n')
    boot.qmp.call('input-send-event', events=[])
    expect(f'{label}: watch_input() notes the console\'s length at the first line typed',
           boot.acted == size, f'{boot.acted} {size}')
    got, detail = powered_off(cls, module, 'off-warning', [(4, 'something the kernel thought worth a warning')])
    expect(f'{label}: a kernel record of priority 4 that is no splat fails the walk',
           got == 'fail' and 'warning: <4>' in detail, f'{got}: {detail[:200]}')
    got, detail = powered_off(cls, module, 'off-notice', [(5, 'something the kernel thought worth a notice')])
    expect(f'{label}: a kernel record of priority 5 passes', got == 'pass', f'{got}: {detail[:200]}')
    got, detail = powered_off(cls, module, 'off-unread', readable=False)
    expect(f'{label}: a journal that cannot be read from the disk fails', got == 'fail', got)
    got, detail = powered_off(cls, module, 'off-no-stop', end=TAIL + ' stopped=0')
    expect(f'{label}: a journal without its own stop fails', got == 'fail', got)
    got, detail = powered_off(cls, module, 'off-unflushed', flush=False)
    expect(f'{label}: a journal without the flush of the rate limiter fails (copies dropped at the end would go unsaid)',
           got == 'fail' and 'flush of the rate limiter' in detail, f'{got}: {detail[:200]}')
    got, detail = powered_off(cls, module, 'off-missed', end='WAY-JOURNAL-TAIL status=0 missed=1 stopped=1')
    expect(f'{label}: a journal that missed kernel messages fails', got == 'fail', got)
    # An installed system's console takes errors only, so a walk cannot see a warning of the
    # shutdown after the journal stopped, and does not pretend to: the console is not judged.
    got, detail = powered_off(cls, module, 'off-late', late='WARNING: possible circular locking dependency detected')
    expect(f'{label}: the console of the power-off is not offered as judged', got == 'pass', f'{got}: {detail[:200]}')

    # A boot the walk stops from outside: the journal through the login.
    boot = boot_of(cls, 'clean', journal('EXT4-fs (vda1): re-mounted r/w.'))
    got, detail = judged(boot.kernel_log)
    expect(f'{label}: a clean journal fetched through the login passes', got == 'pass', detail)
    expect(f'{label}: the journal is asked for the kernel\'s records by transport and facility, and for its end',
           boot.asked[-1] == FETCH, repr(boot.asked))
    got, detail = judged(boot_of(cls, 'splat', journal('WARNING: possible circular locking dependency detected')).kernel_log)
    expect(f'{label}: a splat in a journal fetched through the login fails', got == 'fail', got)
    got, detail = judged(boot_of(cls, 'late', journal('EXT4-fs (vda1): re-mounted r/w.', first=False)).kernel_log)
    expect(f'{label}: a journal that does not begin at the boot fails', got == 'fail', got)
    got, detail = judged(boot_of(cls, 'cut', journal('EXT4-fs (vda1): re-mounted r/w.', end='')).kernel_log)
    expect(f'{label}: a journal cut short (no end line) fails', got == 'fail', got)
    got, detail = judged(boot_of(cls, 'program', journal(),
                                 console('[    3.512345] BUG: a line a program printed on the console')).kernel_log)
    expect(f'{label}: alarming text on the console is not the kernel\'s word', got == 'pass', got)
    got, detail = judged(boot_of(cls, 'unfetched', AssertionError("command 'journalctl ...' exited 1, expected 0")).kernel_log)
    expect(f'{label}: a journal that cannot be fetched fails', got == 'fail', got)

    # poweroff(): the judge runs when the guest has gone, on the console from the power-off on.
    boot = boot_of(cls, 'poweroff', None)
    events = []

    class Process:
        def wait(self, timeout=None):
            events.append('gone')
            return 0
    boot.process = Process()
    boot.send = lambda line: events.append('sent ' + line)
    boot.shutdown_log = lambda start: events.append(f'judged from {start}')
    boot.poweroff()
    expect(f'{label}: poweroff() judges after the guest has gone, from where the power-off was asked for',
           events == ['sent systemctl poweroff', 'gone', f'judged from {boot.log.stat().st_size}'], repr(events))

    def refuse(start):
        raise Stopped()
    boot.shutdown_log = refuse
    try:
        boot.poweroff()
        reached = 'no failure'
    except Stopped:
        reached = 'failed'
    expect(f'{label}: a kernel log that does not pass fails poweroff()', reached == 'failed', reached)


COPY_IMPORT = r'''
import importlib.util, json, os, sys
spec = importlib.util.spec_from_file_location('image_walk_copy', sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
print(json.dumps({'root': str(module.ROOT), 'toolroot_path': module.toolroot_path.__file__,
                  'path': os.environ.get('PATH', '')}))
'''


def agentic_copy_cases(harness):
    """tests/way-agentic/image.sh runs a copy of the image walk from its scratch, with the ROOT
    line swapped for the checkout. Its copy step runs here as written, into this test's scratch,
    and the copy is imported by a fresh interpreter, from that scratch, with no guest: every path
    the copy takes into the checkout (tools/ for toolroot_path, the desktop driver, the
    assertions) must resolve there, as the walk itself does."""
    step = re.search(r'''^python3 - "\$WL" "\$TMPDIR" <<'PY'\n(.*?)^PY$''', harness, re.M | re.S)
    expect('agentic image walk: its copy step is found', bool(step))
    if not step:
        return
    work = SCRATCH / 'agentic'
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    made = subprocess.run([sys.executable, '-I', '-', str(ROOT), str(work)], input=step[1],
                          capture_output=True, text=True, timeout=60)
    copy = work / 'image-walk.py'
    expect('agentic image walk: its copy step passes on today\'s walk and writes the copy',
           made.returncode == 0 and copy.is_file(), made.stderr[-400:])
    if copy.is_file():
        got = subprocess.run([sys.executable, '-I', '-c', COPY_IMPORT, str(copy)], cwd=work,
                             capture_output=True, text=True, timeout=120)
        seen = json.loads(got.stdout.strip().splitlines()[-1]) if got.returncode == 0 and got.stdout.strip() else {}
        expect('agentic image walk: the copy imports from scratch, without a guest',
               got.returncode == 0 and bool(seen), got.stderr[-600:])
        expect('agentic image walk: the copy\'s ROOT is the checkout',
               seen.get('root') == str(ROOT), str(seen.get('root')))
        expect('agentic image walk: the copy takes toolroot_path from the checkout\'s tools/',
               Path(seen.get('toolroot_path', '/')).resolve() == ROOT / 'tools/toolroot_path.py',
               str(seen.get('toolroot_path')))
    # Controls: the copy step reads the walk's code, not its text. Each is today's walk with one
    # change, in a root of this test's own; the step must refuse (by name, before any copy is
    # written) or accept it as said.
    walk = (ROOT / 'tests/way-image/walk.py').read_text()
    line = "sys.path.append(str(ROOT / 'tools'))"
    expect('agentic image walk (control): the walk takes tools/ from ROOT, once', walk.count(line) == 1)
    own_place = "sys.path.append(str(Path(__file__).resolve().parents[2] / 'tools'))"
    planted = [
        ('a walk that still takes a path from its own place', walk.replace(line, own_place), '__file__'),
        ('a walk that uses __file__ in an f-string field',
         walk.replace(line, "sys.path.append(f'{__file__}/../../tools')"), '__file__'),
        ('a walk that does not parse', walk.replace(line, line + '\ndef (:'), 'does not parse'),
        ('a walk with a comment that names __file__', walk.replace(line, line + '  # never __file__ here'), None),
        ('a walk with a string that names __file__',
         walk.replace(line, line + "\n_NOTE = 'paths come from ROOT, never __file__'"), None),
    ]
    for number, (what, text, refusal) in enumerate(planted):
        fake = SCRATCH / f'agentic-control-{number}'
        shutil.rmtree(fake, ignore_errors=True)
        (fake / 'tests/way-image').mkdir(parents=True)
        (fake / 'out').mkdir()
        (fake / 'tests/way-image/walk.py').write_text(text)
        got = subprocess.run([sys.executable, '-I', '-', str(fake), str(fake / 'out')], input=step[1],
                             capture_output=True, text=True, timeout=60)
        written = (fake / 'out/image-walk.py').exists()
        if refusal:
            expect(f'agentic image walk (control): {what} is refused by the copy step',
                   got.returncode != 0 and refusal in got.stderr and not written, got.stderr[-400:])
        else:
            expect(f'agentic image walk (control): {what} is accepted by the copy step',
                   got.returncode == 0 and written, got.stderr[-400:])
        shutil.rmtree(fake, ignore_errors=True)


def before(source, call, verdict):
    """Is `call` in the source, ahead of the line that prints `verdict`?"""
    at = source.find(verdict)
    return at >= 0 and 0 <= source.find(call) < at


def main():
    # A root for the walks' code in which tools/boot-journal.sh is a stand-in: it gives the
    # prepared journal, or fails as it does when a disk holds none. The judges are the real ones.
    (FAKE / 'tools').mkdir(parents=True, exist_ok=True)
    for name in ('judge-boot.sh', 'judge-log.sh', 'kernel-log.allow'):
        shutil.copyfile(ROOT / 'tools' / name, FAKE / 'tools' / name)
    (FAKE / 'tools/boot-journal.sh').write_text(
        '#!/bin/sh\nhere=$(dirname "$0")/..\n[ "$(cat "$here/readable")" = yes ] || '
        '{ echo "boot-journal: no journal on $1" >&2; exit 1; }\ncp "$here/journal" "$2"\n')
    image = load('image_walk_test', ROOT / 'tests/way-image/walk.py')
    boot_class_cases('image walk', image.Boot, image)
    # The walk judges the Debian image only: the retired earlier base, or any other, is refused
    # before anything boots.
    for base, said in (('ubuntu', 'is the retired earlier base'), ('fedora', 'WL_INSTANCE_DIST is debian, not fedora')):
        done = subprocess.run([sys.executable, '-B', str(ROOT / 'tests/way-image/walk.py')], capture_output=True,
                              text=True, env=dict(os.environ, WL_INSTANCE_DIST=base))
        expect(f'image walk: WL_INSTANCE_DIST={base} is refused', done.returncode == 1 and said in done.stderr,
               done.stderr[-300:])
    secure = load('secure_walk_test', ROOT / 'tests/way-secureboot/walk.py')
    boot_class_cases('Secure Boot walk', secure.Boot, secure.walk)
    expect('Secure Boot walk: its boot class is the image walk\'s',
           issubclass(secure.Boot, secure.walk.Boot) and secure.Boot.poweroff is secure.walk.Boot.poweroff
           and getattr(secure.Boot, 'shutdown_log', 1) is getattr(secure.walk.Boot, 'shutdown_log', 2))

    def text(path):
        return (ROOT / path).read_text()

    # 2. Every boot a walk logs in to ends through the judge.
    source = text('tests/way-image/walk.py')
    body = re.search(r'\n    def shutdown_log\(self, start\):.*?(?=\n    def )', source, re.S)
    expect('image walk: the journal from the disk is judged as that of a powered-off boot, without a console tail',
           bool(body) and "'--powered-off'" in body[0] and "'--tail'" not in body[0])
    for ending in ('poweroff', 'desktop_poweroff'):
        body = re.search(rf'\n    def {ending}\(self\):.*?(?=\n    def )', source, re.S)
        expect(f'image walk: {ending}() reads the kernel log from the disk once the guest has gone',
               bool(body) and 0 <= body[0].find('self.process.wait(') < body[0].find('self.shutdown_log(start)'))
    # The judged flush of the rate limiter comes after the boot's last test action. In the desktop
    # power-off that action is the click that confirms it, so the flush is the shutdown unit's
    # (install_flush_at_stop): desktop_poweroff() makes no flush of its own and requires that one.
    body = re.search(r'\n    def desktop_poweroff\(self\):.*?(?=\n    def )', source, re.S)
    expect('image walk: desktop_poweroff() makes no flush of its own before its interactions and requires the shutdown unit\'s',
           bool(body) and 'self.flush_limiter()' not in body[0] and 'prepare_flush' not in body[0]
           and 'self.flush_at_stop = True' in body[0] and 'flush_token_of(self.disk)' in body[0]
           and "self.type('gnome-session-quit --power-off\\n')" in body[0])
    install = re.search(r'\ndef install\(medium, target\):.*?(?=\ndef )', source, re.S)
    expect('image walk: install() puts the shutdown flush unit into every installed disk',
           bool(install) and 'install_flush_at_stop(target)' in install[0])
    unit = text('tests/way-image/flush-at-stop.service')
    expect('the shutdown flush unit stops after every ordinary service, the sessions and the display manager',
           'Before=basic.target user.slice display-manager.service shutdown.target' in unit
           and 'DefaultDependencies=no' in unit and 'ExecStop=' in unit)
    body = re.search(r'\n    def poweroff\(self\):.*?(?=\n    def )', source, re.S)
    expect('image walk: poweroff() flushes before it asks for the power-off',
           bool(body) and 0 <= body[0].find('self.flush_limiter()') < body[0].find("self.send('systemctl poweroff')"))
    for walk in ('tests/way-image/walk.py', 'tests/way-secureboot/walk.py'):
        expect(f'{walk}: a boot knows its disk', 'self.disk = disk' in text(walk))
    for flow, ending in [('on_walk', 'boot.desktop_poweroff()'), ('off_walk', 'boot.poweroff()'),
                         ('returning_walk', 'boot.poweroff()')]:
        body = re.search(rf'\ndef {flow}\(.*?(?=\ndef )', source, re.S)
        expect(f'image walk: {flow} ends its boot through the judge',
               bool(body) and body[0].rstrip().endswith(ending))
    expect('seats walk: judges its boot before its verdict',
           before(text('tests/way-seats/walk.py'), 'boot.kernel_log()', "print('way-seats outside judge: PASS'"))
    expect('phrase walk: judges its boot before its verdict',
           before(text('tests/way-phrase/change.py'), 'boot.kernel_log()', "print('way-phrase outside judge: PASS'"))
    expect('agentic image walk: its own boot powers off through the judge',
           before(text('tests/way-agentic/image-action.py'), 'b.poweroff()', "print('PASS installed Ask Bar"))
    expect('agentic image walk: its other boots are the image walk\'s own flows',
           "(r/'tests/way-image/walk.py').read_text()" in text('tests/way-agentic/image.sh'))
    agentic_copy_cases(text('tests/way-agentic/image.sh'))
    source = text('tests/way-secureboot/walk.py')
    expect('Secure Boot walk: its three boots are the image walk\'s flows',
           all(flow in source for flow in ('walk.on_walk(boot', 'walk.returning_walk(boot', 'walk.off_walk(boot')))
    source = text('tests/way-release/run.py')
    expect('release walk: each boot it logs in to powers off through the judge',
           source.count('boot.login(password)') == source.count('boot.poweroff()') == 2)

    # 3. The signed test-image boots: each boot's console, with the init's hand-over of the
    #    kernel log on it, is judged before the walk says PASS. Their initramfs is the small
    #    guest's, packed by tools/mk-initramfs.sh with tools/guest/init.
    for walk, built, verdict, judges in [
            ('tests/way-auditquote/secureboot.py', 'tests/way-auditquote/secureboot.sh', 'guest: PASS', 1),
            # Two: the walk's three boots, and its control, a boot that is unmeasured on purpose.
            ('tests/way-auditquote/secureboot-replay.py', 'tests/way-auditquote/secureboot.sh', ": PASS ({serial})", 2),
            ('tests/way-release/quote.py', 'tests/way-release/quote.sh', "print('way-release quote: PASS", 1),
            ('tests/way-release/permissive.py', 'tests/way-release/quote.sh', "'PASS', serial", 1),
            ('tests/way-secureboot/refusals.py', 'tests/way-secureboot/build-probes.sh', "results['probes'] = 'PASS'", 1)]:
        source = text(walk)
        call = re.search(r"tools/judge-boot\.sh'.*?'--printed'", source, re.S)
        positions = [match.start() for match in re.finditer('tools/judge-boot.sh', source)]
        ordered = bool(positions) and positions[-1] < source.find(verdict)
        if judges == 2:
            control = source.find("print('way-auditquote unmeasured-boot control: PASS")
            ordered = ordered and positions[0] < control < positions[1]
        expect(f'{walk}: judges each boot\'s console with tools/judge-boot.sh --printed before its verdict',
               bool(call) and len(positions) == judges and ordered
               and source.count("'--printed', '--measured'") == 1
               and before(source, "'--printed', '--measured'", verdict))
        expect(f'{walk}: its initramfs is the small guest\'s, whose init hands the kernel log over',
               'tools/mk-initramfs.sh' in text(built)
               and 'WAY-KMSG-END %s last=' in text('tools/guest/handover.c'))
    # The boots these walks start and do not judge are the ones the firmware refuses:
    # no kernel runs, and the walks assert that themselves.
    expect('Secure Boot refusals: a refused boot is asserted to have started no kernel',
           "assert not re.search(r'WAY-BOOT|Linux version|" in text('tests/way-secureboot/refusals.py'))
    expect('release walk: the revoked boot is asserted to have started no kernel',
           "assert not re.search(r'Linux version|" in text('tests/way-release/run.py'))

    # The walk's line for the shutdown flush unit's record: its serial, and whether it is last.
    walk_module = load('image_walk_record', ROOT / 'tests/way-image/walk.py')
    record = lambda n, token: (f'<5>[ 9.0] audit: type=1400 audit(9.0:{n}): apparmor="STATUS" operation="profile_remove" '
                               f'info="profile does not exist" error=-2 profile="unconfined" name="way-walk-flush-{token}" pid=1 comm="sh"')
    other = lambda n: f'<5>[ 8.0] audit: type=1400 audit(8.0:{n}): apparmor="DENIED" operation="open" profile="who" name="/etc/x"'
    token = '0f1e2d3c4b5a6978'
    for name, export, wanted in [
            ('the record is the boot\'s last', '\n'.join([other(1), other(2), record(3, token)]), (3, 3)),
            ('a record after it', '\n'.join([other(1), record(2, token), other(3)]), (2, 3)),
            ('another disk\'s record', '\n'.join([other(1), record(2, '1111111111111111')]), (None, 2)),
            ('no audit record', 'no records here', (None, None))]:
        expect(f'walk shutdown_record: {name}', walk_module.shutdown_record(export, token) == wanted,
               str(walk_module.shutdown_record(export, token)))
    # What a failure line says of the shutdown flush unit (flush_unit_detail): its own report,
    # systemd's lines about it (by the unit's name or its description), and nothing more.
    unit_said = 'way-image-flush-at-stop: TIMEOUT: the record way-walk-flush-x is not in the journal after 10 s'
    timed_out = 'way-image-flush-at-stop.service: Stopping timed out. Terminating.'
    failed = "way-image-flush-at-stop.service: Failed with result 'timeout'."
    stopping = '         Stopping Test-only flush of the kernel log\'s rate limiter at shutdown...'
    for name, console, has, lacks in [
            ('the unit\'s own report', unit_said, ['reported: ' + unit_said], ['printed no timeout']),
            ('systemd\'s timeout and failure lines name the unit', '\n'.join(['x', timed_out, failed]),
             ['printed no timeout or sync error', 'systemd about the unit: ' + timed_out + ' | ' + failed], ['reported:']),
            ('systemd\'s line by the description', stopping, ['systemd about the unit: ' + stopping.strip()], ['reported:']),
            ('nothing of the unit', 'reboot: Power down', ['printed no timeout or sync error on the console'],
             ['systemd about', 'reported:', 'ran out'])]:
        said = walk_module.flush_unit_detail(console)
        expect(f'walk flush_unit_detail: {name}', all(part in said for part in has) and not any(part in said for part in lacks), said)
    expect('image walk: flushed() and power_pending() say the same of the unit (flush_unit_detail)',
           text('tests/way-image/walk.py').count('flush_unit_detail(self.log.read_bytes()') == 2)
    body = re.search(r'\n    def shutdown_log\(self, start\):.*?(?=\n    def )', text('tests/way-image/walk.py'), re.S)
    expect('image walk: every judged shutdown prints the shutdown record\'s serial line',
           bool(body) and 'self.shutdown_record_line(journal)' in body[0])
    body = re.search(r'\n    def poweroff\(self\):.*?(?=\n    def )', text('tests/way-image/walk.py'), re.S)
    expect('image walk: poweroff() takes the pending screenshot, as desktop_poweroff() does',
           bool(body) and "self.shot('09-power-pending')" in body[0])

    # The one-sided dialog control's verdict (tests/way-tools/image-flush.py, burst_reason).
    flush_control = load('image_flush', ROOT / 'tests/way-tools/image-flush.py')
    # The fixtures follow the control's own numbers: its runs, and its records per run; the
    # limiter prints 400 copies of a window (the image's printk_ratelimit_burst) and drops the rest.
    RUNS = flush_control.BURST_RUNS
    PRINTED = 400
    DROPPED = flush_control.BURST_RUNS * flush_control.BURST_DENIALS - PRINTED
    expect('dialog control: the fixtures make the burst the control counts',
           PRINTED + DROPPED == flush_control.BURST_RECORDS and DROPPED >= 100)
    DONE = f'way-burst-done-0123456789abcdef ran={RUNS} executed={RUNS} statuses=0:{RUNS}'

    def export_of(printed_who, dropped, notice=True, before=5):
        lines = [f'<5>[ 1.0] audit: type=1400 audit(1.0:{n}): apparmor="DENIED" profile="other"' for n in range(1, before + 1)]
        serial = before
        for _ in range(printed_who):
            serial += 1
            lines.append(f'<5>[ 2.0] audit: type=1400 audit(2.0:{serial}): apparmor="DENIED" operation="open" profile="who" name="/etc/x"')
        serial += dropped
        if notice:
            lines.append(f'<4>[ 3.0] kauditd_printk_skb: {dropped} callbacks suppressed')
        lines.append(f'<5>[ 3.0] audit: type=1400 audit(3.0:{serial + 1}): apparmor="DENIED" profile="fusermount3"')
        return '\n'.join(lines) + '\n'

    def detail_of(*findings, faults=1, counted=None):
        # As tools/judge-log.sh prints them: the different warning lines, ten at most, then its count.
        counted = len(set(findings)) if counted is None else counted
        return ("kernel log of boot 'boot' did not pass; see x:\n"
                + ''.join(f'judge-boot: boot:   {f}\n' for f in findings)
                + (f'judge-boot: boot:   judge-log: {counted} warning lines ({counted} different)\n' if findings else '')
                + 'judge-boot: boot:   judge-log: passed by the allow-list: power-down (1)\n'
                + 'judge-boot: boot: a failure marker on the console, a splat in the kernel log, or a kernel record of priority 0 to 4 that the allow-list does not name\n'
                + f'judge-boot: boot: FAIL ({faults} faults)\n')
    notice = f'warning: <4> [   86.4] kauditd_printk_skb: {DROPPED} callbacks suppressed'
    expect('dialog control: a walk failed by the burst\'s notice alone, its drops all said, passes the control',
           flush_control.burst_reason(detail_of(notice), export_of(PRINTED, DROPPED), DONE) is None)
    negative = [
            ('a burst whose completion marker is missing', detail_of(notice), export_of(PRINTED, DROPPED), None),
            ('a burst that did not complete its runs', detail_of(notice), export_of(PRINTED, DROPPED), DONE.replace(f'ran={RUNS}', f'ran={RUNS - 80}')),
            ('a burst whose who was not executed', detail_of(notice), export_of(PRINTED, DROPPED),
             DONE.replace(f'executed={RUNS} statuses=0:{RUNS}', f'executed=0 statuses=127:{RUNS}')),
            ('ten notices and an eleventh, unrelated warning the judge did not show',
             detail_of(*[notice.replace('86.4', f'86.{n}') for n in range(10)], counted=11), export_of(PRINTED, DROPPED), DONE),
            ('a judge count that is not of warnings (a splat counted)',
             detail_of(notice).replace('judge-log: 1 warning lines (1 different)', 'judge-log: 1 warning lines (1 different)\njudge-boot: boot:   judge-log: 1 splat lines (1 different)'),
             export_of(PRINTED, DROPPED), DONE),
            ('no count line of the judge', detail_of(notice).replace('judge-boot: boot:   judge-log: 1 warning lines (1 different)\n', ''),
             export_of(PRINTED, DROPPED), DONE),
            ('a substring-only match (the notice text in a failure outside the judge)',
             f'the power-off dialog did not appear; screen: kauditd_printk_skb: {DROPPED} callbacks suppressed', export_of(PRINTED, DROPPED), DONE),
            ('the notice text inside another finding of the judge',
             detail_of(f'warning: <4> [ 9.0] way: note kauditd_printk_skb: {DROPPED} callbacks suppressed'), export_of(PRINTED, DROPPED), DONE),
            ('a notice of zero drops', detail_of(notice.replace(f' {DROPPED} callbacks', ' 0 callbacks')), export_of(PRINTED, DROPPED), DONE),
            ('a walk that passed', '', export_of(PRINTED, DROPPED), DONE),
            ('a walk that failed before its log was judged', 'the power-off dialog did not appear', export_of(PRINTED, DROPPED), DONE),
            ('a second finding beside the notice', detail_of(notice, 'splat: <4> [ 9.0] WARNING: at x'), export_of(PRINTED, DROPPED), DONE),
            ('a second fault of the judge', detail_of(notice, faults=2), export_of(PRINTED, DROPPED), DONE),
            ('a finding that is not the notice', detail_of('warning: <3> [ 9.0] some error'), export_of(PRINTED, DROPPED), DONE),
            ('missing serials the notices do not say', detail_of(notice), export_of(PRINTED, DROPPED, notice=False) + '<4>[ 4.0] kauditd_printk_skb: 7 callbacks suppressed\n', DONE),
            ('a small loss, not the burst', detail_of(notice), export_of(200, 40), DONE),
            ('no who denial in the export', detail_of(notice), export_of(0, DROPPED).replace('profile="who"', 'profile="x"'), DONE),
            ('a loss that does not add up to the burst', detail_of(notice), export_of(20, 200), DONE)]
    # The reason each case must fail for, in the list's order: the case bites only when its own
    # condition refuses it (a stale fixture, such as another run count in DONE, fails (i) first).
    because = [
        "(i) not met: the burst's completion marker",
        '(i) not met: the burst did not run',
        '(i) not met: the burst did not run',
        '(ii) not met: the judge counted 11 different warning lines and showed 10',
        "(ii) not met: the judge's counts are not of warnings alone: judge-log: 1 warning lines (1 different), "
        'judge-log: 1 splat lines',
        "(ii) not met: the judge's counts are not of warnings alone: no count line",
        '(ii) not met: the walk failed outside the kernel-log judge: the power-off dialog did not appear; screen',
        '(ii) not met: the judge names findings other than the notice of dropped copies: warning: <4> [ 9.0] way: note',
        '(ii) not met: a notice says no copy was dropped',
        '(ii) not met: the walk passed',
        '(ii) not met: the walk failed outside the kernel-log judge: the power-off dialog did not appear',
        '(ii) not met: the judge names findings other than the notice of dropped copies: splat:',
        "(ii) not met: the judge did not fail with exactly one fault: ['2']",
        '(ii) not met: the judge names findings other than the notice of dropped copies: warning: <3>',
        f'(iii) not met: {DROPPED} serials are missing but the notices say 7 copies were dropped',
        '(iii) not met: only 40 serials are missing',
        '(iii) not met: the export holds no audit record of the burst',
        "(iii) not met: the burst's printed `who` denials (20) and the missing serials (200) do not add up"]
    for (name, detail, export, marker), reason_wanted in zip(negative, because, strict=True):
        reason = flush_control.burst_reason(detail, export, marker)
        expect(f'dialog control: {name} fails the control for its own reason',
               reason is not None and reason.startswith(reason_wanted), reason)
    # The shipped-image check fails closed (tests/way-tools/image-flush.py, has_who_profile): only a
    # root file system read whole, with its /etc/apparmor.d, and debugfs's own "not found" count
    # as an image without the test profile; anything else stops the run.
    work = SCRATCH / 'who-profile'
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)

    class Whole:   # an image that is one file system, its root at offset 0
        @staticmethod
        def disk_layout(raw):
            return {'root': (0, raw.stat().st_size)}

    def file_system(name, folder=True, profile=False):
        source = work / f'{name}-tree'
        (source / 'etc').mkdir(parents=True)
        if folder:
            (source / 'etc/apparmor.d').mkdir()
            (source / 'etc/apparmor.d/usr.bin.example').write_text('profile example /usr/bin/example {}\n')
        if profile:
            (source / 'etc/apparmor.d/way-test-who').write_text('profile who /usr/bin/who {}\n')
        image = work / f'{name}.img'
        # The tool root's mke2fs with the tree's pinned configuration, never the machine's /etc one.
        subprocess.run([str(ROOT / 'tools/toolroot-bin/mke2fs'), '-q', '-F', '-t', 'ext4', '-d', str(source),
                        str(image), '8M'], check=True, capture_output=True)
        return image

    def fake_debugfs(name, script):
        tool = work / name / 'usr/sbin/debugfs'
        tool.parent.mkdir(parents=True)
        tool.write_text('#!/bin/sh\necho "debugfs 1.47.2 (1-Jan-2025)" >&2\n' + script)
        tool.chmod(0o755)
        # The check also runs qemu-img by name: tools/toolroot-bin/qemu-img, which follows the
        # selected tool root, so this one carries a copy of the real own-loader section too (copied,
        # never hard-linked to the shared tool root: the wrapper takes only files that lie inside
        # the selected root; made writable for its owner, as the shared root may be read-only).
        host_run = ROOT / 'local/toolroot-debian/host-run'
        if host_run.is_dir():
            shutil.copytree(host_run.resolve(), work / name / 'host-run', symlinks=True)
            subprocess.run(['chmod', '-R', 'u+w', '--', str(work / name / 'host-run')], check=True)
        return work / name

    def profile_verdict(image, toolroot=None):
        saved = os.environ.get('WL_TOOLROOT')
        if toolroot:
            os.environ['WL_TOOLROOT'] = str(toolroot)
        try:
            return flush_control.has_who_profile(Whole, image, work)
        except Exception as error:  # pylint: disable=broad-except
            return f'refused: {error}'
        finally:
            if saved is None:
                os.environ.pop('WL_TOOLROOT', None)
            else:
                os.environ['WL_TOOLROOT'] = saved

    zeroed = work / 'zeroed.img'
    zeroed.write_bytes(bytes(8 << 20))
    plain = file_system('plain')
    for name, image, toolroot, wanted in [
            ('an image whose root holds the profile', file_system('present', profile=True), None, True),
            ('an image whose root has no such file', plain, None, False),
            ('a file system without /etc/apparmor.d (not a root)', file_system('bare', folder=False), None,
             'refused: ' + str(work / 'bare.img') + ': its root file system has no /etc/apparmor.d directory'),
            ('bytes that are no file system', zeroed, None, 'refused: debugfs '),
            ('a file system debugfs cannot open, it exiting 0 (as it does for a plain path)', plain,
             fake_debugfs('unopened', 'echo "debugfs: Bad magic number in super-block while trying to open x" >&2\n'
                          'echo "stat: Filesystem not open" >&2\nexit 0\n'),
             'refused: debugfs gave no clear answer to stat /etc/apparmor.d'),
            ('an image that cannot be read', work / 'missing.img', None, 'refused: Command '),
            ('a debugfs that exits with an error', plain, fake_debugfs('exits', 'exit 1\n'),
             'refused: debugfs exited 1 on stat /etc/apparmor.d'),
            ('a debugfs that says nothing', plain, fake_debugfs('silent', 'exit 0\n'),
             'refused: debugfs gave no clear answer to stat /etc/apparmor.d'),
            ('a debugfs whose answer of the profile is unexpected', plain, fake_debugfs('odd',
             'case "$2" in "stat /etc/apparmor.d") echo "Inode: 12   Type: directory    Mode:  0755";;\n'
             '*) echo "stat: Filesystem not open" >&2;; esac\n'),
             'refused: debugfs gave no clear answer to stat /etc/apparmor.d/way-test-who')]:
        got = profile_verdict(image, toolroot)
        expect(f'shipped-image check: {name}',
               got is wanted if isinstance(wanted, bool) else isinstance(got, str) and got.startswith(wanted), got)
    # The walk's private copy: the profile written there is root's, mode 0644, and then found.
    class WholeDisk(Whole):
        PROTECTED = ()
    private = file_system('private')
    flush_control.install_who_profile(WholeDisk, private, work)
    raw, _, volume = flush_control.root_volume(WholeDisk, private, work)
    stat_of = flush_control.debugfs_stat(volume, flush_control.WHO_TARGET)
    raw.unlink()
    expect('private disk: the test profile is written root\'s, mode 0644, and the check then finds it',
           bool(stat_of) and bool(re.search(r'Mode:\s+0644\b', stat_of)) and
           bool(re.search(r'User:\s+0\s+Group:\s+0\b', stat_of)) and profile_verdict(private) is True, stat_of)
    expect('shipped-image check: no raw copy is left, also when the image could not be read',
           not list(work.glob('*.raw')), sorted(path.name for path in work.glob('*.raw')))
    stopped = subprocess.run([sys.executable, str(ROOT / 'tests/way-tools/image-flush.py'), '--mode', 'line'],
                             capture_output=True, text=True, timeout=120,
                             env=dict(os.environ, WL_IMAGE_OUT=str(work / 'no-image'), WL_TOOLS_TEST_SCRATCH=str(work)))
    expect('shipped-image check: an image that cannot be checked stops the control before any walk',
           stopped.returncode == 1 and 'could not be checked for /etc/apparmor.d/way-test-who' in stopped.stdout
           and 'installed' not in stopped.stdout, stopped.stdout[-300:] + stopped.stderr[-300:])
    shutil.rmtree(work, ignore_errors=True)
    refused = subprocess.run([sys.executable, str(ROOT / 'tests/way-tools/image-flush.py'), '--mode', 'dialog', '--old', 'b6edf11'],
                             capture_output=True, text=True)
    expect('dialog control: --old with --mode dialog is refused with its reason',
           refused.returncode == 2 and 'there is no hole to contrast' in refused.stderr and 'confirm is the two-sided proof' in refused.stderr)

    if wrong:
        print(f'way-tools: walks FAIL ({wrong} of {cases} cases)', file=sys.stderr)
        return 1
    print(f'way-tools: walks PASS ({cases} cases)')
    return 0


if __name__ == '__main__':
    sys.exit(main())
