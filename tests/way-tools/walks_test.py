#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host-side cases for the kernel-log judges of the walks. No guest.

The walks boot installed or signed images through tools/instance/boot.sh or
image/secureboot/boot.sh and judge them with code of their own. Each must fetch the
kernel log of every boot and hand it to tools/judge-boot.sh.

1. The login walks share one boot class (tests/way-image/walk.py, and its subclass in
   tests/way-secureboot/walk.py). Its kernel_log() is run here on a boot object that
   was never started, with the serial command replaced by a prepared answer: a clean
   log passes, a log with a splat fails, so does a log that does not begin at the
   boot, a splat on the console, and a log that cannot be fetched; and both ways a
   boot powers off go through it first.
2. Each walk reaches that judge for every boot it logs in to: the calls are looked for
   in the walks' sources, before the line that prints their verdict.
3. The signed test-image boots (a kernel and the small guest's initramfs in one signed
   file) ask the init for its kernel log (way.dmesg on the command line they sign) and
   call tools/judge-boot.sh --printed on each boot's console before they print PASS.
   tools/judge-boot.sh itself is exercised on prepared logs of that shape by run.sh.

Usage: python3 tests/way-tools/walks_test.py   (WL_TOOLS_TEST_SCRATCH for the scratch)
"""
import importlib.util
import os
from pathlib import Path
import re
import shutil
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
SCRATCH = Path(os.environ.get('WL_TOOLS_TEST_SCRATCH', ROOT / 'local/tmp/way-tools-test')) / 'walks'
FIRST = 'Linux version 7.3.4-way+ (way@waylinux) (gcc 15.2.0, GNU ld 2.46) #1 SMP PREEMPT_DYNAMIC'
STAMP = 'Nov 17 08:53:5{} way-instance kernel: '

cases = 0
wrong = 0


def expect(name, ok, detail=''):
    global cases, wrong
    cases += 1
    if ok:
        print(f'way-tools: ok walks: {name}')
    else:
        wrong += 1
        print(f'way-tools: WRONG walks: {name}{": " + detail if detail else ""}', file=sys.stderr)


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def journal(*messages, first=True):
    lines = [STAMP.format(1) + FIRST] if first else []
    lines += [STAMP.format(2) + 'Run /sbin/init as init process']
    lines += [STAMP.format(3) + message for message in messages]
    return '\n'.join(lines) + '\n\nWAY-CMD-7:0\n'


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
    boot.log = run / 'serial.log'
    boot.log.write_text(console() if serial is None else serial)
    boot.asked = []
    boot.sent = []
    boot.logged_in = True

    def command(command, expected=0, timeout=30):
        boot.asked.append(command)
        if isinstance(answer, Exception):
            raise answer
        return answer
    boot.command = command
    boot.send = boot.sent.append
    return boot


def judged(boot):
    """'pass', 'fail' (the judge refused the log) or the error that stopped it."""
    try:
        boot.kernel_log()
    except AssertionError as error:
        return 'fail', str(error)
    except Exception as error:  # the fetch itself
        return type(error).__name__, str(error)
    return 'pass', ''


def boot_class_cases(label, cls):
    if not hasattr(cls, 'kernel_log'):
        expect(f'{label}: the boot class fetches and judges the kernel log', False, 'no kernel_log()')
        return
    boot = boot_of(cls, 'clean', journal('EXT4-fs (vda1): re-mounted r/w.'))
    got, detail = judged(boot)
    expect(f'{label}: a clean kernel log passes', got == 'pass', detail)
    expect(f'{label}: the kernel log is asked of the guest itself',
           boot.asked == ['journalctl -k -b --no-pager'], repr(boot.asked))
    expect(f'{label}: the fetched log is kept with the run', (boot.run / 'kernel.log').is_file())
    for name, message in [
            ('a warning with its call trace', 'WARNING: security/way/core.c:120 at way_task_alloc+0x4c/0x90, CPU#2: rt/312'),
            ('a lockdep report', 'WARNING: possible circular locking dependency detected'),
            ('a BUG', 'BUG: sleeping function called from invalid context at kernel/locking/mutex.c:580'),
            ('a sanitizer report', 'UBSAN: array-index-out-of-bounds in drivers/way/engine/run.c:88:17'),
            ('an RCU stall', 'rcu: INFO: rcu_preempt self-detected stall on CPU')]:
        got, detail = judged(boot_of(cls, 'splat', journal(message)))
        expect(f'{label}: {name} in the kernel log fails the walk',
               got == 'fail' and message in detail, f'{got}: {detail[:200]}')
    got, detail = judged(boot_of(cls, 'late', journal('EXT4-fs (vda1): re-mounted r/w.', first=False)))
    expect(f'{label}: a kernel log that does not begin at the boot fails', got == 'fail', got)
    got, detail = judged(boot_of(cls, 'empty', '\nWAY-CMD-7:0\n'))
    expect(f'{label}: an empty answer fails', got == 'fail', got)
    got, detail = judged(boot_of(cls, 'console', journal(),
                                 console('[    3.512345] BUG: kernel NULL pointer dereference, address: 0000000000000010')))
    expect(f'{label}: a splat on the console alone fails', got == 'fail', got)
    got, detail = judged(boot_of(cls, 'unfetched', AssertionError("command 'journalctl -k -b --no-pager' exited 1, expected 0")))
    expect(f'{label}: a kernel log that cannot be fetched fails', got == 'fail', got)
    # Both ways a boot ends go through the judge before anything is sent to the guest.
    for ending in ('poweroff', 'desktop_poweroff'):
        boot = boot_of(cls, ending, journal())

        def stop():
            raise Stopped()
        boot.kernel_log = stop
        try:
            getattr(boot, ending)()
            reached = 'ended without the judge'
        except Stopped:
            reached = 'judge first' if not boot.sent else 'sent to the guest before the judge'
        except Exception as error:
            reached = f'{type(error).__name__} before the judge'
        expect(f'{label}: {ending}() judges the kernel log before the boot ends',
               reached == 'judge first', reached)


def before(source, call, verdict):
    """Is `call` in the source, ahead of the line that prints `verdict`?"""
    at = source.find(verdict)
    return at >= 0 and 0 <= source.find(call) < at


def main():
    image = load('image_walk_test', ROOT / 'tests/way-image/walk.py')
    boot_class_cases('image walk', image.Boot)
    secure = load('secure_walk_test', ROOT / 'tests/way-secureboot/walk.py')
    boot_class_cases('Secure Boot walk', secure.Boot)
    expect('Secure Boot walk: its boot class is the image walk\'s',
           issubclass(secure.Boot, secure.walk.Boot) and secure.Boot.poweroff is secure.walk.Boot.poweroff
           and getattr(secure.Boot, 'kernel_log', 1) is getattr(secure.walk.Boot, 'kernel_log', 2))

    def text(path):
        return (ROOT / path).read_text()

    # 2. Every boot a walk logs in to ends through the judge.
    source = text('tests/way-image/walk.py')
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
    source = text('tests/way-secureboot/walk.py')
    expect('Secure Boot walk: its three boots are the image walk\'s flows',
           all(flow in source for flow in ('walk.on_walk(boot', 'walk.returning_walk(boot', 'walk.off_walk(boot')))
    source = text('tests/way-release/run.py')
    expect('release walk: each boot it logs in to powers off through the judge',
           source.count('boot.login(password)') == source.count('boot.poweroff()') == 2)

    # 3. The signed test-image boots: the print is asked for where the command line is made,
    #    and each boot's console is judged before the walk says PASS.
    for walk, built, verdict, boots in [
            ('tests/way-auditquote/secureboot.py', 'tests/way-auditquote/secureboot.sh', 'guest: PASS', 1),
            ('tests/way-auditquote/secureboot-replay.py', 'tests/way-auditquote/secureboot-replay.py', ": PASS ({serial})", 1),
            ('tests/way-release/quote.py', 'tests/way-release/quote.sh', "print('way-release quote: PASS", 1),
            ('tests/way-release/permissive.py', 'tests/way-release/permissive.py', "'PASS', serial", 1),
            ('tests/way-secureboot/refusals.py', 'tests/way-secureboot/build-probes.sh', "results['probes'] = 'PASS'", 1)]:
        source = text(walk)
        call = re.search(r"tools/judge-boot\.sh'.*?'--printed'", source, re.S)
        expect(f'{walk}: judges each boot\'s console with tools/judge-boot.sh --printed before its verdict',
               bool(call) and source.count('tools/judge-boot.sh') == boots
               and before(source, 'tools/judge-boot.sh', verdict))
        expect(f'{built}: the signed command line asks the init for its kernel log',
               bool(re.search(r"cmdline.*console=ttyS0,115200 panic=-1 way\.dmesg", text(built))))
    # The boots these walks start and do not judge are the ones the firmware refuses:
    # no kernel runs, and the walks assert that themselves.
    expect('Secure Boot refusals: a refused boot is asserted to have started no kernel',
           "assert not re.search(r'WAY-BOOT|Linux version|" in text('tests/way-secureboot/refusals.py'))
    expect('release walk: the revoked boot is asserted to have started no kernel',
           "assert not re.search(r'Linux version|" in text('tests/way-release/run.py'))

    if wrong:
        print(f'way-tools: walks FAIL ({wrong} of {cases} cases)', file=sys.stderr)
        return 1
    print(f'way-tools: walks PASS ({cases} cases)')
    return 0


if __name__ == '__main__':
    sys.exit(main())
