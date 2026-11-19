#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Control of the walk's flush of printk's rate limiter (wave 13, rounds 11 to 13), in the installed image.

The first boot of the image walk (tests/way-image/walk.py, on_walk: first-boot setup, the
graphical login, the AI, the desktop terminal, one approved restart, the audit check, and the
desktop power-off: the terminal, the power-off dialog, the click that confirms it), with a burst
of Linux-audit records late in its ending: a script of the image's user runs the distribution's
`who` 200 times, twenty at a time, each denied three files by its AppArmor profile, about 600
records in well under the limiter's one-second window. Where (--mode):
  line     in the typed line that asks for the power-off, before it (round 12);
  dialog   while the power-off dialog is shown: started from that line, three seconds later,
           and the walk's click waits until it has run;
  confirm  at the confirmation: a process of the session started from that line runs the burst
           when the logout the click starts sends it SIGTERM.
Then the shutdown, and the journal read from the disk and judged.
  current code   the judged flush comes after the burst (round 13: the shutdown unit of the walk's
                 private disk, after every service, session and the display manager have stopped):
                 the kernel's notice of the dropped copies is in the journal, and the walk must FAIL,
                 for that reason alone (burst_reason): the judge's one fault is the record of
                 priority 0 to 4, every finding it names is a "kauditd_printk_skb: N callbacks
                 suppressed" notice, the serials missing from the export are exactly the copies the
                 notices say were dropped, at least 100 of them, the first after the burst's first
                 `who` denial, and the burst's printed `who` denials and the missing serials add up
                 to its about 600 records (within 100).
  --old <commit> (line and confirm only) that commit's walk, whose flush came before the burst:
                 the walk passes, its copies lost unsaid (the serials of the export show a trailing
                 loss as "whole").
confirm is the two-sided proof of the hole the round-13 shutdown flush closes. dialog is
one-sided, the current code only: measured in round 13, the old code (b6edf11) also failed a
dialog-time burst (400 missing serials, one notice), because the shutdown's own audit records
(fusermount3 denials, about seven seconds later) come after the limiter's window has turned over
and have the kernel say the drop; so there is no hole at dialog time to contrast, only the last
window before the click, which is confirm's. --old with --mode dialog is refused. Each run prints
its verdicts and the serial check of the boot's export (tests/way-tools/audit-serials.py), and
exits 0 when every verdict is the expected one.

Usage: python3 tests/way-tools/image-flush.py [--mode line|dialog|confirm] [--old <commit>]
  (heavy lane: one or two walks' first boots) The installed image must be built (image/build.sh);
  WL_TOOLS_TEST_SCRATCH names the scratch (default local/tmp/way-tools-test), which must lie under
  this tree's local/ and be short (the walk's QMP socket path).
"""
import argparse
import base64
import time
import importlib.util
import os
import re
from pathlib import Path
import secrets
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
SCRATCH = Path(os.environ.get('WL_TOOLS_TEST_SCRATCH', ROOT / 'local/tmp/way-tools-test')) / 'image-flush'
MEDIUM = Path(os.environ.get('WL_IMAGE_OUT', ROOT / 'local/build/way-image')) / 'way-test.qcow2'
BURST = "seq 200 | xargs -P 20 -I@ sh -c 'who > /dev/null 2>&1'\n"
# The scripts the modes start from the power-off line (written through the serial login).
STAGED = {
    '/tmp/way-burst.sh': BURST,
    '/tmp/way-burst-later.sh': 'sleep 3\nsh /tmp/way-burst.sh\n',
    '/tmp/way-burst-at-exit.sh': "trap 'sh /tmp/way-burst.sh; exit 0' TERM HUP\nwhile :; do sleep 1; done\n",
}
PREFIX = {'line': 'sh /tmp/way-burst.sh; ', 'dialog': 'sh /tmp/way-burst-later.sh & ',
          'confirm': 'sh /tmp/way-burst-at-exit.sh & '}


BURST_RECORDS = 600   # 200 runs of `who`, three denials each
AUDIT = re.compile(r'audit: type=\d+ audit\([0-9.]+:(\d+)\): (.*)')
NOTICE = re.compile(r'kauditd_printk_skb: (\d+) callbacks suppressed')


def burst_reason(detail, export_text):
    """None when the walk failed for the burst's reason alone (see the module's text), else why not."""
    if not detail:
        return 'the walk passed'
    if not detail.startswith('kernel log of boot '):
        return 'the walk failed before its kernel log was judged: ' + detail.splitlines()[0][:200]
    faults = re.findall(r'^judge-boot: [^:]+: FAIL \((\d+) faults?\)$', detail, re.M)
    if faults != ['1']:
        return f'the judge did not fail with exactly one fault: {faults or "no FAIL line"}'
    if not re.search(r'^judge-boot: [^:]+: a failure marker on the console, a splat in the kernel log, or a kernel record of priority 0 to 4', detail, re.M):
        return 'the judge\'s fault is not the one of a record of priority 0 to 4'
    findings = [line for line in re.findall(r'^judge-boot: [^:]+:   (.*)$', detail, re.M)
                if not line.startswith('judge-log: ')]
    if not findings or not all(NOTICE.search(line) for line in findings):
        return 'the judge names findings other than the notice of dropped copies: ' + \
            '; '.join(line[:160] for line in findings if not NOTICE.search(line))[:400]
    serials, who = {}, []
    for match in AUDIT.finditer(export_text):
        serials[int(match.group(1))] = match.group(2)
        if 'profile="who"' in match.group(2) and 'way-flush-' not in match.group(2):
            who.append(int(match.group(1)))
    dropped = sum(int(n) for n in NOTICE.findall(export_text))
    if not serials or not who:
        return 'the export holds no audit record of the burst (no `who` denial)'
    missing = [n for n in range(1, max(serials) + 1) if n not in serials]
    if len(missing) != dropped:
        return f'{len(missing)} serials are missing but the notices say {dropped} copies were dropped'
    if len(missing) < 100:
        return f'only {len(missing)} serials are missing: not the burst'
    if missing[0] < min(who):
        return f'the first missing serial ({missing[0]}) comes before the burst\'s first `who` denial ({min(who)})'
    if abs(len(set(who)) + len(missing) - BURST_RECORDS) > 100:
        return f'the burst\'s printed `who` denials ({len(set(who))}) and the missing serials ({len(missing)}) do not add up to its {BURST_RECORDS} records'
    return None


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def old_root(commit):
    root = SCRATCH / f'old-{commit}'
    shutil.rmtree(root, ignore_errors=True)
    for path in ['tests/way-image/walk.py', 'tools/judge-boot.sh', 'tools/judge-log.sh', 'tools/kernel-log.allow',
                 'tools/journal-export.py', 'tools/boot-journal.sh']:
        data = subprocess.run(['git', '-C', str(ROOT), 'show', f'{commit}:{path}'], capture_output=True, check=True).stdout
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_bytes(data)
    # Everything else comes from the current tree (the guest's start-up, the installer, the
    # kiosk probe, the tool root): the control is about how a walk ends.
    for top in ROOT.iterdir():
        if top.name not in ('tests', 'tools', '.git'):
            (root / top.name).symlink_to(top)
    for folder in ('tests', 'tools'):
        for entry in (ROOT / folder).iterdir():
            if not (root / folder / entry.name).exists():
                (root / folder / entry.name).symlink_to(entry)
    for name in os.listdir(ROOT / 'tests/way-image'):
        if not (root / 'tests/way-image' / name).exists():
            (root / 'tests/way-image' / name).symlink_to(ROOT / 'tests/way-image' / name)
    return root


def walk_once(label, source_root, mode):
    module = load(f'walk_{label}', source_root / 'tests/way-image/walk.py')
    module.ROOT = source_root
    run = SCRATCH / label
    shutil.rmtree(run, ignore_errors=True)
    run.mkdir(parents=True)
    disk = run / 'installed.qcow2'
    module.install(MEDIUM, disk)
    if hasattr(module, 'install_kiosk_probe'):   # the walk's main does so before the first boot
        module.install_kiosk_probe(disk, run)
    password = 'walk' + secrets.token_hex(8)
    boot = module.Boot(disk, run / 'boot')
    login, typed, screen = boot.login, boot.type, boot.wait_screen

    def login_and_stage(value):
        login(value)
        for path, script in STAGED.items():
            encoded = base64.b64encode(script.encode()).decode()
            boot.command(f'printf %s {encoded} | base64 -d > {path}')

    def type_with_burst(value, *rest, **named):
        # The burst, started from the line that asks for the power-off.
        if 'gnome-session-quit --power-off' in value:
            value = PREFIX[mode] + value
        return typed(value, *rest, **named)

    def screen_then_wait(name, *rest, **named):
        image = screen(name, *rest, **named)
        if mode == 'dialog' and name == '08-power-dialog':
            time.sleep(8)   # the burst runs while the dialog is shown, before the click
        return image
    boot.login, boot.type, boot.wait_screen = login_and_stage, type_with_burst, screen_then_wait
    try:
        module.on_walk(boot, password)
        verdict, detail = 'PASS', ''
    except AssertionError as error:
        verdict, detail = 'FAIL', str(error)
    finally:
        boot.close()
        disk.unlink(missing_ok=True)
    export = run / 'boot' / 'kernel.log'
    serials = subprocess.run([sys.executable, str(ROOT / 'tests/way-tools/audit-serials.py'), str(export)],
                             capture_output=True, text=True).stdout.strip()
    return verdict, detail, serials, export


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--old')
    parser.add_argument('--mode', choices=sorted(PREFIX), default='line')
    args = parser.parse_args()
    if args.mode == 'dialog' and args.old:
        parser.error('--old is refused with --mode dialog: the old code also catches a dialog-time burst (the '
                     'shutdown\'s own audit records come after the window and have the kernel say the drop), so '
                     'there is no hole to contrast; dialog is one-sided, and --mode confirm is the two-sided proof')
    SCRATCH.mkdir(parents=True, exist_ok=True)
    good = True
    if args.old:
        verdict, detail, serials, _ = walk_once(f'old-{args.mode}', old_root(args.old), args.mode)
        print(f'image-flush: {args.mode}: code of {args.old}: walk {verdict} (wanted PASS: the hole this control closes)')
        print(f'image-flush:   {serials}')
        good &= verdict == 'PASS'
    verdict, detail, serials, export = walk_once(f'new-{args.mode}', ROOT, args.mode)
    text = export.read_text(errors='replace') if export.exists() else ''
    reason = burst_reason(detail if verdict == 'FAIL' else '', text)
    print(f'image-flush: {args.mode}: current code: walk {verdict} (wanted FAIL for the burst\'s reason alone): '
          + ('it did' if reason is None else 'NOT: ' + reason))
    print(f'image-flush:   {serials}')
    for line in detail.splitlines():
        if 'kauditd_printk_skb' in line or 'flush' in line:
            print('image-flush:   ' + line.strip()[:240])
    good &= reason is None
    print('image-flush: ' + ('PASS' if good else 'FAIL'))
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
