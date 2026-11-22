#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Control of the walk's flush of printk's rate limiter (wave 13, rounds 11 to 13), in the installed image.

The first boot of the image walk (tests/way-image/walk.py, on_walk: first-boot setup, the
graphical login, the AI, the desktop terminal, one approved restart, the audit check, and the
desktop power-off: the terminal, the power-off dialog, the click that confirms it), with a burst
of Linux-audit records late in its ending: a script of the image's user runs the distribution's
`who -a` 267 times, twenty at a time, each denied three reads by a TEST-ONLY AppArmor profile that
the control writes into the walk's private disk before it boots (tests/way-tools/image-flush/
way-test-who; Debian ships no profile for `who`), about 800 records in well under the limiter's
one-second window (the image's command line: printk_ratelimit=1, printk_ratelimit_burst=400; so
about 400 copies printed and about 400 dropped). The burst's density, not its count, is what the
control keeps from the earlier base (four denials for each of 200 runs there): about 800 records
inside one window. Measured on Debian 13 (2026-11-22; tests/way-tools/image-flush/way-test-who
says how): Debian's `who` makes exactly three reads the profile can deny without stopping it, each
once per run: the loader's cache /etc/ld.so.cache, the logind session folder
/run/systemd/sessions/ (refused, it reads no session file and no /dev/pts), and, for the
"system boot" line of -a, the time zone file (LC_ALL=C and TZ=:/etc/localtime make the reads
the same in every session); so 267 runs give 801 records. The walk of --mode line (2026-11-22):
133 runs printed with exactly these three records each (and one run's first), 400 copies printed
from the burst's first record in 70 ms, the next 401 (serials 509 to 909) dropped inside the
same window, and the kernel's "kauditd_printk_skb: 401 callbacks suppressed" at the flush.
  line     in the typed line that asks for the power-off, before it (round 12);
  dialog   while the power-off dialog is shown: started from that line, three seconds later,
           and the walk's click waits until it has run;
  confirm  at the confirmation: a process of the session started from that line runs the burst
           when the logout the click starts sends it SIGTERM.
Then the shutdown, and the journal read from the disk and judged.
  current code   the judged flush comes after the burst (round 13: the shutdown unit of the walk's
                 private disk, after every service, session and the display manager have stopped):
                 the kernel's notice of the dropped copies is in the journal, and the walk must FAIL,
                 for that reason alone (burst_reason): (i) the burst completed: its own marker,
                 "way-burst-done-<token> ran=267 executed=267 statuses=...", logged by the burst
                 once its 267 `who` runs have returned (each executed: no status 126 or 127), is
                 in the journal on the disk; (ii) the walk failed in the kernel-log judge, whose one
                 fault is the record of
                 priority 0 to 4, every finding it names (its own lines, not a text anywhere) is a
                 "kauditd_printk_skb: N callbacks suppressed" notice with N > 0; (iii) the serials
                 missing from the export are exactly the copies the notices say were dropped, at
                 least 100 of them, the first after the burst's first
                 `who` denial, and the burst's printed `who` denials and the missing serials add up
                 to its about 800 records (within 100).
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
sys.path.append(str(Path(__file__).resolve().parents[2] / 'tools'))
import toolroot_path  # noqa: E402,F401  tools/toolroot-bin first in PATH: the tool root's qemu-img

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
SCRATCH = Path(os.environ.get('WL_TOOLS_TEST_SCRATCH', ROOT / 'local/tmp/way-tools-test')) / 'image-flush'
BASE = os.environ.get('WL_INSTANCE_DIST', 'debian')
if BASE != 'debian':
    raise SystemExit(f'image-flush: no image for WL_INSTANCE_DIST={BASE}')
MEDIUM = Path(os.environ.get('WL_IMAGE_OUT', ROOT / 'local/build/way-image-debian')) / 'way-test.qcow2'
BURST_TOKEN = secrets.token_hex(8)
# The burst, then its marker in the user's journal (the journal on the disk is read after the walk).
# Each run prints the exit status of its `who` once `who` has returned: ran counts the runs that
# got that far, executed those whose `who` was executed at all (any status but the shell's 126,
# not executable, and 127, not found: `who` has run and been denied its reads, whatever its own
# status then), statuses how often each status came.
BURST_RUNS = 267
BURST = (f"statuses=$(seq {BURST_RUNS} | xargs -P 20 -I@ sh -c "
         "'LC_ALL=C TZ=:/etc/localtime who -a > /dev/null 2>&1; echo $?')\n"
         "ran=$(printf '%s\\n' \"$statuses\" | grep -c .)\n"
         "executed=$(printf '%s\\n' \"$statuses\" | grep -c -v -x -e 126 -e 127)\n"
         "counted=$(printf '%s\\n' \"$statuses\" | sort -n | uniq -c | awk '{ printf \"%s%s:%s\", s, $2, $1; s = \",\" }')\n"
         f"logger -t way-burst \"way-burst-done-{BURST_TOKEN} ran=$ran executed=$executed statuses=$counted\"\n")
COMPLETE = re.compile(rf' ran={BURST_RUNS} executed={BURST_RUNS} statuses=[0-9:,]+$')
# The scripts the modes start from the power-off line (written through the serial login).
STAGED = {
    '/tmp/way-burst.sh': BURST,
    '/tmp/way-burst-later.sh': 'sleep 3\nsh /tmp/way-burst.sh\n',
    '/tmp/way-burst-at-exit.sh': "trap 'sh /tmp/way-burst.sh; exit 0' TERM HUP\nwhile :; do sleep 1; done\n",
}
PREFIX = {'line': 'sh /tmp/way-burst.sh; ', 'dialog': 'sh /tmp/way-burst-later.sh & ',
          'confirm': 'sh /tmp/way-burst-at-exit.sh & '}


BURST_DENIALS = 3      # per run of `who -a` (measured on Debian 13: ld.so.cache, sessions/, the time zone file)
BURST_RECORDS = BURST_RUNS * BURST_DENIALS   # 801
AUDIT = re.compile(r'audit: type=\d+ audit\([0-9.]+:(\d+)\): (.*)')
NOTICE = re.compile(r'kauditd_printk_skb: (\d+) callbacks suppressed')


def burst_reason(detail, export_text, marker):
    """None when the walk failed for the burst's reason alone (see the module's text), else which
    condition was not met. marker: the burst's completion line found in the disk's journal, or None."""
    if not marker:
        return '(i) not met: the burst\'s completion marker is not in the journal on the disk'
    if not COMPLETE.search(marker):
        return f'(i) not met: the burst did not run `who` {BURST_RUNS} times ({marker!r})'
    if not detail:
        return '(ii) not met: the walk passed'
    if not detail.startswith('kernel log of boot '):
        return '(ii) not met: the walk failed outside the kernel-log judge: ' + detail.splitlines()[0][:200]
    faults = re.findall(r'^judge-boot: [^:]+: FAIL \((\d+) faults?\)$', detail, re.M)
    if faults != ['1']:
        return f'(ii) not met: the judge did not fail with exactly one fault: {faults or "no FAIL line"}'
    if not re.search(r'^judge-boot: [^:]+: a failure marker on the console, a splat in the kernel log, or a kernel record of priority 0 to 4', detail, re.M):
        return '(ii) not met: the judge\'s fault is not the one of a record of priority 0 to 4'
    shown = [line for line in re.findall(r'^judge-boot: [^:]+:   (.*)$', detail, re.M)]
    findings = [line for line in shown if not line.startswith('judge-log: ')]
    # The judge prints at most ten different lines of each kind, then its count of them
    # (tools/judge-log.sh, report): every kind it counted must be warnings, and their number of
    # different lines must be the number shown here, or a finding went unseen.
    summaries = [re.match(r'judge-log: (\d+) (\w+) lines \((\d+) different\)$', line) for line in shown]
    summaries = [match for match in summaries if match]
    if [match.group(2) for match in summaries] != ['warning']:
        return '(ii) not met: the judge\'s counts are not of warnings alone: ' + \
            (', '.join(match.group(0) for match in summaries) or 'no count line')
    if int(summaries[0].group(3)) != len(set(findings)):
        return (f'(ii) not met: the judge counted {summaries[0].group(3)} different warning lines and showed '
                f'{len(set(findings))}: a finding is not shown')
    # The judge's own line for a record of priority 0 to 4 (tools/judge-log.sh, report warning).
    notice = re.compile(r'^warning: <[0-4]> (\[ *[0-9.]+\] )?kauditd_printk_skb: ([0-9]+) callbacks suppressed$')
    if not findings:
        return '(ii) not met: the judge names no finding'
    others = [line for line in findings if not notice.match(line)]
    if others:
        return '(ii) not met: the judge names findings other than the notice of dropped copies: ' + \
            '; '.join(line[:160] for line in others)[:400]
    if not all(int(notice.match(line).group(2)) > 0 for line in findings):
        return '(ii) not met: a notice says no copy was dropped'

    serials, who = {}, []
    for match in AUDIT.finditer(export_text):
        serials[int(match.group(1))] = match.group(2)
        if 'profile="who"' in match.group(2) and 'way-flush-' not in match.group(2):
            who.append(int(match.group(1)))
    dropped = sum(int(n) for n in NOTICE.findall(export_text))
    if not serials or not who:
        return '(iii) not met: the export holds no audit record of the burst (no `who` denial)'
    missing = [n for n in range(1, max(serials) + 1) if n not in serials]
    if len(missing) != dropped:
        return f'(iii) not met: {len(missing)} serials are missing but the notices say {dropped} copies were dropped'
    if len(missing) < 100:
        return f'(iii) not met: only {len(missing)} serials are missing: not the burst'
    if missing[0] < min(who):
        return f'(iii) not met: the first missing serial ({missing[0]}) comes before the burst\'s first `who` denial ({min(who)})'
    if abs(len(set(who)) + len(missing) - BURST_RECORDS) > 100:
        return f'(iii) not met: the burst\'s printed `who` denials ({len(set(who))}) and the missing serials ({len(missing)}) do not add up to its {BURST_RECORDS} records'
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


def prepared(label, source_root):
    module = load(f'walk_{label}', source_root / 'tests/way-image/walk.py')
    module.ROOT = source_root
    run = SCRATCH / label
    shutil.rmtree(run, ignore_errors=True)
    run.mkdir(parents=True)
    return module, run, run / 'installed.qcow2'


WHO_PROFILE = ROOT / 'tests/way-tools/image-flush/way-test-who'
WHO_TARGET = '/etc/apparmor.d/way-test-who'


def debugfs_tool():
    raw_tr = os.environ.get('WL_TOOLROOT')
    tr_root = Path(raw_tr) if raw_tr and Path(raw_tr).is_absolute() else ROOT / (raw_tr or 'local/toolroot-debian')
    return tr_root / 'usr/sbin/debugfs'


def root_volume(module, image, work, shared=False):
    """A raw copy of image and the debugfs volume of its root file system; the copy is removed
    when it cannot be made or its layout read. shared: read an image others may hold open."""
    raw = work / f'{image.stem}.raw'
    try:
        subprocess.run(['qemu-img', 'convert', *(['-U'] if shared else []), '-O', 'raw', '-S', '4k',
                        str(image), str(raw)], check=True)
        layout = module.disk_layout(raw)
        return raw, layout, f'{raw}?offset={layout["root"][0]}'
    except BaseException:
        raw.unlink(missing_ok=True)
        raise


DEBUGFS_BANNER = re.compile(r'^debugfs [0-9][0-9.]* \([^)]*\)$')


def debugfs_stat(volume, path):
    """debugfs's stat of path in volume: its output when the name is there, None when debugfs
    read the file system and said the name is not there, and an error for anything else: a
    non-zero exit, a file system it could not open (it says so on stderr and exits 0), or any
    other output."""
    result = subprocess.run([str(debugfs_tool()), '-R', f'stat {path}', volume],
                            capture_output=True, text=True, check=False)
    said = [line.strip() for line in result.stderr.splitlines() if line.strip()]
    said = [line for line in said if not DEBUGFS_BANNER.match(line)]
    if result.returncode != 0:
        raise RuntimeError(f'debugfs exited {result.returncode} on stat {path}: {"; ".join(said)[:200]}')
    if result.stdout.startswith('Inode:') and not said:
        return result.stdout
    if not result.stdout.strip() and said == [f'{path}: File not found by ext2_lookup']:
        return None
    raise RuntimeError(f'debugfs gave no clear answer to stat {path}: '
                       f'{(result.stdout.strip() or "no output")[:120]!r}; {"; ".join(said)[:200]}')


def has_who_profile(module, image, work):
    """Whether the root file system of image holds the test profile. Fails closed: the image
    must convert, its root file system open and hold /etc/apparmor.d as a directory, and debugfs
    say of the profile either its inode or that it is not found; anything else is an error."""
    raw, _, volume = root_volume(module, image, work, shared=True)
    try:
        folder = debugfs_stat(volume, '/etc/apparmor.d')
        if folder is None or 'Type: directory' not in folder.splitlines()[0]:
            raise RuntimeError(f'{image}: its root file system has no /etc/apparmor.d directory: not read as a root')
        return debugfs_stat(volume, WHO_TARGET) is not None
    finally:
        raw.unlink(missing_ok=True)


def install_who_profile(module, disk, run):
    """The test profile for `who` into this PRIVATE installed copy (the walk's disk), loaded at boot
    by the image's own apparmor.service; the boot and EFI partitions are checked unchanged."""
    raw, layout, volume = root_volume(module, disk, run)
    staged = run / 'who-profile.qcow2'
    try:
        protected = {name: module.partition_digest(raw, layout[name]) for name in module.PROTECTED}
        result = subprocess.run([str(debugfs_tool()), '-w', '-R', f'write {WHO_PROFILE} {WHO_TARGET}', volume],
                                capture_output=True, text=True, check=True)
        assert 'Allocated inode:' in result.stdout, result
        # As the packages install their profiles: root's, mode 0644.
        for command in (f'sif {WHO_TARGET} uid 0', f'sif {WHO_TARGET} gid 0', f'sif {WHO_TARGET} mode 0100644'):
            subprocess.run([str(debugfs_tool()), '-w', '-R', command, volume], capture_output=True, check=True)
        written = debugfs_stat(volume, WHO_TARGET)
        assert written and re.search(r'Mode:\s+0644\b', written) and re.search(r'User:\s+0\s+Group:\s+0\b', written), written
        if module.disk_layout(raw) != layout or any(module.partition_digest(raw, layout[name]) != protected[name]
                                                    for name in protected):
            raise ValueError('the test profile changed a boot or EFI partition')
        subprocess.run(['qemu-img', 'convert', '-O', 'qcow2', '-S', '4k', str(raw), str(staged)], check=True)
        subprocess.run(['qemu-img', 'check', str(staged)], check=True, stdout=subprocess.DEVNULL)
        os.replace(staged, disk)
        print(f'image-flush: private disk: test profile for who installed at {WHO_TARGET}', flush=True)
    finally:
        raw.unlink(missing_ok=True)
        staged.unlink(missing_ok=True)


def walk_current(label, mode):
    """The current walk's first boot, on a disk from its combined installer (the kiosk probe
    and the shutdown flush unit, bound to this disk; tests/way-image/probe_contract_test.py)."""
    module, run, disk = prepared(label, ROOT)
    probe = module.install_with_kiosk_probe(MEDIUM, disk, run)
    install_who_profile(module, disk, run)
    boot = module.Boot(disk, run / 'boot')
    return walk_once(module, run, disk, boot, mode, lambda password: module.on_walk(boot, password, probe))


def walk_old(label, source_root, mode):
    """An old commit's walk, whose on_walk takes no probe token (it predates it)."""
    module, run, disk = prepared(label, source_root)
    module.install(MEDIUM, disk)
    if hasattr(module, 'install_kiosk_probe'):   # that walk's main did so before the first boot
        module.install_kiosk_probe(disk, run)
    install_who_profile(load('walk_current_tools', ROOT / 'tests/way-image/walk.py'), disk, run)
    boot = module.Boot(disk, run / 'boot')
    old_walk = module.on_walk
    return walk_once(module, run, disk, boot, mode, lambda password: old_walk(boot, password))


def walk_once(module, run, disk, boot, mode, first_boot):
    password = 'walk' + secrets.token_hex(8)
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
        first_boot(password)
        verdict, detail = 'PASS', ''
    except AssertionError as error:
        verdict, detail = 'FAIL', str(error)
    finally:
        boot.close()
        try:
            marker = burst_marker(module, disk, run)
        finally:
            disk.unlink(missing_ok=True)
    export = run / 'boot' / 'kernel.log'
    serials = subprocess.run([sys.executable, str(ROOT / 'tests/way-tools/audit-serials.py'), str(export)],
                             capture_output=True, text=True).stdout.strip()
    return verdict, detail, serials, export, marker


def burst_marker(module, disk, run):
    """The burst's completion line in the journal on the disk (tools/readback.py --strict, no
    mount, within the bounds of tools/boot-journal.sh: 512 MiB a file, 4 GiB in all; a walked
    disk's journal of record: 2 files of 8 MiB), or None."""
    if not disk.exists():
        return None
    work = run / 'journal-read'
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir()
    try:
        raw = work / 'disk.raw'
        subprocess.run(['qemu-img', 'convert', '-O', 'raw', '-S', '4k', str(disk), str(raw)], check=True)
        offset, _ = module.partitions(raw)['root']
        sys.path.insert(0, str(ROOT / 'tools'))
        import readback  # pylint: disable=import-outside-toplevel
        try:
            readback.extract(raw, work / 'copy', [('/var/log/journal', 'journal')], strict=True, offset=offset,
                             bounds=readback.Bounds(entries=10000, depth=8, file_bytes=512 * 1024 ** 2,
                                                    total_bytes=4 * 1024 ** 3))
        except readback.Absent:
            return None
        raw.unlink()
        # Searched in pieces (readback.search), never read whole: a match of at most 1 KiB.
        wanted = re.compile(rb'way-burst-done-' + BURST_TOKEN.encode() +
                            rb' ran=\d{1,9} executed=\d{1,9} statuses=[0-9:,]{0,900}')
        for path in sorted(path for path in (work / 'copy').rglob('*.journal') if path.is_file()):
            found = readback.search(path, wanted, 1024)
            if found:
                return found.decode()
        return None
    finally:
        shutil.rmtree(work, ignore_errors=True)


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
    # The shipped image carries no test profile: the medium's root is checked before any walk.
    walk_tools = load('walk_shipped_check', ROOT / 'tests/way-image/walk.py')
    try:
        shipped = has_who_profile(walk_tools, MEDIUM, SCRATCH)
    except Exception as error:   # fail closed: an image not read is not an image without the profile
        print(f'image-flush: FAIL the shipped image {MEDIUM} could not be checked for {WHO_TARGET}: {error}')
        return 1
    if shipped:
        print(f'image-flush: FAIL the shipped image {MEDIUM} holds the test profile {WHO_TARGET}')
        return 1
    print(f'image-flush: the shipped image holds no {WHO_TARGET}: PASS', flush=True)
    good = True
    if args.old:
        verdict, detail, serials, _, marker = walk_old(f'old-{args.mode}', old_root(args.old), args.mode)
        print(f'image-flush: {args.mode}: code of {args.old}: walk {verdict} (wanted PASS: the hole this control closes)')
        print(f'image-flush:   {serials}; burst marker: {marker or "NOT FOUND"}')
        good &= verdict == 'PASS' and bool(marker) and bool(COMPLETE.search(marker))
    verdict, detail, serials, export, marker = walk_current(f'new-{args.mode}', args.mode)
    text = export.read_text(errors='replace') if export.exists() else ''
    reason = burst_reason(detail if verdict == 'FAIL' else '', text, marker)
    print(f'image-flush: {args.mode}: current code: walk {verdict} (wanted FAIL for the burst\'s reason alone): '
          + ('it did' if reason is None else 'NOT: ' + reason))
    print(f'image-flush:   {serials}; burst marker: {marker or "NOT FOUND"}')
    for line in detail.splitlines():
        if 'kauditd_printk_skb' in line or 'flush' in line:
            print('image-flush:   ' + line.strip()[:240])
    good &= reason is None
    print('image-flush: ' + ('PASS' if good else 'FAIL'))
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
