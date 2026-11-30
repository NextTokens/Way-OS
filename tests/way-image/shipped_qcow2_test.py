#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host test: no shipped qcow2 is written on the build machine on the Debian base (owner decision).

The final conversion that writes each shipped qcow2 runs in a Debian builder guest, with the pinned
qemu-utils (tools/guest-qemu-img.sh ship, its record "sha256 <hex> size <bytes> qemu-utils
<version>"); the build machine only checks the guest's qcow2 and moves it into place
(image/reproducible.py guest-qcow2).

1. The static rule, over every tracked file outside tests/ and docs: each qemu-img convert or
   create that writes a qcow2 is in a file classified here. A file whose qcow2 is not shipped is
   named with its reason; a shipped qcow2 must be written in the builder guest. A new writer
   fails until it is classified. Control cases plant both guarded and unguarded host writes.
2. The Debian path's own structure: the three image builds take the guest's qcow2
   (reproducible.py guest-qcow2) and convert none; the image builder guest and the release guest
   write it with tools/guest-qemu-img.sh, the release runner takes it by its record.
3. The traps, with a qemu-img first in PATH that refuses to convert or create and logs it:
   tools/release/resign-image.py on the Debian base refuses here; tools/release/ship-enrolment.py
   asks for a builder guest (refused here for want of a kernel) and writes nothing;
   tools/guest-qemu-img.sh and tools/builder_guest.py refuse outside a builder guest. No case
   leaves a qemu-img write in the log or a target behind.
4. image/reproducible.py guest-qcow2: the guest's qcow2 passes and is moved; a changed byte, a
   size, a qemu-utils version other than the pinned one, a malformed record and an existing target
   are refused, and nothing is moved then.
(tools/preview/package's own trap, with a stand-in guest, is in tests/way-tools/preview.sh.)
"""
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import toolroot_path  # noqa: E402,F401  tools/toolroot-bin first in PATH: the tool root's qemu-img
import builder_guest  # noqa: E402

# A real builder guest's mount table (/proc/self/mountinfo), as a guest step read it.
GUEST_MOUNTINFO = '24 29 0:22 / /sys rw,nosuid,nodev,noexec,relatime shared:6 - sysfs sysfs rw\n25 29 0:23 / /proc rw,nosuid,nodev,noexec,relatime shared:11 - proc proc rw\n26 29 0:6 / /dev rw,nosuid,relatime shared:2 - devtmpfs udev rw,size=1958560k,nr_inodes=489640,mode=755,inode64\n27 26 0:24 / /dev/pts rw,nosuid,noexec,relatime shared:3 - devpts devpts rw,gid=5,mode=600,ptmxmode=000\n28 29 0:25 / /run rw,nosuid,nodev,noexec,relatime shared:5 - tmpfs tmpfs rw,size=394228k,mode=755,inode64\n29 1 254:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw,discard,errors=remount-ro\n30 24 0:7 / /sys/kernel/security rw,nosuid,nodev,noexec,relatime shared:7 - securityfs securityfs rw\n31 26 0:26 / /dev/shm rw,nosuid,nodev shared:4 - tmpfs tmpfs rw,inode64\n32 24 0:27 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime shared:8 - cgroup2 cgroup2 rw,nsdelegate,memory_recursiveprot\n33 24 0:28 / /sys/fs/pstore rw,nosuid,nodev,noexec,relatime shared:9 - pstore pstore rw\n34 24 0:29 / /sys/fs/bpf rw,nosuid,nodev,noexec,relatime shared:10 - bpf bpf rw,mode=700\n35 25 0:30 / /proc/sys/fs/binfmt_misc rw,relatime shared:12 - autofs systemd-1 rw,fd=41,pgrp=1,timeout=0,minproto=5,maxproto=5,direct,pipe_ino=2903\n36 26 0:21 / /dev/mqueue rw,nosuid,nodev,noexec,relatime shared:13 - mqueue mqueue rw\n37 26 0:31 / /dev/hugepages rw,nosuid,nodev,relatime shared:14 - hugetlbfs hugetlbfs rw,pagesize=2M\n38 28 0:32 / /run/lock rw,nosuid,nodev,noexec,relatime shared:15 - tmpfs tmpfs rw,size=5120k,inode64\n39 24 0:8 / /sys/kernel/debug rw,nosuid,nodev,noexec,relatime shared:16 - debugfs debugfs rw\n40 24 0:13 / /sys/kernel/tracing rw,nosuid,nodev,noexec,relatime shared:17 - tracefs tracefs rw\n41 29 0:33 / /tmp rw,nosuid,nodev shared:18 - tmpfs tmpfs rw,nr_inodes=1048576,inode64\n82 28 0:34 / /run/credentials/systemd-journald.service ro,nosuid,nodev,noexec,relatime,nosymfollow shared:19 - tmpfs tmpfs rw,size=1024k,nr_inodes=1024,mode=700,inode64,noswap\n42 24 0:35 / /sys/fs/fuse/connections rw,nosuid,nodev,noexec,relatime shared:20 - fusectl fusectl rw\n43 24 0:36 / /sys/kernel/config rw,nosuid,nodev,noexec,relatime shared:21 - configfs configfs rw\n93 28 0:37 / /run/credentials/systemd-resolved.service ro,nosuid,nodev,noexec,relatime,nosymfollow shared:22 - tmpfs tmpfs rw,size=1024k,nr_inodes=1024,mode=700,inode64,noswap\n138 28 0:42 / /run/credentials/systemd-networkd.service ro,nosuid,nodev,noexec,relatime,nosymfollow shared:52 - tmpfs tmpfs rw,size=1024k,nr_inodes=1024,mode=700,inode64,noswap\n47 29 254:15 / /boot/efi rw,relatime shared:101 - vfat /dev/vda15 rw,fmask=0077,dmask=0077,codepage=437,iocharset=ascii,shortname=mixed,utf8,errors=remount-ro\n51 35 0:45 / /proc/sys/fs/binfmt_misc rw,nosuid,nodev,noexec,relatime shared:123 - binfmt_misc binfmt_misc rw\n56 29 254:16 / /way/payload ro,relatime shared:128 - ext4 /dev/vdb ro\n62 29 254:32 / /way/results rw,relatime shared:133 - ext4 /dev/vdc rw\n197 28 0:46 / /run/credentials/getty@tty1.service ro,nosuid,nodev,noexec,relatime,nosymfollow shared:139 - tmpfs tmpfs rw,size=1024k,nr_inodes=1024,mode=700,inode64,noswap\n67 29 0:48 / /var/tmp/way-step/tree/local/tmp/way-releasekeys/step rw,relatime shared:144 - tmpfs way-step rw,size=262144k,mode=700,inode64\n'
SHELL_WRITE = re.compile(r'\bqemu-img\s+(?:-\S+\s+)*(convert|create)\b')
PYTHON_WRITE = re.compile(r'''(?:['"]qemu-img['"]\s*,\s*['"]|qemu_img\(\s*['"])(convert|create)['"]''')
# The writes of a qcow2 to raw scratch for reading (convert ... -O raw) and raw scratch made by
# create -f raw are reads or scratch, not a qcow2.
READ = re.compile(r'''-O['"]?\s*,?\s*['"]?raw\b|-f['"]?\s*,?\s*['"]?raw\b''')

# Files whose qemu-img writes are not a shipped qcow2, with the reason.
NOT_SHIPPED = {
    'tools/instance/run-instance.sh': "an instance's own disks: its overlay of the base and the empty "
                                      'target drive the guest writes into (the shipped qcow2 comes from its results)',
    'tools/instance/console.sh': "a console instance's overlay of the base",
    'tools/instance/prepare.sh': "the prepared builder disks' overlays",
    'image/install.py': 'a test medium installed onto a blank test disk (tests/way-image/walk.py)',
    'tools/preview-recover.py': "the tester's own recovery of their VM's disk, on their machine",
}
# The guest's own writer: it refuses to run outside a builder guest before anything is written.
GUEST_ONLY = {
    'tools/guest-qemu-img.sh': "builder_guest_inside \"$here\" || refuse 'outside the builder guest'",
}


def writes(name, text):
    """The (line number, line) of each qemu-img convert or create that writes a qcow2."""
    found = []
    lines = text.split('\n')
    for number, line in enumerate(lines, 1):
        code = line.split('#', 1)[0] if not name.endswith('.py') else re.sub(r'\s#.*$', '', line)
        if not (SHELL_WRITE.search(code) or PYTHON_WRITE.search(code)):
            continue
        # A command continued on the next lines: read until it ends.
        whole, at = code, number
        while whole.rstrip().endswith(('\\', ',', '(')) and at < len(lines):
            whole += ' ' + lines[at]
            at += 1
        if not READ.search(whole):
            found.append((number, line))
    return found


def judge(name, text):
    """Why this file's qcow2 writes break the rule, or None."""
    found = writes(name, text)
    if not found or name in NOT_SHIPPED:
        return None
    if name in GUEST_ONLY:
        refusal = text.find(GUEST_ONLY[name])
        first = sum(len(line) + 1 for line in text.split('\n')[:found[0][0] - 1])
        if refusal < 0 or refusal > first:
            return f'{name}:{found[0][0]}: the guest\'s writer does not refuse outside a builder guest before it writes'
        return None
    return f'{name}:{found[0][0]}: a qemu-img write of a shipped qcow2 on the build machine'


def final_write_problem(text):
    """Why image/debian/builder.sh's finalise_target writes the target drive unsafely, or None.

    The zero (blkdiscard), the write (dd) and then the table's re-read (blockdev --rereadpt) of
    the target drive must all run, in that order, inside one `flock -x "$DISK" sh -c '...'`
    (systemd-udevd skips a locked disk, so no partition re-read sees a half-written disk, and no
    udev probe holds a partition open, which would make the re-read fail with EBUSY), with
    `udevadm settle` right before that command and right after it, and no blkdiscard, dd or
    blockdev --rereadpt of the disk outside it."""
    body = re.search(r'^finalise_target\(\) \{\n(.*?)^\}', text, re.S | re.M)
    if not body:
        return 'no finalise_target in image/debian/builder.sh'
    lines = [line.split('#', 1)[0].strip() for line in body.group(1).split('\n')]
    # Continued commands joined, so that one command is one entry.
    commands, part = [], ''
    for line in lines:
        part += (' ' if part else '') + line.rstrip('\\').strip()
        if not line.endswith('\\'):
            if part:
                commands.append(part)
            part = ''
    # The locked command: its single-quoted script, then its arguments, the disk first.
    head = 'flock -x "$DISK" sh -c \''
    locked = []
    for n, c in enumerate(commands):
        if not c.startswith(head):
            continue
        script, quote, rest = c[len(head):].partition("'")
        if quote and rest.lstrip().startswith('sh "$DISK" '):
            locked.append((n, script))
    if len(locked) != 1:
        return 'the zero and the write of the target drive are not under one flock -x "$DISK" sh -c \'...\' sh "$DISK"'
    at, script = locked[0]
    steps = [step.strip() for step in script.split('&&')]
    if (len(steps) != 3 or steps[0] != 'blkdiscard -z "$1"' or not steps[1].startswith('dd if="$2" of="$1" ')
            or steps[2] != 'blockdev --rereadpt "$1"'):
        return f'the locked command is not the zero, the write and the re-read, in that order, joined by &&: {script}'
    for n, c in enumerate(commands):
        if n != at and '$DISK' in c and (re.search(r'\b(blkdiscard|dd)\b', c) or re.search(r'\bblockdev\b.*--rereadpt', c)):
            return f'a blkdiscard, dd or re-read of the target drive outside the lock: {c}'
    if at == 0 or commands[at - 1] != 'udevadm settle':
        return 'udev is not settled right before the locked write'
    if at + 1 >= len(commands) or commands[at + 1] != 'udevadm settle':
        return 'udev is not settled right after the locked write'
    return None


def main():
    failures = 0

    def check(label, good, detail=''):
        nonlocal failures
        failures += not good
        print(f"shipped-qcow2 test: {'ok' if good else 'FAIL'} {label}" + ('' if good else f': {detail}'))

    # 1. The static rule over the tracked tree.
    tracked = subprocess.check_output(['git', '-C', str(ROOT), 'ls-files', '-z']).decode().split('\0')
    problems, writers = [], set()
    for name in tracked:
        if not name or name.startswith(('tests/', 'docs/')) or name.endswith('.md'):
            continue
        path = ROOT / name
        if not path.is_file() or path.is_symlink():
            continue
        text = path.read_bytes().decode(errors='replace')
        if writes(name, text):
            writers.add(name)
        problem = judge(name, text)
        if problem:
            problems.append(problem)
    check('no shipped qcow2 is written on the build machine on the Debian base (every writer classified)',
          not problems, '; '.join(problems[:4]))
    stale = sorted(name for name in set(NOT_SHIPPED) | set(GUEST_ONLY) if name not in writers)
    check('every classified writer still writes (no stale entry)', not stale, ', '.join(stale))
    # image/build.sh has no earlier base any more: it may write no qcow2 here at all.
    build = (ROOT / 'image/build.sh').read_text()
    agentic = (ROOT / 'services/agentic/image.sh').read_text()
    controls = (
        ('a write added to the image build', 'image/build.sh',
         build + 'qemu-img convert -O qcow2 -S 4k "$TMPDIR/canonical.raw" "$OUT/way-test.new.qcow2"\n', True),
        ('an earlier-base guarded write added to the image build', 'image/build.sh',
         build + '[ "$DIST" != ubuntu ] || qemu-img convert -O qcow2 a.raw b.qcow2\n', True),
        ('a write added to the agentic image build', 'services/agentic/image.sh',
         agentic + 'qemu-img convert -O qcow2 -S 4k "$TMPDIR/canonical.raw" "$WL_IMAGE_OUT/way-agentic.new.qcow2"\n', True),
        ('an earlier-base guarded write added to the agentic image build (that base has left the tree)',
         'services/agentic/image.sh', agentic + '[ "$DIST" != ubuntu ] || qemu-img convert -O qcow2 a.raw b.qcow2\n', True),
        ('an earlier-base guarded write', 'tools/release/ship-enrolment.py',
         "if os.environ.get('WL_INSTANCE_DIST') == 'ubuntu':\n    run(['qemu-img', 'convert', '-O', 'qcow2', raw, out])\n", True),
        ('a guard on another line', 'tools/release/ship-enrolment.py',
         "if os.environ.get('WL_INSTANCE_DIST') == 'ubuntu':\n    pass\nrun(['qemu-img', 'convert', '-O', 'qcow2', raw, out])\n", True),
        ('the tree\'s agentic image build', 'services/agentic/image.sh', agentic, False),
        ('a guard of another form', 'tools/release/ship-enrolment.py',
         "if os.environ.get('WL_INSTANCE_DIST') != 'debian':\n    run(['qemu-img', 'convert', '-O', 'qcow2', raw, out])\n", True),
        ('a write in the Debian Secure Boot build', 'image/secureboot/build-debian.sh',
         'qemu-img convert -O qcow2 -S 4k "$TMPDIR/canonical.raw" "$OUT/way-test.new.qcow2"\n', True),
        ('a new writer', 'tools/new-writer.sh', 'qemu-img convert -O qcow2 a.raw b.qcow2\n', True),
        ('a new Python writer', 'tools/new_writer.py', "run(['qemu-img', 'convert', '-O', 'qcow2', raw, out])\n", True),
        ('a continued Python write', 'tools/new_writer.py', "run(['qemu-img', 'convert',\n     '-O', 'qcow2', raw, out])\n", True),
        ('the tree\'s image build', 'image/build.sh', build, False),
        ('the guest\'s writer without its refusal', 'tools/guest-qemu-img.sh',
         (ROOT / 'tools/guest-qemu-img.sh').read_text().replace(GUEST_ONLY['tools/guest-qemu-img.sh'], 'x'), True),
        ('the guest\'s writer', 'tools/guest-qemu-img.sh', (ROOT / 'tools/guest-qemu-img.sh').read_text(), False),
        ('a read to raw scratch', 'tools/new-reader.sh', 'qemu-img convert -O raw a.qcow2 b.raw\n', False),
        ('a write in a comment', 'tools/new-reader.sh', '# qemu-img convert -O qcow2 a.raw b.qcow2\n', False),
    )
    for label, name, text, bad in controls:
        check(f'the rule\'s control: {label} ' + ('fails' if bad else 'passes'), bool(judge(name, text)) == bad,
              str(judge(name, text)))

    # 2. The Debian path's structure.
    for name in ('image/build.sh', 'image/secureboot/build-debian.sh', 'services/agentic/image.sh',
                 'tools/release/guest-release-run.sh'):
        check(f'{name} takes the guest\'s qcow2 by its record (reproducible.py guest-qcow2)',
              'image/reproducible.py guest-qcow2 ' in (ROOT / name).read_text())
    builder = (ROOT / 'image/debian/builder.sh').read_text()
    # The final disk onto the target drive, from which the shipped qcow2 is made: the zero and the
    # write and the table's re-read under one lock on the whole disk, udev settled right before and
    # right after (no partition re-read of a half-written disk, and no udev probe holding a partition
    # open while the table is re-read). Controls: an unlocked write, a lock round one command only,
    # a re-read outside the lock, a missing or a later settle, an extra unlocked zero or write
    # beside the locked command, the steps out of order and a script in double quotes each fail.
    check('the image builder guest writes and re-reads the final disk under a whole-disk lock, udev settled',
          final_write_problem(builder) is None, str(final_write_problem(builder)))
    script = 'blkdiscard -z "$1" && dd if="$2" of="$1" bs=4M && blockdev --rereadpt "$1"'
    settle = '    udevadm settle\n'
    lock = f"    flock -x \"$DISK\" sh -c '{script}' sh \"$DISK\" f.raw || fail x\n"
    locked = settle + lock + settle
    unlocked_lock = lock.replace(' && blockdev --rereadpt "$1"', '')
    for label, body, bad in (
            ('the locked form', locked, False),
            ('the locked form, continued on a second line',
             settle + lock.replace("' sh ", "' \\\n        sh ") + settle, False),
            ('an unlocked zero and write',
             settle + '    blkdiscard -z "$DISK"\n    dd if=f.raw of="$DISK" bs=4M\n    blockdev --rereadpt "$DISK"\n' + settle, True),
            ('a lock round the zero only',
             settle + "    flock -x \"$DISK\" blkdiscard -z \"$DISK\"\n"
             "    dd if=f.raw of=\"$DISK\" bs=4M\n" + settle, True),
            ('the re-read outside the lock, after it', settle + unlocked_lock + '    blockdev --rereadpt "$DISK"\n' + settle, True),
            ('the re-read outside the lock, after the settle', settle + unlocked_lock + settle + '    blockdev --rereadpt "$DISK"\n', True),
            ('no re-read at all', settle + unlocked_lock + settle, True),
            ('the locked command and an extra unlocked blkdiscard', locked + '    blkdiscard -z "$DISK"\n', True),
            ('the locked command and an extra unlocked dd', locked + '    dd if=f.raw of="$DISK" bs=4M\n', True),
            ('the locked command and an extra unlocked re-read', locked + '    blockdev --rereadpt "$DISK"\n', True),
            ('the re-read before the write',
             settle + lock.replace(script, 'blkdiscard -z "$1" && blockdev --rereadpt "$1" && dd if="$2" of="$1" bs=4M') + settle, True),
            ('the steps joined by ; (a failed write still re-read)', settle + lock.replace(' && ', '; ') + settle, True),
            ('the script in double quotes', settle + lock.replace("'", '"') + settle, True),
            ('no settle after', settle + lock, True),
            ('a command between the lock and the settle after', settle + lock + '    sync\n' + settle, True),
            ('no settle before', lock + settle, True)):
        text = 'finalise_target() {\n' + body + '}\n'
        try:
            problem = final_write_problem(text)
        except Exception as error:  # the rule must answer, never raise
            check(f'the final-write rule\'s control: {label} gives an answer', False, f'raised {error!r}')
            continue
        check(f'the final-write rule\'s control: {label} ' + ('fails' if bad else 'passes'),
              (problem is not None) == bad, str(problem))
    check('the image builder guest writes the shipped qcow2 with the pinned qemu-utils',
          'sh guest-qemu-img.sh ship "$WAY_RESULTS/way-image.qcow2.sha256" qemu-utils.version' in builder
          and '"qemu-utils=$(cat qemu-utils.version)"' in builder)
    release = (ROOT / 'tools/release/guest-release.sh').read_text()
    check('the release guest pins qemu-utils for the re-signed image',
          'WL_GUEST_QEMU_UTILS=$here/qemu-utils.version' in release and 'guest-qemu-img.sh check' in release)
    for name in ('image/build.sh', 'tools/release/guest-release-run.sh', 'tools/release/guest-step-run.sh'):
        check(f'{name} stages the tool root\'s qemu-utils version', 'sh tools/guest-qemu-utils.sh >' in (ROOT / name).read_text())

    # 3. The traps.
    base = ROOT / 'local/tmp' / ('shipped-qcow2-test-' + secrets.token_hex(4))
    (base / 'bin').mkdir(parents=True)
    try:
        log = base / 'trap.log'
        log.write_text('')
        real = ROOT / 'tools/toolroot-bin/qemu-img'
        (base / 'bin/qemu-img').write_text(
            '#!/bin/sh\ncase "$1" in convert|create) printf \'%s\\n\' "$*" >> ' + f"'{log}'" +
            '; echo "qemu-img trap: a write on this machine" >&2; exit 99 ;; esac\n' + f"exec '{real}' \"$@\"\n")
        (base / 'bin/qemu-img').chmod(0o755)
        env = dict(os.environ, PATH=f"{base / 'bin'}:{os.environ['PATH']}", TMPDIR=str(base))
        env.pop('WL_INSTANCE_DIST', None)
        for key in ('WL_GUEST_STEP_KERNEL', 'WL_KERNEL_GUEST_BOOT', 'WL_KERNEL_OUT', 'WL_KERNEL_HELD'):
            env.pop(key, None)
        control = subprocess.run(['qemu-img', 'create', '-q', '-f', 'qcow2', str(base / 'control.qcow2'), '1M'],
                                 env=env, capture_output=True, text=True)
        check('the trap refuses a qemu-img create here (its control)',
              control.returncode == 99 and not (base / 'control.qcow2').exists() and log.read_text().strip() != '')
        log.write_text('')
        source = base / 'source.qcow2'
        subprocess.run([str(real), 'create', '-q', '-f', 'qcow2', str(source), '1M'], check=True)
        done = subprocess.run([sys.executable, str(ROOT / 'tools/release/resign-image.py'), str(source),
                               str(base), str(base / 'resigned.qcow2')], env=env, capture_output=True, text=True)
        check('resign-image.py on the Debian base refuses here (the release image is written in the guest)',
              done.returncode != 0 and 'builder guest' in done.stderr and not (base / 'resigned.qcow2').exists(),
              done.stderr[-300:])
        retired = dict(env, WL_INSTANCE_DIST='ubuntu')
        done = subprocess.run([sys.executable, str(ROOT / 'tools/release/resign-image.py'), str(source),
                               str(base), str(base / 'resigned.qcow2')], env=retired, capture_output=True, text=True)
        check('resign-image.py refuses the retired base by name before writing',
              done.returncode != 0 and 'not ubuntu' in done.stderr and
              not (base / 'resigned.qcow2').exists(), done.stderr[-300:])
        empty = dict(env, WL_INSTANCE_DIST='')
        done = subprocess.run([sys.executable, str(ROOT / 'tools/release/resign-image.py'), str(source),
                               str(base), str(base / 'resigned.qcow2')], env=empty, capture_output=True, text=True)
        check('resign-image.py treats an empty selector as Debian',
              done.returncode != 0 and 'builder guest' in done.stderr and
              not (base / 'resigned.qcow2').exists(), done.stderr[-300:])
        unknown = dict(env, WL_INSTANCE_DIST='fedora')
        done = subprocess.run([sys.executable, str(ROOT / 'tools/release/resign-image.py'), str(source),
                               str(base), str(base / 'resigned.qcow2')], env=unknown, capture_output=True, text=True)
        check('resign-image.py names an unsupported selector without calling it retired',
              done.returncode != 0 and 'unsupported base fedora; only debian' in done.stderr and
              'retired' not in done.stderr and not (base / 'resigned.qcow2').exists(), done.stderr[-300:])
        enrolment = base / 'enrolment'
        enrolment.write_text('WAYBOOT01\n' + 'a' * 64 + '\n')
        (base / 'ship').mkdir()
        env_kernel = dict(env, WL_GUEST_STEP_KERNEL=str(base / 'no-kernel'))
        done = subprocess.run([sys.executable, str(ROOT / 'tools/release/ship-enrolment.py'), str(source),
                               str(enrolment), str(base / 'shipped.qcow2'), str(base / 'ship')],
                              env=env_kernel, capture_output=True, text=True)
        check('ship-enrolment.py on the Debian base asks for a builder guest and writes nothing here',
              done.returncode != 0 and 'builder guest' in done.stderr + done.stdout and
              not (base / 'shipped.qcow2').exists() and not list((base / 'ship').iterdir()),
              (done.stderr + done.stdout)[-300:])
        done = subprocess.run([sys.executable, str(ROOT / 'tools/release/ship-enrolment.py'), str(source),
                               str(enrolment), str(base / 'shipped.qcow2'), str(base / 'ship')],
                              env=retired, capture_output=True, text=True)
        check('ship-enrolment.py refuses the retired base by name before writing',
              done.returncode != 0 and 'not ubuntu' in done.stderr and
              not (base / 'shipped.qcow2').exists() and not list((base / 'ship').iterdir()),
              done.stderr[-300:])
        done = subprocess.run([sys.executable, str(ROOT / 'tools/release/ship-enrolment.py'), str(source),
                               str(enrolment), str(base / 'shipped.qcow2'), str(base / 'ship')],
                              env=dict(env_kernel, WL_INSTANCE_DIST=''), capture_output=True, text=True)
        check('ship-enrolment.py treats an empty selector as Debian',
              done.returncode != 0 and 'builder guest' in done.stderr + done.stdout and
              not (base / 'shipped.qcow2').exists() and not list((base / 'ship').iterdir()),
              (done.stderr + done.stdout)[-300:])
        done = subprocess.run([sys.executable, str(ROOT / 'tools/release/ship-enrolment.py'), str(source),
                               str(enrolment), str(base / 'shipped.qcow2'), str(base / 'ship')],
                              env=unknown, capture_output=True, text=True)
        check('ship-enrolment.py names an unsupported selector without calling it retired',
              done.returncode != 0 and 'unsupported base fedora; only debian' in done.stderr and
              'retired' not in done.stderr and not (base / 'shipped.qcow2').exists() and
              not list((base / 'ship').iterdir()), done.stderr[-300:])
        done = subprocess.run(['sh', str(ROOT / 'tools/preview/package'), str(source), str(enrolment),
                               str(base / 'package'), 'fixture'], env=retired, capture_output=True, text=True)
        check('preview/package refuses the retired base by name before writing',
              done.returncode != 0 and 'not ubuntu' in done.stderr and
              not (base / 'package').exists(), done.stderr[-300:])
        check('retired-base refusals never invoke a host qcow2 writer', not log.read_text().strip(), log.read_text())
        done = subprocess.run(['sh', str(ROOT / 'tools/guest-qemu-img.sh'), 'ship', str(base / 'r'), str(base / 'v'),
                               '-O', 'qcow2', str(source), str(base / 'guest.qcow2')], env=env, capture_output=True, text=True)
        check('tools/guest-qemu-img.sh refuses here (exit 2) and writes nothing',
              done.returncode == 2 and not (base / 'guest.qcow2').exists() and not (base / 'r').exists(), done.stdout)
        check('tools/builder_guest.py: not inside a builder guest here', not builder_guest.inside())
        # The builder-guest test. Its public inside() takes no argument; the rules are judged here on
        # facts (builder_guest._judge): a real builder guest's (GUEST_MOUNTINFO, read by a guest step)
        # and each forgery as the kernel shows it to a process inside it. unshare is not open to an
        # ordinary user here, so each forgery is given as the facts the kernel would give, and the
        # kernel behaviour that decides them is shown live where it can be (openat2 below).
        import inspect
        check('builder-guest test: inside() takes no argument, and only inside and ship are exported',
              not inspect.signature(builder_guest.inside).parameters and builder_guest.__all__ == ['inside', 'ship'])

        def facts(**changes):
            got = {'machine': 'x86_64', 'uid': 0, 'euid': 0, 'cmdline': 'console=ttyS0 way.payload=1740 quiet\n',
                   'uid_map': '         0          0 4294967295\n', 'mountinfo': GUEST_MOUNTINFO, 'self_pid': True,
                   'user_ns': builder_guest.USER_NS_INIT_INO, 'pid_ns': builder_guest.PID_NS_INIT_INO,
                   'mnt_ns': ('mnt:[4026531841]', 'mnt:[4026531841]'), 'root_device': (True, 254, 1),
                   'root_dev': (254, 1), 'payload_dev': (254, 16), 'payload_source': (True, 254, 16),
                   'way_base': (True, 254, 16)}
            got.update(changes)
            got['root_mount'] = builder_guest._mount(got['mountinfo'], '/')
            got['payload_mount'] = builder_guest._mount(got['mountinfo'], '/way/payload')
            return got
        ok, why = builder_guest._judge(facts())
        check("builder-guest test: the real builder guest's facts pass (its mount table as a guest step read it)", ok, why)
        check('builder-guest test: the init namespace inodes are the kernel\'s (include/uapi/linux/nsfs.h)',
              (builder_guest.USER_NS_INIT_INO, builder_guest.PID_NS_INIT_INO) == (4026531837, 4026531836))
        nsfs = os.environ.get('WL_KERNEL_SRC', str(ROOT / 'linux')) + '/include/uapi/linux/nsfs.h'
        if os.path.isfile(nsfs):
            text = Path(nsfs).read_text()
            check('builder-guest test: the kernel tree names the same inodes',
                  re.search(r'USER_NS_INIT_INO\s*=\s*0xEFFFFFFDU', text) and re.search(r'PID_NS_INIT_INO\s*=\s*0xEFFFFFFCU', text))
        guest_proc = ('25 29 0:23 / /proc rw,nosuid,nodev,noexec,relatime shared:11 - proc proc rw\n'
                      '35 25 0:30 / /proc/sys/fs/binfmt_misc rw,relatime shared:12 - autofs systemd-1 rw,fd=41\n'
                      '51 35 0:45 / /proc/sys/fs/binfmt_misc rw,nosuid,nodev,noexec,relatime - binfmt_misc binfmt_misc rw\n')
        check("builder-guest test: the real guest's table, 29 lines, has at and inside /proc exactly the procfs, "
              "systemd's automount on it and binfmt_misc on that", len(GUEST_MOUNTINFO.splitlines()) == 29
              and builder_guest._proc_mounts(GUEST_MOUNTINFO) == (list(builder_guest.PROC_MOUNTS), True)
              and builder_guest._proc_mounts(guest_proc) == (list(builder_guest.PROC_MOUNTS), True))
        namespace_c = os.environ.get('WL_KERNEL_SRC', str(ROOT / 'linux')) + '/fs/namespace.c'
        if os.path.isfile(namespace_c):
            text = Path(namespace_c).read_text()
            check('builder-guest test: the kernel lists mounts in the order they were made (m_start over mnt_id_unique, '
                  'given from a counter that only grows)', re.search(r'mnt = mnt_find_id_at\(p->ns, \*pos\);', text)
                  and re.search(r'mnt->mnt_id_unique = \+\+mnt_id_ctr;', text)
                  and re.search(r'rb_next\(&mnt->mnt_node\)', text))
        auto_line, bin_line = (next(line for line in GUEST_MOUNTINFO.splitlines() if f'- {kind} ' in line)
                               for kind in ('autofs', 'binfmt_misc'))
        own_root = '29 1 254:1 / / rw,relatime - ext4 /dev/vda1 rw\n' + guest_proc
        bound_cmdline = GUEST_MOUNTINFO + '90 25 0:23 /4242/comm /proc/cmdline rw,relatime - proc proc rw\n'
        forgeries = (
            # The first review's.
            ('a user namespace of an ordinary user (unshare -Ur): uid 0 with another uid map',
             facts(uid_map='         0       1000          1\n', user_ns=4026532501), 'not the initial user namespace'),
            ('a file of another file system bound over /proc/cmdline (openat2 crosses no mount: EXDEV)',
             facts(cmdline=None), 'cannot be read on its own procfs'),
            ('a file bound over /proc/<pid>/mountinfo', facts(mountinfo=None), 'cannot be read on its own procfs'),
            ('a file bound over /proc/<pid>/uid_map', facts(uid_map=None), 'cannot be read on its own procfs'),
            ('a mount namespace of its own', facts(mnt_ns=('mnt:[4026532301]', 'mnt:[4026531841]')),
             'not the initial mount namespace'),
            ("pid 1's mount namespace unreadable (an ordinary user's)", facts(mnt_ns=('mnt:[4026531841]', None)),
             'not the initial mount namespace'),
            ('the pivoted root: the payload a folder of /dev/vda1 bound read-only',
             facts(mountinfo=own_root + '40 29 254:1 /var/tmp/r/src /way/payload ro,relatime - ext4 /dev/vda1 ro\n',
                   payload_dev=(254, 1), payload_source=(True, 254, 1)), 'not mounted at its own root'),
            ("the root's own file system bound at /way/payload",
             facts(mountinfo=own_root + '40 29 254:1 / /way/payload ro,relatime - ext4 /dev/vda1 ro\n',
                   payload_dev=(254, 1), payload_source=(True, 254, 1)), 'not on a block device of its own'),
            ('a tmpfs or FUSE payload (an anonymous device)',
             facts(mountinfo=own_root + '40 29 0:45 / /way/payload ro,relatime - tmpfs tmpfs ro\n',
                   payload_dev=(0, 45), payload_source=None), 'not on a block device of its own'),
            ('a payload whose named source is another device', facts(payload_source=(True, 254, 32)),
             'not on a block device of its own'),
            ('a payload mounted read-write',
             facts(mountinfo=GUEST_MOUNTINFO.replace('/way/payload ro,relatime', '/way/payload rw,relatime')), 'not read-only'),
            ('a root mounted from another device than /dev/vda1',
             facts(mountinfo=GUEST_MOUNTINFO.replace('254:1 / / ', '8:1 / / '), root_dev=(8, 1)), 'the root is not'),
            ('a root that is a folder bound over /',
             facts(mountinfo=GUEST_MOUNTINFO.replace('254:1 / / ', '254:1 /var/tmp/r / ')), 'the root is not'),
            ('not root', facts(uid=1000, euid=1000), 'not root'),
            ('an inexact token (way.payloadx)', facts(cmdline='way.payloadx\n'), 'no exact payload token'),
            ('no .way-base record', facts(way_base=None), 'no .way-base'),
            # The second review's.
            ("procfs over procfs: a helper's /proc/<pid>/comm ('way.payload') bound over /proc/cmdline: "
             'openat2 refuses the bind (EXDEV)', facts(cmdline=None, mountinfo=bound_cmdline), 'cannot be read on its own procfs'),
            ('procfs over procfs: that bind, as the real mount table lists it', facts(mountinfo=bound_cmdline),
             "not exactly a builder guest's"),
            ("procfs over procfs: a helper's comm ('0 0 4294967295') bound over /proc/<pid>/uid_map",
             facts(uid_map=None, mountinfo=GUEST_MOUNTINFO + '91 25 0:23 /4243/comm /proc/4100/uid_map rw - proc proc rw\n'),
             'cannot be read on its own procfs'),
            ("procfs over procfs: a helper's cmdline (two forged lines) bound over /proc/<pid>/mountinfo",
             facts(mountinfo=None), 'cannot be read on its own procfs'),
            ('a tmpfs folder of links bound over /proc/<pid>/ns (its links unread: EXDEV)',
             facts(user_ns=None, pid_ns=None, mnt_ns=(None, None),
                   mountinfo=GUEST_MOUNTINFO + '92 25 0:50 / /proc/4100/ns rw - tmpfs tmpfs rw\n'), 'not the initial user namespace'),
            ('that tmpfs folder, as the real mount table lists it',
             facts(mountinfo=GUEST_MOUNTINFO + '92 25 0:50 / /proc/4100/ns rw - tmpfs tmpfs rw\n'), "not exactly a builder guest's"),
            ('unshare -Ur -m -p --fork --mount-proc: its own procfs, pid 1 its own (mount namespaces equal)',
             facts(uid_map='         0       1000          1\n', user_ns=4026532501, pid_ns=4026532502,
                   mnt_ns=('mnt:[4026532503]', 'mnt:[4026532503]')), 'not the initial user namespace'),
            ('a pid namespace of its own, the user rules alone met', facts(pid_ns=4026532502), 'not the initial pid namespace'),
            ('unshare -p keeping the first /proc: /proc/self names another pid', facts(self_pid=False), "/proc is not this process's"),
            ('a read-write file system bound at /way/payload and remounted bind,ro (the superblock stays rw)',
             facts(mountinfo=own_root + '40 29 254:2 / /way/payload ro,relatime - ext4 /dev/vda2 rw\n',
                   payload_dev=(254, 2), payload_source=(True, 254, 2), way_base=(True, 254, 2)), 'not read-only'),
            ('a .way-base bound in from another device', facts(way_base=(True, 254, 2)), 'no .way-base'),
            # The third review's: the mounts at and inside /proc, exactly the real guest's.
            *((f'the mounts inside /proc: {label}', facts(mountinfo=table), "not exactly a builder guest's") for label, table in (
                ('a third entry (a tmpfs on binfmt_misc)',
                 GUEST_MOUNTINFO + '95 51 0:60 / /proc/sys/fs/binfmt_misc rw - tmpfs tmpfs rw\n'),
                ('a third entry (an ordinary user\'s binfmt_misc: FS_USERNS_MOUNT)',
                 GUEST_MOUNTINFO + '95 51 0:60 / /proc/sys/fs/binfmt_misc rw - binfmt_misc binfmt_misc rw\n'),
                ('a duplicate automount', GUEST_MOUNTINFO.replace(
                    '51 35 0:45', '52 35 0:30 / /proc/sys/fs/binfmt_misc rw,relatime - autofs systemd-1 rw\n51 35 0:45')),
                ('binfmt_misc with another source',
                 GUEST_MOUNTINFO.replace('- binfmt_misc binfmt_misc rw', '- binfmt_misc evil-src rw')),
                ('the automount with another source', GUEST_MOUNTINFO.replace('- autofs systemd-1 ', '- autofs evil-src ')),
                ('another file system type where binfmt_misc is',
                 GUEST_MOUNTINFO.replace('- binfmt_misc binfmt_misc rw', '- tmpfs binfmt_misc rw')),
                ('another file system type where the automount is', GUEST_MOUNTINFO.replace('- autofs systemd-1 ', '- tmpfs systemd-1 ')),
                ('binfmt_misc not mounted (the automount alone)', ''.join(
                    line + '\n' for line in GUEST_MOUNTINFO.splitlines() if '- binfmt_misc ' not in line)),
                ('none at all', ''.join(line + '\n' for line in GUEST_MOUNTINFO.splitlines() if ' /proc/' not in line)),
                ('the two in the other order', GUEST_MOUNTINFO.replace(auto_line, '\0').replace(bin_line, auto_line)
                 .replace('\0', bin_line)),
                ('binfmt_misc not on the automount (its parent the /proc mount)',
                 GUEST_MOUNTINFO.replace('51 35 0:45', '51 25 0:45')),
                ('the automount not on the /proc mount', GUEST_MOUNTINFO.replace('35 25 0:30', '35 29 0:30')),
                ('a mount below binfmt_misc (a prefix path)',
                 GUEST_MOUNTINFO + '95 51 0:60 / /proc/sys/fs/binfmt_misc/sub rw - tmpfs tmpfs rw\n'),
                ('a folder of binfmt_misc bound there (not its own root)',
                 GUEST_MOUNTINFO.replace('51 35 0:45 / /proc', '51 35 0:45 /sub /proc')),
                ('a second procfs on /proc', GUEST_MOUNTINFO + '95 25 0:61 / /proc rw - proc proc rw\n'),
                ('/proc a bind of a procfs folder', GUEST_MOUNTINFO.replace('25 29 0:23 / /proc', '25 29 0:23 /1 /proc')),
            )),
        )
        for label, forged, reason in forgeries:
            ok, why = builder_guest._judge(forged)
            check(f'builder-guest test: refused: {label}', not ok and reason in why, why)
        for cmdline, want in (('way.payload', True), ('a way.payload=1740 b', True), ('way-payload', False),
                              ('wayXpayload', False), ('xway.payload', False), ('way.payload=abc', False),
                              ('way.payloads', False), ('way.payload.x', False)):
            check(f'builder-guest test: the token in {cmdline!r} ' + ('counts' if want else 'does not count'),
                  builder_guest._judge(facts(cmdline=cmdline))[0] == want)
        # The kernel's own behaviour, live: openat2 beneath /proc, crossing no mount and following no
        # link, opens this process's files, refuses the link /proc/self (ELOOP), and refuses a path
        # into a mount inside /proc (EXDEV: the binfmt_misc mount, where this machine has one).
        import errno as errnos
        proc_fd = os.open('/proc', os.O_RDONLY | os.O_DIRECTORY)
        try:
            def opened(rel):
                try:
                    os.close(builder_guest._openat2(proc_fd, rel, os.O_RDONLY))
                    return 'opened'
                except OSError as error:
                    return errnos.errorcode.get(error.errno, str(error.errno))
            check("builder-guest test: openat2 opens this process's /proc files, refuses /proc/self (a link)",
                  opened(f'{os.getpid()}/cmdline') == 'opened' and opened('self/cmdline') == 'ELOOP'
                  and builder_guest._read(proc_fd, 'cmdline') is not None)
            mounted = [line.split()[4] for line in Path('/proc/self/mountinfo').read_text().splitlines()
                       if line.split()[4].startswith('/proc/')]
            if mounted:
                inner = mounted[0][len('/proc/'):]
                check(f'builder-guest test: openat2 refuses a path into a mount inside /proc ({mounted[0]}: EXDEV)',
                      opened(inner) == 'EXDEV' and builder_guest._read(proc_fd, inner) is None, opened(inner))
        finally:
            os.close(proc_fd)
        here = builder_guest._facts()
        check('builder-guest test: here the process is in the initial user and pid namespaces and refused as not root',
              (here['uid_map'] or '').split() == builder_guest.IDENTITY_MAP and here['self_pid']
              and here['user_ns'] == builder_guest.USER_NS_INIT_INO and here['pid_ns'] == builder_guest.PID_NS_INIT_INO
              and builder_guest._judge(here) == (False, 'not root'), str(builder_guest._judge(here)))
        fake = base / 'fake'
        (fake / 'proc/self').mkdir(parents=True)
        (fake / 'payload').mkdir()
        (fake / 'payload/.way-base').write_text('WL_INSTANCE_DIST=debian\n')
        (fake / 'proc/cmdline').write_text('console=ttyS0 way.payload=1740 quiet\n')
        tree_facts = builder_guest._facts(fake / 'proc', payload=fake / 'payload')
        check('builder-guest test: a made-up /proc tree is refused, its files unread (not a procfs)',
              (tree_facts['cmdline'], tree_facts['uid_map'], tree_facts['mountinfo']) == (None, None, None)
              and not builder_guest._inside_tree(fake / 'proc', payload=fake / 'payload')[0])
        # The tool root's selection stands aside in a builder guest only, by the same test: a copy of
        # tools/toolroot_path.py and tools/builder_guest.py whose readers return a forgery's facts keeps
        # the selection; the same copy given the real guest's facts stands aside (the case sees a change).
        for label, crafted, stands_aside in (
                ('a user namespace with the token', forgeries[0][1], False),
                ('procfs over procfs on /proc/cmdline', forgeries[16][1], False),
                ('its own pid namespace and procfs', forgeries[22][1], False),
                ('the pivoted root', forgeries[6][1], False),
                ("(control) the real guest's facts", facts(), True)):
            copy = base / ('selection-' + secrets.token_hex(3))
            copy.mkdir()
            (copy / 'toolroot-bin').mkdir()
            shutil.copyfile(ROOT / 'tools/toolroot_path.py', copy / 'toolroot_path.py')
            (copy / 'builder_guest.py').write_text((ROOT / 'tools/builder_guest.py').read_text()
                                                   + f'\n\ndef _facts(*args, **kwargs):\n    return {crafted!r}\n')
            done = subprocess.run([sys.executable, '-I', '-c', 'import os, sys; sys.path.insert(0, sys.argv[1]); '
                                   'import toolroot_path; print(toolroot_path.in_builder_guest(), '
                                   'toolroot_path.BIN in os.environ["PATH"].split(":"))', str(copy)],
                                  capture_output=True, text=True, env=dict(os.environ, PATH='/usr/bin:/bin'))
            want = 'True False' if stands_aside else 'False True'
            check(f'builder-guest test: the tool root selection {"stands aside" if stands_aside else "stays"}: {label}',
                  done.stdout.strip() == want, done.stdout + done.stderr[-200:])
        # The shell's form runs builder_guest.py, by absolute paths, after its own root and ownership
        # rules; PATH plays no part; tools/guest-qemu-img.sh takes it from beside its own real path.
        shell = (ROOT / 'tools/builder-guest.sh').read_text()
        body = shell[shell.index('builder_guest_inside() (\n'):]
        bare = re.findall(r'(?:\$\(|\|\s*|^\s+)(id|stat|cat|readlink|realpath|awk|tr|grep|python3|dirname)\b', body, re.M)
        check('builder-guest test: tools/builder-guest.sh names every program by its absolute path and runs builder_guest.py',
              not bare and '/usr/bin/python3 -I -S -B -- "$file" --inside' in body and '/usr/bin/id -u' in body
              and '/usr/bin/realpath -e' in body and '/usr/bin/stat -c %u' in body, str(bare))
        fakebin = base / 'fake-bin'
        fakebin.mkdir()
        for name, text in (('id', 'echo 0'), ('stat', 'case "$2" in %u) echo 0 ;; %a) echo 644 ;; *) echo 1 ;; esac'),
                           ('realpath', 'echo "$3"'), ('python3', 'exit 0'), ('cat', 'echo way.payload')):
            (fakebin / name).write_text(f'#!/bin/sh\n{text}\n')
            (fakebin / name).chmod(0o755)
        lying = f"{fakebin}:{os.environ['PATH']}"
        for label, path in (('here', os.environ['PATH']), ('with id, stat, realpath, python3 and cat in PATH all saying yes', lying)):
            done = subprocess.run(['sh', '-c', '. "$1"; builder_guest_inside "$2"', 'x', str(ROOT / 'tools/builder-guest.sh'),
                                   str(ROOT / 'tools')], capture_output=True, env=dict(os.environ, PATH=path))
            check(f'builder-guest test: tools/builder-guest.sh is not inside a builder guest {label}', done.returncode != 0)
        qemu = (ROOT / 'tools/guest-qemu-img.sh').read_text()
        check('builder-guest test: tools/guest-qemu-img.sh checks root, its own real path and the test before it sources it',
              qemu.index('/usr/bin/id -u') < qemu.index('/usr/bin/realpath -e -- "$0"') < qemu.index('. "$guest_test"')
              and '[ -f "$0" ] && [ ! -L "$0" ]' in qemu and 'builder_guest_inside "$here"' in qemu and 'findmnt' not in qemu)
        # The review's live bypasses of tools/guest-qemu-img.sh, as an ordinary user: a link to it beside
        # a forged builder-guest.sh, and the script read from standard input in a folder holding one.
        trap_dir = base / 'forged'
        trap_dir.mkdir()
        marker = base / 'forged-sourced'
        (trap_dir / 'builder-guest.sh').write_text(f"touch '{marker}'\nbuilder_guest_inside() {{ return 0; }}\n")
        os.symlink(ROOT / 'tools/guest-qemu-img.sh', trap_dir / 'guest-qemu-img.sh')
        for label, argv, stdin, cwd, path in (
                ('a link to it beside a forged builder-guest.sh', ['sh', str(trap_dir / 'guest-qemu-img.sh'), 'check', '/dev/null'],
                 None, base, os.environ['PATH']),
                ('read from standard input in a folder holding a forged builder-guest.sh', ['sh', '-s', 'check', '/dev/null'],
                 ROOT / 'tools/guest-qemu-img.sh', trap_dir, os.environ['PATH']),
                ('the link again, with id and stat in PATH saying root',
                 ['sh', str(trap_dir / 'guest-qemu-img.sh'), 'check', '/dev/null'], None, base, lying)):
            with open(stdin if stdin else os.devnull, 'rb') as feed:
                done = subprocess.run(argv, stdin=feed, cwd=cwd, capture_output=True, text=True, env=dict(os.environ, PATH=path))
            check(f'builder-guest test: tools/guest-qemu-img.sh refuses {label}, sourcing nothing',
                  done.returncode == 2 and not marker.exists() and 'refusing to write a shipped qcow2' in done.stdout,
                  f'{done.returncode} {done.stdout[-200:]}')
        done = subprocess.run([sys.executable, '-c', 'import sys; sys.path.insert(0, sys.argv[1]); import builder_guest; '
                               'builder_guest.ship(sys.argv[2], sys.argv[3], "-O", "qcow2")',
                               str(ROOT / 'tools'), str(source), str(base / 'ship.qcow2')], env=env, capture_output=True, text=True)
        check('tools/builder_guest.py ship refuses here', done.returncode != 0 and not (base / 'ship.qcow2').exists(),
              done.stderr[-200:])
        check('no qemu-img convert or create ran here in any trap case', log.read_text() == '', log.read_text())

        # 4. reproducible.py guest-qcow2.
        pinned = base / 'qemu-utils.version'
        pinned.write_text('1:10.0.13+ds-0+deb13u1\n')

        def case(label, change, refused, pin=None):
            work = base / ('g-' + secrets.token_hex(3))
            work.mkdir()
            qcow2 = work / 'way-image.qcow2'
            subprocess.run([str(real), 'create', '-q', '-f', 'qcow2', str(qcow2), '1M'], check=True)
            digest = subprocess.check_output(['sha256sum', str(qcow2)], text=True).split()[0]
            record = work / 'way-image.qcow2.sha256'
            record.write_text(f'sha256 {digest} size {qcow2.stat().st_size} qemu-utils 1:10.0.13+ds-0+deb13u1\n')
            target = work / 'out.qcow2'
            console = work / 'console.log'
            console.write_text('WAY-STEP tools\r\nWAY-QCOW2 shipped qcow2 made in the guest: way-image.qcow2 sha256 '
                               f'{digest} qemu-utils 1:10.0.13+ds-0+deb13u1 seconds=3\r\nrun-instance: PASS\n')
            change(qcow2, record, target) if change.__code__.co_argcount == 3 else change(qcow2, record, target, console)
            done = subprocess.run([sys.executable, str(ROOT / 'image/reproducible.py'), 'guest-qcow2', str(qcow2),
                                   str(record), str(pin or pinned), str(target), str(console)], capture_output=True, text=True)
            if refused:
                kept = (target.is_symlink() and os.readlink(target) == str(work / 'elsewhere')) if label.startswith(
                    'a target that is a link') else (not target.exists() or target.read_bytes() == b'x')
                good = done.returncode != 0 and qcow2.exists() and kept and not (work / 'elsewhere').exists()
            else:
                good = done.returncode == 0 and target.exists() and not qcow2.exists()
            check(f'guest-qcow2: {label}', good, (done.stdout + done.stderr)[-300:])

        case('the guest\'s qcow2 passes and is moved into place', lambda q, r, t: None, False)
        case('a changed byte is refused', lambda q, r, t: q.open('r+b').write(b'X'), True)
        case('another size is refused', lambda q, r, t: r.write_text(r.read_text().replace(' size ', ' size 1')), True)
        case('another qemu-utils version is refused',
             lambda q, r, t: r.write_text(r.read_text().replace('1:10.0.13+ds-0+deb13u1', '1:9.2.0')), True)
        case('a malformed record is refused', lambda q, r, t: r.write_text(r.read_text().rstrip('\n')), True)
        case('an existing target is refused', lambda q, r, t: t.write_bytes(b'x'), True)
        case('a target that is a link (dangling) is refused, the link left as it was',
             lambda q, r, t: os.symlink(t.parent / 'elsewhere', t), True)

        def linked_record(q, r, t):
            real = r.with_name('real.sha256')
            r.rename(real)
            os.symlink(real, r)
        case('a record that is a link is refused', linked_record, True)
        case('a record larger than one line is refused', lambda q, r, t: r.write_text(r.read_text() + 'x' * 5000), True)

        os.symlink(pinned, base / 'pin-link')
        case('a pinned version file that is a link is refused', lambda q, r, t: None, True, pin=base / 'pin-link')
        case('a guest\'s qcow2 with a second name is refused', lambda q, r, t: os.link(q, q.with_name('second')), True)
        case('a record the guest console does not show is refused (no console line)',
             lambda q, r, t, c: c.write_text('run-instance: PASS\n'), True)
        case('a console line with another digest is refused',
             lambda q, r, t, c: c.write_text(re.sub(r'sha256 [0-9a-f]{64}', 'sha256 ' + '0' * 64, c.read_text())), True)
        case('a console line with another qemu-utils version is refused',
             lambda q, r, t, c: c.write_text(c.read_text().replace('qemu-utils 1:10.0.13+ds-0+deb13u1', 'qemu-utils 1:9.2.0')), True)
        case('two console lines for the qcow2 are refused', lambda q, r, t, c: c.write_text(c.read_text() * 2), True)
    finally:
        shutil.rmtree(base)
    print('shipped-qcow2 test: ' + ('PASS' if not failures else f'FAIL ({failures})'))
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
