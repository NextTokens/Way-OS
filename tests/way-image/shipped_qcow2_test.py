#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host test: no shipped qcow2 is written on the build machine on the Debian base (owner decision).

The final conversion that writes each shipped qcow2 runs in a Debian builder guest, with the pinned
qemu-utils (tools/guest-qemu-img.sh ship, its record "sha256 <hex> size <bytes> qemu-utils
<version>"); the build machine only checks the guest's qcow2 and moves it into place
(image/reproducible.py guest-qcow2).

1. The static rule, over every tracked file outside tests/ and docs: each qemu-img convert or
   create that writes a qcow2 is in a file classified here. A file whose qcow2 is not shipped is
   named with its reason; a file that writes a shipped qcow2 may keep a write on the build machine
   only behind its earlier-base guard (WL_INSTANCE_DIST=ubuntu; unit B10 removes that base), of the
   exact form named for it. A new writer fails until it is classified. Control cases: a planted
   unguarded write, a guard on another line, a guard of the wrong form and a new writer each fail;
   the tree's guarded forms pass.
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
    'tools/guest-qemu-img.sh': 'WAY-QCOW2 FAILED refusing to write a shipped qcow2 outside the builder guest',
}
# Files that write a shipped qcow2: the one form a write on the build machine may take (the earlier
# base only), as (lines before the write that must hold it, the text).
EARLIER_BASE = {
    'services/agentic/image.sh': (0, '[ "$DIST" != ubuntu ] || qemu-img convert'),
    'tools/release/resign-image.py': (2, "if os.environ.get('WL_INSTANCE_DIST') == 'ubuntu':"),
    'tools/release/ship-enrolment.py': (1, "if os.environ.get('WL_INSTANCE_DIST') == 'ubuntu':"),
    'tools/preview/package': (2, 'else\n    # The earlier base (unit B10 removes it), on the build machine.'),
    # The whole file is the earlier base's: Debian is handed to build-debian.sh before anything.
    'image/secureboot/build.sh': (None, 'debian) exec sh "$WL/image/secureboot/build-debian.sh" "$@" ;;'),
    'image/secureboot/build-debian.sh': (None, None),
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
    if name not in EARLIER_BASE:
        return f'{name}:{found[0][0]}: a qemu-img write of a qcow2 in a file not classified (shipped or not)'
    before, guard = EARLIER_BASE[name]
    lines = text.split('\n')
    for number, line in found:
        if guard is None:
            return f'{name}:{number}: a qemu-img write of a shipped qcow2 on the build machine'
        if before is None:
            head = '\n'.join(lines[:number - 1])
            if guard not in head:
                return f'{name}:{number}: a shipped qcow2 written here, and the file is not the earlier base\'s'
            continue
        context = '\n'.join(lines[number - 1 - before:number])
        if guard not in context:
            return f'{name}:{number}: a qemu-img write of a shipped qcow2 on the build machine, not behind the earlier-base guard'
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
    stale = sorted(name for name in set(NOT_SHIPPED) | set(EARLIER_BASE) | set(GUEST_ONLY)
                   if name not in writers and name != 'image/secureboot/build-debian.sh')
    check('every classified writer still writes (no stale entry)', not stale, ', '.join(stale))
    # image/build.sh has no earlier base any more: it may write no qcow2 here at all.
    build = (ROOT / 'image/build.sh').read_text()
    agentic = (ROOT / 'services/agentic/image.sh').read_text()
    controls = (
        ('a write added to the image build', 'image/build.sh',
         build + 'qemu-img convert -O qcow2 -S 4k "$TMPDIR/canonical.raw" "$OUT/way-test.new.qcow2"\n', True),
        ('an earlier-base guarded write added to the image build', 'image/build.sh',
         build + '[ "$DIST" != ubuntu ] || qemu-img convert -O qcow2 a.raw b.qcow2\n', True),
        ('an unguarded write', 'services/agentic/image.sh',
         agentic.replace('[ "$DIST" != ubuntu ] || qemu-img convert', 'qemu-img convert'), True),
        ('a guard on another line', 'services/agentic/image.sh',
         agentic.replace('[ "$DIST" != ubuntu ] || qemu-img convert', '[ "$DIST" != ubuntu ] || true\nqemu-img convert'), True),
        ('the tree\'s agentic image build', 'services/agentic/image.sh', agentic, False),
        ('a guard of another form', 'services/agentic/image.sh',
         'x\n[ "$DIST" = debian ] || qemu-img convert -O qcow2 a.raw b.qcow2\n', True),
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
        done = subprocess.run(['sh', str(ROOT / 'tools/guest-qemu-img.sh'), 'ship', str(base / 'r'), str(base / 'v'),
                               '-O', 'qcow2', str(source), str(base / 'guest.qcow2')], env=env, capture_output=True, text=True)
        check('tools/guest-qemu-img.sh refuses here (exit 2) and writes nothing',
              done.returncode == 2 and not (base / 'guest.qcow2').exists() and not (base / 'r').exists(), done.stdout)
        check('tools/builder_guest.py: not inside a builder guest here', not builder_guest.inside())
        # The builder-guest test. Its public inside() takes no argument; the rules are judged here on
        # facts (builder_guest._judge), a builder guest's and each spoof as the kernel shows it to a
        # process in that spoof, and its readers on this machine's /proc and on files of another file
        # system (what a file bound over /proc/cmdline is to fstatfs). No privilege is needed.
        import inspect
        check('builder-guest test: inside() takes no argument, and only inside and ship are exported',
              not inspect.signature(builder_guest.inside).parameters and builder_guest.__all__ == ['inside', 'ship'])
        guest_mountinfo = ('24 1 254:1 / / rw,relatime shared:1 - ext4 /dev/root rw\n'
                           '25 24 0:22 / /proc rw,nosuid shared:12 - proc proc rw\n'
                           '31 24 254:16 / /way/payload ro,relatime shared:13 - ext4 /dev/vdb ro\n')

        def facts(**changes):
            got = {'uid': 0, 'euid': 0, 'cmdline': 'console=ttyS0 way.payload=1740 quiet\n',
                   'uid_map': '         0          0 4294967295\n', 'mountinfo': guest_mountinfo,
                   'mnt_ns': ('mnt:[4026531841]', 'mnt:[4026531841]'), 'root_device': (True, 254, 1),
                   'root_dev': (254, 1), 'payload_dev': (254, 16), 'payload_source': (True, 254, 16), 'way_base': True}
            got.update(changes)
            got['root_mount'] = builder_guest._mount(got['mountinfo'], '/')
            got['payload_mount'] = builder_guest._mount(got['mountinfo'], '/way/payload')
            return got
        ok, why = builder_guest._judge(facts())
        check("builder-guest test: a builder guest's facts pass", ok, why)
        # The review's spoofs, each as a process inside it sees the system.
        own_root = '24 1 254:1 / / rw,relatime - ext4 /dev/root rw\n'
        spoofs = (
            ('a user namespace of an ordinary user (unshare -Ur): uid 0 with another uid map',
             facts(uid_map='         0       1000          1\n'), 'not the initial user namespace'),
            ('a file of another file system bound over /proc/cmdline (its reader refuses it)',
             facts(cmdline=None), 'not on a real procfs'),
            ('a file bound over /proc/self/mountinfo', facts(mountinfo=None), 'not on a real procfs'),
            ('a file bound over /proc/self/uid_map', facts(uid_map=None), 'not on a real procfs'),
            ('a mount namespace of its own', facts(mnt_ns=('mnt:[4026532301]', 'mnt:[4026531841]')),
             'not the initial mount namespace'),
            ("pid 1's mount namespace unreadable (an ordinary user's)", facts(mnt_ns=None), 'not the initial mount namespace'),
            ('the pivoted root of the review: the payload a folder of /dev/vda1 bound read-only',
             facts(mountinfo=own_root + '40 24 254:1 /var/tmp/r/src /way/payload ro,relatime - ext4 /dev/vda1 rw\n',
                   payload_dev=(254, 1), payload_source=(True, 254, 1)), 'not mounted at its own root'),
            ("the root's own file system bound at /way/payload",
             facts(mountinfo=own_root + '40 24 254:1 / /way/payload ro,relatime - ext4 /dev/vda1 rw\n',
                   payload_dev=(254, 1), payload_source=(True, 254, 1)), 'not on a block device of its own'),
            ('a tmpfs or FUSE payload (an anonymous device)',
             facts(mountinfo=own_root + '40 24 0:45 / /way/payload ro,relatime - tmpfs tmpfs ro\n',
                   payload_dev=(0, 45), payload_source=None), 'not on a block device of its own'),
            ('a payload whose named source is another device',
             facts(payload_source=(True, 254, 32)), 'not on a block device of its own'),
            ('a payload mounted read-write',
             facts(mountinfo=guest_mountinfo.replace('/way/payload ro,', '/way/payload rw,')), 'not read-only'),
            ('a root mounted from another device than /dev/vda1',
             facts(mountinfo=guest_mountinfo.replace('254:1 / /', '8:1 / /'), root_dev=(8, 1)), 'the root is not'),
            ('a root that is a folder bound over /',
             facts(mountinfo=guest_mountinfo.replace('254:1 / / ', '254:1 /var/tmp/r / ')), 'the root is not'),
            ('not root', facts(uid=1000, euid=1000), 'not root'),
            ('an inexact token (way.payloadx)', facts(cmdline='way.payloadx\n'), 'no exact payload token'),
            ('no .way-base record', facts(way_base=False), 'no .way-base'),
        )
        for label, spoof, reason in spoofs:
            ok, why = builder_guest._judge(spoof)
            check(f'builder-guest test: refused: {label}', not ok and reason in why, why)
        for cmdline, want in (('way.payload', True), ('a way.payload=1740 b', True), ('way-payload', False),
                              ('wayXpayload', False), ('xway.payload', False), ('way.payload=abc', False),
                              ('way.payloads', False), ('way.payload.x', False)):
            check(f'builder-guest test: the token in {cmdline!r} ' + ('counts' if want else 'does not count'),
                  builder_guest._judge(facts(cmdline=cmdline))[0] == want)
        # The readers: this machine's /proc is read; a regular file is not (a file bound over
        # /proc/cmdline is such a file to fstatfs); a link is not followed.
        token_file = base / 'fake-cmdline'
        token_file.write_text('console=ttyS0 way.payload=1740\n')
        os.symlink('/proc/cmdline', base / 'cmdline-link')
        check('builder-guest test: the readers take this /proc and refuse a regular file and a link',
              builder_guest._read_proc('/proc/cmdline') is not None and builder_guest._read_proc(str(token_file)) is None
              and builder_guest._read_proc(str(base / 'cmdline-link')) is None)
        here = builder_guest._facts()
        check("builder-guest test: here this process is in the initial user namespace and is refused as not root",
              (here['uid_map'] or '').split() == builder_guest.IDENTITY_MAP and builder_guest._judge(here) == (False, 'not root'),
              str(builder_guest._judge(here)))
        fake = base / 'fake'
        (fake / 'proc/self').mkdir(parents=True)
        (fake / 'payload').mkdir()
        (fake / 'payload/.way-base').write_text('WL_INSTANCE_DIST=debian\n')
        (fake / 'proc/cmdline').write_text('console=ttyS0 way.payload=1740 quiet\n')
        (fake / 'proc/self/uid_map').write_text('         0          0 4294967295\n')
        (fake / 'proc/self/mountinfo').write_text(guest_mountinfo.replace('/way/payload', str(fake / 'payload')))
        ok, why = builder_guest._inside_tree(fake / 'proc', payload=fake / 'payload')
        tree_facts = builder_guest._facts(fake / 'proc', payload=fake / 'payload')
        check('builder-guest test: a made-up /proc tree with every file right is refused, its files unread (not a procfs)',
              not ok and (tree_facts['cmdline'], tree_facts['uid_map'], tree_facts['mountinfo']) == (None, None, None)
              and builder_guest._judge(dict(tree_facts, uid=0, euid=0))[1].startswith('a /proc file is not on a real procfs'), why)
        # The tool root's selection stands aside in a builder guest only, by the same test: a copy of
        # tools/toolroot_path.py and tools/builder_guest.py whose readers return a spoof's facts keeps
        # the selection; the same copy given a guest's facts stands aside (the case can see a change).
        for label, crafted, stands_aside in (
                ('a user namespace with a cmdline holding the token', facts(uid_map='0 1000 1\n'), False),
                ('a made-up /proc (no procfs)', facts(cmdline=None, uid_map=None, mountinfo=None), False),
                ('the pivoted root of the review', spoofs[6][1], False),
                ("(control) a builder guest's facts", facts(), True)):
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
        # The shell test: the same rules (tools/builder-guest.sh); tools/guest-qemu-img.sh takes it from
        # beside itself and has none of its own. Its reader and parser are run here; it refuses here,
        # also with an id that says 0 (what a user namespace shows).
        shell = (ROOT / 'tools/builder-guest.sh').read_text()
        rules = ('[ "$(id -u)" = 0 ] && [ "$(id -ru)" = 0 ]', 'stat -f -c %t /proc/self/fd/9',
                 'procfs_text /proc/cmdline', 'procfs_text /proc/self/uid_map', 'procfs_text /proc/self/mountinfo',
                 "= '0 0 4294967295'", 'readlink /proc/self/ns/mnt', 'readlink /proc/1/ns/mnt',
                 "grep -Eqx 'way\\.payload(=[0-9]+)?'", '[ "$(mount_field / 2)" = / ]', 'stat -c %Hr:%Lr /dev/vda1',
                 'stat -c %Hd:%Ld /)', '[ "$(mount_field /way/payload 2)" = / ]', 'stat -c %Hd:%Ld /way/payload',
                 'grep -qx ro', '[ "$payload_dev" != "$root_dev" ]', '[ "${payload_dev%%:*}" != 0 ]',
                 '[ -b "$payload_src" ]', 'stat -c %Hr:%Lr "$payload_src"', '[ ! -L /way/payload/.way-base ]')
        missing = [rule for rule in rules if rule not in shell]
        check('builder-guest test: tools/builder-guest.sh holds each rule of tools/builder_guest.py', not missing, str(missing))
        qemu = (ROOT / 'tools/guest-qemu-img.sh').read_text()
        check('builder-guest test: tools/guest-qemu-img.sh takes the shell test from beside itself, with no rules of its own',
              '. "$guest_test"\nbuilder_guest_inside ||' in qemu and 'stat -f' not in qemu and 'findmnt' not in qemu)
        helpers = subprocess.run(['sh', '-c', '. "$1"; builder_guest_procfs_text /proc/cmdline > /dev/null && echo procfs; '
                                  'builder_guest_procfs_text "$2" > /dev/null || echo refused; '
                                  'builder_guest_mount_field "$3" /way/payload 1; builder_guest_mount_field "$3" /way/payload 2; '
                                  'builder_guest_mount_field "$3" /way/payload 3; builder_guest_mount_field "$3" /way/payload 4; '
                                  'builder_guest_mount_field "$3" / 1',
                                  'x', str(ROOT / 'tools/builder-guest.sh'), str(token_file), guest_mountinfo],
                                 capture_output=True, text=True)
        check("builder-guest test: the shell's reader takes this /proc and refuses a regular file; its parser reads mountinfo",
              helpers.stdout.split() == ['procfs', 'refused', '254:16', '/', 'ro,relatime', '/dev/vdb', '254:1'],
              helpers.stdout + helpers.stderr)
        (base / 'id-bin').mkdir()
        (base / 'id-bin/id').write_text('#!/bin/sh\necho 0\n')
        (base / 'id-bin/id').chmod(0o755)
        for label, path in (('here', os.environ['PATH']), ('with an id that says 0', f"{base / 'id-bin'}:{os.environ['PATH']}")):
            done = subprocess.run(['sh', '-c', '. "$1"; builder_guest_inside', 'x', str(ROOT / 'tools/builder-guest.sh')],
                                  capture_output=True, env=dict(os.environ, PATH=path))
            check(f'builder-guest test: tools/builder-guest.sh is not inside a builder guest {label}', done.returncode != 0)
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
