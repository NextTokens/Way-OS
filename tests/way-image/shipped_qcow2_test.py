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
        # The builder-guest test against fake trees (no privilege needed): a fake /proc is not a procfs.
        fake = base / 'fake'
        (fake / 'proc/self').mkdir(parents=True)
        (fake / 'payload').mkdir()
        (fake / 'payload/.way-base').write_text('WL_INSTANCE_DIST=debian\n')

        def tree(cmdline='console=ttyS0 way.payload=1740 quiet', root='/dev/vda1', way='/dev/vdb ro,relatime'):
            (fake / 'proc/cmdline').write_text(cmdline + '\n')
            source, options = way.split()
            (fake / 'proc/self/mounts').write_text(f'{root} / ext4 rw 0 0\n{source} {fake / "payload"} ext4 {options} 0 0\n')
        tree()
        check('builder-guest test: a fake /proc tree with every file right is refused (not a procfs)',
              not builder_guest.inside(proc=fake / 'proc', payload=fake / 'payload', uid=0))
        check('builder-guest test: the real /proc as root without the payload\'s token is refused',
              'way.payload' in Path('/proc/cmdline').read_text() or not builder_guest.inside(uid=0))
        for cmdline, want in (('way.payload', True), ('a way.payload=1740 b', True), ('way-payload', False),
                              ('wayXpayload', False), ('xway.payload', False), ('way.payload=abc', False),
                              ('way.payloads', False), ('way.payload.x', False)):
            check(f'builder-guest test: the token in {cmdline!r} ' + ('counts' if want else 'does not count'),
                  builder_guest.payload_token(cmdline) == want)
        check('builder-guest test: a regular file and a character device are not block devices',
              not builder_guest.block(base / 'trap.log') and not builder_guest.block('/dev/null'))
        check('builder-guest test: the root file system here is not on a /dev/vda1 block device of its own',
              not builder_guest.same_device('/dev/null', '/') and not builder_guest.same_device(base / 'trap.log', '/'))
        # Each other condition on its own, with the procfs, device and read-only answers stood in.
        saved = builder_guest.fs_magic, builder_guest.same_device, builder_guest.read_only
        state = {'ro': True, 'devices': {('/dev/vda1', '/'), ('/dev/vdb', str(fake / 'payload'))}}
        builder_guest.fs_magic = lambda path: builder_guest.PROC_SUPER_MAGIC
        builder_guest.same_device = lambda device, mounted: (str(device), str(mounted)) in state['devices']
        builder_guest.read_only = lambda path: state['ro']
        try:
            def judged(uid=0, root_device='/dev/vda1', ro=True, **changes):
                tree(**changes)
                state['ro'] = ro
                return builder_guest.inside(proc=fake / 'proc', root_device=root_device, payload=fake / 'payload', uid=uid)
            check('builder-guest test: (stood in) every condition right passes', judged())
            for label, result in (('not root', judged(uid=1000)),
                                  ('no exact token', judged(cmdline='way.payloadx')),
                                  ('another root device', judged(root_device='/dev/sda1')),
                                  ('a payload mounted read-write', judged(ro=False)),
                                  ('a payload from another device', judged(way='/dev/vdc ro')),
                                  ('no payload mount',
                                   builder_guest.inside(proc=fake / 'proc', payload=fake / 'elsewhere', uid=0))):
                check(f'builder-guest test: (stood in) {label} is refused', not result)
            tree()
            state['ro'] = True
            (fake / 'payload/.way-base').unlink()
            check('builder-guest test: (stood in) a payload without its .way-base is refused',
                  not builder_guest.inside(proc=fake / 'proc', payload=fake / 'payload', uid=0))
            os.symlink(fake / 'proc/cmdline', fake / 'payload/.way-base')
            check('builder-guest test: (stood in) a .way-base that is a link is refused',
                  not builder_guest.inside(proc=fake / 'proc', payload=fake / 'payload', uid=0))
        finally:
            builder_guest.fs_magic, builder_guest.same_device, builder_guest.read_only = saved
        # The tool root's selection by name stands aside in a builder guest only (its programs there
        # are Debian's own), by the same test; here it selects.
        check('builder-guest test: tools/toolroot_path.py selects here (not a builder guest)',
              not toolroot_path.in_builder_guest() and toolroot_path.BIN in os.environ['PATH'].split(os.pathsep))
        selection = (ROOT / 'tools/toolroot-path.sh').read_text()
        check('builder-guest test: tools/toolroot-path.sh stands aside only when the full builder-guest test passes',
              '. "$WL/tools/builder-guest.sh"\n        ! builder_guest_inside || toolroot_path_guest=1 ;;' in selection and
              'if [ -z "$toolroot_path_guest" ]; then' in selection)
        done = subprocess.run(['sh', '-c', 'WL=$1; . "$WL/tools/toolroot-path.sh"; printf "%s" "$PATH"', 'x', str(ROOT)],
                              capture_output=True, text=True, env=dict(os.environ, PATH='/usr/bin:/bin'))
        check('builder-guest test: tools/toolroot-path.sh selects here', done.stdout.split(':')[0] == str(ROOT / 'tools/toolroot-bin'),
              done.stdout + done.stderr)
        shell = (ROOT / 'tools/builder-guest.sh').read_text()
        body = shell[shell.index('builder_guest_inside() {\n') + len('builder_guest_inside() {\n'):].split('\n}\n')[0]
        qemu = (ROOT / 'tools/guest-qemu-img.sh').read_text()
        check('builder-guest test: tools/guest-qemu-img.sh repeats tools/builder-guest.sh\'s test exactly',
              'inside() {\n' + body + '\n}\n' in qemu and 'stat -f -c %t /proc' in body and "grep -Eqx 'way\\.payload(=[0-9]+)?'" in body)
        done = subprocess.run(['sh', '-c', '. "$1"; builder_guest_inside', 'x', str(ROOT / 'tools/builder-guest.sh')],
                              capture_output=True)
        check('builder-guest test: tools/builder-guest.sh is not inside a builder guest here', done.returncode != 0)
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
