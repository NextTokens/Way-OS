#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host cases of the bootstrap kernel: the pinned Debian image's own kernel
(tools/instance/debian/image-kernel.sh) as the first builder guest's boot kernel.

  - the output taken out of the pinned image passes its check, and --identity names it;
  - one change at a time to a copy of it is refused with one line: a kernel byte, an initramfs
    byte, an extra file, a missing initramfs, a record for another image, a record that is a link,
    a kernel that is a link, a record of an unknown form, a record naming a third file;
  - tools/kernel-guest-verify.sh hands it to that check (an altered copy refused), refuses it as a
    guest build's output (--guest), and passes it under WL_KERNEL_REQUIRE_GUEST_BOOT=1;
  - the boot kernel selection (tools/build-kernel-guest.sh --boot-identity): the image kernel is
    named "debian-image ...", a guest build's output "guest manifest=... via=(...)", any other
    output "host-built-bootstrap ..."; an altered image kernel is refused, not named otherwise;
  - tools/instance/boot.sh gives QEMU the image kernel's initramfs (-initrd) and no modules disk,
    and a host output no -initrd (QEMU replaced by a recorder on PATH; nothing is booted).
Run: python3 -I tests/way-reprobuild/image_kernel.py (it makes the image kernel output when it is
not there: about 3 s, the pinned image under local/downloads is needed). Also run by selftest.py.
"""
import hashlib
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
sys.path.append(str(Path(__file__).resolve().parents[2] / 'tools'))
import toolroot_path  # noqa: E402,F401  tools/toolroot-bin first in PATH: the tool root's qemu-img

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'tools/instance/debian/image-kernel.sh'


def run(argv, **env):
    return subprocess.run(argv, env=dict(os.environ, **env), capture_output=True, text=True)


def guest_fixture(base, boot_line, name='guest-out-guest'):
    """A guest build's output as tools/build-kernel-guest.sh imports it (as selftest.py's), its
    record holding the boot-kernel line given (None: no such line)."""
    out = base / name
    (out / 'arch/x86/boot').mkdir(parents=True)
    files = {'arch/x86/boot/bzImage': b'kernel image', '.config': b'CONFIG_WAY=y\n'}
    for rel, data in files.items():
        (out / rel).write_bytes(data)
    manifest = ''.join(f'{hashlib.sha256(d).hexdigest()}  {r}\n' for r, d in sorted(files.items()))
    (out / '.way-guest-manifest').write_text(manifest)
    fragment = base / 'fragment.config'
    fragment.write_text('CONFIG_WAY=y\n')
    (out / '.way-guest-built').write_text(
        f'fragment {hashlib.sha256(fragment.read_bytes()).hexdigest()}  {fragment}\n'
        f'builder-disk layer={"1" * 64} base={"2" * 64} image={"3" * 64}\n'
        + (f'{boot_line}\n' if boot_line is not None else '') +
        f'manifest {hashlib.sha256(manifest.encode()).hexdigest()}\n')
    (out / '.way-fragments').write_text(f'{fragment}\n')
    return out, hashlib.sha256(manifest.encode()).hexdigest()


def main(work=None):
    made = run(['sh', str(SCRIPT)])
    assert made.returncode == 0, f'the image kernel output could not be made: {made.stderr}'
    real = Path(made.stdout.strip())
    assert real.is_dir() and (real / '.way-image-kernel').is_file(), f'no output at {real}'
    again = run(['sh', str(SCRIPT)])
    assert again.returncode == 0 and again.stdout.strip() == str(real), 'a second call does not give the same output'
    ident = run(['sh', str(SCRIPT), '--identity', str(real)])
    record = (real / '.way-image-kernel').read_text()
    kernel = hashlib.sha256((real / 'arch/x86/boot/bzImage').read_bytes()).hexdigest()
    initrd = hashlib.sha256((real / 'initrd.img').read_bytes()).hexdigest()
    assert ident.returncode == 0 and ident.stdout.startswith('debian-image image=') \
        and f' bzImage={kernel} initrd={initrd}' in ident.stdout, f'--identity: {ident.stdout!r} {ident.stderr!r}'
    assert 'source=linux-signed-amd64' in record, 'the record does not name the signed kernel package'

    scratch_parent = ROOT / 'local/tmp/way-reprobuild'
    scratch_parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='image-kernel-', dir=work or scratch_parent) as name:
        base = Path(name)
        env = {'TMPDIR': str(base)}

        def copy(case):
            out = base / case
            shutil.copytree(real, out, symlinks=True)
            return out

        def flip(path):
            data = bytearray(path.read_bytes())
            data[len(data) // 2] ^= 1
            path.write_bytes(bytes(data))

        def forge(out):
            # Another kernel, and a record made to agree with it: only the pin refuses it.
            (out / 'arch/x86/boot/bzImage').write_bytes(b'another kernel')
            digest = hashlib.sha256(b'another kernel').hexdigest()
            (out / '.way-image-kernel').write_text(record.replace(kernel, digest))

        def relink(out, rel):
            target = base / f'{out.name}-{Path(rel).name}'
            shutil.move(out / rel, target)
            (out / rel).symlink_to(target)

        cases = {
            'a changed kernel byte': (lambda o: flip(o / 'arch/x86/boot/bzImage'), 'its kernel is not the one'),
            'a changed initramfs byte': (lambda o: flip(o / 'initrd.img'), 'its initramfs is not the one'),
            'an extra file': (lambda o: (o / 'modules.order').write_text('x\n'), 'other files than the record names'),
            'a missing initramfs': (lambda o: (o / 'initrd.img').unlink(), 'other files than the record names'),
            'a record for another image': (
                lambda o: (o / '.way-image-kernel').write_text(record.replace(
                    record.split('image sha256=')[1][:64], '0' * 64)), 'not the one'),
            'a record that is a link': (lambda o: relink(o, '.way-image-kernel'), 'one that is a link'),
            'a kernel that is a link': (lambda o: relink(o, 'arch/x86/boot/bzImage'), 'not a regular file'),
            'a record of an unknown form': (
                lambda o: (o / '.way-image-kernel').write_text(record.replace('image-kernel 1', 'image-kernel 2', 1)),
                'not one this script wrote'),
            'a record naming a third file': (
                lambda o: (o / '.way-image-kernel').write_text(record + f'file modules.order sha256={"8" * 64} from=x\n'),
                'each of its lines once'),
            'a record whose image SHA-512 is not the pinned one': (
                lambda o: (o / '.way-image-kernel').write_text(re.sub(r'sha512=[0-9a-f]{128}', 'sha512=' + '0' * 128, record)),
                'SHA-512 that is not the one'),
            'a second release line': (
                lambda o: (o / '.way-image-kernel').write_text(record.replace('\npackage ', '\nrelease 7.0.0-43-generic\npackage ')),
                'each of its lines once'),
            'a second image line': (
                lambda o: (o / '.way-image-kernel').write_text(record + record.splitlines()[1] + '\n'),
                'each of its lines once'),
            'another kernel with a record that names it': (lambda o: forge(o), 'not the one'),
        }
        failures = []
        for case, (change, why) in cases.items():
            out = copy(case.replace(' ', '-'))
            change(out)
            result = run(['sh', str(SCRIPT), '--verify', str(out)], **env)
            lines = result.stderr.strip().splitlines()
            if not (result.returncode == 1 and len(lines) == 1 and why in lines[0]):
                failures.append(f'{case}: not refused for {why!r} ({result.returncode} {result.stderr!r})')
        refusals = len(cases)

        verify = ROOT / 'tools/kernel-guest-verify.sh'
        whole = copy('whole')
        if run(['sh', str(verify), str(whole)], **env).returncode != 0:
            failures.append('the shared check refuses the image kernel')
        result = run(['sh', str(verify), '--guest', str(whole)], **env)
        if not (result.returncode == 1 and 'not a guest build' in result.stderr):
            failures.append(f'the shared check accepts the image kernel as a guest build ({result.stderr!r})')
        refusals += 1
        if run(['sh', str(verify), str(whole)], WL_KERNEL_REQUIRE_GUEST_BOOT='1', **env).returncode != 0:
            failures.append('the image kernel output is refused under WL_KERNEL_REQUIRE_GUEST_BOOT=1')
        altered = copy('altered')
        flip(altered / 'initrd.img')
        result = run(['sh', str(verify), str(altered)], **env)
        if not (result.returncode == 1 and 'initramfs is not the one' in result.stderr):
            failures.append(f'the shared check passes an altered image kernel ({result.stderr!r})')
        refusals += 1

        # The selection of the builder's boot kernel.
        select = ['sh', str(ROOT / 'tools/build-kernel-guest.sh'), '--boot-identity']
        result = run(select, WL_KERNEL_GUEST_BOOT=str(whole), **env)
        if not (result.returncode == 0 and result.stdout.strip() == f'boot-kernel {ident.stdout.strip()}'):
            failures.append(f'the image kernel is not selected as debian-image ({result.stdout!r} {result.stderr!r})')
        result = run(select, WL_KERNEL_GUEST_BOOT=str(altered), **env)
        if not (result.returncode == 1 and 'does not pass the image kernel' in result.stderr and not result.stdout):
            failures.append(f'an altered image kernel is selected ({result.stdout!r} {result.stderr!r})')
        refusals += 1
        root_line = f'boot-kernel {ident.stdout.strip()}'
        root_link = ident.stdout.strip()
        guest, digest = guest_fixture(base, root_line)
        result = run(select, WL_KERNEL_GUEST_BOOT=str(guest), **env)
        if not (result.returncode == 0 and result.stdout.strip() == f'boot-kernel guest manifest={digest} via=({root_link})'):
            failures.append(f'a guest output booted from the image kernel is not named so ({result.stdout!r} {result.stderr!r})')
        # The default: unset, the pinned image's own kernel (checked as any).
        result = run(select, **{**env, 'WL_KERNEL_GUEST_BOOT': ''})
        if not (result.returncode == 0 and result.stdout.strip() == root_line):
            failures.append(f'an unset WL_KERNEL_GUEST_BOOT does not take the image kernel ({result.stdout!r} {result.stderr!r})')
        host = base / 'host-out'
        (host / 'arch/x86/boot').mkdir(parents=True)
        (host / 'arch/x86/boot/bzImage').write_bytes(b'host kernel')
        # A host-built boot kernel: refused by default (the allowlist before any guest), named
        # host-built-bootstrap only when WL_KERNEL_REQUIRE_GUEST_BOOT=0 is asked.
        for require in ({}, {'WL_KERNEL_REQUIRE_GUEST_BOOT': '1'}):
            result = run(select, WL_KERNEL_GUEST_BOOT=str(host), **{**env, **require})
            if not (result.returncode == 1 and 'booted a host-built kernel' in result.stderr and not result.stdout):
                failures.append(f'a host-built boot kernel is selected ({require}: {result.stdout!r} {result.stderr!r})')
            refusals += 1
        result = run(select, WL_KERNEL_GUEST_BOOT=str(host), WL_KERNEL_REQUIRE_GUEST_BOOT='0', **env)
        if not (result.returncode == 0 and result.stdout.strip() ==
                f'boot-kernel host-built-bootstrap bzImage={hashlib.sha256(b"host kernel").hexdigest()}'):
            failures.append(f'a host output is not named host-built-bootstrap under =0 ({result.stdout!r} {result.stderr!r})')
        # A guest output whose own chain began with a host-built kernel: refused before any guest.
        tainted, _ = guest_fixture(base, f'boot-kernel guest manifest={"9" * 64} via=(host-built-bootstrap bzImage={"4" * 64})',
                                   'tainted-guest')
        result = run(select, WL_KERNEL_GUEST_BOOT=str(tainted), **env)
        if not (result.returncode == 1 and 'host-built' in result.stderr and 'link 2' in result.stderr and not result.stdout):
            failures.append(f'a guest boot kernel with a host-built link deeper in its chain is selected ({result.stdout!r} {result.stderr!r})')
        refusals += 1
        # A broken link where the record should be: closed, never named host-built-bootstrap.
        broken = base / 'broken-record'
        (broken / 'arch/x86/boot').mkdir(parents=True)
        (broken / 'arch/x86/boot/bzImage').write_bytes(b'x')
        (broken / '.way-image-kernel').symlink_to(base / 'nowhere')
        for require in ('0', '1'):
            result = run(select, WL_KERNEL_GUEST_BOOT=str(broken), WL_KERNEL_REQUIRE_GUEST_BOOT=require, **env)
            if not (result.returncode == 1 and 'does not pass the image kernel' in result.stderr and not result.stdout):
                failures.append(f'a broken .way-image-kernel link is not refused (={require}: {result.stdout!r} {result.stderr!r})')
            refusals += 1

        # The allowlist over the whole chain (tools/kernel-guest-verify.sh --chain, and on a
        # record under WL_KERNEL_REQUIRE_GUEST_BOOT=1): what passes, and every link refused.
        m = 'a' * 64
        passing = {
            'the image kernel': root_line,
            'a guest kernel built under it': f'boot-kernel guest manifest={m} via=({root_link})',
            'two guest links down to it': f'boot-kernel guest manifest={m} via=(guest manifest={"b" * 64} via=({root_link}))',
        }
        refused = {
            'a host-built kernel': (f'boot-kernel host-built-bootstrap bzImage={"4" * 64}', 'link 1'),
            'a host-built kernel one link down': (f'boot-kernel guest manifest={m} via=(host-built-bootstrap bzImage={"4" * 64})', 'link 2'),
            'a host-built kernel two links down': (
                f'boot-kernel guest manifest={m} via=(guest manifest={m} via=(host-built-bootstrap bzImage={"4" * 64}))', 'link 3'),
            'another image': (root_line.replace(root_link.split('image=')[1][:64], '0' * 64), 'not the pinned image'),
            'another kernel of the image': (root_line.replace(kernel, '0' * 64), 'not the pinned image'),
            'another initramfs': (root_line.replace(initrd, '0' * 64), 'not the pinned image'),
            'another release': (root_line.replace('release=', 'release=7.0.0-43-generic.'), 'not the pinned image'),
            'a debian-image link with a field more': (root_line + ' extra=1', 'not the pinned image'),
            'an unknown kind': ('boot-kernel something-else foo=bar', 'no known kind'),
            'a guest link without its chain': (f'boot-kernel guest manifest={m}', 'malformed'),
            'a guest link with a short digest': (f'boot-kernel guest manifest={"a" * 63} via=({root_link})', 'malformed'),
            'a guest link that is not closed': (f'boot-kernel guest manifest={m} via=({root_link}', 'malformed'),
            'a guest link whose chain is empty': (f'boot-kernel guest manifest={m} via=()', 'malformed'),
            'not a boot-kernel line': (root_link, 'not a boot-kernel line'),
        }
        chain_check = ['sh', str(verify), '--chain']
        for case, line in passing.items():
            result = run(chain_check + [line], **env)
            if result.returncode != 0:
                failures.append(f'the chain allowlist refuses {case} ({result.stderr!r})')
        for case, (line, why) in refused.items():
            result = run(chain_check + [line], **env)
            lines = result.stderr.strip().splitlines()
            if not (result.returncode == 1 and len(lines) == 1 and why in lines[0]):
                failures.append(f'the chain allowlist: {case} not refused for {why!r} ({result.returncode} {result.stderr!r})')
            refusals += 1
        # The same on records (the shared check under WL_KERNEL_REQUIRE_GUEST_BOOT=1).
        records = {'no boot-kernel line': (None, 'not exactly one boot-kernel line'),
                   'a host-built kernel one link down': (refused['a host-built kernel one link down'][0], 'host-built'),
                   'an unknown kind': (refused['an unknown kind'][0], 'no known kind'),
                   'another image': (refused['another image'][0], 'not the pinned image')}
        for n, (case, (line, why)) in enumerate(records.items()):
            out, _ = guest_fixture(base, line, f'record-{n}-guest')
            result = run(['sh', str(verify), str(out)], WL_KERNEL_REQUIRE_GUEST_BOOT='1', **env)
            if not (result.returncode == 1 and why in result.stderr):
                failures.append(f'a record with {case} passes under WL_KERNEL_REQUIRE_GUEST_BOOT=1 ({result.stderr!r})')
            refusals += 1
        doubled, _ = guest_fixture(base, f'{root_line}\n{root_line}', 'record-doubled-guest')
        result = run(['sh', str(verify), str(doubled)], WL_KERNEL_REQUIRE_GUEST_BOOT='1', **env)
        if not (result.returncode == 1 and 'not exactly one boot-kernel line' in result.stderr):
            failures.append(f'a record with two boot-kernel lines passes ({result.stderr!r})')
        refusals += 1
        for case, line in passing.items():
            out, _ = guest_fixture(base, line, f'record-pass-{len(case)}-{case.count(" ")}-guest')
            if run(['sh', str(verify), str(out)], WL_KERNEL_REQUIRE_GUEST_BOOT='1', **env).returncode != 0:
                failures.append(f'a record with {case} is refused under WL_KERNEL_REQUIRE_GUEST_BOOT=1')

        # boot.sh with QEMU replaced by a recorder: what it would start, nothing booted.
        bin_dir = base / 'bin'
        bin_dir.mkdir()
        argv_file = base / 'qemu.argv'
        fake = bin_dir / 'qemu-system-x86_64'
        fake.write_text('#!/bin/sh\nfor a in "$@"; do printf "%s\\n" "$a"; done > "$WAY_ARGV"\n')
        fake.chmod(0o755)
        disk = base / 'disk.qcow2'
        disk.write_bytes(b'')

        def boot(out, **extra):
            argv_file.unlink(missing_ok=True)
            result = run(['sh', str(ROOT / 'tools/instance/boot.sh'), 'bootstrap-case', str(disk), str(base / 'serial.log')],
                         PATH=f'{bin_dir}:{os.environ["PATH"]}', WAY_ARGV=str(argv_file), WL_KERNEL_OUT=str(out),
                         WL_INSTANCE_DIST='debian', **env, **extra)
            return result, (argv_file.read_text().splitlines() if argv_file.exists() else [])

        if not os.access('/dev/kvm', os.W_OK):
            failures.append('/dev/kvm is not usable: the boot.sh cases cannot run')
        else:
            result, argv = boot(whole)
            append = argv[argv.index('-append') + 1] if '-append' in argv else ''
            if not (result.returncode == 0 and '-initrd' in argv and argv[argv.index('-initrd') + 1] == str(whole / 'initrd.img')
                    and argv[argv.index('-kernel') + 1] == str(whole / 'arch/x86/boot/bzImage')
                    and 'root=PARTUUID=' in append and 'way.modules' not in append
                    and ' audit_backlog_limit=8192' in append
                    and not any('way-modules' in a or 'modules-' in a for a in argv)):
                failures.append(f'boot.sh does not boot the image kernel with its initramfs alone ({result.stderr!r} {argv!r})')
            # A host output boots only in the development mode (tools/kernel-guest-verify.sh --boot);
            # with nothing set it is refused before QEMU.
            result, argv = boot(host)
            if not (result.returncode != 0 and not argv and 'is not booted' in result.stderr):
                failures.append(f'boot.sh boots a host output with nothing set ({result.stderr!r})')
            refusals += 1
            result, argv = boot(host, WL_KERNEL_BUILDER='host-development')
            host_append = argv[argv.index('-append') + 1] if '-append' in argv else ''
            if not (result.returncode == 0 and '-kernel' in argv and '-initrd' not in argv
                    and 'audit_backlog_limit' not in host_append):
                failures.append(f'boot.sh gives a host output an initramfs ({result.stderr!r} {argv!r})')
            result, argv = boot(altered)
            if not (result.returncode != 0 and not argv and 'initramfs is not the one' in result.stderr):
                failures.append(f'boot.sh starts QEMU on an altered image kernel ({result.stderr!r})')
            refusals += 1
        assert not failures, f'{len(failures)} image kernel cases fail:\n' + '\n'.join(failures)
    base_disk_test(real, work or scratch_parent)
    clocksource_entry_test(work or scratch_parent)
    print(f'way-reprobuild: image kernel self-test PASS ({refusals} refusals; the pinned image\'s kernel '
          f'{record.split("release ")[1].split()[0]} passes, is selected as debian-image and boots with its initramfs; '
          'a guest output names it via=; a host output stays host-built-bootstrap)')


def base_disk_test(image_kernel, parent):
    """The base disk by its name (tools/instance/base.sh, prepare.sh): "base" is the disk the
    environment file names and nothing in the caller's environment changes that; prepare.sh makes
    the base-debian-image-<12> disk only under the image kernel those digits begin, never over an
    existing disk, and writes the making kernel into its record. prepare.sh runs in a copy of the
    checkout's tools/ whose boot.sh, mk-seed.sh and mk-modules.sh are stand-ins: nothing boots."""
    env_file = (ROOT / 'tools/instance/debian/image.env').read_text()
    name = next(l.split('=', 1)[1].strip('"') for l in env_file.splitlines() if l.startswith('WL_INSTANCE_BASE_DISK='))
    kernel = hashlib.sha256((image_kernel / 'arch/x86/boot/bzImage').read_bytes()).hexdigest()
    assert name == f'base-debian-image-{kernel[:12]}', f'the tracked base disk {name} is not named for the image kernel {kernel[:12]}'
    failures = []
    probe = ('WL=$1; . "$WL/tools/instance/base.sh"; printf "%s %s %s" '
             '"$(instance_prepared base)" "$(instance_prepared desktop)" "$INSTANCE_BASE_DISK"')
    got = run(['sh', '-c', probe, 'sh', str(ROOT)], WL_INSTANCE_DIST='debian', WL_INSTANCE_BASE_DISK='elsewhere').stdout
    if got != f'{name}.qcow2 desktop.qcow2 {name}':
        failures.append(f'the name "base" is not the tracked base disk, or the caller redirects it: {got!r}')
    with tempfile.TemporaryDirectory(prefix='base-disk-', dir=parent) as scratch:
        root = Path(scratch) / 'root'
        for rel in subprocess.run(['git', '-C', str(ROOT), 'ls-files', 'tools'], capture_output=True, text=True,
                                  check=True).stdout.split():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / rel, root / rel)
        (root / 'local/build').mkdir(parents=True)
        (root / 'local/downloads').symlink_to((ROOT / 'local/downloads').resolve())
        (root / 'local/tmp').mkdir()
        stub = root / 'tools/instance'
        (stub / 'boot.sh').write_text('#!/bin/sh\necho booted >> "$WAY_BOOTS"\nprintf "WAY-PREPARED\\n" > "$3"\n')
        (stub / 'mk-seed.sh').write_text('#!/bin/sh\n')
        (stub / 'mk-modules.sh').write_text('#!/bin/sh\n')
        shutil.copytree(image_kernel, root / 'local/build' / image_kernel.name)
        host = Path(scratch) / 'host-kernel'
        (host / 'arch/x86/boot').mkdir(parents=True)
        (host / 'arch/x86/boot/bzImage').write_bytes(b'host kernel')
        boots = Path(scratch) / 'boots'
        out = root / 'local/build/instance-debian'

        def prepare(kernel_out, **extra):
            return run(['sh', str(root / 'tools/instance/prepare.sh')], WL_INSTANCE_DIST='debian',
                       WL_KERNEL_OUT=str(kernel_out or ''), WAY_BOOTS=str(boots), TMPDIR=str(root / 'local/tmp'), **extra)

        # A host-built kernel: refused by the allowlist by default, and for this base's name even
        # when WL_KERNEL_REQUIRE_GUEST_BOOT=0 allows it otherwise; nothing booted, no disk.
        # Nothing set: the boot check refuses a kernel built here before anything else; in the
        # development mode (a boot check that lets it through), the base's name still refuses it.
        for require, why in (({}, 'is not booted'),
                             ({'WL_KERNEL_REQUIRE_GUEST_BOOT': '0', 'WL_KERNEL_BUILDER': 'host-development'},
                              "made under the pinned image's own kernel")):
            result = prepare(host, **require)
            disk_made = out.exists() and bool(list(out.glob('*.qcow2*')))
            if not (result.returncode == 1 and why in result.stderr and not boots.exists() and not disk_made):
                failures.append(f'prepare.sh makes the image-kernel base under a host kernel ({require}: {result.returncode} {result.stderr!r})')
        # Beside the new base: an earlier base disk and a layer on it (each named by what it stands
        # on), and what the advisory notes must survive without reading outside the folder or
        # changing the result: a link to a disk elsewhere, a broken link, a corrupt disk, an
        # unreadable one, and a regular disk whose backing file lies elsewhere.
        out.mkdir(parents=True, exist_ok=True)
        image = run(['sh', '-c', 'WL=$1; . "$WL/tools/instance/base.sh"; printf %s "$INSTANCE_IMAGE_REL"', 'sh', str(root)],
                    WL_INSTANCE_DIST='debian').stdout
        outside = Path(scratch) / 'outside'
        outside.mkdir()
        image_abs = str((out / image).resolve())

        def qcow2(path, backing):
            subprocess.run(['qemu-img', 'create', '-q', '-f', 'qcow2', '-F', 'qcow2', '-b', backing, str(path), '12G'],
                           cwd=path.parent, check=True)
        qcow2(out / 'base.qcow2', image)
        qcow2(out / 'desktop.qcow2', 'base.qcow2')
        qcow2(outside / 'ext-base.qcow2', image_abs)
        qcow2(outside / 'ext-layer.qcow2', 'ext-base.qcow2')
        (out / 'linked.qcow2').symlink_to(outside / 'ext-layer.qcow2')
        (out / 'broken.qcow2').symlink_to(Path(scratch) / 'nowhere.qcow2')
        qcow2(out / 'corrupt.qcow2', 'base.qcow2')
        with open(out / 'corrupt.qcow2', 'r+b') as stream:
            stream.truncate(72)
        qcow2(out / 'unreadable.qcow2', 'base.qcow2')
        (out / 'unreadable.qcow2').chmod(0)
        qcow2(out / 'escaping.qcow2', str(outside / 'ext-base.qcow2'))
        earlier = {d.name: d.read_bytes() for d in out.iterdir() if d.is_file() and not d.is_symlink()
                   and d.name != 'unreadable.qcow2'}
        # Every file qemu-img is asked about, through a wrapper ahead of it on PATH.
        wrap = Path(scratch) / 'wrap'
        wrap.mkdir()
        calls = Path(scratch) / 'qemu-img.calls'
        real_qemu_img = shutil.which('qemu-img')
        (wrap / 'qemu-img').write_text(f'#!/bin/sh\nprintf "%s\\n" "$*" >> "{calls}"\nexec "{real_qemu_img}" "$@"\n')
        (wrap / 'qemu-img').chmod(0o755)
        # WL_KERNEL_OUT unset: the image's own kernel, the default.
        result = prepare(None, PATH=f'{wrap}:{os.environ["PATH"]}')
        (out / 'unreadable.qcow2').chmod(0o644)
        notes = {l.split(': ', 2)[2] for l in result.stderr.splitlines() if l.startswith('prepare: note: ')}
        want = {f'base.qcow2 is an earlier base disk; it is kept for any run that holds it, and the name base is now {name}.qcow2',
                f'desktop.qcow2 stands on the base disk base.qcow2, not on {name}.qcow2; make it again to have it on the new base',
                'linked.qcow2 is a link: not read', 'broken.qcow2 is a link: not read',
                f'escaping.qcow2: its chain leaves this folder at {outside / "ext-base.qcow2"} (a link, a missing file or a file elsewhere): not followed'}
        unread = {n for n in notes if n.startswith(('cannot read corrupt.qcow2: ', 'cannot read unreadable.qcow2: '))}
        read_outside = [c for c in (calls.read_text().splitlines() if calls.exists() else []) if str(outside) in c]
        if not (result.returncode == 0 and 'prepare: PASS' in result.stderr + result.stdout
                and (out / f'{name}.qcow2.record').is_file()
                and (out / f'{name}.qcow2.record').read_text().endswith(
                    'made-under boot-kernel ' + run(['sh', str(SCRIPT), '--identity', str(image_kernel)]).stdout)
                and want <= notes and len(unread) == 2 and notes == want | unread and not read_outside
                and all((out / d).read_bytes() == b for d, b in earlier.items())):
            failures.append(f'prepare.sh beside links, a corrupt, an unreadable and an escaping disk: exit {result.returncode}, '
                            f'notes {sorted(notes)!r}, read outside {read_outside!r}, stderr {result.stderr[-400:]!r}')
        for d in list(out.iterdir()):
            if d.name not in (f'{name}.qcow2', f'{name}.qcow2.record', 'seed.img'):
                d.unlink()
        record = out / f'{name}.qcow2.record'
        ident = run(['sh', str(SCRIPT), '--identity', str(image_kernel)]).stdout.strip()
        if not (result.returncode == 0 and boots.read_text() == 'booted\n' and (out / f'{name}.qcow2').is_file()
                and record.read_text().endswith(f'made prepare\nmade-under boot-kernel {ident}\n')
                and not (out / 'base.qcow2').exists()):
            failures.append(f'prepare.sh under the image kernel does not make the named base with its record '
                            f'({result.returncode} {result.stderr[-300:]!r})')
        before = (out / f'{name}.qcow2').read_bytes()
        result = prepare(root / 'local/build' / image_kernel.name)
        if not (result.returncode == 1 and 'is made once under its name' in result.stderr
                and boots.read_text() == 'booted\n' and (out / f'{name}.qcow2').read_bytes() == before):
            failures.append(f'prepare.sh makes an existing base disk again ({result.returncode} {result.stderr!r})')
        # A run never keeps its disk as the base disk, by either name.
        payload = Path(scratch) / 'payload'
        payload.mkdir()
        (payload / 'run.sh').write_text('#!/bin/sh\n')
        (payload / 'bases').write_text('debian\n')
        (out / 'other.qcow2').write_bytes(b'')
        for start, commit, why in (('base', 'base', 'made from'), ('base', name, 'made from'),
                                   ('other', 'base', 'as the base disk'), ('other', name, 'as the base disk')):
            result = run(['sh', str(root / 'tools/instance/run-instance.sh'), str(payload)], WL_INSTANCE_DIST='debian',
                         WL_INSTANCE_BASE=start, WL_INSTANCE_COMMIT=commit, WL_KERNEL_OUT=str(image_kernel))
            if not (result.returncode == 2 and why in result.stderr and not boots.read_text().count('\n') > 1):
                failures.append(f'run-instance keeps a disk as the base disk ({start} -> {commit}: {result.returncode} {result.stderr!r})')
        # The builder disk's name covers the base disk's.
        layer = run(['sh', '-c', 'grep -c "base-disk %s" "$1"', 'sh', str(ROOT / 'tools/build-kernel-guest.sh')])
        if layer.stdout.strip() != '1':
            failures.append('the builder disk\'s name does not cover the base disk')
    assert not failures, f'{len(failures)} base disk cases fail:\n' + '\n'.join(failures)
    print(f'way-reprobuild: base disk self-test PASS ("base" is {name}, not redirected by the caller; prepare.sh '
          'refuses a host kernel for it and an existing disk, makes it under the image kernel with its made-under '
          'line, leaves base.qcow2 alone; run-instance keeps no disk as the base)')


def clocksource_entry_test(parent):
    """The allow entry debian-image-clocksource-long-readout (tools/kernel-log.allow): the line as
    Debian's kernel printed it in a builder guest passes under the scope kernel:debian-image, and
    fails without it, for a project kernel's scopes, at another priority, with a sign or another
    word where a number stands, or with more text; the clocksource's real verdict stays judged."""
    seen = 'clocksource: Long readout interval, skipping watchdog check: cs_nsec: 1479010454 wd_nsec: 1479010915'
    image_scopes = ['guest:instance', 'base:debian', 'kernel:debian-image']
    project_scopes = ['guest:instance', 'base:debian', 'config:way-hardening', 'config:way-product', 'config:instance']
    cases = [
        ('the seen line under the image kernel', f'<4>[   14.373635] {seen}', image_scopes, 0),
        ('a second one, other numbers', '<4>[   36.197796] ' + seen.replace('1479010454', '1418001575')
         .replace('1479010915', '1418002112'), image_scopes, 0),
        ('without the scope', f'<4>[   14.373635] {seen}', ['guest:instance', 'base:debian'], 1),
        ("a project kernel's scopes", f'<4>[   14.373635] {seen}', project_scopes, 1),
        ('priority 3', f'<3>[   14.373635] {seen}', image_scopes, 1),
        ('a negative number', '<4>' + seen.replace('cs_nsec: 1479010454', 'cs_nsec: -1479010454'), image_scopes, 1),
        ('a word for a number', '<4>' + seen.replace('wd_nsec: 1479010915', 'wd_nsec: many'), image_scopes, 1),
        ('more text after it', f'<4>{seen} and more', image_scopes, 1),
        ('the verdict that stays judged', "<4>clocksource: timekeeping watchdog on CPU1: Marking clocksource 'tsc' as "
         'unstable because the skew is too large:', image_scopes, 1),
    ]
    failures = []
    with tempfile.TemporaryDirectory(prefix='clocksource-', dir=parent) as scratch:
        for n, (case, line, scopes, want) in enumerate(cases):
            log = Path(scratch) / f'kernel-{n}.log'
            log.write_text(line + '\n')
            argv = ['sh', str(ROOT / 'tools/judge-log.sh'), '--kernel', str(log)]
            for scope in scopes:
                argv += ['--scope', scope]
            result = run(argv, TMPDIR=scratch)
            if result.returncode != want:
                failures.append(f'{case}: exit {result.returncode}, expected {want} ({result.stderr.strip()[-300:]!r})')
    assert not failures, f'{len(failures)} clocksource entry cases fail:\n' + '\n'.join(failures)
    print(f'way-reprobuild: clocksource entry self-test PASS ({len(cases)} cases: the seen lines pass only under '
          'kernel:debian-image; no scope, a project kernel, priority 3, a sign, a word, more text and the '
          'unstable verdict are judged)')


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
