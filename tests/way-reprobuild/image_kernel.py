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
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'tools/instance/debian/image-kernel.sh'


def run(argv, **env):
    return subprocess.run(argv, env=dict(os.environ, **env), capture_output=True, text=True)


def guest_fixture(base):
    """A guest build's output as tools/build-kernel-guest.sh imports it (as selftest.py's)."""
    out = base / 'guest-out-guest'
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
        f'boot-kernel debian-image image={"5" * 64} release=r bzImage={"6" * 64} initrd={"7" * 64}\n'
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
                'other files than the kernel'),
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
        guest, digest = guest_fixture(base)
        result = run(select, WL_KERNEL_GUEST_BOOT=str(guest), **env)
        if not (result.returncode == 0 and result.stdout.strip() ==
                f'boot-kernel guest manifest={digest} via=(debian-image image={"5" * 64} release=r '
                f'bzImage={"6" * 64} initrd={"7" * 64})'):
            failures.append(f'a guest output booted from the image kernel is not named so ({result.stdout!r} {result.stderr!r})')
        host = base / 'host-out'
        (host / 'arch/x86/boot').mkdir(parents=True)
        (host / 'arch/x86/boot/bzImage').write_bytes(b'host kernel')
        result = run(select, WL_KERNEL_GUEST_BOOT=str(host), **env)
        if not (result.returncode == 0 and result.stdout.strip() ==
                f'boot-kernel host-built-bootstrap bzImage={hashlib.sha256(b"host kernel").hexdigest()}'):
            failures.append(f'a host output is not named host-built-bootstrap ({result.stdout!r} {result.stderr!r})')
        result = run(select, **{**env, 'WL_KERNEL_GUEST_BOOT': ''})
        if not (result.returncode == 1 and 'WL_KERNEL_GUEST_BOOT is not set' in result.stderr):
            failures.append(f'no boot kernel is not refused ({result.stderr!r})')
        refusals += 1

        # boot.sh with QEMU replaced by a recorder: what it would start, nothing booted.
        bin_dir = base / 'bin'
        bin_dir.mkdir()
        argv_file = base / 'qemu.argv'
        fake = bin_dir / 'qemu-system-x86_64'
        fake.write_text('#!/bin/sh\nfor a in "$@"; do printf "%s\\n" "$a"; done > "$WAY_ARGV"\n')
        fake.chmod(0o755)
        disk = base / 'disk.qcow2'
        disk.write_bytes(b'')

        def boot(out):
            argv_file.unlink(missing_ok=True)
            result = run(['sh', str(ROOT / 'tools/instance/boot.sh'), 'bootstrap-case', str(disk), str(base / 'serial.log')],
                         PATH=f'{bin_dir}:{os.environ["PATH"]}', WAY_ARGV=str(argv_file), WL_KERNEL_OUT=str(out),
                         WL_INSTANCE_DIST='debian', **env)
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
            result, argv = boot(host)
            host_append = argv[argv.index('-append') + 1] if '-append' in argv else ''
            if not (result.returncode == 0 and '-kernel' in argv and '-initrd' not in argv
                    and 'audit_backlog_limit' not in host_append):
                failures.append(f'boot.sh gives a host output an initramfs ({result.stderr!r} {argv!r})')
            result, argv = boot(altered)
            if not (result.returncode != 0 and not argv and 'initramfs is not the one' in result.stderr):
                failures.append(f'boot.sh starts QEMU on an altered image kernel ({result.stderr!r})')
            refusals += 1
        assert not failures, f'{len(failures)} image kernel cases fail:\n' + '\n'.join(failures)
    print(f'way-reprobuild: image kernel self-test PASS ({refusals} refusals; the pinned image\'s kernel '
          f'{record.split("release ")[1].split()[0]} passes, is selected as debian-image and boots with its initramfs; '
          'a guest output names it via=; a host output stays host-built-bootstrap)')


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
