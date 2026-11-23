#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host test of the Debian base's TPM emulator in the Secure Boot scratch (image/secureboot/prepare.sh,
keys.sh secureboot_swtpm_root and secureboot_swtpm_current).

prepare.sh on Debian refuses, before it writes a key: an explicitly selected root without the
emulator, an emulator override outside the selected root, and an override that is a link out of it.
With the default Debian tool root (local/toolroot-debian, which this test needs) it makes the scratch, whose
completeness check then passes; a wrapper that is a link, a wrapper with the loader's name but other
content, a closure file changed by one byte and a record naming another tool root each make the
scratch incomplete, and prepare.sh makes it complete again without changing a key.
"""
import hashlib
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
TOOLROOT = ROOT / 'local/toolroot-debian'


def env(scratch, **extra):
    base = {k: v for k, v in os.environ.items() if k not in ('WL_TOOLROOT', 'WL_SWTPM', 'WL_SECUREBOOT_SCRATCH', 'WL_KERNEL_OUT',
                                                               'WL_KERNEL_GUEST_BOOT', 'WL_GUEST_STEP_KERNEL')}
    base.update(WL_INSTANCE_DIST='debian', WL_SECUREBOOT_SCRATCH=str(scratch), WL_SECUREBOOT_KEYS_LOCKED='1')
    base.update({k: str(v) for k, v in extra.items()})
    return base


def seed(scratch):
    """Throwaway test keys, made here as fixtures: on Debian prepare.sh issues missing ones only in a
    builder guest (owner decision 10), which this host test does not start."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    import datetime
    (scratch / 'keys').mkdir(parents=True, mode=0o700)
    now = datetime.datetime.now(datetime.timezone.utc)
    for name in ('pk', 'kek', 'project', 'rogue', 'model'):
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f'Way fixture {name}')])
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now)
                .not_valid_after(now + datetime.timedelta(days=1)).sign(key, hashes.SHA256()))
        path = scratch / 'keys' / f'{name}.key'
        path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
        path.chmod(0o600)
        (scratch / 'keys' / f'{name}.crt').write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def prepare(scratch, **extra):
    done = subprocess.run(['sh', str(ROOT / 'image/secureboot/prepare.sh')], cwd=ROOT, env=env(scratch, **extra),
                          capture_output=True, text=True, timeout=300)
    return done.returncode, done.stdout + done.stderr


def complete(scratch, **extra):
    physical = Path(scratch).resolve()
    done = subprocess.run(['sh', '-c', '. image/secureboot/keys.sh; secureboot_keys_complete "$1"', 'complete', str(physical)],
                          cwd=ROOT, env=dict(env(scratch, **extra), WL=str(ROOT)),
                          capture_output=True, text=True, timeout=120)
    return done.returncode == 0


def keys(scratch):
    folder = Path(scratch) / 'keys'
    return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(folder.glob('*'))} if folder.is_dir() else {}


def main():
    if not (TOOLROOT / 'MANIFEST').is_file():
        print(f'secureboot-swtpm test: FAIL no Debian tool root with its MANIFEST at {TOOLROOT}')
        return 1
    work = ROOT / 'local/tmp' / ('secureboot-swtpm-test-' + secrets.token_hex(4))
    work.mkdir(parents=True)
    failures = 0

    def check(label, good, detail=''):
        nonlocal failures
        failures += not good
        print(f"secureboot-swtpm test: {'ok' if good else 'FAIL'} {label}" + ('' if good else f': {detail[-600:]}'))

    try:
        # An emulator outside the tool root, made here: a clean Debian machine has no swtpm of its own.
        machine = work / 'machine-bin/swtpm'
        machine.parent.mkdir()
        machine.write_text('#!/bin/sh\nexit 0\n')
        machine.chmod(0o755)
        link = work / 'swtpm-link'
        link.symlink_to(machine)
        # A selected tool root without the emulator (its MANIFEST and nothing else): the earlier
        # base's root was one; the checkout need not carry it for this case.
        bare = work / 'root-without-swtpm'
        bare.mkdir()
        (bare / 'MANIFEST').write_text('# a tool root without swtpm\n')
        for label, extra, words in (
                ('a tool root without the emulator', {'WL_TOOLROOT': bare}, 'has no swtpm'),
                ('an emulator outside the tool root', {'WL_TOOLROOT': TOOLROOT, 'WL_SWTPM': machine}, 'is not inside the tool root'),
                ('an emulator link out of the tool root', {'WL_TOOLROOT': TOOLROOT, 'WL_SWTPM': link}, 'is not inside the tool root')):
            scratch = work / ('refused-' + secrets.token_hex(2))
            code, text = prepare(scratch, **extra)
            check(f'refused: {label}', code != 0 and words in text and not keys(scratch), text)

        unseeded = work / 'unseeded'
        code, text = prepare(unseeded, WL_TOOLROOT=TOOLROOT, WL_GUEST_STEP_KERNEL=work / 'no-kernel')
        check('missing test keys with a builder kernel that is not there: refused, no key issued here',
              code != 0 and 'runs in a builder guest' in text and not list((unseeded / 'keys').glob('*.key')), text)
        default_scratch = work / 'default-scratch'
        seed(default_scratch)
        code, text = prepare(default_scratch)
        check('prepared from the default Debian tool root, complete', code == 0 and complete(default_scratch), text)

        scratch = work / 'scratch'
        seed(scratch)
        code, text = prepare(scratch, WL_TOOLROOT=TOOLROOT)
        check('prepared from the explicitly selected Debian tool root, complete', code == 0 and complete(scratch, WL_TOOLROOT=TOOLROOT), text)
        before = keys(scratch)
        wrapper = scratch / 'tools/swtpm'
        record = scratch / 'tools/swtpm.record'
        closure = Path(next(line[8:] for line in record.read_text().splitlines() if line.startswith('closure ')))

        def link_wrapper():
            shutil.copy(wrapper, scratch / 'tools/swtpm.copy')
            wrapper.unlink()
            wrapper.symlink_to(scratch / 'tools/swtpm.copy')

        def other_content():
            wrapper.write_text(wrapper.read_text() + '# ld-linux-x86-64.so.2\n')

        def one_byte():
            target = closure / 'lib/libz.so.1'
            target.write_bytes(target.read_bytes() + b'\0')

        def other_root():
            record.write_text(record.read_text().replace('root ', 'root ' + str(work / 'elsewhere'), 1))

        for label, change in (('a wrapper that is a link', link_wrapper), ('a wrapper with the loader name but other content', other_content),
                              ('a closure file changed by one byte', one_byte), ('a record naming another tool root', other_root)):
            change()
            stale = complete(scratch)
            code, text = prepare(scratch, WL_TOOLROOT=TOOLROOT)
            closure = Path(next(line[8:] for line in record.read_text().splitlines() if line.startswith('closure ')))
            check(f'{label}: incomplete, then made again with the same keys',
                  not stale and code == 0 and complete(scratch) and keys(scratch) == before and not wrapper.is_symlink(), text)

        def forge(name, with_list):
            """A closure of arbitrary bytes, with a wrapper, sums and a record that agree with it and
            name the current tool root with its real MANIFEST digests."""
            folder = scratch / 'tools' / f'swtpm-closure.{name}'
            (folder / 'lib').mkdir(parents=True)
            (folder / 'swtpm').write_bytes(b'#!/bin/sh\nexit 0\n')
            (folder / 'lib/ld-linux-x86-64.so.2').write_bytes(b'arbitrary bytes')
            if with_list:
                (folder / '.way-closure').write_text(
                    'toolroot swtpm ' + '0' * 64 + ' guest/usr/bin/swtpm\n'
                    'toolroot lib/ld-linux-x86-64.so.2 ' + '0' * 64 + ' guest/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2\n')
            files = sorted(str(f.relative_to(folder)) for f in folder.rglob('*') if f.is_file())
            (folder / '.way-sums').write_text(''.join(f'{hashlib.sha256((folder / f).read_bytes()).hexdigest()}  {f}\n' for f in files))
            wrapper.unlink()
            wrapper.write_text(f'#!/bin/sh\nd={folder}\nexec "$d/lib/ld-linux-x86-64.so.2" --library-path "$d/lib" "$d/swtpm" "$@"\n')
            wrapper.chmod(0o700)
            real = TOOLROOT.resolve()
            record.write_text(f'root {real}\nmanifest {hashlib.sha256((real / "MANIFEST").read_bytes()).hexdigest()}\n'
                              f'guest-manifest {hashlib.sha256((real / "guest/MANIFEST").read_bytes()).hexdigest()}\n'
                              f'closure {folder}\nsums {hashlib.sha256((folder / ".way-sums").read_bytes()).hexdigest()}\n')

        for label, with_list in (('a forged closure with consistent record and sums, no closure list', False),
                                 ('a forged closure whose list names real sources over other bytes', True)):
            forge('forged' + ('-listed' if with_list else ''), with_list)
            stale = complete(scratch)
            code, text = prepare(scratch, WL_TOOLROOT=TOOLROOT)
            check(f'{label}: incomplete, then made again with the same keys',
                  not stale and code == 0 and complete(scratch) and keys(scratch) == before, text)
    finally:
        shutil.rmtree(work)
    print('secureboot-swtpm test: ' + ('PASS' if not failures else f'FAIL ({failures})'))
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
