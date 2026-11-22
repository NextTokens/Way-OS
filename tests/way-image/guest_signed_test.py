#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host test of image/secureboot/guest-signed.py on small GPT disks made here.

The Debian Secure Boot build's last check that its signed boot files are the guest's: a disk whose
EFI partition holds the files the record names passes; a signed file changed after the guest (by
one byte), the test key's private exponent planted anywhere on the disk, and a record that is not
of the expected form each fail, with the line that says why. Nothing is mounted and nothing boots.
"""
import hashlib
from pathlib import Path
import secrets
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tests/way-release'))
import fixtures  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402

TOOL = ROOT / 'image/secureboot/guest-signed.py'
FILES = ('EFI/BOOT/BOOTX64.EFI', 'EFI/Linux/way.efi', 'EFI/Linux/way-previous.efi')


def raw_disk(work, name, esp_files, root_bytes=b''):
    esp = fixtures.fat_image(work / f'{name}.esp', esp_files)
    root = work / f'{name}.root'
    root.write_bytes(root_bytes + bytes(fixtures.MIB - len(root_bytes) % fixtures.MIB))
    image = fixtures.disk(work / f'{name}.qcow2', [('esp', esp), ('root', root)])
    raw = work / f'{name}.raw'
    subprocess.run(['qemu-img', 'convert', '-f', 'qcow2', '-O', 'raw', str(image), str(raw)], check=True)
    for path in (esp, root, image):
        path.unlink()
    return raw


def judge(raw, record, key, kernel):
    done = subprocess.run([sys.executable, '-B', str(TOOL), str(raw), str(record), str(key), str(kernel)],
                          capture_output=True, text=True, timeout=300)
    return done.returncode, done.stdout + done.stderr


def main():
    work = ROOT / 'local/tmp' / ('guest-signed-test-' + secrets.token_hex(4))
    work.mkdir(parents=True)
    failures = 0
    try:
        key, _ = fixtures.identity(work / 'project', 'Way guest-signed fixture')
        exponent = serialization.load_pem_private_key(key.read_bytes(), None).private_numbers().d
        secret = exponent.to_bytes((exponent.bit_length() + 7) // 8, 'big')
        files = {name: b'signed program ' + name.encode() for name in FILES}
        kernel = work / 'vmlinuz.signed'
        kernel.write_bytes(b'signed kernel')
        record = work / 'signed.sha256'
        record.write_text(''.join(f'esp {name} {hashlib.sha256(data).hexdigest()}\n' for name, data in files.items()) +
                          f'boot vmlinuz-9.9.9 {hashlib.sha256(kernel.read_bytes()).hexdigest()}\n')

        def case(name, raw, expected, record_path=record):
            nonlocal failures
            code, text = judge(raw, record_path, key, kernel)
            good = (code == 0 and 'guest-signed: PASS' in text) if expected is None else \
                (code != 0 and expected in text)
            failures += not good
            print(f"guest-signed test: {'ok' if good else 'FAIL'} {name} (exit {code})")
            if not good:
                print(text[-1500:])
            raw.unlink()

        case('the guest\'s files pass', raw_disk(work, 'good', files), None)
        changed = dict(files, **{'EFI/Linux/way.efi': files['EFI/Linux/way.efi'] + b'!'})
        case('a signed file written after the guest', raw_disk(work, 'changed', changed),
             'EFI/Linux/way.efi is not the file the guest signed')
        case('the private exponent on the disk', raw_disk(work, 'key', files, b'\0' * 4096 + secret),
             "the test key's private bytes are on the disk")
        bad = work / 'bad.sha256'
        bad.write_text(record.read_text() + 'esp EFI/other.efi ' + '0' * 64 + '\n')
        case('a record naming another file', raw_disk(work, 'record', files),
             'the guest\'s record names other signed files', bad)
    finally:
        shutil.rmtree(work)
    print('guest-signed test: ' + ('PASS' if not failures else f'FAIL ({failures})'))
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
