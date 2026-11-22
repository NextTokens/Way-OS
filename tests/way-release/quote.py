#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Approve a known-good QEMU boot measurement before the guest checks its quote."""
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time
import pefile
sys.path.append(str(Path(__file__).resolve().parents[2] / 'tools'))
import toolroot_path  # noqa: E402,F401  tools/toolroot-bin first in PATH: the tool root's qemu-img

ROOT = Path(__file__).resolve().parents[2]
SCRATCH = Path(os.environ['WL_SECUREBOOT_SCRATCH'])
sys.path.insert(0, str(ROOT / 'image/secureboot'))
sys.path.insert(0, str(ROOT / 'tools/release'))
sys.path.append(str(ROOT / 'tests/way-auditquote'))  # measured.py: appended, shadows nothing
from eventlog import replay  # noqa: E402
from disk import copy_in  # noqa: E402
from measured import refusal  # noqa: E402


def main():
    run = SCRATCH / ('quote-run-' + secrets.token_hex(4))
    run.mkdir(mode=0o700)
    raw = run / 'disk.raw'
    disk = run / 'disk.qcow2'
    shipped = run / 'shipped.qcow2'
    medium = Path(os.environ['WL_SECUREBOOT_OUT']) / 'way-release.qcow2'
    subprocess.run(['python3', str(ROOT / 'image/reproducible.py'),
                    'convert-raw', str(medium), str(raw)], check=True)
    copy_in(raw, SCRATCH / 'quote.signed.efi', '/EFI/Linux/way.efi')
    subprocess.run(['qemu-img', 'convert', '-O', 'qcow2', raw, disk], check=True)
    raw.unlink()
    serial = run / 'serial.log'
    output = (run / 'boot.log').open('wb')
    # The software TPM logs its commands (tpm.log): evidence when a boot was not measured.
    env = dict(os.environ, WL_INSTANCE_DISK_BOOT='1', WL_INSTANCE_CONSOLE='1',
               WL_VM_SECONDS='420', WL_SECUREBOOT_TPM_LOG_LEVEL='20')
    process = subprocess.Popen(['sh', str(ROOT / 'image/secureboot/boot.sh'),
                                'way-release-quote', str(disk), str(serial)],
                               stdin=subprocess.PIPE, stdout=output,
                               stderr=subprocess.STDOUT, env=env)
    try:
        deadline = time.monotonic() + 240
        while time.monotonic() < deadline:
            text = serial.read_text(errors='replace').replace('\r', '') if serial.exists() else ''
            if 'WAY-RELEASE-EVENTLOG-END' in text and re.search(r'WAY-RELEASE-PCRS [0-9a-f]{512}', text):
                break
            # Not a verdict on the release: a boot the firmware did not measure is named.
            message = refusal('way-release quote', 'enrolling', text, f'{serial}, {run}/tpm.log')
            if message:
                raise RuntimeError(message)
            if process.poll() is not None:
                raise RuntimeError('guest exited before measurement; see ' + str(serial))
            time.sleep(.1)
        else:
            raise RuntimeError('timed out waiting for guest boot PCRs')
        match = re.search(r'WAY-RELEASE-PCRS ([0-9a-f]{512})', text)
        assert match is not None
        raw_pcr = bytes.fromhex(match[1])
        replayed = replay(text, raw_pcr, SCRATCH / 'quote.signed.efi')
        altered_uki = run / 'altered.efi'
        uki_bytes = bytearray((SCRATCH / 'quote.signed.efi').read_bytes())
        uki_pe = pefile.PE(data=bytes(uki_bytes))
        linux = next(section for section in uki_pe.sections
                     if section.Name.rstrip(b'\0') == b'.linux')
        uki_bytes[linux.PointerToRawData + 512] ^= 1
        altered_uki.write_bytes(uki_bytes)
        try:
            replay(text, raw_pcr, altered_uki)
        except ValueError:
            pass
        else:
            raise RuntimeError('PCR replay accepted another signed image')
        pcr_file = run / 'trusted-pcrs.bin'
        pcr_file.write_bytes(raw_pcr)
        assert replayed == raw_pcr
        enrol = run / 'boot.enrolment'
        report = run / 'enrolment.json'
        subprocess.run(['python3', str(ROOT / 'tools/release/release.py'), 'enrol',
                        str(SCRATCH / 'release'), str(SCRATCH / 'quote.signed.efi'),
                        str(pcr_file), str(enrol), str(report), '--work', str(run),
                        '--event-log', str(serial)], check=True)
        pin = enrol.read_text().splitlines()[1]
        assert process.stdin is not None
        process.stdin.write((pin + '\n').encode())
        process.stdin.flush()
        if process.wait(timeout=160) != 0:
            raise RuntimeError('guest failed after enrolment; see ' + str(serial))
        text = serial.read_text(errors='replace').replace('\r', '')
        if 'WAY-TEST exit=0' not in text or 'WAY-RELEASE PASS clean boot enrolled-quoted' not in text:
            raise RuntimeError('enrolled quote failed; see ' + str(serial))
        # The guest's init hands its kernel log over at the end: whole, and no splat in it.
        subprocess.run(['sh', str(ROOT / 'tools/judge-boot.sh'), '--name', 'release-quote',
                        '--console', str(serial), '--printed', '--measured',
                        '--scope', 'guest:signed', '--scope', 'probe:release-quote'], check=True)
        subprocess.run(['python3', str(ROOT / 'tools/release/ship-enrolment.py'),
                        str(medium), str(enrol), str(shipped), str(run)], check=True)
        print('way-release quote: PASS (event-log replay, offline enrolment, enrolled-quoted guest)', run)
    finally:
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=10)
        output.close()
        disk.unlink(missing_ok=True)
        shipped.unlink(missing_ok=True)


if __name__ == '__main__':
    main()
