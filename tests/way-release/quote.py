#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Approve a known-good QEMU boot measurement before the guest checks its quote."""
import base64
import hashlib
import os
from pathlib import Path
import re
import secrets
import struct
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
SCRATCH = Path(os.environ['WL_SECUREBOOT_SCRATCH'])
sys.path.insert(0, str(ROOT / 'image/secureboot'))
from disk import copy_in  # noqa: E402


def replay(text, actual):
    encoded = text.split('WAY-RELEASE-EVENTLOG-BEGIN\n', 1)[1].split('WAY-RELEASE-EVENTLOG-END', 1)[0]
    data = base64.b64decode(encoded, validate=False)
    size = struct.unpack_from('<I', data, 28)[0]
    spec = data[32:32+size]
    if not spec.startswith(b'Spec ID Event03'):
        raise ValueError('firmware event log lacks Event03 specification')
    count = struct.unpack_from('<I', spec, 24)[0]
    sizes = dict(struct.unpack_from('<HH', spec, 28+i*4) for i in range(count))
    pcrs = {i: bytes(32) for i in range(24)}
    offset = 32 + size
    while offset < len(data):
        pcr, kind, count = struct.unpack_from('<III', data, offset)
        offset += 12
        digests = {}
        for _ in range(count):
            alg = struct.unpack_from('<H', data, offset)[0]
            offset += 2
            length = sizes[alg]
            digests[alg] = data[offset:offset+length]
            offset += length
        length = struct.unpack_from('<I', data, offset)[0]
        offset += 4 + length
        if pcr >= 24 or offset > len(data):
            raise ValueError('invalid firmware event log')
        if kind != 3 and 0xb in digests:
            pcrs[pcr] = hashlib.sha256(pcrs[pcr] + digests[0xb]).digest()
    order = (0, 2, 4, 7, 8, 9, 11, 12)
    for index, pcr in enumerate(order):
        if pcrs[pcr] != actual[index*32:(index+1)*32]:
            raise ValueError(f'firmware log did not reproduce PCR {pcr}')
    if not all(pcrs[i] != bytes(32) for i in (0, 4, 7, 11)):
        raise ValueError('required boot PCR remains empty')


def main():
    run = SCRATCH / ('quote-run-' + secrets.token_hex(4))
    run.mkdir(mode=0o700)
    raw = run / 'disk.raw'
    disk = run / 'disk.qcow2'
    medium = Path(os.environ['WL_SECUREBOOT_OUT']) / 'way-release.qcow2'
    subprocess.run(['qemu-img', 'convert', '-O', 'raw', medium, raw], check=True)
    copy_in(raw, SCRATCH / 'quote.signed.efi', '/EFI/Linux/way.efi')
    subprocess.run(['qemu-img', 'convert', '-O', 'qcow2', raw, disk], check=True)
    raw.unlink()
    serial = run / 'serial.log'
    output = (run / 'boot.log').open('wb')
    env = dict(os.environ, WL_INSTANCE_DISK_BOOT='1', WL_INSTANCE_CONSOLE='1',
               WL_VM_SECONDS='240')
    process = subprocess.Popen(['sh', str(ROOT / 'image/secureboot/boot.sh'),
                                'way-release-quote', str(disk), str(serial)],
                               stdin=subprocess.PIPE, stdout=output,
                               stderr=subprocess.STDOUT, env=env)
    try:
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            text = serial.read_text(errors='replace').replace('\r', '') if serial.exists() else ''
            if 'WAY-RELEASE-EVENTLOG-END' in text and re.search(r'WAY-RELEASE-PCRS [0-9a-f]{512}', text):
                break
            if process.poll() is not None:
                raise RuntimeError('guest exited before measurement; see ' + str(serial))
            time.sleep(.1)
        else:
            raise RuntimeError('timed out waiting for guest boot PCRs')
        raw_pcr = bytes.fromhex(re.search(r'WAY-RELEASE-PCRS ([0-9a-f]{512})', text)[1])
        replay(text, raw_pcr)
        pcr_file = run / 'trusted-pcrs.bin'
        pcr_file.write_bytes(raw_pcr)
        enrol = run / 'boot.enrolment'
        report = run / 'enrolment.json'
        subprocess.run(['python3', str(ROOT / 'tools/release/release.py'), 'enrol',
                        str(SCRATCH / 'release'), str(SCRATCH / 'quote.signed.efi'),
                        str(pcr_file), str(enrol), str(report), '--work', str(run)], check=True)
        pin = enrol.read_text().splitlines()[1]
        process.stdin.write((pin + '\n').encode())
        process.stdin.flush()
        if process.wait(timeout=100) != 0:
            raise RuntimeError('guest failed after enrolment; see ' + str(serial))
        text = serial.read_text(errors='replace').replace('\r', '')
        if 'WAY-TEST exit=0' not in text or 'WAY-RELEASE PASS clean boot enrolled-quoted' not in text:
            raise RuntimeError('enrolled quote failed; see ' + str(serial))
        print('way-release quote: PASS (event-log replay, offline enrolment, enrolled-quoted guest)', run)
    finally:
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=10)
        output.close()
        disk.unlink(missing_ok=True)


if __name__ == '__main__':
    main()
