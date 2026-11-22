#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Outside judge: authenticated guest probes, then actual firmware refusals."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import struct
import shutil
import subprocess
import sys
import time
sys.path.append(str(Path(__file__).resolve().parents[2] / 'tools'))
import toolroot_path  # noqa: E402,F401  tools/toolroot-bin first in PATH: the tool root's qemu-img

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'image/secureboot'))
sys.path.append(str(ROOT / 'tests/way-auditquote'))  # measured.py: appended, shadows nothing
from disk import copy_in, copy_out
from measured import refusal
from walk import Boot
import firmware  # noqa: E402  (this folder; the wording is expected, not yet seen in a guest)


# No shim or GRUB runs (owner decision 9): the firmware refuses the image itself.
REFUSAL = firmware.REFUSAL


def replay(text):
    encoded = text.split('WAY-EVENTLOG-BEGIN\n', 1)[1].split('WAY-EVENTLOG-END', 1)[0]
    data = base64.b64decode(encoded)
    # The first legacy record describes the algorithms in the Event2 records.
    size = struct.unpack_from('<I', data, 28)[0]
    spec = data[32:32+size]
    assert spec.startswith(b'Spec ID Event03')
    count = struct.unpack_from('<I', spec, 24)[0]
    sizes = dict(struct.unpack_from('<HH', spec, 28+i*4) for i in range(count))
    pcrs = {i: bytes(32) for i in range(24)}
    events = []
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
        offset += 4
        event = data[offset:offset+length]
        offset += length
        assert pcr < 24 and offset <= len(data)
        if kind != 3 and 0xb in digests:  # EV_NO_ACTION does not extend.
            pcrs[pcr] = hashlib.sha256(pcrs[pcr] + digests[0xb]).digest()
        events.append({'pcr': pcr, 'type': hex(kind),
                       'description': event.decode('utf-8', errors='replace').replace('\0', '')[:240]})
    actual = {int(i): bytes.fromhex(v) for i, v in re.findall(r'^WAY-PCR (\d+) ([a-f0-9]{64})$', text, re.M)}
    assert len(actual) == 16
    verified = []
    for pcr in (0, 2, 4, 7, 8, 9, 11, 12):
        assert pcrs[pcr] == actual[pcr], f'event log does not reproduce PCR {pcr}'
        verified.append(pcr)
    # The firmware puts at least a separator in 0 to 7; the kernel's stub measures into 9.
    for pcr in (0, 2, 4, 7, 9, 11, 13):
        assert actual[pcr] != bytes(32), f'PCR {pcr} was not measured/anchored'
    # A loader may measure into PCR 9 too: the stub's own two events (EV_EVENT_TAG) must be there.
    for name in ('LOADED_IMAGE::LoadOptions', 'Linux initrd'):
        assert any(e['pcr'] == 9 and e['type'] == '0x6' and name in e['description'] for e in events), \
            f"event log lacks the kernel stub's {name} measurement"
    assert not any(e['pcr'] == 13 and e['type'] != '0x3' for e in events), 'boot chain conflicts with audit PCR'
    return {'replayed_pcrs': verified, 'pcrs': {str(k): v.hex() for k, v in actual.items()}, 'events': events}


def run():
    scratch = Path(os.environ.get('WL_SECUREBOOT_SCRATCH', ROOT / 'local/tmp/way-secureboot'))
    medium = Path(os.environ.get('WL_SECUREBOOT_OUT', ROOT / 'local/build/way-secureboot')) / 'way-test.qcow2'
    run = scratch / ('r-' + secrets.token_hex(4))
    run.mkdir()
    print(f'way-secureboot refusal evidence: {run}', flush=True)
    raw = run / 'disk.raw'
    subprocess.run([sys.executable, str(ROOT / 'image/reproducible.py'),
                    'convert-raw', str(medium), str(raw)], check=True)
    product = run / 'product.efi'
    copy_out(raw, '/EFI/Linux/way.efi', product)
    results = {}

    def disk_with(uki, name, previous=False):
        copy_in(raw, uki, '/EFI/Linux/way.efi')
        if previous:
            # The firmware falls back to the previous UKI (docs/preview-recovery.md): a refusal
            # case puts its image in both slots, so nothing the firmware may start is valid.
            copy_in(raw, uki, '/EFI/Linux/way-previous.efi')
        target = run / (name + '.qcow2')
        subprocess.run(['qemu-img', 'convert', '-O', 'qcow2', str(raw), str(target)], check=True)
        return target

    disk = disk_with(scratch / 'probes/signed.efi', 'probes')
    boot = Boot(disk, run / 'probe')
    try:
        boot.wait(r'WAY-DONE', timeout=180)
        # Not a verdict on the product: a boot the firmware did not measure is named as such.
        message = refusal('way-secureboot refusals', 'signed probe', boot.text(), str(boot.log))
        if message:
            raise SystemExit(message)
        assert boot.process.wait(timeout=30) == 0
        text = boot.text()
        assert 'WAY-TEST exit=0' in text and 'FAILED' not in text
        assert 'WAY-STORE PASS all cases' in text
        assert 'VERIFIED' in text and 'UNANCHORED' not in text
        assert 'SecureBoot=1 lockdown=none [integrity] confidentiality' in text
        results['measurements'] = replay(text)
        # The guest's init hands its kernel log over at the end: whole, and no splat in it.
        subprocess.run(['sh', str(ROOT / 'tools/judge-boot.sh'), '--name', 'secureboot-probes',
                        '--console', str(boot.log), '--printed', '--measured',
                        '--scope', 'guest:signed', '--scope', 'probe:secureboot-refusals'], check=True)
        results['probes'] = 'PASS'
        print('signed probe: module refusals, full store suite, TPM audit, PCR replay PASS', flush=True)
    finally:
        boot.close()

    # Mutate inside the authenticated PE sections without damaging its layout.
    data = product.read_bytes()
    pe = struct.unpack_from('<I', data, 0x3c)[0]
    count = struct.unpack_from('<H', data, pe+6)[0]
    opt = struct.unpack_from('<H', data, pe+20)[0]
    sections = {}
    for i in range(count):
        section = pe + 24 + opt + 40*i
        name = data[section:section+8].rstrip(b'\0').decode()
        length, start = struct.unpack_from('<II', data, section+16)
        sections[name] = (start, length)
    cases = []
    for section, name in [('.linux', 'altered-kernel'), ('.initrd', 'altered-initrd'), ('.cmdline', 'altered-cmdline')]:
        changed = bytearray(data)
        start, length = sections[section]
        changed[start + min(512, length//2)] ^= 1
        target = run / (name + '.efi')
        target.write_bytes(changed)
        cases.append((name, target))
    rogue = run / 'wrong-key.efi'
    if os.environ.get('WL_INSTANCE_DIST', 'debian') == 'debian':
        # Signed with the rogue test key in the probe guest (tests/way-secureboot/guest-probes.sh).
        shutil.copyfile(scratch / 'probes/wrong-key.efi', rogue)
    else:
        # <earlier-base> the earlier base only (unit B10 removes it): signed here.
        subprocess.run(['sbsign', '--key', str(scratch/'keys/rogue.key'), '--cert', str(scratch/'keys/rogue.crt'),
                        '--output', str(rogue), str(scratch/'uki.unsigned.efi')], check=True)
        # </earlier-base>
    cases += [('wrong-key', rogue), ('unsigned', scratch/'uki.unsigned.efi')]
    for number, (name, uki) in enumerate(cases):
        disk = disk_with(uki, name, previous=True)
        # A short folder per case: the TPM emulator's socket is given to QEMU by its absolute
        # path, which a Unix socket address bounds at 107 bytes (tests/way-secureboot/walk.py).
        boot = Boot(disk, run / f'c{number}')
        try:
            # The firmware's own refusal of a boot entry, or systemd-boot's of a UKI it was
            # asked to load: both come from the firmware's signature check (LoadImage).
            boot.wait(REFUSAL, timeout=60)
            time.sleep(2)
            assert not re.search(r'WAY-BOOT|Linux version|Choose a password|Way setup complete', boot.text())
            results[name] = 'REFUSED'
            boot.shot('refused')
            print(name + ': explicit firmware refusal PASS', flush=True)
        finally:
            boot.close()
    raw.unlink()
    (run/'verdict.json').write_text(json.dumps({'verdict':'PASS', **results}, indent=2)+'\n')
    print('way-secureboot refusal judge: PASS', flush=True)


if __name__ == '__main__':
    run()
