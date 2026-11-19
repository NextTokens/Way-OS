#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify a measured boot event log against a signed release UKI and live PCRs."""
import base64
import hashlib
import struct
import pefile
from virt.peutils.pesign import pe_authenticode_hash


# linux/drivers/firmware/efi/libstub/efistub.h: the kernel stub's EV_EVENT_TAG events in PCR 9.
STUB_EVENTS = {0x8f3b22ed: 'command line', 0x8f3b22ec: 'initrd'}


def replay(text, actual, signed_uki):
    # A firmware that stopped measuring hands the kernel no log (2026-11-17): such a boot is
    # refused in words of its own, before any comparison that would fail for another reason.
    if 'WAY-RELEASE-EVENTLOG-BEGIN\n' not in text or 'WAY-RELEASE-EVENTLOG-END' not in text:
        raise ValueError('boot was not measured: no firmware event log from the guest')
    encoded = text.split('WAY-RELEASE-EVENTLOG-BEGIN\n', 1)[1].split('WAY-RELEASE-EVENTLOG-END', 1)[0]
    try:
        data = base64.b64decode(encoded, validate=False)
    except ValueError:
        raise ValueError('boot was not measured: the firmware event log on the console is damaged') from None
    if len(data) < 32:
        raise ValueError('boot was not measured: empty firmware event log')
    try:
        return replay_log(data, actual, signed_uki)
    except (struct.error, KeyError, IndexError):
        # A record that ends beyond the log, or names a digest the header does not.
        raise ValueError('boot was not measured: the firmware event log is cut short or malformed') from None


def replay_log(data, actual, signed_uki):
    size = struct.unpack_from('<I', data, 28)[0]
    spec = data[32:32+size]
    if not spec.startswith(b'Spec ID Event03'):
        raise ValueError('firmware event log lacks Event03 specification')
    count = struct.unpack_from('<I', spec, 24)[0]
    sizes = dict(struct.unpack_from('<HH', spec, 28+i*4) for i in range(count))
    pcrs = {i: bytes(32) for i in range(24)}
    image = pefile.PE(str(signed_uki))
    uki_authenticode = pe_authenticode_hash(image)
    measured_sections = {}
    for section in image.sections:
        name = section.Name.rstrip(b'\0').decode('ascii')
        if name in ('.linux', '.initrd', '.cmdline', '.osrel', '.uname', '.sbat'):
            value = image.__data__[section.PointerToRawData:
                                   section.PointerToRawData + section.Misc_VirtualSize]
            measured_sections[name] = [
                hashlib.sha256(name.encode('ascii') + b'\0').digest(),
                hashlib.sha256(value).digest()]
    if set(measured_sections) != {'.linux', '.initrd', '.cmdline', '.osrel', '.uname', '.sbat'}:
        raise ValueError('signed UKI lacks measured sections')
    seen_sections: dict[str, list[bytes | None]] = {name: [] for name in measured_sections}
    stub_events = set()
    uki_loaded = False
    distributor_loader = None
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
        if pcr == 4 and kind == 0x80000003:
            image_event = data[offset - length:offset].lower()
            if digests.get(0xb) == uki_authenticode:
                uki_loaded = True
            # Owner decision 9: the firmware starts the UKI itself, or through this project's
            # signed systemd-boot at the removable path; no shim, GRUB or MOK manager runs.
            for name in ('shimx64.efi', 'grubx64.efi', 'mmx64.efi', 'fbx64.efi'):
                if name.encode('utf-16le') in image_event:
                    distributor_loader = name
        if pcr == 9 and kind == 6 and length >= 8:
            stub_events.add(struct.unpack_from('<I', data, offset - length)[0])
        if pcr == 11 and kind == 0xd:
            raw_event = data[offset - length:offset]
            for name in seen_sections:
                if raw_event == name.encode('utf-16le') + b'\0\0':
                    seen_sections[name].append(digests.get(0xb))
        if kind != 3 and 0xb in digests:
            pcrs[pcr] = hashlib.sha256(pcrs[pcr] + digests[0xb]).digest()
    order = (0, 2, 4, 7, 8, 9, 11, 12)
    for index, pcr in enumerate(order):
        if pcrs[pcr] != actual[index*32:(index+1)*32]:
            raise ValueError(f'firmware log did not reproduce PCR {pcr}')
    # The firmware puts at least a separator in 0 to 7; the stub measures into 9; a UKI into 11.
    for pcr in (0, 2, 4, 7, 9, 11):
        if pcrs[pcr] == bytes(32):
            raise ValueError(f'boot was not measured: PCR {pcr} remains empty')
    # A loader may measure the files it reads into PCR 9 as well: a non-empty PCR 9 does not show
    # that the stub's own two measurements, the last before the kernel runs, were accepted.
    for tag, name in STUB_EVENTS.items():
        if tag not in stub_events:
            raise ValueError(f"boot was not measured: firmware log lacks the kernel stub's {name} measurement (PCR 9)")
    if not uki_loaded:
        raise ValueError('PCR 4 lacks the signed UKI image measurement')
    if distributor_loader:
        raise ValueError(f'PCR 4 records a distributor loader: {distributor_loader}')
    for name, section_digests in seen_sections.items():
        if section_digests != measured_sections[name]:
            raise ValueError('PCR 11 does not match UKI section ' + name)
    return b''.join(pcrs[index] for index in order)
