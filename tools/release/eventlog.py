#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify a measured boot event log against a signed release UKI and live PCRs."""
import base64
import hashlib
import struct
import pefile
from virt.peutils.pesign import pe_authenticode_hash


def replay(text, actual, signed_uki):
    encoded = text.split('WAY-RELEASE-EVENTLOG-BEGIN\n', 1)[1].split('WAY-RELEASE-EVENTLOG-END', 1)[0]
    data = base64.b64decode(encoded, validate=False)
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
    uki_loaded = False
    shim_loaded = False
    grub_loaded = False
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
            if 'bootx64.efi'.encode('utf-16le') in image_event:
                shim_loaded = True
            if 'grubx64.efi'.encode('utf-16le') in image_event:
                grub_loaded = True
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
    if not all(pcrs[i] != bytes(32) for i in (0, 4, 7, 11)):
        raise ValueError('required boot PCR remains empty')
    if not (uki_loaded and shim_loaded and grub_loaded):
        raise ValueError('PCR 4 lacks signed UKI, shim or GRUB image measurements')
    for name, section_digests in seen_sections.items():
        if section_digests != measured_sections[name]:
            raise ValueError('PCR 11 does not match UKI section ' + name)
    return b''.join(pcrs[index] for index in order)
