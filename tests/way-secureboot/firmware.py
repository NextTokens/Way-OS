# SPDX-License-Identifier: GPL-3.0-or-later
"""The firmware's console lines the Secure Boot tests match, in one place.

EXPECTED, NOT YET SEEN IN A GUEST: OVMF's wording when it refuses or starts one of the preview's
boot entries (way.efi, then way-previous.efi, from the variable store's own entries; docs/
interfaces/way-secureboot.md) is taken from OVMF's sources, not from a boot of this image. The
first guest run of the preview stack settles it; correct it here, not in each test.

The entry NUMBER (Boot0000, Boot0001, ...) is never matched: which number a slot has is the
variable store's business. A line is tied to a slot by the slot's file name on that same line
(in the entry's description or its device path), and way.efi never matches way-previous.efi.
Used by tests/way-secureboot/refusals.py, tests/way-release/run.py and tests/way-recovery/walk.py.
"""
import re

ENTRY = r'Boot[0-9A-Fa-f]{4}\b'
# The firmware (or, past it, systemd-boot) refusing an image Secure Boot does not allow.
REFUSAL = (r'(?i)(failed to load ' + ENTRY + r'[^\n]*(access denied|security violation)|'
           r'error loading [^\n]*way(-previous)?\.efi[^\n]*(access denied|security violation)|'
           r'security violation|prohibited by secure boot policy)')
# Any refusal of a UKI slot, the first sign a boot will not reach a kernel.
UKI_REFUSED = r'(?i)error loading [^\n]*way(-previous)?\.efi|security violation|prohibited by secure boot policy'


def _slot(slot):
    return r'(?<![\w-])' + re.escape(slot) + r'\b'


def refused(text, slot):
    """The firmware said it failed to load the boot entry of `slot` (any entry number)."""
    return re.search(r'(?im)^[^\n]*failed to load ' + ENTRY + r'[^\n]*' + _slot(slot), text) is not None


def started(text, slot=None):
    """The firmware said it started a boot entry, the one of `slot` when given."""
    tail = r'[^\n]*' + _slot(slot) if slot else ''
    return re.search(r'(?im)^[^\n]*BdsDxe: starting ' + ENTRY + tail, text) is not None


def selftest():
    current = 'BdsDxe: failed to load Boot0001 "way.efi" from HD(15,GPT,x)/\\EFI\\Linux\\way.efi: Access Denied'
    previous = 'BdsDxe: starting Boot0000 "file way-previous.efi" from HD(15,GPT,x)/\\EFI\\Linux\\way-previous.efi'
    assert refused(current, 'way.efi') and not refused(current, 'way-previous.efi')
    assert refused(current.replace('Boot0001', 'Boot0000'), 'way.efi')
    assert started(previous, 'way-previous.efi') and not started(previous, 'way.efi')
    assert started(previous) and not started(current)
    assert re.search(REFUSAL, current) and not re.search(REFUSAL, previous)


if __name__ == '__main__':
    selftest()
    print('firmware wording self-test: PASS')
