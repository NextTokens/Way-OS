# SPDX-License-Identifier: GPL-3.0-or-later
"""Outside judge's part of the measured-boot guard (the guest's part is measured.sh)."""

STUB_WARNING = 'EFI stub: WARNING: Failed to measure'
GUEST_LINE = 'WAY-BOOT-UNMEASURED'


def unmeasured(text):
    """The console lines that show a boot the firmware did not measure; empty when none.

    Two independent signs: the kernel stub's own warning that the firmware refused its
    measurement, and the guest check's line before it would have pinned the boot.
    """
    found = []
    for line in text.replace('\r', '').splitlines():
        # The stub prints after the loader's screen codes, on the same console line.
        for sign in (STUB_WARNING, GUEST_LINE):
            if sign in line and (sign == STUB_WARNING or line.startswith(sign)):
                found.append(line[line.index(sign):].strip())
    return found


def refusal(suite, boot, text, evidence):
    """One message for every suite: the environment failed, not the product's verdict."""
    lines = unmeasured(text)
    if not lines:
        return None
    return (f'{suite}: {boot} boot was NOT MEASURED by the firmware; nothing it pinned or '
            f'enrolled is judged (the firmware or its TPM stalled; re-run once). '
            f'Console: {" | ".join(lines)}. Evidence: {evidence}')
