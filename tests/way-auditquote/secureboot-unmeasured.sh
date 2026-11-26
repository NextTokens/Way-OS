#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Negative control for the measured-boot guard, in a QEMU guest only. In a first Secure Boot
# boot the software TPM's answer to one of the firmware's commands is withheld (tpmproxy.py),
# while the emulator stays alive: what a TPM whose command takes too long looks like to the
# firmware. The firmware gives up on its TPM and stops measuring, with the same observable
# signature as the boot of 2026-11-17 (what the firmware waited for that day is not known). The boot
# must be refused as not measured, by the test's own check and by enrol-boot, with the kernel
# stub's warning on the console; nothing may be pinned. The answer is handed over as soon as
# the firmware has moved on (the console grows), so that the kernel finds a working TPM.
# Heavy: run under the lane lock, alone.
#   WAY_AUDITQUOTE_STALL_COMMAND  TPM2 command code whose answer is withheld (default 0x182,
#                                 PCR_Extend: a failed extension turns the firmware's
#                                 measurement service off; a failed query does not)
#   WAY_AUDITQUOTE_STALL_AFTER    seconds after QEMU connects before that command is chosen (default 1)
#   WAY_AUDITQUOTE_STALL_SECONDS  the longest the answer is withheld (default 400)
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
WAY_AUDITQUOTE_CONTROL=unmeasured exec sh "$WL/tests/way-auditquote/secureboot.sh"
