#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Negative control for the measured-boot guard, in a QEMU guest only: the software TPM of a
# first Secure Boot boot is stopped while the firmware runs, as host load did on 2026-11-17.
# The boot must be refused as not measured, by the test's own check and by enrol-boot; nothing
# may be pinned. The TPM is continued as soon as the firmware gives up on it (the console
# grows), so that the kernel finds a working TPM, as it did that day. Heavy: run under the
# lane lock, alone.
#   WAY_AUDITQUOTE_STALL_AFTER    seconds after QEMU starts before the TPM is stopped (default 1)
#   WAY_AUDITQUOTE_STALL_SECONDS  the longest it stays stopped (default 300)
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
WAY_AUDITQUOTE_CONTROL=unmeasured exec sh "$WL/tests/way-auditquote/secureboot.sh"
