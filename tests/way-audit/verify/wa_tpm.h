/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Asking the TPM itself what a register holds, with a command written to
 * the TPM device, so that the answer is the TPM's and not the kernel's.
 */
#ifndef WA_TPM_H
#define WA_TPM_H

#include <stdint.h>

/* The SHA-256 bank of register @pcr. 0, or -1 with errno (ENODEV: no TPM). */
int wa_tpm_pcr_read(unsigned int pcr, uint8_t value[32]);

/*
 * Extend the SHA-256 bank of register @pcr with @digest, as any program with
 * access to the TPM device can. For the tests: it is what breaks the anchor.
 */
int wa_tpm_pcr_extend(unsigned int pcr, const uint8_t digest[32]);

#endif /* WA_TPM_H */
