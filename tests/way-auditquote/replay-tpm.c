/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Guest-only TPM commands for the cross-boot replay fixture. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "wa_tpm.h"

extern int al_ak_public(uint8_t out[256]);
extern int al_quote(const uint8_t nonce[32], uint32_t mask, uint8_t attest[160],
                    uint16_t *len, uint8_t sig[256]);

static int digest(const char *hex, uint8_t out[32])
{
    if (strlen(hex) != 64) return -1;
    for (unsigned i = 0; i < 32; i++) {
        unsigned value;
        if (sscanf(hex + i * 2, "%2x", &value) != 1) return -1;
        out[i] = value;
    }
    return 0;
}

static int write_all(const void *bytes, size_t len)
{
    const uint8_t *p = bytes;
    while (len) {
        ssize_t n = write(STDOUT_FILENO, p, len);
        if (n <= 0) return -1;
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

int main(int argc, char **argv)
{
    uint8_t value[32];
    if (argc != 3 || digest(argv[2], value)) return 2;
    if (!strcmp(argv[1], "extend"))
        return wa_tpm_pcr_extend(13, value) < 0 ? 1 : 0;
    if (!strcmp(argv[1], "quote")) {
        uint8_t pub[256], attest[160], sig[256];
        uint16_t len = 0;
        if (al_ak_public(pub) < 0 ||
            al_quote(value, 1u << 13, attest, &len, sig) < 0 || len > sizeof attest)
            return 1;
        uint8_t size[2] = {len, len >> 8};
        return write_all(pub, sizeof pub) || write_all(size, sizeof size) ||
            write_all(attest, len) || write_all(sig, sizeof sig);
    }
    return 2;
}
