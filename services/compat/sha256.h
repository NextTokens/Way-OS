/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Shared from tests/way-audit/verify/sha256.h at outer commit 386578c. */
/*
 * SHA-256 for the audit chain's verifier. Written out here so that the
 * verifier checks the kernel's arithmetic with code that is not the kernel's
 * and needs no library.
 */
#ifndef WA_SHA256_H
#define WA_SHA256_H

#include <stddef.h>
#include <stdint.h>

#define WA_HASH_SIZE 32

struct wa_sha256 {
	uint32_t state[8];
	uint64_t length;	/* bytes taken so far */
	uint8_t block[64];
};

void wa_sha256_init(struct wa_sha256 *ctx);
void wa_sha256_update(struct wa_sha256 *ctx, const void *data, size_t len);
void wa_sha256_final(struct wa_sha256 *ctx, uint8_t out[WA_HASH_SIZE]);

/* SHA-256 of @a followed by @b. */
void wa_sha256_pair(const void *a, size_t a_len, const void *b, size_t b_len,
		    uint8_t out[WA_HASH_SIZE]);

#endif /* WA_SHA256_H */
