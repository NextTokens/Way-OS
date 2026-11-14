/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Guest-only forged journal replay with real TPM PCR extends and fresh quotes. */
#include <openssl/sha.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "wa_tpm.h"

extern int al_ak_public(uint8_t out[256]);
extern int al_quote(const uint8_t nonce[32], uint32_t mask, uint8_t attest[160],
                    uint16_t *len, uint8_t sig[256]);

static uint32_t get32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 |
           (uint32_t)p[3] << 24;
}
static uint64_t get64(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) v = v << 8 | p[i];
    return v;
}
static void put32(uint8_t *p, uint32_t v)
{
    for (int i = 0; i < 4; i++) { p[i] = v; v >>= 8; }
}
static void put16(uint8_t *p, uint16_t v)
{
    p[0] = v; p[1] = v >> 8;
}
static void chain(uint8_t out[32], const void *a, size_t an, const void *b, size_t bn)
{
    SHA256_CTX ctx;
    SHA256_Init(&ctx);
    SHA256_Update(&ctx, a, an);
    SHA256_Update(&ctx, b, bn);
    SHA256_Final(out, &ctx);
}
static int fail(const char *why)
{
    fprintf(stderr, "WAY-AUDITQUOTE FAILED Secure Boot replay: %s\n", why);
    return 1;
}

int main(int argc, char **argv)
{
    if (argc != 2) return fail("journal path required");
    FILE *file = fopen(argv[1], "r+b");
    if (!file || fseek(file, 0, SEEK_END)) return fail("open journal");
    long size = ftell(file);
    if (size <= 0 || size % 512 || size > 16 * 1024 * 1024 || fseek(file, 0, SEEK_SET))
        return fail("invalid journal size");
    uint8_t *raw = malloc((size_t)size);
    uint8_t *hashes = calloc((size_t)size / 512 + 1, 32);
    if (!raw || !hashes || fread(raw, 1, (size_t)size, file) != (size_t)size)
        return fail("read journal");
    uint8_t head[32] = {0}, pcr[32] = {0}, tip[32] = {0}, key[256] = {0};
    uint32_t mask = 0;
    int changed = 0, quoted = 0;
    for (size_t i = 0; i < (size_t)size / 512; i++) {
        uint8_t *frame = raw + i * 512;
        uint32_t kind = get32(frame + 8), len = get32(frame + 12);
        if (memcmp(frame, "WAYLOG01", 8) || len > 424) return fail("invalid frame");
        uint8_t *data = frame + 56;
        if (kind == 1) {
            uint64_t seq = get64(data + 8);
            uint32_t record_kind = get32(data + 4);
            if (len != 352 || seq == 0 || seq > (uint64_t)size / 512)
                return fail("invalid record");
            if (record_kind == 256 && !changed) {
                for (size_t j = 80; j + 13 <= 320; j++) {
                    if (!memcmp(data + j, "secure-source", 13)) {
                        memcpy(data + j, "secure-forged", 13);
                        changed = 1;
                        break;
                    }
                }
            }
            if (record_kind == 2) {
                uint8_t *anchor = data + 80;
                uint64_t target = get64(anchor);
                if (!target || target >= seq) return fail("invalid anchor target");
                memcpy(anchor + 24, pcr, 32);
                if (wa_tpm_pcr_extend(13, hashes + target * 32) < 0)
                    return fail("TPM replay extend");
                chain(pcr, pcr, 32, hashes + target * 32, 32);
                memcpy(anchor + 56, pcr, 32);
            }
            chain(head, head, 32, data, 320);
            memcpy(data + 320, head, 32);
            memcpy(hashes + seq * 32, head, 32);
        } else if (kind == 3) {
            uint64_t seq = get64(data + 40);
            if (len != 232 || seq > (uint64_t)size / 512) return fail("invalid checkpoint");
            memcpy(data + 96, hashes + seq * 32, 32);
            memcpy(data + 160, pcr, 32);
            if (get32(data + 224) == 0) memcpy(data + 192, pcr, 32);
        } else if (kind == 5) {
            if (len != 256) return fail("invalid key");
            memcpy(key, data, 256);
        } else if (kind == 6) {
            mask = get32(data);
            if (len != 4 + (uint32_t)__builtin_popcount(mask) * 32 ||
                mask == 1u << 13 || !(mask & (1u << 13)))
                return fail("source quote lacked Secure Boot PCRs");
            size_t off = 4;
            for (unsigned p = 0; p < 24; p++) {
                if (!(mask & (1u << p))) continue;
                if (p == 13) memcpy(data + off, pcr, 32);
                else if (wa_tpm_pcr_read(p, data + off) < 0) return fail("read boot PCR");
                off += 32;
            }
        } else if (kind == 7) {
            uint8_t nonce[32], public[256], attest[160], sig[256];
            uint16_t attest_len = 0;
            chain(nonce, "WAYQUOTE01", 10, tip, 32);
            if (al_ak_public(public) < 0 || memcmp(public, key, 256) ||
                al_quote(nonce, mask, attest, &attest_len, sig) < 0 || attest_len > 160)
                return fail("fresh TPM quote");
            len = 6 + attest_len + 256;
            if (len > 424) return fail("oversized quote");
            memset(data, 0, 424);
            put32(data, mask);
            put16(data + 4, attest_len);
            memcpy(data + 6, attest, attest_len);
            memcpy(data + 6 + attest_len, sig, 256);
            quoted++;
        } else if (kind != 4) return fail("unexpected frame type");
        put32(frame + 12, len);
        memcpy(frame + 24, tip, 32);
        memset(data + len, 0, 424 - len);
        SHA256(frame, 480, tip);
        memcpy(frame + 480, tip, 32);
    }
    if (!changed || !quoted) return fail("source event or quote absent");
    if (fseek(file, 0, SEEK_SET) || fwrite(raw, 1, (size_t)size, file) != (size_t)size ||
        fflush(file) || fsync(fileno(file))) return fail("write forged journal");
    fclose(file);
    free(raw);
    free(hashes);
    printf("WAY-AUDITQUOTE replayed forged event with %d new Secure Boot quotes\n", quoted);
    return 0;
}
