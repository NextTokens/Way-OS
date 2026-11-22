/* SPDX-License-Identifier: GPL-3.0-or-later */
/* TPM2 wire commands and RSA verification. The TPM descriptor is guest-only. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <dirent.h>
#include <openssl/bn.h>
#include <openssl/objects.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>

static int tpm_fd = -1;
static uint32_t ak_handle;
static uint8_t ak_modulus[256];
static time_t ak_retry_after;
static int ak_last_error = -EIO;

int al_ak_cached(void) { return tpm_fd >= 0 && ak_handle != 0; }

static void u16(uint8_t *p, unsigned v) { p[0] = v >> 8; p[1] = v; }
static void u32(uint8_t *p, uint32_t v) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v; }
static unsigned g16(const uint8_t *p) { return (unsigned)p[0] << 8 | p[1]; }
static uint32_t g32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
/* The bits set in the low 24 bits of a selection mask, counted here: the compiler's popcount
 * built-in becomes a call into a support library on a processor without the instruction, and a
 * dynamically linked program would take that function from the Rust runtime instead of from
 * the compiler that compiled this file. */
static unsigned bits24(uint32_t mask)
{
    unsigned count = 0;
    for (unsigned bit = 0; bit < 24; bit++)
        count += (mask >> bit) & 1u;
    return count;
}

static int command(uint8_t *cmd, size_t len, uint8_t *rsp, size_t cap)
{
    u32(cmd + 2, len);
    ssize_t n = write(tpm_fd, cmd, len);
    if (n < 0) {
        int error = errno;
        fprintf(stderr, "way-auditlog: TPM command 0x%08x write failed: %d\n",
                g32(cmd + 6), error);
        return -error;
    }
    if ((size_t)n != len) return -EIO;
    n = read(tpm_fd, rsp, cap);
    if (n < 0) {
        int error = errno;
        fprintf(stderr, "way-auditlog: TPM command 0x%08x read failed: %d\n",
                g32(cmd + 6), error);
        return -error;
    }
    if (n < 10 || g32(rsp + 2) != (uint32_t)n) return -EPROTO;
    uint32_t code = g32(rsp + 6);
    if (code) {
        fprintf(stderr, "way-auditlog: TPM command 0x%08x returned 0x%08x\n",
                g32(cmd + 6), code);
        /* TPM_RC_YIELDED, TPM_RC_TESTING, TPM_RC_RETRY. */
        return code == 0x908 || code == 0x90a || code == 0x922 ? -EAGAIN : -EIO;
    }
    return (int)n;
}

/* Deterministic endorsement primary: same public key for the same TPM seed. */
int al_ak_public(uint8_t out[256])
{
    if (al_ak_cached()) { memcpy(out, ak_modulus, 256); return 0; }
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now)) return -errno;
    if (now.tv_sec < ak_retry_after) return ak_last_error;
    tpm_fd = open("/dev/tpmrm0", O_RDWR | O_CLOEXEC);
    if (tpm_fd < 0) {
        ak_last_error = -errno;
        ak_retry_after = ak_last_error == -EAGAIN ? 0 : now.tv_sec + 30;
        return ak_last_error;
    }
    uint8_t c[128] = {0}, r[1024];
    size_t p = 0;
    u16(c + p, 0x8002); p += 2; p += 4;
    u32(c + p, 0x131); p += 4; /* CreatePrimary */
    u32(c + p, 0x4000000b); p += 4; /* endorsement hierarchy */
    u32(c + p, 9); p += 4;
    u32(c + p, 0x40000009); p += 4; /* password session */
    p += 5;
    u16(c + p, 4); p += 2; p += 4; /* empty sensitive create */
    u16(c + p, 24); p += 2;
    u16(c + p, 1); p += 2; /* RSA */
    u16(c + p, 0x000b); p += 2; /* SHA-256 name */
    u32(c + p, 0x00050072); p += 4; /* fixed, restricted signing */
    p += 2; /* empty policy */
    u16(c + p, 0x0010); p += 2; /* null symmetric */
    u16(c + p, 0x0014); p += 2; /* RSASSA */
    u16(c + p, 0x000b); p += 2; /* SHA-256 scheme */
    u16(c + p, 2048); p += 2;
    p += 4; /* default exponent */
    p += 2; /* empty unique */
    p += 2; /* empty outsideInfo */
    p += 4; /* empty creationPCR list */
    int n = command(c, p, r, sizeof r);
    if (n < 0) goto fail;
    if (n < 20) { n = -EPROTO; goto fail; }
    ak_handle = g32(r + 10);
    size_t start = 18, public_size = g16(r + start);
    if (start + 2 + public_size > (size_t)n || public_size < 278) { n = -EPROTO; goto fail; }
    const uint8_t *pub = r + start + 2;
    if (g16(pub) != 1 || g16(pub + 2) != 0x000b ||
        g32(pub + 4) != 0x00050072 || g16(pub + 8) != 0 ||
        g16(pub + 10) != 0x0010 || g16(pub + 12) != 0x0014 ||
        g16(pub + 14) != 0x000b || g16(pub + 16) != 2048 ||
        g32(pub + 18) != 0 || g16(pub + 22) != 256 ||
        public_size != 280) { n = -EPROTO; goto fail; }
    memcpy(ak_modulus, pub + 24, 256);
    memcpy(out, ak_modulus, 256);
    ak_retry_after = 0;
    return 0;
fail:
    close(tpm_fd); tpm_fd = -1;
    ak_handle = 0;
    ak_last_error = n;
    ak_retry_after = n == -EAGAIN ? 0 : now.tv_sec + 30;
    return n;
}

int al_quote(const uint8_t nonce[32], uint32_t mask, uint8_t attest[160],
             uint16_t *attest_len, uint8_t sig[256])
{
    uint8_t pub[256];
    int rc = al_ak_public(pub);
    if (rc) return rc;
    uint8_t c[128] = {0}, r[512];
    size_t p = 0;
    u16(c + p, 0x8002); p += 2; p += 4;
    u32(c + p, 0x158); p += 4; /* Quote */
    u32(c + p, ak_handle); p += 4;
    u32(c + p, 9); p += 4;
    u32(c + p, 0x40000009); p += 4; p += 5;
    u16(c + p, 32); p += 2;
    memcpy(c + p, nonce, 32); p += 32;
    u16(c + p, 0x14); p += 2; u16(c + p, 0xb); p += 2;
    u32(c + p, 1); p += 4; u16(c + p, 0xb); p += 2;
    c[p++] = 3; c[p++] = mask; c[p++] = mask >> 8; c[p++] = mask >> 16;
    int n = command(c, p, r, sizeof r);
    if (n < 0) return n;
    if (n < 20) return -EPROTO;
    size_t params_end = 14 + g32(r + 10);
    size_t size = g16(r + 14), off = 16 + size;
    if (size > 160 || off + 6 + 256 > (size_t)n ||
        g16(r + off) != 0x14 || g16(r + off + 2) != 0xb ||
        g16(r + off + 4) != 256 || off + 262 != params_end)
        return -EPROTO;
    memcpy(attest, r + 16, size);
    *attest_len = size;
    memcpy(sig, r + off + 6, 256);
    return 0;
}

int al_verify_quote(const uint8_t pub[256], const uint8_t *attest, uint16_t len,
                    const uint8_t sig[256], const uint8_t nonce[32], uint32_t mask,
                    const uint8_t *pcrs, unsigned count)
{
    if (len < 75 || len > 160 || count == 0 || count > 24 ||
        bits24(mask) != count || mask >> 24)
        return -EINVAL;
    BIGNUM *n = BN_bin2bn(pub, 256, NULL), *e = BN_new();
    RSA *rsa = RSA_new();
    if (!n || !e || !rsa || !BN_set_word(e, 65537) || !RSA_set0_key(rsa, n, e, NULL)) {
        BN_free(n); BN_free(e); RSA_free(rsa); return -ENOMEM;
    }
    /* RSA_set0_key owns n and e on success. */
    uint8_t digest[32]; SHA256(attest, len, digest);
    int signed_ok = RSA_verify(NID_sha256, digest, 32, sig, 256, rsa);
    RSA_free(rsa);
    if (!signed_ok || g32(attest) != 0xff544347 || g16(attest + 4) != 0x8018)
        return -EBADMSG;
    size_t p = 6, signer = g16(attest + p); p += 2;
    if (p + signer + 2 > len) return -EBADMSG;
    p += signer;
    unsigned extra = g16(attest + p); p += 2;
    if (extra != 32 || p + extra + 17 + 8 + 4 + 2 + 4 + 2 + 32 != len ||
        memcmp(attest + p, nonce, 32)) return -EBADMSG;
    p += extra + 17 + 8;
    if (g32(attest + p) != 1 || g16(attest + p + 4) != 0xb || attest[p + 6] != 3 ||
        attest[p + 7] != (uint8_t)mask || attest[p + 8] != (uint8_t)(mask >> 8) ||
        attest[p + 9] != (uint8_t)(mask >> 16) || g16(attest + p + 10) != 32)
        return -EBADMSG;
    SHA256(pcrs, count * 32, digest);
    return memcmp(attest + p + 12, digest, 32) ? -EBADMSG : 0;
}

int al_secure_boot(void)
{
    DIR *d = opendir("/sys/firmware/efi/efivars");
    if (!d) return access("/sys/firmware/efi", F_OK) ? 0 : -ENODEV;
    struct dirent *ent;
    int enabled = -ENODEV;
    while ((ent = readdir(d))) {
        if (strncmp(ent->d_name, "SecureBoot-", 11)) continue;
        char path[512];
        int n = snprintf(path, sizeof path, "/sys/firmware/efi/efivars/%s", ent->d_name);
        if (n < 0 || (size_t)n >= sizeof path) { enabled = -ENAMETOOLONG; break; }
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            uint8_t value[5];
            ssize_t count = read(fd, value, 5);
            enabled = count == 5 && value[4] <= 1 ? value[4] : -EPROTO;
            close(fd);
        } else enabled = -errno;
        break;
    }
    closedir(d);
    return enabled;
}
