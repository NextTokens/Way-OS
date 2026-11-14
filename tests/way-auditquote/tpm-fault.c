/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Guest-only TPM fault injector. Never included in the installed service. */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "../way-audit/verify/wa_tpm.h"

static void put16(uint8_t *p, uint16_t v) { p[0] = v >> 8; p[1] = v; }
static void put32(uint8_t *p, uint32_t v) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v; }
static uint32_t get32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}
static int command(uint32_t code, uint32_t arg, int state) {
    uint8_t cmd[32] = {0}, rsp[64];
    size_t n = 27;
    put16(cmd, 0x8002);
    put32(cmd + 6, code);
    put32(cmd + 10, 0x4000000c); /* platform hierarchy, empty auth */
    put32(cmd + 14, 9);
    put32(cmd + 18, 0x40000009);
    if (state >= 0) {
        put32(cmd + 27, arg);
        cmd[31] = (uint8_t)state;
        n = 32;
    }
    put32(cmd + 2, n);
    int fd = open("/dev/tpmrm0", O_RDWR | O_CLOEXEC);
    if (fd < 0) { perror("open TPM"); return 1; }
    int ok = write(fd, cmd, n) == (ssize_t)n;
    ssize_t got = ok ? read(fd, rsp, sizeof rsp) : -1;
    close(fd);
    if (got < 10 || get32(rsp + 6)) {
        fprintf(stderr, "TPM fault command 0x%x failed: rc=0x%x errno=%d\n",
                code, got >= 10 ? get32(rsp + 6) : 0, errno);
        return 1;
    }
    return 0;
}
static int shutdown_tpm(void) {
    uint8_t cmd[12] = {0}, rsp[64];
    put16(cmd, 0x8001);
    put32(cmd + 2, sizeof cmd);
    put32(cmd + 6, 0x145); /* TPM2_Shutdown(CLEAR) */
    int fd = open("/dev/tpmrm0", O_RDWR | O_CLOEXEC);
    if (fd < 0) { perror("open TPM"); return 1; }
    int ok = write(fd, cmd, sizeof cmd) == sizeof cmd;
    ssize_t got = ok ? read(fd, rsp, sizeof rsp) : -1;
    close(fd);
    if (got < 10 || get32(rsp + 6)) {
        fprintf(stderr, "TPM shutdown failed: rc=0x%x errno=%d\n",
                got >= 10 ? get32(rsp + 6) : 0, errno);
        return 1;
    }
    return 0;
}
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    if (!strcmp(argv[1], "extend13")) {
        uint8_t digest[32] = {1};
        if (wa_tpm_pcr_extend(13, digest) < 0) { perror("PCR13 extend"); return 1; }
        return 0;
    }
    if (!strcmp(argv[1], "change-eps")) return command(0x124, 0, -1);
    if (!strcmp(argv[1], "disable-endorsement")) return command(0x121, 0x4000000b, 0);
    if (!strcmp(argv[1], "shutdown")) return shutdown_tpm();
    return 2;
}
