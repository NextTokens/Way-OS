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
        if (got >= 10)
            fprintf(stderr, "TPM fault command 0x%x returned 0x%x\n", code, get32(rsp + 6));
        else
            perror("TPM fault command transport");
        return 1;
    }
    return 0;
}
/* TPM2_Shutdown(CLEAR), or with state TPM2_Shutdown(STATE): the next TPM2_Startup(CLEAR) is then
 * a TPM Restart, which keeps resetCount and increments restartCount (TPM 2.0 Library, Part 1). */
static int shutdown_tpm(int state) {
    uint8_t cmd[12] = {0}, rsp[64];
    put16(cmd, 0x8001);
    put32(cmd + 2, sizeof cmd);
    put32(cmd + 6, 0x145);
    put16(cmd + 10, state ? 0x0001 : 0x0000); /* TPM_SU_STATE or TPM_SU_CLEAR */
    int fd = open("/dev/tpmrm0", O_RDWR | O_CLOEXEC);
    if (fd < 0) { perror("open TPM"); return 1; }
    int ok = write(fd, cmd, sizeof cmd) == sizeof cmd;
    ssize_t got = ok ? read(fd, rsp, sizeof rsp) : -1;
    close(fd);
    if (got < 10 || get32(rsp + 6)) {
        if (got >= 10)
            fprintf(stderr, "TPM shutdown returned 0x%x\n", get32(rsp + 6));
        else
            perror("TPM shutdown transport");
        return 1;
    }
    return 0;
}
static int read_clock(void) {
    uint8_t cmd[10] = {0}, rsp[64];
    put16(cmd, 0x8001);
    put32(cmd + 2, sizeof cmd);
    put32(cmd + 6, 0x181); /* TPM2_ReadClock */
    int fd = open("/dev/tpmrm0", O_RDWR | O_CLOEXEC);
    if (fd < 0) { perror("open TPM"); return 1; }
    int ok = write(fd, cmd, sizeof cmd) == sizeof cmd;
    ssize_t got = ok ? read(fd, rsp, sizeof rsp) : -1;
    close(fd);
    if (got < 35 || get32(rsp + 6)) {
        if (got >= 10)
            fprintf(stderr, "TPM ReadClock returned 0x%x\n", get32(rsp + 6));
        else
            perror("TPM ReadClock transport");
        return 1;
    }
    printf("reset_count=%u restart_count=%u\n", get32(rsp + 26), get32(rsp + 30));
    return 0;
}
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    if (!strcmp(argv[1], "extend13")) {
        uint8_t digest[32] = {1};
        if (wa_tpm_pcr_extend(13, digest) < 0) { perror("PCR13 extend"); return 1; }
        return 0;
    }
    if (!strcmp(argv[1], "extend11")) {
        uint8_t digest[32] = {2};
        if (wa_tpm_pcr_extend(11, digest) < 0) { perror("PCR11 extend"); return 1; }
        return 0;
    }
    if (!strcmp(argv[1], "dump-boot-pcr")) {
        for (unsigned i = 0; i < 8; i++) {
            const unsigned pcrs[] = {0, 2, 4, 7, 8, 9, 11, 12};
            uint8_t value[32];
            if (wa_tpm_pcr_read(pcrs[i], value) < 0 ||
                write(STDOUT_FILENO, value, sizeof value) != sizeof value) {
                perror("boot PCR dump"); return 1;
            }
        }
        return 0;
    }
    if (!strcmp(argv[1], "print-boot-pcr")) {
        /* One console line per boot-chain register. Exit 3 when a register that every
         * measured boot extends (0, 2, 4, 7: the firmware; 9: the kernel's stub) is still
         * at its reset value; 8, 11 and 12 may be on a valid boot path. */
        const unsigned pcrs[] = {0, 2, 4, 7, 8, 9, 11, 12};
        int at_reset = 0;
        for (unsigned i = 0; i < 8; i++) {
            uint8_t value[32], any = 0;
            if (wa_tpm_pcr_read(pcrs[i], value) < 0) { perror("boot PCR read"); return 1; }
            printf("WAY-BOOT-PCR %u ", pcrs[i]);
            for (unsigned j = 0; j < sizeof value; j++) { printf("%02x", value[j]); any |= value[j]; }
            printf("\n");
            if (!any && pcrs[i] != 8 && pcrs[i] != 11 && pcrs[i] != 12) at_reset = 1;
        }
        return at_reset ? 3 : 0;
    }
    if (!strcmp(argv[1], "change-eps")) return command(0x124, 0, -1);
    if (!strcmp(argv[1], "disable-endorsement")) return command(0x121, 0x4000000b, 0);
    if (!strcmp(argv[1], "enable-endorsement")) return command(0x121, 0x4000000b, 1);
    if (!strcmp(argv[1], "read-clock")) return read_clock();
    if (!strcmp(argv[1], "shutdown")) return shutdown_tpm(0);
    if (!strcmp(argv[1], "shutdown-state")) return shutdown_tpm(1);
    return 2;
}
