// SPDX-License-Identifier: GPL-3.0-or-later
/* Executed only in the signed test initramfs, never on the development host. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
#include "wa_tpm.h"

/* The known-good module, xt_mark (build-probes.sh copies it as trusted.ko). */
#define PROBE_MODULE "xt_mark"
static int module_loaded(void)
{
    char line[256]; size_t n = strlen(PROBE_MODULE); int found = 0;
    FILE *f = fopen("/proc/modules", "r");
    if (!f) { perror("/proc/modules"); exit(1); }
    while (fgets(line, sizeof line, f)) found |= !strncmp(line, PROBE_MODULE, n) && line[n] == ' ';
    fclose(f);
    return found;
}

static void module(const char *path, int expected)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) { perror(path); exit(1); }
    errno = 0;
    long rc = syscall(SYS_finit_module, fd, "", 0);
    int error = errno;
    close(fd);
    if ((expected && (rc != -1 || error != expected)) || (!expected && rc)) {
        printf("WAY-SECUREBOOT FAILED module=%s rc=%ld errno=%d expected=%d\n",
               path, rc, error, expected);
        exit(1);
    }
    printf("WAY-SECUREBOOT module=%s errno=%d PASS\n", path, error);
}

int main(void)
{
    setbuf(stdout, NULL);
    /* Every load below is judged by its result; one already loaded would answer EEXIST. */
    if (module_loaded()) {
        printf("WAY-SECUREBOOT FAILED %s was already loaded before the probes: something in "
               "the guest loaded it, so the module results would prove nothing\n", PROBE_MODULE);
        return 1;
    }
    module("unsigned.ko", EKEYREJECTED);
    module("rogue.ko", EKEYREJECTED);
    module("trusted.ko", 0);
    if (!module_loaded()) {
        printf("WAY-SECUREBOOT FAILED trusted.ko loaded but %s is not in /proc/modules\n", PROBE_MODULE);
        return 1;
    }
    if (syscall(SYS_delete_module, PROBE_MODULE, O_NONBLOCK)) {
        perror("delete trusted module"); return 1;
    }
    for (unsigned pcr = 0; pcr < 16; pcr++) {
        uint8_t value[32];
        if (wa_tpm_pcr_read(pcr, value)) { perror("TPM PCR read"); return 1; }
        printf("WAY-PCR %u ", pcr);
        for (unsigned i = 0; i < 32; i++) printf("%02x", value[i]);
        putchar('\n');
    }
    return 0;
}
