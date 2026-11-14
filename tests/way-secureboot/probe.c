// SPDX-License-Identifier: GPL-3.0-or-later
/* Executed only in the signed test initramfs, never on the development host. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <unistd.h>
#include "wa_tpm.h"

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
    module("unsigned.ko", EKEYREJECTED);
    module("rogue.ko", EKEYREJECTED);
    module("trusted.ko", 0);
    if (syscall(SYS_delete_module, "rust_minimal", O_NONBLOCK)) {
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
