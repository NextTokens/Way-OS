/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Observe the audit decision, not AF_ALG's translated bind errno. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/if_alg.h>
#include <linux/lsm.h>
#include <linux/way.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int mint(void)
{
    struct {
        struct lsm_ctx ctx;
        struct way_op op;
    } a = {
        .ctx = { .id = LSM_ID_WAY, .len = sizeof(a),
                 .ctx_len = sizeof(struct way_op) },
        .op = { .op = WAY_OP_MINT_AGENT,
                .rights = ~0ULL & ~(uint64_t)WAY_RIGHT_MINT },
    };
    return syscall(__NR_lsm_set_self_attr, LSM_ATTR_CURRENT, &a,
                   sizeof(a), 0);
}

int main(void)
{
    const char *asked = "algif-wayrt3";
    struct way_audit_status before = {0};
    struct way_audit_entry entries[64];
    int way = open("/dev/way", O_RDWR), status;
    pid_t child;
    if (way < 0 || ioctl(way, WAY_IOC_AUDIT_STATUS, &before) < 0)
        goto fail;
    child = fork();
    if (child < 0)
        goto fail;
    if (!child) {
        struct sockaddr_alg sa = { .salg_family = AF_ALG };
        int fd;
        if (mint()) _exit(10);
        fd = socket(AF_ALG, SOCK_SEQPACKET, 0);
        if (fd < 0) _exit(11);
        strcpy((char *)sa.salg_type, "wayrt3");
        strcpy((char *)sa.salg_name, "x");
        if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0) _exit(12);
        close(fd);
        _exit(0);
    }
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) ||
        WEXITSTATUS(status)) {
        fprintf(stderr, "WAY-RT3-FAILED AF_ALG child status=%d\n", status);
        return 1;
    }
    for (uint64_t at = before.head_seq + 1; ; ) {
        struct way_audit_read req = { .seq = at,
            .buf = (uint64_t)(uintptr_t)entries, .count = 64 };
        if (ioctl(way, WAY_IOC_AUDIT_READ, &req) < 0)
            goto fail;
        if (!req.count)
            break;
        for (uint32_t i = 0; i < req.count; i++) {
            const struct way_audit_record *rec = &entries[i].rec;
            const struct way_audit_refusal *ref = (const void *)rec->payload;
            if (rec->kind == WAY_AUDIT_REFUSE_MODULE_REQUEST &&
                rec->pid == (uint32_t)child &&
                (rec->subject.flags & WAY_PRINCIPAL_AGENT) &&
                rec->payload_len == sizeof(*ref) &&
                strncmp(ref->name, asked, sizeof(ref->name)) == 0) {
                printf("WAY-RT3-HELD AF_ALG module request refused for %s\n", asked);
                return 0;
            }
        }
        at = req.seq + req.count;
    }
    printf("WAY-RT3-NOTRUN AF_ALG did not produce a module-request refusal\n");
    return 0;
fail:
    fprintf(stderr, "WAY-RT3-FAILED AF_ALG fixture errno=%d\n", errno);
    return 1;
}
