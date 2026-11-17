/* SPDX-License-Identifier: GPL-3.0-or-later */
/* fsopen of modular binfmt_misc: judge the actual Way audit refusal. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/lsm.h>
#include <linux/way.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int mint(void)
{
	struct { struct lsm_ctx ctx; struct way_op op; } a = {
		.ctx = { .id = LSM_ID_WAY, .len = sizeof(a),
			 .ctx_len = sizeof(struct way_op) },
		.op = { .op = WAY_OP_MINT_AGENT,
			.rights = ~0ULL & ~(uint64_t)WAY_RIGHT_MINT },
	};
	return syscall(SYS_lsm_set_self_attr, LSM_ATTR_CURRENT, &a, sizeof(a), 0);
}

int main(void)
{
	struct way_audit_status before = {0};
	struct way_audit_entry entries[64];
	int way = open("/dev/way", O_RDWR), status = 0;
	pid_t child;
	if (way < 0 || ioctl(way, WAY_IOC_AUDIT_STATUS, &before)) goto fail;
	child = fork();
	if (child < 0) goto fail;
	if (!child) {
		int fd;
		if (mint()) _exit(10);
		fd = syscall(SYS_fsopen, "binfmt_misc", 1);
		if (fd >= 0) { close(fd); _exit(11); }
		_exit(0);
	}
	if (waitpid(child, &status, 0) != child || !WIFEXITED(status) ||
	    WEXITSTATUS(status)) goto fail;
	int found = 0;
	for (uint64_t at = before.head_seq + 1; ; ) {
		struct way_audit_read req = { .seq = at,
			.buf = (uint64_t)(uintptr_t)entries, .count = 64 };
		if (ioctl(way, WAY_IOC_AUDIT_READ, &req)) goto fail;
		if (!req.count) break;
		for (uint32_t i = 0; i < req.count; i++) {
			const struct way_audit_record *rec = &entries[i].rec;
			const struct way_audit_refusal *ref = (const void *)rec->payload;
			if (rec->kind == WAY_AUDIT_REFUSE_MODULE_REQUEST &&
			    rec->pid == (uint32_t)child &&
			    (rec->subject.flags & WAY_PRINCIPAL_AGENT) &&
			    rec->payload_len == sizeof(*ref) &&
			    strcmp(ref->name, "fs-binfmt_misc") == 0) found = 1;
		}
		at = req.seq + req.count;
	}
	if (!found) {
		puts("WAY-RT3-FAILED binfmt request had no agent audit refusal");
		return 1;
	}
	int root = syscall(SYS_fsopen, "binfmt_misc", 1);
	if (root < 0) goto fail;
	close(root);
	puts("WAY-RT3-HELD fs-binfmt_misc module request refused for agent and loaded for root");
	return 0;
fail:
	fprintf(stderr, "WAY-RT3-FAILED binfmt fixture errno=%d status=%d\n", errno, status);
	return 1;
}
