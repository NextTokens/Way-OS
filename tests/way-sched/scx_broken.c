/* SPDX-License-Identifier: GPL-2.0-only */
#include <unistd.h>
#include <string.h>
#include <bpf/bpf.h>
#include <scx/common.h>
#include "scx_broken.bpf.skel.h"
static int print_libbpf(enum libbpf_print_level level, const char *fmt, va_list args)
{
	return level == LIBBPF_DEBUG ? 0 : vfprintf(stderr, fmt, args);
}
int main(int argc, char **argv)
{
	char cmdline[4096];
	FILE *f = fopen("/proc/cmdline", "r");
	if (!f) return 2;
	char *line = fgets(cmdline, sizeof(cmdline), f);
	fclose(f);
	if (!line || !strstr(cmdline, "way.sched_guest=1")) return 2;
	if (argc != 2 || (strcmp(argv[1], "stall") && strcmp(argv[1], "error"))) return 2;
	libbpf_set_print(print_libbpf);
	struct scx_broken *skel = SCX_OPS_OPEN(broken_ops, scx_broken);
	skel->rodata->stall = !strcmp(argv[1], "stall");
	SCX_OPS_LOAD(skel, broken_ops, scx_broken, uei);
	struct bpf_link *link = SCX_OPS_ATTACH(skel, broken_ops, scx_broken);
	while (!UEI_EXITED(skel, uei)) usleep(100000);
	int kind = UEI_EXITED(skel, uei);
	bpf_link__destroy(link);
	UEI_REPORT(skel, uei);
	printf("WAY-CONTAIN mode=%s kind=%d\n", argv[1], kind);
	scx_broken__destroy(skel);
	return kind != (!strcmp(argv[1], "stall") ? 1026 : 1024);
}
