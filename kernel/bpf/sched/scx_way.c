/* SPDX-License-Identifier: GPL-2.0-only */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <signal.h>
#include <string.h>
#include <ctype.h>
#include <bpf/bpf.h>
#include <scx/common.h>
#include "way.h"
#include "scx_way.bpf.skel.h"

static volatile sig_atomic_t stop;
static void on_signal(int sig) { stop = 1; }
static int print_libbpf(enum libbpf_print_level level, const char *fmt, va_list args)
{
	return level == LIBBPF_DEBUG ? 0 : vfprintf(stderr, fmt, args);
}

static int weights_read(const char *path, struct way_config *cfg)
{
	FILE *f = fopen(path, "r");
	char buf[256], *p, *end;
	size_t n;
	if (!f)
		return -1;
	n = fread(buf, 1, sizeof(buf) - 1, f);
	int bad = ferror(f) || !feof(f);
	fclose(f);
	if (bad || memchr(buf, 0, n))
		return -1;
	buf[n] = 0;
	p = buf;
	for (int i = 0; i < 4; i++) {
		errno = 0;
		long w = strtol(p, &end, 10);
		if (errno || end == p || w < -32768 || w > 32767 ||
		    (*end && !isspace((unsigned char)*end)))
			return -1;
		cfg->weights[i] = w;
		p = end;
	}
	while (isspace((unsigned char)*p)) p++;
	return *p ? -1 : 0;
}

static int report(struct scx_way *skel, const struct way_config *cfg)
{
	struct { __u32 lock, pad; struct way_observation obs; } state;
	__u32 key = 0;
	if (bpf_map_lookup_elem_flags(bpf_map__fd(skel->maps.observation), &key,
				      &state, BPF_F_LOCK)) {
		perror("read observation");
		return -1;
	}
	struct way_observation *o = &state.obs;
	printf("WAY-SCHED mode=%s decisions=%llu chosen=%u enqueues=%llu,%llu,%llu boosted=%llu,%llu,%llu choices=%llu,%llu,%llu\n",
	       cfg->active ? "active" : "shadow", o->decisions, o->chosen,
	       o->enqueues[0], o->enqueues[1], o->enqueues[2],
	       o->boosted[0], o->boosted[1], o->boosted[2],
	       o->choices[0], o->choices[1], o->choices[2]);
	if (o->decisions)
		for (int c = 0; c < WAY_CLASSES; c++)
			printf("WAY-SCORE epoch=%llu class=%d features=%d,%d,%d,%d score=%lld chosen=%u weights=%d,%d,%d,%d\n",
			       o->decisions, c, o->features[c][0], o->features[c][1],
			       o->features[c][2], o->features[c][3], o->scores[c], o->chosen,
			       cfg->weights[0], cfg->weights[1], cfg->weights[2], cfg->weights[3]);
	fflush(stdout);
	return 0;
}

int main(int argc, char **argv)
{
	/* Copied values: WayOS a581659e kernel/ai/sched_trained_weights.h. */
	struct way_config cfg = { .weights = { -28, 208, 836, -284 } };
	struct scx_way *skel;
	struct bpf_link *link;
	__u32 key = 0;
	int opt, failed = 0, kind;
	char cmdline[4096];
	FILE *f;

	while ((opt = getopt(argc, argv, "aw:h")) != -1) {
		switch (opt) {
		case 'a': cfg.active = 1; break;
		case 'w':
			if (weights_read(optarg, &cfg)) {
				fprintf(stderr, "weights must contain exactly four signed 16-bit integers\n");
				return 2;
			}
			break;
		default:
			fprintf(stderr, "usage: scx_way [-a] [-w weights.txt]; default: shadow\n");
			return opt != 'h';
		}
	}
	if (optind != argc)
		return 2;
	/* Operational guard, not a security boundary. Refuse accidental host runs
	 * before opening any BPF object. Only our guest harness sets this token. */
	f = fopen("/proc/cmdline", "r");
	if (!f)
		return 2;
	char *line = fgets(cmdline, sizeof(cmdline), f);
	fclose(f);
	if (!line || !strstr(cmdline, "way.sched_guest=1")) {
		fprintf(stderr, "scx_way: run only in the project scheduling guest\n");
		return 2;
	}
	libbpf_set_print(print_libbpf);
	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);
	skel = SCX_OPS_OPEN(way_ops, scx_way);
	/* scx_way.bpf.c turns rescue off because no sub can attach. Ops that
	 * take subs need rescue configured and a watchdog above its overload
	 * threshold; the kernel checks the second only while rescue is on. */
	if (skel->struct_ops.way_ops->sub_attach &&
	    skel->struct_ops.way_ops->rescue_bandwidth_ppt == UINT32_MAX /* SCX_RESCUE_DISABLE */) {
		fprintf(stderr, "scx_way: sub_attach needs rescue configured\n");
		scx_way__destroy(skel);
		return 1;
	}
	SCX_OPS_LOAD(skel, way_ops, scx_way, uei);
	if (bpf_map_update_elem(bpf_map__fd(skel->maps.way_cfg), &key, &cfg, BPF_ANY) ||
	    bpf_map_freeze(bpf_map__fd(skel->maps.way_cfg))) {
		perror("configure weights");
		scx_way__destroy(skel);
		return 1;
	}
	link = SCX_OPS_ATTACH(skel, way_ops, scx_way);
	while (!stop && !UEI_EXITED(skel, uei)) {
		if (report(skel, &cfg)) { failed = 1; break; }
		sleep(1);
	}
	bpf_link__destroy(link);
	kind = UEI_EXITED(skel, uei);
	failed |= report(skel, &cfg) != 0;
	UEI_REPORT(skel, uei);
	printf("WAY-SCHED-EXIT kind=%d\n", kind);
	scx_way__destroy(skel);
	return failed || kind >= 1024;
}
