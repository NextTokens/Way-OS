/* SPDX-License-Identifier: GPL-3.0-or-later */
/* What the route tests share: t_routes.c has them, t_handed.c uses them. */
#ifndef ROUTES_H
#define ROUTES_H

#include <stdint.h>
#include <sys/types.h>

#include "way_sys.h"

/* Older copies of linux/way.h, as on a kernel without these hooks. */
#ifndef WAY_AUDIT_WATCH_GROUP
#define WAY_AUDIT_WATCH_GROUP 4
#endif
#ifndef WAY_AUDIT_WATCH_READ
#define WAY_AUDIT_WATCH_READ 5
#define WAY_AUDIT_WATCH_RESPONSE 6
#define WAY_AUDIT_WATCH_UNMARK 7
#endif

#define FAN_DIR		"/tmp/way-lsm-fan"
#define FAN_FILE	FAN_DIR "/watched"
#define NOT_BUILT	(~0ULL)
#define ANY_ARG		(-1LL)

/* A route the kernel here does not have: fine in the normal run only. */
void not_built(const char *what);

uint64_t chain_head(void);
/*
 * @count REFUSE_WATCH records named "fanotify" with @arg after @after, whose
 * subject is @agent, the first from process @pid.
 */
void expect_watch_records(uint64_t after, __u64 agent, pid_t pid,
			  uint32_t arg, unsigned int count);
void expect_refusal_records(uint64_t after, uint32_t kind, __u64 agent,
			    pid_t pid, const char *name, uint32_t arg,
			    unsigned int count);

/*
 * A child that is or is not an agent reports through a pipe: its principal
 * id once it is set up (or ~0 when the route is not built), so the parent
 * knows whom to look for on the chain.
 */
struct report {
	int ready[2];	/* child -> parent: the child's id */
	int go[2];	/* parent -> child: the parent has acted */
};

void report_open(struct report *r);
void report_close(struct report *r);
void report_id(struct report *r, __u64 id);
__u64 self_id(void);
/* @len bytes from @fd within 20 seconds, or -1. */
int wait_for(int fd, void *buf, size_t len);
void watched_file(void);

#endif /* ROUTES_H */
