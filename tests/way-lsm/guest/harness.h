/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Small test harness for the guest: expectations that print a WAY-LSMTEST
 * line, and helpers to run code in a child that is or is not an agent.
 */
#ifndef HARNESS_H
#define HARNESS_H

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>

#include "way_sys.h"

/* Name of the running test and whether this process has seen a failure. */
extern const char *test_name;
extern int test_failed;

void test_fail(const char *file, int line, const char *fmt, ...)
	__attribute__((format(printf, 3, 4)));

#define EXPECT(cond)							\
	do {								\
		if (!(cond))						\
			test_fail(__FILE_NAME__, __LINE__, "%s", #cond);	\
	} while (0)

/* The call must succeed (return 0 or more). */
#define EXPECT_OK(call)							\
	do {								\
		long r_ = (call);					\
		if (r_ < 0)						\
			test_fail(__FILE_NAME__, __LINE__, "%s: %s", #call,	\
				  strerror(errno));			\
	} while (0)

/* The call must fail with exactly this error. */
#define EXPECT_ERRNO(call, want)					\
	do {								\
		long r_;						\
		errno = 0;						\
		r_ = (call);						\
		if (r_ != -1 || errno != (want))			\
			test_fail(__FILE_NAME__, __LINE__,			\
				  "%s: returned %ld (%s), wanted %s",	\
				  #call, r_, strerror(errno), #want);	\
	} while (0)

typedef void (*child_fn)(void *arg);

/* Fork; the child runs fn and exits 1 if any expectation failed in it. */
pid_t spawn(child_fn fn, void *arg);
/* Same, after the child has turned itself into an agent keeping @keep. */
pid_t spawn_agent(child_fn fn, void *arg, __u64 keep);
/* Wait for a spawned child; its failure becomes this process's failure. */
void reap(pid_t pid);
/* Kill and collect a child that idles. */
void stop(pid_t pid);

static inline void run(child_fn fn, void *arg)
{
	reap(spawn(fn, arg));
}

static inline void run_agent(child_fn fn, void *arg)
{
	reap(spawn_agent(fn, arg, ~0ULL));
}

/*
 * A child that sits still. It reports its principal once it is set up, and
 * afterwards writes the number of every SIGUSR1 or SIGUSR2 it receives to
 * @sig_fd. With @agent it mints itself first, keeping @keep.
 */
struct idler {
	pid_t pid;
	int sig_fd;
	struct way_principal principal;
};

void idler_start(struct idler *idler, int agent, __u64 keep);
void idler_stop(struct idler *idler);
/* The next signal the idler received, or 0 if none came within the time. */
int idler_signal(struct idler *idler, int timeout_ms);

/* What a freshly executed program reports about itself: fork, exec, ask. */
struct shown {
	struct way_principal principal;
	__u32 euid;
};

int exec_show(const char *path, struct shown *shown);
/* The principal seen by this program executed again. */
int exec_principal(struct way_principal *p);
/* Entry of the executed side. */
int show_principal(void);

static inline int same_principal(const struct way_principal *a,
				 const struct way_principal *b)
{
	return a->id == b->id && a->rights == b->rights &&
	       a->flags == b->flags && a->acts_for == b->acts_for;
}

#endif /* HARNESS_H */
