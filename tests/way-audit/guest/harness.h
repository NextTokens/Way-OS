/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Small test harness for the guest, after tests/way-lsm/guest/harness.h:
 * expectations that print a WAY-AUDITTEST line, children that report back,
 * and a process that sits still to be acted on.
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

/* The two values must be equal; both are printed when they are not. */
#define EXPECT_EQ(a, b)							\
	do {								\
		long long a_ = (long long)(a), b_ = (long long)(b);	\
		if (a_ != b_)						\
			test_fail(__FILE_NAME__, __LINE__,			\
				  "%s is %lld, %s is %lld", #a, a_, #b, b_);	\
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

/*
 * Fork; the child runs fn and exits 1 if any expectation failed in it. What
 * the child passes to tell() is copied to @answer; a child that told nothing
 * fails the test. @answer may be NULL for a child with nothing to tell.
 */
void ask_child(child_fn fn, void *arg, void *answer, size_t size);
void tell(const void *answer, size_t size);

static inline void run(child_fn fn, void *arg)
{
	ask_child(fn, arg, NULL, 0);
}

/* A child that sits still until it is stopped. */
pid_t idler_start(void);
void idler_stop(pid_t pid);

#endif /* HARNESS_H */
