// SPDX-License-Identifier: GPL-3.0-or-later
/* Test harness for the guest: see harness.h. */
#include <signal.h>
#include <stdarg.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

#include "harness.h"

const char *test_name = "";
int test_failed;

/* In a child: where tell() writes. */
static int tell_fd = -1;

void test_fail(const char *file, int line, const char *fmt, ...)
{
	char msg[320];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(msg, sizeof(msg), fmt, ap);
	va_end(ap);
	/* One write per line, so lines from several processes stay whole. */
	dprintf(1, "WAY-AUDITTEST FAILED %s (%s:%d): %s\n", test_name, file,
		line, msg);
	test_failed = 1;
}

void tell(const void *answer, size_t size)
{
	EXPECT(write(tell_fd, answer, size) == (ssize_t)size);
}

static void reap(pid_t pid)
{
	int status;

	if (waitpid(pid, &status, 0) != pid) {
		test_fail(__FILE_NAME__, __LINE__, "waitpid: %s", strerror(errno));
		return;
	}
	if (WIFSIGNALED(status))
		test_fail(__FILE_NAME__, __LINE__, "child killed by signal %d",
			  WTERMSIG(status));
	else if (WEXITSTATUS(status))
		test_failed = 1;
}

void ask_child(child_fn fn, void *arg, void *answer, size_t size)
{
	int told[2];
	pid_t pid;

	if (pipe(told) < 0 || (pid = fork()) < 0) {
		test_fail(__FILE_NAME__, __LINE__, "pipe or fork: %s",
			  strerror(errno));
		return;
	}
	if (!pid) {
		close(told[0]);
		tell_fd = told[1];
		test_failed = 0;
		/* A child that hangs must not hang the guest. */
		alarm(120);
		fn(arg);
		_exit(test_failed);
	}
	close(told[1]);
	if (answer) {
		memset(answer, 0, size);
		EXPECT(read(told[0], answer, size) == (ssize_t)size);
	}
	close(told[0]);
	reap(pid);
}

pid_t idler_start(void)
{
	pid_t pid = fork();

	if (pid < 0) {
		test_fail(__FILE_NAME__, __LINE__, "fork: %s", strerror(errno));
		return -1;
	}
	if (!pid) {
		for (;;)
			pause();
	}
	return pid;
}

void idler_stop(pid_t pid)
{
	if (pid < 0)
		return;
	EXPECT_OK(kill(pid, SIGKILL));
	waitpid(pid, NULL, 0);
}
