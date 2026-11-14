// SPDX-License-Identifier: GPL-3.0-or-later
/* Test harness for the guest: see harness.h. */
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

#include "harness.h"

const char *test_name = "";
int test_failed;

void test_fail(const char *file, int line, const char *fmt, ...)
{
	char msg[256];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(msg, sizeof(msg), fmt, ap);
	va_end(ap);
	/* One write per line, so lines from several processes stay whole. */
	dprintf(1, "WAY-LSMTEST FAILED %s (%s:%d): %s\n", test_name, file, line,
		msg);
	test_failed = 1;
}

static pid_t spawn_common(child_fn fn, void *arg, int agent, __u64 keep)
{
	pid_t pid = fork();

	if (pid < 0) {
		test_fail(__FILE_NAME__, __LINE__, "fork: %s", strerror(errno));
		return -1;
	}
	if (pid)
		return pid;

	test_failed = 0;
	/* A child that hangs must not hang the guest. */
	alarm(60);
	if (agent)
		EXPECT_OK(way_mint_agent(keep));
	if (!test_failed)
		fn(arg);
	_exit(test_failed);
}

pid_t spawn(child_fn fn, void *arg)
{
	return spawn_common(fn, arg, 0, 0);
}

pid_t spawn_agent(child_fn fn, void *arg, __u64 keep)
{
	return spawn_common(fn, arg, 1, keep);
}

void reap(pid_t pid)
{
	int status;

	if (pid < 0)
		return;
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

void stop(pid_t pid)
{
	if (pid < 0)
		return;
	EXPECT_OK(kill(pid, SIGKILL));
	waitpid(pid, NULL, 0);
}

static int idler_report_fd = -1;

static void idler_on_signal(int sig)
{
	unsigned char byte = sig;

	if (write(idler_report_fd, &byte, 1) < 0)
		_exit(2);
}

struct idler_setup {
	int ready_fd;
	int sig_fd;
};

static void idler_main(void *arg)
{
	struct idler_setup *setup = arg;
	struct way_principal p;

	alarm(0);
	idler_report_fd = setup->sig_fd;
	signal(SIGUSR1, idler_on_signal);
	signal(SIGUSR2, idler_on_signal);
	EXPECT_OK(way_get(&p));
	EXPECT(write(setup->ready_fd, &p, sizeof(p)) == sizeof(p));
	for (;;)
		pause();
}

void idler_start(struct idler *idler, int agent, __u64 keep)
{
	struct idler_setup setup;
	int ready[2], sig[2];

	memset(idler, 0, sizeof(*idler));
	idler->pid = -1;
	idler->sig_fd = -1;
	if (pipe(ready) < 0 || pipe(sig) < 0) {
		test_fail(__FILE_NAME__, __LINE__, "pipe: %s", strerror(errno));
		return;
	}
	setup.ready_fd = ready[1];
	setup.sig_fd = sig[1];
	idler->pid = spawn_common(idler_main, &setup, agent, keep);
	close(ready[1]);
	close(sig[1]);
	idler->sig_fd = sig[0];
	/* Blocks until the child is set up, or ends at once if it died. */
	EXPECT(read(ready[0], &idler->principal, sizeof(idler->principal)) ==
	       sizeof(idler->principal));
	close(ready[0]);
}

void idler_stop(struct idler *idler)
{
	stop(idler->pid);
	if (idler->sig_fd >= 0)
		close(idler->sig_fd);
}

int idler_signal(struct idler *idler, int timeout_ms)
{
	struct pollfd pfd = { .fd = idler->sig_fd, .events = POLLIN };
	unsigned char byte;

	if (poll(&pfd, 1, timeout_ms) != 1 || !(pfd.revents & POLLIN))
		return 0;
	return read(idler->sig_fd, &byte, 1) == 1 ? byte : 0;
}

int show_principal(void)
{
	struct shown shown = { .euid = geteuid() };

	if (way_get(&shown.principal) < 0)
		return 1;
	return write(1, &shown, sizeof(shown)) == sizeof(shown) ? 0 : 1;
}

int exec_show(const char *path, struct shown *shown)
{
	int out[2], status;
	ssize_t got;
	pid_t pid;

	memset(shown, 0, sizeof(*shown));
	if (pipe(out) < 0)
		return -1;
	pid = fork();
	if (pid < 0)
		return -1;
	if (!pid) {
		dup2(out[1], 1);
		close(out[0]);
		close(out[1]);
		execl(path, "way_guest", "--show", (char *)NULL);
		_exit(127);
	}
	close(out[1]);
	got = read(out[0], shown, sizeof(*shown));
	close(out[0]);
	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) ||
	    WEXITSTATUS(status))
		return -1;
	return got == sizeof(*shown) ? 0 : -1;
}

int exec_principal(struct way_principal *p)
{
	struct shown shown;

	if (exec_show("/proc/self/exe", &shown) < 0)
		return -1;
	*p = shown.principal;
	return 0;
}
