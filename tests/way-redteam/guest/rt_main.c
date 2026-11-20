/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Red-team attack dispatcher. One program, one argument per group, so a
 * wedged group can be re-run alone; --exec-poll is the post-exec entry the
 * identity attack uses.
 */
#include <string.h>
#include <unistd.h>

#include "rt_common.h"

void rt_run_lsm(int way_fd);
void rt_run_lsm_userns(int way_fd);
void rt_run_consent(int way_fd);
void rt_run_audit(int way_fd);
void rt_run_engine(void);
void rt_run_decide(void);
void rt_run_store(void);
void rt_run_fuzz(void);
int rt_exec_poll_main(const char *pid_s, const char *ticket_s);

static int usage(void)
{
	dprintf(1, "usage: rt [lsm|consent|audit|engine|decide|store|fuzz|all|lsm-userns]\n"
		   "       rt --exec-poll PID TICKET\n");
	return 2;
}

int main(int argc, char **argv)
{
	const char *which = argc > 1 ? argv[1] : "all";
	int fd, failed = 0;

	if (!strcmp(which, "--exec-poll")) {
		if (argc != 3 && argc != 4)
			return usage();
		return rt_exec_poll_main(argv[2], argc == 4 ? argv[3] : argv[2]);
	}
	if (argc != 2)
		return usage();
	{
		/* A name that is no group would run nothing and end with
		 * failed=0. */
		static const char *const known[] = {
			"lsm", "consent", "audit", "engine", "decide", "store", "fuzz", "all",
			"lsm-userns",
		};
		int found = 0;

		for (size_t i = 0; i < sizeof(known) / sizeof(known[0]); i++)
			found |= !strcmp(which, known[i]);
		if (!found) {
			rt_bad(__FILE_NAME__, __LINE__, "unknown group \"%s\"", which);
			usage();
			return 2;
		}
	}

	fd = rt_open_dev(RT_WAY_DEV);
	if (fd < 0 && strcmp(which, "engine") && strcmp(which, "decide") &&
	    strcmp(which, "store") && strcmp(which, "fuzz")) {
		rt_bad(__FILE_NAME__, __LINE__,
		       "no /dev/way: the way LSM is not in force");
		return 1;
	}
	/* A group that needs only its own device runs without /dev/way where
	 * there is none; a /dev/way that is there and does not open is a
	 * fault. */
	if (fd < 0 && errno == ENOENT)
		rt_notrun("no /dev/way: the group runs without it");
	else if (fd < 0)
		rt_bad(__FILE_NAME__, __LINE__, "open /dev/way: %s", strerror(errno));

	/* Each group starts with a clean count: its completion line, which
	 * the outside judge asks for, is then about that group alone. */
#define RT_GROUP(name, call)                                              \
	do {                                                              \
		if (!strcmp(which, name) || !strcmp(which, "all")) {      \
			rt_failed = 0;                                    \
			call;                                             \
			failed |= rt_failed;                              \
		}                                                         \
	} while (0)
	RT_GROUP("lsm", rt_run_lsm(fd));
	RT_GROUP("consent", rt_run_consent(fd));
	RT_GROUP("audit", rt_run_audit(fd));
	RT_GROUP("engine", rt_run_engine());
	RT_GROUP("decide", rt_run_decide());
	RT_GROUP("store", rt_run_store());
	RT_GROUP("fuzz", rt_run_fuzz());
	/* Not part of "all": only for a kernel with user namespaces (rt_lsm.c). */
	if (!strcmp(which, "lsm-userns")) {
		rt_failed = 0;
		rt_run_lsm_userns(fd);
		failed |= rt_failed;
	}
	rt_failed = failed;

	close(fd);
	/* not_run counts this process's own lines; a child's are on the
	 * console, and the runner counts them all. */
	dprintf(1, "WAY-RT done %s failed=%d not_run=%d\n", which, rt_failed,
		rt_notrun_count);
	return rt_failed;
}
