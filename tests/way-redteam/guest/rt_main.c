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
void rt_run_consent(int way_fd);
void rt_run_audit(int way_fd);
void rt_run_engine(void);
void rt_run_decide(void);
void rt_run_store(void);
void rt_run_fuzz(void);
int rt_exec_poll_main(const char *pid_s, const char *ticket_s);

static int usage(void)
{
	dprintf(1, "usage: rt [lsm|consent|audit|engine|decide|store|fuzz|all]\n"
		   "       rt --exec-poll PID TICKET\n");
	return 2;
}

int main(int argc, char **argv)
{
	const char *which = argc > 1 ? argv[1] : "all";
	int fd;

	if (!strcmp(which, "--exec-poll")) {
		if (argc != 3 && argc != 4)
			return usage();
		return rt_exec_poll_main(argv[2], argc == 4 ? argv[3] : argv[2]);
	}
	if (argc != 2)
		return usage();

	fd = rt_open_dev(RT_WAY_DEV);
	if (fd < 0 && strcmp(which, "engine") && strcmp(which, "decide") &&
	    strcmp(which, "store") && strcmp(which, "fuzz")) {
		rt_bad(__FILE_NAME__, __LINE__,
		       "no /dev/way: the way LSM is not in force");
		return 1;
	}

	if (!strcmp(which, "lsm") || !strcmp(which, "all"))
		rt_run_lsm(fd);
	if (!strcmp(which, "consent") || !strcmp(which, "all"))
		rt_run_consent(fd);
	if (!strcmp(which, "audit") || !strcmp(which, "all"))
		rt_run_audit(fd);
	if (!strcmp(which, "engine") || !strcmp(which, "all"))
		rt_run_engine();
	if (!strcmp(which, "decide") || !strcmp(which, "all"))
		rt_run_decide();
	if (!strcmp(which, "store") || !strcmp(which, "all"))
		rt_run_store();
	if (!strcmp(which, "fuzz") || !strcmp(which, "all"))
		rt_run_fuzz();

	close(fd);
	/* not_run counts this process's own lines; a child's are on the
	 * console, and the runner counts them all. */
	dprintf(1, "WAY-RT done %s failed=%d not_run=%d\n", which, rt_failed,
		rt_notrun_count);
	return rt_failed;
}
