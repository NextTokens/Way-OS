/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Second red-team battery: the attack programs of tests/way-redteam2. Run as
 * root inside the disposable guest by test.sh; each group judges itself and
 * prints WAY-RT2 lines. Groups:
 *
 *   pool     the per-user agent audit pool under a live-agent flood: how many
 *            records one uid can put on the chain through uncharged GAP
 *            statements, whether the account table stays full, and what
 *            another user experiences while it is;
 *   oracle   foreign versus missing tickets through every ioctl that names
 *            one, from three kinds of stranger, comparing the errno and the
 *            refusal records byte for byte;
 *   wedge    the single global shown-card slot: can one unprivileged
 *            principal hold it forever and deny every other user a card;
 *   handoff  the slot's handoff when the chain takes the DISPLACED record
 *            of a SHOW and refuses its SHOWN record: the slot is free and
 *            the presenter that cleared it is first in line;
 *   routes   the wave-10 refusal hooks from unusual call paths (io_uring
 *            workers, open_by_handle_at, an overlay over tracefs, batched
 *            netlink audit messages) and the documented leftovers;
 *   regress  short re-checks of the wave-9/10 fixes on kernel main.
 *
 * Usage: rt2 [all | group...]. Several groups run in the order given. Every
 * name is checked before anything runs: an unknown name, a name given twice
 * or "all" beside another name fails the run with nothing run. The last line
 * names what ran, as given, and each group has a line of its own when it
 * ends; the outside judge (tests/way-redteam2/judge.sh) requires both.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "rt2_common.h"

int rt2_failed;
const char *rt2_case = "(start)";

void rt2_ok(const char *fmt, ...)
{
	va_list ap;

	flockfile(stdout);
	printf("WAY-RT2 ok [%s] ", rt2_case);
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	putchar('\n');
	funlockfile(stdout);
}

void rt2_bad(const char *file, int line, const char *fmt, ...)
{
	va_list ap;

	rt2_failed = 1;
	flockfile(stdout);
	printf("WAY-RT2-FAILED [%s] ", rt2_case);
	printf("%s:%d ", file, line);
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	putchar('\n');
	funlockfile(stdout);
}

void rt2_die(const char *file, int line, const char *what)
{
	rt2_bad(file, line, "%s: %s", what, strerror(errno));
	_exit(120);
}

void rt2_note(const char *fmt, ...)
{
	va_list ap;

	flockfile(stdout);
	printf("WAY-RT2 note [%s] ", rt2_case);
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	putchar('\n');
	funlockfile(stdout);
}

int rt2_notrun_count;

void rt2_notrun(const char *fmt, ...)
{
	va_list ap;

	rt2_notrun_count++;
	flockfile(stdout);
	printf("WAY-RT2-NOTRUN [%s] ", rt2_case);
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	putchar('\n');
	funlockfile(stdout);
}

void rt2_open(const char *id, const char *fmt, ...)
{
	va_list ap;

	flockfile(stdout);
	printf("WAY-RT2-OPEN %s [%s] ", id, rt2_case);
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	putchar('\n');
	funlockfile(stdout);
}

int rt2_pool_group(void);
int rt2_oracle_group(void);
int rt2_wedge_group(void);
int rt2_handoff_group(void);
int rt2_routes_group(void);
int rt2_regress_group(void);

/* In the order "all" runs them. tests/way-redteam2/groups.sh has the same
 * names for the host side; host-test.sh checks that the two agree. */
static const struct rt2_group {
	const char *name;
	int (*run)(void);
} groups[] = {
	{ "pool", rt2_pool_group },
	{ "oracle", rt2_oracle_group },
	{ "wedge", rt2_wedge_group },
	{ "handoff", rt2_handoff_group },
	{ "routes", rt2_routes_group },
	{ "regress", rt2_regress_group },
};

#define RT2_GROUPS (sizeof(groups) / sizeof(groups[0]))

static const struct rt2_group *group_named(const char *name)
{
	for (size_t i = 0; i < RT2_GROUPS; i++)
		if (!strcmp(groups[i].name, name))
			return &groups[i];
	return NULL;
}

int main(int argc, char **argv)
{
	const struct rt2_group *run[RT2_GROUPS];
	char asked[160] = "";
	size_t runs = 0;
	int all = argc < 2 || (argc == 2 && !strcmp(argv[1], "all"));

	/* Children inherit this: their lines reach the console when they
	 * happen, not in end-of-run bursts. */
	setvbuf(stdout, NULL, _IOLBF, 0);

	if (all) {
		for (size_t i = 0; i < RT2_GROUPS; i++)
			run[runs++] = &groups[i];
		strcpy(asked, "all");
	}
	for (int i = 1; !all && i < argc; i++) {
		const struct rt2_group *g = group_named(argv[i]);
		int twice = 0;

		for (size_t j = 0; g && j < runs; j++)
			twice |= run[j] == g;
		if (!g)
			rt2_bad(__FILE_NAME__, __LINE__,
				"unknown group \"%s\" (all, or any of: pool oracle wedge handoff routes regress)",
				argv[i]);
		else if (twice)
			rt2_bad(__FILE_NAME__, __LINE__,
				"group \"%s\" named twice", argv[i]);
		else
			run[runs++] = g;
		if (g && !twice)
			snprintf(asked + strlen(asked), sizeof(asked) - strlen(asked),
				 "%s%s", *asked ? " " : "", g->name);
	}
	if (rt2_failed) {
		/* Nothing ran: a run of fewer groups than asked for would
		 * read as a pass of the rest. */
		printf("WAY-RT2 done nothing failed=1\n");
		return 2;
	}

	for (size_t i = 0; i < runs; i++) {
		int rc;

		printf("WAY-RT2 group %s begin\n", run[i]->name);
		rt2_case = run[i]->name;
		rc = run[i]->run();
		rt2_case = run[i]->name;
		if (rc && !rt2_failed)
			rt2_bad(__FILE_NAME__, __LINE__,
				"group %s ended with %d and no failure line",
				run[i]->name, rc);
		printf("WAY-RT2 group %s done rc=%d\n", run[i]->name, rc);
	}

	printf("WAY-RT2 done %s failed=%d\n", asked, rt2_failed);
	return rt2_failed ? 1 : 0;
}
