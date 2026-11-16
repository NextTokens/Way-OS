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
 *   routes   the wave-10 refusal hooks from unusual call paths (io_uring
 *            workers, open_by_handle_at, an overlay over tracefs, batched
 *            netlink audit messages) and the documented leftovers;
 *   regress  short re-checks of the wave-9/10 fixes on kernel main.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "rt2_common.h"

int rt2_failed;

void rt2_ok(const char *fmt, ...)
{
	va_list ap;

	flockfile(stdout);
	fputs("WAY-RT2 ok ", stdout);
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
	fputs("WAY-RT2-FAILED ", stdout);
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

void rt2_open(const char *id, const char *fmt, ...)
{
	va_list ap;

	flockfile(stdout);
	fputs("WAY-RT2-OPEN ", stdout);
	fputs(id, stdout);
	putchar(' ');
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	putchar('\n');
	funlockfile(stdout);
}

int rt2_pool_group(void);
int rt2_oracle_group(void);
int rt2_wedge_group(void);
int rt2_routes_group(void);
int rt2_regress_group(void);

int main(int argc, char **argv)
{
	const char *which = argc > 1 ? argv[1] : "all";
	int rc = 0;

	/* Children inherit this: their lines reach the console when they
	 * happen, not in end-of-run bursts. */
	setvbuf(stdout, NULL, _IOLBF, 0);

	if (!strcmp(which, "pool") || !strcmp(which, "all"))
		rc |= rt2_pool_group();
	if (!strcmp(which, "oracle") || !strcmp(which, "all"))
		rc |= rt2_oracle_group();
	if (!strcmp(which, "wedge") || !strcmp(which, "all"))
		rc |= rt2_wedge_group();
	if (!strcmp(which, "routes") || !strcmp(which, "all"))
		rc |= rt2_routes_group();
	if (!strcmp(which, "regress") || !strcmp(which, "all"))
		rc |= rt2_regress_group();

	printf("WAY-RT2 done %s failed=%d\n", which, rt2_failed);
	return rt2_failed ? 1 : 0;
}
