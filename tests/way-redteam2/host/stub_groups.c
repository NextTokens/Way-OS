/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Stand-ins for the attack groups, for host-test.sh: linked with the real
 * guest/rt2_main.c so that the dispatcher (which names it accepts, what it
 * runs, the lines it prints, its exit status) is tested on the host without
 * one attack being made. RT2_STUB_FAIL names a group that reports a failure.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void rt2_bad(const char *file, int line, const char *fmt, ...);
void rt2_ok(const char *fmt, ...);
extern const char *rt2_case;

/* The probes of a group that have cases of their own (tests/way-redteam2/cases.toml): a
 * stand-in verdict for each, as the group's lines would be tagged. */
static void probes(const char *const *names)
{
	const char *was = rt2_case;

	for (; *names; names++) {
		rt2_case = *names;
		rt2_ok("stub verdict");
	}
	rt2_case = was;
}

static int stub(const char *name)
{
	const char *fail = getenv("RT2_STUB_FAIL");
	static const char *const routes[] = {
		"routes/overlay", "routes/io_uring-open", "routes/io_uring-audit",
		"routes/inotify", "routes/fanotify", "routes/kexec-unload",
		"routes/userns-overlay", NULL,
	};
	static const char *const regress[] = { "regress/kexec", NULL };

	printf("stub %s\n", name);
	rt2_ok("stub verdict of the group");
	if (!strcmp(name, "routes"))
		probes(routes);
	if (!strcmp(name, "regress"))
		probes(regress);
	if (fail && !strcmp(fail, name)) {
		rt2_bad("stub_groups.c", 0, "%s: failure asked for by RT2_STUB_FAIL", name);
		return 1;
	}
	return 0;
}

int rt2_pool_group(void) { return stub("pool"); }
int rt2_oracle_group(void) { return stub("oracle"); }
int rt2_wedge_group(void) { return stub("wedge"); }
int rt2_handoff_group(void) { return stub("handoff"); }
int rt2_routes_group(void) { return stub("routes"); }
int rt2_regress_group(void) { return stub("regress"); }
