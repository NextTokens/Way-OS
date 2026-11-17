/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Shared harness state for the rt battery. One write per line so lines from
 * several processes stay whole on the serial console. */
#include <stdio.h>
#include <unistd.h>

#include "rt_common.h"

const char *rt_test = "(start)";
int rt_failed;
int rt_notrun_count;

void rt_ok(const char *fmt, ...)
{
	char msg[256];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(msg, sizeof(msg), fmt, ap);
	va_end(ap);
	dprintf(1, "WAY-RT ok [%s] %s\n", rt_test, msg);
}

void rt_bad(const char *file, int line, const char *fmt, ...)
{
	char msg[256];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(msg, sizeof(msg), fmt, ap);
	va_end(ap);
	dprintf(1, "WAY-RT-FAILED [%s] (%s:%d): %s\n", rt_test, file, line, msg);
	rt_failed = 1;
}

void rt_notrun(const char *fmt, ...)
{
	char msg[256];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(msg, sizeof(msg), fmt, ap);
	va_end(ap);
	dprintf(1, "WAY-RT-NOTRUN [%s] %s\n", rt_test, msg);
	rt_notrun_count++;
}

void rt_open(const char *id, const char *fmt, ...)
{
	char msg[256];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(msg, sizeof(msg), fmt, ap);
	va_end(ap);
	dprintf(1, "WAY-RT-OPEN %s [%s]: %s\n", id, rt_test, msg);
}
