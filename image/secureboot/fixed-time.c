// SPDX-License-Identifier: GPL-3.0-or-later
// Keep sbsign's signed signingTime attribute fixed for a given source commit.
#include <stdlib.h>
#include <time.h>

time_t time(time_t *result)
{
	const char *value = getenv("SOURCE_DATE_EPOCH");
	time_t epoch = value ? (time_t)strtoll(value, NULL, 10) : 0;

	if (result)
		*result = epoch;
	return epoch;
}
