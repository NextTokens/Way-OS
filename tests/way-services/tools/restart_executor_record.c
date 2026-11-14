/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * The executor a test gives the gate: it restarts nothing and writes down
 * what it was asked, one line per call, in the file WAY_RESTART_RECORD names.
 * The service called "failme" is refused, to show a failed action.
 */
#include "../../../services/gate/restart_executor.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int way_restart_exec(const char *service, char *why, unsigned why_cap)
{
    const char *path = getenv("WAY_RESTART_RECORD");
    int refuse = strcmp(service, "failme") == 0;
    FILE *f = path ? fopen(path, "ae") : NULL;
    if (!f) {
        snprintf(why, why_cap, "no record file");
        return -ENOENT;
    }
    fprintf(f, "%s %s\n", refuse ? "refused" : "restart", service);
    fclose(f);
    if (refuse) {
        snprintf(why, why_cap, "service manager refused");
        return -EIO;
    }
    return 0;
}
