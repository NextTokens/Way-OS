/* SPDX-License-Identifier: GPL-3.0-or-later */
/* No service manager is attached yet: an approved restart is refused here,
 * after every check and the consent card, and is recorded as failed. */
#include "restart_executor.h"

#include <errno.h>
#include <stdio.h>

int way_restart_exec(const char *service, char *why, unsigned why_cap)
{
    (void)service;
    snprintf(why, why_cap, "no service manager attached");
    return -ENOSYS;
}
