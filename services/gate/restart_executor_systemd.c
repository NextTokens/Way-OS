/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "restart_executor.h"
#include "../compat/way_kernel.h"
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static char authorized[24];
void way_restart_disarm(void) { memset(authorized, 0, sizeof authorized); }
int way_restart_authorize(int requester, const uint8_t token[16],
                          const char *service, uint32_t ticket)
{
    struct way_consent_request r;
    way_restart_disarm();
    /* This deployment's one reviewed restart target. Expanding this list is
     * a policy change, never a string interpreted by a shell. */
    if (strcmp(service, "way-w1-harmless")) return -EACCES;
    int rc = way_kernel_request(&r, "service.restart", 2, service, strlen(service));
    if (!rc) rc = way_kernel_redeem(requester, token, &r, ticket);
    if (!rc) snprintf(authorized, sizeof authorized, "%s", service);
    return rc;
}
int way_restart_exec(const char *service, char *why, unsigned cap)
{
    if (!authorized[0] || strcmp(authorized, service)) {
        snprintf(why, cap, "no redeemed authorization");
        return -EPERM;
    }
    way_restart_disarm(); /* consume even when fork or systemd fails */
    pid_t child = fork();
    if (!child) {
        /* The service manager command inherits no Way governance rights. */
        if (way_kernel_set(WAY_OP_DROP, 0)) _exit(126);
        execl("/usr/bin/systemctl", "systemctl", "--no-ask-password", "restart",
              "way-w1-harmless.service", (char *)NULL);
        _exit(127);
    }
    int status;
    if (child < 0) return -errno;
    while (waitpid(child, &status, 0) < 0) if (errno != EINTR) return -errno;
    if (!WIFEXITED(status) || WEXITSTATUS(status)) {
        snprintf(why, cap, "systemd restart failed");
        return -EIO;
    }
    return 0;
}
