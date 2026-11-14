/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * The executor behind service.restart.
 *
 * In the old system the verb wrote a request file that init picked up.  Here
 * the gate decides and this one function acts: on a real system it will ask
 * the service manager; restart_executor_unattached.c is what the service is
 * built with until that exists, and it refuses.  A test links its own.
 *
 * The gate calls it at most once per approved consent card, after the claim
 * and never before, with a name that has passed wayagent_service_name_ok.
 */
#ifndef WAY_RESTART_EXECUTOR_H
#define WAY_RESTART_EXECUTOR_H

/* 0 when the restart was accepted, or a negative errno with a short reason
 * for the caller in `why`. */
int way_restart_exec(const char *service, char *why, unsigned why_cap);

#endif
