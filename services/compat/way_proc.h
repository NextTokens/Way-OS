/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * way_proc: process descriptors and the clock.
 *
 * The old code asked "is pid N alive" with a null signal, which was sound
 * there because that kernel never reused a pid.  Here a process is held by a
 * descriptor (a pidfd) and named by that descriptor's inode number.
 */
#ifndef WAY_PROC_H
#define WAY_PROC_H

#include <stdint.h>
#include "way_ipc.h"

/* 1 while the process behind the descriptor has not exited, else 0. */
int way_proc_alive(int pidfd);

/* A second reference to the same process, or a negative errno. */
int way_proc_hold(int pidfd);
void way_proc_drop(int pidfd);

/* Identity of the process behind a descriptor received as an attachment:
 * proc and pid are filled, uid and gid are WAY_ID_NOBODY (a pidfd carries no
 * credentials), and out->pidfd is a new reference.  -EBADF when the
 * descriptor is not a process descriptor. */
int way_proc_of_pidfd(int pidfd, way_peer_t *out);

/* A descriptor for the calling process, or a negative errno. */
int way_proc_self(void);

/* Milliseconds since boot, counting time spent suspended: a consent card
 * must not outlive its deadline because the machine slept. */
uint64_t way_clock_ms(void);

void way_sleep_ms(uint32_t ms);

/* One line on stderr, prefixed with the program's name. */
void way_log_name(const char *name);
void way_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

#endif
