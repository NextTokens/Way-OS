/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * way_rights: the one place the ported services learn what a process may do.
 *
 * The old code read capability bits from its kernel (SYS_CAP_GET for itself,
 * SYS_PORT_OWNER's credential form for a caller), asked that kernel's policy
 * check about an action (SYS_POLICY_CHECK), and had it judge a file for
 * another process (SYS_ACCESS in its requester form).  Those three questions
 * are the whole interface.
 *
 * The default host build uses way_rights_stub.c, which is a stand-in and no
 * protection at all.  The real answers belong to the kernel's `way` security
 * module: each task carries a principal with rights that are inherited and
 * can only shrink, and a service asks the module about the principal behind a
 * process descriptor it holds (/dev/way, WAY_IOC_PEER).  A second
 * implementation, way_rights_kernel.c, does so in BACKEND=kernel builds.
 */
#ifndef WAY_RIGHTS_H
#define WAY_RIGHTS_H

#include <stdint.h>
#include "way_ipc.h"

/* What the ported services ask about: the old capability classes, at their
 * old bit positions so that audit lines keep their meaning.  These are not
 * the kernel module's WAY_RIGHT_* bits; the implementation that asks the
 * module translates (docs/interfaces/way-services.md has the table). */
#define WAY_SVC_RIGHT_PROCESS   (1u << 2)   /* see and signal processes */
#define WAY_SVC_RIGHT_IPC       (1u << 3)
#define WAY_SVC_RIGHT_AI        (1u << 4)
#define WAY_SVC_RIGHT_NET       (1u << 5)
#define WAY_SVC_RIGHT_FS        (1u << 6)
#define WAY_SVC_RIGHT_AGENT     (1u << 7)   /* act as an agent service: raise consent cards */
/* Two rights the old system gave by position and not by a bit. */
#define WAY_SVC_RIGHT_SESSION   (1u << 16)  /* announce the display session (was: the root greeter) */
#define WAY_SVC_RIGHT_NOMINATE  (1u << 17)  /* name the consent prompt (was: pid 1) */

/* The rights of the process behind a descriptor.  0 with *rights filled, or a
 * negative errno with *rights 0: a failed lookup never invents a right. */
int way_rights_of(int pidfd, uint32_t *rights);

/* The rights of the calling process. */
int way_rights_self(uint32_t *rights);

/* Give up, for good, every right of the calling process that is not in
 * `keep`.  Rights only shrink: a program does this before it starts another
 * that should hold less than it does.  0 or a negative errno. */
int way_rights_shrink(uint32_t keep);

/* May the calling agent act in this policy domain ("fs.observe",
 * "sys.observe", ...) at this risk class?  1 allow, 0 deny, -1 only with
 * approval.  Was SYS_POLICY_CHECK against the agent's own profile. */
int way_policy_check(const char *domain, uint32_t risk);

/* May `peer` read the object open on `fd`?  1 yes, 0 no.  An agent service
 * hands a caller nothing the caller could not have opened itself. */
int way_peer_may_read(const way_peer_t *peer, int fd);

#endif
