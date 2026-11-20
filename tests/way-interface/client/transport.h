/* SPDX-License-Identifier: Apache-2.0 */
/*
 * The transport of the waylinux services, written from its description in
 * docs/interfaces/way-services.md and nothing else: an endpoint is an AF_UNIX
 * SOCK_SEQPACKET socket <name>.sock in the directory $WAY_RUNTIME_DIR; a call
 * is one connection, one request out and one reply back; a request may carry
 * one descriptor (SCM_RIGHTS).  This client's own code: it is part of a test
 * that shows a program under any licence can speak to the services.
 */
#ifndef WL_CLIENT_TRANSPORT_H
#define WL_CLIENT_TRANSPORT_H

#include <stddef.h>
#include <sys/types.h>

/* One call.  The reply's length, or -errno. */
ssize_t wl_call(const char *endpoint, const void *req, size_t len,
                void *reply, size_t cap, int attach_fd, int timeout_ms);

/* An endpoint of this program's own: a listening socket, or -errno. */
int wl_listen(const char *endpoint);

#endif
