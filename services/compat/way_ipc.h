/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * way_ipc: the old project's message passing, on Linux.
 *
 * The ported services were written against named ports, a blocking call that
 * gets exactly one reply, and a kernel that told a server who owned the reply
 * port of the request in hand.  This file gives them the same shape:
 *
 *   old                                  here
 *   SYS_PORT_CREATE(name)                way_endpoint_create(name)
 *   SYS_RECEIVE -> [src_port][message]   way_receive -> message, reply handle, sender
 *   SYS_SEND(src_port, reply)            way_reply(msg, reply)
 *   SYS_PORT_LOOKUP + SYS_CALL           way_call(name, request, reply)
 *   SYS_PORT_OWNER / port_owner_ids      msg->sender, way_handle_owner(handle)
 *
 * An endpoint is a Unix socket named <name>.sock in the directory the
 * environment variable WAY_RUNTIME_DIR names.  Each call is one connection:
 * the request goes out, one reply comes back, the connection ends.  A reply
 * handle is therefore a kernel object that names one call and no later one.
 *
 * THE IDENTITY RULE.  Who sent a message is what the kernel says about the
 * connection, never a field of the message: the peer's credentials
 * (SO_PEERCRED) and a descriptor for the peer process (SO_PEERPIDFD).  The
 * inode number of that descriptor names one process for the life of the boot,
 * so `proc` stays unequal to every later process even after the pid number is
 * used again.  The old kernel never reused a pid and the old code compared
 * pids; here the same comparisons are made on `proc`.
 *
 * See docs/interfaces/way-services.md.
 */
#ifndef WAY_IPC_H
#define WAY_IPC_H

#include <stdint.h>

/* One message.  The old kernel carried 256 bytes; the protocols that depend
 * on that figure keep their own limits (the consent card, the agent's request
 * frame).  This bound only keeps a peer from handing a server a huge buffer. */
#define WAY_MSG_MAX          4096u
/* The old kernel ended a call that had no reply after 30 s. */
#define WAY_CALL_TIMEOUT_MS  30000u
#define WAY_ENDPOINT_NAME_MAX   32u

/* The id nobody has: a caller that forgets to look at a return value reads
 * nobody, never zeros, which are root's ids. */
#define WAY_ID_NOBODY 0xFFFFFFFFu

/* Who a peer is, in the kernel's words. */
typedef struct {
    uint32_t pid;    /* for people and log lines only: pid numbers are reused */
    uint32_t uid;    /* effective uid when the peer connected */
    uint32_t gid;    /* effective gid when the peer connected */
    uint64_t proc;   /* this exact process (pidfd inode); 0 names nobody */
    int      pidfd;  /* a descriptor for the process, or -1 */
} way_peer_t;

/* Names one call.  Used once by way_reply. */
typedef struct {
    int fd;
} way_reply_t;

typedef struct {
    uint8_t     data[WAY_MSG_MAX];
    uint32_t    len;
    way_reply_t reply;     /* live until way_reply or way_msg_done */
    way_peer_t  sender;    /* the kernel's word; pidfd lives until way_msg_done */
    int         attached;  /* the one descriptor the caller attached, or -1 */
} way_msg_t;

typedef struct way_endpoint way_endpoint_t;

/* Create the named endpoint.  0, or a negative errno: -EADDRINUSE when a live
 * process holds the name, -ENOENT when WAY_RUNTIME_DIR is unset or not an
 * absolute path, -ENOTSUP when this kernel cannot name a peer process. */
int way_endpoint_create(const char *name, way_endpoint_t **out);
void way_endpoint_close(way_endpoint_t *ep);

/* Wait up to timeout_ms for one request.  1 with *msg filled, 0 when the time
 * passed or a signal arrived, or a negative errno.  A filled message must be
 * given to way_msg_done. */
int way_receive(way_endpoint_t *ep, way_msg_t *msg, int timeout_ms);

/* The one reply to a request.  0, -ESTALE when the call has ended or was
 * already answered, or another negative errno. */
int way_reply(way_msg_t *msg, const void *buf, uint32_t len);

/* Release everything a received message holds.  A request that was not
 * answered ends here and its caller sees the call fail. */
void way_msg_done(way_msg_t *msg);

/* Send one request to the named endpoint and wait for its one reply.
 * attach_fd, when not -1, rides with the request: a reply handle
 * (way_reply_fd) or a process descriptor, whichever the protocol says.
 * Returns the reply's length, or a negative errno: -ENOENT no such endpoint,
 * -ETIMEDOUT no reply in time, -EPIPE the server ended the call unanswered,
 * -EMSGSIZE a request or reply over the bound. */
int64_t way_call(const char *name, const void *req, uint32_t req_len,
                 void *reply, uint32_t reply_cap, int attach_fd);
int64_t way_call_bounded(const char *name, const void *req, uint32_t req_len,
                         void *reply, uint32_t reply_cap, int attach_fd,
                         uint32_t timeout_ms);

/* The descriptor behind a reply handle, to attach to a nested call so the
 * callee can ask the kernel who is waiting in this call.  -1 once answered. */
int way_reply_fd(const way_reply_t *reply);

/* 1 while the caller of this request is still waiting for its reply. */
int way_reply_live(const way_reply_t *reply);

/* Who is waiting in the call that `handle` names, for a handle received as an
 * attachment.  The handle must be the accepted side of a connection to a
 * bound endpoint, so the credentials are those of the process that made the
 * call and not of a server the sender merely connected to.  0 with *out
 * filled (out->pidfd is new and the caller's to close with way_peer_close),
 * -ESTALE when the call has ended, or another negative errno.  On failure
 * *out names nobody. */
int way_handle_owner(int handle, way_peer_t *out);

void way_peer_close(way_peer_t *peer);

/* The kernel build speaks the shipping wire and the host stand-in build the old one
 * (gate/wayagent.h, consent/agentd_consent.h); a build that asks for both is wrong. */
#if defined(WAY_KERNEL) && defined(WAY_STANDIN_WIRE)
#error "build with WAY_KERNEL or WAY_STANDIN_WIRE, never both"
#endif

#endif
