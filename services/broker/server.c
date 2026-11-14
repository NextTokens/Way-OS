/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Linux port of the bounded invocation loop in
 * userland/servers/wayllm-broker/broker.c at a581659e. Worker processes let
 * the parent enforce deadlines even during name resolution and TLS setup. */
#define _GNU_SOURCE
#include "server.h"
#include "../compat/way_proc.h"
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#define WORKERS 8
struct job { pid_t pid; int fd; uint64_t deadline; way_msg_t msg; way_ask_request q; way_ask_response result; int received; };
static volatile sig_atomic_t stopping;
static void stop(int sig) { (void)sig; stopping = 1; }
static void reply(way_msg_t *m, way_ask_response *r)
{
    way_reply(m, r, WAY_ASK_RESPONSE_HEAD + r->text_len);
    way_msg_done(m);
}
static void release(struct job *j)
{
    /* Exactly this child, never a process-name or process-group kill. */
    if (j->pid > 0) {
        kill(j->pid, SIGKILL);
        while (waitpid(j->pid, NULL, 0) < 0 && errno == EINTR) {}
    }
    if (j->fd >= 0) close(j->fd);
    explicit_bzero(j, sizeof(*j)); j->fd = -1;
}
static void child_fds(int result, int call, int attached)
{
    /* Drop inherited listeners and other clients; retain only this call. */
    int keep[3] = {result, call, attached};
    for (int i = 0; i < 3; ++i) for (int k = i+1; k < 3; ++k)
        if (keep[k] < keep[i]) { int t=keep[k]; keep[k]=keep[i]; keep[i]=t; }
    unsigned from = 3;
    for (int i = 0; i < 3; ++i) {
        if (keep[i] < 3) continue;
        if (from < (unsigned)keep[i]) close_range(from, keep[i]-1, 0);
        from = keep[i]+1;
    }
    close_range(from, ~0u, 0);
}
int way_ask_serve(const char *name, way_ask_handler handler)
{
    struct rlimit core = {0,0}; setrlimit(RLIMIT_CORE, &core);
    struct sigaction sa = {.sa_handler = stop}; sigemptyset(&sa.sa_mask);
    sigaction(SIGTERM, &sa, NULL); sigaction(SIGINT, &sa, NULL); signal(SIGPIPE, SIG_IGN);
    way_endpoint_t *ep;
    if (way_endpoint_create(name, &ep)) { fprintf(stderr, "%s: endpoint unavailable\n", name); return 1; }
    struct job jobs[WORKERS] = {0};
    for (int i = 0; i < WORKERS; ++i) jobs[i].fd = -1;
    fprintf(stderr, "%s: ready\n", name);
    while (!stopping) {
        uint64_t now = way_clock_ms();
        for (int i = 0; i < WORKERS; ++i) {
            struct job *j = &jobs[i];
            if (!j->pid) continue;
            way_ask_response r = {.version=WAY_ASK_VERSION, .type=j->q.type, .req_id=j->q.req_id};
            ssize_t n = -1;
            if (!j->received) {
                n = recv(j->fd, &j->result, sizeof(j->result), MSG_DONTWAIT | MSG_TRUNC);
                if (n >= 0) {
                    j->received = 1;
                    if (!way_ask_response_valid(&j->q, &j->result, n))
                        way_ask_error(&j->result, WAYLLM_ERR_INTERNAL, "provider worker failed");
                } else if (errno != EAGAIN && errno != EINTR) {
                    j->received = 1;
                    way_ask_error(&j->result, WAYLLM_ERR_INTERNAL, "worker channel failed");
                }
            }
            if (!way_reply_live(&j->msg.reply)) {
                way_msg_done(&j->msg); release(j); continue;
            }
            if (now >= j->deadline) {
                way_ask_error(&r, WAYLLM_ERR_TIMEOUT, "time limit reached");
            } else if (!j->received) continue;
            else {
                int status;
                pid_t ended = waitpid(j->pid, &status, WNOHANG);
                if (!ended || (ended < 0 && errno == EINTR)) continue;
                if (ended < 0 || !WIFEXITED(status) || WEXITSTATUS(status))
                    way_ask_error(&r, WAYLLM_ERR_INTERNAL, "provider worker failed");
                else r = j->result;
                j->pid = -1; /* reaped: release must not signal this number */
            }
            fprintf(stderr, "%s: uid=%u proc=%llu status=%d bytes=%u\n", name,
                    j->msg.sender.uid, (unsigned long long)j->msg.sender.proc, r.status, r.text_len);
            reply(&j->msg, &r); release(j);
        }
        way_msg_t m;
        int got = way_receive(ep, &m, 10);
        if (got < 0) { stopping = 1; break; }
        if (!got) continue;
        way_ask_request q = {0};
        memcpy(&q, m.data, m.len < sizeof(q) ? m.len : sizeof(q));
        way_ask_response r = {.version=WAY_ASK_VERSION, .type=q.type, .req_id=q.req_id};
        if (m.len > sizeof(q) || !way_ask_valid(&q, m.len)) {
            way_ask_error(&r, WAYLLM_ERR_BAD_REQUEST, "invalid answer request"); reply(&m, &r); continue;
        }
        now = way_clock_ms();
        if (!q.deadline_ms || q.deadline_ms > now + WAY_ASK_DECODE_MS) q.deadline_ms = now + WAY_ASK_DECODE_MS;
        if (q.deadline_ms <= now) {
            way_ask_error(&r, WAYLLM_ERR_TIMEOUT, "wait nearly over on arrival"); reply(&m, &r); continue;
        }
        int i;
        for (i = 0; i < WORKERS && jobs[i].pid; ++i) {}
        if (i == WORKERS) {
            way_ask_error(&r, -16, "answer service busy; try again"); reply(&m, &r); continue;
        }
        int pair[2];
        if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair)) {
            way_ask_error(&r, WAYLLM_ERR_INTERNAL, "worker channel failed"); reply(&m, &r); continue;
        }
        pid_t pid = fork();
        if (pid == 0) {
            signal(SIGTERM, SIG_DFL); signal(SIGINT, SIG_DFL);
            child_fds(pair[1], m.reply.fd, m.attached);
            free(ep); /* the child's private copy; never unlink the live endpoint */
            handler(&q, &r, &m);
            send(pair[1], &r, WAY_ASK_RESPONSE_HEAD + r.text_len, MSG_NOSIGNAL);
            close(pair[1]); close(m.reply.fd); if (m.attached >= 0) close(m.attached);
            explicit_bzero(&r, sizeof(r)); explicit_bzero(&q, sizeof(q));
            /* Exit normally so sanitizer builds also check child allocations. */
            exit(0);
        }
        close(pair[1]);
        if (pid < 0) {
            close(pair[0]); way_ask_error(&r, WAYLLM_ERR_INTERNAL, "worker creation failed"); reply(&m, &r); continue;
        }
        jobs[i] = (struct job){.pid=pid, .fd=pair[0], .deadline=q.deadline_ms, .msg=m, .q=q};
        explicit_bzero(&q, sizeof(q)); explicit_bzero(&m, sizeof(m));
    }
    for (int i = 0; i < WORKERS; ++i) if (jobs[i].pid) { way_msg_done(&jobs[i].msg); release(&jobs[i]); }
    way_endpoint_close(ep);
    return 0;
}
