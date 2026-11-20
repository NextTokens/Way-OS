/* SPDX-License-Identifier: Apache-2.0 */
/*
 * A consent-plane client that is not part of waylinux: an agent service of its
 * own that serves an endpoint, takes one call from an asker (a child of its
 * own), raises a card for that asker and polls it once.  It includes the
 * consent plane's interface headers and system headers and links nothing of
 * the project's.  The plane accepts a raise only from a holder of the agent
 * right, for a live asker, while a display session and its prompt are up.
 *
 *   consent-client ENDPOINT
 *
 * Prints "raise=<status> corr=<n>" and "poll=<status> state=<s>"; exit 0 when
 * the card was raised and is waiting.
 */
#define _GNU_SOURCE
#include "agentd_consent.h"
#include "consent_card.h"
#include "transport.h"

#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static int32_t plane(uint32_t verb, const void *payload, uint32_t size, void *out,
                     uint32_t out_size, int attach)
{
    uint8_t request[256], reply[256];
    int32_t status;
    memset(request, 0, sizeof request);
    memcpy(request, &verb, 4);
    memcpy(request + 4, payload, size);
    ssize_t n = wl_call(AGENTD_ENDPOINT, request, 4u + size, reply, sizeof reply, attach, 5000);
    if (n < 4)
        return n < 0 ? (int32_t)n : -5;
    memcpy(&status, reply, 4);
    if (status >= 0 && out_size && n >= (ssize_t)(4u + out_size))
        memcpy(out, reply + 4, out_size);
    return status;
}

int main(int argc, char **argv)
{
    if (argc != 2)
        return 2;
    setvbuf(stdout, NULL, _IOLBF, 0);
    int lfd = wl_listen(argv[1]);
    if (lfd < 0) {
        printf("endpoint=%d\n", lfd);
        return 1;
    }
    pid_t asker = fork();
    if (asker == 0) {
        char reply[8];
        (void)wl_call(argv[1], "ask", 3, reply, sizeof reply, -1, 30000);
        _exit(0);
    }
    int call = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
    char ask[8];
    struct ucred who;
    socklen_t len = sizeof who;
    if (call < 0 || recv(call, ask, sizeof ask, 0) != 3 ||
        getsockopt(call, SOL_SOCKET, SO_PEERCRED, &who, &len) != 0) {
        printf("asker=missing\n");
        return 1;
    }
    consent_raise_req_t req;
    consent_raise_extra_t extra;
    memset(&req, 0, sizeof req);
    memset(&extra, 0, sizeof extra);
    req.asker_uid = (uint32_t)who.uid;
    req.asker_pid = (uint32_t)who.pid;
    req.wait_ms = 20000;
    int n = consent_card_format(req.card, CONSENT_CARD_MUTATE, "demo.note", "nothing",
                                "An independent client asks");
    req.card_len = n > 0 ? (uint32_t)n : 0;
    int32_t task = plane(AGENTD_CONSENT_RAISE, &req, sizeof req, &extra, sizeof extra, call);
    printf("raise=%d corr=%u verb=%d\n", (int)task, (unsigned)extra.corr, AGENTD_CONSENT_RAISE);
    int good = 0;
    if (task > 0) {
        consent_poll_extra_t seen;
        memset(&seen, 0, sizeof seen);
        uint32_t t = (uint32_t)task;
        int32_t polled = plane(AGENTD_CONSENT_POLL, &t, 4, &seen, sizeof seen, -1);
        printf("poll=%d state=%u corr=%u\n", (int)polled, (unsigned)seen.state,
               (unsigned)seen.corr);
        good = polled == 0 && seen.state == CS_WAITING && seen.corr == extra.corr;
    }
    (void)send(call, "bye", 3, MSG_NOSIGNAL);
    close(call);
    waitpid(asker, NULL, 0);
    close(lfd);
    return good ? 0 : 1;
}
