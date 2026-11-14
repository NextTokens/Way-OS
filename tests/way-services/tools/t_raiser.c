/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * A small agent service of the test's own, to put the consent plane's claim
 * protocol to the question over real sockets without the gate in between.
 * It holds the agent right, serves an endpoint, lets a child process call it
 * (that child is the asker), and raises a card for that asker.
 *
 *   t_raiser raise   raise one card, print the plane's answer, and keep the
 *                    asker waiting until a line arrives on standard input
 *   t_raiser claim   raise a card, wait for it to be approved, then try to
 *                    claim it every wrong way before the right one, and
 *                    replay the claim and the DONE afterwards
 *
 * Every attempt prints "<name>=<the plane's status>".
 */
#define _GNU_SOURCE
#include "../../../services/consent/agentd_consent.h"
#include "../../../services/consent/consent_card.h"
#include "../../../services/compat/way_ipc.h"
#include "../../../services/compat/way_proc.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define EP "t-raiser"

static int32_t plane(uint32_t op, const void *payload, uint32_t size,
                     void *out, uint32_t out_size, int attach)
{
    uint8_t request[256], reply[256];
    int32_t status;
    memset(request, 0, sizeof request);
    memcpy(request, &op, 4);
    if (size)
        memcpy(request + 4, payload, size);
    int64_t n = way_call(AGENTD_ENDPOINT, request, 4u + size, reply,
                         sizeof reply, attach);
    if (n < 4)
        return -5;
    memcpy(&status, reply, 4);
    if (status >= 0 && out_size && n >= (int64_t)(4u + out_size))
        memcpy(out, reply + 4, out_size);
    return status;
}

/* a child that calls this service and waits: an asker */
static pid_t spawn_asker(void)
{
    pid_t pid = fork();
    if (pid == 0) {
        char reply[8];
        (void)way_call(EP, "ask", 3, reply, sizeof reply, -1);
        _exit(0);
    }
    return pid;
}

static int32_t begin(uint32_t task, uint32_t corr, int handle)
{
    consent_begin_req_t r = { task, corr, 0 };
    consent_begin_extra_t out;
    return plane(AGENTD_CONSENT_BEGIN, &r, sizeof r, &out, sizeof out, handle);
}

static int32_t done(uint32_t task, int32_t result)
{
    consent_done_req_t r = { task, result };
    return plane(AGENTD_CONSENT_DONE, &r, sizeof r, 0, 0, -1);
}

/* a socket this process connected to the plane: its peer is the plane */
static int connect_to_plane(void)
{
    struct sockaddr_un addr;
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    memset(&addr, 0, sizeof addr);
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof addr.sun_path, "%s/%s.sock",
             getenv("WAY_RUNTIME_DIR"), AGENTD_ENDPOINT);
    if (fd < 0 || connect(fd, (struct sockaddr *)&addr, sizeof addr) != 0)
        return -1;
    return fd;
}

int main(int argc, char **argv)
{
    static way_msg_t first, second;
    way_endpoint_t *ep = NULL;
    int claim = argc > 1 && strcmp(argv[1], "claim") == 0;

    setvbuf(stdout, NULL, _IOLBF, 0);
    if (way_endpoint_create(EP, &ep) != 0) {
        printf("endpoint=failed\n");
        return 1;
    }
    pid_t asker = spawn_asker();
    if (way_receive(ep, &first, 5000) != 1) {
        printf("asker=missing\n");
        return 1;
    }

    consent_raise_req_t req;
    consent_raise_extra_t extra;
    memset(&req, 0, sizeof req);
    memset(&extra, 0, sizeof extra);
    req.asker_uid = first.sender.uid;
    req.asker_pid = first.sender.pid;
    req.wait_ms = 120000;
    int n = consent_card_format(req.card, CONSENT_CARD_SYSTEM, "service.restart",
                                "demo", "Raised by the test raiser");
    req.card_len = n > 0 ? (uint32_t)n : 0;
    int32_t task = plane(AGENTD_CONSENT_RAISE, &req, sizeof req, &extra,
                         sizeof extra, way_reply_fd(&first.reply));
    printf("raise=%d\n", task);

    if (!claim || task <= 0) {
        if (task > 0) {
            char line[16];
            if (!fgets(line, sizeof line, stdin))
                line[0] = 0;
        }
        (void)way_reply(&first, "bye", 3);
        way_msg_done(&first);
        waitpid(asker, NULL, 0);
        way_endpoint_close(ep);
        return 0;
    }

    /* another process of the same user, also waiting in a call to this
     * service: a perfectly live handle, of the wrong process */
    pid_t other = spawn_asker();
    if (way_receive(ep, &second, 5000) != 1) {
        printf("other=missing\n");
        return 1;
    }

    consent_poll_extra_t seen;
    memset(&seen, 0, sizeof seen);
    for (int i = 0; i < 300; i++) {
        if (plane(AGENTD_CONSENT_POLL, &task, 4, &seen, sizeof seen, -1) != 0 ||
            seen.state != CS_WAITING)
            break;
        way_sleep_ms(100);
    }
    printf("state=%u\n", seen.state);

    uint32_t t = (uint32_t)task;
    int forged = connect_to_plane();
    printf("begin.other_process=%d\n", begin(t, extra.corr, way_reply_fd(&second.reply)));
    printf("begin.forged_handle=%d\n", begin(t, extra.corr, forged));
    printf("begin.no_handle=%d\n", begin(t, extra.corr, -1));
    printf("begin.wrong_corr=%d\n", begin(t, extra.corr + 1, way_reply_fd(&first.reply)));
    printf("done.unclaimed=%d\n", done(t, 0));
    printf("begin.ok=%d\n", begin(t, extra.corr, way_reply_fd(&first.reply)));
    printf("begin.replay=%d\n", begin(t, extra.corr, way_reply_fd(&first.reply)));
    printf("done.first=%d\n", done(t, 0));
    printf("done.repeat=%d\n", done(t, 0));
    printf("done.different=%d\n", done(t, -6));
    printf("begin.after_done=%d\n", begin(t, extra.corr, way_reply_fd(&first.reply)));
    if (forged >= 0)
        close(forged);

    (void)way_reply(&first, "bye", 3);
    (void)way_reply(&second, "bye", 3);
    way_msg_done(&first);
    way_msg_done(&second);
    waitpid(asker, NULL, 0);
    waitpid(other, NULL, 0);
    way_endpoint_close(ep);
    return 0;
}
