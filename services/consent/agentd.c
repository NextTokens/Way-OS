/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * agentd: the consent plane as a service on the endpoint "agentd".
 *
 * Origin: main() of userland/servers/agentd/agentd.c in the old WayOS tree at
 * commit a581659e.  Only the consent plane was carried, so this is the old
 * receive loop and nothing else: serve a request, and at least once a second
 * whether busy or idle write deferred audit records and apply the time
 * bounds.  A receive that never woke would leave a claimed card's lifetime
 * unenforced while no client calls.
 */
#include "consent_plane.h"
#include "../compat/way_proc.h"

#include <signal.h>
#include <string.h>

static volatile sig_atomic_t stop;

static void on_stop(int sig)
{
    (void)sig;
    stop = 1;
}

int main(void)
{
    static way_msg_t msg;
    static uint8_t reply[WAY_MSG_MAX];
    way_endpoint_t *ep = NULL;
    struct sigaction sa;

    way_log_name("agentd");
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_stop;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    consent_plane_init();
    int rc = way_endpoint_create(AGENTD_ENDPOINT, &ep);
    if (rc != 0) {
        way_log("cannot create endpoint %s: %s", AGENTD_ENDPOINT, strerror(-rc));
        return 1;
    }
    way_log("consent plane listening");

    uint64_t housekept = 0;
    while (!stop) {
        uint64_t tick = way_clock_ms();
        if (tick - housekept >= 1000u) {
            consent_plane_housekeep();
            housekept = tick;
        }
        int got = way_receive(ep, &msg, 200);
        if (got < 0) {
            way_log("receive failed: %s", strerror(-got));
            break;
        }
        if (got == 0)
            continue;
        uint32_t len = consent_plane_serve(&msg, reply, sizeof reply);
        if (len)
            (void)way_reply(&msg, reply, len);
        way_msg_done(&msg);
    }
    way_endpoint_close(ep);
    way_log("stopped");
    return 0;
}
