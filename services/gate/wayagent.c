/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * wayagent: the action gate as a service on the endpoint "wayagent".
 *
 * Origin: main() of userland/servers/wayagent/agent.c in the old WayOS tree
 * at commit a581659e, reduced to its serving loop: serve requests, and once a
 * second, busy or idle, settle consent cards whose askers went silent.  The
 * old loop also ran the daemon's own proactive goals; the planner they ran
 * through is not carried, and that is where it will attach.
 *
 *   wayagent [--consent-wait-ms N] [--setup-file PATH]
 */
#include "gate.h"
#include "wayagent.h"
#include "../compat/way_proc.h"

#include <signal.h>
#include <stdlib.h>
#include <string.h>

static volatile sig_atomic_t stop;

static void on_stop(int sig)
{
    (void)sig;
    stop = 1;
}

int main(int argc, char **argv)
{
    static way_msg_t msg;
    static uint8_t reply[WAY_MSG_MAX];
    way_endpoint_t *ep = NULL;
    struct sigaction sa;
    uint32_t wait_ms = 0;
    const char *setup = "/etc/way/setup";

    way_log_name("wayagent");
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--consent-wait-ms") == 0 && i + 1 < argc) {
            wait_ms = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--setup-file") == 0 && i + 1 < argc) {
            setup = argv[++i];
        } else {
            way_log("usage: wayagent [--consent-wait-ms N] [--setup-file PATH]");
            return 2;
        }
    }
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_stop;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    wayagent_gate_init(wait_ms, setup);
    int rc = way_endpoint_create(WAYAGENT_ENDPOINT, &ep);
    if (rc != 0) {
        way_log("cannot create endpoint %s: %s", WAYAGENT_ENDPOINT,
                strerror(-rc));
        return 1;
    }
    way_log("action gate listening");

    uint64_t swept = 0;
    while (!stop) {
        uint64_t now = way_clock_ms();
        if (now - swept >= 1000u) {
            wayagent_housekeep();
            swept = now;
        }
        int got = way_receive(ep, &msg, 200);
        if (got < 0) {
            way_log("receive failed: %s", strerror(-got));
            break;
        }
        if (got == 0)
            continue;
        uint32_t len = wayagent_serve(&msg, reply, sizeof reply);
        if (len)
            (void)way_reply(&msg, reply, len);
        way_msg_done(&msg);
    }
    way_endpoint_close(ep);
    way_log("stopped");
    return 0;
}
