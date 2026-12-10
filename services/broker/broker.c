/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Port of userland/servers/wayllm-broker/broker.c at a581659e:
 * provider selection and kernel-authenticated synchronous invocations only. */
#include "server.h"
#include "provider.h"
#include "local_facts.h"
#include "questions.h"
#include <curl/curl.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <unistd.h>
static provider_config_t configs[PCFG_MAX_PROVIDERS];
static int count;
static const char *keys, *ca, *default_provider;
static const char *setup_file;
/* Image deployments explicitly select an owner-controlled first-boot record.
 * Check it for every call, including direct broker clients. Missing, unsafe,
 * incomplete or malformed records fail closed; legacy deployments opt out. */
static int ai_enabled(void)
{
    if (!setup_file) return 1;
    int fd = open(setup_file, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return 0;
    struct stat st;
    char buf[128] = {0};
    int safe = !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_uid == 0 &&
               !(st.st_mode & 0022) && st.st_size > 0 && st.st_size < (off_t)sizeof(buf);
    if (!safe) { close(fd); return 0; }
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n != st.st_size || n <= 0) return 0;
    static const char on[] = "recorded=1\nai=enabled\nagents=enabled\n";
    static const char off[] = "recorded=1\nai=enabled\nagents=disabled\n";
    return (n == sizeof(on) - 1 && !memcmp(buf, on, sizeof(on) - 1)) ||
           (n == sizeof(off) - 1 && !memcmp(buf, off, sizeof(off) - 1));
}
static void invoke(const way_ask_request *q, way_ask_response *r, way_msg_t *msg)
{
    if (!ai_enabled()) {
        way_ask_error(r, WAYLLM_ERR_DENIED, "AI is off. Enable it in the owner's setup choices.");
        return;
    }
    way_peer_t owner;
    if (msg->attached >= 0) {
        if (way_handle_owner(msg->attached, &owner)) {
            way_ask_error(r, WAYLLM_ERR_PERM, "invalid requester handle"); return;
        }
        fprintf(stderr, "wayllm-broker: requester uid=%u proc=%llu\n", owner.uid, (unsigned long long)owner.proc);
        way_peer_close(&owner);
    }
    if (way_local_command(q) != WAY_CMD_NONE) {
        if (!(q->flags & WAY_ASK_COMMAND_REQUEST)) {
            way_ask_error(r, WAYLLM_ERR_BAD_REQUEST, "use the updated interactive ai client for local commands");
        } else {
            /* The client selects argv from its original prompt. This acknowledgment carries no command. */
            r->provenance = WAY_ASK_COMMAND_READY;
            r->text[0] = '1';
            r->text_len = 1;
        }
        return;
    }
    if (way_ask_local_facts(q, r)) return;
    const char *name = q->provider[0] ? q->provider : default_provider;
#ifdef WAY_ASK_TEST_MOCK
    if (name && !strcmp(name, "mock")) { provider_mock(q, r); return; }
#endif
    if (!count) {
        way_ask_error(r, WAYLLM_ERR_NOT_CONFIGURED, "AI not configured. Set up a provider to ask questions.");
        return;
    }
    if (!name) {
        way_ask_error(r, WAYLLM_ERR_NOT_CONFIGURED, "AI not configured. Set up a provider to ask questions.");
        return;
    }
    for (int i = 0; i < count; ++i) if (!strcmp(name, configs[i].name)) {
        provider_http_json(&configs[i], q, r, keys, ca); return;
    }
    way_ask_error(r, WAYLLM_ERR_NO_PROVIDER, "requested provider is not registered");
}
int main(int argc, char **argv)
{
    struct rlimit core = {0, 0};
    if (prctl(PR_SET_DUMPABLE, 0) || setrlimit(RLIMIT_CORE, &core)) {
        fputs("wayllm-broker: process protection failed\n", stderr);
        return 1;
    }
    if (argc == 3 && !strcmp(argv[1], "--check-config-file")) {
        if (provider_config_validate_file(argv[2])) {
            fputs("wayllm-broker: staged provider configuration refused\n", stderr);
            return 1;
        }
        return 0;
    }
    const char *dir = NULL;
    for (int i = 1; i < argc; ++i) {
        if (i + 1 >= argc) goto usage;
        if (!strcmp(argv[i], "--config")) dir = argv[++i];
        else if (!strcmp(argv[i], "--keys")) keys = argv[++i];
        else if (!strcmp(argv[i], "--ca-file")) ca = argv[++i];
        else if (!strcmp(argv[i], "--default")) default_provider = argv[++i];
        else if (!strcmp(argv[i], "--setup-file")) setup_file = argv[++i];
        else goto usage;
    }
    if (!dir) goto usage;
    count = provider_config_reload(dir, configs, PCFG_MAX_PROVIDERS);
    if (count < 0) { fputs("wayllm-broker: provider configuration refused\n", stderr); return 1; }
    if (!default_provider && count == 1) default_provider = configs[0].name;
    if (default_provider) {
        int found = 0;
#ifdef WAY_ASK_TEST_MOCK
        found = !strcmp(default_provider, "mock");
#endif
        for (int i = 0; i < count; ++i) if (!strcmp(default_provider, configs[i].name)) found = 1;
        if (!found) { fputs("wayllm-broker: default provider absent\n", stderr); return 1; }
    }
    if (curl_global_init(CURL_GLOBAL_DEFAULT)) return 1;
    int rc = way_ask_serve("wayllm-broker", invoke);
    curl_global_cleanup();
    return rc;
usage:
    fputs("usage: wayllm-broker --config DIR [--keys DIR] [--ca-file FILE] [--default NAME] [--setup-file FILE]\n", stderr);
    return 2;
}
