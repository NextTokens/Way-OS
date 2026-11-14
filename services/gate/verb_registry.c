/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * wayagent verb registry (the catalogue).
 *
 * Origin: userland/servers/wayagent/verb_registry.c of the old WayOS tree at
 * commit a581659e.  Names, risk classes, budgets, policy domains and required
 * rights are the old rows.  Three rules govern what lands here:
 *
 *  1. Every verb maps to something the system already does.
 *  2. Risk class is honest: a verb that changes a service declares SYSTEM.
 *  3. The summary string is what a model sees when picking a verb; keep it
 *     short and unambiguous.
 *
 * Carried with handlers: fs.read, fs.list, fs.stat, proc.list, sys.uptime,
 * sys.meminfo and service.restart.  The other rows are listed with their
 * risk classes and refuse to run (authority NONE, no handler) until their
 * handlers are carried.
 */
#include "verb_registry.h"
#include "../compat/way_rights.h"

#include <stddef.h>
#include <string.h>

extern int verb_fs_read(const char *arg, uint32_t arg_len, verb_result_t *out);
extern int verb_fs_list(const char *arg, uint32_t arg_len, verb_result_t *out);
extern int verb_fs_stat(const char *arg, uint32_t arg_len, verb_result_t *out);
extern int verb_service_restart(const char *arg, uint32_t arg_len, verb_result_t *out);
extern int verb_proc_list(const char *arg, uint32_t arg_len, verb_result_t *out);
extern int verb_sys_uptime(const char *arg, uint32_t arg_len, verb_result_t *out);
extern int verb_sys_meminfo(const char *arg, uint32_t arg_len, verb_result_t *out);

extern int verb_log_read(const char *, uint32_t, verb_result_t *);

extern int verb_pkg_list(const char *, uint32_t, verb_result_t *);

extern int verb_kstats_read(const char *, uint32_t, verb_result_t *);

/* The old tree had no audit capability and reused the agent one. */
#define WAY_SVC_RIGHT_AUDIT WAY_SVC_RIGHT_AGENT

static const verb_t s_verbs[] = {
    {
        .name = "fs.read",
        .required_rights = WAY_SVC_RIGHT_FS,
        .risk_class = WAYAGENT_RISK_OBSERVE,
        .min_risk_budget = 0,
        .authority = VERB_AUTHORITY_EFFECTIVE_AGENT,
        .policy_target = "fs.observe",
        .summary = "Read the start of a file by absolute path.",
        .handler = verb_fs_read,
    },
    {
        .name = "fs.list",
        .required_rights = WAY_SVC_RIGHT_FS,
        .risk_class = WAYAGENT_RISK_OBSERVE,
        .min_risk_budget = 0,
        .authority = VERB_AUTHORITY_EFFECTIVE_AGENT,
        .policy_target = "fs.observe",
        .summary = "List directory entries by absolute path.",
        .handler = verb_fs_list,
    },
    {
        .name = "fs.stat",
        .required_rights = WAY_SVC_RIGHT_FS,
        .risk_class = WAYAGENT_RISK_OBSERVE,
        .min_risk_budget = 0,
        .authority = VERB_AUTHORITY_EFFECTIVE_AGENT,
        .policy_target = "fs.observe",
        .summary = "Return file size + type for an absolute path.",
        .handler = verb_fs_stat,
    },
    {
        .name = "fs.write",
        .required_rights = WAY_SVC_RIGHT_FS,
        .risk_class = WAYAGENT_RISK_MUTATE,
        .min_risk_budget = 1,
        .authority = VERB_AUTHORITY_NONE,
        .policy_target = "fs.mutate",
        .summary = "Write content to a file (creates on demand). Mutates user data.",
        .handler = NULL,
    },
    {
        .name = "fs.mkdir",
        .required_rights = WAY_SVC_RIGHT_FS,
        .risk_class = WAYAGENT_RISK_MUTATE,
        .min_risk_budget = 1,
        .authority = VERB_AUTHORITY_NONE,
        .policy_target = "fs.mutate",
        .summary = "Create a directory at an absolute path.",
        .handler = NULL,
    },
    {
        .name = "service.restart",
        .required_rights = WAY_SVC_RIGHT_FS,
        .risk_class = WAYAGENT_RISK_SYSTEM,
        .min_risk_budget = WAYAGENT_RISK_SYSTEM,
        .authority = VERB_AUTHORITY_EFFECTIVE_AGENT,
        .policy_target = "fs.mutate",
        .summary = "Restart one service after display consent.",
        .handler = verb_service_restart,
    },
    {
        .name = "proc.list",
        .required_rights = WAY_SVC_RIGHT_PROCESS,
        .risk_class = WAYAGENT_RISK_OBSERVE,
        .min_risk_budget = 0,
        .authority = VERB_AUTHORITY_EFFECTIVE_AGENT,
        .policy_target = "proc.observe",
        .summary = "Snapshot of running processes.",
        .handler = verb_proc_list,
    },
    {
        .name = "proc.kill",
        .required_rights = WAY_SVC_RIGHT_PROCESS,
        .risk_class = WAYAGENT_RISK_DESTRUCT,
        .min_risk_budget = 3,
        .authority = VERB_AUTHORITY_NONE,
        .policy_target = "proc.mutate",
        .summary = "Terminate a process by PID. Irreversible.",
        .handler = NULL,
    },
    {
        .name = "log.read",
        .required_rights = WAY_SVC_RIGHT_FS,
        .risk_class = WAYAGENT_RISK_OBSERVE,
        .min_risk_budget = 0,
        .authority = VERB_AUTHORITY_EFFECTIVE_AGENT,
        .policy_target = "fs.observe",
        .summary = "Read a log file under /var/log/.",
        .handler = verb_log_read,
    },
    {
        .name = "sys.uptime",
        .required_rights = 0,
        .risk_class = WAYAGENT_RISK_OBSERVE,
        .min_risk_budget = 0,
        .authority = VERB_AUTHORITY_EFFECTIVE_AGENT,
        .policy_target = "sys.observe",
        .summary = "System uptime in monotonic milliseconds.",
        .handler = verb_sys_uptime,
    },
    {
        .name = "sys.meminfo",
        .required_rights = 0,
        .risk_class = WAYAGENT_RISK_OBSERVE,
        .min_risk_budget = 0,
        .authority = VERB_AUTHORITY_EFFECTIVE_AGENT,
        .policy_target = "sys.observe",
        .summary = "Memory totals: total, free and available, in kB.",
        .handler = verb_sys_meminfo,
    },
    {
        .name = "kstats.read",
        .required_rights = 0,
        .risk_class = WAYAGENT_RISK_OBSERVE,
        .min_risk_budget = 0,
        .authority = VERB_AUTHORITY_EFFECTIVE_AGENT,
        .policy_target = "sys.observe",
        .summary = "Kernel performance counters snapshot.",
        .handler = verb_kstats_read,
    },
    {
        .name = "pkg.list",
        .required_rights = WAY_SVC_RIGHT_FS,
        .risk_class = WAYAGENT_RISK_OBSERVE,
        .min_risk_budget = 0,
        .authority = VERB_AUTHORITY_EFFECTIVE_AGENT,
        .policy_target = "fs.observe",
        .summary = "Enumerate installed packages.",
        .handler = verb_pkg_list,
    },
    {
        .name = "audit.read",
        .required_rights = WAY_SVC_RIGHT_AUDIT,
        .risk_class = WAYAGENT_RISK_OBSERVE,
        .min_risk_budget = 0,
        .authority = VERB_AUTHORITY_NONE,
        .policy_target = "audit.observe",
        .summary = "Read recent audit-chain events.",
        .handler = NULL,
    },
    {
        .name = "llm.chat",
        .required_rights = WAY_SVC_RIGHT_AI | WAY_SVC_RIGHT_IPC,
        .risk_class = WAYAGENT_RISK_MUTATE,
        .min_risk_budget = 1,
        .authority = VERB_AUTHORITY_NONE,
        .policy_target = "ai.mutate",
        .summary = "Send a prompt to the model broker and return the answer.",
        .handler = NULL,
    },
};

const verb_t *verb_registry_get(uint32_t *out_n)
{
    if (out_n) *out_n = (uint32_t)(sizeof(s_verbs) / sizeof(s_verbs[0]));
    return s_verbs;
}

static int s_strneq(const char *a, const char *b, uint32_t n)
{
    for (uint32_t i = 0; i < n; i++) {
        if (a[i] != b[i]) return 0;
        if (a[i] == '\0') return 1;
    }
    return 1;
}

const verb_t *verb_registry_find(const char *name)
{
    if (!name || !*name) return 0;
    uint32_t n = sizeof(s_verbs) / sizeof(s_verbs[0]);
    for (uint32_t i = 0; i < n; i++) {
        if (s_strneq(s_verbs[i].name, name, VERB_NAME_MAX)) return &s_verbs[i];
    }
    return 0;
}

/* These old kernel authorities have no safe Linux equivalent in this broker.
 * Refusal is deliberate and visible; never emulate them with root credentials. */
const char *verb_linux_refusal(const char *name)
{
    if (!strcmp(name, "fs.write") || !strcmp(name, "fs.mkdir"))
        return "Linux cannot delegate the asker's filesystem confinement";
    if (!strcmp(name, "proc.kill"))
        return "PID-only kill cannot bind a Linux target across consent";
    if (!strcmp(name, "audit.read"))
        return "use way-auditlog with explicit AUDIT_READ authority";
    if (!strcmp(name, "llm.chat"))
        return "use the authenticated answer broker; no root chat proxy";
    return "verb not opted into effective-agent authority";
}
