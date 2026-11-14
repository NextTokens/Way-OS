/* SPDX-License-Identifier: GPL-3.0-or-later */
/* ExecStopPost supervisor: put the kernel's cgroup counters on its audit chain. */
#include "../compat/way_audit.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static unsigned long long counter(const char *group, const char *file, const char *key)
{
    char path[512], name[80];
    unsigned long long value;
    if (snprintf(path, sizeof path, "/sys/fs/cgroup%s/%s", group, file) >= (int)sizeof path)
        exit(1);
    FILE *f = fopen(path, "re");
    if (!f) exit(1);
    while (fscanf(f, "%79s %llu", name, &value) == 2) {
        if (!strcmp(name, key)) { fclose(f); return value; }
    }
    fclose(f);
    exit(1);
}
int main(void)
{
    char line[400], group[384] = "", value[160];
    FILE *f = fopen("/proc/self/cgroup", "re");
    if (!f) return 1;
    while (fgets(line, sizeof line, f))
        if (!strncmp(line, "0::/", 4)) {
            if (strlen(line + 3) >= sizeof group) return 1;
            strcpy(group, line + 3);
            group[strcspn(group, "\n")] = 0;
        }
    fclose(f);
    if (!group[0] || strstr(group, "..")) return 1;
    unsigned long long memory = counter(group, "memory.events", "max");
    unsigned long long oom = counter(group, "memory.events", "oom_kill");
    unsigned long long tasks = counter(group, "pids.events", "max");
    unsigned long long cpu = counter(group, "cpu.stat", "nr_throttled");
    const char *unit = strrchr(group, '/');
    snprintf(value, sizeof value, "unit=%.32s mem=%llu oom=%llu pids=%llu cpu=%llu",
             unit ? unit + 1 : group, memory, oom, tasks, cpu);
    if (way_audit_emit(WAUD_AGENT, memory || tasks ? WAUD_WARN : WAUD_INFO,
                        "wayagent.quota", value) < 0) return 1;
    printf("WAY-QUOTA %s\n", value);
    return 0;
}
