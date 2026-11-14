/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * wayagent verb handlers.
 *
 * Origin: userland/servers/wayagent/verb_handlers.c of the old WayOS tree at
 * commit a581659e: fs.read, fs.list, fs.stat, proc.list, sys.uptime,
 * sys.meminfo and service.restart.  Each old handler wrapped one of that
 * kernel's system calls; each one here wraps the Linux equivalent.
 *
 * A handler fills verb_result_t and returns 0 on success, negative when the
 * verb did not run.  A verb's own failure (no such file) is reported in
 * result->status.
 *
 * Changed in the port:
 *   - Paths may be as long as the request's argument (the old 63-byte cap was
 *     a local buffer), and output may be VERB_OUTPUT_MAX bytes.
 *   - fs.read and fs.list work only on regular files and directories, looked
 *     at before they are opened for reading: on Linux a path can name a
 *     device or a FIFO, and opening those can block or act.
 *   - fs.list separates names with a newline, not a space: names with spaces
 *     are ordinary here.
 *   - fs.stat reports "size=N type=T"; the old one printed the size alone,
 *     which it had to count by reading the file.
 *   - service.restart no longer writes a request file for init: it calls the
 *     executor (restart_executor.h).
 */
#define _GNU_SOURCE
#include "verb_registry.h"
#include "restart_executor.h"
#include "../compat/way_proc.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int fail(verb_result_t *out, int32_t status, const char *msg)
{
    out->status = status;
    snprintf(out->error_msg, sizeof out->error_msg, "%s", msg);
    return -1;
}

/* Read a path from `arg`: it must be absolute, and ends at the argument's
 * length or its first NUL.  Many verbs share this same gate. */
static int extract_path(const char *arg, uint32_t arg_len,
                         char *out, uint32_t out_cap)
{
    if (!arg || arg_len == 0 || arg[0] != '/') return -1;
    uint32_t i = 0;
    for (; i < arg_len && i + 1 < out_cap && arg[i]; i++) out[i] = arg[i];
    out[i] = '\0';
    return (int)i;
}

/* Open a regular file or a directory for reading, for the request's asker.
 * The object is looked at first through a descriptor that grants nothing,
 * then that same object is opened and judged with the asker's credentials:
 * the asker reads through the gate only what it could open itself.  Returns
 * the descriptor, or -1 with *out filled. */
static int open_for_asker(const char *verb, const char *path, struct stat *st,
                          verb_result_t *out)
{
    char msg[64], link[40];
    int look = open(path, O_PATH | O_CLOEXEC |
                    (!strcmp(verb, "log.read") ? O_NOFOLLOW : 0));
    if (look < 0) {
        snprintf(msg, sizeof msg, "%s: open failed", verb);
        return fail(out, WAYAGENT_ERR_DISPATCH, msg);
    }
    if (fstat(look, st) != 0 || (!S_ISREG(st->st_mode) && !S_ISDIR(st->st_mode))) {
        close(look);
        snprintf(msg, sizeof msg, "%s: not a file or a directory", verb);
        return fail(out, WAYAGENT_ERR_DISPATCH, msg);
    }
    snprintf(link, sizeof link, "/proc/self/fd/%d", look);
    int fd = open(link, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    close(look);
    if (fd < 0) {
        snprintf(msg, sizeof msg, "%s: open failed", verb);
        return fail(out, WAYAGENT_ERR_DISPATCH, msg);
    }
    if (wayagent_observe_fd_admit(fd) != 0) {
        close(fd);
        snprintf(msg, sizeof msg, "%s: the asker may not read this path", verb);
        return fail(out, WAYAGENT_ERR_POLICY_DENY, msg);
    }
    return fd;
}

/* ----------------- fs.read ---------------------------------------- */
int verb_fs_read(const char *arg, uint32_t arg_len, verb_result_t *out)
{
    char path[WAYAGENT_ARG_MAX + 1];
    struct stat st;
    if (extract_path(arg, arg_len, path, sizeof(path)) < 0)
        return fail(out, WAYAGENT_ERR_BAD_REQUEST,
                    "fs.read: arg must be absolute path");
    int fd = open_for_asker("fs.read", path, &st, out);
    if (fd < 0)
        return -1;
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        return fail(out, WAYAGENT_ERR_DISPATCH, "fs.read: not a regular file");
    }
    size_t cap = sizeof(out->output) - 1, have = 0;
    for (;;) {
        /* one byte past the cap tells a cut file from one that just fits */
        char extra;
        ssize_t n = have < cap ? read(fd, out->output + have, cap - have)
                               : read(fd, &extra, 1);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0) {
            close(fd);
            return fail(out, WAYAGENT_ERR_DISPATCH, "fs.read: read failed");
        }
        if (n == 0)
            break;
        if (have == cap) {
            out->cut = 1;
            break;
        }
        have += (size_t)n;
    }
    close(fd);
    out->output[have] = '\0';
    out->output_len = (uint32_t)have;
    out->status = WAYAGENT_OK;
    return 0;
}

/* ----------------- fs.list ---------------------------------------- */
int verb_fs_list(const char *arg, uint32_t arg_len, verb_result_t *out)
{
    char path[WAYAGENT_ARG_MAX + 1];
    struct stat st;
    if (extract_path(arg, arg_len, path, sizeof(path)) < 0)
        return fail(out, WAYAGENT_ERR_BAD_REQUEST,
                    "fs.list: arg must be absolute path");
    int fd = open_for_asker("fs.list", path, &st, out);
    if (fd < 0)
        return -1;
    DIR *dir = S_ISDIR(st.st_mode) ? fdopendir(fd) : NULL;
    if (!dir) {
        close(fd);
        return fail(out, WAYAGENT_ERR_DISPATCH, "fs.list: not a directory");
    }
    /* One name per line; a name that does not fit whole is left out and the
     * result marked cut. */
    uint32_t op = 0;
    uint32_t cap = sizeof(out->output) - 1;
    struct dirent *de;
    while ((de = readdir(dir)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        size_t len = strlen(de->d_name);
        if (op + len + (op ? 1u : 0u) > cap) {
            out->cut = 1;
            break;
        }
        if (op)
            out->output[op++] = '\n';
        memcpy(out->output + op, de->d_name, len);
        op += (uint32_t)len;
    }
    closedir(dir);
    out->output[op] = '\0';
    out->output_len = op;
    out->status = WAYAGENT_OK;
    return 0;
}

/* ----------------- fs.stat ---------------------------------------- */
int verb_fs_stat(const char *arg, uint32_t arg_len, verb_result_t *out)
{
    char path[WAYAGENT_ARG_MAX + 1];
    struct stat st;
    if (extract_path(arg, arg_len, path, sizeof(path)) < 0)
        return fail(out, WAYAGENT_ERR_BAD_REQUEST,
                    "fs.stat: arg must be absolute path");
    /* The size is read from the one descriptor that was judged for the
     * asker, never from a second look at the path. */
    int fd = open_for_asker("fs.stat", path, &st, out);
    if (fd < 0)
        return -1;
    close(fd);
    out->output_len = (uint32_t)snprintf(out->output, sizeof(out->output),
                                         "size=%llu type=%s",
                                         (unsigned long long)st.st_size,
                                         S_ISDIR(st.st_mode) ? "dir" : "file");
    out->status = WAYAGENT_OK;
    return 0;
}

/* ----------------- proc.list -------------------------------------- *
 * The old handler rendered a count, not a table, and so does this one: a
 * table of every process is more than some askers may see for themselves. */
int verb_proc_list(const char *arg, uint32_t arg_len, verb_result_t *out)
{
    (void)arg; (void)arg_len;
    DIR *dir = opendir("/proc");
    if (!dir)
        return fail(out, WAYAGENT_ERR_DISPATCH, "proc.list: /proc unavailable");
    unsigned long count = 0;
    struct dirent *de;
    while ((de = readdir(dir)) != NULL) {
        const char *p = de->d_name;
        while (*p >= '0' && *p <= '9') p++;
        if (p != de->d_name && *p == '\0')
            count++;
    }
    closedir(dir);
    out->output_len = (uint32_t)snprintf(out->output, sizeof(out->output),
                                         "processes=%lu", count);
    out->status = WAYAGENT_OK;
    return 0;
}

/* ----------------- sys.uptime ------------------------------------- */
int verb_sys_uptime(const char *arg, uint32_t arg_len, verb_result_t *out)
{
    (void)arg; (void)arg_len;
    uint64_t ms = way_clock_ms();
    if (!ms)
        return fail(out, WAYAGENT_ERR_DISPATCH, "sys.uptime: no clock");
    out->output_len = (uint32_t)snprintf(out->output, sizeof(out->output),
                                         "%llu", (unsigned long long)ms);
    out->status = WAYAGENT_OK;
    return 0;
}

/* ----------------- sys.meminfo ------------------------------------ */
int verb_sys_meminfo(const char *arg, uint32_t arg_len, verb_result_t *out)
{
    (void)arg; (void)arg_len;
    unsigned long long total = 0, mfree = 0, avail = 0;
    int seen = 0;
    char line[128];
    FILE *f = fopen("/proc/meminfo", "re");
    if (!f)
        return fail(out, WAYAGENT_ERR_DISPATCH, "sys.meminfo: unavailable");
    while (fgets(line, sizeof line, f)) {
        if (sscanf(line, "MemTotal: %llu kB", &total) == 1) seen |= 1;
        else if (sscanf(line, "MemFree: %llu kB", &mfree) == 1) seen |= 2;
        else if (sscanf(line, "MemAvailable: %llu kB", &avail) == 1) seen |= 4;
    }
    fclose(f);
    if ((seen & 3) != 3)
        return fail(out, WAYAGENT_ERR_DISPATCH, "sys.meminfo: unreadable");
    out->output_len = (uint32_t)snprintf(out->output, sizeof(out->output),
                                         "total=%llu free=%llu available=%llu",
                                         total, mfree, avail);
    out->status = WAYAGENT_OK;
    return 0;
}

/* ----------------- service.restart -------------------------------- *
 * One reviewed action whose exact service name is on the consent card.  The
 * gate lets this handler run only inside the approved card's claim. */
int verb_service_restart(const char *arg, uint32_t arg_len, verb_result_t *out)
{
    char name[24], why[64] = "";
    if (!wayagent_service_name_ok(arg, arg_len))
        return fail(out, WAYAGENT_ERR_BAD_REQUEST, "invalid service name");
    memcpy(name, arg, arg_len);
    name[arg_len] = '\0';
    if (way_restart_exec(name, why, sizeof why) != 0)
        return fail(out, WAYAGENT_ERR_DISPATCH,
                    why[0] ? why : "restart request failed");
    out->output_len = (uint32_t)snprintf(out->output, sizeof(out->output),
                                         "restart accepted for %s", name);
    out->status = WAYAGENT_OK;
    return 0;
}

/* Old log.read/pkg.list/kstats.read names, Linux objects. Reads of user
 * objects still cross open_for_asker; the real backend refuses that proxy. */
int verb_log_read(const char *arg, uint32_t n, verb_result_t *out)
{
    if (n <= 9 || n > WAYAGENT_ARG_MAX || memcmp(arg, "/var/log/", 9) ||
        memmem(arg, n, "..", 2) || memchr(arg + 9, '/', n - 9) || memchr(arg, 0, n))
        return fail(out, WAYAGENT_ERR_BAD_REQUEST, "log.read: require one filename under /var/log/");
    char path[WAYAGENT_ARG_MAX + 1];
    memcpy(path, arg, n); path[n] = 0;
    struct stat st;
    int fd = open_for_asker("log.read", path, &st, out);
    if (fd < 0) return -1;
    if (!S_ISREG(st.st_mode)) { close(fd); return fail(out, WAYAGENT_ERR_DISPATCH, "log.read: not a regular log"); }
    size_t cap = sizeof out->output - 1;
    off_t offset = st.st_size > (off_t)cap ? st.st_size - (off_t)cap : 0;
    ssize_t got;
    do { got = pread(fd, out->output, cap, offset); } while (got < 0 && errno == EINTR);
    close(fd);
    if (got < 0) return fail(out, WAYAGENT_ERR_DISPATCH, "log.read: read failed");
    size_t from = 0;
    if (offset) {
        char *nl = memchr(out->output, '\n', got);
        if (nl && nl + 1 < out->output + got) from = nl + 1 - out->output;
        out->cut = 1;
    }
    out->output_len = (size_t)got - from;
    memmove(out->output, out->output + from, out->output_len);
    out->output[out->output_len] = 0; out->status = 0;
    return 0;
}
int verb_pkg_list(const char *arg, uint32_t n, verb_result_t *out)
{
    (void)arg;
    if (n) return fail(out, WAYAGENT_ERR_BAD_REQUEST, "pkg.list takes no argument");
    struct stat st;
    int fd = open_for_asker("pkg.list", "/var/lib/dpkg/status", &st, out);
    if (fd < 0) return -1;
    FILE *f = fdopen(fd, "r");
    if (!f) { close(fd); return fail(out, WAYAGENT_ERR_DISPATCH, "package database unavailable"); }
    char line[512], name[256] = "";
    size_t used = 0;
    while (fgets(line, sizeof line, f)) {
        if (!strncmp(line, "Package: ", 9)) {
            size_t len = strcspn(line + 9, "\n");
            if (len >= sizeof name) { fclose(f); return fail(out, -1, "package name too long"); }
            memcpy(name, line + 9, len); name[len] = 0;
        } else if (!strcmp(line, "Status: install ok installed\n") && name[0]) {
            size_t len = strlen(name);
            if (used + len + 1 >= sizeof out->output) { out->cut = 1; break; }
            memcpy(out->output + used, name, len); used += len;
            out->output[used++] = '\n'; name[0] = 0;
        } else if (line[0] == '\n') name[0] = 0;
    }
    int bad = ferror(f); fclose(f);
    if (bad) return fail(out, WAYAGENT_ERR_DISPATCH, "package database read failed");
    out->output[used] = 0; out->output_len = used; out->status = 0;
    return 0;
}
int verb_kstats_read(const char *arg, uint32_t n, verb_result_t *out)
{
    (void)arg;
    if (n) return fail(out, WAYAGENT_ERR_BAD_REQUEST, "kstats.read takes no argument");
    FILE *f = fopen("/proc/stat", "re");
    if (!f) return fail(out, WAYAGENT_ERR_DISPATCH, "kernel counters unavailable");
    char line[1024]; size_t used = 0;
    while (fgets(line, sizeof line, f)) {
        if (strncmp(line, "cpu ", 4) && strncmp(line, "ctxt ", 5) &&
            strncmp(line, "processes ", 10) && strncmp(line, "procs_running ", 14) &&
            strncmp(line, "procs_blocked ", 14)) continue;
        size_t len = strlen(line);
        if (used + len >= sizeof out->output) { out->cut = 1; break; }
        memcpy(out->output + used, line, len); used += len;
    }
    int bad = ferror(f); fclose(f);
    if (bad) return fail(out, WAYAGENT_ERR_DISPATCH, "kernel counters unreadable");
    out->output[used] = 0; out->output_len = used; out->status = 0;
    return 0;
}
