/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "local_facts.h"
#include "../compat/way_utf8.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>

enum fact { OS = 1, KERNEL = 2 };
static unsigned question(const way_ask_request *q)
{
    static const struct { const char *text; unsigned facts; } forms[] = {
        {"what os am i running", OS},
        {"which os am i running", OS},
        {"what os is this vm running", OS},
        {"what os is running on this machine", OS},
        {"what's the os", OS},
        {"what operating system am i running", OS},
        {"what is the os running", OS},
        {"what is the os running on this device", OS},
        {"what kernel am i running", KERNEL},
        {"what kernel version am i running", KERNEL},
        {"what is the kernel version", KERNEL},
        {"what is my kernel version", KERNEL},
        {"what is the kernel version of this vm", KERNEL},
        {"what os and kernel am i running", OS | KERNEL},
        {"what os and kernel version am i running", OS | KERNEL},
        {"what os and kernel is this vm running", OS | KERNEL},
        {"what os and kernel is the vm running", OS | KERNEL},
        {"what is the os and kernel version of this vm", OS | KERNEL},
    };
    size_t n = q->prompt_len;
    const char *p = q->prompt;
    while (n && p[n - 1] == ' ') n--;
    if (n && p[n - 1] == '.') n--;
    else while (n && p[n - 1] == '?') n--;
    while (n && p[n - 1] == ' ') n--;
    char normalized[96];  /* Longer than every complete form above. */
    size_t used = 0;
    for (size_t i = 0; i < n; ++i) {
        char c = p[i];
        if (c == ' ' && (!used || normalized[used - 1] == ' ')) continue;
        if (used + 1 >= sizeof(normalized)) return 0;
        normalized[used++] = (c >= 'A' && c <= 'Z') ? c + ('a' - 'A') : c;
    }
    normalized[used] = 0;
    for (size_t i = 0; i < sizeof(forms)/sizeof(forms[0]); ++i)
        if (!strcmp(forms[i].text, normalized)) return forms[i].facts;
    return 0;
}

/* Decode one UTF-8 field: success, empty (0), or malformed (-1).
 * Terminal control and direction characters go through the same safe renderer as all answers. */
static int display_value(char *value, char *out, size_t size)
{
    size_t n = strlen(value), used = 0;
    while (n && (value[n - 1] == ' ' || value[n - 1] == '\t' || value[n - 1] == '\r'))
        value[--n] = 0;
    char quote = *value;
    if (quote == '"' || quote == '\'') {
        if (n < 2 || value[n-1] != quote) return -1;
        value[--n] = 0;
        value++;
    } else {
        quote = 0;
    }
    while (*value) {
        unsigned char c = *value++;
        if (c == '\\' && quote != '\'') {
            if (!*value) return -1;
            if (!quote || strchr("\\`$\"", *value)) c = *value++;
        } else if (c == quote || (!quote && (c == '"' || c == '\'' || c == ' '))) {
            return -1;
        }
        if (c < 0x20 || c == 0x7f || used + 1 >= size) return -1;
        out[used++] = (char)c;
    }
    for (unsigned i = 0; i < used;) {
        int count = way_utf8_sequence_length(out, (uint32_t)used, i);
        if (count < 0) return -1;
        i += (unsigned)count;
    }
    out[used] = 0;
    return used != 0;
}

/* Two 255-byte fields, a separating space and a terminator. */
enum { FIELD_CAP = 256, OS_CAP = 2 * FIELD_CAP };
static int os_name(char out[OS_CAP])
{
    int flags = O_RDONLY | O_NONBLOCK | O_CLOEXEC;
    int fd = open("/etc/os-release", flags);
    if (fd < 0 && errno == ENOENT) fd = open("/usr/lib/os-release", flags);
    if (fd < 0) return 0;
    char data[16385];
    struct stat st;
    ssize_t used = 0;
    if (!fstat(fd, &st) && S_ISREG(st.st_mode)) {
        while (used < (ssize_t)sizeof(data)) {
            ssize_t bytes = read(fd, data + used, sizeof(data) - (size_t)used);
            if (bytes < 0 && errno == EINTR) continue;
            if (bytes < 0) { used = -1; break; }
            if (!bytes) break;
            used += bytes;
        }
    }
    close(fd);
    if (used <= 0 || used >= (ssize_t)sizeof(data) || memchr(data, 0, (size_t)used)) return 0;
    data[used] = 0;
    char *pretty = NULL, *name = NULL, *version = NULL, *version_id = NULL;
    char *next = data, *line;
    while ((line = strsep(&next, "\n")) != NULL) {
        /* A later assignment to the same os-release field wins. */
        if (!strncmp(line, "PRETTY_NAME=", 12)) pretty = line + 12;
        else if (!strncmp(line, "NAME=", 5)) name = line + 5;
        else if (!strncmp(line, "VERSION=", 8)) version = line + 8;
        else if (!strncmp(line, "VERSION_ID=", 11)) version_id = line + 11;
    }
    if (pretty) {
        int status = display_value(pretty, out, FIELD_CAP);
        if (status != 0) return status > 0;
    }
    if (!name || display_value(name, out, FIELD_CAP) <= 0) return 0;
    char *end = out + strlen(out);
    char *versions[] = {version, version_id};
    for (size_t i = 0; i < sizeof(versions)/sizeof(versions[0]); ++i) {
        if (!versions[i]) continue;
        int status = display_value(versions[i], end + 1, FIELD_CAP);
        if (status < 0) return 0;
        if (status) { *end = ' '; break; }
    }
    return 1;
}

int way_ask_local_facts(const way_ask_request *q, way_ask_response *r)
{
    if (q->provider[0] || q->model[0]) return 0;
    unsigned facts = question(q);
    if (!facts) return 0;
    char name[OS_CAP];
    struct utsname u;
    if ((facts & OS) && !os_name(name)) {
        way_ask_error(r, WAYLLM_ERR_INTERNAL, "local operating system information unavailable");
        return 1;
    }
    if ((facts & KERNEL) && (uname(&u) || !u.release[0])) {
        way_ask_error(r, WAYLLM_ERR_INTERNAL, "local running kernel information unavailable");
        return 1;
    }
    int n;
    if (facts == OS) n = snprintf(r->text, sizeof(r->text), "Operating system: %s", name);
    else if (facts == KERNEL) n = snprintf(r->text, sizeof(r->text), "Running kernel: %s", u.release);
    else n = snprintf(r->text, sizeof(r->text), "Operating system: %s\nRunning kernel: %s", name, u.release);
    if (n < 0 || (size_t)n >= sizeof(r->text)) {
        way_ask_error(r, WAYLLM_ERR_OVERSIZE, "local facts exceed the answer limit");
        return 1;
    }
    if ((q->flags & WAY_ASK_BRIEF) && n > 79) {
        /* A partial OS name or release number would identify the wrong system. */
        char *second = strchr(r->text, '\n');
        if (second && second - r->text <= 79) {
            n = (int)(second - r->text);
            *second = 0;
        } else if (second && strlen(second + 1) <= 79) {
            n = (int)strlen(second + 1);
            memmove(r->text, second + 1, (size_t)n + 1);
        } else {
            way_ask_error(r, WAYLLM_ERR_OVERSIZE, "local facts exceed brief view; retry without --brief");
            return 1;
        }
        r->flags = WAY_ASK_CUT_LENGTH;
    }
    r->provenance = WAY_ASK_LOCAL_FACT;
    r->text_len = (unsigned)n;
    return 1;
}
