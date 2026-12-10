/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "local_facts.h"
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
        {"what operating system am i running", OS},
        {"what is the os running", OS},
        {"what is the os running on this device", OS},
        {"what kernel am i running", KERNEL},
        {"what kernel version am i running", KERNEL},
        {"what is the kernel version", KERNEL},
        {"what os and kernel am i running", OS | KERNEL},
        {"what is the os and kernel version of this vm", OS | KERNEL},
    };
    const char *p = q->prompt;
    size_t n = q->prompt_len;
    while (n && *p == ' ') { p++; n--; }
    while (n && p[n-1] == ' ') n--;
    if (n && p[n-1] == '?') n--;
    for (size_t i = 0; i < sizeof(forms)/sizeof(forms[0]); ++i) {
        const char *text = forms[i].text;
        if (n != strlen(text)) continue;
        size_t j = 0;
        for (; j < n; ++j) {
            char c = p[j];
            if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
            if (c != text[j]) break;
        }
        if (j == n) return forms[i].facts;
    }
    return 0;
}

/* Decode one printable os-release value. No shell, interpolation or execution. */
static int display_value(char *value, char *out, size_t size)
{
    size_t n = strlen(value), used = 0;
    char quote = *value;
    if (quote == '"' || quote == '\'') {
        if (n < 2 || value[n-1] != quote) return 0;
        value[--n] = 0;
        value++;
    } else {
        quote = 0;
    }
    while (*value) {
        unsigned char c = *value++;
        if (c == '\\' && quote != '\'') {
            if (!*value) return 0;
            if (!quote || strchr("\\`$\"", *value)) c = *value++;
        } else if (c == quote || (!quote && (c == '"' || c == '\'' || c == ' '))) {
            return 0;
        }
        if (c < 0x20 || c > 0x7e || used + 1 >= size) return 0;
        out[used++] = (char)c;
    }
    out[used] = 0;
    return used != 0;
}

static int os_name(const char *primary, const char *fallback, const char *field,
                   char *out, size_t size)
{
    int flags = O_RDONLY | O_NONBLOCK | O_CLOEXEC;
    int fd = open(primary, flags);
    if (fd < 0 && errno == ENOENT) fd = open(fallback, flags);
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
    size_t keylen = strlen(field);
    char *next = data, *line;
    int found = 0;
    while ((line = strsep(&next, "\n")) != NULL) {
        if (strncmp(line, field, keylen) || line[keylen] != '=') continue;
        /* os-release defines later assignments to the same field as authoritative. */
        found = display_value(line + keylen + 1, out, size);
    }
    return found;
}

int way_ask_local_facts(const way_ask_request *q, way_ask_response *r)
{
    if (q->provider[0] || q->model[0]) return 0;
    unsigned facts = question(q);
    if (!facts) return 0;
    char name[256];
    struct utsname u;
    if ((facts & OS) && !os_name("/etc/os-release", "/usr/lib/os-release",
                                 facts == OS ? "NAME" : "PRETTY_NAME", name, sizeof(name))) {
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
    r->provenance = WAY_ASK_LOCAL_FACT;
    if ((q->flags & WAY_ASK_BRIEF) && n > 79) {
        n = 79;
        r->text[n] = 0;
        r->flags = WAY_ASK_CUT_LENGTH;
    }
    r->text_len = (unsigned)n;
    return 1;
}
