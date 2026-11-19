/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Ported from userland/servers/wayllm-broker/provider_config.c at a581659e.
 * Linux directory/file I/O replaces the old syscalls; an invalid table is refused whole. */
/*
 * WayOS — wayllm broker provider config loader (impl).
 *
 * Reads /etc/wayllm/providers.d/<name>.conf, builds an in-memory table of
 * provider_config_t entries. Each file is treated as a single
 * provider; the file's own data fields are validated rather than
 * trusting the directory layout.
 *
 * Why a custom INI variant rather than reusing waysys's declarative
 * loader: that loader is keyed on its own flat schema and doesn't
 * support the long template values we need here (a JSON request body
 * spanning ~500 chars). A standalone parser keeps the broker tightly
 * scoped and avoids cross-daemon coupling.
 */

#include "provider_config.h"
#include "protocol.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>

static void zero_buf(void *p, unsigned long n)
{
    volatile unsigned char *c = (volatile unsigned char *)p;
    while (n--) *c++ = 0;
}

static int s_strlen(const char *s) { int n = 0; while (s && s[n]) n++; return n; }

static int same_text(const char *a, const char *b)
{
    if (!a || !b) return 0;
    int i = 0;
    while (a[i] && b[i] && a[i] == b[i]) i++;
    return a[i] == '\0' && b[i] == '\0';
}

static int same_token(const char *token, uint32_t token_len,
                      const char *name)
{
    uint32_t i = 0;
    while (i < token_len && name[i] && token[i] == name[i]) i++;
    return i == token_len && name[i] == '\0';
}

int provider_config_name_valid(const char *name)
{
    if (!name || !name[0]) return 0;
    int n = 0;
    for (; name[n]; n++) {
        char c = name[n];
        if (n >= PCFG_NAME_MAX - 1 ||
            !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'))
            return 0;
    }
    return n > 0;
}

static int ends_with(const char *s, const char *suf)
{
    int sl = s_strlen(s), fl = s_strlen(suf);
    if (sl < fl) return 0;
    for (int i = 0; i < fl; i++) if (s[sl - fl + i] != suf[i]) return 0;
    return 1;
}

static int copy_exact(char *dst, const char *src, unsigned long cap)
{
    unsigned long n = 0;
    if (!dst || !src || cap == 0) return -1;
    while (src[n]) {
        if (n + 1 >= cap) return -1;
        n++;
    }
    for (unsigned long i = 0; i <= n; i++) dst[i] = src[i];
    return 0;
}

static int trim_right(char *s)
{
    int n = s_strlen(s);
    while (n > 0 && (s[n-1] == ' ' || s[n-1] == '\t' || s[n-1] == '\r'))
        s[--n] = '\0';
    return n;
}

static const char *trim_left(const char *s)
{
    while (*s == ' ' || *s == '\t') s++;
    return s;
}

/* Read the complete file into buf.  A full buffer is not proof of EOF: probe
 * one additional byte so an oversized policy cannot activate from its prefix.
 * Returns bytes read, -1 for I/O/close failure, or -2 for oversize input. */
static int read_file_all(int dirfd, const char *name, char *buf, int cap)
{
    int fd = openat(dirfd, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return -1;
    struct stat st;
    int total = 0, result = -1;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode)) goto done;
    while (total < cap) {
        ssize_t n = read(fd, buf + total, cap - total);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) goto done;
        if (n == 0) { result = total; goto done; }
        total += n;
    }
    char extra;
    result = read(fd, &extra, 1) == 0 ? total : -1;
done:
    if (close(fd)) result = -1;
    return result;
}

/* Escaped newlines keep long JSON/header values readable without introducing
 * a second continuation grammar. */
static void unescape_inplace(char *s)
{
    /* Convert \n to newline and \" to ", but leave any other escape
     * alone so JSON inside the template stays intact. */
    int r = 0, w = 0;
    while (s[r]) {
        if (s[r] == '\\' && s[r+1] == 'n') { s[w++] = '\n'; r += 2; continue; }
        if (s[r] == '\\' && s[r+1] == 't') { s[w++] = '\t'; r += 2; continue; }
        if (s[r] == '\\' && s[r+1] == '"') { s[w++] = '"';  r += 2; continue; }
        if (s[r] == '\\' && s[r+1] == '\\'){ s[w++] = '\\'; r += 2; continue; }
        s[w++] = s[r++];
    }
    s[w] = '\0';
}

static int parse_allowed_hosts(const char *text, provider_config_t *cfg)
{
    const char *p = trim_left(text);
    cfg->allowed_host_count = 0;
    if (!*p) return 0;
    for (;;) {
        if (cfg->allowed_host_count >= PCFG_ALLOWED_HOSTS_MAX) return -1;

        char *dst = cfg->allowed_hosts[cfg->allowed_host_count];
        uint32_t n = 0;
        while (*p && *p != ',') {
            if (*p == ' ' || *p == '\t') {
                while (*p == ' ' || *p == '\t') p++;
                if (*p && *p != ',') return -1;
                break;
            }
            if ((unsigned char)*p < 0x21 || n + 1 >= PCFG_HOST_MAX) return -1;
            dst[n++] = *p++;
        }
        if (n == 0) return -1;
        dst[n] = '\0';
        for (uint32_t i = 0; i < cfg->allowed_host_count; i++)
            if (same_text(cfg->allowed_hosts[i], dst)) return -1;
        cfg->allowed_host_count++;
        if (!*p) return 0;
        p = trim_left(p + 1);
        if (!*p || *p == ',') return -1;
    }
}

#define PCFG_KEY_NAME             (1u << 0)
#define PCFG_KEY_BASE_URL         (1u << 1)
#define PCFG_KEY_REQUEST_TEMPLATE (1u << 2)
#define PCFG_KEY_RESPONSE_PATH    (1u << 3)
#define PCFG_KEY_DEFAULT_MODEL    (1u << 4)
#define PCFG_KEY_KEY_NAME         (1u << 5)
#define PCFG_KEY_AUTH_HEADER      (1u << 6)
#define PCFG_KEY_ALLOWED_HOSTS    (1u << 7)
#define PCFG_KEY_MAX_OUTPUT_TOKENS (1u << 8)   /* SEC-2890 */

static int parse_one(const char *src, int len, provider_config_t *cfg)
{
    /* Walk src line by line. */
    char line[1280];
    int li = 0;
    int line_overflow = 0;
    int have_required = 0;   /* bitmap of required fields seen */
    uint32_t seen_keys = 0;

    int i = 0;
    while (i <= len) {
        if (i == len || src[i] == '\n') {
            if (line_overflow) return -5;
            line[li] = '\0';
            li = 0;
            line_overflow = 0;

            /* Strip CR/LF + leading whitespace */
            const char *p = trim_left(line);
            if (*p == '\0' || *p == '#' || *p == ';') { i++; continue; }

            /* key = value */
            const char *eq = p;
            while (*eq && *eq != '=') eq++;
            if (*eq != '=') return -3;

            const char *key_end = eq;
            while (key_end > p &&
                   (key_end[-1] == ' ' || key_end[-1] == '\t')) key_end--;
            if (key_end == p) return -3;

            char key[64];
            int kn = 0;
            for (const char *k = p; k < key_end; k++) {
                if (*k == ' ' || *k == '\t') return -3;
                if (kn + 1 >= (int)sizeof(key)) return -5;
                key[kn++] = *k;
            }
            key[kn] = '\0';

            const char *val = trim_left(eq + 1);
            char vbuf[1280];
            if (copy_exact(vbuf, val, sizeof(vbuf)) != 0) return -5;
            trim_right(vbuf);
            unescape_inplace(vbuf);

            uint32_t key_bit = 0;
            char *field = 0;
            unsigned long field_cap = 0;
            int required_bit = 0;
            if (same_text(key, "name")) {
                key_bit = PCFG_KEY_NAME; field = cfg->name;
                field_cap = sizeof(cfg->name); required_bit = 1;
            } else if (same_text(key, "base_url")) {
                key_bit = PCFG_KEY_BASE_URL; field = cfg->base_url;
                field_cap = sizeof(cfg->base_url); required_bit = 2;
            } else if (same_text(key, "request_template")) {
                key_bit = PCFG_KEY_REQUEST_TEMPLATE; field = cfg->request_template;
                field_cap = sizeof(cfg->request_template); required_bit = 4;
            } else if (same_text(key, "response_path")) {
                key_bit = PCFG_KEY_RESPONSE_PATH; field = cfg->response_path;
                field_cap = sizeof(cfg->response_path); required_bit = 8;
            } else if (same_text(key, "default_model")) {
                key_bit = PCFG_KEY_DEFAULT_MODEL; field = cfg->default_model;
                field_cap = sizeof(cfg->default_model);
            } else if (same_text(key, "key_name")) {
                key_bit = PCFG_KEY_KEY_NAME; field = cfg->key_name;
                field_cap = sizeof(cfg->key_name);
            } else if (same_text(key, "auth_header")) {
                key_bit = PCFG_KEY_AUTH_HEADER; field = cfg->auth_header;
                field_cap = sizeof(cfg->auth_header);
            } else if (same_text(key, "allowed_hosts")) {
                key_bit = PCFG_KEY_ALLOWED_HOSTS;
            } else if (same_text(key, "max_output_tokens")) {
                key_bit = PCFG_KEY_MAX_OUTPUT_TOKENS;
            } else {
                return -3;
            }

            if (seen_keys & key_bit) return -4;
            seen_keys |= key_bit;
            if (key_bit == PCFG_KEY_ALLOWED_HOSTS) {
                if (parse_allowed_hosts(vbuf, cfg) != 0) return -5;
            } else if (key_bit == PCFG_KEY_MAX_OUTPUT_TOKENS) {
                /* SEC-2890: strict decimal. A value that does not parse is a
                 * REFUSED config, not a silent 0 - a typo in the one field that
                 * bounds spending must not read as "no bound configured". */
                uint32_t n = 0;
                const char *p = vbuf;
                if (!*p) return -5;
                for (; *p; p++) {
                    if (*p < '0' || *p > '9') return -5;
                    if (n > (UINT32_MAX - (uint32_t)(*p - '0')) / 10u) return -5;          /* would overflow */
                    n = n * 10u + (uint32_t)(*p - '0');
                }
                if (n == 0) return -5;   /* 0 would mean "absent"; say a number */
                cfg->max_output_tokens = n;
            } else {
                if (copy_exact(field, vbuf, field_cap) != 0) return -5;
                if (required_bit && !field[0]) return -5;
                if (key_bit == PCFG_KEY_NAME &&
                    !provider_config_name_valid(field)) return -2;
            }
            have_required |= required_bit;
            i++;
            continue;
        }

        if (li + 1 < (int)sizeof(line)) line[li++] = src[i];
        else line_overflow = 1;
        i++;
    }
    return (have_required == 0xF) ? 0 : -1;
}

/* Request bodies have a deliberately smaller token language than the generic
 * renderer: API_KEY belongs only in the independently validated auth header.
 * Repeated known tokens are valid because provider schemas can use a value in
 * more than one field, but every request must carry the caller's prompt. */
static int request_template_valid(const char *tmpl)
{
    if (!tmpl) return 0;
    uint32_t prompt_count = 0;
    for (uint32_t i = 0; tmpl[i]; ) {
        if (tmpl[i] == '$' && tmpl[i + 1] == '{') {
            uint32_t s = i + 2;
            uint32_t e = s;
            while (tmpl[e] && tmpl[e] != '}' && (e - s) < 32) e++;
            if (tmpl[e] != '}') return 0;
            uint32_t token_len = e - s;
            if (same_token(tmpl + s, token_len, "PROMPT")) {
                prompt_count++;
            } else if (!same_token(tmpl + s, token_len, "MODEL") &&
                       !same_token(tmpl + s, token_len, "MAX_TOKENS") &&
                       !same_token(tmpl + s, token_len, "TEMPERATURE")) {
                return 0;
            }
            i = e + 1;
            continue;
        }
        i++;
    }
    return prompt_count > 0;
}

int provider_config_egress_allow(const provider_config_t *cfg,
                                  const char *host)
{
    if (!cfg || !host || cfg->allowed_host_count == 0) return 0;
    for (uint32_t i = 0; i < cfg->allowed_host_count; i++) {
        const char *a = cfg->allowed_hosts[i];
        uint32_t j = 0;
        while (a[j] && host[j] && a[j] == host[j]) j++;
        if (a[j] == '\0' && host[j] == '\0') return 1;
    }
    return 0;
}

int provider_config_reload(const char *dir, provider_config_t *table, int cap)
{
    memset(table, 0, sizeof(*table) * cap);
    DIR *d = opendir(dir);
    if (!d) return -1;
    int loaded = 0, entries = 0, failed = 0;
    struct dirent *e;
    for (;;) {
        errno = 0;
        e = readdir(d);
        if (!e) { if (errno) failed = 1; break; }
        if (++entries > 1024) { failed = 1; break; }
        if (!ends_with(e->d_name, ".conf")) continue;
        if (loaded == cap) { failed = 1; break; }
        char buf[8192];
        int n = read_file_all(dirfd(d), e->d_name, buf, sizeof(buf) - 1);
        provider_config_t c = {0};
        if (n <= 0 || memchr(buf, 0, n) || parse_one(buf, n, &c) ||
            !request_template_valid(c.request_template) ||
            same_text(c.name, "mock") || same_text(c.name, "local")) {
            failed = 1;
        }
        zero_buf(buf, sizeof(buf));
        for (int i = 0; i < loaded; ++i)
            if (same_text(table[i].name, c.name)) failed = 1;
        if (failed) break;
        c.used = 1;
        table[loaded++] = c;
    }
    if (closedir(d)) failed = 1;
    if (failed) { memset(table, 0, sizeof(*table) * cap); return -1; }
    return loaded;
}

/* Setup validates its staged file with the same parser used at startup.
 * This entry point reads no key and performs no network operation. */
int provider_config_validate_file(const char *path)
{
    char buf[8192];
    provider_config_t c = {0};
    int n = read_file_all(AT_FDCWD, path, buf, sizeof(buf) - 1);
    int bad = n <= 0 || memchr(buf, 0, n) || parse_one(buf, n, &c) ||
              !request_template_valid(c.request_template) ||
              same_text(c.name, "mock") || same_text(c.name, "local");
    zero_buf(buf, sizeof(buf));
    memset(&c, 0, sizeof(c));
    return bad ? -1 : 0;
}

static int append_byte(char *out, uint32_t cap, uint32_t *op, char c)
{
    if (*op + 1 >= cap) { *op = cap + 1; return -1; }
    out[(*op)++] = c;
    return 0;
}

static int append_str(char *out, uint32_t cap, uint32_t *op,
                       const char *s, uint32_t n)
{
    for (uint32_t i = 0; i < n && s && s[i]; i++)
        if (append_byte(out, cap, op, s[i]) < 0) return -1;
    return 0;
}

static int append_json_escaped(char *out, uint32_t cap, uint32_t *op,
                                const char *src, uint32_t n)
{
    for (uint32_t i = 0; i < n; i++) {
        char c = src[i];
        int rc = 0;
        switch (c) {
            case '\\': rc = append_byte(out, cap, op, '\\'); if (!rc) rc = append_byte(out, cap, op, '\\'); break;
            case '"':  rc = append_byte(out, cap, op, '\\'); if (!rc) rc = append_byte(out, cap, op, '"');  break;
            case '\n': rc = append_byte(out, cap, op, '\\'); if (!rc) rc = append_byte(out, cap, op, 'n');  break;
            case '\r': rc = append_byte(out, cap, op, '\\'); if (!rc) rc = append_byte(out, cap, op, 'r');  break;
            case '\t': rc = append_byte(out, cap, op, '\\'); if (!rc) rc = append_byte(out, cap, op, 't');  break;
            case '\b': rc = append_byte(out, cap, op, '\\'); if (!rc) rc = append_byte(out, cap, op, 'b');  break;
            case '\f': rc = append_byte(out, cap, op, '\\'); if (!rc) rc = append_byte(out, cap, op, 'f');  break;
            default:
                if ((unsigned char)c < 0x20) rc = append_byte(out, cap, op, ' ');
                else                          rc = append_byte(out, cap, op, c);
        }
        if (rc < 0) return -1;
    }
    return 0;
}

static int append_dec(char *out, uint32_t cap, uint32_t *op, uint32_t v)
{
    char buf[16];
    int n = 0;
    if (v == 0) buf[n++] = '0';
    while (v > 0 && n < (int)sizeof(buf)) { buf[n++] = (char)('0' + v % 10); v /= 10; }
    for (int k = n - 1; k >= 0; k--)
        if (append_byte(out, cap, op, buf[k]) < 0) return -1;
    return 0;
}

int provider_config_render(const char *tmpl,
                            const char *prompt, uint32_t prompt_len,
                            const char *model,
                            uint32_t max_tokens, uint32_t temperature_q8,
                            const char *api_key,
                            char *out, uint32_t cap)
{
    if (!tmpl || !out || cap == 0) return -1;
    uint32_t op = 0;

    for (uint32_t i = 0; tmpl[i]; ) {
        if (tmpl[i] == '$' && tmpl[i+1] == '{') {
            uint32_t s = i + 2;
            uint32_t e = s;
            while (tmpl[e] && tmpl[e] != '}' && (e - s) < 32) e++;
            if (tmpl[e] != '}') return -1;
            uint32_t tlen = e - s;
            const char *t = tmpl + s;

            if (tlen == 6 && t[0]=='P' && t[1]=='R' && t[2]=='O' &&
                t[3]=='M' && t[4]=='P' && t[5]=='T') {
                if (append_json_escaped(out, cap, &op, prompt, prompt_len) < 0) return -1;
            } else if (tlen == 5 && t[0]=='M' && t[1]=='O' && t[2]=='D' &&
                       t[3]=='E' && t[4]=='L') {
                if (model && *model)
                    if (append_json_escaped(out, cap, &op, model,
                                            (uint32_t)s_strlen(model)) < 0)
                        return -1;
            } else if (tlen == 10 && t[0]=='M' && t[1]=='A' && t[2]=='X' &&
                       t[3]=='_' && t[4]=='T' && t[5]=='O' && t[6]=='K' &&
                       t[7]=='E' && t[8]=='N' && t[9]=='S') {
                if (append_dec(out, cap, &op, max_tokens ? max_tokens : 256) < 0) return -1;
            } else if (tlen == 11 && t[0]=='T' && t[1]=='E' && t[2]=='M' &&
                       t[3]=='P' && t[4]=='E' && t[5]=='R' && t[6]=='A' &&
                       t[7]=='T' && t[8]=='U' && t[9]=='R' && t[10]=='E') {
                /* temperature: emit "0.NN" rendered from q8 fixed-point. */
                if (temperature_q8 > WAYLLM_TEMPERATURE_Q8_MAX) return -1;
                uint32_t pct = (temperature_q8 * 100u) / 256u;
                if (pct == 100) {
                    if (append_str(out, cap, &op, "1.00", 4) < 0) return -1;
                    i = e + 1;
                    continue;
                }
                if (append_byte(out, cap, &op, '0') < 0) return -1;
                if (append_byte(out, cap, &op, '.') < 0) return -1;
                if (append_byte(out, cap, &op, (char)('0' + pct / 10)) < 0) return -1;
                if (append_byte(out, cap, &op, (char)('0' + pct % 10)) < 0) return -1;
            } else if (tlen == 7 && t[0]=='A' && t[1]=='P' && t[2]=='I' &&
                       t[3]=='_' && t[4]=='K' && t[5]=='E' && t[6]=='Y') {
                if (api_key && *api_key)
                    if (append_str(out, cap, &op, api_key, (uint32_t)s_strlen(api_key)) < 0) return -1;
            } else {
                return -1;
            }
            i = e + 1;
            continue;
        }
        if (append_byte(out, cap, &op, tmpl[i]) < 0) return -1;
        i++;
    }

    if (op >= cap) return -1;
    out[op] = '\0';
    return (int)op;
}

/* SEC-2890. See provider_config.h for the ruling this implements. */
int provider_config_admit_output_tokens(const provider_config_t *cfg,
                                        uint32_t requested,
                                        uint32_t *effective)
{
    if (!cfg || !effective) return -1;

    /* L1-091 §4 (via L1-287): an UNCONFIGURED paid provider is refused in
     * EVERY build mode - an unset ceiling is not a license to spend under a
     * built-in default, it is a provider the operator never budgeted.  The
     * old code admitted it under the default-256 bound (33dcca36's shape);
     * the ruling replaces that with refusal so WAYLLM_ERR_QUOTA_EXCEEDED
     * gains its first producer and a silent spend path closes. */
    if (cfg->max_output_tokens == 0) return -1;
    uint32_t ceiling = cfg->max_output_tokens;

    /* A request of 0 states no preference, and ZERO MEANS 256 EVERYWHERE
     * (the same L1-091 §4 ruling; see provider_local.c for the matching
     * arm).  Take the renderer's own 256, or the ceiling when the operator
     * configured a tighter one - refusing "you choose" on a provider
     * deliberately budgeted below 256 would make a correct configuration
     * unusable. */
    uint32_t want = requested;
    if (want == 0) {
        want = (ceiling < PCFG_DEFAULT_MAX_OUTPUT_TOKENS)
                   ? ceiling : PCFG_DEFAULT_MAX_OUTPUT_TOKENS;
    }

    /* A STATED request over the ceiling is refused and never clamped: sending
     * fewer tokens than asked for answers a different question silently, and
     * afterwards "the bound held" is indistinguishable from "the caller asked
     * for less". */
    if (want > ceiling) return -1;

    *effective = want;
    return 0;
}
