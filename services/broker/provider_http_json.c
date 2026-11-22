/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Port of userland/servers/wayllm-broker/provider_http_json.c and keyring.c
 * at a581659e. The policy/render/extract order is retained. Distribution
 * libcurl/OpenSSL replaces the old socket, resolver, HTTP and BearSSL wrapper.
 * Keys are service-owned runtime credentials, never values in configuration. */
#define _GNU_SOURCE
#include "provider.h"
#include "json_simple.h"
#include "../compat/way_proc.h"
#include <curl/curl.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define HTTP_MAX 65536u
struct body { char data[HTTP_MAX + 1]; size_t len; int oversize; };
static size_t receive_body(char *data, size_t size, size_t count, void *opaque)
{
    struct body *b = opaque;
    if (size && count > (HTTP_MAX - b->len) / size) { b->oversize = 1; return 0; }
    size_t n = size * count;
    memcpy(b->data + b->len, data, n); b->len += n;
    return n;
}
static int name_safe(const char *s)
{
    if (!*s || !strcmp(s, ".") || !strcmp(s, "..")) return 0;
    for (; *s; ++s)
        if (!((*s >= 'a' && *s <= 'z') || (*s >= 'A' && *s <= 'Z') ||
              (*s >= '0' && *s <= '9') || *s == '-' || *s == '_' || *s == '.')) return 0;
    return 1;
}
static int read_key(const char *dir, const char *name, char key[129])
{
    if (!dir || !name_safe(name)) return -1;
    int d = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (d < 0) return -1;
    int fd = openat(d, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    close(d);
    if (fd < 0) return -1;
    struct stat st;
    int ok = !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_uid == geteuid() &&
             !(st.st_mode & 077) && st.st_size > 0 && st.st_size <= 128;
    ssize_t n = ok ? read(fd, key, 129) : -1;
    close(fd);
    if (n <= 0 || n > 128) return -1;
    /* Accept the trailing newline systemd credential files commonly contain. */
    if (key[n - 1] == '\n') --n;
    if (!n) return -1;
    for (int i = 0; i < n; ++i) if ((unsigned char)key[i] < 0x21 || (unsigned char)key[i] > 0x7e) return -1;
    key[n] = 0;
    return 0;
}
int provider_http_key_ready(const provider_config_t *cfg, const char *keys)
{
    if (!cfg->key_name[0]) return 1;
    char key[129] = {0};
    int ready = read_key(keys, cfg->key_name, key) == 0;
    explicit_bzero(key, sizeof(key));
    return ready;
}
/* Header fields cannot override framing, routing or libcurl's request machinery. */
static int header_safe(const char *s)
{
    const char *colon = strchr(s, ':');
    if (!colon || colon == s) return 0;
    for (const char *p = s; p < colon; ++p)
        if (!( (*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
               (*p >= '0' && *p <= '9') || *p == '-')) return 0;
    const char *blocked[] = {"host", "content-length", "transfer-encoding", "connection",
                            "trailer", "upgrade", "expect", "proxy-authorization", NULL};
    for (int i = 0; blocked[i]; ++i)
        if (strlen(blocked[i]) == (size_t)(colon-s) && !strncasecmp(s, blocked[i], colon-s)) return 0;
    for (const char *p = colon + 1; *p; ++p)
        if ((unsigned char)*p < 0x20 || (unsigned char)*p > 0x7e) return 0;
    return 1;
}
static int auth_template_valid(const provider_config_t *cfg)
{
    int count = 0;
    for (const char *p = cfg->auth_header; *p; ++p) {
        if (*p == '$' && p[1] == '{') {
            if (strncmp(p, "${API_KEY}", 10)) return 0;
            ++count; p += 9;
        }
    }
    return cfg->key_name[0] ? count == 1 : count == 0;
}
void provider_http_json(const provider_config_t *cfg, const way_ask_request *q,
                        way_ask_response *r, const char *keys, const char *ca)
{
    uint32_t tokens;
    if (provider_config_admit_output_tokens(cfg, q->max_tokens, &tokens)) {
        way_ask_error(r, WAYLLM_ERR_QUOTA_EXCEEDED, cfg->max_output_tokens ?
                      "requested output tokens exceed provider budget" :
                      "provider has no output-token budget configured");
        return;
    }
    CURLU *url = curl_url(); CURL *c = NULL;
    struct curl_slist *headers = NULL;
    char *host = NULL, *scheme = NULL, *part = NULL;
    char key[129] = {0}, auth[PCFG_HEADER_MAX + 128] = {0};
    char request[32768] = {0}, answer[HTTP_MAX + 1] = {0};
    struct body body = {0};
    int error = WAYLLM_ERR_BAD_REQUEST;
    const char *why = "invalid provider configuration";
    if (!url || curl_url_set(url, CURLUPART_URL, cfg->base_url, 0) ||
        curl_url_get(url, CURLUPART_HOST, &host, 0) ||
        curl_url_get(url, CURLUPART_SCHEME, &scheme, 0)) goto done;
    if (strcmp(scheme, "https")) { why = "provider requires HTTPS"; goto done; }
    const CURLUPart forbidden[] = {CURLUPART_USER, CURLUPART_PASSWORD, CURLUPART_FRAGMENT};
    for (unsigned i = 0; i < sizeof(forbidden)/sizeof(forbidden[0]); ++i) {
        if (!curl_url_get(url, forbidden[i], &part, 0)) goto done;
    }
    if (!provider_config_egress_allow(cfg, host)) {
        error = WAYLLM_ERR_DENIED; why = "provider host refused by allow-list"; goto done;
    }
    if (!auth_template_valid(cfg)) goto done;
    if (cfg->key_name[0] && read_key(keys, cfg->key_name, key)) {
        error = WAYLLM_ERR_NOT_CONFIGURED;
        why = "AI not configured. Provider credential is missing or unsafe."; goto done;
    }
    if (provider_config_render(cfg->auth_header, "", 0, "", 0, 0, key, auth, sizeof(auth)) < 0)
        goto done;
    headers = curl_slist_append(NULL, "Content-Type: application/json");
    if (!headers) { error = WAYLLM_ERR_INTERNAL; why = "allocation failed"; goto done; }
    /* Multiple independently validated fields support versioned provider APIs. */
    char *save, *line = strtok_r(auth, "\n", &save);
    while (line) {
        if (!header_safe(line)) goto done;
        struct curl_slist *next = curl_slist_append(headers, line);
        if (!next) { error = WAYLLM_ERR_INTERNAL; why = "allocation failed"; goto done; }
        headers = next; line = strtok_r(NULL, "\n", &save);
    }
    int len = provider_config_render(cfg->request_template, q->prompt, q->prompt_len,
              q->model[0] ? q->model : cfg->default_model, tokens, q->temperature_q8,
              NULL, request, sizeof(request));
    if (len < 0) { why = "request template too large"; goto done; }
    uint64_t now = way_clock_ms();
    if (now >= q->deadline_ms) { error = WAYLLM_ERR_TIMEOUT; why = "time limit reached"; goto done; }
    c = curl_easy_init();
    if (!c) { error = WAYLLM_ERR_INTERNAL; why = "transport allocation failed"; goto done; }
#define SET(option, value) do { if (curl_easy_setopt(c, option, value) != CURLE_OK) goto done; } while (0)
    SET(CURLOPT_CURLU, url);
    SET(CURLOPT_PROTOCOLS_STR, "https"); SET(CURLOPT_REDIR_PROTOCOLS_STR, "https");
    SET(CURLOPT_FOLLOWLOCATION, 0L); SET(CURLOPT_PROXY, ""); SET(CURLOPT_NETRC, CURL_NETRC_IGNORED);
    SET(CURLOPT_SSL_VERIFYPEER, 1L); SET(CURLOPT_SSL_VERIFYHOST, 2L);
    SET(CURLOPT_SSLVERSION, (long)CURL_SSLVERSION_TLSv1_2);
    if (ca) SET(CURLOPT_CAINFO, ca);
    SET(CURLOPT_NOSIGNAL, 1L); SET(CURLOPT_TIMEOUT_MS, (long)(q->deadline_ms - now));
    SET(CURLOPT_POST, 1L); SET(CURLOPT_POSTFIELDS, request); SET(CURLOPT_POSTFIELDSIZE, (long)len);
    SET(CURLOPT_HTTPHEADER, headers); SET(CURLOPT_WRITEFUNCTION, receive_body); SET(CURLOPT_WRITEDATA, &body);
    SET(CURLOPT_MAXFILESIZE_LARGE, (curl_off_t)HTTP_MAX);
    CURLcode rc = curl_easy_perform(c);
    if (body.oversize || rc == CURLE_FILESIZE_EXCEEDED) {
        error = WAYLLM_ERR_OVERSIZE; why = "provider response exceeds size limit"; goto done;
    }
    if (rc != CURLE_OK) {
        error = rc == CURLE_OPERATION_TIMEDOUT ? WAYLLM_ERR_TIMEOUT :
                (rc == CURLE_PEER_FAILED_VERIFICATION || rc == CURLE_SSL_CONNECT_ERROR ||
                 rc == CURLE_SSL_CACERT_BADFILE || rc == CURLE_SSL_CERTPROBLEM) ? WAYLLM_ERR_TLS : WAYLLM_ERR_PROVIDER;
        why = error == WAYLLM_ERR_TIMEOUT ? "time limit reached" :
              error == WAYLLM_ERR_TLS ? "TLS verification or handshake failed" : "provider transport failed";
        goto done;
    }
    long status = 0;
    curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &status);
    if (status < 200 || status >= 300) {
        error = WAYLLM_ERR_PROVIDER;
        why = status == 401 || status == 403 ?
              "provider authentication refused" : "provider HTTP status refused";
        goto done;
    }
    json_simple_value_type_t type;
    len = json_simple_extract(body.data, body.len, cfg->response_path, answer, sizeof(answer), &type);
    if (len <= 0 || type != JSON_SIMPLE_VALUE_STRING) {
        error = WAYLLM_ERR_JSON; why = "provider returned invalid answer JSON"; goto done;
    }
    if ((unsigned)len > WAY_ASK_ANSWER_MAX) {
        error = WAYLLM_ERR_OVERSIZE; why = "provider answer exceeds size limit"; goto done;
    }
    if ((q->flags & WAY_ASK_BRIEF) && len > 79) { len = 79; r->flags = WAY_ASK_CUT_LENGTH; }
    memcpy(r->text, answer, len); r->text_len = len; r->provenance = WAY_ASK_MODEL;
    snprintf(r->provider, sizeof(r->provider), "%s", cfg->name);
    snprintf(r->model, sizeof(r->model), "%s", q->model[0] ? q->model : cfg->default_model);
    error = 0;
done:
    if (c) curl_easy_cleanup(c);
    for (struct curl_slist *h = headers; h; h = h->next) explicit_bzero(h->data, strlen(h->data));
    curl_slist_free_all(headers);
    curl_free(host); curl_free(scheme); curl_free(part); curl_url_cleanup(url);
    explicit_bzero(key, sizeof(key)); explicit_bzero(auth, sizeof(auth));
    explicit_bzero(request, sizeof(request)); explicit_bzero(answer, sizeof(answer));
    explicit_bzero(&body, sizeof(body));
    if (error) way_ask_error(r, error, why);
}
