/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Ported from userland/servers/wayllm-broker/provider_config.h at a581659e. */
/* One .conf file per provider, loaded at broker startup from --config DIR.
 * Syntax and limits are documented in docs/interfaces/way-ask.md. Credentials
 * are referenced by key_name and expanded only in auth_header at request time.
 * Every HTTP provider requires HTTPS, an explicit output-token budget, and an
 * exact host allow-list. The request template must contain ${PROMPT}; it also
 * accepts ${MODEL}, ${MAX_TOKENS} and ${TEMPERATURE}, never ${API_KEY}.
 */
#pragma once

#include <stdint.h>

#define PCFG_NAME_MAX            16
#define PCFG_URL_MAX             192
#define PCFG_TEMPLATE_MAX        1024
#define PCFG_PATH_MAX            64
#define PCFG_MODEL_MAX           48
#define PCFG_KEY_NAME_MAX        32
#define PCFG_HEADER_MAX          192
#define PCFG_HOST_MAX            96
#define PCFG_ALLOWED_HOSTS_MAX   4   /* SEC-011: egress allow-list cap */

/* A zero caller request selects min(256, the configured ceiling).
 * An absent configured ceiling refuses every call. */
#define PCFG_DEFAULT_MAX_OUTPUT_TOKENS 256u

typedef struct {
    int      used;
    char     name[PCFG_NAME_MAX];
    char     base_url[PCFG_URL_MAX];
    char     request_template[PCFG_TEMPLATE_MAX];
    char     response_path[PCFG_PATH_MAX];
    char     default_model[PCFG_MODEL_MAX];
    char     key_name[PCFG_KEY_NAME_MAX];
    char     auth_header[PCFG_HEADER_MAX];
    /* SEC-011 (Phase 4): per-provider egress allow-list.  Hosts the
     * provider is permitted to reach.  Default-deny: empty list = no
     * outbound connections at all (the provider stays usable but
     * every dispatch returns WAYLLM_ERR_DENIED).  Parsed from
     * `allowed_hosts = host1,host2,host3` in the .conf file. */
    /* Zero means absent: no spending is admitted. Explicit requests over
     * this ceiling are refused, never clamped. */
    uint32_t max_output_tokens;
    uint32_t allowed_host_count;
    char     allowed_hosts[PCFG_ALLOWED_HOSTS_MAX][PCFG_HOST_MAX];
    /* Reserved from the old layout; not exposed in the Linux protocol. */
    char     source_path[PCFG_URL_MAX];
} provider_config_t;

/* SEC-011: returns 1 if `host` is in the provider's allow-list,
 * 0 if denied.  Empty list → always 0 (default-deny). */
int provider_config_egress_allow(const provider_config_t *cfg,
                                  const char *host);

#define PCFG_MAX_PROVIDERS 6

/* One canonical provider-name grammar is shared by file parsing and the
 * broker's defensive registration boundary. */
int provider_config_name_valid(const char *name);

/* Read a complete bounded directory of regular non-symlink .conf files.
 * Return its provider count, or -1 with the whole table cleared on any
 * malformed config, duplicate name, enumeration failure or exhausted bound. */
int provider_config_reload(const char *dir, provider_config_t *out_table,
                            int max_entries);
int provider_config_validate_file(const char *path);

/* Render a request template by substituting ${PROMPT}, ${MODEL},
 * ${MAX_TOKENS}, ${TEMPERATURE}, ${API_KEY}. Returns rendered length
 * or -1 on overflow or a malformed/unknown token. The api_key is the
 * transient runtime credential; pass NULL for request-body templates. */
int provider_config_render(const char *tmpl,
                            const char *prompt, uint32_t prompt_len,
                            const char *model,
                            uint32_t max_tokens, uint32_t temperature_q8,
                            const char *api_key,
                            char *out, uint32_t cap);

/* SEC-2890: decide whether `requested` output tokens may be spent on `cfg`, and
 * report the value that would actually be sent.
 *
 * Returns 0 and writes *effective when admitted; returns -1 and leaves
 * *effective untouched when refused. The caller maps a refusal to
 * WAYLLM_ERR_QUOTA_EXCEEDED. It NEVER clamps: an over-budget request is refused,
 * so that "the bound held" cannot be confused with "the caller asked for less". */
int provider_config_admit_output_tokens(const provider_config_t *cfg,
                                        uint32_t requested,
                                        uint32_t *effective);
