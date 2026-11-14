/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Ported from userland/servers/wayllm-broker/provider_config.h at a581659e. */
/*
 * WayOS — wayllm broker provider configuration loader.
 *
 * One config file per provider. The OS itself ships zero vendor names;
 * a provider becomes available when an admin drops a .conf file into
 * /etc/wayllm/providers.d/ (typically via `waypkg install
 * wayllm-provider-foo.waypkg`). The broker scans the directory at
 * startup and on RELOAD_CONFIG, instantiates a generic HTTP+JSON
 * adapter for each, and exposes them under the provider name from
 * the file.
 *
 * File format is minimal INI (`key = value`, '#' or ';' for comments,
 * no sections). Values can reference one keyring entry via
 * "${KEYRING_NAME}"; the broker resolves it at request time so the
 * plaintext is never stored in this struct.
 *
 * Required keys per provider config:
 *   name           short identifier (e.g. "openai", "anthropic")
 *   base_url       full URL up to the API path
 *                  (e.g. "https://api.openai.com/v1/chat/completions")
 *   request_template   request body with at least one ${PROMPT}; only
 *                      ${PROMPT}, ${MODEL}, ${MAX_TOKENS} and ${TEMPERATURE}
 *                      placeholders are accepted (known tokens may repeat)
 *   response_path  JSON path to extract response text
 *                  (e.g. "choices[0].message.content")
 *   default_model  model name passed to the API by default
 *   key_name       keyring entry holding the API key (may be unset
 *                  for endpoints that require none). A non-empty key_name
 *                  requires an https:// base_url.
 *   auth_header    full header line, e.g.
 *                  "Authorization: Bearer ${API_KEY}". Keyed providers must
 *                  contain exactly one ${API_KEY}; unkeyed providers must
 *                  contain none.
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

/* SEC-2890: the output-token bound applied when a provider config does not set
 * max_output_tokens, and the value substituted for a request that asks for 0.
 * Both are 256 so that this admission cannot change the bytes of any request
 * that works today: the renderer already substitutes 256 for a zero request. */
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
     * every dispatch returns WAYLLM_ERR_EGRESS_DENY).  Parsed from
     * `allowed_hosts = host1,host2,host3` in the .conf file. */
    /* SEC-2890: the per-provider ceiling on caller-requested output tokens.
     * 0 means the key was absent, which is treated as
     * PCFG_DEFAULT_MAX_OUTPUT_TOKENS - a bound, never "unlimited". Absent
     * configuration is exactly the case that must not authorise spending. */
    uint32_t max_output_tokens;
    uint32_t allowed_host_count;
    char     allowed_hosts[PCFG_ALLOWED_HOSTS_MAX][PCFG_HOST_MAX];
    /* Source path so we can show the operator which file landed
     * each entry. NULL when configured programmatically. */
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

/* Reset and re-scan the complete conf directory. Stateless directory reads are
 * grown and retried until EOF is proven, subject to an explicit entry bound.
 * Returns the number of configs successfully loaded.
 * Returns zero for a successfully read empty directory.
 * Returns -1 when directory enumeration fails or its bounded scan cannot prove EOF.
 * Complete enumeration fails closed. Invalid configs are reported and skipped. */
int provider_config_reload(const char *dir, provider_config_t *out_table,
                            int max_entries);

/* Render a request template by substituting ${PROMPT}, ${MODEL},
 * ${MAX_TOKENS}, ${TEMPERATURE}, ${API_KEY}. Returns rendered length
 * or -1 on overflow or a malformed/unknown token. The api_key is the
 * unsealed plaintext (caller obtains it from the keyring); pass NULL when
 * the template doesn't reference it. */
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
