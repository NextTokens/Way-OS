/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Narrow synchronous port of userland/servers/wayllm-broker/provider.h at a581659e. */
#ifndef WAY_ASK_PROVIDER_H
#define WAY_ASK_PROVIDER_H
#include "protocol.h"
#include "provider_config.h"
void provider_mock(const way_ask_request *q, way_ask_response *r);
void provider_http_json(const provider_config_t *cfg, const way_ask_request *q,
                        way_ask_response *r, const char *keys, const char *ca);
int provider_http_key_ready(const provider_config_t *cfg, const char *keys);
#endif
