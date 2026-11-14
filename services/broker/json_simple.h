/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Ported from userland/servers/wayllm-broker/json_simple.h at a581659e. */
/*
 * WayOS — minimal JSON value extractor for the wayllm broker.
 *
 * Just enough to pull a string out of a known nested location in the
 * response of an LLM provider's HTTP API:
 *   path = "choices[0].message.content"
 *   path = "content[0].text"
 *
 * The grammar accepted is "key" or "key[N]", chained with '.'. Indexes
 * are decimal. The complete JSON document is validated before traversal;
 * malformed or trailing data fails closed.
 */
#pragma once

#include <stdint.h>

typedef enum {
    JSON_SIMPLE_VALUE_INVALID = 0,
    JSON_SIMPLE_VALUE_STRING,
    JSON_SIMPLE_VALUE_NUMBER,
    JSON_SIMPLE_VALUE_BOOLEAN,
    JSON_SIMPLE_VALUE_NULL,
} json_simple_value_type_t;

/* Find the value at `path` inside the JSON document `doc` of length
 * `doc_len`. If the value is a string, decode escape sequences into
 * `out` (cap bytes) and return the byte count. If the value is a
 * number or literal, its source text is copied into out. `type_out` is
 * optional; when non-NULL it is initialized to INVALID and receives the
 * selected scalar kind only after successful extraction. Objects and arrays
 * are not scalar extraction results. Returns -1 if the path cannot be
 * resolved, the selected value is a container, or `out` is too small.
 *
 * Strings shorter than `cap` are NUL-terminated; the returned length
 * does NOT include the terminator. */
int json_simple_extract(const char *doc, uint32_t doc_len,
                         const char *path,
                         char *out, uint32_t cap,
                         json_simple_value_type_t *type_out);
