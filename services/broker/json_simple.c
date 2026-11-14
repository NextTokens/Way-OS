/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Ported from userland/servers/wayllm-broker/json_simple.c at a581659e. */
/*
 * WayOS — minimal JSON value extractor (impl).
 *
 * One pass, no allocator. We stream over the document with a cursor,
 * descending into objects/arrays as the path requires. Whitespace
 * tolerant; strings are strict UTF-8 and \u escapes are decoded to the same
 * canonical UTF-8 bytes (including surrogate pairs). Comments are not
 * accepted. This remains a bounded extractor, not a generic JSON library.
 */

#include "json_simple.h"

static int is_ws(char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r'; }

static uint32_t skip_ws(const char *doc, uint32_t len, uint32_t i)
{
    while (i < len && is_ws(doc[i])) i++;
    return i;
}

static int hex_nibble(char h)
{
    if (h >= '0' && h <= '9') return h - '0';
    if (h >= 'a' && h <= 'f') return h - 'a' + 10;
    if (h >= 'A' && h <= 'F') return h - 'A' + 10;
    return -1;
}

static int parse_json_hex4(const char *doc, uint32_t len, uint32_t i,
                           uint32_t *cp_out)
{
    if (!doc || !cp_out || i + 4 > len) return -1;
    uint32_t cp = 0;
    for (int k = 0; k < 4; k++) {
        int d = hex_nibble(doc[i + (uint32_t)k]);
        if (d < 0) return -1;
        cp = (cp << 4) | (uint32_t)d;
    }
    *cp_out = cp;
    return 0;
}

static int utf8_cont(unsigned char c)
{
    return c >= 0x80 && c <= 0xBF;
}

/* Return the exact shortest-form UTF-8 sequence length at i, or -1. */
static int utf8_sequence_length(const char *doc, uint32_t len, uint32_t i)
{
    if (!doc || i >= len) return -1;
    unsigned char c0 = (unsigned char)doc[i];
    if (c0 <= 0x7F) return 1;
    if (c0 >= 0xC2 && c0 <= 0xDF) {
        if (i + 2 > len || !utf8_cont((unsigned char)doc[i + 1])) return -1;
        return 2;
    }
    if (c0 >= 0xE0 && c0 <= 0xEF) {
        if (i + 3 > len) return -1;
        unsigned char c1 = (unsigned char)doc[i + 1];
        unsigned char c2 = (unsigned char)doc[i + 2];
        if (!utf8_cont(c2)) return -1;
        if (c0 == 0xE0) {
            if (c1 < 0xA0 || c1 > 0xBF) return -1; /* overlong */
        } else if (c0 == 0xED) {
            if (c1 < 0x80 || c1 > 0x9F) return -1; /* UTF-16 surrogate */
        } else if (!utf8_cont(c1)) {
            return -1;
        }
        return 3;
    }
    if (c0 >= 0xF0 && c0 <= 0xF4) {
        if (i + 4 > len) return -1;
        unsigned char c1 = (unsigned char)doc[i + 1];
        if (!utf8_cont((unsigned char)doc[i + 2]) ||
            !utf8_cont((unsigned char)doc[i + 3])) return -1;
        if (c0 == 0xF0) {
            if (c1 < 0x90 || c1 > 0xBF) return -1; /* overlong */
        } else if (c0 == 0xF4) {
            if (c1 < 0x80 || c1 > 0x8F) return -1; /* above U+10FFFF */
        } else if (!utf8_cont(c1)) {
            return -1;
        }
        return 4;
    }
    return -1;
}

static int append_utf8_scalar(char *out, uint32_t cap, uint32_t *op,
                              uint32_t cp)
{
    if (!out || !op || cp == 0 || cp > 0x10FFFFu ||
        (cp >= 0xD800u && cp <= 0xDFFFu)) return -1;
    uint32_t need = cp <= 0x7Fu ? 1u : cp <= 0x7FFu ? 2u :
                    cp <= 0xFFFFu ? 3u : 4u;
    if (*op + need >= cap) return -1; /* reserve the terminating NUL */
    if (need == 1) {
        out[(*op)++] = (char)cp;
    } else if (need == 2) {
        out[(*op)++] = (char)(0xC0u | (cp >> 6));
        out[(*op)++] = (char)(0x80u | (cp & 0x3Fu));
    } else if (need == 3) {
        out[(*op)++] = (char)(0xE0u | (cp >> 12));
        out[(*op)++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
        out[(*op)++] = (char)(0x80u | (cp & 0x3Fu));
    } else {
        out[(*op)++] = (char)(0xF0u | (cp >> 18));
        out[(*op)++] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
        out[(*op)++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
        out[(*op)++] = (char)(0x80u | (cp & 0x3Fu));
    }
    return 0;
}

/* Skip the value starting at `i`. Returns the index just past it,
 * or doc_len if it can't parse (caller treats as error). */
static uint32_t skip_value(const char *doc, uint32_t len, uint32_t i);
static int decode_string(const char *doc, uint32_t len, uint32_t i,
                         char *out, uint32_t cap);

static uint32_t skip_string(const char *doc, uint32_t len, uint32_t i)
{
    /* doc[i] == '"' on entry. Step over the opening quote then find
     * the closing one, honouring backslash escapes. */
    if (i >= len || doc[i] != '"') return len;
    i++;
    while (i < len) {
        char c = doc[i];
        if (c == '\\') { i += 2; continue; }
        if (c == '"')  return i + 1;
        i++;
    }
    return len;
}

static uint32_t skip_number(const char *doc, uint32_t len, uint32_t i)
{
    if (i < len && (doc[i] == '-' || doc[i] == '+')) i++;
    while (i < len &&
           ((doc[i] >= '0' && doc[i] <= '9') ||
            doc[i] == '.' || doc[i] == 'e' || doc[i] == 'E' ||
            doc[i] == '+' || doc[i] == '-'))
        i++;
    return i;
}

static uint32_t skip_object(const char *doc, uint32_t len, uint32_t i)
{
    if (i >= len || doc[i] != '{') return len;
    i++;
    int depth = 1;
    while (i < len && depth > 0) {
        i = skip_ws(doc, len, i);
        if (i >= len) return len;
        char c = doc[i];
        if (c == '"') { i = skip_string(doc, len, i); continue; }
        if (c == '{') { depth++; i++; continue; }
        if (c == '}') { depth--; i++; continue; }
        if (c == '[') { i = skip_value(doc, len, i); continue; }
        i++;
    }
    return i;
}

static uint32_t skip_array(const char *doc, uint32_t len, uint32_t i)
{
    if (i >= len || doc[i] != '[') return len;
    i++;
    int depth = 1;
    while (i < len && depth > 0) {
        i = skip_ws(doc, len, i);
        if (i >= len) return len;
        char c = doc[i];
        if (c == '"') { i = skip_string(doc, len, i); continue; }
        if (c == '[') { depth++; i++; continue; }
        if (c == ']') { depth--; i++; continue; }
        if (c == '{') { i = skip_value(doc, len, i); continue; }
        i++;
    }
    return i;
}

static uint32_t skip_value(const char *doc, uint32_t len, uint32_t i)
{
    i = skip_ws(doc, len, i);
    if (i >= len) return len;
    char c = doc[i];
    if (c == '"') return skip_string(doc, len, i);
    if (c == '{') return skip_object(doc, len, i);
    if (c == '[') return skip_array(doc, len, i);
    if (c == 't' || c == 'f') {  /* true/false */
        while (i < len && doc[i] >= 'a' && doc[i] <= 'z') i++;
        return i;
    }
    if (c == 'n') {              /* null */
        while (i < len && doc[i] >= 'a' && doc[i] <= 'z') i++;
        return i;
    }
    return skip_number(doc, len, i);
}

/* Move cursor to the value associated with `key` in the object that
 * starts at `i`. Returns the value's start index, or doc_len if not
 * found. */
static uint32_t enter_key(const char *doc, uint32_t len, uint32_t i,
                           const char *key)
{
    i = skip_ws(doc, len, i);
    if (i >= len || doc[i] != '{') return len;
    i++;
    uint32_t found = len;
    int found_once = 0;
    while (i < len) {
        i = skip_ws(doc, len, i);
        if (i >= len) return len;
        if (doc[i] == '}') return found;
        if (doc[i] != '"') return len;

        uint32_t key_start = i;
        uint32_t key_end = skip_string(doc, len, i);
        if (key_end >= len) return len;
        char decoded_key[64];
        int decoded_len = decode_string(doc, len, key_start,
                                        decoded_key, sizeof(decoded_key));
        int matched = decoded_len >= 0;
        if (matched) {
            int k = 0;
            while (k < decoded_len && key[k] && decoded_key[k] == key[k]) k++;
            matched = k == decoded_len && key[k] == '\0';
        }

        i = key_end;
        i = skip_ws(doc, len, i);
        if (i >= len || doc[i] != ':') return len;
        i++;
        i = skip_ws(doc, len, i);
        uint32_t value = i;
        if (matched) {
            if (found_once) return len;
            found = value;
            found_once = 1;
        }
        i = skip_value(doc, len, i);
        i = skip_ws(doc, len, i);
        if (i < len && doc[i] == ',') { i++; continue; }
        if (i < len && doc[i] == '}') return found;
        return len;
    }
    return len;
}

/* Move cursor to element `idx` in the array that starts at `i`. */
static uint32_t enter_index(const char *doc, uint32_t len, uint32_t i,
                             uint32_t idx)
{
    i = skip_ws(doc, len, i);
    if (i >= len || doc[i] != '[') return len;
    i++;
    for (uint32_t k = 0; ; k++) {
        i = skip_ws(doc, len, i);
        if (i >= len || doc[i] == ']') return len;
        if (k == idx) return i;
        i = skip_value(doc, len, i);
        i = skip_ws(doc, len, i);
        if (i < len && doc[i] == ',') { i++; continue; }
        return len;
    }
}

/* Decode a JSON string starting at doc[i] (must be '"') into out (cap
 * bytes). Returns bytes written, or -1 on overflow / malformed. */
static int decode_string(const char *doc, uint32_t len, uint32_t i,
                          char *out, uint32_t cap)
{
    if (i >= len || doc[i] != '"') return -1;
    i++;
    uint32_t op = 0;
    while (i < len) {
        char c = doc[i++];
        if (c == '"') {
            if (op < cap) out[op] = '\0';
            return (int)op;
        }
        if (c == '\\') {
            if (i >= len) return -1;
            char esc = doc[i++];
            char emit = 0;
            switch (esc) {
                case '"':  emit = '"'; break;
                case '\\': emit = '\\'; break;
                case '/':  emit = '/'; break;
                case 'n':  emit = '\n'; break;
                case 't':  emit = '\t'; break;
                case 'r':  emit = '\r'; break;
                case 'b':  emit = '\b'; break;
                case 'f':  emit = '\f'; break;
                case 'u': {
                    uint32_t cp = 0;
                    if (parse_json_hex4(doc, len, i, &cp) != 0) return -1;
                    i += 4;
                    if (cp >= 0xD800u && cp <= 0xDBFFu) {
                        uint32_t low = 0;
                        if (i + 6 > len || doc[i] != '\\' || doc[i + 1] != 'u' ||
                            parse_json_hex4(doc, len, i + 2, &low) != 0 ||
                            low < 0xDC00u || low > 0xDFFFu)
                            return -1;
                        cp = 0x10000u + ((cp - 0xD800u) << 10) +
                             (low - 0xDC00u);
                        i += 6;
                    }
                    if (append_utf8_scalar(out, cap, &op, cp) != 0) return -1;
                    continue;
                }
                default: return -1;
            }
            if (op + 1 >= cap) return -1;
            out[op++] = emit;
            continue;
        }
        if ((unsigned char)c < 0x20) return -1;
        if ((unsigned char)c >= 0x80) {
            uint32_t start = i - 1;
            int seq = utf8_sequence_length(doc, len, start);
            if (seq < 0 || op + (uint32_t)seq >= cap) return -1;
            for (int k = 0; k < seq; k++) out[op++] = doc[start + (uint32_t)k];
            i = start + (uint32_t)seq;
            continue;
        }
        if (op + 1 >= cap) return -1;
        out[op++] = c;
    }
    return -1;   /* unterminated string */
}

#define JSON_VALIDATE_MAX_DEPTH 32u

static int validate_json_value(const char *doc, uint32_t len, uint32_t i,
                               uint32_t depth, uint32_t *end_out);

static int validate_json_string(const char *doc, uint32_t len, uint32_t i,
                                uint32_t *end_out)
{
    if (i >= len || doc[i] != '"' || !end_out) return -1;
    i++;
    while (i < len) {
        unsigned char c = (unsigned char)doc[i++];
        if (c == '"') { *end_out = i; return 0; }
        if (c < 0x20) return -1;
        if (c >= 0x80) {
            int seq = utf8_sequence_length(doc, len, i - 1);
            if (seq < 0) return -1;
            i += (uint32_t)seq - 1;
            continue;
        }
        if (c != '\\') continue;
        if (i >= len) return -1;
        char esc = doc[i++];
        if (esc == '"' || esc == '\\' || esc == '/' || esc == 'b' ||
            esc == 'f' || esc == 'n' || esc == 'r' || esc == 't')
            continue;
        if (esc != 'u') return -1;
        uint32_t cp = 0;
        if (parse_json_hex4(doc, len, i, &cp) != 0) return -1;
        i += 4;
        if (cp >= 0xD800u && cp <= 0xDBFFu) {
            uint32_t low = 0;
            if (i + 6 > len || doc[i] != '\\' || doc[i + 1] != 'u' ||
                parse_json_hex4(doc, len, i + 2, &low) != 0 ||
                low < 0xDC00u || low > 0xDFFFu)
                return -1;
            i += 6;
        } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
            return -1;
        }
    }
    return -1;
}

static int validate_json_literal(const char *doc, uint32_t len, uint32_t i,
                                 const char *literal, uint32_t *end_out)
{
    if (!literal || !end_out) return -1;
    for (uint32_t k = 0; literal[k]; k++) {
        if (i >= len || doc[i++] != literal[k]) return -1;
    }
    *end_out = i;
    return 0;
}

static int validate_json_number(const char *doc, uint32_t len, uint32_t i,
                                uint32_t *end_out)
{
    if (!end_out || i >= len) return -1;
    if (doc[i] == '-') {
        i++;
        if (i >= len) return -1;
    }
    if (doc[i] == '0') {
        i++;
        if (i < len && doc[i] >= '0' && doc[i] <= '9') return -1;
    } else {
        if (doc[i] < '1' || doc[i] > '9') return -1;
        while (i < len && doc[i] >= '0' && doc[i] <= '9') i++;
    }
    if (i < len && doc[i] == '.') {
        i++;
        if (i >= len || doc[i] < '0' || doc[i] > '9') return -1;
        while (i < len && doc[i] >= '0' && doc[i] <= '9') i++;
    }
    if (i < len && (doc[i] == 'e' || doc[i] == 'E')) {
        i++;
        if (i < len && (doc[i] == '+' || doc[i] == '-')) i++;
        if (i >= len || doc[i] < '0' || doc[i] > '9') return -1;
        while (i < len && doc[i] >= '0' && doc[i] <= '9') i++;
    }
    *end_out = i;
    return 0;
}

static int validate_json_object(const char *doc, uint32_t len, uint32_t i,
                                uint32_t depth, uint32_t *end_out)
{
    if (i >= len || doc[i] != '{' || !end_out) return -1;
    i = skip_ws(doc, len, i + 1);
    if (i < len && doc[i] == '}') { *end_out = i + 1; return 0; }
    for (;;) {
        if (validate_json_string(doc, len, i, &i) != 0) return -1;
        i = skip_ws(doc, len, i);
        if (i >= len || doc[i] != ':') return -1;
        i = skip_ws(doc, len, i + 1);
        if (validate_json_value(doc, len, i, depth + 1, &i) != 0) return -1;
        i = skip_ws(doc, len, i);
        if (i < len && doc[i] == '}') { *end_out = i + 1; return 0; }
        if (i >= len || doc[i] != ',') return -1;
        i = skip_ws(doc, len, i + 1);
    }
}

static int validate_json_array(const char *doc, uint32_t len, uint32_t i,
                               uint32_t depth, uint32_t *end_out)
{
    if (i >= len || doc[i] != '[' || !end_out) return -1;
    i = skip_ws(doc, len, i + 1);
    if (i < len && doc[i] == ']') { *end_out = i + 1; return 0; }
    for (;;) {
        if (validate_json_value(doc, len, i, depth + 1, &i) != 0) return -1;
        i = skip_ws(doc, len, i);
        if (i < len && doc[i] == ']') { *end_out = i + 1; return 0; }
        if (i >= len || doc[i] != ',') return -1;
        i = skip_ws(doc, len, i + 1);
    }
}

static int validate_json_value(const char *doc, uint32_t len, uint32_t i,
                               uint32_t depth, uint32_t *end_out)
{
    if (!doc || !end_out || depth > JSON_VALIDATE_MAX_DEPTH) return -1;
    i = skip_ws(doc, len, i);
    if (i >= len) return -1;
    if (doc[i] == '"') return validate_json_string(doc, len, i, end_out);
    if (doc[i] == '{') return validate_json_object(doc, len, i, depth, end_out);
    if (doc[i] == '[') return validate_json_array(doc, len, i, depth, end_out);
    if (doc[i] == 't') return validate_json_literal(doc, len, i, "true", end_out);
    if (doc[i] == 'f') return validate_json_literal(doc, len, i, "false", end_out);
    if (doc[i] == 'n') return validate_json_literal(doc, len, i, "null", end_out);
    return validate_json_number(doc, len, i, end_out);
}

int json_simple_extract(const char *doc, uint32_t doc_len,
                         const char *path,
                         char *out, uint32_t cap,
                         json_simple_value_type_t *type_out)
{
    if (type_out) *type_out = JSON_SIMPLE_VALUE_INVALID;
    if (!doc || !path || !out || cap == 0) return -1;
    uint32_t validated_end = 0;
    if (validate_json_value(doc, doc_len, 0, 0, &validated_end) != 0 ||
        skip_ws(doc, doc_len, validated_end) != doc_len)
        return -1;
    uint32_t i = skip_ws(doc, doc_len, 0);

    /* Walk path tokens. Each token is a key followed by zero or more
     * "[idx]" subscripts. Tokens are dot-separated. */
    const char *p = path;
    while (*p) {
        /* Read a dotted key segment up to '[' or '.' or end. */
        char key[64];
        int kp = 0;
        while (*p && *p != '.' && *p != '[') {
            if (kp >= (int)sizeof(key) - 1) return -1;
            key[kp++] = *p++;
        }
        key[kp] = '\0';
        if (kp == 0) return -1;
        i = enter_key(doc, doc_len, i, key);
        if (i >= doc_len) return -1;

        /* Apply chained "[idx]" subscripts. */
        while (*p == '[') {
            p++;
            uint32_t idx = 0;
            int got = 0;
            while (*p >= '0' && *p <= '9') {
                uint32_t digit = (uint32_t)(*p - '0');
                if (idx > (0xFFFFFFFFu - digit) / 10u) return -1;
                idx = idx * 10u + digit;
                p++;
                got = 1;
            }
            if (!got || *p != ']') return -1;
            p++;
            i = skip_ws(doc, doc_len, i);
            i = enter_index(doc, doc_len, i, idx);
            if (i >= doc_len) return -1;
        }

        if (*p == '\0') break;
        if (*p != '.') return -1;
        p++;
        if (!*p) return -1;
    }

    /* The cursor is on the final value. Decode it. */
    i = skip_ws(doc, doc_len, i);
    if (i >= doc_len) return -1;
    if (doc[i] == '"') {
        int decoded = decode_string(doc, doc_len, i, out, cap);
        if (decoded >= 0 && type_out) *type_out = JSON_SIMPLE_VALUE_STRING;
        return decoded;
    }
    if (doc[i] == '{' || doc[i] == '[') return -1;

    /* Number/literal: copy raw bytes up to a terminator. */
    json_simple_value_type_t selected_type =
        (doc[i] == 't' || doc[i] == 'f') ? JSON_SIMPLE_VALUE_BOOLEAN :
        doc[i] == 'n' ? JSON_SIMPLE_VALUE_NULL : JSON_SIMPLE_VALUE_NUMBER;
    uint32_t start = i;
    while (i < doc_len &&
            doc[i] != ',' && doc[i] != '}' && doc[i] != ']' &&
            !is_ws(doc[i])) i++;
    uint32_t n = i - start;
    if (n + 1 > cap) return -1;
    for (uint32_t k = 0; k < n; k++) out[k] = doc[start + k];
    out[n] = '\0';
    if (type_out) *type_out = selected_type;
    return (int)n;
}
