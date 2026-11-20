/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Origin: userland/lib/consent_card.h of the old WayOS tree at commit
 * a581659e (the owner's own work, GPL-3.0-or-later there).  The code is
 * unchanged, wire magic included.  Interface: Apache-2.0 (decision 12).
 */
#ifndef WAYOS_CONSENT_CARD_H
#define WAYOS_CONSENT_CARD_H

/* The live card is carried inside agentd's existing 224-byte printable field.
 * A versioned card is required for wayagent actions; an unstructured single
 * line remains a one-step legacy card. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "agentd_consent.h"

#define CONSENT_CARD_V1 "WAYOS-CONSENT/1"
#define CONSENT_CARD_VERB_MAX 32u
/* A 60-column label, including "Reason: ", fits the 600-pixel card at the
 * toolkit's worst 9-pixel glyph advance with room for the content padding. */
#define CONSENT_CARD_FIELD_MAX 52u

enum {
    CONSENT_CARD_MUTATE = 1,
    CONSENT_CARD_SYSTEM = 2,
    CONSENT_CARD_DESTRUCT = 3,
};

typedef struct {
    uint8_t tier;
    char verb[CONSENT_CARD_VERB_MAX + 1];
    char noun[CONSENT_CARD_VERB_MAX + 1];
} consent_card_info_t;

static inline int consent_card_printable(const char *s, unsigned max)
{
    unsigned n = 0;
    if (!s) return 0;
    while (s[n]) {
        if ((unsigned char)s[n] < 0x20 || (unsigned char)s[n] > 0x7e ||
            ++n > max) return 0;
    }
    return n > 0;
}

static inline char consent_card_ascii_lower(char c)
{
    return c >= 'A' && c <= 'Z' ? (char)(c + ('a' - 'A')) : c;
}

/* Returns 1 for a valid versioned card, 0 for a legacy card, -1 for a
 * malformed card that claims this protocol. The noun is the final verb
 * component (proc.kill -> kill), which the operator must type for a tier >=2. */
static inline int consent_card_inspect(const char *card, uint32_t len,
                                       consent_card_info_t *info)
{
    char copy[CONSENT_CARD_MAX + 1];
    char *lines[5];
    if (!card || !info || !len || len > CONSENT_CARD_MAX) return -1;
    if (len < sizeof(CONSENT_CARD_V1) - 1 ||
        memcmp(card, CONSENT_CARD_V1, sizeof(CONSENT_CARD_V1) - 1) != 0) {
        /* Legacy cards are a single unstructured line. A typo in the wire
         * magic must never turn a purported risk card into one-click consent. */
        uint32_t start = 0;
        while (start < len && card[start] == ' ') start++;
        const char family[] = "wayos-consent";
        int version_like = len - start >= sizeof family - 1;
        for (unsigned i = 0; version_like && i < sizeof family - 1; i++)
            if (consent_card_ascii_lower(card[start + i]) != family[i])
                version_like = 0;
        if (version_like) return -1;
        for (uint32_t i = 0; i < len; i++)
            if (card[i] == '\n' || (unsigned char)card[i] < 0x20 ||
                (unsigned char)card[i] > 0x7e) return -1;
        return 0;
    }
    for (uint32_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)card[i];
        if (c != '\n' && (c < 0x20 || c > 0x7e)) return -1;
    }
    memcpy(copy, card, len);
    copy[len] = 0;
    lines[0] = copy;
    for (unsigned i = 1; i < 5; i++) {
        char *newline = strchr(lines[i - 1], '\n');
        if (!newline) return -1;
        *newline = 0;
        lines[i] = newline + 1;
    }
    if (strchr(lines[4], '\n') || strcmp(lines[0], CONSENT_CARD_V1) != 0)
        return -1;
    if (strcmp(lines[1], "Risk: MUTATE") == 0)
        info->tier = CONSENT_CARD_MUTATE;
    else if (strcmp(lines[1], "Risk: SYSTEM") == 0)
        info->tier = CONSENT_CARD_SYSTEM;
    else if (strcmp(lines[1], "Risk: DESTRUCT") == 0)
        info->tier = CONSENT_CARD_DESTRUCT;
    else return -1; /* OBSERVE must notify and audit without a prompt. */
    if (strncmp(lines[2], "Verb: ", 6) != 0 ||
        !consent_card_printable(lines[2] + 6, CONSENT_CARD_VERB_MAX) ||
        strncmp(lines[3], "Args: ", 6) != 0 ||
        !consent_card_printable(lines[3] + 6, CONSENT_CARD_FIELD_MAX) ||
        strncmp(lines[4], "Reason: ", 8) != 0 ||
        !consent_card_printable(lines[4] + 8, CONSENT_CARD_FIELD_MAX))
        return -1;
    const char *verb = lines[2] + 6;
    for (unsigned i = 0; verb[i]; i++) {
        char c = verb[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
              c == '.' || c == '_')) return -1;
    }
    const char *dot = strrchr(verb, '.');
    if (!dot || !dot[1]) return -1;
    strcpy(info->verb, verb);
    strcpy(info->noun, dot + 1);
    return 1;
}

/* Refuse any truncation. Long or non-printable arguments must be handled by
 * the caller as a refusal, never by showing a misleading shortened card. */
static inline int consent_card_format(char out[CONSENT_CARD_MAX],
                                      uint8_t tier, const char *verb,
                                      const char *args, const char *reason)
{
    const char *risk = tier == CONSENT_CARD_MUTATE ? "MUTATE" :
                       tier == CONSENT_CARD_SYSTEM ? "SYSTEM" :
                       tier == CONSENT_CARD_DESTRUCT ? "DESTRUCT" : 0;
    consent_card_info_t check;
    if (!risk || !consent_card_printable(verb, CONSENT_CARD_VERB_MAX) ||
        !consent_card_printable(args, CONSENT_CARD_FIELD_MAX) ||
        !consent_card_printable(reason, CONSENT_CARD_FIELD_MAX)) return -1;
    int n = snprintf(out, CONSENT_CARD_MAX,
                     CONSENT_CARD_V1 "\nRisk: %s\nVerb: %s\nArgs: %s\nReason: %s",
                     risk, verb, args, reason);
    if (n < 0 || n >= (int)CONSENT_CARD_MAX ||
        consent_card_inspect(out, (uint32_t)n, &check) != 1 ||
        check.tier != tier) return -1;
    return n;
}

#endif
