/* SPDX-License-Identifier: GPL-3.0-or-later */
/* The few lines every unit test here shares: count checks, name failures. */
#ifndef T_COMMON_H
#define T_COMMON_H

#include <stdio.h>

static int t_checks, t_failures;

#define CHECK(cond) do {                                                    \
        t_checks++;                                                         \
        if (!(cond)) {                                                      \
            t_failures++;                                                   \
            printf("  FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);        \
        }                                                                   \
    } while (0)

#define CHECK_EQ(got, want) do {                                            \
        long long t_g = (long long)(got), t_w = (long long)(want);          \
        t_checks++;                                                         \
        if (t_g != t_w) {                                                   \
            t_failures++;                                                   \
            printf("  FAIL %s:%d: %s = %lld, want %lld\n", __FILE__,        \
                   __LINE__, #got, t_g, t_w);                               \
        }                                                                   \
    } while (0)

static inline int t_done(const char *name)
{
    printf("%s %s: %d checks, %d failed\n", t_failures ? "FAIL" : "PASS", name,
           t_checks, t_failures);
    return t_failures ? 1 : 0;
}

#endif
