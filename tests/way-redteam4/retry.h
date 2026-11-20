/* SPDX-License-Identifier: GPL-3.0-or-later */
/* When a timing case may try again (way-notrun). A retry may only replace an attempt whose
 * question was not reached: an attempt that saw the contract broken is the verdict (OPEN),
 * whatever its timing. judge-test.py compiles this header on the host and checks it. */
#ifndef RT4_RETRY_H
#define RT4_RETRY_H
#include <stdbool.h>

#define RT4_TRIES 3
enum rt4_next { RT4_JUDGE, RT4_AGAIN, RT4_NOTRUN };

/* reached: the timing the question needs was met; broken: an invariant was seen false. */
static inline enum rt4_next rt4_next(bool reached, bool broken, unsigned attempt)
{
	if (reached || broken)
		return RT4_JUDGE;
	return attempt < RT4_TRIES ? RT4_AGAIN : RT4_NOTRUN;
}
#endif
