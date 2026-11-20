/* SPDX-License-Identifier: GPL-3.0-or-later */
/* When a timing case may try again (way-notrun). A retry may only replace an attempt whose
 * question was not reached: an attempt that saw a verdict (a finding, a refusal judged) or a
 * failure is final, whatever its timing. The host test compiles this header and checks it. */
#ifndef RT2_RETRY_H
#define RT2_RETRY_H

enum rt2_next { RT2_JUDGE, RT2_AGAIN, RT2_NOTRUN };

/* reached: the question was asked; decided: a verdict or a failure was already seen. */
static inline enum rt2_next rt2_next(int reached, int decided, int attempt, int tries)
{
	if (reached || decided)
		return RT2_JUDGE;
	return attempt < tries ? RT2_AGAIN : RT2_NOTRUN;
}
#endif
