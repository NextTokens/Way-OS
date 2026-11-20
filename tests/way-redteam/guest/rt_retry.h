/* SPDX-License-Identifier: GPL-3.0-or-later */
/* When a timing case may try again (way-notrun). A retry may only replace an attempt whose
 * question was not reached: an attempt that saw a verdict (a finding, a refusal judged) or a
 * failure is final, whatever its timing. The host test compiles this header and checks it. */
#ifndef RT_RETRY_H
#define RT_RETRY_H

enum rt_try { RT_TRY_JUDGE, RT_TRY_AGAIN, RT_TRY_NOTRUN };

/* reached: the question was asked; decided: a verdict or a failure was already seen. */
static inline enum rt_try rt_try_next(int reached, int decided, int attempt, int tries)
{
	if (reached || decided)
		return RT_TRY_JUDGE;
	return attempt < tries ? RT_TRY_AGAIN : RT_TRY_NOTRUN;
}
#endif
