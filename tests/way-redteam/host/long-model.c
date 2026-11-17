/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Writes the long model of the engine interrupt case to the file named by
 * the one argument, from the same builder the guest program uses. */
#include <stdio.h>
#include <stdlib.h>

#include "rt_engine_model.h"

int main(int argc, char **argv)
{
	uint8_t *m = malloc(RT_LONG_MODEL_BYTES);
	FILE *out = argc == 2 ? fopen(argv[1], "wb") : NULL;

	if (!m || !out)
		return 2;
	rt_long_model(m);
	if (fwrite(m, 1, RT_LONG_MODEL_BYTES, out) != RT_LONG_MODEL_BYTES || fclose(out))
		return 1;
	printf("%u %u %u %u\n", RT_LONG_MODEL_BYTES, RT_LONG_IN_DIM, RT_LONG_OUT_DIM, RT_LONG_ROWS);
	return 0;
}
