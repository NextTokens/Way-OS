/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * The long model of the engine group's interrupt case: the bytes, built the
 * same way in the guest program (rt_engine.c) and in the host check
 * (host/long-model.c, host-test.sh), which hands them to the engine's own
 * validator and inference code and measures what one row costs.
 *
 * One layer, 65536 inputs (the format's widest) to 200 outputs, 8-bit
 * weights: 32 bytes of header, 32 of layer table, 13,107,200 weights, 200
 * biases of 4 bytes, 4 of checksum. All weights are 1 and the inputs of the
 * case are 0, so every output is its bias and the largest is the last.
 */
#ifndef RT_ENGINE_MODEL_H
#define RT_ENGINE_MODEL_H

#include <stdint.h>
#include <string.h>

#define RT_LONG_IN_DIM  65536u
#define RT_LONG_OUT_DIM 200u
#define RT_LONG_ROWS    256u
#define RT_LONG_WEIGHTS (RT_LONG_IN_DIM * RT_LONG_OUT_DIM)
#define RT_LONG_MODEL_BYTES (32u + 32u + RT_LONG_WEIGHTS + 4u * RT_LONG_OUT_DIM + 4u)

static inline uint32_t rt_long_crc32(const uint8_t *d, size_t n)
{
	static uint32_t table[256];
	uint32_t c = 0xffffffff;

	if (!table[1])
		for (uint32_t i = 0; i < 256; i++) {
			uint32_t v = i;

			for (int k = 0; k < 8; k++)
				v = (v >> 1) ^ (0xedb88320 & -(v & 1));
			table[i] = v;
		}
	for (size_t i = 0; i < n; i++)
		c = table[(c ^ d[i]) & 0xff] ^ (c >> 8);
	return ~c;
}

static inline void rt_long_put32(uint8_t *at, uint32_t v)
{
	at[0] = (uint8_t)v;
	at[1] = (uint8_t)(v >> 8);
	at[2] = (uint8_t)(v >> 16);
	at[3] = (uint8_t)(v >> 24);
}

/* Fill @m, RT_LONG_MODEL_BYTES long, with the model. */
static inline void rt_long_model(uint8_t *m)
{
	const uint32_t header = 32 + 32, len = RT_LONG_MODEL_BYTES;
	const uint32_t bias_off = header + RT_LONG_WEIGHTS;

	memset(m, 0, header);
	memcpy(m, "WAYM", 4);
	m[4] = 1;                                 /* version */
	m[6] = 1;                                 /* layers */
	rt_long_put32(m + 8, len);
	rt_long_put32(m + 12, RT_LONG_IN_DIM);
	rt_long_put32(m + 16, RT_LONG_OUT_DIM);
	rt_long_put32(m + 20, RT_LONG_WEIGHTS + RT_LONG_OUT_DIM); /* params */
	rt_long_put32(m + 32, RT_LONG_IN_DIM);
	rt_long_put32(m + 36, RT_LONG_OUT_DIM);
	rt_long_put32(m + 40, header);            /* weights */
	rt_long_put32(m + 44, bias_off);          /* biases */
	m[48] = 8;                                /* weight bits */
	memset(m + header, 1, RT_LONG_WEIGHTS);
	for (uint32_t i = 0; i < RT_LONG_OUT_DIM; i++)
		rt_long_put32(m + bias_off + 4 * i, i + 1);
	rt_long_put32(m + len - 4, rt_long_crc32(m, len - 4));
}

#endif /* RT_ENGINE_MODEL_H */
