// SPDX-License-Identifier: GPL-3.0-or-later
/* Two TPM 2.0 commands, written out byte by byte: see wa_tpm.h. */
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

#include "wa_tpm.h"

#define TPM_ST_NO_SESSIONS	0x8001
#define TPM_ST_SESSIONS		0x8002
#define TPM_CC_PCR_EXTEND	0x00000182
#define TPM_CC_PCR_READ		0x0000017e
#define TPM_ALG_SHA256		0x000b
#define TPM_RS_PW		0x40000009

static uint8_t *put16(uint8_t *at, uint16_t v)
{
	at[0] = v >> 8;
	at[1] = v;
	return at + 2;
}

static uint8_t *put32(uint8_t *at, uint32_t v)
{
	at[0] = v >> 24;
	at[1] = v >> 16;
	at[2] = v >> 8;
	at[3] = v;
	return at + 4;
}

static uint32_t get32(const uint8_t *at)
{
	return (uint32_t)at[0] << 24 | at[1] << 16 | at[2] << 8 | at[3];
}

/* Send a command and read its answer. The answer's length, or -1. */
static long transact(uint8_t *cmd, size_t len, uint8_t *answer, size_t room)
{
	/* The resource manager's device can be shared; the plain one cannot. */
	static const char *const devices[] = { "/dev/tpmrm0", "/dev/tpm0" };
	long got = -1;
	unsigned int i;
	int fd = -1;

	put32(cmd + 2, len);
	for (i = 0; fd < 0 && i < 2; i++)
		fd = open(devices[i], O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		if (errno == ENOENT)
			errno = ENODEV;
		return -1;
	}
	if (write(fd, cmd, len) == (ssize_t)len)
		got = read(fd, answer, room);
	close(fd);
	if (got < 10) {
		if (got >= 0)
			errno = EIO;
		return -1;
	}
	/* Bytes 6 to 9 are the TPM's response code. */
	if (get32(answer + 6)) {
		errno = EIO;
		return -1;
	}
	return got;
}

int wa_tpm_pcr_read(unsigned int pcr, uint8_t value[32])
{
	uint8_t cmd[32], answer[128], *at = cmd;
	long got;

	if (pcr >= 24) {
		errno = EINVAL;
		return -1;
	}
	at = put16(at, TPM_ST_NO_SESSIONS);
	at = put32(at, 0);			/* length, filled in later */
	at = put32(at, TPM_CC_PCR_READ);
	at = put32(at, 1);			/* one selection */
	at = put16(at, TPM_ALG_SHA256);
	*at++ = 3;				/* bytes of register bits */
	memset(at, 0, 3);
	at[pcr / 8] = 1 << (pcr % 8);
	at += 3;

	got = transact(cmd, at - cmd, answer, sizeof(answer));
	if (got < 0)
		return -1;
	/*
	 * header 10, update counter 4, selection as sent 10, then the list:
	 * count 4, size 2, digest.
	 */
	if (got < 30 + 32 || get32(answer + 24) != 1 ||
	    answer[28] != 0 || answer[29] != 32) {
		errno = EPROTO;
		return -1;
	}
	memcpy(value, answer + 30, 32);
	return 0;
}

int wa_tpm_pcr_extend(unsigned int pcr, const uint8_t digest[32])
{
	uint8_t cmd[80], answer[64], *at = cmd;

	at = put16(at, TPM_ST_SESSIONS);
	at = put32(at, 0);
	at = put32(at, TPM_CC_PCR_EXTEND);
	at = put32(at, pcr);			/* the register's handle */
	at = put32(at, 9);			/* bytes of authorisation */
	at = put32(at, TPM_RS_PW);		/* a password session */
	at = put16(at, 0);			/* no nonce */
	*at++ = 0;				/* no session attributes */
	at = put16(at, 0);			/* the empty password */
	at = put32(at, 1);			/* one digest */
	at = put16(at, TPM_ALG_SHA256);
	memcpy(at, digest, 32);
	at += 32;
	return transact(cmd, at - cmd, answer, sizeof(answer)) < 0 ? -1 : 0;
}
