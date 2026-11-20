// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * Loads an AppArmor profile whose file rules carry a permission table of a
 * chosen size, in the kernel's binary policy format, the way apparmor_parser
 * hands a compiled profile over (one write to .replace):
 *
 *   aa_perms load <entries> <name> [inject]
 *       builds the profile and writes it to .replace. With "inject" the
 *       program marks itself for the kernel's page-allocation fault injection
 *       (/proc/self/make-it-fail) for that one write only; test.sh has set
 *       fail_page_alloc to fail every request of the marked task from the
 *       order it names. Prints the write's result and how many requests the
 *       injection failed during it.
 *   aa_perms broken <entries> <name> [inject]
 *       the same profile, ended in the middle of its permission table: the
 *       kernel allocates the whole table, refuses the profile (-EPROTO) with an
 *       audit record naming it and frees the table on its error path. With a
 *       large table under the injection, that free runs on memory from the
 *       fallback; with 64 entries it is the refused load of the layer guard's
 *       control.
 *   aa_perms remove <name>
 *       removes the profile (.remove).
 *   aa_perms dump <entries> <name>
 *       prints the profile "load" would write, for a look on the host.
 *
 * The profile: no attachment, enforce mode, no capabilities, no policydb, and
 * file rules made of a "perms" table of <entries> zeroed entries and the
 * smallest DFA the kernel accepts (two states, every accept index 0). Each
 * entry is fourteen tagged u32 values in the blob (70 bytes) and becomes one
 * 52-byte struct aa_perms in the kernel: 30000 entries are a 1.56 MB table,
 * an order-9 request when it must be one contiguous block.
 *
 * Exits 0 when the kernel accepted the request, 1 when it refused it, 2 on a
 * usage or setup error.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define AA_DIR "/sys/kernel/security/apparmor"
#define TIMES "/sys/kernel/debug/fail_page_alloc/times"

/* enum aa_code, security/apparmor/include/policy_unpack.h */
enum { AA_U32 = 2, AA_NAME = 4, AA_STRING = 5, AA_BLOB = 6, AA_STRUCT = 7,
       AA_STRUCTEND = 8, AA_ARRAY = 11, AA_ARRAYEND = 12 };

struct buf {
	unsigned char *p;
	size_t len, cap;
};

static void die(const char *what)
{
	fprintf(stderr, "aa_perms: %s: %s\n", what, strerror(errno));
	exit(2);
}

static void put(struct buf *b, const void *d, size_t n)
{
	if (b->len + n > b->cap) {
		b->cap = (b->len + n) * 2;
		b->p = realloc(b->p, b->cap);
		if (!b->p)
			die("realloc");
	}
	memcpy(b->p + b->len, d, n);
	b->len += n;
}

static void put8(struct buf *b, unsigned v)
{
	unsigned char c = v;

	put(b, &c, 1);
}

static void le16(struct buf *b, unsigned v)
{
	unsigned char c[2] = { v & 0xff, (v >> 8) & 0xff };

	put(b, c, 2);
}

static void le32(struct buf *b, uint32_t v)
{
	unsigned char c[4] = { v & 0xff, (v >> 8) & 0xff, (v >> 16) & 0xff, v >> 24 };

	put(b, c, 4);
}

static void be16(struct buf *b, unsigned v)
{
	unsigned char c[2] = { (v >> 8) & 0xff, v & 0xff };

	put(b, c, 2);
}

static void be32(struct buf *b, uint32_t v)
{
	unsigned char c[4] = { v >> 24, (v >> 16) & 0xff, (v >> 8) & 0xff, v & 0xff };

	put(b, c, 4);
}

static void name(struct buf *b, const char *n)
{
	if (!n)
		return;
	put8(b, AA_NAME);
	le16(b, strlen(n) + 1);
	put(b, n, strlen(n) + 1);
}

static void u32_ent(struct buf *b, const char *n, uint32_t v)
{
	name(b, n);
	put8(b, AA_U32);
	le32(b, v);
}

static void str_ent(struct buf *b, const char *n, const char *s)
{
	name(b, n);
	put8(b, AA_STRING);
	le16(b, strlen(s) + 1);
	put(b, s, strlen(s) + 1);
}

static void struct_ent(struct buf *b, const char *n)
{
	name(b, n);
	put8(b, AA_STRUCT);
}

/* One DFA table: big-endian header (id + 1, flags, hilen, lolen), data, padded to 8. */
static void table(struct buf *b, unsigned id, unsigned flags, unsigned count)
{
	size_t start = b->len;
	unsigned i;

	be16(b, id + 1);
	be16(b, flags);
	be32(b, 0);
	be32(b, count);
	for (i = 0; i < count; i++) {
		if (flags == 4)
			be32(b, 0);
		else
			be16(b, 0);
	}
	while ((b->len - start) % 8)
		put8(b, 0);
}

/* Two states, both rejecting, every transition to the trap state 0. */
static void dfa(struct buf *b)
{
	struct buf d = { 0 };

	be32(&d, 0x1B5E783D);	/* YYTH_MAGIC */
	be32(&d, 16);		/* header size */
	be32(&d, 0);		/* set size, not read */
	be16(&d, 0);		/* flags */
	be16(&d, 0);
	table(&d, 1, 4, 2);	/* base, DATA32 */
	table(&d, 3, 2, 2);	/* default, DATA16 */
	table(&d, 7, 2, 256);	/* next, DATA16 */
	table(&d, 2, 2, 256);	/* check, DATA16 */
	table(&d, 0, 4, 2);	/* accept, DATA32 */

	name(b, "aadfa");
	put8(b, AA_BLOB);
	/* The kernel aligns the DFA to 8 bytes from the stream's start: pad to it. */
	size_t pad = (8 - ((b->len + 4) % 8)) % 8;
	le32(b, pad + d.len);
	while (pad--)
		put8(b, 0);
	put(b, d.p, d.len);
	free(d.p);
}

static struct buf profile(unsigned entries, const char *pname, int broken)
{
	struct buf b = { 0 };
	unsigned i, j;

	u32_ent(&b, "version", 9);
	struct_ent(&b, "profile");
	str_ent(&b, NULL, pname);
	struct_ent(&b, "flags");
	u32_ent(&b, NULL, 0);	/* not a hat */
	u32_ent(&b, NULL, 0);	/* PACKED_MODE_ENFORCE */
	u32_ent(&b, NULL, 0);	/* no audit */
	put8(&b, AA_STRUCTEND);
	for (i = 0; i < 4; i++)	/* caps allow, audit, quiet, denied */
		u32_ent(&b, NULL, 0);

	/* file rules: the permission table, then the DFA indexing it */
	struct_ent(&b, "perms");
	u32_ent(&b, "version", 1);
	put8(&b, AA_ARRAY);
	le16(&b, entries);
	for (i = 0; i < entries; i++) {
		if (broken && i == entries / 2)
			return b;
		for (j = 0; j < 14; j++)
			u32_ent(&b, NULL, 0);
	}
	put8(&b, AA_ARRAYEND);
	put8(&b, AA_STRUCTEND);
	dfa(&b);
	put8(&b, AA_STRUCTEND);
	return b;
}

static long read_times(void)
{
	char s[32] = "";
	int fd = open(TIMES, O_RDONLY);

	if (fd < 0)
		die(TIMES);
	if (read(fd, s, sizeof(s) - 1) <= 0)
		die(TIMES);
	close(fd);
	return strtol(s, NULL, 10);
}

static void make_it_fail(int on)
{
	int fd = open("/proc/self/make-it-fail", O_WRONLY);

	if (fd < 0 || write(fd, on ? "1" : "0", 1) != 1)
		die("/proc/self/make-it-fail");
	close(fd);
}

/* One write of the whole request, as the kernel's interface requires. */
static int send(const char *file, const void *p, size_t n, int inject)
{
	long before = 0, after;
	ssize_t w;
	int err = 0;
	int fd = open(file, O_WRONLY);

	if (fd < 0)
		die(file);
	if (inject) {
		before = read_times();
		make_it_fail(1);
	}
	w = write(fd, p, n);
	if (w < 0)
		err = errno;
	if (inject) {
		make_it_fail(0);
		after = read_times();
		printf("aa_perms injected=%ld\n", before - after);
	}
	close(fd);
	if (w == (ssize_t)n) {
		printf("aa_perms accepted bytes=%zu\n", n);
		return 0;
	}
	if (w < 0)
		printf("aa_perms refused errno=%d (%s) bytes=%zu\n", err, strerror(err), n);
	else
		printf("aa_perms short write %zd of %zu\n", w, n);
	return 1;
}

int main(int argc, char **argv)
{
	struct buf b;
	int rc;

	setvbuf(stdout, NULL, _IOLBF, 0);
	if (argc >= 4 && (!strcmp(argv[1], "load") || !strcmp(argv[1], "broken"))) {
		unsigned long entries = strtoul(argv[2], NULL, 10);

		if (entries < 1 || entries > 65535)
			return fprintf(stderr, "aa_perms: entries 1 to 65535\n"), 2;
		b = profile(entries, argv[3], !strcmp(argv[1], "broken"));
		rc = send(AA_DIR "/.replace", b.p, b.len,
			  argc >= 5 && !strcmp(argv[4], "inject"));
		free(b.p);
		return rc;
	}
	if (argc == 4 && !strcmp(argv[1], "dump")) {
		b = profile(strtoul(argv[2], NULL, 10), argv[3], 0);
		rc = fwrite(b.p, 1, b.len, stdout) == b.len ? 0 : 2;
		free(b.p);
		return rc;
	}
	if (argc == 3 && !strcmp(argv[1], "remove"))
		return send(AA_DIR "/.remove", argv[2], strlen(argv[2]) + 1, 0);
	fprintf(stderr, "usage: aa_perms load <entries> <name> [inject] | broken <entries> <name> [inject] | remove <name> | dump <entries> <name>\n");
	return 2;
}
