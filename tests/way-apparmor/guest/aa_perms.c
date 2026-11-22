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
 *   aa_perms with <table> <entries> <name> [inject]
 *       a profile with a two-entry permission table that also carries
 *       <table> with <entries> entries: "xattrs" (extended-attribute names
 *       of the attachment, 8 bytes each in the kernel), "secmark" (secmark
 *       rules, 16 bytes), "tags" (the tags of the file rules: a string table
 *       and a header table of <entries> entries each, 16 bytes per entry,
 *       and one tag set), "xtable" (the transition table of the file rules,
 *       16 bytes per entry, named by no permission) or "xtable-used" (the
 *       same, its entry <entries>/2 named by the first permission, so the
 *       kernel cuts the table down to <entries>/2 + 1 entries).
 *   aa_perms cut <table> <entries> <name> [inject]
 *       the same profile, ended in the middle of that table (for "tags", of
 *       its header table).
 *   aa_perms reject xtable <entries> <name> [inject]
 *       the "with xtable" profile whole, but its middle transition-table
 *       entry starts with a space, which the kernel's check of an entry
 *       refuses after it has copied the entry: the profile is refused
 *       (-EPROTO) and the copy and the table are freed on the error path.
 *   aa_perms long <kind> <bytes> <name> [inject]
 *       a profile with a two-entry permission table and one string of <bytes>
 *       bytes (with its NUL) of a kind the loader copies with its string
 *       helper: "xtable" (the second of two transition-table entries),
 *       "xattrs" (the second of two extended-attribute names), "secmark"
 *       (the label of the second of two secmark rules), "disconnected" (the
 *       path given to disconnected paths) or "data" (a data key, its value
 *       one byte).
 *   aa_perms longcut <kind> <bytes> <name> [inject]
 *       the same, ended right after the long string (for xtable, xattrs and
 *       secmark a third entry is announced and missing; for data, the key's
 *       value is missing): the kernel copies the string, refuses the profile
 *       and frees the copy on its error path.
 *   aa_perms name <bytes> <prefix> load|remove [inject]
 *       a profile whose name is <prefix> filled with '+' to <bytes> bytes; the
 *       kernel leaves '+' out of the profile's directory name, so only the name
 *       is long. "remove" removes it.
 *   aa_perms rename <old> <name>
 *       a profile with a two-entry permission table that replaces the loaded
 *       profile <old> (its "rename" string).
 *   aa_perms renamecut <old> <name>
 *       the same, ended right after its rename string: refused as broken.
 *   aa_perms attach <string> <name>
 *       a profile with a two-entry permission table whose attachment's match
 *       string is <string> (its "attach" string).
 *   aa_perms remove <name>
 *       removes the profile (.remove).
 *   aa_perms dump <entries> <name>
 *       prints the profile "load" would write, for a look on the host.
 *   aa_perms dumpwith <table> <entries> <name>
 *       prints the profile "with" would write.
 *   aa_perms dumplong <kind> <bytes> <name>
 *       prints the profile "long" would write.
 *
 * The profile: no attachment, enforce mode, no capabilities, no policydb, and
 * file rules made of a "perms" table of <entries> zeroed entries and the
 * smallest DFA the kernel accepts (two states, every accept index 0). Each
 * entry is fourteen tagged u32 values in the blob (70 bytes) and becomes one
 * 52-byte struct aa_perms in the kernel: 30000 entries are a 1.56 MB table,
 * an order-9 request when it must be one contiguous block. The other tables
 * sit where the kernel reads them: the extended-attribute names and the
 * secmark rules after the capabilities, the tags before the permission
 * table, the transition table after the DFA.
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
enum { AA_U8 = 0, AA_U32 = 2, AA_NAME = 4, AA_STRING = 5, AA_BLOB = 6, AA_STRUCT = 7,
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

/*
 * What the profile carries besides its permission table. A table "cut"
 * makes the profile end in the middle of that table's entries.
 */
struct extra {
	unsigned xattrs;	/* extended-attribute names of the attachment */
	unsigned secmark;	/* secmark rules */
	unsigned tags;		/* tags of the file rules: string and header tables */
	unsigned xtable;	/* transition table of the file rules */
	int xref;		/* entry of the transition table permission 0 names, or -1 */
	const char *cut;	/* "perms", "xattrs", "secmark", "tags", "xtable" or NULL */
	int reject;		/* the middle transition-table entry starts with a space */
	const char *lk;		/* the kind of one long string: "xtable", "xattrs", */
				/* "secmark", "disconnected" or "data", or NULL */
	const char *ls;		/* that string */
	int lcut;		/* the profile ends right after the long string */
	const char *rename;	/* the profile this one replaces, or NULL */
	const char *attach;	/* the attachment's match string, or NULL */
	int rcut;		/* the profile ends right after its rename string */
};

/* A string of <bytes> bytes with its NUL: <head>, then <fill> up to the length. */
static char *filled(const char *head, char fill, unsigned long bytes)
{
	char *s = malloc(bytes);
	size_t n = strlen(head);

	if (!s || bytes < n + 1)
		die("filled");
	memcpy(s, head, n);
	memset(s + n, fill, bytes - n - 1);
	s[bytes - 1] = 0;
	return s;
}

static int is_long(const struct extra *x, const char *kind)
{
	return x->lk && !strcmp(x->lk, kind);
}

static int cut(const struct extra *x, const char *table, unsigned i, unsigned n)
{
	return x->cut && !strcmp(x->cut, table) && i == n / 2;
}

static struct buf profile(unsigned entries, const char *pname, const struct extra *x)
{
	struct buf b = { 0 };
	unsigned i, j;

	u32_ent(&b, "version", 9);
	struct_ent(&b, "profile");
	str_ent(&b, NULL, pname);
	/* the profile it replaces, and its attachment's match string (optional) */
	if (x->rename)
		str_ent(&b, "rename", x->rename);
	if (x->rcut)
		return b;
	if (x->attach)
		str_ent(&b, "attach", x->attach);
	/* the path a disconnected path is given (optional, before the flags) */
	if (is_long(x, "disconnected"))
		str_ent(&b, "disconnected", x->ls);
	struct_ent(&b, "flags");
	u32_ent(&b, NULL, 0);	/* not a hat */
	u32_ent(&b, NULL, 0);	/* PACKED_MODE_ENFORCE */
	u32_ent(&b, NULL, 0);	/* no audit */
	put8(&b, AA_STRUCTEND);
	for (i = 0; i < 4; i++)	/* caps allow, audit, quiet, denied */
		u32_ent(&b, NULL, 0);

	/* the attachment's extended-attribute names (unpack_xattrs) */
	if (is_long(x, "xattrs")) {
		struct_ent(&b, "xattrs");
		put8(&b, AA_ARRAY);
		le16(&b, x->lcut ? 3 : 2);
		str_ent(&b, NULL, "user.x");
		str_ent(&b, NULL, x->ls);
		if (x->lcut)
			return b;
		put8(&b, AA_ARRAYEND);
		put8(&b, AA_STRUCTEND);
	}
	if (x->xattrs) {
		struct_ent(&b, "xattrs");
		put8(&b, AA_ARRAY);
		le16(&b, x->xattrs);
		for (i = 0; i < x->xattrs; i++) {
			if (cut(x, "xattrs", i, x->xattrs))
				return b;
			str_ent(&b, NULL, "user.x");
		}
		put8(&b, AA_ARRAYEND);
		put8(&b, AA_STRUCTEND);
	}

	/* secmark rules: audit, deny, label (unpack_secmark) */
	if (is_long(x, "secmark")) {
		struct_ent(&b, "secmark");
		put8(&b, AA_ARRAY);
		le16(&b, x->lcut ? 3 : 2);
		for (i = 0; i < 2; i++) {
			put8(&b, AA_U8);
			put8(&b, 0);
			put8(&b, AA_U8);
			put8(&b, 0);
			str_ent(&b, NULL, i ? x->ls : "*");
		}
		if (x->lcut)
			return b;
		put8(&b, AA_ARRAYEND);
		put8(&b, AA_STRUCTEND);
	}
	if (x->secmark) {
		struct_ent(&b, "secmark");
		put8(&b, AA_ARRAY);
		le16(&b, x->secmark);
		for (i = 0; i < x->secmark; i++) {
			if (cut(x, "secmark", i, x->secmark))
				return b;
			put8(&b, AA_U8);
			put8(&b, 0);
			put8(&b, AA_U8);
			put8(&b, 0);
			str_ent(&b, NULL, "*");
		}
		put8(&b, AA_ARRAYEND);
		put8(&b, AA_STRUCTEND);
	}

	/*
	 * file rules: the tags (a string table of one-string entries, one
	 * header per entry, one tag set), the permission table, the DFA
	 * indexing it, the transition table
	 */
	if (x->tags) {
		struct_ent(&b, "tags");
		u32_ent(&b, "version", 1);
		struct_ent(&b, "strs");
		put8(&b, AA_ARRAY);
		le16(&b, x->tags);
		for (i = 0; i < x->tags; i++) {
			/* a multi-string entry ends with two NULs */
			put8(&b, AA_STRING);
			le16(&b, 3);
			put(&b, "t\0\0", 3);
		}
		put8(&b, AA_ARRAYEND);
		put8(&b, AA_STRUCTEND);
		name(&b, "hdrs");
		put8(&b, AA_ARRAY);
		le16(&b, x->tags);
		for (i = 0; i < x->tags; i++) {
			if (cut(x, "tags", i, x->tags))
				return b;
			u32_ent(&b, NULL, 0);	/* mask */
			u32_ent(&b, NULL, 1);	/* count: one string */
			u32_ent(&b, NULL, 3);	/* size of the entry */
			u32_ent(&b, NULL, i);	/* its string table entry */
		}
		put8(&b, AA_ARRAYEND);
		name(&b, "sets");
		put8(&b, AA_ARRAY);
		le16(&b, 2);
		u32_ent(&b, NULL, 1);	/* one tag in the set */
		u32_ent(&b, NULL, 0);	/* header 0 */
		put8(&b, AA_ARRAYEND);
		put8(&b, AA_STRUCTEND);
	}
	struct_ent(&b, "perms");
	u32_ent(&b, "version", 1);
	put8(&b, AA_ARRAY);
	le16(&b, entries);
	for (i = 0; i < entries; i++) {
		if (cut(x, "perms", i, entries))
			return b;
		for (j = 0; j < 14; j++) {
			/* the twelfth value is xindex: AA_X_TABLE and the entry */
			if (j == 11 && i == 0 && x->xref >= 0)
				u32_ent(&b, NULL, 0x08000000 | x->xref);
			else
				u32_ent(&b, NULL, 0);
		}
	}
	put8(&b, AA_ARRAYEND);
	put8(&b, AA_STRUCTEND);
	dfa(&b);
	if (is_long(x, "xtable")) {
		struct_ent(&b, "xtable");
		put8(&b, AA_ARRAY);
		le16(&b, x->lcut ? 3 : 2);
		str_ent(&b, NULL, "/x");
		str_ent(&b, NULL, x->ls);
		if (x->lcut)
			return b;
		put8(&b, AA_ARRAYEND);
		put8(&b, AA_STRUCTEND);
	}
	if (x->xtable) {
		struct_ent(&b, "xtable");
		put8(&b, AA_ARRAY);
		le16(&b, x->xtable);
		for (i = 0; i < x->xtable; i++) {
			if (cut(x, "xtable", i, x->xtable))
				return b;
			/* the kernel refuses an entry that starts with a space */
			str_ent(&b, NULL, x->reject && i == x->xtable / 2 ? " x" : "/x");
		}
		put8(&b, AA_ARRAYEND);
		put8(&b, AA_STRUCTEND);
	}
	/* the profile's data: one key and its value (a one-byte blob) */
	if (is_long(x, "data")) {
		struct_ent(&b, "data");
		str_ent(&b, NULL, x->ls);
		if (x->lcut)
			return b;
		put8(&b, AA_BLOB);
		le32(&b, 1);
		put8(&b, 'v');
		put8(&b, AA_STRUCTEND);
	}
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

/*
 * Sets *x for a table name of "with" and "cut": its entry count goes to
 * that table, the permission table keeps two entries. "xtable-used" is a
 * transition table whose entry <entries>/2 the first permission names.
 */
static int pick(const char *table, unsigned long n, struct extra *x)
{
	if (!strcmp(table, "xattrs"))
		x->xattrs = n;
	else if (!strcmp(table, "secmark"))
		x->secmark = n;
	else if (!strcmp(table, "tags"))
		x->tags = n;
	else if (!strcmp(table, "xtable"))
		x->xtable = n;
	else if (!strcmp(table, "xtable-used")) {
		x->xtable = n;
		x->xref = n / 2;
	} else
		return -1;
	x->cut = NULL;
	return 0;
}

int main(int argc, char **argv)
{
	struct extra x = { .xref = -1 };
	struct buf b;
	int rc;

	setvbuf(stdout, NULL, _IOLBF, 0);
	if (argc >= 4 && (!strcmp(argv[1], "load") || !strcmp(argv[1], "broken"))) {
		unsigned long entries = strtoul(argv[2], NULL, 10);

		if (entries < 1 || entries > 65535)
			return fprintf(stderr, "aa_perms: entries 1 to 65535\n"), 2;
		if (!strcmp(argv[1], "broken"))
			x.cut = "perms";
		b = profile(entries, argv[3], &x);
		rc = send(AA_DIR "/.replace", b.p, b.len,
			  argc >= 5 && !strcmp(argv[4], "inject"));
		free(b.p);
		return rc;
	}
	if (argc >= 5 && (!strcmp(argv[1], "with") || !strcmp(argv[1], "cut") ||
			  !strcmp(argv[1], "reject"))) {
		unsigned long n = strtoul(argv[3], NULL, 10);

		if (n < 2 || n > 65535 || pick(argv[2], n, &x))
			return fprintf(stderr, "aa_perms: a table xattrs, secmark, tags, xtable or xtable-used of 2 to 65535 entries\n"), 2;
		if (!strcmp(argv[1], "cut"))
			x.cut = !strncmp(argv[2], "xtable", 6) ? "xtable" : argv[2];
		if (!strcmp(argv[1], "reject")) {
			if (strncmp(argv[2], "xtable", 6))
				return fprintf(stderr, "aa_perms: reject takes xtable or xtable-used\n"), 2;
			x.reject = 1;
		}
		b = profile(2, argv[4], &x);
		rc = send(AA_DIR "/.replace", b.p, b.len,
			  argc >= 6 && !strcmp(argv[5], "inject"));
		free(b.p);
		return rc;
	}
	if (argc >= 5 && (!strcmp(argv[1], "long") || !strcmp(argv[1], "longcut") ||
			  !strcmp(argv[1], "dumplong"))) {
		unsigned long n = strtoul(argv[3], NULL, 10);
		const char *k = argv[2];
		const char *head = !strcmp(k, "xtable") || !strcmp(k, "disconnected") ? "/" :
				   !strcmp(k, "xattrs") ? "user." : "k";

		if (n < 16 || n > 65535 || (strcmp(k, "xtable") && strcmp(k, "xattrs") &&
		    strcmp(k, "secmark") && strcmp(k, "disconnected") && strcmp(k, "data")))
			return fprintf(stderr, "aa_perms: a kind xtable, xattrs, secmark, disconnected or data, a length of 16 to 65535 bytes\n"), 2;
		x.lk = k;
		x.ls = filled(head, 'a', n);
		x.lcut = !strcmp(argv[1], "longcut");
		b = profile(2, argv[4], &x);
		if (!strcmp(argv[1], "dumplong"))
			rc = fwrite(b.p, 1, b.len, stdout) == b.len ? 0 : 2;
		else
			rc = send(AA_DIR "/.replace", b.p, b.len,
				  argc >= 6 && !strcmp(argv[5], "inject"));
		free(b.p);
		free((char *)x.ls);
		return rc;
	}
	if (argc == 4 && (!strcmp(argv[1], "rename") || !strcmp(argv[1], "renamecut") ||
			  !strcmp(argv[1], "attach"))) {
		if (!strcmp(argv[1], "attach"))
			x.attach = argv[2];
		else
			x.rename = argv[2];
		x.rcut = !strcmp(argv[1], "renamecut");
		b = profile(2, argv[3], &x);
		rc = send(AA_DIR "/.replace", b.p, b.len, 0);
		free(b.p);
		return rc;
	}
	/*
	 * A profile whose name is <prefix> filled with '+' to <bytes> bytes: '+' is
	 * dropped from the profile's directory name, so only the name is long.
	 */
	if (argc >= 5 && !strcmp(argv[1], "name")) {
		unsigned long n = strtoul(argv[2], NULL, 10);
		char *pn;

		if (n < strlen(argv[3]) + 1 || n > 65535)
			return fprintf(stderr, "aa_perms: a name of up to 65535 bytes\n"), 2;
		pn = filled(argv[3], '+', n);
		if (!strcmp(argv[4], "remove")) {
			rc = send(AA_DIR "/.remove", pn, strlen(pn) + 1, 0);
		} else {
			b = profile(2, pn, &x);
			rc = send(AA_DIR "/.replace", b.p, b.len,
				  argc >= 6 && !strcmp(argv[5], "inject"));
			free(b.p);
		}
		free(pn);
		return rc;
	}
	if (argc == 4 && !strcmp(argv[1], "dump")) {
		b = profile(strtoul(argv[2], NULL, 10), argv[3], &x);
		rc = fwrite(b.p, 1, b.len, stdout) == b.len ? 0 : 2;
		free(b.p);
		return rc;
	}
	if (argc == 5 && !strcmp(argv[1], "dumpwith")) {
		if (pick(argv[2], strtoul(argv[3], NULL, 10), &x))
			return 2;
		b = profile(2, argv[4], &x);
		rc = fwrite(b.p, 1, b.len, stdout) == b.len ? 0 : 2;
		free(b.p);
		return rc;
	}
	if (argc == 3 && !strcmp(argv[1], "remove"))
		return send(AA_DIR "/.remove", argv[2], strlen(argv[2]) + 1, 0);
	fprintf(stderr, "usage: aa_perms load <entries> <name> [inject] | broken <entries> <name> [inject] | with|cut|reject <table> <entries> <name> [inject] | long|longcut <kind> <bytes> <name> [inject] | name <bytes> <prefix> load|remove [inject] | rename|renamecut <old> <name> | attach <string> <name> | remove <name> | dump <entries> <name> | dumpwith <table> <entries> <name>\n");
	return 2;
}
