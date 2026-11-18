// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * Host check of the verifier's names (tests/way-audit/host/names.sh builds it):
 * every audit kind and every REFUSE_WATCH argument the kernel header defines has a
 * name of its own, an undefined value stays "unknown", and a refusal record prints its
 * argument's name and the kernel's name for the interface as recorded. kinds.inc and
 * watch.inc are generated from the header's own #define lines.
 */
#include <stdio.h>
#include <string.h>

#include "wa_chain.h"
#include "wa_dump.h"

struct named { uint32_t value; const char *macro; };

static const struct named kinds[] = {
#include "kinds.inc"
};
static const struct named watches[] = {
#include "watch.inc"
};

#define COUNT(a) (sizeof(a) / sizeof(*(a)))

/* 1 if a value has no name or shares one with another; prints the table. */
static int check(const struct named *set, size_t n, const char *(*name_of)(uint32_t),
		 uint32_t undefined)
{
	size_t i, j;
	int bad = 0;

	for (i = 0; i < n; i++) {
		const char *name = name_of(set[i].value);

		printf("%#06x %-34s %s\n", set[i].value, set[i].macro, name);
		if (!strcmp(name, "unknown")) {
			printf("NAMES unnamed %s\n", set[i].macro);
			bad = 1;
		}
		for (j = 0; j < i; j++)
			if (!strcmp(name, name_of(set[j].value))) {
				printf("NAMES %s and %s share a name\n", set[i].macro,
				       set[j].macro);
				bad = 1;
			}
	}
	if (strcmp(name_of(undefined), "unknown")) {
		printf("NAMES undefined %#x is named %s\n", undefined, name_of(undefined));
		bad = 1;
	}
	return bad;
}

static void refusal(struct way_audit_entry *e, uint64_t seq, uint32_t kind, uint32_t arg,
		    const char *name)
{
	struct way_audit_refusal r;

	memset(e, 0, sizeof(*e));
	memset(&r, 0, sizeof(r));
	r.arg = htole32(arg);
	strncpy((char *)r.name, name, sizeof(r.name) - 1);
	e->rec.kind = htole32(kind);
	e->rec.seq = htole64(seq);
	e->rec.result = htole32((uint32_t)-1);
	e->rec.payload_len = htole16(sizeof(r));
	memcpy(e->rec.payload, &r, sizeof(r));
}

int main(void)
{
	struct way_audit_entry e[COUNT(watches) + 4];
	struct wa_view v;
	size_t i, n = 0;
	int bad;

	bad = check(kinds, COUNT(kinds), wa_kind_name, 0x2a);
	bad |= check(watches, COUNT(watches), wa_watch_name, COUNT(watches));
	/* One record per WATCH argument, then the names of wave 13 the kernel writes. */
	for (i = 0; i < COUNT(watches); i++, n++)
		refusal(&e[n], n + 1, WAY_AUDIT_REFUSE_WATCH, watches[i].value, "fanotify");
	refusal(&e[n], n + 1, WAY_AUDIT_REFUSE_KERNEL, 0, "io_uring credentials"), n++;
	refusal(&e[n], n + 1, WAY_AUDIT_REFUSE_TRACE, 0, "perf read"), n++;
	refusal(&e[n], n + 1, WAY_AUDIT_REFUSE_TRACE, 0, "perf write"), n++;
	refusal(&e[n], n + 1, WAY_AUDIT_REFUSE_WATCH, COUNT(watches), "fanotify"), n++;
	memset(&v, 0, sizeof(v));
	v.st.oldest_seq = 1;
	v.entries = e;
	v.count = n;
	wa_dump(&v);
	printf("NAMES %zu kinds, %zu watch arguments: %s\n", COUNT(kinds), COUNT(watches),
	       bad ? "FAIL" : "each has a name of its own");
	return bad;
}
