// SPDX-License-Identifier: GPL-3.0-or-later
/* One line of text per record, for a person to read. */
#include <stdio.h>
#include <string.h>

#include "wa_chain.h"
#include "wa_dump.h"

/* A payload of unknown shape: printable bytes as they are, the rest as dots. */
static void print_bytes(const uint8_t *bytes, size_t len)
{
	size_t i;

	printf(" \"");
	for (i = 0; i < len; i++)
		putchar(bytes[i] >= 0x20 && bytes[i] < 0x7f && bytes[i] != '"' ?
			bytes[i] : '.');
	printf("\"");
}

static void print_refusal(uint32_t kind, const struct way_audit_refusal *p)
{
	printf(" target=%llu pid=%u arg=%u",
	       (unsigned long long)le64toh(p->target.id),
	       le32toh(p->target_pid), le32toh(p->arg));
	if (kind == WAY_AUDIT_REFUSE_WATCH)
		printf(" watch=%s", wa_watch_name(le32toh(p->arg)));
	/* The name is the kernel's own words, spaces included ("io_uring credentials"). */
	if (p->name[0])
		printf(" name=%.*s", (int)sizeof(p->name), p->name);
}

/* Two words with no struct of their own: the device (1 way, 2 consent), the call. */
static void print_device(const uint8_t *bytes, size_t len)
{
	uint32_t word[2];

	if (len != sizeof(word)) {
		print_bytes(bytes, len > WAY_AUDIT_PAYLOAD_MAX ?
			    WAY_AUDIT_PAYLOAD_MAX : len);
		return;
	}
	memcpy(word, bytes, sizeof(word));
	printf(" device=%u ioctl=%#x", le32toh(word[0]), le32toh(word[1]));
}

static void print_anchor(const struct way_audit_anchor *p)
{
	char after[2 * WA_HASH_SIZE + 1];

	wa_hex(p->after, WA_HASH_SIZE, after);
	printf(" covers=%llu index=%u register=%u%s breaks=%u after=%s",
	       (unsigned long long)le64toh(p->anchored_seq), le32toh(p->index),
	       le32toh(p->pcr),
	       le32toh(p->flags) & WAY_AUDIT_ANCHOR_BASE ? " base" : "",
	       le32toh(p->breaks), after);
}

static void print_payload(const struct way_audit_entry *e)
{
	const void *p = e->rec.payload;
	size_t len = le16toh(e->rec.payload_len);
	const struct way_audit_start *start = p;
	const struct way_audit_anchor_failed *failed = p;
	const struct way_audit_gap *gap = p;
	const struct way_audit_mint *mint = p;
	const struct way_audit_drop *drop = p;

	switch (wa_kind(e)) {
	case WAY_AUDIT_CHAIN_START:
		printf(" ring=%u register=%u release=%.*s",
		       le32toh(start->ring_size), le32toh(start->pcr),
		       (int)sizeof(start->release), start->release);
		break;
	case WAY_AUDIT_ANCHOR:
		print_anchor(p);
		break;
	case WAY_AUDIT_ANCHOR_FAILED:
		printf(" record=%llu register=%u stage=%u",
		       (unsigned long long)le64toh(failed->seq),
		       le32toh(failed->pcr), le32toh(failed->stage));
		break;
	case WAY_AUDIT_GAP:
		printf(" dropped=%llu%s",
		       (unsigned long long)le64toh(gap->dropped),
		       le32toh(gap->shared) ? " shared" : "");
		break;
	case WAY_AUDIT_MINT:
		printf(" rights=%#llx", (unsigned long long)le64toh(mint->rights));
		break;
	case WAY_AUDIT_DROP:
		printf(" rights=%#llx->%#llx",
		       (unsigned long long)le64toh(drop->before),
		       (unsigned long long)le64toh(drop->after));
		break;
	case WAY_AUDIT_REFUSE_MODULE_LOAD:
	case WAY_AUDIT_REFUSE_MODULE_REQUEST:
	case WAY_AUDIT_REFUSE_BPF:
	case WAY_AUDIT_REFUSE_TRACE:
	case WAY_AUDIT_REFUSE_SIGNAL:
	case WAY_AUDIT_REFUSE_IO_SIGNAL:
	case WAY_AUDIT_REFUSE_MODULE_UNLOAD:
	case WAY_AUDIT_REFUSE_KERNEL:
	case WAY_AUDIT_REFUSE_WATCH:
		print_refusal(wa_kind(e), p);
		break;
	case WAY_AUDIT_REFUSE_DEVICE:
		print_device(p, len);
		break;
	default:
		/* --dump also shows damaged records, before printing the verdict. */
		print_bytes(p, len > sizeof(e->rec.payload) ?
			    sizeof(e->rec.payload) : len);
		break;
	}
}

void wa_dump(const struct wa_view *view)
{
	size_t i;

	for (i = 0; i < view->count; i++) {
		const struct way_audit_entry *e = &view->entries[i];
		const struct way_audit_record *rec = &e->rec;
		uint64_t ns = le64toh(rec->time_ns);

		printf("%llu %llu.%06llu %s subject=%llu/%u%s",
		       (unsigned long long)wa_seq(e),
		       (unsigned long long)(ns / 1000000000),
		       (unsigned long long)(ns % 1000000000 / 1000),
		       wa_kind_name(wa_kind(e)),
		       (unsigned long long)le64toh(rec->subject.id),
		       le32toh(rec->subject.acts_for),
		       le32toh(rec->subject.flags) & WAY_PRINCIPAL_AGENT ?
		       "/agent" : "");
		if (!(le16toh(rec->flags) & WAY_AUDIT_F_NO_ACTOR))
			printf(" pid=%u tid=%u uid=%u euid=%u", le32toh(rec->pid),
			       le32toh(rec->tid), le32toh(rec->uid),
			       le32toh(rec->euid));
		printf(" result=%d", (int32_t)le32toh(rec->result));
		print_payload(e);
		putchar('\n');
	}
}
