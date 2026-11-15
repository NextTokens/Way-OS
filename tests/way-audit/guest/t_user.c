// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * Records written for a program, and who may read and write: the kernel
 * stamps the writer, and both directions need a right that is tested when it
 * is used, not when the device was opened.
 */
#include <fcntl.h>
#include <pthread.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "audit_util.h"
#include "tests.h"

struct wrote {
	struct way_principal principal;
	pid_t pid;
	pid_t tid;
	uint64_t seq;
};

/* What a lying service would write about itself. */
static const char claim[] = "pid=1 uid=0 principal=0 I am the first process";

static void *emit_claim(void *arg)
{
	struct wrote *wrote = arg;

	wrote->tid = syscall(__NR_gettid);
	EXPECT_OK(au_emit(claim, sizeof(claim), &wrote->seq));
	return NULL;
}

/* A trusted agent writes from a thread that is not its first. */
static void service_writes(void *arg)
{
	struct wrote wrote = { .pid = getpid() };
	pthread_t thread;

	EXPECT_OK(way_mint_agent(WAY_RIGHT_AUDIT_WRITE));
	EXPECT_OK(way_get(&wrote.principal));
	EXPECT(pthread_create(&thread, NULL, emit_claim, &wrote) == 0);
	EXPECT(pthread_join(thread, NULL) == 0);
	tell(&wrote, sizeof(wrote));
}

void t_user_record_carries_the_kernels_view_of_its_writer(void)
{
	const struct way_audit_entry *e;
	struct wa_view view;
	struct wrote wrote;

	ask_child(service_writes, NULL, &wrote, sizeof(wrote));
	EXPECT(wrote.seq != 0);
	EXPECT(wrote.tid != wrote.pid);

	au_load(&view);
	/* The number handed back is the record's own. */
	e = wa_find(&view, wrote.seq);
	EXPECT(e != NULL);
	if (e) {
		EXPECT_EQ(wa_kind(e), WAY_AUDIT_USER);
		/* What the writer said is kept, as its payload and nothing more. */
		EXPECT_EQ(le16toh(e->rec.payload_len), sizeof(claim));
		EXPECT(!memcmp(e->rec.payload, claim, sizeof(claim)));
		/* Who the writer is comes from the kernel. */
		EXPECT_EQ(le16toh(e->rec.flags), 0);
		EXPECT_EQ(le32toh(e->rec.pid), wrote.pid);
		EXPECT_EQ(le32toh(e->rec.tid), wrote.tid);
		EXPECT_EQ(le32toh(e->rec.uid), 0);
		EXPECT_EQ(le32toh(e->rec.euid), 0);
		EXPECT_EQ(le64toh(e->rec.subject.id), wrote.principal.id);
		EXPECT_EQ(le32toh(e->rec.subject.acts_for), 0);
		EXPECT_EQ(le32toh(e->rec.subject.flags), WAY_PRINCIPAL_AGENT);
		EXPECT_EQ((int32_t)le32toh(e->rec.result), 0);
	}
	wa_free(&view);
}

static void agent_writes(void *arg)
{
	struct wrote wrote = { .pid = getpid() };

	EXPECT_OK(way_mint_agent(WAY_RIGHT_AUDIT_WRITE));
	EXPECT_OK(way_get(&wrote.principal));
	EXPECT_OK(au_emit(claim, sizeof(claim), &wrote.seq));
	tell(&wrote, sizeof(wrote));
}

void t_user_record_of_an_agent_names_the_agent(void)
{
	const struct way_audit_entry *e;
	struct wa_view view;
	struct wrote wrote;

	ask_child(agent_writes, NULL, &wrote, sizeof(wrote));
	au_load(&view);
	e = wa_find(&view, wrote.seq);
	EXPECT(e != NULL);
	if (e) {
		EXPECT_EQ(wa_kind(e), WAY_AUDIT_USER);
		EXPECT_EQ(le64toh(e->rec.subject.id), wrote.principal.id);
		EXPECT_EQ(le32toh(e->rec.subject.flags), WAY_PRINCIPAL_AGENT);
		EXPECT_EQ(le32toh(e->rec.pid), wrote.pid);
	}
	wa_free(&view);
}

static void unprivileged_agent_writes(void *arg)
{
	struct wrote wrote = { .pid = getpid() };

	EXPECT_OK(setresuid(4321, 4321, 4321));
	EXPECT_OK(way_mint_agent(WAY_RIGHT_AUDIT_WRITE));
	EXPECT_OK(way_get(&wrote.principal));
	EXPECT_OK(au_emit("runbook", 7, &wrote.seq));
	tell(&wrote, sizeof(wrote));
}

void t_unprivileged_agent_emits_with_its_way_right(void)
{
	const struct way_audit_entry *e;
	struct wa_view view;
	struct wrote wrote;

	ask_child(unprivileged_agent_writes, NULL, &wrote, sizeof(wrote));
	EXPECT(wrote.seq != 0);
	au_load(&view);
	e = wa_find(&view, wrote.seq);
	EXPECT(e != NULL);
	if (e) {
		EXPECT_EQ(wa_kind(e), WAY_AUDIT_USER);
		EXPECT_EQ(le32toh(e->rec.uid), 4321);
		EXPECT_EQ(le32toh(e->rec.euid), 4321);
		EXPECT_EQ(le32toh(e->rec.subject.acts_for), 4321);
		EXPECT_EQ(le64toh(e->rec.subject.id), wrote.principal.id);
		EXPECT_EQ(le32toh(e->rec.subject.flags), WAY_PRINCIPAL_AGENT);
	}
	wa_free(&view);
}

/* ---- rights ------------------------------------------------------------ */

static void writes_without_the_right(void *arg)
{
	uint64_t seq = 0;
	int own;

	/* It works until the right is gone. */
	EXPECT_OK(au_emit("before", 6, &seq));
	EXPECT_OK(way_drop(~WAY_RIGHT_AUDIT_WRITE));
	/* The descriptor was opened by a process that held the right. */
	EXPECT_ERRNO(au_emit("after", 5, &seq), EPERM);
	/* One opened now is no better, and reading is another right. */
	own = wa_open();
	EXPECT(own >= 0);
	way_fd = own;
	EXPECT_ERRNO(au_emit("after", 5, &seq), EPERM);
	tell(&seq, sizeof(seq));
}

static void agent_writes_without_the_right(void *arg)
{
	EXPECT_OK(way_mint_agent(~WAY_RIGHT_AUDIT_WRITE));
	EXPECT_ERRNO(au_emit("agent", 5, NULL), EPERM);
}

static void ordinary_user_cannot_emit(void *arg)
{
	EXPECT_OK(setresuid(4321, 4321, 4321));
	EXPECT_ERRNO(au_emit("ordinary", 8, NULL), EPERM);
}

void t_writing_needs_the_right(void)
{
	uint64_t before = au_head(), last = 0;
	struct wa_view view;

	ask_child(writes_without_the_right, NULL, &last, sizeof(last));
	run(agent_writes_without_the_right, NULL);
	run(ordinary_user_cannot_emit, NULL);
	/* Of five attempts only the one made with the right left a record. */
	au_load(&view);
	EXPECT(last > before);
	EXPECT_EQ(au_count(&view, before, WAY_AUDIT_USER, ANY_ID), 1);
	wa_free(&view);
}

static void reads_without_the_right(void *arg)
{
	struct way_audit_entry entry;
	struct way_audit_status st;
	int own;

	EXPECT_OK(wa_status(way_fd, &st));
	EXPECT(wa_read(way_fd, 1, &entry, 1, NULL) == 1);

	EXPECT_OK(way_drop(~WAY_RIGHT_AUDIT_READ));
	EXPECT_ERRNO(wa_status(way_fd, &st), EPERM);
	EXPECT_ERRNO(wa_read(way_fd, 1, &entry, 1, NULL), EPERM);
	own = wa_open();
	EXPECT(own >= 0);
	EXPECT_ERRNO(wa_status(own, &st), EPERM);
	EXPECT_ERRNO(wa_read(own, 1, &entry, 1, NULL), EPERM);
	/* The verifier is refused like anyone else and says so. */
	EXPECT_EQ(au_verify("--wait", "0"), 3);
	/* Writing is another right and still held. */
	EXPECT_OK(au_emit("still", 5, NULL));
}

static void agent_reads_without_the_right(void *arg)
{
	struct way_audit_status st;

	EXPECT_OK(way_mint_agent(~WAY_RIGHT_AUDIT_READ));
	EXPECT_ERRNO(wa_status(way_fd, &st), EPERM);
}

static void agent_reads_with_the_right(void *arg)
{
	struct way_audit_status st;

	EXPECT_OK(way_mint_agent(WAY_RIGHT_AUDIT_READ));
	EXPECT_OK(wa_status(way_fd, &st));
}

void t_reading_needs_the_right(void)
{
	run(reads_without_the_right, NULL);
	run(agent_reads_without_the_right, NULL);
	run(agent_reads_with_the_right, NULL);
}

/* ---- malformed requests ------------------------------------------------ */

void t_malformed_requests_are_refused(void)
{
	struct way_audit_emit emit = { .len = WAY_AUDIT_PAYLOAD_MAX + 1 };
	struct way_audit_entry entries[2];
	struct way_audit_read read = {
		.seq = 1,
		.buf = (uintptr_t)entries,
		.count = 1,
		.reserved = 1,
	};
	uint8_t full[WAY_AUDIT_PAYLOAD_MAX];
	uint64_t before = au_head(), empty = 0, seq = 0, first = 0;
	const struct way_audit_entry *e;
	struct wa_view view;

	EXPECT_ERRNO(ioctl(way_fd, WAY_IOC_AUDIT_EMIT, &emit), EINVAL);
	emit.len = 1;
	emit.reserved = 1;
	EXPECT_ERRNO(ioctl(way_fd, WAY_IOC_AUDIT_EMIT, &emit), EINVAL);
	EXPECT_ERRNO(ioctl(way_fd, WAY_IOC_AUDIT_READ, &read), EINVAL);
	EXPECT_ERRNO(ioctl(way_fd, WAY_IOC_AUDIT_EMIT, NULL), EFAULT);
	EXPECT_ERRNO(ioctl(way_fd, WAY_IOC_AUDIT_STATUS, NULL), EFAULT);
	read.reserved = 0;
	read.buf = 0;
	EXPECT_ERRNO(ioctl(way_fd, WAY_IOC_AUDIT_READ, &read), EFAULT);

	/* The two ends of what is allowed: an empty payload and a full one. */
	memset(full, 0xa5, sizeof(full));
	EXPECT_OK(au_emit(NULL, 0, &empty));
	EXPECT_OK(au_emit(full, sizeof(full), &seq));
	EXPECT(empty > before && seq > empty);

	au_load(&view);
	/* None of the malformed requests wrote anything. */
	EXPECT_EQ(au_count(&view, before, WAY_AUDIT_USER, ANY_ID), 2);
	e = wa_find(&view, empty);
	EXPECT(e && le16toh(e->rec.payload_len) == 0);
	e = wa_find(&view, seq);
	EXPECT(e && le16toh(e->rec.payload_len) == sizeof(full) &&
	       !memcmp(e->rec.payload, full, sizeof(full)));
	wa_free(&view);

	/* Reading past the end gives nothing; asking for none gives none. */
	EXPECT(wa_read(way_fd, seq + 1000, entries, 2, &first) == 0);
	EXPECT(wa_read(way_fd, 1, entries, 0, &first) == 0);
	/* Records come in order and without holes from where they were asked. */
	EXPECT(wa_read(way_fd, empty, entries, 2, &first) == 2);
	EXPECT_EQ(first, empty);
	EXPECT_EQ(wa_seq(&entries[0]), empty);
	EXPECT_EQ(wa_seq(&entries[1]), empty + 1);
}
