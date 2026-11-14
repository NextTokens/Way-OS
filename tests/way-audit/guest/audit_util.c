// SPDX-License-Identifier: GPL-3.0-or-later
/* See audit_util.h. */
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "audit_util.h"

int mode;
int way_fd = -1;

uint64_t au_head(void)
{
	struct way_audit_status st;

	EXPECT_OK(wa_status(way_fd, &st));
	return st.head_seq;
}

void au_load(struct wa_view *view)
{
	EXPECT_OK(wa_load(way_fd, view));
}

static int matches(const struct way_audit_entry *e, uint64_t after,
		   uint32_t kind)
{
	return wa_seq(e) > after && wa_kind(e) == kind;
}

const struct way_audit_entry *au_find(const struct wa_view *view, uint64_t after,
				      uint32_t kind, uint64_t id)
{
	size_t i;

	for (i = 0; i < view->count; i++) {
		const struct way_audit_entry *e = &view->entries[i];

		if (matches(e, after, kind) &&
		    (id == ANY_ID || le64toh(e->rec.subject.id) == id))
			return e;
	}
	return NULL;
}

const struct way_audit_entry *au_find_pid(const struct wa_view *view,
					  uint64_t after, uint32_t kind,
					  pid_t pid)
{
	size_t i;

	for (i = 0; i < view->count; i++) {
		const struct way_audit_entry *e = &view->entries[i];

		if (matches(e, after, kind) && le32toh(e->rec.pid) == (uint32_t)pid)
			return e;
	}
	return NULL;
}

unsigned int au_count(const struct wa_view *view, uint64_t after, uint32_t kind,
		      uint64_t id)
{
	unsigned int n = 0;
	size_t i;

	for (i = 0; i < view->count; i++) {
		const struct way_audit_entry *e = &view->entries[i];

		if (matches(e, after, kind) &&
		    (id == ANY_ID || le64toh(e->rec.subject.id) == id))
			n++;
	}
	return n;
}

int au_emit(const void *payload, uint32_t len, uint64_t *seq)
{
	struct way_audit_emit req = { .len = len };

	if (len && len <= sizeof(req.payload))
		memcpy(req.payload, payload, len);
	if (ioctl(way_fd, WAY_IOC_AUDIT_EMIT, &req) < 0)
		return -1;
	if (seq)
		*seq = req.seq;
	return 0;
}

static long now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

int au_settle(struct wa_view *view, struct wa_report *report, int ms)
{
	long deadline = now_ms() + ms;
	uint8_t pcr[WA_HASH_SIZE];

	for (;;) {
		if (wa_load(way_fd, view) < 0) {
			test_fail(__FILE_NAME__, __LINE__, "reading the chain: %s",
				  strerror(errno));
			memset(report, 0, sizeof(*report));
			return 0;
		}
		wa_check(view, report);
		if (!report->anchors && mode == MODE_NOTPM)
			return 1;
		if (report->anchors && !report->pending &&
		    !view->st.dropped_unstated &&
		    wa_tpm_pcr_read(view->st.pcr, pcr) == 0 &&
		    !memcmp(pcr, report->expected, sizeof(pcr)))
			return 1;
		if (now_ms() >= deadline)
			return 0;
		wa_free(view);
		usleep(20000);
	}
}

int au_verify(const char *option, const char *value)
{
	int status;
	pid_t pid = fork();

	if (pid < 0)
		return -1;
	if (!pid) {
		execl("/way/way-audit-verify", "way-audit-verify", "--quiet",
		      option, value, (char *)NULL);
		_exit(127);
	}
	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status))
		return -1;
	return WEXITSTATUS(status);
}
