/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Eight retained tickets and four waiting tickets, inside the project guest. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/way_consent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { \
	fprintf(stderr, "WAY-RT3-FAILED consent_table line=%d errno=%d\n", __LINE__, errno); \
	exit(1); } } while (0)

struct child { pid_t pid; int release; };
struct result { int err; unsigned ticket; };

static struct way_consent_issue request(unsigned ttl)
{
	struct way_consent_issue r = { .ttl_ms = ttl };
	memcpy(r.request.verb, "rt3.table", 9);
	r.request.risk = WAY_CONSENT_RISK_SYSTEM;
	return r;
}

static struct result issue(int fd, unsigned ttl)
{
	struct way_consent_issue r = request(ttl);
	struct result out = {0};
	if (ioctl(fd, WAY_CONSENT_IOC_ISSUE, &r)) out.err = errno;
	else out.ticket = r.ticket;
	return out;
}

static struct child start(unsigned uid, int settle, unsigned ttl)
{
	int ready[2], go[2];
	struct child c;
	struct result r;
	CHECK(pipe(ready) == 0 && pipe(go) == 0);
	c.pid = fork(); CHECK(c.pid >= 0);
	if (!c.pid) {
		int fd;
		char byte;
		close(ready[0]); close(go[1]);
		if (setgroups(0, NULL) || setresgid(uid, uid, uid) || setresuid(uid, uid, uid))
			_exit(90);
		fd = open("/dev/way-consent", O_RDWR);
		if (fd < 0) _exit(91);
		r = issue(fd, ttl);
		if (!r.err && settle) {
			struct way_consent_ref ref = { .ticket = r.ticket };
			if (ioctl(fd, WAY_CONSENT_IOC_WITHDRAW, &ref)) r.err = errno;
		}
		if (write(ready[1], &r, sizeof(r)) != sizeof(r)) _exit(92);
		if (read(go[0], &byte, 1) != 1) _exit(93);
		if (!settle) {
			struct way_consent_poll poll = { .ticket = r.ticket };
			if (ioctl(fd, WAY_CONSENT_IOC_POLL, &poll) ||
			    poll.state != WAY_CONSENT_EXPIRED) _exit(94);
		}
		close(fd);
		_exit(r.err ? 95 : 0);
	}
	close(ready[1]); close(go[0]); c.release = go[1];
	CHECK(read(ready[0], &r, sizeof(r)) == sizeof(r)); close(ready[0]);
	if (r.err) printf("WAY-RT3-DIAG consent uid=%u issue err=%d\n", uid, r.err);
	CHECK(r.err == 0 && r.ticket != 0);
	return c;
}

static void finish(struct child *c, unsigned n)
{
	for (unsigned i = 0; i < n; i++) {
		int status;
		CHECK(write(c[i].release, "x", 1) == 1);
		close(c[i].release);
		CHECK(waitpid(c[i].pid, &status, 0) == c[i].pid);
		CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	}
}

int main(void)
{
	struct child children[8];
	struct result r;
	int root = open("/dev/way-consent", O_RDWR);
	CHECK(root >= 0);
	for (unsigned i = 0; i < 8; i++) children[i] = start(62010 + i, 1, 60000);
	r = issue(root, 60000);
	CHECK(r.err == ENOSPC);
	puts("WAY-RT3-HELD consent eight retained slots refused ninth with ENOSPC");
	finish(children, 8);
	sleep(6);
	r = issue(root, 60000);
	printf("WAY-RT3-DIAG consent issue after eight descriptor closes err=%d ticket=%u\n", r.err, r.ticket);
	close(root);
	root = open("/dev/way-consent", O_RDWR);
	CHECK(root >= 0);
	sleep(1);
	for (unsigned i = 0; i < 4; i++) children[i] = start(62010 + i, 0, 5000);
	r = issue(root, 60000);
	CHECK(r.err == ENOSPC);
	puts("WAY-RT3-HELD consent four waiting places refused fifth with ENOSPC");
	sleep(6);
	children[4] = start(62014, 1, 60000);
	finish(children, 5);
	puts("WAY-RT3-HELD consent expiry released waiting place");
	close(root);
	return 0;
}
