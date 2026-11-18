// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * The principal and its two operations, seen through lsm_get_self_attr() and
 * lsm_set_self_attr(): the module is there, the first process holds every
 * right, DROP cannot be undone, MINT_AGENT needs the right and yields an
 * agent that cannot mint.
 */
#include <fcntl.h>
#include <pthread.h>
#include <sys/stat.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

#include "harness.h"
#include "tests.h"

void t_module_is_listed(void)
{
	char list[256] = ",";
	__u64 ids[32];
	__u32 size = sizeof(ids);
	long n, i, found = 0;
	ssize_t len;
	int fd;

	fd = open("/sys/kernel/security/lsm", O_RDONLY);
	EXPECT(fd >= 0);
	len = read(fd, list + 1, sizeof(list) - 3);
	close(fd);
	EXPECT(len > 0);
	if (len <= 0)
		return;
	if (list[len] == '\n')
		len--;
	list[len + 1] = ',';
	list[len + 2] = '\0';
	EXPECT(strstr(list, ",way,") != NULL);

	n = syscall(__NR_lsm_list_modules, ids, &size, 0);
	EXPECT(n > 0);
	for (i = 0; i < n; i++)
		found += ids[i] == LSM_ID_WAY;
	EXPECT(found == 1);
}

void t_first_process_holds_every_right(void)
{
	struct way_principal self, init;
	int way_fd, pidfd;

	/* This process descends from the first one and changed nothing. */
	EXPECT_OK(way_get(&self));
	EXPECT(self.id == 0);
	EXPECT(self.flags == 0);
	EXPECT(self.rights == WAY_RIGHTS_ALL);
	EXPECT(self.acts_for == getuid());

	/* And the first process itself, as the kernel reports it. */
	way_fd = open("/dev/way", O_RDONLY);
	pidfd = sys_pidfd_open(1);
	EXPECT(way_fd >= 0 && pidfd >= 0);
	EXPECT_OK(way_peer(way_fd, pidfd, &init));
	EXPECT(init.id == 0);
	EXPECT(init.flags == 0);
	EXPECT(init.rights == WAY_RIGHTS_ALL);
	close(pidfd);
	close(way_fd);
}

void t_get_follows_the_lsm_calls(void)
{
	const __u32 entry = sizeof(struct lsm_ctx) + sizeof(struct way_principal);
	__u64 raw[128];
	struct lsm_ctx *ctx = NULL;
	__u32 size = sizeof(raw), at = 0;
	long n, i;

	/* All modules: Way's entry is among them, in the standard framing. */
	memset(raw, 0, sizeof(raw));
	n = sys_lsm_get_self_attr(LSM_ATTR_CURRENT, raw, &size, 0);
	EXPECT(n >= 1);
	for (i = 0; i < n && at < size; i++) {
		ctx = (struct lsm_ctx *)((char *)raw + at);
		if (ctx->id == LSM_ID_WAY)
			break;
		at += ctx->len;
		ctx = NULL;
	}
	EXPECT(ctx != NULL);
	if (ctx) {
		EXPECT(ctx->flags == 0);
		EXPECT(ctx->ctx_len == sizeof(struct way_principal));
		EXPECT(ctx->len == entry);
	}

	/* Too little room: told how much is needed. */
	memset(raw, 0, sizeof(raw));
	raw[0] = LSM_ID_WAY;
	size = 8;
	EXPECT_ERRNO(sys_lsm_get_self_attr(LSM_ATTR_CURRENT, raw, &size,
					   LSM_FLAG_SINGLE), E2BIG);
	EXPECT(size == entry);

	/* Way has one attribute only. */
	size = sizeof(raw);
	EXPECT_ERRNO(sys_lsm_get_self_attr(LSM_ATTR_EXEC, raw, &size,
					   LSM_FLAG_SINGLE), EOPNOTSUPP);
}

/* Send a hand-built set request; @edit damages one field of a valid one. */
static long set_edited(void (*edit)(struct way_ctx_buf *, struct way_op *),
		       unsigned int attr, __u32 syscall_flags)
{
	struct way_op op = { .op = WAY_OP_DROP, .rights = ~0ULL };
	struct way_ctx_buf buf;

	memset(&buf, 0, sizeof(buf));
	buf.ctx.id = LSM_ID_WAY;
	buf.ctx.ctx_len = sizeof(op);
	buf.ctx.len = sizeof(buf.ctx) + sizeof(op);
	if (edit)
		edit(&buf, &op);
	memcpy(buf.value, &op, sizeof(op));
	return sys_lsm_set_self_attr(attr, &buf, buf.ctx.len, syscall_flags);
}

static void edit_op_zero(struct way_ctx_buf *b, struct way_op *op) { op->op = 0; }
static void edit_op_unknown(struct way_ctx_buf *b, struct way_op *op) { op->op = 3; }
static void edit_reserved(struct way_ctx_buf *b, struct way_op *op) { op->reserved = 1; }
static void edit_ctx_flags(struct way_ctx_buf *b, struct way_op *op) { b->ctx.flags = 1; }
static void edit_short(struct way_ctx_buf *b, struct way_op *op) { b->ctx.ctx_len -= 8; }
static void edit_long(struct way_ctx_buf *b, struct way_op *op)
{
	b->ctx.ctx_len += 8;
	b->ctx.len += 8;
}

static void malformed_sets(void *arg)
{
	struct way_principal p;

	EXPECT_OK(set_edited(NULL, LSM_ATTR_CURRENT, 0));
	EXPECT_ERRNO(set_edited(edit_op_zero, LSM_ATTR_CURRENT, 0), EINVAL);
	EXPECT_ERRNO(set_edited(edit_op_unknown, LSM_ATTR_CURRENT, 0), EINVAL);
	EXPECT_ERRNO(set_edited(edit_reserved, LSM_ATTR_CURRENT, 0), EINVAL);
	EXPECT_ERRNO(set_edited(edit_ctx_flags, LSM_ATTR_CURRENT, 0), EINVAL);
	EXPECT_ERRNO(set_edited(edit_short, LSM_ATTR_CURRENT, 0), EINVAL);
	EXPECT_ERRNO(set_edited(edit_long, LSM_ATTR_CURRENT, 0), EINVAL);
	EXPECT_ERRNO(set_edited(NULL, LSM_ATTR_EXEC, 0), EOPNOTSUPP);
	EXPECT_ERRNO(set_edited(NULL, LSM_ATTR_CURRENT, 1), EINVAL);

	/* None of that changed anything. */
	EXPECT_OK(way_get(&p));
	EXPECT(p.id == 0 && p.flags == 0 && p.rights == WAY_RIGHTS_ALL);
}

void t_set_refuses_malformed_requests(void)
{
	run(malformed_sets, NULL);
}

static void expect_rights(void *arg)
{
	struct way_principal p;

	EXPECT_OK(way_get(&p));
	EXPECT(p.rights == *(__u64 *)arg);
	/* A descendant cannot take back what an ancestor dropped either. */
	EXPECT_OK(way_drop(WAY_RIGHTS_ALL));
	EXPECT_OK(way_get(&p));
	EXPECT(p.rights == *(__u64 *)arg);
}

static void drop_and_try_to_regain(void *arg)
{
	__u64 left = WAY_RIGHTS_ALL & ~(WAY_RIGHT_AUDIT_WRITE | WAY_RIGHT_DECIDE);
	struct way_principal p;

	EXPECT_OK(way_drop(~(WAY_RIGHT_AUDIT_WRITE | WAY_RIGHT_DECIDE)));
	EXPECT_OK(way_get(&p));
	EXPECT(p.rights == left);
	/* Dropping is all that happened: still no principal of its own. */
	EXPECT(p.id == 0 && p.flags == 0);

	/* Asking to keep everything gives nothing back. */
	EXPECT_OK(way_drop(WAY_RIGHTS_ALL));
	EXPECT_OK(way_drop(~0ULL));
	EXPECT_OK(way_get(&p));
	EXPECT(p.rights == left);

	/* Across fork. */
	run(expect_rights, &left);
	/* Across fork and exec. */
	EXPECT_OK(exec_principal(&p));
	EXPECT(p.rights == left);

	/* A second drop narrows further, and that too is kept. */
	left &= ~WAY_RIGHT_MODEL_ADMIN;
	EXPECT_OK(way_drop(~WAY_RIGHT_MODEL_ADMIN));
	run(expect_rights, &left);
	EXPECT_OK(exec_principal(&p));
	EXPECT(p.rights == left);

	/* Bits that are not rights never appear. */
	EXPECT_OK(way_drop(left | (1ULL << 40)));
	EXPECT_OK(way_get(&p));
	EXPECT(p.rights == left);

	EXPECT_OK(way_drop(0));
	EXPECT_OK(way_get(&p));
	EXPECT(p.rights == 0);
	EXPECT_OK(exec_principal(&p));
	EXPECT(p.rights == 0);
}

void t_drop_cannot_be_undone(void)
{
	struct way_principal p;

	run(drop_and_try_to_regain, NULL);
	/* What a child dropped is the child's loss only. */
	EXPECT_OK(way_get(&p));
	EXPECT(p.rights == WAY_RIGHTS_ALL);
}

static void mint_without_the_right(void *arg)
{
	struct way_principal p;

	EXPECT_OK(way_drop(~WAY_RIGHT_MINT));
	EXPECT_ERRNO(way_mint_agent(~0ULL), EPERM);
	EXPECT_OK(way_get(&p));
	EXPECT(p.id == 0 && p.flags == 0);
	EXPECT(p.rights == (WAY_RIGHTS_ALL & ~WAY_RIGHT_MINT));
}

void t_mint_needs_the_right(void)
{
	run(mint_without_the_right, NULL);
}

static void *sleeper(void *arg)
{
	for (;;)
		pause();
	return NULL;
}

static void mint_with_two_threads(void *arg)
{
	struct way_principal p;
	pthread_t thread;

	EXPECT(pthread_create(&thread, NULL, sleeper, NULL) == 0);
	EXPECT_ERRNO(way_mint_agent(~0ULL), EBUSY);
	EXPECT_OK(way_get(&p));
	EXPECT(p.id == 0 && p.flags == 0 && p.rights == WAY_RIGHTS_ALL);
}

void t_mint_needs_a_single_thread(void)
{
	run(mint_with_two_threads, NULL);
}

/* What a new agent looks like, and that it stays that way. */
static void become_agent(void *arg)
{
	const __u64 kept = WAY_RIGHT_MODEL_USE | WAY_RIGHT_CONSENT_REDEEM;
	struct way_principal p, q;
	int *id_fd = arg;

	/* Real uid 1001, effective uid still root: the real one counts. */
	EXPECT_OK(setresuid(1001, 0, 0));
	/* Asking to keep the mint right does not keep it. */
	EXPECT_OK(way_mint_agent(kept | WAY_RIGHT_MINT));
	EXPECT_OK(way_get(&p));
	EXPECT(p.id != 0);
	EXPECT(p.flags == WAY_PRINCIPAL_AGENT);
	EXPECT(p.rights == kept);
	EXPECT(p.acts_for == 1001);

	/* An agent cannot mint again, whatever it asks to keep. */
	EXPECT_ERRNO(way_mint_agent(~0ULL), EPERM);
	EXPECT_ERRNO(way_mint_agent(0), EPERM);
	EXPECT_OK(way_get(&q));
	EXPECT(same_principal(&p, &q));

	/* The agent identity remains; non-root keeps MODEL_USE, but loses REDEEM. */
	EXPECT_OK(setresuid(1002, 1002, 1002));
	EXPECT_OK(way_get(&q));
	EXPECT(q.id == p.id && q.flags == p.flags && q.acts_for == p.acts_for);
	EXPECT(q.rights == WAY_RIGHT_MODEL_USE);

	/* Exec cannot restore the rights removed at the uid transition. */
	EXPECT_OK(exec_principal(&q));
	EXPECT(q.id == p.id && q.flags == p.flags && q.acts_for == p.acts_for);
	EXPECT(q.rights == WAY_RIGHT_MODEL_USE);

	/* An agent may drop like anyone, and stays the same agent. */
	EXPECT_OK(way_drop(WAY_RIGHT_MODEL_USE));
	EXPECT_OK(way_drop(~0ULL));
	EXPECT_OK(exec_principal(&q));
	EXPECT(q.id == p.id && q.flags == p.flags && q.acts_for == p.acts_for);
	EXPECT(q.rights == WAY_RIGHT_MODEL_USE);

	EXPECT(write(*id_fd, &p.id, sizeof(p.id)) == sizeof(p.id));
}

void t_mint_makes_distinct_agents_that_cannot_mint(void)
{
	struct way_principal self;
	__u64 ids[3] = { 0 };
	int fds[2], i;

	EXPECT_OK(pipe(fds));
	for (i = 0; i < 3; i++) {
		run(become_agent, &fds[1]);
		EXPECT(read(fds[0], &ids[i], sizeof(ids[i])) == sizeof(ids[i]));
	}
	close(fds[0]);
	close(fds[1]);
	EXPECT(ids[0] && ids[1] && ids[2]);
	EXPECT(ids[0] != ids[1] && ids[1] != ids[2] && ids[0] != ids[2]);

	/* Minting changed the children, not this process. */
	EXPECT_OK(way_get(&self));
	EXPECT(self.id == 0 && self.flags == 0 && self.rights == WAY_RIGHTS_ALL);
}

/* An agent of an ordinary user runs a set-uid-root program. */
static void agent_runs_setuid_program(void *arg)
{
	struct way_principal before;
	struct shown shown;

	EXPECT_OK(setresuid(1000, 1000, 1000));
	EXPECT_OK(way_mint_agent(WAY_RIGHT_MODEL_USE));
	EXPECT_OK(way_get(&before));

	EXPECT_OK(exec_show(arg, &shown));
	/* The program did gain root ... */
	EXPECT(shown.euid == 0);
	/* ... but cannot recover the rights already removed at non-root uid. */
	EXPECT(same_principal(&shown.principal, &before));
	EXPECT(shown.principal.flags == WAY_PRINCIPAL_AGENT);
	EXPECT(shown.principal.rights == WAY_RIGHT_MODEL_USE);
	EXPECT(shown.principal.acts_for == 1000);
}

static void root_runs_setuid_nonroot_program(void *arg)
{
	struct shown shown;
	struct way_principal before;

	EXPECT_OK(way_get(&before));
	EXPECT(before.rights == WAY_RIGHTS_ALL);
	EXPECT_OK(exec_show(arg, &shown));
	EXPECT(shown.euid == 60100);
	EXPECT(shown.principal.id == 0 && shown.principal.flags == 0);
	EXPECT(shown.principal.rights == (WAY_RIGHT_MINT | WAY_RIGHT_CONSENT_ISSUE |
					WAY_RIGHT_AUDIT_READ | WAY_RIGHT_AUDIT_WRITE |
					WAY_RIGHT_DECIDE | WAY_RIGHT_MODEL_USE));
}

void t_setuid_program_keeps_the_principal(void)
{
	static char path[] = "/tmp/way_guest_setuid";
	char block[65536];
	ssize_t len;
	int in, out;

	in = open("/proc/self/exe", O_RDONLY);
	out = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0755);
	EXPECT(in >= 0 && out >= 0);
	while ((len = read(in, block, sizeof(block))) > 0)
		EXPECT(write(out, block, len) == len);
	EXPECT_OK(fchown(out, 0, 0));
	EXPECT_OK(fchmod(out, 04755));
	close(in);
	close(out);

	run(agent_runs_setuid_program, path);
	out = open(path, O_WRONLY);
	EXPECT(out >= 0);
	EXPECT_OK(fchown(out, 60100, 60100));
	EXPECT_OK(fchmod(out, 04755));
	close(out);
	run(root_runs_setuid_nonroot_program, path);
	unlink(path);
}
