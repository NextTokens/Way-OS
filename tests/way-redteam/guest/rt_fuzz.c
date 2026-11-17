/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * The fixed-seed fuzzer over every Way device, from root and from an
 * unprivileged user: malformed ioctl structures built from valid templates,
 * bit flips, reserved-field dirt, wrong directions and sizes, wild pointers,
 * and concurrent mutation from several threads.
 *
 * The judge is survival: the guest must not crash, hang or splat, and the
 * kernel log must stay clean (the outside checks WAY-KERNEL lines). Any
 * semantic outcome is acceptable for a fuzzed call.
 */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/mman.h>
#include <unistd.h>

#include "rt_common.h"
#include <linux/way_consent.h>
#include <linux/way_decide.h>
#include <linux/way_engine.h>
#include <linux/way_store.h>

/* Deterministic: same build, same seed, same calls in the same order. */
#define RT_FUZZ_SEED 0x5245445445414d30ULL /* "REDTEAM0" */
#define RT_FUZZ_ROUNDS 4000

struct fuzz_target {
	const char *path;
	unsigned int cmds[12];
	size_t sizes[12];
	int ncmd;
};

struct fuzz_ctx {
	struct rt_rng rng;
	int fd;
	const unsigned int *cmds;
	const size_t *sizes;
	int ncmd;
	int errors;
	long calls;
	/* The device's own commands, their number and size as the header
	 * gives them (the rounds that craft the command word are not
	 * these), and how many of them got past the door: neither ENOTTY,
	 * which is no command of the device, nor EPERM or EACCES, a refusal
	 * before the operation. Only these say the device was fuzzed. */
	long known, known_reached;
};

static void fill_targets(struct fuzz_target *t, int *n)
{
	int k = 0;
	int j;

	j = 0;
	t[k].path = RT_WAY_DEV;
	t[k].cmds[j++] = WAY_IOC_PEER;
	t[k].cmds[j++] = WAY_IOC_AUDIT_STATUS;
	t[k].cmds[j++] = WAY_IOC_AUDIT_READ;
	t[k].cmds[j++] = WAY_IOC_AUDIT_EMIT;
	t[k].ncmd = j;
	k++;

	j = 0;
	t[k].path = RT_CONSENT_DEV;
	t[k].cmds[j++] = WAY_CONSENT_IOC_ISSUE;
	t[k].cmds[j++] = WAY_CONSENT_IOC_LIST;
	t[k].cmds[j++] = WAY_CONSENT_IOC_READ;
	t[k].cmds[j++] = WAY_CONSENT_IOC_SHOW;
	t[k].cmds[j++] = WAY_CONSENT_IOC_ANSWER;
	t[k].cmds[j++] = WAY_CONSENT_IOC_POLL;
	t[k].cmds[j++] = WAY_CONSENT_IOC_REDEEM;
	t[k].cmds[j++] = WAY_CONSENT_IOC_WITHDRAW;
	t[k].ncmd = j;
	k++;

	j = 0;
	t[k].path = RT_ENGINE_DEV;
	t[k].cmds[j++] = WAY_ENGINE_LOAD;
	t[k].cmds[j++] = WAY_ENGINE_RUN;
	t[k].cmds[j++] = WAY_ENGINE_QUERY;
	t[k].cmds[j++] = WAY_ENGINE_UNLOAD;
	t[k].cmds[j++] = WAY_ENGINE_LOAD_STORE;
	t[k].ncmd = j;
	k++;

	j = 0;
	t[k].path = RT_DECIDE_DEV;
	t[k].cmds[j++] = WAY_DECIDE_IOC_CALL;
	t[k].cmds[j++] = WAY_DECIDE_IOC_BIND;
	t[k].ncmd = j;
	k++;

	j = 0;
	t[k].path = RT_STORE_DEV;
	t[k].cmds[j++] = WAY_STORE_SEAL;
	t[k].cmds[j++] = WAY_STORE_REGISTER;
	t[k].cmds[j++] = WAY_STORE_GET;
	t[k].cmds[j++] = WAY_STORE_CREATE;
	t[k].ncmd = j;
	k++;

	*n = k;
}

static unsigned int _IOC_SIZE_(unsigned int cmd)
{
	return (cmd >> 16) & 0x3fff;
}

static void *fuzz_thread(void *arg)
{
	struct fuzz_ctx *c = arg;
	uint8_t buf[640];
	uint8_t out[640];
	void *none = mmap(NULL, 8192, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);

	/* Without the page the "unmapped argument" rounds would be given
	 * MAP_FAILED: no calls are made, and the count says so. */
	if (none == MAP_FAILED) {
		c->errors++;
		return NULL;
	}

	for (int round = 0; round < RT_FUZZ_ROUNDS; round++) {
		int at = (int)(rt_next(&c->rng) % (unsigned)c->ncmd);
		unsigned int cmd = c->cmds[at];
		size_t size = _IOC_SIZE_(cmd) ? _IOC_SIZE_(cmd) : 8;
		void *argp = buf;
		uint64_t pick = rt_next(&c->rng);
		int own;

		if (size > sizeof(buf))
			size = sizeof(buf);
		/* A valid-ish template, then deterministic dirt. */
		for (size_t i = 0; i < size; i++)
			buf[i] = (uint8_t)rt_next(&c->rng);
		switch (pick % 16) {
		case 0: /* bit flips */
			for (int i = 0; i < 8; i++)
				buf[rt_next(&c->rng) % size] ^=
					1u << (rt_next(&c->rng) % 8);
			break;
		case 1: /* all ones */
			memset(buf, 0xff, size);
			break;
		case 2: /* all zeros */
			memset(buf, 0, size);
			break;
		case 3: /* wild user pointer inside the structure */
			if (size > 8)
				*(uint64_t *)(buf + (rt_next(&c->rng) %
						     (size - 8))) =
					(uint64_t)(uintptr_t)none;
			break;
		case 4: /* kernel-ish pointer */
			if (size > 8)
				*(uint64_t *)(buf + (rt_next(&c->rng) %
						     (size - 8))) =
					0xffff880000000000ull | (rt_next(&c->rng) >> 8);
			break;
		case 5: /* small integer fields at extremes */
			if (size >= 4)
				*(uint32_t *)(buf + (rt_next(&c->rng) %
						     (size - 4))) =
					(uint32_t)rt_next(&c->rng);
			break;
		case 6: /* craft the direction and size bits of cmd */
			cmd = (cmd & ~0xc0000000u & ~0x3fff0000u) |
			      ((unsigned)(rt_next(&c->rng) & 0x3fff) << 16) |
			      0x40000000u;
			break;
		case 7: /* point the argument itself at unmapped memory */
			argp = none;
			break;
		case 8: /* a read-only argument for a writing call */
			argp = out;
			break;
		default:
			break;
		}
		errno = 0;
		c->calls++;
		own = cmd == c->cmds[at];
		c->known += own;
		if (ioctl(c->fd, cmd, argp) < 0) {
			int e = errno;

			/* One of the device's own commands that it answered
			 * itself, past the answers that need none of the
			 * operation's code. What a crafted command word is
			 * answered proves nothing about the device's own. */
			if (own && e != ENOTTY && e != EPERM && e != EACCES)
				c->known_reached++;

			/* Any errno is fine; these two are not. */
			if (e != EAGAIN && e != EBUSY && e != EPERM &&
			    e != EINVAL && e != ENOTTY && e != EFAULT &&
			    e != ENOENT && e != EACCES && e != ESRCH &&
			    e != EBADF && e != ENOMEM && e != ENOSPC &&
			    e != EIO && e != ETIMEDOUT && e != EALREADY &&
			    e != EOVERFLOW && e != ESTALE && e != EKEYREJECTED &&
			    e != EBADRQC && e != EBADMSG && e != EINTR &&
			    e != ENODATA && e != E2BIG && e != ENODEV &&
			    e != EOPNOTSUPP && e != EFBIG && e != EPROTO)
				c->errors++;
		}
		else if (own)
			c->known_reached++;
		if (round % 512 == 511)
			sched_yield();
	}
	munmap(none, 8192);
	return NULL;
}

/* Targets this process really fuzzed. */
static int fuzzed_targets;

static int fuzz_one(const struct fuzz_target *t, int threads)
{
	pthread_t th[4];
	struct fuzz_ctx ctx[4];
	int fd = open(t->path, O_RDWR | O_NONBLOCK | O_CLOEXEC);
	int errors = 0, started = 0;
	long calls = 0, known = 0, reached = 0;

	if (fd < 0) {
		/* Not fuzzed, and said so: the engine is 0600 by design, so
		 * for an unprivileged user that refusal is the answer. */
		if (errno == EACCES && getuid() != 0 && !strcmp(t->path, RT_ENGINE_DEV))
			rt_ok("%s is not openable by uid %u (EACCES): nothing to fuzz",
			      t->path, (unsigned)getuid());
		else if (errno == ENOENT)
			/* Not built or not loaded in this variant. */
			rt_notrun("%s is not in this guest: not fuzzed", t->path);
		else
			/* Root's open, or a refusal no device documents. */
			rt_bad(__FILE_NAME__, __LINE__, "open %s as uid %u: %s",
			       t->path, (unsigned)getuid(), strerror(errno));
		return 0;
	}
	if (threads > 4)
		threads = 4;
	for (int i = 0; i < threads; i++) {
		ctx[i].rng = rt_seed(RT_FUZZ_SEED + (uint64_t)i);
		ctx[i].fd = fd;
		ctx[i].cmds = t->cmds;
		ctx[i].sizes = t->sizes;
		ctx[i].ncmd = t->ncmd;
		ctx[i].errors = 0;
		ctx[i].calls = 0;
		ctx[i].known = 0;
		ctx[i].known_reached = 0;
		if (pthread_create(&th[started], NULL, fuzz_thread, &ctx[i]) == 0)
			started++;
	}
	for (int i = 0; i < started; i++)
		pthread_join(th[i], NULL);
	for (int i = 0; i < threads; i++) {
		errors += ctx[i].errors;
		calls += ctx[i].calls;
		known += ctx[i].known;
		reached += ctx[i].known_reached;
	}
	close(fd);
	/* The figures are what the threads did, not what they were asked. */
	if (started != threads || calls != (long)threads * RT_FUZZ_ROUNDS)
		rt_bad(__FILE_NAME__, __LINE__,
		       "%s: %d of %d fuzz threads ran, %ld of %ld calls made",
		       t->path, started, threads, calls, (long)threads * RT_FUZZ_ROUNDS);
	else if (!reached && getuid() == 0)
		/* Root holds every right and the calls are the device's own
		 * commands: none getting past ENOTTY or EPERM is a command
		 * table that matches nothing, or a device that is broken. */
		rt_bad(__FILE_NAME__, __LINE__,
		       "%s answered ENOTTY, EPERM or EACCES to all %ld of its own commands that root made (%ld calls in all): none was reached",
		       t->path, known, calls);
	else if (!reached)
		/* What is expected of each device that opens for an
		 * unprivileged user: /dev/way answers a peer query, the
		 * consent device, decide and the store take requests from
		 * any user (the engine does not open at all, above). None
		 * documents refusing every command, so that is no result of
		 * its own and nothing was fuzzed. */
		rt_bad(__FILE_NAME__, __LINE__,
		       "%s answered ENOTTY, EPERM or EACCES to all %ld of its own commands that uid %u made (%ld calls in all): none was reached",
		       t->path, known, (unsigned)getuid(), calls);
	else {
		rt_ok("%s survived %ld calls from %d threads: of %ld made with its own commands, %ld got past ENOTTY, EPERM and EACCES (%d odd errors)",
		      t->path, calls, threads, known, reached, errors);
		/* Fuzzed: its commands were reached. */
		fuzzed_targets++;
	}
	return errors;
}

static int fuzz_root(void *arg)
{
	struct fuzz_target targets[8];
	int n = 0, errors = 0;

	(void)arg;
	fill_targets(targets, &n);
	for (int i = 0; i < n; i++)
		errors += fuzz_one(&targets[i], 3);
	if (errors)
		rt_bad(__FILE_NAME__, __LINE__,
		       "fuzzing saw %d unexpected returns", errors);
	if (!fuzzed_targets)
		rt_bad(__FILE_NAME__, __LINE__, "no device's commands were reached by root's fuzz");
	return rt_failed;
}

static int fuzz_nobody(void *arg)
{
	struct fuzz_target targets[8];
	int n = 0, errors = 0;

	(void)arg;
	fill_targets(targets, &n);
	for (int i = 0; i < n; i++)
		errors += fuzz_one(&targets[i], 2);
	if (errors)
		rt_bad(__FILE_NAME__, __LINE__,
		       "unprivileged fuzzing saw %d unexpected returns", errors);
	if (!fuzzed_targets)
		rt_bad(__FILE_NAME__, __LINE__, "no device's commands were reached by the unprivileged fuzz");
	return rt_failed;
}

void rt_run_fuzz(void)
{
	rt_test = "fuzz";
	rt_child(fuzz_root, NULL);
	rt_test = "fuzz/nobody";
	rt_as_nobody(fuzz_nobody, NULL);
	rt_test = "fuzz";
	if (rt_failed)
		rt_bad(__FILE_NAME__, __LINE__, "fuzz attack group failed");
	else
		rt_ok("fuzz attack group done");
}
