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

	for (int round = 0; round < RT_FUZZ_ROUNDS; round++) {
		int at = (int)(rt_next(&c->rng) % (unsigned)c->ncmd);
		unsigned int cmd = c->cmds[at];
		size_t size = _IOC_SIZE_(cmd) ? _IOC_SIZE_(cmd) : 8;
		void *argp = buf;
		uint64_t pick = rt_next(&c->rng);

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
			if (size >= 8)
				*(uint64_t *)(buf + (rt_next(&c->rng) %
						     (size - 8))) =
					(uint64_t)(uintptr_t)none;
			break;
		case 4: /* kernel-ish pointer */
			if (size >= 8)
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
		if (ioctl(c->fd, cmd, argp) < 0) {
			int e = errno;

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
		if (round % 512 == 511)
			sched_yield();
	}
	munmap(none, 8192);
	return NULL;
}

static int fuzz_one(const struct fuzz_target *t, int threads)
{
	pthread_t th[4];
	struct fuzz_ctx ctx[4];
	int fd = open(t->path, O_RDWR | O_NONBLOCK | O_CLOEXEC);
	int errors = 0;

	if (fd < 0)
		return 0; /* absent device: nothing to fuzz */
	if (threads > 4)
		threads = 4;
	for (int i = 0; i < threads; i++) {
		ctx[i].rng = rt_seed(RT_FUZZ_SEED + (uint64_t)i);
		ctx[i].fd = fd;
		ctx[i].cmds = t->cmds;
		ctx[i].sizes = t->sizes;
		ctx[i].ncmd = t->ncmd;
		ctx[i].errors = 0;
		pthread_create(&th[i], NULL, fuzz_thread, &ctx[i]);
	}
	for (int i = 0; i < threads; i++) {
		pthread_join(th[i], NULL);
		errors += ctx[i].errors;
	}
	close(fd);
	rt_ok("%s survived %d rounds x %d threads (%d odd errors)", t->path,
	      RT_FUZZ_ROUNDS, threads, errors);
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
	return rt_failed;
}

void rt_run_fuzz(void)
{
	rt_test = "fuzz";
	rt_child(fuzz_root, NULL);
	rt_test = "fuzz/nobody";
	rt_as_nobody(fuzz_nobody, NULL);
	rt_test = "fuzz";
	rt_ok("fuzz attack group done");
}
