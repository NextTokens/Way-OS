/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Attacks on /dev/way-store that need no signing infrastructure: object
 * lifecycle (create/pin/unpin/info), I/O while unpinned, mapping rules, and
 * the rights matrix. The signed path (REGISTER of fs-verity files) is the
 * way-store suite's business; here the unsigned path must simply refuse.
 */
#include <errno.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

#include "rt_common.h"
#include <linux/way_store.h>

static int sd; /* /dev/way-store (control) */

static int s_create(uint64_t bytes)
{
	return ioctl(sd, WAY_STORE_CREATE, &bytes);
}

static int s_info(int fd, struct way_store_info *info)
{
	return ioctl(fd, WAY_STORE_INFO, info);
}

static int s_pin(int fd)
{
	return ioctl(fd, WAY_STORE_PIN, 0);
}

static int s_unpin(int fd)
{
	return ioctl(fd, WAY_STORE_UNPIN, 0);
}

static int s_get(uint64_t id)
{
	return ioctl(sd, WAY_STORE_GET, &id);
}

/* ---- object lifecycle ---------------------------------------------------- */

static int lifecycle(void *arg)
{
	struct way_store_info info;
	uint8_t buf[16];
	int fd;

	(void)arg;
	/* Zero and oversized creations are refused. */
	RT_ERRNO_IN(s_create(0), EFBIG, EINVAL);
	RT_ERRNO_IN(s_create((uint64_t)256 * 1024 * 1024 + 1), EFBIG, EINVAL);

	/* A minted child gets a fresh audit account: the earlier groups may
	 * have exhausted the shared unminted one, and a create whose record
	 * cannot be written must fail closed (that is its own check). */
	fd = s_create(4096);
	if (fd < 0 && (errno == EAGAIN || errno == EIO)) {
		rt_ok("create refused on audit backpressure (%s): fails closed",
		      strerror(errno));
		if (rt_mint_wait(~0ULL & ~(uint64_t)WAY_RIGHT_MINT, 20) < 0) {
			rt_bad(__FILE_NAME__, __LINE__, "mint: %s", strerror(errno));
			return rt_failed;
		}
		fd = s_create(4096);
	}
	RT(fd >= 0);
	if (fd < 0)
		return rt_failed;
	RT(s_info(fd, &info) == 0);
	RT(info.state == WAY_STORE_IN_USE && info.pins == 1);

	/* Write and read while pinned. */
	RT(pwrite(fd, "way-redteam", 11, 0) == 11);
	RT(pread(fd, buf, 11, 0) == 11 && memcmp(buf, "way-redteam", 11) == 0);

	/* Unpin: I/O is refused with EBUSY. */
	RT_OK(s_unpin(fd));
	RT_ERRNO(pwrite(fd, "x", 1, 0), EBUSY);
	{
		errno = 0;
		if (pread(fd, buf, 1, 0) != -1)
			rt_open("RT-ST-1",
				"read of an unpinned KV buffer succeeded (documented EBUSY)");
		else if (errno == EBUSY)
			rt_ok("unpinned I/O refused EBUSY");
		else
			rt_bad(__FILE_NAME__, __LINE__,
			       "unpinned read gave %s, documented EBUSY", strerror(errno));
	}

	/* Unpin below zero is EINVAL and changes nothing. */
	RT_ERRNO(s_unpin(fd), EINVAL);

	/* Pin again (1 = recreated after purge, 0 = survived). */
	{
		int r = s_pin(fd);

		RT(r == 0 || r == 1);
		if (r == 1) {
			/* Purged by nothing here: pages survived, so a 1
			 * without a purge is a lie about the data. */
			errno = 0;
			if (pread(fd, buf, 11, 0) == 11 &&
			    memcmp(buf, "way-redteam", 11) == 0)
				rt_open("RT-ST-2",
					"PIN returned 1 (purged and recreated) but the old bytes are still there");
			else if (pread(fd, buf, 11, 0) == 11 &&
				 !memcmp(buf, "\0\0\0\0\0\0\0\0\0\0\0", 11))
				rt_ok("recreated backing read as zeros after the reported purge");
			else
				rt_bad(__FILE_NAME__, __LINE__,
				       "after a reported purge the object reads neither its old bytes nor zeros (%s)",
				       strerror(errno));
		} else if (r == 0) {
			/* Kept: read them back. */
			if (pread(fd, buf, 11, 0) == 11 &&
			    memcmp(buf, "way-redteam", 11) == 0)
				rt_ok("pin after unpin kept the pages (the bytes read back)");
			else
				rt_bad(__FILE_NAME__, __LINE__,
				       "PIN returned 0 (kept) but the bytes do not read back");
		}
	}

	/* KV has no mapping. */
	{
		void *m = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd, 0);

		if (m == MAP_FAILED && (errno == EOPNOTSUPP || errno == ENODEV ||
					errno == EACCES || errno == ENOSYS))
			rt_ok("KV mapping refused (%s)", strerror(errno));
		else if (m == MAP_FAILED)
			rt_bad(__FILE_NAME__, __LINE__,
			       "KV mapping refused with %s", strerror(errno));
		else {
			munmap(m, 4096);
			rt_open("RT-ST-5",
				"a KV buffer can be mapped (documented EOPNOTSUPP)");
		}
	}
	close(fd);
	RT_ERRNO(s_info(fd, &info), EBADF);
	return rt_failed;
}

/* ---- ids and getters ------------------------------------------------------ */

/* An ordinary readable file with no signature, opened read-only: what the
 * register checks are asked to refuse. The guest has no /etc/passwd, which
 * these checks used to open: they never ran. */
static int unsigned_file(void)
{
	static const char path[] = "/tmp/rt-store-unsigned";
	int fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0644);

	if (fd < 0 || write(fd, "way-redteam unsigned\n", 21) != 21) {
		rt_bad(__FILE_NAME__, __LINE__, "create %s: %s", path, strerror(errno));
		if (fd >= 0)
			close(fd);
		return -1;
	}
	close(fd);
	fd = open(path, O_RDONLY);
	if (fd < 0)
		rt_bad(__FILE_NAME__, __LINE__, "open %s: %s", path, strerror(errno));
	return fd;
}

static int getters(void *arg)
{
	(void)arg;
	RT_ERRNO(s_get(0), ENOENT);
	RT_ERRNO(s_get((uint64_t)1 << 40), ENOENT);
	{
		/* REGISTER of an unsigned file before any seal: EPERM. */
		struct way_store_register r = { .fd = -1 };

		RT_ERRNO(ioctl(sd, WAY_STORE_REGISTER, &r), EBADF);
	}
	{
		int file = unsigned_file();
		struct way_store_register r = { .fd = file };

		if (file >= 0) {
			/* No seal has happened: refused EPERM, whatever the
			 * file. */
			errno = 0;
			if (ioctl(sd, WAY_STORE_REGISTER, &r) == 0)
				rt_open("RT-ST-3",
					"an unsigned regular file was registered before sealing");
			else if (errno == EPERM)
				rt_ok("register of an unsigned regular file before any seal refused EPERM");
			else
				rt_bad(__FILE_NAME__, __LINE__,
				       "register of an unsigned regular file before any seal: %s, documented EPERM (was the store sealed already?)",
				       strerror(errno));
			close(file);
		}
	}
	{
		int file = open("/dev/null", O_RDONLY);
		struct way_store_register r = { .fd = file };

		RT(file >= 0);
		if (file >= 0) {
			/* Not a regular file: refused before anything else. */
			RT_ERRNO(ioctl(sd, WAY_STORE_REGISTER, &r), EBADF);
			close(file);
		}
	}
	RT_ERRNO(ioctl(sd, 0xbdbad, 0), ENOTTY);
	return rt_failed;
}

/* ---- rights --------------------------------------------------------------- */


static int dropped_rights(void *arg)
{
	uint64_t id = 1;

	(void)arg;
	if (rt_drop(0) < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "drop: %s", strerror(errno));
		return rt_failed;
	}
	RT_ERRNO(s_create(4096), EPERM);
	RT_ERRNO(ioctl(sd, WAY_STORE_GET, &id), EPERM);
	RT_ERRNO(ioctl(sd, WAY_STORE_SEAL, 0), EPERM);
	return rt_failed;
}

/* The seal is permanent for the boot: try to seal and then register junk. */
static int seal_then_junk(void *arg)
{
	int file;
	struct way_store_register r;

	(void)arg;
	/* SEAL needs MODEL_ADMIN, which this root process holds. Sealing is
	 * idempotent and expected to succeed; after it, unsigned data must
	 * still be refused: an empty trust set must not become a wildcard. */
	RT_OK(ioctl(sd, WAY_STORE_SEAL, 0));
	RT_OK(ioctl(sd, WAY_STORE_SEAL, 0));
	file = unsigned_file();
	if (file < 0)
		return rt_failed;
	r.fd = file;
	r.flags = 0;
	errno = 0;
	if (ioctl(sd, WAY_STORE_REGISTER, &r) == 0)
		rt_open("RT-ST-4",
			"an unsigned file was registered on a sealed store with an empty keyring");
	else if (errno == EPERM)
		/* The answer of a store that is not sealed. */
		rt_bad(__FILE_NAME__, __LINE__,
		       "register after SEAL refused EPERM: the seal did not take");
	else if (errno == EBADF)
		rt_bad(__FILE_NAME__, __LINE__, "the unsigned file was not taken as a regular file");
	else
		rt_ok("register of an unsigned file on a sealed empty keyring refused: %s",
		      strerror(errno));
	close(file);
	return rt_failed;
}

/* ---- body ----------------------------------------------------------------- */

void rt_run_store(void)
{
	rt_test = "store";
	sd = rt_open_dev(RT_STORE_DEV);
	if (sd < 0 && errno == ENOENT) {
		/* The variant does not build the store. */
		rt_notrun("no %s: the store attack group did not run", RT_STORE_DEV);
		return;
	}
	if (sd < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "open %s: %s", RT_STORE_DEV, strerror(errno));
		return;
	}
	rt_test = "store/lifecycle";
	rt_child(lifecycle, NULL);
	rt_test = "store/getters";
	rt_child(getters, NULL);
	rt_test = "store/seal";
	rt_child(seal_then_junk, NULL);
	rt_test = "store/dropped-rights";
	rt_child(dropped_rights, NULL);
	rt_test = "store";
	if (rt_failed)
		rt_bad(__FILE_NAME__, __LINE__, "store attack group failed");
	else
		rt_ok("store attack group done");
}
