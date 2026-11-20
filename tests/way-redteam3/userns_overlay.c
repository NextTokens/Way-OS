/* SPDX-License-Identifier: GPL-3.0-or-later */
/* A mapped ordinary user mounts an overlay, then its agent reads it. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/lsm.h>
#include <linux/way.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define UID 1703

static int write_map(pid_t pid, const char *name, const char *data)
{
	char path[80];
	snprintf(path, sizeof(path), "/proc/%d/%s", pid, name);
	int fd = open(path, O_WRONLY);
	if (fd < 0) return -1;
	int rc = write(fd, data, strlen(data)) == (ssize_t)strlen(data) ? 0 : -1;
	close(fd);
	return rc;
}

static int mint(void)
{
	struct { struct lsm_ctx ctx; struct way_op op; } a = {
		.ctx = { .id = LSM_ID_WAY, .len = sizeof(a), .ctx_len = sizeof(struct way_op) },
		.op = { .op = WAY_OP_MINT_AGENT, .rights = ~0ULL & ~(uint64_t)WAY_RIGHT_MINT },
	};
	return syscall(SYS_lsm_set_self_attr, LSM_ATTR_CURRENT, &a, sizeof(a), 0);
}

static int child(int ready, int go)
{
	char byte;
	if (setgroups(0, NULL) || setresgid(UID, UID, UID) ||
	    setresuid(UID, UID, UID)) return 10;
	if (unshare(CLONE_NEWUSER | CLONE_NEWNS)) {
		printf("WAY-RT3-NOTRUN user namespace unavailable: %s\n", strerror(errno));
		return 0;
	}
	if (write(ready, "u", 1) != 1 || read(go, &byte, 1) != 1 || byte != 'g') return 11;
	if (mkdir("/tmp/rt3-u-upper", 0700) || mkdir("/tmp/rt3-u-overlay", 0700)) return 12;
	if (mount("tmpfs", "/tmp/rt3-u-upper", "tmpfs", 0, "")) {
		printf("WAY-RT3-NOTRUN user tmpfs mount unavailable: %s\n", strerror(errno));
		return 0;
	}
	if (mkdir("/tmp/rt3-u-upper/upper", 0700) ||
	    mkdir("/tmp/rt3-u-upper/work", 0700)) return 13;
	if (mount("overlay", "/tmp/rt3-u-overlay", "overlay", 0,
	    "lowerdir=/sys/kernel/tracing,upperdir=/tmp/rt3-u-upper/upper,workdir=/tmp/rt3-u-upper/work")) {
		printf("WAY-RT3-NOTRUN user overlay over tracefs unavailable: %s\n", strerror(errno));
		return 0;
	}
	int fd = open("/tmp/rt3-u-overlay/README", O_RDONLY);
	if (fd < 0) {
		int overlay_errno = errno;
		int direct = open("/sys/kernel/tracing/README", O_RDONLY);
		printf("WAY-RT3-NOTRUN ordinary user's overlay read unavailable: %s; direct read %s\n",
		       strerror(overlay_errno), direct >= 0 ? "worked" : strerror(errno));
		if (direct >= 0) close(direct);
		return 0;
	}
	close(fd);
	if (mint()) return 14;
	errno = 0;
	fd = open("/tmp/rt3-u-overlay/README", O_RDONLY);
	if (fd >= 0) {
		close(fd);
		puts("WAY-RT3-FAILED agent read tracefs through its user's overlay");
		return 15;
	}
	if (errno != EPERM) return 16;
	puts("WAY-RT3-HELD userns overlay read by agent refused EPERM");
	return 0;
}

int main(void)
{
	int ready[2], go[2], status;
	char byte;
	if (access("/way/test.sh", R_OK)) return 2;
	if (mount("tracefs", "/sys/kernel/tracing", "tracefs", 0, "") && errno != EBUSY) {
		printf("WAY-RT3-NOTRUN tracefs mount unavailable: %s\n", strerror(errno));
		return 0;
	}
	/* The positive control: the user must be able to read the README itself, or its
	 * agent's refusal says nothing. tracefs keeps its root directory to its owner (mode
	 * 0700) unless mounted otherwise, and every run before this one stopped there
	 * ("overlay read unavailable: Permission denied; direct read Permission denied").
	 * The directory is opened to others (mode=0755) and the user's group is made tracefs's
	 * (gid=, a tracefs mount option an administrator may use): the files keep their own
	 * modes, and the README is 0440 (TRACE_MODE_READ), readable by its group. */
	if (mount(NULL, "/sys/kernel/tracing", NULL, MS_REMOUNT, "mode=0755,gid=1703")) {
		printf("WAY-RT3-FAILED tracefs remount mode=0755,gid=1703: %s\n", strerror(errno));
		return 8;
	}
	if (pipe(ready) || pipe(go)) return 3;
	pid_t pid = fork();
	if (pid < 0) return 4;
	if (!pid) {
		close(ready[0]); close(go[1]);
		int rc = child(ready[1], go[0]);
		fflush(stdout);
		_exit(rc);
	}
	close(ready[1]); close(go[0]);
	if (read(ready[0], &byte, 1) != 1) {
		/* The child already named the upstream unshare refusal. */
		if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status)) return 5;
		return WEXITSTATUS(status);
	}
	if (byte != 'u' || write_map(pid, "setgroups", "deny\n") ||
	    write_map(pid, "uid_map", "0 1703 1\n") ||
	    write_map(pid, "gid_map", "0 1703 1\n")) {
		fprintf(stderr, "WAY-RT3-FAILED parent namespace maps errno=%d\n", errno);
		return 6;
	}
	if (write(go[1], "g", 1) != 1 || waitpid(pid, &status, 0) != pid ||
	    !WIFEXITED(status)) return 7;
	return WEXITSTATUS(status);
}
