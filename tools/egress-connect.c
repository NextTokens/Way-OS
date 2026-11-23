// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * egress-connect: join one forwarded guest connection to the egress relay's socket.
 *
 * The emulator starts this program for every TCP connection the guest opens to its one
 * forwarded address (-netdev user,restrict=on,guestfwd=tcp:<address>:<port>-cmd:<this> <socket>),
 * with that connection on its standard input and output. It connects to the relay's UNIX
 * socket (tools/egress-relay.py), the one argument, given by the build machine's runner and
 * never by the guest, and passes bytes both ways unchanged. It does nothing else: it reads no
 * environment, interprets no byte, and prints nothing, as its standard error may be the guest's
 * connection too; how it ended is its exit status alone.
 *
 * The connection is two directions, guest to relay and relay to guest, each with its own state:
 * a bounded buffer (64 KiB), whether its source has ended, whether its destination is closed. A
 * direction reads only when its buffer is empty and its source has not ended; writes only when
 * its buffer holds bytes; once its source has ended and its buffer is empty it passes the end on
 * (a half-close of its destination) and is done; when its destination fails it is done, and what
 * it still held is not delivered. The relay's full close (its socket hangs up) closes the guest
 * to relay direction (the relay reads no more); the other direction still forwards everything
 * the relay sent before it. One poll waits for exactly what the two directions need, with one
 * deadline; no read or write happens outside it, and none blocks. In each round, bytes already
 * held are written before anything is read, and nothing ends the program but both directions
 * done, or the deadline: no order of events can drop a byte that was already on its way to a
 * side that still reads.
 *
 * The deadline is the earliest of: IDLE_SECONDS without a byte moved either way; the relay's
 * first byte (or its end) within REPLY_SECONDS; once the relay's direction is done, CLOSE_SECONDS
 * of silence from the guest (a guest that keeps sending keeps the connection, within the other
 * bounds); the lifetime, LIFE_SECONDS (an alarm a little later backs it).
 *
 * Bounds before the relay has admitted anything: a core limit of exactly 1 byte (set before
 * anything else); at most SLOTS connectors alive at once (each holds a lock on one of the files
 * slot-0 .. slot-<SLOTS-1> in the socket's folder, which only this user may enter; it is released
 * when the program ends, however it ends); the relay reached within CONNECT_SECONDS.
 *
 * What it cannot bound: how often the emulator STARTS it (once per forwarded connection, before
 * any code of this project runs). That bound is the run's end: a connector that finds no free
 * slot, or cannot reach the relay, makes the one mark "overflow" in the socket's folder (created
 * once, its word "slots" or "unreached"; it never grows), on which the relay records one limit
 * line and ends, and the runner, polling tools/instance/egress.sh's egress_tripped, ends the
 * guest. The constants can be set when it is built (-D), which the host test does to keep its
 * waits short.
 *
 * The socket's path may be longer than the 107 bytes a socket address holds (a run folder deep in
 * a checkout): the socket's folder is opened once, as a descriptor that does not follow a link
 * (O_PATH | O_DIRECTORY | O_NOFOLLOW), and everything in it is reached through that descriptor:
 * the slot files and the mark by openat, the socket by its RELATIVE name after fchdir to it. Only
 * the socket's own name must fit a socket address. The working folder is not restored: after the
 * fchdir the program resolves no path at all (it moves bytes between descriptors, and the mark of
 * a relay it could not reach is made with openat on the folder's descriptor), and it is a process
 * of its own, started for this one connection.
 *
 * Exit status: 0 when both directions are done (each passed its end on, or its destination
 * closed: the relay's full close with a guest still sending ends so); 1 when the socket could not
 * be reached, or a read or write failed otherwise than by a closed peer; 2 when called wrongly; 3
 * on the deadline; 4 when no slot was free.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <string.h>
#include <stdio.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <limits.h>
#include <unistd.h>

#ifndef IDLE_SECONDS
#define IDLE_SECONDS 600
#endif
#ifndef LIFE_SECONDS
#define LIFE_SECONDS (6 * 3600)
#endif
#ifndef CONNECT_SECONDS
#define CONNECT_SECONDS 5
#endif
#ifndef REPLY_SECONDS
#define REPLY_SECONDS 45
#endif
#ifndef CLOSE_SECONDS
#define CLOSE_SECONDS 5
#endif
#ifndef SLOTS
#define SLOTS 64
#endif
#define BUFFER 65536

/* The socket's folder, opened once in main(): what the program makes there goes through it. */
static int folder_fd = -1;

/* The one overflow mark in the socket's folder, made once: later ones find it there and add nothing. */
static void mark(const char *path, size_t len, const char *word)
{
	int fd;

	if (folder_fd < 0 || len == 0 || path[0] != '/')
		return;
	fd = openat(folder_fd, "overflow", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
	if (fd < 0)
		return;
	if (write(fd, word, strlen(word)) < 0) {
		/* The file is the mark; its word only says which. */
	}
	close(fd);
}

static int nonblocking(int fd)
{
	int flags = fcntl(fd, F_GETFL);

	return flags < 0 ? -1 : fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

/* The end of one direction: the reader saw its end, so the writer's side is shut. */
static void shut(int fd)
{
	if (shutdown(fd, SHUT_WR) != 0)
		close(fd);
}

static long long now_ms(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return (long long)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* One of the SLOTS lock files in the socket's folder, held until the program ends; -1 if none is free. */
static int take_slot(const char *path, size_t len)
{
	char name[32];

	if (folder_fd < 0 || len == 0 || path[0] != '/')
		return -2;
	for (int i = 0; i < SLOTS; i++) {
		int fd;

		if (snprintf(name, sizeof(name), "slot-%d", i) >= (int)sizeof(name))
			return -2;
		fd = openat(folder_fd, name, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
		if (fd < 0)
			return -2;
		if (flock(fd, LOCK_EX | LOCK_NB) == 0)
			return fd;
		close(fd);
	}
	return -1;
}

/* Connect within CONNECT_SECONDS: a relay whose queue is full makes a connector wait no longer. */
static int reach(int s, const struct sockaddr_un *addr)
{
	long long end = now_ms() + CONNECT_SECONDS * 1000LL;
	int flags = fcntl(s, F_GETFL);

	if (flags < 0 || fcntl(s, F_SETFL, flags | O_NONBLOCK) != 0)
		return -1;
	while (connect(s, (const struct sockaddr *)addr, sizeof(*addr)) != 0) {
		if (errno != EAGAIN && errno != EINTR)
			return -1;
		if (now_ms() >= end)
			return -1;
		poll(NULL, 0, 20);
	}
	return fcntl(s, F_SETFL, flags);
}

/* One direction of the connection: bytes read from `from`, held, written to `to`. */
struct way {
	int from, to;
	char buf[BUFFER];
	size_t off, len;	/* the bytes held: buf[off..len) */
	int ended;		/* its source has ended */
	int closed;		/* its destination failed: done, what it held not delivered */
	int passed;		/* its end has been passed on to its destination */
	int error;		/* a failure other than a closed peer */
};

static int done(const struct way *w)
{
	return w->closed || w->passed;
}

static int wants_read(const struct way *w)
{
	return !done(w) && !w->ended && w->off == w->len;
}

static int wants_write(const struct way *w)
{
	return !done(w) && w->off < w->len;
}

static int peer_gone(int e)
{
	return e == EPIPE || e == ECONNRESET || e == ENOTCONN;
}

/* One read into the empty buffer: 1 when bytes came. */
static int take(struct way *w)
{
	ssize_t n = read(w->from, w->buf, sizeof(w->buf));

	if (n > 0) {
		w->off = 0;
		w->len = (size_t)n;
		return 1;
	}
	if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))
		return 0;
	w->ended = 1;
	if (n < 0 && !peer_gone(errno))
		w->error = 1;
	return 0;
}

/* One write of what is held: 1 when bytes went. */
static int give(struct way *w)
{
	ssize_t n = write(w->to, w->buf + w->off, w->len - w->off);

	if (n > 0) {
		w->off += (size_t)n;
		return 1;
	}
	if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))
		return 0;
	w->closed = 1;
	if (n < 0 && !peer_gone(errno))
		w->error = 1;
	return 0;
}

/* A direction whose source has ended with nothing held passes the end on, and is done. */
static void settle(struct way *w)
{
	if (!done(w) && w->ended && w->off == w->len) {
		shut(w->to);
		w->passed = 1;
	}
}

static long long sooner(long long a, long long b)
{
	return a < b ? a : b;
}

static struct way up, down;	/* guest to relay, relay to guest */

/* The pump: returns the exit status. */
static int pump(int s)
{
	long long start = now_ms(), moved = start, guest = start, down_done = 0;
	int answered = 0;

	up.from = 0, up.to = s;
	down.from = s, down.to = 1;
	for (;;) {
		struct pollfd fds[3];
		int n = 0, g_in = -1, g_out = -1, r = -1, ready;
		long long now, deadline;

		settle(&up);
		settle(&down);
		if (done(&up) && done(&down))
			return up.error || down.error ? 1 : 0;
		now = now_ms();
		if (done(&down) && !down_done)
			down_done = now;
		deadline = moved + IDLE_SECONDS * 1000LL;
		if (!answered)
			deadline = sooner(deadline, start + REPLY_SECONDS * 1000LL);
		if (down_done)
			deadline = sooner(deadline, (guest > down_done ? guest : down_done) + CLOSE_SECONDS * 1000LL);
		deadline = sooner(deadline, start + LIFE_SECONDS * 1000LL);
		if (now >= deadline)
			return 3;

		if (wants_read(&up)) {
			fds[n] = (struct pollfd){ .fd = 0, .events = POLLIN };
			g_in = n++;
		}
		if (wants_write(&down)) {
			fds[n] = (struct pollfd){ .fd = 1, .events = POLLOUT };
			g_out = n++;
		}
		/* The relay's socket, also with no event wanted while the guest's direction runs: its hang-up. */
		if (wants_read(&down) || wants_write(&up) || !done(&up)) {
			fds[n] = (struct pollfd){ .fd = s, .events = (short)((wants_read(&down) ? POLLIN : 0) |
										(wants_write(&up) ? POLLOUT : 0)) };
			r = n++;
		}
		ready = poll(fds, (nfds_t)n, (int)(deadline - now));
		if (ready < 0 && errno == EINTR)
			continue;
		if (ready < 0)
			return 1;
		if (ready == 0)
			continue;
		now = now_ms();
		/* Held bytes first. */
		if (g_out >= 0 && fds[g_out].revents && give(&down))
			moved = now;
		if (r >= 0 && (fds[r].revents & (POLLOUT | POLLHUP | POLLERR)) && wants_write(&up) && give(&up))
			moved = now;
		/* Then reads, each only into an empty buffer. */
		if (r >= 0 && (fds[r].revents & (POLLIN | POLLHUP | POLLERR)) && wants_read(&down)) {
			if (take(&down))
				moved = now;
			if (down.len || down.ended)
				answered = 1;
		}
		if (g_in >= 0 && fds[g_in].revents && wants_read(&up) && take(&up))
			moved = guest = now;
		/* The relay's full close: it reads nothing more the guest sends. */
		if (r >= 0 && (fds[r].revents & (POLLHUP | POLLERR)) && !done(&up))
			up.closed = 1;
	}
}

int main(int argc, char **argv)
{
	struct rlimit core = { 1, 1 };
	struct sockaddr_un addr;
	struct stat held;
	char folder[PATH_MAX];
	const char *base;
	int s, devnull, slot;
	size_t len;

	if (setrlimit(RLIMIT_CORE, &core) != 0)
		return 1;
	/* Standard error may be the guest's connection: nothing is ever written there. */
	devnull = open("/dev/null", O_WRONLY | O_CLOEXEC);
	if (devnull < 0 || dup2(devnull, 2) != 2)
		return 1;
	if (argc != 2 || argv[1][0] != '/')
		return 2;
	len = strlen(argv[1]);
	/*
	 * One plain path, or it is a wrong call: no empty, "." or ".." component anywhere ("//",
	 * "/./", "/../", or one at its end), so the folder is the path up to its one last slash and a
	 * link as its last component is never followed (a trailing slash would make open() follow it).
	 */
	if (len >= sizeof(folder) || strstr(argv[1], "//") || strstr(argv[1], "/./") || strstr(argv[1], "/../"))
		return 2;
	base = strrchr(argv[1], '/') + 1;
	if (*base == '\0' || strcmp(base, ".") == 0 || strcmp(base, "..") == 0)
		return 2;
	/* The socket by its name relative to its folder: a name too long for an address is a wrong call. */
	if (strlen(base) >= sizeof(addr.sun_path))
		return 2;
	memcpy(folder, argv[1], (size_t)(base - argv[1]));
	folder[base - argv[1] > 1 ? base - argv[1] - 1 : 1] = '\0';
	folder_fd = open(folder, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (folder_fd < 0)
		return 1;
	/* The folder as the relay holds it: a folder of this user that only this user may enter. */
	if (fstat(folder_fd, &held) != 0 || !S_ISDIR(held.st_mode) || held.st_uid != geteuid() || (held.st_mode & 077) != 0)
		return 1;
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	memcpy(addr.sun_path, base, strlen(base));
	signal(SIGPIPE, SIG_IGN);
	alarm(LIFE_SECONDS + 10);
	slot = take_slot(argv[1], len);
	if (slot == -1) {
		mark(argv[1], len, "slots");
		return 4;
	}
	if (slot < 0)
		return 1;

	s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (s < 0 || fchdir(folder_fd) != 0 || reach(s, &addr) != 0) {
		mark(argv[1], len, "unreached");
		return 1;
	}
	if (nonblocking(0) != 0 || nonblocking(1) != 0 || nonblocking(s) != 0)
		return 1;
	return pump(s);
}
