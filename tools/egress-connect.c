// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * egress-connect: join one forwarded guest connection to the egress relay's socket.
 *
 * The emulator starts this program for every TCP connection the guest opens to its one
 * forwarded address (-netdev user,restrict=on,guestfwd=tcp:<address>:<port>-cmd:<this> <socket>),
 * with that connection on its standard input and output. It connects to the relay's UNIX
 * socket (tools/egress-relay.py), the one argument, given by the build machine's runner and
 * never by the guest, and passes bytes both ways unchanged. The relay's end of stream is one of
 * two things. A half-close: the far host has finished sending, the relay shut down its sending
 * side and still reads; the connector passes that end on to the guest and goes on carrying the
 * guest's bytes to the relay until the guest's side ends, or the relay closes for good, or the
 * guest has sent nothing for CLOSE_SECONDS. A full close: the relay has closed the connection
 * (its socket hangs up, or a write to it fails); the connector ends at once, its slot free,
 * whatever the guest still does.
 * It does nothing else: it reads no environment, interprets no byte, and prints nothing, as
 * its standard error may be the guest's connection too; how it ended is its exit status alone.
 *
 * Bounds, so that what a guest makes the emulator start stays small before the relay has
 * admitted anything: a core limit of exactly 1 byte (set before anything else); at most SLOTS
 * connectors alive at once (each holds a lock on one of the files slot-0 .. slot-<SLOTS-1> in the
 * socket's folder, which only this user may enter; without a free one it ends at once); the
 * relay reached within CONNECT_SECONDS (a relay that is gone ends it at once, one that does not
 * accept within that time too); the relay's first byte within REPLY_SECONDS (the relay answers
 * every request, refusal or tunnel, well within it: a connector that is never admitted ends);
 * then a connection closed after IDLE_SECONDS without a byte either way (CLOSE_SECONDS without a
 * byte from the guest once the relay has ended its stream), and a lifetime of
 * LIFE_SECONDS. Every read and write is non-blocking: a write that cannot go on (a guest that
 * stops reading) waits IDLE_SECONDS at most, then the connector ends. One 64 KiB buffer.
 *
 * What it cannot bound: how often the emulator STARTS it (once per forwarded connection, before
 * any code of this project runs). That bound is the run's end: a connector that finds no free
 * slot, or cannot reach the relay, makes the one mark "overflow" in the socket's folder (created
 * once, its word "slots" or "unreached"; it never grows), on which the relay records one limit
 * line and ends, and the runner, polling tools/instance/egress.sh's egress_tripped, ends the
 * guest. The relay has bounds of its own, tighter than these. The
 * constants can be set when it is built (-D), which the host test does to keep its waits short.
 *
 * Exit status: 0 when the connection ended (both sides, or the relay's full close), 1 when the socket could not be reached or a
 * transfer failed, 2 when called wrongly, 3 on a time bound, 4 when no slot was free.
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
#include <sys/un.h>
#include <time.h>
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

static char buffer[BUFFER];

static long long now_ms(void);

/* Write all of it, the descriptor non-blocking: -1 on an error, -2 when it could not go on for
 * IDLE_SECONDS (the reader stopped reading). */
static int write_all(int fd, const char *p, size_t n)
{
	long long end = now_ms() + IDLE_SECONDS * 1000LL;

	while (n) {
		ssize_t w = write(fd, p, n);

		if (w < 0 && errno == EINTR)
			continue;
		if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
			struct pollfd out = { .fd = fd, .events = POLLOUT };
			long long left = end - now_ms();

			if (left <= 0)
				return -2;
			if (poll(&out, 1, (int)left) < 0 && errno != EINTR)
				return -1;
			continue;
		}
		if (w <= 0)
			return -1;
		p += w;
		n -= (size_t)w;
		end = now_ms() + IDLE_SECONDS * 1000LL;
	}
	return 0;
}

/* The one overflow mark in the socket's folder, made once: later ones find it there and add nothing. */
static void mark(const char *path, size_t len, const char *word)
{
	char name[sizeof(((struct sockaddr_un *)0)->sun_path) + 16];
	size_t folder = len;
	int fd;

	while (folder > 0 && path[folder - 1] != '/')
		folder--;
	if (folder <= 1 || snprintf(name, sizeof(name), "%.*soverflow", (int)folder, path) >= (int)sizeof(name))
		return;
	fd = open(name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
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
	char name[sizeof(((struct sockaddr_un *)0)->sun_path) + 16];
	size_t folder = len;

	while (folder > 0 && path[folder - 1] != '/')
		folder--;
	if (folder <= 1)
		return -2;
	for (int i = 0; i < SLOTS; i++) {
		int fd;

		if (snprintf(name, sizeof(name), "%.*sslot-%d", (int)folder, path, i) >= (int)sizeof(name))
			return -2;
		fd = open(name, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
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

int main(int argc, char **argv)
{
	struct rlimit core = { 1, 1 };
	struct sockaddr_un addr;
	int s, in_open = 1, devnull, slot, answered = 0, relay_ended = 0;
	long long reply_by, close_by = 0;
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
	if (len >= sizeof(addr.sun_path))
		return 2;
	signal(SIGPIPE, SIG_IGN);
	alarm(LIFE_SECONDS);
	slot = take_slot(argv[1], len);
	if (slot == -1) {
		mark(argv[1], len, "slots");
		return 4;
	}
	if (slot < 0)
		return 1;

	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	memcpy(addr.sun_path, argv[1], len);
	s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (s < 0 || reach(s, &addr) != 0) {
		mark(argv[1], len, "unreached");
		return 1;
	}
	if (nonblocking(0) != 0 || nonblocking(1) != 0 || nonblocking(s) != 0)
		return 1;
	reply_by = now_ms() + REPLY_SECONDS * 1000LL;

	for (;;) {
		/* After the relay's end of stream its socket is watched for the hang-up of a full close only. */
		struct pollfd fds[2] = {
			{ .fd = in_open ? 0 : -1, .events = POLLIN },
			{ .fd = s, .events = relay_ended ? 0 : POLLIN },
		};
		long long wait = IDLE_SECONDS * 1000LL;
		int ready;

		if (relay_ended) {
			/* Half-closed: the guest's bytes go on, while it sends them within CLOSE_SECONDS. */
			wait = close_by - now_ms();
			if (wait <= 0)
				return 3;
		} else if (!answered) {
			/* Until the relay has said its first byte, it has not served this connection. */
			wait = reply_by - now_ms();
			if (wait <= 0)
				return 3;
		}
		ready = poll(fds, 2, (int)wait);
		if (ready < 0 && errno == EINTR)
			continue;
		if (ready < 0)
			return 1;
		if (ready == 0)
			return 3;
		/* The relay's full close: it hangs up (a half-close leaves its reading side open). */
		if (relay_ended && (fds[1].revents & (POLLHUP | POLLERR)))
			return 0;
		for (int i = 0; i < 2; i++) {
			int from = i ? s : 0, to = i ? 1 : s;
			ssize_t n;

			if (!fds[i].revents || (i && relay_ended))
				continue;
			n = read(from, buffer, sizeof(buffer));
			if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))
				continue;
			if (n < 0 && errno != ECONNRESET)
				return 1;
			if (n <= 0) {
				shut(to);
				if (i) {
					/* The relay's end of stream, all it sent passed on: a half-close or a full close. */
					if (!in_open)
						return 0;
					relay_ended = answered = 1;
					close_by = now_ms() + CLOSE_SECONDS * 1000LL;
					continue;
				}
				in_open = 0;
				if (relay_ended)
					return 0;
				continue;
			}
			if (i)
				answered = 1;
			else if (relay_ended)
				close_by = now_ms() + CLOSE_SECONDS * 1000LL;
			switch (write_all(to, buffer, (size_t)n)) {
			case 0:
				break;
			case -2:
				return 3;
			default:
				/* A write to a relay that has ended its stream fails on its full close: done. */
				return relay_ended && !i ? 0 : 1;
			}
		}
	}
}
