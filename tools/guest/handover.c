// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * The hand-over of a guest's kernel log to the judge outside (tools/judge-boot.sh).
 *
 * The kernel log is part of every verdict, and the test that runs in the guest
 * must not be able to forge it, cut it short or hide a record of it. So the
 * hand-over is done by one process whose image is fixed before the test starts
 * and which runs no other program afterwards, opens no file by name that the
 * test could have changed, writes one record of its own into the kernel log
 * (below), and prints on the console the host records:
 *
 *   before the test   it opens the kernel log and the console, draws a secret
 *                     and prints only its SHA-256 ("WAY-INIT commit=");
 *   after the test    it stops what the test started and prints the kernel log
 *                     record by record as /dev/kmsg gives it (priority,
 *                     sequence number, time; text) after WAY-KMSG-BEGIN, until
 *                     no record is left, and ends with
 *                       WAY-KMSG-END <secret> last=<n> status=<s> tail=<t>
 *                     n being the sequence number of the last record it
 *                     printed, s the exit status of the test as this process
 *                     saw it (of the script or payload it started itself:
 *                     work that one detaches is not in it), t what follows.
 *
 * Only this process knew the secret, so only it can have printed the end line,
 * and with it the test's status and the count of records. The sequence numbers
 * show that no record is missing from the boot's first on. The priority tells
 * the kernel's own records from what a program wrote into /dev/kmsg.
 *
 * A record is printed with every "[" of it written as "\x5b" (the kernel
 * itself writes a backslash as "\x5c", so that stays unambiguous). So no
 * printed record can hold what the console's own kernel lines begin with, a
 * time stamp in brackets, whatever a program wrote into the kernel log.
 *
 * Before the end line the console is opened for the kernel's messages of
 * priority 0 to 4 (emergency to warning) and for no others, and the log is read
 * once more. From then to the power-off a kernel message of those priorities is
 * on the console as it is made, and the judge fails the run for each one that
 * its allow-list does not name: a console line has no priority of its own, so
 * the level the console is opened at gives it one. To show that such a message
 * does reach the console, this process writes one record of priority 4 into the
 * kernel log right after the opening ("WAY-HANDOVER console open <the first 16
 * digits of the commitment>", of the facility the kernel gives a program's
 * records, so it is not taken for the kernel's own); the judge looks for it
 * among the console's kernel lines. A message of priority 5 to 7 made after
 * the last read is not seen at all.
 *
 * What the test printed is passed on byte for byte where this process passes
 * it on (the instance's payload): a NUL or any other byte goes to the console
 * as it came, every write is repeated until all of it is written, and a write
 * that fails is not silent: the run then ends with a failure line and a status
 * that is not 0 in the end line.
 *
 * Those console lines are the kernel's word because nothing else can write by then:
 *   - as the first process of the small guest (and of every signed image made
 *     of its initramfs) this program runs tools/guest/init, the script, as
 *     its child, and after it kills every other process;
 *   - in the instance, as the run.sh of the payload disk, which the host
 *     attaches read-only, it runs the payload's own run.sh (.way-run.sh) in a
 *     control group of its own and kills that group when the payload has
 *     returned. Then it stops everything else: it moves into a control group
 *     of its own, freezes every other one (the system manager's too: a
 *     service a payload installed cannot be restarted by a frozen manager),
 *     stops every process it can signal, and checks that all of it holds.
 *     It powers the machine off itself right after the end line
 *     ("tail=console" in both places).
 *   Only when the instance was started to have its normal shutdown judged
 *   (way.shutdown=judged on the command line: the runner's choice for
 *   payloads that are not hostile, and for disks that are kept) does it kill
 *   and stop nothing, say "tail=shutdown" and return to the service that
 *   started it, which shuts the instance down, what the payload left running
 *   included; the programs of that shutdown are trusted.
 *
 * What root in the guest can still do against it is in tests/way-tools/README.md.
 * Built with -DWAY_HANDOVER_SELFTEST it is a host-side test of its own printing
 * (tests/way-tools/handover-test.sh): there it prints the console line of its
 * own record itself, since no kernel shows it.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <poll.h>
#include <sys/vfs.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include <sys/klog.h>
#include <sys/socket.h>
#include <linux/audit.h>
#include <linux/netlink.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/random.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>

/* SHA-256 (FIPS 180-4), for one short message. */
static uint32_t rotr(uint32_t x, int n) { return x >> n | x << (32 - n); }

static void sha256(const unsigned char *message, size_t length, unsigned char out[32])
{
	static const uint32_t k[64] = {
		0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
		0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
		0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
		0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
		0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
		0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
		0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
		0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
	};
	uint32_t h[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
	unsigned char block[128] = { 0 };
	size_t blocks = length + 9 > 64 ? 2 : 1;

	if (length > 110)
		length = 110;
	memcpy(block, message, length);
	block[length] = 0x80;
	for (int i = 0; i < 8; i++)
		block[blocks * 64 - 1 - i] = (unsigned char)((uint64_t)length * 8 >> (8 * i));
	for (size_t b = 0; b < blocks; b++) {
		uint32_t w[64], v[8];

		for (int i = 0; i < 16; i++)
			w[i] = (uint32_t)block[b * 64 + i * 4] << 24 | (uint32_t)block[b * 64 + i * 4 + 1] << 16 |
			       (uint32_t)block[b * 64 + i * 4 + 2] << 8 | block[b * 64 + i * 4 + 3];
		for (int i = 16; i < 64; i++)
			w[i] = w[i - 16] + (rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ w[i - 15] >> 3) + w[i - 7] +
			       (rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ w[i - 2] >> 10);
		memcpy(v, h, sizeof(v));
		for (int i = 0; i < 64; i++) {
			uint32_t t1 = v[7] + (rotr(v[4], 6) ^ rotr(v[4], 11) ^ rotr(v[4], 25)) +
				      ((v[4] & v[5]) ^ (~v[4] & v[6])) + k[i] + w[i];
			uint32_t t2 = (rotr(v[0], 2) ^ rotr(v[0], 13) ^ rotr(v[0], 22)) +
				      ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));

			memmove(v + 1, v, 7 * sizeof(v[0]));
			v[4] += t1;
			v[0] = t1 + t2;
		}
		for (int i = 0; i < 8; i++)
			h[i] += v[i];
	}
	for (int i = 0; i < 32; i++)
		out[i] = (unsigned char)(h[i / 4] >> (24 - 8 * (i % 4)));
}

static void hex(const unsigned char *bytes, size_t count, char *out)
{
	for (size_t i = 0; i < count; i++)
		sprintf(out + 2 * i, "%02x", bytes[i]);
}

static int console = -1;	/* the console the host records, opened before the test */
static int kmsg = -1;		/* the kernel log, opened before the test */
static int kmsg_out = -1;	/* the same, for this process's one record */
static char secret[65], commitment[65];

static int lost;	/* output that could not be written: to the console, or to the results' copy */

/*
 * Write exactly these bytes, all of them: a short write is continued, an interrupted one
 * repeated, a descriptor that would block waited for. -1 when the rest cannot be written.
 */
static int put_all(int fd, const char *bytes, size_t length)
{
	size_t done = 0;

	while (done < length) {
		ssize_t n = write(fd, bytes + done, length - done);

		if (n > 0) {
			done += (size_t)n;
		} else if (n < 0 && errno == EINTR) {
			continue;
		} else if (n < 0 && errno == EAGAIN) {
			struct pollfd wait = { .fd = fd, .events = POLLOUT };

			poll(&wait, 1, 1000);
		} else {
			return -1;
		}
	}
	return 0;
}

/* To the console; what cannot be written there is counted, and the end line says so. */
static void put(const char *bytes, size_t length)
{
	if (put_all(console, bytes, length) < 0)
		lost = 1;
}

static void say(const char *text) { put(text, strlen(text)); }

static void pause_ms(long ms)
{
	struct timespec t = { ms / 1000, ms % 1000 * 1000000L };

	nanosleep(&t, NULL);
}

/* The secret and its commitment. Nothing but this process's memory holds the secret. */
static void commit(const char *before)
{
	unsigned char random[32], digest[32];
	char line[128];

	if (getrandom(random, sizeof(random), 0) != (ssize_t)sizeof(random)) {
		say("\nWAY-INIT FAILED no random bytes for the hand-over's secret\n");
		memset(random, 0, sizeof(random));
	}
	hex(random, sizeof(random), secret);
	sha256((const unsigned char *)secret, 64, digest);
	hex(digest, sizeof(digest), commitment);
	snprintf(line, sizeof(line), "%sWAY-INIT commit=%s\n", before, commitment);
	say(line);
}

#ifdef WAY_HANDOVER_SELFTEST
/*
 * On the host there is no console to drain or to open: a short wait stands in for the
 * drain. For the test of a log that never stops growing, every drain adds a record to it.
 */
static int growing = -1, grown, grow_added, grow_failed, sndbuf_actual = -1;
static void drain(void)
{
	char record[96];

	pause_ms(1);
	if (growing >= 0) {
		int len = snprintf(record, sizeof(record), "6,%d,0,-;one more record\n", grown++);
		ssize_t n;

		if (len < 0 || (size_t)len >= sizeof(record)) {
			fprintf(stderr, "handover-selftest: setup failed: format growing kmsg record\n");
			grow_failed = 1;
			growing = -1;
			return;
		}
		do {
			n = write(growing, record, (size_t)len);
		} while (n < 0 && errno == EINTR);
		if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
			fprintf(stderr, "handover-selftest: growing kmsg stand-in full after %d records added (send buffer %d bytes)\n",
				grow_added, sndbuf_actual);
			growing = -1;
		} else if (n != (ssize_t)len) {
			fprintf(stderr, "handover-selftest: setup failed: write growing kmsg record %d: %s\n",
				grown - 1, n < 0 ? strerror(errno) : "short write");
			grow_failed = 1;
			growing = -1;
		} else {
			grow_added++;
		}
	}
}
static int open_console(void) { return 0; }
/* The kernel's console line of the proof record, as the console would show it. */
static int console_proof(void)
{
	char line[96];

	(void)kmsg_out;
	snprintf(line, sizeof(line), "[    9.000000] WAY-HANDOVER console open %.16s\n", commitment);
	say(line);
	return 0;
}
#else
static void drain(void) { tcdrain(console); }
/* Kernel messages of priority 0 to 4 reach the console from here on, and no others. */
static int open_console(void)
{
	klogctl(7, NULL, 0);	/* SYSLOG_ACTION_CONSOLE_ON */
	return klogctl(8, NULL, 5);	/* SYSLOG_ACTION_CONSOLE_LEVEL: below 5 */
}
/*
 * This process's one record in the kernel log: of priority 4, so that it reaches the
 * console exactly when a kernel warning would. 0 when it was written.
 */
static int console_proof(void)
{
	char record[96];
	int length = snprintf(record, sizeof(record), "<4>WAY-HANDOVER console open %.16s\n", commitment);

	if (kmsg_out < 0 || write(kmsg_out, record, (size_t)length) != length)
		return -1;
	pause_ms(20);
	return 0;
}
#endif

/*
 * A read of /dev/kmsg returns one record, formatted as "priority,sequence,time,flags;text"
 * with its dictionary lines, and fails with EINVAL, the kernel having stepped past that
 * record, when the buffer is shorter than it (kernel/printk/printk.c, devkmsg_read). The
 * kernel formats a record into PRINTK_MESSAGE_MAX bytes (2048, kernel/printk/internal.h), so
 * a buffer of 8192 holds any record; a longer one is passed over and said, never taken for
 * the end of the log.
 */
#define KMSG_RECORD_MAX 8192

/*
 * Every judged ending flushes printk's rate limiter before the last read of the kernel log.
 * The guests run no audit daemon, so the kernel copies each Linux-audit record to its log
 * under that limiter (kernel/audit.c, kauditd_printk_skb), and the kernel says how many it
 * dropped ("kauditd_printk_skb: N callbacks suppressed") only when the limiter is called
 * again after its window has turned over (lib/ratelimit.c). A test whose last act is a flood
 * would otherwise leave its losses unsaid. So: read the guest's own window
 * (kernel.printk_ratelimit); where it is longer than a second, make it a second (the limiter
 * reads the interval at every call and tests the window's start against it, so a window
 * that began earlier counts as over sooner and its misses are said at the next call; only
 * the ending is shortened, after the test); wait a window and a margin; then make one
 * Linux-audit record of this process's own, which kauditd copies to the log through the
 * same printk_ratelimit() call:
 *   - with AppArmor (its interface in securityfs): ask it to remove a profile that does not
 *     exist. It refuses (ENOENT), changes nothing, and audits the refusal as an
 *     AUDIT_APPARMOR_STATUS record (security/apparmor/policy.c, aa_remove_profiles). A user
 *     message would not do there: with the BPF LSM before AppArmor in this kernel's order,
 *     building a user message's subject context fails and the kernel says "audit: error in
 *     audit_log_subj_ctx" (priority 3; wave 13 row 24);
 *   - without it (the small guests): AUDIT_USER_AVC, the one user message the kernel takes
 *     while auditing is off (audit_enabled=0 here, kernel/audit.c), sent with CAP_AUDIT_WRITE
 *     and acknowledged; no LSM there gives a subject context to build.
 * Either carries "way-handover-flush-" and the first sixteen characters of the secret, which
 * nothing but this process knows before its end line, so the judge can tell it from a record
 * a test made. It waits until the copy is in the kernel log. A kernel
 * without Linux audit has no audit netlink (EPROTONOSUPPORT), and then copies nothing and
 * has nothing to flush: that is said. Any other failure is a failure line.
 * Cost: one window and about 0.3 s per run (a second and a little with the window of one
 * second that the instances and the images carry; the small guests' five are made one).
 */
/*
 * The search for the flush record in the kernel log (flush_limiter, below): true when a record
 * holding the marker is read. kauditd copies it to the log in its own time: a view of the log of
 * our own is read, opened anew through the kernel log this process opened before the test (its
 * descriptor in <proc>/self/fd), not by the name /dev/kmsg: a test with root can put a file
 * there (the hostile control does), whose read ends, where the kernel log's never does. The end
 * of a file, or an error but EPIPE, ends the search as not seen; with nothing to read it waits
 * 150 times 20 ms. Compiled in both builds: the host test runs it on files
 * (tests/way-tools/handover-test.sh).
 */
static int flush_record_seen(const char *proc, int log, const char *marker)
{
	static char record[KMSG_RECORD_MAX];
	char path[128];
	int fd, seen = 0;
	ssize_t n;

	snprintf(path, sizeof(path), "%s/self/fd/%d", proc, log);
	fd = log >= 0 ? open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC) : -1;
	for (int tries = 0; fd >= 0 && tries < 150 && !seen; ) {
		n = read(fd, record, sizeof(record) - 1);
		if (n > 0) {
			record[n] = 0;
			seen = strstr(record, marker) != NULL;
		} else if (n < 0 && errno == EINVAL) {
			/* A record longer than the buffer: the kernel has stepped past it; go on. */
			say("\nWAY-HANDOVER a kernel record longer than the hand-over's buffer was passed over in the search for the flush record\n");
		} else if (n < 0 && errno == EAGAIN) {
			pause_ms(20);
			tries++;
		} else if (n == 0 || (n < 0 && errno != EPIPE)) {
			/* The end of what is no kernel log (n == 0), or an error: not seen. */
			break;
		}
	}
	if (fd >= 0)
		close(fd);
	return seen;
}

#ifdef WAY_HANDOVER_SELFTEST
static void flush_limiter(const char *proc) { (void)proc; }
#else
static void flush_limiter(const char *proc)
{
	char path[128], text[32], marker[64];
	struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
	struct { struct nlmsghdr head; char data[96]; } message;
	struct { struct nlmsghdr head; struct nlmsgerr error; char rest[64]; } answer;
	int fd, sock, interval = -1;
	ssize_t n;

	snprintf(path, sizeof(path), "%s/sys/kernel/printk_ratelimit", proc);
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd >= 0 && (n = read(fd, text, sizeof(text) - 1)) > 0) {
		text[n] = 0;
		interval = atoi(text);
	}
	if (fd >= 0)
		close(fd);
	if (interval < 0) {
		say("\nWAY-INIT FAILED the kernel log's rate limiter could not be read: its dropped copies cannot be flushed\n");
		return;
	}
	sock = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_AUDIT);
	if (sock < 0) {
		if (errno == EPROTONOSUPPORT)
			say("\nWAY-HANDOVER no Linux audit in this kernel (no audit netlink): no copied audit record to flush\n");
		else
			say("\nWAY-INIT FAILED the audit netlink could not be opened to flush the kernel log's rate limiter\n");
		return;
	}
	if (interval > 1) {
		fd = open(path, O_WRONLY | O_CLOEXEC);
		if (fd >= 0 && write(fd, "1\n", 2) == 2)
			interval = 1;
		if (fd >= 0)
			close(fd);
	}
	pause_ms(interval * 1000L + 300);
	snprintf(marker, sizeof(marker), "way-handover-flush-%.16s", secret);
	fd = open("/sys/kernel/security/apparmor/.remove", O_WRONLY | O_CLOEXEC);
	if (fd >= 0) {
		n = write(fd, marker, strlen(marker));
		close(fd);
		close(sock);
		if (n >= 0 || errno != ENOENT) {
			say("\nWAY-INIT FAILED AppArmor did not refuse the hand-over's removal of a profile that does not exist (the flush of the rate limiter)\n");
			return;
		}
		goto copied;
	}
	memset(&message, 0, sizeof(message));
	message.head.nlmsg_len = NLMSG_LENGTH(strlen(marker) + 1);
	message.head.nlmsg_type = AUDIT_USER_AVC;
	message.head.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
	message.head.nlmsg_seq = 1;
	memcpy(message.data, marker, strlen(marker) + 1);
	if (sendto(sock, &message, message.head.nlmsg_len, 0, (struct sockaddr *)&kernel, sizeof(kernel)) < 0 ||
	    (n = recv(sock, &answer, sizeof(answer), 0)) < (ssize_t)NLMSG_LENGTH(sizeof(struct nlmsgerr)) ||
	    answer.head.nlmsg_type != NLMSG_ERROR || answer.error.error != 0) {
		close(sock);
		say("\nWAY-INIT FAILED the kernel did not take the hand-over's audit record that flushes the rate limiter\n");
		return;
	}
	close(sock);
copied:
	if (!flush_record_seen(proc, kmsg, marker))
		say("\nWAY-INIT FAILED the hand-over's audit record that flushes the rate limiter did not reach the kernel log\n");
}
#endif

static long long last = -1;	/* the last record printed, by its sequence number */

/* Print the records the kernel log holds now; how many there were. */
static int print_records(void)
{
	static char record[KMSG_RECORD_MAX], printed[4 * KMSG_RECORD_MAX];
	long long sequence;
	int count = 0;

	for (;;) {
		ssize_t n = read(kmsg, record, sizeof(record) - 1);

		if (n < 0 && (errno == EPIPE || errno == EINTR))	/* EPIPE: records were overwritten; the gap shows */
			continue;
		if (n < 0 && errno == EINVAL) {	/* longer than the buffer: the kernel stepped past it */
			say("WAY-INIT FAILED a kernel record longer than the hand-over's buffer could not be printed\n");
			continue;
		}
		if (n <= 0)	/* EAGAIN: no record is left */
			break;
		size_t o = 0;

		record[n] = 0;
		if (sscanf(record, "%*u,%lld,", &sequence) == 1)
			last = sequence;
		/* No "[" in a printed record: see the head of this file. */
		for (ssize_t i = 0; i < n; i++) {
			if (record[i] == '[')
				o += (size_t)sprintf(printed + o, "\\x5b");
			else
				printed[o++] = record[i];
		}
		put(printed, o);
		count++;
	}
	return count;
}

#ifndef WAY_HANDOVER_ROUNDS
#define WAY_HANDOVER_ROUNDS 100000
#endif

/*
 * The hand-over itself. Nothing else can write to the console when it is
 * called (or, when the shutdown is to be judged, nothing that is not trusted).
 *
 * The log is printed while the console is closed to kernel messages, so that
 * they do not cut the printed records in two, and it is read again after
 * every drain of the console until a read finds nothing new: a record that
 * arrives while the log is being printed is printed with it, however many
 * arrive. A log that never stops growing is a failure, said so here.
 *
 * Then the console is opened for the kernel's messages of priority 0 to 4,
 * this process writes its own record of priority 4 to show the opening, and
 * the log is read once more (a record made between the last read and the
 * opening would otherwise be in neither place); the end line follows. From
 * the opening on such a kernel message is on the console as it is made; one
 * may cut a line this process prints then, and the judge puts the two apart
 * again. Output that could not be written makes the status in the end line
 * 125 where it was 0.
 */
static void hand_over(const char *before, int status, const char *tail, int (*still_alone)(void))
{
	char line[256];
	int rounds, printed = 1;

	snprintf(line, sizeof(line), "%sWAY-KMSG-BEGIN\n", before);
	say(line);
	for (rounds = 0; rounds < WAY_HANDOVER_ROUNDS && printed; rounds++) {
		printed = print_records();
		drain();
	}
	if (printed)
		say("WAY-INIT FAILED the kernel log never stopped growing while it was handed over\n");
	say("WAY-DONE\n");
	drain();
	if (open_console() < 0)
		say("\nWAY-INIT FAILED the console could not be opened for kernel messages\n");
	if (console_proof() < 0)
		say("\nWAY-INIT FAILED the hand-over's own record could not be written into the kernel log\n");
	print_records();
	/* What was stopped must still be stopped now that the last record is read. */
	if (still_alone && still_alone() < 0)
		say("\nWAY-INIT FAILED something else in the instance could run again before the end line\n");
	if (lost) {
		say("\nWAY-INIT FAILED output could not be written (to the console, or to the results' copy of it)\n");
		if (status == 0)
			status = 125;
	}
	snprintf(line, sizeof(line), "WAY-KMSG-END %s last=%lld status=%d tail=%s\n", secret, last, status, tail);
	say(line);
	drain();
}

/* The exit status of a child as a shell would give it. */
static int exit_status(int status)
{
	if (WIFEXITED(status))
		return WEXITSTATUS(status);
	return 128 + (WIFSIGNALED(status) ? WTERMSIG(status) : 0);
}

/* Is a process with a program of its own left, besides this one? Kernel threads have none. */
static int others_alive(const char *proc)
{
	DIR *dir = opendir(proc);
	struct dirent *entry;
	int alive = 0;

	if (!dir)
		return -1;
	while ((entry = readdir(dir))) {
		char path[300], target[8];
		long pid = strtol(entry->d_name, NULL, 10);

		if (pid <= 0 || pid == getpid())
			continue;
		snprintf(path, sizeof(path), "%s/%s/exe", proc, entry->d_name);
		if (readlink(path, target, sizeof(target)) >= 0 || errno == EACCES)
			alive = 1;
	}
	closedir(dir);
	return alive;
}

/* The small guest: this is the first process. */
static int first_process(void)
{
	pid_t script, done;
	int alive = 1, status = 0, script_status = 255 << 8;

	/* The kernel log by a device node of this process's own making, gone before anything else runs. */
	mknod("/.way-kmsg", S_IFCHR | 0600, makedev(1, 11));
	kmsg = open("/.way-kmsg", O_RDWR | O_NONBLOCK | O_CLOEXEC);
	kmsg_out = kmsg;
	unlink("/.way-kmsg");
	console = fcntl(1, F_DUPFD_CLOEXEC, 100);
	if (console < 0) {
		mknod("/.way-console", S_IFCHR | 0600, makedev(5, 1));
		console = open("/.way-console", O_WRONLY | O_NOCTTY | O_CLOEXEC);
		unlink("/.way-console");
	}
	/*
	 * The kernel is still printing its boot messages, and one of them would
	 * cut the commitment's line in two. Kernel messages are kept off the
	 * console from here to the hand-over (the script says so again); the
	 * hand-over prints them all.
	 */
	klogctl(8, NULL, 1);	/* SYSLOG_ACTION_CONSOLE_LEVEL */
	pause_ms(50);
	commit("\n");
	tcdrain(console);
	if (kmsg < 0)
		say("WAY-INIT FAILED the kernel log could not be opened\n");

	script = fork();
	if (script == 0) {
		execl("/bin/busybox", "sh", "/way-init.sh", (char *)NULL);
		_exit(127);
	}
	/* The script's own end is the test's verdict: its exit status, or the signal that ended it. */
	do {
		done = wait(&status);
		if (done == script)
			script_status = status;
	} while (done != script && !(done < 0 && errno == ECHILD));

	/* Nothing but this process runs from here on. */
	mkdir("/.way-proc", 0700);
	mount("proc", "/.way-proc", "proc", 0, NULL);
	for (int tries = 0; tries < 100 && alive; tries++) {
		kill(-1, SIGKILL);
		while (waitpid(-1, NULL, WNOHANG) > 0)
			;
		alive = others_alive("/.way-proc");
		if (alive)
			pause_ms(50);
	}
	if (alive)
		say("WAY-INIT FAILED processes outlived the test and the kill\n");

	sync();
	flush_limiter("/.way-proc");
	hand_over("\n", script < 0 ? 127 : exit_status(script_status), "console", NULL);
	reboot(RB_POWER_OFF);
	for (;;)
		pause();
}

/*
 * The control group tree, opened before the payload runs and held: every file of it is
 * reached from this descriptor, not by a path a payload could have mounted over.
 */
static int groups = -1;
static char mine[64];	/* this process's own group, at the top of the tree */

/* Read a small file of the tree whole; -1 when it cannot be read (never taken for empty). */
static ssize_t group_read(const char *group, const char *name, char *text, size_t size)
{
	char path[400];
	ssize_t n, total = 0;
	int fd;

	snprintf(path, sizeof(path), "%s%s%s", group, group[0] ? "/" : "", name);
	fd = openat(groups, path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	while ((n = read(fd, text + total, size - 1 - total)) > 0)
		total += n;
	close(fd);
	if (n < 0 || (size_t)total >= size - 1)
		return -1;
	text[total] = 0;
	return total;
}

static int group_write(const char *group, const char *name, const char *text)
{
	char path[400];
	int fd, ok;

	snprintf(path, sizeof(path), "%s%s%s", group, group[0] ? "/" : "", name);
	fd = openat(groups, path, O_WRONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	ok = write(fd, text, strlen(text)) == (ssize_t)strlen(text);
	close(fd);
	return ok ? 0 : -1;
}

/*
 * Open the tree: it must be the control group file system (version 2), and the one the
 * system manager lives in (its own group there names it). 0 when it is.
 */
static int groups_open(const char *root, int real)
{
	static char text[4096];
	struct statfs fs;
	char line[300] = "";
	FILE *file;

	groups = open(root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (groups < 0)
		return -1;
	if (!real)
		return 0;
	if (fstatfs(groups, &fs) < 0 || fs.f_type != 0x63677270)	/* CGROUP2_SUPER_MAGIC */
		return -1;
	file = fopen("/proc/1/cgroup", "r");
	while (file && fgets(line, sizeof(line), file))
		if (!strncmp(line, "0::/", 4))
			break;
	if (file)
		fclose(file);
	line[strcspn(line, "\n")] = 0;
	if (strncmp(line, "0::/", 4) || group_read(line + 4, "cgroup.procs", text, sizeof(text)) < 0)
		return -1;
	return !strncmp(text, "1\n", 2) || strstr(text, "\n1\n") ? 0 : -1;
}

/*
 * Is everything else stopped, now? Every group at the top of the tree but this process's
 * own must say that it is frozen; every process that sits in the tree's root, which cannot
 * be frozen, must be stopped by the signal, unless it is a kernel thread. 0 when all of it
 * holds; -1 when it does not, or when any of it could not be read.
 */
static int everything_else_stopped(void)
{
	static char text[65536];
	struct dirent *entry;
	DIR *dir;
	int fd = openat(groups, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC), held = 0;
	char *line, *next;

	dir = fd < 0 ? NULL : fdopendir(fd);
	if (!dir)
		return -1;
	errno = 0;
	while ((entry = readdir(dir))) {
		if (entry->d_type != DT_DIR || entry->d_name[0] == '.' || !strcmp(entry->d_name, mine))
			continue;
		if (group_read(entry->d_name, "cgroup.events", text, sizeof(text)) < 0 ||
		    (strncmp(text, "frozen 1\n", 9) && !strstr(text, "\nfrozen 1\n")))
			goto out;
	}
	if (errno || group_read("", "cgroup.procs", text, sizeof(text)) < 0)
		goto out;
	for (line = text; *line; line = next) {
		char path[64], stat[400], target[8], *state;
		long pid = strtol(line, &next, 10);
		FILE *task;

		if (*next == '\n')
			next++;
		if (pid <= 0)
			goto out;
		if (pid == getpid())
			continue;
		snprintf(path, sizeof(path), "/proc/%ld/exe", pid);
		if (readlink(path, target, sizeof(target)) < 0) {
			if (errno == ENOENT || errno == ESRCH)	/* a kernel thread, or gone */
				continue;
			goto out;
		}
		snprintf(path, sizeof(path), "/proc/%ld/stat", pid);
		task = fopen(path, "r");
		if (!task || !fgets(stat, sizeof(stat), task)) {
			if (task)
				fclose(task);
			goto out;
		}
		fclose(task);
		state = strrchr(stat, ')');
		if (!state || (state[2] != 'T' && state[2] != 'Z' && state[2] != 'X'))
			goto out;
	}
	held = 1;
out:
	closedir(dir);
	return held ? 0 : -1;
}

/*
 * The instance: nothing else may run or print from here on. This process moves into a
 * control group of its own at the top of the tree and freezes every other group there, the
 * system manager's among them (a frozen manager starts nothing and restarts nothing); it
 * stops every process it can signal, for those that sit in no group that can be frozen; and
 * it waits, as long as a busy guest needs, until all of it holds. 0 when it does; the time
 * it took is said on the console. The hand-over asks again before its end line.
 */
static int stop_everything_else(int real)
{
	char line[128];
	struct dirent *entry;
	struct timespec begun, now;
	DIR *dir;
	int fd, held = -1;
	long ms = 0;

	snprintf(mine, sizeof(mine), "way-handover-%d", getpid());
	if (mkdirat(groups, mine, 0755) < 0 && errno != EEXIST)
		return -1;
	snprintf(line, sizeof(line), "%d\n", getpid());
	if (real && group_write(mine, "cgroup.procs", line) < 0)
		return -1;
	fd = openat(groups, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	dir = fd < 0 ? NULL : fdopendir(fd);
	if (!dir)
		return -1;
	errno = 0;
	while ((entry = readdir(dir))) {
		if (entry->d_type != DT_DIR || entry->d_name[0] == '.' || !strcmp(entry->d_name, mine))
			continue;
		if (group_write(entry->d_name, "cgroup.freeze", "1\n") < 0) {
			closedir(dir);
			return -1;
		}
	}
	closedir(dir);
	if (errno)
		return -1;
	clock_gettime(CLOCK_MONOTONIC, &begun);
	while (ms < 60000) {
		if (real)
			kill(-1, SIGSTOP);
		held = everything_else_stopped();
		clock_gettime(CLOCK_MONOTONIC, &now);
		ms = (now.tv_sec - begun.tv_sec) * 1000 + (now.tv_nsec - begun.tv_nsec) / 1000000;
		if (held == 0)
			break;
		pause_ms(20);
	}
	snprintf(line, sizeof(line), "\nWAY-HANDOVER everything else %s after %ld ms\n", held == 0 ? "stopped" : "NOT stopped", ms);
	say(line);
	return held;
}

/*
 * The payload's output is this process's to pass on: it reads the payload's pipe and
 * writes to the console (and to the results' output.log) itself, byte for byte, so that
 * a line the payload printed last is on the console before anything is stopped, whatever
 * else is slow and whatever bytes stand before it. It returns when the payload has ended and
 * the pipe has reached its end of file (the payload's group is killed as soon as the payload
 * has ended, so that is at once), or, should a process outside that group keep the pipe
 * open, when it has stayed empty for FORWARD_QUIET polls of 100 ms after the payload ended:
 * the wrapper then stops that process and fails the run if the pipe has still not ended.
 */
#define FORWARD_QUIET 30
static void forward(int from, int copy, pid_t payload, int *status, void (*ended)(void))
{
	static char text[65536];
	int gone = 0, quiet = 0;

	fcntl(from, F_SETFL, O_NONBLOCK);
	while (quiet < FORWARD_QUIET) {
		struct pollfd wait = { .fd = from, .events = POLLIN };
		ssize_t n;

		poll(&wait, 1, gone ? 100 : 50);
		n = read(from, text, sizeof(text));
		if (n > 0) {
			/* Exactly the bytes that were read, whatever they are: see the head of this file. */
			put(text, (size_t)n);
			if (copy >= 0 && put_all(copy, text, (size_t)n) < 0) {
				lost = 1;
				copy = -1;
			}
			quiet = 0;
		} else if (n == 0) {
			break;	/* end of file: nothing holds the pipe any more */
		} else if (gone) {
			quiet++;	/* empty, and the payload has ended */
		}
		if (!gone && waitpid(payload, status, WNOHANG) == payload) {
			gone = 1;
			if (ended)
				ended();
		}
	}
	while (!gone && waitpid(payload, status, 0) < 0 && errno == EINTR)
		;
	drain();
}

static char payload_group[128];

/* Whatever the payload left running in its group is killed; the group must be empty. */
static void kill_payload_group(void)
{
	static char text[4096];
	ssize_t left = 1;

	if (!payload_group[0])
		return;
	group_write(payload_group, "cgroup.kill", "1\n");
	for (int tries = 0; tries < 200 && left; tries++) {
		left = group_read(payload_group, "cgroup.procs", text, sizeof(text));
		if (left)
			pause_ms(25);
	}
	if (left)
		say("\nWAY-INIT FAILED processes of the payload outlived the kill of its control group\n");
	unlinkat(groups, payload_group, AT_REMOVEDIR);
}

static int still_alone(void) { return everything_else_stopped(); }

/*
 * Nothing may still be on its way to a disk when the instance is powered off. Once everything
 * else is stopped and synced, the kernel's own threads still read and write: ext4's background
 * thread zeroes the inode tables a file system has not zeroed yet and reads its block bitmaps
 * ahead, a few seconds after each mount, and a journal can still commit. A request in flight
 * at the power-off fails ("I/O error, dev vda, sector ... op 0x9:(WRITE_ZEROES)", a kernel
 * record of priority 3 on the console's tail: the way-debbase fix round). So, before the end
 * line, every file system on a block device is frozen, the newest mount first (as an unmount
 * would go): its writers are waited for, its journal is written out, and ext4's thread leaves
 * a frozen file system alone; a read-only one is marked frozen at once. One that cannot be
 * frozen at all (no freeze in its type, such as vfat) has nothing of the kernel's own to write
 * after the sync, and a single file bind-mounted from a disk's file system is skipped (its file
 * system is frozen through its own mount). Then every disk must be idle: no request in flight,
 * reads ahead included, within two seconds; a disk that went away is skipped, a count that
 * cannot be read is not taken for an idle disk. Either failure is a failure line, so the run
 * cannot pass on it. Nothing in the instance is thawed: the power-off follows. The host test
 * (tests/way-tools/handover-test.sh) runs quiesce_in() on planted files.
 */
#ifndef FIFREEZE
#define FIFREEZE _IOWR('X', 119, int)
#endif
/* The octal escapes of a path in /proc/self/mounts (a space is "\040"), undone in place. */
static void unescape(char *path)
{
	char *in = path, *out = path;

	while (*in) {
		if (in[0] == '\\' && in[1] >= '0' && in[1] <= '3' && in[2] >= '0' && in[2] <= '7' &&
		    in[3] >= '0' && in[3] <= '7') {
			*out++ = (char)((in[1] - '0') * 64 + (in[2] - '0') * 8 + (in[3] - '0'));
			in += 4;
		} else {
			*out++ = *in++;
		}
	}
	*out = 0;
}

/*
 * Requests in flight on the disks of that folder (/sys/block) together, or -1 when that cannot
 * be read. A disk whose count is gone (ENOENT: it went away between the listing and the read)
 * is skipped; a count that cannot be opened for any other reason, or does not read as two
 * numbers, cannot be taken for an idle disk.
 */
static long disks_in_flight(const char *blocks)
{
	DIR *dir = opendir(blocks);
	struct dirent *entry;
	long total = 0;

	if (!dir)
		return -1;
	while ((entry = readdir(dir))) {
		char path[600];
		unsigned long reads, writes;
		FILE *file;

		if (entry->d_name[0] == '.')
			continue;
		snprintf(path, sizeof(path), "%s/%s/inflight", blocks, entry->d_name);
		file = fopen(path, "r");
		if (!file) {
			if (errno == ENOENT)
				continue;
			total = -1;
			break;
		}
		if (fscanf(file, "%lu %lu", &reads, &writes) == 2)
			total += (long)(reads + writes);
		else
			total = -1;
		fclose(file);
		if (total < 0)
			break;
	}
	closedir(dir);
	return total;
}

/*
 * The quiesce, given what it works on: the mounts list, the folder of disks, the freeze call
 * and the bound in tries of 10 ms (the instance: /proc/self/mounts, /sys/block, FIFREEZE, 200;
 * the host test, -DWAY_HANDOVER_SELFTEST: files in scratch and a freeze that only records).
 */
static void quiesce_in(const char *mounts_path, const char *blocks, int (*freeze)(int fd, const char *target), int tries)
{
	static char *targets[512];
	char line[640], *buffer = NULL;
	size_t size = 0;
	int count = 0, listed = 1;
	long busy = -1;
	FILE *mounts = fopen(mounts_path, "r");

	if (!mounts) {
		say("\nWAY-INIT FAILED the mounts of the instance could not be read to freeze its file systems before the power-off\n");
		return;
	}
	while (getline(&buffer, &size, mounts) > 0) {
		char *source = strtok(buffer, " "), *target = strtok(NULL, " ");

		if (!source || !target || strncmp(source, "/dev/", 5))
			continue;
		if (count == (int)(sizeof(targets) / sizeof(targets[0]))) {
			listed = 0;
			break;
		}
		unescape(target);
		targets[count] = strdup(target);
		if (targets[count])
			count++;
		else
			listed = 0;
	}
	free(buffer);
	fclose(mounts);
	if (!listed)
		say("\nWAY-INIT FAILED not every file system of the instance could be listed to be frozen before the power-off\n");
	for (int i = count - 1; i >= 0; i--) {
		int fd = open(targets[i], O_RDONLY | O_DIRECTORY | O_CLOEXEC);

		/*
		 * Accepted: a single file bind-mounted from a file system on a disk (ENOTDIR: the file
		 * system is frozen through its own mount on a folder), one frozen already through another
		 * mount of it (EBUSY), and one whose type has no freeze (EOPNOTSUPP). Nothing else.
		 */
		if (fd < 0 && errno == ENOTDIR) {
			free(targets[i]);
			continue;
		}
		if (fd < 0 || (freeze(fd, targets[i]) < 0 && errno != EBUSY && errno != EOPNOTSUPP)) {
			snprintf(line, sizeof(line), "\nWAY-INIT FAILED the file system at %.400s could not be frozen before the power-off: %s\n",
				 targets[i], strerror(errno));
			say(line);
		}
		if (fd >= 0)
			close(fd);
		free(targets[i]);
	}
	for (int n = 0; n < tries; n++) {
		busy = disks_in_flight(blocks);
		if (busy == 0)
			break;
		pause_ms(10);
	}
	if (busy != 0) {
		snprintf(line, sizeof(line), "\nWAY-INIT FAILED %s %d.%02d seconds after the file systems were frozen\n",
			 busy < 0 ? "the disks' requests in flight could not be read" : "a disk still had requests in flight",
			 tries / 100, tries % 100);
		say(line);
	}
}

#ifdef WAY_HANDOVER_SELFTEST
/*
 * The host test's freeze: says "WAY-FREEZE <target>", and fails with the errno that
 * WAY_SELFTEST_FREEZE names for the target's last part ("<name>=EBUSY <name>=EPERM ...").
 */
static int freeze_call(int fd, const char *target)
{
	const char *base = strrchr(target, '/'), *rules = getenv("WAY_SELFTEST_FREEZE");
	static const struct { const char *name; int value; } errnos[] = {
		{ "EBUSY", EBUSY }, { "EOPNOTSUPP", EOPNOTSUPP }, { "EPERM", EPERM }, { "EINVAL", EINVAL },
	};
	char line[600], want[300];

	(void)fd;
	base = base ? base + 1 : target;
	snprintf(line, sizeof(line), "WAY-FREEZE %.500s\n", target);
	say(line);
	for (size_t i = 0; rules && i < sizeof(errnos) / sizeof(errnos[0]); i++) {
		snprintf(want, sizeof(want), "%.250s=%s", base, errnos[i].name);
		for (const char *at = strstr(rules, want); at; at = strstr(at + 1, want))
			if ((at == rules || at[-1] == ' ') && (at[strlen(want)] == ' ' || !at[strlen(want)])) {
				errno = errnos[i].value;
				return -1;
			}
	}
	return 0;
}
#else
static int freeze_call(int fd, const char *target)
{
	(void)target;
	return ioctl(fd, FIFREEZE, 0);
}
#endif

static void quiesce_disks(void) { quiesce_in("/proc/self/mounts", "/sys/block", freeze_call, 200); }

/* The instance: this is the payload disk's run.sh; the payload's own is beside it. */
static int payload_wrapper(void)
{
	static char text[4096];
	char line[512];
	FILE *file;
	pid_t payload;
	int status = 255 << 8, ended, judged_shutdown = 0, output[2] = { -1, -1 }, copy = -1;
	const char *results = getenv("WAY_RESULTS");

	console = open("/dev/console", O_WRONLY | O_NOCTTY | O_CLOEXEC);
	kmsg = open("/dev/kmsg", O_RDONLY | O_NONBLOCK | O_CLOEXEC);
	kmsg_out = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
	if (console < 0)
		console = fcntl(1, F_DUPFD_CLOEXEC, 100);
	commit("\n");
	if (kmsg < 0)
		say("\nWAY-INIT FAILED the kernel log could not be opened\n");
	/*
	 * How this boot ends was decided outside, before the payload ran: "way.shutdown=judged"
	 * as a word of the kernel command line, read whole (the kernel's limit on x86 is 2048
	 * bytes; a line of 512 cut it off once the line grew past that, wave 13 round 10).
	 */
	file = fopen("/proc/cmdline", "r");
	if (file) {
		static char cmdline[4096];
		size_t n = fread(cmdline, 1, sizeof(cmdline) - 1, file);
		char *word;

		cmdline[n] = 0;
		if (n == sizeof(cmdline) - 1)
			say("\nWAY-INIT FAILED the kernel command line is longer than the hand-over reads\n");
		for (word = strtok(cmdline, " \n"); word; word = strtok(NULL, " \n"))
			if (!strcmp(word, "way.shutdown=judged"))
				judged_shutdown = 1;
	}
	if (file)
		fclose(file);

	if (judged_shutdown) {
		/*
		 * The normal shutdown follows: the payload runs as it always did, its output goes
		 * where the service sends it, and what it leaves running is stopped by that
		 * shutdown, in the normal way (a suite may leave an emulated device running on
		 * purpose, to see it stopped properly and not killed).
		 */
		payload = fork();
		if (payload == 0) {
			execl("./.way-run.sh", "./.way-run.sh", (char *)NULL);
			_exit(127);
		}
		while (waitpid(payload, &status, 0) < 0 && errno == EINTR)
			;
		snprintf(line, sizeof(line), "\nWAY-TEST exit=%d\n", exit_status(status));
		say(line);
		sync();
		flush_limiter("/proc");
		hand_over("\n", exit_status(status), "shutdown", NULL);
		return exit_status(status);
	}

	/*
	 * The payload and all it starts get a control group of their own, under this
	 * process's, to be killed when the payload has returned; and a pipe of this
	 * process's for what they print.
	 */
	if (groups_open("/sys/fs/cgroup", 1) < 0)
		say("\nWAY-INIT FAILED the control group tree of the instance could not be opened and verified\n");
	if (groups >= 0 && group_read("", "cgroup.procs", text, sizeof(text)) >= 0) {
		file = fopen("/proc/self/cgroup", "r");
		while (file && fgets(line, sizeof(line), file))
			if (!strncmp(line, "0::/", 4)) {
				line[strcspn(line, "\n")] = 0;
				snprintf(payload_group, sizeof(payload_group), "%.100s/way-payload-run", line + 4);
			}
		if (file)
			fclose(file);
	}
	if (!payload_group[0] || (mkdirat(groups, payload_group, 0755) < 0 && errno != EEXIST)) {
		payload_group[0] = 0;
		say("\nWAY-INIT FAILED no control group for the payload\n");
	}
	if (results) {
		snprintf(line, sizeof(line), "%s/output.log", results);
		copy = open(line, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
	}
	if (pipe2(output, O_CLOEXEC) < 0)
		say("\nWAY-INIT FAILED no pipe for the payload's output\n");

	payload = fork();
	if (payload == 0) {
		if (payload_group[0]) {
			snprintf(line, sizeof(line), "%d\n", getpid());
			if (group_write(payload_group, "cgroup.procs", line) < 0)
				_exit(126);
		}
		if (output[1] >= 0) {
			dup2(output[1], 1);
			dup2(output[1], 2);
		}
		execl("./.way-run.sh", "./.way-run.sh", (char *)NULL);
		_exit(127);
	}
	close(output[1]);
	if (output[0] >= 0)
		forward(output[0], copy, payload, &status, kill_payload_group);
	else {
		while (waitpid(payload, &status, 0) < 0 && errno == EINTR)
			;
		kill_payload_group();
	}
	snprintf(line, sizeof(line), "\nWAY-TEST exit=%d\n", lost && !exit_status(status) ? 125 : exit_status(status));
	say(line);
	if (copy >= 0)
		fsync(copy);
	sync();
	/* Nothing else runs from here to the power-off, which follows the end line at once. */
	if (groups < 0 || stop_everything_else(1) < 0)
		say("\nWAY-INIT FAILED the other processes of the instance could not all be stopped\n");
	/*
	 * What a process that outlived the payload still had in the pipe: it writes no more now.
	 * It goes to the console and to output.log alike. The pipe must then reach its end: a
	 * pipe still open has a writer that survived the stop (it left the payload's group,
	 * which was killed), and what it would still print is on record nowhere. The payload's
	 * exit status does not show that a descendant's output is complete: the hand-over fails.
	 */
	ended = exit_status(status);
	if (output[0] >= 0) {
		ssize_t n;

		for (;;) {
			n = read(output[0], text, sizeof(text));
			if (n > 0) {
				put(text, (size_t)n);
				if (copy >= 0 && put_all(copy, text, (size_t)n) < 0) {
					lost = 1;
					copy = -1;
				}
			} else if (n < 0 && errno == EINTR) {
				continue;
			} else {
				break;
			}
		}
		if (n < 0) {
			say("\nWAY-INIT FAILED the payload's output pipe is still held after everything else was stopped: a writer outlived the payload and its group\n");
			if (ended == 0)
				ended = 125;
		}
	}
	if (copy >= 0)
		fsync(copy);
	sync();
	quiesce_disks();
	flush_limiter("/proc");
	hand_over("\n", ended, "console", still_alone);
	reboot(RB_POWER_OFF);
	say("\nWAY-INIT FAILED the machine could not be powered off\n");
	return 125;
}

#ifdef WAY_HANDOVER_SELFTEST
/*
 * Host-side test of the printing: the kernel log is a sequenced-packet Unix socket (one record
 * a read, nonblocking when empty, with no dependence on pipe sizing or per-user pipe limits),
 * and the console is standard output.
 * Usage: handover-selftest <records> <late> <status> <console|shutdown>
 *   records  how many records the log holds when the hand-over begins
 *   late     how many more arrive, one every 200 microseconds, while it prints
 *            (negative: they never stop)
 */
static int setup_fail(const char *what, int err)
{
	if (err)
		fprintf(stderr, "handover-selftest: setup failed: %s: %s\n", what, strerror(err));
	else
		fprintf(stderr, "handover-selftest: setup failed: %s\n", what);
	return 2;
}

int main(int argc, char **argv)
{
	int sock[2], records, late, sndbuf = 1 << 20;
	pid_t writer = -1;
	char record[256];

	(void)first_process;
	(void)payload_wrapper;
	signal(SIGPIPE, SIG_IGN);
	console = 1;
	/* forward <command>: pass a payload's output on, as the instance's wrapper does. */
	if (argc == 3 && !strcmp(argv[1], "forward")) {
		int output[2], status = 0, copy = -1;
		pid_t payload;

		/* The console and the copy can be other files, and the console one that would block. */
		if (getenv("WAY_SELFTEST_CONSOLE")) {
			console = open(getenv("WAY_SELFTEST_CONSOLE"), O_WRONLY | O_CLOEXEC);
			if (console < 0)
				return setup_fail("open WAY_SELFTEST_CONSOLE", errno);
		}
		if (getenv("WAY_SELFTEST_COPY")) {
			copy = open(getenv("WAY_SELFTEST_COPY"), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
			if (copy < 0)
				return setup_fail("open WAY_SELFTEST_COPY", errno);
		}
		if (getenv("WAY_SELFTEST_NONBLOCK")) {
			int flags = fcntl(console, F_GETFL);

			if (flags < 0 || fcntl(console, F_SETFL, flags | O_NONBLOCK) < 0)
				return setup_fail("set O_NONBLOCK on console", errno);
		}
		if (pipe2(output, O_CLOEXEC) < 0)
			return setup_fail("pipe2 for payload output", errno);
		payload = fork();
		if (payload < 0)
			return setup_fail("fork payload", errno);
		if (payload == 0) {
			if (dup2(output[1], 1) < 0)
				_exit(127);
			execl("/bin/sh", "sh", "-c", argv[2], (char *)NULL);
			_exit(127);
		}
		close(output[1]);
		forward(output[0], copy, payload, &status, NULL);
		if (console != 1) {
			int flags = fcntl(1, F_GETFL);

			if (flags >= 0)
				fcntl(1, F_SETFL, flags & ~O_NONBLOCK);
		} else if (getenv("WAY_SELFTEST_NONBLOCK")) {
			int flags = fcntl(console, F_GETFL);

			if (flags >= 0)
				fcntl(console, F_SETFL, flags & ~O_NONBLOCK);
		}
		printf("WAY-TEST exit=%d\n", lost && !exit_status(status) ? 125 : exit_status(status));
		return 0;
	}
	/* stopped <tree> <real|any>: is everything in that control group tree stopped? */
	if (argc == 4 && !strcmp(argv[1], "stopped")) {
		if (groups_open(argv[2], !strcmp(argv[3], "real")) < 0) {
			printf("not opened\n");
			return 0;
		}
		snprintf(mine, sizeof(mine), "mine");
		printf("%s\n", everything_else_stopped() == 0 ? "stopped" : "not stopped");
		return 0;
	}
	/*
	 * flushsearch <file> <marker> <keep|unlink|replace>: the search for the flush record, in a
	 * file opened as the kernel log is, before the test; then its name is kept, unlinked, or
	 * given to another file (as a test with root can do to /dev/kmsg).
	 */
	if (argc == 5 && !strcmp(argv[1], "flushsearch")) {
		console = 1;
		kmsg = open(argv[2], O_RDONLY | O_NONBLOCK | O_CLOEXEC);
		if (kmsg < 0)
			return setup_fail("open flushsearch log", errno);
		if (strcmp(argv[4], "keep")) {
			if (unlink(argv[2]) < 0)
				return setup_fail("unlink flushsearch log", errno);
			if (!strcmp(argv[4], "replace")) {
				int other = open(argv[2], O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);

				if (other < 0)
					return setup_fail("create replacement flushsearch log", errno);
				if (write(other, "6,1,0,-;nothing here\n", 21) != 21) {
					int err = errno;

					close(other);
					return setup_fail("write replacement flushsearch log", err);
				}
				close(other);
			}
		}
		if (!flush_record_seen("/proc", kmsg, argv[3]))
			say("\nWAY-INIT FAILED the hand-over's audit record that flushes the rate limiter did not reach the kernel log\n");
		else
			say("WAY-HANDOVER flush record seen\n");
		return 0;
	}
	/* quiesce <mounts> <disks folder> <tries>: the quiesce before the power-off, on these. */
	if (argc == 5 && !strcmp(argv[1], "quiesce")) {
		console = 1;
		quiesce_in(argv[2], argv[3], freeze_call, atoi(argv[4]));
		return 0;
	}
	/* stop <tree>: freeze the groups of that tree (no process is signalled here) and wait. */
	if (argc == 3 && !strcmp(argv[1], "stop")) {
		if (groups_open(argv[2], 0) < 0)
			return setup_fail("open the planted tree", errno);
		return stop_everything_else(0) == 0 ? 0 : 1;
	}
	if (argc != 5)
		return setup_fail("usage: handover-selftest <records> <late> <status> <console|shutdown>", 0);
	if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sock) < 0)
		return setup_fail("socketpair for kmsg stand-in", errno);
	if (setsockopt(sock[1], SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf)) < 0)
		return setup_fail("setsockopt(SO_SNDBUF) on kmsg stand-in", errno);
	{
		socklen_t optlen = sizeof(sndbuf_actual);

		if (getsockopt(sock[1], SOL_SOCKET, SO_SNDBUF, &sndbuf_actual, &optlen) < 0)
			return setup_fail("getsockopt(SO_SNDBUF) on kmsg stand-in", errno);
	}
	records = atoi(argv[1]);
	late = atoi(argv[2]);
	kmsg = sock[0];
	for (int i = 0; i < records; i++) {
		int len;
		ssize_t n;

		/* Every tenth is a program's, with text shaped like a console line of the kernel. */
		if (i % 10 == 3)
			len = snprintf(record, sizeof(record), "13,%d,%d,-;[    1.000000] data that a program wrote, record %d\n", i, i * 1000, i);
		else
			len = snprintf(record, sizeof(record), "%d,%d,%d,-;record %d of the log\n SUBSYSTEM=test\n", i % 2 ? 6 : 5, i, i * 1000, i);
		if (len < 0 || (size_t)len >= sizeof(record))
			return setup_fail("format initial kmsg record", 0);
		do {
			n = write(sock[1], record, (size_t)len);
		} while (n < 0 && errno == EINTR);
		if (n != (ssize_t)len) {
			char what[128];

			snprintf(what, sizeof(what), "write initial kmsg record %d (send buffer %d bytes)", i, sndbuf_actual);
			return setup_fail(what, n < 0 ? errno : 0);
		}
	}
	if (late < 0) {	/* without end: see drain() */
		growing = sock[1];
		grown = records;
	}
	commit("");
	if (late > 0) {
		writer = fork();
		if (writer < 0)
			return setup_fail("fork late kmsg writer", errno);
		if (writer == 0) {
			for (int i = records; i < records + late; i++) {
				int len;
				ssize_t n;

				usleep(200);
				len = snprintf(record, sizeof(record), "6,%d,%d,-;clocksource: Watchdog remote CPU 1 read timed out\n", i, i * 1000);
				if (len < 0 || (size_t)len >= sizeof(record)) {
					setup_fail("format late kmsg record", 0);
					_exit(2);
				}
				do {
					n = write(sock[1], record, (size_t)len);
				} while (n < 0 && errno == EINTR);
				if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
					fprintf(stderr, "handover-selftest: late kmsg stand-in full after %d of %d records added (send buffer %d bytes)\n",
						i - records, late, sndbuf_actual);
					_exit(0);
				}
				if (n != (ssize_t)len) {
					char what[128];

					snprintf(what, sizeof(what), "write late kmsg record %d (send buffer %d bytes)", i, sndbuf_actual);
					setup_fail(what, n < 0 ? errno : 0);
					_exit(2);
				}
			}
			_exit(0);
		}
	}
	if (getenv("WAY_SELFTEST_LOST"))	/* as if a write to the console had failed */
		lost = 1;
	hand_over("\n", atoi(argv[3]), argv[4], NULL);
	if (writer > 0) {
		int wstatus = 0;
		pid_t done;

		do {
			done = waitpid(writer, &wstatus, 0);
		} while (done < 0 && errno == EINTR);
		if (done < 0)
			return setup_fail("waitpid late kmsg writer", errno);
		if (!WIFEXITED(wstatus) || WEXITSTATUS(wstatus) != 0)
			return setup_fail("late kmsg writer failed", 0);
	}
	if (grow_failed)
		return 2;
	return 0;
}
#else
int main(void)
{
	signal(SIGPIPE, SIG_IGN);
	return getpid() == 1 ? first_process() : payload_wrapper();
}
#endif
