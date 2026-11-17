// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * The hand-over of a guest's kernel log to the judge outside (tools/judge-boot.sh).
 *
 * The kernel log is part of every verdict, and the test that runs in the guest
 * must not be able to forge it, cut it short or hide a record of it. So the
 * hand-over is done by one process whose image is fixed before the test starts
 * and which runs no other program afterwards, opens no file by name that the
 * test could have changed, and writes to the console the host records:
 *
 *   before the test   it opens the kernel log and the console, draws a secret
 *                     and prints only its SHA-256 ("WAY-INIT commit=");
 *   after the test    it stops what the test started, prints the kernel log
 *                     record by record as /dev/kmsg gives it (priority,
 *                     sequence number, time; text) after WAY-KMSG-BEGIN, opens
 *                     the console for kernel messages of every level, and ends
 *                     with "WAY-KMSG-END <secret>".
 *
 * Only this process knew the secret, so only it can have printed the end line.
 * The sequence numbers show that no record is missing from the boot's first
 * on. The priority tells the kernel's own records from what a program wrote
 * into /dev/kmsg. From the end line on the kernel's messages appear on the
 * console as they are made, up to the power-off, and are judged there.
 *
 * It runs in two places:
 *   - as the first process of the small guest (and of every signed image made
 *     of its initramfs): it runs tools/guest/init, the script, as its child,
 *     and after it kills every other process, so nothing but itself and the
 *     kernel writes from the end line on; then WAY-DONE and power off;
 *   - in the instance, as the run.sh of the payload disk, which the host
 *     attaches read-only: it runs the payload's own run.sh (.way-run.sh) in a
 *     control group of its own, kills that group when the payload has
 *     returned, hands over, and returns the payload's status.
 *
 * What root in the guest can still do against it is in tests/way-tools/README.md.
 */
#define _GNU_SOURCE
#include <dirent.h>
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
static char secret[65];

/* Write all of it to the console: the kernel's console code may take the line in parts. */
static void say(const char *text)
{
	size_t done = 0, length = strlen(text);

	while (done < length) {
		ssize_t n = write(console, text + done, length - done);

		if (n < 0 && errno != EINTR && errno != EAGAIN)
			return;
		if (n > 0)
			done += (size_t)n;
	}
}

static void pause_ms(long ms)
{
	struct timespec t = { ms / 1000, ms % 1000 * 1000000L };

	nanosleep(&t, NULL);
}

/* The secret and its commitment. Nothing but this process's memory holds the secret. */
static void commit(const char *before)
{
	unsigned char random[32], digest[32];
	char line[128], digest_hex[65];

	if (getrandom(random, sizeof(random), 0) != (ssize_t)sizeof(random)) {
		say("\nWAY-INIT FAILED no random bytes for the hand-over's secret\n");
		memset(random, 0, sizeof(random));
	}
	hex(random, sizeof(random), secret);
	sha256((const unsigned char *)secret, 64, digest);
	hex(digest, sizeof(digest), digest_hex);
	snprintf(line, sizeof(line), "%sWAY-INIT commit=%s\n", before, digest_hex);
	say(line);
}

/*
 * The hand-over itself.
 *
 * The log is printed while the console is still closed to kernel messages, so
 * that none of them cuts a printed record in two. Then the console is opened
 * for every level, and from there on this process writes nothing to the
 * console itself: what it still has to say goes through the kernel log, which
 * puts whole lines on the console in order. That is the records made between
 * the end of the print and the opening of the console (hardly ever one; each
 * is written again as "way-init: late <record>"), and the end line with the
 * secret and the sequence number of the last record handed over, written with
 * the lowest priority: that it shows on the console at all proves the console
 * open for every level, and the number lets the judge count the records,
 * wherever other lines fall among them on a console that programs share. So
 * every record is in the print, or among the late ones, or on the console
 * after the opening.
 */
static void hand_over(const char *before, const char *after_print)
{
	static char record[8192], late[16][1024];
	char line[1200];
	int count = 0, lost = 0;
	long long sequence, last = -1;	/* the last record handed over, by its sequence number */

	snprintf(line, sizeof(line), "%sWAY-KMSG-BEGIN\n", before);
	say(line);
	for (;;) {
		ssize_t n = read(kmsg, record, sizeof(record) - 1);

		if (n < 0 && (errno == EPIPE || errno == EINTR))	/* EPIPE: records were overwritten; the gap shows */
			continue;
		if (n <= 0)	/* EAGAIN: the end of the log */
			break;
		record[n] = 0;
		if (sscanf(record, "%*u,%lld,", &sequence) == 1)
			last = sequence;
		say(record);
	}
	say(after_print);
	tcdrain(console);

	klogctl(7, NULL, 0);	/* SYSLOG_ACTION_CONSOLE_ON */
	if (klogctl(8, NULL, 8) < 0)	/* SYSLOG_ACTION_CONSOLE_LEVEL */
		say("\nWAY-INIT FAILED the console could not be opened for kernel messages\n");
	for (;;) {
		ssize_t n = read(kmsg, record, sizeof(record) - 1);
		char *end;

		if (n < 0 && (errno == EPIPE || errno == EINTR))
			continue;
		if (n <= 0)
			break;
		record[n] = 0;
		end = strchr(record, '\n');	/* the record's first line: priority, sequence, time; text */
		if (end)
			*end = 0;
		if (count < 16 && strlen(record) < sizeof(late[0]) - 32) {
			snprintf(late[count++], sizeof(late[0]), "<7>way-init: late %s\n", record);
			if (sscanf(record, "%*u,%lld,", &sequence) == 1)
				last = sequence;
		} else {
			lost = 1;
		}
	}
	for (int i = 0; i < count; i++)
		if (write(kmsg, late[i], strlen(late[i])) < 0)
			lost = 1;
	if (lost)	/* the numbers will show a gap: say why */
		snprintf(line, sizeof(line), "<7>WAY-INIT FAILED records made while the console was opened could not be handed over\n");
	else
		snprintf(line, sizeof(line), "<7>WAY-KMSG-END %s last=%lld\n", secret, last);
	if (write(kmsg, line, strlen(line)) < 0)
		say("\nWAY-INIT FAILED the kernel log could not be written\n");
	/*
	 * The kernel puts that line on the console in its own time. Whoever
	 * writes to the console next (in the instance, the payload service)
	 * should find it there already and not have its own line cut by it.
	 */
	pause_ms(200);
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
	int alive = 1;

	/* The kernel log by a device node of this process's own making, gone before anything else runs. */
	mknod("/.way-kmsg", S_IFCHR | 0600, makedev(1, 11));
	kmsg = open("/.way-kmsg", O_RDWR | O_NONBLOCK | O_CLOEXEC);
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
	do
		done = wait(NULL);
	while (done != script && !(done < 0 && errno == ECHILD));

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

	hand_over("", "WAY-DONE\n");
	sync();
	reboot(RB_POWER_OFF);
	for (;;)
		pause();
}

/* The instance: this is the payload disk's run.sh; the payload's own is beside it. */
static int payload_wrapper(void)
{
	char group[1024] = "", path[1100], line[512];
	FILE *file;
	pid_t payload;
	int status = 0, grouped = 0;

	console = open("/dev/console", O_WRONLY | O_NOCTTY | O_CLOEXEC);
	kmsg = open("/dev/kmsg", O_RDWR | O_NONBLOCK | O_CLOEXEC);
	if (console < 0)
		console = fcntl(1, F_DUPFD_CLOEXEC, 100);
	commit("\n");
	if (kmsg < 0)
		say("\nWAY-INIT FAILED the kernel log could not be opened\n");

	/* A control group for the payload and all it starts, under this process's own. */
	file = fopen("/proc/self/cgroup", "r");
	while (file && fgets(line, sizeof(line), file))
		if (!strncmp(line, "0::", 3)) {
			line[strcspn(line, "\n")] = 0;
			snprintf(group, sizeof(group), "/sys/fs/cgroup%s/way-payload-run", line + 3);
		}
	if (file)
		fclose(file);
	if (group[0] && (mkdir(group, 0755) == 0 || errno == EEXIST))
		grouped = 1;
	else
		say("\nWAY-INIT FAILED no control group for the payload\n");

	payload = fork();
	if (payload == 0) {
		if (grouped) {
			snprintf(path, sizeof(path), "%s/cgroup.procs", group);
			file = fopen(path, "w");
			if (!file || fprintf(file, "%d\n", getpid()) < 0 || fclose(file) != 0)
				_exit(126);
		}
		execl("./.way-run.sh", "./.way-run.sh", (char *)NULL);
		_exit(127);
	}
	while (waitpid(payload, &status, 0) < 0 && errno == EINTR)
		;

	/* Whatever the payload left running in its group is killed; the group must be empty. */
	if (grouped) {
		int left = 1;

		snprintf(path, sizeof(path), "%s/cgroup.kill", group);
		file = fopen(path, "w");
		if (file) {
			fputs("1\n", file);
			fclose(file);
		}
		snprintf(path, sizeof(path), "%s/cgroup.procs", group);
		for (int tries = 0; tries < 100 && left; tries++) {
			file = fopen(path, "r");
			left = file && fgets(line, sizeof(line), file) != NULL;
			if (file)
				fclose(file);
			if (left)
				pause_ms(50);
		}
		if (left)
			say("\nWAY-INIT FAILED processes of the payload outlived the kill of its control group\n");
		rmdir(group);
	}

	hand_over("\n", "");
	if (WIFEXITED(status))
		return WEXITSTATUS(status);
	return 128 + (WIFSIGNALED(status) ? WTERMSIG(status) : 0);
}

int main(void)
{
	signal(SIGPIPE, SIG_IGN);
	return getpid() == 1 ? first_process() : payload_wrapper();
}
