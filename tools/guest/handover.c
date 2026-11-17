// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * The hand-over of a guest's kernel log to the judge outside (tools/judge-boot.sh).
 *
 * The kernel log is part of every verdict, and the test that runs in the guest
 * must not be able to forge it, cut it short or hide a record of it. So the
 * hand-over is done by one process whose image is fixed before the test starts
 * and which runs no other program afterwards, opens no file by name that the
 * test could have changed, writes nothing into the kernel log, and prints on
 * the console the host records:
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
 * Before the end line the console is opened for kernel messages of every
 * level, and the log is read once more: from then to the power-off a kernel
 * message is on the console as it is made, and is judged there. That is the
 * kernel's word because nothing else can write by then:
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
 * (tests/way-tools/handover-test.sh).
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

#ifdef WAY_HANDOVER_SELFTEST
/* On the host there is no console to drain or to open: a short wait stands in for the drain. */
static void drain(void) { pause_ms(1); }
static int open_console(void) { return 0; }
#else
static void drain(void) { tcdrain(console); }
static int open_console(void)
{
	klogctl(7, NULL, 0);	/* SYSLOG_ACTION_CONSOLE_ON */
	return klogctl(8, NULL, 8);	/* SYSLOG_ACTION_CONSOLE_LEVEL */
}
#endif

static long long last = -1;	/* the last record printed, by its sequence number */

/* Print the records the kernel log holds now; how many there were. */
static int print_records(void)
{
	static char record[8192], printed[4 * 8192];
	long long sequence;
	int count = 0;

	for (;;) {
		ssize_t n = read(kmsg, record, sizeof(record) - 1);

		if (n < 0 && (errno == EPIPE || errno == EINTR))	/* EPIPE: records were overwritten; the gap shows */
			continue;
		if (n <= 0)	/* EAGAIN: no record is left */
			break;
		record[n] = 0;
		if (sscanf(record, "%*u,%lld,", &sequence) == 1)
			last = sequence;
		/* No "[" in a printed record: see the head of this file. */
		for (ssize_t i = 0, o = 0; i <= n; i++) {
			if (record[i] == '[')
				o += sprintf(printed + o, "\\x5b");
			else
				printed[o++] = record[i];
		}
		say(printed);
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
 * Then the console is opened for every level and the log is read once more
 * (a record made between the last read and the opening would otherwise be in
 * neither place), and the end line follows. From the opening on a kernel
 * message is on the console as it is made; one may cut a line this process
 * prints then, and the judge puts the two apart again.
 */
static void hand_over(const char *before, int status, const char *tail)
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
	print_records();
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
	hand_over("\n", script < 0 ? 127 : exit_status(script_status), "console");
	reboot(RB_POWER_OFF);
	for (;;)
		pause();
}

/* Write a short text to a file of the control group tree; 0 when it was taken. */
static int put(const char *path, const char *text)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC), ok;

	if (fd < 0)
		return -1;
	ok = write(fd, text, strlen(text)) == (ssize_t)strlen(text);
	close(fd);
	return ok ? 0 : -1;
}

/*
 * The instance: nothing else may run or print from here on. This process
 * moves into a control group of its own at the top of the tree and freezes
 * every other group there, the system manager's among them (a frozen manager
 * starts nothing and restarts nothing); it stops every process it can signal,
 * for those that sit in no group that can be frozen; and it waits until the
 * kernel says each group is frozen and /proc shows no other process running.
 * 0 when all of that holds. What is left running then is the kernel, and a
 * program the kernel itself would start (it starts none on its own account
 * here); see tests/way-tools/README.md.
 */
static int stop_everything_else(void)
{
	static const char root[] = "/sys/fs/cgroup";
	char path[512], line[256], mine[64];
	struct dirent *entry;
	DIR *dir;
	FILE *file;
	int held = 0;

	snprintf(mine, sizeof(mine), "way-handover-%d", getpid());
	snprintf(path, sizeof(path), "%s/%s", root, mine);
	if (mkdir(path, 0755) < 0 && errno != EEXIST)
		return -1;
	snprintf(path, sizeof(path), "%s/%s/cgroup.procs", root, mine);
	snprintf(line, sizeof(line), "%d\n", getpid());
	if (put(path, line) < 0)
		return -1;
	dir = opendir(root);
	if (!dir)
		return -1;
	while ((entry = readdir(dir))) {
		if (entry->d_type != DT_DIR || entry->d_name[0] == '.' || !strcmp(entry->d_name, mine))
			continue;
		snprintf(path, sizeof(path), "%s/%s/cgroup.freeze", root, entry->d_name);
		if (put(path, "1\n") < 0) {
			closedir(dir);
			return -1;
		}
	}
	kill(-1, SIGSTOP);
	for (int tries = 0; tries < 100 && !held; tries++) {
		held = 1;
		rewinddir(dir);
		while ((entry = readdir(dir))) {
			int frozen = 0;

			if (entry->d_type != DT_DIR || entry->d_name[0] == '.' || !strcmp(entry->d_name, mine))
				continue;
			snprintf(path, sizeof(path), "%s/%s/cgroup.events", root, entry->d_name);
			file = fopen(path, "r");
			while (file && fgets(line, sizeof(line), file))
				if (!strcmp(line, "frozen 1\n"))
					frozen = 1;
			if (file)
				fclose(file);
			if (!frozen)
				held = 0;
		}
		/* Processes in no group that can be frozen: each must be stopped by the signal. */
		snprintf(path, sizeof(path), "%s/cgroup.procs", root);
		file = fopen(path, "r");
		while (file && fgets(line, sizeof(line), file)) {
			char stat[300], state = 0;
			FILE *task;

			snprintf(stat, sizeof(stat), "/proc/%ld/exe", strtol(line, NULL, 10));
			if (readlink(stat, path, 8) < 0)	/* a kernel thread, or gone */
				continue;
			snprintf(stat, sizeof(stat), "/proc/%ld/stat", strtol(line, NULL, 10));
			task = fopen(stat, "r");
			if (task && fgets(stat, sizeof(stat), task) && strrchr(stat, ')'))
				state = strrchr(stat, ')')[2];
			if (task)
				fclose(task);
			if (state != 'T' && state != 'Z' && state != 'X')
				held = 0;
		}
		if (file)
			fclose(file);
		if (!held) {
			kill(-1, SIGSTOP);
			pause_ms(50);
		}
	}
	closedir(dir);
	return held ? 0 : -1;
}

/* The instance: this is the payload disk's run.sh; the payload's own is beside it. */
static int payload_wrapper(void)
{
	char group[1024] = "", path[1100], line[512];
	FILE *file;
	pid_t payload;
	int status = 255 << 8, grouped = 0, judged_shutdown = 0;

	console = open("/dev/console", O_WRONLY | O_NOCTTY | O_CLOEXEC);
	kmsg = open("/dev/kmsg", O_RDWR | O_NONBLOCK | O_CLOEXEC);
	if (console < 0)
		console = fcntl(1, F_DUPFD_CLOEXEC, 100);
	commit("\n");
	if (kmsg < 0)
		say("\nWAY-INIT FAILED the kernel log could not be opened\n");
	/* How this boot ends was decided outside, before the payload ran. */
	file = fopen("/proc/cmdline", "r");
	if (file && fgets(line, sizeof(line), file) && strstr(line, "way.shutdown=judged"))
		judged_shutdown = 1;
	if (file)
		fclose(file);

	/*
	 * A control group for the payload and all it starts, under this process's
	 * own, to be killed when the payload has returned. Not when the normal
	 * shutdown is to follow: then what the payload leaves running is stopped by
	 * that shutdown, in the normal way, as it always was (a suite may leave an
	 * emulated device running on purpose, to see it stopped properly and not
	 * killed).
	 */
	file = judged_shutdown ? NULL : fopen("/proc/self/cgroup", "r");
	while (file && fgets(line, sizeof(line), file))
		if (!strncmp(line, "0::", 3)) {
			line[strcspn(line, "\n")] = 0;
			snprintf(group, sizeof(group), "/sys/fs/cgroup%s/way-payload-run", line + 3);
		}
	if (file)
		fclose(file);
	if (group[0] && (mkdir(group, 0755) == 0 || errno == EEXIST))
		grouped = 1;
	else if (!judged_shutdown)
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

	snprintf(line, sizeof(line), "\nWAY-TEST exit=%d\n", exit_status(status));
	say(line);
	sync();
	if (judged_shutdown) {
		hand_over("\n", exit_status(status), "shutdown");
		return exit_status(status);
	}
	/* Nothing else runs from here to the power-off, which follows the end line at once. */
	if (stop_everything_else() < 0)
		say("\nWAY-INIT FAILED the other processes of the instance could not all be stopped\n");
	hand_over("\n", exit_status(status), "console");
	reboot(RB_POWER_OFF);
	say("\nWAY-INIT FAILED the machine could not be powered off\n");
	return 125;
}

#ifdef WAY_HANDOVER_SELFTEST
/*
 * Host-side test of the printing: the kernel log is a pipe in packet mode (one record a
 * read, as /dev/kmsg gives them), the console is standard output.
 * Usage: handover-selftest <records> <late> <status> <console|shutdown>
 *   records  how many records the log holds when the hand-over begins
 *   late     how many more arrive, one every 200 microseconds, while it prints
 *            (negative: they never stop)
 */
int main(int argc, char **argv)
{
	int pipes[2], records, late;
	pid_t writer;
	char record[256];

	(void)first_process;
	(void)payload_wrapper;
	signal(SIGPIPE, SIG_IGN);
	if (argc != 5 || pipe2(pipes, O_DIRECT | O_NONBLOCK) < 0)
		return 2;
	fcntl(pipes[1], F_SETPIPE_SZ, 1 << 20);
	records = atoi(argv[1]);
	late = atoi(argv[2]);
	console = 1;
	kmsg = pipes[0];
	commit("");
	for (int i = 0; i < records; i++) {
		/* Every tenth is a program's, with text shaped like a console line of the kernel. */
		if (i % 10 == 3)
			snprintf(record, sizeof(record), "13,%d,%d,-;[    1.000000] data that a program wrote, record %d\n", i, i * 1000, i);
		else
			snprintf(record, sizeof(record), "%d,%d,%d,-;record %d of the log\n SUBSYSTEM=test\n", i % 2 ? 6 : 4, i, i * 1000, i);
		if (write(pipes[1], record, strlen(record)) < 0)
			return 2;
	}
	writer = fork();
	if (writer == 0) {
		for (int i = records; late < 0 || i < records + late; i++) {	/* late < 0: without end */
			usleep(200);
			snprintf(record, sizeof(record), "6,%d,%d,-;clocksource: Watchdog remote CPU 1 read timed out\n", i, i * 1000);
			if (write(pipes[1], record, strlen(record)) < 0)
				_exit(2);
		}
		_exit(0);
	}
	hand_over("\n", atoi(argv[3]), argv[4]);
	if (late < 0)
		kill(writer, SIGKILL);
	wait(NULL);
	return 0;
}
#else
int main(void)
{
	signal(SIGPIPE, SIG_IGN);
	return getpid() == 1 ? first_process() : payload_wrapper();
}
#endif
