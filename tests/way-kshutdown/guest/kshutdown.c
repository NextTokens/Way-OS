// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * Guest program of tests/way-kshutdown: power the guest off (or reboot it) while something
 * still uses a device that the kernel shuts down on the way, and leave the console open for
 * the kernel's messages of priority 0 to 4, so the host sees on the console what the kernel
 * said from then to its last line.
 *
 *   kshutdown net <poweroff|reboot>
 *       A sender on CPU1 sends UDP datagrams to a static neighbour on eth0 (test.sh sets the
 *       address and the neighbour) without a pause; once they flow, CPU0 powers off.
 *   kshutdown net-toggle <poweroff|reboot>
 *       The same sender, and on CPU2 and CPU3 a loop that switches eth0's receive mode
 *       (promiscuous, all-multicast: each a control command of the driver's rx mode work)
 *       and its link (down and up) without a pause, while CPU0 powers off.
 *   kshutdown anchor <poweroff|reboot>
 *       An appender on CPU1 keeps one record of the Way audit chain waiting to be extended
 *       into the TPM at all times: it appends the next as soon as the last is anchored. Once
 *       ten anchors were made that way, CPU0 powers off; the appender goes on.
 *   kshutdown anchor-flood <poweroff|reboot>
 *       Producers on every other CPU (CPU1 to CPU3), 40 a CPU, each under a uid of its own,
 *       so that each is charged to an account of its own (100 records at once, 10 a second):
 *       each asks for a record without the right to, as fast as it can, and the module
 *       records every refusal its limit admits, far more than the worker can extend. Once
 *       the chain grows that way, CPU0 powers off; the producers go on.
 *   kshutdown anchor-stop <pid of the TPM emulator>
 *       The same producers; then the TPM emulator is stopped (SIGSTOP: it keeps the
 *       connection and answers nothing) and CPU0 powers off at once.
 *   kshutdown anchor-kill <pid of the TPM emulator>
 *       The appender of "anchor"; then the TPM emulator is killed, as a TPM can go away
 *       during a run. The module must say that its register could not be read or extended;
 *       this program waits for that line in the kernel log, says whether it came, and powers
 *       off.
 *
 * Lines: "WAY-KSHUTDOWN ok|FAILED|note ..."; "WAY-KSHUTDOWN going-down <case> <mode>
 * t=<seconds since boot>", the instant from which the time to the kernel's last line is
 * counted, printed while the console still takes no kernel message, so that none cuts it;
 * "WAY-KSHUTDOWN console-open" once the console takes the kernel's messages of priority 0 to
 * 4; then "WAY-KSHUTDOWN early <P><record>" for each kernel record of priority 0 to 4 made
 * before (some may also be on the console: nothing is missed between the two).
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/reboot.h>
#include <net/if.h>
#include <linux/way.h>
#include <netinet/in.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/klog.h>
#include <sys/mman.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define NEIGHBOUR "10.0.2.9"
#define MODULE_WARNING "audit chain: TPM register "
#define PRODUCERS_PER_CPU 40
#define PRODUCER_UID 20000

static int failed;

static void say(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void say(const char *fmt, ...)
{
	char line[512];
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vsnprintf(line, sizeof(line) - 1, fmt, ap);
	va_end(ap);
	if (n < 0)
		return;
	if (n > (int)sizeof(line) - 2)
		n = sizeof(line) - 2;
	line[n++] = '\n';
	(void)!write(1, line, n);
}

#define bad(...) do { failed++; say("WAY-KSHUTDOWN FAILED " __VA_ARGS__); } while (0)

static void pin(int cpu)
{
	cpu_set_t set;

	CPU_ZERO(&set);
	CPU_SET(cpu, &set);
	if (sched_setaffinity(0, sizeof(set), &set))
		bad("pin to CPU%d: %s", cpu, strerror(errno));
}

static long now_us(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000000L + ts.tv_nsec / 1000L;
}

static void pause_us(long us)
{
	struct timespec ts = { us / 1000000L, (us % 1000000L) * 1000L };

	while (nanosleep(&ts, &ts) && errno == EINTR)
		;
}

/*
 * Every kernel record of the boot so far, from /dev/kmsg. With print set, each of priority 0
 * to 4 is printed; with find, returns whether a record holds that text.
 */
static int kernel_log(int print, const char *find)
{
	char rec[2048];
	int fd, found = 0;
	ssize_t n;

	fd = open("/dev/kmsg", O_RDONLY | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0) {
		bad("/dev/kmsg: %s", strerror(errno));
		return 0;
	}
	for (;;) {
		unsigned int prefix;
		char *text;

		n = read(fd, rec, sizeof(rec) - 1);
		if (n < 0 && errno == EPIPE)
			continue;	/* a record was overwritten: read on */
		if (n <= 0)
			break;
		rec[n] = 0;
		text = strchr(rec, ';');
		if (!text || sscanf(rec, "%u", &prefix) != 1)
			continue;
		text++;
		text[strcspn(text, "\n")] = 0;
		/* facility 0 is the kernel's own */
		if (print && prefix < 8 && (prefix & 7) <= 4)
			say("WAY-KSHUTDOWN early <%u>%s", prefix & 7, text);
		if (find && strstr(text, find))
			found = 1;
	}
	close(fd);
	return found;
}

/*
 * From here on the console takes the kernel's messages of priority 0 to 4; then the records
 * made before are printed, so that none falls between the two.
 */
static void open_console(void)
{
	if (klogctl(8, NULL, 5))	/* SYSLOG_ACTION_CONSOLE_LEVEL: below 5 */
		bad("console level: %s", strerror(errno));
	say("WAY-KSHUTDOWN console-open");
	kernel_log(1, NULL);
}

static void going_down(const char *what, const char *mode)
{
	long t = now_us();

	say("WAY-KSHUTDOWN going-down %s %s t=%ld.%06ld", what, mode, t / 1000000L, t % 1000000L);
}

static void go_down(const char *mode)
{
	int cmd = strcmp(mode, "reboot") ? RB_POWER_OFF : RB_AUTOBOOT;

	pin(0);
	reboot(cmd);
	bad("reboot(%s): %s", mode, strerror(errno));
	exit(1);
}

/* --- the network device -------------------------------------------------- */

struct sends {
	atomic_ulong ok;
	atomic_ulong err;
	atomic_int last_errno;
};

static void read_sys(const char *path, char *buf, size_t size)
{
	FILE *f = fopen(path, "r");

	buf[0] = 0;
	if (f) {
		if (!fgets(buf, size, f))
			buf[0] = 0;
		fclose(f);
	}
	buf[strcspn(buf, "\n")] = 0;
}

static void link_state(void)
{
	const char *names[] = { "operstate", "carrier", "flags" };
	char path[96], buf[64];
	unsigned int i;

	for (i = 0; i < 3; i++) {
		snprintf(path, sizeof(path), "/sys/class/net/eth0/%s", names[i]);
		read_sys(path, buf, sizeof(buf));
		say("WAY-KSHUTDOWN note eth0 %s=%s", names[i], buf);
	}
}

static unsigned long long net_stat(const char *name)
{
	char path[128];
	unsigned long long v = 0;
	FILE *f;

	snprintf(path, sizeof(path), "/sys/class/net/eth0/statistics/%s", name);
	f = fopen(path, "r");
	if (!f || fscanf(f, "%llu", &v) != 1)
		bad("%s: unreadable", path);
	if (f)
		fclose(f);
	return v;
}

static void sender(struct sends *st)
{
	struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(9) };
	char payload[64] = "way-kshutdown";
	int fd;

	pin(1);
	inet_pton(AF_INET, NEIGHBOUR, &to.sin_addr);
	fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		_exit(1);
	for (;;) {	/* errors (a full queue, a link that is down) are only counted */
		if (sendto(fd, payload, sizeof(payload), 0, (struct sockaddr *)&to,
			   sizeof(to)) < 0) {
			atomic_fetch_add(&st->err, 1);
			atomic_store(&st->last_errno, errno);
		} else {
			atomic_fetch_add(&st->ok, 1);
		}
	}
}

/*
 * Switches eth0's receive mode (promiscuous, all-multicast: each change is a control
 * command of the driver's rx mode work) and its link (down, up) without a pause, by
 * SIOCSIFFLAGS from this process: no program is started, so the loop costs no memory.
 */
static void toggler(int cpu, atomic_ulong *done)
{
	static const short flip[] = { IFF_PROMISC, IFF_ALLMULTI, IFF_UP };
	struct ifreq ifr;
	unsigned int i;
	int fd;

	pin(cpu);
	fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		_exit(1);
	for (i = 0;; i++) {
		memset(&ifr, 0, sizeof(ifr));
		strcpy(ifr.ifr_name, "eth0");
		if (ioctl(fd, SIOCGIFFLAGS, &ifr))
			continue;
		ifr.ifr_flags ^= flip[i % 3];
		/* fails once the device is detached; each change that took is counted */
		if (!ioctl(fd, SIOCSIFFLAGS, &ifr))
			atomic_fetch_add(done, 1);
	}
}

static int net_case(const char *what, const char *mode)
{
	unsigned long long before, after;
	char napi[16];
	struct sends *st;
	pid_t pid;

	read_sys("/sys/module/virtio_net/parameters/napi_tx", napi, sizeof(napi));
	say("WAY-KSHUTDOWN note napi_tx=%s", napi);
	st = mmap(NULL, sizeof(*st), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (st == MAP_FAILED) {
		bad("mmap: %s", strerror(errno));
		return 1;
	}
	memset(st, 0, sizeof(*st));
	before = net_stat("tx_packets");
	pid = fork();
	if (pid == 0)
		sender(st);
	if (pid < 0) {
		bad("fork: %s", strerror(errno));
		return 1;
	}
	pause_us(1000000);
	after = net_stat("tx_packets");
	if (after < before + 1000) {
		link_state();
		bad("the sender does not reach the device: %llu packets in a second "
		    "(sendto: %lu sent, %lu failed, last error %s)", after - before,
		    atomic_load(&st->ok), atomic_load(&st->err),
		    strerror(atomic_load(&st->last_errno)));
	} else {
		say("WAY-KSHUTDOWN ok sender: %llu packets in a second", after - before);
	}
	if (net_stat("tx_fifo_errors"))
		bad("transmit errors before the power-off: %llu", net_stat("tx_fifo_errors"));
	if (failed)
		return 1;
	if (!strcmp(what, "net-toggle")) {
		atomic_ulong *done;
		pid_t child[2];
		int k;

		done = mmap(NULL, 2 * sizeof(*done), PROT_READ | PROT_WRITE,
			    MAP_SHARED | MAP_ANONYMOUS, -1, 0);
		if (done == MAP_FAILED) {
			bad("mmap: %s", strerror(errno));
			return 1;
		}
		atomic_store(&done[0], 0);
		atomic_store(&done[1], 0);
		for (k = 0; k < 2; k++) {
			child[k] = fork();
			if (child[k] == 0)
				toggler(2 + k, &done[k]);
			if (child[k] < 0) {
				bad("fork: %s", strerror(errno));
				return 1;
			}
		}
		pause_us(300000);
		for (k = 0; k < 2; k++) {
			unsigned long n = atomic_load(&done[k]);

			if (waitpid(child[k], NULL, WNOHANG) != 0)
				bad("toggler %d on CPU%d has ended", k, 2 + k);
			else if (!n)
				bad("toggler %d on CPU%d changed no flag in 300 ms", k, 2 + k);
			else
				say("WAY-KSHUTDOWN ok toggler %d on CPU%d: %lu flag changes in 300 ms",
				    k, 2 + k, n);
		}
		if (failed)
			return 1;
	}
	going_down(what, mode);
	open_console();
	go_down(mode);
	return 1;
}

/* --- the audit anchor ---------------------------------------------------- */

struct shared {
	atomic_ulong emitted;
	atomic_ulong refused;
	atomic_int stop;
};

static int way_status(int fd, struct way_audit_status *st)
{
	memset(st, 0, sizeof(*st));
	return ioctl(fd, WAY_IOC_AUDIT_STATUS, st);
}

static int emit(int fd)
{
	struct way_audit_emit req;

	memset(&req, 0, sizeof(req));
	req.len = 8;
	memcpy(req.payload, "kshutdwn", 8);
	return ioctl(fd, WAY_IOC_AUDIT_EMIT, &req) ? -1 : 0;
}

/*
 * Keeps one record waiting for the anchor: the next is appended once the anchor covers the
 * last. Polls every 20 us; a record the limit refuses is tried again 100 ms later.
 */
static void appender(int fd, struct shared *sh)
{
	struct way_audit_emit req;
	struct way_audit_status st;
	uint64_t last = 0;

	pin(1);
	while (!atomic_load(&sh->stop)) {
		if (last && (way_status(fd, &st) || st.anchored_seq < last)) {
			pause_us(20);
			continue;
		}
		memset(&req, 0, sizeof(req));
		req.len = 8;
		memcpy(req.payload, "kshutdwn", 8);
		if (ioctl(fd, WAY_IOC_AUDIT_EMIT, &req)) {
			atomic_fetch_add(&sh->refused, 1);
			pause_us(100000);
			continue;
		}
		last = req.seq;
		atomic_fetch_add(&sh->emitted, 1);
	}
	_exit(0);
}

/*
 * A producer under a uid of its own: it lacks the right to append, so each request is
 * refused, and the module records each refusal its limit admits for that uid.
 */
static void producer(int fd, int cpu, unsigned int uid)
{
	pin(cpu);
	if (setresgid(uid, uid, uid) || setresuid(uid, uid, uid))
		_exit(1);
	for (;;)
		emit(fd);
}

static int start_producers(int fd)
{
	unsigned int n = 0;
	int cpu, i;

	for (cpu = 1; cpu <= 3; cpu++) {
		for (i = 0; i < PRODUCERS_PER_CPU; i++) {
			pid_t pid = fork();

			if (pid == 0)
				producer(fd, cpu, PRODUCER_UID + n);
			if (pid < 0) {
				bad("fork: %s", strerror(errno));
				return -1;
			}
			n++;
		}
	}
	return n;
}

static int wait_anchored(int fd, int seconds)
{
	struct way_audit_status st;
	long end = now_us() + seconds * 1000000L;

	while (now_us() < end) {
		if (!way_status(fd, &st) && st.anchor == WAY_AUDIT_ANCHORED &&
		    st.anchored_seq)
			return 0;
		pause_us(10000);
	}
	return -1;
}

static int anchor_case(const char *what, const char *mode, pid_t tpm)
{
	struct way_audit_status st, st1;
	struct shared *sh;
	uint64_t count0;
	long t0;
	pid_t pid;
	int fd;

	fd = open("/dev/way", O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		bad("/dev/way: %s", strerror(errno));
		return 1;
	}
	/* The module finds a TPM that came up after boot at the next record. */
	if (emit(fd))
		bad("the first record: %s", strerror(errno));
	if (wait_anchored(fd, 20)) {
		way_status(fd, &st);
		bad("the chain is not anchored: anchor=%u error=%d", st.anchor, st.anchor_error);
		return 1;
	}

	if (!strcmp(what, "anchor-flood") || !strcmp(what, "anchor-stop")) {
		int n;

		pin(0);
		way_status(fd, &st);
		t0 = now_us();
		n = start_producers(fd);
		if (n < 0)
			return 1;
		pause_us(300000);
		way_status(fd, &st1);
		if (st1.head_seq < st.head_seq + 2000 || st1.anchor_count < st.anchor_count + 10)
			bad("the producers do not keep the worker busy: %llu records and %llu anchors "
			    "in %ld us", (unsigned long long)(st1.head_seq - st.head_seq),
			    (unsigned long long)(st1.anchor_count - st.anchor_count), now_us() - t0);
		else
			say("WAY-KSHUTDOWN ok producers: %d under uids of their own, %llu records "
			    "and %llu anchors in %ld us", n,
			    (unsigned long long)(st1.head_seq - st.head_seq),
			    (unsigned long long)(st1.anchor_count - st.anchor_count), now_us() - t0);
		if (failed)
			return 1;
		going_down(what, mode);
		open_console();
		if (tpm && kill(tpm, SIGSTOP))
			bad("stop %d: %s", (int)tpm, strerror(errno));
		go_down(mode);
		return 1;
	}

	/* The limit gives 100 records at once and 10 a second: start with a full allowance. */
	pause_us(11000000);
	sh = mmap(NULL, sizeof(*sh), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (sh == MAP_FAILED) {
		bad("mmap: %s", strerror(errno));
		return 1;
	}
	memset(sh, 0, sizeof(*sh));
	way_status(fd, &st);
	count0 = st.anchor_count;
	t0 = now_us();
	pid = fork();
	if (pid == 0)
		appender(fd, sh);
	if (pid < 0) {
		bad("fork: %s", strerror(errno));
		return 1;
	}
	pin(0);
	/* Ten anchors made back to back: the worker is busy, and stays so for about 90 more. */
	while (!way_status(fd, &st) && st.anchor_count < count0 + 10) {
		if (now_us() - t0 > 5000000L) {
			bad("ten anchors took more than 5 s: %llu made, %lu emitted, %lu refused",
			    (unsigned long long)(st.anchor_count - count0),
			    atomic_load(&sh->emitted), atomic_load(&sh->refused));
			return 1;
		}
		pause_us(50);
	}
	if (st.anchor != WAY_AUDIT_ANCHORED) {
		bad("the anchor failed while the TPM was there: error=%d", st.anchor_error);
		return 1;
	}
	say("WAY-KSHUTDOWN ok appender: 10 anchors in %ld us, %lu emitted, %lu refused",
	    now_us() - t0, atomic_load(&sh->emitted), atomic_load(&sh->refused));
	if (!tpm) {
		going_down(what, mode);
		open_console();
		go_down(mode);
		return 1;
	}
	going_down(what, mode);
	open_console();

	/* The control: the TPM goes away while the run goes on. */
	if (kill(tpm, SIGKILL))
		bad("kill %d: %s", (int)tpm, strerror(errno));
	t0 = now_us();
	while (!kernel_log(0, MODULE_WARNING) && now_us() - t0 < 5000000L)
		pause_us(10000);
	way_status(fd, &st);
	if (kernel_log(0, MODULE_WARNING) && st.anchor == WAY_AUDIT_ANCHOR_FAILING)
		say("WAY-KSHUTDOWN ok control: the module warned (anchor=%u error=%d)",
		    st.anchor, st.anchor_error);
	else
		bad("control: no warning of the module after the TPM went away (anchor=%u error=%d)",
		    st.anchor, st.anchor_error);
	go_down(mode);
	return 1;
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	if (argc == 3 && (!strcmp(argv[1], "net") || !strcmp(argv[1], "net-toggle")))
		return net_case(argv[1], argv[2]);
	if (argc == 3 && (!strcmp(argv[1], "anchor") || !strcmp(argv[1], "anchor-flood")))
		return anchor_case(argv[1], argv[2], 0);
	if (argc == 3 && (!strcmp(argv[1], "anchor-kill") || !strcmp(argv[1], "anchor-stop")) &&
	    atoi(argv[2]) > 1)
		return anchor_case(argv[1], "poweroff", atoi(argv[2]));
	dprintf(2, "usage: kshutdown net|net-toggle|anchor|anchor-flood <poweroff|reboot> | "
		"anchor-kill|anchor-stop <pid>\n");
	return 2;
}
