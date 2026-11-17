/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Attacks on the per-user agent audit pool and the account table
 * (security/way/audit_limit.c, waves 9 and 10).
 *
 * One unprivileged uid mints hundreds of agents whose refused events keep a
 * pending count in the account table. Questions judged, from outside:
 *
 *  1. how many records per second one uid can put on the chain, GAP
 *     statements included. RT2-AU-1 measured ~245/s here, one gap per agent
 *     each second; since the fix the pool pays for the gaps that name its
 *     agents and states the rest as one count of its own, so the uid stays
 *     within the bound way-audit.md gives (22 a second for its agents);
 *  2. whether the account table stays full, and what a second, innocent user
 *     then pays (the shared account);
 *  3. that the chain itself still verifies while this happens.
 *
 * The SHA-256 here is a compact implementation written for this battery; it
 * is only used to re-check the chain the same way the audit unit's verifier
 * does.
 */
#include <endian.h>
#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <linux/bpf.h>

#include "rt2_common.h"

#define ATTACK_UID 1700
#define ATTACK_GID 1700
#define VICTIM_UID 1701
#define VICTIM_GID 1701
/* Leave headroom below the table (256 accounts): the minter's own account,
 * the pool and a few spare windows. */
#define AGENTS 248
/* What way-audit.md bounds one user's agents to each second, once their
 * pool's burst is spent: 10 records, a gap before each of them, one gap
 * naming an agent for free and one naming the pool. */
#define AGENTS_PER_SEC 22
/* How long the agents hammer after the herd was minted. */
#define FLOOD_MS 20000

/* ---------- SHA-256 (compact, for the chain re-check) ---------- */

struct rt2_sha {
	uint32_t h[8];
	uint64_t bits;
	uint8_t block[64];
	unsigned used;
};

static const uint32_t rt2_k[64] = {
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
	0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
	0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
	0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
	0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
	0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
	0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
	0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
	0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

#define ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void rt2_sha_compress(struct rt2_sha *s, const uint8_t *p)
{
	uint32_t w[64], a, b, c, d, e, f, g, h;
	unsigned i;

	for (i = 0; i < 16; i++)
		w[i] = ((uint32_t)p[i * 4] << 24) | ((uint32_t)p[i * 4 + 1] << 16) |
		       ((uint32_t)p[i * 4 + 2] << 8) | (uint32_t)p[i * 4 + 3];
	for (; i < 64; i++) {
		uint32_t s0 = ROTR(w[i - 15], 7) ^ ROTR(w[i - 15], 18) ^ (w[i - 15] >> 3);
		uint32_t s1 = ROTR(w[i - 2], 17) ^ ROTR(w[i - 2], 19) ^ (w[i - 2] >> 10);

		w[i] = w[i - 16] + s0 + w[i - 7] + s1;
	}
	a = s->h[0]; b = s->h[1]; c = s->h[2]; d = s->h[3];
	e = s->h[4]; f = s->h[5]; g = s->h[6]; h = s->h[7];
	for (i = 0; i < 64; i++) {
		uint32_t S1 = ROTR(e, 6) ^ ROTR(e, 11) ^ ROTR(e, 25);
		uint32_t ch = (e & f) ^ (~e & g);
		uint32_t t1 = h + S1 + ch + rt2_k[i] + w[i];
		uint32_t S0 = ROTR(a, 2) ^ ROTR(a, 13) ^ ROTR(a, 22);
		uint32_t mj = (a & b) ^ (a & c) ^ (b & c);
		uint32_t t2 = S0 + mj;

		h = g; g = f; f = e; e = d + t1;
		d = c; c = b; b = a; a = t1 + t2;
	}
	s->h[0] += a; s->h[1] += b; s->h[2] += c; s->h[3] += d;
	s->h[4] += e; s->h[5] += f; s->h[6] += g; s->h[7] += h;
}

static void rt2_sha_init(struct rt2_sha *s)
{
	static const uint32_t init[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372,
					  0xa54ff53a, 0x510e527f, 0x9b05688c,
					  0x1f83d9ab, 0x5be0cd19 };

	memcpy(s->h, init, sizeof init);
	s->bits = 0;
	s->used = 0;
}

static void rt2_sha_update(struct rt2_sha *s, const uint8_t *p, size_t n)
{
	uint64_t bits = s->bits + (uint64_t)n * 8;

	while (n) {
		unsigned take = 64 - s->used;

		if (take > n)
			take = n;
		memcpy(s->block + s->used, p, take);
		s->used += take;
		p += take;
		n -= take;
		if (s->used == 64) {
			rt2_sha_compress(s, s->block);
			s->used = 0;
		}
	}
	s->bits = bits;
}

static void rt2_sha_final(struct rt2_sha *s, uint8_t out[32])
{
	uint64_t bits = s->bits;
	uint8_t pad = 0x80;

	rt2_sha_update(s, &pad, 1);
	pad = 0;
	while (s->used != 56)
		rt2_sha_update(s, &pad, 1);
	s->bits = bits;
	for (int i = 0; i < 8; i++) {
		uint8_t b = (uint8_t)(bits >> (56 - 8 * i));

		rt2_sha_update(s, &b, 1);
	}
	for (int i = 0; i < 8; i++) {
		out[i * 4] = (uint8_t)(s->h[i] >> 24);
		out[i * 4 + 1] = (uint8_t)(s->h[i] >> 16);
		out[i * 4 + 2] = (uint8_t)(s->h[i] >> 8);
		out[i * 4 + 3] = (uint8_t)s->h[i];
	}
	s->bits = bits;
}

static void rt2_sha2(const uint8_t *d1, size_t n1, const uint8_t *d2,
		     size_t n2, uint8_t out[32])
{
	struct rt2_sha s;

	rt2_sha_init(&s);
	rt2_sha_update(&s, d1, n1);
	rt2_sha_update(&s, d2, n2);
	rt2_sha_final(&s, out);
}

/* ---------- the agents ---------- */

/* What the herd says of itself. Each agent writes its own slot of @refused;
 * the rest are counters every process adds to. */
struct herd {
	_Atomic uint64_t deadline; /* UINT64_MAX until the flood is timed */
	atomic_int fork_failed, minted, mint_budget, mint_failed;
	atomic_int bpf_allowed, bpf_other;
	atomic_int bpf_other_errno;
	_Atomic uint32_t refused[AGENTS]; /* bpf calls refused EPERM, per agent */
};

static struct herd *herd;

/* One minted agent of the attacking uid: everything it has is refused by the
 * module, and each refusal is an audit event. It counts the refusals it was
 * given; an agent that was given none emitted nothing and says so by its
 * exit status. */
static int agent_main(int index)
{
	union bpf_attr attr;
	int odd = 0;

	memset(&attr, 0, sizeof(attr));
	attr.map_type = BPF_MAP_TYPE_HASH;
	attr.key_size = 4;
	attr.value_size = 4;
	attr.max_entries = 1;
	while (rt2_ms() < atomic_load(&herd->deadline)) {
		long r;

		errno = 0;
		r = syscall(__NR_bpf, BPF_MAP_CREATE, &attr, sizeof(attr));
		if (r >= 0) {
			close((int)r);
			atomic_fetch_add(&herd->bpf_allowed, 1);
			odd = 1;
		} else if (errno == EPERM) {
			atomic_fetch_add(&herd->refused[index], 1);
		} else {
			atomic_store(&herd->bpf_other_errno, errno);
			atomic_fetch_add(&herd->bpf_other, 1);
			odd = 1;
		}
		rt2_sleep_ms(30);
	}
	if (odd)
		return 113;
	return atomic_load(&herd->refused[index]) ? 0 : 114;
}

/* The minting controller: one uid forking AGENTS agents; every mint is
 * charged to its one unminted account. Every agent is collected by its pid
 * and its status: the herd is the number that minted and was refused. */
static int controller_main(void)
{
	static pid_t pids[AGENTS];
	int whole = 0, short_of = 0;

	for (int i = 0; i < AGENTS; i++) {
		pids[i] = fork();
		if (pids[i] < 0) {
			atomic_fetch_add(&herd->fork_failed, 1);
			continue;
		}
		if (!pids[i]) {
			alarm(300);
			if (rt2_mint_wait(WAY_RIGHTS_ALL & ~WAY_RIGHT_MINT,
					  240000)) {
				if (errno == EAGAIN) {
					/* the minter's budget ran out */
					atomic_fetch_add(&herd->mint_budget, 1);
					_exit(111);
				}
				atomic_fetch_add(&herd->mint_failed, 1);
				_exit(110);
			}
			atomic_fetch_add(&herd->minted, 1);
			_exit(agent_main(i));
		}
	}
	for (int i = 0; i < AGENTS; i++) {
		int status = 0;

		if (pids[i] < 0) {
			short_of++;
		} else if (waitpid(pids[i], &status, 0) != pids[i]) {
			rt2_bad(__FILE_NAME__, __LINE__, "wait for agent %d: %s", i,
				strerror(errno));
			short_of++;
		} else if (WIFEXITED(status) && !WEXITSTATUS(status)) {
			whole++;
		} else {
			/* One line for the first few; the count says the rest. */
			if (short_of < 3)
				rt2_bad(__FILE_NAME__, __LINE__,
					"agent %d ended with status 0x%x (exit 110 mint failed, 111 the minter's budget ran out, 113 a bpf call was not refused EPERM, 114 no bpf call was refused)",
					i, status);
			short_of++;
		}
	}
	if (short_of)
		rt2_bad(__FILE_NAME__, __LINE__,
			"the herd was short: %d of %d agents minted and were refused to the end (%d forks failed, %d mints ran out of budget, %d mints failed otherwise)",
			whole, AGENTS, atomic_load(&herd->fork_failed),
			atomic_load(&herd->mint_budget), atomic_load(&herd->mint_failed));
	else
		rt2_ok("the controller collected %d agents, each minted and refused to the end",
		       whole);
	return short_of ? 1 : 0;
}

/* The innocent user: one consent ISSUE (a record must be admitted for the
 * ticket to exist). The counts live in shared memory. */
static int victim_issue_main(void *arg)
{
	struct {
		int attempts, eagain, ok;
	} *r = arg;
	int fd = open(RT2_CONSENT_DEV, O_RDWR);
	uint32_t ticket = 0;

	if (fd < 0)
		rt2_die(__FILE_NAME__, __LINE__, "victim open consent");
	for (int i = 0; i < r->attempts; i++) {
		struct way_consent_issue issue;

		memset(&issue, 0, sizeof(issue));
		memcpy(issue.request.verb, "rt2.poolprobe", 13);
		issue.request.risk = 1;
		issue.request.nargs = 1;
		issue.request.args[0].len = 4;
		memcpy(issue.request.args[0].text, "none", 4);
		issue.ttl_ms = 5000;
		errno = 0;
		if (ioctl(fd, WAY_CONSENT_IOC_ISSUE, &issue) == 0) {
			ticket = issue.ticket;
			r->ok++;
			break;
		}
		if (errno == EAGAIN)
			r->eagain++;
		else
			rt2_bad(__FILE_NAME__, __LINE__,
				"victim issue: %s", strerror(errno));
		rt2_sleep_ms(250);
	}
	if (ticket) {
		struct way_consent_ref ref;
		int tries = 0;

		memset(&ref, 0, sizeof(ref));
		ref.ticket = ticket;
		/* Under the flood even a withdrawal can be throttled; the
		 * ticket dies at its deadline anyway. */
		while (ioctl(fd, WAY_CONSENT_IOC_WITHDRAW, &ref) < 0 &&
		       errno == EAGAIN && tries++ < 20)
			rt2_sleep_ms(100);
	}
	close(fd);
	return 0;
}

struct issue_probe { int attempts, eagain, ok; };

/* Re-check the visible chain while it churns: every pair of consecutive
 * records we managed to read must chain, and the first one must chain from
 * the predecessor the kernel reported for it. */
static void chain_recheck(int wayfd)
{
	struct way_audit_status st;
	struct way_audit_entry *entries;
	int n, room;
	uint64_t first;
	int bad = 0;

	if (rt2_audit_status(wayfd, &st))
		rt2_die(__FILE_NAME__, __LINE__, "status for recheck");
	room = 4200;
	entries = malloc(sizeof(*entries) * (size_t)room);
	if (!entries)
		rt2_die(__FILE_NAME__, __LINE__, "malloc recheck");
	n = rt2_audit_read(wayfd, 0, st.head_seq, entries, room);
	if (n <= 0) {
		rt2_bad(__FILE_NAME__, __LINE__, "chain recheck read %d", n);
		free(entries);
		return;
	}
	first = le64toh(entries[0].rec.seq);
	for (int i = 1; i < n; i++) {
		uint8_t want[32];
		struct way_audit_record *rec = &entries[i].rec;

		if (le64toh(rec->seq) != first + (uint64_t)i) {
			bad = 1;
			break;
		}
		rt2_sha2(entries[i - 1].hash, 32, (const uint8_t *)rec,
			 sizeof(*rec), want);
		if (memcmp(want, entries[i].hash, 32)) {
			bad = 1;
			break;
		}
	}
	if (!bad && first == st.oldest_seq) {
		/* The whole ring as one piece: check the first record too. */
		uint8_t want[32];

		rt2_sha2(st.oldest_prev_hash, 32, (const uint8_t *)&entries[0].rec,
			 sizeof(entries[0].rec), want);
		if (memcmp(want, entries[0].hash, 32))
			bad = 1;
	}
	if (bad)
		rt2_bad(__FILE_NAME__, __LINE__, "chain recheck failed at %d records",
			n);
	else
		rt2_ok("chain recheck held over %d visible records (first seq %llu)",
		       n, (unsigned long long)first);
	free(entries);
}

/* ---------- the group ---------- */

int rt2_pool_group(void)
{
	int wayfd = rt2_way_fd();
	struct way_audit_status mid, after;
	struct issue_probe *probe;
	uint64_t window_ms, window_calls = 0;
	static uint32_t refused_before[AGENTS];
	int minted, active = 0, whole_herd;
	pid_t controller;

	if (wayfd < 0) {
		rt2_bad(__FILE_NAME__, __LINE__, "open %s: %s", RT2_WAY_DEV,
			strerror(errno));
		return 1;
	}
	if (getuid() != 0 || rt2_audit_status(wayfd, &mid)) {
		rt2_bad(__FILE_NAME__, __LINE__,
			"the pool group must run as root with audit read");
		close(wayfd);
		return 1;
	}
	probe = mmap(NULL, sizeof(*probe), PROT_READ | PROT_WRITE,
		     MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	herd = mmap(NULL, sizeof(*herd), PROT_READ | PROT_WRITE,
		    MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (probe == MAP_FAILED || herd == MAP_FAILED)
		rt2_die(__FILE_NAME__, __LINE__, "mmap");
	memset(herd, 0, sizeof(*herd));

	/* Control: the innocent user's first issue goes through at once. */
	probe->attempts = 8;
	probe->eagain = 0;
	probe->ok = 0;
	if (rt2_run_as(VICTIM_UID, VICTIM_GID, victim_issue_main, probe)) {
		rt2_bad(__FILE_NAME__, __LINE__, "control victim run");
		close(wayfd);
		return 1;
	}
	if (!probe->ok) {
		/* Issuing must work before anything is said about what a
		 * flood does to it. */
		rt2_bad(__FILE_NAME__, __LINE__,
			"control: no issue of the innocent user succeeded (eagain=%d of %d)",
			probe->eagain, probe->attempts);
		close(wayfd);
		return 1;
	}
	rt2_ok("control issue ok=%d eagain=%d", probe->ok, probe->eagain);

	/* The flood. Mints are charged to the attacker's one account: 100 at
	 * once, then 10 a second, so the herd takes a few seconds to gather. */
	atomic_store(&herd->deadline, UINT64_MAX);
	controller = fork();
	if (controller < 0) {
		rt2_bad(__FILE_NAME__, __LINE__, "fork of the controller: %s",
			strerror(errno));
		close(wayfd);
		return 1;
	}
	if (!controller) {
		alarm(300);
		if (setgroups(0, NULL) || setresgid(ATTACK_GID, ATTACK_GID, ATTACK_GID) ||
		    setresuid(ATTACK_UID, ATTACK_UID, ATTACK_UID))
			_exit(108);
		_exit(controller_main());
	}
	rt2_note("waiting for the herd (%d agents)", AGENTS);
	/* As long as before (32 s), and longer while mints are still coming:
	 * the budget gives the last of 248 after about fifteen seconds. */
	{
		uint64_t began = rt2_ms();

		while (rt2_ms() - began < 32000 ||
		       (atomic_load(&herd->minted) < AGENTS &&
			rt2_ms() - began < 120000))
			rt2_sleep_ms(100);
	}
	minted = atomic_load(&herd->minted);
	atomic_store(&herd->deadline, rt2_ms() + FLOOD_MS);
	rt2_sleep_ms(2500);
	for (int i = 0; i < AGENTS; i++)
		refused_before[i] = atomic_load(&herd->refused[i]);
	if (rt2_audit_status(wayfd, &mid))
		rt2_die(__FILE_NAME__, __LINE__, "status mid");
	window_ms = rt2_ms();
	rt2_sleep_ms(8000);
	if (rt2_audit_status(wayfd, &after))
		rt2_die(__FILE_NAME__, __LINE__, "status after");
	window_ms = rt2_ms() - window_ms;
	/* The herd of the window: the agents that were refused a call of
	 * their own inside it. */
	for (int i = 0; i < AGENTS; i++) {
		uint32_t now = atomic_load(&herd->refused[i]);

		active += now != refused_before[i];
		window_calls += now - refused_before[i];
	}
	whole_herd = minted == AGENTS && active == AGENTS;
	if (!whole_herd)
		rt2_bad(__FILE_NAME__, __LINE__,
			"the herd was short in the window: %d of %d agents minted, %d were refused a bpf call inside it (%d forks failed, %d mints out of budget, %d mints failed, %d bpf calls allowed, %d answered otherwise, errno %d)",
			minted, AGENTS, active, atomic_load(&herd->fork_failed),
			atomic_load(&herd->mint_budget), atomic_load(&herd->mint_failed),
			atomic_load(&herd->bpf_allowed), atomic_load(&herd->bpf_other),
			atomic_load(&herd->bpf_other_errno));
	else
		rt2_ok("the herd was whole: %d agents minted and each was refused a bpf call inside the window (%llu refused calls in it)",
		       active, (unsigned long long)window_calls);

	/* The innocent user during the flood. */
	probe->attempts = 30;
	probe->eagain = 0;
	probe->ok = 0;
	if (rt2_run_as(VICTIM_UID, VICTIM_GID, victim_issue_main, probe))
		rt2_bad(__FILE_NAME__, __LINE__, "flood victim run");

	/* What the window put on the chain, and how much of it the attacking
	 * uid caused. */
	{
		struct way_audit_entry *entries;
		int room = (int)(after.head_seq - mid.head_seq);
		int n = 0, gaps = 0, refused = 0, mints = 0, mine = 0;
		int pool_gaps = 0;
		double secs = window_ms / 1000.0;

		if (room > 0) {
			entries = malloc(sizeof(*entries) * (size_t)room);
			if (!entries)
				rt2_die(__FILE_NAME__, __LINE__, "malloc window");
			n = rt2_audit_read(wayfd, mid.head_seq + 1,
					   after.head_seq, entries, room);
			for (int i = 0; i < n; i++) {
				const struct way_audit_record *r = &entries[i].rec;
				uint32_t kind = le32toh(r->kind);

				if (le32toh(r->subject.acts_for) == ATTACK_UID)
					mine++;
				if (kind == WAY_AUDIT_GAP) {
					gaps++;
					if (!r->subject.id &&
					    le32toh(r->subject.acts_for) == ATTACK_UID &&
					    (le32toh(r->subject.flags) & WAY_PRINCIPAL_AGENT))
						pool_gaps++;
				} else if (kind == WAY_AUDIT_REFUSE_BPF) {
					refused++;
				} else if (kind == WAY_AUDIT_MINT) {
					mints++;
				}
			}
			free(entries);
		}
		rt2_note("window %.1fs records=%d attacker=%d gap=%d pool_gap=%d bpf=%d mint=%d rate=%.1f/s",
		       secs, n, mine, gaps, pool_gaps, refused, mints,
		       secs > 0 ? mine / secs : 0.0);
		/* RT2-AU-1, now a regression: one second of slack for the
		 * worker's rounds at the window's edges. */
		if (mine > (int)((secs + 1) * AGENTS_PER_SEC))
			rt2_bad(__FILE_NAME__, __LINE__,
				"RT2-AU-1: one unprivileged uid put %d records (%d GAP) on the chain in %.1f s, over the documented %d a second",
				mine, gaps, secs, AGENTS_PER_SEC);
		else if (n != room)
			rt2_bad(__FILE_NAME__, __LINE__,
				"the window's records could not all be read (%d of %d): what the uid put on the chain is not known",
				n, room);
		else if (!whole_herd)
			rt2_bad(__FILE_NAME__, __LINE__,
				"RT2-AU-1 not judged: %d records of the uid in %.1f s, from a herd of %d and not %d",
				mine, secs, active, AGENTS);
		else if (!refused)
			rt2_bad(__FILE_NAME__, __LINE__,
				"RT2-AU-1 not judged: no refused bpf call of the herd is on the chain in the window");
		else
			rt2_ok("RT2-AU-1 one uid's %d agents stayed within %d records a second (%.1f/s, %d of them refusals of their bpf calls)",
			       AGENTS, AGENTS_PER_SEC, secs > 0 ? mine / secs : 0.0,
			       refused);
		/* The counts the pool could not pay to name are still stated,
		 * in the pool's name. */
		if (pool_gaps)
			rt2_ok("RT2-AU-1 the pool stated what it could not name (%d gaps)",
			       pool_gaps);
		else
			rt2_bad(__FILE_NAME__, __LINE__,
				"RT2-AU-1: no GAP named the attacking uid's pool in the window");
	}

	/* What did the flood cost the innocent user? */
	rt2_note("flood issue ok=%d eagain=%d", probe->ok, probe->eagain);
	if (probe->eagain >= 8)
		rt2_open("RT2-AU-2",
			 "an innocent user's consent issue was refused EAGAIN %d of %d times while one other uid's live agents filled the audit account table",
			 probe->eagain, probe->attempts);
	else if (!probe->ok)
		rt2_bad(__FILE_NAME__, __LINE__,
			"no issue of the innocent user succeeded during the flood, and fewer than 8 were refused EAGAIN (%d of %d)",
			probe->eagain, probe->attempts);
	else
		rt2_ok("the innocent user's issue went through during the flood (after %d refused EAGAIN)",
		       probe->eagain);

	/* The chain still verifies after the flood. */
	chain_recheck(wayfd);

	/* Quiet down, then the innocent user recovers. The controller's
	 * status is the herd's: it is 0 only when every agent minted and was
	 * refused to the flood's end. */
	{
		int status = 0;

		if (waitpid(controller, &status, 0) != controller)
			rt2_bad(__FILE_NAME__, __LINE__, "wait for the minting controller: %s",
				strerror(errno));
		else if (!WIFEXITED(status) || WEXITSTATUS(status))
			rt2_bad(__FILE_NAME__, __LINE__,
				"the minting controller ended with status 0x%x", status);
	}
	rt2_sleep_ms(11000);
	/* Nothing was dropped without a trace: every count is stated once
	 * the agents are gone (the worker's rounds are about a second). */
	{
		struct way_audit_status quiet;
		int tries = 0, read;

		/* A status that cannot be read says nothing: rt2_audit_status
		 * leaves zeros behind, which would read as "all stated". */
		while (!(read = rt2_audit_status(wayfd, &quiet)) &&
		       quiet.dropped_unstated && tries++ < 50)
			rt2_sleep_ms(100);
		if (read)
			rt2_bad(__FILE_NAME__, __LINE__,
				"audit status after the flood: %s; whether every dropped event was stated is not known",
				strerror(errno));
		else if (quiet.dropped_unstated)
			rt2_bad(__FILE_NAME__, __LINE__,
				"%llu dropped events never stated after the flood",
				(unsigned long long)quiet.dropped_unstated);
		else
			rt2_ok("every dropped event stated (%llu since boot)",
			       (unsigned long long)quiet.dropped);
	}
	probe->attempts = 6;
	probe->eagain = 0;
	probe->ok = 0;
	if (rt2_run_as(VICTIM_UID, VICTIM_GID, victim_issue_main, probe))
		rt2_bad(__FILE_NAME__, __LINE__, "recovery victim run");
	else if (!probe->ok)
		rt2_bad(__FILE_NAME__, __LINE__,
			"the innocent user did not recover: no issue succeeded once the herd was gone and quiet (eagain=%d of %d)",
			probe->eagain, probe->attempts);
	else
		rt2_ok("recovery issue ok=%d eagain=%d", probe->ok, probe->eagain);

	close(wayfd);
	return rt2_failed ? 1 : 0;
}
