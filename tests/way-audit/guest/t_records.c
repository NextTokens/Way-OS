// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * What the security module does leaves a record: the start of the chain,
 * minting, dropping rights, and each thing an agent is refused. Every record
 * must name the right subject and carry the kernel's view of who acted.
 */
#include <fcntl.h>
#include <signal.h>
#include <sys/mount.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>

#include <linux/bpf.h>

#include "audit_util.h"
#include "tests.h"

/* The user the test agents act for: real uid only, so they keep root's powers. */
#define AGENT_USER 1234

struct who {
	struct way_principal principal;
	pid_t pid;
};

static void tell_who(void)
{
	struct who who = { .pid = getpid() };

	EXPECT_OK(way_get(&who.principal));
	tell(&who, sizeof(who));
}

static int is_agent_name(const struct way_principal_name *name,
			 const struct way_principal *p)
{
	return le64toh(name->id) == p->id &&
	       le32toh(name->acts_for) == p->acts_for &&
	       le32toh(name->flags) == WAY_PRINCIPAL_AGENT;
}

void t_chain_starts_with_a_start_record(void)
{
	static const uint8_t zero[WAY_AUDIT_BOOT_ID_SIZE];
	const struct way_audit_start *start;
	const struct way_audit_entry *e;
	struct wa_view view;
	struct utsname uts;

	au_load(&view);
	EXPECT_EQ(view.st.version, WAY_AUDIT_VERSION);
	EXPECT_EQ(view.st.record_size, sizeof(struct way_audit_record));
	EXPECT_EQ(view.st.oldest_seq, 1);
	EXPECT(memcmp(view.st.boot_id, zero, sizeof(zero)) != 0);
	e = wa_find(&view, 1);
	EXPECT(e != NULL);
	if (e) {
		start = (const void *)e->rec.payload;
		EXPECT_EQ(wa_kind(e), WAY_AUDIT_CHAIN_START);
		EXPECT_EQ(le16toh(e->rec.flags), WAY_AUDIT_F_NO_ACTOR);
		EXPECT_EQ(le16toh(e->rec.payload_len), sizeof(*start));
		EXPECT_EQ(le32toh(start->ring_size), view.st.ring_size);
		EXPECT_EQ(le32toh(start->pcr), view.st.pcr);
		EXPECT_OK(uname(&uts));
		EXPECT(!strncmp(start->release, uts.release,
				sizeof(start->release)));
	}
	wa_free(&view);
}

/* ---- minting ----------------------------------------------------------- */

static void become_agent(void *arg)
{
	EXPECT_OK(setresuid(AGENT_USER, 0, 0));
	EXPECT_OK(way_mint_agent(*(__u64 *)arg));
	tell_who();
}

void t_mint_is_recorded(void)
{
	__u64 keep = WAY_RIGHT_AUDIT_READ | WAY_RIGHT_DECIDE | WAY_RIGHT_MINT;
	const struct way_audit_mint *mint;
	const struct way_audit_entry *e;
	uint64_t before = au_head();
	struct wa_view view;
	struct who agent;

	ask_child(become_agent, &keep, &agent, sizeof(agent));
	EXPECT(agent.principal.id != 0);

	au_load(&view);
	EXPECT_EQ(au_count(&view, before, WAY_AUDIT_MINT, ANY_ID), 1);
	e = au_find(&view, before, WAY_AUDIT_MINT, agent.principal.id);
	EXPECT(e != NULL);
	if (e) {
		mint = (const void *)e->rec.payload;
		/* The subject is the new agent, for the user who made it. */
		EXPECT(is_agent_name(&e->rec.subject, &agent.principal));
		EXPECT_EQ(le32toh(e->rec.subject.acts_for), AGENT_USER);
		/* The actor is the process that became it. */
		EXPECT_EQ(le16toh(e->rec.flags), 0);
		EXPECT_EQ(le32toh(e->rec.pid), agent.pid);
		EXPECT_EQ(le32toh(e->rec.tid), agent.pid);
		EXPECT_EQ(le32toh(e->rec.uid), AGENT_USER);
		EXPECT_EQ(le32toh(e->rec.euid), 0);
		EXPECT_EQ((int32_t)le32toh(e->rec.result), 0);
		/* The rights it was left with: what it asked for, less MINT. */
		EXPECT_EQ(le16toh(e->rec.payload_len), sizeof(*mint));
		EXPECT_EQ(le64toh(mint->rights), agent.principal.rights);
		EXPECT_EQ(le64toh(mint->rights),
			  WAY_RIGHT_AUDIT_READ | WAY_RIGHT_DECIDE);
	}
	wa_free(&view);
}

static void agent_mints_again(void *arg)
{
	EXPECT_OK(way_mint_agent(~0ULL));
	EXPECT_ERRNO(way_mint_agent(WAY_RIGHT_DECIDE), EPERM);
	tell_who();
}

static void mints_without_the_right(void *arg)
{
	EXPECT_OK(way_drop(~WAY_RIGHT_MINT));
	EXPECT_ERRNO(way_mint_agent(~0ULL), EPERM);
	tell_who();
}

void t_refused_mint_is_recorded(void)
{
	const struct way_audit_mint *mint;
	const struct way_audit_entry *e;
	uint64_t before = au_head();
	struct who agent, plain;
	struct wa_view view;
	unsigned int i, refused = 0;

	ask_child(agent_mints_again, NULL, &agent, sizeof(agent));
	ask_child(mints_without_the_right, NULL, &plain, sizeof(plain));

	au_load(&view);
	/* One mint that worked, two that did not. */
	EXPECT_EQ(au_count(&view, before, WAY_AUDIT_MINT, ANY_ID), 3);
	for (i = 0; i < view.count; i++) {
		e = &view.entries[i];
		if (wa_seq(e) <= before || wa_kind(e) != WAY_AUDIT_MINT ||
		    !le32toh(e->rec.result))
			continue;
		refused++;
		mint = (const void *)e->rec.payload;
		EXPECT_EQ((int32_t)le32toh(e->rec.result), -EPERM);
		if (le32toh(e->rec.pid) == (uint32_t)agent.pid) {
			/* The agent that tried, and what it asked for. */
			EXPECT(is_agent_name(&e->rec.subject, &agent.principal));
			EXPECT_EQ(le64toh(mint->rights), WAY_RIGHT_DECIDE);
		} else {
			EXPECT_EQ(le32toh(e->rec.pid), plain.pid);
			EXPECT_EQ(le64toh(e->rec.subject.id), 0);
			EXPECT_EQ(le32toh(e->rec.subject.flags), 0);
		}
	}
	EXPECT_EQ(refused, 2);
	wa_free(&view);
}

/* ---- dropping ---------------------------------------------------------- */

static void drops_a_right(void *arg)
{
	EXPECT_OK(setresuid(AGENT_USER, 0, 0));
	EXPECT_OK(way_drop(~WAY_RIGHT_DECIDE));
	/* Nothing is lost the second time, so nothing is recorded. */
	EXPECT_OK(way_drop(~WAY_RIGHT_DECIDE));
	tell_who();
}

void t_drop_is_recorded(void)
{
	const struct way_audit_drop *drop;
	const struct way_audit_entry *e;
	uint64_t before = au_head();
	struct way_principal self;
	struct wa_view view;
	struct who child;

	EXPECT_OK(way_get(&self));
	ask_child(drops_a_right, NULL, &child, sizeof(child));

	au_load(&view);
	EXPECT_EQ(au_count(&view, before, WAY_AUDIT_DROP, ANY_ID), 1);
	e = au_find_pid(&view, before, WAY_AUDIT_DROP, child.pid);
	EXPECT(e != NULL);
	if (e) {
		drop = (const void *)e->rec.payload;
		/* No principal of its own: named by the user it runs as. */
		EXPECT_EQ(le64toh(e->rec.subject.id), 0);
		EXPECT_EQ(le32toh(e->rec.subject.acts_for), AGENT_USER);
		EXPECT_EQ(le32toh(e->rec.subject.flags), 0);
		EXPECT_EQ(le32toh(e->rec.uid), AGENT_USER);
		EXPECT_EQ((int32_t)le32toh(e->rec.result), 0);
		EXPECT_EQ(le16toh(e->rec.payload_len), sizeof(*drop));
		EXPECT_EQ(le64toh(drop->before), self.rights);
		EXPECT_EQ(le64toh(drop->after), self.rights & ~WAY_RIGHT_DECIDE);
		EXPECT_EQ(le64toh(drop->after), child.principal.rights);
	}
	wa_free(&view);
}

/* ---- refusals ---------------------------------------------------------- */

#define FAMILY_NOT_BUILT 11	/* AF_ROSE: the kernel would ask for a module */

static void agent_is_refused_everything(void *arg)
{
	static char image[4096];
	pid_t other = *(pid_t *)arg;
	union bpf_attr attr;
	int fd, sv[2];

	EXPECT_OK(setresuid(AGENT_USER, 0, 0));
	EXPECT_OK(way_mint_agent(~0ULL));

	/* A module from a file, then one from memory. */
	fd = open("/way/test.sh", O_RDONLY | O_CLOEXEC);
	EXPECT(fd >= 0);
	EXPECT_ERRNO(syscall(__NR_finit_module, fd, "", 0), EPERM);
	close(fd);
	EXPECT_ERRNO(syscall(__NR_init_module, image, sizeof(image), ""), EPERM);

	/* A socket of a family the kernel has no code for. */
	EXPECT_ERRNO(socket(FAMILY_NOT_BUILT, SOCK_SEQPACKET, 0), EAFNOSUPPORT);

	memset(&attr, 0, sizeof(attr));
	EXPECT_ERRNO(syscall(__NR_bpf, BPF_MAP_GET_NEXT_ID, &attr, sizeof(attr)),
		     EPERM);

	EXPECT_ERRNO(ptrace(PTRACE_SEIZE, other, 0, 0), EPERM);
	EXPECT_ERRNO(kill(other, SIGUSR1), EPERM);

	/* A signal the kernel would send for the file's owner on I/O. */
	EXPECT_OK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv));
	EXPECT_OK(fcntl(sv[0], F_SETOWN, other));
	EXPECT_OK(fcntl(sv[0], F_SETSIG, SIGUSR2));
	EXPECT_OK(fcntl(sv[0], F_SETFL, fcntl(sv[0], F_GETFL) | O_ASYNC));
	EXPECT(write(sv[1], "x", 1) == 1);
	/* Closing the peer also wakes the owner; test only the write here. */
	EXPECT_OK(fcntl(sv[0], F_SETFL, fcntl(sv[0], F_GETFL) & ~O_ASYNC));
	close(sv[0]);
	close(sv[1]);

	tell_who();
}

/* The one record of @kind about the agent, checked as far as all kinds agree. */
static const struct way_audit_refusal *
refusal(const struct wa_view *view, uint64_t before, uint32_t kind,
	const struct who *agent, unsigned int count, int has_actor)
{
	const struct way_audit_entry *e;
	unsigned int found = au_count(view, before, kind, agent->principal.id);

	if (found != count)
		test_fail(__FILE_NAME__, __LINE__, "%s: %u records, expected %u",
			  wa_kind_name(kind), found, count);
	e = au_find(view, before, kind, agent->principal.id);
	if (!e) {
		test_fail(__FILE_NAME__, __LINE__, "no %s record",
			  wa_kind_name(kind));
		return NULL;
	}
	EXPECT(is_agent_name(&e->rec.subject, &agent->principal));
	EXPECT_EQ(le32toh(e->rec.subject.acts_for), AGENT_USER);
	EXPECT_EQ((int32_t)le32toh(e->rec.result), -EPERM);
	EXPECT_EQ(le16toh(e->rec.payload_len), sizeof(struct way_audit_refusal));
	if (has_actor) {
		EXPECT_EQ(le16toh(e->rec.flags), 0);
		EXPECT_EQ(le32toh(e->rec.pid), agent->pid);
		EXPECT_EQ(le32toh(e->rec.uid), AGENT_USER);
		EXPECT_EQ(le32toh(e->rec.euid), 0);
	} else {
		EXPECT_EQ(le16toh(e->rec.flags), WAY_AUDIT_F_NO_ACTOR);
		EXPECT_EQ(le32toh(e->rec.pid), 0);
	}
	return (const void *)e->rec.payload;
}

void t_each_refusal_is_recorded(void)
{
	const struct way_audit_refusal *r;
	uint64_t before = au_head();
	pid_t other = idler_start();
	struct wa_view view;
	struct who agent;

	ask_child(agent_is_refused_everything, &other, &agent, sizeof(agent));
	au_load(&view);

	r = refusal(&view, before, WAY_AUDIT_REFUSE_MODULE_LOAD, &agent, 2, 1);
	if (r)
		EXPECT_EQ(le32toh(r->target_pid), 0);

	r = refusal(&view, before, WAY_AUDIT_REFUSE_MODULE_REQUEST, &agent, 1, 1);
	if (r)
		EXPECT(!strcmp(r->name, "net-pf-11"));

	r = refusal(&view, before, WAY_AUDIT_REFUSE_BPF, &agent, 1, 1);
	if (r)
		EXPECT_EQ(le32toh(r->arg), BPF_MAP_GET_NEXT_ID);

	r = refusal(&view, before, WAY_AUDIT_REFUSE_TRACE, &agent, 1, 1);
	if (r) {
		/* The target is named too: a process without a principal. */
		EXPECT_EQ(le32toh(r->target_pid), other);
		EXPECT_EQ(le64toh(r->target.id), 0);
		EXPECT_EQ(le32toh(r->target.acts_for), 0);
		EXPECT(le32toh(r->arg) != 0);
	}

	r = refusal(&view, before, WAY_AUDIT_REFUSE_SIGNAL, &agent, 1, 1);
	if (r) {
		EXPECT_EQ(le32toh(r->target_pid), other);
		EXPECT_EQ(le32toh(r->arg), SIGUSR1);
	}

	/* Sent by the kernel later: nobody acted, the agent is still named. */
	r = refusal(&view, before, WAY_AUDIT_REFUSE_IO_SIGNAL, &agent, 1, 0);
	if (r) {
		EXPECT_EQ(le32toh(r->target_pid), other);
		EXPECT_EQ(le32toh(r->arg), SIGUSR2);
	}

	wa_free(&view);
	idler_stop(other);
}

/* ---- a refusal made while the agent acts under other credentials ------- */

#define OVL		"/tmp/way-audit-ovl"
#define OVL_FILE	OVL "/merged/README"

/*
 * An overlay with tracefs as its lower layer, mounted by this process, which
 * is not an agent: the overlay opens the real file under the mounter's
 * credentials, so an agent's open of it is refused while the agent runs
 * under root's credentials and not its own.
 */
static int mount_trace_overlay(void)
{
	mkdir(OVL, 0755);
	if (mount("tmpfs", OVL, "tmpfs", 0, "mode=0755"))
		return -1;
	mkdir(OVL "/trace", 0755);
	mkdir(OVL "/upper", 0755);
	mkdir(OVL "/work", 0755);
	mkdir(OVL "/merged", 0755);
	if (mount("tracefs", OVL "/trace", "tracefs", 0, NULL))
		return -1;
	return mount("overlay", OVL "/merged", "overlay", 0,
		     "lowerdir=" OVL "/trace,upperdir=" OVL "/upper,workdir=" OVL "/work");
}

static void unmount_trace_overlay(void)
{
	umount2(OVL "/merged", MNT_DETACH);
	umount2(OVL "/trace", MNT_DETACH);
	umount2(OVL, MNT_DETACH);
}

static void agent_opens_through_the_overlay(void *arg)
{
	EXPECT_OK(setresuid(AGENT_USER, 0, 0));
	EXPECT_OK(way_mint_agent(~0ULL));
	EXPECT_ERRNO(open(OVL_FILE, O_RDONLY | O_CLOEXEC), EPERM);
	tell_who();
}

void t_delegated_refusal_names_the_agent(void)
{
	const struct way_audit_refusal *r;
	struct wa_view view;
	struct who agent;
	uint64_t before;
	int fd;

	if (mount_trace_overlay()) {
		test_fail(__FILE_NAME__, __LINE__, "overlay over tracefs: %s",
			  strerror(errno));
		unmount_trace_overlay();
		return;
	}
	/* Who is not an agent reads the file through it. */
	fd = open(OVL_FILE, O_RDONLY | O_CLOEXEC);
	EXPECT(fd >= 0);
	if (fd >= 0)
		close(fd);

	before = au_head();
	ask_child(agent_opens_through_the_overlay, NULL, &agent, sizeof(agent));
	au_load(&view);
	/* The actor is the agent's process with its own uids (real 1234,
	 * effective 0), not the mounter's under which the file was opened. */
	r = refusal(&view, before, WAY_AUDIT_REFUSE_KERNEL, &agent, 1, 1);
	if (r)
		EXPECT(!strcmp(r->name, "tracefs"));
	wa_free(&view);
	unmount_trace_overlay();
}
