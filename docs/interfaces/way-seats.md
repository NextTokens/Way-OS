# Two local users on one seat

`way-seats` extends the installed test image's one-seat supervisor. First boot
can create a second local account, with a separate password and private prompt
phrase. A guest administrator can later run `way-firstboot --add-user NAME` as
root inside the guest. The image itself keeps root login locked; the first-boot
path is the tested path. Names are bounded to 32 lowercase ASCII letters,
digits, `_` and `-`, beginning with a letter. Both users log in through GDM,
and GNOME's Switch User menu keeps the other desktop session alive.

## Consent routing

`image/guest/session` watches the active seat0 logind session and nominates one
`way-session` presenter at a time. It announces that login account's numeric
uid to the existing W1 plane. It revokes the nomination on a greeter switch or
logout, and retains it while the dedicated VT 8 card kiosk owns the seat. The
plane already matches the requester's kernel-authenticated uid to the active
session uid, and its `NEXT` and answer paths require the nominated prompt's
pidfd. An inactive account's request receives a bounded refusal; a session
switch withdraws its waiting ticket. The card presenter additionally checks
the active return session before it starts, acknowledges paint or answers.
The kernel consent device, token and one-use redemption rules are unchanged.

The root-owned `/etc/way-prompt/indicators/UID` files hold separate phrases,
mode 0640 and group `way-prompt`. The trusted helper selects the active login
uid's phrase into `/run/way-prompt/indicator` before either kiosk starts; a
missing phrase prevents a card. A greeter with no local user gets a generic
trusted no-card screen without disclosing either phrase. The legacy single
user prompt fixture still uses `/etc/way-prompt/indicator` when no indicator
directory exists. The prompt account, distribution root, logind, PID 1 and QEMU
controller remain trusted as described in [way-prompt.md](way-prompt.md).

## Agents and automation

`way-launch agent --uid UID` drops to the trusted account uid and requester gid
before minting the agent principal. The principal's `acts_for`, Linux uid,
plane session uid and the owner of the graphical session now agree. The uid
argument is accepted only from root; untrusted users cannot select another
owner. The existing Landlock, cgroup and Way rights limits remain in force.
A fixed systemd template and polkit rule let each account start only its own
reviewed restart request. The old unit name remains an alias for the first
account so the installed-image walk keeps its exact command. A user's shell
cannot start another user's template. The Ask Bar is already a GNOME extension
in each user's own session, and the broker authenticates its caller over the
kernel-backed socket peer identity.

The W1 plane's waiting and issue rate accounts, the gate's per-uid admission,
and the kernel ticket issue rate are keyed by the requester's initial-namespace
uid. The installed `way-loop` watches **system** PSI, audit and service events,
so its event socket, single worker and root-owned runbook/rate directory remain
system-wide. Its shipped triggers are explicitly bound to the first image
account through `WAY_AGENTIC_OWNER`; its runbook child drops to that account
before issuing a ticket. A system event never silently adopts whichever user
is active. The second account can make its own interactive agent request and
Ask Bar request; per-account automation configuration and multiple concurrent
seats remain future work. The gate, plane and audit collector are system
services because they mediate and record both accounts, not personal agents.

## Outside evidence

`sh tests/way-seats/run.sh` installs the image on a blank virtual disk and
interacts through first-boot serial input, GDM clicks, QMP hardware keys,
screenshots and ordinary account commands. It checks two simultaneous seat0
sessions, switching out and back through the greeter, a labelled answer in the
second Ask Bar, an inactive first account's denied request, a refused attempt
to start the second account's unit, inability to open the consent device or
prompt socket, each account's distinct trusted phrase, SAK on a pending card,
one approved second-account restart and a TPM-verified audit chain. The test
leaves logs and screenshots but removes its installed virtual disk.

The passing run used Linux 7.3.4-way+ from the existing image build and the
normal image kernel configuration; no kernel source or branch was changed.
The existing desktop, prompt, SAK, agentic host/guest/image and standalone
image walks were rerun serially. One desktop attempt with a development kernel
booted with failed distribution units; the image-kernel rerun passed. The
ordinary serial owner cannot power off while the second account is logged in
without the separate logind multiple-session authorization, so this test ends
its disposable guest through QMP after judging all behavior.
