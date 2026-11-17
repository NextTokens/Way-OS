# Two local users on one seat

`way-seats` extends the installed test image's one-seat supervisor. First boot
can create a second local account with a separate initial password. A guest administrator can later run `way-firstboot --add-user NAME` as
root inside the guest. The image itself keeps root login locked; the first-boot
path is the tested path. Invalid or occupied names are re-prompted, and a
failed second-account setup removes the newly created partial account. Names
are bounded to 32 lowercase ASCII letters,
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
switch withdraws its waiting ticket. A switch is taken from a fresh reading of
the seat, made after both kiosks are seen stopped; a reading taken while a
kiosk still held the seat never ends a session (see
[way-image.md](way-image.md)). The root helper freezes the requester's
slice before its final seat recheck and kiosk activation, and checks that the
frozen desktop still matches the requester before paint or answer. A switch
already queued in logind that completes before the final check is refused.
If logind does not confirm a kiosk handoff before the start deadline, the
helper thaws and reactivates the configured desktop only while that kiosk
still owns the seat and the desktop's identity remains valid. It leaves a
greeter takeover in place.
There is no atomic handoff with logind: a privileged GDM or logind transition
after that check remains in the trusted seat-management boundary.
The kernel consent device, token and one-use redemption rules are unchanged.
The kernel has since learnt to share its one shown-card slot between users by
turns ([way-consent.md](way-consent.md)); the two accounts' cards still reach
it through the one plane, one at a time for the active account, so neither
account's card is ever taken down for the other's on this image.

The operator chooses an added account's initial password. `chage -d 0` forces
its holder to change that password at first GDM login. No phrase is chosen by
the operator: each account holder presses Ctrl+Alt+F10 and enters a phrase on
the trusted VT 8 screen that they opened themselves, after changing the expired
password. The same screen permits rotation only after PAM
authenticates the holder's current password. The root-owned
`/etc/way-prompt/indicators/UID` files hold separate phrases, mode 0640 and
group `way-prompt`; the directory is root-only. The trusted helper selects the
active login uid's phrase into `/run/way-prompt/indicator`. A missing phrase
denies cards and displays “No phrase set. Do not approve.” on the attention
screen because there is no holder-chosen indicator to distinguish a genuine
card from a look-alike. An unreadable file is shown as unavailable. A greeter
with no local user stays generic. The legacy single-user
prompt fixture still uses `/etc/way-prompt/indicator` when no indicator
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
system-wide. Its runbook child becomes a minted, Landlock-confined system agent
with uid 61112, distinct from the generic interactive agent uid 61111. Landlock
also scopes signals, and the worker verifies that reading world-readable
`/etc/passwd` is refused by its file rules. The image reserves uid and gid
61112 as `way-system-agent` in sysusers. This startup self-probe depends on
`/etc` remaining outside the agent's Landlock read allow list; adding it would
make the worker fail startup until the probe moves to another denied canary.
System trigger requests are labelled
as system work in audit;
they do not borrow either login account's authority or card. An action that
needs consent fails closed until an active account explicitly requests the
reviewed action through its own agent; the resulting card identifies that
account's request. The second account can make its own interactive agent request and
Ask Bar request. Each local account can also start its own `way-user-loop@ACCOUNT`
service, edit only its private trigger and runbook directory, and receive a
worker minted under its own uid and primary gid. The account's rate file is
separate and durable; a worker's card follows the kernel `acts_for` uid and
the currently nominated session. A user failure event cannot enter another
account's loop. System PSI is shared as a signal but reserved against each
user's own rate state; native refusal bursts use the audit subject uid.
System service failures and aggregate system refusals stay with `way-loop`.
Multiple concurrent seats remain future work. The gate, plane and audit
collector are system services because they mediate and record both accounts,
not personal agents. See [way-agentic.md](way-agentic.md) for paths and limits.

## Outside evidence

`sh tests/way-seats/run.sh` installs the image on a blank virtual disk and
interacts through first-boot serial input, GDM clicks, QMP hardware keys,
screenshots and ordinary account commands. It checks two simultaneous seat0
sessions, switching out and back through the greeter, a labelled answer in the
second Ask Bar, an inactive first account's denied request, a refused attempt
to start the second account's unit with no instance created and a successful
start by its owner, inability to open the consent device or prompt socket from
the other account's still-running session while a card is pending, each account's
distinct trusted phrase set through SAK, the added account's forced GDM password
change, SAK on a pending card,
one approved second-account restart and a TPM-verified audit chain. The test
leaves logs and screenshots but removes its installed virtual disk.
The outside walk records both answer services' state after the first account's
session and before the second account asks. If that answer is absent, it keeps a
screenshot with the transport errno, both services' full boot journals, service
status and restart counters, kernel OOM entries and the shared socket directory.
The answer transport's bounded startup wait and host regression are specified in
[way-ask.md](way-ask.md).

`sh tests/way-seats/admin-run.sh` exercises the root-only post-setup add-user
command in a disposable guest, including an invalid name and a forced failure
after `useradd` to verify account cleanup, forced password expiry and absence
of an operator-set phrase. Its deterministic
session model checks nomination withdrawal on a switch, the secure-attention
hold, refusal when the greeter wins kiosk startup or the freeze race, a
same-uid wrong-desktop check refusal, and the distinct
greeter/missing-phrase markers. `sh tests/way-seats/system-run.sh` nominates a
different uid in a guest and checks that the sandboxed `way-loop.service`
admits a system trigger, mints uid 61112 as an agent, fails a world-readable
file read outside Landlock, cannot show that user's card or restart the target,
and is
recorded on the TPM-verified chain. The modelled switch is not a second
physical-seat race walk; the image walk covers actual greeter switching.
The system test's `step 2 refused (3)` reports the runbook command's process
exit status 3: `wayagent-cli` returns it for any non-successful consent or gate
reply. The accompanying reply status identifies the specific refusal; the
system trigger has no eligible login session and receives consent unavailable
(`-13`).

The walk uses Linux 7.3.4-way+ and the normal image kernel configuration;
no kernel source or branch is changed. The ordinary serial owner cannot power
off while the second account is logged in
without the separate logind multiple-session authorization, so this test ends
its disposable guest through QMP after judging all behavior.
