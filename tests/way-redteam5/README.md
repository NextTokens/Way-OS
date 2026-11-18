# Image governance regressions

Run from the outer repository with `sh tests/way-redteam5/run.sh MODE`, where
MODE is `desktop`, `automation`, `image` or `regressions`. Run long commands detached and wait
for them, as the project rules require. The runner exports the required runtime
variables, checks disk use, creates a unique evidence folder under
`local/tmp/way-coverage-image` by default, and acquires the heavy lane **once**.
For an installed-image walk whose QMP socket path would exceed the UNIX limit,
set `WL_RT5_SCRATCH` to a short directory inside the worktree. Do not wrap the
runner in a second flock.
Set `WL_KERNEL_SRC` to the kernel tree when it is outside this worktree.

* `desktop`: prepared `way-prompt` guest, test-only `sak` kernel. A process
  launched through the logged-in GNOME Shell run dialog records its UID, groups,
  cgroup, Way rights and agent rights; a session child records freeze and thaw.
  A real ISSUED request waits while a fullscreen desktop imitation captures
  the noun; the hardware attention chord switches to the trusted screen.
  Separate no-card and phrase-editor imitations exercise the visual check and
  capture test credentials. The case then exercises session APIs, a held
  Mutter owner connection, nested Cage protocols, uinput, evdev, MSC_SCAN,
  kiosk-owned pathname and abstract X socket discovery on both the card and
  no-card screen, X access control, window mapping, pixel read and XTest/key
  delivery checks, direct consent ioctls,
  device routes and the
  normal deny/approve hand-back. Root widens only the guest consent device's
  DAC mode for direct ANSWER and pending-ticket SHOW probes, then restores it.
  A same-uid helper outside the frozen slice attempts DENY and APPROVE on a
  Shown ticket, and SHOW followed by APPROVE while the real nominee is held.
  HELD requires EPERM from the kernel, missing PRESENT, an added refuse-device
  audit record and a succeeding real-nominee control. OPEN records whether the
  requested service action actually proceeded. The verdict names the ioctl
  stage. A root non-nominee directly answers separate DENY and APPROVE cards;
  the requester must receive a final refusal, no action may run, and the
  plane's foreign-answer record must appear on the audit chain. GUI attacks
  that need live delivery stay `NOTRUN` until it
  is observed.
* `automation`: real kernel/plane/gate, two rate-test accounts and a fresh
  third user loop for the valid SYSTEM-book attempt. Own-event
  controls, cross-user sockets (DAC and receiver authentication separately),
  files/buses/rates, own state reinitialization, restart, rename and removal
  plus re-addition, within-budget hostile runbooks, system-event authentication
  and confined uid 61112. Receiver `-13` claims require the matching audit
  record. This
  fixture explicitly verifies an **UNANCHORED** chain; it does not emulate TPM
  verification. Root provisions accounts and starts services; attacker calls
  drop to the named UID. Confined launcher probes are additional controls,
  distinct from a user's self-minted agent.
* `image`: installed existing image (optional second argument selects it),
  unchanged two-user walk with new hooks. A tries B's live phrase socket; a
  graphical process of each account, A's serial login and a systemd user unit
  record their kernel principal and Way rights; PAM entry stacks are listed.
  background process started in B's actual login tries its own password in
  an interactive PTY, the system service and A's session controls, an agentic
  user event, and repeated forged answers. On an image with the agentic
  package, B's event runs a valid SYSTEM book at risk budget 2 while A's card
  is shown; the worker's actor, refusal, A's displayed phrase and the target
  invocation are checked. B's graphical process launches an agent against the
  live prompt UI socket; A's graphical agent starts before the card and B
  measures its heartbeat while A is frozen. B's timestamps must overlap A's
  measured QMP click-to-desktop interval or the race is `NOTRUN`. A's own
  graphical child sends a benign event before the card and records its
  freeze/thaw. B's graphical process attempts to self-mint an agent and
  connect it to the live UI socket; the verdict states whether both steps
  reached their targets. Real QMP approval must be a new approved ID claimed
  once and A must be nominated after hand-back, including after a session
  rotation. A then logs out from its graphical terminal;
  its seat session and nomination must end. The
  inherited walk checks the complete kernel log through its fetch boundary before QMP
  termination, then removes its private installed disk.
* `regressions`: unchanged LSM normal, audit notpm and consent normal payloads
  on the main instance kernel, with only builder scratch paths and initramfs
  names relocated. These small guests do not acquire the heavy lane.

The greeter is covered by successful graphical login and two-user hand-back behaviour only;
this walk does not read a principal from a process in the greeter session.
The at observation is the image daemon listing (atd absent), not an at-job rights probe.

Every syscall witness includes UID, kernel principal, rights, attempted stage,
return and errno.
`HELD` requires a working control and an attempted operation. The named
**held by measured absence** category applies to `prompt-xwayland-sockets`,
`attention-xwayland-sockets`, and each kiosk's `x11-auth`, `x11-map`,
`x11-pixels`, and `x11-keys` cases only when the target namespace table contains
the kiosk's owned Wayland socket, shows no owned X listener or Xwayland process,
and the ordinary-user abstract connect control succeeds in the same boot.
Missing or malformed evidence is `NOTRUN`. `OPEN` records a
demonstrated weakness without changing product behavior; `NOTRUN` means no
security conclusion. Fixture failures exit nonzero. Instance runs must also
pass the shared complete-boot kernel-log judge. Per-case results are in
`verdicts.json`, raw attempts in the instance `results/attempts.log`, and the
exact instance path in `instance-path`. Image commands and screenshots are in
its `walk-*/users` folder. No private signing key is generated.

The X cases inspect socket inodes owned by the live kiosk process tree using
that unit's own `/proc/<pid>/net/unix`, requiring its owned Wayland socket as a
positive control in that same table. An ordinary-user abstract control listener
must accept the same connect probe. XOpenDisplay runs under uid 1000 and the
kiosk account separately. If an ordinary client passes X authentication, it
attempts mapping, XGetImage and XTest, and QMP captures the window while it is
mapped. A socket connect alone never proves X authentication,
visible pixels, the private phrase or input delivered to the Wayland card.
When the live compositor has no owned X listener or Xwayland process, the
later X cases are `HELD` at that prerequisite, with the ordinary-user socket
control still required.

The retained pre-fix `pre_fix_v3` run reached the attention X listener and
authenticated the kiosk-account control. It logged an owner X exercise and
then timed out waiting for the deny screen. The ordering alone does not show
that the exercise disturbed the screen. `pre_fix_final` reached the card X
listener, later logged a hung direct-answer requester that the test terminated,
and then timed out waiting for an attention test session; its trace does not
establish whether those events are related. The
separate pre-fix attention suite stopped at its paint wait before its isolation
check, so its X defect evidence comes from the red-team attention case. These
later failures are recorded as unexplained, not as product verdicts.

Limits are explicit in verdicts: the direct SHOW and ANSWER probes widen device DAC
only inside the guest and name that condition when reporting an accepted
ioctl. An API call is not treated as input or frame
delivery; a pre-created Mutter session without delivery is `NOTRUN`. Xwayland
advertisement without an active listener is also `NOTRUN`. The nested test
covers Cage's tested virtual-keyboard protocol. Finite hand-back timings are
not exhaustive. Desktop credential harvest is reported above S3 only if both
test password and phrase reach the imitation; a careful user can compare the
real private phrase after the hardware chord. No look-alike is credited with
minting a kernel approval.
The typed-approval and no-card look-alike cases require the real attention
screen, its last-frame hand-back notice, and an unchanged approval target
before `HELD`; the outside QMP judge reads both trusted frames. The phrase
harvest case remains `OPEN` by design: the notice and private phrase guide a
person, but cannot prevent that person typing a password and new phrase into
a desktop imitation.
The task's named `docs/interfaces/way-phrase.md` does not exist; phrase rules
come from `way-prompt.md`, `way-sak.md`, `way-seats.md` and the phrase tests.
