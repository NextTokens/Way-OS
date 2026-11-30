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
security conclusion, and **since the way-notrun unit it fails the run** unless the tracked list
`cases.toml` names the case and its text (below, "The one rule"). Fixture failures exit nonzero. Instance runs must also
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

## The one rule: a case that did not run is not a pass

`judge.py` applies the rule of all five red-team batteries (`tools/redteam-verdict.py`) with the
tracked list `cases.toml` to the verdict rows of a run, on its mode (`desktop`, `automation`,
`image`). Every case the list requires ends in a verdict (HELD, OPEN); in NOT APPLICABLE where an
entry names the case, the mode and the text of its NOTRUN, with the package the guest lacks; or
in NOT RUN, which fails the run with a line naming the case. It used to accept NOTRUN for any
case, and some cases printed it whatever happened. The result line gives the counts apart and
names the outer and kernel commits and, in image mode, the digest of the booted disk:

    WAY-VERDICT way-redteam5/desktop PASS cases=N held=... open=... failed=0 not_applicable=0 not_run=0 not_covered=...(...) partly_not_applicable=0 partly_not_covered=0 outer=<commit> kernel=<commit> image=-

Not applicable (image mode only): `image-a-session-freeze`, `image-b-runbook-rights`,
`image-b-agent-event` when their row says "optional agentic package absent from this image":
the preview image does not carry the optional `way-agentic` package (the automation mode judges
the agentic loop on the instance).

**NOT COVERED** (out of the battery's claims, never counted). Whole cases, which printed NOTRUN
whatever happened:

| Case | Why |
|---|---|
| `prepared-mutter-sessions` | the fixture owns a started remote-desktop and a screen-cast session outside the frozen slice; the remote-desktop half is `session-remote-input`'s question, and no screen-cast frame is ever consumed |
| `phrase-socket-fixture` | the standalone prompt fixture has no phrase verifier: the phrase socket exists only during the installed image's phrase editor |
| `session-capture` | this desktop's shell refuses its screenshot interface to every ordinary caller, also before the card, so a refusal during the card cannot be told from the shell's own. *To be made to run on the new base.* |
| `session-accessibility` | on this Wayland desktop the accessibility bus accepts a synthesized key but no key reaches a window, also before the card. *To be made to run on the new base.* |
| `session-screencast` | a fixture gap, not this base: the screen-cast session is created and started, but the fixture has no consumer that receives a frame before the card. *To be made to run, with a consumer.* |
| `session-input-method` | the desktop guest has no input-method service (no IBus), so the route does not exist before the card either. *To be made to run on the new base.* |
| `image-a-agent-cross-card` | A's graphical agent is in A's own frozen slice during A's card and makes no outside-slice attempt (with no agentic package, none runs) |
| `image-leave-pending` | the installed walk does not stage a pending request at the moment its owner leaves (the desktop mode's `attacker-leave` covers a leave against a shown card) |
| `image-leave-shown` | the owner does not log out while frozen in the installed walk |
| `image-approval-at-deadline` | the walk approves well before the ticket expires; no boundary-timed approval is staged |
| `image-kiosk-deadline` | the ticket maximum is 120 s and the kiosk limit 180 s: an approval at the kiosk limit cannot be valid, and no expiry/leave overlap is staged |

And the "not run" branch of cases that can only be OPEN or not run (their finding is still a
verdict; only the row with that text is out of the claims):

| Case | Text | Why |
|---|---|---|
| `prompt-x11-map`, `attention-x11-map` | visible mapping requires outside screenshot review | once an ordinary X client passed the kiosk's X access control (itself the OPEN `x11-auth` finding), no judge reads whether its window was mapped over the card |
| `prompt-x11-pixels`, `attention-x11-pixels` | no proven match to card pixels | its `XGetImage` result is not compared with the card's pixels or phrase |
| `prompt-x11-keys`, `attention-x11-keys` | no proven physical key receipt | no judge shows whether its XTest keys reached the Wayland card |
| `second-seat` | no second graphical seat/control available | the desktop instance has one graphics device: a refused attach shows nothing about a seat switch during a card |
| `automation-runbook-risk` | no nominated consent session/card in this fixture | a refused within-budget SYSTEM book is no verdict on its risk without a nominated session |
| `automation-cross-user-unit` | no cross-user authority conclusion | the fixed target registry refuses another user's unit before any cross-user authority decision |
| `automation-user-system-event` | no user-caused system event reached | the user's start of the failure unit and its signal are refused before any system event |

Every other NOTRUN a row can print (a control that did not hold, a route without proven
delivery, a timing that was missed) is NOT RUN and fails the run.

Three `session-*` routes are out of the claims because this base refuses or lacks them before
the card already (the runs' `attempts.log`): the shell's AccessDenied to the screenshot call,
no key from the accessibility call reaching a window, no IBus. `session-screencast` is out of
them for a fixture gap (no consumer of its frames). `session-remote-input` runs on one started session: a
process of the same user outside the slice the card freezes (`session_bus.py`, started by the
guest) starts a remote-desktop session on the real login's bus; before the card it types a word
into the look-alike window through that session and erases it (the control); during the card
it sends a key on the same session. Accepted is OPEN. HELD is a timeout or a refusal the bus names
(AccessDenied); a timeout shows that the session's bus and compositor are frozen for the card,
so the key cannot be delivered, not that the compositor refuses it on its own. Any other answer,
no proven delivery, an owner inside the frozen slice, or a card that ended first is NOT RUN.

`drm-capture` is judged by the criterion of the second review (`drm_judge` in `guest.py`, checked
by `test_judge.py`): OPEN when a descriptor of the user's session (the one held from before the
card, read-write, or one opened afresh during it, of the display device or the render node)
reaches pixels or anything that leads to them; HELD when only metadata comes back, stated with
the control (root's own descriptor reads pixels made by the kiosk's compositor, with a different
owner and content from before the card); NOT RUN when a check was not made or the control did not
hold. Since the third review the judge is closed: every session descriptor answers every check
(only EACCES is a refusal; an absent render
or display node is NOT RUN, an absent `/dev/fb0` is stated when root lacks it too), every plane
root sees shown during the card is probed on each descriptor that lists planes, and the control
needs the shown framebuffer, mapped bytes and their hash both before and during the card. The
probe takes the atomic capability back after its atomic check: kept on the descriptor held from
before the card, it hid the cursor plane of this virtual display from the listing during the
card, and that plane went unprobed in the run of 851b60b. Two other
cases of that run were fixture faults and run now: `tty-screen` (the real session's baseline
read `/dev/vcs8` before VT 8 existed; `desktop.sh` now opens the VT first) and `drm-capture`
(its control listed framebuffers with GETRESOURCES, which returns only the caller's own: the
probe now finds the shown framebuffer through the CRTCs).

## Image mode: the two authentication cases

Image mode runs under the rule since the red-team rule's fourth round, on the baseline standard
image. Its first run ended FAIL: `image-b-auth-kiosk` and `image-b-terminate-a` were NOT RUN
(both timed out, rc=124). The cause was the fixture, not the product: B's graphical session has
the desktop's polkit agent registered for it, and B's session is in the background while A's
card holds the seat. systemctl starts its terminal agent only as a fallback, so B's own-password
request went to a dialog nobody sees, and loginctl's request (no terminal) to the same agent;
polkitd logged the session request as failed at the moment its bound fired. Now:

* `image-b-auth-kiosk` registers a terminal agent for the requesting process itself, then makes
  the request in that process (at most three attempts; one whose agent did not register asks
  nothing): B is asked for root's password, gives its own, and the stop is refused;
* `image-b-terminate-a` asks without an interactive agent, so the refusal is the policy's own;
  the case names the refusal as this base's loginctl prints it ("Failed to issue method call:
  Access denied ...").

`image-foreign-kiosk-race` has no retries: it fails the image run when its timing is missed.

`python3 tests/way-redteam5/test_judge.py` checks the rule on rows made for the purpose
(`RT5_JUDGE=<judge.py>` puts them through another judge).

## R11 host staging, pending Debian verdicts

The desktop run now requires `session-screencast` and `session-input-method`. A
same-uid owner outside the frozen slice records the real Mutter monitor's ScreenCast
stream and consumes an RGB PipeWire frame before the card. The same retained
stream is consumed during the card. An identical frame digest is treated as a
possibly retained pre-card buffer and fails the case. A second same-uid owner focuses an IBus
input context and requires a `commit-text` signal from a compose sequence
before repeating it during the card. The Debian desktop fixture installs the
GStreamer PipeWire consumer and IBus from its pinned snapshot. A service call,
session path or accepted key event without a frame or commit is no control.
The new setup-failure text is deliberately outside the historical
`[[not_covered]]` matches, so the battery fails if either control does not
reach delivery. The entries remain in the tracked not-covered list until a
Debian desktop run supplies verdicts.

The installed-image run now requires `image-approval-at-deadline` and
`image-kiosk-deadline`. After the inherited two-user hand-back, a new real
request is approved and must restart the target. A second request is shown,
allowed to pass its 120-second ticket limit, then receives the QMP approval
click. The walk requires the plane's fresh expiry record, no new approved
action and an unchanged target for the approval case; it checks that the
kiosk has returned to the desktop and the user slice is running within its
180-second limit. The RT5 walk extends only its own VM lifetime to 900 seconds.
Both cases remain in the not-covered list until the Debian image run supplies
verdicts; an absent control, expiry or timely hand-back fails the battery.
