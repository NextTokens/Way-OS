# First use of the Debian 13 VM preview

This is the path for a tester with a signed, test-key preview bundle and a
supported [Debian 13 KVM host](preview-vm.md#debian-13-host-prerequisites). The
preview is replaceable and its keys are for testing. Start with the
[VM recipe](preview-vm.md) (which runs from a writable checkout by default, or
from a read-only checkout using `WAY_PREVIEW_REPO` and `WAY_PREVIEW_WORKDIR`):
compare the published download-key fingerprint,
verify `MANIFEST.sig` and every asset, confirm the tampered-copy check fails,
install the verified image onto a fresh 12 GiB virtual disk, and boot that disk
with the verified enrolled OVMF variables and software TPM. Keep the original
download unchanged for [recovery](preview-recovery.md). For a packet with
source assets, [verify the matching source bundle](preview-signing.md#verify-the-matching-source-bundle)
against the packaged disk.

Use the [WayOS VM alpha testing checklist](preview-checklist.md) to record what
you see during setup, consent decisions, audit checks and the return boot.

## First boot and login

The VM's display shows the first-boot setup screen before login. Keyboard focus
starts in the first `wayuser` password field. Use the keyboard (**Tab** moves to
the next field, **Shift+Tab** back, and **Space** activates the focused button)
or the VM pointer to choose and repeat a password for `wayuser` (12–128 printable
ASCII characters, excluding spaces and colons). Explicitly choose **Yes** or
**No** for "Enable AI questions when a provider is configured?", "Enable
agent automation?", and "Add a second local user now?". None of these choices has a
default: each **Yes**/**No** pair starts unselected, and choosing a toggle button
shades it gray. If you add a user, choose an unused name of 1–32 characters. Start
with a lowercase letter and use lowercase letters, digits, underscores or
hyphens. Enter the second user's password twice using the same password rules.
That user will choose a new password at first GDM login.

Select **Finish setup**. Submitting clears the password fields. If the setup
service refuses an answer, correct it and re-enter all the passwords, including
their confirmations. Once setup succeeds, wait for the screen to close and log
in to GDM as `wayuser` with the password you chose. No credentials ship in the
image. The choices are stored in `/etc/way/setup`.

At QEMU's default 640×480 GTK window size, the password fields and the first
question appear above the fold while the second and third **Yes**/**No**
questions (and the optional second-user fields, when shown) sit below the fold
inside the vertically scrollable area above the pinned **Finish setup** footer
and status line. Pressing **Tab** or **Shift+Tab** scrolls each focused control
into view automatically without horizontal scrolling; you can also use the
vertical scrollbar. The keyboard focus outline on the **Yes**/**No** toggle
buttons can be subtle at 640×480, especially until a row scrolls into view;
confirm that each question has a gray-shaded **Yes** or **No** button selected
before pressing **Finish setup**. If any question is still unanswered, **Finish
setup** keeps the screen open and reports `Answer each question with Yes or No.
There is no default.` in the footer without submitting. The QEMU terminal also
asks the same questions over the serial console while the setup screen is open.
If a control is still out of view or hard to reach, or the screen cannot start,
use the terminal and answer `yes` or `no` at each choice. Setup uses the first
complete, valid set of answers from either place. During setup, **Ctrl+Alt+F10**
on the VM's virtio keyboard returns to the setup screen.
If setup is interrupted, login and the Way services remain gated; recovery
removes only accounts that this setup made and can identify, or refuses
startup. See [First boot refused](preview-recovery.md#first-boot-refused).
On the test-signed Secure Boot preview, a reader used the virtio keyboard
to enable AI questions and agent automation, skip the second account, and log
in at GDM as `wayuser`.
On the unsigned standard BIOS engineering disk (`a1d404fe`), an offline VM
check also enabled the optional second local account on the setup screen,
completed the forced GDM password change at first login, reached an
authenticated Wayland desktop, logged out, and signed back in with the
replacement password.

## Ask, configure, and approve

After login, open Ask Way with **Super+/**. On builds with terminal assistance,
the hint says “Enter asks · Ctrl+Enter opens Terminal · Esc closes.” The preceding
version named the sample restart command, and the preview based on `50f625ce`
said “Answers only.” On all three, entering the exact sample restart command
and pressing **Enter** requests a trusted consent card. If one appears during
a question test, select **DENY** and record it. For a task you want to work
through in a terminal, use the [terminal assistant](#work-on-a-task-in-terminal).
Type `What can this preview do?` and press **Enter**. **Escape** closes the
bar. To ask the same question in a terminal, run `ai 'What can this preview do?'`.
If you enabled AI questions at first boot and have no provider configured,
both surfaces show `[AI ERROR] AI not configured. Set up a provider to ask questions.`
The terminal command exits 3 without a provider request. If you disabled AI
questions at first boot, the terminal reports `AI is off` and exits 1, even
with a provider configured.

The updated source also answers a narrow OS question locally. With AI enabled,
enter `What OS and kernel am I running?` in Ask Way, or run
`ai 'What OS and kernel am I running?'` without provider or model options.
The `[AI LOCAL FACT]` lines identify the operating system and running kernel.
Compare them with `cat /etc/os-release` and `uname -r` in the guest. This route
works offline with no configured provider. The earlier `50f625ce` preview and
the longer-key-only engineering image use their original question routing.

On a build with the read-only OS commands, `ai --help` lists the supported
examples. Try them in the terminal.

```sh
ai 'show CPU usage'
ai 'show mounted drives'
ai 'show resource pressure'
ai 'diagnose way-w1-harmless'
```

Each `[AI LOCAL COMMAND]` response identifies the read-only command it ran. The
CPU figure covers one second across the guest's CPUs. The drive list shows
mounted block devices visible in your session. Resource pressure reports the
guest's CPU, memory and I/O stalls over three time windows. It cannot identify
which app caused a delay. The diagnosis compares the
sample service's current manager state with recent records visible to your
account on this boot. Missing or restricted records can leave the cause
unknown. Restarting the service requires the separate action and approval below. On a build with optional model
explanations, run `way-diagnose --explain way-w1-harmless` in the foreground
terminal to see the exact provider question. Press **Enter** to keep the report
local. Type `SEND` only to share that question with your configured provider.
[What is shared](PRIVACY.md)

To set up provider answers, open a terminal in the active local desktop
session of the owner, `wayuser`, and run `way-ai-setup set`. First authenticate
with your own login password in the polkit dialog. Then enter the HTTPS
endpoint, model and provider key in the terminal. The key is read without echo.
`way-ai-setup replace` changes the provider and `way-ai-setup remove` clears it.
Read [Privacy](PRIVACY.md) before configuring a provider. It receives the
question and credential.
Answers are labelled `[AI MODEL/UNVALIDATED]`, so treat them as untrusted text.
An owner reported live OpenAI replies from both surfaces in the engineering VM
with the longer-key fix. For an audit verdict, run `way-audit-check` as described
below. The VM recipe starts offline. To try a provider, shut down and restart its saved
disk and TPM state in `online` mode. That also permits automatic NTP requests;
see [Privacy](PRIVACY.md).

For the trusted consent demonstration, first press **Ctrl+Alt+F10** on the
VM's virtio keyboard and set a private phrase on the trusted attention screen.
If the host intercepts that shortcut, capture the QEMU GTK window's keyboard
before pressing it. In the VM recipe's terminal, you can also press
**Ctrl+a**, then **c** to switch to QEMU's monitor, enter
`sendkey ctrl-alt-f10`, and use the same keys to return to the serial console.
Select **Set private phrase**, enter your current login password, and type your chosen
phrase twice (8–40 printable ASCII characters with at least one non-space). Select **Save private phrase**.
With no consent card pending, the attention screen stays up for about 5 seconds and
then shows a 1.5-second closing notice before returning to the desktop (about
6.5–7 seconds total). Selecting **Set private phrase** (or **Change private phrase**)
during that 5-second window holds the screen open until you save or cancel (within
the attention kiosk's 60-second runtime limit); if it returns before you click the
button, press **Ctrl+Alt+F10** again.
Use the attention shortcut again and check that your chosen phrase appears.
A screen without it is not the system's trusted screen. Do not type the phrase or a
password into an ordinary desktop imitation. Cards are unavailable until a
phrase is set. The phrase helps you recognize the screen; it does not itself
approve a request.

With agent automation enabled, run `ai restart way-w1-harmless` in a desktop
terminal. This exact command takes the local action route even when AI is
unconfigured: it does not ask a model to choose an action. Inspect the card on
the trusted screen, including your phrase and the requested service. The card
stays open for its displayed countdown (up to 120 seconds) before expiring. To approve
this restart, type `restart` in the card, wait for **APPROVE - ARMED**, then
click it with the VM pointer. The updated presenter shows **ARMED** only when
the delay has elapsed and the required word matches. On the earlier preview,
the label could change while the entry was still empty; approval still required
the matching word. Enter and Escape both deny. You can also click
**DENY**. To try the other choice, run the same command again for a new card.
Approval allows one restart. Denial or expiry leaves the service unchanged.
The card and gate record their decision and outcome. If you disabled agents
at first boot, the action is refused instead. The preview includes no later
preferences screen for changing those first-boot choices.

## Work on a task in Terminal

On a build with terminal assistance, choose a folder you own, such as a project
inside Documents. Open a terminal there using the file manager's **Open in
Terminal** option if available, or use `cd` in an existing terminal. Run
`ai --assist` and describe your goal in your own words. From Ask Way,
**Ctrl+Enter** or **Work on this in Terminal** opens a terminal with the entered
goal. Keep the terminal in the foreground and check the working folder shown.

On builds with the shorter prompts, try `What OS and kernel am I running?`.
With AI enabled, the assistant shows the local OS and running kernel directly,
even offline. You can also ask “How busy is my CPU?”, “Which drives are
mounted?” or “Show resource pressure.” These supported questions use the
guest's read-only helpers and need no provider setup or command approval.

For a task that needs a model, the assistant shows the request and any local
output attached. Type `send` to ask your configured provider, `details` to
read the exact prompt, `evidence` to choose what to include, or `cancel` to
keep it local. Sending a request does not start a command.

| How you want to work | What to type |
|---|---|
| Review the plan together (default) | Read the working folder and all proposed commands (at most three). Type `run plan N` with the displayed plan number to run that exact list as your ordinary account, or `decline` to run none. Commands can change your files and use your network. A failure stops the remaining steps. Earlier changes can persist. |
| Review each command | Type `each` at the plan. The same commands appear one at a time. Choose `run`, `edit`, `decline` or `manual`. An edit comes back for review. Type `exit` in a manual shell to return. |
| Run an isolated inspection | Type `delegate` to request a model plan and review the proposed group. Approve the displayed `run group N` to run up to three commands. Each command gets a fresh read-only snapshot, private scratch space and no network. Hidden entries and symlinks are skipped. |

At **Next task**, type `mode` to choose `each` or `together` for your account.
You can also run `ai --assist --mode each` or `ai --assist --mode together`
in a terminal. The saved choice sets how future plans are presented. Every
new plan still needs your approval. Type `help` for more controls, including
`approve-plan` to approve each step before starting the sequence.
Enter a new request to continue, or press **Enter** to finish.
On the earlier engineering image `4a67e789…`, the first
plan presented commands individually and the provider prompt showed its full
contents up front.

Isolated inspection refuses your entire home directory and system directories.
If the desktop opened the session in your home, you can still use ordinary
guided commands or an approved ordinary batch there. To inspect just one
folder, type `folder` at **Next task** and enter the path. The previous
command and output are cleared from the evidence choices. Check the new
folder before drawing conclusions from earlier results.

Before each proposed shell command runs, the runner checks the owner's AI
and agent-automation choices. Use `status` to see what ran and `verify` to
check an outcome. For a proposed check, `run` inspects an isolated snapshot
and `run live` uses your
ordinary account. A matching output line confirms only that observation.
After an interruption, `ai --assist --receipts` lists session IDs and
`ai --assist --resume ID` shows recorded step outcomes. A pending entry can
mean a command already changed something. Choose a fresh check before retrying.
[What is shared and recorded](PRIVACY.md#interactive-terminal-sessions)

## Check the audit chain and its limits

In the guest, run `way-audit-check` after the demonstration. It shows the
persistent journal's verdict and returns 0 for a verified live history, 2 for
incomplete or unattested evidence, 3 when collector lag alone makes the check
inconclusive, and 1 for refusal or a failed check. The journal lives at
`/var/lib/way-auditlog/audit.wal`; the checker starts the image's audit unit,
which compares the journal, live kernel chain and TPM. Keep the VM's TPM state
with the disk between boots, so the cross-boot evidence remains meaningful.

A passing live check establishes the verifier's stated chain, journal and
current TPM consistency for the evidence it read. It does **not** prove that
every activity was admitted to the chain, that the root filesystem is trusted,
or that an audit-only quote identifies the kernel that extended PCR 13. A
quoted boot-chain claim needs an independently enrolled digest and the
`--require-enrolled` policy; an enrolment copied from the journal is not
independent. Guest root or the VM controller can still alter or destroy local
evidence. See [the security model](SECURITY-MODEL.md) and
[audit verifier details](interfaces/way-auditlog.md) before treating a verdict
as evidence for another machine.

## Recovery and the next preview

If boot files fail, shut the VM down and follow the [host-side recovery
procedure](preview-recovery.md) using the same build's pristine, verified
image. The recovery checkout also needs its pinned Debian tool root; the procedure
explains how to assemble it from verified cached packages when offline. The
previous UKI can recover a damaged current UKI file; in this
preview it is a copy of the same build, so it cannot recover a faulty kernel.
The recovery tool can replace boot files while preserving the root filesystem,
or save a bounded copy of regular files and directories from `/home`, plus
the setup record, before a fresh disk. Check the tool's omitted-entry count
for symbolic links and special files before replacing the disk.

**Update and recovery contract:** This preview has no in-place update or
rollback. A new preview means a new virtual disk and explicit migration of
user data. The “previous” UKI is a copy of the same build, not an older
release. Debian's update timers remain disabled. Keep your own copy of any
data you need before replacing a disk; the recovery tool does not reinstall
packages, restore all metadata, or migrate data automatically.
