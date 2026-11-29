# First use of the Debian 13 VM preview

This is the path for a tester with a signed, test-key preview bundle and a KVM
host. The preview is replaceable and its keys are for testing. Start with the
[VM recipe](preview-vm.md): compare the published download-key fingerprint,
verify `MANIFEST.sig` and every asset, confirm the tampered-copy check fails,
install the verified image onto a fresh 12 GiB virtual disk, and boot that disk
with the verified enrolled OVMF variables and software TPM. Keep the original
download unchanged for [recovery](preview-recovery.md).

## First boot and login

**Today's path:** the first-boot wizard runs on the VM's **serial terminal**, not
on its graphical display. Keep the terminal attached while the GTK window shows
the splash. Choose a password of at least 12 characters for `wayuser`; answer
`yes` or `no` to each of “Enable AI questions when a provider is configured?”
and “Enable agent automation?”. There are no default answers or shipped
credentials. The wizard also asks whether to add a second local user; if you do,
that user must change its initial password at first GDM login. Once setup says
it is complete, log in to GDM as `wayuser` with the password you chose.
The choices are stored in `/etc/way/setup`. If setup is interrupted, login and
the Way services remain gated until it finishes.

**UI change in progress:** a graphical first-boot screen is being built in
parallel. Until it lands and has its own fresh-VM acceptance walk, use the
serial terminal for password and consent setup. The later screen will replace
this step; it does not change the recorded choices or the no-default rule.

## Ask, configure, and approve

In a terminal after login, try `ai 'What can this preview do?'`. If you
answered `yes` to AI questions but have no provider configured, it reports
`AI not configured` and exits 3 without a provider request. If you answered
`no` at first boot, it instead says `AI is off` and exits 1, even if a
provider is configured. If you answered
`yes`, `way-ai-setup set` is the optional local setup command. It prompts for
an HTTPS endpoint, model and key, authenticates the owner through polkit, and
reads the key from the terminal without echo. `way-ai-setup replace` and
`way-ai-setup remove` change or clear it. The configured provider receives
the question and credential; read [Privacy](PRIVACY.md) before setting one.
Answers are labelled `[AI MODEL/UNVALIDATED]`, so treat them as untrusted text.
No real AI provider has been tried in the preview acceptance walk. The VM
recipe starts offline; to try a provider, shut down and restart its saved
disk and TPM state in `online` mode. That also permits automatic NTP requests;
see [Privacy](PRIVACY.md).

For the trusted consent demonstration, first press **Ctrl+Alt+F10** on the
VM's virtio keyboard and set a private phrase on the trusted attention screen.
If the host intercepts that shortcut, capture the QEMU GTK window's keyboard
before pressing it, or send `ctrl-alt-f10` from QEMU's monitor.
The first set asks for the current login password. Check that the chosen
phrase appears whenever you invoke the attention screen yourself. A screen
without it is not the system's trusted screen. Do not type the phrase or a
password into an ordinary desktop imitation. Cards are unavailable until a
phrase is set. The phrase helps you recognize the screen; it does not itself
approve a request.

With agent automation enabled, run `ai restart way-w1-harmless` in a desktop
terminal. This exact command takes the local action route even when AI is
unconfigured: it does not ask a model to choose an action. Inspect the card on
the trusted screen, including your phrase and the requested service. Use its
Approve or Deny control deliberately. An approval is a one-use kernel consent
for the displayed request; a denial leaves the action unperformed. The card
and gate record their decision and outcome. If you disabled agents at first
boot, the action is refused instead. The preview includes no later preferences
screen for changing those first-boot choices.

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
image. The previous UKI can recover a damaged current UKI file; in this
preview it is a copy of the same build, so it cannot recover a faulty kernel.
The recovery tool can replace boot files while preserving the root filesystem,
or save a bounded copy of `/home` and the setup record before a fresh disk.

**Update and recovery contract:** This preview has no in-place update or
rollback. A new preview means a new virtual disk and explicit migration of
user data. The “previous” UKI is a copy of the same build, not an older
release. Debian's update timers remain disabled. Keep your own copy of any
data you need before replacing a disk; the recovery tool does not reinstall
packages, restore all metadata, or migrate data automatically.
