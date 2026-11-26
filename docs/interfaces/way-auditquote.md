# Signed audit checkpoints

The audit collector attempts a TPM2 Quote after each stable anchored checkpoint, including
the orderly shutdown checkpoint when its attestation key is already cached. Failures leave
unquoted checkpoints. `docs/interfaces/way-auditlog.md` defines the journal frames
and verdict rules; this page describes the key and test boundary.

The collector creates a restricted RSASSA/SHA-256 primary under the guest TPM endorsement
hierarchy with fixed-TPM, fixed-parent and sensitive-data-origin attributes. The private part
never leaves the TPM. A stable TPM endorsement seed reproduces the same public key on each
boot. The journal stores its modulus at first use in each boot. Live verification recreates the primary on
the connected TPM and requires an exact public-key match. Offline verification requires an
independently saved `--ak-sha256` pin for `anchored=quoted`. That pin is checked
per boot: a TPM clear or replacement weakens only boots using a different key,
and each boot prints its own `boot_key_sha256` for separate enrollment. Merely storing the public key next
to mutable records is not machine identity. Remote enrollment needs a verified EK certificate
and credential activation to bind the signing key to that EK, or a separately retained key pin.
Credential activation is not implemented here. A release also needs a key rotation policy.

For each quote, the collector samples the selected SHA-256 PCRs, computes the pending PCRS
frame digest, and uses SHA-256(`WAYQUOTE01` || that digest) as the quote nonce. It asks the TPM
for the quote, rereads the selected PCRs and kernel status, then writes CHECKPOINT, PCRS and
QUOTE frames only if they stayed stable. Failures or a PCR mismatch leave durable unquoted
checkpoints and a weaker verdict. The verifier checks RSASSA signature, attestation structure,
nonce, selected-PCR digest and replayed audit PCR. The nonce already prevents reuse
of a quote at another journal head; `resetCount` additionally prevents two recorded
boots from claiming quotes within one TPM reset. It is stable within a boot and
increases between boots with the same key. Secure Boot selects boot-chain
PCRs 0, 2, 4, 7, 8, 9, 11 and 12 as well as the audit PCR. A quoted Secure Boot verdict
requires the digest of those values in an independent `--boot-enrolment FILE`.
The file can hold several approved boot paths for updates; its format and offline
release procedure are in `way-auditlog.md`. A mismatch weakens that boot rather
than rejecting the whole archive; strict `--require-enrolled` exits 1 if any
boot is not enrolled-quoted.
On a live Secure Boot machine, earlier non-Secure-Boot boots lose the quoted
verdict. A runtime boot-chain PCR change leaves subsequent checkpoints unquoted
and weakens the boot. The collector does not write a second signed digest, so
`boot_pcr_moved=true` appears only when verifying an older or crafted archive
that contains both signed values; that archive is weak, not corrupt.
One-off EIO or EBUSY leaves an unquoted checkpoint and quoting is attempted
again later. Only permanent refusals (key, reset count, boot PCR or mask change)
latch quoting off for that boot.
The firmware event log remains a separate verification input. A quote does not prove that
PCR 13 was extended by the Way kernel; see the cross-boot attack limit in `way-auditlog.md`.
`--require-quoted` rejects archives whose KEY, PCRS or QUOTE coverage has been removed.
Without Secure Boot, an audit-only quote proves a signature over the selected PCR
state and journal nonce by the pinned key; it does not prove a Way-enforcing boot.
A crash after PCRS and before QUOTE leaves that checkpoint unquoted; the next
frame remains loadable and the collector can resume without rewriting the journal.
An interrupted torn-tail repair resumes from its synced `.repair` intent by
preserving the authenticated original bytes, truncating an incomplete repair
suffix and rewriting the padding and recovery descriptor. A crash after the
descriptor sync only leaves the intent to clear.

`tests/way-auditquote/run.sh` runs three separate two-boot private disk walks. Its TPM emulator state
is persisted on that disk, unlike `tests/way-auditlog/run.sh`, which starts a fresh emulator
per boot. A fresh emulator means a fresh TPM identity and cannot validate the earlier boot's
key. No host TPM is used. The guest test checks both boots as quoted and exercises journal
rewrite, key substitution, quote replay and nonce alteration. Its mutations are made outside
the collector, and the shipped verifier must reject each one. The second boot also changes the
TPM endorsement seed, disables endorsement CreatePrimary, and extends PCR 13 outside the kernel;
each leaves unquoted checkpoints and a shutdown record. The test issues TPM2_Shutdown(CLEAR)
before preserving the first disk so the emulated TPM reset count advances on the next boot.
In this in-guest swtpm setup, the harness stops swtpm with SIGTERM before the
guest kernel can send TPM2_Shutdown(CLEAR). The TPM 2.0 Library specification (Part 1, the
start-up sequences) makes TPM2_Startup(CLEAR) without a preceding TPM2_Shutdown, or after
TPM2_Shutdown(CLEAR), a TPM Reset, which increments `resetCount`, and makes it after
TPM2_Shutdown(STATE) a TPM Restart, which keeps `resetCount` and increments `restartCount`.
Debian's swtpm follows it: a boot after the emulator was stopped in order (normal-reset) or
killed (powerloss-reset) without TPM2_Shutdown advances `resetCount` and is quoted. The
negative control, restart-reset, ends the first boot with TPM2_Shutdown(STATE):
the next boot is a TPM Restart within the same reset, and the collector must save unquoted
checkpoints and the strict quoted policy must refuse it; the walk also checks that
`restartCount` advanced, so the control cannot pass by accident. A deployment must still
check its TPM's reset behavior. The test's clean two-boot quote walk relies on explicit
TPM2_Shutdown(CLEAR).
`tests/way-auditquote/secureboot.sh` signs a test-only UKI, boots it with private
Secure Boot firmware and TPM state, checks correct, missing and wrong boot PCR
pins, extends PCR 11 between checkpoints, and confirms a weak but reloadable
journal with an orderly-stop record. It also runs a three-boot replay walk on
one private journal disk and TPM: signed Way, a separately signed UKI whose
command line omits Way, then the original signed Way UKI. The permissive boot
rewrites a USER event, replays PCR 13 and obtains fresh quotes over its own
boot PCRs. Its quote verifies as `anchored=quoted` with its measured boot
digest deliberately enrolled by the test, while the first Way boot's independently
saved enrolment makes it `anchored=recorded-unquoted` and strict verification
refuses it. The returning
Way boot remains quoted under the saved digest, while the forged predecessor
remains weak. This tests the measurement pin's mitigation for a changed signed
UKI; it does not establish coverage for unmeasured rootfs changes. The test
uses the existing Secure Boot kernel and image as read-only inputs and leaves
the normal image untouched.

This signed test UKI walk has no private writable installed root filesystem for
the kiosk probe and does not assert kiosk isolation. The full Secure Boot image
walk asserts it for both kiosks on its private installed disk.

Every boot of `secureboot.sh` prints its eight boot-chain registers (`WAY-BOOT-PCR n
<value>`). The Secure Boot-off boot only prints them: it pins nothing, and its one check
is that `enrol-boot` refuses without files. Each of the other boots (the single Secure Boot
boot and the three of the replay walk) is also checked before anything is pinned or
enrolled (`measured.sh`): the kernel
must expose a firmware event log holding the kernel stub's two PCR 9 measurements, and none
of PCRs 0, 2, 4, 7 and 9 may be at its reset value. A boot that fails this prints
`WAY-BOOT-UNMEASURED <boot>: <reason>`, lets `enrol-boot` refuse it as well, and pins
nothing. The outside judges report it as a boot the firmware did not measure, also from the
stub's own console warning `EFI stub: WARNING: Failed to measure` (`measured.py`): an
environment failure to re-run once, never a verdict about the quote. On 2026-11-17 such a
boot was pinned and the suite failed one boot later with `returning Way boot was not
quoted`. Each software TPM keeps a log of its commands beside the console log
(`tpm.log` for the single boots; `<boot>-tpm.log` in the replay walk, with
`<boot>-tpm-timed.log`, a copy that says when each part arrived, in seconds since that
TPM was started and with a line for QEMU's start: the emulator prints no times itself),
and a failing guest script prints the verifier's, the
collector's and `enrol-boot`'s output between `WAY-LOG-BEGIN` and `WAY-LOG-END`.
`tests/way-auditquote/secureboot-unmeasured.sh` is the negative control. In a first
boot it puts a relay (`tpmproxy.py`) between QEMU and the software TPM and withholds the
answer to one command of the firmware, the first `PCR_Extend` sent a second or more after
QEMU connected, while the emulator stays alive and answers its control channel. The
firmware waits for the answer, has the command cancelled, gives up on its TPM and turns
its measurement service off; the answer is handed over once the console grows (the
firmware moving on), so the kernel finds a working TPM. The control requires the kernel
stub's warning on the console, the line above, the product's refusal without files and
no pin; `source-stall.log` records what the relay saw and when. It is not part of
`secureboot.sh`. What its runs of 2026-11-17 showed, with the same firmware and kernel:

- The firmware (EDK II, TIS interface) waited 149.5 s for the withheld answer (138.7 s in
  the run before), then had QEMU cancel the command twice, 3.6 s apart, and moved on 0.2 s
  later: a firmware phase of 157.6 s instead of 4 to 6 s. The two boots found unmeasured
  before had 135 s and 159 s.
- With a `PCR_Extend` withheld, the boot then looked exactly as on 2026-11-17: the stub's
  `Failed to measure data for event 1` and `event 0` with `0x8000000000000007`, no
  `TPMEventLog=` on the kernel's `efi:` line, no event log in securityfs, PCRs 0 and 7 as
  far as the firmware had come and 2, 4, 8, 9, 11 and 12 at reset, and a TPM that works
  for the kernel. With a `GetCapability` withheld instead, the firmware waited as long
  and then measured the whole boot: only a failed extension turns the service off.
- Stopping the whole emulator (SIGSTOP), for 100 s or for 300 s, did not reproduce it:
  QEMU waits on the stopped emulator for the answer to its cancel, the guest stands still
  with it, and the late answer is accepted once the emulator continues.

So an unmeasured boot of this kind is one TPM extension unanswered for the firmware's
whole wait while the emulator (or QEMU's path to it) is otherwise alive. What delayed
that answer on 2026-11-14 and 2026-11-17 is not known: those runs kept no TPM log. In the
logs kept now every command of a healthy boot is answered within 0.05 s (the timed copy
resolves 20 ms; the slowest seen in three boots of one passing run was 0.041 s, a
self-test, then 0.040 s, a key creation); a late answer will show there as a gap between a command and its answer.
`tests/way-auditquote/race.sh` builds a separate test-fragment kernel that pauses
after PCR 13 extend and before anchor publication, then requires a fully quoted
guest boot. The normal kernel image has no delay.
`tests/way-auditquote/replay.sh` runs three boots of one private disk; the middle boot
carries a rewritten recorded history, and the quotes taken in it cover that history. The
returning Way boot and the pinned offline verifier both report the forged boot
as `anchored=quoted`; strict final verification reports `VERIFIED boots=2`.
This remains the expected audit-only GAP when no boot enrolment is supplied.
The fixture shows a real cross-boot replay rather than reuse of an old signature.
No archive-local check can identify the extender of PCR 13 from a valid quote
alone, so this remains a documented trust limit.

The service builds without source downloads. It links the distribution's static OpenSSL,
zlib, zstd and jitterentropy libraries unpacked in `local/toolroot-debian`; the fetch script includes
`libjitterentropy3-dev`. RSA-2048 CreatePrimary on each collector start has hardware TPM
latency cost. Run the test with `WL_KERNEL_SRC` set to `linux/` and
`WL_KERNEL_OUT` set to its guest kernel build.

From the repository root, after exporting `TMPDIR`, `XDG_RUNTIME_DIR` and
`DBUS_SESSION_BUS_ADDRESS` as in `way-auditlog.md`, run:

```sh
sh tests/way-auditquote/run.sh
sh tests/way-auditquote/secureboot.sh
sh tests/way-auditquote/secureboot-unmeasured.sh
sh tests/way-auditquote/race.sh
sh tests/way-auditquote/replay.sh
```

`secureboot.sh` and its two walks start from the Secure Boot image
`image/secureboot/build-debian.sh` makes (`WL_SECUREBOOT_OUT`, default
`local/build/way-secureboot-debian`); without it each fails at once with one line naming the
image and that command (`tests/way-auditquote/sbimage.py`), before anything is made; an empty
`WL_SECUREBOOT_OUT` is the default. The two walks load their sibling modules (`sbimage`,
`measured`, `tpmproxy`) by exact path, so they run under `python3 -I` and no other file of
those names on `PYTHONPATH` is imported. Host case, no guest:
`python3 -B tests/way-auditquote/missing_image_test.py`.
