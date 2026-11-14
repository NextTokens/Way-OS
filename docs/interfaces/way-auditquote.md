# Signed audit checkpoints

The audit collector writes a TPM2 Quote after each successful anchored checkpoint, including
the orderly shutdown checkpoint. `docs/interfaces/way-auditlog.md` defines the journal frames
and verdict rules; this page describes the key and test boundary.

The collector creates a restricted RSASSA/SHA-256 primary under the guest TPM endorsement
hierarchy with fixed-TPM, fixed-parent and sensitive-data-origin attributes. The private part
never leaves the TPM. A stable TPM endorsement seed reproduces the same public key on each
boot. The journal stores its modulus at first use in each boot. Live verification recreates the primary on
the connected TPM and requires an exact public-key match. Offline verification requires an
independently saved `--ak-sha256` pin for `anchored=quoted`. Merely storing the public key next
to mutable records is not machine identity. Remote enrollment needs a verified EK certificate
and credential activation to bind the signing key to that EK, or a separately retained key pin.
Credential activation is not implemented here. A release also needs a key rotation policy.

For each quote, the collector samples the selected SHA-256 PCRs, computes the pending PCRS
frame digest, and uses SHA-256(`WAYQUOTE01` || that digest) as the quote nonce. It asks the TPM
for the quote, rereads the selected PCRs and kernel status, then writes CHECKPOINT, PCRS and
QUOTE frames only if they stayed stable. The verifier checks RSASSA signature, attestation structure,
nonce, selected-PCR digest and replayed audit PCR. Replayed quote frames, different keys and
consistent edits to archived PCR observations are refused. Secure Boot selects boot-chain
PCRs 0, 2, 4, 7, 8, 9, 11 and 12 as well as the audit PCR. An EFI boot whose Secure Boot
variable cannot be read fails closed instead of silently omitting those PCRs. The firmware
event log remains a separate verification input.

`tests/way-auditquote/run.sh` boots the same private guest disk twice. Its TPM emulator state
is persisted on that disk, unlike `tests/way-auditlog/run.sh`, which starts a fresh emulator
per boot. A fresh emulator means a fresh TPM identity and cannot validate the earlier boot's
key. No host TPM is used. The guest test checks both boots as quoted and exercises journal
rewrite, key substitution, quote replay and nonce alteration. Its mutations are made outside
the collector, and the shipped verifier must reject each one.

The service builds without source downloads. It links the distribution's static OpenSSL,
zlib, zstd and jitterentropy libraries unpacked in `local/toolroot`. If the last library is
absent, download and unpack the distribution `libjitterentropy3-dev` package there; do not
install it on the host. Run the test with `WL_KERNEL_SRC` set to the unit worktree and
`WL_KERNEL_OUT` set to its guest kernel build.
