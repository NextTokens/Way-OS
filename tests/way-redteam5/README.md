# Image governance regressions

Run from the outer repository with `sh tests/way-redteam5/run.sh MODE`, where
MODE is `desktop`, `automation` or `image`. Run long commands detached and wait
for them, as the project rules require. The runner exports the required runtime
variables, checks disk use, creates a unique evidence folder under
`local/tmp/way-coverage-image`, and acquires the heavy lane **once**. Do not wrap
it in a second flock. No product files or earlier tests are changed.

* `desktop`: prepared `way-prompt` guest, test-only `sak` kernel. Real session
  APIs before and during a card, fullscreen imitation and typed input, live
  Cage capture/input protocols, ordinary-user and self-minted agent syscalls,
  the production confined launcher, software chord delivery plus a physical
  QMP barrier, direct devices, signal/switch suppression, denial and approval.
* `automation`: real kernel/plane/gate and two private user loops. Own-event
  controls, cross-user sockets (DAC and receiver authentication separately),
  files/buses/rates, own state reinitialization and restart, hostile runbook
  risk escalation, system-event authentication and confined uid 61112. This
  fixture explicitly verifies an **UNANCHORED** chain; it does not emulate TPM
  verification. Root provisions accounts and starts services; attacker calls
  drop to the named UID. Confined launcher probes are additional controls,
  distinct from a user's self-minted agent.
* `image`: installed existing image (optional second argument selects it),
  unchanged two-user walk with new hooks. A tries B's live phrase socket; a
  background process started in B's actual login repeatedly starts/stops the
  kiosk and sends forged answers during A's card and hand-back. Real QMP
  approval must be claimed once without ending the session. The inherited
  walk checks the complete kernel log through its fetch boundary before QMP
  termination, then removes its private installed disk.

Every syscall witness includes UID, kernel principal, rights, return and errno.
`HELD` requires its control and actual attempted operation; `OPEN` records a
demonstrated weakness without changing product behavior; `NOTRUN` means no
security conclusion. Fixture failures exit nonzero. Instance runs must also
pass the shared complete-boot kernel-log judge. Per-case results are in
`verdicts.json`, raw attempts in the instance `results/attempts.log`, and the
exact instance path in `instance-path`. Image commands and screenshots are in
its `walk-*/users` folder. No private signing key is generated.

Limits are explicit in verdicts: unavailable desktop API controls, the phrase
verifier absent from the standalone fixture, nested compositors and concurrent
seats. TIOCSTI/keymap controls may be unavailable on this kernel. Delivered
software events prove only the tested uinput/evdev paths. Finite hand-back
timings are not exhaustive. The imitation shows the documented phishing limit:
ordinary text can be typed into a fake window, without granting a kernel token.
The task's named `docs/interfaces/way-phrase.md` does not exist; phrase rules
come from `way-prompt.md`, `way-sak.md`, `way-seats.md` and the phrase tests.
