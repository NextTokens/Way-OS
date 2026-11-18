# Way audit chain guest tests

Run from the repository root. Every test that uses the kernel or a TPM runs in a QEMU guest.
The host only builds files and starts the bounded guest scripts. No host TPM is opened.

```sh
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus
export WL_KERNEL_SRC=$PWD/linux
export WL_JOBS=8
export TMPDIR=$PWD/local/tmp/way-audit
mkdir -p "$TMPDIR"

# Normal kernel, including the virtual TPM proxy, without the tamper hook: the
# audit variant of kernel/variants.conf, built when absent.
sh tests/way-audit/run.sh normal
sh tests/way-audit/run.sh notpm
WL_KERNEL_OUT=$(sh tools/kernel-variant.sh audit) sh tests/way-lsm/run.sh normal

# Separate test image, never shipped: the audit-test variant with the debug hook.
sh tests/way-audit/run.sh tamper
```

`normal` runs 19 cases, `notpm` 18, and `tamper` 20. Each must end with zero failed tests,
`WAY-TEST exit=0`, and `run-vm: PASS`. The TPM modes deliberately extend the guest's PCR 13
with a foreign hash in the last case. The final verifier therefore prints `FAILED`; that
expected verdict demonstrates detection and is checked by the test. The no-TPM mode prints
`UNANCHORED` and verifies its exit status of 2.

The cases cover minting, dropping rights, all six refusal kinds, the subject and kernel-stamped
actor (also for a refusal made while the agent runs under an overlay mounter's credentials: the
actor's uids are the agent's own), rights checked after descriptors are inherited, user records, malformed requests,
hashes, PCR recomputation from zero, bounded floods with exact gap counts, and ring wrap.
`one_users_agents_leave_other_users_alone` keeps 300 agents of one uid refused for about ten
seconds while a fresh user does its own work each second: each of those users must get its
whole burst with every refusal named, no `GAP` may be shared, and the herd's records and
counts must all be its own. Its `WAY-AUDIT-DATA herd` lines say, per sample, whether the user
was harmed, so a failing kernel shows how long the harm lasts while the flood is kept up. The
case takes about 35 seconds, most of it the herd's mints (one uid mints 10 a second).
The tamper image additionally flips every byte of a stored entry and replaces a record while
recomputing the entire later chain: the first attack fails the hash check, the second fails
the TPM comparison. A foreign extension remains detectable after its break record is evicted.

## Software TPM

`build.sh` copies an existing `swtpm` executable (override `WL_SWTPM`) and its shared libraries
into the payload. `test.sh` starts it **inside the guest**, using `CONFIG_TCG_VTPM_PROXY`.
The chain sees a TPM whose driver appeared after boot, and finds it at the next record.
The verifier sends `TPM2_PCR_Read` to the guest's `/dev/tpmrm0`; the tests also compare the
guest's sysfs reading. TPM state is disposable guest memory.

This is the saved session's alternative to `WL_VM_TPM=1`: the host software TPM was confined
away from repository paths. No confinement settings are changed. Leave `WL_VM_TPM` unset or
0 for these tests so that the guest proxy is the only TPM. The QEMU-attached TPM path is not
covered by these commands.

## Static verifier

```sh
WL_KERNEL_SRC=$PWD/linux sh tests/way-audit/build.sh notpm
```

This builds `local/tmp/way-audit/payload-notpm/way-audit-verify` without requiring a TPM
emulator. Run the verifier only on the fork inside a guest. It needs `AUDIT_READ`, and TPM
device access when anchored. `--dump` lists records; `--wait MS` allows the worker to catch up;
`--base-ok` explicitly accepts a nonzero initial PCR value. Exit statuses are 0 verified,
1 failed, 2 unanchored, and 3 unable to check. See
[the interface and its limits](../../docs/interfaces/way-audit.md).

The verifier checks the currently retained ring. It is not a persistent collector or a remote
attestation tool, and cannot authenticate discarded history against a kernel-memory attacker.

`--dump` prints a refusal's `arg` as a number and its `name` in the kernel's own words, spaces
included (`name=io_uring credentials`, `name=perf read`); a `refuse-watch` record also names
its argument (`arg=5 watch=read`: `permission`, `mount`, `filesystem`, `mount-ns`, `group`,
`read`, `response`, `unmark`, as `WAY_AUDIT_WATCH_*` in `linux/way.h`). A host check, which
runs no guest and opens no device, builds the verifier's names against a kernel tree's header
and fails if any kind or `WAY_AUDIT_WATCH_*` value the header defines has no name of its own:

```sh
WL_KERNEL_SRC=$PWD/linux sh tests/way-audit/host/names.sh
```
