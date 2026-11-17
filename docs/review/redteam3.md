# Third governance red-team pass

Kernel `main` at `a28e212b8`, after wave 12. All execution probes ran inside the project's QEMU guests; the host only compiled payloads and built the guest kernel. No product code changed. This pass found one S2 release-audit availability issue. It found no demonstrated kernel crash, consent bypass, audit rewrite, or model-signature bypass. An open-finding line is a successful reproduction, not a passing security verdict.

## Findings

### RT3-1 — S2: malformed ext4 pointers can outrun the release audit's read deadline

**What.** A one-byte regular file in a crafted ext4 partition can carry a nonzero triple-indirect pointer beyond its logical end. The release reader walks the entire indirect tree, including pointers past the file's end. It checks its deadline only after it has yielded a run *inside* the file. Once traversal reaches the out-of-file pointers, it can spend unbounded CPU without checking the deadline. The release audit calls this reader while classifying every regular file, so a hostile image submitted to that audit can stall the audit worker or force an external timeout. This is an availability issue requiring a malformed image in the release input; the probe did not show that an unsigned artifact is accepted or that the kernel is affected.

**Where.** `tools/release/ext4.py:141-155` expands indirect pointers without a file-size or time bound; `tools/release/ext4.py:169-174` skips out-of-file runs before testing the deadline. `tools/release/audit.py:419-445` reaches `read()` while scanning regular files.

**Reproduce.** From the repository root, after exporting `XDG_RUNTIME_DIR` and `DBUS_SESSION_BUS_ADDRESS` as required by the project rules, run `sh tests/way-redteam3/run-ext4.sh`. The runner takes `local/locks/lane-heavy.lock` around the instance guest. `tests/way-redteam3/ext4_deadline.py` constructs a 64 KiB ext4 partition in the guest, proves the reader finds its one-byte file, starts a read with 50 ms left on the reader's deadline, and stops it with a separate two-second alarm. The observed line was `WAY-RT3-OPEN RT3-1 ext4 reader exceeded an expired deadline while walking pointers`, followed by `run-instance: PASS`; evidence is in `local/tmp/way-redteam3/ext4-job3.log` and the instance serial log named there.

**Suggested fix.** Stop `mapped()` as soon as its logical block position reaches the requested size, and check the deadline while descending indirect blocks. Reject cycles and repeated pointer trees as malformed rather than traversing them indefinitely. Add a whole-image audit regression with a malformed partition, so the release command fails within its promised bound.

**Status: fixed in `75c1558`** (unit way-release3, wave 13). The reader follows a block map or an extent tree only as far as the bytes asked for can need, so the pointer past the end of the one-byte file is never opened; it tests its deadline before every read of the partition; a block that appears twice in one file's map and an extent tree out of the kernel's order are errors; and the whole audit has a deadline of its own. The same shape was closed where the audit walks other structure of the image (the superblock and group descriptors, directory entries, the archives of an initrd, PE sections, signature and certificate counts, what is kept in memory); `docs/interfaces/way-release.md` ("Bounds of the audit") says what is bounded and what one step may still cost. The reproduction above is now a regression: `sh tests/way-redteam3/run-ext4.sh` passes only when its three cases held, and did (`local/tmp/way-release3/w13/rt3-run1.log`). Host fixtures that fail on the code before the fix, the audit command on a disk with this file included, are in `tests/way-release/audit-test.py` (`local/tmp/way-release3/w13/before-parts.log` and `before-images.log` for the failures before, `audit-test-after.log` after). The audit of the real release image still ends with no refused row and reads its root filesystem in about a second (`local/tmp/way-release3/w13/all-run1.log`).

## What held

- With `CONFIG_USER_NS=y`, the existing guest battery minted an agent, entered a user and mount namespace, and still got refusals for signalling and perf observation of another principal. The two `lsm/agent-userns` verdicts are in `local/tmp/way-redteam3/rt/way-redteam3-routes.log`.
- With AF_ALG enabled, a newly minted agent's request for `algif-wayrt3` was refused by `kernel_module_request`. The guest probe checked the kernel audit record for the child's PID, agent flag, refusal kind and module name; it did not infer a verdict from AF_ALG's translated `bind` errno. Reproduce with `sh tests/way-redteam3/run-alg.sh` (`local/tmp/way-redteam3/alg-job.log`). The older battery still printed `NOTRUN` for its AF_ALG case because that case judges only the `bind` errno.
- The expanded red-team battery completed with `failed=0`, and its outside judge passed. It exercised the wave-12 kexec, fanotify, connector and peer paths on the private variant, as well as consent and audit cases. It made no new open finding. The full serial log is `local/tmp/way-redteam3/rt/way-redteam3-routes.log`.
- A direct connector-group join after mint was refused. A group joined before mint remained readable by the agent: the guest matched a real fork event from a different principal. This is the pre-mint descriptor boundary already stated in `docs/interfaces/way-lsm.md`; it is **not** a new finding. Reproduce with `sh tests/way-redteam3/run.sh` (`local/tmp/way-redteam3/connector-job.log`).
- `sh tests/way-lsm/run.sh normal`, `sh tests/way-audit/run.sh notpm`, and `sh tests/way-consent/run.sh normal` all returned `run-vm: PASS` on the same private kernel variant. The no-TPM audit run was intentionally unanchored.

## What was not proved

The full ticket table remained behind the waiting/rate limits in the earlier battery; its `consent/table` case was `NOTRUN`. The decision-core extreme-state and queue cases remained `NOTRUN` because this variant had no bound model. Unknown-format `exec` did not expose a binfmt module request, so that prior case remained `NOTRUN`. Store-sealed engine attacks, open-by-handle into tracefs, the graphical two-user card hand-back, runbooks, signed-model release images, multi-key quote pinning, and a complete release audit of an installed image were not exercised by this pass. The ext4 finding is a component-level guest reproduction, not a measured full-image audit duration.

## Build and run record

All paths below are relative to the repository root. The private build used `linux/` main, the standard dev, LSM, consent, store, SAK and red-team fragments, plus `tests/way-redteam3/kernel.config`; `WL_KERNEL_OUT=local/build/kernel-way-redteam3` and `WL_JOBS=8`. Every build and guest command was launched detached with default signal handling and waited on. Disk checks before each build or guest run showed 17–18% use of the drive that holds the repository, below the 85% stop threshold.

| Command | Result | Log |
|---|---|---|
| `sh tools/build-kernel.sh dev` with the fragments and output above | PASS | `local/tmp/way-redteam3/build.log` |
| `sh tests/way-redteam/run-rt.sh normal` with the private output and private `WL_RT_RT_SCRATCH`, `WL_RT_SCRATCH`, `WL_RT_NAME` | PASS; `judge: PASS (rt)` | `local/tmp/way-redteam3/routes-job.log`, `local/tmp/way-redteam3/rt/way-redteam3-routes.log` |
| `sh tests/way-redteam3/run-alg.sh` | PASS; audit refusal observed | `local/tmp/way-redteam3/alg-job.log` |
| `sh tests/way-redteam3/run-ext4.sh` | First attempt: fixture failed, wrong instance payload directory (`WAY-TEST exit=2`); corrected and ran twice, both reproducing RT3-1 | `local/tmp/way-redteam3/ext4-job.log`, `ext4-job2.log`, `ext4-job3.log` in the same directory; instance `results/output.log` for the first attempt |
| `sh tests/way-redteam3/run.sh` | First attempt: payload compile failed because the fork's `lsm.h` was not staged; corrected and ran twice, final run PASS with the documented-boundary line | `local/tmp/way-redteam3/job.log`, `local/tmp/way-redteam3/connector-job.log` |
| `sh tests/way-lsm/run.sh normal` with private output | PASS | `local/tmp/way-redteam3/regress/lsm.log` |
| `sh tests/way-audit/run.sh notpm` with private output | PASS, UNANCHORED as intended | `local/tmp/way-redteam3/regress/audit.log` |
| `sh tests/way-consent/run.sh normal` with private output | PASS | `local/tmp/way-redteam3/regress/consent.log` |

The C payloads compiled with `gcc -static -O2 -Wall -Wextra -Werror`; Python and shell payloads executed in guests. There were no guest failure or kernel-splat markers in the final runs. The instance runner removed each throwaway virtual disk after its run. The unit removed its private kernel output, initramfs images and copied payload staging after retaining logs; no private test key was created.
