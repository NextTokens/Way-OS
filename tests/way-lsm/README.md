# Tests of the `way` security module

The interface under test is described in `docs/interfaces/way-lsm.md`.

Everything here runs **inside the development guest**, as root, started by the guest's init.
Nothing is loaded into or changed on the machine that builds it: the host only compiles a
static program and boots a virtual machine through `tools/run-vm.sh`.

## Run

Without `WL_KERNEL_OUT` the suite boots the dev variant of `kernel/variants.conf`, which
`tools/kernel-variant.sh` builds from `main` in `linux/` in the Debian builder guest into
`local/build/kernel-dev-guest` when absent:

```sh
sh tests/way-lsm/run.sh normal
```

It passes when the last line is `run-vm: PASS`. Each test prints `WAY-LSMTEST ok <name>` or
`WAY-LSMTEST FAILED <name> (file:line): <what>`.

The KUnit suites (`way`, the rules of a principal, and `way_audit_limit`, the accounts of the
audit chain's limit) need their own build with the test fragment, the lsm-test variant
(`local/build/kernel-lsm-test-guest`), built the same way. That fragment is the only one that builds
KUnit itself; no other variant, the product kernels included, runs KUnit suites at boot:

```sh
sh tests/way-lsm/run.sh kunit
```

A third mode boots the normal image with an `lsm=` list that leaves `way` out and checks that
the module is then absent (not listed, no `/dev/way`, no principal to read):

```sh
WL_KERNEL_SRC=$PWD/linux sh tests/way-lsm/run.sh off
```

A fourth mode runs the route tests of `guest/t_routes.c`, `guest/t_handed.c` and `guest/t_credentials.c` alone on the red-team kernel (the
`redteam` variant), which builds `kexec_file_load` and fanotify; the normal image has neither, so
there the kexec and fanotify tests only say that they were not judged. In this mode a route that is missing
fails the run:

```sh
sh tests/way-lsm/run.sh routes
```

The guest program (`way_guest`) also has a `--taskctx` mode that no runner calls: it runs only
the two ring cases of `guest/t_credentials.c`, `mint_refuses_an_inherited_sqpoll_ring` and
`mint_refuses_a_task_context_only_ring`, and exits 0 only when both pass. It was run by hand on a
kernel from before the task-context rule, where the first passed and the second failed; that
fail-before evidence is kept outside the repository. To run it, boot a guest whose payload's
`test.sh` calls `/way/way_guest --taskctx` (see `tools/mk-initramfs.sh` and `WL_GUEST_PAYLOAD`).

`run.sh` packs an initramfs named after the mode (`way-lsm`, `way-lsm-test`, `way-lsm-off`,
`way-lsm-routes`), so it does not replace the development guest's `initramfs-dev`.

## What is here

| File | What |
|---|---|
| `build.sh` | Host: compiles the program against this fork's `linux/way.h` and `linux/lsm.h`, and gathers the payload |
| `run.sh` | Host: payload, initramfs, guest |
| `test.sh` | Guest entry (`/way/test.sh`). `normal`: the image must carry no KUnit at all (`# CONFIG_KUNIT is not set` in `/proc/config.gz`, no `/sys/kernel/debug/kunit`). `kunit`: the suites `way` and `way_audit_limit` must have passed at boot. Both then run the program. `off`: the module must be absent. `routes`: the program's route tests alone |
| `modprobe-log.sh` | Guest: stands in for the module loader during one test and records what the kernel asked for |
| `guest/way_sys.h` | The interface as a program uses it |
| `guest/harness.[ch]` | Expectations, children that are or are not agents |
| `guest/t_attr.c` | The module is listed; the first process holds every right; get and set follow the LSM calls; DROP cannot be undone, also after fork and exec; MINT_AGENT needs the right and a single thread, gives distinct ids, and its result cannot mint; a set-uid program keeps the principal |
| `guest/t_enforce.c` | An agent cannot load a module, make the kernel request one, use `bpf`, trace or signal another principal (also through a file's I/O signal owner); a real attempt is written to the kernel log and a routine look at `/proc` is not |
| `guest/t_routes.c` | An agent that kept every capability cannot join the process events connector, take a loaded kexec image away (`kexec_file_load` with `KEXEC_FILE_UNLOAD`), or be told by a fanotify group who opened a file or be handed the file; each refusal is on the audit chain, and plain root gets through each |
| `guest/t_handed.c` | A fanotify group plain root made, sent to an agent or held from before minting: the read names no other process and carries no file or pidfd, including the exact sentinels with `FAN_REPORT_FD_ERROR`; the agent gets no permission event, cannot answer one or remove marks, and a root holder lets a waiting open through. A non-agent personality registered on the agent's post-mint ring is refused before fanotify use and for new `/dev/kmsg` and `/proc/kmsg` opens; the agent's own personality reads only reduced fanotify content. Runs in `routes` mode; `guest/routes.h` has the shared helpers |
| `guest/t_credentials.c` | On the earlier SQPOLL-only rule, a pre-mint drained open on a plain ring ran after minting and gave the agent a readable `/dev/kmsg` descriptor. A second measured leak kept only the creator's task-context node while another task held the ring. The test now checks that the pending open does not run after minting during ring teardown and refusal for descriptor-only, mapping-only, registered index plus task context, fork, exec and SQPOLL holders. The mapping-only case enforces a rule without a measured leak. Release controls retry mint at most 100 times about 1 ms apart; exhausting the bound fails the test (highest observed retry count: 16). An agent cannot read, newly mmap or ioctl a kept or handed perf event, including `PERF_EVENT_IOC_SET_BPF`; plain root controls read, reset and map. Only `RESET` has a root ioctl control; every other ioctl-table row shows refusal at the hook before later argument handling, without claiming the root command succeeds. Direct agent perf open is refused. The foreign-personality case and the new perf cases (new mmap and the ioctl table beyond `RESET`) are regression tests, without a fail-before claim. Kept and handed perf `READ` and `RESET` had fail-before evidence in round two |
| `guest/t_peer.c` | `/dev/way` returns a peer's principal, also for a socket peer that lies about itself, and fails cleanly on a bad descriptor |

## How the tests are judged

- From outside: the program uses only system calls and `/dev/way`, and looks at what the
  kernel then allows or refuses.
- Every refusal has a control: the same action by a process that is not an agent must
  succeed. Both run as root with every capability, so the principal is the only difference.
- Where an agent is held to its own principal, the test also shows that the action works
  inside the principal, and that a process that is not an agent may still do it to an agent.
- One rule cannot be reached from user space: refusing `PTRACE_TRACEME` when the parent is an
  agent of another principal. A task and its parent can only differ that way if the parent is
  not an agent. The rule's decision function is covered by the KUnit suite.
