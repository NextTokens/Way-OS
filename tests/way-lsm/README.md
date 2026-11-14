# Tests of the `way` security module

The interface under test is described in `docs/interfaces/way-lsm.md`.

Everything here runs **inside the development guest**, as root, started by the guest's init.
Nothing is loaded into or changed on the machine that builds it: the host only compiles a
static program and boots a virtual machine through `tools/run-vm.sh`.

## Run

Build the kernel once (replace the source path with `linux/` once the branch is merged):

```sh
WL_KERNEL_SRC=$PWD/.worktrees/way-lsm WL_KERNEL_OUT=$PWD/local/build/kernel-way-lsm \
WL_KERNEL_FRAGMENTS=$PWD/kernel/configs/way-lsm.config sh tools/build-kernel.sh dev
```

then

```sh
WL_KERNEL_SRC=$PWD/.worktrees/way-lsm sh tests/way-lsm/run.sh normal
```

It passes when the last line is `run-vm: PASS`. Each test prints `WAY-LSMTEST ok <name>` or
`WAY-LSMTEST FAILED <name> (file:line): <what>`.

The KUnit suite needs its own build, with the test fragment added, in its own directory:

```sh
WL_KERNEL_SRC=$PWD/.worktrees/way-lsm WL_KERNEL_OUT=$PWD/local/build/kernel-way-lsm-test \
WL_KERNEL_FRAGMENTS="$PWD/kernel/configs/way-lsm.config $PWD/kernel/configs/way-lsm-test.config" \
    sh tools/build-kernel.sh dev
WL_KERNEL_SRC=$PWD/.worktrees/way-lsm sh tests/way-lsm/run.sh kunit
```

A third mode boots the normal image with an `lsm=` list that leaves `way` out and checks that
the module is then absent (not listed, no `/dev/way`, no principal to read):

```sh
WL_KERNEL_SRC=$PWD/.worktrees/way-lsm sh tests/way-lsm/run.sh off
```

`run.sh` packs an initramfs named after the mode (`way-lsm`, `way-lsm-test`, `way-lsm-off`),
so it does not replace the development guest's `initramfs-dev`.

## What is here

| File | What |
|---|---|
| `build.sh` | Host: compiles the program against this fork's `linux/way.h` and `linux/lsm.h`, and gathers the payload |
| `run.sh` | Host: payload, initramfs, guest |
| `test.sh` | Guest entry (`/way/test.sh`). `normal`: the image must carry no KUnit suite. `kunit`: the suite `way` must have passed at boot. Both then run the program. `off`: the module must be absent |
| `modprobe-log.sh` | Guest: stands in for the module loader during one test and records what the kernel asked for |
| `guest/way_sys.h` | The interface as a program uses it |
| `guest/harness.[ch]` | Expectations, children that are or are not agents |
| `guest/t_attr.c` | The module is listed; the first process holds every right; get and set follow the LSM calls; DROP cannot be undone, also after fork and exec; MINT_AGENT needs the right and a single thread, gives distinct ids, and its result cannot mint; a set-uid program keeps the principal |
| `guest/t_enforce.c` | An agent cannot load a module, make the kernel request one, use `bpf`, trace or signal another principal (also through a file's I/O signal owner); a real attempt is written to the kernel log and a routine look at `/proc` is not |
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
