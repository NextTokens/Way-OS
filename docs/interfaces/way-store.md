# Verified model store and purgeable CPU buffers

`CONFIG_WAY_STORE=y`, kernel branch `main`, code in `drivers/way/store/`.
The authoritative interfaces are `include/uapi/linux/way_store.h` and
`include/linux/way_store.h`. This is the CPU portion of W2. No GPU/NPU sharing,
hardware import or performance benefit is claimed.

## Authentication and trust

The store chooses **fs-verity builtin PKCS#7 signatures and a dedicated kernel
keyring**, rather than a mutable IPE policy. It requires SHA-256 fs-verity,
a nonempty builtin signature, and verification against `.way-store` on every
registration. Neither the filesystem's global `require_signatures` sysctl nor
an unsigned verity digest can authorize a model. All bytes are read through
the filesystem's verified read path before publication; bad data blocks give
EIO. Duplicate registrations also read the source, so an existing good copy
cannot hide corruption in a newly supplied descriptor.

A trusted boot administrator provisions X.509 public certificates into both
`.fs-verity` (needed by the upstream builtin-signature path) and `.way-store`,
then calls `WAY_STORE_SEAL`. The latter installs the kernel's permanent
reject-all-links restriction on the actual store keyring. Registration before
sealing is EPERM. Sealing is idempotent. A different user-created keyring with
the same name cannot replace the store's retained reference. Test keys are
created fresh under `local/tmp/way-store/keys/`; only public certificates and
signatures enter the guest. No private key is tracked or packed in the guest.

Threat boundary:

- Root **before provisioning/sealing** is trusted: it can add its own trust
  anchor or seal an empty ring and prevent service. This is not authenticated
  boot or a builtin production certificate distribution system.
- After sealing, ordinary root cannot add a new signer, replace a model's
  bytes under its signature, make unsigned content pass, or make a CPU store
  mapping writable. Changing `.fs-verity` or its sysctl does not change the
  store's sealed trust set. MODEL_ADMIN and MODEL_USE are checked even for root.
- Root can deny service by removing/revoking keys, damaging files or devices,
  consuming its allowed resources, or stopping users. Removing a signer does
  not revoke an already registered immutable snapshot.
- An attacker able to replace the boot kernel, load arbitrary privileged
  kernel code, or write kernel memory is outside this protection. Deployment
  needs a trusted boot chain and restrictions on those capabilities. Agents'
  module/BPF restrictions alone do not restrict ordinary root that way.

MODEL_USE may survive a root-started transition to a non-root effective uid
unless the launcher drops it. The PAM login hook drops it from ordinary login
sessions. GET, CREATE, RUN and QUERY need MODEL_USE; registration, LOAD and
other administrative requests need MODEL_ADMIN, which stays with root roles.
Who therefore still holds MODEL_USE on an installed image: every process that root
starts at a non-root uid without a login session and without a launcher that drops
it, the distribution's own services with `User=` among them. Such a process can read
the bytes of any live model (models are signed, immutable and readable by every
holder by design) and create buffers charged to itself; it cannot register, load or
replace a model.

## Descriptors and sharing

`/dev/way-store` has mode 0666. All control and object ioctls check the calling
thread's **current** rights, including inherited/transferred descriptors.
Native-endian, fixed-size arguments; magic `0xBD`. No 32-bit compat adapter yet.
New descriptors are O_CLOEXEC and returned as the ioctl's nonnegative result;
there is no copy-out after installation that could strand an undisclosed fd.

| Control ioctl | Argument | Required right | Result |
|---|---|---|---|
| SEAL, 1 | none | MODEL_ADMIN | 0 |
| REGISTER, 2 | `way_store_register`: s32 source fd, u32 flags=0 | MODEL_ADMIN | read-only model fd |
| GET, 3 | u64 model ID | MODEL_USE | another read-only fd |
| CREATE, 4 | u64 byte length | MODEL_USE | read/write KV fd, initially pinned once |

Models are generic signed bytes, not necessarily WAYM files. Sizes are 1 byte
through 256 MiB; there are at most 1024 live objects. A monotonically increasing
ID is never reused within a boot. IDs are valid only while a descriptor, VMA or
kernel reference keeps the object alive; the registry itself owns no reference.
GET exposes any live model to callers with MODEL_USE. KV buffers cannot be
looked up by ID; their descriptor must be inherited or transferred.

Identical verified digest/algorithm/length tuples share one store allocation,
including concurrent registration. Model construction is serialized; the
source file is released after the copy. Every reader faults the same page
array, and the engine borrows that array without a second weight allocation.
The source filesystem may separately cache its verified data and Merkle tree;
that reclaimable page cache is **not** a second permanent store allocation.
The first registration's cgroup pays for the shared allocation. Engine scratch
buffers are separate and charged to the engine-loading caller.

Model fds support read/pread, seek, INFO and read-only mmap. Writable and
executable mappings are refused, including later mprotect upgrades. Mapping
length and offset must fit the page-rounded object; the final page is zero
padded. A mapping retains the object after its fd is closed. Model contents
never change. No dma-buf fd is returned.

Rights are checked on mmap and faults as well as read and ioctls. Already
faulted memory is not revoked by dropping a right or minting an agent; fork
can inherit readable PTEs. As with the LSM's other existing resources, a
supervisor must unmap/close resources before minting an untrusted child.
MODEL_USE is a permission to obtain/access bytes, not a retroactive erasure.

`way_store_info` is 72 bytes: u64 id, bytes, resident bytes and purge count;
u32 state and pin count; 32-byte fs-verity digest (zero for KV). Resident bytes
are page-rounded backing owned by this object, not metadata, source page
cache, users' page tables or engine scratch.

## Purgeable buffers

| Object ioctl | Argument | Meaning |
|---|---|---|
| INFO, 5 | output `way_store_info` | Snapshot under the object lock |
| PIN, 6 | none | Increment pins; return 0 if preserved, **1 if purged and recreated** |
| UNPIN, 7 | none | Decrement pins; last pin makes the object idle |

States: MODEL=0, IN_USE=1, IDLE=2, PURGED=3. Pin count overflow is EOVERFLOW;
unpinning an unpinned object is EINVAL, without a transition. Pinning a purged
object allocates zeroed backing; ENOMEM leaves it purged and unpinned. The
caller must rebuild the cache after a return of 1. Pins are counted cooperative
leases among holders of the same fd, not per-thread capabilities. Transfer
only to callers trusted to balance those leases. Every operation needs
MODEL_USE; the creating principal remains the accounting/audit owner.

KV supports read/pread, write/pwrite and seek **while pinned**. Idle/purged I/O
returns EBUSY. KV mmap is EOPNOTSUPP: this first CPU interface deliberately
uses pinned I/O, avoiding stale writable mappings across purge. Future mapped
KV must add lease-bound fault handling and revoke PTEs before releasing pages.

The memcg-aware shrinker considers only idle objects old enough for
`way_store.idle_ms` (boot parameter, default **3000 ms**, read-only afterwards).
It chooses oldest touch first, with ID breaking equal-time ties. Pin and unpin
both update the timestamp. Future timestamps are protected. Counted pins and
recently used idle buffers survive reclaim. A per-object mutex serializes
I/O, pinning and purge; reclaim only try-locks, avoiding recursive allocation
or user-fault deadlocks. Reclaim accounts actual freed backing pages, never
merely removed registry entries.

Backing pages and object/page-array metadata use memory-cgroup accounting. Refill explicitly
charges the original owner even if the pinning task moved to another cgroup.
A removed owner's kernel-memory charges and reclaim eligibility follow its
online ancestor. Ancestor/node shrinker bits remain set so cold buffers remain
visible after aging or cgroup removal. Global reclaim considers every owner;
local pressure does not purge unrelated live cgroups' buffers.

## Engine integration

`WAY_ENGINE_LOAD_STORE = _IOW(0xBE, 5, struct way_engine_load_store)` takes an
s32 store fd and u32 flags=0. It requires MODEL_ADMIN and MODEL_USE, validates
the WAYM format using the existing engine validator, and retains the store
reference in the immutable model snapshot. The existing 16 MiB engine limit
still applies. Wrong descriptor type is EBADF; a KV descriptor is EINVAL.
Failed load preserves the existing model. RUN and QUERY check MODEL_USE;
UNLOAD remains available for cleanup. Decision-core snapshots retain these
verified pages even after the loading engine file closes. DECIDE continues
to authorize calls through administrator-bound models without granting raw
MODEL_USE to those callers.

With the store configured, the legacy user-buffer WAY_ENGINE_LOAD returns
EPERM by default. **Only** `CONFIG_WAY_ENGINE_TEST` builds have the read-only
`allow_unverified=1` module parameter for the existing malformed/unsigned
engine fixtures and legacy decision tests. Normal store builds contain no
such bypass. The store's own tests run without this opt-in and check raw-load
refusal. A kernel without the store preserves the old engine API behavior.

Kernel callers can use:

```c
int way_store_model_get(struct file *, struct way_store_object **,
                        const void **bytes, size_t *len);
void way_store_model_put(struct way_store_object *);
```

GET checks MODEL_USE and descriptor provenance, returning an owning reference
and immutable contiguous virtual view. PUT consumes the reference. These are
GPL-only exports and process-context APIs. The engine change also exports
`way_cred_principal` and `way_cred_has_right` GPL-only so its C adapter can
check the same current-credential authority as the built-in store.

## Audit

Kinds in `way_store.h`: LOAD=0x80, REFUSE=0x81, RELEASE=0x82, PURGE=0x83,
CREATE=0x84. Payload `way_store_record` is 64 little-endian bytes: u64 ID,
bytes, purges; u32 operation and reserved=0; 32-byte digest. No model bytes,
user addresses, signing keys or filenames are logged. LOAD includes duplicate
registration; RELEASE means the last owning reference left. Malformed ioctl
layouts are caller errors, not successful governance decisions.

Load/create require audit admission before publication. Refusals, release and
purge use the chain's per-principal limiter; throttling never prevents denial,
cleanup or reclaim. Suppressed events become GAP counts. Purge/release name
the original owner as subject; the chain's actor fields identify the task
actually performing the close/reclaim, which can differ from the owner.
Without a guest TPM, hashes validate but history remains explicitly unanchored.

## Implementation boundary and accelerator work

`logic.rs` is unchanged between kernel and host tests: verification
prerequisites, pin state, recent-use guard and oldest-first comparison. The
control front end and ioctl decoding are Rust. C adapters handle fs-verity,
PKCS#7/keyrings, anonymous descriptor construction, VMA faults, page-array
vmap and owner-cgroup charging, and shrinker registration/traversal. This base
has no complete Rust wrappers for those combined lifetimes. No upstream
filesystem, reclaim or DMA driver is patched. Victim rules record their origin
in WayOS `kernel/ai/kv_cache.c` at `a581659e`; no old source tree is a build input.

A model page vector and owning reference can back a future dma-buf exporter.
That exporter must map the page array, never treat its vmap address as a DMA
address.
A generic dma-buf does **not** enforce read-only device access: DMA direction
alone cannot stop an importer writing its mapping. This unit therefore does
not export one without an importer and hardware to enforce/test that promise.
GPU/NPU work must supply scatter-gather mapping, attachment and module
lifetimes, IOMMU/read-only enforcement or a documented trusted-importer
boundary, cache coherency and fences, owner accounting, and teardown while
CPU/engine users still hold references. Purgeable DMA buffers additionally
need device pins, fence completion before unpin, and invalidation/rebind after
purge. The current CPU page ownership is the starting point, not an already
validated DMA contract.

On shared-memory hardware first measure stock-kernel CPU/GPU/NPU sharing.
Then compare physical-page identity, total memory and per-cgroup charges
across simultaneous CPU/GPU/NPU consumers; test write denial, device reset,
attachment teardown, coherency in both directions for KV, pin/fence races,
coldest-first pressure reclaim and zero/refill notification after purge.
Measure workloads and scheduling latency against the stock path before
claiming benefit. None of these hardware gates is covered by QEMU.

## Reproduction

Run from the outer repository root, as an ordinary user:

```sh
export TMPDIR="$PWD/local/tmp/way-store"
mkdir -p "$TMPDIR"
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC="$PWD/linux"
sh hosttests/way-store/run.sh
export WL_KERNEL_OUT=$(sh tools/kernel-variant.sh store)   # built from main when absent
sh tests/way-store/run.sh
sh tests/way-store/regressions.sh
```

The engine fragment includes its separate test module. For a normal image,
use a fresh output directory and only `way-store.config` with the dev fragment.
The tests generate signatures with existing OpenSSL and a private ext4 image
with existing mkfs.ext4; no package is installed. Only the guest mounts it,
loads modules, provisions keyrings, writes cgroup controls or corrupts a block.
Host compilation and host logic tests use unit scratch. Existing regression
harnesses are copied with private paths and initramfs names; their source
assertions are unchanged. Engine/decision fixture module loads explicitly
opt into the test-only legacy loader, including the engine's initial reload.

Evidence is printed as WAY-STORE lines and saved in
`local/tmp/way-store/guest.log`; existing-suite output is in
`local/tmp/way-store/regressions/`. Four simultaneous 4 MiB mappings measured
16,384 KiB summed RSS and **4,096 KiB summed PSS**. Ten signed models passed
**2,000 golden cases** with no mismatches. Tests cover unsigned/altered/wrong-key
refusal, immutable mappings, current rights and an agent without MODEL_USE,
verified decision bindings, source-block corruption, counted pins, actual
memory.max pressure, coldest-first records, warm/in-use survival, unrelated
cgroup survival, owner-charged refill, throttled purge/GAP records, and removed
owner reclamation. No test code is built into the normal store implementation.

The final regression run passed way-lsm normal (19 tests), way-audit notpm
(16 tests, explicitly UNANCHORED), way-consent normal (8 tests), way-decide
(17 cases), and all three engine functional passes (21 models/2,108 golden
cases and 47 malformed files per pass). The engine passes use slice settings
4096, 0 and 1 and report no kernel warnings or engine log noise. Seven shared
Rust host tests and clippy pass. The limiter test reclaimed all 96 buffers
while 96 purge records were rate-limited; GAP records accounted for the loss.

A separate fresh dev+store build with `CONFIG_WAY_ENGINE_TEST` disabled also
built without warnings and passed the full store guest suite. Symbol inspection
confirmed that its engine module contains no `allow_unverified` parameter.
The guest harness rejects kernel warnings, oopses, stalls and Rust panics.
Concise, path-neutral evidence is tracked in
[`tests/way-store/results/20261114.log`](../../tests/way-store/results/20261114.log).
