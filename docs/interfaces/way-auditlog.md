# Persistent Way audit journal

`services/auditlog/` adds a Rust collector and verifier, with a small C adapter for
Linux ioctls, signals, file locking and TPM2 PCR_Read/CreatePrimary/Quote. SHA-256
for journal frames uses the existing independent implementation in
`services/compat/sha256.c`; RSA quote verification links the distribution's static
OpenSSL library. No crate downloads, kernel changes, or test code in the kernel image are needed.
The first validated kernel is `way` at `dc080d59b0c51e0e78331a1c64f09a4e57ecd172`.

## Processes and authority

The `way-auditlog.service` runs as the dedicated `way-auditlog` system user with
no Linux capabilities and a private `StateDirectory`. Its two processes are:

| Process | Way rights | Purpose |
|---|---|---|
| `way-auditlog link LOG` (`ExecStartPre`) | AUDIT_READ + AUDIT_WRITE (`0x180`) | Once per boot, emit the previous boot's saved head as the first USER record. Read authority is needed to detect a previous successful EMIT after a crash. |
| `way-auditlog collect LOG` (`ExecStart`) | AUDIT_READ only (`0x80`) | Continuously copy records, create the restricted TPM key and quote checkpoints. It never calls EMIT. |

Both drop and check their exact rights before opening the archive. The short-lived
helper exits before the daemon starts; its write right is not inherited by the
daemon. Ordinary users and agents have no access to the service user. PID 1 and
distribution root remain trusted administrators, as in W1.

The default file is `/var/lib/way-auditlog/audit.wal`, owned by the service user,
mode 0600, in a 0700 directory. The program rejects a symlink, a non-regular file,
a hard-linked file, wrong ownership, or wrong permissions. An exclusive `flock`
prevents two writers. Collector startup makes up to 100 lock attempts separated
by one millisecond so a verifier's brief shared-lock probe cannot abort a restart.
All journal writes use `O_APPEND`; there is no truncate,
rewrite, rotation, or record removal operation. The systemd unit uses `ProtectSystem=strict` with its state directory writable
and a private temporary directory. Root can bypass these permissions; detection is described
below, rather than claiming root cannot edit a disk.

The distribution integration files are alongside the source:

- `way-auditlog.sysusers`: create the dedicated account.
- `way-auditlog.service`: install as a system service, with the binary at
  `/usr/lib/way-auditlog/way-auditlog`.
- `70-way-auditlog.rules`: give the service group access to `/dev/tpmrm*`.

These are **guest/image integration files**, never installed on the development
host. The instance payload creates the account, starts the service, and supplies
its TPM emulator entirely inside the guest.

The resource manager requires an O_RDWR descriptor for PCR_Read, although the
command reads only. The adapter exposes no PCR_Extend. Device permission itself
cannot limit a compromised collector to PCR_Read; it could damage the current
anchor by extending the PCR, which verification detects. This is the existing
TPM-device limitation of W1, not an extra Way right.

## Startup, collection, and restart

Install and order the service before **every producer of USER records**. The unit
includes the W1 plane, gate, session and broker in its `Before=` list. Future
writers must add an equivalent ordering dependency and ensure the collector is
started. Reverse stop ordering lets those writers finish before the collector.
Kernel governance events may precede the helper; CHAIN_START remains record 1.

The helper reports an ordering violation if another payload is already the first USER record,
then lets collection proceed with an unknown-link verdict. It checks again after EMIT to detect a race. It recognizes its earlier identical
USER record if it crashed after EMIT but before collection. Once the link is on
disk it need not remain in the ring. Starting collection after CHAIN_START or the
first USER has left the ring records a collector gap and a partial boot; their
contents cannot be reconstructed by a reader.

The daemon reads up to 64 kernel entries at a time and polls every 10 ms when
caught up. It validates and appends each frame, then calls `fdatasync` once
for that drained batch; a collector GAP is synced before it continues. A
checkpoint follows only durable drained records. Its CHECKPOINT, optional KEY,
PCRS and QUOTE frames are synced together after validation. On restart it verifies the
journal and resumes at the last stored kernel sequence plus one, in the same
boot. There is no separate cursor that could get ahead of the file. Complete
frames surviving a process crash are accepted once; records from an unfinished
frame are read again from the kernel. A complete PCRS without a following QUOTE
leaves its checkpoint unquoted. The collector validates a frame against its
in-memory verifier before appending it, so its own rejected transitions are
never made durable.

After a process crash within a batch, complete surviving frames are replayed
once. After power loss, the unsynced write may leave a truncated prefix, or
zero-filled slots at the end of the file. The collector accepts only a zero-only
suffix of at most 68 slots before the file's end. If no checkpoint exists earlier,
the first zero slot must also be within the first 64 slots of the journal.
The scanner cannot prove which checkpoint was the last durable flush. A durable
repair intent is written before the zero tail is replaced with a `WALZERO1` RECOVERY
frame. That frame records the WAL slot interval that may have held lost records;
the collector starts again from the last surviving kernel record. A nonzero
suffix after a zero slot or a larger zero region fails closed. For a zero gap
followed by valid frames, preserve the WAL and its `.repair` file for diagnosis;
restore a trusted backup or use a separately reviewed manual recovery procedure.
Do not discard the surviving frames automatically. Power loss can
permanently lose up to one unsynced batch of records and the last second's
unquoted records; a new boot has no way to reread the old kernel ring. The
zero-tail RECOVERY marker makes that boot partial until a contiguous same-boot
record immediately follows it. Truncated frames follow the separate torn-tail
repair intent path below and leave their boot partial. Tests cut every slot
boundary and several byte offsets, zero-fill four points inside a batch, and
interrupt zero-tail repair at each durable step.

`WALZERO1` makes the boot preceding the marker partial. The mark clears only
when the immediately following frame is a record from that same boot with the
next kernel sequence and a valid hash chain, proving that collection replayed
the full interval from the ring. A later boot retains the earlier boot's partial
verdict, including when both boots have valid quotes.
An exactly slot-aligned cut leaves no recovery marker, so the retained prefix
alone cannot show how many later records were lost. The verifier may report
`intact=yes` for that prefix; a missing orderly stop, a live head/PCR comparison,
or a later trusted reference supplies separate evidence, but cannot count an
unobserved previous-boot tail.

The guest load walk (`python3 tests/way-auditload/run.py baseline` and
`current`) sampled a shown card for ten seconds. The old per-frame sync
collector appended 105 frames; the batched collector appended 10 checkpoint
frames while the new presenter produced no poll records. In the current run,
a 2,048-event bulk producer grew the WAL by 2,083 frames in 3.048 seconds
(683 frames/s over producer and catch-up). After a 120-second ticket and three
consecutive cards, its journal reached kernel sequence 2,156 with zero GAPs.
This fixture has no TPM: structural verification reported `intact=yes`,
`gaps=0`, `anchored=none` and exit 2 as expected.

The follow-up matched 128-event sample used the same guest harness for both
variants: the old per-frame-sync collector appended 131 frames in 221 ms
(593 frames/s); the batched collector appended 133 in 226 ms (588 frames/s).
This instance boots its root disk with QEMU `cache=unsafe`, so these are harness
throughput observations. Batching throughput with a real flush remains unmeasured.
The current follow-up stress sample appended 2,081 frames in 3.045 seconds (683 frames/s)
and caught up at kernel sequence 2,286 with no GAP.

An incomplete final frame is preserved: a synced, private `.repair` intent records
its starting frame, predecessor digest, byte count and byte digest before any
padding is appended. Zero-padding and a RECOVERY frame are then appended and
synced. The intent is removed only after the descriptor is durable. On restart,
an outstanding intent makes the collector authenticate the preserved bytes,
truncate any incomplete or malformed repair suffix, rewrite and sync the
padding and descriptor, then remove the intent. If the descriptor was already
complete, it only clears the intent. A suffix beyond the repair bound is
refused before it is loaded into memory.
Recovery does not advance the kernel cursor. The verifier validates the saved
partial bytes and reports the recovery. Even when padding happens to complete
a valid hash, the intent prevents the collector from accepting it as a record.
Offline verification of an unfinished repair fails visibly until collection
resumes. Complete-frame corruption, write/sync errors and disk exhaustion still
fail visibly. The service does not discard evidence to repair such damage.
After storage is repaired, records still in the ring can be collected; an overrun
is counted. This is not a promise of recovery from arbitrary disk/controller
failure, nor of retention once both durable storage and the ring have lost data.

When `STATUS.oldest_seq` is past the next required sequence, the daemon appends a
collector GAP containing that exact missing interval and the kernel's raw status.
This includes the kernel's `dropped` and `dropped_unstated` counts. If the ring moves
between STATUS and READ, it retries and records the new interval rather than
silently skipping. Native kernel GAP records are also copied unchanged. These
count different things:

- **Collector gaps** count records overwritten in the ring before collection.
- **Kernel gaps** count events refused admission by the kernel's per-principal
  rate limit; those events never became individually numbered records.

A gap resets the visible hash predecessor to the kernel's `oldest_prev_hash` and
marks that boot partial. This value does not authenticate the missing history.
No boot with a collector gap is reported fully anchored, even if its retained
suffix agrees with the live PCR.
When a gap covers an ANCHOR, a later checkpoint may adopt the kernel's anchor
counters and expected PCR as an explicitly partial observation. The gap remains
counted and cannot regain an intact or fully quoted verdict.

## Disk format, version 1

All integers are little endian. The current Linux ABI adapter targets x86-64;
it asserts 192-byte `way_audit_status` and 352-byte `way_audit_entry` layouts.
Unknown versions, frame kinds, sizes or nonzero frame padding are rejected.
The journal is a sequence of 512-byte frames:

| Offset | Size | Field |
|---|---:|---|
| 0 | 8 | ASCII `WAYLOG01` |
| 8 | 4 | frame type |
| 12 | 4 | payload length, at most 424 |
| 16 | 8 | physical frame index, from zero |
| 24 | 32 | previous valid frame's digest; zero for the first |
| 56 | 424 | payload followed by zero padding |
| 480 | 32 | SHA-256 of bytes 0 through 479 |

Frame payloads:

| Type | Length | Payload |
|---|---:|---|
| 1 RECORD | 352 | Kernel record and its kernel hash, verbatim. Each normal boot starts with its CHAIN_START, preserving boot id, release and PCR index. |
| 2 GAP | 200 | First missing sequence (u64), then kernel status (192 bytes). Last missing sequence is `status.oldest_seq - 1`; the status contains the next visible record's predecessor hash. |
| 3 CHECKPOINT | 232 | Kernel status, PCR_Read result (32 bytes), negative errno or zero (i32), reason (u32: 0 periodic, 1 orderly stop). |
| 4 RECOVERY | 24, 40 or 36 | A 24-byte zero-tail descriptor is `WALZERO1`, start frame index (u64), zero-filled byte count (u32), and ceiling of that count in 512-byte record slots (u32). Torn-tail descriptors are preserved byte count (u32), original torn byte count (u32), then SHA-256 of the original bytes; both counts match and are 1..511. Earlier 36-byte single-slot torn descriptors remain readable. |
| 5 KEY | 256 | RSA-2048 attestation public modulus, exponent 65537; written once per boot on first successful quote. |
| 6 PCRS | 4 + 32 per selected PCR | Little-endian u32 PCR mask, then SHA-256 PCR values in ascending index order. Immediately precedes its QUOTE when the quote append completed; a crash may leave it orphaned. |
| 7 QUOTE | 6 + attestation length + 256 | Little-endian PCR mask and u16 attestation length, TPM2 attestation bytes, RSA-2048 RSASSA/SHA-256 signature. |

The torn slot consumes a physical index but contains no accepted frame.
Its RECOVERY chains from the valid frame before it and is checked against the
retained bytes before a scanner interprets that slot. A descriptor cannot wrap
another complete frame. Zero-tail repair instead truncates only the verified
zero suffix after a durable intent, then puts its RECOVERY at the first lost
slot. The descriptor reports an upper bound because zero bytes cannot reveal
which slots held RECORD frames. The verifier reports this in `recoveries`;
unrecovered kernel records can be counted as a GAP only if the old ring is
still available.

The **first USER payload** of each boot is 128 bytes:

| Offset | Size | Field |
|---|---:|---|
| 0 | 8 | ASCII `WALINK01` |
| 8 | 16 | Previous collected boot id |
| 24 | 8 | Previous boot's last saved kernel sequence |
| 32 | 32 | Its kernel head hash |
| 64 | 32 | Last successfully observed PCR value of that boot |
| 96 | 32 | Last journal frame digest before the new boot |

All fields after the magic are zero for the archive's first boot. The new kernel
stamps and hashes this payload and eventually extends the chain into the current
PCR. Linking the journal digest additionally binds previous checkpoints, gap
metadata and recovery descriptors, rather than binding only kernel records.

Once per second, and on SIGTERM/SIGINT, the collector drains the ring and samples
STATUS, PCR_Read, STATUS. It writes a checkpoint when the status is unchanged
and the saved head matches. A PCR mismatch is retained in an unquoted checkpoint
and receives a weak verdict. A racing worker extension is retried with fresh
status and PCR samples and bounded backoff. TPM or quote failures also leave an
unquoted checkpoint. Stop waits for pending extensions
and reports failure if it cannot obtain a settled checkpoint; systemd imposes a
15-second stop limit. An unsettled shutdown quote falls back to an unquoted
checkpoint after one attempt. A checkpoint records TPM absence/read errors explicitly.

## Verification and guarantees

```
way-auditlog verify /var/lib/way-auditlog/audit.wal
way-auditlog verify /var/lib/way-auditlog/audit.wal --live
```

Offline verification opens the WAL and refuses a sibling `.repair` intent, which
marks an unfinished repair. Copy both files when moving a live archive. Live verification must run **inside the
Way guest**, with AUDIT_READ and access to that guest's TPM resource manager. Stop
or quiesce producers and the collector before a final live check; otherwise a
moving live head can produce an explicit stale/busy result. Do not launch a fresh
rights-dropping wrapper after stopping collection: that DROP itself adds a record.
The instance test controller already holds AUDIT_READ and reads without dropping.

Live verification reads the journal once, then reads only appended frames on
each retry while sampling STATUS/PCR/STATUS. Before returning, it scans the
same prefix once more to catch edits to already read frames. It allows
five seconds without journal progress, extending that window when the collector's
exclusive lock shows it is running and the journal boot, sequence, or anchored
count advances. A 60-second hard cap bounds steady catch-up. It also retries a
moving sample or an in-flight anchor with a differing PCR. The cap is 60 seconds
plus the time of the initial and final full scans.

While the collector runs, a kernel head still ahead when the wait expires is
collector lag. The journal is then a prefix of the kernel's history, so its head
and PCR cannot be compared with the live ones; what the kernel itself reports
still must agree with it. The kernel's anchor count must not be below the
journal's; with equal counts, the kernel's expected PCR must be the journal's;
the kernel's anchor break and dropped-event counts must not be below the
journal's; with the kernel anchored, the register must hold the kernel's expected value (an
extension between the two status reads looks like a difference for a moment, so
a differing register is sampled ten more times, 100 ms apart, before it is
refused). Any disagreement is a refusal (exit 1). The kernel's dropped-event
count is compared with the journal's whether or not the collector lags: it must
not be below the last checkpoint's count nor below the drops the journal's kernel
GAP records state, including GAPs written after the last checkpoint. Every other
check then runs as without lag: a structural refusal stays exit 1 and anything
that weakens the journal (missing or dropped records, breaks, a recorded failed
anchor extension, an incomplete boot link, no anchor this boot, a failing kernel
extension, an untrusted quote) stays exit 2, and so
does an anchor break or dropped event the kernel counts but the journal has not
reached yet (a caught-up journal would record it as weak), its
reasons followed by `collector lag`. Only when lag is the sole reason the check
did not verify does it end `INCONCLUSIVE` with `inconclusive: collector lag` on
stdout and exit status 3: never a pass and never a TPM mismatch.
If the active journal ends with an anchor still in flight at the retry cap,
an otherwise trusted, fully quoted prefix remains eligible for this lag-only
exit, including with `--require-quoted` and a supplied key pin. With
`--require-enrolled`, it remains exit 3 only when the quoted boot-chain digest
is in the supplied enrolment; an audit-only quote lacks that digest and is
refused with exit 1. The pending suffix is not called quoted and cannot produce
exit 0. A caught-up journal with
pending coverage remains incomplete (exit 2, or exit 1 with `--require-quoted`).
A recorded checkpoint without its verified quote, a key outside the supplied
pin set, or any other weak or refused evidence keeps its usual exit even while
the collector lags. The five-second idle limit and 60-second hard cap also
bound an anchor that never finishes.
An in-flight anchor and an anchor worker that has stopped making progress can
look the same to this check. Callers that retry exit 3 must bound their own
number of attempts or total elapsed time; each attempt can consume the full
60-second cap.

Anyone whose actions add records to the chain (an emit, or any governed
operation the module records, such as a refusal) can keep the chain moving or
the collector behind while a live check runs. That forces the check to end
failed (`live chain moved during verification`, exit 1) or inconclusive (exit
3) for up to the 60-second cap. It cannot force a pass: every exit but 0 is a
non-pass, and the walks treat both as failures.

Exit status of `verify`: 0 `VERIFIED`; 2 `INCOMPLETE/UNATTESTED`, with its named
reasons on stderr; 3 `INCONCLUSIVE`, live check inconclusive because of collector
lag alone; 1 any refusal or other live failure (`FAILED`); 64 a usage error. In
the image, `way-image-audit.service` runs `audit-check`, which ends its output
with `way-audit-check: exit=<status>`; the unit treats 2 and 3 as completed runs
and writes stdout and stderr to `/run/way-image/audit.txt`. `way-audit-check`
starts the unit, prints that file and exits with the verifier's status (1 when
the unit could not run). The image, seat, Secure Boot and agentic walks report
exit 3 as a failure named collector lag (`tests/way-image/audit_check_test.py`);
the auditlog suite runs the wrapper chain and requires exit 3 with the lag
verdict for a paused collector, 1 for a stopped collector's stale journal, 1
without a verdict when the chain dump fails, and 2 with its reasons for a
recovered torn tail.
A stopped collector's stale journal is judged without waiting unless a kernel
anchor itself is in flight. Live weak verdicts name the conditions that made
them incomplete or unattested. Live weak and strict verdicts report the journal
sequence, kernel head, pending/anchored counts, and expected and observed PCRs.
The image and seat walks check the `way-audit-check` exit status as well as its
`VERIFIED` text: a summary line alone can precede a later verification error.

The verifier checks frame hashes, kernel hashes and sequence order, boot ids,
CHAIN_START, first USER links, all available PCR extension targets, anchor indices,
initial PCR, break counts, checkpoints and drop totals. A nonzero first-anchor
base is reported as partial, as is a first USER that cannot be established as
the expected link. A `WALINK01` from the boot link helper's kernel-stamped
subject, pid, uid and euid with the wrong bytes reports `link=mismatch`; one
from another writer reports `link=unknown` as a startup race. Both weaken that
boot without refusing the journal. The helper identity is inferred from a preceding
AUDIT_DROP to rights `0x180`, which any holder may emit; `mismatch` versus `unknown`
is advisory, not proof of who wrote the record. A helper retry with the same
subject, uid and euid uses its last DROP before the first USER, even when its pid
changes. Candidates with different unit identities remain ambiguous and report
`link=unknown`. If DROP evidence is missing, a matching link remains accepted by
its bytes, while a mismatched link is unknown. It resolves old
anchor targets by seeking into the log, even after they have left the kernel ring.
It streams records and retains boot summaries and one total per distinct GAP
subject, not the full history in memory. Startup and offline verification scan
the full journal; no index or rotation is implemented yet.

Each boot reports `intact=yes|partial`, `link=ok|mismatch|unknown`,
`anchored=quoted|live|live-partial|recorded-unquoted|none`,
last sequence, missing records, the kernel's cumulative dropped count, unstated
count, anchor breaks/failures, checkpoint count, orderly-stop observation and link
presence. A collector gap, a kernel drop or a recorded failed anchor extension
(`journal records failed TPM anchor extensions`, even when a later anchor left no
break) cannot produce a clean verdict.
Incomplete verdicts print their named reasons for offline, live, and strict
`--require-quoted` checks.
Each visible kernel GAP also contributes to a `drop_subject` total printed under
its boot. The line names the subject's id, uid and flags and marks `pool=true`
for `{id 0, uid, AGENT}`. To total one user's agent drops, add its agents'
lines and its pool line. A collector gap can hide kernel GAP records, so these
per-subject totals cover only the records retained in the journal; the boot's
cumulative dropped count remains the broader count.

The collector validates each frame before writing it. This table covers every
verifier refusal class and its relationship to records the Way kernel can emit:

| Refusal class | Kernel/collector behavior |
|---|---|
| Frame header, hash, index, padding, size, type; recovery descriptor | Produced by the journal encoder, which fixes these fields. A refusal means disk damage or a rewritten archive. A torn append or torn repair is retained through a recovery intent and reported; any missing records still make the verdict weak. |
| Record header, kernel hash, sequence, boot reuse, CHAIN_START shape or PCR index | The kernel fixes these fields and starts each boot at sequence 1. A collector overrun is represented by GAP, so missing sequences are not silently refused. |
| ANCHOR shape, target order, index, break arithmetic or covered hash | The kernel publishes these together under its audit lock. Missing targets behind a collector gap make the verdict partial. A nonzero first `before`, including an extend that reported failure after taking effect, is partial rather than a refusal. |
| First USER link | A wrong `WALINK01` from the link helper's kernel-stamped identity reports `link=mismatch`; another writer or a wrong link with unavailable identity evidence reports `link=unknown`. Both give a partial verdict for that boot. The collector and offline verifier continue through later boots. |
| GAP interval/status, checkpoint head/counters, drop totals or reason | The collector makes GAP from STATUS and checkpoints only from settled STATUS/PCR/STATUS samples. A gap may hide anchors or drop records; later STATUS counters are adopted only for a partial boot. |
| KEY, PCRS or QUOTE order, mask, signature, nonce, PCR digest, clock or firmware | The collector constructs and checks these before writing. An orphan PCRS after a crash is allowed before a later checkpoint or new boot. Permanent TPM changes stop quoting that boot and leave unquoted checkpoints. |
| Live head, PCR, key or required quote policy | These are external checks, not record-shape refusals. An anchor in flight is retried, including the first anchor while status is UNANCHORED. A stable mismatch or strict missing quote fails verification without stopping collection. |

| Exit | Meaning |
|---|---|
| 0 | All stored boots have intact links and records with no counted gaps/breaks; the latest boot matches the live kernel head and live TPM, or every boot has a fully verified quote under an independently pinned key. Under Secure Boot, `anchored=quoted` also requires a digest in `--boot-enrolment`. Without an enrolment, a live-consistent active boot remains `anchored=live` and can return 0. `--require-quoted` requires every boot to have that verdict; `--require-enrolled` additionally requires an enrolled boot-chain digest on every boot. Audit-only replay still returns 0 with forged history when only the key is pinned; use enrolment and `--require-enrolled` for the release policy. |
| 1 | Corruption, an unrecorded live mismatch, unusable input/device, stale live snapshot, or another check that could not be completed. `enrol-boot` also refuses Secure Boot-off guests and boots that were not measured with this exit, as `check-measured` does for a log and registers that do not show a measured boot. The reason is printed. |
| 2 | Structurally checked but incomplete/unattested: offline verification without a trusted key, missing TPM, gaps, breaks, pending coverage, or a live PCR 13 divergence already recorded in a checkpoint. Inspect per-boot results. |
| 3 | A live check reached its bounded retry limit while the collector was still behind, and lag was the sole obstacle. An anchor still in flight after an otherwise verified quoted prefix is included. |
| 64 | Invalid command syntax or option combination. This includes `--require-enrolled` without `--boot-enrolment` and malformed `--ak-sha256` pins. |

Changing a disk record without changing its hash fails immediately. Recomputing
all disk hashes, anchor records and stored PCR observations still cannot change
the live PCR: the instance tests construct this internally consistent forgery and
show its live rejection. Deleting an anchored suffix similarly disagrees with the
TPM. The live kernel head check additionally detects deletion of the final anchor
record or other suffix not yet itself extended into the PCR.

## Signed quotes

The collector now creates a restricted RSA-2048 signing primary beneath the TPM endorsement
hierarchy. It records the public modulus once per boot, and rejects a different TPM key within a boot.
Each successful anchored checkpoint is followed by a PCR snapshot and TPM2 Quote. The quote's
32-byte nonce is SHA-256 of `WAYQUOTE01` and the PCR snapshot frame digest, so it commits to
the checkpoint and all earlier journal frames. The verifier checks the signature, nonce, PCR
selection and TPM PCR digest. The audit PCR value must equal the replayed audit chain. When
UEFI Secure Boot is enabled, PCRs 0, 2, 4, 7, 8, 9, 11 and 12 are also selected; their quoted
values are archived, although this verifier does not independently replay the firmware event
log. For `anchored=quoted`, a Secure Boot quote requires `--boot-enrolment FILE` containing an
independently enrolled SHA-256 of those eight PCR values concatenated in index order. The
enrollment must come from a separately trusted boot measurement. The verifier prints
`boot_pcr_sha256` for comparison; copying it from an untrusted archive is not enrollment.
The verifier takes `--boot-enrolment FILE`. The file is UTF-8 text: `WAYBOOT01` on
its first line and one exactly 64-digit lowercase hexadecimal SHA-256 digest per later
line. Blank lines are ignored; duplicate digests, an empty set, or more than 64
digests are refused. The file must be a regular file of at most 8192 bytes;
FIFOs and device files are refused without reading them. Each digest is SHA-256 of the 256 raw bytes from SHA-256
PCRs 0, 2, 4, 7, 8, 9, 11 and 12, concatenated in that order. Multiple lines
authorize measured boot paths during a kernel update. A supplied enrolment is
checked per quoted boot in the archive. A missing or unmatched digest prevents
`anchored=quoted`; an explicitly supplied unmatched file weakens even the active
live boot (exit 2 when the quote is otherwise valid; strict policy exits 1).
Without a file, a live-consistent active boot may still return 0 as
`anchored=live`, including when earlier boot quotes lack enrolment.
Live verification
also checks the Secure Boot variable: when it is on, earlier non-Secure-Boot boots
lose `anchored=quoted` even if their audit-only quotes otherwise verify. PCR 13
remains the audit register.

`--live` checks that the current boot's journal key is the current TPM's endorsement primary key. Earlier boots receive `anchored=quoted` only if their key matches that live key or an external pin. Offline
verification can authenticate it against independently retained SHA-256 public-modulus pins
with repeated `--ak-sha256 HEX` options (up to 64 distinct pins). Pins are evaluated per
boot: a boot using a key absent from the set gets a weak verdict while other boots
remain readable and can remain quoted. A supplied pin set also constrains live
verification; an unknown key cannot be accepted through the live TPM alone.
The per-boot `boot_key_sha256` field shows which key each boot needs enrolled after a
TPM clear or replacement. Without either check the signature is still verified, but no boot is
called `anchored=quoted`: a replaced journal and replaced key otherwise authenticate each
other. A fully covered boot needs all checkpoints quoted, no gaps or breaks, a covered final
head and an orderly stop, or a matching live head for the active boot. Quote `resetCount`
must stay constant within a boot and increase across boots using the same key; firmware
version must stay constant within a boot. An older archive with two different
signed boot-chain PCR values in one boot reports `boot_pcr_moved=true` and weakens
that boot. The current collector detects movement before appending a second quote,
then stops quoting that boot and continues with durable unquoted checkpoints.
One-off TPM I/O or busy errors do not latch quoting off; the collector retries on
later checkpoints. The latch covers a changed key, reset count, boot PCRs or PCR
selection within a boot.
Old journals retain their weaker verdicts.
`--require-quoted` exits 1 if any boot lacks the quoted verdict, including stripped quote
frames. The key's modulus hash is printed for pinning. RSA-2048 CreatePrimary is repeated
on each collector start and can be slow on a hardware TPM. Hard CreatePrimary
failures are retried no more than once every 30 seconds, and shutdown skips
CreatePrimary when no key is cached so it can write an unquoted stop checkpoint.
`--require-enrolled` requires `--boot-enrolment` (usage exit 64 otherwise), and exits 1 unless every boot is quoted with a matching digest
from that file; it also refuses audit-only quotes from boots without the
selected boot-chain PCRs. For an offline release verification, use both an
independently retained `--ak-sha256` key pin (exactly 64 lowercase hex digits) and the enrolment file:

```sh
way-auditlog verify audit.wal --ak-sha256 "$AK_PIN" \
  --boot-enrolment boot.enrolment --require-enrolled
```

Create `boot.enrolment` **before** accepting an archive. For each approved signed
image and boot configuration, boot a known-good machine or isolated QEMU guest
with the release firmware, Secure Boot policy, loaders and TPM; independently
check the firmware event log and signed UKI against the release manifest; then
read the eight PCRs directly from that TPM into a 256-byte file in the order
above. On an offline enrolment workstation, first let `check-measured` refuse a
boot that was not measured (see "A boot that was not measured"), then append the
digest:

```sh
way-auditlog check-measured boot-event-log.bin trusted-boot-pcrs.bin
printf 'WAYBOOT01\n' > boot.enrolment
sha256sum trusted-boot-pcrs.bin | awk '{print $1}' >> boot.enrolment
```

Repeat the digest line for each approved update boot path. Distribute the
approved file through the verifier's trusted configuration channel and retire
old lines after their boot paths are revoked. Never build it from PCRS frames,
`boot_pcr_sha256` output, or any other data in the archive being verified.
The signed UKI alone cannot predict firmware and loader PCRs, so image-based
enrolment still needs an independently validated measurement of the complete
boot path. A quote without Secure Boot proves only that the enrolled key signed
the selected PCR state and journal-bound nonce; it does not establish which
kernel extended PCR 13 or that the boot enforced Way.

The installed image never creates or extends `/etc/way/boot.enrolment` during
an audit check. Under Secure Boot it supplies a previously provisioned file to
`verify --live` when that file exists; without one, a live-consistent active
boot reports `anchored=live` at exit 0. An administrator can explicitly run
`way-auditlog enrol-boot /etc/way/boot.enrolment` in the Secure Boot guest to
record its current eight-PCR digest. This command requires root, refuses an
existing file readable by another user, and writes a root-owned `0600` file
atomically under a lock. It never runs from the user-startable audit unit.
It refuses to run when Secure Boot is off (exit 1, with an explanation) and
does not create a file in that case. It refuses in the same way a boot that
was not measured (next section). The command keeps a root-owned `0600`
`/etc/way/boot.enrolment.lock` beside the enrolment file. Keep that lock file
in place so concurrent administrator commands synchronize on the same inode;
the lock file is not an approved measurement.
This command records a measurement; release policy must provision an
independently approved file through a trusted configuration channel before
accepting an archive. The file format rejects carriage returns and permits at
most 64 distinct lowercase SHA-256 digests.

### A boot that was not measured

A digest of the eight registers binds a boot only as far as the firmware and the
kernel's EFI stub extended them. On 2026-11-17 the firmware of a guest waited 135 s
in its firmware phase, gave up on its TPM and stopped measuring: the stub printed
`EFI stub: WARNING: Failed to measure data for event 1` and `event 0`, the kernel
was handed no event log, and the registers stayed short. No TPM log was kept that
day, so what the firmware waited for is not known. (`way-auditquote.md` describes
how its negative control produces the same observable signature: one extension left
unanswered for the firmware's whole wait turns the firmware's measurement service
off for the rest of the boot.) A digest enrolled in such a boot does not bind
what loads after the point of failure: a later boot with the same failure and another
signed image has the same digest, and in such a boot root can extend the missing
events by hand and reach the digest of a good boot.

`enrol-boot` therefore records a digest only when all of the following hold. Each
refusal is exit 1, begins `boot enrolment requires a measured boot:`, names the
evidence that is missing, and creates no file:

| Evidence | Why it is asked for | Refusal |
|---|---|---|
| None of PCRs 0, 2, 4, 7 and 9 is at its reset value (32 zero bytes). | Every UEFI boot extends them: the firmware puts at least a separator in each of 0 to 7, and the stub measures the command line and the initrd into 9. This check needs no log. PCRs 8, 11 and 12 may be at reset on a valid path (no GRUB commands, no UKI, a command line embedded in the UKI). | `boot-chain PCR N is at its reset value` |
| The kernel exposes a firmware event log (`/sys/kernel/security/tpm0/binary_bios_measurements`), in the TCG2 format with SHA-256 digests, readable to its end, at most 1 MiB. | The stub copies the log from the firmware just before the kernel starts. A firmware that has stopped measuring hands over none, and the file does not exist. | `the kernel was handed no firmware event log`, `firmware event log is empty`, `... is not in the TCG2 format`, `... has a bad algorithm list`, `... has no SHA-256 digests`, `... is cut short at byte N`, `... is malformed at byte N`; a log over the limit is refused as `firmware event log exceeds 1048576 bytes`, without the common beginning |
| The log holds both of the stub's own measurements: `EV_EVENT_TAG` events in PCR 9 with the tags of `LOADED_IMAGE::LoadOptions` (`0x8f3b22ed`) and `Linux initrd` (`0x8f3b22ec`). | They are the last measurements before the kernel runs, and the two that were seen to fail. A loader's own events in PCR 9 (GRUB measures the files it reads there) do not stand in for them, so a non-zero PCR 9 is not enough. A Way image always boots with a command line and an initrd. | `firmware event log lacks the kernel stub's measurement of the command line (PCR 9)`, `... of the initrd (PCR 9)` |
| Replaying the log's SHA-256 digests reproduces PCRs 0, 2, 4, 7, 8 and 9 as read from the TPM (a `StartupLocality` event sets where PCR 0 starts). | The registers then hold exactly the events the log describes: nothing was extended by hand afterwards, and the log is the one of this boot. PCRs 11 and 12 are not compared: user space may extend them later (boot phase measurements), which the firmware log cannot hold. | `firmware event log does not reproduce PCR N`; `firmware event log has an event without a register or a SHA-256 digest` when an extending event cannot be replayed at all |

The command needs securityfs mounted at `/sys/kernel/security` and says so when it
is not (`boot enrolment needs securityfs mounted ...`); systemd mounts it in the
image. `way-auditlog check-measured EVENTLOG PCRS` applies the same decision to a
saved copy of the log and a 256-byte file of the eight registers, without root, a
TPM or Secure Boot: it prints `measured boot_pcr_sha256=<digest>` (exit 0) or the
refusal (exit 1). Both arguments are opened as the enrolment file is, without
following a symbolic link and without waiting, and only a regular file is read. A
FIFO or a device is refused by name (`firmware event log must be a regular file`,
`boot PCR file must be a regular file`) instead of hanging the command. A symbolic
link is refused by the open itself, and what is printed is the system's message
for it (`Too many levels of symbolic links (os error 40)`), not the named one. The
register file must hold exactly 256 bytes. It is the form
for the offline enrolment workstation below, and the form the host tests use.

What this proves: when this boot's kernel started, the firmware was still measuring
and logging; the command line and the initrd of this boot were measured; and the
six firmware-time registers hold what the log lists and nothing else.

What it does not prove:

- That the log is complete. A firmware that skips an event leaves it out of the log
  and the register alike, and replay still agrees. Completeness needs the expected
  events of the release: `tools/release/release.py enrol` checks the log against the
  signed UKI, and the operator checks firmware policy and the loader path.
- That what was measured is what was approved. The command records a measurement;
  it does not compare it with a release manifest.
- Anything against the kernel or root of the enrolling boot. The log is read from
  the running kernel and the registers from its TPM driver. An unprivileged process
  cannot add a missing log or missing stub events afterwards, and that is why an
  honest boot whose firmware failed is caught. Root can: it can mount a file of its
  own over the securityfs path and pair it with registers it extended by hand, and
  the command, which runs as that root, would accept the pair. Enrol in a boot
  that is trusted for other reasons.
- Anything about PCRs 11 and 12 beyond their value at the time of the command.

The verifier applies the one part of this that a quote alone can show. A quoted
boot whose PCR 0, 2, 4, 7 or 9 is at its reset value is never `anchored=quoted`,
even when its digest is in the supplied enrolment (an enrolment written by hand, or
by a version of the command older than this rule). Its reason is `quoted
boot-chain PCRs show a boot that was not measured`: exit 2, or exit 1 with
`--require-quoted` or `--require-enrolled`. The verifier has no event log, so it
cannot see a boot whose registers were filled in by hand: in a boot whose firmware
stopped measuring before the first event that differs, root can still extend the
events of an enrolled boot and be quoted with its digest. That is a limit of
measured boot itself; it needs the firmware failure on the attacker's boot.

## Limits that remain

- A TPM quote proves that the holder of the attestation key signed the selected PCR values,
  nonce and clock information. It does not prove that the Way kernel produced PCR 13's
  contents. Root can edit an archive between boots, boot a permissive environment, replay
  the forged PCR 13 extends and request fresh quotes using the rewritten journal nonces.
  The journal nonce already prevents reuse of an old quote at a new journal head.
  `resetCount` additionally prevents two recorded boots from both claiming quotes
  within one TPM reset, but cannot stop fresh quotes after another reboot. A
  trusted boot-chain PCR pin limits this attack to boots with the
  enrolled measurements; unmeasured rootfs changes or an alternate boot with the same
  measurements remain outside this proof. `tests/way-auditquote/replay.sh` now
  demonstrates the gap: a first Way boot stores a quoted journal and a retained
  key pin; a second boot of the same disk omits Way from the active LSMs, rewrites
  one USER event, replays the changed anchor sequence into PCR 13 and obtains
  fresh quotes with the same TPM key; a third Way boot links to that journal.
  Offline pinned and final live strict verification both report `anchored=quoted`
  and `VERIFIED`. The recorded reset counts advance across those boots. This
  attack remains possible with audit-only quotes; the verifier cannot infer
  which kernel extended PCR 13 from the quote. An independently enrolled boot
  measurement is required to constrain the permissive boot path, subject to
  its own measurement coverage. `tests/way-auditquote/secureboot.sh` exercises
  that constraint with three signed-UKI boots: a permissive middle command
  line changes the boot PCR digest. Its replayed quote is valid with its own
  measured digest, but the previously enrolled Way digest makes that boot
  `anchored=recorded-unquoted`; strict verification refuses the forged history.
  The returning Way boot still verifies as quoted under the original pin.
- The endorsement primary key is stable only while the TPM endorsement seed is stable. A
  physical TPM binds that seed to its chip; enrollment with a verified EK certificate and
  credential activation, or an independently retained key pin, is still needed to bind it to
  an expected machine. The in-guest test emulator
  persists its state on the test disk across boots so the key stays stable. A fresh emulator has
  a different seed and key and cannot authenticate the previous emulator's journal. The VM
  owner or guest root can rewrite the emulator state, so this test is not a hardware trust claim.
- The previous head is the **last collected** head, not proof that nothing happened
  afterwards. Orderly stop records its observation. A power failure, late shutdown
  event, or stopping/killing the collector and rebooting can lose an unknowable
  previous-boot tail. No reader-only service can count records after the last
  observation once RAM is gone. Missing within-boot sequences are counted exactly;
  a cross-boot unobserved tail cannot be given an invented count.
- Root can stop the service, delete the entire archive, deny disk space, or corrupt
  a disk. Current-boot verification detects a missing/stale archive; no local-only
  log proves the existence of deleted boots before its first remaining trusted
  reference. Copies or remote collection remain needed for availability.
- The verifier trusts its own execution and TPM connection. Kernel compromise,
  unauthenticated TPM-bus interference, wall-clock manipulation, hibernation and
  kexec retain the limitations documented in `way-audit.md`. A live partial suffix
  is never promoted to proof of missing history.
- No capacity management or log rotation is provided. Operators must provision and
  monitor storage. Batched sync leaves an unsynced interval; excessive
  input produces explicit gaps if collection cannot keep up.

## Build and reproduce

From the repository root, with the distribution libraries unpacked into the tool
root and a prepared instance, no host installations:

```sh
mkdir -p local/tmp/way-auditlog
export TMPDIR=$PWD/local/tmp/way-auditlog
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus
export WL_KERNEL_SRC=$PWD/linux
export WL_KERNEL_OUT=$(sh tools/kernel-variant.sh instance)   # built from main when absent
make -C services/auditlog
sh tests/way-auditlog/host.sh
sh tests/way-auditlog/run.sh
sh tests/way-auditlog/regressions.sh
sh tests/way-auditlog/host-regressions.sh
```

`run.sh` uses `tools/instance/run-instance.sh` twice: the first passing run's root
disk is saved under a private `way-auditlog-reboot-<pid>` name, then booted again on
our kernel. These are real distinct boots of the same persisted guest filesystem;
the TPM emulator is started fresh inside each guest. No host TPM is opened. Both
payloads contain `test.sh`. Serial output names each run's result directory.

The gate covers continuous collection beyond 4096 records, killed-process restart
with records produced during downtime, a torn append, exact reader rights, agent
and ordinary-user write/unlink refusal, ordinary edits, envelope rehashing, a fully
recomputed kernel/PCR history, truncation, retained history and links after the
power cycle, stopped-reader overrun, and exact kernel admission-drop counts.

The host CLI suite builds independently hashed binary fixtures and tests malformed
frames, duplicate/reordered entries, torn tails, previous-boot link tampering,
partial recovery bytes and zero-completed torn hashes. Host tests never call a
Way ioctl or access a TPM. Existing host suites run with private caches/scratch and
Cargo offline. Existing LSM/audit/consent guest assertions run unchanged in a
private fixture so their fixed output names do not collide with another unit.

Validated results: kernel build PASS; 35 independent host CLI checks PASS; both
instance boots PASS; LSM 19/19, audit 16/16 (intentionally UNANCHORED without a TPM),
consent 8/8 PASS; existing consent/engine/decision/store host suites and Clippy
PASS; service host tests and 13 scenarios PASS in plain and sanitizer builds;
ask/broker 53 checks PASS in each build. No existing kernel or outer source files
were changed by this unit; all implementation and harness paths are additive.
