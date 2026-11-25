# tests/way-apparmor: AppArmor policy loads on this kernel

## Run

    sh tests/way-apparmor/run.sh

Boots the `apparmor-test` variant (`kernel/variants.conf`: the dev variant, the hardening, and
`kernel.config` here: AppArmor, the kernel's page-allocation fault injection, and KUnit with
AppArmor's own KUnit suite, which runs at boot) in the small guest of `tools/run-vm.sh`, with the
slab allocator's checks on the cache the suite's small policy blobs come from
(`slub_debug=FP,kmalloc-2k`: a freed object is poisoned, a free of a pointer that is not an
allocation is reported; `hash_pointers=always` keeps pointers hashed, which `slub_debug` alone
turns off with a notice at priority 4). Only AppArmor's KUnit suite runs: `kunit.filter_glob=apparmor_policy_unpack` leaves out the other KUnit suites this variant's kernel builds, the kernel's Rust suites `rust_kernel_fmt`, `rust_netlink` and `rust_spinlock_irq_condvar`: this suite is no whole-kernel KUnit pass; those suites still run at boot in the lsm-test variant (`sh tests/way-lsm/run.sh kunit`), whose judge reads the same kernel log. Takes `WL_KERNEL_SRC`, or `WL_KERNEL_OUT` for a build that exists. Passes
when the runner prints `run-vm: PASS`: every check passed, and the kernel log holds no splat and
no record of priority 0 to 4 (this suite has no entry in `tools/kernel-log.allow`). One line
`WAY-APPARMOR ok|FAILED <check>` per check.

| Case | What it shows |
|---|---|
| the loader's KUnit suite (`kunit_…`) | Its results (`/sys/kernel/debug/kunit/apparmor_policy_unpack/results`) show every case passed and none skipped, among them `policy_unpack_test_owners_keep_copied_length`: a profile whose extended-attribute name, secmark label, disconnected path and data key each carry a NUL before their last byte and a tail after it is unpacked, and each owner keeps the whole copied length and the tail. The case shows the lengths are kept; it does not observe the free. That every sensitive free is given that length is established by reading the code: `free_attachment()`, `free_ruleset()`, `aa_free_profile()` and `aa_free_data()` in `policy.c`, the secmark error path and the data error paths of `unpack_profile()` in `policy_unpack.c` |
| large permission table without a contiguous block | A profile whose file rules carry a 30000-entry permission table (1.56 MB in the kernel, an order-9 request if it must be contiguous) loads, is replaced by one with 30001 entries, and is removed, while every page request of order 4 or more of the loading task fails (`fail_page_alloc`: `task-filter`, `min-order=4`, `probability=100`, `ignore-gfp-wait=N`; `guest/aa_perms.c` marks itself through `/proc/self/make-it-fail` for the one write). A control first loads the same profile without injection. Each load must have met the injection (`aa_perms injected=N`, N > 0, read from the injection's own counter); the kernel's records of the profile must be a load, a replacement and a removal with no `error=`. A refusal is named for what it is: `..._refused_by_the_missing_fallback` when the kernel gave errno 12 and the record `"failed to unpack - perms" error=-12`, `..._refused_otherwise` for anything else |
| broken profile with the same table | Under the same injection, a profile of 30000 entries that ends in the middle of its table: the kernel allocates the table from the fallback, finds the profile broken and frees the table on its error path (the changed `kvfree`, on vmalloc memory), and refuses it as broken: errno 71 and the record `"failed to unpack - perms" error=-71`; it is not listed. A kernel without the fallback refuses it with errno 12 before it reads an entry |
| the loader's other tables (`xtable`, `xtable-used`, `secmark`, `xattrs`) | Under the same injection, each with 30000 entries (`aa_perms with <table>`): the file rules' transition table that no permission names (480 KB in the kernel, order 7 if contiguous; the kernel frees it once it has checked the permissions), the same table with entry 15000 named by the first permission (the kernel cuts it down to a second table of 15001 entries, 240 KB, order 6, and frees the first; the replacement frees the loaded profile's table, the removal the replacement's), the secmark rules (480 KB) and the attachment's extended-attribute names (240 KB). For each: a control loads without injection; then the profile loads, is replaced by one with an entry more and is removed, the records being a load, a replacement and a removal with no `error=`; the same profile cut in the middle of the table (`aa_perms cut`, not for `xtable-used`) is refused as broken, errno 71 and the record `"failed to unpack profile transition table"`, `"… secmark rules"` or `"… xattrs"` with `error=-71`, its error path freeing the table. Every injected write must have met the injection and the kernel must have printed neither `FAULT_INJECTION: forcing a failure` nor `page allocation failure` during it (`<table>_<step>_said_nothing_of_memory`): the injection prints its line and stack for a request that may warn, which a contiguous request without a fallback is; the fallback's requests may not warn (`__GFP_NOWARN`): the injection fails its contiguous first try and vmalloc's first tries for large chunks quietly, and vmalloc then takes pieces below the injected order. (An injected failure returns before the allocator's own warning, so under the injection only the first line appears; `page allocation failure` is what memory that is really fragmented prints.) The `xattrs` cases run last, because a kernel that counts the names before their array exists dereferences the missing array when its allocation fails, and the dev variant panics on that oops |
| a rejected transition-table entry | Under the same injection, the whole 30000-entry transition table with its entry 15000 one that the kernel's check of an entry refuses after copying it (it starts with a space; `aa_perms reject xtable`): refused as broken, errno 71 and `"failed to unpack profile transition table" error=-71`, not listed. The error path frees the entries copied so far and the table from the fallback; with patch 0060 (upstream's fix of this path, taken as it is) it frees the refused entry's copy too. A wrong free there would show as a splat; a copy left unfreed would not, since the variant has no leak detector (`CONFIG_DEBUG_KMEMLEAK` is off), so this case does not tell a kernel with 0060 from one without it |
| the tags | A profile whose file rules carry tags: a string table and a header table of 30000 entries each (480 KB each) and one tag set. Under the injection the kernel must give the answer it gives without it, the control, whatever that is (`tags_load_answers_as_without_injection`, both answers printed); the same profile cut in the middle of its header table is refused as broken, errno 71 and `"failed to unpack profile tag.headers" error=-71`, freeing the header table on its error path and the string table with the tags. No case reaches the tag-set table: on this kernel the loader does not get to it |
| one long string of each kind the loader copies (`long_<kind>`) | Under the same injection, one string of 65000 bytes with its NUL (an order-4 request if it must be contiguous; `aa_perms long <kind>`): the second of two transition-table entries, the second of two extended-attribute names, the label of the second of two secmark rules, the path given to disconnected paths, a data key. For each: a control loads without injection; the profile loads under the injection and is removed; the same profile ended right after the long string (`aa_perms longcut`, not for the disconnected path) is refused as broken, errno 71 and the record `"failed to unpack profile transition table"`, `"… xattrs"`, `"… secmark rules"` or `"failed to unpack end of key, value data table"` with `error=-71`, its error path or the profile's teardown freeing the copy. Every injected write must say nothing of memory, as above |
| the strings the loader keeps (`attach_…`, `rename_…`) | Without injection, last in the run. A profile whose attachment carries the match string `/way/aa-attach-string` loads, its `attach` file under `policy/profiles/` reads back exactly that string and a newline, byte for byte, and it is removed. A profile that names a loaded one in its rename string loads, is listed, and the kernel's record of that load is a replacement (`operation="profile_replace"`), which it is only when it found the profile the string names; both are removed; the same profile ended right after its rename string is refused as broken (errno 71) and not listed. The log must stay clean with the slab checks on |
| a long profile name (`name_…`) | What is still one contiguous copy: the profile's name. A profile named with 65000 bytes (`aa_perms name`; `+` is left out of its directory name, so only the name is long) under an injection limited to the first three requests of order 4 or more of the write (the blob's contiguous first try and its fallback's first try for one 64 KB chunk, after which vmalloc takes smaller pieces, and the name's copy; the record of the refusal, whose buffer for so long a name is a request of the same order, is then written) is refused cleanly: `injected=3`, errno 12, the record `"out of memory" error=-12`, no profile listed and the count of profiles unchanged, no splat. Without the injection the same profile loads, is listed and is removed. For that one write the injection prints its line without the stack (`verbose` 1). The kernel log keeps about a kilobyte of one message, so the record loses its closing newline and stays open, unseen by readers, until the next message: the case then asks to remove a profile that does not exist, whose record closes it |

Why it is deterministic: the injection fails every request at or above the order for that task,
whatever memory holds, so the load meets "no free contiguous block" on every run; what memory
looks like, and what other processes do, changes nothing. In the table cases the per-entry
strings (a few bytes each) stay below the injected order, so only the tables meet it; each
long-string case makes one string meet it on purpose. The fallback's contiguous first try and
vmalloc's first tries for large chunks meet it too, quietly, and vmalloc then takes pieces below
it. A free
that cannot take the fallback's memory (a `kfree` of a vmalloc address) would show as a splat,
which the judge fails. The cases of the other tables write one profile a second: each write
leaves one audit record, which the kernel prints through the rate limit it shares with every
caller of `printk_ratelimit()` (ten in five seconds), so none is dropped and no
`kauditd_printk_skb: N callbacks suppressed` line (priority 4) is printed.

What the loader's fallback covers, as these cases show it: every table whose size is a count taken
from the profile (the permission, transition, tag string, tag header and tag set tables, the
extended-attribute names and the secmark rules), and the strings the loader copies with its string
helper (table entries, extended-attribute names, secmark labels, the disconnected path, data
keys), are allocated with a fallback to non-contiguous memory. The remaining copy that can pass
32 KiB in a profile that can load is the profile's name (a missing ancestor's name is the name of
the profile made in its place), which the format bounds at 64 KiB: above 32 KiB a load of such a
profile can be refused when memory is fragmented, and is then refused cleanly (`name_…`); the
longest profile name among the profiles both bases ship is 44 bytes (Debian; 41 on Ubuntu). The
namespace names and the directory name are contiguous copies too, below 9 KiB in any profile
that can load (the policy file system refuses a name of more than 255 bytes, and namespaces nest
at most 32 deep); a longer one, which is then refused, can still ask for a large contiguous copy
before its length is checked, so under fragmentation its refusal can say "out of memory" instead
of "name too long".

What the cases show on each kernel:
- Before patch 0054, both permission-table loads fail with `errno=12` and the record
  `info="failed to unpack - perms" error=-12`, with the injection's stack through
  `__kmalloc_large_node` and `unpack_pdb`. That patch is the fix of a profile set refused in a
  2 GiB guest installing a Debian desktop because memory was fragmented (the `/usr/bin/evince`
  profile ran unconfined for that boot).
- With 0054 alone (kernel `main` at `b6c5e03ee`), the permission-table cases pass; the
  transition-table loads fail with `errno=12` and `"failed to unpack profile transition table"
  error=-12` (the same evince profile set refused again, one table later, in the same guest),
  the cut and the rejected transition table with `error=-12` instead of `-71`, the secmark loads with `errno=71`
  and `"failed to unpack profile secmark rules"`, the tags with `"failed to unpack profile
  tag.strs"` where the control has another answer; every injected write of these tables prints
  the injection's line and stack. The first injected `xattrs` write oopses (a NULL pointer dereference in
  `aa_free_profile()`, where `free_attachment()` is inlined, under `aa_unpack()`) and the guest
  panics. Before it, the long strings are refused as on 0063 (below) and the long name as on
  every kernel.
- With 0060 (upstream's fix for a refused string-table entry, taken as it is), 0061 (string
  tables) and 0062 (the xattr count set after its array), the transition-table cases pass; the
  `xattrs` loads are refused with `errno=71` and `"failed to unpack profile xattrs"` instead of
  the oops.
- With 0063 (xattrs, secmark rules, tag headers and tag sets) every table case passes; each
  long string under the injection is refused with `errno=71` (`"failed to unpack profile
  transition table"`, `"… xattrs"`, `"… secmark rules"`, `"profile missing flags"` for the
  disconnected path, `"failed to unpack end of key, value data table"` for the data key) and
  prints the injection's line and stack.
- With 0064 (the strings the loader copies) every case before the strings the loader keeps
  passes, the KUnit case included.
- With 0065 (the loader keeps its own copies of the rename and attach strings) every case passes
  and the log is clean.
- The name case's check passes on every kernel: its injected load is refused cleanly, and the
  same profile loads without the injection.

The fragment never reaches a product kernel: no product variant merges it, and
`kernel/configs/way-product.config` names `CONFIG_FAULT_INJECTION` off, so `tools/build-kernel.sh`
refuses the fragment after that one (`kernel.config changes CONFIG_FAULT_INJECTION from off (set by
way-product.config) to y without an override line`) and `tools/product-kernel.py` refuses a kernel
built with it (`python3 tests/way-image/product_kernel_test.py`, case "fault injection on").

## The layer guard's control (heavy lane)

    flock local/locks/lane-heavy.lock sh tests/way-apparmor/guard.sh    # the Debian base (WL_INSTANCE_DIST=debian)

One instance run of `guard/run.sh` on the instance kernel and the base's prepared disk, for the
guard of the desktop layer's package install
(`tools/instance/payloads/desktop/apparmor-loads.sh`, which fails the layer when the kernel
refused a profile during the install, naming it). Around a load the kernel accepts, the guard
passes and counts it (`accepted=1 refused=0`); around a profile that ends in the middle of its
permission table, which the kernel refuses with `-EPROTO`, the guard fails with
`FAILED apparmor refused "way-aaguard-broken": ...` and counts it. A source profile with a
syntax error makes the real `apparmor_parser` fail before the kernel sees anything: given that
output as the install log, the guard fails with `FAILED apparmor parser: AppArmor parser error
...` (`refused=0 parser-failures=1`), and passes an empty log. The guard's probe records are then
found in the kernel log, and the base's journald is shown to carry the missed-messages record
(its catalog entry, and its format string `Missed %… kernel messages` as found in the binary),
with the systemd version named; an honest missed-messages query that matches nothing is shown to
write nothing to its error stream, which the guard relies on. The guard's lines are shown
with the prefix `WAY-AAGUARD guard said:`, so the refusal it reports is not taken for this
payload's failure.

What the guard fails on besides a refusal, on purpose:
- **No record flowed.** Before it reads, the guard asks the kernel to remove a profile that does not
  exist (a random `way-apparmor-guard-probe-…` name) and requires the kernel's own record of that
  refusal in the window; with audit off, or the records lost on their way to the journal, it is
  missing and the layer fails with `no record flowed`.
- **The journal missed kernel records.** journald's own record "Missed N kernel messages" (message
  id `e9bf28e6e834481bb6f48f548ad13606`, not on the kernel transport) after the mark fails the
  layer. The record exists in the Debian base's journald, as it did in the earlier base's (the
  instance control checks the catalog and the binary); it cannot be made to happen in a judged instance run, whose judge already fails a
  boot whose kernel log has a gap.
- **Any rate-limit suppression line in the window.** The kernel's `<function>: N callbacks
  suppressed` names whichever caller reset the limit, and the limit kauditd's copies go through is
  shared with every caller of `printk_ratelimit()`: the guard cannot tell an unrelated message from
  a dropped audit record, so an unrelated rate-limited kernel message during the install fails the
  layer too. Such a failure is read (the line names the function), not retried until it passes.

## The layer guard's host cases

    sh tests/way-apparmor/guard_test.sh [guard]

Run by `sh tests/way-tools/run.sh` (its section 13). A stand-in `journalctl` gives the guard
made-up kernel records: accepted loads pass and are counted; a removal of a profile that is not
loaded is no refusal; a refused load fails and is named; a rate-limit suppression line fails,
whichever function it names (kauditd's, another caller of the shared limit, printk's), and so
does a full audit hold queue; an unreadable journal and a missing mark fail; the loader's own
lines in the install log fail (the refused evince load's `apparmor_parser: Unable to replace
"/usr/bin/evince".  Out of memory`, and `AppArmor parser error ...`); a clean install log passes
and an unreadable one fails; no probe record, or only another check's probe, fails as "no record
flowed"; journald's missed-messages record fails; the audit-lost line and the loader's `Unable to
add` and `Unable to load` lines fail. Then the desktop payload itself (`tools/instance/payloads/desktop/run.sh`,
or `WL_DESKTOP_PAYLOAD`): its one install line has the guard's `mark` before
it and its `check` with apt's log after it, whose failure the payload keeps in the status it fails
on; copies without the mark, without the check, with the check's failure dropped, without apt's
log, with the check before the install, with a second package step (also spelled `apt-get -y
install`, `apt install`, `dpkg -i`, by absolute path such as `/usr/bin/apt-get` or `/usr/bin/dpkg`,
with an option argument before the verb such as `-o Dpkg::Options::=…`, or with another verb that
runs package scripts: `reinstall`, `upgrade`, `full-upgrade`, `dist-upgrade`, `satisfy`,
`build-dep`), with the check inside one base's `if` or brace group, or on a line that continues
the one before (`|| \`), with an `exit` or a `status=` between the check and the status test,
without the status test, or with a status test that does not exit, are refused; an honest loop
or `if` above the mark that closes with a redirect or a pipe (`done < file`, `fi 2> /dev/null`)
passes. A missed-messages query that writes to its error stream fails the guard instead of
reading as nothing missed. Given an
older copy of the guard as `guard`, it shows which cases that copy did not hold.

## Files

| File | What |
|---|---|
| `run.sh` | Host: payload, initramfs, small guest |
| `build.sh` | Host: builds `guest/aa_perms.c` as a static program and gathers the payload |
| `test.sh` | Guest: the case above |
| `guest/aa_perms.c` | Writes a profile in the kernel's binary policy format with a permission table of a chosen size (`load`), the same cut short in its table (`broken`), a profile with one of the loader's other tables of a chosen size (`with`) or cut short in it (`cut`), one long string of a kind the loader copies (`long`, `longcut`), a profile with a long name (`name`), a profile with a rename or attach string (`rename`, `renamecut`, `attach`), a profile with a rejected transition-table entry (`reject`), either under the injection (`inject`), removes one (`remove`), or prints one (`dump`, `dumpwith`, `dumplong`) |
| `kernel.config` | The test-only fragment of the `apparmor-test` variant |
| `guard.sh`, `guard/` | The layer guard's control, an instance payload for the Debian base |
| `guard_test.sh` | The layer guard's host cases |
