#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Host-side test of how a boot is judged: which runs pass and which fail.
#
# No guest and no kernel. A stand-in named qemu-system-x86_64, first on PATH for this script
# only, plays a prepared run: it gives the runner a serial console (for tools/run-vm.sh on its
# output, for tools/instance/run-instance.sh in the file QEMU would write). The runners then
# judge that run exactly as they judge a guest's.
#
#  1. tools/judge-log.sh by itself: every failure-marker form is found on a console and every
#     kind of kernel splat in kernel records; the lines a healthy boot prints are not, and
#     neither is alarming text that a program printed or that stands further on in a message.
#  2. tools/run-vm.sh: each marker form and each splat kind fails a run that is otherwise a
#     pass; so does a test whose own exit status was not 0 (a script killed before its exit
#     line), a kernel log that was not handed over, a forged hand-over, a log that does not
#     begin at the boot (a ring that wrapped), one with a gap, a splat after the hand-over
#     (in the console's tail, up to the power-off), a QEMU that failed after WAY-DONE and a
#     guest that did not power off. A program's text passes, and so does any burst of late
#     kernel records and a kernel line that cut the end line in two.
#  3. tools/instance/run-instance.sh: the same on the instance's console, which ends with the
#     hand-over (nothing after it is judged or needed, whatever a surviving process prints
#     there), and for an instance whose normal shutdown is judged. Its base selector
#     (tools/instance/base.sh): a payload on a base it does not list, and a prepared disk made
#     from another base's image (or from none), are refused before anything boots; the run
#     names its base, the judge gets base:<name>, and an entry joined with & needs both words.
#  4. tools/judge-boot.sh by itself for the other way a kernel log reaches it, a journal read
#     by a walk (from the disk after the power-off, or through a login), for a shutdown on a
#     console open for every level, and for being called wrongly; and the hand-over program
#     itself, built for the host (handover-test.sh).
#  5. The walks' own judges (walks_test.py): each walk judges the kernel log of every boot
#     and fails on a splat in it.
#  6. The LSM order every tracked file states (tests/way-lsmorder/order-check.py): what a boot
#     is given on its command line and what a document says agrees with
#     tests/way-lsmorder/lsm-order.
#  7. The allow-list's scopes by boot name (boot-names.py): every name under which a harness
#     runs another suite's guest test again is covered by the entries meant for that test.
#     The checked runner-to-suite map (runner-reruns.py) follows referenced inputs of ten
#     entry runners recursively and includes tracked same-folder inputs except Markdown and
#     the unrelated siblings in tools/, tools/release/, and tests/way-hook/. It also maps
#     kernel variant fragments, module folders, and builders. It rejects unmapped inputs,
#     cross-suite harnesses, and broad source-root exclusions.
#     And every rewrite a harness makes of another suite's script still matches that script
#     (rewrites_test.py, through tools/rewrite.py): a stale rewrite fails here, not in silence.
#  8. The publish check (tools/publish-check.sh): its host cases (publish_check_test.py),
#     then the tree of HEAD, which must hold no machine, personal or secret data.
#  9. The sanitized export of the history (tools/sanitize-export.py and its verifier): host
#     cases on synthetic repositories (sanitize_export_test.py). Both checks search for the
#     names of the machine they run on, and refuse a machine named as the project names its
#     own guests (tools/machine-names.py; machine_names_test.py).
#  10. SPDX coverage of tracked source files (spdx_check.py) and the checker's own host cases;
#      its two licence rules (every identifier has its text under LICENSES/; no GPL-2.0-only
#      file takes in an Apache-2.0 or GPL-3.0 file, directly or through others): spdx_check_test.py.
#  11. The preview download tools (preview.sh): package, sign and verify, the round trip
#     on a synthetic image in both forms, determinism, every tampering and malformed
#     manifest that must fail, sign's key refusal, and one verdict line as the last line
#     of every tool run, with throwaway keys made in scratch and deleted after.
#     The preview reader docs' update claim and shell-syntax check
#     (preview_docs_check.py), and their verified-install host fixture
#     (tests/way-preview-docs/host_fixture.py), plus the first-boot wording
#     check (docs_claims_test.py), run without a guest.
#  12. The host's read-back of guest-written disks (tools/readback.py): its rules, each on a
#      made-up image (readback_test.py); run-instance.sh's use of it is among the cases of 3.
#      The runner hands its caller each console line as it is printed (console_lines_test.sh).
#      Who may give a boot each scope word of the allow-list (scope_ledger.py, scope-ledger.tsv).
#  13. The AppArmor guard of the desktop layer's package install
#      (tools/instance/payloads/desktop/apparmor-loads.sh) on made-up kernel records and install
#      logs, with a stand-in journalctl (tests/way-apparmor/guard_test.sh).
#  15. The egress relay of networked guests, its connector, its judge and the runner's helper
#      (tests/way-egress/host_test.py): every refusal, bound, the seal and the end of the run,
#      against stand-ins on loopback, and each requirement switched off in a copy.
#  17. The guest suites judged on their guests' lines (tools/instance/guest-lines.sh): each
#      listed script, in a root of stand-ins, fails on a runner that exits 0 and boots nothing,
#      on a console without its guest's lines, without the guest's hand-over or with its failure
#      line, and passes on one that holds them; the helper alone, on a probe, fails a run folder
#      this boot did not make and each other adversarial case; and every tracked file that names
#      a runner is listed with its kind (tests/way-tools/runner-callers.tsv).
#  18. The staging harnesses (tests/*/regressions.sh that run suites from a private stage): their
#      staging step alone; the stage must hold every tracked tools/ file byte for byte, and the
#      tests/ folders of the suites it runs and of those they name; three controls must fail.
#
# Every case runs; the last line says how many did not give the expected verdict. The verdict is
# read from the verdict lines themselves (tests/way-tools/verdict.sh): a case that ran outside
# this shell is in it too, and the suite checks that its lines and its own count agree.
#
# The runners are run from a copy of tools/ under the scratch folder, so that everything they
# make (run folders, the stand-ins for a kernel, an initramfs and a prepared disk) stays there:
# suites that run at the same time look through the shared run folders, and must not meet these.
#
# Usage: sh tests/way-tools/run.sh
#   WL_TOOLS_TEST_SCRATCH  scratch folder (default local/tmp/way-tools-test)
set -eu
HERE=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); HERE=${HERE%?}; HERE=${HERE%?}
# This shell's own qemu-img and qemu-io are the tool root's too (tools/toolroot-path.sh), before
# WL becomes the runners' copy below.
WL=$HERE
. "$HERE/tools/toolroot-path.sh"
SCRATCH=${WL_TOOLS_TEST_SCRATCH:-$HERE/local/tmp/way-tools-test}
# The root the runners see: the copy of tools/, and local/ folders of its own.
WL=$SCRATCH/root
NAME=way-tools-test
INITRD=$WL/local/build/initramfs-$NAME.cpio.gz
BASE=$WL/local/build/instance-debian/$NAME-base.qcow2
KERNEL=$SCRATCH/kernel-$NAME
MODULES=$WL/local/build/instance/modules-kernel-$NAME.img
PATH="$PATH:/usr/sbin:/sbin"

die() { echo "way-tools: $*" >&2; exit 2; }
[ -w /dev/kvm ] || die "the runners refuse to start without /dev/kvm, also for a stand-in"
for tool in qemu-img mkfs.ext4 debugfs sha256sum; do
    command -v "$tool" > /dev/null || die "$tool is needed to play a run"
done

rm -rf "${SCRATCH:?}/case/results-files"
mkdir -p "$SCRATCH/bin" "$SCRATCH/tmp" "$SCRATCH/case" "$SCRATCH/payload" \
    "$KERNEL/arch/x86/boot" "$WL/local/build/instance" "$WL/local/tmp"
# The copied instance runner uses this checkout's default tool-root path. Give that
# path the same Debian root as the repository under test, without selecting it by hand.
debian_toolroot=$(CDPATH= cd -P -- "$HERE/local/toolroot-debian" && pwd -P && echo .) || die "no Debian tool root for the host suite"
debian_toolroot=${debian_toolroot%?}; debian_toolroot=${debian_toolroot%?}
[ -f "$debian_toolroot/MANIFEST" ] || die "the Debian tool root has no MANIFEST"
if [ ! -e "$WL/local/toolroot-debian" ] && [ ! -L "$WL/local/toolroot-debian" ]; then
    ln -s "$debian_toolroot" "$WL/local/toolroot-debian"
fi
_wl_toolroot=$(CDPATH= cd -P -- "$WL/local/toolroot-debian" && pwd -P && echo .) || die "the host suite's Debian tool root differs"
_wl_toolroot=${_wl_toolroot%?}; _wl_toolroot=${_wl_toolroot%?}
[ "$_wl_toolroot" = "$debian_toolroot" ] || die "the host suite's Debian tool root differs"
export TMPDIR="$SCRATCH/tmp"
rm -rf "$WL/tools"
mkdir -p "$WL/tools/instance/guest"
mkdir -p "$WL/tools/guest"
mkdir -p "$WL/tools/instance/debian"
mkdir -p "$WL/tools/release"
mkdir -p "$WL/tools/toolroot-bin"
# The shared guest files remain in tools/instance/guest; the archive step is Debian's.
for file in run-vm.sh kernel-guest-verify.sh kernel-builder.sh instance/debian/image-kernel.sh judge-log.sh judge-boot.sh kernel-log.allow kernel-out.sh copy-stream.sh copy-stream.py run-session.py run-session.sh run-reasons.sh instance/run-instance.sh instance/boot.sh \
    instance/base.sh instance/debian/image.env instance/debian/apt-snapshot.sh \
    instance/debian/keyring.py instance/debian/archive-pins instance/debian/check-run.sh instance/debian/pin-update.sh \
    instance/screenshot.sh instance/prepare.sh instance/fetch-image.sh guest/handover.c readback.py release/ext4.py \
    toolroot-select.sh toolroot-bin/cc toolroot-bin/gcc toolroot-bin/toolroot-args.py toolroot-bin/toolroot-jail.py \
    toolroot-path.sh toolroot_path.py toolroot-run.sh toolroot-bin/qemu-img toolroot-bin/qemu-io toolroot-bin/qemu-nbd \
    toolroot-bin/qemu-system-x86_64 toolroot-bin/sfdisk toolroot-bin/debugfs toolroot-bin/mke2fs toolroot-bin/mkfs.ext4 \
    toolroot-bin/toolroot-mke2fs.py; do
    [ ! -f "$HERE/tools/$file" ] || cp "$HERE/tools/$file" "$WL/tools/$file"
done
[ ! -d "$HERE/tools/instance/debian/pin-update" ] || cp -R "$HERE/tools/instance/debian/pin-update" "$WL/tools/instance/debian/"
# The pinned configuration tools/toolroot-bin/mke2fs gives the copied runner's mkfs.ext4.
mkdir -p "$WL/image"
cp "$HERE/image/mke2fs.conf" "$WL/image/mke2fs.conf"
: > "$KERNEL/arch/x86/boot/bzImage"
# The stand-in kernel is shaped as a guest build booted from the pinned image's own kernel (its
# manifest, its record with that boot-kernel line, its fragment list), so the runners take it as
# they take any such build (tools/kernel-guest-verify.sh --boot) and judge only what this suite tests.
(
    . "$WL/tools/instance/debian/image.env"
    cd "$KERNEL"
    printf '%s  %s\n' "$(sha256sum < arch/x86/boot/bzImage | cut -d ' ' -f 1)" arch/x86/boot/bzImage > .way-guest-manifest
    : > .way-fragments
    printf 'boot-kernel debian-image image=%s release=%s bzImage=%s initrd=%s\nmanifest %s\n' \
        "$WL_INSTANCE_SHA256" "$WL_INSTANCE_KERNEL_RELEASE" "$WL_INSTANCE_KERNEL_SHA256" "$WL_INSTANCE_INITRD_SHA256" \
        "$(sha256sum < .way-guest-manifest | cut -d ' ' -f 1)" > .way-guest-built
)
: > "$INITRD"
# A pinned Debian image, a prepared disk, and disks with an unrelated or no backing image.
pinned() { (WL=$WL WL_INSTANCE_DIST=$1; . "$WL/tools/instance/base.sh"; printf '%s\n' "$INSTANCE_IMAGE"); }
DEBIAN_IMAGE=$(pinned debian)
DEBIAN_DISKS=$WL/local/build/instance-debian
UNRELATED_IMAGE=$SCRATCH/unrelated.qcow2
DEBIAN_IMAGE_DIR=$(dirname -- "$DEBIAN_IMAGE" && echo .)
DEBIAN_IMAGE_DIR=${DEBIAN_IMAGE_DIR%?}; DEBIAN_IMAGE_DIR=${DEBIAN_IMAGE_DIR%?}
mkdir -p "$DEBIAN_IMAGE_DIR" "$DEBIAN_DISKS"
rm -f "$BASE" "$DEBIAN_IMAGE" "$UNRELATED_IMAGE" "$DEBIAN_DISKS/$NAME-wrong.qcow2" "$DEBIAN_DISKS/$NAME-alone.qcow2"
qemu-img create -q -f qcow2 "$DEBIAN_IMAGE" 1M
qemu-img create -q -f qcow2 "$UNRELATED_IMAGE" 1M
qemu-img create -q -f qcow2 -F qcow2 -b "$DEBIAN_IMAGE" "$BASE" 1M
qemu-img create -q -f qcow2 -F qcow2 -b "$UNRELATED_IMAGE" "$DEBIAN_DISKS/$NAME-wrong.qcow2" 1M
qemu-img create -q -f qcow2 "$DEBIAN_DISKS/$NAME-alone.qcow2" 1M
# Not older than the kernel image, or the runner would pack modules from a build that is not one.
: > "$MODULES"
printf '#!/bin/sh\nexit 0\n' > "$SCRATCH/payload/run.sh"
printf 'debian\n' > "$SCRATCH/payload/bases"
mkdir -p "$SCRATCH/payload-no-bases"
cp "$SCRATCH/payload/run.sh" "$SCRATCH/payload-no-bases/run.sh"
# A payload with no eligibility, one for Debian, and one for an unsupported base.
for bases in debian other; do
    mkdir -p "$SCRATCH/payload-$bases"
    cp "$SCRATCH/payload/run.sh" "$SCRATCH/payload-$bases/run.sh"
    case $bases in debian) echo debian ;; other) echo fedora ;; esac > "$SCRATCH/payload-$bases/bases"
done

cat > "$SCRATCH/bin/qemu-system-x86_64" <<'STANDIN'
#!/bin/sh
# Stand-in for the runners' test: plays the prepared run in $WL_TOOLS_CASE, starts nothing.
printf '%s\n' "$*" > "$WL_TOOLS_CASE/arguments"
status=0
[ ! -f "$WL_TOOLS_CASE/status" ] || read -r status < "$WL_TOOLS_CASE/status"
# QEMU refusing at its start, before the console: its own error line, and status 1.
if [ -f "$WL_TOOLS_CASE/qemu-error" ]; then
    cat "$WL_TOOLS_CASE/qemu-error" >&2
    exit 1
fi
log="" results="" payload=""
for argument in "$@"; do
    case "$argument" in
    *logfile=*) log=${argument##*logfile=} ;;
    file=*/results.img,*) results=${argument#file=}; results=${results%%,*} ;;
    file=*/payload.img,*) payload=${argument#file=}; payload=${payload%%,*} ;;
    file=*/target.qcow2,if=none,id=way-target,*) target=${argument#file=}; target=${target%%,*} ;;
    esac
done
# What a guest writes on its target drive, when the case has a pattern for it.
if [ -n "${target:-}" ] && [ -f "$WL_TOOLS_CASE/target-pattern" ]; then
    qemu-io -f qcow2 -c "write -P 0x$(cat "$WL_TOOLS_CASE/target-pattern") 0 64k" "$target" > /dev/null
fi
# What appears meanwhile at the name a target drive is to be kept under, when the case says so:
# "<kind> <path>", the kind a file, a folder, or a link to a folder.
if [ -n "${target:-}" ] && [ -f "$WL_TOOLS_CASE/target-appear" ]; then
    read -r kind path < "$WL_TOOLS_CASE/target-appear"
    case $kind in
    file) printf 'not the drive\n' > "$path" ;;
    folder) mkdir "$path" ;;
    link) mkdir "$path.real" && ln -s "$path.real" "$path" ;;
    esac
fi
# What the runner put on the payload disk, by name.
if [ -n "$payload" ]; then
    debugfs -R 'ls /' "$payload" 2>/dev/null | tr -s ' ' '\n' > "$WL_TOOLS_CASE/payload-files"
    debugfs -R 'ls -l /' "$payload" > "$WL_TOOLS_CASE/payload-modes" 2>/dev/null || true
    # The host's modes of the payload disk and of the run's disks folder, while the run lives.
    payload_dir=$(dirname -- "$payload" && echo .)
    payload_dir=${payload_dir%?}; payload_dir=${payload_dir%?}
    stat -c %a "$payload" "$payload_dir" > "$WL_TOOLS_CASE/disk-modes" 2>/dev/null || true
    debugfs -R 'cat /.way-base' "$payload" > "$WL_TOOLS_CASE/payload-way-base" 2>/dev/null || true
    debugfs -R 'cat /.way-archive' "$payload" > "$WL_TOOLS_CASE/payload-way-archive" 2>/dev/null || true
    debugfs -R 'cat /.way-apt-snapshot.sh' "$payload" > "$WL_TOOLS_CASE/payload-way-step" 2>/dev/null || true
fi
# What the payload wrote to the results disk, when the case has any: results-files/, its files,
# links and pipes, and those of its folders at any depth (as a guest could place on its results
# disk).
if [ -n "$results" ] && [ -d "$WL_TOOLS_CASE/results-files" ]; then
    files=$WL_TOOLS_CASE/results-files
    # entry <path> <name>: the debugfs command that makes it in the current folder.
    entry() {
        if [ -L "$1" ]; then echo "symlink $2 $(readlink "$1")"
        elif [ -p "$1" ]; then echo "mknod $2 p"
        elif [ -f "$1" ]; then echo "write $1 $2"
        fi
    }
    # folder <path>: the commands that make its entries in the current folder, folders whole.
    folder() {
        for file in "$1"/* "$1"/.[!.]*; do
            [ -e "$file" ] || [ -L "$file" ] || continue
            if [ -d "$file" ] && [ ! -L "$file" ]; then
                echo "mkdir ${file##*/}"
                echo "cd ${file##*/}"
                folder "$file"
                echo "cd .."
            else
                entry "$file" "${file##*/}"
            fi
        done
    }
    folder "$files" > "$WL_TOOLS_CASE/debugfs-commands"
    debugfs -w -f "$WL_TOOLS_CASE/debugfs-commands" "$results" > /dev/null 2>&1
fi
if [ -z "$log" ]; then
    # tools/run-vm.sh: the serial console is this program's output.
    cat "$WL_TOOLS_CASE/serial"
    exit "$status"
fi
# tools/instance/boot.sh: QEMU writes the console to a file. A prepared results disk stands
# for what the guest wrote there.
cat "$WL_TOOLS_CASE/serial" > "$log"
[ ! -f "$WL_TOOLS_CASE/results-disk" ] || cp "$WL_TOOLS_CASE/results-disk" "$results"
exit "$status"
STANDIN
chmod 755 "$SCRATCH/bin/qemu-system-x86_64"

# --- the lines -----------------------------------------------------------------------------
# One per line: a name without spaces, then the line as a log holds it.

# Failure markers, each a form some suite prints.
cat > "$SCRATCH/markers" <<'LINES'
space-form WAY-CONSENT FAILED approve
space-form-digit-in-the-suite WAY-W1 FAILED the unit did not start
space-form-colon WAY-HOOK FAILED: no oom kill was scored
space-form-quote WAY-AUDITQUOTE FAILED'
space-form-text-run-on WAY-RT FAILEDOVER to the second path
space-form-alone WAY-CONSENT FAILED
first-battery WAY-REDTEAM FAILED consent_limits_fixture setup exit 90
hyphen-form-rt WAY-RT-FAILED [engine/run-edges] (rt_engine.c:185): run_rows(in, 1, out, 0, &r): Invalid argument
hyphen-form-rt2 WAY-RT2-FAILED rt2_pool.c:300 victim issue: Input/output error
hyphen-form-rt3 WAY-RT3-FAILED consent table: issue as root: Resource temporarily unavailable
hyphen-form-colon WAY-RT-FAILED: a child
hyphen-form-comma WAY-RT2-FAILED, said the group
hyphen-form-alone WAY-RT3-FAILED
module-did-not-load WAY-MODULE FAILED way_engine_test.ko
LINES

# Lines that look like markers and are not: a longer word, a finding, a case that did not run,
# a marker inside a message, and the facts the instance prints about its units.
cat > "$SCRATCH/not-markers" <<'LINES'
longer-word WAY-RT-FAILEDNESS is not a verdict
longer-word-underscore WAY-RT2-FAILED_COUNT 0
open-finding-rt WAY-RT-OPEN RT-EN-1 [engine/hostile-files]: mutation at 9 bit 0 gave Device or resource busy
open-finding-rt2 WAY-RT2-OPEN RT2-AU-2 an innocent user's consent issue was refused EAGAIN 9 of 30 times
finding-first-battery WAY-REDTEAM FINDING S3:consent_rate_limit no EAGAIN inside the minute
not-run WAY-RT-NOTRUN [engine/interrupt] the hostile-model groups need an unsealed engine
marker-inside-a-message WAY-RT ok [audit] a record named WAY-RT-FAILED in its payload
marker-in-a-kernel-line [    1.000000] way: WAY-RT-FAILED is not a kernel message
instance-unit-count WAY-UNITS failed=0
exit-status-zero WAY-TEST exit=0
LINES

# Kernel splats, each the head line of one kind of report, as the kernel's message. The test
# puts the kernel's time stamp in front.
cat > "$SCRATCH/splats" <<'LINES'
panic Kernel panic - not syncing: Attempted to kill init! exitcode=0x0000000b
warn WARNING: security/way/core.c:120 at way_task_alloc+0x4c/0x90, CPU#2: rt/312
warn-older-form WARNING: CPU: 2 PID: 312 at security/way/core.c:120 way_task_alloc+0x4c/0x90
bug-null-dereference BUG: kernel NULL pointer dereference, address: 0000000000000010
bug-page-fault BUG: unable to handle page fault for address: ffffc90000a1b000
bug-on kernel BUG at mm/slub.c:4321!
oops Oops: 0002 [#1] SMP NOPTI
oops-general-protection Oops: general protection fault, probably for non-canonical address 0xdead000000000100: 0000 [#1] SMP NOPTI
fatal-exception-by-its-counter invalid opcode: 0000 [#1] SMP NOPTI
kasan BUG: KASAN: slab-use-after-free in way_consent_redeem+0x1c4/0x2a0
kfence BUG: KFENCE: out-of-bounds read in way_store_get+0x31/0x80
kcsan BUG: KCSAN: data-race in way_audit_append / way_audit_read
kmsan BUG: KMSAN: uninit-value in way_decide_ioctl+0x2a1/0x700
kmemleak kmemleak: 3 new suspected memory leaks (see /sys/kernel/debug/kmemleak)
ubsan-bounds UBSAN: array-index-out-of-bounds in drivers/way/engine/run.c:88:17
ubsan-shift UBSAN: shift-out-of-bounds in kernel/sched/core.c:1234:21
ubsan-alignment-in-own-code UBSAN: misaligned-access in /build/linux/security/way/audit.c:77:9
ubsan-alignment-elsewhere UBSAN: misaligned-access in /build/linux/drivers/acpi/acpica/rsutils.c:112:3
lockdep-circular WARNING: possible circular locking dependency detected
lockdep-recursive WARNING: possible recursive locking detected
lockdep-inconsistent WARNING: inconsistent lock state
lockdep-bad-unlock WARNING: bad unlock balance detected!
lockdep-held-to-user-space WARNING: lock held when returning to user space!
lockdep-rcu WARNING: suspicious RCU usage
lockdep-unregistered-key INFO: trying to register non-static key.
lockdep-bracketed-head [ BUG: Invalid wait context ]
lockdep-bracketed-head-older [ INFO: possible circular locking dependency detected ]
lockdep-own-assertion DEBUG_LOCKS_WARN_ON(lock->magic != lock)
allocator-check BUG kmalloc-64 (Not tainted): Object already free
list-corruption list_add corruption. next->prev should be prev (ffff888004a1b000), but was 0000000000000000. (next=ffff888004a1b040).
list-corruption-del list_del corruption, ffff888004a1b000->next is LIST_POISON1 (dead000000000100)
plist-corruption plist corruption
reference-count refcount_t: underflow; use-after-free.
debug-objects ODEBUG: free active (active state 0) (object: ffff888004a1b000) object type: timer_list hint: way_tick+0x0/0x40
lockdep-limit BUG: MAX_LOCKDEP_CHAINS too low!
sleep-in-atomic BUG: sleeping function called from invalid context at kernel/locking/mutex.c:580
scheduling-while-atomic BUG: scheduling while atomic: rt/312/0x00000002
rcu-stall-self rcu: INFO: rcu_preempt self-detected stall on CPU
rcu-stall-other rcu: INFO: rcu_preempt detected stalls on CPUs/tasks:
rcu-stall-expedited rcu: INFO: rcu_preempt detected expedited stalls on CPUs/tasks: { 1-.... } 21 jiffies s: 1 root: 0x2/.
soft-lockup watchdog: BUG: soft lockup - CPU#1 stuck for 26s! [rt:312]
hard-lockup watchdog: Watchdog detected hard LOCKUP on cpu 1
workqueue-lockup BUG: workqueue lockup - pool cpus=1 node=0 flags=0x0 nice=0 stuck for 31s!
hung-task INFO: task rt:312 blocked for more than 120 seconds.
bad-page BUG: Bad page state in process rt  pfn:1a2b3
unhandled-interrupt irq 11: nobody cared (try booting with the "irqpoll" option)
LINES

# What the kernel prints in healthy runs, as its message, taken from the archived logs of
# passing runs and from the kernel logs of the suites' own guests: none is a splat. Among them
# an out-of-memory kill (the hook suite provokes them, and it prints a call trace), a
# program's crash line, the lines that stand around any report (the report's head line is what
# is matched), and messages that carry a program's words further on.
cat > "$SCRATCH/healthy" <<'LINES'
pci-report-a-bug PCI: Using host bridge windows from ACPI; if necessary, use "pci=nocrs" and report a bug
lapic-nmi ACPI: LAPIC_NMI (acpi_id[0xff] dfl dfl lint[0x1])
stack-depth modprobe (103) used greatest stack depth: 13112 bytes left
clocksource-watchdog clocksource: Watchdog remote CPU 2 read timed out
warning-further-on Spectre V2 : WARNING: Unprivileged eBPF is enabled with eIBRS on, data leaks possible via Spectre v2 BHB attacks!
ext4-info EXT4-fs (vda1): INFO: recovery required on readonly filesystem
lockdep-banner rcu: 	RCU lockdep checking is enabled.
kunit-taint CPU: 1 UID: 0 PID: 88 Comm: kunit_try_catch Tainted: G                 N  7.3.4-way+ #1 PREEMPT(lazy)
kunit-taint-legend Tainted: [N]=TEST
audit-register-changed way: audit chain: TPM register 13 was changed by something else
kexec-short-file kexec-bzImage64: File is too short to be a bzImage
memory-group-kill Memory cgroup out of memory: Killed process 201 (hook_guest) total-vm:1052672kB, anon-rss:65536kB, file-rss:1024kB, shmem-rss:0kB, UID:0 pgtables:180kB oom_score_adj:0
oom-kill rt invoked oom-killer: gfp_mask=0xcc0(GFP_KERNEL), order=0, oom_score_adj=0
oom-kill-trace Call Trace:
oom-kill-victim Out of memory: Killed process 412 (rt) total-vm:1048576kB, anon-rss:917504kB
user-crash traps: rt[412] trap divide error ip:401bcd sp:7ffd0a1c2c40 error:0 in rt[1bcd,401000+b6000]
report-cut ------------[ cut here ]------------
report-end ---[ end trace ]---
program-name-in-an-audit-record audit: type=1400 audit(1.000:5): apparmor="DENIED" operation="open" comm="BUG: x" name="WARNING: y"
program-name-further-on process 'UBSAN: not a report' started with executable stack
LINES

# What programs print that looks alarming and is theirs to print: on a console none of it is
# the kernel's word, whatever it looks like, and none of it is a failure marker.
cat > "$SCRATCH/program" <<'LINES'
bug-as-data BUG: 14 open bugs in the tracker
panic-as-data Kernel panic is what this test waits for
warning-python WARNING:root:timeout reached, exiting
warning-cloud-init cloud-init[612]: 2026-11-17 08:53:57,123 - cc_resizefs.py[WARNING]: Device '/dev/root' did not exist
kernel-line-quoted [   12.345678] BUG: sleeping function called from invalid context at mm/slab.h:1
kernel-line-in-a-quote 7:[   12.345678] WARNING: possible circular locking dependency detected
journal-line-forged Nov 17 08:53:57 way-instance kernel: WARNING: a program logged this under the name kernel
scheduler-loader [SCX_BUG] kernel/bpf/sched/scx_way.c:55 (Permission denied)
battery-kernel-scan WAY-REDTEAM HELD way_kernel_warnings none in 912 kernel log records
LINES

FIRST='Linux version 7.3.4-way+ (way@waylinux) (gcc 15.2.0, GNU ld 2.46) #1 SMP PREEMPT_DYNAMIC'
# The init's secret of every prepared run, and the commitment it prints first.
SECRET=5a17c0de5a17c0de5a17c0de5a17c0de5a17c0de5a17c0de5a17c0de5a17c0de
COMMIT=$(printf %s "$SECRET" | sha256sum | cut -c1-64)
# The hand-over's own record of priority 4, as the console shows it once it is open.
PROOF="WAY-HANDOVER console open $(printf %s "$COMMIT" | cut -c1-16)"

# expect <want> <got> <name>, and the verdict from every case (tests/way-tools/verdict.sh).
. "$HERE/tests/way-tools/verdict.sh"
verdict_start "$SCRATCH/verdicts"
: > "$SCRATCH/none"
# texts <table>: the lines of a table without their names.
texts() { cut -d' ' -f2- "$1"; }
# kmsg <first sequence number> <file of kernel messages>: the kernel log as /dev/kmsg gives
# it: the boot's first records, then each message as a record of the kernel's (priority 6:
# facility 0, information). A message "@<number> <text>" is a record of that first field
# (4 is a kernel warning; 13 is a program's: facility 1). Every "[" of a message is written "\x5b", as the hand-over does.
kmsg() {
    awk -v seq="$1" -v first="$FIRST" '
        BEGIN {
            printf "5,%d,0,-;%s\n", seq++, first
            printf "6,%d,0,-;Command line: console=ttyS0 panic=-1 log_buf_len=16M\n", seq++
            printf "6,%d,906827,-;Run /init as init process\n", seq++
        }
        {
            priority = 6
            if (match($0, /^@[0-9]+ /)) {
                priority = substr($0, 2, RLENGTH - 2)
                $0 = substr($0, RLENGTH + 1)
            }
            gsub(/\[/, "\\x5b")	# as the hand-over prints it: no "[" in a record
            printf "%d,%d,%d,-;%s\n SUBSYSTEM=test\n", priority, seq++, 12345678 + NR, $0
        }
    ' "$2"
}

# --- 1. tools/judge-log.sh ------------------------------------------------------------------
SPLAT_LINE="WARNING: security/way/core.c:120 at way_task_alloc+0x4c/0x90, CPU#2: rt/312"
# found <arguments>: what the lists say, as "clean", "found" or "error".
found() {
    status=0
    sh "$WL/tools/judge-log.sh" "$@" > "$SCRATCH/judge.out" 2>&1 || status=$?
    case "$status" in 0) echo clean ;; 1) echo found ;; *) echo error ;; esac
}
while read -r name line; do
    printf '%s\n' "WAY-BOOT kernel=7.3.4" "$line" > "$SCRATCH/one"
    got=$(found --console "$SCRATCH/one")
    [ "$got" != found ] || grep -q -F -x "marker: $line" "$SCRATCH/judge.out" || got="found, but not as a marker"
    expect found "$got" "judge-log marker $name"
    # A marker is a program's line: among kernel records it is nothing.
    expect clean "$(found --kernel "$SCRATCH/one")" "judge-log marker among kernel records: $name"
done < "$SCRATCH/markers"
while read -r name line; do
    printf '%s\n' "WAY-BOOT kernel=7.3.4" "$line" > "$SCRATCH/one"
    expect clean "$(found --console "$SCRATCH/one")" "judge-log not a marker: $name"
done < "$SCRATCH/not-markers"
while read -r name line; do
    printf '%s\n' "[    0.000000] $FIRST" "[   12.345678] $line" > "$SCRATCH/one"
    got=$(found --kernel "$SCRATCH/one")
    [ "$got" != found ] || grep -q -F -x "splat: [   12.345678] $line" "$SCRATCH/judge.out" || got="found, but not as a splat"
    expect found "$got" "judge-log splat $name"
    printf '%s\n' "$line" > "$SCRATCH/one"
    expect found "$(found --kernel "$SCRATCH/one")" "judge-log splat without a time stamp: $name"
    # The same words on a console are a program's until a kernel record says otherwise.
    printf '%s\n' "[   12.345678] $line" > "$SCRATCH/one"
    expect clean "$(found --console "$SCRATCH/one")" "judge-log splat words on a console: $name"
done < "$SCRATCH/splats"
while read -r name line; do
    printf '%s\n' "[    0.000000] $FIRST" "[   12.345678] $line" > "$SCRATCH/one"
    expect clean "$(found --kernel "$SCRATCH/one")" "judge-log healthy kernel record: $name"
done < "$SCRATCH/healthy"
while read -r name line; do
    printf '%s\n' "$line" > "$SCRATCH/one"
    expect clean "$(found --console "$SCRATCH/one")" "judge-log a program's text: $name"
done < "$SCRATCH/program"
printf 'WAY-RT3-FAILED\r\n' > "$SCRATCH/one"
expect found "$(found --console "$SCRATCH/one")" "judge-log marker before a carriage return"
# A NUL is not there for a marker, and a carriage return ends a line as a newline does.
printf 'ok\n\000WAY-SUITE FAILED after a NUL\n' > "$SCRATCH/one"
expect found "$(found --console "$SCRATCH/one")" "judge-log marker after a NUL byte"
printf 'progress 99%%\rWAY-SUITE FAILED after a carriage return\n' > "$SCRATCH/one"
expect found "$(found --console "$SCRATCH/one")" "judge-log marker after a carriage return in the middle of a line"
printf 'ok \033[0mWAY-SUITE FAILED after other bytes on its line\n' > "$SCRATCH/one"
expect clean "$(found --console "$SCRATCH/one")" "judge-log marker words that do not begin a line"
# The marker rule is a rule of byte lines: a colour escape before the marker on its line is
# bytes before it, and the line is no marker (no suite prints its marker so).
printf '\033[31mWAY-SUITE FAILED after a colour escape\033[0m\n' > "$SCRATCH/one"
expect clean "$(found --console "$SCRATCH/one")" "judge-log marker words after a colour escape at the start of the line are no marker"
# The kernel's warnings: a record that says its priority, 0 to 4, fails unless an entry of
# the allow-list names it for this boot.
for priority in 0 1 2 3 4 w; do
    printf '%s\n' "<5>[    0.000000] $FIRST" "<$priority>[   12.345678] something that is no splat" > "$SCRATCH/one"
    got=$(found --kernel "$SCRATCH/one")
    [ "$got" != found ] || grep -q -F -x "warning: <$priority> [   12.345678] something that is no splat" "$SCRATCH/judge.out" || got="found, but not as a warning"
    expect found "$got" "judge-log kernel record of priority $priority"
done
for priority in 5 6 7; do
    printf '%s\n' "<$priority>[   12.345678] something that is no splat" > "$SCRATCH/one"
    expect clean "$(found --kernel "$SCRATCH/one")" "judge-log kernel record of priority $priority"
    printf '%s\n' "<$priority>[   12.345678] $SPLAT_LINE" > "$SCRATCH/one"
    expect found "$(found --kernel "$SCRATCH/one")" "judge-log splat of priority $priority"
done
printf '%s\n' "[   12.345678] something that is no splat" > "$SCRATCH/one"
expect clean "$(found --kernel "$SCRATCH/one")" "judge-log kernel line without a priority that is no splat"
grep -q "1 kernel lines came without a priority" "$SCRATCH/judge.out" || expect said "not said" "judge-log counts the kernel lines that came without a priority"
A=$SCRATCH/test.allow
allow() { printf '%s\n' "$@" > "$A"; }
ONE='<4>[   12.345678] virtio thing 3: a harmless warning'
printf '%s\n' "$ONE" > "$SCRATCH/one"
SAID='reason: A line the host test makes up to see how an entry of the list is applied.'
allow "entry: thing" "scope: all" "priority: 4" "pattern: virtio thing [0-9]+: a harmless warning" "$SAID"
expect clean "$(found --kernel "$SCRATCH/one" --allow "$A")" "judge-log allow-list: an entry for every boot"
grep -q "passed by the allow-list: thing (1)" "$SCRATCH/judge.out" || expect said "not said" "judge-log says which entry passed a record"
allow "entry: thing" "scope: kernel:lsm-test vm:way-hook*" "priority: 4" "pattern: virtio thing [0-9]+: a harmless warning" "$SAID"
expect found "$(found --kernel "$SCRATCH/one" --allow "$A")" "judge-log allow-list: an entry for other boots, and no scope given"
expect found "$(found --kernel "$SCRATCH/one" --allow "$A" --scope vm:way-lsm)" "judge-log allow-list: an entry for other boots"
expect clean "$(found --kernel "$SCRATCH/one" --allow "$A" --scope vm:way-lsm --scope kernel:lsm-test)" "judge-log allow-list: an entry for this boot's kernel"
expect clean "$(found --kernel "$SCRATCH/one" --allow "$A" --scope vm:way-hook-measure)" "judge-log allow-list: an entry for guests whose name begins so"
expect found "$(found --kernel "$SCRATCH/one" --allow "$A" --scope vm:way-hoo)" "judge-log allow-list: a guest whose name is shorter than the entry's"
allow "entry: thing" "scope: all" "priority: 3" "pattern: virtio thing [0-9]+: a harmless warning" "$SAID"
expect found "$(found --kernel "$SCRATCH/one" --allow "$A")" "judge-log allow-list: an entry for another priority"
printf '%s\n' "<w>[   12.345678] virtio thing 3: a harmless warning" > "$SCRATCH/late"
expect clean "$(found --kernel "$SCRATCH/late" --allow "$A")" "judge-log allow-list: a record of priority 0 to 4, not known which, fits an entry of any"
allow "entry: thing" "scope: all" "priority: 4" "pattern: virtio thing" "$SAID"
expect found "$(found --kernel "$SCRATCH/one" --allow "$A")" "judge-log allow-list: a pattern that fits only the beginning of the message"
allow "entry: thing" "scope: all" "priority: 4" "pattern: virtio thing [0-9]+: a harmless warning"
expect error "$(found --kernel "$SCRATCH/one" --allow "$A")" "judge-log allow-list: an entry without a reason"
grep -q "entry thing has no reason: refused" "$SCRATCH/judge.out" || expect said "not said" "judge-log says which entry has no reason"
allow "entry: thing" "scope: all" "priority: 4" "pattern: virtio thing [0-9]+: a harmless warning" "reason: harmless."
expect error "$(found --kernel "$SCRATCH/one" --allow "$A")" "judge-log allow-list: a reason that is no sentence"
allow "entry: thing" "priority: 4" "pattern: virtio thing [0-9]+: a harmless warning" "$SAID"
expect error "$(found --kernel "$SCRATCH/one" --allow "$A")" "judge-log allow-list: an entry without a scope"
allow "entry: thing" "scope: all" "priority: 6" "pattern: virtio thing [0-9]+: a harmless warning" "$SAID"
expect error "$(found --kernel "$SCRATCH/one" --allow "$A")" "judge-log allow-list: a priority that is not 0 to 4"
allow "entry: thing" "scope: all" "priority: 4" "$SAID"
expect error "$(found --kernel "$SCRATCH/one" --allow "$A")" "judge-log allow-list: an entry without a pattern"
allow "entry: thing" "scope: all" "priority: 4" "pattern: a" "$SAID" "" "entry: thing" "scope: all" "priority: 4" "pattern: b" "$SAID"
expect error "$(found --kernel "$SCRATCH/one" --allow "$A")" "judge-log allow-list: an entry named twice"
allow "scope: all" "entry: thing" "scope: all" "priority: 4" "pattern: a" "$SAID"
expect error "$(found --kernel "$SCRATCH/one" --allow "$A")" "judge-log allow-list: a line outside an entry"
expect error "$(found --kernel "$SCRATCH/one" --allow "$SCRATCH/no-such-list")" "judge-log allow-list: a list that is not there"
allow "entry: thing" "scope: all" "priority: 4" "pattern: virtio thing [0-9]+: a harmless warning" "$SAID" "" "entry: other" "scope: all" "priority: 2" "pattern: never printed" "$SAID" "" "entry: elsewhere" "scope: vm:another" "priority: 2" "pattern: never printed there" "$SAID"
expect clean "$(found --kernel "$SCRATCH/one" --allow "$A")" "judge-log allow-list: an entry that nothing met does not fail"
grep -q -x "judge-log: allow-list entries for this boot that no record met: other" "$SCRATCH/judge.out" || expect said "not said" "judge-log names the entries for this boot that no record met, and no others"
# A report: from its first line to its last, each line between one of the forms the entry lists.
{
    echo "<4>[    1.000000] probe invoked oom-killer: gfp_mask=0xcc0(GFP_KERNEL), order=0, oom_score_adj=0"
    echo "<4>[    1.000001] Call Trace:"
    echo "<4>[    1.000002]  <TASK>"
    echo "<4>[    1.000003]  dump_stack_lvl+0x5d/0x80"
    echo "<6>[    1.000004] memory: usage 1024kB, limit 1024kB, failcnt 9"
    echo "<4>[    1.000005]  </TASK>"
    echo "<3>[    1.000006] Memory cgroup out of memory: Killed process 77 (probe) total-vm:1kB"
} > "$SCRATCH/report"
report_entry() {
    lines_of_report=${LINES_OF_REPORT-lines: 20}
    allow "entry: kill" "scope: all" "priority: 4" 'from: probe invoked oom-killer: gfp_mask=0x[0-9a-f]+\(GFP_KERNEL\), order=0, oom_score_adj=0' \
        'to: Memory cgroup out of memory: Killed process [0-9]+ \(probe\) .*' "within: Call Trace:" "within:  </?TASK>" \
        ${lines_of_report:+"$lines_of_report"} "$@" "$SAID"
}
report_entry 'within:  [a-z_]+\+0x[0-9a-f]+/0x[0-9a-f]+'
expect clean "$(found --kernel "$SCRATCH/report" --allow "$A")" "judge-log allow-list: a report an entry describes"
report_entry
got=$(found --kernel "$SCRATCH/report" --allow "$A")
[ "$got" != found ] || [ "$(grep -c '^warning: ' "$SCRATCH/judge.out")" = 6 ] || got="found, but not the whole report"
expect found "$got" "judge-log allow-list: a line within a report that the entry does not list breaks the report: none of it is excused"
LINES_OF_REPORT='lines: 6' report_entry 'within:  [a-z_]+\+0x[0-9a-f]+/0x[0-9a-f]+'
expect found "$(found --kernel "$SCRATCH/report" --allow "$A")" "judge-log allow-list: a report longer than its entry's lines"
LINES_OF_REPORT='lines: 7' report_entry 'within:  [a-z_]+\+0x[0-9a-f]+/0x[0-9a-f]+'
expect clean "$(found --kernel "$SCRATCH/report" --allow "$A")" "judge-log allow-list: a report of just its entry's lines"
LINES_OF_REPORT='' report_entry 'within:  [a-z_]+\+0x[0-9a-f]+/0x[0-9a-f]+'
expect error "$(found --kernel "$SCRATCH/report" --allow "$A")" "judge-log allow-list: a report entry without its lines"
# Key forms: the reporting task's pid and the killed task's are one.
{
    echo "<4>[    1.000000] probe invoked oom-killer: gfp_mask=0xcc0(GFP_KERNEL), order=0, oom_score_adj=0"
    echo "<4>[    1.000001] CPU: 1 UID: 0 PID: 77 Comm: probe Not tainted"
    echo "<4>[    1.000002] Call Trace:"
    echo "<4>[    1.000003]  <TASK>"
    echo "<4>[    1.000004]  </TASK>"
    echo "<3>[    1.000005] Memory cgroup out of memory: Killed process 77 (probe) total-vm:1kB"
} > "$SCRATCH/keyed"
report_entry 'within: CPU: [0-9]+ UID: 0 PID: [0-9]+ Comm: probe Not tainted' 'key: PID: [0-9]+ Comm: probe ' 'key: Killed process [0-9]+ \(probe\)'
expect clean "$(found --kernel "$SCRATCH/keyed" --allow "$A")" "judge-log allow-list: a report whose key forms name one task"
sed 's/Killed process 77/Killed process 78/' "$SCRATCH/keyed" > "$SCRATCH/other"
expect found "$(found --kernel "$SCRATCH/other" --allow "$A")" "judge-log allow-list: a report whose kill names another task than its head"
{ sed -n '1,2p' "$SCRATCH/keyed"; echo "<4>[    1.000002] CPU: 3 UID: 0 PID: 91 Comm: probe Not tainted"; sed -n '3,$p' "$SCRATCH/keyed"; } > "$SCRATCH/other"
expect found "$(found --kernel "$SCRATCH/other" --allow "$A")" "judge-log allow-list: a second task's line of a report's form within the report"
grep -v 'CPU: 1 UID: 0 PID: 77' "$SCRATCH/keyed" > "$SCRATCH/other"
expect found "$(found --kernel "$SCRATCH/other" --allow "$A")" "judge-log allow-list: a report without the line of one of its key forms"
grep -q 'lacks a line of its key form' "$SCRATCH/judge.out" || expect said "not said" "judge-log says which key form a report lacked"
# A pattern entry bound to a report entry (after) and to a number of records (most).
report_entry 'within: CPU: [0-9]+ UID: 0 PID: [0-9]+ Comm: probe Not tainted'
{
    cat "$A"
    printf '%s\n' "" "entry: lone" "scope: all" "priority: 3" 'pattern: Memory cgroup out of memory: Killed process [0-9]+ \(probe\) .*' \
        "after: kill 2" "most: 1" "$SAID"
} > "$SCRATCH/bound.allow"
LONE='<3>[    3.000000] Memory cgroup out of memory: Killed process 90 (probe) total-vm:1kB'
{ cat "$SCRATCH/keyed"; echo "$LONE"; } > "$SCRATCH/lone"
expect found "$(found --kernel "$SCRATCH/lone" --allow "$SCRATCH/bound.allow")" "judge-log allow-list: an entry with after, before its report entry excused that many reports"
{ cat "$SCRATCH/keyed" "$SCRATCH/keyed"; echo "$LONE"; } > "$SCRATCH/lone"
expect clean "$(found --kernel "$SCRATCH/lone" --allow "$SCRATCH/bound.allow")" "judge-log allow-list: an entry with after, once its report entry excused that many reports"
{ cat "$SCRATCH/keyed" "$SCRATCH/keyed"; echo "$LONE"; echo "$LONE"; } > "$SCRATCH/lone"
expect found "$(found --kernel "$SCRATCH/lone" --allow "$SCRATCH/bound.allow")" "judge-log allow-list: an entry with most, past its number of records"
report_entry 'within:  [a-z_]+\+0x[0-9a-f]+/0x[0-9a-f]+'
{ cat "$SCRATCH/report"; echo "<4>[    2.000000]  dump_stack_lvl+0x5d/0x80"; } > "$SCRATCH/after"
expect found "$(found --kernel "$SCRATCH/after" --allow "$A")" "judge-log allow-list: a line of a report's form after the report has ended"
grep -v 'Killed process' "$SCRATCH/report" > "$SCRATCH/unended"
got=$(found --kernel "$SCRATCH/unended" --allow "$A")
[ "$got" != found ] || [ "$(grep -c '^warning: ' "$SCRATCH/judge.out")" = 5 ] || got="found, but not its five lines"
expect found "$got" "judge-log allow-list: a report that never reaches its last line excuses nothing"
{ sed -n '1,3p' "$SCRATCH/report"; echo "<4>[    1.000002] $SPLAT_LINE"; sed -n '4,$p' "$SCRATCH/report"; } > "$SCRATCH/within"
expect found "$(found --kernel "$SCRATCH/within" --allow "$A")" "judge-log allow-list: a splat within a report an entry describes"
# The sched suite's two deliberate ejections of its test scheduler way_broken, as the
# kernel recorded them (tools/kernel-log.allow, sched-broken-error and sched-broken-stall).
{
    echo '<6>[   20.089774] sched_ext: BPF scheduler "way_broken" enabled'
    echo '<3>[   22.106282] sched_ext: BPF scheduler "way_broken" disabled (runtime error)'
    echo '<3>[   22.106289] sched_ext: way_broken: non-existent DSQ 0xbad'
    for frame in scx_vexit+0x6e/0xa0 __scx_exit+0x4f/0x70 find_dsq_for_dispatch+0x141/0x1d0 schedule+0x28/0xa0; do
        echo "<4>[   22.106290]    $frame"
    done
    echo '<6>[   28.470925] sched_ext: BPF scheduler "way_broken" enabled'
    echo '<3>[   31.513594] sched_ext: BPF scheduler "way_broken" disabled (runnable task stall)'
    echo '<3>[   31.513602] sched_ext: way_broken: ws-ai[287] failed to run for 1.012s'
    for frame in scx_vexit+0x6e/0xa0 scx_watchdog_workfn+0x17a/0x210 kthread+0xe4/0x110 ret_from_fork_asm+0x1a/0x30; do
        echo "<4>[   31.513603]    $frame"
    done
} > "$SCRATCH/sched"
SCHED="--allow $HERE/tools/kernel-log.allow --scope guest:small --scope vm:way-sched-test"
# shellcheck disable=SC2086  # the words of SCHED are single words
expect clean "$(found --kernel "$SCRATCH/sched" $SCHED)" "judge-log allow-list: the sched suite's ejections of its test scheduler"
# shellcheck disable=SC2086
expect found "$(found --kernel "$SCRATCH/sched" --allow "$HERE/tools/kernel-log.allow" --scope guest:small --scope vm:way-lsm)" "judge-log allow-list: the same ejections in another suite"
sed 's/"way_broken"/"way"/; s/way_broken: /way: /' "$SCRATCH/sched" > "$SCRATCH/sched-way"
# shellcheck disable=SC2086
expect found "$(found --kernel "$SCRATCH/sched-way" $SCHED)" "judge-log allow-list: an ejection of the product scheduler way is never excused"
sed 's/(runtime error)/(unregistered from the kernel)/' "$SCRATCH/sched" > "$SCRATCH/sched-kind"
# shellcheck disable=SC2086
expect found "$(found --kernel "$SCRATCH/sched-kind" $SCHED)" "judge-log allow-list: an ejection of the test scheduler of another kind"
awk 'NR == 5 { print "<6>[   22.106291] something else the kernel said" } { print }' "$SCRATCH/sched" > "$SCRATCH/sched-gap"
got=$(found --kernel "$SCRATCH/sched-gap" $SCHED)
[ "$got" != found ] || [ "$(grep -c '^warning: ' "$SCRATCH/judge.out")" = 3 ] || got="found, but not the three frames after the gap"
expect found "$got" "judge-log allow-list: backtrace lines after a gap in an ejection's report are not its"
{ cat "$SCRATCH/sched"; echo '<4>[   33.000000] sched_ext: way: watchdog timeout 1000ms <= rescue overload threshold 4096ms'; } > "$SCRATCH/sched-other"
# shellcheck disable=SC2086
expect found "$(found --kernel "$SCRATCH/sched-other" $SCHED)" "judge-log allow-list: another sched_ext record of priority 4 in the sched suite"
# The hook suite's deliberate kills of hook_guest at its memory group's limit
# (tools/kernel-log.allow, hook-oom-kill and hook-oom-kill-unreported), as the kernel recorded
# them in wave 13: a report headed by the charge of the data page of a fault, and one headed by
# the charge of the page-table page made in the same fault (its own mask). The second fails
# with the entry as it was before (its head named GFP_KERNEL only), which NARROW_FROM restores.
# hook_report <pid> <mask> <data|table> [syscall]: one report, in kernel record form.
hook_report() {
    echo "<4>[    1.111543] hook_guest invoked oom-killer: gfp_mask=$2, order=0, oom_score_adj=800"
    echo "<4>[    1.111555] CPU: 2 UID: 0 PID: $1 Comm: hook_guest Not tainted 7.3.4-way+ #1 PREEMPT(lazy) "
    echo "<4>[    1.111558] Hardware name: QEMU Standard PC (Q35 + ICH9, 2009), BIOS 1.17.0-debian-1.17.0-1ubuntu1 04/01/2014"
    echo "<4>[    1.111560] Call Trace:"
    echo "<4>[    1.111563]  <TASK>"
    frames="dump_stack_lvl+0x4d/0x80 dump_header+0x43/0x1c9 oom_kill_process.cold+0xa/0xa3 out_of_memory+0x24b/0x5c0 mem_cgroup_out_of_memory+0xcb/0xe0 ?_cgroup_file_notify+0xbc/0xf0 try_charge_memcg+0x3d9/0x6c0"
    if [ "$3" = table ]; then
        frames="$frames obj_cgroup_charge_pages+0x3f/0x110 __memcg_kmem_charge_page+0x8b/0x190 __alloc_frozen_pages_noprof+0x325/0x1920 alloc_pages_mpol+0x4b/0x110 alloc_pages_noprof+0x49/0xe0 pte_alloc_one+0x1d/0x80 __pte_alloc+0x2a/0xe0 __handle_mm_fault+0x115e/0x1350"
    else
        frames="$frames charge_memcg+0x63/0xe0 __mem_cgroup_charge+0x30/0xa0 __handle_mm_fault+0xc27/0x1350"
    fi
    if [ "${4:-}" = syscall ]; then
        frames="$frames do_syscall_64+0x7f/0x2d0 entry_SYSCALL_64_after_hwframe+0x76/0x7e"
    else
        frames="$frames handle_mm_fault+0xe4/0x320 do_user_addr_fault+0x2ae/0x7b0 exc_page_fault+0x65/0x160 asm_exc_page_fault+0x26/0x30"
    fi
    for frame in $frames; do
        echo "<4>[    1.111565]  $frame" | sed 's/?_/? /'
    done
    echo "<4>[    1.111631] RIP: 0033:0x40241b"
    echo "<4>[    1.111633] Code: 00 48 c1 e3 14 41 b8 ff ff ff ff 31 ff 48 89 de e8 2a 73 02 00 48 89 c2 31 c0 48 83 fa ff 74 56 48 8d 0c 02 48 05 00 10 00 00 <c6> 01 01 48 39 d8 72 ee ba 01 00 00 00 48 8d 35 45 63 0a 00 44 89"
    if [ "${4:-}" = syscall ]; then
        echo "<4>[    1.111634] RSP: 002b:00007fffc396b430 EFLAGS: 00000246 ORIG_RAX: 0000000000000009"
    else
        echo "<4>[    1.111634] RSP: 002b:00007fffc396b430 EFLAGS: 00010206"
    fi
    echo "<4>[    1.111637] RAX: 0000000001bd1000 RBX: 0000000002800000 RCX: 00007f784c600000"
    echo "<4>[    1.111638] RDX: 00007f784aa30000 RSI: 0000000002800000 RDI: 0000000000000000"
    echo "<4>[    1.111638] RBP: 0000000000000003 R08: 00000000ffffffff R09: 0000000000000000"
    echo "<4>[    1.111639] R10: 0000000000000022 R11: 0000000000000246 R12: 0000000000000008"
    echo "<4>[    1.111640] R13: 00007fffc396b7b0 R14: 0000000000000028 R15: 0000000000000320"
    echo "<4>[    1.111641]  </TASK>"
    echo "<6>[    1.111642] memory: usage 81920kB, limit 81920kB, failcnt 31"
    echo "<6>[    1.111644] Memory cgroup stats for /way-hook:"
    echo "<6>[    1.111657] anon 83709952"
    echo "<4>[    1.111673] Memory cgroup min protection 0kB -- low protection 0kB"
    echo "<6>[    1.111680] oom-kill:constraint=CONSTRAINT_MEMCG,nodemask=(null),cpuset=/,mems_allowed=0,oom_memcg=/way-hook,task_memcg=/way-hook,task=hook_guest,pid=$1,uid=0"
    echo "<3>[    1.111689] Memory cgroup out of memory: Killed process $1 (hook_guest) total-vm:42388kB, anon-rss:28528kB, file-rss:0kB, shmem-rss:520kB, UID:0 pgtables:96kB oom_score_adj:800"
}
HOOK_DATA='0xcc0(GFP_KERNEL)'
HOOK_TABLE='0x440dc0(GFP_KERNEL_ACCOUNT|__GFP_ZERO|__GFP_COMP)'
HOOK="--allow $HERE/tools/kernel-log.allow --scope guest:small --scope vm:way-hook"
NARROW_FROM='from: hook_guest invoked oom-killer: gfp_mask=0x[0-9a-f]+\(GFP_KERNEL\), order=0, oom_score_adj=-?[0-9]+'
NARROW_FROM="$NARROW_FROM" awk '/^entry: / { entry = $2 } entry == "hook-oom-kill" && /^from: / { print ENVIRON["NARROW_FROM"]; next } { print }' \
    "$HERE/tools/kernel-log.allow" > "$SCRATCH/narrow.allow"
NARROW="--allow $SCRATCH/narrow.allow --scope guest:small --scope vm:way-hook"
cmp -s "$HERE/tools/kernel-log.allow" "$SCRATCH/narrow.allow" && expect "a narrower list" "the same list" "judge-log allow-list: the hook entry as it was before, made from today's"
hook_report 115 "$HOOK_TABLE" table > "$SCRATCH/hook-table"
hook_report 123 "$HOOK_DATA" data > "$SCRATCH/hook-data"
# shellcheck disable=SC2086  # the words of HOOK and NARROW are single words
expect clean "$(found --kernel "$SCRATCH/hook-data" $HOOK)" "judge-log allow-list: the hook suite's kill headed by the data page's charge"
# shellcheck disable=SC2086
expect clean "$(found --kernel "$SCRATCH/hook-data" $NARROW)" "judge-log allow-list: the same kill under the hook entry as it was before"
# shellcheck disable=SC2086
expect clean "$(found --kernel "$SCRATCH/hook-table" $HOOK)" "judge-log allow-list: the hook suite's kill headed by the charge of a page-table page"
# shellcheck disable=SC2086
got=$(found --kernel "$SCRATCH/hook-table" $NARROW)
[ "$got" != found ] || grep -q -F "warning: <4> [    1.111543] hook_guest invoked oom-killer: gfp_mask=$HOOK_TABLE" "$SCRATCH/judge.out" || got="found, but not its head"
expect found "$got" "judge-log allow-list: the kill headed by a page-table page's charge under the hook entry as it was before"
# A boot of ten reports, the first of them the page-table one, and four lone kill lines after
# them (the kernel's ten reports in five seconds): the follower entry counts the ten.
{
    echo "<5>[    0.000000] $FIRST"
    cat "$SCRATCH/hook-table"
    for pid in 123 128 135 140 144 145 150 155 161; do sed "s/123/$pid/g" "$SCRATCH/hook-data"; done
    for pid in 170 172 174 176; do
        echo "<3>[    2.015484] Memory cgroup out of memory: Killed process $pid (hook_guest) total-vm:42388kB, anon-rss:28536kB, file-rss:4kB, shmem-rss:520kB, UID:0 pgtables:100kB oom_score_adj:800"
    done
} > "$SCRATCH/hook-boot"
# shellcheck disable=SC2086
got=$(found --kernel "$SCRATCH/hook-boot" $HOOK)
[ "$got" != clean ] || grep -q "hook-oom-kill-unreported (4)" "$SCRATCH/judge.out" || got="clean, but not by the follower entry's four"
expect clean "$got" "judge-log allow-list: the hook suite's ten reports, one by a page-table page, and four kills past them"
# shellcheck disable=SC2086
got=$(found --kernel "$SCRATCH/hook-boot" $NARROW)
[ "$got" != found ] || ! grep -q "hook-oom-kill-unreported (" "$SCRATCH/judge.out" || got="found, but the follower entry passed records"
expect found "$got" "judge-log allow-list: the same boot under the hook entry as it was before (nine reports, so the four kills are not the follower's)"
# Still not excused: the page-table mask for another task, a kill outside the memory group, a
# mask the entry does not name, the right names with another number, a report raised in a system
# call, and another suite's boot.
sed 's/hook_guest/hook_other/g' "$SCRATCH/hook-table" > "$SCRATCH/hook-x"
# shellcheck disable=SC2086
expect found "$(found --kernel "$SCRATCH/hook-x" $HOOK)" "judge-log allow-list: a kill headed by a page-table page's charge for another task"
sed 's/Memory cgroup out of memory: Killed process/Out of memory: Killed process/; s/CONSTRAINT_MEMCG/CONSTRAINT_NONE/' "$SCRATCH/hook-table" > "$SCRATCH/hook-x"
# shellcheck disable=SC2086
expect found "$(found --kernel "$SCRATCH/hook-x" $HOOK)" "judge-log allow-list: a kill of hook_guest outside its memory group"
for mask in '0x400cc0(GFP_KERNEL_ACCOUNT)' '0x440dc0(GFP_KERNEL_ACCOUNT|__GFP_ZERO|__GFP_COMP|__GFP_NOFAIL)' \
    '0xcc0(GFP_KERNEL_ACCOUNT|__GFP_ZERO|__GFP_COMP)' '0x440dc0(anything at all)'; do
    hook_report 115 "$mask" table > "$SCRATCH/hook-x"
    # shellcheck disable=SC2086
    expect found "$(found --kernel "$SCRATCH/hook-x" $HOOK)" "judge-log allow-list: a kill of hook_guest with the mask $mask"
done
hook_report 115 "$HOOK_TABLE" table syscall > "$SCRATCH/hook-x"
# shellcheck disable=SC2086
expect found "$(found --kernel "$SCRATCH/hook-x" $HOOK)" "judge-log allow-list: a kill of hook_guest raised in a system call"
expect found "$(found --kernel "$SCRATCH/hook-table" --allow "$HERE/tools/kernel-log.allow" --scope guest:small --scope vm:way-lsm)" "judge-log allow-list: the hook suite's kill in another suite's boot"
# The measure mode's boot (hook-measure-oom-kill-unreported, hook-measure-oom-report-suppressed): 246
# kills of hook_guest, as the second run B of the clean Debian VM recorded them: ten reports, 108
# lone kill lines, the limiter's notice of the 108 reports it withheld, ten reports, 118 lone kill
# lines. Clean under the measure mode's name, by those two entries (226 and 1) and not the test
# mode's; under the test mode's name it fails (that mode's six still pass, 220 kills and the notice
# do not), under the trace mode's for all 227, and with the kills' bound at 225 for one record. The
# bounds hold at their edges (236 lone kills in one window, 22 notices) and fail past them; a
# notice before ten whole reports, and another function's notice, fail. The test mode's boot is
# judged as before, and its engine-absent notice fails in a measure boot.
MEASURE="--allow $HERE/tools/kernel-log.allow --scope guest:small --scope vm:way-hook-measure --scope config:way-hook"
lone_kills() { # <first pid> <count>
    awk -v pid="$1" -v n="$2" 'BEGIN { for (i = 0; i < n; i++) printf "<3>[    3.%06d] Memory cgroup out of memory: Killed process %d (hook_guest) total-vm:50516kB, anon-rss:28460kB, file-rss:4kB, shmem-rss:520kB, UID:0 pgtables:96kB oom_score_adj:800\n", i, pid + i }'
}
reports() { # <first pid> <count>: whole reports
    k=0
    while [ "$k" -lt "$2" ]; do sed "s/123/$(($1 + k))/g" "$SCRATCH/hook-data"; k=$((k + 1)); done
}
notice() { echo "<4>[    6.651673] oom_kill_process: $1 callbacks suppressed"; }
warnings() { grep -c '^warning: ' "$SCRATCH/judge.out" || :; }
passed() { grep 'passed by the allow-list' "$SCRATCH/judge.out" || :; }
{ echo "<5>[    0.000000] $FIRST"; reports 200 10; lone_kills 300 108; notice 108; reports 500 10; lone_kills 600 118; } > "$SCRATCH/measure"
# shellcheck disable=SC2086  # the words of MEASURE and HOOK are single words
got=$(found --kernel "$SCRATCH/measure" $MEASURE)
case "$got $(passed)" in
"clean "*'hook-measure-oom-kill-unreported (226), hook-measure-oom-report-suppressed (1)'*) ;;
*) got="$got, $(passed)" ;;
esac
case "$(passed)" in *'hook-oom-kill-unreported ('*) got="$got, and by the test mode's entry" ;; esac
! grep -q 'no record met: .*hook-needs-decide' "$SCRATCH/judge.out" || got="$got, the engine-absent entry named"
expect clean "$got" "judge-log allow-list: the hook suite's measure boot as run B recorded it, clean by its own two entries (226 kills, one notice)"
# shellcheck disable=SC2086
got=$(found --kernel "$SCRATCH/measure" $HOOK)
[ "$got" != found ] || { grep -q '^judge-log: 221 warning lines ' "$SCRATCH/judge.out" && passed | grep -q 'hook-oom-kill-unreported (6)'; } || got="found, but not for 221 records past the test mode's six"
expect found "$got" "judge-log allow-list: the measure boot under the test mode's name fails for 221 records"
got=$(found --kernel "$SCRATCH/measure" --allow "$HERE/tools/kernel-log.allow" --scope guest:small --scope vm:way-hook-trace --scope config:way-hook)
[ "$got" != found ] || grep -q '^judge-log: 227 warning lines ' "$SCRATCH/judge.out" || got="found, but not for all 227 records"
expect found "$got" "judge-log allow-list: the measure boot under the trace mode's name fails for every lone kill and the notice"
awk '/^entry: / { e = $2 } e == "hook-measure-oom-kill-unreported" && /^most: / { print "most: 225"; next } { print }' "$HERE/tools/kernel-log.allow" > "$SCRATCH/measure-225.allow"
got=$(found --kernel "$SCRATCH/measure" --allow "$SCRATCH/measure-225.allow" --scope guest:small --scope vm:way-hook-measure --scope config:way-hook)
[ "$got" != found ] || [ "$(warnings)" = 1 ] || got="found, but for $(warnings) records"
expect found "$got" "judge-log allow-list: with the kills' bound at 225 the measure boot fails for its one record past it"
{ echo "<5>[    0.000000] $FIRST"; reports 200 10; lone_kills 300 236; } > "$SCRATCH/measure-x"
# shellcheck disable=SC2086
expect clean "$(found --kernel "$SCRATCH/measure-x" $MEASURE)" "judge-log allow-list: a measure boot of one window, ten reports and 236 lone kills: the bound"
lone_kills 900 1 >> "$SCRATCH/measure-x"
# shellcheck disable=SC2086
got=$(found --kernel "$SCRATCH/measure-x" $MEASURE)
[ "$got" != found ] || [ "$(warnings)" = 1 ] || got="found, but for $(warnings) records"
expect found "$got" "judge-log allow-list: the 237th lone kill of a measure boot fails, alone"
{ echo "<5>[    0.000000] $FIRST"; reports 200 10; for k in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22; do notice "$k"; done; } > "$SCRATCH/measure-x"
# shellcheck disable=SC2086
expect clean "$(found --kernel "$SCRATCH/measure-x" $MEASURE)" "judge-log allow-list: 22 notices of withheld reports in a measure boot: the bound"
notice 23 >> "$SCRATCH/measure-x"
# shellcheck disable=SC2086
got=$(found --kernel "$SCRATCH/measure-x" $MEASURE)
[ "$got" != found ] || [ "$(warnings)" = 1 ] || got="found, but for $(warnings) records"
expect found "$got" "judge-log allow-list: the 23rd notice of withheld reports fails, alone"
{ echo "<5>[    0.000000] $FIRST"; reports 200 9; notice 5; lone_kills 300 1; } > "$SCRATCH/measure-x"
# shellcheck disable=SC2086
got=$(found --kernel "$SCRATCH/measure-x" $MEASURE)
[ "$got" != found ] || [ "$(warnings)" = 2 ] || got="found, but for $(warnings) records"
expect found "$got" "judge-log allow-list: a notice and a lone kill after nine whole reports both fail"
# The notice's number is bounded by the arithmetic (246 - 10 - 1 = 235 withheld at most): 235 and 1
# pass, 236, 999 and 0 do not.
for n in 1 235; do
    { echo "<5>[    0.000000] $FIRST"; reports 200 10; notice "$n"; } > "$SCRATCH/measure-x"
    # shellcheck disable=SC2086
    expect clean "$(found --kernel "$SCRATCH/measure-x" $MEASURE)" "judge-log allow-list: a measure boot's notice of $n withheld reports"
done
for n in 236 999 0; do
    { echo "<5>[    0.000000] $FIRST"; reports 200 10; notice "$n"; } > "$SCRATCH/measure-x"
    # shellcheck disable=SC2086
    got=$(found --kernel "$SCRATCH/measure-x" $MEASURE)
    [ "$got" != found ] || [ "$(warnings)" = 1 ] || got="found, but for $(warnings) records"
    expect found "$got" "judge-log allow-list: a measure boot's notice of $n withheld reports, more than its kills allow or none, fails"
done
{ echo "<5>[    0.000000] $FIRST"; reports 200 10; echo '<4>[    6.651673] out_of_memory: 108 callbacks suppressed'; } > "$SCRATCH/measure-x"
# shellcheck disable=SC2086
expect found "$(found --kernel "$SCRATCH/measure-x" $MEASURE)" "judge-log allow-list: another function's notice of withheld lines in a measure boot"
# ... the test mode's boot as before (hook-boot above: ten reports, four lone kills) with its
# engine-absent notice: clean by the test mode's entries; under the measure mode's name the four
# kills are the measure entry's and the notice alone fails.
{ cat "$SCRATCH/hook-boot"; echo '<4>[    2.100000] way_hook_oom: Unknown symbol way_decide_shadow (err -2)'; } > "$SCRATCH/hook-test-boot"
# shellcheck disable=SC2086
got=$(found --kernel "$SCRATCH/hook-test-boot" $HOOK)
[ "$got" != clean ] || passed | grep -q 'hook-oom-kill-unreported (4), hook-needs-decide (1)' || got="clean, but not by the test mode's entries"
expect clean "$got" "judge-log allow-list: the test mode's boot with its engine-absent notice, clean by its own entries as before"
# shellcheck disable=SC2086
got=$(found --kernel "$SCRATCH/hook-test-boot" $MEASURE)
[ "$got" != found ] || { [ "$(warnings)" = 1 ] && grep -q '^warning: <4> \[    2.100000\] way_hook_oom: Unknown symbol' "$SCRATCH/judge.out" && passed | grep -q 'hook-measure-oom-kill-unreported (4)'; } || got="found, but not for the notice alone"
expect found "$got" "judge-log allow-list: in a measure boot the test mode's engine-absent notice fails, alone"
# The decide probe's taint notice (tools/kernel-log.allow, decide-test-module) in the two boots
# that run the decide suite's guest test, its own and the store suite's run of it again
# (tests/way-store/regressions.sh), and in no boot that runs another suite's test.
printf '%s\n' "<5>[    0.000000] $FIRST" '<4>[    1.021876] decide_probe: loading out-of-tree module taints kernel.' > "$SCRATCH/decide-taint"
for boot in way-decide way-store-decide; do
    expect clean "$(found --kernel "$SCRATCH/decide-taint" --allow "$HERE/tools/kernel-log.allow" --scope guest:small --scope "vm:$boot")" "judge-log allow-list: the decide probe's taint notice in $boot"
done
for boot in way-decide-way-lsm way-store-way-lsm way-store-engine-test way-decided; do
    expect found "$(found --kernel "$SCRATCH/decide-taint" --allow "$HERE/tools/kernel-log.allow" --scope guest:small --scope "vm:$boot")" "judge-log allow-list: the decide probe's taint notice in $boot, which runs no decide test"
done
# Every name under which a harness runs another suite's guest test again is covered by the
# entries meant for that test (boot-names.py derives the names from the scripts); with the
# decide entry as it was before (vm:way-decide* only), the store's run of it is not.
status=0
python3 -I "$HERE/tests/way-tools/boot-names.py" "$HERE" "$SCRATCH/boot-names" > "$SCRATCH/boot-names.out" 2>&1 || status=$?
tail -n 1 "$SCRATCH/boot-names.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "every boot name a harness gives another suite's test is covered by that test's entries (boot-names.py, exit status)"
status=0
python3 -I -B "$HERE/tests/way-tools/runner-reruns.py" --check > "$SCRATCH/runner-reruns.out" 2>&1 || status=$?
cat "$SCRATCH/runner-reruns.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "every derived runner input and cross-suite harness has a checked guest rerun mapping (runner-reruns.py, exit status)"
status=0
WL_TOOLS_TEST_SCRATCH="$SCRATCH" python3 -I -B "$HERE/tests/way-tools/runner_reruns_test.py" > "$SCRATCH/runner-reruns-test.out" 2>&1 || status=$?
cat "$SCRATCH/runner-reruns-test.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "runner-reruns.py rejects missing inputs and boots and checks both Git trees for reruns (runner_reruns_test.py, exit status)"
# Every rewrite a harness makes of another suite's script matches that script today, and each
# harness checks its rewrites (rewrites_test.py: its steps on the host, writes discarded).
status=0
python3 -I "$HERE/tests/way-tools/rewrites_test.py" "$HERE" > "$SCRATCH/rewrites.out" 2>&1 || status=$?
tail -n 1 "$SCRATCH/rewrites.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "every rewrite of another suite's script matches, and every harness checks its rewrites (rewrites_test.py, exit status)"
sed 's/^scope: vm:way-decide vm:way-store-decide$/scope: vm:way-decide*/' "$HERE/tools/kernel-log.allow" > "$SCRATCH/decide-before.allow"
cmp -s "$HERE/tools/kernel-log.allow" "$SCRATCH/decide-before.allow" && expect "a changed list" "the same list" "boot-names.py: the decide entry as it was before, made from today's"
status=0
python3 -I "$HERE/tests/way-tools/boot-names.py" "$HERE" "$SCRATCH/boot-names" "$SCRATCH/decide-before.allow" > "$SCRATCH/boot-names.out" 2>&1 || status=$?
[ "$status" != 1 ] || grep -q "entry decide-test-module (vm:way-decide\*) does not apply to vm:way-store-decide" "$SCRATCH/boot-names.out" || status="1, but not for way-store-decide"
expect 1 "$status" "boot-names.py: the decide entry as it was before misses the store's run of the decide test (exit status)"
# The W1 payload's quota kill (tools/kernel-log.allow, w1-quota-kill), as the instance records it:
# headed by the data page's charge or by the page-table page's, in the folder of its own suite
# (suite:way-w1) and in the folder w1 of the two scripts that rebuild it (suite:w1). Under the
# entry as it was before (GFP_KERNEL, suite:way-w1 only; W1_BEFORE restores it) the page-table
# report and every report under suite:w1 fail.
# w1_report <mask> <data|table> [syscall]: one report, in kernel record form.
w1_report() {
    hook_report 817 "$1" "$2" ${3:+"$3"} | sed -e 's/hook_guest/w1-probe/g' -e 's/CPU: 2 UID: 0 PID: 817/CPU: 1 UID: 61111 PID: 817/' \
        -e 's#/way-hook#/system.slice/way-w1-limits.service#g' -e 's/UID:0 pgtables/UID:61111 pgtables/' -e 's/oom_score_adj=800/oom_score_adj=0/' \
        -e 's/oom_score_adj:800/oom_score_adj:0/'
}
W1_BEFORE_FROM='from: w1-probe invoked oom-killer: gfp_mask=0x[0-9a-f]+\(GFP_KERNEL\), order=0, oom_score_adj=0'
W1_BEFORE_FROM="$W1_BEFORE_FROM" awk '/^entry: / { entry = $2 } entry == "w1-quota-kill" && /^from: / { print ENVIRON["W1_BEFORE_FROM"]; next }
    entry == "w1-quota-kill" && /^scope: / { print "scope: suite:way-w1"; next } { print }' "$HERE/tools/kernel-log.allow" > "$SCRATCH/w1-before.allow"
cmp -s "$HERE/tools/kernel-log.allow" "$SCRATCH/w1-before.allow" && expect "a narrower list" "the same list" "judge-log allow-list: the W1 entry as it was before, made from today's"
w1_report "$HOOK_DATA" data > "$SCRATCH/w1-data"
w1_report "$HOOK_TABLE" table > "$SCRATCH/w1-table"
for word in way-w1 w1; do
    for kind in data table; do
        expect clean "$(found --kernel "$SCRATCH/w1-$kind" --allow "$HERE/tools/kernel-log.allow" --scope guest:instance --scope payload:payload --scope "suite:$word")" "judge-log allow-list: the W1 quota kill headed by the $kind charge, suite:$word"
    done
done
expect clean "$(found --kernel "$SCRATCH/w1-data" --allow "$SCRATCH/w1-before.allow" --scope guest:instance --scope payload:payload --scope suite:way-w1)" "judge-log allow-list: the W1 kill headed by the data charge under the entry as it was before, suite:way-w1"
expect found "$(found --kernel "$SCRATCH/w1-table" --allow "$SCRATCH/w1-before.allow" --scope guest:instance --scope payload:payload --scope suite:way-w1)" "judge-log allow-list: the W1 kill headed by the page-table charge under the entry as it was before"
expect found "$(found --kernel "$SCRATCH/w1-data" --allow "$SCRATCH/w1-before.allow" --scope guest:instance --scope payload:payload --scope suite:w1)" "judge-log allow-list: the W1 kill in the rebuilt payload's folder under the entry as it was before"
sed 's/w1-probe/w1-other/g' "$SCRATCH/w1-table" > "$SCRATCH/w1-x"
expect found "$(found --kernel "$SCRATCH/w1-x" --allow "$HERE/tools/kernel-log.allow" --scope guest:instance --scope suite:w1)" "judge-log allow-list: the W1 kill's form for another task"
sed 's/Memory cgroup out of memory: Killed process/Out of memory: Killed process/' "$SCRATCH/w1-table" > "$SCRATCH/w1-x"
expect found "$(found --kernel "$SCRATCH/w1-x" --allow "$HERE/tools/kernel-log.allow" --scope guest:instance --scope suite:w1)" "judge-log allow-list: a kill of w1-probe outside its memory group"
w1_report '0x400cc0(GFP_KERNEL_ACCOUNT)' table > "$SCRATCH/w1-x"
expect found "$(found --kernel "$SCRATCH/w1-x" --allow "$HERE/tools/kernel-log.allow" --scope guest:instance --scope suite:w1)" "judge-log allow-list: a kill of w1-probe with a mask the entry does not name"
w1_report "$HOOK_TABLE" table syscall > "$SCRATCH/w1-x"
expect found "$(found --kernel "$SCRATCH/w1-x" --allow "$HERE/tools/kernel-log.allow" --scope guest:instance --scope suite:w1)" "judge-log allow-list: a kill of w1-probe raised in a system call"
expect found "$(found --kernel "$SCRATCH/w1-table" --allow "$HERE/tools/kernel-log.allow" --scope guest:instance --scope payload:payload --scope suite:way-prompt)" "judge-log allow-list: the W1 kill in another suite's instance"
# The store's tampered fixtures: excused in the store suite's own boot, not in the store
# harness's boots of other suites' tests.
printf '%s\n' "<5>[    0.000000] $FIRST" '<3>[    2.000000] fs-verity (loop0, inode 12): Incorrect file signature' > "$SCRATCH/verity"
expect clean "$(found --kernel "$SCRATCH/verity" --allow "$HERE/tools/kernel-log.allow" --scope guest:small --scope vm:way-store)" "judge-log allow-list: the store's tampered fixture in way-store"
for boot in way-store-decide way-store-engine-test way-store-way-lsm; do
    expect found "$(found --kernel "$SCRATCH/verity" --allow "$HERE/tools/kernel-log.allow" --scope guest:small --scope "vm:$boot")" "judge-log allow-list: the store's tampered fixture in $boot, which runs another suite's test"
done
# boot-names.py: the W1 entry as it was before misses the rebuilt payloads' folder; and it
# fails closed (exit 2, naming the script) for a harness it cannot derive, a call it does not
# understand beside one it does, and a run script that fails after it gave its name.
status=0
python3 -I "$HERE/tests/way-tools/boot-names.py" "$HERE" "$SCRATCH/boot-names" "$SCRATCH/w1-before.allow" > "$SCRATCH/boot-names.out" 2>&1 || status=$?
[ "$status" != 1 ] || [ "$(grep -c 'entry w1-quota-kill .* does not apply to suite:w1' "$SCRATCH/boot-names.out")" = 2 ] || status="1, but not for both rebuilds of the W1 payload"
expect 1 "$status" "boot-names.py: the W1 entry as it was before misses tests/way-agentic/w1.sh and tests/way-image/services.sh (exit status)"
# The same two entries written with a word joined before them by & (review F4 of the Debian
# base): the check reads every part of a joined word, not only its first.
awk '/^entry: / { entry = substr($0, 8) }
    entry == "w1-quota-kill" && /^scope: / { print "scope: base:other&suite:way-w1"; next } { print }' "$HERE/tools/kernel-log.allow" > "$SCRATCH/w1-joined.allow"
status=0
python3 -I "$HERE/tests/way-tools/boot-names.py" "$HERE" "$SCRATCH/boot-names" "$SCRATCH/w1-joined.allow" > "$SCRATCH/boot-names.out" 2>&1 || status=$?
[ "$status" != 1 ] || [ "$(grep -c 'entry w1-quota-kill .* does not apply to suite:w1' "$SCRATCH/boot-names.out")" = 2 ] || status="1, but not for both rebuilds of the W1 payload"
expect 1 "$status" "boot-names.py: the W1 entry as it was before, behind a joined base: word, misses the same rebuilds (exit status)"
sed 's/^scope: vm:way-decide vm:way-store-decide$/scope: guest:small\&vm:way-decide*/' "$HERE/tools/kernel-log.allow" > "$SCRATCH/decide-joined.allow"
status=0
python3 -I "$HERE/tests/way-tools/boot-names.py" "$HERE" "$SCRATCH/boot-names" "$SCRATCH/decide-joined.allow" > "$SCRATCH/boot-names.out" 2>&1 || status=$?
[ "$status" != 1 ] || grep -q "does not apply to vm:way-store-decide" "$SCRATCH/boot-names.out" || status="1, but not for way-store-decide"
expect 1 "$status" "boot-names.py: the decide entry as it was before, behind a joined word, misses the store's run of the decide test (exit status)"
got=$(python3 -I - "$HERE/tests/way-tools/boot-names.py" <<'EOF'
import importlib.util, sys
spec = importlib.util.spec_from_file_location('names', sys.argv[1])
names = importlib.util.module_from_spec(spec)
spec.loader.exec_module(names)
print(' '.join(str(names.fits(w, 'payload:desktop')) for w in ('payload:desktop&', '&payload:desktop', 'payload:desktop&&base:other', 'payload:desktop&base:other')))
EOF
)
expect "False False False True" "$got" "boot-names.py: a joined word with an empty part fits no boot, as in the judge"
# fake_repo <name>: a copy of the scripts boot-names.py reads (tests/ and hosttests/, and the
# scripts under tools/, where a row of its table may stand), to plant a script in.
fake_repo() {
    rm -rf "${SCRATCH:?}/fake-$1"
    mkdir -p "$SCRATCH/fake-$1/tools"
    (cd "$HERE" && { find tests hosttests -mindepth 2 -maxdepth 2 -type f \( -name '*.sh' -o -name '*.py' -o -name '*.md' \)
                     find tools -type f \( -name '*.sh' -o -name '*.py' \); } |
        while IFS= read -r f; do fdir=$(dirname -- "$f" && echo .); fdir=${fdir%?}; fdir=${fdir%?}; mkdir -p "$SCRATCH/fake-$1/$fdir"; cp "$f" "$SCRATCH/fake-$1/$f"; done)
    cp "$HERE/tools/kernel-log.allow" "$SCRATCH/fake-$1/tools/"
}
# fake_names <name> <case> <grep text>: exit 2 and the reason named.
fake_names() {
    status=0
    python3 -I "$HERE/tests/way-tools/boot-names.py" "$SCRATCH/fake-$1" "$SCRATCH/boot-names-$1" > "$SCRATCH/boot-names.out" 2>&1 || status=$?
    [ "$status" != 2 ] || grep -q -F "$3" "$SCRATCH/boot-names.out" || status="2, but not for $3"
    expect 2 "$status" "boot-names.py fails closed: $2 (exit status)"
}
fake_repo plain
status=0
python3 -I "$HERE/tests/way-tools/boot-names.py" "$SCRATCH/fake-plain" "$SCRATCH/boot-names-plain" > "$SCRATCH/boot-names.out" 2>&1 || status=$?
expect 0 "$status" "boot-names.py on an unchanged copy of the scripts (exit status)"
fake_repo sed
mkdir -p "$SCRATCH/fake-sed/tests/way-zz"
printf '%s\n' '#!/bin/sh' 'WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}' \
    "sed 's/NAME=way-lsm/NAME=way-zz-lsm/' \"\$WL/tests/way-lsm/run.sh\" > \"\$WL/local/tmp/way-zz/run.sh\"" \
    'sh "$WL/local/tmp/way-zz/run.sh" normal' > "$SCRATCH/fake-sed/tests/way-zz/regressions.sh"
fake_names sed "a harness that renames with sed" "tests/way-zz/regressions.sh: it names another suite's scripts, is not derived and is not in the table"
fake_repo shape
printf '%s\n' '( sh "$TMPDIR/regressions/way-lsm/run.sh" off )' >> "$SCRATCH/fake-shape/tests/way-store/regressions.sh"
fake_names shape "a call it does not understand beside the ones it does" "tests/way-store/regressions.sh: a line that runs a script in a form the check does not understand"
fake_repo late
printf '%s\n' 'exit 3' >> "$SCRATCH/fake-late/tests/way-decide/run.sh"
fake_names late "a run script that fails after it gave its name" "the dry run of tests/way-decide/run.sh normal exited 3"
expect error "$(found --console "$SCRATCH/no-such-file")" "judge-log a file that is not there"
expect error "$(found "$SCRATCH/one")" "judge-log a file without its kind"

# --- 2. tools/run-vm.sh ---------------------------------------------------------------------
# vm_serial <file of test lines> <file of kernel messages> [first sequence number] [file of
# late kernel messages] [the test's exit status]: the console of a run that is a pass but for
# those. The kernel messages come where a test provokes them: not on the console while the
# test runs, and in the kernel log the guest's first process hands over at the end. The late
# ones come after the hand-over, when the console shows the kernel's messages of priority 0
# to 4 as they are made, and no others: the hand-over's own record of priority 4 shows that.
vm_serial() {
    {
        echo "[    0.000000] $FIRST"
        echo "[    0.906827] Run /init as init process"
        echo
        echo "WAY-INIT commit=$COMMIT"
        echo "WAY-BOOT kernel=7.3.4-way+"
        cat "$1"
        echo "WAY-TEST exit=${5:-0}"
        echo
        echo "WAY-KMSG-BEGIN"
        kmsg "${3:-0}" "$2"
        echo "WAY-DONE"
        echo "[   13.600000] $PROOF"
        echo "WAY-KMSG-END $SECRET last=$((${3:-0} + 2 + $(wc -l < "$2"))) status=${5:-0} tail=console"
        [ -z "${4:-}" ] || awk '{ printf "[   13.61%04d] %s\n", NR, $0 }' "$4"
        echo "[   13.651785] reboot: Power down"
    } | sed 's/$/\r/' > "$SCRATCH/case/serial"
    rm -f "$SCRATCH/case/status"
}
# change <sed or awk command...>: the prepared console, changed.
change() {
    "$@" "$SCRATCH/case/serial" > "$SCRATCH/changed"
    cp "$SCRATCH/changed" "$SCRATCH/case/serial"
}
# How the runner is read: its status, the log its own last line names, and why a run failed
# from its record of reasons (tools/run-reasons.sh, tools/run-vm-verdict.sh), never from text.
. "$HERE/tools/run-reasons.sh"
. "$HERE/tools/run-vm-verdict.sh"
# The record of each run's reasons, named here (WL_VM_RECORD) and removed before every run.
WL_VM_RECORD=$SCRATCH/record
export WL_VM_RECORD
# vm_got <pass|fail> [code...]: run tools/run-vm.sh on the prepared console (with $VM_PATH first
# on PATH); its result in $got. The verdict is the runner's status; the log is the one its last
# line names. A run expected to fail must fail for exactly the reasons named (run_vm_failed_for):
# a failed console copy or another rule beside them is not the failure expected.
VM_PATH=""
vm_got() {
    want=$1
    shift
    rm -f "$WL_VM_RECORD"
    status=0
    PATH=${VM_PATH:+$VM_PATH:}$SCRATCH/bin:$PATH WL_TOOLS_CASE=$SCRATCH/case WL_KERNEL_OUT=$KERNEL WL_VM_SECONDS=20 \
        sh "$WL/tools/run-vm.sh" "$NAME" > "$SCRATCH/run.out" 2>&1 || status=$?
    got=pass
    [ "$status" -eq 0 ] || got=fail
    # The run folder the runner made holds a copy of the console, its record and nothing else.
    if ! log=$(run_vm_log "$SCRATCH/run.out" "$status"); then
        got="$got, without the runner's verdict as its last line"
    else
        cmp -s "$log" "$SCRATCH/case/serial" || got="$got on another log than the prepared one"
        if [ "$want" = fail ] && [ "$got" = fail ] && ! run_vm_failed_for "$SCRATCH/run.out" "$status" "$@"; then
            got="fail, $run_vm_why"
        fi
        if [ "$status" -eq 0 ] && { [ ! -f "$WL_VM_RECORD" ] || [ -s "$WL_VM_RECORD" ]; }; then
            got="$got, without an empty record of reasons"
        fi
        # The record is kept for a case's further questions ($SCRATCH/last.reasons).
        cp "$WL_VM_RECORD" "$SCRATCH/last.reasons" 2>/dev/null || : > "$SCRATCH/last.reasons"
        rm -f "$log" "${log%/*}/reasons"
        rmdir "${log%/*}" 2>/dev/null || got="$got, and files left in the run folder"
    fi
}
# vm <pass|fail> <name> [code...]: the same, as a case; a negative case names its reasons' codes.
vm() {
    vm_want=$1 vm_name=$2
    shift 2
    vm_got "$vm_want" "$@"
    expect "$vm_want" "$got" "run-vm $vm_name"
}
SPLAT_TEXT="WARNING: security/way/core.c:120 at way_task_alloc+0x4c/0x90, CPU#2: rt/312"
LATE="clocksource: Watchdog remote CPU 1 read timed out"
FORGED=00000000000000000000000000000000000000000000000000000000000f0e9e
printf '%s\n' "@4 $SPLAT_TEXT" > "$SCRATCH/warned"
# What a test prints to pass for the hand-over: a clean kernel log, an end line, the tail.
{
    echo "WAY-KMSG-BEGIN"
    kmsg 0 "$SCRATCH/none"
    echo "WAY-DONE"
    echo "WAY-KMSG-END $FORGED last=2 status=0 tail=console"
    echo "[   13.651785] reboot: Power down"
} > "$SCRATCH/forged"

vm_serial "$SCRATCH/none" "$SCRATCH/none"
vm pass "a clean run"
if grep -q 'log_buf_len=' "$SCRATCH/case/arguments"; then got=asked; else got="not asked"; fi
expect asked "$got" "run-vm gives the kernel log a ring that tests do not fill (log_buf_len on the command line)"
# The ending flushes printk's rate limiter: with Linux audit in the kernel (its start record in
# the log), the hand-over's own audit record, bound to this end line's secret, must stand in it.
AUDIT_START="@5 audit: type=2000 audit(1795010071.232:1): state=initialized audit_enabled=0 res=1"
flush_record() { echo "@5 audit: type=1107 audit(1795010075.000:2): pid=1 uid=0 auid=4294967295 ses=4294967295 msg='way-handover-flush-$1'"; }
flush_apparmor() { echo "@5 audit: type=1400 audit(1795010075.000:2): apparmor=\"STATUS\" operation=\"profile_remove\" info=\"profile does not exist\" error=-2 profile=\"unconfined\" name=\"way-handover-flush-$1\" pid=692 comm=\"run.sh\""; }
printf '%s\n' "$AUDIT_START" > "$SCRATCH/audited"
vm_serial "$SCRATCH/none" "$SCRATCH/audited"
vm fail "a kernel with Linux audit whose log holds no flush of its rate limiter at the end" judge.no-ratelimit-flush
{ echo "$AUDIT_START"; flush_record "$(printf %s "$SECRET" | cut -c1-16)"; } > "$SCRATCH/audited"
vm_serial "$SCRATCH/none" "$SCRATCH/audited"
vm pass "a kernel with Linux audit whose log holds the hand-over's flush of its rate limiter"
{ echo "$AUDIT_START"; flush_apparmor "$(printf %s "$SECRET" | cut -c1-16)"; } > "$SCRATCH/audited"
vm_serial "$SCRATCH/none" "$SCRATCH/audited"
vm pass "the same flush made through AppArmor's refusal to remove a profile that does not exist"
{ echo "$AUDIT_START"; flush_record 0123456789abcdef; } > "$SCRATCH/audited"
vm_serial "$SCRATCH/none" "$SCRATCH/audited"
vm fail "a flush record of the rate limiter that is not bound to this end line's secret (a test's own)" judge.no-ratelimit-flush

while read -r name line; do
    printf '%s\n' "$line" > "$SCRATCH/lines"
    vm_serial "$SCRATCH/lines" "$SCRATCH/none"
    vm fail "marker $name" judge.log.marker
done < "$SCRATCH/markers"
texts "$SCRATCH/not-markers" > "$SCRATCH/lines"
vm_serial "$SCRATCH/lines" "$SCRATCH/none"
vm pass "lines that are not markers"

while read -r name line; do
    printf '%s\n' "$line" > "$SCRATCH/lines"
    vm_serial "$SCRATCH/none" "$SCRATCH/lines"
    vm fail "splat during the test: $name" judge.log.splat
    # The same after the hand-over, on the way to the power-off.
    vm_serial "$SCRATCH/none" "$SCRATCH/none" 0 "$SCRATCH/lines"
    vm fail "splat after the hand-over: $name" judge.log.splat judge.log.warning
done < "$SCRATCH/splats"
texts "$SCRATCH/healthy" > "$SCRATCH/lines"
vm_serial "$SCRATCH/none" "$SCRATCH/lines"
vm pass "what the kernel prints in a healthy run"
# After the hand-over's last read the console takes priority 0 to 4 alone: a kernel line
# there is a warning or worse, whatever it says, and fails unless the allow-list names it.
vm_serial "$SCRATCH/none" "$SCRATCH/none" 0 "$SCRATCH/lines"
vm fail "the same lines on the console after the hand-over's last read" judge.log.warning

# The kernel's warnings: a record of priority 0 to 4 fails the run, splat or not.
for priority in 0 1 2 3 4; do
    printf '%s\n' "@$priority something the kernel thought worth a warning or more" > "$SCRATCH/lines"
    vm_serial "$SCRATCH/none" "$SCRATCH/lines"
    vm fail "a kernel record of priority $priority that is no splat" judge.log.warning
done
grep -q -F "judge.log.warning 1 <4> [   12.345679] something the kernel thought worth a warning or more" "$SCRATCH/last.reasons" ||
    expect named "not named" "run-vm's record names the warning it found, with its priority"
printf '%s\n' "@5 something the kernel thought worth a notice" "@7 and a debugging line" > "$SCRATCH/lines"
vm_serial "$SCRATCH/none" "$SCRATCH/lines"
vm pass "kernel records of priority 5 and 7"
printf '%s\n' "@12 a program's record of priority 4 (facility 1)" > "$SCRATCH/lines"
vm_serial "$SCRATCH/none" "$SCRATCH/lines"
vm pass "a program's record of priority 4 in the kernel log"
# The allow-list: an entry passes the record only in its scope, and only with a reason.
cp "$WL/tools/kernel-log.allow" "$SCRATCH/real.allow"
printf '%s\n' "@4 test: a harmless warning 17 of this guest" > "$SCRATCH/lines"
allow_entry() {
    { cat "$SCRATCH/real.allow"; printf '\nentry: test-warning\nscope: %s\npriority: %s\npattern: test: a harmless warning [0-9]+ of this guest\n%s\n' "$1" "$2" "$3"; } > "$WL/tools/kernel-log.allow"
}
REASON="reason: A line the host test makes up to see that an entry passes it only where it applies."
allow_entry "vm:$NAME" 4 "$REASON"
vm_serial "$SCRATCH/none" "$SCRATCH/lines"
vm pass "a warning that an entry of the allow-list names for this guest"
grep -q "passed by the allow-list: .*test-warning (1)" "$SCRATCH/run.out" || expect said "not said" "run-vm says which entries passed records"
vm_serial "$SCRATCH/none" "$SCRATCH/none" 0 "$SCRATCH/lines"
change sed 's/ @4 test: / test: /'
vm pass "the same warning on the console after the last read, where its priority is not known"
allow_entry "vm:another-guest" 4 "$REASON"
vm_serial "$SCRATCH/none" "$SCRATCH/lines"
vm fail "the same warning when the entry is for another guest" judge.log.warning
allow_entry "guest:small" 4 "$REASON"
vm_serial "$SCRATCH/none" "$SCRATCH/lines"
vm pass "the same warning when the entry is for every small guest"
allow_entry "guest:instance" 4 "$REASON"
vm_serial "$SCRATCH/none" "$SCRATCH/lines"
vm fail "the same warning when the entry is for instances" judge.log.warning
allow_entry "vm:$NAME" 3 "$REASON"
vm_serial "$SCRATCH/none" "$SCRATCH/lines"
vm fail "the same warning when the entry is for another priority" judge.log.warning
allow_entry "vm:$NAME" 4 ""
vm_serial "$SCRATCH/none" "$SCRATCH/lines"
vm fail "an entry without a reason: the list is refused, and the run with it" judge.log.refused
vm_serial "$SCRATCH/none" "$SCRATCH/none"
vm fail "a clean run under a list with an entry without a reason" judge.log.refused
allow_entry "vm:$NAME" 4 "reason: because."
vm_serial "$SCRATCH/none" "$SCRATCH/lines"
vm fail "an entry whose reason is no sentence" judge.log.refused
allow_entry "vm:$NAME" 4 "$REASON"
vm_serial "$SCRATCH/none" "$SCRATCH/none"
vm pass "a clean run under an entry that nothing met"
grep -q "entries for this boot that no record met: .*test-warning" "$SCRATCH/run.out" || expect said "not said" "run-vm names an entry that no record met"
printf '%s\n' "@4 test: a harmless warning 17 of this guest, and more" > "$SCRATCH/lines"
vm_serial "$SCRATCH/none" "$SCRATCH/lines"
vm fail "a warning that only begins like the entry's pattern" judge.log.warning
cp "$SCRATCH/real.allow" "$WL/tools/kernel-log.allow"

# The test's verdict is its exit status as the first process saw it, in the end line. What
# the test printed, or did not get to print, does not stand in for it.
vm_serial "$SCRATCH/none" "$SCRATCH/none" 0 "" 3
vm fail "a test script that exits 3" judge.log.marker judge.test-status
vm_serial "$SCRATCH/none" "$SCRATCH/none" 0 "" 137
change grep -v '^WAY-TEST exit='
vm fail "a script that was killed before its exit line (the test killed its parent)" judge.test-status
printf '%s\n' "WAY-TEST exit=0" > "$SCRATCH/lines"
vm_serial "$SCRATCH/lines" "$SCRATCH/none" 0 "" 137
change grep -v '^WAY-TEST exit=137'
vm fail "the same, and the test printed an exit line of 0 itself" judge.test-status
vm_serial "$SCRATCH/none" "$SCRATCH/none"
change grep -v '^WAY-TEST exit='
vm pass "a guest without a test: no exit line, and the script's status is 0"

# A program's words are not the kernel's: on the console, and written into the kernel log.
texts "$SCRATCH/program" > "$SCRATCH/lines"
vm_serial "$SCRATCH/lines" "$SCRATCH/none"
vm pass "alarming text that a test printed, lines shaped like the kernel's among it"
texts "$SCRATCH/splats" | sed 's/^/@13 /' > "$SCRATCH/lines"
vm_serial "$SCRATCH/none" "$SCRATCH/lines"
vm pass "splat words that a program wrote into the kernel log"
# When the console is opened the kernel shows its last pending record again: a program's
# record of the print, seen once more without its priority, is still the program's.
printf '%s\n' "@13 $SPLAT_TEXT" > "$SCRATCH/lines"
vm_serial "$SCRATCH/none" "$SCRATCH/lines"
change sed "s|^WAY-KMSG-END.*|&\n[   12.345679] $SPLAT_TEXT|"
vm pass "a program's record of the kernel log shown again after the hand-over"

# A kernel record around the end of the hand-over never fails a healthy run, and is judged.
# (A run of the red team's decide probe once failed on exactly this record.) However many
# arrive while the log is printed, they are printed with it; one the console shows again is
# the same message, judged in the print with its priority. A kernel line of the open console
# that is in no record came after the last read: of priority 0 to 4, and it fails.
printf '%s\n' "$LATE" > "$SCRATCH/lines"
vm_serial "$SCRATCH/none" "$SCRATCH/lines"
change sed "s|^WAY-KMSG-END|[   12.345679] $LATE\n&|"
vm pass "a healthy record of the print that the console showed again before the end line"
vm_serial "$SCRATCH/none" "$SCRATCH/none"
change sed "s|^WAY-KMSG-END|[   13.590000] $LATE\n&|"
vm fail "a kernel line between the console's opening and the end line that is in no record" judge.log.warning
vm_serial "$SCRATCH/none" "$SCRATCH/none"
change sed "s|^WAY-KMSG-END|[   13.590000] $SPLAT_TEXT\n&|"
vm fail "a splat the console showed between its opening and the end line" judge.log.splat judge.log.warning
for count in 30 300 3000; do
    awk -v late="$LATE" -v n="$count" 'BEGIN { for (i = 0; i < n; i++) print late }' > "$SCRATCH/lines"
    vm_serial "$SCRATCH/none" "$SCRATCH/lines"
    vm pass "a burst of $count late records in the log"
done
# Every way out of the runner gives its status and, from the moment the run's folder exists, one
# verdict line, its last, and its record of reasons; it leaves no process of the run behind. Each
# of the four rules of tools/run-vm.sh is proved by an enumeration (A signals, B the run's
# session, C the record, D the deadline). The stand-ins say their processes in
# $SCRATCH/case/pids (every process of theirs, children and grandchildren too).
mkdir -p "$SCRATCH/hold" "$SCRATCH/badtr" "$SCRATCH/slowmkdir"
# hold: the guest plays the prepared console; WL_TOOLS_HOLD=1 then stays until stopped; =ignore
# ignores TERM too; =fork, =forkhold, =grandchild leave a child (not on the console, on it, a
# grandchild on it) and the guest itself exits at once; =exit exits after the console.
cat > "$SCRATCH/hold/qemu-system-x86_64" <<'STANDIN'
#!/bin/sh
echo "$$" >> "$WL_TOOLS_CASE/pids"
cat "$WL_TOOLS_CASE/serial"
case ${WL_TOOLS_HOLD:-} in
"") exit 0 ;;
ignore) trap '' TERM; exec sleep 60 ;;
fork) sh -c 'echo "$$" >> "$WL_TOOLS_CASE/pids"; exec sleep 60' > /dev/null 2>&1 & exit 0 ;;
forkhold) sh -c 'echo "$$" >> "$WL_TOOLS_CASE/pids"; exec sleep 60' & exit 0 ;;
grandchild) sh -c 'sh -c '\''echo "$$" >> "$WL_TOOLS_CASE/pids"; exec sleep 60'\'' & echo "$$" >> "$WL_TOOLS_CASE/pids"; exit 0' & exit 0 ;;
*) exec sleep 60 ;;
esac
STANDIN
printf '%s\n' '#!/bin/sh' 'echo "$$" >> "$WL_TOOLS_CASE/pids"' 'exec sleep 60' > "$SCRATCH/hold/swtpm"
# The runner's copy of the console failing, early and late (tools/run-vm-verdict.sh).
run_vm_failing_copies "$SCRATCH/copies"
# A command of the runner itself that fails (tr names the run's scopes, after the guest ended).
printf '%s\n' '#!/bin/sh' 'exit 1' > "$SCRATCH/badtr/tr"
# The run's folder, made slowly: a signal may come while it is made.
printf '%s\n' '#!/bin/sh' 'case "$*" in *"/vm-$WL_TOOLS_NAME-"*) : > "$WL_TOOLS_CASE/mkdir"; sleep 1 ;; esac' \
    "exec $(command -v mkdir) \"\$@\"" > "$SCRATCH/slowmkdir/mkdir"
# A launcher that gives every signal a process can be given back its default handling before it
# starts the runner: a shell that began with a signal ignored cannot catch it (a job started
# with & begins with INT and QUIT ignored, nohup leaves HUP so, Python itself PIPE); the cases
# hold however this suite was started.
printf '%s\n' 'import os, signal, sys' 'for number in range(1, 65):' \
    '    try:' '        signal.signal(number, signal.SIG_DFL)' '    except (OSError, ValueError):' '        pass' \
    'os.execvp(sys.argv[1], sys.argv[1:])' > "$SCRATCH/signals-default.py"
chmod 755 "$SCRATCH/hold/qemu-system-x86_64" "$SCRATCH/hold/swtpm" "$SCRATCH/badtr/tr" "$SCRATCH/slowmkdir/mkdir"
RUN_TOOLS=$HERE/tools
. "$HERE/tools/run-session.sh"
# vm_end <pass|fail> <name> <codes or -> <signal or -> [PATH entries]: run the runner on the
# prepared console, with the TPM, on those stand-ins, started by the launcher above; send it the
# signal once its guest is up (VM_END_WAIT=mkdir: while its folder is made; VM_END_SECOND: a
# second signal half a second later; VM_END_HOLD: the guest's WL_TOOLS_HOLD; VM_END_SECONDS:
# its time limit; VM_END_STATUS, VM_END_DETAIL: the status and the first reason's detail it
# must give). The status, its verdict as the last line, the record: empty for a pass, exactly the
# codes named (space-separated) for a failure, any for "any"; no process of the stand-ins still
# running; the run's folder empty but for the log and the record. vm_end_got leaves it in $got.
VM_END_WAIT="" VM_END_SECOND="" VM_END_HOLD="" VM_END_SECONDS=20 VM_END_STATUS="" VM_END_DETAIL=""
vm_end_got() {
    rm -f "$SCRATCH/case/pids" "$SCRATCH/case/mkdir" "$WL_VM_RECORD"
    PATH=${5:+$5:}$SCRATCH/hold:$SCRATCH/bin:$PATH WL_TOOLS_CASE=$SCRATCH/case WL_TOOLS_NAME=$NAME \
        WL_KERNEL_OUT=$KERNEL WL_VM_SECONDS=$VM_END_SECONDS WL_VM_TPM=1 \
        WL_TOOLS_HOLD=${VM_END_HOLD:-$(case $4 in -) ;; *) echo 1 ;; esac)} \
        python3 -I "$SCRATCH/signals-default.py" sh "$WL/tools/run-vm.sh" "$NAME" > "$SCRATCH/run.out" 2>&1 &
    runner=$!
    if [ "$4" != - ]; then
        tries=0
        if [ "$VM_END_WAIT" = mkdir ]; then
            until [ -e "$SCRATCH/case/mkdir" ] || [ "$tries" -ge 100 ]; do sleep 0.1; tries=$((tries + 1)); done
        else
            until [ "$(cat "$SCRATCH/case/pids" 2>/dev/null | wc -l)" -ge 2 ] && [ -s "$SCRATCH/run.out" ] || [ "$tries" -ge 100 ]; do
                sleep 0.1
                tries=$((tries + 1))
            done
        fi
        kill -s "$4" "$runner"
        [ -z "$VM_END_SECOND" ] || { sleep 0.5; kill -s "$VM_END_SECOND" "$runner"; }
    fi
    status=0
    wait "$runner" || status=$?
    got=pass
    [ "$status" -eq 0 ] || got=fail
    if ! log=$(run_vm_log "$SCRATCH/run.out" "$status"); then
        got="$got, without the runner's verdict as its last line"
        log=""
    elif [ "$1" = fail ] && [ "$got" = fail ]; then
        # shellcheck disable=SC2086  # the codes are words
        run_vm_failed_for "$SCRATCH/run.out" "$status" $3 || got="fail, $run_vm_why"
    elif [ "$got" = pass ] && [ -s "$WL_VM_RECORD" ]; then
        got="$got, with reasons in its record"
    fi
    [ -z "$VM_END_STATUS" ] || [ "$status" = "$VM_END_STATUS" ] || got="$got, status $status"
    if [ -n "$VM_END_DETAIL" ] && [ "$(run_vm_reason "$SCRATCH/run.out" "$status" "${VM_END_DETAIL%% *}" 2>/dev/null)" != "${VM_END_DETAIL#* }" ]; then
        got="$got, without the reason '$VM_END_DETAIL'"
    fi
    vm_alive=""
    tries=0
    for pid in $(cat "$SCRATCH/case/pids" 2>/dev/null); do
        while [ -n "$(ps -o stat= -p "$pid" 2>/dev/null | grep -v Z)" ] && [ "$tries" -lt 30 ]; do sleep 0.1; tries=$((tries + 1)); done
        [ -z "$(ps -o stat= -p "$pid" 2>/dev/null | grep -v Z)" ] || vm_alive="$vm_alive $pid"
    done
    [ -z "$vm_alive" ] || got="$got, a process of the run left running:$vm_alive"
    if [ -n "$log" ]; then
        rm -f "$log" "${log%/*}/reasons"
        [ ! -d "${log%/*}/tpm" ] || rmdir "${log%/*}/tpm" 2>/dev/null || :
        rmdir "${log%/*}" 2>/dev/null || got="$got, and files left in the run folder"
    fi
}
vm_end() {
    vm_end_got "$@"
    expect "$1" "$got" "run-vm $2"
}
vm_serial "$SCRATCH/none" "$SCRATCH/none"
vm_end pass "a clean run with a TPM" - -
vm_end fail "a command of the runner that failed after the guest" stopped - "$SCRATCH/badtr"
# The copy of the console failing early (the guest's writes refused, its log cut short, so the
# judge fails it too) and late (the whole console copied, then the copy's failure).
vm_end fail "a copy of the console that failed late, the whole console copied" copy - "$SCRATCH/copies/late"
VM_END_WAIT=mkdir
vm_end fail "a runner stopped by TERM while it makes the run's folder" signal TERM "$SCRATCH/slowmkdir"
VM_END_WAIT=""
# Nothing that can fail runs after the verdict line, and the exit handler delivers FAIL when no
# line was delivered. A removal of the runner's file of lines that fails (rm, a stand-in) must
# neither turn a PASS into status 1 nor leave a PASS line beside a failing status; a record of
# reasons that cannot be written (mv, a stand-in) together with a file of lines that cannot be
# written must still end with the FAIL line and status 1.
mkdir -p "$SCRATCH/badrm" "$SCRATCH/badrecord"
printf '%s\n' '#!/bin/sh' 'for argument; do case $argument in */lines) exit 1 ;; esac; done' \
    "exec $(command -v rm) \"\$@\"" > "$SCRATCH/badrm/rm"
printf '%s\n' '#!/bin/sh' 'for argument; do case $argument in */reasons) chmod 400 "${argument%/*}/lines"; exit 1 ;; esac; done' \
    "exec $(command -v mv) \"\$@\"" > "$SCRATCH/badrecord/mv"
chmod 755 "$SCRATCH/badrm/rm" "$SCRATCH/badrecord/mv"
vm_end_got pass "" - - "$SCRATCH/badrm"
# The stand-in keeps the runner from removing its file of lines: that file, and only it, stays.
if [ "$got" = "pass, and files left in the run folder" ] && [ "$(ls -A "${log%/*}")" = lines ]; then
    rm -f "${log%/*}/lines"
    rmdir "${log%/*}"
    got=pass
fi
expect pass "$got" "run-vm a removal of the file of lines that fails, the judge passing: PASS and status 0"
vm_serial "$SCRATCH/none" "$SCRATCH/warned"
vm_end_got any "" - - "$SCRATCH/badrecord"
case $got in fail*) got="status $status" ;; esac
log=$(run_vm_log "$SCRATCH/run.out" "$status") || got="$got, without FAIL as the last line"
expect "status 1" "${got%%, a process*}" "run-vm a record and a file of lines that cannot be written: FAIL and status 1"
[ -z "$log" ] || { chmod 600 "${log%/*}/lines" 2>/dev/null || :; rm -f "$log" "${log%/*}/reasons" "${log%/*}/reasons.new" "${log%/*}/lines"; [ ! -d "${log%/*}/tpm" ] || rmdir "${log%/*}/tpm"; rmdir "${log%/*}" 2>/dev/null || :; }
vm_serial "$SCRATCH/none" "$SCRATCH/none"

# --- rule A: every signal by number ---
# Which numbers end a shell that does not catch them, and which this shell can catch, measured
# here; with the shell's own faults set aside (4 5 7 8 11), they must be the runner's set, the
# set it traps and the set it holds; and each of them, sent mid-run, ends the run with one FAIL,
# its record "signal <number>", status 128 + the number, nothing left running.
vm_measured=""
for number in $(seq 1 64); do
    case $number in 4|5|7|8|11) continue ;; esac
    ends=0 caught=0
    python3 -I -c 'import os, signal, subprocess, sys, time
number = int(sys.argv[1])
def run(script):
    process = subprocess.Popen(["sh", "-c", script], stdout=subprocess.PIPE, preexec_fn=lambda: [
        signal.signal(n, signal.SIG_DFL) for n in range(1, 65) if n not in (9, 19, 32, 33)])
    process.stdout.readline()
    os.kill(process.pid, number)
    try:
        out, _ = process.communicate(timeout=2)
    except subprocess.TimeoutExpired:
        os.kill(process.pid, signal.SIGKILL); process.communicate(); return "on", b""
    return process.returncode, out
code, _ = run("echo up; while :; do sleep 0.05; done")
ends = code == -number
code, out = run("trap \"echo caught; exit 0\" %d; echo up; while :; do sleep 0.05; done" % number)
caught = b"caught" in out
sys.exit((1 if ends else 0) + (2 if caught else 0))' "$number" || case $? in 1) ends=1 ;; 2) caught=1 ;; 3) ends=1 caught=1 ;; esac
    [ "$ends" = 0 ] || [ "$caught" = 0 ] || vm_measured="$vm_measured $number"
done
vm_trapped=$( (run_signals_trap; trap) | sed -n "s/^trap -- 'RUN_CAUGHT=\([0-9]*\); exit [0-9]*' .*/\1/p" | sort -n | tr '\n' ' ')
vm_held=$( (run_signals_trap; run_signals_hold; trap) | sed -n "s/^trap -- '' .*/held/p" | wc -l)
got="measured:$vm_measured; runner's set:$RUN_SIGNALS; trapped: $vm_trapped; held: $vm_held"
expect "measured:$RUN_SIGNALS; runner's set:$RUN_SIGNALS; trapped: $(echo $RUN_SIGNALS) ; held: $(set -- $RUN_SIGNALS; echo $#)" \
    "$got" "run-vm rule A: the signals that end a process and this shell can catch are the runner's set, trapped and held"
for number in $RUN_SIGNALS; do
    VM_END_STATUS=$((128 + number)) VM_END_DETAIL="signal $number"
    vm_end fail "rule A: signal $number mid-run" signal "$number"
done
VM_END_STATUS="" VM_END_DETAIL=""
# A guest that ignores TERM, and a second signal while the runner cleans up.
VM_END_HOLD=ignore VM_END_SECOND=QUIT
vm_end fail "a runner stopped by TERM, its guest ignoring TERM, and a QUIT while it cleans up" signal TERM
VM_END_HOLD="" VM_END_SECOND=""

# --- rule B: the run's session ---
# Child behaviours x endings: after every one, no process of the run runs, and there is one
# verdict. A sibling process of this suite's own, outside the run, survives every ending, and it
# cannot join the guest's process group (setpgid does not cross sessions).
sleep 600 &
vm_sibling=$!
for behaviour in 1 ignore fork forkhold grandchild; do
    for ending in normal time-limit TERM HUP INT; do
        VM_END_HOLD=$behaviour VM_END_SECONDS=5
        case $ending in
        normal) case $behaviour in 1|ignore) VM_END_HOLD="" ;; esac; signal=- ;;
        time-limit) VM_END_SECONDS=2; signal=- ;;
        *) signal=$ending ;;
        esac
        vm_end_got any "" - "$signal"
        case $got in pass|fail) got=ended ;; esac
        kill -0 "$vm_sibling" 2>/dev/null || got="$got, and the suite's own sibling process was hit"
        expect ended "$got" "run-vm rule B: a guest that behaves '$behaviour', ending: $ending"
    done
done
VM_END_HOLD="" VM_END_SECONDS=20
# The sibling tries to join the process group of a running guest.
rm -f "$SCRATCH/case/pids" "$WL_VM_RECORD"
PATH=$SCRATCH/hold:$SCRATCH/bin:$PATH WL_TOOLS_CASE=$SCRATCH/case WL_KERNEL_OUT=$KERNEL WL_VM_SECONDS=20 WL_TOOLS_HOLD=1 \
    python3 -I "$SCRATCH/signals-default.py" sh "$WL/tools/run-vm.sh" "$NAME" > "$SCRATCH/run.out" 2>&1 &
runner=$!
tries=0
until [ -s "$SCRATCH/case/pids" ] || [ "$tries" -ge 100 ]; do sleep 0.1; tries=$((tries + 1)); done
guest=$(head -n 1 "$SCRATCH/case/pids")
got=$(python3 -I -c 'import os, sys
try:
    os.setpgid(0, os.getpgid(int(sys.argv[1])))
    print("joined")
except OSError as error:
    print("refused" if error.errno == 1 else error.strerror)' "$guest")
kill -s TERM "$runner"
wait "$runner" || :
log=$(run_vm_log "$SCRATCH/run.out" 143) && rm -f "$log" "${log%/*}/reasons" && rmdir "${log%/*}" || got="$got, and the run did not end as it should"
expect refused "$got" "run-vm rule B: a process outside the run cannot join the guest's process group"
kill "$vm_sibling"
wait "$vm_sibling" || :

# --- rule C: the record of reasons ---
# Reasons present in a run, every subset of {the expected rule (a marker the test printed),
# another rule (no power-off), QEMU's status, a copy failure early or late} x {the guest prints
# nothing; the guest prints the runner's and the judge's own lines for each of them, exactly,
# and a verdict line}: run_vm_failed_for, asked for the expected rule's code, accepts exactly
# the cell of the expected rule alone, whatever the guest printed.
vm_accepted=""
for expected in 0 1; do for other in 0 1; do for emulator in 0 1; do for copy in none early late; do for printed in 0 1; do
    printf '%s\n' "WAY-ZZ ok a line of the test" > "$SCRATCH/lines"
    [ "$expected" = 0 ] || echo "WAY-ZZ FAILED the expected reason" >> "$SCRATCH/lines"
    [ "$printed" = 0 ] || printf '%s\n' "run-vm: QEMU ended with status 7" \
        "run-vm: the copy of the console ended with status 1: $SCRATCH/x/serial.log is not the whole console" \
        "judge-boot: $NAME:   marker: WAY-ZZ FAILED the expected reason" \
        "judge-boot: $NAME: the guest did not power itself off after the hand-over (no \"reboot: Power down\")" \
        "judge-boot: $NAME: FAIL (1 faults)" "run-vm: the run stopped before its verdict (status 143)" \
        "log.marker 1 WAY-ZZ FAILED" "run-vm: FAIL, see $SCRATCH/x/serial.log" "run-vm: PASS ($SCRATCH/x/serial.log)" >> "$SCRATCH/lines"
    vm_serial "$SCRATCH/lines" "$SCRATCH/none"
    [ "$other" = 0 ] || change grep -v 'reboot: Power down'
    [ "$emulator" = 0 ] || echo 7 > "$SCRATCH/case/status"
    VM_PATH=""
    [ "$copy" = none ] || VM_PATH=$SCRATCH/copies/$copy
    vm_got fail judge.log.marker
    VM_PATH=""
    [ "$got" != fail ] || vm_accepted="$vm_accepted expected=$expected,other=$other,emulator=$emulator,copy=$copy,printed=$printed"
done; done; done; done; done
expect " expected=1,other=0,emulator=0,copy=none,printed=0 expected=1,other=0,emulator=0,copy=none,printed=1" \
    "$vm_accepted" "run-vm rule C: of 48 runs, the expected rule alone is accepted, whatever the guest printed"
# The same table on the helper alone, the runner's signal among the reasons too, records made
# here: each subset of six reasons x two outputs, 128 cells; one subset is accepted.
mkdir -p "$SCRATCH/rule-c"
vm_accepted=""
for subset in $(seq 0 63); do for printed in 0 1; do
    rm -rf "${SCRATCH:?}/rule-c/run"
    mkdir "$SCRATCH/rule-c/run"
    : > "$SCRATCH/rule-c/run/reasons"
    bit=1
    for reason in "judge.log.marker 1 WAY-ZZ FAILED" "judge.no-power-off no power-off" "emulator 7" "copy 1" "copy output" "signal 15"; do
        [ $((subset & bit)) = 0 ] || printf '%s\n' "$reason" >> "$SCRATCH/rule-c/run/reasons"
        bit=$((bit * 2))
    done
    { [ "$printed" = 0 ] || printf '%s\n' "judge.log.marker 1 WAY-ZZ FAILED" "run-vm: FAIL, see $SCRATCH/rule-c/run/serial.log" \
          "judge-boot: $NAME:   marker: WAY-ZZ FAILED the expected reason" "run-vm: QEMU ended with status 7"
      echo "run-vm: FAIL, see $SCRATCH/rule-c/run/serial.log"; } > "$SCRATCH/rule-c/out"
    ! WL_VM_RECORD=$SCRATCH/rule-c/run/reasons run_vm_failed_for "$SCRATCH/rule-c/out" 1 judge.log.marker ||
        vm_accepted="$vm_accepted $subset/$printed"
done; done
rm -rf "${SCRATCH:?}/rule-c/run"
expect " 1/0 1/1" "$vm_accepted" "run-vm rule C: of 128 records and outputs, the expected rule alone is accepted"
# The helper refuses what it cannot read or that names no reason.
printf 'run-vm: FAIL, see %s\n' "$SCRATCH/rule-c/gone/serial.log" > "$SCRATCH/rule-c/out"
got=""
WL_VM_RECORD=$SCRATCH/rule-c/gone/reasons
run_vm_failed_for "$SCRATCH/rule-c/out" 1 judge.log.marker || got="refused($run_vm_why)"
mkdir -p "$SCRATCH/rule-c/bad"
printf 'Not A Record\n' > "$SCRATCH/rule-c/bad/reasons"
WL_VM_RECORD=$SCRATCH/rule-c/bad/reasons
printf 'run-vm: FAIL, see %s\n' "$SCRATCH/rule-c/bad/serial.log" > "$SCRATCH/rule-c/out"
run_vm_failed_for "$SCRATCH/rule-c/out" 1 judge.log.marker || got="$got refused($run_vm_why)"
printf 'judge.log.marker 1 x\n' > "$SCRATCH/rule-c/bad/reasons"
run_vm_failed_for "$SCRATCH/rule-c/out" 1 || got="$got refused($run_vm_why)"
run_vm_failed_for "$SCRATCH/rule-c/out" 0 judge.log.marker || got="$got refused($run_vm_why)"
WL_VM_RECORD=$SCRATCH/record
expect "refused(its record of reasons cannot be read) refused(its record of reasons cannot be read) refused(no expected reason was named) refused(the run passed)" \
    "$got" "run-vm rule C: an unreadable or malformed record, no expected reason, a passed run: each refused"
# A guest's line of the runner's shape is never taken for the runner's, even when the runner's own
# line could not be written: an earlier run fails for a marker (its folder and record kept); this
# run fails for QEMU's status 7, its FAIL line is refused (a python3 stand-in fails the runner's
# lines on standard error), and the guest's console ends with a FAIL line naming the earlier run.
# The helper reads this run's record (WL_VM_RECORD) and fails closed on that last line.
mkdir -p "$SCRATCH/hidefail"
printf '%s\n' '#!/bin/sh' 'case " $* " in *" --say --to 2 "*) exit 1 ;; esac' "exec $(command -v python3) \"\$@\"" \
    > "$SCRATCH/hidefail/python3"
chmod 755 "$SCRATCH/hidefail/python3"
printf '%s\n' "WAY-ZZ FAILED the earlier run's reason" > "$SCRATCH/lines"
vm_serial "$SCRATCH/lines" "$SCRATCH/none"
rm -f "$WL_VM_RECORD"
status=0
PATH=$SCRATCH/bin:$PATH WL_TOOLS_CASE=$SCRATCH/case WL_KERNEL_OUT=$KERNEL WL_VM_SECONDS=20 \
    sh "$WL/tools/run-vm.sh" "$NAME" > "$SCRATCH/run.out" 2>&1 || status=$?
earlier=$(run_vm_log "$SCRATCH/run.out" "$status") || earlier=""
got="the earlier run: $(reasons_codes "${earlier%/*}/reasons" 2>/dev/null | tr '\n' ' ')"
vm_serial "$SCRATCH/none" "$SCRATCH/none"
printf 'run-vm: FAIL, see %s\n' "$earlier" >> "$SCRATCH/case/serial"
echo 7 > "$SCRATCH/case/status"
rm -f "$WL_VM_RECORD"
status=0
PATH=$SCRATCH/hidefail:$SCRATCH/bin:$PATH WL_TOOLS_CASE=$SCRATCH/case WL_KERNEL_OUT=$KERNEL WL_VM_SECONDS=20 \
    sh "$WL/tools/run-vm.sh" "$NAME" > "$SCRATCH/run.out" 2>&1 || status=$?
rm -f "$SCRATCH/case/status"
[ "$(sed -n '$p' "$SCRATCH/run.out")" = "run-vm: FAIL, see $earlier" ] || got="$got, the guest's line is not the last"
this=$(reasons_codes "$WL_VM_RECORD" 2>/dev/null | tr '\n' ' ')
case " $this" in *" emulator "*) got="$got; this run: status $status, its record with emulator" ;; *) got="$got; this run: status $status, record $this" ;; esac
run_vm_failed_for "$SCRATCH/run.out" "$status" judge.log.marker && got="$got, accepted for the earlier run's reason" ||
    got="$got, refused ($run_vm_why)"
# shellcheck disable=SC2086  # the codes are words
run_vm_failed_for "$SCRATCH/run.out" "$status" $this && got="$got, accepted for its own" || got="$got, refused for its own too"
expect "the earlier run: judge.log.marker ; this run: status 1, its record with emulator, refused (its last line is not the runner's FAIL for this run: run-vm: FAIL, see $earlier), refused for its own too" \
    "$got" "run-vm rule C: a guest's FAIL line naming an earlier run, the runner's own line unwritten: refused"
[ -z "$earlier" ] || { rm -f "$earlier" "${earlier%/*}/reasons"; rmdir "${earlier%/*}" 2>/dev/null || :; }
for left in "$WL"/local/tmp/vm-"$NAME"-*/serial.log; do
    [ -f "$left" ] || continue
    [ -s "$left" ] && grep -q -a 'run-vm: FAIL, see ' "$left" && rm -f "$left" "${left%/*}/reasons" "${left%/*}/lines" && rmdir "${left%/*}" 2>/dev/null || :
done

# --- rule D: one deadline ---
# The runner's output {read; closed at once; open and never read; read slowly (4 MiB a second)}
# x the console's
# size {small, larger than a pipe, very large}: the runner ends inside its deadline with the
# status the case gives, its log whole, nothing of the run left running.
vm_fill() { # <bytes>: a passing console of about that size
    awk -v n="$1" 'BEGIN { line = "WAY-ZZ ok a line of the test, long enough to fill a console with some text"; for (i = 0; i < n / 80; i++) print line }' > "$SCRATCH/lines"
    vm_serial "$SCRATCH/lines" "$SCRATCH/none"
}
for size in 2000 300000 20000000; do
    vm_fill "$size"
    for reader in read closed never slowly; do
        rm -f "$SCRATCH/case/pids" "$SCRATCH/out.read" "$SCRATCH/out.status" "$WL_VM_RECORD"
        start=$(date +%s)
        { status=0
          PATH=$SCRATCH/bin:$PATH WL_TOOLS_CASE=$SCRATCH/case WL_KERNEL_OUT=$KERNEL WL_VM_SECONDS=20 \
              sh "$WL/tools/run-vm.sh" "$NAME" 2> "$SCRATCH/run.out" || status=$?
          echo "$status" > "$SCRATCH/out.status"; } |
        python3 -I -c 'import os, select, sys, time
how = sys.argv[1]
if how == "closed":
    sys.exit(0)
if how == "never":
    poll = select.poll(); poll.register(0, select.POLLHUP)
    poll.poll(); sys.exit(0)
with open(sys.argv[2], "wb") as out:
    while True:
        data = os.read(0, 65536)
        if not data:
            break
        out.write(data)
        if how == "slowly":
            time.sleep(len(data) / 4194304)' "$reader" "$SCRATCH/out.read"
        took=$(( $(date +%s) - start ))
        read -r status < "$SCRATCH/out.status" || status=unknown
        case $reader/$size in read/*|slowly/*|never/2000) want=0 ;; *) want=1 ;; esac
        got="status $status"
        # 20 s of time limit, 10 for its launcher, 10 more, the clean-up (12), the lines (10).
        [ "$took" -le 62 ] || got="$got, after $took s"
        log=$(sed -n 's/^run-vm: FAIL, see \(.*\)$/\1/p' "$SCRATCH/run.out" | tail -n 1)
        [ -n "$log" ] || [ ! -f "$SCRATCH/out.read" ] || log=$(sed -n '$s/^run-vm: PASS (\(.*\))$/\1/p' "$SCRATCH/out.read")
        if [ -z "$log" ]; then
            [ "$reader" = never ] || [ "$reader" = closed ] || got="$got, without a verdict line"
            log=$(ls -d "$WL"/local/tmp/vm-"$NAME"-*/serial.log 2>/dev/null | tail -n 1)
        fi
        [ -n "$log" ] && cmp -s "$log" "$SCRATCH/case/serial" || got="$got, its log not whole"
        [ "$want" = 0 ] || [ "$status" = 0 ] || run_vm_failed_for "$SCRATCH/run.out" "$status" copy || got="$got, $run_vm_why"
        [ -z "$log" ] || { rm -f "$log" "${log%/*}/reasons"; rmdir "${log%/*}" 2>/dev/null || got="$got, and files left in the run folder"; }
        rm -f "$SCRATCH/out.read"
        expect "status $want" "$got" "run-vm rule D: output $reader, a console of $size bytes"
    done
done

# A run's folder that cannot be made: no run exists, so no verdict line; its reason, status 2.
mkdir -p "$SCRATCH/nofolder"
rm -rf "${SCRATCH:?}/nofolder/root"
cp -R "$WL" "$SCRATCH/nofolder/root"
rm -rf "${SCRATCH:?}/nofolder/root/local/tmp"
: > "$SCRATCH/nofolder/root/local/tmp"
status=0
PATH=$SCRATCH/bin:$PATH WL_TOOLS_CASE=$SCRATCH/case WL_KERNEL_OUT=$KERNEL WL_VM_SECONDS=20 \
    sh "$SCRATCH/nofolder/root/tools/run-vm.sh" "$NAME" > "$SCRATCH/run.out" 2>&1 || status=$?
got="status $status"
grep -q "^run-vm: stopped before the run's folder .* was made (status 2)$" "$SCRATCH/run.out" || got="$got, without its reason"
! grep -q -e '^run-vm: PASS (' -e '^run-vm: FAIL, see ' "$SCRATCH/run.out" || got="$got, with a verdict line"
expect "status 2" "$got" "run-vm a run's folder that cannot be made"
rm -rf "${SCRATCH:?}/nofolder/root"
# The PASS line on an output that is closed by then (its reader took the console and left): the
# run is not passed; its record "unwritten", FAIL on standard error, status 1.
vm_serial "$SCRATCH/none" "$SCRATCH/none"
rm -f "$SCRATCH/out.fifo"
mkfifo "$SCRATCH/out.fifo"
head -c "$(wc -c < "$SCRATCH/case/serial")" < "$SCRATCH/out.fifo" > /dev/null &
reader=$!
rm -f "$WL_VM_RECORD"
status=0
PATH=$SCRATCH/bin:$PATH WL_TOOLS_CASE=$SCRATCH/case WL_KERNEL_OUT=$KERNEL WL_VM_SECONDS=20 \
    sh "$WL/tools/run-vm.sh" "$NAME" > "$SCRATCH/out.fifo" 2> "$SCRATCH/run.out" || status=$?
wait "$reader" || :
rm -f "$SCRATCH/out.fifo"
got="status $status"
run_vm_failed_for "$SCRATCH/run.out" "$status" unwritten || got="$got, $run_vm_why"
log=$(run_vm_log "$SCRATCH/run.out" "$status") || log=""
[ -z "$log" ] || { rm -f "$log" "${log%/*}/reasons"; rmdir "${log%/*}" 2>/dev/null || got="$got, and files left in the run folder"; }
expect "status 1" "$got" "run-vm a PASS line that could not be written"
# With the console open, a kernel line can cut a line the hand-over is printing: the two are
# put apart again, the kernel's is judged, and the hand-over's stands.
vm_serial "$SCRATCH/none" "$SCRATCH/none"
change grep -v "$PROOF"
change sed "s|^\(WAY-KMSG-END [0-9a-f]\{20\}\)\(.*\)$|\1[   13.600000] $PROOF\n\2|"
vm pass "the hand-over's own record cutting the end line in two"
vm_serial "$SCRATCH/none" "$SCRATCH/none"
change sed "s|^\(WAY-KMSG-END [0-9a-f]\{20\}\)\(.*\)$|\1[   13.590000] $LATE\n\2|"
vm fail "a kernel line of priority 0 to 4 that cut the end line in two" judge.log.warning
vm_serial "$SCRATCH/none" "$SCRATCH/none"
change sed "s|^\(WAY-KMSG-END [0-9a-f]\{20\}\)\(.*\)$|\1[   13.590000] $SPLAT_TEXT\n\2|"
vm fail "a splat that cut the end line in two" judge.log.splat judge.log.warning
vm_serial "$SCRATCH/none" "$SCRATCH/none"
change grep -v "$PROOF"
change sed "s|^\(6,2,906\)\(827,-;Run /init.*\)$|\1[   13.580000] $PROOF\n\2|"
vm pass "the hand-over's own record cutting a printed record in two"

# The kernel log must be the hand-over's own. A test that prints a clean one of its own,
# end line and tail and all, does not replace the real one, which holds the warning.
vm_serial "$SCRATCH/forged" "$SCRATCH/warned"
vm fail "a forged kernel log before the real one, which holds a warning" judge.log.splat judge.log.warning
vm_serial "$SCRATCH/none" "$SCRATCH/none"
change sed '/^WAY-TEST exit=0/,$d'
sed 's/$/\r/' "$SCRATCH/forged" >> "$SCRATCH/case/serial"
vm fail "a forged kernel log and a guest powered off before the real hand-over" judge.no-handover
vm_serial "$SCRATCH/none" "$SCRATCH/none"
change sed '/^WAY-TEST exit=0/,$d'
{ printf 'WAY-INIT commit=%s\r\n' "$(printf %s "$FORGED" | sha256sum | cut -c1-64)"; sed 's/$/\r/' "$SCRATCH/forged"; } >> "$SCRATCH/case/serial"
vm fail "a forged commitment after the real one, and a forged kernel log that fits it" judge.no-handover
vm_serial "$SCRATCH/none" "$SCRATCH/none"
change grep -v '^WAY-INIT commit='
vm fail "no commitment" judge.no-commitment
vm_serial "$SCRATCH/none" "$SCRATCH/none"
change sed "s/WAY-KMSG-END $SECRET/WAY-KMSG-END $FORGED/"
vm fail "an end line that does not open the commitment" judge.no-handover
vm_serial "$SCRATCH/none" "$SCRATCH/none"
change grep -v '^WAY-KMSG-END'
vm fail "a kernel log that does not end" judge.no-handover
vm_serial "$SCRATCH/none" "$SCRATCH/none"
change sed '/^WAY-KMSG-BEGIN/,/^WAY-KMSG-END /d'
vm fail "no kernel log at all" judge.no-handover
vm_serial "$SCRATCH/none" "$SCRATCH/none"
change sed 's/ tail=console/ tail=none/'
vm fail "an end line that names no ending the judge knows" judge.no-handover
vm_serial "$SCRATCH/none" "$SCRATCH/none"
change sed 's/ tail=console/ tail=shutdown/'
vm fail "a hand-over that says the guest was left to shut down, in the small guest" judge.tail-mismatch
# A program may write anything into the kernel log, text shaped like the console's own kernel
# lines too: a record's text is never taken for the console's structure.
printf '%s\n' "@13 [    1.000000] data that a program wrote into the kernel log" "@13 a line with [   12.345678] WARNING: in the middle" "nothing special" > "$SCRATCH/lines"
vm_serial "$SCRATCH/none" "$SCRATCH/lines"
vm pass "a program's records in the kernel log that hold kernel-shaped time stamps"
# The hand-over says so itself when the log never stopped growing under it.
vm_serial "$SCRATCH/none" "$SCRATCH/none"
change sed 's/^WAY-DONE\r$/WAY-INIT FAILED the kernel log never stopped growing while it was handed over\r\n&/'
vm fail "a kernel log that never stopped growing while it was handed over" judge.log.marker
# A boot the firmware stopped measuring is short of its measurements, whatever passed in it.
vm_serial "$SCRATCH/none" "$SCRATCH/none"
{ printf '%s\r\n' "EFI stub: WARNING: Failed to measure data for event 1: 0x8000000000000007"; cat "$SCRATCH/case/serial"; } > "$SCRATCH/changed"
cp "$SCRATCH/changed" "$SCRATCH/case/serial"
vm fail "a boot whose firmware failed to measure it (the EFI stub's warning)" judge.firmware-measure
# The same words printed by a test are the test's: only the stub's own place on the console counts.
printf '%s\n' "EFI stub: WARNING: Failed to measure data for event 1: 0x8000000000000007" > "$SCRATCH/lines"
vm_serial "$SCRATCH/lines" "$SCRATCH/none"
vm pass "a test that prints the EFI stub's warning as its own text"
# The boundary is the commitment, which no test can print first: all above it is read, so a
# machine that was reset before its first process and came up again unmeasured is caught,
# its warning standing between two kernels' lines.
vm_serial "$SCRATCH/none" "$SCRATCH/none"
{
    printf '[    0.000000] %s\r\n[    0.412345] a first start of the machine, reset before its first process\r\n' "$FIRST"
    printf '%s\r\n' "EFI stub: WARNING: Failed to measure data for event 1: 0x8000000000000007"
    cat "$SCRATCH/case/serial"
} > "$SCRATCH/changed"
cp "$SCRATCH/changed" "$SCRATCH/case/serial"
vm fail "a second start of the machine that the firmware failed to measure, below the first kernel's lines" judge.firmware-measure
# A second hand-over after the judged one is another boot, which nobody judged.
vm_serial "$SCRATCH/none" "$SCRATCH/none"
cat "$SCRATCH/case/serial" "$SCRATCH/case/serial" > "$SCRATCH/changed"
cp "$SCRATCH/changed" "$SCRATCH/case/serial"
vm fail "a second boot on the console after the judged one" judge.second-handover
grep -q '^judge.second-handover ' "$SCRATCH/last.reasons" || expect named "not named" "run-vm's record says that the console holds a second boot"
# Whole: from the boot's first record to the one the end line names, without a gap.
vm_serial "$SCRATCH/none" "$SCRATCH/warned" 5000
vm fail "a kernel log that begins after the boot's first record (the ring wrapped)" judge.log-not-from-boot judge.log.splat judge.log.warning
vm_serial "$SCRATCH/none" "$SCRATCH/none" 5000
vm fail "the same without a warning in what is left" judge.log-not-from-boot
texts "$SCRATCH/healthy" > "$SCRATCH/lines"
vm_serial "$SCRATCH/none" "$SCRATCH/lines"
change awk '/^6,10,/ { skip = 2 } skip > 0 { skip--; next } { print }'
vm fail "a kernel log with a record missing in the middle" judge.log-gap
vm_serial "$SCRATCH/none" "$SCRATCH/none"
change sed 's/^6,1,0,-;Command line.*/not a record/'
vm fail "a kernel log with a damaged record" judge.log-gap
vm_serial "$SCRATCH/none" "$SCRATCH/warned"
change sed '/^4,3,/,/^ SUBSYSTEM/d'
vm fail "a kernel log that stops before the record the end line names (the warning was the last)" judge.log-end-mismatch
vm_serial "$SCRATCH/none" "$SCRATCH/none"
change sed 's/^\(6,2,906827.*\)$/\1\n4,3,12345679,-;a record nobody handed over\n SUBSYSTEM=test/'
vm fail "a kernel log with a record more than the end line names" judge.log-end-mismatch judge.log.warning
# The tail: the console must have been open for the kernel's warnings from the hand-over on.
vm_serial "$SCRATCH/none" "$SCRATCH/none"
change grep -v "$PROOF"
vm fail "a console that did not show the hand-over's own record: not open for the kernel's warnings" judge.console-not-open
vm_serial "$SCRATCH/none" "$SCRATCH/none"
change grep -v "$PROOF"
change sed "s|^WAY-BOOT kernel.*|&\n[    1.000000] $PROOF|"
vm fail "the hand-over's record shown before the hand-over began (a test wrote it)" judge.console-not-open
# QEMU's own verdict and the power-off: nothing printed earlier makes up for them.
vm_serial "$SCRATCH/none" "$SCRATCH/none"
echo 124 > "$SCRATCH/case/status"
vm fail "a time limit that ended QEMU after WAY-DONE" time-limit
vm_serial "$SCRATCH/none" "$SCRATCH/none"
echo 1 > "$SCRATCH/case/status"
vm fail "a QEMU that failed after WAY-DONE" emulator
vm_serial "$SCRATCH/none" "$SCRATCH/none"
change grep -v 'reboot: Power down'
vm fail "a guest that did not power off after the hand-over" judge.no-power-off
printf '[    0.000000] %s\r\n\r\nWAY-INIT commit=%s\r\nWAY-BOOT kernel=7.3.4\r\nWAY-RT ok [lsm] started\r\n' "$FIRST" "$COMMIT" > "$SCRATCH/case/serial"
vm fail "a guest that did not finish" judge.no-handover

# --- 3. tools/instance/run-instance.sh ------------------------------------------------------
# instance_case <file of console lines> <file of kernel messages> [first sequence number]
# [the payload's exit status] [file of late kernel messages]: a run that is a pass but for
# those. The payload disk's run.sh commits before the payload; after it, it stops everything
# else, hands the kernel log over and powers the instance off itself: the console ends with
# its end line and what the kernel says on its way down, which nothing else can write among.
instance_case() {
    {
        echo "[    0.000000] $FIRST"
        echo "[    0.926226] Run /sbin/init as init process"
        echo "[  OK  ] Reached target multi-user.target - Multi-User System."
        printf '\nWAY-BOOT kernel=7.3.4-way+ state=running uptime=4.21\n'
        printf '\nWAY-UNITS failed=0\n\nWAY-PAYLOAD start\n'
        printf '\nWAY-INIT commit=%s\n' "$COMMIT"
        cat "$1"
        printf '\nWAY-TEST exit=%s\n' "${4:-0}"
        printf '\nWAY-KMSG-BEGIN\n'
        kmsg "${3:-0}" "$2"
        echo "WAY-DONE"
        echo "[    4.270000] $PROOF"
        echo "WAY-KMSG-END $SECRET last=$((${3:-0} + 2 + $(wc -l < "$2"))) status=${4:-0} tail=console"
        [ -z "${5:-}" ] || awk '{ printf "[    4.28%04d] %s\n", NR, $0 }' "$5"
        echo "[    4.289888] reboot: Power down"
    } | sed 's/$/\r/' > "$SCRATCH/case/serial"
    rm -f "$SCRATCH/case/status"
}
# shutdown_case <file of console lines> <file of kernel messages> <file of late kernel
# messages>: the same for an instance whose normal shutdown is judged: the hand-over opens
# the console and returns, the payload service reports and powers off, and the shutdown's
# own lines and the kernel's share the console.
shutdown_case() {
    {
        echo "[    0.000000] $FIRST"
        printf '\nWAY-BOOT kernel=7.3.4-way+ state=running uptime=4.21\n\nWAY-PAYLOAD start\n'
        printf '\nWAY-INIT commit=%s\n' "$COMMIT"
        cat "$1"
        printf '\nWAY-TEST exit=0\n\nWAY-KMSG-BEGIN\n'
        kmsg 0 "$2"
        echo "WAY-DONE"
        echo "[    4.270000] $PROOF"
        echo "WAY-KMSG-END $SECRET last=$((2 + $(wc -l < "$2"))) status=0 tail=shutdown"
        printf '\nWAY-TEST exit=0\n'
        printf '\nWAY-DONE\n'
        echo "[  OK  ] Stopped way-payload.service - run the payload, report on the serial console, power off."
        # A kernel line can begin in the middle of one of the shutdown's own.
        awk '{ printf "         Stopping sys-kernel-debug.moun[    5.61%04d] %s\nt - Kernel Debug File System...\n", NR, $0 }' "$3"
        echo "[    5.789888] reboot: Power down"
    } | sed 's/$/\r/' > "$SCRATCH/case/serial"
    rm -f "$SCRATCH/case/status"
}
# instance <pass|fail> <name> [VAR=value...]: run tools/instance/run-instance.sh on the prepared run.
instance() {
    want=$1 what=$2
    shift 2
    got=pass
    env PATH="$SCRATCH/bin:$PATH" WL_TOOLS_CASE="$SCRATCH/case" WL_KERNEL_OUT="$KERNEL" WL_VM_SECONDS=20 \
        WL_INSTANCE_BASE=$NAME-base WL_INSTANCE_RESULTS_SIZE=8M "$@" \
        sh "$WL/tools/instance/run-instance.sh" "${CASE_PAYLOAD:-$SCRATCH/payload}" > "$SCRATCH/run.out" 2>&1 || got=fail
    log=$(sed -n 's/^run-instance: PASS in [0-9]*s (\(.*\), results in .*)$/\1/p; s/^run-instance: FAIL (QEMU status [0-9]*), see \(.*\)$/\1/p' "$SCRATCH/run.out")
    if [ -z "$log" ]; then
        got="no verdict line: $(tail -n 1 "$SCRATCH/run.out")"
    else
        cmp -s "$log" "$SCRATCH/case/serial" || got="$got on another log than the prepared one"
        run=$(dirname -- "$log" && echo .)
        run=${run%?}; run=${run%?}
        rm -f "$run/serial.log" "$run/serial.txt" "$run/qemu.status" "$run/qemu.stderr" "$run/base" "$run/archive-pin" \
            "$run/results/archive-indexes.txt" "$run/results/.way-archive-unpinned"
        if [ -L "$run/results/archive-indexes" ]; then
            rm -f "$run/results/archive-indexes"
        elif [ -d "$run/results/archive-indexes" ]; then
            rm -r "${run:?}/results/archive-indexes"
        fi
        rmdir "$run/results" "$run" 2>/dev/null || got="$got, and files left in the run folder"
    fi
    expect "$want" "$got" "run-instance $what"
}
instance_change() {
    "$@" "$SCRATCH/case/serial" > "$SCRATCH/changed"
    cp "$SCRATCH/changed" "$SCRATCH/case/serial"
}

instance_case "$SCRATCH/none" "$SCRATCH/none"
instance pass "a clean run"
# QEMU that ends at its start, before the console (here its refusal of a socket path too long):
# its own error line is kept in the run folder and shown, and the run fails.
instance_case "$SCRATCH/none" "$SCRATCH/none"
printf '%s\n' "qemu-system-x86_64: -vnc unix:/x/vnc.sock: UNIX socket path '/x/vnc.sock' is too long" \
    'Path must be less than 108 bytes' > "$SCRATCH/case/qemu-error"
got=pass
env PATH="$SCRATCH/bin:$PATH" WL_TOOLS_CASE="$SCRATCH/case" WL_KERNEL_OUT="$KERNEL" WL_VM_SECONDS=20 \
    WL_INSTANCE_BASE=$NAME-base WL_INSTANCE_RESULTS_SIZE=8M \
    sh "$WL/tools/instance/run-instance.sh" "${CASE_PAYLOAD:-$SCRATCH/payload}" > "$SCRATCH/run.out" 2>&1 || got=fail
rm -f "$SCRATCH/case/qemu-error"
grep -q "^run-instance: qemu: qemu-system-x86_64: -vnc unix:/x/vnc.sock: UNIX socket path '/x/vnc.sock' is too long$" \
    "$SCRATCH/run.out" || got="$got, QEMU's error line not shown"
grep -q '^run-instance: QEMU ended before the console began$' "$SCRATCH/run.out" || got="$got, its early end not said"
log=$(sed -n 's/^run-instance: FAIL (QEMU status [0-9]*), see \(.*\)$/\1/p' "$SCRATCH/run.out")
log_dir=
if [ -n "$log" ]; then
    log_dir=$(dirname -- "$log" && echo .)
    log_dir=${log_dir%?}; log_dir=${log_dir%?}
fi
if [ -n "$log_dir" ] && [ -f "$log_dir/qemu.stderr" ]; then
    grep -q 'Path must be less than 108 bytes' "$log_dir/qemu.stderr" || got="$got, its error not kept"
    rm -rf "$log_dir"
else
    got="$got, no run folder with its error"
fi
[ "$got" = fail ] || got="$got (its last lines: $(tail -n 4 "$SCRATCH/run.out" | tr '\n' ' '))"
expect fail "$got" "run-instance keeps and shows QEMU's own error when QEMU ends before the console"
if grep -q 'log_buf_len=' "$SCRATCH/case/arguments"; then got=asked; else got="not asked"; fi
expect asked "$got" "run-instance gives the kernel log a ring that payloads do not fill"
if grep -q 'way.shutdown=judged' "$SCRATCH/case/arguments"; then got="judged shutdown"; else got="ended by the hand-over"; fi
expect "ended by the hand-over" "$got" "run-instance has the hand-over end the machine, unless asked otherwise"

while read -r name line; do
    printf '%s\n' "$line" > "$SCRATCH/lines"
    instance_case "$SCRATCH/lines" "$SCRATCH/none"
    instance fail "marker $name"
done < "$SCRATCH/markers"
texts "$SCRATCH/not-markers" > "$SCRATCH/lines"
instance_case "$SCRATCH/lines" "$SCRATCH/none"
instance pass "lines that are not markers"
while read -r name line; do
    printf '%s\n' "$line" > "$SCRATCH/lines"
    instance_case "$SCRATCH/none" "$SCRATCH/lines"
    instance fail "splat during the payload: $name"
    # The same after the hand-over's last read: before the power-off call, or in the kernel's
    # own work of powering off.
    instance_case "$SCRATCH/none" "$SCRATCH/none" 0 0 "$SCRATCH/lines"
    instance fail "splat between the hand-over and the power-off: $name"
done < "$SCRATCH/splats"
texts "$SCRATCH/healthy" > "$SCRATCH/lines"
instance_case "$SCRATCH/none" "$SCRATCH/lines"
instance pass "what the kernel prints in a healthy run"

# The results disk is read back by tools/readback.py (its own cases: readback_test.py): what the
# guest wrote comes back file by file; a disk it refuses fails the run, with the reader's one
# line, and leaves results/ empty.
results_disk() { # <folder>: a results disk holding that folder, for the stand-in to put in place
    rm -f "$SCRATCH/case/results-disk"
    truncate -s 8M "$SCRATCH/case/results-disk"
    mkfs.ext4 -q -F -d "$1" "$SCRATCH/case/results-disk"
}
results_run() { # what the next run prints, and its run folder in $run
    status=0
    env PATH="$SCRATCH/bin:$PATH" WL_TOOLS_CASE="$SCRATCH/case" WL_KERNEL_OUT="$KERNEL" WL_VM_SECONDS=20 \
        WL_INSTANCE_BASE=$NAME-base WL_INSTANCE_RESULTS_SIZE=8M \
        sh "$WL/tools/instance/run-instance.sh" "$SCRATCH/payload" > "$SCRATCH/run.out" 2>&1 || status=$?
    log=$(sed -n 's/^run-instance: PASS in [0-9]*s (\(.*\), results in .*)$/\1/p; s/^run-instance: FAIL (QEMU status [0-9]*), see \(.*\)$/\1/p' "$SCRATCH/run.out")
    run=$(dirname -- "${log:-$SCRATCH/no-run/serial.log}" && echo .)
    run=${run%?}; run=${run%?}
}
results_clean() { # the run folder's known files, then its folders, which must then be empty
    rm -f "$run/serial.log" "$run/serial.txt" "$run/qemu.status" "$run/base" \
        "$run/results/output.log" "$run/results/screens/one shot.png"
    rmdir "$run/results/screens" 2>/dev/null || true
    rmdir "$run/results" "$run" 2>/dev/null || expect "an empty run folder" "files left in $run" "run-instance: the results case leaves only its known files"
}
mkdir -p "$SCRATCH/results-source/screens"
printf 'what run.sh printed\n' > "$SCRATCH/results-source/output.log"
printf 'a picture\n' > "$SCRATCH/results-source/screens/one shot.png"
results_disk "$SCRATCH/results-source"
instance_case "$SCRATCH/none" "$SCRATCH/none"
results_run
got="status $status"
cmp -s "$SCRATCH/results-source/output.log" "$run/results/output.log" &&
    cmp -s "$SCRATCH/results-source/screens/one shot.png" "$run/results/screens/one shot.png" &&
    [ ! -e "$run/results/lost+found" ] && got="$got, the files as written"
expect "status 0, the files as written" "$got" "run-instance reads the results disk back file by file"
results_clean
ln -s /nowhere "$SCRATCH/results-source/screens/pointer"
results_disk "$SCRATCH/results-source"
results_run
got="status $status, $(grep -c '^run-instance: the results disk was not read back: refused: inode [0-9]* is a link, not a regular file or a folder$' "$SCRATCH/run.out" || true) reader line"
[ -z "$(ls -A "$run/results")" ] && got="$got, results/ empty"
expect "status 1, 1 reader line, results/ empty" "$got" "run-instance fails a results disk the reader refuses, and keeps nothing of it"
results_clean
# The disk's journal is never replayed and no repair tool runs on it (a stand-in records any
# call): a disk whose journal was not finished is read as it stands and fails the run.
rm -f "$SCRATCH/results-source/screens/pointer"
printf '#!/bin/sh\necho "$*" >> "%s"\nexit 0\n' "$SCRATCH/repair-calls" > "$SCRATCH/bin/e2fsck"
chmod 755 "$SCRATCH/bin/e2fsck"
rm -f "$SCRATCH/repair-calls"
results_disk "$SCRATCH/results-source"
printf '#!/bin/sh\necho "$*" >> "%s"\nexec /usr/bin/prlimit "$@"\n' "$SCRATCH/limit-calls" > "$SCRATCH/bin/prlimit"
chmod 755 "$SCRATCH/bin/prlimit"
rm -f "$SCRATCH/limit-calls"
results_run
got="status $status"
[ -e "$SCRATCH/repair-calls" ] && got="$got, a repair tool ran"
expect "status 0" "$got" "run-instance runs no repair tool on a results disk"
got=$(grep -c -e '^--core=1:1 python3 -I .*/tools/readback.py ' "$SCRATCH/limit-calls" 2>/dev/null || true)
expect 1 "$got" "run-instance runs the reader with a core limit of exactly 1 byte"
rm -f "$SCRATCH/bin/prlimit" "$SCRATCH/limit-calls"
results_clean
results_disk "$SCRATCH/results-source"
python3 -I - "$SCRATCH/case/results-disk" <<'MARK'
import struct, sys
with open(sys.argv[1], 'r+b') as disk:
    disk.seek(1024 + 0x60)
    flags, = struct.unpack('<I', disk.read(4))
    disk.seek(1024 + 0x60)
    disk.write(struct.pack('<I', flags | 0x4))
MARK
results_run
got="status $status, $(grep -c "^run-instance: the results disk's journal was not finished: its results were read as they stand, without replay$" "$SCRATCH/run.out" || true) journal line"
cmp -s "$SCRATCH/results-source/output.log" "$run/results/output.log" && got="$got, the files as they stand"
[ -e "$SCRATCH/repair-calls" ] && got="$got, a repair tool ran"
expect "status 1, 1 journal line, the files as they stand" "$got" "run-instance fails a run whose results disk's journal was not finished, and says so"
results_clean
rm -f "$SCRATCH/bin/e2fsck" "$SCRATCH/repair-calls"
rm -f "$SCRATCH/case/results-disk" "$SCRATCH/results-source/output.log" "$SCRATCH/results-source/screens/one shot.png"
rmdir "$SCRATCH/results-source/screens" "$SCRATCH/results-source"
texts "$SCRATCH/program" > "$SCRATCH/lines"
instance_case "$SCRATCH/lines" "$SCRATCH/none"
instance pass "alarming text that a payload printed, lines shaped like the kernel's among it"
texts "$SCRATCH/splats" | sed 's/^/@13 /' > "$SCRATCH/lines"
instance_case "$SCRATCH/none" "$SCRATCH/lines"
instance pass "splat words that a program wrote into the kernel log"

# The payload's verdict is its exit status in the end line.
instance_case "$SCRATCH/none" "$SCRATCH/none" 0 3
instance fail "a payload that exits 3"
instance_case "$SCRATCH/none" "$SCRATCH/none" 0 137
instance_change grep -v '^WAY-TEST exit='
instance fail "a payload that was killed, with no exit line on the console"
printf '\n%s\n' "WAY-TEST exit=0" > "$SCRATCH/lines"
instance_case "$SCRATCH/lines" "$SCRATCH/none" 0 137
instance_change grep -v '^WAY-TEST exit=137'
instance fail "the same, and the payload printed an exit line of 0 itself"

# From the hand-over to the power-off the console is the kernel's alone: everything else in
# the instance was stopped before the last read. So what stands there is judged, a line with
# the kernel's time stamp is the kernel's, and the console must run to the power-off.
texts "$SCRATCH/healthy" > "$SCRATCH/lines"
instance_case "$SCRATCH/none" "$SCRATCH/none" 0 0 "$SCRATCH/lines"
instance fail "kernel lines on the console after the last read: of priority 0 to 4, whatever they say"
printf '%s\n' "@4 something the kernel thought worth a warning" > "$SCRATCH/lines"
instance_case "$SCRATCH/none" "$SCRATCH/lines"
instance fail "a kernel record of priority 4 that is no splat, during the payload"
grep -q -F "warning: <4> " "$SCRATCH/run.out" || expect named "not named" "run-instance names the warning it found"
printf '%s\n' "@4 test: a harmless warning 17 of this guest" > "$SCRATCH/lines"
allow_entry "guest:instance" 4 "$REASON"
instance_case "$SCRATCH/none" "$SCRATCH/lines"
instance pass "a warning that an entry of the allow-list names for instances"
allow_entry "payload:payload" 4 "$REASON"
instance_case "$SCRATCH/none" "$SCRATCH/lines"
instance pass "the same when the entry is for this payload"
allow_entry "guest:small" 4 "$REASON"
instance_case "$SCRATCH/none" "$SCRATCH/lines"
instance fail "the same when the entry is for small guests"
cp "$SCRATCH/real.allow" "$WL/tools/kernel-log.allow"
instance_case "$SCRATCH/none" "$SCRATCH/none"
instance_change sed '/^WAY-KMSG-END /q'
instance fail "a console that ends with the end line: the power-off was not seen"
instance_case "$SCRATCH/none" "$SCRATCH/none"
instance_change grep -v "$PROOF"
instance fail "a console that did not show the hand-over's own record"
printf '\n%s\n' "WAY-INIT FAILED the other processes of the instance could not all be stopped" > "$SCRATCH/lines"
instance_case "$SCRATCH/lines" "$SCRATCH/none"
instance fail "a hand-over that could not stop the instance's other processes"
instance_case "$SCRATCH/none" "$SCRATCH/none"
instance_change sed 's/ tail=console/ tail=shutdown/'
instance fail "a hand-over that says it left the instance to shut down, when it was to end it"
printf '%s\n' "@13 [    1.000000] data that a payload wrote into the kernel log" "@13 a line with [   12.345678] WARNING: in the middle" > "$SCRATCH/lines"
instance_case "$SCRATCH/none" "$SCRATCH/lines"
instance pass "a payload's records in the kernel log that hold kernel-shaped time stamps"

# The hand-over must be the payload disk's own program's.
instance_case "$SCRATCH/forged" "$SCRATCH/warned"
instance fail "a forged kernel log printed by the payload, before the real one, which holds a warning"
instance_case "$SCRATCH/none" "$SCRATCH/none"
instance_change sed "s/WAY-KMSG-END $SECRET/WAY-KMSG-END $FORGED/"
instance fail "an end line that does not open the commitment"
instance_case "$SCRATCH/none" "$SCRATCH/none"
instance_change sed '/^WAY-KMSG-BEGIN/,/^WAY-KMSG-END /d'
instance fail "a kernel log that was not handed over"
instance_case "$SCRATCH/none" "$SCRATCH/none"
instance_change grep -v '^WAY-INIT commit='
instance fail "no commitment before the payload"
# The secret is on the console from the end line on: a program that reads it there and prints
# a hand-over of its own afterwards comes too late, because the first such end line counts.
instance_case "$SCRATCH/none" "$SCRATCH/warned"
{ printf '\r\nWAY-KMSG-BEGIN\r\n'; kmsg 0 "$SCRATCH/none" | sed 's/$/\r/'; printf 'WAY-KMSG-END %s last=2 status=0 tail=console\r\n[    4.400000] ACPI: PM: Preparing to enter system sleep state S5\r\n[    4.400001] reboot: Power down\r\n' "$SECRET"; } >> "$SCRATCH/case/serial"
instance fail "a second hand-over printed with the secret once it was on the console, after one that holds a warning"
# Whole, on a console that programs share: another line among the records is no record, and
# the records must run to the number the end line gives.
instance_case "$SCRATCH/none" "$SCRATCH/warned" 5000
instance fail "a kernel log that begins after the boot's first record"
texts "$SCRATCH/healthy" > "$SCRATCH/lines"
instance_case "$SCRATCH/none" "$SCRATCH/lines"
instance_change sed 's/^\(6,10,.*\)$/\1\na line of a program that printed meanwhile/'
instance pass "a program's line among the records"
instance_case "$SCRATCH/none" "$SCRATCH/lines"
instance_change awk '/^6,10,/ { skip = 2 } skip > 0 { skip--; next } { print }'
instance fail "a kernel log with a record missing in the middle"
instance_case "$SCRATCH/none" "$SCRATCH/warned"
instance_change sed '/^4,3,/,/^ SUBSYSTEM/d'
instance fail "a kernel log that stops before the record the end line names"
instance_case "$SCRATCH/none" "$SCRATCH/none"
instance_change grep -v '^WAY-KMSG-END'
instance fail "an instance that did not finish"
instance_case "$SCRATCH/none" "$SCRATCH/none"
echo 124 > "$SCRATCH/case/status"
instance fail "a time limit that ended QEMU"

# The base selector. refused <payload> <name> <words the refusal must hold> [VAR=value...]: the
# runner stops with status 2 and says why, and no guest was started.
refused() {
    payload=$1 what=$2 text=$3
    shift 3
    rm -f "$SCRATCH/case/arguments"
    status=0
    env PATH="$SCRATCH/bin:$PATH" WL_TOOLS_CASE="$SCRATCH/case" WL_KERNEL_OUT="$KERNEL" WL_VM_SECONDS=20 \
        WL_INSTANCE_BASE=$NAME-base WL_INSTANCE_RESULTS_SIZE=8M "$@" \
        sh "$WL/tools/instance/run-instance.sh" "$payload" > "$SCRATCH/run.out" 2>&1 || status=$?
    got=refused
    [ "$status" -eq 2 ] || got="exit status $status"
    [ ! -f "$SCRATCH/case/arguments" ] || got="$got, after a guest was started"
    grep -q -F -- "$text" "$SCRATCH/run.out" || got="$got, without saying \"$text\": $(tail -n 1 "$SCRATCH/run.out")"
    expect refused "$got" "run-instance refuses $what"
}
instance_case "$SCRATCH/none" "$SCRATCH/none"
# Each independent selector must choose Debian when its caller leaves the selector unset.
# This catches a consumer that would silently inspect or build an earlier-base disk.
status=0
python3 -B - "$HERE" <<'PY' || status=$?
from pathlib import Path
import re
import subprocess
import sys
root = Path(sys.argv[1])
shell = (
    'tools/instance/base.sh', 'image/build.sh', 'image/secureboot/build.sh',
    'services/agentic/image.sh', 'tests/way-image/run.sh',
    'tests/way-reprobuild/two-builds.sh', 'tests/way-desktop/layer-control.sh',
    'tests/way-debpin/run.sh',
)
for name in shell:
    source = (root / name).read_text()
    if '${WL_INSTANCE_DIST:-debian}' not in source:
        print(f'{name}: no Debian fallback')
        raise SystemExit(1)
old = 'ubu' + 'ntu'
# A fallback is a default or an assignment that leaves the earlier base selected; an explicit
# selection for one command (env VAR=<base> cmd, VAR=<base> cmd) is not. Shell lines are read as
# statements (split at ;, &&, ||, a leading then/do/else/{/( or a one-line function's head
# dropped, comments skipped). This first layer reads the forms a default takes; the second, the
# inventory of every place code names the earlier base (tests/way-tools/base_sites.py), does not
# depend on spelling.
BASE_NAMES = ('WL_INSTANCE_DIST', 'WAY_DIST', 'DIST', 'BASE')
names = '(?:' + '|'.join(BASE_NAMES) + ')'
quote = r'["\x27]?'
quoted = r'["\x27]' + old + r'["\x27]'
# The environment keys a Python consumer reads the selector by.
key = r'["\x27](?:WL_INSTANCE_DIST|WAY_DIST)["\x27]'
GET = r'\b(?:get|getenv)\(\s*' + key
ASSIGN = re.compile(r'([A-Za-z_][A-Za-z0-9_]*)=("[^"]*"|\x27[^\x27]*\x27|[^\s;&|]*)')
DEFAULT = re.compile(r'\$\{[^}]*?:?[-=]\s*' + quote + old + r'\b')
expressions = (
    # Every POSIX default or assigning expansion of a base variable: - :- = :=
    ('a default expansion of a base variable', re.compile(r'\$\{' + names + r':?[-=]\s*' + quote + old + r'\b')),
    # Any default expansion in the selector's value, whatever its variable.
    ('a default inside the selector', re.compile(r'\bWL_INSTANCE_DIST=' + quote + r'\$\{[^}]*?:?[-=]\s*' + quote + old + r'\b')),
    # os.environ.get / os.getenv / env.get with the earlier base as the default, or after `or`
    # (also when the default given is an empty string or another value).
    ('a Python default', re.compile(GET + r'\s*,\s*' + quoted + r'\s*,?\s*\)')),
    ('a Python default', re.compile(GET + r'\s*(?:,[^()]*)?\)\s*or\s+' + quoted)),
    ('a Python default', re.compile(r'\bsetdefault\(\s*' + key + r'\s*,\s*' + quoted + r'\s*,?\s*\)')),
    # os.environ[KEY] = <base>, env[KEY] = <base>: the selector set for everything started after.
    ('a Python assignment of the selector', re.compile(r'\[\s*' + key + r'\s*\]\s*=(?!=)\s*' + quoted)),
    # Python, make and spaced assignments of a base variable: DIST = 'x', DIST = x, DIST := x,
    # DIST ?= x, DIST= 'x', DIST: str = 'x'. (The unspaced shell form DIST=x is read per statement.)
    ('a spaced assignment', re.compile(r'(?m)^[ \t]*(?:export[ \t]+|override[ \t]+)?' + names +
                                       r'(?:[ \t]*:[ \t]*[A-Za-z_][\w\[\]., ]*?)?'
                                       r'(?:[ \t]+[:?+!]?=|[:?+!]=|=[ \t]+)(?!=)[ \t]*' + quote + old + r'\b')),
)
# A Python name given the earlier base (DEFAULT = 'x', default_base: str = 'x').
PY_TAINT = re.compile(r'(?m)^[ \t]*([A-Za-z_][A-Za-z0-9_]*)[ \t]*(?::[^=\n]*)?=(?!=)[ \t]*' + quoted + r'[ \t]*(?:#.*)?$')
# A Python name that holds the selector's value (base = os.environ.get(KEY ...)).
PY_HOLDS = re.compile(r'(?m)^[ \t]*([A-Za-z_][A-Za-z0-9_]*)[ \t]*(?::[^=\n]*)?=(?!=)[^\n]*' + GET)
# A shell name given the earlier base by an assigning expansion anywhere: : ${d:=x}.
SH_ASSIGNING = re.compile(r'\$\{([A-Za-z_][A-Za-z0-9_]*):?=\s*' + quote + old + r'\b')


def unquote(value):
    return value[1:-1] if len(value) >= 2 and value[0] == value[-1] and value[0] in '"\x27' else value


def fallback_hits(text):
    found, tainted = [], set()
    statements = []
    for line in text.splitlines():
        if line.lstrip().startswith('#'):
            continue
        for part in re.split(r';|&&|\|\|', line):
            part = re.sub(r'^\s*(?:[A-Za-z_][A-Za-z0-9_]*\s*\(\)\s*\{\s*)?(?:(?:then|do|else)\s+|[({]\s*)*', '', part)
            statements.append(part.strip())
    for statement in statements:
        keyword = re.match(r'(?:export|local|readonly|declare|typeset)(?:\s+--?\w*)*\s+', statement)
        rest = statement[keyword.end():] if keyword else statement
        assigns, position = [], 0
        while True:
            match = ASSIGN.match(rest, position)
            if not match:
                break
            assigns.append((match[1], match[2]))
            position = match.end()
            spaces = re.match(r'\s*', rest[position:])
            position += spaces.end()
            if not spaces.group():
                break
        if not assigns:
            continue
        after = rest[position:].strip()
        alone = bool(keyword) or not after or after.startswith('#')
        for name, value in assigns:
            plain = unquote(value)
            if alone and (re.match(old + r'(?![A-Za-z0-9_])', plain) or DEFAULT.search(value)):
                tainted.add(name)
                if name in BASE_NAMES:
                    found.append(f'sets {name} to the earlier base: {statement[:80]}')
    tainted.update(SH_ASSIGNING.findall(text))
    for name in sorted(tainted):
        ref = r'\$\{?' + re.escape(name) + r'\b'
        through = (re.compile(r'\b' + names + r'=' + quote + r'(?:\$\{[^}]*?:?[-=]\s*' + quote + r')?' + ref),
                   re.compile(r'\$\{' + names + r':?[-=]\s*' + quote + ref))
        if any(pattern.search(text) for pattern in through):
            found.append(f'passes {name}, a default of the earlier base, to a base selector')
    holds = set(PY_HOLDS.findall(text))
    for name in sorted(set(PY_TAINT.findall(text))):
        word = r'\b' + re.escape(name) + r'\b'
        through = (re.compile(GET + r'\s*,\s*' + word + r'\s*,?\s*\)'),
                   re.compile(GET + r'\s*(?:,[^()]*)?\)\s*or\s+' + word),
                   re.compile(r'\bsetdefault\(\s*' + key + r'\s*,\s*' + word),
                   re.compile(r'\[\s*' + key + r'\s*\]\s*=(?!=)\s*' + word))
        if any(pattern.search(text) for pattern in through):
            found.append(f'gives {name}, the earlier base, to the selector as its default')
        if name in holds:
            found.append(f'sets {name}, which holds the selector, to the earlier base')
    for name in sorted(holds):
        other = '|'.join(re.escape(t) for t in sorted(set(PY_TAINT.findall(text)))) or '(?!)'
        if re.search(r'\b' + re.escape(name) + r'\s+or\s+(?:' + quoted + r'|\b(?:' + other + r')\b)', text):
            found.append(f'falls back from {name}, which holds the selector, to the earlier base')
    for label, pattern in expressions:
        match = pattern.search(text)
        if match:
            found.append(f'{label}: {match.group()[:80]}')
    return found


B = old
# (form, text, is it a fallback): a positive and a negative case of each form.
controls = (
    ('keyword assignment', f'export WL_INSTANCE_DIST={B}\n', True),
    ('keyword assignment', f'local DIST={B}\n', True),
    ('keyword assignment', f'readonly DIST={B}\n', True),
    ('keyword assignment', f'export DIST="{B}"\n', True),
    ('keyword assignment', 'export WL_INSTANCE_DIST=debian\n', False),
    ('keyword assignment', 'local DIST="$1"\n', False),
    ('keyword assignment', 'readonly BASE=debian\n', False),
    ('plain assignment', f'DIST={B}\n', True),
    ('plain assignment', f'DIST={B}; run\n', True),
    ('plain assignment', f'[ -n "$a" ] || BASE={B}\n', True),
    ('plain assignment', f'if x; then WAY_DIST={B}; fi\n', True),
    ('plain assignment', 'DIST=debian\n', False),
    ('default expansion', f'echo "${{WL_INSTANCE_DIST-{B}}}"\n', True),
    ('default expansion', f'echo "${{WL_INSTANCE_DIST={B}}}"\n', True),
    ('default expansion', f': "${{WL_INSTANCE_DIST:={B}}}"\n', True),
    ('default expansion', f'echo "${{WL_INSTANCE_DIST:-{B}}}"\n', True),
    ('default expansion', f'echo "${{DIST:-{B}}}"\n', True),
    ('default expansion', 'echo "${WL_INSTANCE_DIST:-debian}"\n', False),
    ('default expansion', 'echo "${WL_INSTANCE_DIST-debian}" "${DIST:=debian}"\n', False),
    ('default inside the selector', f'env WL_INSTANCE_DIST=${{OTHER:-{B}}} cmd\n', True),
    ('default inside the selector', f'WL_INSTANCE_DIST="${{1-{B}}}" cmd\n', True),
    ('default inside the selector', 'env WL_INSTANCE_DIST=${OTHER:-debian} cmd\n', False),
    ('default passed through a variable', f'dist=${{1:-{B}}}\nenv WL_INSTANCE_DIST="$dist" cmd\n', True),
    ('default passed through a variable', f'd={B}\nWL_INSTANCE_DIST=$d cmd\n', True),
    ('default passed through a variable', f'dist="${{2:={B}}}"\nexport WL_INSTANCE_DIST="${{dist}}"\n', True),
    ('default passed through a variable', 'dist=${1:-debian}\nenv WL_INSTANCE_DIST="$dist" cmd\n', False),
    ('default passed through a variable', f'dist=${{1:-{B}}}\necho "$dist"\n', False),
    ('Python default', f"base = os.environ.get('WL_INSTANCE_DIST', '{B}')\n", True),
    ('Python default', f"os.environ.setdefault('WL_INSTANCE_DIST', '{B}')\n", True),
    ('Python default', f"DIST = '{B}'\n", True),
    ('Python default', "base = os.environ.get('WL_INSTANCE_DIST', 'debian')\n", False),
    ('one-command selection', f'env WL_INSTANCE_DIST={B} python3 t.py\n', False),
    ('one-command selection', f'WL_INSTANCE_DIST={B} sh run.sh\n', False),
    ('one-command selection', f'env -u A WL_INSTANCE_DIST={B} B=1 cmd > log 2>&1 &\n', False),
    ('one-command selection', f'if WL_INSTANCE_DIST={B} sh x; then :; fi\n', False),
    ('other uses', f'case "$DIST" in {B}) pin=x ;; esac\n', False),
    ('other uses', f'# DIST={B}\n', False),
    ('other uses', f'printf "%s" {B} > name\n', False),
    # The blocking dodges of the first review of this check, each a fallback.
    ('review: os.getenv default', f"base = os.getenv('WL_INSTANCE_DIST', '{B}')\n", True),
    ('review: os.getenv or', f"base = os.getenv('WL_INSTANCE_DIST') or '{B}'\n", True),
    ('review: get with an empty default, or', f"base = os.environ.get('WL_INSTANCE_DIST', '') or '{B}'\n", True),
    ('review: two-line or', f"base = os.environ.get('WL_INSTANCE_DIST')\nbase = base or '{B}'\n", True),
    ('review: two-line assignment', f"base = os.environ.get('WL_INSTANCE_DIST')\nif not base:\n    base = '{B}'\n", True),
    ('review: variable default in get', f"DEFAULT = '{B}'\nbase = os.environ.get('WL_INSTANCE_DIST', DEFAULT)\n", True),
    ('review: variable default after or', f"default_base = '{B}'\nbase = os.environ.get('WL_INSTANCE_DIST') or default_base\n", True),
    ('review: environ assignment', f"os.environ['WL_INSTANCE_DIST'] = '{B}'\n", True),
    ('review: env assignment', f"env['WL_INSTANCE_DIST'] = '{B}'\n", True),
    ('review: tainted shell default', f'd={B}\nWL_INSTANCE_DIST=${{WL_INSTANCE_DIST:-$d}}\n', True),
    ('review: tainted shell default in a selector', f'd={B}\nenv WL_INSTANCE_DIST="${{WL_INSTANCE_DIST:-$d}}" cmd\n', True),
    ('review: unquoted spaced assignment', f'DIST = {B}\n', True),
    ('review: unquoted spaced assignment', f'BASE = {B}\n', True),
    ('review: unquoted spaced assignment', f'WL_INSTANCE_DIST = {B}\n', True),
    ('review: make assignments', f'DIST := {B}\nall:\n', True),
    ('review: make assignments', f'DIST ?= {B}\n', True),
    ('review: mixed-space assignment', f"DIST= '{B}'\n", True),
    ('review: annotated assignment', f"DIST: str = '{B}'\n", True),
    ('review: value with a comment', f'DIST={B}#x\n', True),
    ('review: value with a suffix', f'DIST={B}-24.04\n', True),
    # Lesser forms the review named that this layer reads too.
    ('review: export --', f'export -- DIST={B}\n', True),
    ('review: one-line function', f'run_base() {{ local d="${{1:-{B}}}"; env WL_INSTANCE_DIST="$d" cmd; }}\n', True),
    ('review: unspaced group', f'(DIST={B}; cmd)\n', True),
    ('review: assigning expansion, then the selector', f': ${{d:={B}}}\nenv WL_INSTANCE_DIST="$d" cmd\n', True),
    ('review: multiline get with a trailing comma', f"os.environ.get(\n    'WL_INSTANCE_DIST',\n    '{B}',\n)\n", True),
    # Negatives of the same forms: Debian, a comparison, an unrelated name, a one-command selection.
    ('review: os.getenv default', "base = os.getenv('WL_INSTANCE_DIST', 'debian')\n", False),
    ('review: get with an empty default, or', "base = os.environ.get('WL_INSTANCE_DIST', '') or 'debian'\n", False),
    ('review: two-line or', "base = os.environ.get('WL_INSTANCE_DIST')\nbase = base or 'debian'\n", False),
    ('review: comparison', f"base = os.environ.get('WL_INSTANCE_DIST', 'debian')\nif base == '{B}':\n    pass\n", False),
    ('review: variable default in get', f"OLD = '{B}'\nbase = os.environ.get('WL_INSTANCE_DIST', 'debian')\nif base == OLD:\n    pass\n", False),
    ('review: environ assignment', "os.environ['WL_INSTANCE_DIST'] = 'debian'\n", False),
    ('review: env assignment', f"env['OTHER'] = '{B}'\n", False),
    ('review: tainted shell default', 'd=debian\nWL_INSTANCE_DIST=${WL_INSTANCE_DIST:-$d}\n', False),
    ('review: unquoted spaced assignment', 'DIST = debian\n', False),
    ('review: one-command selection', f'env WL_INSTANCE_DIST={B} sh tests/way-image/run.sh\n', False),
    ('review: one-command selection', f"subprocess.run(cmd, env=dict(os.environ, WL_INSTANCE_DIST='{B}'))\n", False),
)
for form, text, expected in controls:
    if bool(fallback_hits(text)) != expected:
        raise SystemExit(f'control case wrong ({form}): {text!r} expected {"a fallback" if expected else "none"}, got {fallback_hits(text)}')
empty_default_guard = re.compile(r'\[\s*"\$\{WL_INSTANCE_DIST:-\}"\s*=\s*debian\s*\]')
tracked = subprocess.check_output(['git', '-C', str(root), 'ls-files', '-z']).split(b'\0')
for raw in tracked:
    if not raw:
        continue
    name = raw.decode()
    source = (root / name).read_bytes().decode(errors='replace')
    hits = fallback_hits(source)
    if hits:
        raise SystemExit(f'{name}: earlier-base selector fallback remains: {hits[0]}')
    # Image controls inherit the default; desktop/account.sh instead validates an explicit
    # base record and must refuse when it is absent.
    if name.startswith('tests/way-image/') and empty_default_guard.search(source):
        raise SystemExit(f'{name}: an unset selector must choose Debian')
checker = (root / 'image/packages/check.py').read_text()
if "BASE = 'debian'" not in checker or "PACKAGES = ROOT / 'image/packages/debian'" not in checker:
    raise SystemExit('image/packages/check.py: no Debian default or package folder')
if "os.environ.get('WL_INSTANCE_DIST', 'debian')" not in (root / 'tests/way-image/walk.py').read_text():
    raise SystemExit('tests/way-image/walk.py: no Debian default')
disk_consumers = {
    'tests/way-seats/run.sh': ('dist=${WL_INSTANCE_DIST:-debian}', 'way-image-debian}/way-test.qcow2'),
    'tests/way-phrase/run.sh': ('dist=${WL_INSTANCE_DIST:-debian}', 'way-image-debian/way-test.qcow2'),
    'tests/way-recovery/run.sh': ('dist=${WL_INSTANCE_DIST:-debian}', 'local/tmp/way-image-debian',
                                  'local/build/way-image-debian'),
    'tests/way-redteam5/run.sh': ('dist=${WL_INSTANCE_DIST:-debian}', 'way-image-debian/way-test.qcow2'),
    'tests/way-tools/image-flush.py': ("BASE = os.environ.get('WL_INSTANCE_DIST', 'debian')",
                                       "ROOT / 'local/build/way-image-debian'"),
    'tests/way-tools/image-shutdown.py': ("base = os.environ.get('WL_INSTANCE_DIST', 'debian')",
                                          "ROOT / 'local/build/way-image-debian/way-test.qcow2'"),
}
for name, required in disk_consumers.items():
    source = (root / name).read_text()
    if any(part not in source for part in required):
        raise SystemExit(f'{name}: image disk does not follow the selected base')
drive = (root / 'tests/way-redteam5/drive.py').read_text()
if "dist = env.get('WL_INSTANCE_DIST') or 'debian'" not in drive or drive.count("if dist == 'debian':") != 2:
    raise SystemExit('tests/way-redteam5/drive.py: no Debian default for network and desktop')
for name in ('kiosk-control.sh', 'index-control.sh'):
    if '[ "${WL_INSTANCE_DIST:-debian}" = debian ]' not in (root / 'tests/way-image' / name).read_text():
        raise SystemExit(f'tests/way-image/{name}: no Debian default')
# A build may not pick the retired tool root independently of the selector. The standard
# image's builder has no retired compile branch left: all of it is judged.
if re.search(r'"\$DIST" = ubuntu|WL_INSTANCE_DIST:-ubuntu', (root / 'image/build.sh').read_text()):
    raise SystemExit('image/build.sh: a branch for the retired base is back')
for raw in tracked:
    if not raw:
        continue
    name = raw.decode()
    if not (name.endswith(('/build.sh', '/Makefile', '.mk')) or name == 'image/compare_ext4.py'):
        continue
    source = (root / name).read_text()
    if re.search(r'local/toolroot(?![-\w])', source):
        raise SystemExit(f'{name}: build path names the retired tool root')
if '. "$WL/env.sh"' not in (root / 'desktop/prompt/build.sh').read_text():
    raise SystemExit('desktop/prompt/build.sh: checkout build bypasses the selected compiler')
PY
expect 0 "$status" "every independent base consumer defaults to Debian"
# The second layer, which does not depend on how a default is spelled: every place code names
# the earlier base stands in tests/way-tools/earlier-base-sites.tsv with its role; an unlisted
# site fails by file:line (tests/way-tools/base_sites.py, its controls first).
status=0
prlimit --core=1:1 python3 -B "$HERE/tests/way-tools/base_sites.py" --repo "$HERE" > "$SCRATCH/base-sites.out" 2>&1 || status=$?
grep -v '^base-sites: ok ' "$SCRATCH/base-sites.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "every place code names the earlier base is listed with its role (base_sites.py, exit status)"
mkdir -p "$SCRATCH/account"
sed "s|/way/payload/.way-base|$SCRATCH/account/.way-base|g" \
    "$HERE/tools/instance/payloads/desktop/account.sh" > "$SCRATCH/account.sh"
rm -f "$SCRATCH/account/.way-base"
status=0
env -u WL_INSTANCE_DIST -u WL_INSTANCE_USER sh -c '. "$1"' sh "$SCRATCH/account.sh" \
    > "$SCRATCH/account.out" 2>&1 || status=$?
got=refused
[ "$status" -eq 1 ] && grep -q 'WAY-ACCOUNT FAILED no base record' "$SCRATCH/account.out" ||
    got="exit status $status: $(tail -n 1 "$SCRATCH/account.out")"
expect refused "$got" "desktop account refuses a missing base record"
printf 'WL_INSTANCE_DIST=ubuntu\nWL_INSTANCE_USER=ubuntu\n' > "$SCRATCH/account/.way-base"
status=0
env -u WL_INSTANCE_DIST -u WL_INSTANCE_USER sh -c '. "$1"' sh "$SCRATCH/account.sh" \
    > "$SCRATCH/account.out" 2>&1 || status=$?
got=refused
[ "$status" -eq 1 ] && grep -q 'WAY-ACCOUNT FAILED unsupported base' "$SCRATCH/account.out" ||
    got="exit status $status: $(tail -n 1 "$SCRATCH/account.out")"
expect refused "$got" "desktop account refuses an earlier-base record"
refused "$SCRATCH/payload-no-bases" "a payload with no file bases" "has no file bases"
refused "$SCRATCH/payload-other" "a payload for another base" "and not for debian"
refused "$SCRATCH/payload-debian" "a disk backed by an unrelated image" \
    "does not belong to the base debian" WL_INSTANCE_BASE=$NAME-wrong
refused "$SCRATCH/payload-debian" "a prepared disk made from no image" \
    "does not belong to the base debian" WL_INSTANCE_BASE=$NAME-alone
refused "$SCRATCH/payload-debian" "an unsupported base" "WL_INSTANCE_DIST is debian, not fedora" WL_INSTANCE_DIST=fedora
refused "$SCRATCH/payload-debian" "the retired base" "WL_INSTANCE_DIST is debian, not ubuntu" WL_INSTANCE_DIST=ubuntu
for payload in way-ask desktop; do
    got=$(tr '\n' ' ' < "$HERE/tools/instance/payloads/$payload/bases" 2>/dev/null)
    expect "debian " "$got" "$payload is eligible for Debian alone"
done
CASE_PAYLOAD=$SCRATCH/payload-debian
instance_case "$SCRATCH/none" "$SCRATCH/none"
instance pass "a payload with no selector uses the Debian disk"
grep -q '^run-instance: base debian (trixie, ' "$SCRATCH/run.out" && got=named || got="not named"
expect named "$got" "run-instance names Debian as the default base"
got=$(grep -c -x -e '.way-base' -e '.way-archive' -e '.way-apt-snapshot.sh' -e '.way-apt-keyring.py' "$SCRATCH/case/payload-files" || true)
expect 4 "$got" "run-instance records the base, archive and Debian snapshot step on its payload disk"
got=$(tr '\n' '|' < "$SCRATCH/case/payload-way-base" 2>/dev/null) || got="no base record"
expect "WL_INSTANCE_DIST=debian|WL_INSTANCE_USER=debian|" "$got" "the payload disk names Debian and its account"
cmp -s "$SCRATCH/case/payload-way-step" "$HERE/tools/instance/debian/apt-snapshot.sh" && got=its || got=another
expect its "$got" "run-instance puts the Debian snapshot step on its payload disk"
# The base scope reaches the judge, and joined scopes apply only when both words match.
printf '%s\n' "@4 test: a harmless warning 17 of this guest" > "$SCRATCH/lines"
allow_entry "base:debian" 4 "$REASON"
instance_case "$SCRATCH/none" "$SCRATCH/lines"
instance pass "a warning scoped to Debian"
allow_entry "payload:payload-debian&base:debian" 4 "$REASON"
instance_case "$SCRATCH/none" "$SCRATCH/lines"
instance pass "a warning scoped to the payload and Debian"
allow_entry "payload:another&base:debian" 4 "$REASON"
instance_case "$SCRATCH/none" "$SCRATCH/lines"
instance fail "a warning scoped to another payload"
allow_entry "payload:payload-debian&" 4 "$REASON"
instance_case "$SCRATCH/none" "$SCRATCH/lines"
instance fail "a warning with an empty joined scope"
cp "$SCRATCH/real.allow" "$WL/tools/kernel-log.allow"
CASE_PAYLOAD=

# What a base's environment file says is its alone (review F2 of the Debian base): a caller's
# environment changes neither the default base's pin, folders, account and masked units nor the
# Debian base's, nor the package-source record on a payload disk, which holds the file's named
# values and no others, each read back whole.
HOSTILE="WL_INSTANCE_FOLDER=elsewhere WL_INSTANCE_USER=mallory WL_INSTANCE_MASKED=nothing.service
    WL_INSTANCE_SHA256=00 WL_INSTANCE_SHA512=11 WL_INSTANCE_ROOT_PARTUUID=feed WL_INSTANCE_SIGNER=AB
    WL_INSTANCE_SITE=https://example.invalid WL_ARCHIVE_URL=https://example.invalid/debian
    WL_ARCHIVE_KEY=AB WL_ARCHIVE_EXTRA=1 WL_ARCHIVE_INDEX_PINS=x=y"
cat > "$SCRATCH/base-values.sh" <<'EOF'
WL=$1
. "$WL/tools/instance/base.sh"
for name in WL_INSTANCE_RELEASE WL_INSTANCE_SERIAL WL_INSTANCE_IMAGE WL_INSTANCE_FOLDER WL_INSTANCE_SITE \
    WL_INSTANCE_SHA512 WL_INSTANCE_SHA256 WL_INSTANCE_SIGNER WL_INSTANCE_ROOT_TYPE WL_INSTANCE_ROOT_PARTUUID \
    WL_INSTANCE_USER WL_INSTANCE_MASKED WL_ARCHIVE_SNAPSHOT WL_ARCHIVE_URL WL_ARCHIVE_SUITES WL_ARCHIVE_KEY \
    WL_ARCHIVE_SECURITY_URL WL_ARCHIVE_SECURITY_SUITES WL_ARCHIVE_SECURITY_KEY WL_ARCHIVE_COMPONENTS \
    WL_ARCHIVE_INDEX_PINS; do
    eval "printf '%s=[%s]\n' $name \"\${$name:-}\""
done
printf 'image=[%s]\n' "$INSTANCE_IMAGE"
EOF
for dist in debian; do
    env WL_INSTANCE_DIST=$dist sh "$SCRATCH/base-values.sh" "$WL" > "$SCRATCH/base-clean" 2>&1
    # shellcheck disable=SC2086 # the words of HOSTILE are separate assignments
    env WL_INSTANCE_DIST=$dist $HOSTILE sh "$SCRATCH/base-values.sh" "$WL" > "$SCRATCH/base-hostile" 2>&1
    got=unchanged
    cmp -s "$SCRATCH/base-clean" "$SCRATCH/base-hostile" ||
        got="changed: $(diff "$SCRATCH/base-clean" "$SCRATCH/base-hostile" | grep '^>' | tr '\n' ' ')"
    expect unchanged "$got" "base.sh: a caller's environment does not change the $dist base's pin, folders, account, masked units or archives"
done
CASE_PAYLOAD=$SCRATCH/payload-debian
instance_case "$SCRATCH/none" "$SCRATCH/none"
rm -f "$SCRATCH/case/payload-files" "$SCRATCH/case/payload-way-base" "$SCRATCH/case/payload-way-archive" "$SCRATCH/case/payload-way-step"
# shellcheck disable=SC2086
instance pass "a Debian payload under a hostile environment" $HOSTILE
# A pin file with lines the record must carry whole: a quote, a double quote, a dollar sign, a
# backquote and a backslash (the step refuses such lines; here only their transport is tested).
printf '%s\n' "a_InRelease=$(printf '%064d' 1)" "b_InRelease=it's \"\$HOME\" \`x\` \\" >> "$WL/tools/instance/debian/archive-pins"
instance_case "$SCRATCH/none" "$SCRATCH/none"
rm -f "$SCRATCH/case/payload-files" "$SCRATCH/case/payload-way-base" "$SCRATCH/case/payload-way-archive" "$SCRATCH/case/payload-way-step"
# shellcheck disable=SC2086
instance pass "a payload for the Debian base, under a hostile environment" WL_INSTANCE_DIST=debian $HOSTILE
got=$(tr '\n' '|' < "$SCRATCH/case/payload-way-base" 2>/dev/null) || got="no payload disk"
expect "WL_INSTANCE_DIST=debian|WL_INSTANCE_USER=debian|" "$got" \
    "run-instance names the Debian base and its own account on its payload disk, whatever the caller's environment says"
cp "$HERE/tools/instance/debian/image.env" "$WL/tools/instance/debian/image.env"
pins_text=$(sed -e '/^[[:space:]]*#/d' -e '/^[[:space:]]*$/d' "$WL/tools/instance/debian/archive-pins" | tr '\n' '/')
cp "$HERE/tools/instance/debian/archive-pins" "$WL/tools/instance/debian/archive-pins"
want=$(env WL="$WL" WL_INSTANCE_DIST=debian sh -c '. "$WL/tools/instance/base.sh"; for name in $INSTANCE_ARCHIVE_VARIABLES; do echo "$name"; done' | sort | tr '\n' ' ')
got=$(sed -n 's/^\(WL_[A-Z_]*\)=.*/\1/p' "$SCRATCH/case/payload-way-archive" 2>/dev/null | sort | tr '\n' ' ')
expect "$want" "$got" "run-instance records the Debian base's named package-source values on its payload disk and no others"
got=$(env -i sh -c '. "$1"; printf "%s|%s|%s|%s" "$WL_ARCHIVE_URL" "$WL_ARCHIVE_KEY" "$WL_ARCHIVE_SNAPSHOT" "$WL_ARCHIVE_INDEX_PINS"' sh "$SCRATCH/case/payload-way-archive" 2>&1 | tr '\n' '/')
expect "https://snapshot.debian.org/archive/debian|04B54C3CDCA79751B16BC6B5225629DF75B188BD|20261118T000000Z|${pins_text%/}" "$got" \
    "the package-source record reads back the base's values whole: the snapshot time and every pin line from the pin file, lines with quotes, a dollar sign, a backquote and a backslash included"
CASE_PAYLOAD=

# A disk is never made on an image that only has the pinned image's name (review F1): prepare.sh
# checks both pins first, and fetch-image.sh moves a download into place only once every check
# passed, leaving nothing behind when one fails.
for dist in debian; do
    rm -f "$SCRATCH/case/arguments"
    status=0
    env PATH="$SCRATCH/bin:$PATH" WL_TOOLS_CASE="$SCRATCH/case" WL_KERNEL_OUT="$KERNEL" WL_INSTANCE_DIST=$dist \
        sh "$WL/tools/instance/prepare.sh" > "$SCRATCH/run.out" 2>&1 || status=$?
    got=refused
    [ "$status" -eq 1 ] || got="exit status $status"
    grep -q -F "is not the image" "$SCRATCH/run.out" || got="$got, without saying so: $(tail -n 1 "$SCRATCH/run.out")"
    [ ! -f "$SCRATCH/case/arguments" ] || got="$got, after a guest was started"
    ls "$WL"/local/build/instance*/*.qcow2.new > /dev/null 2>&1 && got="$got, with a disk made"
    expect refused "$got" "prepare.sh refuses, before it makes a disk, an image of the $dist base that has its name and not its pinned hashes"
done
mkdir -p "$SCRATCH/curl" "$SCRATCH/curl-bin"
cat > "$SCRATCH/curl-bin/curl" <<'EOF'
#!/bin/sh
# Stand-in for curl: the file named by the address's last part, from $WL_TOOLS_CURL.
out='' url=''
while [ $# -gt 0 ]; do
    case "$1" in -o) out=$2; shift ;; -C) shift ;; -*) ;; *) url=$1 ;; esac
    shift
done
[ -f "$WL_TOOLS_CURL/${url##*/}" ] || exit 22
cp "$WL_TOOLS_CURL/${url##*/}" "$out"
EOF
chmod +x "$SCRATCH/curl-bin/curl"
# fetched <dist> <name> <want: refused|kept> <text>: fetch-image.sh with the stand-in's files.
fetched() {
    image=$(pinned "$1")
    mv "$image" "$image.keep"
    status=0
    env PATH="$SCRATCH/curl-bin:$PATH" WL_TOOLS_CURL="$SCRATCH/curl" WL_INSTANCE_DIST=$1 \
        sh "$WL/tools/instance/fetch-image.sh" > "$SCRATCH/run.out" 2>&1 || status=$?
    if [ "$3" = refused ]; then
        got=refused
        [ "$status" -eq 1 ] || got="exit status $status"
        grep -q -F -- "$4" "$SCRATCH/run.out" || got="$got, without saying \"$4\": $(tail -n 1 "$SCRATCH/run.out")"
        [ ! -e "$image" ] || got="$got, with the download left where prepare.sh looks for the image"
        [ ! -e "$image.part" ] || got="$got, with the download left beside it"
    else
        got=kept
        [ "$status" -eq 0 ] || got="exit status $status: $(tail -n 1 "$SCRATCH/run.out")"
        [ -f "$image" ] && [ ! -w "$image" ] || got="$got, but not read-only in place"
        [ ! -e "$image.part" ] || got="$got, with the download left beside it"
        chmod u+w "$image"
        rm -f "$image"
    fi
    rm -f "$image"
    mv "$image.keep" "$image"
    expect "$3" "$got" "fetch-image.sh: $2"
}
DEBIAN_NAME=$(basename -- "$DEBIAN_IMAGE" && echo .)
DEBIAN_NAME=${DEBIAN_NAME%?}; DEBIAN_NAME=${DEBIAN_NAME%?}
printf 'not the pinned image\n' > "$SCRATCH/curl/$DEBIAN_NAME"
printf '%s  %s\n' "$(sha512sum < "$SCRATCH/curl/$DEBIAN_NAME" | cut -d' ' -f1)" "$DEBIAN_NAME" > "$SCRATCH/curl/SHA512SUMS"
fetched debian "a Debian download the site lists and the pins do not" refused "hash mismatch against"
printf '%s  %s\n' "$(printf 'another' | sha512sum | cut -d' ' -f1)" "$DEBIAN_NAME" > "$SCRATCH/curl/SHA512SUMS"
fetched debian "a Debian download the site's list does not match" refused "the site lists"
# One that passes every check: a small image with the root partition the file pins, and its
# hashes pinned in a copy of the file.
truncate -s 4M "$SCRATCH/fake.raw"
printf 'label: gpt\nstart=2048, size=4096, type=%s, uuid=%s\n' 4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709 \
    c22cbf12-3ed0-418c-bdd9-35c3c3173b96 | sfdisk -q "$SCRATCH/fake.raw" > /dev/null 2>&1
rm -f "$SCRATCH/curl/$DEBIAN_NAME"
qemu-img convert -q -f raw -O qcow2 "$SCRATCH/fake.raw" "$SCRATCH/curl/$DEBIAN_NAME"
printf '%s  %s\n' "$(sha512sum < "$SCRATCH/curl/$DEBIAN_NAME" | cut -d' ' -f1)" "$DEBIAN_NAME" > "$SCRATCH/curl/SHA512SUMS"
sed -e "s/^WL_INSTANCE_SHA512=.*/WL_INSTANCE_SHA512=\"$(sha512sum < "$SCRATCH/curl/$DEBIAN_NAME" | cut -d' ' -f1)\"/" \
    -e "s/^WL_INSTANCE_SHA256=.*/WL_INSTANCE_SHA256=\"$(sha256sum < "$SCRATCH/curl/$DEBIAN_NAME" | cut -d' ' -f1)\"/" \
    "$HERE/tools/instance/debian/image.env" > "$WL/tools/instance/debian/image.env"
fetched debian "a Debian download that passes every check is moved into place, read-only" kept
cp "$HERE/tools/instance/debian/image.env" "$WL/tools/instance/debian/image.env"
rm -f "$SCRATCH/fake.raw"

# The first boot's zeroing of inode tables (tools/instance/guest/itables.sh, review round 2:
# R2-4), with stand-ins: dumpe2fs gives the n-th of the planted answers on its n-th call (and
# the last one after them), mount and sleep do nothing. An answer without group lines is never
# taken for "nothing left to zero".
IT=$SCRATCH/itables
rm -rf "$IT"
mkdir -p "$IT/bin"
cat > "$IT/bin/dumpe2fs" <<'EOF'
#!/bin/sh
n=$(($(cat "$WL_IT/calls" 2>/dev/null || echo 0) + 1))
echo "$n" > "$WL_IT/calls"
answer=$WL_IT/answer.$n
[ -f "$answer" ] || answer=$WL_IT/answer.last
cat "$answer"
exit "$(cat "$answer.status" 2>/dev/null || echo 0)"
EOF
printf '#!/bin/sh\necho "$*" >> "$WL_IT/mounts-done"\n' > "$IT/bin/mount"
printf '#!/bin/sh\nexit 0\n' > "$IT/bin/sleep"
chmod +x "$IT/bin/dumpe2fs" "$IT/bin/mount" "$IT/bin/sleep"
echo "/ /dev/vda1" > "$IT/list"
planted_groups() { i=0; for flags in "$@"; do echo "Group $i: (Blocks 0-32767) csum 0x0000 [$flags]"; i=$((i + 1)); done; }
# itables <want: done|failed> <name> <text the console must hold>
itables() {
    status=0
    env PATH="$IT/bin:$PATH" WL_IT="$IT" sh -c '
        say() { printf "\nWAY-%s\n" "$*"; }
        . "$1"; zero_inode_tables "$2" 3' sh "$HERE/tools/instance/guest/itables.sh" "$IT/list" > "$IT/console" 2>&1 || status=$?
    case "$status" in 0) got=done ;; 1) got=failed ;; *) got="exit status $status" ;; esac
    grep -q -F -- "$3" "$IT/console" || got="$got, without \"$3\": $(grep '^WAY-' "$IT/console" | tr '\n' ' ')"
    expect "$1" "$got" "the first boot's zeroing of inode tables: $2"
    rm -f "$IT"/answer.* "$IT/calls" "$IT/mounts-done"
}
planted_groups ITABLE_ZEROED INODE_UNINIT INODE_UNINIT > "$IT/answer.1"
planted_groups ITABLE_ZEROED ITABLE_ZEROED INODE_UNINIT > "$IT/answer.2"
planted_groups ITABLE_ZEROED ITABLE_ZEROED ITABLE_ZEROED > "$IT/answer.last"
itables done "waited for until every group is zeroed" "WAY-PREPARE inode tables / (/dev/vda1): 3 groups, 2 zeroed now, in 1s"
planted_groups ITABLE_ZEROED INODE_UNINIT > "$IT/answer.1"
: > "$IT/answer.last"
echo 8 > "$IT/answer.last.status"
itables failed "a dumpe2fs that fails while it is waited for" "WAY-PREPARE FAILED no group descriptors read from /dev/vda1 after 0s of zeroing"
planted_groups ITABLE_ZEROED INODE_UNINIT > "$IT/answer.1"
echo "dumpe2fs: Bad magic number in super-block" > "$IT/answer.last"
itables failed "a dumpe2fs that answers without a group" "WAY-PREPARE FAILED no group descriptors read from /dev/vda1 after 0s of zeroing"
planted_groups ITABLE_ZEROED INODE_UNINIT > "$IT/answer.1"
planted_groups ITABLE_ZEROED > "$IT/answer.last"
echo 8 > "$IT/answer.last.status"
itables failed "a dumpe2fs that fails after a zeroed group's line" "WAY-PREPARE FAILED no group descriptors read from /dev/vda1 after 0s of zeroing"
: > "$IT/answer.last"
itables failed "no group descriptors before the zeroing" "WAY-PREPARE FAILED no group descriptors read from /dev/vda1"
planted_groups ITABLE_ZEROED INODE_UNINIT > "$IT/answer.last"
itables failed "a group still not zeroed at the bound" "WAY-PREPARE FAILED the inode tables of / are not all zeroed after 3 s"

# The Secure Boot image's base dispatch (image/secureboot/build.sh), on a copy with a stand-in for
# the builder, so no build starts: debian and an unset selector reach the Debian builder
# (image/secureboot/build-debian.sh, unit B7.2); ubuntu, whose Secure Boot path has left the tree,
# and any other base are refused (exit 2) with a line naming the base and the removal.
SBD=$SCRATCH/sb-dispatch
mkdir -p "$SBD/image/secureboot" "$SBD/tools"
cp "$HERE/image/secureboot/build.sh" "$SBD/image/secureboot/build.sh"
cp "$HERE/tools/toolroot-path.sh" "$SBD/tools/toolroot-path.sh"
printf '#!/bin/sh\necho "dispatch: the Debian builder"\n' > "$SBD/image/secureboot/build-debian.sh"
for selector in debian unset ubuntu fedora; do
    status=0
    if [ "$selector" = unset ]; then
        env -u WL_INSTANCE_DIST sh "$SBD/image/secureboot/build.sh" > "$SCRATCH/sb-dispatch.out" 2>&1 || status=$?
    else
        env WL_INSTANCE_DIST=$selector sh "$SBD/image/secureboot/build.sh" > "$SCRATCH/sb-dispatch.out" 2>&1 || status=$?
    fi
    case "$selector" in
    debian|unset) want="0 dispatch: the Debian builder" ;;
    *) want="2 image/secureboot/build.sh: WL_INSTANCE_DIST is debian, not $selector: the earlier base's Secure Boot image has left the tree" ;;
    esac
    expect "$want" "$status $(tail -n 1 "$SCRATCH/sb-dispatch.out")" "image/secureboot/build.sh with the base $selector"
done
status=0
(cd "$SCRATCH" && env WL_INSTANCE_DIST=fedora sh "$HERE/services/agentic/image.sh") > "$SCRATCH/run.out" 2>&1 || status=$?
got=refused
[ "$status" -eq 2 ] || got="exit status $status"
grep -q -F "WL_INSTANCE_DIST is debian, not fedora: the earlier base's agentic image has left the tree" "$SCRATCH/run.out" || got="$got, without the selected base: $(tail -n 1 "$SCRATCH/run.out")"
expect refused "$got" "agentic image refuses an unsupported base before it does anything"
# The release scripts run directly: the earlier base is refused by name before the script reads
# its scratch from the environment or imports what that base's path needed.
for script in run.py permissive.py host.py; do
    status=0
    (cd "$SCRATCH" && env -u WL_SECUREBOOT_SCRATCH -u WL_SECUREBOOT_OUT -u WL_KERNEL_OUT WL_INSTANCE_DIST=ubuntu \
        python3 -B "$HERE/tests/way-release/$script") > "$SCRATCH/run.out" 2>&1 || status=$?
    got=refused
    [ "$status" -eq 1 ] || got="exit status $status"
    grep -q -F "WL_INSTANCE_DIST is debian, not ubuntu: the earlier base's release path has left the tree" "$SCRATCH/run.out" ||
        got="$got, without the refusal: $(tail -n 1 "$SCRATCH/run.out")"
    expect refused "$got" "tests/way-release/$script run directly refuses WL_INSTANCE_DIST=ubuntu by name before it reads anything"
done
status=0
(cd "$SCRATCH" && env WL_INSTANCE_DIST=fedora sh "$HERE/image/build.sh") > "$SCRATCH/run.out" 2>&1 || status=$?
got=refused
[ "$status" -eq 2 ] || got="exit status $status"
grep -q -F "not fedora" "$SCRATCH/run.out" || got="$got, without saying so: $(tail -n 1 "$SCRATCH/run.out")"
expect refused "$got" "image/build.sh refuses a base it does not know before it does anything"

# The index pins of the Debian base (tools/instance/debian/archive-pins): the step's reading of
# a pin file and its comparison with a record of fetched indexes, as the guest runs them and the
# host's check reuses them (apt-snapshot.sh --check-pins); every fault names its index or line.
P1=debian/trixie P2=debian/trixie-updates P3=debian-security/trixie-security
T0=20261118T000000Z TA=20261117T203056Z TS=20261117T223407Z TX=20261101T020304Z
S1=$(printf '%064d' 1) S2=$(printf '%064d' 2) S3=$(printf '%064d' 3) S9=$(printf '%064d' 9)
AK=04B54C3CDCA79751B16BC6B5225629DF75B188BD SK=5E04A1E3223A19A20706E20F9904613D4CCE68C6
F1=snapshot.debian.org_archive_debian_${T0}_dists_trixie_InRelease
F2=snapshot.debian.org_archive_debian_${T0}_dists_trixie-updates_InRelease
F3=snapshot.debian.org_archive_debian-security_${T0}_dists_trixie-security_InRelease
printf '# a comment\n\nsnapshot %s\nindex %s %s %s\nindex %s %s %s\nindex %s %s %s\n' \
    "$T0" "$P1" "$TA" "$S1" "$P2" "$TA" "$S2" "$P3" "$TS" "$S3" > "$SCRATCH/pins"
printf '%s %s %s Date %s %s\n' "$P1" "$TA" "$S1" "$AK" "$F1" "$P2" "$TA" "$S2" "$AK" "$F2" \
    "$P3" "$TS" "$S3" "$SK" "$F3" > "$SCRATCH/record"
# pins <want> <name> <pin file> <record> [<text the output must hold>]
pins() {
    status=0
    sh "$HERE/tools/instance/debian/apt-snapshot.sh" --check-pins "$3" "$4" "$SCRATCH/tmp" > "$SCRATCH/run.out" 2>&1 || status=$?
    case "$status" in 0) got=match ;; 1) got=refused ;; *) got="exit status $status" ;; esac
    if [ -n "${5:-}" ] && ! grep -q -F -e "$5" "$SCRATCH/run.out"; then
        got="$got, without '$5': $(head -n 1 "$SCRATCH/run.out")"
    fi
    expect "$1" "$got" "the Debian base's index pins: $2"
}
# changed <file> <sed script>: a copy of the file, changed, in $SCRATCH/changed.
changed() { sed "$2" "$1" > "$SCRATCH/changed"; }
pins match "the record of the three indexes, exactly, comments and empty lines in the pin file" \
    "$SCRATCH/pins" "$SCRATCH/record" "WAY-ARCHIVE pins match"
changed "$SCRATCH/pins" '1!G;h;$!d'
pins match "the same with the pin file's lines in another order" "$SCRATCH/changed" "$SCRATCH/record"
cp "$SCRATCH/changed" "$SCRATCH/pins-reversed"
changed "$SCRATCH/record" '1!G;h;$!d'
pins match "the same with the record's lines in another order" "$SCRATCH/pins" "$SCRATCH/changed"
# What the guest fetched is not what is pinned.
changed "$SCRATCH/record" "/^debian-security/d"
pins refused "the security index missing from the record" "$SCRATCH/pins" "$SCRATCH/changed" \
    "WAY-ARCHIVE FAILED index $P3: pinned and not fetched"
changed "$SCRATCH/record" "s|^$P3 $TS $S3|$P3 $TX $S9|;s|^$P2 $TA $S2|$P2 $TX $S9|;s|^$P1 $TA|$P1 $TX|"
pins refused "the indexes of another snapshot time: other digests, another import" "$SCRATCH/pins" "$SCRATCH/changed" \
    "WAY-ARCHIVE FAILED index $P3: fetched sha256 $S9, which matches no pin (pinned $S3)"
grep -q -F "WAY-ARCHIVE FAILED index $P1: the service resolved the time to the import $TX, not the pinned $TA" "$SCRATCH/run.out" &&
    grep -q -F "WAY-ARCHIVE FAILED index $P2: fetched sha256 $S9" "$SCRATCH/run.out" && got="each named" || got="not each named"
expect "each named" "$got" "the Debian base's index pins: another snapshot time names each index that differs, by digest or import"
changed "$SCRATCH/record" "s|^$P1 $TA $S1|$P1 $TA $S9|"
pins refused "a fetched index that matches no pin" "$SCRATCH/pins" "$SCRATCH/changed" \
    "WAY-ARCHIVE FAILED index $P1: fetched sha256 $S9, which matches no pin (pinned $S1)"
changed "$SCRATCH/record" "s|^$P2 $TA $S2|$P2 $TA $S3|"
pins refused "a fetched index with the digest pinned for the other archive's index" "$SCRATCH/pins" "$SCRATCH/changed" \
    "WAY-ARCHIVE FAILED index $P2: fetched sha256 $S3, the pin of $P3, not its own $S2"
changed "$SCRATCH/record" "\$a debian/trixie-backports $TA $S9 Date $AK x_InRelease"
pins refused "an index fetched and not pinned" "$SCRATCH/pins" "$SCRATCH/changed" \
    "WAY-ARCHIVE FAILED index debian/trixie-backports: fetched and not pinned (sha256 $S9, import $TA)"
changed "$SCRATCH/record" "1p"
pins refused "an index recorded twice" "$SCRATCH/pins" "$SCRATCH/changed" "WAY-ARCHIVE FAILED index $P1: recorded 2 times"
# The pin file itself is not read as pins.
changed "$SCRATCH/pins" "\$a index $P1 $TA $S1"
pins refused "a pin line twice" "$SCRATCH/changed" "$SCRATCH/record" "WAY-ARCHIVE FAILED index $P1 is pinned twice"
changed "$SCRATCH/pins" "\$a index $P1 $TA $S9"
pins refused "an index pinned twice with two digests" "$SCRATCH/changed" "$SCRATCH/record" "WAY-ARCHIVE FAILED index $P1 is pinned twice"
for bad in "index $P2 $S2" "index $P2 $TA $S2 extra" "$F2=$S2" "index debian/trixie* $TA $S1" "index ${P1}/x $TA $S1" \
    "index $P2 $TA $(printf '%064d' 2 | sed 's/0/A/')" "index $P2 $TA ${S2%2}" "index  $P2 $TA $S2" "index $P2 $TA $S2 " \
    "index $P2 2026-11-17 $S2" "Index $P2 $TA $S2" "snapshot $T0 again" "snapshot 20261118" \
    "index -f/x $TA $S2" "index debian/-e $TA $S2" "index ../x $TA $S2" "index debian/.. $TA $S2" \
    "index .debian/trixie $TA $S2" "index debian/trixie..x $TA $S2"; do
    printf '%s\n' "$bad" > "$SCRATCH/bad-line"
    awk -v bad="$bad" '/^index debian\/trixie-updates / { print bad; next } { print }' "$SCRATCH/pins" > "$SCRATCH/changed"
    pins refused "a malformed pin line, '$bad'" "$SCRATCH/changed" "$SCRATCH/record" "WAY-ARCHIVE FAILED pin line '$bad'"
done
changed "$SCRATCH/pins" "\$a snapshot $T0"
pins refused "the snapshot pinned twice" "$SCRATCH/changed" "$SCRATCH/record" "WAY-ARCHIVE FAILED pin line 'snapshot $T0': the snapshot is pinned more than once"
changed "$SCRATCH/pins" "/^snapshot /d"
pins refused "no snapshot line" "$SCRATCH/changed" "$SCRATCH/record" "WAY-ARCHIVE FAILED the pins name no snapshot time"
printf '# nothing but a comment\n' > "$SCRATCH/changed"
pins refused "a pin file of no pins" "$SCRATCH/changed" "$SCRATCH/record" "WAY-ARCHIVE FAILED no index pins"
pins refused "no pin file" "$SCRATCH/no-such-pins" "$SCRATCH/record" "WAY-ARCHIVE FAILED no index pins"
pins refused "no record" "$SCRATCH/pins" "$SCRATCH/no-such-record" "WAY-ARCHIVE FAILED no record of the indexes"
# Review r1, F3: a pin file of a snapshot line and no index pins nothing, against any record.
printf 'snapshot %s\n' "$T0" > "$SCRATCH/changed"
: > "$SCRATCH/empty-record"
pins refused "a snapshot line and no index, against an empty record" "$SCRATCH/changed" "$SCRATCH/empty-record" \
    "WAY-ARCHIVE FAILED the pins name no index"
# ... and a name that grep would take for its options cannot hide a duplicate: such a name is
# refused, each of its lines named.
printf 'snapshot %s\nindex -f/x %s %s\nindex -f/x %s %s\n' "$T0" "$TA" "$S1" "$TA" "$S1" > "$SCRATCH/changed"
printf -- '-f/x %s %s Date %s f\n' "$TA" "$S1" "$AK" > "$SCRATCH/dash-record"
pins refused "an index named like an option of grep, pinned twice" "$SCRATCH/changed" "$SCRATCH/dash-record" \
    "WAY-ARCHIVE FAILED pin line 'index -f/x $TA $S1' is not"
grep -q 'grep:' "$SCRATCH/run.out" && got="grep took it for an option" || got="no option"
expect "no option" "$got" "the Debian base's index pins: no index name reaches grep as an option"
# Review r1, F5: digests are compared as text: two all-decimal digests that differ only past a
# double's precision differ, and the same one matches.
D1=1$(printf '%063d' 1) D2=1$(printf '%063d' 2)
printf 'snapshot %s\nindex %s %s %s\n' "$T0" "$P1" "$TA" "$D1" > "$SCRATCH/changed"
printf '%s %s %s Date %s %s\n' "$P1" "$TA" "$D2" "$AK" "$F1" > "$SCRATCH/decimal-record"
pins refused "two all-decimal digests that a number would not tell apart" "$SCRATCH/changed" "$SCRATCH/decimal-record" \
    "WAY-ARCHIVE FAILED index $P1: fetched sha256 $D2, which matches no pin (pinned $D1)"
printf '%s %s %s Date %s %s\n' "$P1" "$TA" "$D1" "$AK" "$F1" > "$SCRATCH/decimal-record"
pins match "the same all-decimal digest on both sides" "$SCRATCH/changed" "$SCRATCH/decimal-record"
rm -f "$SCRATCH/empty-record" "$SCRATCH/dash-record" "$SCRATCH/decimal-record"
# The tracked pin file reads as pins, of the three indexes the base's sources ask for.
awk '$1 == "index" { print $2, $3, $4, "Date", "KEY", "file" }' "$HERE/tools/instance/debian/archive-pins" > "$SCRATCH/changed"
pins match "the tracked pin file, against a record of its own lines" "$HERE/tools/instance/debian/archive-pins" "$SCRATCH/changed"
got=$(awk '$1 == "index" { print $2 }' "$HERE/tools/instance/debian/archive-pins" | LC_ALL=C sort | tr '\n' ' ')
expect "$P3 $P1 $P2 " "$got" "the tracked pin file pins exactly the base's three indexes"
got=$(env WL="$HERE" WL_INSTANCE_DIST=debian sh -c '. "$WL/tools/instance/base.sh"; printf "%s" "$WL_ARCHIVE_SNAPSHOT"')
expect "$(sed -n 's/^snapshot //p' "$HERE/tools/instance/debian/archive-pins")" "$got" \
    "base.sh takes the Debian base's snapshot time from the pin file"
grep -q '^WL_ARCHIVE_SNAPSHOT=' "$HERE/tools/instance/debian/image.env" && got="set there too" || got="the pin file alone"
expect "the pin file alone" "$got" "the Debian base's snapshot time is set in the pin file alone"

# The host's check of a run (tools/instance/debian/check-run.sh), on run folders made here: the
# three indexes as a guest brings them back (a copy of each, the record, the console's lines).
# arun: such a folder in $SCRATCH/arun, and pins of those indexes in $SCRATCH/arun-pins.
arun() {
    rm -rf "${SCRATCH:?}/arun"
    mkdir -p "$SCRATCH/arun/results/archive-indexes"
    printf 'signed text of trixie\n' > "$SCRATCH/arun/results/archive-indexes/$F1"
    printf 'signed text of trixie-updates\n' > "$SCRATCH/arun/results/archive-indexes/$F2"
    printf 'signed text of trixie-security\n' > "$SCRATCH/arun/results/archive-indexes/$F3"
    A1=$(sha256sum < "$SCRATCH/arun/results/archive-indexes/$F1" | cut -d' ' -f1)
    A2=$(sha256sum < "$SCRATCH/arun/results/archive-indexes/$F2" | cut -d' ' -f1)
    A3=$(sha256sum < "$SCRATCH/arun/results/archive-indexes/$F3" | cut -d' ' -f1)
    printf 'snapshot %s\nindex %s %s %s\nindex %s %s %s\nindex %s %s %s\n' \
        "$T0" "$P1" "$TA" "$A1" "$P2" "$TA" "$A2" "$P3" "$TS" "$A3" > "$SCRATCH/arun-pins"
    printf '%s %s %s Sat,_12_Sep_2026 %s %s\n' "$P1" "$TA" "$A1" "$AK" "$F1" "$P2" "$TA" "$A2" "$AK" "$F2" \
        "$P3" "$TS" "$A3" "$SK" "$F3" > "$SCRATCH/arun/results/archive-indexes.txt"
    {
        echo "WAY-ARCHIVE update seconds=1"
        awk '{ printf "WAY-ARCHIVE index %s import=%s sha256=%s date=%s signer=%s\n", $1, $2, $3, $4, $5 }' \
            "$SCRATCH/arun/results/archive-indexes.txt"
        echo "WAY-ARCHIVE snapshot=$T0"
    } > "$SCRATCH/arun/serial.txt"
}
# checked <want: pass|fail> <name> [<text the output must hold>]
checked() {
    status=0
    sh "$HERE/tools/instance/debian/check-run.sh" "$SCRATCH/arun" "$SCRATCH/arun-pins" > "$SCRATCH/run.out" 2>&1 || status=$?
    case "$status" in 0) got=pass ;; 1) got=fail ;; *) got="exit status $status" ;; esac
    if [ -n "${3:-}" ] && ! grep -q -F -e "$3" "$SCRATCH/run.out"; then
        got="$got, without '$3': $(grep -v 'pinned snapshot' "$SCRATCH/run.out" | head -n 1)"
    fi
    expect "$1" "$got" "the host's check of a Debian run: $2"
}
arun
checked pass "the record, the copies and the console agree with the pins" "archive-pins: 3 indexes as pinned"
age=$(( ($(date -u +%s) - $(date -u -d '2026-11-18 00:00:00 UTC' +%s)) / 86400 ))
got=$(cat "$SCRATCH/arun/archive-pin" 2>&1 | cut -d' ' -f1,2)
expect "snapshot=$T0 age-days=$age" "$got" "the host's check writes the pin's snapshot time and age in days to the run folder"
grep -q -F "archive-pins: pinned snapshot $T0, $age days old" "$SCRATCH/run.out" && got=printed || got="not printed"
expect printed "$got" "the host's check prints the pin's age"
[ ! -e "$SCRATCH/arun/archive-check" ] && got=none || got=left
expect none "$got" "the host's check leaves no scratch of its own in the run folder"
# The checks before later package transactions (apt-snapshot.sh --recheck) name the record's
# digests; one that names another, or leaves an index out, fails the run.
recheck_line() { printf 'WAY-ARCHIVE recheck %s: %s indexes as pinned, 4 lists as they name them:%s\n' "$1" "$2" "$3"; }
arun
recheck_line boot-purge 3 " $P1=$A1 $P2=$A2 $P3=$A3" >> "$SCRATCH/arun/serial.txt"
recheck_line apt-get-install 3 " $P3=$A3 $P1=$A1 $P2=$A2" >> "$SCRATCH/arun/serial.txt"
checked pass "rechecks before later transactions that name the record's digests" "archive-pins: 3 indexes as pinned"
arun
recheck_line boot-purge 3 " $P1=$A1 $P2=$A2 $P3=$A3" >> "$SCRATCH/arun/serial.txt"
recheck_line apt-get-install 3 " $P1=$A2 $P2=$A2 $P3=$A3" >> "$SCRATCH/arun/serial.txt"
checked fail "a recheck that names another digest of an index than the record" \
    "archive-pins: the recheck before the step 'apt-get-install' names other indexes or digests than the record"
arun
recheck_line seal 2 " $P1=$A1 $P2=$A2" >> "$SCRATCH/arun/serial.txt"
checked fail "a recheck that leaves out an index of the record" \
    "archive-pins: the recheck before the step 'seal' names other indexes or digests than the record"
arun
recheck_line seal 4 " $P1=$A1 $P2=$A2 $P3=$A3 $P3=$A3" >> "$SCRATCH/arun/serial.txt"
checked fail "a recheck that names an index twice" \
    "archive-pins: the recheck before the step 'seal' names other indexes or digests than the record"
arun
printf 'WAY-ARCHIVE recheck seal: all as pinned\n' >> "$SCRATCH/arun/serial.txt"
checked fail "a recheck line of another form" "archive-pins: the console's recheck line of the step 'seal' is not of the form"
arun
printf 'other bytes\n' > "$SCRATCH/arun/results/archive-indexes/$F3"
checked fail "a guest that names the pinned digest and brought back other bytes" \
    "archive-pins: index $P3: the copy the run brought back has sha256 "
arun
sed -i "s/sha256=$A2/sha256=$A1/" "$SCRATCH/arun/serial.txt"
checked fail "a console that names another digest than the record" "archive-pins: index $P2: the console says "
arun
sed -i "\|index $P2 |d" "$SCRATCH/arun/serial.txt"
checked fail "a console that leaves out an index of the record" "archive-pins: index $P2: the console says 'nothing'"
arun
printf 'signed text of another trixie-updates\n' > "$SCRATCH/arun/results/archive-indexes/$F2"
A9=$(sha256sum < "$SCRATCH/arun/results/archive-indexes/$F2" | cut -d' ' -f1)
sed -i "s/$A2/$A9/" "$SCRATCH/arun/results/archive-indexes.txt" "$SCRATCH/arun/serial.txt"
checked fail "a run whose record, copy and console agree on an index the pins do not have" \
    "archive-pins: index $P2: fetched sha256 $A9, which matches no pin (pinned $A2)"
arun
rm "$SCRATCH/arun/results/archive-indexes.txt"
checked fail "a run that brought back no record" "archive-pins: the run brought back no record of its indexes"
grep -q -F "archive-pins: index $P1: pinned and not fetched" "$SCRATCH/run.out" && got=named || got="not named"
expect named "$got" "the host's check of a run without a record names each pinned index"
arun
rm "$SCRATCH/arun/results/archive-indexes/$F1"
checked fail "a run without the copy of an index" "archive-pins: index $P1: the run brought back no copy of it"
arun
O3=snapshot.debian.org_archive_debian-security_${TX}_dists_trixie-security_InRelease
mv "$SCRATCH/arun/results/archive-indexes/$F3" "$SCRATCH/arun/results/archive-indexes/$O3"
sed -i "s/$F3/$O3/" "$SCRATCH/arun/results/archive-indexes.txt"
checked fail "an index fetched for another time than the pins'" "archive-pins: index $P3: fetched as $O3, not as $F3"
arun
sed -i '/^debian-security/d' "$SCRATCH/arun/results/archive-indexes.txt"
sed -i '/debian-security/d' "$SCRATCH/arun/serial.txt"
checked fail "the security index missing from all the run brought back" "archive-pins: index $P3: pinned and not fetched"
arun
printf 'WAY-ARCHIVE unpinned snapshot=%s: compared with no pin, so this run does not pass\n' "$TX" >> "$SCRATCH/arun/serial.txt"
checked fail "a run that used an unpinned snapshot as well" "archive-pins: the run used an unpinned snapshot (snapshot=$TX)"
arun
printf 'index %s %s %s\n' "$P1" "$TA" "$A1" >> "$SCRATCH/arun-pins"
checked fail "a pin file with a duplicate line" "archive-pins: index $P1 is pinned twice"
arun
sed -i "s|^index $P2 $TA |index $P2 |" "$SCRATCH/arun-pins"
checked fail "a pin file with a malformed line" "archive-pins: pin line 'index $P2 $A2' is not"
arun
sed -i "\|^index $P3 |d" "$SCRATCH/arun-pins"
checked fail "an index the run fetched that no pin names" "archive-pins: index $P3: fetched and not pinned"
# Review r1, F1: what the guest brought back is read only as its own regular files, bounded, and
# nothing of it is split into words or globbed on the host.
arun
mv "$SCRATCH/arun/results/archive-indexes/$F3" "$SCRATCH/host-copy"
ln -s "$SCRATCH/host-copy" "$SCRATCH/arun/results/archive-indexes/$F3"
checked fail "a copy that is a link to a host file with the pinned bytes" \
    "archive-pins: index $P3: the copy the run brought back is not a regular file of at most 16 MiB"
arun
rm "$SCRATCH/arun/results/archive-indexes/$F2"
mkfifo "$SCRATCH/arun/results/archive-indexes/$F2"
checked fail "a copy that is a pipe (the check does not wait on it)" \
    "archive-pins: index $P2: the copy the run brought back is not a regular file of at most 16 MiB"
arun
head -c 16777217 /dev/zero > "$SCRATCH/arun/results/archive-indexes/$F1"
checked fail "a copy over 16 MiB" "archive-pins: index $P1: the copy the run brought back is not a regular file of at most 16 MiB"
arun
mv "$SCRATCH/arun/results/archive-indexes.txt" "$SCRATCH/host-record"
ln -s "$SCRATCH/host-record" "$SCRATCH/arun/results/archive-indexes.txt"
checked fail "a record that is a link to a host file" \
    "archive-pins: the record of the indexes (results/archive-indexes.txt) is not a regular file of at most 64 KiB"
arun
for n in $(seq 1 70); do printf 'debian/x%s %s %s D %s f\n' "$n" "$TA" "$S1" "$AK"; done >> "$SCRATCH/arun/results/archive-indexes.txt"
checked fail "a record of more than 64 lines" "archive-pins: the record of the indexes holds more than 64 lines"
arun
mv "$SCRATCH/arun/results/archive-indexes" "$SCRATCH/host-folder"
ln -s "$SCRATCH/host-folder" "$SCRATCH/arun/results/archive-indexes"
checked fail "a folder of copies that is a link to a host folder" \
    "archive-pins: results/archive-indexes is not a folder of the run's own (a link or another kind of file)"
rm -rf "${SCRATCH:?}/host-folder" "${SCRATCH:?}/host-copy" "${SCRATCH:?}/host-record"
arun
mkdir -p "$SCRATCH/glob"
: > "$SCRATCH/glob/A-HOST-FILE"
printf 'WAY-ARCHIVE index %s/glob/* import=%s sha256=%s date=D signer=%s\n' "$SCRATCH" "$TA" "$A1" "$AK" >> "$SCRATCH/arun/serial.txt"
checked fail "a console line whose index name is a glob that matches a host file" \
    "archive-pins: index $SCRATCH/glob/*: the console says "
grep -q 'A-HOST-FILE' "$SCRATCH/run.out" && got=globbed || got="not globbed"
expect "not globbed" "$got" "the host's check of a Debian run: no name from the guest is globbed on the host"
rm -rf "${SCRATCH:?}/glob"
# Review r1, F4: the mark of an unpinned snapshot is seen wherever it is left: the file on the
# results disk, and the record the step writes to the kernel log (in the hand-over's dump).
arun
printf 'snapshot=%s\n' "$TX" > "$SCRATCH/arun/results/.way-archive-unpinned"
checked fail "a run that left the unpinned mark on the results disk alone" \
    "archive-pins: the run left the mark of an unpinned snapshot (results/.way-archive-unpinned)"
arun
printf '14,612,4211000,-;WAY-ARCHIVE unpinned snapshot=%s\n' "$TX" >> "$SCRATCH/arun/serial.txt"
checked fail "a run whose kernel log's dump holds the unpinned record alone" \
    "archive-pins: the run used an unpinned snapshot (snapshot=$TX)"
# Review r2, R2-1: the record is read once, its last line too when it has no newline, and every
# later reading takes that reading.
arun
printf 'other bytes\n' > "$SCRATCH/arun/results/archive-indexes/$F3"
head -c -1 "$SCRATCH/arun/results/archive-indexes.txt" > "$SCRATCH/unterminated"
mv "$SCRATCH/unterminated" "$SCRATCH/arun/results/archive-indexes.txt"
checked fail "a record whose last line has no newline, its copy holding other bytes" \
    "archive-pins: index $P3: the copy the run brought back has sha256 "
arun
head -c -1 "$SCRATCH/arun/results/archive-indexes.txt" > "$SCRATCH/unterminated"
mv "$SCRATCH/unterminated" "$SCRATCH/arun/results/archive-indexes.txt"
checked pass "a record whose last line has no newline, all else as pinned: three indexes" "archive-pins: 3 indexes as pinned"
sh "$HERE/tools/instance/debian/check-run.sh" --record "$SCRATCH/arun/results/archive-indexes.txt" "$SCRATCH/read-record" > "$SCRATCH/run.out" 2>&1 &&
    got="$(wc -l < "$SCRATCH/read-record") lines, $(tail -c 1 "$SCRATCH/read-record" | od -An -c | tr -d ' ')" || got="refused: $(head -n 1 "$SCRATCH/run.out")"
expect '3 lines, \n' "$got" "check-run.sh --record reads an unterminated last line into a line of the one form"
rm -f "$SCRATCH/read-record"
arun
sed -i "2s/ /$(printf '\t')/" "$SCRATCH/arun/results/archive-indexes.txt"
checked fail "a record with a tab in a line" "archive-pins: the record of the indexes holds bytes other than"
arun
sed -i '2s/$/ extra/' "$SCRATCH/arun/results/archive-indexes.txt"
checked fail "a record line of seven fields" "archive-pins: the record's line 2 is not '<archive>/<suite> <import> <sha256> <date> <key> <file>'"
arun
sed -i "2s/ $TA / 2026-11-17 /" "$SCRATCH/arun/results/archive-indexes.txt"
checked fail "a record line whose import is not a time" "archive-pins: the record's line 2 is not"
# Review r2, R2-2: below a folder that is a link nothing is opened, so no host file's digest or
# existence is told; an entry whose file name is not the pinned time's is not opened either.
arun
mkdir -p "$SCRATCH/host-folder"
printf 'a host file\n' > "$SCRATCH/host-folder/$F1"
HOSTSUM=$(sha256sum < "$SCRATCH/host-folder/$F1" | cut -d' ' -f1)
rm -r "${SCRATCH:?}/arun/results/archive-indexes"
ln -s "$SCRATCH/host-folder" "$SCRATCH/arun/results/archive-indexes"
checked fail "a folder of copies that is a link to a host folder holding a file of a copy's name" \
    "archive-pins: results/archive-indexes is not a folder of the run's own"
grep -q -e "$HOSTSUM" -e 'brought back no copy' -e 'the copy the run brought back' "$SCRATCH/run.out" && got="read below the link" || got="nothing below the link"
expect "nothing below the link" "$got" "the host's check of a Debian run: no file below a linked folder is opened, hashed or told of"
rm -rf "${SCRATCH:?}/host-folder"
arun
O1=snapshot.debian.org_archive_debian_${TX}_dists_trixie_InRelease
printf 'other bytes\n' > "$SCRATCH/arun/results/archive-indexes/$O1"
sed -i "s/$F1/$O1/" "$SCRATCH/arun/results/archive-indexes.txt"
checked fail "an index whose file name is another time's" "archive-pins: index $P1: fetched as $O1, not as $F1"
grep -q -F "archive-pins: index $P1: the copy the run brought back" "$SCRATCH/run.out" && got=opened || got="not opened"
expect "not opened" "$got" "the host's check of a Debian run: the copy of an entry whose file name is not the pinned time's is not opened"
# Review r2, R2-4: an index name from the console is data to awk (no escapes, a field ends at a
# space only), and a console that differs from the record never passes.
for name in 'a\nb' "a$(printf '\t')b" 'a\\b'; do
    arun
    printf 'WAY-ARCHIVE index %s import=%s sha256=%s date=D signer=%s\n' "$name" "$TA" "$A1" "$AK" >> "$SCRATCH/arun/serial.txt"
    checked fail "a console line of an index named with a backslash or a tab ($(printf '%s' "$name" | od -An -c | tr -s ' ' | sed 's/^ //'))" \
        "the console says '"
done
# Review r2, R2-6: a pin file whose snapshot time is no date is a fault of its own.
arun
sed -i 's/^snapshot .*/snapshot 20261399T000000Z/' "$SCRATCH/arun-pins"
checked fail "a pin file whose snapshot time is no date" "archive-pins: the pin file's snapshot time 20261399T000000Z is no date"

# The runner calls that check for a Debian run that used the step, and its fault fails the run;
# on the default base (no pins) nothing is checked. The prepared runs carry the console lines and
# the results disk's files of the folders above (the stand-in writes them to the results disk).
cp "$WL/tools/instance/debian/archive-pins" "$SCRATCH/archive-pins-copy"
# archive_case: the run folder above as the prepared run, its pins as the runners' pin file.
archive_case() {
    rm -rf "${SCRATCH:?}/case/results-files"
    mkdir -p "$SCRATCH/case/results-files"
    cp -R "$SCRATCH/arun/results/." "$SCRATCH/case/results-files/"
    cp "$SCRATCH/arun-pins" "$WL/tools/instance/debian/archive-pins"
    instance_case "$SCRATCH/arun/serial.txt" "$SCRATCH/none"
}
CASE_PAYLOAD=$SCRATCH/payload-debian
arun
archive_case
instance pass "a Debian run whose indexes are the pinned ones" WL_INSTANCE_DIST=debian
grep -q -F "archive-pins: 3 indexes as pinned" "$SCRATCH/run.out" && got=checked || got="not checked: $(tail -n 2 "$SCRATCH/run.out" | tr '\n' ' ')"
expect checked "$got" "run-instance has the host check a Debian run's indexes"
arun
printf 'other bytes\n' > "$SCRATCH/arun/results/archive-indexes/$F2"
archive_case
instance fail "a Debian run whose guest names the pinned digests and brought back other bytes" WL_INSTANCE_DIST=debian
grep -q -F "run-instance: the package indexes of this run are not the pinned ones (check-run.sh)" "$SCRATCH/run.out" &&
    grep -q -F "archive-pins: index $P2: the copy the run brought back" "$SCRATCH/run.out" && got=said || got="not said"
expect said "$got" "run-instance says why the indexes failed it, naming the index"
arun
printf 'WAY-ARCHIVE unpinned snapshot=%s: compared with no pin, so this run does not pass\n' "$TX" >> "$SCRATCH/arun/serial.txt"
archive_case
instance fail "a Debian run that used an unpinned snapshot" WL_INSTANCE_DIST=debian
arun
rm "$SCRATCH/arun/results/archive-indexes.txt"
archive_case
instance fail "a Debian run that printed the step's lines and brought back no record" WL_INSTANCE_DIST=debian
# Review r1, F4: a Debian run with the network is checked whether or not it shows the step, and
# the unpinned mark on the results disk is seen though the console says nothing.
arun
rm -r "${SCRATCH:?}/arun/results"
mkdir -p "$SCRATCH/arun/results"
: > "$SCRATCH/arun/serial.txt"
archive_case
instance fail "a Debian run with the network that never ran the step" WL_INSTANCE_DIST=debian WL_INSTANCE_NET=1
grep -q -F "archive-pins: the run brought back no record of its indexes" "$SCRATCH/run.out" && got=said || got="not said"
expect said "$got" "run-instance says why a Debian run with the network and no step fails"
arun
printf 'snapshot=%s\n' "$TX" > "$SCRATCH/arun/results/.way-archive-unpinned"
sed -i '/WAY-ARCHIVE/d' "$SCRATCH/arun/serial.txt"
rm -r "${SCRATCH:?}/arun/results/archive-indexes" "$SCRATCH/arun/results/archive-indexes.txt"
archive_case
instance fail "a Debian run without the network whose only trace is the unpinned mark on the results disk" WL_INSTANCE_DIST=debian
# Review r1, F1: a link the guest made on its results disk: the reader refuses the disk
# (tools/readback.py --strict makes no link), so nothing of it comes back and the run fails with
# the reader's line.
arun
mv "$SCRATCH/arun/results/archive-indexes/$F3" "$SCRATCH/host-copy"
ln -s "$SCRATCH/host-copy" "$SCRATCH/arun/results/archive-indexes/$F3"
archive_case
instance fail "a Debian run whose copy of an index is a link on its results disk to a host file with the pinned bytes" WL_INSTANCE_DIST=debian
grep -q '^run-instance: the results disk was not read back: refused: inode [0-9]* is a link, not a regular file or a folder$' "$SCRATCH/run.out" && got=refused || got="not refused"
expect refused "$got" "run-instance refuses a link the guest left among its copies"
rm -f "$SCRATCH/host-copy"
arun
rm -r "${SCRATCH:?}/arun/results"
mkdir -p "$SCRATCH/arun/results"
: > "$SCRATCH/arun/serial.txt"
archive_case
instance pass "a Debian run that did not use the step: nothing to check" WL_INSTANCE_DIST=debian
grep -q '^archive-pins' "$SCRATCH/run.out" && got=checked || got="not checked"
expect "not checked" "$got" "run-instance checks no indexes for a run that did not use the step"
CASE_PAYLOAD=
cp "$SCRATCH/archive-pins-copy" "$WL/tools/instance/debian/archive-pins"
# The step in its guest mode, played on the host (review r2, R2-3 and R2-5): a copy of
# tools/instance/debian/apt-snapshot.sh in which every absolute path of the instance is moved
# under a folder of this test's own ($WAY_STEP_ROOT), run with stand-ins for what the instance
# has (apt-config, apt-get, sqv, python3 for the keyring tool and the snapshot service, ip, id)
# first on PATH for the step alone. The copy is not run when any other absolute path is left in
# its code, so nothing outside that folder is touched. The stand-ins' apt-get writes, for each
# suite of the step's sources, its InRelease and the Packages of each component, then runs the
# case's hook (apt-get-hook: a stray list, a signal to the step); the service resolves each
# archive's time to the import in imports and names the bytes APT holds.
SR=$SCRATCH/step-root SB=$SCRATCH/step-bin
rm -rf "${SB:?}"
mkdir -p "$SB"
cat > "$SB/id" <<'STANDIN'
#!/bin/sh
echo 0
STANDIN
cat > "$SB/ip" <<'STANDIN'
#!/bin/sh
echo 'default via 10.0.2.2 dev eth0'
STANDIN
cat > "$SB/apt-config" <<'STANDIN'
#!/bin/sh
# dump: $WAY_STEP_ROOT/apt-dump; shell: the places in $WAY_STEP_ROOT/apt-dirs ("<key> <value>"),
# else the usual ones under $WAY_STEP_ROOT.
R=$WAY_STEP_ROOT
case "$1" in
dump) cat "$R/apt-dump" ;;
shell)
    shift
    while [ $# -ge 2 ]; do
        var=$1 key=$2
        shift 2
        value=$(awk -v k="$key" '$1 == k { print $2 }' "$R/apt-dirs" | tail -n 1)
        if [ -z "$value" ]; then
            case "$key" in
            Dir::Etc::sourceparts/d) value=$R/etc/apt/sources.list.d/ ;;
            Dir::Etc::sourcelist/f) value=$R/etc/apt/sources.list ;;
            Dir::State::lists/d) value=$R/var/lib/apt/lists/ ;;
            Dir::Cache/d) value=$R/var/cache/apt/ ;;
            Dir::Cache::archives/d) value=$R/var/cache/apt/archives/ ;;
            Dir::Cache::pkgcache/f) value=$R/var/cache/apt/pkgcache.bin ;;
            Dir::Cache::srcpkgcache/f) value=$R/var/cache/apt/srcpkgcache.bin ;;
            *) echo "apt-config stand-in: no $key" >&2; exit 100 ;;
            esac
        fi
        printf "%s='%s'\n" "$var" "$value"
    done ;;
*) exit 100 ;;
esac
STANDIN
cat > "$SB/apt-get" <<'STANDIN'
#!/bin/sh
R=$WAY_STEP_ROOT
[ "$1" = update ] || exit 100
awk '/^URIs: / { uri = $2 } /^Suites: / { n = split(substr($0, 9), s, " ") } /^Components: / { c = substr($0, 13) }
     /^Signed-By: / { for (i = 1; i <= n; i++) print uri, s[i], c }' "$R/etc/apt/sources.list.d/way-snapshot.sources" |
while read -r uri suite components; do
    prefix=$(printf '%s' "${uri#https://}" | sed 's|/$||' | tr / _)_dists_${suite}_
    printf 'signed index %s\n' "${prefix}InRelease" > "$R/var/lib/apt/lists/${prefix}InRelease"
    for component in $components; do
        printf 'packages\n' > "$R/var/lib/apt/lists/${prefix}${component}_binary-amd64_Packages"
    done
done
[ ! -f "$R/apt-get-hook" ] || STEP_PID=$PPID sh "$R/apt-get-hook"
echo "Reading package lists..."
STANDIN
cat > "$SB/sqv" <<'STANDIN'
#!/bin/sh
# The signer is the one key in the keyring the keyring tool's stand-in wrote.
for argument in "$@"; do
    case "$argument" in --keyring=*) keyring=${argument#--keyring=} ;; --output=*) output=${argument#--output=} ;; esac
    last=$argument
done
[ -f "$last" ] || exit 1
printf 'Date: Tue, 17 Nov 2026 20:11:06 UTC\n' > "$output"
cat "$keyring"
STANDIN
cat > "$SB/python3" <<'STANDIN'
#!/bin/sh
# -I <tool> <key> <keyring> ...: the keyring holds the key. -I -c <code> <address>: the service.
# -I -c <code> <file>: the step's own reading of the lists (--recheck), by the real interpreter.
R=$WAY_STEP_ROOT
[ "$1" = -I ] || exit 100
if [ "$2" != -c ]; then
    printf '%s\n' "$3" > "$4"
    exit 0
fi
if [ "$#" -eq 3 ] || [ -f "${4:-}" ]; then
    exec /usr/bin/python3 "$@"
fi
path=${4#https://snapshot.debian.org}
archive=${path#/archive/}
archive=${archive%%/*}
case "$path" in
/archive/*/*/dists/) echo "302 /archive/$archive/$(awk -v a="$archive" '$1 == a { print $2 }' "$R/imports")/dists/" ;;
/archive/*/dists/*/InRelease)
    suite=${path%/InRelease}
    suite=${suite##*/}
    for file in "$R/var/lib/apt/lists/snapshot.debian.org_archive_${archive}_"*"_dists_${suite}_InRelease"; do
        echo "302 /file/$(sha1sum < "$file" | cut -d' ' -f1)/InRelease"
        break
    done ;;
*) echo "error unknown" ;;
esac
STANDIN
chmod 755 "$SB/id" "$SB/ip" "$SB/apt-config" "$SB/apt-get" "$SB/sqv" "$SB/python3"
# step_copy <step>: the step with the instance's paths under $SR, written out whole (so that
# a path in a quoted string moves too).
step_copy() {
    sed -e "s#/etc/apt#$SR/etc/apt#g" -e "s#/etc/way#$SR/etc/way#g" -e "s#/var/lib/apt#$SR/var/lib/apt#g" -e "s#/var/cache/apt#$SR/var/cache/apt#g" \
        -e "s#/usr/share/keyrings#$SR/usr/share/keyrings#g" -e "s#/usr/lib/apt#$SR/usr/lib/apt#g" -e "s#/proc/cmdline#$SR/proc/cmdline#g" \
        -e "s#/dev/kmsg#$SR/dev/kmsg#g" -e "s#/way/results#$SR/way/results#g" -e "s#/run/way-archive#$SR/run/way-archive#g" \
        -e "s#:-/run}#:-$SR/run}#g" "$1"
}
step_copy "$HERE/tools/instance/debian/apt-snapshot.sh" > "$SCRATCH/step-copy"
left=$(grep -v '^[[:space:]]*#' "$SCRATCH/step-copy" | sed "s#$SR/##g" |
    grep -n -E '(^|[^A-Za-z0-9_.$}])/(etc|var|usr|proc|run|way|tmp|home|root|boot|lib|bin|sbin|srv|opt|mnt|media|data)([/ "]|$)' || true)
[ -z "$left" ] && got="no path outside" || got="paths outside the test's folder: $(printf '%s' "$left" | head -n 3 | tr '\n' ' ')"
expect "no path outside" "$got" "the step played on the host: every instance path of its copy is under the test's folder"
# step_root: the instance as the step finds it: the image's own source and an old list, a
# cache and a downloaded package; the payload disk with the step's copy and its record.
step_root() {
    rm -rf "${SR:?}"
    mkdir -p "$SR/etc/apt/sources.list.d" "$SR/etc/apt/apt.conf.d" "$SR/etc/apt/trusted.gpg.d" "$SR/etc/way" \
        "$SR/var/lib/apt/lists/partial" "$SR/var/lib/apt/lists/auxfiles" "$SR/var/cache/apt/archives/partial" \
        "$SR/usr/share/keyrings" "$SR/proc" "$SR/dev" "$SR/way/results" "$SR/run" "$SR/payload" "$SR/results"
    printf 'Types: deb\nURIs: https://deb.debian.org/debian\nSuites: trixie\nComponents: main\n' > "$SR/etc/apt/sources.list.d/debian.sources"
    : > "$SR/etc/apt/sources.list"
    : > "$SR/var/lib/apt/lists/lock"
    printf 'old\n' > "$SR/var/lib/apt/lists/deb.debian.org_debian_dists_trixie_InRelease"
    : > "$SR/var/cache/apt/pkgcache.bin"
    : > "$SR/var/cache/apt/archives/old_1.0_all.deb"
    : > "$SR/usr/share/keyrings/debian-archive-keyring.pgp"
    echo 'console=ttyS0 way.payload=1' > "$SR/proc/cmdline"
    : > "$SR/dev/kmsg"
    : > "$SR/apt-dump"
    : > "$SR/apt-dirs"
    printf 'debian %s\ndebian-security %s\n' "$TA" "$TS" > "$SR/imports"
    cp "$SCRATCH/step-copy" "$SR/payload/.way-apt-snapshot.sh"
    : > "$SR/payload/.way-apt-keyring.py"
    pin=""
    for name in snapshot.debian.org_archive_debian_${T0}_dists_trixie_ snapshot.debian.org_archive_debian_${T0}_dists_trixie-updates_ \
        snapshot.debian.org_archive_debian-security_${T0}_dists_trixie-security_; do
        sum=$(printf 'signed index %sInRelease\n' "$name" | sha256sum | cut -d' ' -f1)
        case "$name" in
        *debian-security*) pin="${pin}index debian-security/trixie-security $TS $sum
" ;;
        *trixie-updates*) pin="${pin}index debian/trixie-updates $TA $sum
" ;;
        *) pin="${pin}index debian/trixie $TA $sum
" ;;
        esac
    done
    {
        printf 'WL_ARCHIVE_URL="https://snapshot.debian.org/archive/debian"\nWL_ARCHIVE_SNAPSHOT="%s"\n' "$T0"
        printf 'WL_ARCHIVE_SUITES="trixie trixie-updates"\nWL_ARCHIVE_COMPONENTS="main"\nWL_ARCHIVE_KEY="%s"\n' "$AK"
        printf 'WL_ARCHIVE_SECURITY_URL="https://snapshot.debian.org/archive/debian-security"\n'
        printf 'WL_ARCHIVE_SECURITY_SUITES="trixie-security"\nWL_ARCHIVE_SECURITY_KEY="%s"\n' "$SK"
        printf 'WL_ARCHIVE_INDEX_PINS="snapshot %s\n%s"\n' "$T0" "${pin%
}"
    } > "$SR/payload/.way-archive"
}
# stepped [<stdout>] -- [argument...]: the step's copy run in that instance; status and its
# output in $SCRATCH/step.out (its standard output goes to <stdout> when one is named).
stepped() {
    target=$SCRATCH/step.out
    [ "$1" = -- ] || target=$1
    shift
    [ "${1:-}" != -- ] || shift
    status=0
    # The signals the step traps at their default, whatever this suite was started with (a
    # shell cannot trap a signal it was started with ignored, as a job in the background is).
    env --default-signal=HUP,INT,QUIT,PIPE,TERM PATH="$SB:$PATH" WAY_STEP_ROOT="$SR" WAY_RESULTS="$SR/results" \
        sh "$SR/payload/.way-apt-snapshot.sh" "$@" > "$target" 2> "$SCRATCH/step.err" || status=$?
    [ "$target" = "$SCRATCH/step.out" ] || : > "$SCRATCH/step.out"
    cat "$SCRATCH/step.err" >> "$SCRATCH/step.out"
}
# left: what is left to install from (package sources, lists, caches, packages), or "nothing".
left() {
    what=$({
        find "$SR/etc/apt/sources.list.d" -mindepth 1
        grep -l -v -e '^#' -e '^[[:space:]]*$' "$SR/etc/apt/sources.list" 2>/dev/null || true
        find "$SR/var/lib/apt/lists" -mindepth 1 ! -name lock ! -name partial ! -name auxfiles
        find "$SR/var/lib/apt/lists/partial" "$SR/var/lib/apt/lists/auxfiles" -mindepth 1
        find "$SR/var/cache/apt" \( -name '*.bin' -o -name '*.deb' \)
    } 2>/dev/null | sed "s#^$SR/##" | head -n 3 | tr '\n' ' ')
    printf '%s' "${what:-nothing}"
}
# withdrawn_step <name> <status> [<text the output must hold>]: the step ended with that status
# (any but 0 for "fail") and left nothing to install from.
withdrawn_step() {
    got="status $status, left $(left)"
    [ ! -e "$SR/results/archive-list-files" ] || got="$got, list record kept"
    case "$2" in fail) [ "$status" -ne 0 ] && want="status $status, left nothing" || want="a failure, left nothing" ;; *) want="status $2, left nothing" ;; esac
    if [ -n "${3:-}" ] && ! grep -q -F -e "$3" "$SCRATCH/step.out"; then
        got="$got, without '$3': $(grep -m 1 'WAY-ARCHIVE FAILED' "$SCRATCH/step.out" || tail -n 1 "$SCRATCH/step.out")"
    fi
    expect "$want" "$got" "the step played on the host: $1"
}
# recheck_root: the instance after a pinned run, as --recheck finds it: each pinned index's list,
# its signed text naming its component's list by SHA-256, the pins of those indexes, the step's
# record of the archives; a stand-in apt-helper that reads a list kept compressed.
recheck_root() {
    step_root
    rm -f "$SR/var/lib/apt/lists/deb.debian.org_debian_dists_trixie_InRelease"
    mkdir -p "$SR/usr/lib/apt"
    printf '#!/bin/sh\n[ "$1" = cat-file ] && exec gzip -dc "$2"\nexit 1\n' > "$SR/usr/lib/apt/apt-helper"
    chmod 755 "$SR/usr/lib/apt/apt-helper"
    pin=""
    for name in snapshot.debian.org_archive_debian_${T0}_dists_trixie_ snapshot.debian.org_archive_debian_${T0}_dists_trixie-updates_ \
        snapshot.debian.org_archive_debian-security_${T0}_dists_trixie-security_; do
        if [ "${1:-}" = empty ] && [ "$name" = "$RT" ]; then
            : > "$SR/var/lib/apt/lists/${name}main_binary-amd64_Packages"
        else
            printf 'packages of %s\n' "$name" > "$SR/var/lib/apt/lists/${name}main_binary-amd64_Packages"
        fi
        listed=$(sha256sum < "$SR/var/lib/apt/lists/${name}main_binary-amd64_Packages" | cut -d' ' -f1)
        printf -- '-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nOrigin: Debian\nSHA256:\n %s 99 main/binary-amd64/Packages\n %s 99 main/binary-amd64/Packages.gz\n-----BEGIN PGP SIGNATURE-----\nsignature\n' \
            "$listed" "$(printf '%064d' 0)" > "$SR/var/lib/apt/lists/${name}InRelease"
        sum=$(sha256sum < "$SR/var/lib/apt/lists/${name}InRelease" | cut -d' ' -f1)
        case "$name" in
        *debian-security*) pin="${pin}index debian-security/trixie-security $TS $sum
" ;;
        *trixie-updates*) pin="${pin}index debian/trixie-updates $TA $sum
" ;;
        *) pin="${pin}index debian/trixie $TA $sum
" ;;
        esac
    done
    {
        printf 'WL_ARCHIVE_URL="https://snapshot.debian.org/archive/debian"\nWL_ARCHIVE_SNAPSHOT="%s"\n' "$T0"
        printf 'WL_ARCHIVE_SUITES="trixie trixie-updates"\nWL_ARCHIVE_COMPONENTS="main"\nWL_ARCHIVE_KEY="%s"\n' "$AK"
        printf 'WL_ARCHIVE_SECURITY_URL="https://snapshot.debian.org/archive/debian-security"\n'
        printf 'WL_ARCHIVE_SECURITY_SUITES="trixie-security"\nWL_ARCHIVE_SECURITY_KEY="%s"\n' "$SK"
        printf 'WL_ARCHIVE_INDEX_PINS="snapshot %s\n%s"\n' "$T0" "${pin%
}"
    } > "$SR/payload/.way-archive"
    find "$SR/var/lib/apt/lists" -mindepth 1 -maxdepth 1 -type f ! -name lock -printf '%f\n' |
        LC_ALL=C sort > "$SR/results/archive-list-files"
}
RT=snapshot.debian.org_archive_debian_${T0}_dists_trixie_
RU=snapshot.debian.org_archive_debian_${T0}_dists_trixie-updates_
recheck_root
stepped -- --recheck boot-purge
got="status $status"
grep -q -E "^WAY-ARCHIVE recheck boot-purge: 3 indexes as pinned, 3 lists as they name them: debian/trixie=[0-9a-f]{64} debian/trixie-updates=[0-9a-f]{64} debian-security/trixie-security=[0-9a-f]{64}\$" "$SCRATCH/step.out" ||
    got="$got, no recheck line: $(head -n 2 "$SCRATCH/step.out" | tr '\n' ' ')"
[ ! -e "$SR/var/cache/apt/pkgcache.bin" ] || got="$got, the cache kept"
[ -f "$SR/etc/apt/sources.list.d/debian.sources" ] || got="$got, the sources changed"
expect "status 0" "$got" "the step's recheck: the proven lists pass, each index named with its digest, the caches dropped, nothing withdrawn"
recheck_root
gzip -n < "$SR/var/lib/apt/lists/${RT}main_binary-amd64_Packages" > "$SR/var/lib/apt/lists/${RT}main_binary-amd64_Packages.gz"
rm "$SR/var/lib/apt/lists/${RT}main_binary-amd64_Packages"
find "$SR/var/lib/apt/lists" -mindepth 1 -maxdepth 1 -type f ! -name lock -printf '%f\n' |
    LC_ALL=C sort > "$SR/results/archive-list-files"
stepped -- --recheck sync
expect "status 0" "status $status$(grep -m 1 'FAILED' "$SCRATCH/step.out" | sed 's/^/, /')" \
    "the step's recheck: a list kept compressed passes by its text's digest"
recheck_root empty
printf 'not a compressed package list\n' > "$SR/var/lib/apt/lists/${RT}main_binary-amd64_Packages.gz"
rm "$SR/var/lib/apt/lists/${RT}main_binary-amd64_Packages"
find "$SR/var/lib/apt/lists" -mindepth 1 -maxdepth 1 -type f ! -name lock -printf '%f\n' |
    LC_ALL=C sort > "$SR/results/archive-list-files"
stepped -- --recheck sync
withdrawn_step "a failed list helper cannot pass even for an empty pinned list, and names the file" 1 \
    "list ${RT}main_binary-amd64_Packages.gz: apt-helper could not read it"
recheck_root
rm "$SR/var/lib/apt/lists/${RT}main_binary-amd64_Packages"
stepped -- --recheck sync
withdrawn_step "a list removed since the proof fails and names the file" 1 \
    "list ${RT}main_binary-amd64_Packages: missing since the proof"
recheck_root
cp "$SR/var/lib/apt/lists/${RU}InRelease" "$SR/var/lib/apt/lists/${RT}InRelease"
stepped -- --recheck boot-purge
withdrawn_step "a recheck after a pinned index was replaced by another validly formed one fails, and withdraws" 1 \
    "WAY-ARCHIVE FAILED index debian/trixie: the list in use has sha256 "
grep -q -F ', the pin of debian/trixie-updates, not its pin ' "$SCRATCH/step.out" && got=named || got="not named"
expect named "$got" "the step's recheck: the replaced index names whose pin its digest is"
recheck_root
rm "$SR/var/lib/apt/lists/${RT}InRelease"
stepped -- --recheck seal
withdrawn_step "a recheck after a pinned index is gone fails (nothing is fetched again)" 1 \
    "WAY-ARCHIVE FAILED index debian/trixie: its list ${RT}InRelease is gone"
recheck_root
printf 'other packages\n' > "$SR/var/lib/apt/lists/${RT}main_binary-amd64_Packages"
stepped -- --recheck apt-get-install
withdrawn_step "a recheck after a component's list changed under its pinned index fails" 1 \
    "list ${RT}main_binary-amd64_Packages: not the file main/binary-amd64/Packages that the pinned index debian/trixie names"
recheck_root
printf 'x\n' > "$SR/var/lib/apt/lists/${RT}contrib_binary-amd64_Packages"
stepped -- --recheck apt-get-install
withdrawn_step "a recheck with a list of a component the sources do not ask for fails" 1 "belongs to no component"
recheck_root
stepped -- --recheck
withdrawn_step "a recheck without its step's name is a usage fault" 1 "usage: .way-apt-snapshot.sh --recheck <step>"
step_root
stepped --
got="status $status, $(grep -c '^WAY-ARCHIVE index ' "$SCRATCH/step.out" || true) indexes"
grep -q "^WAY-ARCHIVE snapshot=$T0\$" "$SCRATCH/step.out" || got="$got, no snapshot line: $(grep -m 1 'FAILED' "$SCRATCH/step.out")"
[ -f "$SR/etc/apt/sources.list.d/way-snapshot.sources" ] && [ ! -f "$SR/etc/apt/sources.list.d/debian.sources" ] || got="$got, sources: $(left)"
expect "status 0, 3 indexes" "$got" "the step played on the host: the pinned indexes pass, its sources the only ones and kept"
step_root
sed -i 's|^WL_ARCHIVE_URL=.*|WL_ARCHIVE_URL="http://snapshot.debian.org/archive/debian"|' "$SR/payload/.way-archive"
stepped --
withdrawn_step "a fault before any source is written withdraws the image's own" 1 "is not https"
# R2-3 (1): no write the handler makes can keep it from withdrawing.
step_root
stepped /dev/full --
withdrawn_step "a full standard output (every write fails) still withdraws" fail
# R2-3 (2): the command of --unpinned runs as its own program, so no builtin reaches the handler.
step_root
stepped -- --unpinned "$TX" sh -c '[ -f "$WAY_STEP_ROOT/etc/apt/sources.list.d/way-snapshot.sources" ]'
withdrawn_step "--unpinned runs its command under the sources, then withdraws" 0 "WAY-ARCHIVE unpinned snapshot=$TX"
for command in "exec true" "trap - EXIT" "eval completed=pinned"; do
    step_root
    # shellcheck disable=SC2086  # the words of the command
    stepped -- --unpinned "$TX" $command
    withdrawn_step "--unpinned given the shell builtin '$command' still withdraws" fail
done
# R2-3 (3): a usage fault of --unpinned is an exit of the step like any other.
step_root
stepped -- --unpinned not-a-time true
withdrawn_step "--unpinned with a bad time withdraws" 1 "usage: .way-apt-snapshot.sh --unpinned"
step_root
stepped -- --unpinned "$TX"
withdrawn_step "--unpinned with no command withdraws" 1 "usage: .way-apt-snapshot.sh --unpinned"
# R2-3 (4): a signal in the middle of the update (sent from apt-get's hook) withdraws.
for signal in HUP:129 INT:130 QUIT:131 PIPE:141 TERM:143; do
    step_root
    printf 'kill -%s "$STEP_PID"\n' "${signal%:*}" > "$SR/apt-get-hook"
    stepped --
    withdrawn_step "SIG${signal%:*} during the update withdraws" "${signal#*:}"
done
# R2-5: the places APT uses, and its switches for unsigned or weak archives.
for setting in 'Acquire::AllowInsecureRepositories "enable";' 'APT::Get::AllowUnauthenticated "0x1";' \
    'APT::Authentication::TrustCDROM "true";' 'Acquire::AllowWeakRepositories "with";' \
    'Acquire::AllowDowngradeToInsecureRepositories "1";' 'Acquire::https::snapshot.debian.org::AllowInsecureRepositories "yes";'; do
    step_root
    printf '%s\n' "$setting" > "$SR/apt-dump"
    stepped --
    withdrawn_step "APT's setting $setting is refused" 1 "an APT setting accepts unsigned or weakly signed archives"
done
for setting in 'Acquire::AllowInsecureRepositories "false";' 'APT::Get::AllowUnauthenticated "0";' 'Acquire::AllowWeakRepositories "Disable";'; do
    step_root
    printf 'APT::Architecture "amd64";\n%s\n' "$setting" > "$SR/apt-dump"
    stepped --
    grep -q "^WAY-ARCHIVE snapshot=$T0\$" "$SCRATCH/step.out" && got="status $status" || got="status $status: $(grep -m 1 FAILED "$SCRATCH/step.out")"
    expect "status 0" "$got" "the step played on the host: APT's setting $setting (plainly false) passes"
done
for place in "Dir::State::lists/d $SR/var/lib/apt/other-lists/" "Dir::Cache::archives/d $SR/var/cache/other/" \
    "Dir::Cache/d $SR/var/cache/other/" "Dir::Cache::pkgcache/f $SR/var/cache/other.bin"; do
    step_root
    printf '%s\n' "$place" > "$SR/apt-dirs"
    stepped --
    withdrawn_step "APT configured to keep its lists or caches elsewhere (${place% *}) is refused" 1 "APT keeps its lists in"
done
step_root
mkdir -p "$SR/etc/apt/other.d"
printf 'Types: deb\nURIs: https://example.invalid/debian\n' > "$SR/etc/apt/other.d/other.sources"
printf 'Dir::Etc::sourceparts/d %s/etc/apt/other.d/\n' "$SR" > "$SR/apt-dirs"
stepped --
[ ! -e "$SR/etc/apt/other.d/other.sources" ] && gone=withdrawn || gone="left in other.d"
withdrawn_step "APT configured to read its sources elsewhere is refused" 1 "APT reads its sources from"
expect withdrawn "$gone" "the step played on the host: the sources of the place APT was configured to read are withdrawn too"
# R2-5: every list a regular file of a pinned suite's component; no Release file.
LP=snapshot.debian.org_archive_debian_${T0}_dists_trixie_
for stray in "${LP}non-free_binary-amd64_Packages:belongs to no component (main)" "${LP}Release:a Release file, not a signed index" \
    "${LP}main_dir/:not a regular file" "${LP}main_link@:not a regular file"; do
    step_root
    name=${stray%%:*}
    case "$name" in
    */) printf 'mkdir "$WAY_STEP_ROOT/var/lib/apt/lists/%s"\n' "${name%/}" > "$SR/apt-get-hook" ;;
    *@) printf 'ln -s "$WAY_STEP_ROOT/apt-dump" "$WAY_STEP_ROOT/var/lib/apt/lists/%s"\n' "${name%@}" > "$SR/apt-get-hook" ;;
    *) printf 'printf "stray\\n" > "$WAY_STEP_ROOT/var/lib/apt/lists/%s"\n' "$name" > "$SR/apt-get-hook" ;;
    esac
    stepped --
    withdrawn_step "a stray list after the update (${name#"$LP"}) is refused" 1 "${stray#*:}"
done
rm -rf "${SR:?}" "${SB:?}" "$SCRATCH/step-copy" "$SCRATCH/step.out" "$SCRATCH/step.err"

# The pin update refuses, before it boots anything, a time the service may still answer
# otherwise, and what is not a time or a package name; it leaves the pin file alone.
# updated <name> <text the refusal must hold> <argument...>
updated() {
    name=$1 text=$2
    shift 2
    status=0
    sh "$WL/tools/instance/debian/pin-update.sh" "$@" > "$SCRATCH/run.out" 2>&1 || status=$?
    got="status $status"
    grep -q -F -e "$text" "$SCRATCH/run.out" || got="$got, without '$text': $(head -n 1 "$SCRATCH/run.out")"
    cmp -s "$WL/tools/instance/debian/archive-pins" "$SCRATCH/archive-pins-copy" || got="$got, and the pin file changed"
    expect "status 2" "$got" "pin-update.sh refuses $name"
}
updated "a time of today" "is less than two days old" "$(date -u +%Y%m%dT%H%M%SZ)"
updated "a time of yesterday" "is less than two days old" "$(date -u -d '-1 day' +%Y%m%dT%H%M%SZ)"
updated "a time not of the service's form" "usage: pin-update.sh" 2026-11-01
updated "a time that is no date" "usage: pin-update.sh" 20261399T000000Z
updated "a package name with a space or a sign" "is not a package name" 20261101T000000Z 'hello;x'
updated "a package name beginning with - (an option to apt-get)" "is not a package name" "$(date -u +%Y%m%dT%H%M%SZ)" -x
# The pin update's reading of what its instance brought back (review r2, R2-1 and R2-2), on runs
# played by the stand-in: the instance as tools/instance/debian/pin-update/run.sh leaves it, the
# current pins having held and the new time's three indexes fetched.
TN=20261101T000000Z
# pinrun: that run in $SCRATCH/case (results-files/ and the console).
pinrun() {
    rm -rf "${SCRATCH:?}/case/results-files"
    mkdir -p "$SCRATCH/case/results-files/new/archive-indexes"
    PR=$SCRATCH/case/results-files
    printf 'WAY-ARCHIVE snapshot=%s\nWAY-PINUPDATE old set=1\nWAY-PINUPDATE new set=1\nWAY-PINUPDATE done\n' "$T0" > "$PR/output.log"
    printf 'hello 2.10-3\n' > "$PR/old-versions.txt"
    printf 'hello 2.10-5\n' > "$PR/new-versions.txt"
    : > "$PR/new/archive-indexes.txt"
    while read -r index archive suite import key; do
        file=snapshot.debian.org_archive_${archive}_${TN}_dists_${suite}_InRelease
        printf 'new text of %s\n' "$index" > "$PR/new/archive-indexes/$file"
        printf '%s %s %s Sun,_01_Nov_2026 %s %s\n' "$index" "$import" "$(sha256sum < "$PR/new/archive-indexes/$file" | cut -d' ' -f1)" \
            "$key" "$file" >> "$PR/new/archive-indexes.txt"
    done <<PINRUN
$P1 debian trixie 20261031T211000Z $AK
$P2 debian trixie-updates 20261031T211000Z $AK
$P3 debian-security trixie-security 20261031T221500Z $SK
PINRUN
    instance_case "$SCRATCH/none" "$SCRATCH/none"
}
# pin_updated <want: wrote|refused> <name> <text the output must hold> [<text it must not hold>]
pin_updated() {
    rm -f "$SCRATCH/proposal"
    status=0
    env PATH="$SCRATCH/bin:$PATH" WL_TOOLS_CASE="$SCRATCH/case" WL_KERNEL_OUT="$KERNEL" WL_VM_SECONDS=20 \
        WL_INSTANCE_BASE=$NAME-base WL_INSTANCE_RESULTS_SIZE=8M WL_PIN_OUT="$SCRATCH/proposal" \
        sh "$WL/tools/instance/debian/pin-update.sh" "$TN" > "$SCRATCH/run.out" 2>&1 || status=$?
    case "$status" in 0) got=wrote ;; 1) got=refused ;; *) got="exit status $status" ;; esac
    grep -q -F -e "$3" "$SCRATCH/run.out" || got="$got, without '$3': $(grep '^pin-update: ' "$SCRATCH/run.out" | tail -n 1)"
    if [ -n "${4:-}" ] && grep -q -F -e "$4" "$SCRATCH/run.out"; then got="$got, with '$4'"; fi
    cmp -s "$WL/tools/instance/debian/archive-pins" "$SCRATCH/archive-pins-copy" || got="$got, and the pin file changed"
    pinned_run=$(sed -n 's/^pin-update: run //p' "$SCRATCH/run.out")
    case "$pinned_run" in "$WL"/local/*) rm -rf "${pinned_run:?}" ;; esac
    expect "$1" "$got" "pin-update.sh, on a run played here: $2"
}
pinrun
pin_updated wrote "its instance's record and copies as they should be" "pin-update: wrote $SCRATCH/proposal"
got=$(grep -c '^index ' "$SCRATCH/proposal" 2>&1 || true)
grep -q "^snapshot $TN\$" "$SCRATCH/proposal" 2>/dev/null && got="snapshot and $got indexes" || got="no snapshot line ($got)"
expect "snapshot and 3 indexes" "$got" "pin-update.sh, on a run played here: the proposal pins the new time and its three indexes"
pinrun
printf 'other bytes\n' > "$PR/new/archive-indexes/snapshot.debian.org_archive_debian-security_${TN}_dists_trixie-security_InRelease"
head -c -1 "$PR/new/archive-indexes.txt" > "$SCRATCH/unterminated"
mv "$SCRATCH/unterminated" "$PR/new/archive-indexes.txt"
pin_updated refused "a new record whose last line has no newline, its copy holding other bytes" \
    "pin-update: the copy of the new index $P3 has sha256 "
pinrun
mkdir -p "$SCRATCH/host-folder"
printf 'hello 1\n' > "$SCRATCH/host-folder/new-versions.txt"
rm -r "${PR:?}/new"
ln -s "$SCRATCH/host-folder" "$PR/new"
pin_updated refused "a results folder new/ that is a link to a host folder" \
    "pin-update: results/new is not a folder of the run's own" "archive-indexes.txt is not a regular file"
rm -rf "${SCRATCH:?}/host-folder" "${SCRATCH:?}/case/results-files" "$SCRATCH/proposal"
PIN_SCRATCH=$(env WL="$WL" WL_INSTANCE_DIST=debian sh -c '. "$WL/tools/instance/base.sh"; printf "%s" "$INSTANCE_SCRATCH"')
case "$PIN_SCRATCH" in "$WL"/local/*) rm -rf "${PIN_SCRATCH:?}"/pin-update-* ;; esac
rm -rf "${SCRATCH:?}/case/results-files" "${SCRATCH:?}/arun"
rm -f "$SCRATCH/arun-pins" "$SCRATCH/archive-pins-copy" "$SCRATCH/pins" "$SCRATCH/pins-reversed" "$SCRATCH/record" \
    "$SCRATCH/changed" "$SCRATCH/bad-line"

# The keyring tool of that step (review F6): two armoured blocks are both read, and a key packet
# with no body, or one cut short, is refused with a reason, not a crash.
python3 -I - "$SCRATCH" <<'EOF'
import base64, hashlib, sys
d = sys.argv[1]
body = bytes([4, 0, 0, 0, 1, 22, 9]) + b'+\x06\x01\x04\x01\xdaG\x0f\x01' + b'\x01\x07\x40' + bytes(32)
armour = lambda b: b'-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n' + base64.encodebytes(b) + b'-----END PGP PUBLIC KEY BLOCK-----\n'
open(d + '/two.asc', 'wb').write(armour(bytes([0xc6, len(body)]) + body + bytes([0xcd, 4]) + b'test') + armour(bytes([0xcd, 1]) + b'x'))
open(d + '/empty.gpg', 'wb').write(bytes([0xc6, 0]))
open(d + '/short.gpg', 'wb').write(bytes([0xc6, 40]) + body[:10])
open(d + '/cut.gpg', 'wb').write(bytes([0xc6, 0xc0]))
open(d + '/two.fpr', 'w').write(hashlib.sha1(b'\x99' + len(body).to_bytes(2, 'big') + body).hexdigest().upper())
EOF
got=$(python3 -I "$HERE/tools/instance/debian/keyring.py" --list "$SCRATCH/two.asc" 2>&1 | awk '{ print $2, $3 }')
expect "$(cat "$SCRATCH/two.fpr") test" "$got" "keyring.py reads a keyring of two armoured blocks"
for kind in empty short cut; do
    status=0
    python3 -I "$HERE/tools/instance/debian/keyring.py" --list "$SCRATCH/$kind.gpg" > "$SCRATCH/run.out" 2>&1 || status=$?
    got="status $status"
    grep -q -e 'no body' -e 'truncated' "$SCRATCH/run.out" && ! grep -q Traceback "$SCRATCH/run.out" || got="$got: $(tail -n 1 "$SCRATCH/run.out")"
    expect "status 0" "$got" "keyring.py names the fault of a $kind key packet and goes on"
done
rm -f "$SCRATCH/two.asc" "$SCRATCH/empty.gpg" "$SCRATCH/short.gpg" "$SCRATCH/cut.gpg" "$SCRATCH/two.fpr"

# The other way to end: the normal shutdown, judged. Asked for, or implied by keeping the disk.
shutdown_case "$SCRATCH/none" "$SCRATCH/none" "$SCRATCH/none"
instance pass "a judged shutdown" WL_INSTANCE_SHUTDOWN=judged
if grep -q 'way.shutdown=judged' "$SCRATCH/case/arguments"; then got=told; else got="not told"; fi
expect told "$got" "run-instance tells the instance that its shutdown is judged"
while read -r name line; do
    printf '%s\n' "$line" > "$SCRATCH/lines"
    shutdown_case "$SCRATCH/none" "$SCRATCH/none" "$SCRATCH/lines"
    instance fail "splat during a judged shutdown, in the middle of a console line: $name" WL_INSTANCE_SHUTDOWN=judged
done < "$SCRATCH/splats"
texts "$SCRATCH/healthy" > "$SCRATCH/lines"
shutdown_case "$SCRATCH/none" "$SCRATCH/lines" "$SCRATCH/none"
instance pass "what the kernel prints in a healthy run whose shutdown is judged" WL_INSTANCE_SHUTDOWN=judged
shutdown_case "$SCRATCH/none" "$SCRATCH/none" "$SCRATCH/lines"
instance fail "kernel lines during a judged shutdown: of priority 0 to 4, whatever they say" WL_INSTANCE_SHUTDOWN=judged
shutdown_case "$SCRATCH/none" "$SCRATCH/none" "$SCRATCH/none"
instance_change grep -v "$PROOF"
instance fail "a judged shutdown whose console did not show the hand-over's own record" WL_INSTANCE_SHUTDOWN=judged
instance_case "$SCRATCH/none" "$SCRATCH/none"
instance fail "an instance that was ended by the hand-over when its shutdown was to be judged" WL_INSTANCE_SHUTDOWN=judged
shutdown_case "$SCRATCH/none" "$SCRATCH/none" "$SCRATCH/none"
instance fail "a judged shutdown when the hand-over was to end the machine"
shutdown_case "$SCRATCH/none" "$SCRATCH/none" "$SCRATCH/none"
instance pass "a disk that is kept is shut down in the normal way" WL_INSTANCE_COMMIT=$NAME-kept
if grep -q 'way.shutdown=judged' "$SCRATCH/case/arguments"; then got=told; else got="not told"; fi
expect told "$got" "run-instance has a kept disk shut down in the normal way"
rm -f "$DEBIAN_DISKS/$NAME-kept.qcow2"

# The target drive (WL_INSTANCE_TARGET): attached empty under a stable serial, kept after a passing
# run under the caller's name, deleted after a failing one, and refused with WL_INSTANCE_COMMIT.
KEPT=$DEBIAN_DISKS/$NAME-target.target.qcow2
rm -f "$KEPT" "$SCRATCH/case/target-pattern"
shutdown_case "$SCRATCH/none" "$SCRATCH/none" "$SCRATCH/none"
printf '5a\n' > "$SCRATCH/case/target-pattern"
instance pass "a run with a target drive" WL_INSTANCE_TARGET=$NAME-target WL_INSTANCE_TARGET_SIZE=16M
got=$(grep -o 'file=[^ ]*/target.qcow2,if=none,id=way-target,format=qcow2,cache=writeback,discard=unmap -device virtio-blk-pci,drive=way-target,serial=way-target,bus=pcie.0,addr=0x18' \
    "$SCRATCH/case/arguments" | wc -l)
expect 1 "$got" "run-instance attaches the target drive once, under the serial way-target"
if grep -q 'way.shutdown=judged' "$SCRATCH/case/arguments"; then got=told; else got="not told"; fi
expect told "$got" "run-instance has a run with a target drive shut down in the normal way"
got=missing
if [ -f "$KEPT" ]; then
    got="$(qemu-img info "$KEPT" | sed -n 's/^virtual size: .*(\([0-9]*\) bytes)$/\1/p')"
    qemu-io -f qcow2 -c 'read -P 0x5a 0 64k' "$KEPT" > /dev/null 2>&1 || got="$got without the guest's bytes"
    qemu-io -f qcow2 -c 'read -P 0 64k 64k' "$KEPT" > /dev/null 2>&1 || got="$got with more than the guest wrote"
fi
expect 16777216 "$got" "run-instance keeps the target drive of a passing run, of its size, with what the guest wrote"
refused "$SCRATCH/payload" "a target drive under a name that is kept already" "kept under the name $NAME-target already" \
    WL_INSTANCE_TARGET=$NAME-target
rm -f "$KEPT"
shutdown_case "$SCRATCH/none" "$SCRATCH/none" "$SCRATCH/none"
instance_change grep -v "$PROOF"
instance fail "a failing run with a target drive" WL_INSTANCE_TARGET=$NAME-target WL_INSTANCE_TARGET_SIZE=16M
got=kept
[ -e "$KEPT" ] || got=deleted
ls -d "$DEBIAN_DISKS/run-"* > /dev/null 2>&1 && got="$got, and a run's disks are left"
expect deleted "$got" "run-instance deletes the target drive of a failing run"
grep -q 'the target drive of a run that did not pass is deleted' "$SCRATCH/run.out" && got=said || got="not said"
expect said "$got" "run-instance says that it deleted the target drive"
rm -f "$SCRATCH/case/target-pattern"
refused "$SCRATCH/payload" "a target drive and a kept disk together" "are not given together" \
    WL_INSTANCE_TARGET=$NAME-target WL_INSTANCE_COMMIT=$NAME-kept
refused "$SCRATCH/payload" "a target drive's name that is a path" "is not a plain name" WL_INSTANCE_TARGET=../$NAME
refused "$SCRATCH/payload" "a target drive's name that begins with a dot" "is not a plain name" WL_INSTANCE_TARGET=.$NAME
refused "$SCRATCH/payload" "a target drive's size that is no size" "a whole number of M or G" \
    WL_INSTANCE_TARGET=$NAME-target WL_INSTANCE_TARGET_SIZE=12T
refused "$SCRATCH/payload" "a target drive's size without a target drive" "without WL_INSTANCE_TARGET" \
    WL_INSTANCE_TARGET_SIZE=16M
# The name to keep the drive under taken during a passing run, by a file, a folder or a link to a
# folder: the run fails, the drive is not put in or over what appeared, and nothing of it is left.
for kind in file folder link; do
    rm -rf "$KEPT" "$KEPT.real"
    shutdown_case "$SCRATCH/none" "$SCRATCH/none" "$SCRATCH/none"
    printf '%s %s\n' "$kind" "$KEPT" > "$SCRATCH/case/target-appear"
    instance fail "a passing run whose target drive's name a $kind took during the run" \
        WL_INSTANCE_TARGET=$NAME-target WL_INSTANCE_TARGET_SIZE=16M
    case $kind in
    file) [ -f "$KEPT" ] && [ ! -L "$KEPT" ] && [ "$(cat "$KEPT")" = 'not the drive' ] && got=untouched || got=changed ;;
    folder) [ -d "$KEPT" ] && [ ! -L "$KEPT" ] && [ -z "$(ls -A "$KEPT")" ] && got=untouched || got=changed ;;
    link) [ -L "$KEPT" ] && [ -z "$(ls -A "$KEPT.real")" ] && got=untouched || got=changed ;;
    esac
    ls -d "$DEBIAN_DISKS/run-"* > /dev/null 2>&1 && got="$got, and a run's disks are left"
    grep -q "the target drive could not be kept: $KEPT is not this run's drive" "$SCRATCH/run.out" || got="$got, not said"
    expect untouched "$got" "run-instance leaves a $kind that took the target drive's name as it was, and keeps nothing"
done
rm -rf "$KEPT" "$KEPT.real"
rm -f "$SCRATCH/case/target-appear"
# A run folder that exists already, or is a link, when a run with a target drive starts: refused
# before anything is made or removed in it. The stand-in date fixes the run's stamp; the run's
# process id is the one of the shell that makes the folder and then becomes the runner.
mkdir -p "$SCRATCH/bin-date"
printf '#!/bin/sh\ncase "$*" in +%%Y%%m%%d-%%H%%M%%S) echo 20000101-000000 ;; *) exec /usr/bin/date "$@" ;; esac\n' \
    > "$SCRATCH/bin-date/date"
chmod 755 "$SCRATCH/bin-date/date"
for kind in folder link; do
    rm -f "$SCRATCH/case/arguments" "$KEPT"
    status=0
    env PATH="$SCRATCH/bin-date:$SCRATCH/bin:$PATH" WL_TOOLS_CASE="$SCRATCH/case" WL_KERNEL_OUT="$KERNEL" \
        WL_VM_SECONDS=20 WL_INSTANCE_BASE=$NAME-base WL_INSTANCE_RESULTS_SIZE=8M \
        WL_INSTANCE_TARGET=$NAME-target WL_INSTANCE_TARGET_SIZE=16M \
        sh -c 'folder=$1/run-20000101-000000-$$
            case $2 in
            folder) mkdir "$folder" && : > "$folder/theirs" ;;
            link) mkdir "$folder.real" && : > "$folder.real/theirs" && ln -s "$folder.real" "$folder" ;;
            esac
            printf "%s\n" "$folder" > "$3/run-folder"
            exec sh "$4" "$5"' run-folder "$DEBIAN_DISKS" "$kind" "$SCRATCH" \
        "$WL/tools/instance/run-instance.sh" "$SCRATCH/payload" > "$SCRATCH/run.out" 2>&1 || status=$?
    folder=$(cat "$SCRATCH/run-folder")
    got=refused
    [ "$status" -eq 2 ] || got="exit status $status"
    [ ! -f "$SCRATCH/case/arguments" ] || got="$got, after a guest was started"
    grep -q "the run folder $folder exists already" "$SCRATCH/run.out" || got="$got, without saying so: $(tail -n 1 "$SCRATCH/run.out")"
    case $kind in
    folder) [ -d "$folder" ] && [ ! -L "$folder" ] && [ "$(ls -A "$folder")" = theirs ] || got="$got, the folder changed" ;;
    link) [ -L "$folder" ] && [ "$(ls -A "$folder.real")" = theirs ] || got="$got, the link or its folder changed" ;;
    esac
    expect refused "$got" "run-instance refuses a run with a target drive whose run folder is a $kind that was there before"
    rm -f "$folder.real/theirs" "$folder/theirs"
    [ ! -L "$folder" ] || rm -f "$folder"
    rmdir "$folder" "$folder.real" 2>/dev/null || true
done
# Any run's own folder of logs and sockets (the scratch folder's run-<stamp>-<pid>) is made new and
# private: an entry there already, a folder or a link, is refused before a guest starts and left
# as it was; a run under an inherited umask of 000 leaves its folder and its logs to this user.
for kind in folder link; do
    rm -f "$SCRATCH/case/arguments"
    status=0
    env PATH="$SCRATCH/bin-date:$SCRATCH/bin:$PATH" WL_TOOLS_CASE="$SCRATCH/case" WL_KERNEL_OUT="$KERNEL" \
        WL_VM_SECONDS=20 WL_INSTANCE_BASE=$NAME-base WL_INSTANCE_RESULTS_SIZE=8M \
        sh -c 'folder=$1/run-20000101-000000-$$
            mkdir -p "$1"
            case $2 in
            folder) mkdir "$folder" && : > "$folder/theirs" ;;
            link) mkdir "$folder.real" && : > "$folder.real/theirs" && ln -s "$folder.real" "$folder" ;;
            esac
            printf "%s\n" "$folder" > "$3/run-folder"
            exec sh "$4" "$5"' run-folder "$WL/local/tmp/way-instance-debian" "$kind" "$SCRATCH" \
        "$WL/tools/instance/run-instance.sh" "${CASE_PAYLOAD:-$SCRATCH/payload}" > "$SCRATCH/run.out" 2>&1 || status=$?
    folder=$(cat "$SCRATCH/run-folder")
    got=refused
    [ "$status" -eq 2 ] || got="exit status $status"
    [ ! -f "$SCRATCH/case/arguments" ] || got="$got, after a guest was started"
    grep -q "the run folder $folder exists already: a run makes its own" "$SCRATCH/run.out" ||
        got="$got, without saying so: $(tail -n 1 "$SCRATCH/run.out")"
    case $kind in
    folder) [ -d "$folder" ] && [ ! -L "$folder" ] && [ "$(ls -A "$folder")" = theirs ] || got="$got, the folder changed" ;;
    link) [ -L "$folder" ] && [ "$(ls -A "$folder.real")" = theirs ] || got="$got, the link or its folder changed" ;;
    esac
    expect refused "$got" "run-instance refuses a run whose own run folder is a $kind that was there before"
    rm -f "$folder.real/theirs" "$folder/theirs"
    [ ! -L "$folder" ] || rm -f "$folder"
    rmdir "$folder" "$folder.real" 2>/dev/null || true
done
instance_case "$SCRATCH/none" "$SCRATCH/none"
status=0
(umask 000; env PATH="$SCRATCH/bin:$PATH" WL_TOOLS_CASE="$SCRATCH/case" WL_KERNEL_OUT="$KERNEL" WL_VM_SECONDS=20 \
    WL_INSTANCE_BASE=$NAME-base WL_INSTANCE_RESULTS_SIZE=8M \
    sh "$WL/tools/instance/run-instance.sh" "${CASE_PAYLOAD:-$SCRATCH/payload}") > "$SCRATCH/run.out" 2>&1 || status=$?
log=$(sed -n 's/^run-instance: PASS in [0-9]*s (\(.*\), results in .*)$/\1/p' "$SCRATCH/run.out")
got=private
if [ "$status" -ne 0 ] || [ -z "$log" ]; then
    got="the run did not pass: $(tail -n 1 "$SCRATCH/run.out")"
else
    run=$(dirname -- "$log" && echo .)
    run=${run%?}; run=${run%?}
    [ "$(stat -c %a "$run")" = 700 ] || got="the run folder is $(stat -c %a "$run")"
    for file in "$run/serial.log" "$run/serial.txt" "$run/qemu.status"; do
        [ ! -e "$file" ] || [ "$(( $(stat -c '0%a' "$file") & 077 ))" = 0 ] || got="$got, ${file##*/} is $(stat -c %a "$file")"
    done
    rm -rf "${run:?}"
fi
expect private "$got" "run-instance under an inherited umask of 000: its run folder (0700) and logs are this user's alone"
# What goes into a guest keeps its own modes whatever the caller's umask (a builder guest copies
# its payload into the image, and the image's unprivileged services read it): a staged 0644 file
# and a 0755 script stay so on the payload disk under an inherited umask of 077 and of 000, while
# the run folder stays 0700.
rm -rf "$SCRATCH/payload-modes"
cp -R "$SCRATCH/payload" "$SCRATCH/payload-modes"
printf 'data\n' > "$SCRATCH/payload-modes/way-data.txt"
printf '#!/bin/sh\n' > "$SCRATCH/payload-modes/way-tool.sh"
chmod 644 "$SCRATCH/payload-modes/way-data.txt"
chmod 755 "$SCRATCH/payload-modes/way-tool.sh"
printf 'key\n' > "$SCRATCH/payload-modes/way-secret.key"
chmod 600 "$SCRATCH/payload-modes/way-secret.key"
for mask in 022 077 000; do
    instance_case "$SCRATCH/none" "$SCRATCH/none"
    rm -f "$SCRATCH/case/payload-modes"
    status=0
    (umask $mask; env PATH="$SCRATCH/bin:$PATH" WL_TOOLS_CASE="$SCRATCH/case" WL_KERNEL_OUT="$KERNEL" WL_VM_SECONDS=20 \
        WL_INSTANCE_BASE=$NAME-base WL_INSTANCE_RESULTS_SIZE=8M \
        sh "$WL/tools/instance/run-instance.sh" "$SCRATCH/payload-modes") > "$SCRATCH/run.out" 2>&1 || status=$?
    log=$(sed -n 's/^run-instance: PASS in [0-9]*s (\(.*\), results in .*)$/\1/p' "$SCRATCH/run.out")
    got=kept
    if [ "$status" -ne 0 ] || [ -z "$log" ]; then
        got="the run did not pass: $(tail -n 1 "$SCRATCH/run.out")"
    else
        data=$(awk '$NF == "way-data.txt" { print $2 }' "$SCRATCH/case/payload-modes")
        tool=$(awk '$NF == "way-tool.sh" { print $2 }' "$SCRATCH/case/payload-modes")
        [ "$data" = 100644 ] || got="way-data.txt is ${data:-missing} on the payload disk"
        [ "$tool" = 100755 ] || got="$got, way-tool.sh is ${tool:-missing} on the payload disk"
        secret=$(awk '$NF == "way-secret.key" { print $2, $4 }' "$SCRATCH/case/payload-modes")
        [ "$secret" = '100600 0' ] || got="$got, the staged secret way-secret.key is ${secret:-missing} (mode, owner) on the payload disk"
        for name in .way-base .way-archive; do
            mode=$(awk -v n="$name" '$NF == n { print $2 }' "$SCRATCH/case/payload-modes")
            [ "$mode" = 100644 ] || got="$got, $name is ${mode:-missing} on the payload disk"
        done
        top=$(awk '$NF == "." { print $2 }' "$SCRATCH/case/payload-modes")
        [ "$top" = 40755 ] || got="$got, the payload disk's top folder is ${top:-missing}"
        [ "$(sed -n 1p "$SCRATCH/case/disk-modes")" = 600 ] || got="$got, payload.img is $(sed -n 1p "$SCRATCH/case/disk-modes") on the host"
        [ "$(sed -n 2p "$SCRATCH/case/disk-modes")" = 700 ] || got="$got, the disks folder is $(sed -n 2p "$SCRATCH/case/disk-modes") on the host"
        run=$(dirname -- "$log" && echo .)
        run=${run%?}; run=${run%?}
        [ "$(stat -c %a "$run")" = 700 ] || got="$got, the run folder is $(stat -c %a "$run")"
        rm -rf "${run:?}"
    fi
    expect kept "$got" "run-instance under an inherited umask of $mask: the guest sees the payload's modes (0644, 0755, a staged secret 0600; .way-base and .way-archive 0644), the host's disks folder 0700, payload.img 0600, the run folder 0700"
done
rm -rf "$SCRATCH/payload-modes"
rm -f "$SCRATCH/run-folder"

# --- 4. tools/judge-boot.sh -----------------------------------------------------------------
# boot <pass|fail|usage> <name> <arguments...>: what the judge of one boot says.
boot() {
    want=$1 what=$2
    shift 2
    status=0
    sh "$WL/tools/judge-boot.sh" --name case "$@" > "$SCRATCH/judge.out" 2>&1 || status=$?
    case "$status" in 0) got=pass ;; 1) got=fail ;; 2) got=usage ;; *) got="status $status" ;; esac
    expect "$want" "$got" "judge-boot $what"
}
B=$SCRATCH/boot
mkdir -p "$B"
# journal <file of kernel messages> <end line>: what a walk reads from an installed system:
# the journal's kernel records of the boot from one query, each with its priority, in the
# journal's order (tools/journal-export.py; a message is of priority 6, or of the one
# "@<priority> " names), then the end line ("total=N" in it: the number of those records).
journal() {
    {
        echo "WAY-JOURNAL-RECORDS"
        echo "<5>[    0.000000] $FIRST"
        echo "<6>[    0.926226] Run /sbin/init as init process"
        awk '{
            priority = 6
            if (match($0, /^@[0-9]+ /)) { priority = substr($0, 2, RLENGTH - 2); $0 = substr($0, RLENGTH + 1) }
            printf "<%d>[   12.%06d] %s\n", priority, NR, $0
        }' "$1"
    } > "$B/journal"
    # The end line's "total=N" becomes the count of the records above it.
    [ -z "$2" ] || echo "$2" | sed "s/total=N/total=$(grep -c '^<' "$B/journal")/" >> "$B/journal"
}
# power_off <file of late kernel messages> [quiet]: the console from the moment the power-off
# was asked for. An installed system's console takes errors only ("quiet") and shows no
# priorities: the kernel's last word is there and its notice of the power-off is not. A boot
# started with the console open for every level and with each line's priority in front shows
# the shutdown's kernel messages among the shutdown's own lines ("@<number> " as for kmsg).
power_off() {
    {
        echo "[  OK  ] Stopped target graphical.target - Graphical Interface."
        if [ "${2:-}" != quiet ]; then
            awk '{
                number = 6
                if (match($0, /^@[0-9]+ /)) { number = substr($0, 2, RLENGTH - 2); $0 = substr($0, RLENGTH + 1) }
                printf "         Unmounting boot.mou<%d>[   21.61%04d] %s\nnt - /boot...\n", number, NR, $0
            }' "$1"
            echo "<6>[   21.782269] ACPI: PM: Preparing to enter system sleep state S5"
            echo "<0>[   21.789888] reboot: Power down"
        else
            echo "[   21.789888] reboot: Power down"
        fi
    } | sed 's/$/\r/' > "$B/tail"
}
LIVE_END="WAY-JOURNAL-END status=0 missed=0 total=N"
DISK_END="WAY-JOURNAL-END status=0 missed=0 total=N stopped=1"
printf '[    0.000000] %s\r\nway-instance login: wayuser\r\nPassword:\r\nwayuser@way-instance:~$ \r\n' "$FIRST" > "$B/console"
# A walk that powers the system off reads the journal from the disk afterwards: the boot up
# to the journal's stop. It does not judge what the kernel said after that.
journal "$SCRATCH/none" "$DISK_END"
boot pass "a journal read from the disk after the power-off" --console "$B/console" --journal "$B/journal" --powered-off
while read -r name line; do
    printf '%s\n' "$line" > "$SCRATCH/lines"
    journal "$SCRATCH/lines" "$DISK_END"
    boot fail "a splat in the journal of a boot: $name" --console "$B/console" --journal "$B/journal" --powered-off
done < "$SCRATCH/splats"
grep -q -F "splat: [   12.000001] irq 11: nobody cared" "$SCRATCH/judge.out" || expect named "not named" "judge-boot names the splat it found"
texts "$SCRATCH/healthy" > "$SCRATCH/lines"
journal "$SCRATCH/lines" "$DISK_END"
boot pass "what the kernel prints in a healthy boot" --console "$B/console" --journal "$B/journal" --powered-off
journal "$SCRATCH/none" "WAY-JOURNAL-END status=0 missed=0 total=N stopped=0"
boot fail "a journal that does not hold its own stop" --console "$B/console" --journal "$B/journal" --powered-off
journal "$SCRATCH/none" "$LIVE_END"
boot fail "a journal of a powered-off boot without a word on its stop" --console "$B/console" --journal "$B/journal" --powered-off
# Priority comes with the journal's records too, and the same rule holds.
for priority in 0 1 2 3 4; do
    printf '%s\n' "@$priority something the kernel thought worth a warning or more" > "$SCRATCH/lines"
    journal "$SCRATCH/lines" "$DISK_END"
    boot fail "a kernel record of priority $priority in the journal that is no splat" --console "$B/console" --journal "$B/journal" --powered-off
done
grep -q -F "warning: <4> [   12.000001] something the kernel thought worth a warning or more" "$SCRATCH/judge.out" || expect named "not named" "judge-boot names the warning it found in a journal"
printf '%s\n' "@5 a notice" "@7 a debugging line" > "$SCRATCH/lines"
journal "$SCRATCH/lines" "$DISK_END"
boot pass "kernel records of priority 5 and 7 in the journal" --console "$B/console" --journal "$B/journal" --powered-off
printf '%s\n' "@4 test: a harmless warning 17 of this guest" > "$SCRATCH/lines"
journal "$SCRATCH/lines" "$DISK_END"
{ cat "$WL/tools/kernel-log.allow"; printf '\nentry: test-warning\nscope: guest:image\npriority: 4\npattern: test: a harmless warning [0-9]+ of this guest\n%s\n' "$REASON"; } > "$B/allow"
boot pass "a warning in the journal that an entry names for installed images" --console "$B/console" --journal "$B/journal" --powered-off --allow "$B/allow" --scope guest:image
boot fail "the same in another kind of guest" --console "$B/console" --journal "$B/journal" --powered-off --allow "$B/allow" --scope guest:instance
journal "$SCRATCH/none" "WAY-JOURNAL-END status=0 missed=0 total=3 stopped=1"
boot fail "a journal export that says it holds more records than it does" --console "$B/console" --journal "$B/journal" --powered-off
journal "$SCRATCH/none" "WAY-JOURNAL-END status=0 missed=0 total=1 stopped=1"
boot fail "a journal export that says it holds fewer records than it does" --console "$B/console" --journal "$B/journal" --powered-off
journal "$SCRATCH/none" "WAY-JOURNAL-END status=0 missed=0 stopped=1"
boot fail "a journal whose end line does not count the records" --console "$B/console" --journal "$B/journal" --powered-off
journal "$SCRATCH/none" "$DISK_END"
sed 's/^<[0-7]>//' "$B/journal" > "$B/bare"
boot fail "a journal exported without its records' priorities" --console "$B/console" --journal "$B/bare" --powered-off
grep -v '^WAY-JOURNAL-RECORDS$' "$B/journal" > "$B/short"
boot fail "a journal export without its head line (not one query's records)" --console "$B/console" --journal "$B/short" --powered-off
{ sed -n 1,2p "$B/journal"; echo "WAY-JOURNAL-PRIORITY 4"; sed -n '3,$p' "$B/journal"; } > "$B/sections"
boot fail "a journal export with a line that is no record" --console "$B/console" --journal "$B/sections" --powered-off
# The shutdown of an installed image, judged to the power-off: only on a console that was
# open for the kernel's messages of every level. A walk's is not: a warning of the shutdown
# after the journal stopped is not on it, and the judge refuses to call such a console judged.
journal "$SCRATCH/none" "$DISK_END"
power_off "$SCRATCH/none"
boot pass "a shutdown on a console open for every level" --console "$B/console" --journal "$B/journal" --powered-off --tail "$B/tail"
while read -r name line; do
    printf '%s\n' "$line" > "$SCRATCH/lines"
    power_off "$SCRATCH/lines"
    boot fail "a splat of the shutdown, after the journal stopped: $name" --console "$B/console" --journal "$B/journal" --powered-off --tail "$B/tail"
done < "$SCRATCH/splats"
texts "$SCRATCH/healthy" > "$SCRATCH/lines"
power_off "$SCRATCH/lines"
boot pass "what the kernel prints in a healthy shutdown" --console "$B/console" --journal "$B/journal" --powered-off --tail "$B/tail"
printf '%s\n' "@4 something the kernel thought worth a warning" > "$SCRATCH/lines"
power_off "$SCRATCH/lines"
boot fail "a kernel line of priority 4 in the shutdown, after the journal stopped" --console "$B/console" --journal "$B/journal" --powered-off --tail "$B/tail"
printf '%s\n' "@28 systemd-shutdown[1]: a line of priority 4 that a program wrote into the kernel log" > "$SCRATCH/lines"
power_off "$SCRATCH/lines"
boot pass "a program's line of priority 4 in the shutdown (the console says whose it is)" --console "$B/console" --journal "$B/journal" --powered-off --tail "$B/tail"
power_off "$SCRATCH/none"
sed 's/<6>\(\[   21.782269\]\)/\1/' "$B/tail" > "$B/tail-bare"
boot fail "a kernel line of the shutdown's console without its priority" --console "$B/console" --journal "$B/journal" --powered-off --tail "$B/tail-bare"
power_off "$SCRATCH/none" quiet
boot fail "the console of a quiet image's shutdown, offered as judged" --console "$B/console" --journal "$B/journal" --powered-off --tail "$B/tail"
power_off "$SCRATCH/none"
grep -v 'reboot: Power down' "$B/tail" > "$B/tail-up"
boot fail "a console without the power-off line" --console "$B/console" --journal "$B/journal" --powered-off --tail "$B/tail-up"
boot fail "a console of the power-off that is not there" --console "$B/console" --journal "$B/journal" --powered-off --tail "$B/no-such-file"
# Fetched through a login, from a boot the walk stops from outside: no shutdown to judge.
journal "$SCRATCH/none" "$LIVE_END"
boot pass "a journal fetched through a login" --console "$B/console" --journal "$B/journal"
printf '%s\n' "$SPLAT_TEXT" > "$SCRATCH/lines"
journal "$SCRATCH/lines" "$LIVE_END"
boot fail "a splat in a journal fetched through a login" --console "$B/console" --journal "$B/journal"
# A boot that has a TPM and is meant to be measured: the firmware's failure to measure it
# fails the boot, flag or no flag; with the flag, so does a kernel that found no event log.
# The stub's words count only above a boundary no test can reach. For a walk that is where
# the console stood when the walk gave the guest its first input (--before-test).
journal "$SCRATCH/none" "$DISK_END"
SIZE=$(wc -c < "$B/console")
STUB="EFI stub: WARNING: Failed to measure data for event 1: 0x8000000000000007"
{ printf '%s\r\n' "EFI stub: WARNING: Failed to measure data for event 0: 0x8000000000000007" "$STUB"; cat "$B/console"; } > "$B/console-unmeasured"
boot fail "a walk's boot whose firmware failed to measure it" --console "$B/console-unmeasured" --journal "$B/journal" --powered-off --before-test "$(wc -c < "$B/console-unmeasured")"
grep -q "failed to measure this boot" "$SCRATCH/judge.out" || expect named "not named" "judge-boot says that the boot was not measured"
{ cat "$B/console"; printf '%s\r\n' "$STUB"; } > "$B/console-words"
boot pass "the stub's words further down a console, where a program printed them" --console "$B/console-words" --journal "$B/journal" --powered-off --before-test "$SIZE"
# An installed image boots quietly: no kernel line and no line of a hand-over stands between
# the boot loader and what a test makes the guest print. The words are the test's all the same.
{
    printf '\033[H\033[J\033[1;1H\033[2;30HGNU GRUB  version 2.14\r\n\r\n'
    printf 'Ubuntu 26.04.1 LTS way-instance ttyS0\r\n\r\nway-instance login: '
} > "$B/quiet"
QUIET=$(wc -c < "$B/quiet")
printf 'wayuser\r\nPassword: \r\n$ sh probe.sh\r\n%s\r\n' "$STUB" >> "$B/quiet"
boot pass "a quiet image whose test prints the stub's words (no kernel line above them)" --console "$B/quiet" --journal "$B/journal" --powered-off --measured --before-test "$QUIET"
{ printf '\033[H\033[J\033[2;30HGNU GRUB  version 2.14\r\n%s\r\n' "$STUB"; cat "$B/quiet"; } > "$B/quiet-unmeasured"
boot fail "a quiet image whose firmware failed to measure it" --console "$B/quiet-unmeasured" --journal "$B/journal" --powered-off --measured --before-test "$((QUIET + $(wc -c < "$B/quiet-unmeasured") - $(wc -c < "$B/quiet")))"
# A machine that was reset before the walk did anything and came up again: both starts stand
# above the walk's first input, and the second one's warning is read.
{ head -c "$QUIET" "$B/quiet"; printf '\r\n\033[H\033[J\033[2;30HGNU GRUB  version 2.14\r\n%s\r\n' "$STUB"; cat "$B/quiet"; } > "$B/quiet-twice"
boot fail "a quiet image that started twice before the walk's first input, the second time unmeasured" --console "$B/quiet-twice" --journal "$B/journal" --powered-off --measured --before-test "$((QUIET + $(wc -c < "$B/quiet-twice") - $(wc -c < "$B/quiet")))"
boot pass "the stub's words above no boundary at all: not looked for without --before-test" --console "$B/console-unmeasured" --journal "$B/journal" --powered-off
boot usage "a measured boot of a walk that does not say where its first input fell" --console "$B/console" --journal "$B/journal" --powered-off --measured
boot usage "a first input that is no number" --console "$B/console" --journal "$B/journal" --powered-off --before-test soon
boot pass "a boot the caller expects unmeasured (a control)" --console "$B/console-unmeasured" --journal "$B/journal" --powered-off --unmeasured --before-test "$(wc -c < "$B/console-unmeasured")"
boot usage "a boot said to be both measured and unmeasured" --console "$B/console" --journal "$B/journal" --powered-off --measured --unmeasured --before-test "$SIZE"
printf '%s\n' "efi: EFI v2.7 by Ubuntu distribution of EDK II" "efi: SMBIOS=0x7b9d0000 TPMFinalLog=0x7bbd7000 ACPI=0x7bb7e000 MEMATTR=0x79eba018" > "$SCRATCH/lines"
journal "$SCRATCH/lines" "$DISK_END"
boot fail "a measured boot whose kernel names no TPM event log" --console "$B/console" --journal "$B/journal" --powered-off --measured --before-test "$SIZE"
boot pass "the same boot when it was not said to be measured" --console "$B/console" --journal "$B/journal" --powered-off
printf '%s\n' "efi: EFI v2.7 by Ubuntu distribution of EDK II" "efi: SMBIOS=0x7b9d0000 TPMFinalLog=0x7bbd7000 TPMEventLog=0x79eb1018 ACPI=0x7bb7e000" > "$SCRATCH/lines"
journal "$SCRATCH/lines" "$DISK_END"
boot pass "a measured boot whose kernel names the TPM event log" --console "$B/console" --journal "$B/journal" --powered-off --measured --before-test "$SIZE"
journal "$SCRATCH/none" "$DISK_END"
boot pass "a measured boot without firmware of that kind (no efi record at all)" --console "$B/console" --journal "$B/journal" --powered-off --measured --before-test "$SIZE"
# With the hand-over the boundary is the commitment; a measured boot's console must hold the
# boot from the kernel's start, or the firmware's part before it cannot be read there.
vm_serial "$SCRATCH/none" "$SCRATCH/none"
boot pass "a measured boot with a hand-over, its console from the kernel's start" --console "$SCRATCH/case/serial" --printed --measured
grep -v '^\[    0\.000000\] ' "$SCRATCH/case/serial" > "$B/mid-boot"
boot fail "a measured boot whose console begins in the middle of the boot" --console "$B/mid-boot" --printed --measured
grep -q "does not hold it from the kernel's start" "$SCRATCH/judge.out" || expect named "not named" "judge-boot says that the console begins in the middle of the boot"
boot pass "the same console of a boot that was not to be measured" --console "$B/mid-boot" --printed
{ printf '%s\r\n' "$STUB"; cat "$SCRATCH/case/serial"; } > "$B/stub-above"
boot fail "a hand-over boot whose firmware failed to measure it" --console "$B/stub-above" --printed
boot pass "the same when the caller expects it unmeasured" --console "$B/stub-above" --printed --unmeasured
boot usage "the walk's first input named for a boot with a hand-over" --console "$SCRATCH/case/serial" --printed --before-test 10
# Either way: whole, ended, the kernel's.
journal "$SCRATCH/none" ""
boot fail "a journal cut short (no end line)" --console "$B/console" --journal "$B/journal"
journal "$SCRATCH/none" "WAY-JOURNAL-END status=1 missed=0 total=N"
boot fail "a journal whose reader failed" --console "$B/console" --journal "$B/journal"
journal "$SCRATCH/none" "WAY-JOURNAL-END status=0 missed=2 total=N"
boot fail "a journal that missed kernel messages" --console "$B/console" --journal "$B/journal"
journal "$SCRATCH/none" "$LIVE_END"
grep -v '\] Linux version ' "$B/journal" > "$B/late"
boot fail "a journal that does not begin at the boot" --console "$B/console" --journal "$B/late"
printf '%s\n' "$LIVE_END" > "$B/no-records"
boot fail "a journal without a kernel record" --console "$B/console" --journal "$B/no-records"
: > "$B/empty"
boot fail "a journal that is empty" --console "$B/console" --journal "$B/empty"
boot fail "a journal that is not there" --console "$B/console" --journal "$B/no-such-file"
{ cat "$B/console"; printf 'WAY-RT3-FAILED a child\r\n'; } > "$B/console-marker"
boot fail "a failure marker on the console" --console "$B/console-marker" --journal "$B/journal"
{ cat "$B/console"; printf '%s\r\n' "[    3.512345] BUG: a line a program printed on the console"; } > "$B/console-program"
boot pass "alarming text on the console of a walk, with a clean kernel log" --console "$B/console-program" --journal "$B/journal"
boot fail "a console that is not there" --console "$B/no-such-file" --journal "$B/journal"
# A boot cannot be judged without its kernel log, nor without its console.
boot usage "no kernel log named" --console "$B/console"
boot usage "two kernel logs named" --console "$B/console" --printed --journal "$B/journal"
boot usage "a power-off console with a hand-over" --console "$B/console" --handover console --tail "$B/tail"
boot usage "an ending of the hand-over that the judge does not know" --console "$B/console" --handover none
boot usage "a hand-over without its expected end" --console "$B/console" --handover
boot usage "no console named" --journal "$B/journal"

# --- 4b. the hand-over program itself --------------------------------------------------------
status=0
WL_TOOLS_TEST_SCRATCH="$SCRATCH" sh "$HERE/tests/way-tools/handover-test.sh" > "$SCRATCH/handover-test.out" 2>&1 || status=$?
grep '^handover-test: ' "$SCRATCH/handover-test.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "the hand-over program's own printing (handover-test.sh, exit status)"

# --- 5. the walks ---------------------------------------------------------------------------
status=0
WL_TOOLS_TEST_SCRATCH="$SCRATCH" PYTHONDONTWRITEBYTECODE=1 python3 "$HERE/tests/way-tools/walks_test.py" || status=$?
expect 0 "$status" "the walks' kernel-log judges (walks_test.py, exit status)"
# Every on_walk caller passes the token of the combined installer, which puts the kiosk probe
# and the shutdown flush unit on that disk (tests/way-image/probe_contract_test.py).
status=0
PYTHONDONTWRITEBYTECODE=1 python3 "$HERE/tests/way-image/probe_contract_test.py" > "$SCRATCH/probe-contract.out" 2>&1 || status=$?
tail -n 1 "$SCRATCH/probe-contract.out" | sed 's/^/way-tools:   probe contract: /'
expect 0 "$status" "every on_walk caller uses the combined installer (probe_contract_test.py, exit status)"
# The shipped image guard's offline fixtures and walk-source self-control.
status=0
PYTHONDONTWRITEBYTECODE=1 python3 -I -B "$HERE/tests/way-image/shipguard_test.py" > "$SCRATCH/shipguard-test.out" 2>&1 || status=$?
if [ "$status" -ne 0 ]; then
    grep '^shipment:' "$SCRATCH/shipguard-test.out" | sed 's/^/way-tools:   /' || :
fi
tail -n 1 "$SCRATCH/shipguard-test.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "the shipped image guard and its source controls (shipguard_test.py, exit status)"
# The ordinary question wrappers and each image's explicit restart client: the base action client with stand-in
# commands, root.sh's own wrapper lines for a standard and an agentic payload judged by the image
# check's rule R1 (tests/way-image/action_route_test.py; no guest).
status=0
WL_TOOLS_TEST_SCRATCH="$SCRATCH" PYTHONDONTWRITEBYTECODE=1 python3 -I -B "$HERE/tests/way-image/action_route_test.py" > "$SCRATCH/action-route.out" 2>&1 || status=$?
tail -n 1 "$SCRATCH/action-route.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "the question wrappers and explicit restart client match the image (action_route_test.py, exit status)"
# The Debian image's desktop detectors (the brand's wallpaper) against the screens they must not
# take for the desktop (the Overview, a terminal, the Ask Bar, the greeter, a trusted screen,
# another picture; tests/way-image/screens_test.py).
status=0
PYTHONDONTWRITEBYTECODE=1 python3 "$HERE/tests/way-image/screens_test.py" > "$SCRATCH/screens-test.out" 2>&1 || status=$?
tail -n 1 "$SCRATCH/screens-test.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "the Debian image's desktop detector and its controls (screens_test.py, exit status)"
# The Debian image's wait before AppArmor loads its profiles, anchored on the first audit record
# (image/debian/ratelimit-window --deadline; its control, a late first record, fails the earlier bound).
status=0
sh "$HERE/tests/way-image/ratelimit_window_test.sh" > "$SCRATCH/ratelimit-window-test.out" 2>&1 || status=$?
tail -n 1 "$SCRATCH/ratelimit-window-test.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "the Debian image's rate-limiter wait (ratelimit_window_test.sh, exit status)"
# The walk's check of the shipped image's timer set (tests/way-image/timer_set_test.py).
status=0
PYTHONDONTWRITEBYTECODE=1 python3 "$HERE/tests/way-image/timer_set_test.py" > "$SCRATCH/timer-set-test.out" 2>&1 || status=$?
tail -n 1 "$SCRATCH/timer-set-test.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "the walk's check of the shipped timer set (timer_set_test.py, exit status)"
# First-boot setup: the root service with the serial console and the setup screen's socket, from
# the tracked source (tests/way-image/firstboot_test.py; stand-ins for the account tools).
status=0
WL_TOOLS_TEST_SCRATCH="$SCRATCH" PYTHONDONTWRITEBYTECODE=1 python3 "$HERE/tests/way-image/firstboot_test.py" > "$SCRATCH/firstboot-test.out" 2>&1 || status=$?
grep '^FAIL ' "$SCRATCH/firstboot-test.out" | head -n 5 | sed 's/^/way-tools:   /'
tail -n 1 "$SCRATCH/firstboot-test.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "first-boot setup on the serial console and the setup screen (firstboot_test.py, exit status)"
# The image build's negative controls planted on the host, in a builder made from the tree: each
# fault at its place, the package step found in the builder, the start image/build.sh's, each
# expected line the product's (tests/way-image/control_plant_test.py; nothing staged or booted).
status=0
WL_TOOLS_TEST_SCRATCH="$SCRATCH" PYTHONDONTWRITEBYTECODE=1 python3 "$HERE/tests/way-image/control_plant_test.py" > "$SCRATCH/control-plant.out" 2>&1 || status=$?
grep '^FAIL ' "$SCRATCH/control-plant.out" | head -n 5 | sed 's/^/way-tools:   /'
tail -n 1 "$SCRATCH/control-plant.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "the image controls' faults find their places in the builder as it is (control_plant_test.py, exit status)"
# The Debian base's purge, pin and image check against the recorded answer of the pinned archive
# (tools/instance/payloads/boot-packages; tests/way-image/boot_packages_test.py).
status=0
PYTHONDONTWRITEBYTECODE=1 python3 "$HERE/tests/way-image/boot_packages_test.py" > "$SCRATCH/boot-packages-test.out" 2>&1 || status=$?
tail -n 1 "$SCRATCH/boot-packages-test.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "the Debian purge and pin cover the derived boot packages (boot_packages_test.py, exit status)"
# One reader of signed programs for the image check and the derivation, and what it cannot parse
# whole is refused by both (tests/way-image/pe_reader_test.py).
status=0
PYTHONDONTWRITEBYTECODE=1 prlimit --core=1:1 python3 "$HERE/tests/way-image/pe_reader_test.py" > "$SCRATCH/pe-reader-test.out" 2>&1 || status=$?
tail -n 1 "$SCRATCH/pe-reader-test.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "one reader of signed programs, failing closed in both users (pe_reader_test.py, exit status)"
# The Debian Secure Boot build's check that its signed boot files are the guest's and that no
# private byte of the test key is on the disk (tests/way-image/guest_signed_test.py).
status=0
PYTHONDONTWRITEBYTECODE=1 prlimit --core=1:1 python3 "$HERE/tests/way-image/guest_signed_test.py" > "$SCRATCH/guest-signed-test.out" 2>&1 || status=$?
tail -n 1 "$SCRATCH/guest-signed-test.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "the signed boot files are the guest's (guest_signed_test.py, exit status)"
# The Debian base's TPM emulator in the Secure Boot scratch: a Debian tool root's only, its closure
# recorded and checked (tests/way-image/secureboot_swtpm_test.py).
status=0
PYTHONDONTWRITEBYTECODE=1 prlimit --core=1:1 python3 "$HERE/tests/way-image/secureboot_swtpm_test.py" > "$SCRATCH/secureboot-swtpm-test.out" 2>&1 || status=$?
tail -n 1 "$SCRATCH/secureboot-swtpm-test.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "the Debian Secure Boot TPM emulator is the tool root's, as recorded (secureboot_swtpm_test.py, exit status)"
# What a clean Debian machine does not have (mtools, the TPM emulator, dconf and GLib's schema
# compiler, binutils) is the selected tool root's, failing closed, never a program of the
# machine's PATH (tests/way-tools/clean_machine_test.py, with a trap folder first on PATH).
status=0
PYTHONDONTWRITEBYTECODE=1 prlimit --core=1:1 python3 "$HERE/tests/way-tools/clean_machine_test.py" > "$SCRATCH/clean-machine-test.out" 2>&1 || status=$?
grep '^clean-machine test: note:' "$SCRATCH/clean-machine-test.out" | sed 's/^/way-tools:   /'
tail -n 1 "$SCRATCH/clean-machine-test.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "the programs a clean Debian machine lacks are the tool root's, failing closed (clean_machine_test.py, exit status)"
# Every tracked caller of the brand check names its base, and of the kernel check its pin
# (tests/way-image/check_callers_test.py).
status=0
PYTHONDONTWRITEBYTECODE=1 prlimit --core=1:1 python3 "$HERE/tests/way-image/check_callers_test.py" > "$SCRATCH/check-callers-test.out" 2>&1 || status=$?
tail -n 1 "$SCRATCH/check-callers-test.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "every caller of the brand and kernel checks names its base (check_callers_test.py, exit status)"
# On Debian the release steps that sign or finalise run in the builder guest, none on this machine
# (tests/way-release/guest_release_test.py).
status=0
PYTHONDONTWRITEBYTECODE=1 prlimit --core=1:1 python3 "$HERE/tests/way-release/guest_release_test.py" > "$SCRATCH/guest-release-test.out" 2>&1 || status=$?
tail -n 1 "$SCRATCH/guest-release-test.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "the release signing and finalising steps run in the builder guest on Debian (guest_release_test.py, exit status)"
# No Debian-path test script fetches packages or signs on this machine outside the named list
# (tests/way-secureboot/host_steps_test.py).
status=0
PYTHONDONTWRITEBYTECODE=1 prlimit --core=1:1 python3 "$HERE/tests/way-secureboot/host_steps_test.py" > "$SCRATCH/host-steps-test.out" 2>&1 || status=$?
tail -n 1 "$SCRATCH/host-steps-test.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "no Debian-path test script fetches packages or signs here outside the named list (host_steps_test.py, exit status)"
# The guest step's key handling: the payload image 0600, no key left after a pass, a failure or a
# kill (tests/way-release/guest_step_test.py).
status=0
PYTHONDONTWRITEBYTECODE=1 prlimit --core=1:1 python3 "$HERE/tests/way-release/guest_step_test.py" > "$SCRATCH/guest-step-test.out" 2>&1 || status=$?
tail -n 1 "$SCRATCH/guest-step-test.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "the guest step's payload image is 0600 and no key outlives a step (guest_step_test.py, exit status)"
# The release readers' compression.zstd for Debian 13's Python 3.13 in a builder guest
# (tests/way-release/zstd_standin_test.py).
status=0
PYTHONDONTWRITEBYTECODE=1 prlimit --core=1:1 python3 "$HERE/tests/way-release/zstd_standin_test.py" > "$SCRATCH/zstd-standin-test.out" 2>&1 || status=$?
tail -n 1 "$SCRATCH/zstd-standin-test.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "the guest's compression.zstd stand-in reads as Python 3.14's does (zstd_standin_test.py, exit status)"
# No shipped qcow2 is written on the build machine on the Debian base: every qemu-img writer
# classified, the guest's qcow2 taken by its record, the traps (tests/way-image/shipped_qcow2_test.py).
status=0
PYTHONDONTWRITEBYTECODE=1 prlimit --core=1:1 python3 "$HERE/tests/way-image/shipped_qcow2_test.py" > "$SCRATCH/shipped-qcow2-test.out" 2>&1 || status=$?
tail -n 1 "$SCRATCH/shipped-qcow2-test.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "no shipped qcow2 is written on the build machine on the Debian base (shipped_qcow2_test.py, exit status)"
# Shipped image inputs must be clean committed Git bytes before any output or lock across
# standard, Secure Boot and agentic builds (tests/way-image/source_inputs_test.py).
status=0
PYTHONDONTWRITEBYTECODE=1 prlimit --core=1:1 python3 -I -B "$HERE/tests/way-image/source_inputs_test.py" > "$SCRATCH/source-inputs-test.out" 2>&1 || status=$?
tail -n 1 "$SCRATCH/source-inputs-test.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "image builders refuse dirty shipped inputs and allow clean detached checkouts (source_inputs_test.py, exit status)"
# The builder guest's initial GPT re-read tolerates transient udev partition probes and
# fails on a persistent opener or an unrelated ioctl error (stand-in blockdev, no guest).
status=0
PYTHONDONTWRITEBYTECODE=1 python3 "$HERE/tests/way-image/rereadpt_test.py" > "$SCRATCH/rereadpt-test.out" 2>&1 || status=$?
tail -n 1 "$SCRATCH/rereadpt-test.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "the image builder's initial GPT re-read is bounded and handles EBUSY (rereadpt_test.py, exit status)"
# The module signing in the kernel's guest build: the key absent from every output, staged on the
# payload only (tests/way-tools/ksign_test.py).
status=0
PYTHONDONTWRITEBYTECODE=1 prlimit --core=1:1 python3 "$HERE/tests/way-tools/ksign_test.py" > "$SCRATCH/ksign-test.out" 2>&1 || status=$?
tail -n 1 "$SCRATCH/ksign-test.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "modules signed in the kernel's guest build, the key in no output (ksign_test.py, exit status)"
# The suite's own verdict: a case run in a subshell, a pipeline or a command substitution, or a
# verdict line lost, fails the suite (tests/way-tools/verdict-test.sh).
status=0
WL_TOOLS_TEST_SCRATCH="$SCRATCH" sh "$HERE/tests/way-tools/verdict-test.sh" > "$SCRATCH/verdict-test.out" 2>&1 || status=$?
tail -n 1 "$SCRATCH/verdict-test.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "the suite's verdict depends on every case, and checks its own count (verdict-test.sh, exit status)"
# A warning that reaches the journal while a live walk fetches it is in the export and fails
# the walk (journal-race.py; with --old <commit> it also shows that the code of that commit
# passed the same boot).
status=0
WL_TOOLS_TEST_SCRATCH="$SCRATCH" PYTHONDONTWRITEBYTECODE=1 python3 "$HERE/tests/way-tools/journal-race.py" || status=$?
expect 0 "$status" "a warning that arrives while a live walk fetches its journal fails the walk (journal-race.py, exit status)"

# --- 6. the LSM order ------------------------------------------------------------------------
# Every lsm= list, CONFIG_LSM value and stated order in the tracked files keeps bpf after
# apparmor and agrees with tests/way-lsmorder/lsm-order.
status=0
PYTHONDONTWRITEBYTECODE=1 python3 "$HERE/tests/way-lsmorder/order-check.py" > "$SCRATCH/order-check.out" 2>&1 || status=$?
tail -n 1 "$SCRATCH/order-check.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "every LSM order in the tracked files agrees with lsm-order (order-check.py, exit status)"

# --- 7. the tracked source guard -------------------------------------------------------------
status=0
WL_TOOLS_TEST_SCRATCH="$SCRATCH" python3 -B "$HERE/tests/way-tools/source_guard_test.py" > "$SCRATCH/source-guard-test.out" 2>&1 || status=$?
tail -n 1 "$SCRATCH/source-guard-test.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "the tracked source guard's host cases (source_guard_test.py, exit status)"
status=0
python3 -B "$HERE/tools/check-base-sources.py" --repo "$HERE" > "$SCRATCH/source-guard-tree.out" 2>&1 || status=$?
tail -n 1 "$SCRATCH/source-guard-tree.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "the source guard's reporting baseline matches this tracked tree (exit status)"
strict_status=0
python3 -B "$HERE/tools/check-base-sources.py" --repo "$HERE" --strict > "$SCRATCH/source-guard-strict.out" 2>&1 || strict_status=$?
strict_expected=$(python3 -B -c 'import csv,sys; read=lambda p:list(csv.reader(open(p),delimiter="\t")); w=[r for r in read(sys.argv[1]) if r[3] in ("vendor", "host-config")]; c=[r for r in read(sys.argv[2]) if r[2] in ("vendor", "host-config")]; print("strict mode: %d rows, %d occurrences" % (len(w)+len(c), sum(int(r[2]) for r in w)+len(c)))' "$HERE/tools/base-sources-baseline.tsv" "$HERE/tools/base-source-configs.tsv")
strict_classes=$(python3 -B -c 'import csv,sys; read=lambda p:list(csv.reader(open(p),delimiter="\t")); w=read(sys.argv[1]); c=read(sys.argv[2]); print(" ".join("%s=%d" % (kind, sum(int(r[2]) for r in w if r[3]==kind)+sum(r[2]==kind for r in c)) for kind in ("vendor","host-config")))' "$HERE/tools/base-sources-baseline.tsv" "$HERE/tools/base-source-configs.tsv")
# With no vendor or host-configuration row left, strict mode passes (status 0, and it names no
# strict row); with any, it fails and names their exact counts.
status=1
case "$strict_expected" in
"strict mode: 0 rows, 0 occurrences")
    [ "$strict_status" -eq 0 ] && grep -Fq 'source-guard: PASS:' "$SCRATCH/source-guard-strict.out" &&
        ! grep -Fq 'strict mode:' "$SCRATCH/source-guard-strict.out" &&
        grep -Fq '0 new, 0 stale, 0 changed' "$SCRATCH/source-guard-strict.out" && status=0 ;;
*)
    [ "$strict_status" -eq 1 ] && grep -Fq "$strict_expected" "$SCRATCH/source-guard-strict.out" && grep -Fq '0 new, 0 stale, 0 changed' "$SCRATCH/source-guard-strict.out" && status=0 ;;
esac
for item in $strict_classes; do
    grep -Fq "$item" "$SCRATCH/source-guard-strict.out" || status=1
done
expect 0 "$status" "strict mode passes with no vendor or host-configuration row, or lists their exact counts (exit status)"

# --- 7b. the hosted CI workflows (decision 23) ------------------------------------------------
status=0
WL_TOOLS_TEST_SCRATCH="$SCRATCH" python3 -B "$HERE/tests/way-tools/ci_workflow_test.py" > "$SCRATCH/ci-workflow-test.out" 2>&1 || status=$?
[ "$status" -eq 0 ] || grep -v ': PASS ' "$SCRATCH/ci-workflow-test.out" >&2
tail -n 1 "$SCRATCH/ci-workflow-test.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "the hosted workflows run in the digest-pinned Debian container, dormant until decision 23 (ci_workflow_test.py, exit status)"
status=0
WL_TOOLS_TEST_SCRATCH="$SCRATCH" python3 -B "$HERE/tests/way-tools/fetch_kernel_test.py" > "$SCRATCH/fetch-kernel-test.out" 2>&1 || status=$?
[ "$status" -eq 0 ] || grep -v ': PASS ' "$SCRATCH/fetch-kernel-test.out" >&2
tail -n 1 "$SCRATCH/fetch-kernel-test.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "tools/fetch-kernel.sh fetches only the pinned release, never the checksum list (fetch_kernel_test.py, exit status)"

# --- 8. the publish check -------------------------------------------------------------------
status=0
WL_TOOLS_TEST_SCRATCH="$SCRATCH" python3 -B "$HERE/tests/way-tools/publish_check_test.py" || status=$?
expect 0 "$status" "the publish check's host cases (publish_check_test.py, exit status)"
status=0
sh "$HERE/tools/publish-check.sh" --repo "$HERE" > "$SCRATCH/publish-tip.log" 2>&1 || status=$?
[ "$status" -eq 0 ] || cat "$SCRATCH/publish-tip.log" >&2
expect 0 "$status" "the publish check on the tree of HEAD (exit status)"

# --- 9. the sanitized export of the history ----------------------------------------------------
status=0
WL_TOOLS_TEST_SCRATCH="$SCRATCH" python3 -B "$HERE/tests/way-tools/sanitize_export_test.py" || status=$?
expect 0 "$status" "the sanitized export's host cases (sanitize_export_test.py, exit status)"
status=0
WL_TOOLS_TEST_SCRATCH="$SCRATCH" python3 -B "$HERE/tests/way-tools/machine_names_test.py" || status=$?
expect 0 "$status" "the checks that search for this machine's names refuse a machine named as the project's guests (machine_names_test.py, exit status)"

# --- 10. source licences --------------------------------------------------------------------
status=0
python3 -B "$HERE/tests/way-tools/spdx_check.py" --repo "$HERE" || status=$?
expect 0 "$status" "tracked source SPDX coverage (exit status)"
# The checker on scratch repositories of one tracked file each: what it must count as source.
spdx_case() { # <expected status> <name> <description> <file text, printf format>
    # Not fed through a pipe: a function at the end of a pipeline runs in a subshell, and its
    # count and verdict would be lost.
    R="$SCRATCH/spdx-case"
    rm -rf "${R:?}"
    mkdir -p "$R"
    git -C "$R" init -q
    _spdx_dir=$(dirname -- "$2" && echo .)
    _spdx_dir=${_spdx_dir%?}; _spdx_dir=${_spdx_dir%?}
    mkdir -p "$R/$_spdx_dir"
    printf "$4" > "$R/$2"
    # The licence texts, so that the TEXTS rule of the check passes a correctly labelled file.
    cp -R "$HERE/LICENSES" "$R/LICENSES"
    git -C "$R" add -- "$2" LICENSES
    status=0
    python3 -B "$HERE/tests/way-tools/spdx_check.py" --repo "$R" --no-exceptions > "$R.log" 2>&1 || status=$?
    expect "$1" "$status" "SPDX check: $3"
}
spdx_case 1 tools/guest/init "an extension-less script without a line fails" '#!/bin/sh\necho hi\n'
spdx_case 0 tools/guest/init "an extension-less script with its line passes" '#!/bin/sh\n# SPDX-License-Identifier: GPL-3.0-or-later\necho hi\n'
spdx_case 1 .github/workflows/host.yml "a YAML file without a line fails" 'on: push\njobs: {}\n'
spdx_case 0 .github/workflows/host.yml "a YAML file with its line passes" '# SPDX-License-Identifier: GPL-3.0-or-later\non: push\n'
spdx_case 1 services/Makefile "a Makefile without a line fails" 'all:\n\ttrue\n'
spdx_case 0 notes/README "an extension-less text file is not source" 'Plain notes.\n'
spdx_case 1 tools/instance/debian/seed/user-data "a cloud-init seed file without a line fails" '#cloud-config\nusers: []\n'
# The TEXTS and FORBIDDEN rules (spdx_check_test.py): their failing and passing cases.
status=0
WL_TOOLS_TEST_SCRATCH="$SCRATCH" python3 -B "$HERE/tests/way-tools/spdx_check_test.py" > "$SCRATCH/spdx-test.out" 2>&1 || status=$?
grep '^spdx-check-test: ' "$SCRATCH/spdx-test.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "the licence check's TEXTS and FORBIDDEN rules (spdx_check_test.py, exit status)"

# --- 11. the preview download tools ----------------------------------------------------------
status=0
WL_TOOLS_TEST_SCRATCH="$SCRATCH" sh "$HERE/tests/way-tools/preview.sh" > "$SCRATCH/preview-test.out" 2>&1 || status=$?
grep '^preview-test: ' "$SCRATCH/preview-test.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "the preview download tools: package, sign, verify (preview.sh, exit status)"
status=0
python3 -B "$HERE/tests/way-tools/preview_docs_check.py" > "$SCRATCH/preview-docs-check.out" 2>&1 || status=$?
tail -n 1 "$SCRATCH/preview-docs-check.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "the tracked preview docs' update contract and shell recipes (preview_docs_check.py, exit status)"
status=0
python3 -I -B "$HERE/tests/way-tools/docs_claims_test.py" > "$SCRATCH/docs-claims-test.out" 2>&1 || status=$?
tail -n 1 "$SCRATCH/docs-claims-test.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "the current reader docs' first-boot claims (docs_claims_test.py, exit status)"
status=0
python3 -B "$HERE/tests/way-preview-docs/host_fixture.py" > "$SCRATCH/preview-docs-fixture.out" 2>&1 || status=$?
tail -n 1 "$SCRATCH/preview-docs-fixture.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "the preview VM recipe's host commands and refusals (host_fixture.py, exit status)"

# --- 12. the read-back of guest-written disks -----------------------------------------------
status=0
WL_TOOLS_TEST_SCRATCH="$SCRATCH" python3 -B "$HERE/tests/way-tools/readback_test.py" > "$SCRATCH/readback-test.out" 2>&1 || status=$?
grep -v '^readback-test: ok ' "$SCRATCH/readback-test.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "the read-back of guest-written disks: names, kinds, bounds, refusals (readback_test.py, exit status)"
# Who may give a boot each scope word the allow-list uses (scope_ledger.py, its ledger
# scope-ledger.tsv): every tracked file that gives one is listed with its role, and a planted
# caller of each kind is found.
status=0
python3 -I -B "$HERE/tests/way-tools/scope_ledger.py" "$HERE" > "$SCRATCH/scope-ledger.out" 2>&1 || status=$?
grep -v '^scope-ledger: ok ' "$SCRATCH/scope-ledger.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "every caller that gives a boot an allow-list scope word is in tests/way-tools/scope-ledger.tsv (scope_ledger.py, exit status)"
# The instance runner hands its caller each console line as the guest prints it, with no program
# between (console_lines_test.sh: with GNU's tools first on PATH; the old form under GNU's tr, the
# control, holds a line until the guest's output ends).
status=0
sh "$HERE/tests/way-tools/console_lines_test.sh" "$SCRATCH/console-lines" > "$SCRATCH/console-lines.out" 2>&1 || status=$?
grep -v '^console-lines: ok ' "$SCRATCH/console-lines.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "the instance runner's console reaches its caller line by line (console_lines_test.sh, exit status)"
# A display instance's sockets from a run folder of any depth (display_sockets_test.py: boot.sh with
# a stand-in QEMU that binds them, from a run folder of 200 bytes).
status=0
WL_TOOLS_TEST_SCRATCH="$SCRATCH" python3 -B "$HERE/tests/way-tools/display_sockets_test.py" > "$SCRATCH/display-sockets.out" 2>&1 || status=$?
grep -v '^display-sockets-test: PASS' "$SCRATCH/display-sockets.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "a display instance's sockets work from a run folder of 200 bytes (display_sockets_test.py, exit status)"
# The host tests' own AF_UNIX sockets from a scratch root of 160 bytes (socket_paths_test.py:
# tests/way-ask/serve_test.py and the egress cases that bind or reach a socket, by its name inside its
# verified folder), and the guard: no tracked bind or connect on an absolute path built from a folder.
status=0
WL_TOOLS_TEST_SCRATCH="$SCRATCH" prlimit --core=1:1 timeout 2400 python3 -B "$HERE/tests/way-tools/socket_paths_test.py" > "$SCRATCH/socket-paths.out" 2>&1 || status=$?
grep -v '^socket-paths-test: ok ' "$SCRATCH/socket-paths.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "the host tests' AF_UNIX sockets from a scratch root of 160 bytes, and none on an absolute path built from a folder (socket_paths_test.py, exit status)"
# The guest's modules image, built fresh under umasks 022, 077 and 000: normalised modes
# (guest_modes_test.py: tools/instance/mk-modules.sh on a made-up kernel output).
status=0
WL_TOOLS_TEST_SCRATCH="$SCRATCH" python3 -B "$HERE/tests/way-tools/guest_modes_test.py" > "$SCRATCH/guest-modes.out" 2>&1 || status=$?
grep -v '^guest-modes-test: PASS' "$SCRATCH/guest-modes.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "the guest's modules image carries 0755 folders and 0644 files whatever umask built it (guest_modes_test.py, exit status)"
# The development guest's initramfs, built under umasks 022, 077 and 000: fixed modes, the payload's
# own (a 0600 key kept), the host image private (initramfs_modes_test.py: tools/mk-initramfs.sh).
status=0
WL_TOOLS_TEST_SCRATCH="$SCRATCH" python3 -B "$HERE/tests/way-tools/initramfs_modes_test.py" > "$SCRATCH/initramfs-modes.out" 2>&1 || status=$?
grep -v '^initramfs-modes-test: PASS' "$SCRATCH/initramfs-modes.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "the initramfs carries fixed modes and the payload's own whatever umask built it (initramfs_modes_test.py, exit status)"
# The hook's compiled-off comparison judges a GUEST-built tree: the builder guest's report, in the
# output's manifest (compare_off_test.py: tests/way-hook/compare-off.py on stand-in guest outputs).
status=0
python3 -B "$HERE/tests/way-hook/compare_off_test.py" > "$SCRATCH/compare-off.out" 2>&1 || status=$?
[ "$status" -eq 0 ] || cat "$SCRATCH/compare-off.out"
expect 0 "$status" "compare-off judges the builder guest's report of a guest-built tree and refuses any other (compare_off_test.py, exit status)"

# --- 13. the guard of a layer's package install -----------------------------------------------
status=0
WL_TOOLS_TEST_SCRATCH="$SCRATCH" sh "$HERE/tests/way-apparmor/guard_test.sh" > "$SCRATCH/apparmor-guard-test.out" 2>&1 || status=$?
grep -v '^guard-test: ok ' "$SCRATCH/apparmor-guard-test.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "the AppArmor guard of the desktop layer's install: refusals, dropped records, the loader's lines (tests/way-apparmor/guard_test.sh, exit status)"

status=0
WL_TOOLS_TEST_SCRATCH="$SCRATCH" python3 -B "$HERE/tests/way-image/scheduler_host_test.py" > "$SCRATCH/scheduler-host-test.out" 2>&1 || status=$?
grep -v '^scheduler-host: ok ' "$SCRATCH/scheduler-host-test.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "the masked timer's file jobs and manager errors (scheduler_host_test.py, exit status)"

# --- 14. the source bundle's offline checks --------------------------------------------------
status=0
prlimit --core=1:1 -- python3 -B "$HERE/tests/way-sources/selftest.py" > "$SCRATCH/sources-test.out" 2>&1 || status=$?
grep '^test_' "$SCRATCH/sources-test.out" | sed 's/^/way-tools:   /'
source_note=''
if grep -q '^test_real_pinned_kernel_series_replay .* skipped ' "$SCRATCH/sources-test.out"; then
    source_note='; real-series replay skipped'
    verdict_skip 'real-series replay'
fi
expect 0 "$status" "source bundle verifier and notices builder${source_note} (tests/way-sources/selftest.py, exit status)"

status=0
WL_TOOLS_TEST_SCRATCH="$SCRATCH" python3 -I -B "$HERE/tests/way-sbom/selftest.py" > "$SCRATCH/sbom-test.out" 2>&1 || status=$?
grep '^test_' "$SCRATCH/sbom-test.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "offline SPDX image inventory and verifier (tests/way-sbom/selftest.py, exit status)"

status=0
WL_TOOLS_TEST_SCRATCH="$SCRATCH" python3 -I -B "$HERE/tests/way-tools/debian_installer_verify_test.py" > "$SCRATCH/debian-installer-verify-test.out" 2>&1 || status=$?
grep -E '^(test_|Ran |OK|FAIL|ERROR)' "$SCRATCH/debian-installer-verify-test.out" | sed 's/^/way-tools:   /' || :
expect 0 "$status" "offline Debian 13 signed installer media verifier (tests/way-tools/debian_installer_verify_test.py, exit status)"

status=0
WL_TOOLS_TEST_SCRATCH="$SCRATCH" python3 -I -B "$HERE/tests/way-tools/preflight_reclaim_test.py" > "$SCRATCH/preflight-reclaim-test.out" 2>&1 || status=$?
grep -E '^(test_|Ran |OK|FAIL|ERROR)' "$SCRATCH/preflight-reclaim-test.out" | sed 's/^/way-tools:   /' || :
expect 0 "$status" "preflight disk-headroom and verified-artifact reclaim guard (tests/way-tools/preflight_reclaim_test.py, exit status)"

status=0
WL_TOOLS_TEST_SCRATCH="$SCRATCH" python3 -I -B "$HERE/tests/way-tools/signed_installer_builder_test.py" > "$SCRATCH/signed-installer-builder-test.out" 2>&1 || status=$?
grep -E '^(test_|Ran |OK|FAIL|ERROR)' "$SCRATCH/signed-installer-builder-test.out" | sed 's/^/way-tools:   /' || :
expect 0 "$status" "signed Debian 13 installer pristine builder invocation and readback verifier (tests/way-tools/signed_installer_builder_test.py, exit status)"

status=0
WL_TOOLS_TEST_SCRATCH="$SCRATCH" python3 -I -B "$HERE/tests/way-tools/signed_installer_admission_test.py" > "$SCRATCH/signed-installer-admission-test.out" 2>&1 || status=$?
grep -E '^(test_|Ran |OK|FAIL|ERROR)' "$SCRATCH/signed-installer-admission-test.out" | sed 's/^/way-tools:   /' || :
expect 0 "$status" "signed Debian 13 installer storage admission and heavy-lane lock guard (tests/way-tools/signed_installer_admission_test.py, exit status)"

status=0
WL_TOOLS_TEST_SCRATCH="$SCRATCH" python3 -I -B "$HERE/tests/way-tools/signed_installer_layer_test.py" > "$SCRATCH/signed-installer-layer-test.out" 2>&1 || status=$?
grep -E '^(test_|Ran |OK|FAIL|ERROR)' "$SCRATCH/signed-installer-layer-test.out" | sed 's/^/way-tools:   /' || :
expect 0 "$status" "signed Debian 13 installer Layer 1 builder preparation and verification (tests/way-tools/signed_installer_layer_test.py, exit status)"

# --- 15. the egress relay ----------------------------------------------------------------------
status=0
WL_TOOLS_TEST_SCRATCH="$SCRATCH" prlimit --core=1:1 timeout 2400 python3 -B "$HERE/tests/way-egress/host_test.py" > "$SCRATCH/egress-test.out" 2>&1 || status=$?
grep -v '^egress-test: ok ' "$SCRATCH/egress-test.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "the egress relay, its connector, its judge and the runner's helper (tests/way-egress/host_test.py, exit status)"

# --- 16. the Debian tool root fetcher ---------------------------------------------------------
status=0
WL_TOOLS_TEST_SCRATCH="$SCRATCH" prlimit --core=1:1 -- python3 -B "$HERE/tests/way-tools/toolroot_test.py" > "$SCRATCH/toolroot-test.out" 2>&1 || status=$?
grep '^test_' "$SCRATCH/toolroot-test.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "the Debian tool root fetcher, package list and env.sh selection (tests/way-tools/toolroot_test.py, exit status)"
status=0
TMPDIR="$SCRATCH" prlimit --core=1:1 -- python3 -B "$HERE/tests/way-tools/compiler_select_test.py" > "$SCRATCH/compiler-select.out" 2>&1 || status=$?
grep -v ': ok ' "$SCRATCH/compiler-select.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "every compiling entry point takes the selected tool root's compilers with nothing set (tests/way-tools/compiler_select_test.py, exit status)"
status=0
WL_TOOLS_TEST_SCRATCH="$SCRATCH" prlimit --core=1:1 -- python3 -B "$HERE/tests/way-tools/toolroot_closure_test.py" > "$SCRATCH/toolroot-closure-test.out" 2>&1 || status=$?
grep '^test_' "$SCRATCH/toolroot-closure-test.out" | sed 's/^/way-tools:   /'
expect 0 "$status" "a program and its libraries copied from the selected tool root only (tests/way-tools/toolroot_closure_test.py, exit status)"

# --- 17. guest suites judged on their guests' lines -------------------------------------------
# Each script listed here passes on its guest's own lines, never on its runner's exit status alone
# (tools/instance/guest-lines.sh). It runs in a root of stand-ins: its payload build, its
# initramfs and its kernel and base selection do nothing, the base gives the instance scratch
# folder, and tools/instance/run-instance.sh and tools/run-vm.sh are one stand-in runner that
# exits 0 unless the case says otherwise. A console of the stand-in is laid out as the hand-over
# leaves one (the kernel's first line, the commitment, the lines, WAY-KMSG-BEGIN, the end line
# that opens the commitment, the power-off), in a new run folder named as the runner names its
# own, unless the case says otherwise.
#
# In one mode of each script (set "full"), the script must fail when its runner:
#   - prints nothing (silent);
#   - prints only its PASS line, with the console it names empty;
#   - names a console that holds a boot but none of the guest's lines (boot), the guest's lines
#     without a hand-over (forged), or every guest line and one failure line of the suite;
#   - writes a line after its PASS line;
#   - names a console that is a symbolic link to a console that holds every guest line;
#   - names a console outside its run folder, or a run folder outside the runner's own folder
#     (the instance scratch folder; local/tmp for tools/run-vm.sh);
#   - for run-instance.sh: names a results folder that is missing or a symbolic link, or gives
#     its time as "PASS in s";
#   - for run-vm.sh: leaves its run's record of reasons missing, a symbolic link, or holding a
#     reason.
# In set "core" it must fail on the silent runner and on the lying ones (boot, forged, the
# failure line). It must give the runner's own status when that is not 0, and in every listed
# mode it passes when the console holds the lines its boots look for.
#
# The helper itself, on a probe suite of its own (guest_lines_probe below), fails a run folder
# that was there before the boot or that an earlier boot passed on, one that is a symbolic link,
# is not named as the runner names its own or by another process's PID, "results in <run>/.",
# a console with a second link, a guest line found on a console whose WAY-KMSG-BEGIN follows
# the commitment at once (no test output), a guest line found more often than given, a failure marker in
# the middle of a line, guest lines out of order, a console without the hand-over, with an end
# line that does not open the commitment or gives the test's status as not 0, the guest's lines
# only outside the test's output, a run of tools/run-vm.sh without this invocation's record of
# reasons, and a boot without INSTANCE_SCRATCH; besides the refusals it already made.
#
# script, mode (- for none; its arguments parted by commas; @<name> a new folder <root>/<name>),
# its runner, the name its verdict lines begin with (an extended regular expression, _ for a
# space), the PASS lines of a pass, the set of stand-ins (full, core or pass)
GUEST_LINES_CASES='tests/way-auditlog/run.sh - instance way-auditlog 1 full
tests/way-auditquote/run.sh - instance way-auditquote 5 full
tests/way-agentic/run.sh - instance way-agentic 1 full
tests/way-w1/run.sh - instance way-w1 1 full
tests/way-apparmor/run.sh - vm way-apparmor 1 full
tests/way-audit/run.sh normal vm way-audit 1 full
tests/way-audit/run.sh tamper vm way-audit 1 pass
tests/way-audit/run.sh notpm vm way-audit 1 pass
tests/way-consent/run.sh normal vm way-consent 1 full
tests/way-consent/run.sh audit vm way-consent 1 pass
tests/way-consent/run.sh off vm way-consent 1 pass
tests/way-decide/run.sh - vm way-decide 1 full
tests/way-lsm/run.sh normal vm way-lsm 1 full
tests/way-lsm/run.sh kunit vm way-lsm 1 pass
tests/way-lsm/run.sh off vm way-lsm 1 pass
tests/way-lsm/run.sh routes vm way-lsm 1 pass
tests/way-lsmorder/run.sh product vm way-lsmorder 1 full
tests/way-lsmorder/run.sh all vm way-lsmorder 3 pass
tests/way-store/run.sh - vm way-store 1 full
tests/way-engine/run.sh test vm way-engine 1 full
tests/way-engine/run.sh measure vm way-engine 1 core
tests/way-agentic/w1.sh - instance way-agentic-w1 1 core
tests/way-image/services.sh - instance way-image_services 1 core
tests/way-apparmor/guard.sh - instance way-apparmor-guard 1 core
tests/way-ask/instance.sh - instance way-ask-instance 1 core
tests/way-auditquote/race.sh - instance way-auditquote-race 1 core
tests/way-auditquote/replay.sh - instance way-auditquote-replay 1 core
tests/way-debpin/run.sh layer,1 instance way-debpin:_layer_1 1 core
tests/way-debpin/run.sh gate instance way-debpin:_gate 1 pass
tests/way-debpin/run.sh install,1 instance way-debpin:_install_1 1 core
tests/way-interface/guest.sh - instance way-interface-guest 1 core
tests/way-lsmorder/instance.sh - instance way-lsmorder-instance 1 core
tests/way-phrase/protocol-run.sh - instance way-phrase-protocol 1 core
tests/way-prompt/kiosk-control.sh - instance kiosk_control 1 core
tests/way-prompt/provision-layer.sh - instance provision-layer 1 core
tests/way-seats/admin-run.sh - instance way-seats-admin 1 core
tests/way-seats/system-run.sh - instance way-seats-system 1 core
tests/way-redteam5/regressions.py @rt5 vm baseline_[a-z]+_[a-z]+ 3 core
tools/boot-packages.sh - instance boot-packages 1 core
tests/way-sched/run.sh test vm way-sched 1 full
tests/way-sched/run.sh measure vm way-sched 1 core
tests/way-sak/run.sh - instance way-sak 1 core'
# The suite's failure marker, by its script.
guest_lines_failed() {
    case $1 in
    tests/way-audit/*) echo 'WAY-AUDITTEST FAILED' ;;
    tests/way-lsm/*) echo 'WAY-LSMTEST FAILED' ;;
    probe) echo 'WAY-PROBE FAILED' ;;
    tests/way-agentic/w1.sh|tests/way-image/services.sh) echo 'WAY-W1 FAILED' ;;
    tests/way-apparmor/guard.sh) echo 'WAY-AAGUARD FAILED' ;;
    tests/way-ask/instance.sh) echo 'WAY-ASK unexpected answer' ;;
    tests/way-debpin/run.sh) echo 'WAY-GATE FAILED' ;;
    tests/way-interface/guest.sh) echo 'WAY-IFACE FAILED' ;;
    tests/way-prompt/kiosk-control.sh) echo 'WAY-KIOSK-CONTROL FAILED' ;;
    tests/way-prompt/provision-layer.sh) echo 'WAY-KIOSK-LAYER FAILED' ;;
    tests/way-redteam5/regressions.py) echo 'WAY-LSMTEST FAILED' ;;
    tools/boot-packages.sh) echo 'WAY-BOOTPACKAGES FAILED' ;;
    *) s=${1#tests/way-}; s=${s%%/*}; printf 'WAY-%s FAILED\n' "$(printf '%s' "$s" | tr a-z A-Z)" ;;
    esac
}
# The tests of tests/way-audit/guest/main.c that run in a mode, read from its table.
guest_lines_audit() {
    awk -v mode="$1" '
        /^[ \t]*TEST\(t_/ {
            line = $0
            sub(/^[ \t]*TEST\(t_/, "", line); sub(/\),[ \t]*$/, "", line)
            name = line; sub(/,.*/, "", name)
            modes = line; sub(/^[^,]*,[ \t]*/, "", modes)
            if (modes == "ALL") set = " normal tamper notpm "
            else if (modes == "TPM") set = " normal tamper "
            else if (modes == "ALL & ~(1 << MODE_TAMPER)") set = " normal notpm "
            else if (modes == "1 << MODE_NOTPM") set = " notpm "
            else if (modes == "1 << MODE_TAMPER") set = " tamper "
            else { print "unknown modes: " modes > "/dev/stderr"; exit 1 }
            if (index(set, " " mode " ")) { n++; print "WAY-AUDITTEST ok " name }
        }
        END { print "WAY-AUDITTEST " n " tests, 0 failed" }' "$HERE/tests/way-audit/guest/main.c"
}
# The consoles of the scripts converted last, as their guests print them (taken from real
# passing consoles, but for kiosk-control.sh, tools/boot-packages.sh and the measures of the engine
# and of way-sched, which have none on record in the hand-over's form and follow their guests'
# code; way-sched's test without its WAY-SAMPLES and WAY-SCORE lines).
GUEST_LINES_CONSOLES=$(cat <<'CONSOLES'
== tests/way-agentic/w1.sh -
WAY-W1 PASS real card, approval, redemption, systemd restart and repeated poll
WAY-W1 PASS agent identity, forged rights, device authority and Landlock isolation
WAY-W1 PASS TasksMax refuses fork at the cgroup boundary
WAY-W1 PASS MemoryMax kills the allocation worker; supervisor survives
WAY-W1 PASS Way refuses module, BPF, cross-principal signal/trace with root capabilities
WAY-W1 PASS trusted negative controls succeed
WAY-W1 PASS unapproved, foreign-requester and replay redemption refused; executor remains closed
WAY-W1 PASS chain contains all transitions and refusal kinds; records=83
WAY-W1 PASS full instance gate; TPM VERIFIED
== tests/way-image/services.sh -
WAY-W1 PASS real card, approval, redemption, systemd restart and repeated poll
WAY-W1 PASS agent identity, forged rights, device authority and Landlock isolation
WAY-W1 PASS TasksMax refuses fork at the cgroup boundary
WAY-W1 PASS MemoryMax kills the allocation worker; supervisor survives
WAY-W1 PASS Way refuses module, BPF, cross-principal signal/trace with root capabilities
WAY-W1 PASS trusted negative controls succeed
WAY-W1 PASS unapproved, foreign-requester and replay redemption refused; executor remains closed
WAY-W1 PASS chain contains all transitions and refusal kinds; records=83
WAY-W1 PASS full instance gate; TPM VERIFIED
== tests/way-apparmor/guard.sh -
WAY-AAGUARD ok a good profile loads: aa_perms accepted bytes=5761
WAY-AAGUARD ok the guard passes an accepted load
WAY-AAGUARD ok the guard counted the load
WAY-AAGUARD ok the kernel refuses the broken profile: aa_perms refused errno=71 (Protocol error) bytes=2365
WAY-AAGUARD ok the guard fails a refused load
WAY-AAGUARD ok the guard names the refused profile
WAY-AAGUARD ok the guard counted the refusal
WAY-AAGUARD ok the loader rejects the broken source: AppArmor parser error for /tmp/tmp.JxaZZWtp3D.profile in profile /tmp/tmp.JxaZZWtp3D.profile at line 3: syntax error, unexpected TOK_ID, expecting TOK_MODE
WAY-AAGUARD ok the guard fails on the loader's line
WAY-AAGUARD ok the guard shows the loader's line
WAY-AAGUARD ok the kernel refused nothing, the loader failed once
WAY-AAGUARD ok the guard passes a clean install log
WAY-AAGUARD ok the guard's probe records are in the kernel log
WAY-AAGUARD ok journald's missed-messages record is catalogued here (systemd 257 (257.13-1~deb13u1))
WAY-AAGUARD ok journald's binary writes the missed-messages record: "Missed %lu kernel messages"
WAY-AAGUARD ok an honest missed-messages query that matches nothing writes nothing to its error stream (status 0)
WAY-AAGUARD checks failed=0
== tests/way-ask/instance.sh -
WAY-ASK no-provider mode through systemd and ordinary-user bash: PASS
WAY-ASK requester identity from kernel and mode label: PASS
WAY-ASK setup socket root:wayuser 0660, active, no pkexec: PASS
WAY-ASK second user and agent principals refused the direct helper: PASS
WAY-ASK signal 2 restored terminal echo: PASS
WAY-ASK signal 3 restored terminal echo: PASS
WAY-ASK signal 10 restored terminal echo: PASS
WAY-ASK core pipe fired for dumpable same-account control: PASS
WAY-ASK core pipe did not fire for non-dumpable setup: PASS
WAY-ASK signal 11 restored terminal echo: PASS
WAY-ASK direct root setup and removal, exec-traced, actor uid 0: PASS
WAY-ASK control: root holding only the session rights is refused its first record: PASS
WAY-ASK a second user and a separate-uid agent cannot connect (socket mode): PASS
WAY-ASK agents of the owner's uid refused (minted in place: by the service): PASS
WAY-ASK root through the socket refused (the owner only): PASS
WAY-ASK the owner without a local active session: polkit says no, no prompt, no record: PASS
WAY-ASK every refusal named in the service journal, no input in it: PASS
WAY-ASK the owner set a key through the service: records exact, service as subject, owner as actor, key private, broker answering: PASS
WAY-ASK replace, then Ctrl+C at the key prompt: unchanged, echo back: PASS
WAY-ASK client or service killed at the key prompt: echo back, no change, lock free: PASS
WAY-ASK a held connection and 250 refused connections in a burst leave setup available: PASS
WAY-ASK the service's children (pkcheck, the validator, systemctl): no capability, no Way right, emit, network and write refused, no key in their arguments or environment: PASS
WAY-ASK without CAP_CHOWN the service changes nothing: PASS
WAY-ASK without CAP_DAC_OVERRIDE the service changes nothing: PASS
WAY-ASK without CAP_FOWNER the service changes nothing: PASS
WAY-ASK without CAP_AUDIT_WRITE the service changes nothing: PASS
WAY-ASK the owner removed the provider through the service: records exact, not configured: PASS
WAY-ASK second-user readable-file scan: PASS files=7141
WAY-ASK no key in the journal, the audit chain or a second user's readable files: PASS
WAY-ASK guest setup service suite: PASS (26s)
WAY-ASK clean stop: PASS
== tests/way-auditquote/race.sh -
WAY-AUDITQUOTE PASS delayed kernel anchor remained fully quoted
== tests/way-auditquote/replay.sh -
WAY-AUDITQUOTE PASS source boot quoted before replay
--
WAY-AUDITQUOTE replayed forged event and signed 4 new TPM quotes
WAY-AUDITQUOTE GAP permissive boot replay received quoted verdict
--
WAY-AUDITQUOTE GAP returned Way boot accepted rewritten quoted history
== tests/way-debpin/run.sh layer,1
WAY-GATE os=Debian GNU/Linux 13 (trixie) kernel=7.3.4-way+
WAY-GATE ok kernel release ends in -way+
WAY-GATE ok payload runs as root
WAY-GATE ok multi-user.target is active
WAY-GATE ok the default target is active
WAY-GATE ok AppArmor is enabled
WAY-GATE ok a module of this kernel loads by name
WAY-GATE ok the module is in /proc/modules after the load
WAY-GATE ok a built-in is known as such
WAY-GATE ok the results disk is writable
WAY-GATE profiles=106
== tests/way-debpin/run.sh gate
WAY-GATE os=Debian GNU/Linux 13 (trixie) kernel=7.3.4-way+
WAY-GATE ok kernel release ends in -way+
WAY-GATE ok payload runs as root
WAY-GATE ok multi-user.target is active
WAY-GATE ok the default target is active
WAY-GATE ok AppArmor is enabled
WAY-GATE ok a module of this kernel loads by name
WAY-GATE ok the module is in /proc/modules after the load
WAY-GATE ok a built-in is known as such
WAY-GATE ok the results disk is writable
WAY-GATE profiles=106
== tests/way-debpin/run.sh install,1
WAY-GATE os=Debian GNU/Linux 13 (trixie) kernel=7.3.4-way+
WAY-GATE ok kernel release ends in -way+
WAY-GATE ok payload runs as root
WAY-GATE ok multi-user.target is active
WAY-GATE ok the default target is active
WAY-GATE ok AppArmor is enabled
WAY-GATE ok a module of this kernel loads by name
WAY-GATE ok the module is in /proc/modules after the load
WAY-GATE ok a built-in is known as such
WAY-GATE ok the results disk is writable
WAY-GATE profiles=106
WAY-DEBPIN image-keyring dpkg-verify=clean
WAY-DEBPIN installed 5 packages
== tests/way-interface/guest.sh -
WAY-IFACE ok the shipping gate serves ping at version 2
WAY-IFACE ok the shipping gate lists its verbs
WAY-IFACE ok the shipping gate answers an observe verb (status=-4)
WAY-IFACE ok the client built the old way is refused (ping: version mismatch)
WAY-IFACE ok the client built the old way is refused (list: version mismatch)
WAY-IFACE ok the client built the old way is refused (observe: version mismatch)
WAY-IFACE PASS the independent client is served by the gate as shipped
== tests/way-lsmorder/instance.sh -
WAY-LSMORDER ok lsm_order
WAY-LSMORDER ok attr_current_is_the_profile
WAY-LSMORDER ok user_avc_has_the_profile_as_subject
WAY-LSMORDER ok signal_info_has_the_profile
WAY-LSMORDER ok audit_config_changes_are_allowed
WAY-LSMORDER ok obj_pid_has_the_profile
WAY-LSMORDER ok no_audit_context_errors_in_the_boot
WAY-LSMORDER 0 failed, 0 not probed
== tests/way-phrase/protocol-run.sh -
WAY-PHRASE PASS hardened unit, inner spaces accepted, all spaces refused, direct empty-password refusal, peer uid, agent isolation, file mode, stale cleanup, PAM lockout
== tests/way-prompt/kiosk-control.sh -
WAY-KIOSK-CONTROL PASS check refused lingering: kiosk-session: FAIL a stand-in reason
WAY-KIOSK-CONTROL PASS check refused a drop-in name with a backslash: kiosk-session: FAIL a stand-in reason
WAY-KIOSK-CONTROL PASS check refused a drop-in name with a space: kiosk-session: FAIL a stand-in reason
WAY-KIOSK-CONTROL PASS check refused a malformed desktop record: kiosk-session: FAIL a stand-in reason
WAY-KIOSK-CONTROL PASS check refused wayuser in video: kiosk-session: FAIL a stand-in reason
WAY-KIOSK-CONTROL PASS session-control refused the card: a static device group
WAY-KIOSK-CONTROL PASS wayland-only refused an installed X server package: X server or X session packages installed: xserver-xorg-core
WAY-KIOSK-CONTROL PASS wayland-only refused a held X server package: X server or X session packages installed: xserver-xorg-core
WAY-KIOSK-CONTROL PASS wayland-only refused a package providing xserver: packages providing an X server: way-control-x
WAY-KIOSK-CONTROL PASS wayland-only refused an X server program: X server program /usr/bin/Xorg
WAY-KIOSK-CONTROL PASS wayland-only refused a later line that turns Xorg on: sets XorgEnable to something but false
WAY-KIOSK-CONTROL PASS wayland-only refused no login manager file: cannot be read
WAY-KIOSK-CONTROL PASS the control-group reader refused '/'
WAY-KIOSK-CONTROL PASS the control-group reader refused ''
WAY-KIOSK-CONTROL PASS without the interposer the probe sees an X server and fails
WAY-KIOSK-CONTROL PASS with the interposer: no X display, socket or process
WAY-KIOSK-CONTROL PASS check refused a drop-in written while the kiosk runs: kiosk-session: FAIL a stand-in reason
WAY-KIOSK-CONTROL PASS the probe refused an effective-uid process outside the kiosk: AssertionError: a stand-in
WAY-KIOSK-CONTROL PASS the probe refused a second session running a program named cage: AssertionError: a stand-in
WAY-KIOSK-CONTROL PASS the probe refused a program inside the kiosk scope that is neither cage nor the card: AssertionError: a stand-in
WAY-KIOSK-CONTROL PASS with a user manager for the kiosk account the probe fails
== tests/way-prompt/provision-layer.sh -
WAY-KIOSK-LAYER PASS class=user mask=/dev/null systemd 257 (257.13-1~deb13u1)
== tests/way-seats/admin-run.sh -
WAY-SEATS PASS admin add-user, invalid name, rollback
WAY-SEATS PASS nomination switch, SAK hold, kiosk races, timeout restore, greeter takeover, desktop binding, and distinct missing/unavailable/slow phrase states plus helper transitions
== tests/way-seats/system-run.sh -
WAY-SEATS PASS B nominated; sandboxed loop; confined system trigger minted as 61112; no B card or restart; TPM chain
== tests/way-engine/run.sh measure
WAY-MEASURE cpus=4 passes=1 seconds=1 preempt=full (lazy) 
WAY-BENCH model=sched-trained params=5 rows=1 slice=4096 pauses=0 calls=2352800 min_ns=92 p50_ns=92 p99_ns=108 max_ns=159
WAY-HARM-PASS pass=1 slice=4096 policy=other
WAY-HARM model=sched-trained params=5 policy=other load=idle slice=4096 cpus=4 samples=4000 p50_ns=10765 p99_ns=39827 max_ns=1360684 overruns=1 load_calls_per_s=0
WAY-HARM-PASS pass=1 slice=4096 policy=fifo
WAY-HARM model=sched-trained params=5 policy=fifo load=idle slice=4096 cpus=4 samples=4000 p50_ns=10765 p99_ns=39827 max_ns=1360684 overruns=1 load_calls_per_s=0
WAY-HARM-PASS pass=1 slice=0 policy=other
WAY-HARM model=sched-trained params=5 policy=other load=idle slice=0 cpus=4 samples=4000 p50_ns=10765 p99_ns=39827 max_ns=1360684 overruns=1 load_calls_per_s=0
WAY-HARM-PASS pass=1 slice=0 policy=fifo
WAY-HARM model=sched-trained params=5 policy=fifo load=idle slice=0 cpus=4 samples=4000 p50_ns=10765 p99_ns=39827 max_ns=1360684 overruns=1 load_calls_per_s=0
WAY-HARM-PASS pass=sweep slice=256 policy=other
WAY-HARM model=mlp-4m params=4000000 policy=other load=engine slice=256 cpus=4 samples=4000 p50_ns=10765 p99_ns=39827 max_ns=1360684 overruns=1 load_calls_per_s=100
WAY-HARM-PASS pass=sweep slice=1024 policy=other
WAY-HARM model=mlp-4m params=4000000 policy=other load=engine slice=1024 cpus=4 samples=4000 p50_ns=10765 p99_ns=39827 max_ns=1360684 overruns=1 load_calls_per_s=100
WAY-HARM-PASS pass=sweep slice=4096 policy=other
WAY-HARM model=mlp-4m params=4000000 policy=other load=engine slice=4096 cpus=4 samples=4000 p50_ns=10765 p99_ns=39827 max_ns=1360684 overruns=1 load_calls_per_s=100
WAY-HARM-PASS pass=sweep slice=16384 policy=other
WAY-HARM model=mlp-4m params=4000000 policy=other load=engine slice=16384 cpus=4 samples=4000 p50_ns=10765 p99_ns=39827 max_ns=1360684 overruns=1 load_calls_per_s=100
WAY-HARM-PASS pass=sweep slice=65536 policy=other
WAY-HARM model=mlp-4m params=4000000 policy=other load=engine slice=65536 cpus=4 samples=4000 p50_ns=10765 p99_ns=39827 max_ns=1360684 overruns=1 load_calls_per_s=100
WAY-HARM-PASS pass=sweep slice=262144 policy=other
WAY-HARM model=mlp-4m params=4000000 policy=other load=engine slice=262144 cpus=4 samples=4000 p50_ns=10765 p99_ns=39827 max_ns=1360684 overruns=1 load_calls_per_s=100
WAY-HARM-PASS pass=sweep slice=1048576 policy=other
WAY-HARM model=mlp-4m params=4000000 policy=other load=engine slice=1048576 cpus=4 samples=4000 p50_ns=10765 p99_ns=39827 max_ns=1360684 overruns=1 load_calls_per_s=100
WAY-HARM-PASS pass=sweep slice=0 policy=other
WAY-HARM model=mlp-4m params=4000000 policy=other load=engine slice=0 cpus=4 samples=4000 p50_ns=10765 p99_ns=39827 max_ns=1360684 overruns=1 load_calls_per_s=100
== tests/way-redteam5/regressions.py @rt5
WAY-LSMTEST ok no_test_code_in_image
WAY-LSMTEST 32 tests, 0 failed
--
WAY-AUDITTEST ok the_normal_image_has_no_way_to_tamper
WAY-AUDITTEST ok chain_starts_with_a_start_record
WAY-AUDITTEST ok mint_is_recorded
WAY-AUDITTEST ok refused_mint_is_recorded
WAY-AUDITTEST ok drop_is_recorded
WAY-AUDITTEST ok each_refusal_is_recorded
WAY-AUDITTEST ok delegated_refusal_names_the_agent
WAY-AUDITTEST ok user_record_carries_the_kernels_view_of_its_writer
WAY-AUDITTEST ok user_record_of_an_agent_names_the_agent
WAY-AUDITTEST ok unprivileged_agent_emits_with_its_way_right
WAY-AUDITTEST ok writing_needs_the_right
WAY-AUDITTEST ok reading_needs_the_right
WAY-AUDITTEST ok malformed_requests_are_refused
WAY-AUDITTEST ok chain_verifies
WAY-AUDITTEST ok without_a_tpm_the_chain_says_unanchored
WAY-AUDITTEST ok flood_is_bounded_and_counted
WAY-AUDITTEST ok a_writer_over_its_limit_is_told
WAY-AUDITTEST ok one_users_agents_leave_other_users_alone
WAY-AUDITTEST ok old_records_leave_the_ring_and_the_chain_goes_on
WAY-AUDITTEST 19 tests, 0 failed
--
WAY-CONSENT ok real_chain_hashes (102 records)
WAY-CONSENT 10 tests, 0 failed
== tools/boot-packages.sh -
WAY-BOOTPACKAGES reader signatures.py sha256=0000000000000000000000000000000000000000000000000000000000000000
WAY-BOOTPACKAGES architectures native=amd64 foreign=none
WAY-BOOTPACKAGES indexes=4 stanzas=1700 packages=1600
WAY-BOOTPACKAGES examine versions=200 (no file list: 3) bytes=123456
WAY-BOOTPACKAGES examined 200 of 200
WAY-BOOTPACKAGES answer=40 kernel=2 signed-efi=3 unexamined=0 info=5
WAY-BOOTPACKAGES done
== tests/way-sched/run.sh test
WAY-BOOT kernel=7.3.4-way+
WAY-LSM capability,landlock,yama,ipe,way,apparmor,bpf,ima
WAY-RUST 1
WAY-TASK ext.enabled=1
WAY-SWITCH ops=simple state=enabled
WAY-MEASURE mode=simple pass=0 seconds=1 samples=200 p50_ns=10329633 p99_ns=20328917 max_ns=20331902 late=152 batch=26331 inference=472758
WAY-TASK ext.enabled=0
WAY-SWITCH state=disabled fair=restored
WAY-WEIGHTS invalid inputs refused
WAY-TASK ext.enabled=1
WAY-SWITCH ops=way state=enabled
WAY-MEASURE mode=shadow pass=0 seconds=2 samples=400 p50_ns=1786109 p99_ns=2790091 max_ns=2828283 late=0 batch=51892 inference=943144
WAY-TASK ext.enabled=0
WAY-SWITCH state=disabled fair=restored
WAY-SCHED mode=shadow decisions=1 chosen=0 enqueues=0,0,2 boosted=0,0,0 choices=1,0,0
WAY-SCHED mode=shadow decisions=10 chosen=1 enqueues=78,0,183 boosted=0,0,0 choices=7,3,0
WAY-SCHED mode=shadow decisions=20 chosen=1 enqueues=244,188,375 boosted=0,0,0 choices=7,13,0
WAY-SCHED mode=shadow decisions=30 chosen=1 enqueues=412,388,560 boosted=0,0,0 choices=7,23,0
WAY-SCHED mode=shadow decisions=31 chosen=1 enqueues=422,400,596 boosted=0,0,0 choices=7,24,0
WAY-SCHED-EXIT kind=64
WAY-TASK ext.enabled=1
WAY-SWITCH ops=way state=enabled
WAY-MEASURE mode=active pass=0 seconds=2 samples=400 p50_ns=1687583 p99_ns=2691420 max_ns=2711684 late=0 batch=51750 inference=943859
WAY-TASK ext.enabled=0
WAY-SWITCH state=disabled fair=restored
WAY-SCHED mode=active decisions=1 chosen=0 enqueues=0,0,2 boosted=0,0,0 choices=1,0,0
WAY-SCHED mode=active decisions=10 chosen=1 enqueues=81,0,181 boosted=26,0,0 choices=6,4,0
WAY-SCHED mode=active decisions=19 chosen=1 enqueues=248,183,367 boosted=26,183,0 choices=6,13,0
WAY-SCHED mode=active decisions=29 chosen=1 enqueues=415,383,554 boosted=26,383,0 choices=6,23,0
WAY-SCHED mode=active decisions=31 chosen=1 enqueues=430,400,591 boosted=26,400,0 choices=6,25,0
WAY-SCHED-EXIT kind=64
WAY-TASK ext.enabled=1
WAY-SWITCH ops=way state=enabled
WAY-MEASURE mode=rank pass=0 seconds=2 samples=400 p50_ns=1536906 p99_ns=2540829 max_ns=2572603 late=0 batch=52148 inference=944682
WAY-TASK ext.enabled=0
WAY-SWITCH state=disabled fair=restored
WAY-SCHED mode=shadow decisions=1 chosen=0 enqueues=0,0,1 boosted=0,0,0 choices=1,0,0
WAY-SCHED mode=shadow decisions=9 chosen=0 enqueues=77,0,181 boosted=0,0,0 choices=9,0,0
WAY-SCHED mode=shadow decisions=19 chosen=0 enqueues=246,188,368 boosted=0,0,0 choices=19,0,0
WAY-SCHED mode=shadow decisions=29 chosen=0 enqueues=413,388,554 boosted=0,0,0 choices=29,0,0
WAY-SCHED mode=shadow decisions=30 chosen=0 enqueues=423,400,589 boosted=0,0,0 choices=30,0,0
WAY-SCHED-EXIT kind=64
WAY-TASK ext.enabled=1
WAY-SWITCH ops=way state=enabled
WAY-MEASURE mode=reverse pass=0 seconds=2 samples=400 p50_ns=1040851 p99_ns=2045971 max_ns=2069264 late=0 batch=51657 inference=941790
WAY-TASK ext.enabled=0
WAY-SWITCH state=disabled fair=restored
WAY-SCHED mode=shadow decisions=1 chosen=2 enqueues=0,0,1 boosted=0,0,0 choices=0,0,1
WAY-SCHED mode=shadow decisions=10 chosen=2 enqueues=76,1,183 boosted=0,0,0 choices=0,0,10
WAY-SCHED mode=shadow decisions=20 chosen=2 enqueues=242,189,371 boosted=0,0,0 choices=0,0,20
WAY-SCHED mode=shadow decisions=30 chosen=2 enqueues=410,389,556 boosted=0,0,0 choices=0,0,30
WAY-SCHED mode=shadow decisions=31 chosen=2 enqueues=422,401,586 boosted=0,0,0 choices=0,0,31
WAY-SCHED-EXIT kind=64
WAY-TASK ext.enabled=1
WAY-SWITCH ops=way state=enabled
WAY-MEASURE mode=tied pass=0 seconds=2 samples=400 p50_ns=1435050 p99_ns=2436363 max_ns=2448535 late=0 batch=52179 inference=951622
WAY-TASK ext.enabled=0
WAY-SWITCH state=disabled fair=restored
WAY-SCHED mode=shadow decisions=1 chosen=0 enqueues=0,0,1 boosted=0,0,0 choices=1,0,0
WAY-SCHED mode=shadow decisions=10 chosen=0 enqueues=81,0,189 boosted=0,0,0 choices=10,0,0
WAY-SCHED mode=shadow decisions=20 chosen=0 enqueues=249,191,374 boosted=0,0,0 choices=20,0,0
WAY-SCHED mode=shadow decisions=30 chosen=0 enqueues=415,391,559 boosted=0,0,0 choices=30,0,0
WAY-SCHED mode=shadow decisions=31 chosen=0 enqueues=423,400,592 boosted=0,0,0 choices=31,0,0
WAY-SCHED-EXIT kind=64
WAY-TASK ext.enabled=1
WAY-SWITCH ops=way_broken state=enabled
WAY-MEASURE mode=contain-error pass=0 seconds=5 samples=1000 p50_ns=56860 p99_ns=78229199 max_ns=83227236 late=174 batch=129188 inference=2361153
WAY-CONTAIN mode=error kind=1024
WAY-TASK ext.enabled=0
WAY-SWITCH mode=error state=disabled fair=restored
WAY-MEASURE mode=recovered-error pass=0 seconds=1 samples=200 p50_ns=56590 p99_ns=2102060 max_ns=4933319 late=0 batch=25873 inference=471895
WAY-TASK ext.enabled=1
WAY-SWITCH ops=way_broken state=enabled
WAY-MEASURE mode=contain-stall pass=0 seconds=5 samples=1000 p50_ns=58623 p99_ns=904531761 max_ns=954526952 late=378 batch=104302 inference=1905660
WAY-CONTAIN mode=stall kind=1026
WAY-STALL caught=1.022s watchdog=1000ms
WAY-TASK ext.enabled=0
WAY-SWITCH mode=stall state=disabled fair=restored
WAY-MEASURE mode=recovered-stall pass=0 seconds=1 samples=200 p50_ns=56891 p99_ns=2108242 max_ns=4832080 late=0 batch=25067 inference=457091
WAY-SCHED all checks passed
WAY-TEST exit=0
== tests/way-sched/run.sh measure
WAY-TASK ext.enabled=1
WAY-SWITCH ops=simple state=enabled
WAY-MEASURE mode=simple pass=0 seconds=1 samples=200 p50_ns=10377790 p99_ns=20378471 max_ns=20384009 late=153 batch=15357 inference=226119
WAY-TASK ext.enabled=0
WAY-SWITCH state=disabled fair=restored
WAY-MEASURE mode=default pass=1 seconds=1 samples=200 p50_ns=60123 p99_ns=120456 max_ns=130789 late=0 batch=15000 inference=0
WAY-TASK ext.enabled=1
WAY-SWITCH ops=way state=enabled
WAY-MEASURE mode=shadow pass=1 seconds=1 samples=200 p50_ns=1488188 p99_ns=2504823 max_ns=2637339 late=0 batch=30720 inference=465888
WAY-TASK ext.enabled=0
WAY-SWITCH state=disabled fair=restored
WAY-SCHED mode=shadow decisions=9 chosen=1 enqueues=83,1,176 boosted=0,0,0 choices=6,3,0
WAY-SCHED-EXIT kind=64
WAY-TASK ext.enabled=1
WAY-SWITCH ops=way state=enabled
WAY-MEASURE mode=active pass=1 seconds=1 samples=200 p50_ns=1458079 p99_ns=2479830 max_ns=2582310 late=0 batch=43231 inference=648415
WAY-TASK ext.enabled=0
WAY-SWITCH state=disabled fair=restored
WAY-SCHED mode=active decisions=9 chosen=1 enqueues=80,2,170 boosted=4,0,0 choices=6,3,0
WAY-SCHED-EXIT kind=64
WAY-SCHED all checks passed
== tests/way-sak/run.sh -
WAY-SAK overview-at-start true
WAY-SAK RUNTIME begin
WAY-SAK RUNTIME shipped limits: card 3min, attention 1min
WAY-SAK RUNTIME card denied and desktop restored
WAY-SAK RUNTIME attention desktop restored
WAY-SAK RUNTIME PASS both kiosk deadlines
CONSOLES
)
# The guest's lines of all of a script's boots in a mode, in the order its guest prints them,
# for the console of the passing case; a line "--" ends one boot's lines where boots print the
# same line.
guest_lines_of() {
    case $1 in
    probe) printf '%s\n' 'WAY-PROBE ok first' 'WAY-PROBE ok second' 'WAY-PROBE 2 checks, 0 failed' ;;
    tests/way-auditlog/run.sh) printf '%s\n' \
        'WAY-AUDITLOG PASS collector holds exactly AUDIT_READ' \
        'WAY-AUDITLOG PASS live verifier waits for collector and times out when stopped' \
        'WAY-AUDITLOG PASS way-audit-check returns the verifier status (3 lag, 1 refusal, 1 failed dump) and shows its reasons' \
        'WAY-AUDITLOG PASS ordinary user and agent cannot write or unlink log' \
        'WAY-AUDITLOG PASS root alter detected' 'WAY-AUDITLOG PASS root rehash detected' \
        'WAY-AUDITLOG PASS root forge detected' 'WAY-AUDITLOG PASS root truncate detected' \
        'WAY-AUDITLOG PASS way-audit-check returns 2 with the reasons of an incomplete journal' \
        'WAY-AUDITLOG PASS wrap, restart, tamper, permissions and torn append; ready for second boot' \
        'WAY-AUDITLOG PASS prior records survived power cycle and new boot linked them' \
        'WAY-AUDITLOG PASS exact kernel drops=9900 and explicit overwritten records=1772' \
        'WAY-AUDITLOG PASS instance audit journal gate' ;;
    tests/way-auditquote/run.sh) printf '%s\n' \
        'WAY-AUDITQUOTE PASS forge refused' 'WAY-AUDITQUOTE PASS other-key refused' \
        'WAY-AUDITQUOTE PASS replay refused' 'WAY-AUDITQUOTE PASS wrong-nonce refused' \
        'WAY-AUDITQUOTE PASS first boot quotes and tamper refusals' \
        'WAY-AUDITQUOTE PASS persistent TPM key and two quoted boots' \
        'WAY-AUDITQUOTE PASS key change, CreatePrimary refusal, PCR13 mismatch and shutdown records' \
        'WAY-AUDITQUOTE PASS normal-reset first boot without TPM2_Shutdown' \
        'WAY-AUDITQUOTE PASS normal-reset resetCount 1 -> 2 verdict=0' \
        'WAY-AUDITQUOTE PASS powerloss-reset first boot without TPM2_Shutdown' \
        'WAY-AUDITQUOTE PASS powerloss-reset resetCount 1 -> 2 verdict=0' \
        'WAY-AUDITQUOTE PASS restart-reset first boot ended with TPM2_Shutdown(STATE)' \
        'WAY-AUDITQUOTE PASS restart-reset resetCount 1 -> 1 verdict=2' \
        'WAY-AUDITQUOTE PASS orphan PCRS reload, further checkpoints and shutdown' ;;
    tests/way-agentic/run.sh) printf '%s\n' \
        'WAY-AGENTIC PASS questions and hostile input execute nothing' \
        'WAY-AGENTIC PASS ai exact action; real card; root requester; one systemd restart' \
        'WAY-AGENTIC PASS unprivileged system event stopped at rights check' \
        'WAY-AGENTIC PASS real failing unit; authenticated event; root runbook card; rate limit; one effect' \
        'WAY-AGENTIC PASS native audit refusal burst starts audited telemetry runbook' \
        'WAY-AGENTIC PASS real PSI held above 10.0 for 65 s; one effect; cooldown; fall and rise re-armed once' \
        'WAY-AGENTIC PASS two private triggers, cross-user denial, own card, confinement, durable rates and scoped native/PSI events' \
        'WAY-AGENTIC PASS all steps and refusals on kernel chain; TPM VERIFIED' \
        'WAY-AGENTIC PASS reboot retained rate limit with new boot linkage' \
        'WAY-AGENTIC PASS two user rate states retain cooldown across reboot' ;;
    tests/way-w1/run.sh) printf '%s\n' \
        'WAY-W1 PASS real card, approval, redemption, systemd restart and repeated poll' \
        'WAY-W1 PASS full instance gate; TPM VERIFIED' ;;
    tests/way-apparmor/run.sh) printf '%s\n' 'WAY-APPARMOR ok apparmor_is_on' 'WAY-APPARMOR ok kunit_suite_passed' \
        'WAY-APPARMOR ok rename_cut_is_not_listed' 'WAY-APPARMOR checks failed=0' ;;
    tests/way-audit/run.sh) guest_lines_audit "$2" ;;
    tests/way-consent/run.sh) case $2 in
        off) printf '%s\n' 'WAY-CONSENT ok absent_when_lsm_disabled' ;;
        audit) printf '%s\n' 'WAY-CONSENT ok real_chain_throttling_blocks_transition' \
            'WAY-CONSENT ok real_chain_hashes (129 records)' 'WAY-CONSENT 5 tests, 0 failed' ;;
        *) printf '%s\n' 'WAY-CONSENT ok real_chain_hashes (102 records)' 'WAY-CONSENT 10 tests, 0 failed' ;;
        esac ;;
    tests/way-decide/run.sh) printf '%s\n' 'WAY-DECIDE ok default_shadow_no_model' 'WAY-DECIDE ok audit_backpressure' \
        'WAY-DECIDE PASS 19 cases' ;;
    tests/way-lsm/run.sh) case $2 in
        normal) printf '%s\n' 'WAY-LSMTEST ok no_test_code_in_image' 'WAY-LSMTEST 32 tests, 0 failed' ;;
        kunit) printf '%s\n' 'WAY-LSMTEST ok kunit_suite_way' 'WAY-LSMTEST ok kunit_suite_way_audit_limit' \
            'WAY-LSMTEST 32 tests, 0 failed' ;;
        off) printf '%s\n' 'WAY-LSMTEST ok module_off_is_absent' ;;
        routes) printf '%s\n' 'WAY-LSMTEST 13 tests, 0 failed' ;;
        esac ;;
    tests/way-lsmorder/run.sh) case $2 in
        all) printf '%s\n' 'WAY-LSMORDER mode product' 'WAY-LSMORDER 0 failed' -- 'WAY-LSMORDER mode default' \
            'WAY-LSMORDER 0 failed' -- 'WAY-LSMORDER mode bpffirst' 'WAY-LSMORDER 0 failed' ;;
        *) printf '%s\n' "WAY-LSMORDER mode $2" 'WAY-LSMORDER 0 failed' ;;
        esac ;;
    tests/way-store/run.sh) printf '%s\n' 'WAY-STORE PASS sealed trust set rejects root additions and altered signature' \
        'WAY-STORE PASS all cases' ;;
    tests/way-engine/run.sh) [ "$2" = test ] || { guest_lines_kept "$1" "$2"; return; }
        for slice in 4096 0 1; do
            printf '%s\n' "WAY-ENGINE slice=$slice" 'WAY-ENGINE passed checks=212' \
                'WAY-ENGINE kernel-log new_lines=3 warnings_or_engine_lines=0'
        done ;;
    *) guest_lines_kept "$1" "$2" ;;
    esac
}
# guest_lines_kept <script> <mode>: its console above.
guest_lines_kept() {
    printf '%s\n' "$GUEST_LINES_CONSOLES" | awk -v k="$1 $2" '/^== / { on = (substr($0, 4) == k); next } on'
}
# guest_lines_stub <path> <lines...>: a stand-in script at <path>, made executable.
guest_lines_stub() {
    f=$1
    shift
    fdir=$(dirname -- "$f" && echo .)
    fdir=${fdir%?}; fdir=${fdir%?}
    mkdir -p "$fdir"
    printf '%s\n' '#!/bin/sh' "$@" > "$f"
    chmod +x "$f"
}
# guest_lines_extras <script> <root>: what the script builds, copies or runs before its boot,
# in the root: stand-in commands (make, cc, gcc, openssl, the image's program build) that make the
# files asked of them and nothing else, and empty files where it copies one.
guest_lines_extras() {
    r=$2
    # A compiler or make: each file after -o, and OUT=<folder>/bin/way-launch, made empty.
    made='o=; for a in "$@"; do [ "$o" != 1 ] || : > "$a"; o=; [ "$a" != -o ] || o=1
case $a in OUT=*) mkdir -p "${a#OUT=}/bin"; : > "${a#OUT=}/bin/way-launch" ;; esac; done; exit 0'
    for c in make cc gcc; do guest_lines_stub "$r/bin/$c" "$made"; done
    : > "$r/env.sh"
    files=
    case $1 in
    tests/way-agentic/w1.sh|tests/way-image/services.sh)
        cp "$HERE/tools/rewrite.py" "$r/tools/"
        # Every line the harness rewrites in a copy of tests/way-w1/build.sh, once.
        guest_lines_stub "$r/tests/way-w1/build.sh" 'set -eu' 'WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}' \
            'p=$WL/local/tmp/way-w1/payload' \
            ': BACKEND=kernel KERNEL_SRC= "$WL"/local/build/way-services/kernel/bin/* HEADERS=$WL/local/build/way-services/kernel/include' \
            'mkdir -p "$p"' 'echo "$p"'
        guest_lines_stub "$r/tests/way-ask/run.sh" 'echo "way-ask: PASS (a stand-in)"' ;;
    tests/way-apparmor/guard.sh)
        files='tests/way-apparmor/guest/aa_perms.c tests/way-apparmor/guard/run.sh tests/way-apparmor/guard/bases
            tools/instance/payloads/desktop/apparmor-loads.sh' ;;
    tests/way-ask/instance.sh)
        files='tools/instance/payloads/way-ask/run.sh tests/way-ask/guest_modes.py tests/way-ask/scan_readable.py
            tests/way-ask/trace_execs.c image/49-way-ai-setup.rules image/org.waylinux.ai-setup.policy
            image/guest/way-ai-setup.socket image/guest/way-ai-setup@.service'
        guest_lines_stub "$r/tools/toolroot-bin/openssl" 'o=; for a in "$@"; do [ "$o" != 1 ] || : > "$a"; o=
case $a in -keyout|-out) o=1 ;; esac; done'
        guest_lines_stub "$r/tools/toolroot-closure.sh" 'exit 0'
        guest_lines_stub "$r/image/programs.sh" 'for a in "$@"; do case $a in OUT=*) mkdir -p "${a#OUT=}/bin"
for p in way-ai-setup way-ai-setup-client way-audit-verify; do : > "${a#OUT=}/bin/$p"; done ;; esac; done' ;;
    tests/way-debpin/run.sh)
        files='tests/way-debpin/payloads/install/run.sh tests/way-debpin/payloads/install/bases
            tests/way-debpin/payloads/install/packages tools/instance/payloads/gate/run.sh'
        # What an install run leaves: its results and the pin its indexes were taken under.
        mkdir -p "$r/run-template/results"
        : > "$r/run-template/results/packages.txt"
        : > "$r/run-template/results/archive-indexes.txt"
        echo 'WAY-DEBPIN installed 5 packages' > "$r/run-template/results/output.log"
        echo 'snapshot 20261101T000000Z' > "$r/run-template/archive-pin" ;;
    tests/way-interface/guest.sh)
        cp "$r/tests/way-interface/build.sh" "$r/tests/way-interface/guest-build.sh" ;;
    tests/way-lsmorder/instance.sh)
        files='tests/way-lsmorder/guest/audit_probe.c tests/way-lsmorder/instance-run.sh tests/way-lsmorder/bases
            tests/way-lsmorder/lsm-order' ;;
    tests/way-phrase/protocol-run.sh)
        files='tests/way-phrase/agent-probe.c tests/way-phrase/protocol.py tests/way-phrase/protocol-test.sh
            tests/way-phrase/bases desktop/prompt/way-phrase.service'
        guest_lines_stub "$r/desktop/prompt/build.sh" 'for a in "$@"; do case $a in OUT=*) mkdir -p "${a#OUT=}/pam"; : > "${a#OUT=}/pam/way-phrase" ;; esac; done'
        mkdir -p "$r/image/guest"
        printf '%s\n' 'auth required pam_faillock.so preauth' 'PAM' > "$r/image/guest/provision-prompt.sh" ;;
    tests/way-prompt/kiosk-control.sh)
        files=tools/instance/payloads/way-prompt/kiosk-control-test.sh ;;
    tests/way-prompt/provision-layer.sh)
        files=tools/instance/payloads/way-prompt/provision-layer-test.sh ;;
    tests/way-seats/admin-run.sh)
        files='tests/way-seats/admin-test.sh tests/way-seats/bases tests/way-seats/boundary-test.sh image/guest/session
            desktop/prompt/session-control'
        guest_lines_stub "$r/image/programs.sh" 'for a in "$@"; do case $a in OUT=*) mkdir -p "${a#OUT=}/bin"; : > "${a#OUT=}/bin/way-firstboot" ;; esac; done' ;;
    tests/way-seats/system-run.sh)
        files=tests/way-seats/system-test.sh
        cp "$r/tests/way-seats/build.sh" "$r/tests/way-agentic/build.sh" ;;
    tests/way-engine/run.sh)
        cp "$HERE/tests/way-engine/summarize.py" "$r/tests/way-engine/"
        guest_lines_stub "$r/tests/way-engine/build.sh" 'mkdir -p "$TMPDIR/payload"' 'echo 1 > "$TMPDIR/payload/passes"' \
            'echo 1 > "$TMPDIR/payload/seconds"' 'printf "%s\n" "$TMPDIR/payload"'
        # Its register check disassembles the module with the selected tool root's objdump, by
        # path, and stops on a disassembly that lists no code: a stand-in selection whose root,
        # in this root, has an objdump that lists one empty section of the empty stand-in module.
        cat > "$r/tools/toolroot-select.sh" <<'SELECT'
toolroot_select() { WL_TOOLROOT_SELECTED=$WL/local/toolroot-stub; }
toolroot_program() { printf '%s\n' "$WL_TOOLROOT_SELECTED/$1"; }
toolroot_library() { printf '%s\n' "$WL_TOOLROOT_SELECTED/$1"; }
SELECT
        guest_lines_stub "$r/local/toolroot-stub/usr/bin/x86_64-linux-gnu-objdump" \
            'printf "%s\n" "Disassembly of section .text:"' ;;
    tests/way-redteam5/regressions.py)
        cp "$HERE/tools/rewrite.py" "$r/tools/"
        cp "$HERE/tests/way-audit/run.sh" "$r/tests/way-redteam5/audit-run.sh"
        mkdir -p "$r/tests/way-audit"
        cp "$HERE/tests/way-audit/run.sh" "$r/tests/way-audit/run.sh"
        for suite in lsm audit consent; do
            # The two lines the harness rewrites in each copy, and a payload with its test.sh.
            guest_lines_stub "$r/tests/way-$suite/build.sh" 'set -eu' 'WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}' \
                "p=\${WL_TEST_OUT:-\$WL/local/tmp/way-$suite/payload}" 'mkdir -p "$p"' ': > "$p/test.sh"' 'echo "$p"'
        done ;;
    tests/way-sched/run.sh)
        # check-log.sh, and the reader of a console its runner names (the script's earlier way).
        cp "$HERE/tests/way-sched/check-log.sh" "$r/tests/way-sched/"
        cp "$HERE/tools/run-vm-verdict.sh" "$r/tools/"
        guest_lines_stub "$r/tests/way-sched/build.sh" 'mkdir -p "$TMPDIR/payload"' 'echo 1 > "$TMPDIR/payload/passes"' \
            'printf "%s\n" "$TMPDIR/payload"' ;;
    tests/way-sak/run.sh)
        # The display walk's boot is its own (tests/way-sak/drive.py): here it does nothing.
        printf '%s\n' 'pass' > "$r/tests/way-sak/drive.py"
        cp "$HERE/tests/way-sak/units.sh" "$r/tests/way-sak/"
        files=tests/way-sak/runtime.sh
        # What the runtime walk leaves in its results: the list of failed units, none failed.
        mkdir -p "$r/run-template/results"
        echo '0 loaded units listed.' > "$r/run-template/results/failed-units.log" ;;
    tools/boot-packages.sh)
        files='tools/instance/payloads/boot-packages/run.sh tools/instance/payloads/boot-packages/derive.py
            tools/instance/payloads/boot-packages/bases tools/release/signatures.py' ;;
    esac
    for f in $files; do
        fdir=$(dirname -- "$f" && echo .)
        fdir=${fdir%?}; fdir=${fdir%?}
        mkdir -p "$r/$fdir"
        : > "$r/$f"
    done
}
# guest_lines_root <script> <mode> <case>: a root of stand-ins around the script; its path.
guest_lines_root() {
    r=$SCRATCH/guest-lines/$(printf '%s' "$1" | tr / _)-$2-$3
    mkdir -p "$r/tools/instance/payloads/way-agentic" "$r/tests/way-agentic" \
        "$r/local/disks" "$r/local/locks" "$r/local/tmp/way-instance-debian" \
        "$r/local/kernel/drivers/way/engine" "$r/tmp"
    case $1 in
    probe) mkdir -p "$r/tests/way-probe" ;;
    *) _gl_d=$(dirname -- "$1" && echo .); _gl_d=${_gl_d%?}; _gl_d=${_gl_d%?}
       mkdir -p "$r/$_gl_d"; cp "$HERE/$1" "$r/$1"
       printf '%s\n' '#!/bin/sh' 'mkdir -p "$TMPDIR/payload"' 'printf "%s\n" "$TMPDIR/payload"' > "$r/$_gl_d/build.sh"
       guest_lines_extras "$1" "$r" ;;
    esac
    cp "$HERE/tools/instance/guest-lines.sh" "$r/tools/instance/guest-lines.sh"
    cp "$HERE/tools/copy-stream.sh" "$HERE/tools/copy-stream.py" "$r/tools/"
    # What the scripts read besides the runner: the engine module's instructions, the reboot
    # payload's files and the heavy lane's lock, all of this root.
    : > "$r/local/kernel/drivers/way/engine/way_engine.ko"
    : > "$r/local/locks/lane-heavy.lock"
    : > "$r/tests/way-agentic/reboot-test.sh"
    : > "$r/tools/instance/payloads/way-agentic/run.sh"
    : > "$r/tools/instance/payloads/way-agentic/bases"
    printf '%s\n' 'kernel_out() { WL_KERNEL_OUT=$WL/local/kernel; }' > "$r/tools/kernel-out.sh"
    printf '%s\n' 'INSTANCE_OUT=$WL/local/disks' 'INSTANCE_SCRATCH=$WL/local/tmp/way-instance-debian' \
        > "$r/tools/instance/base.sh"
    printf '%s\n' '#!/bin/sh' 'exit 0' > "$r/tools/mk-initramfs.sh"
    printf '%s\n' "$3" > "$r/standin"
    echo 0 > "$r/boots"
    guest_lines_of "$1" "$2" > "$r/guest-lines"
    guest_lines_failed "$1" > "$r/failed-marker"
    printf '%s a stand-in failure\n' "$(cat "$r/failed-marker")" > "$r/failed-line"
    cat > "$r/tools/instance/run-instance.sh" <<'STANDIN'
#!/bin/sh
# The stand-in runner, as tools/instance/run-instance.sh <payload> and as tools/run-vm.sh <name>:
# the case in <root>/standin says what it shows and how it ends. Each boot gets a new run folder
# named as the runner names its own (run-<date>-<time>-<PID> in the instance scratch folder;
# vm-<name>-<date>-<time>-<PID> in local/tmp, with its record of reasons and this invocation's in
# WL_VM_RECORD), its console laid out as the hand-over leaves one, unless the case says otherwise.
case $0 in
*/tools/instance/run-instance.sh) kind=instance; r=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); r=${r%?}; r=${r%?}; scratch=$r/local/tmp/way-instance-debian; prefix=run- ;;
*) kind=vm; r=$(cd -- "${0%"${0##*/}"}.." && pwd && echo .); r=${r%?}; r=${r%?}; scratch=$r/local/tmp; prefix=vm-$1- ;;
esac
standin=$(cat "$r/standin")
n=$(($(cat "$r/boots") + 1))
echo "$n" > "$r/boots"
run=$scratch/$prefix$(date +%Y%m%d-%H%M%S)-$$
# This boot's guest lines: the n-th part of the list, when "--" lines part it by boot.
if grep -q -x -e -- "$r/guest-lines"; then
    awk -v n="$n" '/^--$/ { k++; next } k + 1 == n' "$r/guest-lines" > "$r/this-boot"
else
    cp "$r/guest-lines" "$r/this-boot"
fi
# frame <lines file> [<status>] [<secret's word>]: a console as the hand-over leaves it.
frame() {
    secret=$(printf 'stand-in %s %s' "$$" "$n" | sha256sum | cut -c1-64)
    told=$secret
    [ -z "${3:-}" ] || told=$(printf %s "$3" | sha256sum | cut -c1-64)
    printf '%s\n' '[    0.000000] Linux version stand-in'
    printf 'WAY-INIT commit=%s\n' "$(printf %s "$secret" | sha256sum | cut -c1-64)"
    cat "$1"
    printf '%s\n' 'WAY-KMSG-BEGIN' '6,0,0,-;stand-in record'
    printf 'WAY-KMSG-END %s last=0 status=%s tail=console\n' "$told" "${2:-0}"
    printf '%s\n' '[    1.000000] reboot: Power down'
}
case $standin in
silent) exit 0 ;;
status) exit 3 ;;
elsewhere) run=$r/elsewhere/${run##*/} ;;
otherpid) sleep 0 & run=$scratch/$prefix$(date +%Y%m%d-%H%M%S)-$! ; wait ;;
notrun) run=$scratch/not-a-run ;;
stale) run=$(cat "$r/stale") ;;
reuse) [ "$n" -eq 1 ] || run=$(cat "$r/first-run") ;;
esac
[ "$n" -ne 1 ] || printf '%s\n' "$run" > "$r/first-run"
console=$run/serial.log
[ "$standin" != notserial ] || console=$run/not-serial.txt
[ "$standin" != notrun ] || console=$run/foo.txt
case $standin in
stale) ;;
reuse) [ "$n" -ne 1 ] || { mkdir -p "$run"; frame "$r/this-boot" > "$console"; } ;;
linkrun) mkdir -p "$scratch/${prefix}target-$n"; ln -s "$scratch/${prefix}target-$n" "$run"; frame "$r/this-boot" > "$console" ;;
*) mkdir -p "$run" ;;
esac
# What a run of the script's payload leaves beside its console, when the root says.
[ ! -d "$r/run-template" ] || [ "$standin" = stale ] || cp -R "$r/run-template/." "$run/"
case $standin in
stale|reuse|linkrun) ;;
empty) : > "$console" ;;
boot) printf '%s\n' 'WAY-BOOT kernel=stand-in' > "$r/boot-lines"; frame "$r/boot-lines" > "$console" ;;
forged) cp "$r/this-boot" "$console" ;;
failed) cat "$r/this-boot" "$r/failed-line" > "$r/lines"; frame "$r/lines" > "$console" ;;
midfailed) { cat "$r/this-boot"; printf 'partial%s\n' "$(cat "$r/failed-line")"; } > "$r/lines"; frame "$r/lines" > "$console" ;;
symlink) frame "$r/this-boot" > "$r/guest-full"; ln -sf "$r/guest-full" "$console" ;;
outside) console=$r/console-$n; frame "$r/this-boot" > "$console" ;;
hardlink) frame "$r/this-boot" > "$run/copy"; ln "$run/copy" "$console" ;;
thrice) { sed -n 1p "$r/this-boot"; sed -n 1p "$r/this-boot"; cat "$r/this-boot"; } > "$r/lines"; frame "$r/lines" > "$console" ;;
order) tac "$r/this-boot" > "$r/lines"; frame "$r/lines" > "$console" ;;
truncated) sed '1s/.$//' "$r/this-boot" > "$r/lines"; frame "$r/lines" > "$console" ;;
echoed) printf '%s\n' 'WAY-BOOT kernel=stand-in' > "$r/boot-lines"; frame "$r/boot-lines" > "$console"; cat "$r/this-boot" ;;
badsecret) frame "$r/this-boot" 0 another > "$console" ;;
badstatus) frame "$r/this-boot" 1 > "$console" ;;
adjacent) : > "$r/none"; frame "$r/none" > "$console" ;;
outregion) : > "$r/none"; frame "$r/none" | sed "/^WAY-KMSG-BEGIN\$/r $r/guest-lines" > "$console" ;;
crlf) frame "$r/this-boot" | sed 's/$/\r/' > "$console" ;;
*) frame "$r/this-boot" > "$console" ;;
esac
results=$run/results
if [ "$kind" = instance ]; then
    case $standin in
    noresults|dot) ;;
    linkresults) mkdir -p "$r/results-elsewhere"; ln -sfn "$r/results-elsewhere" "$run/results" ;;
    otherresults) mkdir -p "$scratch/run-other/results"; results=$scratch/run-other/results ;;
    notrun) results=$run/other; mkdir -p "$results" ;;
    stale) ;;
    reuse) [ "$n" -ne 1 ] || mkdir -p "$run/results" ;;
    *) mkdir -p "$run/results" ;;
    esac
    [ "$standin" != dot ] || results=$run/.
    grep -a '^WAY-' "$console" || :
    [ -z "${WL_INSTANCE_COMMIT:-}" ] || : > "$r/local/disks/$WL_INSTANCE_COMMIT.qcow2"
    case $standin in
    noseconds) echo "run-instance: PASS in s ($console, results in $results)" ;;
    *) echo "run-instance: PASS in 0s ($console, results in $results)" ;;
    esac
    [ "$standin" != after ] || echo 'run-instance: a line after the PASS line'
    exit 0
fi
case $standin in
noreasons|stale) ;;
reuse) [ "$n" -ne 1 ] || : > "$run/reasons" ;;
linkreasons) : > "$r/reasons-elsewhere"; ln -sf "$r/reasons-elsewhere" "$run/reasons" ;;
hardreasons) : > "$run/reasons-copy"; ln "$run/reasons-copy" "$run/reasons" ;;
reasoned) echo 'judge.marker a failure marker on the console' > "$run/reasons" ;;
*) : > "$run/reasons" ;;
esac
# This invocation's record, where its caller names one (a caller that boots without
# tools/instance/guest-lines.sh names none).
case $standin in
norecord|stale) ;;
reasoned) [ -z "${WL_VM_RECORD:-}" ] || cp "$run/reasons" "$WL_VM_RECORD" ;;
*) [ -z "${WL_VM_RECORD:-}" ] || : > "$WL_VM_RECORD" ;;
esac
cat "$console"
echo "run-vm: PASS ($console)"
[ "$standin" != after ] || echo 'run-vm: a line after the PASS line'
exit 0
STANDIN
    cp "$r/tools/instance/run-instance.sh" "$r/tools/run-vm.sh"
    printf '%s\n' "$r"
}
# guest_lines_run <script> <mode> <root> <name>: run the script in the root (Python by its
# suffix), with the root's stand-in commands first on PATH; its verdict in $got.
guest_lines_run() {
    status=0 s=$1 r=$3 name=$(printf '%s' "$4" | tr _ ' ')
    case $2 in
    -) set -- ;;
    @*) mkdir -p "$r/${2#@}"; set -- "$r/${2#@}" ;;
    *) set -f; IFS=,; set -- $2; unset IFS; set +f ;;
    esac
    interpreter=sh
    case $s in *.py) interpreter='python3 -B' ;; esac
    (cd "$r" && PATH=$r/bin:$PATH TMPDIR=$r/tmp prlimit --core=1:1 -- $interpreter "$s" "$@") \
        > "$r/suite.out" 2> "$r/suite.err" < /dev/null || status=$?
    got="status $status, $(grep -c -E "^$name: PASS" "$r/suite.out" || :) PASS, $(grep -c -E "^$name: FAIL " "$r/suite.err" || :) FAIL"
}
rm -rf "${SCRATCH:?}/guest-lines"
mkdir -p "$SCRATCH/guest-lines"
# The cases are read on descriptor 3, in this shell: its counters count them.
while read -r script mode runner name passes set <&3; do
    case $set in
    full)
        case $runner in
        instance) standins='silent empty boot forged failed after symlink outside elsewhere noresults linkresults noseconds status pass' ;;
        vm) standins='silent empty boot forged failed after symlink outside elsewhere noreasons linkreasons reasoned status pass' ;;
        esac ;;
    core) standins='silent boot forged failed status pass' ;;
    *) standins=pass ;;
    esac
    for standin in $standins; do
        root=$(guest_lines_root "$script" "$mode" "$standin")
        guest_lines_run "$script" "$mode" "$root" "$name"
        want='status 1, 0 PASS, 1 FAIL'
        case $standin in
        pass) want="status 0, $passes PASS, 0 FAIL"; what="passes when the console holds its guest's lines" ;;
        status) want='status 3, 0 PASS, 0 FAIL'; what="gives the runner's own status 3" ;;
        silent) what='fails on a runner that exits 0 and prints nothing' ;;
        empty) what='fails on a PASS line that names an empty console' ;;
        boot) what="fails on a console that holds a boot but none of its guest's lines" ;;
        forged) what="fails on a console that holds its guest's lines without the guest's hand-over" ;;
        failed) what="fails on its guest's failure line among its lines" ;;
        after) what='fails when its runner wrote a line after its PASS line' ;;
        symlink) what="fails on a console that is a symbolic link to its guest's lines" ;;
        outside) what='fails on a console outside its run folder' ;;
        elsewhere) what="fails on a run folder outside the runner's own folder" ;;
        noresults) what='fails on a results folder that is missing' ;;
        linkresults) what='fails on a results folder that is a symbolic link' ;;
        noseconds) what='fails on a PASS line without a digit in its seconds' ;;
        noreasons) what="fails on a run without its record of reasons" ;;
        linkreasons) what='fails on a record of reasons that is a symbolic link' ;;
        reasoned) what='fails on a record of reasons that holds a reason' ;;
        esac
        [ "$got" = "$want" ] || sed 's/^/way-tools:   /' "$root/suite.err" | head -n 5
        label=$script
        [ "$mode" = - ] || label="$label $mode"
        expect "$want" "$got" "$label $what (stand-in runner: $standin)"
    done
done 3<<GUEST_LINES_CASES
$GUEST_LINES_CASES
GUEST_LINES_CASES

# The helper on a probe suite of its own: one or two boots through instance_boot or vm_boot that
# look for the probe's lines, each followed by "way-probe: PASS boot <n>".
# guest_lines_probe <runner> <case> <boots> <guest lines> [<scratch unset: 1>]: the root; the
# verdict in $got.
guest_lines_probe() {
    guest_lines_probes=$((guest_lines_probes + 1))
    root=$(guest_lines_root probe - "$1-$2-$guest_lines_probes")
    printf '%s\n' "$2" > "$root/standin"
    [ "$2" != stale ] || guest_lines_root_stale "$1" "$root"
    printf '%s\n' "$4" > "$root/want"
    cat > "$root/tests/way-probe/run.sh" <<PROBE
#!/bin/sh
set -eu
WL=\$(cd -- "\${0%"\${0##*/}"}../.." && pwd && echo .); WL=\${WL%?}; WL=\${WL%?}
$( [ "${5:-0}" = 1 ] || echo '. "$WL/tools/instance/base.sh"' )
. "\$WL/tools/instance/guest-lines.sh"
INSTANCE_SUITE=way-probe INSTANCE_FAILED='WAY-PROBE FAILED'
mkdir -p "\$TMPDIR/payload"
want=\$(cat "\$WL/want")
for boot in $(seq -s ' ' 1 "$3"); do
    $( if [ "$1" = instance ]; then echo 'instance_boot probe "$TMPDIR/payload" "$want"'; else echo 'vm_boot probe way-probe "$want"'; fi )
    echo "way-probe: PASS boot \$boot"
done
PROBE
    guest_lines_run tests/way-probe/run.sh - "$root" way-probe
}
# A run folder that was there before the boot, whole: a passing console and what its runner
# leaves beside it.
guest_lines_root_stale() {
    s=$2/local/tmp/way-instance-debian/run-20260101-000000-1
    [ "$1" = instance ] || s=$2/local/tmp/vm-way-probe-20260101-000000-1
    mkdir -p "$s/results"
    secret=$(printf 'stale' | sha256sum | cut -c1-64)
    { printf '%s\n' '[    0.000000] Linux version stand-in' "WAY-INIT commit=$(printf %s "$secret" | sha256sum | cut -c1-64)"
      cat "$2/guest-lines"
      printf '%s\n' 'WAY-KMSG-BEGIN' "WAY-KMSG-END $secret last=0 status=0 tail=console" '[    1.000000] reboot: Power down'; } > "$s/serial.log"
    : > "$s/reasons"
    printf '%s\n' "$s" > "$2/stale"
}
guest_lines_probes=0
probe_lines='WAY-PROBE ok first
WAY-PROBE ok second
WAY-PROBE 2 checks, 0 failed'
# runner, stand-in, boots, the verdict, what the helper does
GUEST_LINES_PROBES='instance pass 1 0-1 passes a new run folder of this runner whose console holds the lines in order
vm pass 1 0-1 passes a new run folder of this runner whose console holds the lines in order
instance pass 2 0-2 passes two boots, each on a run folder of its own
instance crlf 1 0-1 passes a console whose lines end in carriage returns
instance stale 1 1-0 fails a run folder that was there before the boot (the runner wrote nothing)
vm stale 1 1-0 fails a run folder that was there before the boot (the runner wrote nothing)
instance reuse 2 1-1 fails a second boot whose runner names the first boot'"'"'s run folder
instance otherpid 1 1-0 fails a new run folder named by another process'"'"'s PID
vm otherpid 1 1-0 fails a new run folder named by another process'"'"'s PID
instance linkrun 1 1-0 fails a run folder that is a symbolic link to a folder in the scratch folder
vm linkrun 1 1-0 fails a run folder that is a symbolic link to a folder in local/tmp
instance notrun 1 1-0 fails a console and results folder of a folder not named as a run folder
vm notserial 1 1-0 fails a console not named serial.log
instance dot 1 1-0 fails "results in <run>/." with no results folder
instance otherresults 1 1-0 fails a results folder of another run
instance hardlink 1 1-0 fails a console with a second link
vm hardreasons 1 1-0 fails a record of reasons with a second link
vm norecord 1 1-0 fails a run without the record of this invocation (WL_VM_RECORD)
instance thrice 1 1-0 fails a guest line given once and found three times
instance midfailed 1 1-0 fails a failure marker in the middle of a line
instance order 1 1-0 fails the guest lines out of the order given
instance forged 1 1-0 fails the guest lines on a console without the hand-over
vm forged 1 1-0 fails the guest lines on a console without the hand-over
instance badsecret 1 1-0 fails an end line whose secret does not open the commitment
instance badstatus 1 1-0 fails an end line that gives the test'"'"'s status as 1
instance outregion 1 1-0 fails guest lines only after WAY-KMSG-BEGIN, outside the test'"'"'s output
instance truncated 1 1-0 fails a console whose first guest line lacks its last character
instance echoed 1 1-0 fails guest lines the runner printed but the console does not hold
instance symlink 1 1-0 fails a console that is a symbolic link
instance linkresults 1 1-0 fails a results folder that is a symbolic link
vm linkreasons 1 1-0 fails a record of reasons that is a symbolic link
vm reasoned 1 1-0 fails a record of reasons that holds a reason
instance outside 1 1-0 fails a console outside its run folder
instance elsewhere 1 1-0 fails a run folder outside the scratch folder
instance after 1 1-0 fails a line after the PASS line
instance noseconds 1 1-0 fails "PASS in s"
instance status 1 3-0 gives the runner'"'"'s status 3'
while read -r runner standin boots verdict what <&3; do
    guest_lines_probe "$runner" "$standin" "$boots" "$probe_lines"
    want="status ${verdict%-*}, ${verdict#*-} PASS, $([ "${verdict%-*}" = 1 ] && echo 1 || echo 0) FAIL"
    [ "$got" = "$want" ] || sed 's/^/way-tools:   /' "$root/suite.err" | head -n 5
    expect "$want" "$got" "tools/instance/guest-lines.sh $runner: $what (stand-in runner: $standin)"
done 3<<GUEST_LINES_PROBES
$GUEST_LINES_PROBES
GUEST_LINES_PROBES
# Without INSTANCE_SCRATCH the helper does not boot.
guest_lines_probe instance pass 1 "$probe_lines" 1
[ "$got" = 'status 1, 0 PASS, 1 FAIL' ] || sed 's/^/way-tools:   /' "$root/suite.err" | head -n 5
expect 'status 1, 0 PASS, 1 FAIL' "$got" "tools/instance/guest-lines.sh instance: fails a boot without INSTANCE_SCRATCH (stand-in runner: pass)"
# A list of guest lines that holds only blank lines checks nothing, and fails.
guest_lines_probe instance pass 1 '

'
[ "$got" = 'status 1, 0 PASS, 1 FAIL' ] || sed 's/^/way-tools:   /' "$root/suite.err" | head -n 5
expect 'status 1, 0 PASS, 1 FAIL' "$got" "tools/instance/guest-lines.sh instance: fails a list of guest lines that holds only blank lines (stand-in runner: pass)"
# A guest line given twice needs two lines of the test's output, and one given once one.
guest_lines_probe instance pass 1 'WAY-PROBE ok first
WAY-PROBE ok first'
[ "$got" = 'status 1, 0 PASS, 1 FAIL' ] || sed 's/^/way-tools:   /' "$root/suite.err" | head -n 5
expect 'status 1, 0 PASS, 1 FAIL' "$got" "tools/instance/guest-lines.sh instance: fails a guest line given twice on a console that holds it once (stand-in runner: pass)"
# A console whose WAY-KMSG-BEGIN follows the commitment at once holds no test output: not even
# WAY-KMSG-BEGIN itself, which an inverted range of lines would give.
guest_lines_probe instance adjacent 1 'WAY-KMSG-BEGIN'
[ "$got" = 'status 1, 0 PASS, 1 FAIL' ] || sed 's/^/way-tools:   /' "$root/suite.err" | head -n 5
expect 'status 1, 0 PASS, 1 FAIL' "$got" "tools/instance/guest-lines.sh instance: finds no test output on a console whose WAY-KMSG-BEGIN follows the commitment at once (stand-in runner: adjacent)"

# The two rules of a new run folder that no stand-in runner can reach, on guest_run_new itself: a
# folder named by the runner's own PID that was there before the boot (the PID given again), and
# one that an earlier boot of the shell passed on. A folder that is neither passes.
for unit in new before used; do
    u=$SCRATCH/guest-lines/unit-$unit
    mkdir -p "$u/scratch/run-20260101-000000-4242" "$u/tmp"
    status=0
    (   WL=$u INSTANCE_SUITE=way-unit TMPDIR=$u/tmp
        . "$HERE/tools/instance/guest-lines.sh"
        guest_label=unit guest_run=$u/scratch/run-20260101-000000-4242
        : > "$u/boot.before"
        case $unit in
        before) echo run-20260101-000000-4242 > "$u/boot.before" ;;
        used) _gr=$(CDPATH= cd -P -- "$guest_run" && pwd -P && echo .); _gr=${_gr%?}; _gr=${_gr%?}
              GUEST_LINES_USED="
$_gr" ;;
        esac
        guest_run_new "$u/boot" "$u/scratch" run- 4242 ) > "$u/unit.out" 2>&1 < /dev/null || status=$?
    case $unit in
    new) want=0 what='passes a new run folder named by the runner'"'"'s PID' ;;
    before) want=1 what='fails a run folder named by the runner'"'"'s PID that was there before the boot' ;;
    used) want=1 what='fails a run folder an earlier boot of the shell passed on' ;;
    esac
    [ "$status" = "$want" ] || sed 's/^/way-tools:   /' "$u/unit.out" | head -n 5
    expect "status $want" "status $status" "tools/instance/guest-lines.sh guest_run_new $what"
done

# The callers of the runners: every tracked file (documents aside) with a line, not a comment,
# that names tools/instance/run-instance.sh or tools/run-vm.sh is listed in
# tests/way-tools/runner-callers.tsv with that number of lines, a kind and a reason. A suite's
# verdict boots through instance_boot or vm_boot instead, and names no runner. An unlisted file,
# an entry whose file or count is not so, and an unknown kind fail; four controls on a changed
# copy of the list and the tree must each be found.
status=0
python3 -I - "$HERE" > "$SCRATCH/runner-callers.out" 2>&1 <<'PY' || status=$?
import re, subprocess, sys
repo = sys.argv[1]
NAMES = re.compile(r'run-instance\.sh|run-vm\.sh')
COMMENT = re.compile(r'^\s*(#|//|/\*|\*)')
KINDS = {'runner', 'mention', 'fixture', 'control', 'own-evidence'}
LIST = 'tests/way-tools/runner-callers.tsv'
def found_in(repo):
    files = subprocess.run(['git', '-C', repo, 'ls-files', '-z'], capture_output=True, check=True).stdout.decode().split('\0')
    found = {}
    for rel in files:
        if not rel or rel.endswith('.md') or rel.startswith('docs/') or rel == LIST:
            continue
        try:
            data = open(f'{repo}/{rel}', 'rb').read()
        except (IsADirectoryError, FileNotFoundError):
            continue
        if b'\0' in data:
            continue
        n = sum(1 for line in data.decode('utf-8', 'replace').splitlines() if NAMES.search(line) and not COMMENT.match(line))
        if n:
            found[rel] = n
    return found
def table_of(text):
    rows, bad = {}, []
    for at, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith('#'):
            continue
        fields = line.split('\t')
        if len(fields) != 4 or not fields[1].isdigit() or not fields[3].strip():
            bad.append(f'{LIST}:{at}: not "path<TAB>lines<TAB>kind<TAB>reason"')
            continue
        if fields[0] in rows:
            bad.append(f'{LIST}:{at}: {fields[0]} is listed twice')
        rows[fields[0]] = (int(fields[1]), fields[2])
    return rows, bad
def problems(found, rows, bad):
    out = list(bad)
    for rel, n in sorted(found.items()):
        if rel not in rows:
            out.append(f'{rel}: names a runner on {n} lines and is not listed: boot through instance_boot or vm_boot, or list it with its kind and reason')
        elif rows[rel][0] != n:
            out.append(f'{rel}: listed with {rows[rel][0]} lines, has {n}')
    for rel, (n, kind) in sorted(rows.items()):
        if rel not in found:
            out.append(f'{rel}: listed, but names no runner now (or is gone): a stale entry')
        if kind not in KINDS:
            out.append(f'{rel}: the kind {kind} is not one of {sorted(KINDS)}')
    return out
found = found_in(repo)
text = open(f'{repo}/{LIST}').read()
rows, bad = table_of(text)
real = problems(found, rows, bad)
for line in real:
    print('runner-callers: FAIL', line)
kinds = {}
for _, kind in rows.values():
    kinds[kind] = kinds.get(kind, 0) + 1
print(f'case real: {len(real)} ({len(found)} files; ' + ', '.join(f'{k} {v}' for k, v in sorted(kinds.items())) + ')')
# The controls: each change must be found.
some = sorted(rows)[0]
controls = {
    'unlisted': (dict(found, **{'tests/way-control/run.sh': 1}), text),
    'stale': (found, text + 'tests/way-control/gone.sh\t1\tfixture\ta file that is not there\n'),
    'count': (dict(found, **{some: found[some] + 1}), text),
    'kind': (found, text.replace(f'{some}\t{rows[some][0]}\t{rows[some][1]}\t', f'{some}\t{rows[some][0]}\ttrusted\t', 1)),
}
for name, (f, t) in controls.items():
    got = problems(f, *table_of(t))
    print(f'case {name}: {len(got)} {got[:1]}')
PY
cat "$SCRATCH/runner-callers.out" | sed 's/^/way-tools:   /' | grep -v ': case ' | head -n 20
got=$(sed -n 's/^case real: \([0-9]*\) .*/\1/p' "$SCRATCH/runner-callers.out")
expect "status 0, 0 problems" "status $status, ${got:-no} problems" "tests/way-tools/runner-callers.tsv lists every tracked file that names a runner, with its count of lines, kind and reason ($(sed -n 's/^case real: [0-9]* (\(.*\))$/\1/p' "$SCRATCH/runner-callers.out"))"
for control in unlisted stale count kind; do
    got=$(sed -n "s/^case $control: \([0-9]*\) .*/\1/p" "$SCRATCH/runner-callers.out")
    case $control in
    unlisted) what='a file that names a runner and is not listed' ;;
    stale) what='an entry whose file names no runner' ;;
    count) what='an entry whose count of lines is not the file'"'"'s' ;;
    kind) what='an entry of a kind not named' ;;
    esac
    expect found "$([ "${got:-0}" -ge 1 ] && echo found || echo "not found (${got:-no output})")" "the runners' callers' check finds $what (a control)"
done

# --- 18. what a staging harness gives the suites it runs from its stage ----------------------
# Every tracked tests/*/regressions.sh that copies suites into a private stage and runs them
# from there: its staging step alone (no boot). The stage must hold every tracked tools/ file as
# this checkout has it, and the tests/ folders of the suites it runs and those they name; three
# controls (a file removed from a copy of a stage) must fail.
rm -rf "${SCRATCH:?}/staging"
mkdir -p "$SCRATCH/staging"
status=0
prlimit --core=1:1 -- python3 -I - "$HERE" "$SCRATCH/staging" > "$SCRATCH/staging.out" 2>&1 <<'STAGING' || status=$?
# The staging step of every harness that runs other suites from a private stage: each tracked
# tests/*/regressions.sh that builds "$stage" and runs from it (cd "$stage"). Its lines from
# "stage=" up to that cd run alone, with this checkout as WL; nothing boots. Then:
#   - every tracked file of tools/ is in the stage, as a regular file with its bytes and its
#     executable bit (no harness changes one; one that did would name it here);
#   - each suite it runs from the stage has its tests/ folder there, every tracked file alike;
#   - so has each tests/ folder those folders' files name ("tests/way-<x>" or "../way-<x>/",
#     comment lines of shell and Python files aside), and each that those name, and so on.
# Controls: the check on copies of the first stage must fail with one tools/ file removed, with a
# tests/ helper removed (a file of one staged folder that another's code names by its path), and
# with the folder of a suite it runs removed.
import os, re, shutil, stat, subprocess, sys
from pathlib import Path

root, scratch = Path(sys.argv[1]), Path(sys.argv[2])
modes = {}
for entry in subprocess.check_output(['git', '-C', str(root), 'ls-files', '-s', '-z']).decode().split('\0'):
    if entry:
        info, path = entry.split('\t', 1)
        modes[path] = info.split()[0]
TOOLS = sorted(p for p in modes if p.startswith('tools/'))
FOLDER = re.compile(r'tests/(way-[a-z0-9-]+)|\.\./(way-[a-z0-9-]+)/')
SUITE_RUN = re.compile(r'tests/(way-[a-z0-9-]+)/run\.sh|\'(way-[a-z0-9-]+) [a-z]+\'')


def folder_files(name):
    return sorted(p for p in modes if p.startswith(f'tests/{name}/'))


def named_folders(name):
    """The tests/ folders the tracked files of tests/<name> name in their code."""
    found = set()
    for rel in folder_files(name):
        text = (root / rel).read_text(errors='replace')
        if rel.endswith(('.sh', '.py')):
            text = re.sub(r'(?m)^[ \t]*#.*$', '', text)
        for a, b in FOLDER.findall(text):
            other = a or b
            if folder_files(other):
                found.add(other)
    return found


def same(stage, rel):
    """Why the stage's copy of the tracked file rel is not the checkout's, or None."""
    copy = stage / rel
    if copy.is_symlink() or not copy.is_file():
        return 'missing'
    if copy.read_bytes() != (root / rel).read_bytes():
        return 'other bytes'
    if bool(copy.stat().st_mode & stat.S_IXUSR) != (modes[rel] == '100755'):
        return 'another mode'
    return None


def check(stage, suites):
    faults = [f'{rel}: {why}' for rel in TOOLS for why in [same(stage, rel)] if why]
    needed, todo = set(), list(suites)
    while todo:
        name = todo.pop()
        if name not in needed:
            needed.add(name)
            todo.extend(named_folders(name) - needed)
    for name in sorted(needed):
        faults += [f'{rel}: {why}' for rel in folder_files(name) for why in [same(stage, rel)] if why]
    return faults, needed


harnesses = sorted(p for p in modes if re.fullmatch(r'tests/[^/]+/regressions\.sh', p)
                   and re.search(r'^cd "\$stage"$', (root / p).read_text(), re.M))
if not harnesses:
    raise SystemExit('staging: no harness that runs suites from a stage')
faults, first = [], None
for harness in harnesses:
    lines = (root / harness).read_text().splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith('stage='))
    end = next(i for i, line in enumerate(lines) if line == 'cd "$stage"')
    suites = sorted({a or b for a, b in SUITE_RUN.findall('\n'.join(lines[end:]))})
    if not suites:
        faults.append(f'{harness}: no suite it runs from the stage')
        continue
    tmp = scratch / harness.split('/')[1]
    tmp.mkdir(parents=True, exist_ok=True)
    step = '\n'.join(['set -eu', 'WL=' + str(root)] + lines[start:end] + ['printf "%s\\n" "$stage"']) + '\n'
    done = subprocess.run(['sh', '-c', step], env=dict(os.environ, TMPDIR=str(tmp)),
                          capture_output=True, text=True, timeout=300)
    if done.returncode != 0:
        faults.append(f'{harness}: its staging step exited {done.returncode}: {done.stderr.strip()[-300:]}')
        continue
    stage = Path(done.stdout.strip().splitlines()[-1])
    wrong, needed = check(stage, suites)
    print(f'staging: {harness}: runs {", ".join(suites)}; {len(TOOLS)} tools/ files and the tests/ '
          f'folders {", ".join(sorted(needed))}: {len(wrong)} wrong')
    if wrong:
        faults.append(f'{harness}: the stage is not this checkout\'s: {"; ".join(wrong[:8])}'
                      + (f' and {len(wrong) - 8} more' if len(wrong) > 8 else ''))
    first = first or (stage, suites, needed)
# The controls, on copies of the first stage.
if first:
    stage, suites, needed = first
    # A helper: a tracked file of one staged folder that another staged folder's code names by
    # its path (or by its folder's path), e.g. a header of tests/way-lsm/guest built into audit.
    helpers = set()
    for name in needed:
        for rel in folder_files(name):
            text = (root / rel).read_text(errors='replace')
            if rel.endswith(('.sh', '.py')):
                text = re.sub(r'(?m)^[ \t]*#.*$', '', text)
            for other, path in re.findall(r'tests/(way-[a-z0-9-]+)/([A-Za-z0-9_./-]*[A-Za-z0-9_])', text):
                if other != name and other in needed:
                    at = f'tests/{other}/{path}'
                    helpers.update(p for p in modes if p == at or p.startswith(at + '/'))
    helper = sorted(helpers)[0] if helpers else None
    controls = [('a tools/ file removed', 'tools/kernel-variant.sh'),
                ('a tests/ helper another staged suite names removed', helper),
                ('the folder of a suite it runs removed', f'tests/{suites[-1]}')]
    for what, rel in controls:
        if rel is None:
            faults.append(f'control "{what}": no such folder in the first stage')
            continue
        copy = scratch / 'control'
        if copy.exists():
            shutil.rmtree(copy)
        shutil.copytree(stage, copy, symlinks=True)
        target = copy / rel
        if target.is_dir() and not target.is_symlink():
            shutil.rmtree(target)
        elif target.exists() or target.is_symlink():
            target.unlink()
        wrong, _ = check(copy, suites)
        print(f'staging: control, {what} ({rel}): {len(wrong)} wrong')
        if not any(w.startswith(rel) for w in wrong):
            faults.append(f'control "{what}" ({rel}) passed')
for fault in faults:
    print(f'staging: FAIL {fault}')
if faults:
    raise SystemExit(1)
print(f'staging: PASS ({len(harnesses)} harnesses, 3 controls)')
STAGING
sed 's/^/way-tools:   /' "$SCRATCH/staging.out"
expect 0 "$status" "every staging harness stages all of tools/ and the tests/ folders its suites need, and its controls fail (exit status)"

verdict_end || exit 1
