# SPDX-License-Identifier: GPL-3.0-or-later
# Shared by the host scripts of tools/debvm/ (make-vm.sh, demonstrate.sh), sourced
# once WL is the repository root (resolved physically). Nothing here changes this machine: the
# checks read /sys, /dev/kvm's mode, the drive's use and the process table, and everything
# written is under local/.

debvm_fail() { echo "debvm: $*" >&2; exit 2; }

# The drive's limits (the project's own: builds refuse above 85%): a run starts only at 75% or
# below, and demonstrate.sh ends its run once the drive passes 85%.
DEBVM_START_PERCENT=75
DEBVM_STOP_PERCENT=85
DEBVM_DIR=$WL/local/tmp/debvm

debvm_disk_percent() {
    df -P -- "$WL/local" | awk 'NR == 2 { sub(/%$/, "", $5); print $5 }'
}
# The processes of one session, by its id (ps of procps, the whole process table).
debvm_session_pids() {
    ps -e -o pid= -o sid= | awk -v s="$1" '$2 == s { print $1 }'
}

# QEMU's processes of one session, read from each process's whole command line
# (/proc/<pid>/cmdline, its words NUL-separated: no column limit of ps, no word split on spaces).
# A process is QEMU when its program (word 0) is qemu-system-*, or when it is a Linux loader
# (ld-linux*.so*) whose --argv0 value or whose program (the first word after the loader's own
# options) is qemu-system-*: tools/toolroot-run.sh starts the tool root's QEMU as
#   <root>/host-run/usr/lib64/ld-linux-x86-64.so.2 --inhibit-cache --library-path <folders>
#     --argv0 qemu-system-x86_64 <root>/host-run/usr/bin/qemu-system-x86_64 <arguments>
# and neither its /proc/<pid>/comm nor word 0 changes. A process that only names QEMU among its
# arguments (timeout, the wrapper's sh, the runner) is not QEMU.
debvm_session_qemu() {
    for _dq in $(debvm_session_pids "$1"); do
        [ -r "/proc/$_dq/cmdline" ] || continue
        tr '\0' '\n' 2> /dev/null < "/proc/$_dq/cmdline" | awk -v pid="$_dq" '
            function base(word,   parts, n) { n = split(word, parts, "/"); return parts[n] }
            NR == 1 {
                if (base($0) ~ /^qemu-system-/) { print pid; exit }
                loader = (base($0) ~ /^ld-linux.*\.so/)
                if (!loader) exit
                next
            }
            want != "" { if (want == "--argv0" && base($0) ~ /^qemu-system-/) { print pid; exit } want = ""; next }
            /^--(library-path|argv0|preload|audit|inhibit-rpath|glibc-hwcaps-prepend|glibc-hwcaps-mask)$/ { want = $0; next }
            /^--/ { next }
            { if (base($0) ~ /^qemu-system-/) print pid; exit }'
    done
}

# debvm_stop_session <session id> <log> <reason>: stops the VM of one session and lets its runner
# clean up (tools/instance/run-instance.sh removes its disks on its way out; a signal to that
# removal would leave them on the drive):
#   1. TERM, once, to every process of the session (the runner, its boot pipeline, the scope,
#      timeout, QEMU: whatever process group each made for itself);
#   2. up to DEBVM_STOP_GRACE seconds for QEMU to end; a QEMU still there is sent KILL, QEMU's
#      processes alone, never the runner or its cleanup;
#   3. up to DEBVM_CLEANUP_BOUND seconds for the whole session to end by itself, signalling
#      nothing;
#   4. only past that bound, KILL to what is left (the cleanup did not finish: the caller removes
#      the run's disks itself, debvm_remove_disks).
# Each stage, with the process ids, goes to <log>. Returns 0 when the session ended by itself
# (step 3), 1 when it had to be killed (step 4), 2 when even that left a process.
DEBVM_STOP_GRACE=60
DEBVM_CLEANUP_BOUND=1800
debvm_stop_session() {
    _ds_sid=$1 _ds_log=$2
    _ds_all=$(debvm_session_pids "$_ds_sid" | tr '\n' ' ')
    echo "debvm: stopping run B ($3): TERM, once, to session $_ds_sid: $_ds_all" >> "$_ds_log"
    # shellcheck disable=SC2086  # process ids, one word each
    [ -z "$_ds_all" ] || kill -TERM $_ds_all 2> /dev/null || :
    _ds_n=0
    while [ -n "$(debvm_session_qemu "$_ds_sid")" ] && [ "$_ds_n" -lt "$DEBVM_STOP_GRACE" ]; do
        sleep 1
        _ds_n=$((_ds_n + 1))
    done
    _ds_qemu=$(debvm_session_qemu "$_ds_sid" | tr '\n' ' ')
    if [ -n "$_ds_qemu" ]; then
        echo "debvm: QEMU still running after $DEBVM_STOP_GRACE s: KILL to QEMU alone: $_ds_qemu" >> "$_ds_log"
        # shellcheck disable=SC2086
        kill -KILL $_ds_qemu 2> /dev/null || :
    else
        echo "debvm: QEMU ended after ${_ds_n} s" >> "$_ds_log"
    fi
    _ds_n=0
    while [ -n "$(debvm_session_pids "$_ds_sid")" ] && [ "$_ds_n" -lt "$DEBVM_CLEANUP_BOUND" ]; do
        sleep 1
        _ds_n=$((_ds_n + 1))
    done
    if [ -z "$(debvm_session_pids "$_ds_sid")" ]; then
        echo "debvm: run B stopped: the session ended by itself, its cleanup done, ${_ds_n} s after QEMU" >> "$_ds_log"
        return 0
    fi
    _ds_left=$(debvm_session_pids "$_ds_sid" | tr '\n' ' ')
    echo "debvm: the session did not end in $DEBVM_CLEANUP_BOUND s: KILL to $_ds_left (its cleanup did not finish)" >> "$_ds_log"
    _ds_n=0
    while _ds_left=$(debvm_session_pids "$_ds_sid") && [ -n "$_ds_left" ] && [ "$_ds_n" -lt 20 ]; do
        # shellcheck disable=SC2086
        kill -KILL $_ds_left 2> /dev/null || :
        sleep 1
        _ds_n=$((_ds_n + 1))
    done
    if [ -n "$(debvm_session_pids "$_ds_sid")" ]; then
        echo "debvm: NOT STOPPED: session $_ds_sid still has $(debvm_session_pids "$_ds_sid" | tr '\n' ' ')" >> "$_ds_log"
        return 2
    fi
    echo "debvm: run B stopped: the session killed" >> "$_ds_log"
    return 1
}

# debvm_remove_disks <marker> <instance folder> <log>: when the runner's own cleanup did not finish,
# its disk folder, which it names in <marker> (tools/instance/run-instance.sh writes it there and
# removes the marker after the folder: WL_PEAK_OVERLAY_MARKER), is removed here by
# tools/debvm/remove-disks.py on the selected tool root's Python (tools/toolroot-run.sh, -I):
# only a folder named as a run, directly in the physical instance folder, opened and removed
# through descriptors that never follow a link. Anything else is refused and named in <log>.
# Returns 0 when the folder was removed or there is no marker, 1 otherwise.
debvm_remove_disks() {
    [ -e "$1" ] || [ -L "$1" ] || return 0
    (
        . "$WL/tools/toolroot-select.sh" && toolroot_select || exit 1
        . "$WL/tools/toolroot-run.sh"
        # The program's own path as its argv[0]: Python finds its standard library from it.
        toolroot_run python3.13 usr/bin/python3.13 "$WL_TOOLROOT_SELECTED/host-run/usr/bin/python3.13" \
            -I -B "$WL/tools/debvm/remove-disks.py" "$1" "$2" "$3"
    ) || {
        [ -s "$3" ] && grep -q '^debvm: the disks named in ' "$3" ||
            echo "debvm: the disks named in $1 are left: the remover did not run (the tool root's Python)" >> "$3"
        return 1
    }
}

# debvm_watched <log> <poll seconds> <command>...: runs <command> in a session of its own (setsid)
# and waits for it. Every <poll seconds> the drive's use is read; once it is above
# DEBVM_STOP_PERCENT, or cannot be read, or this shell gets TERM, INT or HUP, the whole session is
# stopped (debvm_stop_session) and the reason recorded in <log>. Returns the command's status;
# 143 when it was stopped and the session ended by itself, 125 when it had to be killed (its
# cleanup did not finish: debvm_remove_disks) or a process was left.
debvm_watched() {
    _dw_log=$1 _dw_poll=$2
    shift 2
    rm -f -- "$_dw_log.session"
    setsid -w sh -c 'echo "$$" > "$0"; exec "$@"' "$_dw_log.session" "$@" &
    _dw_pid=$!
    _dw_sig= _dw_why= _dw_left= _dw_sleep=
    trap '_dw_sig=TERM' TERM
    trap '_dw_sig=INT' INT
    trap '_dw_sig=HUP' HUP
    _dw_n=0
    while [ ! -s "$_dw_log.session" ] && [ "$_dw_n" -lt 100 ] && kill -0 "$_dw_pid" 2> /dev/null; do
        sleep 0.1
        _dw_n=$((_dw_n + 1))
    done
    _dw_sid=$(cat "$_dw_log.session" 2> /dev/null)
    case "$_dw_sid" in ''|*[!0-9]*) _dw_why="its session id was not recorded" ;; esac
    while [ -z "$_dw_why" ] && kill -0 "$_dw_pid" 2> /dev/null; do
        if [ -n "$_dw_sig" ]; then _dw_why="run B got $_dw_sig"; break; fi
        _dw_p=$(debvm_disk_percent)
        case "$_dw_p" in
        ''|*[!0-9]*) _dw_why="the use of the drive of $WL/local cannot be read" ;;
        *) [ "$_dw_p" -le "$DEBVM_STOP_PERCENT" ] || _dw_why="the drive is $_dw_p% full, above $DEBVM_STOP_PERCENT%" ;;
        esac
        [ -z "$_dw_why" ] || break
        # A signal that came while the drive was read is acted on now, not after the sleep.
        if [ -n "$_dw_sig" ]; then _dw_why="run B got $_dw_sig"; break; fi
        sleep "$_dw_poll" &
        _dw_sleep=$!
        wait "$_dw_sleep" 2> /dev/null || :
        kill "$_dw_sleep" 2> /dev/null || :
    done
    if [ -n "$_dw_why" ]; then
        case "$_dw_sid" in
        ''|*[!0-9]*)
            echo "debvm: stopping run B ($_dw_why): KILL to $_dw_pid, its session unknown" >> "$_dw_log"
            kill -KILL "$_dw_pid" 2> /dev/null || :
            _dw_left=1 ;;
        *) debvm_stop_session "$_dw_sid" "$_dw_log" "$_dw_why" || _dw_left=1 ;;
        esac
    fi
    while :; do
        wait "$_dw_pid"
        _dw_status=$?
        kill -0 "$_dw_pid" 2> /dev/null || break
    done
    trap - TERM INT HUP
    if [ -n "$_dw_why" ]; then
        [ -z "$_dw_left" ] || return 125
        return 143
    fi
    return "$_dw_status"
}

debvm_disk_start() {
    _dp=$(debvm_disk_percent)
    case "$_dp" in ''|*[!0-9]*) debvm_fail "the use of the drive of $WL/local cannot be read" ;; esac
    [ "$_dp" -le "$DEBVM_START_PERCENT" ] ||
        debvm_fail "the drive of $WL/local is $_dp% full: a run starts only at $DEBVM_START_PERCENT% or below"
}

# Nested virtualisation, read only: the VM's own guests (builder, image builders, walks) need it.
debvm_nested() {
    for _dn in /sys/module/kvm_amd/parameters/nested /sys/module/kvm_intel/parameters/nested; do
        [ -r "$_dn" ] || continue
        case "$(cat "$_dn")" in 1|Y|y) echo "$_dn=$(cat "$_dn")"; return 0 ;; esac
    done
    return 1
}

# Is this run under the heavy lane? The same rule as tools/kernel-variant.sh (under_lane): an
# ancestor is "flock <...>/lane-heavy.lock <command>". The VM is a heavy guest for its whole run;
# it is never started outside the lane.
debvm_under_lane() {
    _dl=$$
    while [ "${_dl:-1}" -gt 1 ]; do
        if tr '\0' ' ' < "/proc/$_dl/cmdline" 2>/dev/null |
            grep -q -E '^flock( -[A-Za-z]+)* [^ ]*lane-heavy\.lock '; then
            return 0
        fi
        _dl=$(ps -o ppid= -p "$_dl" 2>/dev/null | tr -d ' ')
    done
    return 1
}

# debvm_memory_check <guest MiB> <margin MiB> [<meminfo file>]: the host has at least the guest's
# memory and the margin available (MemAvailable of /proc/meminfo, or the file a host case names);
# refused with one line saying how much there is and how much is needed. A guest whose memory the
# host has to page out meets KVM's asynchronous page faults, and Debian's kernel panicked on one in
# kernel mode ("Host injected async #PF in kernel mode", a targeted run B under host load).
debvm_memory_check() {
    _dmf=${3:-/proc/meminfo}
    _dma=$(awk '$1 == "MemAvailable:" && $3 == "kB" && $2 ~ /^[0-9]+$/ { print int($2 / 1024); exit }' "$_dmf" 2>/dev/null)
    case "$_dma" in
    ''|*[!0-9]*) echo "debvm: the host's available memory cannot be read (MemAvailable in $_dmf): refused" >&2; return 1 ;;
    esac
    _dmn=$(( $1 + $2 ))
    [ "$_dma" -ge "$_dmn" ] || {
        echo "debvm: the host has $_dma MiB available (MemAvailable), less than the VM's $1 MiB and a margin of $2 MiB ($_dmn MiB): refused; free memory on this machine first" >&2
        return 1
    }
}

# The kept layer of run A, named by what makes it: the package list, the provision step and the
# base's pins. A change to any of them is a new layer beside the old one.
debvm_layer() {
    _dd=$(cat "$WL/tools/debvm/packages.list" "$WL/tools/debvm/provision.sh" \
        "$WL/tools/instance/debian/image.env" "$WL/tools/instance/debian/archive-pins" | sha256sum | cut -c1-12)
    printf 'debvm-host-%s\n' "$_dd"
}

# debvm_packages: the package names of packages.list, one a line.
debvm_packages() {
    sed -e 's/#.*//' "$WL/tools/debvm/packages.list" | awk 'NF && !seen[$1]++ { print $1 }'
}

# debvm_results <runner log>: the results folder of a run that passed, from the runner's own line,
# and only one under local/tmp.
debvm_results() {
    _dr=$(sed -n 's@^run-instance: PASS .*results in \(.*\))$@\1@p' "$1" | tail -n 1)
    [ -n "$_dr" ] || _dr=$(sed -n 's@^run-instance: FAIL .*see \(.*\)/serial\.log$@\1/results@p' "$1" | tail -n 1)
    case "$_dr" in "$WL"/local/tmp/*) printf '%s\n' "$_dr" ;; *) return 1 ;; esac
}

# The three inputs run B takes from this machine, each checked before it is staged (the guest
# checks them again): the bundle of main, the pinned cloud image, the pinned kernel release with
# kernel.org's list. Nothing else of this machine goes into the VM.
# debvm_check_bundle <bundle> <commit>: a valid bundle whose one head, refs/heads/main, is <commit>.
debvm_check_bundle() {
    git bundle verify -q "$1" > /dev/null 2>&1 || { echo "debvm: $1 is not a valid bundle" >&2; return 1; }
    _db=$(git bundle list-heads "$1") || return 1
    [ "$_db" = "$2 refs/heads/main" ] ||
        { echo "debvm: the bundle $1 holds '$_db', not refs/heads/main at $2 alone" >&2; return 1; }
}
# debvm_check_image <file>: the image tools/instance/debian/image.env pins (both digests); needs
# tools/instance/base.sh sourced.
debvm_check_image() {
    instance_image_verified "$1" || { echo "debvm: $1 is not the pinned cloud image" >&2; return 1; }
}
# debvm_check_kernel <tarball> <sha256sums.asc>: the release kernel/base.env pins, listed with
# the same digest in kernel.org's list (tools/fetch-kernel.sh checks the pin again in the VM).
debvm_check_kernel() {
    (
        . "$WL/kernel/base.env"
        _dk=$(sha256sum < "$1" | cut -d ' ' -f 1)
        [ -n "$WL_KERNEL_SHA256" ] && [ "$_dk" = "$WL_KERNEL_SHA256" ] ||
            { echo "debvm: $1 has the SHA-256 $_dk, not the $WL_KERNEL_SHA256 kernel/base.env pins" >&2; exit 1; }
        _dl=$(awk -v name="linux-$WL_KERNEL_VERSION.tar.xz" '$2 == name { print $1 }' "$2")
        [ "$_dl" = "$_dk" ] ||
            { echo "debvm: $2 does not list linux-$WL_KERNEL_VERSION.tar.xz with that digest" >&2; exit 1; }
    )
}
