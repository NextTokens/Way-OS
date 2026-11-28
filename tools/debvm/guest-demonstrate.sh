#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY: run B of the clean Debian 13 VM, as the payload's run.sh (tools/debvm/demonstrate.sh
# stages it). Root only mounts the scratch disk, places the three inputs, starts the account's
# user manager and trims the disk between steps; every step runs as run A's ordinary account
# (named by run A for its layer, in the layer's /etc/way-debvm/account, in group kvm; not the base's `debian`,
# whose name the image's leak scan refuses; the VM's host name is made for the run, vm_hostname),
# with Debian's default PATH for a user and nothing of
# this project set: HOME, USER, LOGNAME, PATH, LANG, the account's runtime folder and bus, and a TMPDIR of its
# own under the checkout's local/tmp (the root disk is small; the scratch disk holds the work).
# The steps are tools/debvm/steps.tsv (a name, a tab, a command run by sh in the checkout), in
# order (a targeted run: the steps demonstrate.sh --steps staged, the names asked for in the
# payload's subset); a failing step is recorded and the next one still runs. Evidence: $WAY_RESULTS/demo/;
# for a FAILED step also what it left inside the VM, within fixed caps (evidence, below).
# Nothing a step prints reaches the console: its log, verdict lines and tail stay in the evidence
# (the console carries only this script's WAY-DEBVM lines and the snapshot step's WAY-ARCHIVE
# lines, which the host judges).
say() { echo "WAY-DEBVM $*"; }
die() { echo "WAY-DEBVM FAILED $*"; exit 1; }
P=/way/payload
L=/etc/way-debvm
KERNEL_HOSTNAME=/proc/sys/kernel/hostname HOSTS=/etc/hosts
MARK=/run/way-debvm-step-mark
[ -f $P/.way-base ] || die "no base record"
. $P/.way-base
[ "${WL_INSTANCE_DIST:-}" = debian ] || die "not the Debian base"
# The package indexes first, as on every payload of the base that has the network: the payload's
# snapshot step makes the pinned snapshot the only package source and proves its indexes; its
# record (results/archive-indexes.txt, with a copy of each index, and the WAY-ARCHIVE lines) is
# what the host checks again for every networked run (tools/instance/run-instance.sh,
# tools/instance/debian/check-run.sh). Nothing is installed here; the step's recheck after the
# last step shows that the indexes did not change during the run.
n=0
until ip route | grep -q '^default' || [ $n -ge 30 ]; do sleep 1; n=$((n + 1)); done
ip route | grep -q '^default' || die "no network"
sh $P/.way-apt-snapshot.sh || die "archive snapshot"
# The steps' account, run A's (provision.sh): never the base's own.
user=$(cat $L/account 2>/dev/null) || die "no account of run A in the layer ($L/account)"
case "$user" in ''|"$WL_INSTANCE_DIST"|"${WL_INSTANCE_USER:-}") die "the account '$user' is a name of the base" ;; esac
uid=$(id -u "$user" 2>/dev/null) || die "no account $user"
home=$(getent passwd "$user" | cut -d : -f 6)
runtime=/run/user/$uid
out=$WAY_RESULTS/demo
mkdir -p "$out"
# vm_hostname: the VM's host name for this run, wlvm- and eight hexadecimal digits from the
# kernel's random source, set on the running kernel and named in the hosts file (so that nothing
# asks a resolver for it); printed. Every instance is named way-instance by its seed, and the
# checks that search for this machine's names refuse a machine named as the project names its own
# guests (tools/machine-names.py); the account is run A's own (above). A name made for the run is in
# no file, so those checks judge here. Only this VM's running kernel is renamed: no seed, no layer.
vm_hostname() {
    _new=wlvm-$(od -A n -N 4 -t x1 /dev/urandom | tr -d ' \n')
    case "$_new" in
    wlvm-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) ;;
    *) return 1 ;;
    esac
    printf '%s\n' "$_new" > "$KERNEL_HOSTNAME" || return 1
    [ "$(cat "$KERNEL_HOSTNAME")" = "$_new" ] || return 1
    printf '127.0.1.1 %s\n' "$_new" >> "$HOSTS" || return 1
    printf '%s\n' "$_new"
}
vm_host=$(vm_hostname) || die "the VM's host name for the run could not be set"
commit=$(cat $P/commit)
folder=$(sed -n 's/^folder=\([^ ]*\) .*/\1/p' $P/image)
image=$(sed -n 's/.* image=\([^ ]*\)$/\1/p' $P/image)
# Each step's wall-clock bound: a step that boots guests has its own limits (WL_VM_SECONDS), a host
# step that hangs would otherwise take the rest of the run. Six hours: the longest steps (the
# release suite, the two builds of the image) take two to three here. Status 124 is a timeout.
STEP_SECONDS=21600
W=/srv/wl
C=$W/waylinux

# The record of the environment first: what run A installed is still all there is.
dpkg-query -W -f '${Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}\n' | LC_ALL=C sort > "$out/packages.tsv"
cp $L/packages.tsv "$out/packages-run-a.tsv" 2>/dev/null || die "no record of run A in the layer"
cp $L/policy.txt $L/system.txt "$out/" 2>/dev/null
cmp -s "$out/packages.tsv" "$out/packages-run-a.tsv" || die "the installed packages differ from run A's record"
{
    echo "commit $commit"
    echo "debian_version $(cat /etc/debian_version)"
    echo "kernel $(uname -r)"
    echo "python3 $(python3 --version 2>&1)"
    echo "cpus $(nproc) memory_kib $(awk '/^MemTotal/ { print $2 }' /proc/meminfo)"
    echo "kvm $(cat /etc/modules-load.d/way-debvm.conf) nested=$(cat /sys/module/kvm_*/parameters/nested 2>/dev/null | head -n 1)"
    echo "host_name $vm_host account $user"
    if [ -f $P/subset ]; then echo "steps TARGETED $(cat $P/subset)"; else echo "steps all"; fi
} > "$out/environment.txt"
sed 's/^/WAY-DEBVM environment /' "$out/environment.txt"
[ -c /dev/kvm ] || die "no /dev/kvm in the VM"

# The inputs, checked again here.
(cd $P/inputs && sha256sum -c --quiet ../inputs.sha256) || die "an input differs from its staged digest"
cp $P/inputs.sha256 "$out/"
mkdir -p $W
mount /dev/disk/by-label/way-scratch $W || die "no scratch disk"
chown "$user:" $W
systemctl start "user@$uid.service" || die "the user manager of $user"
n=0
until [ -S "$runtime/bus" ] || [ $n -ge 30 ]; do sleep 1; n=$((n + 1)); done
[ -S "$runtime/bus" ] || die "no session bus for $user"

# as_user <log> <command>: the command, by sh, in the checkout (or $W before it exists), as the
# account, with the environment above only.
as_user() {
    _log=$1 _cmd=$2 _tmp=$C/local/tmp/debvm-$3
    _dir=$C
    [ -d "$C" ] || _dir=$W
    [ ! -d "$C" ] || runuser -u "$user" -- mkdir -p "$_tmp"
    [ -d "$C" ] || _tmp=$W
    runuser -u "$user" -- env -i HOME="$home" USER="$user" LOGNAME="$user" \
        PATH=/usr/local/bin:/usr/bin:/bin LANG=C.UTF-8 XDG_RUNTIME_DIR="$runtime" \
        DBUS_SESSION_BUS_ADDRESS="unix:path=$runtime/bus" TMPDIR="$_tmp" \
        sh -c 'cd "$1" && exec timeout -k 60 "$3" prlimit --core=1:1 -- sh -c "$2"' as-user "$_dir" "$_cmd" "$STEP_SECONDS" > "$_log" 2>&1
}

# The checkout: main from the bundle, no network; the inputs where the scripts look for them.
as_user "$out/clone.log" "git clone -q --branch main $P/inputs/main.bundle $C && git -C $C rev-parse HEAD" setup ||
    die "the clone of the bundle"
[ "$(tail -n 1 "$out/clone.log")" = "$commit" ] || die "the checkout is not main at $commit"
as_user "$out/setup.log" "git config --global user.name 'WayLinux VM' && git config --global user.email vm@example.invalid &&
    mkdir -p local/downloads/$folder && cp $P/inputs/$image local/downloads/$folder/ && chmod a-w local/downloads/$folder/$image &&
    cp $P/inputs/linux-*.tar.xz $P/inputs/sha256sums.asc local/downloads/" setup || die "placing the inputs"
say "checkout main $commit"

# record: what the steps' builds leave on the scratch disk, kept on the results disk as it appears
# (after every step: the scratch disk does not come back, and a run stopped early keeps what it
# had). The tool root the toolroot step fetched: its five sections' MANIFEST files (the root's own,
# guest, kernel-rust, host-run, host-loader) and the loader section's SEALED, each copied with its
# SHA-256 in toolroot/digests.txt, and the fetch's summary line (snapshot, package and file counts,
# bytes). The builder's own record of every kernel output built in the builder guest (its
# .way-guest-built as BUILD, its .way-guest-manifest as MANIFEST, under builds/<output folder>),
# and the record of every prepared disk (the base, the builder's disk with its pinned tools, the
# layers). Each new one is named on the console once (WAY-DEBVM record ...).
record() {
    _r=$out/record
    _t=$C/local/toolroot-debian
    if [ ! -f "$_r/toolroot/digests.txt" ] && [ -f "$_t/MANIFEST" ]; then
        mkdir -p "$_r/toolroot"
        for _f in MANIFEST guest/MANIFEST kernel-rust/MANIFEST host-run/MANIFEST host-loader/MANIFEST host-loader/SEALED; do
            if [ -f "$_t/$_f" ]; then
                case "$_f" in */*) mkdir -p "$_r/toolroot/${_f%/*}" ;; esac
                cp "$_t/$_f" "$_r/toolroot/$_f"
                echo "$(sha256sum < "$_t/$_f" | cut -d ' ' -f 1) $_f"
            else
                echo "missing $_f"
            fi
        done > "$_r/toolroot/digests.txt"
        grep -a '^fetch-toolroot: snapshot=' "$out/toolroot/log" 2>/dev/null | tail -n 1 > "$_r/toolroot/fetch-summary.txt"
        sed 's/^/WAY-DEBVM record toolroot /' "$_r/toolroot/digests.txt"
    fi
    find "$C/local/build" -maxdepth 4 -name .way-guest-built -type f 2>/dev/null | LC_ALL=C sort |
        while IFS= read -r _b; do
            _d=${_b%/.way-guest-built}
            _n=$(printf '%s' "${_d#"$C/local/build/"}" | tr '/' '+')
            if [ -f "$_r/builds/$_n/BUILD" ] && cmp -s "$_b" "$_r/builds/$_n/BUILD"; then continue; fi
            mkdir -p "$_r/builds/$_n"
            cp "$_b" "$_r/builds/$_n/BUILD"
            [ ! -f "$_d/.way-guest-manifest" ] || cp "$_d/.way-guest-manifest" "$_r/builds/$_n/MANIFEST"
            say "record build $_n $(sha256sum < "$_b" | cut -d ' ' -f 1)"
        done
    for _f in "$C"/local/build/instance-debian/*.record; do
        [ -f "$_f" ] || continue
        mkdir -p "$_r/disks"
        cmp -s "$_f" "$_r/disks/${_f##*/}" && continue
        cp "$_f" "$_r/disks/"
        say "record disk ${_f##*/}"
    done
}

# evidence <step> <status> <start, seconds since the epoch> <seconds>: for a FAILED step, what it
# left inside the VM (the scratch disk does not come back), in the step's folder of the results disk:
#   vm-state.txt  the VM when the step ended: load, memory, pressure, the disks, the largest
#                 processes, and the VM's own kernel messages since the step began (an
#                 out-of-memory kill in the VM, which takes a guest's QEMU away, is one); and how
#                 many other files the step changed, not looked at;
#   vm.tar.gz     ONE archive (the host reads the results disk with tools/readback.py: plain
#                 regular files, 10000 entries in all) of the files under the checkout's local/tmp
#                 that the step made or changed (change time after its start mark) and whose names
#                 are those of logs, consoles and records (a guest's serial log and console, a
#                 builder guest's, the run folder's records, a payload's journals) or of pictures (a
#                 desktop walk's screenshots); of local/build, the logs; and the step's own log when
#                 it was too large for the results disk (TAILS/step.log);
#   vm-files.tsv  each of those files: its bytes, what was done with it, its path.
# Never taken, whatever else its name says: a file whose path or name suggests a secret (a folder
# .ssh, .gnupg, gnupg, keys, secret(s) or private; a name holding credential, secret, token, key or
# private, or ending .pem, .p12, .pfx, .crt or .der; an emulated TPM's state), and a file whose
# content holds key material (-----BEGIN or PRIVATE KEY, looked for in the copy that would be
# archived); nor a disk, kernel, object or archive (their names are none of the above). Each file is
# copied first, at the bytes counted for it, and the archive is made from the copies: nothing grows
# past its cap after the count. The caps: 16 MiB a file (EV_FILE: a larger text as its last 16 MiB
# under TAILS/, a larger picture left), 128 MiB of files a step before compression, the step's own
# log included (EV_STEP: texts first, then pictures, the smallest first), 1 MiB for vm-state.txt
# (EV_STATE) and 4 MiB for vm-files.tsv (EV_LIST), each cut at a line with a line saying so; 3 GiB a
# run for every byte of every failed step's evidence (EV_RUN, never passed: each file counts
# against what is left before it is written; the archive is kept only whole beside its state and
# list; the state and the list are cut to what is left, or not written; ev_put). The step's
# console line gives the numbers and which were written; demonstrate.sh puts them in SUMMARY.txt.
EV_FILE=16777216
EV_STEP=134217728
EV_STATE=1048576
EV_LIST=4194304
EV_RUN=3221225472
ev_run=0
# ev_cut <file> <bytes>: the file cut to at most that many bytes, at a line end, and a line saying so.
ev_cut() {
    _size=$(stat -c %s "$1")
    [ "$_size" -gt "$2" ] || return 0
    head -c "$(($2 - 200))" "$1" | sed '$d' > "$1.cut"
    echo "== cut here: $_size bytes in all, at most $2 kept" >> "$1.cut"
    mv -f "$1.cut" "$1"
}
# ev_put <staged file> <file on the results disk> [whole]: the file written only within what is left
# of the run's budget (EV_RUN less ev_run), counted before it is written: whole when it fits;
# else, unless it must be whole, cut at a line to what is left, saying so (ev_cut), when at
# least 256 bytes are left; else not written. ev_put_said: whole, cut or none.
ev_put() {
    _room=$((EV_RUN - ev_run))
    _size=$(stat -c %s "$1")
    if [ "$_size" -le "$_room" ]; then
        ev_put_said=whole
    elif [ -z "${3:-}" ] && [ "$_room" -ge 256 ]; then
        ev_cut "$1" "$_room"
        ev_put_said=cut
    else
        ev_put_said=none
        return 0
    fi
    _size=$(stat -c %s "$1")
    [ "$_size" -le "$_room" ] || { ev_put_said=none; return 0; }
    ev_run=$((ev_run + _size))
    mv -f "$1" "$2"
}
evidence() {
    _e=$out/$1 _s=$W/.debvm-evidence _nl='
'
    rm -rf -- "$_s"
    mkdir -p "$_s/F/TAILS"
    {
        echo "step $1 status=$2 seconds=$4 ended $(date -u +%Y-%m-%dT%H:%M:%SZ)"
        echo "load $(cat /proc/loadavg)"
        grep -E '^(MemTotal|MemAvailable|SwapTotal|SwapFree|Committed_AS):' /proc/meminfo
        for _p in cpu memory io; do
            [ ! -r /proc/pressure/$_p ] || sed "s/^/pressure $_p /" /proc/pressure/$_p
        done
        df -BM --output=target,size,used,avail / "$W" "$WAY_RESULTS"
        echo "== the largest processes (resident KiB, pid, name)"
        ps -e -o rss=,pid=,comm= --sort=-rss | head -n 15
        echo "== the VM's kernel messages since the step began"
        journalctl -k -b -q --no-pager -o short-monotonic --since "@$3" | tail -n 500
    } > "$_s/state" 2>&1
    # The step's own log, when it is on the scratch disk, counts towards the step's cap first.
    _steplog=0
    [ ! -f "$W/$1.log" ] || _steplog=$(stat -c %s "$W/$1.log")
    [ "$_steplog" -le "$EV_FILE" ] || _steplog=$EV_FILE
    # Every file the step made or changed (a name with a line end in it is none), its bytes first.
    (cd "$C" 2> /dev/null && find local/tmp local/build -xdev -type f -cnewer "$MARK" ! -name "*$_nl*" \
        -printf '%s\t%p\n' 2> /dev/null) | LC_ALL=C sort -t "$tab" -k 1,1n -k 2 > "$_s/changed"
    awk -F '\t' -v file="$EV_FILE" -v step="$((EV_STEP - _steplog))" -v keep="$_s/keep" -v tails="$_s/tails" \
        -v others="$_s/others" '
        function kind(path,   name, low) {
            low = tolower(path); name = low; sub(/^.*\//, "", name)
            if (low ~ /(^|\/)(\.ssh|\.gnupg|gnupg|keys|secrets?|private)\// ||
                name ~ /credential|secret|token|key|private|\.(pem|p12|pfx|crt|der)$/ || name ~ /^tpm2?-|permall|swtpm/) return "secret"
            if (low ~ /^local\/build\//) return name ~ /\.log$/ ? "text" : ""
            if (name ~ /^(serial|console|qemu|reasons|verdict|journal|dmesg|output)/ ||
                name ~ /\.(log|txt|out|err|stderr|stdout|tsv|json|status|export)$/) return "text"
            if (name ~ /\.(png|ppm)$/) return "picture"
            return ""
        }
        NF == 2 { k = kind($2)
            if (k == "") { other++; next }
            n++; size[n] = $1 + 0; path[n] = $2; what[n] = k }
        END {
            used = 0
            for (pass = 1; pass <= 2; pass++) for (i = 1; i <= n; i++) {
                if (what[i] != (pass == 1 ? "text" : "picture")) continue
                take = size[i]
                if (take > file) {
                    if (pass == 2) { what[i] = "left: a picture above the cap of one file"; continue }
                    take = file
                }
                if (used + take > step) { what[i] = "left: past the cap of one step"; continue }
                used += take
                if (size[i] > file) { what[i] = "kept: its last bytes, under TAILS/"; print path[i] > tails }
                else { what[i] = "kept"; printf "%s\t%s\n", size[i], path[i] > keep }
            }
            for (i = 1; i <= n; i++) {
                if (what[i] == "secret") what[i] = "left: a name of key material"
                printf "%s\t%s\t%s\n", size[i], what[i], path[i]
            }
            print other + 0 > others
        }' "$_s/changed" > "$_s/files"
    : >> "$_s/keep"
    : >> "$_s/tails"
    echo "== $(cat "$_s/others" 2> /dev/null || echo 0) other files the step changed, not looked at (no log, console, record or picture)" >> "$_s/state"
    # The copies, each at the bytes counted for it (a file that grew is not taken past them).
    while IFS="$tab" read -r _n _f; do
        mkdir -p "$_s/F/${_f%/*}"
        head -c "$_n" "$C/$_f" > "$_s/F/$_f" 2> /dev/null || rm -f "$_s/F/$_f"
    done < "$_s/keep"
    while IFS= read -r _f; do
        mkdir -p "$_s/F/TAILS/${_f%/*}"
        tail -c "$EV_FILE" "$C/$_f" > "$_s/F/TAILS/$_f" 2> /dev/null || rm -f "$_s/F/TAILS/$_f"
    done < "$_s/tails"
    [ ! -f "$W/$1.log" ] || tail -c "$_steplog" "$W/$1.log" > "$_s/F/TAILS/step.log"
    # Key material in what would be archived: such a copy is dropped, and its row says so.
    (cd "$_s/F" && grep -r -l -a -F -e '-----BEGIN' -e 'PRIVATE KEY' . 2> /dev/null | sed 's|^\./||' | LC_ALL=C sort) > "$_s/held"
    while IFS= read -r _f; do rm -f "$_s/F/$_f"; done < "$_s/held"
    awk -F '\t' -v held="$_s/held" 'BEGIN { while ((getline l < held) > 0) { sub(/^TAILS\//, "", l); h[l] = 1 } }
        $3 in h && $2 ~ /^kept/ { $2 = "left: key material in its content" } { print $1 "\t" $2 "\t" $3 }' \
        "$_s/files" > "$_s/list"
    ! grep -q -x 'TAILS/step.log' "$_s/held" || echo "== the step's own log holds key material: not kept" >> "$_s/state"
    (cd "$_s/F" && find . -type f | sed 's|^\./||' | LC_ALL=C sort) > "$_s/names"
    _kept=$(wc -l < "$_s/names")
    _left=$(grep -c "${tab}left: " "$_s/list" || :)
    ev_cut "$_s/state" "$EV_STATE"
    ev_cut "$_s/list" "$EV_LIST"
    _bytes=0
    if [ "$_kept" -gt 0 ]; then
        tar -czf "$_s/vm.tar.gz" --no-recursion --verbatim-files-from -C "$_s/F" -T "$_s/names" 2> "$_s/tar.err" ||
            sed 's/^/tar: /' "$_s/tar.err" | tail -n 5 >> "$_s/state"
        _bytes=$(stat -c %s "$_s/vm.tar.gz" 2> /dev/null || echo 0)
    fi
    # The results disk: every byte counts against what is left of the run's budget before it is
    # written (ev_put). The archive is kept only whole, and only when the state and the list fit
    # beside it; else the state says so, and the state and the list are each written whole, cut
    # to what is left, or not at all. The console line says which.
    if [ "$_bytes" -gt 0 ] && [ $((ev_run + _bytes + $(stat -c %s "$_s/state") + $(stat -c %s "$_s/list"))) -gt "$EV_RUN" ]; then
        sed -i "1a == no archive: with its $_bytes bytes the run's evidence would pass the cap of $EV_RUN bytes" "$_s/state"
        rm -f "$_s/vm.tar.gz"
        _bytes=0 _kept=0
    fi
    ev_put "$_s/state" "$_e/vm-state.txt"
    _state=$ev_put_said
    ev_put "$_s/list" "$_e/vm-files.tsv"
    _list=$ev_put_said
    _archive=none
    if [ "$_bytes" -gt 0 ]; then
        ev_put "$_s/vm.tar.gz" "$_e/vm.tar.gz" whole
        _archive=$ev_put_said
        [ "$_archive" = whole ] || _bytes=0 _kept=0
    fi
    rm -rf -- "$_s"
    say "evidence $1 kept=$_kept left=$_left archive_bytes=$_bytes state=$_state list=$_list archive=$_archive run_bytes=$ev_run"
}

# The steps.
: > "$out/steps.txt"
failed=0
tab=$(printf '\t')
grep -v -e '^#' -e '^[[:space:]]*$' $P/steps.tsv > /run/way-debvm-steps
while IFS=$tab read -r name command; do
    [ -n "$name" ] && [ -n "$command" ] || continue
    used=$(df -P $W | awk 'NR == 2 { sub(/%$/, "", $5); print $5 }')
    case "$used" in ''|*[!0-9]*)
        echo "STEP $name status=not-run reason=scratch-disk-unreadable" >> "$out/steps.txt"
        say "STEP $name not run: the use of the scratch disk cannot be read; the run stops"
        failed=$((failed + 1))
        break ;;
    esac
    if [ "$used" -gt 85 ]; then
        echo "STEP $name status=not-run reason=scratch-disk-${used}%" >> "$out/steps.txt"
        say "STEP $name not run: the scratch disk is ${used}% full"
        failed=$((failed + 1))
        continue
    fi
    mkdir -p "$out/$name"
    printf '%s\n' "$command" > "$out/$name/command"
    say "STEP $name start: $command"
    : > "$MARK"
    start=$(date +%s)
    status=0
    as_user "$out/$name/log" "$command" "$name" < /dev/null || status=$?
    seconds=$(( $(date +%s) - start ))
    tail -n 200 "$out/$name/log" > "$out/$name/tail"
    grep -a -E 'PASS|FAIL|refused|WAY-[A-Z]|^[a-z][a-z0-9/._-]*: ' "$out/$name/log" | tail -n 400 > "$out/$name/verdicts"
    # The whole log stays on the scratch disk only when it is large; the results disk is bounded.
    [ "$(stat -c %s "$out/$name/log")" -le 33554432 ] || { mv "$out/$name/log" "$W/$name.log"; echo moved > "$out/$name/log-moved"; }
    echo "STEP $name status=$status seconds=$seconds" >> "$out/steps.txt"
    say "STEP $name status=$status seconds=$seconds"
    record
    [ "$status" -eq 0 ] || { failed=$((failed + 1)); evidence "$name" "$status" "$start" "$seconds"; }
    fstrim $W > /dev/null 2>&1 || :
    df -BM --output=size,used,avail $W | awk -v s="$name" 'NR == 2 { print "WAY-DEBVM disk after " s ": size=" $1 " used=" $2 " available=" $3 }'
done < /run/way-debvm-steps
if ! sh $P/.way-apt-snapshot.sh --recheck debvm-demonstrate; then
    say "the package indexes changed during the run"
    failed=$((failed + 1))
fi
if [ "$(cat "$KERNEL_HOSTNAME")" != "$vm_host" ]; then
    say "the VM's host name changed during the run"
    failed=$((failed + 1))
fi
say "DONE steps=$(wc -l < "$out/steps.txt") failed=$failed"
[ "$failed" -eq 0 ]
