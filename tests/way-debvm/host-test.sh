#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Host test of tools/debvm/ (the clean Debian 13 VM). Never boots a guest, takes no lane and
# touches no network: it checks the scripts, the package list, the steps and the input checks,
# stages both payloads with --stage-only and checks what they hold, and that a run outside the
# lane is refused before anything starts.
#   sh tests/way-debvm/host-test.sh
# The staged payload of run B holds copies of the three inputs (about 0.6 GB under local/tmp,
# removed at the end).
set -eu
unset CDPATH
WL=$(CDPATH= cd -P -- "$(dirname -- "$0")/../.." && pwd -P && echo .)
WL=${WL%?}; WL=${WL%?}
cd "$WL"
fails=0
ok() { echo "way-debvm host: ok   $*"; }
bad() { echo "way-debvm host: FAIL $*"; fails=$((fails + 1)); }
mkdir -p "$WL/local/tmp"
T=$(mktemp -d "$WL/local/tmp/way-debvm-test.XXXXXXXX")
trap 'rm -rf -- "$T"' EXIT

# 1. The scripts parse; the guest scripts are POSIX sh (they run under Debian's dash).
for f in tools/debvm/*.sh tests/way-debvm/host-test.sh; do
    if sh -n "$f"; then ok "sh -n $f"; else bad "sh -n $f"; fi
done
if python3 -I -B -c 'import ast, sys; ast.parse(open(sys.argv[1]).read())' tools/debvm/py313-check.py; then
    ok "py313-check.py parses"
else
    bad "py313-check.py parses"
fi

# 2. The package list and the steps, by their rules (tests/way-debvm/lists.py).
if python3 -I -B tests/way-debvm/lists.py "$WL"; then ok "packages.list and steps.tsv"; else bad "packages.list and steps.tsv"; fi
# ... and the checker refuses what it must (each case alone, on a copy of the two lists).
for case in no-caller missing-word forbidden-package builder-set unknown-assignment undocumented-value \
    partial-value env-assignment env-ignore env-double-dash locked-env env-split env-split-quote flock-wait toolchain-set \
    missing-script locked-missing-script duplicate-step; do
    if python3 -I -B tests/way-debvm/lists.py "$WL" --mutate "$case" > "$T/lists-$case.out" 2>&1; then
        bad "lists.py accepts the case $case"
    else
        ok "lists.py refuses the case $case"
    fi
done

# 3. The input checks of tools/debvm/common.sh, on stand-ins.
(
    . tools/debvm/common.sh
    WL_INSTANCE_DIST=debian
    . tools/instance/base.sh
    . kernel/base.env
    r=0
    # A bundle of a small repository: main at its commit passes; another commit and a second head fail.
    git init -q -b main "$T/repo"
    git -C "$T/repo" -c user.name=t -c user.email=t@example.invalid commit -q --allow-empty -m one
    c1=$(git -C "$T/repo" rev-parse HEAD)
    git -C "$T/repo" -c user.name=t -c user.email=t@example.invalid commit -q --allow-empty -m two
    git -C "$T/repo" bundle create -q "$T/one.bundle" refs/heads/main 2> /dev/null
    git -C "$T/repo" branch -q other
    git -C "$T/repo" bundle create -q "$T/two.bundle" refs/heads/main refs/heads/other 2> /dev/null
    c2=$(git -C "$T/repo" rev-parse HEAD)
    debvm_check_bundle "$T/one.bundle" "$c2" 2> /dev/null || { echo "bundle: main at its commit refused"; r=1; }
    ! debvm_check_bundle "$T/one.bundle" "$c1" 2> /dev/null || { echo "bundle: another commit accepted"; r=1; }
    ! debvm_check_bundle "$T/two.bundle" "$c2" 2> /dev/null || { echo "bundle: a second head accepted"; r=1; }
    printf 'not a bundle\n' > "$T/bad.bundle"
    ! debvm_check_bundle "$T/bad.bundle" "$c2" 2> /dev/null || { echo "bundle: a file that is no bundle accepted"; r=1; }
    # An image that is not the pinned one.
    printf 'not the image\n' > "$T/image.qcow2"
    ! debvm_check_image "$T/image.qcow2" 2> /dev/null || { echo "image: a stand-in accepted"; r=1; }
    # A kernel release that is not the pinned one; the pinned digest listed under another name.
    printf 'not the release\n' > "$T/linux.tar.xz"
    printf '%s  linux-%s.tar.xz\n' "$(sha256sum < "$T/linux.tar.xz" | cut -d ' ' -f 1)" "$WL_KERNEL_VERSION" > "$T/sums.asc"
    ! debvm_check_kernel "$T/linux.tar.xz" "$T/sums.asc" 2> /dev/null || { echo "kernel: a stand-in accepted"; r=1; }
    if [ -f local/downloads/linux-$WL_KERNEL_VERSION.tar.xz ]; then
        printf '%s  linux-0.0.tar.xz\n' "$WL_KERNEL_SHA256" > "$T/other.asc"
        ! debvm_check_kernel "local/downloads/linux-$WL_KERNEL_VERSION.tar.xz" "$T/other.asc" 2> /dev/null ||
            { echo "kernel: a list that names another release accepted"; r=1; }
    fi
    # The drive's limit: a start above 75% is refused (the use as a stand-in reads it).
    ! (debvm_disk_percent() { echo 76; }; debvm_disk_start) 2> /dev/null || { echo "disk: 76% accepted"; r=1; }
    (debvm_disk_percent() { echo 75; }; debvm_disk_start) 2> /dev/null || { echo "disk: 75% refused"; r=1; }
    exit $r
) > "$T/inputs.out" 2>&1 && ok "input checks (bundle, image, kernel release, drive)" || { cat "$T/inputs.out"; bad "input checks"; }

# 4. Run A's payload: run.sh (provision.sh), bases, packages.txt, and nothing else.
if sh tools/debvm/make-vm.sh --stage-only "$T/a" > "$T/a.out" 2>&1 &&
    [ "$(cd "$T/a" && find . -mindepth 1 | LC_ALL=C sort | tr '\n' ' ')" = "./bases ./packages.txt ./run.sh " ] &&
    cmp -s "$T/a/run.sh" tools/debvm/provision.sh && [ -x "$T/a/run.sh" ] &&
    [ "$(cat "$T/a/bases")" = debian ] &&
    [ "$(cat "$T/a/packages.txt")" = "$(sed -e 's/#.*//' tools/debvm/packages.list | awk 'NF && !seen[$1]++ { print $1 }')" ]; then
    ok "make-vm.sh --stage-only stages exactly run.sh, bases, packages.txt"
else
    cat "$T/a.out"; bad "make-vm.sh --stage-only"
fi

# 5. Run B's payload: exactly the scripts, the commit and the three inputs, their digests matching.
. kernel/base.env
if [ ! -f "local/downloads/linux-$WL_KERNEL_VERSION.tar.xz" ]; then
    echo "way-debvm host: not run: the staging of run B (no local/downloads/linux-$WL_KERNEL_VERSION.tar.xz)"
else
    if sh tools/debvm/demonstrate.sh --stage-only "$T/b" > "$T/b.out" 2>&1; then
        list=$(cd "$T/b" && find . -mindepth 1 | LC_ALL=C sort | tr '\n' ' ')
        img=$(WL_INSTANCE_DIST=debian sh -c '. tools/instance/debian/image.env; echo "$WL_INSTANCE_IMAGE"')
        want="./bases ./commit ./image ./inputs ./inputs.sha256 ./inputs/$img ./inputs/linux-$WL_KERNEL_VERSION.tar.xz ./inputs/main.bundle ./inputs/sha256sums.asc ./layer ./py313-check.py ./run.sh ./steps.tsv "
        if [ "$list" = "$want" ] && cmp -s "$T/b/run.sh" tools/debvm/guest-demonstrate.sh &&
            [ "$(cat "$T/b/commit")" = "$(git rev-parse refs/heads/main)" ] &&
            (cd "$T/b/inputs" && sha256sum -c --quiet ../inputs.sha256) &&
            [ "$(git bundle list-heads "$T/b/inputs/main.bundle")" = "$(cat "$T/b/commit") refs/heads/main" ]; then
            ok "demonstrate.sh --stage-only stages exactly the scripts, the commit and the three inputs"
        else
            echo "staged: $list"; echo "wanted: $want"; bad "demonstrate.sh --stage-only holds what it must"
        fi
        rm -rf -- "$T/b"
    else
        cat "$T/b.out"; bad "demonstrate.sh --stage-only"
    fi
fi

# 6. Outside the lane, both runs are refused before anything starts (no guest, no file kept).
# Under the lane this case cannot be judged (the runs would start): it is then not run, and says so.
. tools/debvm/common.sh
if debvm_under_lane; then
    echo "way-debvm host: not run: the refusal outside the lane (this test runs under the lane)"
else
    for s in make-vm demonstrate; do
        if sh "tools/debvm/$s.sh" > "$T/$s.out" 2>&1; then
            bad "$s.sh ran outside the lane"
        elif grep -q 'run it under flock -x .*lane-heavy.lock\|no nested virtualisation\|/dev/kvm is not usable\|% full' "$T/$s.out"; then
            ok "$s.sh refused before anything starts ($(tail -n 1 "$T/$s.out" | cut -c1-80))"
        else
            cat "$T/$s.out"; bad "$s.sh failed for another reason"
        fi
    done
fi

# 7. Run B's guest side satisfies the host's archive check (tools/instance/debian/check-run.sh,
# which run-instance.sh runs for every networked run on the Debian base, and run B has the
# network): run-instance.sh puts the base's snapshot step on every payload disk, and
# guest-demonstrate.sh runs it first, before anything else, fails closed when it fails, and runs
# its recheck after the last step. A copy of guest-demonstrate.sh runs here with the payload folder
# in the scratch, a stand-in step that writes what the real one writes (results/archive-indexes.txt
# with the copies, the WAY-ARCHIVE index lines), a stand-in `ip`, and an `id` that ends the run
# right after (the account lookup is the next thing it does). Nothing of it needs root.
guest_run() { # <case> <stand-in step status>
    g=$T/guest-$1
    mkdir -p "$g/payload" "$g/results" "$g/bin"
    sed "s|^P=/way/payload\$|P=$g/payload|" tools/debvm/guest-demonstrate.sh > "$g/run.sh"
    printf 'WL_INSTANCE_DIST=debian\nWL_INSTANCE_USER=debian\n' > "$g/payload/.way-base"
    snap=$(printf '%04d%02d%02dT%06dZ' 2026 11 18 0)
cat > "$g/payload/.way-apt-snapshot.sh" <<EOF
echo "snapshot \$*" >> "$g/calls"
mkdir -p "\$WAY_RESULTS/archive-indexes"
echo 'debian/trixie $snap 0000 date key file' > "\$WAY_RESULTS/archive-indexes.txt"
: > "\$WAY_RESULTS/archive-indexes/file"
echo 'WAY-ARCHIVE index debian/trixie import=$snap sha256=0000 date=x signer=y'
echo 'WAY-ARCHIVE snapshot=$snap'
exit $2
EOF
    printf '#!/bin/sh\necho "default via 10.0.2.2 dev eth0"\n' > "$g/bin/ip"
    printf '#!/bin/sh\necho "id $*" >> "%s/calls"\nexit 1\n' "$g" > "$g/bin/id"
    chmod +x "$g/bin/ip" "$g/bin/id"
    # It ends with status 1 in both cases (the stand-in account lookup fails, or the step does).
    WAY_RESULTS=$g/results PATH="$g/bin:$PATH" sh "$g/run.sh" > "$g/out" 2>&1 || :
}
guest_run good 0
g=$T/guest-good
if [ "$(cat "$g/calls")" = "snapshot 
id -u debian" ] && [ -s "$g/results/archive-indexes.txt" ] && [ -f "$g/results/archive-indexes/file" ] &&
    grep -q '^WAY-ARCHIVE index ' "$g/out"; then
    ok "run B's payload runs the snapshot step first: its record and WAY-ARCHIVE lines are there for check-run.sh"
else
    cat "$g/calls" "$g/out"; bad "run B's payload runs the snapshot step first"
fi
guest_run failing 1
g=$T/guest-failing
if [ "$(cat "$g/calls")" = "snapshot " ] && grep -q '^WAY-DEBVM FAILED archive snapshot$' "$g/out"; then
    ok "run B's payload stops when the snapshot step fails, before anything else"
else
    cat "$g/calls" "$g/out"; bad "run B's payload stops when the snapshot step fails"
fi
# The rest, by the script's text: the staging puts the step on every payload disk of the base;
# the recheck comes after the steps' loop; no line prints a step's own text to the console (only
# WAY-DEBVM lines of the script and the step's WAY-ARCHIVE lines reach it, which the host judges).
loop_end=$(grep -n '^done < /run/way-debvm-steps$' tools/debvm/guest-demonstrate.sh | cut -d : -f 1)
recheck=$(grep -n 'way-apt-snapshot.sh --recheck debvm-demonstrate' tools/debvm/guest-demonstrate.sh | cut -d : -f 1)
if grep -q '^install -m 644 "$INSTANCE_ARCHIVE_STEP" "$DISKS/payload/.way-apt-snapshot.sh"$' tools/instance/run-instance.sh &&
    [ -n "$loop_end" ] && [ -n "$recheck" ] && [ "$recheck" -gt "$loop_end" ] &&
    ! grep -nE '(tail|cat|head|sed)[^>|]*"\$out/\$name/(log|tail|verdicts)"[^>]*$' tools/debvm/guest-demonstrate.sh; then
    ok "the step is on every payload disk, its recheck follows the last step, no step text reaches the console"
else
    bad "the snapshot step's staging, its recheck, or a step's text on the console"
fi

# 8. Run B's stop (tools/debvm/common.sh, debvm_watched, as demonstrate.sh runs the runner): the
# drive above 85%, its use unreadable, or TERM to the watching script stops the VM, and the
# runner's own cleanup, which removes its disks, runs to its end with nothing signalling it. A
# stand-in runner of run-instance.sh's shape: a TERM trap that waits for its foreground pipeline
# (as dash does); a disk folder in a stand-in instance folder, named as a run, with a few thousand
# files, that it names in a marker (WL_PEAK_OVERLAY_MARKER); an EXIT cleanup that takes
# CLEANUP_SECONDS and removes the folder, then the marker; and a pipeline in which `timeout` (a
# process group of its own) runs a stand-in QEMU started exactly as tools/toolroot-run.sh starts
# the tool root's QEMU: the [host-run] section's own loader with --argv0 qemu-system-x86_64 (the
# program a Python of the section that sleeps), so its /proc/<pid>/comm and word 0 are the
# loader's. The cases run with a narrow COLUMNS exported (ps would cut a long command line). Every
# run name is made at run time. The control shows the earlier finding: TERM to the runner's pid
# alone leaves that QEMU running.
S=$T/stop
mkdir -p "$S/instance"
cat > "$S/runner.sh" <<'EOF'
d=$1 wl=$2
disks=$d/instance/$(date -u +run-%Y%m%d-%H%M%S)-$$
trap 'exit 143' TERM
trap 'sleep "${CLEANUP_SECONDS:-0}"; rm -rf "$disks"; rm -f "$d/marker"' EXIT
mkdir -p "$disks/many"
printf '%s\n' "$disks" > "$d/marker"
i=0
while [ $i -lt 3000 ]; do : > "$disks/many/$i"; i=$((i + 1)); done
{ timeout 600 sh "$d/qemu.sh" "$d" "$wl"; } | cat
EOF
cat > "$S/qemu.sh" <<'EOF'
# The stand-in QEMU (qemu.sh <case folder> <checkout>), as tools/toolroot-bin/qemu-system-x86_64
# runs the real one: toolroot_run, the loader of the selected tool root's [host-run] section.
[ -z "${QEMU_IGNORES_TERM:-}" ] || trap '' TERM
echo "$$" > "$1/qemu.pid"
WL=$2
. "$WL/tools/toolroot-select.sh"
toolroot_select || exit 1
. "$WL/tools/toolroot-run.sh"
# A bare --argv0 leaves this Python no prefix of its own: its home is named instead.
PYTHONHOME=$WL_TOOLROOT_SELECTED/host-run/usr
export PYTHONHOME
toolroot_run python3.13 usr/bin/python3.13 qemu-system-x86_64 -c 'import time; time.sleep(600)'
EOF
cat > "$S/harness.sh" <<'EOF'
# harness.sh <checkout> <case folder> <drive: high|unreadable|low> [<command>...]
WL=$1 d=$2 drive=$3
shift 3
. "$WL/tools/debvm/common.sh"
DEBVM_STOP_GRACE=${STOP_GRACE:-5}
DEBVM_CLEANUP_BOUND=${CLEANUP_BOUND:-30}
COLUMNS=40
export COLUMNS
debvm_disk_percent() {
    if [ ! -s "$d/qemu.pid" ]; then echo 10; return; fi
    case "$drive" in high) echo 90 ;; unreadable) echo ;; *) echo 10 ;; esac
}
debvm_watched "$d/watch.log" 1 "$@"
EOF
stop_case() { # <case> <drive> [VAR=value...]: the case folder's runner under the harness, bounded
    d=$S/$1
    drive=$2
    shift 2
    mkdir -p "$d/instance"
    cp "$S/qemu.sh" "$d/"
    status=0
    env "$@" timeout 120 sh "$S/harness.sh" "$WL" "$d" "$drive" sh "$S/runner.sh" "$d" "$WL" > "$d/out" 2>&1 || status=$?
}
qemu_gone() { # <case folder>: its stand-in QEMU ran and is gone
    [ -s "$1/qemu.pid" ] && ! kill -0 "$(cat "$1/qemu.pid")" 2> /dev/null
}
cleaned() { # <case folder>: the runner's cleanup ran to its end (disks and marker gone)
    [ -z "$(ls -A "$1/instance" 2> /dev/null)" ] && [ ! -e "$1/marker" ]
}
show() { { cat "$1/out" "$1/watch.log" 2> /dev/null || :; }; echo "status $status"; }
stop_case high high CLEANUP_SECONDS=3
d=$S/high
if [ "$status" -eq 143 ] && qemu_gone "$d" && cleaned "$d" &&
    grep -q 'stopping run B (the drive is 90% full, above 85%): TERM, once, to session ' "$d/watch.log" &&
    grep -q '^debvm: run B stopped: the session ended by itself, its cleanup done' "$d/watch.log"; then
    ok "the drive above 85% stops the VM, and the runner's slow cleanup (3 s, 3000 files) runs to its end"
else
    show "$d"; bad "the drive above 85% stops the VM, and the runner's slow cleanup runs to its end"
fi
stop_case stubborn high QEMU_IGNORES_TERM=1 CLEANUP_SECONDS=2 STOP_GRACE=2
d=$S/stubborn
if [ "$status" -eq 143 ] && qemu_gone "$d" && cleaned "$d" &&
    grep -q '^debvm: QEMU still running after 2 s: KILL to QEMU alone: ' "$d/watch.log"; then
    ok "a QEMU that ignores TERM is killed alone after the grace; the runner's cleanup still runs to its end"
else
    show "$d"; bad "a QEMU that ignores TERM is killed alone after the grace"
fi
stop_case endless high CLEANUP_SECONDS=600 CLEANUP_BOUND=3
d=$S/endless
left=$(cat "$d/marker" 2> /dev/null)
if [ "$status" -eq 125 ] && qemu_gone "$d" && [ -d "$left" ] &&
    grep -q '^debvm: the session did not end in 3 s: KILL to ' "$d/watch.log" &&
    ( . tools/debvm/common.sh; debvm_remove_disks "$d/marker" "$d/instance" "$d/watch.log" ) &&
    [ ! -e "$left" ] && [ ! -e "$d/marker" ] &&
    grep -q "^debvm: the runner's cleanup did not finish: its disks $left were removed here" "$d/watch.log"; then
    ok "a cleanup that does not end in the bound is killed, and the run's disk folder is removed here, contained"
else
    show "$d"; bad "a cleanup that does not end in the bound: killed, and its disk folder removed here"
fi
# The removal (tools/debvm/remove-disks.py through debvm_remove_disks) takes only a run's folder
# directly in the physical instance folder, and removes it through descriptors: every shape below
# is refused with the folder, the outside and the marker left; the last case is removed whole, its
# links to the outside unlinked and their targets kept.
r=$S/remove
run=$(date -u +run-%Y%m%d-%H%M%S)
mkdir -p "$r/instance" "$r/victim/$run-1" "$r/outside"
echo keep > "$r/outside/file"
ln -s "$r/instance" "$r/same"
ln -s "$r/victim" "$r/swapped"
ln -s "$r/outside" "$r/instance/$run-2"
remove_case() { # <label> <marker text> <folder that must be left>
    printf '%s\n' "$2" > "$r/marker"
    if ! ( . tools/debvm/common.sh; debvm_remove_disks "$r/marker" "$r/instance" "$r/log" ) > /dev/null &&
        { [ -e "$3" ] || [ -L "$3" ]; } && [ -f "$r/marker" ] && [ "$(cat "$r/outside/file")" = keep ] &&
        tail -n 1 "$r/log" | grep -q '^debvm: the disks named in .* are left, refused: '; then
        ok "the removal refuses $1"
    else
        { tail -n 2 "$r/log" 2> /dev/null || :; }; bad "the removal refuses $1"
    fi
}
mkdir -p "$r/instance/$run-3"
remove_case "a parent named through a link to the instance folder" "$r/same/$run-3" "$r/instance/$run-3"
remove_case "a parent named through a link swapped to another folder" "$r/swapped/$run-1" "$r/victim/$run-1"
remove_case "a /./ part" "$r/instance/./$run-3" "$r/instance/$run-3"
remove_case "a leading /./" "/.$r/instance/$run-3" "$r/instance/$run-3"
remove_case "a /../ part" "$r/instance/../instance/$run-3" "$r/instance/$run-3"
remove_case "a leading /../" "/..$r/instance/$run-3" "$r/instance/$run-3"
remove_case "a root-level name (an empty parent)" "/$run-3" "$r/instance/$run-3"
remove_case "a relative path" "instance/$run-3" "$r/instance/$run-3"
remove_case "a pid that is not digits" "$r/instance/${run}-x3" "$r/instance/$run-3"
remove_case "a doubled slash" "$r/instance//$run-3" "$r/instance/$run-3"
remove_case "a trailing slash" "$r/instance/$run-3/" "$r/instance/$run-3"
remove_case "a folder that is not there (the marker kept)" "$r/instance/$run-4" "$r/instance/$run-3"
remove_case "a run folder that is a link to the outside" "$r/instance/$run-2" "$r/outside/file"
# An instance folder that is / itself (by its name or as /.): the marker '//<run>' is the
# instance's path, a slash and a run's name, character for character; refused by name, before
# anything at / is looked at.
for root in / /.; do
    printf '%s\n' "//$run-3" > "$r/marker"
    if ! ( . tools/debvm/common.sh; debvm_remove_disks "$r/marker" "$root" "$r/log" ) > /dev/null &&
        [ -f "$r/marker" ] && [ -d "$r/instance/$run-3" ] &&
        tail -n 1 "$r/log" | grep -q "^debvm: the disks named in .* are left, refused: the instance folder '$root' is / itself"; then
        ok "the removal refuses the instance folder $root (a marker of //run-...)"
    else
        { tail -n 1 "$r/log" 2> /dev/null || :; }; bad "the removal refuses the instance folder $root"
    fi
done
mkdir -p "$r/instance/$run-5/a/b"
: > "$r/instance/$run-5/a/b/f"
ln -s "$r/outside" "$r/instance/$run-5/a/dirlink"
ln -s "$r/outside/file" "$r/instance/$run-5/filelink"
printf '%s\n' "$r/instance/$run-5" > "$r/marker"
if ( . tools/debvm/common.sh; debvm_remove_disks "$r/marker" "$r/instance" "$r/log" ) > /dev/null &&
    [ ! -e "$r/instance/$run-5" ] && [ ! -e "$r/marker" ] && [ "$(cat "$r/outside/file")" = keep ] &&
    [ -d "$r/victim/$run-1" ] && [ -z "$(ls -A "$r/instance" | grep -v -e "^$run-2\$" -e "^$run-3\$")" ] &&
    grep -q "^debvm: the runner's cleanup did not finish: its disks $r/instance/$run-5 were removed here" "$r/log"; then
    ok "the removal removes a run's folder whole, its links unlinked, their targets and every other folder kept"
else
    { tail -n 2 "$r/log" 2> /dev/null || :; }; ls -A "$r/instance"; bad "the removal removes a run's folder whole"
fi
# A marker that is a FIFO is refused at once (opened O_NONBLOCK), and a marker path that is not
# UTF-8 is named in the log without the remover failing.
mkfifo "$r/fifo"
if ! timeout 30 env WL="$WL" sh -c '. "$WL/tools/debvm/common.sh"; debvm_remove_disks "$1" "$2" "$3"' x \
        "$r/fifo" "$r/instance" "$r/log" > /dev/null && tail -n 1 "$r/log" | grep -q 'is not a regular file'; then
    ok "the removal refuses a marker that is a FIFO, without waiting on it"
else
    { tail -n 1 "$r/log" 2> /dev/null || :; }; bad "the removal refuses a marker that is a FIFO"
fi
odd=$(printf '%s/odd-\377' "$r")
mkdir -p "$odd"
printf '%s\n' "$odd/instance/$run-6" > "$odd/marker"
if ! ( . tools/debvm/common.sh; debvm_remove_disks "$odd/marker" "$r/instance" "$r/log" ) > /dev/null &&
    tail -n 1 "$r/log" | grep -q '^debvm: the disks named in .* are left, refused: ' && [ -f "$odd/marker" ]; then
    ok "the removal names a marker path that is not UTF-8 in the log, and refuses it"
else
    { tail -n 1 "$r/log" 2> /dev/null || :; }; bad "the removal names a marker path that is not UTF-8"
fi
# The review's races and collisions (tests/way-debvm/remove-race.py), on the remover itself as
# debvm_remove_disks runs it: a parent of the instance folder swapped with a link to an outside
# folder, and the run folder swapped with a link to an outside folder while an entry lies at the
# earlier remover's quarantine name, 200 attempts each against a thread that swaps without pause;
# and an empty folder, a file and a link at that name. Nothing outside the run folder is removed.
for race in parent-swap leaf-swap collision; do
    if line=$(python3 -I -B tests/way-debvm/remove-race.py "$WL" "$r/race" "$WL/tools/debvm/remove-disks.py" "$race" 200); then
        ok "the removal under the $race case: ${line#remove-race: $race: }"
    else
        echo "$line"; bad "the removal under the $race case"
    fi
done
stop_case unreadable unreadable
d=$S/unreadable
if [ "$status" -eq 143 ] && qemu_gone "$d" && cleaned "$d" && grep -q 'cannot be read' "$d/watch.log"; then
    ok "a drive use that cannot be read stops the run (fails closed)"
else
    show "$d"; bad "a drive use that cannot be read stops the run"
fi
d=$S/signal
mkdir -p "$d/instance"
cp "$S/qemu.sh" "$d/"
env CLEANUP_SECONDS=2 timeout 120 sh "$S/harness.sh" "$WL" "$d" low sh "$S/runner.sh" "$d" "$WL" > "$d/out" 2>&1 &
h=$!
n=0
while [ ! -s "$d/qemu.pid" ] && [ $n -lt 100 ]; do sleep 0.1; n=$((n + 1)); done
kill -TERM "$h"
status=0
wait "$h" || status=$?
if [ "$status" -eq 143 ] && qemu_gone "$d" && cleaned "$d" && grep -q 'stopping run B (run B got TERM)' "$d/watch.log"; then
    ok "TERM to the watching script stops the VM: no QEMU left behind, the cleanup done"
else
    show "$d"; bad "TERM to the watching script stops the VM"
fi
d=$S/done
mkdir -p "$d"
status=0
timeout 60 sh "$S/harness.sh" "$WL" "$d" high sh -c 'exit 7' > "$d/out" 2>&1 || status=$?
if [ "$status" -eq 7 ] && ! grep -q 'stopping' "$d/watch.log" 2> /dev/null; then
    ok "a run that ends by itself keeps its own status, nothing stopped"
else
    cat "$d/out"; echo "status $status"; bad "a run that ends by itself keeps its own status"
fi
# The control: the earlier stop, TERM to the runner's pid alone.
d=$S/control
mkdir -p "$d/instance"
cp "$S/qemu.sh" "$d/"
sh "$S/runner.sh" "$d" "$WL" > /dev/null 2>&1 &
r=$!
n=0
while [ ! -s "$d/qemu.pid" ] && [ $n -lt 100 ]; do sleep 0.1; n=$((n + 1)); done
kill -TERM "$r"
sleep 3
if [ -s "$d/qemu.pid" ] && kill -0 "$(cat "$d/qemu.pid")" 2> /dev/null && kill -0 "$r" 2> /dev/null; then
    ok "control: TERM to the runner's pid alone leaves its QEMU (and the runner) running"
else
    bad "control: TERM to the runner's pid alone stopped QEMU (the case would prove nothing)"
fi
[ ! -s "$d/qemu.pid" ] || kill -TERM "$(cat "$d/qemu.pid")" 2> /dev/null || :
wait "$r" 2> /dev/null || :

# 9. The step redteam4-all (tests/way-redteam4/run.sh all, as its README gives it; one case here) runs with
# nothing set: its kernel is the coverage variant, asked through tools/kernel-out.sh as every
# suite asks for its own, from linux/ by default. A scratch copy of the suite and kernel-out.sh,
# with a stand-in tools/kernel-variant.sh that records what it is asked for and stops there.
R4=$T/redteam4
mkdir -p "$R4/tests/way-redteam4" "$R4/tools"
cp tests/way-redteam4/run.sh "$R4/tests/way-redteam4/"
cp tools/kernel-out.sh "$R4/tools/"
: > "$R4/env.sh"
printf 'echo "$* WL_KERNEL_SRC=${WL_KERNEL_SRC:-}" >> "%s/asked"\nexit 3\n' "$R4" > "$R4/tools/kernel-variant.sh"
env -u WL_KERNEL_SRC -u WL_KERNEL_OUT sh "$R4/tests/way-redteam4/run.sh" routes > "$R4/out" 2>&1 || :
if [ "$(cat "$R4/asked" 2> /dev/null)" = "coverage WL_KERNEL_SRC=$R4/linux" ] && ! grep -q 'set WL_KERNEL_SRC' "$R4/out" &&
    grep -qx 'coverage *kernel/configs/way-hardening.config tests/way-redteam4/kernel.config' kernel/variants.conf &&
    sh tools/kernel-variant.sh --fragments coverage | tr " " "\n" | grep -qx "$WL/tests/way-redteam4/kernel.config"; then
    ok "redteam4 with nothing set asks for its coverage variant from linux/, as every suite asks for its own"
else
    { cat "$R4/asked" "$R4/out" 2> /dev/null || :; }; bad "redteam4 with nothing set asks for its coverage variant"
fi
rm -f "$R4/asked"
env -u WL_KERNEL_SRC WL_KERNEL_OUT="$R4/private" sh "$R4/tests/way-redteam4/run.sh" routes > "$R4/out2" 2>&1 || :
if [ ! -e "$R4/asked" ] && grep -q "no kernel build at $R4/private" "$R4/out2"; then
    ok "redteam4 given a private WL_KERNEL_OUT uses it as it is and builds nothing"
else
    cat "$R4/out2"; bad "redteam4 given a private WL_KERNEL_OUT builds nothing"
fi

# The step linkpolicy-drain (tests/way-linkpolicy/drain.sh, as way-linkpolicy.md gives it) the same
# way: its instance kernel by variant, with nothing set.
mkdir -p "$R4/tests/way-linkpolicy"
cp tests/way-linkpolicy/drain.sh "$R4/tests/way-linkpolicy/"
rm -f "$R4/asked"
env -u WL_KERNEL_SRC -u WL_KERNEL_OUT sh "$R4/tests/way-linkpolicy/drain.sh" > "$R4/out3" 2>&1 || :
if [ "$(cat "$R4/asked" 2> /dev/null)" = "instance WL_KERNEL_SRC=$R4/linux" ] && ! grep -q 'name the instance kernel' "$R4/out3"; then
    ok "the link policy's drain with nothing set asks for the instance variant from linux/"
else
    { cat "$R4/asked" "$R4/out3" 2> /dev/null || :; }; bad "the link policy's drain with nothing set asks for the instance variant"
fi

[ "$fails" -eq 0 ] || { echo "way-debvm host: FAIL ($fails)"; exit 1; }
echo "way-debvm host: PASS"
