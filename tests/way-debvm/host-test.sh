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
WL=$(CDPATH= cd -P -- "${0%"${0##*/}"}../.." && pwd -P && echo .)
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

# The kernel release is judged by the digest kernel/base.env pins alone: no consumer of it names
# kernel.org's checksum list outside a comment (tools/fetch-kernel.sh no longer fetches it).
if awk '/^[[:space:]]*#/ { next } /sha256sums/ { print FILENAME ":" FNR ": " $0; found = 1 } END { exit found }' \
    tools/debvm/*.sh tools/fetch-kernel.sh tools/check-series.sh tools/build-kernel-guest.sh > "$T/lists.out"; then
    ok "no kernel-release consumer reads a checksum list"
else
    cat "$T/lists.out"; bad "a kernel-release consumer reads a checksum list"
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
# ... and the order: each case moves one step to after a step that uses what it makes, and is
# refused with a line naming that user (not for some other fault).
for pair in order-base:instance-kernel order-layer:desktop-check order-image:image-walk order-image-out:reprobuild \
    order-secureboot:secureboot-walk order-agentic:agentic-walk order-script:seats-walk \
    order-script-layer:phrase-run; do
    case=${pair%%:*} user=${pair#*:}
    if ! python3 -I -B tests/way-debvm/lists.py "$WL" --mutate "$case" > "$T/lists-$case.out" 2>&1 &&
        grep -q "^lists: steps.tsv:[0-9]*: $user " "$T/lists-$case.out" &&
        ! grep -v -q -e ' before the instance base disk is made ' -e ', which the later step ' "$T/lists-$case.out"; then
        ok "lists.py refuses the order case $case, naming $user"
    else
        cat "$T/lists-$case.out"; bad "lists.py refuses the order case $case, naming $user"
    fi
done

# ... and a layer in each form a Python script writes it (lists.py PY_LAYER), and not a comparison.
mkdir -p "$T/pyforms/tests"
cat > "$T/pyforms/tests/forms.py" <<'FORMS'
env = dict(os.environ, WL_INSTANCE_BASE='kwarg')
env = {'WL_INSTANCE_BASE': 'dict'}
env['WL_INSTANCE_BASE'] = 'item'
env.setdefault('WL_INSTANCE_BASE', 'default')
if env['WL_INSTANCE_BASE'] == 'compared':
    pass
FORMS
forms=$(python3 -I -B -c 'import sys; sys.path.insert(0, sys.argv[1]); import lists
print(" ".join(lists.layers(sys.argv[2], "BASE", "", ["tests/forms.py"])))' tests/way-debvm "$T/pyforms")
if [ "$forms" = 'kwarg dict item default' ]; then
    ok "lists.py reads a layer a Python script gives as a keyword, a dict entry, an item and a default, not a comparison"
else
    echo "$forms"; bad "lists.py reads a layer a Python script gives as a keyword, a dict entry, an item and a default, not a comparison"
fi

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
    # A kernel release that is not the pinned one is refused; the pinned one passes on its
    # digest alone, with no checksum list beside it.
    printf 'not the release\n' > "$T/linux.tar.xz"
    ! debvm_check_kernel "$T/linux.tar.xz" 2> /dev/null || { echo "kernel: a stand-in accepted"; r=1; }
    if [ -f local/downloads/linux-$WL_KERNEL_VERSION.tar.xz ]; then
        debvm_check_kernel "local/downloads/linux-$WL_KERNEL_VERSION.tar.xz" 2> /dev/null ||
            { echo "kernel: the pinned release refused"; r=1; }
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
        want="./bases ./commit ./image ./inputs ./inputs.sha256 ./inputs/$img ./inputs/linux-$WL_KERNEL_VERSION.tar.xz ./inputs/main.bundle ./layer ./py313-check.py ./run.sh ./steps.tsv "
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
# with the copies, the WAY-ARCHIVE index lines), a stand-in `ip`, the layer's record of run A's
# account (or none), and an `id` that ends the run right after (the account lookup is the next
# thing it does). Nothing of it needs root.
# The steps' account as run A names it (provision.sh, account_name).
sed -n '/^account_name() {$/,/^}$/p' tools/debvm/provision.sh > "$T/account.sh"
ACCT=$(sh -c '. "$1"; account_name' account "$T/account.sh")
guest_run() { # <case> <stand-in step status> [account recorded by run A, '-' for none]
    g=$T/guest-$1
    mkdir -p "$g/payload" "$g/results" "$g/bin" "$g/layer"
    sed -e "s|^P=/way/payload\$|P=$g/payload|" -e "s|^L=/etc/way-debvm\$|L=$g/layer|" \
        tools/debvm/guest-demonstrate.sh > "$g/run.sh"
    printf 'WL_INSTANCE_DIST=debian\nWL_INSTANCE_USER=debian\n' > "$g/payload/.way-base"
    [ "${3:-$ACCT}" = - ] || printf '%s\n' "${3:-$ACCT}" > "$g/layer/account"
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
id -u $ACCT" ] && [ -s "$g/results/archive-indexes.txt" ] && [ -f "$g/results/archive-indexes/file" ] &&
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
# The steps' account is run A's own (the layer's /etc/way-debvm/account), never the base's
# `debian`, whose name the image's leak scan refuses: a layer without the record, and a record
# naming the base's account or the base, stop run B before any account is used.
for pair in none:- base-account:debian; do
    case=${pair%%:*} account=${pair#*:}
    guest_run "account-$case" 0 "$account"
    g=$T/guest-account-$case
    if [ "$account" = - ]; then want='no account of run A in the layer'; else want="the account '$account' is a name of the base"; fi
    if [ "$(cat "$g/calls")" = "snapshot " ] && grep -q "^WAY-DEBVM FAILED $want" "$g/out"; then
        ok "run B refuses the account: $case"
    else
        cat "$g/calls" "$g/out"; bad "run B refuses the account: $case"
    fi
done
if grep -qxF 'user=$(account_name) || die "no name for the steps'"'"' account"' tools/debvm/provision.sh &&
    grep -qxF 'useradd --create-home --user-group --groups kvm "$user" || die "useradd $user"' tools/debvm/provision.sh &&
    grep -qxF "printf '%s\\n' \"\$user\" > /etc/way-debvm/account" tools/debvm/provision.sh &&
    ! grep -q -e '^user=\${WL_INSTANCE_USER' -e '^usermod ' tools/debvm/provision.sh; then
    ok "run A makes the steps' own account, names it, records it in the layer, and does not use the base's"
else
    bad "run A makes the steps' own account, names it, records it in the layer, and does not use the base's"
fi
# The account's name (provision.sh, account_name): wl and eight hexadecimal digits, a new one each
# time; judged by the export verifier's own word search (tools/sanitize-verify.py, machine_words:
# the account it runs as, matched as a word anywhere) over every tracked file, it finds nothing,
# so an export made in the VM is clean of it; the control, a word the tree does hold, is found.
# The checks' refusal (tools/machine-names.py) does not refuse it.
names=$(for n in 1 2 3 4 5; do sh -c '. "$1"; account_name' account "$T/account.sh"; done)
if [ "$(printf '%s\n' "$names" | grep -c -x 'wl[0-9a-f]\{8\}')" = 5 ] && [ "$(printf '%s\n' "$names" | sort -u | wc -l)" = 5 ] &&
    python3 -I -B - "$WL" $names provision > "$T/account-words.out" 2>&1 <<'PY'
import importlib.util, os, subprocess, sys
tree, names, control = sys.argv[1], sys.argv[2:-1], sys.argv[-1]
def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
verify = load('sanitize_verify', tree + '/tools/sanitize-verify.py')
refusal = load('machine_names', tree + '/tools/machine-names.py').refusal
files = [f for f in subprocess.run(['git', '-C', tree, 'ls-files', '-z'], capture_output=True, check=True).stdout.decode().split('\0') if f]
blobs = []
for f in files:
    try:
        blobs.append((f, open(os.path.join(tree, f), 'rb').read()))
    except (IsADirectoryError, FileNotFoundError):
        pass
def hits(account):
    os.environ['LOGNAME'] = os.environ['USER'] = account
    words = [rule for what, rule in verify.machine_words() if what == 'user name']
    assert len(words) == 1, words
    return [f for f, data in blobs if words[0].search(data)]
bad = [(n, hits(n)[:3]) for n in names if hits(n) or refusal([('user name', n)])]
found = hits(control)
print('names', ' '.join(names), 'bad', bad, 'control', len(found))
sys.exit(0 if not bad and found else 1)
PY
then
    ok "run A's account names are new each time, and the export verifier's own word search finds none of them in the tree (the control word is found)"
else
    cat "$T/account-words.out"; bad "run A's account names, judged by the export verifier's own word search over the tree"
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

# 10. What the first run B found, each held here (a guest inside a guest is not booted: each case
# runs the part that decides, on stand-ins).
F=$T/findings
mkdir -p "$F"
# 10a. The nested builder guest's records (tools/kernel-log.allow): the virtio TXQ line passes only
# with both nested:instance and kernel:debian-image; the invariant TSC's firmware line only on the
# VM's own boot (debvm-vm); "Unstable clock detected" nowhere (the invariant TSC removes it).
judge_case() { # <label> <expected status> <record> <scope>...
    _label=$1 _want=$2
    printf '%s\n' "$3" > "$F/kernel"
    shift 3
    _args=
    for _s in "$@"; do _args="$_args --scope $_s"; done
    # shellcheck disable=SC2086  # the scopes are single words
    _got=0; sh tools/judge-log.sh --kernel "$F/kernel" $_args > "$F/judge.out" 2>&1 || _got=$?
    if [ "$_got" = "$_want" ]; then ok "the judge: $_label"; else cat "$F/judge.out"; bad "the judge: $_label (status $_got, not $_want)"; fi
}
txq='<4>[   43.708788] net enp0s1: Unexpected TXQ (0) queue failure: -5'
judge_case "the nested builder's TXQ line passes in its scope" 0 "$txq" guest:instance nested:instance kernel:debian-image
judge_case "the TXQ line fails outside a nested guest" 1 "$txq" guest:instance kernel:debian-image
judge_case "the TXQ line fails on a nested guest of another kernel" 1 "$txq" guest:instance nested:instance config:way-dev
judge_case "a TXQ line of another card fails" 1 '<4>[   43.708788] net enp0s2: Unexpected TXQ (0) queue failure: -5' nested:instance kernel:debian-image
judge_case "a TXQ line of another queue fails" 1 '<4>[   43.708788] net enp0s1: Unexpected TXQ (1) queue failure: -5' nested:instance kernel:debian-image
judge_case "an unstable clock fails even nested" 1 '<4>[    1.952297] Unstable clock detected, switching default tracing clock to "global"' nested:instance kernel:debian-image
fw='<4>[    0.000000] [Firmware Bug]: TSC doesn'"'"'t count with P0 frequency!'
judge_case "the invariant TSC's firmware line passes on the VM's own boot" 0 "$fw" guest:instance debvm-vm kernel:debian-image
judge_case "the firmware line fails on any other boot" 1 "$fw" guest:instance nested:instance kernel:debian-image
# The VM's own slow timer interrupt (debvm-vm-hrtimer-interrupt): the VM's own boot on the image's
# kernel, once; nowhere else, in no other form.
hr='<4>[ 2147.178941] hrtimer: interrupt took 13936 ns'
judge_case "the VM's slow timer interrupt passes on the VM's own boot" 0 "$hr" guest:instance debvm-vm kernel:debian-image
judge_case "the slow timer interrupt fails on an instance of the image's kernel that is not the VM" 1 "$hr" guest:instance kernel:debian-image
judge_case "the slow timer interrupt fails on the VM's word with another kernel" 1 "$hr" guest:instance debvm-vm config:way-dev
judge_case "a second slow timer interrupt in one boot fails" 1 "$hr
<4>[ 2150.000001] hrtimer: interrupt took 20001 ns" guest:instance debvm-vm kernel:debian-image
judge_case "a slow timer interrupt at another priority fails" 1 '<3>[ 2147.178941] hrtimer: interrupt took 13936 ns' guest:instance debvm-vm kernel:debian-image
judge_case "a slow timer interrupt with words after it fails" 1 '<4>[ 2147.178941] hrtimer: interrupt took 13936 ns (again)' guest:instance debvm-vm kernel:debian-image
judge_case "a slow timer interrupt whose time is no number fails" 1 '<4>[ 2147.178941] hrtimer: interrupt took 1e9 ns' guest:instance debvm-vm kernel:debian-image
# ... and a nested builder guest's own (nested-builder-hrtimer-interrupt): a guest inside an
# instance of the project on the image's kernel, once; not a builder on a development machine, not
# another kernel, not twice, not at another priority or in another form. (The VM's own boot is
# judged on the development machine, never nested, so the two entries never meet in one boot.)
nhr='<4>[  381.927413] hrtimer: interrupt took 23627034 ns'
judge_case "a nested builder's slow timer interrupt passes in its scope" 0 "$nhr" guest:instance nested:instance kernel:debian-image
if grep -q 'passed by the allow-list: nested-builder-hrtimer-interrupt (1)$' "$F/judge.out"; then
    ok "the judge: a nested guest's record is the nested entry's, not the VM's own"
else
    cat "$F/judge.out"; bad "the judge: a nested guest's record is the nested entry's, not the VM's own"
fi
judge_case "the same record on a builder guest that is not nested fails" 1 "$nhr" guest:instance kernel:debian-image
judge_case "the same record on a nested guest of another kernel fails" 1 "$nhr" guest:instance nested:instance config:way-dev
judge_case "a second slow timer interrupt in a nested builder's boot fails" 1 "$nhr
<4>[  390.000001] hrtimer: interrupt took 20001 ns" guest:instance nested:instance kernel:debian-image
judge_case "a nested builder's slow timer interrupt at priority 3 fails" 1 '<3>[  381.927413] hrtimer: interrupt took 23627034 ns' guest:instance nested:instance kernel:debian-image
judge_case "a nested builder's slow timer interrupt with words after it fails" 1 '<4>[  381.927413] hrtimer: interrupt took 23627034 ns (again)' guest:instance nested:instance kernel:debian-image
# 10b. The nested scope's own test (run-instance.sh, instance_nested), on command lines of its own; the runner
# adds the word from it; demonstrate.sh gives the VM the invariant TSC and its word; boot.sh maps it.
sed -n '/^instance_nested() {$/,/^}$/p' tools/instance/run-instance.sh > "$F/nested.sh"
nested_case() { # <label> <expected status> <command line>
    printf '%s\n' "$3" > "$F/cmdline"
    _got=0; sh -c '. "$1"; instance_nested "$2"' nested "$F/nested.sh" "$F/cmdline" || _got=$?
    if [ "$_got" = "$2" ]; then ok "the nested test: $1"; else bad "the nested test: $1 (status $_got)"; fi
}
nested_case "an instance's token" 0 'root=PARTUUID=x ro console=ttyS0 way.payload panic=-1'
nested_case "the token with a value" 0 'console=ttyS0 way.payload=7140'
nested_case "a longer word is not the token" 1 'console=ttyS0 way.payloadx=1'
nested_case "a machine with no token" 1 'BOOT_IMAGE=/vmlinuz root=/dev/nvme0n1p2 ro quiet'
if [ ! -s "$F/nested.sh" ] || sh -c '. "$1"; instance_nested "$2"' nested "$F/nested.sh" "$F/no-such-cmdline"; then
    bad "the nested test: an unreadable command line is not nested"
else
    ok "the nested test: an unreadable command line is not nested"
fi
if grep -q -x '! instance_nested || scopes="$scopes --scope nested:instance"' tools/instance/run-instance.sh &&
    [ -s "$F/nested.sh" ]; then
    ok "run-instance.sh judges a nested guest with nested:instance"
else
    bad "run-instance.sh judges a nested guest with nested:instance"
fi
if grep -q '^    WL_VM_INVTSC=1 WL_INSTANCE_SCOPE=debvm-vm WL_VM_APPEND="\$VM_APPEND" \\$' tools/debvm/demonstrate.sh; then
    ok "run B's VM has the invariant TSC and the word debvm-vm"
else
    bad "run B's VM has the invariant TSC and the word debvm-vm"
fi
sed -n '/^cpu=host$/,/^esac$/p' tools/instance/boot.sh > "$F/cpu.sh"
invtsc_case() { # <value> <expected cpu or "refused">
    _got=$(WL_VM_INVTSC=$1 sh -c 'fail() { echo refused; exit 2; }; . "$1"; echo "$cpu"' cpu "$F/cpu.sh" 2> /dev/null || :)
    if [ "$_got" = "$2" ]; then ok "boot.sh: WL_VM_INVTSC=$1 gives $2"; else bad "boot.sh: WL_VM_INVTSC=$1 gives $_got, not $2"; fi
}
invtsc_case 0 host
invtsc_case 1 host,+invtsc
invtsc_case 2 refused
invtsc_case 'host,+x' refused
# 10c. The tool root's PATH selection and root selection in an instance that is not a builder guest
# (tools/toolroot-path.sh, tools/toolroot-select.sh): copies with the kernel command line and the
# process's status (its Uid: line) read from files of this test, so that the cases do not depend on
# the account that runs them. With the token and no tools/builder-guest.sh (a fixture checkout),
# sourcing works and PATH gets the tool root's folder; with a builder-guest test and a process that
# may be root (uid 0), its answer decides, and it is asked about the tree's tools folder; an
# ordinary user (a Uid line of exactly four numeric, non-zero fields: the clean VM's steps) stops
# before the test and gets the tool root; any other Uid line leaves the decision to the test.
G=$F/tree
mkdir -p "$G/tools/toolroot-bin"
for f in toolroot-path.sh toolroot-select.sh; do
    sed -e "s@/proc/cmdline@$F/cmdline@g" -e "s@/proc/self/status@$F/status@g" "tools/$f" > "$G/tools/$f"
done
printf 'console=ttyS0 way.payload=1\n' > "$F/cmdline"
printf 'Name:\tsh\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\n' > "$F/status"
path_case() { # <label> <expected: tool root first | as is>
    _got=$(WL=$G PATH=/usr/bin:/bin sh -c '. "$WL/tools/toolroot-path.sh" && printf "%s\n" "$PATH"' 2> "$F/path.err") || _got="failed: $(cat "$F/path.err")"
    case "$2:$_got" in
    "tool root first:$G/tools/toolroot-bin:"* | "as is:/usr/bin:/bin") ok "toolroot-path.sh in an instance: $1" ;;
    *) bad "toolroot-path.sh in an instance: $1 (PATH $_got)" ;;
    esac
}
path_case "a fixture checkout without tools/builder-guest.sh selects the tool root" "tool root first"
printf 'builder_guest_inside() { echo "$1" > "%s/asked"; return 1; }\n' "$F" > "$G/tools/builder-guest.sh"
path_case "an instance that is not a builder guest selects the tool root" "tool root first"
if [ "$(cat "$F/asked" 2> /dev/null)" = "$G/tools" ]; then ok "toolroot-path.sh asks the builder-guest test about the tree's tools"; else bad "toolroot-path.sh asks about $(cat "$F/asked" 2> /dev/null)"; fi
printf 'builder_guest_inside() { echo "$1" > "%s/asked"; return 0; }\n' "$F" > "$G/tools/builder-guest.sh"
path_case "a builder guest keeps its PATH" "as is"
rm -f "$F/asked"
if WL=$G sh -c '. "$WL/tools/toolroot-select.sh"; toolroot_in_builder_guest' && [ "$(cat "$F/asked" 2> /dev/null)" = "$G/tools" ]; then
    ok "toolroot-select.sh asks the builder-guest test about the tree's tools"
else
    bad "toolroot-select.sh asks the builder-guest test about the tree's tools (asked: $(cat "$F/asked" 2> /dev/null))"
fi
# ... an ordinary user (real and effective uid 1000) is no builder guest: neither script asks the
# test, the tool root is selected.
printf 'Name:\tsh\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n' > "$F/status"
rm -f "$F/asked"
path_case "an ordinary user in a builder guest's tree selects the tool root" "tool root first"
if [ ! -e "$F/asked" ] && ! WL=$G sh -c '. "$WL/tools/toolroot-select.sh"; toolroot_in_builder_guest' && [ ! -e "$F/asked" ]; then
    ok "an ordinary user stops before the builder-guest test, in both scripts"
else
    bad "an ordinary user stops before the builder-guest test, in both scripts (asked: $(cat "$F/asked" 2> /dev/null))"
fi
# ... a Uid line that is not four numeric fields (Uid: 1000 1000) does not stop either script: the
# builder-guest test decides (it answers "guest" here, so PATH is kept and the test was asked).
printf 'Name:\tsh\nUid:\t1000\t1000\n' > "$F/status"
rm -f "$F/asked"
path_case "a Uid line of two fields goes to the builder-guest test" "as is"
if WL=$G sh -c '. "$WL/tools/toolroot-select.sh"; toolroot_in_builder_guest' && [ "$(cat "$F/asked" 2> /dev/null)" = "$G/tools" ]; then
    ok "a Uid line of two fields goes to the builder-guest test, in both scripts"
else
    bad "a Uid line of two fields goes to the builder-guest test, in both scripts (asked: $(cat "$F/asked" 2> /dev/null))"
fi
printf 'Name:\tsh\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\n' > "$F/status"
rm -f "$G/tools/builder-guest.sh"
if WL=$G sh -c '. "$WL/tools/toolroot-select.sh"; toolroot_in_builder_guest'; then
    bad "toolroot-select.sh: no builder guest without tools/builder-guest.sh"
else
    ok "toolroot-select.sh: no builder guest without tools/builder-guest.sh"
fi
# ... the control: the form of 514897f7 (no check for the file) fails in such a fixture.
if git cat-file -e 514897f7:tools/toolroot-path.sh 2> /dev/null; then
    git show 514897f7:tools/toolroot-path.sh | sed "s@/proc/cmdline@$F/cmdline@g" > "$G/tools/toolroot-path.sh"
    if WL=$G PATH=/usr/bin:/bin sh -c '. "$WL/tools/toolroot-path.sh"' > /dev/null 2>&1; then
        bad "the control: toolroot-path.sh of 514897f7 fails in a fixture without tools/builder-guest.sh"
    else
        ok "the control: toolroot-path.sh of 514897f7 fails in a fixture without tools/builder-guest.sh"
    fi
else
    echo "way-debvm host: note: no commit 514897f7 in this repository; the control of 10c is not run"
fi
# 10d. tests/way-recovery/run.sh uki with nothing set (the VM's case): its Secure Boot scratch is the
# Debian default, not an unset variable; a stand-in keys.sh stops it there.
K=$F/recovery
mkdir -p "$K/tests/way-recovery" "$K/image/secureboot"
cp tests/way-recovery/run.sh "$K/tests/way-recovery/"
printf 'secureboot_keys() { echo "scratch $TMPDIR"; exit 0; }\n' > "$K/image/secureboot/keys.sh"
K_phys=$(CDPATH= cd -P -- "$K" && pwd -P && echo .); K_phys=${K_phys%?}; K_phys=${K_phys%?}
if out=$(env -u WL_SECUREBOOT_SCRATCH -u WL_INSTANCE_DIST sh "$K/tests/way-recovery/run.sh" uki 2>&1) &&
    [ "$out" = "scratch $K_phys/local/tmp/way-secureboot-debian" ]; then
    ok "the recovery walk's uki case with nothing set takes the Debian Secure Boot scratch"
else
    bad "the recovery walk's uki case with nothing set: $out"
fi
if out=$(WL_SECUREBOOT_SCRATCH=$K/given sh "$K/tests/way-recovery/run.sh" uki 2>&1) && [ "$out" = "scratch $K/given" ]; then
    ok "the recovery walk's uki case takes a given WL_SECUREBOOT_SCRATCH"
else
    bad "the recovery walk's uki case with a given scratch: $out"
fi
# 10e. The services' scenarios under GNU coreutils (Debian's mkdir, which makes a path's folders by
# entering each: through /proc/self/cwd it ends in /proc/<pid>). The control shows this mkdir does
# that; one scenario of the plain build then passes.
gnu=
if mkdir --version 2> /dev/null | head -n 1 | grep -q 'GNU coreutils'; then
    gnu=$PATH
elif [ -x /usr/bin/gnumkdir ]; then
    mkdir -p "$F/gnu"
    ln -s /usr/bin/gnumkdir "$F/gnu/mkdir"
    gnu=$F/gnu:$PATH
fi
if [ -n "$gnu" ]; then
    mkdir -p "$F/cwd"
    if (cd "$F/cwd" && PATH=$gnu mkdir -p /proc/self/cwd/x) 2> /dev/null; then
        bad "the control: GNU mkdir -p through /proc/self/cwd fails"
    else
        ok "the control: GNU mkdir -p through /proc/self/cwd fails"
    fi
    if PATH=$gnu WL_SERVICE_TEST_ROOT=$F/services sh tests/way-services/run.sh plain s01 > "$F/services.out" 2>&1; then
        ok "the services' scenario s01 passes under GNU coreutils"
    else
        tail -n 8 "$F/services.out"; bad "the services' scenario s01 passes under GNU coreutils"
    fi
else
    echo "way-debvm host: note: no GNU mkdir here; the services case under GNU coreutils is not run"
fi
# 10f. Run B's record (tools/debvm/guest-demonstrate.sh, record): the tool root's five MANIFEST files
# and SEALED with their digests and the fetch summary; every guest-built output's BUILD and MANIFEST,
# a nested one too; every disk record. A second call adds nothing.
D=$F/record
mkdir -p "$D/c/local/toolroot-debian/guest" "$D/c/local/toolroot-debian/kernel-rust" \
    "$D/c/local/toolroot-debian/host-run" "$D/c/local/toolroot-debian/host-loader" \
    "$D/c/local/build/kernel-instance-guest" "$D/c/local/build/way-agentic/kernel" \
    "$D/c/local/build/kernel-host" "$D/c/local/build/instance-debian" "$D/out/toolroot"
for f in MANIFEST guest/MANIFEST kernel-rust/MANIFEST host-run/MANIFEST host-loader/MANIFEST host-loader/SEALED; do
    echo "the file $f" > "$D/c/local/toolroot-debian/$f"
done
snapshot=$(printf '%04d%02d%02dT%06dZ' 2026 11 18 0)
echo "fetch-toolroot: snapshot=$snapshot packages=87 root=/x" > "$D/out/toolroot/log"
for d in kernel-instance-guest way-agentic/kernel; do
    echo "BUILD of $d" > "$D/c/local/build/$d/.way-guest-built"
    echo "MANIFEST of $d" > "$D/c/local/build/$d/.way-guest-manifest"
done
echo 'a host build' > "$D/c/local/build/kernel-host/vmlinux"
echo 'base record' > "$D/c/local/build/instance-debian/base-debian-image-x.qcow2.record"
sed -n '/^record() {$/,/^}$/p' tools/debvm/guest-demonstrate.sh > "$D/record.sh"
C=$D/c out=$D/out sh -c 'say() { echo "WAY-DEBVM $*"; }; . "$1"; record; record' record "$D/record.sh" > "$D/console" 2>&1 || :
r=$D/out/record
if [ "$(wc -l < "$r/toolroot/digests.txt")" = 6 ] && ! grep -q '^missing' "$r/toolroot/digests.txt" &&
    [ "$(grep -c '^WAY-DEBVM record toolroot ' "$D/console")" = 6 ] &&
    (cd "$r/toolroot" && awk '{ print $1 "  " $2 }' digests.txt | sha256sum -c --quiet) &&
    grep -q "^fetch-toolroot: snapshot=$snapshot " "$r/toolroot/fetch-summary.txt" &&
    [ "$(cat "$r/builds/kernel-instance-guest/BUILD")" = 'BUILD of kernel-instance-guest' ] &&
    [ "$(cat "$r/builds/way-agentic+kernel/MANIFEST")" = 'MANIFEST of way-agentic/kernel' ] &&
    [ ! -e "$r/builds/kernel-host" ] && [ -f "$r/disks/base-debian-image-x.qcow2.record" ] &&
    [ "$(grep -c '^WAY-DEBVM record build ' "$D/console")" = 2 ] &&
    [ "$(grep -c '^WAY-DEBVM record disk ' "$D/console")" = 1 ]; then
    ok "run B's record keeps the tool root's manifests and seal, each guest build's record and each disk's, once"
else
    cat "$D/console"; ls -R "$r" 2> /dev/null || :; bad "run B's record"
fi

# 10g. The ask suite's sanitizer variant: the broker the setup service starts (with the service's
# own environment) loads the tool root's sanitizer runtimes, from a folder of links to those two
# alone, never the machine's; the plain variant's broker is given nothing.
A=$F/ask
if WAY_ASK_SCRATCH=$A sh tests/way-ask/run.sh san > "$F/ask.out" 2>&1; then
    ok "the ask suite's sanitizer variant passes"
else
    tail -n 8 "$F/ask.out"; bad "the ask suite's sanitizer variant passes"
fi
w=$(ls -d "$A"/run-* 2> /dev/null | head -n 1)
broker=$WL/local/build/way-ask/product-san/bin/wayllm-broker
if [ -n "$w" ] && grep -q "^LD_LIBRARY_PATH=$w/san-runtimes exec $broker " "$w/san/serve/validator" &&
    trace=$(env -i LD_TRACE_LOADED_OBJECTS=1 LD_LIBRARY_PATH="$w/san-runtimes" "$broker" 2>&1) &&
    printf '%s\n' "$trace" | grep -q "libasan.so.8 => $w/san-runtimes/libasan.so.8 " &&
    [ -L "$w/san-runtimes/libasan.so.8" ] && [ "$w/san-runtimes/libasan.so.8" -ef local/toolroot-debian/usr/lib/x86_64-linux-gnu/libasan.so.8 ]; then
    ok "the sanitizer broker is started on the tool root's libasan"
else
    bad "the sanitizer broker is started on the tool root's libasan"
fi

# 10h. Run B's VM takes no asynchronous page faults from the host (no-kvmapf; a targeted run's VM
# panicked on one under host memory pressure), and starts only with its memory and a margin
# available. The command line: demonstrate.sh gives the runner WL_VM_APPEND="$VM_APPEND", the
# runner keeps a caller's WL_VM_APPEND, and boot.sh, run here with a stand-in QEMU that records its
# arguments, ends the guest's -append with it. The memory check on stand-in meminfo files.
V=$F/vm
mkdir -p "$V/bin"
sed -n '/^VM_MEMORY=/,/^MEMORY_MARGIN=/p' tools/debvm/demonstrate.sh > "$V/settings.sh"
vm_append=$(sh -c '. "$1"; printf "%s" "$VM_APPEND"' settings "$V/settings.sh")
if [ "$vm_append" = no-kvmapf ] &&
    grep -q '^    WL_VM_INVTSC=1 WL_INSTANCE_SCOPE=debvm-vm WL_VM_APPEND="\$VM_APPEND" \\$' tools/debvm/demonstrate.sh &&
    grep -q 'WL_VM_APPEND="way.payload$inner log_buf_len=16M$ENDS ${WL_VM_APPEND:-}"' tools/instance/run-instance.sh; then
    ok "run B gives its VM no-kvmapf, and the runner keeps it on the guest's command line"
else
    bad "run B gives its VM no-kvmapf, and the runner keeps it on the guest's command line ($vm_append)"
fi
printf '#!/bin/sh\nprintf "%%s\\n" "$@" > "%s/argv"\n' "$V" > "$V/bin/qemu-system-x86_64"
chmod 755 "$V/bin/qemu-system-x86_64"
: > "$V/disk.qcow2"
if kernel=$(sh tools/instance/debian/image-kernel.sh 2> "$V/kernel.err") &&
    PATH=$V/bin:$PATH WL_KERNEL_OUT=$kernel WL_VM_SECONDS=30 WL_VM_APPEND="way.payload log_buf_len=16M $vm_append" \
        sh tools/instance/boot.sh debvm-host-append "$V/disk.qcow2" "$V/serial.log" > "$V/boot.out" 2>&1 &&
    sed -n '/^-append$/{n;p;q}' "$V/argv" | grep -q ' way.payload log_buf_len=16M no-kvmapf$'; then
    ok "boot.sh ends the VM's kernel command line with way.payload and no-kvmapf"
else
    { cat "$V/kernel.err" "$V/boot.out" 2> /dev/null || :; }; bad "boot.sh ends the VM's kernel command line with no-kvmapf"
fi
memory_case() { # <label> <expected status> <meminfo text>
    printf '%s\n' "$3" > "$V/meminfo"
    _got=0; ( . tools/debvm/common.sh; debvm_memory_check 24576 8192 "$V/meminfo" ) > "$V/memory.out" 2>&1 || _got=$?
    if [ "$_got" = "$2" ]; then ok "the memory check: $1"; else cat "$V/memory.out"; bad "the memory check: $1 (status $_got)"; fi
}
memory_case "enough available memory starts" 0 "$(printf 'MemTotal: 75000000 kB\nMemFree: 1000000 kB\nMemAvailable: 33554432 kB')"
memory_case "less than the VM and its margin is refused" 1 "$(printf 'MemTotal: 75000000 kB\nMemAvailable: 33554431 kB')"
memory_case "no MemAvailable line is refused" 1 "$(printf 'MemTotal: 75000000 kB\nMemFree: 60000000 kB')"
memory_case "a malformed MemAvailable is refused" 1 "$(printf 'MemAvailable: lots kB')"
if ( . tools/debvm/common.sh; debvm_memory_check 24576 8192 "$V/no-such-meminfo" ) 2> "$V/memory.out"; then
    bad "the memory check: an unreadable meminfo is refused"
else
    ok "the memory check: an unreadable meminfo is refused"
fi
printf 'MemAvailable: 1048576 kB\n' > "$V/meminfo"
( . tools/debvm/common.sh; debvm_memory_check 24576 8192 "$V/meminfo" ) 2> "$V/memory.out" || :
if grep -q '^debvm: the host has 1024 MiB available (MemAvailable), less than the VM.s 24576 MiB and a margin of 8192 MiB (32768 MiB): refused' "$V/memory.out" &&
    grep -q '^debvm_memory_check "\$VM_MEMORY" "\$MEMORY_MARGIN" /proc/meminfo || exit 1$' tools/debvm/demonstrate.sh &&
    [ "$(sh -c '. "$1"; echo "$VM_MEMORY $MEMORY_MARGIN"' settings "$V/settings.sh")" = '24576 8192' ]; then
    ok "demonstrate.sh checks the host's memory for its VM, and the refusal says how much"
else
    cat "$V/memory.out"; bad "demonstrate.sh checks the host's memory for its VM"
fi

# 11. What the second run B found, each held here.
N=$T/second
mkdir -p "$N"
# 11a. An instance boot's suite word is the name of the folder its payload is in
# (tools/instance/run-instance.sh), and run B gives each step a TMPDIR of its own. The auditquote
# suite's three runners, run in a tree of stand-ins (the real build.sh up to its PAYLOAD= line, an
# instance_boot that writes down the payload it is given): under no TMPDIR, run B's form of one,
# one with a trailing slash and one already named way-auditquote, the payload is in a folder named
# way-auditquote, and the runner's own lines give suite:way-auditquote. The other way: a folder of
# another name, and WL_INSTANCE_SCOPE (which a caller sets), do not give the word, and the two
# records the suite provokes on purpose fail.
Q=$N/suite
mkdir -p "$Q/tree/tools/instance" "$Q/tree/tests/way-auditquote" "$Q/tree/local/disks"
: > "$Q/tree/env.sh"
echo 'kernel_out() { WL_KERNEL_OUT=$WL/local/kernel; }' > "$Q/tree/tools/kernel-out.sh"
echo 'INSTANCE_OUT=$WL/local/disks' > "$Q/tree/tools/instance/base.sh"
echo 'instance_boot() { printf "%s\n" "$2" > "$WL/given"; exit 0; }' > "$Q/tree/tools/instance/guest-lines.sh"
cp tests/way-auditquote/run.sh tests/way-auditquote/race.sh tests/way-auditquote/replay.sh "$Q/tree/tests/way-auditquote/"
{ sed -n '1,/^PAYLOAD=/p' tests/way-auditquote/build.sh; echo 'mkdir -p "$PAYLOAD"; printf "%s\n" "$PAYLOAD"'; } > "$Q/tree/tests/way-auditquote/build.sh"
sed -n '/^word() { /,/^done$/p' tools/instance/run-instance.sh > "$Q/words.sh"
words_of() { # <payload folder> [<WL_INSTANCE_SCOPE>]: the scope words the runner gives that boot
    PAYLOAD=$1 INSTANCE_DIST=debian WL_INSTANCE_SCOPE=${2:-} sh -c '. "$1"; printf "%s\n" "$scopes"' words "$Q/words.sh" | sed 's/--scope //g'
}
if [ "$(words_of /x/way-auditquote/payload)" = 'guest:instance base:debian payload:payload suite:way-auditquote' ]; then
    ok "the runner's own lines give an instance boot the scope words of its payload's folders"
else
    bad "the runner's lines for the scope words: $(words_of /x/way-auditquote/payload)"
fi
for script in run race replay; do
    for form in none step slash named; do
        rm -f "$Q/tree/given"
        case $form in
        none) env -u TMPDIR sh "$Q/tree/tests/way-auditquote/$script.sh" > "$Q/out" 2>&1 || : ;;
        step) TMPDIR=$Q/tmp/debvm-auditquote-run sh "$Q/tree/tests/way-auditquote/$script.sh" > "$Q/out" 2>&1 || : ;;
        slash) TMPDIR=$Q/tmp/other/ sh "$Q/tree/tests/way-auditquote/$script.sh" > "$Q/out" 2>&1 || : ;;
        named) TMPDIR=$Q/tmp/way-auditquote sh "$Q/tree/tests/way-auditquote/$script.sh" > "$Q/out" 2>&1 || : ;;
        esac
        given=$(cat "$Q/tree/given" 2> /dev/null || :)
        case "$given $(words_of "$given") " in
        /*/way-auditquote/payload\ *' suite:way-auditquote '*) ok "tests/way-auditquote/$script.sh, TMPDIR $form: the payload's folder is named way-auditquote" ;;
        *) cat "$Q/out"; bad "tests/way-auditquote/$script.sh, TMPDIR $form: the payload is '$given'" ;;
        esac
    done
done
tpm='<4>[   11.046390] tpm tpm0: tpm2_load_context: failed with a TPM error 0x01C5'
pcr='<4>[   18.555169] way: audit chain: TPM register 13 was changed by something else'
# shellcheck disable=SC2046  # the scope words are single words
{
    judge_case "the suite's refused key context passes in its payload's folder under a step's TMPDIR" 0 "$tpm" $(words_of "$Q/tmp/debvm-auditquote-run/way-auditquote/payload")
    judge_case "the suite's foreign register extension passes there too" 0 "$pcr" $(words_of "$Q/tmp/debvm-auditquote-run/way-auditquote/payload")
    judge_case "the refused key context fails for the same payload in a folder of another name" 1 "$tpm" $(words_of "$Q/tmp/debvm-auditquote-run/payload")
    judge_case "the foreign register extension fails there too" 1 "$pcr" $(words_of "$Q/tmp/debvm-auditquote-run/payload")
    judge_case "a caller's WL_INSTANCE_SCOPE does not give the suite's word" 1 "$tpm" $(words_of "$Q/tmp/debvm-auditquote-run/payload" suite:way-auditquote)
}
# ... and no word the runner derives itself (kind:word, from its own state) can come from
# WL_INSTANCE_SCOPE: the runner rewrites a caller's colons, so such a word becomes another; a plain
# word stays as given (who may set which: tests/way-tools/scope-ledger.tsv).
given=$(words_of "$Q/tmp/other/payload" 'nested:instance suite:way-auditquote kernel:debian-image config:way-lsm-test debvm-vm')
case " $(printf '%s' "$given" | tr '\n' ' ') " in
*" nested:instance "* | *" suite:way-auditquote "* | *" kernel:debian-image "* | *" config:way-lsm-test "*)
    bad "a derived word came from WL_INSTANCE_SCOPE: $given" ;;
*" nested_instance suite_way-auditquote kernel_debian-image config_way-lsm-test debvm-vm "*)
    ok "WL_INSTANCE_SCOPE cannot give a derived word (its colons are rewritten); a plain word stays as given" ;;
*) bad "the runner's words for a caller's WL_INSTANCE_SCOPE: $given" ;;
esac
# ... the control: the three runners as they were (55e935b7) build in the caller's TMPDIR itself.
if git cat-file -e 55e935b7:tests/way-auditquote/run.sh 2> /dev/null; then
    for script in run race replay; do
        git show "55e935b7:tests/way-auditquote/$script.sh" > "$Q/tree/tests/way-auditquote/$script.sh"
        rm -f "$Q/tree/given"
        TMPDIR=$Q/tmp/debvm-auditquote-run sh "$Q/tree/tests/way-auditquote/$script.sh" > "$Q/out" 2>&1 || :
        if [ "$(cat "$Q/tree/given" 2> /dev/null)" = "$Q/tmp/debvm-auditquote-run/payload" ]; then
            ok "the control: $script.sh as it was builds in the step's TMPDIR and loses the suite's word"
        else
            bad "the control: $script.sh as it was builds in '$(cat "$Q/tree/given" 2> /dev/null)'"
        fi
    done
else
    echo "way-debvm host: note: no commit 55e935b7 here; the control of 11a is not run"
fi
# ... the sweep: every suite word an entry is scoped to, and why it does not come from a caller's
# TMPDIR. A word without a line here fails, so a new suite-scoped entry brings its case.
for word in $(sed -n 's/^scope: //p' tools/kernel-log.allow | tr ' &' '\n\n' | sed -n 's/^suite://p' | LC_ALL=C sort -u); do
    case $word in
    way-auditquote) why=$(grep -c '^export TMPDIR="${TMPDIR%/}/way-auditquote"$' tests/way-auditquote/run.sh tests/way-auditquote/race.sh tests/way-auditquote/replay.sh | grep -c ':1$') want=3 ;;
    way-w1) why=$(grep -c -x -F -e 'export TMPDIR=${WL_W1_SCRATCH:-$WL/local/tmp/way-w1}' -e 'PAYLOAD=$TMPDIR/payload' tests/way-w1/build.sh) want=2 ;;
    w1) why=$(grep -c -F -e "'\$WL/local/tmp/way-w1','\$WL/local/tmp/way-agentic/w1')" -e 'export TMPDIR=$WL/local/tmp/way-agentic' tests/way-agentic/w1.sh)$(grep -c -F "'\$WL/local/tmp/way-w1', '\$WAY_IMAGE_WORK/w1')" tests/way-image/services.sh) want=21 ;;
    hostile-instance) why=$(grep -c -e '^SCRATCH=${WL_TOOLS_TEST_SCRATCH:-$WL/local/tmp/way-tools-test}/hostile-instance$' -e 'sh tools/instance/run-instance.sh "$SCRATCH/$1"' tests/way-tools/hostile-instance.sh) want=2 ;;
    *) why=none want=a-case ;;
    esac
    if [ "$why" = "$want" ]; then
        ok "suite:$word: its payload's folder is named by its own script, not by the caller's TMPDIR"
    else
        bad "suite:$word: no case shows that its payload's folder does not come from the caller's TMPDIR ($why)"
    fi
done

# 11b. The VM's host name for the run (guest-demonstrate.sh, vm_hostname): the function alone,
# with files of this test for the kernel's host name and the hosts file. The name is wlvm- and
# eight hexadecimal digits, new each time, set and named in the hosts file; a kernel that does not
# keep it (here /dev/null, which reads back empty) stops the run. The checks that search for the
# machine's names judge under such a name and the steps' account, and refuse an instance's name
# (tools/machine-names.py). The script sets it once the account is known, records it, and fails
# when it changed by the end.
H=$N/hostname
mkdir -p "$H"
sed -n '/^vm_hostname() {$/,/^}$/p' tools/debvm/guest-demonstrate.sh > "$H/fn.sh"
host_case() { # <kernel's host name file>: what vm_hostname prints
    : > "$H/hosts"
    KERNEL_HOSTNAME=$1 HOSTS=$H/hosts sh -c '. "$1"; vm_hostname' fn "$H/fn.sh" 2> /dev/null || :
}
echo way-instance > "$H/kernel"
one=$(host_case "$H/kernel")
hosts_one=$(cat "$H/hosts")
two=$(host_case "$H/kernel")
case "$one" in wlvm-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) form=yes ;; *) form=no ;; esac
if [ "$form" = yes ] && [ "$one" != "$two" ] && [ "$(cat "$H/kernel")" = "$two" ] && [ "$hosts_one" = "127.0.1.1 $one" ]; then
    ok "run B's VM gets a host name made for the run (wlvm- and eight hexadecimal digits), set and named in its hosts file"
else
    bad "run B's VM host name: '$one', then '$two'; hosts '$hosts_one'"
fi
if [ -z "$(host_case /dev/null)" ]; then ok "a host name the kernel does not keep stops run B"; else bad "a host name the kernel does not keep stops run B"; fi
refused() { # <host name> <account>: status 0 when the checks refuse a machine so named
    python3 -I -B -c 'import importlib.util, sys
spec = importlib.util.spec_from_file_location("names", "tools/machine-names.py")
names = importlib.util.module_from_spec(spec); spec.loader.exec_module(names)
sys.exit(0 if names.refusal([("host name", sys.argv[1]), ("user name", sys.argv[2])]) else 1)' "$1" "$2"
}
if ! refused "$one" "$ACCT" && refused way-instance "$ACCT" && refused "$one" debian; then
    ok "the checks judge the VM under its name for the run and the steps' account, and refuse an instance's name or the base's account"
else
    bad "the checks' refusal: '$one' and $ACCT must be judged, way-instance and debian refused"
fi
at_user=$(grep -n '^uid=\$(id -u "\$user"' tools/debvm/guest-demonstrate.sh | cut -d : -f 1)
at_host=$(grep -n '^vm_host=\$(vm_hostname) || die ' tools/debvm/guest-demonstrate.sh | cut -d : -f 1)
if [ -n "$at_user" ] && [ -n "$at_host" ] && [ "$at_host" -gt "$at_user" ] &&
    grep -q '^    echo "host_name \$vm_host account \$user"$' tools/debvm/guest-demonstrate.sh &&
    grep -q '^if \[ "\$(cat "\$KERNEL_HOSTNAME")" != "\$vm_host" \]; then$' tools/debvm/guest-demonstrate.sh &&
    grep -q '^KERNEL_HOSTNAME=/proc/sys/kernel/hostname HOSTS=/etc/hosts$' tools/debvm/guest-demonstrate.sh; then
    ok "run B names its VM once the account is known, records the name, and fails when it changed during the run"
else
    bad "run B names its VM once the account is known, records the name, and fails when it changed during the run"
fi

# 11c. What a FAILED step left in the VM comes back (guest-demonstrate.sh, evidence): the function
# alone on a stand-in checkout, with small caps, and a stand-in journalctl and ps (this machine's
# own kernel log and processes are not read). Kept, in one archive: an instance's serial log and console, a builder
# guest's serial log, a desktop walk's screenshot and journal record, the run folder's records, a
# build's log; a log above the cap of one file as its last bytes, the step's moved log as
# TAILS/step.log. Left and listed: a name or path of key material (keys/, .ssh/, gnupg/, private/,
# credential*, *secret*, *token*, *key*, *.pem, an emulated TPM's state), content of key material
# (-----BEGIN, PRIVATE KEY, in a kept file or a long one's last bytes), a picture above the cap;
# not looked at: a disk, a kernel, a binary, what changed before the step. Every archived file is
# within the cap of one file, and the step's own log counts towards the step's cap; past it the
# larger files are left; vm-state.txt and vm-files.tsv are cut at their caps; and every byte
# written counts against the run's budget before it is written: with a budget of 1 byte nothing is
# written; a budget that runs out in the state cuts the state, writes no list and no archive; a
# budget short of the archive alone keeps the state (saying so) and the list; the bytes written
# are never more than the budget, and the console line says what was written.
V=$N/evidence
c=$V/c/local
mkdir -p "$V/bin" "$c/tmp/way-instance-debian/run-0" "$c/tmp/way-instance-debian/run-1/results/screenshots" \
    "$c/tmp/way-instance-debian/run-2" "$c/tmp/debvm-step-one/keys" "$c/build/kernel-x" "$V/w" "$V/out/step-one" "$V/out/step-two" \
    "$c/tmp/home/.ssh" "$c/tmp/home/gnupg" "$c/tmp/home/private"
printf '#!/bin/sh\necho "[  12.000000] stand-in kernel message"\n' > "$V/bin/journalctl"
printf '#!/bin/sh\necho "1000 1 stand-in"\n' > "$V/bin/ps"
chmod 755 "$V/bin/journalctl" "$V/bin/ps"
echo before > "$c/tmp/way-instance-debian/run-0/serial.log"
sleep 1.1
: > "$V/mark"
sleep 1.1
echo inner serial > "$c/tmp/way-instance-debian/run-1/serial.log"
echo inner console > "$c/tmp/way-instance-debian/run-1/serial.txt"
echo qemu said > "$c/tmp/way-instance-debian/run-1/qemu.stderr"
echo shot > "$c/tmp/way-instance-debian/run-1/results/screenshots/desktop-01.png"
echo journal > "$c/tmp/way-instance-debian/run-1/results/gnome-shell-warnings.log"
head -c 3000 /dev/zero > "$c/tmp/way-instance-debian/run-1/results/screenshots/huge.png"
echo disk > "$c/tmp/way-instance-debian/run-1/results.img"
echo builder serial > "$c/tmp/way-instance-debian/run-2/serial.log"
echo secret > "$c/tmp/debvm-step-one/keys/project.txt"
echo secret > "$c/tmp/debvm-step-one/project.key"
echo state > "$c/tmp/debvm-step-one/tpm2-00.permall"
echo mode > "$c/tmp/debvm-step-one/mode"
{ head -c 3000 /dev/zero | tr '\0' x; printf '\nLAST-LINE\n'; } > "$c/tmp/debvm-step-one/long.log"
echo build log > "$c/build/kernel-x/build.log"
echo '{}' > "$c/tmp/debvm-step-one/credentials.json"
echo t > "$c/tmp/debvm-step-one/api-Token.log"
echo s > "$c/tmp/debvm-step-one/my-secret.txt"
echo h > "$c/tmp/home/.ssh/known_hosts.log"
echo g > "$c/tmp/home/gnupg/trust.log"
echo p > "$c/tmp/home/private/notes.txt"
# The key markers are put together here, so that no tracked text holds one (the publish check).
mark=PRIVATE
printf 'a console\n-----BEGIN OPENSSH %s KEY-----\nb3Blbg==\n' "$mark" > "$c/tmp/way-instance-debian/run-2/console.log"
{ head -c 3000 /dev/zero | tr '\0' y; printf '\nRSA %s KEY\n' "$mark"; } > "$c/tmp/debvm-step-one/long-held.log"
echo kernel > "$c/build/kernel-x/vmlinux"
echo '{}' > "$c/build/kernel-x/compile_commands.json"
echo moved step log > "$V/w/step-one.log"
{ echo "tab='	'"; sed -n '/^EV_FILE=/,/^ev_run=0$/p' tools/debvm/guest-demonstrate.sh; sed -n '/^ev_cut() {$/,/^}$/p' tools/debvm/guest-demonstrate.sh
    sed -n '/^ev_put() {$/,/^}$/p' tools/debvm/guest-demonstrate.sh; sed -n '/^evidence() {$/,/^}$/p' tools/debvm/guest-demonstrate.sh; } > "$V/fn.sh"
evidence_case() { # <EV_FILE> <EV_STEP> <EV_RUN> [<EV_STATE> <EV_LIST>]: two failed steps, the console to $V/console
    rm -rf "$V/out/step-one" "$V/out/step-two"; mkdir -p "$V/out/step-one" "$V/out/step-two"
    PATH=$V/bin:$PATH C=$V/c W=$V/w out=$V/out MARK=$V/mark WAY_RESULTS=$V/out sh -c 'say() { echo "WAY-DEBVM $*"; }; . "$1"
        EV_FILE=$2 EV_STEP=$3 EV_RUN=$4 EV_STATE=${5:-$EV_STATE} EV_LIST=${6:-$EV_LIST}; evidence step-one 1 0 7; evidence step-two 2 0 9' \
        evidence "$V/fn.sh" "$@" > "$V/console" 2>&1 || :
}
written() { find "$V/out/step-one" "$V/out/step-two" -type f -printf '%s\n' | awk '{ n += $1 } END { print n + 0 }'; }
run_bytes() { sed -n 's/^WAY-DEBVM evidence step-two .* run_bytes=\([0-9]*\)$/\1/p' "$V/console"; }
evidence_case 2000 1000000 1000000000
members=$(tar -tzf "$V/out/step-one/vm.tar.gz" 2> /dev/null | LC_ALL=C sort | tr '\n' ' ')
want="TAILS/local/tmp/debvm-step-one/long.log TAILS/step.log local/build/kernel-x/build.log local/tmp/way-instance-debian/run-1/qemu.stderr local/tmp/way-instance-debian/run-1/results/gnome-shell-warnings.log local/tmp/way-instance-debian/run-1/results/screenshots/desktop-01.png local/tmp/way-instance-debian/run-1/serial.log local/tmp/way-instance-debian/run-1/serial.txt local/tmp/way-instance-debian/run-2/serial.log "
if [ "$members" = "$want" ] &&
    [ "$(tar -xzOf "$V/out/step-one/vm.tar.gz" TAILS/local/tmp/debvm-step-one/long.log | wc -c)" = 2000 ] &&
    [ "$(tar -xzOf "$V/out/step-one/vm.tar.gz" TAILS/local/tmp/debvm-step-one/long.log | tail -n 1)" = LAST-LINE ] &&
    [ "$(tar -xzOf "$V/out/step-one/vm.tar.gz" TAILS/step.log)" = "moved step log" ] &&
    [ -z "$(tar -tvzf "$V/out/step-one/vm.tar.gz" | awk '$3 > 2000')" ]; then
    ok "a failed step's guests' serial logs and consoles, a screenshot, a journal record and a build's log come back in one archive; a long log as its last bytes"
else
    cat "$V/console"; echo "members: $members"; bad "a failed step's archive holds what it must, and nothing else"
fi
tab=$(printf '\t')
named=0
for f in debvm-step-one/keys/project.txt debvm-step-one/project.key debvm-step-one/tpm2-00.permall debvm-step-one/credentials.json \
    debvm-step-one/api-Token.log debvm-step-one/my-secret.txt home/.ssh/known_hosts.log home/gnupg/trust.log home/private/notes.txt; do
    grep -q "^[0-9]*${tab}left: a name of key material${tab}local/tmp/$f\$" "$V/out/step-one/vm-files.tsv" || { echo "not left by its name: $f"; named=1; }
done
if [ "$named" = 0 ] && grep -q "^[0-9]*${tab}left: key material in its content${tab}local/tmp/way-instance-debian/run-2/console.log\$" "$V/out/step-one/vm-files.tsv" &&
    grep -q "^[0-9]*${tab}left: key material in its content${tab}local/tmp/debvm-step-one/long-held.log\$" "$V/out/step-one/vm-files.tsv" &&
    ! tar -tzf "$V/out/step-one/vm.tar.gz" | grep -q -i -e key -e secret -e token -e credential -e ssh -e gnupg -e private -e console.log -e long-held &&
    ! tar -xzOf "$V/out/step-one/vm.tar.gz" | grep -q -a -e '-----BEGIN' -e 'PRIVATE KEY' &&
    grep -q "^3000${tab}left: a picture above the cap of one file${tab}local/tmp/way-instance-debian/run-1/results/screenshots/huge.png\$" "$V/out/step-one/vm-files.tsv" &&
    grep -q "${tab}kept: its last bytes, under TAILS/${tab}local/tmp/debvm-step-one/long.log\$" "$V/out/step-one/vm-files.tsv" &&
    ! grep -q -e run-0 -e results.img -e vmlinux -e compile_commands -e "${tab}local/tmp/debvm-step-one/mode\$" "$V/out/step-one/vm-files.tsv" &&
    grep -q '^== 4 other files the step changed, not looked at ' "$V/out/step-one/vm-state.txt"; then
    ok "files named or holding key material and a picture above the cap are left and listed, none in the archive; a disk, a kernel, other files and what came before the step are not looked at"
else
    cat "$V/out/step-one/vm-files.tsv" "$V/out/step-one/vm-state.txt"; bad "what a failed step's evidence leaves, and says why"
fi
if grep -q '^step step-one status=1 seconds=7 ended ' "$V/out/step-one/vm-state.txt" && grep -q '^MemAvailable:' "$V/out/step-one/vm-state.txt" &&
    grep -A1 -q "^== the VM's kernel messages since the step began" "$V/out/step-one/vm-state.txt" &&
    grep -q 'stand-in kernel message' "$V/out/step-one/vm-state.txt" &&
    grep -q '^WAY-DEBVM evidence step-one kept=9 left=12 archive_bytes=[1-9][0-9]* state=whole list=whole archive=whole run_bytes=[1-9][0-9]*$' "$V/console"; then
    ok "a failed step's record of the VM (memory, its kernel messages since the step began) and its console line of numbers"
else
    cat "$V/console"; bad "a failed step's record of the VM and its console line"
fi
if [ "$(written)" = "$(run_bytes)" ] && [ ! -e "$V/w/.debvm-evidence" ]; then
    ok "the run's count is the bytes written ($(written)); nothing stays on the scratch disk"
else
    cat "$V/console"; bad "the run's count ($(run_bytes)) is not the bytes written ($(written))"
fi
# ... the run's budget, every byte counted before it is written. Sizes as written with room to spare.
full_state=$(stat -c %s "$V/out/step-one/vm-state.txt") full_list=$(stat -c %s "$V/out/step-one/vm-files.tsv")
evidence_case 2000 1000000 1
if [ "$(written)" = 0 ] && [ "$(run_bytes)" = 0 ] &&
    [ "$(grep -c '^WAY-DEBVM evidence step-[a-z]* kept=0 left=[0-9]* archive_bytes=0 state=none list=none archive=none run_bytes=0$' "$V/console")" = 2 ]; then
    ok "with a run's budget of 1 byte nothing is written, and the console says so"
else
    cat "$V/console"; find "$V/out" -type f; bad "with a run's budget of 1 byte nothing is written"
fi
evidence_case 2000 1000000 600
if [ "$(written)" -le 600 ] && [ "$(written)" = "$(run_bytes)" ] && [ ! -e "$V/out/step-one/vm.tar.gz" ] && [ ! -e "$V/out/step-one/vm-files.tsv" ] &&
    sed -n 2p "$V/out/step-one/vm-state.txt" | grep -q "^== no archive: with its [0-9]* bytes the run's evidence would pass the cap of 600 bytes$" &&
    tail -n 1 "$V/out/step-one/vm-state.txt" | grep -q '^== cut here: [0-9]* bytes in all, at most [0-9]* kept$' &&
    grep -q '^WAY-DEBVM evidence step-one .* state=cut list=none archive=none run_bytes=[0-9]*$' "$V/console" &&
    grep -q '^WAY-DEBVM evidence step-two .* state=none list=none archive=none run_bytes=[0-9]*$' "$V/console"; then
    ok "a budget that runs out in the state: the state cut to it, saying so, no list, no archive ($(written) bytes of 600)"
else
    cat "$V/console"; find "$V/out" -type f -printf '%s %p\n'; bad "a budget that runs out in the state ($(written) bytes of 600)"
fi
budget=$((full_state + full_list + 200))
evidence_case 2000 1000000 "$budget"
if [ "$(written)" -le "$budget" ] && [ "$(written)" = "$(run_bytes)" ] && [ ! -e "$V/out/step-one/vm.tar.gz" ] &&
    [ -s "$V/out/step-one/vm-files.tsv" ] && sed -n 2p "$V/out/step-one/vm-state.txt" | grep -q '^== no archive: ' &&
    grep -q '^WAY-DEBVM evidence step-one kept=0 .* archive_bytes=0 state=whole list=whole archive=none ' "$V/console"; then
    ok "a budget short of the archive alone: the state, saying so, and the list are written, no archive ($(written) bytes of $budget)"
else
    cat "$V/console"; find "$V/out" -type f -printf '%s %p\n'; bad "a budget short of the archive alone ($(written) bytes of $budget)"
fi
evidence_case 2000 40 1000000000
if [ "$(grep -c "${tab}left: past the cap of one step${tab}" "$V/out/step-one/vm-files.tsv")" -ge 3 ] &&
    grep -q "^[0-9]*${tab}kept${tab}local/tmp/way-instance-debian/run-1/results/gnome-shell-warnings.log\$" "$V/out/step-one/vm-files.tsv" &&
    grep -q "${tab}left: past the cap of one step${tab}local/tmp/debvm-step-one/long.log\$" "$V/out/step-one/vm-files.tsv"; then
    ok "what does not fit the cap of one step is left, the smallest texts kept first"
else
    cat "$V/out/step-one/vm-files.tsv"; bad "the cap of one step"
fi
# ... the step's own log counts towards that cap: with it (15 bytes) and the cap at 40, the archive
# holds at most 40 bytes of files, the step's log among them.
total=$(tar -tvzf "$V/out/step-one/vm.tar.gz" 2> /dev/null | awk '{ n += $3 } END { print n + 0 }')
if [ "$total" -le 40 ] && tar -tzf "$V/out/step-one/vm.tar.gz" | grep -q -x 'TAILS/step.log'; then
    ok "the step's own log counts towards the cap of one step ($total bytes of 40)"
else
    tar -tvzf "$V/out/step-one/vm.tar.gz"; bad "the step's own log counts towards the cap of one step ($total bytes)"
fi
# ... and vm-state.txt and vm-files.tsv have caps of their own, each cut at a line, saying so.
evidence_case 2000 1000000 1000000000 400 300
if [ "$(stat -c %s "$V/out/step-one/vm-state.txt")" -le 400 ] && [ "$(stat -c %s "$V/out/step-one/vm-files.tsv")" -le 300 ] &&
    tail -n 1 "$V/out/step-one/vm-state.txt" | grep -q '^== cut here: [0-9]* bytes in all, at most 400 kept$' &&
    tail -n 1 "$V/out/step-one/vm-files.tsv" | grep -q '^== cut here: [0-9]* bytes in all, at most 300 kept$'; then
    ok "vm-state.txt and vm-files.tsv are cut at their caps, at a line, saying so"
else
    tail -n 2 "$V/out/step-one/vm-state.txt" "$V/out/step-one/vm-files.tsv"; bad "the caps of vm-state.txt and vm-files.tsv"
fi
# ... run B takes the evidence for a failed step only, from the step's own start; the host's summary
# has a line of numbers for each failed step and their sum (demonstrate.sh, evidence_lines).
if grep -q '^    \[ "\$status" -eq 0 \] || { failed=\$((failed + 1)); evidence "\$name" "\$status" "\$start" "\$seconds"; }$' tools/debvm/guest-demonstrate.sh &&
    [ "$(grep -n '^    : > "\$MARK"$' tools/debvm/guest-demonstrate.sh | cut -d : -f 1)" -lt "$(grep -n '^    as_user "\$out/\$name/log" ' tools/debvm/guest-demonstrate.sh | cut -d : -f 1)" ]; then
    ok "run B takes the evidence for a failed step only, from the step's own start"
else
    bad "run B takes the evidence for a failed step only, from the step's own start"
fi
sed -n '/^evidence_lines() {$/,/^}$/p' tools/debvm/demonstrate.sh > "$V/lines.sh"
mkdir -p "$V/ev/demo/a" "$V/ev/demo/b" "$V/ev/demo/passed" "$V/none/demo/passed"
printf '10\tkept\tx\n20\tkept: its last bytes, under TAILS/\ty\n5\tleft: key material\tz\n' > "$V/ev/demo/a/vm-files.tsv"
head -c 1234 /dev/zero > "$V/ev/demo/a/vm.tar.gz"
printf '5\tleft: past the cap of one step\tz\n' > "$V/ev/demo/b/vm-files.tsv"
lines=$(sh -c '. "$1"; evidence_lines "$2"' lines "$V/lines.sh" "$V/ev")
if [ "$lines" = "EVIDENCE a archive_bytes=1234 kept=2 left=1
EVIDENCE b archive_bytes=0 kept=0 left=1
EVIDENCE 2 failed steps, 1234 bytes of archives (caps: 16 MiB a file, 128 MiB a step, 3 GiB a run)" ] &&
    [ -z "$(sh -c '. "$1"; evidence_lines "$2"' lines "$V/lines.sh" "$V/none")" ] &&
    grep -q '^    evidence_lines "\$evidence"$' tools/debvm/demonstrate.sh; then
    ok "SUMMARY.txt has a line of numbers for each failed step's evidence and their sum, and none when no step failed"
else
    echo "$lines"; bad "SUMMARY.txt's lines for the failed steps' evidence"
fi

# 11d. A targeted run B (demonstrate.sh --steps; tests/way-debvm/lists.py --subset): the named steps
# and every step they need, in the list's order; refused names; the staging.
subset_of() { python3 -I -B tests/way-debvm/lists.py "$WL" --subset "$1" 2> /dev/null | cut -f 1 | tr '\n' ' '; }
subset_case() { # <label> <steps> <expected names>
    _got=$(subset_of "$2")
    if [ "$_got" = "$3 " ]; then ok "a targeted run of $1"; else bad "a targeted run of $1: $_got"; fi
}
subset_case "a host test: the two fetches and the step" image-walk-checks "toolroot kernel-source image-walk-checks"
subset_case "a walk: the base, the layer the image is built on, the image" image-walk \
    "toolroot kernel-source instance-base desktop-layer image-build image-walk"
subset_case "a second mode of a suite: its earlier mode" hook-measure "toolroot kernel-source instance-base hook-test hook-measure"
subset_case "a comparison: the two installs it compares and the kernel they take the lane for" debpin-compare \
    "toolroot kernel-source instance-base instance-kernel debpin-install-1 debpin-install-2 debpin-compare"
subset_case "a lane step: the step that builds its kernel, and each layer down to the base" prompt-provision-layer \
    "toolroot kernel-source instance-base instance-kernel desktop-layer prompt-layer prompt-provision-layer"
subset_case "a control with its build mode" tools-hostile-instance \
    "toolroot kernel-source instance-base instance-kernel tools-hostile-instance-build tools-hostile-instance"
subset_case "a comparison of an image made at an output of its own: that image's build" reprobuild \
    "toolroot kernel-source instance-base image-build reprobuild-image reprobuild"
subset_case "the same with another step named first (the review's case)" auditquote-race,reprobuild \
    "toolroot kernel-source instance-base image-build reprobuild-image reprobuild auditquote-race"
subset_case "two steps named in the other order: the list's order, each step once" hook-measure,image-walk \
    "toolroot kernel-source instance-base desktop-layer image-build image-walk hook-test hook-measure"
targets=desktop-run,sak-regressions,prompt-desktop-regression,prompt-run,sak-run,redteam5-desktop,auditload-baseline,auditload-current,store-run,host-tools,image-walk,auditquote-run,hook-measure
python3 -I -B tests/way-debvm/lists.py "$WL" --subset "$targets" > "$N/subset.tsv" 2> "$N/subset.err" || :
if python3 -I -B - "$WL" "$N/subset.tsv" "$targets" > "$N/subset.out" 2>&1 <<'PY'
import sys
sys.path.insert(0, sys.argv[1] + '/tests/way-debvm')
import lists
whole = [l for l in open(sys.argv[1] + '/tools/debvm/steps.tsv').read().splitlines() if l.strip() and not l.startswith('#')]
part = open(sys.argv[2]).read().splitlines()
names = [l.split('\t')[0] for l in part]
faults = lists.order(sys.argv[1], '\n'.join(part) + '\n')
print(len(part), faults[:3])
sys.exit(0 if part and [l for l in whole if l in part] == part and set(sys.argv[3].split(',')) <= set(names)
         and len(part) < len(whole) and not faults else 1)
PY
then
    ok "a targeted run of thirteen steps: lines of steps.tsv in its order, each named step, and the order rules hold ($(cut -d ' ' -f 1 "$N/subset.out") steps)"
else
    cat "$N/subset.out" "$N/subset.err"; bad "a targeted run of thirteen steps"
fi
for refused in no-such-step image-walk,no-such-step image-walk,image-walk image-walk, ,image-walk 'image-walk hook-measure' ''; do
    if python3 -I -B tests/way-debvm/lists.py "$WL" --subset "$refused" > "$N/subset.out" 2> "$N/subset.err"; then
        bad "lists.py --subset accepts '$refused'"
    elif [ ! -s "$N/subset.out" ] && grep -q "^lists: --subset " "$N/subset.err"; then
        ok "lists.py --subset refuses '$refused' and prints no step"
    else
        cat "$N/subset.err"; bad "lists.py --subset '$refused': refused for another reason"
    fi
done
for wrong in '--steps' '--steps a --steps b' '--stage-only' '--stage-only x --stage-only y' '--steps ""' '--other x'; do
    eval "set -- $wrong"
    if sh tools/debvm/demonstrate.sh "$@" > "$N/usage.out" 2>&1 || ! grep -q '^usage: demonstrate.sh ' "$N/usage.out"; then
        cat "$N/usage.out"; bad "demonstrate.sh $wrong is a wrong command"
    else
        ok "demonstrate.sh $wrong is a wrong command"
    fi
done
if [ -f "local/downloads/linux-$WL_KERNEL_VERSION.tar.xz" ]; then
    if sh tools/debvm/demonstrate.sh --steps hook-measure --stage-only "$N/staged" > "$N/staged.out" 2>&1 &&
        [ "$(cut -f 1 "$N/staged/steps.tsv" | tr '\n' ' ')" = "toolroot kernel-source instance-base hook-test hook-measure " ] &&
        [ "$(cat "$N/staged/subset")" = hook-measure ] && grep -q -x -F "$(grep '^hook-measure	' tools/debvm/steps.tsv)" "$N/staged/steps.tsv" &&
        grep -q '(steps TARGETED, not the demonstration: 5 steps for --steps hook-measure)$' "$N/staged.out"; then
        ok "demonstrate.sh --steps stages the targeted steps and the names asked for, and says it is not the demonstration"
    else
        cat "$N/staged.out"; bad "demonstrate.sh --steps --stage-only"
    fi
    rm -rf -- "$N/staged"
    if sh tools/debvm/demonstrate.sh --stage-only "$N/staged-bad" --steps no-such-step > "$N/staged.out" 2>&1 || [ -e "$N/staged-bad" ]; then
        cat "$N/staged.out"; bad "demonstrate.sh --steps with a name that is no step stages nothing"
    else
        ok "demonstrate.sh --steps with a name that is no step is refused before anything is staged"
    fi
else
    echo "way-debvm host: note: not run: the staging of a targeted run B (no local/downloads/linux-$WL_KERNEL_VERSION.tar.xz)"
fi
if grep -q '^    if \[ -f \$P/subset \]; then echo "steps TARGETED \$(cat \$P/subset)"; else echo "steps all"; fi$' tools/debvm/guest-demonstrate.sh &&
    grep -q '^    cat "\$run/steps-note"$' tools/debvm/demonstrate.sh; then
    ok "a targeted run says so in the VM's record and in SUMMARY.txt"
else
    bad "a targeted run says so in the VM's record and in SUMMARY.txt"
fi

[ "$fails" -eq 0 ] || { echo "way-debvm host: FAIL ($fails)"; exit 1; }
echo "way-debvm host: PASS"
