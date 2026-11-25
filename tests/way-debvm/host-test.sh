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
WL=$(cd -P -- "$(dirname -- "$0")/../.." && pwd -P)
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

[ "$fails" -eq 0 ] || { echo "way-debvm host: FAIL ($fails)"; exit 1; }
echo "way-debvm host: PASS"
