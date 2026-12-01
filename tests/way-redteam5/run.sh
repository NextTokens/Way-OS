#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/env.sh"
. "$WL/tools/toolroot-select.sh"
toolroot_select && toolroot_python_prepare || exit 1
cd "$WL"
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export PYTHONDONTWRITEBYTECODE=1
export TMPDIR=${WL_RT5_SCRATCH:-$WL/local/tmp/way-coverage-image}
mkdir -p "$TMPDIR"
echo "WAY-RT5 SOURCE outer=$(git rev-parse HEAD) outer-status=$(if [ -z "$(git status --porcelain)" ]; then echo clean; else echo dirty; fi)"
echo "WAY-RT5 SOURCE kernel=$(git -C "$WL_KERNEL_SRC" rev-parse HEAD) kernel-status=$(if [ -z "$(git -C "$WL_KERNEL_SRC" status --porcelain)" ]; then echo clean; else echo dirty; fi)"
mode=${1:-desktop}
dist=${WL_INSTANCE_DIST:-debian}
[ "$dist" = debian ] || { echo "way-redteam5: no image for WL_INSTANCE_DIST=$dist" >&2; exit 2; }
case "$mode" in desktop|automation|image|regressions) ;; *) echo 'usage: run.sh desktop|automation|image|regressions' >&2; exit 2 ;; esac
# An ancestor flock is the proof that the caller holds the lane. A stale
# WL_HEAVY_LANE=held claim alone grants no guest: acquire the lock ourselves.
# Reuse the Debian VM's ancestor check to avoid flocking an already held file.
if [ "$mode" != regressions ]; then
    . "$WL/tools/debvm/common.sh"
    if ! debvm_under_lane; then
        exec 9>"$WL/local/locks/lane-heavy.lock"
        if ! flock -n 9; then
            echo 'way-redteam5: heavy lane busy; retry when lane-heavy.lock is free' >&2
            exit 2
        fi
        WL_HEAVY_LANE=held
        export WL_HEAVY_LANE
    fi
    if [ -n "${WL_RT5_LANE_NOTE:-}" ]; then
        if ! (set -C; printf 'pid=%s\nstart_utc=%s\nwhat=RT5 %s battery\n' \
            "$$" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$mode" > "$WL_RT5_LANE_NOTE"); then
            echo "way-redteam5: lane note already exists: $WL_RT5_LANE_NOTE" >&2
            exit 2
        fi
        trap '[ ! -e "$WL_RT5_LANE_NOTE" ] || unlink "$WL_RT5_LANE_NOTE"' 0
    fi
fi
df -h "$WL"
printf 'kernel_commit=%s outer_commit=%s\n' \
    "$(git -C "${WL_KERNEL_SRC:-$WL/linux}" rev-parse HEAD)" "$(git rev-parse HEAD)"
printf 'kernel_clean=%s outer_clean=%s\n' \
    "$(test -z "$(git -C "${WL_KERNEL_SRC:-$WL/linux}" status --porcelain)" && echo yes || echo no)" \
    "$(test -z "$(git status --porcelain)" && echo yes || echo no)"
used=$(df -P "$WL" | awk 'NR==2 {gsub(/%/, "", $5); print $5}')
[ "$used" -le 85 ] || { echo 'disk stop: the drive that holds the repository is above 85%' >&2; exit 2; }
run=$(mktemp -d "$TMPDIR/$mode.XXXXXX")
echo "way-redteam5 evidence: $run"
git rev-parse HEAD > "$run/outer-commit"
git -C "$WL_KERNEL_SRC" rev-parse HEAD > "$run/kernel-commit"
# The commits of the result line: short, with a mark when the tree has changes not committed.
for tree in outer:. kernel:"$WL_KERNEL_SRC"; do
    printf '%s%s\n' "$(git -C "${tree#*:}" rev-parse --short=9 HEAD)" \
        "$(test -z "$(git -C "${tree#*:}" status --porcelain --untracked-files=no)" || echo -dirty)" \
        > "$run/${tree%%:*}-ident"
done
if [ "$mode" = image ]; then
    git rev-parse HEAD > "$run/source-commit"
    git status --porcelain -- tests/way-redteam5 > "$run/source-status"
    git ls-files -z -- tests/way-redteam5 | xargs -0 sha256sum > "$run/source-hashes"
    LD_LIBRARY_PATH=$toolroot_py_libs toolroot_python --site tests/way-redteam5/image.py "$run" "${2:-$WL/local/build/way-image-debian/way-test.qcow2}"
    exit $?
fi
. "$WL/tools/kernel-out.sh"
if [ "$mode" = regressions ]; then
    kernel_out instance
    export WL_KERNEL_OUT
    python3 tests/way-redteam5/regressions.py "$run"
    exit $?
fi
if [ "$mode" = desktop ]; then
    kernel_out sak
    export WL_PROMPT_SCRATCH=$run WL_PROMPT_OUT=$WL/local/build/way-coverage-image/prompt
    payload=$(sh tests/way-sak/build.sh)
    include=$WL_PROMPT_OUT/include
else
    kernel_out instance
    export WL_AGENTIC_TEST_SCRATCH=$run WL_AGENTIC_TEST_OUT=$WL/local/build/way-coverage-image/agentic
    payload=$(sh tests/way-agentic/build.sh)
    include=$WL_AGENTIC_TEST_OUT/gate-kernel/include
fi
export WL_KERNEL_OUT
cc -static -std=gnu11 -O2 -Wall -Wextra -Werror -I "$include" \
    tests/way-redteam5/probe.c services/compat/way_rights_kernel.c services/compat/way_proc.c \
    services/compat/way_ipc.c \
    -o "$payload/bin/rt5-probe"
cc -static -std=gnu11 -O2 -Wall -Wextra -Werror tests/way-redteam5/input.c -o "$payload/bin/rt5-input"
cp tests/way-redteam5/guest.py "$payload/"
cp tests/way-redteam5/session_probe.py "$payload/"
cp tests/way-redteam5/session_bus.py "$payload/"
cp tests/way-redteam5/session_ibus.py "$payload/"
cp tests/way-redteam5/wayland_keys.py "$payload/"
cp tests/way-redteam5/x11_probe.py "$payload/"
cp "tests/way-redteam5/$mode.sh" "$payload/test.sh"
cp tests/way-redteam5/lookalike.js "$payload/"
printf '#!/bin/sh\nset -eu\ncd /way/payload\nexec sh ./test.sh\n' > "$payload/run.sh"
git rev-parse HEAD > "$run/source-commit"
git status --porcelain -- tests/way-redteam5 > "$run/source-status"
git ls-files -z -- tests/way-redteam5 | xargs -0 sha256sum > "$run/source-hashes"
# The shell retains its flock descriptor through the battery, then removes its note.
LD_LIBRARY_PATH=$toolroot_py_libs toolroot_python --site "$WL/tests/way-redteam5/drive.py" "$mode" "$payload" "$run"
