# SPDX-License-Identifier: GPL-3.0-or-later
# Sourced by the negative controls of the Debian image build (tests/way-image/index-control.sh,
# kiosk-control.sh, scheduler-control.sh, apparmor-control.sh), with WL the repository root and
# the shell standing in it. A control stages the image's builder, puts one fault into the staged
# copy and starts the builder as image/build.sh starts it; the build must stop at the check the
# fault is for, and the control's verdict names that check.
#
# control_stage <label> <scratch> <plant>
#   <plant> empty: the image's kernel (tools/kernel-out.sh, the image variant, exported: the
#   builder is staged with it and boots it, as in the build), then image/build.sh --stage-only
#   into <scratch>/builder. <plant> a folder (the control's --plant <folder>): that staged builder
#   as it is; nothing is staged. Sets payload.
# control_package_step <label> <builder script>
#   The builder's package step, read from the staged builder: its first line that runs
#   python3 ... packages/debian.py <verb>, directly or through in_root. Sets step_at (its line
#   number), step_text, and step_root: the variable of the root in_root runs it in (the one root
#   of in_root's own chroot), or empty for the builder's own root.
# control_planted <label> <plant> <script> <marker> <expected>
#   The script the fault went into is still one (sh -n; bash -n for a bash script) with the
#   marker on exactly one line, and image/build.sh still starts its builder as CONTROL_START
#   says. With --plant: prints that line and the expected pattern, and ends the control (status
#   0); nothing boots. tests/way-image/control_plant_test.py plants every control so on the host.
# control_boot <label> <scratch>
#   Starts the staged builder with CONTROL_START, its target drive under a name of the control's
#   own, and removes that drive afterwards as the build removes its own (the runner keeps it
#   only after a passing run). Sets status (the runner's), log and serial.
# control_after <serial> <marker> <pattern>
#   Status 0 when a line matching <pattern> (an extended regular expression) follows the line
#   that begins with <marker>.
# control_stopped <log> <serial>
#   The first failure line of the run (the builder's, the package step's, the archive step's,
#   the kiosk check's, the runner's), or "no failure line", for a FAIL verdict to name.

# The command of image/build.sh that starts its builder, word for word: the base disk, the empty
# target drive the fresh-root builder installs onto and refuses to run without
# (image/debian/builder.sh, its first check), the sizes, the network and the time limit.
# control_planted refuses a build.sh that no longer has it; the controls run exactly this text.
CONTROL_START='WL_INSTANCE_NO_SCHEDULER=1 WL_INSTANCE_BASE=base WL_INSTANCE_TARGET="$name" WL_INSTANCE_TARGET_SIZE=12G \
    WL_INSTANCE_RESULTS_SIZE=16384M WL_INSTANCE_NET=1 WL_VM_MEMORY=3072 WL_VM_SECONDS=1800 \
    sh tools/instance/run-instance.sh "$PAYLOAD"'

control_stage() {
    if [ -n "$3" ]; then
        [ -f "$3/test.sh" ] || { echo "$1: ERROR --plant $3: no staged builder there"; exit 2; }
        payload=$(cd "$3" && pwd)
        return 0
    fi
    mkdir -p "$2"
    . "$WL/tools/kernel-out.sh"
    kernel_out image || { echo "$1: ERROR no kernel of the image variant (tools/kernel-out.sh)"; exit 2; }
    WL_IMAGE_SCRATCH=$2 WL_IMAGE_OUT=$2/out sh image/build.sh --stage-only > "$2/stage.log" 2>&1 || {
        tail -n 20 "$2/stage.log"; echo "$1: ERROR the builder could not be staged"; exit 2;
    }
    payload=$2/builder
}

control_package_step() {
    step_text=$(grep -nE '^[[:space:]]*(in_root[[:space:]]+)?python3([[:space:]]+-[A-Za-z]+)*[[:space:]]+packages/debian\.py[[:space:]]+[a-z]+([[:space:]]|$)' "$2" | head -n 1)
    [ -n "$step_text" ] || { echo "$1: ERROR $2 runs no package step (python3 ... packages/debian.py <verb>)"; exit 2; }
    step_at=${step_text%%:*} step_text=${step_text#*:}
    step_root=
    case "$step_text" in
    *in_root*)
        step_root=$(sed -n '/^in_root() {$/,/^}$/s/.*chroot "\$\([A-Za-z_][A-Za-z0-9_]*\)".*/\1/p' "$2" | sort -u)
        [ -n "$step_root" ] && [ "$(printf '%s\n' "$step_root" | wc -l)" = 1 ] ||
            { echo "$1: ERROR the package step runs through in_root, and in_root names no single root (chroot \"\$NAME\")"; exit 2; }
        ;;
    esac
}

control_start_check() {
    python3 -I -c 'import sys; sys.exit(open(sys.argv[1], encoding="utf-8").read().count(sys.argv[2] + " | tee ") != 1)' \
        "$WL/image/build.sh" "$CONTROL_START" || {
        echo "$1: ERROR image/build.sh does not start its builder as CONTROL_START (tests/way-image/control-start.sh) says: make them one again"; exit 2;
    }
}

control_planted() {
    case "$(head -n 1 "$3")" in *bash*) bash -n "$3" ;; *) sh -n "$3" ;; esac ||
        { echo "$1: ERROR $3 is no script any more with the fault in it"; exit 2; }
    [ "$(grep -c "$4" "$3")" = 1 ] || { echo "$1: ERROR the fault was not placed once in $3"; exit 2; }
    control_start_check "$1"
    [ -n "$2" ] || return 0
    printf '%s: planted at %s:%s\n' "$1" "${3#"$payload"/}" "$(grep -n "$4" "$3" | cut -c1-160)"
    printf '%s: expects %s\n' "$1" "$5"
    exit 0
}

control_boot() {
    control_start_check "$1"
    name=way-image-control-$(date +%Y%m%d-%H%M%S)-$$ PAYLOAD=$payload
    log=$2/control-instance.log
    status=0
    eval "$CONTROL_START"' > "$log" 2>&1' || status=$?
    rm -f "${WL:?}/local/build/instance-debian/${name:?}.target.qcow2"
    serial=$(sed -n 's/^run-instance: .*see \(.*serial\.log\)$/\1/p; s/^run-instance: PASS .*(\(.*serial\.log\),.*/\1/p' "$log" | tail -n 1)
    [ -n "$serial" ] && [ -f "$serial" ] || { echo "$1: ERROR no serial log of the run in $log"; exit 2; }
}

control_after() {
    awk -v marker="$2" -v pattern="$3" 'index($0, marker) == 1 { seen = 1; next } seen && $0 ~ pattern { found = 1 }
        END { exit !found }' "$1"
}

control_stopped() {
    line=$(cat "$2" "$1" 2>/dev/null | tr -d '\r' |
        grep -aE -m 1 '^WAY-(IMAGE|PACKAGES|ARCHIVE) FAILED|^kiosk-session: FAIL|^run-instance: FAIL' || :)
    printf '%s\n' "${line:-no failure line}" | cut -c1-240
}
