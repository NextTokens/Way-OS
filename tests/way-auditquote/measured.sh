# SPDX-License-Identifier: GPL-3.0-or-later
# Guest only: sourced by test scripts that pin or enrol the boot they run in, with
# ./tpm-fault beside them and /dev/tpmrm0 present.
#
# A digest of the boot-chain registers taken in a boot the firmware did not measure binds
# nothing, and every later check against it fails for a reason that points elsewhere
# (2026-11-17: "returning Way boot was not quoted"). So each boot prints its eight registers,
# and a boot that was not measured says so in a line of its own before anything is pinned:
#     WAY-BOOT-UNMEASURED <label>: <reason>
# This check is the test's own, apart from the product's enrol-boot decision on purpose.

way_boot_measured() {
    # WAY_EVENTLOG: another file to read, for trying this function outside a guest.
    way_eventlog=${WAY_EVENTLOG:-/sys/kernel/security/tpm0/binary_bios_measurements}
    way_reason=
    way_rc=0
    ./tpm-fault print-boot-pcr || way_rc=$?
    case "$way_rc" in
    0) ;;
    3) way_reason='a register every measured boot extends is at its reset value' ;;
    *) way_reason='the boot-chain registers could not be read' ;;
    esac
    [ -n "${WAY_EVENTLOG:-}" ] || [ -e /sys/kernel/security/lsm ] ||
        mount -t securityfs securityfs /sys/kernel/security 2>/dev/null || :
    # securityfs reports no size: count what can be read.
    if [ ! -r "$way_eventlog" ] || [ "$(wc -c < "$way_eventlog")" -eq 0 ]; then
        way_reason='the kernel was handed no firmware event log'
    else
        # The kernel stub's two measurements (PCR 9), the last before the kernel runs.
        for way_event in 'LOADED_IMAGE::LoadOptions' 'Linux initrd'; do
            grep -a -q "$way_event" "$way_eventlog" ||
                way_reason="the firmware event log lacks the kernel stub's \"$way_event\" measurement"
        done
    fi
    [ -n "$way_reason" ] || return 0
    echo "WAY-BOOT-UNMEASURED $1: $way_reason"
    return 1
}

# Print saved tool output on the console: a guest's temporary files are gone after the boot.
way_show_logs() {
    for way_file in "$@"; do
        [ -f "$way_file" ] || continue
        echo "WAY-LOG-BEGIN $way_file"
        tail -n 80 "$way_file"
        echo "WAY-LOG-END $way_file"
    done
}
