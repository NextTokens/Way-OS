#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Guest entry for the Way audit chain tests. Packed into the initramfs as
# /way/test.sh and run as root by the guest's init; it never runs on the host.
#
# /way/mode names what was booted (see run.sh). In the modes with a TPM this
# script first starts the TPM emulator that build.sh packed, behind the
# kernel's virtual TPM proxy: to the kernel it is a TPM whose driver came up
# after boot. The test program does the judging; the verifier is run once
# more at the end so that its own words are in the log.

cd /way || exit 1
mode=$(cat mode 2>/dev/null)

failed() {
	echo "WAY-AUDITTEST FAILED $*"
	exit 1
}

start_tpm() {
	[ -c /dev/vtpmx ] || failed "setup: the kernel has no virtual TPM proxy"
	mkdir -p /tmp/tpm
	/way/swtpm/lib/ld-linux-x86-64.so.2 --library-path /way/swtpm/lib \
		/way/swtpm/swtpm chardev --vtpm-proxy --tpm2 \
		--tpmstate dir=/tmp/tpm --seccomp action=none \
		> /tmp/swtpm.log 2>&1 &
	tries=0
	while [ ! -c /dev/tpmrm0 ]; do
		tries=$((tries + 1))
		if [ "$tries" -gt 100 ]; then
			sed 's/^/WAY-AUDIT-SWTPM /' /tmp/swtpm.log
			failed "setup: the TPM emulator did not come up"
		fi
		usleep 100000
	done
	echo "WAY-AUDIT-TPM $(cat /sys/class/tpm/tpm0/tpm_version_major 2>/dev/null)"
}

case "$mode" in
normal|tamper) start_tpm ;;
notpm) ;;
*) failed "setup: unknown mode '$mode'" ;;
esac

./way_audit_guest "$mode"
status=$?

# The last test breaks the anchor on purpose, so the verdict printed here is
# FAILED in the modes with a TPM. The exit status above is what counts.
./way-audit-verify --wait 1000 | sed 's/^/WAY-AUDIT-VERIFY /'

exit $status
