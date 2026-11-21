#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Runs inside the small guest as root (tools/guest/init). /way/case names the case and
# /way/mode the way down (poweroff or reboot); see README.md. The guest program powers the
# guest off itself, so this script returns only when something failed before that.
cd /way || exit 1
case_=$(cat case 2>/dev/null)
mode=$(cat mode 2>/dev/null)
failed() { echo "WAY-KSHUTDOWN FAILED $*"; exit 1; }

start_tpm() {
	[ -c /dev/vtpmx ] || failed "setup: the kernel has no virtual TPM proxy"
	mkdir -p /tmp/tpm
	/way/swtpm/lib/ld-linux-x86-64.so.2 --library-path /way/swtpm/lib \
		/way/swtpm/swtpm chardev --vtpm-proxy --tpm2 \
		--tpmstate dir=/tmp/tpm --seccomp action=none \
		> /tmp/swtpm.log 2>&1 &
	tpm_pid=$!
	tries=0
	while [ ! -c /dev/tpmrm0 ]; do
		tries=$((tries + 1))
		if [ "$tries" -gt 100 ]; then
			sed 's/^/WAY-KSHUTDOWN swtpm /' /tmp/swtpm.log
			failed "setup: the TPM emulator did not come up"
		fi
		usleep 100000
	done
	echo "WAY-KSHUTDOWN note TPM $(cat /sys/class/tpm/tpm0/tpm_version_major 2>/dev/null) pid $tpm_pid"
}

case "$case_" in
net|net-toggle)
	[ -d /sys/class/net/eth0 ] || failed "setup: no eth0 (the guest has no network device)"
	echo "WAY-KSHUTDOWN note eth0 driver $(basename "$(readlink /sys/class/net/eth0/device/driver)")"
	ip link set eth0 up || failed "setup: eth0 up"
	ip addr add 10.0.2.15/24 dev eth0 || failed "setup: address"
	# busybox ip has no "neigh add"; arp -s makes the entry permanent
	arp -i eth0 -s 10.0.2.9 02:00:00:00:00:09 || failed "setup: neighbour"
	arp -n -i eth0 -a | sed "s/^/WAY-KSHUTDOWN note neighbour /"
	/way/kshutdown "$case_" "$mode"
	;;
anchor|anchor-flood)
	start_tpm
	/way/kshutdown "$case_" "$mode"
	;;
anchor-kill|anchor-stop)
	start_tpm
	/way/kshutdown "$case_" "$tpm_pid"
	;;
*) failed "setup: unknown case '$case_'" ;;
esac
failed "the guest program returned (status $?) instead of taking the guest down"
