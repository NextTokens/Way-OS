#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Guest entry for the Way security module tests. Packed into the initramfs as
# /way/test.sh and run as root by the guest's init; it never runs on the host.
#
# /way/mode names the image under test:
#   normal  the image that ships: it must carry no KUnit at all
#   kunit   the test build: its KUnit suites must have passed at boot
# Both then run the guest program, which judges the module from outside.
#   off     the normal image booted with an lsm= list that leaves "way" out:
#           the module must be absent, not half there
#   routes  the red-team kernel, which builds kexec_file_load and fanotify:
#           only the program's route tests, each of which needs its route

cd /way || exit 1
mode=$(cat mode 2>/dev/null)
kunit=/sys/kernel/debug/kunit
status=0

failed() {
	echo "WAY-LSMTEST FAILED $*"
	status=1
}

case "$mode" in
normal)
	# The kernel's own configuration says whether KUnit is built in; the
	# debug file system, where its suites would be, must be there to look.
	config=$(zcat /proc/config.gz 2>/dev/null)
	if [ -z "$config" ]; then
		failed "image: cannot read the kernel's configuration"
	elif ! printf '%s\n' "$config" | grep -qx '# CONFIG_KUNIT is not set'; then
		failed "image: KUnit is built into the normal image"
	elif ! grep -q ' /sys/kernel/debug debugfs ' /proc/mounts; then
		failed "image: cannot see the debug file system"
	elif [ -e "$kunit" ]; then
		failed "image: a KUnit suite is built into the normal image"
	else
		echo "WAY-LSMTEST ok no_test_code_in_image"
	fi
	;;
kunit)
	# The rules of a principal, and the accounts of the audit limit.
	for name in way way_audit_limit; do
		results=$kunit/$name/results
		if [ ! -r "$results" ]; then
			failed "kunit: no results at $results"
			continue
		fi
		sed "s/^/WAY-KUNIT $name: /" "$results"
		if grep -q 'not ok' "$results"; then
			failed "kunit: a case of $name failed"
		elif ! grep -q "^# $name: pass:[1-9][0-9]* fail:0 skip:0 total:" "$results"; then
			failed "kunit: no summary of $name with every case passed and none skipped"
		elif ! grep -q "^ok [0-9]* $name\$" "$results"; then
			failed "kunit: the suite $name did not report ok"
		else
			echo "WAY-LSMTEST ok kunit_suite_$name"
		fi
	done
	;;
routes)
	./way_guest --routes || status=1
	exit $status
	;;
off)
	if grep -q -E '(^|,)way(,|$)' /sys/kernel/security/lsm; then
		failed "off: way is in the LSM list; boot with lsm= and without it"
	elif [ -e /dev/way ]; then
		failed "off: /dev/way exists although the module is off"
	elif ./way_guest --show >/dev/null; then
		failed "off: a principal can be read although the module is off"
	else
		echo "WAY-LSMTEST ok module_off_is_absent"
	fi
	exit $status
	;;
*)
	failed "payload: unknown mode '$mode'"
	;;
esac

WAY_TEST_MODULE=/way/test_module.ko \
WAY_TEST_MODULE_NAME=$(cat module_name) \
	./way_guest || status=1

exit $status
