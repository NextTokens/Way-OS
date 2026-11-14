#!/bin/sh
# Guest entry for the Way security module tests. Packed into the initramfs as
# /way/test.sh and run as root by the guest's init; it never runs on the host.
#
# /way/mode names the image under test:
#   normal  the image that ships: it must carry no KUnit suite
#   kunit   the test build: its KUnit suite must have passed at boot
# Both then run the guest program, which judges the module from outside.
#   off     the normal image booted with an lsm= list that leaves "way" out:
#           the module must be absent, not half there

cd /way || exit 1
mode=$(cat mode 2>/dev/null)
suite=/sys/kernel/debug/kunit/way
status=0

failed() {
	echo "WAY-LSMTEST FAILED $*"
	status=1
}

case "$mode" in
normal)
	if [ ! -d /sys/kernel/debug/kunit ]; then
		failed "image: cannot see which KUnit suites the image has"
	elif [ -e "$suite" ]; then
		failed "image: the KUnit suite is built into the normal image"
	else
		echo "WAY-LSMTEST ok no_test_code_in_image"
	fi
	;;
kunit)
	if [ ! -r "$suite/results" ]; then
		failed "kunit: no results at $suite/results"
	else
		sed 's/^/WAY-KUNIT /' "$suite/results"
		if grep -q 'not ok' "$suite/results"; then
			failed "kunit: a case failed"
		elif ! grep -q '^# way: pass:[1-9][0-9]* fail:0 skip:0 total:' "$suite/results"; then
			failed "kunit: no summary with every case passed and none skipped"
		elif ! grep -q '^ok [0-9]* way$' "$suite/results"; then
			failed "kunit: the suite did not report ok"
		else
			echo "WAY-LSMTEST ok kunit_suite"
		fi
	fi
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
