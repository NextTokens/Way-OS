#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Host case of the Debian image's wait before AppArmor loads its profiles
# (image/debian/ratelimit-window --deadline): its deadline for made-up kernel logs. No guest.
#     sh tests/way-image/ratelimit_window_test.sh
# The control is the late-record case: a boot whose first audit record comes at 2.5 s (after slow
# initcalls) opens a window that closes at 3.5 s; the expected deadline, 3.55 s, is what the
# anchored rule gives, and a deadline from PID 1's start (0.07 s + the interval + 20 ms: 1.09 s,
# the earlier rule) fails that case. The cap case: an interval of an hour on the command line
# gives a wait of at most 10 s.
set -eu
HERE=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); HERE=${HERE%?}; HERE=${HERE%?}
tool=$HERE/image/debian/ratelimit-window
failed=0
case_() {
    name=$1 now=$2 interval=$3 want=$4
    got=$(printf '%b' "$5" | sh "$tool" --deadline "$now" "$interval")
    if [ "$got" = "$want" ]; then
        echo "ratelimit-window test: ok $name ($got)"
    else
        echo "ratelimit-window test: FAIL $name: got '$got', want '$want'"
        failed=$((failed + 1))
    fi
}
pid1='<6>[    0.070616] Run /init as init process\n'
netlink='<6>[    0.073710] audit: initializing netlink subsys (disabled)\n'
first='<5>[    0.073737] audit: type=2000 audit(1795214745.116:1): state=initialized audit_enabled=0 res=1\n'
late='<5>[    2.500000] audit: type=2000 audit(1795214745.116:1): state=initialized audit_enabled=0 res=1\n'
load='<5>[    3.061579] audit: type=1400 audit(1795214746.102:2): apparmor="STATUS" operation="profile_load" profile="unconfined" name="x" pid=269 comm="apparmor_parser"\n'
# The walk's boot of record: the first record at 73.7 ms, the unit asked at 900 ms.
case_ 'the walk boot: first record + interval + margin' 900 1 '1123 73 1' "$pid1$netlink$first"
# The control: a late first record; the window closes at 3500 ms (a PID-1 bound gives 1090).
case_ 'a late first audit record (the control)' 2600 1 '3550 2500 1' "$pid1$late$load"
# The cap: an interval of 3600 s on the command line; the wait uses 10 s.
case_ 'an interval above the cap' 900 3600 '10123 73 10' "$first"
case_ 'an interval above the cap, no record' 900 3600 '10950 none 10' ''
# Without the image's command line the interval is 5 s.
case_ 'the default interval of 5 s' 900 5 '5123 73 5' "$first"
# No record to anchor on: the whole bound from now.
case_ 'no audit record: the whole bound from now' 1200 1 '2250 none 1' "$pid1$netlink"
case_ 'an empty kernel log' 1200 1 '2250 none 1' ''
# A record time later than now (an unreadable or foreign log): never past the bound.
case_ 'a record later than now is bounded' 1000 1 '2050 9000 1' '<5>[    9.000000] audit: type=1400 audit(1.1:2): x\n'
# Only a record counts, not the audit subsystem's own start line.
case_ 'the netlink line is not a record' 500 1 '1550 none 1' "$netlink"
if sh "$tool" --deadline x 1 < /dev/null > /dev/null 2>&1; then
    echo "ratelimit-window test: FAIL a malformed time was accepted"; failed=$((failed + 1))
else
    echo "ratelimit-window test: ok a malformed time is refused"
fi
if [ "$failed" -eq 0 ]; then
    echo 'ratelimit-window test: PASS'
else
    echo "ratelimit-window test: FAIL ($failed)"
    exit 1
fi
