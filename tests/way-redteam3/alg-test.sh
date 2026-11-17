#!/bin/sh
# Runs inside the project QEMU guest.
cd /way || exit 1
./afalg
status=$?
if [ "$status" -ne 0 ]; then
	echo "WAY-RT3-FAILED AF_ALG exited $status"
fi
exit "$status"
