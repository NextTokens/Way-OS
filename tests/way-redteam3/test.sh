#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Runs inside the project QEMU guest.
cd /way || exit 1
./connector
status=$?
if [ "$status" -ne 0 ]; then
	echo "WAY-RT3-FAILED connector exited $status"
fi
exit "$status"
