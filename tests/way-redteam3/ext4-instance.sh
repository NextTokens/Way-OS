#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Run inside a project instance guest.
set -eu
cd /way/payload
python3 ext4_deadline.py
