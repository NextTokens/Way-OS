#!/bin/sh
# Run inside a project instance guest.
set -eu
cd /way/payload
python3 ext4_deadline.py
