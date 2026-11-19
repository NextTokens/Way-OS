#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
cd /way/payload
PYTHONPATH=/way/payload python3 /way/payload/ext4_edges.py
