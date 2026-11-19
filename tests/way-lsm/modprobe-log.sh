#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Stands in for the module loader inside the guest while the module-request
# test runs: it writes down what the kernel asked for and loads nothing.
echo "$*" >> /tmp/way-modprobe.log
exit 1
