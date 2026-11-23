# SPDX-License-Identifier: GPL-3.0-or-later
"""Python 3.14's compression package, as far as this tree's readers use it, for Debian 13's
Python 3.13. Shared: put tools/py313 on the path only when the interpreter has no compression.zstd
of its own (tools/release/guest-step.sh does so in a builder guest)."""
