# SPDX-License-Identifier: GPL-3.0-or-later
"""The Secure Boot image the audit-quote Secure Boot boots start from, and the one refusal when
it is not there (secureboot.py, secureboot-replay.py; secureboot.sh says the same line itself).

image/secureboot/build-debian.sh makes it, in WL_SECUREBOOT_OUT (default
local/build/way-secureboot-debian), as way-test.qcow2. Without it a run used to end in a bare
'[Errno 2] No such file or directory' from the conversion of the image; it is refused instead,
before anything is made, with one line that names the image and the command that makes it.
"""
import os
from pathlib import Path


def build_command():
    """The command that makes the image this run looks for (the same WL_SECUREBOOT_OUT)."""
    out = os.environ.get('WL_SECUREBOOT_OUT')
    return (f'WL_SECUREBOOT_OUT={out} ' if out else '') + 'sh image/secureboot/build-debian.sh'


def medium(root, label):
    """The image's path; SystemExit with one line when it is not a file."""
    # Empty is unset, as in secureboot.sh and image/secureboot/build-debian.sh (${WL_SECUREBOOT_OUT:-...}).
    path = Path(os.environ.get('WL_SECUREBOOT_OUT') or root / 'local/build/way-secureboot-debian') / 'way-test.qcow2'
    if not path.is_file():
        raise SystemExit(f'{label}: FAIL; the Secure Boot image {path} is missing: '
                         f'make it with {build_command()}')
    return path
