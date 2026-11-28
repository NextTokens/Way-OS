#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""The names this project gives its own guests, and the refusal of a machine named so.

tools/publish-check.py, tools/sanitize-verify.py and tools/sanitize-dryrun.py search what is to be
published for the names of the machine they run on (its host name, its account): a leak of the
development machine. On one of the project's own guests those names are the project's own words:
every instance is named by its seed, its account is the base image's, and the base's name is in
every document. Such a word is in the tree on purpose in places no list could hold, and leaving it
out of the search would pass a real leak of a machine so named. So a check cannot judge such a
machine: it REFUSES to run there (its own REFUSED line, status 2, before it reads anything), and
says to run it on a machine and as an account of another name. Run B of the clean Debian VM does:
its steps' account is its own (tools/debvm/provision.sh) and its host name is made for the run
(tools/debvm/guest-demonstrate.sh, vm_hostname), in no file.

GUEST_NAMES is that list, and where each name is given. tests/way-tools/machine_names_test.py reads
those definitions and fails when a name given there is missing here, or a name here is given
nowhere. A check that cannot load this file refuses too (each check's machine_refusal).

Judged: the host name's first label (what the checks search for), the account by getpass (LOGNAME,
USER, as the checks read it) and the real user's own name; without regard to case.

  python3 -I -B tools/machine-names.py   prints the refusal and exits 2, or prints nothing and exits 0
"""
import getpass
import os
import pwd
import socket
import sys

GUEST_NAMES = {
    "way-instance": "the host name of every instance (tools/instance/mk-seed.sh, tools/instance/debian/seed/user-data)",
    "debian": "the Debian base's name and its image's own account (tools/instance/debian/image.env)",
}


def machine_names():
    """(what, name) for this machine's host name and its account's names, as the checks read them."""
    names = [("host name", socket.gethostname().split(".")[0])]
    try:
        names.append(("user name", getpass.getuser()))
    except (KeyError, OSError):
        pass
    try:
        names.append(("user name", pwd.getpwuid(os.getuid()).pw_name))
    except KeyError:
        pass
    return [pair for pair in dict.fromkeys(names) if pair[1]]


def refusal(names=None):
    """Why this machine cannot be judged, or None. `names` (a host case's own) stands for
    machine_names()."""
    for what, name in machine_names() if names is None else names:
        where = GUEST_NAMES.get(name.lower())
        if where:
            return (f"this machine's {what} is {name}, a name the project gives its own guests ({where}): "
                    "a leak of it cannot be told from the project's own words, so this machine cannot be judged; "
                    "run the check on a machine, and as an account, of another name")
    return None


if __name__ == "__main__":
    why = refusal()
    if why:
        print(f"machine-names: REFUSED {why}", file=sys.stderr)
        sys.exit(2)
